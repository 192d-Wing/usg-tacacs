// SPDX-License-Identifier: Apache-2.0
//! Management API server with RBAC.
//!
//! # NIST SP 800-53 Rev. 5 Security Controls
//!
//! **Control Implementation Matrix**
//!
//! This module implements controls documented in
//! [../../../../docs/NIST-CONTROLS-MAPPING.md](../../../../docs/NIST-CONTROLS-MAPPING.md).
//!
//! | Control | Family | Status | Validated | Primary Functions |
//! |---------|--------|--------|-----------|-------------------|
//! | AC-10 | Access Control | Implemented | 2026-01-31 | See functions below |
//! | AC-12 | Access Control | Implemented | 2026-01-31 | See functions below |
//! | AC-3 | Access Control | Implemented | 2026-01-31 | See functions below |
//! | AU-12 | Audit and Accountability | Implemented | 2026-01-31 | See functions below |
//! | AU-2 | Audit and Accountability | Implemented | 2026-01-31 | See functions below |
//! | CM-3 | Configuration Management | Implemented | 2026-01-31 | See functions below |
//! | SC-5 | System and Communications Protection | Implemented | 2026-12-28 | See functions below |
//! | SC-8 | System and Communications Protection | Implemented | 2026-01-31 | See functions below |
//!
//! <details>
//! <summary><b>Validation Metadata (JSON)</b></summary>
//!
//! ```json
//! {
//!   "nist_framework": "NIST SP 800-53 Rev. 5",
//!   "software_version": "0.77.1",
//!   "last_validation": "2026-12-28",
//!   "control_families": [
//!     "AC",
//!     "AU",
//!     "CM",
//!     "SC"
//!   ],
//!   "total_controls": 8,
//!   "file_path": "crates/tacacs-server/src/api/mod.rs"
//! }
//! ```
//!
//! </details>
//!
//! Provides REST API endpoints for runtime management of the TACACS+ server,
//! including session management, policy reload, and monitoring.
//!
//! # NIST SP 800-53 Security Controls
//!
//! This module implements the following NIST security controls:
//!
//! - **AC-3 (Access Enforcement)**: All API endpoints require RBAC authentication.
//!   Unauthenticated requests are denied with HTTP 403 Forbidden.
//!
//! - **SC-8 (Transmission Confidentiality)**: API supports TLS 1.3 with mTLS
//!   for client authentication (when TLS acceptor is provided).
//!
//! - **AU-2/AU-12 (Audit Events)**: All API access attempts are logged.

mod handlers;
mod middleware;
mod models;
mod rbac;

pub use handlers::{RuntimeConfig, build_api_router};
pub use rbac::{RbacConfig, TlsPeerIdentity};

use crate::jit_lease_store::JitLeaseStore;
use crate::nad_reconciler::RuntimeNadRegistry;
use crate::nad_store::NadStore;
use crate::server::{ConnLimiter, PolicyReloadRequest, accept_tls};
use crate::session_registry::SessionRegistry;
use axum::body::Body;
use hyper_util::rt::{TokioIo, TokioTimer};
use openssl::nid::Nid;
use openssl::x509::X509;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, mpsc};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{error, info, warn};
use usg_tacacs_policy::PolicyEngine;

/// Time limit for one request head. It also ends an idle keep-alive connection.
const API_HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// Time after which a connection takes no further request.
const API_CONNECTION_LIFETIME: Duration = Duration::from_secs(120);

/// Time that the last request then has to end. It is longer than the limit of
/// `middleware::request_context` for the request body and the handler, so it cuts off
/// only a peer that does not read its response.
const API_CLOSE_LIMIT: Duration = Duration::from_secs(60);

/// Pause after an accept error. An error such as EMFILE leaves the connection in the
/// queue, so the next accept would fail at once.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// Extract typed identity candidates from a TLS peer certificate.
///
/// # NIST Controls
///
/// | Control | Name | Implementation |
/// |---------|------|----------------|
/// | IA-3 | Device Identification | Extracts CN from validated mTLS client certificate |
fn extract_client_identities(
    tls_stream: &tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> Option<TlsPeerIdentity> {
    let (_, conn) = tls_stream.get_ref();
    let certs = conn.peer_certificates()?;
    let leaf = certs.first()?;
    let x509 = X509::from_der(leaf.as_ref()).ok()?;
    let candidates = x509_identity_candidates(&x509);
    (!candidates.is_empty()).then_some(TlsPeerIdentity { candidates })
}

fn x509_identity_candidates(x509: &X509) -> Vec<String> {
    let mut candidates = Vec::new();
    if let Some(names) = x509.subject_alt_names() {
        for name in names {
            if let Some(value) = name.dnsname() {
                candidates.push(format!("dns:{}", value.to_ascii_lowercase()));
            } else if let Some(value) = name.uri() {
                candidates.push(format!("uri:{value}"));
            } else if let Some(value) = name.email() {
                candidates.push(format!("email:{}", value.to_ascii_lowercase()));
            }
        }
    }
    for entry in x509.subject_name().entries_by_nid(Nid::COMMONNAME) {
        if let Ok(value) = entry.data().to_string() {
            candidates.push(format!("cn:{value}"));
        }
    }
    candidates.sort();
    candidates.dedup();
    candidates
}

/// Handle single TLS connection for management API.
///
/// # NIST SP 800-53 Controls
/// - SC-8: TLS handshake with mTLS client validation
/// - IA-3: Client certificate CN extracted and attached to requests
/// - AU-12: Log TLS handshake failures
/// - SC-5: Per-IP connection limit, then a time limit on the handshake
async fn handle_tls_connection(
    stream: tokio::net::TcpStream,
    peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    app: axum::Router,
    limiter: ConnLimiter,
) {
    let Some(_guard) = limiter.try_acquire(peer_addr.ip()).await else {
        warn!(peer = %peer_addr, "API connection rejected: per-peer limit exceeded");
        return;
    };
    match accept_tls(&acceptor, stream).await {
        Ok(tls_stream) => {
            // NIST IA-3: Extract client identity from TLS certificate
            let peer_identity = extract_client_identities(&tls_stream);
            serve_tls_api_connection(tls_stream, peer_addr, app, peer_identity).await;
        }
        Err(e) => {
            warn!(peer = %peer_addr, error = %format_args!("{e:#}"), "TLS handshake failed for API connection");
        }
    }
}

/// Serve an established TLS API connection, injecting client identity into requests.
///
/// # NIST Controls
///
/// | Control | Name | Implementation |
/// |---------|------|----------------|
/// | AC-3 | Access Enforcement | Injects TlsClientIdentity for RBAC middleware |
/// | SC-5 | Denial of Service Protection | Time limits on request heads and on the whole connection |
async fn serve_tls_api_connection(
    tls_stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    peer_addr: SocketAddr,
    app: axum::Router,
    peer_identity: Option<TlsPeerIdentity>,
) {
    let io = TokioIo::new(tls_stream);
    let tower_service = app.clone();
    let hyper_service =
        hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
            let tower_service = tower_service.clone();
            let identity = peer_identity.clone();
            async move {
                let (mut parts, body) = req.into_parts();
                let body = Body::new(body);
                // NIST IA-3/AC-3: Inject TLS client identity as request extension
                if let Some(id) = identity {
                    parts.extensions.insert(id);
                }
                let axum_req = axum::http::Request::from_parts(parts, body);

                tower_service
                    .oneshot(axum_req)
                    .await
                    .map_err(|err| match err {})
            }
        });

    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(API_HEADER_TIMEOUT);
    let mut connection = pin!(builder.serve_connection(io, hyper_service));
    let mut ended = timeout(API_CONNECTION_LIFETIME, connection.as_mut()).await;
    if ended.is_err() {
        connection.as_mut().graceful_shutdown();
        ended = timeout(API_CLOSE_LIMIT, connection).await;
    }
    match ended {
        Ok(Ok(())) => {}
        Ok(Err(e)) if e.is_incomplete_message() => {}
        Ok(Err(e)) if e.is_timeout() => {
            info!(peer = %peer_addr, "API connection closed: no complete request in time");
        }
        Ok(Err(e)) => error!(peer = %peer_addr, error = %e, "API connection error"),
        Err(_) => warn!(peer = %peer_addr, "API connection dropped: time limit reached"),
    }
}

/// Start the management API server.
///
/// # NIST Controls
///
/// | Control | Name | Implementation |
/// |---------|------|----------------|
/// | AC-3 | Access Enforcement | RBAC enforced on all endpoints |
/// | AC-10/AC-12 | Session Control | Session listing and termination via API |
/// | CM-3 | Configuration Change Control | Policy reload channel for controlled updates |
/// | SC-8 | Transmission Confidentiality | TLS 1.3 with mTLS when acceptor is provided |
///
/// The network listener is always TLS 1.3 with mandatory client
/// authentication. Router tests do not use this network entry point.
#[allow(clippy::too_many_arguments)]
pub async fn serve_api(
    addr: SocketAddr,
    acceptor: Option<TlsAcceptor>,
    rbac: RbacConfig,
    policy: Arc<RwLock<PolicyEngine>>,
    policy_path: String,
    schema_path: Option<PathBuf>,
    reload_tx: mpsc::Sender<PolicyReloadRequest>,
    registry: Arc<SessionRegistry>,
    config: RuntimeConfig,
    jit_lease_store: Option<Arc<JitLeaseStore>>,
    nad_store: Option<Arc<NadStore>>,
    runtime_nads: Option<Arc<RuntimeNadRegistry>>,
    conn_limiter: ConnLimiter,
) -> anyhow::Result<()> {
    let tls_acceptor = require_mtls_acceptor(acceptor)?;
    let app = build_api_router(
        rbac,
        policy,
        policy_path,
        schema_path,
        reload_tx,
        registry,
        config,
        jit_lease_store,
        nad_store,
        runtime_nads,
    );
    let listener = TcpListener::bind(addr).await?;
    info!(addr = %addr, tls = true, "Management API server listening");
    accept_api_connections(listener, tls_acceptor, app, conn_limiter).await
}

/// Accept management connections until the process ends.
///
/// The loop has no bound because it is the service itself. Every turn waits, for a
/// connection or for the pause after an error.
///
/// # NIST Controls
///
/// | Control | Name | Implementation |
/// |---------|------|----------------|
/// | SC-5 | Denial of Service Protection | Passes each connection on with the per-IP limiter |
async fn accept_api_connections(
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    app: axum::Router,
    conn_limiter: ConnLimiter,
) -> anyhow::Result<()> {
    loop {
        let accepted = listener.accept().await;
        let Some((stream, peer_addr)) = accepted_or_pause(accepted).await else {
            continue;
        };
        let acceptor = tls_acceptor.clone();
        let app = app.clone();
        let limiter = conn_limiter.clone();
        tokio::spawn(async move {
            handle_tls_connection(stream, peer_addr, acceptor, app, limiter).await;
        });
    }
}

/// Return the accepted connection, or log the error and pause.
///
/// # NIST Controls
///
/// | Control | Name | Implementation |
/// |---------|------|----------------|
/// | SC-5 | Denial of Service Protection | An error that persists cannot take up the processor |
async fn accepted_or_pause(
    accepted: std::io::Result<(TcpStream, SocketAddr)>,
) -> Option<(TcpStream, SocketAddr)> {
    match accepted {
        Ok(connection) => Some(connection),
        Err(e) => {
            error!(error = %e, "failed to accept API connection");
            tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
            None
        }
    }
}

fn require_mtls_acceptor(acceptor: Option<TlsAcceptor>) -> anyhow::Result<TlsAcceptor> {
    acceptor.ok_or_else(|| anyhow::anyhow!("management API requires TLS 1.3 client authentication"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, RootCertStore, ServerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsConnector;

    struct TestPki {
        ca: CertificateDer<'static>,
        server: CertificateDer<'static>,
        server_key: Vec<u8>,
        client: CertificateDer<'static>,
        client_key: Vec<u8>,
    }

    fn signed_leaf(
        name: &str,
        usage: ExtendedKeyUsagePurpose,
        issuer: &Issuer<'_, KeyPair>,
    ) -> (CertificateDer<'static>, Vec<u8>) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params.extended_key_usages.push(usage);
        let cert = params.signed_by(&key, issuer).unwrap();
        (cert.der().clone(), key.serialize_der())
    }

    fn test_pki() -> TestPki {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages.extend([
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ]);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let (server, server_key) =
            signed_leaf("localhost", ExtendedKeyUsagePurpose::ServerAuth, &issuer);
        let (client, client_key) = signed_leaf(
            "admin.example.mil",
            ExtendedKeyUsagePurpose::ClientAuth,
            &issuer,
        );
        TestPki {
            ca: ca.der().clone(),
            server,
            server_key,
            client,
            client_key,
        }
    }

    fn server_acceptor(pki: &TestPki) -> TlsAcceptor {
        let mut roots = RootCertStore::empty();
        roots.add(pki.ca.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            roots.into(),
            provider.clone(),
        )
        .build()
        .unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.server_key.clone()));
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![pki.server.clone()], key)
            .unwrap();
        TlsAcceptor::from(Arc::new(config))
    }

    fn client_connector(pki: &TestPki, authenticate: bool, tls13: bool) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        roots.add(pki.ca.clone()).unwrap();
        let versions = if tls13 {
            &[&rustls::version::TLS13][..]
        } else {
            &[&rustls::version::TLS12][..]
        };
        let builder = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots);
        let config = if authenticate {
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.client_key.clone()));
            builder
                .with_client_auth_cert(vec![pki.client.clone()], key)
                .unwrap()
        } else {
            builder.with_no_client_auth()
        };
        TlsConnector::from(Arc::new(config))
    }

    async fn run_one_connection(acceptor: TlsAcceptor) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let app = Router::new().route("/probe", get(|| async { "ok" }));
            handle_tls_connection(stream, peer, acceptor, app, ConnLimiter::new(1)).await;
        });
        address
    }

    async fn connect(
        address: SocketAddr,
        connector: TlsConnector,
    ) -> anyhow::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let stream = TcpStream::connect(address).await?;
        let name = ServerName::try_from("localhost")?;
        Ok(connector.connect(name, stream).await?)
    }

    async fn assert_connection_rejected(address: SocketAddr, connector: TlsConnector) {
        let Ok(mut stream) = connect(address, connector).await else {
            return;
        };
        let request = b"GET /probe HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        if stream.write_all(request).await.is_err() {
            return;
        }
        let mut response = Vec::new();
        let read_result = stream.read_to_end(&mut response).await;
        assert!(read_result.is_err() || response.is_empty());
    }

    #[test]
    fn certificate_candidates_are_typed_and_dns_is_canonical() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["Admin.Example.Mil".to_owned()]).unwrap();
        let certificate = X509::from_der(certified.cert.der()).unwrap();
        let candidates = x509_identity_candidates(&certificate);
        assert!(candidates.contains(&"dns:admin.example.mil".to_owned()));
        assert!(candidates.iter().all(|identity| {
            ["cn:", "dns:", "email:", "uri:"]
                .iter()
                .any(|prefix| identity.starts_with(prefix))
        }));
    }

    #[test]
    fn plaintext_management_listener_is_rejected() {
        let result = require_mtls_acceptor(None);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn management_socket_requires_mtls_and_tls13() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let pki = test_pki();

        let address = run_one_connection(server_acceptor(&pki)).await;
        let mut stream = connect(address, client_connector(&pki, true, true))
            .await
            .unwrap();
        stream
            .write_all(b"GET /probe HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 OK"));

        let address = run_one_connection(server_acceptor(&pki)).await;
        assert_connection_rejected(address, client_connector(&pki, false, true)).await;

        let address = run_one_connection(server_acceptor(&pki)).await;
        assert_connection_rejected(address, client_connector(&pki, true, false)).await;
    }

    /// Move the clock of all timers forward. It is paused for the jump only, because
    /// a paused clock also runs ahead while the test waits for a socket.
    async fn skip(duration: Duration) {
        tokio::time::pause();
        tokio::time::advance(duration).await;
        tokio::time::resume();
    }

    /// A peer that sends nothing holds its slot until the handshake limit, further
    /// connections from its address are refused, and then the slot is free again.
    #[tokio::test]
    async fn management_listener_limits_handshake_time_and_connections() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let pki = test_pki();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().route("/probe", get(|| async { "ok" }));
        let acceptor = server_acceptor(&pki);
        let server = tokio::spawn(accept_api_connections(
            listener,
            acceptor,
            app,
            ConnLimiter::new(1),
        ));
        let mut bytes = Vec::new();
        let mut silent = TcpStream::connect(address).await.unwrap();
        let mut second = TcpStream::connect(address).await.unwrap();
        let refused = timeout(WAIT, second.read_to_end(&mut bytes)).await;
        assert_eq!(refused.expect("second peer is not refused").unwrap(), 0);

        skip(Duration::from_secs(9)).await;
        let early = timeout(Duration::from_millis(100), silent.read_to_end(&mut bytes)).await;
        assert!(early.is_err(), "dropped before the limit");
        skip(Duration::from_secs(1)).await;
        let dropped = timeout(WAIT, silent.read_to_end(&mut bytes)).await;
        assert_eq!(dropped.expect("silent peer is not dropped").unwrap(), 0);

        let connector = client_connector(&pki, true, true);
        let mut stream = connect(address, connector).await.unwrap();
        stream
            .write_all(b"GET /probe HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.starts_with(b"HTTP/1.1 200 OK"));
        server.abort();
    }

    /// The handshake limit on its own, without the connection limit.
    #[tokio::test]
    async fn management_handshake_has_a_time_limit() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let address = run_one_connection(server_acceptor(&test_pki())).await;
        let mut silent = TcpStream::connect(address).await.unwrap();
        // Let the server begin the handshake before the clock moves.
        tokio::time::sleep(Duration::from_millis(50)).await;
        skip(Duration::from_secs(10)).await;
        let mut bytes = Vec::new();
        let dropped = timeout(Duration::from_secs(4), silent.read_to_end(&mut bytes)).await;
        assert_eq!(dropped.expect("silent peer is not dropped").unwrap(), 0);
    }

    type ClientStream = tokio_rustls::client::TlsStream<TcpStream>;

    const WAIT: Duration = Duration::from_secs(4);
    const REQUEST: &[u8] = b"GET /probe HTTP/1.1\r\nHost: localhost\r\n\r\n";

    /// The accept loop with one slot for each address, and a client for it.
    struct ApiLab {
        address: SocketAddr,
        pki: TestPki,
        server: tokio::task::JoinHandle<anyhow::Result<()>>,
    }

    impl Drop for ApiLab {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl ApiLab {
        async fn start() -> Self {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let pki = test_pki();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let app = Router::new()
                .route("/probe", get(|| async { "ok" }).post(|_: String| async {}))
                .route("/large", get(|| async { vec![0_u8; 32 << 20] }))
                .layer(axum::middleware::from_fn(middleware::request_context));
            let limiter = ConnLimiter::new(1);
            let accept = accept_api_connections(listener, server_acceptor(&pki), app, limiter);
            let server = tokio::spawn(accept);
            Self {
                address,
                pki,
                server,
            }
        }

        async fn connect(&self) -> ClientStream {
            let connector = client_connector(&self.pki, true, true);
            let stream = connect(self.address, connector).await.unwrap();
            // The client is ready first; let the server end the handshake, too.
            tokio::time::sleep(Duration::from_millis(50)).await;
            stream
        }

        /// The only slot of this address is free if a request is answered.
        async fn assert_slot(&self, free: bool) {
            let connector = client_connector(&self.pki, true, true);
            let answered = match connect(self.address, connector).await {
                Ok(mut stream) => get_probe(&mut stream).await,
                Err(_) => false,
            };
            assert_eq!(answered, free);
        }
    }

    /// Send one request on a connection that stays open; true if it is answered.
    async fn get_probe(stream: &mut ClientStream) -> bool {
        if stream.write_all(REQUEST).await.is_err() {
            return false;
        }
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\nok") {
            let read = timeout(WAIT, stream.read_buf(&mut bytes)).await;
            if !matches!(read.expect("no answer and no close"), Ok(1..)) {
                return false;
            }
        }
        bytes.starts_with(b"HTTP/1.1 200 OK")
    }

    /// Everything up to the close, which can come without a TLS close_notify.
    async fn read_until_close(stream: &mut ClientStream) -> Vec<u8> {
        let mut bytes = Vec::new();
        let read = timeout(WAIT, stream.read_to_end(&mut bytes)).await;
        let _ = read.expect("the connection stays open");
        bytes
    }

    async fn assert_open(stream: &mut ClientStream) {
        let read = timeout(Duration::from_millis(100), stream.read_u8()).await;
        assert!(read.is_err(), "closed before the limit");
    }

    #[tokio::test]
    async fn management_connection_that_sends_nothing_is_closed_and_frees_its_slot() {
        let lab = ApiLab::start().await;
        let mut idle = lab.connect().await;
        skip(Duration::from_secs(29)).await;
        assert_open(&mut idle).await;
        lab.assert_slot(false).await;
        skip(Duration::from_secs(1)).await;
        assert!(read_until_close(&mut idle).await.is_empty());
        lab.assert_slot(true).await;
    }

    #[tokio::test]
    async fn management_request_head_has_a_time_limit() {
        let lab = ApiLab::start().await;
        let mut slow = lab.connect().await;
        // One byte after the other does not extend the limit.
        for byte in &REQUEST[..3] {
            slow.write_all(&[*byte]).await.unwrap();
            assert_open(&mut slow).await;
            skip(Duration::from_secs(10)).await;
        }
        assert!(read_until_close(&mut slow).await.is_empty());
        lab.assert_slot(true).await;
    }

    #[tokio::test]
    async fn management_request_body_has_a_time_limit() {
        let lab = ApiLab::start().await;
        let mut slow = lab.connect().await;
        slow.write_all(b"POST /probe HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\n\r\n1")
            .await
            .unwrap();
        assert_open(&mut slow).await;
        skip(Duration::from_secs(30)).await;
        let answer = read_until_close(&mut slow).await;
        assert!(answer.starts_with(b"HTTP/1.1 504"));
        lab.assert_slot(true).await;
    }

    #[tokio::test]
    async fn management_response_that_is_not_read_has_a_time_limit() {
        let lab = ApiLab::start().await;
        let mut deaf = lab.connect().await;
        deaf.write_all(b"GET /large HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        // Real time, in which the server fills the buffers of the socket.
        tokio::time::sleep(Duration::from_millis(500)).await;
        skip(API_CONNECTION_LIFETIME).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        lab.assert_slot(false).await;
        skip(API_CLOSE_LIMIT).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        lab.assert_slot(true).await;
    }

    #[tokio::test]
    async fn management_connection_stays_open_between_requests() {
        let lab = ApiLab::start().await;
        let mut stream = lab.connect().await;
        // Each pause is shorter than the limit for one, their sum is not.
        for _ in 0..4 {
            assert!(get_probe(&mut stream).await);
            skip(Duration::from_secs(25)).await;
        }
        assert!(get_probe(&mut stream).await);
        // 100 s are over; the lifetime ends before the next pause does.
        skip(Duration::from_secs(20)).await;
        assert!(read_until_close(&mut stream).await.is_empty());
        lab.assert_slot(true).await;
    }

    #[tokio::test(start_paused = true)]
    async fn accept_error_is_followed_by_a_pause() {
        let begin = tokio::time::Instant::now();
        let error = std::io::Error::other("no descriptor is free");
        assert!(accepted_or_pause(Err(error)).await.is_none());
        assert_eq!(begin.elapsed(), ACCEPT_ERROR_PAUSE);
    }
}
