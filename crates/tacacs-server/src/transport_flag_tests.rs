// SPDX-License-Identifier: Apache-2.0
//! `TAC_PLUS_UNENCRYPTED_FLAG` on the real listeners: required over TLS (RFC 9887
//! §4) and refused on the legacy listener (RFC 8907 §4.5).
//!
//! The packets are written and compared as bytes, so that a fault common to the
//! reader and the writer of `tacacs-proto` cannot hide here.

use crate::jit_lease::NadIdentity;
use crate::jit_lease_store::tests::{
    input_with_password, test_auth_context, test_connection_config, test_issuer, test_store,
    write_signed_cert,
};
use crate::jit_lease_store::{CreateLeaseOutcome, JitLeaseStore};
use crate::server::{
    AuthContext, ConnLimiter, ConnectionConfig, TlsIdentityConfig, serve_legacy, serve_tls,
    tls_acceptor,
};
use crate::session_registry::SessionRegistry;
use rcgen::ExtendedKeyUsagePurpose;
use sqlx::PgPool;
use std::collections::HashMap;
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore};
use usg_tacacs_client_tls::{
    AcctResult, AuthenResult, AuthorResult, TacacsClient, TlsClientConfig,
};
use usg_tacacs_policy::PolicyEngine;
use usg_tacacs_proto::{
    AUTHEN_ACTION_LOGIN, AUTHEN_TYPE_PAP, AuthenReply, AuthenStart, Transport, read_authen_reply,
    write_authen_start,
};

/// Longer than the server's limit of 2 s for a refusal.
const WAIT: Duration = Duration::from_secs(4);
const USER: &str = "qa.tester1.mil";
/// A new value for each run.
static PASSWORD: LazyLock<String> = LazyLock::new(|| uuid::Uuid::new_v4().simple().to_string());
const REFUSED: &str = "TAC_PLUS_UNENCRYPTED_FLAG is required over TLS";
const LEGACY_SECRET: &[u8] = b"legacy-qa-shared-secret";

const AUTHEN: u8 = 1;
const AUTHOR: u8 = 2;
const ACCT: u8 = 3;
pub(crate) const FLAGGED: u8 = 0x01;
const SINGLE: u8 = 0x04;

/// A packet with a session ID of 42 and a truthful length.
pub(crate) fn packet(packet_type: u8, seq_no: u8, flags: u8, body: &[u8]) -> Vec<u8> {
    let mut out = header(0xC0, packet_type, seq_no, flags, body.len() as u32);
    out.extend_from_slice(body);
    out
}

fn header(version: u8, packet_type: u8, seq_no: u8, flags: u8, length: u32) -> Vec<u8> {
    let mut out = vec![version, packet_type, seq_no, flags, 0, 0, 0, 42];
    out.extend_from_slice(&length.to_be_bytes());
    out
}

/// RFC 8907 §5.1 START; type 1 is ASCII, 2 is PAP.
fn authen_start(authen_type: u8, data: &str) -> Vec<u8> {
    let lengths = [USER.len() as u8, 4, 9, data.len() as u8];
    let mut body = vec![1, 1, authen_type, 1];
    body.extend_from_slice(&lengths);
    body.extend_from_slice(format!("{USER}tty0192.0.2.7{data}").as_bytes());
    body
}

/// RFC 8907 §5.3 CONTINUE.
fn authen_continue(message: &str) -> Vec<u8> {
    let mut body = vec![0, message.len() as u8, 0, 0, 0];
    body.extend_from_slice(message.as_bytes());
    body
}

/// The common tail of RFC 8907 §6.1 and §7.1, from the user length on.
fn user_and_args(args: &[&str]) -> Vec<u8> {
    let mut body = vec![USER.len() as u8, 4, 9, args.len() as u8];
    body.extend(args.iter().map(|arg| arg.len() as u8));
    body.extend_from_slice(format!("{USER}tty0192.0.2.7{}", args.concat()).as_bytes());
    body
}

fn author_request() -> Vec<u8> {
    let mut body = vec![6, 1, 2, 1];
    body.extend(user_and_args(&["service=shell", "cmd=show"]));
    body
}

fn acct_request() -> Vec<u8> {
    let mut body = vec![2, 6, 1, 2, 1];
    body.extend(user_and_args(&["task_id=7", "service=shell"]));
    body
}

/// Each request type with its body and its status values for success and ERROR.
pub(crate) fn requests() -> [(u8, Vec<u8>, u8, u8); 3] {
    [
        (AUTHEN, authen_start(2, &PASSWORD), 0x01, 0x07),
        (AUTHOR, author_request(), 0x01, 0x11),
        (ACCT, acct_request(), 0x01, 0x02),
    ]
}

/// The status is the first byte, except in accounting (RFC 8907 §7.2).
fn status(packet_type: u8, body: &[u8]) -> u8 {
    body[if packet_type == ACCT { 4 } else { 0 }]
}

/// The exact ERROR reply to a request without the flag.
fn refusal(packet_type: u8, seq_no: u8) -> Vec<u8> {
    let text_len = REFUSED.len() as u8;
    let mut body = match packet_type {
        AUTHEN => vec![0x07, 0, 0, text_len, 0, 0],
        AUTHOR => vec![0x11, 0, 0, text_len, 0, 0],
        _ => vec![0, text_len, 0, 0, 0x02],
    };
    body.extend_from_slice(REFUSED.as_bytes());
    packet(packet_type, seq_no, FLAGGED, &body)
}

/// Static credentials and an allow-all policy; no managed NAD.
pub(crate) fn auth_context() -> AuthContext {
    let pool = PgPool::connect_lazy("postgres://127.0.0.1:1/unused").unwrap();
    let mut context = test_auth_context(test_store(pool));
    context.jit_lease_store = None;
    context.jit_managed_nads = Arc::default();
    context.secret = None;
    Arc::get_mut(&mut context.credentials)
        .unwrap()
        .plain
        .insert(USER.to_owned(), PASSWORD.to_owned());
    context
}

fn free_address() -> SocketAddr {
    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    reservation.local_addr().unwrap()
}

/// Connect to a listener that may still be starting.
async fn connect_tcp(address: SocketAddr) -> TcpStream {
    for _ in 0..100 {
        if let Ok(stream) = TcpStream::connect(address).await {
            return stream;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no listener on {address}");
}

/// The TLS listener with one NAD certificate, `router-a.example.mil`.
struct TlsLab {
    address: SocketAddr,
    connector: TlsConnector,
    client_config: TlsClientConfig,
    registry: Arc<SessionRegistry>,
    server: JoinHandle<anyhow::Result<()>>,
    _directory: TempDir,
}

impl Drop for TlsLab {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl TlsLab {
    fn start(auth_ctx: AuthContext) -> Self {
        Self::start_with(auth_ctx, test_connection_config())
    }

    fn start_with(auth_ctx: AuthContext, conn_cfg: ConnectionConfig) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let directory = TempDir::new().unwrap();
        let (issuer, ca) = test_issuer(&directory);
        let (cert, key) = write_signed_cert(
            &directory,
            "server",
            "localhost",
            &issuer,
            ExtendedKeyUsagePurpose::ServerAuth,
        );
        let (nad_cert, nad_key) = write_signed_cert(
            &directory,
            "nad",
            "router-a.example.mil",
            &issuer,
            ExtendedKeyUsagePurpose::ClientAuth,
        );
        let address = free_address();
        let registry = Arc::new(SessionRegistry::new());
        let acceptor = tls_acceptor(&cert, &key, &ca, &[]).unwrap();
        let identity = TlsIdentityConfig {
            allowed_cn: Vec::new(),
            allowed_san: vec!["router-a.example.mil".to_owned()],
            runtime_nads: None,
        };
        let server = tokio::spawn(serve_tls(
            address,
            Arc::new(RwLock::new(acceptor)),
            auth_ctx,
            conn_cfg,
            identity,
            registry.clone(),
        ));
        Self {
            address,
            connector: nad_connector(&ca, &nad_cert, &nad_key),
            client_config: TlsClientConfig::builder()
                .with_server_ca(&ca)
                .and_then(|config| config.with_client_cert(&nad_cert, &nad_key))
                .and_then(|config| config.build())
                .unwrap(),
            registry,
            server,
            _directory: directory,
        }
    }

    async fn connect(&self) -> TlsStream<TcpStream> {
        let name = ServerName::try_from("localhost").unwrap();
        let socket = connect_tcp(self.address).await;
        self.connector.connect(name, socket).await.unwrap()
    }

    /// Send bytes on a new connection and return all that comes back.
    async fn answer(&self, bytes: &[u8]) -> Vec<u8> {
        let mut stream = self.connect().await;
        send(&mut stream, bytes).await;
        rest(&mut stream).await
    }

    /// Wait until the server has dropped every connection, while the client
    /// keeps its side open.
    async fn wait_until_closed(&self) {
        let closed = async {
            while self.registry.session_count().await > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(WAIT, closed).await.expect("connection stays open");
    }
}

fn nad_connector(ca: &Path, cert: &Path, key: &Path) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(ca).unwrap())
        .unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_client_auth_cert(
        vec![CertificateDer::from_pem_file(cert).unwrap()],
        PrivateKeyDer::from_pem_file(key).unwrap(),
    )
    .unwrap();
    TlsConnector::from(Arc::new(config))
}

async fn send(stream: &mut TlsStream<TcpStream>, bytes: &[u8]) {
    stream.write_all(bytes).await.unwrap();
    stream.flush().await.unwrap();
}

/// Everything up to a clean TLS close. A reset or a missing close fails.
async fn rest(stream: &mut TlsStream<TcpStream>) -> Vec<u8> {
    let mut bytes = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut bytes))
        .await
        .expect("server did not close")
        .expect("no clean TLS close");
    bytes
}

/// One reply: the first eight header bytes and the body.
async fn reply(stream: &mut TlsStream<TcpStream>) -> ([u8; 8], Vec<u8>) {
    let read = async {
        let mut head = [0u8; 8];
        stream.read_exact(&mut head).await.unwrap();
        let length = stream.read_u32().await.unwrap();
        let mut body = vec![0u8; length as usize];
        stream.read_exact(&mut body).await.unwrap();
        (head, body)
    };
    timeout(WAIT, read).await.expect("no reply")
}

/// Collects the log of the current thread, all targets and levels.
#[derive(Clone, Default)]
struct LogCapture(Arc<Mutex<Vec<u8>>>);

impl Write for LogCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A second subscriber that lives as long as the process. While there is only one,
/// `tracing` asks the default of whichever thread first reaches a log statement,
/// so a test without a capture could switch that statement off for every thread.
static SECOND_SUBSCRIBER: LazyLock<tracing::Dispatch> = LazyLock::new(|| {
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(std::io::sink)
        .finish();
    tracing::Dispatch::new(subscriber)
});

impl LogCapture {
    /// The tests run on one thread, server included, so a thread default is enough.
    fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        LazyLock::force(&SECOND_SUBSCRIBER);
        let capture = Self::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        (capture, tracing::subscriber::set_default(subscriber))
    }

    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
    }
}

/// The fields of the audit records in a captured log.
fn audit_records(log: &str) -> Vec<serde_json::Value> {
    log.lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|record| record["target"] == "tacacs_audit")
        .map(|record| record["fields"].clone())
        .collect()
}

fn event_names(records: &[serde_json::Value]) -> Vec<&str> {
    records
        .iter()
        .map(|record| record["event"].as_str().unwrap())
        .collect()
}

// ==================== TLS listener ====================

/// Move the clock of all timers forward. It is paused for the jump only, because a
/// paused clock also runs ahead while the test waits for a socket.
async fn skip(duration: Duration) {
    tokio::time::pause();
    tokio::time::advance(duration).await;
    tokio::time::resume();
}

/// A peer that connects and sends nothing is dropped at the handshake limit, and
/// its slot in the per-IP limit is free again.
#[tokio::test]
async fn tls_handshake_has_a_time_limit() {
    let mut conn_cfg = test_connection_config();
    conn_cfg.conn_limiter = ConnLimiter::new(1);
    let lab = TlsLab::start_with(auth_context(), conn_cfg);
    let mut silent = connect_tcp(lab.address).await;
    let mut bytes = Vec::new();

    // Refused at once, which shows that the silent peer holds the only slot and
    // that its handshake has begun.
    let mut second = connect_tcp(lab.address).await;
    let refused = timeout(WAIT, second.read_to_end(&mut bytes)).await;
    assert_eq!(refused.expect("second peer is not refused").unwrap(), 0);

    // Still open one second before the limit of 10 s.
    skip(Duration::from_secs(9)).await;
    let early = timeout(Duration::from_millis(100), silent.read_to_end(&mut bytes)).await;
    assert!(early.is_err(), "dropped before the limit");
    skip(Duration::from_secs(1)).await;
    let dropped = timeout(WAIT, silent.read_to_end(&mut bytes)).await;
    assert_eq!(dropped.expect("silent peer is not dropped").unwrap(), 0);

    // Only one slot exists, so this login needs it back.
    let mut stream = lab.connect().await;
    let login = packet(AUTHEN, 1, FLAGGED, &authen_start(2, &PASSWORD));
    send(&mut stream, &login).await;
    assert_eq!(status(AUTHEN, &reply(&mut stream).await.1), 0x01);
    drop(silent);
}

/// A listener with one slot per address, which a returned connection occupies. Its
/// handshake, and so the time limit, has begun.
async fn lab_with_open_handshake() -> (TlsLab, TcpStream) {
    let mut conn_cfg = test_connection_config();
    conn_cfg.conn_limiter = ConnLimiter::new(1);
    conn_cfg.packet_read_timeout_secs = 60;
    let lab = TlsLab::start_with(auth_context(), conn_cfg);
    let first = connect_tcp(lab.address).await;
    let mut second = connect_tcp(lab.address).await;
    let refused = timeout(WAIT, second.read_to_end(&mut Vec::new())).await;
    assert_eq!(refused.expect("second peer is not refused").unwrap(), 0);
    (lab, first)
}

/// The limit is for the whole handshake: a peer that keeps sending single bytes
/// of a ClientHello gets no more time than a silent one.
#[tokio::test]
async fn tls_handshake_limit_holds_for_a_slow_sender() {
    let (_lab, mut slow) = lab_with_open_handshake().await;
    // A handshake record that announces 512 bytes.
    slow.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00])
        .await
        .unwrap();
    for _ in 0..9 {
        skip(Duration::from_secs(1)).await;
        slow.write_all(&[0x01]).await.unwrap();
        // Let the server take the byte before the next jump.
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut bytes = Vec::new();
    let early = timeout(Duration::from_millis(100), slow.read_to_end(&mut bytes)).await;
    assert!(early.is_err(), "dropped before the limit");
    skip(Duration::from_secs(1)).await;
    let dropped = timeout(WAIT, slow.read_to_end(&mut bytes)).await;
    dropped.expect("slow peer is not dropped").unwrap();
    assert!(bytes.is_empty());
}

/// A handshake that begins just before the limit is accepted, and the limit does
/// not go on into the session: the login comes 20 s after the handshake.
#[tokio::test]
async fn tls_slow_handshake_and_login_succeed() {
    let (lab, socket) = lab_with_open_handshake().await;
    skip(Duration::from_secs(9)).await;
    let name = ServerName::try_from("localhost").unwrap();
    let mut stream = lab.connector.connect(name, socket).await.unwrap();
    // The client side is done first; the server still checks the certificate.
    while lab.registry.session_count().await == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    skip(Duration::from_secs(20)).await;
    let login = packet(AUTHEN, 1, FLAGGED, &authen_start(2, &PASSWORD));
    send(&mut stream, &login).await;
    assert_eq!(status(AUTHEN, &reply(&mut stream).await.1), 0x01);
}

/// T1: the same valid request succeeds with the flag and gets ERROR without it.
#[tokio::test]
async fn tls_flag_decides_between_service_and_error() {
    let lab = TlsLab::start(auth_context());
    for (packet_type, body, success, error) in requests() {
        let mut stream = lab.connect().await;
        send(&mut stream, &packet(packet_type, 1, FLAGGED, &body)).await;
        let (head, reply_body) = reply(&mut stream).await;
        assert_eq!(head, [0xC0, packet_type, 2, FLAGGED, 0, 0, 0, 42]);
        assert_eq!(status(packet_type, &reply_body), success);

        // The single-connect bit is not offered back either.
        for flags in [0, SINGLE] {
            let refused = lab.answer(&packet(packet_type, 1, flags, &body)).await;
            assert_eq!(refused, refusal(packet_type, 2), "type {packet_type}");
            assert_eq!(status(packet_type, &refused[12..]), error);
        }
    }
}

/// The client library and the listener agree on every packet type over one
/// connection. Accounting replies used to be read in the wrong field order.
#[tokio::test]
async fn tls_client_library_is_served_for_every_packet_type() {
    let lab = TlsLab::start(auth_context());
    drop(lab.connect().await);
    let address = lab.address.to_string();
    let mut client = TacacsClient::connect(&address, "localhost", lab.client_config.clone())
        .await
        .unwrap();

    let login = client.authenticate_pap(USER, &PASSWORD).await.unwrap();
    assert!(matches!(login, AuthenResult::Pass { .. }));
    let command = client.authorize_command(USER, "show", &["version"]).await;
    assert!(matches!(command.unwrap(), AuthorResult::PassAdd { .. }));
    let start = client.accounting_start(USER, "shell", "7").await.unwrap();
    assert!(matches!(start, AcctResult::Success { .. }), "{start:?}");
}

/// T2: a refusal is audited once, without user, password or body, and nothing
/// that a request normally causes is recorded.
#[tokio::test]
async fn tls_refusal_is_audited_without_peer_data() {
    let (log, _guard) = LogCapture::start();
    let lab = TlsLab::start(auth_context());

    // Control: the capture sees the user of a request that is served.
    let mut stream = lab.connect().await;
    let login = authen_start(2, &PASSWORD);
    send(&mut stream, &packet(AUTHEN, 1, FLAGGED, &login)).await;
    reply(&mut stream).await;
    drop(stream);
    lab.wait_until_closed().await;
    let served = log.take();
    assert!(served.contains(USER));
    assert!(event_names(&audit_records(&served)).contains(&"authn_terminal"));

    for (packet_type, body, ..) in requests() {
        lab.answer(&packet(packet_type, 1, 0, &body)).await;
        lab.wait_until_closed().await;
        let text = log.take();
        for private in [
            USER,
            PASSWORD.as_str(),
            "tty0",
            "192.0.2.7",
            "task_id",
            "cmd=show",
        ] {
            assert!(!text.contains(private), "{private} in {text}");
        }
        let records = audit_records(&text);
        assert_eq!(
            event_names(&records),
            ["conn_open", "packet_refused", "conn_close"]
        );
        let refused = &records[1];
        let label = ["", "authen", "author", "acct"][usize::from(packet_type)];
        assert_eq!(refused["user"], "");
        assert_eq!(refused["session"], 42);
        assert_eq!(refused["status"], "error");
        assert_eq!(refused["reason"], "unencrypted-flag-missing");
        assert_eq!(
            refused["data"],
            format!("type={packet_type};seq=1;reply={label}")
        );
        assert!(refused["peer"].as_str().unwrap().starts_with("127.0.0.1:"));
    }
}

/// T3: the flag is checked again in the middle of an ASCII login.
#[tokio::test]
async fn tls_flag_lost_in_ascii_login_gets_error() {
    let lab = TlsLab::start(auth_context());
    for (flags, passes) in [(FLAGGED, true), (0, false)] {
        let mut stream = lab.connect().await;
        send(
            &mut stream,
            &packet(AUTHEN, 1, FLAGGED, &authen_start(1, "")),
        )
        .await;
        let (head, body) = reply(&mut stream).await;
        assert_eq!(head[..4], [0xC0, AUTHEN, 2, FLAGGED]);
        assert_eq!(status(AUTHEN, &body), 0x05, "GETPASS expected");

        let password = packet(AUTHEN, 3, flags, &authen_continue(&PASSWORD));
        send(&mut stream, &password).await;
        if passes {
            let (head, body) = reply(&mut stream).await;
            assert_eq!(head[..4], [0xC0, AUTHEN, 4, FLAGGED]);
            assert_eq!(status(AUTHEN, &body), 0x01);
        } else {
            assert_eq!(rest(&mut stream).await, refusal(AUTHEN, 4));
        }
    }
}

/// T4: after a violation the whole single-connect connection ends, and a good
/// packet that is already on the way is not processed.
#[tokio::test]
async fn tls_violation_ends_single_connect_connection() {
    let (log, _guard) = LogCapture::start();
    let lab = TlsLab::start(auth_context());
    let mut stream = lab.connect().await;
    let both = FLAGGED | SINGLE;
    let author = author_request();

    let login = authen_start(2, &PASSWORD);
    send(&mut stream, &packet(AUTHEN, 1, both, &login)).await;
    let (head, body) = reply(&mut stream).await;
    assert_eq!((head[3], status(AUTHEN, &body)), (both, 0x01));
    send(&mut stream, &packet(AUTHOR, 1, both, &author)).await;
    let (head, body) = reply(&mut stream).await;
    assert_eq!((head[3], status(AUTHOR, &body)), (both, 0x01));
    log.take();

    let mut bytes = packet(AUTHOR, 1, SINGLE, &author);
    bytes.extend(packet(AUTHOR, 1, both, &author));
    send(&mut stream, &bytes).await;
    assert_eq!(rest(&mut stream).await, refusal(AUTHOR, 2));
    lab.wait_until_closed().await;
    let records = audit_records(&log.take());
    assert_eq!(event_names(&records), ["packet_refused", "conn_close"]);
}

/// After a single-connect login, an accounting request without the flag or for
/// another user gets an ERROR of its type, and the connection ends.
#[tokio::test]
async fn tls_accounting_violation_gets_error_and_ends_the_connection() {
    let lab = TlsLab::start(auth_context());
    let both = FLAGGED | SINGLE;
    let mut other_user = acct_request();
    let name = other_user.len() - "tty0192.0.2.7task_id=7service=shell".len() - 1;
    other_user[name] = b'x';
    for (flags, body, text) in [
        (
            FLAGGED,
            acct_request(),
            "single-connection flag required after authentication",
        ),
        (both, other_user, "single-connection user mismatch"),
    ] {
        let mut stream = lab.connect().await;
        send(
            &mut stream,
            &packet(AUTHEN, 1, both, &authen_start(2, &PASSWORD)),
        )
        .await;
        assert_eq!(status(AUTHEN, &reply(&mut stream).await.1), 0x01);
        // The same request with the flag and the user of the login is served.
        send(&mut stream, &packet(ACCT, 1, both, &acct_request())).await;
        assert_eq!(status(ACCT, &reply(&mut stream).await.1), 0x01);

        send(&mut stream, &packet(ACCT, 1, flags, &body)).await;
        let (head, answer) = reply(&mut stream).await;
        assert_eq!(head, [0xC0, ACCT, 2, flags, 0, 0, 0, 42]);
        let mut expected = vec![0, text.len() as u8, 0, 0, 0x02];
        expected.extend_from_slice(text.as_bytes());
        assert_eq!(answer, expected);
        lab.wait_until_closed().await;
    }
}

/// T5: no reply where the server has no valid sequence number or version, and a
/// header alone for types without an ERROR status.
#[tokio::test]
async fn tls_refusal_fits_the_header_of_the_request() {
    let lab = TlsLab::start(auth_context());
    let body = authen_start(2, &PASSWORD);
    let length = body.len() as u32;
    for (version, seq_no) in [(0xC0, 0), (0xC0, 2), (0xC0, 254), (0xC0, 255), (0xD0, 1)] {
        let mut bytes = header(version, AUTHEN, seq_no, 0, length);
        bytes.extend_from_slice(&body);
        let answer = lab.answer(&bytes).await;
        assert!(answer.is_empty(), "version {version:#x} seq {seq_no}");
    }
    let last = lab.answer(&packet(AUTHEN, 253, 0, &body)).await;
    assert_eq!(last, refusal(AUTHEN, 254));
    for packet_type in [4, 9] {
        let answer = lab.answer(&packet(packet_type, 1, 0, b"abc")).await;
        assert_eq!(answer, header(0xC0, packet_type, 2, FLAGGED, 0));
    }
}

/// T5: the reply does not wait for the declared body, and a peer that stays
/// silent or sends slowly cannot hold the connection.
#[tokio::test]
async fn tls_refusal_does_not_wait_for_the_body() {
    let lab = TlsLab::start(auth_context());
    for (length, trickle) in [(100, false), (u32::MAX, false), (u32::MAX, true)] {
        let mut stream = lab.connect().await;
        let start = Instant::now();
        send(&mut stream, &header(0xC0, AUTHEN, 1, 0, length)).await;
        assert_eq!(rest(&mut stream).await, refusal(AUTHEN, 2));
        assert!(start.elapsed() < Duration::from_secs(1), "reply was late");

        let slow_peer = async {
            // Fails once the server is gone; more than enough bytes for WAIT.
            for _ in 0..100 {
                let sent = trickle && stream.write_all(b"x").await.is_ok();
                if sent && stream.flush().await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::select! {
            () = lab.wait_until_closed() => {}
            () = slow_peer => panic!("connection outlived the refusal limit"),
        }
        drop(stream);
    }
}

/// The server discards 65,535 bytes at most: with that many it closes at once,
/// and with one less it waits for more until the time limit.
#[tokio::test]
async fn tls_refusal_discards_a_limited_amount() {
    let lab = TlsLab::start(auth_context());
    for (length, waits) in [(65_534, true), (65_535, false), (65_536, false)] {
        let mut stream = lab.connect().await;
        let mut bytes = header(0xC0, AUTHEN, 1, 0, u32::MAX);
        bytes.resize(bytes.len() + length, 0x5A);
        let start = Instant::now();
        send(&mut stream, &bytes).await;
        assert_eq!(rest(&mut stream).await, refusal(AUTHEN, 2));
        lab.wait_until_closed().await;
        let waited = start.elapsed() > Duration::from_millis(1500);
        assert_eq!(waited, waits, "{length} bytes");
    }
}

/// T6: input that arrives after the header must not destroy the reply.
#[tokio::test]
async fn tls_reply_survives_a_body_in_later_records() {
    let lab = TlsLab::start(auth_context());
    for length in [1, 300, 65_535] {
        for _ in 0..10 {
            let mut stream = lab.connect().await;
            send(&mut stream, &header(0xC0, ACCT, 1, 0, length)).await;
            let body = vec![0x5A; length as usize];
            for record in body.chunks(4096) {
                send(&mut stream, record).await;
                tokio::task::yield_now().await;
            }
            assert_eq!(rest(&mut stream).await, refusal(ACCT, 2));
        }
    }
}

/// A managed NAD with a live lease gets the same refusal, and its lease still
/// works for a correct packet.
#[sqlx::test]
async fn jit_e2e_tls_managed_nad_without_flag_gets_error(pool: PgPool) {
    let (log, _guard) = LogCapture::start();
    let store: JitLeaseStore = test_store(pool);
    let created = store
        .create(input_with_password("tls-flag-key-0001", &PASSWORD))
        .await
        .unwrap();
    assert!(matches!(created, CreateLeaseOutcome::Created(_)));
    let lab = TlsLab::start(test_auth_context(store));

    let user = "alex.q.example1.mil";
    let mut body = vec![1, 1, 2, 1, user.len() as u8, 0, 0, 32];
    body.extend_from_slice(user.as_bytes());
    body.extend_from_slice(PASSWORD.as_bytes());

    let refused = lab.answer(&packet(AUTHEN, 1, 0, &body)).await;
    assert_eq!(refused, refusal(AUTHEN, 2));
    lab.wait_until_closed().await;
    let text = log.take();
    assert!(!text.contains(user));
    assert!(!event_names(&audit_records(&text)).contains(&"authn_terminal"));

    let mut stream = lab.connect().await;
    send(&mut stream, &packet(AUTHEN, 1, FLAGGED, &body)).await;
    let (head, reply_body) = reply(&mut stream).await;
    assert_eq!((head[3], status(AUTHEN, &reply_body)), (FLAGGED, 0x01));
}

// ==================== Legacy listener ====================

struct LegacyLab {
    address: SocketAddr,
    server: JoinHandle<anyhow::Result<()>>,
}

impl Drop for LegacyLab {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl LegacyLab {
    /// `source` is the address that owns the per-NAD secret, if there is one.
    fn start(source: Option<IpAddr>, shared: Option<&[u8]>) -> Self {
        Self::start_with(auth_context(), source, shared)
    }

    fn start_with(
        mut auth_ctx: AuthContext,
        source: Option<IpAddr>,
        shared: Option<&[u8]>,
    ) -> Self {
        let address = free_address();
        auth_ctx.secret = shared.map(|secret| Arc::new(secret.to_vec().into()));
        let secrets: HashMap<_, _> = source
            .map(|ip| (ip, Arc::new(LEGACY_SECRET.to_vec().into())))
            .into_iter()
            .collect();
        let server = tokio::spawn(serve_legacy(
            address,
            auth_ctx,
            test_connection_config(),
            Arc::new(secrets),
            Arc::new(HashMap::<IpAddr, NadIdentity>::new()),
            None,
            Arc::new(SessionRegistry::new()),
        ));
        Self { address, server }
    }

    async fn connect(&self) -> TcpStream {
        connect_tcp(self.address).await
    }
}

/// All bytes up to the close. The server closes with unread input here, so a
/// reset is as good as an EOF; a connection that stays open fails.
async fn bytes_until_close(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let read = timeout(WAIT, stream.read_to_end(&mut bytes))
        .await
        .expect("server did not close");
    if let Err(err) = read {
        assert_eq!(err.kind(), ErrorKind::ConnectionReset);
    }
    bytes
}

/// Send bytes that the server may refuse to take.
async fn send_refused(stream: &mut TcpStream, bytes: &[u8]) {
    if let Err(err) = stream.write_all(bytes).await {
        let refused = [ErrorKind::BrokenPipe, ErrorKind::ConnectionReset];
        assert!(refused.contains(&err.kind()), "{err}");
    }
}

/// An obfuscated PAP login; returns the reply status.
async fn legacy_login(stream: &mut TcpStream, flags: u8) -> u8 {
    legacy_login_with(stream, flags, &PASSWORD).await.status
}

async fn legacy_login_with(stream: &mut TcpStream, flags: u8, password: &str) -> AuthenReply {
    let mut start = AuthenStart::builder(42, AUTHEN_ACTION_LOGIN, 0, AUTHEN_TYPE_PAP, 1)
        .with_user(USER.as_bytes().to_vec(), USER.to_owned())
        .with_data(password.as_bytes().to_vec());
    start.header.flags = flags;
    write_authen_start(stream, &start, LEGACY_SECRET)
        .await
        .unwrap();
    let transport = Transport::Legacy {
        secret: LEGACY_SECRET,
    };
    let read = timeout(WAIT, read_authen_reply(stream, transport));
    read.await.unwrap().unwrap().unwrap()
}

/// A policy may set its messages to the empty string. Logins must then still get
/// a reply, whatever the result is.
#[tokio::test]
async fn legacy_login_works_with_empty_policy_messages() {
    let policy = r#"{"default_allow": false, "rules": [],
        "ascii_messages": {"success": "", "failure": "", "abort": ""}}"#;
    let engine = PolicyEngine::from_json_str(policy, None::<&Path>).unwrap();
    let mut context = auth_context();
    context.policy = Arc::new(RwLock::new(engine));
    let lab = LegacyLab::start_with(context, Some(Ipv4Addr::LOCALHOST.into()), None);

    let wrong = uuid::Uuid::new_v4().simple().to_string();
    for (password, expected) in [(PASSWORD.as_str(), 0x01), (wrong.as_str(), 0x02)] {
        let mut stream = lab.connect().await;
        let reply = legacy_login_with(&mut stream, 0, password).await;
        assert_eq!((reply.status, reply.server_msg.as_str()), (expected, ""));
    }
}

/// RFC 8907 §8.3: a text task_id is served, and its reuse is noticed, on one
/// connection to the real listener.
#[tokio::test]
async fn tls_accounting_tracks_a_text_task_id() {
    let lab = TlsLab::start(auth_context());
    let login = packet(AUTHEN, 1, FLAGGED | SINGLE, &authen_start(2, &PASSWORD));
    let mut stream = lab.connect().await;
    send(&mut stream, &login).await;
    assert_eq!(status(AUTHEN, &reply(&mut stream).await.1), 0x01);

    // START, reused START, STOP, START: SUCCESS is 1 and ERROR is 2.
    for (acct_flag, expected) in [(2, 1), (2, 2), (4, 1), (2, 1)] {
        let mut body = vec![acct_flag, 6, 1, 2, 1];
        body.extend(user_and_args(&["task_id=e2e-42", "service=shell"]));
        send(&mut stream, &packet(ACCT, 1, FLAGGED | SINGLE, &body)).await;
        let (_, reply_body) = reply(&mut stream).await;
        assert_eq!(status(ACCT, &reply_body), expected);
    }
}

/// T7: a set flag closes the legacy connection without a reply, for every type,
/// and also after a good single-connect session.
#[tokio::test]
async fn legacy_flag_is_refused_without_a_reply() {
    let lab = LegacyLab::start(Some(Ipv4Addr::LOCALHOST.into()), None);
    assert_eq!(legacy_login(&mut lab.connect().await, 0).await, 0x01);

    for (packet_type, body, ..) in requests() {
        for flags in [FLAGGED, FLAGGED | SINGLE] {
            let mut stream = lab.connect().await;
            send_refused(&mut stream, &packet(packet_type, 1, flags, &body)).await;
            assert!(bytes_until_close(&mut stream).await.is_empty());
        }
    }

    let mut stream = lab.connect().await;
    assert_eq!(legacy_login(&mut stream, SINGLE).await, 0x01);
    let flagged = packet(AUTHOR, 1, FLAGGED | SINGLE, &author_request());
    send_refused(&mut stream, &flagged).await;
    assert!(bytes_until_close(&mut stream).await.is_empty());
}

/// T7: a clear body never logs in, also when the flag does not announce it.
#[tokio::test]
async fn legacy_clear_body_without_the_flag_is_not_served() {
    let lab = LegacyLab::start(Some(Ipv4Addr::LOCALHOST.into()), None);
    let mut stream = lab.connect().await;
    let clear = packet(AUTHEN, 1, 0, &authen_start(2, &PASSWORD));
    send_refused(&mut stream, &clear).await;
    assert!(bytes_until_close(&mut stream).await.is_empty());
}

/// T7: without a secret for the source there is no service, and above all none
/// by the rules of the TLS listener.
#[tokio::test]
async fn legacy_without_a_secret_never_gets_tls_rules() {
    let other: IpAddr = "192.0.2.10".parse().unwrap();
    let nothing = LegacyLab::start(None, None);
    let other_nad = LegacyLab::start(Some(other), Some(LEGACY_SECRET));
    for lab in [nothing, other_nad] {
        for (packet_type, body, ..) in requests() {
            for flags in [0, FLAGGED] {
                let mut stream = lab.connect().await;
                send_refused(&mut stream, &packet(packet_type, 1, flags, &body)).await;
                assert!(bytes_until_close(&mut stream).await.is_empty());
            }
        }
    }
    // Control: with the shared secret alone the same source is served.
    let shared = LegacyLab::start(None, Some(LEGACY_SECRET));
    assert_eq!(legacy_login(&mut shared.connect().await, 0).await, 0x01);
}
