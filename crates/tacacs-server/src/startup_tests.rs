// SPDX-License-Identifier: Apache-2.0
//! The start of the server with the JIT lease store: its checks, and the listeners
//! that the functions of `main.rs` build, over real sockets.

use crate::config::Args;
use crate::jit_lease::NadIdentity;
use crate::jit_lease_store::JitLeaseStore;
use crate::jit_lease_store::tests::{
    STATIC_PASSWORD, legacy_pap, test_auth_context, test_input, test_issuer, test_store,
    write_signed_cert,
};
use crate::nad_reconciler::{NadSecret, ReconciliationState, RuntimeNadRegistry};
use crate::nad_store::{CreateNadInput, CreateNadOutcome, NadAuthentication, NadRecord, NadStore};
use crate::server::ConnLimiter;
use crate::session_registry::SessionRegistry;
use crate::{
    AppState, build_app_state, build_jit_legacy_config, parse_jit_legacy_nads,
    resolve_jit_managed_nads, setup_jit_lease_store, setup_legacy_listener, setup_runtime_nads,
    setup_tls_listener, validate_jit_prerequisites,
};
use clap::Parser;
use rcgen::ExtendedKeyUsagePurpose;
use sqlx::PgPool;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use usg_tacacs_client_tls::{AuthenResult, TacacsClient, TlsClientConfig};
use usg_tacacs_config::{ServerConfiguration, ServerRole};
use usg_tacacs_proto::{AUTHEN_STATUS_FAIL, AUTHEN_STATUS_PASS};
use uuid::Uuid;

/// The user of `test_input` and of the static account in `test_auth_context`.
const USER: &str = "alex.q.example1.mil";

fn nad_store(pool: &PgPool) -> Arc<NadStore> {
    Arc::new(NadStore::new(pool.clone(), Arc::new(vec![0x42; 32])).unwrap())
}

async fn create_nad(
    store: &NadStore,
    name: &str,
    source: Ipv4Addr,
    authentication: NadAuthentication,
) -> NadRecord {
    let created = store
        .create(CreateNadInput {
            name: name.to_owned(),
            description: None,
            source_address: source.into(),
            authentication,
            actor: "CN=test".to_owned(),
            correlation_id: Uuid::new_v4(),
            idempotency_key: format!("nad-{}", Uuid::new_v4().simple()),
        })
        .await
        .unwrap();
    match created {
        CreateNadOutcome::Created(record) => record,
        CreateNadOutcome::Replay(_) => panic!("first request must create"),
    }
}

fn app_state(leases: JitLeaseStore, registry: Option<Arc<RuntimeNadRegistry>>) -> AppState {
    let context = test_auth_context(leases);
    AppState {
        shared_policy: context.policy,
        shared_secret: None,
        credentials: context.credentials,
        ldap_config: None,
        icam_config: None,
        device_flow_config: None,
        username_limiter: context.username_limiter,
        ip_limiter: context.ip_limiter,
        audit_hmac_key: None,
        jit_lease_store: context.jit_lease_store,
        nad_store: None,
        runtime_nads: registry,
        jit_managed_nads: context.jit_managed_nads,
        jit_legacy_nads: Arc::default(),
        legacy_nad_secrets: Arc::default(),
        conn_limiter: ConnLimiter::new(10),
        session_registry: Arc::new(SessionRegistry::new()),
        est_provider: None,
        est_config: None,
        policy_path: PathBuf::new(),
        declarative_config: None,
    }
}

fn free_address() -> SocketAddr {
    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    reservation.local_addr().unwrap()
}

/// The listeners of one server; they stop with the test.
#[derive(Default)]
struct Listeners(Vec<JoinHandle<()>>);

impl Drop for Listeners {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

/// The TLS listener as `setup_tls_listener` builds it, and the CA of its clients.
struct TlsLab {
    directory: TempDir,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    ca: PathBuf,
    address: SocketAddr,
    _listeners: Listeners,
}

impl TlsLab {
    async fn start(state: &AppState) -> Self {
        Self::start_with(state, &[]).await
    }

    /// `options` are further command-line options, such as the allowlists.
    async fn start_with(state: &AppState, options: &[String]) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let directory = TempDir::new().unwrap();
        let (issuer, ca) = test_issuer(&directory);
        let usage = ExtendedKeyUsagePurpose::ServerAuth;
        let (cert, key) = write_signed_cert(&directory, "server", "localhost", &issuer, usage);
        let address = free_address();
        let mut command = vec![
            "usg-tacacs".to_owned(),
            format!("--listen-tls={address}"),
            format!("--tls-cert={}", cert.display()),
            format!("--tls-key={}", key.display()),
            format!("--client-ca={}", ca.display()),
        ];
        command.extend_from_slice(options);
        let args = Args::try_parse_from(command).unwrap();
        let mut listeners = Listeners::default();
        setup_tls_listener(&args, state, &mut listeners.0)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        Self {
            directory,
            issuer,
            ca,
            address,
            _listeners: listeners,
        }
    }

    /// A PAP login with a new certificate for `name`; `None` if the server closes the
    /// connection without a reply.
    async fn login(&self, name: &str, password: &str) -> Option<bool> {
        let usage = ExtendedKeyUsagePurpose::ClientAuth;
        let (cert, key) = write_signed_cert(&self.directory, name, name, &self.issuer, usage);
        let config = TlsClientConfig::builder()
            .with_server_ca(&self.ca)
            .and_then(|config| config.with_client_cert(&cert, &key))
            .and_then(|config| config.build())
            .unwrap();
        let attempt = async {
            let address = self.address.to_string();
            let mut client = TacacsClient::connect(&address, "localhost", config)
                .await
                .ok()?;
            client.authenticate_pap(USER, password).await.ok()
        };
        let result = timeout(Duration::from_secs(4), attempt).await;
        let reply = result.expect("neither a reply nor a close")?;
        Some(matches!(reply, AuthenResult::Pass { .. }))
    }
}

fn static_password() -> &'static str {
    std::str::from_utf8(STATIC_PASSWORD).unwrap()
}

fn tls(certificate: &str) -> NadAuthentication {
    NadAuthentication::Tls {
        certificate_identities: vec![certificate.to_owned()],
    }
}

/// Create a lease for one NAD; returns its password.
async fn create_lease(leases: &JitLeaseStore, nad: &str) -> String {
    let password = Uuid::new_v4().simple().to_string();
    let mut input = test_input(&Uuid::new_v4().simple().to_string(), 0);
    input.nad_identity = NadIdentity::parse(nad).unwrap();
    input.password = zeroize::Zeroizing::new(password.clone().into_bytes());
    leases.create(input).await.unwrap();
    password
}

/// A TLS NAD is known for as long as its record is active, and no longer.
#[sqlx::test]
async fn jit_e2e_tls_nad_is_refused_once_its_record_is_not_active(pool: PgPool) {
    const DELETED: &str = "router-c.example.mil";
    const CONFLICT: &str = "router-d.example.mil";
    const ACTIVE: &str = "router-e.example.mil";
    let static_password = static_password();

    let nads = nad_store(&pool);
    let source = |host| Ipv4Addr::new(192, 0, 2, host);
    let deleted = create_nad(&nads, DELETED, source(10), tls(DELETED)).await;
    let conflict = create_nad(&nads, CONFLICT, source(11), tls(CONFLICT)).await;
    create_nad(&nads, ACTIVE, source(12), tls(ACTIVE)).await;

    let leases = test_store(pool);
    let lease_password = create_lease(&leases, ACTIVE).await;

    let registry = setup_runtime_nads(&Some(nads.clone()), None, &Arc::default(), &Arc::default())
        .await
        .unwrap()
        .unwrap();
    let lab = TlsLab::start(&app_state(leases, Some(registry.clone()))).await;
    for name in [DELETED, CONFLICT, ACTIVE] {
        assert_eq!(lab.login(name, static_password).await, Some(false));
    }
    assert_eq!(lab.login(ACTIVE, &lease_password).await, Some(true));

    let version = deleted.resource_version;
    nads.delete(deleted.nad_id, version, "CN=test", Uuid::new_v4())
        .await
        .unwrap();
    create_nad(&nads, "router-f.example.mil", source(13), tls(CONFLICT)).await;
    let snapshot = registry.refresh().await.unwrap();
    let state = snapshot.statuses[&conflict.nad_id].state;
    assert_eq!(state, ReconciliationState::Conflict);

    for name in [DELETED, CONFLICT] {
        assert_eq!(lab.login(name, static_password).await, None, "{name}");
    }
    assert_eq!(lab.login(ACTIVE, static_password).await, Some(false));
    assert_eq!(lab.login(ACTIVE, &lease_password).await, Some(true));
}

/// An allowlist does not make an unmanaged device of a NAD whose record is in conflict.
/// It still admits a certificate that no record claims.
#[sqlx::test]
async fn jit_e2e_allowlisted_tls_nad_is_refused_while_its_record_is_in_conflict(pool: PgPool) {
    const BY_CN: &str = "router-c.example.mil";
    const BY_SAN: &str = "router-d.example.mil";
    const UNCLAIMED: &str = "router-e.example.mil";
    /// Also in `jit_managed_nads` of `test_auth_context`.
    const MANAGED: &str = "router-a.example.mil";
    let nads = nad_store(&pool);
    let mut records = Vec::new();
    for (host, name) in [(10, BY_CN), (11, BY_SAN), (12, MANAGED)] {
        let source = Ipv4Addr::new(192, 0, 2, host);
        records.push(create_nad(&nads, name, source, tls(name)).await);
    }
    let registry = setup_runtime_nads(&Some(nads.clone()), None, &Arc::default(), &Arc::default())
        .await
        .unwrap()
        .unwrap();
    let options = [
        format!("--tls-allowed-client-cn={BY_CN}"),
        format!("--tls-allowed-client-san={BY_SAN}"),
        format!("--tls-allowed-client-san={MANAGED}"),
        format!("--tls-allowed-client-san={UNCLAIMED}"),
    ];
    let state = app_state(test_store(pool), Some(registry.clone()));
    let lab = TlsLab::start_with(&state, &options).await;
    for name in [BY_CN, BY_SAN, MANAGED] {
        let login = lab.login(name, static_password()).await;
        assert_eq!(login, Some(false), "{name}");
    }

    for (host, name) in [(20, BY_CN), (21, BY_SAN), (22, MANAGED)] {
        let source = Ipv4Addr::new(192, 0, 2, host);
        let second = format!("second-{host}.example.mil");
        records.push(create_nad(&nads, &second, source, tls(name)).await);
    }
    registry.refresh().await.unwrap();
    for name in [BY_CN, BY_SAN, MANAGED] {
        assert_eq!(lab.login(name, static_password()).await, None, "{name}");
    }
    let unclaimed = lab.login(UNCLAIMED, static_password()).await;
    assert_eq!(unclaimed, Some(true));

    // Without any record, the allowlist is the decision of the operator again.
    for record in records {
        let version = record.resource_version;
        nads.delete(record.nad_id, version, "CN=test", Uuid::new_v4())
            .await
            .unwrap();
    }
    registry.refresh().await.unwrap();
    for name in [BY_CN, BY_SAN] {
        let login = lab.login(name, static_password()).await;
        assert_eq!(login, Some(true), "{name}");
    }
}

/// An API NAD that claims the certificate of a YAML NAD does not lock it out.
#[sqlx::test]
async fn jit_e2e_yaml_tls_nad_stays_managed_when_an_api_nad_claims_its_certificate(pool: PgPool) {
    const YAML: &str = "tls-nad-001";
    const CERTIFICATE: &str = "tls-nad-001.example.mil";
    let mut config = configuration(ServerRole::Tls);
    config.spec.nads.retain(|nad| nad.name == YAML);
    assert_eq!(config.spec.nads.len(), 1);
    let nads = nad_store(&pool);
    let source = Ipv4Addr::new(192, 0, 2, 20);
    let claim = create_nad(&nads, "second.example.mil", source, tls(CERTIFICATE)).await;
    let leases = test_store(pool);
    let lease_password = create_lease(&leases, YAML).await;
    let (secrets, identities) = Default::default();
    let registry = setup_runtime_nads(&Some(nads), Some(&config), &secrets, &identities)
        .await
        .unwrap()
        .unwrap();
    let snapshot = registry.snapshot();
    let state = snapshot.statuses[&claim.nad_id].state;
    assert_eq!(state, ReconciliationState::Conflict);
    assert!(snapshot.inactive_certificates.contains(CERTIFICATE));

    // `apply_declarative_config` puts the YAML certificates into this list.
    let options = [format!("--tls-allowed-client-cn={CERTIFICATE}")];
    let lab = TlsLab::start_with(&app_state(leases, Some(registry)), &options).await;
    let static_login = lab.login(CERTIFICATE, static_password()).await;
    assert_eq!(static_login, Some(false));
    assert_eq!(lab.login(CERTIFICATE, &lease_password).await, Some(true));
}

/// YAML that lists TLS NADs only is complete in every role. An empty value of the
/// environment variable is still an error.
#[test]
fn startup_accepts_yaml_without_a_legacy_nad() {
    for role in [ServerRole::Management, ServerRole::Legacy, ServerRole::Tls] {
        let mut config = configuration(role);
        config.spec.nads.retain(|nad| {
            matches!(
                nad.authentication,
                usg_tacacs_config::NadAuthentication::Tls { .. }
            )
        });
        let managed = resolve_jit_managed_nads(true, Some(&config)).unwrap();
        assert_eq!(managed.len(), 1);
        let (secrets, identities) =
            build_jit_legacy_config(&[], true, &managed, Some(&config)).unwrap();
        assert!(secrets.is_empty() && identities.is_empty(), "{role:?}");
        assert!(parse_jit_legacy_nads("", &managed, &secrets).is_err());
    }
}

/// Without `spec.jit` no YAML configuration starts, whatever NADs it lists: they would
/// be ordinary devices, without leases.
#[tokio::test]
async fn startup_refuses_yaml_without_the_jit_store() {
    use usg_tacacs_config::NadAuthentication::{Legacy, Tls};
    let refusal = async |config: ServerConfiguration| {
        let mut args = api_args(config.spec.role == ServerRole::Management);
        args.config = Some("server.yaml".into());
        let result = build_app_state(&args, Some(Arc::new(config))).await;
        result.err().map(|error| error.to_string())
    };
    for role in [ServerRole::Management, ServerRole::Legacy, ServerRole::Tls] {
        let mut config = configuration(role);
        config.spec.jit = None;
        let mut tls_only = config.clone();
        tls_only
            .spec
            .nads
            .retain(|nad| matches!(nad.authentication, Tls { .. }));
        let mut legacy_only = config.clone();
        legacy_only
            .spec
            .nads
            .retain(|nad| matches!(nad.authentication, Legacy { .. }));
        assert_eq!(
            (tls_only.spec.nads.len(), legacy_only.spec.nads.len()),
            (1, 1)
        );
        let mut empty = config.clone();
        empty.spec.nads.clear();
        for config in [tls_only, legacy_only, empty] {
            let nads = config.spec.nads.len();
            let error = refusal(config).await.expect("the server starts");
            assert!(error.contains("set spec.jit"), "{role:?}, {nads}: {error}");
        }
    }
}

/// A legacy NAD of the YAML file keeps its checks: it is mapped to its identity, needs
/// a secret of its own, and needs the JIT lease store.
#[test]
fn startup_maps_the_legacy_nads_of_the_yaml_file() {
    let config = configuration(ServerRole::Legacy);
    let nad = config.spec.nads.iter().find(|nad| {
        matches!(
            nad.authentication,
            usg_tacacs_config::NadAuthentication::Legacy { .. }
        )
    });
    let nad = nad.expect("the example has a legacy NAD");
    let managed = resolve_jit_managed_nads(true, Some(&config)).unwrap();
    let secrets = [(nad.source_address, "yaml-nad-secret".to_owned())];
    let build =
        |secrets, enabled| build_jit_legacy_config(secrets, enabled, &managed, Some(&config));

    let (_, identities) = build(&secrets, true).unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[&nad.source_address].as_str(), nad.name);
    let error = build(&[], true).unwrap_err().to_string();
    assert!(error.contains("per-NAD TACACS secret"), "{error}");
    let error = build(&secrets, false).unwrap_err().to_string();
    assert!(error.contains("requires the JIT lease store"), "{error}");
}

/// The server ends the connection of a source without a secret at once, before it
/// sends anything. Silence is not a refusal.
async fn assert_closed_at_once(address: SocketAddr) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let read = timeout(Duration::from_secs(1), stream.read(&mut [0; 1])).await;
    let read = read.expect("the connection stays open");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
}

fn legacy_args(address: SocketAddr) -> Args {
    Args::try_parse_from([
        "usg-tacacs".to_owned(),
        format!("--listen-legacy={address}"),
    ])
    .unwrap()
}

/// The listener starts without a NAD, refuses every source, and serves the first NAD
/// without a restart.
#[sqlx::test]
async fn jit_e2e_legacy_listener_starts_without_an_active_nad(pool: PgPool) {
    const SECRET: &[u8] = b"router-a-unique-shared-secret";
    let directory = TempDir::new().unwrap();
    let secret_path = directory.path().join("router-a");
    std::fs::write(&secret_path, SECRET).unwrap();
    let nads = nad_store(&pool);
    let leases = test_store(pool);
    let input = test_input("legacy-start-e2e-01", 0x42);
    leases.create(input).await.unwrap();
    let root = directory.path().to_path_buf();
    let registry = RuntimeNadRegistry::initialize(nads.clone(), vec![], vec![], root)
        .await
        .unwrap();
    let registry = Arc::new(registry);

    let address = free_address();
    let mut listeners = Listeners::default();
    let state = app_state(leases, Some(registry.clone()));
    setup_legacy_listener(&legacy_args(address), &state, &mut listeners.0).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let login = |password| legacy_pap(address, Ipv4Addr::LOCALHOST, SECRET, password);
    assert_closed_at_once(address).await;
    assert_eq!(login(STATIC_PASSWORD).await, None);
    assert_eq!(login(&[0x42; 32]).await, None);

    let authentication = NadAuthentication::Legacy {
        secret_ref: secret_path.display().to_string(),
    };
    let name = "router-a.example.mil";
    create_nad(&nads, name, Ipv4Addr::LOCALHOST, authentication).await;
    registry.refresh().await.unwrap();
    assert_eq!(login(&[0x42; 32]).await, Some(AUTHEN_STATUS_PASS));
    assert_eq!(login(STATIC_PASSWORD).await, Some(AUTHEN_STATUS_FAIL));
}

/// Without a registry nothing could ever add a secret, so the start fails.
#[tokio::test]
async fn legacy_listener_without_a_registry_requires_a_secret() {
    let pool = PgPool::connect_lazy("postgres://127.0.0.1:1/unused").unwrap();
    let mut listeners = Listeners::default();
    let args = legacy_args(free_address());
    let mut state = app_state(test_store(pool), None);
    let error = setup_legacy_listener(&args, &state, &mut listeners.0).unwrap_err();
    assert!(error.to_string().contains("requires a shared secret"));
    assert!(listeners.0.is_empty());

    state.shared_secret = Some(Arc::new(NadSecret::from(b"shared-secret".to_vec())));
    setup_legacy_listener(&args, &state, &mut listeners.0).unwrap();
    assert_eq!(listeners.0.len(), 1);
}

/// Command-line NADs reach the registry with their secret and their identity.
#[sqlx::test]
async fn postgres_startup_passes_cli_nads_to_the_registry(pool: PgPool) {
    let managed: IpAddr = "192.0.2.10".parse().unwrap();
    let unmanaged: IpAddr = "192.0.2.11".parse().unwrap();
    let secret = |text: &str| Arc::new(NadSecret::from(text.as_bytes().to_vec()));
    let secrets = Arc::new(HashMap::from([
        (managed, secret("managed-nad-secret")),
        (unmanaged, secret("unmanaged-nad-secret")),
    ]));
    let identity = NadIdentity::parse("router-a.example.mil").unwrap();
    let identities = Arc::new(HashMap::from([(managed, identity)]));
    let registry = setup_runtime_nads(&Some(nad_store(&pool)), None, &secrets, &identities)
        .await
        .unwrap()
        .unwrap();
    let snapshot = registry.snapshot();
    assert_eq!(snapshot.legacy_secrets, secrets);
    assert_eq!(snapshot.legacy_identities, identities);
}

/// The shipped example with another role. Its secret files do not exist.
fn configuration(role: ServerRole) -> ServerConfiguration {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/config/server.example.yaml"
    );
    let mut config = ServerConfiguration::from_path(Path::new(path)).unwrap();
    config.spec.role = role;
    if role != ServerRole::Management {
        config.spec.management = None;
    }
    config
}

fn api_args(complete: bool) -> Args {
    let mut args = Args::try_parse_from(["usg-tacacs"]).unwrap();
    args.secret = None;
    args.api_enabled = complete;
    if complete {
        args.api_tls_cert = Some("/c".into());
        args.api_tls_key = Some("/k".into());
        args.api_client_ca = Some("/ca".into());
    }
    args
}

/// Which roles need the management API; `None` is a server without YAML.
#[test]
fn jit_store_requires_the_management_api_where_leases_are_issued() {
    for (role, required) in [
        (None, true),
        (Some(ServerRole::Management), true),
        (Some(ServerRole::Legacy), false),
        (Some(ServerRole::Tls), false),
    ] {
        let without_api = validate_jit_prerequisites(&api_args(false), role);
        assert_eq!(without_api.is_err(), required, "{role:?}");
        validate_jit_prerequisites(&api_args(true), role).unwrap();
        for part in 0..3 {
            let mut args = api_args(true);
            let paths = [
                &mut args.api_tls_cert,
                &mut args.api_tls_key,
                &mut args.api_client_ca,
            ];
            *paths.into_iter().nth(part).unwrap() = None;
            let incomplete = validate_jit_prerequisites(&args, role);
            assert_eq!(incomplete.is_err(), required, "{role:?} part {part}");
        }
        let mut args = api_args(true);
        args.secret = Some("one-secret-for-all-nads".to_owned());
        let error = validate_jit_prerequisites(&args, role).unwrap_err();
        assert!(error.to_string().contains("shared secret"), "{role:?}");
    }
}

/// The start itself applies the checks, and applies them before it reads a secret.
#[tokio::test]
async fn startup_refuses_a_shared_secret_with_the_jit_store_in_every_role() {
    for role in [ServerRole::Management, ServerRole::Legacy, ServerRole::Tls] {
        let config = configuration(role);
        let mut args = api_args(role == ServerRole::Management);
        let start = async |args: &Args| {
            let result = setup_jit_lease_store(args, Some(&config)).await;
            result.err().expect("no store can be reached").to_string()
        };
        // The next step after the checks.
        let error = start(&args).await;
        assert!(error.contains("store password"), "{role:?}: {error}");
        args.secret = Some("one-secret-for-all-nads".to_owned());
        let error = start(&args).await;
        assert!(error.contains("shared secret"), "{role:?}: {error}");
    }
}

/// The role of the YAML file reaches the check: management does not start without its API.
#[tokio::test]
async fn startup_requires_the_api_in_the_management_role() {
    let config = configuration(ServerRole::Management);
    let result = setup_jit_lease_store(&api_args(false), Some(&config)).await;
    let error = result.err().expect("the API is missing").to_string();
    assert!(error.contains("Management API"), "{error}");
}
