// SPDX-License-Identifier: Apache-2.0
//! Fail-closed reconciliation of YAML-owned and API-owned NAD desired state.
//!
//! # NIST SP 800-53 Rev. 5 Security Controls
//!
//! **Control Implementation Matrix**
//!
//! This module implements controls documented in
//! [NIST-CONTROLS-MAPPING.md](../../../docs/NIST-CONTROLS-MAPPING.md).
//!
//! | Control | Family | Status | Validated | Primary Functions |
//! |---------|--------|--------|-----------|-------------------|
//! | IA-3 | Identification and Authentication | Implemented | 2026-12-28 | [`NadReconciler::reconcile`] |
//! | IA-5 | Identification and Authentication | Implemented | 2026-12-28 | [`NadSecret`] |
//!
//! <details>
//! <summary><b>Validation Metadata (JSON)</b></summary>
//!
//! ```json
//! {
//!   "nist_framework": "NIST SP 800-53 Rev. 5",
//!   "software_version": "0.83.0",
//!   "last_validation": "2026-12-28",
//!   "control_families": ["IA"],
//!   "total_controls": 2,
//!   "file_path": "crates/tacacs-server/src/nad_reconciler.rs"
//! }
//! ```
//!
//! </details>

use crate::jit_lease::NadIdentity;
use crate::nad_store::{
    NadAuthentication as ApiAuthentication, NadRecord, NadStore, NadStoreError,
};
use crate::server::normalize_ip;
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use usg_tacacs_config::{Nad, NadAuthentication as YamlAuthentication};
use usg_tacacs_proto::MIN_SECRET_LEN;
use uuid::Uuid;
use zeroize::Zeroizing;

/// A TACACS+ secret of the legacy listener. Share it with `Arc`: it has no `Clone`,
/// so that no second copy of the bytes comes into being unnoticed.
///
/// # NIST Controls
///
/// | Control | Name | Implementation |
/// |---------|------|----------------|
/// | IA-5 | Authenticator Management | Zeroized on drop, redacted in `Debug` output |
pub struct NadSecret(Zeroizing<Vec<u8>>);

impl NadSecret {
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl From<Vec<u8>> for NadSecret {
    fn from(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

impl PartialEq for NadSecret {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice().ct_eq(other.as_slice()).into()
    }
}

impl Eq for NadSecret {}

impl fmt::Debug for NadSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NadSecret([REDACTED])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ReconciliationState {
    Active,
    Conflict,
    SecretUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NadReconciliationStatus {
    pub nad_id: Uuid,
    pub resource_version: i64,
    pub state: ReconciliationState,
    pub reason: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub struct RuntimeNadSnapshot {
    pub legacy_secrets: Arc<HashMap<IpAddr, Arc<NadSecret>>>,
    pub legacy_identities: Arc<HashMap<IpAddr, NadIdentity>>,
    pub tls_identities: Arc<HashMap<String, NadIdentity>>,
    /// Certificate identities that an API NAD which is not active claims. One of them
    /// can also be in `tls_identities`, when a YAML NAD owns it.
    pub inactive_certificates: Arc<HashSet<String>>,
    pub statuses: Arc<HashMap<Uuid, NadReconciliationStatus>>,
    pub reconciled_at: time::OffsetDateTime,
}

/// A legacy NAD from the command line or the environment, for a server without YAML.
#[derive(Debug, Clone)]
pub struct CliNad {
    pub source_address: IpAddr,
    pub secret: Arc<NadSecret>,
    /// `None` for a NAD that is not JIT-managed.
    pub identity: Option<NadIdentity>,
}

#[derive(Debug, Clone)]
pub struct NadReconciler {
    secret_root: PathBuf,
}

pub struct RuntimeNadRegistry {
    store: Arc<NadStore>,
    yaml: Arc<Vec<Nad>>,
    cli: Arc<Vec<CliNad>>,
    reconciler: NadReconciler,
    current: ArcSwap<RuntimeNadSnapshot>,
}

#[derive(Default)]
struct SnapshotBuilder {
    names: HashSet<String>,
    addresses: HashSet<IpAddr>,
    /// Addresses of CLI NADs without a JIT identity.
    unmanaged_addresses: HashSet<IpAddr>,
    certificate_identities: HashSet<String>,
    api_certificate_conflicts: HashSet<String>,
    inactive_certificates: HashSet<String>,
    legacy_secrets: HashMap<IpAddr, Arc<NadSecret>>,
    legacy_identities: HashMap<IpAddr, NadIdentity>,
    tls_identities: HashMap<String, NadIdentity>,
    statuses: HashMap<Uuid, NadReconciliationStatus>,
}

impl NadReconciler {
    pub fn new(secret_root: PathBuf) -> Self {
        Self { secret_root }
    }

    pub fn reconcile(&self, yaml: &[Nad], cli: &[CliNad], api: &[NadRecord]) -> RuntimeNadSnapshot {
        let mut builder = SnapshotBuilder {
            api_certificate_conflicts: duplicate_api_certificates(api),
            ..SnapshotBuilder::default()
        };
        for nad in yaml {
            builder.add_yaml(nad);
        }
        for nad in cli {
            builder.add_cli(nad);
        }
        for nad in api {
            builder.add_api(nad, &self.secret_root);
        }
        builder.finish()
    }
}

impl RuntimeNadRegistry {
    pub async fn initialize(
        store: Arc<NadStore>,
        yaml: Vec<Nad>,
        cli: Vec<CliNad>,
        secret_root: PathBuf,
    ) -> Result<Self, NadStoreError> {
        let reconciler = NadReconciler::new(secret_root);
        let records = store.list().await?;
        let snapshot = reconciler.reconcile(&yaml, &cli, &records);
        observe_metrics(&snapshot);
        Ok(Self {
            store,
            yaml: Arc::new(yaml),
            cli: Arc::new(cli),
            reconciler,
            current: ArcSwap::from_pointee(snapshot),
        })
    }

    pub fn snapshot(&self) -> Arc<RuntimeNadSnapshot> {
        self.current.load_full()
    }

    pub async fn refresh(&self) -> Result<Arc<RuntimeNadSnapshot>, NadStoreError> {
        let records = match self.store.list().await {
            Ok(records) => records,
            Err(error) => {
                crate::metrics::metrics()
                    .nad_reconciliation_total
                    .with_label_values(&["failure"])
                    .inc();
                return Err(error);
            }
        };
        let snapshot = Arc::new(self.reconciler.reconcile(&self.yaml, &self.cli, &records));
        observe_metrics(&snapshot);
        self.current.store(snapshot.clone());
        Ok(snapshot)
    }
}

fn observe_metrics(snapshot: &RuntimeNadSnapshot) {
    let metrics = crate::metrics::metrics();
    metrics
        .nad_reconciliation_total
        .with_label_values(&["success"])
        .inc();
    for (label, state) in [
        ("active", ReconciliationState::Active),
        ("conflict", ReconciliationState::Conflict),
        ("secret_unavailable", ReconciliationState::SecretUnavailable),
    ] {
        let count = snapshot
            .statuses
            .values()
            .filter(|status| status.state == state)
            .count();
        metrics
            .nad_reconciliation_resources
            .with_label_values(&[label])
            .set(count as f64);
    }
    metrics
        .nad_reconciliation_timestamp
        .set(snapshot.reconciled_at.unix_timestamp() as f64);
}

impl SnapshotBuilder {
    fn add_yaml(&mut self, nad: &Nad) {
        let address = normalize_ip(nad.source_address);
        self.names.insert(nad.name.clone());
        self.addresses.insert(address);
        let Ok(identity) = NadIdentity::parse(&nad.name) else {
            return;
        };
        match &nad.authentication {
            YamlAuthentication::Legacy { secret_file } => {
                if let Ok(secret) = read_secret(secret_file) {
                    self.legacy_secrets.insert(address, Arc::new(secret));
                    self.legacy_identities.insert(address, identity);
                }
            }
            YamlAuthentication::Tls {
                certificate_identities,
            } => self.add_tls_identities(identity, certificate_identities),
        }
    }

    /// Bind the address of a command-line NAD to its secret and its JIT identity.
    ///
    /// # NIST Controls
    ///
    /// | Control | Name | Implementation |
    /// |---------|------|----------------|
    /// | IA-3 | Device Identification | One source address has one secret and at most one identity |
    fn add_cli(&mut self, nad: &CliNad) {
        let address = normalize_ip(nad.source_address);
        self.addresses.insert(address);
        self.legacy_secrets.insert(address, nad.secret.clone());
        if let Some(identity) = &nad.identity {
            self.names.insert(identity.as_str().to_owned());
            self.legacy_identities.insert(address, identity.clone());
        } else {
            self.unmanaged_addresses.insert(address);
        }
    }

    fn add_api(&mut self, nad: &NadRecord, secret_root: &Path) {
        let address = normalize_ip(nad.source_address);
        // Every API NAD is JIT-managed. The CLI entry would let it log in without its
        // identity, so neither of the two is active.
        if self.unmanaged_addresses.contains(&address) {
            self.legacy_secrets.remove(&address);
        }
        if self.names.contains(&nad.name) || self.addresses.contains(&address) {
            self.record_status(nad, ReconciliationState::Conflict, "yaml_or_api_conflict");
            return;
        }
        let Ok(identity) = NadIdentity::parse(&nad.name) else {
            self.record_status(nad, ReconciliationState::Conflict, "invalid_nad_identity");
            return;
        };
        if self.authentication_conflicts(&nad.authentication) {
            self.record_status(
                nad,
                ReconciliationState::Conflict,
                "certificate_identity_conflict",
            );
            return;
        }
        if !self.activate_api(nad, identity, address, secret_root) {
            return;
        }
        self.names.insert(nad.name.clone());
        self.addresses.insert(address);
        self.record_status(nad, ReconciliationState::Active, None);
    }

    fn authentication_conflicts(&self, authentication: &ApiAuthentication) -> bool {
        let ApiAuthentication::Tls {
            certificate_identities,
        } = authentication
        else {
            return false;
        };
        certificate_identities.iter().any(|value| {
            self.certificate_identities.contains(value)
                || self.api_certificate_conflicts.contains(value)
        })
    }

    fn activate_api(
        &mut self,
        nad: &NadRecord,
        identity: NadIdentity,
        address: IpAddr,
        secret_root: &Path,
    ) -> bool {
        match &nad.authentication {
            ApiAuthentication::Legacy { secret_ref } => {
                let Some(secret) = resolve_api_secret(secret_root, secret_ref) else {
                    self.record_status(
                        nad,
                        ReconciliationState::SecretUnavailable,
                        "secret_unavailable",
                    );
                    return false;
                };
                self.legacy_secrets.insert(address, Arc::new(secret));
                self.legacy_identities.insert(address, identity);
            }
            ApiAuthentication::Tls {
                certificate_identities,
            } => self.add_tls_identities(identity, certificate_identities),
        }
        true
    }

    fn add_tls_identities(&mut self, identity: NadIdentity, certificates: &[String]) {
        for certificate in certificates {
            self.certificate_identities.insert(certificate.clone());
            self.tls_identities
                .insert(certificate.clone(), identity.clone());
        }
    }

    /// Record the state of an API NAD, and what an inactive one claims.
    ///
    /// # NIST Controls
    ///
    /// | Control | Name | Implementation |
    /// |---------|------|----------------|
    /// | IA-3 | Device Identification | A certificate of an inactive NAD stays known as such |
    fn record_status(
        &mut self,
        nad: &NadRecord,
        state: ReconciliationState,
        reason: impl Into<Option<&'static str>>,
    ) {
        if state != ReconciliationState::Active
            && let ApiAuthentication::Tls {
                certificate_identities,
            } = &nad.authentication
        {
            let claimed = certificate_identities.iter().cloned();
            self.inactive_certificates.extend(claimed);
        }
        self.statuses.insert(
            nad.nad_id,
            NadReconciliationStatus {
                nad_id: nad.nad_id,
                resource_version: nad.resource_version,
                state,
                reason: reason.into(),
            },
        );
    }

    fn finish(self) -> RuntimeNadSnapshot {
        RuntimeNadSnapshot {
            legacy_secrets: Arc::new(self.legacy_secrets),
            legacy_identities: Arc::new(self.legacy_identities),
            tls_identities: Arc::new(self.tls_identities),
            inactive_certificates: Arc::new(self.inactive_certificates),
            statuses: Arc::new(self.statuses),
            reconciled_at: time::OffsetDateTime::now_utc(),
        }
    }
}

fn duplicate_api_certificates(records: &[NadRecord]) -> HashSet<String> {
    let mut seen = HashSet::new();
    let mut duplicates = HashSet::new();
    for record in records {
        let ApiAuthentication::Tls {
            certificate_identities,
        } = &record.authentication
        else {
            continue;
        };
        for identity in certificate_identities {
            if !seen.insert(identity.clone()) {
                duplicates.insert(identity.clone());
            }
        }
    }
    duplicates
}

fn resolve_api_secret(root: &Path, secret_ref: &str) -> Option<NadSecret> {
    let path = Path::new(secret_ref);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        || !path.starts_with(root)
    {
        return None;
    }
    let canonical_root = root.canonicalize().ok()?;
    let canonical_path = path.canonicalize().ok()?;
    if !canonical_path.starts_with(canonical_root) {
        return None;
    }
    read_secret(&canonical_path).ok()
}

fn read_secret(path: &Path) -> std::io::Result<NadSecret> {
    // Zeroized from here on, also when it is too short.
    let mut secret = Zeroizing::new(std::fs::read(path)?);
    while secret.last().is_some_and(u8::is_ascii_whitespace) {
        secret.pop();
    }
    if secret.len() < MIN_SECRET_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TACACS secret is too short",
        ));
    }
    Ok(NadSecret(secret))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;
    use time::OffsetDateTime;

    fn api_nad(name: &str, address: &str, authentication: ApiAuthentication) -> NadRecord {
        NadRecord {
            nad_id: Uuid::new_v4(),
            name: name.to_owned(),
            description: None,
            source_address: address.parse().unwrap(),
            authentication,
            ownership: "api".to_owned(),
            resource_version: 1,
            created_at: OffsetDateTime::UNIX_EPOCH,
            created_by: "test".to_owned(),
            updated_at: OffsetDateTime::UNIX_EPOCH,
            updated_by: "test".to_owned(),
            deleted_at: None,
            deleted_by: None,
        }
    }

    fn yaml_tls(name: &str, address: &str, certificate: &str) -> Nad {
        Nad {
            name: name.to_owned(),
            source_address: address.parse().unwrap(),
            description: None,
            authentication: YamlAuthentication::Tls {
                certificate_identities: vec![certificate.to_owned()],
            },
        }
    }

    #[test]
    fn yaml_baseline_wins_cross_source_conflicts() {
        let yaml = yaml_tls("oopl-an-001", "192.0.2.10", "yaml.example.mil");
        let api = api_nad(
            "oopl-an-001",
            "192.0.2.11",
            ApiAuthentication::Tls {
                certificate_identities: vec!["api.example.mil".to_owned()],
            },
        );
        let snapshot = NadReconciler::new(PathBuf::from("/run/secrets/nads")).reconcile(
            &[yaml],
            &[],
            std::slice::from_ref(&api),
        );
        assert_eq!(
            snapshot.statuses[&api.nad_id].state,
            ReconciliationState::Conflict
        );
        assert!(snapshot.tls_identities.contains_key("yaml.example.mil"));
        assert!(!snapshot.tls_identities.contains_key("api.example.mil"));
    }

    #[test]
    fn unresolved_and_escaping_secret_references_fail_closed() {
        let directory = TempDir::new().unwrap();
        let outside = directory.path().parent().unwrap().join("outside-secret");
        fs::write(&outside, "long-enough-secret").unwrap();
        let api = api_nad(
            "oopl-an-001",
            "192.0.2.10",
            ApiAuthentication::Legacy {
                secret_ref: outside.display().to_string(),
            },
        );
        let snapshot = NadReconciler::new(directory.path().to_path_buf()).reconcile(
            &[],
            &[],
            std::slice::from_ref(&api),
        );
        assert_eq!(
            snapshot.statuses[&api.nad_id].state,
            ReconciliationState::SecretUnavailable
        );
        assert!(snapshot.legacy_secrets.is_empty());
        fs::remove_file(outside).unwrap();
    }

    #[test]
    fn valid_api_secret_activates_legacy_nad() {
        let directory = TempDir::new().unwrap();
        let secret_path = directory.path().join("oopl-an-001");
        fs::write(&secret_path, "unique-shared-secret\n").unwrap();
        let api = api_nad(
            "oopl-an-001",
            "192.0.2.10",
            ApiAuthentication::Legacy {
                secret_ref: secret_path.display().to_string(),
            },
        );
        let snapshot = NadReconciler::new(directory.path().to_path_buf()).reconcile(
            &[],
            &[],
            std::slice::from_ref(&api),
        );
        assert_eq!(
            snapshot.statuses[&api.nad_id].state,
            ReconciliationState::Active
        );
        assert_eq!(
            snapshot.legacy_secrets[&api.source_address].as_slice(),
            b"unique-shared-secret"
        );
        assert_eq!(
            snapshot.legacy_identities[&api.source_address].as_str(),
            api.name
        );
    }

    #[test]
    fn certificate_identity_conflicts_fail_closed() {
        let yaml = yaml_tls("oopl-an-001", "192.0.2.10", "router.example.mil");
        let api = api_nad(
            "oopl-an-002",
            "192.0.2.11",
            ApiAuthentication::Tls {
                certificate_identities: vec!["router.example.mil".to_owned()],
            },
        );
        let snapshot = NadReconciler::new(PathBuf::from("/run/secrets/nads")).reconcile(
            &[yaml],
            &[],
            std::slice::from_ref(&api),
        );
        assert_eq!(
            snapshot.statuses[&api.nad_id].state,
            ReconciliationState::Conflict
        );
    }

    #[test]
    fn all_api_owners_of_duplicate_certificate_fail_closed() {
        let first = api_nad(
            "oopl-an-001",
            "192.0.2.10",
            ApiAuthentication::Tls {
                certificate_identities: vec!["router.example.mil".to_owned()],
            },
        );
        let second = api_nad(
            "oopl-an-002",
            "192.0.2.11",
            ApiAuthentication::Tls {
                certificate_identities: vec!["router.example.mil".to_owned()],
            },
        );
        let snapshot = NadReconciler::new(PathBuf::from("/run/secrets/nads")).reconcile(
            &[],
            &[],
            &[first.clone(), second.clone()],
        );
        assert_eq!(
            snapshot.statuses[&first.nad_id].state,
            ReconciliationState::Conflict
        );
        assert_eq!(
            snapshot.statuses[&second.nad_id].state,
            ReconciliationState::Conflict
        );
        assert!(!snapshot.tls_identities.contains_key("router.example.mil"));
        assert!(
            snapshot
                .inactive_certificates
                .contains("router.example.mil")
        );
    }

    fn cli_nad(address: &str, identity: Option<&str>) -> CliNad {
        CliNad {
            source_address: address.parse().unwrap(),
            secret: Arc::new(b"cli-shared-secret".to_vec().into()),
            identity: identity.map(|name| NadIdentity::parse(name).unwrap()),
        }
    }

    fn api_tls(name: &str, address: &str) -> NadRecord {
        let authentication = ApiAuthentication::Tls {
            certificate_identities: vec![format!("{name}.example.mil")],
        };
        api_nad(name, address, authentication)
    }

    #[test]
    fn cli_baseline_is_active_and_wins_conflicts() {
        let cli = [cli_nad("::ffff:192.0.2.10", Some("oopl-an-001"))];
        let same_name = api_tls("oopl-an-001", "192.0.2.11");
        let same_address = api_tls("oopl-an-002", "192.0.2.10");
        let snapshot = NadReconciler::new(PathBuf::from("/run/secrets/nads")).reconcile(
            &[],
            &cli,
            &[same_name.clone(), same_address.clone()],
        );
        let address: IpAddr = "192.0.2.10".parse().unwrap();
        assert_eq!(snapshot.legacy_secrets[&address], cli[0].secret);
        assert_eq!(snapshot.legacy_identities[&address].as_str(), "oopl-an-001");
        for api in [same_name, same_address] {
            assert_eq!(
                snapshot.statuses[&api.nad_id].state,
                ReconciliationState::Conflict
            );
        }
        assert!(snapshot.tls_identities.is_empty());
    }

    /// The reason for the conflict does not matter: each inactive NAD keeps its claim,
    /// and an active one has none.
    #[test]
    fn certificates_of_nads_in_name_or_address_conflict_are_inactive() {
        let cli = [cli_nad("192.0.2.10", Some("oopl-an-001"))];
        let api = [
            api_tls("oopl-an-001", "192.0.2.11"),
            api_tls("oopl-an-002", "192.0.2.10"),
            api_tls("oopl-an-003", "192.0.2.12"),
        ];
        let snapshot =
            NadReconciler::new(PathBuf::from("/run/secrets/nads")).reconcile(&[], &cli, &api);
        let inactive = ["oopl-an-001.example.mil", "oopl-an-002.example.mil"];
        assert_eq!(
            *snapshot.inactive_certificates,
            HashSet::from(inactive.map(str::to_owned))
        );
        assert!(
            snapshot
                .tls_identities
                .contains_key("oopl-an-003.example.mil")
        );
    }

    /// A managed NAD must not log in as the unmanaged device that shares its address.
    #[test]
    fn unmanaged_cli_nad_is_refused_when_a_managed_nad_claims_its_address() {
        let cli = [cli_nad("192.0.2.10", None), cli_nad("192.0.2.11", None)];
        let api = api_tls("oopl-an-001", "192.0.2.10");
        let snapshot = NadReconciler::new(PathBuf::from("/run/secrets/nads")).reconcile(
            &[],
            &cli,
            std::slice::from_ref(&api),
        );
        assert_eq!(
            snapshot.statuses[&api.nad_id].state,
            ReconciliationState::Conflict
        );
        assert!(!snapshot.legacy_secrets.contains_key(&cli[0].source_address));
        assert!(snapshot.legacy_secrets.contains_key(&cli[1].source_address));
        assert!(snapshot.legacy_identities.is_empty());
    }

    #[sqlx::test]
    async fn postgres_refresh_atomically_activates_api_nad(pool: sqlx::PgPool) {
        let directory = TempDir::new().unwrap();
        let secret_path = directory.path().join("oopl-an-001");
        fs::write(&secret_path, "unique-shared-secret").unwrap();
        let store = Arc::new(NadStore::new(pool, Arc::new(vec![0x42; 32])).unwrap());
        let registry = RuntimeNadRegistry::initialize(
            store.clone(),
            Vec::new(),
            Vec::new(),
            directory.path().to_path_buf(),
        )
        .await
        .unwrap();
        assert!(registry.snapshot().legacy_secrets.is_empty());
        let created = store
            .create(crate::nad_store::CreateNadInput {
                name: "oopl-an-001".to_owned(),
                description: None,
                source_address: "192.0.2.10".parse().unwrap(),
                authentication: ApiAuthentication::Legacy {
                    secret_ref: secret_path.display().to_string(),
                },
                actor: "CN=test".to_owned(),
                correlation_id: Uuid::new_v4(),
                idempotency_key: "nad-live-refresh-0001".to_owned(),
            })
            .await
            .unwrap();
        let crate::nad_store::CreateNadOutcome::Created(record) = created else {
            panic!("first request must create");
        };
        let snapshot = registry.refresh().await.unwrap();
        assert_eq!(
            snapshot.statuses[&record.nad_id].state,
            ReconciliationState::Active
        );
        assert!(snapshot.legacy_secrets.contains_key(&record.source_address));
    }

    /// Startup refuses NADs that share a secret, so equality must tell secrets apart.
    #[test]
    fn secrets_are_equal_only_with_the_same_bytes() {
        let secret = |text: &str| NadSecret::from(text.as_bytes().to_vec());
        assert_eq!(secret("router-a-secret"), secret("router-a-secret"));
        for other in ["router-b-secret", "router-a-secre", "router-a-secret1", ""] {
            assert_ne!(secret("router-a-secret"), secret(other));
        }
    }

    #[test]
    fn debug_output_shows_no_secret() {
        let cli = [cli_nad("192.0.2.10", Some("oopl-an-001"))];
        let snapshot =
            NadReconciler::new(PathBuf::from("/run/secrets/nads")).reconcile(&[], &cli, &[]);
        let bytes = format!("{:?}", b"cli-shared-secret".as_slice());
        for output in [format!("{cli:?}"), format!("{snapshot:?}")] {
            assert!(output.contains("NadSecret([REDACTED])"), "{output}");
            assert!(output.contains("192.0.2.10"), "{output}");
            assert!(!output.contains("cli-shared-secret"), "{output}");
            assert!(!output.contains(&bytes[1..bytes.len() - 1]), "{output}");
        }
    }

    /// The periodic refresh keeps the CLI NADs. An API NAD on the address of an
    /// unmanaged one disables it, and the CLI NAD is back when the API NAD is gone.
    #[sqlx::test]
    async fn postgres_refresh_keeps_cli_nads(pool: sqlx::PgPool) {
        let store = Arc::new(NadStore::new(pool, Arc::new(vec![0x42; 32])).unwrap());
        let managed = cli_nad("192.0.2.10", Some("oopl-an-001"));
        let unmanaged = cli_nad("192.0.2.11", None);
        let registry = RuntimeNadRegistry::initialize(
            store.clone(),
            Vec::new(),
            vec![managed.clone(), unmanaged.clone()],
            PathBuf::from("/run/secrets/nads"),
        )
        .await
        .unwrap();
        let assert_active = |snapshot: &RuntimeNadSnapshot, unmanaged_active: bool| {
            let secrets = &snapshot.legacy_secrets;
            assert_eq!(
                secrets.get(&managed.source_address),
                Some(&managed.secret),
                "managed CLI NAD"
            );
            assert_eq!(
                snapshot.legacy_identities.get(&managed.source_address),
                managed.identity.as_ref()
            );
            assert_eq!(
                secrets.contains_key(&unmanaged.source_address),
                unmanaged_active,
                "unmanaged CLI NAD"
            );
        };
        assert_active(&registry.refresh().await.unwrap(), true);

        let created = store
            .create(crate::nad_store::CreateNadInput {
                name: "oopl-an-002".to_owned(),
                description: None,
                source_address: unmanaged.source_address,
                authentication: ApiAuthentication::Tls {
                    certificate_identities: vec!["oopl-an-002.example.mil".to_owned()],
                },
                actor: "CN=test".to_owned(),
                correlation_id: Uuid::new_v4(),
                idempotency_key: "nad-cli-refresh-0001".to_owned(),
            })
            .await
            .unwrap();
        let crate::nad_store::CreateNadOutcome::Created(record) = created else {
            panic!("first request must create");
        };
        let snapshot = registry.refresh().await.unwrap();
        assert_active(&snapshot, false);
        assert_eq!(
            snapshot.statuses[&record.nad_id].state,
            ReconciliationState::Conflict
        );

        store
            .delete(
                record.nad_id,
                record.resource_version,
                "CN=test",
                Uuid::new_v4(),
            )
            .await
            .unwrap();
        assert_active(&registry.refresh().await.unwrap(), true);
    }
}
