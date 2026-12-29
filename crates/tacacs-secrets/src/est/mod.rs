//! EST (RFC 7030) provider for zero-touch certificate provisioning.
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
//! | CM-3 | Configuration Management | Implemented | 2026-01-31 | See functions below |
//! | IA-5 | Identification and Authentication | Implemented | 2026-01-31 | See functions below |
//! | SC-12 | System and Communications Protection | Implemented | 2026-01-31 | See functions below |
//! | SC-17 | System and Communications Protection | Implemented | 2026-01-31 | See functions below |
//!
//! <details>
//! <summary><b>Validation Metadata (JSON)</b></summary>
//!
//! ```json
//! {
//!   "nist_framework": "NIST SP 800-53 Rev. 5",
//!   "software_version": "0.77.1",
//!   "last_validation": "2026-01-31",
//!   "control_families": [
//!     "CM",
//!     "IA",
//!     "SC"
//!   ],
//!   "total_controls": 4,
//!   "file_path": "crates/tacacs-secrets/src/est/mod.rs"
//! }
//! ```
//!
//! </details>
//!
//! # NIST SP 800-53 Security Controls
//!
//! This module implements the following NIST security controls:
//!
//! - **IA-5 (Authenticator Management)**: Automated certificate lifecycle management
//!   with renewal before expiration.
//!
//! - **SC-17 (PKI Certificates)**: RFC 7030-compliant certificate enrollment and
//!   renewal using industry-standard EST protocol.
//!
//! - **SC-12 (Cryptographic Key Management)**: Private keys are generated locally
//!   and never transmitted to the EST server.
//!
//! - **CM-3 (Configuration Change Control)**: Automated certificate provisioning
//!   with audit trail via structured logging.

mod bundle;
#[cfg(test)]
mod tests;

pub use bundle::CertificateBundle;
use bundle::Lifetime;

use crate::config::EstConfig;
use crate::provider::{SecretChange, SecretValue, SecretsProvider};
use anyhow::{Context, Result};
use async_trait::async_trait;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::fs;
use tokio::sync::{RwLock, broadcast, oneshot};
use tracing::{debug, error, info, warn};
use usg_est_client::csr::CsrBuilder;
use usg_est_client::{EnrollmentResultV2, EstClient, EstClientConfig};
use x509_cert::Certificate;
use x509_cert::der::Encode;
use x509_cert::ext::pkix::{AuthorityKeyIdentifier, SubjectKeyIdentifier};
use zeroize::{Zeroize, Zeroizing};

/// Most CA certificates that the file with the CAs of the EST server may hold.
const MAX_SERVER_CAS: usize = 64;

/// Most intermediate certificates that are added to an issued certificate.
const MAX_INTERMEDIATES: usize = 8;

/// Longest wait for the start of a new certificate, when the clock of the CA is ahead.
const MAX_CLOCK_DIFFERENCE: Duration = Duration::from_secs(120);

/// EST-based secrets provider.
///
/// Manages certificate enrollment and renewal using RFC 7030 EST protocol.
pub struct EstProvider {
    config: EstConfig,
    client: EstClient,
    /// Lifetime of the certificate in use. The key stays on disk only.
    current: RwLock<Option<Lifetime>>,
    /// Held during a renewal, so that two never write the files at once.
    renewal: tokio::sync::Mutex<()>,
    change_tx: broadcast::Sender<SecretChange>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

/// Refuse settings that would stop renewal or change the request path.
fn validate_config(config: &EstConfig) -> Result<()> {
    anyhow::ensure!(
        (1..=99).contains(&config.renewal_threshold_percent),
        "EST renewal threshold must be from 1 to 99 percent"
    );
    anyhow::ensure!(
        config.renewal_check_interval_secs > 0,
        "EST renewal check interval must not be 0"
    );
    let outputs = [&config.cert_path, &config.key_path, &config.ca_cert_path];
    anyhow::ensure!(
        outputs[0] != outputs[1] && outputs[0] != outputs[2] && outputs[1] != outputs[2],
        "EST certificate, key and CA certificate need different files"
    );
    anyhow::ensure!(
        !config
            .server_ca_path
            .as_ref()
            .is_some_and(|path| outputs.contains(&path)),
        "the CA file of the EST server must not be a file that enrollment writes"
    );
    if let Some(label) = &config.ca_label {
        let allowed = |c: char| c.is_ascii_alphanumeric() || "-_.~".contains(c);
        anyhow::ensure!(
            !matches!(label.as_str(), "" | "." | "..") && label.chars().all(allowed),
            "EST CA label may contain only letters, digits, '-', '_', '.' and '~'"
        );
    }
    Ok(())
}

/// Read the password for HTTP Basic authentication.
async fn read_password(config: &EstConfig) -> Result<Zeroizing<String>> {
    if let Some(password) = &config.password {
        return Ok(Zeroizing::new(password.clone()));
    }
    let path = config
        .password_file
        .as_ref()
        .context("EST username provided but no password or password_file")?;
    let content = fs::read_to_string(path)
        .await
        .map(Zeroizing::new)
        .context("failed to read EST password file")?;
    Ok(Zeroizing::new(content.trim().to_owned()))
}

/// Read the CAs that may sign the certificate of the EST server.
///
/// The client takes one certificate per entry, so a file with several is split.
///
/// # NIST Controls
///
/// | Control | Name | Implementation |
/// |---------|------|----------------|
/// | SC-17 | PKI Certificates | Limits trust to the configured CAs and fails if there are none |
async fn read_server_cas(path: &Path) -> Result<Vec<Vec<u8>>> {
    let pem = fs::read(path)
        .await
        .with_context(|| format!("failed to read EST server CA file {}", path.display()))?;
    let mut cas = Vec::new();
    for der in CertificateDer::pem_slice_iter(&pem).take(MAX_SERVER_CAS.saturating_add(1)) {
        let der = der.map_err(|_| anyhow::anyhow!("invalid PEM in EST server CA file {path:?}"))?;
        cas.push(certificate_pem(&der)?.into_bytes());
    }
    anyhow::ensure!(
        !cas.is_empty(),
        "no certificate in EST server CA file {path:?}"
    );
    anyhow::ensure!(
        cas.len() <= MAX_SERVER_CAS,
        "more than {MAX_SERVER_CAS} certificates in EST server CA file {path:?}"
    );
    Ok(cas)
}

fn certificate_pem(der: &[u8]) -> Result<String> {
    pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, der)
        .map_err(|e| anyhow::anyhow!("failed to encode certificate to PEM: {e}"))
}

/// Find the intermediate CA that issued a certificate, by name and key identifier.
///
/// CAs with a new key can keep their name. If a certificate has no key identifier,
/// the name alone decides.
fn issuer_of<'a>(cert: &Certificate, others: &'a [Certificate]) -> Option<&'a Certificate> {
    let issuer = cert.tbs_certificate().issuer();
    let wanted = cert
        .tbs_certificate()
        .get_extension::<AuthorityKeyIdentifier>()
        .ok()
        .flatten()
        .and_then(|(_, id)| id.key_identifier);
    let mut by_name = None;
    for other in others {
        let tbs = other.tbs_certificate();
        if tbs.subject() != issuer || tbs.issuer() == issuer {
            continue;
        }
        let key_id = tbs.get_extension::<SubjectKeyIdentifier>().ok().flatten();
        match (&wanted, key_id) {
            (Some(wanted), Some((_, id))) if *wanted == id.0 => return Some(other),
            (Some(_), Some(_)) => {}
            _ => by_name = by_name.or(Some(other)),
        }
    }
    by_name
}

/// Order the certificates that lead from the issued one towards the root.
///
/// The root itself is left out, because a peer must already have it.
fn chain_pem(leaf: &Certificate, others: &[Certificate]) -> Result<Vec<u8>> {
    let mut chain = certificate_pem(&leaf.to_der()?)?;
    let mut last = leaf;
    for _ in 0..MAX_INTERMEDIATES {
        let Some(next) = issuer_of(last, others) else {
            break;
        };
        chain.push_str(&certificate_pem(&next.to_der()?)?);
        last = next;
    }
    Ok(chain.into_bytes())
}

impl EstProvider {
    /// Create a new EST provider.
    pub async fn new(config: EstConfig) -> Result<Self> {
        validate_config(&config)?;
        // First of all, because the client identity can be the same pair of files.
        // A pair in place can still be good, so a failure here must not stop the server.
        if let Err(e) = bundle::recover_files(&config.cert_path, &config.key_path).await {
            warn!(error = %format!("{e:#}"), "failed to clean up a certificate replacement");
        }
        let mut client_builder = EstClientConfig::builder().server_url(&config.server_url)?;
        if let Some(label) = &config.ca_label {
            client_builder = client_builder.ca_label(label);
        }
        if let Some(path) = &config.server_ca_path {
            client_builder = client_builder.trust_explicit(read_server_cas(path).await?);
        } else {
            warn!("no CA file for the EST server; every CA of the default trust store is accepted");
        }
        if let Some(username) = &config.username {
            let password = read_password(&config).await?;
            client_builder = client_builder.http_auth(username, password.as_str());
        }

        // Configure mTLS client authentication if provided
        if let (Some(cert_path), Some(key_path)) =
            (&config.client_cert_path, &config.client_key_path)
        {
            let cert_pem = fs::read(cert_path)
                .await
                .context("failed to read EST client certificate")?;
            let key_pem = fs::read(key_path)
                .await
                .context("failed to read EST client key")?;
            client_builder = client_builder.client_identity_pem(cert_pem, key_pem);
        }

        let est_config = client_builder
            .build()
            .map_err(|e| anyhow::anyhow!("failed to build EST client config: {}", e))?;
        let client = EstClient::new(est_config).await?;
        let (change_tx, _) = broadcast::channel(16);

        Ok(Self {
            config,
            client,
            current: RwLock::new(None),
            renewal: tokio::sync::Mutex::new(()),
            change_tx,
            shutdown_tx: Mutex::new(None),
        })
    }

    /// Load the certificate and key from disk, or enroll if there are none.
    ///
    /// Renewal needs the loaded certificate, so call this at every start.
    pub async fn bootstrap_enrollment(&self) -> Result<CertificateBundle> {
        if self.files_exist().await? {
            return self.load_existing_certificates().await;
        }

        info!(cn = %self.config.common_name, "submitting enrollment request to EST server");
        self.check_writable().await?;
        let (csr_der, key_pem) = self.new_request()?;
        let bundle = match self.client.simple_enroll_v2(&csr_der).await? {
            EnrollmentResultV2::Issued {
                certificate,
                intermediates,
            } => {
                self.issued_bundle(&certificate, intermediates, key_pem)
                    .await?
            }
            EnrollmentResultV2::Pending { retry_after } => anyhow::bail!(
                "EST enrollment is pending (retry after {} seconds) - polling not yet implemented",
                retry_after.as_secs()
            ),
        };
        self.store_bundle(&bundle).await?;
        info!("bootstrap enrollment completed successfully");
        Ok(bundle)
    }

    async fn files_exist(&self) -> Result<bool> {
        Ok(fs::try_exists(&self.config.cert_path).await?
            && fs::try_exists(&self.config.key_path).await?)
    }

    async fn check_writable(&self) -> Result<()> {
        let config = &self.config;
        bundle::check_writable(&config.cert_path, &config.key_path, &config.ca_cert_path)
            .await
            .context("the EST certificate files cannot be replaced")
    }

    /// Whether a certificate is loaded, which renewal depends on.
    pub async fn has_certificate(&self) -> bool {
        self.current.read().await.is_some()
    }

    /// Create a key and a certificate signing request for it.
    fn new_request(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let mut csr_builder = CsrBuilder::new().common_name(&self.config.common_name);
        if let Some(org) = &self.config.organization {
            csr_builder = csr_builder.organization(org);
        }
        let (csr_der, mut key_pair) = csr_builder.build()?;
        let key_pem = pem_rfc7468::encode_string(
            "PRIVATE KEY",
            pem_rfc7468::LineEnding::LF,
            key_pair.serialized_der(),
        );
        key_pair.zeroize();
        let key_pem = key_pem.map_err(|_| anyhow::anyhow!("failed to encode private key"))?;
        Ok((csr_der, Zeroizing::new(key_pem.into_bytes())))
    }

    /// Write the bundle to disk, then make it the current one.
    async fn store_bundle(&self, bundle: &CertificateBundle) -> Result<()> {
        bundle
            .write_to_files(
                &self.config.cert_path,
                &self.config.key_path,
                &self.config.ca_cert_path,
            )
            .await?;
        *self.current.write().await = Some(bundle.lifetime());
        Ok(())
    }

    /// Load existing certificates from disk.
    async fn load_existing_certificates(&self) -> Result<CertificateBundle> {
        let cert_pem = fs::read(&self.config.cert_path)
            .await
            .context("failed to read existing certificate")?;
        let key_pem = fs::read(&self.config.key_path)
            .await
            .map(Zeroizing::new)
            .context("failed to read existing private key")?;
        bundle::warn_if_key_is_exposed(&self.config.key_path);
        // Renewal does not need this file, so a problem with it must not stop it.
        let ca_chain = fs::read(&self.config.ca_cert_path).await.ok();
        let bundle = CertificateBundle::from_pem(cert_pem, key_pem, ca_chain)
            .context("certificate and key on disk are not usable")?;

        *self.current.write().await = Some(bundle.lifetime());
        info!(
            serial = %bundle.serial_number,
            expires_at = bundle.expires_at,
            "loaded existing certificates from disk"
        );
        Ok(bundle)
    }

    /// Bundle an issued certificate with its key, its intermediates and the CAs.
    ///
    /// # NIST Controls
    ///
    /// | Control | Name | Implementation |
    /// |---------|------|----------------|
    /// | SC-17 | PKI Certificates | Refuses a certificate for another key or one that is not valid now |
    async fn issued_bundle(
        &self,
        certificate: &Certificate,
        intermediates: Vec<Certificate>,
        key_pem: Zeroizing<Vec<u8>>,
    ) -> Result<CertificateBundle> {
        let mut others = intermediates;
        let mut ca_chain = Vec::new();
        for ca in self.client.get_ca_certs().await? {
            ca_chain.extend_from_slice(certificate_pem(&ca.to_der()?)?.as_bytes());
            others.push(ca);
        }
        let ca_chain = (!ca_chain.is_empty()).then_some(ca_chain);
        let bundle =
            CertificateBundle::from_pem(chain_pem(certificate, &others)?, key_pem, ca_chain)
                .context("EST server issued an unusable certificate")?;
        let wait = bundle.lifetime().starts_in();
        if !wait.is_zero() && wait <= MAX_CLOCK_DIFFERENCE {
            info!(
                wait_secs = wait.as_secs(),
                "waiting for the start of the new certificate"
            );
            tokio::time::sleep(wait).await;
        }
        anyhow::ensure!(
            bundle.lifetime().is_valid_now(),
            "EST server issued a certificate that is not valid now; check the clocks"
        );
        if bundle.should_renew(self.config.renewal_threshold_percent) {
            warn!("the issued certificate is already due for renewal; check the renewal threshold");
        }
        Ok(bundle)
    }

    /// Check certificate expiration and renew if necessary.
    async fn check_and_renew(&self) -> Result<Option<CertificateBundle>> {
        let _renewal = self.renewal.lock().await;
        let threshold = self.config.renewal_threshold_percent;
        let loaded = *self.current.read().await;
        let current = match loaded {
            Some(lifetime) => lifetime,
            // The load at the start failed. The files can be usable by now.
            None if self.files_exist().await? => {
                self.load_existing_certificates().await?.lifetime()
            }
            None => {
                warn!("no certificate is loaded, so there is nothing to renew");
                return Ok(None);
            }
        };
        let due = current.should_renew(threshold);
        if !due {
            debug!("certificate not yet at renewal threshold");
            return Ok(None);
        }

        info!("certificate has reached renewal threshold, initiating renewal");
        self.check_writable().await?;
        let (csr_der, key_pem) = self.new_request()?;
        let new_bundle = match self.client.simple_reenroll_v2(&csr_der).await? {
            EnrollmentResultV2::Issued {
                certificate,
                intermediates,
            } => {
                self.issued_bundle(&certificate, intermediates, key_pem)
                    .await?
            }
            EnrollmentResultV2::Pending { retry_after } => {
                warn!(
                    retry_after_secs = retry_after.as_secs(),
                    "EST renewal is pending - will retry later"
                );
                return Ok(None);
            }
        };
        self.store_bundle(&new_bundle).await?;

        let change = SecretChange::TlsCertificates {
            cert_pem: new_bundle.cert_pem.clone(),
            key_pem: new_bundle.key_pem.clone(),
            ca_chain: new_bundle.ca_chain.clone(),
        };
        if self.change_tx.send(change).is_err() {
            debug!("nobody has subscribed to certificate changes");
        }
        info!(serial = %new_bundle.serial_number, "certificate renewal completed successfully");
        Ok(Some(new_bundle))
    }

    /// Start the background renewal loop.
    ///
    /// It checks at once and then at each interval. Subscribe to changes first: a
    /// renewal that nobody listens to does not reach the listener.
    pub fn start_renewal_loop(self: &Arc<Self>) {
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        *self
            .shutdown_tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(shutdown_tx);

        let provider = Arc::clone(self);
        tokio::spawn(async move {
            let period = Duration::from_secs(provider.config.renewal_check_interval_secs);
            let mut interval = tokio::time::interval(period);
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        if let Err(e) = provider.check_and_renew().await {
                            error!(error = %format!("{e:#}"), "certificate renewal check failed");
                        }
                    }
                    _ = &mut shutdown_rx => {
                        info!("EST renewal loop shutting down");
                        break;
                    }
                }
            }
        });
        info!("started EST certificate renewal loop");
    }

    /// Shutdown the renewal loop.
    pub fn shutdown(&self) {
        let sender = self
            .shutdown_tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(tx) = sender {
            let _ = tx.send(());
        }
    }
}

#[async_trait]
impl SecretsProvider for EstProvider {
    async fn get_shared_secret(&self) -> Result<SecretValue> {
        anyhow::bail!("EST provider does not provide shared secrets")
    }

    async fn get_ldap_bind_password(&self) -> Result<SecretValue> {
        anyhow::bail!("EST provider does not provide LDAP passwords")
    }

    async fn get_location_secret(&self, _location: &str) -> Result<Option<SecretValue>> {
        Ok(None)
    }

    async fn get_nad_secrets(&self) -> Result<HashMap<IpAddr, SecretValue>> {
        Ok(HashMap::new())
    }

    async fn get_nad_secret(&self, _ip: &IpAddr) -> Result<Option<SecretValue>> {
        Ok(None)
    }

    async fn refresh(&self) -> Result<Vec<SecretChange>> {
        // Check if renewal is needed
        if let Some(new_bundle) = self.check_and_renew().await? {
            Ok(vec![SecretChange::TlsCertificates {
                cert_pem: new_bundle.cert_pem,
                key_pem: new_bundle.key_pem,
                ca_chain: new_bundle.ca_chain,
            }])
        } else {
            Ok(vec![])
        }
    }

    fn subscribe(&self) -> broadcast::Receiver<SecretChange> {
        self.change_tx.subscribe()
    }

    fn supports_refresh(&self) -> bool {
        true
    }
}
