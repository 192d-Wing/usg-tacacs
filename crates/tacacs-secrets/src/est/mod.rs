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
mod request;
#[cfg(test)]
mod tests;

pub use bundle::CertificateBundle;
use bundle::Lifetime;
use request::Request;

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
use tokio::time::Instant;
use tracing::{debug, error, info, warn};
use usg_est_client::{EnrollmentResultV2, EstClient, EstClientConfig, EstError};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{AuthorityKeyIdentifier, SubjectKeyIdentifier};
use zeroize::Zeroizing;

/// Most CA certificates that the file with the CAs of the EST server may hold.
const MAX_SERVER_CAS: usize = 64;

/// Most intermediate certificates that are added to an issued certificate.
const MAX_INTERMEDIATES: usize = 8;

/// Longest wait for the start of a new certificate, when the clock of the CA is ahead.
const MAX_CLOCK_DIFFERENCE: Duration = Duration::from_secs(120);

/// Most requests that the start of the server sends while an enrollment is pending.
const MAX_POLLS: u32 = 300;

/// Shortest pause between two requests, whatever the EST server says.
const MIN_POLL_PAUSE: Duration = Duration::from_secs(1);

/// Longest pause between two requests, whatever the EST server says.
const MAX_POLL_PAUSE: Duration = Duration::from_secs(24 * 60 * 60);

/// Pause when the EST server gives no usable time.
const DEFAULT_POLL_PAUSE: Duration = Duration::from_secs(60);

/// Time after the last 202 answer from which an error ends a request. Without a limit,
/// a request that the server has rejected or lost would be repeated for ever.
const MAX_PENDING_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// What to ask the EST server for.
enum Operation {
    Enroll,
    /// Renew this certificate.
    Renew(Box<Certificate>),
}

enum Answer {
    Issued(Box<CertificateBundle>),
    /// Ask again after this time.
    Pending(Duration),
    /// The same request cannot succeed later.
    Refused(anyhow::Error),
}

/// EST-based secrets provider.
///
/// Manages certificate enrollment and renewal using RFC 7030 EST protocol.
pub struct EstProvider {
    config: EstConfig,
    /// Lifetime of the certificate in use. The key stays on disk only.
    current: RwLock<Option<Lifetime>>,
    /// Held during a request, so that there is only one at a time. The value is the
    /// earliest time at which the EST server wants to be asked again.
    retry_at: tokio::sync::Mutex<Option<Instant>>,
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
    anyhow::ensure!(
        !config.server_url.contains('@'),
        "the EST server URL must not contain a user name or password; use the EST user name and password file"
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
    anyhow::ensure!(!content.trim().is_empty(), "the EST password file is empty");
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

/// Create the client for the EST server from the files as they are now.
///
/// There is a new one for each request, because the client certificate and the
/// password can be renewed while the server runs.
///
/// # NIST Controls
///
/// | Control | Name | Implementation |
/// |---------|------|----------------|
/// | IA-5 | Authenticator Management | Uses the current client certificate and password |
async fn build_client(config: &EstConfig) -> Result<EstClient> {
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
        let password = read_password(config).await?;
        client_builder = client_builder.http_auth(username, password.as_str());
    }

    // Configure mTLS client authentication if provided
    if let (Some(cert_path), Some(key_path)) = (&config.client_cert_path, &config.client_key_path) {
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
    Ok(EstClient::new(est_config).await?)
}

/// Sort the errors of an enrollment request.
///
/// An error stays an error if the EST server can still accept the same request.
fn classify(error: EstError) -> Result<Answer> {
    match &error {
        EstError::ServerError { status, .. }
            if *status < 500 && !matches!(status, 403 | 404 | 408 | 429) =>
        {
            Ok(Answer::Refused(error.into()))
        }
        // The client library refuses a 202 answer without a time in the future.
        EstError::MissingHeader(text) | EstError::CertificateParsing(text)
            if text.starts_with("Retry-After") =>
        {
            Ok(Answer::Pending(DEFAULT_POLL_PAUSE))
        }
        _ => Err(error.into()),
    }
}

/// Whether the EST server has answered, with an error that is not about the login.
fn is_server_answer(error: &anyhow::Error) -> bool {
    error.downcast_ref::<EstError>().is_some_and(|error| {
        !error.is_retryable() && !matches!(error, EstError::AuthenticationRequired { .. })
    })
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
        // Refuse settings that cannot work now, not at the first renewal.
        build_client(&config).await?;
        let (change_tx, _) = broadcast::channel(16);

        Ok(Self {
            config,
            current: RwLock::new(None),
            retry_at: tokio::sync::Mutex::new(None),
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
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(self.config.bootstrap_timeout_secs))
            .context("EST bootstrap timeout is too long")?;
        let mut retry_at = self.retry_at.lock().await;
        for _ in 0..MAX_POLLS {
            if let Some(bundle) = self.obtain(Operation::Enroll, &mut retry_at).await? {
                info!("bootstrap enrollment completed successfully");
                return Ok(bundle);
            }
            let next = retry_at.unwrap_or(deadline);
            if next >= deadline {
                break;
            }
            tokio::time::sleep_until(next).await;
        }
        anyhow::bail!(
            "EST enrollment is pending; the request is kept and sent again at the next start"
        )
    }

    /// Send a request, or the pending one for the same names again.
    ///
    /// Returns nothing while the EST server has not decided or must not be asked yet.
    ///
    /// # NIST Controls
    ///
    /// | Control | Name | Implementation |
    /// |---------|------|----------------|
    /// | SC-17 | PKI Certificates | Collects a certificate that needs manual approval |
    async fn obtain(
        &self,
        operation: Operation,
        retry_at: &mut Option<Instant>,
    ) -> Result<Option<CertificateBundle>> {
        if retry_at.is_some_and(|time| time > Instant::now()) {
            debug!("the EST server does not want to be asked again yet");
            return Ok(None);
        }
        *retry_at = None;
        self.check_writable().await?;
        let new = match &operation {
            Operation::Enroll => Request::enrollment(&self.config)?,
            Operation::Renew(current) => Request::renewal(&self.config, current)?,
        };
        // A local problem ends here, so it cannot touch the pending request.
        let client = build_client(&self.config).await?;
        let pending = self.pending_request().await;
        let pending = pending.filter(|(request, _)| request.has_names_of(&new));
        let age = pending.as_ref().map(|(_, age)| *age);
        let request = pending.map_or(new, |(request, _)| request);

        match self.send(&client, &operation, &request).await {
            Ok(Answer::Issued(bundle)) => {
                self.store_bundle(&bundle).await?;
                // The key is in use now. A copy must not stay behind.
                self.remove_pending().await;
                Ok(Some(*bundle))
            }
            Ok(Answer::Pending(wait)) => {
                let wait = wait.clamp(MIN_POLL_PAUSE, MAX_POLL_PAUSE);
                warn!(retry_after_secs = wait.as_secs(), "EST request is pending");
                *retry_at = Instant::now().checked_add(wait);
                // Each time, so that the age counts from the last such answer.
                let content = request.to_pem()?;
                bundle::store_pending(&self.config.key_path, Some(content)).await?;
                Ok(None)
            }
            Ok(Answer::Refused(error)) => {
                if age.is_some() {
                    warn!("the EST server has refused the pending request; the next one is new");
                    self.remove_pending().await;
                }
                Err(error)
            }
            Err(error) => {
                if age.is_some_and(|age| age > MAX_PENDING_AGE) && is_server_answer(&error) {
                    warn!("the pending EST request is too old; the next one is new");
                    self.remove_pending().await;
                }
                Err(error)
            }
        }
    }

    async fn send(
        &self,
        client: &EstClient,
        operation: &Operation,
        request: &Request,
    ) -> Result<Answer> {
        let result = match operation {
            Operation::Enroll => client.simple_enroll_v2(&request.csr_der).await,
            Operation::Renew(_) => client.simple_reenroll_v2(&request.csr_der).await,
        };
        let (certificate, intermediates) = match result {
            Ok(EnrollmentResultV2::Issued {
                certificate,
                intermediates,
            }) => (certificate, intermediates),
            Ok(EnrollmentResultV2::Pending { retry_after }) => {
                return Ok(Answer::Pending(retry_after));
            }
            Err(error) => return classify(error),
        };
        let key_pem = request.key_pem.clone();
        let bundle = self.issued_bundle(client, &certificate, intermediates, key_pem);
        match bundle.await {
            Ok(bundle) => Ok(Answer::Issued(Box::new(bundle))),
            // The CA certificates could not be fetched. The server can issue it again.
            Err(error) if error.is::<EstError>() => Err(error),
            Err(error) => Ok(Answer::Refused(error)),
        }
    }

    async fn remove_pending(&self) {
        if let Err(e) = bundle::store_pending(&self.config.key_path, None).await {
            warn!(error = %format!("{e:#}"), "failed to remove the pending EST request");
        }
    }

    /// The stored request that the EST server has not decided yet, and the time since
    /// it said so.
    async fn pending_request(&self) -> Option<(Request, Duration)> {
        let (content, age) = bundle::read_pending(&self.config.key_path).await?;
        let request = Request::from_pem(&content)
            .inspect_err(|e| warn!(error = %e, "ignoring an unusable pending EST request"))
            .ok()?;
        Some((request, age))
    }

    /// Renew the certificate on disk, or enroll again if the common name has changed.
    async fn renewal_operation(&self) -> Result<Operation> {
        let pem = fs::read(&self.config.cert_path)
            .await
            .context("failed to read the certificate to renew")?;
        let der = CertificateDer::from_pem_slice(&pem)
            .map_err(|_| anyhow::anyhow!("the certificate to renew is not valid PEM"))?;
        let current = Certificate::from_der(&der)?;
        let name = current.tbs_certificate().subject().common_name()?;
        if name.is_none_or(|name| name.value() == self.config.common_name) {
            return Ok(Operation::Renew(Box::new(current)));
        }
        warn!("the certificate has another common name than configured; enrolling again");
        Ok(Operation::Enroll)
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
        let (cert_pem, key_pem) =
            bundle::read_pair(&self.config.cert_path, &self.config.key_path).await?;
        bundle::warn_if_key_is_exposed(&self.config.key_path);
        // Renewal does not need this file, so a problem with it must not stop it.
        let ca_chain = fs::read(&self.config.ca_cert_path).await.ok();
        let bundle = CertificateBundle::from_pem(cert_pem, key_pem, ca_chain)
            .context("certificate and key on disk are not usable")?;

        // A crash after the certificate was stored can leave its request behind.
        let pending = self.pending_request().await;
        if pending.is_some_and(|(request, _)| request.key_pem == bundle.key_pem) {
            self.remove_pending().await;
        }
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
        client: &EstClient,
        certificate: &Certificate,
        intermediates: Vec<Certificate>,
        key_pem: Zeroizing<Vec<u8>>,
    ) -> Result<CertificateBundle> {
        let mut others = intermediates;
        let mut ca_chain = Vec::new();
        for ca in client.get_ca_certs().await? {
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
        let mut retry_at = self.retry_at.lock().await;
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
        let operation = self.renewal_operation().await?;
        let Some(new_bundle) = self.obtain(operation, &mut retry_at).await? else {
            return Ok(None);
        };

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
