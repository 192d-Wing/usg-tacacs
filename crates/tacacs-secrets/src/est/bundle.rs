//! EST certificate bundle: metadata, key check, renewal time and files.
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
//! | IA-5 | Identification and Authentication | Implemented | 2026-12-28 | `from_pem`, `should_renew` |
//! | SC-12 | System and Communications Protection | Implemented | 2026-12-28 | `write_to_files`, `recover_files` |
//! | SC-17 | System and Communications Protection | Implemented | 2026-12-28 | `check_key_pair` |
//!
//! <details>
//! <summary><b>Validation Metadata (JSON)</b></summary>
//!
//! ```json
//! {
//!   "nist_framework": "NIST SP 800-53 Rev. 5",
//!   "software_version": "0.84.0",
//!   "last_validation": "2026-12-28",
//!   "control_families": [
//!     "IA",
//!     "SC"
//!   ],
//!   "total_controls": 3,
//!   "file_path": "crates/tacacs-secrets/src/est/bundle.rs"
//! }
//! ```
//!
//! </details>

use anyhow::{Context, Result};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};
use x509_cert::Certificate;
use x509_cert::der::Decode;
use zeroize::{Zeroize, Zeroizing};

const KEY_MODE: u32 = 0o600;
const CERT_MODE: u32 = 0o644;

/// Longest wait for another process: 50 times 100 ms. An exchange takes milliseconds.
const LOCK_ATTEMPTS: u32 = 50;
const LOCK_PAUSE: Duration = Duration::from_millis(100);

/// Certificate bundle from EST enrollment.
#[derive(Clone)]
pub struct CertificateBundle {
    /// Certificate PEM data: the server certificate, then its intermediates.
    pub cert_pem: Vec<u8>,
    /// Private key PEM data, erased from memory on drop.
    pub key_pem: Zeroizing<Vec<u8>>,
    /// CA certificate chain PEM data (optional).
    pub ca_chain: Option<Vec<u8>>,
    /// Certificate serial number (for logging).
    pub serial_number: String,
    /// Start of the certificate lifetime (Unix seconds).
    pub not_before: u64,
    /// Certificate expiration timestamp (Unix seconds).
    pub expires_at: u64,
}

/// Leaves out the private key.
///
/// # NIST Controls
///
/// | Control | Name | Implementation |
/// |---------|------|----------------|
/// | IA-5 | Authenticator Management | Keeps the private key out of debug and log output |
impl std::fmt::Debug for CertificateBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateBundle")
            .field("serial_number", &self.serial_number)
            .field("not_before", &self.not_before)
            .field("expires_at", &self.expires_at)
            .field("key_pem", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl CertificateBundle {
    /// Build a bundle from PEM data. The key must belong to the first certificate.
    pub fn from_pem(
        cert_pem: Vec<u8>,
        key_pem: Zeroizing<Vec<u8>>,
        ca_chain: Option<Vec<u8>>,
    ) -> Result<Self> {
        check_key_pair(&cert_pem, &key_pem)?;
        let der = CertificateDer::from_pem_slice(&cert_pem)
            .map_err(|_| anyhow::anyhow!("no valid PEM certificate found"))?;
        let cert = Certificate::from_der(&der).context("failed to parse X.509 certificate")?;
        let tbs = cert.tbs_certificate();
        let not_before = tbs.validity().not_before.to_unix_duration().as_secs();
        let expires_at = tbs.validity().not_after.to_unix_duration().as_secs();
        anyhow::ensure!(
            not_before < expires_at,
            "certificate lifetime ends before it starts"
        );
        Ok(Self {
            cert_pem,
            key_pem,
            ca_chain,
            serial_number: hex::encode(tbs.serial_number().as_bytes()),
            not_before,
            expires_at,
        })
    }

    /// Replace the certificate, key and CA files.
    ///
    /// The new contents are first stored in full next to the old files, with `.new`
    /// added to the name, and then renamed. The key comes before the certificate, so
    /// [`recover_files`] can complete an exchange that was interrupted between them.
    /// The directories must be writable. The key file always gets mode 0600.
    ///
    /// # NIST Controls
    ///
    /// | Control | Name | Implementation |
    /// |---------|------|----------------|
    /// | SC-12 | Cryptographic Key Management | A key file is never readable by others or incomplete |
    pub async fn write_to_files(
        &self,
        cert_path: &Path,
        key_path: &Path,
        ca_path: &Path,
    ) -> Result<()> {
        let bundle = self.clone();
        let (cert, key, ca) = (cert_path.into(), key_path.into(), ca_path.into());
        tokio::task::spawn_blocking(move || bundle.replace_files(cert, key, ca))
            .await
            .context("certificate file task failed")??;
        info!(cert_path = ?cert_path, key_path = ?key_path, "wrote certificate and private key");
        Ok(())
    }

    fn replace_files(&self, cert: PathBuf, key: PathBuf, ca: PathBuf) -> Result<()> {
        anyhow::ensure!(
            cert != key && cert != ca && key != ca,
            "certificate, key and CA need different files"
        );
        let _lock = lock(&key)?;
        // A `.new` file can be the only match for a file that is already in place.
        recover_locked(&cert, &key)?;
        stage(&key, &self.key_pem, KEY_MODE)?;
        stage(&cert, &self.cert_pem, CERT_MODE)?;
        if let Some(chain) = &self.ca_chain {
            stage(&ca, chain, CERT_MODE)?;
            publish(&ca)?;
        }
        publish(&key)?;
        publish(&cert)
    }

    /// Lifetime of the certificate.
    pub(super) fn lifetime(&self) -> Lifetime {
        Lifetime {
            not_before: self.not_before,
            expires_at: self.expires_at,
        }
    }

    /// Whether the certificate is due for renewal.
    ///
    /// `threshold_percent` is the part of the whole lifetime, from notBefore to
    /// notAfter, that has elapsed when renewal starts. With 70, a certificate that is
    /// valid for 100 days is renewed from day 70 on.
    pub fn should_renew(&self, threshold_percent: u8) -> bool {
        self.lifetime()
            .should_renew_at(unix_now(), threshold_percent)
    }
}

/// Start and end of a certificate lifetime (Unix seconds).
#[derive(Clone, Copy)]
pub(super) struct Lifetime {
    not_before: u64,
    expires_at: u64,
}

impl Lifetime {
    pub(super) fn should_renew(self, threshold_percent: u8) -> bool {
        self.should_renew_at(unix_now(), threshold_percent)
    }

    /// Whether the certificate can be used now.
    pub(super) fn is_valid_now(self) -> bool {
        (self.not_before..self.expires_at).contains(&unix_now())
    }

    /// Time until the certificate can be used, 0 if its lifetime has started.
    pub(super) fn starts_in(self) -> Duration {
        Duration::from_secs(self.not_before.saturating_sub(unix_now()))
    }

    fn should_renew_at(self, now: u64, threshold_percent: u8) -> bool {
        let lifetime = u128::from(self.expires_at.saturating_sub(self.not_before));
        let elapsed = u128::from(now.saturating_sub(self.not_before));
        now >= self.expires_at
            || elapsed.saturating_mul(100) >= lifetime.saturating_mul(threshold_percent.into())
    }
}

/// A clock before 1970 gives 0, which is before every certificate lifetime.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Check that the private key belongs to the first certificate.
///
/// Errors never contain data of the key file.
///
/// # NIST Controls
///
/// | Control | Name | Implementation |
/// |---------|------|----------------|
/// | SC-17 | PKI Certificates | Refuses a certificate that was issued for another key |
fn check_key_pair(cert_pem: &[u8], key_pem: &[u8]) -> Result<()> {
    let cert = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|_| anyhow::anyhow!("no valid PEM certificate found"))?;
    let mut key_der = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|_| anyhow::anyhow!("no valid PEM private key found"))?;
    let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der);
    key_der.zeroize();
    let key = key.map_err(|_| anyhow::anyhow!("private key is not usable"))?;
    rustls::sign::CertifiedKey::new(vec![cert], key)
        .keys_match()
        .context("private key does not belong to the certificate")
}

/// Complete or discard a file exchange that was interrupted.
///
/// # NIST Controls
///
/// | Control | Name | Implementation |
/// |---------|------|----------------|
/// | SC-12 | Cryptographic Key Management | Restores a matching pair after a crash |
pub(super) async fn recover_files(cert_path: &Path, key_path: &Path) -> Result<()> {
    let (cert, key) = (cert_path.to_path_buf(), key_path.to_path_buf());
    tokio::task::spawn_blocking(move || recover(&cert, &key))
        .await
        .context("certificate file task failed")?
}

/// Check that the files can be replaced, before a CA issues a certificate for them.
pub(super) async fn check_writable(cert_path: &Path, key_path: &Path, ca: &Path) -> Result<()> {
    let (cert, key, ca) = (
        cert_path.to_path_buf(),
        key_path.to_path_buf(),
        ca.to_path_buf(),
    );
    tokio::task::spawn_blocking(move || {
        let _lock = lock(&key)?;
        recover_locked(&cert, &key)?;
        [cert, key, ca].iter().try_for_each(|path| {
            stage(path, b"", KEY_MODE)?;
            remove_if_present(&staged_path(path))
        })
    })
    .await
    .context("certificate file task failed")?
}

fn recover(cert: &Path, key: &Path) -> Result<()> {
    let (staged_cert, staged_key) = (staged_path(cert), staged_path(key));
    let staged_request = staged_path(&pending_path(key));
    if !staged_cert.try_exists()? && !staged_key.try_exists()? && !staged_request.try_exists()? {
        return Ok(());
    }
    let _lock = lock(key)?;
    recover_locked(cert, key)
}

/// Like [`recover`], for a caller that holds the lock.
fn recover_locked(cert: &Path, key: &Path) -> Result<()> {
    let (staged_cert, staged_key) = (staged_path(cert), staged_path(key));
    if !files_match(cert, key) {
        if files_match(&staged_cert, key) {
            warn!(cert_path = ?cert, "completing an interrupted certificate replacement");
            publish(cert)?;
        } else if files_match(&staged_cert, &staged_key) {
            warn!(cert_path = ?cert, "completing an interrupted certificate and key replacement");
            publish(key)?;
            publish(cert)?;
        }
    }
    remove_if_present(&staged_path(&pending_path(key)))?;
    remove_if_present(&staged_key)?;
    remove_if_present(&staged_cert)
}

fn files_match(cert: &Path, key: &Path) -> bool {
    let (Ok(cert), Ok(key)) = (fs::read(cert), fs::read(key).map(Zeroizing::new)) else {
        return false;
    };
    check_key_pair(&cert, &key).is_ok()
}

fn staged_path(path: &Path) -> PathBuf {
    with_suffix(path, ".new")
}

fn pending_path(key: &Path) -> PathBuf {
    with_suffix(key, ".pending")
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Keep other server processes away from the files until the result is dropped.
///
/// The lock is on a file of its own next to the key, because the others are replaced.
///
/// # NIST Controls
///
/// | Control | Name | Implementation |
/// |---------|------|----------------|
/// | SC-12 | Cryptographic Key Management | Two processes cannot mix their certificate and key |
fn lock(key: &Path) -> Result<fs::File> {
    let path = with_suffix(key, ".lock");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, KEY_MODE);
    let file = options
        .open(&path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    for _ in 0..LOCK_ATTEMPTS {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock) => std::thread::sleep(LOCK_PAUSE),
            // For example NFS without a lock service. An expired certificate is worse.
            Err(fs::TryLockError::Error(error)) => {
                warn!(path = ?path, error = %error,
                      "the file system has no locks; use the files in one process only");
                return Ok(file);
            }
        }
    }
    anyhow::bail!("another process holds {}", path.display())
}

/// Read the certificate and key, not in the middle of a replacement if possible.
pub(super) async fn read_pair(cert: &Path, key: &Path) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let (cert, key) = (cert.to_path_buf(), key.to_path_buf());
    tokio::task::spawn_blocking(move || {
        // A read-only directory has no lock file, and nothing is replaced there.
        let _lock = lock(&key).ok();
        let cert_pem = fs::read(&cert).context("failed to read existing certificate")?;
        let key_pem = fs::read(&key)
            .map(Zeroizing::new)
            .context("failed to read existing private key")?;
        Ok((cert_pem, key_pem))
    })
    .await
    .context("certificate file task failed")?
}

/// Read the request that the EST server has not decided yet, and its age.
pub(super) async fn read_pending(key: &Path) -> Option<(Zeroizing<Vec<u8>>, Duration)> {
    let path = pending_path(key);
    let content = tokio::fs::read(&path).await.map(Zeroizing::new).ok()?;
    let modified = tokio::fs::metadata(&path).await.ok()?.modified().ok()?;
    // A time in the future counts as new.
    Some((content, modified.elapsed().unwrap_or_default()))
}

/// Keep a request with its key until the EST server has decided, or remove it.
pub(super) async fn store_pending(key: &Path, content: Option<Zeroizing<Vec<u8>>>) -> Result<()> {
    let key = key.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let path = pending_path(&key);
        let _lock = lock(&key)?;
        match content {
            Some(content) => {
                stage(&path, &content, KEY_MODE)?;
                publish(&path)
            }
            None => {
                remove_if_present(&staged_path(&path))?;
                remove_if_present(&path)
            }
        }
    })
    .await
    .context("certificate file task failed")?
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(error).with_context(|| format!("failed to remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Store the contents next to `path`, in a file that did not exist before.
fn stage(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let staged = staged_path(path);
    remove_if_present(&staged)?;
    write_new(&staged, data, mode)
        .with_context(|| format!("failed to write {}", staged.display()))?;
    sync_directory(path)
}

fn write_new(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(path)?;
    file.write_all(data)?;
    #[cfg(unix)]
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    file.sync_all()
}

/// Put the staged file in the place of `path`.
fn publish(path: &Path) -> Result<()> {
    fs::rename(staged_path(path), path)
        .with_context(|| format!("failed to replace {}", path.display()))?;
    sync_directory(path)
}

/// Make a new or renamed file in the directory of `path` survive a power loss.
fn sync_directory(path: &Path) -> Result<()> {
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if cfg!(unix) {
        fs::File::open(dir)
            .and_then(|dir| dir.sync_all())
            .with_context(|| format!("failed to sync {}", dir.display()))?;
    }
    Ok(())
}

/// Warn when other users can access the key file.
pub(super) fn warn_if_key_is_exposed(path: &Path) {
    #[cfg(unix)]
    if let Ok(metadata) = fs::metadata(path) {
        let mode = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions());
        if mode & 0o077 != 0 {
            warn!(key_path = ?path, mode = %format!("{:o}", mode & 0o777),
                  "other users may access the private key; the mode should be 600");
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn pair(serial: u8) -> (Vec<u8>, Vec<u8>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["tacacs-01".into()]).unwrap();
        params.serial_number = Some(vec![0x01, 0xab, serial].into());
        params.not_before = time::OffsetDateTime::from_unix_timestamp(1_000_000_000).unwrap();
        params.not_after = time::OffsetDateTime::from_unix_timestamp(2_000_000_000).unwrap();
        let cert = params.self_signed(&key).unwrap().pem();
        (cert.into_bytes(), key.serialize_pem().into_bytes())
    }

    fn bundle(serial: u8) -> CertificateBundle {
        let (cert, key) = pair(serial);
        CertificateBundle::from_pem(cert, key.into(), Some(b"ca".to_vec())).unwrap()
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn staged_files(dir: &TempDir) -> usize {
        let files = fs::read_dir(dir.path()).unwrap();
        files
            .filter(|file| {
                let name = file.as_ref().unwrap().file_name();
                name.to_string_lossy().ends_with(".new")
            })
            .count()
    }

    /// Two servers with the same files must never mix a certificate and a key.
    #[tokio::test]
    async fn writers_wait_for_each_other() {
        let dir = TempDir::new().unwrap();
        let path = |name: &str| dir.path().join(name);
        let (cert, key, ca) = (path("c.pem"), path("k.pem"), path("ca.pem"));
        let held = lock(&key).unwrap();
        let bundle = bundle(1);
        let write = bundle.write_to_files(&cert, &key, &ca);
        let release = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(!key.exists(), "the lock is still held");
            drop(held);
        };
        let (written, ()) = tokio::join!(write, release);
        written.unwrap();
        assert!(files_match(&cert, &key));
    }

    #[test]
    fn metadata_comes_from_the_certificate() {
        let bundle = bundle(0x3c);
        assert_eq!(bundle.serial_number, "01ab3c");
        assert_eq!(bundle.not_before, 1_000_000_000);
        assert_eq!(bundle.expires_at, 2_000_000_000);
    }

    #[test]
    fn the_key_must_belong_to_the_certificate() {
        let ((cert, key), (_, other_key)) = (pair(1), pair(2));
        assert!(check_key_pair(&cert, &key).is_ok());
        assert!(check_key_pair(&cert, &other_key).is_err());
        assert!(check_key_pair(b"no certificate", &key).is_err());
        assert!(check_key_pair(&cert, b"no key").is_err());
    }

    #[test]
    fn debug_output_leaves_out_the_key() {
        let bundle = bundle(1);
        let key = String::from_utf8(bundle.key_pem.to_vec()).unwrap();
        let change = crate::provider::SecretChange::TlsCertificates {
            cert_pem: bundle.cert_pem.clone(),
            key_pem: bundle.key_pem.clone(),
            ca_chain: None,
        };
        let bytes = format!("{:?}", bundle.key_pem.as_slice());
        for output in [format!("{bundle:?}"), format!("{change:?}")] {
            assert!(!output.contains(key.lines().nth(1).unwrap()), "{output}");
            assert!(!output.contains(&bytes[1..40]), "{output}");
        }
    }

    #[test]
    fn threshold_is_the_elapsed_part_of_the_lifetime() {
        let mut bundle = bundle(1);
        (bundle.not_before, bundle.expires_at) = (1_000, 2_000);
        assert!(
            !bundle.lifetime().should_renew_at(0, 70),
            "before notBefore"
        );
        assert!(!bundle.lifetime().should_renew_at(1_699, 70));
        assert!(bundle.lifetime().should_renew_at(1_700, 70));
        assert!(!bundle.lifetime().should_renew_at(1_299, 30));
        assert!(bundle.lifetime().should_renew_at(1_300, 30));
        assert!(!bundle.lifetime().should_renew_at(1_999, 100));
        assert!(bundle.lifetime().should_renew_at(2_000, 100));
        assert!(bundle.lifetime().should_renew_at(9_999, 1));
        (bundle.not_before, bundle.expires_at) = (0, u64::MAX);
        assert!(
            !bundle.lifetime().should_renew_at(u64::MAX / 2, 99),
            "no overflow"
        );
    }

    #[tokio::test]
    async fn files_are_replaced_and_the_key_mode_is_corrected() {
        let dir = TempDir::new().unwrap();
        let path = |name: &str| dir.path().join(name);
        let (cert, key, ca) = (path("c.pem"), path("k.pem"), path("ca.pem"));
        fs::write(&key, "old key that others can read").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();

        let bundle = bundle(1);
        bundle.write_to_files(&cert, &key, &ca).await.unwrap();

        assert_eq!(fs::read(&cert).unwrap(), bundle.cert_pem);
        assert_eq!(fs::read(&key).unwrap(), *bundle.key_pem);
        assert_eq!(fs::read(&ca).unwrap(), b"ca");
        #[cfg(unix)]
        assert_eq!([mode(&key), mode(&cert), mode(&ca)], [0o600, 0o644, 0o644]);
        assert_eq!(staged_files(&dir), 0);
        assert!(bundle.write_to_files(&cert, &cert, &ca).await.is_err());
    }

    #[tokio::test]
    async fn a_failed_write_keeps_the_old_pair() {
        let dir = TempDir::new().unwrap();
        let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        let ca = dir.path().join("missing").join("ca.pem");
        fs::write(&cert, "old cert").unwrap();
        fs::write(&key, "old key").unwrap();
        assert!(bundle(1).write_to_files(&cert, &key, &ca).await.is_err());
        assert_eq!(fs::read(&cert).unwrap(), b"old cert");
        assert_eq!(fs::read(&key).unwrap(), b"old key");
    }

    /// A crash can happen before the key is renamed, or between key and certificate.
    #[tokio::test]
    async fn an_interrupted_replacement_ends_in_a_matching_pair() {
        let dir = TempDir::new().unwrap();
        let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        let (old, new) = (bundle(1), bundle(2));
        for (key_renamed, expected) in [(false, &old), (true, &new)] {
            fs::write(&cert, &old.cert_pem).unwrap();
            fs::write(&key, &old.key_pem).unwrap();
            stage(&key, &new.key_pem, KEY_MODE).unwrap();
            stage(&cert, &new.cert_pem, CERT_MODE).unwrap();
            if key_renamed {
                publish(&key).unwrap();
            }
            recover_files(&cert, &key).await.unwrap();
            assert_eq!(fs::read(&cert).unwrap(), expected.cert_pem);
            assert_eq!(fs::read(&key).unwrap(), *expected.key_pem);
            assert_eq!(staged_files(&dir), 0);
        }
        // The key on disk has only a staged certificate: a retry must not lose it.
        fs::write(&cert, &old.cert_pem).unwrap();
        stage(&cert, &new.cert_pem, CERT_MODE).unwrap();
        check_writable(&cert, &key, &dir.path().join("ca.pem"))
            .await
            .unwrap();
        assert!(files_match(&cert, &key));
        // First enrollment: neither file was in place yet.
        fs::remove_file(&cert).unwrap();
        fs::remove_file(&key).unwrap();
        stage(&key, &new.key_pem, KEY_MODE).unwrap();
        stage(&cert, &new.cert_pem, CERT_MODE).unwrap();
        recover_files(&cert, &key).await.unwrap();
        assert!(files_match(&cert, &key));
        // First enrollment: only the key was in place.
        fs::remove_file(&cert).unwrap();
        stage(&cert, &new.cert_pem, CERT_MODE).unwrap();
        recover_files(&cert, &key).await.unwrap();
        assert!(files_match(&cert, &key));
    }
}
