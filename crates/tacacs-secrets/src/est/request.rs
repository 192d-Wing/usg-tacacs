//! EST certificate request: names, signature and storage while it is pending.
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
//! | SC-12 | System and Communications Protection | Implemented | 2026-12-29 | `new`, `to_pem` |
//! | SC-17 | System and Communications Protection | Implemented | 2026-12-29 | `renewal` |
//!
//! <details>
//! <summary><b>Validation Metadata (JSON)</b></summary>
//!
//! ```json
//! {
//!   "nist_framework": "NIST SP 800-53 Rev. 5",
//!   "software_version": "0.84.0",
//!   "last_validation": "2026-12-29",
//!   "control_families": [
//!     "SC"
//!   ],
//!   "total_controls": 2,
//!   "file_path": "crates/tacacs-secrets/src/est/request.rs"
//! }
//! ```
//!
//! </details>

use crate::config::EstConfig;
use anyhow::{Context, Result};
use rcgen::{KeyPair, SigningKey};
use std::net::IpAddr;
use usg_est_client::csr::CsrBuilder;
use x509_cert::Certificate;
use x509_cert::der::asn1::BitString;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::Extension;
use x509_cert::request::{CertReq, ExtensionReq};
use zeroize::{Zeroize, Zeroizing};

const CSR_LABEL: &str = "CERTIFICATE REQUEST";
const KEY_LABEL: &str = "PRIVATE KEY";
const SUBJECT_ALT_NAME: &str = "2.5.29.17";

/// A certificate signing request (DER) and its private key (PEM).
pub(super) struct Request {
    pub(super) csr_der: Vec<u8>,
    pub(super) key_pem: Zeroizing<Vec<u8>>,
}

impl Request {
    /// Request the configured names. The common name is also the alternative name if
    /// it is a DNS name or an IP address.
    pub(super) fn enrollment(config: &EstConfig) -> Result<Self> {
        Self::create(config, |_| Ok(()))
    }

    /// Request the subject and alternative names of `current`, as RFC 7030 section
    /// 4.2.2 requires for a renewal.
    ///
    /// # NIST Controls
    ///
    /// | Control | Name | Implementation |
    /// |---------|------|----------------|
    /// | SC-17 | PKI Certificates | A renewal cannot change the names of the certificate |
    pub(super) fn renewal(config: &EstConfig, current: &Certificate) -> Result<Self> {
        let current = current.tbs_certificate();
        let names: Vec<Extension> = current
            .extensions()
            .into_iter()
            .flatten()
            .filter(|extension| extension.extn_id.to_string() == SUBJECT_ALT_NAME)
            .cloned()
            .collect();
        Self::create(config, |request| {
            request.info.subject = current.subject().clone();
            request.info.attributes = Default::default();
            if !names.is_empty() {
                let attribute = ExtensionReq(names).try_into()?;
                request.info.attributes.insert(attribute)?;
            }
            Ok(())
        })
    }

    /// Create a new key and a request that `change` can still modify.
    fn create(config: &EstConfig, change: impl FnOnce(&mut CertReq) -> Result<()>) -> Result<Self> {
        let name = &config.common_name;
        let mut builder = CsrBuilder::new().common_name(name);
        if let Some(organization) = &config.organization {
            builder = builder.organization(organization);
        }
        if let Ok(address) = name.parse::<IpAddr>() {
            builder = builder.san_ip(address);
        } else if is_dns_name(name) {
            builder = builder.san_dns(name);
        }
        let (csr_der, mut key) = builder.build()?;
        let result = Self::sign(&csr_der, &key, change);
        key.zeroize();
        result
    }

    fn sign(
        csr_der: &[u8],
        key: &KeyPair,
        change: impl FnOnce(&mut CertReq) -> Result<()>,
    ) -> Result<Self> {
        let mut request = CertReq::from_der(csr_der)?;
        change(&mut request)?;
        let signature = key.sign(&request.info.to_der()?)?;
        request.signature = BitString::from_bytes(&signature)?;
        let line_ending = pem_rfc7468::LineEnding::LF;
        let key_pem = pem_rfc7468::encode_string(KEY_LABEL, line_ending, key.serialized_der())
            .map_err(|_| anyhow::anyhow!("failed to encode private key"))?;
        Ok(Self {
            csr_der: request.to_der()?,
            key_pem: Zeroizing::new(key_pem.into_bytes()),
        })
    }

    /// Whether both requests are for the same names.
    pub(super) fn has_names_of(&self, other: &Self) -> bool {
        match (
            CertReq::from_der(&self.csr_der),
            CertReq::from_der(&other.csr_der),
        ) {
            (Ok(a), Ok(b)) => {
                a.info.subject == b.info.subject && a.info.attributes == b.info.attributes
            }
            _ => false,
        }
    }

    /// Key and request in one PEM file.
    pub(super) fn to_pem(&self) -> Result<Zeroizing<Vec<u8>>> {
        let csr = pem_rfc7468::encode_string(CSR_LABEL, pem_rfc7468::LineEnding::LF, &self.csr_der)
            .map_err(|_| anyhow::anyhow!("failed to encode certificate request"))?;
        // One allocation of the right size, so that no copy of the key is left behind.
        let size = self.key_pem.len().saturating_add(csr.len());
        let mut pem = Zeroizing::new(Vec::with_capacity(size));
        pem.extend_from_slice(&self.key_pem);
        pem.extend_from_slice(csr.as_bytes());
        Ok(pem)
    }

    /// Read what [`Self::to_pem`] has written. Errors contain no data of the file.
    pub(super) fn from_pem(pem: &[u8]) -> Result<Self> {
        let begin = format!("-----BEGIN {CSR_LABEL}-----");
        let start = pem
            .windows(begin.len())
            .position(|part| part == begin.as_bytes())
            .context("no certificate request found")?;
        let (key, csr) = pem.split_at(start);
        let (_, csr_der) = pem_rfc7468::decode_vec(csr)
            .map_err(|_| anyhow::anyhow!("certificate request is not valid PEM"))?;
        CertReq::from_der(&csr_der).context("certificate request is not valid")?;
        Ok(Self {
            csr_der,
            key_pem: Zeroizing::new(key.to_vec()),
        })
    }
}

/// Letters, digits, '-' and '_' in labels of 1 to 63 characters, 253 in total.
fn is_dns_name(name: &str) -> bool {
    let allowed = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    name.len() <= 253
        && name
            .split('.')
            .all(|label| (1..=63).contains(&label.len()) && label.chars().all(allowed))
}
