// SPDX-License-Identifier: Apache-2.0
//! The transport of a TACACS+ connection and the rules that follow from it.
//!
//! # NIST SP 800-53 Rev. 5 Security Controls
//!
//! **Control Implementation Matrix**
//!
//! This module implements controls documented in
//! [../../../docs/NIST-CONTROLS-MAPPING.md](../../../docs/NIST-CONTROLS-MAPPING.md).
//!
//! | Control | Family | Status | Validated | Primary Functions |
//! |---------|--------|--------|-----------|-------------------|
//! | SI-10 | System and Information Integrity | Implemented | 2026-12-27 | [`Transport::check_header`] |
//!
//! <details>
//! <summary><b>Validation Metadata (JSON)</b></summary>
//!
//! ```json
//! {
//!   "nist_framework": "NIST SP 800-53 Rev. 5",
//!   "software_version": "0.83.0",
//!   "last_validation": "2026-12-27",
//!   "control_families": [
//!     "SI"
//!   ],
//!   "total_controls": 1,
//!   "file_path": "crates/tacacs-proto/src/transport.rs"
//! }
//! ```
//!
//! </details>

use crate::header::Header;
use crate::{FLAG_UNENCRYPTED, MIN_SECRET_LEN, crypto};
use anyhow::{Result, ensure};
use std::fmt;

/// What protects the packets of a connection.
///
/// The listener or connector chooses it when the connection is made. It is
/// never derived from packet content or from a secret that may be missing:
/// `Legacy` cannot be built without a secret.
///
/// It has no `Debug` on purpose, because it holds a secret.
#[derive(Clone, Copy)]
pub enum Transport<'a> {
    /// RFC 8907 over plain TCP: every body is obfuscated with the secret that
    /// the NAD shares, and `TAC_PLUS_UNENCRYPTED_FLAG` is refused.
    Legacy {
        /// Secret shared with the peer, at least [`MIN_SECRET_LEN`] bytes.
        secret: &'a [u8],
    },
    /// RFC 9887 over authenticated TLS 1.3: bodies are never obfuscated, and
    /// `TAC_PLUS_UNENCRYPTED_FLAG` is required.
    Tls,
}

impl Transport<'_> {
    /// Check a received header against the flag rule of the transport.
    ///
    /// Over TLS a clear flag gives [`UnencryptedFlagMissing`].
    // [NIST:SI-10] Decided from the header alone, before a body is read.
    pub(crate) fn check_header(self, header: &Header) -> Result<()> {
        let flagged = header.flags & FLAG_UNENCRYPTED != 0;
        match self {
            // RFC 9887 §4: all packets over TLS MUST have the flag set to 1.
            Transport::Tls if !flagged => Err(UnencryptedFlagMissing {
                header: header.clone(),
            }
            .into()),
            Transport::Tls => Ok(()),
            Transport::Legacy { secret } => {
                // RFC 8907 §4.5: a request with the flag set MUST be dropped.
                ensure!(
                    !flagged,
                    "TACACS+ packet with TAC_PLUS_UNENCRYPTED_FLAG refused on the legacy transport"
                );
                ensure!(
                    secret.len() >= MIN_SECRET_LEN,
                    "shared secret too short; minimum {MIN_SECRET_LEN} bytes required"
                );
                Ok(())
            }
        }
    }

    /// Flag bits that this transport adds to every packet it sends.
    pub(crate) fn flag_bits(self) -> u8 {
        match self {
            // RFC 9887 §4: all subsequent packets MUST have the flag set to 1.
            Transport::Tls => FLAG_UNENCRYPTED,
            Transport::Legacy { .. } => 0,
        }
    }

    /// Obfuscate or deobfuscate a body on the legacy transport.
    // RFC 9887 §4: peers MUST NOT use obfuscation with TLS.
    pub(crate) fn transform_body(self, header: &Header, body: &mut [u8]) -> Result<()> {
        match self {
            Transport::Tls => Ok(()),
            Transport::Legacy { secret } => crypto::apply_body_crypto(header, body, Some(secret)),
        }
    }
}

/// A packet without `TAC_PLUS_UNENCRYPTED_FLAG` arrived over TLS.
///
/// Its body was not read. A server answers with the ERROR reply for the packet
/// type and closes; a client closes (RFC 9887 §4).
#[derive(Debug, Clone)]
pub struct UnencryptedFlagMissing {
    /// Header of the refused packet. Only the flag was checked, nothing else.
    pub header: Header,
}

impl fmt::Display for UnencryptedFlagMissing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TACACS+ packet without TAC_PLUS_UNENCRYPTED_FLAG refused over TLS")
    }
}

impl std::error::Error for UnencryptedFlagMissing {}
