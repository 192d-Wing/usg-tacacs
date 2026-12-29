// SPDX-License-Identifier: Apache-2.0
//! TLS-only TACACS+ client library.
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
//! | AC-3 | Access Control | Implemented | 2026-01-31 | See functions below |
//! | AU-12 | Audit and Accountability | Implemented | 2026-01-31 | See functions below |
//! | AU-2 | Audit and Accountability | Implemented | 2026-01-31 | See functions below |
//! | IA-2 | Identification and Authentication | Implemented | 2026-01-31 | See functions below |
//! | IA-3 | Identification and Authentication | Implemented | 2026-01-31 | See functions below |
//! | SC-13 | System and Communications Protection | Implemented | 2026-01-31 | See functions below |
//! | SC-17 | System and Communications Protection | Implemented | 2026-01-31 | See functions below |
//! | SC-23 | System and Communications Protection | Implemented | 2026-01-31 | See functions below |
//! | SC-8 | System and Communications Protection | Implemented | 2026-01-31 | See functions below |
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
//!     "AC",
//!     "AU",
//!     "IA",
//!     "SC"
//!   ],
//!   "total_controls": 9,
//!   "file_path": "crates/tacacs-client-tls/src/lib.rs"
//! }
//! ```
//!
//! </details>
//!
//! This crate provides a secure TACACS+ client that uses TLS 1.3 exclusively
//! for transport security, per RFC 9887. Unlike legacy TACACS+, this client
//! does not use MD5 body obfuscation - all security is provided by the TLS layer.
//!
//! # Features
//!
//! - **TLS 1.3 Only**: Modern cryptography with forward secrecy
//! - **No MD5**: Eliminates weak MD5-based obfuscation
//! - **Mutual TLS**: Optional client certificate authentication
//! - **Full AAA Support**: Authentication, Authorization, and Accounting
//!
//! # Quick Start
//!
//! ```ignore
//! use usg_tacacs_client_tls::{TacacsClient, TlsClientConfig};
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//!     // Configure TLS
//!     let tls_config = TlsClientConfig::builder()
//!         .with_server_ca("./certs/ca.pem")?
//!         .with_client_cert("./certs/client.pem", "./certs/client-key.pem")?
//!         .build()?;
//!
//!     // Connect to TACACS+ server
//!     let mut client = TacacsClient::connect(
//!         "192.168.1.1:300",
//!         "tacacs.example.com",
//!         tls_config
//!     ).await?;
//!
//!     // Authenticate user
//!     let result = client.authenticate_pap("alice", "password123").await?;
//!     println!("Authentication: {:?}", result);
//!
//!     // Authorize command
//!     let authz = client.authorize_command("alice", "show", &["version"]).await?;
//!     println!("Authorization: {:?}", authz);
//!
//!     // Record accounting
//!     client.accounting_start("alice", "shell", "task-001").await?;
//!
//!     Ok(())
//! }
//! ```
//!
//! # Security Considerations
//!
//! ## TLS Configuration
//!
//! The client enforces TLS 1.3 only - no fallback to older TLS versions is
//! permitted. Server certificates must be validated against a trusted CA.
//!
//! ## Mutual TLS
//!
//! For highest security, configure client certificates for mutual TLS (mTLS)
//! authentication. This provides device-level authentication in addition to
//! user credentials.
//!
//! ## No MD5 Obfuscation
//!
//! Unlike legacy TACACS+ (RFC 8907), this client does not implement MD5-based
//! body obfuscation. The shared secret parameter used by legacy implementations
//! is not used - TLS provides all cryptographic protection.
//!
//! Every packet therefore carries `TAC_PLUS_UNENCRYPTED_FLAG`, as RFC 9887
//! section 4 requires. A reply without it ends the connection with an
//! [`UnencryptedFlagMissing`] error. Treat that error as a failed login (FAIL), not
//! as an unreachable server: it is no reason to try another method (RFC 8907
//! section 10.5.2). Servers that refuse the flag over TLS, such
//! as usg-tacacs-server up to 0.83, do not work with this client.
//!
//! # NIST SP 800-53 Compliance
//!
//! This implementation supports the following security controls:
//!
//! - **SC-8**: Transmission Confidentiality (TLS 1.3 encryption)
//! - **SC-13**: Cryptographic Protection (modern cipher suites)
//! - **SC-17**: PKI Certificates (X.509 validation)
//! - **SC-23**: Session Authenticity (mutual TLS)
//! - **IA-2**: User Authentication (TACACS+ authentication)
//! - **IA-3**: Device Identification (client certificates)
//! - **AC-3**: Access Enforcement (authorization)
//! - **AU-2/AU-12**: Audit Events (accounting records)
//!
//! # Protocol Reference
//!
//! - RFC 8907: TACACS+ Protocol
//! - RFC 9887: TACACS+ TLS 1.3

mod acct;
mod authen;
mod author;
mod client;
mod packet;
mod tls;

// Re-export main types
pub use acct::AcctResult;
pub use authen::{ACTION_ENABLE, ACTION_LOGIN, AuthenResult, SERVICE_ENABLE, SERVICE_LOGIN};
pub use author::AuthorResult;
pub use client::{DEFAULT_PORT, Session, TacacsClient};
pub use packet::FieldTooLong;
pub use tls::{TlsClientConfig, TlsClientConfigBuilder};

// Lets a caller tell a refused reply, which counts as FAIL, from other errors
// with `downcast_ref`
pub use usg_tacacs_proto::{Header, UnencryptedFlagMissing};

// Re-export accounting flags for custom accounting
pub use usg_tacacs_proto::{ACCT_FLAG_START, ACCT_FLAG_STOP, ACCT_FLAG_WATCHDOG};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_are_exported() {
        assert_eq!(DEFAULT_PORT, 300);
        assert_eq!(ACTION_LOGIN, 0x01);
        assert_eq!(ACTION_ENABLE, 0x02);
        assert_eq!(SERVICE_LOGIN, 0x01);
        assert_eq!(SERVICE_ENABLE, 0x02);
    }

    #[test]
    fn accounting_flags_exported() {
        assert_eq!(ACCT_FLAG_START, 0x02);
        assert_eq!(ACCT_FLAG_STOP, 0x04);
        assert_eq!(ACCT_FLAG_WATCHDOG, 0x08);
    }
}
