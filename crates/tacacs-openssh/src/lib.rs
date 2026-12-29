// SPDX-License-Identifier: Apache-2.0
//! OpenSSH integration for TACACS+ authentication and authorization.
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
//! | AC-17 | Access Control | Implemented | 2026-01-31 | See functions below |
//! | AC-3 | Access Control | Implemented | 2026-01-31 | See functions below |
//! | AC-6 | Access Control | Implemented | 2026-01-31 | See functions below |
//! | AU-12 | Audit and Accountability | Implemented | 2026-01-31 | See functions below |
//! | AU-2 | Audit and Accountability | Implemented | 2026-01-31 | See functions below |
//! | AU-3 | Audit and Accountability | Implemented | 2026-01-31 | See functions below |
//! | AU-9 | Audit and Accountability | Partial | 2026-12-27 | [`init_logging`] |
//! | CM-5 | Configuration Management | Implemented | 2026-01-31 | See functions below |
//! | IA-2 | Identification and Authentication | Implemented | 2026-01-31 | See functions below |
//! | IA-3 | Identification and Authentication | Implemented | 2026-01-31 | See functions below |
//! | IA-5 | Identification and Authentication | Implemented | 2026-01-31 | See functions below |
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
//!   "last_validation": "2026-12-27",
//!   "control_families": [
//!     "AC",
//!     "AU",
//!     "CM",
//!     "IA",
//!     "SC"
//!   ],
//!   "total_controls": 13,
//!   "file_path": "crates/tacacs-openssh/src/lib.rs"
//! }
//! ```
//!
//! </details>
//!
//! This crate provides helper utilities for integrating OpenSSH with a TACACS+
//! server over TLS. It includes:
//!
//! - **PAM Helper**: A binary for PAM authentication via TACACS+
//! - **AuthorizedKeysCommand**: A binary for fetching SSH public keys via TACACS+
//! - **Session Accounting**: Record SSH session start/stop events
//!
//! # OpenSSH Configuration
//!
//! ## PAM Authentication
//!
//! Configure PAM to use the TACACS+ helper in `/etc/pam.d/sshd`:
//!
//! ```text
//! auth required pam_exec.so expose_authtok /usr/local/bin/tacacs-pam-helper \
//!     --server tacacs.example.com:300 \
//!     --ca /etc/tacacs/ca.pem \
//!     --client-cert /etc/tacacs/client.pem \
//!     --client-key /etc/tacacs/client-key.pem
//! ```
//!
//! ## AuthorizedKeysCommand
//!
//! Configure sshd to fetch authorized keys via TACACS+ in `/etc/ssh/sshd_config`:
//!
//! ```text
//! AuthorizedKeysCommand /usr/local/bin/tacacs-authkeys \
//!     --server tacacs.example.com:300 \
//!     --ca /etc/tacacs/ca.pem \
//!     %u
//! AuthorizedKeysCommandUser nobody
//! ```
//!
//! # Security
//!
//! - All communication uses TLS 1.3 (no MD5 obfuscation)
//! - Supports mutual TLS for device authentication
//! - Credentials are never logged or stored
//!
//! # NIST SP 800-53 Security Controls
//!
//! This crate implements the following NIST security controls:
//!
//! - **IA-2 (Identification and Authentication)**: Provides centralized user
//!   authentication for SSH access via TACACS+ PAP. Users are authenticated
//!   against a central authentication server rather than local accounts.
//!
//! - **IA-3 (Device Identification and Authentication)**: Supports mutual TLS
//!   (mTLS) client certificates to authenticate the SSH server/device to the
//!   TACACS+ server before processing authentication requests.
//!
//! - **IA-5 (Authenticator Management)**: Passwords are transmitted securely
//!   via TLS 1.3 encryption. Credentials are never logged, stored locally,
//!   or exposed in process arguments.
//!
//! - **AC-3 (Access Enforcement)**: Enforces authorization decisions for SSH
//!   sessions and commands. Users must be explicitly authorized for shell access.
//!
//! - **AC-17 (Remote Access)**: Controls remote SSH access by centralizing
//!   authentication and authorization decisions at the TACACS+ server.
//!
//! - **AU-2 (Audit Events)**: Generates audit records for SSH session start/stop
//!   events via TACACS+ accounting, enabling centralized session tracking.
//!
//! - **AU-12 (Audit Generation)**: SSH session accounting records include
//!   username, task ID, elapsed time, and data transfer statistics.
//!
//! - **SC-8 (Transmission Confidentiality)**: All TACACS+ communication uses
//!   TLS 1.3 encryption with no fallback to legacy MD5 obfuscation.

pub mod config;

pub use config::{CommonArgs, Config};

use anyhow::{Context, Result};
use clap::Parser;
use std::io::{self, Write};

use tokio::time::timeout;
use usg_tacacs_client_tls::{
    AcctResult, AuthenResult, AuthorResult, TacacsClient, TlsClientConfig,
};

/// Authenticate a user via TACACS+ PAP.
///
/// Returns `Ok(true)` if authentication succeeds, `Ok(false)` if it fails,
/// or an error if there's a communication problem.
///
/// # NIST Controls
/// - **IA-2 (Identification and Authentication)**: Verifies user identity
/// - **IA-5 (Authenticator Management)**: Password protected by TLS
pub async fn authenticate_pap(
    client: &mut TacacsClient,
    username: &str,
    password: &str,
) -> Result<bool> {
    let result = client.authenticate_pap(username, password).await?;

    match result {
        AuthenResult::Pass { .. } => Ok(true),
        AuthenResult::Fail { .. } => Ok(false),
        AuthenResult::Error { server_msg } => {
            // Text from the peer: only for --debug, not for the default log.
            tracing::debug!(server_msg = %server_msg, "server reported an error");
            anyhow::bail!("TACACS+ server reported an authentication error")
        }
        _ => Ok(false),
    }
}

/// Authorize an SSH session for a user.
///
/// Checks if the user is allowed to start an SSH shell session.
///
/// # NIST Controls
/// - **AC-3 (Access Enforcement)**: Enforces session authorization
/// - **AC-17 (Remote Access)**: Controls remote shell access
pub async fn authorize_ssh_session(client: &mut TacacsClient, username: &str) -> Result<bool> {
    let result = client
        .authorize_service(username, "shell", Some("ssh"), &[])
        .await?;

    match result {
        AuthorResult::PassAdd { .. } | AuthorResult::PassReplace { .. } => Ok(true),
        AuthorResult::Fail { .. } => Ok(false),
        AuthorResult::Error { server_msg, .. } => {
            tracing::debug!(server_msg = %server_msg, "server reported an error");
            anyhow::bail!("TACACS+ server reported an authorization error")
        }
    }
}

/// Authorize a specific SSH command for a user.
///
/// Used for command authorization in restricted shells or forced commands.
///
/// # NIST Controls
/// - **AC-3 (Access Enforcement)**: Enforces command-level authorization
/// - **AC-6 (Least Privilege)**: Restricts commands to authorized set
/// - **CM-5 (Access Restrictions for Change)**: Controls configuration commands
pub async fn authorize_ssh_command(
    client: &mut TacacsClient,
    username: &str,
    command: &str,
    args: &[&str],
) -> Result<bool> {
    let result = client.authorize_command(username, command, args).await?;

    match result {
        AuthorResult::PassAdd { .. } | AuthorResult::PassReplace { .. } => Ok(true),
        AuthorResult::Fail { .. } => Ok(false),
        AuthorResult::Error { server_msg, .. } => {
            anyhow::bail!("TACACS+ command authorization error: {}", server_msg)
        }
    }
}

/// Record SSH session start.
///
/// Call this when an SSH session begins to create an accounting record.
///
/// # NIST Controls
/// - **AU-2 (Audit Events)**: Records session start event
/// - **AU-12 (Audit Generation)**: Generates accounting record
pub async fn accounting_session_start(
    client: &mut TacacsClient,
    username: &str,
    task_id: &str,
    remote_addr: Option<&str>,
) -> Result<()> {
    let result = client.accounting_start(username, "shell", task_id).await?;

    match result {
        AcctResult::Success { .. } => {
            tracing::debug!(
                username = username,
                task_id = task_id,
                remote_addr = remote_addr,
                "SSH session start recorded"
            );
            Ok(())
        }
        AcctResult::Error { server_msg } => {
            anyhow::bail!("TACACS+ accounting error: {}", server_msg)
        }
    }
}

/// Record SSH session end.
///
/// Call this when an SSH session ends to complete the accounting record.
///
/// # NIST Controls
/// - **AU-2 (Audit Events)**: Records session end event
/// - **AU-3 (Content of Audit Records)**: Includes elapsed time, bytes transferred
/// - **AU-12 (Audit Generation)**: Completes session accounting record
pub async fn accounting_session_stop(
    client: &mut TacacsClient,
    username: &str,
    task_id: &str,
    elapsed_seconds: u32,
    bytes_in: u64,
    bytes_out: u64,
) -> Result<()> {
    let result = client
        .accounting_stop(
            username,
            "shell",
            task_id,
            elapsed_seconds,
            0, // status = success
            bytes_in,
            bytes_out,
        )
        .await?;

    match result {
        AcctResult::Success { .. } => {
            tracing::debug!(
                username = username,
                task_id = task_id,
                elapsed = elapsed_seconds,
                "SSH session stop recorded"
            );
            Ok(())
        }
        AcctResult::Error { server_msg } => {
            anyhow::bail!("TACACS+ accounting error: {}", server_msg)
        }
    }
}

/// `text` with every control character and line break written as an escape.
fn escape_controls(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        // U+2028 and U+2029 break lines, but are not in the control category.
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            escaped.extend(c.escape_default());
        } else {
            escaped.push(c);
        }
    }
    escaped
}

/// Stderr for log events. The subscriber writes each event with one call, and only
/// the line break at its end is kept as it is.
///
/// # NIST Controls
/// - **AU-9 (Protection of Audit Information)**: Logged text cannot forge a line
struct StderrLines;

impl Write for StderrLines {
    fn write(&mut self, event: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(event);
        let line = text.strip_suffix('\n').unwrap_or(&text);
        let line = format!("{}\n", escape_controls(line));
        io::stderr().write_all(line.as_bytes())?;
        Ok(event.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stderr().flush()
    }
}

/// Parse the command line, or end the process as [`Parser::parse`] does.
///
/// The message of a refused command line repeats the argument or environment value,
/// so it is written as one line with escapes. `--help` and `--version` are unchanged.
pub fn parse_args<A: Parser>() -> A {
    match A::try_parse() {
        Ok(args) => args,
        Err(err) if err.use_stderr() => {
            eprintln!("{}", escape_controls(err.render().to_string().trim_end()));
            std::process::exit(err.exit_code())
        }
        Err(help) => help.exit(),
    }
}

/// Log to stderr: warnings and errors, or everything from DEBUG with `debug`.
///
/// RFC 9887 §4: a client that refuses a reply SHOULD log it, so this does not
/// depend on `--debug`. Nothing goes to stdout, which sshd reads as keys.
///
/// An error can hold text from the peer, such as the names in its certificate, and
/// `--debug` adds the user name and the server's messages. `StderrLines` keeps
/// each event on one line.
pub fn init_logging(debug: bool) {
    let level = if debug {
        tracing::Level::DEBUG
    } else {
        tracing::Level::WARN
    };
    tracing_subscriber::fmt()
        .with_writer(|| StderrLines)
        .with_ansi(false)
        .with_max_level(level)
        .init();
}

/// Create a TACACS+ client from configuration.
///
/// `config.timeout_secs` limits the connection set-up, TLS handshake included, and
/// again each later exchange of the client.
///
/// # NIST Controls
/// - **SC-8 (Transmission Confidentiality)**: Establishes TLS 1.3 connection
/// - **SC-23 (Session Authenticity)**: Validates server certificate
/// - **IA-3 (Device Identification)**: Optional mTLS client authentication
pub async fn connect(config: &Config) -> Result<TacacsClient> {
    let limit = config.timeout()?;
    let mut tls_builder = TlsClientConfig::builder().with_server_ca(&config.ca_cert)?;

    if let (Some(cert), Some(key)) = (&config.client_cert, &config.client_key) {
        tls_builder = tls_builder.with_client_cert(cert, key)?;
    }

    let tls_config = tls_builder.build()?;

    let addr = format!("{}:{}", config.server, config.port);
    let connecting = TacacsClient::connect(&addr, &config.server, tls_config);
    let mut client = timeout(limit, connecting)
        .await
        .context("time limit for connecting reached")??;
    client.set_exchange_timeout(limit);
    Ok(client)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_defaults() {
        let config = Config {
            server: "tacacs.example.com".to_string(),
            port: 300,
            ca_cert: "/etc/tacacs/ca.pem".into(),
            client_cert: None,
            client_key: None,
            timeout_secs: 30,
        };

        assert_eq!(config.port, 300);
        assert_eq!(config.timeout_secs, 30);
    }
    #[test]
    fn controls_and_line_breaks_are_escaped() {
        assert_eq!(
            escape_controls("a\r\nb\x1b[31m\u{85}\u{2028}\u{2029}\0"),
            r"a\r\nb\u{1b}[31m\u{85}\u{2028}\u{2029}\u{0}"
        );
        assert_eq!(escape_controls("Jörg 'x' \\ ok"), "Jörg 'x' \\ ok");
    }
}
