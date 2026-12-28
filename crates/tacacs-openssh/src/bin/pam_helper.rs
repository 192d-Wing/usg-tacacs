// SPDX-License-Identifier: Apache-2.0
//! PAM authentication helper for TACACS+ over TLS.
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
//! | AC-3 | Access Control | Implemented | 2026-01-31 | See functions below |
//! | IA-2 | Identification and Authentication | Implemented | 2026-01-31 | See functions below |
//! | IA-5 | Identification and Authentication | Implemented | 2026-01-31 | See functions below |
//! | IA-6 | Identification and Authentication | Implemented | 2026-01-31 | See functions below |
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
//!     "IA",
//!     "SC"
//!   ],
//!   "total_controls": 5,
//!   "file_path": "crates/tacacs-openssh/src/bin/pam_helper.rs"
//! }
//! ```
//!
//! </details>
//!
//! This binary is designed to be called by pam_exec.so to authenticate
//! users via a TACACS+ server. It reads the password from stdin (via
//! PAM's expose_authtok) and the username from the PAM_USER environment
//! variable.
//!
//! # PAM Configuration
//!
//! Add to `/etc/pam.d/sshd` or your target PAM service:
//!
//! ```text
//! auth required pam_exec.so expose_authtok /usr/local/bin/tacacs-pam-helper \
//!     --server tacacs.example.com \
//!     --ca /etc/tacacs/ca.pem
//! ```
//!
//! # Environment Variables
//!
//! - `PAM_USER`: Username being authenticated (set by PAM)
//! - `PAM_RHOST`: Remote host (optional, for accounting)
//! - `PAM_TTY`: TTY name (optional, for accounting)
//!
//! # Exit Codes
//!
//! - 0: Authentication successful (PAM_SUCCESS)
//! - 1: Authentication failed (PAM_AUTH_ERR), also when the server's reply lacks
//!   `TAC_PLUS_UNENCRYPTED_FLAG`, or the user name or password is too long to send
//! - 2: Service unavailable (PAM_AUTHINFO_UNAVAIL), also when `--timeout` is reached
//! - 3: User unknown (PAM_USER_UNKNOWN)
//!
//! # NIST SP 800-53 Security Controls
//!
//! This helper implements the following security controls:
//!
//! - **IA-2 (Identification and Authentication)**: Provides centralized
//!   authentication via TACACS+ rather than local password files.
//!
//! - **IA-5 (Authenticator Management)**: Passwords are read from stdin
//!   (PAM expose_authtok) and transmitted securely via TLS. Passwords are
//!   never logged, stored, or exposed in command-line arguments.
//!
//! - **IA-6 (Authenticator Feedback)**: Returns generic pass/fail status
//!   without revealing whether the username exists.
//!
//! - **AC-3 (Access Enforcement)**: Optional `--authorize` flag enforces
//!   session authorization after successful authentication.
//!
//! - **SC-8 (Transmission Confidentiality)**: All TACACS+ communication
//!   uses TLS 1.3 encryption.

use anyhow::{Context, Result};
use clap::Parser;
use std::io::{self, BufRead};
use std::process::ExitCode;
use tracing::{debug, error, info, warn};
use usg_tacacs_client_tls::{FieldTooLong, UnencryptedFlagMissing};
use usg_tacacs_openssh::{
    Config, authenticate_pap, authorize_ssh_session, connect, init_logging, parse_args,
};

/// PAM authentication helper for TACACS+
#[derive(Parser, Debug)]
#[command(name = "tacacs-pam-helper")]
#[command(about = "Authenticate users via TACACS+ for PAM")]
#[command(version)]
struct Args {
    #[command(flatten)]
    common: usg_tacacs_openssh::config::CommonArgs,

    /// Also perform authorization check after authentication.
    #[arg(long)]
    authorize: bool,

    /// Enable debug logging to stderr.
    #[arg(long, short = 'd')]
    debug: bool,
}

/// PAM-compatible exit codes.
mod exit_codes {
    pub const PAM_SUCCESS: u8 = 0;
    pub const PAM_AUTH_ERR: u8 = 1;
    pub const PAM_AUTHINFO_UNAVAIL: u8 = 2;
    #[allow(dead_code)]
    pub const PAM_USER_UNKNOWN: u8 = 3;
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Args = parse_args();

    // Initialize logging
    init_logging(args.debug);

    match run(&args).await {
        Ok(true) => {
            info!("authentication successful");
            ExitCode::from(exit_codes::PAM_SUCCESS)
        }
        Ok(false) => {
            warn!("authentication failed");
            ExitCode::from(exit_codes::PAM_AUTH_ERR)
        }
        Err(e) => {
            error!("authentication error: {:#}", e);
            ExitCode::from(exit_code_for_error(&e))
        }
    }
}

/// PAM exit code for an error that ended the authentication.
///
/// RFC 8907 §10.5.2: a reply with the wrong `TAC_PLUS_UNENCRYPTED_FLAG` counts as
/// FAIL, so a caller that reads the exit code must not see "unavailable". Nor must it for
/// input that is too long to send: the server is not at fault. A PAM
/// stack must not depend on the difference: keep the module `required`, as in the
/// example above, so that every code except 0 denies.
///
/// # NIST Controls
/// - **IA-2 (Identification and Authentication)**: No error ends in success
fn exit_code_for_error(err: &anyhow::Error) -> u8 {
    let refused = err.downcast_ref::<UnencryptedFlagMissing>().is_some()
        || err.downcast_ref::<FieldTooLong>().is_some();
    if refused {
        exit_codes::PAM_AUTH_ERR
    } else {
        exit_codes::PAM_AUTHINFO_UNAVAIL
    }
}

async fn run(args: &Args) -> Result<bool> {
    // Get username from PAM environment
    let username = std::env::var("PAM_USER").context("PAM_USER environment variable not set")?;

    if username.is_empty() {
        anyhow::bail!("PAM_USER is empty");
    }

    debug!(username = %username, "authenticating user");

    // Read password from stdin (PAM expose_authtok)
    let password = read_password_from_stdin()?;

    if password.is_empty() {
        warn!("empty password provided");
        return Ok(false);
    }

    // Resolve configuration
    let config = args.common.resolve()?;
    log_in(&config, &username, &password, args.authorize).await
}

/// Authenticate a user, and authorize the session if `authorize` is set.
///
/// Every step has the time limit of the configuration; reaching it is an error,
/// never a success.
///
/// # NIST Controls
/// - **IA-2 (Identification and Authentication)**: Only a PASS from the server logs in
/// - **AC-3 (Access Enforcement)**: Authorization after a PASS, if requested
async fn log_in(config: &Config, username: &str, password: &str, authorize: bool) -> Result<bool> {
    // Connect to TACACS+ server
    let mut client = connect(config)
        .await
        .context("failed to connect to TACACS+ server")?;

    // Authenticate
    let auth_result = authenticate_pap(&mut client, username, password).await?;

    if !auth_result {
        debug!(username = %username, "PAP authentication failed");
        return Ok(false);
    }

    debug!(username = %username, "PAP authentication succeeded");

    // Optional authorization check
    if authorize {
        let authz_result = authorize_ssh_session(&mut client, username).await?;
        if !authz_result {
            warn!("SSH authorization denied");
            return Ok(false);
        }
        debug!(username = %username, "SSH authorization granted");
    }

    Ok(true)
}

/// Read password from stdin (for PAM expose_authtok).
///
/// PAM sends the password as the first line on stdin when using expose_authtok.
fn read_password_from_stdin() -> Result<String> {
    let stdin = io::stdin();
    let mut handle = stdin.lock();
    let mut password = String::new();

    handle
        .read_line(&mut password)
        .context("failed to read password from stdin")?;

    // Remove trailing newline
    if password.ends_with('\n') {
        password.pop();
    }
    if password.ends_with('\r') {
        password.pop();
    }

    Ok(password)
}

#[cfg(test)]
#[path = "../../tests/support/mod.rs"]
mod support;

#[cfg(test)]
mod tests {
    use super::support::{Behaviour, LIMIT, scripted_server};
    use super::*;
    use std::hash::{BuildHasher, Hasher, RandomState};
    use std::sync::LazyLock;

    /// A new value for each run. The scripted server does not check it.
    static PASSWORD: LazyLock<String> =
        LazyLock::new(|| RandomState::new().build_hasher().finish().to_string());

    #[test]
    fn exit_codes_are_correct() {
        assert_eq!(exit_codes::PAM_SUCCESS, 0);
        assert_eq!(exit_codes::PAM_AUTH_ERR, 1);
        assert_eq!(exit_codes::PAM_AUTHINFO_UNAVAIL, 2);
    }
    #[test]
    fn refused_reply_flag_is_an_authentication_failure() {
        let header = usg_tacacs_client_tls::Header {
            version: 0xC0,
            packet_type: 0x01,
            seq_no: 2,
            flags: 0,
            session_id: 1,
            length: 6,
        };
        let err = anyhow::Error::from(UnencryptedFlagMissing { header }).context("PAP");
        assert_eq!(exit_code_for_error(&err), exit_codes::PAM_AUTH_ERR);

        let other = anyhow::anyhow!("connection refused");
        assert_eq!(
            exit_code_for_error(&other),
            exit_codes::PAM_AUTHINFO_UNAVAIL
        );
    }

    /// A server that stops answering at any step denies within the time limits.
    #[tokio::test]
    async fn silent_server_denies() {
        for (behaviour, authorize) in [
            (Behaviour::SilentBeforeTls, false),
            (Behaviour::SilentAfterTls, false),
            (Behaviour::SilentAfterFirstReply, true),
        ] {
            let (config, _server) = scripted_server(behaviour).await;
            let login = tokio::time::timeout(LIMIT, log_in(&config, "alice", &PASSWORD, authorize));
            let err = login.await.expect("no time limit").unwrap_err();
            assert!(format!("{err:#}").contains("time limit"), "{err:#}");
            assert_eq!(exit_code_for_error(&err), exit_codes::PAM_AUTHINFO_UNAVAIL);
        }
    }

    /// The scripted PASS is a real one, so only the silence denies above.
    #[tokio::test]
    async fn pass_without_authorization_logs_in() {
        let (config, _server) = scripted_server(Behaviour::SilentAfterFirstReply).await;
        assert!(log_in(&config, "alice", &PASSWORD, false).await.unwrap());
    }
    /// The limit is for each step. A server that needs most of it every time still
    /// logs the user in, although the whole run takes longer than one limit.
    #[tokio::test]
    async fn slow_server_logs_in() {
        let delay = std::time::Duration::from_millis(1200);
        let (mut config, _server) = scripted_server(Behaviour::Slow(delay)).await;
        config.timeout_secs = 3;
        let start = std::time::Instant::now();
        assert!(log_in(&config, "alice", &PASSWORD, true).await.unwrap());
        assert!(start.elapsed() > config.timeout().unwrap());
    }

    /// Input that does not fit its field denies, and the error does not repeat it.
    #[tokio::test]
    async fn over_long_input_denies() {
        let long = "x".repeat(256);
        for (user, password) in [("alice", long.as_str()), (&long, PASSWORD.as_str())] {
            let (config, _server) =
                scripted_server(Behaviour::Slow(std::time::Duration::ZERO)).await;
            let login = log_in(&config, user, password, false).await;
            let err = login.unwrap_err();
            assert_eq!(exit_code_for_error(&err), exit_codes::PAM_AUTH_ERR);
            let text = format!("{err:#}");
            assert!(text.contains("too long") && !text.contains("xxx"), "{text}");
        }
    }
}
