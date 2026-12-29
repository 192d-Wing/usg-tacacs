// SPDX-License-Identifier: Apache-2.0
//! The built helpers without `--debug`: an error goes to stderr, never to stdout,
//! which sshd reads as authorized keys. `--timeout 0` gives an error before any
//! connection or TLS set-up.

use std::io::Write;
use std::process::{Command, Stdio};

const USER: &str = "alice-in-the-log";
const PASSWORD: &str = "secret-in-the-log";

#[test]
fn errors_go_to_stderr_without_user_or_password() {
    for (binary, user_argument) in [
        (env!("CARGO_BIN_EXE_tacacs-pam-helper"), None),
        (env!("CARGO_BIN_EXE_tacacs-authkeys"), Some(USER)),
    ] {
        let mut helper = Command::new(binary)
            .args(["--server", "192.0.2.1", "--ca", "/nonexistent/ca.pem"])
            .args(["--timeout", "0"])
            .args(user_argument)
            .env("PAM_USER", USER)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Only the PAM helper reads it; the other one may have ended already.
        let _ = writeln!(helper.stdin.take().unwrap(), "{PASSWORD}");
        let output = helper.wait_with_output().unwrap();
        let log = String::from_utf8(output.stderr).unwrap();

        assert!(!output.status.success(), "{binary}");
        assert!(output.stdout.is_empty(), "{binary}");
        assert!(log.contains("timeout must be at least 1 second"), "{log}");
        assert!(!log.contains(USER) && !log.contains(PASSWORD), "{log}");
    }
}
