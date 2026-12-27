// SPDX-License-Identifier: Apache-2.0
//! The built helpers against servers that fail in every way. Whatever happens,
//! `tacacs-authkeys` prints nothing to stdout, which sshd reads as keys, and no
//! password reaches a log. Without `--debug` no user name and no message from the
//! server does either. Text from the peer or the user never starts a line.
//!
//! In a build of the whole workspace rustls has two crypto providers, and the
//! helpers panic at TLS set-up. The exit codes and messages are then not checked.
//! `cargo test -p usg-tacacs-openssh` checks everything.

mod support;

use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use support::{Behaviour, FORGED, LIMIT, PEER_TEXT, scripted_server};
use usg_tacacs_openssh::Config;

const PAM: &str = env!("CARGO_BIN_EXE_tacacs-pam-helper");
const KEYS: &str = env!("CARGO_BIN_EXE_tacacs-authkeys");
const USER: &str = "alice-in-the-log";
const PASSWORD: &str = "secret-in-the-log";

/// Run a helper to its end, with a user, a password and `extra` arguments.
fn run(binary: &str, extra: &[&str], environment: &[(&str, &str)]) -> Output {
    let user = format!("{USER}{FORGED}");
    let mut command = Command::new(binary);
    command.args(extra);
    if binary == KEYS {
        command.arg(&user);
    }
    let mut helper = command
        .env("PAM_USER", &user)
        .envs(environment.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Only the PAM helper reads it; the other one may have ended already.
    let _ = writeln!(helper.stdin.take().unwrap(), "{PASSWORD}");
    let start = Instant::now();
    while helper.try_wait().unwrap().is_none() {
        if start.elapsed() > LIMIT {
            helper.kill().unwrap();
            panic!("{binary} did not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    helper.wait_with_output().unwrap()
}

/// Nothing in the log forges a line or controls the terminal.
fn assert_no_raw_controls(log: &str) {
    let raw = |c: char| c != '\n' && c.is_control();
    assert!(!log.contains(raw), "{log:?}");
    assert!(!log.contains("\nFORGED-LINE"), "{log:?}");
}

/// Run a helper against the server of `config`, and check its output.
fn check(binary: &str, config: &Config, debug: bool, code: i32, reason: &str) {
    let port = config.port.to_string();
    let limit = config.timeout_secs.to_string();
    let mut args = vec!["--server", &config.server, "--port", &port];
    args.extend(["--ca", config.ca_cert.to_str().unwrap()]);
    args.extend(["--timeout", &limit]);
    if debug {
        args.push("--debug");
    }
    let output = run(binary, &args, &[]);
    let log = String::from_utf8(output.stderr).unwrap();
    assert!(output.stdout.is_empty(), "{binary} printed to stdout");
    assert!(!log.contains(PASSWORD), "{log}");
    assert_no_raw_controls(&log);
    if log.contains("CryptoProvider") {
        assert_eq!(output.status.code(), Some(101));
        return;
    }
    assert_eq!(output.status.code(), Some(code), "{binary}: {log}");
    assert!(log.contains(reason), "{binary}: {log}");
    if debug {
        let user = format!(r"{USER}\nFORGED-LINE");
        assert!(log.contains(&user), "{log}");
    } else {
        assert!(!log.contains(USER) && !log.contains(PEER_TEXT), "{log}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn failing_servers_give_no_output_and_no_secret() {
    use Behaviour::*;
    for (behaviour, pam_code, keys_code, reason) in [
        (SilentBeforeTls, 2, 1, "time limit"),
        (SilentAfterTls, 2, 1, "time limit"),
        (ForgedName, 2, 1, r"evil.example\nFORGED-LINE"),
        (PassesUnflagged, 1, 1, "without TAC_PLUS_UNENCRYPTED_FLAG"),
        (PassesMalformed, 2, 1, "reply body truncated"),
        (Fails, 2, 1, "server reported an"),
        // No error: the user has no keys, and the helper has nothing to report.
        (Denies, 1, 0, ""),
    ] {
        for (binary, code) in [(PAM, pam_code), (KEYS, keys_code)] {
            for debug in [false, true] {
                let (config, _server) = scripted_server(behaviour).await;
                let checked = tokio::task::spawn_blocking(move || {
                    check(binary, &config, debug, code, reason)
                });
                checked.await.unwrap();
            }
        }
    }
}

/// Nobody listens, or the peer does not speak TLS.
#[tokio::test(flavor = "multi_thread")]
async fn unusable_servers_give_no_output_and_no_secret() {
    let (mut config, server) = scripted_server(Behaviour::SilentBeforeTls).await;
    let plain = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let plain_port = plain.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for socket in plain.incoming().take(2) {
            socket.unwrap().write_all(b"220 not TLS\r\n").unwrap();
        }
    });
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);

    for (port, reason) in [(closed_port, "refused"), (plain_port, "TLS handshake")] {
        config.port = port;
        for (binary, code) in [(PAM, 2), (KEYS, 1)] {
            let config = config.clone();
            let checked =
                tokio::task::spawn_blocking(move || check(binary, &config, false, code, reason));
            checked.await.unwrap();
        }
    }
    drop(server);
}

/// 0 is refused from the environment and from a file too. `default_logging.rs`
/// covers the command line.
#[test]
fn zero_timeout_is_refused_from_environment_and_file() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(br#"{"server":"192.0.2.1","ca_cert":"/nonexistent","timeout_secs":0}"#)
        .unwrap();
    let path = file.path().to_str().unwrap();
    let server = ["--server", "192.0.2.1", "--ca", "/nonexistent"];
    let with_file = [server.as_slice(), &["--config", path]].concat();
    for (binary, code) in [(PAM, 2), (KEYS, 1)] {
        for output in [
            run(binary, &server, &[("TACACS_TIMEOUT", "0")]),
            run(binary, &with_file, &[]),
        ] {
            let log = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(code), "{log}");
            assert!(output.stdout.is_empty());
            assert!(log.contains("timeout must be at least 1 second"), "{log}");
            assert!(!log.contains(USER) && !log.contains(PASSWORD), "{log}");
        }
    }
}

/// A refused command line or environment value is repeated with escapes, and the
/// exit code stays the one of clap. `--help` keeps its lines.
#[test]
fn refused_arguments_are_escaped() {
    let port = format!("x{FORGED}");
    let option = format!("--no-such{FORGED}");
    for binary in [PAM, KEYS] {
        for output in [
            run(binary, &["--port", &port], &[]),
            run(binary, &[&option], &[]),
            run(binary, &[], &[("TACACS_PORT", &port)]),
        ] {
            let log = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(2), "{log}");
            assert!(output.stdout.is_empty(), "{binary}");
            assert!(log.contains(r"\nFORGED-LINE"), "{log}");
            assert_no_raw_controls(&log);
        }
        let help = run(binary, &["--help"], &[]);
        assert_eq!(help.status.code(), Some(0));
        let text = String::from_utf8(help.stdout).unwrap();
        assert!(text.contains("\nUsage: "), "{text}");
    }
}
