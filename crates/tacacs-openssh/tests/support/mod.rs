// SPDX-License-Identifier: Apache-2.0
//! A TACACS+ server with scripted behaviour, for the tests of both helpers.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{self, pki_types::PrivatePkcs8KeyDer};
use usg_tacacs_openssh::Config;

/// Longer than all limits of one helper run: 1 s for each step and for the close.
pub const LIMIT: Duration = Duration::from_secs(10);

/// Text in the replies of [`Behaviour::Fails`] and [`Behaviour::Denies`].
pub const PEER_TEXT: &str = "text-from-the-peer";

/// Text that would start a line of its own and colour it, if written as it is. It
/// follows [`PEER_TEXT`] and is part of the name in [`Behaviour::ForgedName`].
pub const FORGED: &str = "\nFORGED-LINE\x1b[31m";

/// What the server does. Its connections stay open in every case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code, reason = "each test target uses its own subset")]
pub enum Behaviour {
    SilentBeforeTls,
    SilentAfterTls,
    /// The certificate is for another name, which holds [`FORGED`].
    ForgedName,
    /// The first request gets a PASS, a second one nothing.
    SilentAfterFirstReply,
    /// PASS for every request; waits this long before TLS and before each reply.
    Slow(Duration),
    /// PASS without `TAC_PLUS_UNENCRYPTED_FLAG`.
    PassesUnflagged,
    /// PASS with field lengths that do not fit the body.
    PassesMalformed,
    /// ERROR status.
    Fails,
    /// FAIL status.
    Denies,
}

impl Behaviour {
    /// Flags and body of the reply. The first six bytes have the same meaning for
    /// authentication and authorization, where the second one is zero (RFC 8907
    /// §5.2 and §6.2).
    fn reply(self, packet_type: u8) -> (u8, Vec<u8>) {
        let authen = packet_type == 1;
        let with_text = |status| {
            let text = format!("{PEER_TEXT}{FORGED}");
            let mut body = vec![status, 0, 0, text.len() as u8, 0, 0];
            body.extend_from_slice(text.as_bytes());
            body
        };
        match self {
            Self::PassesUnflagged => (0, vec![1, 0, 0, 0, 0, 0]),
            Self::PassesMalformed => (1, vec![1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
            Self::Fails => (1, with_text(if authen { 0x07 } else { 0x11 })),
            Self::Denies => (1, with_text(if authen { 0x02 } else { 0x10 })),
            _ => (1, vec![1, 0, 0, 0, 0, 0]),
        }
    }
}

/// Aborts the server and removes the CA file on drop.
pub struct ScriptedServer {
    task: tokio::task::JoinHandle<()>,
    _ca_file: tempfile::NamedTempFile,
}

impl Drop for ScriptedServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Start the server and return the configuration of a client with a limit of 1 s.
pub async fn scripted_server(behaviour: Behaviour) -> (Config, ScriptedServer) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    if behaviour == Behaviour::ForgedName {
        let name = format!("evil.example{FORGED}").try_into().unwrap();
        params.subject_alt_names = vec![rcgen::SanType::DnsName(name)];
    }
    let cert = params.self_signed(&key).unwrap();
    let mut ca_file = tempfile::NamedTempFile::new().unwrap();
    ca_file.write_all(cert.pem().as_bytes()).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = Config {
        server: "127.0.0.1".to_string(),
        port: listener.local_addr().unwrap().port(),
        ca_cert: ca_file.path().to_path_buf(),
        client_cert: None,
        client_key: None,
        timeout_secs: 1,
    };
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        if behaviour == Behaviour::SilentBeforeTls {
            let _open = socket;
            return std::future::pending().await;
        }
        let (delay, replies) = match behaviour {
            Behaviour::SilentAfterTls => (Duration::ZERO, 0),
            Behaviour::SilentAfterFirstReply => (Duration::ZERO, 1),
            Behaviour::Slow(delay) => (delay, 2),
            _ => (Duration::ZERO, 2),
        };
        tokio::time::sleep(delay).await;
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let mut stream = match acceptor.accept(socket).await {
            Ok(stream) => stream,
            // The helper refuses the certificate.
            Err(_) if behaviour == Behaviour::ForgedName => return,
            Err(err) => panic!("TLS handshake: {err}"),
        };
        for _ in 0..replies {
            // The helper may close instead of sending a second request.
            if answer(&mut stream, behaviour, delay).await.is_err() {
                break;
            }
        }
        std::future::pending().await
    });
    let server = ScriptedServer {
        task,
        _ca_file: ca_file,
    };
    (config, server)
}

/// Read one request and send the scripted reply.
async fn answer<S>(stream: &mut S, behaviour: Behaviour, delay: Duration) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut header = [0u8; 8];
    stream.read_exact(&mut header).await?;
    let length = stream.read_u32().await?;
    let mut request = vec![0u8; length as usize];
    stream.read_exact(&mut request).await?;
    tokio::time::sleep(delay).await;

    let (flags, body) = behaviour.reply(header[1]);
    header[2] += 1;
    header[3] = flags;
    let mut packet = header.to_vec();
    packet.extend_from_slice(&(body.len() as u32).to_be_bytes());
    packet.extend_from_slice(&body);
    stream.write_all(&packet).await?;
    stream.flush().await
}
