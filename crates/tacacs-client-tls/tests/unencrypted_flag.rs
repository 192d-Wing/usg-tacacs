// SPDX-License-Identifier: Apache-2.0
//! The client against a scripted TLS server: `TAC_PLUS_UNENCRYPTED_FLAG` on every
//! packet (RFC 9887 §4), and what happens to a reply that does not fit.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::Write;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{self, pki_types::PrivatePkcs8KeyDer};
use usg_tacacs_client_tls::{
    AcctResult, AuthenResult, AuthorResult, TacacsClient, TlsClientConfig, UnencryptedFlagMissing,
};
use usg_tacacs_proto::header::{read_header, write_header};
use usg_tacacs_proto::{FLAG_UNENCRYPTED, Header, TYPE_ACCT, TYPE_AUTHEN, TYPE_AUTHOR, VERSION};

const WAIT: Duration = Duration::from_secs(5);

/// A new value for each run. The scripted server does not check it.
static PASSWORD: LazyLock<String> =
    LazyLock::new(|| RandomState::new().build_hasher().finish().to_string());

/// What the server saw: request headers, and the connections that came after the
/// first one ended.
struct Seen {
    requests: Vec<Header>,
    more_connections: usize,
}

/// A body that passes for each packet type, in the field order of RFC 8907.
fn pass_body(packet_type: u8) -> &'static [u8] {
    match packet_type {
        TYPE_AUTHEN => b"\x01\x00\x00\x02\x00\x00ok",
        TYPE_AUTHOR => b"\x01\x01\x00\x02\x00\x00\x0aokpriv-lvl=1",
        _ => b"\x00\x02\x00\x00\x01ok",
    }
}

/// The correct reply to `request`.
fn good_reply(request: &Header) -> (Header, Vec<u8>) {
    let body = pass_body(request.packet_type).to_vec();
    let mut header = request.response(body.len() as u32).unwrap();
    header.flags = FLAG_UNENCRYPTED;
    (header, body)
}

/// Serve one connection. `reply` gives the answer to each request, or `None` to
/// stay silent.
async fn serve<F>(mut reply: F) -> (TacacsClient, JoinHandle<Seen>)
where
    F: FnMut(&Header) -> Option<(Header, Vec<u8>)> + Send + 'static,
{
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut ca_file = tempfile::NamedTempFile::new().unwrap();
    ca_file.write_all(cert.pem().as_bytes()).unwrap();
    let server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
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
    let addr = listener.local_addr().unwrap().to_string();

    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let mut stream = acceptor.accept(socket).await.unwrap();
        let mut requests = Vec::new();
        // Ends when the client closes; every test keeps to a few requests.
        while let Ok(header) = read_header(&mut stream).await {
            let mut body = vec![0u8; header.length as usize];
            stream.read_exact(&mut body).await.unwrap();
            if let Some((reply_header, reply_body)) = reply(&header) {
                write_header(&mut stream, &reply_header).await.unwrap();
                stream.write_all(&reply_body).await.unwrap();
                stream.flush().await.unwrap();
            }
            requests.push(header);
        }
        let more = timeout(Duration::from_millis(200), listener.accept()).await;
        Seen {
            requests,
            more_connections: usize::from(more.is_ok()),
        }
    });

    let config = TlsClientConfig::builder()
        .with_server_ca(ca_file.path())
        .unwrap()
        .build()
        .unwrap();
    let client = TacacsClient::connect(&addr, "localhost", config)
        .await
        .unwrap();
    (client, server)
}

/// The server ends only after the client has closed the connection.
async fn finish(server: JoinHandle<Seen>) -> Seen {
    timeout(WAIT, server)
        .await
        .expect("client did not close the connection")
        .unwrap()
}

#[tokio::test]
async fn every_request_has_the_flag_and_replies_are_parsed() {
    let (mut client, server) = serve(|request| Some(good_reply(request))).await;

    let pap = client.authenticate_pap("alice", &PASSWORD).await.unwrap();
    assert!(matches!(pap, AuthenResult::Pass { server_msg } if server_msg == "ok"));
    let (mut session, start) = client.authenticate_ascii_start("alice").await.unwrap();
    assert!(matches!(start, AuthenResult::Pass { .. }));
    client.continue_authen(&mut session, b"pw").await.unwrap();
    assert_eq!(session.seq_no, 5);
    let author = client.authorize_command("alice", "show", &[]).await;
    assert!(
        matches!(author.unwrap(), AuthorResult::PassAdd { args, .. } if args == ["priv-lvl=1"])
    );
    let acct = client.accounting_start("alice", "shell", "1").await;
    assert!(matches!(acct.unwrap(), AcctResult::Success { server_msg } if server_msg == "ok"));

    drop(client);
    let seen = finish(server).await;
    let sent: Vec<_> = seen
        .requests
        .iter()
        .map(|header| (header.packet_type, header.seq_no, header.flags))
        .collect();
    assert_eq!(
        sent,
        [
            (TYPE_AUTHEN, 1, FLAG_UNENCRYPTED),
            (TYPE_AUTHEN, 1, FLAG_UNENCRYPTED),
            (TYPE_AUTHEN, 3, FLAG_UNENCRYPTED),
            (TYPE_AUTHOR, 1, FLAG_UNENCRYPTED),
            (TYPE_ACCT, 1, FLAG_UNENCRYPTED),
        ]
    );
    assert!(seen.requests.iter().all(|header| header.version == VERSION));
}

/// A PASS without the flag is no PASS: typed error, connection closed, client
/// unusable, and no second connection.
#[tokio::test]
async fn pass_reply_without_the_flag_ends_the_connection() {
    let (mut client, server) = serve(|request| {
        let (mut header, body) = good_reply(request);
        header.flags = 0;
        Some((header, body))
    })
    .await;

    let err = client
        .authenticate_pap("alice", &PASSWORD)
        .await
        .unwrap_err();
    assert!(err.downcast_ref::<UnencryptedFlagMissing>().is_some());
    let err = client
        .authenticate_pap("alice", &PASSWORD)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("connection is closed"));

    // The client is still alive here, so the server saw a real close.
    let seen = finish(server).await;
    assert_eq!(seen.requests.len(), 1);
    assert_eq!(seen.more_connections, 0);
    drop(client);
}

/// The same for the other packet types: neither a permitted command nor a
/// recorded accounting start comes from a reply without the flag.
#[tokio::test]
async fn author_and_acct_replies_without_the_flag_are_refused() {
    for packet_type in [TYPE_AUTHOR, TYPE_ACCT] {
        let (mut client, server) = serve(|request| {
            let (mut header, body) = good_reply(request);
            header.flags = !FLAG_UNENCRYPTED;
            Some((header, body))
        })
        .await;
        let err = if packet_type == TYPE_AUTHOR {
            let result = client.authorize_command("alice", "show", &[]).await;
            result.unwrap_err()
        } else {
            let result = client.accounting_start("alice", "shell", "1").await;
            result.unwrap_err()
        };
        assert!(err.downcast_ref::<UnencryptedFlagMissing>().is_some());
        let seen = finish(server).await;
        assert_eq!(seen.requests.len(), 1);
        assert_eq!(seen.more_connections, 0);
    }
}

/// The flag is checked on every reply, not only on the first one.
#[tokio::test]
async fn flag_lost_in_mid_session_ends_the_connection() {
    let (mut client, server) = serve(|request| {
        let (mut header, body) = good_reply(request);
        if request.seq_no > 1 {
            header.flags = 0;
        }
        Some((header, body))
    })
    .await;

    let (mut session, _) = client.authenticate_ascii_start("alice").await.unwrap();
    let err = client
        .continue_authen(&mut session, b"pw")
        .await
        .unwrap_err();
    assert!(err.downcast_ref::<UnencryptedFlagMissing>().is_some());
    assert_eq!(session.seq_no, 3, "a failed exchange does not advance");
    assert_eq!(finish(server).await.requests.len(), 2);
}

#[tokio::test]
async fn reply_that_does_not_fit_the_request_ends_the_connection() {
    let faults: [fn(&mut Header); 5] = [
        |header| header.packet_type = TYPE_ACCT,
        |header| header.session_id = header.session_id.wrapping_add(1),
        |header| header.seq_no = 4,
        |header| header.version = 0xD0,
        |header| header.length = u32::MAX,
    ];
    for fault in faults {
        let (mut client, server) = serve(move |request| {
            let (mut header, body) = good_reply(request);
            fault(&mut header);
            Some((header, body))
        })
        .await;
        assert!(client.authenticate_pap("alice", &PASSWORD).await.is_err());
        assert!(client.authenticate_pap("alice", &PASSWORD).await.is_err());
        assert_eq!(finish(server).await.requests.len(), 1);
    }
}

/// A malformed body is an error, never a panic or a result, and it ends the
/// connection as every other failed exchange does.
#[tokio::test]
async fn malformed_reply_bodies_end_the_connection() {
    for packet_type in [TYPE_AUTHEN, TYPE_AUTHOR, TYPE_ACCT] {
        let (mut client, server) = serve(|request| {
            let (mut header, _) = good_reply(request);
            let body = vec![0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
            header.length = body.len() as u32;
            Some((header, body))
        })
        .await;
        let failed = match packet_type {
            TYPE_AUTHEN => client.authenticate_pap("alice", &PASSWORD).await.is_err(),
            TYPE_AUTHOR => client
                .authorize_command("alice", "show", &[])
                .await
                .is_err(),
            _ => client
                .accounting_start("alice", "shell", "1")
                .await
                .is_err(),
        };
        assert!(failed);
        let err = client
            .authenticate_pap("alice", &PASSWORD)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("connection is closed"));
        assert_eq!(finish(server).await.requests.len(), 1);
    }
}

/// Input that does not fit its length field is an error, and nothing is sent. The
/// connection stays usable, since no exchange has started.
#[tokio::test]
async fn over_long_input_is_never_sent() {
    let (mut client, server) = serve(|request| Some(good_reply(request))).await;
    let long = "x".repeat(256);
    let args = vec!["x"; 254];

    assert!(client.authenticate_pap(&long, &PASSWORD).await.is_err());
    assert!(client.authenticate_pap("alice", &long).await.is_err());
    assert!(client.authenticate_enable("alice", &long, 1).await.is_err());
    // The CHAP ID takes one byte of the field.
    let chap = client.authenticate_chap("alice", 1, &[0; 255]).await;
    assert!(chap.is_err());
    assert!(client.authenticate_ascii_start(&long).await.is_err());
    // With "cmd-arg=" in front, 247 bytes are the most for one argument.
    let arg = "x".repeat(248);
    assert!(
        client
            .authorize_command("alice", "cat", &[&arg])
            .await
            .is_err()
    );
    // "service=shell" and "cmd=cat" count as arguments too.
    assert!(
        client
            .authorize_command("alice", "cat", &args)
            .await
            .is_err()
    );
    assert!(
        client
            .accounting_start("alice", "shell", &long)
            .await
            .is_err()
    );
    let mut session = client.new_session();
    let message = vec![b'x'; 65_536];
    assert!(
        client
            .continue_authen(&mut session, &message)
            .await
            .is_err()
    );

    assert!(
        client
            .authorize_command("alice", "cat", &[&arg[1..]])
            .await
            .is_ok()
    );
    assert!(
        client
            .authorize_command("alice", "cat", &args[1..])
            .await
            .is_ok()
    );
    drop(client);
    assert_eq!(finish(server).await.requests.len(), 2);
}

/// A server that completes TLS and stays silent ends the exchange at its limit.
#[tokio::test]
async fn exchange_ends_at_its_time_limit() {
    let (mut client, server) = serve(|_| None).await;
    client.set_exchange_timeout(Duration::from_millis(100));

    let login = timeout(WAIT, client.authenticate_pap("alice", &PASSWORD));
    let err = login.await.expect("no time limit").unwrap_err();
    assert!(format!("{err:#}").contains("time limit"));
    let err = client
        .authenticate_pap("alice", &PASSWORD)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("connection is closed"));
    // The client is still alive here, so it closed the connection itself.
    assert_eq!(finish(server).await.requests.len(), 1);
    drop(client);
}

/// A late reply to an abandoned request must not answer the next one.
#[tokio::test]
async fn abandoned_exchange_leaves_the_client_unusable() {
    let (mut client, server) = serve(|_| None).await;

    let abandoned = timeout(
        Duration::from_millis(100),
        client.authenticate_pap("alice", &PASSWORD),
    )
    .await;
    assert!(abandoned.is_err());
    let next = timeout(WAIT, client.authenticate_pap("bob", &PASSWORD)).await;
    let err = next.expect("the client waits for a reply").unwrap_err();
    assert!(err.to_string().contains("connection is closed"));

    drop(client);
    assert_eq!(finish(server).await.requests.len(), 1);
}
