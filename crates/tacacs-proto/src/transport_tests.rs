// SPDX-License-Identifier: Apache-2.0
//! Codec tests for `TAC_PLUS_UNENCRYPTED_FLAG` on both transports.
//!
//! They run in both states of the `legacy-md5` feature.

use super::{
    ACCT_FLAG_START, ACCT_STATUS_ERROR, AUTHEN_STATUS_ERROR, AUTHEN_TYPE_PAP, AUTHOR_STATUS_ERROR,
    AccountingResponse, AuthenReply, AuthenStart, AuthorizationResponse, Capability,
    CapabilityFlags, FLAG_SINGLE_CONNECT, FLAG_UNENCRYPTED, Header, MAX_REPLY_LENGTH, Packet,
    TYPE_ACCT, TYPE_AUTHEN, TYPE_AUTHOR, TYPE_CAPABILITY, Transport, UnencryptedFlagMissing,
    VERSION, capability_request, encode_capability, read_accounting_response, read_authen_reply,
    read_author_response, read_packet, write_accounting_response, write_authen_reply,
    write_authen_start, write_author_response, write_capability,
};
use anyhow::Result;
use std::io::Cursor;

const SECRET: &[u8] = b"testsecret123";
const LEGACY: Transport<'static> = Transport::Legacy { secret: SECRET };

fn header(packet_type: u8, seq_no: u8, flags: u8, length: u32) -> Header {
    Header {
        version: VERSION,
        packet_type,
        seq_no,
        flags,
        session_id: 42,
        length,
    }
}

fn header_bytes(header: &Header) -> Vec<u8> {
    let mut out = vec![
        header.version,
        header.packet_type,
        header.seq_no,
        header.flags,
    ];
    out.extend_from_slice(&header.session_id.to_be_bytes());
    out.extend_from_slice(&header.length.to_be_bytes());
    out
}

fn packet(packet_type: u8, seq_no: u8, flags: u8, body: &[u8]) -> Vec<u8> {
    let mut out = header_bytes(&header(packet_type, seq_no, flags, body.len() as u32));
    out.extend_from_slice(body);
    out
}

/// One well-formed clear request body per packet type.
fn request_bodies() -> Vec<(u8, Vec<u8>)> {
    let mut author = vec![6, 1, 2, 1, 5, 0, 0, 1, 13];
    author.extend_from_slice(b"aliceservice=shell");
    let mut acct = vec![ACCT_FLAG_START, 6, 1, 2, 1, 5, 0, 0, 1, 13];
    acct.extend_from_slice(b"aliceservice=shell");
    vec![
        (
            TYPE_AUTHEN,
            b"\x01\x00\x02\x01\x05\x00\x00\x02alicepw".to_vec(),
        ),
        (TYPE_AUTHOR, author),
        (TYPE_ACCT, acct),
        (TYPE_CAPABILITY, encode_capability(&capability(42)).unwrap()),
    ]
}

fn capability(session_id: u32) -> Capability {
    capability_request(session_id, 9, CapabilityFlags(1))
}

fn authen_reply() -> AuthenReply {
    AuthenReply {
        status: AUTHEN_STATUS_ERROR,
        flags: 0,
        server_msg: "no".into(),
        server_msg_raw: Vec::new(),
        data: Vec::new(),
    }
}

/// Answer `request` with the writer for its packet type.
async fn write_for_type(request: &Header, transport: Transport<'_>) -> (Result<()>, Vec<u8>) {
    let mut out = Vec::new();
    let result = match request.packet_type {
        TYPE_AUTHEN => write_authen_reply(&mut out, request, &authen_reply(), transport).await,
        TYPE_AUTHOR => {
            let response = AuthorizationResponse {
                status: AUTHOR_STATUS_ERROR,
                server_msg: "no".into(),
                data: String::new(),
                args: Vec::new(),
            };
            write_author_response(&mut out, request, &response, transport).await
        }
        TYPE_ACCT => {
            let response = AccountingResponse {
                status: ACCT_STATUS_ERROR,
                server_msg: "no".into(),
                data: String::new(),
                args: Vec::new(),
            };
            write_accounting_response(&mut out, request, &response, transport).await
        }
        _ => write_capability(&mut out, request, &capability(42), transport).await,
    };
    (result, out)
}

/// Read a reply with the reader for its packet type; `true` means it was returned.
async fn read_for_type(packet_type: u8, bytes: &[u8], transport: Transport<'_>) -> Result<bool> {
    let mut reader = Cursor::new(bytes);
    Ok(match packet_type {
        TYPE_AUTHEN => read_authen_reply(&mut reader, transport).await?.is_some(),
        TYPE_AUTHOR => read_author_response(&mut reader, transport)
            .await?
            .is_some(),
        _ => read_accounting_response(&mut reader, transport)
            .await?
            .is_some(),
    })
}

#[tokio::test]
async fn tls_reads_every_flagged_request_type() {
    for (packet_type, body) in request_bodies() {
        for flags in [FLAG_UNENCRYPTED, FLAG_UNENCRYPTED | FLAG_SINGLE_CONNECT] {
            let bytes = packet(packet_type, 1, flags, &body);
            let read = read_packet(&mut Cursor::new(bytes), Transport::Tls)
                .await
                .unwrap()
                .unwrap();
            let read_type = match read {
                Packet::Authentication(_) => TYPE_AUTHEN,
                Packet::Authorization(_) => TYPE_AUTHOR,
                Packet::Accounting(_) => TYPE_ACCT,
                Packet::Capability(_) => TYPE_CAPABILITY,
            };
            assert_eq!(read_type, packet_type);
        }
    }
}

/// Only the header is supplied, so an attempt to read the body would give an
/// I/O error instead of the typed one.
#[tokio::test]
async fn tls_refuses_clear_flag_before_the_body() {
    for packet_type in [TYPE_AUTHEN, TYPE_AUTHOR, TYPE_ACCT, TYPE_CAPABILITY, 9] {
        for flags in [0, FLAG_SINGLE_CONNECT] {
            for length in [0, 100, u32::MAX] {
                let bytes = header_bytes(&header(packet_type, 1, flags, length));
                let err = read_packet(&mut Cursor::new(bytes), Transport::Tls)
                    .await
                    .unwrap_err();
                let refused = err.downcast_ref::<UnencryptedFlagMissing>().unwrap();
                assert_eq!(refused.header.packet_type, packet_type);
                assert_eq!(refused.header.length, length);
            }
        }
    }
}

#[tokio::test]
async fn legacy_refuses_set_flag_before_the_body() {
    for packet_type in [TYPE_AUTHEN, TYPE_AUTHOR, TYPE_ACCT, TYPE_CAPABILITY, 9] {
        for flags in [FLAG_UNENCRYPTED, FLAG_UNENCRYPTED | FLAG_SINGLE_CONNECT] {
            let bytes = header_bytes(&header(packet_type, 1, flags, 100));
            let err = read_packet(&mut Cursor::new(bytes), LEGACY)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("refused on the legacy transport"));
            assert!(err.downcast_ref::<UnencryptedFlagMissing>().is_none());
        }
    }
}

#[tokio::test]
async fn legacy_refuses_short_secret_before_the_body() {
    for secret in [b"".as_slice(), b"short"] {
        let bytes = header_bytes(&header(TYPE_AUTHEN, 1, 0, 100));
        let err = read_packet(&mut Cursor::new(bytes), Transport::Legacy { secret })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("too short"));
    }
}

#[tokio::test]
async fn tls_reply_has_golden_header_and_clear_body() {
    let request = header(TYPE_AUTHEN, 1, FLAG_UNENCRYPTED, 0);
    assert_eq!(header_bytes(&request)[..8], *b"\xc0\x01\x01\x01\0\0\0\x2a");

    let (result, bytes) = write_for_type(&request, Transport::Tls).await;
    result.unwrap();
    assert_eq!(
        bytes,
        b"\xc0\x01\x02\x01\0\0\0\x2a\0\0\0\x08\x07\0\0\x02\0\0no"
    );
}

/// The transport sets the reply flag, also when the request lacked it.
#[tokio::test]
async fn tls_writers_always_set_the_flag() {
    for packet_type in [TYPE_AUTHEN, TYPE_AUTHOR, TYPE_ACCT, TYPE_CAPABILITY] {
        for (request_flags, reply_flags) in [
            (0, FLAG_UNENCRYPTED),
            (FLAG_UNENCRYPTED, FLAG_UNENCRYPTED),
            (FLAG_SINGLE_CONNECT, FLAG_UNENCRYPTED | FLAG_SINGLE_CONNECT),
        ] {
            let request = header(packet_type, 1, request_flags, 0);
            let (result, bytes) = write_for_type(&request, Transport::Tls).await;
            result.unwrap();
            assert_eq!(bytes[1..4], [packet_type, 2, reply_flags]);
        }
    }
}

#[tokio::test]
async fn legacy_writers_refuse_a_flagged_request() {
    for packet_type in [TYPE_AUTHEN, TYPE_AUTHOR, TYPE_ACCT, TYPE_CAPABILITY] {
        let request = header(packet_type, 1, FLAG_UNENCRYPTED, 0);
        let (result, bytes) = write_for_type(&request, LEGACY).await;
        assert!(result.is_err());
        assert!(bytes.is_empty());
    }
}

#[cfg(feature = "legacy-md5")]
#[tokio::test]
async fn legacy_writers_never_set_the_flag_and_obfuscate() {
    for packet_type in [TYPE_AUTHEN, TYPE_AUTHOR, TYPE_ACCT, TYPE_CAPABILITY] {
        for flags in [0, FLAG_SINGLE_CONNECT] {
            let request = header(packet_type, 1, flags, 0);
            let (result, legacy) = write_for_type(&request, LEGACY).await;
            result.unwrap();
            let (result, clear) = write_for_type(&request, Transport::Tls).await;
            result.unwrap();
            assert_eq!(legacy[3], flags);
            assert_ne!(legacy[12..], clear[12..]);
        }
    }
}

#[tokio::test]
async fn writers_refuse_another_packet_type_and_seq_overflow() {
    let mut out = Vec::new();
    for request in [
        header(TYPE_AUTHOR, 1, FLAG_UNENCRYPTED, 0),
        header(TYPE_AUTHEN, 255, FLAG_UNENCRYPTED, 0),
    ] {
        let result = write_authen_reply(&mut out, &request, &authen_reply(), Transport::Tls).await;
        assert!(result.is_err());
        assert!(out.is_empty());
    }
}

#[tokio::test]
async fn authen_start_refuses_the_flag_and_writes_nothing() {
    let mut start = AuthenStart::builder(42, 1, 1, AUTHEN_TYPE_PAP, 1)
        .with_user(b"alice".to_vec(), "alice".to_string())
        .with_data(b"password".to_vec());
    start.header.flags = FLAG_UNENCRYPTED;

    let mut out = Vec::new();
    assert!(write_authen_start(&mut out, &start, SECRET).await.is_err());
    assert!(out.is_empty());
}

#[tokio::test]
async fn reply_readers_apply_the_flag_rule_of_the_transport() {
    for packet_type in [TYPE_AUTHEN, TYPE_AUTHOR, TYPE_ACCT] {
        let request = header(packet_type, 1, FLAG_UNENCRYPTED, 0);
        let (result, flagged) = write_for_type(&request, Transport::Tls).await;
        result.unwrap();
        let mut unflagged = flagged.clone();
        unflagged[3] = 0;

        assert!(
            read_for_type(packet_type, &flagged, Transport::Tls)
                .await
                .unwrap()
        );
        assert!(read_for_type(packet_type, &flagged, LEGACY).await.is_err());
        let err = read_for_type(packet_type, &unflagged, Transport::Tls)
            .await
            .unwrap_err();
        assert!(err.downcast_ref::<UnencryptedFlagMissing>().is_some());
    }
}

#[cfg(feature = "legacy-md5")]
#[tokio::test]
async fn legacy_replies_round_trip() {
    for packet_type in [TYPE_AUTHEN, TYPE_AUTHOR, TYPE_ACCT] {
        let request = header(packet_type, 1, 0, 0);
        let (result, bytes) = write_for_type(&request, LEGACY).await;
        result.unwrap();
        assert!(read_for_type(packet_type, &bytes, LEGACY).await.unwrap());
    }
}

/// Only the header is supplied: the limit applies before the body is awaited.
#[tokio::test]
async fn reply_readers_limit_the_body_length() {
    for packet_type in [TYPE_AUTHEN, TYPE_AUTHOR, TYPE_ACCT] {
        for length in [MAX_REPLY_LENGTH + 1, u32::MAX] {
            for (transport, flags) in [(Transport::Tls, FLAG_UNENCRYPTED), (LEGACY, 0)] {
                let bytes = header_bytes(&header(packet_type, 2, flags, length));
                let err = read_for_type(packet_type, &bytes, transport)
                    .await
                    .unwrap_err();
                assert!(err.to_string().contains("exceeds limit"));
            }
        }
    }
}

/// At the limit the body is read. No reply has fields that long, so the parser
/// refuses it afterwards.
#[tokio::test]
async fn reply_readers_read_a_body_at_the_limit() {
    for packet_type in [TYPE_AUTHEN, TYPE_AUTHOR, TYPE_ACCT] {
        let body = vec![0; MAX_REPLY_LENGTH as usize];
        let bytes = packet(packet_type, 2, FLAG_UNENCRYPTED, &body);
        let err = read_for_type(packet_type, &bytes, Transport::Tls)
            .await
            .unwrap_err();
        let text = format!("{err:#}");
        assert!(!text.contains("exceeds limit"), "{text}");
        assert!(!text.contains("reading"), "{text}");
    }
}
