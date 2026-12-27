#![no_main]

//! Fuzz target for TACACS+ body obfuscation through packet I/O.
//!
//! This target tests the crypto layer by constructing full TACACS+ packets
//! and parsing them through the public API, which internally applies the
//! MD5-based body obfuscation.

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use usg_tacacs_proto::{FLAG_UNENCRYPTED, Transport, read_packet};

#[derive(Arbitrary, Debug)]
struct PacketInput {
    header_bytes: [u8; 12],
    body: Vec<u8>,
    secret: Vec<u8>,
}

fuzz_target!(|input: PacketInput| {
    // Limit body size to prevent OOM (max TACACS+ packet is 65535 bytes)
    if input.body.len() > 65535 {
        return;
    }

    // Construct a complete packet: 12-byte header + body
    let mut packet = Vec::with_capacity(12 + input.body.len());
    packet.extend_from_slice(&input.header_bytes);
    packet.extend_from_slice(&input.body);

    // Patch the length field in the header to match body length
    let body_len = input.body.len() as u32;
    packet[8..12].copy_from_slice(&body_len.to_be_bytes());

    let flagged = packet[3] & FLAG_UNENCRYPTED != 0;

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    // Over TLS nothing is deobfuscated, and a clear flag is refused.
    let result = rt.block_on(read_packet(&mut Cursor::new(&packet), Transport::Tls));
    assert!(flagged || !matches!(result, Ok(Some(_))));

    // A short secret is refused, whatever the packet says.
    let short = Transport::Legacy { secret: b"short" };
    let result = rt.block_on(read_packet(&mut Cursor::new(&packet), short));
    assert!(!matches!(result, Ok(Some(_))));

    // Valid secrets, one from the input and one fixed: a set flag is refused.
    for secret in [input.secret.as_slice(), b"testsecret123".as_slice()] {
        let legacy = Transport::Legacy { secret };
        let result = rt.block_on(read_packet(&mut Cursor::new(&packet), legacy));
        assert!(!flagged || !matches!(result, Ok(Some(_))));
    }
});
