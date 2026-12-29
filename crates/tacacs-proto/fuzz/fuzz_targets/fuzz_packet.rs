#![no_main]

//! Fuzz target for complete TACACS+ packet parsing.
//!
//! This target fuzzes all packet types: authentication, authorization,
//! accounting, and capability packets. It exercises header parsing,
//! body crypto, and body structure parsing.

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use usg_tacacs_proto::{
    FLAG_UNENCRYPTED, Transport, read_accounting_response, read_authen_reply, read_author_request,
    read_author_response, read_packet,
};

/// Valid TACACS+ packet type constants
const TYPE_AUTHEN: u8 = 0x01;
const TYPE_AUTHOR: u8 = 0x02;
const TYPE_ACCT: u8 = 0x03;

#[derive(Arbitrary, Debug)]
struct FuzzPacket {
    /// Use structured packet type for better coverage
    packet_type: u8,
    /// Version byte (major in high nibble, minor in low)
    version: u8,
    /// Sequence number
    seq_no: u8,
    /// Flags
    flags: u8,
    /// Session ID
    session_id: u32,
    /// Packet body (will be encrypted/obfuscated)
    body: Vec<u8>,
}

fuzz_target!(|input: FuzzPacket| {
    // Limit body size to prevent OOM
    if input.body.len() > 65535 {
        return;
    }

    // Construct header bytes
    let mut header = [0u8; 12];
    header[0] = input.version;
    header[1] = input.packet_type;
    header[2] = input.seq_no;
    header[3] = input.flags;
    header[4..8].copy_from_slice(&input.session_id.to_be_bytes());
    header[8..12].copy_from_slice(&(input.body.len() as u32).to_be_bytes());

    // Build full packet
    let mut packet = Vec::with_capacity(12 + input.body.len());
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&input.body);

    let secret = b"testsecret123";
    let flagged = input.flags & FLAG_UNENCRYPTED != 0;

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    // The transport comes from the listener. A packet whose flag is wrong for it
    // must never be returned.
    for (transport, flag_ok) in [
        (Transport::Legacy { secret }, !flagged),
        (Transport::Tls, flagged),
    ] {
        // Test read_packet (dispatches to appropriate parser based on type)
        let request = rt.block_on(read_packet(&mut Cursor::new(&packet), transport));
        assert!(flag_ok || !matches!(request, Ok(Some(_))));

        // Test type-specific readers
        match input.packet_type {
            TYPE_AUTHEN => {
                let reply = rt.block_on(read_authen_reply(&mut Cursor::new(&packet), transport));
                assert!(flag_ok || !matches!(reply, Ok(Some(_))));
            }
            TYPE_AUTHOR => {
                let request =
                    rt.block_on(read_author_request(&mut Cursor::new(&packet), transport));
                assert!(flag_ok || !matches!(request, Ok(Some(_))));
                let reply = rt.block_on(read_author_response(&mut Cursor::new(&packet), transport));
                assert!(flag_ok || !matches!(reply, Ok(Some(_))));
            }
            TYPE_ACCT => {
                let reply =
                    rt.block_on(read_accounting_response(&mut Cursor::new(&packet), transport));
                assert!(flag_ok || !matches!(reply, Ok(Some(_))));
            }
            _ => {
                // Other types handled by read_packet
            }
        }

        // Also test with valid TACACS+ version (0xC0 = major 12, minor 0), the flag
        // that the transport wants, and an odd seq_no as clients use it.
        let mut valid_packet = packet.clone();
        valid_packet[0] = 0xC0;
        match transport {
            Transport::Legacy { .. } => valid_packet[3] &= !FLAG_UNENCRYPTED,
            Transport::Tls => valid_packet[3] |= FLAG_UNENCRYPTED,
        }
        valid_packet[2] |= 1;
        let _ = rt.block_on(read_packet(&mut Cursor::new(&valid_packet), transport));
    }
});
