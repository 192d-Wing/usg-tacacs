// SPDX-License-Identifier: Apache-2.0
//! Packet framing for TACACS+ over TLS.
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
//! | SC-8 | System and Communications Protection | Implemented | 2026-12-27 | [`send_request`] |
//! | SC-23 | System and Communications Protection | Implemented | 2026-12-27 | [`recv_reply_body`] |
//! | SI-10 | System and Information Integrity | Implemented | 2026-12-27 | [`recv_reply_body`], [`FieldReader`], [`length_u8`], [`length_u16`] |
//!
//! <details>
//! <summary><b>Validation Metadata (JSON)</b></summary>
//!
//! ```json
//! {
//!   "nist_framework": "NIST SP 800-53 Rev. 5",
//!   "software_version": "0.83.0",
//!   "last_validation": "2026-12-27",
//!   "control_families": [
//!     "SC",
//!     "SI"
//!   ],
//!   "total_controls": 3,
//!   "file_path": "crates/tacacs-client-tls/src/packet.rs"
//! }
//! ```
//!
//! </details>
//!
//! ## Control Details
//!
//! ### SC-8: Transmission Confidentiality and Integrity
//! - **Implementation:** Every request carries `TAC_PLUS_UNENCRYPTED_FLAG`; TLS alone protects it
//!
//! ### SC-23: Session Authenticity
//! - **Implementation:** A reply must have the type, session ID and next sequence number of its request
//!
//! ### SI-10: Information Input Validation
//! - **Implementation:** Header checks and a length limit before the body is read; checked field lengths
//!   in replies and requests

use crate::client::Session;
use anyhow::{Context, Result, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use usg_tacacs_proto::header::{read_header, validate_response_header, write_header};
use usg_tacacs_proto::{FLAG_UNENCRYPTED, Header, UnencryptedFlagMissing, VERSION};

/// Largest reply body that the client accepts (256 KB).
const MAX_BODY_LEN: u32 = 262_144;

/// RFC 8907 §4.1: flag bits other than the defined ones MUST be ignored on reading.
const ANY_FLAGS: u8 = 0xFF;

/// The body of a reply to one packet type.
pub(crate) trait ReplyBody: Sized {
    /// Packet type of the request and of its reply.
    const PACKET_TYPE: u8;

    /// Parse a whole reply body. Wrong field lengths are an error.
    fn parse(body: &[u8]) -> Result<Self>;
}

/// A request field is longer than its length field can say.
///
/// Nothing was sent. The error names the field only, because the value may be a
/// password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{field} too long, at most {max}")]
pub struct FieldTooLong {
    /// Which field, for example `user name`.
    pub field: &'static str,
    /// Largest length or count that the field can have.
    pub max: usize,
}

/// Value of a one-byte length or count field for `len` items.
///
/// A longer field is an error. Cut to fit, it would reach the server as another,
/// shorter request.
pub(crate) fn length_u8(field: &'static str, len: usize) -> Result<u8, FieldTooLong> {
    let max = usize::from(u8::MAX);
    u8::try_from(len).map_err(|_| FieldTooLong { field, max })
}

/// Value of a two-byte length field, as [`length_u8`].
pub(crate) fn length_u16(field: &'static str, len: usize) -> Result<u16, FieldTooLong> {
    let max = usize::from(u16::MAX);
    u16::try_from(len).map_err(|_| FieldTooLong { field, max })
}

/// Send one request in clear inside the TLS stream.
pub(crate) async fn send_request<W>(
    writer: &mut W,
    packet_type: u8,
    session: &Session,
    body: &[u8],
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let header = Header {
        version: VERSION,
        packet_type,
        seq_no: session.seq_no,
        // RFC 9887 §4: a client that uses TLS MUST set the flag, in every packet.
        flags: FLAG_UNENCRYPTED,
        session_id: session.session_id,
        length: u32::try_from(body.len()).context("request body too long")?,
    };
    write_header(writer, &header).await?;
    writer
        .write_all(body)
        .await
        .context("writing request body")?;
    writer.flush().await.context("flushing request")
}

/// Read the reply to the request that `session` stands for, and return its body.
///
/// The header is checked completely before the body is read or allocated.
///
/// # Errors
///
/// A reply without `TAC_PLUS_UNENCRYPTED_FLAG` gives [`UnencryptedFlagMissing`].
/// After any error the caller must close the connection.
pub(crate) async fn recv_reply_body<R>(
    reader: &mut R,
    packet_type: u8,
    session: &Session,
) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let header = read_header(reader).await?;
    // RFC 9887 §4: a client that receives a packet without the flag over TLS MUST
    // terminate the session.
    if header.flags & FLAG_UNENCRYPTED == 0 {
        return Err(UnencryptedFlagMissing { header }.into());
    }
    validate_response_header(&header, Some(packet_type), ANY_FLAGS, true, VERSION >> 4)?;
    ensure!(
        session.seq_no.checked_add(1) == Some(header.seq_no),
        "reply sequence number {} does not follow request {}",
        header.seq_no,
        session.seq_no
    );
    ensure!(
        header.session_id == session.session_id,
        "reply belongs to another session"
    );
    ensure!(
        header.length <= MAX_BODY_LEN,
        "reply body length {} exceeds maximum {MAX_BODY_LEN}",
        header.length
    );
    let mut body = vec![0u8; header.length as usize];
    reader
        .read_exact(&mut body)
        .await
        .context("reading reply body")?;
    Ok(body)
}

/// Takes the fields of a reply body in order, each checked against what is left.
pub(crate) struct FieldReader<'a> {
    rest: &'a [u8],
}

impl<'a> FieldReader<'a> {
    pub(crate) fn new(body: &'a [u8]) -> Self {
        Self { rest: body }
    }

    /// Take the next `len` bytes.
    pub(crate) fn bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let (field, rest) = self
            .rest
            .split_at_checked(len)
            .context("reply body truncated")?;
        self.rest = rest;
        Ok(field)
    }

    /// Take a one-byte field.
    pub(crate) fn u8(&mut self) -> Result<u8> {
        let (value, rest) = self.rest.split_first().context("reply body truncated")?;
        self.rest = rest;
        Ok(*value)
    }

    /// Take a two-byte length field.
    pub(crate) fn length(&mut self) -> Result<usize> {
        let high = self.u8()?;
        let low = self.u8()?;
        Ok(usize::from(u16::from_be_bytes([high, low])))
    }

    /// Take the next `len` bytes as text. Invalid UTF-8 is replaced.
    pub(crate) fn text(&mut self, len: usize) -> Result<String> {
        Ok(String::from_utf8_lossy(self.bytes(len)?).into_owned())
    }

    /// Check that the field lengths added up to the length of the body.
    pub(crate) fn finish(self) -> Result<()> {
        ensure!(
            self.rest.is_empty(),
            "reply field lengths do not match the body length"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use usg_tacacs_proto::{TYPE_ACCT, TYPE_AUTHEN};

    fn session() -> Session {
        Session::new(42)
    }

    fn reply_header() -> Header {
        Header {
            version: VERSION,
            packet_type: TYPE_AUTHEN,
            seq_no: 2,
            flags: FLAG_UNENCRYPTED,
            session_id: 42,
            length: 3,
        }
    }

    async fn receive(header: &Header) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        write_header(&mut bytes, header).await.unwrap();
        bytes.extend_from_slice(b"abc");
        recv_reply_body(&mut Cursor::new(bytes), TYPE_AUTHEN, &session()).await
    }

    #[tokio::test]
    async fn request_has_the_flag_and_a_clear_body() {
        let mut bytes = Vec::new();
        send_request(&mut bytes, TYPE_ACCT, &session(), b"abc")
            .await
            .unwrap();
        assert_eq!(bytes, b"\xc0\x03\x01\x01\0\0\0\x2a\0\0\0\x03abc");
    }

    #[tokio::test]
    async fn reply_is_accepted_and_other_flag_bits_are_ignored() {
        assert_eq!(receive(&reply_header()).await.unwrap(), b"abc");
        let header = Header {
            flags: 0xFF,
            ..reply_header()
        };
        assert_eq!(receive(&header).await.unwrap(), b"abc");
    }

    #[tokio::test]
    async fn reply_without_the_flag_is_a_typed_error() {
        let header = Header {
            flags: !FLAG_UNENCRYPTED,
            ..reply_header()
        };
        let err = receive(&header).await.unwrap_err();
        assert!(err.downcast_ref::<UnencryptedFlagMissing>().is_some());
    }

    #[tokio::test]
    async fn reply_that_does_not_fit_the_request_is_refused() {
        let good = reply_header;
        for header in [
            Header {
                version: 0xD0,
                ..good()
            },
            Header {
                packet_type: TYPE_ACCT,
                ..good()
            },
            Header {
                seq_no: 0,
                ..good()
            },
            Header {
                seq_no: 3,
                ..good()
            },
            Header {
                seq_no: 4,
                ..good()
            },
            Header {
                session_id: 43,
                ..good()
            },
            Header {
                length: MAX_BODY_LEN + 1,
                ..good()
            },
            Header {
                length: u32::MAX,
                ..good()
            },
        ] {
            assert!(receive(&header).await.is_err(), "accepted {header:?}");
        }
    }

    /// One byte more is refused in the test above.
    #[tokio::test]
    async fn reply_body_at_the_limit_is_read() {
        let header = Header {
            length: MAX_BODY_LEN,
            ..reply_header()
        };
        let mut bytes = Vec::new();
        write_header(&mut bytes, &header).await.unwrap();
        bytes.resize(bytes.len() + MAX_BODY_LEN as usize, 0x5A);
        let body = recv_reply_body(&mut Cursor::new(bytes), TYPE_AUTHEN, &session()).await;
        assert_eq!(body.unwrap().len(), MAX_BODY_LEN as usize);
    }

    #[test]
    fn field_reader_refuses_truncated_and_trailing_input() {
        let mut fields = FieldReader::new(b"\x00\x02hi!");
        let len = fields.length().unwrap();
        assert_eq!(fields.text(len).unwrap(), "hi");
        assert!(fields.bytes(2).is_err());
        assert_eq!(fields.u8().unwrap(), b'!');
        assert!(fields.u8().is_err());
        assert!(fields.length().is_err());
        assert!(fields.finish().is_ok());

        assert!(FieldReader::new(b"x").finish().is_err());
    }

    #[test]
    fn length_fields_take_their_maximum_and_no_more() {
        assert_eq!(length_u8("field", 255).unwrap(), 255);
        assert_eq!(length_u16("field", 65_535).unwrap(), 65_535);
        for err in [length_u8("field", 256), length_u8("field", usize::MAX)] {
            assert_eq!(err.unwrap_err().to_string(), "field too long, at most 255");
        }
        assert!(length_u16("field", 65_536).is_err());
    }
}
