// SPDX-License-Identifier: Apache-2.0
//! TACACS+ TLS client implementation.
//!
//! This module provides a high-level async client for TACACS+ over TLS 1.3.
//! Unlike legacy TACACS+, this client does not use MD5 obfuscation - all
//! security is provided by the TLS transport layer per RFC 9887.
//!
//! # NIST SP 800-53 Rev. 5 Security Controls
//!
//! **Control Implementation Matrix**
//!
//! This module implements controls documented in
//! [NIST-CONTROLS-MAPPING.md](../../../docs/NIST-CONTROLS-MAPPING.md).
//!
//! | Control | Family | Status | Validated | Primary Functions |
//! |---------|--------|--------|-----------|-------------------|
//! | SC-8 | Sys/Comm Protection | Implemented | 2026-01-26 | [`TacacsClient::connect`] |
//! | SC-23 | Sys/Comm Protection | Implemented | 2026-01-26 | [`TacacsClient`] session ID |
//!
//! <details>
//! <summary><b>Validation Metadata (JSON)</b></summary>
//!
//! ```json
//! {
//!   "nist_framework": "NIST SP 800-53 Rev. 5",
//!   "software_version": "0.77.1",
//!   "last_validation": "2026-01-26",
//!   "control_families": ["SC"],
//!   "total_controls": 2,
//!   "file_path": "crates/tacacs-client-tls/src/client.rs"
//! }
//! ```
//!
//! </details>
//!
//! ## Control Details
//!
//! ### SC-8: Transmission Confidentiality and Integrity
//! - **Implementation:** TLS 1.3 for all client-server communication, no MD5 obfuscation
//! - **Evidence:** TLS-only transport per RFC 9887, encrypted packet payloads
//! - **Reference:** [SC-8](../../../docs/NIST-CONTROLS-MAPPING.md#sc-8-transmission-confidentiality-and-integrity)
//!
//! ### SC-23: Session Authenticity
//! - **Implementation:** Atomic session ID generation, and every reply must match its request
//! - **Evidence:** Session ID counter with unique per-connection identifiers; `exchange` closes
//!   the connection after a reply that does not match
//! - **Reference:** [SC-23](../../../docs/NIST-CONTROLS-MAPPING.md#sc-23-session-authenticity)

use crate::packet::{ReplyBody, recv_reply_body, send_request};
use crate::tls::TlsClientConfig;
use anyhow::{Context, Result, ensure};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tracing::{debug, instrument, warn};

/// Default TACACS+ TLS port per RFC 9887.
pub const DEFAULT_PORT: u16 = 300;

/// Longest wait for the TLS close after a failed exchange.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// A TLS-secured TACACS+ client connection.
///
/// This client establishes a TLS 1.3 connection to a TACACS+ server and
/// provides methods for authentication, authorization, and accounting.
///
/// # Security
///
/// - Uses TLS 1.3 exclusively (no MD5 obfuscation)
/// - Supports mutual TLS for client authentication
/// - All packet payloads are protected by TLS encryption
/// - Every packet carries `TAC_PLUS_UNENCRYPTED_FLAG`, and a reply without it is
///   refused (RFC 9887 §4)
///
/// After a refused or malformed reply, a failed exchange or an exchange that the caller
/// abandoned, the client returns an error for every further call. Connect again
/// for a new attempt; the client never retries and has no other transport.
///
/// # Example
///
/// ```ignore
/// use usg_tacacs_client_tls::{TacacsClient, TlsClientConfig};
///
/// let tls_config = TlsClientConfig::builder()
///     .with_server_ca("./certs/ca.pem")?
///     .build()?;
///
/// let mut client = TacacsClient::connect("tacacs.example.com:300", "tacacs.example.com", tls_config).await?;
///
/// // Authenticate a user
/// let result = client.authenticate_pap("alice", "password123").await?;
/// ```
pub struct TacacsClient {
    reader: ReadHalf<TlsStream<TcpStream>>,
    writer: WriteHalf<TlsStream<TcpStream>>,
    session_counter: AtomicU32,
    /// False while an exchange is open and after one that did not finish.
    usable: bool,
    /// Time limit for one exchange, if the caller has set one.
    exchange_timeout: Option<Duration>,
}

impl TacacsClient {
    /// Connect to a TACACS+ server over TLS.
    ///
    /// # Arguments
    ///
    /// * `addr` - Server address (e.g., "192.168.1.1:300" or "tacacs.example.com:300")
    /// * `server_name` - Server hostname for TLS SNI verification
    /// * `config` - TLS client configuration
    ///
    /// # NIST Controls
    /// - **SC-8 (Transmission Confidentiality)**: Establishes TLS 1.3 connection
    /// - **SC-23 (Session Authenticity)**: Validates server certificate
    #[instrument(skip(config), fields(addr = %addr, server_name = %server_name))]
    pub async fn connect(addr: &str, server_name: &str, config: TlsClientConfig) -> Result<Self> {
        let socket_addr: SocketAddr = addr
            .parse()
            .with_context(|| format!("parsing server address: {}", addr))?;

        debug!("connecting to TACACS+ server");

        let tcp_stream = TcpStream::connect(socket_addr)
            .await
            .with_context(|| format!("connecting to {}", addr))?;

        let server_name = TlsClientConfig::parse_server_name(server_name)?;
        let connector = config.connector();

        let tls_stream = connector
            .connect(server_name, tcp_stream)
            .await
            .context("TLS handshake failed")?;

        debug!("TLS connection established");

        let (reader, writer) = tokio::io::split(tls_stream);

        Ok(Self {
            reader,
            writer,
            session_counter: AtomicU32::new(1),
            usable: true,
            exchange_timeout: None,
        })
    }

    /// Generate a new session ID for a TACACS+ transaction.
    fn next_session_id(&self) -> u32 {
        self.session_counter.fetch_add(1, Ordering::Relaxed)
    }

    /// Limit the time of every later exchange, from the request to its reply.
    ///
    /// Without this call an exchange waits as long as the server keeps the
    /// connection open, because a server may take long over an interactive login.
    /// An exchange that reaches the limit is an error, and the client is unusable
    /// after it. `connect` has no limit of its own either: put it in a timeout.
    pub fn set_exchange_timeout(&mut self, limit: Duration) {
        self.exchange_timeout = Some(limit);
    }

    /// Send one request and return its parsed reply.
    ///
    /// The time limit is the one from [`Self::set_exchange_timeout`]. A caller that
    /// drops the future leaves the client unusable, so a late reply can never
    /// answer a later request.
    ///
    /// # Errors
    ///
    /// Any failure closes the connection, a malformed reply body included (RFC 8907
    /// §4.5 with §4.4, RFC 9887 §3.2). A reply without the flag gives
    /// [`usg_tacacs_proto::UnencryptedFlagMissing`].
    ///
    /// # NIST Controls
    /// - **SC-23 (Session Authenticity)**: Only the reply to this request is accepted
    pub(crate) async fn exchange<R: ReplyBody>(
        &mut self,
        session: &Session,
        body: &[u8],
    ) -> Result<R> {
        ensure!(self.usable, "connection is closed after a failed exchange");
        // RFC 8907 §4.1: the client sends odd sequence numbers, and they do not wrap.
        ensure!(
            session.seq_no % 2 == 1 && session.seq_no != u8::MAX,
            "sequence number {} cannot start an exchange",
            session.seq_no
        );
        self.usable = false;
        let limit = self.exchange_timeout;
        let pending = self.send_and_receive(session, body);
        let result = match limit {
            Some(limit) => timeout(limit, pending)
                .await
                .context("time limit for the exchange reached")
                .flatten(),
            None => pending.await,
        };
        match result {
            Ok(reply) => {
                self.usable = true;
                Ok(reply)
            }
            Err(err) => {
                // RFC 9887 §4: a client that refuses a reply SHOULD log it.
                warn!(packet_type = R::PACKET_TYPE, seq = session.seq_no,
                    session = session.session_id, error = %format_args!("{err:#}"),
                    "TACACS+ exchange failed; closing connection");
                self.close().await;
                Err(err)
            }
        }
    }

    async fn send_and_receive<R: ReplyBody>(
        &mut self,
        session: &Session,
        body: &[u8],
    ) -> Result<R> {
        send_request(&mut self.writer, R::PACKET_TYPE, session, body).await?;
        let reply = recv_reply_body(&mut self.reader, R::PACKET_TYPE, session).await?;
        R::parse(&reply)
    }

    /// Send the TLS and TCP close.
    ///
    /// RFC 8907 §10.5.2: a client that sees a wrong flag MUST close the TCP session.
    async fn close(&mut self) {
        match timeout(CLOSE_TIMEOUT, self.writer.shutdown()).await {
            Ok(Ok(())) => debug!("connection closed"),
            Ok(Err(err)) => debug!(error = %err, "connection close failed"),
            Err(_) => debug!("connection close timed out"),
        }
    }

    /// Get mutable references to the underlying reader and writer.
    ///
    /// This is useful for advanced use cases where you need direct access
    /// to send/receive TACACS+ packets using the protocol library.
    ///
    /// Use `usg_tacacs_proto::Transport::Tls` with that library, and set
    /// `TAC_PLUS_UNENCRYPTED_FLAG` in every header that you write yourself
    /// (RFC 9887 §4). The reply checks of the client do not apply here.
    pub fn split(
        &mut self,
    ) -> (
        &mut (impl AsyncRead + Unpin),
        &mut (impl AsyncWrite + Unpin),
    ) {
        (&mut self.reader, &mut self.writer)
    }

    /// Get the reader half for receiving packets.
    ///
    /// Packets must be read with `usg_tacacs_proto::Transport::Tls`; see [`Self::split`].
    pub fn reader(&mut self) -> &mut ReadHalf<TlsStream<TcpStream>> {
        &mut self.reader
    }

    /// Get the writer half for sending packets.
    ///
    /// Packets must have `TAC_PLUS_UNENCRYPTED_FLAG` set; see [`Self::split`].
    pub fn writer(&mut self) -> &mut WriteHalf<TlsStream<TcpStream>> {
        &mut self.writer
    }
}

/// Session handle for a single TACACS+ transaction.
///
/// Each authentication, authorization, or accounting exchange uses a unique
/// session ID. This struct tracks the session state including sequence numbers.
#[derive(Debug, Clone)]
pub struct Session {
    pub session_id: u32,
    pub seq_no: u8,
}

impl Session {
    /// Create a new session with the given ID.
    pub fn new(session_id: u32) -> Self {
        Self {
            session_id,
            seq_no: 1,
        }
    }

    /// Get the current sequence number for the next request.
    pub fn current_seq(&self) -> u8 {
        self.seq_no
    }

    /// Advance to the next sequence number after sending a request.
    ///
    /// Client packets use odd sequence numbers, server replies use even.
    pub fn advance_after_request(&mut self) {
        self.seq_no = self.seq_no.wrapping_add(1);
    }

    /// Advance after receiving a reply (for multi-step exchanges).
    pub fn advance_after_reply(&mut self) {
        self.seq_no = self.seq_no.wrapping_add(1);
    }

    /// Check if we expect a server reply (even sequence number).
    pub fn expects_reply(&self) -> bool {
        self.seq_no.is_multiple_of(2)
    }
}

impl TacacsClient {
    /// Create a new session for a TACACS+ transaction.
    pub fn new_session(&self) -> Session {
        Session::new(self.next_session_id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_initial_state() {
        let session = Session::new(12345);
        assert_eq!(session.session_id, 12345);
        assert_eq!(session.seq_no, 1);
        assert!(!session.expects_reply());
    }

    #[test]
    fn session_sequence_advancement() {
        let mut session = Session::new(1);

        assert_eq!(session.current_seq(), 1);
        assert!(!session.expects_reply());

        session.advance_after_request();
        assert_eq!(session.current_seq(), 2);
        assert!(session.expects_reply());

        session.advance_after_reply();
        assert_eq!(session.current_seq(), 3);
        assert!(!session.expects_reply());
    }

    #[test]
    fn session_sequence_wraps() {
        let mut session = Session::new(1);
        session.seq_no = 255;

        session.advance_after_request();
        assert_eq!(session.seq_no, 0);
    }

    #[test]
    fn client_generates_unique_session_ids() {
        let counter = AtomicU32::new(1);

        let id1 = counter.fetch_add(1, Ordering::Relaxed);
        let id2 = counter.fetch_add(1, Ordering::Relaxed);
        let id3 = counter.fetch_add(1, Ordering::Relaxed);

        assert_eq!(id1, 1);
        assert_eq!(id2, 2);
        assert_eq!(id3, 3);
    }
}
