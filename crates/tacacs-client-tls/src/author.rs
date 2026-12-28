// SPDX-License-Identifier: Apache-2.0
//! TACACS+ authorization operations for TLS client.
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
//! | AC-17 | Access Control | Implemented | 2026-01-31 | See functions below |
//! | AC-3 | Access Control | Implemented | 2026-01-31 | See functions below |
//! | AC-6 | Access Control | Implemented | 2026-01-31 | See functions below |
//! | CM-5 | Configuration Management | Implemented | 2026-01-31 | See functions below |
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
//!     "CM"
//!   ],
//!   "total_controls": 4,
//!   "file_path": "crates/tacacs-client-tls/src/author.rs"
//! }
//! ```
//!
//! </details>
//!
//! This module provides authorization methods for checking user permissions
//! to execute commands or access services.
//!
//! # Example
//!
//! ```ignore
//! // Check if user can execute a command
//! let result = client.authorize_command("alice", "show", &["version"]).await?;
//!
//! match result {
//!     AuthorResult::PassAdd { args, .. } => println!("Authorized with args: {:?}", args),
//!     AuthorResult::Fail { .. } => println!("Not authorized"),
//!     _ => {}
//! }
//! ```
//!
//! # NIST SP 800-53 Security Controls
//!
//! This module implements the following security controls:
//!
//! - **AC-3 (Access Enforcement)**: Enforces access control decisions by
//!   checking authorization before allowing command execution or service access.
//!
//! - **AC-6 (Least Privilege)**: Supports privilege levels (0-15) to enforce
//!   minimum necessary access rights for each user/command combination.
//!
//! - **AC-17 (Remote Access)**: Controls remote access to network devices
//!   by authorizing shell, exec, and other remote access services.
//!
//! - **CM-5 (Access Restrictions for Change)**: Enforces authorization for
//!   configuration commands to prevent unauthorized system changes.

use crate::client::TacacsClient;
use crate::packet::{FieldReader, ReplyBody, length_u8};
use anyhow::Result;
use bytes::{BufMut, BytesMut};
use tracing::{debug, instrument};
use usg_tacacs_proto::{
    AUTHOR_STATUS_ERROR, AUTHOR_STATUS_FAIL, AUTHOR_STATUS_PASS_ADD, AUTHOR_STATUS_PASS_REPL,
    TYPE_AUTHOR,
};

/// Authentication method used for the authorization request.
pub const AUTHEN_METHOD_TACACSPLUS: u8 = 0x06;

/// Result of an authorization request.
#[derive(Debug, Clone)]
pub enum AuthorResult {
    /// Authorization passed, server adds attributes to request.
    PassAdd {
        /// Server message.
        server_msg: String,
        /// Additional data from server.
        data: String,
        /// Arguments to add to the request.
        args: Vec<String>,
    },
    /// Authorization passed, server replaces request attributes.
    PassReplace {
        /// Server message.
        server_msg: String,
        /// Additional data from server.
        data: String,
        /// Arguments that replace the original request.
        args: Vec<String>,
    },
    /// Authorization denied.
    Fail {
        /// Server message explaining denial.
        server_msg: String,
        /// Additional data from server.
        data: String,
    },
    /// Server error occurred.
    Error {
        /// Error message from server.
        server_msg: String,
        /// Additional data from server.
        data: String,
    },
}

impl TacacsClient {
    /// Authorize a shell command execution.
    ///
    /// Checks if the user is allowed to execute the specified command with
    /// the given arguments.
    ///
    /// # Arguments
    ///
    /// * `username` - The authenticated username
    /// * `cmd` - The command to authorize (e.g., "show", "configure")
    /// * `cmd_args` - Command arguments (e.g., ["version"], ["terminal"])
    ///
    /// # NIST Controls
    /// - **AC-3 (Access Enforcement)**: Command authorization check
    /// - **AC-6 (Least Privilege)**: Enforce minimum necessary access
    #[instrument(skip(self), fields(username = %username, cmd = %cmd))]
    pub async fn authorize_command(
        &mut self,
        username: &str,
        cmd: &str,
        cmd_args: &[&str],
    ) -> Result<AuthorResult> {
        let session = self.new_session();

        // Build arguments list
        let mut args = vec!["service=shell".to_string(), format!("cmd={}", cmd)];
        for arg in cmd_args {
            args.push(format!("cmd-arg={}", arg));
        }

        let body = build_author_request(
            AUTHEN_METHOD_TACACSPLUS,
            0, // priv_lvl
            usg_tacacs_proto::AUTHEN_TYPE_PAP,
            1, // authen_service (login)
            username.as_bytes(),
            b"", // port
            b"", // rem_addr
            &args,
        )?;

        let reply: AuthorReply = self.exchange(&session, &body).await?;

        debug!(status = reply.status, "received authorization reply");

        Ok(parse_author_result(&reply))
    }

    /// Authorize access to a service.
    ///
    /// Checks if the user is allowed to access a specific service with
    /// the given attributes.
    ///
    /// # Arguments
    ///
    /// * `username` - The authenticated username
    /// * `service` - The service name (e.g., "shell", "ppp", "login")
    /// * `protocol` - Optional protocol (e.g., "ip", "exec")
    /// * `attrs` - Additional service-specific attributes
    ///
    /// # NIST Controls
    /// - **AC-3 (Access Enforcement)**: Service authorization check
    #[instrument(skip(self, attrs), fields(username = %username, service = %service))]
    pub async fn authorize_service(
        &mut self,
        username: &str,
        service: &str,
        protocol: Option<&str>,
        attrs: &[(&str, &str)],
    ) -> Result<AuthorResult> {
        let session = self.new_session();

        let mut args = vec![format!("service={}", service)];

        if let Some(proto) = protocol {
            args.push(format!("protocol={}", proto));
        }

        for (key, value) in attrs {
            args.push(format!("{}={}", key, value));
        }

        let body = build_author_request(
            AUTHEN_METHOD_TACACSPLUS,
            0,
            usg_tacacs_proto::AUTHEN_TYPE_PAP,
            1,
            username.as_bytes(),
            b"",
            b"",
            &args,
        )?;

        let reply: AuthorReply = self.exchange(&session, &body).await?;

        debug!(
            status = reply.status,
            "received service authorization reply"
        );

        Ok(parse_author_result(&reply))
    }

    /// Authorize with a custom set of attributes.
    ///
    /// This is the lowest-level authorization method, allowing full control
    /// over the authorization request attributes.
    ///
    /// # Arguments
    ///
    /// * `username` - The authenticated username
    /// * `priv_lvl` - Privilege level (0-15)
    /// * `args` - List of attribute strings (e.g., "service=shell", "cmd=show")
    #[instrument(skip(self, args), fields(username = %username, priv_lvl = priv_lvl))]
    pub async fn authorize_custom(
        &mut self,
        username: &str,
        priv_lvl: u8,
        args: &[String],
    ) -> Result<AuthorResult> {
        let session = self.new_session();

        let body = build_author_request(
            AUTHEN_METHOD_TACACSPLUS,
            priv_lvl,
            usg_tacacs_proto::AUTHEN_TYPE_PAP,
            1,
            username.as_bytes(),
            b"",
            b"",
            args,
        )?;

        let reply: AuthorReply = self.exchange(&session, &body).await?;

        debug!(status = reply.status, "received custom authorization reply");

        Ok(parse_author_result(&reply))
    }
}

/// Build an authorization request packet body.
#[allow(clippy::too_many_arguments)]
fn build_author_request(
    authen_method: u8,
    priv_lvl: u8,
    authen_type: u8,
    authen_service: u8,
    user: &[u8],
    port: &[u8],
    rem_addr: &[u8],
    args: &[String],
) -> Result<Vec<u8>> {
    let mut buf = BytesMut::new();

    buf.put_u8(authen_method);
    buf.put_u8(priv_lvl);
    buf.put_u8(authen_type);
    buf.put_u8(authen_service);
    buf.put_u8(length_u8("user name", user.len())?);
    buf.put_u8(length_u8("port", port.len())?);
    buf.put_u8(length_u8("remote address", rem_addr.len())?);
    buf.put_u8(length_u8("argument list", args.len())?);

    // Argument lengths
    for arg in args {
        buf.put_u8(length_u8("argument", arg.len())?);
    }

    buf.extend_from_slice(user);
    buf.extend_from_slice(port);
    buf.extend_from_slice(rem_addr);

    // Arguments
    for arg in args {
        buf.extend_from_slice(arg.as_bytes());
    }

    Ok(buf.to_vec())
}

/// Authorization reply from server.
struct AuthorReply {
    status: u8,
    server_msg: String,
    data: String,
    args: Vec<String>,
}

impl ReplyBody for AuthorReply {
    const PACKET_TYPE: u8 = TYPE_AUTHOR;

    /// Parse the body of an authorization reply.
    ///
    /// RFC 8907 §6.2: status, argument count, `server_msg` length, data length, one
    /// length per argument, then the fields. The count is one byte, so the loops end
    /// after at most 255 arguments.
    fn parse(body: &[u8]) -> Result<Self> {
        let mut fields = FieldReader::new(body);
        let status = fields.u8()?;
        let arg_cnt = usize::from(fields.u8()?);
        let server_msg_len = fields.length()?;
        let data_len = fields.length()?;
        let arg_lens = fields.bytes(arg_cnt)?;
        let server_msg = fields.text(server_msg_len)?;
        let data = fields.text(data_len)?;
        let args = arg_lens
            .iter()
            .map(|len| fields.text(usize::from(*len)))
            .collect::<Result<Vec<_>>>()?;
        fields.finish()?;

        Ok(Self {
            status,
            server_msg,
            data,
            args,
        })
    }
}

/// Parse authorization reply into result enum.
fn parse_author_result(reply: &AuthorReply) -> AuthorResult {
    match reply.status {
        AUTHOR_STATUS_PASS_ADD => AuthorResult::PassAdd {
            server_msg: reply.server_msg.clone(),
            data: reply.data.clone(),
            args: reply.args.clone(),
        },
        AUTHOR_STATUS_PASS_REPL => AuthorResult::PassReplace {
            server_msg: reply.server_msg.clone(),
            data: reply.data.clone(),
            args: reply.args.clone(),
        },
        AUTHOR_STATUS_FAIL => AuthorResult::Fail {
            server_msg: reply.server_msg.clone(),
            data: reply.data.clone(),
        },
        AUTHOR_STATUS_ERROR => AuthorResult::Error {
            server_msg: reply.server_msg.clone(),
            data: reply.data.clone(),
        },
        _ => AuthorResult::Error {
            server_msg: format!("unknown status: 0x{:02x}", reply.status),
            data: String::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_author_request_shell_cmd() {
        let args = vec![
            "service=shell".to_string(),
            "cmd=show".to_string(),
            "cmd-arg=version".to_string(),
        ];

        let body = build_author_request(
            AUTHEN_METHOD_TACACSPLUS,
            0,
            usg_tacacs_proto::AUTHEN_TYPE_PAP,
            1,
            b"alice",
            b"",
            b"",
            &args,
        )
        .unwrap();

        assert_eq!(body[0], AUTHEN_METHOD_TACACSPLUS);
        assert_eq!(body[1], 0); // priv_lvl
        assert_eq!(body[4], 5); // user len
        assert_eq!(body[7], 3); // arg count
    }

    #[test]
    fn build_author_request_no_args() {
        let body = build_author_request(
            AUTHEN_METHOD_TACACSPLUS,
            15,
            usg_tacacs_proto::AUTHEN_TYPE_PAP,
            1,
            b"admin",
            b"tty0",
            b"192.168.1.1",
            &[],
        )
        .unwrap();

        assert_eq!(body[1], 15); // priv_lvl
        assert_eq!(body[4], 5); // user len
        assert_eq!(body[5], 4); // port len
        assert_eq!(body[6], 11); // rem_addr len
        assert_eq!(body[7], 0); // arg count
    }

    #[test]
    fn parse_author_reply_reads_every_field() {
        let reply = AuthorReply::parse(b"\x01\x02\x00\x02\x00\x01\x03\x00hidabc").unwrap();
        assert_eq!(reply.status, AUTHOR_STATUS_PASS_ADD);
        assert_eq!(reply.server_msg, "hi");
        assert_eq!(reply.data, "d");
        assert_eq!(reply.args, ["abc", ""]);
    }

    /// A reply that lies about its lengths used to panic the client.
    #[test]
    fn parse_author_reply_refuses_every_wrong_length() {
        let valid = b"\x01\x02\x00\x02\x00\x01\x03\x00hidabc";
        for len in 0..valid.len() {
            assert!(AuthorReply::parse(&valid[..len]).is_err(), "length {len}");
        }
        for body in [
            b"\x01\xff\x00\x00\x00\x00".as_slice(),
            b"\x01\x00\xff\xff\x00\x00",
            b"\x01\x00\x00\x00\xff\xff",
            b"\x01\x01\x00\x00\x00\x00\xff",
            b"\x01\x00\x00\x00\x00\x00trailing",
        ] {
            assert!(AuthorReply::parse(body).is_err(), "accepted {body:?}");
        }
    }

    #[test]
    fn parse_author_result_pass_add() {
        let reply = AuthorReply {
            status: AUTHOR_STATUS_PASS_ADD,
            server_msg: "OK".to_string(),
            data: "".to_string(),
            args: vec!["priv-lvl=15".to_string()],
        };

        match parse_author_result(&reply) {
            AuthorResult::PassAdd { args, .. } => {
                assert_eq!(args.len(), 1);
                assert_eq!(args[0], "priv-lvl=15");
            }
            _ => panic!("expected PassAdd"),
        }
    }

    #[test]
    fn parse_author_result_pass_replace() {
        let reply = AuthorReply {
            status: AUTHOR_STATUS_PASS_REPL,
            server_msg: "Modified".to_string(),
            data: "".to_string(),
            args: vec!["cmd=show".to_string(), "cmd-arg=running-config".to_string()],
        };

        match parse_author_result(&reply) {
            AuthorResult::PassReplace {
                args, server_msg, ..
            } => {
                assert_eq!(server_msg, "Modified");
                assert_eq!(args.len(), 2);
            }
            _ => panic!("expected PassReplace"),
        }
    }

    #[test]
    fn parse_author_result_fail() {
        let reply = AuthorReply {
            status: AUTHOR_STATUS_FAIL,
            server_msg: "Command not permitted".to_string(),
            data: "".to_string(),
            args: vec![],
        };

        match parse_author_result(&reply) {
            AuthorResult::Fail { server_msg, .. } => {
                assert_eq!(server_msg, "Command not permitted");
            }
            _ => panic!("expected Fail"),
        }
    }

    #[test]
    fn parse_author_result_error() {
        let reply = AuthorReply {
            status: AUTHOR_STATUS_ERROR,
            server_msg: "Internal error".to_string(),
            data: "".to_string(),
            args: vec![],
        };

        match parse_author_result(&reply) {
            AuthorResult::Error { server_msg, .. } => {
                assert_eq!(server_msg, "Internal error");
            }
            _ => panic!("expected Error"),
        }
    }

    /// Each field, each argument and the argument count take 255, not 256.
    #[test]
    fn build_author_request_limits_every_field() {
        let build = |lens: [usize; 3], args: &[String]| {
            let [user, port, rem_addr] = lens.map(|len| vec![b'x'; len]);
            build_author_request(6, 0, 2, 1, &user, &port, &rem_addr, args)
        };
        let body = build([255; 3], &vec!["x".repeat(255); 255]).unwrap();
        assert_eq!(body[4..8], [255; 4]);
        assert_eq!(body.len(), 8 + 255 + 3 * 255 + 255 * 255);
        for lens in [[256, 0, 0], [0, 256, 0], [0, 0, 256]] {
            assert!(build(lens, &[]).is_err(), "lengths {lens:?}");
        }
        assert!(build([0; 3], &["x".repeat(256)]).is_err());
        assert!(build([0; 3], &vec!["x".to_string(); 256]).is_err());
    }
}
