---
icon: lucide/book-open-check
---

# Protocol and RFC conformance

USG TACACS implements TACACS+ packet handling based on RFC 8907 and a
TACACS-over-TLS transport based on RFC 9887. This page describes scope; test
evidence and release artifacts determine conformance for a specific release.

## RFC 8907 scope

The codec supports authentication, authorization, accounting, session IDs,
sequence validation, flags, attributes, and legacy shared-secret body
obfuscation. Legacy obfuscation is protocol compatibility, not modern
cryptographic confidentiality; protect TCP/49 with network controls or IPsec.

The server rejects invalid lengths, sequences, service/protocol combinations,
unsupported/deprecated paths, and unauthenticated legacy peers according to
its fail-closed validation rules. Resource and session limits must be exercised
by negative tests.

## RFC 9887 scope

The TLS role:

- listens conventionally on TCP/300;
- requires TLS 1.3;
- requires and validates a client certificate;
- maps the validated certificate to a configured NAD identity;
- requires `TAC_PLUS_UNENCRYPTED_FLAG` in every packet; and
- runs independently from the legacy role.

### Unencrypted flag

The listener decides which rule applies. Nothing in a packet can change it, and
there is no setting for it.

| Transport | Rule | Packet that breaks it |
| --- | --- | --- |
| TLS, TCP/300 | The flag is required in every packet, and bodies are never obfuscated (RFC 9887 section 4) | Audit record, ERROR reply, connection closed |
| Legacy, TCP/49 | The flag is refused, and every body is obfuscated (RFC 8907 sections 4.5 and 10.5.2) | Connection closed without a reply |

For a TLS packet without the flag, the server reads the header only. It checks
no credential, lease or policy. The reply carries the flag and depends on the
packet:

- authentication, authorization or accounting: the ERROR status of that type;
- another packet type: a header without a body (RFC 8907 section 3.6);
- an even sequence number, 0 or 255, or another major version: no reply, because
  RFC 8907 allows no valid one.

The server then closes the whole connection, including other sessions on a
single-connect connection.

The client library `tacacs-client-tls` sets the flag in every request. A reply
without it counts as a failure: the client logs a warning, closes the connection
and does not try another transport.

### Known deviations in header handling

This list covers packet headers only:

- The server refuses a packet with an unknown flag bit and closes the
  connection. RFC 8907 section 4.1 says to ignore such bits.
- A packet of an unknown type that does carry the flag gets no header-only error
  (RFC 8907 section 3.6). The server closes the connection.

### Evidence

Automated tests cover the flag rules in the codec, over real TLS and legacy
connections to the server, and in the client library. No network device and no
RFC 9887 implementation from another vendor has been tested with them.

Port number is not a conformance test. A device using ordinary TACACS+ shared
secret framing on TCP/300 is not using RFC 9887.

## Release verification

For each release, retain:

1. protocol unit and malformed-packet test results;
2. TLS 1.3/mTLS handshake tests and packet captures;
3. supported/unsupported authentication action/type matrix;
4. authorization and accounting semantic tests;
5. single-connection and keepalive tests;
6. vendor interoperability evidence by exact platform/release;
7. fuzzing and resource-bound results; and
8. documented deviations or unimplemented optional behavior.

Avoid unqualified “fully compliant” claims. Conformance statements must name
the release, RFC sections, test suite, and known limitations.

## References

- [RFC 8907 — The TACACS+ Protocol](https://www.rfc-editor.org/rfc/rfc8907)
- [RFC 9887 — TACACS+ over TLS 1.3](https://www.rfc-editor.org/rfc/rfc9887)
