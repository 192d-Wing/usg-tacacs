---
icon: lucide/lock-keyhole
---

# TLS and trust

Management and TACACS-over-TLS listeners require TLS 1.3 and mutual
certificate authentication. Legacy TACACS+ on TCP/49 is a separate supported
transport for NADs that cannot implement RFC 9887.

## Management listener

```yaml
management:
  listener:
    address: 0.0.0.0:8443
    certificateFile: /run/tls/api/server.crt
    privateKeyFile: /run/tls/api/server.key
    clientCaFile: /run/tls/api/client-ca.crt
    minimumVersion: "1.3"
```

The certificate identity is mapped to typed RBAC subjects. A reverse proxy may
use TCP passthrough; it must not replace certificate identity with an HTTP
header.

A TLS handshake must be complete after 10 seconds. Further limits are in
[Connection limits](admin/management-api.md#connection-limits).

## TACACS-over-TLS listener

```yaml
spec:
  role: tls
  listeners:
    tls:
      address: 0.0.0.0:300
      certificateFile: /run/tls/dataplane/server.crt
      privateKeyFile: /run/tls/dataplane/server.key
      clientCaFile: /run/tls/dataplane/client-ca.crt
      minimumVersion: "1.3"
```

Each TLS NAD is declared with certificate identities. Validate the full chain,
extended key usage, validity period, device identity, and revocation design.
Declare every name in the certificate, the common name included; see
[NAD lifecycle](operator/nad-lifecycle.md#create-a-yaml-owned-nad).

This listener closes a connection whose TLS handshake is not complete after 10
seconds. The limit is fixed and does not affect established connections.

### Unencrypted flag

Over TLS, every TACACS+ packet must carry `TAC_PLUS_UNENCRYPTED_FLAG` (RFC 9887
section 4). It means that the body is not obfuscated; TLS protects it. The server
answers a packet without the flag with an ERROR and closes the connection. No
login or authorization is possible that way, and no setting changes this. See
[Protocol conformance](rfc/index.md#unencrypted-flag) for the exact rule.

Each refusal gives one audit record:

| Field | Value |
| --- | --- |
| `event` | `packet_refused` |
| `reason` | `unencrypted-flag-missing` |
| `peer` | Address and port of the client |
| `data` | Packet type, sequence number and kind of reply, for example `type=1;seq=1;reply=authen` |
| `user` | Empty, because the body is not read |

## OpenSSH helpers

`tacacs-pam-helper` and `tacacs-authkeys` connect to the TLS listener. Give
`--server` an IPv4 address; the helpers do not resolve names. The server
certificate must contain that address.

- `--timeout` (`TACACS_TIMEOUT`, or `timeout_secs` in the JSON file) is a limit
  in seconds, 30 by default. It applies to connecting, TLS handshake included,
  and again to each request. A login with `--authorize` can therefore take three
  times the value. 0 is refused and does not mean "no limit".
- Warnings and errors go to stderr, also without `--debug`. They never contain
  the password. User names and message text from the server appear only with
  `--debug`. Control characters and line breaks are escaped.
- Input that is too long for its TACACS+ field is refused and not sent. The limit
  is 255 bytes for a user name or password.
- On any error `tacacs-authkeys` prints no keys. It exits with 1, or with 2 for an
  invalid command line.

| Exit code of `tacacs-pam-helper` | Meaning |
| --- | --- |
| 0 | Login accepted |
| 1 | Login refused, server reply without the unencrypted flag, or input too long (checked after connecting) |
| 2 | Any other error, such as an unreachable server or a reached time limit |

Keep the module `required` in the PAM stack, so that every code except 0 denies.

## Upgrading from 0.83.0 or earlier

Up to 0.83.0 the TLS listener refused the unencrypted flag, and the client
library and OpenSSH helpers did not send it. Later releases require it. Mixed
versions deny every login:

| Client | Server | Result |
| --- | --- | --- |
| Helper up to 0.83.0 | Later release | ERROR reply, connection closed |
| Later helper | Up to 0.83.0 | Connection closed without a reply |
| Device that follows RFC 9887 | Up to 0.83.0 | Connection closed without a reply |
| Device that follows RFC 9887 | Later release | Flag accepted |

Upgrade the TLS workload and every host with the OpenSSH helpers in the same
maintenance window:

1. List the hosts that use the helpers, with the output of `--version`. A server
   up to 0.83.0 does not report old clients.
2. Keep a tested way into these hosts that does not use TACACS+.
3. Remove `--forbid-unencrypted` from start commands and `forbid_unencrypted`
   from JSON configuration. The server does not start with the option, and the
   policy ingest service refuses a document with the field. The typed YAML and
   the Helm chart never had it.
4. Check that no helper is configured with a timeout of 0.
5. Upgrade the TLS workload and the hosts. Build the helpers with
   `cargo build --locked --release -p usg-tacacs-openssh`. While old and new replicas run
   together, every client fails on some of its connections.
6. Search the audit log for the reason `unencrypted-flag-missing`. The `peer`
   field names each client that still has to be upgraded or replaced.
7. Test a login from each host before you close the window.

A rollback needs the same coordination. The legacy listener and the management
listener are not affected by the flag. If you use the JIT lease store, also follow
[its upgrade steps](admin/jit-leases.md#upgrading-from-0830-or-earlier).

## Legacy is not TLS

Changing a TACACS+ port to 300 does not enable RFC 9887. A configuration that
still uses an ordinary TACACS shared secret and does not establish a TLS
handshake remains legacy TACACS+, regardless of port number.

Use packet capture in an isolated lab to verify a TLS 1.3 handshake and mutual
certificate authentication before classifying a vendor/platform as TLS.

## Key handling and rotation

- Mount private keys read-only from the approved secret provider.
- Use distinct keys and trust domains for management and data plane.
- Never place keys or passwords in ConfigMaps or Helm values.
- Monitor expiry and test renewal before the response window.
- Roll certificates without accepting an unvalidated identity.
- Preserve audit evidence before emergency trust changes.

See [EST provisioning](est-provisioning.md) for the optional compatibility
enrollment integration.
