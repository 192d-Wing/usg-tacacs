---
icon: lucide/settings
---

# Management API

The USG TACACS Management API administers TACACS runtime state. It is separate
from the JITPW user API. The management workload serves the OpenAPI 3.1.1
contract and Swagger UI on the same TLS 1.3 mTLS origin.

See [Authorization controls](authorization-controls.md) for the complete action
catalog and decision attributes.

## Security

Production startup requires a server certificate, private key, client CA, TLS
1.3, and typed RBAC:

```yaml
management:
  listener:
    address: 0.0.0.0:8443
    certificateFile: /run/tls/api/server.crt
    privateKeyFile: /run/tls/api/server.key
    clientCaFile: /run/tls/api/client-ca.crt
    minimumVersion: "1.3"
  rbac:
    roles:
      nad-automation:
        permissions:
          - tacacs:ListNads
          - tacacs:GetNad
          - tacacs:CreateNad
          - tacacs:UpdateNad
          - tacacs:DeleteNad
      forensic-reader:
        permissions: [tacacs:ListNadAuditEvents, tacacs:VerifyNadAuditEvents]
    subjects:
      - certificateIdentity: uri:spiffe://example.mil/tacacs/nad-automation
        role: nad-automation
```

Supported identity selectors are `cn:`, `dns:`, `email:`, and `uri:`. Exactly
one configured selector must match the validated certificate. Runtime requests
cannot assert identity through a header.

Permissions are exact `tacacs:{Action}{Object}` strings. They do not imply
adjacent actions: `tacacs:ListNads` does not grant `tacacs:GetNad`, and neither
grants create, update, or delete. Wildcards and unknown actions are rejected
when configuration is validated.

Use TCP passthrough if a load balancer is required. Restrict the Service with
NetworkPolicy in addition to mTLS and RBAC.

## Connection limits

The limits in this table are fixed, except the last one:

| Limit | Value |
| --- | --- |
| TLS handshake | 10 seconds |
| One complete request head; also an idle keep-alive connection | 30 seconds |
| Request body and processing | 30 seconds, then status `504` |
| Life of a connection, after which it takes no further request | 120 seconds |
| Time for the last request to finish after that | 60 seconds |
| Concurrent connections from one source address | `--max-connections-per-ip`, 50 by default |

The management listener counts its connections separately from the TACACS+
listeners, and each replica counts for itself. It closes a connection above the
limit before the TLS handshake and logs `per-peer limit exceeded`. The typed YAML
and the Helm chart have no field for this limit, so a chart deployment uses 50.
Behind a load balancer, read
[Source addresses and limits](reverse-proxy-mtls.md#source-addresses-and-limits).

## Documentation endpoints

Swagger groups operations with OpenAPI tags for status, sessions,
configuration, policy, certificates, NADs, forensic audit, and JIT leases.
Access to documentation follows management mTLS/RBAC; it is not a public
endpoint.

The repository contracts are:

- `docs/api/mgmt/openapi.yaml`
- `docs/api/jit-lease.openapi.yaml`

## Configuration inspection

| Method | Path | Action | Purpose |
| --- | --- | --- | --- |
| `POST` | `/api/mgmt/v1/config/validate` | `tacacs:ValidateConfig` | Dry-run typed YAML validation |
| `GET` | `/api/mgmt/v1/config/schema` | `tacacs:GetConfigSchema` | Typed configuration schema |
| `GET` | `/api/mgmt/v1/config/effective` | `tacacs:GetEffectiveConfig` | Effective declarative config and hash |

Validation does not resolve secret contents. Effective configuration may show
file references but never returns file contents.

## NAD lifecycle

| Method | Path | Action | Control |
| --- | --- | --- | --- |
| `GET` | `/api/mgmt/v1/nads` | `tacacs:ListNads` | Paginated API-owned NADs |
| `GET` | `/api/mgmt/v1/nads/inventory` | `tacacs:ListNadInventory` | YAML and API inventory |
| `GET` | `/api/mgmt/v1/nads/reconciliation` | `tacacs:GetNadReconciliation` | Applied/failure state |
| `GET` | `/api/mgmt/v1/nads/{nadId}` | `tacacs:GetNad` | One API-owned NAD |
| `POST` | `/api/mgmt/v1/nads` | `tacacs:CreateNad` | `Idempotency-Key` |
| `PATCH` | `/api/mgmt/v1/nads/{nadId}` | `tacacs:UpdateNad` | Current `If-Match` ETag |
| `DELETE` | `/api/mgmt/v1/nads/{nadId}` | `tacacs:DeleteNad` | Current `If-Match` ETag |

Mutations require a UUID `X-Correlation-ID`. Legacy NAD requests contain an
opaque `secretRef`, never the secret value.

YAML-owned inventory items are immutable through the API. Accepted API state
becomes active only after reconciliation resolves secrets and detects no
ownership, name, source-address, or certificate-identity conflict. A record in
conflict can also stop the service of some devices that the API does not own; see
[Conflicts](../operator/nad-lifecycle.md#conflicts) before you grant
`tacacs:CreateNad` or `tacacs:UpdateNad`.

Collection endpoints are bounded. Follow `nextOffset`; never assume the first
page is complete.

## Forensic NAD audit

`GET /api/mgmt/v1/audit/nads` exports bounded chronological events with actor,
correlation ID, before/after state, chain hashes, and HMAC signature.
`GET /api/mgmt/v1/audit/nads/verify` verifies bounded pages. Continue until
`complete` is true.

Treat `valid: false` as an integrity incident. Preserve PostgreSQL, raw audit,
Pod metadata, configuration hash, and service logs before remediation. Never
rewrite historical events to repair a chain.

## Asynchronous operations

Reload operations return `202 Accepted` with an operation ID. Poll the
operation resource until `succeeded` or `failed`. A failed reload retains the
previous active policy. With PostgreSQL management storage, operations survive
replica changes and Pod restarts.

## Safe client behavior

- Validate the API server certificate and use an authorized client certificate.
- Generate a UUIDv7 correlation ID when the client standard permits it.
- Expect the server to close idle and long-lived connections, and reconnect.
- Reuse an idempotency key for retries of the same logical create.
- Honor ETags and surface concurrency conflicts.
- Do not log request bodies containing credentials.
- Verify reconciliation after NAD mutation.
- Preserve problem details and correlation IDs without exposing secrets.

See the repository
[Management API architecture](https://github.com/192d-Wing/usg-tacacs/blob/main/docs/api/mgmt/architecture.md)
and
[NAD lifecycle](../operator/nad-lifecycle.md).
