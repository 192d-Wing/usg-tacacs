---
icon: lucide/key-round
---

# JIT password leases

USG TACACS authenticates JIT-managed NADs against short-lived leases issued by
JITPW. PostgreSQL is authoritative for lease metadata and keyed password
verifiers. Passwords are never returned by the API or written to audit.

## Security invariants

- Canonical usernames are lowercase EIDs.
- A lease is bound to exactly one NAD and expires within 15 minutes.
- Revocation takes effect immediately.
- Managed NADs use only JIT authentication and fail closed.
- TLS NAD identity comes from its client certificate.
- Legacy NAD identity requires an exact source mapping and unique secret.
- A shared secret for all legacy NADs and the JIT store exclude each other.
- JITPW and TACACS communicate over the mTLS management listener.
- The issuer receives only `tacacs:CreateJitLease` and
  `tacacs:RevokeJitLease`.

## Typed configuration

Configure the store and keys in each rendered role:

```yaml
jit:
  storeUrl: postgresql://tacacs_jit@postgres.example.mil:5432/tacacs?sslmode=verify-full
  storePasswordFile: /run/secrets/postgres/password
  storeCaFile: /run/tls/postgres/ca.crt
  verifierKeyFile: /run/secrets/jit/verifier-key
  maximumTtlSeconds: 900
```

Configure management RBAC in the same document:

```yaml
management:
  rbac:
    roles:
      jitpw-issuer:
        permissions: [tacacs:CreateJitLease, tacacs:RevokeJitLease]
      jitpw-auditor:
        permissions: [tacacs:GetJitLease]
    subjects:
      - certificateIdentity: dns:jitpw-api.jitpw-system.svc
        role: jitpw-issuer
      - certificateIdentity: dns:jitpw-audit.jitpw-system.svc
        role: jitpw-auditor
```

Mount all referenced files read-only. The PostgreSQL URL contains no password.
Do not configure JIT with environment variables when authoritative YAML is
active.

The server does not start with a YAML document that has no `spec.jit`. Every NAD
in the YAML document and every NAD created through the Management API is
JIT-managed.

## Where the Management API is required

| Configuration | Management API with mTLS |
| --- | --- |
| YAML, `management` role | Required: this role issues the leases |
| YAML, `legacy` or `tls` role | Not possible: these roles only check leases, and their documents must not contain `spec.management` |
| Command line and environment, without YAML | Required in the same process |

All roles need the audit HMAC key, the PostgreSQL password and CA, and the
verifier key.

## Shared secret and JIT store

The server does not start when the JIT store is configured and `--secret` or
`TACACS_SECRET` is set. This applies to every role, with and without YAML. One
secret for every source address cannot tell a managed NAD from another device.

With the JIT store, the legacy listener accepts only sources that have their own
active secret. It closes the connection of every other source without a reply.

### Upgrading from 0.83.0 or earlier

1. Check the workload definition, Secrets included, for `--secret` and
   `TACACS_SECRET`.
2. List the legacy NADs that use the shared secret, and create a unique secret
   for each one.
3. Declare each NAD with its secret: in `spec.nads`, through the Management API,
   or, without YAML, in the file for `--legacy-nad-secrets-file`.
4. In one maintenance window, remove the shared secret, upgrade the server, and
   set the new secret on the devices. Keep a login path to the devices that does
   not depend on TACACS+.
5. Check `GET /api/mgmt/v1/nads/reconciliation` for conflicts, and test a login on
   each device.

## Legacy listener without an active NAD

With the JIT store, the legacy listener starts even if no legacy NAD is active. It
logs the warning `no legacy NAD is active` and refuses every source. A NAD is
served after the reconciliation that activates it, without a restart.

The server still needs the name of at least one managed NAD to start: one entry
in `spec.nads`, legacy or TLS, or one name in `JIT_MANAGED_NADS`. A legacy NAD in
YAML whose secret file cannot be read also stops the start.

## Servers without YAML

These settings are for command-line deployments. With YAML, the server ignores
both variables and takes the NADs from `spec.nads`.

| Variable | Content |
| --- | --- |
| `JIT_MANAGED_NADS` | Names of the managed NADs, separated by commas. At least one is required |
| `JIT_LEGACY_NADS` | Entries `address=name` for the legacy NADs among them. Each address needs its own secret in `--legacy-nad-secrets-file`. Leave the variable unset if there is none; an empty value stops the start |

A name in `JIT_MANAGED_NADS` does not admit a certificate. A TLS NAD that is known
only this way also needs an entry in `--tls-allowed-client-cn` or
`--tls-allowed-client-san`. [Conflicts](../operator/nad-lifecycle.md#conflicts)
describes what an API-owned NAD does to such a device.

## Database

Apply release migrations with a dedicated migration identity. The runtime role
must not own the schema or receive migration privileges. Use validated
PostgreSQL TLS, point-in-time recovery, encrypted backups, and audited restore
access.

A restored database is usable only with the exact verifier key that created
its unexpired leases. If continuity cannot be proven, revoke all restored
active leases before admitting traffic.

## API

The JIT lease contract is OpenAPI 3.1.1 and its protected Swagger UI is served
on the management origin. Operations are:

| Method | Path | Permission |
| --- | --- | --- |
| `POST` | `/api/v1/jit-leases` | `tacacs:CreateJitLease` |
| `GET` | `/api/v1/jit-leases/{lease_id}` | `tacacs:GetJitLease` |
| `DELETE` | `/api/v1/jit-leases/{lease_id}` | `tacacs:RevokeJitLease` |

Creation requires `Idempotency-Key` and `X-Correlation-ID`. Proxies, service
meshes, APM, and request loggers must not capture create bodies.

## Rotation

The verifier key is shared across replicas. Drain or revoke outstanding leases
before coordinated replacement, then restart all roles under one controlled
change. Rotate PostgreSQL credentials independently and verify store health.

## Validation

- A lease succeeds only for its exact EID and NAD.
- The credential fails on a different NAD.
- Expired and revoked leases fail.
- Managed NADs cannot fall back.
- The server does not start with a shared secret.
- A legacy source without its own secret is refused.
- The issuer cannot read leases unless separately authorized.
- Audit contains lease/correlation metadata but no credential or verifier.
- Store failure produces a closed authentication result and alert.
