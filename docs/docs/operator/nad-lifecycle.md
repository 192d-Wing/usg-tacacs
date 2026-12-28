---
icon: lucide/router
---

# NAD lifecycle runbook

This runbook applies to Network Access Devices created in typed YAML, the web
UI, or Management API automation.

## Choose ownership

Use YAML ownership for baseline and infrastructure-managed devices. Use API
ownership where an authorized administrative workflow needs independent
lifecycle management. Do not define the same NAD in both stores.

Servers without YAML can also have NADs on the command line. [Conflicts](#conflicts)
covers them.

## Create an API-owned NAD

1. Generate a UUID correlation ID and an idempotency key.
2. For a legacy NAD, generate a unique shared secret in the approved secret
   manager and mount it at the path represented by the API's opaque
   `secretRef`. Never include the secret value in the request.
3. Submit `POST /api/mgmt/v1/nads` using an mTLS identity with
   `tacacs:CreateNad`.
4. Record the resource ID, ETag, actor, correlation ID, and audit event.
5. Poll reconciliation until the resource is applied or returns a stable
   failure.
6. Configure the NAD with its transport-specific settings.
7. Test authentication, authorization, and accounting.
8. Verify the real source address and NAD identity in signed audit records.

Retry the same logical create with the same idempotency key. Do not generate a
new key merely because the client timed out.

## Create a YAML-owned NAD

1. Add the NAD to `spec.nads` in a reviewed site configuration change.
2. Provision any external secret or certificate before deployment. For a TLS NAD,
   list every name of its certificate in `certificateIdentities`: the common name
   and each DNS, URI, and IP address entry of the subject alternative name. The
   conflict check knows only declared names, and the server refuses a certificate
   whose names belong to two NADs.
3. Run strict configuration validation with file checks.
4. Render and review the Helm diff.
5. Deploy using the standard change procedure.
6. Confirm inventory reports `owner: yaml` and `mutable: false`.
7. Test AAA and signed audit attribution.

## Update

For an API-owned NAD, retrieve the current representation and ETag, then use
`PATCH` with `If-Match`. A stale ETag must return a concurrency error; retrieve
the current resource and consciously reconcile the competing change.

For a YAML-owned NAD, update the declarative source and deploy it. API mutation
of YAML-owned resources must remain prohibited.

Any source address, transport, certificate identity, or secret-reference
change requires a new reconciliation check and AAA test.

After a certificate change, or a change from TLS to legacy, remove the old
certificate names from `--tls-allowed-client-cn` and `--tls-allowed-client-san`
if they are listed there. An allowlisted certificate that no NAD record claims is
admitted.

## Rotate a legacy shared secret

Shared-secret rotation requires a coordinated device/server window because
many NADs cannot hold overlapping secrets:

1. Confirm local break-glass access under the organization's procedure.
2. Create a new unique secret version without exposing it in logs or tickets.
3. Make the new version available at the existing secret reference.
4. Update the device in the approved order for that platform.
5. Trigger or wait for secret reconciliation on every replica.
6. Test a new TACACS connection, authorization, and accounting.
7. Remove the old secret version after the rollback window.
8. Verify audit continuity and close the change record.

Do not rotate multiple unrelated NADs simultaneously unless the recovery plan
has been explicitly tested.

## Retire

A NAD has no disabled state. To stop its access for a time, block it in the
network or delete it and create it again later.

1. Confirm the exact NAD and owner.
2. Preserve its configuration, audit references, and active-session context.
3. Revoke associated JIT leases where applicable.
4. Remove the certificate names of the NAD from `--tls-allowed-client-cn` and
   `--tls-allowed-client-san` if they are listed there, and restart the server.
   These lists are not part of the NAD record. If an entry stays, the server
   admits the certificate after the deletion as a device that is not JIT-managed.
5. Delete an API-owned NAD with the current ETag. Remove a YAML-owned NAD from
   `spec.nads` and deploy the change. Remove a command-line NAD from the secrets
   file and from both variables, and restart the server.
6. Confirm reconciliation and that new connections are refused.
7. Remove the external secret or certificate only after the retention window.
8. Preserve forensic audit records according to retention policy.

Deletion of desired state is not authorization to destroy audit evidence.

## Conflicts

A NAD is in conflict when its name, source address, or certificate identity
belongs to another NAD. Certificate identities are compared exactly. The
reconciliation resource shows the state `conflict` of an API-owned NAD with the
reason.

| API-owned NAD claims | Effect |
| --- | --- |
| Name, address, or certificate identity of a YAML NAD | The YAML NAD keeps working. The API-owned NAD is inactive |
| Name or address of a command-line NAD with an entry in `JIT_LEGACY_NADS` | The command-line NAD keeps working. The API-owned NAD is inactive |
| Address of a command-line NAD without such an entry | Both are refused |
| Certificate identity of another API-owned NAD | Both are inactive and refused |
| Certificate of a TLS device that only an allowlist or `JIT_MANAGED_NADS` names | If the API-owned NAD is active, the device accepts JIT leases only. If it is inactive, the certificate is refused, whatever the allowlist says |

To end a conflict, delete or change the API-owned NAD that is wrong. A change
through the API is reconciled at once by the replica that receives it. All other
replicas and roles follow at their next periodic reconciliation, every 15 seconds
while the database is available.

### Who can cause a conflict

A holder of `tacacs:CreateNad` or `tacacs:UpdateNad` can interrupt the service of
a device in the last three rows of the table. The conflict refuses connections;
it does not open another way to log in. To avoid this:

- grant both permissions only to identities that administer all NADs;
- declare devices in YAML, with every name of their certificates, instead of in an
  allowlist or `JIT_MANAGED_NADS`; and
- alert on the state `conflict`.

## Failure states

| State | Operator response |
| --- | --- |
| Conflict | Remove duplicate name/source/certificate identity from one owner. See [Conflicts](#conflicts) |
| Invalid | Correct the typed resource; do not bypass validation |
| Secret unavailable | Repair the mount/provider reference without printing it |
| Certificate rejected | Verify trust, SAN identity, validity, and time |
| Legacy connection closed without a reply | The source has no active secret. See the [troubleshooting checklist](../operations.md#troubleshooting-checklist) |
| Applied but AAA fails | Check device configuration, source preservation, and policy |
| Audit verification fails | Stop mutation and invoke incident response |
