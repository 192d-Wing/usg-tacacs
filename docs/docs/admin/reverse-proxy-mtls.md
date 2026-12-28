---
icon: lucide/network
---

# Management mTLS and load balancers

USG TACACS authenticates Management API clients from the certificate validated
by its own TLS 1.3 listener. An HTTP reverse proxy cannot replace that identity
with `X-User-CN`, `X-Forwarded-Client-Cert`, or another header.

## Supported design

```mermaid
flowchart LR
    Client["Administrative mTLS client"] -->|"TLS 1.3"| LB["L4 load balancer"]
    LB -->|"TCP passthrough"| API["USG TACACS management role"]
    API -->|"Validate certificate and RBAC"| Handler["API operation"]
```

The load balancer may select a healthy replica but must preserve the TLS stream
unchanged. Terminating and re-originating HTTPS destroys end-to-end client
certificate authentication unless a separately designed cryptographic
delegation protocol exists; ordinary forwarding headers are insufficient.

## Source addresses and limits

The management listener allows 50 concurrent connections from one source address
by default (`--max-connections-per-ip`). It counts the address of the TCP
connection, before the TLS handshake. If the load balancer replaces the client
address with its own, all clients behind it share one count, JITPW included. When
the count reaches the limit, the server refuses further connections from all of
them.

- Preserve the client source address if the load balancer can do so. The server
  does not read the PROXY protocol or forwarding headers.
- Otherwise restrict who can reach the load balancer, limit connections for each
  client there, and keep the total for each management replica below the limit.
- Do not let the load balancer keep idle connections open for reuse. The server
  closes a connection after 30 seconds without a request, and takes no new request
  after 120 seconds. See [Connection limits](management-api.md#connection-limits).

## Kubernetes

- Expose only port 8443 for management.
- Apply namespace and Pod-label NetworkPolicy selectors.
- Keep health probes separate from authenticated management operations.
- Do not expose Swagger publicly.
- Do not enable service-mesh HTTP termination on the management port.
- Verify that certificate failures reach USG TACACS and are not converted into
  an authenticated proxy identity.

## Validation

1. Authorized certificate and permission succeeds.
2. Authorized identity without permission receives `403`.
3. Untrusted, expired, or absent client certificate fails TLS.
4. A spoofed identity header does not change the result.
5. Ambiguous certificate identity fails closed.
6. TLS below 1.3 fails.
7. Requests remain correlated and audited through load balancing.
8. The server log shows the client address, or the shared limit is planned for.

If organizational ingress cannot provide TCP passthrough, expose the
management Service through a controlled private network rather than weakening
the client-authentication boundary.
