# Architecture

Ops Defender is a standalone Go HTTP service used by a reverse proxy or API
gateway to make an authorization decision before forwarding a request to an
application.

```mermaid
flowchart LR
    Client[Client] --> Proxy[Reverse proxy or API gateway]
    Proxy -->|X-Real-IP, X-Original-URI| Check[Ops Defender /check]
    Check --> Pre[Pre-request extensions]
    Pre --> State[Block state and immediate rules]
    State --> Analysis[Deferred pattern analysis]
    State -->|200 allow / 403 block| Proxy
    Proxy -->|Allowed request| App[Backend application]
    State <--> Memory[In-memory cache and tracking]
    State <--> Redis[Optional Redis storage]
    Analysis --> Observe[Reports, metrics, time-series, events]
```

## Request decision flow

1. The proxy calls `/check` with the original client IP and URI in
   `X-Real-IP` and `X-Original-URI`.
2. Registered pre-handlers may bypass core processing.
3. Ops Defender checks active block state and selected immediate-detection
   rules.
4. Other request observations are tracked and analyzed asynchronously when
   configured analysis criteria are reached.
5. Post-handlers may participate in the final decision.
6. `/check` returns `200` to allow or `403` to block. The proxy must enforce
   that response before sending traffic to the backend.

The service analyzes request metadata. It does not inspect request bodies.
Check [`nginx.conf.example`](../nginx.conf.example) for an Nginx
`auth_request` configuration. The `error_page 403` handler must be at the same
server scope as `auth_request`.

## State and observability

The service can use in-memory storage or Redis-backed storage. In-memory state
is lost on restart. Redis can preserve blocked-IP state and share it across
instances; the request path also uses local in-memory caches. Review the
[configuration guide](configuration.md) for the current behavior during Redis
errors.

The service exposes `/stats`, `/report`, `/metrics`, `/timeseries`, and
`/events`. These endpoints do not replace an access-control boundary; restrict
them to trusted operators and monitoring systems.

## Trust boundaries

`X-Real-IP` and `X-Forwarded-For` are inputs to source-IP extraction. Do not
expose `/check` to untrusted clients or accept forwarding headers that clients
can forge. Place Ops Defender behind a trusted proxy or on a private network,
and configure the proxy to set the source-IP and URI headers itself.

The proxy remains responsible for TLS termination, routing, request-body
handling, and enforcing the allow/block response. Ops Defender is not an
application server or a replacement for a WAF, firewall, IDS/IPS, or secure
application code.
