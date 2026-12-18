# Proxy integrations

Ops Defender exposes an HTTP authorization endpoint at `/check`. A compatible
reverse proxy or API gateway must:

1. Call `/check` before forwarding a request to the backend.
2. Set `X-Real-IP` to the verified client address and `X-Original-URI` to the
   original path and query.
3. Continue to the backend only on an allow response; enforce `403` as a
   denied request.
4. Avoid forwarding the request body to `/check`.

## Nginx

Use the maintained [Nginx example](../nginx.conf.example). Keep `error_page
403` at the same server scope as `auth_request`, and restrict access to
management endpoints.

## Other proxies and gateways

Caddy, Traefik, HAProxy, Apache, and API gateways can use the same HTTP
contract when they support an authorization subrequest. Their forwarding
header and status-code behavior differs; adapt and validate each configuration
in a local or staging environment before deployment. The
[detailed reference](reference.md#other-proxy-solutions) contains illustrative
snippets, not a claim that every proxy configuration has been tested.

For an end-to-end local Nginx demonstration, use the
[demo environment](../examples/demo/README.md).
