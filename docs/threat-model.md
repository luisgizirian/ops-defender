# Threat model and security boundaries

Ops Defender is an experimental, defense-in-depth service for request
metadata. It helps identify selected suspicious patterns and apply IP-based
blocking. It does not establish that a request or client is safe.

## Intended protections

- Detect configured suspicious patterns in request URIs and tracked request
  behavior.
- Return an authorization decision that a trusted reverse proxy can enforce.
- Record operational activity for reporting and monitoring.

## Assumptions

- A trusted proxy or gateway is the only party allowed to call `/check`.
- That proxy overwrites client-supplied forwarding headers with verified
  client IP and original URI values.
- Operators restrict access to statistics, reports, metrics, and event
  endpoints.
- Detection rules, thresholds, storage behavior, and false positives are
  independently evaluated before enforcement.

## Out of scope and limitations

- Request bodies, uploaded files, and application response bodies are not
  inspected.
- Ops Defender does not replace a WAF, firewall, IDS/IPS, authentication,
  authorization, secure application design, or incident response.
- Pattern matching is heuristic and may produce false positives or miss
  malicious traffic.
- The service does not provide shared threat intelligence, cross-deployment
  correlation, or AI-assisted incident investigation today.
- Some Redis/storage errors use fail-open behavior, which can allow traffic
  while the storage backend is unavailable.
- A compromised or misconfigured proxy can supply inaccurate IP or URI
  metadata and undermine the decision.

## Operational controls

- Keep `/check` on a private network or otherwise restrict it to trusted
  proxies.
- Protect operational endpoints with network access controls.
- Start with simulation mode and validate representative traffic before
  enforcing blocks.
- Test Redis outage behavior, restart behavior, and proxy status handling.
- Maintain independent monitoring and an incident/rollback plan.

Report suspected vulnerabilities through the private reporting channel
described in [SECURITY.md](../SECURITY.md), not a public issue.
