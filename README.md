# Ops Defender

**Lightweight HTTP defense for internet-facing applications and APIs.**

Ops Defender is an open-source Go service that analyzes suspicious HTTP request
patterns and can block abusive source IPs before requests reach backend
applications. It sits behind your reverse proxy or API gateway and complements
existing firewalls, WAFs, and application security controls.

**[Run the local demo](examples/demo/README.md)** ·
**[How it works](docs/architecture.md)** ·
**[Integrations](docs/integrations.md)** ·
**[Configuration](docs/configuration.md)** ·
**[Roadmap](docs/roadmap.md)**

> **Experimental project:** Ops Defender was created as an experiment using
> GitHub Copilot as the primary development tool. It is not a turnkey security
> product. Independently review and test it before considering production use.
> See [Security considerations](#security-considerations).

## Why Ops Defender?

Internet-facing services receive automated scans, exploit probes, and other
unwanted traffic. Ops Defender adds a configurable request-analysis layer
alongside the proxy or gateway you already operate. It focuses on request
metadata and source-IP behavior; it does not inspect request bodies or replace
a WAF, firewall, IDS/IPS, or application security program.

- Detect request patterns such as path traversal, SQL injection, XSS, and
  sensitive-file probes.
- Apply immediate blocking to selected high-risk patterns and asynchronous
  analysis to other suspicious traffic.
- Integrate through an HTTP authorization endpoint that returns `200` to allow
  and `403` to block.
- Choose in-memory storage or Redis-backed persistence and shared state.
- Observe activity through statistics, reports, Prometheus/OpenMetrics,
  time-series data, and server-sent events.
- Extend request processing and analysis through Go extension interfaces.

## Architecture at a glance

```mermaid
flowchart TD
    I[Internet traffic] --> P[Reverse proxy or API gateway]
    P -->|IP and original URI| C[Ops Defender /check]
    C --> A[Request analysis and block state]
    A -->|HTTP 200: allow| P
    A -->|HTTP 403: block| P
    P -->|Allowed request| B[Backend application]
    A <--> S[In-memory storage or Redis]
    A --> O[Metrics, reports, and events]
```

The proxy remains responsible for routing traffic and enforcing the decision.
The `/check` endpoint expects the trusted proxy to provide `X-Real-IP` and
`X-Original-URI` headers. See the [architecture and trust boundaries](docs/architecture.md).

## Try it locally

The self-contained demo includes Ops Defender, an Nginx authorization proxy,
and a harmless local backend. It sends a normal request, then a synthetic
high-risk URL pattern, and shows the allow/block responses.

```bash
git clone https://github.com/luisgizirian/ops-defender.git
cd ops-defender

docker compose -f examples/demo/docker-compose.yml up --build -d
bash examples/demo/simulate-traffic.sh
```

Expected output: the normal request reaches the demo backend with HTTP `200`;
the synthetic request is denied with HTTP `403`. Statistics are available at
`http://localhost:18080/stats`, and the proxy is at `http://localhost:18081`.

To observe decisions without enforcing blocks, start the demo in simulation
mode and pass `simulation` to the script:

```bash
docker compose -f examples/demo/docker-compose.yml down
SIMULATION_MODE=true docker compose -f examples/demo/docker-compose.yml up --build -d
bash examples/demo/simulate-traffic.sh simulation
```

Stop the demo with:

```bash
docker compose -f examples/demo/docker-compose.yml down
```

This local demo is for evaluation only; it is not a production deployment
template. Details and troubleshooting are in the [demo guide](examples/demo/README.md).

To build and run the service without Docker, use Go 1.27.5 or later:

```bash
go mod download
go run ./cmd/ops-defender
```

In another terminal, check `http://localhost:8080/health`.

## How it works

1. A reverse proxy forwards the client IP and original URI to `/check`.
2. Ops Defender checks existing block state and selected immediate-detection
   rules.
3. Other request observations can be analyzed asynchronously when the
   configured threshold is reached.
4. The service returns an HTTP authorization decision for the proxy to enforce.
5. Statistics, reports, metrics, and events expose operational activity.

The implementation supports IPv4 and IPv6. Detection is based on request
metadata; request bodies are not inspected. See the [API and configuration
reference](docs/reference.md) for detailed behavior and endpoints.

## Integrations and observability

The included [Nginx configuration](nginx.conf.example) demonstrates
`auth_request`. The HTTP status-based interface can also be integrated with
other proxies or gateways that can forward trusted request metadata and enforce
the result; see [integration guidance](docs/integrations.md).

| Endpoint | Purpose |
|---|---|
| `/check` | Request authorization (`200` allow, `403` block) |
| `/health` | Health check |
| `/stats` | Current statistics |
| `/report` | Activity report |
| `/metrics` | Prometheus/OpenMetrics |
| `/timeseries` | Historical time-series data |
| `/events` | Real-time server-sent events |

Monitoring examples and dashboards are in [`examples/`](examples/).

## Security considerations

Ops Defender is an additional defensive layer, not a complete security
solution. Before evaluating it beyond a local demo:

- Ensure only trusted proxies can reach `/check`; configure them to overwrite
  forwarding headers rather than trust client-supplied IP headers.
- Restrict access to statistics, reporting, metrics, and event endpoints.
- Test rules against representative legitimate traffic and monitor false
  positives. Simulation mode allows evaluation without enforcing blocks.
- Understand the configured storage failure behavior: some Redis errors use
  fail-open behavior and allow requests.
- Review the [threat model](docs/threat-model.md) and
  [deployment guide](DEPLOYMENT.md), and perform independent security and
  operational testing.

Production use requires independent validation, security review, and
operational testing. The project remains experimental; see
[SECURITY.md](SECURITY.md) for vulnerability reporting.

## Project status and roadmap

**Available today:** HTTP request analysis, configurable IP blocking,
in-memory/Redis storage, proxy authorization, monitoring, reporting, and Go
extension points.

**Planned, not implemented:** structured security events, multi-tenant
contexts, shared threat intelligence, cross-deployment correlation, and
AI-assisted investigation or response workflows. See the
[roadmap](docs/roadmap.md) for the distinction between current capabilities
and longer-term direction.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and the
[project documentation index](docs/README.md). The [changelog](CHANGELOG.md)
and [release process](docs/releases.md) describe how project changes and
versioned releases are tracked.

Pull requests run Go formatting, dependency verification, vet, tests, build,
and CodeQL analysis. Dependabot is configured for Go modules and GitHub
Actions, including security-fix updates. Vulnerability alerts and private
vulnerability reporting are enabled for this repository.

## License

Ops Defender is licensed under the [MIT License](LICENSE).
