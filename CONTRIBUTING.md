# Contributing

Thank you for helping improve Ops Defender. The project is experimental, so
changes should preserve clear security boundaries and avoid presenting
unvalidated behavior as production-ready.

## Before opening an issue or pull request

- For suspected security vulnerabilities, use the private channel in
  [SECURITY.md](SECURITY.md), not a public issue.
- For bugs or feature requests, use the repository issue forms and provide
  safe, reproducible details.
- Keep changes focused, add tests for behavior changes, and update the
  relevant documentation.

## Development requirements

- Go 1.27.5 or later.
- Docker and Docker Compose v2 are optional; they are used by the local demo.

Run the core checks from the repository root:

```bash
go mod download
go test ./...
go vet ./...
go build -o ops-defender ./cmd/ops-defender
```

The CI workflow also verifies `gofmt` formatting and module integrity. CodeQL
analyzes Go changes in pull requests and on a weekly schedule.

## Try the proxy demo

The local demo runs a test proxy and harmless backend on loopback:

```bash
docker compose -f examples/demo/docker-compose.yml up --build -d
bash examples/demo/simulate-traffic.sh
docker compose -f examples/demo/docker-compose.yml down
```

See the [demo guide](examples/demo/README.md) for simulation mode and expected
responses. Do not expose the demo or its configuration to the public internet.

## Project layout

| Path | Responsibility |
|---|---|
| `cmd/ops-defender/` | Service entry point and HTTP route registration |
| `pkg/defender/` | Request decisions, analysis, metrics, and extensions |
| `pkg/config/` | Environment-based configuration |
| `pkg/storage/` | In-memory and Redis-backed storage |
| `pkg/reporter/` | Reports and scheduled reporting |
| `docs/` | Architecture, configuration, integration, and security guides |
| `examples/` | Monitoring, extension, and local proxy demonstrations |
| `.github/workflows/` | CI, CodeQL, and tagged-release automation |

## Implementation expectations

- Keep request-path work small; use the existing asynchronous analysis flow
  where appropriate.
- Treat forwarded IP and URI values as trusted only when set by a trusted
  proxy. Keep `/check` and operational endpoints behind suitable network
  controls.
- Preserve IPv4 and IPv6 behavior, configured memory limits, Redis TTLs, and
  documented fail-open semantics unless a change intentionally revises them.
- Do not add performance claims without a reproducible benchmark and test
  environment. See the [performance guide](docs/performance.md).
- Keep current capabilities distinct from roadmap items in user-facing docs.

## Pull requests

Use the pull request template. Summarize user-visible behavior, list the
validation performed, update the changelog for notable changes, and explain
security or operational trade-offs. CI and CodeQL results should be reviewed
before merging.

Versioned releases use `vMAJOR.MINOR.PATCH` tags. See the
[release process](docs/releases.md).
