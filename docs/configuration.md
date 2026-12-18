# Configuration

Ops Defender reads configuration from environment variables at startup.

| Variable | Purpose | Default |
|---|---|---|
| `PORT` | HTTP service port | `8080` |
| `ANALYSIS_THRESHOLD` | Requests collected before deferred analysis | `5` |
| `BLOCK_DURATION` | Block duration in minutes | `60` |
| `MAX_TRACKED_IPS` | Maximum tracked IPs | `10000` |
| `EVICTION_BATCH_PERCENT` | Fraction of tracked IPs removed in a bulk eviction (`0` to `1`) | `0.10` |
| `SIMULATION_MODE` | Log would-be blocks while allowing requests | `false` |
| `REDIS_URL` | Optional Redis connection URL | unset (in-memory storage) |
| `MAX_REPORT_AGE_DAYS` | Local report retention period | `30` |
| `AZURE_STORAGE_ENABLED` | Enable report archival to Azure Blob Storage | `false` |
| `AZURE_STORAGE_CONNECTION_STRING` | Azure Storage connection string | unset |
| `AZURE_STORAGE_CONTAINER` | Azure Blob container | `ops-defender-reports` |
| `APPINSIGHTS_ENABLED` | Enable Azure Application Insights telemetry | `false` |
| `APPINSIGHTS_INSTRUMENTATION_KEY` | Application Insights instrumentation key | unset |
| `APPINSIGHTS_ENDPOINT` | Application Insights endpoint | `https://dc.services.visualstudio.com/v2/track` |
| `EMAIL_ENABLED` | Enable email reporting | `false` |
| `EMAIL_TO` | Report recipient | unset |
| `EMAIL_FROM` | Report sender | unset |
| `SMTP_HOST` | SMTP server | unset |
| `SMTP_PORT` | SMTP server port | unset |
| `SMTP_USER` | SMTP username | unset |
| `SMTP_PASSWORD` | SMTP password or app token | unset |

`BLOCK_DURATION` is measured in minutes: the default is 60 minutes, and 1440
means 24 hours. Invalid numeric values may fall back to code defaults; review
startup logs when changing configuration.

## Storage behavior

Without `REDIS_URL`, the service uses in-memory storage and loses that state
when it restarts. Redis provides persistent blocked-IP state and supports
sharing state across instances. Redis does not make the entire service
high-availability by itself; configure and monitor Redis separately.

The current request path has fail-open behavior for some Redis errors: an
unavailable storage lookup can allow a request. This prioritizes availability
over enforcement during a storage outage. Treat that behavior as a security
decision and test it against your threat model.

## Simulation mode

Set `SIMULATION_MODE=true` to record would-be blocking decisions without
returning a blocking status. The service continues tracking and reporting
activity, but `/check` allows requests. Use simulation to observe likely
false positives before evaluating enforcement. Simulation mode is not a
substitute for a representative test environment.

## Proxy and monitoring endpoints

The proxy should set `X-Real-IP` and `X-Original-URI` from trusted request
metadata. Protect `/stats`, `/report`, `/metrics`, `/timeseries`, and `/events`
with network controls or an authenticated monitoring path.

For detailed endpoint behavior, telemetry options, and operational notes, see
the [detailed reference](reference.md) and [monitoring examples](../examples/MONITORING.md).
