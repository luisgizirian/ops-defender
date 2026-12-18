# Roadmap

Ops Defender's roadmap is intentionally separate from the current product
description. The items below are areas for exploration, not features currently
available in the core service.

## Available today

- Standalone Go HTTP service with `/check` authorization.
- Request-metadata pattern analysis and configurable IP blocking.
- In-memory and Redis-backed storage options.
- Statistics, reports, Prometheus/OpenMetrics, time-series, and SSE endpoints.
- Extension interfaces for request processing and analysis.

## Planned: Ops Defender Intelligence

- A structured security-event model for correlation and integrations.
- Tenant, customer, application, and deployment-aware security contexts.
- Optional external and shared threat-intelligence connectors.
- Cross-deployment correlation of related activity.
- Security incident grouping and investigation workflows.

## Longer-term vision: AI-assisted security operations

- AI-assisted investigation and explanation of security evidence.
- Incident analysis and risk assessment.
- Auditable, policy-driven response automation with operator controls.

No multi-tenant intelligence service, shared threat feed, AI investigation, or
automated response capability is included today. The project will need
additional design, implementation, and validation before any roadmap item can
be described as available.
