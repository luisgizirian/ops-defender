# Performance measurement

Ops Defender does not currently publish reproducible end-to-end latency,
throughput, CPU, or memory results. Previous README statements about zero
slowdown and nanosecond cache latency were not accompanied by a reproducible
benchmark setup and have been removed. No performance number should be
inferred from asynchronous analysis or a microbenchmark alone.

## Reproducible starting point

Run the existing Go benchmarks on the revision being evaluated:

```bash
go version
go test -run='^$' -bench='BenchmarkDefender_CheckRequest' -benchmem ./pkg/defender
```

For end-to-end measurements, benchmark the same proxy, `/check` endpoint,
storage backend, request mix, and deployment profile being considered. Capture
at least:

| Measurement | Report |
|---|---|
| Authorization latency | p50, p95, and p99 |
| Throughput | Requests per second at a stated concurrency |
| Resource use | CPU and memory under a stated load |
| Storage overhead | Redis cache hits and misses, with network placement |
| Detection overhead | Normal and suspicious request paths |

Publish the exact Git revision, hardware, operating system, Go version,
container/runtime versions, configuration, request distribution, duration,
warm-up, and measurement commands alongside results. Compare against the same
proxy/backend setup without Ops Defender. Do not describe results as
representative beyond the tested environment.
