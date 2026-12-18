# Local proxy demo

This self-contained Docker Compose demo runs Ops Defender, an Nginx
authorization proxy, and a harmless backend that returns the received URI as
text. All host ports bind to loopback. No external application is targeted.

## Requirements

- Docker with the Compose v2 plugin.
- Bash and `curl` to run the traffic script.

## Start and run

From the repository root:

```bash
docker compose -f examples/demo/docker-compose.yml up --build -d
bash examples/demo/simulate-traffic.sh
```

The script resets the in-memory service state, sends a normal request through
the proxy, and then sends a synthetic URI pattern to the local demo. In
enforcement mode, the expected statuses are `200` and `403`. The backend
response for the normal request is available at `http://localhost:18081/`.
Ops Defender statistics are available at `http://localhost:18080/stats`.

## Simulation mode

Simulation mode records would-be decisions while allowing requests. Recreate
the demo with simulation enabled, then tell the script to expect an allow
response for the synthetic request:

```bash
docker compose -f examples/demo/docker-compose.yml down
SIMULATION_MODE=true docker compose -f examples/demo/docker-compose.yml up --build -d
bash examples/demo/simulate-traffic.sh simulation
```

The script restarts the Ops Defender container before each run to reset
in-memory demo state. Do not expose this demo to the public internet or use
its configuration as a production deployment template.

## Stop

```bash
docker compose -f examples/demo/docker-compose.yml down
```
