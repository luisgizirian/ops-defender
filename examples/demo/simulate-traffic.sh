#!/usr/bin/env bash

set -euo pipefail

proxy_url="${PROXY_URL:-http://localhost:18081}"
defender_url="${DEFENDER_URL:-http://localhost:18080}"
mode="${1:-enforce}"

case "$mode" in
  enforce)
    expected_suspicious_status=403
    ;;
  simulation)
    expected_suspicious_status=200
    ;;
  *)
    echo "Usage: $0 [enforce|simulation]" >&2
    exit 2
    ;;
esac

echo "Waiting for Ops Defender at ${defender_url}..."
for attempt in $(seq 1 30); do
  if curl --silent --fail "${defender_url}/health" >/dev/null; then
    break
  fi
  if [[ "$attempt" -eq 30 ]]; then
    echo "Ops Defender did not become healthy." >&2
    exit 1
  fi
  sleep 1
done

echo "Resetting demo state..."
docker compose -f "$(dirname "$0")/docker-compose.yml" restart ops-defender >/dev/null
for attempt in $(seq 1 30); do
  if curl --silent --fail "${defender_url}/health" >/dev/null; then
    break
  fi
  if [[ "$attempt" -eq 30 ]]; then
    echo "Ops Defender did not recover after restart." >&2
    exit 1
  fi
  sleep 1
done

normal_status="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' "${proxy_url}/")"
printf 'Normal request: HTTP %s\n' "$normal_status"
if [[ "$normal_status" != "200" ]]; then
  echo "Expected the normal request to reach the demo backend with HTTP 200." >&2
  exit 1
fi

suspicious_url="${proxy_url}/?returnUrl=/home&returnUrl%25253Dhttps://example.invalid"
suspicious_status="$(curl --silent --show-error --path-as-is --output /dev/null --write-out '%{http_code}' "$suspicious_url")"
printf 'Synthetic suspicious request: HTTP %s (expected %s)\n' "$suspicious_status" "$expected_suspicious_status"
if [[ "$suspicious_status" != "$expected_suspicious_status" ]]; then
  echo "Unexpected authorization response. Check the demo logs and configuration." >&2
  exit 1
fi

echo "Current statistics:"
curl --silent --show-error "${defender_url}/stats"
echo
