#!/usr/bin/env bash
set -euo pipefail

GATEWAY_URL="${GATEWAY_URL:-http://localhost:8082}"
FRONTEND_URL="${FRONTEND_URL:-http://localhost:5175}"
PROMETHEUS_URL="${PROMETHEUS_URL:-http://localhost:9091}"

check() {
  local name="$1" url="$2"
  local code
  code="$(curl -sk -o /dev/null -w '%{http_code}' "$url" || echo '000')"
  if [[ "$code" == "200" ]]; then
    echo "[OK] ${name} (${url}) -> HTTP ${code}"
  else
    echo "[FAIL] ${name} (${url}) -> HTTP ${code}" >&2
    return 1
  fi
}

check "Gateway Health" "${GATEWAY_URL}/actuator/health"
check "Frontend UI" "${FRONTEND_URL}/"
check "Prometheus Ready" "${PROMETHEUS_URL}/-/healthy"
