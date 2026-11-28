#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PLAYWRIGHT_IMAGE="${PLAYWRIGHT_IMAGE:-mcr.microsoft.com/playwright:v1.63.0-noble}"
BASE_URL="${SECRA_BASE_URL:-http://localhost}"
WEBHOOK_SINK_URL="${WEBHOOK_SINK_URL:-http://localhost:9999}"
KEEP_STACK="${KEEP_STACK:-false}"

for arg in "$@"; do
  case "${arg}" in
    --keep) KEEP_STACK="true" ;;
  esac
done

COMPOSE_ARGS=(-f "${REPO_ROOT}/docker-compose.yml" -f "${SCRIPT_DIR}/docker-compose.e2e.yml")

cleanup() {
  if [[ "${KEEP_STACK}" != "true" ]]; then
    echo "[e2e] Tearing down Docker Compose E2E stack and volumes..."
    docker compose "${COMPOSE_ARGS[@]}" down -v >/dev/null 2>&1 || true
  else
    echo "[e2e] --keep enabled: leaving Docker Compose stack running."
  fi
}
trap cleanup EXIT

echo "[e2e] Ensuring playwright-core JS bindings are installed (skipping browser download)..."
if [[ ! -d "${SCRIPT_DIR}/node_modules/playwright-core" ]]; then
  docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
    -v "${SCRIPT_DIR}:/e2e" \
    -w /e2e \
    "${PLAYWRIGHT_IMAGE}" \
    npm install --no-audit --no-fund
fi

echo "[e2e] Starting fresh SECRA v2 stack (pgvector:pg17 + server + frontend + webhook-sink)..."
docker compose "${COMPOSE_ARGS[@]}" down -v >/dev/null 2>&1 || true
docker compose "${COMPOSE_ARGS[@]}" up -d

echo "[e2e] Waiting for ${BASE_URL}/readyz and ${WEBHOOK_SINK_URL}/healthz..."
for i in $(seq 1 60); do
  if curl -fsS "${BASE_URL}/readyz" >/dev/null 2>&1 && curl -fsS "${WEBHOOK_SINK_URL}/healthz" >/dev/null 2>&1; then
    echo "[e2e] Stack is ready!"
    break
  fi
  if [[ "${i}" -eq 60 ]]; then
    echo "[e2e] Timed out waiting for SECRA stack readiness." >&2
    docker compose "${COMPOSE_ARGS[@]}" ps >&2 || true
    docker compose "${COMPOSE_ARGS[@]}" logs --tail=80 server frontend >&2 || true
    exit 1
  fi
  sleep 2
done

echo "[e2e] Running full-stack API + HMAC Webhook + MCP + Playwright (zh-TW/en/ja) suite..."
docker run --rm \
  --network host \
  -e SECRA_BASE_URL="${BASE_URL}" \
  -e WEBHOOK_SINK_URL="${WEBHOOK_SINK_URL}" \
  -v "${SCRIPT_DIR}:/e2e" \
  -w /e2e \
  "${PLAYWRIGHT_IMAGE}" \
  node e2e.mjs
