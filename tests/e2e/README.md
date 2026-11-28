# SECRA v2 Full-Stack E2E Verification Suite

Self-contained end-to-end verification suite exercising the live Docker Compose deployment (`pgvector/pgvector:pg17` + Go `server` + Nginx `frontend` + `webhook-sink`) across all 6 Golden Path phases:

1. **Fresh Stack Health & Auth Bootstrap** (`/healthz`, `/readyz`, `/`, default `admin`/`admin` login)
2. **Multi-Region/Vendor + Pre-CVE Ingestion** (US/Fortinet + TW TWCERT `zh-TW` + JP JVN `ja` + Pre-CVE advisory, Canonical Score & multilingual search)
3. **Team CycloneDX 1.5 SBOM Import & Exposure Matching** (`confirmed_affected` on vulnerable FortiOS `7.2.6`, zero false positives on patched `7.2.8`)
4. **HMAC-Signed Webhook Alert Delivery** (test send + live matching alert delivery, `X-SECRA-Signature: sha256=<hmac>` verification, `alert_deliveries` audit status)
5. **Native Go MCP Server (`/mcp` Streamable HTTP through Nginx)** (`initialize`, `tools/list`, all 6 tools, read-only vs trusted Scoped API Token enforcement, `mcp.tool.*` Audit Logs)
6. **Playwright Real Chromium Browser E2E (`zh-TW` / `en` / `ja`)** (browser locale auto-detection, `/login` form, all 6 Views, live Triage Note submission, manual locale switching, zero uncaught page errors or HTTP 5xx)

## Prerequisites

- Docker & Docker Compose
- Pre-built SECRA images (`docker compose build`)
- `mcr.microsoft.com/playwright:v1.63.0-noble` container image (provides preinstalled Chromium + Node.js — zero browser downloads required)

## Running

```bash
# Build production images
docker compose build

# Execute the complete repeatable E2E suite (boots fresh stack, runs suite, tears down volumes)
./tests/e2e/run-e2e.sh

# Optional: keep the E2E stack running afterward for manual inspection
./tests/e2e/run-e2e.sh --keep
```
