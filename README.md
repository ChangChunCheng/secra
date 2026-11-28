# SECRA v2 — Security Resource Aggregator

**SECRA (Security Resource Aggregator) v2** is a self-hosted enterprise **Vulnerability** & security **Advisory** intelligence platform featuring multi-region and vendor automated ingestion, **Team** **Asset** / SBOM **Exposure** matching, rule-driven multi-channel proactive alerting, and native LLM **Agent** (**MCP** + Protobuf/gRPC/REST) interfaces.

> Canonical domain vocabulary is defined in [`GLOSSARY.md`](./GLOSSARY.md). Full system architecture and design decisions are documented in [`docs/architecture.md`](./docs/architecture.md) and [`docs/adr/`](./docs/adr/).

---

## Key Capabilities

- **Multi-Region & Vendor Automated Collectors (Zero-Key Defaults)**:
  - **Regional CERTs & Databases**: US (**NVD API v2**, **CISA KEV** & Advisories), EU (**ENISA EUVD**), JP (**JVN / JVNDB**), and TW (**TWCERT/CC**).
  - **Enterprise Vendors**: **Cisco** (CSAF 2.0 + optional openVuln API), **Fortinet PSIRT**, and **F5 Security Advisories**.
  - **Zero-Code Extensibility**: Built-in generic **CSAF 2.0 / ROLIE** (`csaf_2_0`) and **RSS / Atom** (`rss`, `atom`) **Collectors** configurable directly from the Admin Web UI.
- **Dual-Entity Intelligence & Pre-CVE Support**:
  - Clean separation between canonical **Vulnerabilities** (CVE-indexed **Dossiers** with configurable **Source** priority **Canonical Score**, CISA KEV / EPSS **Exploitation Signals**, and per-**Source** score matrices) and multi-source **Advisories**.
  - Native **Pre-CVE Advisory** lifecycle for emerging/zero-day threats that automatically link to canonical **Vulnerabilities** once a CVE ID is published.
  - Structured human & **Agent** Advisory submission with **Trust Tier** enforcement (`published` immediately vs **Review Queue** approval).
- **Team Asset Inventory, SBOM Import & Exposure Matching**:
  - Single-org **Teams** owning independent **Assets** (manual CRUD, CSV, JSON, and CycloneDX 1.4/1.5 SBOM import) while sharing the organization-wide intelligence corpus.
  - Deterministic version-range matching (SemVer / vendor schemes, CPE, PURL, keyword fallback) classifying **Exposures** by **Match Confidence** (`confirmed_affected` vs `potential`), paired with inline **Triage Status** & **Triage Notes**.
- **5-Channel Proactive Alerting**:
  - **Team**-owned **Alert Rules** (severity, CISA KEV, region, source, **Match Confidence**, Pre-CVE) with batched immediate delivery or timezone-aware cron digests and significance-aware deduplication.
  - Outbound **Notification Channels**: **Email (SMTP)**, **Slack** (Block Kit), **Microsoft Teams** (Adaptive Cards), **Discord** (Embeds), and generic **Webhook** with `X-SECRA-Signature: sha256=<hmac>`.
- **Native Go MCP Server & Typed Protobuf APIs**:
  - Single Go binary serving gRPC (`secra.v2.*` on `:50051`), gRPC-Gateway REST (`/api/v2/*` on `:8080`), and native Model Context Protocol (**MCP**) over both **Streamable HTTP** (`/mcp`) and **CLI stdio** (`secra mcp stdio`).
  - Least-privilege **Scoped API Tokens** with one-time plaintext reveal, revocation, and immutable **Audit Logs** (including `mcp.tool.*` attribution).
- **Tri-Lingual Enterprise Web UI (`zh-TW` / `en` / `ja`)**:
  - Next.js 16 / React 19 / TypeScript console with automatic browser locale detection (`zh*` → `zh-TW`, `ja*` → `ja`, otherwise `en`) and 6 operational views: Intel Dashboard, Vulnerability/Advisory Explorer & CVE Dossier, Upload & Review Queue, Team Assets & Exposure, Alert Rules & Channels, and Admin & Agent Integrations.
- **Zero-LLM Core & RAG-Ready Storage**:
  - Deterministic ingestion, PostgreSQL 17 FTS + `pg_trgm` search, matching, and alerting with zero external LLM API dependencies, deployed on `pgvector/pgvector:pg17` with cleaned Markdown ready for Phase 2 hybrid RAG.

---

## Quick Start

### Prerequisites

- Docker & Docker Compose
- GNU Make (optional, for convenience commands)

### 1. Configure Environment

```bash
cp template.env .env
```

Edit `.env` to set production secrets (`POSTGRES_PASSWORD`, `JWT_SECRET`, `SECRA_ADMIN_PWD`) and optional API keys or SMTP credentials.

### 2. Launch the Stack

```bash
docker compose up -d
```

On first startup, the backend automatically:
1. Applies embedded v2 PostgreSQL schema migrations (`AUTO_MIGRATE=true`).
2. Seeds all built-in regional and vendor **Sources**.
3. Bootstraps the default Admin user (`SECRA_ADMIN_USER` / `SECRA_ADMIN_PWD`, defaulting to `admin` / `admin` — **change immediately in production**).
4. Starts the fault-isolated **Collector** scheduler (`COLLECTOR_ENABLED=true`, initial backfill window `COLLECTOR_BACKFILL_DAYS=90`).

### 3. Access Points

| Service | Endpoint | Notes |
| --- | --- | --- |
| **Web UI** | `http://localhost` (Port `80`) | Unified Nginx ingress; default login `admin` / `admin` |
| **REST API (v2)** | `http://localhost/api/v2/*` | Proxied through Nginx to `server:8080` |
| **MCP (Streamable HTTP)** | `http://localhost/mcp` | Proxied through Nginx with streaming enabled (`proxy_buffering off`) |
| **Health Probes** | `http://localhost/healthz`, `/readyz` | Backend liveness and DB readiness checks |
| **gRPC API** | `server:50051` (optional host map `:50051`) | Internal Docker network by default; uncomment `ports` in `docker-compose.yml` to expose |

---

## Built-in Collector Matrix & Optional Keys

All built-in **Collectors** operate out of the box with **zero API keys required**. Optional vendor/NVD credentials only increase rate limits or unlock enriched feeds.

| Region / Group | Source Slug | Zero-Key Default Protocol | Optional Acceleration Key(s) | Initial Backfill |
| --- | --- | --- | --- | --- |
| **US** | `nvd` | NVD API v2 (`pubStartDate` / `lastModStartDate`) | `NVD_API_KEY` (50 req/30s vs 5 req/30s) | 90 days (CLI for full history) |
| **US** | `cisa-kev` | CISA KEV public JSON catalog | None | Full catalog |
| **US** | `cisa-advisories` | CISA CSAF / RSS Advisories | None | 90 days |
| **EU** | `enisa-euvd` | ENISA EUVD public REST API | None | 90 days |
| **JP** | `jvn` | MyJVN API / JVNDB RDF feed | None | 90 days |
| **TW** | `twcert` | TWCERT/CC TVN RSS + rate-limited detail parser | None | 90 days / RSS window |
| **Vendor** | `cisco` | Cisco public CSAF 2.0 feed | `CISCO_CLIENT_ID` + `CISCO_CLIENT_SECRET` (openVuln API) | 90 days |
| **Vendor** | `fortinet` | Fortinet PSIRT RSS + isolated detail parser | None | 90 days |
| **Vendor** | `f5` | F5 Security Advisories RSS/Feed + isolated parser | None | 90 days |
| **Generic** | `csaf-generic` | Standards-compliant CSAF 2.0 / ROLIE (`csaf_2_0`) | Optional HTTP header/token (per-Source config) | Configurable |
| **Generic** | `rss-generic` | Standard RSS 2.0 / Atom (`rss` / `atom`) + CVE extraction | Optional HTTP header/token (per-Source config) | Configurable |

Additional vendor **CSAF 2.0** or **RSS/Atom** feeds can be added anytime in **Admin & Agent Integrations (`/admin`) → Collectors & Sources → Add Custom Source**.

---

## CLI Cheat Sheet (`secra`)

Run inside the backend container with `docker compose exec server secra <command>` (or directly via the compiled `secra` binary):

```bash
# Database schema migrations
docker compose exec server secra migrate up
docker compose exec server secra migrate status
docker compose exec server secra migrate down

# Historical Collector backfill (single Source or all enabled Sources)
docker compose exec server secra backfill --source nvd --from 2025-01-01 --to 2025-12-31
docker compose exec server secra backfill --all --days 90

# Local user management
docker compose exec server secra user create --username alice --email alice@example.com --password 'ChangeMe!' --role analyst
docker compose exec server secra user list
docker compose exec server secra user reset-password --username alice --password 'NewPassword!'
docker compose exec server secra user bootstrap-admin

# Scoped API Token management (plaintext printed once)
docker compose exec server secra token create --user admin --name "Claude SOC Agent" --scopes intel:read,assets:read,triage:write
docker compose exec server secra token list
docker compose exec server secra token revoke --id <token-uuid>

# Native MCP stdio bridge (remote HTTP proxy or direct local Postgres mode)
secra mcp stdio --url http://localhost/mcp --token secra_<your_token>
secra mcp stdio --direct --token secra_<your_token>

# Liveness probes (HTTP /healthz or gRPC grpc.health.v1.Health)
docker compose exec server secra health check --type http
docker compose exec server secra health check --type grpc
```

---

## LLM Agent MCP Integration Guide

Create a least-privilege **Scoped API Token** in the Web UI at **`/admin` → Scoped API Tokens & MCP** (which also provides one-click copy config generators pre-filled with your server origin and token), or via `secra token create`.

### Option 1: Streamable HTTP MCP (Claude / Cursor / Gemini CLI)

Connect remote MCP clients directly to `/mcp` using Bearer authentication:

```json
{
  "mcpServers": {
    "secra": {
      "url": "http://localhost/mcp",
      "headers": {
        "Authorization": "Bearer secra_<YOUR_SCOPED_API_TOKEN>"
      }
    }
  }
}
```

### Option 2: Local CLI `stdio` MCP (Claude Desktop / Cursor)

Run `secra mcp stdio` locally as a zero-config stdio bridge to your SECRA server:

```json
{
  "mcpServers": {
    "secra": {
      "command": "secra",
      "args": [
        "mcp",
        "stdio",
        "--url",
        "http://localhost/mcp",
        "--token",
        "secra_<YOUR_SCOPED_API_TOKEN>"
      ]
    }
  }
}
```

### Core MCP Tools & Scoped API Token Permissions

| MCP Tool | Required Scope(s) | Capabilities |
| --- | --- | --- |
| `search_vulnerabilities` | `intel:read` | Full-text (`zh-TW` / `en` / `ja`) + structured filters (`severity`, `is_kev`, `region`, `source`, `vendor`, `product`, `published_after`). |
| `get_cve_dossier` | `intel:read` | Returns consolidated CVE **Dossier** with **Canonical Score**, per-**Source** score matrix, regional/vendor timeline, affected packages, and **Team** triage. |
| `list_advisories` | `intel:read` | Lists regional CERT, vendor, and manual **Advisories** including **Pre-CVE Advisories** (`has_cve=false`). |
| `check_exposure` | `intel:read` (+ `assets:read` for Team inventory) | Evaluates **Exposure** for an ad-hoc `(vendor, product, version/CPE/PURL)` query or a **Team**'s entire **Asset** inventory. |
| `submit_advisory` | `ingest:submit` or `ingest:publish` | Submits a structured **Advisory** honoring **Trust Tier** (`ingest:submit` → **Review Queue**, `ingest:publish` → immediate publication). |
| `update_triage_status` | `triage:write` | Updates **Team** **Triage Status** (`new` / `investigating` / `mitigated` / `ignored`) and appends an **Agent**-attributed **Triage Note**. |

> Additional **Scoped API Token** scopes: `assets:read` (read Team Assets & Exposures), `assets:write` (create/sync Assets & SBOMs), and `admin` (manage Sources, Collectors, Users, Teams, and Tokens). Every MCP invocation is recorded in immutable **Audit Logs** (`mcp.tool.<name>`).

---

## Development & Testing

```bash
# 1. Lint & regenerate Go, OpenAPI, and TypeScript code from api/v2/*.proto
make proto

# 2. Run all backend & frontend unit/component tests
make test

# 3. Build backend binaries and frontend static bundle
make build

# 4. Frontend-only checks (inside frontend/)
cd frontend
npm run check:i18n
npm test
npm run typecheck
npm run lint
SKIP_PROTO_GEN=true npm run build
```

For full-stack end-to-end verification (Docker Compose stack + API/MCP/Playwright checks), see [`tests/e2e/`](./tests/e2e/).

---

## Documentation

- [`GLOSSARY.md`](./GLOSSARY.md) — Canonical domain vocabulary across UI, API, and code
- [`docs/architecture.md`](./docs/architecture.md) — SECRA v2 architecture, data model, Collector contract, and MCP spec
- [`docs/adr/`](./docs/adr/) — Architectural Decision Records
- [`docs/MILESTONES.md`](./docs/MILESTONES.md) — M1–M5 development plan and workstream breakdown
- [`docs/GIT_WORKFLOW.md`](./docs/GIT_WORKFLOW.md) — Conventional Commits & branching guide

## License

[LICENSE](./LICENSE)
