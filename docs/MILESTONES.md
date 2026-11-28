# SECRA v2 Milestones & Parallel Development Plan

This plan breaks the SECRA v2 redesign into **5 verifiable milestones (M1–M5)** structured for **parallel team or multi-agent execution**. Every work item declares explicit dependencies, non-overlapping file ownership, deliverables, and verification gates so multiple contributors can work concurrently without merge conflicts.

> **Reference docs**: [`GLOSSARY.md`](../GLOSSARY.md) · [`docs/architecture.md`](./architecture.md) · [`docs/adr/`](./adr/)

---

## Parallel Execution Strategy (How to Split Work Cleanly)

1. **Contract-First Gate (`M1-1` + `M1-2`)**: Freeze `api/v2/*.proto`, Buf codegen, and `backend/migrations/v2/` first. Once merged to `main`, **all backend tracks and frontend scaffolding can run in parallel** against real generated Go & TypeScript types.
2. **Strict Directory Ownership**:
   - **Track A (`Core / DB / Auth`)**: `api/v2/`, `backend/migrations/v2/`, `backend/internal/domain/`, `backend/internal/storage/`, `backend/internal/auth/`, `backend/internal/ingest/`
   - **Track B1 (`Collectors — Gov CERTs`)**: `backend/internal/collector/{nvd,cisa,euvd,jvn,twcert}/`
   - **Track B2 (`Collectors — Vendors & Generic`)**: `backend/internal/collector/{cisco,fortinet,f5,generic}/`
   - **Track C (`Assets & Alerting`)**: `backend/internal/matching/`, `backend/internal/notify/`
   - **Track D (`Search & MCP`)**: `backend/internal/search/`, `backend/internal/transport/mcp/`, `backend/cmd/cli/mcp/`
   - **Track E (`Frontend & i18n`)**: `frontend/`
3. **Mock/Fixture Seams**: Every Collector must include recorded HTTP response fixtures (`testdata/`) so tests run offline deterministically without hammering NVD/TWCERT/Cisco APIs.

### Cross-Milestone Dependency Graph

```mermaid
flowchart TD
    M1_1["M1-1: Protobuf v2 + Buf Codegen + go.mod"]
    M1_2["M1-2: v2 Postgres Schema + pgvector Compose"]
    M1_3["M1-3: Auth, Team RBAC, Scoped Tokens, Audit"]
    M1_4["M1-4: Ingestion Core + Canonical Score + Upload/Review"]

    M2_0["M2-0: Collector Framework, Scheduler & Health API"]
    M2_1["M2-1: US Collectors (NVD v2, CISA KEV & Adv)"]
    M2_2["M2-2: EU/JP/TW Collectors (EUVD, JVN, TWCERT)"]
    M2_3["M2-3: Vendor & Generic Collectors (Cisco, Fortinet, F5, CSAF/RSS)"]

    M3_1["M3-1: Asset Inventory + SBOM Import + Exposure Engine"]
    M3_2["M3-2: Alert Rule Engine + 5 Notification Channels"]

    M4_1["M4-1: Postgres FTS + pg_trgm Search & Dossier API"]
    M4_2["M4-2: Native MCP Server (HTTP + stdio) & 6 Tools"]

    M5_1["M5-1: Frontend Foundation + i18n (zh-TW/en/ja) + Auth"]
    M5_2["M5-2: Intel Dashboard, Explorer, CVE Dossier & Triage UI"]
    M5_3["M5-3: Upload/Review, Team Assets & Alerting UI"]
    M5_4["M5-4: Admin/MCP Integration UI + Full-Stack E2E"]

    M1_1 --> M1_2
    M1_1 --> M5_1
    M1_2 --> M1_3 & M1_4
    M1_4 --> M2_0 & M3_1 & M4_1
    M1_3 --> M3_1 & M3_2 & M4_2 & M5_1
    M2_0 --> M2_1 & M2_2 & M2_3
    M3_1 --> M3_2
    M4_1 --> M4_2
    M5_1 --> M5_2 & M5_3 & M5_4
    M4_1 --> M5_2
    M3_2 --> M5_3
    M2_0 & M4_2 --> M5_4
```

---

## Milestone 1 (M1): Foundation, Protobuf v2 Contract, Core Schema & Ingestion Core

**GitHub Milestone**: [`M1: Foundation & Ingestion Core`](https://github.com/ChangChunCheng/secra/milestone/1)
**Goal**: Establish the v2 contract, database schema, RBAC/API Token security layer, and core Vulnerability/Advisory ingestion & review pipeline. After M1, tracks B1, B2, C, D, and E can all run simultaneously.

### M1-1 · Protobuf `secra.v2` Contract, Buf Pipeline & Go Module Alignment ([#7](https://github.com/ChangChunCheng/secra/issues/7))
- **Track**: Track A (`Core`)
- **Blocked by**: None (Start first)
- **File Ownership**: `api/v2/*.proto`, `api/buf.yaml`, `api/buf.gen.yaml`, `backend/go.mod`, `Makefile`
- **Deliverables**:
  - Update `backend/go.mod` module path to `github.com/ChangChunCheng/secra` and remove deprecated v1 scaffolding.
  - Define complete `api/v2/*.proto` (`common`, `auth`, `team`, `source`, `advisory`, `vulnerability`, `asset`, `alert`) with `google.api.http` annotations for gRPC-Gateway.
  - Configure `buf.gen.yaml` to emit Go gRPC stubs, gRPC-Gateway handlers, OpenAPI JSON/YAML spec, and Frontend TypeScript types.
- **Acceptance Criteria**: `buf lint` and `buf generate` succeed cleanly; generated Go code compiles and OpenAPI spec validates.

### M1-2 · Clean-Slate PostgreSQL v2 Schema & Docker Compose (`pgvector:pg17`) ([#8](https://github.com/ChangChunCheng/secra/issues/8))
- **Track**: Track A (`Core`)
- **Blocked by**: `M1-1`
- **File Ownership**: `backend/migrations/v2/`, `backend/internal/domain/`, `backend/internal/storage/`, `docker-compose.yml`, `template.env`
- **Deliverables**:
  - Switch `docker-compose.yml` Postgres image to `pgvector/pgvector:pg17` with `uuid-ossp`, `pgcrypto`, `pg_trgm`, `vector` extensions.
  - Author v2 SQL migrations for all core tables (`users`, `teams`, `team_memberships`, `api_tokens`, `audit_logs`, `sources`, `collector_runs`, `vulnerabilities`, `advisories`, `advisory_vulnerabilities`, `affected_packages`, `advisory_references`, `assets`, `exposures`, `triage_records`, `triage_notes`, `notification_channels`, `alert_rules`, `alert_deliveries`).
  - Implement Go domain structs, Bun models, and repository interfaces + Postgres implementations for core entities.
- **Acceptance Criteria**: Up/down migrations run cleanly against fresh `pgvector:pg17`; repository integration tests pass via `testcontainers-go`.

### M1-3 · Auth, Team RBAC, Scoped API Tokens & Audit Logging ([#9](https://github.com/ChangChunCheng/secra/issues/9))
- **Track**: Track A (`Auth`) · *Can run in parallel with `M1-4` once `M1-2` lands*
- **Blocked by**: `M1-2`
- **File Ownership**: `backend/internal/auth/`, `backend/internal/service/auth_service.go`, `backend/internal/service/team_service.go`, `backend/internal/transport/grpc/auth_handler.go`, `backend/internal/transport/grpc/team_handler.go`
- **Deliverables**:
  - Abstract `AuthProvider` interface (Phase 1 `LocalAuthProvider`, Phase 2 OIDC seam).
  - Auto-bootstrap default Admin on empty DB + CLI user/token commands.
  - Team CRUD, membership roles, and Scoped API Token issuance (`secra_<prefix>_<secret>`, SHA-256 hash stored, scopes + expiration + revocation).
  - Unified gRPC/HTTP auth interceptor + `audit_logs` writer for all mutating operations.
- **Acceptance Criteria**: Unit & integration tests cover RBAC matrix (`admin`/`analyst`/`member`), token scope enforcement (`intel:read`, `ingest:submit`, `ingest:publish`, `triage:write`, `admin`), token expiry/revocation, and audit log emission.

### M1-4 · Advisory Ingestion Service, Canonical Score Engine & Review Queue ([#10](https://github.com/ChangChunCheng/secra/issues/10))
- **Track**: Track A (`Ingest`) · *Can run in parallel with `M1-3` once `M1-2` lands*
- **Blocked by**: `M1-2`
- **File Ownership**: `backend/internal/ingest/`, `backend/internal/service/advisory_service.go`, `backend/internal/service/vulnerability_service.go`, `backend/internal/transport/grpc/advisory_handler.go`, `backend/internal/transport/grpc/vulnerability_handler.go`
- **Deliverables**:
  - Idempotent `IngestAdvisory` pipeline: deduplicates by `(source_id, external_id)` + `content_hash`, stores `raw_payload` + `content_markdown`, extracts/normalizes CVE IDs (0..N), upserts `vulnerabilities`, links `advisory_vulnerabilities`, and persists `affected_packages` & `advisory_references`.
  - Deterministic **Canonical Score** recomputer honoring `sources.priority_rank` (Vendor/CNA → NVD → CERT → Manual/Agent) + CISA KEV forced highlight.
  - Pre-CVE Advisory auto-linking when an advisory is later updated with CVE IDs.
  - Structured User/Agent upload (`SubmitAdvisory`) with Trust Tier routing (`published` vs `pending_review`) and Review Queue approve/reject endpoints.
  - Emits internal domain events (`AdvisoryPublished`, `VulnerabilityUpdated`) for downstream Matching & Alerting hooks.
- **Acceptance Criteria**: Unit & integration tests verify multi-source CVE merging, score priority resolution, Pre-CVE → CVE linking, idempotent re-ingestion, and `pending_review` → `published` approval flow.

---

## Milestone 2 (M2): Multi-Region & Vendor Automated Collectors

**GitHub Milestone**: [`M2: Multi-Region & Vendor Collectors`](https://github.com/ChangChunCheng/secra/milestone/2)
**Goal**: Deliver the fault-isolated pluggable Collector engine and all Phase 1 US/EU/JP/TW/Vendor/Generic sources, running zero-key out of the box.

### M2-0 · Collector Framework, Scheduler, Rate Limiter & Health API ([#11](https://github.com/ChangChunCheng/secra/issues/11))
- **Track**: Track B (`Collector Core`) · *Can run in parallel with `M3-1` and `M4-1`*
- **Blocked by**: `M1-4`
- **File Ownership**: `backend/internal/collector/{collector.go,registry.go,scheduler.go,httpclient.go}`, `backend/internal/service/source_service.go`, `backend/internal/transport/grpc/source_handler.go`, `backend/cmd/cli/backfill/`
- **Deliverables**:
  - `Collector` interface, source registry, per-source cron & cursor persistence (`sources.cursor_state`), HTTP client with per-host rate limiting & exponential backoff, panic/error isolation.
  - Initial startup backfill policy (full CISA KEV + 90-day default window for other sources, env-configurable) + `secra backfill --source <slug> --from YYYY-MM-DD --to YYYY-MM-DD` CLI command.
  - Source management & health APIs (`ListSources`, `TriggerCollector`, `ListCollectorRuns`, create custom CSAF/RSS source).
- **Acceptance Criteria**: Integration tests verify isolated collector failure handling, cursor progression, rate limiting, and manual trigger via API & CLI.

### M2-1 · US Government Collectors (`nvd`, `cisa-kev`, `cisa-advisories`) ([#12](https://github.com/ChangChunCheng/secra/issues/12))
- **Track**: Track B1 (`Collectors — US`) · *Parallel with `M2-2` & `M2-3`*
- **Blocked by**: `M2-0`
- **File Ownership**: `backend/internal/collector/nvd/`, `backend/internal/collector/cisa/`
- **Deliverables**:
  - **NVD API v2**: Incremental `lastModStartDate` polling, CPE/version range extraction, optional `NVD_API_KEY` adaptive rate limiting.
  - **CISA KEV**: Full catalog sync setting `is_kev`, `kev_added_date`, `kev_due_date`, and ransomware flag.
  - **CISA Advisories**: Official CSAF/RSS ingestion linked to CVEs and ICS/cyber advisories.
- **Acceptance Criteria**: Fixture-based unit tests verify parsing, CPE range extraction, KEV enrichment, and pagination/cursor handling; optional live smoke test script passes.

### M2-2 · Regional CERT Collectors (`enisa-euvd`, `jvn`, `twcert`) ([#13](https://github.com/ChangChunCheng/secra/issues/13))
- **Track**: Track B1 (`Collectors — EU/JP/TW`) · *Parallel with `M2-1` & `M2-3`*
- **Blocked by**: `M2-0`
- **File Ownership**: `backend/internal/collector/euvd/`, `backend/internal/collector/jvn/`, `backend/internal/collector/twcert/`
- **Deliverables**:
  - **ENISA EUVD (EU)**: Public REST API collector mapping EUVD IDs + CVE aliases + EU metadata.
  - **JVN / JVNDB (JP)**: MyJVN API / JVNDB RDF collector preserving Japanese titles/summaries + CVE links.
  - **TWCERT/CC (TW)**: TVN RSS feed + polite, rate-limited, fault-isolated HTML detail parser extracting Traditional Chinese advisory body, TVN ID, CVE IDs (including Pre-CVE notices), and remediation notes.
- **Acceptance Criteria**: Fixture tests covering multi-CVE advisories, Pre-CVE advisories, UTF-8 (zh-TW/ja) normalization, and graceful error reporting on malformed HTML.

### M2-3 · Security Vendor & Generic Protocol Collectors (`cisco`, `fortinet`, `f5`, `csaf-generic`, `rss-generic`) ([#14](https://github.com/ChangChunCheng/secra/issues/14))
- **Track**: Track B2 (`Collectors — Vendors`) · *Parallel with `M2-1` & `M2-2`*
- **Blocked by**: `M2-0`
- **File Ownership**: `backend/internal/collector/cisco/`, `backend/internal/collector/fortinet/`, `backend/internal/collector/f5/`, `backend/internal/collector/generic/`
- **Deliverables**:
  - **Generic CSAF 2.0 Collector**: Parses CSAF 2.0 (`provider-metadata.json` / ROLIE / CSAF JSON documents), extracting product trees, version ranges, remediations, and CVSS scores.
  - **Generic RSS/Atom Collector**: Config-driven feed collector with CVE regex extraction and clean Markdown body conversion.
  - **Cisco**: Built on CSAF 2.0 public feed + optional openVuln OAuth2 enrichment.
  - **Fortinet PSIRT**: RSS + isolated advisory detail parser extracting `FG-IR-*`, affected FortiOS/FortiGate version ranges, and workarounds.
  - **F5 Security Advisories**: Feed + isolated K-article parser extracting `K*` IDs, BIG-IP/NGINX affected/fixed versions, and mitigations.
- **Acceptance Criteria**: Fixture tests for CSAF 2.0 product-tree version extraction, Cisco/Fortinet/F5 multi-CVE bundle parsing, and config-driven addition of a new vendor feed without code changes.

---

## Milestone 3 (M3): Team Asset Inventory, Exposure Matching & Proactive Alerting

**GitHub Milestone**: [`M3: Team Assets & Proactive Alerting`](https://github.com/ChangChunCheng/secra/milestone/3)
**Goal**: Turn raw multi-source intelligence into actionable, low-noise team exposures and real-time multi-channel notifications.

### M3-1 · Team Asset Inventory, SBOM/CSV Import & Exposure Matching Engine ([#15](https://github.com/ChangChunCheng/secra/issues/15))
- **Track**: Track C (`Assets & Matching`) · *Can run in parallel with M2 & M4-1*
- **Blocked by**: `M1-3`, `M1-4`
- **File Ownership**: `backend/internal/matching/`, `backend/internal/service/asset_service.go`, `backend/internal/transport/grpc/asset_handler.go`
- **Deliverables**:
  - Team Asset CRUD (Vendor + Product + optional Version / CPE / PURL / keywords).
  - Batch import parsers for **CycloneDX JSON SBOM**, **CSV**, and **JSON** asset lists.
  - Version-range matcher supporting SemVer, CPE 2.3 matching, PURL matching, and vendor version comparators (e.g., FortiOS/IOS XE numeric dotted versions), outputting `confirmed_affected` vs `potential`.
  - Automatic re-evaluation on `AdvisoryPublished` / `VulnerabilityUpdated` and on Asset creation/update.
  - Team Triage Status (`new`/`investigating`/`mitigated`/`ignored`) and Triage Notes APIs.
- **Acceptance Criteria**: Comprehensive table-driven tests for SemVer/CPE/PURL/keyword matching, `confirmed_affected` vs `potential` distinction, CycloneDX SBOM import, and zero false positives when version is patched.

### M3-2 · Rule-Driven Alert Engine & 5 Notification Channels ([#16](https://github.com/ChangChunCheng/secra/issues/16))
- **Track**: Track C (`Alerting`) · *Can run in parallel with M2 & M4*
- **Blocked by**: `M1-3`, `M3-1`
- **File Ownership**: `backend/internal/notify/`, `backend/internal/service/alert_service.go`, `backend/internal/transport/grpc/alert_handler.go`
- **Deliverables**:
  - Team Alert Rule CRUD + condition evaluator (team exposure & confidence threshold, min severity, KEV-only, regions, source slugs, Pre-CVE toggle).
  - Deduplication (`dedup_key`) + re-notify on severity escalation or KEV addition.
  - Dual delivery modes: immediate batched dispatch + timezone-aware scheduled Digest cron.
  - **5 Notifier implementations** (+ "Test Channel" endpoint & delivery log history):
    1. **Email (SMTP)** (HTML + plaintext summary)
    2. **Slack** (Block Kit webhook)
    3. **Microsoft Teams** (Adaptive Card webhook)
    4. **Discord** (Rich Embed webhook)
    5. **Generic Webhook** (structured JSON + `X-SECRA-Signature` HMAC-SHA256 header)
- **Acceptance Criteria**: Mock HTTP server / SMTP capture tests verify payload formatting, HMAC signature validation, deduplication, digest aggregation, and retry/error logging across all 5 channels.

---

## Milestone 4 (M4): Search Engine, Native MCP Server & RAG Readiness

**GitHub Milestone**: [`M4: Search & Native MCP Server`](https://github.com/ChangChunCheng/secra/milestone/4)
**Goal**: Make SECRA milliseconds-fast for LLM Agents and external systems to query, cross-reference, and enrich in real time.

### M4-1 · PostgreSQL FTS + `pg_trgm` Search & Consolidated CVE Dossier API ([#17](https://github.com/ChangChunCheng/secra/issues/17))
- **Track**: Track D (`Search`) · *Can run in parallel with M2 & M3*
- **Blocked by**: `M1-4`
- **File Ownership**: `backend/internal/search/`, `backend/internal/service/dossier_service.go`
- **Deliverables**:
  - Unified search index & query service combining PostgreSQL `tsvector` + `pg_trgm` trigram similarity (supporting `zh-TW`, `ja`, and `en` substring/keyword queries) with exact structured filters (`cve_id`, `region`, `source`, `severity`, `is_kev`, `vendor`, `product`, `has_cve`, date range).
  - `GetCVEDossier` aggregator returning canonical score, per-source score matrix, chronological multi-region/vendor timeline, merged affected version ranges, exploitation signals, references, and caller's team exposure + triage history.
  - Clean `SearchProvider` seam documented & verified for Phase 2 `pgvector` hybrid RRF plug-in.
- **Acceptance Criteria**: Integration tests verify multilingual (`zh-TW`/`ja`/`en`) search accuracy, Pre-CVE advisory queries, Dossier cross-source ordering, and <100ms p95 query latency on 10k seeded records.

### M4-2 · Native Go MCP Server (Streamable HTTP + CLI stdio) & 6 Core Tools ([#18](https://github.com/ChangChunCheng/secra/issues/18))
- **Track**: Track D (`MCP`) · *Can run in parallel with M2 & M3-2*
- **Blocked by**: `M1-3`, `M3-1`, `M4-1`
- **File Ownership**: `backend/internal/transport/mcp/`, `backend/cmd/cli/mcp/`, `backend/cmd/server/` (wire `/mcp`)
- **Deliverables**:
  - Mount Streamable HTTP MCP endpoint at `/mcp` inside the Go backend server with Scoped API Token authentication and audit logging.
  - Implement `secra mcp stdio` CLI subcommand for local Agent hosts (Claude Desktop, Cursor, Gemini CLI, etc.).
  - Implement and document all **6 core MCP tools** directly backed by Go services:
    1. `search_vulnerabilities`
    2. `get_cve_dossier`
    3. `list_advisories`
    4. `check_exposure`
    5. `submit_advisory` (respects `ingest:submit` vs `ingest:publish` Trust Tier)
    6. `update_triage_status`
- **Acceptance Criteria**: MCP protocol compliance tests (JSON-RPC initialize, `tools/list`, `tools/call`) pass over both Streamable HTTP and stdio; scope enforcement rejects read-only tokens attempting `submit_advisory` or `update_triage_status`.

---

## Milestone 5 (M5): Next.js v2 Frontend (6 Views + zh-TW/en/ja i18n) & Full-Stack Verification

**GitHub Milestone**: [`M5: Next.js v2 UI & Full-Stack E2E`](https://github.com/ChangChunCheng/secra/milestone/5)
**Goal**: Deliver an enterprise-grade, multilingual Web UI and end-to-end verification across the complete Docker Compose stack.

### M5-1 · Frontend v2 Foundation, Generated API Client, Auth & Tri-Lingual i18n (`zh-TW` / `en` / `ja`) ([#19](https://github.com/ChangChunCheng/secra/issues/19))
- **Track**: Track E (`Frontend Core`) · *Can start immediately after `M1-1` & `M1-3`*
- **Blocked by**: `M1-1`, `M1-3`
- **File Ownership**: `frontend/src/i18n/`, `frontend/src/lib/`, `frontend/src/components/layout/`, `frontend/src/app/login/`
- **Deliverables**:
  - Replace v1 API client with generated `secra.v2` typed REST client + auth/team context switcher.
  - Implement lightweight i18n framework with **browser locale auto-detection** (`zh*` → `zh-TW`, `ja*` → `ja`, fallback `en`) + persistent language switcher and complete `zh-TW`, `en`, `ja` message catalogs.
  - App shell: responsive navigation sidebar, Team selector, global CVE/keyword quick-search bar, language/timezone toggle.
- **Acceptance Criteria**: Language auto-detection & manual switching tests pass for `zh-TW`, `en`, and `ja`; zero missing translation keys across all 3 dictionaries (verified by lint/check script).

### M5-2 · Intel Dashboard, Vulnerability/Advisory Explorer & CVE Dossier UI ([#20](https://github.com/ChangChunCheng/secra/issues/20))
- **Track**: Track E (`Frontend Intel`) · *Parallel with `M5-3` & `M5-4`*
- **Blocked by**: `M5-1`, `M4-1`
- **File Ownership**: `frontend/src/app/page.tsx`, `frontend/src/app/vulnerabilities/`, `frontend/src/app/advisories/` (list/detail), `frontend/src/components/intel/`
- **Deliverables**:
  - **View 1 — Intel Dashboard**: Critical/KEV/Team Exposure KPI cards, recent cross-region advisory feed, Collector health status strip.
  - **View 2 — Explorer & CVE Dossier**: Multi-facet filter bar (region, source, severity, KEV, vendor/product, Pre-CVE toggle), Dossier view showing per-source score matrix, chronological US/EU/JP/TW/Vendor timeline, affected versions, and inline Team Triage Status + Notes panel.
- **Acceptance Criteria**: Component & MSW integration tests cover filtering, Pre-CVE tab, Dossier rendering, and Triage Note submission in all 3 locales.

### M5-3 · Upload/Review Queue, Team Assets & Alerting UI ([#21](https://github.com/ChangChunCheng/secra/issues/21))
- **Track**: Track E (`Frontend Ops`) · *Parallel with `M5-2` & `M5-4`*
- **Blocked by**: `M5-1`, `M3-1`, `M3-2`
- **File Ownership**: `frontend/src/app/advisories/submit/`, `frontend/src/app/advisories/review/`, `frontend/src/app/teams/`, `frontend/src/components/assets/`, `frontend/src/components/alerts/`
- **Deliverables**:
  - **View 3 — Upload & Review Queue**: Structured Advisory submission form (Markdown preview, 0..N CVE IDs, affected product/version rows) + Analyst/Admin `pending_review` approval/rejection queue.
  - **View 4 — Team Assets & Exposure**: Asset inventory table, CSV/JSON/CycloneDX SBOM drag-and-drop importer, Exposure view grouped by `confirmed_affected` vs `potential`.
  - **View 5 — Alert Rules & Channels**: Channel setup forms (Email, Slack, Teams, Discord, HMAC Webhook) with one-click **Test Send**, Alert Rule builder, and delivery history log.
- **Acceptance Criteria**: Component & integration tests cover advisory submission, review approval, SBOM upload, and channel test-send feedback.

### M5-4 · Admin & MCP Integration UI + Full-Stack Docker & E2E Verification ([#22](https://github.com/ChangChunCheng/secra/issues/22))
- **Track**: Track E (`Frontend Admin`) + QA · *Final integration gate*
- **Blocked by**: `M5-1`, `M2-0`, `M4-2`, `M5-2`, `M5-3`
- **File Ownership**: `frontend/src/app/admin/`, `tests/e2e/`, `docker-compose.yml`, `README.md`
- **Deliverables**:
  - **View 6 — Admin & Agent Integrations**: Collector health dashboard + manual trigger + run logs + custom CSAF/RSS source config; Users & Teams RBAC management; Scoped API Token management + **one-click copy MCP JSON config** (Streamable HTTP & stdio).
  - Full-stack Docker Compose smoke & Playwright E2E suite testing the golden path:
    1. Boot fresh stack (`pgvector:pg17` + `server` + `frontend`)
    2. Ingest fixture advisories (US/EU/JP/TW/Cisco/Fortinet/F5 + Pre-CVE)
    3. Import Team CycloneDX SBOM → verify `confirmed_affected` exposure
    4. Trigger Webhook/Discord alert → verify HMAC-signed delivery
    5. Connect MCP client with Scoped Token → call `search_vulnerabilities`, `get_cve_dossier`, `check_exposure`, `submit_advisory`
    6. Verify Web UI in `zh-TW`, `en`, and `ja`
  - Update `README.md` with v2 Quick Start, Collector config, and MCP Agent connection guide.
- **Acceptance Criteria**: Full `make test`, `docker compose up -d`, and E2E Playwright + MCP client suite pass green with zero errors.

---

## Suggested Team / Multi-Agent Division Matrix

| Stage | Parallel Tracks Active | Work Items |
| --- | --- | --- |
| **Wave 1 (Contract Gate)** | 1 track | `M1-1` → `M1-2` |
| **Wave 2 (Core Services)** | 3 parallel tracks | `M1-3` (Auth/RBAC) ∥ `M1-4` (Ingest/Canonical) ∥ `M5-1` (Frontend shell & i18n) |
| **Wave 3 (Feature Engines)** | 4 parallel tracks | `M2-0` (Collector Core) ∥ `M3-1` (Assets/SBOM/Matching) ∥ `M4-1` (Search/Dossier) ∥ `M5-1` finish |
| **Wave 4 (Sources, Channels, MCP, UI)** | 6 parallel tracks | `M2-1` (US, `#12`) ∥ `M2-2` (EU/JP/TW, `#13`) ∥ `M2-3` (Vendors/CSAF, `#14`) ∥ `M3-2` (Alerting/5 Channels, `#16`) ∥ `M4-2` (MCP Server, `#18`) ∥ `M5-2` (Intel UI, `#20`) |
| **Wave 5 (Ops UI → Final E2E Gate)** | Sequential gate | `M5-3` (Upload/Assets/Alerts UI, `#21`) → `M5-4` (Admin/MCP UI + E2E, `#22`) |
