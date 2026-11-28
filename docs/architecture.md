# SECRA v2 System Architecture

This document defines the clean-slate v2 architecture for **SECRA (Security Resource Aggregator)**—a self-hosted enterprise vulnerability intelligence platform with multi-region/vendor ingestion, team asset exposure matching, proactive multi-channel alerting, and native LLM Agent interfaces.

Canonical domain vocabulary is defined in [`GLOSSARY.md`](../GLOSSARY.md). Key trade-offs are recorded in [`docs/adr/`](./adr/).

---

## 1. High-Level Topology

```mermaid
flowchart LR
    subgraph External["External & Internal Sources"]
        US["US: NVD v2, CISA KEV & Advisories"]
        EU["EU: ENISA EUVD"]
        JP["JP: JVN / JVNDB"]
        TW["TW: TWCERT/CC"]
        VEND["Vendors: Cisco, Fortinet, F5, CSAF/RSS"]
        MAN["Users & Agents (Structured Upload)"]
    end

    subgraph Backend["SECRA v2 Backend (Single Go Binary)"]
        COL["Collector Engine (Scheduler + Fault Isolation)"]
        ING["Ingestion & Canonicalization Service"]
        MAT["Asset Exposure Matching Engine"]
        ALR["Rule-Driven Alert Engine"]
        GRPC["gRPC Server (:50051) + gRPC-Gateway REST (:8080)"]
        MCP["Native MCP Server (/mcp HTTP + CLI stdio)"]
    end

    subgraph Data["PostgreSQL 17 (pgvector/pgvector:pg17)"]
        PG[("Vulnerabilities, Advisories, Assets, Exposures, Rules, FTS+trgm (+ future pgvector)")]
    end

    subgraph Clients["Consumers & Outbound Channels"]
        WEB["Next.js 16 Web UI (zh-TW / en / ja)"]
        AGENTS["LLM Agents (Claude, Gemini, SOC Bots)"]
        SYS["Enterprise Systems (Protobuf / gRPC / REST)"]
        CH["Email, Slack, Teams, Discord, HMAC Webhook"]
    end

    US & EU & JP & TW & VEND --> COL --> ING
    MAN --> GRPC & MCP --> ING
    ING --> PG
    ING --> MAT --> PG
    MAT --> ALR --> CH
    PG --> GRPC
    PG --> MCP
    WEB --> GRPC
    SYS --> GRPC
    AGENTS --> MCP
    AGENTS --> GRPC
```

### Runtime & Deployment Constraints
- **Single-org self-hosted**: Deployed via `docker-compose.yml` (`db`, `server`, `frontend`), with Nginx on port 80 as unified ingress (`/api/v2/*`, `/mcp`, Web UI) and optional gRPC port (`50051`) for internal enterprise consumers.
- **Database image**: `pgvector/pgvector:pg17` with `uuid-ossp`, `pgcrypto`, `pg_trgm`, and `vector` extensions available from day one (ADR-0003).
- **Go module path**: `github.com/ChangChunCheng/secra` (migrated cleanly from `gitlab.com/jacky850509/secra`).
- **Zero-LLM Core (Phase 1)**: Deterministic ingestion, search, matching, and alerting with zero runtime dependency on external LLM APIs; schema and stored `content_markdown` are RAG-ready for Phase 2.

---

## 2. Repository & Package Layout

```text
secra/
├── AGENTS.md
├── GLOSSARY.md
├── api/
│   ├── buf.yaml
│   ├── buf.gen.yaml                  # Generates Go gRPC, gRPC-Gateway, OpenAPI, TS types
│   └── v2/
│       ├── common.proto              # Pagination, timestamps, enums, shared metadata
│       ├── auth.proto                # Login, local users, RBAC, Scoped API Tokens
│       ├── team.proto                # Teams, memberships
│       ├── source.proto              # Sources, Collector health/runs, manual trigger
│       ├── advisory.proto            # Advisories, structured upload, Review Queue
│       ├── vulnerability.proto       # Canonical Vulnerabilities, Dossier, Triage
│       ├── asset.proto               # Assets, SBOM/CSV import, Exposures
│       └── alert.proto               # Notification Channels, Alert Rules, Deliveries
├── backend/
│   ├── go.mod                        # module github.com/ChangChunCheng/secra
│   ├── cmd/
│   │   ├── server/                   # Unified HTTP (REST + /mcp) + gRPC + Scheduler daemon
│   │   └── cli/                      # secra CLI (migrate, backfill, user, token, mcp stdio)
│   ├── migrations/v2/                # Clean-slate v2 SQL migrations
│   └── internal/
│       ├── domain/                   # Core models, enums, repository/service interfaces
│       ├── storage/                  # Postgres/Bun setup, migrations, repositories
│       ├── auth/                     # Password hashing, JWT, Scoped API Token, AuthProvider seam
│       ├── collector/                # Collector interface, registry, scheduler, rate limiter
│       │   ├── nvd/                  # US NVD API v2
│       │   ├── cisa/                 # US CISA KEV + Advisories
│       │   ├── euvd/                 # EU ENISA EUVD
│       │   ├── jvn/                  # JP JVN / JVNDB
│       │   ├── twcert/               # TW TWCERT/CC (RSS + isolated HTML parser)
│       │   ├── cisco/                # Cisco CSAF 2.0 (+ optional openVuln API)
│       │   ├── fortinet/             # Fortinet PSIRT
│       │   ├── f5/                   # F5 Security Advisories
│       │   └── generic/              # Generic CSAF 2.0 & RSS/Atom collectors
│       ├── ingest/                   # Normalization, dedup, CVE linking, Canonical Score recompute
│       ├── matching/                 # Version range (SemVer/CPE/PURL), SBOM import, Exposure calc
│       ├── notify/                   # Alert Rule evaluator, dedup, digest scheduler
│       │   └── channels/             # email, slack, teams, discord, webhook (HMAC)
│       ├── service/                  # Application services shared by gRPC, REST, and MCP
│       ├── transport/
│       │   ├── grpc/                 # gRPC handlers + gRPC-Gateway HTTP mux
│       │   └── mcp/                  # Native MCP server (Streamable HTTP + stdio)
│       └── search/                   # PostgreSQL FTS + pg_trgm query builder (RAG hook)
├── frontend/
│   └── src/
│       ├── i18n/                     # Browser-detected locale (zh-TW, en, ja) + dictionaries
│       ├── lib/api/                  # Generated Protobuf/OpenAPI typed client
│       └── app/                      # 6 core operational views
└── docs/
    ├── architecture.md
    ├── MILESTONES.md
    ├── adr/
    └── agents/
```

---

## 3. Core Data Model (PostgreSQL v2)

```mermaid
erDiagram
    sources ||--o{ advisories : publishes
    sources ||--o{ collector_runs : executes
    advisories }o--o{ vulnerabilities : links_via_advisory_vulnerabilities
    advisories ||--o{ affected_packages : specifies
    advisories ||--o{ advisory_references : cites
    teams ||--o{ team_memberships : has
    users ||--o{ team_memberships : joins
    users ||--o{ api_tokens : owns
    teams ||--o{ assets : owns
    assets ||--o{ exposures : generates
    vulnerabilities ||--o{ exposures : affects
    advisories ||--o{ exposures : affects_pre_cve
    teams ||--o{ triage_records : tracks
    triage_records ||--o{ triage_notes : contains
    teams ||--o{ notification_channels : configures
    teams ||--o{ alert_rules : defines
    alert_rules ||--o{ alert_deliveries : dispatches
```

### Key Tables & Columns

| Domain | Table | Critical Columns & Indexes |
| --- | --- | --- |
| **Identity** | `users` | `id`, `username`, `email`, `password_hash`, `org_role` (`admin` \| `analyst` \| `member`), `auth_provider` (`local` \| future `oidc`), `external_subject`, `locale`, `timezone`, `disabled_at` |
| **Teams** | `teams`, `team_memberships` | `teams(id, slug, name)`, `team_memberships(team_id, user_id, team_role)` (`lead` \| `member`) |
| **Tokens & Audit** | `api_tokens`, `audit_logs` | `api_tokens(id, user_id, team_id, name, token_prefix, token_hash, scopes TEXT[], expires_at, last_used_at, revoked_at)`; `audit_logs(id, actor_type, actor_id, token_id, action, resource_type, resource_id, metadata JSONB, created_at)` |
| **Sources** | `sources`, `collector_runs` | `sources(id, slug UNIQUE, name, category, region, protocol, trust_tier, priority_rank, config JSONB, enabled, cursor_state JSONB, last_success_at, last_error)`; `collector_runs(id, source_id, status, started_at, finished_at, items_fetched, items_upserted, error_message)` |
| **Vulnerabilities** | `vulnerabilities` | `id`, `cve_id UNIQUE`, `title`, `summary`, `canonical_severity`, `canonical_cvss_score`, `canonical_cvss_vector`, `canonical_score_source_id`, `is_kev BOOLEAN`, `kev_added_date`, `kev_due_date`, `epss_score`, `cwes TEXT[]`, `published_at`, `modified_at`, `search_tsv TSVECTOR` (GIN + `pg_trgm` on `cve_id`/`title`) |
| **Advisories** | `advisories` | `id`, `source_id`, `external_id`, `UNIQUE(source_id, external_id)`, `region`, `title`, `summary`, `content_markdown TEXT`, `raw_payload JSONB`, `source_url`, `severity`, `cvss_score`, `cvss_vector`, `remediation`, `trust_tier`, `review_status` (`published` \| `pending_review` \| `rejected`), `submitted_by_type`, `submitted_by_id`, `reviewed_by_id`, `published_at`, `updated_at`, `content_hash`, `search_tsv TSVECTOR` |
| **Linking** | `advisory_vulnerabilities` | `advisory_id`, `vulnerability_id`, `PRIMARY KEY(advisory_id, vulnerability_id)` — allows 0..N CVEs per Advisory |
| **Affected Scope** | `affected_packages` | `id`, `advisory_id`, `vulnerability_id NULL`, `vendor_norm`, `product_norm`, `cpe`, `purl`, `ecosystem`, `version_scheme` (`semver` \| `vendor` \| `exact` \| `unknown`), `version_start`, `version_start_inclusive`, `version_end`, `version_end_inclusive`, `fixed_version` |
| **Assets & Exposure** | `assets`, `exposures` | `assets(id, team_id, name, asset_type, vendor_norm, product_norm, version, cpe, purl, keywords TEXT[], source_format, metadata JSONB)`; `exposures(id, team_id, asset_id, vulnerability_id NULL, advisory_id NULL, match_confidence, matched_reason, first_detected_at, last_evaluated_at)` with `CHECK (vulnerability_id IS NOT NULL OR advisory_id IS NOT NULL)` and partial unique indexes on `(asset_id, vulnerability_id)` / `(asset_id, advisory_id)` |
| **Triage** | `triage_records`, `triage_notes` | `triage_records(id, team_id, vulnerability_id NULL, advisory_id NULL, status, updated_by_id, updated_at)` with `CHECK (vulnerability_id IS NOT NULL OR advisory_id IS NOT NULL)` and partial unique indexes on `(team_id, vulnerability_id)` / `(team_id, advisory_id)`; `triage_notes(id, triage_record_id, author_type, author_id, body_markdown, created_at)` |
| **Alerting** | `notification_channels`, `alert_rules`, `alert_deliveries` | `notification_channels(id, team_id, name, channel_type, config_encrypted JSONB, enabled)`; `alert_rules(id, team_id, name, conditions JSONB, channel_ids UUID[], delivery_mode, digest_cron, timezone, enabled)`; `alert_deliveries(id, alert_rule_id, channel_id, dedup_key, status, attempt_count, last_error, sent_at)` |

### Canonical Score & Merging Policy
1. Every published `Advisory` upsert extracts/normalizes CVE IDs (`CVE-YYYY-NNNN+`), links via `advisory_vulnerabilities` (creating stub `vulnerabilities` rows if not yet in NVD), and triggers deterministic recomputation on affected `vulnerabilities`.
2. **Canonical Score priority** (configurable via `sources.priority_rank`):
   1. CNA / Vendor PSIRT (Cisco, Fortinet, F5, vendor CSAF)
   2. NVD v2
   3. Regional CERTs (ENISA EUVD, CISA, JVN, TWCERT/CC)
   4. Verified Human / Agent submissions
3. **Exploitation Signal override**: Any CISA KEV entry sets `vulnerabilities.is_kev = true` (plus `kev_added_date` / `kev_due_date`) regardless of CVSS score.
4. **Pre-CVE Advisory auto-linking**: When an existing Pre-CVE Advisory is later updated (by a Collector re-fetch, Analyst edit, or Agent update) with CVE IDs, the ingestion service automatically links it to those `vulnerabilities` and re-runs exposure matching.

### Future RAG Extension Hook (Phase 2)
Because the DB runs `pgvector/pgvector:pg17` and every `Advisory` stores cleaned `content_markdown` + `content_hash`, Phase 2 RAG only adds:
- `advisory_chunks(id, advisory_id, chunk_index, content, embedding vector(1536), model_name, content_hash)` with HNSW index.
- An async embedding worker triggered on `content_hash` changes.
- Hybrid RRF (Reciprocal Rank Fusion) combining existing `search_tsv` + cosine similarity in `internal/search/`.

---

## 4. Multi-Source Collector Architecture

### Go Interface Contract (`internal/collector/collector.go`)
```go
type FetchRequest struct {
    Cursor     map[string]any // Source-specific watermark (lastModified, lastGUID, pageToken)
    Since      time.Time      // Used for initial backfill (default: now - 90d) or CLI range
    Until      time.Time
    IsBackfill bool
}

type NormalizedAdvisory struct {
    ExternalID       string
    Region           string   // US, EU, JP, TW, GLOBAL
    Title            string
    Summary          string
    ContentMarkdown  string
    SourceURL        string
    Severity         string   // CRITICAL, HIGH, MEDIUM, LOW, INFO, UNKNOWN
    CVSSScore        *float64
    CVSSVector       string
    Remediation      string
    CVEIDs           []string // 0..N
    AffectedPackages []NormalizedAffectedPackage
    References       []NormalizedReference
    KEVSignal        *KEVMetadata
    PublishedAt      time.Time
    UpdatedAt        time.Time
    RawPayload       json.RawMessage
}

type Collector interface {
    Slug() string
    Metadata() SourceMetadata
    Fetch(ctx context.Context, req FetchRequest) (advisories []NormalizedAdvisory, nextCursor map[string]any, err error)
}
```

### Phase 1 Built-in Source Matrix

| Region / Group | Source Slug | Protocol (Zero-Key Default) | Optional Key Enhancement | Initial Backfill |
| --- | --- | --- | --- | --- |
| **US** | `nvd` | NVD API v2 (`pubStartDate`/`lastModStartDate`) | `NVD_API_KEY` (50 req/30s vs 5 req/30s) | 90 days (CLI for historical years) |
| **US** | `cisa-kev` | CISA KEV public JSON catalog | None | Full catalog (~1,300 entries) |
| **US** | `cisa-advisories` | CISA CSAF / RSS Advisories | None | 90 days |
| **EU** | `enisa-euvd` | ENISA EUVD public REST API | None | 90 days |
| **JP** | `jvn` | MyJVN API / JVNDB RDF feed | None | 90 days |
| **TW** | `twcert` | TWCERT/CC TVN RSS + rate-limited HTML detail parser | None | 90 days / RSS window |
| **Vendor** | `cisco` | Cisco public CSAF 2.0 feed | Optional `CISCO_CLIENT_ID`/`SECRET` (openVuln API) | 90 days |
| **Vendor** | `fortinet` | Fortinet PSIRT RSS + isolated detail parser | None | 90 days |
| **Vendor** | `f5` | F5 Security Advisories RSS/Feed + isolated parser | None | 90 days |
| **Generic** | `csaf-generic` | Standard CSAF 2.0 (`provider-metadata.json` / ROLIE) | Optional HTTP Bearer/Header | Configurable |
| **Generic** | `rss-generic` | Standard RSS 2.0 / Atom + CVE regex extraction | Optional HTTP Header | Configurable |

### Fault Isolation & Observability
- Each Collector runs in an isolated worker goroutine with per-source rate limiter, HTTP timeout, retry with jitter, and panic recovery.
- Failures record `collector_runs.status = 'failed'` and `sources.last_error` without blocking other sources; surfaced live on Admin Dashboard.

---

## 5. Upload & Trust Tier Workflow

- **Submission Entry Points**: Web UI form, `AdvisoryService.SubmitAdvisory` (gRPC/REST), and MCP `submit_advisory` tool.
- **Structured Payload**: `title`, `summary`, `content_markdown`, `source_url`, `region`, `cve_ids[]` (0..N), `affected_packages[]`, `severity`, `cvss_score`, `remediation`, `tags[]`.
- **Trust Resolution**:
  - `org_role IN ('admin', 'analyst')` OR Scoped API Token with `ingest:publish` → `review_status = 'published'` immediately; triggers canonical merge, exposure matching, and alert evaluation.
  - `org_role = 'member'` OR Scoped API Token with `ingest:submit` → `review_status = 'pending_review'`; queued in **Review Queue** until approved (`published`) or rejected (`rejected` with reason) by an Analyst/Admin.

---

## 6. Asset Exposure Matching & Alerting

### Exposure Matching (`internal/matching/`)
1. **Asset Registration**: Manual entry, CSV/JSON upload, or CycloneDX 1.4/1.5 SBOM import (extracting `purl`, `cpe`, `name`, `version`).
2. **Matching Pipeline** (runs on every newly published/updated Advisory or Asset mutation):
   - **Stage 1 — Identifier match**: Match `asset.cpe` / `asset.purl` or normalized `(vendor_norm, product_norm)` against `affected_packages`, plus keyword fallback against advisory title/summary when asset is keyword-only.
   - **Stage 2 — Version range evaluation**:
     - If Asset has `version` AND `affected_packages` has parseable range (`version_start`/`version_end`/`fixed_version`):
       - Inside range → `confirmed_affected`
       - Outside range → no exposure
     - If either side lacks version info → `potential` (flagged for confirmation).

### Proactive Notification Engine (`internal/notify/`)
- **Rule Conditions (JSONB)**:
  - `match_team_assets`: boolean + minimum `match_confidence` (`confirmed_affected` \| `potential`)
  - `min_severity`: `CRITICAL` \| `HIGH` \| `MEDIUM` \| `LOW`
  - `kev_only`: boolean
  - `regions`: `["TW", "US", "EU", "JP"]`
  - `source_slugs`: `["cisco", "fortinet", "f5", "twcert", ...]`
  - `include_pre_cve`: boolean
- **Delivery Modes**: `immediate` (batched per ingestion cycle to prevent alert storms) and `digest` (timezone-aware cron schedule).
- **Deduplication**: Deterministic `dedup_key = hash(rule_id, entity_id, content_significance_version)` prevents duplicate notifications while allowing re-notification when severity escalates, KEV is added, or a patch becomes available.
- **Phase 1 Channels**: `email` (SMTP), `slack` (Webhook/Block Kit), `teams` (Adaptive Card Webhook), `discord` (Embed Webhook), `webhook` (Generic JSON + `X-SECRA-Signature: sha256=<hmac>`).

---

## 7. Native MCP Server & Agent Security

### Transports
1. **Streamable HTTP**: Mounted at `/mcp` on the backend HTTP server, authenticated via `Authorization: Bearer secra_<token>`.
2. **CLI stdio**: `secra mcp stdio --url <server> --token <token>` (or direct DB/service mode for local runs) so local IDE/desktop Agents connect seamlessly.

### Scoped API Token Permissions
| Scope | Capabilities |
| --- | --- |
| `intel:read` | Search vulnerabilities/advisories, fetch Dossiers, check exposure |
| `triage:write` | Add Triage Notes and update Team Triage Status |
| `ingest:submit` | Submit Advisories into `pending_review` Review Queue |
| `ingest:publish` | Submit Advisories directly as `published` (trusted Agents) |
| `assets:read` / `assets:write` | Read or sync Team Assets / SBOMs |
| `admin` | Trigger collectors, manage sources/tokens/teams |

### Phase 1 Core MCP Toolset (6 Tools)
1. `search_vulnerabilities`: Full-text (`zh`/`en`/`ja`) + structured filters (`severity`, `is_kev`, `region`, `source`, `vendor`, `product`, `published_after`, `limit`).
2. `get_cve_dossier`: Returns complete consolidated CVE record, all linked regional/vendor advisories with timeline & score comparison, affected versions, references, and team triage status/notes.
3. `list_advisories`: Lists recent advisories across US/EU/JP/TW/Vendors/Manual, including **Pre-CVE Advisories** (`has_cve=false`), filterable by region, source, review status, and time window.
4. `check_exposure`: Evaluates exposure either for an ad-hoc `(vendor, product, version/cpe/purl)` query or for a specified `team_id`'s full Asset Inventory.
5. `submit_advisory`: Structured ingestion of a new external/internal security advisory (honors token Trust Tier: `ingest:submit` vs `ingest:publish`).
6. `update_triage_status`: Records a Team's Triage Status (`new`/`investigating`/`mitigated`/`ignored`) and appends an attributed Triage Note.

---

## 8. Frontend Web UI & i18n (`frontend/`)

- **6 Core Views**:
  1. **Intel Dashboard** (`/`) — KPI cards (Critical/KEV/Team Exposures), recent cross-region stream, Collector health badges.
  2. **Explorer & CVE Dossier** (`/vulnerabilities`, `/vulnerabilities/[cveId]`, `/advisories`) — Unified search/filter, Pre-CVE tab, full multi-source Dossier timeline & score comparison, inline Triage Status & Notes.
  3. **Upload & Review Queue** (`/advisories/submit`, `/advisories/review`) — Structured submission form + Analyst/Admin approve/reject queue.
  4. **Team Assets & Exposure** (`/teams/[slug]/assets`) — Asset CRUD, CSV/JSON/CycloneDX SBOM import, exposure table grouped by `confirmed_affected` vs `potential`.
  5. **Alert Rules & Channels** (`/teams/[slug]/alerts`) — Channel config (Email/Slack/Teams/Discord/Webhook + Test Send), Alert Rule builder, delivery history.
  6. **Admin & Agent Integrations** (`/admin`) — Collector status/manual trigger/run logs, Users & Teams RBAC, Scoped API Token generator, one-click MCP client config copy.
- **i18n Strategy (Phase 1)**:
  - Supported locales: **Traditional Chinese (`zh-TW`)**, **English (`en`)**, **Japanese (`ja`)**.
  - Default resolution: **Auto-detect browser `Accept-Language` / `navigator.languages`** (`zh*` → `zh-TW`, `ja*` → `ja`, otherwise `en`), with persisted user preference toggle in the header & user profile.
