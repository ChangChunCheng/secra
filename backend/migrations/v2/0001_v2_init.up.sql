-- SECRA v2 Clean-Slate PostgreSQL Schema (pgvector/pgvector:pg17)
-- Canonical domain vocabulary: GLOSSARY.md
-- Architecture blueprint: docs/architecture.md Section 3

-- Required extensions (ADR-0003: pgvector ready from day one)
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";
CREATE EXTENSION IF NOT EXISTS "vector";

-- 1. Identity: users
CREATE TABLE users (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username         TEXT NOT NULL UNIQUE,
    email            TEXT NOT NULL UNIQUE,
    password_hash    TEXT NOT NULL DEFAULT '',
    org_role         TEXT NOT NULL DEFAULT 'member'
                     CHECK (org_role IN ('admin', 'analyst', 'member')),
    auth_provider    TEXT NOT NULL DEFAULT 'local',
    external_subject TEXT,
    locale           TEXT NOT NULL DEFAULT 'en',
    timezone         TEXT NOT NULL DEFAULT 'UTC',
    disabled_at      TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Teams
CREATE TABLE teams (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Team Memberships
CREATE TABLE team_memberships (
    team_id    UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    team_role  TEXT NOT NULL DEFAULT 'member'
               CHECK (team_role IN ('lead', 'member')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (team_id, user_id)
);

CREATE INDEX idx_team_memberships_user_id ON team_memberships (user_id);

-- 4. Scoped API Tokens
CREATE TABLE api_tokens (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    team_id      UUID REFERENCES teams(id) ON DELETE SET NULL,
    name         TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    scopes       TEXT[] NOT NULL DEFAULT '{}',
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_api_tokens_user_id ON api_tokens (user_id);
CREATE INDEX idx_api_tokens_team_id ON api_tokens (team_id) WHERE team_id IS NOT NULL;

-- 5. Audit Logs
CREATE TABLE audit_logs (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_type    TEXT NOT NULL CHECK (actor_type IN ('user', 'agent', 'system')),
    actor_id      UUID,
    token_id      UUID REFERENCES api_tokens(id) ON DELETE SET NULL,
    action        TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id   TEXT NOT NULL DEFAULT '',
    metadata      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_logs_actor_created ON audit_logs (actor_id, created_at DESC);
CREATE INDEX idx_audit_logs_resource ON audit_logs (resource_type, resource_id);
CREATE INDEX idx_audit_logs_created_at ON audit_logs (created_at DESC);

-- 6. Sources
CREATE TABLE sources (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug            TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    category        TEXT NOT NULL,
    region          TEXT NOT NULL DEFAULT 'GLOBAL',
    protocol        TEXT NOT NULL,
    trust_tier      TEXT NOT NULL DEFAULT 'official'
                    CHECK (trust_tier IN ('official', 'trusted', 'review_required')),
    priority_rank   INT NOT NULL DEFAULT 30,
    schedule_cron   TEXT NOT NULL DEFAULT '',
    config          JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    built_in        BOOLEAN NOT NULL DEFAULT FALSE,
    cursor_state    JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_success_at TIMESTAMPTZ,
    last_error      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_sources_enabled_category ON sources (enabled, category);

-- 7. Collector Runs
CREATE TABLE collector_runs (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_id      UUID NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    status         TEXT NOT NULL DEFAULT 'running'
                   CHECK (status IN ('running', 'succeeded', 'failed', 'partial')),
    started_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at    TIMESTAMPTZ,
    items_fetched  INT NOT NULL DEFAULT 0,
    items_upserted INT NOT NULL DEFAULT 0,
    error_message  TEXT NOT NULL DEFAULT '',
    is_backfill    BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX idx_collector_runs_source_started ON collector_runs (source_id, started_at DESC);

-- 8. Vulnerabilities (canonical CVE entity)
CREATE TABLE vulnerabilities (
    id                        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cve_id                    TEXT NOT NULL UNIQUE,
    title                     TEXT NOT NULL DEFAULT '',
    summary                   TEXT NOT NULL DEFAULT '',
    canonical_severity        TEXT NOT NULL DEFAULT 'UNKNOWN'
                              CHECK (canonical_severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN')),
    canonical_cvss_score      DOUBLE PRECISION,
    canonical_cvss_vector     TEXT NOT NULL DEFAULT '',
    canonical_score_source_id UUID REFERENCES sources(id) ON DELETE SET NULL,
    is_kev                    BOOLEAN NOT NULL DEFAULT FALSE,
    kev_added_date            TIMESTAMPTZ,
    kev_due_date              TIMESTAMPTZ,
    kev_ransomware_use        BOOLEAN NOT NULL DEFAULT FALSE,
    kev_required_action       TEXT NOT NULL DEFAULT '',
    kev_notes                 TEXT NOT NULL DEFAULT '',
    epss_score                DOUBLE PRECISION,
    epss_percentile           DOUBLE PRECISION,
    cwes                      TEXT[] NOT NULL DEFAULT '{}',
    published_at              TIMESTAMPTZ,
    modified_at               TIMESTAMPTZ,
    search_tsv                TSVECTOR,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_vulnerabilities_severity_kev_pub ON vulnerabilities (canonical_severity, is_kev, published_at DESC);
CREATE INDEX idx_vulnerabilities_published_at ON vulnerabilities (published_at DESC);
CREATE INDEX idx_vulnerabilities_score_source ON vulnerabilities (canonical_score_source_id) WHERE canonical_score_source_id IS NOT NULL;
CREATE INDEX idx_vulnerabilities_search_tsv ON vulnerabilities USING GIN (search_tsv);
CREATE INDEX idx_vulnerabilities_cve_id_trgm ON vulnerabilities USING GIN (cve_id gin_trgm_ops);
CREATE INDEX idx_vulnerabilities_title_trgm ON vulnerabilities USING GIN (title gin_trgm_ops);
CREATE INDEX idx_vulnerabilities_summary_trgm ON vulnerabilities USING GIN (summary gin_trgm_ops);

-- 9. Advisories (per-Source notice; may link 0..N Vulnerabilities)
CREATE TABLE advisories (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_id         UUID NOT NULL REFERENCES sources(id) ON DELETE RESTRICT,
    external_id       TEXT NOT NULL,
    region            TEXT NOT NULL DEFAULT 'GLOBAL',
    title             TEXT NOT NULL,
    summary           TEXT NOT NULL DEFAULT '',
    content_markdown  TEXT NOT NULL DEFAULT '',
    raw_payload       JSONB NOT NULL DEFAULT '{}'::jsonb,
    source_url        TEXT NOT NULL DEFAULT '',
    severity          TEXT NOT NULL DEFAULT 'UNKNOWN'
                      CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN')),
    cvss_score        DOUBLE PRECISION,
    cvss_vector       TEXT NOT NULL DEFAULT '',
    remediation       TEXT NOT NULL DEFAULT '',
    tags              TEXT[] NOT NULL DEFAULT '{}',
    trust_tier        TEXT NOT NULL DEFAULT 'official'
                      CHECK (trust_tier IN ('official', 'trusted', 'review_required')),
    review_status     TEXT NOT NULL DEFAULT 'published'
                      CHECK (review_status IN ('published', 'pending_review', 'rejected')),
    review_note       TEXT NOT NULL DEFAULT '',
    submitted_by_type TEXT NOT NULL DEFAULT 'collector'
                      CHECK (submitted_by_type IN ('collector', 'user', 'agent', 'system')),
    submitted_by_id   UUID,
    reviewed_by_id    UUID REFERENCES users(id) ON DELETE SET NULL,
    published_at      TIMESTAMPTZ,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    content_hash      TEXT NOT NULL DEFAULT '',
    search_tsv        TSVECTOR,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (source_id, external_id)
);

CREATE INDEX idx_advisories_source_review_region_pub ON advisories (source_id, review_status, region, published_at DESC);
CREATE INDEX idx_advisories_review_created ON advisories (review_status, created_at DESC);
CREATE INDEX idx_advisories_published_at ON advisories (published_at DESC);
CREATE INDEX idx_advisories_search_tsv ON advisories USING GIN (search_tsv);
CREATE INDEX idx_advisories_external_id_trgm ON advisories USING GIN (external_id gin_trgm_ops);
CREATE INDEX idx_advisories_title_trgm ON advisories USING GIN (title gin_trgm_ops);
CREATE INDEX idx_advisories_summary_trgm ON advisories USING GIN (summary gin_trgm_ops);

-- 10. Advisory <-> Vulnerability many-to-many join table
CREATE TABLE advisory_vulnerabilities (
    advisory_id      UUID NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
    vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (advisory_id, vulnerability_id)
);

CREATE INDEX idx_advisory_vulnerabilities_vuln_id ON advisory_vulnerabilities (vulnerability_id);

-- 11. Affected Packages
CREATE TABLE affected_packages (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    advisory_id             UUID NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
    vulnerability_id        UUID REFERENCES vulnerabilities(id) ON DELETE SET NULL,
    vendor_norm             TEXT NOT NULL DEFAULT '',
    product_norm            TEXT NOT NULL DEFAULT '',
    cpe                     TEXT NOT NULL DEFAULT '',
    purl                    TEXT NOT NULL DEFAULT '',
    ecosystem               TEXT NOT NULL DEFAULT '',
    version_scheme          TEXT NOT NULL DEFAULT 'unknown'
                            CHECK (version_scheme IN ('semver', 'vendor', 'exact', 'unknown')),
    version_start           TEXT NOT NULL DEFAULT '',
    version_start_inclusive BOOLEAN NOT NULL DEFAULT FALSE,
    version_end             TEXT NOT NULL DEFAULT '',
    version_end_inclusive   BOOLEAN NOT NULL DEFAULT FALSE,
    fixed_version           TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_affected_packages_advisory_id ON affected_packages (advisory_id);
CREATE INDEX idx_affected_packages_vulnerability_id ON affected_packages (vulnerability_id) WHERE vulnerability_id IS NOT NULL;
CREATE INDEX idx_affected_packages_vendor_product ON affected_packages (vendor_norm, product_norm);
CREATE INDEX idx_affected_packages_cpe ON affected_packages (cpe) WHERE cpe <> '';
CREATE INDEX idx_affected_packages_purl ON affected_packages (purl) WHERE purl <> '';

-- 12. Advisory References
CREATE TABLE advisory_references (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    advisory_id UUID NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
    url         TEXT NOT NULL,
    ref_type    TEXT NOT NULL DEFAULT '',
    label       TEXT NOT NULL DEFAULT '',
    tags        TEXT[] NOT NULL DEFAULT '{}'
);

CREATE INDEX idx_advisory_references_advisory_id ON advisory_references (advisory_id);

-- 13. Team Assets
CREATE TABLE assets (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    team_id       UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    asset_type    TEXT NOT NULL DEFAULT 'software',
    vendor_norm   TEXT NOT NULL DEFAULT '',
    product_norm  TEXT NOT NULL DEFAULT '',
    version       TEXT NOT NULL DEFAULT '',
    cpe           TEXT NOT NULL DEFAULT '',
    purl          TEXT NOT NULL DEFAULT '',
    keywords      TEXT[] NOT NULL DEFAULT '{}',
    source_format TEXT NOT NULL DEFAULT 'manual',
    metadata      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_assets_team_vendor_product ON assets (team_id, vendor_norm, product_norm);
CREATE INDEX idx_assets_cpe ON assets (cpe) WHERE cpe <> '';
CREATE INDEX idx_assets_purl ON assets (purl) WHERE purl <> '';

-- 14. Exposures
CREATE TABLE exposures (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    team_id           UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    asset_id          UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    vulnerability_id  UUID REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    advisory_id       UUID REFERENCES advisories(id) ON DELETE CASCADE,
    match_confidence  TEXT NOT NULL
                      CHECK (match_confidence IN ('confirmed_affected', 'potential')),
    matched_reason    TEXT NOT NULL DEFAULT '',
    first_detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_evaluated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT exposures_target_check CHECK (vulnerability_id IS NOT NULL OR advisory_id IS NOT NULL)
);

CREATE UNIQUE INDEX idx_exposures_asset_vuln_unique
    ON exposures (asset_id, vulnerability_id)
    WHERE vulnerability_id IS NOT NULL;
CREATE UNIQUE INDEX idx_exposures_asset_adv_unique
    ON exposures (asset_id, advisory_id)
    WHERE vulnerability_id IS NULL AND advisory_id IS NOT NULL;
CREATE INDEX idx_exposures_team_confidence ON exposures (team_id, match_confidence);
CREATE INDEX idx_exposures_vulnerability_id ON exposures (vulnerability_id) WHERE vulnerability_id IS NOT NULL;
CREATE INDEX idx_exposures_advisory_id ON exposures (advisory_id) WHERE advisory_id IS NOT NULL;

-- 15. Triage Records
CREATE TABLE triage_records (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    team_id          UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    vulnerability_id UUID REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    advisory_id      UUID REFERENCES advisories(id) ON DELETE CASCADE,
    status           TEXT NOT NULL DEFAULT 'new'
                     CHECK (status IN ('new', 'investigating', 'mitigated', 'ignored')),
    updated_by_id    UUID REFERENCES users(id) ON DELETE SET NULL,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT triage_records_target_check CHECK (vulnerability_id IS NOT NULL OR advisory_id IS NOT NULL)
);

CREATE UNIQUE INDEX idx_triage_records_team_vuln_unique
    ON triage_records (team_id, vulnerability_id)
    WHERE vulnerability_id IS NOT NULL;
CREATE UNIQUE INDEX idx_triage_records_team_adv_unique
    ON triage_records (team_id, advisory_id)
    WHERE vulnerability_id IS NULL AND advisory_id IS NOT NULL;
CREATE INDEX idx_triage_records_team_status ON triage_records (team_id, status);

-- 16. Triage Notes
CREATE TABLE triage_notes (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    triage_record_id UUID NOT NULL REFERENCES triage_records(id) ON DELETE CASCADE,
    author_type      TEXT NOT NULL DEFAULT 'user'
                     CHECK (author_type IN ('user', 'agent', 'system')),
    author_id        UUID,
    body_markdown    TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_triage_notes_record_created ON triage_notes (triage_record_id, created_at ASC);

-- 17. Notification Channels
CREATE TABLE notification_channels (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    team_id          UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    channel_type     TEXT NOT NULL
                     CHECK (channel_type IN ('email', 'slack', 'teams', 'discord', 'webhook')),
    config_encrypted JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_notification_channels_team_type ON notification_channels (team_id, channel_type);

-- 18. Alert Rules
CREATE TABLE alert_rules (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    team_id       UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    conditions    JSONB NOT NULL DEFAULT '{}'::jsonb,
    channel_ids   UUID[] NOT NULL DEFAULT '{}',
    delivery_mode TEXT NOT NULL DEFAULT 'immediate'
                  CHECK (delivery_mode IN ('immediate', 'digest')),
    digest_cron   TEXT NOT NULL DEFAULT '',
    timezone      TEXT NOT NULL DEFAULT 'UTC',
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_alert_rules_team_enabled ON alert_rules (team_id, enabled);

-- 19. Alert Deliveries
CREATE TABLE alert_deliveries (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alert_rule_id   UUID NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
    channel_id      UUID NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    dedup_key       TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'sent', 'failed', 'skipped')),
    attempt_count   INT NOT NULL DEFAULT 0,
    last_error      TEXT NOT NULL DEFAULT '',
    payload_summary TEXT NOT NULL DEFAULT '',
    sent_at         TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (alert_rule_id, channel_id, dedup_key)
);

CREATE INDEX idx_alert_deliveries_rule_dedup ON alert_deliveries (alert_rule_id, dedup_key);
CREATE INDEX idx_alert_deliveries_channel_created ON alert_deliveries (channel_id, created_at DESC);
CREATE INDEX idx_alert_deliveries_status_created ON alert_deliveries (status, created_at DESC);

-- Full-text search triggers using 'simple' regconfig (supports zh-TW, ja, en alongside pg_trgm)
CREATE OR REPLACE FUNCTION secra_vulnerabilities_search_tsv_trigger() RETURNS TRIGGER AS $$
BEGIN
    NEW.search_tsv :=
        setweight(to_tsvector('simple', COALESCE(NEW.cve_id, '')), 'A') ||
        setweight(to_tsvector('simple', COALESCE(NEW.title, '')), 'A') ||
        setweight(to_tsvector('simple', COALESCE(NEW.summary, '')), 'B') ||
        setweight(to_tsvector('simple', COALESCE(array_to_string(NEW.cwes, ' '), '')), 'C');
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_vulnerabilities_search_tsv
    BEFORE INSERT OR UPDATE OF cve_id, title, summary, cwes
    ON vulnerabilities
    FOR EACH ROW
    EXECUTE FUNCTION secra_vulnerabilities_search_tsv_trigger();

CREATE OR REPLACE FUNCTION secra_advisories_search_tsv_trigger() RETURNS TRIGGER AS $$
BEGIN
    NEW.search_tsv :=
        setweight(to_tsvector('simple', COALESCE(NEW.external_id, '')), 'A') ||
        setweight(to_tsvector('simple', COALESCE(NEW.title, '')), 'A') ||
        setweight(to_tsvector('simple', COALESCE(NEW.summary, '')), 'B') ||
        setweight(to_tsvector('simple', COALESCE(NEW.content_markdown, '')), 'C') ||
        setweight(to_tsvector('simple', COALESCE(array_to_string(NEW.tags, ' '), '')), 'B');
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_advisories_search_tsv
    BEFORE INSERT OR UPDATE OF external_id, title, summary, content_markdown, tags
    ON advisories
    FOR EACH ROW
    EXECUTE FUNCTION secra_advisories_search_tsv_trigger();
