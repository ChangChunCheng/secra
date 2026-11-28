-- Revert SECRA v2 Clean-Slate PostgreSQL Schema in reverse dependency order

DROP TRIGGER IF EXISTS trg_advisories_search_tsv ON advisories;
DROP FUNCTION IF EXISTS secra_advisories_search_tsv_trigger();

DROP TRIGGER IF EXISTS trg_vulnerabilities_search_tsv ON vulnerabilities;
DROP FUNCTION IF EXISTS secra_vulnerabilities_search_tsv_trigger();

DROP TABLE IF EXISTS alert_deliveries;
DROP TABLE IF EXISTS alert_rules;
DROP TABLE IF EXISTS notification_channels;
DROP TABLE IF EXISTS triage_notes;
DROP TABLE IF EXISTS triage_records;
DROP TABLE IF EXISTS exposures;
DROP TABLE IF EXISTS assets;
DROP TABLE IF EXISTS advisory_references;
DROP TABLE IF EXISTS affected_packages;
DROP TABLE IF EXISTS advisory_vulnerabilities;
DROP TABLE IF EXISTS advisories;
DROP TABLE IF EXISTS vulnerabilities;
DROP TABLE IF EXISTS collector_runs;
DROP TABLE IF EXISTS sources;
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS api_tokens;
DROP TABLE IF EXISTS team_memberships;
DROP TABLE IF EXISTS teams;
DROP TABLE IF EXISTS users;
