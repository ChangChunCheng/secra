# SECRA Agent Guide

SECRA (Security Resource Aggregator) v2 is a self-hosted enterprise CVE & security advisory intelligence platform with multi-region/vendor automated ingestion, team asset exposure matching, proactive alerting, and native LLM Agent (MCP + Protobuf/gRPC/REST) interfaces.

## Key Documents

- **Domain Glossary**: [`GLOSSARY.md`](./GLOSSARY.md) — canonical domain vocabulary (read before naming types, endpoints, or issues).
- **Architecture Blueprint**: [`docs/architecture.md`](./docs/architecture.md) — v2 system architecture, data model, Protobuf contract, collector design, and MCP spec (supersedes legacy v0.0.2 `docs/PROJECT_OVERVIEW.md` and `docs/REFACTORING_PLAN.md`).
- **Architectural Decisions**: [`docs/adr/`](./docs/adr/) — irreversible trade-offs and design rationales.
- **Milestones & Workstreams**: [`docs/MILESTONES.md`](./docs/MILESTONES.md) — M1–M5 parallelizable development plan, ownership seams, and GitHub Issue links (`#7`–`#22`).
- **Git Workflow**: [`docs/GIT_WORKFLOW.md`](./docs/GIT_WORKFLOW.md) — Conventional Commits format and branching conventions.

## Agent skills

### Issue tracker

Issues and specs are tracked in GitHub Issues (`ChangChunCheng/secra`) via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Uses the five canonical triage roles (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`GLOSSARY.md` + `docs/adr/` at the repo root). See `docs/agents/domain.md`.
