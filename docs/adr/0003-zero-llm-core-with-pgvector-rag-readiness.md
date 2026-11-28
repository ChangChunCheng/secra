---
status: accepted
---

# Zero-LLM Core in Phase 1 with pgvector RAG Readiness

Unstructured advisory parsing and LLM-driven briefing add operational cost, model latency, and external API dependencies that can delay delivering a reliable, deterministic intelligence platform.

We decided that **Phase 1 is strictly a Zero-LLM Core**: all ingestion, search (PostgreSQL FTS + `pg_trgm`), version matching, and alerting run deterministically without internal LLM calls, while external Agents perform reasoning via MCP/API. To ensure frictionless adoption of RAG and LLM workflows in a subsequent phase, we standardize on the **`pgvector/pgvector:pg17`** PostgreSQL image from day one and store both `raw_payload` (JSONB) and normalized `content_markdown` on every `Advisory`.

## Considered Options

- **Embed an optional LLM/embedding pipeline in Phase 1**: rejected to keep Phase 1 focused on authoritative, timely intelligence ingestion and deterministic matching first.
- **Use a separate vector database (Qdrant/Weaviate/Milvus)**: rejected to avoid operational sprawl in a self-hosted single-org Docker Compose deployment.

## Consequences

- Human and Agent uploads in Phase 1 accept structured fields (plus optional Markdown/raw attachments); unstructured PDF/email auto-extraction is deferred to the LLM phase.
- Enabling RAG later only requires adding chunk/embedding tables (using the already-available `vector` extension) and an async embedding worker over `advisories.content_markdown`.
