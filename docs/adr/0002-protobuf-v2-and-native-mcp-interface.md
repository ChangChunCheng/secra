---
status: accepted
---

# Protobuf v2 as Single API Contract with Native Go MCP Server

Other enterprise systems need a strongly typed, language-agnostic schema to integrate with SECRA, while Next.js needs type-safe REST calls and LLM Agents need Model Context Protocol (MCP) tools.

We decided to keep **Protobuf (`secra.v2`)** as the single schema source of truth—generating Go gRPC servers, gRPC-Gateway REST endpoints, OpenAPI specs, and Next.js TypeScript types via Buf—while embedding a **native Go MCP Server** (Streamable HTTP + CLI stdio) inside the same backend binary directly calling the shared Go service layer.

## Considered Options

- **Drop Protobuf/gRPC and use OpenAPI-first REST only**: rejected because external systems want to consume `.proto` definitions directly for typed gRPC/serialization integrations.
- **Run MCP Server as a separate Python/TypeScript sidecar calling REST**: rejected to avoid duplicate auth/deployment complexity and keep single-container backend deployment.

## Consequences

- All v2 domain APIs are defined in `api/v2/*.proto` before implementation; `api/v1/` is retired once v2 replaces it.
- MCP tools share exact validation, RBAC/Scoped API Token enforcement, and audit logging with gRPC and REST.
