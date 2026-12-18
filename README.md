# Astrake Nexus (`astrake-nexus`)

Multi-product RFC 8032 Ed25519 air-gapped licensing SDK, SMBIOS + OS hardware fingerprinting, multi-anchor HMAC clock-rollback guard, Rust verification crate, and local dev MCP tools.

## Components
- **`@astrake/licensing`** (`packages/licensing`) — TypeScript/Bun client SDK, declarative `astrake.product.json` manifest validator, and `astrake-license` CLI (`init`, `verify`, `inspect`, `dev-token`, `doctor`).
- **`astrake-license-guard`** (`crates/astrake-license-guard`) — Rust crate matching `@astrake/licensing` byte-for-byte via cross-runtime golden vectors.
- **`@astrake/nexus-mcp`** (`packages/mcp`) — Sandboxed local dev MCP server for AI agents (manifest validation, scaffolding, doctor checks, ephemeral dev test vectors).
- **`skills/astrake-licensing-integrate`** — Agent skill playbook for integrating `@astrake/licensing` into any product.

## Quick Start & Validation
```bash
bun install
bun run validate
```

## AI Agent Integration
Consuming packages automatically receive `llms.txt`, `llms-full.txt`, `AGENTS.md`, and JSON Schemas inside `node_modules/@astrake/licensing/`.
