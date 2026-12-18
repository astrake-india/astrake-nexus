# `astrake-nexus` Agent Guide (`@astrake/licensing`, `astrake-license-guard`, `@astrake/nexus-mcp`)

Authoritative guide for AI coding agents working inside `astrake-nexus` or integrating `@astrake/licensing` into client applications.

## 1. Repository Layout
- `packages/licensing` → Published npm package `@astrake/licensing` (CLI binary: `astrake-license`)
- `packages/mcp` → Published npm package `@astrake/nexus-mcp` (MCP binary: `astrake-nexus-mcp`)
- `crates/astrake-license-guard` → Published crates.io crate `astrake-license-guard`
- `apps/starter` → Minimal reference product integration
- `skills/astrake-licensing-integrate/` → Installable AI skill for onboarding any product
- `fixtures/golden-vectors/vectors.json` → Byte-for-byte cross-runtime parity vectors (`TS ↔ Rust`)

## 2. Non-Negotiable Rules
1. **Strictly Bun + Cargo:** Run `bun install`, `bun run validate`, and `cargo test --workspace`.
2. **Zero Product Hardcoding:** Never hardcode product-specific identifiers or customer data inside `packages/licensing` or `crates/astrake-license-guard`. Everything is driven by `astrake.product.json` (`ProductLicenseManifest`).
3. **Zero-Drift Contracts:** Run `bun run emit-schemas && bun run gen-llms` after any API/schema change. CI rejects drift in `llms.txt` / `llms-full.txt`.
4. **Private Key Isolation:** Never commit `.key.enc`, `.pem`, `.p12`, or passphrase files. `@astrake/nexus-mcp` enforces path blocks against private keys.
5. **Cross-Runtime Parity:** Any change to canonicalization, fingerprinting, Ed25519 signing, or clock-guard HMAC must pass `bun run verify-vectors` and `cargo test --workspace`.

## 3. Verification Pipeline
```bash
bun run validate
```
Runs schema emission, `llms.txt`/`llms-full.txt` drift check, workspace builds, TS typechecks, golden-vector parity, Bun tests, Rust `cargo test --workspace`, and public-surface + tarball sanitization audits.
