---
name: astrake-licensing-integrate
description: Step-by-step playbook for AI coding agents integrating @astrake/licensing and astrake-license-guard into any product (TypeScript/Bun + optional Rust).
---

# Integrating `@astrake/licensing` & `astrake-license-guard`

Follow this exact procedure whenever adding or upgrading air-gapped Ed25519 licensing in a product repository.

## Step 1 — Read Verified Contracts First
Before writing code, read the local contract files bundled inside the installed package:
- `node_modules/@astrake/licensing/llms-full.txt`
- `node_modules/@astrake/licensing/schemas/product-license.schema.json`
- `node_modules/@astrake/licensing/schemas/signed-license.schema.json`

Never invent config keys, token prefixes, or cryptographic domain strings from memory.

## Step 2 — Scaffold the Product Manifest
Run the scaffolding CLI (or call `scaffold_licensing_files` via `@astrake/nexus-mcp`):
```bash
bunx astrake-license init --product <product_code> --name "<Display Name>" [--rust] --json
```
Edit `astrake.product.json` to define:
- `domainPrefix` (e.g. `ASTRAKE-<CODE>-LICENSE-V1:`)
- `requestPrefix` / `licensePrefix` (e.g. `APPREQ1` / `APPLY1`)
- `fileExtension` (e.g. `.applic`)
- `clientTypes` (valid customer segments)
- `capacityUnitLabel` & `capacityEntitlementKey`
- `entitlementSchema` (typed `integer`, `string`, `boolean`, `enum`, `multi-select` fields)

## Step 3 — Wire Verification in Application Runtime
- **TypeScript / Bun:** Instantiate `new LicenseEngine<MyEntitlements>({ manifest, dataDir })` using `defineProductLicenseManifest(rawManifest)`.
- **Rust (optional):** Add `astrake-license-guard = "0.2"` to `Cargo.toml`, generate your public key constant, and call `LicenseGuard::new(ProductLicenseConfig::from_hex(...))`.
- **UI Hooks:** Expose **Copy Request Code** (`engine.createLicenseRequest(...).token`) and **Paste / Upload License** (`engine.evaluate(rawInput, { isImportCheck: true })`).

## Step 4 — Test with Ephemeral Dev Vectors (Zero Production Keys)
Generate valid ephemeral test tokens without touching production signing keys:
```bash
bunx astrake-license dev-token --manifest ./astrake.product.json --entitlements '{"maxUnits":10,"tier":"STANDARD"}' --json
```

## Step 5 — Run the Doctor Audit Gate
```bash
bunx astrake-license doctor --manifest ./astrake.product.json --json
```
Ensure `ok: true` and `security.no_private_keys_in_repo` passes before committing.
