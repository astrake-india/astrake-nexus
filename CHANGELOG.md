# Changelog

All notable changes to `astrake-nexus` are documented in this file.

## [0.2.1] - 2026-12-21

- Allow cryptographically verified paid (`subscription` / `perpetual`) licenses in `@astrake/licensing` and `astrake-license-guard` to recover and re-anchor stations with rotated or corrupted anti-tamper anchors (preserving `trialBurned: true`). Unlicensed and `trial` evaluations remain strictly locked on tamper.
- Add optional `legacyPublicKeysHex` manifest field (TS) and `LicenseGuard::with_legacy_public_keys_hex` / `sync_multi_anchors_with_legacy` (Rust) for zero-touch anchor HMAC migration across signing key rotations.
- Export `writeRecoveredAnchor` (TS) and `write_recovered_anchor` (Rust).

## [0.2.0] - 2026-12-18

- Scoped `@astrake/licensing` and `@astrake/nexus-mcp` strictly to client/SDK verification, manifest scaffolding, Rust parity (`astrake-license-guard`), ephemeral `dev-token` testing, and `doctor` diagnostics.
- Removed internal operations and portal server applications from the public SDK repository.
