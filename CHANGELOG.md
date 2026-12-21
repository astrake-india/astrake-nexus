# Changelog

All notable changes to `astrake-nexus` are documented in this file.

## [0.3.0] - 2026-12-22

- Add opt-in subscription grace window and post-grace read-only mode across `@astrake/licensing` and `astrake-license-guard`:
  - Manifest fields `subscriptionGraceDays` (`0..90`, default `0`) and `postGraceMode` (`"block"` default | `"read_only"`), plus Rust `ProductLicenseConfig::with_subscription_grace_days()` and `with_post_grace_read_only()`.
  - New `LicenseStatusCode` states `'grace_period'` (`valid: true, readOnly: false`) and `'expired_read_only'` (`valid: false, readOnly: true`, preserving module-scoped `entitlements`), plus evaluation fields `readOnly`, `graceEndsAt`, and `graceDaysRemaining`.
  - Enforced strict security invariants: clock rollback (`clock_tampered`) and tampered anti-tamper anchors (`tampered`) always reject before granting `grace_period` or `expired_read_only`.
- Add `CallbackAnchorStore` (`CallbackAnchorStoreOptions`) to `@astrake/licensing` for wiring SQL/database-backed clock anchor rows into multi-anchor HMAC verification.
- Export `format_iso8601_utc_secs` from `astrake-license-guard`.
- Added 4 cross-language TS + Rust golden vectors covering grace period, post-grace read-only, default zero-grace block, and clock-tamper denial.

## [0.2.1] - 2026-12-21

- Allow cryptographically verified paid (`subscription` / `perpetual`) licenses in `@astrake/licensing` and `astrake-license-guard` to recover and re-anchor stations with rotated or corrupted anti-tamper anchors (preserving `trialBurned: true`). Unlicensed and `trial` evaluations remain strictly locked on tamper.
- Add optional `legacyPublicKeysHex` manifest field (TS) and `LicenseGuard::with_legacy_public_keys_hex` / `sync_multi_anchors_with_legacy` (Rust) for zero-touch anchor HMAC migration across signing key rotations.
- Export `writeRecoveredAnchor` (TS) and `write_recovered_anchor` (Rust).

## [0.2.0] - 2026-12-18

- Scoped `@astrake/licensing` and `@astrake/nexus-mcp` strictly to client/SDK verification, manifest scaffolding, Rust parity (`astrake-license-guard`), ephemeral `dev-token` testing, and `doctor` diagnostics.
- Removed internal operations and portal server applications from the public SDK repository.
