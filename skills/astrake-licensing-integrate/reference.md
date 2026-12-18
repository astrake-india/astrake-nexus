# `@astrake/licensing` Integration Reference

## Status Codes Returned by `LicenseEngine.evaluate()` / `LicenseGuard::evaluate()`
- `active` — Valid paid (`subscription` or `perpetual`) license; `valid === true`.
- `trial_active` — Valid signed `trial` license within `maxTrialDays` window; `valid === true`.
- `trial_unactivated` — Fresh install within default `maxTrialDays` grace window (no license imported yet); `valid === false`.
- `expired` — Trial or subscription expired (zero grace period after expiry).
- `clock_tampered` — System clock rolled back more than `clockToleranceSecs` (default `3600`s) behind anchor high-water mark, or clock precedes `notBefore`.
- `hardware_mismatch` — Bound `stationFingerprint` / `osIdHash` / `boardHash` does not match host.
- `tampered` — All anti-tamper anchors failed HMAC verification.
- `invalid` — Bad prefix, malformed JSON, Ed25519 signature failure, schema mismatch, or already-consumed trial ID on import.
