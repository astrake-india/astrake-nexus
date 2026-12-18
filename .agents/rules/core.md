# Core Rules (`@astrake/licensing`)
- Never hardcode any specific product inside `packages/licensing/` or `crates/astrake-license-guard/`.
- Any change to `canonical.ts`, `fingerprint.ts`, `clock-guard.ts`, or `verifier.ts` must preserve byte-for-byte parity with `crates/astrake-license-guard` and pass `bun run verify-vectors` + `cargo test --workspace`.
- Whenever public exports or manifest schemas change, re-run `bun run emit-schemas` and `bun run gen-llms`.
