use astrake_license_guard::{
    canonicalize_json, compute_anchor_hmac, compute_fingerprint_from_raw, format_iso8601_utc_secs,
    parse_iso8601_utc_secs, verify_anchor_hmac, AnchorState, AnchorStore, HardwareFingerprint,
    LicenseGuard, ProductLicenseConfig,
};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const PRODUCT_CODE: &str = "sample";
const DOMAIN_PREFIX: &str = "ASTRAKE-SAMPLE-LICENSE-V1:";
const REQ_PREFIX: &str = "SMPREQ1";
const LIC_PREFIX: &str = "SMPLIC1";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SampleEntitlements {
    max_units: u32,
}

#[derive(Clone, Default)]
struct SharedAnchorStore(Arc<Mutex<Option<String>>>);

impl SharedAnchorStore {
    fn with_value(val: String) -> Self {
        Self(Arc::new(Mutex::new(Some(val))))
    }

    fn get(&self) -> Option<String> {
        self.0.lock().ok().and_then(|g| g.clone())
    }
}

impl AnchorStore for SharedAnchorStore {
    fn read_anchors(&self) -> Vec<String> {
        self.get().into_iter().collect()
    }

    fn write_anchor(&self, json_str: &str, _state: &AnchorState) {
        if let Ok(mut g) = self.0.lock() {
            *g = Some(json_str.to_string());
        }
    }
}

fn key_hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sign_token(
    signing_key: &SigningKey,
    license_id: &str,
    license_type: &str,
    fp: &HardwareFingerprint,
    issued_at: &str,
    expires_at: Option<&str>,
) -> String {
    let payload: Value = json!({
        "productCode": PRODUCT_CODE,
        "licenseId": license_id,
        "licenseType": license_type,
        "customerName": "Acme Corp",
        "orgHash": "0123456789abcdef0123456789abcdef",
        "stationFingerprint": fp.station_fingerprint,
        "osIdHash": fp.os_id_hash,
        "boardHash": fp.board_hash,
        "issuedAt": issued_at,
        "notBefore": issued_at,
        "expiresAt": expires_at,
        "minAppVersion": "0.1.0",
        "entitlements": { "maxUnits": 16 }
    });
    let canonical = canonicalize_json(&payload).expect("canonicalize");
    let msg = format!("{DOMAIN_PREFIX}{canonical}");
    let sig = signing_key.sign(msg.as_bytes());
    let envelope = json!({
        "formatVersion": 1,
        "productCode": PRODUCT_CODE,
        "payload": payload,
        "signature": B64_STD.encode(sig.to_bytes()),
    });
    let raw_json = serde_json::to_vec(&envelope).expect("serialize envelope");
    format!("{LIC_PREFIX}.{}", B64_URL.encode(raw_json))
}

#[test]
fn anchor_recovery_and_legacy_key_migration() {
    let old_sk = SigningKey::from_bytes(&[11u8; 32]);
    let new_sk = SigningKey::from_bytes(&[22u8; 32]);
    let old_pk_hex = key_hex(&old_sk.verifying_key().to_bytes());
    let new_pk_hex = key_hex(&new_sk.verifying_key().to_bytes());

    let fp = compute_fingerprint_from_raw(
        "rust-os-machine-rot",
        Some("ABCDEF12-3456-7890-ABCD-EF1234567890"),
    );
    let other_fp = compute_fingerprint_from_raw("different-rust-hw", None);

    // 2026-12-20T12:00:00Z
    let now_utc: i64 = 1_797_768_000;
    let first_seen_utc = now_utc - 10 * 86_400;
    let high_water_utc = now_utc - 60;
    let old_trial_ids = vec!["SMP-TRIAL-001".to_string()];

    let old_anchor = AnchorState {
        first_seen_utc,
        high_water_utc,
        trial_burned: false,
        consumed_trial_ids: old_trial_ids.clone(),
        hmac: compute_anchor_hmac(
            &fp.station_fingerprint,
            &old_pk_hex,
            first_seen_utc,
            high_water_utc,
            false,
            &old_trial_ids,
        ),
    };
    let old_anchor_json = serde_json::to_string(&old_anchor).expect("serialize old anchor");

    let cfg = ProductLicenseConfig::from_hex(
        PRODUCT_CODE,
        DOMAIN_PREFIX,
        REQ_PREFIX,
        LIC_PREFIX,
        &new_pk_hex,
    )
    .expect("valid cfg");

    let issued_at = "2026-12-20T12:00:00Z";
    let trial_tok = sign_token(
        &new_sk,
        "SMP-TRIAL-NEW",
        "trial",
        &fp,
        issued_at,
        Some("2026-12-30T12:00:00Z"),
    );
    let sub_tok = sign_token(
        &new_sk,
        "SMP-SUB-001",
        "subscription",
        &fp,
        issued_at,
        Some("2027-01-20T12:00:00Z"),
    );
    let perp_tok = sign_token(&new_sk, "SMP-PERP-001", "perpetual", &fp, issued_at, None);
    let forged_sub_tok = sign_token(
        &old_sk,
        "SMP-SUB-FORGED",
        "subscription",
        &fp,
        issued_at,
        Some("2027-01-20T12:00:00Z"),
    );
    let wrong_hw_sub_tok = sign_token(
        &new_sk,
        "SMP-SUB-WRONGHW",
        "subscription",
        &other_fp,
        issued_at,
        Some("2027-01-20T12:00:00Z"),
    );

    // 1. Old-key / corrupt anchor + no license -> tampered
    let shared_1 = SharedAnchorStore::with_value(old_anchor_json.clone());
    let guard_1 = LicenseGuard::with_stores(
        cfg.clone(),
        vec![Box::new(shared_1.clone())],
        Some(fp.clone()),
    );
    let no_lic = guard_1.evaluate::<SampleEntitlements>(None, Some(now_utc), 0, false);
    assert!(!no_lic.valid);
    assert_eq!(no_lic.status, "tampered");
    assert!(no_lic.trial_burned);
    assert_eq!(shared_1.get().as_deref(), Some(old_anchor_json.as_str()));

    let shared_corrupt = SharedAnchorStore::with_value("{not-json".to_string());
    let guard_corrupt = LicenseGuard::with_stores(
        cfg.clone(),
        vec![Box::new(shared_corrupt)],
        Some(fp.clone()),
    );
    assert_eq!(
        guard_corrupt
            .evaluate::<SampleEntitlements>(None, Some(now_utc), 0, false)
            .status,
        "tampered"
    );

    // 2. Old-key anchor + valid signed trial -> STILL tampered
    let trial_res =
        guard_1.evaluate::<SampleEntitlements>(Some(&trial_tok), Some(now_utc), 0, true);
    assert!(!trial_res.valid);
    assert_eq!(trial_res.status, "tampered");
    assert!(trial_res.trial_burned);
    assert_eq!(shared_1.get().as_deref(), Some(old_anchor_json.as_str()));

    // 3. Old-key anchor + forged OR wrong-hardware subscription -> rejected, anchor untouched
    let forged_res =
        guard_1.evaluate::<SampleEntitlements>(Some(&forged_sub_tok), Some(now_utc), 0, true);
    assert!(!forged_res.valid);
    assert_eq!(forged_res.status, "invalid");
    assert!(forged_res.trial_burned);
    assert_eq!(shared_1.get().as_deref(), Some(old_anchor_json.as_str()));

    let wrong_hw_res =
        guard_1.evaluate::<SampleEntitlements>(Some(&wrong_hw_sub_tok), Some(now_utc), 0, true);
    assert!(!wrong_hw_res.valid);
    assert_eq!(wrong_hw_res.status, "hardware_mismatch");
    assert!(wrong_hw_res.trial_burned);
    assert_eq!(shared_1.get().as_deref(), Some(old_anchor_json.as_str()));

    // 4a. Old-key anchor + valid signed subscription -> heals with trial_burned = true
    let healed_sub =
        guard_1.evaluate::<SampleEntitlements>(Some(&sub_tok), Some(now_utc), 0, true);
    assert!(
        healed_sub.valid,
        "expected subscription recovery, got {} ({})",
        healed_sub.status, healed_sub.reason
    );
    assert_eq!(healed_sub.status, "active");
    assert!(healed_sub.trial_burned);
    assert_eq!(healed_sub.entitlements.unwrap().max_units, 16);

    let rewritten: AnchorState =
        serde_json::from_str(&shared_1.get().unwrap()).expect("valid rewritten anchor");
    assert!(verify_anchor_hmac(
        &rewritten,
        &fp.station_fingerprint,
        &new_pk_hex
    ));
    assert!(rewritten.trial_burned);

    // Removing paid license after recovery returns expired (NOT trial_unactivated)
    let after_removal = guard_1.evaluate::<SampleEntitlements>(None, Some(now_utc), 0, false);
    assert!(!after_removal.valid);
    assert_eq!(after_removal.status, "expired");
    assert!(after_removal.trial_burned);

    // 4b. Corrupt anchor + valid signed perpetual -> heals with trial_burned = true
    let shared_perp = SharedAnchorStore::with_value("{bad-anchor".to_string());
    let guard_perp = LicenseGuard::with_stores(
        cfg.clone(),
        vec![Box::new(shared_perp.clone())],
        Some(fp.clone()),
    );
    let healed_perp =
        guard_perp.evaluate::<SampleEntitlements>(Some(&perp_tok), Some(now_utc), 0, true);
    assert!(healed_perp.valid);
    assert_eq!(healed_perp.status, "active");
    assert!(healed_perp.trial_burned);
    let perp_anchor: AnchorState =
        serde_json::from_str(&shared_perp.get().unwrap()).expect("valid perp anchor");
    assert!(verify_anchor_hmac(
        &perp_anchor,
        &fp.station_fingerprint,
        &new_pk_hex
    ));
    assert!(perp_anchor.trial_burned);

    // 5. with_legacy_public_keys_hex migrates old-key anchor preserving state
    let shared_mig = SharedAnchorStore::with_value(old_anchor_json);
    let guard_mig = LicenseGuard::with_stores(
        cfg,
        vec![Box::new(shared_mig.clone())],
        Some(fp.clone()),
    )
    .with_legacy_public_keys_hex(vec![old_pk_hex.to_ascii_uppercase()]);
    let mig_res = guard_mig.evaluate::<SampleEntitlements>(None, Some(now_utc), 0, false);
    assert_eq!(mig_res.status, "trial_unactivated");
    assert_eq!(mig_res.days_remaining, 5);
    let mig_anchor: AnchorState =
        serde_json::from_str(&shared_mig.get().unwrap()).expect("valid migrated anchor");
    assert!(verify_anchor_hmac(
        &mig_anchor,
        &fp.station_fingerprint,
        &new_pk_hex
    ));
    assert_eq!(mig_anchor.first_seen_utc, first_seen_utc);
    assert_eq!(mig_anchor.high_water_utc, now_utc);
    assert!(!mig_anchor.trial_burned);
    assert_eq!(mig_anchor.consumed_trial_ids, old_trial_ids);
}

#[test]
fn subscription_grace_read_only_and_tamper_invariants() {
    let sk = SigningKey::from_bytes(&[33u8; 32]);
    let pk_hex = key_hex(&sk.verifying_key().to_bytes());
    let fp = compute_fingerprint_from_raw("rust-grace-os", Some("11223344-5566-7788-99AA-BBCCDDEEFF00"));

    // Verify ISO-8601 format/parse roundtrip
    let sample_ts = parse_iso8601_utc_secs("2027-07-01T12:00:00.000Z").unwrap();
    assert_eq!(format_iso8601_utc_secs(sample_ts), "2027-07-01T12:00:00.000Z");
    assert_eq!(format_iso8601_utc_secs(0), "1970-01-01T00:00:00.000Z");

    let issued_at = "2026-06-01T12:00:00.000Z";
    let expires_at = "2026-07-01T12:00:00.000Z";
    let exp_utc = parse_iso8601_utc_secs(expires_at).unwrap();
    let expected_grace_end = format_iso8601_utc_secs(exp_utc + 30 * 86_400);

    let sub_tok = sign_token(
        &sk,
        "SMP-SUB-GRACE",
        "subscription",
        &fp,
        issued_at,
        Some(expires_at),
    );

    let cfg = ProductLicenseConfig::from_hex(
        PRODUCT_CODE,
        DOMAIN_PREFIX,
        REQ_PREFIX,
        LIC_PREFIX,
        &pk_hex,
    )
    .expect("cfg")
    .with_subscription_grace_days(30)
    .with_post_grace_read_only(true);

    // 1. Corrupt anchor INSIDE grace window -> heals with trial_burned = true
    let shared_grace = SharedAnchorStore::with_value("{corrupt".to_string());
    let guard_grace = LicenseGuard::with_stores(
        cfg.clone(),
        vec![Box::new(shared_grace.clone())],
        Some(fp.clone()),
    );
    let ev_grace = guard_grace.evaluate::<SampleEntitlements>(
        Some(&sub_tok),
        Some(exp_utc + 5 * 86_400),
        0,
        false,
    );
    assert!(ev_grace.valid);
    assert_eq!(ev_grace.status, "grace_period");
    assert!(!ev_grace.read_only);
    assert_eq!(ev_grace.grace_ends_at.as_deref(), Some(expected_grace_end.as_str()));
    assert_eq!(ev_grace.grace_days_remaining, 25);
    assert!(ev_grace.trial_burned);
    assert_eq!(ev_grace.entitlements.unwrap().max_units, 16);

    // 2. Corrupt anchor PAST grace window -> MUST return tampered (never unlock expired_read_only)
    let shared_ro_tamper = SharedAnchorStore::with_value("{corrupt".to_string());
    let guard_ro_tamper = LicenseGuard::with_stores(
        cfg,
        vec![Box::new(shared_ro_tamper.clone())],
        Some(fp),
    );
    let ev_ro_tamper = guard_ro_tamper.evaluate::<SampleEntitlements>(
        Some(&sub_tok),
        Some(exp_utc + 31 * 86_400),
        0,
        false,
    );
    assert!(!ev_ro_tamper.valid);
    assert_eq!(ev_ro_tamper.status, "tampered");
    assert!(!ev_ro_tamper.read_only);
    assert!(ev_ro_tamper.entitlements.is_none());
    assert_eq!(shared_ro_tamper.get().as_deref(), Some("{corrupt"));
}
