use astrake_license_guard::{
    canonicalize_json, compute_anchor_hmac, compute_fingerprint_from_raw, LicenseGuard,
    MemoryAnchorStore, ProductLicenseConfig,
};
use serde::Deserialize;
use serde_json::Value;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SampleEntitlements {
    max_units: u32,
    tier: String,
}

#[test]
fn golden_vectors_match_typescript_byte_for_byte() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("fixtures/golden-vectors/vectors.json");
    let raw_text = std::fs::read_to_string(&root).expect("vectors.json readable");
    let vectors: Value = serde_json::from_str(&raw_text).expect("valid vectors.json");

    // 1. Canonical JSON parity
    let sample_in = &vectors["canonicalSample"]["input"];
    let expected_canon = vectors["canonicalSample"]["expectedCanonical"]
        .as_str()
        .unwrap();
    let actual_canon = canonicalize_json(sample_in).expect("canonicalize");
    assert_eq!(actual_canon, expected_canon);

    // 2. Hardware fingerprint parity
    let os_id = vectors["hardwareFingerprint"]["osId"].as_str().unwrap();
    let board_id = vectors["hardwareFingerprint"]["boardId"].as_str().unwrap();
    let fp = compute_fingerprint_from_raw(os_id, Some(board_id));
    assert_eq!(
        fp.os_id_hash,
        vectors["hardwareFingerprint"]["expectedOsIdHash"]
            .as_str()
            .unwrap()
    );
    assert_eq!(
        fp.board_hash.as_deref(),
        Some(
            vectors["hardwareFingerprint"]["expectedBoardHash"]
                .as_str()
                .unwrap()
        )
    );
    assert_eq!(
        fp.station_fingerprint,
        vectors["hardwareFingerprint"]["expectedStationFingerprint"]
            .as_str()
            .unwrap()
    );

    // 3. Anchor HMAC parity
    let ah = &vectors["anchorHmac"];
    let ids: Vec<String> = ah["consumedTrialIds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let hmac = compute_anchor_hmac(
        ah["stationFingerprint"].as_str().unwrap(),
        ah["publicKeyHex"].as_str().unwrap(),
        ah["firstSeenUtc"].as_i64().unwrap(),
        ah["highWaterUtc"].as_i64().unwrap(),
        ah["trialBurned"].as_bool().unwrap(),
        &ids,
    );
    assert_eq!(hmac, ah["expectedHmac"].as_str().unwrap());

    // 4. Signed compact token evaluation parity
    let sl = &vectors["signedLicense"];
    let cfg = ProductLicenseConfig::from_hex(
        sl["productCode"].as_str().unwrap(),
        sl["domainPrefix"].as_str().unwrap(),
        sl["requestPrefix"].as_str().unwrap(),
        sl["licensePrefix"].as_str().unwrap(),
        sl["publicKeyHex"].as_str().unwrap(),
    )
    .expect("valid config");

    let guard = LicenseGuard::with_stores(
        cfg,
        vec![Box::new(MemoryAnchorStore::default())],
        Some(fp),
    );
    let now_utc = sl["nowUtc"].as_i64().unwrap();
    let ev = guard.evaluate::<SampleEntitlements>(
        Some(sl["compactToken"].as_str().unwrap()),
        Some(now_utc),
        0,
        true,
    );
    assert!(ev.valid, "Expected valid license, got: {} ({})", ev.status, ev.reason);
    assert_eq!(ev.status, "active");
    let ents = ev.entitlements.unwrap();
    assert_eq!(ents.max_units, 42);
    assert_eq!(ents.tier, "PRO");

    // 5. Clock rollback detection
    let rolled_back = guard.evaluate::<SampleEntitlements>(
        Some(sl["compactToken"].as_str().unwrap()),
        Some(now_utc - 7200),
        0,
        false,
    );
    assert!(!rolled_back.valid);
    assert_eq!(rolled_back.status, "clock_tampered");
    assert!(rolled_back.clock_tampered);
}
