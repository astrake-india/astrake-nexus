pub mod canonical;
pub mod clock_guard;
pub mod fingerprint;
pub mod guard;

pub use canonical::{canonical_sort_value, canonicalize_json};
pub use clock_guard::{
    compute_anchor_hmac, sync_multi_anchors, sync_multi_anchors_with_legacy, verify_anchor_hmac,
    write_recovered_anchor, AnchorState, AnchorStore, FileAnchorStore, MemoryAnchorStore,
    OsAnchorStore, SyncAnchorResult,
};
pub use fingerprint::{
    collect_hardware_fingerprint, compute_fingerprint_from_raw, compute_no_board_fingerprint,
    is_placeholder_hw_id, parse_smbios_type1_uuid, sha256_hex, HardwareFingerprint,
};
pub use guard::{
    decode_license_input, format_iso8601_utc_secs, now_utc_secs, parse_iso8601_utc_secs,
    verify_signed_license_raw, LicenseEvaluation, LicenseGuard, LicensePayload,
    ProductLicenseConfig, SignedLicenseFile,
};
