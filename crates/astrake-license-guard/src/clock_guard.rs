use crate::fingerprint::{compute_no_board_fingerprint, sha256_hex, HardwareFingerprint};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AnchorState {
    pub first_seen_utc: i64,
    pub high_water_utc: i64,
    pub trial_burned: bool,
    pub consumed_trial_ids: Vec<String>,
    pub hmac: String,
}

pub trait AnchorStore: Send + Sync {
    fn read_anchors(&self) -> Vec<String>;
    fn write_anchor(&self, json_str: &str, state: &AnchorState);
}

pub fn compute_anchor_hmac(
    station_fingerprint: &str,
    pubkey_hex: &str,
    first_seen_utc: i64,
    high_water_utc: i64,
    trial_burned: bool,
    consumed_trial_ids: &[String],
) -> String {
    type HmacSha256 = Hmac<Sha256>;
    let key_material = sha256_hex(
        format!(
            "astrake-anchor-v1:{}:{}",
            station_fingerprint.to_ascii_lowercase(),
            pubkey_hex.to_ascii_lowercase()
        )
        .as_bytes(),
    );
    let mut ids: Vec<String> = consumed_trial_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    ids.sort();
    let msg = format!(
        "{}|{}|{}|{}",
        first_seen_utc,
        high_water_utc,
        if trial_burned { 1 } else { 0 },
        ids.join(",")
    );
    let mut mac = HmacSha256::new_from_slice(key_material.as_bytes()).expect("HMAC key valid");
    mac.update(msg.as_bytes());
    let out = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(64);
    for byte in out {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

pub fn verify_anchor_hmac(
    anchor: &AnchorState,
    station_fingerprint: &str,
    pubkey_hex: &str,
) -> bool {
    let expected = compute_anchor_hmac(
        station_fingerprint,
        pubkey_hex,
        anchor.first_seen_utc,
        anchor.high_water_utc,
        anchor.trial_burned,
        &anchor.consumed_trial_ids,
    );
    expected == anchor.hmac.to_ascii_lowercase()
}

pub struct FileAnchorStore {
    path: PathBuf,
}

impl FileAnchorStore {
    pub fn new<P: AsRef<Path>>(path: P) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }
}

impl AnchorStore for FileAnchorStore {
    fn read_anchors(&self) -> Vec<String> {
        fs::read_to_string(&self.path).into_iter().collect()
    }

    fn write_anchor(&self, json_str: &str, _state: &AnchorState) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = self.path.with_extension("tmp");
        if fs::write(&tmp, json_str).is_ok() {
            if fs::rename(&tmp, &self.path).is_err() {
                let _ = fs::remove_file(&tmp);
                let _ = fs::write(&self.path, json_str);
            }
        }
    }
}

#[derive(Default)]
pub struct MemoryAnchorStore {
    inner: std::sync::Mutex<Option<String>>,
}

impl MemoryAnchorStore {
    pub fn new(initial: Option<String>) -> Self {
        Self {
            inner: std::sync::Mutex::new(initial),
        }
    }

    pub fn current(&self) -> Option<String> {
        self.inner.lock().ok().and_then(|g| g.clone())
    }
}

impl AnchorStore for MemoryAnchorStore {
    fn read_anchors(&self) -> Vec<String> {
        self.current().into_iter().collect()
    }

    fn write_anchor(&self, json_str: &str, _state: &AnchorState) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = Some(json_str.to_string());
        }
    }
}

pub struct OsAnchorStore {
    product_code: String,
    file_paths: Vec<PathBuf>,
}

impl OsAnchorStore {
    pub fn new(product_code: &str) -> Self {
        let clean_upper: String = product_code
            .to_ascii_uppercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        let mut file_paths = Vec::new();
        #[cfg(target_os = "windows")]
        if let Ok(prog_data) = std::env::var("ProgramData") {
            let trimmed = prog_data.trim();
            if !trimmed.is_empty() {
                file_paths.push(
                    PathBuf::from(trimmed)
                        .join("Astrake")
                        .join(&clean_upper)
                        .join(".anchor"),
                );
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            if let Ok(home) = std::env::var("HOME") {
                file_paths.push(
                    PathBuf::from(home)
                        .join(".local/share")
                        .join(format!(".astrake-{product_code}-anchor")),
                );
            }
            file_paths.push(PathBuf::from(format!("/var/lib/astrake/{product_code}/.anchor")));
        }

        Self {
            product_code: clean_upper,
            file_paths,
        }
    }
}

impl AnchorStore for OsAnchorStore {
    fn read_anchors(&self) -> Vec<String> {
        let mut out = Vec::new();
        for p in &self.file_paths {
            if let Ok(s) = fs::read_to_string(p) {
                out.push(s);
            }
        }
        #[cfg(target_os = "windows")]
        {
            use winreg::enums::HKEY_CURRENT_USER;
            use winreg::RegKey;
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let sub = format!("Software\\Astrake\\{}", self.product_code);
            if let Ok(key) = hkcu.open_subkey(sub) {
                if let Ok(val) = key.get_value::<String, _>("LicenseAnchor") {
                    out.push(val);
                }
            }
        }
        out
    }

    fn write_anchor(&self, json_str: &str, _state: &AnchorState) {
        for p in &self.file_paths {
            if let Some(parent) = p.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(p, json_str);
        }
        #[cfg(target_os = "windows")]
        {
            use winreg::enums::HKEY_CURRENT_USER;
            use winreg::RegKey;
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let sub = format!("Software\\Astrake\\{}", self.product_code);
            if let Ok((key, _)) = hkcu.create_subkey(sub) {
                let _ = key.set_value("LicenseAnchor", &json_str);
            }
        }
    }
}

pub struct SyncAnchorResult {
    pub anchor: AnchorState,
    pub clock_tampered: bool,
    pub tampered_anchors: bool,
}

pub fn sync_multi_anchors(
    stores: &[Box<dyn AnchorStore>],
    now_utc: i64,
    fp: &HardwareFingerprint,
    pubkey_hex: &str,
    clock_tolerance_secs: i64,
    is_trial_context: bool,
    audit_floor_utc: i64,
    extra_consumed_trial_id: Option<&str>,
) -> SyncAnchorResult {
    sync_multi_anchors_with_legacy(
        stores,
        now_utc,
        fp,
        pubkey_hex,
        clock_tolerance_secs,
        is_trial_context,
        audit_floor_utc,
        extra_consumed_trial_id,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sync_multi_anchors_with_legacy(
    stores: &[Box<dyn AnchorStore>],
    now_utc: i64,
    fp: &HardwareFingerprint,
    pubkey_hex: &str,
    clock_tolerance_secs: i64,
    is_trial_context: bool,
    audit_floor_utc: i64,
    extra_consumed_trial_id: Option<&str>,
    legacy_pubkey_hexes: &[String],
) -> SyncAnchorResult {
    let mut raw_candidates = Vec::new();
    for store in stores {
        raw_candidates.extend(store.read_anchors());
    }

    let mut candidate_keys: Vec<String> = Vec::with_capacity(1 + legacy_pubkey_hexes.len());
    let active_lower = pubkey_hex.trim().to_ascii_lowercase();
    if !active_lower.is_empty() {
        candidate_keys.push(active_lower);
    }
    for k in legacy_pubkey_hexes {
        let lower = k.trim().to_ascii_lowercase();
        if !lower.is_empty() && !candidate_keys.contains(&lower) {
            candidate_keys.push(lower);
        }
    }

    let no_board_fp = fp
        .board_hash
        .as_ref()
        .map(|_| compute_no_board_fingerprint(&fp.os_id_hash));
    let mut valid: Vec<AnchorState> = Vec::new();
    let mut any_corrupt = false;

    for raw in raw_candidates {
        match serde_json::from_str::<AnchorState>(raw.trim()) {
            Ok(parsed) => {
                let ok = candidate_keys.iter().any(|key| {
                    verify_anchor_hmac(&parsed, &fp.station_fingerprint, key)
                        || no_board_fp
                            .as_deref()
                            .map(|nbf| verify_anchor_hmac(&parsed, nbf, key))
                            .unwrap_or(false)
                });
                if ok {
                    valid.push(parsed);
                } else {
                    any_corrupt = true;
                }
            }
            Err(_) => {
                any_corrupt = true;
            }
        }
    }

    let tampered_anchors = any_corrupt && valid.is_empty();
    let mut first_seen_utc = now_utc;
    let mut high_water_utc = now_utc.max(audit_floor_utc);
    let mut trial_burned = false;
    let mut id_set = BTreeSet::new();

    if !valid.is_empty() {
        first_seen_utc = valid.iter().map(|a| a.first_seen_utc).min().unwrap_or(now_utc);
        high_water_utc = valid
            .iter()
            .map(|a| a.high_water_utc)
            .max()
            .unwrap_or(now_utc)
            .max(audit_floor_utc);
        trial_burned = valid.iter().any(|a| a.trial_burned);
        for a in &valid {
            for id in &a.consumed_trial_ids {
                id_set.insert(id.clone());
            }
        }
    }
    if let Some(id) = extra_consumed_trial_id {
        id_set.insert(id.to_string());
    }

    let clock_tampered = now_utc < high_water_utc - clock_tolerance_secs;
    if clock_tampered && is_trial_context {
        trial_burned = true;
    }
    if now_utc > high_water_utc {
        high_water_utc = now_utc;
    }

    let consumed_trial_ids: Vec<String> = id_set.into_iter().collect();
    let hmac = compute_anchor_hmac(
        &fp.station_fingerprint,
        pubkey_hex,
        first_seen_utc,
        high_water_utc,
        trial_burned,
        &consumed_trial_ids,
    );
    let merged = AnchorState {
        first_seen_utc,
        high_water_utc,
        trial_burned,
        consumed_trial_ids,
        hmac,
    };

    if !tampered_anchors {
        if let Ok(json_str) = serde_json::to_string(&merged) {
            for store in stores {
                store.write_anchor(&json_str, &merged);
            }
        }
    }

    SyncAnchorResult {
        anchor: merged,
        clock_tampered,
        tampered_anchors,
    }
}

pub fn write_recovered_anchor(
    stores: &[Box<dyn AnchorStore>],
    now_utc: i64,
    issued_utc: i64,
    audit_floor_utc: i64,
    fp: &HardwareFingerprint,
    pubkey_hex: &str,
) -> AnchorState {
    let first_seen_utc = now_utc.min(issued_utc);
    let high_water_utc = now_utc.max(audit_floor_utc).max(issued_utc);
    let trial_burned = true;
    let consumed_trial_ids: Vec<String> = Vec::new();
    let hmac = compute_anchor_hmac(
        &fp.station_fingerprint,
        pubkey_hex,
        first_seen_utc,
        high_water_utc,
        trial_burned,
        &consumed_trial_ids,
    );
    let recovered = AnchorState {
        first_seen_utc,
        high_water_utc,
        trial_burned,
        consumed_trial_ids,
        hmac,
    };
    if let Ok(json_str) = serde_json::to_string(&recovered) {
        for store in stores {
            store.write_anchor(&json_str, &recovered);
        }
    }
    recovered
}
