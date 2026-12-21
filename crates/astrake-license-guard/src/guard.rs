use crate::canonical::canonicalize_json;
use crate::clock_guard::{
    sync_multi_anchors_with_legacy, write_recovered_anchor, AnchorStore, OsAnchorStore,
};
use crate::fingerprint::{
    collect_hardware_fingerprint, compute_no_board_fingerprint, HardwareFingerprint,
};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct ProductLicenseConfig {
    pub product_code: String,
    pub domain_prefix: String,
    pub request_prefix: String,
    pub license_prefix: String,
    pub public_key_bytes: [u8; 32],
    pub max_trial_days: i64,
    pub clock_tolerance_secs: i64,
    pub subscription_grace_days: i64,
    pub post_grace_read_only: bool,
}

impl ProductLicenseConfig {
    pub fn public_key_hex(&self) -> String {
        let mut hex = String::with_capacity(64);
        for byte in &self.public_key_bytes {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        hex
    }

    pub fn from_hex(
        product_code: impl Into<String>,
        domain_prefix: impl Into<String>,
        request_prefix: impl Into<String>,
        license_prefix: impl Into<String>,
        public_key_hex: &str,
    ) -> Result<Self, String> {
        let clean = public_key_hex.trim();
        if clean.len() != 64 {
            return Err("public_key_hex must be 64 hex chars".to_string());
        }
        let mut bytes = [0u8; 32];
        for i in 0..32 {
            bytes[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
                .map_err(|_| "Invalid hex byte in public_key_hex".to_string())?;
        }
        let mut dom = domain_prefix.into();
        if !dom.ends_with(':') {
            dom.push(':');
        }
        Ok(Self {
            product_code: product_code.into(),
            domain_prefix: dom,
            request_prefix: request_prefix.into(),
            license_prefix: license_prefix.into(),
            public_key_bytes: bytes,
            max_trial_days: 15,
            clock_tolerance_secs: 3600,
            subscription_grace_days: 0,
            post_grace_read_only: false,
        })
    }

    pub fn with_subscription_grace_days(mut self, days: i64) -> Self {
        self.subscription_grace_days = days.clamp(0, 90);
        self
    }

    pub fn with_post_grace_read_only(mut self, read_only: bool) -> Self {
        self.post_grace_read_only = read_only;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicensePayload<T = Value> {
    pub product_code: String,
    pub license_id: String,
    pub license_type: String,
    pub customer_name: String,
    pub org_hash: String,
    pub station_fingerprint: String,
    pub os_id_hash: String,
    pub board_hash: Option<String>,
    pub issued_at: String,
    pub not_before: String,
    pub expires_at: Option<String>,
    pub min_app_version: String,
    pub entitlements: T,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedLicenseFile<T = Value> {
    pub format_version: u32,
    pub product_code: String,
    pub payload: LicensePayload<T>,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseEvaluation<T = Value> {
    pub valid: bool,
    pub status: String,
    pub product_code: String,
    pub license_type: Option<String>,
    pub license_id: Option<String>,
    pub customer_name: Option<String>,
    pub entitlements: Option<T>,
    pub expires_at: Option<String>,
    pub trial_ends_at: Option<String>,
    pub days_remaining: i64,
    pub read_only: bool,
    pub grace_ends_at: Option<String>,
    pub grace_days_remaining: i64,
    pub clock_tampered: bool,
    pub trial_burned: bool,
    pub station_fingerprint: String,
    pub reason: String,
}

/// Parses ISO-8601 UTC timestamps (`YYYY-MM-DDTHH:MM:SS[.sss]Z` or `+00:00`) into Unix seconds.
pub fn parse_iso8601_utc_secs(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let stripped = s
        .strip_suffix('Z')
        .or_else(|| s.strip_suffix("+00:00"))
        .unwrap_or(s);
    let (date_part, time_part) = stripped.split_once('T')?;
    let d_parts: Vec<&str> = date_part.split('-').collect();
    if d_parts.len() != 3 {
        return None;
    }
    let year: i64 = d_parts[0].parse().ok()?;
    let month: i64 = d_parts[1].parse().ok()?;
    let day: i64 = d_parts[2].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let time_no_frac = time_part.split('.').next()?;
    let t_parts: Vec<&str> = time_no_frac.split(':').collect();
    if t_parts.len() != 3 {
        return None;
    }
    let hour: i64 = t_parts[0].parse().ok()?;
    let min: i64 = t_parts[1].parse().ok()?;
    let sec: i64 = t_parts[2].parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=59).contains(&sec) {
        return None;
    }

    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_adj = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;

    Some(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

/// Formats Unix seconds into an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.000Z`).
pub fn format_iso8601_utc_secs(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.000Z")
}

pub fn decode_license_input<T: DeserializeOwned>(
    license_prefix: &str,
    raw: &str,
) -> Result<SignedLicenseFile<T>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Empty license input".to_string());
    }
    let prefix_dot = format!("{license_prefix}.");
    let json_text = if trimmed.starts_with('{') {
        trimmed.to_string()
    } else if let Some(b64) = trimmed.strip_prefix(&prefix_dot) {
        let decoded = B64_URL
            .decode(b64.trim())
            .map_err(|e| format!("Invalid {license_prefix} base64url encoding: {e}"))?;
        String::from_utf8(decoded).map_err(|e| format!("Invalid UTF-8 license payload: {e}"))?
    } else {
        return Err(format!(
            "Invalid license prefix; expected \"{prefix_dot}\" or JSON"
        ));
    };

    serde_json::from_str::<SignedLicenseFile<T>>(&json_text)
        .map_err(|e| format!("Invalid license JSON: {e}"))
}

pub fn verify_signed_license_raw(
    config: &ProductLicenseConfig,
    raw_payload_value: &Value,
    signature_b64: &str,
) -> Result<(), String> {
    if config.public_key_bytes == [0u8; 32] {
        return Err("Public key is uninitialized (all zeros)".to_string());
    }
    let verifying_key = VerifyingKey::from_bytes(&config.public_key_bytes)
        .map_err(|e| format!("Invalid Ed25519 verifying key: {e}"))?;
    let sig_bytes = B64_STD
        .decode(signature_b64.trim())
        .map_err(|e| format!("Invalid base64 signature: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Signature must be 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);
    let canonical = canonicalize_json(raw_payload_value)?;
    let msg = format!("{}{}", config.domain_prefix, canonical);
    verifying_key
        .verify(msg.as_bytes(), &signature)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

pub fn now_utc_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub struct LicenseGuard {
    pub config: ProductLicenseConfig,
    stores: Vec<Box<dyn AnchorStore>>,
    fingerprint_override: Option<HardwareFingerprint>,
    legacy_public_keys_hex: Vec<String>,
}

impl LicenseGuard {
    pub fn new(config: ProductLicenseConfig) -> Self {
        let os_store = Box::new(OsAnchorStore::new(&config.product_code));
        Self {
            config,
            stores: vec![os_store],
            fingerprint_override: None,
            legacy_public_keys_hex: Vec::new(),
        }
    }

    pub fn with_stores(
        config: ProductLicenseConfig,
        stores: Vec<Box<dyn AnchorStore>>,
        fingerprint_override: Option<HardwareFingerprint>,
    ) -> Self {
        Self {
            config,
            stores,
            fingerprint_override,
            legacy_public_keys_hex: Vec::new(),
        }
    }

    pub fn with_legacy_public_keys_hex(mut self, keys: Vec<String>) -> Self {
        let mut normalized = Vec::new();
        for k in keys {
            let clean = k.trim().to_ascii_lowercase();
            if clean.len() == 64
                && clean.bytes().all(|b| b.is_ascii_hexdigit())
                && !normalized.contains(&clean)
            {
                normalized.push(clean);
            }
        }
        self.legacy_public_keys_hex = normalized;
        self
    }

    pub fn hardware_fingerprint(&self) -> HardwareFingerprint {
        self.fingerprint_override
            .clone()
            .unwrap_or_else(collect_hardware_fingerprint)
    }

    pub fn evaluate<T: DeserializeOwned + Clone>(
        &self,
        raw_license: Option<&str>,
        now_utc_override: Option<i64>,
        audit_floor_utc: i64,
        is_import_check: bool,
    ) -> LicenseEvaluation<T> {
        let fp = self.hardware_fingerprint();
        let now_utc = now_utc_override.unwrap_or_else(now_utc_secs);
        let pubkey_hex = self.config.public_key_hex();
        let trimmed = raw_license.map(str::trim).unwrap_or("");

        if trimmed.is_empty() {
            let sync = sync_multi_anchors_with_legacy(
                &self.stores,
                now_utc,
                &fp,
                &pubkey_hex,
                self.config.clock_tolerance_secs,
                true,
                audit_floor_utc,
                None,
                &self.legacy_public_keys_hex,
            );
            let trial_ends = sync.anchor.first_seen_utc + self.config.max_trial_days * 86_400;
            if sync.tampered_anchors {
                return LicenseEvaluation {
                    valid: false,
                    status: "tampered".to_string(),
                    product_code: self.config.product_code.clone(),
                    license_type: None,
                    license_id: None,
                    customer_name: None,
                    entitlements: None,
                    expires_at: None,
                    trial_ends_at: None,
                    days_remaining: 0,
                    read_only: false,
                    grace_ends_at: None,
                    grace_days_remaining: 0,
                    clock_tampered: false,
                    trial_burned: true,
                    station_fingerprint: fp.station_fingerprint,
                    reason: "License anti-tamper anchor verification failed".to_string(),
                };
            }
            if sync.clock_tampered || sync.anchor.trial_burned || now_utc > trial_ends {
                return LicenseEvaluation {
                    valid: false,
                    status: if sync.clock_tampered {
                        "clock_tampered".to_string()
                    } else {
                        "expired".to_string()
                    },
                    product_code: self.config.product_code.clone(),
                    license_type: Some("trial".to_string()),
                    license_id: None,
                    customer_name: None,
                    entitlements: None,
                    expires_at: None,
                    trial_ends_at: None,
                    days_remaining: 0,
                    read_only: false,
                    grace_ends_at: None,
                    grace_days_remaining: 0,
                    clock_tampered: sync.clock_tampered,
                    trial_burned: true,
                    station_fingerprint: fp.station_fingerprint,
                    reason: if sync.clock_tampered {
                        "System clock rollback detected — trial permanently locked".to_string()
                    } else {
                        format!(
                            "{}-day default trial expired",
                            self.config.max_trial_days
                        )
                    },
                };
            }
            let days_rem = ((trial_ends - now_utc + 86_399) / 86_400).max(0);
            return LicenseEvaluation {
                valid: false,
                status: "trial_unactivated".to_string(),
                product_code: self.config.product_code.clone(),
                license_type: Some("trial".to_string()),
                license_id: None,
                customer_name: None,
                entitlements: None,
                expires_at: None,
                trial_ends_at: None,
                days_remaining: days_rem,
                read_only: false,
                grace_ends_at: None,
                grace_days_remaining: 0,
                clock_tampered: false,
                trial_burned: false,
                station_fingerprint: fp.station_fingerprint,
                reason: format!("Default trial active ({days_rem}d left) — unactivated"),
            };
        }

        let signed_val: SignedLicenseFile<Value> =
            match decode_license_input(&self.config.license_prefix, trimmed) {
                Ok(v) => v,
                Err(reason) => {
                    return LicenseEvaluation {
                        valid: false,
                        status: "invalid".to_string(),
                        product_code: self.config.product_code.clone(),
                        license_type: None,
                        license_id: None,
                        customer_name: None,
                        entitlements: None,
                        expires_at: None,
                        trial_ends_at: None,
                        days_remaining: 0,
                        read_only: false,
                        grace_ends_at: None,
                        grace_days_remaining: 0,
                        clock_tampered: false,
                        trial_burned: false,
                        station_fingerprint: fp.station_fingerprint,
                        reason,
                    };
                }
            };

        let is_trial = signed_val.payload.license_type == "trial";
        let is_paid_license = matches!(
            signed_val.payload.license_type.as_str(),
            "subscription" | "perpetual"
        );
        let sync = sync_multi_anchors_with_legacy(
            &self.stores,
            now_utc,
            &fp,
            &pubkey_hex,
            self.config.clock_tolerance_secs,
            is_trial,
            audit_floor_utc,
            None,
            &self.legacy_public_keys_hex,
        );
        if sync.tampered_anchors && (is_trial || !is_paid_license) {
            return LicenseEvaluation {
                valid: false,
                status: "tampered".to_string(),
                product_code: self.config.product_code.clone(),
                license_type: Some(signed_val.payload.license_type),
                license_id: Some(signed_val.payload.license_id),
                customer_name: Some(signed_val.payload.customer_name),
                entitlements: None,
                expires_at: signed_val.payload.expires_at,
                trial_ends_at: None,
                days_remaining: 0,
                read_only: false,
                grace_ends_at: None,
                grace_days_remaining: 0,
                clock_tampered: false,
                trial_burned: true,
                station_fingerprint: fp.station_fingerprint,
                reason: "License anti-tamper anchor verification failed".to_string(),
            };
        }
        let recovering_from_tamper = sync.tampered_anchors && is_paid_license;
        let effective_trial_burned = sync.anchor.trial_burned || recovering_from_tamper;

        let p = &signed_val.payload;
        let fail = |status: &str, reason: String, trial_burned: bool| LicenseEvaluation {
            valid: false,
            status: status.to_string(),
            product_code: self.config.product_code.clone(),
            license_type: Some(p.license_type.clone()),
            license_id: Some(p.license_id.clone()),
            customer_name: Some(p.customer_name.clone()),
            entitlements: None,
            expires_at: p.expires_at.clone(),
            trial_ends_at: None,
            days_remaining: 0,
            read_only: false,
            grace_ends_at: None,
            grace_days_remaining: 0,
            clock_tampered: sync.clock_tampered,
            trial_burned,
            station_fingerprint: fp.station_fingerprint.clone(),
            reason,
        };

        if p.product_code != self.config.product_code {
            return fail(
                "invalid",
                format!(
                    "License productCode \"{}\" does not match \"{}\"",
                    p.product_code, self.config.product_code
                ),
                effective_trial_burned,
            );
        }

        let raw_payload_val = match serde_json::to_value(p) {
            Ok(v) => v,
            Err(e) => {
                return fail(
                    "invalid",
                    format!("Failed serializing payload: {e}"),
                    effective_trial_burned,
                )
            }
        };

        if let Err(err) = verify_signed_license_raw(&self.config, &raw_payload_val, &signed_val.signature) {
            return fail("invalid", err, effective_trial_burned);
        }

        let typed_entitlements: T = match serde_json::from_value(p.entitlements.clone()) {
            Ok(e) => e,
            Err(err) => {
                return fail(
                    "invalid",
                    format!("Invalid entitlements structure: {err}"),
                    effective_trial_burned,
                )
            }
        };

        let no_board_fp = compute_no_board_fingerprint(&fp.os_id_hash);
        let exact_fp = p.station_fingerprint.eq_ignore_ascii_case(&fp.station_fingerprint)
            && p.os_id_hash.eq_ignore_ascii_case(&fp.os_id_hash)
            && match (&p.board_hash, &fp.board_hash) {
                (None, None) => true,
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            };
        let no_board_match = p.board_hash.is_none()
            && p.os_id_hash.eq_ignore_ascii_case(&fp.os_id_hash)
            && p.station_fingerprint.eq_ignore_ascii_case(&no_board_fp);
        if !exact_fp && !no_board_match {
            return fail(
                "hardware_mismatch",
                "License is bound to a different hardware fingerprint".to_string(),
                effective_trial_burned,
            );
        }

        if sync.clock_tampered {
            return fail(
                "clock_tampered",
                "System clock rollback detected — restore system clock".to_string(),
                effective_trial_burned,
            );
        }

        let issued_utc = match parse_iso8601_utc_secs(&p.issued_at) {
            Some(v) => v,
            None => return fail("invalid", "Invalid issuedAt".to_string(), effective_trial_burned),
        };
        let not_before_utc = match parse_iso8601_utc_secs(&p.not_before) {
            Some(v) => v,
            None => return fail("invalid", "Invalid notBefore".to_string(), effective_trial_burned),
        };
        if now_utc < not_before_utc - self.config.clock_tolerance_secs {
            return fail(
                "clock_tampered",
                "System clock is earlier than license notBefore window".to_string(),
                effective_trial_burned,
            );
        }

        match p.license_type.as_str() {
            "trial" => {
                if sync.anchor.trial_burned {
                    return fail("expired", "Trial expired or burned".to_string(), true);
                }
                if is_import_check && sync.anchor.consumed_trial_ids.contains(&p.license_id) {
                    return fail(
                        "invalid",
                        "Trial license already consumed on this hardware".to_string(),
                        sync.anchor.trial_burned,
                    );
                }
                let exp_utc = match p.expires_at.as_deref().and_then(parse_iso8601_utc_secs) {
                    Some(v) => v,
                    None => {
                        return fail(
                            "invalid",
                            "Trial license requires expiresAt".to_string(),
                            sync.anchor.trial_burned,
                        )
                    }
                };
                if exp_utc - issued_utc > self.config.max_trial_days * 86_400 + 60 {
                    return fail(
                        "invalid",
                        "Trial duration exceeds maximum".to_string(),
                        sync.anchor.trial_burned,
                    );
                }
                let effective_exp =
                    exp_utc.min(sync.anchor.first_seen_utc + self.config.max_trial_days * 86_400);
                if now_utc > effective_exp {
                    return fail("expired", "Trial expired".to_string(), true);
                }
                let days_rem = ((effective_exp - now_utc + 86_399) / 86_400).max(0);
                LicenseEvaluation {
                    valid: true,
                    status: "trial_active".to_string(),
                    product_code: self.config.product_code.clone(),
                    license_type: Some("trial".to_string()),
                    license_id: Some(p.license_id.clone()),
                    customer_name: Some(p.customer_name.clone()),
                    entitlements: Some(typed_entitlements),
                    expires_at: p.expires_at.clone(),
                    trial_ends_at: p.expires_at.clone(),
                    days_remaining: days_rem,
                    read_only: false,
                    grace_ends_at: None,
                    grace_days_remaining: 0,
                    clock_tampered: false,
                    trial_burned: false,
                    station_fingerprint: fp.station_fingerprint,
                    reason: format!("Trial license active ({days_rem}d remaining)"),
                }
            }
            "subscription" => {
                let exp_utc = match p.expires_at.as_deref().and_then(parse_iso8601_utc_secs) {
                    Some(v) => v,
                    None => {
                        return fail(
                            "invalid",
                            "Subscription requires expiresAt".to_string(),
                            effective_trial_burned,
                        )
                    }
                };
                let grace_days = self.config.subscription_grace_days.clamp(0, 90);
                let grace_secs = grace_days * 86_400;
                let grace_ends_utc = exp_utc + grace_secs;
                let grace_ends_iso = if grace_secs > 0 {
                    Some(format_iso8601_utc_secs(grace_ends_utc))
                } else {
                    None
                };

                if now_utc <= exp_utc {
                    if recovering_from_tamper {
                        write_recovered_anchor(
                            &self.stores,
                            now_utc,
                            issued_utc,
                            audit_floor_utc,
                            &fp,
                            &pubkey_hex,
                        );
                    }
                    let days_rem = ((exp_utc - now_utc + 86_399) / 86_400).max(0);
                    return LicenseEvaluation {
                        valid: true,
                        status: "active".to_string(),
                        product_code: self.config.product_code.clone(),
                        license_type: Some("subscription".to_string()),
                        license_id: Some(p.license_id.clone()),
                        customer_name: Some(p.customer_name.clone()),
                        entitlements: Some(typed_entitlements),
                        expires_at: p.expires_at.clone(),
                        trial_ends_at: None,
                        days_remaining: days_rem,
                        read_only: false,
                        grace_ends_at: grace_ends_iso,
                        grace_days_remaining: grace_days,
                        clock_tampered: false,
                        trial_burned: effective_trial_burned,
                        station_fingerprint: fp.station_fingerprint,
                        reason: format!("Subscription active ({days_rem}d remaining)"),
                    };
                }

                if grace_secs > 0 && now_utc <= grace_ends_utc {
                    if recovering_from_tamper {
                        write_recovered_anchor(
                            &self.stores,
                            now_utc,
                            issued_utc,
                            audit_floor_utc,
                            &fp,
                            &pubkey_hex,
                        );
                    }
                    let grace_rem = ((grace_ends_utc - now_utc + 86_399) / 86_400).max(1);
                    return LicenseEvaluation {
                        valid: true,
                        status: "grace_period".to_string(),
                        product_code: self.config.product_code.clone(),
                        license_type: Some("subscription".to_string()),
                        license_id: Some(p.license_id.clone()),
                        customer_name: Some(p.customer_name.clone()),
                        entitlements: Some(typed_entitlements),
                        expires_at: p.expires_at.clone(),
                        trial_ends_at: None,
                        days_remaining: 0,
                        read_only: false,
                        grace_ends_at: grace_ends_iso,
                        grace_days_remaining: grace_rem,
                        clock_tampered: false,
                        trial_burned: effective_trial_burned,
                        station_fingerprint: fp.station_fingerprint,
                        reason: format!("Subscription in grace period ({grace_rem}d remaining)"),
                    };
                }

                if self.config.post_grace_read_only {
                    if recovering_from_tamper {
                        return fail(
                            "tampered",
                            "License anti-tamper anchor verification failed".to_string(),
                            true,
                        );
                    }
                    return LicenseEvaluation {
                        valid: false,
                        status: "expired_read_only".to_string(),
                        product_code: self.config.product_code.clone(),
                        license_type: Some("subscription".to_string()),
                        license_id: Some(p.license_id.clone()),
                        customer_name: Some(p.customer_name.clone()),
                        entitlements: Some(typed_entitlements),
                        expires_at: p.expires_at.clone(),
                        trial_ends_at: None,
                        days_remaining: 0,
                        read_only: true,
                        grace_ends_at: grace_ends_iso.or_else(|| p.expires_at.clone()),
                        grace_days_remaining: 0,
                        clock_tampered: false,
                        trial_burned: effective_trial_burned,
                        station_fingerprint: fp.station_fingerprint,
                        reason: "Subscription license and grace period expired (read-only mode)"
                            .to_string(),
                    };
                }

                LicenseEvaluation {
                    valid: false,
                    status: "expired".to_string(),
                    product_code: self.config.product_code.clone(),
                    license_type: Some("subscription".to_string()),
                    license_id: Some(p.license_id.clone()),
                    customer_name: Some(p.customer_name.clone()),
                    entitlements: None,
                    expires_at: p.expires_at.clone(),
                    trial_ends_at: None,
                    days_remaining: 0,
                    read_only: false,
                    grace_ends_at: grace_ends_iso,
                    grace_days_remaining: 0,
                    clock_tampered: false,
                    trial_burned: effective_trial_burned,
                    station_fingerprint: fp.station_fingerprint,
                    reason: if grace_secs > 0 {
                        "Subscription license and grace period expired".to_string()
                    } else {
                        "Subscription license expired (zero grace period)".to_string()
                    },
                }
            }
            "perpetual" => {
                if p.expires_at.is_some() {
                    return fail(
                        "invalid",
                        "Perpetual license must have null expiresAt".to_string(),
                        effective_trial_burned,
                    );
                }
                if recovering_from_tamper {
                    write_recovered_anchor(
                        &self.stores,
                        now_utc,
                        issued_utc,
                        audit_floor_utc,
                        &fp,
                        &pubkey_hex,
                    );
                }
                LicenseEvaluation {
                    valid: true,
                    status: "active".to_string(),
                    product_code: self.config.product_code.clone(),
                    license_type: Some("perpetual".to_string()),
                    license_id: Some(p.license_id.clone()),
                    customer_name: Some(p.customer_name.clone()),
                    entitlements: Some(typed_entitlements),
                    expires_at: None,
                    trial_ends_at: None,
                    days_remaining: 36500,
                    read_only: false,
                    grace_ends_at: None,
                    grace_days_remaining: 0,
                    clock_tampered: false,
                    trial_burned: effective_trial_burned,
                    station_fingerprint: fp.station_fingerprint,
                    reason: "Perpetual license active".to_string(),
                }
            }
            other => fail(
                "invalid",
                format!("Unknown licenseType \"{other}\""),
                effective_trial_burned,
            ),
        }
    }
}
