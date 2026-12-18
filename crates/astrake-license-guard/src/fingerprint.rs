use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

static CACHED_HW_FINGERPRINT: OnceLock<HardwareFingerprint> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareFingerprint {
    pub os_id_hash: String,
    pub board_hash: Option<String>,
    pub station_fingerprint: String,
}

pub fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{:02x}", byte);
    }
    hex
}

pub fn is_placeholder_hw_id(raw: &str) -> bool {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty() || norm.len() < 4 {
        return true;
    }
    if matches!(
        norm.as_str(),
        "00000000-0000-0000-0000-000000000000"
            | "ffffffff-ffff-ffff-ffff-ffffffffffff"
            | "to be filled by o.e.m."
            | "default string"
            | "not specified"
            | "system serial number"
            | "none"
            | "invalid"
            | "n/a"
            | "na"
    ) {
        return true;
    }
    let stripped: String = norm
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .collect();
    if stripped.is_empty() {
        return true;
    }
    let first = stripped.chars().next().unwrap_or('0');
    stripped.chars().all(|c| c == first)
}

pub fn compute_no_board_fingerprint(os_id_hash: &str) -> String {
    sha256_hex(format!("astrake-fp-v1:{}:none", os_id_hash.trim().to_ascii_lowercase()).as_bytes())
}

pub fn parse_smbios_type1_uuid(buf: &[u8]) -> Option<String> {
    if buf.len() < 12 {
        return None;
    }
    let major = buf[1];
    let minor = buf[2];
    let is_mixed_endian = major > 2 || (major == 2 && minor >= 6);

    let mut off = 8usize;
    while off + 4 <= buf.len() {
        let struct_type = buf[off];
        let len = buf[off + 1] as usize;
        if len < 4 {
            break;
        }
        if struct_type == 1 && len >= 24 && off + 24 <= buf.len() {
            let u = &buf[off + 8..off + 24];
            let uuid = if is_mixed_endian {
                format!(
                    "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                    u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
                )
            } else {
                format!(
                    "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                    u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
                )
            };
            return if is_placeholder_hw_id(&uuid) {
                None
            } else {
                Some(uuid)
            };
        }
        off = off.saturating_add(len);
        while off + 1 < buf.len() && !(buf[off] == 0 && buf[off + 1] == 0) {
            off += 1;
        }
        off += 2;
    }
    None
}

#[cfg(target_os = "windows")]
fn read_windows_smbios_uuid_native() -> Option<String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemFirmwareTable(
            firmware_table_provider_signature: u32,
            firmware_table_id: u32,
            p_firmware_table_buffer: *mut u8,
            buffer_size: u32,
        ) -> u32;
    }

    const RSMB: u32 = 0x5253_4D42;
    let size = unsafe { GetSystemFirmwareTable(RSMB, 0, std::ptr::null_mut(), 0) };
    if size < 12 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let written = unsafe { GetSystemFirmwareTable(RSMB, 0, buf.as_mut_ptr(), size) };
    if written < 12 || written > size {
        return None;
    }
    parse_smbios_type1_uuid(&buf[..written as usize])
}

pub fn compute_fingerprint_from_raw(os_id: &str, board_id: Option<&str>) -> HardwareFingerprint {
    let norm_os = os_id.trim().to_ascii_lowercase();
    let os_id_hash = sha256_hex(format!("astrake-fp-os-v1:{norm_os}").as_bytes());
    let board_hash = board_id
        .map(str::trim)
        .filter(|s| !is_placeholder_hw_id(s))
        .map(|b| sha256_hex(format!("astrake-fp-board-v1:{}", b.to_ascii_lowercase()).as_bytes()));
    let station_fingerprint = sha256_hex(
        format!(
            "astrake-fp-v1:{}:{}",
            os_id_hash,
            board_hash.as_deref().unwrap_or("none")
        )
        .as_bytes(),
    );
    HardwareFingerprint {
        os_id_hash,
        board_hash,
        station_fingerprint,
    }
}

#[cfg(target_os = "windows")]
fn collect_raw_hardware_ids() -> (String, Option<String>) {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let os_id = hklm
        .open_subkey("SOFTWARE\\Microsoft\\Cryptography")
        .and_then(|k| k.get_value::<String, _>("MachineGuid"))
        .unwrap_or_else(|_| {
            std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown-win-host".to_string())
        });

    let board_id = read_windows_smbios_uuid_native().or_else(|| {
        let mut cmd = std::process::Command::new("powershell");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID",
        ]);
        cmd.creation_flags(0x0800_0000);
        cmd.output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !is_placeholder_hw_id(s))
    });

    (os_id, board_id)
}

#[cfg(not(target_os = "windows"))]
fn collect_raw_hardware_ids() -> (String, Option<String>) {
    let os_id = std::fs::read_to_string("/etc/machine-id")
        .or_else(|_| std::fs::read_to_string("/var/lib/dbus/machine-id"))
        .unwrap_or_else(|_| {
            std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown-unix-host".to_string())
        });
    let board_id = std::fs::read_to_string("/sys/class/dmi/id/product_uuid")
        .or_else(|_| std::fs::read_to_string("/sys/class/dmi/id/board_serial"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !is_placeholder_hw_id(s));
    (os_id, board_id)
}

pub fn collect_hardware_fingerprint() -> HardwareFingerprint {
    CACHED_HW_FINGERPRINT
        .get_or_init(|| {
            let (os_id, board_id) = collect_raw_hardware_ids();
            compute_fingerprint_from_raw(&os_id, board_id.as_deref())
        })
        .clone()
}
