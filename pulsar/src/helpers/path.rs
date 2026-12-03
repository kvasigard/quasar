//! Path translation utilities for Windows NT-to-Win32 path normalization.

use std::collections::HashMap;
use std::io;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};

/// Cached mapping of lowercased NT device prefixes (e.g. `\device\harddiskvolume3`)
/// to DOS drive letters (e.g. `C:`).
///
/// Note: Initialized lazily once on first use. Volumes mounted after startup will not
/// appear until refreshed; swap `OnceLock` for a `LazyLock<RwLock<...>>` if hot-plug
/// refresh is needed in the future.
static DOS_DEVICE_MAP: OnceLock<HashMap<String, String>> = OnceLock::new();

/// Cached `%SystemRoot%` directory (e.g. `C:\Windows`).
static SYSTEM_ROOT: OnceLock<String> = OnceLock::new();

/// Normalizes an NT kernel or extended-length Windows path into a standard Win32 path
/// using the host's cached DOS device mapping.
///
/// # Arguments
/// * `path` - The raw NT, extended-length, or Win32 path string from ETW or kernel telemetry.
///
/// # Returns
/// An owned `String` containing the normalized Win32 path (or the original path if no
/// known prefix matched).
pub fn normalize_nt_device_path(path: &str) -> String {
    let device_map = DOS_DEVICE_MAP.get_or_init(build_dos_device_map);
    let system_root = SYSTEM_ROOT.get_or_init(|| {
        std::env::var("SystemRoot").unwrap_or_else(|_| String::from(r"C:\Windows"))
    });

    normalize_path_with_map(path, device_map, system_root)
}

/// Normalizes a Windows path deterministically using an explicit NT device map and `system_root`.
///
/// Handles `\??\UNC\`, `\\?\UNC\`, `\??\`, `\\?\`, `\SystemRoot\`, and `\Device\...` prefixes
/// case-insensitively while preserving the original casing of the remaining path suffix.
///
/// # Arguments
/// * `path` - The input path to normalize.
/// * `device_map` - Map of lowercased NT device prefixes (e.g. `\device\harddiskvolume3`) to DOS drives (e.g. `C:`).
/// * `system_root` - Target directory used to expand `\SystemRoot\` (e.g. `C:\Windows`).
///
/// # Returns
/// The normalized Win32 path as an owned `String`.
pub fn normalize_path_with_map(
    path: &str,
    device_map: &HashMap<String, String>,
    system_root: &str,
) -> String {
    if path.is_empty() {
        return String::new();
    }

    // Handle extended/NT UNC prefixes: `\\?\UNC\server\share` or `\??\UNC\server\share` -> `\\server\share`.
    if let Some(prefix) = path.get(..8)
        && (prefix.eq_ignore_ascii_case(r"\\?\unc\") || prefix.eq_ignore_ascii_case(r"\??\unc\"))
    {
        return format!(r"\\{}", &path[8..]);
    }

    // Strip non-UNC extended/NT namespace prefixes (`\\?\` or `\??\`).
    let path = match path.get(..4) {
        Some(r"\\?\") | Some(r"\??\") => &path[4..],
        _ => path,
    };

    // Expand `\SystemRoot\` (or bare `\SystemRoot`).
    let root = system_root.trim_end_matches('\\');
    if let Some(prefix) = path.get(..12)
        && prefix.eq_ignore_ascii_case(r"\systemroot\")
    {
        return format!(r"{root}\{}", &path[12..]);
    }
    if path.eq_ignore_ascii_case(r"\systemroot") {
        return root.to_string();
    }

    // Match NT device prefixes (e.g. `\Device\HarddiskVolume3`) only on a path boundary.
    if path.starts_with('\\') {
        for (device_prefix, drive) in device_map {
            if let Some(head) = path.get(..device_prefix.len())
                && head.eq_ignore_ascii_case(device_prefix)
                && matches!(path.as_bytes().get(device_prefix.len()), None | Some(b'\\'))
            {
                return format!("{drive}{}", &path[device_prefix.len()..]);
            }
        }
    }

    path.to_string()
}

/// Builds a map of lowercased NT device paths (e.g. `\device\harddiskvolume3`)
/// to their DOS drive letters (e.g. `C:`) by querying all active logical drives.
fn build_dos_device_map() -> HashMap<String, String> {
    let mut map = HashMap::new();

    // SAFETY: `GetLogicalDrives` takes no pointers and returns a 26-bit mask
    // where bit 0 = A:, ..., bit 25 = Z: (0 on failure).
    let drive_mask = unsafe { GetLogicalDrives() };
    if drive_mask == 0 {
        log::warn!("GetLogicalDrives failed: {}", io::Error::last_os_error());
        return map;
    }

    let mut buf = vec![0u16; 512];

    for i in 0..26u8 {
        if (drive_mask & (1 << i)) == 0 {
            continue;
        }

        let letter = (b'A' + i) as char;
        let drive_wide: [u16; 3] = [letter as u16, b':' as u16, 0];

        if let Some(nt_device) = query_single_dos_device(&drive_wide, &mut buf) {
            map.insert(nt_device.to_ascii_lowercase(), format!("{letter}:"));
        }
    }

    map
}

/// Queries the primary NT device target for a single null-terminated UTF-16 DOS drive (e.g. `C:\0`),
/// growing `buf` if Windows returns `ERROR_INSUFFICIENT_BUFFER`.
fn query_single_dos_device(drive_wide: &[u16; 3], buf: &mut Vec<u16>) -> Option<String> {
    const MAX_BUF_LEN: usize = 65_536;

    loop {
        // SAFETY: `drive_wide` is null-terminated and `buf` is valid for `buf.len()` `u16` elements.
        let len =
            unsafe { QueryDosDeviceW(drive_wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };

        if len > 0 {
            let written = &buf[..(len as usize).min(buf.len())];
            return written
                .split(|&c| c == 0)
                .next()
                .filter(|s| !s.is_empty())
                .map(String::from_utf16_lossy);
        }

        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32) && buf.len() < MAX_BUF_LEN {
            buf.resize((buf.len() * 2).min(MAX_BUF_LEN), 0);
            continue;
        }

        log::debug!("QueryDosDeviceW skipped drive: {err}");
        return None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies case-insensitive NT device translation, suffix casing preservation,
    /// and strict path-boundary matching (`HarddiskVolume1` vs `HarddiskVolume10`).
    #[test]
    fn test_normalize_nt_device_paths_and_prefix_boundaries() {
        let map = HashMap::from([
            (String::from(r"\device\harddiskvolume1"), String::from("C:")),
            (
                String::from(r"\device\harddiskvolume10"),
                String::from("D:"),
            ),
        ]);

        assert_eq!(
            normalize_path_with_map(
                r"\Device\HarddiskVolume1\Windows\System32\kernel32.dll",
                &map,
                r"C:\Windows",
            ),
            r"C:\Windows\System32\kernel32.dll"
        );
        assert_eq!(
            normalize_path_with_map(
                r"\device\harddiskvolume10\Tools\Payload.dll",
                &map,
                r"C:\Windows",
            ),
            r"D:\Tools\Payload.dll"
        );

        let only_vol1 =
            HashMap::from([(String::from(r"\device\harddiskvolume1"), String::from("C:"))]);
        assert_eq!(
            normalize_path_with_map(
                r"\Device\HarddiskVolume10\Tools\Payload.dll",
                &only_vol1,
                r"C:\Windows",
            ),
            r"\Device\HarddiskVolume10\Tools\Payload.dll"
        );
    }

    /// Verifies `\SystemRoot\`, `\??\`, `\\?\`, UNC prefix stripping, and passthrough behavior.
    #[test]
    fn test_normalize_system_root_and_win32_prefixes() {
        let empty = HashMap::new();

        assert_eq!(
            normalize_path_with_map(r"\SystemRoot\System32\ntdll.dll", &empty, r"C:\Windows\"),
            r"C:\Windows\System32\ntdll.dll"
        );
        assert_eq!(
            normalize_path_with_map(r"\??\C:\Windows\System32\cmd.exe", &empty, r"C:\Windows"),
            r"C:\Windows\System32\cmd.exe"
        );
        assert_eq!(
            normalize_path_with_map(r"\\?\C:\Windows\explorer.exe", &empty, r"C:\Windows"),
            r"C:\Windows\explorer.exe"
        );
        assert_eq!(
            normalize_path_with_map(r"\\?\UNC\server\share\evil.dll", &empty, r"C:\Windows"),
            r"\\server\share\evil.dll"
        );
        assert_eq!(
            normalize_path_with_map(r"\Device\Mup\server\share\file.dll", &empty, r"C:\Windows"),
            r"\Device\Mup\server\share\file.dll"
        );
        assert_eq!(normalize_path_with_map("", &empty, r"C:\Windows"), "");
    }

    /// Validates live `QueryDosDeviceW` resolution against the host's `SystemDrive` and `SystemRoot`.
    #[test]
    fn test_live_normalize_nt_device_path() {
        let ntdll = normalize_nt_device_path(r"\SystemRoot\System32\ntdll.dll");
        assert!(ntdll.to_ascii_lowercase().ends_with(r"\system32\ntdll.dll"));
        assert!(!ntdll.to_ascii_lowercase().starts_with(r"\systemroot"));

        let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| String::from("C:"));
        let drive_bytes = system_drive.as_bytes();
        let drive_wide: [u16; 3] = [drive_bytes[0] as u16, b':' as u16, 0];
        let mut buf = vec![0u16; 512];
        let nt_device =
            query_single_dos_device(&drive_wide, &mut buf).expect("SystemDrive should resolve");

        assert_eq!(
            normalize_nt_device_path(&format!(r"{nt_device}\Windows\System32\kernel32.dll")),
            format!(r"{system_drive}\Windows\System32\kernel32.dll")
        );
    }
}
