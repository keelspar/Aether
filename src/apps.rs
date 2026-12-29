//! Installed-software inventory (for vulnerability/outdated-app audits):
//! Windows: Uninstall registry keys (HKLM/HKCU, incl. WOW6432Node).
//! Linux: /var/lib/dpkg/status (Debian/Ubuntu family).

use std::fs;

#[derive(Debug, Clone)]
pub struct AppInfo {
    pub name: String,
    pub version: String,
    pub publisher: String,
}

pub fn list_apps() -> Vec<AppInfo> {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    lin::collect(&mut out);
    #[cfg(windows)]
    win::collect(&mut out);
    let _ = &out;
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

/* ---------------- Linux: dpkg status ---------------- */

#[cfg(target_os = "linux")]
mod lin {
    use super::*;

    pub fn parse_status(text: &str) -> Vec<AppInfo> {
        let mut out = Vec::new();
        let (mut name, mut ver, mut pubv) = (String::new(), String::new(), String::new());
        let mut installed = false;
        let flush = |name: &mut String,
                     ver: &mut String,
                     pubv: &mut String,
                     installed: &mut bool,
                     out: &mut Vec<AppInfo>| {
            if *installed && !name.is_empty() {
                out.push(AppInfo {
                    name: std::mem::take(name),
                    version: std::mem::take(ver),
                    publisher: std::mem::take(pubv),
                });
            } else {
                name.clear();
                ver.clear();
                pubv.clear();
            }
            *installed = false;
        };
        for line in text.lines() {
            if line.trim().is_empty() {
                flush(&mut name, &mut ver, &mut pubv, &mut installed, &mut out);
                continue;
            }
            if let Some(v) = line.strip_prefix("Package:") {
                name = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("Version:") {
                ver = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("Maintainer:") {
                pubv = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("Status:") {
                installed = v.contains("install ok installed");
            }
        }
        flush(&mut name, &mut ver, &mut pubv, &mut installed, &mut out);
        out
    }

    pub fn collect(out: &mut Vec<AppInfo>) {
        for p in ["/var/lib/dpkg/status", "/var/lib/dpkg/status-old"] {
            if let Ok(text) = fs::read_to_string(p) {
                out.extend(parse_status(&text));
                return;
            }
        }
    }
}

/* ---------------- Windows: Uninstall keys ---------------- */

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;

    const HKLM: usize = 0x8000_0002;
    const HKCU: usize = 0x8000_0001;
    const KEY_READ: u32 = 0x20019;
    const ERROR_NO_MORE_ITEMS: i32 = 259;

    const KEYS: [&str; 4] = [
        "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
    ];
    const HIVES: [usize; 4] = [HKLM, HKLM, HKCU, HKCU];

    extern "system" {
        fn RegOpenKeyExW(hkey: usize, sub: *const u16, options: u32, access: u32, out: *mut usize) -> i32;
        fn RegCloseKey(hkey: usize) -> i32;
        fn RegEnumKeyExW(hkey: usize, idx: u32, name: *mut u16, name_len: *mut u32, reserved: *mut c_void, class: *mut u16, class_len: *mut u32, ft: *mut u8) -> i32;
        fn RegQueryValueExW(hkey: usize, name: *const u16, reserved: *mut c_void, ty: *mut u32, data: *mut u8, len: *mut u32) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    fn unwide(v: &[u16]) -> String {
        let end = v.iter().position(|&c| c == 0).unwrap_or(v.len());
        String::from_utf16_lossy(&v[..end])
    }

    fn query_string(hkey: usize, name: &str) -> String {
        let namew = wide(name);
        let mut buf = vec![0u8; 4096];
        let mut len: u32 = 4096;
        let mut ty: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(hkey, namew.as_ptr(), std::ptr::null_mut(), &mut ty, buf.as_mut_ptr(), &mut len)
        };
        if rc != 0 {
            return String::new();
        }
        let units: Vec<u16> = buf[..len as usize]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        unwide(&units)
    }

    pub fn collect(out: &mut Vec<AppInfo>) {
        for (hive, sub) in HIVES.iter().zip(KEYS.iter()) {
            let subw = wide(sub);
            let mut hkey: usize = 0;
            if unsafe { RegOpenKeyExW(*hive, subw.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
                continue;
            }
            let mut idx: u32 = 0;
            loop {
                let mut name_buf = vec![0u16; 512];
                let mut name_len: u32 = 512;
                let rc = unsafe {
                    RegEnumKeyExW(
                        hkey,
                        idx,
                        name_buf.as_mut_ptr(),
                        &mut name_len,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if rc != 0 {
                    if rc != ERROR_NO_MORE_ITEMS && rc != 234 {
                        // other errors: stop this key
                    }
                    if rc == 234 {
                        // name longer than 512 (essentially impossible): skip
                        idx += 1;
                        if idx > 10000 {
                            break;
                        }
                        continue;
                    }
                    break;
                }
                let sub_name = unwide(&name_buf[..name_len as usize]);
                // Open subkey and read values.
                let subw2 = wide(&sub_name);
                let mut hsub: usize = 0;
                if unsafe { RegOpenKeyExW(hkey, subw2.as_ptr(), 0, KEY_READ, &mut hsub) } == 0 {
                    let name = query_string(hsub, "DisplayName");
                    if !name.is_empty() {
                        // Skip entries without uninstaller/version noise? keep all named.
                        out.push(AppInfo {
                            name,
                            version: query_string(hsub, "DisplayVersion"),
                            publisher: query_string(hsub, "Publisher"),
                        });
                    }
                    unsafe {
                        RegCloseKey(hsub);
                    }
                }
                idx += 1;
            }
            unsafe {
                RegCloseKey(hkey);
            }
        }
        // Dedupe (same app can appear in multiple hives).
        let mut seen = std::collections::HashSet::new();
        out.retain(|a| seen.insert(format!("{}|{}", a.name.to_lowercase(), a.version)));
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn dpkg_parse() {
        let text = "Package: foo\nStatus: install ok installed\nVersion: 1.2.3\nMaintainer: Dev <d@e>\n\nPackage: bar\nStatus: deinstall ok config-files\nVersion: 9\n";
        let apps = super::lin::parse_status(text);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].name, "foo");
        assert_eq!(apps[0].version, "1.2.3");
    }
}
