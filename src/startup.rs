//! Autostart manager — the "what runs at login" page every competitor AV
//! has. Linux: XDG `.desktop` entries in ~/.config/autostart and
//! /etc/xdg/autostart (disable = rename to `*.disabled-by-sentinel`).
//! Windows: Run/RunOnce values under HKCU/HKLM (disable = move the value
//! to a backup JSON, enable = write it back).

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub enabled: bool,
}

pub fn list_entries() -> Vec<Entry> {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    lin::collect(&mut out);
    #[cfg(windows)]
    win::collect(&mut out);
    let _ = &out;
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

pub fn set_enabled(id: &str, enabled: bool) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        lin::set_enabled(id, enabled)
    }
    #[cfg(windows)]
    {
        win::set_enabled(id, enabled)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (id, enabled);
        Err("unsupported platform".into())
    }
}

/* ---------------- Linux ---------------- */

#[cfg(target_os = "linux")]
mod lin {
    use super::*;

    pub const SUFFIX: &str = ".disabled-by-sentinel";

    fn dirs() -> Vec<(PathBuf, String)> {
        let mut v = Vec::new();
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                v.push((
                    PathBuf::from(home).join(".config/autostart"),
                    "~/.config/autostart".to_string(),
                ));
            }
        }
        v.push((
            PathBuf::from("/etc/xdg/autostart"),
            "/etc/xdg/autostart".to_string(),
        ));
        v
    }

    pub fn collect(out: &mut Vec<Entry>) {
        for (dir, label) in dirs() {
            let rd = match std::fs::read_dir(&dir) {
                Ok(r) => r,
                Err(_) => continue,
            };
            for e in rd.flatten() {
                let p = e.path();
                let fname = p.file_name().unwrap_or_default().to_string_lossy().to_string();
                let (base, enabled_by_name) = match fname.strip_suffix(SUFFIX) {
                    Some(b) => (b.to_string(), false),
                    None => (fname.clone(), true),
                };
                if !base.ends_with(".desktop") {
                    continue;
                }
                let text = std::fs::read_to_string(&p).unwrap_or_default();
                let (name, exec, hidden) = parse_desktop(&text);
                out.push(Entry {
                    id: p.display().to_string(),
                    name: if name.is_empty() { base.clone() } else { name },
                    command: exec,
                    location: label.clone(),
                    enabled: enabled_by_name && !hidden,
                });
            }
        }
    }

    pub fn set_enabled(id: &str, enabled: bool) -> Result<(), String> {
        let p = PathBuf::from(id);
        let fname = p
            .file_name()
            .ok_or("bad entry id")?
            .to_string_lossy()
            .to_string();
        let target = if enabled {
            match fname.strip_suffix(SUFFIX) {
                Some(b) => p.with_file_name(b.to_string()),
                None => p.clone(),
            }
        } else if fname.ends_with(SUFFIX) {
            p.clone()
        } else {
            p.with_file_name(format!("{}{}", fname, SUFFIX))
        };
        if target == p {
            return Ok(());
        }
        std::fs::rename(&p, &target).map_err(|e| e.to_string())
    }
}

/// Parse the [Desktop Entry] section: returns (Name, Exec, hidden-by-flag).
pub fn parse_desktop(text: &str) -> (String, String, bool) {
    let mut name = String::new();
    let mut exec = String::new();
    let mut hidden = false;
    let mut in_entry = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        if let Some(v) = line.strip_prefix("Name=") {
            if name.is_empty() {
                name = v.trim().to_string();
            }
        } else if let Some(v) = line.strip_prefix("Exec=") {
            if exec.is_empty() {
                exec = v.trim().to_string();
            }
        } else if line == "Hidden=true" || line == "X-GNOME-Autostart-enabled=false" {
            hidden = true;
        }
    }
    (name, exec, hidden)
}

#[cfg(test)]
mod tests {
    use super::parse_desktop;

    #[test]
    fn desktop_parse() {
        let t = "[Desktop Entry]\nName=Foo Bar\nExec=/usr/bin/foo --x\nHidden=false\n\n[Other]\nName=Wrong\n";
        let (n, e, h) = parse_desktop(t);
        assert_eq!(n, "Foo Bar");
        assert_eq!(e, "/usr/bin/foo --x");
        assert!(!h);
        let (_, _, h2) = parse_desktop("[Desktop Entry]\nName=X\nHidden=true\n");
        assert!(h2);
    }
}

/* ---------------- Windows registry ---------------- */

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::fs;

    const HKCU: usize = 0x8000_0001;
    const HKLM: usize = 0x8000_0002;
    const KEY_READ: u32 = 0x20019;
    const KEY_WRITE: u32 = 0x20006;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const RUN: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const RUNONCE: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce";

    extern "system" {
        fn RegOpenKeyExW(hkey: usize, sub: *const u16, options: u32, access: u32, out: *mut usize) -> i32;
        fn RegCloseKey(hkey: usize) -> i32;
        fn RegEnumValueW(hkey: usize, idx: u32, name: *mut u16, name_len: *mut u32, reserved: *mut c_void, ty: *mut u32, data: *mut u8, data_len: *mut u32) -> i32;
        fn RegQueryValueExW(hkey: usize, name: *const u16, reserved: *mut c_void, ty: *mut u32, data: *mut u8, data_len: *mut u32) -> i32;
        fn RegSetValueExW(hkey: usize, name: *const u16, reserved: u32, ty: u32, data: *const u8, len: u32) -> i32;
        fn RegDeleteValueW(hkey: usize, name: *const u16) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    fn unwide(v: &[u16]) -> String {
        let end = v.iter().position(|&c| c == 0).unwrap_or(v.len());
        String::from_utf16_lossy(&v[..end])
    }
    fn decode(ty: u32, data: &[u8]) -> String {
        if ty == REG_SZ || ty == REG_EXPAND_SZ {
            let units: Vec<u16> = data
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            unwide(&units)
        } else {
            data.iter().map(|b| format!("{:02x}", b)).collect()
        }
    }
    fn hex_enc(data: &[u8]) -> String {
        data.iter().map(|b| format!("{:02x}", b)).collect()
    }
    fn hex_dec(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .filter_map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
            .collect()
    }

    fn backup_path() -> PathBuf {
        crate::data_dir().join("startup_disabled.json")
    }

    #[derive(Clone)]
    struct Backup {
        hive: String, // HKCU | HKLM
        key: String,  // subkey path
        name: String, // value name
        ty: u32,
        data_hex: String,
    }

    fn load_backup() -> Vec<Backup> {
        let text = match fs::read_to_string(backup_path()) {
            Ok(t) => t,
            Err(_) => return Vec::new(),
        };
        let v = match crate::json::parse(&text) {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::new();
        if let Some(arr) = v.as_arr() {
            for it in arr {
                let s = |k: &str| it.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
                out.push(Backup {
                    hive: s("hive"),
                    key: s("key"),
                    name: s("name"),
                    ty: it.get("type").and_then(|x| x.as_f64()).unwrap_or(1.0) as u32,
                    data_hex: s("data_hex"),
                });
            }
        }
        out
    }

    fn save_backup(list: &[Backup]) {
        let items: Vec<String> = list
            .iter()
            .map(|b| {
                format!(
                    "{{\"hive\":\"{}\",\"key\":\"{}\",\"name\":\"{}\",\"type\":{},\"data_hex\":\"{}\"}}",
                    crate::json::escape(&b.hive),
                    crate::json::escape(&b.key),
                    crate::json::escape(&b.name),
                    b.ty,
                    b.data_hex
                )
            })
            .collect();
        if let Some(parent) = backup_path().parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(backup_path(), format!("[{}]", items.join(",")));
    }

    fn hive_root(hive: &str) -> usize {
        if hive == "HKLM" {
            HKLM
        } else {
            HKCU
        }
    }

    fn entry_id(hive: &str, key: &str, name: &str) -> String {
        format!("{}::{}::{}", hive, key, name)
    }

    pub fn collect(out: &mut Vec<Entry>) {
        let hives = [("HKCU", HKCU), ("HKLM", HKLM)];
        let keys = [("Run", RUN), ("RunOnce", RUNONCE)];
        let mut present: Vec<String> = Vec::new();
        for (hive_name, root) in hives {
            for (key_label, sub) in keys {
                let subw = wide(sub);
                let mut hkey: usize = 0;
                let rc = unsafe { RegOpenKeyExW(root, subw.as_ptr(), 0, KEY_READ, &mut hkey) };
                if rc != 0 {
                    continue;
                }
                let mut idx: u32 = 0;
                loop {
                    let mut name_buf = vec![0u16; 512];
                    let mut name_len: u32 = 512;
                    let mut ty: u32 = 0;
                    let mut data_buf = vec![0u8; 8192];
                    let mut data_len: u32 = 8192;
                    let mut rc = unsafe {
                        RegEnumValueW(
                            hkey,
                            idx,
                            name_buf.as_mut_ptr(),
                            &mut name_len,
                            std::ptr::null_mut(),
                            &mut ty,
                            data_buf.as_mut_ptr(),
                            &mut data_len,
                        )
                    };
                    if rc == 234 {
                        // ERROR_MORE_DATA: grow buffers and retry this index
                        // (previously we silently stopped listing values).
                        name_buf = vec![0u16; 4096];
                        name_len = 4096;
                        data_buf = vec![0u8; 65536];
                        data_len = 65536;
                        rc = unsafe {
                            RegEnumValueW(
                                hkey,
                                idx,
                                name_buf.as_mut_ptr(),
                                &mut name_len,
                                std::ptr::null_mut(),
                                &mut ty,
                                data_buf.as_mut_ptr(),
                                &mut data_len,
                            )
                        };
                    }
                    if rc != 0 {
                        break; // 259 = no more items
                    }
                    let name = unwide(&name_buf[..name_len as usize]);
                    let data = &data_buf[..data_len as usize];
                    let id = entry_id(hive_name, sub, &name);
                    present.push(id.clone());
                    out.push(Entry {
                        id,
                        name: if name.is_empty() { key_label.to_string() } else { name.clone() },
                        command: decode(ty, data),
                        location: format!("{} {}", hive_name, key_label),
                        enabled: true,
                    });
                    idx += 1;
                }
                unsafe {
                    RegCloseKey(hkey);
                }
            }
        }
        // Entries currently disabled (backed up, value deleted).
        for b in load_backup() {
            let id = entry_id(&b.hive, &b.key, &b.name);
            if present.contains(&id) {
                continue;
            }
            out.push(Entry {
                id,
                name: b.name.clone(),
                command: decode(b.ty, &hex_dec(&b.data_hex)),
                location: format!("{} (отключено)", b.hive),
                enabled: false,
            });
        }
    }

    pub fn set_enabled(id: &str, enabled: bool) -> Result<(), String> {
        let parts: Vec<&str> = id.split("::").collect();
        if parts.len() != 3 {
            return Err(format!("bad entry id: {}", id));
        }
        let (hive, key, name) = (parts[0], parts[1], parts[2]);
        let root = hive_root(hive);
        let subw = wide(key);
        let namew = wide(name);
        let mut hkey: usize = 0;
        if enabled {
            let mut list = load_backup();
            let pos = list
                .iter()
                .position(|b| b.hive == hive && b.key == key && b.name == name)
                .ok_or("entry not found in disabled backup")?;
            let b = list.remove(pos);
            let rc = unsafe { RegOpenKeyExW(root, subw.as_ptr(), 0, KEY_WRITE, &mut hkey) };
            if rc != 0 {
                return Err(format!("RegOpenKeyEx(write) failed: {}", rc));
            }
            let data = hex_dec(&b.data_hex);
            let rc = unsafe {
                RegSetValueExW(hkey, namew.as_ptr(), 0, b.ty, data.as_ptr(), data.len() as u32)
            };
            unsafe {
                RegCloseKey(hkey);
            }
            if rc != 0 {
                return Err(format!("RegSetValueEx failed: {}", rc));
            }
            save_backup(&list);
            Ok(())
        } else {
            let rc = unsafe { RegOpenKeyExW(root, subw.as_ptr(), 0, KEY_WRITE, &mut hkey) };
            if rc != 0 {
                return Err(format!("RegOpenKeyEx(write) failed: {}", rc));
            }
            let mut ty: u32 = REG_SZ;
            let mut buf = vec![0u8; 8192];
            let mut len: u32 = 8192;
            let rc = unsafe {
                RegQueryValueExW(
                    hkey,
                    namew.as_ptr(),
                    std::ptr::null_mut(),
                    &mut ty,
                    buf.as_mut_ptr(),
                    &mut len,
                )
            };
            if rc != 0 {
                unsafe {
                    RegCloseKey(hkey);
                }
                return Err(format!("value '{}' not found ({})", name, rc));
            }
            let mut list = load_backup();
            list.push(Backup {
                hive: hive.to_string(),
                key: key.to_string(),
                name: name.to_string(),
                ty,
                data_hex: hex_enc(&buf[..len as usize]),
            });
            let rc = unsafe { RegDeleteValueW(hkey, namew.as_ptr()) };
            unsafe {
                RegCloseKey(hkey);
            }
            if rc != 0 {
                return Err(format!("RegDeleteValue failed: {}", rc));
            }
            save_backup(&list);
            Ok(())
        }
    }
}
