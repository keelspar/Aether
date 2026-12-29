//! Kernel driver audit: enumerate loaded drivers, verify Authenticode
//! signatures (Windows) / module signatures (Linux), flag unsigned,
//! test-signed, user-writable-path and BYOVD-watchlist drivers, and
//! report signature-enforcement status (testsigning, lockdown, taint).

use std::process::ExitCode;

#[derive(Debug, Clone, Default)]
pub struct DriverInfo {
    pub name: String,
    pub path: String,
    pub state: String,
    pub signature: String, // describe() from signcheck, or Linux note
    pub signed: bool,
    pub flags: Vec<String>,
}

/// Well-known vulnerable drivers abused for BYOVD (bring-your-own-
/// vulnerable-driver) attacks — file names only, widely documented.
const BYOVD_NAMES: &[&str] = &[
    "rtcore64.sys",     // MSI Afterburner (CVE-2019-16098)
    "dbutil_2_3.sys",   // Dell BIOS utility (CVE-2021-21551)
    "winring0.sys",     // privilege escalation helper
    "winring0x64.sys",  // ditto, x64
    "msio64.sys",       // general IO helper abused by loaders
    "msio32.sys",       // ditto, x86
    "asio.sys",         // ASUS IO (CVE-2022-30139 family)
    "asio64.sys",       // ditto
    "inpoutx64.sys",    // port IO driver, kernel R/W primitive
    "inpout32.sys",     // ditto
];

fn byovd_hit(path: &str) -> bool {
    let lower = path.to_lowercase();
    let file = lower.rsplit(['\\', '/']).next().unwrap_or(&lower);
    BYOVD_NAMES.contains(&file)
}

fn user_writable_path(path: &str) -> bool {
    let l = path.to_lowercase();
    l.contains("\\appdata\\")
        || l.contains("/appdata/")
        || l.contains("\\temp\\")
        || l.contains("/tmp/")
        || l.contains("\\users\\public\\")
        || l.contains("\\downloads\\")
        || l.contains("/home/")
}

fn user_writable_path_linux(path: &str) -> bool {
    path.starts_with("/home/") || path.starts_with("/tmp/") || path.starts_with("/opt/")
}

/* ---------------- Windows ---------------- */

#[cfg(windows)]
fn csv_split(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_q && chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_q = !in_q;
                }
            }
            ',' if !in_q => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    out.push(cur.trim().to_string());
    out
}

#[cfg(windows)]
fn batch_signatures(paths: &[String]) -> std::collections::HashMap<String, crate::signcheck::SigInfo> {
    use std::collections::HashMap;
    let mut map: HashMap<String, crate::signcheck::SigInfo> = HashMap::new();
    if paths.is_empty() || paths.len() > 400 {
        // fall back per-file for the common small case handled by caller
        if paths.len() > 400 {
            return map;
        }
    }
    let list = paths
        .iter()
        .map(|p| format!("'{}'", p.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "$ErrorActionPreference='SilentlyContinue'; @({list}) | ForEach-Object {{ $s=Get-AuthenticodeSignature -LiteralPath $_ -ErrorAction SilentlyContinue; if($s){{$pub=''; if($s.SignerCertificate){{$pub=$s.SignerCertificate.Subject}}; Write-Output ($_+'|'+$s.Status.ToString()+'|'+$pub)}} else {{Write-Output ($_+'|Unknown|')}} }}"
    );
    if let Ok(o) = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
    {
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            let parts: Vec<&str> = line.splitn(3, '|').collect();
            if parts.len() == 3 {
                map.insert(
                    parts[0].trim().to_lowercase(),
                    crate::signcheck::SigInfo {
                        status: parts[1].trim().to_string(),
                        publisher: parts[2].trim().to_string(),
                    },
                );
            }
        }
    }
    map
}

#[cfg(windows)]
fn list_windows() -> Vec<DriverInfo> {
    let mut out: Vec<DriverInfo> = Vec::new();
    let listing = std::process::Command::new("driverquery")
        .args(["/FO", "CSV", "/NH"])
        .output();
    if let Ok(o) = listing {
        if o.status.success() {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let f = csv_split(line);
                // Module Name, Display Name, Description, Driver Type,
                // Start Mode, State, Status, Accept Stop, Path
                if f.len() < 9 {
                    continue;
                }
                out.push(DriverInfo {
                    name: f[0].clone(),
                    state: f[5].clone(),
                    path: f[8].clone(),
                    ..Default::default()
                });
            }
        }
    }
    if out.is_empty() {
        return out;
    }
    let paths: Vec<String> = out.iter().map(|d| d.path.clone()).filter(|p| !p.is_empty()).collect();
    let sigs = batch_signatures(&paths);
    for d in &mut out {
        if let Some(s) = sigs.get(&d.path.to_lowercase()) {
            d.signed = s.is_signed();
            d.signature = s.describe();
            if s.status.eq_ignore_ascii_case("HashMismatch") {
                d.flags.push("подпись недействительна (HashMismatch)".into());
            }
            if s.status.eq_ignore_ascii_case("NotSigned") {
                d.flags.push("без подписи".into());
            }
        } else {
            d.signature = "n/a".into();
        }
        if byovd_hit(&d.path) || byovd_hit(&format!("\\{}", d.name)) {
            d.flags.push("BYOVD watchlist: известный уязвимый драйвер".into());
        }
        if user_writable_path(&d.path) {
            d.flags.push("драйвер загружается из пользовательской папки".into());
        }
    }
    out
}

/* ---------------- Linux ---------------- */

#[cfg(target_os = "linux")]
fn modinfo_field(module: &str, field: &str) -> String {
    match std::process::Command::new("modinfo")
        .args(["-F", field, module])
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => String::new(),
    }
}

#[cfg(target_os = "linux")]
fn list_linux() -> Vec<DriverInfo> {
    let mut out = Vec::new();
    let text = match std::fs::read_to_string("/proc/modules") {
        Ok(t) => t,
        Err(_) => return out,
    };
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|t| t.trim().to_string())
        .unwrap_or_default();
    let kernel_prefix = format!("/lib/modules/{}/kernel/", release);
    for line in text.lines().take(300) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 {
            continue;
        }
        let name = f[0].to_string();
        let filename = modinfo_field(&name, "filename");
        let sig_hash = modinfo_field(&name, "sig_hash");
        let mut d = DriverInfo {
            name: name.clone(),
            path: filename.clone(),
            state: f[5].to_string(),
            signed: !sig_hash.is_empty(),
            signature: if !sig_hash.is_empty() {
                "подписан (sig_hash)".into()
            } else {
                "без подписи".into()
            },
            ..Default::default()
        };
        if !filename.is_empty() && !filename.starts_with(&kernel_prefix) && !filename.starts_with("/lib/modules/") {
            d.flags.push("out-of-tree модуль (вне дерева ядра)".into());
        }
        if !filename.is_empty() && !sig_hash.is_empty() == false && user_writable_path_linux(&filename) {
            d.flags.push("модуль из пользовательской папки".into());
        }
        if byovd_hit(&filename) {
            d.flags.push("BYOVD watchlist".into());
        }
        out.push(d);
    }
    out
}

pub fn list_drivers() -> Vec<DriverInfo> {
    #[cfg(windows)]
    {
        list_windows()
    }
    #[cfg(target_os = "linux")]
    {
        list_linux()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

pub fn enforcement_notes() -> Vec<String> {
    let mut notes = Vec::new();
    #[cfg(windows)]
    {
        if let Ok(o) = std::process::Command::new("bcdedit").arg("/enum").output() {
            let text = String::from_utf8_lossy(&o.stdout).to_lowercase();
            for key in ["testsigning", "nointegritychecks"] {
                if text.contains(key) {
                    let yes = text
                        .lines()
                        .find(|l| l.contains(key))
                        .map(|l| l.contains("yes"))
                        .unwrap_or(false);
                    notes.push(format!(
                        "bcdedit {}: {}",
                        key,
                        if yes { "ВКЛ — загрузка неподписанных драйверов разрешена!" } else { "выкл" }
                    ));
                }
            }
        }
        if let Ok(o) = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "try { Confirm-SecureBootUEFI } catch { 'unknown' }",
            ])
            .output()
        {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            match s.as_str() {
                "True" => notes.push("Secure Boot: ВКЛ".into()),
                "False" => notes.push("Secure Boot: ВЫКЛ — драйвер можно подгрузить без проверки целостности загрузчика".into()),
                _ => {}
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(t) = std::fs::read_to_string("/proc/sys/kernel/tainted") {
            if t.trim() != "0" {
                notes.push(format!("Ядро помечено tainted (флаги: {}) — загружались неподписанные/out-of-tree модули", t.trim()));
            } else {
                notes.push("Ядро не tainted".into());
            }
        }
        if let Ok(l) = std::fs::read_to_string("/sys/kernel/security/lockdown") {
            notes.push(format!("Lockdown: {}", l.trim()));
        }
        if let Ok(m) = std::fs::read_to_string("/proc/sys/kernel/modules_disabled") {
            if m.trim() == "1" {
                notes.push("Загрузка модулей отключена (modules_disabled=1)".into());
            }
        }
    }
    notes
}

pub fn run_cli() -> ExitCode {
    let drivers = list_drivers();
    println!("Загружено драйверов: {}", drivers.len());
    let mut critical = 0usize;
    for d in &drivers {
        if !d.flags.is_empty() {
            critical += 1;
            println!(
                "[!] {:<24} {} | {} | {}",
                d.name,
                d.path,
                d.signature,
                d.flags.join("; ")
            );
        }
    }
    for n in enforcement_notes() {
        println!("  · {}", n);
    }
    if critical == 0 && !drivers.is_empty() {
        println!("[OK] Подозрительных драйверов не видно");
    }
    if drivers.is_empty() {
        println!("(список драйверов пуст или недоступен на этой платформе)");
    }
    if critical > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byovd_and_paths() {
        assert!(byovd_hit(r"C:\Windows\System32\drivers\RTCore64.sys"));
        assert!(byovd_hit("/lib/modules/x/extra/DBUtil_2_3.sys"));
        assert!(!byovd_hit(r"C:\Windows\System32\drivers\ntoskrnl.exe"));
        assert!(user_writable_path(r"C:\Users\me\AppData\Local\Temp\evil.sys"));
        assert!(!user_writable_path(r"C:\Windows\System32\drivers\ntfs.sys"));
    }

    #[cfg(windows)]
    #[test]
    fn csv_split_ok() {
        let f = csv_split("\"a,b\",\"c\",\"D:\\\\path\\\\x.sys\"");
        assert_eq!(f.len(), 3);
        assert_eq!(f[0], "a,b");
    }
}
