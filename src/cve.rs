//! CVE & settings auditor ("проверка компонентов и настроек по новым CVE").
//!
//! Enumerates installed system packages (dpkg / rpm), asks the OSV database
//! (https://osv.dev — keyless) which of them have known vulnerabilities, and
//! for every finding proposes a concrete remediation: the exact upgrade
//! command for the installed package manager. It also audits security-
//! relevant settings (data-dir permissions, signature DB freshness, sshd
//! root login, ...) and can apply the safe automatic fixes itself.

use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

use crate::json;
use crate::net::{download, download_post_json};

#[derive(Debug, Clone)]
pub struct CveFinding {
    pub package: String,
    pub version: String,
    /// All CVE ids affecting this package (grouped: one remediation per package).
    pub cve_ids: Vec<String>,
    pub fixed_version: Option<String>,
    pub fix_command: String,
}

#[derive(Debug, Clone)]
pub struct SettingsIssue {
    /// Machine-readable id used by the auto-fix dispatcher.
    pub id: String,
    pub title: String,
    pub detail: String,
    /// "high" | "medium" | "low" | "info"
    pub severity: String,
    pub fix_hint: String,
    pub auto_fixable: bool,
}

#[derive(Debug, Clone)]
pub struct AuditReport {
    pub packages_checked: usize,
    pub ecosystem: String,
    pub os_name: String,
    pub findings: Vec<CveFinding>,
    pub settings: Vec<SettingsIssue>,
    pub notes: Vec<String>,
}

struct Pkg {
    name: String,
    version: String,
}

fn run_output(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        None
    }
}

/// Enumerate installed packages and detect the package manager family.
fn list_packages() -> Option<(Vec<Pkg>, &'static str)> {
    if let Some(text) = run_output(
        "dpkg-query",
        &["-W", "-f=${Package}\t${Version}\n"],
    ) {
        let mut pkgs = Vec::new();
        for line in text.lines() {
            let mut parts = line.splitn(2, '\t');
            if let (Some(name), Some(version)) = (parts.next(), parts.next()) {
                let name = name.trim();
                let version = version.trim();
                if !name.is_empty() && !version.is_empty() {
                    pkgs.push(Pkg {
                        name: name.to_string(),
                        version: version.to_string(),
                    });
                }
            }
        }
        if !pkgs.is_empty() {
            pkgs.sort_by(|a, b| a.name.cmp(&b.name));
            return Some((pkgs, "apt"));
        }
    }
    if let Some(text) = run_output("rpm", &["-qa", "--queryformat=%{NAME}\t%{VERSION}\n"]) {
        let mut pkgs = Vec::new();
        for line in text.lines() {
            let mut parts = line.splitn(2, '\t');
            if let (Some(name), Some(version)) = (parts.next(), parts.next()) {
                if !name.trim().is_empty() {
                    pkgs.push(Pkg {
                        name: name.trim().to_string(),
                        version: version.trim().to_string(),
                    });
                }
            }
        }
        if !pkgs.is_empty() {
            pkgs.sort_by(|a, b| a.name.cmp(&b.name));
            return Some((pkgs, "dnf"));
        }
    }
    None
}

fn os_release() -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(text) = fs::read_to_string("/etc/os-release") {
        for line in text.lines() {
            if let Some(eq) = line.find('=') {
                let (k, v) = line.split_at(eq);
                out.push((
                    k.trim().to_string(),
                    v[1..].trim().trim_matches('"').to_string(),
                ));
            }
        }
    }
    out
}

fn detect_ecosystem(override_: Option<&str>) -> String {
    if let Some(o) = override_ {
        return o.to_string();
    }
    let id = os_release()
        .iter()
        .find(|(k, _)| k == "ID")
        .map(|(_, v)| v.to_lowercase())
        .unwrap_or_default();
    match id.as_str() {
        "debian" => "Debian".to_string(),
        "ubuntu" => "Ubuntu".to_string(),
        _ => "Debian".to_string(),
    }
}

fn os_pretty_name() -> String {
    os_release()
        .iter()
        .find(|(k, _)| k == "PRETTY_NAME")
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| "unknown OS".to_string())
}

fn fix_command(pm: &str, pkg: &str, fixed: &Option<String>) -> String {
    match pm {
        "apt" => match fixed {
            Some(v) => format!("sudo apt-get install --only-upgrade {}={}", pkg, v),
            None => format!("sudo apt-get install --only-upgrade {}", pkg),
        },
        _ => format!("sudo dnf upgrade -y {}", pkg),
    }
}

fn query_osv(pkgs: &[Pkg], ecosystem: &str, pm: &str) -> Result<Vec<CveFinding>, String> {
    // OSV querybatch returns abbreviated records (id + modified only), so:
    // 1) batch-query all packages (server-side version matching) -> CVE ids per package;
    // 2) for each affected package fetch ONE full record to learn the fixed version.
    let mut by_package: Vec<(String, String, Vec<String>)> = Vec::new();
    for chunk in pkgs.chunks(300) {
        let mut body = String::from("{\"queries\":[");
        for (i, p) in chunk.iter().enumerate() {
            if i > 0 {
                body.push(',');
            }
            body.push_str(&format!(
                "{{\"package\":{{\"name\":\"{}\",\"ecosystem\":\"{}\"}},\"version\":\"{}\"}}",
                json::escape(&p.name),
                json::escape(ecosystem),
                json::escape(&p.version)
            ));
        }
        body.push_str("]}");
        let resp = download_post_json("https://api.osv.dev/v1/querybatch", &body)?;
        let text = String::from_utf8_lossy(&resp).to_string();
        let root = json::parse(&text)?;
        let results = root
            .get("results")
            .and_then(|r| r.as_arr())
            .ok_or("OSV response: missing 'results' array")?;
        for (idx, entry) in results.iter().enumerate() {
            let pkg = match chunk.get(idx) {
                Some(p) => p,
                None => continue,
            };
            let mut ids: Vec<String> = Vec::new();
            if let Some(vulns) = entry.get("vulns").and_then(|v| v.as_arr()) {
                for v in vulns {
                    if let Some(id) = v.get("id").and_then(|x| x.as_str()) {
                        ids.push(id.to_string());
                    }
                }
            }
            if !ids.is_empty() {
                ids.sort();
                ids.dedup();
                by_package.push((pkg.name.clone(), pkg.version.clone(), ids));
            }
        }
    }
    let mut findings = Vec::new();
    for (name, version, ids) in by_package {
        let mut fixed: Option<String> = None;
        for id in ids.iter().take(3) {
            for cand in fetch_fixed_versions(id, &name) {
                // OSV records may list a fix from another distro release that is
                // *older* than what is installed — only suggest genuine upgrades.
                if version_gt(&cand, &version) {
                    let better = match &fixed {
                        None => true,
                        Some(cur) => version_gt(&cand, cur),
                    };
                    if better {
                        fixed = Some(cand);
                    }
                }
            }
        }
        let cmd = fix_command(pm, &name, &fixed);
        findings.push(CveFinding {
            package: name,
            version,
            cve_ids: ids,
            fixed_version: fixed,
            fix_command: cmd,
        });
    }
    findings.sort_by(|a, b| a.package.cmp(&b.package));
    Ok(findings)
}

/// Fetch one full OSV record and collect every fixed version listed for `package`.
fn fetch_fixed_versions(cve_id: &str, package: &str) -> Vec<String> {
    let mut out = Vec::new();
    let url = format!("https://api.osv.dev/v1/vulns/{}", cve_id);
    let bytes = match download(&url) {
        Ok(b) => b,
        Err(_) => return out,
    };
    let text = String::from_utf8_lossy(&bytes).to_string();
    let v = match json::parse(&text) {
        Ok(v) => v,
        Err(_) => return out,
    };
    let affected = match v.get("affected").and_then(|x| x.as_arr()) {
        Some(a) => a.clone(),
        None => return out,
    };
    for aff in &affected {
        let aff_name = aff
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(|x| x.as_str())
            .unwrap_or("");
        if aff_name != package {
            continue;
        }
        if let Some(ranges) = aff.get("ranges").and_then(|x| x.as_arr()) {
            for range in ranges {
                if let Some(events) = range.get("events").and_then(|x| x.as_arr()) {
                    for ev in events {
                        if let Some(fx) = ev.get("fixed").and_then(|x| x.as_str()) {
                            out.push(fx.to_string());
                        }
                    }
                }
            }
        }
    }
    out
}

/// Is version `a` strictly greater than `b`? Uses dpkg's own comparison when
/// available (Debian version ordering is notoriously subtle), else strings.
fn version_gt(a: &str, b: &str) -> bool {
    match Command::new("dpkg")
        .args(["--compare-versions", a, "gt", b])
        .output()
    {
        Ok(o) => o.status.success(),
        Err(_) => a > b,
    }
}

fn file_age_days(path: &Path) -> Option<i64> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    let secs = modified
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    Some((crate::timeutil::now_unix() - secs).max(0) / 86400)
}

#[cfg(unix)]
fn mode_of(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o777)
}
#[cfg(not(unix))]
fn mode_of(_path: &Path) -> Option<u32> {
    None
}

/// Audit security-relevant settings around Sentinel AV itself and the host.
pub fn audit_settings() -> Vec<SettingsIssue> {
    let mut issues = Vec::new();
    let data_dir = crate::data_dir();

    // 1) Signature database freshness.
    let db_path = crate::self_protection::db_path();
    match file_age_days(&db_path) {
        None => issues.push(SettingsIssue {
            id: "db_missing".into(),
            title: "База сигнатур отсутствует".into(),
            detail: format!("Файл {} не найден — сканирование невозможно.", db_path.display()),
            severity: "high".into(),
            fix_hint: "Выполните: sentinel-av init && sentinel-av update".into(),
            auto_fixable: false,
        }),
        Some(days) if days > 7 => issues.push(SettingsIssue {
            id: "db_age".into(),
            title: "База сигнатур устарела".into(),
            detail: format!(
                "Последнее обновление {} дн. назад (порог — 7 дней). Новые угрозы за это время не детектируются.",
                days
            ),
            severity: "medium".into(),
            fix_hint: "Выполните: sentinel-av update (или кнопка обновления в GUI)".into(),
            auto_fixable: false,
        }),
        _ => {}
    }

    // 2) Data directory permissions.
    if let Some(mode) = mode_of(&data_dir) {
        if mode != 0o700 {
            issues.push(SettingsIssue {
                id: "data_dir_perms".into(),
                title: "Права на каталог данных ослаблены".into(),
                detail: format!(
                    "Каталог {} имеет режим {:o} вместо 0700 — посторонние пользователи могут читать карантин и базу.",
                    data_dir.display(),
                    mode
                ),
                severity: "medium".into(),
                fix_hint: "Нажмите «Исправить» — права будут выставлены в 0700.".into(),
                auto_fixable: true,
            });
        }
    }

    // 3) Quarantine permissions.
    let qdir = data_dir.join("quarantine");
    if let Some(mode) = mode_of(&qdir) {
        if mode != 0o700 {
            issues.push(SettingsIssue {
                id: "quarantine_perms".into(),
                title: "Права на карантин ослаблены".into(),
                detail: format!(
                    "Каталог {} имеет режим {:o} — вредоносные образцы доступны другим пользователям.",
                    qdir.display(),
                    mode
                ),
                severity: "medium".into(),
                fix_hint: "Нажмите «Исправить» — права будут выставлены в 0700.".into(),
                auto_fixable: true,
            });
        }
    }

    // 4) Executable integrity manifest.
    if !crate::self_protection::manifest_path().exists() {
        issues.push(SettingsIssue {
            id: "exe_manifest".into(),
            title: "Нет манифеста целостности исполняемого файла".into(),
            detail: "Самозащита не сможет заметить подмену бинарника антивируса.".into(),
            severity: "low".into(),
            fix_hint: "Нажмите «Исправить» — манифест будет создан для текущего бинарника.".into(),
            auto_fixable: true,
        });
    }

    // 5) config.txt permissions.
    let cfg_path = crate::config::config_path();
    if cfg_path.exists() {
        if let Some(mode) = mode_of(&cfg_path) {
            if mode & 0o077 != 0 {
                issues.push(SettingsIssue {
                    id: "config_perms".into(),
                    title: "Конфиг доступен другим пользователям".into(),
                    detail: format!("Файл {} имеет режим {:o}.", cfg_path.display(), mode),
                    severity: "low".into(),
                    fix_hint: "Нажмите «Исправить» — права будут выставлены в 0600.".into(),
                    auto_fixable: true,
                });
            }
        }
    }

    // 6) sshd PermitRootLogin.
    if let Ok(text) = fs::read_to_string("/etc/ssh/sshd_config") {
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let low = line.to_lowercase();
            if low.starts_with("permitrootlogin") && low.contains("yes") {
                issues.push(SettingsIssue {
                    id: "sshd_root_login".into(),
                    title: "SSH разрешает вход root по паролю".into(),
                    detail: "В /etc/ssh/sshd_config включён PermitRootLogin yes — удалённая атака по root с перебором пароля.".into(),
                    severity: "high".into(),
                    fix_hint: "Замените на 'PermitRootLogin prohibit-password' и перезапустите sshd.".into(),
                    auto_fixable: false,
                });
                break;
            }
        }
    }

    // 7) System resolver does not point at Sentinel AV DNS filter.
    let first_ns = fs::read_to_string("/etc/resolv.conf")
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|l| l.trim().strip_prefix("nameserver"))
                .map(|r| r.trim().split_whitespace().next().unwrap_or("").to_string())
        });
    if let Some(ns) = first_ns {
        if ns != "127.0.0.1" && ns != "::1" {
            issues.push(SettingsIssue {
                id: "dns_filter".into(),
                title: "DNS-фильтр не задействован системно".into(),
                detail: format!(
                    "Системный резолвер указывает на {}, а не на локальный Sentinel AV. Вредоносные домены будут резолвиться в обход фильтра.",
                    ns
                ),
                severity: "low".into(),
                fix_hint: "Запустите 'sentinel-av dns-filter' и укажите nameserver 127.0.0.1 в /etc/resolv.conf (нужен root).".into(),
                auto_fixable: false,
            });
        }
    }

    harden_checks(&mut issues);

    issues
}

/// Apply an automatic fix for a settings issue. Returns a human-readable result.
pub fn apply_fix(id: &str) -> Result<String, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let chmod = |path: &Path, mode: u32| -> Result<String, String> {
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
                .map_err(|e| format!("chmod {}: {}", path.display(), e))?;
            Ok(format!("{}: права выставлены в {:o}", path.display(), mode))
        };
        match id {
            "data_dir_perms" => {
                let dir = crate::data_dir();
                let mut msgs = vec![chmod(&dir, 0o700)?];
                let q = dir.join("quarantine");
                if q.exists() {
                    msgs.push(chmod(&q, 0o700)?);
                }
                return Ok(msgs.join("; "));
            }
            "quarantine_perms" => {
                return chmod(&crate::data_dir().join("quarantine"), 0o700);
            }
            "config_perms" => {
                return chmod(&crate::config::config_path(), 0o600);
            }
            "exe_manifest" => {
                let hash = crate::self_protection::current_exe_hash()?;
                fs::write(crate::self_protection::manifest_path(), format!("{}\n", hash))
                    .map_err(|e| e.to_string())?;
                return Ok("манифест целостности создан".into());
            }
            _ => {}
        }
    }
    #[cfg(windows)]
    {
        match id {
            "hvci_off" => {
                reg_set_dword(
                    HKLM,
                    "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
                    "Enabled",
                    1,
                )?;
                return Ok("Memory Integrity (HVCI) включена. Может потребоваться перезагрузка.".into());
            }
            "smb1_on" => {
                reg_set_dword(HKLM, "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "SMB1", 0)?;
                return Ok("SMBv1 отключён (SMB1=0). Перезапустите службу LanmanServer.".into());
            }
            "llmnr_on" => {
                reg_set_dword(HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableMulticast", 0)?;
                return Ok("LLMNR отключён (EnableMulticast=0).".into());
            }
            _ => {}
        }
    }
    Err(format!("автоматическое исправление для '{}' не предусмотрено", id))
}

/// Full audit: packages vs OSV + settings.
pub fn run_audit(ecosystem_override: Option<&str>) -> Result<AuditReport, String> {
    let (pkgs, pm) = list_packages()
        .ok_or("не удалось получить список установленных пакетов (dpkg/rpm не найдены)")?;
    let ecosystem = detect_ecosystem(ecosystem_override);
    let mut notes = Vec::new();
    let findings = match query_osv(&pkgs, &ecosystem, pm) {
        Ok(f) => f,
        Err(e) => {
            notes.push(format!("запрос к OSV не удался: {}", e));
            Vec::new()
        }
    };
    Ok(AuditReport {
        packages_checked: pkgs.len(),
        ecosystem,
        os_name: os_pretty_name(),
        findings,
        settings: audit_settings(),
        notes,
    })
}

/// `cve-scan` CLI entry point.
pub fn run_cli(ecosystem_override: Option<&str>) -> ExitCode {
    println!("Sentinel AV — аудит компонентов и настроек (CVE)");
    println!("===================================================");
    match run_audit(ecosystem_override) {
        Ok(report) => {
            println!(
                "ОС: {} | экосистема: {} | проверено пакетов: {}",
                report.os_name, report.ecosystem, report.packages_checked
            );
            for n in &report.notes {
                println!("[!] {}", n);
            }
            if report.findings.is_empty() {
                println!("\n[OK] Известных CVE по установленным пакетам не найдено.");
            } else {
                let total_cves: usize =
                    report.findings.iter().map(|f| f.cve_ids.len()).sum();
                println!(
                    "\n[!] Уязвимые пакеты: {} (всего CVE: {})",
                    report.findings.len(),
                    total_cves
                );
                for f in &report.findings {
                    println!(
                        "\n• {} {} — CVE затронуто: {}",
                        f.package,
                        f.version,
                        f.cve_ids.len()
                    );
                    let shown: Vec<&String> = f.cve_ids.iter().take(10).collect();
                    let mut ids_line = shown
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    if f.cve_ids.len() > 10 {
                        ids_line.push_str(" …");
                    }
                    println!("  {}", ids_line);
                    match &f.fixed_version {
                        Some(v) => println!("  исправлено в версии {}", v),
                        None => println!("  обновитесь до последней доступной версии пакета"),
                    }
                    println!("  >>> Рекомендуемое исправление: {}", f.fix_command);
                }
                println!("\nВыполните предложенные команды (или обновите все пакеты), чтобы закрыть уязвимости.");
            }

            if !report.settings.is_empty() {
                println!("\n--- Замечания по настройкам: {} ---", report.settings.len());
                for s in &report.settings {
                    println!("\n[{}] {}", s.severity.to_uppercase(), s.title);
                    println!("  {}", s.detail);
                    println!("  Исправление: {}", s.fix_hint);
                }
            } else {
                println!("\n[OK] Замечаний по настройкам нет.");
            }

            let has_problems = !report.findings.is_empty()
                || report
                    .settings
                    .iter()
                    .any(|s| s.severity == "high" || s.severity == "medium");
            if has_problems {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("[X] {}", e);
            ExitCode::FAILURE
        }
    }
}

/* ---------------- platform hardening checks ---------------- */

#[cfg(windows)]
const HKLM: usize = 0x8000_0002;

#[cfg(windows)]
fn reg_dword(root: usize, path: &str, name: &str) -> Option<u32> {
    use std::ffi::c_void;
    extern "system" {
        fn RegOpenKeyExW(hk: usize, sub: *const u16, opt: u32, access: u32, out: *mut usize) -> i32;
        fn RegCloseKey(hk: usize) -> i32;
        fn RegQueryValueExW(hk: usize, name: *const u16, res: *mut c_void, ty: *mut u32, data: *mut u8, len: *mut u32) -> i32;
    }
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let pw = wide(path);
    let mut hk = 0usize;
    if unsafe { RegOpenKeyExW(root, pw.as_ptr(), 0, 0x20019, &mut hk) } != 0 {
        return None;
    }
    let nw = wide(name);
    let mut buf = [0u8; 4];
    let mut len: u32 = 4;
    let mut ty: u32 = 0;
    let rc = unsafe { RegQueryValueExW(hk, nw.as_ptr(), std::ptr::null_mut(), &mut ty, buf.as_mut_ptr(), &mut len) };
    unsafe { RegCloseKey(hk) };
    if rc != 0 || ty != 4 {
        return None;
    }
    Some(u32::from_le_bytes(buf))
}

#[cfg(windows)]
fn reg_set_dword(root: usize, path: &str, name: &str, val: u32) -> Result<(), String> {
    use std::ffi::c_void;
    extern "system" {
        fn RegCreateKeyExW(hk: usize, sub: *const u16, res: u32, cls: *const u16, opt: u32, access: u32, sec: *const c_void, out: *mut usize, disp: *mut u32) -> i32;
        fn RegCloseKey(hk: usize) -> i32;
        fn RegSetValueExW(hk: usize, name: *const u16, res: u32, ty: u32, data: *const u8, len: u32) -> i32;
    }
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let pw = wide(path);
    let mut hk = 0usize;
    // KEY_READ | KEY_SET_VALUE
    let rc = unsafe {
        RegCreateKeyExW(root, pw.as_ptr(), 0, std::ptr::null(), 0, 0x20019 | 0x0002, std::ptr::null(), &mut hk, std::ptr::null_mut())
    };
    if rc != 0 {
        return Err(format!("не удалось открыть реестр {} (ошибка {}, нужны права администратора?)", path, rc));
    }
    let nw = wide(name);
    let bytes = val.to_le_bytes();
    let rc2 = unsafe { RegSetValueExW(hk, nw.as_ptr(), 0, 4, bytes.as_ptr(), 4) };
    unsafe { RegCloseKey(hk) };
    if rc2 != 0 {
        return Err(format!("ошибка записи реестра {}", rc2));
    }
    Ok(())
}

#[cfg(windows)]
fn ps_eval(script: &str) -> Option<String> {
    let o = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .ok()?;
    if o.status.success() {
        Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
    } else {
        None
    }
}

fn harden_checks(issues: &mut Vec<SettingsIssue>) {
    #[cfg(windows)]
    {
        // Secure Boot
        if let Some(v) = ps_eval("try { Confirm-SecureBootUEFI } catch { 'unknown' }") {
            if v.eq_ignore_ascii_case("False") {
                issues.push(SettingsIssue {
                    id: "secure_boot_off".into(),
                    title: "Secure Boot выключен".into(),
                    detail: "UEFI Secure Boot отключён: загрузчик можно подменить без цифровой проверки (угроза bootkits).".into(),
                    severity: "medium".into(),
                    fix_hint: "Включите Secure Boot в настройках UEFI/BIOS.".into(),
                    auto_fixable: false,
                });
            }
        }
        // HVCI / Memory Integrity
        let hvci = reg_dword(HKLM, "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", "Enabled");
        if hvci != Some(1) {
            issues.push(SettingsIssue {
                id: "hvci_off".into(),
                title: "Целостность памяти (HVCI) выключена".into(),
                detail: "Защита ядра от неподписанного кода и драйверов отключена — эксплойты ядра проходят легче.".into(),
                severity: "medium".into(),
                fix_hint: "Нажмите «Исправить» — HVCI будет включена (может потребоваться перезагрузка).".into(),
                auto_fixable: true,
            });
        }
        // SMBv1
        if reg_dword(HKLM, "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "SMB1") == Some(1) {
            issues.push(SettingsIssue {
                id: "smb1_on".into(),
                title: "SMBv1 включён".into(),
                detail: "Устаревший протокол SMBv1 уязвим к червям класса EternalBlue/MS17-010.".into(),
                severity: "medium".into(),
                fix_hint: "Нажмите «Исправить» — SMB1 будет выставлен в 0.".into(),
                auto_fixable: true,
            });
        }
        // LLMNR
        if reg_dword(HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableMulticast") != Some(0) {
            issues.push(SettingsIssue {
                id: "llmnr_on".into(),
                title: "LLMNR включён".into(),
                detail: "LLMNR позволяет MITM-атаки в локальной сети (Responder перехват NTLM). В домашних сетях польза спорна.".into(),
                severity: "low".into(),
                fix_hint: "Нажмите «Исправить» — EnableMulticast будет выставлен в 0.".into(),
                auto_fixable: true,
            });
        }
        // TPM
        if let Some(v) = ps_eval("try { (Get-Tpm -ErrorAction Stop).TpmPresent } catch { 'unknown' }") {
            if v.eq_ignore_ascii_case("False") {
                issues.push(SettingsIssue {
                    id: "tpm_missing".into(),
                    title: "TPM не обнаружен".into(),
                    detail: "Нет доверенного платформенного модуля: ключи BitLocker и Windows Hello слабее, шифрование диска уязвимее.".into(),
                    severity: "info".into(),
                    fix_hint: "Включите TPM/PTT в настройках UEFI, если материнская плата его поддерживает.".into(),
                    auto_fixable: false,
                });
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let tpm = std::path::Path::new("/dev/tpmrm0").exists()
            || std::path::Path::new("/dev/tpm0").exists()
            || std::path::Path::new("/sys/class/tpm").exists();
        if !tpm {
            issues.push(SettingsIssue {
                id: "tpm_missing".into(),
                title: "TPM не обнаружен".into(),
                detail: "Нет доверенного платформенного модуля (LUKS2/GRUB могут использовать TPM для sealed keys).".into(),
                severity: "info".into(),
                fix_hint: "Включите TPM в настройках UEFI, если железо поддерживает.".into(),
                auto_fixable: false,
            });
        }
        let debianish = fs::read_to_string("/etc/os-release")
            .map(|t| t.to_lowercase().contains("debian") || t.to_lowercase().contains("ubuntu"))
            .unwrap_or(false);
        if debianish && !std::path::Path::new("/etc/apt/apt.conf.d/20auto-upgrades").exists() {
            issues.push(SettingsIssue {
                id: "unattended_upgrades".into(),
                title: "Нет автоматических обновлений безопасности".into(),
                detail: "unattended-upgrades не настроен: патчи безопасности придётся ставить вручную.".into(),
                severity: "low".into(),
                fix_hint: "apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades".into(),
                auto_fixable: false,
            });
        }
    }
}
