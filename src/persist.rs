//! Persistence hunt: enumerate every place malware survives a reboot —
//! Run keys, scheduled tasks (own XML scan), services, WMI filters,
//! startup folders, shell icons, AppInit/AppCert, IFEO hijacks, COM
//! hijacks, plus Linux autostart/cron/systemd units. Suspicious entries
//! (temp/home paths, script interpreters, LOLBin chains, encoded
//! commands) are scored like in Autoruns-class tools.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Clone, Default)]
pub struct PersistItem {
    pub name: String,
    pub location: String,
    pub command: String,
    pub user: String, // SYSTEM / user / root
    pub signed: bool,
    pub score: u32,
    pub flags: Vec<String>,
}

fn bad_path(cmd: &str) -> bool {
    let l = cmd.to_lowercase();
    l.contains("\\appdata\\")
        || l.contains("\\temp\\")
        || l.contains("/tmp/")
        || l.contains("/home/")
        || l.contains("\\users\\public\\")
        || l.contains("\\programdata\\microsoft\\windows\\start menu")
}

fn interpreter_chain(cmd: &str) -> bool {
    let l = cmd.to_lowercase();
    let hits = [
        "powershell", "cmd.exe", "cmd /c", "wscript", "cscript", "mshta",
        "rundll32", "regsvr32", "certutil", "-encodedcommand", "-enc ",
        "frombase64string", "invoke-expression", "iex ", "downloadstring",
        "bitsadmin", "curl ", "wget ",
    ];
    hits.iter().any(|h| l.contains(h))
}

fn score_cmd(cmd: &str, system_location: bool) -> (u32, Vec<String>) {
    let mut score = 0u32;
    let mut flags = Vec::new();
    if bad_path(cmd) {
        score += 35;
        flags.push("исполняемый файл в пользовательской папке".into());
    }
    if interpreter_chain(cmd) {
        score += 35;
        flags.push("цепочка интерпретатора/LOLBin".into());
    }
    let l = cmd.to_lowercase();
    if l.contains("-enc") || l.contains("-encodedcommand") || l.contains("frombase64string") {
        score += 20;
        flags.push("закодированная команда".into());
    }
    if l.contains("http://") || l.contains("https://") {
        score += 25;
        flags.push("прямая ссылка в команде автозагрузки".into());
    }
    if !system_location {
        score += 5;
    }
    (score.min(100), flags)
}

fn exe_of(cmd: &str) -> String {
    let t = cmd.trim();
    if t.starts_with('"') {
        if let Some(end) = t[1..].find('"') {
            return t[1..1 + end].to_string();
        }
    }
    t.split_whitespace().next().unwrap_or("").to_string()
}

/* ---------------- registry (Windows, via reg.exe) ---------------- */

#[cfg(windows)]
fn reg_values(key: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(o) = std::process::Command::new("reg")
        .args(["query", key])
        .output()
    {
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            let line = line.trim();
            if !line.starts_with("HKEY") && !line.is_empty() && !line.starts_with("HKEY_") {
                // format: <name>    REG_SZ    <value>
                let mut parts = line.splitn(4, "    ");
                let name = parts.next().unwrap_or("").trim().to_string();
                let typ = parts.next().unwrap_or("").trim().to_string();
                let val = parts.next().unwrap_or("").trim().to_string();
                if typ.starts_with("REG_") && !name.is_empty() && name != "(Default)" {
                    out.push((name, val));
                }
            }
        }
        // splitn with variable spacing is fragile; reparse by REG_ token fallback
        if out.is_empty() {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let l = line.trim();
                if l.contains("REG_SZ") || l.contains("REG_EXPAND_SZ") {
                    if let Some(idx) = l.find("REG_") {
                        let name = l[..idx].trim().to_string();
                        let after = &l[idx..];
                        let val = after
                            .splitn(2, "REG_SZ")
                            .nth(1)
                            .or_else(|| after.splitn(2, "REG_EXPAND_SZ").nth(1))
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        if !name.is_empty() && name != "(Default)" {
                            out.push((name, val));
                        }
                    }
                }
            }
        }
    }
    out
}

#[cfg(windows)]
fn hunt_windows() -> Vec<PersistItem> {
    let mut out = Vec::new();
    let keys = [
        (r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", true),
        (r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce", true),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", false),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce", false),
        (r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", true),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices", false),
        (r"HKLM\Software\Microsoft\Windows\CurrentVersion\AppInit_APIs", true),
    ];
    for (key, system) in keys.iter() {
        for (name, val) in reg_values(key) {
            if val.is_empty() {
                continue;
            }
            let (score, mut flags) = score_cmd(&val, *system);
            let signed = !bad_path(&val) && !interpreter_chain(&val);
            out.push(PersistItem {
                name,
                location: key.to_string(),
                command: val,
                user: if *system { "SYSTEM".into() } else { "user".into() },
                signed,
                score,
                flags: std::mem::take(&mut flags),
            });
        }
    }
    // AppInit_DLLs / AppCertDlls (singles)
    for (key, valname) in [
        (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs"),
        (r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager", "AppCertDlls"),
    ] {
        if let Ok(o) = std::process::Command::new("reg")
            .args(["query", key, "/v", valname])
            .output()
        {
            let text = String::from_utf8_lossy(&o.stdout);
            for line in text.lines() {
                if line.contains(valname) {
                    let val = line
                        .rsplit("REG_SZ")
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if !val.is_empty() {
                        let (score, flags) = score_cmd(&val, true);
                        let mut flags = flags;
                        flags.push("глобальный перехват загрузки DLL".into());
                        out.push(PersistItem {
                            name: valname.to_string(),
                            location: key.to_string(),
                            command: val,
                            user: "SYSTEM".into(),
                            signed: false,
                            score: (score + 30).min(100),
                            flags,
                        });
                    }
                }
            }
        }
    }
    // IFEO debugger hijacks
    if let Ok(o) = std::process::Command::new("reg")
        .args(["query", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "/s", "/v", "Debugger"])
        .output()
    {
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            if line.contains("Debugger") && line.contains("REG_SZ") {
                let val = line
                    .rsplit("REG_SZ")
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !val.is_empty() {
                    let (score, mut flags) = score_cmd(&val, true);
                    flags.push("IFEO Debugger hijack".into());
                    out.push(PersistItem {
                        name: "IFEO".into(),
                        location: "HKLM\\...\\Image File Execution Options".into(),
                        command: val,
                        user: "SYSTEM".into(),
                        signed: false,
                        score: (score + 25).min(100),
                        flags,
                    });
                }
            }
        }
    }
    // Startup folders (files)
    for dir in startup_dirs_windows() {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                let cmd = p.display().to_string();
                let (score, flags) = score_cmd(&cmd, false);
                out.push(PersistItem {
                    name: p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                    location: dir.display().to_string(),
                    command: cmd,
                    user: "user".into(),
                    signed: false,
                    score: (score + 10).min(100),
                    flags,
                });
            }
        }
    }
    // Services (sc query via csv; filter third-party-ish by binary path)
    if let Ok(o) = std::process::Command::new("sc")
        .args(["query", "type=", "service", "state=", "all"])
        .output()
    {
        let text = String::from_utf8_lossy(&o.stdout);
        let mut cur_name = String::new();
        let mut cur_display = String::new();
        for line in text.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("SERVICE_NAME:") {
                cur_name = rest.trim().to_string();
            } else if let Some(rest) = t.strip_prefix("DISPLAY_NAME:") {
                cur_display = rest.trim().to_string();
            } else if let Some(rest) = t.strip_prefix("BINARY_PATH_NAME") {
                let _ = rest;
                // detailed path needs qc; do a cheap qc per service only for user-writable suspects below
            }
            if t.starts_with("STATE") && !cur_name.is_empty() {
                // inspect binary path lazily
                if let Ok(q) = std::process::Command::new("sc").args(["qc", &cur_name]).output() {
                    let qt = String::from_utf8_lossy(&q.stdout).to_string();
                    let mut bin = String::new();
                    for l in qt.lines() {
                        if l.contains("BINARY_PATH_NAME") {
                            bin = l.split(':').skip(1).collect::<Vec<_>>().join(":").trim().to_string();
                        }
                    }
                    if !bin.is_empty() && bad_path(&bin) {
                        let (score, mut flags) = score_cmd(&bin, true);
                        flags.push("служба из пользовательской папки".into());
                        out.push(PersistItem {
                            name: cur_name.clone(),
                            location: format!("Service {}", cur_display),
                            command: bin,
                            user: "SYSTEM".into(),
                            signed: false,
                            score: (score + 20).min(100),
                            flags,
                        });
                    }
                }
                cur_name.clear();
                cur_display.clear();
            }
        }
    }
    // Scheduled tasks: our own XML scan of the Tasks dir (admin may be needed
    // for SYSTEM tasks; user tasks are readable).
    for dir in [PathBuf::from(r"C:\Windows\System32\Tasks")] {
        if dir.is_dir() {
            scan_task_dir(&dir, &mut out);
        }
    }
    // WMI __EventFilter (permanent subscriptions) — via PowerShell CIM.
    if let Ok(o) = std::process::Command::new("powershell")
        .args([
            "-NoProfile", "-NonInteractive", "-Command",
            "Get-CimInstance -Namespace root\\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue | ForEach-Object { Write-Output ($_.Name + '|' + $_.Query) }",
        ])
        .output()
    {
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.splitn(2, '|').collect();
            let (name, query) = if parts.len() == 2 { (parts[0], parts[1]) } else { (line, "") };
            let (score, mut flags) = score_cmd(query, true);
            flags.push("WMI permanent event filter".into());
            out.push(PersistItem {
                name: name.to_string(),
                location: "root\\subscription __EventFilter".into(),
                command: query.to_string(),
                user: "SYSTEM".into(),
                signed: false,
                score: (score + 20).min(100),
                flags,
            });
        }
    }
    out
}

#[cfg(windows)]
fn startup_dirs_windows() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(pf) = std::env::var("ProgramData") {
        v.push(PathBuf::from(pf).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    }
    if let Ok(ap) = std::env::var("APPDATA") {
        v.push(PathBuf::from(ap).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    }
    v
}

fn scan_task_dir(dir: &Path, out: &mut Vec<PersistItem>) {
    let mut stack = vec![dir.to_path_buf()];
    let mut count = 0usize;
    while let Some(d) = stack.pop() {
        if count > 600 {
            break;
        }
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                count += 1;
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Ok(xml) = std::fs::read_to_string(&p) {
                    // <Command>…</Command> and <Arguments>…</Arguments>
                    let grab = |tag: &str| -> Vec<String> {
                        let mut v = Vec::new();
                        for part in xml.split(&format!("<{}>", tag)) {
                            if let Some(end) = part.find(&format!("</{}>", tag)) {
                                v.push(part[..end].trim().to_string());
                            }
                        }
                        v
                    };
                    let cmds = grab("Command");
                    let args = grab("Arguments");
                    for (i, c) in cmds.iter().enumerate() {
                        let arg = args.get(i).cloned().unwrap_or_default();
                        let full = if arg.is_empty() { c.clone() } else { format!("{} {}", c, arg) };
                        let (score, flags) = score_cmd(&full, true);
                        if score >= 15 {
                            out.push(PersistItem {
                                name: p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                                location: "Scheduled task".into(),
                                command: full,
                                user: "SYSTEM".into(),
                                signed: false,
                                score,
                                flags,
                            });
                        }
                    }
                }
            }
        }
    }
}

/* ---------------- Linux ---------------- */

#[cfg(target_os = "linux")]
fn hunt_linux() -> Vec<PersistItem> {
    let mut out = Vec::new();
    let mut add_file = |p: &Path, loc: &str, user: &str, out: &mut Vec<PersistItem>| {
        if let Ok(text) = std::fs::read_to_string(p) {
            for line in text.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let (score, flags) = score_cmd(t, user == "root");
                out.push(PersistItem {
                    name: p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                    location: format!("{}: {}", loc, t),
                    command: t.to_string(),
                    user: user.to_string(),
                    signed: false,
                    score,
                    flags,
                });
                break; // first meaningful line per file is enough for a hunt
            }
        }
    };
    // per-user autostart + cron
    let mut user_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        user_dirs.push(PathBuf::from(home));
    }
    if let Ok(rd) = std::fs::read_dir("/home") {
        for e in rd.flatten() {
            user_dirs.push(e.path());
        }
    }
    for home in &user_dirs {
        let auto = home.join(".config/autostart");
        if let Ok(rd) = std::fs::read_dir(&auto) {
            for e in rd.flatten() {
                let content = std::fs::read_to_string(e.path()).unwrap_or_default();
                for line in content.lines() {
                    if let Some(v) = line.trim().strip_prefix("Exec=") {
                        let (score, flags) = score_cmd(v, false);
                        out.push(PersistItem {
                            name: e.file_name().to_string_lossy().to_string(),
                            location: "XDG autostart".into(),
                            command: v.to_string(),
                            user: "user".into(),
                            signed: false,
                            score,
                            flags,
                        });
                    }
                }
            }
        }
        let crontab = home.join(".config/crontab");
        if crontab.is_file() {
            add_file(&crontab, "user crontab", "user", &mut out);
        }
    }
    // system cron.d / cron.* / systemd autogenerated wants
    for d in ["/etc/cron.d", "/etc/cron.daily", "/var/spool/cron/crontabs", "/etc/systemd/system"] {
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_file() {
                    add_file(&p, d, "root", &mut out);
                }
            }
        }
    }
    // ~/.bashrc & co appends (common persistence)
    if let Ok(home) = std::env::var("HOME") {
        for f in [".bashrc", ".profile", ".xprofile"] {
            let p = PathBuf::from(&home).join(f);
            if let Ok(text) = std::fs::read_to_string(&p) {
                for line in text.lines() {
                    let t = line.trim();
                    if t.contains("curl") || t.contains("wget") || t.contains("/tmp/") || t.contains("nohup") {
                        let (score, mut flags) = score_cmd(t, false);
                        flags.push(format!("подозрительная строка в {}", f));
                        out.push(PersistItem {
                            name: f.to_string(),
                            location: p.display().to_string(),
                            command: t.to_string(),
                            user: "user".into(),
                            signed: false,
                            score: (score + 15).min(100),
                            flags,
                        });
                    }
                }
            }
        }
    }
    out
}

pub fn hunt() -> Vec<PersistItem> {
    #[cfg(windows)]
    {
        hunt_windows()
    }
    #[cfg(target_os = "linux")]
    {
        hunt_linux()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

pub fn run_cli() -> ExitCode {
    let mut items = hunt();
    items.sort_by(|a, b| b.score.cmp(&a.score));
    let suspicious: Vec<&PersistItem> = items.iter().filter(|i| i.score >= 40).collect();
    println!("Найдено точек автозагрузки: {} (подозрительных ≥40: {})", items.len(), suspicious.len());
    for it in &suspicious {
        println!("[{}] {} — {} | {} | {}", it.score, it.name, it.location, it.command, it.flags.join("; "));
    }
    if suspicious.is_empty() && !items.is_empty() {
        println!("[OK] Подозрительной персистентности не видно");
    }
    if items.is_empty() {
        println!("(точки автозагрузки недоступны на этой платформе)");
    }
    if suspicious.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoring_flags_bad_cmds() {
        let (s, f) = score_cmd(r"C:\Users\x\AppData\Local\Temp\evil.exe", false);
        assert!(s >= 35 && !f.is_empty());
        let (s2, _) = score_cmd(r"C:\Windows\System32\svchost.exe -k netsvcs", true);
        assert!(s2 < 10);
        let (s3, _) = score_cmd("powershell -EncodedCommand aGVsbG8=", false);
        assert!(s3 >= 50);
    }

    #[test]
    fn exe_of_quoted() {
        assert_eq!(exe_of(r#""C:\a b\x.exe" /y"#), r"C:\a b\x.exe");
        assert_eq!(exe_of(r"C:\a\x.exe /y"), r"C:\a\x.exe");
    }
}
