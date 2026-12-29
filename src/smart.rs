//! Smart Scan — one-click overall health check à la Norton Smart Scan /
//! Avast Smart Scan, with a Protection Score (McAfee-style gamification):
//! local file scan of the home directory, running-process scan (with
//! code-signing verdicts), autostart audit, LAN device inventory,
//! vulnerable-package audit, installed-software inventory and a
//! Secure Boot / UEFI status note. Everything is local: no telemetry.

use std::process::ExitCode;

use crate::scanner::{scan_path, ScanOptions, ScanStatus};
use crate::signatures::SignatureDb;

#[derive(Debug, Clone, Default)]
pub struct SmartReport {
    pub score: u32,
    pub files_scanned: usize,
    pub infected: usize,
    pub suspicious: usize,
    pub bad_processes: usize,
    pub unsigned_processes: usize,
    pub startup_enabled: usize,
    pub lan_devices: usize,
    pub lan_suspicious: usize,
    pub cve_findings: usize,
    pub apps_count: usize,
    pub secure_boot: String,
    pub notes: Vec<String>,
}

fn secure_boot_status() -> String {
    #[cfg(windows)]
    {
        // Confirm-SecureBootUEFI needs elevation on some systems; its
        // absence of output is treated as "unknown" rather than failure.
        if let Ok(o) = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "try { if (Confirm-SecureBootUEFI) { 'ON' } else { 'OFF' } } catch { 'UNKNOWN' }",
            ])
            .output()
        {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            return match s.as_str() {
                "ON" => "Secure Boot: ВКЛ".to_string(),
                "OFF" => "Secure Boot: ВЫКЛ — включите в BIOS/UEFI".to_string(),
                _ => "Secure Boot: неизвестно (нужны права администратора)".to_string(),
            };
        }
        "Secure Boot: неизвестно".to_string()
    }
    #[cfg(target_os = "linux")]
    {
        if std::path::Path::new("/sys/firmware/efi").exists() {
            "UEFI-загрузка обнаружена (Legacy/CSM не используется)".to_string()
        } else {
            "Legacy BIOS/CSM загрузка — рекомендуется UEFI + Secure Boot".to_string()
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        "Secure Boot: n/a".to_string()
    }
}

pub fn run_smart() -> Result<SmartReport, String> {
    let mut rep = SmartReport::default();
    let db_path = crate::self_protection::db_path();
    let db = SignatureDb::load(&db_path)?;
    let guard = crate::self_protection::TamperGuard::new();
    let cache = std::sync::Arc::new(std::sync::Mutex::new(crate::cache::ScanCache::load()));
    let opts = ScanOptions {
            use_yara: true,
            use_clam: true,
            use_script_guard: true,
            use_prompt_guard: true,
            use_neural: true,
        deep: false,
        jobs: None,
        use_heuristics: true,
        scan_archives: true,
        cache: Some(cache.clone()),
    };

    // 1) Home directory file scan.
    let home = crate::schedule::home_dir();
    let results = scan_path(&home, &db, &opts, &guard);
    rep.files_scanned = results.len();
    for r in &results {
        match r.status {
            ScanStatus::Infected => rep.infected += 1,
            ScanStatus::Suspicious => rep.suspicious += 1,
            _ => {}
        }
    }
    if let Ok(c) = cache.lock() {
        let _ = c.save();
    }

    // 2) Running processes (+ signatures).
    let procs = crate::procscan::scan_processes(&db);
    rep.bad_processes = procs
        .iter()
        .filter(|p| p.status == "infected" || p.status == "suspicious")
        .count();
    rep.unsigned_processes = procs
        .iter()
        .filter(|p| p.signature.starts_with("без подписи"))
        .count();

    // 3) Autostart entries.
    rep.startup_enabled = crate::startup::list_entries()
        .iter()
        .filter(|e| e.enabled)
        .count();

    // 4) LAN devices.
    let devs = crate::netmon::list_lan_devices();
    rep.lan_devices = devs.len();
    rep.lan_suspicious = devs.iter().filter(|d| !d.complete).count();

    // 5) Vulnerable packages (CVEs).
    match crate::cve::run_audit(None) {
        Ok(audit) => {
            rep.cve_findings = audit.findings.len();
        }
        Err(e) => rep.notes.push(format!("CVE-аудит недоступен: {}", e)),
    }

    // 6) Installed software inventory.
    rep.apps_count = crate::apps::list_apps().len();

    // 7) Boot integrity note.
    rep.secure_boot = secure_boot_status();
    if rep.secure_boot.contains("ВЫКЛ") || rep.secure_boot.contains("Legacy") {
        rep.notes.push(rep.secure_boot.clone());
    }

    // Protection Score (0..=100).
    let mut score: i32 = 100;
    if rep.infected > 0 {
        score -= 40;
        rep.notes.push(format!("активных заражений: {}", rep.infected));
    }
    if rep.bad_processes > 0 {
        score -= 25;
        rep.notes.push(format!("подозрительных процессов: {}", rep.bad_processes));
    }
    if rep.unsigned_processes > 0 {
        score -= 5;
        rep.notes.push(format!(
            "неподписанных процессов из пользовательских папок: {}",
            rep.unsigned_processes
        ));
    }
    if rep.suspicious > 0 {
        score -= (rep.suspicious.min(5) as i32) * 3;
    }
    score -= (rep.cve_findings.min(5) as i32) * 5;
    if rep.lan_suspicious > 0 {
        score -= 10;
        rep.notes.push(format!(
            "устройств в LAN с незавершённым ARP: {}",
            rep.lan_suspicious
        ));
    }
    rep.score = score.clamp(0, 100) as u32;

    crate::history::record(
        "smart",
        "",
        &format!(
            "Smart Scan: score {}, infected {}, bad procs {}, cve {}",
            rep.score, rep.infected, rep.bad_processes, rep.cve_findings
        ),
        if rep.infected > 0 { "alert" } else { "noted" },
    );
    Ok(rep)
}

pub fn print_report(rep: &SmartReport) {
    println!("=== Smart Scan ===");
    println!(
        "Индекс защиты: {}/100 {}",
        rep.score,
        if rep.score >= 90 {
            "(отлично)"
        } else if rep.score >= 70 {
            "(хорошо)"
        } else if rep.score >= 45 {
            "(требует внимания)"
        } else {
            "(критично)"
        }
    );
    println!("Файлов проверено:        {}", rep.files_scanned);
    println!("Заражено:                 {}", rep.infected);
    println!("Подозрительно:            {}", rep.suspicious);
    println!("Плохих процессов:         {}", rep.bad_processes);
    println!("Неподписанных процессов:  {}", rep.unsigned_processes);
    println!("Автозагрузок включено:    {}", rep.startup_enabled);
    println!("Устройств в LAN:          {} (подозрительных: {})", rep.lan_devices, rep.lan_suspicious);
    println!("Уязвимых пакетов (CVE):   {}", rep.cve_findings);
    println!("Установленных программ:   {}", rep.apps_count);
    println!("Загрузка:                 {}", rep.secure_boot);
    for n in &rep.notes {
        println!("  ! {}", n);
    }
}

pub fn run_cli() -> ExitCode {
    println!("[*] Smart Scan: проверяю файлы, процессы, автозагрузку, сеть и пакеты…");
    match run_smart() {
        Ok(rep) => {
            print_report(&rep);
            if rep.infected > 0 || rep.bad_processes > 0 {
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
