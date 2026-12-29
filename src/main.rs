//! Sentinel AV — open-source antivirus engine written in Rust.
//!
//! Architecture inspired by ClamAV (the well-known GPL open-source
//! antivirus), rewritten from scratch in a memory-safe language:
//! signature database + scanning engine + heuristics + quarantine,
//! with built-in self-protection against tampering.

mod archive;
mod cache;
mod driver;
mod exclusions;
mod history;
mod mail;
mod netmon;
mod procscan;
mod schedule;
mod startup;
mod vt;
mod cleaner;
mod apps;
mod pwcheck;
mod signcheck;
mod smart;
mod totp;
mod vault;
mod tools;
mod urlscan;
mod pe;
mod drivers;
mod sandbox;
mod persist;
mod extaudit;
mod usbaudit;
mod neural;
mod netwatch;
mod pack;
mod usb;
mod config;
mod cve;
mod dns_filter;
mod ed25519;
mod gui;
mod json;
mod net;
mod self_update;
mod timeutil;
mod watch;
mod heuristics;
mod md5;
mod quarantine;
mod report;
mod scanner;
mod self_protection;
mod sha1;
mod sha256;
mod sha512;
mod signatures;
mod update;

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use scanner::{ScanOptions, ScanStatus};
use sha256::sha256_hex;
use signatures::SignatureDb;

/// Directory where Sentinel AV keeps its database, manifest and quarantine.
pub fn data_dir() -> PathBuf {
    // Unix: $HOME/.sentinel-av. Windows: %USERPROFILE%\.sentinel-av,
    // falling back to %APPDATA%\Sentinel AV.
    if let Ok(home) = env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join(".sentinel-av");
        }
    }
    if let Ok(up) = env::var("USERPROFILE") {
        if !up.is_empty() {
            return PathBuf::from(up).join(".sentinel-av");
        }
    }
    if let Ok(ad) = env::var("APPDATA") {
        if !ad.is_empty() {
            return PathBuf::from(ad).join("Sentinel AV");
        }
    }
    PathBuf::from(".sentinel-av")
}

fn print_usage() {
    println!(
        "Sentinel AV v{} — antivirus engine (Rust rewrite of ClamAV's architecture)",
        env!("CARGO_PKG_VERSION")
    );
    println!();
    println!("USAGE:");
    println!("  sentinel-av init                     Create database, integrity manifest and test samples");
    println!("  sentinel-av scan <path> [options]    Scan a file or directory");
    println!("      --quarantine                     Move infected files to quarantine");
    println!("      --no-heuristics                  Disable heuristic analysis");
    println!("      --no-neural                      Disable the neural-network classifier");
    println!("      --no-archive                    Do not unpack/scan inside archives");
    println!("  sentinel-av update                  Pull current signatures from several AV/threat-intel feeds");
    println!("  sentinel-av gui [--port N]               Web GUI dashboard (default http://127.0.0.1:8765)");
    println!("  sentinel-av watch <paths> [--interval S] [--quarantine]  Background auto-check of new/changed files");
    println!("  sentinel-av cve-scan [--ecosystem X]       Check installed packages & settings against the CVE database (OSV)");
    println!("  sentinel-av dns-filter [--port 5353]       Run AdGuard-style DNS filter");
    println!("  sentinel-av dns-check <url|domain>         Vet a link/domain via blocklist + live DNS");
    println!("  sentinel-av self-update [--check]          Signed self-update from GitHub Releases");
    println!("  sentinel-av usb-guard [--quarantine]  Auto-scan newly attached USB media");
    println!("  sentinel-av net-scan                  List LAN devices, flag gateway anomalies");
    println!("  sentinel-av netwatch                  Monitor network for MITM/ARP/DNS anomalies");
    println!("  sentinel-av update --offline <pack>   Import a signed offline signature pack (USB)");
    println!("  sentinel-av driver [--quarantine]  Kernel-driver verdict agent");
    println!("  sentinel-av driver install|start|stop|remove|status");
    println!("  sentinel-av driver push-ips <file>   Push IPv4 blocklist to kernel WFP");
    println!("  sentinel-av exclude list|add|remove <path|ext|hash> <val>");
    println!("  sentinel-av history [--limit N]        Журнал угроз/детектов");
    println!("  sentinel-av startup list|disable|enable Автозагрузка");
    println!("  sentinel-av proc-scan                  Сканирование процессов");
    println!("  sentinel-av proc-kill <pid>            Завершить процесс");
    println!("  sentinel-av net-mon [block <ip>]       Сетевой монитор");
    println!("  sentinel-av schedule ...               Плановые сканирования");
    println!("  sentinel-av mail-scan <eml|mbox>       Проверка почты/вложений");
    println!("  sentinel-av vt <файл|sha256> [--submit] Проверка в VirusTotal (+MalwareBazaar)");
    println!("  sentinel-av vt-scan <путь> [--all]    Локальный скан + облачная проверка хэшей");
    println!("  sentinel-av smart-scan                 Полная проверка + индекс защиты");
    println!("  sentinel-av pwcheck <пароль>           Проверка пароля по breach-базам (HIBP)");
    println!("  sentinel-av clean [--apply] [--days N] Очистка temp-мусора (по умолчанию dry-run)");
    println!("  sentinel-av large <путь> [--min-mb N] Крупные файлы");
    println!("  sentinel-av dupes <путь> [--delete]    Поиск дублей по SHA-256");
    println!("  sentinel-av shred <файлы> [--passes N] Безвозвратное уничтожение файлов");
    println!("  sentinel-av privfind <путь>            Поиск файлов с номерами карт (Luhn)");
    println!("  sentinel-av apps                       Установленные программы");
    println!("  sentinel-av net-devices                Устройства в локальной сети");
    println!("  sentinel-av signcheck <файл>           Проверка цифровой подписи (Windows)");
    println!("  sentinel-av backups [restore <id>]     Rollback-бэкапы из watch --backup");
    println!("  sentinel-av vault init|add|list|show|del|totp  Парольный сейф (шифр., SENTINEL_VAULT_PW)");
    println!("  sentinel-av pwgen [len] [--no-symbols]      Генератор криптостойких паролей");
    println!("  sentinel-av wifi                            Сохранённые Wi-Fi сети (без ключей)");
    println!("  sentinel-av netcheck                        Проверка сети: шлюз, DNS, HTTPS, внешний IP");
    println!("  sentinel-av privacy [--apply]               Кэши браузеров (по умолчанию — отчёт)");
    println!("  sentinel-av urlscan <url>                  Антифишинговый анализ ссылки");
    println!("  sentinel-av wifi-scan                      Аудит Wi-Fi окружения (evil-twin, WEP)");
    println!("  sentinel-av breachcheck <email>            Проверка email по утечкам (HIBP ключ)");
    println!("  sentinel-av camcheck [--deny-all]          Доступ приложений к камере/микрофону");
    println!("  sentinel-av encrypt|decrypt <файл>         Шифрование файлов (SENTINEL_FILE_PW)");
    println!("  sentinel-av kids on|off|status|add|list    Родительский контроль в DNS-фильтре");
    println!("  sentinel-av drivers                      Аудит драйверов ядра и их подписей");
    println!("  sentinel-av sandbox <файл> [--seconds N] Детонация файла в песочнице (только ВМ!)");
    println!("  sentinel-av persist                      Охота на персистентность (автозагрузка/службы/задачи)");
    println!("  sentinel-av extaudit                     Аудит расширений браузеров");
    println!("  sentinel-av usbaudit                     Аудит USB-устройств (BadUSB-эвристики)");
    println!("  sentinel-av nn predict <файлы...>            Оценка файлов нейросетью (ML)");
    println!("  sentinel-av nn train --malware <dir> --clean <dir>  Обучение нейросети на своих сэмплах");
    println!("  sentinel-av selfcheck                Run self-protection checks");
    println!("  sentinel-av quarantine-list          List quarantined files");
    println!("  sentinel-av quarantine-restore <id>  Restore a quarantined file");
    println!("  sentinel-av version                  Show version");
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return ExitCode::from(2);
    }
    match args[1].as_str() {
        "init" => cmd_init(),
        "scan" => cmd_scan(&args[2..]),
        "update" => cmd_update(&args[2..]),
        "gui" => cmd_gui(&args[2..]),
        "watch" => cmd_watch(&args[2..]),
        "cve-scan" => cmd_cve_scan(&args[2..]),
        "dns-filter" => cmd_dns_filter(&args[2..]),
        "dns-check" => cmd_dns_check(&args[2..]),
        "self-update" => self_update::run(args[2..].iter().any(|a| a == "--check")),
        "usb-guard" => cmd_usb_guard(&args[2..]),
        "net-scan" => cmd_net_scan(),
        "netwatch" => cmd_netwatch(),
        "driver" => driver::run_cli(&args[2..]),
        "exclude" => cmd_exclude(&args[2..]),
        "history" => cmd_history(&args[2..]),
        "startup" => cmd_startup(&args[2..]),
        "proc-scan" => cmd_proc_scan(),
        "proc-kill" => cmd_proc_kill(&args[2..]),
        "drivers" => drivers::run_cli(),
        "sandbox" => sandbox::run_cli(&args[2..]),
        "persist" => persist::run_cli(),
        "extaudit" => extaudit::run_cli(),
        "usbaudit" => usbaudit::run_cli(),
        "nn" => neural::run_cli(&args[2..]),
        "net-mon" => cmd_net_mon(&args[2..]),
        "schedule" => schedule::run_cli(&args[2..]),
        "mail-scan" => cmd_mail_scan(&args[2..]),
        "vt" => vt::run_cli(&args[2..]),
        "vt-scan" => vt::run_cli(&args[1..]), // keep the subcommand token for dispatch
        "smart-scan" => smart::run_cli(),
        "pwcheck" => pwcheck::run_cli(&args[2..]),
        "clean" => cmd_clean(&args[2..]),
        "large" => cmd_large(&args[2..]),
        "dupes" => cmd_dupes(&args[2..]),
        "shred" => cmd_shred(&args[2..]),
        "privfind" => cmd_privfind(&args[2..]),
        "apps" => cmd_apps(),
        "net-devices" => cmd_net_devices(),
        "signcheck" => cmd_signcheck(&args[2..]),
        "backups" => cmd_backups(&args[2..]),
        "vault" => vault::run_cli(&args[2..]),
        "pwgen" => tools::run_pwgen_cli(&args[2..]),
        "wifi" => cmd_wifi(),
        "netcheck" => cmd_netcheck(),
        "privacy" => cmd_privacy(&args[2..]),
        "urlscan" => cmd_urlscan(&args[2..]),
        "wifi-scan" => cmd_wifi_scan(),
        "breachcheck" => cmd_breachcheck(&args[2..]),
        "camcheck" => cmd_camcheck(&args[2..]),
        "encrypt" => vault::run_filecrypt_cli(&args[2..], true),
        "decrypt" => vault::run_filecrypt_cli(&args[2..], false),
        "kids" => dns_filter::run_kids_cli(&args[2..]),
        "selfcheck" => cmd_selfcheck(),
        "quarantine-list" => cmd_quarantine_list(),
        "quarantine-restore" => cmd_quarantine_restore(&args[2..]),
        "version" | "-v" | "--version" => {
            println!("Sentinel AV {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("Unknown command: {}", other);
            print_usage();
            ExitCode::from(2)
        }
    }
}

fn cmd_init() -> ExitCode {
    let dir = data_dir();
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!(
            "Failed to create data directory {}: {}",
            dir.display(),
            e
        );
        return ExitCode::FAILURE;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }

    // --- Build signature database ---
    let eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let eicar_hash = sha256_hex(eicar.as_bytes());
    let lines = vec![
        "# Sentinel AV signature database".to_string(),
        "# Format: H|<sha256>|<name>  or  S|<string>|<name>".to_string(),
        "# version: 1.0.0".to_string(),
        format!("H|{}|Test.EICAR", eicar_hash),
        format!("S|{}|Test.EICAR", eicar),
        format!("P|{}|Test.EICAR", "58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A"),
        "S|FAKE-TROJAN-SIGNATURE-7f3a|Test.FakeTrojan".to_string(),
        "S|EVIL-PAYLOAD-MARKER-42|Test.FakeTrojan".to_string(),
    ];
    let body = lines.join("\n");
    let checksum = sha256_hex(body.as_bytes());
    let content = format!("{}\n# sha256: {}\n", body, checksum);
    let db_path = self_protection::db_path();
    if let Err(e) = fs::write(&db_path, &content) {
        eprintln!("Failed to write database: {}", e);
        return ExitCode::FAILURE;
    }
    println!("[+] Signature database created: {}", db_path.display());

    // --- Integrity manifest for the executable (self-protection) ---
    match self_protection::current_exe_hash() {
        Ok(h) => {
            let _ = fs::write(self_protection::manifest_path(), format!("{}\n", h));
            println!("[+] Integrity manifest created for this executable");
        }
        Err(e) => eprintln!("[!] Could not hash executable: {}", e),
    }

    // --- Test samples (safe, standard EICAR + a fake trojan) ---
    let samples = PathBuf::from("test_samples");
    let _ = fs::create_dir_all(&samples);
    let _ = fs::write(samples.join("eicar.txt"), eicar);
    let _ = fs::write(
        samples.join("clean.txt"),
        "This is a harmless text file.\nNothing suspicious here.\n",
    );
    let mut fake = Vec::new();
    fake.extend_from_slice(b"MZ\x90\x00\x03\x00\x00\x00");
    fake.extend_from_slice(
        b"CreateRemoteThread VirtualAllocEx WriteProcessMemory powershell cmd.exe http://evil.example.com",
    );
    fake.extend_from_slice(b"FAKE-TROJAN-SIGNATURE-7f3a EVIL-PAYLOAD-MARKER-42");
    // High-entropy filler to look packed/encrypted.
    let mut x: u32 = 0x12345678;
    for _ in 0..4096 {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        fake.push((x >> 24) as u8);
    }
    let _ = fs::write(samples.join("fake_trojan.bin"), &fake);
    println!("[+] Test samples created in test_samples/ (eicar.txt, fake_trojan.bin, clean.txt)");

    println!("\nRun 'sentinel-av scan test_samples' to test the engine.");
    ExitCode::SUCCESS
}

fn cmd_scan(args: &[String]) -> ExitCode {
    let mut target: Option<PathBuf> = None;
    let mut quarantine_flag = false;
    let mut use_heuristics = true;
    let mut scan_archives = true;
    let mut deep = false;
    let mut use_neural = true;
    let mut jobs: Option<usize> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "--quarantine" => quarantine_flag = true,
            "--no-heuristics" => use_heuristics = false,
            "--no-archive" => scan_archives = false,
            "--deep" => deep = true,
            "--no-neural" => use_neural = false,
            "--jobs" => {
                if let Some(v) = args.get(i + 1) {
                    jobs = v.parse().ok();
                    i += 1;
                }
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            s if s.starts_with("--") => {
                eprintln!("Unknown option: {}", s);
                return ExitCode::from(2);
            }
            s => target = Some(PathBuf::from(s)),
        }
        i += 1;
    }
    let target = match target {
        Some(t) => t,
        None => {
            eprintln!("Missing target path. Usage: sentinel-av scan <path>");
            return ExitCode::from(2);
        }
    };
    if !target.exists() {
        eprintln!("Path does not exist: {}", target.display());
        return ExitCode::FAILURE;
    }

    // Self-protection step 1: verify our own executable hasn't been patched.
    let exe_check = self_protection::verify_executable_integrity();
    if !exe_check.ok {
        eprintln!("[!] SELF-PROTECTION WARNING: {}", exe_check.details);
        eprintln!("[!] Continuing anyway — run 'sentinel-av selfcheck' for details.");
    }

    // Self-protection step 2: load the signature DB (checksum verified inside).
    let db = match SignatureDb::load(&self_protection::db_path()) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("[X] Failed to load signature database: {}", e);
            eprintln!("[X] Refusing to scan with an unverified database (self-protection).");
            return ExitCode::FAILURE;
        }
    };
    println!("[*] Loaded {} signatures (db version {})", db.len(), db.version);

    // Self-protection step 3: single-instance lock.
    if let Err(e) = self_protection::acquire_lock() {
        eprintln!("[X] {}", e);
        return ExitCode::FAILURE;
    }

    // Self-protection step 4: anti-tamper guard watches the DB during the scan.
    let guard = self_protection::TamperGuard::new();
    let cache =
        std::sync::Arc::new(std::sync::Mutex::new(crate::cache::ScanCache::load()));
    let opts = ScanOptions {
            use_neural: use_neural,
        deep,
        jobs,
        use_heuristics,
        scan_archives,
        cache: Some(cache.clone()),
    };
    let results = scanner::scan_path(&target, &db, &opts, &guard);

    if !guard.verify() {
        eprintln!("[X] TAMPERING DETECTED: signature database changed during scan!");
        self_protection::release_lock();
        return ExitCode::FAILURE;
    }

    if let Ok(c) = cache.lock() {
        let _ = c.save();
    }

    for r in &results {
        match r.status {
            ScanStatus::Infected => crate::history::record(
                "scan",
                &r.path.display().to_string(),
                &r.detections.join(", "),
                if quarantine_flag {
                    "quarantined"
                } else {
                    "alert"
                },
            ),
            ScanStatus::Suspicious => crate::history::record(
                "scan",
                &r.path.display().to_string(),
                &r.detections.join(", "),
                "alert",
            ),
            _ => {}
        }
    }

    report::print_results(&results);

    if quarantine_flag {
        let mut moved = 0;
        for r in &results {
            if r.status == ScanStatus::Infected {
                if !r.path.exists() {
                    // Virtual path (member inside an archive): it cannot be
                    // moved separately - quarantine the outer archive as a whole.
                    println!(
                        "[Q] {} is inside an archive - quarantine the archive file itself",
                        r.path.display()
                    );
                    continue;
                }
                match quarantine::quarantine_file(&r.path, &r.sha256, &r.detections) {
                    Ok(entry) => {
                        println!(
                            "[Q] Quarantined {} (id {})",
                            r.path.display(),
                            entry.id
                        );
                        moved += 1;
                    }
                    Err(e) => {
                        eprintln!("[!] Failed to quarantine {}: {}", r.path.display(), e)
                    }
                }
            }
        }
        if moved > 0 {
            println!("[*] {} file(s) moved to quarantine", moved);
        }
    }

    self_protection::release_lock();

    let infected = results
        .iter()
        .filter(|r| r.status == ScanStatus::Infected)
        .count();
    if infected > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn cmd_selfcheck() -> ExitCode {
    println!("Sentinel AV self-protection checks");
    println!("==================================");
    let checks = vec![
        self_protection::verify_executable_integrity(),
        self_protection::verify_database(),
        self_protection::engine_self_test(),
        self_protection::check_data_dir_permissions(),
        self_protection::check_quarantine_permissions(),
    ];
    let mut all_ok = true;
    for c in &checks {
        if c.ok {
            println!("[OK]   {} — {}", c.name, c.details);
        } else {
            println!("[FAIL] {} — {}", c.name, c.details);
            all_ok = false;
        }
    }
    println!();
    if all_ok {
        println!("Self-protection: all checks passed.");
        ExitCode::SUCCESS
    } else {
        println!("Self-protection: SOME CHECKS FAILED — possible tampering!");
        ExitCode::FAILURE
    }
}

fn cmd_quarantine_list() -> ExitCode {
    let entries = quarantine::list_entries();
    if entries.is_empty() {
        println!("Quarantine is empty.");
        return ExitCode::SUCCESS;
    }
    for e in &entries {
        println!(
            "{}  {}  {}  {}",
            e.id, e.sha256, e.detections, e.original_path
        );
    }
    ExitCode::SUCCESS
}

fn cmd_quarantine_restore(args: &[String]) -> ExitCode {
    let id = match args.first() {
        Some(s) => s.clone(),
        None => {
            eprintln!("Usage: sentinel-av quarantine-restore <id>");
            return ExitCode::from(2);
        }
    };
    match quarantine::restore(&id) {
        Ok(path) => {
            println!("[+] Restored to {}", path);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[X] {}", e);
            ExitCode::FAILURE
        }
    }
}

fn cmd_gui(args: &[String]) -> ExitCode {
    let mut port: Option<u16> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--port" && i + 1 < args.len() {
            port = args[i + 1].parse().ok();
            i += 2;
        } else {
            eprintln!("Unknown option: {}", args[i]);
            return ExitCode::from(2);
        }
    }
    let cfg = crate::config::Config::load();
    let port = port.unwrap_or_else(|| cfg.get("gui_port", "8765").parse().unwrap_or(8765));
    gui::run(port)
}

fn cmd_watch(args: &[String]) -> ExitCode {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut interval: Option<u64> = None;
    let mut quarantine_flag = false;
    let mut use_heuristics = true;
    let mut canary_flag = false;
    let mut backup_flag = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--quarantine" => quarantine_flag = true,
            "--canary" => canary_flag = true,
            "--backup" => backup_flag = true,
            "--no-heuristics" => use_heuristics = false,
            "--interval" => {
                if i + 1 >= args.len() {
                    eprintln!("--interval needs a value");
                    return ExitCode::from(2);
                }
                interval = args[i + 1].parse().ok();
                i += 1;
            }
            s if s.starts_with("--") => {
                eprintln!("Unknown option: {}", s);
                return ExitCode::from(2);
            }
            s => paths.push(PathBuf::from(s)),
        }
        i += 1;
    }
    if paths.is_empty() {
        eprintln!("Usage: sentinel-av watch <path>... [--interval S] [--quarantine] [--no-heuristics] [--canary] [--backup]");
        return ExitCode::from(2);
    }
    let cfg = crate::config::Config::load();
    let interval_secs =
        interval.unwrap_or_else(|| cfg.get("watch_interval", "5").parse().unwrap_or(5));
    watch::run_watch(watch::WatchConfig {
        paths,
        interval_secs,
        quarantine: quarantine_flag,
        use_heuristics,
        canary: canary_flag,
        backup: backup_flag,
    })
}

fn cmd_cve_scan(args: &[String]) -> ExitCode {
    let mut ecosystem: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--ecosystem" && i + 1 < args.len() {
            ecosystem = Some(args[i + 1].clone());
            i += 2;
        } else {
            eprintln!("Unknown option: {}", args[i]);
            return ExitCode::from(2);
        }
    }
    cve::run_cli(ecosystem.as_deref())
}

fn cmd_dns_filter(args: &[String]) -> ExitCode {
    let mut port: Option<u16> = None;
    let mut upstream: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().ok();
                i += 1;
            }
            "--upstream" if i + 1 < args.len() => {
                upstream = Some(args[i + 1].clone());
                i += 1;
            }
            s => {
                eprintln!("Unknown option: {}", s);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let cfg = crate::config::Config::load();
    let port: u16 = port
        .unwrap_or_else(|| cfg.get("dns_port", "5353").parse().unwrap_or(5353));
    let upstream =
        upstream.unwrap_or_else(|| cfg.get("dns_upstream", &dns_filter::default_upstream()));
    let filter = Arc::new(dns_filter::DnsFilter::new(upstream.clone()));
    let bind = format!("0.0.0.0:{}", port);
    println!("Sentinel AV DNS-фильтр: слушает {} → upstream {}", bind, upstream);
    println!(
        "Блоклист: {} доменов ({})",
        filter.blocklist.len(),
        dns_filter::blocklist_path().display()
    );
    if filter.blocklist.is_empty() {
        println!("[!] Блоклист пуст — выполните 'sentinel-av update' для загрузки.");
    }
    println!(
        "Укажите DNS 127.0.0.1 (порт {}) в системе/браузере. Ctrl+C — остановить.",
        port
    );
    let stop = Arc::new(AtomicBool::new(false));
    match dns_filter::serve_blocking(filter, &bind, stop) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[X] DNS-фильтр остановлен с ошибкой: {}", e);
            ExitCode::FAILURE
        }
    }
}

fn cmd_dns_check(args: &[String]) -> ExitCode {
    let input = match args.first() {
        Some(s) => s.clone(),
        None => {
            eprintln!("Usage: sentinel-av dns-check <url|domain>");
            return ExitCode::from(2);
        }
    };
    let cfg = crate::config::Config::load();
    let upstream = cfg.get("dns_upstream", &dns_filter::default_upstream());
    let filter = dns_filter::DnsFilter::new(upstream.clone());
    if filter.blocklist.is_empty() {
        println!("[!] Блоклист DNS пуст (выполните 'sentinel-av update'). Только проверка резолва.");
    }
    let report = dns_filter::check_link(&input, &filter, &upstream);
    println!("Ввод:      {}", report.input);
    println!("Домен:     {}", report.domain);
    println!("Блоклист:  {}", if report.blocked { "ЗАБЛОКИРОВАН" } else { "чист" });
    if !report.cnames.is_empty() {
        println!("CNAME:     {}", report.cnames.join(", "));
    }
    if !report.addresses.is_empty() {
        println!("Адреса:    {}", report.addresses.join(", "));
    }
    println!("Вердикт:   {}", report.note);
    if report.blocked {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn cmd_update(args: &[String]) -> ExitCode {
    let i = 0;
    while i < args.len() {
        if args[i] == "--offline" && i + 1 < args.len() {
            return pack::run_cli(std::path::Path::new(&args[i + 1]));
        }
        eprintln!("Unknown option: {}", args[i]);
        return ExitCode::from(2);
    }
    update::run_update()
}

fn cmd_usb_guard(args: &[String]) -> ExitCode {
    let mut quarantine_flag = false;
    for a in args {
        match a.as_str() {
            "--quarantine" => quarantine_flag = true,
            s => {
                eprintln!("Unknown option: {}", s);
                return ExitCode::from(2);
            }
        }
    }
    usb::run_cli(quarantine_flag)
}

fn cmd_net_scan() -> ExitCode {
    netwatch::run_scan_cli()
}

fn cmd_netwatch() -> ExitCode {
    netwatch::run_cli()
}

fn cmd_exclude(args: &[String]) -> ExitCode {
    match args.first().map(|s| s.as_str()) {
        None | Some("list") => {
            let ex = crate::exclusions::snapshot();
            println!("Исключения (пропускаются при сканировании):");
            for p in &ex.paths {
                println!("  path  {}", p);
            }
            for e in &ex.exts {
                println!("  ext   {}", e);
            }
            for h in &ex.hashes {
                println!("  hash  {}", h);
            }
            if ex.is_empty() {
                println!("  (пусто)");
            }
            ExitCode::SUCCESS
        }
        Some("add") => {
            if args.len() < 3 {
                eprintln!("Usage: exclude add <path|ext|hash> <значение>");
                return ExitCode::from(2);
            }
            let value = args[2..].join(" ");
            match crate::exclusions::add_and_save(&args[1], &value) {
                Ok(()) => {
                    println!("Добавлено исключение {}: {}", args[1], value);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[X] {}", e);
                    ExitCode::FAILURE
                }
            }
        }
        Some("remove") => {
            if args.len() < 3 {
                eprintln!("Usage: exclude remove <path|ext|hash> <значение>");
                return ExitCode::from(2);
            }
            let value = args[2..].join(" ");
            if crate::exclusions::remove_and_save(&args[1], &value) {
                println!("Удалено исключение {}: {}", args[1], value);
                ExitCode::SUCCESS
            } else {
                eprintln!("[X] не найдено в исключениях");
                ExitCode::FAILURE
            }
        }
        Some(_) => {
            eprintln!("Usage: exclude list|add|remove <path|ext|hash> <value>");
            ExitCode::from(2)
        }
    }
}

fn cmd_history(args: &[String]) -> ExitCode {
    let mut limit = 30usize;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--limit" && i + 1 < args.len() {
            limit = args[i + 1].parse().unwrap_or(limit);
            i += 1;
        }
        i += 1;
    }
    let events = crate::history::recent(&crate::history::read_all(), limit);
    if events.is_empty() {
        println!("Журнал событий пуст. Детекты появятся после сканирований/watch/драйвера.");
        return ExitCode::SUCCESS;
    }
    for e in &events {
        println!(
            "{} [{}/{}] {} {}",
            crate::timeutil::format_iso(e.ts),
            e.kind,
            e.action,
            e.path,
            e.detail
        );
    }
    ExitCode::SUCCESS
}

fn cmd_startup(args: &[String]) -> ExitCode {
    let entries = crate::startup::list_entries();
    match args.first().map(|s| s.as_str()) {
        None | Some("list") => {
            if entries.is_empty() {
                println!("Записей автозагрузки не найдено.");
            }
            for (i, e) in entries.iter().enumerate() {
                println!(
                    "{:3}. [{}] {} — {}",
                    i,
                    if e.enabled { "ON " } else { "OFF" },
                    e.name,
                    e.command
                );
                println!("      источник: {} | id: {}", e.location, e.id);
            }
            ExitCode::SUCCESS
        }
        Some("disable") | Some("enable") => {
            let enable = args[0] == "enable";
            let spec = match args.get(1) {
                Some(s) => s.clone(),
                None => {
                    eprintln!("Usage: startup {} <номер|имя|id>", args[0]);
                    return ExitCode::from(2);
                }
            };
            let found = entries
                .iter()
                .enumerate()
                .find(|(i, e)| {
                    spec.parse::<usize>().map(|n| n == *i).unwrap_or(false)
                        || e.id == spec
                        || e.name.eq_ignore_ascii_case(&spec)
                })
                .map(|(_, e)| e.id.clone());
            match found {
                Some(id) => match crate::startup::set_enabled(&id, enable) {
                    Ok(()) => {
                        println!("{}: {}", if enable { "Включено" } else { "Отключено" }, id);
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("[X] {}", e);
                        ExitCode::FAILURE
                    }
                },
                None => {
                    eprintln!("[X] запись не найдена: {}", spec);
                    ExitCode::FAILURE
                }
            }
        }
        Some(_) => {
            eprintln!("Usage: startup list|disable <номер|имя>|enable <номер|имя>");
            ExitCode::from(2)
        }
    }
}

fn load_db_or_fail() -> Result<signatures::SignatureDb, ExitCode> {
    match signatures::SignatureDb::load(&self_protection::db_path()) {
        Ok(db) => Ok(db),
        Err(e) => {
            eprintln!("[X] Failed to load signature database: {}", e);
            Err(ExitCode::FAILURE)
        }
    }
}

fn cmd_proc_scan() -> ExitCode {
    let db = match load_db_or_fail() {
        Ok(db) => db,
        Err(c) => return c,
    };
    println!("[*] Сканирую образы запущенных процессов...");
    let results = crate::procscan::scan_processes(&db);
    let mut bad = 0;
    for r in &results {
        if r.status == "infected" || r.status == "suspicious" {
            bad += 1;
            println!(
                "[{}] pid {} {} — {} | {}",
                r.status.to_uppercase(),
                r.pid,
                r.name,
                r.image,
                r.detections.join(", ")
            );
            crate::history::record("procscan", &r.image, &r.detections.join(", "), "alert");
        }
    }
    println!(
        "[*] Проверено процессов: {} (подозрительных образов: {})",
        results.len(),
        bad
    );
    if bad > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn cmd_proc_kill(args: &[String]) -> ExitCode {
    let pid: u32 = match args.first().and_then(|s| s.parse().ok()) {
        Some(p) => p,
        None => {
            eprintln!("Usage: proc-kill <pid>");
            return ExitCode::from(2);
        }
    };
    match crate::procscan::kill_process(pid) {
        Ok(()) => {
            println!("Процесс {} завершён.", pid);
            crate::history::record("procscan", "", &format!("killed pid {}", pid), "noted");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[X] {}", e);
            ExitCode::FAILURE
        }
    }
}

fn cmd_net_mon(args: &[String]) -> ExitCode {
    if args.first().map(|s| s.as_str()) == Some("block") {
        let ip = match args.get(1) {
            Some(s) => s.clone(),
            None => {
                eprintln!("Usage: net-mon block <IPv4>");
                return ExitCode::from(2);
            }
        };
        return match crate::netmon::block_ip(&ip) {
            Ok(n) => {
                println!(
                    "{} заблокирован (всего в списке: {}). Применено к драйверу/файрволу.",
                    ip, n
                );
                crate::history::record("netmon", &ip, "ip blocked", "blocked");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[X] {}", e);
                ExitCode::FAILURE
            }
        };
    }
    let conns = crate::netmon::list_connections();
    println!(
        "{:<6} {:<30} {:<30} {:<12} {:<7} {}",
        "ПРОТ", "ЛОКАЛЬНЫЙ", "УДАЛЁННЫЙ", "СОСТОЯНИЕ", "PID", "ПРОЦЕСС"
    );
    for c in &conns {
        println!(
            "{:<6} {:<30} {:<30} {:<12} {:<7} {}",
            c.proto, c.local, c.remote, c.state, c.pid, c.process
        );
    }
    println!("[*] Соединений: {}", conns.len());
    ExitCode::SUCCESS
}

fn cmd_mail_scan(args: &[String]) -> ExitCode {
    let target = match args.first() {
        Some(s) => PathBuf::from(s),
        None => {
            eprintln!("Usage: mail-scan <файл.eml|.mbox>");
            return ExitCode::from(2);
        }
    };
    if !target.exists() {
        eprintln!("Path does not exist: {}", target.display());
        return ExitCode::FAILURE;
    }
    let db = match load_db_or_fail() {
        Ok(db) => db,
        Err(c) => return c,
    };
    let opts = ScanOptions {
            use_neural: true,
        deep: false,
        jobs: None,
        use_heuristics: true,
        scan_archives: true,
        cache: None,
    };
    let findings = crate::mail::scan_mail(&target, &db, &opts);
    if findings.is_empty() {
        println!("[OK] Опасных вложений не найдено: {}", target.display());
        return ExitCode::SUCCESS;
    }
    for f in &findings {
        println!(
            "[{}] {} — {}",
            f.status.to_uppercase(),
            f.part,
            f.detections.join(", ")
        );
        crate::history::record(
            "mail",
            &target.display().to_string(),
            &format!("{}: {}", f.part, f.detections.join(", ")),
            "alert",
        );
    }
    ExitCode::from(1)
}

fn cmd_clean(args: &[String]) -> ExitCode {
    let mut apply = false;
    let mut days: u64 = 7;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--apply" => apply = true,
            "--days" => {
                if let Some(v) = args.get(i + 1) {
                    days = v.parse().unwrap_or(days);
                    i += 1;
                }
            }
            other => {
                eprintln!("clean: неизвестный параметр {}", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let age = std::time::Duration::from_secs(days.saturating_mul(86400));
    let rep = crate::cleaner::clean_temp(apply, age);
    if apply {
        println!(
            "[clean] удалено файлов: {} (освобождено {})",
            rep.deleted,
            crate::cleaner::human_size(rep.freed_bytes)
        );
        if rep.deleted > 0 {
            crate::history::record(
                "cleaner",
                "",
                &format!("temp cleaned: {} files, {}", rep.deleted, crate::cleaner::human_size(rep.freed_bytes)),
                "noted",
            );
        }
    } else {
        println!(
            "[clean] dry-run: кандидатов старше {} дн.: {} (освободится~{})",
            days,
            rep.candidates,
            crate::cleaner::human_size(rep.would_free_bytes)
        );
        println!("[clean] для удаления: sentinel-av clean --apply --days {}", days);
    }
    ExitCode::SUCCESS
}

fn cmd_large(args: &[String]) -> ExitCode {
    let mut min_mb: u64 = 100;
    let mut limit = 30usize;
    let mut path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--min-mb" => {
                if let Some(v) = args.get(i + 1) {
                    min_mb = v.parse().unwrap_or(min_mb);
                    i += 1;
                }
            }
            "--limit" => {
                if let Some(v) = args.get(i + 1) {
                    limit = v.parse().unwrap_or(limit);
                    i += 1;
                }
            }
            s if s.starts_with("--") => {
                eprintln!("large: неизвестный параметр {}", s);
                return ExitCode::from(2);
            }
            s => path = Some(PathBuf::from(s)),
        }
        i += 1;
    }
    let path = match path {
        Some(p) => p,
        None => {
            eprintln!("Usage: large <путь> [--min-mb N] [--limit N]");
            return ExitCode::from(2);
        }
    };
    let files = crate::cleaner::large_files(&path, min_mb.saturating_mul(1024 * 1024), limit);
    for f in &files {
        println!("{:>12}  {}", crate::cleaner::human_size(f.size), f.path.display());
    }
    println!("[*] Показано {} (порог {} МБ)", files.len(), min_mb);
    ExitCode::SUCCESS
}

fn cmd_dupes(args: &[String]) -> ExitCode {
    let delete = args.iter().any(|a| a == "--delete");
    let path = match args.iter().find(|a| !a.starts_with("--")) {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("Usage: dupes <путь> [--delete]  (оставляет первый экземпляр)");
            return ExitCode::from(2);
        }
    };
    let groups = crate::cleaner::find_dupes(&path, 1024);
    if groups.is_empty() {
        println!("[OK] Дублей не найдено в {}", path.display());
        return ExitCode::SUCCESS;
    }
    let mut saving: u64 = 0;
    let mut freed: u64 = 0;
    for g in &groups {
        saving += g.size * (g.paths.len() as u64 - 1);
        println!("[{}] {} копий × {}", g.sha256.chars().take(12).collect::<String>(), g.paths.len(), crate::cleaner::human_size(g.size));
        for (i, p) in g.paths.iter().enumerate() {
            println!("    {}{}", if i == 0 { "keep: " } else { "      " }, p.display());
        }
        if delete {
            for p in g.paths.iter().skip(1) {
                if std::fs::remove_file(p).is_ok() {
                    freed += g.size;
                }
            }
        }
    }
    if delete {
        println!("[*] Удалено дублей, освобождено {}", crate::cleaner::human_size(freed));
        crate::history::record("cleaner", &path.display().to_string(), &format!("dupes deleted, freed {}", crate::cleaner::human_size(freed)), "noted");
    } else {
        println!("[*] Потенциальная экономия: {}. Для удаления: dupes {} --delete", crate::cleaner::human_size(saving), path.display());
    }
    ExitCode::SUCCESS
}

fn cmd_shred(args: &[String]) -> ExitCode {
    let mut passes: u32 = 3;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--passes" => {
                if let Some(v) = args.get(i + 1) {
                    passes = v.parse().unwrap_or(passes);
                    i += 1;
                }
            }
            s if s.starts_with("--") => {
                eprintln!("shred: неизвестный параметр {}", s);
                return ExitCode::from(2);
            }
            s => files.push(PathBuf::from(s)),
        }
        i += 1;
    }
    if files.is_empty() {
        eprintln!("Usage: shred <файл...> [--passes N]");
        return ExitCode::from(2);
    }
    let mut rc = ExitCode::SUCCESS;
    for f in &files {
        if !f.is_file() {
            eprintln!("[X] не файл: {}", f.display());
            rc = ExitCode::FAILURE;
            continue;
        }
        match crate::cleaner::shred_file(f, passes) {
            Ok(n) => {
                println!("[shred] {} ({} Б, {} проход(а)) уничтожен", f.display(), n, passes);
                crate::history::record("cleaner", &f.display().to_string(), "file shredded", "noted");
            }
            Err(e) => {
                eprintln!("[X] {}: {}", f.display(), e);
                rc = ExitCode::FAILURE;
            }
        }
    }
    rc
}

fn cmd_privfind(args: &[String]) -> ExitCode {
    let path = match args.first() {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("Usage: privfind <путь>");
            return ExitCode::from(2);
        }
    };
    let hits = crate::cleaner::find_card_files(&path, 200);
    if hits.is_empty() {
        println!("[OK] Файлов с похожими на номера карт последовательностями не найдено.");
        return ExitCode::SUCCESS;
    }
    println!("[!] Найдено файлов с Luhn-валидными номерами карт (номера не выводятся):");
    for h in &hits {
        println!("  {}", h.display());
        crate::history::record("privfind", &h.display().to_string(), "possible payment card data", "alert");
    }
    println!("[*] Проверьте эти файлы: при необходимости зашифруйте или уничтожьте (shred).");
    ExitCode::from(1)
}

fn cmd_apps() -> ExitCode {
    let apps = crate::apps::list_apps();
    println!("Установлено программ: {}", apps.len());
    for a in &apps {
        println!("  {:<40} {:<20} {}", a.name, a.version, a.publisher);
    }
    ExitCode::SUCCESS
}

fn cmd_net_devices() -> ExitCode {
    let devs = crate::netmon::list_lan_devices();
    println!("{:<16} {:<18} {:<28} {:<10} {}", "IP", "MAC", "Вендор", "Интерфейс", "Статус");
    for d in &devs {
        println!(
            "{:<16} {:<18} {:<28} {:<10} {}",
            d.ip,
            d.mac,
            d.vendor,
            d.iface,
            if d.complete { "ok" } else { "неполный ARP" }
        );
    }
    println!("[*] Устройств: {}", devs.len());
    ExitCode::SUCCESS
}

fn cmd_signcheck(args: &[String]) -> ExitCode {
    let target = match args.first() {
        Some(t) => PathBuf::from(t),
        None => {
            eprintln!("Usage: signcheck <файл>");
            return ExitCode::from(2);
        }
    };
    if !target.exists() {
        eprintln!("[X] не существует: {}", target.display());
        return ExitCode::FAILURE;
    }
    match crate::signcheck::check(&target) {
        Some(s) => {
            println!("{}: {}", target.display(), s.describe());
            if !s.publisher.is_empty() {
                println!("  издатель: {}", s.publisher);
            }
            if s.status.eq_ignore_ascii_case("NotSigned") {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        None => {
            #[cfg(windows)]
            println!("Не удалось проверить подпись (PowerShell недоступен).");
            #[cfg(not(windows))]
            println!("Проверка Authenticode доступна только на Windows.");
            ExitCode::SUCCESS
        }
    }
}

fn cmd_backups(args: &[String]) -> ExitCode {
    match args.first().map(|s| s.as_str()) {
        Some("restore") => {
            let id = match args.get(1) {
                Some(i) => i.clone(),
                None => {
                    eprintln!("Usage: backups restore <id>");
                    return ExitCode::from(2);
                }
            };
            match crate::watch::restore_backup(&id) {
                Ok(orig) => {
                    println!("Восстановлено: {}", orig);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[X] {}", e);
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            let list = crate::watch::list_backups();
            if list.is_empty() {
                println!("Бэкапов нет. Включите снапшоты: sentinel-av watch <папки> --backup");
                return ExitCode::SUCCESS;
            }
            for b in &list {
                println!(
                    "{}  {}  {:>10}  ← {}",
                    crate::timeutil::format_iso(b.ts),
                    b.id,
                    crate::cleaner::human_size(b.size),
                    b.original
                );
            }
            println!("[*] Всего снапшотов: {}. Восстановление: backups restore <id>", list.len());
            ExitCode::SUCCESS
        }
    }
}

fn cmd_wifi() -> ExitCode {
    let nets = crate::tools::list_wifi();
    println!("Сохранённых сетей: {}", nets.len());
    for n in &nets {
        println!("  {:<36} {}", n.ssid, n.auth);
    }
    if nets.is_empty() {
        println!("  (не найдено или платформа не поддерживается)");
    }
    ExitCode::SUCCESS
}

fn cmd_netcheck() -> ExitCode {
    println!("[*] Проверяю сеть…");
    let nc = crate::tools::run_netcheck();
    println!("Локальный IP:   {}", nc.local_ip);
    println!("Шлюз:           {}", nc.gateway);
    match nc.dns_ms {
        Some(ms) => println!("DNS (example.com): {} мс", ms),
        None => println!("DNS (example.com): не разрешается"),
    }
    if nc.https_code.is_empty() {
        println!("HTTPS example.com: недоступен");
    } else {
        println!(
            "HTTPS example.com: HTTP {} ({} мс)",
            nc.https_code,
            nc.https_ms.map(|m| m.to_string()).unwrap_or_else(|| "?".into())
        );
    }
    if !nc.external_ip.is_empty() {
        println!("Внешний IP:     {}", nc.external_ip);
    }
    let ok = nc.dns_ms.is_some() && nc.https_code == "200";
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_privacy(args: &[String]) -> ExitCode {
    let apply = args.iter().any(|a| a == "--apply");
    let dirs = crate::cleaner::privacy_report();
    let total: u64 = dirs.iter().map(|d| d.bytes).sum();
    if dirs.is_empty() {
        println!("[OK] Кэши браузеров не найдены.");
        return ExitCode::SUCCESS;
    }
    for d in &dirs {
        println!(
            "{:<22} {:>12}  {} файл(ов)  {}",
            d.label,
            crate::cleaner::human_size(d.bytes),
            d.files,
            d.path.display()
        );
    }
    println!("[*] Итого кэшей: {}", crate::cleaner::human_size(total));
    if apply {
        let (files, freed) = crate::cleaner::clean_privacy();
        println!(
            "[clean] Удалено файлов: {} (освобождено {})",
            files,
            crate::cleaner::human_size(freed)
        );
        crate::history::record(
            "cleaner",
            "",
            &format!("browser caches cleaned: {} files, {}", files, crate::cleaner::human_size(freed)),
            "noted",
        );
    } else {
        println!("[*] Для очистки: sentinel-av privacy --apply");
    }
    ExitCode::SUCCESS
}

fn cmd_urlscan(args: &[String]) -> ExitCode {
    let url = match args.first() {
        Some(u) => u.clone(),
        None => {
            eprintln!("Usage: urlscan <url>");
            return ExitCode::from(2);
        }
    };
    println!("[*] Анализирую {} …", url);
    let rep = crate::urlscan::scan_url(&url);
    let verdict_ru = match rep.verdict.as_str() {
        "dangerous" => "ОПАСНО",
        "suspicious" => "ПОДОЗРИТЕЛЬНО",
        _ => "низкий риск",
    };
    println!("Вердикт: {} (оценка {}/100)", verdict_ru, rep.score);
    if rep.dns_blocked {
        println!("  ! домен в блоклисте Sentinel AV");
    }
    if !rep.http_code.is_empty() {
        println!("HTTP: {} → {}", rep.http_code, if rep.final_url.is_empty() { url.as_str() } else { &rep.final_url });
    }
    for s in &rep.signals {
        println!("  ! {}", s);
    }
    if rep.verdict == "dangerous" {
        crate::history::record("urlscan", &url, &format!("dangerous URL score {}", rep.score), "alert");
        ExitCode::from(1)
    } else if rep.verdict == "suspicious" {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn cmd_wifi_scan() -> ExitCode {
    let aps = crate::tools::scan_wifi_env();
    if aps.is_empty() {
        println!("Видимые сети не найдены (нет Wi-Fi адаптера или nmcli/netsh недоступен).");
        return ExitCode::SUCCESS;
    }
    println!("Видимых точек: {}", aps.len());
    for a in &aps {
        println!(
            "  {:<28} {:<18} {:>4}%  кан. {:<4} {}",
            a.ssid, a.bssid, a.signal, a.channel, a.auth
        );
    }
    let warns = crate::tools::analyze_env(&aps);
    for w in &warns {
        println!("  ! {}", w);
    }
    if warns.is_empty() {
        println!("[OK] Проблем в окружении не видно");
    }
    ExitCode::SUCCESS
}

fn cmd_breachcheck(args: &[String]) -> ExitCode {
    let email = match args.first() {
        Some(e) => e.clone(),
        None => {
            eprintln!("Usage: breachcheck <email>");
            return ExitCode::from(2);
        }
    };
    if !email.contains('@') {
        eprintln!("[X] Похоже не на email: {}", email);
        return ExitCode::from(2);
    }
    match crate::tools::breachcheck_email(&email) {
        Ok(names) => {
            if names.is_empty() {
                println!("[OK] {} не найден в утечках HIBP", email);
                ExitCode::SUCCESS
            } else {
                println!("[!] {} найден в утечках ({}): {}", email, names.len(), names.join(", "));
                crate::history::record("breachcheck", &email, &format!("found in {} breaches", names.len()), "alert");
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("[X] {}", e);
            ExitCode::FAILURE
        }
    }
}

fn cmd_camcheck(args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "--deny-all") {
        return match crate::tools::deny_all_cams() {
            Ok(m) => {
                println!("[OK] {}", m);
                crate::history::record("camcheck", "", "webcam/mic access denied for all apps", "noted");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[X] {}", e);
                ExitCode::FAILURE
            }
        };
    }
    let apps = crate::tools::list_cam_apps();
    if apps.is_empty() {
        println!("Записи о доступе к камере/микрофону не найдены (или платформа не поддерживается).");
        return ExitCode::SUCCESS;
    }
    for a in &apps {
        println!("  {:<12} {:<55} {}", a.kind, a.app, if a.consent.is_empty() { "—" } else { &a.consent });
    }
    println!("[*] Запретить всем: sentinel-av camcheck --deny-all (Windows)");
    ExitCode::SUCCESS
}
