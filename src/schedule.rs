//! Scheduled scans: run full scans on a timer (every N hours or daily at
//! HH:MM) over configured paths. Config in data_dir/schedule.json;
//! `sentinel-av schedule` runs the foreground daemon, the GUI edits the
//! same config and can trigger an immediate run.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use crate::scanner::{scan_path, ScanOptions, ScanStatus};
use crate::signatures::SignatureDb;

#[derive(Debug, Clone)]
pub struct ScheduleCfg {
    pub enabled: bool,
    pub every_hours: u64,
    pub daily_at: String, // "HH:MM" (local-ish UTC) or empty
    pub paths: Vec<String>,
    pub last_run: i64,
}

impl Default for ScheduleCfg {
    fn default() -> Self {
        ScheduleCfg {
            enabled: false,
            every_hours: 24,
            daily_at: String::new(),
            paths: Vec::new(),
            last_run: 0,
        }
    }
}

fn cfg_path() -> PathBuf {
    crate::data_dir().join("schedule.json")
}

pub fn load() -> ScheduleCfg {
    let text = match fs::read_to_string(cfg_path()) {
        Ok(t) => t,
        Err(_) => return ScheduleCfg::default(),
    };
    let v = match crate::json::parse(&text) {
        Ok(v) => v,
        Err(_) => return ScheduleCfg::default(),
    };
    let getb = |k: &str| v.get(k).map(|x| matches!(x, crate::json::Json::Bool(true))).unwrap_or(false);
    let gets = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let paths = v
        .get("paths")
        .and_then(|x| x.as_arr())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    ScheduleCfg {
        enabled: getb("enabled"),
        every_hours: v.get("every_hours").and_then(|x| x.as_f64()).unwrap_or(24.0) as u64,
        daily_at: gets("daily_at"),
        paths,
        last_run: v.get("last_run").and_then(|x| x.as_f64()).unwrap_or(0.0) as i64,
    }
}

pub fn save(cfg: &ScheduleCfg) -> std::io::Result<()> {
    if let Some(parent) = cfg_path().parent() {
        fs::create_dir_all(parent)?;
    }
    let paths: Vec<String> = cfg
        .paths
        .iter()
        .map(|p| format!("\"{}\"", crate::json::escape(p)))
        .collect();
    let text = format!(
        "{{\"enabled\":{},\"every_hours\":{},\"daily_at\":\"{}\",\"paths\":[{}],\"last_run\":{}}}",
        cfg.enabled,
        cfg.every_hours,
        crate::json::escape(&cfg.daily_at),
        paths.join(","),
        cfg.last_run
    );
    fs::write(cfg_path(), text)
}

fn parse_hhmm(s: &str) -> Option<(i64, i64)> {
    let (h, m) = s.split_once(':')?;
    Some((h.trim().parse().ok()?, m.trim().parse().ok()?))
}

impl ScheduleCfg {
    pub fn due(&self, now: i64) -> bool {
        if !self.enabled {
            return false;
        }
        if self.last_run == 0 {
            return true;
        }
        if let Some((hh, mm)) = parse_hhmm(&self.daily_at) {
            if (0..24).contains(&hh) && (0..60).contains(&mm) {
                let day_start = now.div_euclid(86400) * 86400;
                // NOTE: day boundaries are UTC; format_iso shows the same
                // clock, so "daily at 03:00" means 03:00 UTC here. Good
                // enough for an unattended AV schedule; the GUI says UTC.
                let sched = day_start + hh * 3600 + mm * 60;
                return now >= sched && self.last_run < sched;
            }
        }
        if self.every_hours > 0 {
            return now - self.last_run >= (self.every_hours as i64) * 3600;
        }
        false
    }

    pub fn target_paths(&self) -> Vec<PathBuf> {
        if !self.paths.is_empty() {
            return self.paths.iter().map(PathBuf::from).collect();
        }
        vec![home_dir()]
    }
}

pub fn home_dir() -> PathBuf {
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    if let Ok(h) = std::env::var("USERPROFILE") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    PathBuf::from(".")
}

#[derive(Debug, Default, Clone)]
pub struct RunSummary {
    pub files: usize,
    pub infected: usize,
    pub suspicious: usize,
    pub errors: usize,
    pub took_secs: u64,
}

/// Run one scheduled scan now (loads a fresh DB, records history, updates
/// last_run). Paths come from cfg (empty = home dir).
pub fn run_once(cfg: &mut ScheduleCfg) -> Result<RunSummary, String> {
    let started = std::time::Instant::now();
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
    let mut sum = RunSummary::default();
    for p in cfg.target_paths() {
        if !p.exists() {
            continue;
        }
        let results = scan_path(&p, &db, &opts, &guard);
        sum.files += results.len();
        for r in &results {
            match r.status {
                ScanStatus::Infected => {
                    sum.infected += 1;
                    crate::history::record("schedule", &r.path.display().to_string(), &r.detections.join(", "), "alert");
                }
                ScanStatus::Suspicious => {
                    sum.suspicious += 1;
                    crate::history::record("schedule", &r.path.display().to_string(), &r.detections.join(", "), "alert");
                }
                ScanStatus::Error => sum.errors += 1,
                _ => {}
            }
        }
    }
    if let Ok(c) = cache.lock() {
        let _ = c.save();
    }
    sum.took_secs = started.elapsed().as_secs();
    cfg.last_run = crate::timeutil::now_unix();
    let _ = save(cfg);
    let detail = format!(
        "файлов: {}, заражено: {}, подозрительно: {}, ошибок: {}, время: {}с",
        sum.files, sum.infected, sum.suspicious, sum.errors, sum.took_secs
    );
    crate::history::record("schedule", "", &detail, "noted");
    Ok(sum)
}

pub fn run_daemon() -> ExitCode {
    println!("[schedule] демон запущен (Ctrl+C — остановить)");
    println!("[schedule] правьте расписание: sentinel-av schedule set ... или через GUI");
    loop {
        std::thread::sleep(Duration::from_secs(20));
        let mut cfg = load();
        if cfg.due(crate::timeutil::now_unix()) {
            println!(
                "[schedule] {} запускаю плановое сканирование...",
                crate::timeutil::now_iso()
            );
            match run_once(&mut cfg) {
                Ok(s) => println!(
                    "[schedule] готово: файлов {}, заражено {}, подозрительно {} ({}с)",
                    s.files, s.infected, s.suspicious, s.took_secs
                ),
                Err(e) => eprintln!("[schedule] ошибка сканирования: {}", e),
            }
        }
    }
}

fn print_cfg(cfg: &ScheduleCfg) {
    println!("Расписание сканирований:");
    println!("  включено:     {}", if cfg.enabled { "да" } else { "нет" });
    if !cfg.daily_at.is_empty() {
        println!("  ежедневно в:  {} (UTC)", cfg.daily_at);
    } else {
        println!("  интервал:     каждые {} ч", cfg.every_hours);
    }
    println!(
        "  пути:         {}",
        if cfg.paths.is_empty() {
            "(домашняя папка)".to_string()
        } else {
            cfg.paths.join(", ")
        }
    );
    println!(
        "  прошлый запуск: {}",
        if cfg.last_run > 0 {
            crate::timeutil::format_iso(cfg.last_run)
        } else {
            "никогда".to_string()
        }
    );
}

pub fn run_cli(args: &[String]) -> ExitCode {
    let mut cfg = load();
    match args.first().map(|s| s.as_str()) {
        None => run_daemon(),
        Some("status") => {
            print_cfg(&cfg);
            ExitCode::SUCCESS
        }
        Some("run-now") => match run_once(&mut cfg) {
            Ok(s) => {
                println!(
                    "Готово: файлов {}, заражено {}, подозрительно {}, ошибок {} ({}с)",
                    s.files, s.infected, s.suspicious, s.errors, s.took_secs
                );
                if s.infected > 0 {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                }
            }
            Err(e) => {
                eprintln!("[X] {}", e);
                ExitCode::FAILURE
            }
        },
        Some("set") => {
            let mut i = 1;
            let mut changed = false;
            while i < args.len() {
                match args[i].as_str() {
                    "--enable" => {
                        cfg.enabled = true;
                        changed = true;
                    }
                    "--disable" => {
                        cfg.enabled = false;
                        changed = true;
                    }
                    "--every" => {
                        if let Some(v) = args.get(i + 1) {
                            cfg.every_hours = v.parse().unwrap_or(cfg.every_hours);
                            cfg.daily_at.clear();
                            changed = true;
                            i += 1;
                        }
                    }
                    "--daily" => {
                        if let Some(v) = args.get(i + 1) {
                            cfg.daily_at = v.clone();
                            changed = true;
                            i += 1;
                        }
                    }
                    "--path" => {
                        if let Some(v) = args.get(i + 1) {
                            if !cfg.paths.contains(v) {
                                cfg.paths.push(v.clone());
                            }
                            changed = true;
                            i += 1;
                        }
                    }
                    "--clear-paths" => {
                        cfg.paths.clear();
                        changed = true;
                    }
                    other => {
                        eprintln!("неизвестный параметр: {}", other);
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            if changed {
                if let Err(e) = save(&cfg) {
                    eprintln!("[X] {}", e);
                    return ExitCode::FAILURE;
                }
            }
            print_cfg(&cfg);
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") => {
            println!("sentinel-av schedule              — демон расписания (foreground)");
            println!("sentinel-av schedule status       — текущие настройки");
            println!("sentinel-av schedule run-now      — сканировать сейчас");
            println!("sentinel-av schedule set --enable --every 24 --path C:\\Users\\Me");
            println!("sentinel-av schedule set --daily 03:00 --disable");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("неизвестная команда schedule: {}", other);
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn due_logic() {
        let mut cfg = ScheduleCfg {
            enabled: true,
            every_hours: 24,
            daily_at: String::new(),
            paths: Vec::new(),
            last_run: 0,
        };
        assert!(cfg.due(1_700_000_000)); // never ran
        cfg.last_run = 1_700_000_000;
        assert!(!cfg.due(1_700_000_000 + 3600));
        assert!(cfg.due(1_700_000_000 + 25 * 3600));
        cfg.enabled = false;
        assert!(!cfg.due(1_700_000_000 + 100 * 3600));
    }

    #[test]
    fn due_daily() {
        // 1_700_000_000 = 2023-11-14T22:13:20Z; day start = 1699920000.
        // daily 23:00 -> sched = 1699920000 + 82800 = 1700002800.
        let cfg = ScheduleCfg {
            enabled: true,
            every_hours: 0,
            daily_at: "23:00".to_string(),
            paths: Vec::new(),
            last_run: 1699920000, // today 00:00 UTC
        };
        assert!(!cfg.due(1_700_000_000)); // 22:13 UTC — ещё рано
        assert!(cfg.due(1_700_002_800 + 60)); // после 23:00 UTC того же дня
    }
}
