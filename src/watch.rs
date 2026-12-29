//! Background file monitor — "автопроверка файлов".
//!
//! Polls the watched directories every N seconds, notices new or changed
//! files (size + mtime), and immediately scans them with the full engine
//! (signatures + heuristics + archive unpacking). Infected finds are printed
//! and appended to ~/.sentinel-av/watch.log; with --quarantine the offending
//! file is moved to quarantine right away. The signature DB is reloaded
//! automatically when it changes (e.g. after `sentinel-av update`).
//!
//! Polling (instead of inotify via FFI) keeps the zero-dependency guarantee:
//! everything is plain std::fs.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use crate::quarantine;
use crate::scanner::{self, ScanOptions, ScanStatus};
use crate::signatures::SignatureDb;

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileState {
    len: u64,
    modified: SystemTime,
}

pub struct WatchConfig {
    pub paths: Vec<PathBuf>,
    pub interval_secs: u64,
    pub quarantine: bool,
    pub use_heuristics: bool,
    pub canary: bool,
    pub backup: bool,
}

fn collect(paths: &[PathBuf]) -> HashMap<PathBuf, FileState> {
    let mut map = HashMap::new();
    for p in paths {
        walk(p, &mut map);
    }
    map
}

fn walk(path: &Path, map: &mut HashMap<PathBuf, FileState>) {
    if scanner::is_protected_path(path) {
        return;
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        if let Ok(rd) = fs::read_dir(path) {
            for e in rd.flatten() {
                walk(&e.path(), map);
            }
        }
    } else if meta.is_file() {
        if let Ok(modified) = meta.modified() {
            map.insert(
                path.to_path_buf(),
                FileState {
                    len: meta.len(),
                    modified,
                },
            );
        }
    }
}

fn db_mtime() -> Option<SystemTime> {
    fs::metadata(crate::self_protection::db_path())
        .and_then(|m| m.modified())
        .ok()
}

fn log_line(text: &str) {
    println!("{}", text);
    let path = crate::data_dir().join("watch.log");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        use std::io::Write;
        let _ = writeln!(f, "{}", text);
    }
}

/// Foreground monitoring loop (`sentinel-av watch <path>...`). Runs until
/// interrupted with Ctrl+C.
pub fn run_watch(cfg: WatchConfig) -> ExitCode {
    let db_path = crate::self_protection::db_path();
    let mut db = match SignatureDb::load(&db_path) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("[X] {}", e);
            eprintln!("[X] Run 'sentinel-av init' first.");
            return ExitCode::FAILURE;
        }
    };
    let mut seen_db_mtime = db_mtime();
    let cache =
        std::sync::Arc::new(std::sync::Mutex::new(crate::cache::ScanCache::load()));
    let opts = ScanOptions {
            use_yara: true,
            use_clam: true,
            use_script_guard: true,
            use_prompt_guard: true,
            use_neural: true,
        deep: false,
        jobs: None,
        use_heuristics: cfg.use_heuristics,
        scan_archives: true,
        cache: Some(cache.clone()),
    };

    let mut canaries = if cfg.canary { canary_init() } else { Vec::new() };
    if cfg.canary {
        log_line(&format!(
            "[{}] [watch] ransomware-canary активна: приманок: {} (папки Documents/Desktop/Downloads/Pictures)",
            crate::timeutil::now_iso(),
            canaries.len()
        ));
    }
    let mut state = collect(&cfg.paths);
    log_line(&format!(
        "[{}] [watch] старт: отслеживается файлов: {}, интервал: {}с, карантин: {}",
        crate::timeutil::now_iso(),
        state.len(),
        cfg.interval_secs,
        if cfg.quarantine { "да" } else { "нет" }
    ));
    for p in &cfg.paths {
        println!("  - {}", p.display());
    }
    if cfg.backup {
        let mut made = 0usize;
        for p in state.keys() {
            if made >= 5000 {
                break;
            }
            if backup_one(p).is_ok() {
                made += 1;
            }
        }
        log_line(&format!(
            "[{}] [watch] rollback-бэкапы включены: базовая точка — {} файл(ов) (лимит 50 МБ/файл, 10 версий)",
            crate::timeutil::now_iso(),
            made
        ));
    }
    println!("  (Ctrl+C — остановить)");

    loop {
        std::thread::sleep(Duration::from_secs(cfg.interval_secs.max(1)));

        // Reload the signature DB if it was refreshed meanwhile.
        let now_mtime = db_mtime();
        if now_mtime != seen_db_mtime {
            match SignatureDb::load(&db_path) {
                Ok(new_db) => {
                    log_line(&format!(
                        "[{}] [watch] база сигнатур обновлена: теперь {} сигнатур",
                        crate::timeutil::now_iso(),
                        new_db.len()
                    ));
                    db = new_db;
                    seen_db_mtime = now_mtime;
                }
                Err(e) => {
                    log_line(&format!(
                        "[{}] [watch] не удалось перезагрузить базу ({}) — использую старую",
                        crate::timeutil::now_iso(),
                        e
                    ));
                    seen_db_mtime = now_mtime;
                }
            }
        }

        if cfg.canary {
            canary_check(&mut canaries);
        }
        let current = collect(&cfg.paths);
        let mut changed: Vec<PathBuf> = current
            .iter()
            .filter(|(path, st)| state.get(*path) != Some(*st))
            .map(|(path, _)| path.clone())
            .collect();
        changed.sort();

        if cfg.backup {
            for f in &changed {
                if f.is_file() {
                    let _ = backup_one(f);
                }
            }
        }

        for file in &changed {
            let results = scanner::scan_file(file, &db, &opts);
            for r in &results {
                let is_self = r.path == *file;
                match r.status {
                    ScanStatus::Infected => {
                        crate::history::record(
                            "watch",
                            &r.path.display().to_string(),
                            &r.detections.join(", "),
                            if cfg.quarantine && is_self {
                                "quarantined"
                            } else {
                                "alert"
                            },
                        );
                        log_line(&format!(
                            "[{}] [ALERT] {} -> {}",
                            crate::timeutil::now_iso(),
                            r.path.display(),
                            r.detections.join(", ")
                        ));
                        if cfg.quarantine && is_self && file.exists() {
                            match quarantine::quarantine_file(file, &r.sha256, &r.detections) {
                                Ok(entry) => log_line(&format!(
                                    "[{}] [watch] файл перемещён в карантин (id {})",
                                    crate::timeutil::now_iso(),
                                    entry.id
                                )),
                                Err(e) => log_line(&format!(
                                    "[{}] [watch] не удалось поместить в карантин: {}",
                                    crate::timeutil::now_iso(),
                                    e
                                )),
                            }
                        }
                    }
                    ScanStatus::Suspicious => {
                        crate::history::record(
                            "watch",
                            &r.path.display().to_string(),
                            &r.detections.join(", "),
                            "alert",
                        );
                        log_line(&format!(
                            "[{}] [WARN] подозрительно: {} -> {}",
                            crate::timeutil::now_iso(),
                            r.path.display(),
                            r.detections.join(", ")
                        ));
                    }
                    _ => {}
                }
            }
        }

        if !changed.is_empty() {
            if let Ok(c) = cache.lock() {
                let _ = c.save();
            }
        }

        state = current;
    }
}

/* ---------------- ransomware canary files ---------------- */

fn canary_home() -> Option<PathBuf> {
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return Some(PathBuf::from(h));
        }
    }
    if let Ok(h) = std::env::var("USERPROFILE") {
        if !h.is_empty() {
            return Some(PathBuf::from(h));
        }
    }
    None
}

fn canary_folders() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(home) = canary_home() {
        for sub in ["Documents", "Desktop", "Downloads", "Pictures"] {
            let p = home.join(sub);
            if p.is_dir() {
                v.push(p);
            }
        }
    }
    v
}

fn canary_file() -> PathBuf {
    crate::data_dir().join("canaries.json")
}

fn canary_write(list: &[(PathBuf, String)]) {
    let items: Vec<String> = list
        .iter()
        .map(|(p, sha)| {
            format!(
                "{{\"path\":\"{}\",\"sha256\":\"{}\"}}",
                crate::json::escape(&p.display().to_string()),
                crate::json::escape(sha)
            )
        })
        .collect();
    if let Some(parent) = canary_file().parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(canary_file(), format!("[{}]", items.join(",")));
}

fn canary_read() -> Vec<(PathBuf, String)> {
    let text = match fs::read_to_string(canary_file()) {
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
            let p = it.get("path").and_then(|x| x.as_str()).unwrap_or("");
            let s = it.get("sha256").and_then(|x| x.as_str()).unwrap_or("");
            if !p.is_empty() && !s.is_empty() {
                out.push((PathBuf::from(p), s.to_string()));
            }
        }
    }
    out
}

fn canary_seed(folder: &Path) -> Option<(PathBuf, String)> {
    let label = folder
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "folder".to_string());
    let p = folder.join(format!(".sentinel-canary-{}.txt", label));
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let content = format!(
        "Sentinel AV ransomware canary for {} (seed {})\n\
         If you did not modify this file yourself, your documents may be under attack.\n",
        folder.display(),
        nanos
    );
    fs::write(&p, &content).ok()?;
    Some((p, crate::sha256::sha256_hex(content.as_bytes())))
}

fn canary_init() -> Vec<(PathBuf, String)> {
    let mut list = canary_read();
    let known: Vec<PathBuf> = list.iter().map(|(p, _)| p.clone()).collect();
    for folder in canary_folders() {
        let label = folder
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "folder".to_string());
        let expected = folder.join(format!(".sentinel-canary-{}.txt", label));
        if !known.contains(&expected) {
            if let Some(pair) = canary_seed(&folder) {
                list.push(pair);
            }
        }
    }
    canary_write(&list);
    list
}

fn canary_check(list: &mut Vec<(PathBuf, String)>) {
    let mut dirty = false;
    for (p, sha) in list.iter_mut() {
        match fs::read(p.as_path()) {
            Ok(data) => {
                let now = crate::sha256::sha256_hex(&data);
                if now != *sha {
                    log_line(&format!(
                        "[{}] [ALERT] [CANARY] файл-приманка изменён: {} — ВОЗМОЖНА АТАКА ШИФРОВАЛЬЩИКА!",
                        crate::timeutil::now_iso(),
                        p.display()
                    ));
                    crate::history::record(
                        "canary",
                        &p.display().to_string(),
                        "canary file modified",
                        "alert",
                    );
                    *sha = now;
                    dirty = true;
                }
            }
            Err(_) => {
                log_line(&format!(
                    "[{}] [ALERT] [CANARY] файл-приманка удалён: {} — ВОЗМОЖНА АТАКА ШИФРОВАЛЬЩИКА!",
                    crate::timeutil::now_iso(),
                    p.display()
                ));
                crate::history::record(
                    "canary",
                    &p.display().to_string(),
                    "canary file deleted",
                    "alert",
                );
                if let Some(folder) = p.parent() {
                    if let Some((np, nsha)) = canary_seed(folder) {
                        *p = np;
                        *sha = nsha;
                        dirty = true;
                    }
                }
            }
        }
    }
    if dirty {
        canary_write(list);
    }
}

/* ---------------- rollback backups (ransomware remediation) ---------------- */

pub fn backups_root() -> PathBuf {
    crate::data_dir().join("backups")
}

#[derive(Debug, Clone)]
pub struct BackupEntry {
    pub id: String, // "<dirhash>/<ts>__<filename>"
    pub original: String,
    pub ts: i64,
    pub size: u64,
}

fn backup_dir_for(original: &Path) -> PathBuf {
    let h = crate::sha256::sha256_hex(original.display().to_string().as_bytes());
    backups_root().join(&h[..16])
}

/// Snapshot one file (versioned, pruned to the newest 10 per source file).
pub fn backup_one(original: &Path) -> Result<(), String> {
    let md = fs::metadata(original).map_err(|e| e.to_string())?;
    if md.len() == 0 || md.len() > 50 * 1024 * 1024 {
        return Err("skip: size".into());
    }
    let dir = backup_dir_for(original);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ts = crate::timeutil::now_unix();
    let name = original
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let fname = format!("{}__{}", ts, name);
    fs::copy(original, dir.join(&fname)).map_err(|e| e.to_string())?;
    fs::write(dir.join(format!("{}.path", fname)), original.display().to_string())
        .map_err(|e| e.to_string())?;
    // Prune: keep newest 10 snapshots of this source.
    let mut snaps: Vec<(i64, String)> = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.ends_with(".path") {
                continue;
            }
            if let Some((ts_s, _)) = n.split_once("__") {
                if let Ok(t) = ts_s.parse::<i64>() {
                    snaps.push((t, n));
                }
            }
        }
    }
    snaps.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, old) in snaps.iter().skip(10) {
        let _ = fs::remove_file(dir.join(old));
        let _ = fs::remove_file(dir.join(format!("{}.path", old)));
    }
    Ok(())
}

pub fn list_backups() -> Vec<BackupEntry> {
    let mut out = Vec::new();
    let root = backups_root();
    let rd = match fs::read_dir(&root) {
        Ok(r) => r,
        Err(_) => return out,
    };
    for d in rd.flatten() {
        let dir_name = d.file_name().to_string_lossy().to_string();
        let sub = match fs::read_dir(d.path()) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for e in sub.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            if fname.ends_with(".path") {
                continue;
            }
            let ts = fname
                .split_once("__")
                .and_then(|(t, _)| t.parse::<i64>().ok())
                .unwrap_or(0);
            let original = fs::read_to_string(e.path().with_extension("path"))
                .unwrap_or_default();
            // Sidecar is "<fname>.path" — with_extension would strip the
            // file's own extension; build it by concatenation instead.
            let original = if original.is_empty() {
                let side = format!("{}.path", e.path().display());
                fs::read_to_string(side).unwrap_or_default()
            } else {
                original
            };
            let size = fs::metadata(e.path()).map(|m| m.len()).unwrap_or(0);
            out.push(BackupEntry {
                id: format!("{}/{}", dir_name, fname),
                original,
                ts,
                size,
            });
        }
    }
    out.sort_by(|a, b| b.ts.cmp(&a.ts));
    out
}

pub fn restore_backup(id: &str) -> Result<String, String> {
    if id.contains("..") || id.contains('\\') {
        return Err("invalid backup id".into());
    }
    let (dir, fname) = id.split_once('/').ok_or("bad backup id")?;
    if dir.is_empty() || fname.is_empty() || fname.contains('/') {
        return Err("bad backup id".into());
    }
    let src = backups_root().join(dir).join(fname);
    if !src.exists() {
        return Err(format!("backup not found: {}", id));
    }
    let side = format!("{}.path", src.display());
    let original = fs::read_to_string(&side).map_err(|e| format!("missing path sidecar: {}", e))?;
    let dest = PathBuf::from(original.trim());
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::copy(&src, &dest).map_err(|e| format!("{}: {}", dest.display(), e))?;
    crate::history::record("backup", &original, &format!("restored from {}", id), "noted");
    Ok(original)
}
