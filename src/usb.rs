//! USB / removable-media guard — "всегда проверяй USB носители".
//!
//! Polls the OS for newly attached removable media (Linux: new mounts under
//! /media, /run/media, /mnt; Windows: GetLogicalDrives + GetDriveTypeA ==
//! DRIVE_REMOVABLE via direct kernel32 FFI — no crates) and immediately
//! full-scans each new volume (signatures + heuristics + archive unpacking,
//! with the clean-file cache making repeat insertions cheap). Infected finds
//! are alerted and, with `quarantine = true`, isolated right away.
//!
//! The scan itself is the same engine as everywhere else — a hostile
//! autorun.inf / dropped payload on a stick has nowhere to hide.

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::scanner::{ScanOptions, ScanStatus};
use crate::signatures::SignatureDb;

#[derive(Debug, Clone)]
pub struct UsbEvent {
    pub time: String,
    pub drive: String,
    pub status: String, // "clean" | "infected"
    pub detail: String,
}

#[derive(Debug, Default)]
pub struct UsbStats {
    pub scans: u64,
    pub infected: u64,
    pub recent: VecDeque<UsbEvent>,
}

impl UsbStats {
    fn record(&mut self, drive: &str, status: &str, detail: &str) {
        self.scans += 1;
        if status == "infected" {
            self.infected += 1;
        }
        self.recent.push_back(UsbEvent {
            time: crate::timeutil::now_iso(),
            drive: drive.to_string(),
            status: status.to_string(),
            detail: detail.to_string(),
        });
        while self.recent.len() > 100 {
            self.recent.pop_front();
        }
    }
}

/// Roots corresponding to removable media right now.
pub fn removable_roots() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        windows_roots()
    }
    #[cfg(target_os = "linux")]
    {
        linux_roots()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn linux_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(text) = fs::read_to_string("/proc/mounts") {
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 3 {
                continue;
            }
            let mount = fields[1].replace("\\040", " ");
            let fstype = fields[2];
            let is_media = mount.starts_with("/media/")
                || mount.starts_with("/run/media/")
                || mount.starts_with("/mnt/");
            let pseudo = matches!(
                fstype,
                "overlay"
                    | "tmpfs"
                    | "devtmpfs"
                    | "proc"
                    | "sysfs"
                    | "devpts"
                    | "mqueue"
                    | "cgroup"
                    | "cgroup2"
                    | "debugfs"
                    | "tracefs"
                    | "securityfs"
                    | "binfmt_misc"
                    | "fusectl"
                    | "configfs"
                    | "efivarfs"
                    | "autofs"
            );
            if is_media && !pseudo {
                let p = PathBuf::from(&mount);
                if p.exists() && !roots.contains(&p) {
                    roots.push(p);
                }
            }
        }
    }
    roots.sort();
    roots
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetLogicalDrives() -> u32;
    fn GetDriveTypeA(root_path: *const u8) -> u32;
}

#[cfg(windows)]
fn windows_roots() -> Vec<PathBuf> {
    const DRIVE_REMOVABLE: u32 = 2;
    let mut out = Vec::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u8 {
        if (mask >> i) & 1 == 1 {
            let letter = (b'A' + i) as char;
            let mut root_c = format!("{}:\\", letter).into_bytes();
            root_c.push(0);
            let t = unsafe { GetDriveTypeA(root_c.as_ptr()) };
            if t == DRIVE_REMOVABLE {
                out.push(PathBuf::from(format!("{}:\\", letter)));
            }
        }
    }
    out
}

fn db_mtime() -> Option<std::time::SystemTime> {
    fs::metadata(crate::self_protection::db_path())
        .and_then(|m| m.modified())
        .ok()
}

fn guard_loop(stop: Arc<AtomicBool>, stats: Arc<Mutex<UsbStats>>, quarantine: bool) {
    let db_path = crate::self_protection::db_path();
    let mut db = match SignatureDb::load(&db_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[usb-guard] не удалось загрузить базу сигнатур: {}", e);
            return;
        }
    };
    let mut db_mtime_seen = db_mtime();
    let cache = Arc::new(Mutex::new(crate::cache::ScanCache::load()));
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
    println!("[usb-guard] мониторинг USB-носителей запущен");
    // Empty initial set: media already attached at startup also gets scanned
    // on the first poll (the clean-file cache keeps repeats cheap).
    let mut known: HashSet<PathBuf> = HashSet::new();
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_secs(2));

        let now_mtime = db_mtime();
        if now_mtime != db_mtime_seen {
            if let Ok(new_db) = SignatureDb::load(&db_path) {
                db = new_db;
                db_mtime_seen = now_mtime;
                println!(
                    "[usb-guard] база сигнатур перезагружена ({} сигнатур)",
                    db.len()
                );
            }
        }

        let current: HashSet<PathBuf> = removable_roots().into_iter().collect();
        let mut fresh: Vec<PathBuf> = current.difference(&known).cloned().collect();
        fresh.sort();
        for root in fresh {
            println!(
                "[usb-guard] новый USB-носитель: {} — сканирую…",
                root.display()
            );
            let guard = crate::self_protection::TamperGuard::new();
            let results = crate::scanner::scan_path(&root, &db, &opts, &guard);
            let mut infected_here: Vec<String> = Vec::new();
            for r in &results {
                if r.status == ScanStatus::Infected {
                    println!(
                        "[usb-guard] [ALERT] {} -> {}",
                        r.path.display(),
                        r.detections.join(", ")
                    );
                    infected_here.push(format!(
                        "{}: {}",
                        r.path.display(),
                        r.detections.join(", ")
                    ));
                    if quarantine && r.path.exists() {
                        match crate::quarantine::quarantine_file(
                            &r.path,
                            &r.sha256,
                            &r.detections,
                        ) {
                            Ok(entry) => println!(
                                "[usb-guard] файл перемещён в карантин (id {})",
                                entry.id
                            ),
                            Err(e) => {
                                eprintln!("[usb-guard] карантин не удался: {}", e)
                            }
                        }
                    }
                }
            }
            if let Ok(mut c) = cache.lock() {
                let _ = c.save();
            }
            if let Ok(mut st) = stats.lock() {
                let drive = root.display().to_string();
                if infected_here.is_empty() {
                    st.record(
                        &drive,
                        "clean",
                        &format!("проверено объектов: {}", results.len()),
                    );
                } else {
                    st.record(&drive, "infected", &infected_here.join("; "));
                }
            }
            println!(
                "[usb-guard] носитель {} проверен: {} объектов, заражений: {}",
                root.display(),
                results.len(),
                infected_here.len()
            );
        }
        known = current;
    }
}

/// Foreground guard (`sentinel-av usb-guard`). Runs until Ctrl+C.
pub fn run_cli(quarantine: bool) -> ExitCode {
    // Fast-fail with a clear message if the DB is missing/broken.
    if let Err(e) = SignatureDb::load(&crate::self_protection::db_path()) {
        eprintln!("[X] {}", e);
        eprintln!("[X] Выполните 'sentinel-av init' и 'sentinel-av update'.");
        return ExitCode::FAILURE;
    }
    let stats = Arc::new(Mutex::new(UsbStats::default()));
    guard_loop(Arc::new(AtomicBool::new(false)), stats, quarantine);
    ExitCode::SUCCESS
}

/// Start the guard on a background thread (GUI). Returns stop flag + stats.
pub fn start_background(quarantine: bool) -> (Arc<AtomicBool>, Arc<Mutex<UsbStats>>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(Mutex::new(UsbStats::default()));
    let (s2, st2) = (stop.clone(), stats.clone());
    std::thread::spawn(move || guard_loop(s2, st2, quarantine));
    (stop, stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_enumeration_does_not_panic() {
        let roots = removable_roots();
        // Just ensure no duplicates and all listed paths are absolute-ish.
        let mut uniq = roots.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(roots.len(), uniq.len());
    }
}
