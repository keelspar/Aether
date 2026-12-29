//! Core scanning engine: walks files/directories, checks signatures and
//! heuristics, unpacks archives, and reports verdicts.
//!
//! Performance design ("хорошо оптимизированный"): directory scans run on a
//! thread pool sized to the CPU, and a persistent clean-file cache keyed by
//! (path, size, mtime) makes repeat scans of unchanged trees nearly free —
//! the two techniques every production AV uses.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::archive;
use crate::heuristics::{self, Verdict};
use crate::md5::md5_hex;
use crate::self_protection::TamperGuard;
use crate::sha1::sha1_hex;
use crate::sha256::sha256_hex;
use crate::signatures::SignatureDb;

/// Files larger than this are skipped (configurable in a future version).
pub const MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;

/// Maximum nesting depth when scanning inside archives (stops zip-bomb loops).
pub const MAX_ARCHIVE_DEPTH: usize = 8;

/// Maximum directory nesting when walking a scan target.
pub const MAX_SCAN_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanStatus {
    Clean,
    Infected,
    Suspicious,
    Error,
    Skipped,
}

#[derive(Debug)]
pub struct ScanResult {
    pub path: PathBuf,
    pub status: ScanStatus,
    pub detections: Vec<String>,
    pub sha256: String,
    pub size: u64,
}

pub struct ScanOptions {
    pub use_heuristics: bool,
    pub scan_archives: bool,
    /// Optional clean-file cache shared across scans (see cache.rs).
    pub cache: Option<Arc<Mutex<crate::cache::ScanCache>>>,
    /// Deep mode: PE structure/import analysis + embedded-PE carving.
    pub deep: bool,
    /// Worker threads for parallel file scanning (None = all cores).
    pub jobs: Option<usize>,
    /// Neural-network classifier layer (skipped when no model available).
    pub use_neural: bool,
    /// YARA mini-engine layer.
    pub use_yara: bool,
    /// ClamAV-format DB layer (hdb/ndb).
    pub use_clam: bool,
    /// Obfuscated-script detector (PowerShell/VBS/JS tradecraft + AMSI on Windows).
    pub use_script_guard: bool,
    /// Prompt-injection patterns in text files.
    pub use_prompt_guard: bool,
}

pub fn scan_path(
    root: &Path,
    db: &SignatureDb,
    opts: &ScanOptions,
    guard: &TamperGuard,
) -> Vec<ScanResult> {
    // Phase 1: collect the file list (same traversal rules as before:
    // no symlinks, never our own data dir, anti-tamper check every 100 files).
    let mut files: Vec<PathBuf> = Vec::new();
    let mut tamper_path: Option<PathBuf> = None;
    collect_files(root, 0, &mut files, guard, &mut tamper_path);
    if let Some(p) = tamper_path {
        return vec![ScanResult {
            path: p,
            status: ScanStatus::Error,
            detections: vec!["TAMPERING DETECTED: database changed during scan".into()],
            sha256: String::new(),
            size: 0,
        }];
    }
    files.sort();

    // Phase 2: scan files in parallel across CPU cores.
    let workers = opts
        .jobs
        .map(|j| j.clamp(1, 64))
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .min(64)
        });
    if workers <= 1 || files.len() < 4 {
        let mut out = Vec::new();
        for f in &files {
            out.extend(scan_file(f, db, opts));
        }
        return out;
    }
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<ScanResult>> = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let next = &next;
            let results = &results;
            let files = &files;
            scope.spawn(move || loop {
                let idx = next.fetch_add(1, Ordering::SeqCst);
                if idx >= files.len() {
                    break;
                }
                let rs = scan_file(&files[idx], db, opts);
                if let Ok(mut locked) = results.lock() {
                    locked.extend(rs);
                }
            });
        }
    });
    let mut out = results.into_inner().unwrap_or_else(|e| e.into_inner());
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

fn collect_files(
    path: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
    guard: &TamperGuard,
    tamper: &mut Option<PathBuf>,
) {
    if tamper.is_some() || depth > MAX_SCAN_DEPTH {
        return;
    }
    // Never scan our own data directory (it contains the quarantine!).
    if is_protected_path(path) {
        return;
    }
    // User exclusions (whitelist): prune excluded dirs. depth>0 keeps the
    // scan root itself always processed (filtering a single chosen file
    // happens in scan_file). Patterns only here — a directory literally
    // named "backup.log" must not vanish because ".log" files are excluded.
    if depth > 0 && crate::exclusions::matches_path_patterns(path) {
        return;
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if meta.file_type().is_symlink() {
        return; // do not follow symlinks (avoid loops and escapes)
    }
    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for e in entries.flatten() {
                collect_files(&e.path(), depth + 1, out, guard, tamper);
                if tamper.is_some() {
                    return;
                }
            }
        }
    } else if meta.is_file() {
        // Root file (depth 0) is always pushed so scan_file can report it
        // as Skipped-by-exclusion instead of silently vanishing.
        if depth > 0 && crate::exclusions::matches_path(path) {
            return;
        }
        out.push(path.to_path_buf());
        if out.len() % 100 == 0 && !guard.verify() {
            *tamper = Some(path.to_path_buf());
        }
    }
}

pub fn is_protected_path(path: &Path) -> bool {
    let protected = crate::data_dir();
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let canon_protected = fs::canonicalize(&protected).unwrap_or(protected);
    canon.starts_with(&canon_protected)
}

/// Scan a single file on disk, returning one result for the file itself plus
/// (when archive scanning is enabled) results for every member it contains.
pub fn scan_file(path: &Path, db: &SignatureDb, opts: &ScanOptions) -> Vec<ScanResult> {
    let mut out = Vec::new();
    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if size > MAX_FILE_SIZE {
        out.push(ScanResult {
            path: path.to_path_buf(),
            status: ScanStatus::Skipped,
            detections: vec![],
            sha256: String::new(),
            size,
        });
        return out;
    }

    // User exclusion by path/extension (direct scan_file callers: watch,
    // driver agent, process scanner).
    if crate::exclusions::matches_path(path) {
        out.push(ScanResult {
            path: path.to_path_buf(),
            status: ScanStatus::Skipped,
            detections: vec!["excluded by user rule".into()],
            sha256: String::new(),
            size,
        });
        return out;
    }

    // Clean-cache hit: unchanged file already proven clean — skip all work.
    if let Some(cache) = &opts.cache {
        if let Some(mtime) = crate::cache::file_mtime_secs(path) {
            if let Ok(c) = cache.lock() {
                if let Some(sha) = c.get(path, size, mtime) {
                    return vec![ScanResult {
                        path: path.to_path_buf(),
                        status: ScanStatus::Clean,
                        detections: vec![],
                        sha256: sha.to_string(),
                        size,
                    }];
                }
            }
        }
    }

    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            out.push(ScanResult {
                path: path.to_path_buf(),
                status: ScanStatus::Error,
                detections: vec![e.to_string()],
                sha256: String::new(),
                size,
            });
            return out;
        }
    };

    out.push(scan_bytes(path, &data, db, opts));
    if opts.scan_archives {
        scan_container(path, &data, db, opts, 0, &mut out);
    }

    // Remember fully-clean files for the next scan.
    if let Some(cache) = &opts.cache {
        if out.iter().all(|r| r.status == ScanStatus::Clean) {
            if let Some(mtime) = crate::cache::file_mtime_secs(path) {
                let sha = out.first().map(|r| r.sha256.clone()).unwrap_or_default();
                if let Ok(mut c) = cache.lock() {
                    c.insert(path.to_path_buf(), size, mtime, sha);
                }
            }
        }
    }
    out
}

/// Scan raw in-memory bytes, returning one result tagged with `name`.
fn scan_bytes(name: &Path, data: &[u8], db: &SignatureDb, opts: &ScanOptions) -> ScanResult {
    let sha = sha256_hex(data);
    if crate::exclusions::matches_hash(&sha) {
        return ScanResult {
            path: name.to_path_buf(),
            status: ScanStatus::Skipped,
            detections: vec!["excluded by user rule (hash)".into()],
            sha256: sha,
            size: data.len() as u64,
        };
    }

    let mut detections = Vec::new();
    if let Some(d) = db.check_sha256(&sha) {
        detections.push(format!("{} (sha256)", d));
    }
    let md5 = md5_hex(data);
    if let Some(d) = db.check_md5(&md5) {
        detections.push(format!("{} (md5)", d));
    }
    let sha1 = sha1_hex(data);
    if let Some(d) = db.check_sha1(&sha1) {
        detections.push(format!("{} (sha1)", d));
    }
    for pat_name in db.check_patterns(data) {
        detections.push(format!("{} (pattern)", pat_name));
    }
    for name in db.check_content(data) {
        detections.push(format!("{} (signature)", name));
    }
    // USB-worm classic: an armed autorun.inf executes on media insertion.
    if is_autorun_inf(name) && autorun_is_armed(data) {
        detections.push("Trojan.AutoRun (autorun.inf)".into());
    }

    let mut status = if detections.is_empty() {
        ScanStatus::Clean
    } else {
        ScanStatus::Infected
    };

    if opts.use_heuristics {
        let h = heuristics::analyze(data);
        match h.verdict {
            Verdict::Infected => {
                detections.push(format!("Heuristic.Infected (score {})", h.score));
                status = ScanStatus::Infected;
            }
            Verdict::Suspicious if status == ScanStatus::Clean => {
                status = ScanStatus::Suspicious;
                detections.push(format!(
                    "Heuristic.Suspicious (score {}): {}",
                    h.score,
                    h.reasons.join("; ")
                ));
            }
            _ => {}
        }
    }

    if opts.deep {
        let (dscore, dsigs) = crate::pe::analyze_deep(data);
        for s in &dsigs {
            detections.push(format!("DeepPE(score {}): {}", dscore, s));
        }
        if dscore >= 45 && status == ScanStatus::Clean {
            status = ScanStatus::Suspicious;
        }
    }

    if opts.use_yara && !data.is_empty() {
        for hit in crate::yara::scan(data) {
            detections.push(format!("Yara({}): {}", hit.rule, hit.severity));
            if status == ScanStatus::Clean {
                status = if hit.severity == "critical" {
                    ScanStatus::Infected
                } else {
                    ScanStatus::Suspicious
                };
            }
        }
    }

    if opts.use_clam && !data.is_empty() {
        for hit in crate::clam::scan(data) {
            if hit.infected {
                detections.push(format!("ClamAV({}): hash match", hit.name));
                if status == ScanStatus::Clean {
                    status = ScanStatus::Infected;
                }
            } else {
                detections.push(format!("ClamAV({}): pattern match", hit.name));
                if status == ScanStatus::Clean {
                    status = ScanStatus::Suspicious;
                }
            }
        }
    }

    if opts.use_script_guard && !data.is_empty() {
        if let Some(v) = crate::scriptscan::analyze(data, name) {
            detections.push(format!(
                "ScriptGuard(score {}): {}",
                v.score,
                v.reasons.join("; ")
            ));
            if status == ScanStatus::Clean {
                status = if v.score >= 7 {
                    ScanStatus::Infected
                } else {
                    ScanStatus::Suspicious
                };
            }
        }
    }

    if opts.use_prompt_guard && !data.is_empty() && crate::promptguard::is_textish(name, data) {
        let text = String::from_utf8_lossy(&data[..data.len().min(256 * 1024)]);
        let hits = crate::promptguard::analyze_text(&text);
        if !hits.is_empty() {
            detections.push(format!(
                "PromptGuard: prompt-injection patterns ({})",
                hits.join(", ")
            ));
            if status == ScanStatus::Clean {
                status = ScanStatus::Suspicious;
            }
        }
    }

    if opts.use_neural && !data.is_empty() {
        if let Some(prob) = crate::neural::predict_bytes(data) {
            if prob >= 0.65 {
                detections.push(format!(
                    "NeuralNet(score {}): ML-классификатор",
                    (prob * 100.0) as u32
                ));
                if prob >= 0.85 && status == ScanStatus::Clean {
                    status = ScanStatus::Suspicious;
                }
            }
        }
    }

    ScanResult {
        path: name.to_path_buf(),
        status,
        detections,
        sha256: sha,
        size: data.len() as u64,
    }
}

fn is_autorun_inf(p: &Path) -> bool {
    p.file_name()
        .map(|n| n.to_string_lossy().to_lowercase() == "autorun.inf")
        .unwrap_or(false)
}

fn autorun_is_armed(data: &[u8]) -> bool {
    let head = &data[..data.len().min(64 * 1024)];
    let text = String::from_utf8_lossy(head).to_lowercase();
    text.contains("shellexecute")
        || text.contains("open=")
        || text.contains("action=")
        || text.contains("icon=")
}

/// Recursively unpack a container and scan its members. Supports ZIP and gzip,
/// and nested archives up to `MAX_ARCHIVE_DEPTH`.
fn scan_container(
    name: &Path,
    data: &[u8],
    db: &SignatureDb,
    opts: &ScanOptions,
    depth: usize,
    out: &mut Vec<ScanResult>,
) {
    if depth >= MAX_ARCHIVE_DEPTH {
        return;
    }
    if data.len() as u64 > MAX_FILE_SIZE {
        return;
    }

    if archive::is_zip(data) {
        match archive::extract_zip(data) {
            Ok(entries) => {
                let files: Vec<_> = entries.into_iter().filter(|e| !e.is_dir).collect();
                if files.len() > 4 && opts.jobs != Some(1) {
                    // Parallel member scanning (bounded workers).
                    let next = AtomicUsize::new(0);
                    let shared: Mutex<Vec<ScanResult>> = Mutex::new(Vec::new());
                    let workers = files.len().min(8);
                    std::thread::scope(|scope| {
                        for _ in 0..workers {
                            let next = &next;
                            let shared = &shared;
                            let files = &files;
                            scope.spawn(move || loop {
                                let i = next.fetch_add(1, Ordering::SeqCst);
                                if i >= files.len() {
                                    break;
                                }
                                let e = &files[i];
                                let member_name = format!("{}/{}", name.display(), e.name);
                                let member_path = PathBuf::from(&member_name);
                                let mut local: Vec<ScanResult> = Vec::new();
                                if archive::is_zip(&e.data) || archive::is_gzip(&e.data) {
                                    scan_container(&member_path, &e.data, db, opts, depth + 1, &mut local);
                                } else {
                                    local.push(scan_bytes(&member_path, &e.data, db, opts));
                                }
                                if let Ok(mut l) = shared.lock() {
                                    l.extend(local);
                                }
                            });
                        }
                    });
                    if let Ok(mut l) = shared.lock() {
                        l.sort_by(|a, b| a.path.cmp(&b.path));
                        out.append(&mut *l);
                    };
                } else {
                    for e in &files {
                        let member_name = format!("{}/{}", name.display(), e.name);
                        let member_path = PathBuf::from(&member_name);
                        if archive::is_zip(&e.data) || archive::is_gzip(&e.data) {
                            scan_container(&member_path, &e.data, db, opts, depth + 1, out);
                        } else {
                            out.push(scan_bytes(&member_path, &e.data, db, opts));
                        }
                    }
                }
            }
            Err(err) => {
                out.push(ScanResult {
                    path: name.to_path_buf(),
                    status: ScanStatus::Error,
                    detections: vec![format!("archive error: {}", err_desc(&err))],
                    sha256: String::new(),
                    size: data.len() as u64,
                });
            }
        }
    } else if archive::is_gzip(data) {
        match archive::decompress_gzip(data, archive::MAX_UNCOMPRESSED) {
            Ok(inner) => {
                let member_name = format!("{}!gz", name.display());
                let member_path = PathBuf::from(&member_name);
                if archive::is_zip(&inner) || archive::is_gzip(&inner) {
                    scan_container(&member_path, &inner, db, opts, depth + 1, out);
                } else {
                    out.push(scan_bytes(&member_path, &inner, db, opts));
                }
            }
            Err(e) => {
                out.push(ScanResult {
                    path: name.to_path_buf(),
                    status: ScanStatus::Error,
                    detections: vec![format!("archive error: {}", err_desc(&e))],
                    sha256: String::new(),
                    size: data.len() as u64,
                });
            }
        }
    }
}

fn err_desc(e: &archive::ArchiveError) -> String {
    match e {
        archive::ArchiveError::Corrupt(s) => s.clone(),
    }
}
