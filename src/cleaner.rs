//! System-cleanup toolkit (the "optimizer" side of modern suites):
//!   * junk/temp cleaner (dry-run by default!)
//!   * large-file finder
//!   * duplicate-file finder (size -> SHA-256 grouping)
//!   * secure file shredder (multi-pass overwrite)
//!   * sensitive-data finder: text files containing Luhn-valid payment
//!     card numbers (reports paths only, never the numbers)

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::sha256::sha256_hex;

pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    #[cfg(target_os = "linux")]
    {
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            if f.read_exact(&mut buf).is_ok() && buf.iter().any(|&b| b != 0) {
                return buf;
            }
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(alg: *mut std::ffi::c_void, buf: *mut u8, len: u32, flags: u32) -> i32;
        }
        let rc = unsafe { BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), n as u32, 0) };
        if rc == 0 && buf.iter().any(|&b| b != 0) {
            return buf;
        }
    }
    // Fallback: SHA-512 counter keystream seeded from time+pid.
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut state = format!("{}:{}:{}", nanos, std::process::id(), n).into_bytes();
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        state = crate::sha512::sha512(&state).to_vec();
        out.extend_from_slice(&state);
    }
    out.truncate(n);
    out
}

fn walk_files(root: &Path, out: &mut Vec<PathBuf>, cap: usize) {
    if out.len() >= cap {
        return;
    }
    let md = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(_) => return,
    };
    if md.file_type().is_symlink() {
        return;
    }
    if md.is_dir() {
        if let Ok(rd) = fs::read_dir(root) {
            for e in rd.flatten() {
                walk_files(&e.path(), out, cap);
                if out.len() >= cap {
                    return;
                }
            }
        }
    } else if md.is_file() {
        out.push(root.to_path_buf());
    }
}

/* ---------------- temp cleaner ---------------- */

pub fn temp_dirs() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(t) = std::env::var("TMPDIR") {
        if !t.is_empty() {
            v.push(PathBuf::from(t));
        }
    }
    #[cfg(windows)]
    {
        if let Ok(t) = std::env::var("TEMP") {
            if !t.is_empty() {
                v.push(PathBuf::from(t));
            }
        }
        if let Ok(a) = std::env::var("LOCALAPPDATA") {
            if !a.is_empty() {
                v.push(PathBuf::from(a).join("Temp"));
            }
        }
    }
    #[cfg(target_os = "linux")]
    v.push(PathBuf::from("/tmp"));
    v
}

pub struct CleanReport {
    pub candidates: usize,
    pub deleted: usize,
    pub freed_bytes: u64,
    pub would_free_bytes: u64,
}

/// Delete files in temp dirs older than `max_age` (or just report when !apply).
pub fn clean_temp(apply: bool, max_age: Duration) -> CleanReport {
    let now = SystemTime::now();
    let mut rep = CleanReport {
        candidates: 0,
        deleted: 0,
        freed_bytes: 0,
        would_free_bytes: 0,
    };
    for dir in temp_dirs() {
        let mut files = Vec::new();
        walk_files(&dir, &mut files, 200_000);
        for f in files {
            let md = match fs::metadata(&f) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let mtime = match md.modified() {
                Ok(t) => t,
                Err(_) => continue,
            };
            let age = match now.duration_since(mtime) {
                Ok(a) => a,
                Err(_) => continue,
            };
            if age < max_age {
                continue;
            }
            rep.candidates += 1;
            rep.would_free_bytes += md.len();
            if apply && fs::remove_file(&f).is_ok() {
                rep.deleted += 1;
                rep.freed_bytes += md.len();
            }
        }
    }
    rep
}

/* ---------------- large files & duplicates ---------------- */

pub struct LargeFile {
    pub path: PathBuf,
    pub size: u64,
}

pub fn large_files(root: &Path, min_bytes: u64, limit: usize) -> Vec<LargeFile> {
    let mut files = Vec::new();
    walk_files(root, &mut files, 200_000);
    let mut out: Vec<LargeFile> = files
        .iter()
        .filter_map(|p| {
            let sz = fs::metadata(p).map(|m| m.len()).ok()?;
            if sz >= min_bytes {
                Some(LargeFile { path: p.clone(), size: sz })
            } else {
                None
            }
        })
        .collect();
    out.sort_by(|a, b| b.size.cmp(&a.size));
    out.truncate(limit);
    out
}

pub struct DupeGroup {
    pub sha256: String,
    pub size: u64,
    pub paths: Vec<PathBuf>,
}

pub fn find_dupes(root: &Path, min_size: u64) -> Vec<DupeGroup> {
    let mut files = Vec::new();
    walk_files(root, &mut files, 200_000);
    // Group by size first (cheap), hash only collisions.
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    for f in files {
        if let Ok(md) = fs::metadata(&f) {
            if md.len() >= min_size {
                by_size.entry(md.len()).or_default().push(f);
            }
        }
    }
    let mut groups: Vec<DupeGroup> = Vec::new();
    for (size, paths) in by_size {
        if paths.len() < 2 {
            continue;
        }
        let mut by_hash: HashMap<String, Vec<PathBuf>> = HashMap::new();
        for p in paths {
            if let Ok(data) = fs::read(&p) {
                by_hash.entry(sha256_hex(&data)).or_default().push(p);
            }
        }
        for (sha, ps) in by_hash {
            if ps.len() > 1 {
                groups.push(DupeGroup { sha256: sha, size, paths: ps });
            }
        }
    }
    groups.sort_by(|a, b| b.size.cmp(&a.size));
    groups
}

/* ---------------- shredder ---------------- */

pub fn shred_file(path: &Path, passes: u32) -> Result<u64, String> {
    let len = fs::metadata(path)
        .map_err(|e| format!("{}: {}", path.display(), e))?
        .len();
    let passes = passes.max(1);
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("{}: {}", path.display(), e))?;
        let mut buf = vec![0u8; 64 * 1024];
        for pass in 0..passes {
            let last = pass + 1 == passes;
            if !last {
                let byte = if pass % 2 == 0 { 0x00 } else { 0xFF };
                buf.iter_mut().for_each(|b| *b = byte);
            } else {
                buf = rand_bytes(buf.len());
            }
            let mut written: u64 = 0;
            while written < len {
                let n = std::cmp::min(buf.len() as u64, len - written) as usize;
                f.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                written += n as u64;
            }
            f.flush().map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            // Re-randomize for the next pass if more than one pattern pass.
            if !last && pass + 1 < passes {
                buf = rand_bytes(buf.len());
            }
        }
    }
    fs::remove_file(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    Ok(len)
}

/* ---------------- sensitive-data finder (payment cards, Luhn) ---------------- */

fn luhn_ok(digits: &[u8]) -> bool {
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    let mut sum: u32 = 0;
    let mut dbl = false;
    for &d in digits.iter().rev() {
        let mut v = d as u32;
        if dbl {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        dbl = !dbl;
    }
    sum % 10 == 0
}

/// Scan text-ish files (<= 2 MiB) under root for Luhn-valid card numbers.
/// Returns paths only — never the numbers themselves.
pub fn find_card_files(root: &Path, cap: usize) -> Vec<PathBuf> {
    let mut files = Vec::new();
    walk_files(root, &mut files, 50_000);
    let mut out = Vec::new();
    for f in files {
        let md = match fs::metadata(&f) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if md.len() == 0 || md.len() > 2 * 1024 * 1024 {
            continue;
        }
        let data = match fs::read(&f) {
            Ok(d) => d,
            Err(_) => continue,
        };
        if looks_binary(&data) {
            continue;
        }
        if contains_card(&data) {
            out.push(f);
            if out.len() >= cap {
                break;
            }
        }
    }
    out
}

fn looks_binary(data: &[u8]) -> bool {
    let sample = &data[..data.len().min(4096)];
    let zeros = sample.iter().filter(|&&b| b == 0).count();
    zeros > 0
}

fn contains_card(data: &[u8]) -> bool {
    // Extract maximal runs of [0-9 -] and test digit sequences with Luhn.
    let mut run: Vec<u8> = Vec::new();
    let check = |run: &Vec<u8>| -> bool {
        let digits: Vec<u8> = run.iter().filter(|b| b.is_ascii_digit()).map(|b| b - b'0').collect();
        // Require the run to be card-shaped: 13-19 digits, digits dominant.
        if digits.len() >= 13 && digits.len() <= 19 && digits.len() * 10 >= run.len() * 6 {
            // Also try every 13-19 window for long digit strings (unlikely).
            if luhn_ok(&digits) {
                return true;
            }
        }
        false
    };
    for &b in data.iter().chain(std::iter::once(&0u8)) {
        if b.is_ascii_digit() || b == b' ' || b == b'-' {
            run.push(b);
        } else {
            if run.len() >= 13 && check(&run) {
                return true;
            }
            run.clear();
        }
    }
    false
}

pub fn human_size(n: u64) -> String {
    const UNITS: [&str; 6] = ["Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} {}", n, UNITS[i])
    } else {
        format!("{:.1} {}", v, UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::{contains_card, luhn_ok, shred_file};
    use std::io::Write;

    #[test]
    fn luhn_and_cards() {
        // Visa test number 4111 1111 1111 1111
        assert!(luhn_ok(&[4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]));
        assert!(!luhn_ok(&[4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2]));
        assert!(contains_card(b"card: 4111 1111 1111 1111 ok"));
        assert!(!contains_card(b"order 1234567890123456 shipped"));
        assert!(!contains_card(b"no digits here at all"));
    }

    #[test]
    fn shred_removes() {
        let p = std::env::temp_dir().join(format!("sentinel-shred-{}.bin", std::process::id()));
        {
            let mut f = std::fs::File::create(&p).unwrap();
            f.write_all(&[7u8; 5000]).unwrap();
        }
        assert_eq!(shred_file(&p, 2).unwrap(), 5000);
        assert!(!p.exists());
    }
}

/* ---------------- browser privacy cleaner ---------------- */

#[derive(Debug, Clone)]
pub struct PrivacyDir {
    pub label: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub files: usize,
}

fn dir_walk_size(dir: &Path, budget_files: &mut usize) -> (u64, usize) {
    let mut total = 0u64;
    let mut count = 0usize;
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return (0, 0),
    };
    for e in rd.flatten() {
        if *budget_files == 0 {
            break;
        }
        let p = e.path();
        if p.is_dir() {
            let (b, c) = dir_walk_size(&p, budget_files);
            total += b;
            count += c;
        } else if let Ok(md) = e.metadata() {
            total += md.len();
            count += 1;
            *budget_files -= 1;
        }
    }
    (total, count)
}

fn glob_profile_dirs(base: &Path, leaf: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(base) {
        for e in rd.flatten() {
            let p = e.path().join(leaf);
            if p.is_dir() {
                out.push(p);
            }
        }
    }
    out
}

/// Cache directories of popular browsers (contents only ever deleted).
pub fn privacy_targets() -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    #[cfg(windows)]
    {
        if let Some(la) = std::env::var_os("LOCALAPPDATA") {
            let la = PathBuf::from(la);
            for (label, rel) in [
                ("Chrome", "Google\\Chrome\\User Data\\Default\\Cache"),
                ("Chrome (Code Cache)", "Google\\Chrome\\User Data\\Default\\Code Cache"),
                ("Edge", "Microsoft\\Edge\\User Data\\Default\\Cache"),
                ("Brave", "BraveSoftware\\Brave-Browser\\User Data\\Default\\Cache"),
                ("Opera", "Opera Software\\Opera Stable\\Cache"),
            ] {
                out.push((label.into(), la.join(rel)));
            }
            for p in glob_profile_dirs(&la.join("Mozilla\\Firefox\\Profiles"), "cache2") {
                out.push(("Firefox".into(), p));
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let home = crate::schedule::home_dir();
        let cache = home.join(".cache");
        for (label, rel) in [
            ("Chrome", "google-chrome/Default/Cache"),
            ("Chromium", "chromium/Default/Cache"),
            ("Brave", "BraveSoftware/Brave-Browser/Default/Cache"),
        ] {
            out.push((label.into(), cache.join(rel)));
        }
        for p in glob_profile_dirs(&cache.join("mozilla/firefox"), "cache2") {
            out.push(("Firefox".into(), p));
        }
    }
    out.into_iter().filter(|(_, p)| p.is_dir()).collect()
}

pub fn privacy_report() -> Vec<PrivacyDir> {
    let mut out = Vec::new();
    for (label, path) in privacy_targets() {
        let mut budget = 200_000usize;
        let (bytes, files) = dir_walk_size(&path, &mut budget);
        out.push(PrivacyDir { label, path, bytes, files });
    }
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    out
}

fn clean_dir_recursive(dir: &Path) -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return (0, 0),
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            let (f, b) = clean_dir_recursive(&p);
            files += f;
            bytes += b;
            let _ = fs::remove_dir(&p);
        } else if let Ok(md) = e.metadata() {
            if fs::remove_file(&p).is_ok() {
                files += 1;
                bytes += md.len();
            }
        }
    }
    (files, bytes)
}

/// Delete contents of browser cache dirs. Returns (files deleted, bytes freed).
pub fn clean_privacy() -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    for (_, path) in privacy_targets() {
        let (f, b) = clean_dir_recursive(&path);
        files += f;
        bytes += b;
    }
    (files, bytes)
}
