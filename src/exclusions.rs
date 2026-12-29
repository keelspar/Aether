//! User exclusions (whitelist): directory/file paths, extensions and
//! SHA-256 hashes that the scanner skips. Persisted as JSON in the data
//! dir (`exclusions.json`); consulted by scanner::collect_files/scan_file,
//! the watch monitor and the kernel-driver agent.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use crate::json::Json;

#[derive(Default, Clone, Debug)]
pub struct Exclusions {
    pub paths: Vec<String>,
    pub exts: Vec<String>,
    pub hashes: Vec<String>,
}

fn file_path() -> PathBuf {
    crate::data_dir().join("exclusions.json")
}

static GLOBAL: OnceLock<Mutex<Exclusions>> = OnceLock::new();

fn global() -> &'static Mutex<Exclusions> {
    GLOBAL.get_or_init(|| Mutex::new(Exclusions::load()))
}

/// Poison-tolerant lock: a panicking worker thread must not brick scanning.
fn lock_global() -> std::sync::MutexGuard<'static, Exclusions> {
    match global().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

pub fn norm_ext(e: &str) -> String {
    let e = e.trim().to_lowercase();
    if e == "*" {
        "*".to_string()
    } else if let Some(s) = e.strip_prefix('.') {
        format!(".{}", s)
    } else {
        format!(".{}", e)
    }
}

fn norm_path(p: &str) -> String {
    let p = p.replace('\\', "/");
    #[cfg(windows)]
    {
        p.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        p
    }
}

/// Glob match where `*` matches any (possibly empty) sequence.
/// Byte-based, which is UTF-8 safe because `*` and every literal byte of a
/// valid UTF-8 needle must match whole bytes of the text.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star = usize::MAX;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = pi;
            mark = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn remove_from(v: &mut Vec<String>, x: &str) -> bool {
    let n = v.len();
    v.retain(|e| e != x);
    v.len() != n
}

impl Exclusions {
    pub fn load() -> Self {
        Self::load_from(&file_path())
    }

    pub fn load_from(p: &Path) -> Self {
        let text = match fs::read_to_string(p) {
            Ok(t) => t,
            Err(_) => return Self::default(),
        };
        let v = crate::json::parse(&text).unwrap_or(Json::Obj(Vec::new()));
        let arr = |k: &str| -> Vec<String> {
            v.get(k)
                .and_then(|x| x.as_arr())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default()
        };
        Exclusions {
            paths: arr("paths"),
            exts: arr("exts"),
            hashes: arr("hashes"),
        }
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.save_to(&file_path())
    }

    pub fn save_to(&self, p: &Path) -> std::io::Result<()> {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let j = |v: &Vec<String>| {
            v.iter()
                .map(|s| format!("\"{}\"", crate::json::escape(s)))
                .collect::<Vec<_>>()
                .join(",")
        };
        let text = format!(
            "{{\"paths\":[{}],\"exts\":[{}],\"hashes\":[{}]}}",
            j(&self.paths),
            j(&self.exts),
            j(&self.hashes)
        );
        fs::write(p, text)
    }

    pub fn add(&mut self, kind: &str, value: &str) -> Result<(), String> {
        let v = value.trim().to_string();
        if v.is_empty() {
            return Err("пустое значение".into());
        }
        match kind {
            "path" => {
                if !self.paths.contains(&v) {
                    self.paths.push(v);
                }
            }
            "ext" => {
                let n = norm_ext(&v);
                if !self.exts.contains(&n) {
                    self.exts.push(n);
                }
            }
            "hash" => {
                let n = v.to_lowercase();
                if !self.hashes.contains(&n) {
                    self.hashes.push(n);
                }
            }
            _ => return Err(format!("неизвестный тип: {} (path|ext|hash)", kind)),
        }
        Ok(())
    }

    pub fn remove(&mut self, kind: &str, value: &str) -> bool {
        let v = value.trim().to_string();
        match kind {
            "path" => remove_from(&mut self.paths, &v),
            "ext" => remove_from(&mut self.exts, &norm_ext(&v)),
            "hash" => remove_from(&mut self.hashes, &v.to_lowercase()),
            _ => false,
        }
    }

    /// Path-pattern matching only (no extension filter) — for pruning
    /// directories during traversal.
    pub fn matches_path_patterns(&self, path: &Path) -> bool {
        let p = norm_path(&path.display().to_string());
        for pat in &self.paths {
            let patn = norm_path(pat);
            if glob_match(&patn, &p) {
                return true;
            }
            // Plain directory prefix: "C:/foo" excludes "C:/foo/bar.exe".
            if !patn.contains('*') {
                let base = patn.trim_end_matches('/');
                if p == base || p.starts_with(&format!("{}/", base)) {
                    return true;
                }
            }
        }
        false
    }

    pub fn matches_path(&self, path: &Path) -> bool {
        self.matches_path_patterns(path) || self.matches_ext(path)
    }

    pub fn matches_ext(&self, path: &Path) -> bool {
        match path.extension().and_then(|s| s.to_str()) {
            Some(e) => {
                let n = norm_ext(e);
                self.exts.iter().any(|x| x == "*" || x == &n)
            }
            None => false,
        }
    }

    pub fn matches_hash(&self, sha: &str) -> bool {
        let s = sha.to_lowercase();
        self.hashes.iter().any(|h| h == &s)
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.exts.is_empty() && self.hashes.is_empty()
    }
}

/// Snapshot of the global exclusion list (loaded lazily from disk).
pub fn snapshot() -> Exclusions {
    lock_global().clone()
}

pub fn reload() {
    let e = Exclusions::load();
    *lock_global() = e;
}

pub fn add_and_save(kind: &str, value: &str) -> Result<(), String> {
    let mut g = lock_global();
    g.add(kind, value)?;
    g.save().map_err(|e| e.to_string())
}

pub fn remove_and_save(kind: &str, value: &str) -> bool {
    let mut g = lock_global();
    let r = g.remove(kind, value);
    if r {
        let _ = g.save();
    }
    r
}

/// Path or extension excluded? (hash needs file content, checked later)
pub fn matches_path(path: &Path) -> bool {
    let g = lock_global();
    g.matches_path(path) || g.matches_ext(path)
}

pub fn matches_hash(sha: &str) -> bool {
    lock_global().matches_hash(sha)
}

/// Path patterns only (no extension filter) — directory pruning.
pub fn matches_path_patterns(path: &Path) -> bool {
    lock_global().matches_path_patterns(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_basics() {
        assert!(glob_match("*.tmp", "a/b.tmp"));
        assert!(glob_match("/home/*/x", "/home/u/x"));
        assert!(!glob_match("/home/*/x", "/home/u/y"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("abc", "abc"));
        assert!(!glob_match("abc", "abcd"));
    }

    #[test]
    fn dir_prefix_and_ext() {
        let mut ex = Exclusions::default();
        ex.add("path", "/tmp/games").unwrap();
        ex.add("ext", "log").unwrap();
        assert!(ex.matches_path(Path::new("/tmp/games/run.exe")));
        assert!(!ex.matches_path(Path::new("/tmp/other/run.exe")));
        assert!(ex.matches_ext(Path::new("/var/app.LOG")));
        assert!(!ex.matches_ext(Path::new("/var/app.txt")));
        assert_eq!(norm_ext("EXE"), ".exe");
        assert_eq!(norm_ext(".Dll"), ".dll");
    }

    #[test]
    fn hash_match_case_insensitive() {
        let mut ex = Exclusions::default();
        ex.add("hash", "ABCDEF0123").unwrap();
        assert!(ex.matches_hash("abcdef0123"));
        assert!(!ex.matches_hash("1234"));
    }
}
