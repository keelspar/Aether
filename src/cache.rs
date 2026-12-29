//! Persistent clean-file cache ("trusted files" shortcut).
//!
//! Real antivirus products never re-scan unchanged files. We key the cache
//! on (path, size, mtime) and remember the SHA-256 of every file that passed
//! a complete scan clean (archives included — a hit means the whole file,
//! members and all, was clean last time). This is the single biggest
//! real-world speedup for repeat scans of large trees.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Clone)]
pub struct CacheEntry {
    pub size: u64,
    pub mtime_secs: i64,
    pub sha256: String,
}

#[derive(Default)]
pub struct ScanCache {
    map: HashMap<PathBuf, CacheEntry>,
}

const MAX_ENTRIES: usize = 200_000;

pub fn cache_path() -> PathBuf {
    crate::data_dir().join("scan_cache.txt")
}

pub fn file_mtime_secs(path: &Path) -> Option<i64> {
    let t = fs::metadata(path).ok()?.modified().ok()?;
    Some(t.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs() as i64)
}

impl ScanCache {
    pub fn load() -> Self {
        let mut map = HashMap::new();
        if let Ok(text) = fs::read_to_string(cache_path()) {
            for line in text.lines() {
                // sha256 \t size \t mtime \t path (path is the rest, may contain tabs)
                let mut parts = line.splitn(4, '\t');
                let (sha, size, mtime, path) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
                    (Some(a), Some(b), Some(c), Some(d)) => (a, b, c, d),
                    _ => continue,
                };
                if let (Ok(size), Ok(mtime)) = (size.parse::<u64>(), mtime.parse::<i64>()) {
                    map.insert(
                        PathBuf::from(path),
                        CacheEntry {
                            size,
                            mtime_secs: mtime,
                            sha256: sha.to_string(),
                        },
                    );
                }
            }
        }
        ScanCache { map }
    }

    pub fn save(&self) -> Result<(), String> {
        let dir = crate::data_dir();
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let mut keys: Vec<&PathBuf> = self.map.keys().collect();
        keys.sort();
        let mut out = String::from("# Sentinel AV clean-file cache: sha256\tsize\tmtime\tpath\n");
        for k in keys {
            let e = &self.map[k];
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                e.sha256,
                e.size,
                e.mtime_secs,
                k.display()
            ));
        }
        fs::write(cache_path(), out).map_err(|e| e.to_string())
    }

    /// Return the cached SHA-256 if (size, mtime) still match — file is
    /// considered unchanged and known-clean.
    pub fn get(&self, path: &Path, size: u64, mtime_secs: i64) -> Option<&str> {
        self.map.get(path).and_then(|e| {
            if e.size == size && e.mtime_secs == mtime_secs {
                Some(e.sha256.as_str())
            } else {
                None
            }
        })
    }

    pub fn insert(&mut self, path: PathBuf, size: u64, mtime_secs: i64, sha256: String) {
        if self.map.len() >= MAX_ENTRIES {
            self.map.clear();
        }
        self.map.insert(
            path,
            CacheEntry {
                size,
                mtime_secs,
                sha256,
            },
        );
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}
