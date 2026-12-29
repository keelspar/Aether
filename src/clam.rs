//! ClamAV-compatible engine (text DB formats): .hdb/.hsb hash databases
//! (MD5/SHA-256 -> name) and .ndb hex-pattern signatures with ClamAV
//! anchoring (offset, *, >from-end) and {jump} wildcards. DB files are
//! loaded from <data>/engines/clamav/ plus a tiny embedded mini-DB.
//! Converted ClamAV databases (e.g. unpacked .hdb/.ndb from a ClamAV
//! installation) can be dropped into that directory to extend coverage.
//! Logical signatures (.ldb) are not supported.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

use crate::yara::HexTok;

#[derive(Debug, Clone)]
pub struct ClamHit {
    pub name: String,
    pub infected: bool, // true = hash match (known-bad file), false = pattern
}

#[derive(Debug, Clone, PartialEq)]
enum Anchor {
    Any,
    Start(usize),
    FromEnd(usize),
}

#[derive(Debug, Default)]
pub struct ClamDb {
    md5: HashMap<String, String>,
    sha256: HashMap<String, String>,
    patterns: Vec<(String, Anchor, Vec<HexTok>)>,
}

fn hex_min_len(pat: &[HexTok]) -> usize {
    pat.iter()
        .map(|t| match t {
            HexTok::Byte(_) | HexTok::Any => 1,
            HexTok::Jump(lo, _) => *lo as usize,
            HexTok::Alt(alts) => alts
                .iter()
                .map(|a| {
                    a.iter()
                        .map(|t| match t {
                            HexTok::Byte(_) | HexTok::Any => 1,
                            HexTok::Jump(lo, _) => *lo as usize,
                            HexTok::Alt(_) => 0,
                        })
                        .sum::<usize>()
                })
                .min()
                .unwrap_or(0),
        })
        .sum()
}

impl ClamDb {
    pub fn new() -> ClamDb {
        ClamDb::default()
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        (self.md5.len(), self.sha256.len(), self.patterns.len())
    }

    pub fn is_empty(&self) -> bool {
        self.md5.is_empty() && self.sha256.is_empty() && self.patterns.is_empty()
    }

    fn add_hdb(&mut self, text: &str) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.splitn(3, ':').collect();
            if f.len() < 3 {
                continue;
            }
            let hash = f[0].trim().to_lowercase();
            let name = f[2].trim().to_string();
            if hash.len() == 32 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                self.md5.insert(hash, name);
            } else if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                self.sha256.insert(hash, name);
            }
        }
    }

    fn add_ndb(&mut self, text: &str) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.splitn(4, ':').collect();
            if f.len() < 4 {
                continue;
            }
            let name = f[0].trim().to_string();
            let off = f[2].trim();
            let hexsig = f[3].trim().replace('{', "[").replace('}', "]");
            let anchor = if off == "*" {
                Anchor::Any
            } else if let Some(rest) = off.strip_prefix('>') {
                Anchor::FromEnd(rest.parse().unwrap_or(0))
            } else if let Ok(n) = off.parse::<usize>() {
                Anchor::Start(n)
            } else {
                Anchor::Any
            };
            let pat = crate::yara::parse_hex_pattern(&hexsig);
            if !pat.is_empty() {
                self.patterns.push((name, anchor, pat));
            }
        }
    }

    pub fn scan(&self, data: &[u8]) -> Vec<ClamHit> {
        let mut hits = Vec::new();
        if self.is_empty() {
            return hits;
        }
        if !self.md5.is_empty() {
            let h = crate::md5::md5_hex(data);
            if let Some(name) = self.md5.get(&h) {
                hits.push(ClamHit { name: name.clone(), infected: true });
            }
        }
        if !self.sha256.is_empty() {
            let h = crate::sha256::sha256_hex(data);
            if let Some(name) = self.sha256.get(&h) {
                hits.push(ClamHit { name: name.clone(), infected: true });
            }
        }
        for (name, anchor, pat) in &self.patterns {
            let minlen = hex_min_len(pat);
            let matched = match anchor {
                Anchor::Start(off) => {
                    *off + minlen <= data.len()
                        && crate::yara::hex_match_at(pat, data, *off).is_some()
                }
                Anchor::FromEnd(off) => {
                    if data.len() < *off + minlen {
                        false
                    } else {
                        let end_target = data.len() - *off;
                        let lo = end_target.saturating_sub(8192);
                        (lo..=end_target.saturating_sub(minlen)).any(|start| {
                            crate::yara::hex_match_at(pat, data, start) == Some(end_target)
                        })
                    }
                }
                Anchor::Any => {
                    if data.len() < minlen {
                        false
                    } else {
                        (0..=data.len() - minlen).any(|start| {
                            crate::yara::hex_match_at(pat, data, start).is_some()
                        })
                    }
                }
            };
            if matched {
                hits.push(ClamHit { name: name.clone(), infected: false });
            }
        }
        hits
    }
}

static EMBEDDED_HDB: &str = include_str!("../assets/clamav-mini.hdb");
static GLOBAL: OnceLock<ClamDb> = OnceLock::new();

pub fn user_db_dir() -> PathBuf {
    crate::data_dir().join("engines").join("clamav")
}

pub fn global_db() -> &'static ClamDb {
    GLOBAL.get_or_init(|| {
        let mut db = ClamDb::new();
        db.add_hdb(EMBEDDED_HDB);
        let dir = user_db_dir();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            files.sort();
            for f in files {
                if let Ok(text) = std::fs::read_to_string(&f) {
                    let ext = f.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
                    match ext.as_str() {
                        "hdb" | "hsb" => db.add_hdb(&text),
                        "ndb" => db.add_ndb(&text),
                        _ => {}
                    }
                }
            }
        }
        db
    })
}

pub fn scan(data: &[u8]) -> Vec<ClamHit> {
    global_db().scan(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hdb_and_ndb_parse_and_match() {
        let mut db = ClamDb::new();
        db.add_hdb("44d88612fea8a8f36de82e1278abb02f:68:EICAR-Test-File\n");
        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        assert_eq!(eicar.len(), 68);
        let hits = db.scan(eicar);
        assert!(hits.iter().any(|h| h.infected && h.name == "EICAR-Test-File"), "{:?}", hits);

        db.add_ndb("Test.Hex:0:*:410042{1-2}43\n");
        let hits = db.scan(b"zzA\x00B\xff\xffCz");
        assert!(hits.iter().any(|h| !h.infected && h.name == "Test.Hex"), "{:?}", hits);

        db.add_ndb("Test.Start:0:2:4445\n");
        assert!(db.scan(b"xxDE").iter().any(|h| h.name == "Test.Start"));
        assert!(db.scan(b"DE").iter().all(|h| h.name != "Test.Start"));
    }

    #[test]
    fn embedded_mini_db() {
        let (m, s, p) = global_db().counts();
        assert!(m >= 1 && s >= 1 && p == 0, "{} {} {}", m, s, p);
    }
}
