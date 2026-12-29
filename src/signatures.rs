//! Signature database: hash-based (MD5/SHA1/SHA256), string-based and
//! hex-pattern-based signatures (the same classes production AVs use).
//!
//! File format (one signature per line):
//!   H|<sha256-hex>|<threat-name>        SHA-256 based detection
//!   M|<md5-hex>|<threat-name>           MD5 based detection (e.g. ClamAV .hdb)
//!   1|<sha1-hex>|<threat-name>          SHA-1 based detection (e.g. ClamAV .hsb)
//!   S|<literal-string>|<threat-name>    content/substring detection
//!   P|<hex-pattern>|<threat-name>       byte pattern with wildcards/gaps,
//!                                       e.g. "4D 5A ?? 00 {2-4} 41 42"
//!                                       ('*' = any 0..4096 bytes, ClamAV .ndb style)
//! Lines starting with '#' are comments. The last line must be
//!   # sha256: <hex>
//! containing the SHA-256 of everything above it — this is the
//! self-protection checksum that lets us detect a tampered database
//! (e.g. malware deleting our signatures to blind the scanner).

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::sha256::sha256_hex;

/// One token of a hex pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternToken {
    Byte(u8),
    Any,
    Gap { lo: u16, hi: u16 },
}

#[derive(Debug, Default)]
pub struct SignatureDb {
    pub hashes_sha256: HashMap<String, String>,
    pub hashes_sha1: HashMap<String, String>,
    pub hashes_md5: HashMap<String, String>,
    pub strings: Vec<(Vec<u8>, String)>,
    pub patterns: Vec<(Vec<PatternToken>, String)>,
    /// first-anchor-byte -> pattern indices (fast pre-filter).
    pattern_index: HashMap<u8, Vec<usize>>,
    /// patterns without a fixed anchor byte (always tried).
    pattern_wild: Vec<usize>,
    /// per-pattern anchor (bytes, min-prefix-len, max-prefix-len).
    pattern_anchors: Vec<Option<(Vec<u8>, usize, usize)>>,
    pub version: String,
    /// Bloom pre-filter over hashes_sha256 (built in load()).
    bloom: Option<crate::bloom::BloomFilter>,
}

impl SignatureDb {
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("cannot read signature database {}: {}", path.display(), e))?;

        let mut lines: Vec<&str> = content.lines().collect();
        let mut expected_checksum = String::new();
        if let Some(last) = lines.last() {
            if let Some(hex) = last.strip_prefix("# sha256:") {
                expected_checksum = hex.trim().to_string();
                lines.pop();
            }
        }
        if expected_checksum.is_empty() {
            return Err(
                "signature database has no checksum line — refusing to load (possible tampering)"
                    .into(),
            );
        }
        let body = lines.join("\n");
        let actual = sha256_hex(body.as_bytes());
        if actual != expected_checksum {
            return Err(format!(
                "signature database checksum mismatch (expected {}, got {}) — database may be tampered",
                expected_checksum, actual
            ));
        }

        let mut db = SignatureDb::default();
        for (i, line) in lines.iter().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                if let Some(v) = line.strip_prefix("# version:") {
                    db.version = v.trim().to_string();
                }
                continue;
            }
            let mut parts = line.splitn(3, '|');
            let kind = parts.next().unwrap_or("");
            let value = parts.next().unwrap_or("");
            let name = parts.next().unwrap_or("Unknown.Threat").trim();
            match kind {
                "H" => {
                    db.hashes_sha256
                        .insert(value.trim().to_lowercase(), name.to_string());
                }
                "1" => {
                    db.hashes_sha1
                        .insert(value.trim().to_lowercase(), name.to_string());
                }
                "M" => {
                    db.hashes_md5
                        .insert(value.trim().to_lowercase(), name.to_string());
                }
                "S" => {
                    db.strings
                        .push((value.as_bytes().to_vec(), name.to_string()));
                }
                "P" => {
                    let toks = parse_pattern(value);
                    if !toks.is_empty() {
                        db.patterns.push((toks, name.to_string()));
                    }
                }
                _ => {
                    return Err(format!(
                        "line {}: unknown signature type '{}'",
                        i + 1,
                        kind
                    ))
                }
            }
        }
        db.build_pattern_index();
        if crate::config::pref("bloom_filter") {
            db.bloom = Some(crate::bloom::BloomFilter::from_hashes(db.hashes_sha256.keys()));
        }
        Ok(db)
    }

    fn build_pattern_index(&mut self) {
        self.pattern_index.clear();
        self.pattern_wild.clear();
        self.pattern_anchors.clear();
        for (idx, (toks, _)) in self.patterns.iter().enumerate() {
            match find_anchor(toks) {
                Some((bytes, min_pre, max_pre)) => {
                    let first = bytes[0];
                    self.pattern_index.entry(first).or_default().push(idx);
                    self.pattern_anchors.push(Some((bytes, min_pre, max_pre)));
                }
                None => {
                    self.pattern_wild.push(idx);
                    self.pattern_anchors.push(None);
                }
            }
        }
    }

    pub fn check_sha256(&self, sha256: &str) -> Option<&str> {
        if let Some(b) = &self.bloom {
            if !b.maybe_contains(sha256) {
                return None;
            }
        }
        self.hashes_sha256.get(sha256).map(|s| s.as_str())
    }

    pub fn check_sha1(&self, sha1: &str) -> Option<&str> {
        self.hashes_sha1.get(sha1).map(|s| s.as_str())
    }

    pub fn check_md5(&self, md5: &str) -> Option<&str> {
        self.hashes_md5.get(md5).map(|s| s.as_str())
    }

    pub fn check_content(&self, data: &[u8]) -> Vec<String> {
        let mut hits = Vec::new();
        for (pattern, name) in &self.strings {
            if contains_subslice(data, pattern) {
                hits.push(name.clone());
            }
        }
        hits
    }

    /// Hex-pattern matching with anchor pre-filtering. The fuel counter caps
    /// pathological patterns (many wide gaps) so scanning stays bounded.
    pub fn check_patterns(&self, data: &[u8]) -> Vec<String> {
        if self.patterns.is_empty() {
            return Vec::new();
        }
        let mut hits: Vec<String> = Vec::new();
        let mut candidates: Vec<usize> = Vec::with_capacity(self.pattern_wild.len());
        candidates.extend_from_slice(&self.pattern_wild);
        for (byte, idxs) in &self.pattern_index {
            if data.contains(byte) {
                candidates.extend_from_slice(idxs);
            }
        }
        for idx in candidates {
            let (toks, name) = &self.patterns[idx];
            let matched = match &self.pattern_anchors[idx] {
                Some((anchor, min_pre, max_pre)) => {
                    let mut fuel: u32 = 200_000;
                    let mut found = false;
                    for pos in find_occurrences(data, anchor) {
                        let hi_start = pos.saturating_sub(*min_pre);
                        let lo_start = pos.saturating_sub(*max_pre);
                        let mut start = hi_start;
                        loop {
                            if match_here(data, start, toks, 0, &mut fuel) {
                                found = true;
                                break;
                            }
                            if start == lo_start || fuel == 0 {
                                break;
                            }
                            start -= 1;
                        }
                        if found || fuel == 0 {
                            break;
                        }
                    }
                    found
                }
                None => pattern_matches(data, toks),
            };
            if matched {
                hits.push(name.clone());
            }
        }
        hits
    }

    /// Total number of signatures loaded.
    pub fn len(&self) -> usize {
        self.hashes_sha256.len()
            + self.hashes_sha1.len()
            + self.hashes_md5.len()
            + self.strings.len()
            + self.patterns.len()
    }
}

/// Parse a pattern string: whitespace-separated tokens. A token is a hex byte
/// ("4D"), a wildcard byte ("??"), a gap ("{3}", "{2-4}", "*" = 0..4096), or a
/// glued hex string ("4D5A" = two bytes).
pub fn parse_pattern(s: &str) -> Vec<PatternToken> {
    let mut out = Vec::new();
    for tok in s.split_whitespace() {
        if tok == "??" || tok == "?" {
            out.push(PatternToken::Any);
        } else if tok == "*" {
            out.push(PatternToken::Gap { lo: 0, hi: 4096 });
        } else if tok.starts_with('{') && tok.ends_with('}') && tok.len() >= 3 {
            let inner = &tok[1..tok.len() - 1];
            if let Some((a, b)) = inner.split_once('-') {
                let lo = a.trim().parse::<u16>().unwrap_or(0);
                let hi = b.trim().parse::<u16>().unwrap_or(4096);
                out.push(PatternToken::Gap { lo, hi: hi.max(lo) });
            } else if let Ok(n) = inner.trim().parse::<u16>() {
                out.push(PatternToken::Gap { lo: n, hi: n });
            }
        } else if tok.len() == 2 {
            if let Ok(b) = u8::from_str_radix(tok, 16) {
                out.push(PatternToken::Byte(b));
            }
        } else if tok.len() > 2 && tok.len() % 2 == 0 && tok.bytes().all(|c| c.is_ascii_hexdigit()) {
            let mut i = 0;
            while i < tok.len() {
                if let Ok(b) = u8::from_str_radix(&tok[i..i + 2], 16) {
                    out.push(PatternToken::Byte(b));
                }
                i += 2;
            }
        }
        // Unknown tokens are ignored (defensive: DB is checksum-protected anyway).
    }
    out
}

/// Find the longest run of consecutive fixed bytes; return (bytes, min/max
/// prefix lengths before the run).
fn find_anchor(toks: &[PatternToken]) -> Option<(Vec<u8>, usize, usize)> {
    let mut best: Option<(usize, usize, Vec<u8>)> = None; // (run start token idx, len, bytes)
    let mut i = 0;
    while i < toks.len() {
        if matches!(toks[i], PatternToken::Byte(_)) {
            let start = i;
            let mut bytes = Vec::new();
            while i < toks.len() {
                match toks[i] {
                    PatternToken::Byte(b) => bytes.push(b),
                    _ => break,
                }
                i += 1;
            }
            let replace = match &best {
                None => true,
                Some((_, blen, _)) => bytes.len() > *blen,
            };
            if replace {
                best = Some((start, bytes.len(), bytes));
            }
        } else {
            i += 1;
        }
    }
    let (start, _, bytes) = best?;
    let (mut min_pre, mut max_pre) = (0usize, 0usize);
    for t in &toks[..start] {
        match t {
            PatternToken::Byte(_) | PatternToken::Any => {
                min_pre += 1;
                max_pre += 1;
            }
            PatternToken::Gap { lo, hi } => {
                min_pre += *lo as usize;
                max_pre += *hi as usize;
            }
        }
    }
    Some((bytes, min_pre, max_pre))
}

fn find_occurrences(data: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || needle.len() > data.len() {
        return out;
    }
    let first = needle[0];
    let mut i = 0;
    while i + needle.len() <= data.len() {
        if data[i] == first && &data[i..i + needle.len()] == needle {
            out.push(i);
        }
        i += 1;
    }
    out
}

fn match_here(
    data: &[u8],
    mut pos: usize,
    toks: &[PatternToken],
    mut ti: usize,
    fuel: &mut u32,
) -> bool {
    loop {
        if *fuel == 0 {
            return false;
        }
        *fuel -= 1;
        if ti >= toks.len() {
            return true;
        }
        match &toks[ti] {
            PatternToken::Byte(b) => {
                if pos >= data.len() || data[pos] != *b {
                    return false;
                }
                pos += 1;
                ti += 1;
            }
            PatternToken::Any => {
                if pos >= data.len() {
                    return false;
                }
                pos += 1;
                ti += 1;
            }
            PatternToken::Gap { lo, hi } => {
                let lo = *lo as usize;
                let hi = (*hi as usize).min(4096);
                if ti + 1 >= toks.len() {
                    return pos + lo <= data.len();
                }
                let mut skip = lo;
                loop {
                    if pos + skip > data.len() {
                        return false;
                    }
                    if match_here(data, pos + skip, toks, ti + 1, fuel) {
                        return true;
                    }
                    if *fuel == 0 || skip >= hi {
                        return false;
                    }
                    skip += 1;
                }
            }
        }
    }
}

/// Brute-force "does this pattern occur anywhere in data" (used for
/// anchor-less patterns and in tests).
pub fn pattern_matches(data: &[u8], toks: &[PatternToken]) -> bool {
    if toks.is_empty() {
        return false;
    }
    let mut fuel: u32 = 200_000;
    for start in 0..=data.len() {
        if match_here(data, start, toks, 0, &mut fuel) {
            return true;
        }
        if fuel == 0 {
            return false;
        }
    }
    false
}

pub fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_tokens_and_matching() {
        let toks = parse_pattern("4D 5A ?? 00 {2-3} 41 42");
        assert!(pattern_matches(b"xxMZ\x00\x00\xff\xffAB", &toks));
        assert!(pattern_matches(b"MZ\x00\x00\x01\x02AB", &toks));
        assert!(!pattern_matches(b"MZ\x00\xffCD", &toks));
        assert!(!pattern_matches(b"completely different data", &toks));

        let star = parse_pattern("41 * 43");
        assert!(pattern_matches(b"zzABC", &star)); // A, gap={B}, C
        assert!(pattern_matches(b"AC", &star)); // gap = 0
        assert!(!pattern_matches(b"AB", &star));

        let glued = parse_pattern("4D5A4142");
        assert_eq!(glued.len(), 4);
        assert!(pattern_matches(b"__MZAB__", &glued));
    }
}
