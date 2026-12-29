//! Mailbox scanner: extracts MIME base64 attachments (and scans the raw
//! message body) from .eml / .mbox files and runs every part through the
//! full engine. Attachments are decoded to a temp dir under our data dir,
//! scanned, then deleted.

use std::path::{Path, PathBuf};

use crate::scanner::{scan_file, ScanOptions, ScanStatus};
use crate::signatures::SignatureDb;

#[derive(Debug, Clone)]
pub struct MailFinding {
    pub part: String,
    pub status: String,
    pub detections: Vec<String>,
}

pub fn is_mail_path(p: &Path) -> bool {
    match p.extension().and_then(|e| e.to_str()) {
        Some(e) => {
            let e = e.to_lowercase();
            e == "eml" || e == "mbox" || e == "mbx" || e == "emlx"
        }
        None => false,
    }
}

fn status_str(s: &ScanStatus) -> &'static str {
    match s {
        ScanStatus::Clean => "clean",
        ScanStatus::Infected => "infected",
        ScanStatus::Suspicious => "suspicious",
        ScanStatus::Error => "error",
        ScanStatus::Skipped => "skipped",
    }
}

fn sanitize_filename(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        "attachment.bin".to_string()
    } else {
        out.chars().take(80).collect()
    }
}

/// Decode a standard base64 string (whitespace tolerated, padding-aware).
pub fn decode_base64(s: &str) -> Vec<u8> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = s.bytes().filter(|&c| val(c).is_some() || c == b'=').collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= clean.len() {
        let q = &clean[i..i + 4];
        let mut n: u32 = 0;
        let mut pad = 0;
        for (j, &c) in q.iter().enumerate() {
            if c == b'=' {
                pad += 1; // contributes zero bits at its position
            } else {
                n |= val(c).unwrap_or(0) << (18 - 6 * j);
            }
        }
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
        i += 4;
        if pad > 0 {
            break;
        }
    }
    out
}

fn is_b64_line(line: &str) -> bool {
    let t = line.trim();
    t.len() >= 16
        && t.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=')
}

/// Extract (filename, decoded bytes) base64 attachments from one message.
pub fn extract_attachments(text: &str) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut run = String::new();
    let flush = |run: &mut String, name: &Option<String>, out: &mut Vec<(String, Vec<u8>)>| {
        if run.len() >= 24 {
            let bytes = decode_base64(run);
            if bytes.len() >= 16 {
                let label = name
                    .clone()
                    .unwrap_or_else(|| format!("attachment-{}", out.len()));
                out.push((label, bytes));
            }
        }
        run.clear();
    };
    for line in text.lines() {
        let lower = line.to_lowercase();
        if let Some(pos) = lower.find("filename=") {
            let rest = &line[pos + "filename=".len()..];
            let name = rest
                .trim()
                .trim_matches('"')
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            if !name.is_empty() {
                cur_name = Some(name);
            }
        } else if let Some(pos) = lower.find("name=\"") {
            let rest = &line[pos + 6..];
            if let Some(end) = rest.find('"') {
                cur_name = Some(rest[..end].to_string());
            }
        }
        if is_b64_line(line) {
            run.push_str(line.trim());
        } else if !line.trim().is_empty() {
            flush(&mut run, &cur_name, &mut out);
        }
    }
    flush(&mut run, &cur_name, &mut out);
    out
}

fn split_mbox(text: &str, is_mbox: bool) -> Vec<String> {
    if !is_mbox {
        return vec![text.to_string()];
    }
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for line in text.lines() {
        if line.starts_with("From ") && (!cur.is_empty() || out.is_empty()) {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue; // drop the mbox separator line itself
        }
        cur.push_str(line);
        cur.push('\n');
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    if out.is_empty() {
        vec![text.to_string()]
    } else {
        out
    }
}

pub fn scan_mail(path: &Path, db: &SignatureDb, opts: &ScanOptions) -> Vec<MailFinding> {
    let raw = match std::fs::read(path) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&raw).to_string();
    let is_mbox = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("mbox") || e.eq_ignore_ascii_case("mbx"))
        .unwrap_or(false);
    let messages = split_mbox(&text, is_mbox);

    let tmpdir: PathBuf = crate::data_dir().join("tmp_mail");
    let _ = std::fs::create_dir_all(&tmpdir);

    let mut out: Vec<MailFinding> = Vec::new();
    for (mi, msg) in messages.iter().enumerate() {
        let label = if messages.len() > 1 {
            format!("сообщение #{}", mi + 1)
        } else {
            "сообщение".to_string()
        };
        // 1) Raw message body (catches plaintext payloads like EICAR text).
        let raw_tmp = tmpdir.join(format!("p{}_msg{}.eml.raw", std::process::id(), mi));
        if std::fs::write(&raw_tmp, msg.as_bytes()).is_ok() {
            for r in scan_file(&raw_tmp, db, opts) {
                if matches!(r.status, ScanStatus::Infected | ScanStatus::Suspicious) {
                    out.push(MailFinding {
                        part: label.clone(),
                        status: status_str(&r.status).to_string(),
                        detections: r.detections.clone(),
                    });
                }
            }
            let _ = std::fs::remove_file(&raw_tmp);
        }
        // 2) Decoded attachments.
        for (ai, (name, bytes)) in extract_attachments(msg).into_iter().enumerate() {
            let tp = tmpdir.join(format!("p{}_m{}_a{}_", std::process::id(), mi, ai) + &sanitize_filename(&name));
            if std::fs::write(&tp, &bytes).is_ok() {
                for r in scan_file(&tp, db, opts) {
                    if matches!(r.status, ScanStatus::Infected | ScanStatus::Suspicious) {
                        out.push(MailFinding {
                            part: format!("{}: вложение {}", label, name),
                            status: status_str(&r.status).to_string(),
                            detections: r.detections.clone(),
                        });
                    }
                }
                let _ = std::fs::remove_file(&tp);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_vectors() {
        assert_eq!(decode_base64("aGVsbG8="), b"hello");
        assert_eq!(decode_base64("aGVsbG8gd29ybGQ="), b"hello world");
        assert_eq!(decode_base64("AAEC"), vec![0u8, 1, 2]);
        assert_eq!(decode_base64(""), Vec::<u8>::new());
    }

    #[test]
    fn attachment_extraction() {
        // base64("hello world, this is a test payload!!") — long enough run.
        let msg = "Content-Disposition: attachment; filename=\"doc.txt\"\n\n\
                   aGVsbG8gd29ybGQsIHRoaXMgaXMgaXMgaXMgaXMgdGVzdCBwYXJ5b29hZA==\n";
        let atts = extract_attachments(msg);
        assert_eq!(atts.len(), 1);
        assert_eq!(atts[0].0, "doc.txt");
        assert!(atts[0].1.starts_with(b"hello world"));
    }

    #[test]
    fn mbox_split() {
        let t = "From a@b\nSubject: one\n\nbody1\nFrom c@d\nSubject: two\n\nbody2\n";
        let parts = split_mbox(t, true);
        assert_eq!(parts.len(), 2);
        assert!(parts[0].contains("body1"));
        assert!(parts[1].contains("body2"));
    }
}
