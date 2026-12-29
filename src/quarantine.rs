//! Quarantine — isolated storage for infected files.
//! The quarantine directory is created with mode 0o700 (owner only)
//! as part of self-protection: malware should not be able to tamper
//! with quarantined samples or their metadata.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub detections: String,
    pub date: String,
}

pub fn quarantine_dir() -> PathBuf {
    crate::data_dir().join("quarantine")
}

pub fn ensure_quarantine_dir() -> std::io::Result<PathBuf> {
    let dir = quarantine_dir();
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

fn now_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{}", secs)
}

pub fn quarantine_file(
    path: &Path,
    sha256: &str,
    detections: &[String],
) -> Result<QuarantineEntry, String> {
    let dir = ensure_quarantine_dir().map_err(|e| e.to_string())?;
    let short = sha256.get(..16).unwrap_or(sha256);
    let id = format!("{}-{}", now_timestamp(), short);
    let dest = dir.join(&id);
    fs::copy(path, &dest).map_err(|e| format!("copy failed: {}", e))?;
    // Move semantics: remove the original after a successful copy.
    fs::remove_file(path).map_err(|e| format!("failed to remove original: {}", e))?;

    let entry = QuarantineEntry {
        id: id.clone(),
        original_path: path.to_string_lossy().to_string(),
        sha256: sha256.to_string(),
        detections: detections.join("; "),
        date: now_timestamp(),
    };
    let meta = format!(
        "id={}\noriginal_path={}\nsha256={}\ndetections={}\ndate={}\n",
        entry.id, entry.original_path, entry.sha256, entry.detections, entry.date
    );
    fs::write(dir.join(format!("{}.meta", id)), meta).map_err(|e| e.to_string())?;
    Ok(entry)
}

pub fn list_entries() -> Vec<QuarantineEntry> {
    let dir = quarantine_dir();
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) == Some("meta") {
                if let Ok(content) = fs::read_to_string(&p) {
                    let mut entry = QuarantineEntry {
                        id: String::new(),
                        original_path: String::new(),
                        sha256: String::new(),
                        detections: String::new(),
                        date: String::new(),
                    };
                    for line in content.lines() {
                        if let Some((k, v)) = line.split_once('=') {
                            match k {
                                "id" => entry.id = v.to_string(),
                                "original_path" => entry.original_path = v.to_string(),
                                "sha256" => entry.sha256 = v.to_string(),
                                "detections" => entry.detections = v.to_string(),
                                "date" => entry.date = v.to_string(),
                                _ => {}
                            }
                        }
                    }
                    if !entry.id.is_empty() {
                        out.push(entry);
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// Permanently delete a quarantined file (and its metadata).
pub fn delete_entry(id: &str) -> Result<(), String> {
    if id.is_empty() || id.contains('/') || id.contains('\\') || id.contains("..") {
        return Err("invalid id".into());
    }
    let dir = quarantine_dir();
    let src = dir.join(id);
    let meta = dir.join(format!("{}.meta", id));
    if !src.exists() && !meta.exists() {
        return Err(format!("no quarantined file with id '{}'", id));
    }
    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&meta);
    Ok(())
}

pub fn restore(id: &str) -> Result<String, String> {
    let dir = quarantine_dir();
    let src = dir.join(id);
    if !src.exists() {
        return Err(format!("no quarantined file with id '{}'", id));
    }
    let meta_path = dir.join(format!("{}.meta", id));
    let meta = fs::read_to_string(&meta_path).map_err(|e| e.to_string())?;
    let mut original = String::new();
    for line in meta.lines() {
        if let Some(v) = line.strip_prefix("original_path=") {
            original = v.to_string();
        }
    }
    if original.is_empty() {
        return Err("corrupt metadata: missing original_path".into());
    }
    let dest = PathBuf::from(&original);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::copy(&src, &dest).map_err(|e| e.to_string())?;
    fs::remove_file(&src).map_err(|e| e.to_string())?;
    fs::remove_file(&meta_path).map_err(|e| e.to_string())?;
    Ok(original)
}
