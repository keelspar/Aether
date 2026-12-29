//! Self-protection — the antivirus defends itself against tampering.
//!
//! Implemented mechanisms (user-space level):
//!  1. Executable integrity: SHA-256 of the running binary is compared
//!     against a manifest created at `init` time. A mismatch means the
//!     binary was modified (e.g. patched by malware to disable detection).
//!  2. Database integrity: the signature database carries a trailing
//!     checksum line; it is verified before every load. A tampered DB
//!     (e.g. with our signatures removed) is rejected.
//!  3. Anti-tamper guard during long scans: the DB hash is re-checked
//!     periodically; if it changes mid-scan, the scan is aborted.
//!  4. Engine self-test: control samples (known-bad EICAR, known-clean)
//!     are scanned in memory to prove the engine still works.
//!  5. Protected directories: data dir and quarantine are mode 0o700.
//!  6. Single-instance lock: prevents a second (possibly malicious)
//!     instance from running concurrently.
//!
//! What real antivirus products add on top (roadmap):
//!  - OS-level protected processes (Windows PPL, Linux immutable attrs)
//!  - Code signing of binaries and database updates (ed25519)
//!  - Kernel callbacks / minifilters for real-time interception

use std::fs;
use std::path::PathBuf;

use crate::sha256::sha256_hex;
use crate::signatures::SignatureDb;

#[derive(Debug)]
pub struct CheckResult {
    pub name: String,
    pub ok: bool,
    pub details: String,
}

pub fn db_path() -> PathBuf {
    crate::data_dir().join("signatures.db")
}

pub fn manifest_path() -> PathBuf {
    crate::data_dir().join("integrity.manifest")
}

fn lock_path() -> PathBuf {
    crate::data_dir().join("sentinel.lock")
}

fn short(s: &str) -> String {
    s.chars().take(16).collect()
}

pub fn current_exe_hash() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate executable: {}", e))?;
    let data = fs::read(&exe).map_err(|e| format!("cannot read executable: {}", e))?;
    Ok(sha256_hex(&data))
}

pub fn verify_executable_integrity() -> CheckResult {
    let name = "Executable integrity".to_string();
    let manifest = manifest_path();
    match fs::read_to_string(&manifest) {
        Ok(content) => {
            let expected = content.trim().to_string();
            match current_exe_hash() {
                Ok(actual) if actual == expected => CheckResult {
                    name,
                    ok: true,
                    details: format!("SHA-256 matches manifest ({})", short(&actual)),
                },
                Ok(actual) => CheckResult {
                    name,
                    ok: false,
                    details: format!(
                        "MISMATCH — expected {}, got {}. The binary may be tampered!",
                        short(&expected),
                        short(&actual)
                    ),
                },
                Err(e) => CheckResult {
                    name,
                    ok: false,
                    details: e,
                },
            }
        }
        Err(_) => {
            // Trust-on-first-use: no manifest yet, create one now.
            match current_exe_hash() {
                Ok(h) => {
                    let _ = fs::write(&manifest, format!("{}\n", h));
                    CheckResult {
                        name,
                        ok: true,
                        details: "no manifest found — created one (trust-on-first-use)".into(),
                    }
                }
                Err(e) => CheckResult {
                    name,
                    ok: false,
                    details: e,
                },
            }
        }
    }
}

pub fn verify_database() -> CheckResult {
    let name = "Signature database integrity".to_string();
    match SignatureDb::load(&db_path()) {
        Ok(db) => CheckResult {
            name,
            ok: true,
            details: format!("{} signatures, version {}", db.len(), db.version),
        },
        Err(e) => CheckResult {
            name,
            ok: false,
            details: e,
        },
    }
}

pub fn engine_self_test() -> CheckResult {
    let name = "Engine self-test".to_string();
    let db = match SignatureDb::load(&db_path()) {
        Ok(d) => d,
        Err(e) => {
            return CheckResult {
                name,
                ok: false,
                details: format!("cannot load DB: {}", e),
            }
        }
    };
    // EICAR is the industry-standard harmless test string every AV must detect.
    let eicar: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let eicar_detected =
        db.check_sha256(&sha256_hex(eicar)).is_some() || !db.check_content(eicar).is_empty();
    let clean: &[u8] = b"Hello, this is a harmless text file.\n";
    let clean_ok =
        db.check_sha256(&sha256_hex(clean)).is_none() && db.check_content(clean).is_empty();
    if eicar_detected && clean_ok {
        CheckResult {
            name,
            ok: true,
            details: "EICAR detected, clean sample passed".into(),
        }
    } else {
        CheckResult {
            name,
            ok: false,
            details: format!(
                "self-test failed (eicar_detected={}, clean_ok={}) — engine may be tampered",
                eicar_detected, clean_ok
            ),
        }
    }
}

#[cfg(unix)]
fn dir_mode(path: &std::path::Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

pub fn check_data_dir_permissions() -> CheckResult {
    let name = "Data directory permissions".to_string();
    #[cfg(unix)]
    {
        return match dir_mode(&crate::data_dir()) {
            Some(0o700) => CheckResult {
                name,
                ok: true,
                details: "mode 0o700".into(),
            },
            Some(m) => CheckResult {
                name,
                ok: false,
                details: format!("mode {:o} — should be 0o700", m),
            },
            None => CheckResult {
                name,
                ok: false,
                details: "data directory missing (run 'init')".into(),
            },
        };
    }
    #[cfg(not(unix))]
    {
        CheckResult {
            name,
            ok: true,
            details: "permission check is Unix-only".into(),
        }
    }
}

pub fn check_quarantine_permissions() -> CheckResult {
    let name = "Quarantine protection".to_string();
    #[cfg(unix)]
    {
        return match dir_mode(&crate::quarantine::quarantine_dir()) {
            Some(0o700) => CheckResult {
                name,
                ok: true,
                details: "mode 0o700".into(),
            },
            Some(m) => CheckResult {
                name,
                ok: false,
                details: format!("mode {:o} — should be 0o700", m),
            },
            None => CheckResult {
                name,
                ok: true,
                details: "quarantine empty/not created yet".into(),
            },
        };
    }
    #[cfg(not(unix))]
    {
        CheckResult {
            name,
            ok: true,
            details: "permission check is Unix-only".into(),
        }
    }
}

/// Anti-tamper guard: remembers the DB file hash at scan start and
/// verifies it hasn't changed (e.g. signatures deleted by malware
/// in the middle of a long scan).
pub struct TamperGuard {
    db_hash: String,
}

impl TamperGuard {
    pub fn new() -> Self {
        let h = fs::read(db_path())
            .map(|d| sha256_hex(&d))
            .unwrap_or_default();
        Self { db_hash: h }
    }

    pub fn verify(&self) -> bool {
        match fs::read(db_path()) {
            Ok(d) => sha256_hex(&d) == self.db_hash,
            Err(_) => false,
        }
    }
}

#[cfg(target_os = "linux")]
fn pid_alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{}", pid)).exists()
}

#[cfg(not(target_os = "linux"))]
fn pid_alive(_pid: u32) -> bool {
    true // conservative: assume alive
}

/// Single-instance lock with stale-lock detection.
pub fn acquire_lock() -> Result<(), String> {
    let lock = lock_path();
    if lock.exists() {
        if let Ok(content) = fs::read_to_string(&lock) {
            if let Ok(pid) = content.trim().parse::<u32>() {
                if pid_alive(pid) {
                    return Err(format!(
                        "another Sentinel AV instance is running (pid {})",
                        pid
                    ));
                }
            }
        }
        // Stale lock from a crashed process — remove it.
        let _ = fs::remove_file(&lock);
    }
    fs::write(&lock, std::process::id().to_string()).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn release_lock() {
    let _ = fs::remove_file(lock_path());
}
