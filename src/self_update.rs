//! Self-update from GitHub Releases, protected by a free (self-generated)
//! Ed25519 signature.
//!
//! Trust model: `release.json` (version, asset name, SHA-256 of the binary)
//! is published next to `release.json.sig` — the maintainer's Ed25519
//! signature over the exact manifest bytes, produced offline with
//! tools/sign_release.py. The binary only embeds the *public* key, so:
//!
//!   * downloading over HTTPS from GitHub (free, no paid code-signing cert),
//!   * AND verifying the Ed25519 signature before trusting even a byte of it,
//!
//! means a compromised CDN/GitHub/MITM still cannot push a malicious
//! "update": without the private key no valid signature can be produced.
//! The downloaded binary's SHA-256 is additionally checked against the
//! signed manifest, then the binary is replaced atomically.

use std::fs;
use std::process::ExitCode;

use crate::config::Config;
use crate::ed25519;
use crate::json;
use crate::net::{download, hex_to_bytes};
use crate::sha256::sha256_hex;

/// Ed25519 public key of the Sentinel AV release signer (hex). The matching
/// private key never ships in the binary — see tools/sign_release.py.
pub const EMBEDDED_PUBKEY_HEX: &str =
    "c991986f5d5a6830fd0b63e8b4fa31d53f62167097fffb087178703fdfadb07f";

#[derive(Debug, Clone)]
pub struct ReleaseInfo {
    pub version: String,
    pub binary_asset: String,
    pub sha256: String,
    pub notes: String,
}

/// Base URL of the "latest release" assets. Resolution order:
/// env SENTINEL_AV_UPDATE_BASE > env SENTINEL_AV_REPO > config github_repo >
/// built-in default (change the default once you publish your repository).
pub fn update_base() -> String {
    if let Ok(v) = std::env::var("SENTINEL_AV_UPDATE_BASE") {
        let v = v.trim();
        if !v.is_empty() {
            return v.trim_end_matches('/').to_string();
        }
    }
    let repo = match std::env::var("SENTINEL_AV_REPO") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => Config::load().get("github_repo", "keelspar/Aether"),
    };
    format!(
        "https://github.com/{}/releases/latest/download",
        repo.trim_matches('/')
    )
}

/// Download release.json + signature and verify the Ed25519 signature with
/// the embedded public key. Only then is the manifest parsed and returned.
pub fn fetch_verified_release() -> Result<ReleaseInfo, String> {
    let base = update_base();
    let manifest_url = format!("{}/release.json", base);
    let manifest = download(&manifest_url)?;
    let sig_bytes_raw = download(&format!("{}/release.json.sig", base))?;
    let sig_text = String::from_utf8_lossy(&sig_bytes_raw)
        .trim()
        .to_string();
    let sig_vec = hex_to_bytes(&sig_text)?;
    if sig_vec.len() != 64 {
        return Err(format!(
            "signature must be 64 bytes, got {}",
            sig_vec.len()
        ));
    }
    let pk_vec = hex_to_bytes(EMBEDDED_PUBKEY_HEX)?;
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&pk_vec);
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_vec);
    if !ed25519::verify(&pk, &manifest, &sig) {
        return Err(
            "SIGNATURE VERIFICATION FAILED — refusing to trust this release \
             (manifest was not signed by the Sentinel AV release key)"
                .into(),
        );
    }
    let text = String::from_utf8(manifest)
        .map_err(|e| format!("release.json is not valid UTF-8: {}", e))?;
    let v = json::parse(&text)?;
    let get = |k: &str| -> Result<String, String> {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| format!("release.json: missing string field '{}'", k))
    };
    Ok(ReleaseInfo {
        version: get("version")?,
        binary_asset: get("binary")?,
        sha256: get("sha256")?,
        notes: v
            .get("notes")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
    })
}

/// Numeric dotted-version comparison ("1.10.0" > "1.9.9").
pub fn version_newer(candidate: &str, current: &str) -> bool {
    fn parts(v: &str) -> Vec<u64> {
        v.split('.')
            .map(|seg| {
                let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
                digits.parse::<u64>().unwrap_or(0)
            })
            .collect()
    }
    let a = parts(candidate);
    let b = parts(current);
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}

/// Check (without installing) whether a signed newer release exists.
pub fn check_for_update() -> Result<Option<ReleaseInfo>, String> {
    let rel = fetch_verified_release()?;
    if version_newer(&rel.version, env!("CARGO_PKG_VERSION")) {
        Ok(Some(rel))
    } else {
        Ok(None)
    }
}

pub fn install(rel: &ReleaseInfo) -> Result<(), String> {
    let base = update_base();
    let url = format!("{}/{}", base, rel.binary_asset.trim_matches('/'));
    let bytes = download(&url)?;
    let digest = sha256_hex(&bytes);
    if digest != rel.sha256.trim().to_lowercase() {
        return Err(format!(
            "SHA-256 mismatch for downloaded binary (manifest {}, got {}) — aborting",
            rel.sha256, digest
        ));
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe
        .parent()
        .ok_or("cannot determine executable directory")?
        .to_path_buf();
    let tmp = dir.join("sentinel-av.new");
    fs::write(&tmp, &bytes).map_err(|e| format!("cannot write {}: {}", tmp.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    }
    // Keep a backup of the running binary, then atomically replace it
    // (rename within the same directory; on Linux the old inode stays
    // alive for the running process).
    let bak = dir.join("sentinel-av.bak");
    let _ = fs::copy(&exe, &bak);
    fs::rename(&tmp, &exe).map_err(|e| format!("cannot replace {}: {}", exe.display(), e))?;
    Ok(())
}

/// `self-update [--check]` CLI entry point.
pub fn run(check_only: bool) -> ExitCode {
    println!("Sentinel AV {} — self-update check (signed releases)", env!("CARGO_PKG_VERSION"));
    println!("update source: {}", update_base());
    match check_for_update() {
        Ok(Some(rel)) => {
            println!("[+] Signed update available: v{} (current v{})", rel.version, env!("CARGO_PKG_VERSION"));
            if !rel.notes.is_empty() {
                println!("    notes: {}", rel.notes);
            }
            if check_only {
                println!("[*] --check mode: not installing. Run 'sentinel-av self-update' to install.");
                return ExitCode::SUCCESS;
            }
            match install(&rel) {
                Ok(()) => {
                    println!("[+] Updated to v{} — signature and SHA-256 verified.", rel.version);
                    println!("[*] A backup of the previous binary is at sentinel-av.bak next to the executable.");
                    println!("[*] Restart Sentinel AV to run the new version.");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[X] Install failed: {}", e);
                    ExitCode::FAILURE
                }
            }
        }
        Ok(None) => {
            println!("[OK] You are on the latest signed release.");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[X] {}", e);
            eprintln!("[X] Hint: publish releases at github.com/<owner>/<repo> (see tools/sign_release.py)");
            eprintln!("[X] or set github_repo in ~/.sentinel-av/config.txt / SENTINEL_AV_REPO.");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare() {
        assert!(version_newer("1.10.0", "1.9.9"));
        assert!(version_newer("0.2.0", "0.1.0"));
        assert!(!version_newer("0.1.0", "0.1.0"));
        assert!(!version_newer("0.0.9", "0.1.0"));
        assert!(version_newer("2", "1.9.9.9"));
    }
}
