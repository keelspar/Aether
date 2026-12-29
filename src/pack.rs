//! Offline signature packs — "USB update" bundles for air-gapped machines.
//!
//! A pack is a ZIP containing:
//!   signatures.db        (the checksummed signature database)
//!   dns_blocklist.txt    (the DNS blocklist)
//!   manifest.json        {"version","created","db_sha256","dns_sha256","signatures"}
//!   manifest.json.sig    Ed25519 signature (hex) over manifest.json bytes,
//!                        made offline with tools/sign_release.py
//!
//! Import verifies: (1) the Ed25519 signature with the embedded public key,
//! (2) both SHA-256 hashes against the signed manifest, (3) the database's
//! internal checksum by actually loading it. Only then are files installed
//! (previous versions kept as .bak). Fully offline — the pack can travel on
//! a USB stick to a machine with no network at all.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use crate::archive;
use crate::ed25519;
use crate::json;
use crate::net::hex_to_bytes;
use crate::self_update::EMBEDDED_PUBKEY_HEX;
use crate::sha256::sha256_hex;
use crate::signatures::SignatureDb;

pub struct PackInfo {
    pub version: String,
    pub created: String,
    pub signatures: usize,
    pub dns_domains: usize,
}

pub fn import_pack(pack_path: &Path) -> Result<PackInfo, String> {
    let bytes = fs::read(pack_path)
        .map_err(|e| format!("cannot read pack {}: {}", pack_path.display(), e))?;
    let entries =
        archive::extract_zip(&bytes).map_err(|e| format!("invalid pack zip: {:?}", e))?;
    let find = |name: &str| -> Result<Vec<u8>, String> {
        entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.data.clone())
            .ok_or_else(|| format!("pack is missing '{}'", name))
    };
    let manifest_bytes = find("manifest.json")?;
    let sig_bytes = find("manifest.json.sig")?;
    let sig_text = String::from_utf8_lossy(&sig_bytes).trim().to_string();
    let sig_vec = hex_to_bytes(&sig_text)?;
    if sig_vec.len() != 64 {
        return Err(format!(
            "pack signature must be 64 bytes, got {}",
            sig_vec.len()
        ));
    }
    let pk_vec = hex_to_bytes(EMBEDDED_PUBKEY_HEX)?;
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&pk_vec);
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_vec);
    if !ed25519::verify(&pk, &manifest_bytes, &sig) {
        return Err(
            "pack SIGNATURE verification FAILED — refusing unsigned/foreign pack".into(),
        );
    }

    let manifest_text =
        String::from_utf8(manifest_bytes).map_err(|e| format!("manifest: {}", e))?;
    let m = json::parse(&manifest_text)?;
    let getf = |k: &str| -> String {
        m.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let version = getf("version");
    let created = getf("created");
    let db_sha = getf("db_sha256");
    let dns_sha = getf("dns_sha256");

    let db_data = find("signatures.db")?;
    let dns_data = find("dns_blocklist.txt")?;
    if sha256_hex(&db_data) != db_sha.trim().to_lowercase() {
        return Err("pack: signatures.db hash does not match the signed manifest".into());
    }
    if sha256_hex(&dns_data) != dns_sha.trim().to_lowercase() {
        return Err("pack: dns_blocklist.txt hash does not match the signed manifest".into());
    }

    let dir = crate::data_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    // Validate the database by truly loading it (internal checksum trailer).
    let tmp_db = dir.join("signatures.db.import.tmp");
    fs::write(&tmp_db, &db_data).map_err(|e| e.to_string())?;
    let db = SignatureDb::load(&tmp_db)?;
    let sig_count = db.len();
    let dns_count = dns_data
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty() && l[0] != b'#')
        .count();

    // Install atomically with backups.
    let final_db = crate::self_protection::db_path();
    if final_db.exists() {
        let _ = fs::copy(&final_db, dir.join("signatures.db.bak"));
    }
    fs::rename(&tmp_db, &final_db)
        .map_err(|e| format!("cannot install signatures.db: {}", e))?;

    let final_dns = crate::dns_filter::blocklist_path();
    if final_dns.exists() {
        let _ = fs::copy(&final_dns, dir.join("dns_blocklist.txt.bak"));
    }
    let tmp_dns = dir.join("dns_blocklist.txt.import.tmp");
    fs::write(&tmp_dns, &dns_data).map_err(|e| e.to_string())?;
    fs::rename(&tmp_dns, &final_dns)
        .map_err(|e| format!("cannot install dns_blocklist.txt: {}", e))?;

    // File contents changed under the same paths — drop the clean cache.
    let _ = fs::remove_file(crate::cache::cache_path());

    Ok(PackInfo {
        version,
        created,
        signatures: sig_count,
        dns_domains: dns_count,
    })
}

/// `sentinel-av update --offline <pack.zip>` entry point.
pub fn run_cli(pack_path: &Path) -> ExitCode {
    println!("Sentinel AV — импорт офлайн-пакета сигнатур: {}", pack_path.display());
    match import_pack(pack_path) {
        Ok(info) => {
            println!(
                "[+] Пакет установлен: версия {}, создан {}, сигнатур {}, DNS-доменов {}",
                info.version, info.created, info.signatures, info.dns_domains
            );
            println!("[+] Работает полностью офлайн. Предыдущие файлы сохранены как .bak");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[X] {}", e);
            ExitCode::FAILURE
        }
    }
}
