//! Cloud reputation checks "in the style of VirusTotal".
//!
//! Looks a file (by SHA-256) up in multi-engine databases:
//!   * VirusTotal v3  — GET /api/v3/files/{sha256}   (free key, 4 req/min)
//!   * MalwareBazaar  — POST query=get_info          (optional second source)
//!
//! Transport is the system `curl` binary (bundled with Windows 10+ and
//! present on virtually every Linux) — this keeps the zero-dependency
//! guarantee of the engine while still speaking HTTPS. Keys come from
//! env SENTINEL_VT_KEY / SENTINEL_MB_KEY or config.txt (vt_api_key /
//! mb_api_key, editable in the GUI Settings page).
//!
//!   sentinel-av vt <file|sha256>            one lookup (+ MB if configured)
//!   sentinel-av vt <file> --submit          upload unknown file for scanning
//!   sentinel-av vt-scan <path> [--all]      local scan, then cloud-check
//!                                           flagged files (or all with --all)

use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Duration;

use crate::json;
use crate::sha256::sha256_hex;

const VT_BASE: &str = "https://www.virustotal.com/api/v3";
const MB_URL: &str = "https://mb-api.abuse.ch/api/v1/";
const MAX_HASH_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct VtReport {
    pub found: bool,
    pub sha256: String,
    pub malicious: u32,
    pub suspicious: u32,
    pub undetected: u32,
    pub harmless: u32,
    pub timeout: u32,
    pub reputation: i64,
    pub engines_flagged: Vec<String>,
    pub permalink: String,
    pub message: String,
}

impl VtReport {
    pub fn verdict(&self) -> &'static str {
        if !self.found {
            "unknown"
        } else if self.malicious > 0 {
            "malicious"
        } else if self.suspicious > 0 {
            "suspicious"
        } else {
            "clean"
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MbReport {
    pub found: bool,
    pub sha256: String,
    pub signature: String,
    pub file_type: String,
    pub tags: Vec<String>,
    pub message: String,
}

pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn key_from(env: &str, cfg_key: &str) -> Option<String> {
    if let Ok(v) = std::env::var(env) {
        let v = v.trim().to_string();
        if !v.is_empty() {
            return Some(v);
        }
    }
    let v = crate::config::Config::load().get(cfg_key, "");
    let v = v.trim().to_string();
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

pub fn vt_api_key() -> Option<String> {
    key_from("SENTINEL_VT_KEY", "vt_api_key")
}

pub fn mb_api_key() -> Option<String> {
    key_from("SENTINEL_MB_KEY", "mb_api_key")
}

pub(crate) fn run_curl(args: &[String]) -> Result<String, String> {
    let out = Command::new("curl")
        .args(args)
        .output()
        .map_err(|e| format!("не удалось запустить curl (нужен системный curl — в Windows 10+ он встроен): {}", e))?;
    let body = String::from_utf8_lossy(&out.stdout).to_string();
    if body.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("curl: пустой ответ ({})", err));
    }
    Ok(body)
}

fn count(v: &json::Json, k: &str) -> u32 {
    v.get(k).and_then(|x| x.as_f64()).unwrap_or(0.0) as u32
}

pub fn parse_vt_body(body: &str, sha: &str) -> Result<VtReport, String> {
    let v = json::parse(body).map_err(|e| format!("VirusTotal вернул не-JSON: {}", e))?;
    let mut rep = VtReport {
        sha256: sha.to_lowercase(),
        permalink: format!("https://www.virustotal.com/gui/file/{}", sha.to_lowercase()),
        ..Default::default()
    };
    if let Some(err) = v.get("error") {
        let code = err.get("code").and_then(|x| x.as_str()).unwrap_or("");
        let msg = err.get("message").and_then(|x| x.as_str()).unwrap_or("");
        if code == "NotFoundError" {
            rep.message = "файл не найден в VirusTotal (можно отправить на проверку: vt <файл> --submit)".into();
            return Ok(rep);
        }
        if code == "AuthenticationRequiredError" || code == "WrongCredentialsError" || code == "ForbiddenError" {
            return Err(format!(
                "VirusTotal отклонил ключ ({}: {}). Проверьте vt_api_key в настройках.",
                code, msg
            ));
        }
        return Err(format!("VirusTotal: {} {}", code, msg));
    }
    let data = v.get("data").ok_or("VirusTotal: в ответе нет поля data")?;
    let attrs = data.get("attributes").ok_or("VirusTotal: нет attributes")?;
    rep.found = true;
    if let Some(stats) = attrs.get("last_analysis_stats") {
        rep.malicious = count(stats, "malicious");
        rep.suspicious = count(stats, "suspicious");
        rep.undetected = count(stats, "undetected");
        rep.harmless = count(stats, "harmless");
        rep.timeout = count(stats, "timeout");
    }
    rep.reputation = attrs.get("reputation").and_then(|x| x.as_f64()).unwrap_or(0.0) as i64;
    if let Some(res) = attrs.get("last_analysis_results").and_then(|x| x.as_obj()) {
        for (engine, info) in res {
            let cat = info.get("category").and_then(|x| x.as_str()).unwrap_or("");
            if cat == "malicious" {
                rep.engines_flagged.push(engine.clone());
            }
        }
    }
    rep.engines_flagged.sort();
    rep.engines_flagged.dedup();
    Ok(rep)
}

pub fn lookup_hash(sha256: &str) -> Result<VtReport, String> {
    let sha = sha256.trim().to_lowercase();
    if !is_sha256(&sha) {
        return Err(format!("нужен SHA-256 (64 hex-символа), получено: {}", sha256));
    }
    let key = vt_api_key().ok_or(
        "не задан ключ VirusTotal. Бесплатно: virustotal.com/gui/join-us → ключ в config.txt (vt_api_key=...) или env SENTINEL_VT_KEY",
    )?;
    let url = format!("{}/files/{}", VT_BASE, sha);
    let body = run_curl(&[
        "-s".into(),
        "-m".into(),
        "30".into(),
        "-H".into(),
        format!("x-apikey: {}", key),
        url,
    ])?;
    parse_vt_body(&body, &sha)
}

/// SHA-256 of a file (reads it fully; refuses absurd sizes).
pub fn hash_file(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > MAX_HASH_BYTES {
        return Err(format!(
            "файл больше 512 МБ — хэширование для облачной проверки пропущено: {}",
            path.display()
        ));
    }
    let data = std::fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    Ok(sha256_hex(&data))
}

pub fn lookup_file(path: &Path) -> Result<(String, VtReport), String> {
    let sha = hash_file(path)?;
    let rep = lookup_hash(&sha)?;
    Ok((sha, rep))
}

/// Upload a file to VirusTotal for scanning; returns the analysis id.
pub fn submit_file(path: &Path) -> Result<String, String> {
    let key = vt_api_key().ok_or("не задан ключ VirusTotal (vt_api_key)")?;
    let file_arg = format!("file=@{}", path.display());
    let body = run_curl(&[
        "-s".into(),
        "-m".into(),
        "180".into(),
        "-H".into(),
        format!("x-apikey: {}", key),
        "-F".into(),
        file_arg,
        format!("{}/files", VT_BASE),
    ])?;
    let v = json::parse(&body).map_err(|e| format!("VT вернул не-JSON: {}", e))?;
    v.get("data")
        .and_then(|d| d.get("id"))
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("VT не принял файл: {}", body.chars().take(200).collect::<String>()))
}

pub fn parse_mb_body(body: &str, sha: &str) -> Result<MbReport, String> {
    let v = json::parse(body).map_err(|e| format!("MalwareBazaar вернул не-JSON: {}", e))?;
    let mut rep = MbReport {
        sha256: sha.to_lowercase(),
        ..Default::default()
    };
    let status = v.get("query_status").and_then(|x| x.as_str()).unwrap_or("");
    match status {
        "ok" => {
            rep.found = true;
            if let Some(arr) = v.get("data").and_then(|x| x.as_arr()) {
                if let Some(first) = arr.first() {
                    rep.signature = first.get("signature").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    rep.file_type = first.get("file_type").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    if let Some(tags) = first.get("tags").and_then(|x| x.as_arr()) {
                        rep.tags = tags.iter().filter_map(|t| t.as_str().map(|s| s.to_string())).collect();
                    }
                }
            }
            Ok(rep)
        }
        "hash_not_found" => {
            rep.message = "не найден в MalwareBazaar".into();
            Ok(rep)
        }
        other => Err(format!("MalwareBazaar: статус {}", other)),
    }
}

pub fn lookup_mb(sha256: &str) -> Result<MbReport, String> {
    let sha = sha256.trim().to_lowercase();
    if !is_sha256(&sha) {
        return Err("нужен SHA-256".into());
    }
    let key = mb_api_key().ok_or("не задан ключ MalwareBazaar (mb_api_key)")?;
    let form = format!("query=get_info&sha256_hash={}", sha);
    let body = run_curl(&[
        "-s".into(),
        "-m".into(),
        "30".into(),
        "-H".into(),
        format!("Auth-Key: {}", key),
        "-d".into(),
        form,
        MB_URL.to_string(),
    ])?;
    parse_mb_body(&body, &sha)
}

fn print_vt(rep: &VtReport, label: &str) {
    println!("VirusTotal: {}", label);
    if !rep.found {
        println!("  {}", rep.message);
        return;
    }
    println!(
        "  вердикт: {} (malicious {}, suspicious {}, undetected {}, harmless {})",
        rep.verdict(), rep.malicious, rep.suspicious, rep.undetected, rep.harmless
    );
    println!("  репутация: {}, sha256: {}", rep.reputation, rep.sha256);
    if !rep.engines_flagged.is_empty() {
        println!("  детекты движков: {}", rep.engines_flagged.join(", "));
    }
    println!("  {}", rep.permalink);
}

fn record_if_bad(kind: &str, what: &str, rep: &VtReport) {
    match rep.verdict() {
        "malicious" => crate::history::record(
            kind,
            what,
            &format!(
                "VirusTotal: malicious={} suspicious={} flagged=[{}]",
                rep.malicious,
                rep.suspicious,
                rep.engines_flagged.join(", ")
            ),
            "alert",
        ),
        "suspicious" => crate::history::record(
            kind,
            what,
            &format!("VirusTotal: suspicious={}", rep.suspicious),
            "noted",
        ),
        _ => {}
    }
}

fn cmd_one(args: &[String]) -> ExitCode {
    let submit = args.iter().any(|a| a == "--submit");
    let target = match args.iter().find(|a| !a.starts_with("--")) {
        Some(t) => t.clone(),
        None => {
            eprintln!("Usage: sentinel-av vt <файл|sha256> [--submit]");
            return ExitCode::from(2);
        }
    };
    let (sha, report) = if is_sha256(&target) {
        match lookup_hash(&target) {
            Ok(r) => (target.to_lowercase(), r),
            Err(e) => {
                eprintln!("[X] {}", e);
                return ExitCode::from(3);
            }
        }
    } else {
        let p = Path::new(&target);
        if !p.exists() {
            eprintln!("[X] файл не существует: {}", target);
            return ExitCode::from(2);
        }
        if p.is_dir() {
            eprintln!("[X] {} — папка. Для папок: sentinel-av vt-scan <путь>", target);
            return ExitCode::from(2);
        }
        match lookup_file(p) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("[X] {}", e);
                return ExitCode::from(3);
            }
        }
    };
    if !report.found && submit && !is_sha256(&target) {
        println!("Файла нет в VirusTotal — отправляю на анализ {}…", target);
        match submit_file(Path::new(&target)) {
            Ok(id) => {
                println!("Анализ поставлен в очередь: {}", id);
                println!("Прогресс: https://www.virustotal.com/api/v3/analyses/{}", id);
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("[X] отправка не удалась: {}", e);
                return ExitCode::from(3);
            }
        }
    }
    print_vt(&report, &target);
    record_if_bad("vt", &target, &report);
    // Second opinion from MalwareBazaar when its key is configured.
    if mb_api_key().is_some() {
        match lookup_mb(&sha) {
            Ok(mb) => {
                if mb.found {
                    println!(
                        "MalwareBazaar: найден ({}, {}, теги: {})",
                        mb.file_type,
                        if mb.signature.is_empty() { "без сигнатуры" } else { &mb.signature },
                        if mb.tags.is_empty() { "—".to_string() } else { mb.tags.join(", ") }
                    );
                    crate::history::record("vt", &target, &format!("MalwareBazaar: {}", mb.signature), "alert");
                } else {
                    println!("MalwareBazaar: {}", mb.message);
                }
            }
            Err(e) => eprintln!("[!] MalwareBazaar: {}", e),
        }
    }
    match report.verdict() {
        "malicious" => ExitCode::from(1),
        "suspicious" => ExitCode::from(2),
        _ => ExitCode::SUCCESS,
    }
}

fn cmd_scan(args: &[String]) -> ExitCode {
    let all = args.iter().any(|a| a == "--all");
    let target = match args.iter().find(|a| !a.starts_with("--")) {
        Some(t) => Path::new(t).to_path_buf(),
        None => {
            eprintln!("Usage: sentinel-av vt-scan <путь> [--all]");
            return ExitCode::from(2);
        }
    };
    if vt_api_key().is_none() {
        eprintln!("[X] не задан ключ VirusTotal (vt_api_key в config.txt или env SENTINEL_VT_KEY)");
        return ExitCode::from(3);
    }
    let db_path = crate::self_protection::db_path();
    let db = match crate::signatures::SignatureDb::load(&db_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[X] {}", e);
            return ExitCode::FAILURE;
        }
    };
    let guard = crate::self_protection::TamperGuard::new();
    let opts = crate::scanner::ScanOptions {
            use_yara: true,
            use_clam: true,
            use_script_guard: true,
            use_prompt_guard: true,
            use_neural: true,
        deep: false,
        jobs: None,
        use_heuristics: true,
        scan_archives: true,
        cache: None,
    };
    println!("[*] Локальное сканирование {}…", target.display());
    let results = crate::scanner::scan_path(&target, &db, &opts, &guard);
    let flagged: Vec<_> = results
        .iter()
        .filter(|r| {
            (all && !r.sha256.is_empty())
                || matches!(r.status, crate::scanner::ScanStatus::Infected | crate::scanner::ScanStatus::Suspicious)
        })
        .filter(|r| !r.sha256.is_empty())
        .collect();
    println!(
        "[*] Облачной проверке подлежат {} файл(ов){}. Лимит бесплатного ключа VT — 4 запроса/мин, между запросами пауза 16 c.",
        flagged.len(),
        if all { " (режим --all)" } else { " (только локально помеченные)" }
    );
    let mut malicious = 0;
    let mut first = true;
    for r in &flagged {
        if !first {
            std::thread::sleep(Duration::from_secs(16));
        }
        first = false;
        match lookup_hash(&r.sha256) {
            Ok(rep) => {
                print_vt(&rep, &r.path.display().to_string());
                if rep.verdict() == "malicious" {
                    malicious += 1;
                }
                record_if_bad("vt", &r.path.display().to_string(), &rep);
            }
            Err(e) => eprintln!("[!] {}: {}", r.path.display(), e),
        }
    }
    println!("[*] Готово. Подтверждено облаком как вредоносных: {}", malicious);
    if malicious > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

pub fn run_cli(args: &[String]) -> ExitCode {
    match args.first().map(|s| s.as_str()) {
        Some("vt-scan") => cmd_scan(&args[1..]),
        Some(_) | None => cmd_one(args),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_found() {
        let body = r#"{"data":{"id":"abc","type":"file","attributes":{"sha256":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","reputation":3,"last_analysis_stats":{"malicious":61,"suspicious":1,"undetected":9,"harmless":0,"timeout":2},"last_analysis_results":{"CrowdStrike":{"category":"malicious","result":"W97M/Agent"},"ClamAV":{"category":"malicious","result":"Win.Trojan.Eicar-995"},"Kaspersky":{"category":"undetected","result":null}}}}}"#;
        let rep = parse_vt_body(body, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f").unwrap();
        assert!(rep.found);
        assert_eq!(rep.malicious, 61);
        assert_eq!(rep.suspicious, 1);
        assert_eq!(rep.verdict(), "malicious");
        assert_eq!(rep.engines_flagged.len(), 2);
        assert!(rep.permalink.contains("virustotal.com/gui/file/275a"));
    }

    #[test]
    fn parse_not_found_and_auth() {
        let nf = r#"{"error":{"code":"NotFoundError","message":"File not found"}}"#;
        let rep = parse_vt_body(nf, "0000000000000000000000000000000000000000000000000000000000000000").unwrap();
        assert!(!rep.found);
        assert_eq!(rep.verdict(), "unknown");
        let auth = r#"{"error":{"code":"AuthenticationRequiredError","message":"X-Apikey header is missing"}}"#;
        assert!(parse_vt_body(auth, "0000000000000000000000000000000000000000000000000000000000000000").is_err());
    }

    #[test]
    fn parse_mb() {
        let body = r#"{"query_status":"ok","data":[{"sha256_hash":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","signature":"Test.EICAR","file_type":"exe","tags":["eicar","test"]}]}"#;
        let rep = parse_mb_body(body, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f").unwrap();
        assert!(rep.found);
        assert_eq!(rep.signature, "Test.EICAR");
        assert_eq!(rep.tags.len(), 2);
        let nf = r#"{"query_status":"hash_not_found"}"#;
        assert!(!parse_mb_body(nf, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f").unwrap().found);
    }

    #[test]
    fn sha256_shape() {
        assert!(is_sha256("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"));
        assert!(!is_sha256("abcd"));
        assert!(!is_sha256("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"));
    }
}
