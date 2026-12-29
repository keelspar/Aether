//! Web GUI: a zero-dependency HTTP server (std::net::TcpListener) serving a
//! single-page dashboard (embedded HTML/CSS/JS, no external assets).
//!
//! Binds 0.0.0.0 so it works locally, on a LAN and behind the Arena live
//! preview proxy. NOTE: there is no authentication — treat the GUI port as
//! trusted-network-only (it can trigger scans, applies setting fixes and
//! starts the DNS filter).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::config::Config;
use crate::cve;
use crate::dns_filter::{self, DnsFilter};
use crate::json::{self, Json};
use crate::quarantine;
use crate::scanner::{self, ScanOptions, ScanResult, ScanStatus};
use crate::self_protection;
use crate::exclusions;
use crate::history;
use crate::netmon;
use crate::procscan;
use crate::schedule;
use crate::signatures::SignatureDb;
use crate::startup;

struct ScanJob {
    running: bool,
    error: String,
    target: String,
    started: String,
    results: Vec<String>, // pre-serialized JSON objects
}

struct CveJob {
    running: bool,
    error: String,
    started: String,
    report: Option<cve::AuditReport>,
}

struct LogJob {
    running: bool,
    done: bool,
    lines: Vec<String>,
}

struct ProcJob {
    running: bool,
    error: String,
    started: String,
    results: Vec<String>,
}

struct DnsState {
    running: bool,
    error: String,
    port: u16,
    upstream: String,
    stop: Option<Arc<AtomicBool>>,
    filter: Option<Arc<DnsFilter>>,
}

struct AppState {
    scan: Mutex<ScanJob>,
    cve_job: Mutex<CveJob>,
    update_job: Mutex<LogJob>,
    selfupdate_job: Mutex<LogJob>,
    dns: Mutex<DnsState>,
    proc_job: Mutex<ProcJob>,
    sched_status: Mutex<String>,
    config: Mutex<Config>,
}

impl AppState {
    fn new() -> Self {
        AppState {
            scan: Mutex::new(ScanJob {
                running: false,
                error: String::new(),
                target: String::new(),
                started: String::new(),
                results: Vec::new(),
            }),
            cve_job: Mutex::new(CveJob {
                running: false,
                error: String::new(),
                started: String::new(),
                report: None,
            }),
            update_job: Mutex::new(LogJob {
                running: false,
                done: false,
                lines: Vec::new(),
            }),
            selfupdate_job: Mutex::new(LogJob {
                running: false,
                done: false,
                lines: Vec::new(),
            }),
            dns: Mutex::new(DnsState {
                running: false,
                error: String::new(),
                port: 5353,
                upstream: dns_filter::default_upstream(),
                stop: None,
                filter: None,
            }),
            proc_job: Mutex::new(ProcJob {
                running: false,
                error: String::new(),
                started: String::new(),
                results: Vec::new(),
            }),
            sched_status: Mutex::new(String::new()),
            config: Mutex::new(Config::load()),
        }
    }
}

/// `aether gui [--port N]` entry point. Blocks forever serving requests.
pub fn run(port: u16) -> ExitCode {
    let state = Arc::new(AppState::new());
    let listener = match TcpListener::bind(("0.0.0.0", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[X] Не удалось занять порт {}: {}", port, e);
            return ExitCode::FAILURE;
        }
    };
    println!("Aether GUI: http://127.0.0.1:{}/", port);
    println!("(привязка 0.0.0.0 — интерфейс доступен по сети; не публикуйте порт в интернет без фаервола)");
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let st = state.clone();
                std::thread::spawn(move || handle_conn(s, st));
            }
            Err(_) => continue,
        }
    }
    ExitCode::SUCCESS
}

fn handle_conn(mut stream: TcpStream, state: Arc<AppState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(p) = find_subslice(&buf, b"\r\n\r\n") {
                        header_end = Some(p + 4);
                        content_len = parse_content_length(&buf[..p + 4]);
                    }
                }
                if let Some(he) = header_end {
                    if buf.len() >= he + content_len {
                        break;
                    }
                }
                if buf.len() > (1 << 20) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if buf.is_empty() {
        return;
    }
    let he = header_end.unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..he]).to_string();
    let body_start = he.min(buf.len());
    let body = String::from_utf8_lossy(&buf[body_start..]).to_string();
    let mut first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let raw_path = parts.next().unwrap_or("/").to_string();
    let path = raw_path.split('?').next().unwrap_or("/").to_string();
    first_line = ""; // silence unused warnings pattern
    let _ = first_line;

    let (code, ctype, payload) = route(&method, &path, &body, &state);
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        code,
        reason,
        ctype,
        payload.len(),
        payload
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_content_length(head: &[u8]) -> usize {
    let text = String::from_utf8_lossy(head).to_lowercase();
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("content-length:") {
            return rest.trim().parse::<usize>().unwrap_or(0);
        }
    }
    0
}

fn route(method: &str, path: &str, body: &str, state: &Arc<AppState>) -> (u16, &'static str, String) {
    match (method, path) {
        ("GET", "/") => (200, "text/html; charset=utf-8", HTML_PAGE.to_string()),
        ("GET", "/api/status") => (200, "application/json", status_json(state)),
        ("POST", "/api/scan") => {
            let req = parse_body(body);
            let target = req
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if target.trim().is_empty() {
                return err(400, "path пустой");
            }
            let deep = req.get("deep").and_then(|v| v.as_bool()).unwrap_or(false);
            let jobs = req
                .get("jobs")
                .and_then(|v| v.as_f64())
                .map(|n| n as usize)
                .filter(|&n| n >= 1);
            let neural = req.get("neural").and_then(|v| v.as_bool()).unwrap_or(true);
            match start_scan(state.clone(), target, deep, jobs, neural) {
                Ok(()) => (200, "application/json", "{\"started\":true}".into()),
                Err(e) => err(409, &e),
            }
        }
        ("GET", "/api/scan") => (200, "application/json", scan_job_json(state)),
        ("POST", "/api/cve") => match start_cve(state.clone()) {
            Ok(()) => (200, "application/json", "{\"started\":true}".into()),
            Err(e) => err(409, &e),
        },
        ("GET", "/api/cve") => (200, "application/json", cve_job_json(state)),
        ("POST", "/api/settings/fix") => {
            let req = parse_body(body);
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match cve::apply_fix(id) {
                Ok(msg) => (
                    200,
                    "application/json",
                    format!(
                        "{{\"ok\":true,\"message\":\"{}\"}}",
                        json::escape(&msg)
                    ),
                ),
                Err(e) => err(400, &e),
            }
        }
        ("GET", "/api/prefs") => (200, "application/json", prefs_json()),
        ("POST", "/api/prefs") => {
            let req = parse_body(body);
            let key = req.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let on = req.get("on").and_then(|v| v.as_bool()).unwrap_or(false);
            match crate::config::set_pref(&key, on) {
                Ok(()) => (200, "application/json", "{\"ok\":true}".into()),
                Err(e) => err(400, &e),
            }
        }
        ("GET", "/api/settings") => (200, "application/json", settings_json(state)),
        ("POST", "/api/settings") => {
            let req = parse_body(body);
            let key = req.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let value = req
                .get("value")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if key.trim().is_empty() {
                return err(400, "key пустой");
            }
            let mut cfg = state.config.lock().unwrap();
            match cfg.set(&key, &value) {
                Ok(()) => (200, "application/json", "{\"ok\":true}".into()),
                Err(e) => err(500, &e),
            }
        }
        ("GET", "/api/quarantine") => {
            (200, "application/json", quarantine_json())
        }
        ("POST", "/api/quarantine/restore") => {
            let req = parse_body(body);
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match quarantine::restore(id) {
                Ok(p) => (
                    200,
                    "application/json",
                    format!(
                        "{{\"ok\":true,\"restored\":\"{}\"}}",
                        json::escape(&p)
                    ),
                ),
                Err(e) => err(400, &e),
            }
        }
        ("GET", "/api/dns") => (200, "application/json", dns_json(state)),
        ("POST", "/api/dns/start") => {
            let req = parse_body(body);
            let port = req
                .get("port")
                .and_then(|v| v.as_f64())
                .map(|n| n as u16)
                .unwrap_or(5353);
            let upstream = req
                .get("upstream")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let upstream = if upstream.is_empty() {
                dns_filter::default_upstream()
            } else {
                upstream
            };
            match dns_start(state, port, upstream) {
                Ok(()) => (200, "application/json", "{\"ok\":true}".into()),
                Err(e) => err(400, &e),
            }
        }
        ("POST", "/api/dns/stop") => {
            dns_stop(state);
            (200, "application/json", "{\"ok\":true}".into())
        }
        ("POST", "/api/dnscheck") => {
            let req = parse_body(body);
            let input = req.get("input").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if input.trim().is_empty() {
                return err(400, "input пустой");
            }
            let upstream = {
                let cfg = state.config.lock().unwrap();
                cfg.get("dns_upstream", &dns_filter::default_upstream())
            };
            let filter = DnsFilter::new(upstream.clone());
            let report = dns_filter::check_link(&input, &filter, &upstream);
            (200, "application/json", link_report_json(&report))
        }
        ("POST", "/api/update") => match start_log_job(
            state.clone(),
            JobKind::Update,
        ) {
            Ok(()) => (200, "application/json", "{\"started\":true}".into()),
            Err(e) => err(409, &e),
        },
        ("POST", "/api/selfupdate") => {
            let req = parse_body(body);
            let check_only = req
                .get("checkOnly")
                .map(|v| matches!(v, Json::Bool(true)))
                .unwrap_or(true);
            match start_log_job(state.clone(), JobKind::SelfUpdate(check_only)) {
                Ok(()) => (200, "application/json", "{\"started\":true}".into()),
                Err(e) => err(409, &e),
            }
        }
        ("GET", "/api/jobs") => {
            let up = state.update_job.lock().unwrap();
            let up_s = job_json(&up);
            drop(up);
            let su = state.selfupdate_job.lock().unwrap();
            let su_s = job_json(&su);
            drop(su);
            (
                200,
                "application/json",
                format!("{{\"update\":{},\"selfupdate\":{}}}", up_s, su_s),
            )
        }
        ("GET", "/api/watchlog") => (200, "application/json", watchlog_json()),
        ("POST", "/api/vt") => {
            let req = parse_body(body);
            let target = req.get("target").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if target.is_empty() {
                return err(400, "target пустой");
            }
            let outcome = (|| -> Result<String, String> {
                let (sha, rep) = if crate::vt::is_sha256(&target) {
                    (target.to_lowercase(), crate::vt::lookup_hash(&target)?)
                } else {
                    let pth = std::path::PathBuf::from(&target);
                    if !pth.exists() {
                        return Err("файл не найден и это не SHA-256".into());
                    }
                    crate::vt::lookup_file(&pth)?
                };
                if rep.found && rep.verdict() != "clean" {
                    history::record(
                        "vt",
                        &target,
                        &format!(
                            "VirusTotal: malicious={} suspicious={} ({})",
                            rep.malicious,
                            rep.suspicious,
                            rep.engines_flagged.join(", ")
                        ),
                        if rep.verdict() == "malicious" { "alert" } else { "noted" },
                    );
                }
                Ok(vt_report_json(&sha, &rep))
            })();
            match outcome {
                Ok(s) => (200, "application/json", s),
                Err(e) => err(400, &e),
            }
        }
        ("POST", "/api/smart") => match crate::smart::run_smart() {
            Ok(rep) => (200, "application/json", smart_json(&rep)),
            Err(e) => err(400, &e),
        },
        ("POST", "/api/vault") => vault_route(body),
        ("POST", "/api/pwgen") => {
            let req = parse_body(body);
            let len = req.get("len").and_then(|v| v.as_f64()).unwrap_or(20.0) as usize;
            let lower = req.get("lower").and_then(|v| v.as_bool()).unwrap_or(true);
            let upper = req.get("upper").and_then(|v| v.as_bool()).unwrap_or(true);
            let digits = req.get("digits").and_then(|v| v.as_bool()).unwrap_or(true);
            let symbols = req.get("symbols").and_then(|v| v.as_bool()).unwrap_or(true);
            let pw = crate::tools::generate_password(len, lower, upper, digits, symbols);
            (
                200,
                "application/json",
                format!("{{\"password\":\"{}\"}}", json::escape(&pw)),
            )
        }
        ("GET", "/api/net-devices") => {
            let devs = crate::netmon::list_lan_devices();
            let arr = devs
                .iter()
                .map(|d| {
                    format!(
                        "{{\"ip\":\"{}\",\"mac\":\"{}\",\"vendor\":\"{}\",\"iface\":\"{}\",\"complete\":{}}}",
                        json::escape(&d.ip),
                        json::escape(&d.mac),
                        json::escape(&d.vendor),
                        json::escape(&d.iface),
                        d.complete
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            (200, "application/json", format!("{{\"devices\":[{}]}}", arr))
        }
        ("GET", "/api/wifi") => {
            let nets = crate::tools::list_wifi();
            let arr = nets
                .iter()
                .map(|n| {
                    format!(
                        "{{\"ssid\":\"{}\",\"auth\":\"{}\"}}",
                        json::escape(&n.ssid),
                        json::escape(&n.auth)
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            (200, "application/json", format!("{{\"networks\":[{}]}}", arr))
        }
        ("POST", "/api/netcheck") => {
            let nc = crate::tools::run_netcheck();
            (
                200,
                "application/json",
                format!(
                    "{{\"local_ip\":\"{}\",\"gateway\":\"{}\",\"dns_ms\":{},\"https_code\":\"{}\",\"https_ms\":{},\"external_ip\":\"{}\"}}",
                    json::escape(&nc.local_ip),
                    json::escape(&nc.gateway),
                    nc.dns_ms.map(|m| m.to_string()).unwrap_or_else(|| "null".into()),
                    json::escape(&nc.https_code),
                    nc.https_ms.map(|m| m.to_string()).unwrap_or_else(|| "null".into()),
                    json::escape(&nc.external_ip)
                ),
            )
        }
        ("GET", "/api/privacy") => {
            let dirs = crate::cleaner::privacy_report();
            let total: u64 = dirs.iter().map(|d| d.bytes).sum();
            let arr = dirs
                .iter()
                .map(|d| {
                    format!(
                        "{{\"label\":\"{}\",\"path\":\"{}\",\"bytes\":{},\"files\":{}}}",
                        json::escape(&d.label),
                        json::escape(&d.path.display().to_string()),
                        d.bytes,
                        d.files
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            (
                200,
                "application/json",
                format!("{{\"dirs\":[{}],\"total_bytes\":{}}}", arr, total),
            )
        }
        ("POST", "/api/privacy/clean") => {
            let (files, freed) = crate::cleaner::clean_privacy();
            if files > 0 {
                crate::history::record(
                    "cleaner",
                    "",
                    &format!("browser caches cleaned via GUI: {} files, {}", files, crate::cleaner::human_size(freed)),
                    "noted",
                );
            }
            (
                200,
                "application/json",
                format!(
                    "{{\"files\":{},\"bytes\":{},\"human\":\"{}\"}}",
                    files,
                    freed,
                    json::escape(&crate::cleaner::human_size(freed))
                ),
            )
        }
        ("POST", "/api/urlscan") => {
            let req = parse_body(body);
            let url = req.get("url").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if url.is_empty() {
                return err(400, "url пустой");
            }
            let rep = crate::urlscan::scan_url(&url);
            if rep.verdict == "dangerous" {
                crate::history::record("urlscan", &url, &format!("dangerous URL score {}", rep.score), "alert");
            }
            (
                200,
                "application/json",
                format!(
                    "{{\"url\":\"{}\",\"final_url\":\"{}\",\"http_code\":\"{}\",\"score\":{},\"verdict\":\"{}\",\"dns_blocked\":{},\"signals\":[{}]}}",
                    json::escape(&rep.url),
                    json::escape(&rep.final_url),
                    json::escape(&rep.http_code),
                    rep.score,
                    json::escape(&rep.verdict),
                    rep.dns_blocked,
                    rep.signals.iter().map(|s| format!("\"{}\"", json::escape(s))).collect::<Vec<_>>().join(",")
                ),
            )
        }
        ("GET", "/api/wifi-scan") => {
            let aps = crate::tools::scan_wifi_env();
            let warns = crate::tools::analyze_env(&aps);
            let arr = aps.iter().map(|a| format!(
                "{{\"ssid\":\"{}\",\"bssid\":\"{}\",\"signal\":{},\"auth\":\"{}\",\"channel\":\"{}\"}}",
                json::escape(&a.ssid), json::escape(&a.bssid), a.signal, json::escape(&a.auth), json::escape(&a.channel)
            )).collect::<Vec<_>>().join(",");
            let warr = warns.iter().map(|w| format!("\"{}\"", json::escape(w))).collect::<Vec<_>>().join(",");
            (200, "application/json", format!("{{\"aps\":[{}],\"warnings\":[{}]}}", arr, warr))
        }
        ("POST", "/api/breachcheck") => {
            let req = parse_body(body);
            let email = req.get("email").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if !email.contains('@') {
                return err(400, "нужен email");
            }
            match crate::tools::breachcheck_email(&email) {
                Ok(names) => {
                    if !names.is_empty() {
                        crate::history::record("breachcheck", &email, &format!("found in {} breaches", names.len()), "alert");
                    }
                    (
                        200,
                        "application/json",
                        format!(
                            "{{\"count\":{},\"breaches\":[{}]}}",
                            names.len(),
                            names.iter().map(|n| format!("\"{}\"", json::escape(n))).collect::<Vec<_>>().join(",")
                        ),
                    )
                }
                Err(e) => err(400, &e),
            }
        }
        ("GET", "/api/camcheck") => {
            let apps = crate::tools::list_cam_apps();
            let arr = apps.iter().map(|a| format!(
                "{{\"kind\":\"{}\",\"app\":\"{}\",\"consent\":\"{}\"}}",
                json::escape(&a.kind), json::escape(&a.app), json::escape(&a.consent)
            )).collect::<Vec<_>>().join(",");
            (200, "application/json", format!("{{\"apps\":[{}]}}", arr))
        }
        ("POST", "/api/camcheck/deny") => match crate::tools::deny_all_cams() {
            Ok(m) => {
                crate::history::record("camcheck", "", "webcam/mic access denied for all apps via GUI", "noted");
                (200, "application/json", format!("{{\"message\":\"{}\"}}", json::escape(&m)))
            }
            Err(e) => err(400, &e),
        },
        ("POST", "/api/filecrypt") => {
            let req = parse_body(body);
            let gs = |k: &str| req.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let action = gs("action");
            let path = std::path::PathBuf::from(gs("path"));
            let master = gs("master");
            if master.is_empty() {
                return err(400, "укажите пароль шифрования");
            }
            if !path.is_file() {
                return err(400, "файл не найден");
            }
            let data = match std::fs::read(&path) {
                Ok(d) => d,
                Err(e) => return err(400, &e.to_string()),
            };
            let (out_path, payload) = if action == "enc" {
                let mut s = path.clone().into_os_string();
                s.push(".enc");
                let op = std::path::PathBuf::from(s);
                (op, crate::vault::encrypt_bytes(&master, &data))
            } else if action == "dec" {
                match crate::vault::decrypt_bytes(&master, &data) {
                    Ok(pt) => {
                        let name = path.to_string_lossy();
                        let op = if name.ends_with(".enc") {
                            std::path::PathBuf::from(&name[..name.len() - 4])
                        } else {
                            let mut s = path.clone().into_os_string();
                            s.push(".dec");
                            std::path::PathBuf::from(s)
                        };
                        (op, pt)
                    }
                    Err(e) => return err(400, &e),
                }
            } else {
                return err(400, "action: enc|dec");
            };
            if out_path.exists() {
                return err(400, &format!("{} уже существует", out_path.display()));
            }
            match std::fs::write(&out_path, &payload) {
                Ok(()) => {
                    crate::history::record("filecrypt", &path.display().to_string(), &format!("{} -> {}", action, out_path.display()), "noted");
                    (
                        200,
                        "application/json",
                        format!(
                            "{{\"ok\":true,\"out\":\"{}\",\"bytes\":{}}}",
                            json::escape(&out_path.display().to_string()),
                            payload.len()
                        ),
                    )
                }
                Err(e) => err(400, &e.to_string()),
            }
        }
        ("GET", "/api/kids") => {
            let cfg = crate::dns_filter::load_kids_cfg();
            let active = crate::dns_filter::kids_active_at(&cfg, crate::timeutil::now_unix());
            (
                200,
                "application/json",
                format!(
                    "{{\"enabled\":{},\"from\":\"{}\",\"to\":\"{}\",\"tz_offset\":{},\"active\":{},\"count\":{}}}",
                    cfg.enabled,
                    crate::dns_filter::fmt_hhmm(cfg.from_min),
                    crate::dns_filter::fmt_hhmm(cfg.to_min),
                    cfg.tz_offset_min,
                    active,
                    cfg.domains.len()
                ),
            )
        }
        ("POST", "/api/kids") => {
            let req = parse_body(body);
            let gb = |k: &str| req.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
            let gs = |k: &str| req.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let from = crate::dns_filter::parse_hhmm(&gs("from"));
            let to = crate::dns_filter::parse_hhmm(&gs("to"));
            let off = req.get("tz_offset").and_then(|v| v.as_f64()).unwrap_or(180.0) as i32;
            match crate::dns_filter::save_kids_cfg(gb("enabled"), from, to, off) {
                Ok(()) => {
                    crate::history::record("kids", "", &format!("parental profile {}", if gb("enabled") { "on" } else { "off" }), "noted");
                    (200, "application/json", "{\"ok\":true}".into())
                }
                Err(e) => err(400, &e),
            }
        }
        ("GET", "/api/neural") => {
            let info = crate::neural::model_info();
            (
                200,
                "application/json",
                format!(
                    "{{\"present\":{},\"source\":\"{}\",\"dims\":[{}],\"malware\":{},\"clean\":{},\"trained_at\":{}}}",
                    info.present,
                    json::escape(&info.source),
                    info.dims.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(","),
                    info.pos,
                    info.neg,
                    info.trained_at
                ),
            )
        }
        ("POST", "/api/neural") => {
            let req = parse_body(body);
            let path = req.get("path").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if path.is_empty() {
                return err(400, "нужен path к файлу");
            }
            match crate::neural::predict_path(std::path::Path::new(&path)) {
                Ok(p) => {
                    let score = (p * 100.0) as u32;
                    if p >= 0.85 {
                        crate::history::record("neural", &path, &format!("ML score {}", score), "alert");
                    }
                    (
                        200,
                        "application/json",
                        format!(
                            "{{\"path\":\"{}\",\"score\":{},\"prob\":{:.4},\"verdict\":\"{}\"}}",
                            json::escape(&path),
                            score,
                            p,
                            crate::neural::verdict_of(p)
                        ),
                    )
                }
                Err(e) => err(400, &e),
            }
        }
        ("GET", "/api/drivers") => {
            let drv = crate::drivers::list_drivers();
            let notes = crate::drivers::enforcement_notes();
            let arr = drv.iter().map(|d| format!(
                "{{\"name\":\"{}\",\"path\":\"{}\",\"state\":\"{}\",\"signature\":\"{}\",\"signed\":{},\"flags\":[{}]}}",
                json::escape(&d.name), json::escape(&d.path), json::escape(&d.state),
                json::escape(&d.signature), d.signed,
                d.flags.iter().map(|f| format!("\"{}\"", json::escape(f))).collect::<Vec<_>>().join(",")
            )).collect::<Vec<_>>().join(",");
            let narr = notes.iter().map(|n| format!("\"{}\"", json::escape(n))).collect::<Vec<_>>().join(",");
            (200, "application/json", format!("{{\"count\":{},\"drivers\":[{}],\"notes\":[{}]}}", drv.len(), arr, narr))
        }
        ("GET", "/api/persist") => {
            let items = crate::persist::hunt();
            let arr = items.iter().map(|i| format!(
                "{{\"name\":\"{}\",\"location\":\"{}\",\"command\":\"{}\",\"user\":\"{}\",\"score\":{},\"flags\":[{}]}}",
                json::escape(&i.name), json::escape(&i.location), json::escape(&i.command),
                json::escape(&i.user), i.score,
                i.flags.iter().map(|f| format!("\"{}\"", json::escape(f))).collect::<Vec<_>>().join(",")
            )).collect::<Vec<_>>().join(",");
            (200, "application/json", format!("{{\"count\":{},\"items\":[{}]}}", items.len(), arr))
        }
        ("GET", "/api/extaudit") => {
            let exts = crate::extaudit::audit();
            let arr = exts.iter().map(|e| format!(
                "{{\"browser\":\"{}\",\"name\":\"{}\",\"id\":\"{}\",\"version\":\"{}\",\"score\":{},\"permissions\":[{}],\"flags\":[{}]}}",
                json::escape(&e.browser), json::escape(&e.name), json::escape(&e.id),
                json::escape(&e.version), e.score,
                e.permissions.iter().map(|x| format!("\"{}\"", json::escape(x))).collect::<Vec<_>>().join(","),
                e.flags.iter().map(|f| format!("\"{}\"", json::escape(f))).collect::<Vec<_>>().join(",")
            )).collect::<Vec<_>>().join(",");
            (200, "application/json", format!("{{\"count\":{},\"extensions\":[{}]}}", exts.len(), arr))
        }
        ("GET", "/api/usbaudit") => {
            let devs = crate::usbaudit::list_usb();
            let arr = devs.iter().map(|d| format!(
                "{{\"name\":\"{}\",\"vid\":\"{}\",\"pid\":\"{}\",\"kind\":\"{}\",\"trust\":{},\"flags\":[{}]}}",
                json::escape(&d.name), json::escape(&d.vendor_id), json::escape(&d.product_id),
                json::escape(&d.kind), d.trust,
                d.flags.iter().map(|f| format!("\"{}\"", json::escape(f))).collect::<Vec<_>>().join(",")
            )).collect::<Vec<_>>().join(",");
            (200, "application/json", format!("{{\"count\":{},\"devices\":[{}]}}", devs.len(), arr))
        }
        ("POST", "/api/sandbox") => {
            let req = parse_body(body);
            let path = req.get("path").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let seconds = req.get("seconds").and_then(|v| v.as_f64()).unwrap_or(12.0) as u64;
            if path.is_empty() {
                return err(400, "нужен path к файлу");
            }
            let target = std::path::PathBuf::from(&path);
            if !target.is_file() {
                return err(400, "файл не найден");
            }
            // Detonation is slow; run in a thread and answer immediately
            // is complicated by the synchronous API — run inline with the
            // user-supplied timeout (capped 60s in run_sandbox).
            match crate::sandbox::run_sandbox(&target, seconds) {
                Ok(rep) => {
                    if rep.verdict == "dangerous" {
                        crate::history::record("sandbox", &rep.file, &format!("dangerous behavior score {}", rep.score), "alert");
                    }
                    let arr = |v: &Vec<String>| v.iter().map(|x| format!("\"{}\"", json::escape(x))).collect::<Vec<_>>().join(",");
                    (
                        200,
                        "application/json",
                        format!(
                            "{{\"file\":\"{}\",\"seconds_run\":{},\"exit_code\":{},\"score\":{},\"verdict\":\"{}\",\"new_files\":[{}],\"modified_files\":[{}],\"spawned\":[{}],\"tcp_remotes\":[{}],\"scan_hits\":[{}],\"notes\":[{}]}}",
                            json::escape(&rep.file), rep.seconds_run,
                            rep.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "null".into()),
                            rep.score, json::escape(&rep.verdict),
                            arr(&rep.new_files), arr(&rep.modified_files), arr(&rep.spawned),
                            arr(&rep.tcp_remotes), arr(&rep.scan_hits), arr(&rep.notes)
                        ),
                    )
                }
                Err(e) => err(400, &e),
            }
        }
        ("GET", "/api/stats") => (200, "application/json", stats_json()),
        ("GET", "/api/history") => (200, "application/json", history_json()),
        ("GET", "/api/exclusions") => (200, "application/json", exclusions_json()),
        ("POST", "/api/exclusions/add") => {
            let req = parse_body(body);
            let kind = req.get("kind").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let value = req.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if kind.is_empty() || value.trim().is_empty() {
                return err(400, "kind/value пустые");
            }
            match exclusions::add_and_save(&kind, &value) {
                Ok(()) => (200, "application/json", "{\"ok\":true}".into()),
                Err(e) => err(400, &e),
            }
        }
        ("POST", "/api/exclusions/remove") => {
            let req = parse_body(body);
            let kind = req.get("kind").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let value = req.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let removed = exclusions::remove_and_save(&kind, &value);
            (
                200,
                "application/json",
                format!("{{\"ok\":true,\"removed\":{}}}", removed),
            )
        }
        ("GET", "/api/startup") => (200, "application/json", startup_json()),
        ("POST", "/api/startup/disable") => startup_toggle(body, false),
        ("POST", "/api/startup/enable") => startup_toggle(body, true),
        ("POST", "/api/processes") => match start_proc_scan(state.clone()) {
            Ok(()) => (200, "application/json", "{\"started\":true}".into()),
            Err(e) => err(409, &e),
        },
        ("GET", "/api/processes") => (200, "application/json", proc_job_json(state)),
        ("POST", "/api/processes/kill") => {
            let req = parse_body(body);
            let pid = req.get("pid").and_then(|v| v.as_f64()).map(|n| n as u32).unwrap_or(0);
            if pid == 0 {
                return err(400, "pid пустой");
            }
            match procscan::kill_process(pid) {
                Ok(()) => (200, "application/json", "{\"ok\":true}".into()),
                Err(e) => err(400, &e),
            }
        }
        ("GET", "/api/network") => (200, "application/json", network_json()),
        ("POST", "/api/network/block") => {
            let req = parse_body(body);
            let ip = req.get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
            match netmon::block_ip(&ip) {
                Ok(n) => (
                    200,
                    "application/json",
                    format!("{{\"ok\":true,\"count\":{}}}", n),
                ),
                Err(e) => err(400, &e),
            }
        }
        ("GET", "/api/schedule") => (200, "application/json", schedule_json(state)),
        ("POST", "/api/schedule") => {
            let req = parse_body(body);
            let mut cfg = schedule::load();
            if let Some(v) = req.get("enabled") {
                cfg.enabled = matches!(v, Json::Bool(true));
            }
            if let Some(v) = req.get("everyHours").and_then(|x| x.as_f64()) {
                cfg.every_hours = v as u64;
            }
            if let Some(v) = req.get("dailyAt").and_then(|x| x.as_str()) {
                cfg.daily_at = v.to_string();
            }
            if let Some(arr) = req.get("paths").and_then(|x| x.as_arr()) {
                cfg.paths = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect();
            }
            match schedule::save(&cfg) {
                Ok(()) => (200, "application/json", "{\"ok\":true}".into()),
                Err(e) => {
                    let m = e.to_string();
                    err(500, &m)
                }
            }
        }
        ("POST", "/api/schedule/run") => match start_sched_run(state.clone()) {
            Ok(()) => (200, "application/json", "{\"started\":true}".into()),
            Err(e) => err(409, &e),
        },
        ("POST", "/api/quarantine/delete") => {
            let req = parse_body(body);
            let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
            match quarantine::delete_entry(id) {
                Ok(()) => (200, "application/json", "{\"ok\":true}".into()),
                Err(e) => err(400, &e),
            }
        }
        _ => err(404, "not found"),
    }
}

fn err(code: u16, msg: &str) -> (u16, &'static str, String) {
    (
        code,
        "application/json",
        format!("{{\"error\":\"{}\"}}", json::escape(msg)),
    )
}

fn parse_body(body: &str) -> Json {
    if body.trim().is_empty() {
        return Json::Obj(Vec::new());
    }
    json::parse(body).unwrap_or(Json::Obj(Vec::new()))
}

fn result_json(r: &ScanResult) -> String {
    let status = match r.status {
        ScanStatus::Clean => "clean",
        ScanStatus::Infected => "infected",
        ScanStatus::Suspicious => "suspicious",
        ScanStatus::Error => "error",
        ScanStatus::Skipped => "skipped",
    };
    format!(
        "{{\"path\":\"{}\",\"status\":\"{}\",\"sha256\":\"{}\",\"size\":{},\"detections\":[{}]}}",
        json::escape(&r.path.display().to_string()),
        status,
        r.sha256,
        r.size,
        r.detections
            .iter()
            .map(|d| format!("\"{}\"", json::escape(d)))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn status_json(state: &Arc<AppState>) -> String {
    let db_path = self_protection::db_path();
    let (sig_count, db_version, db_age) = match SignatureDb::load(&db_path) {
        Ok(db) => {
            let age = std::fs::metadata(&db_path)
                .ok()
                .and_then(|m| m.modified().ok())
                .map(|t| {
                    let secs = t
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    ((crate::timeutil::now_unix() - secs).max(0) / 86400).to_string()
                })
                .unwrap_or_else(|| "?".into());
            (db.len().to_string(), db.version.clone(), age)
        }
        Err(_) => ("—".into(), "—".into(), "—".into()),
    };
    let checks = vec![
        self_protection::verify_executable_integrity(),
        self_protection::verify_database(),
        self_protection::engine_self_test(),
        self_protection::check_data_dir_permissions(),
        self_protection::check_quarantine_permissions(),
    ];
    let checks_json = checks
        .iter()
        .map(|c| {
            format!(
                "{{\"name\":\"{}\",\"ok\":{},\"details\":\"{}\"}}",
                json::escape(&c.name),
                c.ok,
                json::escape(&c.details)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let (dns_running, dns_blocked, dns_total) = {
        let dns = state.dns.lock().unwrap();
        let (b, t) = match &dns.filter {
            Some(f) => {
                let st = f.stats.lock().unwrap();
                (st.blocked, st.total)
            }
            None => (0, 0),
        };
        (dns.running, b, t)
    };
    format!(
        "{{\"version\":\"{}\",\"signatures\":\"{}\",\"db_version\":\"{}\",\"db_age_days\":\"{}\",\"selfcheck\":[{}],\"dns\":{{\"running\":{},\"blocked\":{},\"total\":{}}}}}",
        env!("CARGO_PKG_VERSION"),
        sig_count,
        json::escape(&db_version),
        db_age,
        checks_json,
        dns_running,
        dns_blocked,
        dns_total
    )
}

fn start_scan(
    state: Arc<AppState>,
    target: String,
    deep: bool,
    jobs: Option<usize>,
    neural: bool,
) -> Result<(), String> {
    {
        let mut job = state.scan.lock().unwrap();
        if job.running {
            return Err("сканирование уже идёт".into());
        }
        job.running = true;
        job.error.clear();
        job.results.clear();
        job.target = target.clone();
        job.started = crate::timeutil::now_iso();
    }
    std::thread::spawn(move || {
        let outcome = (|| -> Result<Vec<String>, String> {
            let db = SignatureDb::load(&self_protection::db_path())?;
            let guard = self_protection::TamperGuard::new();
            let cache = std::sync::Arc::new(std::sync::Mutex::new(
                crate::cache::ScanCache::load(),
            ));
            let opts = ScanOptions {
            use_yara: true,
            use_clam: true,
            use_script_guard: true,
            use_prompt_guard: true,
            use_neural: neural,
        deep,
        jobs,
                use_heuristics: true,
                scan_archives: true,
                cache: Some(cache.clone()),
            };
            let tp = PathBuf::from(&target);
            // Mail files get attachment-aware scanning.
            if crate::mail::is_mail_path(&tp) {
                let findings = crate::mail::scan_mail(&tp, &db, &opts);
                for f in &findings {
                    history::record(
                        "mail",
                        &target,
                        &format!("{}: {}", f.part, f.detections.join(", ")),
                        "alert",
                    );
                }
                return Ok(findings
                    .iter()
                    .map(|f| {
                        format!(
                            "{{\"path\":\"{}\",\"status\":\"{}\",\"sha256\":\"\",\"size\":0,\"detections\":[{}]}}",
                            json::escape(&format!("{} — {}", target, f.part)),
                            f.status,
                            f.detections
                                .iter()
                                .map(|d| format!("\"{}\"", json::escape(d)))
                                .collect::<Vec<_>>()
                                .join(",")
                        )
                    })
                    .collect());
            }
            let results = scanner::scan_path(&tp, &db, &opts, &guard);
            for r in &results {
                match r.status {
                    ScanStatus::Infected | ScanStatus::Suspicious => {
                        history::record(
                            "scan",
                            &r.path.display().to_string(),
                            &r.detections.join(", "),
                            "alert",
                        );
                    }
                    _ => {}
                }
            }
            if let Ok(c) = cache.lock() {
                let _ = c.save();
            }
            Ok(results.iter().map(result_json).collect())
        })();
        let mut job = state.scan.lock().unwrap();
        job.running = false;
        match outcome {
            Ok(v) => job.results = v,
            Err(e) => job.error = e,
        }
    });
    Ok(())
}

fn scan_job_json(state: &Arc<AppState>) -> String {
    let job = state.scan.lock().unwrap();
    format!(
        "{{\"running\":{},\"error\":\"{}\",\"target\":\"{}\",\"started\":\"{}\",\"results\":[{}]}}",
        job.running,
        json::escape(&job.error),
        json::escape(&job.target),
        job.started,
        job.results.join(",")
    )
}

fn start_cve(state: Arc<AppState>) -> Result<(), String> {
    {
        let mut job = state.cve_job.lock().unwrap();
        if job.running {
            return Err("проверка CVE уже идёт".into());
        }
        job.running = true;
        job.error.clear();
        job.started = crate::timeutil::now_iso();
    }
    std::thread::spawn(move || {
        let outcome = cve::run_audit(None);
        let mut job = state.cve_job.lock().unwrap();
        job.running = false;
        match outcome {
            Ok(r) => job.report = Some(r),
            Err(e) => job.error = e,
        }
    });
    Ok(())
}

fn cve_job_json(state: &Arc<AppState>) -> String {
    let job = state.cve_job.lock().unwrap();
    let report_json = match &job.report {
        Some(r) => {
            let findings: Vec<String> = r
                .findings
                .iter()
                .map(|f| {
                    format!(
                        "{{\"package\":\"{}\",\"version\":\"{}\",\"count\":{},\"cves\":[{}],\"fixed\":{},\"fix\":\"{}\"}}",
                        json::escape(&f.package),
                        json::escape(&f.version),
                        f.cve_ids.len(),
                        f.cve_ids
                            .iter()
                            .map(|c| format!("\"{}\"", json::escape(c)))
                            .collect::<Vec<_>>()
                            .join(","),
                        match &f.fixed_version {
                            Some(v) => format!("\"{}\"", json::escape(v)),
                            None => "null".to_string(),
                        },
                        json::escape(&f.fix_command)
                    )
                })
                .collect();
            let settings: Vec<String> = r
                .settings
                .iter()
                .map(|s| {
                    format!(
                        "{{\"id\":\"{}\",\"title\":\"{}\",\"detail\":\"{}\",\"severity\":\"{}\",\"fix\":\"{}\",\"auto_fixable\":{}}}",
                        json::escape(&s.id),
                        json::escape(&s.title),
                        json::escape(&s.detail),
                        json::escape(&s.severity),
                        json::escape(&s.fix_hint),
                        s.auto_fixable
                    )
                })
                .collect();
            let notes: Vec<String> = r
                .notes
                .iter()
                .map(|n| format!("\"{}\"", json::escape(n)))
                .collect();
            format!(
                "{{\"packages\":{},\"ecosystem\":\"{}\",\"os\":\"{}\",\"findings\":[{}],\"settings\":[{}],\"notes\":[{}]}}",
                r.packages_checked,
                json::escape(&r.ecosystem),
                json::escape(&r.os_name),
                findings.join(","),
                settings.join(","),
                notes.join(",")
            )
        }
        None => "null".to_string(),
    };
    format!(
        "{{\"running\":{},\"error\":\"{}\",\"started\":\"{}\",\"report\":{}}}",
        job.running,
        json::escape(&job.error),
        job.started,
        report_json
    )
}

fn prefs_json() -> String {
    let items: Vec<String> = crate::config::SETTINGS
        .iter()
        .map(|d| {
            format!(
                "{{\"key\":\"{}\",\"group\":\"{}\",\"label\":\"{}\",\"desc\":\"{}\",\"on\":{}}}",
                json::escape(d.key),
                json::escape(d.group),
                json::escape(d.label),
                json::escape(d.desc),
                crate::config::pref(d.key)
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn settings_json(state: &Arc<AppState>) -> String {
    let cfg = state.config.lock().unwrap();
    let entries: Vec<String> = cfg
        .all_sorted()
        .iter()
        .map(|(k, v)| format!("\"{}\":\"{}\"", json::escape(k), json::escape(v)))
        .collect();
    drop(cfg);
    let issues: Vec<String> = cve::audit_settings()
        .iter()
        .map(|s| {
            format!(
                "{{\"id\":\"{}\",\"title\":\"{}\",\"detail\":\"{}\",\"severity\":\"{}\",\"fix\":\"{}\",\"auto_fixable\":{}}}",
                json::escape(&s.id),
                json::escape(&s.title),
                json::escape(&s.detail),
                json::escape(&s.severity),
                json::escape(&s.fix_hint),
                s.auto_fixable
            )
        })
        .collect();
    format!(
        "{{\"config\":{{{}}},\"issues\":[{}]}}",
        entries.join(","),
        issues.join(",")
    )
}

fn quarantine_json() -> String {
    let entries = quarantine::list_entries();
    let items: Vec<String> = entries
        .iter()
        .map(|e| {
            format!(
                "{{\"id\":\"{}\",\"sha256\":\"{}\",\"detections\":\"{}\",\"original\":\"{}\",\"when\":\"{}\"}}",
                json::escape(&e.id),
                json::escape(&e.sha256),
                json::escape(&e.detections),
                json::escape(&e.original_path),
                json::escape(&e.date)
            )
        })
        .collect();
    format!("{{\"entries\":[{}]}}", items.join(","))
}

fn dns_start(state: &Arc<AppState>, port: u16, upstream: String) -> Result<(), String> {
    let mut dns = state.dns.lock().unwrap();
    if dns.running {
        return Err("DNS-фильтр уже запущен".into());
    }
    let bind = format!("0.0.0.0:{}", port);
    // Probe-bind to surface errors synchronously.
    UdpSocket::bind(&bind).map_err(|e| format!("порт {} недоступен: {}", port, e))?;
    let filter = Arc::new(DnsFilter::new(upstream.clone()));
    let (stop, _handle) = dns_filter::start_background(filter.clone(), &bind);
    dns.running = true;
    dns.error.clear();
    dns.port = port;
    dns.upstream = upstream;
    dns.stop = Some(stop);
    dns.filter = Some(filter);
    Ok(())
}

fn dns_stop(state: &Arc<AppState>) {
    let mut dns = state.dns.lock().unwrap();
    if let Some(stop) = &dns.stop {
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    dns.running = false;
}

fn dns_json(state: &Arc<AppState>) -> String {
    let dns = state.dns.lock().unwrap();
    let (total, blocked, recent, list_size) = match &dns.filter {
        Some(f) => {
            let st = f.stats.lock().unwrap();
            let recent: Vec<String> = st
                .recent
                .iter()
                .rev()
                .take(40)
                .map(|e| {
                    format!(
                        "{{\"name\":\"{}\",\"blocked\":{},\"qtype\":\"{}\",\"time\":\"{}\"}}",
                        json::escape(&e.name),
                        e.blocked,
                        dns_filter::qtype_name(e.qtype),
                        json::escape(&e.time)
                    )
                })
                .collect();
            (st.total, st.blocked, recent.join(","), f.blocklist.len())
        }
        None => (0, 0, String::new(), 0),
    };
    format!(
        "{{\"running\":{},\"error\":\"{}\",\"port\":{},\"upstream\":\"{}\",\"total\":{},\"blocked\":{},\"blocklist_size\":{},\"recent\":[{}]}}",
        dns.running,
        json::escape(&dns.error),
        dns.port,
        json::escape(&dns.upstream),
        total,
        blocked,
        list_size,
        recent
    )
}

fn link_report_json(r: &dns_filter::LinkReport) -> String {
    format!(
        "{{\"input\":\"{}\",\"domain\":\"{}\",\"blocked\":{},\"addresses\":[{}],\"cnames\":[{}],\"note\":\"{}\"}}",
        json::escape(&r.input),
        json::escape(&r.domain),
        r.blocked,
        r.addresses
            .iter()
            .map(|a| format!("\"{}\"", json::escape(a)))
            .collect::<Vec<_>>()
            .join(","),
        r.cnames
            .iter()
            .map(|a| format!("\"{}\"", json::escape(a)))
            .collect::<Vec<_>>()
            .join(","),
        json::escape(&r.note)
    )
}

enum JobKind {
    Update,
    SelfUpdate(bool), // check_only
}

fn start_log_job(state: Arc<AppState>, kind: JobKind) -> Result<(), String> {
    {
        let mut j = match &kind {
            JobKind::Update => state.update_job.lock().unwrap(),
            JobKind::SelfUpdate(_) => state.selfupdate_job.lock().unwrap(),
        };
        if j.running {
            return Err("задание уже выполняется".into());
        }
        j.running = true;
        j.done = false;
        j.lines = vec!["Запущено…".to_string()];
    }
    let st = state.clone();
    std::thread::spawn(move || {
        let mut lines: Vec<String> = Vec::new();
        match &kind {
            JobKind::Update => {
                lines.push("Обновление баз сигнатур и DNS-блоклиста выполняется в фоновом потоке (подробности — в консоли сервера).".into());
                let code = crate::update::run_update();
                let count = SignatureDb::load(&self_protection::db_path())
                    .map(|db| db.len().to_string())
                    .unwrap_or_else(|_| "?".into());
                lines.push(format!(
                    "{} В базе теперь {} сигнатур.",
                    if code == ExitCode::SUCCESS {
                        "Готово."
                    } else {
                        "Завершено с ошибкой."
                    },
                    count
                ));
            }
            JobKind::SelfUpdate(check_only) => {
                match crate::self_update::check_for_update() {
                    Ok(Some(rel)) => {
                        lines.push(format!(
                            "Доступно подписанное обновление: v{} (текущая v{})",
                            rel.version,
                            env!("CARGO_PKG_VERSION")
                        ));
                        if *check_only {
                            lines.push("Режим проверки: установка не выполняется.".into());
                        } else {
                            match crate::self_update::install(&rel) {
                                Ok(()) => lines.push(format!(
                                    "Установлено v{} (подпись и SHA-256 проверены). Перезапустите Aether.",
                                    rel.version
                                )),
                                Err(e) => lines.push(format!("Установка не удалась: {}", e)),
                            }
                        }
                    }
                    Ok(None) => lines.push(format!(
                        "Актуальная версия: v{} — новее подписанных релизов нет.",
                        env!("CARGO_PKG_VERSION")
                    )),
                    Err(e) => lines.push(format!("Проверка не удалась: {}", e)),
                }
            }
        }
        let mut j = match &kind {
            JobKind::Update => st.update_job.lock().unwrap(),
            JobKind::SelfUpdate(_) => st.selfupdate_job.lock().unwrap(),
        };
        j.lines = lines;
        j.running = false;
        j.done = true;
    });
    Ok(())
}

fn job_json(j: &LogJob) -> String {
    format!(
        "{{\"running\":{},\"done\":{},\"lines\":[{}]}}",
        j.running,
        j.done,
        j.lines
            .iter()
            .map(|l| format!("\"{}\"", json::escape(l)))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn watchlog_json() -> String {
    let path = crate::data_dir().join("watch.log");
    let lines: Vec<String> = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .rev()
        .take(30)
        .map(|l| format!("\"{}\"", json::escape(l)))
        .collect();
    format!("{{\"lines\":[{}]}}", lines.join(","))
}

fn vt_report_json(sha: &str, rep: &crate::vt::VtReport) -> String {
    format!(
        "{{\"sha256\":\"{}\",\"found\":{},\"verdict\":\"{}\",\"malicious\":{},\"suspicious\":{},\"undetected\":{},\"harmless\":{},\"timeout\":{},\"reputation\":{},\"engines\":[{}],\"permalink\":\"{}\",\"message\":\"{}\"}}",
        json::escape(sha),
        rep.found,
        rep.verdict(),
        rep.malicious,
        rep.suspicious,
        rep.undetected,
        rep.harmless,
        rep.timeout,
        rep.reputation,
        rep
            .engines_flagged
            .iter()
            .map(|e| format!("\"{}\"", json::escape(e)))
            .collect::<Vec<_>>()
            .join(","),
        json::escape(&rep.permalink),
        json::escape(&rep.message)
    )
}

fn stats_json() -> String {
    let events = history::read_all();
    let now = crate::timeutil::now_unix();
    let st = history::stats(&events, now);
    let today = now.div_euclid(86400);
    let mut by_day = String::new();
    for d in (today - 13)..=today {
        let c = st.by_day.get(&d).copied().unwrap_or(0);
        by_day.push_str(&format!("{{\"day\":{},\"count\":{}}},", d, c));
    }
    let by_day = by_day.trim_end_matches(',');
    let sigs = SignatureDb::load(&self_protection::db_path())
        .map(|d| d.len().to_string())
        .unwrap_or_else(|_| "—".into());
    format!(
        "{{\"total\":{},\"today\":{},\"quarantined\":{},\"blocked\":{},\"signatures\":\"{}\",\"quarantineCount\":{},\"byDay\":[{}]}}",
        st.total,
        st.today,
        st.quarantined,
        st.blocked,
        json::escape(&sigs),
        quarantine::list_entries().len(),
        by_day
    )
}

fn history_json() -> String {
    let events = history::recent(&history::read_all(), 200);
    let items: Vec<String> = events
        .iter()
        .map(|e| {
            format!(
                "{{\"ts\":{},\"iso\":\"{}\",\"kind\":\"{}\",\"path\":\"{}\",\"detail\":\"{}\",\"action\":\"{}\"}}",
                e.ts,
                crate::timeutil::format_iso(e.ts),
                json::escape(&e.kind),
                json::escape(&e.path),
                json::escape(&e.detail),
                json::escape(&e.action)
            )
        })
        .collect();
    format!("{{\"events\":[{}]}}", items.join(","))
}

fn exclusions_json() -> String {
    let e = exclusions::snapshot();
    let arr = |v: &Vec<String>| {
        v.iter()
            .map(|s| format!("\"{}\"", json::escape(s)))
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "{{\"paths\":[{}],\"exts\":[{}],\"hashes\":[{}]}}",
        arr(&e.paths),
        arr(&e.exts),
        arr(&e.hashes)
    )
}

fn startup_json() -> String {
    let items: Vec<String> = startup::list_entries()
        .iter()
        .map(|e| {
            format!(
                "{{\"id\":\"{}\",\"name\":\"{}\",\"command\":\"{}\",\"location\":\"{}\",\"enabled\":{}}}",
                json::escape(&e.id),
                json::escape(&e.name),
                json::escape(&e.command),
                json::escape(&e.location),
                e.enabled
            )
        })
        .collect();
    format!("{{\"entries\":[{}]}}", items.join(","))
}

fn startup_toggle(body: &str, enable: bool) -> (u16, &'static str, String) {
    let req = parse_body(body);
    let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
    if id.is_empty() {
        return err(400, "id пустой");
    }
    match startup::set_enabled(id, enable) {
        Ok(()) => (200, "application/json", "{\"ok\":true}".into()),
        Err(e) => err(400, &e),
    }
}

fn network_json() -> String {
    let items: Vec<String> = netmon::list_connections()
        .iter()
        .map(|c| {
            format!(
                "{{\"proto\":\"{}\",\"local\":\"{}\",\"remote\":\"{}\",\"state\":\"{}\",\"pid\":{},\"process\":\"{}\"}}",
                json::escape(&c.proto),
                json::escape(&c.local),
                json::escape(&c.remote),
                json::escape(&c.state),
                c.pid,
                json::escape(&c.process)
            )
        })
        .collect();
    format!("{{\"connections\":[{}]}}", items.join(","))
}

fn schedule_json(state: &Arc<AppState>) -> String {
    let cfg = schedule::load();
    let paths: Vec<String> = cfg
        .paths
        .iter()
        .map(|p| format!("\"{}\"", json::escape(p)))
        .collect();
    let status = state.sched_status.lock().unwrap().clone();
    format!(
        "{{\"enabled\":{},\"everyHours\":{},\"dailyAt\":\"{}\",\"paths\":[{}],\"lastRun\":{},\"lastRunIso\":\"{}\",\"status\":\"{}\"}}",
        cfg.enabled,
        cfg.every_hours,
        json::escape(&cfg.daily_at),
        paths.join(","),
        cfg.last_run,
        if cfg.last_run > 0 {
            crate::timeutil::format_iso(cfg.last_run)
        } else {
            String::new()
        },
        json::escape(&status)
    )
}

fn start_proc_scan(state: Arc<AppState>) -> Result<(), String> {
    {
        let mut job = state.proc_job.lock().unwrap();
        if job.running {
            return Err("сканирование процессов уже идёт".into());
        }
        job.running = true;
        job.error.clear();
        job.results.clear();
        job.started = crate::timeutil::now_iso();
    }
    std::thread::spawn(move || {
        let outcome = (|| -> Result<Vec<String>, String> {
            let db = SignatureDb::load(&self_protection::db_path())?;
            let results = procscan::scan_processes(&db);
            for r in &results {
                if r.status == "infected" || r.status == "suspicious" {
                    history::record(
                        "procscan",
                        &r.image,
                        &r.detections.join(", "),
                        "alert",
                    );
                }
            }
            Ok(results
                .iter()
                .map(|r| {
                    format!(
                        "{{\"pid\":{},\"name\":\"{}\",\"image\":\"{}\",\"status\":\"{}\",\"signature\":\"{}\",\"cpu\":{:.1},\"rwx\":{},\"detections\":[{}]}}",
                        r.pid,
                        json::escape(&r.name),
                        json::escape(&r.image),
                        r.status,
                        json::escape(&r.signature),
                        r.cpu_pct,
                        r.rwx_regions,
                        r.detections
                            .iter()
                            .map(|d| format!("\"{}\"", json::escape(d)))
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                })
                .collect())
        })();
        let mut job = state.proc_job.lock().unwrap();
        job.running = false;
        match outcome {
            Ok(v) => job.results = v,
            Err(e) => job.error = e,
        }
    });
    Ok(())
}

fn proc_job_json(state: &Arc<AppState>) -> String {
    let job = state.proc_job.lock().unwrap();
    format!(
        "{{\"running\":{},\"error\":\"{}\",\"started\":\"{}\",\"results\":[{}]}}",
        job.running,
        json::escape(&job.error),
        job.started,
        job.results.join(",")
    )
}

fn start_sched_run(state: Arc<AppState>) -> Result<(), String> {
    {
        let mut s = state.sched_status.lock().unwrap();
        if s.starts_with("running") {
            return Err("плановое сканирование уже идёт".into());
        }
        *s = "running".to_string();
    }
    std::thread::spawn(move || {
        let mut cfg = schedule::load();
        let msg = match schedule::run_once(&mut cfg) {
            Ok(s) => format!(
                "готово: файлов {}, заражено {}, подозрительно {} ({}с)",
                s.files, s.infected, s.suspicious, s.took_secs
            ),
            Err(e) => format!("ошибка: {}", e),
        };
        *state.sched_status.lock().unwrap() = msg;
    });
    Ok(())
}

const HTML_PAGE: &str = include_str!("gui_page.html");

fn smart_json(r: &crate::smart::SmartReport) -> String {
    format!(
        "{{\"score\":{},\"files_scanned\":{},\"infected\":{},\"suspicious\":{},\"bad_processes\":{},\"unsigned_processes\":{},\"startup_enabled\":{},\"lan_devices\":{},\"lan_suspicious\":{},\"cve_findings\":{},\"apps_count\":{},\"secure_boot\":\"{}\",\"notes\":[{}]}}",
        r.score,
        r.files_scanned,
        r.infected,
        r.suspicious,
        r.bad_processes,
        r.unsigned_processes,
        r.startup_enabled,
        r.lan_devices,
        r.lan_suspicious,
        r.cve_findings,
        r.apps_count,
        json::escape(&r.secure_boot),
        r.notes
            .iter()
            .map(|n| format!("\"{}\"", json::escape(n)))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn vault_route(body: &str) -> (u16, &'static str, String) {
    let req = parse_body(body);
    let gs = |k: &str| req.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let action = gs("action");
    let master = gs("master");
    match action.as_str() {
        "status" => (
            200,
            "application/json",
            format!(
                "{{\"exists\":{}}}",
                if crate::vault::exists() {
                    "true"
                } else {
                    "false"
                }
            ),
        ),
        "init" => {
            if master.is_empty() {
                return err(400, "master пустой");
            }
            if crate::vault::exists() {
                return err(400, "сейф уже существует");
            }
            match crate::vault::save(&master, &[]) {
                Ok(()) => (200, "application/json", "{\"ok\":true}".into()),
                Err(e) => err(400, &e),
            }
        }
        "list" => match crate::vault::load(&master) {
            Ok(es) => {
                let arr = es
                    .iter()
                    .map(|e| {
                        let (code, left) = if e.totp.is_empty() {
                            (String::new(), 0u64)
                        } else {
                            crate::totp::totp_now(&e.totp).unwrap_or_default()
                        };
                        format!(
                            "{{\"name\":\"{}\",\"user\":\"{}\",\"url\":\"{}\",\"note\":\"{}\",\"has_totp\":{},\"totp\":\"{}\",\"totp_left\":{}}}",
                            json::escape(&e.name),
                            json::escape(&e.user),
                            json::escape(&e.url),
                            json::escape(&e.note),
                            !e.totp.is_empty(),
                            json::escape(&code),
                            left
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                (200, "application/json", format!("{{\"entries\":[{}]}}", arr))
            }
            Err(e) => err(401, &e),
        },
        "get" => {
            let name = gs("name");
            match crate::vault::load(&master) {
                Ok(es) => match es.iter().find(|e| e.name == name) {
                    Some(e) => {
                        crate::history::record(
                            "vault",
                            &e.name,
                            "password revealed via GUI",
                            "noted",
                        );
                        (
                            200,
                            "application/json",
                            format!(
                                "{{\"name\":\"{}\",\"user\":\"{}\",\"password\":\"{}\"}}",
                                json::escape(&e.name),
                                json::escape(&e.user),
                                json::escape(&e.pass)
                            ),
                        )
                    }
                    None => err(404, "запись не найдена"),
                },
                Err(e) => err(401, &e),
            }
        }
        "add" => {
            let g = |k: &str| {
                req.get("entry")
                    .and_then(|v| v.get(k))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            let entry = crate::vault::Entry {
                name: g("name"),
                user: g("user"),
                pass: g("pass"),
                url: g("url"),
                note: g("note"),
                totp: g("totp"),
            };
            if entry.name.is_empty() || entry.pass.is_empty() {
                return err(400, "нужны name и pass");
            }
            match crate::vault::load(&master).and_then(|mut es| {
                es.retain(|x| x.name != entry.name);
                es.push(entry);
                crate::vault::save(&master, &es)
            }) {
                Ok(()) => (200, "application/json", "{\"ok\":true}".into()),
                Err(e) => err(401, &e),
            }
        }
        "del" => {
            let name = gs("name");
            match crate::vault::load(&master).and_then(|mut es| {
                let before = es.len();
                es.retain(|e| e.name != name);
                if es.len() == before {
                    return Err("запись не найдена".into());
                }
                crate::vault::save(&master, &es)
            }) {
                Ok(()) => (200, "application/json", "{\"ok\":true}".into()),
                Err(e) => err(401, &e),
            }
        }
        _ => err(400, "unknown vault action"),
    }
}
