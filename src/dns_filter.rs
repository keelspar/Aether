//! AdGuard-style DNS filtering: a local UDP DNS server that answers blocked
//! domains with NXDOMAIN and forwards everything else to an upstream
//! resolver. Pure Rust (std::net::UdpSocket), no crates.
//!
//! Usage: point your system's DNS at Sentinel AV (127.0.0.1:<port>) and
//! malware domains from the blocklist stop resolving — C2 servers, phishing
//! pages and payload hosts die at the name-resolution step, before any
//! connection is even attempted. The same blocklist powers `dns-check`,
//! which vettes a single link/domain on demand.

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_AAAA: u16 = 28;

#[derive(Debug, Clone)]
pub struct DnsEvent {
    pub name: String,
    pub blocked: bool,
    pub qtype: u16,
    pub time: String,
}

#[derive(Debug)]
pub struct DnsStats {
    pub total: u64,
    pub blocked: u64,
    pub recent: VecDeque<DnsEvent>,
}

impl DnsStats {
    pub fn new() -> Self {
        DnsStats {
            total: 0,
            blocked: 0,
            recent: VecDeque::new(),
        }
    }

    fn record(&mut self, name: &str, blocked: bool, qtype: u16) {
        self.total += 1;
        if blocked {
            self.blocked += 1;
        }
        self.recent.push_back(DnsEvent {
            name: name.to_string(),
            blocked,
            qtype,
            time: crate::timeutil::now_iso(),
        });
        while self.recent.len() > 200 {
            self.recent.pop_front();
        }
    }
}

pub struct DnsFilter {
    pub blocklist: HashSet<String>,
    pub upstream: String,
    pub stats: Arc<Mutex<DnsStats>>,
    pub kids: KidsCfg,
}

pub fn blocklist_path() -> PathBuf {
    crate::data_dir().join("dns_blocklist.txt")
}

/// First nameserver from /etc/resolv.conf, else 8.8.8.8. Returned as host:port.
pub fn default_upstream() -> String {
    if let Ok(text) = fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                let ip = rest.trim().split_whitespace().next().unwrap_or("");
                if !ip.is_empty() && ip != "127.0.0.1" && ip != "::1" {
                    return format!("{}:53", ip);
                }
            }
        }
    }
    "8.8.8.8:53".to_string()
}

/// Load a blocklist file. Accepts plain domains, AdGuard-style
/// `||example.com^` rules and hosts-file lines (`0.0.0.0 example.com`).
pub fn load_blocklist(path: &Path) -> HashSet<String> {
    let mut out = HashSet::new();
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            if let Some(d) = parse_blocklist_line(line) {
                out.insert(d);
            }
        }
    }
    out
}

fn parse_blocklist_line(line: &str) -> Option<String> {
    let mut s = line.trim();
    if s.is_empty() || s.starts_with('#') || s.starts_with('!') {
        return None;
    }
    // Strip AdGuard rule decorations.
    if let Some(rest) = s.strip_prefix("||") {
        s = rest;
        if let Some(end) = s.find('^') {
            s = &s[..end];
        }
        if let Some(end) = s.find('/') {
            s = &s[..end];
        }
    }
    // Hosts-file line: "<ip> <domain>".
    let token = s.split_whitespace().last().unwrap_or(s);
    let domain = token.trim_end_matches('.').to_lowercase();
    if domain.is_empty() || !domain.contains('.') || domain.contains(' ') {
        return None;
    }
    if domain == "localhost" || domain.ends_with(".localdomain") {
        return None;
    }
    if !domain
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
    {
        return None;
    }
    Some(domain)
}

/// Parse a hosts file (e.g. StevenBlack) into a sorted, de-duplicated domain
/// list suitable for dns_blocklist.txt.
pub fn parse_hosts_content(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut set: HashSet<String> = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let ip = parts.next().unwrap_or("");
        if ip != "0.0.0.0" && ip != "127.0.0.1" {
            continue;
        }
        if let Some(domain) = parts.next() {
            let d = domain.trim_end_matches('.').to_lowercase();
            if d.contains('.')
                && d != "localhost"
                && !d.starts_with("ip6-")
                && !d.starts_with("broadcasthost")
                && d.parse::<std::net::Ipv4Addr>().is_err()
            {
                set.insert(d);
            }
        }
    }
    let mut v: Vec<String> = set.into_iter().collect();
    v.sort();
    v
}

impl DnsFilter {
    pub fn new(upstream: String) -> Self {
        DnsFilter {
            blocklist: load_blocklist(&blocklist_path()),
            upstream,
            stats: Arc::new(Mutex::new(DnsStats::new())),
            kids: load_kids_cfg(),
        }
    }

    pub fn reload(&mut self) {
        self.blocklist = load_blocklist(&blocklist_path());
        self.kids = load_kids_cfg();
    }

    /// A domain is blocked if it — or any of its parent domains — is listed
    /// (blocking `evil.com` also blocks `cdn.evil.com`). The parental
    /// (kids) profile is consulted only inside its configured time window.
    pub fn is_blocked(&self, name: &str) -> bool {
        if Self::match_set(&self.blocklist, name) {
            return true;
        }
        if self.kids.enabled && kids_active_at(&self.kids, crate::timeutil::now_unix()) {
            return Self::match_set(&self.kids.domains, name);
        }
        false
    }

    fn match_set(set: &HashSet<String>, name: &str) -> bool {
        let mut current = name.trim_end_matches('.').to_lowercase();
        loop {
            if set.contains(&current) {
                return true;
            }
            match current.find('.') {
                Some(pos) if pos + 1 < current.len() => {
                    current = current[pos + 1..].to_string();
                }
                _ => return false,
            }
        }
    }

}

/// Parse the question section. Returns (name, qtype, qclass, question_end).
pub fn parse_question(packet: &[u8]) -> Option<(String, u16, u16, usize)> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount < 1 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > packet.len() {
            return None; // compression pointer or malformed in a question
        }
        labels.push(
            String::from_utf8_lossy(&packet[pos..pos + len]).to_lowercase(),
        );
        pos += len;
    }
    if pos + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    Some((labels.join("."), qtype, qclass, pos + 4))
}

/// Header + question from the query, with a chosen RCODE (QR=1, RA=1, RD copied).
fn build_error_response(packet: &[u8], qend: usize, rcode: u16) -> Vec<u8> {
    let mut resp = packet[..qend].to_vec();
    let orig_flags = u16::from_be_bytes([packet[2], packet[3]]);
    let new_flags = 0x8000 | (orig_flags & 0x0100) | 0x0080 | (rcode & 0x000f);
    resp[2..4].copy_from_slice(&new_flags.to_be_bytes());
    resp[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    resp
}

/// Extract a bare domain from a URL or host-ish input.
pub fn extract_domain(input: &str) -> String {
    let mut s = input.trim().to_lowercase();
    if let Some(pos) = s.find("://") {
        s = s[pos + 3..].to_string();
    }
    // Strip userinfo.
    if let Some(at) = s.rfind('@') {
        let slash = s.find('/').unwrap_or(s.len());
        if at < slash {
            s = s[at + 1..].to_string();
        }
    }
    // Cut path / query / fragment / port.
    let end = s
        .find(['/', '?', '#', ':'])
        .unwrap_or(s.len());
    s[..end].trim_end_matches('.').to_string()
}

#[derive(Debug)]
pub struct LinkReport {
    pub input: String,
    pub domain: String,
    pub blocked: bool,
    pub addresses: Vec<String>,
    pub cnames: Vec<String>,
    pub note: String,
}

/// Vet a single link/domain: blocklist membership + live DNS resolution.
pub fn check_link(input: &str, filter: &DnsFilter, upstream: &str) -> LinkReport {
    let domain = extract_domain(input);
    let blocked = !domain.is_empty() && filter.is_blocked(&domain);
    let mut addresses = Vec::new();
    let mut cnames = Vec::new();
    let mut note = String::new();
    if domain.is_empty() {
        note = "не удалось выделить домен из ввода".into();
    } else if blocked {
        note = "домен в блоклисте вредоносных — резолвить нельзя, соединение будет заблокировано DNS-фильтром".into();
    } else {
        match resolve(&domain, QTYPE_A, upstream) {
            Ok(r) => {
                addresses.extend(r.addresses);
                cnames.extend(r.cnames);
                let aaaa = resolve(&domain, QTYPE_AAAA, upstream).unwrap_or_default();
                addresses.extend(aaaa.addresses);
                if addresses.is_empty() && cnames.is_empty() {
                    note = "домен не в блоклисте, но DNS не вернул адресов (NXDOMAIN/пусто)".into();
                } else {
                    note = "домен не в блоклисте и резолвится — по DNS-признакам ссылка выглядит чистой".into();
                }
            }
            Err(e) => {
                note = format!("домен не в блоклисте; проверка резолва не удалась: {}", e);
            }
        }
    }
    LinkReport {
        input: input.to_string(),
        domain,
        blocked,
        addresses,
        cnames,
        note,
    }
}

#[derive(Default)]
struct ResolveResult {
    addresses: Vec<String>,
    cnames: Vec<String>,
}

/// Send a single DNS query to the upstream resolver and parse A/AAAA/CNAME answers.
pub fn resolve(name: &str, qtype: u16, upstream: &str) -> Result<ResolveResult, String> {
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let upstream_addr: SocketAddr = upstream
        .parse()
        .map_err(|_| format!("bad upstream address '{}'", upstream))?;
    socket
        .connect(upstream_addr)
        .map_err(|e| e.to_string())?;

    let id = (crate::timeutil::now_unix() as u16) ^ 0x53A7;
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    packet.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR
    for label in name.split('.') {
        if label.len() > 63 || label.is_empty() {
            continue;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // IN

    socket.send(&packet).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    let n = socket.recv(&mut buf).map_err(|e| e.to_string())?;
    Ok(parse_answers(&buf[..n]))
}

fn parse_answers(packet: &[u8]) -> ResolveResult {
    let mut result = ResolveResult::default();
    if packet.len() < 12 {
        return result;
    }
    let qd = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12usize;
    // Skip questions.
    for _ in 0..qd {
        pos = skip_name(packet, pos);
        pos += 4;
    }
    for _ in 0..an {
        pos = skip_name(packet, pos);
        if pos + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        let rdata = pos + 10;
        if rdata + rdlen > packet.len() {
            break;
        }
        match rtype {
            QTYPE_A if rdlen == 4 => {
                result.addresses.push(format!(
                    "{}.{}.{}.{}",
                    packet[rdata],
                    packet[rdata + 1],
                    packet[rdata + 2],
                    packet[rdata + 3]
                ));
            }
            QTYPE_AAAA if rdlen == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&packet[rdata..rdata + 16]);
                result.addresses.push(std::net::Ipv6Addr::from(b).to_string());
            }
            QTYPE_CNAME => {
                if let Some(target) = read_name(packet, rdata) {
                    result.cnames.push(target);
                }
            }
            _ => {}
        }
        pos = rdata + rdlen;
    }
    result
}

/// Skip a (possibly compressed) name; returns the offset just past it.
fn skip_name(packet: &[u8], mut pos: usize) -> usize {
    loop {
        if pos >= packet.len() {
            return pos;
        }
        let len = packet[pos] as usize;
        if len == 0 {
            return pos + 1;
        }
        if len & 0xC0 == 0xC0 {
            return pos + 2; // pointer occupies two bytes in place
        }
        pos += 1 + len;
    }
}

/// Read a (possibly compressed) name into dotted form.
fn read_name(packet: &[u8], mut pos: usize) -> Option<String> {
    let mut labels: Vec<String> = Vec::new();
    let mut jumped = false;
    let mut guard = 0;
    loop {
        guard += 1;
        if guard > 128 || pos >= packet.len() {
            return None;
        }
        let len = packet[pos] as usize;
        if len == 0 {
            break;
        }
        if len & 0xC0 == 0xC0 {
            if pos + 2 > packet.len() {
                return None;
            }
            let ptr = ((len & 0x3F) << 8) | packet[pos + 1] as usize;
            if !jumped {
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        let start = pos + 1;
        if start + len > packet.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&packet[start..start + len]).to_string());
        pos = start + len;
    }
    Some(labels.join("."))
}

pub fn qtype_name(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        255 => "ANY",
        _ => "OTHER",
    }
}

/// Foreground server loop (CLI `dns-filter`). Runs until killed.
pub fn serve_blocking(filter: Arc<DnsFilter>, bind: &str, stop: Arc<AtomicBool>) -> io::Result<()> {
    let socket = UdpSocket::bind(bind)?;
    socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    let upstream: SocketAddr = filter
        .upstream
        .parse()
        .unwrap_or_else(|_| "8.8.8.8:53".parse().unwrap());
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let mut buf = [0u8; 4096];
        match socket.recv_from(&mut buf) {
            Ok((n, src)) => {
                // The upstream path in handle() uses a *connected* socket, so
                // here we handle forwarding on a cloneable connected socket
                // to keep recv/send paired per client. Per-query sockets are
                // cheap enough for a home DNS filter.
                if let Some(resp) = handle_with_new_socket(&filter, &buf[..n], upstream) {
                    let _ = socket.send_to(&resp, src);
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn handle_with_new_socket(filter: &DnsFilter, packet: &[u8], upstream: SocketAddr) -> Option<Vec<u8>> {
    let (name, qtype, _qclass, qend) = parse_question(packet)?;
    let blocked = filter.is_blocked(&name);
    if let Ok(mut st) = filter.stats.lock() {
        st.record(&name, blocked, qtype);
    }
    if blocked {
        return Some(build_error_response(packet, qend, 3));
    }
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    socket.connect(upstream).ok()?;
    socket.send(packet).ok()?;
    let mut buf = [0u8; 4096];
    match socket.recv(&mut buf) {
        Ok(n) => Some(buf[..n].to_vec()),
        Err(_) => Some(build_error_response(packet, qend, 2)),
    }
}

/// Start the DNS filter on a background thread; returns a stop flag.
pub fn start_background(
    filter: Arc<DnsFilter>,
    bind: &str,
) -> (Arc<AtomicBool>, std::thread::JoinHandle<io::Result<()>>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let bind = bind.to_string();
    let handle = std::thread::spawn(move || serve_blocking(filter, &bind, stop2));
    (stop, handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_domains() {
        assert_eq!(extract_domain("https://user:pw@Evil.Example.com:8080/a?b=1"), "evil.example.com");
        assert_eq!(extract_domain("example.com/path"), "example.com");
        assert_eq!(extract_domain("sub.example.com."), "sub.example.com");
    }

    #[test]
    fn blocklist_matching() {
        let mut f = DnsFilter::new("8.8.8.8:53".into());
        f.blocklist = ["evil.com".to_string(), "bad.org".to_string()]
            .into_iter()
            .collect();
        assert!(f.is_blocked("evil.com"));
        assert!(f.is_blocked("cdn.evil.com"));
        assert!(f.is_blocked("deep.cdn.evil.com"));
        assert!(!f.is_blocked("good.com"));
        assert!(!f.is_blocked("notevil.com"));
    }

    #[test]
    fn parse_question_bytes() {
        // id=0x1234 flags=0x0100 qd=1, name www.example.com A IN
        let mut pkt = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        pkt.push(3);
        pkt.extend_from_slice(b"www");
        pkt.push(7);
        pkt.extend_from_slice(b"example");
        pkt.push(3);
        pkt.extend_from_slice(b"com");
        pkt.push(0);
        pkt.extend_from_slice(&[0, 1, 0, 1]);
        let (name, qtype, qclass, qend) = parse_question(&pkt).unwrap();
        assert_eq!(name, "www.example.com");
        assert_eq!(qtype, 1);
        assert_eq!(qclass, 1);
        assert_eq!(qend, pkt.len());
        let resp = build_error_response(&pkt, qend, 3);
        assert_eq!(resp[2], 0x81); // QR + RD
        assert_eq!(resp[3] & 0x0f, 3); // NXDOMAIN
    }
}

/* ---------------- parental (kids) profile ---------------- */

#[derive(Debug, Clone)]
pub struct KidsCfg {
    pub enabled: bool,
    pub from_min: u32,     // minutes since local midnight
    pub to_min: u32,       // exclusive; == from_min means 24/7
    pub tz_offset_min: i32,
    pub domains: HashSet<String>,
}

pub fn kids_list_path() -> PathBuf {
    crate::data_dir().join("kids_domains.txt")
}

pub const BUILTIN_KIDS: &[&str] = &[
    "tiktok.com", "vm.tiktok.com", "instagram.com", "facebook.com", "fb.com",
    "twitter.com", "x.com", "reddit.com", "twitch.tv", "discord.com",
    "snapchat.com", "pinterest.com", "tumblr.com", "9gag.com", "roblox.com",
    "fortnite.com", "epicgames.com", "riotgames.com", "battle.net",
    "steamcommunity.com", "web.telegram.org", "web.whatsapp.com",
];

pub fn ensure_kids_file() {
    let path = kids_list_path();
    if path.exists() {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let body = format!(
        "# Parental-control domain list (one per line; # = comment)\n{}\n",
        BUILTIN_KIDS.join("\n")
    );
    let _ = fs::write(&path, body);
}

pub fn parse_hhmm(s: &str) -> u32 {
    let mut it = s.split(':');
    let h: u32 = it.next().and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    let m: u32 = it.next().and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    (h.min(23) * 60 + m.min(59)) % 1440
}

pub fn fmt_hhmm(min: u32) -> String {
    format!("{:02}:{:02}", (min / 60) % 24, min % 60)
}

pub fn load_kids_cfg() -> KidsCfg {
    ensure_kids_file();
    let cfg = crate::config::Config::load();
    let domains = load_blocklist(&kids_list_path());
    KidsCfg {
        enabled: cfg.get("kids_enabled", "0") == "1",
        from_min: parse_hhmm(&cfg.get("kids_from", "16:00")),
        to_min: parse_hhmm(&cfg.get("kids_to", "21:00")),
        tz_offset_min: cfg.get("kids_tz_offset", "180").trim().parse().unwrap_or(180),
        domains,
    }
}

pub fn save_kids_cfg(enabled: bool, from_min: u32, to_min: u32, tz_offset_min: i32) -> Result<(), String> {
    let mut cfg = crate::config::Config::load();
    cfg.set("kids_enabled", if enabled { "1" } else { "0" })?;
    cfg.set("kids_from", &fmt_hhmm(from_min))?;
    cfg.set("kids_to", &fmt_hhmm(to_min))?;
    cfg.set("kids_tz_offset", &tz_offset_min.to_string())?;
    Ok(())
}

/// Is the kids window active at this unix time (cfg tz offset applied)?
/// Window wraps past midnight; from==to means always active.
pub fn kids_active_at(cfg: &KidsCfg, now_unix: i64) -> bool {
    if !cfg.enabled {
        return false;
    }
    if cfg.from_min == cfg.to_min {
        return true;
    }
    let local = now_unix + (cfg.tz_offset_min as i64) * 60;
    let m = (((local % 86400) + 86400) % 86400 / 60) as u32;
    if cfg.from_min < cfg.to_min {
        m >= cfg.from_min && m < cfg.to_min
    } else {
        m >= cfg.from_min || m < cfg.to_min
    }
}

pub fn run_kids_cli(args: &[String]) -> std::process::ExitCode {
    use std::process::ExitCode;
    let cfg = load_kids_cfg();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("status");
    match cmd {
        "on" => match save_kids_cfg(true, cfg.from_min, cfg.to_min, cfg.tz_offset_min) {
            Ok(()) => {
                println!("[OK] Родительский контроль включён: {}–{} (UTC{:+}), доменов: {}", fmt_hhmm(cfg.from_min), fmt_hhmm(cfg.to_min), cfg.tz_offset_min, cfg.domains.len());
                ExitCode::SUCCESS
            }
            Err(e) => { eprintln!("[X] {}", e); ExitCode::FAILURE }
        },
        "off" => match save_kids_cfg(false, cfg.from_min, cfg.to_min, cfg.tz_offset_min) {
            Ok(()) => { println!("[OK] Родительский контроль выключен"); ExitCode::SUCCESS }
            Err(e) => { eprintln!("[X] {}", e); ExitCode::FAILURE }
        },
        "add" => {
            let dom = match args.get(1) {
                Some(d) => d.trim().trim_end_matches('.').to_lowercase(),
                None => { eprintln!("Usage: kids add <domain>"); return ExitCode::from(2); }
            };
            ensure_kids_file();
            let path = kids_list_path();
            let mut text = fs::read_to_string(&path).unwrap_or_default();
            if !text.ends_with('\n') { text.push('\n'); }
            text.push_str(&dom);
            text.push('\n');
            match fs::write(&path, text) {
                Ok(()) => { println!("[OK] Добавлено: {}", dom); ExitCode::SUCCESS }
                Err(e) => { eprintln!("[X] {}", e); ExitCode::FAILURE }
            }
        }
        "list" => {
            let mut v: Vec<&String> = cfg.domains.iter().collect();
            v.sort();
            for d in v { println!("{}", d); }
            ExitCode::SUCCESS
        }
        _ => {
            let active = kids_active_at(&cfg, crate::timeutil::now_unix());
            println!("Профиль: {} | окно активно сейчас: {} | окно: {}–{} (смещение UTC {:+} мин) | доменов: {}",
                if cfg.enabled { "вкл" } else { "выкл" }, active, fmt_hhmm(cfg.from_min), fmt_hhmm(cfg.to_min), cfg.tz_offset_min, cfg.domains.len());
            println!("Файл списка: {}", kids_list_path().display());
            println!("Команды: kids on|off|add <domain>|list|status");
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod kids_tests {
    use super::{kids_active_at, KidsCfg};
    use std::collections::HashSet;

    fn cfg(from: u32, to: u32) -> KidsCfg {
        KidsCfg { enabled: true, from_min: from, to_min: to, tz_offset_min: 180, domains: HashSet::new() }
    }

    #[test]
    fn windows_wrap_and_always() {
        // 2026-01-01 13:00 UTC == 16:00 at UTC+3 -> window 16:00-21:00 active.
        let t = 1767272400; // 2026-01-01T13:00:00Z
        assert!(kids_active_at(&cfg(16 * 60, 21 * 60), t));
        // 10:00 UTC == 13:00 local -> inactive.
        assert!(!kids_active_at(&cfg(16 * 60, 21 * 60), t - 3 * 3600));
        // Wrap window 22:00-02:00: 23:30 local active (20:30 UTC).
        assert!(kids_active_at(&cfg(22 * 60, 2 * 60), t + 7 * 3600 + 1800));
        // 24/7 when from==to.
        assert!(kids_active_at(&cfg(600, 600), t));
        // Disabled never active.
        let mut c = cfg(0, 0);
        c.enabled = false;
        assert!(!kids_active_at(&c, t));
    }
}
