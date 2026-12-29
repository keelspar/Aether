//! Network-neighbourhood monitoring — "следи за устройствами в сети,
//! предупреждай о MITM атаках".
//!
//! Continuously watches the trusted picture of the local network:
//!   * the default gateway's IP **and MAC** (a gateway MAC change is the
//!     classic signature of an ARP-spoofing / MITM attack),
//!   * the DNS servers in use (silent change = traffic redirection attempt),
//!   * every device in the ARP table (new devices are reported; one MAC
//!     answering for several IPs is flagged as a spoofing/cloning symptom).
//!
//! The first observation becomes the persisted baseline
//! (~/.sentinel-av/net_baseline.txt), so restarts keep the trust anchor.
//! Linux reads /proc/net/route + /proc/net/arp + /etc/resolv.conf; Windows
//! parses `ipconfig` / `arp -a` output — both pure std shell-outs.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct NetDevice {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
}

#[derive(Debug, Clone)]
pub struct NetAlert {
    pub time: String,
    pub kind: String, // "gateway_mac" | "gateway_ip" | "dns" | "new_device" | "duplicate_mac" | "info"
    pub severity: String, // "high" | "medium" | "low" | "info"
    pub detail: String,
}

#[derive(Debug, Default)]
pub struct NetwatchState {
    pub running: bool,
    pub gateway_ip: String,
    pub gateway_mac: String,
    pub dns_servers: Vec<String>,
    pub devices: Vec<NetDevice>,
    pub alerts: VecDeque<NetAlert>,
}

#[derive(Debug, Clone)]
pub struct NetSnapshot {
    pub gateway_ip: String,
    pub gateway_mac: String,
    pub dns_servers: Vec<String>,
    pub devices: Vec<NetDevice>,
}

pub fn vendor_of(mac: &str) -> &'static str {
    let p = mac.get(..8).unwrap_or("").to_uppercase();
    match p.as_str() {
        "00:05:69" | "00:0C:29" | "00:50:56" => "VMware",
        "08:00:27" => "VirtualBox",
        "52:54:00" => "QEMU/KVM",
        "00:15:5D" => "Microsoft Hyper-V",
        "00:1C:42" => "Parallels",
        _ => "неизвестный вендор",
    }
}

fn normalize_mac(raw: &str) -> String {
    raw.trim()
        .to_lowercase()
        .replace('-', ":")
        .split(':')
        .filter(|s| !s.is_empty())
        .map(|s| if s.len() == 1 { format!("0{}", s) } else { s.to_string() })
        .collect::<Vec<_>>()
        .join(":")
}

// ---------------------------------------------------------------------------
// Platform enumeration
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn linux_gateway_ip() -> Option<String> {
    let text = fs::read_to_string("/proc/net/route").ok()?;
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 3 && f[1] == "00000000" {
            let gw = u32::from_str_radix(f[2], 16).ok()?;
            let b = gw.to_le_bytes();
            return Some(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_arp() -> Vec<NetDevice> {
    let mut out = Vec::new();
    if let Ok(text) = fs::read_to_string("/proc/net/arp") {
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 4 {
                let mac = normalize_mac(f[3]);
                if mac == "00:00:00:00:00:00" || mac.is_empty() {
                    continue;
                }
                out.push(NetDevice {
                    ip: f[0].to_string(),
                    vendor: vendor_of(&mac).to_string(),
                    mac,
                });
            }
        }
    }
    out.sort_by(|a, b| a.ip.cmp(&b.ip));
    out
}

fn run_text(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

#[cfg(windows)]
fn windows_gateway_and_dns() -> (Option<String>, Vec<String>) {
    let text = run_text("ipconfig", &[]);
    let mut gw: Option<String> = None;
    let mut dns: Vec<String> = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let low = line.to_lowercase();
        if low.contains("default gateway") {
            if let Some(pos) = line.find(':') {
                let v = line[pos + 1..].trim();
                if !v.is_empty() && gw.is_none() {
                    gw = Some(v.split_whitespace().next().unwrap_or(v).to_string());
                }
            }
        }
        if low.contains("dns servers") {
            if let Some(pos) = line.find(':') {
                let v = line[pos + 1..].trim();
                if !v.is_empty() {
                    dns.push(v.split_whitespace().next().unwrap_or(v).to_string());
                }
            }
            // Continuation lines with bare IPs follow.
            for cont in lines.iter().skip(i + 1) {
                let t = cont.trim();
                let looks_ip = !t.is_empty()
                    && t.chars().all(|c| c.is_ascii_digit() || c == '.' || c == ':')
                    && t.contains('.');
                if looks_ip {
                    dns.push(t.to_string());
                } else {
                    break;
                }
            }
        }
    }
    (gw, dns)
}

#[cfg(windows)]
fn windows_arp() -> Vec<NetDevice> {
    let text = run_text("arp", &["-a"]);
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 2 && f[0].contains('.') && f[1].contains('-') {
            let mac = normalize_mac(f[1]);
            out.push(NetDevice {
                ip: f[0].to_string(),
                vendor: vendor_of(&mac).to_string(),
                mac,
            });
        }
    }
    out.sort_by(|a, b| a.ip.cmp(&b.ip));
    out
}

pub fn dns_servers() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        if let Ok(text) = fs::read_to_string("/etc/resolv.conf") {
            for line in text.lines() {
                if let Some(rest) = line.trim().strip_prefix("nameserver") {
                    if let Some(ip) = rest.trim().split_whitespace().next() {
                        out.push(ip.to_string());
                    }
                }
            }
        }
        out
    }
    #[cfg(windows)]
    {
        let (_, dns) = windows_gateway_and_dns();
        dns
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Vec::new()
    }
}

pub fn gateway_ip() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        linux_gateway_ip()
    }
    #[cfg(windows)]
    {
        windows_gateway_and_dns().0
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        None
    }
}

pub fn arp_table() -> Vec<NetDevice> {
    #[cfg(target_os = "linux")]
    {
        linux_arp()
    }
    #[cfg(windows)]
    {
        windows_arp()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Vec::new()
    }
}

pub fn snapshot() -> NetSnapshot {
    let devices = arp_table();
    let gw_ip = gateway_ip().unwrap_or_default();
    let gw_mac = devices
        .iter()
        .find(|d| d.ip == gw_ip)
        .map(|d| d.mac.clone())
        .unwrap_or_default();
    NetSnapshot {
        gateway_ip: gw_ip,
        gateway_mac: gw_mac,
        dns_servers: dns_servers(),
        devices,
    }
}

// ---------------------------------------------------------------------------
// Baseline (trust anchor, persisted across restarts)
// ---------------------------------------------------------------------------

pub fn baseline_path() -> PathBuf {
    crate::data_dir().join("net_baseline.txt")
}

#[derive(Default)]
struct Baseline {
    gateway_ip: String,
    gateway_mac: String,
    dns: HashSet<String>,
    devices: HashMap<String, String>, // mac -> ip (last seen)
}

impl Baseline {
    fn load() -> Self {
        let mut b = Baseline::default();
        if let Ok(text) = fs::read_to_string(baseline_path()) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some(eq) = line.find('=') {
                    let (k, v) = line.split_at(eq);
                    let v = v[1..].trim();
                    match k.trim() {
                        "gateway_ip" => b.gateway_ip = v.to_string(),
                        "gateway_mac" => b.gateway_mac = v.to_lowercase(),
                        "dns" => {
                            b.dns = v
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect();
                        }
                        _ => {}
                    }
                } else if let Some(rest) = line.strip_prefix("device=") {
                    let mut parts = rest.split('@');
                    let mac = parts.next().unwrap_or("").trim().to_lowercase();
                    let ip = parts.next().unwrap_or("").trim().to_string();
                    if !mac.is_empty() {
                        b.devices.insert(mac, ip);
                    }
                }
            }
        }
        b
    }

    fn save(&self) -> Result<(), String> {
        let dir = crate::data_dir();
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let mut out = String::from("# Sentinel AV network baseline (trust anchor)\n");
        out.push_str(&format!("gateway_ip={}\n", self.gateway_ip));
        out.push_str(&format!("gateway_mac={}\n", self.gateway_mac));
        let mut dns: Vec<&String> = self.dns.iter().collect();
        dns.sort();
        out.push_str(&format!(
            "dns={}\n",
            dns.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(",")
        ));
        let mut macs: Vec<&String> = self.devices.keys().collect();
        macs.sort();
        for m in macs {
            out.push_str(&format!("device={}@{}\n", m, self.devices[m]));
        }
        fs::write(baseline_path(), out).map_err(|e| e.to_string())
    }

    fn is_empty(&self) -> bool {
        self.gateway_mac.is_empty() && self.devices.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Analysis
// ---------------------------------------------------------------------------

fn duplicate_macs(snap: &NetSnapshot) -> Vec<(String, Vec<String>)> {
    let mut by_mac: HashMap<String, Vec<String>> = HashMap::new();
    for d in &snap.devices {
        by_mac.entry(d.mac.clone()).or_default().push(d.ip.clone());
    }
    by_mac
        .into_iter()
        .filter(|(_, ips)| ips.len() > 1)
        .collect()
}

fn push_alert(state: &Arc<Mutex<NetwatchState>>, alert: NetAlert) {
    println!(
        "[netwatch] [{}] {}",
        alert.severity.to_uppercase(),
        alert.detail
    );
    let line = format!(
        "[{}] [{}] {}: {}\n",
        alert.time,
        alert.severity.to_uppercase(),
        alert.kind,
        alert.detail
    );
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(crate::data_dir().join("netwatch.log"))
    {
        use std::io::Write;
        let _ = f.write_all(line.as_bytes());
    }
    if let Ok(mut st) = state.lock() {
        st.alerts.push_back(alert);
        while st.alerts.len() > 100 {
            st.alerts.pop_front();
        }
    }
}

fn monitor_loop(stop: Arc<AtomicBool>, state: Arc<Mutex<NetwatchState>>) {
    let mut baseline = Baseline::load();
    let mut alerted_gw_mac = String::new();
    let mut first = true;
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        // Interruptible-ish sleep in 1s slices.
        for _ in 0..10 {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        if stop.load(Ordering::SeqCst) {
            break;
        }

        let snap = snapshot();
        {
            if let Ok(mut st) = state.lock() {
                st.running = true;
                st.gateway_ip = snap.gateway_ip.clone();
                st.gateway_mac = snap.gateway_mac.clone();
                st.dns_servers = snap.dns_servers.clone();
                st.devices = snap.devices.clone();
            }
        }

        if first {
            first = false;
            if baseline.is_empty() {
                baseline.gateway_ip = snap.gateway_ip.clone();
                baseline.gateway_mac = snap.gateway_mac.clone();
                baseline.dns = snap.dns_servers.iter().cloned().collect();
                for d in &snap.devices {
                    baseline.devices.insert(d.mac.clone(), d.ip.clone());
                }
                let _ = baseline.save();
                push_alert(
                    &state,
                    NetAlert {
                        time: crate::timeutil::now_iso(),
                        kind: "info".into(),
                        severity: "info".into(),
                        detail: format!(
                            "Базовая конфигурация сети сохранена: шлюз {} ({}), устройств: {}",
                            baseline.gateway_ip,
                            baseline.gateway_mac,
                            baseline.devices.len()
                        ),
                    },
                );
            }
            continue;
        }

        let now = || crate::timeutil::now_iso();

        // 1) Gateway MAC change — classic ARP-spoofing/MITM signature.
        if !baseline.gateway_mac.is_empty()
            && !snap.gateway_mac.is_empty()
            && snap.gateway_mac != baseline.gateway_mac
            && snap.gateway_mac != alerted_gw_mac
        {
            alerted_gw_mac = snap.gateway_mac.clone();
            push_alert(
                &state,
                NetAlert {
                    time: now(),
                    kind: "gateway_mac".into(),
                    severity: "high".into(),
                    detail: format!(
                        "ВНИМАНИЕ: шлюз {} сменил MAC-адрес (был {}, стал {}) — возможен ARP-spoofing / MITM! Проверьте роутер и отключите подозрительные устройства.",
                        snap.gateway_ip, baseline.gateway_mac, snap.gateway_mac
                    ),
                },
            );
        }

        // 2) Gateway IP change.
        if !baseline.gateway_ip.is_empty()
            && !snap.gateway_ip.is_empty()
            && snap.gateway_ip != baseline.gateway_ip
        {
            push_alert(
                &state,
                NetAlert {
                    time: now(),
                    kind: "gateway_ip".into(),
                    severity: "medium".into(),
                    detail: format!(
                        "Шлюз по умолчанию изменился: {} → {}. DHCP/роутер могли быть подменены (rogue DHCP?).",
                        baseline.gateway_ip, snap.gateway_ip
                    ),
                },
            );
            baseline.gateway_ip = snap.gateway_ip.clone();
            if !snap.gateway_mac.is_empty() {
                baseline.gateway_mac = snap.gateway_mac.clone();
                alerted_gw_mac.clear();
            }
            let _ = baseline.save();
        }

        // 3) DNS servers changed.
        let cur_dns: HashSet<String> = snap.dns_servers.iter().cloned().collect();
        if !baseline.dns.is_empty() && cur_dns != baseline.dns {
            push_alert(
                &state,
                NetAlert {
                    time: now(),
                    kind: "dns".into(),
                    severity: "medium".into(),
                    detail: format!(
                        "DNS-серверы изменились: было [{}], стало [{}]. Это может быть перехват DNS-трафика.",
                        baseline.dns.iter().cloned().collect::<Vec<_>>().join(", "),
                        snap.dns_servers.join(", ")
                    ),
                },
            );
            baseline.dns = cur_dns;
            let _ = baseline.save();
        }

        // 4) New devices + one MAC answering for several IPs.
        let mut dirty = false;
        for d in &snap.devices {
            if !baseline.devices.contains_key(&d.mac) {
                push_alert(
                    &state,
                    NetAlert {
                        time: now(),
                        kind: "new_device".into(),
                        severity: "low".into(),
                        detail: format!(
                            "Новое устройство в сети: {} ({}, {}). Если это не ваше — проверьте, кто подключён к Wi-Fi/роутеру.",
                            d.ip, d.mac, d.vendor
                        ),
                    },
                );
                baseline.devices.insert(d.mac.clone(), d.ip.clone());
                dirty = true;
            }
        }
        for (mac, ips) in duplicate_macs(&snap) {
            push_alert(
                &state,
                NetAlert {
                    time: now(),
                    kind: "duplicate_mac".into(),
                    severity: "medium".into(),
                    detail: format!(
                        "Один MAC {} отвечает сразу за несколько IP: {} — признак спуфинга или клонирования устройства.",
                        mac,
                        ips.join(", ")
                    ),
                },
            );
        }
        if dirty {
            let _ = baseline.save();
        }
    }
    if let Ok(mut st) = state.lock() {
        st.running = false;
    }
}

/// Start the monitor on a background thread (GUI). Returns stop flag + state.
pub fn start_background() -> (Arc<AtomicBool>, Arc<Mutex<NetwatchState>>) {
    let stop = Arc::new(AtomicBool::new(false));
    let state = Arc::new(Mutex::new(NetwatchState::default()));
    let (s2, st2) = (stop.clone(), state.clone());
    std::thread::spawn(move || monitor_loop(s2, st2));
    (stop, state)
}

/// Foreground monitor (`sentinel-av netwatch`).
pub fn run_cli() -> std::process::ExitCode {
    println!("Sentinel AV netwatch — мониторинг сети (MITM/ARP/DNS-аномалии)");
    println!("Baseline: {}", baseline_path().display());
    println!("Ctrl+C — остановить");
    let state = Arc::new(Mutex::new(NetwatchState::default()));
    monitor_loop(Arc::new(AtomicBool::new(false)), state);
    std::process::ExitCode::SUCCESS
}

/// One-shot neighbourhood report (`sentinel-av net-scan`).
pub fn run_scan_cli() -> std::process::ExitCode {
    let snap = snapshot();
    let baseline = Baseline::load();
    println!("Sentinel AV — устройства в локальной сети");
    println!("==========================================");
    if snap.gateway_ip.is_empty() {
        println!("Шлюз: не определён (нет сети?)");
    } else {
        println!(
            "Шлюз: {} {} ({})",
            snap.gateway_ip,
            snap.gateway_mac,
            vendor_of(&snap.gateway_mac)
        );
    }
    println!(
        "DNS: {}",
        if snap.dns_servers.is_empty() {
            "—".to_string()
        } else {
            snap.dns_servers.join(", ")
        }
    );
    println!("\nУстройства ({}):", snap.devices.len());
    for d in &snap.devices {
        let mark = if d.ip == snap.gateway_ip { "  ← шлюз" } else { "" };
        println!("  {:16} {}  {}{}", d.ip, d.mac, d.vendor, mark);
    }
    let mut problems = 0;
    if !baseline.gateway_mac.is_empty()
        && !snap.gateway_mac.is_empty()
        && snap.gateway_mac != baseline.gateway_mac
    {
        println!(
            "\n[!!!] ВНИМАНИЕ: MAC шлюза изменился (был {}, стал {}) — возможен MITM!",
            baseline.gateway_mac, snap.gateway_mac
        );
        problems += 1;
    }
    for (mac, ips) in duplicate_macs(&snap) {
        println!(
            "\n[!] MAC {} используется для нескольких IP: {} — возможен спуфинг.",
            mac,
            ips.join(", ")
        );
        problems += 1;
    }
    let known_new: Vec<&NetDevice> = snap
        .devices
        .iter()
        .filter(|d| !baseline.devices.contains_key(&d.mac))
        .collect();
    if !baseline.is_empty() && !known_new.is_empty() {
        println!("\nНовые устройства (нет в baseline):");
        for d in known_new {
            println!("  {} {} ({})", d.ip, d.mac, d.vendor);
        }
    }
    if problems == 0 {
        println!("\n[OK] Аномалий не обнаружено.");
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    }
}
