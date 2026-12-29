//! Small utilities: strong password generator, saved Wi-Fi networks
//! audit (SSIDs + auth types, keys are never read), and a network
//! health check (gateway, DNS timing, HTTPS reachability, public IP).

use std::net::{ToSocketAddrs, UdpSocket};
use std::process::ExitCode;
use std::time::Instant;

/* ---------------- password generator ---------------- */

fn pick_charset(lower: bool, upper: bool, digits: bool, symbols: bool) -> (Vec<u8>, Vec<(usize, usize)>) {
    // returns (charset, class ranges for coverage enforcement)
    let classes: Vec<&[u8]> = {
        let mut v: Vec<&[u8]> = Vec::new();
        if lower {
            v.push(b"abcdefghijklmnopqrstuvwxyz");
        }
        if upper {
            v.push(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        }
        if digits {
            v.push(b"0123456789");
        }
        if symbols {
            v.push(b"!@#$%^&*()-_=+[]{};:,.<>?");
        }
        v
    };
    let mut all = Vec::new();
    let mut ranges = Vec::new();
    for c in &classes {
        let start = all.len();
        all.extend_from_slice(c);
        ranges.push((start, all.len()));
    }
    (all, ranges)
}

fn rand_index(n: usize) -> usize {
    // Rejection sampling to avoid modulo bias.
    let limit = 256 - (256 % n);
    loop {
        let b = crate::cleaner::rand_bytes(1)[0] as usize;
        if b < limit {
            return b % n;
        }
    }
}

pub fn generate_password(len: usize, lower: bool, upper: bool, digits: bool, symbols: bool) -> String {
    let len = len.clamp(6, 256);
    let (charset, ranges) = pick_charset(lower, upper, digits, symbols);
    let mut out: Vec<u8> = (0..len).map(|_| charset[rand_index(charset.len())]).collect();
    // Guarantee at least one char from each enabled class.
    for (i, &(lo, hi)) in ranges.iter().enumerate() {
        if i < len {
            out[i] = charset[lo + rand_index(hi - lo)];
        }
    }
    // Shuffle positions so guaranteed chars are not predictable.
    for i in (1..len).rev() {
        let j = rand_index(i + 1);
        out.swap(i, j);
    }
    String::from_utf8(out).unwrap_or_default()
}

pub fn run_pwgen_cli(args: &[String]) -> ExitCode {
    let mut len: usize = 20;
    let (mut lower, mut upper, mut digits, mut symbols) = (true, true, true, true);
    let mut count: usize = 1;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--len" => {
                if let Some(v) = args.get(i + 1) {
                    len = v.parse().unwrap_or(len);
                    i += 1;
                }
            }
            "--count" => {
                if let Some(v) = args.get(i + 1) {
                    count = v.parse().unwrap_or(count);
                    i += 1;
                }
            }
            "--no-lower" => lower = false,
            "--no-upper" => upper = false,
            "--no-digits" => digits = false,
            "--no-symbols" => symbols = false,
            "--digits-only" => {
                lower = false;
                upper = false;
                symbols = false;
                digits = true;
            }
            other if !other.starts_with("--") => {
                len = other.parse().unwrap_or(len);
            }
            "--words" => {
                if let Some(v) = args.get(i + 1) {
                    count = v.parse().unwrap_or(count);
                    i += 1;
                }
            }
            other => {
                eprintln!("pwgen: неизвестный параметр {}", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    for _ in 0..count.clamp(1, 100) {
        println!("{}", generate_password(len, lower, upper, digits, symbols));
    }
    ExitCode::SUCCESS
}

/* ---------------- Wi-Fi networks ---------------- */

#[derive(Debug, Clone, Default)]
pub struct WifiNet {
    pub ssid: String,
    pub auth: String,
}

#[cfg(windows)]
fn wifi_windows() -> Vec<WifiNet> {
    let mut out = Vec::new();
    let listing = match std::process::Command::new("netsh")
        .args(["wlan", "show", "profiles"])
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => return out,
    };
    for line in listing.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim();
        if !(k.contains("All User Profile") || k.ends_with("профил") || k.contains("Profile")) {
            continue;
        }
        let ssid = v.trim().to_string();
        if ssid.is_empty() {
            continue;
        }
        // Auth type (key itself is intentionally never requested).
        let mut auth = String::from("—");
        if let Ok(o) = std::process::Command::new("netsh")
            .args(["wlan", "show", "profile", &format!("name=\"{}\"", ssid)])
            .output()
        {
            for l in String::from_utf8_lossy(&o.stdout).lines() {
                let t = l.trim();
                for key in ["Authentication", "Encryption", "Cipher", "Проверка подлинности", "Шифрование"] {
                    if t.starts_with(key) {
                        if let Some((_, val)) = t.split_once(':') {
                            auth = format!("{} {}", auth.trim_matches('—').trim(), val.trim())
                                .trim()
                                .to_string();
                        }
                    }
                }
            }
        }
        out.push(WifiNet { ssid, auth });
    }
    out
}

#[cfg(target_os = "linux")]
fn wifi_linux() -> Vec<WifiNet> {
    // Prefer nmcli; fall back to NetworkManager connection file names.
    if let Ok(o) = std::process::Command::new("nmcli")
        .args(["-t", "-f", "NAME,TYPE", "connection", "show"])
        .output()
    {
        if o.status.success() {
            let mut out = Vec::new();
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                if let Some((name, ty)) = line.rsplit_once(':') {
                    if ty.contains("wireless") || ty == "802-11-wireless" {
                        out.push(WifiNet {
                            ssid: name.to_string(),
                            auth: "—".into(),
                        });
                    }
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/etc/NetworkManager/system-connections") {
        for e in rd.flatten() {
            out.push(WifiNet {
                ssid: e.file_name().to_string_lossy().trim_end_matches(".nmconnection").to_string(),
                auth: "—".into(),
            });
        }
    }
    out
}

pub fn list_wifi() -> Vec<WifiNet> {
    #[cfg(windows)]
    {
        wifi_windows()
    }
    #[cfg(target_os = "linux")]
    {
        wifi_linux()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

/* ---------------- network check ---------------- */

#[derive(Debug, Clone, Default)]
pub struct NetCheck {
    pub local_ip: String,
    pub gateway: String,
    pub dns_ms: Option<u128>,
    pub https_code: String,
    pub https_ms: Option<u128>,
    pub external_ip: String,
}

fn local_ip() -> String {
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return "—".into(),
    };
    if sock.connect("8.8.8.8:80").is_err() {
        return "—".into();
    }
    sock.local_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "—".into())
}

fn gateway() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/net/route") {
            for line in text.lines().skip(1) {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() >= 3 && f[0] == "eth0" || (f.len() >= 3 && f[1] == "00000000") {
                    if f.len() >= 3 && f[1] == "00000000" {
                        if let Ok(g) = u32::from_str_radix(f[2], 16) {
                            let b = g.to_le_bytes();
                            return format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
                        }
                    }
                }
            }
        }
        "—".into()
    }
    #[cfg(windows)]
    {
        if let Ok(o) = std::process::Command::new("route").args(["print", "-4"]).output() {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() >= 3 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" {
                    return f[2].to_string();
                }
            }
        }
        "—".into()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        "—".into()
    }
}

pub fn run_netcheck() -> NetCheck {
    let mut nc = NetCheck {
        local_ip: local_ip(),
        gateway: gateway(),
        ..Default::default()
    };
    let t = Instant::now();
    if ("example.com", 443).to_socket_addrs().is_ok() {
        nc.dns_ms = Some(t.elapsed().as_millis());
    }
    let t = Instant::now();
    if let Ok(s) = crate::vt::run_curl(&[
        "-s".into(),
        "-o".into(),
        "/dev/null".into(),
        "-w".into(),
        "%{http_code}".into(),
        "--max-time".into(),
        "10".into(),
        "https://example.com".into(),
    ]) {
        nc.https_code = s.trim().to_string();
        nc.https_ms = Some(t.elapsed().as_millis());
    }
    if let Ok(s) = crate::vt::run_curl(&[
        "-s".into(),
        "--max-time".into(),
        "5".into(),
        "https://api.ipify.org".into(),
    ]) {
        let ip = s.trim();
        if ip.chars().all(|c| c.is_ascii_digit() || c == '.') && ip.contains('.') {
            nc.external_ip = ip.to_string();
        }
    }
    nc
}

#[cfg(test)]
mod tests {
    use super::generate_password;

    #[test]
    fn generator_classes() {
        let p = generate_password(24, true, true, true, true);
        assert_eq!(p.len(), 24);
        assert!(p.chars().any(|c| c.is_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(p.chars().any(|c| !c.is_ascii_alphanumeric()));
        let d = generate_password(6, true, false, true, false);
        assert!(d.chars().all(|c| c.is_ascii_digit() || c.is_ascii_lowercase()));
        assert!(d.chars().any(|c| c.is_ascii_digit()));
        let only = generate_password(12, false, false, true, false);
        assert!(only.chars().all(|c| c.is_ascii_digit()));
    }
}

/* ---------------- nearby Wi-Fi environment audit ---------------- */

#[derive(Debug, Clone, Default)]
pub struct ApInfo {
    pub ssid: String,
    pub bssid: String,
    pub signal: i32, // percent, -1 = unknown
    pub auth: String,
    pub channel: String,
}

pub fn parse_netsh_networks(text: &str) -> Vec<ApInfo> {
    let mut out: Vec<ApInfo> = Vec::new();
    let mut cur: Option<ApInfo> = None;
    for line in text.lines() {
        let t = line.trim();
        let val = |l: &str| -> String {
            l.split_once(':').map(|(_, v)| v.trim().to_string()).unwrap_or_default()
        };
        if (t.starts_with("SSID") && t.contains(':') && !t.starts_with("BSSID")) {
            if let Some(a) = cur.take() {
                out.push(a);
            }
            cur = Some(ApInfo {
                ssid: val(t),
                signal: -1,
                ..Default::default()
            });
        } else if let Some(a) = cur.as_mut() {
            if t.starts_with("BSSID") {
                a.bssid = val(t);
            } else if t.starts_with("Signal") {
                a.signal = val(t).trim_end_matches('%').trim().parse().unwrap_or(-1);
            } else if t.starts_with("Authentication") {
                a.auth = val(t);
            } else if t.starts_with("Channel") {
                a.channel = val(t);
            } else if t.starts_with("Encryption") && !a.auth.is_empty() {
                a.auth = format!("{} / {}", a.auth, val(t));
            }
        }
    }
    if let Some(a) = cur.take() {
        out.push(a);
    }
    out
}

pub fn parse_nmcli_wifi(text: &str) -> Vec<ApInfo> {
    let mut out = Vec::new();
    for line in text.lines() {
        // SSID:BSSID:SIGNAL:CHAN:SECURITY (SSID may contain ':')
        let parts: Vec<&str> = line.rsplitn(5, ':').collect();
        if parts.len() < 5 {
            continue;
        }
        let security = parts[0].trim().to_string();
        let channel = parts[1].trim().to_string();
        let signal: i32 = parts[2].trim().parse().unwrap_or(-1);
        let bssid = parts[3].trim().to_string();
        let ssid = parts[4].trim().to_string();
        out.push(ApInfo {
            ssid,
            bssid,
            signal,
            auth: security,
            channel,
        });
    }
    out
}

/// Human warnings about the radio environment (evil twins, open/WEP).
pub fn analyze_env(aps: &[ApInfo]) -> Vec<String> {
    let mut warns = Vec::new();
    use std::collections::HashMap;
    let mut by_ssid: HashMap<String, Vec<&ApInfo>> = HashMap::new();
    for ap in aps {
        let a = ap.auth.to_lowercase();
        if a.contains("wep") {
            warns.push(format!("«{}» ({}) — WEP: взламывается за минуты", ap.ssid, ap.bssid));
        } else if a.contains("open") || a.is_empty() || a == "--" {
            warns.push(format!("«{}» ({}) — открытая сеть без пароля", ap.ssid, ap.bssid));
        } else if a.contains("tkip") {
            warns.push(format!("«{}» — устаревший TKIP (снижает безопасность WPA2)", ap.ssid));
        }
        by_ssid.entry(ap.ssid.clone()).or_default().push(ap);
    }
    for (ssid, group) in &by_ssid {
        if group.len() >= 2 {
            let auths: std::collections::HashSet<&str> =
                group.iter().map(|a| a.auth.as_str()).collect();
            if auths.len() > 1 {
                warns.push(format!(
                    "«{}»: {} точек с разными типами защиты — возможен evil-twin",
                    ssid,
                    group.len()
                ));
            }
        }
    }
    warns
}

pub fn scan_wifi_env() -> Vec<ApInfo> {
    #[cfg(windows)]
    {
        if let Ok(o) = std::process::Command::new("netsh")
            .args(["wlan", "show", "networks", "mode=bssid"])
            .output()
        {
            return parse_netsh_networks(&String::from_utf8_lossy(&o.stdout));
        }
        Vec::new()
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(o) = std::process::Command::new("nmcli")
            .args([
                "-t",
                "--escape",
                "no",
                "-f",
                "SSID,BSSID,SIGNAL,CHAN,SECURITY",
                "dev",
                "wifi",
                "list",
            ])
            .output()
        {
            if o.status.success() {
                return parse_nmcli_wifi(&String::from_utf8_lossy(&o.stdout));
            }
        }
        Vec::new()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

/* ---------------- email breach check (HIBP API v3) ---------------- */

fn pct_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

pub fn breachcheck_email(email: &str) -> Result<Vec<String>, String> {
    let key = std::env::var("SENTINEL_HIBP_KEY")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| {
            let c = crate::config::Config::load();
            let v = c.get("hibp_api_key", "");
            if v.is_empty() { None } else { Some(v) }
        })
        .ok_or("нужен ключ HIBP API (hibp_api_key в config.txt или SENTINEL_HIBP_KEY): haveibeenpwned.com/API/Key")?;
    let url = format!(
        "https://haveibeenpwned.com/api/v3/breachedaccount/{}",
        pct_encode(email)
    );
    let out = crate::vt::run_curl(&[
        "-s".into(),
        "--max-time".into(),
        "20".into(),
        "-H".into(),
        format!("hibp-api-key: {}", key),
        "-H".into(),
        "User-Agent: SentinelAV".into(),
        "-w".into(),
        "\n__CODE__ %{http_code}".into(),
        url,
    ])?;
    let (body, code) = match out.rfind("\n__CODE__") {
        Some(i) => {
            let c = out[i + 9..].trim().to_string();
            (out[..i].to_string(), c)
        }
        None => (out, "200".into()),
    };
    match code.as_str() {
        "200" => {
            let root = crate::json::parse(&body)?;
            let mut names = Vec::new();
            if let Some(arr) = root.as_arr() {
                for it in arr {
                    if let Some(n) = it.get("Name").and_then(|v| v.as_str()) {
                        names.push(n.to_string());
                    }
                }
            }
            Ok(names)
        }
        "404" => Ok(Vec::new()),
        "401" | "403" => Err("HIBP: неверный ключ API".into()),
        other => Err(format!("HIBP HTTP {}", other)),
    }
}

/* ---------------- webcam / microphone consent audit ---------------- */

#[derive(Debug, Clone, Default)]
pub struct CamApp {
    pub kind: String, // webcam | microphone | device
    pub app: String,
    pub consent: String, // Allow | Deny | Prompt | —
}

#[cfg(windows)]
mod camwin {
    use super::CamApp;
    use std::ffi::c_void;

    const HKCU: usize = 0x8000_0001;
    const KEY_READ: u32 = 0x20019;
    const KEY_WRITE: u32 = 0x20006;

    extern "system" {
        fn RegOpenKeyExW(hk: usize, sub: *const u16, opt: u32, access: u32, out: *mut usize) -> i32;
        fn RegCreateKeyExW(hk: usize, sub: *const u16, res: u32, cls: *const u16, opt: u32, access: u32, sec: *const c_void, out: *mut usize, disp: *mut u32) -> i32;
        fn RegCloseKey(hk: usize) -> i32;
        fn RegEnumKeyExW(hk: usize, idx: u32, name: *mut u16, len: *mut u32, res: *mut c_void, cls: *mut u16, clen: *mut u32, ft: *mut u8) -> i32;
        fn RegQueryValueExW(hk: usize, name: *const u16, res: *mut c_void, ty: *mut u32, data: *mut u8, len: *mut u32) -> i32;
        fn RegSetValueExW(hk: usize, name: *const u16, res: u32, ty: u32, data: *const u8, len: u32) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    fn unwide(v: &[u16]) -> String {
        let end = v.iter().position(|&c| c == 0).unwrap_or(v.len());
        String::from_utf16_lossy(&v[..end])
    }

    fn open(path: &str, access: u32) -> Option<usize> {
        let w = wide(path);
        let mut hk = 0usize;
        if unsafe { RegOpenKeyExW(HKCU, w.as_ptr(), 0, access, &mut hk) } == 0 {
            Some(hk)
        } else {
            None
        }
    }

    fn query_sz(hk: usize, name: &str) -> String {
        let n = wide(name);
        let mut buf = vec![0u8; 1024];
        let mut len: u32 = 1024;
        let mut ty: u32 = 0;
        if unsafe { RegQueryValueExW(hk, n.as_ptr(), std::ptr::null_mut(), &mut ty, buf.as_mut_ptr(), &mut len) } != 0 {
            return String::new();
        }
        let units: Vec<u16> = buf[..(len as usize).min(1024)]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        unwide(&units)
    }

    fn set_sz(hk: usize, name: &str, val: &str) {
        let n = wide(name);
        let v: Vec<u16> = val.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes: Vec<u8> = v.iter().flat_map(|u| u.to_le_bytes()).collect();
        unsafe {
            RegSetValueExW(hk, n.as_ptr(), 0, 1, bytes.as_ptr(), bytes.len() as u32);
        }
    }

    const STORES: [(&str, &str); 2] = [
        ("webcam", "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\webcam"),
        ("microphone", "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\microphone"),
    ];

    pub fn list() -> Vec<CamApp> {
        let mut out = Vec::new();
        for (kind, path) in STORES {
            let Some(hk) = open(path, KEY_READ) else { continue };
            let global = query_sz(hk, "Value");
            out.push(CamApp {
                kind: kind.into(),
                app: format!("{} (глобально)", kind),
                consent: if global.is_empty() { "—".into() } else { global },
            });
            let mut idx = 0u32;
            loop {
                let mut buf = vec![0u16; 512];
                let mut blen: u32 = 512;
                let rc = unsafe {
                    RegEnumKeyExW(hk, idx, buf.as_mut_ptr(), &mut blen, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
                };
                if rc != 0 {
                    break;
                }
                let sub = unwide(&buf[..blen as usize]);
                if let Some(hsub) = open(&format!("{}\\{}", path, sub), KEY_READ) {
                    out.push(CamApp {
                        kind: kind.into(),
                        app: sub,
                        consent: query_sz(hsub, "Value"),
                    });
                    unsafe { RegCloseKey(hsub) };
                }
                idx += 1;
            }
            unsafe { RegCloseKey(hk) };
        }
        out
    }

    pub fn deny_all() -> Result<String, String> {
        let mut done = 0usize;
        for (_kind, path) in STORES {
            // Ensure key exists and set the global default to Deny.
            let w = wide(path);
            let mut hk = 0usize;
            let rc = unsafe {
                RegCreateKeyExW(HKCU, w.as_ptr(), 0, std::ptr::null(), 0, KEY_WRITE | KEY_READ, std::ptr::null(), &mut hk, std::ptr::null_mut())
            };
            if rc != 0 {
                return Err(format!("не удалось открыть {} (нужны права?)", path));
            }
            set_sz(hk, "Value", "Deny");
            done += 1;
            let mut idx = 0u32;
            loop {
                let mut buf = vec![0u16; 512];
                let mut blen: u32 = 512;
                let rc2 = unsafe {
                    RegEnumKeyExW(hk, idx, buf.as_mut_ptr(), &mut blen, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
                };
                if rc2 != 0 {
                    break;
                }
                let sub = unwide(&buf[..blen as usize]);
                if let Some(hsub) = open(&format!("{}\\{}", path, sub), KEY_WRITE | KEY_READ) {
                    set_sz(hsub, "Value", "Deny");
                    done += 1;
                    unsafe { RegCloseKey(hsub) };
                }
                idx += 1;
            }
            unsafe { RegCloseKey(hk) };
        }
        Ok(format!("Задано Deny везде ({} записей)", done))
    }
}

pub fn list_cam_apps() -> Vec<CamApp> {
    #[cfg(windows)]
    {
        camwin::list()
    }
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        for i in 0..16 {
            let p = format!("/dev/video{}", i);
            if std::path::Path::new(&p).exists() {
                out.push(CamApp {
                    kind: "webcam".into(),
                    app: p,
                    consent: "устройство".into(),
                });
            }
        }
        out
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

pub fn deny_all_cams() -> Result<String, String> {
    #[cfg(windows)]
    {
        camwin::deny_all()
    }
    #[cfg(not(windows))]
    {
        Err("отказ в доступе на уровне ОС поддерживается только Windows; на Linux используйте настройки PipeWire".into())
    }
}

#[cfg(test)]
mod tests2 {
    use super::{analyze_env, parse_netsh_networks, ApInfo};

    #[test]
    fn netsh_parse_and_warn() {
        let text = "SSID 1 : CafeWiFi\n    Authentication          : Open\n    Encryption              : None\n    BSSID 1                 : aa:bb:cc:dd:ee:ff\n         Signal             : 70%\n         Channel            : 6\nSSID 2 : HomeWiFi\n    Authentication          : WPA2-Personal\n    Encryption              : CCMP\n    BSSID 1                 : 11:22:33:44:55:66\n         Signal             : 90%\n         Channel            : 36\n";
        let aps = parse_netsh_networks(text);
        assert_eq!(aps.len(), 2);
        assert_eq!(aps[1].signal, 90);
        let w = analyze_env(&aps);
        assert!(w.iter().any(|x| x.contains("открытая")), "{:?}", w);

        let evil = vec![
            ApInfo { ssid: "Home".into(), bssid: "a".into(), signal: 80, auth: "WPA2-Personal".into(), channel: "6".into() },
            ApInfo { ssid: "Home".into(), bssid: "b".into(), signal: 40, auth: "Open".into(), channel: "6".into() },
        ];
        let w2 = analyze_env(&evil);
        assert!(w2.iter().any(|x| x.contains("evil-twin")), "{:?}", w2);
    }
}
