//! Live network monitor: current TCP/UDP connections mapped to the
//! owning process (Linux: /proc/net/* + socket-inode ownership from
//! /proc/*/fd; Windows: GetExtendedTcpTable/UdpTable). Also persists
//! blocked IPs (data_dir/blocked_ips.txt) and pushes them to the kernel
//! driver / firewall (see driver::push_ips_values).

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Connection {
    pub proto: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub pid: u32,
    pub process: String,
}

pub fn parse_ipv4(s: &str) -> Option<u32> {
    let mut parts = s.split('.');
    let a: u32 = parts.next()?.parse().ok()?;
    let b: u32 = parts.next()?.parse().ok()?;
    let c: u32 = parts.next()?.parse().ok()?;
    let d: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || a > 255 || b > 255 || c > 255 || d > 255 {
        return None;
    }
    Some((a << 24) | (b << 16) | (c << 8) | d)
}

pub fn dotted(v: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (v >> 24) & 0xff,
        (v >> 16) & 0xff,
        (v >> 8) & 0xff,
        v & 0xff
    )
}

pub fn list_connections() -> Vec<Connection> {
    #[cfg(target_os = "linux")]
    {
        lin::collect_all()
    }
    #[cfg(windows)]
    {
        win::collect_all()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Vec::new()
    }
}

pub fn blocked_ips_path() -> PathBuf {
    crate::data_dir().join("blocked_ips.txt")
}

pub fn read_blocked_ips() -> Vec<u32> {
    let text = match fs::read_to_string(blocked_ips_path()) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let tok = line.split_whitespace().next().unwrap_or("");
        if let Some(v) = parse_ipv4(tok) {
            if !out.contains(&v) {
                out.push(v);
            }
        }
    }
    out
}

/// Add an IP to the persistent blocklist and push the whole list to the
/// kernel (WFP / netfilter) plus Windows Firewall mirror.
pub fn block_ip(ip: &str) -> Result<usize, String> {
    let v = parse_ipv4(ip.trim()).ok_or_else(|| format!("не IPv4-адрес: {}", ip))?;
    let path = blocked_ips_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut current = read_blocked_ips();
    if !current.contains(&v) {
        current.push(v);
        let mut text = String::new();
        for x in &current {
            text.push_str(&format!("{}\n", dotted(*x)));
        }
        fs::write(&path, text).map_err(|e| e.to_string())?;
    }
    let _ = crate::driver::push_ips_values(&current);
    Ok(current.len())
}

/* ---------------- Linux ---------------- */

#[cfg(target_os = "linux")]
mod lin {
    use super::*;
    use std::fs;

    fn tcp_state(n: u32) -> &'static str {
        // /proc/net/tcp state values are hex numbers of the kernel enum:
        // 01 ESTABLISHED 02 SYN_SENT 03 SYN_RECV 04 FIN_WAIT1 05 FIN_WAIT2
        // 06 TIME_WAIT 07 CLOSE 08 CLOSE_WAIT 09 LAST_ACK 0A LISTEN 0B CLOSING
        match n {
            1 => "ESTABLISHED",
            2 => "SYN_SENT",
            3 => "SYN_RECV",
            4 => "FIN_WAIT1",
            5 => "FIN_WAIT2",
            6 => "TIME_WAIT",
            7 => "CLOSE",
            8 => "CLOSE_WAIT",
            9 => "LAST_ACK",
            10 => "LISTEN",
            11 => "CLOSING",
            _ => "UNKNOWN",
        }
    }

    fn decode_v4(hex: &str) -> String {
        // /proc/net/tcp stores the address as little-endian hex.
        if hex.len() != 8 {
            return hex.to_string();
        }
        let b = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).unwrap_or(0);
        format!("{}.{}.{}.{}", b(6), b(4), b(2), b(0))
    }

    fn decode_v6(hex: &str) -> String {
        if hex.len() != 32 {
            return hex.to_string();
        }
        // Four little-endian 32-bit words.
        let mut bytes = [0u8; 16];
        for w in 0..4 {
            for i in 0..4 {
                let pos = w * 8 + i * 2;
                bytes[w * 4 + (3 - i)] = u8::from_str_radix(&hex[pos..pos + 2], 16).unwrap_or(0);
            }
        }
        let groups: Vec<String> = (0..8)
            .map(|g| format!("{:x}", u16::from_be_bytes([bytes[g * 2], bytes[g * 2 + 1]])))
            .collect();
        groups.join(":")
    }

    fn decode_addr(s: &str, v6: bool) -> String {
        match s.split_once(':') {
            Some((ip, port)) => {
                let ip = if v6 { decode_v6(ip) } else { decode_v4(ip) };
                let p = u32::from_str_radix(port, 16).unwrap_or(0);
                format!("{}:{}", ip, p)
            }
            None => s.to_string(),
        }
    }

    /// inode -> (pid, comm) by scanning /proc/*/fd socket links.
    fn inode_map() -> HashMap<u64, (u32, String)> {
        let mut map: HashMap<u64, (u32, String)> = HashMap::new();
        let rd = match fs::read_dir("/proc") {
            Ok(r) => r,
            Err(_) => return map,
        };
        for e in rd.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            let pid: u32 = match fname.parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            let comm = fs::read_to_string(format!("/proc/{}/comm", pid))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if let Ok(fds) = fs::read_dir(format!("/proc/{}/fd", pid)) {
                for fd in fds.flatten() {
                    if let Ok(target) = fs::read_link(fd.path()) {
                        let t = target.display().to_string();
                        if let Some(inner) = t.strip_prefix("socket:[") {
                            if let Some(num) = inner.strip_suffix(']') {
                                if let Ok(inode) = num.parse::<u64>() {
                                    map.entry(inode).or_insert_with(|| (pid, comm.clone()));
                                }
                            }
                        }
                    }
                }
            }
        }
        map
    }

    fn parse_file(path: &str, proto: &str, v6: bool, map: &HashMap<u64, (u32, String)>, out: &mut Vec<Connection>) {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => return,
        };
        for (i, line) in text.lines().enumerate() {
            if i == 0 {
                continue; // header
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            let state_num = u32::from_str_radix(f[3], 16).unwrap_or(0);
            let inode: u64 = f[9].parse().unwrap_or(0);
            let (pid, process) = map
                .get(&inode)
                .cloned()
                .unwrap_or((0, String::new()));
            out.push(Connection {
                proto: proto.to_string(),
                local: decode_addr(f[1], v6),
                remote: decode_addr(f[2], v6),
                state: if proto.starts_with("udp") {
                    "—".to_string()
                } else {
                    tcp_state(state_num).to_string()
                },
                pid,
                process,
            });
        }
    }

    pub fn collect_all() -> Vec<Connection> {
        let map = inode_map();
        let mut out = Vec::new();
        parse_file("/proc/net/tcp", "tcp", false, &map, &mut out);
        parse_file("/proc/net/tcp6", "tcp6", true, &map, &mut out);
        parse_file("/proc/net/udp", "udp", false, &map, &mut out);
        parse_file("/proc/net/udp6", "udp6", true, &map, &mut out);
        out.sort_by(|a, b| {
            a.proto
                .cmp(&b.proto)
                .then(a.local.cmp(&b.local))
                .then(a.remote.cmp(&b.remote))
        });
        out
    }
}

/* ---------------- Windows ---------------- */

#[cfg(windows)]
mod win {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::c_void;

    #[repr(C)]
    struct MibTcpRowOwnerPid {
        state: u32,
        local_addr: u32,
        local_port: u32,
        remote_addr: u32,
        remote_port: u32,
        pid: u32,
    }

    #[repr(C)]
    struct MibUdpRowOwnerPid {
        local_addr: u32,
        local_port: u32,
        pid: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(table: *mut u8, size: *mut u32, order: i32, af: u32, class: i32, reserved: u32) -> u32;
        fn GetExtendedUdpTable(table: *mut u8, size: *mut u32, order: i32, af: u32, class: i32, reserved: u32) -> u32;
    }

    fn tcp_state(n: u32) -> &'static str {
        match n {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RCVD",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT1",
            7 => "FIN_WAIT2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => "UNKNOWN",
        }
    }

    fn port_of(v: u32) -> u32 {
        ((v & 0xFFFF) as u16).swap_bytes() as u32
    }

    fn addr_str(v: u32) -> String {
        // dwLocalAddr memory layout is wire byte order: first octet is the
        // least significant byte when read as a LE u32.
        let b = v.to_le_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    }

    fn proc_name(pid: u32, cache: &mut HashMap<u32, String>) -> String {
        if let Some(n) = cache.get(&pid) {
            return n.clone();
        }
        let full = crate::procscan::image_for_pid(pid);
        let name = if full.is_empty() {
            String::new()
        } else {
            full.rsplit(['\\', '/']).next().unwrap_or(&full).to_string()
        };
        cache.insert(pid, name.clone());
        name
    }

    pub fn collect_all() -> Vec<Connection> {
        let mut out = Vec::new();
        let mut cache: HashMap<u32, String> = HashMap::new();

        // TCP table (OWNER_PID_ALL = 5), AF_INET = 2.
        let mut size: u32 = 0;
        let rc = unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, 2, 5, 0) };
        if rc == 0 || size > 0 {
            let mut buf = vec![0u8; size as usize];
            let rc = unsafe { GetExtendedTcpTable(buf.as_mut_ptr(), &mut size, 0, 2, 5, 0) };
            if rc == 0 && buf.len() >= 4 {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
                for i in 0..count {
                    let off = 4 + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off) as *const MibTcpRowOwnerPid)
                    };
                    let pname = proc_name(row.pid, &mut cache);
                    out.push(Connection {
                        proto: "tcp".to_string(),
                        local: format!("{}:{}", addr_str(row.local_addr), port_of(row.local_port)),
                        remote: format!("{}:{}", addr_str(row.remote_addr), port_of(row.remote_port)),
                        state: tcp_state(row.state).to_string(),
                        pid: row.pid,
                        process: pname,
                    });
                }
            }
        }

        // UDP table (OWNER_PID = 1).
        let mut size: u32 = 0;
        let rc = unsafe { GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, 2, 1, 0) };
        if rc == 0 || size > 0 {
            let mut buf = vec![0u8; size as usize];
            let rc = unsafe { GetExtendedUdpTable(buf.as_mut_ptr(), &mut size, 0, 2, 1, 0) };
            if rc == 0 && buf.len() >= 4 {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MibUdpRowOwnerPid>();
                for i in 0..count {
                    let off = 4 + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off) as *const MibUdpRowOwnerPid)
                    };
                    let pname = proc_name(row.pid, &mut cache);
                    out.push(Connection {
                        proto: "udp".to_string(),
                        local: format!("{}:{}", addr_str(row.local_addr), port_of(row.local_port)),
                        remote: "*:*".to_string(),
                        state: "—".to_string(),
                        pid: row.pid,
                        process: pname,
                    });
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_parse() {
        assert_eq!(parse_ipv4("192.168.0.1"), Some(0xC0A80001));
        assert_eq!(parse_ipv4("256.1.1.1"), None);
        assert_eq!(parse_ipv4("1.2.3"), None);
        assert_eq!(dotted(0xC0A80001), "192.168.0.1");
        assert_eq!(dotted(0x7F000001), "127.0.0.1");
    }
}

/* ---------------- LAN device inspector (Network Inspector style) ---------------- */

#[derive(Debug, Clone)]
pub struct LanDevice {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub iface: String,
    pub complete: bool,
}

/// oui (first 3 MAC bytes, uppercase hex) -> friendly vendor guess.
pub fn vendor_for_mac(mac: &str) -> &'static str {
    let hex: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).take(6).collect::<String>().to_uppercase();
    match hex.as_str() {
        "3C15C2" | "A8BB50" | "F099BF" | "8C8590" | "483F24" | "ACBC32" | "C82A1A" | "F4F5D8" => "Apple",
        "B827EB" | "DCA632" | "E45F01" | "285C3F" | "D8A01D" => "Raspberry Pi",
        "005056" | "000C29" | "000569" => "VMware",
        "080027" => "VirtualBox (Oracle)",
        "50C7BF" | "E86C25" | "1C6F65" | "EC8ECB" => "TP-Link",
        "641C8C" | "18E829" | "64CC2E" | "28E31C" => "Xiaomi",
        "00E0FC" | "48DB50" | "1C1B0D" | "E8B147" => "Huawei",
        "00155D" | "7C1E52" | "603D82" => "Microsoft",
        "00E04C" | "E0D755" | "90E6BA" => "Realtek",
        "2C4D54" | "401B78" => "ASUSTek",
        "001A2B" | "D4BE2C" => "Dell",
        "001EB6" | "3C8ED0" => "HP",
        "5C514F" | "8C7712" | "E8508B" => "Samsung",
        "001BC5" | "0022BD" | "6459B8" => "Cisco",
        "0013CE" | "3C7C3F" | "A4D18A" => "Intel",
        "B41121" | "E07D84" => "Espressif (IoT)",
        _ => "Неизвестно",
    }
}

pub fn parse_arp_line(line: &str) -> Option<(String, String, bool, String)> {
    // Linux /proc/net/arp: IP HWtype Flags MAC Mask Device
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 6 {
        return None;
    }
    let ip = f[0].to_string();
    let flags = u32::from_str_radix(f[2].trim_start_matches("0x"), 16).unwrap_or(0);
    let mac = f[3].to_string();
    let complete = flags & 0x2 != 0 && mac != "00:00:00:00:00:00";
    Some((ip, mac, complete, f[5].to_string()))
}

pub fn normalize_mac(s: &str) -> String {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return s.to_string();
    }
    (0..6).map(|i| &hex[i * 2..i * 2 + 2]).collect::<Vec<_>>().join(":").to_uppercase()
}

pub fn list_lan_devices() -> Vec<LanDevice> {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = fs::read_to_string("/proc/net/arp") {
            for (i, line) in text.lines().enumerate() {
                if i == 0 {
                    continue;
                }
                if let Some((ip, mac, complete, iface)) = parse_arp_line(line) {
                    out.push(LanDevice {
                        vendor: vendor_for_mac(&mac).to_string(),
                        mac: normalize_mac(&mac),
                        ip,
                        iface,
                        complete,
                    });
                }
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(o) = std::process::Command::new("arp").args(["-a"]).output() {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() >= 3 && f[0].contains('.') && f[1].contains('-') {
                    let mac = normalize_mac(f[1]);
                    out.push(LanDevice {
                        ip: f[0].to_string(),
                        vendor: vendor_for_mac(&mac).to_string(),
                        mac,
                        iface: f.get(3).unwrap_or(&"").to_string(),
                        complete: true,
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| a.ip.cmp(&b.ip));
    out
}

#[cfg(test)]
mod tests2 {
    use super::{normalize_mac, parse_arp_line, vendor_for_mac};

    #[test]
    fn arp_and_vendor() {
        let (ip, mac, complete, iface) =
            parse_arp_line("192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0").unwrap();
        assert_eq!(ip, "192.168.1.1");
        assert!(complete);
        assert_eq!(iface, "eth0");
        let (_, _, incomplete, _) =
            parse_arp_line("192.168.1.9 0x1 0x0 00:00:00:00:00:00 * eth0").unwrap();
        assert!(!incomplete);
        assert_eq!(vendor_for_mac("B8:27:EB:01:02:03"), "Raspberry Pi");
        assert_eq!(normalize_mac("aa-bb-cc-dd-ee-ff"), "AA:BB:CC:DD:EE:FF");
    }
}
