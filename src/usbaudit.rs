//! USB device audit: known-good HID/network device inventory plus
//! BadUSB/HID-injection heuristics. Linux: /sys/bus/usb/devices.
//! Windows: PnP via PowerShell Get-PnpDevice (class-filtered).

use std::collections::HashSet;

#[derive(Debug, Clone, Default)]
pub struct UsbDevice {
    pub name: String,
    pub vendor_id: String,
    pub product_id: String,
    pub serial: String,
    pub kind: String, // hid | storage | net | audio | other
    pub flags: Vec<String>,
    pub trust: u8, // 0..100, computed
}

/// VID:PID of very common legitimate input devices — a HID device from
/// an unknown VID appearing suddenly is BadUSB-suspicious.
const KNOWN_HID_VIDS: &[&str] = &[
    "046d", // Logitech
    "045e", // Microsoft
    "1532", // Razer
    "0951", // Kingston (mostly storage)
    "413c", // Dell
    "17ef", // Lenovo
    "04f3", // Elan
    "258a", // generic (SINO WEALTH) keyboards
    "1a2c", // China resource keys
    "093a", // Pixart
    "0a5c", // Broadcom
];

fn score_device(d: &mut UsbDevice) {
    let mut trust: i32 = 70;
    if d.kind == "hid" {
        let vid = d.vendor_id.to_lowercase();
        if KNOWN_HID_VIDS.contains(&vid.as_str()) {
            trust += 15;
        } else {
            trust -= 25;
            d.flags.push("HID-устройство от неизвестного VID (возможен BadUSB)".into());
        }
        if d.serial.is_empty() {
            trust -= 15;
            d.flags.push("HID без серийного номера".into());
        }
    }
    if d.kind == "storage" {
        trust += 10;
    }
    if d.kind == "net" {
        trust += 5;
        d.flags.push("сетевое USB-устройство (RNDIS с чужого VID?) — проверьте, что это ваш модем/телефон".into());
    }
    d.trust = trust.clamp(0, 100) as u8;
}

pub fn knownGood() -> HashSet<String> {
    // Placeholder for a per-user known-devices file (VID:PID:serial lines).
    let mut s = HashSet::new();
    if let Ok(p) = std::env::var("HOME").map(std::path::PathBuf::from).or_else(|_| std::env::var("USERPROFILE").map(std::path::PathBuf::from)) {
        let f = p.join("usb-known.txt");
        if let Ok(text) = std::fs::read_to_string(&f) {
            for line in text.lines() {
                let t = line.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    s.insert(t.to_string());
                }
            }
        }
    }
    s
}

/* ---------------- Linux ---------------- */

#[cfg(target_os = "linux")]
fn read_trim(p: &str) -> String {
    std::fs::read_to_string(p).map(|t| t.trim().to_string()).unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn list_linux() -> Vec<UsbDevice> {
    let mut out = Vec::new();
    let root = "/sys/bus/usb/devices";
    if let Ok(rd) = std::fs::read_dir(root) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.contains(':') {
                continue; // interfaces look like 1-2:1.0; devices are plain
            }
            let dir = e.path();
            let vid = read_trim(&format!("{}/idVendor", dir.display()));
            if vid.is_empty() {
                continue;
            }
            let mut kind = "other".to_string();
            // interface classes hint at kind
            if let Ok(ird) = std::fs::read_dir(&dir) {
                for ie in ird.flatten() {
                    let ip = ie.path();
                    let c = read_trim(&format!("{}/bInterfaceClass", ip.display()));
                    kind = match c.as_str() {
                        "03" => "hid".to_string(),
                        "08" => "storage".to_string(),
                        "0a" | "02" | "e0" => "net".to_string(),
                        "01" => "audio".to_string(),
                        _ => kind,
                    };
                    if kind != "other" {
                        break;
                    }
                }
            }
            let mut d = UsbDevice {
                name: read_trim(&format!("{}/product", dir.display())),
                vendor_id: vid,
                product_id: read_trim(&format!("{}/idProduct", dir.display())),
                serial: read_trim(&format!("{}/serial", dir.display())),
                kind,
                flags: Vec::new(),
                trust: 0,
            };
            if d.name.is_empty() {
                d.name = name.clone();
            }
            score_device(&mut d);
            out.push(d);
        }
    }
    out
}

/* ---------------- Windows ---------------- */

#[cfg(windows)]
fn list_windows() -> Vec<UsbDevice> {
    let mut out = Vec::new();
    let script = "Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'USB\\*' } | ForEach-Object { $vid=''; $pidv=''; if($_.InstanceId -match 'VID_([0-9A-Fa-f]{4})'){$vid=$Matches[1]}; if($_.InstanceId -match 'PID_([0-9A-Fa-f]{4})'){$pidv=$Matches[1]}; Write-Output ($_.Class + '|' + $_.FriendlyName + '|' + $vid + '|' + $pidv + '|' + $_.InstanceId) }";
    if let Ok(o) = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
    {
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            let f: Vec<&str> = line.splitn(5, '|').collect();
            if f.len() < 5 {
                continue;
            }
            let class = f[0].trim().to_lowercase();
            let kind = match class.as_str() {
                "keyboard" | "mouse" | "hidclass" => "hid",
                "diskdrive" | "cdrom" => "storage",
                "net" => "net",
                "audioendpoint" | "media" => "audio",
                _ => "other",
            }
            .to_string();
            let mut d = UsbDevice {
                name: f[1].trim().to_string(),
                vendor_id: f[2].trim().to_lowercase(),
                product_id: f[3].trim().to_lowercase(),
                serial: String::new(),
                kind,
                flags: Vec::new(),
                trust: 0,
            };
            score_device(&mut d);
            out.push(d);
        }
    }
    out
}

pub fn list_usb() -> Vec<UsbDevice> {
    #[cfg(windows)]
    {
        list_windows()
    }
    #[cfg(target_os = "linux")]
    {
        list_linux()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

pub fn run_cli() -> std::process::ExitCode {
    let devices = list_usb();
    let known = knownGood();
    println!("USB-устройств: {}", devices.len());
    let mut suspicious = 0usize;
    for d in &devices {
        let key = format!("{}:{}:{}", d.vendor_id, d.product_id, d.serial);
        let trusted_known = known.contains(&key);
        let mark = if trusted_known { "KNOWN" } else if d.trust < 50 { "LOW-TRUST" } else { "ok" };
        if d.trust < 50 && !trusted_known {
            suspicious += 1;
        }
        println!(
            "[{}] {:<40} {:>4}:{:<4} kind={} trust={}{}",
            mark,
            truncate(&d.name, 40),
            d.vendor_id,
            d.product_id,
            d.kind,
            d.trust,
            if trusted_known { " (в known-good списке)" } else { "" }
        );
        for f in &d.flags {
            println!("      · {}", f);
        }
    }
    if suspicious == 0 && !devices.is_empty() {
        println!("[OK] Подозрительных HID/USB-устройств не видно");
    }
    if devices.is_empty() {
        println!("(USB-устройства не найдены или недоступны)");
    }
    if suspicious > 0 {
        std::process::ExitCode::from(1)
    } else {
        std::process::ExitCode::SUCCESS
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n - 1).collect::<String>() + "…"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_hid_is_low_trust() {
        let mut d = UsbDevice {
            name: "USB Keyboard".into(),
            vendor_id: "aaaa".into(),
            product_id: "0001".into(),
            serial: String::new(),
            kind: "hid".into(),
            flags: Vec::new(),
            trust: 0,
        };
        score_device(&mut d);
        assert!(d.trust < 55);
        let mut k = UsbDevice {
            vendor_id: "046d".into(),
            serial: "X123".into(),
            kind: "hid".into(),
            ..Default::default()
        };
        score_device(&mut k);
        assert!(k.trust >= 80);
    }
}
