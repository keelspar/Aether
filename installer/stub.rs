//! Aether installer stub (Windows, zero dependencies).
//!
//! Embeds aether.exe at compile time (include_bytes!), extracts it to
//! %ProgramFiles%\Aether (falling back to %LOCALAPPDATA%\Aether
//! when that needs elevation), writes README.txt and creates Start Menu /
//! Desktop shortcuts via PowerShell COM (best effort).

use std::env;
use std::fs;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::process::Command;

const PAYLOAD_EXE: &[u8] = include_bytes!("/home/user/sentinel-av/dist/aether.exe");
const PAYLOAD_SYS: &[u8] = include_bytes!("/home/user/sentinel-av/driver/build/sentinel.sys");
const PAYLOAD_ICO: &[u8] = include_bytes!("/home/user/sentinel-av/assets/aether.ico");
const NOTES: &str = include_str!("INSTALL_NOTES.txt");

fn env_path(var: &str) -> Option<PathBuf> {
    env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn try_install(dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
    let exe = dir.join("aether.exe");
    fs::write(&exe, PAYLOAD_EXE)
        .map_err(|e| format!("cannot write {}: {}", exe.display(), e))?;
    let _ = fs::write(dir.join("sentinel.sys"), PAYLOAD_SYS);
    let _ = fs::write(dir.join("README.txt"), NOTES);
    let _ = fs::write(dir.join("aether.ico"), PAYLOAD_ICO);
    Ok(exe)
}

fn ps_quote(p: &Path) -> String {
    // PowerShell single-quoted string: double any embedded apostrophes.
    format!("'{}'", p.display().to_string().replace('\'', "''"))
}

fn shortcut(exe: &Path, dir: &Path, lnk: &Path) {
    if let Some(parent) = lnk.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let ps = format!(
        "$w=New-Object -ComObject WScript.Shell; $s=$w.CreateShortcut({}); $s.TargetPath={}; $s.WorkingDirectory={}; $s.Save()",
        ps_quote(lnk),
        ps_quote(exe),
        ps_quote(dir)
    );
    let _ = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps])
        .output();
}

fn pause() {
    println!("\nPress Enter to exit...");
    let stdin = io::stdin();
    let mut line = String::new();
    let _ = stdin.lock().read_line(&mut line);
}

fn main() {
    println!("==========================================");
    println!(" Aether 0.12.0 - Installer");
    println!("==========================================\n");

    let pf = env_path("PROGRAMFILES")
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
        .join("Aether");
    let (dir, exe) = match try_install(&pf) {
        Ok(e) => (pf, e),
        Err(err) => {
            println!("[!] Program Files install failed ({}).", err);
            println!("    Falling back to per-user install...\n");
            let la = env_path("LOCALAPPDATA")
                .unwrap_or_else(|| PathBuf::from("."))
                .join("Aether");
            match try_install(&la) {
                Ok(e) => (la, e),
                Err(e2) => {
                    println!("[X] Install failed: {}", e2);
                    pause();
                    return;
                }
            }
        }
    };

    println!("[OK] Installed: {}", exe.display());

    // Autostart in tray for the current user (best effort), then launch now.
    {
        let reg_val = format!("\"{}\" --tray", exe.display());
        let _ = Command::new("reg")
            .args(["add", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "Aether", "/t", "REG_SZ", "/d", &reg_val, "/f"])
            .output();
        let _ = Command::new(&exe).arg("--tray").spawn();
        println!("[OK] Autostart enabled (tray icon) and Aether launched now.");
    }

    // Deep system registration (best effort): kernel sensor + userspace service.
    // NOTE: this build's driver is unsigned, so stock Windows (Secure Boot /
    // HVCI) refuses to load it. The kernel service entry is still created with
    // auto-start, so after `bcdedit /set testsigning on` + reboot — or with an
    // EV-signed .sys — the sensor loads at boot automatically. We never
    // silently weaken signature enforcement.
    let sys_path = dir.join("sentinel.sys");
    let sys_quoted = format!("\"{}\"", sys_path.display());
    let kernel_create = Command::new("sc")
        .args(["create", "AetherSensor", "type=", "kernel", "start=", "auto", "binPath=", &sys_quoted, "DisplayName=", "Aether Kernel Sensor"])
        .output();
    match kernel_create {
        Ok(o) if o.status.success() => {
            let _ = Command::new("sc").args(["start", "AetherSensor"]).output();
            println!("[!] Kernel service 'AetherSensor' registered (auto-start).");
            println!("    Stock Windows refuses unsigned drivers: run as admin");
            println!("      bcdedit /set testsigning on   (then reboot)");
            println!("    or replace sentinel.sys with an EV-signed build.");
        }
        _ => println!("[!] Kernel service not (re)created: already exists or admin rights missing."),
    }
    let svc_bin = format!("\"{}\" --service-run", exe.display());
    let svc_create = Command::new("sc")
        .args(["create", "AetherService", "binPath=", &svc_bin, "start=", "auto", "DisplayName=", "Aether Protection Service"])
        .output();
    match svc_create {
        Ok(o) if o.status.success() => {
            let _ = Command::new("sc").args(["start", "AetherService"]).output();
            println!("[OK] Protection service 'AetherService' installed (auto-start).");
        }
        _ => println!("[!] Protection service already exists or could not be created (admin rights?)."),
    }

    if let Some(appdata) = env_path("APPDATA") {
        shortcut(
            &exe,
            &dir,
            &appdata.join(r"Microsoft\Windows\Start Menu\Programs\Aether.lnk"),
        );
    }
    if let Some(up) = env_path("USERPROFILE") {
        shortcut(&exe, &dir, &up.join(r"Desktop\Aether.lnk"));
    }

    println!("\nNext steps (open cmd.exe):");
    println!("  cd /d \"{}\"", dir.display());
    println!("  aether.exe init");
    println!("  aether.exe update                                  (online)");
    println!("  aether.exe update --offline sentinel-pack.zip      (offline, from USB)");
    println!("  aether.exe gui                    web dashboard: http://127.0.0.1:8765");
    println!("  aether.exe smart-scan          full health check + protection score");
    println!("  aether.exe pwcheck <password>  breach check (Have I Been Pwned)");
    println!("  aether.exe vault init|add|list       encrypted password vault (2FA)");
    println!("  aether.exe pwgen [len]               strong password generator");
    println!("  aether.exe urlscan <url>             anti-phishing URL analysis");
    println!("  aether.exe kids on|off               parental DNS profile");
    println!("  aether.exe usb-guard           always-on USB media scanning");
    println!("  aether.exe netwatch            MITM / ARP-spoof monitoring");
    println!("  --- kernel driver (admin cmd) ---");
    println!("  aether.exe driver install        install sentinel.sys");
    println!("  aether.exe driver start          load the driver");
    println!("  aether.exe driver --quarantine   verdict agent (keep running)");
    println!("  aether.exe driver status         kernel counters");
    println!("  aether.exe vt <файл|sha256>      проверка в VirusTotal (+MalwareBazaar)");
    println!("  aether.exe vt-scan <путь>        локальный скан + облачная проверка");
    println!("  --- new in 0.4.0 ---");
    println!("  aether.exe gui                   web dashboard (8765)");
    println!("  aether.exe exclude|history|startup|proc-scan|net-mon|schedule|mail-scan");
    pause();
}
