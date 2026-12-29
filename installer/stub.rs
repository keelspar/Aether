//! Aether installer stub (Windows, zero dependencies).
//!
//! Embeds aether.exe at compile time (include_bytes!), extracts it to
//! %ProgramFiles%\Aether when elevated (falling back to
//! %LOCALAPPDATA%\Aether for a per-user install without services),
//! registers the AetherSensor kernel service and the AetherService
//! userspace service through the real SCM Win32 API, writes autostart +
//! shortcuts, and launches the tray app detached from this console.
//!
//! If not elevated, it re-launches itself through UAC (PowerShell
//! Start-Process -Verb RunAs). If the user declines, it proceeds with a
//! per-user install and says so instead of failing silently.

use std::env;
use std::ffi::c_void;
use std::fs;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

const PAYLOAD_EXE: &[u8] = include_bytes!("/home/user/sentinel-av/dist/aether.exe");
const PAYLOAD_SYS: &[u8] = include_bytes!("/home/user/sentinel-av/driver/build/sentinel.sys");
const PAYLOAD_ICO: &[u8] = include_bytes!("/home/user/sentinel-av/assets/aether.ico");
const NOTES: &str = include_str!("INSTALL_NOTES.txt");

// ---------------- minimal Win32 FFI (advapi32/kernel32) ----------------

type HANDLE = *mut c_void;
type LPCWSTR = *const u16;

#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(machine_name: LPCWSTR, database_name: LPCWSTR, desired_access: u32) -> HANDLE;
    fn CreateServiceW(
        scm: HANDLE, service_name: LPCWSTR, display_name: LPCWSTR, desired_access: u32,
        service_type: u32, start_type: u32, error_control: u32, binary_path: LPCWSTR,
        load_order_group: LPCWSTR, tag_id: *mut u32, dependencies: LPCWSTR,
        service_start_name: LPCWSTR, password: LPCWSTR,
    ) -> HANDLE;
    fn OpenServiceW(scm: HANDLE, service_name: LPCWSTR, desired_access: u32) -> HANDLE;
    fn ChangeServiceConfigW(
        service: HANDLE, service_type: u32, start_type: u32, error_control: u32,
        binary_path: LPCWSTR, load_order_group: LPCWSTR, tag_id: *mut u32,
        dependencies: LPCWSTR, service_start_name: LPCWSTR, password: LPCWSTR,
        display_name: LPCWSTR,
    ) -> i32;
    fn StartServiceW(service: HANDLE, num_args: u32, arg_ptrs: *const LPCWSTR) -> i32;
    fn CloseServiceHandle(handle: HANDLE) -> i32;
    fn OpenProcessToken(process: HANDLE, desired_access: u32, token: *mut HANDLE) -> i32;
    fn GetTokenInformation(
        token: HANDLE, info_class: i32, info: *mut c_void, info_len: u32,
        return_len: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> HANDLE;
    fn GetLastError() -> u32;
}

const SC_MANAGER_ALL_ACCESS: u32 = 0xF003F;
const SERVICE_ALL_ACCESS: u32 = 0xF01FF;
const SERVICE_KERNEL_DRIVER: u32 = 0x0001;
const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0010;
const SERVICE_AUTO_START: u32 = 0x0002;
const SERVICE_ERROR_NORMAL: u32 = 1;
const ERROR_SERVICE_EXISTS: u32 = 1073;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION_CLASS: i32 = 20; // TokenElevation

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> u32 {
    unsafe { GetLastError() }
}

fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut needed: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            &mut elevated as *mut u32 as *mut c_void,
            4,
            &mut needed,
        );
        CloseServiceHandle(token);
        ok != 0 && elevated != 0
    }
}

/// Create (or update, if it already exists) an auto-start service and try
/// to start it. Ok(true) = newly created, Ok(false) = existing one updated.
fn install_or_update_service(
    name: &str,
    display: &str,
    service_type: u32,
    bin_path: &str,
) -> Result<bool, String> {
    unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ALL_ACCESS,
        );
        if scm.is_null() {
            return Err(format!("OpenSCManager: ошибка Windows {}", last_error()));
        }
        let n = wide(name);
        let d = wide(display);
        let b = wide(bin_path);
        let h = CreateServiceW(
            scm,
            n.as_ptr(),
            d.as_ptr(),
            SERVICE_ALL_ACCESS,
            service_type,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            b.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        let mut created = true;
        let svc: HANDLE = if h.is_null() {
            let err = last_error();
            if err == ERROR_SERVICE_EXISTS {
                created = false;
                let existing = OpenServiceW(scm, n.as_ptr(), SERVICE_ALL_ACCESS);
                if existing.is_null() {
                    let e = last_error();
                    CloseServiceHandle(scm);
                    return Err(format!("OpenService {}: ошибка Windows {}", name, e));
                }
                if ChangeServiceConfigW(
                    existing,
                    service_type,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    b.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    d.as_ptr(),
                ) == 0
                {
                    let e = last_error();
                    CloseServiceHandle(existing);
                    CloseServiceHandle(scm);
                    return Err(format!(
                        "ChangeServiceConfig {}: ошибка Windows {}",
                        name, e
                    ));
                }
                existing
            } else {
                CloseServiceHandle(scm);
                return Err(format!("CreateService {}: ошибка Windows {}", name, err));
            }
        } else {
            h
        };
        // Best effort start; for the unsigned kernel driver this is
        // expected to fail on stock Windows (see guidance below).
        let _ = StartServiceW(svc, 0, std::ptr::null());
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        Ok(created)
    }
}

/// Re-launch this installer elevated via UAC. Returns true only if the
/// elevated copy ran and exited with code 0.
fn relaunch_elevated() -> bool {
    let exe = match env::current_exe() {
        Ok(e) => e,
        Err(_) => return false,
    };
    let ps = format!(
        "try {{ $p = Start-Process -FilePath {} -ArgumentList '--elevated' -Verb RunAs -Wait -PassThru; exit $p.ExitCode }} catch {{ exit 1 }}",
        ps_quote(&exe)
    );
    match Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps])
        .output()
    {
        Ok(o) => o.status.success(),
        Err(_) => false,
    }
}

/// Launch `aether.exe --tray` detached from this console (so closing the
/// installer window cannot kill the tray app) and verify it stays alive.
fn spawn_tray(exe: &Path) -> bool {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    match Command::new(exe)
        .arg("--tray")
        .creation_flags(DETACHED_PROCESS)
        .spawn()
    {
        Ok(mut child) => {
            thread::sleep(Duration::from_millis(900));
            match child.try_wait() {
                Ok(None) => true,
                Ok(Some(st)) => {
                    println!(
                        "[!] Aether --tray завершился сразу (код {}). Запустите из cmd: \"{}\" --tray — и посмотрите ошибку.",
                        st,
                        exe.display()
                    );
                    false
                }
                Err(e) => {
                    println!("[!] Не удалось проверить запуск Aether: {}", e);
                    false
                }
            }
        }
        Err(e) => {
            println!("[!] Не удалось запустить Aether: {}", e);
            false
        }
    }
}

// ---------------- install steps ----------------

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
    // Verify the payload actually landed intact (some antivirus products
    // delete unsigned AV-like binaries right after extraction).
    match fs::metadata(&exe) {
        Ok(m) if m.len() as usize == PAYLOAD_EXE.len() => {}
        Ok(m) => {
            return Err(format!(
                "aether.exe повреждён после записи ({} из {} байт) — вероятно, антивирус вмешался",
                m.len(),
                PAYLOAD_EXE.len()
            ))
        }
        Err(e) => {
            return Err(format!(
                "aether.exe пропал после записи ({}) — антивирус мог удалить файл",
                e
            ))
        }
    }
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
    let ico_location = format!("{},0", dir.join("aether.ico").display());
    let ico_quoted = format!("'{}'", ico_location.replace('\'', "''"));
    let ps = format!(
        "$w=New-Object -ComObject WScript.Shell; $s=$w.CreateShortcut({}); $s.TargetPath={}; $s.WorkingDirectory={}; $s.IconLocation={}; $s.Save()",
        ps_quote(lnk),
        ps_quote(exe),
        ps_quote(dir),
        ico_quoted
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
    println!(" Aether 0.12.1 - Installer");
    println!("==========================================\n");

    let args: Vec<String> = env::args().collect();
    let elevated_flag = args.iter().any(|a| a == "--elevated");
    let no_elevate = env::var_os("AETHER_NO_ELEVATE").is_some();

    if !elevated_flag && !no_elevate && !is_elevated() {
        println!("Для установки в Program Files и регистрации служб Windows нужен администратор.");
        println!("Сейчас появится запрос UAC — нажмите «Да».\n");
        if relaunch_elevated() {
            println!("[OK] Установка от администратора завершена.");
            return;
        }
        println!("[!] Повышение прав не выполнено — устанавливаю для текущего пользователя (без служб Windows).\n");
    }

    let admin = is_elevated();
    let dir = if admin {
        env_path("PROGRAMFILES")
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
            .join("Aether")
    } else {
        env_path("LOCALAPPDATA")
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Aether")
    };

    // Stop a running Aether first, otherwise aether.exe is locked and the
    // overwrite below would fail.
    match Command::new("taskkill")
        .args(["/IM", "aether.exe", "/F"])
        .output()
    {
        Ok(o) if o.status.success() => {
            println!("[*] Остановлен запущенный Aether.");
            thread::sleep(Duration::from_millis(300));
        }
        _ => {}
    }

    let exe = match try_install(&dir) {
        Ok(e) => e,
        Err(err) => {
            println!("[X] Установка не удалась: {}", err);
            println!(
                "Подсказка: добавьте папку {} в исключения вашего антивируса и запустите Setup снова.",
                dir.display()
            );
            pause();
            return;
        }
    };
    println!("[OK] Установлено: {}", exe.display());

    // Autostart in tray for the current user (HKCU works with/without admin).
    let reg_val = format!("\"{}\" --tray", exe.display());
    match Command::new("reg")
        .args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "Aether",
            "/t",
            "REG_SZ",
            "/d",
            &reg_val,
            "/f",
        ])
        .output()
    {
        Ok(o) if o.status.success() => println!("[OK] Автозапуск в трее включён."),
        _ => println!("[!] Автозапуск не включился: запустите Aether, затем Настройки → «Автозапуск в трее»."),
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

    // Deep system registration through the SCM API (admin only).
    //
    // NOTE: this build's driver is unsigned, so stock Windows (Secure
    // Boot / HVCI) refuses to load it. The kernel service entry is still
    // created with auto-start, so after `bcdedit /set testsigning on` +
    // reboot — or with an EV-signed .sys — the sensor loads at boot
    // automatically. We never silently weaken signature enforcement.
    if admin {
        let sys_path = dir.join("sentinel.sys");
        let sys_bin = format!("\"{}\"", sys_path.display());
        match install_or_update_service(
            "AetherSensor",
            "Aether Kernel Sensor",
            SERVICE_KERNEL_DRIVER,
            &sys_bin,
        ) {
            Ok(created) => {
                println!(
                    "[OK] Ядро: служба AetherSensor {} (auto-start).",
                    if created { "зарегистрирована" } else { "обновлена" }
                );
                println!("     Этот .sys не подписан: обычный Windows его не загрузит.");
                println!("     Для разработки: bcdedit /set testsigning on (нужна перезагрузка).");
                println!("     Для продакшна: EV-подписанный sentinel.sys.");
            }
            Err(e) => println!("[!] Служба AetherSensor: {}", e),
        }
        let svc_bin = format!("\"{}\" --service-run", exe.display());
        match install_or_update_service(
            "AetherService",
            "Aether Protection Service",
            SERVICE_WIN32_OWN_PROCESS,
            &svc_bin,
        ) {
            Ok(created) => println!(
                "[OK] Служба защиты AetherService {} (auto-start).",
                if created { "установлена" } else { "обновлена" }
            ),
            Err(e) => println!("[!] Служба AetherService: {}", e),
        }
    } else {
        println!("[!] Службы Windows не зарегистрированы (нужны права администратора).");
        println!("    Трей, окно и автозапуск работают и без них. Чтобы поставить службы — запустите Setup ещё раз и разрешите UAC.");
    }

    // Launch the tray app now (detached from this console!) and verify.
    if spawn_tray(&exe) {
        println!("[OK] Aether запущен в трее: значок у часов (нажмите ^, чтобы увидеть все значки).");
    }

    println!("\nГотово. Как пользоваться:");
    println!("  Пуск → Aether                    нативное окно Aether + трей");
    println!("  Значок в трее                   двойной клик — окно, правый клик — меню");
    println!("  {} gui          ВЕБ-консоль (опционально): http://127.0.0.1:8765", exe.display());
    println!("  {} scan <путь>                  проверка из командной строки", exe.display());
    println!("\nПервый запуск (cmd в папке установки):");
    println!("  aether.exe init");
    println!("  aether.exe update");
    pause();
}
