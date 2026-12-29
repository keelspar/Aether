//! Kernel driver agent + management CLI.
//!
//! Windows: talks to the SentinelAV device (`\\.\SentinelAV`, sentinel.sys)
//! via DeviceIoControl. The driver forwards file-exec / file-write /
//! process / registry events; this agent scans the target with the engine
//! and answers with a verdict (allow / block / quarantine).
//!
//! Linux: talks to the sentinel LKM (driver/linux) over NETLINK unit 31
//! with a small text protocol: kernel sends `SAEV ...`, agent replies
//! `SAVD id=<n> verdict=<allow|block|quarantine>` and pushes IP blocklists
//! as `SAIP <dotted-quad> ...`.
//!
//! Management (Windows): install/start/stop/remove via sc.exe, status via
//! driver stats, push-ips also mirrors rules into Windows Firewall (netsh)
//! so blocking works even if the WFP layer GUIDs ever mismatch.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::scanner::{scan_file, ScanOptions, ScanStatus};
use crate::signatures::SignatureDb;

const SA_ALLOW: u32 = 1;
const SA_BLOCK: u32 = 2;
const SA_QUARANTINE: u32 = 3;

const EVT_FILE_EXEC: u32 = 1;
const EVT_FILE_WRITE: u32 = 2;
const EVT_PROCESS: u32 = 3;
const EVT_REGISTRY: u32 = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Judge {
    Allow,
    Block,
    Quarantine,
    Unknown, // file could not be examined (mid-write, sharing violation...)
}

fn judge_path(db: &SignatureDb, path: &Path, quarantine: bool) -> Judge {
    if !path.exists() {
        return Judge::Unknown;
    }
    let opts = ScanOptions {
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
    let results = scan_file(path, db, &opts);
    let mut saw_any = false;
    for r in &results {
        saw_any = true;
        match r.status {
            ScanStatus::Infected => {
                return if quarantine {
                    Judge::Quarantine
                } else {
                    Judge::Block
                }
            }
            ScanStatus::Suspicious => {
                // For exec/process events a strong heuristic hit blocks.
                // scan_file already applied engine thresholds.
                return Judge::Block;
            }
            _ => {}
        }
    }
    if saw_any {
        Judge::Allow
    } else {
        Judge::Unknown
    }
}

fn pid_image_path(pid: u32) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        win::process_image_path(pid)
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{}/exe", pid)).ok()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

/// Judge a file, falling back to the requesting process image when the
/// file itself cannot be examined yet (e.g. still being written).
fn judge_with_fallback(
    db: &SignatureDb,
    path: &Path,
    pid: u32,
    quarantine: bool,
) -> Judge {
    let j = judge_path(db, path, quarantine);
    if j != Judge::Unknown {
        return j;
    }
    if let Some(img) = pid_image_path(pid) {
        let j2 = judge_path(db, &img, quarantine);
        if j2 != Judge::Unknown {
            return j2;
        }
    }
    Judge::Allow
}

fn verdict_name(j: Judge) -> &'static str {
    match j {
        Judge::Allow | Judge::Unknown => "allow",
        Judge::Block => "block",
        Judge::Quarantine => "quarantine",
    }
}

fn load_db() -> Result<SignatureDb, String> {
    let path = crate::self_protection::db_path();
    SignatureDb::load(&path).map_err(|e| format!("{}: {}", path.display(), e))
}

fn parse_ip_list(text: &str) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tok = line.split_whitespace().next().unwrap_or("");
        if let Some(v) = parse_ipv4(tok) {
            out.push((tok.to_string(), v));
        }
    }
    out
}

fn parse_ipv4(s: &str) -> Option<u32> {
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

/* ================================================================== */
/* Windows agent                                                       */
/* ================================================================== */

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::path::PathBuf;

    pub type Handle = *mut c_void;
    pub const INVALID: isize = -1;

    pub const SA_CTL_BASE: u32 = 0x22 << 16;
    pub const fn ctl(access: u32, func: u32) -> u32 {
        SA_CTL_BASE | (access << 14) | (func << 2)
    }
    pub const IOCTL_GET_EVENT: u32 = ctl(0, 0x801);
    pub const IOCTL_VERDICT: u32 = ctl(2, 0x802);
    pub const IOCTL_SET_IPS: u32 = ctl(2, 0x803);
    pub const IOCTL_GET_STATS: u32 = ctl(0, 0x804);
    pub const IOCTL_SET_POLICY: u32 = ctl(2, 0x805);
    pub const IOCTL_HELLO: u32 = ctl(2, 0x806);

    #[repr(C)]
    pub struct SaEvent {
        pub id: u32,
        pub typ: u32,
        pub pid: u32,
        pub parent_pid: u32,
        pub flags: u32,
        pub path: [u16; 512],
        pub extra: [u16; 256],
    }

    impl SaEvent {
        pub fn zeroed() -> Self {
            SaEvent {
                id: 0,
                typ: 0,
                pid: 0,
                parent_pid: 0,
                flags: 0,
                path: [0; 512],
                extra: [0; 256],
            }
        }
        pub fn path_string(&self) -> String {
            wide_to_string(&self.path)
        }
        pub fn extra_string(&self) -> String {
            wide_to_string(&self.extra)
        }
    }

    #[repr(C)]
    struct SaVerdict {
        id: u32,
        action: u32,
    }

    #[repr(C)]
    struct SaHello {
        pid: u32,
    }

    #[repr(C)]
    pub struct SaStats {
        pub events: u64,
        pub allowed: u64,
        pub blocked: u64,
        pub timeouts: u64,
        pub dropped: u64,
        pub agent_connected: u32,
        pub wfp_filters: u32,
        pub policy_flags: u32,
        pub timeout_ms: u32,
    }

    extern "system" {
        fn CreateFileA(
            name: *const u8,
            access: u32,
            share: u32,
            sec: *mut c_void,
            disposition: u32,
            flags: u32,
            template: *mut c_void,
        ) -> Handle;
        fn DeviceIoControl(
            dev: Handle,
            code: u32,
            inp: *mut c_void,
            in_size: u32,
            outp: *mut c_void,
            out_size: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h: Handle) -> i32;
        fn GetLastError() -> u32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn QueryFullProcessImageNameW(
            h: Handle,
            flags: u32,
            buf: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn QueryDosDeviceW(name: *const u16, buf: *mut u16, size: u32) -> u32;
    }

    pub fn wide_to_string(w: &[u16]) -> String {
        let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
        String::from_utf16_lossy(&w[..end])
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn open_device() -> Option<Handle> {
        let name = b"\\\\.\\SentinelAV\0";
        let h = unsafe {
            CreateFileA(
                name.as_ptr(),
                0xC0000000, // GENERIC_READ | GENERIC_WRITE
                0,
                std::ptr::null_mut(),
                3, // OPEN_EXISTING
                0,
                std::ptr::null_mut(),
            )
        };
        if h as isize == INVALID {
            None
        } else {
            Some(h)
        }
    }

    pub fn close_device(h: Handle) {
        unsafe {
            CloseHandle(h);
        }
    }

    pub fn last_error() -> u32 {
        unsafe { GetLastError() }
    }

    pub fn ioctl(
        h: Handle,
        code: u32,
        inp: *mut c_void,
        in_size: u32,
        outp: *mut c_void,
        out_size: u32,
    ) -> bool {
        let mut ret: u32 = 0;
        unsafe {
            DeviceIoControl(
                h,
                code,
                inp,
                in_size,
                outp,
                out_size,
                &mut ret,
                std::ptr::null_mut(),
            ) != 0
        }
    }

    pub fn get_event(h: Handle, ev: &mut SaEvent) -> bool {
        ioctl(
            h,
            IOCTL_GET_EVENT,
            std::ptr::null_mut(),
            0,
            ev as *mut SaEvent as *mut c_void,
            std::mem::size_of::<SaEvent>() as u32,
        )
    }

    pub fn send_verdict(h: Handle, id: u32, action: u32) -> bool {
        let mut v = SaVerdict { id, action };
        ioctl(
            h,
            IOCTL_VERDICT,
            &mut v as *mut SaVerdict as *mut c_void,
            std::mem::size_of::<SaVerdict>() as u32,
            std::ptr::null_mut(),
            0,
        )
    }

    pub fn hello(h: Handle, pid: u32) -> bool {
        let mut v = SaHello { pid };
        ioctl(
            h,
            IOCTL_HELLO,
            &mut v as *mut SaHello as *mut c_void,
            std::mem::size_of::<SaHello>() as u32,
            std::ptr::null_mut(),
            0,
        )
    }

    pub fn get_stats(h: Handle) -> Option<SaStats> {
        let mut s = SaStats {
            events: 0,
            allowed: 0,
            blocked: 0,
            timeouts: 0,
            dropped: 0,
            agent_connected: 0,
            wfp_filters: 0,
            policy_flags: 0,
            timeout_ms: 0,
        };
        if ioctl(
            h,
            IOCTL_GET_STATS,
            std::ptr::null_mut(),
            0,
            &mut s as *mut SaStats as *mut c_void,
            std::mem::size_of::<SaStats>() as u32,
        ) {
            Some(s)
        } else {
            None
        }
    }

    pub fn set_ips(h: Handle, ips: &[u32]) -> bool {
        ioctl(
            h,
            IOCTL_SET_IPS,
            ips.as_ptr() as *mut c_void,
            (ips.len() * 4) as u32,
            std::ptr::null_mut(),
            0,
        )
    }

    pub fn process_image_path(pid: u32) -> Option<PathBuf> {
        let h = unsafe { OpenProcess(0x1000, 0, pid) }; // PROCESS_QUERY_LIMITED_INFORMATION
        if h.is_null() || h as isize == INVALID {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut size: u32 = 1024;
        let ok = unsafe {
            QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size) != 0
        };
        unsafe {
            CloseHandle(h);
        }
        if ok {
            Some(PathBuf::from(wide_to_string(&buf[..size as usize])))
        } else {
            None
        }
    }

    /// Map NT device paths (\Device\HarddiskVolumeN\...) to DOS paths.
    pub fn nt_to_dos(nt: &str) -> String {
        let mut map: Vec<(String, String)> = Vec::new();
        for letter in b'A'..=b'Z' {
            let name = format!("{}:", letter as char);
            let wname = to_wide(&name);
            let mut buf = vec![0u16; 512];
            let n = unsafe {
                QueryDosDeviceW(wname.as_ptr(), buf.as_mut_ptr(), 512)
            };
            if n > 0 {
                let target = wide_to_string(&buf[..n as usize]);
                // Multi-string: first entry is the main target.
                let target = target.split('\0').next().unwrap_or("").to_string();
                map.push((target, format!("{}\\", name)));
            }
        }
        let lower = nt.to_lowercase();
        for (dev, dos) in &map {
            let dev_lower = dev.to_lowercase();
            if lower.starts_with(&dev_lower) {
                let rest = &nt[dev.len()..];
                return format!("{}{}", dos.trim_end_matches('\\'), rest);
            }
        }
        nt.to_string()
    }
}

#[cfg(windows)]
fn run_agent_windows(quarantine: bool) -> ExitCode {
    use win::*;
    let h = match win::open_device() {
        Some(h) => h,
        None => {
            eprintln!(
                "[driver] cannot open \\\\.\\SentinelAV (err {}). \
                 Is sentinel.sys loaded? Try: aether.exe driver install && aether.exe driver start",
                win::last_error()
            );
            return ExitCode::from(1);
        }
    };
    let _ = win::hello(h, std::process::id());
    let db = match load_db() {
        Ok(db) => db,
        Err(e) => {
            eprintln!("[driver] signature database load failed: {}", e);
            win::close_device(h);
            return ExitCode::from(1);
        }
    };
    println!(
        "[driver] agent connected (pid {}), waiting for kernel events...",
        std::process::id()
    );
    let mut ev = SaEvent::zeroed();
    loop {
        if !win::get_event(h, &mut ev) {
            let err = win::last_error();
            eprintln!("[driver] GET_EVENT failed (err {}), exiting agent", err);
            break;
        }
        let nt_path = ev.path_string();
        let dos_path = win::nt_to_dos(&nt_path);
        let judge = match ev.typ {
            EVT_FILE_EXEC => judge_path(&db, Path::new(&dos_path), quarantine),
            EVT_FILE_WRITE => {
                judge_with_fallback(&db, Path::new(&dos_path), ev.pid, quarantine)
            }
            EVT_PROCESS => judge_path(&db, Path::new(&dos_path), quarantine),
            EVT_REGISTRY => match pid_image_path(ev.pid) {
                Some(img) => judge_path(&db, &img, quarantine),
                None => Judge::Allow,
            },
            _ => Judge::Allow,
        };
        let action = match judge {
            Judge::Block => SA_BLOCK,
            Judge::Quarantine => SA_QUARANTINE,
            _ => SA_ALLOW,
        };
        if action != SA_ALLOW {
            crate::history::record(
                "driver",
                &dos_path,
                &ev.extra_string(),
                verdict_name(judge),
            );
            println!(
                "[driver] type={} pid={} verdict={} path={} extra={}",
                ev.typ,
                ev.pid,
                verdict_name(judge),
                dos_path,
                ev.extra_string()
            );
            if judge == Judge::Quarantine {
                quarantine_file(Path::new(&dos_path));
            }
        }
        let _ = win::send_verdict(h, ev.id, action);
        ev = SaEvent::zeroed();
    }
    win::close_device(h);
    ExitCode::from(1)
}

fn quarantine_file(path: &Path) {
    let qdir = crate::quarantine::quarantine_dir();
    if let Some(name) = path.file_name() {
        let dest = qdir.join(format!("driver_{}", name.to_string_lossy()));
        if std::fs::copy(path, &dest).is_ok() {
            let _ = std::fs::remove_file(path);
            println!("[driver] quarantined {} -> {}", path.display(), dest.display());
        }
    }
}

/* ================================================================== */
/* Linux netlink agent                                                 */
/* ================================================================== */

#[cfg(target_os = "linux")]
mod netlink {
    use std::ffi::c_void;
    use std::os::unix::io::RawFd;

    pub const SA_NETLINK_UNIT: i32 = 31;

    #[repr(C)]
    struct SockaddrNl {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }

    #[repr(C)]
    struct NlMsgHdr {
        len: u32,
        typ: u16,
        flags: u16,
        seq: u32,
        pid: u32,
    }

    extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> RawFd;
        fn bind(fd: RawFd, addr: *const c_void, len: u32) -> i32;
        fn sendto(fd: RawFd, buf: *const c_void, len: usize, flags: i32,
                  addr: *const c_void, addrlen: u32) -> isize;
        fn recv(fd: RawFd, buf: *mut c_void, len: usize, flags: i32) -> isize;
        fn close(fd: RawFd) -> i32;
        fn getpid() -> i32;
    }

    pub struct NlSocket {
        fd: RawFd,
    }

    impl NlSocket {
        pub fn open() -> Option<NlSocket> {
            let fd = unsafe { socket(16 /* AF_NETLINK */, 3 /* SOCK_RAW */, SA_NETLINK_UNIT) };
            if fd < 0 {
                return None;
            }
            let addr = SockaddrNl {
                nl_family: 16,
                nl_pad: 0,
                nl_pid: unsafe { getpid() } as u32,
                nl_groups: 0,
            };
            let rc = unsafe {
                bind(fd, &addr as *const SockaddrNl as *const c_void,
                     std::mem::size_of::<SockaddrNl>() as u32)
            };
            if rc != 0 {
                unsafe { close(fd) };
                return None;
            }
            Some(NlSocket { fd })
        }

        pub fn send_text(&self, text: &str) -> bool {
            let payload = text.as_bytes();
            let total = std::mem::size_of::<NlMsgHdr>() + payload.len();
            let mut buf = vec![0u8; total];
            let hdr = NlMsgHdr {
                len: total as u32,
                typ: 0,
                flags: 1, // NLM_F_REQUEST
                seq: 1,
                pid: unsafe { getpid() } as u32,
            };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    &hdr as *const NlMsgHdr as *const u8,
                    buf.as_mut_ptr(),
                    std::mem::size_of::<NlMsgHdr>(),
                );
                std::ptr::copy_nonoverlapping(
                    payload.as_ptr(),
                    buf.as_mut_ptr().add(std::mem::size_of::<NlMsgHdr>()),
                    payload.len(),
                );
            }
            let dest = SockaddrNl {
                nl_family: 16,
                nl_pad: 0,
                nl_pid: 0, // kernel
                nl_groups: 0,
            };
            let n = unsafe {
                sendto(self.fd, buf.as_ptr() as *const c_void, total, 0,
                       &dest as *const SockaddrNl as *const c_void,
                       std::mem::size_of::<SockaddrNl>() as u32)
            };
            n == total as isize
        }

        pub fn recv_text(&self) -> Option<String> {
            let mut buf = vec![0u8; 8192];
            let n = unsafe {
                recv(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0)
            };
            if n < std::mem::size_of::<NlMsgHdr>() as isize {
                return None;
            }
            let hdr_len = std::mem::size_of::<NlMsgHdr>();
            let payload = &buf[hdr_len..n as usize];
            // Strip a single trailing NUL if the kernel padded the string.
            let end = payload.iter().position(|&b| b == 0).unwrap_or(payload.len());
            Some(String::from_utf8_lossy(&payload[..end]).to_string())
        }
    }
}

#[cfg(target_os = "linux")]
fn run_agent_linux(quarantine: bool) -> ExitCode {
    let sock = match netlink::NlSocket::open() {
        Some(s) => s,
        None => {
            eprintln!(
                "[driver] cannot create NETLINK unit {} socket (module loaded? permissions?)",
                netlink::SA_NETLINK_UNIT
            );
            return ExitCode::from(1);
        }
    };
    let db = match load_db() {
        Ok(db) => db,
        Err(e) => {
            eprintln!("[driver] signature database load failed: {}", e);
            return ExitCode::from(1);
        }
    };
    println!("[driver] linux agent connected (netlink {}), waiting for module events...", netlink::SA_NETLINK_UNIT);
    loop {
        let msg = match sock.recv_text() {
            Some(m) => m,
            None => {
                eprintln!("[driver] netlink recv failed, exiting");
                break;
            }
        };
        // SAEV id=<n> type=<exec|write|proc|reg> pid=<n> path=<path>
        let mut id: Option<u64> = None;
        let mut pid: u32 = 0;
        let mut path = String::new();
        let mut typ = "";
        for tok in msg.split_whitespace() {
            if let Some(v) = tok.strip_prefix("id=") {
                id = v.parse().ok();
            } else if let Some(v) = tok.strip_prefix("pid=") {
                pid = v.parse().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("type=") {
                typ = v;
            } else if let Some(v) = tok.strip_prefix("path=") {
                path = v.to_string();
            }
        }
        let judge = match typ {
            "write" => judge_with_fallback(&db, Path::new(&path), pid, quarantine),
            "reg" => match pid_image_path(pid) {
                Some(img) => judge_path(&db, &img, quarantine),
                None => Judge::Allow,
            },
            _ => judge_path(&db, Path::new(&path), quarantine),
        };
        if judge == Judge::Quarantine {
            quarantine_file(Path::new(&path));
        }
        if judge == Judge::Block || judge == Judge::Quarantine {
            crate::history::record("driver", &path, typ, verdict_name(judge));
            println!("[driver] type={} pid={} verdict={} path={}", typ, pid, verdict_name(judge), path);
        }
        if let Some(id) = id {
            let reply = format!("SAVD id={} verdict={}", id, verdict_name(judge));
            let _ = sock.send_text(&reply);
        }
        if typ == "proc" && (judge == Judge::Block || judge == Judge::Quarantine) {
            // Non-blocking process event: kill directly (module cannot
            // retro-block an already-running process through the verdict).
            extern "C" {
                fn kill(pid: i32, sig: i32) -> i32;
            }
            unsafe {
                kill(pid as i32, 9);
            }
            println!("[driver] killed malicious pid {}", pid);
        }
    }
    ExitCode::from(1)
}

/* ================================================================== */
/* Management commands                                                 */
/* ================================================================== */

fn run_sc(args: &[&str]) -> ExitCode {
    let out = std::process::Command::new("sc").args(args).output();
    match out {
        Ok(o) => {
            print!("{}", String::from_utf8_lossy(&o.stdout));
            eprint!("{}", String::from_utf8_lossy(&o.stderr));
            if o.status.success() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("[driver] failed to run sc.exe: {}", e);
            ExitCode::from(1)
        }
    }
}

#[cfg(windows)]
fn find_sys_file(explicit: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("sentinel.sys"));
        }
    }
    candidates.push(PathBuf::from("sentinel.sys"));
    candidates.push(PathBuf::from("driver\\build\\sentinel.sys"));
    candidates.into_iter().find(|p| p.exists())
}

fn cmd_install(sys_arg: Option<&str>) -> ExitCode {
    #[cfg(windows)]
    {
        let sys = match find_sys_file(sys_arg) {
            Some(p) => p,
            None => {
                eprintln!("[driver] sentinel.sys not found (pass its path: driver install <path>)");
                return ExitCode::from(1);
            }
        };
        let bin = format!("\"{}\"", sys.display());
        println!("[driver] installing kernel service from {}", sys.display());
        // NB: sc.exe wants "key=" and value as separate tokens.
        run_sc(&[
            "create", "SentinelAV", "type=", "kernel", "start=", "demand",
            "binPath=", &bin,
        ])
    }
    #[cfg(not(windows))]
    {
        let _ = sys_arg;
        eprintln!("[driver] driver install is Windows-only (sc.exe). On Linux build the module: make -C driver/linux");
        ExitCode::from(2)
    }
}

fn cmd_service(action: &str) -> ExitCode {
    #[cfg(windows)]
    {
        match action {
            "start" => run_sc(&["start", "SentinelAV"]),
            "stop" => run_sc(&["stop", "SentinelAV"]),
            "remove" => run_sc(&["delete", "SentinelAV"]),
            _ => ExitCode::from(2),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = action;
        eprintln!("[driver] service control is Windows-only");
        ExitCode::from(2)
    }
}

fn cmd_status() -> ExitCode {
    #[cfg(windows)]
    {
        match win::open_device() {
            Some(h) => {
                match win::get_stats(h) {
                    Some(s) => {
                        println!("Sentinel AV kernel driver — status");
                        println!("  events:    {}", s.events);
                        println!("  allowed:   {}", s.allowed);
                        println!("  blocked:   {}", s.blocked);
                        println!("  timeouts:  {}", s.timeouts);
                        println!("  dropped:   {}", s.dropped);
                        println!("  agent:     {}", if s.agent_connected != 0 { "connected" } else { "not connected" });
                        println!("  WFP filters: {}", s.wfp_filters);
                        println!("  policy flags: 0x{:x}", s.policy_flags);
                        println!("  verdict timeout: {} ms", s.timeout_ms);
                        win::close_device(h);
                        ExitCode::SUCCESS
                    }
                    None => {
                        eprintln!("[driver] GET_STATS failed (err {})", win::last_error());
                        win::close_device(h);
                        ExitCode::from(1)
                    }
                }
            }
            None => {
                eprintln!("[driver] device not openable (err {}). Driver loaded?", win::last_error());
                ExitCode::from(1)
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        match netlink::NlSocket::open() {
            Some(sock) => {
                let _ = sock.send_text("SAPING");
                println!("[driver] netlink unit {} socket OK; module ping sent (reply appears in agent log)", netlink::SA_NETLINK_UNIT);
                ExitCode::SUCCESS
            }
            None => {
                eprintln!("[driver] cannot open netlink unit {} (module loaded?)", netlink::SA_NETLINK_UNIT);
                ExitCode::from(1)
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        eprintln!("[driver] unsupported platform");
        ExitCode::from(2)
    }
}

fn cmd_push_ips(file: &str) -> ExitCode {
    let text = match std::fs::read_to_string(file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[driver] cannot read {}: {}", file, e);
            return ExitCode::from(1);
        }
    };
    let ips = parse_ip_list(&text);
    if ips.is_empty() {
        eprintln!("[driver] no IPv4 addresses found in {}", file);
        return ExitCode::from(1);
    }
    let values: Vec<u32> = ips.iter().map(|(_, v)| *v).collect();

    #[cfg(windows)]
    {
        // Mirror into Windows Firewall first (works regardless of WFP GUIDs).
        let _ = std::process::Command::new("netsh")
            .args(["advfirewall", "firewall", "delete", "rule", "name=SentinelAV-block-*"])
            .output();
        for (dotted, _) in &ips {
            let rule = format!("SentinelAV-block-{}", dotted);
            let remote = format!("remoteip={}", dotted);
            let _ = std::process::Command::new("netsh")
                .args([
                    "advfirewall", "firewall", "add", "rule",
                    &format!("name={}", rule),
                    "dir=out", "action=block", &remote,
                ])
                .output();
        }
        match win::open_device() {
            Some(h) => {
                let ok = win::set_ips(h, &values);
                win::close_device(h);
                if ok {
                    println!("[driver] pushed {} IPs to kernel WFP + Windows Firewall", values.len());
                    ExitCode::SUCCESS
                } else {
                    eprintln!("[driver] kernel SET_IPS failed (err {}); firewall rules applied", win::last_error());
                    ExitCode::from(1)
                }
            }
            None => {
                eprintln!("[driver] device not openable; applied {} Windows Firewall rules only", values.len());
                ExitCode::SUCCESS
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        match netlink::NlSocket::open() {
            Some(sock) => {
                let joined: Vec<String> = ips.iter().map(|(d, _)| d.clone()).collect();
                let msg = format!("SAIPS {}", joined.join(" "));
                if sock.send_text(&msg) {
                    println!("[driver] pushed {} IPs to kernel module", values.len());
                    ExitCode::SUCCESS
                } else {
                    eprintln!("[driver] netlink send failed");
                    ExitCode::from(1)
                }
            }
            None => {
                eprintln!("[driver] cannot open netlink unit {}", netlink::SA_NETLINK_UNIT);
                ExitCode::from(1)
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = values;
        eprintln!("[driver] unsupported platform");
        ExitCode::from(2)
    }
}

/// Push an IPv4 blocklist (display-order u32s) to the kernel driver:
/// Windows WFP via IOCTL_SET_IPS, Linux netfilter via NETLINK "SAIP ...".
/// Returns false when the driver/agent channel is unavailable.
pub fn push_ips_values(values: &[u32]) -> bool {
    #[cfg(windows)]
    {
        match win::open_device() {
            Some(h) => {
                let ok = win::set_ips(h, values);
                win::close_device(h);
                ok
            }
            None => false,
        }
    }
    #[cfg(target_os = "linux")]
    {
        match netlink::NlSocket::open() {
            Some(sock) => {
                let dotted: Vec<String> = values
                    .iter()
                    .map(|v| {
                        format!(
                            "{}.{}.{}.{}",
                            (v >> 24) & 0xff,
                            (v >> 16) & 0xff,
                            (v >> 8) & 0xff,
                            v & 0xff
                        )
                    })
                    .collect();
                sock.send_text(&format!("SAIP {}", dotted.join(" ")))
            }
            None => false,
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = values;
        false
    }
}

fn print_usage() {
    println!("Sentinel AV kernel driver commands:");
    println!("  aether driver [--quarantine]   Run verdict agent (keep this running)");
    println!("  aether driver install [path]   Install sentinel.sys as a kernel service (Windows)");
    println!("  aether driver start|stop|remove");
    println!("  aether driver status           Driver counters / connectivity");
    println!("  aether driver push-ips <file>  Push IPv4 blocklist (one per line) to WFP/firewall");
}

pub fn run_cli(args: &[String]) -> ExitCode {
    let mut quarantine = false;
    let mut rest: Vec<&str> = Vec::new();
    for a in args {
        match a.as_str() {
            "--quarantine" => quarantine = true,
            s => rest.push(s),
        }
    }
    match rest.first().copied() {
        None | Some("agent") => {
            #[cfg(windows)]
            {
                run_agent_windows(quarantine)
            }
            #[cfg(target_os = "linux")]
            {
                run_agent_linux(quarantine)
            }
            #[cfg(not(any(windows, target_os = "linux")))]
            {
                eprintln!("[driver] unsupported platform");
                ExitCode::from(2)
            }
        }
        Some("install") => cmd_install(rest.get(1).copied()),
        Some("start") => cmd_service("start"),
        Some("stop") => cmd_service("stop"),
        Some("remove") => cmd_service("remove"),
        Some("status") => cmd_status(),
        Some("push-ips") => match rest.get(1) {
            Some(f) => cmd_push_ips(f),
            None => {
                eprintln!("[driver] push-ips needs a file with IPv4 addresses");
                ExitCode::from(2)
            }
        },
        Some("help") | Some("--help") | Some("-h") => {
            print_usage();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("[driver] unknown command: {}", other);
            print_usage();
            ExitCode::from(2)
        }
    }
}
