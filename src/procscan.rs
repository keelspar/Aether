//! Running-process scanner: enumerate processes, scan their main image
//! with the full engine (signatures + heuristics), report pids whose
//! image is infected/suspicious. Unique images are scanned once.

use std::collections::HashMap;
use std::path::Path;

use crate::scanner::{scan_file, ScanOptions, ScanStatus};
use crate::signatures::SignatureDb;

#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub image: String,
    pub parent: String,
    /// Cumulative CPU time in milliseconds (utime+stime / process times).
    pub cpu_ticks: u64,
}

#[derive(Debug, Clone)]
pub struct ProcScanResult {
    pub pid: u32,
    pub name: String,
    pub image: String,
    pub status: String, // clean | suspicious | infected | unknown
    pub detections: Vec<String>,
    pub signature: String, // "подписана (...)" | "без подписи" | "n/a" | ...
    pub cpu_pct: f64,
    pub rwx_regions: usize,
}

/// Count RWX memory regions (potential injection / JIT shellcode).
fn count_rwx_regions(pid: u32) -> usize {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string(format!("/proc/{}/maps", pid)) {
            let mut n = 0;
            for line in text.lines() {
                let mut it = line.split_whitespace();
                let _addr = it.next();
                if let Some(perms) = it.next() {
                    // perms like "rwxp" / "r-xp"
                    if perms.len() >= 3 && perms.starts_with("rwx") {
                        n += 1;
                    }
                }
            }
            return n;
        }
        0
    }
    #[cfg(windows)]
    {
        return win::count_rwx_regions(pid);
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = pid;
        0
    }
}

fn base_no_ext(name: &str) -> String {
    let n = name.to_lowercase();
    n.strip_suffix(".exe").map(|s| s.to_string()).unwrap_or(n)
}

/// Classic intrusion chain: office/browser spawning a shell or LOLBin.
fn chain_suspicious(parent: &str, name: &str) -> bool {
    if parent.is_empty() {
        return false;
    }
    let p = base_no_ext(parent);
    let n = base_no_ext(name);
    let risky_parent = [
        "winword", "excel", "powerpnt", "outlook", "soffice.bin", "soffice", "chrome",
        "firefox", "msedge", "iexplore", "acrord32", "wps", "et", "wpp", "thunderbird",
    ];
    let risky_child = [
        "cmd", "powershell", "pwsh", "mshta", "rundll32", "regsvr32", "wscript",
        "cscript", "bash", "sh", "python", "python3", "perl", "curl", "wget",
        "certutil", "bitsadmin", "conhost",
    ];
    risky_parent.iter().any(|x| p.contains(x)) && risky_child.iter().any(|x| n == *x)
}

fn signature_for(image: &str, status: &str) -> String {
    if image.is_empty() {
        return "n/a".to_string();
    }
    let lower = image.to_lowercase();
    let risky_loc = lower.contains("\\appdata\\")
        || lower.contains("\\temp\\")
        || lower.contains("/tmp/")
        || lower.contains("\\downloads\\")
        || lower.contains("/downloads/");
    if status == "clean" && !risky_loc {
        return "n/a".to_string();
    }
    match crate::signcheck::check(Path::new(image)) {
        Some(s) => s.describe(),
        None => "n/a".to_string(),
    }
}

pub fn list_processes() -> Vec<ProcInfo> {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    lin::collect(&mut out);
    #[cfg(windows)]
    win::collect(&mut out);
    let _ = &out;
    out.sort_by_key(|p| p.pid);
    out
}

pub fn scan_processes(db: &SignatureDb) -> Vec<ProcScanResult> {
    // Two samples ~0.45s apart give per-process CPU% (miner hunting).
    let first = list_processes();
    let t0 = std::time::Instant::now();
    std::thread::sleep(std::time::Duration::from_millis(450));
    let procs = list_processes();
    let elapsed_ms = t0.elapsed().as_secs_f64().max(0.05) * 1000.0;
    let first_ticks: HashMap<u32, u64> = first.iter().map(|p| (p.pid, p.cpu_ticks)).collect();
    let self_img = std::env::current_exe()
        .map(|p| p.display().to_string().to_lowercase())
        .unwrap_or_default();
    let opts = ScanOptions {
            use_yara: true,
            use_clam: true,
            use_script_guard: true,
            use_prompt_guard: true,
            use_neural: true,
        deep: false,
        jobs: None,
        use_heuristics: true,
        scan_archives: false,
        cache: None,
    };
    let mut scanned: HashMap<String, (String, Vec<String>)> = HashMap::new();
    let mut out = Vec::new();
    for p in procs {
        if !self_img.is_empty() && p.image.to_lowercase() == self_img {
            continue;
        }
        let cpu_pct = first_ticks
            .get(&p.pid)
            .map(|&a| (p.cpu_ticks.saturating_sub(a) as f64 / elapsed_ms * 100.0).min(999.0))
            .unwrap_or(0.0);
        let rwx_regions = count_rwx_regions(p.pid);
        if p.image.is_empty() {
            out.push(ProcScanResult {
                pid: p.pid,
                name: p.name,
                image: p.image,
                status: "unknown".to_string(),
                detections: Vec::new(),
                signature: "n/a".to_string(),
                cpu_pct,
                rwx_regions,
            });
            continue;
        }
        let key = p.image.to_lowercase();
        let (status, dets) = scanned.entry(key).or_insert_with(|| {
            let results = scan_file(Path::new(&p.image), db, &opts);
            let mut st = "clean".to_string();
            let mut d: Vec<String> = Vec::new();
            for r in &results {
                match r.status {
                    ScanStatus::Infected => {
                        st = "infected".to_string();
                        d.extend(r.detections.iter().cloned());
                    }
                    ScanStatus::Suspicious if st == "clean" => {
                        st = "suspicious".to_string();
                        d.extend(r.detections.iter().cloned());
                    }
                    _ => {}
                }
            }
            (st, d)
        });
        let mut st = status.clone();
        let mut dt = dets.clone();
        if st == "clean" && chain_suspicious(&p.parent, &p.name) {
            st = "suspicious".to_string();
            dt.push(format!(
                "подозрительная цепочка запуска: {} → {}",
                p.parent, p.name
            ));
        }
        let signature = signature_for(&p.image, &st);
        if rwx_regions >= 1 {
            if st == "clean" {
                st = "suspicious".to_string();
            }
            dt.push(format!(
                "RWX-память: {} регион(ов) (возможная инжекция/JIT)",
                rwx_regions
            ));
        }
        if cpu_pct >= 85.0 && signature.starts_with("без подписи") {
            if st == "clean" {
                st = "suspicious".to_string();
            }
            dt.push(format!(
                "CPU {:.0}% без подписи (признак майнера)",
                cpu_pct
            ));
        }
        out.push(ProcScanResult {
            pid: p.pid,
            name: p.name,
            image: p.image,
            status: st,
            detections: dt,
            signature,
            cpu_pct,
            rwx_regions,
        });
    }
    out
}

/// Full image path for a pid (Windows helper shared with netmon).
#[cfg(windows)]
pub(crate) fn image_for_pid(pid: u32) -> String {
    win::image_for_pid(pid)
}

pub fn kill_process(pid: u32) -> Result<(), String> {
    if pid == std::process::id() {
        return Err("это наш собственный процесс".into());
    }
    #[cfg(target_os = "linux")]
    {
        if pid <= 1 {
            return Err("нельзя завершить системный процесс".into());
        }
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let rc = unsafe { kill(pid as i32, 9) }; // SIGKILL
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("kill({}) failed with {}", pid, rc))
        }
    }
    #[cfg(windows)]
    {
        win::kill(pid)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = pid;
        Err("unsupported platform".into())
    }
}

/* ---------------- Linux ---------------- */

#[cfg(target_os = "linux")]
mod lin {
    use super::*;
    use std::fs;

    fn parent_name(pid: u32) -> String {
        let stat = match fs::read_to_string(format!("/proc/{}/stat", pid)) {
            Ok(s) => s,
            Err(_) => return String::new(),
        };
        let after = match stat.rfind(')') {
            Some(i) => &stat[i + 1..],
            None => return String::new(),
        };
        let mut it = after.split_whitespace();
        let _state = it.next();
        let ppid: u32 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        if ppid == 0 {
            return String::new();
        }
        fs::read_to_string(format!("/proc/{}/comm", ppid))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    }

    pub fn cpu_ms_of(pid: u32) -> u64 {
        // /proc/<pid>/stat fields 14+15 (utime+stime) in CLK_TCK ticks;
        // CLK_TCK is 100 on virtually all Linux platforms -> ticks*10 = ms.
        let stat = match fs::read_to_string(format!("/proc/{}/stat", pid)) {
            Ok(s) => s,
            Err(_) => return 0,
        };
        let after = match stat.rfind(')') {
            Some(i) => &stat[i + 1..],
            None => return 0,
        };
        let toks: Vec<&str> = after.split_whitespace().collect();
        // tokens[0]=state(field3) ... utime=field14 -> idx 11, stime idx 12
        let get = |i: usize| toks.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        (get(11) + get(12)) * 10
    }

    pub fn collect(out: &mut Vec<ProcInfo>) {
        let rd = match fs::read_dir("/proc") {
            Ok(r) => r,
            Err(_) => return,
        };
        for e in rd.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            let pid: u32 = match fname.parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            let base = Path::new("/proc").join(&fname);
            let image = fs::read_link(base.join("exe"))
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let name = fs::read_to_string(base.join("comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| fname.clone());
            let parent = parent_name(pid);
            out.push(ProcInfo {
                pid,
                name,
                image,
                parent,
                cpu_ticks: cpu_ms_of(pid),
            });
        }
    }
}

/* ---------------- Windows ---------------- */

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
        fn Process32FirstW(h: *mut c_void, e: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h: *mut c_void, e: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(h: *mut c_void, flags: u32, buf: *mut u16, size: *mut u32) -> i32;
        fn TerminateProcess(h: *mut c_void, code: u32) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    pub(super) fn is_invalid(h: *mut c_void) -> bool {
        h.is_null() || h as isize == -1
    }

    pub(super) fn wide_to_string(w: &[u16]) -> String {
        let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
        String::from_utf16_lossy(&w[..end])
    }

    /// Full image path for a pid (empty string when inaccessible).
    pub fn cpu_ms_of(pid: u32) -> u64 {
        #[repr(C)]
        struct FileTime {
            lo: u32,
            hi: u32,
        }
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> usize;
            fn CloseHandle(h: usize) -> i32;
            fn GetProcessTimes(h: usize, ct: *mut FileTime, et: *mut FileTime, kt: *mut FileTime, ut: *mut FileTime) -> i32;
        }
        unsafe {
            let h = OpenProcess(0x1000, 0, pid);
            if h == 0 {
                return 0;
            }
            let mut ct = FileTime { lo: 0, hi: 0 };
            let mut et = FileTime { lo: 0, hi: 0 };
            let mut kt = FileTime { lo: 0, hi: 0 };
            let mut ut = FileTime { lo: 0, hi: 0 };
            let et_ptr = &mut et;
            let ok = GetProcessTimes(h, &mut ct, et_ptr as *mut FileTime, &mut kt, &mut ut) != 0;
            CloseHandle(h);
            if !ok {
                return 0;
            }
            let to_ms = |f: &FileTime| (((f.hi as u64) << 32) | f.lo as u64) / 10_000;
            to_ms(&kt) + to_ms(&ut)
        }
    }

    pub fn count_rwx_regions(pid: u32) -> usize {
        #[repr(C)]
        struct Mbi {
            base: usize,
            alloc_base: usize,
            alloc_protect: u32,
            _pad1: u32,
            region_size: usize,
            state: u32,
            protect: u32,
            ty: u32,
            _pad2: u32,
        }
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> usize;
            fn CloseHandle(h: usize) -> i32;
            fn VirtualQueryEx(h: usize, addr: *const u8, buf: *mut Mbi, len: usize) -> usize;
        }
        unsafe {
            let h = OpenProcess(0x0400 | 0x0010, 0, pid);
            if h == 0 {
                return 0;
            }
            let mut count = 0usize;
            let mut addr: usize = 0;
            for _ in 0..20_000 {
                let mut mbi = Mbi {
                    base: 0,
                    alloc_base: 0,
                    alloc_protect: 0,
                    _pad1: 0,
                    region_size: 0,
                    state: 0,
                    protect: 0,
                    ty: 0,
                    _pad2: 0,
                };
                let got = VirtualQueryEx(h, addr as *const u8, &mut mbi, std::mem::size_of::<Mbi>());
                if got == 0 {
                    break;
                }
                if mbi.state == 0x1000 && mbi.protect == 0x40 && mbi.ty == 0x20000 {
                    count += 1;
                }
                let next = mbi.base + mbi.region_size;
                if next <= addr || mbi.region_size == 0 {
                    break;
                }
                addr = next;
            }
            CloseHandle(h);
            count
        }
    }

    pub(crate) fn image_for_pid(pid: u32) -> String {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if is_invalid(h) {
            return String::new();
        }
        let mut buf = vec![0u16; 1024];
        let mut size: u32 = 1024;
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size) != 0 };
        unsafe {
            CloseHandle(h);
        }
        if ok {
            wide_to_string(&buf[..size as usize])
        } else {
            String::new()
        }
    }

    pub fn collect(out: &mut Vec<ProcInfo>) {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if is_invalid(snap) {
            return;
        }
        let mut entry = ProcessEntry32W {
            dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0; 260],
        };
        let mut ok = unsafe { Process32FirstW(snap, &mut entry) != 0 };
        let mut raw: Vec<(u32, String, u32)> = Vec::new();
        while ok {
            raw.push((
                entry.th32_process_id,
                wide_to_string(&entry.sz_exe_file),
                entry.th32_parent_process_id,
            ));
            ok = unsafe { Process32NextW(snap, &mut entry) != 0 };
        }
        let names: std::collections::HashMap<u32, String> =
            raw.iter().map(|(pid, name, _)| (*pid, name.clone())).collect();
        for (pid, name, ppid) in raw {
            let image = image_for_pid(pid);
            let parent = names.get(&ppid).cloned().unwrap_or_default();
            out.push(ProcInfo {
                pid,
                name,
                image,
                parent,
                cpu_ticks: cpu_ms_of(pid),
            });
        }
        unsafe {
            CloseHandle(snap);
        }
    }

    pub fn kill(pid: u32) -> Result<(), String> {
        if pid <= 4 {
            return Err("нельзя завершить системный процесс".into());
        }
        let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if is_invalid(h) {
            return Err(format!("OpenProcess({}) failed", pid));
        }
        let rc = unsafe { TerminateProcess(h, 1) };
        unsafe {
            CloseHandle(h);
        }
        if rc != 0 {
            Ok(())
        } else {
            Err(format!("TerminateProcess({}) failed", pid))
        }
    }
}
