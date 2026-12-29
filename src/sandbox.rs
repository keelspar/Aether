//! Behavioral detonation sandbox (userspace): copies the target into an
//! isolated temp directory, executes it with a timeout/interpreter by
//! extension, and watches side effects — dropped/modified files,
//! spawned child processes (shells!), and new outbound TCP endpoints.
//! Dropped files are then scanned with the full engine.
//! Limitation: no kernel/network isolation — run only in a VM/lab.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct SandboxReport {
    pub file: String,
    pub seconds_run: u64,
    pub exit_code: Option<i32>,
    pub new_files: Vec<String>,
    pub modified_files: Vec<String>,
    pub spawned: Vec<String>,
    pub tcp_remotes: Vec<String>,
    pub scan_hits: Vec<String>,
    pub score: u32,
    pub verdict: String,
    pub notes: Vec<String>,
}

/* ---------- process snapshot ---------- */

type ProcSnap = Vec<(u32, u32, String)>; // pid, ppid, name

fn proc_snapshot() -> ProcSnap {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(rd) = fs::read_dir("/proc") {
            for e in rd.flatten() {
                let pid: u32 = match e.file_name().to_string_lossy().parse() {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                let stat = match fs::read_to_string(format!("/proc/{}/stat", pid)) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let after = match stat.rfind(')') {
                    Some(i) => &stat[i + 1..],
                    None => continue,
                };
                let mut it = after.split_whitespace();
                let _state = it.next();
                let ppid: u32 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                let name = fs::read_to_string(format!("/proc/{}/comm", pid))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                out.push((pid, ppid, name));
            }
        }
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        struct Entry {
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
            fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> usize;
            fn Process32FirstW(snap: usize, e: *mut Entry) -> i32;
            fn Process32NextW(snap: usize, e: *mut Entry) -> i32;
            fn CloseHandle(h: usize) -> i32;
        }
        unsafe {
            let snap = CreateToolhelp32Snapshot(0x2, 0);
            if snap != usize::MAX && snap != 0 {
                let mut e = Entry {
                    dw_size: std::mem::size_of::<Entry>() as u32,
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
                let mut ok = Process32FirstW(snap, &mut e) != 0;
                while ok {
                    let end = e.sz_exe_file.iter().position(|&c| c == 0).unwrap_or(260);
                    let name = String::from_utf16_lossy(&e.sz_exe_file[..end]);
                    out.push((e.th32_process_id, e.th32_parent_process_id, name));
                    ok = Process32NextW(snap, &mut e) != 0;
                }
                CloseHandle(snap);
            }
        }
    }
    out
}

fn descendants_of(snap: &ProcSnap, root: u32) -> HashSet<u32> {
    let mut set: HashSet<u32> = HashSet::new();
    set.insert(root);
    loop {
        let mut grew = false;
        for &(pid, ppid, _) in snap {
            if set.contains(&ppid) && !set.contains(&pid) {
                set.insert(pid);
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    set.remove(&root);
    set
}

fn kill_tree(root: u32, snap: &ProcSnap) {
    let mut targets: Vec<u32> = descendants_of(snap, root).into_iter().collect();
    targets.push(root);
    #[cfg(windows)]
    {
        for pid in targets.iter().rev() {
            let _ = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(not(windows))]
    {
        for pid in targets.iter().rev() {
            let _ = Command::new("kill")
                .args(["-9", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/* ---------- tcp snapshot ---------- */

fn tcp_remotes() -> HashSet<String> {
    let mut out = HashSet::new();
    #[cfg(target_os = "linux")]
    {
        for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
            if let Ok(text) = fs::read_to_string(f) {
                for (i, line) in text.lines().enumerate() {
                    if i == 0 {
                        continue;
                    }
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 4 && (cols[3] == "01" || cols[3] == "02") {
                        out.insert(cols[2].to_string());
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(o) = Command::new("netstat")
            .args(["-ano", "-p", "tcp"])
            .output()
        {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let t = line.trim();
                if t.contains("ESTABLISHED") || t.contains("SYN_SENT") {
                    let cols: Vec<&str> = t.split_whitespace().collect();
                    if cols.len() >= 3 {
                        out.insert(cols[2].to_string());
                    }
                }
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    let _ = &out;
    out
}

/* ---------- file tree snapshot ---------- */

fn tree_snapshot(root: &Path) -> HashMap<PathBuf, (u64, i64)> {
    let mut out = HashMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Ok(md) = e.metadata() {
                    let mt = md
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    out.insert(p, (md.len(), mt));
                }
            }
        }
    }
    out
}

fn spawn_target(copy_path: &Path, workdir: &Path) -> Result<Child, String> {
    let ext = copy_path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let mut cmd: Option<Command> = None;
    #[cfg(windows)]
    {
        let comspec = std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".into());
        cmd = match ext.as_str() {
            "bat" | "cmd" => {
                let mut c = Command::new(&comspec);
                c.args(["/C", &copy_path.display().to_string()]);
                Some(c)
            }
            "ps1" => {
                let mut c = Command::new("powershell");
                c.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", &copy_path.display().to_string()]);
                Some(c)
            }
            "py" => {
                let mut c = Command::new("python");
                c.arg(copy_path.as_os_str());
                Some(c)
            }
            "vbs" | "js" | "jse" | "wsf" => {
                let mut c = Command::new("cscript");
                c.args(["//Nologo", &copy_path.display().to_string()]);
                Some(c)
            }
            _ => {
                let mut c = Command::new(copy_path.as_os_str());
                let _ = &mut c;
                Some(c)
            }
        };
    }
    #[cfg(not(windows))]
    {
        cmd = match ext.as_str() {
            "py" => {
                let mut c = Command::new("python3");
                c.arg(copy_path.as_os_str());
                Some(c)
            }
            "sh" | "bash" => {
                let mut c = Command::new("sh");
                c.arg(copy_path.as_os_str());
                Some(c)
            }
            "pl" => {
                let mut c = Command::new("perl");
                c.arg(copy_path.as_os_str());
                Some(c)
            }
            "rb" => {
                let mut c = Command::new("ruby");
                c.arg(copy_path.as_os_str());
                Some(c)
            }
            _ => Some(Command::new(copy_path.as_os_str())),
        };
    }
    let mut cmd = cmd.ok_or("unsupported platform".to_string())?;
    let log = workdir.join("__stdout.log");
    let log_err = workdir.join("__stderr.log");
    let so = fs::File::create(&log).map_err(|e| e.to_string())?;
    let se = fs::File::create(&log_err).map_err(|e| e.to_string())?;
    cmd.current_dir(workdir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(so))
        .stderr(Stdio::from(se))
        .env("TEMP", workdir.as_os_str())
        .env("TMP", workdir.as_os_str())
        .env("TMPDIR", workdir.as_os_str());
    cmd.spawn().map_err(|e| format!("spawn: {}", e))
}

const SHELLS: &[&str] = &[
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "mshta",
    "mshta.exe", "wscript", "wscript.exe", "cscript", "cscript.exe", "rundll32",
    "rundll32.exe", "regsvr32", "regsvr32.exe", "sh", "bash", "zsh", "python",
    "python3", "curl", "curl.exe", "wget", "certutil", "certutil.exe", "bitsadmin",
];

const EXEC_EXTS: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "msi", "bat", "cmd", "ps1", "vbs", "js", "jse",
    "wsf", "sh", "elf", "so", "py",
];

pub fn run_sandbox(target: &Path, seconds: u64) -> Result<SandboxReport, String> {
    if !target.is_file() {
        return Err(format!("файл не найден: {}", target.display()));
    }
    let secs = seconds.clamp(3, 60);
    let stamp = crate::timeutil::now_unix();
    let root = std::env::temp_dir().join(format!("sentinel-sandbox-{}-{}", std::process::id(), stamp));
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    let cleanup = |root: &Path| {
        let _ = fs::remove_dir_all(root);
    };
    let fname = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "sample.bin".into());
    let copy_path = root.join(&fname);
    if let Err(e) = fs::copy(target, &copy_path) {
        cleanup(&root);
        return Err(format!("copy: {}", e));
    }
    // Marker to keep the sample from being treated as a "new file".
    let tcp_before = tcp_remotes();
    let tree_before: HashSet<PathBuf> = tree_snapshot(&root).keys().cloned().collect();
    let mut baseline = tree_snapshot(&root);

    let start = Instant::now();
    let mut child = match spawn_target(&copy_path, &root) {
        Ok(c) => c,
        Err(e) => {
            cleanup(&root);
            return Err(e);
        }
    };
    let root_pid = child.id();
    let mut spawned: Vec<String> = Vec::new();
    let mut seen_pids: HashSet<u32> = HashSet::new();
    seen_pids.insert(root_pid);
    let mut exit_code: Option<i32> = None;

    loop {
        let elapsed = start.elapsed().as_secs();
        if elapsed >= secs {
            let snap = proc_snapshot();
            kill_tree(root_pid, &snap);
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                // give stragglers a moment to be observed
                std::thread::sleep(Duration::from_millis(200));
                let snap = proc_snapshot();
                for pid in descendants_of(&snap, root_pid) {
                    if seen_pids.insert(pid) {
                        if let Some((_, _, name)) = snap.iter().find(|(p, _, _)| *p == pid) {
                            spawned.push(name.clone());
                        }
                    }
                }
                break;
            }
            Ok(None) => {}
            Err(_) => break,
        }
        let snap = proc_snapshot();
        for pid in descendants_of(&snap, root_pid) {
            if seen_pids.insert(pid) {
                if let Some((_, _, name)) = snap.iter().find(|(p, _, _)| *p == pid) {
                    spawned.push(name.clone());
                }
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    if exit_code.is_none() {
        if let Ok(Some(st)) = child.try_wait() {
            exit_code = st.code();
        }
    }
    let ran_secs = start.elapsed().as_secs();

    // File diff (excluding our own logs).
    let after = tree_snapshot(&root);
    let mut new_files: Vec<PathBuf> = Vec::new();
    let mut modified_files: Vec<PathBuf> = Vec::new();
    for (p, &(size, mt)) in &after {
        let lf = p.file_name().map(|n| n.to_string_lossy().starts_with("__")).unwrap_or(false);
        if lf {
            continue;
        }
        if !baseline.contains_key(p) && !tree_before.contains(p) {
            new_files.push(p.clone());
        } else if let Some(&(bs, bm)) = baseline.get(p) {
            if bs != size || bm != mt {
                if p != &copy_path {
                    modified_files.push(p.clone());
                }
            }
        }
    }
    // baseline cleanup map no longer needed
    baseline.clear();

    let tcp_after = tcp_remotes();
    let mut tcp_new: Vec<String> = tcp_after.difference(&tcp_before).cloned().collect();
    tcp_new.sort();

    // Scan dropped files.
    let mut scan_hits: Vec<String> = Vec::new();
    let mut score: u32 = 0;
    if let Ok(db) = crate::signatures::SignatureDb::load(&crate::self_protection::db_path()) {
        let opts = crate::scanner::ScanOptions {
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
        let mut to_scan: Vec<PathBuf> = new_files.clone();
        to_scan.extend(modified_files.iter().cloned());
        for f in &to_scan {
            for r in crate::scanner::scan_file(f, &db, &opts) {
                if r.status == crate::scanner::ScanStatus::Infected
                    || r.status == crate::scanner::ScanStatus::Suspicious
                {
                    score += 40;
                    scan_hits.push(format!("{}: {:?}", f.display(), r.status));
                }
            }
            let ext = f.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
            if EXEC_EXTS.contains(&ext.as_str()) {
                score += 12;
            }
        }
    }
    // Spawned shells / LOLBins.
    for name in &spawned {
        let n = name.to_lowercase();
        let n = n.strip_suffix(".exe").unwrap_or(&n);
        if SHELLS.contains(&n) {
            score += 15;
        }
    }
    if !tcp_new.is_empty() {
        score += 10;
    }
    for f in new_files.iter().chain(modified_files.iter()) {
        let s = f.to_string_lossy().to_lowercase();
        if s.contains("startup") || s.contains(".config") || s.contains("cron") || s.contains("autostart") {
            score += 20;
        }
    }

    let verdict = if score >= 55 {
        "dangerous"
    } else if score >= 28 {
        "suspicious"
    } else {
        "clean"
    }
    .to_string();

    let mut notes = vec![
        "Запуск в изолированной временной папке; сеть не блокировалась (firewall-правил нет) — только мониторинг.".to_string(),
    ];
    if exit_code.is_none() && ran_secs >= secs {
        notes.push(format!("процесс не завершился за {}с — принудительно остановлен", secs));
    }

    let report = SandboxReport {
        file: target.display().to_string(),
        seconds_run: ran_secs,
        exit_code,
        new_files: new_files.iter().map(|p| p.display().to_string()).collect(),
        modified_files: modified_files.iter().map(|p| p.display().to_string()).collect(),
        spawned,
        tcp_remotes: tcp_new,
        scan_hits,
        score: score.min(100),
        verdict,
        notes,
    };
    cleanup(&root);
    Ok(report)
}

pub fn run_cli(args: &[String]) -> std::process::ExitCode {
    let mut seconds: u64 = 12;
    let mut path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seconds" => {
                if let Some(v) = args.get(i + 1) {
                    seconds = v.parse().unwrap_or(seconds);
                    i += 1;
                }
            }
            other if !other.starts_with("--") => path = Some(PathBuf::from(other)),
            _ => {}
        }
        i += 1;
    }
    let path = match path {
        Some(p) => p,
        None => {
            eprintln!("Usage: sandbox <файл> [--seconds N]");
            eprintln!("[!] Файл будет ИСПОЛНЕН. Используйте только в изолированной среде/ВМ.");
            return std::process::ExitCode::from(2);
        }
    };
    println!("[!] Детонация {} (макс {}с) в изолированном каталоге…", path.display(), seconds);
    match run_sandbox(&path, seconds) {
        Ok(rep) => {
            println!("Вердикт: {} (оценка {}/100), код выхода: {:?}", rep.verdict, rep.score, rep.exit_code);
            if !rep.new_files.is_empty() {
                println!("Новых файлов: {}", rep.new_files.len());
                for f in &rep.new_files {
                    println!("  + {}", f);
                }
            }
            if !rep.modified_files.is_empty() {
                println!("Изменено файлов: {}", rep.modified_files.len());
            }
            if !rep.spawned.is_empty() {
                println!("Дочерние процессы: {}", rep.spawned.join(", "));
            }
            if !rep.tcp_remotes.is_empty() {
                println!("Новые TCP-адреса: {}", rep.tcp_remotes.join(", "));
            }
            for h in &rep.scan_hits {
                println!("  [scan] {}", h);
            }
            for n in &rep.notes {
                println!("  · {}", n);
            }
            if rep.verdict == "dangerous" {
                crate::history::record("sandbox", &rep.file, &format!("dangerous behavior score {}", rep.score), "alert");
                std::process::ExitCode::from(1)
            } else {
                std::process::ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("[X] {}", e);
            std::process::ExitCode::FAILURE
        }
    }
}
