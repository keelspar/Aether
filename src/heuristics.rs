//! Heuristic analysis — detect suspicious files without known signatures.
//! This is the "second line of defence" after exact signature matching:
//! even a brand-new, never-seen malware sample can be flagged by its
//! behaviour-like traits (packing, injection APIs, encoded payloads,
//! anomalous PE structure).
//!
//! The PE analyser parses real PE32/PE32+ headers (sections, entry point,
//! import directory) like production AV engines do — RWX sections, packed
//! sections and dangerous import combinations all add score.

use crate::signatures::contains_subslice;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    Suspicious,
    Infected,
}

#[derive(Debug)]
pub struct HeuristicResult {
    pub score: u32,
    pub reasons: Vec<String>,
    pub verdict: Verdict,
}

/// (substring, score) pairs typical for malware but rare in clean files.
const SUSPICIOUS_STRINGS: &[(&str, u32)] = &[
    ("CreateRemoteThread", 2),    // process injection
    ("VirtualAllocEx", 2),        // process injection
    ("WriteProcessMemory", 2),    // process injection
    ("NtUnmapViewOfSection", 2),  // process hollowing
    ("powershell", 2),            // script-based attacks
    ("-enc ", 1),                 // encoded PowerShell
    ("cmd.exe", 1),               // shell spawning
    ("rundll32", 1),              // proxy execution
    ("reg add", 1),               // persistence via registry
    ("schtasks", 1),              // persistence via scheduler
    ("UPX", 2),                   // popular packer, often used by malware
    ("FSG!", 2),                  // packer marker
    ("http://", 1),               // C2 / payload download
    ("https://", 1),
    (".onion", 2),                // Tor hidden service
    ("wallet.dat", 2),            // crypto-wallet stealer
    ("mimikatz", 3),              // credential dumping tool
    ("sekurlsa", 3),              // mimikatz module
    ("Document_Open", 2),         // VBA auto-exec macro
    ("AutoOpen", 2),              // VBA auto-exec macro
    ("ShellExecute", 2),          // generic execution
    ("DownloadString", 3),        // PowerShell fileless download
    ("FromBase64String", 2),      // decoded payload execution
    ("certutil -urlcache", 3),    // LOLBin download
    ("bitsadmin", 2),             // LOLBin download
    ("mshta", 2),                 // LOLBin script execution
    ("regsvr32", 2),              // LOLBin proxy execution
    ("vssadmin delete", 3),       // ransomware killing shadow copies
    ("lsass.exe", 2),             // credential dumping target
    ("psexec", 2),                // lateral movement
    // --- 2025-2026 additions: fileless / credential-theft / ransomware TTPs ---
    ("Cobalt Strike", 3),         // C2 framework
    ("Meterpreter", 3),           // metasploit post-exploitation
    ("NtCreateThreadEx", 2),      // injection primitive
    ("QueueUserAPC", 2),          // APC injection
    ("SetThreadContext", 2),      // thread hijack
    ("RtlCreateUserThread", 2),   // stealth thread creation
    ("CheckRemoteDebuggerPresent", 2), // anti-debug
    ("SeDebugPrivilege", 2),      // privilege escalation for dumping
    ("AdjustTokenPrivileges", 1), // token manipulation
    ("logonpasswords", 3),        // mimikatz sekurlsa logonpasswords
    ("hashdump", 3),              // credential dumping
    ("pass-the-hash", 3),         // PtH technique
    ("golden ticket", 3),         // Kerberos forgery
    ("GetAsyncKeyState", 2),      // keylogger polling
    ("SetWindowsHookEx", 2),      // hook-based keylogger/injection
    ("your files have been encrypted", 4), // ransomware note
    ("Your files have been encrypted", 4),
    ("decrypt files", 3),         // ransomware note
    ("recoveryenabled", 2),       // bcdedit ransomware trick
    ("shadow copies", 2),         // shadow-copy deletion chatter
    ("CurrentVersion\\Run", 2), // autostart persistence in code
    ("CurrentVersion\\RunOnce", 2),
    ("wmic process call create", 3), // WMI process spawn (lateral movement)
    ("Invoke-Expression", 2),     // PowerShell fileless execution
    ("DownloadFile", 2),          // PowerShell/WinForms downloader
    ("Net.WebClient", 2),         // .NET downloader
    ("Shellcode", 3),             // embedded payload markers
    ("CryptEncrypt", 2),          // crypto API for ransomware/stealer
    ("monero", 2),                // miner / ransom currency chatter
    ("pass-the-key", 2),
];

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn has_long_base64_run(data: &[u8]) -> bool {
    // Look for a run of >= 200 base64-alphabet characters (encoded payload).
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    let mut run = 0usize;
    for &b in data {
        if B64.contains(&b) {
            run += 1;
            if run >= 200 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// PE32 / PE32+ structural analysis (fully bounds-checked: garbage in,
// verdict out — never a panic, because the input is attacker-controlled).
// ---------------------------------------------------------------------------

fn rd_u16(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn rd_u32(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn rd_u64(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o + 8).map(|s| {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

struct PeSection {
    name: String,
    vsize: u32,
    vaddr: u32,
    raw_size: u32,
    raw_ptr: u32,
    chars: u32,
}

struct PeInfo {
    is64: bool,
    entry_rva: u32,
    import_rva: u32,
    sections: Vec<PeSection>,
}

fn parse_pe(data: &[u8]) -> Option<PeInfo> {
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return None;
    }
    let pe_off = rd_u32(data, 0x3C)? as usize;
    match data.get(pe_off..pe_off + 4) {
        Some(s) if s == &b"PE\0\0"[..] => {}
        _ => return None,
    }
    let coff = pe_off + 4;
    let nsec = rd_u16(data, coff + 2)? as usize;
    let opt_size = rd_u16(data, coff + 16)? as usize;
    let opt = coff + 20;
    let magic = rd_u16(data, opt)?;
    let (is64, dd_start) = match magic {
        0x10B => (false, opt + 96),  // PE32
        0x20B => (true, opt + 112),  // PE32+
        _ => return None,
    };
    let entry_rva = rd_u32(data, opt + 16).unwrap_or(0);
    let import_rva = rd_u32(data, dd_start + 8).unwrap_or(0); // directory #1
    let sec_off = opt + opt_size;
    let mut sections = Vec::new();
    for i in 0..nsec {
        let so = sec_off.checked_add(i * 40)?;
        let name_bytes = data.get(so..so + 8)?;
        sections.push(PeSection {
            name: String::from_utf8_lossy(name_bytes)
                .trim_end_matches('\0')
                .to_string(),
            vsize: rd_u32(data, so + 8)?,
            vaddr: rd_u32(data, so + 12)?,
            raw_size: rd_u32(data, so + 16)?,
            raw_ptr: rd_u32(data, so + 20)?,
            chars: rd_u32(data, so + 36)?,
        });
    }
    Some(PeInfo {
        is64,
        entry_rva,
        import_rva,
        sections,
    })
}

fn rva_to_off(sections: &[PeSection], rva: u32) -> Option<usize> {
    for s in sections {
        let span = s.vsize.max(s.raw_size);
        if rva >= s.vaddr && rva < s.vaddr.saturating_add(span) {
            return Some((s.raw_ptr + (rva - s.vaddr)) as usize);
        }
    }
    None
}

fn read_cstr(data: &[u8], off: usize) -> Option<String> {
    if off >= data.len() {
        return None;
    }
    let end = data[off..].iter().position(|&b| b == 0)? + off;
    Some(String::from_utf8_lossy(&data[off..end]).to_string())
}

const MEM_EXECUTE: u32 = 0x2000_0000;
const MEM_WRITE: u32 = 0x8000_0000;

/// Imported functions strongly associated with injection/stealing/evasion.
const SUSPICIOUS_IMPORTS: &[(&str, u32)] = &[
    ("virtualallocex", 3),
    ("writeprocessmemory", 3),
    ("createremotethread", 3),
    ("ntunmapviewofsection", 3),
    ("setwindowshookex", 2),
    ("getasynckeystate", 2),
    ("setthreadcontext", 2),
    ("queueuserapc", 2),
    ("cryptunprotectdata", 2),
    ("winexec", 2),
    ("urldownloadtofile", 2),
    ("openprocess", 1),
    ("adjusttokenprivileges", 1),
    ("isdebuggerpresent", 1),
    ("checkremotedebuggerpresent", 1),
    ("getforegroundwindow", 1),
    ("regsetvalueex", 1),
    ("shellexecutea", 1),
    ("shellexecutew", 1),
    ("internetopen", 1),
    ("httpopenrequest", 1),
];

fn pe_score(data: &[u8], pe: &PeInfo) -> (u32, Vec<String>) {
    let mut score: u32 = 0;
    let mut reasons: Vec<String> = Vec::new();

    // Section anomalies: RWX pages and packed (high-entropy) raw sections.
    for s in &pe.sections {
        if s.chars & MEM_EXECUTE != 0 && s.chars & MEM_WRITE != 0 {
            score += 3;
            reasons.push(format!(
                "PE section '{}' is RWX (writable+executable)",
                s.name
            ));
        }
        if s.raw_size >= 512 {
            let start = s.raw_ptr as usize;
            let end = (start + s.raw_size as usize).min(data.len());
            if end > start {
                let ent = shannon_entropy(&data[start..end]);
                if ent > 7.2 {
                    score += 2;
                    reasons.push(format!(
                        "PE section '{}' high entropy ({:.2}) — packed",
                        s.name, ent
                    ));
                }
            }
        }
    }

    // Entry point must live in an executable section.
    if pe.entry_rva != 0 {
        let in_exec = pe.sections.iter().any(|s| {
            s.chars & MEM_EXECUTE != 0
                && pe.entry_rva >= s.vaddr
                && pe.entry_rva < s.vaddr.saturating_add(s.vsize.max(s.raw_size))
        });
        if !in_exec {
            score += 2;
            reasons.push("PE entry point outside executable sections".into());
        }
    }

    // Import directory walk (bounded: 64 DLLs x 1024 functions).
    if pe.import_rva != 0 {
        if let Some(mut off) = rva_to_off(&pe.sections, pe.import_rva) {
            for _ in 0..64 {
                let ilt = match rd_u32(data, off) {
                    Some(v) => v,
                    None => break,
                };
                let name_rva = match rd_u32(data, off + 12) {
                    Some(v) => v,
                    None => break,
                };
                if ilt == 0 && name_rva == 0 {
                    break;
                }
                let thunk_rva = if ilt != 0 {
                    ilt
                } else {
                    match rd_u32(data, off + 16) {
                        Some(v) => v,
                        None => break,
                    }
                };
                if let Some(mut toff) = rva_to_off(&pe.sections, thunk_rva) {
                    for _ in 0..1024 {
                        let val: u64 = if pe.is64 {
                            match rd_u64(data, toff) {
                                Some(v) => v,
                                None => break,
                            }
                        } else {
                            match rd_u32(data, toff) {
                                Some(v) => v as u64,
                                None => break,
                            }
                        };
                        if val == 0 {
                            break;
                        }
                        let step = if pe.is64 { 8 } else { 4 };
                        let ordinal = if pe.is64 {
                            val >> 63 == 1
                        } else {
                            val >> 31 == 1
                        };
                        if !ordinal {
                            if let Some(noff) = rva_to_off(&pe.sections, val as u32) {
                                if let Some(fname) = read_cstr(data, noff + 2) {
                                    let low = fname.to_lowercase();
                                    for (needle, pts) in SUSPICIOUS_IMPORTS {
                                        if low == *needle || low.starts_with(needle) {
                                            score += *pts;
                                            reasons.push(format!(
                                                "suspicious PE import '{}'",
                                                fname
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        match toff.checked_add(step) {
                            Some(v) => toff = v,
                            None => break,
                        }
                    }
                }
                match off.checked_add(20) {
                    Some(v) => off = v,
                    None => break,
                }
            }
        }
    }

    (score, reasons)
}

pub fn analyze(data: &[u8]) -> HeuristicResult {
    let mut score: u32 = 0;
    let mut reasons: Vec<String> = Vec::new();

    // 1. Entropy: packed/encrypted content looks random.
    let sample_len = data.len().min(256 * 1024);
    let entropy = shannon_entropy(&data[..sample_len]);
    if entropy > 7.6 && data.len() > 4096 {
        score += 2;
        reasons.push(format!(
            "high entropy ({:.2}) — likely packed/encrypted",
            entropy
        ));
    }

    // 2. Executable headers combined with high entropy = packed binary.
    let is_pe = data.len() >= 2 && &data[..2] == b"MZ";
    let is_elf = data.len() >= 4 && &data[..4] == b"\x7fELF";
    if (is_pe || is_elf) && entropy > 7.0 {
        score += 1;
        reasons.push("executable with high entropy — possibly packed".into());
    }

    // 3. Suspicious strings.
    for (needle, pts) in SUSPICIOUS_STRINGS {
        if contains_subslice(data, needle.as_bytes()) {
            score += *pts;
            reasons.push(format!("suspicious string '{}'", needle));
        }
    }

    // 4. Long base64 blob — encoded payload.
    if has_long_base64_run(data) {
        score += 1;
        reasons.push("long base64-encoded blob".into());
    }

    // 5. Structural PE analysis (sections / entry point / imports).
    if is_pe {
        if let Some(pe) = parse_pe(data) {
            let (ps, pr) = pe_score(data, &pe);
            score += ps;
            reasons.extend(pr);
        }
    }

    let verdict = if score >= 6 {
        Verdict::Infected
    } else if score >= 3 {
        Verdict::Suspicious
    } else {
        Verdict::Clean
    };

    HeuristicResult {
        score,
        reasons,
        verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pe_rwx_fixture_flagged() {
        let data = include_bytes!("fixtures/pe_rwx.bin");
        let r = analyze(data);
        assert!(r.score >= 3, "score={} reasons={:?}", r.score, r.reasons);
        assert_ne!(r.verdict, Verdict::Clean);
    }

    #[test]
    fn truncated_mz_no_panic() {
        assert_eq!(analyze(b"MZ\x90\x00short").verdict, Verdict::Clean);
        assert_eq!(analyze(b"MZ....PE....").verdict, Verdict::Clean);
        assert_eq!(analyze(b"").verdict, Verdict::Clean);
    }

    #[test]
    fn clean_text_clean() {
        assert_eq!(
            analyze(b"hello world, nothing to see here").verdict,
            Verdict::Clean
        );
    }
}
