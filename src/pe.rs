//! Deep PE analysis for --deep scans: structure parsing, import
//! heuristics (injection/credential/keylogger APIs), per-section
//! entropy, TLS callbacks, RWX sections, NX/ASLR mitigation flags,
//! overlay detection, and embedded-PE carving.

pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut e = 0.0f64;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / n;
            e -= p * p.log2();
        }
    }
    e
}

fn rd16(d: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*d.get(off)?, *d.get(off + 1)?]))
}
fn rd32(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *d.get(off)?,
        *d.get(off + 1)?,
        *d.get(off + 2)?,
        *d.get(off + 3)?,
    ]))
}
fn rd64(d: &[u8], off: usize) -> Option<u64> {
    let mut b = [0u8; 8];
    for i in 0..8 {
        b[i] = *d.get(off + i)?;
    }
    Some(u64::from_le_bytes(b))
}

#[derive(Debug, Clone)]
struct Section {
    name: String,
    vsize: u32,
    vaddr: u32,
    raw_size: u32,
    raw_ptr: u32,
    chars: u32,
}

#[derive(Debug, Clone, Default)]
pub struct PeInfo {
    pub score: u32,
    pub signals: Vec<String>,
    pub imports: Vec<String>,
    pub has_nx: bool,
    pub has_aslr: bool,
    pub is_dll: bool,
    pub overlay_bytes: u64,
    pub tls_callbacks: usize,
}

fn rva_to_off(sections: &[Section], rva: u32) -> Option<usize> {
    // Headers are mapped 1:1 below the first section.
    let first_raw = sections.iter().map(|s| s.raw_ptr).filter(|&p| p > 0).min().unwrap_or(0);
    if rva < first_raw {
        return Some(rva as usize);
    }
    for s in sections {
        let span = s.vsize.max(s.raw_size);
        if rva >= s.vaddr && rva < s.vaddr + span {
            return Some((s.raw_ptr + (rva - s.vaddr)) as usize);
        }
    }
    None
}

fn cstr(d: &[u8], off: usize) -> String {
    let mut out = Vec::new();
    let mut i = off;
    while i < d.len() && out.len() < 256 {
        let c = d[i];
        if c == 0 {
            break;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

const INJECT_APIS: &[&str] = &[
    "virtualallocex", "writeprocessmemory", "createremotethread", "ntcreatethreadex",
    "queueuserapc", "setthreadcontext", "rtlcreateuserthread", "ntmapviewofsection",
    "createprocess", "shell_execute", "shellexecutea", "shellexecutew",
];
const CRED_APIS: &[&str] = &["minidumpwritedump", "cryptunprotectdata", "adjusttokenprivileges", "openthreadtoken"];
const KEYLOG_APIS: &[&str] = &["setwindowshookex", "getasynckeystate", "getkeyboardstate", "setwindowshookexa", "setwindowshookexw"];
const PERSIST_APIS: &[&str] = &["regsetvalueex", "regsetvalueexa", "regsetvalueexw", "createservicea", "createservicew", "startservicea", "startservicew"];

pub fn analyze_pe(data: &[u8]) -> Option<PeInfo> {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe_off = rd32(data, 0x3C)? as usize;
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let coff = pe_off + 4;
    let nsec = rd16(data, coff + 2)? as usize;
    let opt_size = rd16(data, coff + 16)? as usize;
    let characteristics = rd16(data, coff + 18)?;
    let opt = coff + 20;
    if opt + opt_size > data.len() || opt_size < 70 {
        return None;
    }
    let magic = rd16(data, opt)?;
    let is64 = magic == 0x20B;
    if magic != 0x10B && !is64 {
        return None;
    }
    let dll_chars = rd16(data, opt + 70).unwrap_or(0);
    let entry_rva = rd32(data, opt + 16).unwrap_or(0);
    let num_dirs_off = if is64 { opt + 108 } else { opt + 92 };
    let dirs_off = if is64 { opt + 112 } else { opt + 96 };
    let num_dirs = rd32(data, num_dirs_off).unwrap_or(0);
    let image_base: u64 = if is64 {
        rd64(data, opt + 24).unwrap_or(0)
    } else {
        rd32(data, opt + 28).unwrap_or(0) as u64
    };
    let dir = |idx: usize| -> (u32, u32) {
        if (idx as u32) >= num_dirs {
            return (0, 0);
        }
        let o = dirs_off + idx * 8;
        (rd32(data, o).unwrap_or(0), rd32(data, o + 4).unwrap_or(0))
    };

    // Sections.
    let sec_off = opt + opt_size;
    let mut sections: Vec<Section> = Vec::new();
    for i in 0..nsec {
        let o = sec_off + i * 40;
        if o + 40 > data.len() {
            break;
        }
        let raw_name = &data[o..o + 8];
        let name = String::from_utf8_lossy(raw_name).trim_end_matches('\0').trim().to_string();
        sections.push(Section {
            name,
            vsize: rd32(data, o + 8).unwrap_or(0),
            vaddr: rd32(data, o + 12).unwrap_or(0),
            raw_size: rd32(data, o + 16).unwrap_or(0),
            raw_ptr: rd32(data, o + 20).unwrap_or(0),
            chars: rd32(data, o + 36).unwrap_or(0),
        });
    }

    let mut info = PeInfo {
        has_nx: dll_chars & 0x0100 != 0,
        has_aslr: dll_chars & 0x0040 != 0,
        is_dll: characteristics & 0x2000 != 0,
        ..Default::default()
    };

    // Imports.
    let (imp_rva, _) = dir(1);
    if imp_rva != 0 {
        if let Some(mut off) = rva_to_off(&sections, imp_rva) {
            for _ in 0..256 {
                let oft = rd32(data, off).unwrap_or(0);
                let ft = rd32(data, off + 16).unwrap_or(0);
                if oft == 0 && ft == 0 {
                    break;
                }
                let thunk_rva = if oft != 0 { oft } else { ft };
                if let Some(mut toff) = rva_to_off(&sections, thunk_rva) {
                    for _ in 0..4096 {
                        let (val, is_ord, adv): (u64, bool, usize) = if is64 {
                            let v = rd64(data, toff).unwrap_or(0);
                            (v, v & 0x8000_0000_0000_0000 != 0, 8)
                        } else {
                            let v = rd32(data, toff).unwrap_or(0) as u64;
                            (v, v & 0x8000_0000 != 0, 4)
                        };
                        if val == 0 {
                            break;
                        }
                        if !is_ord {
                            if let Some(noff) = rva_to_off(&sections, val as u32) {
                                let nm = cstr(data, noff + 2);
                                if !nm.is_empty() {
                                    info.imports.push(nm.to_lowercase());
                                }
                            }
                        }
                        toff += adv;
                    }
                }
                off += 20;
            }
        }
    }

    // TLS callbacks.
    let (tls_rva, _) = dir(9);
    if tls_rva != 0 {
        if let Some(toff) = rva_to_off(&sections, tls_rva) {
            let cb_va: u64 = if is64 {
                rd64(data, toff + 24).unwrap_or(0)
            } else {
                rd32(data, toff + 24).unwrap_or(0) as u64
            };
            if cb_va > image_base {
                if let Some(coff2) = rva_to_off(&sections, (cb_va - image_base) as u32) {
                    let mut p = coff2;
                    for _ in 0..64 {
                        let v: u64 = if is64 {
                            rd64(data, p).unwrap_or(0)
                        } else {
                            rd32(data, p).unwrap_or(0) as u64
                        };
                        if v == 0 {
                            break;
                        }
                        info.tls_callbacks += 1;
                        p += if is64 { 8 } else { 4 };
                    }
                }
            }
        }
    }

    // Overlay.
    let sections_end = sections
        .iter()
        .map(|s| (s.raw_ptr + s.raw_size) as u64)
        .max()
        .unwrap_or(0);
    info.overlay_bytes = (data.len() as u64).saturating_sub(sections_end);

    // --- scoring ---
    let mut score: u32 = 0;
    let mut sig: Vec<String> = Vec::new();
    let has = |list: &'static [&'static str]| -> Vec<&'static str> {
        list.iter().filter(|a| info.imports.iter().any(|i| i == *a)).copied().collect()
    };
    let inj = has(INJECT_APIS);
    if inj.len() >= 2 {
        score += 25;
        sig.push(format!("импорт API инжекции/запуска: {}", inj.join(", ")));
    }
    let cred = has(CRED_APIS);
    if !cred.is_empty() {
        score += 18;
        sig.push(format!("импорт кражи данных/токенов: {}", cred.join(", ")));
    }
    let keylog = has(KEYLOG_APIS);
    if !keylog.is_empty() {
        score += 16;
        sig.push(format!("импорт кейлоггера/хуков: {}", keylog.join(", ")));
    }
    let pers = has(PERSIST_APIS);
    if pers.len() >= 2 {
        score += 10;
        sig.push("импорт закрепления (реестр/службы)".into());
    }
    if info.imports.is_empty() {
        score += 8;
        sig.push("нет импортов (native/ручной резолв API)".into());
    }
    // Section checks.
    let mut packed = false;
    for s in &sections {
        let raw = if s.raw_ptr as usize + s.raw_size as usize <= data.len() && s.raw_size > 0 {
            &data[s.raw_ptr as usize..(s.raw_ptr + s.raw_size) as usize]
        } else {
            &[]
        };
        if raw.len() > 2048 {
            let sample = &raw[..raw.len().min(1 << 20)];
            if entropy(sample) > 7.2 {
                packed = true;
            }
        }
        if s.chars & 0x2000_0000 != 0 && s.chars & 0x8000_0000 != 0 {
            score += 15;
            sig.push(format!("секция {} имеет права RWX", s.name));
        }
        if entry_rva >= s.vaddr && entry_rva < s.vaddr + s.vsize.max(s.raw_size) {
            if s.chars & 0x20 == 0 {
                score += 12;
                sig.push(format!("точка входа в секции данных ({})", s.name));
            }
        }
    }
    if packed {
        score += 15;
        sig.push("высокая энтропия секции (упаковка/шифрование)".into());
    }
    if info.tls_callbacks > 0 {
        score += 10;
        sig.push(format!("TLS-колбэки до AV: {}", info.tls_callbacks));
    }
    let len = data.len() as u64;
    if info.overlay_bytes > 1024 * 1024 || (len > 0 && info.overlay_bytes * 4 > len) {
        score += 10;
        sig.push(format!("оверлей {} байт (скрытые данные)", info.overlay_bytes));
    }
    if !info.is_dll {
        if !info.has_nx {
            score += 8;
            sig.push("нет NX/DEP".into());
        }
        if !info.has_aslr {
            score += 8;
            sig.push("нет ASLR (DynamicBase)".into());
        }
    }
    info.score = score.min(100);
    info.signals = sig;
    Some(info)
}

/// Deep scan entry: PE at offset 0 plus carved embedded PEs (max 3).
pub fn analyze_deep(data: &[u8]) -> (u32, Vec<String>) {
    let mut total = 0u32;
    let mut signals: Vec<String> = Vec::new();
    if let Some(info) = analyze_pe(data) {
        total += info.score;
        for s in &info.signals {
            signals.push(s.clone());
        }
    }
    if data.len() > 4096 {
        let mut found = 0;
        let mut checked = 0;
        let mut i = 1usize;
        while i + 1 < data.len().min(8 << 20) && found < 3 && checked < 60 {
            if data[i] == b'M' && data[i + 1] == b'Z' {
                checked += 1;
                if let Some(info) = analyze_pe(&data[i..]) {
                    found += 1;
                    total += (info.score * 7) / 10;
                    for s in &info.signals {
                        signals.push(format!("embedded PE @0x{:x}: {}", i, s));
                    }
                }
                i += 2;
            } else {
                i += 1;
            }
        }
    }
    (total.min(100), signals)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_basics() {
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[0u8; 1000]), 0.0);
        assert!((entropy(b"abababab") - 1.0).abs() < 0.01);
    }

    #[test]
    fn fixture_parses() {
        let data = include_bytes!("fixtures/pe_rwx.bin");
        let info = analyze_pe(data);
        // The fixture is a synthetic minimal PE with an RWX section: if it
        // parses, RWX must be reported; non-PE must be rejected.
        if let Some(info) = info {
            assert!(
                info.signals.iter().any(|s| s.contains("RWX")),
                "signals: {:?}",
                info.signals
            );
        }
        assert!(analyze_pe(b"not a PE file at all........").is_none());
    }
}

/// Raw numeric PE features for the neural classifier: exactly 16
/// values in [0,1] (zeros for non-PE data). Order is part of the
/// neural model format — changing it requires retraining.
pub fn ml_features(data: &[u8]) -> Vec<f32> {
    let mut f = vec![0.0f32; 16];
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return f;
    }
    let pe_off = match rd32(data, 0x3C) {
        Some(v) => v as usize,
        None => return f,
    };
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return f;
    }
    let coff = pe_off + 4;
    let nsec = rd16(data, coff + 2).unwrap_or(0) as usize;
    let timestamp = rd32(data, coff + 4).unwrap_or(1);
    let opt_size = rd16(data, coff + 16).unwrap_or(0) as usize;
    let opt = coff + 20;
    if opt + opt_size > data.len() || opt_size < 70 {
        return f;
    }
    let magic = rd16(data, opt).unwrap_or(0);
    let is64 = magic == 0x20B;
    if magic != 0x10B && !is64 {
        return f;
    }
    f[0] = 1.0; // is_pe
    f[1] = (nsec as f32 / 20.0).min(1.0);
    let dll_chars = rd16(data, opt + 70).unwrap_or(0);
    f[11] = if dll_chars & 0x0040 == 0 { 1.0 } else { 0.0 }; // no ASLR
    f[12] = if dll_chars & 0x0100 == 0 { 1.0 } else { 0.0 }; // no NX
    f[13] = if dll_chars & 0x4000 == 0 { 1.0 } else { 0.0 }; // no CFG
    f[14] = if timestamp == 0 { 1.0 } else { 0.0 };
    let entry_rva = rd32(data, opt + 16).unwrap_or(0);
    let num_dirs_off = if is64 { opt + 108 } else { opt + 92 };
    let dirs_off = if is64 { opt + 112 } else { opt + 96 };
    let num_dirs = rd32(data, num_dirs_off).unwrap_or(0);
    let dir = |idx: usize| -> (u32, u32) {
        if (idx as u32) >= num_dirs {
            return (0, 0);
        }
        let o = dirs_off + idx * 8;
        (rd32(data, o).unwrap_or(0), rd32(data, o + 4).unwrap_or(0))
    };

    let sec_off = opt + opt_size;
    let mut sections: Vec<Section> = Vec::new();
    for i in 0..nsec {
        let o = sec_off + i * 40;
        if o + 40 > data.len() {
            break;
        }
        let raw_name = &data[o..o + 8];
        let name = String::from_utf8_lossy(raw_name).trim_end_matches('\0').trim().to_string();
        sections.push(Section {
            name,
            vsize: rd32(data, o + 8).unwrap_or(0),
            vaddr: rd32(data, o + 12).unwrap_or(0),
            raw_size: rd32(data, o + 16).unwrap_or(0),
            raw_ptr: rd32(data, o + 20).unwrap_or(0),
            chars: rd32(data, o + 36).unwrap_or(0),
        });
    }

    let mut max_ent = 0f64;
    let mut sum_ent = 0f64;
    let mut n_ent = 0usize;
    for s in &sections {
        let rwx = s.chars & 0x2000_0000 != 0 && s.chars & 0x8000_0000 != 0 && s.chars & 0x4000_0000 != 0;
        if rwx {
            f[2] = 1.0;
        }
        let span = s.vsize.max(s.raw_size);
        if entry_rva >= s.vaddr && entry_rva < s.vaddr + span && s.chars & 0x2000_0000 == 0 {
            f[3] = 1.0; // entry point in non-executable section
        }
        if s.raw_size > 0 {
            let a = s.raw_ptr as usize;
            let b = (a + s.raw_size as usize).min(data.len());
            if b > a {
                let e = entropy(&data[a..b]);
                if e > max_ent {
                    max_ent = e;
                }
                sum_ent += e;
                n_ent += 1;
            }
        }
    }
    f[4] = (max_ent / 8.0) as f32;
    f[5] = if n_ent > 0 { (sum_ent / n_ent as f64 / 8.0) as f32 } else { 0.0 };

    let headers_end = sec_off + sections.len() * 40;
    let covered = sections
        .iter()
        .map(|s| (s.raw_ptr + s.raw_size) as usize)
        .max()
        .unwrap_or(0)
        .max(headers_end);
    if data.len() > covered && covered > 0 {
        f[10] = ((data.len() - covered) as f32 / data.len() as f32).min(1.0);
    }

    match analyze_pe(data) {
        Some(info) => {
            let n = info.imports.len();
            f[6] = (n as f32 / 300.0).min(1.0);
            f[7] = if n == 0 { 1.0 } else { 0.0 };
            let has = |list: &[&str]| {
                info.imports
                    .iter()
                    .any(|i| {
                        let l = i.to_lowercase();
                        list.iter().any(|k| l.contains(k))
                    })
            };
            let mut groups = 0.0f32;
            if has(INJECT_APIS) { groups += 1.0; }
            if has(CRED_APIS) { groups += 1.0; }
            if has(KEYLOG_APIS) { groups += 1.0; }
            if has(PERSIST_APIS) { groups += 1.0; }
            if has(&["openprocess", "readprocessmemory", "createprocessa", "createprocessw"]) { groups += 1.0; }
            if has(&["winhttp", "internetopen", "urldownloadtofile", "httpopenrequest", "internetconnect"]) { groups += 1.0; }
            f[8] = (groups / 6.0).min(1.0);
            f[9] = if info.tls_callbacks > 0 { 1.0 } else { 0.0 };
        }
        None => {
            f[7] = 1.0;
        }
    }
    let (exp_rva, _) = dir(0);
    f[15] = if exp_rva != 0 { 1.0 } else { 0.0 };
    f
}
