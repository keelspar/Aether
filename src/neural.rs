//! Neural-network virus classifier (additional ML layer on top of
//! signatures + heuristics). A small hand-written MLP (48 -> 32 -> 16
//! -> 1, pure Rust, zero dependencies) scores files from a fixed
//! feature vector: byte histogram/entropy, string & keyword stats and
//! deep PE features (see pe::ml_features).
//!
//! Model resolution: a user-trained model in the data directory
//! (`neural_model.bin`, via `nn train`) wins over the bundled
//! pretrained weights embedded at compile time. The bundled model is
//! produced by `nn pretrain` (synthetic mutants of clean PEs + test
//! fixtures) — for production accuracy train on your own labeled
//! collections: `aether nn train --malware <dir> --clean <dir>`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::OnceLock;

pub const FEATURE_DIM: usize = 48;

const PREFIX_SCAN: usize = 8 * 1024 * 1024;
const KEYWORDS: &[&[u8]] = &[
    b"powershell", b"rundll32", b"certutil", b"virtualalloc", b"createremotethread",
    b"writeprocessmemory", b"getasynckeystate", b"minidump", b"mimikatz", b"keylog",
    b"password", b"bitcoin", b"wallet", b"ransomware", b"downloadstring",
    b"shellcode", b"currentversion\\run", b"hkey_", b"invoke-expression",
    b"frombase64string", b"urlmon", b"urldownloadtofile",
];

/* ---------------- tiny deterministic RNG ---------------- */

pub struct Lcg(pub u64);
impl Lcg {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 11
    }
    pub fn f01(&mut self) -> f32 {
        (self.next() % (1u64 << 24)) as f32 / (1u64 << 24) as f32
    }
    pub fn range(&mut self, lo: usize, hi: usize) -> usize {
        if hi <= lo {
            return lo;
        }
        lo + (self.next() % ((hi - lo) as u64)) as usize
    }
    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.range(0, i + 1);
            v.swap(i, j);
        }
    }
}

/* ---------------- feature extraction ---------------- */

fn count_ci(hay: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || hay.len() < needle.len() {
        return 0;
    }
    hay.windows(needle.len())
        .filter(|w| w.eq_ignore_ascii_case(needle))
        .count()
}

fn entropy_from_hist(hist: &[u64; 256], n: f64) -> f64 {
    if n <= 0.0 {
        return 0.0;
    }
    let mut e = 0.0;
    for &c in hist.iter() {
        if c > 0 {
            let p = c as f64 / n;
            e -= p * p.log2();
        }
    }
    e
}

/// Fixed-length feature vector (FEATURE_DIM). Order is part of the
/// model format — do not reorder without retraining.
pub fn features(data: &[u8]) -> Vec<f32> {
    let mut f = vec![0.0f32; FEATURE_DIM];
    let n = data.len();
    if n == 0 {
        return f;
    }
    let nf = n as f64;
    let mut hist = [0u64; 256];
    for &b in data {
        hist[b as usize] += 1;
    }
    f[0] = ((n as f64 + 1.0).ln() / (268_435_456f64).ln()).min(1.0) as f32; // size
    f[1] = (entropy_from_hist(&hist, nf) / 8.0) as f32;
    f[2] = hist[0] as f32 / n as f32;
    let printable: u64 = hist[0x20..=0x7e].iter().sum();
    f[3] = printable as f32 / n as f32;
    for bin in 0..16 {
        let c: u64 = hist[bin * 16..(bin + 1) * 16].iter().sum();
        f[4 + bin] = c as f32 / n as f32;
    }
    let mut mean = 0.0f64;
    for (v, &c) in hist.iter().enumerate() {
        mean += v as f64 * c as f64;
    }
    mean /= nf;
    let mut var = 0.0f64;
    for (v, &c) in hist.iter().enumerate() {
        let d = v as f64 - mean;
        var += d * d * c as f64;
    }
    f[20] = (mean / 255.0) as f32;
    f[21] = ((var / nf).sqrt() / 255.0) as f32;
    let high: u64 = hist[128..].iter().sum();
    f[29] = high as f32 / n as f32;

    // Prefix scans: strings, keywords, urls, base64 runs (first 8 MiB).
    let lim = n.min(PREFIX_SCAN);
    let pfx = &data[..lim];
    let mut run = 0usize;
    let mut max_run = 0usize;
    let mut n_strings = 0usize;
    let mut b64_run = 0usize;
    let mut n_b64 = 0usize;
    let mut newlines = 0usize;
    for &b in pfx {
        if (0x20..=0x7e).contains(&b) {
            run += 1;
            if run > max_run {
                max_run = run;
            }
        } else {
            if run >= 6 {
                n_strings += 1;
            }
            run = 0;
        }
        if b == b'\n' {
            newlines += 1;
        }
        let is_b64 = b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=';
        if is_b64 {
            b64_run += 1;
        } else {
            if b64_run >= 40 {
                n_b64 += 1;
            }
            b64_run = 0;
        }
    }
    if run >= 6 {
        n_strings += 1;
    }
    if b64_run >= 40 {
        n_b64 += 1;
    }
    f[22] = (max_run as f32 / 512.0).min(1.0);
    let kb = (lim as f32 / 1024.0).max(1.0);
    f[23] = (n_strings as f32 / kb / 2.0).min(1.0);
    f[31] = (newlines as f32 / kb / 5.0).min(1.0);

    let mb = (lim as f32 / 1_048_576.0).max(0.02);
    let urls = count_ci(pfx, b"http://") + count_ci(pfx, b"https://") + count_ci(pfx, b"www.");
    f[24] = ((urls as f32 / mb) / 40.0).min(1.0);
    let mut kw = 0usize;
    for k in KEYWORDS {
        kw += count_ci(pfx, k);
    }
    f[25] = ((kw as f32 / mb) / 40.0).min(1.0);
    f[30] = ((n_b64 as f32 / mb) / 20.0).min(1.0);

    if n >= 2 && &data[0..2] == b"MZ" {
        f[26] = 1.0;
    }
    if n >= 4 && &data[0..4] == b"\x7fELF" {
        f[27] = 1.0;
    }
    if n >= 4 && &data[0..4] == b"PK\x03\x04" {
        f[28] = 1.0;
    }

    let pe = crate::pe::ml_features(data);
    for i in 0..16 {
        f[32 + i] = pe[i];
    }
    f
}

pub fn verdict_of(p: f32) -> &'static str {
    if p >= 0.85 {
        "alert"
    } else if p >= 0.65 {
        "suspect"
    } else {
        "low"
    }
}

/* ---------------- MLP model ---------------- */

#[derive(Debug, Clone)]
pub struct Model {
    pub dims: Vec<usize>,
    pub w: Vec<Vec<f32>>, // per layer, row-major [out][in]
    pub b: Vec<Vec<f32>>,
    pub pos: usize,
    pub neg: usize,
    pub trained_at: i64,
}

fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}

impl Model {
    pub fn rand(dims: Vec<usize>, rng: &mut Lcg) -> Model {
        let mut w = Vec::new();
        let mut b = Vec::new();
        for l in 0..dims.len() - 1 {
            let (inn, out) = (dims[l], dims[l + 1]);
            let lim = (6.0 / (inn + out) as f32).sqrt();
            let mut wl = vec![0.0f32; inn * out];
            for v in wl.iter_mut() {
                *v = (rng.f01() * 2.0 - 1.0) * lim;
            }
            w.push(wl);
            b.push(vec![0.0f32; out]);
        }
        Model { dims, w, b, pos: 0, neg: 0, trained_at: 0 }
    }

    pub fn predict(&self, x: &[f32]) -> f32 {
        if x.len() != self.dims[0] {
            return 0.0;
        }
        let mut cur: Vec<f32> = x.to_vec();
        let last = self.w.len() - 1;
        for l in 0..self.w.len() {
            let (inn, out) = (self.dims[l], self.dims[l + 1]);
            let mut nxt = vec![0.0f32; out];
            for o in 0..out {
                let mut s = self.b[l][o];
                let row = &self.w[l][o * inn..(o + 1) * inn];
                for j in 0..inn {
                    s += row[j] * cur[j];
                }
                nxt[o] = if l == last { sigmoid(s) } else { s.max(0.0) };
            }
            cur = nxt;
        }
        cur[0].clamp(0.0, 1.0)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"SNN1");
        let put_u32 = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_le_bytes());
        put_u32(&mut out, self.dims.len() as u32);
        for &d in &self.dims {
            put_u32(&mut out, d as u32);
        }
        put_u32(&mut out, self.pos as u32);
        put_u32(&mut out, self.neg as u32);
        out.extend_from_slice(&self.trained_at.to_le_bytes());
        for l in 0..self.w.len() {
            for &v in &self.b[l] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            for &v in &self.w[l] {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        out
    }

    pub fn from_bytes(data: &[u8]) -> Option<Model> {
        if data.len() < 4 + 4 || &data[0..4] != b"SNN1" {
            return None;
        }
        let mut off = 4usize;
        let rd32 = |data: &[u8], off: &mut usize| -> Option<u32> {
            let v = u32::from_le_bytes([*data.get(*off)?, *data.get(*off + 1)?, *data.get(*off + 2)?, *data.get(*off + 3)?]);
            *off += 4;
            Some(v)
        };
        let n_dims = rd32(data, &mut off)? as usize;
        if !(2..=6).contains(&n_dims) {
            return None;
        }
        let mut dims = Vec::new();
        for _ in 0..n_dims {
            let d = rd32(data, &mut off)? as usize;
            if d == 0 || d > 8192 {
                return None;
            }
            dims.push(d);
        }
        let pos = rd32(data, &mut off)? as usize;
        let neg = rd32(data, &mut off)? as usize;
        if off + 8 > data.len() {
            return None;
        }
        let mut tb = [0u8; 8];
        tb.copy_from_slice(&data[off..off + 8]);
        let trained_at = i64::from_le_bytes(tb);
        off += 8;
        let mut w = Vec::new();
        let mut b = Vec::new();
        for l in 0..dims.len() - 1 {
            let (inn, out) = (dims[l], dims[l + 1]);
            let mut bl = vec![0.0f32; out];
            for v in bl.iter_mut() {
                if off + 4 > data.len() {
                    return None;
                }
                let mut bb = [0u8; 4];
                bb.copy_from_slice(&data[off..off + 4]);
                *v = f32::from_le_bytes(bb);
                off += 4;
            }
            let mut wl = vec![0.0f32; inn * out];
            for v in wl.iter_mut() {
                if off + 4 > data.len() {
                    return None;
                }
                let mut bb = [0u8; 4];
                bb.copy_from_slice(&data[off..off + 4]);
                *v = f32::from_le_bytes(bb);
                off += 4;
            }
            b.push(bl);
            w.push(wl);
        }
        Some(Model { dims, w, b, pos, neg, trained_at })
    }
}

fn accuracy(model: &Model, data: &[(Vec<f32>, f32)]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let ok = data
        .iter()
        .filter(|(x, y)| (model.predict(x) >= 0.5) == (*y >= 0.5))
        .count();
    ok as f32 / data.len() as f32
}

/// Train on labeled feature vectors with a stratified 80/20 split.
/// Returns (model, train_accuracy, holdout_accuracy).
pub fn train_dataset(
    samples: &[(Vec<f32>, f32)],
    dims: Vec<usize>,
    epochs: usize,
    lr: f32,
    seed: u64,
) -> Result<(Model, f32, f32), String> {
    let mut rng = Lcg(seed.max(1));
    let mut pos_idx: Vec<usize> = samples.iter().enumerate().filter(|(_, s)| s.1 >= 0.5).map(|(i, _)| i).collect();
    let mut neg_idx: Vec<usize> = samples.iter().enumerate().filter(|(_, s)| s.1 < 0.5).map(|(i, _)| i).collect();
    if pos_idx.is_empty() || neg_idx.is_empty() {
        return Err("нужны образцы обоих классов (malware и clean)".into());
    }
    rng.shuffle(&mut pos_idx);
    rng.shuffle(&mut neg_idx);
    let hold = |v: &[usize]| -> usize {
        if v.len() >= 5 { (v.len() as f32 * 0.2) as usize + 1 } else { 1 }
    };
    let ph = hold(&pos_idx);
    let nh = hold(&neg_idx);
    let hold_set: Vec<usize> = pos_idx[pos_idx.len() - ph..].iter().chain(neg_idx[neg_idx.len() - nh..].iter()).copied().collect();
    let mut train_idx: Vec<usize> = pos_idx[..pos_idx.len() - ph].iter().chain(neg_idx[..neg_idx.len() - nh].iter()).copied().collect();
    let holdout: Vec<(Vec<f32>, f32)> = hold_set.iter().map(|&i| samples[i].clone()).collect();

    let mut model = Model::rand(dims.clone(), &mut rng);
    let nlayers = model.w.len();
    for _epoch in 0..epochs {
        rng.shuffle(&mut train_idx);
        for &i in &train_idx {
            let (x, y) = &samples[i];
            // forward with activation cache
            let mut acts: Vec<Vec<f32>> = Vec::with_capacity(nlayers + 1);
            acts.push(x.clone());
            for l in 0..nlayers {
                let prev = acts.last().unwrap().clone();
                let (inn, out) = (model.dims[l], model.dims[l + 1]);
                let mut nxt = vec![0.0f32; out];
                for o in 0..out {
                    let mut s = model.b[l][o];
                    let row = &model.w[l][o * inn..(o + 1) * inn];
                    for j in 0..inn {
                        s += row[j] * prev[j];
                    }
                    nxt[o] = if l + 1 == nlayers { sigmoid(s) } else { s.max(0.0) };
                }
                acts.push(nxt);
            }
            // backward
            let mut delta = vec![acts[nlayers][0] - *y];
            for l in (0..nlayers).rev() {
                let prev = &acts[l];
                let inn = model.dims[l];
                // propagate delta to the previous layer BEFORE updating
                // this layer\'s weights (otherwise gradients use new w)
                let mut prev_delta: Option<Vec<f32>> = None;
                if l > 0 {
                    let mut pd = vec![0.0f32; inn];
                    for o in 0..delta.len() {
                        let base = o * inn;
                        for j in 0..inn {
                            pd[j] += delta[o] * model.w[l][base + j];
                        }
                    }
                    for j in 0..inn {
                        if prev[j] <= 0.0 {
                            pd[j] = 0.0;
                        }
                    }
                    prev_delta = Some(pd);
                }
                for o in 0..delta.len() {
                    let g = delta[o] * lr;
                    model.b[l][o] -= g;
                    let base = o * inn;
                    for j in 0..inn {
                        model.w[l][base + j] -= g * prev[j];
                    }
                }
                if let Some(pd) = prev_delta {
                    delta = pd;
                }
            }
        }
    }
    model.pos = pos_idx.len();
    model.neg = neg_idx.len();
    model.trained_at = crate::timeutil::now_unix();
    let train_data: Vec<(Vec<f32>, f32)> = train_idx.iter().map(|&i| samples[i].clone()).collect();
    let ta = accuracy(&model, &train_data);
    let ha = accuracy(&model, &holdout);
    Ok((model, ta, ha))
}

/* ---------------- dataset loading ---------------- */

fn collect_files(dir: &Path, cap: usize, out: &mut Vec<PathBuf>) {
    if out.len() >= cap {
        return;
    }
    let rd = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return,
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if out.len() >= cap {
            return;
        }
        if p.is_dir() {
            collect_files(&p, cap, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

fn load_dir_samples(dir: &Path, label: f32, cap: usize) -> Vec<(Vec<f32>, f32)> {
    let mut files = Vec::new();
    collect_files(dir, cap, &mut files);
    let mut out = Vec::new();
    for p in files {
        let md = match std::fs::metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if md.len() == 0 || md.len() > 64 * 1024 * 1024 {
            continue;
        }
        if let Ok(bytes) = std::fs::read(&p) {
            out.push((features(&bytes), label));
        }
    }
    out
}

/* ---------------- global model ---------------- */

static EMBEDDED: &[u8] = include_bytes!("neural_weights.bin");
static GLOBAL: OnceLock<Option<Model>> = OnceLock::new();

pub fn model_path() -> PathBuf {
    crate::data_dir().join("neural_model.bin")
}

fn load_user_model() -> Option<Model> {
    let bytes = std::fs::read(model_path()).ok()?;
    Model::from_bytes(&bytes)
}

/// Active model: user-trained (data dir) takes precedence over the
/// embedded pretrained weights. Resolved once per process.
pub fn global_model() -> Option<&'static Model> {
    GLOBAL
        .get_or_init(|| load_user_model().or_else(|| Model::from_bytes(EMBEDDED)))
        .as_ref()
}

#[derive(Debug, Clone)]
pub struct ModelInfo {
    pub present: bool,
    pub source: String, // "user" | "embedded" | "none"
    pub dims: Vec<usize>,
    pub pos: usize,
    pub neg: usize,
    pub trained_at: i64,
}

pub fn model_info() -> ModelInfo {
    if let Some(m) = load_user_model() {
        return ModelInfo { present: true, source: "user".into(), dims: m.dims.clone(), pos: m.pos, neg: m.neg, trained_at: m.trained_at };
    }
    if let Some(m) = Model::from_bytes(EMBEDDED) {
        return ModelInfo { present: true, source: "embedded".into(), dims: m.dims.clone(), pos: m.pos, neg: m.neg, trained_at: m.trained_at };
    }
    ModelInfo { present: false, source: "none".into(), dims: Vec::new(), pos: 0, neg: 0, trained_at: 0 }
}

pub fn predict_bytes(data: &[u8]) -> Option<f32> {
    let m = global_model()?;
    if m.dims[0] != FEATURE_DIM {
        return None;
    }
    Some(m.predict(&features(data)))
}

pub fn predict_path(p: &Path) -> Result<f32, String> {
    let data = std::fs::read(p).map_err(|e| format!("{}: {}", p.display(), e))?;
    predict_bytes(&data).ok_or_else(|| "модель недоступна".to_string())
}

/* ---------------- pretrain (bundled weights generator) ---------------- */

fn pe_layout(d: &[u8]) -> Option<(usize, usize, bool, usize, usize)> {
    // returns (opt_off, coff_off, is64, sections_off, nsec)
    if d.len() < 64 || &d[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes([d[0x3C], d[0x3D], d[0x3E], d[0x3F]]) as usize;
    if pe_off + 24 > d.len() || &d[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let coff = pe_off + 4;
    let nsec = u16::from_le_bytes([d[coff + 2], d[coff + 3]]) as usize;
    let opt_size = u16::from_le_bytes([d[coff + 16], d[coff + 17]]) as usize;
    let opt = coff + 20;
    if opt + opt_size > d.len() || opt_size < 70 {
        return None;
    }
    let magic = u16::from_le_bytes([d[opt], d[opt + 1]]);
    let is64 = magic == 0x20B;
    Some((opt, coff, is64, opt + opt_size, nsec))
}

fn patch_rwx(d: &mut Vec<u8>) {
    if let Some((_, _, _, sec_off, nsec)) = pe_layout(d) {
        for i in 0..nsec {
            let o = sec_off + i * 40;
            if o + 40 > d.len() {
                break;
            }
            let name = String::from_utf8_lossy(&d[o..o + 8]).trim().to_string();
            if name.contains(".text") || i == 0 {
                let chars = u32::from_le_bytes([d[o + 36], d[o + 37], d[o + 38], d[o + 39]]);
                let nv = chars | 0xE000_0000;
                d[o + 36..o + 40].copy_from_slice(&nv.to_le_bytes());
                if name.contains(".text") {
                    break;
                }
            }
        }
    }
}

fn strip_mitigations(d: &mut Vec<u8>) {
    if let Some((opt, coff, _, _, _)) = pe_layout(d) {
        let dc = u16::from_le_bytes([d[opt + 70], d[opt + 71]]);
        let nv = dc & !(0x0040u16 | 0x0100u16 | 0x4000u16); // ASLR|NX|CFG off
        d[opt + 70..opt + 72].copy_from_slice(&nv.to_le_bytes());
        d[coff + 4..coff + 8].copy_from_slice(&0u32.to_le_bytes()); // timestamp zero
    }
}

fn zero_imports(d: &mut Vec<u8>) {
    if let Some((opt, _, is64, _, _)) = pe_layout(d) {
        let dirs_off = if is64 { opt + 112 } else { opt + 96 };
        let o = dirs_off + 8; // IMAGE_DIRECTORY_ENTRY_IMPORT
        if o + 8 <= d.len() {
            d[o..o + 8].copy_from_slice(&[0u8; 8]);
        }
    }
}

fn rand_bytes(rng: &mut Lcg, n: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(n);
    let mut acc = 0u64;
    for i in 0..n {
        if i % 8 == 0 {
            acc = rng.next();
        }
        v.push((acc >> ((i % 8) * 8)) as u8);
    }
    v
}

fn strings_block() -> Vec<u8> {
    let mut s = String::new();
    for t in [
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "GetAsyncKeyState",
        "SetWindowsHookEx", "MiniDumpWriteDump", "CryptUnprotectData", "RegSetValueExA",
        "currentversion\\run", "powershell -EncodedCommand", "rundll32", "certutil -urlcache",
        "http://185.220.101.47/beacon", "https://cdn-update.xyz/payload.ps1",
        "downloadstring", "Invoke-Expression", "mimikatz", "password", "wallet.dat",
        "OpenProcess", "ReadProcessMemory", "WinHttpOpen", "URLDownloadToFileA", "keylog",
    ] {
        s.push_str(t);
        s.push('\0');
        s.push_str(&"A".repeat(48));
        s.push('\n');
    }
    s.into_bytes()
}

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn find_file(rel_candidates: &[PathBuf]) -> Option<PathBuf> {
    for c in rel_candidates {
        if c.is_file() {
            return Some(c.clone());
        }
    }
    None
}

fn pretrain(out_path: &Path) -> Result<(), String> {
    let ed = exe_dir();
    let dist_dir = find_file(&[
        PathBuf::from("dist/aether.exe"),
        ed.join("dist/aether.exe"),
        ed.join("aether.exe"),
        ed.join("../dist/aether.exe"),
    ])
    .and_then(|p| p.parent().map(|x| x.to_path_buf()))
    .unwrap_or_else(|| PathBuf::from("dist"));
    let fixtures = find_file(&[
        PathBuf::from("src/fixtures/pe_rwx.bin"),
        ed.join("src/fixtures/pe_rwx.bin"),
        ed.join("../src/fixtures/pe_rwx.bin"),
    ]);
    let samples_dir = [PathBuf::from("test_samples"), ed.join("test_samples")]
        .into_iter()
        .find(|p| p.is_dir());

    let mut rng = Lcg(42);
    let mut raw: Vec<(Vec<u8>, f32)> = Vec::new();

    let clean_pes: Vec<Vec<u8>> = ["aether.exe", "SentinelAV-Setup.exe"]
        .iter()
        .filter_map(|n| std::fs::read(dist_dir.join(n)).ok())
        .collect();
    if clean_pes.is_empty() {
        return Err(format!(
            "не нашёл чистые PE в {} — соберите Windows-версию (cargo build --target x86_64-pc-windows-gnu) и положите aether.exe в dist/",
            dist_dir.display()
        ));
    }
    // negatives: clean PEs + zero-pad variants
    let readme_bytes: Vec<u8> = std::fs::read("README.md")
        .or_else(|_| std::fs::read(dist_dir.join("README.txt")))
        .unwrap_or_default();
    for pe in &clean_pes {
        raw.push((pe.clone(), 0.0));
        for _ in 0..3 {
            let mut v = pe.clone();
            let pad = rng.range(0, 16 * 1024);
            v.resize(v.len() + pad, 0);
            raw.push((v, 0.0));
        }
        // text-padded variants: teaches "overlay alone != malware"
        for _ in 0..3 {
            if readme_bytes.is_empty() {
                break;
            }
            let mut v = pe.clone();
            let take = rng.range(1024, readme_bytes.len().min(64 * 1024));
            let start = rng.range(0, readme_bytes.len() - take);
            v.extend_from_slice(&readme_bytes[start..start + take]);
            raw.push((v, 0.0));
        }
    }
    // negatives: ELF system binaries (Linux)
    #[cfg(target_os = "linux")]
    {
        if let Ok(rd) = std::fs::read_dir("/usr/bin") {
            let mut names: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            names.sort();
            let mut taken = 0;
            for p in names {
                if taken >= 120 {
                    break;
                }
                if let Ok(md) = std::fs::metadata(&p) {
                    if md.len() > 40 * 1024 && md.len() < 6 * 1024 * 1024 {
                        if let Ok(b) = std::fs::read(&p) {
                            if b.starts_with(b"\x7fELF") {
                                raw.push((b, 0.0));
                                taken += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    // negatives: README text
    if let Ok(t) = std::fs::read("README.md").or_else(|_| std::fs::read(dist_dir.join("README.txt"))) {
        raw.push((t.clone(), 0.0));
        let mut v = t;
        v.resize(v.len() + 777, b'\n');
        raw.push((v, 0.0));
    }

    // positives: fixture + overlay variants
    if let Some(fx) = &fixtures {
        if let Ok(b) = std::fs::read(fx) {
            raw.push((b.clone(), 1.0));
            for _ in 0..2 {
                let mut v = b.clone();
                let n = rng.range(32 * 1024, 128 * 1024);
                v.extend(rand_bytes(&mut rng, n));
                raw.push((v, 1.0));
            }
        }
    }
    // positives: test_samples
    if let Some(sd) = &samples_dir {
        for n in ["fake_trojan.bin", "eicar.txt"] {
            if let Ok(b) = std::fs::read(sd.join(n)) {
                raw.push((b.clone(), 1.0));
                let mut v = b;
                v.extend(rand_bytes(&mut rng, 4096));
                raw.push((v, 1.0));
            }
        }
    }
    // positives: mutants of clean PEs
    for pe in &clean_pes {
        // 1: big random overlay (packed dropper)
        let mut v = pe.clone();
        let n = rng.range(96 * 1024, 224 * 1024);
        v.extend(rand_bytes(&mut rng, n));
        raw.push((v, 1.0));
        // 2: RWX section + suspicious strings
        let mut v = pe.clone();
        patch_rwx(&mut v);
        v.extend(strings_block());
        raw.push((v, 1.0));
        // 3: mitigations stripped + overlay + strings
        let mut v = pe.clone();
        strip_mitigations(&mut v);
        let n = rng.range(160 * 1024, 320 * 1024);
        v.extend(rand_bytes(&mut rng, n));
        v.extend(strings_block());
        raw.push((v, 1.0));
        // 4: imports zeroed + RWX
        let mut v = pe.clone();
        zero_imports(&mut v);
        patch_rwx(&mut v);
        raw.push((v, 1.0));
        // 5: strings + small overlay
        let mut v = pe.clone();
        v.extend(strings_block());
        v.extend(rand_bytes(&mut rng, 48 * 1024));
        raw.push((v, 1.0));
        // 6: everything at once
        let mut v = pe.clone();
        patch_rwx(&mut v);
        strip_mitigations(&mut v);
        zero_imports(&mut v);
        v.extend(rand_bytes(&mut rng, 128 * 1024));
        v.extend(strings_block());
        raw.push((v, 1.0));
    }
    // positives: pure random blobs
    for _ in 0..2 {
        raw.push((rand_bytes(&mut rng, 384 * 1024), 1.0));
    }

    // negatives: pure zero blobs (empty-ish files)
    for _ in 0..6 {
        raw.push((vec![0u8; 64 * 1024], 0.0));
    }
    // positives from an external open corpus (e.g. theZoo extracts):
    // SENTINEL_ZOO_DIR points at a flat directory of unlabeled binaries
    // treated as the malware class. Deterministic stride subsample.
    let zoo_cap = 140usize;
    if let Ok(zoo_dir) = std::env::var("SENTINEL_ZOO_DIR") {
        let zd = PathBuf::from(&zoo_dir);
        if zd.is_dir() {
            let mut files: Vec<PathBuf> = std::fs::read_dir(&zd)
                .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect())
                .unwrap_or_default();
            files.sort();
            if !files.is_empty() {
                let step = (files.len() / zoo_cap).max(1);
                let mut taken = 0usize;
                let mut idx = 0usize;
                while idx < files.len() && taken < zoo_cap {
                    let p = &files[idx];
                    if let Ok(md) = std::fs::metadata(p) {
                        if md.len() > 0 && md.len() <= 64 * 1024 * 1024 {
                            if let Ok(b) = std::fs::read(p) {
                                raw.push((b, 1.0));
                                taken += 1;
                            }
                        }
                    }
                    idx += step;
                }
                println!("pretrain: из {} взято {} сэмплов внешней базы {}", files.len(), taken, zoo_dir);
            }
        }
    }

    let samples: Vec<(Vec<f32>, f32)> = raw.iter().map(|(b, y)| (features(b), *y)).collect();
    let npos = samples.iter().filter(|s| s.1 >= 0.5).count();
    let nneg = samples.len() - npos;
    println!("pretrain: {} позитивных, {} негативных образцов", npos, nneg);
    let dims = vec![FEATURE_DIM, 32, 16, 1];
    let (model, ta, ha) = train_dataset(&samples, dims, 240, 0.05, 7)?;
    println!("pretrain: train acc {:.1}% · holdout acc {:.1}%", ta * 100.0, ha * 100.0);
    std::fs::write(out_path, model.to_bytes()).map_err(|e| e.to_string())?;
    println!("pretrain: модель записана в {}", out_path.display());

    // eval probes
    let probes: Vec<(&str, PathBuf)> = vec![
        ("fixture pe_rwx", fixtures.clone().unwrap_or_default()),
        ("clean aether.exe", dist_dir.join("aether.exe")),
        ("clean Setup.exe", dist_dir.join("SentinelAV-Setup.exe")),
        ("eicar", samples_dir.as_ref().map(|d| d.join("eicar.txt")).unwrap_or_default()),
        ("fake_trojan", samples_dir.as_ref().map(|d| d.join("fake_trojan.bin")).unwrap_or_default()),
        ("/bin/ls", PathBuf::from("/bin/ls")),
        ("README", PathBuf::from("README.md")),
    ];
    for (name, p) in probes {
        if p.is_file() {
            if let Ok(b) = std::fs::read(&p) {
                let prob = model.predict(&features(&b));
                println!("  probe {:<24} p={:.3} ({})", name, prob, verdict_of(prob));
            }
        }
    }
    Ok(())
}

/* ---------------- CLI ---------------- */

fn nn_usage() {
    println!("aether nn predict <файлы...>                 Оценка файлов нейросетью");
    println!("aether nn train --malware <dir> --clean <dir> [--epochs N] [--out <файл>]");
    println!("                                                   Обучить модель на своих коллекциях");
    println!("aether nn pretrain [--out src/neural_weights.bin]  Сгенерировать встроенные веса (dev)");
    println!("aether nn info                              Сведения о текущей модели");
}

pub fn run_cli(args: &[String]) -> ExitCode {
    match args.get(0).map(|s| s.as_str()) {
        Some("predict") => {
            if args.len() < 2 {
                nn_usage();
                return ExitCode::from(2);
            }
            if global_model().is_none() {
                eprintln!("[X] Модель недоступна (нет пользовательской и встроенной)");
                return ExitCode::FAILURE;
            }
            let mut bad = false;
            for f in &args[1..] {
                match predict_path(Path::new(f)) {
                    Ok(p) => {
                        println!("{:.3} {} {}", p, verdict_of(p), f);
                        if p >= 0.85 {
                            bad = true;
                        }
                    }
                    Err(e) => eprintln!("[X] {}", e),
                }
            }
            if bad { ExitCode::from(1) } else { ExitCode::SUCCESS }
        }
        Some("train") => {
            let mut malware: Option<PathBuf> = None;
            let mut clean: Option<PathBuf> = None;
            let mut epochs = 80usize;
            let mut out: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--malware" => { malware = args.get(i + 1).map(PathBuf::from); i += 2; }
                    "--clean" => { clean = args.get(i + 1).map(PathBuf::from); i += 2; }
                    "--epochs" => { epochs = args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or(epochs); i += 2; }
                    "--out" => { out = args.get(i + 1).map(PathBuf::from); i += 2; }
                    _ => { i += 1; }
                }
            }
            let (malware, clean) = match (malware, clean) {
                (Some(m), Some(c)) => (m, c),
                _ => {
                    eprintln!("[X] Нужны --malware <dir> и --clean <dir>");
                    return ExitCode::from(2);
                }
            };
            let mut samples = load_dir_samples(&malware, 1.0, 4000);
            let clean_samples = load_dir_samples(&clean, 0.0, 4000);
            println!("Образцы: malware={}, clean={}", samples.len(), clean_samples.len());
            samples.extend(clean_samples);
            match train_dataset(&samples, vec![FEATURE_DIM, 32, 16, 1], epochs, 0.05, 7) {
                Ok((model, ta, ha)) => {
                    println!("train acc {:.1}% · holdout acc {:.1}%", ta * 100.0, ha * 100.0);
                    let dest = out.unwrap_or_else(model_path);
                    if let Some(parent) = dest.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    match std::fs::write(&dest, model.to_bytes()) {
                        Ok(()) => {
                            println!("Модель сохранена в {} (перезапустите GUI/сканер, чтобы подхватить)", dest.display());
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("[X] {}", e);
                            ExitCode::FAILURE
                        }
                    }
                }
                Err(e) => {
                    eprintln!("[X] {}", e);
                    ExitCode::FAILURE
                }
            }
        }
        Some("pretrain") => {
            let mut out = PathBuf::from("src/neural_weights.bin");
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--out" {
                    if let Some(v) = args.get(i + 1) {
                        out = PathBuf::from(v);
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            match pretrain(&out) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("[X] {}", e);
                    ExitCode::FAILURE
                }
            }
        }
        Some("info") => {
            let info = model_info();
            if !info.present {
                println!("Модель: отсутствует (нет neural_model.bin и встроенных весов)");
                return ExitCode::FAILURE;
            }
            println!("Модель: {} · dims={:?} · malware={} clean={} · обучена {}", info.source, info.dims, info.pos, info.neg, info.trained_at);
            ExitCode::SUCCESS
        }
        _ => {
            nn_usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn features_len_and_no_panic() {
        assert_eq!(features(&[]).len(), FEATURE_DIM);
        assert_eq!(features(b"MZ hello").len(), FEATURE_DIM);
        let big = vec![7u8; 100_000];
        let f = features(&big);
        assert_eq!(f.len(), FEATURE_DIM);
        assert!(f.iter().all(|v| v.is_finite()));
    }

    #[test]
    fn count_ci_ok() {
        assert_eq!(count_ci(b"xxHTTP://yy http://", b"http://"), 2);
        assert_eq!(count_ci(b"abc", b"abcdef"), 0);
    }

    #[test]
    fn model_bytes_roundtrip() {
        let mut rng = Lcg(3);
        let m = Model::rand(vec![FEATURE_DIM, 8, 1], &mut rng);
        let x = features(b"hello neural world");
        let p1 = m.predict(&x);
        let back = Model::from_bytes(&m.to_bytes()).expect("roundtrip");
        let p2 = back.predict(&x);
        assert!((p1 - p2).abs() < 1e-6);
        assert!(Model::from_bytes(b"junk").is_none());
        assert!(Model::from_bytes(&[]).is_none());
    }

    #[test]
    fn training_learns_separable() {
        let mut rng = Lcg(11);
        let mut samples: Vec<(Vec<f32>, f32)> = Vec::new();
        for _ in 0..40 {
            let mut x = vec![0.0f32; FEATURE_DIM];
            for v in x.iter_mut() {
                *v = rng.f01() * 0.2;
            }
            x[5] = 0.1 + rng.f01() * 0.2;
            samples.push((x, 0.0));
        }
        for _ in 0..40 {
            let mut x = vec![0.0f32; FEATURE_DIM];
            for v in x.iter_mut() {
                *v = rng.f01() * 0.2;
            }
            x[5] = 0.7 + rng.f01() * 0.3;
            samples.push((x, 1.0));
        }
        let (_m, ta, ha) = train_dataset(&samples, vec![FEATURE_DIM, 16, 1], 40, 0.08, 5).expect("train");
        assert!(ta > 0.85 && ha > 0.8, "train={} holdout={}", ta, ha);
    }
}
