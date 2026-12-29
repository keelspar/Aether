//! Encrypted password vault (local, offline):
//!   key  = PBKDF2-HMAC-SHA512(master password, salt, 60k) -> 64 bytes
//!   enc  = ChaCha20(key[..32], nonce) XOR stream cipher
//!   mac  = HMAC-SHA512(key[32..], header || ciphertext)[..32] (encrypt-then-MAC)
//! File: "SVLT" | ver=1 | salt[16] | nonce[12] | ciphertext | tag[32]
//! Plaintext is JSON: {"entries":[{name,user,pass,url,note,totp}, ...]}

use std::fs;
use std::path::PathBuf;

use crate::json;

const MAGIC: &[u8; 4] = b"SVLT";
const VER: u8 = 1;
const KDF_ITERS: u32 = 60_000;

pub fn vault_path() -> PathBuf {
    crate::data_dir().join("vault.enc")
}

#[derive(Debug, Clone, Default)]
pub struct Entry {
    pub name: String,
    pub user: String,
    pub pass: String,
    pub url: String,
    pub note: String,
    pub totp: String, // base32 secret, may be empty
}

/* ---------------- ChaCha20 ---------------- */

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha_block(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    let mut st = [0u32; 16];
    st[0..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        st[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    st[12] = counter;
    for i in 0..3 {
        st[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let orig = st;
    for _ in 0..10 {
        quarter_round(&mut st, 0, 4, 8, 12);
        quarter_round(&mut st, 1, 5, 9, 13);
        quarter_round(&mut st, 2, 6, 10, 14);
        quarter_round(&mut st, 3, 7, 11, 15);
        quarter_round(&mut st, 0, 5, 10, 15);
        quarter_round(&mut st, 1, 6, 11, 12);
        quarter_round(&mut st, 2, 7, 8, 13);
        quarter_round(&mut st, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = st[i].wrapping_add(orig[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&v);
    }
    out
}

fn chacha_xor(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter: u32 = 0;
    for chunk in data.chunks_mut(64) {
        let ks = chacha_block(key, nonce, counter);
        counter = counter.wrapping_add(1);
        for i in 0..chunk.len() {
            chunk[i] ^= ks[i];
        }
    }
}

/* ---------------- KDF ---------------- */

pub fn derive_key(master: &str, salt: &[u8]) -> [u8; 64] {
    // PBKDF2-HMAC-SHA512, dkLen = hLen = 64 -> a single block.
    let mut msg = Vec::with_capacity(salt.len() + 4);
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u = crate::totp::hmac_sha512(master.as_bytes(), &msg);
    let mut t = u;
    for _ in 1..KDF_ITERS {
        u = crate::totp::hmac_sha512(master.as_bytes(), &u);
        for i in 0..64 {
            t[i] ^= u[i];
        }
    }
    t
}

/* ---------------- serialize ---------------- */

fn entries_to_json(entries: &[Entry]) -> String {
    let mut s = String::from("{\"entries\":[");
    for (i, e) in entries.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"name\":\"{}\",\"user\":\"{}\",\"pass\":\"{}\",\"url\":\"{}\",\"note\":\"{}\",\"totp\":\"{}\"}}",
            json::escape(&e.name),
            json::escape(&e.user),
            json::escape(&e.pass),
            json::escape(&e.url),
            json::escape(&e.note),
            json::escape(&e.totp)
        ));
    }
    s.push_str("]}");
    s
}

fn entries_from_json(text: &str) -> Result<Vec<Entry>, String> {
    let root = json::parse(text)?;
    let arr = root
        .get("entries")
        .and_then(|v| v.as_arr())
        .ok_or("vault: no entries array")?;
    let mut out = Vec::new();
    for it in arr {
        let g = |k: &str| it.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        out.push(Entry {
            name: g("name"),
            user: g("user"),
            pass: g("pass"),
            url: g("url"),
            note: g("note"),
            totp: g("totp"),
        });
    }
    Ok(out)
}

/* ---------------- load / save ---------------- */

pub fn exists() -> bool {
    vault_path().exists()
}

pub fn load(master: &str) -> Result<Vec<Entry>, String> {
    let raw = fs::read(vault_path()).map_err(|e| format!("vault not found: {}", e))?;
    decrypt(master, &raw).and_then(|pt| entries_from_json(&pt))
}

fn decrypt(master: &str, raw: &[u8]) -> Result<String, String> {
    let head = 4 + 1 + 16 + 12;
    if raw.len() < head + 32 {
        return Err("vault: file too short".into());
    }
    if &raw[..4] != MAGIC {
        return Err("vault: bad magic".into());
    }
    if raw[4] != VER {
        return Err("vault: unsupported version".into());
    }
    let salt = &raw[5..21];
    let nonce: [u8; 12] = raw[21..33].try_into().unwrap();
    let ct: &[u8] = &raw[head..raw.len() - 32];
    let tag: &[u8] = &raw[raw.len() - 32..];
    let key = derive_key(master, salt);
    let mut mac_data = Vec::with_capacity(head + ct.len());
    mac_data.extend_from_slice(&raw[..head]);
    mac_data.extend_from_slice(ct);
    let expect = crate::totp::hmac_sha512(&key[32..], &mac_data);
    if expect[..32] != tag[..32] {
        return Err("vault: wrong master password or corrupted file".into());
    }
    let mut key32 = [0u8; 32];
    key32.copy_from_slice(&key[..32]);
    let mut pt = ct.to_vec();
    chacha_xor(&key32, &nonce, &mut pt);
    String::from_utf8(pt).map_err(|_| "vault: plaintext not UTF-8".to_string())
}

pub fn save(master: &str, entries: &[Entry]) -> Result<(), String> {
    let path = vault_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let salt: Vec<u8> = crate::cleaner::rand_bytes(16);
    let nonce_vec = crate::cleaner::rand_bytes(12);
    let nonce: [u8; 12] = nonce_vec[..12].try_into().unwrap();
    let key = derive_key(master, &salt);
    let mut key32 = [0u8; 32];
    key32.copy_from_slice(&key[..32]);
    let mut ct = entries_to_json(entries).into_bytes();
    chacha_xor(&key32, &nonce, &mut ct);
    let mut header = Vec::new();
    header.extend_from_slice(MAGIC);
    header.push(VER);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let mut mac_data = header.clone();
    mac_data.extend_from_slice(&ct);
    let tag = crate::totp::hmac_sha512(&key[32..], &mac_data);
    let mut out = header;
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag[..32]);
    // Atomic-ish write: tmp + rename.
    let tmp = path.with_extension("enc.tmp");
    fs::write(&tmp, &out).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    Ok(())
}

/* ---------------- CLI ---------------- */

fn master_from_env() -> Result<String, String> {
    match std::env::var("SENTINEL_VAULT_PW") {
        Ok(v) if !v.is_empty() => Ok(v),
        _ => Err("Укажите мастер-пароль в переменной окружения SENTINEL_VAULT_PW".into()),
    }
}

fn totp_of(e: &Entry) -> String {
    if e.totp.is_empty() {
        return String::new();
    }
    match crate::totp::totp_now(&e.totp) {
        Ok((code, left)) => format!("{} (обновление через {}с)", code, left),
        Err(err) => format!("ошибка TOTP: {}", err),
    }
}

pub fn run_cli(args: &[String]) -> std::process::ExitCode {
    use std::process::ExitCode;
    let master = match master_from_env() {
        Ok(m) => m,
        Err(e) => {
            eprintln!("[X] {}", e);
            return ExitCode::from(2);
        }
    };
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("");
    let rest = &args[1..];
    let fail = |e: String| -> ExitCode {
        eprintln!("[X] {}", e);
        ExitCode::FAILURE
    };
    match cmd {
        "init" => {
            if exists() {
                eprintln!("[X] Сейф уже существует: {}", vault_path().display());
                return ExitCode::FAILURE;
            }
            match save(&master, &[]) {
                Ok(()) => {
                    println!("[OK] Сейф создан: {}", vault_path().display());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "add" => {
            if rest.len() < 3 {
                eprintln!("Usage: vault add <name> <user> <password> [url] [totp-secret]");
                return ExitCode::from(2);
            }
            let entry = Entry {
                name: rest[0].clone(),
                user: rest[1].clone(),
                pass: rest[2].clone(),
                url: rest.get(3).cloned().unwrap_or_default(),
                note: String::new(),
                totp: rest.get(4).cloned().unwrap_or_default(),
            };
            match load(&master).and_then(|mut es| {
                es.retain(|x| x.name != entry.name);
                es.push(entry);
                save(&master, &es)
            }) {
                Ok(()) => {
                    println!("[OK] Запись сохранена");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "list" => match load(&master) {
            Ok(es) => {
                if es.is_empty() {
                    println!("Сейф пуст. Добавьте: vault add <name> <user> <password>");
                }
                for e in &es {
                    println!("{:<24} {:<32} {}", e.name, e.user, e.url);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        "show" => {
            let name = match rest.first() {
                Some(n) => n.clone(),
                None => {
                    eprintln!("Usage: vault show <name>");
                    return ExitCode::from(2);
                }
            };
            match load(&master) {
                Ok(es) => match es.iter().find(|e| e.name == name) {
                    Some(e) => {
                        println!("Имя:      {}", e.name);
                        println!("Логин:    {}", e.user);
                        println!("Пароль:   {}", e.pass);
                        if !e.url.is_empty() {
                            println!("URL:      {}", e.url);
                        }
                        if !e.note.is_empty() {
                            println!("Заметка:  {}", e.note);
                        }
                        if !e.totp.is_empty() {
                            println!("TOTP:     {}", totp_of(e));
                        }
                        ExitCode::SUCCESS
                    }
                    None => fail(format!("запись '{}' не найдена", name)),
                },
                Err(e) => fail(e),
            }
        }
        "del" => {
            let name = match rest.first() {
                Some(n) => n.clone(),
                None => {
                    eprintln!("Usage: vault del <name>");
                    return ExitCode::from(2);
                }
            };
            match load(&master).and_then(|mut es| {
                let before = es.len();
                es.retain(|e| e.name != name);
                if es.len() == before {
                    return Err(format!("запись '{}' не найдена", name));
                }
                save(&master, &es)
            }) {
                Ok(()) => {
                    println!("[OK] Удалено");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "totp" => {
            let name = match rest.first() {
                Some(n) => n.clone(),
                None => {
                    eprintln!("Usage: vault totp <name>");
                    return ExitCode::from(2);
                }
            };
            match load(&master) {
                Ok(es) => match es.iter().find(|e| e.name == name && !e.totp.is_empty()) {
                    Some(e) => {
                        println!("{}", totp_of(e));
                        ExitCode::SUCCESS
                    }
                    None => fail(format!("нет TOTP-секрета у '{}'", name)),
                },
                Err(e) => fail(e),
            }
        }
        _ => {
            eprintln!("Usage: vault init|add|list|show|del|totp ...  (SENTINEL_VAULT_PW=<master>)");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chacha_rfc8439() {
        // RFC 8439 section 2.3.2 block-function test vector.
        let mut key = [0u8; 32];
        for i in 0..32 {
            key[i] = i as u8;
        }
        let nonce: [u8; 12] = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let block = chacha_block(&key, &nonce, 1);
        let expect: [u8; 16] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71,
            0xc4,
        ];
        assert_eq!(&block[..16], &expect);
    }

    #[test]
    fn json_roundtrip() {
        let es = vec![Entry {
            name: "a\"b".into(),
            user: "u\\".into(),
            pass: "p/ss".into(),
            url: String::new(),
            note: "n".into(),
            totp: "JBSWY3DP".into(),
        }];
        let back = entries_from_json(&entries_to_json(&es)).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].name, "a\"b");
        assert_eq!(back[0].pass, "p/ss");
        assert_eq!(back[0].totp, "JBSWY3DP");
    }
}

/* ---------------- file encryption (SVFC) ---------------- */

const FC_MAGIC: &[u8; 4] = b"SVFC";

pub fn encrypt_bytes(master: &str, plaintext: &[u8]) -> Vec<u8> {
    let salt: Vec<u8> = crate::cleaner::rand_bytes(16);
    let nonce_vec = crate::cleaner::rand_bytes(12);
    let nonce: [u8; 12] = nonce_vec[..12].try_into().unwrap();
    let key = derive_key(master, &salt);
    let mut key32 = [0u8; 32];
    key32.copy_from_slice(&key[..32]);
    let mut ct = plaintext.to_vec();
    chacha_xor(&key32, &nonce, &mut ct);
    let mut header = Vec::new();
    header.extend_from_slice(FC_MAGIC);
    header.push(VER);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let mut mac_data = header.clone();
    mac_data.extend_from_slice(&ct);
    let tag = crate::totp::hmac_sha512(&key[32..], &mac_data);
    let mut out = header;
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag[..32]);
    out
}

pub fn decrypt_bytes(master: &str, raw: &[u8]) -> Result<Vec<u8>, String> {
    let head = 4 + 1 + 16 + 12;
    if raw.len() < head + 32 {
        return Err("file too short / not an SVFC file".into());
    }
    if &raw[..4] != FC_MAGIC {
        return Err("bad magic: файл не является зашифрованным Sentinel (SVFC)".into());
    }
    if raw[4] != VER {
        return Err("unsupported SVFC version".into());
    }
    let salt = &raw[5..21];
    let nonce: [u8; 12] = raw[21..33].try_into().unwrap();
    let ct: &[u8] = &raw[head..raw.len() - 32];
    let tag: &[u8] = &raw[raw.len() - 32..];
    let key = derive_key(master, &salt);
    let mut mac_data = Vec::with_capacity(head + ct.len());
    mac_data.extend_from_slice(&raw[..head]);
    mac_data.extend_from_slice(ct);
    let expect = crate::totp::hmac_sha512(&key[32..], &mac_data);
    if expect[..32] != tag[..32] {
        return Err("wrong password or corrupted file".into());
    }
    let mut key32 = [0u8; 32];
    key32.copy_from_slice(&key[..32]);
    let mut pt = ct.to_vec();
    chacha_xor(&key32, &nonce, &mut pt);
    Ok(pt)
}

fn file_pw() -> Result<String, String> {
    std::env::var("SENTINEL_FILE_PW")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var("SENTINEL_VAULT_PW").ok().filter(|v| !v.is_empty()))
        .ok_or("Укажите пароль шифрования: SENTINEL_FILE_PW=<пароль>".into())
}

pub fn run_filecrypt_cli(args: &[String], encrypt: bool) -> std::process::ExitCode {
    use std::process::ExitCode;
    let pw = match file_pw() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[X] {}", e);
            return ExitCode::from(2);
        }
    };
    let force = args.iter().any(|a| a == "--force");
    let shred_after = args.iter().any(|a| a == "--shred-after");
    let path = match args.iter().find(|a| !a.starts_with("--")) {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("Usage: {} <файл> [--force] [--shred-after]", if encrypt { "encrypt" } else { "decrypt" });
            return ExitCode::from(2);
        }
    };
    let data = match fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[X] {}: {}", path.display(), e);
            return ExitCode::FAILURE;
        }
    };
    if encrypt {
        let out_path = {
            let mut s = path.clone().into_os_string();
            s.push(".enc");
            PathBuf::from(s)
        };
        if out_path.exists() && !force {
            eprintln!("[X] {} уже существует (добавьте --force)", out_path.display());
            return ExitCode::FAILURE;
        }
        let enc = encrypt_bytes(&pw, &data);
        match fs::write(&out_path, &enc) {
            Ok(()) => {
                println!("[OK] {} → {} ({} Б)", path.display(), out_path.display(), enc.len());
                if shred_after {
                    match crate::cleaner::shred_file(&path, 3) {
                        Ok(_) => println!("[shred] оригинал уничтожен"),
                        Err(e) => eprintln!("[!] shred оригинала не удался: {}", e),
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[X] {}", e);
                ExitCode::FAILURE
            }
        }
    } else {
        let out_path = if path.to_string_lossy().ends_with(".enc") {
            let s = path.to_string_lossy();
            PathBuf::from(&s[..s.len() - 4])
        } else {
            let mut s2 = path.clone().into_os_string();
            s2.push(".dec");
            PathBuf::from(s2)
        };
        if out_path.exists() && !force {
            eprintln!("[X] {} уже существует (добавьте --force)", out_path.display());
            return ExitCode::FAILURE;
        }
        match decrypt_bytes(&pw, &data).and_then(|pt| {
            fs::write(&out_path, &pt).map_err(|e| e.to_string())?;
            Ok(pt.len())
        }) {
            Ok(n) => {
                println!("[OK] {} → {} ({} Б)", path.display(), out_path.display(), n);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[X] {}", e);
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(test)]
mod tests2 {
    use super::{decrypt_bytes, encrypt_bytes};

    #[test]
    fn filecrypt_roundtrip() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let enc = encrypt_bytes("pw123456", &data);
        assert!(enc.starts_with(b"SVFC"));
        assert_ne!(enc[33..40], data[0..7]);
        let dec = decrypt_bytes("pw123456", &enc).unwrap();
        assert_eq!(dec, data);
        assert!(decrypt_bytes("wrong", &enc).is_err());
    }
}
