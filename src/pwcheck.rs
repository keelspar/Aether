//! Password breach check using the Have I Been Pwned Pwned Passwords
//! k-anonymity API: only the first 5 hex chars of the SHA-1 are sent;
//! the full hash never leaves this machine. No API key required.
//! Also a local strength estimate (charset entropy, no network).

use crate::sha1::sha1_hex;

pub fn parse_range(body: &str, suffix_upper: &str) -> u32 {
    for line in body.lines() {
        let line = line.trim();
        if line.len() > suffix_upper.len() && line[..suffix_upper.len()].eq_ignore_ascii_case(suffix_upper) {
            let rest = &line[suffix_upper.len()..];
            if let Some(count) = rest.strip_prefix(':') {
                return count.trim().parse().unwrap_or(0);
            }
        }
    }
    0
}

/// Returns how many times this password appears in known breaches (0 = not found).
pub fn check_password(pw: &str) -> Result<u32, String> {
    let sha = sha1_hex(pw.as_bytes()).to_uppercase();
    let (prefix, suffix) = sha.split_at(5);
    let url = format!("https://api.pwnedpasswords.com/range/{}", prefix);
    let body = crate::vt::run_curl(&[
        "-s".into(),
        "-m".into(),
        "20".into(),
        "-H".into(),
        "User-Agent: SentinelAV/0.6".into(),
        url,
    ])?;
    Ok(parse_range(&body, suffix))
}

pub fn strength(pw: &str) -> (u32, &'static str) {
    let len = pw.chars().count() as f64;
    let mut pool: f64 = 0.0;
    if pw.chars().any(|c| c.is_lowercase()) {
        pool += 26.0;
    }
    if pw.chars().any(|c| c.is_uppercase()) {
        pool += 26.0;
    }
    if pw.chars().any(|c| c.is_ascii_digit()) {
        pool += 10.0;
    }
    if pw.chars().any(|c| !c.is_alphanumeric()) {
        pool += 33.0;
    }
    if pw.chars().any(|c| !c.is_ascii()) {
        pool += 40.0;
    }
    let bits = if pool > 0.0 { len * pool.log2() } else { 0.0 };
    let score = if bits < 28.0 {
        0
    } else if bits < 36.0 {
        1
    } else if bits < 60.0 {
        2
    } else if bits < 90.0 {
        3
    } else {
        4
    };
    let label = ["очень слабый", "слабый", "средний", "сильный", "отличный"][score as usize];
    (score, label)
}

pub fn run_cli(args: &[String]) -> std::process::ExitCode {
    use std::process::ExitCode;
    let pw = match args.first() {
        Some(p) => p.clone(),
        None => match std::env::var("SENTINEL_PW") {
            Ok(v) if !v.is_empty() => v,
            _ => {
                eprintln!("Usage: sentinel-av pwcheck <пароль>   (или env SENTINEL_PW)");
                eprintln!("Примечание: аргумент виден в истории shell; для GUI используйте поле ввода на странице «Защита сети».");
                return ExitCode::from(2);
            }
        },
    };
    let (score, label) = strength(&pw);
    println!("Надёжность: {} ({}/4, ~{} бит энтропии)", label, score, (pw.chars().count() as f64 * 10.0) as u64);
    match check_password(&pw) {
        Ok(0) => {
            println!("[OK] Пароль не найден в breach-базах HIBP.");
            if score < 2 {
                println!("[!] Но надёжность низкая — такой пароль подберут полным перебором.");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Ok(n) => {
            println!("[ВНИМАНИЕ] Пароль встречался в утечках {} раз(а)! Немедленно сменить везде, где использовался.", n);
            crate::history::record("pwcheck", "", &format!("password seen {} times in breaches", n), "alert");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("[X] Не удалось проверить по HIBP: {}", e);
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_parse() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let body = "013BD01662F48A3E1C2A8D2B4A5C6E7F8091A2B3:5\n6CF8331B7EE68FD8:9545822\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:1\n";
        assert_eq!(parse_range(body, "6CF8331B7EE68FD8"), 9545822);
        assert_eq!(parse_range(body, "DEADBEEFDEADBEEFDEADBEEFDEADBEEF"), 0);
    }

    #[test]
    fn strength_levels() {
        assert_eq!(strength("abc").0, 0);
        assert!(strength("Tr0ub4dor&3xample-long").0 >= 3);
        assert!(strength("xK9!mQ2$vL8#nR5@pZ7!").0 == 4);
    }
}
