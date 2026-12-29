//! Network helpers. The detection engine itself never touches the network;
//! the updater / CVE checker / self-updater shell out to the OS's own
//! `curl`/`wget` (the same tools a human would use), keeping the binary
//! dependency-free.

use std::io::Write;
use std::process::{Command, Stdio};

const UA: &str = "SentinelAV (antivirus update client)";

/// Download a URL's body (following redirects). Returns raw bytes.
pub fn download(url: &str) -> Result<Vec<u8>, String> {
    if let Ok(out) = Command::new("curl")
        .args(["-fsSL", "--max-time", "300", "-A", UA, url])
        .output()
    {
        if out.status.success() && !out.stdout.is_empty() {
            return Ok(out.stdout);
        }
    }
    if let Ok(out) = Command::new("wget")
        .args(["-qO", "-", "-T", "300", "-U", UA, url])
        .output()
    {
        if out.status.success() && !out.stdout.is_empty() {
            return Ok(out.stdout);
        }
    }
    Err("no working downloader (curl/wget) or network unreachable".into())
}

/// POST a JSON body and return the response bytes.
pub fn download_post_json(url: &str, body: &str) -> Result<Vec<u8>, String> {
    // curl, body via stdin (--data-binary @-).
    match Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "120",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(mut child) => {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(body.as_bytes());
            }
            if let Ok(out) = child.wait_with_output() {
                if out.status.success() && !out.stdout.is_empty() {
                    return Ok(out.stdout);
                }
            }
        }
        Err(_) => {}
    }
    // wget fallback: --post-file=- reads the body from stdin.
    match Command::new("wget")
        .args([
            "-qO",
            "-",
            "-T",
            "120",
            "--post-file=-",
            "--header=Content-Type: application/json",
            url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(mut child) => {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(body.as_bytes());
            }
            if let Ok(out) = child.wait_with_output() {
                if out.status.success() && !out.stdout.is_empty() {
                    return Ok(out.stdout);
                }
            }
        }
        Err(_) => {}
    }
    Err("POST request failed (curl/wget) or network unreachable".into())
}

/// Decode an even-length hex string (either case) into bytes.
pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("hex string has odd length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_val(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err("invalid hex character".into()),
    }
}
