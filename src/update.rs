//! `update` command: pull current signatures from several threat-intel /
//! antivirus sources and compile them into one integrity-checked database.
//!
//! Design note: the detection *engine* stays pure, dependency-free Rust (so it
//! can't be a supply-chain or memory-safety hole). Only this updater talks to
//! the network, and it does so through the OS's own `curl`/`wget` — trusted,
//! already-present tools — rather than pulling in an HTTP/TLS dependency.

use std::collections::HashSet;
use std::fs;

use crate::net::download;
use crate::sha256::sha256_hex;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Algo {
    Sha256,
    Sha1,
    Md5,
    String,
    Pattern,
}

struct Sig {
    algo: Algo,
    hash: String,
    name: String,
}

#[derive(Clone, Copy)]
enum SourceKind {
    ThreatDefenceSha256,
    ThreatDefenceMd5,
    BotvrijSha256,
    BotvrijSha1,
    BotvrijMd5,
    ClamAvCvd,
    UrlhausSha256,
}

struct Source {
    name: &'static str,
    url: &'static str,
    kind: SourceKind,
}

/// The upstream feeds Aether aggregates. Each is a distinct vendor/feed,
/// so the resulting database is a multi-source ("several antivirus") database.
const SOURCES: &[Source] = &[
    Source {
        name: "ThreatDefence",
        url: "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/feeds/sha256.txt",
        kind: SourceKind::ThreatDefenceSha256,
    },
    Source {
        name: "ThreatDefence",
        url: "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/feeds/md5.txt",
        kind: SourceKind::ThreatDefenceMd5,
    },
    Source {
        name: "botvrij.eu (NCSC)",
        url: "https://www.botvrij.eu/data/ioclist.sha256",
        kind: SourceKind::BotvrijSha256,
    },
    Source {
        name: "botvrij.eu (NCSC)",
        url: "https://www.botvrij.eu/data/ioclist.sha1",
        kind: SourceKind::BotvrijSha1,
    },
    Source {
        name: "botvrij.eu (NCSC)",
        url: "https://www.botvrij.eu/data/ioclist.md5",
        kind: SourceKind::BotvrijMd5,
    },
    Source {
        name: "ClamAV (multi-vendor)",
        url: "https://database.clamav.net/daily.cvd",
        kind: SourceKind::ClamAvCvd,
    },
    Source {
        name: "Abuse.ch URLhaus",
        url: "https://urlhaus.abuse.ch/downloads/text_reduced/",
        kind: SourceKind::UrlhausSha256,
    },
];

struct SourceReport {
    name: String,
    url: String,
    status: String,
    count: usize,
}

/// Run the update: fetch every source, merge, write the database.
pub fn run_update() -> std::process::ExitCode {
    println!("Aether — updating signature database");
    println!("=========================================");

    // Always keep our built-in test/self-test signatures so `selfcheck` stays green.
    let mut sigs: Vec<Sig> = builtin_signatures();
    let mut seen: HashSet<(Algo, String)> = sigs
        .iter()
        .map(|s| (s.algo, s.hash.clone()))
        .collect();

    let mut reports: Vec<SourceReport> = Vec::new();

    for src in SOURCES {
        print!("  fetching {} ... ", src.name);
        match download(src.url) {
            Ok(bytes) => match parse_source(src.kind, &bytes) {
                Ok(mut parsed) => {
                    let before = sigs.len();
                    for s in parsed.drain(..) {
                        if seen.insert((s.algo, s.hash.clone())) {
                            sigs.push(s);
                        }
                    }
                    let added = sigs.len() - before;
                    println!("ok (+{} unique)", added);
                    reports.push(SourceReport {
                        name: src.name.to_string(),
                        url: src.url.to_string(),
                        status: "ok".into(),
                        count: added,
                    });
                }
                Err(e) => {
                    println!("parse error: {}", e);
                    reports.push(SourceReport {
                        name: src.name.to_string(),
                        url: src.url.to_string(),
                        status: format!("parse error: {}", e),
                        count: 0,
                    });
                }
            },
            Err(e) => {
                println!("unreachable ({})", e);
                reports.push(SourceReport {
                    name: src.name.to_string(),
                    url: src.url.to_string(),
                    status: format!("unreachable: {}", e),
                    count: 0,
                });
            }
        }
    }

    // Refresh the DNS blocklist used by dns-filter / dns-check / GUI.
    {
        let dns_url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts";
        print!("  fetching DNS blocklist (StevenBlack) ... ");
        match download(dns_url) {
            Ok(bytes) => {
                let domains = crate::dns_filter::parse_hosts_content(&bytes);
                if domains.is_empty() {
                    println!("empty response - keeping existing list");
                    reports.push(SourceReport {
                        name: "StevenBlack hosts (DNS)".into(),
                        url: dns_url.into(),
                        status: "empty response".into(),
                        count: 0,
                    });
                } else {
                    let mut text = String::from(
                        "# Aether DNS blocklist\n\
# Source: StevenBlack hosts (https://github.com/StevenBlack/hosts)\n",
                    );
                    for d in &domains {
                        text.push_str(d);
                        text.push('\n');
                    }
                    match fs::write(crate::dns_filter::blocklist_path(), text) {
                        Ok(()) => {
                            println!("ok ({} domains)", domains.len());
                            reports.push(SourceReport {
                                name: "StevenBlack hosts (DNS)".into(),
                                url: dns_url.into(),
                                status: "ok".into(),
                                count: domains.len(),
                            });
                        }
                        Err(e) => {
                            println!("write error: {}", e);
                            reports.push(SourceReport {
                                name: "StevenBlack hosts (DNS)".into(),
                                url: dns_url.into(),
                                status: format!("write error: {}", e),
                                count: 0,
                            });
                        }
                    }
                }
            }
            Err(e) => {
                println!("unreachable ({})", e);
                reports.push(SourceReport {
                    name: "StevenBlack hosts (DNS)".into(),
                    url: dns_url.into(),
                    status: format!("unreachable: {}", e),
                    count: 0,
                });
            }
        }
    }

    // Write the merged database.
    match write_database(&sigs) {
        Ok(path) => {
            println!("\n[+] Wrote {} signatures to {}", sigs.len(), path.display());
            write_sources_manifest(&reports);
            println!("[+] Done. Run 'aether scan <path>' to use the new database.");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("\n[X] Failed to write database: {}", e);
            std::process::ExitCode::FAILURE
        }
    }
}

/// Built-in signatures that must always be present (EICAR for the engine
/// self-test, plus the fake-trojan markers used by the bundled test samples).
fn builtin_signatures() -> Vec<Sig> {
    let eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    vec![
        Sig {
            algo: Algo::Sha256,
            hash: sha256_hex(eicar.as_bytes()),
            name: "Test.EICAR".into(),
        },
        Sig {
            algo: Algo::Md5,
            hash: crate::md5::md5_hex(eicar.as_bytes()),
            name: "Test.EICAR".into(),
        },
        Sig {
            algo: Algo::Sha1,
            hash: crate::sha1::sha1_hex(eicar.as_bytes()),
            name: "Test.EICAR".into(),
        },
        Sig {
            algo: Algo::String,
            hash: eicar.to_string(),
            name: "Test.EICAR".into(),
        },
        Sig {
            algo: Algo::String,
            hash: "FAKE-TROJAN-SIGNATURE-7f3a".into(),
            name: "Test.FakeTrojan".into(),
        },
        Sig {
            algo: Algo::String,
            hash: "EVIL-PAYLOAD-MARKER-42".into(),
            name: "Test.FakeTrojan".into(),
        },
        Sig {
            algo: Algo::Pattern,
            hash: "58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A".into(),
            name: "Test.EICAR".into(),
        },
    ]
}

fn parse_source(kind: SourceKind, bytes: &[u8]) -> Result<Vec<Sig>, String> {
    match kind {
        SourceKind::ThreatDefenceSha256 => parse_hexlist(bytes, Algo::Sha256, "ThreatDefence.Malware"),
        SourceKind::ThreatDefenceMd5 => parse_hexlist(bytes, Algo::Md5, "ThreatDefence.Malware"),
        SourceKind::BotvrijSha256 => parse_botvrij(bytes, Algo::Sha256, "sha256"),
        SourceKind::BotvrijSha1 => parse_botvrij(bytes, Algo::Sha1, "sha1"),
        SourceKind::BotvrijMd5 => parse_botvrij(bytes, Algo::Md5, "md5"),
        SourceKind::ClamAvCvd => parse_clamav_cvd(bytes),
        SourceKind::UrlhausSha256 => parse_hexlist(bytes, Algo::Sha256, "URLhaus.Malware"),
    }
}

fn parse_hexlist(bytes: &[u8], algo: Algo, name: &str) -> Result<Vec<Sig>, String> {
    let want = match algo {
        Algo::Sha256 => 64,
        Algo::Sha1 => 40,
        Algo::Md5 => 32,
        Algo::String | Algo::Pattern => 0,
    };
    let mut out = Vec::new();
    for line in bytes.split(|&b| b == b'\n' || b == b'\r') {
        let line = std::str::from_utf8(line).unwrap_or("").trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Allow trailing comments / whitespace separated extra fields.
        let token = line.split_whitespace().next().unwrap_or("");
        if token.len() != want {
            continue;
        }
        if !token.bytes().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        out.push(Sig {
            algo,
            hash: token.to_ascii_lowercase(),
            name: name.into(),
        });
    }
    Ok(out)
}

/// botvrij.eu format: "<hash> # <algo> - <family>" (the family is optional).
fn parse_botvrij(bytes: &[u8], algo: Algo, tag: &str) -> Result<Vec<Sig>, String> {
    let want = match algo {
        Algo::Sha256 => 64,
        Algo::Sha1 => 40,
        Algo::Md5 => 32,
        Algo::String | Algo::Pattern => 0,
    };
    let mut out = Vec::new();
    for line in bytes.split(|&b| b == b'\n' || b == b'\r') {
        let line = std::str::from_utf8(line).unwrap_or("");
        let comment_pos = line.find('#');
        let (head, tail) = match comment_pos {
            Some(p) => (&line[..p], &line[p + 1..]),
            None => (line, ""),
        };
        let token = head.trim().split_whitespace().next().unwrap_or("");
        if token.len() != want || !token.bytes().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        // tail looks like " sha256 - <family>" after the '#'.
        let family = tail
            .find(tag)
            .and_then(|i| tail[i + tag.len()..].strip_prefix(" - "))
            .unwrap_or("")
            .trim();
        // Strip a trailing " (NNN)" counter from feed family names.
        let family = family
            .rsplit_once(" (")
            .map(|(f, _)| f)
            .unwrap_or(family)
            .trim();
        let name = if family.is_empty() {
            format!("Botvrij.{}", tag.to_uppercase())
        } else {
            format!("Botvrij.{}", family.replace(' ', "_"))
        };
        out.push(Sig {
            algo,
            hash: token.to_ascii_lowercase(),
            name,
        });
    }
    Ok(out)
}

/// Convert a ClamAV .ndb hex signature into our pattern-token string.
/// Returns None for constructs we do not support (alternation groups,
/// negations) — those patterns are skipped rather than miscompiled.
fn clamav_hex_to_pattern(hex: &str) -> Option<String> {
    if hex.contains('(') || hex.contains('!') || hex.contains('|') {
        return None;
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut chars = hex.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '?' => {
                if chars.next() != Some('?') {
                    return None;
                }
                tokens.push("??".into());
            }
            '*' => tokens.push("*".into()),
            '{' => {
                let mut inner = String::new();
                let mut closed = false;
                for nc in chars.by_ref() {
                    if nc == '}' {
                        closed = true;
                        break;
                    }
                    inner.push(nc);
                }
                if !closed {
                    return None;
                }
                tokens.push(format!("{{{}}}", inner.trim()));
            }
            c if c.is_ascii_hexdigit() => {
                let second = chars.next()?;
                if !second.is_ascii_hexdigit() {
                    return None;
                }
                let mut pair = String::new();
                pair.push(c);
                pair.push(second);
                tokens.push(pair.to_uppercase());
            }
            c if c.is_whitespace() => {}
            _ => return None,
        }
    }
    if tokens.is_empty() {
        None
    } else {
        Some(tokens.join(" "))
    }
}

/// Parse a ClamAV CVD: 512-byte header, then a zlib stream containing a tar of
/// signature files. We extract .hdb (MD5) and .hsb (SHA1) hash databases.
fn parse_clamav_cvd(bytes: &[u8]) -> Result<Vec<Sig>, String> {
    if bytes.len() < 512 {
        return Err("CVD too small".into());
    }
    let zlib_part = &bytes[512..];
    let tar = crate::archive::inflate(zlib_part, true, 400 * 1024 * 1024)
        .map_err(|e| format!("CVD inflate failed: {:?}", e))?;
    let files = parse_tar(&tar).map_err(|e| format!("CVD tar parse failed: {}", e))?;
    let mut out = Vec::new();
    for (name, content) in files {
        if name.ends_with(".hdb") {
            for line in content.split(|&b| b == b'\n') {
                let line = std::str::from_utf8(line).unwrap_or("").trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                // Format: <md5>:<size|*>:<name>
                let parts: Vec<&str> = line.splitn(3, ':').collect();
                if parts.len() == 3 {
                    out.push(Sig {
                        algo: Algo::Md5,
                        hash: parts[0].to_ascii_lowercase(),
                        name: parts[2].to_string(),
                    });
                }
            }
        } else if name.ends_with(".hsb") {
            for line in content.split(|&b| b == b'\n') {
                let line = std::str::from_utf8(line).unwrap_or("").trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let parts: Vec<&str> = line.splitn(3, ':').collect();
                if parts.len() == 3 {
                    out.push(Sig {
                        algo: Algo::Sha1,
                        hash: parts[0].to_ascii_lowercase(),
                        name: parts[2].to_string(),
                    });
                }
            }
        } else if name.ends_with(".ndb") {
            for line in content.split(|&b| b == b'\n') {
                let line = std::str::from_utf8(line).unwrap_or("").trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                // Format: <name>:<target>:<offset>:<hex-signature>:...
                let parts: Vec<&str> = line.splitn(5, ':').collect();
                if parts.len() >= 4 {
                    if let Some(pat) = clamav_hex_to_pattern(parts[3]) {
                        out.push(Sig {
                            algo: Algo::Pattern,
                            hash: pat,
                            name: parts[0].to_string(),
                        });
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Minimal tar reader (USTAR / GNU base-256 aware enough for ClamAV CVDs).
fn parse_tar(tar: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut files = Vec::new();
    let mut pos = 0usize;
    while pos + 512 <= tar.len() {
        let block = &tar[pos..pos + 512];
        if block.iter().all(|&b| b == 0) {
            break; // zero block = end of archive
        }
        let name = cstr(&block[0..100]);
        let size = parse_tar_size(&block[124..136])?;
        let typeflag = block[156];
        pos += 512;
        let rounded = ((size + 511) / 512) * 512;
        if pos + rounded > tar.len() {
            return Err("tar entry runs past end of data".into());
        }
        let content = tar[pos..pos + size].to_vec();
        pos += rounded;
        // typeflag '0' or '\0' = regular file; '7' = contiguous (also data).
        if typeflag == b'0' || typeflag == 0 || typeflag == b'7' {
            if !name.is_empty() {
                files.push((name, content));
            }
        }
    }
    Ok(files)
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).to_string()
}

fn parse_tar_size(field: &[u8]) -> Result<usize, String> {
    // GNU base-256 encoding: high bit of first byte set.
    if field[0] & 0x80 != 0 {
        let mut val: u64 = 0;
        for &b in &field[1..12] {
            val = (val << 8) | b as u64;
        }
        return Ok(val as usize);
    }
    let s = std::str::from_utf8(field).unwrap_or("").trim_matches('\0').trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8)
        .map(|v| v as usize)
        .map_err(|_| format!("bad tar size field: {:?}", s))
}

fn write_database(sigs: &[Sig]) -> Result<std::path::PathBuf, String> {
    let dir = crate::data_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }

    let mut lines: Vec<String> = vec![
        "# Aether signature database (generated by 'update')".to_string(),
        "# Format: H|<sha256>|<name>  M|<md5>|<name>  1|<sha1>|<name>  S|<string>|<name>  P|<hex-pattern>|<name>".to_string(),
        "# version: 2.1.0".to_string(),
    ];
    for s in sigs {
        match s.algo {
            Algo::Sha256 => lines.push(format!("H|{}|{}", s.hash, s.name)),
            Algo::Sha1 => lines.push(format!("1|{}|{}", s.hash, s.name)),
            Algo::Md5 => lines.push(format!("M|{}|{}", s.hash, s.name)),
            Algo::String => lines.push(format!("S|{}|{}", s.hash, s.name)),
            Algo::Pattern => lines.push(format!("P|{}|{}", s.hash, s.name)),
        }
    }
    let body = lines.join("\n");
    let checksum = sha256_hex(body.as_bytes());
    let content = format!("{}\n# sha256: {}\n", body, checksum);

    let path = crate::self_protection::db_path();
    fs::write(&path, content).map_err(|e| e.to_string())?;
    Ok(path)
}

fn write_sources_manifest(reports: &[SourceReport]) {
    let path = crate::data_dir().join("db_sources.json");
    let mut obj = String::from("{\n  \"generated\": \"");
    obj.push_str(&chrono_now());
    obj.push_str("\",\n  \"sources\": [\n");
    for (i, r) in reports.iter().enumerate() {
        if i > 0 {
            obj.push(',');
        }
        obj.push_str(&format!(
            "\n    {{ \"name\": \"{}\", \"url\": \"{}\", \"status\": \"{}\", \"added\": {} }}",
            r.name, r.url, r.status, r.count
        ));
    }
    obj.push_str("\n  ]\n}\n");
    let _ = fs::write(path, obj);
}

fn chrono_now() -> String {
    crate::timeutil::now_iso()
}

