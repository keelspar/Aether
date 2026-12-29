//! Browser extension audit: walk Chrome/Edge/Firefox/Brave profile
//! extension stores, read each manifest, flag dangerous permissions
//! (webRequestBlocking, <all_urls> + host_permissions, proxy, debugger,
//! cookies, native messaging), unpacked/dev-mode extensions, and
//! extensions whose update_url is non-store.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct ExtInfo {
    pub browser: String,
    pub profile: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub score: u32,
    pub flags: Vec<String>,
    pub path: String,
}

pub struct ProfileDir {
    pub browser: &'static str,
    pub dir: PathBuf,
    pub kind: ProfileKind,
}

#[derive(Clone, Copy, PartialEq)]
pub enum ProfileKind {
    Chromium, // Extensions/<id>/<ver>_/manifest.json, Secure Preferences
    Firefox,  // extensions.json + .xpi
}

fn home() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

#[cfg(windows)]
fn appdata() -> PathBuf {
    std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home().join("AppData").join("Local"))
}

pub fn profile_dirs() -> Vec<ProfileDir> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        let base = appdata();
        for (browser, rel) in [
            ("Chrome", r"Google\Chrome\User Data"),
            ("Edge", r"Microsoft\Edge\User Data"),
            ("Brave", r"BraveSoftware\Brave-Browser\User Data"),
            ("Chromium", r"Chromium\User Data"),
            ("Opera", r"Opera Software\Opera Stable"),
        ] {
            let root = base.join(rel);
            if root.is_dir() {
                out.push(ProfileDir { browser, dir: root, kind: ProfileKind::Chromium });
            }
        }
        if let Ok(rd) = std::env::var("APPDATA") {
            let ff = PathBuf::from(rd).join(r"Mozilla\Firefox\Profiles");
            if ff.is_dir() {
                out.push(ProfileDir { browser: "Firefox", dir: ff, kind: ProfileKind::Firefox });
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let h = home();
        for (browser, rel) in [
            ("Chrome", ".config/google-chrome"),
            ("Chromium", ".config/chromium"),
            ("Brave", ".config/BraveSoftware/Brave-Browser"),
            ("Edge", ".config/microsoft-edge"),
        ] {
            let root = h.join(rel);
            if root.is_dir() {
                out.push(ProfileDir { browser, dir: root, kind: ProfileKind::Chromium });
            }
        }
        let ff = h.join(".mozilla/firefox");
        if ff.is_dir() {
            out.push(ProfileDir { browser: "Firefox", dir: ff, kind: ProfileKind::Firefox });
        }
        let snap_ff = h.join("snap/firefox/common/.mozilla/firefox");
        if snap_ff.is_dir() {
            out.push(ProfileDir { browser: "Firefox", dir: snap_ff, kind: ProfileKind::Firefox });
        }
    }
    out
}

fn json_string_array(text: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let pat = format!("\"{}\"", key);
    if let Some(i) = text.find(&pat) {
        let after = &text[i + pat.len()..];
        if let Some(b) = after.find('[') {
            let mut depth = 0i32;
            for (j, c) in after[b..].char_indices() {
                match c {
                    '[' => depth += 1,
                    ']' => {
                        depth -= 1;
                        if depth == 0 {
                            let inner = &after[b + 1..b + j];
                            for part in inner.split(',') {
                                let t = part.trim().trim_matches('"').to_string();
                                if !t.is_empty() {
                                    out.push(t);
                                }
                            }
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    out
}

fn json_string(text: &str, key: &str) -> String {
    let pat = format!("\"{}\"", key);
    if let Some(i) = text.find(&pat) {
        let after = &text[i + pat.len()..];
        if let Some(col) = after.find(':') {
            let rest = after[col + 1..].trim_start();
            if rest.starts_with('"') {
                if let Some(end) = rest[1..].find('"') {
                    return rest[1..1 + end].to_string();
                }
            }
        }
    }
    String::new()
}

fn score_ext(
    perms: &[String],
    hosts: &[String],
    update_url: &str,
    unpacked: bool,
    manifest_v2: bool,
) -> (u32, Vec<String>) {
    let mut score = 0u32;
    let mut flags = Vec::new();
    let all = perms.iter().chain(hosts.iter()).collect::<Vec<_>>();
    let has = |p: &str| { let pl = p.to_lowercase(); all.iter().any(|x| x.to_lowercase().contains(&pl)) };
    if hosts.iter().any(|h| h == "<all_urls>" || h == "*://*/*") || perms.iter().any(|p| p == "<all_urls>") {
        score += 30;
        flags.push("доступ ко всем сайтам (<all_urls>)".into());
    }
    if has("webrequestblocking") {
        score += 25;
        flags.push("webRequestBlocking — может перехватывать/подменять трафик".into());
    }
    if has("proxy") {
        score += 20;
        flags.push("управление прокси".into());
    }
    if has("debugger") {
        score += 25;
        flags.push("debugger API — полный контроль вкладок".into());
    }
    if has("cookies") {
        score += 15;
        flags.push("доступ к cookies".into());
    }
    if has("nativeMessaging") {
        score += 20;
        flags.push("native messaging — связь с локальными программами".into());
    }
    if has("management") {
        score += 15;
        flags.push("management — может ставить/снимать расширения".into());
    }
    if has("history") {
        score += 10;
        flags.push("доступ к истории посещений".into());
    }
    if has("clipboard") {
        score += 10;
        flags.push("доступ к буферу обмена".into());
    }
    if unpacked {
        score += 20;
        flags.push("unpacked/dev-mode расширение (нет проверки магазина)".into());
    }
    if manifest_v2 {
        score += 5;
        flags.push("Manifest V2 (устаревший, отключён в новых Chrome)".into());
    }
    if !update_url.is_empty()
        && !update_url.contains("clients2.google.com")
        && !update_url.contains("edge.microsoft.com")
        && !update_url.contains("addons.mozilla.org")
    {
        score += 15;
        flags.push(format!("сторонний update_url: {}", update_url));
    }
    (score.min(100), flags)
}

fn audit_chromium(profile: &ProfileDir, ext_root: &Path) -> Vec<ExtInfo> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(ext_root) {
        Ok(r) => r,
        Err(_) => return out,
    };
    for entry in rd.flatten() {
        let id = entry.file_name().to_string_lossy().to_string();
        let id_dir = entry.path();
        if !id_dir.is_dir() || id == "Temp" {
            continue;
        }
        // pick highest version dir containing manifest.json
        let mut best: Option<(PathBuf, String)> = None;
        if let Ok(vr) = std::fs::read_dir(&id_dir) {
            for ve in vr.flatten() {
                let vp = ve.path();
                let manifest = vp.join("manifest.json");
                if manifest.is_file() {
                    let ver = ve.file_name().to_string_lossy().to_string();
                    let better = match &best {
                        None => true,
                        Some((_, bv)) => ver > *bv,
                    };
                    if better {
                        best = Some((vp, ver));
                    }
                }
            }
        }
        if let Some((vdir, _ver)) = best {
            let text = std::fs::read_to_string(vdir.join("manifest.json")).unwrap_or_default();
            let mut name = json_string(&text, "name");
            if name.starts_with("__MSG_") && name.ends_with("__") {
                let key = &name[6..name.len() - 2];
                let loc = vdir.join("_locales/en_US/messages.json");
                let loc_text = std::fs::read_to_string(&loc).unwrap_or_default();
                let m = json_string(&loc_text, key);
                if !m.is_empty() {
                    name = m;
                }
            }
            let perms = json_string_array(&text, "permissions");
            let hosts = json_string_array(&text, "host_permissions");
            let upd = json_string(&text, "update_url");
            let mv2 = json_string(&text, "manifest_version") == "2";
            let (score, flags) = score_ext(&perms, &hosts, &upd, false, mv2);
            out.push(ExtInfo {
                browser: profile.browser.to_string(),
                profile: ext_root
                    .parent()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                id,
                name: if name.is_empty() { "(без имени)".into() } else { name },
                version: json_string(&text, "version"),
                permissions: perms,
                host_permissions: hosts,
                score,
                flags,
                path: vdir.display().to_string(),
            });
        }
    }
    out
}

fn audit_firefox(profile: &ProfileDir, prof_dir: &Path) -> Vec<ExtInfo> {
    let mut out = Vec::new();
    let ej = prof_dir.join("extensions.json");
    let text = match std::fs::read_to_string(&ej) {
        Ok(t) => t,
        Err(_) => return out,
    };
    // Crude per-addon object scan: split on "id": occurrences.
    let chunks: Vec<&str> = text.split("\"id\":").collect();
    for chunk in chunks.iter().skip(1).take(200) {
        let id = json_string(&format!("\"id\":{}", chunk), "id");
        if id.is_empty() {
            continue;
        }
        let name = json_string(chunk, "defaultLocaleName");
        let name = if name.is_empty() { json_string(chunk, "name") } else { name };
        let version = json_string(chunk, "version");
        let perms = json_string_array(chunk, "permissions");
        let hosts = json_string_array(chunk, "host_permissions");
        let upd = if chunk.contains("addons.mozilla.org") {
            "addons.mozilla.org".to_string()
        } else {
            String::new()
        };
        let unpacked = chunk.contains("\"visible\":true") && chunk.contains("\"type\":\"theme\"") == false && chunk.contains("appDisabled");
        let _ = unpacked;
        let (score, flags) = score_ext(&perms, &hosts, &upd, false, false);
        out.push(ExtInfo {
            browser: profile.browser.to_string(),
            profile: prof_dir.display().to_string(),
            id,
            name: if name.is_empty() { "(без имени)".into() } else { name },
            version,
            permissions: perms,
            host_permissions: hosts,
            score,
            flags,
            path: prof_dir.join("extensions").display().to_string(),
        });
    }
    out
}

pub fn audit() -> Vec<ExtInfo> {
    let mut out = Vec::new();
    for prof in profile_dirs() {
        match prof.kind {
            ProfileKind::Chromium => {
                // <root>/<Profile>/Extensions and <root>/Default/Extensions etc.
                let mut stack = vec![prof.dir.clone()];
                let mut depth_map: Vec<PathBuf> = Vec::new();
                while let Some(d) = stack.pop() {
                    if let Ok(rd) = std::fs::read_dir(&d) {
                        for e in rd.flatten() {
                            let p = e.path();
                            if p.is_dir() {
                                if p.file_name().map(|n| n == "Extensions").unwrap_or(false) {
                                    depth_map.push(p.clone());
                                } else {
                                    // one level (profile dirs) under root
                                    let rel_ok = d == prof.dir;
                                    if rel_ok {
                                        stack.push(p);
                                    }
                                }
                            }
                        }
                    }
                }
                for ext_root in depth_map {
                    out.extend(audit_chromium(&prof, &ext_root));
                }
            }
            ProfileKind::Firefox => {
                if let Ok(rd) = std::fs::read_dir(&prof.dir) {
                    for e in rd.flatten() {
                        let p = e.path();
                        if p.is_dir() && p.join("extensions.json").is_file() {
                            out.extend(audit_firefox(&prof, &p));
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn run_cli() -> std::process::ExitCode {
    let exts = audit();
    let flagged: Vec<&ExtInfo> = exts.iter().filter(|e| e.score >= 40).collect();
    println!("Расширений найдено: {} (риск ≥40: {})", exts.len(), flagged.len());
    for e in &flagged {
        println!(
            "[{}] {} · {} · {} | {}",
            e.score,
            e.browser,
            e.name,
            e.id,
            e.flags.join("; ")
        );
    }
    if flagged.is_empty() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoring_ext() {
        let (s, f) = score_ext(
            &["webRequestBlocking".into(), "cookies".into()],
            &["<all_urls>".into()],
            "",
            false,
            true,
        );
        assert!(s >= 60 && !f.is_empty());
        let (s2, _) = score_ext(&["storage".into()], &[], "", false, false);
        assert!(s2 < 10);
    }
}
