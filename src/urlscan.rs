//! Phishing URL analyzer: lexical URL signals + fetched-page content
//! heuristics (credential forms, brand impersonation, dark patterns).
//! Complements dns-check (blocklist) with content analysis like
//! Bitdefender/Norton anti-phishing and URL scanners.

use crate::dns_filter;

#[derive(Debug, Clone, Default)]
pub struct UrlReport {
    pub url: String,
    pub final_url: String,
    pub http_code: String,
    pub score: u32,
    pub verdict: String, // clean | suspicious | dangerous
    pub signals: Vec<String>,
    pub dns_blocked: bool,
    pub fetched: bool,
}

const BRANDS: &[&str] = &[
    "paypal", "apple", "icloud", "microsoft", "google", "gmail", "facebook", "instagram",
    "amazon", "netflix", "steam", "binance", "coinbase", "sberbank", "tinkoff", "t-bank",
    "privatbank", "aliexpress", "ebay", "yahoo", "outlook", "live", "roblox", "epicgames",
    "battle.net", "riotgames", "mail.ru", "yandex", "vk.com", "telegram", "whatsapp",
];

const SHORTENERS: &[&str] = &[
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly",
    "rb.gy", "shorturl.at", "tiny.cc",
];

const URGENCY: &[&str] = &[
    "verify your account", "account suspended", "account locked", "confirm your identity",
    "unusual activity", "act now", "limited time", "you have been selected", "won a prize",
    "security alert", "payment failed", "card declined", "подтвердите аккаунт",
    "аккаунт заблокирован", "подозрительная активность", "действие требуется", "срочно",
    "вы выиграли", "подтверждение личности", "ваш аккаунт", "несанкционированный",
];

fn host_of(url: &str) -> String {
    let rest = url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url);
    let host = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("");
    host.split(':').next().unwrap_or("").trim_end_matches('.').to_lowercase()
}

fn brand_in(host: &str) -> Option<&'static str> {
    BRANDS.iter().find(|b| host.contains(**b)).copied()
}

fn brand_domain_ok(host: &str, brand: &str) -> bool {
    // paypal.com / paypal.co.uk / login.paypal.com are fine; paypal-secure.xyz is not.
    let clean = brand.replace(".com", "");
    let parts: Vec<&str> = host.split('.').collect();
    parts.iter().any(|p| *p == clean || *p == brand)
}

/// Pure lexical scoring (no network) — unit-testable.
pub fn lexical_score(url: &str) -> (u32, Vec<String>) {
    let mut score: u32 = 0;
    let mut sig: Vec<String> = Vec::new();
    let lower = url.to_lowercase();
    let host = host_of(&lower);

    if host.is_empty() {
        return (10, vec!["не удалось разобрать хост".into()]);
    }
    // IP-literal host instead of a domain.
    if host.split('.').count() == 4
        && host.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    {
        score += 22;
        sig.push("хост — IP-адрес вместо домена".into());
    }
    if host.contains("xn--") {
        score += 16;
        sig.push("punycode-домен (xn--) — возможна омография".into());
    }
    if lower.contains('@') && lower.split_once("://").map(|(_, r)| r.contains('@')).unwrap_or(false) {
        score += 14;
        sig.push("символ @ в URL — маскировка настоящего хоста".into());
    }
    let dots = host.matches('.').count();
    if dots >= 3 {
        score += 10;
        sig.push(format!("необычно много поддоменов ({})", dots));
    }
    let hyphens = host.matches('-').count();
    if hyphens >= 3 {
        score += 8;
        sig.push("много дефисов в домене".into());
    }
    if SHORTENERS.iter().any(|s| host == *s || host.ends_with(&format!(".{}", s))) {
        score += 10;
        sig.push("сокращённая ссылка — конечный адрес не виден".into());
    }
    for ext in [".zip.exe", ".pdf.exe", ".doc.exe", ".scr.exe", ".exe.exe"] {
        if lower.contains(ext) {
            score += 14;
            sig.push("двойное расширение файла".into());
            break;
        }
    }
    if url.len() > 160 {
        score += 5;
        sig.push("очень длинный URL".into());
    }
    if let Some(b) = brand_in(&host) {
        if !brand_domain_ok(&host, b) {
            score += 24;
            sig.push(format!("бренд «{}» в домене, но это не его официальный домен", b));
        }
    }
    if lower.contains("login") || lower.contains("verify") || lower.contains("secure") || lower.contains("account") {
        score += 4;
        sig.push("«логин»-лексика в пути — типично для фишинговых страниц".into());
    }
    (score, sig)
}

fn content_score(body_lower: &str, page_host: &str) -> (u32, Vec<String>) {
    let mut score = 0u32;
    let mut sig = Vec::new();
    let has_password_field =
        body_lower.contains("type=\"password\"") || body_lower.contains("type='password'");
    if has_password_field {
        score += 14;
        sig.push("страница содержит поле ввода пароля".into());
    }
    // Form posting to a different host.
    let mut external_form = false;
    for part in body_lower.split("action=").skip(1) {
        let v = part.trim_start_matches(['"', '\'', ' ']);
        let end = v.find(['"', '\'', '>', ' ']).unwrap_or(v.len().min(80));
        let action = &v[..end.min(v.len())];
        if action.starts_with("http") {
            let ah = host_of(action);
            if !ah.is_empty() && ah != page_host {
                external_form = true;
            }
        }
    }
    if external_form {
        score += 20;
        sig.push("форма отправляет данные на другой домен".into());
    }
    // Brand mentioned in page but host is not the brand's domain.
    for b in BRANDS {
        if body_lower.contains(b) && !brand_domain_ok(page_host, b) {
            score += 18;
            sig.push(format!("страница упоминает «{}», но хост не принадлежит бренду", b));
            break;
        }
    }
    let mut urg = 0;
    for p in URGENCY {
        if body_lower.contains(p) {
            urg += 1;
        }
    }
    if urg > 0 {
        score += (urg.min(2) * 6) as u32;
        sig.push(format!("давление на жертву: {} сигнатур срочности/блокировки", urg));
    }
    if body_lower.contains("width=\"0\"") && body_lower.contains("<iframe")
        || body_lower.contains("display:none") && body_lower.contains("<iframe")
    {
        score += 8;
        sig.push("скрытый iframe".into());
    }
    if body_lower.contains("eval(") && body_lower.contains("atob(") {
        score += 8;
        sig.push("сильно обфусцированный скрипт (eval+atob)".into());
    }
    if body_lower.contains("coinhive") || body_lower.contains("cryptominer") || body_lower.contains("miner.js") {
        score += 16;
        sig.push("следы криптовалютного майнера".into());
    }
    (score, sig)
}

fn verdict(score: u32) -> &'static str {
    if score >= 55 {
        "dangerous"
    } else if score >= 28 {
        "suspicious"
    } else {
        "clean"
    }
}

pub fn scan_url(input: &str) -> UrlReport {
    let mut rep = UrlReport {
        url: input.trim().to_string(),
        ..Default::default()
    };
    let url = if rep.url.contains("://") {
        rep.url.clone()
    } else {
        format!("https://{}", rep.url)
    };
    let host = host_of(&url.to_lowercase());

    // 1) Local DNS blocklist verdict (same engine as dns-check).
    let filter = dns_filter::DnsFilter::new(dns_filter::default_upstream());
    rep.dns_blocked = !host.is_empty() && filter.is_blocked(&host);

    // 2) Lexical scoring.
    let (mut score, mut sig) = lexical_score(&url);
    if rep.dns_blocked {
        score += 30;
        sig.push("домен в локальном блоклисте Sentinel AV".into());
    }

    // 3) Fetch (best effort) and content heuristics.
    let args: Vec<String> = vec![
        "-s".into(),
        "-L".into(),
        "--max-time".into(),
        "15".into(),
        "--max-filesize".into(),
        "3000000".into(),
        "-A".into(),
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SentinelAV-URLScanner".into(),
        "-w".into(),
        "\n__FINAL__ %{url_effective} %{http_code}".into(),
        url.clone(),
    ];
    if let Ok(out) = crate::vt::run_curl(&args) {
        rep.fetched = true;
        let (body, tail) = match out.rfind("\n__FINAL__") {
            Some(i) => (&out[..i], &out[i + 11..]),
            None => (out.as_str(), ""),
        };
        let t: Vec<&str> = tail.split_whitespace().collect();
        if t.len() >= 2 {
            rep.final_url = t[0].to_string();
            rep.http_code = t[1].to_string();
        }
        let final_host = if rep.final_url.is_empty() {
            host.clone()
        } else {
            host_of(&rep.final_url.to_lowercase())
        };
        let (cs, mut csig) = content_score(&body.to_lowercase(), &final_host);
        score += cs;
        sig.append(&mut csig);
        if !final_host.is_empty() && final_host != host {
            sig.push(format!("редирект: {} → {}", host, final_host));
            let (ls, mut lsig) = lexical_score(&format!("https://{}", final_host));
            if ls >= 20 {
                score += ls / 2;
                sig.append(&mut lsig);
            }
        }
    } else {
        sig.push("страница недоступна для загрузки (только лексический анализ)".into());
    }

    rep.score = score.min(100);
    rep.verdict = verdict(rep.score).to_string();
    rep.signals = sig;
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_cases() {
        let (s, sig) = lexical_score("https://paypal-secure.xyz/login");
        assert!(s >= 24, "score={} sig={:?}", s, sig);
        assert!(sig.iter().any(|x| x.contains("бренд")));

        let (s2, _) = lexical_score("https://www.paypal.com/signin");
        // official domains are not penalized for the brand itself
        assert!(s2 < 30, "score={}", s2);

        let (s3, sig3) = lexical_score("https://192.168.0.1/update?x=1");
        assert!(s3 >= 22 && sig3.iter().any(|x| x.contains("IP-адрес")));

        let (s4, _) = lexical_score("https://xn--pypal-4ve.com/verify");
        assert!(s4 >= 16);
    }

    #[test]
    fn content_cases() {
        let body = "<form action=\"https://collect.evil.net/x\"><input type=\"password\"></form> \
                    paypal account suspended verify your account";
        let (s, sig) = content_score(body, "secure-login.xyz");
        assert!(s >= 40, "score={} sig={:?}", s, sig);
    }
}
