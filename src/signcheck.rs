//! Code-signing check (Authenticode). On Windows we ask PowerShell's
//! Get-AuthenticodeSignature — reliable and ships with the OS.
//! Unsigned executables from user-writable locations are a classic
//! malware/hosting signal, hence the integration into proc-scan.

use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct SigInfo {
    pub status: String,    // Valid | NotSigned | HashMismatch | Expired | Unknown
    pub publisher: String, // signer subject, may be empty
}

impl SigInfo {
    pub fn is_signed(&self) -> bool {
        self.status.eq_ignore_ascii_case("Valid")
    }
    pub fn describe(&self) -> String {
        if self.status.eq_ignore_ascii_case("Valid") {
            if self.publisher.is_empty() {
                "подписана".to_string()
            } else {
                // Subject often looks like "CN=ACME Corp, O=ACME, C=US" — keep readable.
                let short = self
                    .publisher
                    .split(',')
                    .find_map(|p| p.trim().strip_prefix("CN="))
                    .unwrap_or(&self.publisher)
                    .trim()
                    .to_string();
                format!("подписана ({})", short)
            }
        } else if self.status.eq_ignore_ascii_case("NotSigned") {
            "без подписи".to_string()
        } else if self.status.is_empty() {
            "n/a".to_string()
        } else {
            format!("подпись: {}", self.status)
        }
    }
}

pub fn parse_ps_line(line: &str) -> SigInfo {
    let line = line.trim();
    match line.split_once('|') {
        Some((st, pubb)) => SigInfo {
            status: st.trim().to_string(),
            publisher: pubb.trim().to_string(),
        },
        None => SigInfo {
            status: line.to_string(),
            publisher: String::new(),
        },
    }
}

#[cfg(windows)]
pub fn check(path: &Path) -> Option<SigInfo> {
    let p = path.display().to_string().replace('\'', "''");
    let script = format!(
        "$ErrorActionPreference='SilentlyContinue'; $s=Get-AuthenticodeSignature -LiteralPath '{p}'; \
         if($s){{$pub=''; if($s.SignerCertificate){{$pub=$s.SignerCertificate.Subject}}; \
         Write-Output ($s.Status.ToString()+'|'+$pub)}} else {{Write-Output 'Unknown|'}}"
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().next().map(parse_ps_line)
}

#[cfg(not(windows))]
pub fn check(_path: &Path) -> Option<SigInfo> {
    None
}

#[cfg(test)]
mod tests {
    use super::parse_ps_line;

    #[test]
    fn ps_parse() {
        let s = parse_ps_line("Valid|CN=Microsoft Corporation, O=Microsoft Corporation, C=US");
        assert!(s.is_signed());
        assert!(s.describe().contains("Microsoft Corporation"));
        assert_eq!(parse_ps_line("NotSigned|").describe(), "без подписи");
        assert_eq!(parse_ps_line("HashMismatch|CN=X").status, "HashMismatch");
    }
}
