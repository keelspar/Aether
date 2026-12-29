//! TOTP (RFC 6238) two-factor codes: HOTP over HMAC-SHA1 with a
//! base32-decoded secret. Used by the password vault.

pub fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    const B: usize = 64;
    let mut k = [0u8; B];
    if key.len() > B {
        let h = crate::sha1::sha1(key);
        k[..20].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = Vec::with_capacity(B + msg.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let ih = crate::sha1::sha1(&inner);
    let mut outer: Vec<u8> = Vec::with_capacity(B + 20);
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&ih);
    crate::sha1::sha1(&outer)
}

pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    const B: usize = 128;
    let mut k = vec![0u8; B];
    if key.len() > B {
        let h = crate::sha512::sha512(key);
        k[..64].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = Vec::with_capacity(B + msg.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let ih = crate::sha512::sha512(&inner);
    let mut outer: Vec<u8> = Vec::with_capacity(B + 64);
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&ih);
    crate::sha512::sha512(&outer)
}

/// Base32 (RFC 4648) decode, tolerant of spaces/dashes/lowercase and
/// missing padding — secrets are usually pasted from authenticator apps.
pub fn base32_decode(s: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a') as u32),
            b'2'..=b'7' => Some((c - b'2' + 26) as u32),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &c in s.as_bytes() {
        if c == b'=' || c == b' ' || c == b'-' || c == b'\n' || c == b'\t' {
            continue;
        }
        let v = val(c).ok_or_else(|| format!("bad base32 char: {}", c as char))?;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

pub fn hotp(key: &[u8], counter: u64, digits: u32) -> String {
    let mac = hmac_sha1(key, &counter.to_be_bytes());
    let offset = (mac[19] & 0x0f) as usize;
    let code = ((mac[offset] as u32 & 0x7f) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32);
    let modulus = 10u32.pow(digits);
    format!("{:0>width$}", code % modulus, width = digits as usize)
}

/// Current TOTP code for a base32 secret; also returns seconds left in window.
pub fn totp_now(secret_b32: &str) -> Result<(String, u64), String> {
    let key = base32_decode(secret_b32)?;
    if key.is_empty() || key.len() > 128 {
        return Err("bad TOTP secret".into());
    }
    let now = crate::timeutil::now_unix();
    let counter = (now / 30) as u64;
    Ok((hotp(&key, counter, 6), 30 - (now % 30) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vector() {
        // RFC 6238 test key "12345678901234567890", T=59 -> 94287082 (8 digits).
        let key = b"12345678901234567890";
        assert_eq!(hotp(key, 1, 8), "94287082");
        assert_eq!(hotp(key, 1, 6), "287082");
    }

    #[test]
    fn base32_roundtrip() {
        // "Hello world" in base32 without padding (well-known vector).
        let v = base32_decode("JBSWY3DPEB3W64TMMQ").unwrap();
        assert_eq!(v, b"Hello world");
        assert!(base32_decode("@@@").is_err());
    }
}
