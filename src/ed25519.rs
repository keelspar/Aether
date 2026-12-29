//! Ed25519 signature *verification* (RFC 8032), implemented from scratch on
//! radix-2^51 field arithmetic modulo p = 2^255 - 19. Pure Rust, no crates.
//!
//! This is what makes the self-updater's "free signature" possible: releases
//! published on GitHub are signed with the maintainer's private key
//! (tools/sign_release.py), and this verifier — with only the public key
//! embedded in the binary — rejects anything that is not genuinely signed,
//! even if the download channel (GitHub/CDN/MITM) is fully compromised.
//!
//! Verification equation: [S]B == R + [H(R || A || M) mod L]A, with S < L.

use crate::sha512::sha512;

/// Field element modulo p = 2^255 - 19, radix 2^51 (5 limbs).
type Fe = [u64; 5];
const MASK51: u64 = (1u64 << 51) - 1;
/// p itself in radix 2^51: [2^51-19, 2^51-1, 2^51-1, 2^51-1, 2^51-1].
const P: Fe = [MASK51 - 18, MASK51, MASK51, MASK51, MASK51];
const ZERO: Fe = [0; 5];
const ONE: Fe = [1, 0, 0, 0, 0];

/// Decimal constants (converted to field elements at runtime — no magic hex
/// constants to mistype).
const D_DEC: &str = "37095705934669439343138083508754565189542113879843219016388785533085940283555";
const SQRT_M1_DEC: &str =
    "19681161376707505956807079304988542015446066515923890162744021073123829784752";
const BY_DEC: &str =
    "46316835694926478169428394003475163141307993866256225615783033603165251855960";
/// Group order L = 2^252 + 27742317777372353535851937790883648493
/// (decimal: 723700557733226221397318656304299424085711635937990760600195093828545425057).

/// Carry-propagate limbs back under 2^51 (a[0] may still need one extra pass
/// after wrapping limb 4, hence three passes).
fn normalize(mut a: Fe) -> Fe {
    for _ in 0..3 {
        let mut c = a[0] >> 51;
        a[0] &= MASK51;
        a[1] += c;
        c = a[1] >> 51;
        a[1] &= MASK51;
        a[2] += c;
        c = a[2] >> 51;
        a[2] &= MASK51;
        a[3] += c;
        c = a[3] >> 51;
        a[3] &= MASK51;
        a[4] += c;
        c = a[4] >> 51;
        a[4] &= MASK51;
        a[0] += c * 19;
    }
    a
}

/// Lexicographic comparison valid when all limbs are < 2^51.
fn ge_p(a: &Fe) -> bool {
    for i in (0..5).rev() {
        if a[i] != P[i] {
            return a[i] > P[i];
        }
    }
    true // equal
}

/// a - p with radix-2^51 borrow propagation. Caller ensures a >= p.
fn sub_p(a: &Fe) -> Fe {
    let mut t = [0u64; 5];
    let mut borrow: i128 = 0;
    for i in 0..5 {
        let diff = a[i] as i128 - P[i] as i128 - borrow;
        if diff < 0 {
            t[i] = (diff + (1i128 << 51)) as u64;
            borrow = 1;
        } else {
            t[i] = diff as u64;
            borrow = 0;
        }
    }
    t
}

/// Fully reduce modulo p to the canonical representative in [0, p).
fn canon(mut a: Fe) -> Fe {
    a = normalize(a);
    while ge_p(&a) {
        a = normalize(sub_p(&a));
    }
    a
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0u64; 5];
    for i in 0..5 {
        t[i] = a[i] + b[i];
    }
    canon(t)
}

/// a - b (mod p) computed as a + 2p - b so every limb stays non-negative.
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0u64; 5];
    for i in 0..5 {
        t[i] = (a[i] as i128 + 2 * P[i] as i128 - b[i] as i128) as u64;
    }
    canon(t)
}

fn fe_neg(a: &Fe) -> Fe {
    fe_sub(&ZERO, a)
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    // Schoolbook product into u128 limbs, then fold the top limbs with
    // 2^255 ≡ 19 (mod p).
    let mut s = [0u128; 9];
    for i in 0..5 {
        for j in 0..5 {
            s[i + j] += a[i] as u128 * b[j] as u128;
        }
    }
    for i in 5..9 {
        s[i - 5] += 19 * s[i];
    }
    for i in 0..4 {
        let c = s[i] >> 51;
        s[i] &= MASK51 as u128;
        s[i + 1] += c;
    }
    let c = s[4] >> 51;
    s[4] &= MASK51 as u128;
    s[0] += 19 * c;
    // s[0] absorbed the wrap-around carry and may exceed 2^51 again;
    // canon()/normalize() finishes the reduction.
    canon([
        s[0] as u64,
        s[1] as u64,
        s[2] as u64,
        s[3] as u64,
        s[4] as u64,
    ])
}

fn fe_mul_u64(a: &Fe, k: u64) -> Fe {
    let mut t = [0u64; 5];
    for i in 0..5 {
        t[i] = a[i] * k;
    }
    canon(t)
}

fn fe_from_decimal(s: &str) -> Fe {
    let mut r = ZERO;
    for c in s.bytes() {
        r = fe_mul_u64(&r, 10);
        let mut t = r;
        t[0] += (c - b'0') as u64;
        r = canon(t);
    }
    r
}

/// Multiplicative inverse via Fermat: a^(p-2), p-2 = 2^255 - 21.
/// Bits of p-2: bits 254..5 are 1, bit4=0, bit3=1, bit2=0, bit1=1, bit0=1.
fn fe_inv(a: &Fe) -> Fe {
    let mut r = ONE;
    for i in (0..255usize).rev() {
        r = fe_mul(&r, &r);
        let bit_set = if i >= 5 {
            true
        } else {
            matches!(i, 3 | 1 | 0)
        };
        if bit_set {
            r = fe_mul(&r, a);
        }
    }
    r
}

/// Square root modulo p (valid for inputs that are quadratic residues):
/// x = xx^((p+3)/8), exponent 2^252 - 2 (bits 251..1 set), corrected by a
/// factor of sqrt(-1) when needed. Returns None if xx is a non-residue.
fn fe_sqrt(xx: &Fe) -> Option<Fe> {
    let mut x = ONE;
    for i in (0..252usize).rev() {
        x = fe_mul(&x, &x);
        if i >= 1 {
            x = fe_mul(&x, xx);
        }
    }
    if fe_mul(&x, &x) == *xx {
        return Some(x);
    }
    let i_const = fe_from_decimal(SQRT_M1_DEC);
    let x = fe_mul(&x, &i_const);
    if fe_mul(&x, &x) == *xx {
        Some(x)
    } else {
        None
    }
}

fn fe_is_zero(a: &Fe) -> bool {
    *a == ZERO
}

/// Little-endian 255-bit decoding of a point's y-coordinate.
fn fe_from_bytes_le(enc: &[u8; 32]) -> Fe {
    let mut r = ZERO;
    for i in (0..32).rev() {
        let byte = if i == 31 { enc[i] & 0x7f } else { enc[i] } as u64;
        r = fe_mul_u64(&r, 256);
        let mut t = r;
        t[0] += byte;
        r = canon(t);
    }
    r
}

// ---------------------------------------------------------------------------
// Scalars modulo L (group order), as [u64; 4] little-endian.
// ---------------------------------------------------------------------------

type Scalar = [u64; 4];

fn l_limbs() -> Scalar {
    // L = 2^252 + 27742317777372353535851937790883648493 (see L_DEC).
    let low: u128 = 27742317777372353535851937790883648493u128;
    [
        (low & 0xffffffffffffffff) as u64,
        (low >> 64) as u64,
        0,
        1 << 60, // 2^252 lives at limb 3, bit 60
    ]
}

fn scalar_ge(a: &Scalar, b: &Scalar) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn scalar_sub(a: &Scalar, b: &Scalar) -> Scalar {
    let mut t = [0u64; 4];
    let mut borrow: i128 = 0;
    for i in 0..4 {
        let diff = a[i] as i128 - b[i] as i128 - borrow;
        if diff < 0 {
            t[i] = (diff + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            t[i] = diff as u64;
            borrow = 0;
        }
    }
    t
}

fn scalar_addmod(a: &Scalar, b: &Scalar, l: &Scalar) -> Scalar {
    let mut t = [0u64; 4];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let v = a[i] as u128 + b[i] as u128 + carry;
        t[i] = (v & 0xffffffffffffffff) as u64;
        carry = v >> 64;
    }
    while scalar_ge(&t, l) {
        t = scalar_sub(&t, l);
    }
    t
}

/// Reduce a 64-byte hash (little-endian integer) modulo L, bit by bit,
/// most-significant bit first.
fn scalar_reduce(hash: &[u8; 64], l: &Scalar) -> Scalar {
    let mut r: Scalar = [0; 4];
    for i in (0..512usize).rev() {
        r = scalar_addmod(&r, &r, l);
        let bit = (hash[i / 8] >> (i % 8)) & 1;
        if bit == 1 {
            let mut one: Scalar = [0; 4];
            one[0] = 1;
            r = scalar_addmod(&r, &one, l);
        }
    }
    r
}

fn scalar_from_bytes_le(b: &[u8; 32]) -> Scalar {
    let mut s = [0u64; 4];
    for i in 0..4 {
        s[i] = u64::from_le_bytes([
            b[i * 8],
            b[i * 8 + 1],
            b[i * 8 + 2],
            b[i * 8 + 3],
            b[i * 8 + 4],
            b[i * 8 + 5],
            b[i * 8 + 6],
            b[i * 8 + 7],
        ]);
    }
    s
}

fn scalar_bit(s: &Scalar, i: usize) -> bool {
    (s[i / 64] >> (i % 64)) & 1 == 1
}

// ---------------------------------------------------------------------------
// Curve points (affine twisted Edwards, a = -1).
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq)]
struct Pt {
    x: Fe,
    y: Fe,
}

fn pt_add(p: &Pt, q: &Pt, d: &Fe) -> Pt {
    let xx = fe_mul(&p.x, &q.x);
    let yy = fe_mul(&p.y, &q.y);
    let t = fe_mul(d, &fe_mul(&xx, &yy));
    let x_num = fe_add(&fe_mul(&p.x, &q.y), &fe_mul(&q.x, &p.y));
    let y_num = fe_add(&yy, &xx); // y1*y2 - a*x1*x2 with a = -1
    Pt {
        x: fe_mul(&x_num, &fe_inv(&fe_add(&ONE, &t))),
        y: fe_mul(&y_num, &fe_inv(&fe_sub(&ONE, &t))),
    }
}

fn pt_double(p: &Pt, d: &Fe) -> Pt {
    pt_add(p, p, d)
}

fn scalarmult(p: &Pt, s: &Scalar, d: &Fe) -> Pt {
    let mut r = Pt { x: ZERO, y: ONE }; // identity
    for i in (0..256usize).rev() {
        r = pt_double(&r, d);
        if scalar_bit(s, i) {
            r = pt_add(&r, p, d);
        }
    }
    r
}

/// Recover x from y with the requested sign bit (LSB of x). None when the
/// encoding does not correspond to a curve point.
fn x_from_y(y: &Fe, sign: u64, d: &Fe) -> Option<Fe> {
    let yy = fe_mul(y, y);
    let num = fe_sub(&yy, &ONE);
    let den = fe_add(&fe_mul(d, &yy), &ONE);
    let xx = fe_mul(&num, &fe_inv(&den));
    let mut x = fe_sqrt(&xx)?;
    if x[0] & 1 != sign {
        x = fe_neg(&x);
    }
    if fe_is_zero(&x) && sign == 1 {
        return None; // RFC 8032: x = 0 with sign bit 1 is invalid
    }
    Some(x)
}

fn decompress(enc: &[u8; 32], d: &Fe) -> Option<Pt> {
    let sign = (enc[31] >> 7) as u64;
    let y = fe_from_bytes_le(enc);
    let x = x_from_y(&y, sign, d)?;
    Some(Pt { x, y })
}

fn base_point(d: &Fe) -> Pt {
    let by = fe_from_decimal(BY_DEC);
    let bx = x_from_y(&by, 0, d).expect("base point y must decompress");
    Pt { x: bx, y: by }
}

/// Verify an Ed25519 signature. `public_key` is the 32-byte encoded public
/// key A, `signature` is R (32 bytes) followed by S (32 bytes, little-endian).
pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let d = fe_from_decimal(D_DEC);
    let l = l_limbs();

    let a_pt = match decompress(public_key, &d) {
        Some(p) => p,
        None => return false,
    };
    let mut r_enc = [0u8; 32];
    r_enc.copy_from_slice(&signature[0..32]);
    let r_pt = match decompress(&r_enc, &d) {
        Some(p) => p,
        None => return false,
    };
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&signature[32..64]);
    let s = scalar_from_bytes_le(&s_bytes);
    if scalar_ge(&s, &l) {
        return false; // S must be < L (RFC 8032 §5.1.7)
    }

    let mut hinput = Vec::with_capacity(64 + message.len());
    hinput.extend_from_slice(&r_enc);
    hinput.extend_from_slice(public_key);
    hinput.extend_from_slice(message);
    let digest = sha512(&hinput);
    let k = scalar_reduce(&digest, &l);

    let b_pt = base_point(&d);
    let left = scalarmult(&b_pt, &s, &d);
    let right = pt_add(&r_pt, &scalarmult(&a_pt, &k, &d), &d);
    left == right
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc8032_test1_empty_message() {
        let pk: [u8; 32] = unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .try_into()
            .unwrap();
        let sig: [u8; 64] = unhex(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ))
        .try_into()
        .unwrap();
        assert!(verify(&pk, b"", &sig));
        // Wrong message must fail.
        assert!(!verify(&pk, b"tampered", &sig));
        // Corrupted signature byte must fail.
        let mut bad = sig;
        bad[10] ^= 0x01;
        assert!(!verify(&pk, b"", &bad));
    }

    #[test]
    fn project_key_vector() {
        // Signed with tools/sign_release.py using release-keys/signing_key.hex.
        let pk: [u8; 32] = unhex("c991986f5d5a6830fd0b63e8b4fa31d53f62167097fffb087178703fdfadb07f")
            .try_into()
            .unwrap();
        let sig: [u8; 64] = unhex(concat!(
            "80818da230ee684313dbab9d554425d4fca94d40acd981390a2fc3121a56f965",
            "1df13977c3dde18bffaf0363989042ff81e5491fd0ddeb60c28b2dd79bb0e407"
        ))
        .try_into()
        .unwrap();
        assert!(verify(&pk, b"SentinelAV-test-vector-1", &sig));
        assert!(!verify(&pk, b"SentinelAV-test-vector-2", &sig));
    }

    #[test]
    fn field_basics() {
        let d = fe_from_decimal(D_DEC);
        // d * inv(d) == 1
        let d_inv = fe_inv(&d);
        assert_eq!(fe_mul(&d, &d_inv), ONE);
        // (p - 1) behaves like -1: (p-1) * (p-1) == 1
        let pm1 = fe_neg(&ONE);
        assert_eq!(fe_mul(&pm1, &pm1), ONE);
        // Base point is on the curve: -x^2 + y^2 = 1 + d x^2 y^2
        let b = base_point(&d);
        let lhs = fe_add(&fe_mul(&b.y, &b.y), &fe_neg(&fe_mul(&b.x, &b.x)));
        let rhs = fe_add(
            &ONE,
            &fe_mul(&d, &fe_mul(&fe_mul(&b.x, &b.x), &fe_mul(&b.y, &b.y))),
        );
        assert_eq!(lhs, rhs);
    }
}
