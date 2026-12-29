//! Bloom filter over SHA-256 signature hashes: a fast negative pre-filter.
//! `maybe_contains` never returns false for inserted elements (no false
//! negatives); rare false positives fall through to the exact HashMap check,
//! so verdicts are identical with or without the filter — only faster.

#[derive(Debug)]
pub struct BloomFilter {
    bits: Vec<u8>,
    k: u32,
    nbits: usize,
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn hashes(s: &str) -> (u64, u64) {
    let h1 = fnv1a(s.as_bytes());
    let h2 = splitmix(h1) | 1;
    (h1, h2)
}

impl BloomFilter {
    pub fn from_hashes<'a, I>(iter: I) -> Self
    where
        I: IntoIterator<Item = &'a String>,
    {
        let items: Vec<&String> = iter.into_iter().collect();
        let want_bits = (items.len() * 16).clamp(1024, 1 << 24);
        let nbits = want_bits.next_power_of_two();
        let mut f = BloomFilter {
            bits: vec![0u8; nbits / 8],
            k: 4,
            nbits,
        };
        for s in items {
            f.insert(s);
        }
        f
    }

    pub fn insert(&mut self, s: &str) {
        let (h1, h2) = hashes(s);
        let mask = (self.nbits - 1) as u64;
        for i in 0..self.k {
            let pos = h1.wrapping_add((i as u64).wrapping_mul(h2)) & mask;
            self.bits[(pos / 8) as usize] |= 1u8 << (pos % 8);
        }
    }

    pub fn maybe_contains(&self, s: &str) -> bool {
        let (h1, h2) = hashes(s);
        let mask = (self.nbits - 1) as u64;
        (0..self.k).all(|i| {
            let pos = h1.wrapping_add((i as u64).wrapping_mul(h2)) & mask;
            self.bits[(pos / 8) as usize] & (1u8 << (pos % 8)) != 0
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_hash(i: usize) -> String {
        format!("{:064x}", (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
    }

    #[test]
    fn no_false_negatives() {
        let items: Vec<String> = (0..5000).map(fake_hash).collect();
        let f = BloomFilter::from_hashes(items.iter());
        for s in &items {
            assert!(f.maybe_contains(s), "false negative for {}", s);
        }
    }

    #[test]
    fn low_false_positive_rate() {
        let items: Vec<String> = (0..5000).map(fake_hash).collect();
        let f = BloomFilter::from_hashes(items.iter());
        let fp = (10000..15000)
            .filter(|&i| f.maybe_contains(&fake_hash(i)))
            .count();
        assert!(fp < 100, "false positive rate too high: {}/5000", fp);
    }

    #[test]
    fn empty_db_rejects_everything() {
        let f = BloomFilter::from_hashes(std::iter::empty::<&String>());
        assert!(!f.maybe_contains(&fake_hash(1)));
        assert!(!f.maybe_contains(""));
    }
}
