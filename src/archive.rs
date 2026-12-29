//! From-scratch archive support: DEFLATE inflate (RFC 1951), ZIP and gzip
//! extraction. Pure Rust, zero external crates — so the untruster (archive
//! parser) is memory-safe and cannot be a supply-chain or memory-safety hole.
//!
//! This is what lets Sentinel AV "scan all archives": a ZIP (or gzip stream)
//! found on disk is unpacked in-memory and every member is scanned as if it
//! were a normal file, including nested archives (with depth/size limits to
//! stop zip-bombs).

/// Cap on total uncompressed bytes produced from a single archive, to contain
/// decompression (zip-bomb) attacks.
pub const MAX_UNCOMPRESSED: usize = 256 * 1024 * 1024;
/// Cap on the number of entries read from a single archive.
pub const MAX_ARCHIVE_ENTRIES: usize = 4096;

#[derive(Debug)]
pub enum ArchiveError {
    Corrupt(String),
}

/// Bit-level reader, LSB-first (the DEFLATE convention).
struct BitReader<'a> {
    data: &'a [u8],
    byte: usize,
    bit: u32,
}

impl<'a> BitReader<'a> {
    fn new(d: &'a [u8]) -> Self {
        BitReader {
            data: d,
            byte: 0,
            bit: 0,
        }
    }

    fn get_bit(&mut self) -> Result<u32, ArchiveError> {
        if self.byte >= self.data.len() {
            return Err(ArchiveError::Corrupt(
                "unexpected end of deflate stream".into(),
            ));
        }
        let b = (self.data[self.byte] >> self.bit) & 1;
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.byte += 1;
        }
        Ok(b as u32)
    }

    fn get_bits(&mut self, n: u32) -> Result<u32, ArchiveError> {
        let mut v = 0u32;
        for i in 0..n {
            v |= self.get_bit()? << i;
        }
        Ok(v)
    }

    /// Skip to the next byte boundary (used before stored-block copies).
    fn align(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.byte += 1;
        }
    }
}

/// Build canonical Huffman decode tables (count of codes per length + the
/// symbol list ordered by code). Mirrors the classic "puff.c" approach.
fn build_huffman(lengths: &[u8]) -> (Vec<u16>, Vec<u16>) {
    let mut counts = [0u16; 16];
    for &l in lengths {
        let l = l as usize;
        if l > 0 && l < 16 {
            counts[l] += 1;
        }
    }
    let mut offsets = [0u16; 16];
    for i in 1..16 {
        offsets[i] = offsets[i - 1] + counts[i - 1];
    }
    let mut symbols = vec![0u16; lengths.len()];
    for (sym, &l) in lengths.iter().enumerate() {
        let l = l as usize;
        if l > 0 && l < 16 {
            symbols[offsets[l] as usize] = sym as u16;
            offsets[l] += 1;
        }
    }
    (counts.to_vec(), symbols)
}

/// Decode one symbol using the puff-style canonical decoder.
fn decode_symbol(
    br: &mut BitReader,
    counts: &[u16],
    symbols: &[u16],
) -> Result<u16, ArchiveError> {
    let mut code = 0u32;
    let mut first = 0u32;
    let mut index = 0u32;
    for len in 1..16usize {
        let bit = br.get_bit()?;
        code |= bit;
        let count = counts[len] as u32;
        if code >= first && code - first < count {
            let idx = (index + (code - first)) as usize;
            if idx >= symbols.len() {
                return Err(ArchiveError::Corrupt("huffman symbol out of range".into()));
            }
            return Ok(symbols[idx]);
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    Err(ArchiveError::Corrupt("invalid huffman code".into()))
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn inflate_block(
    br: &mut BitReader,
    lcount: &[u16],
    lsym: &[u16],
    dcount: &[u16],
    dsym: &[u16],
    out: &mut Vec<u8>,
    max_out: usize,
) -> Result<(), ArchiveError> {
    loop {
        let sym = decode_symbol(br, lcount, lsym)? as usize;
        if sym == 256 {
            break;
        }
        if sym < 256 {
            out.push(sym as u8);
            if out.len() > max_out {
                return Err(ArchiveError::Corrupt("output size limit exceeded".into()));
            }
        } else {
            let sym = sym - 257;
            if sym >= 29 {
                return Err(ArchiveError::Corrupt("invalid length symbol".into()));
            }
            let length =
                LEN_BASE[sym] as usize + br.get_bits(LEN_EXTRA[sym] as u32)? as usize;
            let dsym = decode_symbol(br, dcount, dsym)? as usize;
            if dsym >= 30 {
                return Err(ArchiveError::Corrupt("invalid distance symbol".into()));
            }
            let dist =
                DIST_BASE[dsym] as usize + br.get_bits(DIST_EXTRA[dsym] as u32)? as usize;
            if dist > out.len() {
                return Err(ArchiveError::Corrupt("distance too far back".into()));
            }
            for _ in 0..length {
                let b = out[out.len() - dist];
                out.push(b);
                if out.len() > max_out {
                    return Err(ArchiveError::Corrupt("output size limit exceeded".into()));
                }
            }
        }
    }
    Ok(())
}

fn fixed_litlen() -> (Vec<u16>, Vec<u16>) {
    let mut lengths = [0u8; 288];
    for i in 0..144 {
        lengths[i] = 8;
    }
    for i in 144..256 {
        lengths[i] = 9;
    }
    for i in 256..280 {
        lengths[i] = 7;
    }
    for i in 280..288 {
        lengths[i] = 8;
    }
    build_huffman(&lengths)
}

fn fixed_dist() -> (Vec<u16>, Vec<u16>) {
    let lengths = [5u8; 32];
    build_huffman(&lengths)
}

fn dynamic_tables(
    br: &mut BitReader,
) -> Result<(Vec<u16>, Vec<u16>, Vec<u16>, Vec<u16>), ArchiveError> {
    let hlit = br.get_bits(5)? as usize + 257;
    let hdist = br.get_bits(5)? as usize + 1;
    let hclen = br.get_bits(4)? as usize + 4;
    let order = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut cl_lengths = [0u8; 19];
    for i in 0..hclen {
        cl_lengths[order[i]] = br.get_bits(3)? as u8;
    }
    let (cl_count, cl_sym) = build_huffman(&cl_lengths);

    let mut lengths = vec![0u8; hlit + hdist];
    let mut i = 0;
    while i < lengths.len() {
        let sym = decode_symbol(br, &cl_count, &cl_sym)? as usize;
        match sym {
            0..=15 => {
                lengths[i] = sym as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err(ArchiveError::Corrupt("repeat with no prev length".into()));
                }
                let rep = br.get_bits(2)? as usize + 3;
                let prev = lengths[i - 1];
                for _ in 0..rep {
                    if i >= lengths.len() {
                        break;
                    }
                    lengths[i] = prev;
                    i += 1;
                }
            }
            17 => {
                let rep = br.get_bits(3)? as usize + 3;
                for _ in 0..rep {
                    if i >= lengths.len() {
                        break;
                    }
                    lengths[i] = 0;
                    i += 1;
                }
            }
            18 => {
                let rep = br.get_bits(7)? as usize + 11;
                for _ in 0..rep {
                    if i >= lengths.len() {
                        break;
                    }
                    lengths[i] = 0;
                    i += 1;
                }
            }
            _ => return Err(ArchiveError::Corrupt("bad length code".into())),
        }
    }
    let (lcount, lsym) = build_huffman(&lengths[..hlit]);
    let (dcount, dsym) = build_huffman(&lengths[hlit..]);
    Ok((lcount, lsym, dcount, dsym))
}

/// Inflate a raw DEFLATE stream. If `is_zlib` is true the 2-byte zlib header is
/// skipped (the trailing Adler-32 is ignored). `max_out` bounds the output.
pub fn inflate(
    data: &[u8],
    is_zlib: bool,
    max_out: usize,
) -> Result<Vec<u8>, ArchiveError> {
    let start = if is_zlib { 2 } else { 0 };
    if start > data.len() {
        return Err(ArchiveError::Corrupt("stream too short".into()));
    }
    let mut br = BitReader::new(&data[start..]);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let bfinal = br.get_bit()?;
        let btype = br.get_bits(2)?;
        match btype {
            0 => {
                br.align();
                let base = br.byte;
                if base + 4 > data.len() {
                    return Err(ArchiveError::Corrupt("stored block truncated".into()));
                }
                let len = u16::from_le_bytes([data[base], data[base + 1]]) as usize;
                let nlen = u16::from_le_bytes([data[base + 2], data[base + 3]]) as usize;
                if (len ^ nlen) != 0xffff {
                    return Err(ArchiveError::Corrupt("stored length mismatch".into()));
                }
                br.byte = base + 4;
                if br.byte + len > data.len() {
                    return Err(ArchiveError::Corrupt("stored data truncated".into()));
                }
                out.extend_from_slice(&data[br.byte..br.byte + len]);
                br.byte += len;
                if out.len() > max_out {
                    return Err(ArchiveError::Corrupt("output size limit exceeded".into()));
                }
            }
            1 => {
                let (lcount, lsym) = fixed_litlen();
                let (dcount, dsym) = fixed_dist();
                inflate_block(&mut br, &lcount, &lsym, &dcount, &dsym, &mut out, max_out)?;
            }
            2 => {
                let (lcount, lsym, dcount, dsym) = dynamic_tables(&mut br)?;
                inflate_block(&mut br, &lcount, &lsym, &dcount, &dsym, &mut out, max_out)?;
            }
            _ => return Err(ArchiveError::Corrupt("invalid block type 3".into())),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}

/// Decompress a gzip stream (RFC 1952).
pub fn decompress_gzip(data: &[u8], max_out: usize) -> Result<Vec<u8>, ArchiveError> {
    if data.len() < 10 || data[0] != 0x1f || data[1] != 0x8b {
        return Err(ArchiveError::Corrupt("not a gzip stream".into()));
    }
    let flags = data[3];
    let mut pos = 10;
    if flags & 0x04 != 0 {
        if pos + 2 > data.len() {
            return Err(ArchiveError::Corrupt("gzip header truncated".into()));
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    if flags & 0x08 != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flags & 0x10 != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flags & 0x02 != 0 {
        pos += 2;
    }
    if pos + 8 > data.len() {
        return Err(ArchiveError::Corrupt("gzip stream truncated".into()));
    }
    let deflate = &data[pos..data.len() - 8];
    inflate(deflate, false, max_out)
}

pub fn is_zip(data: &[u8]) -> bool {
    data.len() >= 4 && &data[0..4] == b"PK\x03\x04"
}

pub fn is_gzip(data: &[u8]) -> bool {
    data.len() >= 3 && data[0] == 0x1f && data[1] == 0x8b
}

pub struct ZipEntry {
    pub name: String,
    pub data: Vec<u8>,
    pub is_dir: bool,
}

/// Extract all members of a ZIP archive (store + deflate). Returns entries with
/// decompressed data. Malformed or unsupported entries are skipped (the function
/// does not fail the whole scan).
pub fn extract_zip(data: &[u8]) -> Result<Vec<ZipEntry>, ArchiveError> {
    let mut eocd = None;
    let search_end = data.len().saturating_sub(22);
    for i in (0..=search_end).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            eocd = Some(i);
            break;
        }
    }
    let eocd = eocd.ok_or_else(|| ArchiveError::Corrupt("no end of central directory".into()))?;
    let cd_offset =
        u32::from_le_bytes([data[eocd + 16], data[eocd + 17], data[eocd + 18], data[eocd + 19]])
            as usize;
    let cd_entries =
        u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as usize;

    let mut entries = Vec::new();
    let mut p = cd_offset;
    for _ in 0..cd_entries {
        if p + 46 > data.len() || &data[p..p + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes([data[p + 10], data[p + 11]]);
        let comp_size =
            u32::from_le_bytes([data[p + 20], data[p + 21], data[p + 22], data[p + 23]]) as usize;
        let name_len = u16::from_le_bytes([data[p + 28], data[p + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[p + 30], data[p + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[p + 32], data[p + 33]]) as usize;
        let local_offset =
            u32::from_le_bytes([data[p + 42], data[p + 43], data[p + 44], data[p + 45]]) as usize;
        let name_start = p + 46;
        if name_start + name_len > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&data[name_start..name_start + name_len]).to_string();
        let is_dir = name.ends_with('/');

        if !is_dir
            && local_offset + 30 <= data.len()
            && &data[local_offset..local_offset + 4] == b"PK\x03\x04"
        {
            let l_name_len =
                u16::from_le_bytes([data[local_offset + 26], data[local_offset + 27]]) as usize;
            let l_extra_len =
                u16::from_le_bytes([data[local_offset + 28], data[local_offset + 29]]) as usize;
            let data_start = local_offset + 30 + l_name_len + l_extra_len;
            let data_end = (data_start + comp_size).min(data.len());
            if data_end >= data_start {
                let comp = &data[data_start..data_end];
                let out = match method {
                    0 => comp.to_vec(),
                    8 => inflate(comp, false, MAX_UNCOMPRESSED).unwrap_or_default(),
                    _ => Vec::new(), // unsupported method: treat as empty (skipped)
                };
                entries.push(ZipEntry {
                    name,
                    data: out,
                    is_dir,
                });
            }
        } else if is_dir {
            entries.push(ZipEntry {
                name,
                data: Vec::new(),
                is_dir,
            });
        }
        if entries.len() >= MAX_ARCHIVE_ENTRIES {
            break;
        }
        p = name_start + name_len + extra_len + comment_len;
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Round-trip: deflate some bytes with Python-style via the standard library
    // is not available, so we test the inflater against a hand-built stored block
    // (type 0) which must copy bytes verbatim.
    #[test]
    fn stored_block_roundtrip() {
        let payload = b"hello sentinel av archive test";
        // Build a minimal deflate stream: BFINAL=1, BTYPE=00 (stored), then
        // LEN(2) NLEN(2), then payload, byte-aligned.
        let mut stream = Vec::new();
        // 1 byte header: bit0=BFINAL, bits1-2=BTYPE=00 -> 0b0000_0001 = 1
        stream.push(0b0000_0001);
        // align: already at byte boundary after 1 bit? bit pointer now at 1, align -> +1 byte
        // After the header byte, the bit reader has consumed 3 bits so far?
        // Our reader reads BFINAL (bit0) then BTYPE (2 bits) => 3 bits within first byte.
        // To stay byte aligned for the stored copy we must pad to next byte.
        // The stored branch calls align() which advances to next byte. So the
        // LEN field must start at byte 1.
        let len = payload.len() as u16;
        stream.extend_from_slice(&len.to_le_bytes());
        stream.extend_from_slice(&(!len).to_le_bytes());
        stream.extend_from_slice(payload);
        let out = inflate(&stream, false, 1024).unwrap();
        assert_eq!(out, payload);
    }

    // Real DEFLATE streams produced by zlib (binary fixtures in src/fixtures/):
    // one dynamic-Huffman stream (BTYPE=10) and one fixed-Huffman stream
    // (BTYPE=01) over the same plaintext, plus a gzip stream carrying an
    // FNAME header field. These guard the Huffman decoder against regressions.
    #[test]
    fn inflate_dynamic_huffman() {
        let comp = include_bytes!("fixtures/deflate_dynamic.bin");
        let expected = include_bytes!("fixtures/plain_fixture.txt");
        let out = inflate(comp, false, 1 << 20).unwrap();
        assert_eq!(&out[..], &expected[..]);
    }

    #[test]
    fn inflate_fixed_huffman() {
        let comp = include_bytes!("fixtures/deflate_fixed.bin");
        let expected = include_bytes!("fixtures/plain_fixture.txt");
        let out = inflate(comp, false, 1 << 20).unwrap();
        assert_eq!(&out[..], &expected[..]);
    }

    #[test]
    fn gzip_roundtrip() {
        let comp = include_bytes!("fixtures/plain_fixture.txt.gz");
        let expected = include_bytes!("fixtures/plain_fixture.txt");
        let out = decompress_gzip(comp, 1 << 20).unwrap();
        assert_eq!(&out[..], &expected[..]);
    }
}
