//! Mini YARA engine (subset): parses .yar rule files and matches them
//! against file bytes. Supported: text strings (escapes \xNN, nocase,
//! wide), hex strings (wildcards ??, jumps [n-m], alternation),
//! conditions with and/or/not, any/all/N of them, #count comparisons,
//! filesize and uint16() checks. Regex strings are parsed but never
//! match (subset limitation). Ships an embedded ruleset
//! (assets/aether.yar) and loads user rules from <data>/yara/*.yar.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum HexTok {
    Byte(u8),
    Any,
    Jump(u16, u16),
    Alt(Vec<Vec<HexTok>>),
}

#[derive(Debug, Clone)]
pub(crate) enum StrKind {
    Text { needle: Vec<u8>, nocase: bool, wide: bool },
    Hex { pat: Vec<HexTok> },
    Unsupported, // regex etc. — parsed, never matches
}

#[derive(Debug, Clone)]
pub(crate) struct StringDef {
    pub name: String, // without $
    pub kind: StrKind,
}

#[derive(Debug, Clone)]
pub(crate) enum Expr {
    True,
    False,
    Str(String),          // $name (may end with '*' prefix wildcard)
    Count(String, Cmp, u64), // #name cmp N
    OfThem(Option<u64>, Vec<String>), // None=any, Some(n); empty list = all strings
    AllOf(Vec<String>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    FileSize(Cmp, u64),
    Uint16(usize, Cmp, u64),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Cmp {
    Eq, Ne, Lt, Gt, Le, Ge,
}
impl Cmp {
    fn apply(self, a: u64, b: u64) -> bool {
        match self {
            Cmp::Eq => a == b,
            Cmp::Ne => a != b,
            Cmp::Lt => a < b,
            Cmp::Gt => a > b,
            Cmp::Le => a <= b,
            Cmp::Ge => a >= b,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Rule {
    pub name: String,
    pub severity: String,
    pub strings: Vec<StringDef>,
    pub condition: Expr,
}

#[derive(Debug, Clone)]
pub struct YaraHit {
    pub rule: String,
    pub severity: String,
}

/* ---------------- matching ---------------- */

fn hex_match_from(pat: &[HexTok], data: &[u8], ti: usize, pos: usize) -> Option<usize> {
    if ti == pat.len() {
        return Some(pos);
    }
    match &pat[ti] {
        HexTok::Byte(b) => {
            if pos < data.len() && data[pos] == *b {
                hex_match_from(pat, data, ti + 1, pos + 1)
            } else {
                None
            }
        }
        HexTok::Any => {
            if pos < data.len() {
                hex_match_from(pat, data, ti + 1, pos + 1)
            } else {
                None
            }
        }
        HexTok::Jump(lo, hi) => {
            let mut skip = *lo as usize;
            loop {
                let end = pos + skip;
                if end > data.len() {
                    return None;
                }
                if let Some(e) = hex_match_from(pat, data, ti + 1, end) {
                    return Some(e);
                }
                if skip >= *hi as usize {
                    return None;
                }
                skip += 1;
            }
        }
        HexTok::Alt(alts) => {
            for alt in alts {
                // splice alt tokens then rest
                let mut combined: Vec<HexTok> = alt.clone();
                combined.extend(pat[ti + 1..].iter().cloned());
                if let Some(e) = hex_match_from(&combined, data, 0, pos) {
                    return Some(e);
                }
            }
            None
        }
    }
}

/// Match hex pattern exactly at `pos`; returns end position.
pub(crate) fn hex_match_at(pat: &[HexTok], data: &[u8], pos: usize) -> Option<usize> {
    hex_match_from(pat, data, 0, pos)
}

fn first_fixed_byte(pat: &[HexTok]) -> Option<(usize, u8)> {
    // returns (min prefix length before it, byte) for prefiltering
    let mut skipped = 0usize;
    for t in pat {
        match t {
            HexTok::Byte(b) => return Some((skipped, *b)),
            HexTok::Any => skipped += 1,
            HexTok::Jump(lo, _) => skipped += *lo as usize,
            HexTok::Alt(_) => return None,
        }
    }
    None
}

fn find_hex(pat: &[HexTok], data: &[u8], cap: usize) -> usize {
    if pat.is_empty() || data.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    // minimum total length (for bounds)
    let min_len: usize = pat
        .iter()
        .map(|t| match t {
            HexTok::Byte(_) | HexTok::Any => 1,
            HexTok::Jump(lo, _) => *lo as usize,
            HexTok::Alt(alts) => alts
                .iter()
                .map(|a| {
                    a.iter()
                        .map(|t| match t {
                            HexTok::Byte(_) | HexTok::Any => 1,
                            HexTok::Jump(lo, _) => *lo as usize,
                            HexTok::Alt(_) => 0,
                        })
                        .sum::<usize>()
                })
                .min()
                .unwrap_or(0),
        })
        .sum();
    if min_len == 0 || data.len() < min_len {
        // still try full brute force for zero-min patterns (rare)
        if min_len > 0 {
            return 0;
        }
    }
    match first_fixed_byte(pat) {
        Some((skip, b)) => {
            let mut i = skip;
            while i + min_len <= data.len() && count < cap {
                // find next occurrence of b at position i
                match data[i..].iter().position(|&x| x == b) {
                    Some(off) => {
                        let pos = i + off - skip;
                        if hex_match_at(pat, data, pos).is_some() {
                            count += 1;
                        }
                        i = pos + skip + 1;
                    }
                    None => break,
                }
            }
            count
        }
        None => {
            let mut pos = 0usize;
            while pos + min_len <= data.len() && count < cap {
                if hex_match_at(pat, data, pos).is_some() {
                    count += 1;
                }
                pos += 1;
            }
            count
        }
    }
}

fn find_bytes(data: &[u8], needle: &[u8], nocase: bool, cap: usize) -> usize {
    if needle.is_empty() || data.len() < needle.len() {
        return 0;
    }
    let first = needle[0];
    let mut count = 0usize;
    let mut i = 0usize;
    while count < cap {
        let hay = &data[i..];
        let rel = if nocase {
            let fl = first.to_ascii_lowercase();
            let fh = first.to_ascii_uppercase();
            hay.iter().position(|&x| x == fl || x == fh)
        } else {
            hay.iter().position(|&x| x == first)
        };
        let off = match rel {
            Some(o) => o,
            None => break,
        };
        let pos = i + off;
        if pos + needle.len() > data.len() {
            break;
        }
        let w = &data[pos..pos + needle.len()];
        let ok = if nocase { w.eq_ignore_ascii_case(needle) } else { w == needle };
        if ok {
            count += 1;
        }
        i = pos + 1;
    }
    count
}

fn count_string(def: &StringDef, data: &[u8], cap: usize) -> usize {
    match &def.kind {
        StrKind::Text { needle, nocase, wide } => {
            let mut n = find_bytes(data, needle, *nocase, cap);
            if *wide {
                let mut w = Vec::with_capacity(needle.len() * 2);
                for &b in needle {
                    w.push(b);
                    w.push(0);
                }
                n += find_bytes(data, &w, false, cap);
            }
            n
        }
        StrKind::Hex { pat } => find_hex(pat, data, cap),
        StrKind::Unsupported => 0,
    }
}

/* ---------------- condition evaluation ---------------- */

fn eval_expr(
    e: &Expr,
    counts: &HashMap<String, usize>,
    rule: &Rule,
    data: &[u8],
) -> bool {
    match e {
        Expr::True => true,
        Expr::False => false,
        Expr::Str(name) => str_matched(name, counts),
        Expr::Count(name, cmp, n) => {
            let c = str_count(name, counts) as u64;
            cmp.apply(c, *n)
        }
        Expr::OfThem(want, names) => {
            let list: Vec<&String> = if names.is_empty() {
                rule.strings.iter().map(|s| &s.name).collect()
            } else {
                names.iter().collect()
            };
            if list.is_empty() {
                return false;
            }
            let hit = list.iter().filter(|n| str_matched(n, counts)).count() as u64;
            match want {
                None => hit >= 1,
                Some(w) => hit >= *w,
            }
        }
        Expr::AllOf(names) => {
            let list: Vec<&String> = if names.is_empty() {
                rule.strings.iter().map(|s| &s.name).collect()
            } else {
                names.iter().collect()
            };
            !list.is_empty() && list.iter().all(|n| str_matched(n, counts))
        }
        Expr::And(a, b) => eval_expr(a, counts, rule, data) && eval_expr(b, counts, rule, data),
        Expr::Or(a, b) => eval_expr(a, counts, rule, data) || eval_expr(b, counts, rule, data),
        Expr::Not(a) => !eval_expr(a, counts, rule, data),
        Expr::FileSize(cmp, n) => cmp.apply(data.len() as u64, *n),
        Expr::Uint16(off, cmp, n) => {
            if *off + 2 <= data.len() {
                let v = u16::from_le_bytes([data[*off], data[*off + 1]]) as u64;
                cmp.apply(v, *n)
            } else {
                false
            }
        }
    }
}

fn str_count(name: &str, counts: &HashMap<String, usize>) -> usize {
    if let Some(stripped) = name.strip_suffix('*') {
        counts
            .iter()
            .filter(|(k, _)| k.starts_with(stripped))
            .map(|(_, v)| *v)
            .sum()
    } else {
        counts.get(name).copied().unwrap_or(0)
    }
}

fn str_matched(name: &str, counts: &HashMap<String, usize>) -> bool {
    str_count(name, counts) > 0
}

/* ---------------- parser ---------------- */

fn strip_comments(text: &str) -> String {
    let cs: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_str = false;
    while i < cs.len() {
        let c = cs[i];
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < cs.len() {
                out.push(cs[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < cs.len() && cs[i + 1] == '/' {
            while i < cs.len() && cs[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < cs.len() && cs[i + 1] == '*' {
            i += 2;
            while i + 1 < cs.len() && !(cs[i] == '*' && cs[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(cs.len());
            out.push(' ');
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

struct Cur {
    cs: Vec<char>,
    i: usize,
}
impl Cur {
    fn new(s: &str) -> Cur {
        Cur { cs: s.chars().collect(), i: 0 }
    }
    fn peek(&self) -> Option<char> {
        self.cs.get(self.i).copied()
    }
    fn skip_ws(&mut self) {
        while self.peek().map(|c| c.is_whitespace()).unwrap_or(false) {
            self.i += 1;
        }
    }
    fn read_ident(&mut self) -> String {
        let mut s = String::new();
        while let Some(c) = self.peek() {
            if c.is_alphanumeric() || c == '_' {
                s.push(c);
                self.i += 1;
            } else {
                break;
            }
        }
        s
    }
    fn expect(&mut self, c: char) -> bool {
        self.skip_ws();
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn read_quoted(&mut self) -> Option<Vec<u8>> {
        // assumes current char is '"'
        if self.peek() != Some('"') {
            return None;
        }
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        while let Some(c) = self.peek() {
            self.i += 1;
            match c {
                '"' => return Some(out),
                '\\' => {
                    let e = self.peek()?;
                    self.i += 1;
                    match e {
                        'n' => out.push(b'\n'),
                        'r' => out.push(b'\r'),
                        't' => out.push(b'\t'),
                        '"' => out.push(b'"'),
                        '\\' => out.push(b'\\'),
                        'x' => {
                            let h1 = self.peek()?;
                            self.i += 1;
                            let h2 = self.peek()?;
                            self.i += 1;
                            let v = u8::from_str_radix(&format!("{}{}", h1, h2), 16).unwrap_or(0);
                            out.push(v);
                        }
                        other => {
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
                        }
                    }
                }
                _ => {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
            }
        }
        None
    }
}

pub(crate) fn parse_hex_pattern(inner: &str) -> Vec<HexTok> {
    parse_hex_inner(inner)
}

fn parse_hex_inner(inner: &str) -> Vec<HexTok> {
    // tokenize: bytes, ??, [n-m], ( alt | alt )
    let cs: Vec<char> = inner.chars().collect();
    let mut i = 0usize;
    fn read_seq(cs: &[char], i: &mut usize, in_alt: bool) -> (Vec<HexTok>, Vec<Vec<HexTok>>) {
        let mut toks: Vec<HexTok> = Vec::new();
        let mut alts: Vec<Vec<HexTok>> = Vec::new();
        let mut cur_alt: Vec<HexTok> = Vec::new();
        let in_group = in_alt;
        while *i < cs.len() {
            let c = cs[*i];
            if c.is_whitespace() {
                *i += 1;
                continue;
            }
            if c == ')' {
                *i += 1;
                break;
            }
            if c == '|' {
                alts.push(std::mem::take(&mut cur_alt));
                *i += 1;
                continue;
            }
            if c == '(' {
                *i += 1;
                let (sub, sub_alts) = read_seq(cs, i, true);
                let mut all = sub_alts;
                all.push(sub);
                toks.push(HexTok::Alt(all));
                continue;
            }
            if c == '[' {
                *i += 1;
                let mut num = String::new();
                let mut hi: Option<String> = None;
                let mut cur = &mut num;
                while *i < cs.len() && cs[*i] != ']' {
                    if cs[*i] == '-' {
                        hi = Some(String::new());
                        cur = hi.as_mut().unwrap();
                    } else {
                        cur.push(cs[*i]);
                    }
                    *i += 1;
                }
                if *i < cs.len() {
                    *i += 1; // ']'
                }
                let lo: u16 = num.trim().parse().unwrap_or(0);
                let hiv: u16 = hi.and_then(|h| h.trim().parse().ok()).unwrap_or(lo);
                let tok = HexTok::Jump(lo, hiv.max(lo));
                if in_group { cur_alt.push(tok); } else { toks.push(tok); }
                continue;
            }
            if c == '?' {
                *i += 1;
                if *i < cs.len() && cs[*i] == '?' {
                    *i += 1;
                }
                if in_group { cur_alt.push(HexTok::Any); } else { toks.push(HexTok::Any); }
                continue;
            }
            if c.is_ascii_hexdigit() {
                let h1 = c;
                *i += 1;
                let h2 = if *i < cs.len() && cs[*i].is_ascii_hexdigit() {
                    let v = cs[*i];
                    *i += 1;
                    v
                } else {
                    h1
                };
                let b = u8::from_str_radix(&format!("{}{}", h1, h2), 16).unwrap_or(0);
                if in_group { cur_alt.push(HexTok::Byte(b)); } else { toks.push(HexTok::Byte(b)); }
                continue;
            }
            // unknown char: skip
            *i += 1;
        }
        if in_group {
            alts.push(cur_alt);
        }
        (toks, alts)
    }
    let (toks, _) = read_seq(&cs, &mut i, false);
    toks
}

/* condition tokenizer + parser */

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Dollar(String),
    Num(u64),
    Hash,
    LParen,
    RParen,
    Comma,
    Cmp(Cmp),
}

fn tokenize_condition(s: &str) -> Vec<Tok> {
    let cs: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < cs.len() {
        let c = cs[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => { out.push(Tok::LParen); i += 1; }
            ')' => { out.push(Tok::RParen); i += 1; }
            ',' => { out.push(Tok::Comma); i += 1; }
            '#' => { out.push(Tok::Hash); i += 1; }
            '$' => {
                i += 1;
                let mut name = String::new();
                while i < cs.len() && (cs[i].is_alphanumeric() || cs[i] == '_') {
                    name.push(cs[i]);
                    i += 1;
                }
                if i < cs.len() && cs[i] == '*' {
                    name.push('*');
                    i += 1;
                }
                out.push(Tok::Dollar(name));
            }
            '=' => {
                if i + 1 < cs.len() && cs[i + 1] == '=' { i += 2; } else { i += 1; }
                out.push(Tok::Cmp(Cmp::Eq));
            }
            '!' => {
                i += 1;
                if i < cs.len() && cs[i] == '=' { i += 1; }
                out.push(Tok::Cmp(Cmp::Ne));
            }
            '<' => {
                i += 1;
                if i < cs.len() && cs[i] == '=' {
                    i += 1;
                    out.push(Tok::Cmp(Cmp::Le));
                } else {
                    out.push(Tok::Cmp(Cmp::Lt));
                }
            }
            '>' => {
                i += 1;
                if i < cs.len() && cs[i] == '=' {
                    i += 1;
                    out.push(Tok::Cmp(Cmp::Ge));
                } else {
                    out.push(Tok::Cmp(Cmp::Gt));
                }
            }
            _ if c.is_ascii_digit() => {
                let mut num = String::new();
                while i < cs.len() && (cs[i].is_ascii_digit() || cs[i] == 'x' || cs[i] == 'X' || ('a'..='f').contains(&cs[i]) || ('A'..='F').contains(&cs[i])) {
                    // stop hex-letter greediness after 0x only implicitly via parse below
                    num.push(cs[i]);
                    i += 1;
                    if !num.starts_with("0x") && !num.starts_with("0X") && cs[i - 1].is_ascii_alphabetic() {
                        break;
                    }
                }
                let mut mult: u64 = 1;
                let mut suffix = String::new();
                while i < cs.len() && cs[i].is_ascii_alphabetic() {
                    suffix.push(cs[i].to_ascii_uppercase());
                    i += 1;
                }
                mult = match suffix.as_str() {
                    "KB" => 1024,
                    "MB" => 1024 * 1024,
                    "GB" => 1024 * 1024 * 1024,
                    _ => 1,
                };
                let v = if let Some(hex) = num.strip_prefix("0x").or_else(|| num.strip_prefix("0X")) {
                    u64::from_str_radix(hex, 16).unwrap_or(0)
                } else {
                    num.parse::<u64>().unwrap_or(0)
                };
                out.push(Tok::Num(v * mult));
            }
            _ if c.is_alphabetic() || c == '_' => {
                let mut id = String::new();
                while i < cs.len() && (cs[i].is_alphanumeric() || cs[i] == '_') {
                    id.push(cs[i]);
                    i += 1;
                }
                out.push(Tok::Ident(id));
            }
            _ => {
                i += 1;
            }
        }
    }
    out
}

struct CondParser {
    toks: Vec<Tok>,
    i: usize,
}
impl CondParser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.i)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.i).cloned();
        if t.is_some() {
            self.i += 1;
        }
        t
    }
    fn parse_expr(&mut self) -> Expr {
        self.parse_or()
    }
    fn parse_or(&mut self) -> Expr {
        let mut lhs = self.parse_and();
        while matches!(self.peek(), Some(Tok::Ident(id)) if id == "or") {
            self.next();
            let rhs = self.parse_and();
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        lhs
    }
    fn parse_and(&mut self) -> Expr {
        let mut lhs = self.parse_not();
        while matches!(self.peek(), Some(Tok::Ident(id)) if id == "and") {
            self.next();
            let rhs = self.parse_not();
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        lhs
    }
    fn parse_not(&mut self) -> Expr {
        if matches!(self.peek(), Some(Tok::Ident(id)) if id == "not") {
            self.next();
            return Expr::Not(Box::new(self.parse_not()));
        }
        self.parse_atom()
    }
    fn parse_of_list(&mut self) -> Vec<String> {
        // '(' already consumed by caller in some paths; handle both
        let mut names = Vec::new();
        if matches!(self.peek(), Some(Tok::LParen)) {
            self.next();
            loop {
                match self.next() {
                    Some(Tok::Dollar(n)) => names.push(n),
                    Some(Tok::RParen) | None => break,
                    _ => {}
                }
                if matches!(self.peek(), Some(Tok::Comma)) {
                    self.next();
                }
            }
        }
        names
    }
    fn parse_atom(&mut self) -> Expr {
        match self.next() {
            Some(Tok::LParen) => {
                let e = self.parse_expr();
                if matches!(self.peek(), Some(Tok::RParen)) {
                    self.next();
                }
                e
            }
            Some(Tok::Dollar(n)) => Expr::Str(n),
            Some(Tok::Hash) => {
                // YARA: #a (no $) and #$a both mean "count of $a"
                let name = match self.next() {
                    Some(Tok::Dollar(n)) => n,
                    Some(Tok::Ident(n)) => n,
                    _ => return Expr::False,
                };
                match self.next() {
                    Some(Tok::Cmp(cmp)) => {
                        let n = match self.next() {
                            Some(Tok::Num(v)) => v,
                            _ => 0,
                        };
                        Expr::Count(name, cmp, n)
                    }
                    _ => Expr::Str(name),
                }
            }
            Some(Tok::Num(n)) => {
                // "N of them" / "N of ($a,...)"
                if matches!(self.peek(), Some(Tok::Ident(id)) if id == "of") {
                    self.next();
                    if matches!(self.peek(), Some(Tok::Ident(id)) if id == "them") {
                        self.next();
                        return Expr::OfThem(Some(n), Vec::new());
                    }
                    let names = self.parse_of_list();
                    return Expr::OfThem(Some(n), names);
                }
                Expr::False
            }
            Some(Tok::Ident(id)) => match id.as_str() {
                "true" => Expr::True,
                "false" => Expr::False,
                "filesize" => {
                    match (self.next(), self.next()) {
                        (Some(Tok::Cmp(cmp)), Some(Tok::Num(v))) => Expr::FileSize(cmp, v),
                        _ => Expr::False,
                    }
                }
                "uint16" => {
                    // '(' Num ')' Cmp Num
                    let _lp = self.next();
                    let off = match self.next() {
                        Some(Tok::Num(v)) => v as usize,
                        _ => 0,
                    };
                    let _rp = self.next();
                    match (self.next(), self.next()) {
                        (Some(Tok::Cmp(cmp)), Some(Tok::Num(v))) => Expr::Uint16(off, cmp, v),
                        _ => Expr::False,
                    }
                }
                "any" | "all" => {
                    // expect "of"
                    if matches!(self.peek(), Some(Tok::Ident(o)) if o == "of") {
                        self.next();
                    }
                    if matches!(self.peek(), Some(Tok::Ident(t)) if t == "them") {
                        self.next();
                        if id == "any" {
                            return Expr::OfThem(None, Vec::new());
                        }
                        return Expr::AllOf(Vec::new());
                    }
                    let names = self.parse_of_list();
                    if id == "any" {
                        Expr::OfThem(None, names)
                    } else {
                        Expr::AllOf(names)
                    }
                }
                _ => Expr::False,
            },
            _ => Expr::False,
        }
    }
}

fn parse_condition(text: &str) -> Expr {
    let toks = tokenize_condition(text);
    let mut p = CondParser { toks, i: 0 };
    p.parse_expr()
}

/* rule-file parsing */

fn next_is_section(cur: &Cur) -> bool {
    // at current pos: ident followed (after ws) by ':'
    let mut j = cur.i;
    let mut saw = false;
    while j < cur.cs.len() {
        let c = cur.cs[j];
        if c.is_alphanumeric() || c == '_' {
            saw = true;
            j += 1;
        } else {
            break;
        }
    }
    if !saw {
        return false;
    }
    while j < cur.cs.len() && cur.cs[j].is_whitespace() {
        j += 1;
    }
    j < cur.cs.len() && cur.cs[j] == ':'
}

fn parse_meta(cur: &mut Cur, severity: &mut String) {
    loop {
        cur.skip_ws();
        match cur.peek() {
            None | Some('}') => return,
            _ => {}
        }
        if next_is_section(cur) {
            return;
        }
        let save = cur.i;
        let key = cur.read_ident();
        if key.is_empty() {
            cur.i += 1;
            continue;
        }
        cur.skip_ws();
        if cur.peek() == Some('=') {
            cur.i += 1;
            cur.skip_ws();
            if cur.peek() == Some('"') {
                if let Some(v) = cur.read_quoted() {
                    if key == "severity" {
                        *severity = String::from_utf8_lossy(&v).to_lowercase();
                    }
                }
            } else {
                let _ = cur.read_ident();
                // numeric/bool tails: skip to whitespace
                while let Some(c) = cur.peek() {
                    if c.is_whitespace() || c == '}' {
                        break;
                    }
                    cur.i += 1;
                }
            }
        } else {
            cur.i = save + key.len();
            // a lone ident (shouldn't happen) — advance one char to avoid loop
            cur.i += 1;
        }
    }
}

fn parse_strings(cur: &mut Cur, defs: &mut Vec<StringDef>) {
    loop {
        cur.skip_ws();
        match cur.peek() {
            None | Some('}') => return,
            Some('$') => {}
            Some(_) => {
                if next_is_section(cur) {
                    return;
                }
                cur.i += 1;
                continue;
            }
        }
        cur.i += 1; // $
        let name = cur.read_ident();
        if name.is_empty() {
            continue;
        }
        cur.skip_ws();
        if cur.peek() == Some('=') {
            cur.i += 1;
        }
        cur.skip_ws();
        let mut kind = StrKind::Unsupported;
        match cur.peek() {
            Some('"') => {
                let needle = cur.read_quoted().unwrap_or_default();
                kind = StrKind::Text { needle, nocase: false, wide: false };
            }
            Some('{') => {
                cur.i += 1;
                let mut inner = String::new();
                while let Some(c) = cur.peek() {
                    cur.i += 1;
                    if c == '}' {
                        break;
                    }
                    inner.push(c);
                }
                kind = StrKind::Hex { pat: parse_hex_inner(&inner) };
            }
            Some('/') => {
                // regex literal: consume until closing '/'
                cur.i += 1;
                while let Some(c) = cur.peek() {
                    cur.i += 1;
                    if c == '\\' {
                        if cur.peek().is_some() {
                            cur.i += 1;
                        }
                        continue;
                    }
                    if c == '/' {
                        break;
                    }
                }
            }
            _ => {}
        }
        // modifiers
        loop {
            let save = cur.i;
            cur.skip_ws();
            if next_is_section(cur) {
                cur.i = save;
                break;
            }
            let m = cur.read_ident();
            if m.is_empty() {
                break;
            }
            match m.as_str() {
                "nocase" => {
                    if let StrKind::Text { nocase, .. } = &mut kind {
                        *nocase = true;
                    }
                }
                "wide" => {
                    if let StrKind::Text { wide, .. } = &mut kind {
                        *wide = true;
                    }
                }
                _ => {}
            }
            if cur.peek() == Some('$') {
                break;
            }
        }
        defs.push(StringDef { name, kind });
    }
}

fn parse_rule_file(text: &str) -> Vec<Rule> {
    let cleaned = strip_comments(text);
    let mut cur = Cur::new(&cleaned);
    let mut rules = Vec::new();
    loop {
        cur.skip_ws();
        // skip import lines and private/global prefixes
        let save = cur.i;
        let w = cur.read_ident();
        match w.as_str() {
            "import" => {
                cur.skip_ws();
                if cur.peek() == Some('"') {
                    let _ = cur.read_quoted();
                }
                continue;
            }
            "private" | "global" => {
                cur.skip_ws();
                let w2 = cur.read_ident();
                if w2 != "rule" {
                    continue;
                }
            }
            "rule" => {}
            "" => {
                if cur.i >= cur.cs.len() {
                    break;
                }
                cur.i += 1;
                continue;
            }
            _ => {
                cur.i = save + w.len();
                continue;
            }
        }
        cur.skip_ws();
        let name = cur.read_ident();
        if name.is_empty() {
            continue;
        }
        // tags until '{'
        let mut found = false;
        while let Some(c) = cur.peek() {
            cur.i += 1;
            if c == '{' {
                found = true;
                break;
            }
            if c == '}' {
                break;
            }
        }
        if !found {
            continue;
        }
        let mut severity = "medium".to_string();
        let mut strings: Vec<StringDef> = Vec::new();
        let mut condition: Option<Expr> = None;
        loop {
            cur.skip_ws();
            match cur.peek() {
                None => break,
                Some('}') => {
                    cur.i += 1;
                    break;
                }
                _ => {}
            }
            let sec = cur.read_ident();
            if sec.is_empty() {
                cur.i += 1;
                continue;
            }
            cur.skip_ws();
            if cur.peek() == Some(':') {
                cur.i += 1;
            }
            match sec.as_str() {
                "meta" => parse_meta(&mut cur, &mut severity),
                "strings" => parse_strings(&mut cur, &mut strings),
                "condition" => {
                    // raw until '}' depth 0
                    let mut raw = String::new();
                    let mut depth = 0i32;
                    while let Some(c) = cur.peek() {
                        if c == '{' {
                            depth += 1;
                        }
                        if c == '}' {
                            if depth == 0 {
                                break;
                            }
                            depth -= 1;
                        }
                        raw.push(c);
                        cur.i += 1;
                    }
                    condition = Some(parse_condition(&raw));
                }
                _ => {
                    // unknown section: skip until next section header or '}'
                    loop {
                        cur.skip_ws();
                        match cur.peek() {
                            None | Some('}') => break,
                            _ => {
                                if next_is_section(&cur) {
                                    break;
                                }
                                cur.i += 1;
                            }
                        }
                    }
                }
            }
        }
        if let Some(cond) = condition {
            if !strings.is_empty() {
                rules.push(Rule { name, severity, strings, condition: cond });
            }
        }
    }
    rules
}

/* ---------------- engine ---------------- */

#[derive(Debug, Default)]
pub struct Engine {
    rules: Vec<Rule>,
}

impl Engine {
    pub fn parse(text: &str) -> Engine {
        Engine { rules: parse_rule_file(text) }
    }
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
    pub fn scan(&self, data: &[u8]) -> Vec<YaraHit> {
        let mut hits = Vec::new();
        for rule in &self.rules {
            let mut counts: HashMap<String, usize> = HashMap::new();
            for def in &rule.strings {
                let c = count_string(def, data, 256);
                counts.insert(def.name.clone(), c);
            }
            if eval_expr(&rule.condition, &counts, rule, data) {
                hits.push(YaraHit { rule: rule.name.clone(), severity: rule.severity.clone() });
            }
        }
        hits
    }
}

static EMBEDDED_RULES: &str = include_str!("../assets/aether.yar");
static GLOBAL: OnceLock<Engine> = OnceLock::new();

pub fn user_rules_dir() -> PathBuf {
    crate::data_dir().join("yara")
}

/// Embedded rules + every *.yar under <data>/yara (sorted).
pub fn global_engine() -> &'static Engine {
    GLOBAL.get_or_init(|| {
        let mut e = Engine::parse(EMBEDDED_RULES);
        let dir = user_rules_dir();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            let mut files: Vec<PathBuf> = rd
                .flatten()
                .map(|en| en.path())
                .filter(|p| p.extension().map(|x| x == "yar").unwrap_or(false))
                .collect();
            files.sort();
            for f in files {
                if let Ok(text) = std::fs::read_to_string(&f) {
                    e.rules.extend(parse_rule_file(&text));
                }
            }
        }
        e
    })
}

pub fn scan(data: &[u8]) -> Vec<YaraHit> {
    global_engine().scan(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_rules_parse() {
        let e = Engine::parse(EMBEDDED_RULES);
        assert!(e.rule_count() >= 12, "got {}", e.rule_count());
        let names: Vec<&str> = e.rules.iter().map(|r| r.name.as_str()).collect();
        assert!(names.contains(&"EICAR_Test_File"));
        assert!(names.contains(&"Shellcode_Prologue"));
    }

    #[test]
    fn eicar_detected() {
        let data = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let hits = scan(data);
        assert!(hits.iter().any(|h| h.rule == "EICAR_Test_File"), "{:?}", hits);
    }

    #[test]
    fn hex_jump_alt() {
        let text = r#"
rule T1 {
    strings:
        $a = { 41 [1-3] 42 ( 43 44 | 45 ) }
        $b = "hello" nocase
    condition:
        $a and $b
}
"#;
        let e = Engine::parse(text);
        assert_eq!(e.rule_count(), 1);
        let hits = e.scan(b"xxA\x99\x99BCyyHELLOzz");
        assert_eq!(hits.len(), 1);
        assert!(e.scan(b"nothing here").is_empty());
    }

    #[test]
    fn of_them_and_count() {
        let text = r#"
rule T2 {
    strings:
        $a = "one"
        $b = "two"
        $c = "three"
    condition:
        2 of them and #a >= 1
}
"#;
        let e = Engine::parse(text);
        assert_eq!(e.scan(b"one two").len(), 1);
        assert!(e.scan(b"one").is_empty());
    }

    #[test]
    fn wide_string_matches() {
        let text = r#"
rule T3 {
    strings:
        $g = "Global\\" wide
    condition:
        any of them
}
"#;
        let e = Engine::parse(text);
        let mut data = Vec::new();
        for b in b"xxGlobal\\yy" {
            data.push(*b);
            data.push(0);
        }
        assert_eq!(e.scan(&data).len(), 1);
    }
}
