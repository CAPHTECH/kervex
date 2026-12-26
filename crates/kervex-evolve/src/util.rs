//! Pure-`std`, zero-`unsafe` internal utilities for `kervex-evolve`.
//!
//! Provides FIPS 180-4 SHA-256, bounded strict JSON codec, single-line TOML
//! admission helper, prompt-injection text sanitization, descriptor-safe
//! regular-file/atomic-write helpers, bounded subprocess runner, and a
//! read-only Twin Core state/journal view for `twin`-less ledger queries.

use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// FIPS 180-4 SHA-256
// ---------------------------------------------------------------------------

const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_H0;
    let mut offset = 0usize;
    while offset + 64 <= data.len() {
        let mut block = [0u8; 64];
        block.copy_from_slice(&data[offset..offset + 64]);
        compress_block(&mut state, &block);
        offset += 64;
    }

    let rem = &data[offset..];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail = if rem.len() + 9 <= 64 { 64 } else { 128 };
    tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_be_bytes());

    let mut tail_off = 0usize;
    while tail_off < total_tail {
        let mut block = [0u8; 64];
        block.copy_from_slice(&tail[tail_off..tail_off + 64]);
        compress_block(&mut state, &block);
        tail_off += 64;
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, word) in w[..16].iter_mut().enumerate() {
        let start = i * 4;
        *word = u32::from_be_bytes([
            block[start],
            block[start + 1],
            block[start + 2],
            block[start + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

pub fn sha256_hex(data: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

pub fn complete_lines_end(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |idx| idx + 1)
}

pub fn sanitize_untrusted_text(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut chars = input.chars().peekable();
    let mut count = 0usize;

    while let Some(ch) = chars.next() {
        if count >= max_chars {
            out.push_str("...[truncated]");
            break;
        }
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        match ch {
            '\n' | '\t' => {
                out.push(ch);
                count += 1;
            }
            '\r' => {}
            c if (c as u32) < 0x20 || ('\x7f'..='\u{9f}').contains(&c) => {
                let esc = format!("\\u{{{:04x}}}", c as u32);
                out.push_str(&esc);
                count += esc.len();
            }
            c => {
                out.push(c);
                count += 1;
            }
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Strict bounded JSON parser & compact serializer
// ---------------------------------------------------------------------------

pub mod json {
    use std::collections::BTreeMap;

    pub const GATE_DEPTH: usize = 128;

    #[derive(Debug, Clone, PartialEq)]
    pub enum JsonValue {
        Null,
        Bool(bool),
        Number(String),
        String(String),
        Array(Vec<JsonValue>),
        Object(BTreeMap<String, JsonValue>),
    }

    impl JsonValue {
        pub fn as_str(&self) -> Option<&str> {
            match self {
                JsonValue::String(s) => Some(s.as_str()),
                _ => None,
            }
        }

        pub fn as_bool(&self) -> Option<bool> {
            match self {
                JsonValue::Bool(b) => Some(*b),
                _ => None,
            }
        }

        pub fn as_number(&self) -> Option<&str> {
            match self {
                Self::Number(n) => Some(n),
                _ => None,
            }
        }

        pub fn as_u64(&self) -> Option<u64> {
            self.as_number()?.parse().ok()
        }

        pub fn as_i64(&self) -> Option<i64> {
            let number = self.as_number()?;
            number.parse().ok().or_else(|| {
                let value = number.parse::<f64>().ok()?;
                (value.fract() == 0.0).then_some(value as i64)
            })
        }

        pub fn as_f64(&self) -> Option<f64> {
            let number = self.as_number()?;
            number
                .parse::<i64>()
                .map(|n| n as f64)
                .or_else(|_| number.parse())
                .ok()
        }

        pub fn as_array(&self) -> Option<&[JsonValue]> {
            match self {
                JsonValue::Array(arr) => Some(arr.as_slice()),
                _ => None,
            }
        }

        pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
            match self {
                JsonValue::Object(map) => Some(map),
                _ => None,
            }
        }

        pub fn get(&self, key: &str) -> Option<&JsonValue> {
            self.as_object()?.get(key)
        }

        pub fn get_path(&self, path: &[&str]) -> Option<&JsonValue> {
            let mut cur = self;
            for segment in path {
                cur = cur.get(segment)?;
            }
            Some(cur)
        }

        pub fn to_json_string(&self) -> String {
            let mut out = String::new();
            self.write_to(&mut out);
            out
        }

        fn write_to(&self, out: &mut String) {
            match self {
                JsonValue::Null => out.push_str("null"),
                JsonValue::Bool(true) => out.push_str("true"),
                JsonValue::Bool(false) => out.push_str("false"),
                JsonValue::Number(n) => out.push_str(n),
                JsonValue::String(s) => write_string(s, out),
                JsonValue::Array(items) => {
                    out.push('[');
                    for (idx, item) in items.iter().enumerate() {
                        if idx > 0 {
                            out.push(',');
                        }
                        item.write_to(out);
                    }
                    out.push(']');
                }
                JsonValue::Object(map) => {
                    out.push('{');
                    for (idx, (k, v)) in map.iter().enumerate() {
                        if idx > 0 {
                            out.push(',');
                        }
                        write_string(k, out);
                        out.push(':');
                        v.write_to(out);
                    }
                    out.push('}');
                }
            }
        }
    }

    pub fn write_string(s: &str, out: &mut String) {
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\x08' => out.push_str("\\b"),
                '\x0c' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
                c => out.push(c),
            }
        }
        out.push('"');
    }

    pub fn obj(entries: impl IntoIterator<Item = (&'static str, JsonValue)>) -> JsonValue {
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            map.insert(k.to_string(), v);
        }
        JsonValue::Object(map)
    }

    pub enum SchemaToken<'a> {
        ArrayStart,
        NegativeNumberStart,
        NonIntegerNumber,
        Number(&'a str),
    }

    pub fn require_unsigned_integer(token: SchemaToken<'_>) -> Result<(), &'static str> {
        let valid = match token {
            SchemaToken::NegativeNumberStart | SchemaToken::NonIntegerNumber => false,
            SchemaToken::Number(raw) => raw.parse::<u64>().is_ok(),
            _ => true,
        };
        valid.then_some(()).ok_or("expected an unsigned integer")
    }

    pub fn parse_json(input: &str, max_depth: usize) -> Result<JsonValue, String> {
        parse_json_checked(input, max_depth, |_| Ok(()))
    }

    pub fn parse_json_checked(
        input: &str,
        max_depth: usize,
        check: impl Fn(SchemaToken<'_>) -> Result<(), &'static str>,
    ) -> Result<JsonValue, String> {
        let mut parser = Parser {
            input,
            bytes: input.as_bytes(),
            pos: 0,
            max_depth,
            check: &check,
        };
        let val = parser.parse_value(0)?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!("unexpected trailing byte at offset {}", parser.pos));
        }
        Ok(val)
    }

    struct Parser<'a> {
        input: &'a str,
        bytes: &'a [u8],
        pos: usize,
        max_depth: usize,
        check: &'a dyn Fn(SchemaToken<'_>) -> Result<(), &'static str>,
    }

    impl Parser<'_> {
        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }

        fn skip_ws(&mut self) {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }

        fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
            if depth > self.max_depth {
                return Err("JSON nesting depth exceeded".to_string());
            }
            self.skip_ws();
            match self.peek() {
                Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
                Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
                Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
                Some(b'"') => self.parse_string().map(JsonValue::String),
                Some(b'[') => {
                    (self.check)(SchemaToken::ArrayStart)?;
                    self.parse_array(depth + 1)
                }
                Some(b'{') => self.parse_object(depth + 1),
                Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
                Some(other) => Err(format!(
                    "unexpected byte '{}' at offset {}",
                    other as char, self.pos
                )),
                None => Err("unexpected end of JSON input".to_string()),
            }
        }

        fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
            if self.bytes[self.pos..].starts_with(lit) {
                self.pos += lit.len();
                Ok(val)
            } else {
                Err(format!("invalid literal at offset {}", self.pos))
            }
        }

        fn parse_string(&mut self) -> Result<String, String> {
            if self.peek() != Some(b'"') {
                return Err(format!("expected '\"' at offset {}", self.pos));
            }
            self.pos += 1;
            let mut out = String::new();
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                if b == b'"' {
                    self.pos += 1;
                    return Ok(out);
                }
                if b == b'\\' {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| "unterminated string escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err("missing low surrogate escape".to_string());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate value".to_string());
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| "invalid unicode scalar".to_string())?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or_else(|| "invalid unicode escape".to_string())?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(format!("invalid escape '\\{}'", other as char));
                        }
                    }
                } else if b < 0x20 {
                    return Err(format!(
                        "unescaped control byte 0x{b:02x} at offset {}",
                        self.pos
                    ));
                } else {
                    let ch = self.input[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| "unterminated JSON string".to_string())?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
            Err("unterminated JSON string".to_string())
        }

        fn parse_hex4(&mut self) -> Result<u16, String> {
            if self.pos + 4 > self.bytes.len() {
                return Err("truncated \\uXXXX escape".to_string());
            }
            let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                .map_err(|_| "invalid UTF-8 in \\uXXXX escape".to_string())?;
            if !slice.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("invalid hex in \\u{slice}"));
            }
            let val =
                u16::from_str_radix(slice, 16).map_err(|_| format!("invalid hex in \\u{slice}"))?;
            self.pos += 4;
            Ok(val)
        }

        fn parse_number(&mut self) -> Result<JsonValue, String> {
            let start = self.pos;
            if self.peek() == Some(b'-') {
                (self.check)(SchemaToken::NegativeNumberStart)?;
                self.pos += 1;
            }
            match self.peek() {
                Some(b'0') => self.pos += 1,
                Some(b'1'..=b'9') => {
                    self.pos += 1;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.pos += 1;
                    }
                }
                _ => return Err(format!("invalid number at offset {start}")),
            }
            if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
                (self.check)(SchemaToken::NonIntegerNumber)?;
            }
            if self.peek() == Some(b'.') {
                self.pos += 1;
                if !matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("invalid fractional number at offset {start}"));
                }
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            if matches!(self.peek(), Some(b'e' | b'E')) {
                self.pos += 1;
                if matches!(self.peek(), Some(b'+' | b'-')) {
                    self.pos += 1;
                }
                if !matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("invalid exponent at offset {start}"));
                }
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            let raw = &self.input[start..self.pos];
            (self.check)(SchemaToken::Number(raw))?;
            Ok(JsonValue::Number(raw.to_owned()))
        }

        fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
            self.pos += 1;
            self.skip_ws();
            let mut items = Vec::new();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(JsonValue::Array(items));
            }
            loop {
                let item = self.parse_value(depth)?;
                items.push(item);
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b']') => {
                        self.pos += 1;
                        return Ok(JsonValue::Array(items));
                    }
                    _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
                }
            }
        }

        fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
            self.pos += 1;
            self.skip_ws();
            let mut map = BTreeMap::new();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(JsonValue::Object(map));
            }
            loop {
                self.skip_ws();
                let key = self.parse_string()?;
                self.skip_ws();
                if self.peek() != Some(b':') {
                    return Err(format!("expected ':' at offset {}", self.pos));
                }
                self.pos += 1;
                let value = self.parse_value(depth)?;
                map.insert(key, value);
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => {
                        self.pos += 1;
                        return Ok(JsonValue::Object(map));
                    }
                    _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
                }
            }
        }
    }

    pub fn extract_objects<'a>(raw: &'a str, marker: &str) -> Vec<&'a str> {
        fn push_unique<'a>(out: &mut Vec<&'a str>, obj: &'a str) {
            if !out
                .iter()
                .any(|existing| existing.as_ptr() == obj.as_ptr() && existing.len() == obj.len())
            {
                out.push(obj);
            }
        }

        let mut out = Vec::new();
        for (pos, _) in raw.rmatch_indices(marker) {
            let after = &raw[pos + marker.len()..];
            if let Some(obj) = extract_balanced_json_object(after) {
                push_unique(&mut out, obj);
            }
        }

        let mut fenced = Vec::new();
        let mut search = raw;
        while let Some(fence_start) = search.find("```") {
            let after = &search[fence_start + 3..];
            let Some(nl) = after.find('\n') else {
                break;
            };
            let lang = after[..nl].trim().to_ascii_lowercase();
            let body = &after[nl + 1..];
            let Some(fence_end) = body.find("```") else {
                break;
            };
            let inner = body[..fence_end].trim();
            if (lang.is_empty() || lang == "json") && inner.starts_with('{') {
                if let Some(obj) = extract_balanced_json_object(inner) {
                    fenced.push(obj);
                }
            }
            search = &body[fence_end + 3..];
        }
        for obj in fenced.into_iter().rev() {
            push_unique(&mut out, obj);
        }

        let trimmed = raw.trim();
        if trimmed.starts_with('{') {
            if let Some(obj) = extract_balanced_json_object(trimmed) {
                push_unique(&mut out, obj);
            }
        }
        out
    }

    fn extract_balanced_json_object(s: &str) -> Option<&str> {
        let start = s.find('{')?;
        let bytes = s.as_bytes();
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        for (rel, &b) in bytes[start..].iter().enumerate() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
            } else {
                match b {
                    b'"' => in_string = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return Some(&s[start..=start + rel]);
                        }
                    }
                    _ => {}
                }
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Minimal TOML single-line scanner (Cargo [package] version admission)
// ---------------------------------------------------------------------------

pub mod toml {
    pub fn is_key_byte(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
    }

    pub fn quoted_edges(raw: &str) -> Option<(char, &str)> {
        ['"', '\'']
            .into_iter()
            .find_map(|q| raw.strip_prefix(q)?.strip_suffix(q).map(|body| (q, body)))
    }

    pub fn single_line(line: &str) -> Option<&str> {
        let mut pos = 0usize;
        let mut closing = Vec::new();
        while let Some(c) = line[pos..].chars().next() {
            pos += c.len_utf8();
            match c {
                '#' => return closing.is_empty().then_some(&line[..pos - 1]),
                '"' | '\'' => {
                    let q = c as u8;
                    if line.as_bytes()[pos..].starts_with(&[q, q]) {
                        return None;
                    }
                    let mut closed = false;
                    while let Some(inner) = line[pos..].chars().next() {
                        pos += inner.len_utf8();
                        if inner == '\\' && q == b'"' {
                            let esc = line[pos..].chars().next()?;
                            pos += esc.len_utf8();
                        } else if inner as u32 == u32::from(q) {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return None;
                    }
                }
                '[' => closing.push(']'),
                '{' => closing.push('}'),
                ']' | '}' if closing.pop() != Some(c) => return None,
                _ => {}
            }
        }
        closing.is_empty().then_some(line)
    }

    pub fn require_package_version_declaration(raw: &str) -> Result<(), &'static str> {
        const AMBIGUOUS: &str =
            "ambiguous TOML before or inside [package]; only understood single-line declarations are accepted";
        let mut package = false;
        let mut has_version = false;
        for line in raw.lines() {
            let line = single_line(line).ok_or(AMBIGUOUS)?.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(section) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                if package {
                    break;
                }
                package = matches!(section.trim(), "package" | "\"package\"" | "'package'");
            } else if package {
                let (key, value) = line.split_once('=').ok_or(AMBIGUOUS)?;
                let key = key.trim();
                let key = quoted_edges(key).map_or(key, |(_, k)| k);
                if key.is_empty() || !key.bytes().all(is_key_byte) {
                    return Err(AMBIGUOUS);
                }
                if key == "version" {
                    let value = value.trim();
                    let direct_string = quoted_edges(value).is_some();
                    if has_version || !direct_string {
                        return Err("[package] version must be a single direct string");
                    }
                    has_version = true;
                }
            }
        }
        has_version
            .then_some(())
            .ok_or("an explicit [package] version is required")
    }
}

// ---------------------------------------------------------------------------
// Safe regular-file & atomic-write helpers (zero unsafe)
// ---------------------------------------------------------------------------

pub mod fs {
    use std::ffi::OsStr;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    pub fn open_regular(path: &Path, write: bool) -> io::Result<File> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(write);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            const O_NOFOLLOW: i32 = 0o400_000;
            const O_NONBLOCK: i32 = 0o4_000;
            #[cfg(target_os = "macos")]
            let flags = 0x0100 | 0x0004;
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            let flags = 0o100_000 | O_NONBLOCK;
            #[cfg(not(any(
                target_os = "macos",
                all(target_os = "linux", target_arch = "aarch64")
            )))]
            let flags = O_NOFOLLOW | O_NONBLOCK;
            opts.custom_flags(flags);
        }
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("not a regular file: {}", path.display()),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("hardlinked file rejected: {}", path.display()),
                ));
            }
        }
        Ok(file)
    }

    pub fn read_regular_file(path: &Path) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        open_regular(path, false)?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    pub fn read_regular_text(path: &Path) -> io::Result<String> {
        let mut text = String::new();
        open_regular(path, false)?.read_to_string(&mut text)?;
        Ok(text)
    }

    pub fn create_new_file(path: &Path) -> io::Result<File> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(path)
    }

    pub fn copy_regular_file(src: &Path, dst: &Path) -> io::Result<u64> {
        let mut input = open_regular(src, false)?;
        let meta = input.metadata()?;
        let mut output = create_new_file(dst)?;
        let res = io::copy(&mut input, &mut output).and_then(|copied| {
            output.set_permissions(meta.permissions())?;
            Ok(copied)
        });
        if let Err(err) = res {
            drop(output);
            let _ = std::fs::remove_file(dst);
            return Err(err);
        }
        res
    }

    pub fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = path
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or("tmp");
        let tmp = parent.join(format!(".{name}.tmp-{}-{seq}", std::process::id()));
        {
            let mut file = create_new_file(&tmp)?;
            if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = std::fs::remove_file(&tmp);
                return Err(err);
            }
        }
        if let Err(err) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    pub struct PrivateDir(pub PathBuf);

    impl PrivateDir {
        pub fn new(parent: &Path, prefix: &str) -> io::Result<Self> {
            for attempt in 0..64u32 {
                let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let candidate = parent.join(format!(
                    ".{prefix}-{}-{}-{seq}-{attempt}",
                    std::process::id(),
                    super::now_unix_ms()
                ));
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(&candidate) {
                    Ok(()) => return Ok(Self(candidate)),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(err) => return Err(err),
                }
            }
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "failed to create unique private directory",
            ))
        }
    }

    impl Drop for PrivateDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub fn is_executable_file(path: &Path) -> bool {
        let Ok(meta) = std::fs::metadata(path) else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            true
        }
    }

    pub fn resolve_executable_with_path(
        binary: &Path,
        path_env: Option<&OsStr>,
        child_dir: Option<&Path>,
    ) -> Option<PathBuf> {
        let has_sep = binary
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|&b| b == b'/' || b == b'\\');
        if has_sep {
            let full = if binary.is_absolute() {
                binary.to_path_buf()
            } else {
                std::env::current_dir().ok()?.join(binary)
            };
            return is_executable_file(&full)
                .then(|| std::path::absolute(full).ok())
                .flatten();
        }
        let base = child_dir.unwrap_or_else(|| Path::new(""));
        std::env::split_paths(path_env?).find_map(|dir| {
            let candidate = base.join(dir).join(binary);
            let full = if candidate.is_absolute() {
                candidate
            } else {
                std::env::current_dir().ok()?.join(candidate)
            };
            is_executable_file(&full)
                .then(|| std::path::absolute(full).ok())
                .flatten()
        })
    }

    pub fn require_tool(name: &str) -> Result<PathBuf, String> {
        resolve_executable_with_path(Path::new(name), std::env::var_os("PATH").as_deref(), None)
            .ok_or_else(|| format!("requires an executable {name} on PATH"))
    }
}

// ---------------------------------------------------------------------------
// Bounded safe subprocess runner (zero unsafe)
// ---------------------------------------------------------------------------

pub mod proc {
    use super::json::JsonValue;
    use kervex_evolve_spec::{AgentError, BackendHealth};
    use std::ffi::OsString;
    use std::io::{self, Read, Write};
    use std::path::{Path, PathBuf};
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::sync::mpsc::{self, SyncSender};
    use std::thread;
    use std::time::{Duration, Instant};

    pub const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;

    pub struct ProcSpec {
        pub program: OsString,
        pub args: Vec<String>,
        pub working_dir: Option<PathBuf>,
        pub env_allowlist: Vec<String>,
        pub env_extra: Vec<(String, String)>,
        pub timeout_ms: u64,
        pub max_stdout_bytes: usize,
        pub max_stderr_bytes: usize,
    }

    impl ProcSpec {
        pub fn new(program: impl Into<OsString>) -> Self {
            Self {
                program: program.into(),
                args: Vec::new(),
                working_dir: None,
                env_allowlist: vec!["PATH".to_string()],
                env_extra: Vec::new(),
                timeout_ms: 30_000,
                max_stdout_bytes: 2 * 1024 * 1024,
                max_stderr_bytes: 2 * 1024 * 1024,
            }
        }

        pub fn args<I, S>(mut self, args: I) -> Self
        where
            I: IntoIterator<Item = S>,
            S: Into<String>,
        {
            self.args.extend(args.into_iter().map(Into::into));
            self
        }

        pub fn working_dir(mut self, dir: impl Into<PathBuf>) -> Self {
            self.working_dir = Some(dir.into());
            self
        }

        pub fn env_allowlist<I, S>(mut self, keys: I) -> Self
        where
            I: IntoIterator<Item = S>,
            S: Into<String>,
        {
            self.env_allowlist = keys.into_iter().map(Into::into).collect();
            self
        }

        pub fn env(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
            self.env_extra.push((key.into(), val.into()));
            self
        }

        pub fn timeout_ms(mut self, ms: u64) -> Self {
            self.timeout_ms = ms;
            self
        }

        pub fn max_stdout_bytes(mut self, max: usize) -> Self {
            self.max_stdout_bytes = max;
            self
        }

        pub fn max_stderr_bytes(mut self, max: usize) -> Self {
            self.max_stderr_bytes = max;
            self
        }
    }

    pub struct ProcResult {
        pub exit_code: Option<i32>,
        pub timed_out: bool,
        pub stdout: Vec<u8>,
        pub stderr: Vec<u8>,
        pub stdout_truncated: bool,
    }

    pub fn read_capped_flag<R: Read>(mut reader: R, limit: usize) -> io::Result<(Vec<u8>, bool)> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut truncated = false;
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let rem = limit.saturating_sub(buf.len());
                    if n > rem {
                        buf.extend_from_slice(&chunk[..rem]);
                        truncated = true;
                        // Drain remaining output to avoid broken pipe backpressure.
                        while let Ok(m) = reader.read(&mut chunk) {
                            if m == 0 {
                                break;
                            }
                        }
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        Ok((buf, truncated))
    }

    pub fn read_capped<R: Read>(mut reader: R, limit: usize) -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if n > limit.saturating_sub(buf.len()) {
                        return Err(io::Error::other("capture size limit exceeded"));
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(buf)
    }

    pub fn proc_run(spec: &ProcSpec) -> io::Result<ProcResult> {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(ref dir) = spec.working_dir {
            cmd.current_dir(dir);
        }
        for key in &spec.env_allowlist {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        for (k, v) in &spec.env_extra {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing piped stdout"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("missing piped stderr"))?;

        let max_out = spec.max_stdout_bytes;
        let max_err = spec.max_stderr_bytes;
        let stdout_handle = thread::spawn(move || read_capped_flag(stdout, max_out));
        let stderr_handle = thread::spawn(move || read_capped_flag(stderr, max_err));

        let deadline = Instant::now() + Duration::from_millis(spec.timeout_ms);
        let mut timed_out = false;
        let status = loop {
            match child.try_wait()? {
                Some(status) => break status,
                None => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        let _ = child.kill();
                        break child.wait()?;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
        };

        let (stdout_bytes, stdout_truncated) = stdout_handle
            .join()
            .map_err(|_| io::Error::other("stdout worker panicked"))??;
        let (stderr_bytes, _) = stderr_handle
            .join()
            .map_err(|_| io::Error::other("stderr worker panicked"))??;

        Ok(ProcResult {
            exit_code: status.code(),
            timed_out,
            stdout: stdout_bytes,
            stderr: stderr_bytes,
            stdout_truncated,
        })
    }

    type WriteJob = (Vec<u8>, mpsc::Sender<io::Result<()>>);

    pub struct DeadlineWriter {
        tx: Option<SyncSender<WriteJob>>,
        thread: Option<thread::JoinHandle<()>>,
    }

    impl DeadlineWriter {
        pub fn new(mut stdin: ChildStdin) -> Self {
            let (tx, rx) = mpsc::sync_channel::<WriteJob>(1);
            let thread = thread::spawn(move || {
                while let Ok((bytes, reply)) = rx.recv() {
                    let result = stdin.write_all(&bytes).and_then(|()| stdin.flush());
                    let failed = result.is_err();
                    let _ = reply.send(result);
                    if failed {
                        break;
                    }
                }
            });
            Self {
                tx: Some(tx),
                thread: Some(thread),
            }
        }

        pub fn write_until(
            &self,
            bytes: Vec<u8>,
            backend: &str,
            deadline: Instant,
            timeout_ms: u64,
        ) -> Result<(), AgentError> {
            if Instant::now() >= deadline {
                return Err(AgentError::Timeout {
                    backend: backend.to_string(),
                    timeout_ms,
                });
            }
            let (tx, rx) = mpsc::channel();
            self.tx
                .as_ref()
                .ok_or_else(|| AgentError::Io {
                    backend: backend.to_string(),
                    detail: "stdin closed".to_string(),
                })?
                .try_send((bytes, tx))
                .map_err(|err| AgentError::Io {
                    backend: backend.to_string(),
                    detail: err.to_string(),
                })?;
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(result) => result.map_err(|err| AgentError::Io {
                    backend: backend.to_string(),
                    detail: format!("stdin write: {err}"),
                }),
                Err(mpsc::RecvTimeoutError::Timeout) => Err(AgentError::Timeout {
                    backend: backend.to_string(),
                    timeout_ms,
                }),
                Err(err) => Err(AgentError::Io {
                    backend: backend.to_string(),
                    detail: err.to_string(),
                }),
            }
        }

        pub fn close(&mut self) {
            self.tx.take();
        }

        pub fn join(&mut self) {
            self.close();
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    pub struct CommandOutput {
        pub exit_code: Option<i32>,
        pub stdout: String,
        pub stderr: String,
    }

    #[derive(Debug, Clone)]
    pub struct PinnedBinary {
        requested: PathBuf,
        resolved: Option<PathBuf>,
    }

    impl PinnedBinary {
        pub fn new(requested: &Path, overrides: &[(String, String)]) -> Self {
            let path = overrides
                .iter()
                .rev()
                .find(|(key, _)| key == "PATH")
                .map(|(_, value)| OsString::from(value))
                .or_else(|| std::env::var_os("PATH"));
            let resolved =
                super::fs::resolve_executable_with_path(requested, path.as_deref(), None);
            Self {
                requested: requested.to_path_buf(),
                resolved,
            }
        }

        pub fn path(&self, backend: &str) -> Result<&Path, AgentError> {
            self.resolved
                .as_deref()
                .ok_or_else(|| AgentError::BinaryNotFound {
                    backend: backend.to_string(),
                    binary: self.requested.display().to_string(),
                })
        }

        pub fn probe(&self, protocol_hint: &str) -> BackendHealth {
            match self.resolved.clone() {
                Some(resolved) => BackendHealth {
                    available: true,
                    detail: format!(
                        "found executable at {} ({protocol_hint})",
                        resolved.display()
                    ),
                    binary_path: Some(resolved),
                },
                None => BackendHealth {
                    available: false,
                    binary_path: None,
                    detail: format!(
                        "executable '{}' not found in PATH ({protocol_hint})",
                        self.requested.display()
                    ),
                },
            }
        }
    }

    pub fn stop_child(child: &mut Child) {
        let _ = child.kill();
        let _ = child.wait();
    }

    pub fn run_command_with_timeout(
        backend: &str,
        binary: &Path,
        args: &[String],
        cwd: Option<&Path>,
        env_overrides: &[(String, String)],
        timeout_ms: u64,
        input: Option<Vec<u8>>,
    ) -> Result<CommandOutput, AgentError> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut cmd = Command::new(binary);
        cmd.args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        for (k, v) in env_overrides {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                AgentError::BinaryNotFound {
                    backend: backend.to_string(),
                    binary: binary.display().to_string(),
                }
            } else {
                AgentError::SpawnFailed {
                    backend: backend.to_string(),
                    detail: err.to_string(),
                }
            }
        })?;

        let stdin = child.stdin.take();
        let stdout = child.stdout.take().ok_or_else(|| AgentError::Io {
            backend: backend.to_string(),
            detail: "missing piped stdout".to_string(),
        })?;
        let stderr = child.stderr.take().ok_or_else(|| AgentError::Io {
            backend: backend.to_string(),
            detail: "missing piped stderr".to_string(),
        })?;

        let stdout_handle = thread::spawn(move || read_capped(stdout, MAX_CAPTURE_BYTES));
        let stderr_handle = thread::spawn(move || read_capped(stderr, MAX_CAPTURE_BYTES));
        let mut writer = stdin.map(DeadlineWriter::new);
        let write_result = match (&writer, input) {
            (Some(w), Some(bytes)) => w.write_until(bytes, backend, deadline, timeout_ms),
            _ => Ok(()),
        };
        if let Some(w) = &mut writer {
            w.close();
        }

        let status = match &write_result {
            Err(err @ AgentError::Timeout { .. }) => Err(err.clone()),
            _ => loop {
                match child.try_wait() {
                    Ok(Some(st)) => break Ok(st),
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            break Err(AgentError::Timeout {
                                backend: backend.to_string(),
                                timeout_ms,
                            });
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(err) => {
                        break Err(AgentError::Io {
                            backend: backend.to_string(),
                            detail: err.to_string(),
                        });
                    }
                }
            },
        };

        stop_child(&mut child);
        if let Some(w) = &mut writer {
            w.join();
        }

        let io_err = |err: io::Error| AgentError::Io {
            backend: backend.to_string(),
            detail: err.to_string(),
        };
        let stdout_bytes = stdout_handle
            .join()
            .map_err(|_| io_err(io::Error::other("stdout worker panicked")))?;
        let stderr_bytes = stderr_handle
            .join()
            .map_err(|_| io_err(io::Error::other("stderr worker panicked")))?;
        let status = status?;
        let stdout_bytes = stdout_bytes.map_err(io_err)?;
        let stderr_bytes = stderr_bytes.map_err(io_err)?;
        if status.success() {
            write_result?;
        }

        Ok(CommandOutput {
            exit_code: status.code(),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        })
    }

    pub fn decode_hex(input: &str) -> Option<Vec<u8>> {
        let trimmed = input.trim();
        let stripped = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let hex: String = stripped
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if !hex.len().is_multiple_of(2) {
            return None;
        }
        let mut out = Vec::with_capacity(hex.len() / 2);
        let bytes = hex.as_bytes();
        let mut idx = 0usize;
        while idx < bytes.len() {
            let hi = (bytes[idx] as char).to_digit(16)?;
            let lo = (bytes[idx + 1] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            idx += 2;
        }
        Some(out)
    }

    pub fn artifact_hex_field(
        backend: &str,
        value: Option<&JsonValue>,
    ) -> Result<Option<Vec<u8>>, AgentError> {
        match value {
            None | Some(JsonValue::Null) => Ok(None),
            Some(v) => v
                .as_str()
                .and_then(decode_hex)
                .filter(|bytes| !bytes.is_empty())
                .map(Some)
                .ok_or_else(|| AgentError::InvalidResponse {
                    backend: backend.to_string(),
                    detail: "inline artifact hex is not a non-empty hex string".to_string(),
                }),
        }
    }
}

// ---------------------------------------------------------------------------
// Read-only Twin Core state/journal view (used by twin-less ledger queries)
// ---------------------------------------------------------------------------

pub mod twin_view {
    use super::json::{parse_json, parse_json_checked, require_unsigned_integer, JsonValue, SchemaToken};
    use super::{complete_lines_end, is_valid_sha256_hex};
    use kervex_core_spec::{CommitParents, CoreSlot, CoreSlotRecord, TwinCoreState};
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::str::FromStr;

    const STATE_FILENAME: &str = "twin_state.json";
    const JOURNAL_FILENAME: &str = "twin_journal.jsonl";

    pub fn read_twin_state(state_dir: &Path) -> Result<TwinCoreState, String> {
        let path = state_dir.join(STATE_FILENAME);
        let text = super::fs::read_regular_text(&path).map_err(|e| e.to_string())?;
        parse_twin_state(&text)
    }

    pub fn read_commit_parents(state_dir: &Path) -> Result<CommitParents, String> {
        let path = state_dir.join(JOURNAL_FILENAME);
        if !path.exists() {
            return Ok(BTreeMap::new());
        }
        let bytes = super::fs::read_regular_file(&path).map_err(|e| e.to_string())?;
        let end = complete_lines_end(&bytes);
        let mut committed: [Option<(u64, String)>; 2] = [None, None];
        let mut active: Option<CoreSlot> = None;
        let mut parents = BTreeMap::new();

        for raw_line in bytes[..end].split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(raw_line).trim().to_string();
            if line.is_empty() {
                continue;
            }
            let event = parse_json(&line, 4).ok();
            let field = |key: &str| event.as_ref()?.get(key);
            let slot = |key: &str| field(key)?.as_str()?.parse::<CoreSlot>().ok();
            let generation = |key: &str| field(key)?.as_u64();
            let record = || {
                Some((
                    generation("generation")?,
                    field("sha256")?.as_str()?.to_string(),
                ))
            };
            let replayed = match field("kind").and_then(JsonValue::as_str) {
                Some("Initialized") => slot("slot").zip(record()).map(|(slot, record)| {
                    committed = [None, None];
                    parents.insert(record.clone(), None);
                    committed[slot.index()] = Some(record);
                    active = Some(slot);
                }),
                Some("CandidateStaged") => {
                    slot("slot").map(|slot| committed[slot.index()] = None)
                }
                Some("BootCommitted") => slot("slot").zip(slot("previous_slot")).zip(record()).map(
                    |((slot, previous), record)| {
                        if let Some(parent) = committed[previous.index()]
                            .clone()
                            .filter(|_| active == Some(previous))
                        {
                            parents.insert(record.clone(), Some(parent));
                        }
                        committed[slot.index()] = Some(record);
                        active = Some(slot);
                    },
                ),
                Some("ManualRollback") => {
                    slot("to_slot")
                        .zip(generation("to_generation"))
                        .map(|(to, generation)| {
                            if committed[to.index()].as_ref().map(|r| r.0) != Some(generation) {
                                committed[to.index()] = None;
                            }
                            active = Some(to);
                        })
                }
                Some("RuntimeCrashRolledBack") => {
                    slot("rolled_back_to").map(|to| active = Some(to))
                }
                Some(
                    "PreflightPassed"
                    | "PreflightFailed"
                    | "BootStarted"
                    | "BootRolledBack"
                    | "RuntimeCrashRestarted",
                ) => Some(()),
                _ => None,
            };
            if replayed.is_none() {
                committed = [None, None];
                active = None;
            }
        }
        Ok(parents)
    }

    fn req_str<'a>(
        obj: &'a BTreeMap<String, JsonValue>,
        key: &str,
    ) -> Result<&'a str, String> {
        obj.get(key)
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("missing string field '{key}' in twin state"))
    }

    fn req_u64(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64, String> {
        obj.get(key)
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| format!("missing u64 field '{key}' in twin state"))
    }

    fn parse_twin_state(input: &str) -> Result<TwinCoreState, String> {
        let val = parse_json_checked(input, 32, |token| match token {
            SchemaToken::ArrayStart => Err("Twin state does not support arrays"),
            _ => require_unsigned_integer(token),
        })?;
        let obj = val
            .as_object()
            .ok_or_else(|| "state root must be JSON object".to_string())?;
        let active_slot = CoreSlot::from_str(req_str(obj, "active_slot")?)?;
        let pending_slot = match obj.get("pending_slot") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(CoreSlot::from_str(s)?),
            _ => return Err("pending_slot must be string or null".to_string()),
        };
        let slot_a = parse_opt_slot_record(obj.get("slot_a"), CoreSlot::A)?;
        let slot_b = parse_opt_slot_record(obj.get("slot_b"), CoreSlot::B)?;
        let total_promotions = req_u64(obj, "total_promotions")?;
        let total_rollbacks = req_u64(obj, "total_rollbacks")?;
        let last_event = req_str(obj, "last_event")?.to_string();
        Ok(TwinCoreState {
            active_slot,
            pending_slot,
            slot_a,
            slot_b,
            total_promotions,
            total_rollbacks,
            last_event,
        })
    }

    fn parse_opt_slot_record(
        val: Option<&JsonValue>,
        expected_slot: CoreSlot,
    ) -> Result<Option<CoreSlotRecord>, String> {
        match val {
            None | Some(JsonValue::Null) => Ok(None),
            Some(v) => {
                let obj = v
                    .as_object()
                    .ok_or_else(|| "slot record must be JSON object".to_string())?;
                let slot = CoreSlot::from_str(req_str(obj, "slot")?)?;
                if slot != expected_slot {
                    return Err(format!(
                        "slot record mismatch: expected {expected_slot}, found {slot}"
                    ));
                }
                let sha256 = req_str(obj, "sha256")?.to_string();
                if !is_valid_sha256_hex(&sha256) {
                    return Err(format!("invalid sha256 digest in slot {slot}: '{sha256}'"));
                }
                let committed_at_unix_ms = match obj.get("committed_at_unix_ms") {
                    None | Some(JsonValue::Null) => None,
                    Some(n) => Some(
                        n.as_u64()
                            .ok_or_else(|| "committed_at_unix_ms must be u64 or null".to_string())?,
                    ),
                };
                Ok(Some(CoreSlotRecord {
                    slot,
                    binary_path: PathBuf::from(req_str(obj, "binary_path")?),
                    sha256,
                    generation: req_u64(obj, "generation")?,
                    staged_at_unix_ms: req_u64(obj, "staged_at_unix_ms")?,
                    committed_at_unix_ms,
                    description: req_str(obj, "description")?.to_string(),
                }))
            }
        }
    }
}
