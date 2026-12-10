//! Shared JSON syntax and compact serialization. Consumers validate their own schemas.

use std::collections::BTreeMap;

/// Bounded so hostile nesting fails closed instead of overflowing the recursive parser.
pub(crate) const GATE_DEPTH: usize = 128;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn as_number(&self) -> Option<&str> {
        match self {
            Self::Number(n) => Some(n),
            _ => None,
        }
    }

    /// An unsigned integer token, not merely a number with an integral value.
    pub(crate) fn as_u64(&self) -> Option<u64> {
        self.as_number()?.parse().ok()
    }

    pub(crate) fn as_i64(&self) -> Option<i64> {
        let number = self.as_number()?;
        number.parse().ok().or_else(|| {
            let value = number.parse::<f64>().ok()?;
            (value.fract() == 0.0).then_some(value as i64)
        })
    }

    pub(crate) fn as_f64(&self) -> Option<f64> {
        let number = self.as_number()?;
        number
            .parse::<i64>()
            .map(|n| n as f64)
            .or_else(|_| number.parse())
            .ok()
    }

    pub(crate) fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub(crate) fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    pub(crate) fn get_path(&self, path: &[&str]) -> Option<&JsonValue> {
        let mut cur = self;
        for segment in path {
            cur = cur.get(segment)?;
        }
        Some(cur)
    }

    /// Serializes this value into compact single-line JSON (suitable for JSONL/stdio).
    pub(crate) fn to_json_string(&self) -> String {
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

pub(crate) fn write_string(s: &str, out: &mut String) {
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

pub(crate) fn obj(entries: impl IntoIterator<Item = (&'static str, JsonValue)>) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

pub(crate) fn parse_json(input: &str, max_depth: usize) -> Result<JsonValue, String> {
    parse_json_checked(input, max_depth, |_| Ok(()))
}

/// Token checks run as soon as a restricted kind is recognizable, before
/// constructing its value. A later duplicate member cannot mask a rejection.
pub(crate) fn parse_json_checked(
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

pub(crate) enum SchemaToken<'a> {
    ArrayStart,
    NegativeNumberStart,
    NonIntegerNumber,
    /// The lexeme is valid JSON number syntax but has not been allocated yet.
    Number(&'a str),
}

pub(crate) fn require_unsigned_integer(token: SchemaToken<'_>) -> Result<(), &'static str> {
    let valid = match token {
        SchemaToken::NegativeNumberStart | SchemaToken::NonIntegerNumber => false,
        SchemaToken::Number(raw) => raw.parse::<u64>().is_ok(),
        _ => true,
    };
    valid.then_some(()).ok_or("expected an unsigned integer")
}

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
    check: &'a dyn Fn(SchemaToken<'_>) -> Result<(), &'static str>,
}

impl<'a> Parser<'a> {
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
                            // UTF-16 high surrogate: expect \uXXXX low surrogate
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err("missing low surrogate escape".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate value".to_string());
                            }
                            let cp =
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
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
                // Input is already UTF-8; positions here are scalar boundaries.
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
        self.pos += 1; // skip '['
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
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // skip '{'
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
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }
}

pub(crate) fn extract_objects<'a>(raw: &'a str, marker: &str) -> Vec<&'a str> {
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

#[cfg(test)]
pub(crate) mod test_support {
    pub(crate) fn append_members(object: &str, members: &str) -> String {
        format!("{},{members}}}", object.strip_suffix('}').unwrap())
    }

    /// Use an ignored member so a required field's type checker cannot make
    /// these tests pass when the global schema check is absent.
    pub(crate) fn assert_ignored_member_schema(
        object: &str,
        accepts: impl Fn(&str) -> bool,
        valid: &str,
        forbidden: &[&str],
    ) {
        for members in [
            format!(r#""extra":{valid}"#),
            format!(r#""extra":{valid},"extra":0"#),
        ] {
            assert!(accepts(&append_members(object, &members)), "{members}");
        }
        let admitted: Vec<_> = forbidden
            .iter()
            .flat_map(|value| {
                [
                    format!(r#""extra":{value}"#),
                    format!(r#""extra":{value},"extra":0"#),
                ]
            })
            .filter(|members| accepts(&append_members(object, members)))
            .collect();
        assert!(admitted.is_empty(), "unexpectedly accepted {admitted:?}");
    }

    /// The outer object is depth zero, so the ignored member starts at one.
    pub(crate) fn scalar_leaf_at_depth(object: &str, depth: usize) -> String {
        let containers = depth - 1;
        append_members(
            object,
            &format!(
                r#""extra":{}0{}"#,
                r#"{"nested":"#.repeat(containers),
                "}".repeat(containers)
            ),
        )
    }

    pub(crate) fn assert_scalar_depth_boundary(
        object: &str,
        limit: usize,
        accepts: impl Fn(&str) -> bool,
    ) {
        assert!(
            accepts(&scalar_leaf_at_depth(object, limit)),
            "leaf at depth {limit}"
        );
        assert!(
            !accepts(&scalar_leaf_at_depth(object, limit + 1)),
            "leaf at depth {}",
            limit + 1
        );
    }
}
