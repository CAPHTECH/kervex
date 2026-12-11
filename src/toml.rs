//! Shared scanner for the TOML subsets Kervex consumes (not a general TOML parser).

use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

pub(crate) type Scan<T> = Result<T, &'static str>;

/// Decoded assignment paths with the original value span. Unlike a line scan,
/// this never treats text inside a value as a table header or a key.
pub(crate) struct TomlAssignment<'a> {
    pub path: Vec<String>,
    pub array_element: Option<usize>,
    pub value: &'a str,
}

pub(crate) fn toml_assignments(text: &str) -> Scan<Vec<TomlAssignment<'_>>> {
    let mut scan = Scanner { text, pos: 0 };
    let (mut table, mut array_element) = (Vec::new(), None);
    let mut active_arrays: BTreeMap<Vec<String>, usize> = BTreeMap::new();
    let mut keys = BTreeSet::new();
    let mut entries = Vec::new();
    loop {
        scan.trivia();
        if scan.peek().is_none() {
            return Ok(entries);
        }
        if scan.eat(b'[') {
            let array_table = scan.eat(b'[');
            table = scan.key()?;
            scan.require(b']')?;
            if array_table {
                scan.require(b']')?;
                // A new element cannot inherit descendants of the previous element.
                active_arrays.retain(|path, _| !path.starts_with(&table));
                active_arrays.insert(table.clone(), scan.pos);
            }
            array_element = (1..=table.len())
                .rev()
                .find_map(|len| active_arrays.get(&table[..len]).copied());
        } else {
            let mut path = table.clone();
            path.extend(scan.key()?);
            if !keys.insert((array_element, path.clone())) {
                return Err("duplicate key");
            }
            scan.require(b'=')?;
            scan.horizontal();
            let start = scan.pos;
            scan.skip_value()?;
            entries.push(TomlAssignment {
                path,
                array_element,
                value: text[start..scan.pos].trim_end(),
            });
        }
        scan.line_end()?;
    }
}

/// [`toml_assignments`] with inline tables (`k = { a = 1, b = { c = 2 } }`) expanded
/// into the dotted assignments they define, so every TOML spelling reads alike.
pub(crate) fn toml_leaf_assignments(text: &str) -> Scan<Vec<TomlAssignment<'_>>> {
    let mut out = Vec::new();
    let mut pending = toml_assignments(text)?;
    pending.reverse();
    while let Some(entry) = pending.pop() {
        if !entry.value.starts_with('{') {
            out.push(entry);
            continue;
        }
        let mut scan = Scanner { text: entry.value, pos: 1 };
        let mut members = Vec::new();
        loop {
            scan.horizontal();
            if members.is_empty() && scan.eat(b'}') {
                break;
            }
            let mut path = entry.path.clone();
            path.extend(scan.key()?);
            scan.require(b'=')?;
            scan.horizontal();
            let start = scan.pos;
            scan.skip_value()?;
            members.push(TomlAssignment {
                path,
                array_element: entry.array_element,
                value: entry.value[start..scan.pos].trim_end(),
            });
            scan.horizontal();
            if !scan.eat(b',') {
                scan.require(b'}')?;
                break;
            }
        }
        if scan.pos != entry.value.len() {
            return Err("unexpected text after TOML inline table");
        }
        pending.extend(members.into_iter().rev());
    }
    Ok(out)
}

pub(crate) fn decode_toml_string(text: &str) -> Scan<String> {
    let mut scan = Scanner { text, pos: 0 };
    let value = scan.string()?;
    if scan.peek().is_some() {
        return Err("trailing tokens after TOML string");
    }
    Ok(value)
}

pub(crate) struct Scanner<'a> {
    pub(crate) text: &'a str,
    pub(crate) pos: usize,
}

impl Scanner<'_> {
    pub(crate) fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    pub(crate) fn eat(&mut self, byte: u8) -> bool {
        if self.peek() != Some(byte) {
            return false;
        }
        self.pos += 1;
        true
    }

    pub(crate) fn require(&mut self, byte: u8) -> Scan<()> {
        self.eat(byte).then_some(()).ok_or("unexpected TOML token")
    }

    pub(crate) fn horizontal(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn comment(&mut self) {
        if self.eat(b'#') {
            while !matches!(self.peek(), None | Some(b'\n')) {
                self.pos += 1;
            }
        }
    }

    pub(crate) fn trivia(&mut self) {
        loop {
            self.horizontal();
            self.comment();
            self.eat(b'\r');
            if !self.eat(b'\n') {
                break;
            }
        }
    }

    pub(crate) fn line_end(&mut self) -> Scan<()> {
        self.horizontal();
        self.comment();
        self.eat(b'\r');
        if self.peek().is_none() || self.eat(b'\n') {
            Ok(())
        } else {
            Err("unexpected text after TOML statement")
        }
    }

    pub(crate) fn key(&mut self) -> Scan<Vec<String>> {
        let mut keys = Vec::new();
        loop {
            self.horizontal();
            let key = if matches!(self.peek(), Some(b'\'' | b'"')) {
                self.string()?
            } else {
                let start = self.pos;
                while self.peek().is_some_and(is_key_byte) {
                    self.pos += 1;
                }
                if self.pos == start {
                    return Err("expected TOML key");
                }
                self.text[start..self.pos].into()
            };
            keys.push(key);
            self.horizontal();
            if !self.eat(b'.') {
                return Ok(keys);
            }
        }
    }

    pub(crate) fn string(&mut self) -> Scan<String> {
        let quote = self
            .peek()
            .filter(|q| matches!(q, b'\'' | b'"'))
            .ok_or("expected TOML string")?;
        self.pos += 1;
        if self.text.as_bytes()[self.pos..].starts_with(&[quote, quote]) {
            return Err("unsupported multiline TOML string");
        }
        self.decode_body(Some(quote), quote == b'"', false)
            .map_err(|e| e.strict())
    }

    fn take_char(&mut self) -> Option<char> {
        let c = self.text[self.pos..].chars().next()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    // Shared quote boundary: escaped quotes can never terminate a basic string.
    fn quoted_char(
        &mut self,
        end: Option<u8>,
        escapes: bool,
    ) -> Result<Option<(char, bool)>, QuoteError> {
        if end.is_some_and(|q| self.eat(q)) {
            return Ok(None);
        }
        let Some(c) = self.take_char() else {
            return if end.is_some() {
                Err(QuoteError::StringEnd)
            } else {
                Ok(None)
            };
        };
        if c == '\\' && escapes {
            Ok(Some((self.take_char().ok_or(QuoteError::EscapeEnd)?, true)))
        } else {
            Ok(Some((c, false)))
        }
    }

    fn decode_body(
        &mut self,
        end: Option<u8>,
        escapes: bool,
        linked: bool,
    ) -> Result<String, QuoteError> {
        let mut out = String::new();
        while let Some((c, escaped)) = self.quoted_char(end, escapes)? {
            if escaped {
                out.push(self.decode_escape(c, linked)?);
            } else {
                if !linked && (c < ' ' && c != '\t' || c == '\u{7f}') {
                    return Err(QuoteError::Control);
                }
                out.push(c);
            }
        }
        Ok(out)
    }

    fn decode_escape(&mut self, c: char, linked: bool) -> Result<char, QuoteError> {
        Ok(match c {
            '"' | '\\' => c,
            't' => '\t',
            'n' => '\n',
            'r' => '\r',
            'b' if !linked => '\u{8}',
            'f' if !linked => '\u{c}',
            'u' | 'U' if !linked => {
                let end = self.pos + if c == 'u' { 4 } else { 8 };
                let hex = self
                    .text
                    .get(self.pos..end)
                    .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or(QuoteError::Hex)?;
                self.pos = end;
                u32::from_str_radix(hex, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .ok_or(QuoteError::Scalar)?
            }
            _ => return Err(QuoteError::Escape(c)),
        })
    }

    pub(crate) fn skip_value(&mut self) -> Scan<()> {
        let start = self.pos;
        let mut closing = Vec::new();
        while let Some(byte) = self.peek() {
            match byte {
                b'\'' | b'"' => {
                    self.string()?;
                }
                b'[' | b'{' => {
                    closing.push(if byte == b'[' { b']' } else { b'}' });
                    self.pos += 1;
                }
                b']' | b'}' if !closing.is_empty() => {
                    if closing.pop() != Some(byte) {
                        return Err("unbalanced TOML value");
                    }
                    self.pos += 1;
                }
                b'\n' | b'\r' | b',' | b'}' | b'#' if closing.is_empty() => break,
                b'#' => self.comment(),
                _ => self.pos += 1,
            }
        }
        if self.pos == start || !closing.is_empty() {
            return Err("missing or incomplete TOML value");
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum QuoteError {
    StringEnd,
    EscapeEnd,
    Control,
    Hex,
    Scalar,
    Escape(char),
}

impl QuoteError {
    fn strict(self) -> &'static str {
        match self {
            Self::StringEnd => "unterminated TOML string",
            Self::EscapeEnd => "unterminated TOML escape",
            Self::Control => "control character in TOML string",
            Self::Hex => "invalid Unicode escape",
            Self::Scalar => "invalid Unicode scalar",
            Self::Escape(_) => "invalid TOML escape",
        }
    }
}

/// A linked manifest uses quoted fields and a smaller basic-string escape set.
pub(crate) fn linked_string(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    let Some((quote, body)) = quoted_edges(raw) else {
        return Err(format!("expected quoted string, got `{raw}`"));
    };
    Scanner { text: body, pos: 0 }
        .decode_body(None, quote == '"', true)
        .map_err(|e| match e {
            QuoteError::Escape(c) => format!("unsupported escape `\\{c}`"),
            QuoteError::EscapeEnd => "unterminated escape".to_owned(),
            _ => e.strict().to_owned(),
        })
}

pub(crate) fn quoted_edges(raw: &str) -> Option<(char, &str)> {
    ['"', '\'']
        .into_iter()
        .find_map(|q| raw.strip_prefix(q)?.strip_suffix(q).map(|body| (q, body)))
}

/// The loop catalog reads a raw double-quoted prefix, not a decoded TOML value.
/// The double-quoted value of top-level `key` (before the first table header).
pub(crate) fn parse_toml_top_level_string(content: &str, key: &str) -> Option<String> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            break;
        }
        if let Some(after_key) = line.strip_prefix(key) {
            let after_ws = after_key.trim_start();
            if let Some(after_eq) = after_ws.strip_prefix('=') {
                if let Some(value) = double_quoted_prefix(after_eq.trim()) {
                    return Some(value.to_owned());
                }
            }
        }
    }
    None
}

pub(crate) fn double_quoted_prefix(raw: &str) -> Option<&str> {
    let mut scanner = Scanner {
        text: raw.strip_prefix('"')?,
        pos: 0,
    };
    while scanner.quoted_char(Some(b'"'), false).ok()?.is_some() {}
    Some(&scanner.text[..scanner.pos - 1])
}

/// Strip comments for linked manifests using the same quote boundaries. The
/// linked consumer checks recognized fields separately.
pub(crate) fn strip_comment(line: &str) -> &str {
    line_content(line, false).unwrap_or(line)
}

/// Cargo admission additionally rejects continuations (including multiline
/// strings and open arrays/tables) that could hide a declaration on later lines.
pub(crate) fn single_line(line: &str) -> Option<&str> {
    line_content(line, true)
}

fn line_content(line: &str, balanced: bool) -> Option<&str> {
    let mut scanner = Scanner { text: line, pos: 0 };
    let mut closing = Vec::new();
    while let Some(c) = scanner.take_char() {
        match c {
            '#' => return closing.is_empty().then_some(&line[..scanner.pos - 1]),
            '"' | '\'' => {
                let q = c as u8;
                if balanced && scanner.text.as_bytes()[scanner.pos..].starts_with(&[q, q]) {
                    return None;
                }
                while scanner.quoted_char(Some(q), q == b'"').ok()?.is_some() {}
            }
            '[' if balanced => closing.push(']'),
            '{' if balanced => closing.push('}'),
            ']' | '}' if balanced && closing.pop() != Some(c) => return None,
            _ => {}
        }
    }
    closing.is_empty().then_some(line)
}

/// Consumers of simple inline arrays/tables do not accept commas inside a
/// field; the regression suite's editable arrays instead use `Scanner::string`.
pub(crate) fn inline_items(
    raw: &str,
    open: char,
    close: char,
) -> Option<impl Iterator<Item = &str>> {
    Some(
        raw.trim()
            .strip_prefix(open)?
            .strip_suffix(close)?
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty()),
    )
}

/// Convert the raw integer into the decimal or hexadecimal spelling used by
/// the gate/linked manifests. Callers still choose width and diagnostics.
pub(crate) fn unsigned_token(raw: &str) -> (String, bool) {
    let cleaned: String = raw.trim().chars().filter(|&c| c != '_').collect();
    if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        (hex.to_owned(), true)
    } else {
        (cleaned, false)
    }
}
