//! Monotonic runtime-fault regression capture for `mukoz.suite/1`.
//!
//! Cooperating writers serialize the read-modify-write on a stable sibling lock
//! file and replace the suite atomically. Only regression values are edited.

use crate::journal::hex_encode;
use crate::pal::{self, PalError};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// Input formatted for `generate.vars.<name>.values`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegressionValue {
    Bytes(Vec<u8>),
    Bv64(u64),
}

impl RegressionValue {
    pub fn to_mukoz_value_string(&self) -> String {
        match self {
            Self::Bytes(bytes) => hex_encode(bytes),
            Self::Bv64(v) => format!("0x{v:x}"),
        }
    }

    pub fn to_toml_literal(&self) -> String {
        toml_literal(&self.to_mukoz_value_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegressionAppendOutcome {
    pub suite_path: PathBuf,
    pub var_name: String,
    pub formatted_value: String,
    pub appended: bool,
    pub section_created: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegressionError {
    InvalidVarName(String),
    Io(String),
    Pal(PalError),
    MalformedValuesArray { suite_path: PathBuf, detail: String },
}

impl fmt::Display for RegressionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVarName(name) => write!(f, "invalid regression variable name '{name}'"),
            Self::Io(message) => write!(f, "regression I/O error: {message}"),
            Self::Pal(err) => write!(f, "PAL error: {err}"),
            Self::MalformedValuesArray { suite_path, detail } => {
                write!(
                    f,
                    "invalid regression layout in {}: {detail}",
                    suite_path.display()
                )
            }
        }
    }
}

impl std::error::Error for RegressionError {}

impl From<PalError> for RegressionError {
    fn from(err: PalError) -> Self {
        Self::Pal(err)
    }
}

impl From<std::io::Error> for RegressionError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn malformed(path: &Path, detail: &'static str) -> RegressionError {
    RegressionError::MalformedValuesArray {
        suite_path: path.into(),
        detail: detail.into(),
    }
}

fn toml_literal(value: &str) -> String {
    use std::fmt::Write;
    let mut literal = String::from("\"");
    for c in value.chars() {
        match c {
            '\\' | '"' => {
                literal.push('\\');
                literal.push(c);
            }
            c if c < ' ' || c == '\u{7f}' => {
                let _ = write!(literal, "\\u{:04x}", c as u32);
            }
            c => literal.push(c),
        }
    }
    literal.push('"');
    literal
}

pub fn append_suite_regression(
    suite: &Path,
    name: &str,
    value: &RegressionValue,
) -> Result<RegressionAppendOutcome, RegressionError> {
    append_suite_regression_raw(suite, name, &value.to_mukoz_value_string())
}

/// The suite and variable always come from the same resolved entry.
pub(crate) enum TrapRegressionTarget {
    Writable(PathBuf, String),
    AlreadyPresent(PathBuf, String),
}

/// Capture the triggering bytes, allowing the resolver to avoid materializing
/// a writable suite if the formatted value is already present in Seed.
pub(crate) fn capture_trap_regression(
    input: &[u8],
    resolve: impl FnOnce(&str) -> Result<TrapRegressionTarget, RegressionError>,
) -> Result<RegressionAppendOutcome, RegressionError> {
    let value = hex_encode(input);
    match resolve(&value)? {
        TrapRegressionTarget::Writable(suite, var) => append_suite_regression_raw(&suite, &var, &value),
        TrapRegressionTarget::AlreadyPresent(suite, var) => Ok(RegressionAppendOutcome {
            suite_path: suite,
            var_name: var,
            formatted_value: value,
            appended: false,
            section_created: false,
        }),
    }
}

pub fn append_suite_regression_raw(
    suite: &Path,
    name: &str,
    value: &str,
) -> Result<RegressionAppendOutcome, RegressionError> {
    if name.is_empty() || !name.bytes().all(is_key_byte) {
        return Err(RegressionError::InvalidVarName(name.into()));
    }
    let canonical = std::fs::canonicalize(suite)?;
    let mut lock_path = canonical.as_os_str().to_owned();
    lock_path.push(".lock");
    let _lock = crate::journal::FileLock::acquire(Path::new(&lock_path), true)?;

    let mut text = crate::gate::read_regular_text(&canonical)?;
    let (appended, section_created) = edit_suite_regression(&mut text, suite, name, value)?;
    if appended {
        pal::fs::atomic_write(&canonical, text.as_bytes())?;
    }
    Ok(RegressionAppendOutcome {
        suite_path: suite.into(),
        var_name: name.into(),
        formatted_value: value.into(),
        appended,
        section_created,
    })
}

/// Apply an append to an in-memory suite, returning (appended, section_created).
/// Preview runs the same edit without taking a write lock or persisting bytes.
pub(crate) fn edit_suite_regression(
    text: &mut String,
    suite: &Path,
    name: &str,
    value: &str,
) -> Result<(bool, bool), RegressionError> {
    if name.is_empty() || !name.bytes().all(is_key_byte) {
        return Err(RegressionError::InvalidVarName(name.into()));
    }
    let layout = Layout::scan(text).map_err(|err| malformed(suite, err))?;
    let literal = toml_literal(value);
    let mut section_created = false;
    match layout.vars.get(name) {
        Some(var) if var.array.is_some() => {
            let array = var.array.as_ref().unwrap();
            if array.values.iter().any(|v| v.eq_ignore_ascii_case(value)) {
                return Ok((false, false));
            }
            array.insert(text, &literal);
        }
        Some(var) if var.body.is_some() && !var.sealed => {
            let (start, end) = var.body.unwrap();
            let at = start + text[start..end].trim_end().len();
            let prefix = if text[..at].ends_with('\n') { "" } else { "\n" };
            let suffix = if text[at..].starts_with('\n') {
                ""
            } else {
                "\n"
            };
            text.insert_str(at, &format!("{prefix}values = [{literal}]{suffix}"));
        }
        None if !layout.sealed => {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            if !text.is_empty() && !text.ends_with("\n\n") {
                text.push('\n');
            }
            text.push_str(&format!("[generate.vars.{name}]\nvalues = [{literal}]\n"));
            section_created = true;
        }
        _ => {
            return Err(malformed(
                suite,
                "cannot add values to this variable layout",
            ))
        }
    }
    Ok((true, section_created))
}

/// Extract regression arrays in source order, returning errors rather than dropping malformed values.
pub fn extract_suite_var_values(
    content: &str,
) -> Result<Vec<(String, Vec<String>)>, RegressionError> {
    let layout = Layout::scan(content).map_err(|err| malformed(Path::new("suite.toml"), err))?;
    let mut pairs = layout
        .vars
        .into_iter()
        .filter_map(|(name, var)| var.array.map(|array| (array.open, (name, array.values))))
        .collect::<Vec<_>>();
    pairs.sort_unstable_by_key(|pair| pair.0);
    Ok(pairs.into_iter().map(|(_, pair)| pair).collect())
}

#[derive(Default)]
struct Layout {
    vars: BTreeMap<String, Var>,
    sealed: bool,
}

#[derive(Default)]
struct Var {
    body: Option<(usize, usize)>,
    array: Option<Array>,
    sealed: bool,
}

struct Array {
    open: usize,
    close: usize,
    token_end: usize,
    trailing_comma: bool,
    values: Vec<String>,
}

impl Array {
    fn insert(&self, text: &mut String, literal: &str) {
        let inner = &text[self.open + 1..self.close];
        if let Some(line_break) = inner.rfind('\n') {
            let close_line = self.open + 2 + line_break;
            let indent = inner
                .lines()
                .find_map(|line| {
                    let trimmed = line.trim_start();
                    trimmed
                        .starts_with(['\'', '"'])
                        .then_some(&line[..line.len() - trimmed.len()])
                })
                .unwrap_or("  ");
            if text[close_line..self.close].trim().is_empty() {
                text.insert_str(close_line, &format!("{indent}{literal},\n"));
            } else {
                text.insert_str(self.close, &format!("\n{indent}{literal},\n"));
            }
            if !self.values.is_empty() && !self.trailing_comma {
                text.insert(self.token_end, ',');
            }
        } else {
            let separator = if self.values.is_empty() {
                ""
            } else if self.trailing_comma {
                " "
            } else {
                ", "
            };
            text.insert_str(self.token_end, &format!("{separator}{literal}"));
        }
    }
}

// Narrow TOML layout scanner, not a general TOML parser. It understands paths,
// regression arrays, and inline tables on the route to an array; balanced values
// elsewhere are only skipped. Ambiguous regression layouts fail without writing.
type Scan<T> = Result<T, &'static str>;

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

pub(crate) fn decode_toml_string(text: &str) -> Scan<String> {
    let mut scan = Scanner { text, pos: 0 };
    let value = scan.string()?;
    if scan.peek().is_some() {
        return Err("trailing tokens after TOML string");
    }
    Ok(value)
}

impl Layout {
    fn scan(text: &str) -> Scan<Self> {
        let mut scan = Scanner { text, pos: 0 };
        let mut layout = Self::default();
        let mut section = Vec::<String>::new();
        loop {
            scan.trivia();
            let start = scan.pos;
            let eof = scan.peek().is_none();
            if eof || scan.eat(b'[') {
                if let [generate, vars, name] = section.as_slice() {
                    if generate == "generate" && vars == "vars" {
                        if let Some((_, end)) = &mut layout.vars.get_mut(name).unwrap().body {
                            *end = start;
                        }
                    }
                }
                if eof {
                    break;
                }
                let array = scan.eat(b'[');
                section = scan.key()?;
                scan.require(b']')?;
                if array {
                    scan.require(b']')?;
                }
                if array && regression_prefix(&section) {
                    return Err("array-of-tables regression layout");
                }
                scan.line_end()?;
                if let [generate, vars, name, ..] = section.as_slice() {
                    if generate == "generate" && vars == "vars" {
                        let var = layout.vars.entry(name.clone()).or_default();
                        if section.len() == 3 {
                            if var.body.is_some()
                                || var.array.is_some()
                                || var.sealed
                                || layout.sealed
                            {
                                return Err("duplicate or ambiguous regression table");
                            }
                            var.body = Some((scan.pos, text.len()));
                        } else if section[3] == "values" {
                            return Err("regression values must be a string array");
                        }
                    }
                }
            } else {
                let mut path = section.clone();
                path.extend(scan.key()?);
                scan.require(b'=')?;
                layout.value(&mut scan, &path)?;
                scan.line_end()?;
            }
        }
        Ok(layout)
    }

    fn value(&mut self, scan: &mut Scanner<'_>, path: &[String]) -> Scan<()> {
        scan.horizontal();
        if regression_prefix(path) {
            if let [_, _, name, key, ..] = path {
                let var = self.vars.entry(name.clone()).or_default();
                if key == "values" {
                    if path.len() != 4 || var.array.is_some() {
                        return Err("duplicate or ambiguous regression values");
                    }
                    var.array = Some(scan.array()?);
                    return Ok(());
                }
            } else if path.len() <= 3 {
                scan.require(b'{')?;
                if let [_, _, name] = path {
                    let var = self.vars.entry(name.clone()).or_default();
                    if var.body.is_some() || var.sealed || var.array.is_some() {
                        return Err("duplicate or ambiguous inline variable");
                    }
                    var.sealed = true;
                } else {
                    self.sealed = true;
                }
                scan.horizontal();
                if !scan.eat(b'}') {
                    loop {
                        let mut subpath = path.to_vec();
                        subpath.extend(scan.key()?);
                        scan.require(b'=')?;
                        self.value(scan, &subpath)?;
                        scan.horizontal();
                        if scan.eat(b'}') {
                            break;
                        }
                        scan.require(b',')?;
                    }
                }
                return Ok(());
            }
        }
        scan.skip_value()
    }
}

fn regression_prefix(path: &[String]) -> bool {
    path.first().is_some_and(|key| key == "generate") && path.get(1).is_none_or(|key| key == "vars")
}

struct Scanner<'a> {
    text: &'a str,
    pos: usize,
}

impl Scanner<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() != Some(byte) {
            return false;
        }
        self.pos += 1;
        true
    }

    fn require(&mut self, byte: u8) -> Scan<()> {
        self.eat(byte).then_some(()).ok_or("unexpected TOML token")
    }

    fn horizontal(&mut self) {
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

    fn trivia(&mut self) {
        loop {
            self.horizontal();
            self.comment();
            self.eat(b'\r');
            if !self.eat(b'\n') {
                break;
            }
        }
    }

    fn line_end(&mut self) -> Scan<()> {
        self.horizontal();
        self.comment();
        self.eat(b'\r');
        if self.peek().is_none() || self.eat(b'\n') {
            Ok(())
        } else {
            Err("unexpected text after TOML statement")
        }
    }

    fn key(&mut self) -> Scan<Vec<String>> {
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

    fn string(&mut self) -> Scan<String> {
        let quote = self
            .peek()
            .filter(|q| matches!(q, b'\'' | b'"'))
            .ok_or("expected TOML string")?;
        self.pos += 1;
        if self.text.as_bytes()[self.pos..].starts_with(&[quote, quote]) {
            return Err("unsupported multiline TOML string");
        }
        let mut out = String::new();
        while !self.eat(quote) {
            let c = self.text[self.pos..]
                .chars()
                .next()
                .ok_or("unterminated TOML string")?;
            self.pos += c.len_utf8();
            if c < ' ' && c != '\t' || c == '\u{7f}' {
                return Err("control character in TOML string");
            }
            if c != '\\' || quote != b'"' {
                out.push(c);
                continue;
            }
            let escape = self.peek().ok_or("unterminated TOML escape")?;
            self.pos += 1;
            out.push(match escape {
                b'"' => '"',
                b'\\' => '\\',
                b'b' => '\u{8}',
                b't' => '\t',
                b'n' => '\n',
                b'f' => '\u{c}',
                b'r' => '\r',
                b'u' | b'U' => {
                    let end = self.pos + if escape == b'u' { 4 } else { 8 };
                    let hex = self
                        .text
                        .get(self.pos..end)
                        .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
                        .ok_or("invalid Unicode escape")?;
                    self.pos = end;
                    u32::from_str_radix(hex, 16)
                        .ok()
                        .and_then(char::from_u32)
                        .ok_or("invalid Unicode scalar")?
                }
                _ => return Err("invalid TOML escape"),
            });
        }
        Ok(out)
    }

    fn array(&mut self) -> Scan<Array> {
        let open = self.pos;
        self.require(b'[')?;
        self.trivia();
        let mut token_end = open + 1;
        let mut values = Vec::new();
        let mut trailing_comma = false;
        while self.peek() != Some(b']') {
            values.push(self.string()?);
            token_end = self.pos;
            self.trivia();
            trailing_comma = self.eat(b',');
            if !trailing_comma {
                break;
            }
            token_end = self.pos;
            self.trivia();
        }
        let close = self.pos;
        self.require(b']')?;
        Ok(Array {
            open,
            close,
            token_end,
            trailing_comma,
            values,
        })
    }

    fn skip_value(&mut self) -> Scan<()> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_suite(tag: &str, content: &str) -> (PathBuf, PathBuf) {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-reg-test-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("suite.toml");
        std::fs::write(&path, content).expect("write suite");
        (dir, path)
    }

    #[test]
    fn test_value_formatting() {
        assert_eq!(
            RegressionValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]).to_toml_literal(),
            "\"deadbeef\""
        );
        assert_eq!(RegressionValue::Bytes(vec![]).to_toml_literal(), "\"\"");
        assert_eq!(
            RegressionValue::Bv64(0x1234abcd).to_toml_literal(),
            "\"0x1234abcd\""
        );
        assert_eq!(RegressionValue::Bv64(0).to_toml_literal(), "\"0x0\"");
    }

    #[test]
    fn test_append_creates_section_and_deduplicates() {
        let initial = "# Keep this header comment intact\nschema = \"mukoz.suite/1\"\nid = \"slot.demo\"\n\n[generate]\nseed = \"20261209\"\nrandom_cases = 64\n";
        let (dir, path) = temp_suite("create-section", initial);
        let value = RegressionValue::Bytes(vec![0xca, 0xfe, 0xba, 0xbe]);
        let r1 = append_suite_regression(&path, "src", &value).expect("append first value");
        assert!(r1.appended);
        assert!(r1.section_created);
        assert_eq!(r1.formatted_value, "cafebabe");
        let after1 = std::fs::read_to_string(&path).unwrap();
        assert!(after1.contains("# Keep this header comment intact"));
        assert!(after1.contains("[generate.vars.src]\nvalues = [\"cafebabe\"]\n"));
        let r2 = append_suite_regression(&path, "src", &value).expect("dedup second value");
        assert!(!r2.appended);
        assert!(!r2.section_created);
        let r3 = append_suite_regression(&path, "src", &RegressionValue::Bytes(vec![0x01, 0x02]))
            .expect("append third value");
        assert!(r3.appended);
        assert!(!r3.section_created);
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("values = [\"cafebabe\", \"0102\"]"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_append_preserves_multiline_comments_and_other_sections() {
        let initial = "schema = \"mukoz.suite/1\"\n\n[generate.vars.src]\n# Existing regression cases must never be deleted\nvalues = [\n  \"00\", # empty-like byte\n  \"ff\"\n]\n\n[limits]\ninstructions_per_case = 10000\n";
        let (dir, path) = temp_suite("multiline", initial);
        let value = RegressionValue::Bytes(vec![0xde, 0xad]);
        let res = append_suite_regression(&path, "src", &value).expect("append to multiline array");
        assert!(res.appended);
        assert!(!res.section_created);
        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(updated.contains("# Existing regression cases must never be deleted"));
        assert!(updated.contains("\"00\", # empty-like byte"));
        assert!(updated.contains("\"ff\","));
        assert!(updated.contains("  \"dead\",\n]"));
        assert!(updated.contains("[limits]\ninstructions_per_case = 10000"));
        assert!(
            !append_suite_regression(&path, "src", &value)
                .expect("dedup multiline")
                .appended
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_append_adds_values_key_to_existing_section_without_values() {
        let initial = "schema = \"mukoz.suite/1\"\n\n[generate.vars.count]\n# Custom metadata comment\n\n[limits]\nwall_ms_per_case = 1000\n";
        let (dir, path) = temp_suite("section-no-values", initial);
        let res = append_suite_regression(&path, "count", &RegressionValue::Bv64(0x2a))
            .expect("insert values key");
        assert!(res.appended);
        assert!(!res.section_created);
        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(updated.contains("# Custom metadata comment\nvalues = [\"0x2a\"]\n"));
        assert!(updated.contains("[limits]\nwall_ms_per_case = 1000"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_invalid_var_name_rejected() {
        let (dir, path) = temp_suite("bad-var", "schema = \"mukoz.suite/1\"\n");
        assert!(matches!(
            append_suite_regression(&path, "bad]\n[evil", &RegressionValue::Bv64(1)),
            Err(RegressionError::InvalidVarName(_))
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_extract_and_append_raw_var_values() {
        let initial = "schema = \"mukoz.suite/1\"\n\n[generate.vars.src]\nvalues = [\"00\", \"ff\"]\n\n[generate.vars.n]\nvalues = [\"0x1\", \"0x2\"]\n";
        let (dir, path) = temp_suite("extract-raw", initial);
        assert_eq!(
            extract_suite_var_values(initial).unwrap(),
            vec![
                ("src".into(), vec!["00".into(), "ff".into()]),
                ("n".into(), vec!["0x1".into(), "0x2".into()])
            ]
        );
        assert!(
            append_suite_regression_raw(&path, "src", "aa55")
                .expect("append raw")
                .appended
        );
        assert!(
            !append_suite_regression_raw(&path, "src", "ff")
                .expect("dedup raw")
                .appended
        );
        let after = extract_suite_var_values(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            after[0],
            ("src".into(), vec!["00".into(), "ff".into(), "aa55".into()])
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn append_resolves_equivalent_var_paths() {
        for input in [
            "[ generate . vars . \"src\" ]\nvalues = [\"00\"]\n",
            "generate.vars.src.values = [\"00\"]\n",
            "generate = { vars = { src = { values = [\"00\"] } } }\n",
        ] {
            let (dir, path) = temp_suite("equivalent", input);
            let result = append_suite_regression_raw(&path, "src", "ff").unwrap();
            assert!(result.appended);
            assert!(!result.section_created, "duplicated table for {input}");
            assert_eq!(
                std::fs::read_to_string(path).unwrap(),
                input.replace("\"00\"", "\"00\", \"ff\"")
            );
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn regression_unicode_escapes_round_trip() {
        let (dir, path) = temp_suite("unicode", "[generate.vars.src]\nvalues = [\"\\u0061A\"]\n");
        assert!(
            !append_suite_regression_raw(&path, "src", "aa")
                .unwrap()
                .appended
        );
        let malformed = "[generate.vars.src]\nvalues = [\"\\é\"]\n";
        std::fs::write(&path, malformed).unwrap();
        assert!(append_suite_regression_raw(&path, "src", "aa").is_err());
        assert!(extract_suite_var_values(malformed).is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), malformed);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn regression_capture_serializes_read_modify_write() {
        let (dir, path) = temp_suite("concurrent", "[generate.vars.src]\nvalues = []\n");
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for n in 0..8 {
                let (path, barrier) = (&path, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    assert!(
                        append_suite_regression_raw(path, "src", &format!("{n:02x}"))
                            .unwrap()
                            .appended
                    );
                });
            }
        });
        assert!(dir.join("suite.toml.lock").is_file());
        let mut pairs = extract_suite_var_values(&std::fs::read_to_string(path).unwrap()).unwrap();
        pairs[0].1.sort_unstable();
        assert_eq!(
            pairs[0].1,
            (0..8).map(|n| format!("{n:02x}")).collect::<Vec<_>>()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
