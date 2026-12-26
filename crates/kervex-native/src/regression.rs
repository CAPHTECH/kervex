//! Monotonic runtime-fault regression capture implementation (`[QN11]`).

use crate::util::{atomic_write, hex_encode, is_key_byte, read_regular_text, FileLock, Scan, Scanner};
use kervex_native_spec::{
    RegressionAppendOutcome, RegressionError, RegressionStorePort, RegressionValue,
    TrapRegressionTarget,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

fn malformed(path: &Path, detail: &'static str) -> RegressionError {
    RegressionError::MalformedValuesArray {
        suite_path: path.into(),
        detail: detail.into(),
    }
}

fn toml_literal(value: &str) -> String {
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

fn format_value(value: &RegressionValue) -> String {
    match value {
        RegressionValue::Bytes(bytes) => hex_encode(bytes),
        RegressionValue::Bv64(v) => format!("0x{v:x}"),
    }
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
    fn scan(scan: &mut Scanner<'_>) -> Scan<Self> {
        let open = scan.pos;
        scan.require(b'[')?;
        scan.trivia();
        let mut token_end = open + 1;
        let mut values = Vec::new();
        let mut trailing_comma = false;
        while scan.peek() != Some(b']') {
            values.push(scan.string()?);
            token_end = scan.pos;
            scan.trivia();
            trailing_comma = scan.eat(b',');
            if !trailing_comma {
                break;
            }
            token_end = scan.pos;
            scan.trivia();
        }
        let close = scan.pos;
        scan.require(b']')?;
        Ok(Array {
            open,
            close,
            token_end,
            trailing_comma,
            values,
        })
    }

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

fn regression_prefix(path: &[String]) -> bool {
    path.first().is_some_and(|key| key == "generate") && path.get(1).is_none_or(|key| key == "vars")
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
                        if let Some(var) = layout.vars.get_mut(name) {
                            if let Some((_, end)) = &mut var.body {
                                *end = start;
                            }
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
                        } else if section.get(3).is_some_and(|s| s == "values") {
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
                    var.array = Some(Array::scan(scan)?);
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
            if let Some(array) = var.array.as_ref() {
                if array.values.iter().any(|v| v.eq_ignore_ascii_case(value)) {
                    return Ok((false, false));
                }
                array.insert(text, &literal);
            }
        }
        Some(var) if var.body.is_some() && !var.sealed => {
            if let Some((start, end)) = var.body {
                let at = start + text[start..end].trim_end().len();
                let prefix = if text[..at].ends_with('\n') { "" } else { "\n" };
                let suffix = if text[at..].starts_with('\n') {
                    ""
                } else {
                    "\n"
                };
                text.insert_str(at, &format!("{prefix}values = [{literal}]{suffix}"));
            }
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
            ));
        }
    }
    Ok((true, section_created))
}

pub struct DefaultRegressionStore;

impl RegressionStorePort for DefaultRegressionStore {
    fn append_suite_regression(
        &self,
        suite: &Path,
        name: &str,
        value: &RegressionValue,
    ) -> Result<RegressionAppendOutcome, RegressionError> {
        self.append_suite_regression_raw(suite, name, &format_value(value))
    }

    fn append_suite_regression_raw(
        &self,
        suite: &Path,
        name: &str,
        value: &str,
    ) -> Result<RegressionAppendOutcome, RegressionError> {
        if name.is_empty() || !name.bytes().all(is_key_byte) {
            return Err(RegressionError::InvalidVarName(name.into()));
        }
        let canonical = std::fs::canonicalize(suite).map_err(|e| RegressionError::Io(e.to_string()))?;
        let mut lock_path = canonical.as_os_str().to_owned();
        lock_path.push(".lock");
        let _lock = FileLock::acquire(Path::new(&lock_path), true)
            .map_err(|e| RegressionError::Io(e.to_string()))?;

        let mut text = read_regular_text(&canonical).map_err(|e| RegressionError::Io(e.to_string()))?;
        let (appended, section_created) = edit_suite_regression(&mut text, suite, name, value)?;
        if appended {
            atomic_write(&canonical, text.as_bytes())?;
        }
        Ok(RegressionAppendOutcome {
            suite_path: suite.into(),
            var_name: name.into(),
            formatted_value: value.into(),
            appended,
            section_created,
        })
    }

    fn extract_suite_var_values(
        &self,
        content: &str,
    ) -> Result<Vec<(String, Vec<String>)>, RegressionError> {
        let layout =
            Layout::scan(content).map_err(|err| malformed(Path::new("suite.toml"), err))?;
        let mut pairs = layout
            .vars
            .into_iter()
            .filter_map(|(name, var)| var.array.map(|array| (array.open, (name, array.values))))
            .collect::<Vec<_>>();
        pairs.sort_unstable_by_key(|pair| pair.0);
        Ok(pairs.into_iter().map(|(_, pair)| pair).collect())
    }

    fn capture_trap_regression(
        &self,
        input: &[u8],
        resolve: &mut dyn FnMut(&str) -> Result<TrapRegressionTarget, RegressionError>,
    ) -> Result<RegressionAppendOutcome, RegressionError> {
        let value = hex_encode(input);
        match resolve(&value)? {
            TrapRegressionTarget::Writable(suite, var) => {
                self.append_suite_regression_raw(&suite, &var, &value)
            }
            TrapRegressionTarget::AlreadyPresent(suite, var) => Ok(RegressionAppendOutcome {
                suite_path: suite,
                var_name: var,
                formatted_value: value,
                appended: false,
                section_created: false,
            }),
        }
    }
}
