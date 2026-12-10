//! Monotonic runtime-fault regression capture for `mukoz.suite/1` (`suite.toml`).
//!
//! When a promoted Peripheral Slot traps or times out at runtime inside `pal_trap`,
//! Kervex rolls back atomically to the last-known-good generation and appends the
//! triggering input to `[generate.vars.<name>] values` in `suite.toml` via
//! `pal::fs::atomic_write`. Existing sections, comments, and values are strictly
//! preserved (monotonic policy: nothing is ever deleted or weakened).

use crate::journal::hex_encode;
use crate::pal::{self, PalError};
use std::fmt;
use std::path::{Path, PathBuf};

/// Typed regression input value formatted according to `mukoz` `suite.toml`
/// `[generate.vars.<name>] values` syntax (`docs/04` §4.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegressionValue {
    /// Raw byte sequence formatted as lowercase hex string (e.g. `"deadbeef"`).
    Bytes(Vec<u8>),
    /// 64-bit bit-vector formatted as lowercase `0x`-prefixed hex string (e.g. `"0xdeadbeef"`).
    Bv64(u64),
}

impl RegressionValue {
    /// Format the inner value string (without surrounding TOML quotes).
    pub fn to_mukoz_value_string(&self) -> String {
        match self {
            RegressionValue::Bytes(bytes) => hex_encode(bytes),
            RegressionValue::Bv64(v) => format!("0x{v:x}"),
        }
    }

    /// Format as a quoted TOML string literal.
    pub fn to_toml_literal(&self) -> String {
        format!("\"{}\"", self.to_mukoz_value_string())
    }
}

/// Result of attempting to monotonically append a regression value to `suite.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegressionAppendOutcome {
    pub suite_path: PathBuf,
    pub var_name: String,
    pub formatted_value: String,
    /// `true` if the value was newly appended; `false` if it was already present (deduplicated).
    pub appended: bool,
    /// `true` if a new `[generate.vars.<var_name>]` table was created.
    pub section_created: bool,
}

/// Errors returned while validating or updating `suite.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegressionError {
    InvalidVarName(String),
    Io(String),
    Pal(PalError),
    MalformedValuesArray {
        suite_path: PathBuf,
        detail: String,
    },
}

impl fmt::Display for RegressionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegressionError::InvalidVarName(name) => {
                write!(f, "invalid regression variable name '{name}'")
            }
            RegressionError::Io(msg) => write!(f, "regression I/O error: {msg}"),
            RegressionError::Pal(err) => write!(f, "PAL error: {err}"),
            RegressionError::MalformedValuesArray { suite_path, detail } => write!(
                f,
                "malformed [generate.vars.*] values array in {}: {detail}",
                suite_path.display()
            ),
        }
    }
}

impl std::error::Error for RegressionError {}

impl From<PalError> for RegressionError {
    fn from(err: PalError) -> Self {
        RegressionError::Pal(err)
    }
}

impl From<std::io::Error> for RegressionError {
    fn from(err: std::io::Error) -> Self {
        RegressionError::Io(err.to_string())
    }
}

fn is_valid_var_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Monotonically append `value` to `[generate.vars.<var_name>] values` inside `suite_path`.
///
/// Guarantees:
/// - Never removes or weakens any existing section, comment, key, or value.
/// - Deduplicates values already present in `[generate.vars.<var_name>] values`.
/// - Persists atomically via `crate::pal::fs::atomic_write`.
pub fn append_suite_regression(
    suite_path: &Path,
    var_name: &str,
    value: &RegressionValue,
) -> Result<RegressionAppendOutcome, RegressionError> {
    append_suite_regression_raw(suite_path, var_name, &value.to_mukoz_value_string())
}

/// Monotonically append a pre-formatted `raw_value` string to
/// `[generate.vars.<var_name>] values` inside `suite_path`.
pub fn append_suite_regression_raw(
    suite_path: &Path,
    var_name: &str,
    raw_value: &str,
) -> Result<RegressionAppendOutcome, RegressionError> {
    if !is_valid_var_name(var_name) {
        return Err(RegressionError::InvalidVarName(var_name.to_string()));
    }

    let original = std::fs::read_to_string(suite_path)?;
    let escaped = raw_value.replace('\\', "\\\\").replace('"', "\\\"");
    let literal = format!("\"{escaped}\"");
    let target_header = format!("[generate.vars.{var_name}]");

    let (updated, appended, section_created) =
        rewrite_suite_toml(&original, &target_header, raw_value, &literal, suite_path)?;

    if appended {
        pal::fs::atomic_write(suite_path, updated.as_bytes())?;
    }

    Ok(RegressionAppendOutcome {
        suite_path: suite_path.to_path_buf(),
        var_name: var_name.to_string(),
        formatted_value: raw_value.to_string(),
        appended,
        section_created,
    })
}

/// Extract all `(var_name, values)` pairs from `[generate.vars.<var_name>]` sections in `content`.
pub fn extract_suite_var_values(content: &str) -> Vec<(String, Vec<String>)> {
    let mut headers = Vec::new();
    for segment in content.split_inclusive('\n') {
        let code = strip_toml_comment(segment.trim_end_matches(['\r', '\n'])).trim();
        if let Some(inner) = code
            .strip_prefix("[generate.vars.")
            .and_then(|s| s.strip_suffix(']'))
        {
            if is_valid_var_name(inner) && !headers.iter().any(|h| h == inner) {
                headers.push(inner.to_string());
            }
        }
    }

    let dummy_path = Path::new("suite.toml");
    let mut out = Vec::new();
    for var_name in headers {
        let header = format!("[generate.vars.{var_name}]");
        if let Some((body_start, section_end)) = find_section_bounds(content, &header) {
            if let Ok(Some(open_bracket)) =
                find_values_array_open(content, body_start, section_end, dummy_path)
            {
                if let Ok((_, vals)) = scan_toml_array(content, open_bracket, dummy_path) {
                    out.push((var_name, vals));
                }
            }
        }
    }
    out
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => return &line[..i],
                _ => {}
            }
        }
    }
    line
}

/// Find the byte range `(body_start, section_end)` for `target_header`, if present.
fn find_section_bounds(content: &str, target_header: &str) -> Option<(usize, usize)> {
    let mut offset = 0usize;
    let mut in_target = false;
    let mut body_start = 0usize;

    for segment in content.split_inclusive('\n') {
        let line_no_nl = segment.trim_end_matches(['\r', '\n']);
        let code = strip_toml_comment(line_no_nl).trim();
        let next_offset = offset + segment.len();

        if code.starts_with('[') && code.ends_with(']') {
            if in_target {
                return Some((body_start, offset));
            }
            if code == target_header {
                in_target = true;
                body_start = next_offset;
            }
        }
        offset = next_offset;
    }

    if in_target {
        Some((body_start, content.len()))
    } else {
        None
    }
}

/// Parse a TOML array `[ ... ]` starting at `open_bracket` (byte index into `content`),
/// returning `(close_bracket, extracted_string_values)`.
fn scan_toml_array(
    content: &str,
    open_bracket: usize,
    suite_path: &Path,
) -> Result<(usize, Vec<String>), RegressionError> {
    let bytes = content.as_bytes();
    if bytes.get(open_bracket) != Some(&b'[') {
        return Err(RegressionError::MalformedValuesArray {
            suite_path: suite_path.to_path_buf(),
            detail: "expected '[' to start values array".to_string(),
        });
    }

    let mut pos = open_bracket + 1;
    let mut values = Vec::new();

    while pos < bytes.len() {
        let b = bytes[pos];
        match b {
            b']' => return Ok((pos, values)),
            b'#' => {
                // Skip comment until end of line.
                while pos < bytes.len() && bytes[pos] != b'\n' {
                    pos += 1;
                }
            }
            b'"' => {
                pos += 1;
                let mut val = String::new();
                let mut escaped = false;
                let mut closed = false;
                while pos < bytes.len() {
                    let c = bytes[pos];
                    if escaped {
                        match c {
                            b'"' => val.push('"'),
                            b'\\' => val.push('\\'),
                            b'n' => val.push('\n'),
                            b'r' => val.push('\r'),
                            b't' => val.push('\t'),
                            other => val.push(other as char),
                        }
                        escaped = false;
                        pos += 1;
                    } else if c == b'\\' {
                        escaped = true;
                        pos += 1;
                    } else if c == b'"' {
                        closed = true;
                        pos += 1;
                        break;
                    } else {
                        let rest = &content[pos..];
                        let ch = rest.chars().next().unwrap();
                        val.push(ch);
                        pos += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(RegressionError::MalformedValuesArray {
                        suite_path: suite_path.to_path_buf(),
                        detail: "unterminated double-quoted string in values array".to_string(),
                    });
                }
                values.push(val);
            }
            b'\'' => {
                pos += 1;
                let start = pos;
                while pos < bytes.len() && bytes[pos] != b'\'' {
                    pos += 1;
                }
                if pos >= bytes.len() {
                    return Err(RegressionError::MalformedValuesArray {
                        suite_path: suite_path.to_path_buf(),
                        detail: "unterminated single-quoted string in values array".to_string(),
                    });
                }
                values.push(content[start..pos].to_string());
                pos += 1;
            }
            b'[' => {
                return Err(RegressionError::MalformedValuesArray {
                    suite_path: suite_path.to_path_buf(),
                    detail: "unexpected nested '[' inside values array".to_string(),
                });
            }
            _ => {
                pos += 1;
            }
        }
    }

    Err(RegressionError::MalformedValuesArray {
        suite_path: suite_path.to_path_buf(),
        detail: "unterminated values array (missing ']')".to_string(),
    })
}

/// Find the byte offset of the opening `[` for `values = [...]` within `content[body_start..section_end]`.
fn find_values_array_open(
    content: &str,
    body_start: usize,
    section_end: usize,
    suite_path: &Path,
) -> Result<Option<usize>, RegressionError> {
    let section = &content[body_start..section_end];
    let mut rel = 0usize;

    for segment in section.split_inclusive('\n') {
        let line_no_nl = segment.trim_end_matches(['\r', '\n']);
        let trimmed = line_no_nl.trim_start();
        let leading_ws = line_no_nl.len() - trimmed.len();

        if let Some(after_key) = trimmed.strip_prefix("values") {
            let after_ws = after_key.trim_start();
            if let Some(after_eq) = after_ws.strip_prefix('=') {
                let eq_rel = rel
                    + leading_ws
                    + "values".len()
                    + (after_key.len() - after_ws.len())
                    + 1;
                let after_eq_code = strip_toml_comment(after_eq);
                let ws_after_eq = after_eq_code.len() - after_eq_code.trim_start().len();
                let candidate_abs = body_start + eq_rel + ws_after_eq;
                if content.as_bytes().get(candidate_abs) == Some(&b'[') {
                    return Ok(Some(candidate_abs));
                }
                // Check if '[' begins on a subsequent line? In TOML arrays must start on same line as '='.
                return Err(RegressionError::MalformedValuesArray {
                    suite_path: suite_path.to_path_buf(),
                    detail: "`values` key is not assigned a TOML array".to_string(),
                });
            }
        }
        rel += segment.len();
    }

    Ok(None)
}

fn rewrite_suite_toml(
    content: &str,
    target_header: &str,
    formatted_val: &str,
    literal: &str,
    suite_path: &Path,
) -> Result<(String, bool, bool), RegressionError> {
    let Some((body_start, section_end)) = find_section_bounds(content, target_header) else {
        // Case A: Append a brand-new [generate.vars.<name>] section at EOF.
        let mut out = String::with_capacity(content.len() + target_header.len() + literal.len() + 32);
        out.push_str(content);
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(target_header);
        out.push('\n');
        out.push_str("values = [");
        out.push_str(literal);
        out.push_str("]\n");
        return Ok((out, true, true));
    };

    if let Some(open_bracket) = find_values_array_open(content, body_start, section_end, suite_path)?
    {
        // Case C: Existing `values = [...]` array inside section.
        let (close_bracket, existing) = scan_toml_array(content, open_bracket, suite_path)?;
        if existing
            .iter()
            .any(|v| v.eq_ignore_ascii_case(formatted_val))
        {
            return Ok((content.to_string(), false, false));
        }

        let inner = &content[open_bracket + 1..close_bracket];
        let is_multiline = inner.contains('\n');
        let mut out = String::with_capacity(content.len() + literal.len() + 16);

        if existing.is_empty() {
            out.push_str(&content[..=open_bracket]);
            out.push_str(literal);
            out.push_str(&content[close_bracket..]);
            return Ok((out, true, false));
        }

        if is_multiline {
            // Find the last non-whitespace, non-comment token before `close_bracket`
            // so we can append a comma cleanly if one is not already present.
            let last_token_rel = last_non_ws_non_comment_offset(inner);
            let needs_comma = last_token_rel
                .map(|idx| inner.as_bytes()[idx] != b',')
                .unwrap_or(false);

            // Detect indentation from existing lines inside the array (default 2 spaces).
            let indent = detect_array_indent(inner).unwrap_or("  ");
            let before_close_line_start = inner.rfind('\n').map(|i| open_bracket + 1 + i + 1);
            let close_line_prefix = before_close_line_start
                .map(|start| &content[start..close_bracket])
                .unwrap_or("");

            if needs_comma {
                let insert_comma_at = open_bracket + 1 + last_token_rel.unwrap() + 1;
                out.push_str(&content[..insert_comma_at]);
                out.push(',');
                let between = &content[insert_comma_at..close_bracket];
                if between.ends_with('\n') || before_close_line_start.is_some() {
                    // Trim trailing indentation right before `]` so we place the new item on its own line.
                    let trim_len = if close_line_prefix.trim().is_empty() {
                        close_line_prefix.len()
                    } else {
                        0
                    };
                    let cut = close_bracket - trim_len;
                    out.push_str(&content[insert_comma_at..cut]);
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str(indent);
                    out.push_str(literal);
                    out.push_str(",\n");
                    out.push_str(&content[cut..]);
                } else {
                    out.push_str(between);
                    out.push('\n');
                    out.push_str(indent);
                    out.push_str(literal);
                    out.push_str(",\n");
                    out.push_str(&content[close_bracket..]);
                }
            } else {
                let trim_len = if close_line_prefix.trim().is_empty() {
                    close_line_prefix.len()
                } else {
                    0
                };
                let cut = close_bracket - trim_len;
                out.push_str(&content[..cut]);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(indent);
                out.push_str(literal);
                out.push_str(",\n");
                out.push_str(&content[cut..]);
            }
            return Ok((out, true, false));
        }

        // Single-line non-empty array: e.g. `values = ["aa", "bb"]` or `values = ["aa",]`
        let trimmed_end = inner.trim_end();
        let has_trailing_comma = trimmed_end.ends_with(',');
        let insert_at = open_bracket + 1 + trimmed_end.len();

        out.push_str(&content[..insert_at]);
        if has_trailing_comma {
            out.push(' ');
            out.push_str(literal);
        } else {
            out.push_str(", ");
            out.push_str(literal);
        }
        out.push_str(&content[insert_at..]);
        Ok((out, true, false))
    } else {
        // Case B: Section exists without a `values` key; insert before trailing blank lines / next section.
        let section_slice = &content[body_start..section_end];
        let trimmed_len = section_slice.trim_end_matches([' ', '\t', '\r', '\n']).len();
        let insert_at = body_start + trimmed_len;

        let mut out = String::with_capacity(content.len() + literal.len() + 24);
        out.push_str(&content[..insert_at]);
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("values = [");
        out.push_str(literal);
        out.push_str("]\n");
        let rest = &content[insert_at..];
        let rest_stripped = rest.strip_prefix('\n').unwrap_or(rest);
        out.push_str(rest_stripped);
        Ok((out, true, false))
    }
}

fn last_non_ws_non_comment_offset(inner: &str) -> Option<usize> {
    let mut offset = 0usize;
    let mut last = None;
    for segment in inner.split_inclusive('\n') {
        let code = strip_toml_comment(segment.trim_end_matches(['\r', '\n']));
        for (i, b) in code.bytes().enumerate() {
            if !matches!(b, b' ' | b'\t') {
                last = Some(offset + i);
            }
        }
        offset += segment.len();
    }
    last
}

fn detect_array_indent(inner: &str) -> Option<&str> {
    for line in inner.lines() {
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.starts_with('"') || trimmed.starts_with('\'') {
            let ws_len = line.len() - trimmed.len();
            if ws_len > 0 {
                return Some(&line[..ws_len]);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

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
        let _ = std::fs::remove_dir_all(&dir);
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
        assert_eq!(RegressionValue::Bv64(0x1234abcd).to_toml_literal(), "\"0x1234abcd\"");
        assert_eq!(RegressionValue::Bv64(0).to_toml_literal(), "\"0x0\"");
    }

    #[test]
    fn test_append_creates_section_and_deduplicates() {
        let initial = "\
# Keep this header comment intact
schema = \"mukoz.suite/1\"
id = \"slot.demo\"

[generate]
seed = \"20261209\"
random_cases = 64
";
        let (dir, path) = temp_suite("create-section", initial);

        let r1 = append_suite_regression(
            &path,
            "src",
            &RegressionValue::Bytes(vec![0xca, 0xfe, 0xba, 0xbe]),
        )
        .expect("append first value");
        assert!(r1.appended);
        assert!(r1.section_created);
        assert_eq!(r1.formatted_value, "cafebabe");

        let after1 = std::fs::read_to_string(&path).unwrap();
        assert!(after1.contains("# Keep this header comment intact"));
        assert!(after1.contains("[generate.vars.src]\nvalues = [\"cafebabe\"]\n"));

        // Deduplicating exact same value is a no-op
        let r2 = append_suite_regression(
            &path,
            "src",
            &RegressionValue::Bytes(vec![0xca, 0xfe, 0xba, 0xbe]),
        )
        .expect("dedup second value");
        assert!(!r2.appended);
        assert!(!r2.section_created);

        // Appending a second distinct value extends the array monotonically
        let r3 = append_suite_regression(&path, "src", &RegressionValue::Bytes(vec![0x01, 0x02]))
            .expect("append third value");
        assert!(r3.appended);
        assert!(!r3.section_created);

        let after3 = std::fs::read_to_string(&path).unwrap();
        assert!(after3.contains("values = [\"cafebabe\", \"0102\"]"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_append_preserves_multiline_comments_and_other_sections() {
        let initial = "\
schema = \"mukoz.suite/1\"

[generate.vars.src]
# Existing regression cases must never be deleted
values = [
  \"00\", # empty-like byte
  \"ff\"
]

[limits]
instructions_per_case = 10000
";
        let (dir, path) = temp_suite("multiline", initial);

        let res = append_suite_regression(
            &path,
            "src",
            &RegressionValue::Bytes(vec![0xde, 0xad]),
        )
        .expect("append to multiline array");
        assert!(res.appended);
        assert!(!res.section_created);

        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(updated.contains("# Existing regression cases must never be deleted"));
        assert!(updated.contains("\"00\", # empty-like byte"));
        assert!(updated.contains("\"ff\","));
        assert!(updated.contains("  \"dead\",\n]"));
        assert!(updated.contains("[limits]\ninstructions_per_case = 10000"));

        // Second append of same value deduplicates
        let dup = append_suite_regression(&path, "src", &RegressionValue::Bytes(vec![0xde, 0xad]))
            .expect("dedup multiline");
        assert!(!dup.appended);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_append_adds_values_key_to_existing_section_without_values() {
        let initial = "\
schema = \"mukoz.suite/1\"

[generate.vars.count]
# Custom metadata comment

[limits]
wall_ms_per_case = 1000
";
        let (dir, path) = temp_suite("section-no-values", initial);
        let res = append_suite_regression(&path, "count", &RegressionValue::Bv64(0x2a))
            .expect("insert values key");
        assert!(res.appended);
        assert!(!res.section_created);

        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(updated.contains("# Custom metadata comment\nvalues = [\"0x2a\"]\n"));
        assert!(updated.contains("[limits]\nwall_ms_per_case = 1000"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_invalid_var_name_rejected() {
        let (dir, path) = temp_suite("bad-var", "schema = \"mukoz.suite/1\"\n");
        let err = append_suite_regression(&path, "bad]\n[evil", &RegressionValue::Bv64(1))
            .expect_err("must reject invalid var name");
        assert!(matches!(err, RegressionError::InvalidVarName(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_extract_and_append_raw_var_values() {
        let initial = "\
schema = \"mukoz.suite/1\"

[generate.vars.src]
values = [\"00\", \"ff\"]

[generate.vars.n]
values = [\"0x1\", \"0x2\"]
";
        let (dir, path) = temp_suite("extract-raw", initial);
        let parsed = extract_suite_var_values(initial);
        assert_eq!(
            parsed,
            vec![
                ("src".to_string(), vec!["00".to_string(), "ff".to_string()]),
                ("n".to_string(), vec!["0x1".to_string(), "0x2".to_string()]),
            ]
        );

        let r1 = append_suite_regression_raw(&path, "src", "aa55").expect("append raw");
        assert!(r1.appended);
        let r2 = append_suite_regression_raw(&path, "src", "ff").expect("dedup raw");
        assert!(!r2.appended);

        let updated = std::fs::read_to_string(&path).unwrap();
        let after = extract_suite_var_values(&updated);
        assert_eq!(
            after[0],
            (
                "src".to_string(),
                vec!["00".to_string(), "ff".to_string(), "aa55".to_string()]
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
