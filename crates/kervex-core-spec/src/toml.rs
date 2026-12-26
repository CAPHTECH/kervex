//! Shared minimal TOML subset scanner contract.
//!
//! Derived from `src/toml.rs`. See `[Q8]`.

/// Decoded TOML assignment path with its original raw value span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlAssignment<'a> {
    pub path: Vec<String>,
    pub array_element: Option<usize>,
    pub value: &'a str,
}

/// Contract for the pure-std TOML subset scanner consumed by Kervex crates.
pub trait TomlScanner {
    fn assignments<'a>(&self, text: &'a str) -> Result<Vec<TomlAssignment<'a>>, &'static str>;

    /// Like `assignments`, expanding inline tables (`k = { a = 1 }`) into dotted keys.
    fn leaf_assignments<'a>(
        &self,
        text: &'a str,
    ) -> Result<Vec<TomlAssignment<'a>>, &'static str>;

    fn decode_string(&self, text: &str) -> Result<String, &'static str>;

    fn parse_top_level_string(&self, content: &str, key: &str) -> Option<String>;

    /// Strip trailing comments honoring quote boundaries; returns `None` for
    /// multiline strings or unbalanced arrays/tables on a single line.
    fn single_line<'a>(&self, line: &'a str) -> Option<&'a str>;

    fn unsigned_token(&self, raw: &str) -> (String, bool);
}
