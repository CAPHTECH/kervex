//! Shared minimal JSON AST and strict schema-token codec contract.
//!
//! Derived from `src/json.rs`. See `[Q8]` on AST placement vs parser placement.

use std::collections::BTreeMap;

/// Default nesting bound matching `src/json.rs::GATE_DEPTH`.
pub const DEFAULT_JSON_MAX_DEPTH: usize = 128;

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

    /// An unsigned integer token (rejects floats, exponents, and negatives).
    pub fn as_u64(&self) -> Option<u64> {
        self.as_number()?.parse().ok()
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
}

/// Token events validated eagerly before value allocation so shadowed duplicate
/// keys cannot mask schema violations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaToken<'a> {
    ArrayStart,
    NegativeNumberStart,
    NonIntegerNumber,
    Number(&'a str),
}

/// Contract for the pure-std bounded JSON parser and compact serializer.
pub trait JsonCodec {
    fn parse(&self, input: &str, max_depth: usize) -> Result<JsonValue, String>;

    fn parse_checked(
        &self,
        input: &str,
        max_depth: usize,
        check: &dyn Fn(SchemaToken<'_>) -> Result<(), &'static str>,
    ) -> Result<JsonValue, String>;

    fn write_string(&self, s: &str, out: &mut String);

    fn to_json_string(&self, value: &JsonValue) -> String;

    fn extract_objects<'a>(&self, raw: &'a str, marker: &str) -> Vec<&'a str>;
}
