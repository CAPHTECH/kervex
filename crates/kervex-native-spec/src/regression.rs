//! Monotonic runtime-fault regression capture boundary for `kervex-native`.
//!
//! Grounded in `src/regression.rs`.

use crate::pal::PalError;
use std::fmt;
use std::path::{Path, PathBuf};

/// Input formatted for `[generate.vars.<name>] values` in `mukoz.suite/1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegressionValue {
    Bytes(Vec<u8>),
    Bv64(u64),
}

/// Outcome of appending (or deduplicating) a regression value in `suite.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegressionAppendOutcome {
    pub suite_path: PathBuf,
    pub var_name: String,
    pub formatted_value: String,
    pub appended: bool,
    pub section_created: bool,
}

/// Target selected when resolving a runtime trap regression capture (`[QN11]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrapRegressionTarget {
    Writable(PathBuf, String),
    AlreadyPresent(PathBuf, String),
}

/// Errors returned by regression capture or suite variable extraction.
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
            Self::MalformedValuesArray { suite_path, detail } => write!(
                f,
                "invalid regression layout in {}: {detail}",
                suite_path.display()
            ),
        }
    }
}

impl std::error::Error for RegressionError {}

impl From<PalError> for RegressionError {
    fn from(err: PalError) -> Self {
        Self::Pal(err)
    }
}

/// Monotonic `suite.toml` regression store Port (`[QN11]`).
///
/// # Invariants
/// - Never deletes or weakens existing entries in `[generate.vars.<name>] values`.
/// - Duplicate values (case-insensitive hex match) return `appended == false`.
/// - Serializes writers on a sibling `.lock` file and replaces `suite.toml` atomically.
/// - `capture_trap_regression` avoids CoW-materializing a Seed slot if already present.
pub trait RegressionStorePort: Send + Sync {
    fn append_suite_regression(
        &self,
        suite: &Path,
        name: &str,
        value: &RegressionValue,
    ) -> Result<RegressionAppendOutcome, RegressionError>;

    fn append_suite_regression_raw(
        &self,
        suite: &Path,
        name: &str,
        value: &str,
    ) -> Result<RegressionAppendOutcome, RegressionError>;

    fn extract_suite_var_values(
        &self,
        content: &str,
    ) -> Result<Vec<(String, Vec<String>)>, RegressionError>;

    fn capture_trap_regression(
        &self,
        input: &[u8],
        resolve: &mut dyn FnMut(&str) -> Result<TrapRegressionTarget, RegressionError>,
    ) -> Result<RegressionAppendOutcome, RegressionError>;
}
