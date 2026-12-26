//! Multi-module `mukoz.link/1` assembly loader & hot-swap boundary for `kervex-native`.
//!
//! Grounded in `src/linked.rs`.

use crate::gate::GateReport;
use crate::pal::{PalError, TrapInfo};
use crate::slot::InputOverBound;
use std::collections::BTreeMap;
use std::fmt;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

/// Maximum number of modules permitted in a `mukoz.link/1` assembly.
pub const MAX_LINK_MODULES: usize = 16;
/// Fixed virtual address stride between adjacent module code slots (1 MiB).
pub const MODULE_STRIDE: usize = 0x10_0000;
/// Maximum raw code size per module (1 MiB).
pub const MAX_MODULE_BYTES: usize = 0x10_0000;
/// Default import table address used by `mukoz` when `import_table_addr` is omitted.
pub const DEFAULT_IMPORT_TABLE_ADDR: usize = 0x000f_0000;

/// Module entry declared under `[[modules]]` in a `mukoz.link/1` manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkModuleSpec {
    pub name: String,
    pub path: PathBuf,
    pub exports: BTreeMap<String, usize>,
}

/// Parsed `mukoz.link/1` manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkManifest {
    pub schema: String,
    pub import_table_addr: Option<u64>,
    pub modules: Vec<LinkModuleSpec>,
    pub imports: BTreeMap<u16, String>,
    pub monitors: BTreeMap<String, PathBuf>,
}

/// Errors returned by `parse_link_manifest` and [`LinkedAssemblyPort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkedError {
    Io(String),
    Parse(String),
    InvalidManifest(String),
    ImportTableUnmappable {
        addr: usize,
        min_addr: usize,
    },
    ModuleNotFound(String),
    SymbolNotFound(String),
    ModuleTooLarge {
        module: String,
        len: usize,
        max: usize,
    },
    Pal(PalError),
    Trapped(TrapInfo),
    Unverified {
        expected: String,
        actual: String,
    },
    Unadmitted(String),
    InputOverBound(InputOverBound),
    ScalarOutOfRange {
        arg: u64,
        range: Option<RangeInclusive<u64>>,
    },
}

impl fmt::Display for LinkedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkedError::Io(msg) => write!(f, "linked loader I/O error: {msg}"),
            LinkedError::Parse(msg) => write!(f, "link manifest parse error: {msg}"),
            LinkedError::InvalidManifest(msg) => write!(f, "invalid link manifest: {msg}"),
            LinkedError::ImportTableUnmappable { addr, min_addr } => write!(
                f,
                "import table address {addr:#x} cannot be mapped natively on this host (minimum {min_addr:#x})"
            ),
            LinkedError::ModuleNotFound(name) => write!(f, "linked module not found: `{name}`"),
            LinkedError::SymbolNotFound(sym) => write!(f, "linked symbol not found: `{sym}`"),
            LinkedError::ModuleTooLarge { module, len, max } => write!(
                f,
                "module `{module}` size {len} bytes exceeds maximum {max} bytes"
            ),
            LinkedError::Pal(err) => write!(f, "PAL error: {err}"),
            LinkedError::Trapped(info) => write!(f, "linked module trapped: {info}"),
            LinkedError::Unverified { expected, actual } => write!(
                f,
                "linked module set digest {actual} does not match verified digest {expected}"
            ),
            LinkedError::Unadmitted(msg) => {
                write!(f, "linked module set not admitted on this host: {msg}")
            }
            LinkedError::InputOverBound(err) => write!(f, "linked dispatch refused: {err}"),
            LinkedError::ScalarOutOfRange {
                arg,
                range: Some(range),
            } => write!(
                f,
                "linked dispatch refused: argument {arg:#x} is outside {:#x}..={:#x}",
                range.start(),
                range.end()
            ),
            LinkedError::ScalarOutOfRange { arg, range: None } => write!(
                f,
                "linked dispatch refused: argument {arg:#x}, no lone bit-vector operand exercised"
            ),
        }
    }
}

impl std::error::Error for LinkedError {}

impl From<PalError> for LinkedError {
    fn from(err: PalError) -> Self {
        match err {
            PalError::Trap(info) => Self::Trapped(info),
            other => Self::Pal(other),
        }
    }
}

/// Verified `mukoz.link/1` multi-module loader & hot-swap Port (`[QN5]`, `[QN7]`, `[QN12]`).
///
/// # Invariants
/// - Maps nothing unless `report` is `ACCEPT_WITHIN_SCOPE` for the host target, every
///   `scope.modules[].base` matches its fixed mapped base, `composite_digest` matches
///   `scope.artifact.digest`, and `scope.entry_symbol` is present.
/// - `entry_addr` resolves ONLY the admitted `entry_symbol`.
/// - `call_u64_1` refuses any `arg0` outside `scope.scalar_range`.
/// - `call_slot_entry` passes a null `HostCtx` and enforces `io_bound` (`[QN7]`).
/// - `hot_swap_module` additionally requires matching `contract_digest` and `binding_digest`;
///   a destructive remap failure permanently disables the assembly (`[QN12]`).
pub trait LinkedAssemblyPort: Send + Sync {
    fn parse_manifest(&self, path: &Path) -> Result<LinkManifest, LinkedError>;

    fn load_verified(
        &mut self,
        manifest: &LinkManifest,
        module_overrides: &BTreeMap<String, Vec<u8>>,
        report: &GateReport,
    ) -> Result<(), LinkedError>;

    fn unmap(&mut self) -> Result<(), LinkedError>;
    fn is_unmapped(&self) -> bool;
    fn ensure_mapped(&mut self) -> Result<(), LinkedError>;

    fn hot_swap_module(
        &mut self,
        module_name: &str,
        new_bytes: &[u8],
        report: &GateReport,
    ) -> Result<String, LinkedError>;

    /// Invoke a `bv64 -> bv64` admitted entry symbol under trap containment.
    ///
    /// # Safety
    /// Symbol and imports must obey the scalar ABI and non-unwinding trap contract.
    unsafe fn call_u64_1(
        &self,
        entry_symbol: &str,
        arg0: u64,
        timeout_ms: u64,
    ) -> Result<u64, LinkedError>;

    /// Invoke a `SlotEntryFn`-shaped admitted entry symbol with null `HostCtx`.
    ///
    /// # Safety
    /// Symbol and imports must obey `SlotEntryFn` ABI and non-unwinding trap contract.
    unsafe fn call_slot_entry(
        &self,
        entry_symbol: &str,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<i64, LinkedError>;

    fn module_sha256(&self, name: &str) -> Option<&str>;
    fn module_base_addr(&self, name: &str) -> Option<usize>;
    fn import_table_addr(&self) -> usize;
    fn entry_addr(&self, symbol: &str) -> Result<usize, LinkedError>;
}
