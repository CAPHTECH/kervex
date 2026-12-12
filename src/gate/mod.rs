//! Fail-closed `mukoz` Verification Gate (Phase 2).
//!
//! Hybrid architecture:
//! - Core `kervex` crate: **zero external crate dependencies** and 100% standalone,
//!   invoking `mukoz` via [`CliMukozDriver`] over `crate::pal::proc::proc_run`.
//! - Optional companion crate `crates/kervex-mukoz-api/`: provides `InProcessMukozDriver`
//!   calling `mukoz::api::*` directly (ADR-29, reusing the persistent `mukoz-emu-icicle`
//!   worker child) against the same [`MukozDriver`] trait.
//!
//! Security invariants:
//! - Fail-closed admission: [`VerificationGate::verify_candidate`] returns `Ok(GateReport)`
//!   **only** when `admission == Admission::AcceptWithinScope`, `fail_fast == false`,
//!   `cases_skipped == 0`, on-disk candidate SHA-256 equals `scope.artifact.digest`,
//!   expected target/digests match, and any required `ssh-keygen -Y` attestation verifies.

pub mod attest;
pub mod cli;

pub use attest::{verify_attestation, AttestationReport, AttestationRequirement, AttestationScope};
pub use cli::{CliMukozConfig, CliMukozDriver};

#[cfg(test)]
use crate::pal::TestCommandExt;
use crate::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::ops::RangeInclusive;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::journal::{is_valid_sha256_hex, normalize_sha256_hex, sha256_hex};
use crate::pal::PalError;
use crate::toml::{decode_toml_string, inline_items, toml_leaf_assignments, unsigned_token};

/// Admission verdict returned by `mukoz check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    AcceptWithinScope,
    Hold,
    Reject,
}

impl Admission {
    pub fn as_str(self) -> &'static str {
        match self {
            Admission::AcceptWithinScope => "ACCEPT_WITHIN_SCOPE",
            Admission::Hold => "HOLD",
            Admission::Reject => "REJECT",
        }
    }

    /// Exit code produced by `mukoz check --gate`.
    pub fn gate_exit_code(self) -> i32 {
        match self {
            Admission::AcceptWithinScope => 0,
            Admission::Hold => 10,
            Admission::Reject => 11,
        }
    }
}

impl fmt::Display for Admission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Admission {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ACCEPT_WITHIN_SCOPE" => Ok(Admission::AcceptWithinScope),
            "HOLD" => Ok(Admission::Hold),
            "REJECT" => Ok(Admission::Reject),
            _ => Err(()),
        }
    }
}

/// Low-level request passed to a [`MukozDriver::check`] implementation.
#[derive(Debug, Clone)]
pub struct DriverCheckRequest {
    pub suite: PathBuf,
    pub artifact: Option<PathBuf>,
    pub store: PathBuf,
    pub policy: Option<PathBuf>,
    pub modules: Vec<(String, PathBuf)>,
    pub fail_fast: bool,
    pub timeout_ms: u64,
}

impl DriverCheckRequest {
    pub fn new(suite: impl Into<PathBuf>, store: impl Into<PathBuf>) -> Self {
        Self {
            suite: suite.into(),
            artifact: None,
            store: store.into(),
            policy: None,
            modules: Vec::new(),
            fail_fast: false,
            timeout_ms: 60_000,
        }
    }

    pub fn artifact(mut self, artifact: impl Into<PathBuf>) -> Self {
        self.artifact = Some(artifact.into());
        self
    }

    pub fn policy(mut self, policy: impl Into<PathBuf>) -> Self {
        self.policy = Some(policy.into());
        self
    }

    pub fn module(mut self, name: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        self.modules.push((name.into(), path.into()));
        self
    }

    pub fn fail_fast(mut self, fail_fast: bool) -> Self {
        self.fail_fast = fail_fast;
        self
    }

    pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }
}

/// Raw check output returned by a [`MukozDriver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverCheckOutput {
    pub exit_code: Option<i32>,
    /// Exact `data` JSON object (identical schema across CLI and in-process drivers).
    pub data_json: String,
    /// Full raw stdout envelope (CLI) or `data_json` (in-process).
    pub raw_stdout: String,
}

/// Per-module provenance reported under `assessment.scope.modules` for `mukoz.link/1` suites.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleScopeInfo {
    pub name: String,
    pub base: String,
    pub bytes: usize,
    pub digest: String,
}

/// Structured `scope` provenance extracted from a `mukoz check` result.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeInfo {
    pub contract_id: String,
    pub binding_id: String,
    pub contract_digest: String,
    pub binding_digest: String,
    pub suite_digest: String,
    pub evaluator: String,
    pub target: String,
    pub artifact_path: String,
    pub artifact_digest: String,
    pub artifact_bytes: usize,
    pub modules: Vec<ModuleScopeInfo>,
    /// The longest byte operand the check exercised: the smallest `len_max` over the
    /// `bytes` operands of `scope.input_summary` (0 if it exercised none). Code this
    /// report admits is verified only for inputs and outputs of at most this many bytes.
    pub io_bound: usize,
    /// The values a lone scalar argument was exercised over: the `[min, max]` of the
    /// bit-vector operand of `scope.input_summary` when it is the only operand. `None`
    /// otherwise: a scalar call supplies one argument, so with any other operand the
    /// register or memory that operand is bound to would hold a value no case exercised.
    pub scalar_range: Option<RangeInclusive<u64>>,
    /// The one symbol the check entered a linked set through: the `[entry] symbol` of
    /// the suite's binding, which [`VerificationGate::verify_candidate`] reads from the
    /// suite it checked after `mukoz` returns. `mukoz` does not report it, and Kervex
    /// cannot compare this read with `binding_digest` (a residual: docs/VERIFICATION.md).
    /// Linked dispatch is bound to it; with `None` (a single-artifact report, or a
    /// binding without a symbol entry) no linked set is mapped.
    pub entry_symbol: Option<String>,
    pub cases_planned: u64,
    pub cases_completed: u64,
    pub cases_failed: u64,
    pub cases_skipped: u64,
}

/// Summary of an inline finding from `mukoz check` (including optional `mukoz.link/1`
/// boundary monitor blame metadata).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingSummary {
    pub counterexample_id: String,
    pub property: String,
    pub case_id: String,
    pub reason: Option<String>,
    /// Optional boundary monitor blame (`"caller"` or `"callee"` for `mukoz.link/1` monitors).
    pub blame: Option<String>,
    /// Optional return-site PC / symbol offset (`detail.return_to` or `detail.violations[0].return_to`).
    pub return_to: Option<String>,
}

/// Full parsed report from a `mukoz check` evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateReport {
    pub run_id: String,
    pub admission: Admission,
    pub release_authorized: bool,
    pub scope: ScopeInfo,
    pub limitations: Vec<String>,
    pub reasons: Vec<String>,
    pub counterexample_ids: Vec<String>,
    pub findings: Vec<FindingSummary>,
    pub disk_artifact_sha256: Option<String>,
    pub attestation: Option<AttestationReport>,
    pub raw_data_json: String,
    pub raw_output: String,
}

/// High-level verification request passed to [`VerificationGate`].
#[derive(Debug, Clone)]
pub struct GateRequest {
    pub suite: PathBuf,
    pub artifact: Option<PathBuf>,
    pub store: PathBuf,
    pub policy: Option<PathBuf>,
    pub modules: Vec<(String, PathBuf)>,
    /// Must be `false` for [`VerificationGate::verify_candidate`]; allowed only for
    /// [`VerificationGate::diagnose_fast`].
    pub fail_fast: bool,
    pub timeout_ms: u64,
    pub expected_target: Option<String>,
    pub expected_contract_digest: Option<String>,
    pub expected_binding_digest: Option<String>,
    pub expected_suite_digest: Option<String>,
    pub attestation: Option<AttestationRequirement>,
}

impl GateRequest {
    pub fn new(suite: impl Into<PathBuf>, store: impl Into<PathBuf>) -> Self {
        Self {
            suite: suite.into(),
            artifact: None,
            store: store.into(),
            policy: None,
            modules: Vec::new(),
            fail_fast: false,
            timeout_ms: 60_000,
            expected_target: None,
            expected_contract_digest: None,
            expected_binding_digest: None,
            expected_suite_digest: None,
            attestation: None,
        }
    }

    pub fn artifact(mut self, artifact: impl Into<PathBuf>) -> Self {
        self.artifact = Some(artifact.into());
        self
    }

    pub fn policy(mut self, policy: impl Into<PathBuf>) -> Self {
        self.policy = Some(policy.into());
        self
    }

    pub fn module(mut self, name: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        self.modules.push((name.into(), path.into()));
        self
    }

    pub fn fail_fast(mut self, fail_fast: bool) -> Self {
        self.fail_fast = fail_fast;
        self
    }

    pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn expected_target(mut self, target: impl Into<String>) -> Self {
        self.expected_target = Some(target.into());
        self
    }

    pub fn expected_contract_digest(mut self, digest: impl Into<String>) -> Self {
        self.expected_contract_digest = Some(digest.into());
        self
    }

    pub fn expected_binding_digest(mut self, digest: impl Into<String>) -> Self {
        self.expected_binding_digest = Some(digest.into());
        self
    }

    pub fn expected_suite_digest(mut self, digest: impl Into<String>) -> Self {
        self.expected_suite_digest = Some(digest.into());
        self
    }

    pub fn attestation(mut self, att: AttestationRequirement) -> Self {
        self.attestation = Some(att);
        self
    }

    pub fn to_driver_request(&self) -> DriverCheckRequest {
        DriverCheckRequest {
            suite: self.suite.clone(),
            artifact: self.artifact.clone(),
            store: self.store.clone(),
            policy: self.policy.clone(),
            modules: self.modules.clone(),
            fail_fast: self.fail_fast,
            timeout_ms: self.timeout_ms,
        }
    }
}

/// Host probe + ISA engine qualification report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualificationReport {
    pub isa: String,
    pub passed: bool,
    pub probe_json: String,
    pub qualify_json: String,
}

/// Structured counterexample diagnostics (`show` + optional `shrink`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterexampleDiagnostic {
    pub counterexample_id: String,
    pub show_json: String,
    pub shrink_json: Option<String>,
}

/// Counterexample replay output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    pub counterexample_id: String,
    pub raw_json: String,
}

/// Static AArch64 SFI check output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfiReport {
    pub allowed: bool,
    pub profile: String,
    pub sha256: String,
    pub raw_json: String,
}

/// Output from `mukoz optimize` deletion-only binary search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptimizeReport {
    pub seed_bytes: Option<u64>,
    pub best_bytes: Option<u64>,
    pub best_digest: Option<String>,
    pub checks_used: Option<u64>,
    pub out_path: PathBuf,
    pub admission: Option<Admission>,
    pub raw_json: String,
}

/// Read-only metadata extracted from a `mukoz.suite/1` TOML file (and its referenced
/// `mukoz.binding/1` file when present on disk).
///
/// Relative paths (`contract`, `binding`, `artifact_path`, `base`) are resolved
/// against `suite_path.parent()`; `link_path` is resolved relative to `binding`'s
/// parent directory and lexically normalized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteMetadata {
    pub suite_id: Option<String>,
    pub contract: Option<PathBuf>,
    pub binding: Option<PathBuf>,
    pub executors: Vec<String>,
    pub artifact_path: Option<PathBuf>,
    pub max_bytes: Option<usize>,
    pub sfi_profile: Option<String>,
    pub base: Option<PathBuf>,
    /// ADR-33 static slot surgery byte window `(offset, len)`.
    pub slot: Option<(usize, usize)>,
    /// Resolved `mukoz.link/1` manifest path when `binding.toml` declares `link = "..."`.
    pub link_path: Option<PathBuf>,
    /// Qualified entry symbol (`"module.symbol"`) when `binding.toml` declares `[entry] kind = "symbol"`.
    pub entry_symbol: Option<String>,
}

/// Parse read-only metadata from a `mukoz.suite/1` TOML file (pure `std`, zero external deps).
///
/// Resolves relative `contract`, `binding`, `artifact_path`, and `base` paths against
/// `suite_path.parent()`.
pub fn parse_suite_metadata(suite_path: &Path) -> Result<SuiteMetadata, GateError> {
    let text = read_regular_text(suite_path).map_err(|e| {
        GateError::Io(format!(
            "failed to read suite file {}: {e}",
            suite_path.display()
        ))
    })?;

    let base_dir = suite_path.parent().filter(|p| !p.as_os_str().is_empty());

    let mut suite_id = None;
    let mut contract = None;
    let mut binding = None;
    let mut executors = Vec::new();
    let mut artifact_path = None;
    let mut max_bytes = None;
    let mut sfi_profile = None;
    let mut base = None;
    let mut slot_table_offset: Option<usize> = None;
    let mut slot_table_len: Option<usize> = None;

    let assignments = toml_leaf_assignments(&text)
        .map_err(|e| GateError::Protocol(format!("{}: {e}", suite_path.display())))?;
    for (line_idx, assignment) in assignments.into_iter().enumerate() {
        if assignment.array_element.is_some() {
            continue;
        }
        let (key, parent) = assignment.path.split_last().expect("assignment key");
        let section = match parent {
            [] => "",
            [art] if art == "artifact" => "artifact",
            [art, slot] if art == "artifact" && slot == "slot" => "artifact.slot",
            _ => continue,
        };
        let (key, val) = (key.as_str(), assignment.value);

        match section {
            "" => match key {
                "schema" => {
                    let s = parse_toml_string(val).map_err(|e| {
                        GateError::Protocol(format!(
                            "{}:{}: invalid schema string: {e}",
                            suite_path.display(),
                            line_idx + 1
                        ))
                    })?;
                    if s != "mukoz.suite/1" {
                        return Err(GateError::Protocol(format!(
                            "{}: unsupported suite schema `{s}` (expected `mukoz.suite/1`)",
                            suite_path.display()
                        )));
                    }
                }
                "id" => {
                    suite_id = Some(parse_toml_string(val).map_err(|e| {
                        GateError::Protocol(format!(
                            "{}:{}: invalid id string: {e}",
                            suite_path.display(),
                            line_idx + 1
                        ))
                    })?);
                }
                "contract" => {
                    let s = parse_toml_string(val).map_err(|e| {
                        GateError::Protocol(format!(
                            "{}:{}: invalid contract path: {e}",
                            suite_path.display(),
                            line_idx + 1
                        ))
                    })?;
                    contract = Some(crate::paths::resolve_relative_path(base_dir, &s));
                }
                "binding" => {
                    let s = parse_toml_string(val).map_err(|e| {
                        GateError::Protocol(format!(
                            "{}:{}: invalid binding path: {e}",
                            suite_path.display(),
                            line_idx + 1
                        ))
                    })?;
                    binding = Some(crate::paths::resolve_relative_path(base_dir, &s));
                }
                "executors" => {
                    executors = parse_toml_string_array(val).map_err(|e| {
                        GateError::Protocol(format!(
                            "{}:{}: invalid executors array: {e}",
                            suite_path.display(),
                            line_idx + 1
                        ))
                    })?;
                }
                _ => {}
            },
            "artifact" => match key {
                "path" => {
                    let s = parse_toml_string(val).map_err(|e| {
                        GateError::Protocol(format!(
                            "{}:{}: invalid artifact.path: {e}",
                            suite_path.display(),
                            line_idx + 1
                        ))
                    })?;
                    artifact_path = Some(crate::paths::resolve_relative_path(base_dir, &s));
                }
                "max_bytes" => {
                    max_bytes = Some(parse_toml_usize(val).map_err(|e| {
                        GateError::Protocol(format!(
                            "{}:{}: invalid artifact.max_bytes: {e}",
                            suite_path.display(),
                            line_idx + 1
                        ))
                    })?);
                }
                "sfi_profile" => {
                    sfi_profile = Some(parse_toml_string(val).map_err(|e| {
                        GateError::Protocol(format!(
                            "{}:{}: invalid artifact.sfi_profile: {e}",
                            suite_path.display(),
                            line_idx + 1
                        ))
                    })?);
                }
                "base" => {
                    let s = parse_toml_string(val).map_err(|e| {
                        GateError::Protocol(format!(
                            "{}:{}: invalid artifact.base: {e}",
                            suite_path.display(),
                            line_idx + 1
                        ))
                    })?;
                    base = Some(crate::paths::resolve_relative_path(base_dir, &s));
                }
                _ => {}
            },
            "artifact.slot" => match key {
                "offset" => {
                    slot_table_offset = Some(parse_toml_usize(val).map_err(|e| {
                        GateError::Protocol(format!(
                            "{}:{}: invalid artifact.slot.offset: {e}",
                            suite_path.display(),
                            line_idx + 1
                        ))
                    })?);
                }
                "len" => {
                    slot_table_len = Some(parse_toml_usize(val).map_err(|e| {
                        GateError::Protocol(format!(
                            "{}:{}: invalid artifact.slot.len: {e}",
                            suite_path.display(),
                            line_idx + 1
                        ))
                    })?);
                }
                _ => {}
            },
            _ => {}
        }
    }

    let slot = slot_table_offset.zip(slot_table_len);

    let (link_path, entry_symbol) = match binding.as_deref() {
        Some(bp) if bp.is_file() => parse_binding_link_and_entry(bp)?,
        _ => (None, None),
    };

    Ok(SuiteMetadata {
        suite_id,
        contract,
        binding,
        executors,
        artifact_path,
        max_bytes,
        sfi_profile,
        base,
        slot,
        link_path,
        entry_symbol,
    })
}

fn parse_binding_link_and_entry(
    binding_path: &Path,
) -> Result<(Option<PathBuf>, Option<String>), GateError> {
    let text = read_regular_text(binding_path).map_err(|e| {
        GateError::Io(format!(
            "failed to read binding file {}: {e}",
            binding_path.display()
        ))
    })?;

    let binding_dir = binding_path.parent().filter(|p| !p.as_os_str().is_empty());

    let mut link_path: Option<PathBuf> = None;
    let mut entry_kind: Option<String> = None;
    let mut entry_symbol: Option<String> = None;
    let assignments = toml_leaf_assignments(&text)
        .map_err(|e| GateError::Protocol(format!("{}: {e}", binding_path.display())))?;
    for (line_idx, assignment) in assignments.into_iter().enumerate() {
        if assignment.array_element.is_some() {
            continue;
        }
        let (key, parent) = assignment.path.split_last().expect("assignment key");
        let section = match parent {
            [] => "",
            [entry] if entry == "entry" => "entry",
            _ => continue,
        };
        let (key, val) = (key.as_str(), assignment.value);

        match section {
            "" if key == "link" => {
                let s = parse_toml_string(val).map_err(|e| {
                    GateError::Protocol(format!(
                        "{}:{}: invalid binding link path: {e}",
                        binding_path.display(),
                        line_idx + 1
                    ))
                })?;
                link_path = Some(normalize_lexical_path(&crate::paths::resolve_relative_path(
                    binding_dir,
                    &s,
                )));
            }
            "entry" if key == "kind" => {
                entry_kind = Some(parse_toml_string(val).map_err(|e| {
                    GateError::Protocol(format!(
                        "{}:{}: invalid entry.kind: {e}",
                        binding_path.display(),
                        line_idx + 1
                    ))
                })?);
            }
            "entry" if key == "symbol" => {
                entry_symbol = Some(parse_toml_string(val).map_err(|e| {
                    GateError::Protocol(format!(
                        "{}:{}: invalid entry.symbol: {e}",
                        binding_path.display(),
                        line_idx + 1
                    ))
                })?);
            }
            _ => {}
        }
    }

    let resolved_symbol = if entry_kind.as_deref() == Some("symbol") {
        entry_symbol
    } else {
        None
    };

    Ok((link_path, resolved_symbol))
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, String> {
    let s = raw.trim();
    let items = inline_items(s, '[', ']')
        .ok_or_else(|| format!("expected TOML array `[...]`, got `{s}`"))?;
    let mut out = Vec::new();
    for part in items {
        out.push(parse_toml_string(part)?);
    }
    Ok(out)
}

fn parse_toml_string(raw: &str) -> Result<String, String> {
    decode_toml_string(raw.trim()).map_err(str::to_owned)
}

fn parse_toml_usize(raw: &str) -> Result<usize, String> {
    let (cleaned, hex) = unsigned_token(raw);
    if hex {
        usize::from_str_radix(&cleaned, 16).map_err(|e| format!("invalid hex integer `{raw}`: {e}"))
    } else {
        cleaned
            .parse::<usize>()
            .map_err(|e| format!("invalid integer `{raw}`: {e}"))
    }
}

/// Fail-closed Verification Gate error taxonomy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    BinaryNotFound(String),
    DriverError {
        op: &'static str,
        code: String,
        message: String,
        exit_code: Option<i32>,
    },
    Timeout {
        op: &'static str,
        timeout_ms: u64,
    },
    Protocol(String),
    FailFastDisallowedForAdmission,
    NotQualified(String),
    AdmissionDenied {
        admission: Admission,
        report: Box<GateReport>,
    },
    DigestMismatch {
        field: &'static str,
        expected: String,
        actual: String,
        report: Box<GateReport>,
    },
    TargetMismatch {
        expected: String,
        actual: String,
        report: Box<GateReport>,
    },
    AttestationFailed(String),
    Io(String),
    Pal(PalError),
}

impl GateError {
    /// Extract the parsed [`GateReport`] when the check completed and produced a report
    /// (for example on `REJECT`, `HOLD`, digest mismatch, or target mismatch), so callers
    /// can always record full provenance in the Audit Journal.
    pub fn report(&self) -> Option<&GateReport> {
        match self {
            GateError::AdmissionDenied { report, .. }
            | GateError::DigestMismatch { report, .. }
            | GateError::TargetMismatch { report, .. } => Some(report),
            _ => None,
        }
    }

    /// Return a stable machine-readable error code for audit logging.
    pub fn error_code(&self) -> &str {
        match self {
            GateError::BinaryNotFound(_) => "MUKOZ_BINARY_NOT_FOUND",
            GateError::DriverError { code, .. } => code.as_str(),
            GateError::Timeout { .. } => "GATE_TIMEOUT",
            GateError::Protocol(_) => "GATE_PROTOCOL_ERROR",
            GateError::FailFastDisallowedForAdmission => "FAIL_FAST_DISALLOWED",
            GateError::NotQualified(_) => "ENGINE_NOT_QUALIFIED",
            GateError::AdmissionDenied { admission, .. } => admission.as_str(),
            GateError::DigestMismatch { .. } => "DIGEST_MISMATCH",
            GateError::TargetMismatch { .. } => "TARGET_MISMATCH",
            GateError::AttestationFailed(_) => "ATTESTATION_FAILED",
            GateError::Io(_) => "IO_ERROR",
            GateError::Pal(_) => "PAL_ERROR",
        }
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GateError::BinaryNotFound(msg) => write!(f, "mukoz binary not found: {msg}"),
            GateError::DriverError {
                op,
                code,
                message,
                exit_code,
            } => write!(
                f,
                "mukoz {op} failed ({code}, exit={exit_code:?}): {message}"
            ),
            GateError::Timeout { op, timeout_ms } => {
                write!(f, "mukoz {op} timed out after {timeout_ms} ms")
            }
            GateError::Protocol(msg) => write!(f, "mukoz protocol error: {msg}"),
            GateError::FailFastDisallowedForAdmission => write!(
                f,
                "--fail-fast checks cannot be used for admission; run full verification"
            ),
            GateError::NotQualified(msg) => write!(f, "host engine qualification failed: {msg}"),
            GateError::AdmissionDenied { admission, report } => write!(
                f,
                "verification denied admission: {admission} (run_id={}, reasons={:?})",
                report.run_id, report.reasons
            ),
            GateError::DigestMismatch {
                field,
                expected,
                actual,
                ..
            } => write!(
                f,
                "{field} digest mismatch: expected={expected}, actual={actual}"
            ),
            GateError::TargetMismatch {
                expected, actual, ..
            } => write!(f, "target mismatch: expected={expected}, actual={actual}"),
            GateError::AttestationFailed(msg) => write!(f, "attestation failed: {msg}"),
            GateError::Io(msg) => write!(f, "I/O error: {msg}"),
            GateError::Pal(e) => write!(f, "PAL error: {e}"),
        }
    }
}

impl std::error::Error for GateError {}

/// Transport-neutral driver interface implemented by [`CliMukozDriver`],
/// the optional `kervex-mukoz-api` companion crate (`InProcessMukozDriver`), and test mocks.
pub trait MukozDriver: Send + Sync {
    fn name(&self) -> &str;
    fn platform_probe(&self, store: &Path) -> Result<String, GateError>;
    fn platform_qualify(&self, isa: &str, store: &Path) -> Result<String, GateError>;
    fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError>;
    fn show(&self, id: &str, disasm: bool, store: &Path) -> Result<String, GateError>;
    fn shrink(
        &self,
        counterexample_id: &str,
        budget: Option<usize>,
        store: &Path,
    ) -> Result<String, GateError>;
    fn replay(
        &self,
        counterexample_id: &str,
        artifact: Option<&Path>,
        store: &Path,
    ) -> Result<String, GateError>;
    fn sfi_check(&self, artifact: &Path, profile: Option<&str>) -> Result<String, GateError>;

    fn optimize(
        &self,
        suite: &Path,
        seed_artifact: &Path,
        out_path: &Path,
        budget: Option<usize>,
        store: &Path,
    ) -> Result<String, GateError> {
        let _ = (suite, seed_artifact, out_path, budget, store);
        Err(GateError::DriverError {
            op: "optimize",
            code: "UNSUPPORTED_FEATURE".to_string(),
            message: format!("driver `{}` does not implement optimize", self.name()),
            exit_code: Some(2),
        })
    }

    /// `mukoz consistency <suite> --store <store> --gate`: whether the suite's contract
    /// contradicts itself at a planned case. A driver without it decides nothing.
    fn consistency(&self, suite: &Path, store: &Path) -> Result<Consistency, GateError> {
        let _ = (suite, store);
        Ok(Consistency::Undecided(format!(
            "UNSUPPORTED_FEATURE: driver `{}` does not implement consistency",
            self.name()
        )))
    }
}

/// Verdict of `mukoz consistency` on one suite (mukoz ADR-35). It only ever denies:
/// neither of the other verdicts says the contract is consistent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Consistency {
    Contradiction(Contradiction),
    NoContradictionFound,
    /// Nothing was certified; the reasons (`<REASON>: <message>`, `; `-joined).
    Undecided(String),
}

/// A certified `CONTRADICTION`: no result satisfies every `core` claim at the planned case
/// `case_id` with inputs `values`, and `checker` accepted the UNSAT proof of that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contradiction {
    pub case_id: String,
    /// `(input, value)` pairs; a value is mukoz's JSON for it, a string without quotes.
    pub values: Vec<(String, String)>,
    pub core: Vec<CoreClaim>,
    /// The proof checker's file name and result: `xiryu-kernel: VERIFIED (UNSAT)`.
    pub checker: String,
}

/// One claim of a contradiction's minimal core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreClaim {
    /// `<contract id>/<ensures id>` or `<contract id>/frame.<state>`.
    pub property: String,
    /// The claim reduced at the case, for display only.
    pub residual: String,
}

/// Parse a `mukoz consistency` `data` object of schema `mukoz.consistency/1`. A
/// `CONTRADICTION` is refused unless its proof checker's result is `VERIFIED (UNSAT)`.
fn parse_consistency(data: &json::JsonValue) -> Result<Consistency, GateError> {
    let schema = str_field(data, "schema")?;
    if schema != "mukoz.consistency/1" {
        return Err(GateError::Protocol(format!(
            "unsupported consistency schema `{schema}` (expected `mukoz.consistency/1`)"
        )));
    }
    match str_field(data, "verdict")?.as_str() {
        "NO_CONTRADICTION_FOUND" => Ok(Consistency::NoContradictionFound),
        "UNDECIDED" => {
            let reasons = field(data, "undecided", "an array", json::JsonValue::as_array)?
                .iter()
                .map(|u| Ok(format!("{}: {}", str_field(u, "reason")?, str_field(u, "message")?)))
                .collect::<Result<Vec<_>, GateError>>()?;
            Ok(Consistency::Undecided(reasons.join("; ")))
        }
        "CONTRADICTION" => {
            let conflict = object_field(data, "conflict")?;
            let checker = object_field(object_field(conflict, "certificate")?, "checker")?;
            let values = field(conflict, "values", "an object", json::JsonValue::as_object)?
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().map_or_else(|| v.to_json_string(), str::to_string)))
                .collect();
            let core = field(conflict, "core", "an array", json::JsonValue::as_array)?
                .iter()
                .map(|c| Ok(CoreClaim { property: str_field(c, "property")?, residual: str_field(c, "residual")? }))
                .collect::<Result<Vec<_>, GateError>>()?;
            let result = str_field(checker, "result")?;
            if result != "VERIFIED (UNSAT)" {
                return Err(GateError::Protocol(format!(
                    "consistency CONTRADICTION whose proof checker result is `{result}`, not `VERIFIED (UNSAT)`"
                )));
            }
            let program = str_field(checker, "program")?;
            let name = Path::new(&program).file_name().map_or(program.clone(), |n| n.to_string_lossy().into_owned());
            Ok(Consistency::Contradiction(Contradiction {
                case_id: str_field(conflict, "case_id")?,
                values,
                core,
                checker: format!("{name}: {result}"),
            }))
        }
        other => Err(GateError::Protocol(format!("unrecognized consistency verdict `{other}`"))),
    }
}

/// Fail-closed Verification Gate enforcing `mukoz` evidence, digest provenance,
/// target parity, and optional `ssh-keygen -Y` operator attestation.
pub struct VerificationGate {
    driver: Box<dyn MukozDriver>,
}

impl VerificationGate {
    pub fn new(driver: Box<dyn MukozDriver>) -> Self {
        Self { driver }
    }

    pub fn from_driver<D: MukozDriver + 'static>(driver: D) -> Self {
        Self {
            driver: Box::new(driver),
        }
    }

    pub fn with_cli(driver: CliMukozDriver) -> Self {
        Self::from_driver(driver)
    }

    pub fn driver(&self) -> &dyn MukozDriver {
        &*self.driver
    }

    /// Run `mukoz platform probe` followed by `mukoz platform qualify --isa <isa>`
    /// and fail closed unless `passed == true`.
    pub fn ensure_qualified(
        &self,
        isa: &str,
        store: &Path,
    ) -> Result<QualificationReport, GateError> {
        let probe_json = self.driver.platform_probe(store)?;
        let qualify_json = self.driver.platform_qualify(isa, store)?;

        let qval = json::parse_json(&qualify_json, json::GATE_DEPTH).map_err(|e| {
            GateError::Protocol(format!("platform_qualify returned invalid JSON: {e}"))
        })?;
        let passed = qval
            .get("passed")
            .and_then(json::JsonValue::as_bool)
            .unwrap_or(false);

        if !passed {
            return Err(GateError::NotQualified(format!(
                "mukoz platform qualify --isa {isa} did not pass"
            )));
        }

        Ok(QualificationReport {
            isa: isa.to_string(),
            passed,
            probe_json,
            qualify_json,
        })
    }

    /// Run a full, fail-closed admission check.
    ///
    /// Returns `Ok(GateReport)` **only** when:
    /// 1. `req.fail_fast == false` and `cases_skipped == 0`.
    /// 2. `mukoz` returns `ACCEPT_WITHIN_SCOPE`.
    /// 3. On-disk candidate artifact SHA-256 matches `scope.artifact.digest`.
    /// 4. Optional `expected_target` and `expected_{contract,binding,suite}_digest` match.
    /// 5. Optional `ssh-keygen -Y verify -n mukoz-attestation` attestation verifies.
    pub fn verify_candidate(&self, req: &GateRequest) -> Result<GateReport, GateError> {
        if req.fail_fast {
            return Err(GateError::FailFastDisallowedForAdmission);
        }

        let driver_req = req.to_driver_request();
        let output = self.driver.check(&driver_req)?;
        let mut report = parse_gate_report(&output)?;

        // Fail closed on any non-ACCEPT verdict (`REJECT` or `HOLD`).
        if report.admission != Admission::AcceptWithinScope {
            return Err(GateError::AdmissionDenied {
                admission: report.admission,
                report: Box::new(report),
            });
        }

        // Belt-and-suspenders guard against partial/skipped runs.
        if report.scope.cases_skipped > 0
            || report
                .limitations
                .iter()
                .any(|l| l.starts_with("fail_fast_skipped_"))
        {
            return Err(GateError::FailFastDisallowedForAdmission);
        }
        if let Some(limitation) = report.limitations.iter().find(|l| {
            *l == "regression_cases_excluded" || l.starts_with("regression_limit_reached_")
        }) {
            return Err(GateError::Protocol(format!(
                "incomplete regression coverage forbids admission: {limitation}"
            )));
        }

        // Verify on-disk candidate SHA-256 against `scope.artifact.digest` (single-artifact suite)
        // or `scope.modules[]` + composite `scope.artifact.digest` (`mukoz.link/1` multi-module suite).
        if report.scope.modules.is_empty() {
            if !req.modules.is_empty() {
                return Err(GateError::Protocol(
                    "missing linked module provenance".into(),
                ));
            }
            let disk_sha = open_artifact(req, &report.scope.artifact_path)?.digest()?;
            report.disk_artifact_sha256 = Some(disk_sha.clone());

            if !sha256_matches(&disk_sha, &report.scope.artifact_digest) {
                return Err(GateError::DigestMismatch {
                    field: "artifact",
                    expected: report.scope.artifact_digest.clone(),
                    actual: disk_sha,
                    report: Box::new(report),
                });
            }
        } else {
            // The composite `scope.artifact.digest` binds the whole module set; the linked
            // loader checks it against the bytes it maps (`LinkedAssembly::load_verified`).
            // Every explicitly overridden module must match its reported `scope.modules[]` digest.
            // Linked dispatch is bound to the binding's entry (`LinkedAssembly::load_verified`
            // refuses a report without one).
            report.scope.entry_symbol = parse_suite_metadata(&req.suite)?.entry_symbol;
            let mut identities = BTreeMap::new();
            let mut names = BTreeSet::new();
            for (mod_name, mod_path) in &req.modules {
                let artifact =
                    ArtifactFile::open(mod_path).map_err(|e| artifact_error(mod_path, e))?;
                if !names.insert(mod_name)
                    || identities
                        .insert(artifact.identity, mod_name.as_str())
                        .is_some()
                {
                    return Err(GateError::Protocol(
                        "ambiguous linked module override".into(),
                    ));
                }
                let mod_sha = artifact.digest()?;
                let expected = module_digest(&report.scope, mod_name)?;
                if !sha256_matches(&mod_sha, expected) {
                    return Err(GateError::DigestMismatch {
                        field: "module",
                        expected: expected.to_owned(),
                        actual: mod_sha,
                        report: Box::new(report),
                    });
                }
            }

            // An explicit artifact selects the entry. A reported path can instead
            // name a requested module override, which was already checked above.
            if req.artifact.is_some() || !report.scope.artifact_path.is_empty() {
                let artifact = open_artifact(req, &report.scope.artifact_path)?;
                let named = identities.get(&artifact.identity).copied();
                let expected = if let Some(name) = named.filter(|_| req.artifact.is_none()) {
                    module_digest(&report.scope, name)?.to_owned()
                } else {
                    let entry = report
                        .scope
                        .entry_symbol
                        .as_deref()
                        .and_then(|symbol| symbol.split_once('.'))
                        .map(|(name, _)| name)
                        .ok_or_else(|| {
                            GateError::Protocol("linked suite has no qualified entry symbol".into())
                        })?;
                    if named.is_some_and(|name| name != entry) {
                        return Err(GateError::Protocol(
                            "entry artifact aliases a different module override".into(),
                        ));
                    }
                    module_digest(&report.scope, entry)?.to_owned()
                };
                let disk_sha = artifact.digest()?;
                report.disk_artifact_sha256 = Some(disk_sha.clone());

                if !sha256_matches(&disk_sha, &expected) {
                    return Err(GateError::DigestMismatch {
                        field: "artifact",
                        expected,
                        actual: disk_sha,
                        report: Box::new(report),
                    });
                }
            } else if req.modules.is_empty() {
                return Err(GateError::Protocol(
                    "missing linked artifact and module overrides".into(),
                ));
            }
        }

        // Verify target if caller specified expected_target.
        if let Some(ref expected_target) = req.expected_target {
            if &report.scope.target != expected_target {
                return Err(GateError::TargetMismatch {
                    expected: expected_target.clone(),
                    actual: report.scope.target.clone(),
                    report: Box::new(report),
                });
            }
        }

        // Verify optional spec digests.
        if let Some(ref exp) = req.expected_contract_digest {
            if !sha256_matches(&report.scope.contract_digest, exp) {
                return Err(GateError::DigestMismatch {
                    field: "contract",
                    expected: exp.clone(),
                    actual: report.scope.contract_digest.clone(),
                    report: Box::new(report),
                });
            }
        }
        if let Some(ref exp) = req.expected_binding_digest {
            if !sha256_matches(&report.scope.binding_digest, exp) {
                return Err(GateError::DigestMismatch {
                    field: "binding",
                    expected: exp.clone(),
                    actual: report.scope.binding_digest.clone(),
                    report: Box::new(report),
                });
            }
        }
        if let Some(ref exp) = req.expected_suite_digest {
            if !sha256_matches(&report.scope.suite_digest, exp) {
                return Err(GateError::DigestMismatch {
                    field: "suite",
                    expected: exp.clone(),
                    actual: report.scope.suite_digest.clone(),
                    report: Box::new(report),
                });
            }
        }

        // Verify optional operator cryptographic attestation.
        if let Some(ref att_req) = req.attestation {
            let att_report = verify_attestation(att_req, (&report.scope).into())?;
            report.attestation = Some(att_report);
        }

        Ok(report)
    }

    /// Run a diagnostic check (permitting `fail_fast = true`) for iterative repair loops
    /// or CLI inspection. Does **not** authorize slot admission.
    pub fn diagnose_fast(&self, req: &GateRequest) -> Result<GateReport, GateError> {
        let driver_req = req.to_driver_request();
        let output = self.driver.check(&driver_req)?;
        parse_gate_report(&output)
    }

    /// Retrieve detailed counterexample context via `mukoz show [--disasm]` and optionally
    /// minimize it via `mukoz shrink [--budget]`.
    pub fn diagnose_counterexample(
        &self,
        id: &str,
        store: &Path,
        shrink_budget: Option<usize>,
        disasm: bool,
    ) -> Result<CounterexampleDiagnostic, GateError> {
        let show_json = self.driver.show(id, disasm, store)?;
        let shrink_json = match shrink_budget {
            Some(budget) => Some(self.driver.shrink(id, Some(budget), store)?),
            None => None,
        };
        Ok(CounterexampleDiagnostic {
            counterexample_id: id.to_string(),
            show_json,
            shrink_json,
        })
    }

    /// Re-run a stored counterexample against its original or a replacement artifact.
    pub fn replay_counterexample(
        &self,
        id: &str,
        artifact: Option<&Path>,
        store: &Path,
    ) -> Result<ReplayReport, GateError> {
        let raw_json = self.driver.replay(id, artifact, store)?;
        Ok(ReplayReport {
            counterexample_id: id.to_string(),
            raw_json,
        })
    }

    /// Run static AArch64 SFI instruction-subset checking on an artifact file.
    pub fn sfi_check(
        &self,
        artifact: &Path,
        profile: Option<&str>,
    ) -> Result<SfiReport, GateError> {
        let raw_json = self.driver.sfi_check(artifact, profile)?;
        let parsed = json::parse_json(&raw_json, json::GATE_DEPTH)
            .map_err(|e| GateError::Protocol(format!("sfi_check returned invalid JSON: {e}")))?;
        let allowed = parsed
            .get("allowed")
            .and_then(json::JsonValue::as_bool)
            .ok_or_else(|| GateError::Protocol("sfi_check JSON missing `allowed`".into()))?;
        let profile_name = parsed
            .get("profile")
            .and_then(json::JsonValue::as_str)
            .unwrap_or(profile.unwrap_or("aarch64-leaf-v1"))
            .to_string();
        let sha256 = parsed
            .get("sha256")
            .and_then(json::JsonValue::as_str)
            .unwrap_or_default()
            .to_string();
        Ok(SfiReport {
            allowed,
            profile: profile_name,
            sha256,
            raw_json,
        })
    }

    /// Run `mukoz optimize` deletion-only greedy minimization on an accepted seed artifact,
    /// writing the winning binary to `out_path` only when full verification accepts it.
    pub fn optimize_candidate(
        &self,
        suite: &Path,
        seed_artifact: &Path,
        out_path: &Path,
        budget: Option<usize>,
        store: &Path,
    ) -> Result<OptimizeReport, GateError> {
        let raw_json = self
            .driver
            .optimize(suite, seed_artifact, out_path, budget, store)?;
        let parsed = json::parse_json(&raw_json, json::GATE_DEPTH)
            .map_err(|e| GateError::Protocol(format!("optimize returned invalid JSON: {e}")))?;

        let seed_bytes = parsed.get("seed_bytes").and_then(json::JsonValue::as_u64);
        let best_bytes = parsed.get("best_bytes").and_then(json::JsonValue::as_u64);
        let best_digest = parsed
            .get("best_digest")
            .and_then(json::JsonValue::as_str)
            .map(str::to_string);
        let checks_used = parsed.get("checks_used").and_then(json::JsonValue::as_u64);
        let admission = parsed
            .get("admission")
            .and_then(json::JsonValue::as_str)
            .and_then(|s| s.parse::<Admission>().ok());
        let resolved_out = parsed
            .get("out")
            .and_then(json::JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| out_path.to_path_buf());

        Ok(OptimizeReport {
            seed_bytes,
            best_bytes,
            best_digest,
            checks_used,
            out_path: resolved_out,
            admission,
            raw_json,
        })
    }
}

/// Compare valid SHA-256 digests with or without the `sha256:` prefix.
pub fn sha256_matches(left: &str, right: &str) -> bool {
    let left = normalize_sha256_hex(left);
    left == normalize_sha256_hex(right) && is_valid_sha256_hex(left)
}

pub(crate) fn module_digest<'a>(scope: &'a ScopeInfo, name: &str) -> Result<&'a str, GateError> {
    let mut matches = scope.modules.iter().filter(|module| module.name == name);
    let first = matches.next().filter(|_| matches.next().is_none());
    first.map(|module| module.digest.as_str()).ok_or_else(|| {
        GateError::Protocol(format!("expected exactly one scope module named {name}"))
    })
}

/// Resolve the explicit candidate or the verifier-reported artifact path.
pub fn resolve_artifact_path(req: &GateRequest, scope_path: &str) -> Result<PathBuf, GateError> {
    Ok(open_artifact(req, scope_path)?.path)
}

struct ArtifactFile {
    file: File,
    path: PathBuf,
    identity: (u64, u64),
}

impl ArtifactFile {
    fn open(path: &Path) -> io::Result<Self> {
        let (file, meta) = open_regular_file(path)?;
        Ok(Self {
            file,
            path: path.to_owned(),
            identity: (meta.dev(), meta.ino()),
        })
    }

    fn digest(mut self) -> Result<String, GateError> {
        let mut bytes = Vec::new();
        self.file
            .read_to_end(&mut bytes)
            .map_err(|e| artifact_error(&self.path, e))?;
        Ok(sha256_hex(&bytes))
    }
}

#[cfg(target_os = "macos")]
pub(crate) const NONBLOCK: i32 = 0x4;
#[cfg(target_os = "linux")]
pub(crate) const NONBLOCK: i32 = 0x800;

pub(crate) fn regular_metadata(file: &File) -> io::Result<std::fs::Metadata> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected regular file",
        ));
    }
    Ok(meta)
}

pub(crate) fn open_regular_file(path: &Path) -> io::Result<(File, std::fs::Metadata)> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = File::options()
        .read(true)
        .custom_flags(NONBLOCK)
        .open(path)?;
    let meta = regular_metadata(&file)?;
    Ok((file, meta))
}

pub fn read_regular_file(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular_file(path)?.0.read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub fn read_regular_text(path: &Path) -> io::Result<String> {
    let mut text = String::new();
    open_regular_file(path)?.0.read_to_string(&mut text)?;
    Ok(text)
}

pub(crate) fn copy_regular_file(src: &Path, dst: &Path) -> io::Result<u64> {
    copy_regular_with(src, dst, io::copy::<File, File>)
}

/// Create `path` as a new private file; an entry already there, even a dangling link,
/// fails the open instead of being followed or written through.
fn create_new_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    File::options().write(true).create_new(true).mode(0o600).open(path)
}

/// Write `bytes` as a new file at `path` in a directory an agent can write to. Whatever
/// entry is there (a link or file the agent left) is unlinked, never followed or written
/// through; one planted again before the exclusive create, or one that cannot be
/// unlinked (a directory), fails the write.
pub(crate) fn write_new_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    io::Write::write_all(&mut create_new_file(path)?, bytes)
}

fn copy_regular_with(
    src: &Path, dst: &Path, copy: impl FnOnce(&mut File, &mut File) -> io::Result<u64>,
) -> io::Result<u64> {
    let (mut input, metadata) = open_regular_file(src)?;
    let mut output = create_new_file(dst)?;
    let result = copy(&mut input, &mut output).and_then(|copied| {
        output.set_permissions(metadata.permissions())?;
        Ok(copied)
    });
    if let Err(err) = result {
        drop(output);
        std::fs::remove_file(dst).map_err(|cleanup| io::Error::other(format!(
            "{err}; failed to remove partial copy {}: {cleanup}", dst.display()
        )))?;
        return Err(err);
    }
    result
}

fn artifact_error(path: &Path, err: io::Error) -> GateError {
    GateError::Io(format!(
        "failed to read verified artifact {}: {err}",
        path.display()
    ))
}

fn open_artifact(req: &GateRequest, scope_path: &str) -> Result<ArtifactFile, GateError> {
    if let Some(path) = &req.artifact {
        return ArtifactFile::open(path).map_err(|e| artifact_error(path, e));
    }
    if scope_path.is_empty() {
        return Err(GateError::Protocol("missing artifact path".into()));
    }
    let path = Path::new(scope_path);
    let candidates = std::iter::once(path.to_owned()).chain(
        req.suite
            .parent()
            .filter(|_| path.is_relative())
            .map(|dir| dir.join(path)),
    );
    let mut resolved: Option<ArtifactFile> = None;
    for candidate in candidates {
        match ArtifactFile::open(&candidate) {
            Ok(file)
                if resolved
                    .as_ref()
                    .is_some_and(|first| first.identity != file.identity) =>
            {
                return Err(GateError::Protocol(format!(
                    "ambiguous verifier artifact path `{scope_path}`"
                )));
            }
            Ok(file) => {
                resolved.get_or_insert(file);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(artifact_error(&candidate, err)),
        }
    }
    resolved.ok_or_else(|| artifact_error(path, io::ErrorKind::NotFound.into()))
}

/// Parse the admission verdict from a driver's check data object.
fn parse_check_admission(data: &json::JsonValue) -> Result<Admission, GateError> {
    let admission = data
        .get("assessment")
        .and_then(|assessment| assessment.get("admission"))
        .and_then(json::JsonValue::as_str)
        .ok_or_else(|| GateError::Protocol("check data missing `assessment.admission`".into()))?;
    admission
        .parse()
        .map_err(|_| GateError::Protocol(format!("unrecognized admission verdict `{admission}`")))
}

/// Parse admission from serialized in-process check data.
pub fn check_data_admission(data: &str) -> Result<Admission, GateError> {
    let data = json::parse_json(data, json::GATE_DEPTH).map_err(|err| GateError::Protocol(err.to_string()))?;
    parse_check_admission(&data)
}

fn require_envelope_version(envelope: &json::JsonValue) -> Result<(), GateError> {
    if envelope
        .get("api_version")
        .and_then(json::JsonValue::as_str)
        != Some("mukoz/1")
    {
        return Err(GateError::Protocol(
            "expected envelope api_version `mukoz/1`".into(),
        ));
    }
    Ok(())
}

/// Parse a `mukoz check` `data` object. Every field it reads is required with its type
/// (only a finding's `reason`, `detail`, `blame` and `return_to`, read on the finding,
/// under `detail` or, for `return_to`, in `detail.violations[]`, and a claim's
/// `counterexamples` are optional, as `mukoz` omits them): a missing or mistyped field refuses the report
/// rather than reading as a default that could pass admission. So is an ACCEPT whose
/// case counts `mukoz` never reports for one.
fn parse_gate_report(output: &DriverCheckOutput) -> Result<GateReport, GateError> {
    let data = json::parse_json(&output.data_json, json::GATE_DEPTH)
        .map_err(|e| GateError::Protocol(format!("failed to parse check data JSON: {e}")))?;
    let assessment = object_field(&data, "assessment")?;
    let admission = parse_check_admission(&data)?;
    let scope_val = object_field(assessment, "scope")?;
    let artifact = object_field(scope_val, "artifact")?;
    let modules = field(scope_val, "modules", "an array", json::JsonValue::as_array)?
        .iter()
        .map(|item| {
            Ok(ModuleScopeInfo {
                name: str_field(item, "name")?,
                base: str_field(item, "base")?,
                bytes: usize_field(item, "bytes")?,
                digest: str_field(item, "digest")?,
            })
        })
        .collect::<Result<_, GateError>>()?;
    let (io_bound, scalar_range) = parse_input_bounds(scope_val)?;
    let scope = ScopeInfo {
        contract_id: str_field(scope_val, "contract")?,
        binding_id: str_field(scope_val, "binding")?,
        contract_digest: str_field(scope_val, "contract_digest")?,
        binding_digest: str_field(scope_val, "binding_digest")?,
        suite_digest: str_field(scope_val, "suite_digest")?,
        evaluator: str_field(scope_val, "evaluator")?,
        target: str_field(scope_val, "target")?,
        artifact_path: str_field(artifact, "path")?,
        artifact_digest: str_field(artifact, "digest")?,
        artifact_bytes: usize_field(artifact, "bytes")?,
        modules,
        io_bound,
        scalar_range,
        entry_symbol: None,
        cases_planned: u64_field(scope_val, "cases_planned")?,
        cases_completed: u64_field(scope_val, "cases_completed")?,
        cases_failed: u64_field(scope_val, "cases_failed")?,
        cases_skipped: u64_field(scope_val, "cases_skipped")?,
    };
    // mukoz accepts only after running every planned case, at least one, with none failed.
    if admission == Admission::AcceptWithinScope
        && (scope.cases_failed != 0
            || scope.cases_completed == 0
            || scope.cases_completed != scope.cases_planned)
    {
        return Err(GateError::Protocol(format!(
            "accepted report has inconsistent case counts: {} planned, {} completed, {} failed",
            scope.cases_planned, scope.cases_completed, scope.cases_failed
        )));
    }

    let mut findings = Vec::new();
    let mut counterexample_ids = Vec::new();
    for item in field(&data, "findings", "an array", json::JsonValue::as_array)? {
        let cx_id = str_field(item, "counterexample_id")?;
        let detail = item.get("detail");
        let blame = detail
            .and_then(|d| d.get("blame"))
            .or_else(|| item.get("blame"))
            .and_then(json::JsonValue::as_str)
            .map(str::to_string);
        let return_to = detail
            .and_then(|d| d.get("return_to"))
            .and_then(json::JsonValue::as_str)
            .or_else(|| {
                detail
                    .and_then(|d| d.get("violations"))
                    .and_then(json::JsonValue::as_array)
                    .and_then(|vs| {
                        vs.iter()
                            .find_map(|v| v.get("return_to").and_then(json::JsonValue::as_str))
                    })
            })
            .or_else(|| item.get("return_to").and_then(json::JsonValue::as_str))
            .map(str::to_string);
        if !cx_id.is_empty() && !counterexample_ids.contains(&cx_id) {
            counterexample_ids.push(cx_id.clone());
        }
        findings.push(FindingSummary {
            counterexample_id: cx_id,
            property: str_field(item, "property")?,
            case_id: str_field(item, "case_id")?,
            reason: item
                .get("reason")
                .and_then(json::JsonValue::as_str)
                .map(str::to_string),
            blame,
            return_to,
        });
    }
    for claim in field(&data, "claims", "an array", json::JsonValue::as_array)? {
        if claim.get("counterexamples").is_none() {
            continue;
        }
        for cx_id in str_vec_field(claim, "counterexamples")? {
            if !cx_id.is_empty() && !counterexample_ids.contains(&cx_id) {
                counterexample_ids.push(cx_id);
            }
        }
    }

    Ok(GateReport {
        run_id: str_field(&data, "run_id")?,
        admission,
        release_authorized: field(assessment, "release_authorized", "a boolean", json::JsonValue::as_bool)?,
        scope,
        limitations: str_vec_field(assessment, "limitations")?,
        reasons: str_vec_field(assessment, "reasons")?,
        counterexample_ids,
        findings,
        disk_artifact_sha256: None,
        attestation: None,
        raw_data_json: output.data_json.clone(),
        raw_output: output.raw_stdout.clone(),
    })
}

/// `scope.input_summary` as the bounds dispatch keeps inputs inside: the smallest
/// `len_max` over its `bytes` operands ([`ScopeInfo::io_bound`]), and the range its
/// only operand, if that is a bit-vector, was exercised over ([`ScopeInfo::scalar_range`]).
fn parse_input_bounds(
    scope: &json::JsonValue,
) -> Result<(usize, Option<RangeInclusive<u64>>), GateError> {
    let operands = field(scope, "input_summary", "an object", json::JsonValue::as_object)?;
    let mut io_bound = None::<usize>;
    let mut scalar_range = None;
    for operand in operands.values() {
        match str_field(operand, "type")?.as_str() {
            "bytes" => {
                let len_max = usize_field(operand, "len_max")?;
                io_bound = Some(io_bound.map_or(len_max, |bound| bound.min(len_max)));
            }
            "bool" => {}
            ty if ty.starts_with("bv") => {
                scalar_range = Some(hex_field(operand, "min")?..=hex_field(operand, "max")?);
            }
            ty => {
                return Err(GateError::Protocol(format!(
                    "check data `input_summary` operand has unknown type `{ty}`"
                )))
            }
        }
    }
    // A scalar call supplies one argument; any other operand would be left unchecked.
    Ok((io_bound.unwrap_or(0), scalar_range.filter(|_| operands.len() == 1)))
}

/// The value of `obj[key]` as `ty`, or a protocol error naming the field.
fn field<'a, T>(
    obj: &'a json::JsonValue,
    key: &str,
    ty: &str,
    as_ty: impl FnOnce(&'a json::JsonValue) -> Option<T>,
) -> Result<T, GateError> {
    obj.get(key).and_then(as_ty).ok_or_else(|| {
        GateError::Protocol(format!("mukoz data `{key}` is missing or not {ty}"))
    })
}

fn object_field<'a>(obj: &'a json::JsonValue, key: &str) -> Result<&'a json::JsonValue, GateError> {
    field(obj, key, "an object", |v| v.as_object().map(|_| v))
}

fn str_field(obj: &json::JsonValue, key: &str) -> Result<String, GateError> {
    field(obj, key, "a string", json::JsonValue::as_str).map(str::to_string)
}

fn u64_field(obj: &json::JsonValue, key: &str) -> Result<u64, GateError> {
    field(obj, key, "an unsigned integer", json::JsonValue::as_u64)
}

fn usize_field(obj: &json::JsonValue, key: &str) -> Result<usize, GateError> {
    field(obj, key, "a size", |v| usize::try_from(v.as_u64()?).ok())
}

/// A `0x`-prefixed hexadecimal string, as `mukoz` reports bit-vector values.
fn hex_field(obj: &json::JsonValue, key: &str) -> Result<u64, GateError> {
    field(obj, key, "a 0x-prefixed hex string", |v| {
        u64::from_str_radix(v.as_str()?.strip_prefix("0x")?, 16).ok()
    })
}

fn str_vec_field(obj: &json::JsonValue, key: &str) -> Result<Vec<String>, GateError> {
    field(obj, key, "an array of strings", |v| {
        v.as_array()?
            .iter()
            .map(|item| item.as_str().map(str::to_string))
            .collect()
    })
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pal::proc::{proc_run, ProcSpec};
    use std::sync::atomic::{AtomicU64, Ordering};

    static GATE_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    pub(super) fn temp_dir(tag: &str) -> PathBuf {
        let seq = GATE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-gate-test-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    struct MockDriver {
        check_result: Result<DriverCheckOutput, GateError>,
        qualify_passed: bool,
    }

    impl MukozDriver for MockDriver {
        fn name(&self) -> &str {
            "mock"
        }

        fn platform_probe(&self, _store: &Path) -> Result<String, GateError> {
            Ok(r#"{"host_id":"mock-host"}"#.to_string())
        }

        fn platform_qualify(&self, isa: &str, _store: &Path) -> Result<String, GateError> {
            Ok(format!(
                r#"{{"isa":"{isa}","passed":{}}}"#,
                self.qualify_passed
            ))
        }

        fn check(&self, _req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
            self.check_result.clone()
        }

        fn show(&self, id: &str, _disasm: bool, _store: &Path) -> Result<String, GateError> {
            Ok(format!(r#"{{"id":"{id}","kind":"counterexample"}}"#))
        }

        fn shrink(
            &self,
            id: &str,
            _budget: Option<usize>,
            _store: &Path,
        ) -> Result<String, GateError> {
            Ok(format!(r#"{{"id":"{id}","shrunk":true}}"#))
        }

        fn replay(
            &self,
            id: &str,
            _artifact: Option<&Path>,
            _store: &Path,
        ) -> Result<String, GateError> {
            Ok(format!(r#"{{"id":"{id}","replayed":true}}"#))
        }

        fn sfi_check(&self, _artifact: &Path, profile: Option<&str>) -> Result<String, GateError> {
            Ok(format!(
                r#"{{"allowed":true,"profile":"{}","sha256":"{}"}}"#,
                profile.unwrap_or("aarch64-leaf-v1"),
                "0".repeat(64)
            ))
        }
    }

    fn sample_check_data_json(
        admission: &str,
        artifact_path: &Path,
        artifact_digest: &str,
        target: &str,
        cases_skipped: u64,
    ) -> String {
        format!(
            r#"{{
                "run_id": "run-test-1",
                "execution": "completed",
                "assessment": {{
                    "admission": "{admission}",
                    "reasons": [],
                    "release_authorized": false,
                    "scope": {{
                        "contract": "slot.copy_bounded",
                        "binding": "slot.copy_bounded@test",
                        "contract_digest": "{c}",
                        "binding_digest": "{b}",
                        "suite_digest": "{s}",
                        "evaluator": "mukoz-0.1.0",
                        "target": "{target}",
                        "artifact": {{
                            "path": "{path}",
                            "digest": "{artifact_digest}",
                            "bytes": 8
                        }},
                        "modules": [],
                        "input_summary": {{
                            "input.src": {{ "type": "bytes", "len_min": 0, "len_max": 64 }}
                        }},
                        "cases_planned": 100,
                        "cases_completed": 100,
                        "cases_failed": 0,
                        "cases_skipped": {cases_skipped}
                    }},
                    "limitations": ["enumerated_cases_not_exhaustive"]
                }},
                "claims": [],
                "findings": []
            }}"#,
            c = "a".repeat(64),
            b = "b".repeat(64),
            s = "c".repeat(64),
            path = artifact_path.display()
        )
    }

    #[test]
    fn test_gate_accept_digest_and_target_enforcement() {
        let dir = temp_dir("accept");
        let art = dir.join("cand.bin");
        std::fs::write(&art, b"abcdefgh").unwrap();
        let digest = sha256_hex(b"abcdefgh");

        let data = sample_check_data_json(
            "ACCEPT_WITHIN_SCOPE",
            &art,
            &digest,
            "aarch64/raw/apple-arm64/none",
            0,
        );
        let gate = VerificationGate::from_driver(MockDriver {
            check_result: Ok(DriverCheckOutput {
                exit_code: Some(0),
                raw_stdout: data.clone(),
                data_json: data,
            }),
            qualify_passed: true,
        });

        let qual = gate.ensure_qualified("aarch64", &dir).expect("qualify");
        assert!(qual.passed);

        let req = GateRequest::new(dir.join("suite.toml"), &dir)
            .artifact(&art)
            .expected_target("aarch64/raw/apple-arm64/none");
        let report = gate.verify_candidate(&req).expect("admitted");
        assert_eq!(report.admission, Admission::AcceptWithinScope);
        assert_eq!(
            report.disk_artifact_sha256.as_deref(),
            Some(digest.as_str())
        );
        assert!(!report.release_authorized);

        // Fail-fast is strictly forbidden on admission calls.
        let ff_err = gate
            .verify_candidate(&req.clone().fail_fast(true))
            .unwrap_err();
        assert_eq!(ff_err, GateError::FailFastDisallowedForAdmission);

        // Target mismatch fails closed.
        let target_err = gate
            .verify_candidate(&req.clone().expected_target("x86_64/raw/sysv-x86_64/none"))
            .unwrap_err();
        assert!(matches!(target_err, GateError::TargetMismatch { .. }));
        assert!(target_err.report().is_some());

        // Tampering the on-disk artifact fails closed with DigestMismatch!
        std::fs::write(&art, b"TAMPERED").unwrap();
        let digest_err = gate.verify_candidate(&req).unwrap_err();
        assert!(matches!(
            digest_err,
            GateError::DigestMismatch {
                field: "artifact",
                ..
            }
        ));
        assert!(digest_err.report().is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn input_summary_bounds_byte_lengths_and_lone_scalars() {
        let bounds = |summary: &str| {
            let scope = format!(r#"{{"input_summary":{summary}}}"#);
            parse_input_bounds(&json::parse_json(&scope, json::GATE_DEPTH).unwrap()).unwrap()
        };
        let bv = |name: &str, ty: &str, min: &str, max: &str| {
            format!(r#""{name}":{{"type":"{ty}","min":"{min}","max":"{max}"}}"#)
        };
        assert_eq!(bounds("{}"), (0, None));
        assert_eq!(bounds(&format!("{{{}}}", bv("input.n", "bv64", "0x0", "0xffff"))), (0, Some(0..=0xffff)));
        // `call_u64_1` supplies one argument: with a second operand, a register the check
        // exercised only inside that operand's range would hold an unchecked value.
        let two = format!("{{{},{}}}", bv("input.a", "bv64", "0x10", "0xffff"), bv("input.b", "bv8", "0x0", "0xff"));
        assert_eq!(bounds(&two), (0, None));
        // A bytes or bool operand is not a lone scalar; bytes bound lengths by the shortest.
        let n = bv("input.n", "bv64", "0x0", "0xff");
        assert_eq!(
            bounds(&format!(r#"{{{n},"input.src":{{"type":"bytes","len_max":64}},"before.dst":{{"type":"bytes","len_max":32}}}}"#)),
            (32, None)
        );
        assert_eq!(bounds(&format!(r#"{{{n},"input.f":{{"type":"bool","true":1,"false":1}}}}"#)), (0, None));
    }

    /// A copy of the JSON `data` with the field at `path` removed (`None`) or replaced.
    fn edit_json(data: &str, path: &[&str], value: Option<json::JsonValue>) -> String {
        let mut root = json::parse_json(data, json::GATE_DEPTH).unwrap();
        let (last, parents) = path.split_last().unwrap();
        let mut cur = &mut root;
        for key in parents {
            cur = match cur {
                json::JsonValue::Object(map) => map.get_mut(*key),
                json::JsonValue::Array(items) => items.get_mut(key.parse::<usize>().unwrap()),
                _ => None,
            }
            .unwrap_or_else(|| panic!("{key} is not in the fixture"));
        }
        let json::JsonValue::Object(map) = cur else { panic!("{last} is not in an object") };
        match value {
            Some(value) => map.insert(last.to_string(), value),
            None => map.remove(*last),
        }
        .unwrap_or_else(|| panic!("{path:?} is not in the fixture"));
        root.to_json_string()
    }

    /// Every field a report is read for must be present with its type: a report that
    /// omits one, or gives it another type, is refused instead of read as a default.
    #[test]
    fn malformed_reports_are_refused_not_defaulted() {
        let dir = temp_dir("malformed");
        let art = dir.join("cand.bin");
        std::fs::write(&art, b"abcdefgh").unwrap();
        let data = sample_check_data_json(
            "ACCEPT_WITHIN_SCOPE",
            &art,
            &sha256_hex(b"abcdefgh"),
            "aarch64/raw/apple-arm64/none",
            0,
        );
        let req = GateRequest::new(dir.join("suite.toml"), &dir).artifact(&art);
        let verify = |data: String| {
            VerificationGate::from_driver(MockDriver {
                check_result: Ok(DriverCheckOutput {
                    exit_code: Some(0),
                    raw_stdout: data.clone(),
                    data_json: data,
                }),
                qualify_passed: true,
            })
            .verify_candidate(&req)
        };
        verify(data.clone()).expect("the well-formed report is admitted");
        let text = |s: &str| Some(json::JsonValue::String(s.into()));
        // A REJECT naming a finding, for the finding's own required fields.
        let finding = json::obj([
            ("counterexample_id", json::JsonValue::String("cx-1".into())),
            ("property", json::JsonValue::String("ensures.copied".into())),
            ("case_id", json::JsonValue::String("case-1".into())),
        ]);
        let rejected = edit_json(
            &edit_json(&data, &["assessment", "admission"], text("REJECT")),
            &["findings"],
            Some(json::JsonValue::Array(vec![finding])),
        );
        assert!(matches!(verify(rejected.clone()), Err(GateError::AdmissionDenied { .. })));

        let scope = ["assessment", "scope"];
        let mut fields: Vec<Vec<&str>> = [
            vec!["run_id"],
            vec!["claims"],
            vec!["findings"],
            vec!["assessment", "release_authorized"],
            vec!["assessment", "limitations"],
            vec!["assessment", "reasons"],
        ]
        .into();
        for key in [
            "contract", "binding", "contract_digest", "binding_digest", "suite_digest",
            "evaluator", "target", "artifact", "modules", "input_summary", "cases_planned",
            "cases_completed", "cases_failed", "cases_skipped",
        ] {
            fields.push([&scope[..], &[key]].concat());
        }
        for key in ["path", "digest", "bytes"] {
            fields.push([&scope[..], &["artifact", key]].concat());
        }
        for key in ["type", "len_max"] {
            fields.push([&scope[..], &["input_summary", "input.src", key]].concat());
        }
        let mut malformed = Vec::new();
        let finding_fields = ["counterexample_id", "property", "case_id"].map(|key| vec!["findings", "0", key]);
        for (base, path) in fields.iter().map(|path| (&data, path)).chain(finding_fields.iter().map(|path| (&rejected, path))) {
            malformed.push((format!("{path:?} missing"), edit_json(base, path, None)));
            malformed.push((format!("{path:?} null"), edit_json(base, path, Some(json::JsonValue::Null))));
        }
        let number = |n: &str| Some(json::JsonValue::Number(n.into()));
        for (what, path, value) in [
            ("cases_skipped as a string", [&scope[..], &["cases_skipped"]].concat(), text("0")),
            ("a limitation that is not a string", vec!["assessment", "limitations"], Some(json::JsonValue::Array(vec![json::JsonValue::Number("1".into())]))),
            ("an unknown operand type", [&scope[..], &["input_summary", "input.src", "type"]].concat(), text("blob")),
            ("a module without a digest", [&scope[..], &["modules"]].concat(), Some(json::JsonValue::Array(vec![json::obj([("name", json::JsonValue::String("main".into())), ("base", json::JsonValue::String("0x0".into())), ("bytes", json::JsonValue::Number("8".into()))])]))),
            ("a bit-vector operand without a minimum", [&scope[..], &["input_summary"]].concat(), Some(json::obj([("input.n", json::obj([("type", json::JsonValue::String("bv64".into())), ("max", json::JsonValue::String("0xffff".into()))]))]))),
            ("a negative case count", [&scope[..], &["cases_skipped"]].concat(), number("-1")),
            // Real mukoz accepts only after running every planned case (at least one)
            // without a failure; an ACCEPT with other counts is inconsistent.
            ("an accepted run with a failed case", [&scope[..], &["cases_failed"]].concat(), number("1")),
            ("an accepted run that completed fewer cases than planned", [&scope[..], &["cases_completed"]].concat(), number("99")),
            ("an accepted run that completed more cases than planned", [&scope[..], &["cases_completed"]].concat(), number("101")),
            ("an accepted run that completed no case", [&scope[..], &["cases_completed"]].concat(), number("0")),
        ] {
            malformed.push((what.to_string(), edit_json(&data, &path, value)));
        }
        for (what, data) in malformed {
            assert!(
                matches!(verify(data), Err(GateError::Protocol(_))),
                "a report with {what} must be refused"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gate_reject_hold_and_unqualified_fail_closed() {
        let dir = temp_dir("deny");
        let art = dir.join("cand.bin");
        std::fs::write(&art, b"1234").unwrap();
        let digest = sha256_hex(b"1234");

        // HOLD must fail closed.
        let hold_data =
            sample_check_data_json("HOLD", &art, &digest, "aarch64/raw/apple-arm64/none", 0);
        let hold_gate = VerificationGate::from_driver(MockDriver {
            check_result: Ok(DriverCheckOutput {
                exit_code: Some(10),
                raw_stdout: hold_data.clone(),
                data_json: hold_data,
            }),
            qualify_passed: false,
        });

        assert!(matches!(
            hold_gate.ensure_qualified("aarch64", &dir),
            Err(GateError::NotQualified(_))
        ));

        let req = GateRequest::new(dir.join("suite.toml"), &dir).artifact(&art);
        let hold_err = hold_gate.verify_candidate(&req).unwrap_err();
        assert!(matches!(
            hold_err,
            GateError::AdmissionDenied {
                admission: Admission::Hold,
                ..
            }
        ));

        // REJECT must fail closed and expose counterexample IDs.
        let reject_data = format!(
            r#"{{
                "run_id": "run-rej",
                "assessment": {{
                    "admission": "REJECT",
                    "reasons": ["ensures.copied violated"],
                    "release_authorized": false,
                    "scope": {{
                        "contract": "slot.copy_bounded",
                        "binding": "slot.copy_bounded@test",
                        "contract_digest": "{c}",
                        "binding_digest": "{b}",
                        "suite_digest": "{s}",
                        "evaluator": "mukoz-0.1.0",
                        "target": "aarch64/raw/apple-arm64/none",
                        "artifact": {{ "path": "{p}", "digest": "{digest}", "bytes": 4 }},
                        "modules": [],
                        "input_summary": {{}},
                        "cases_planned": 1,
                        "cases_completed": 1,
                        "cases_failed": 1,
                        "cases_skipped": 0
                    }},
                    "limitations": []
                }},
                "claims": [{{ "property": "ensures.copied", "counterexamples": ["cx-abc123", "cx-def456"] }}],
                "findings": [{{ "counterexample_id": "cx-abc123", "property": "ensures.copied", "case_id": "case-0", "reason": "MISMATCH" }}]
            }}"#,
            c = "a".repeat(64),
            b = "b".repeat(64),
            s = "c".repeat(64),
            p = art.display()
        );
        let rej_gate = VerificationGate::from_driver(MockDriver {
            check_result: Ok(DriverCheckOutput {
                exit_code: Some(11),
                raw_stdout: reject_data.clone(),
                data_json: reject_data,
            }),
            qualify_passed: true,
        });
        let rej_err = rej_gate.verify_candidate(&req).unwrap_err();
        let report = rej_err.report().expect("report preserved on REJECT");
        assert_eq!(report.counterexample_ids, vec!["cx-abc123", "cx-def456"]);

        let diag = rej_gate
            .diagnose_counterexample("cx-abc123", &dir, Some(50), true)
            .expect("diagnose");
        assert!(diag.shrink_json.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_attestation_ssh_keygen_verify_and_tamper_detection() {
        let dir = temp_dir("attest");
        let key = dir.join("owner_ed25519");
        let gen = proc_run(
            &ProcSpec::new("ssh-keygen")
                .args([
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-f",
                    &key.to_string_lossy(),
                ])
                .env_allowlist(["PATH"]),
        )
        .expect("ssh-keygen generate");
        assert_eq!(gen.exit_code, Some(0));

        let pub_key = std::fs::read_to_string(dir.join("owner_ed25519.pub")).unwrap();
        let allowed_signers = dir.join("allowed_signers");
        std::fs::write(&allowed_signers, format!("owner@kervex {}", pub_key.trim())).unwrap();

        let art = dir.join("cand.bin");
        std::fs::write(&art, b"verified-bytes").unwrap();
        let digest = sha256_hex(b"verified-bytes");

        let envelope = format!(
            r#"{{"api_version":"mukoz/1","command":"check","ok":true,"data":{},"errors":[]}}"#,
            sample_check_data_json(
                "ACCEPT_WITHIN_SCOPE",
                &art,
                &digest,
                "aarch64/raw/apple-arm64/none",
                0
            )
        );
        let check_json = dir.join("check.json");
        std::fs::write(&check_json, &envelope).unwrap();

        let sign = proc_run(
            &ProcSpec::new("ssh-keygen")
                .args([
                    "-q",
                    "-Y",
                    "sign",
                    "-f",
                    &key.to_string_lossy(),
                    "-n",
                    "mukoz-attestation",
                    &check_json.to_string_lossy(),
                ])
                .env_allowlist(["PATH"]),
        )
        .expect("ssh-keygen sign");
        assert_eq!(sign.exit_code, Some(0));

        let sig_path = dir.join("check.json.sig");
        let att_req =
            AttestationRequirement::new(&sig_path, &allowed_signers, "owner@kervex", &check_json);

        // Valid signature + matching digest & target succeeds.
        let parsed = json::parse_json(&envelope, json::GATE_DEPTH).unwrap();
        let scope = parsed
            .get("data")
            .unwrap()
            .get("assessment")
            .unwrap()
            .get("scope")
            .unwrap();
        let expected = AttestationScope {
            artifact_digest: &digest,
            target: "aarch64/raw/apple-arm64/none",
            contract_digest: scope.get("contract_digest").unwrap().as_str().unwrap(),
            binding_digest: scope.get("binding_digest").unwrap().as_str().unwrap(),
            suite_digest: scope.get("suite_digest").unwrap().as_str().unwrap(),
        };
        let report = verify_attestation(&att_req, expected).expect("valid");
        assert_eq!(report.signer_identity, "owner@kervex");
        assert_eq!(report.signed_artifact_digest, digest);

        // Wrong expected digest fails closed.
        let wrong_digest = "f".repeat(64);
        assert!(matches!(
            verify_attestation(
                &att_req,
                AttestationScope {
                    artifact_digest: &wrong_digest,
                    ..expected
                }
            ),
            Err(GateError::AttestationFailed(_))
        ));

        // 1-byte tamper of check.json fails closed!
        let mut tampered = std::fs::read(&check_json).unwrap();
        tampered.push(b' ');
        std::fs::write(&check_json, &tampered).unwrap();
        assert!(matches!(
            verify_attestation(&att_req, expected),
            Err(GateError::AttestationFailed(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cli_driver_exit_codes_and_error_envelopes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("cli_mock");
        let art = dir.join("cand.bin");
        std::fs::write(&art, b"payload!").unwrap();
        let digest = sha256_hex(b"payload!");
        let suite = dir.join("suite.toml");
        std::fs::write(&suite, "").unwrap();

        // Mock mukoz script controlled by --artifact filename or subcommand.
        let mock_bin = dir.join("mock_mukoz.sh");
        let script = format!(
            r#"#!/bin/sh
if [ "$1" = "check" ]; then
  case "$*" in
    *sfi_err*)
      printf '{{"api_version":"mukoz/1","command":"check","ok":false,"data":null,"errors":[{{"code":"SFI_VIOLATION","message":"SFI_VIOLATION: writes x18"}}]}}\n'
      exit 2
      ;;
    *mismatch*)
      printf '{{"api_version":"mukoz/1","command":"check","ok":true,"data":{{"run_id":"r1","assessment":{{"admission":"ACCEPT_WITHIN_SCOPE","release_authorized":false,"scope":{{"contract":"c","binding":"b","contract_digest":"{c}","binding_digest":"{b}","suite_digest":"{s}","evaluator":"e","target":"t","artifact":{{"path":"{p}","digest":"{d}","bytes":8}},"modules":[],"input_summary":{{}},"cases_planned":1,"cases_completed":1,"cases_failed":0,"cases_skipped":0}},"limitations":[],"reasons":[]}},"claims":[],"findings":[]}},"errors":[]}}\n'
      exit 11
      ;;
    *)
      printf '{{"api_version":"mukoz/1","command":"check","ok":true,"data":{{"run_id":"r-ok","assessment":{{"admission":"ACCEPT_WITHIN_SCOPE","release_authorized":false,"scope":{{"contract":"c","binding":"b","contract_digest":"{c}","binding_digest":"{b}","suite_digest":"{s}","evaluator":"e","target":"aarch64/raw/apple-arm64/none","artifact":{{"path":"{p}","digest":"{d}","bytes":8}},"modules":[],"input_summary":{{}},"cases_planned":1,"cases_completed":1,"cases_failed":0,"cases_skipped":0}},"limitations":[],"reasons":[]}},"claims":[],"findings":[]}},"errors":[]}}\n'
      exit 0
      ;;
  esac
fi
exit 2
"#,
            c = "a".repeat(64),
            b = "b".repeat(64),
            s = "c".repeat(64),
            p = art.display(),
            d = digest
        );
        std::fs::write(&mock_bin, script).unwrap();
        let mut perms = std::fs::metadata(&mock_bin).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mock_bin, perms).unwrap();

        let gate = VerificationGate::with_cli(CliMukozDriver::with_binary(&mock_bin));

        // 1. Clean ACCEPT_WITHIN_SCOPE (exit 0)
        let ok_rep = gate
            .verify_candidate(
                &GateRequest::new(&suite, &dir)
                    .artifact(&art)
                    .expected_target("aarch64/raw/apple-arm64/none"),
            )
            .expect("cli accept");
        assert_eq!(ok_rep.run_id, "r-ok");

        // 2. Load error SFI_VIOLATION (exit 2)
        let sfi_art = dir.join("sfi_err.bin");
        std::fs::write(&sfi_art, b"bad").unwrap();
        let sfi_err = gate
            .verify_candidate(&GateRequest::new(&suite, &dir).artifact(&sfi_art))
            .unwrap_err();
        assert_eq!(sfi_err.error_code(), "SFI_VIOLATION");

        // 3. Exit code / JSON admission disagreement fails closed with Protocol error
        let mis_art = dir.join("mismatch.bin");
        std::fs::write(&mis_art, b"bad").unwrap();
        let mis_err = gate
            .verify_candidate(&GateRequest::new(&suite, &dir).artifact(&mis_art))
            .unwrap_err();
        assert!(matches!(mis_err, GateError::Protocol(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gate_optimize_candidate_parses_report() {
        struct OptMock;
        impl MukozDriver for OptMock {
            fn name(&self) -> &str {
                "opt-mock"
            }
            fn platform_probe(&self, _: &Path) -> Result<String, GateError> {
                Ok("{}".into())
            }
            fn platform_qualify(&self, _: &str, _: &Path) -> Result<String, GateError> {
                Ok(r#"{"passed":true}"#.into())
            }
            fn check(&self, _: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
                unreachable!()
            }
            fn show(&self, _: &str, _: bool, _: &Path) -> Result<String, GateError> {
                Ok("{}".into())
            }
            fn shrink(&self, _: &str, _: Option<usize>, _: &Path) -> Result<String, GateError> {
                Ok("{}".into())
            }
            fn replay(&self, _: &str, _: Option<&Path>, _: &Path) -> Result<String, GateError> {
                Ok("{}".into())
            }
            fn sfi_check(&self, _: &Path, _: Option<&str>) -> Result<String, GateError> {
                Ok("{}".into())
            }
            fn optimize(
                &self,
                _suite: &Path,
                _seed: &Path,
                out_path: &Path,
                _budget: Option<usize>,
                _store: &Path,
            ) -> Result<String, GateError> {
                Ok(format!(
                    r#"{{"seed_bytes":56,"best_bytes":52,"best_digest":"{d}","checks_used":14,"out":"{out}","admission":"ACCEPT_WITHIN_SCOPE"}}"#,
                    d = "a".repeat(64),
                    out = out_path.display()
                ))
            }
        }

        let gate = VerificationGate::from_driver(OptMock);
        let out_path = PathBuf::from("/tmp/kervex-opt-out.bin");
        let rep = gate
            .optimize_candidate(
                Path::new("suite.toml"),
                Path::new("seed.bin"),
                &out_path,
                Some(32),
                Path::new(".mukoz"),
            )
            .expect("optimize_candidate");
        assert_eq!(rep.seed_bytes, Some(56));
        assert_eq!(rep.best_bytes, Some(52));
        assert_eq!(rep.best_digest, Some("a".repeat(64)));
        assert_eq!(rep.checks_used, Some(14));
        assert_eq!(rep.out_path, out_path);
        assert_eq!(rep.admission, Some(Admission::AcceptWithinScope));
    }

    #[test]
    fn test_parse_suite_metadata_reference_slots() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

        // 1. slots/copy_bounded/suite.aarch64.toml
        let copy_suite = root.join("slots/copy_bounded/suite.aarch64.toml");
        let copy_meta = parse_suite_metadata(&copy_suite).expect("parse copy_bounded suite");
        assert_eq!(
            copy_meta.suite_id.as_deref(),
            Some("slot.copy_bounded.aarch64")
        );
        assert_eq!(
            copy_meta.contract,
            Some(root.join("slots/copy_bounded/contract.toml"))
        );
        assert_eq!(
            copy_meta.binding,
            Some(root.join("slots/copy_bounded/bindings/macos-aarch64/binding.toml"))
        );
        assert_eq!(
            copy_meta.artifact_path,
            Some(root.join("slots/copy_bounded/bindings/macos-aarch64/copy_bounded.bin"))
        );
        assert_eq!(copy_meta.max_bytes, Some(256));
        assert_eq!(copy_meta.sfi_profile.as_deref(), Some("aarch64-leaf-v1"));
        assert_eq!(copy_meta.base, None);
        assert_eq!(copy_meta.slot, None);

        // 2. slots/slot_surgery/suite.aarch64.toml (ADR-33 base + slot)
        let surgery_suite = root.join("slots/slot_surgery/suite.aarch64.toml");
        let surgery_meta = parse_suite_metadata(&surgery_suite).expect("parse slot_surgery suite");
        assert_eq!(
            surgery_meta.suite_id.as_deref(),
            Some("slot.xor_transform.aarch64")
        );
        assert_eq!(
            surgery_meta.contract,
            Some(root.join("slots/slot_surgery/contract.toml"))
        );
        assert_eq!(
            surgery_meta.binding,
            Some(root.join("slots/slot_surgery/bindings/macos-aarch64/binding.toml"))
        );
        assert_eq!(
            surgery_meta.artifact_path,
            Some(root.join("slots/slot_surgery/bindings/macos-aarch64/good_slot.bin"))
        );
        assert_eq!(surgery_meta.max_bytes, Some(256));
        assert_eq!(surgery_meta.sfi_profile.as_deref(), Some("aarch64-leaf-v1"));
        assert_eq!(
            surgery_meta.base,
            Some(root.join("slots/slot_surgery/bindings/macos-aarch64/base.bin"))
        );
        assert_eq!(surgery_meta.slot, Some((24, 4)));

        // 3. Hex offset/len and comments handling
        let dir = temp_dir("suite_meta_hex");
        let custom = dir.join("suite.toml");
        std::fs::write(
            &custom,
            r#"
schema = "mukoz.suite/1" # inline comment
id = "slot.custom"
contract = "contract.toml"
binding = 'bindings/binding.toml'

[artifact]
path = "cand.bin"
max_bytes = 0x100 # 256 bytes
sfi_profile = "aarch64-leaf-v1"
base = "base.bin"
slot = { offset = 0x40, len = 0x10 }
"#,
        )
        .unwrap();
        let meta = parse_suite_metadata(&custom).expect("parse custom hex suite");
        assert_eq!(meta.max_bytes, Some(0x100));
        assert_eq!(meta.slot, Some((0x40, 0x10)));
        assert_eq!(meta.binding, Some(dir.join("bindings/binding.toml")));
        assert_eq!(meta.base, Some(dir.join("base.bin")));
        assert!(meta.executors.is_empty());
        assert_eq!(copy_meta.executors, vec!["emulated"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parse_link_monitor_blame_and_return_to() {
        let data_json = format!(
            r#"{{
                "run_id": "run-link-1",
                "assessment": {{
                    "admission": "REJECT",
                    "reasons": ["link monitor violated"],
                    "release_authorized": false,
                    "scope": {{
                        "contract": "pipeline.double_inc",
                        "binding": "pipeline.double_inc@macos-aarch64",
                        "contract_digest": "{c}",
                        "binding_digest": "{b}",
                        "suite_digest": "{s}",
                        "evaluator": "mukoz-0.1.0",
                        "target": "aarch64/raw/apple-arm64/none",
                        "artifact": {{ "path": "main.bin", "digest": "{d}", "bytes": 40 }},
                        "modules": [],
                        "input_summary": {{}},
                        "cases_planned": 2,
                        "cases_completed": 2,
                        "cases_failed": 2,
                        "cases_skipped": 0
                    }},
                    "limitations": []
                }},
                "claims": [],
                "findings": [
                    {{
                        "counterexample_id": "cx-caller1",
                        "property": "link.transform.apply.requires",
                        "case_id": "case-0",
                        "reason": "CALLER_BROKE_CALLEE_REQUIRES",
                        "detail": {{
                            "blame": "caller",
                            "calls": 1,
                            "violations": [
                                {{ "kind": "requires", "return_to": "main+0x18" }}
                            ]
                        }}
                    }},
                    {{
                        "counterexample_id": "cx-callee1",
                        "property": "link.transform.apply.ensures",
                        "case_id": "case-1",
                        "reason": "CALLEE_BROKE_ITS_ENSURES",
                        "detail": {{
                            "blame": "callee",
                            "return_to": "main+0x18",
                            "violations": [{{ "kind": "ensures" }}]
                        }}
                    }}
                ]
            }}"#,
            c = "a".repeat(64),
            b = "b".repeat(64),
            s = "c".repeat(64),
            d = "d".repeat(64)
        );
        let output = DriverCheckOutput {
            exit_code: Some(11),
            raw_stdout: data_json.clone(),
            data_json,
        };
        let report = parse_gate_report(&output).expect("parse link monitor report");
        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.findings[0].blame.as_deref(), Some("caller"));
        assert_eq!(report.findings[0].return_to.as_deref(), Some("main+0x18"));
        assert_eq!(report.findings[1].blame.as_deref(), Some("callee"));
        assert_eq!(report.findings[1].return_to.as_deref(), Some("main+0x18"));
    }

    #[test]
    fn test_linked_multi_module_digest_verification_and_tamper_rejection() {
        let dir = temp_dir("linked_modules_digest");
        let main_bin = dir.join("main.bin");
        let xform_bin = dir.join("transform.bin");
        let tampered_bin = dir.join("tampered.bin");
        std::fs::write(&main_bin, b"\x01\x02\x03\x04").unwrap();
        std::fs::write(&xform_bin, b"\x05\x06\x07\x08").unwrap();
        std::fs::write(&tampered_bin, b"\xff\xff\xff\xff").unwrap();

        let main_sha = sha256_hex(b"\x01\x02\x03\x04");
        let xform_sha = sha256_hex(b"\x05\x06\x07\x08");
        let composite_sha = "7".repeat(64);

        let accept_json = format!(
            r#"{{
                "run_id": "run-linked-ok",
                "assessment": {{
                    "admission": "ACCEPT_WITHIN_SCOPE",
                    "reasons": [],
                    "release_authorized": false,
                    "scope": {{
                        "contract": "pipeline.double_inc",
                        "binding": "pipeline.double_inc@macos-aarch64",
                        "contract_digest": "{c}",
                        "binding_digest": "{b}",
                        "suite_digest": "{s}",
                        "evaluator": "mukoz-0.1.0",
                        "target": "aarch64/raw/apple-arm64/none",
                        "artifact": {{ "path": "{p}", "digest": "{comp}", "bytes": 4 }},
                        "modules": [
                            {{ "name": "main", "base": "0x8000100000", "bytes": 4, "digest": "{m}" }},
                            {{ "name": "transform", "base": "0x8000200000", "bytes": 4, "digest": "{x}" }}
                        ],
                        "input_summary": {{ "input.n": {{ "type": "bv64", "min": "0x0", "max": "0xffff" }} }},
                        "cases_planned": 10,
                        "cases_completed": 10,
                        "cases_failed": 0,
                        "cases_skipped": 0
                    }},
                    "limitations": []
                }},
                "claims": [],
                "findings": []
            }}"#,
            c = "a".repeat(64),
            b = "b".repeat(64),
            s = "c".repeat(64),
            p = main_bin.display(),
            comp = composite_sha,
            m = main_sha,
            x = xform_sha,
        );

        let make_gate = || {
            VerificationGate::from_driver(MockDriver {
                check_result: Ok(DriverCheckOutput {
                    exit_code: Some(0),
                    raw_stdout: accept_json.clone(),
                    data_json: accept_json.clone(),
                }),
                qualify_passed: true,
            })
        };

        // 1. Valid multi-module suite (composite artifact.digest + entry main.bin + matching --module override) -> ACCEPT
        let req_ok = GateRequest::new(dir.join("suite.toml"), &dir).module("transform", &xform_bin);
        std::fs::write(&req_ok.suite, "binding = 'binding.toml'\n").unwrap();
        std::fs::write(
            dir.join("binding.toml"),
            "[entry]\nkind = 'symbol'\nsymbol = 'main.run'\n",
        )
        .unwrap();
        let rep = make_gate()
            .verify_candidate(&req_ok)
            .expect("linked multi-module verification must succeed");
        assert_eq!(rep.scope.modules.len(), 2);
        assert_eq!(rep.scope.modules[0].name, "main");
        assert_eq!(rep.scope.modules[0].base, "0x8000100000");
        assert_eq!(rep.scope.modules[0].bytes, 4);
        assert_eq!(rep.scope.modules[0].digest, main_sha);
        assert_eq!(rep.scope.modules[1].name, "transform");
        assert_eq!(rep.scope.modules[1].digest, xform_sha);
        assert_eq!(rep.disk_artifact_sha256.as_deref(), Some(main_sha.as_str()));

        let gate_reporting = |path: &Path| {
            let data_json = accept_json.replace(
                &main_bin.to_string_lossy().to_string(),
                &path.to_string_lossy(),
            );
            VerificationGate::from_driver(MockDriver {
                check_result: Ok(DriverCheckOutput {
                    exit_code: Some(0),
                    raw_stdout: data_json.clone(),
                    data_json,
                }),
                qualify_passed: true,
            })
        };
        let cwd = std::env::current_dir().unwrap();
        let relative = PathBuf::from("../".repeat(cwd.components().count() - 1))
            .join(xform_bin.strip_prefix("/").unwrap());
        let relative_req = GateRequest::new(&req_ok.suite, &dir).module("transform", &relative);
        assert_eq!(
            gate_reporting(&xform_bin)
                .verify_candidate(&relative_req)
                .unwrap()
                .disk_artifact_sha256
                .as_deref(),
            Some(xform_sha.as_str())
        );
        assert_eq!(
            gate_reporting(Path::new("transform.bin"))
                .verify_candidate(&req_ok)
                .unwrap()
                .disk_artifact_sha256
                .as_deref(),
            Some(xform_sha.as_str())
        );
        assert!(
            gate_reporting(&xform_bin)
                .verify_candidate(&relative_req.clone().module("transform", &xform_bin))
                .is_err(),
            "ambiguous duplicate override identity"
        );
        let duplicate_name = dir.join("duplicate_transform.bin");
        std::fs::copy(&xform_bin, &duplicate_name).unwrap();
        assert!(
            matches!(
                gate_reporting(&xform_bin).verify_candidate(&req_ok.clone().module("transform", &duplicate_name)),
                Err(GateError::Protocol(detail)) if detail.contains("ambiguous linked module override")
            ),
            "one module name cannot select two distinct files with identical bytes"
        );
        let alias = dir.join("alias.bin");
        std::fs::hard_link(&xform_bin, &alias).unwrap();
        assert!(gate_reporting(&alias).verify_candidate(&req_ok).is_ok());
        assert!(matches!(
            gate_reporting(&alias).verify_candidate(&req_ok.clone().module("main", &alias)),
            Err(GateError::Protocol(detail)) if detail.contains("ambiguous linked module override")
        ));
        // Relative report paths may resolve in cwd or beside the suite, but
        // two different existing files are never interchangeable, even by SHA.
        std::fs::copy(cwd.join("Cargo.toml"), dir.join("Cargo.toml")).unwrap();
        assert!(matches!(
            gate_reporting(Path::new("Cargo.toml")).verify_candidate(&req_ok),
            Err(GateError::Protocol(detail)) if detail.contains("ambiguous verifier artifact path")
        ));

        assert!(
            make_gate()
                .verify_candidate(&req_ok.clone().artifact(&xform_bin))
                .is_err(),
            "linked entry cannot borrow another module's digest"
        );

        // 2. Tampered --module override -> fail closed with DigestMismatch { field: "module" }
        let req_bad_mod =
            GateRequest::new(dir.join("suite.toml"), &dir).module("transform", &tampered_bin);
        let err_mod = make_gate()
            .verify_candidate(&req_bad_mod)
            .expect_err("tampered module override must be rejected");
        assert!(
            matches!(
                err_mod,
                GateError::DigestMismatch {
                    field: "module",
                    ..
                }
            ),
            "expected DigestMismatch(module), got {err_mod:?}"
        );

        // 3. Tampered entry artifact (matches neither composite nor any module digest) -> DigestMismatch { field: "artifact" }
        let req_bad_art = GateRequest::new(dir.join("suite.toml"), &dir).artifact(&tampered_bin);
        let err_art = make_gate()
            .verify_candidate(&req_bad_art)
            .expect_err("tampered entry artifact must be rejected");
        assert!(
            matches!(
                err_art,
                GateError::DigestMismatch {
                    field: "artifact",
                    ..
                }
            ),
            "expected DigestMismatch(artifact), got {err_art:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parse_suite_metadata_binding_link_and_entry_symbol() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

        // 1. Linked multi-module suite (`slots/linked_pipeline/suite.aarch64.toml`)
        let linked_meta =
            parse_suite_metadata(&root.join("slots/linked_pipeline/suite.aarch64.toml"))
                .expect("parse linked_pipeline suite metadata");
        assert_eq!(
            linked_meta.link_path,
            Some(root.join("slots/linked_pipeline/link.aarch64.toml"))
        );
        assert_eq!(linked_meta.entry_symbol.as_deref(), Some("main.run"));

        // Also verify relative path input normalizes cleanly to `slots/linked_pipeline/link.aarch64.toml`
        let linked_rel =
            parse_suite_metadata(Path::new("slots/linked_pipeline/suite.aarch64.toml"))
                .expect("parse linked_pipeline suite via relative path");
        assert_eq!(
            linked_rel.link_path,
            Some(PathBuf::from("slots/linked_pipeline/link.aarch64.toml"))
        );
        assert_eq!(linked_rel.entry_symbol.as_deref(), Some("main.run"));

        // 2. Single-artifact suite (`slots/copy_bounded/suite.aarch64.toml`)
        let copy_meta = parse_suite_metadata(&root.join("slots/copy_bounded/suite.aarch64.toml"))
            .expect("parse copy_bounded suite metadata");
        assert_eq!(copy_meta.link_path, None);
        assert_eq!(copy_meta.entry_symbol, None);
    }

    #[test]
    fn suite_and_binding_inline_tables_read_like_table_sections() {
        let dir = temp_dir("inline-tables");
        std::fs::write(
            dir.join("binding.toml"),
            "link = \"link.toml\"\nentry = { kind = \"symbol\", symbol = \"main.run\" }\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("suite.toml"),
            "schema = \"mukoz.suite/1\"\nbinding = \"binding.toml\"\n\
             artifact = { path = \"a.bin\", max_bytes = 0x40, slot = { offset = 8, len = 4 } }\n",
        )
        .unwrap();
        let meta = parse_suite_metadata(&dir.join("suite.toml")).expect("inline tables parse");
        assert_eq!(meta.artifact_path, Some(dir.join("a.bin")));
        assert_eq!(meta.max_bytes, Some(0x40));
        assert_eq!(meta.slot, Some((8, 4)));
        assert_eq!(meta.link_path, Some(dir.join("link.toml")));
        assert_eq!(meta.entry_symbol.as_deref(), Some("main.run"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gate_json_nesting_is_bounded() {
        json::test_support::assert_scalar_depth_boundary(
            r#"{"assessment":{"admission":"REJECT"}}"#,
            json::GATE_DEPTH,
            |input| check_data_admission(input).is_ok(),
        );
        assert!(check_data_admission(&"[".repeat(1 << 20)).is_err());
    }
}

#[cfg(test)]
mod launch_copy_tests {
    use super::*;
    use super::tests::temp_dir;

    #[test]
    fn pal_uses_only_the_effective_child_path_and_attestation_keeps_its_pin() {
        use std::os::unix::fs::PermissionsExt;
        use crate::pal::proc::{PalChild, ProcSpec, proc_run};

        let Some(root) = std::env::var_os("KERVEX_TEST_EFFECTIVE_PATH") else {
            let dir = temp_dir("child-env-tools");
            let parent_path = std::env::join_paths([dir.join("earlier"), dir.join("parent")]).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "gate::launch_copy_tests::pal_uses_only_the_effective_child_path_and_attestation_keeps_its_pin"])
                .current_dir(&dir)
                .env("KERVEX_TEST_EFFECTIVE_PATH", &dir).env("PATH", parent_path)
                .output_guarded().unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert!(output.status.success(), "{}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
            return;
        };
        let dir = PathBuf::from(root);
        let parent = dir.join("parent");
        let child = dir.join("child");
        let earlier = dir.join("earlier");
        for path in [&parent, &child, &earlier] { std::fs::create_dir(path).unwrap(); }
        let script = |path: &Path, mark: &str, code: u8| {
            std::fs::write(path, format!("#!/bin/sh\nprintf '%s\\n' '{mark}'\nexit {code}\n")).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        };
        script(&parent.join("shared-tool"), "parent", 0);
        script(&child.join("shared-tool"), "child", 0);
        script(&child.join("child-only"), "child-only", 0);
        for (tool, marker) in [("shared-tool", "child"), ("child-only", "child-only")] {
            let spec = ProcSpec::new(tool).env("PATH", child.to_str().unwrap());
            let output = proc_run(&spec).unwrap();
            assert_eq!(output.exit_code, Some(0));
            assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), marker);
            let mut live = PalChild::spawn(&spec).unwrap();
            assert_eq!(live.read_line_timeout(2_000, 128).unwrap().as_deref(), Some(marker));
        }
        let no_path = ProcSpec::new("shared-tool").env_allowlist(std::iter::empty::<&str>());
        assert!(proc_run(&no_path).is_err());
        assert!(PalChild::spawn(&no_path).is_err());

        // The test process is in `dir`, whereas both spawned processes chdir to `child`.
        for bin in [dir.join("bin"), child.join("bin")] {
            std::fs::create_dir(bin).unwrap();
        }
        script(&dir.join("bin/shared-tool"), "caller-bin", 0);
        script(&child.join("bin/shared-tool"), "child-bin", 0);
        script(&child.join("bin/only-in-child-bin"), "child-only-bin", 0);
        script(&dir.join("from-cwd"), "caller-cwd", 0);
        script(&child.join("from-cwd"), "child-cwd", 0);
        for (tool, path, marker) in [
            ("shared-tool", "bin", "child-bin"),
            ("only-in-child-bin", "bin", "child-only-bin"),
            ("from-cwd", "", "child-cwd"),
            ("./from-cwd", "", "caller-cwd"),
        ] {
            let spec = ProcSpec::new(tool).working_dir("child").env("PATH", path);
            let output = proc_run(&spec).unwrap();
            assert_eq!(output.exit_code, Some(0));
            assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), marker);
            let mut live = PalChild::spawn(&spec).unwrap();
            assert_eq!(live.read_line_timeout(2_000, 128).unwrap().as_deref(), Some(marker));
        }

        let fixture = dir.join("payload");
        std::fs::write(&fixture, "").unwrap();
        script(&parent.join("ssh-keygen"), "admitted-keygen", 17);
        let mut att = AttestationRequirement::new(&fixture, &fixture, "identity", &fixture);
        att.admit_tool().unwrap();
        script(&earlier.join("ssh-keygen"), "late-decoy", 19);
        let error = verify_attestation(&att, AttestationScope {
            artifact_digest: "unused", contract_digest: "unused", binding_digest: "unused",
            suite_digest: "unused", target: "unused",
        }).unwrap_err().to_string();
        assert!(error.contains("admitted-keygen") && !error.contains("late-decoy"), "{error}");
    }

    #[test]
    fn private_copy_checks_creation_mode_and_removes_partial_output() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("private-copy");
        let src = dir.join("source");
        let dst = dir.join("dest");
        std::fs::write(&src, "private contents").unwrap();
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600)).unwrap();
        let error = copy_regular_with(&src, &dst, |input, output| {
            assert_eq!(output.metadata()?.permissions().mode() & 0o077, 0);
            io::copy(input, output)?;
            Err(io::Error::other("injected copy failure after bytes written"))
        }).unwrap_err();
        assert!(error.to_string().contains("injected copy failure"));
        assert!(!dst.exists());
        copy_regular_file(&src, &dst).unwrap();
        assert_eq!(std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
