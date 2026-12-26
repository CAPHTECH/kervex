//! Fail-closed `mukoz` Verification Gate boundary contracts for `kervex-native`.
//!
//! Grounded in `src/gate/{mod,attest}.rs`, `crates/kervex-mukoz-api/src/lib.rs`,
//! and `docs/VERIFICATION.md`.

use crate::pal::PalError;
use std::fmt;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::str::FromStr;

pub const DEFAULT_ATTESTATION_NAMESPACE: &str = "mukoz-attestation";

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

/// Low-level request passed to [`MukozDriver::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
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

    pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }
}

/// Raw check output returned by a [`MukozDriver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverCheckOutput {
    pub exit_code: Option<i32>,
    pub data_json: String,
    pub raw_stdout: String,
}

/// Per-module provenance reported under `assessment.scope.modules` for `mukoz.link/1`.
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
    pub io_bound: usize,
    pub scalar_range: Option<RangeInclusive<u64>>,
    /// Optional `link.toml` SHA-256 digest reported by `mukoz` for linked TOCTOU hardening (`[QN5]`).
    pub link_digest: Option<String>,
    /// Entry symbol reported by `mukoz` or read from `binding.toml` (`[QN5]`).
    pub entry_symbol: Option<String>,
    pub cases_planned: u64,
    pub cases_completed: u64,
    pub cases_failed: u64,
    pub cases_skipped: u64,
}

/// Summary of an inline finding from `mukoz check` (including boundary monitor blame).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingSummary {
    pub counterexample_id: String,
    pub property: String,
    pub case_id: String,
    pub reason: Option<String>,
    pub blame: Option<String>,
    pub return_to: Option<String>,
}

/// Operator attestation verification inputs (`ssh-keygen -Y verify`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationRequirement {
    pub ssh_keygen: Option<PathBuf>,
    pub signature_path: PathBuf,
    pub allowed_signers_path: PathBuf,
    pub signer_identity: String,
    pub signed_check_json_path: PathBuf,
    pub namespace: String,
}

/// Verified operator attestation summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationReport {
    pub signer_identity: String,
    pub namespace: String,
    pub signed_artifact_digest: String,
    pub signed_target: String,
    pub verifier_stdout: String,
}

/// Provenance fields that must agree between signed and current check data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestationScope<'a> {
    pub artifact_digest: &'a str,
    pub target: &'a str,
    pub contract_digest: &'a str,
    pub binding_digest: &'a str,
    pub suite_digest: &'a str,
}

impl<'a> From<&'a ScopeInfo> for AttestationScope<'a> {
    fn from(scope: &'a ScopeInfo) -> Self {
        Self {
            artifact_digest: &scope.artifact_digest,
            target: &scope.target,
            contract_digest: &scope.contract_digest,
            binding_digest: &scope.binding_digest,
            suite_digest: &scope.suite_digest,
        }
    }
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

/// High-level verification request passed to [`VerificationGatePort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRequest {
    pub suite: PathBuf,
    pub artifact: Option<PathBuf>,
    pub store: PathBuf,
    pub policy: Option<PathBuf>,
    pub modules: Vec<(String, PathBuf)>,
    /// MUST be `false` for `verify_candidate`; allowed only for `diagnose_fast`.
    pub fail_fast: bool,
    pub timeout_ms: u64,
    pub expected_target: Option<String>,
    pub expected_contract_digest: Option<String>,
    pub expected_binding_digest: Option<String>,
    pub expected_suite_digest: Option<String>,
    /// Optional expected `link.toml` SHA-256 digest for linked verification TOCTOU hardening (`[QN5]`).
    pub expected_link_digest: Option<String>,
    /// Optional expected `[entry] symbol` for linked verification TOCTOU hardening (`[QN5]`).
    pub expected_entry_symbol: Option<String>,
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
            expected_link_digest: None,
            expected_entry_symbol: None,
            attestation: None,
        }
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

/// Read-only metadata extracted from a `mukoz.suite/1` TOML file and its binding.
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
    pub slot: Option<(usize, usize)>,
    pub link_path: Option<PathBuf>,
    pub entry_symbol: Option<String>,
}

/// One claim of a consistency contradiction's minimal core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreClaim {
    pub property: String,
    pub residual: String,
}

/// Certified `CONTRADICTION` from `mukoz consistency`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contradiction {
    pub case_id: String,
    pub values: Vec<(String, String)>,
    pub core: Vec<CoreClaim>,
    pub checker: String,
}

/// Verdict of `mukoz consistency` on one suite (ADR-35).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Consistency {
    Contradiction(Contradiction),
    NoContradictionFound,
    Undecided(String),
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
    pub fn report(&self) -> Option<&GateReport> {
        match self {
            GateError::AdmissionDenied { report, .. }
            | GateError::DigestMismatch { report, .. }
            | GateError::TargetMismatch { report, .. } => Some(report),
            _ => None,
        }
    }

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
            } => write!(f, "{field} digest mismatch: expected={expected}, actual={actual}"),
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

/// Transport-neutral driver interface compatible with `CliMukozDriver` and
/// `crates/kervex-mukoz-api`'s `InProcessMukozDriver` (`[QN4]`).
///
/// In-process drivers reject nonzero `timeout_ms` with
/// `GateError::DriverError { code: "UNSUPPORTED_FEATURE", .. }`.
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

    fn consistency(&self, suite: &Path, store: &Path) -> Result<Consistency, GateError> {
        let _ = (suite, store);
        Ok(Consistency::Undecided(format!(
            "UNSUPPORTED_FEATURE: driver `{}` does not implement consistency",
            self.name()
        )))
    }
}

/// Fail-closed Verification Gate Port (`[QN4]`, `[QN5]`).
///
/// # Admission Invariants
/// `verify_candidate` returns `Ok(GateReport)` ONLY when ALL hold:
/// 1. `req.fail_fast == false`.
/// 2. `report.admission == Admission::AcceptWithinScope`.
/// 3. `report.scope.cases_skipped == 0`, no `fail_fast_skipped_*`, no
///    `regression_cases_excluded`, and no `regression_limit_reached_*` limitation.
/// 4. On-disk candidate SHA-256 matches `scope.artifact.digest` (single-artifact) or
///    every overridden module matches `scope.modules[]` (linked suite).
/// 5. Any specified `expected_target` and `expected_{contract,binding,suite}_digest` match.
/// 6. Any specified `attestation` verifies via `ssh-keygen -Y verify`.
pub trait VerificationGatePort: Send + Sync {
    fn driver_name(&self) -> &str;
    fn ensure_qualified(&self, isa: &str, store: &Path) -> Result<QualificationReport, GateError>;
    fn verify_candidate(&self, req: &GateRequest) -> Result<GateReport, GateError>;
    fn diagnose_fast(&self, req: &GateRequest) -> Result<GateReport, GateError>;
    fn diagnose_counterexample(
        &self,
        id: &str,
        store: &Path,
        shrink_budget: Option<usize>,
        disasm: bool,
    ) -> Result<CounterexampleDiagnostic, GateError>;
    fn replay_counterexample(
        &self,
        id: &str,
        artifact: Option<&Path>,
        store: &Path,
    ) -> Result<ReplayReport, GateError>;
    fn sfi_check(&self, artifact: &Path, profile: Option<&str>) -> Result<SfiReport, GateError>;
    fn optimize_candidate(
        &self,
        suite: &Path,
        seed_artifact: &Path,
        out_path: &Path,
        budget: Option<usize>,
        store: &Path,
    ) -> Result<OptimizeReport, GateError>;
    fn verify_attestation(
        &self,
        req: &AttestationRequirement,
        expected: AttestationScope<'_>,
    ) -> Result<AttestationReport, GateError>;
    fn parse_suite_metadata(&self, suite_path: &Path) -> Result<SuiteMetadata, GateError>;
}
