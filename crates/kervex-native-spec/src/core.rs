//! Trusted Core orchestration boundary for `kervex-native`.
//!
//! Grounded in `src/core.rs`. Keeps zero-LLM promotion/dispatch independent of
//! `kervex-evolve-spec` when feature `rewrite` is disabled (`[QN13]`).

use crate::gate::{GateError, GateReport, GateRequest, VerificationGatePort};
use crate::hostcall::HostcallContextSnapshot;
use crate::journal::{JournalError, JournalRecord};
use crate::pal::{HostCtx, IsolatedCallConfig, IsolatedCallOutcome, PalTargetInfo, SlotEntryFn};
use crate::regression::RegressionError;
use crate::slot::{DispatchError, GenerationId, SlotError, SlotGenerationInfo, SlotStatus};
use std::fmt;
use std::path::Path;

/// Unified error type for Trusted Core orchestration operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    Journal(JournalError),
    Slot(SlotError),
    Dispatch(DispatchError),
    Gate(GateError),
    Regression(RegressionError),
    ToctouDigestMismatch { expected: String, actual: String },
    Io(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::Journal(err) => write!(f, "journal error: {err}"),
            CoreError::Slot(err) => write!(f, "slot error: {err}"),
            CoreError::Dispatch(err) => write!(f, "dispatch error: {err}"),
            CoreError::Gate(err) => write!(f, "verification gate error: {err}"),
            CoreError::Regression(err) => write!(f, "regression capture error: {err}"),
            CoreError::ToctouDigestMismatch { expected, actual } => write!(
                f,
                "TOCTOU artifact SHA-256 mismatch before W^X staging: expected={expected}, actual={actual}"
            ),
            CoreError::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for CoreError {}

impl From<JournalError> for CoreError {
    fn from(err: JournalError) -> Self {
        CoreError::Journal(err)
    }
}

impl From<SlotError> for CoreError {
    fn from(err: SlotError) -> Self {
        CoreError::Slot(err)
    }
}

impl From<DispatchError> for CoreError {
    fn from(err: DispatchError) -> Self {
        CoreError::Dispatch(err)
    }
}

impl From<GateError> for CoreError {
    fn from(err: GateError) -> Self {
        CoreError::Gate(err)
    }
}

impl From<RegressionError> for CoreError {
    fn from(err: RegressionError) -> Self {
        CoreError::Regression(err)
    }
}

/// Outcome of a successful fail-closed [`TrustedCorePort::verify_and_promote_slot`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotionResult {
    pub slot_id: String,
    pub generation: SlotGenerationInfo,
    pub status: SlotStatus,
    pub report: GateReport,
    pub verification_record: JournalRecord,
}

/// Minimal zero-LLM Trusted Core orchestration Port (`[QN7]`, `[QN13]`).
///
/// # Promotion Invariant (TOCTOU Guard)
/// `verify_and_promote_slot` MUST:
/// 1. Default `expected_target` to `self.target().mukoz_routine_target` when unset.
/// 2. Record a `VerificationRecorded` journal entry on EVERY outcome (accept or deny).
/// 3. Fail closed before touching `ExecutableMemoryPort` on any non-`ACCEPT_WITHIN_SCOPE`,
///    digest mismatch, target mismatch, or attestation failure.
/// 4. Re-read candidate bytes from disk and verify SHA-256 equals
///    `report.scope.artifact_digest` immediately before `W^X` staging.
pub trait TrustedCorePort: Send + Sync {
    fn target(&self) -> PalTargetInfo;

    fn verify_and_promote_slot(
        &self,
        slot_id: &str,
        gate: &dyn VerificationGatePort,
        req: &GateRequest,
    ) -> Result<PromotionResult, CoreError>;

    fn register_slot(&self, slot_id: &str) -> Result<SlotStatus, CoreError>;

    /// Register a slot with a custom baseline (`gen-0`).
    ///
    /// # Safety
    /// Caller upholds `SlotEntryFn` and non-unwinding trap contract.
    unsafe fn register_slot_with_baseline(
        &self,
        slot_id: &str,
        baseline_fn: SlotEntryFn,
        baseline_description: &str,
    ) -> Result<SlotStatus, CoreError>;

    fn stage_generation(
        &self,
        slot_id: &str,
        code: &[u8],
        description: &str,
    ) -> Result<SlotGenerationInfo, CoreError>;

    fn activate_generation(
        &self,
        slot_id: &str,
        generation: GenerationId,
    ) -> Result<SlotStatus, CoreError>;

    fn rollback_slot(&self, slot_id: &str, reason: &str) -> Result<SlotStatus, CoreError>;

    /// Execute the active generation in-process under trap containment.
    ///
    /// # Safety
    /// Caller upholds native ABI, memory, and non-unwinding callback contract.
    unsafe fn dispatch(
        &self,
        slot_id: &str,
        ctx: &mut HostCtx,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<i64, DispatchError>;

    fn dispatch_isolated(
        &self,
        slot_id: &str,
        input: &[u8],
        out_cap: usize,
        cfg: &IsolatedCallConfig,
    ) -> Result<IsolatedCallOutcome, CoreError>;

    /// Execute the active generation with a bounded hostcall context.
    ///
    /// # Safety
    /// Caller upholds native ABI, memory, and non-unwinding callback contract.
    unsafe fn dispatch_with_hostcalls(
        &self,
        slot_id: &str,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<(i64, HostcallContextSnapshot), CoreError>;

    /// Execute with hostcalls and capture triggering input on any runtime fault.
    ///
    /// # Safety
    /// Same image contract as `dispatch_with_hostcalls`.
    unsafe fn dispatch_with_regression_capture(
        &self,
        slot_id: &str,
        suite_path: &Path,
        var_name: &str,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<(i64, HostcallContextSnapshot), CoreError>;

    fn slot_status(&self, slot_id: &str) -> Result<SlotStatus, CoreError>;
    fn verified_input_bound(&self, slot_id: &str) -> Option<usize>;
}
