//! Slot Registry & Generation Table boundary contracts for `kervex-native`.
//!
//! Grounded in `src/slot.rs`.

use crate::journal::JournalError;
use crate::pal::{HostCtx, PalError, SlotEntryFn, TrapInfo};
use std::fmt;

/// Monotonic generation identifier within a Peripheral Slot (`0` = safe-mode baseline).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GenerationId(pub u64);

impl GenerationId {
    pub const BASELINE: Self = Self(0);

    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for GenerationId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for GenerationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "gen-{}", self.0)
    }
}

/// An input longer than the byte operands the code's verification exercised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputOverBound {
    pub len: usize,
    pub bound: usize,
}

impl fmt::Display for InputOverBound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "input of {} bytes exceeds the {} bytes its verification exercised",
            self.len, self.bound
        )
    }
}

/// Immutable metadata describing a staged slot generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotGenerationInfo {
    pub id: GenerationId,
    pub sha256: String,
    pub size_bytes: usize,
    pub description: String,
    /// `Some(n)` for `mukoz`-verified code exercising byte operands of at most `n` bytes
    /// and a null `HostCtx`; `None` for baselines or unverified staged code.
    pub io_bound: Option<usize>,
    pub is_baseline: bool,
}

/// Point-in-time atomic status snapshot for a registered Peripheral Slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotStatus {
    pub slot_id: String,
    pub active_generation: GenerationId,
    pub fallback_generation: GenerationId,
    pub active_sha256: String,
    pub generation_count: usize,
    /// `false` means no eligible generation exists; displayed `0/0` is metadata only,
    /// never permission to execute a faulted baseline.
    pub dispatchable: bool,
    /// `true` iff `fallback_generation` names an eligible strictly older target.
    pub fallback_available: bool,
}

/// Errors produced by slot registration, staging, activation, or manual rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotError {
    SlotAlreadyExists(String),
    SlotNotFound(String),
    GenerationNotFound {
        slot_id: String,
        generation: GenerationId,
    },
    EmptyCode,
    CapacityExceeded(String),
    NoFallbackAvailable(String),
    GenerationTrapped(GenerationId),
    NoEligibleGeneration(String),
    Pal(PalError),
    Journal(JournalError),
    /// Append may have written some/all of the record before failing to sync.
    JournalIntent(JournalError),
}

impl fmt::Display for SlotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SlotError::SlotAlreadyExists(id) => write!(f, "slot '{id}' is already registered"),
            SlotError::SlotNotFound(id) => write!(f, "slot '{id}' is not registered"),
            SlotError::GenerationNotFound {
                slot_id,
                generation,
            } => write!(f, "generation {generation} not found in slot '{slot_id}'"),
            SlotError::EmptyCode => write!(f, "cannot stage empty machine-code artifact"),
            SlotError::CapacityExceeded(id) => {
                write!(f, "slot '{id}' generation table capacity exceeded")
            }
            SlotError::NoFallbackAvailable(id) => {
                write!(f, "slot '{id}' has no fallback generation to roll back to")
            }
            SlotError::GenerationTrapped(id) => write!(f, "generation {id} previously trapped"),
            SlotError::NoEligibleGeneration(id) => {
                write!(f, "slot '{id}' has no eligible generation")
            }
            SlotError::Pal(err) => write!(f, "PAL error: {err}"),
            SlotError::Journal(err) => write!(f, "journal error: {err}"),
            SlotError::JournalIntent(err) => write!(
                f,
                "indeterminate journal intent (record may have been written): {err}"
            ),
        }
    }
}

impl std::error::Error for SlotError {}

impl From<PalError> for SlotError {
    fn from(err: PalError) -> Self {
        SlotError::Pal(err)
    }
}

impl From<JournalError> for SlotError {
    fn from(err: JournalError) -> Self {
        SlotError::Journal(err)
    }
}

/// Errors returned by [`SlotRegistryPort::dispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchError {
    SlotNotFound(String),
    NoEligibleGeneration(String),
    Pal(PalError),
    InputOverBound(InputOverBound),
    TrappedAndRolledBack {
        slot_id: String,
        trapped_generation: GenerationId,
        rolled_back_to: GenerationId,
        trap_info: TrapInfo,
        journal_error: Option<String>,
    },
    TrappedSuperseded {
        slot_id: String,
        trapped_generation: GenerationId,
        current_generation: Option<GenerationId>,
        trap_info: TrapInfo,
        journal_error: Option<String>,
    },
    TrappedNoFallback {
        slot_id: String,
        trapped_generation: GenerationId,
        trap_info: TrapInfo,
        journal_error: Option<String>,
    },
}

impl DispatchError {
    pub fn is_runtime_fault(&self) -> bool {
        matches!(
            self,
            Self::TrappedAndRolledBack { .. }
                | Self::TrappedSuperseded { .. }
                | Self::TrappedNoFallback { .. }
        )
    }
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DispatchError::SlotNotFound(id) => return write!(f, "slot '{id}' not found"),
            DispatchError::NoEligibleGeneration(id) => {
                return write!(f, "slot '{id}' has no eligible generation")
            }
            DispatchError::Pal(err) => return write!(f, "PAL dispatch error: {err}"),
            DispatchError::InputOverBound(err) => return write!(f, "dispatch refused: {err}"),
            DispatchError::TrappedAndRolledBack {
                slot_id,
                trapped_generation,
                rolled_back_to,
                trap_info,
                ..
            } => {
                write!(
                    f,
                    "slot '{slot_id}' {trapped_generation} trapped ({trap_info}) and rolled back to {rolled_back_to}"
                )?;
            }
            DispatchError::TrappedSuperseded {
                slot_id,
                trapped_generation,
                current_generation,
                trap_info,
                ..
            } => {
                write!(
                    f,
                    "slot '{slot_id}' {trapped_generation} trapped ({trap_info}); superseded by {current_generation:?}, no active switch"
                )?;
            }
            DispatchError::TrappedNoFallback {
                slot_id,
                trapped_generation,
                trap_info,
                ..
            } => {
                write!(
                    f,
                    "slot '{slot_id}' {trapped_generation} trapped ({trap_info}); no eligible fallback, execution disabled"
                )?;
            }
        }
        let warning = match self {
            Self::TrappedAndRolledBack { journal_error, .. }
            | Self::TrappedSuperseded { journal_error, .. }
            | Self::TrappedNoFallback { journal_error, .. } => journal_error,
            Self::SlotNotFound(_)
            | Self::NoEligibleGeneration(_)
            | Self::Pal(_)
            | Self::InputOverBound(_) => return Ok(()),
        };
        if let Some(warning) = warning {
            write!(f, " (journal warning: {warning})")?;
        }
        Ok(())
    }
}

impl std::error::Error for DispatchError {}

/// Peripheral Slot Registry & Generation Table Port (`[QN6]`, `[QN7]`).
///
/// # Invariants
/// - Generation IDs are strictly monotonic per slot starting from baseline `GenerationId(0)`.
/// - Staging empty code fails with `SlotError::EmptyCode`.
/// - Any faulted generation (including a custom baseline `gen-0`) is permanently marked bad
///   and `activate` MUST reject it with `SlotError::GenerationTrapped`.
/// - Rollback selects strictly older previously active nonfaulted ancestors. When no
///   eligible generation remains, `status.dispatchable == false`, `status.fallback_available == false`,
///   and `dispatch` fails closed with `DispatchError::NoEligibleGeneration`.
/// - Stale trap reports for a superseded generation return `TrappedSuperseded` without
///   overwriting the newer active generation.
/// - For verified generations (`io_bound = Some(bound)`), inputs with `input.len() > bound`
///   MUST fail with `DispatchError::InputOverBound`, output capacity is capped at `bound`,
///   and `HostCtx` passed to the guest is null (`[QN7]`).
pub trait SlotRegistryPort: Send + Sync {
    fn register_slot(&self, slot_id: &str) -> Result<SlotStatus, SlotError>;

    /// Register a slot with a custom baseline (`gen-0`).
    ///
    /// # Safety
    /// `baseline_fn` must conform to `SlotEntryFn` and the non-unwinding trap contract.
    unsafe fn register_slot_with_baseline(
        &self,
        slot_id: &str,
        baseline_fn: SlotEntryFn,
        baseline_description: &str,
    ) -> Result<SlotStatus, SlotError>;

    fn stage(
        &self,
        slot_id: &str,
        code: &[u8],
        description: &str,
        io_bound: Option<usize>,
    ) -> Result<SlotGenerationInfo, SlotError>;

    fn activate(&self, slot_id: &str, generation: GenerationId) -> Result<SlotStatus, SlotError>;

    fn stage_and_activate(
        &self,
        slot_id: &str,
        code: &[u8],
        description: &str,
        io_bound: Option<usize>,
    ) -> Result<SlotGenerationInfo, SlotError> {
        let gen = self.stage(slot_id, code, description, io_bound)?;
        self.activate(slot_id, gen.id)?;
        Ok(gen)
    }

    fn rollback(&self, slot_id: &str, reason: &str) -> Result<SlotStatus, SlotError>;

    /// Execute the active generation of `slot_id` under trap containment.
    ///
    /// # Safety
    /// Caller upholds the native ABI, memory, and non-unwinding callback contract.
    unsafe fn dispatch(
        &self,
        slot_id: &str,
        ctx: &mut HostCtx,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<i64, DispatchError>;

    fn rollback_on_external_trap(
        &self,
        slot_id: &str,
        trapped_generation: GenerationId,
        trap_info: TrapInfo,
    ) -> DispatchError;

    fn slot_status(&self, slot_id: &str) -> Result<SlotStatus, SlotError>;
    fn generation_info(
        &self,
        slot_id: &str,
        generation: GenerationId,
    ) -> Result<SlotGenerationInfo, SlotError>;
    fn active_generation_info(&self, slot_id: &str) -> Result<SlotGenerationInfo, SlotError>;
    fn list_slots(&self) -> Vec<SlotStatus>;
}
