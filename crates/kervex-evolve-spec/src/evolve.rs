//! Core Self-Evolution Loop contract definitions.
//!
//! Derived from `src/evolve.rs`.

use std::fmt;
use std::path::PathBuf;

use kervex_core_spec::{CoreSlot, CoreSlotRecord, PreflightPolicy, TwinCoreEngine, TwinError};

use crate::agent::{AgentBackend, AgentError};
use crate::boundary::{BoundaryGuard, CorePatch, PatchCodec};
use crate::build::{BuildTarget, WorkspaceBuilder};
use crate::ledger::{EvolutionLedgerPort, LedgerError};

/// Errors returned by [`CoreEvolutionEngine`], [`BoundaryGuard`], or [`PatchCodec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvolveError {
    InvalidConfig(String),
    ForbiddenPath {
        path: String,
        reason: String,
    },
    InvalidPatch(String),
    PatchApplyFailed {
        path: String,
        detail: String,
    },
    Agent(AgentError),
    Twin(TwinError),
    Ledger(LedgerError),
    Io(String),
    MaxIterationsExceeded {
        max_iterations: usize,
        last_feedback: String,
    },
}

impl fmt::Display for EvolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvolveError::InvalidConfig(msg) => write!(f, "invalid evolve config: {msg}"),
            EvolveError::ForbiddenPath { path, reason } => {
                write!(f, "immutable boundary violation for '{path}': {reason}")
            }
            EvolveError::InvalidPatch(msg) => write!(f, "invalid core patch: {msg}"),
            EvolveError::PatchApplyFailed { path, detail } => {
                write!(f, "failed to apply patch to '{path}': {detail}")
            }
            EvolveError::Agent(err) => write!(f, "agent backend error: {err}"),
            EvolveError::Twin(err) => write!(f, "twin supervisor error: {err}"),
            EvolveError::Ledger(err) => write!(f, "evolution ledger error: {err}"),
            EvolveError::Io(msg) => write!(f, "evolve I/O error: {msg}"),
            EvolveError::MaxIterationsExceeded {
                max_iterations,
                last_feedback,
            } => write!(
                f,
                "core evolution failed after {max_iterations} iteration(s): {last_feedback}"
            ),
        }
    }
}

impl std::error::Error for EvolveError {}

impl From<AgentError> for EvolveError {
    fn from(err: AgentError) -> Self {
        EvolveError::Agent(err)
    }
}

impl From<TwinError> for EvolveError {
    fn from(err: TwinError) -> Self {
        EvolveError::Twin(err)
    }
}

impl From<LedgerError> for EvolveError {
    fn from(err: LedgerError) -> Self {
        EvolveError::Ledger(err)
    }
}

/// Configuration for [`CoreEvolutionEngine::evolve_with_ready`].
#[derive(Debug, Clone)]
pub struct CoreEvolveConfig {
    pub source_dir: PathBuf,
    pub twin_state_dir: PathBuf,
    pub work_dir: PathBuf,
    pub ledger_dir: Option<PathBuf>,
    pub goal: String,
    pub focus_files: Vec<PathBuf>,
    pub max_iterations: usize,
    pub per_turn_timeout_ms: u64,
    pub cargo_timeout_ms: u64,
    pub skip_clippy: bool,
    pub run_tests: bool,
    pub build_release: bool,
    pub preflight: PreflightPolicy,
    pub developer_dir: Option<PathBuf>,
}

impl CoreEvolveConfig {
    /// Checks that require no backend, Twin state, or filesystem access.
    pub fn validate_arguments(&self) -> Result<(), EvolveError> {
        if self.goal.trim().is_empty() {
            return Err(EvolveError::InvalidConfig(
                "evolution goal must not be empty".to_string(),
            ));
        }
        if self.max_iterations == 0 {
            return Err(EvolveError::InvalidConfig(
                "max_iterations must be >= 1".to_string(),
            ));
        }
        if self.source_dir.as_os_str().is_empty() {
            return Err(EvolveError::InvalidConfig(
                "source path must not be empty".to_string(),
            ));
        }
        Ok(())
    }
}

/// Successful outcome after building, verifying, and staging a new Core binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreEvolveOutcome {
    pub staged_slot: CoreSlot,
    pub staged_record: CoreSlotRecord,
    pub iterations_used: usize,
    pub summary: String,
    pub scratch_dir: PathBuf,
    pub edited_files: Vec<PathBuf>,
    pub applied_patch: CorePatch,
    pub ledger_entry_id: Option<String>,
}

/// Isolated Core Self-Evolution orchestrator contract.
///
/// Invariants:
/// - Never mutates `cfg.source_dir`; all edits happen in a fresh scratch snapshot.
/// - Fails closed immediately on `EvolveError::ForbiddenPath` (never retries past it).
/// - Stacks prior `Active` ledger entries onto the scratch baseline using a separate
///   backup map so failed iteration retries restore the stacked baseline cleanly.
/// - Wraps every foreign call (agent turn and Cargo execution) in `ScratchGuard`
///   checks via [`BoundaryGuard::snapshot_scratch_manifest`] / `verify_scratch_unchanged`.
/// - Preserves `session_id` and passes sanitized failure feedback across turns.
/// - Stages the verified binary into Twin Core standby slot before recording the
///   pending snapshot in `ledger`.
///
/// See `[QE9]`.
pub trait CoreEvolutionEngine {
    #[allow(clippy::too_many_arguments)]
    fn evolve_with_ready(
        &self,
        backend: &dyn AgentBackend,
        twin: &mut dyn TwinCoreEngine,
        ledger: Option<&dyn EvolutionLedgerPort>,
        builder: &dyn WorkspaceBuilder,
        guard: &dyn BoundaryGuard,
        codec: &dyn PatchCodec,
        target: &BuildTarget,
        cfg: &CoreEvolveConfig,
        ready: &mut dyn FnMut(),
    ) -> Result<CoreEvolveOutcome, EvolveError>;
}
