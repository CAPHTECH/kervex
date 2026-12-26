//! Generation-bound Evolution Ledger (v4) contracts.
//!
//! Derived from `src/ledger.rs`.
//!
//! Key invariants:
//! - Schema version is `4` (`LEDGER_SCHEMA_VERSION = 4`); no legacy migration.
//! - Every staged snapshot is bound to a pending Twin Core `(generation, sha256)`.
//! - A committed generation staged outside the ledger receives `UNKNOWN_BASELINE`
//!   and inherits, as `NeedsRebase`, the entries of its nearest ancestor proven
//!   by `TwinCoreEngine::commit_parents()` (never a rolled-back/uncommitted candidate).
//! - An unreadable or incomplete journal fails admission closed when the unproven
//!   generation is active, while an unproven standby remains unadopted.
//! - `AbsorbedByUpstream` is terminal and never replayed or reclassified.
//! - Operator selection (`active`/`disabled`) survives pending commit and rollback.
//! - Non-regular files (directories, dangling/cyclic symlinks) are rejected; only
//!   verified `NotFound` represents an empty ledger.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use kervex_core_spec::{CoreSlotRecord, TwinCoreEngine};

use crate::boundary::{BoundaryGuard, FileEdit};

/// Current generation-bound ledger schema version.
pub const LEDGER_SCHEMA_VERSION: u32 = 4;

/// Backward-compatible v4 JSON wire key for baseline version (`[QE7]`).
pub const LEDGER_WIRE_BASE_VERSION: &str = "base_kervex_version";

/// Backward-compatible v4 JSON wire key for rebase target version (`[QE7]`).
pub const LEDGER_WIRE_TARGET_VERSION: &str = "target_kervex_version";

/// Backward-compatible v4 JSON wire key for Twin state directory binding (`[QE7]`).
pub const LEDGER_WIRE_TWIN_STATE_DIR: &str = "twin_state_dir";

/// Sentinel baseline assigned to a committed generation the ledger did not stage.
/// Never equals a Cargo version or source fingerprint, forcing `upgrade` first.
pub const UNKNOWN_BASELINE: &str = "unknown";

/// Lifecycle status of a single Core evolution entry in the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvolutionStatus {
    /// Actively stacked during core evolution and rebased on upgrade.
    Active,
    /// Upstream incorporated equivalent changes during an upgrade (terminal).
    AbsorbedByUpstream,
    /// Manually disabled by the operator; skipped during stacking/upgrade.
    Disabled,
    /// Not proved replayable on this baseline; an upgrade must validate it first.
    NeedsRebase,
}

impl EvolutionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            EvolutionStatus::Active => "active",
            EvolutionStatus::AbsorbedByUpstream => "absorbed_by_upstream",
            EvolutionStatus::Disabled => "disabled",
            EvolutionStatus::NeedsRebase => "needs_rebase",
        }
    }
}

impl fmt::Display for EvolutionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EvolutionStatus {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "active" => Ok(EvolutionStatus::Active),
            "absorbed_by_upstream" => Ok(EvolutionStatus::AbsorbedByUpstream),
            "disabled" => Ok(EvolutionStatus::Disabled),
            "needs_rebase" => Ok(EvolutionStatus::NeedsRebase),
            other => Err(LedgerError::Parse(format!(
                "unknown evolution status '{other}'"
            ))),
        }
    }
}

/// Audit record appended whenever an evolution is re-applied or rebased across upgrades.
///
/// See `[QE7]` regarding `target_kervex_version` field naming compatibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebaseRecord {
    pub rebased_at_unix_ms: u64,
    pub target_version: String,
    pub target_source_fingerprint: String,
    pub method: String,
    pub summary: String,
}

/// Persistent record of one verified Core evolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvolutionEntry {
    pub schema_version: u32,
    pub id: String,
    pub created_at_unix_ms: u64,
    pub status: EvolutionStatus,
    pub base_version: String,
    pub base_source_fingerprint: String,
    pub goal: String,
    pub summary: String,
    pub focus_files: Vec<String>,
    pub edits: Vec<FileEdit>,
    pub tests_passed: bool,
    pub clippy_passed: bool,
    pub resulting_core_sha256: String,
    pub twin_generation: u64,
    pub rebased_history: Vec<RebaseRecord>,
}

/// Input parameters to [`EvolutionLedgerPort::record_evolution`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEvolutionRecord {
    pub base_version: String,
    pub base_source_fingerprint: String,
    pub goal: String,
    pub summary: String,
    pub focus_files: Vec<String>,
    pub edits: Vec<FileEdit>,
    pub tests_passed: bool,
    pub clippy_passed: bool,
    pub resulting_core_sha256: String,
    pub twin_generation: u64,
    pub rebased_history: Vec<RebaseRecord>,
}

/// Generation-bound snapshot stored inside `ledger.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerSnapshot {
    pub generation: u64,
    pub sha256: String,
    pub base_version: String,
    pub base_source_fingerprint: String,
    pub entries: Vec<EvolutionEntry>,
}

/// Applied baseline and entry index projected from the active Twin generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvolutionLedger {
    pub schema_version: u32,
    pub base_version: String,
    pub base_source_fingerprint: String,
    pub next_seq: u64,
    pub entry_ids: Vec<String>,
}

impl Default for EvolutionLedger {
    fn default() -> Self {
        Self {
            schema_version: LEDGER_SCHEMA_VERSION,
            base_version: String::new(),
            base_source_fingerprint: String::new(),
            next_seq: 1,
            entry_ids: Vec::new(),
        }
    }
}

/// In-memory admission token captured before mutation to detect concurrent changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedLedgerState {
    pub file_digest: Option<String>,
    pub twin_dir: Option<PathBuf>,
    pub active: Option<CoreSlotRecord>,
    pub next_seq: u64,
    pub snapshots: Vec<LedgerSnapshot>,
    pub selection: BTreeMap<String, bool>,
}

/// Errors produced while reading, validating, or updating the Evolution Ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    Io(String),
    Parse(String),
    NotFound(String),
    InvalidEdit(String),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerError::Io(msg) => write!(f, "ledger I/O error: {msg}"),
            LedgerError::Parse(msg) => write!(f, "ledger parse error: {msg}"),
            LedgerError::NotFound(id) => write!(f, "evolution entry not found: {id}"),
            LedgerError::InvalidEdit(msg) => write!(f, "invalid evolution edit: {msg}"),
        }
    }
}

impl std::error::Error for LedgerError {}

/// Crash-safe, generation-bound Evolution Ledger storage contract.
///
/// See `[QE7]` (v4 JSON field naming) and `[QE8]` (lineage adoption semantics).
pub trait EvolutionLedgerPort: Send + Sync {
    fn root(&self) -> &Path;

    /// Validate that ledger persistence paths satisfy output/containment rules.
    fn validate_write_path(&self, seed_dir: Option<&Path>) -> Result<(), LedgerError>;

    /// Load the baseline view selected by Twin's committed active generation.
    fn load_ledger(&self) -> Result<EvolutionLedger, LedgerError>;

    /// Load all entries in deterministic order with effective operator status applied.
    fn list_entries(&self) -> Result<Vec<EvolutionEntry>, LedgerError>;

    /// Load and validate one entry by ID.
    fn load_entry(&self, id: &str) -> Result<EvolutionEntry, LedgerError>;

    /// Load all entries currently marked [`EvolutionStatus::Active`].
    fn active_entries(&self) -> Result<Vec<EvolutionEntry>, LedgerError>;

    /// Admit the ledger against `twin` (or `None` for read-only inspection of an
    /// unused ledger), adopting committed generations via `twin.commit_parents()`.
    fn admit(
        &self,
        twin: Option<&dyn TwinCoreEngine>,
        guard: &dyn BoundaryGuard,
    ) -> Result<AdmittedLedgerState, LedgerError>;

    /// Return `(all_entries, replay_entries)` for either evolve (`upgrade = false`)
    /// or upgrade (`upgrade = true`) mode.
    fn select_entries(
        &self,
        admitted: &AdmittedLedgerState,
        upgrade: bool,
    ) -> Result<(Vec<EvolutionEntry>, Vec<EvolutionEntry>), LedgerError>;

    /// Reject baseline changes (`version` or `fingerprint`) against a non-empty
    /// committed snapshot, directing callers to `upgrade`.
    fn validate_evolve_baseline(
        &self,
        admitted: &AdmittedLedgerState,
        version: &str,
        fingerprint: &str,
    ) -> Result<(), LedgerError>;

    /// Refuse mutation when this process is an un-ready boot of a newer generation
    /// targeting the same Twin state directory.
    fn check_before_ready(&self, admitted: &AdmittedLedgerState) -> Result<(), LedgerError>;

    /// Verify on-disk ledger digest, Twin binding, and active generation still match
    /// `admitted` before mutating state.
    fn require_current(
        &self,
        admitted: &AdmittedLedgerState,
        twin: Option<&dyn TwinCoreEngine>,
        guard: &dyn BoundaryGuard,
    ) -> Result<(), LedgerError>;

    /// Bind an unused ledger to the admitted Twin directory and persist the initial
    /// empty snapshot before staging a candidate binary.
    fn prepare_stage(
        &self,
        admitted: &mut AdmittedLedgerState,
        twin: &dyn TwinCoreEngine,
        guard: &dyn BoundaryGuard,
    ) -> Result<(), LedgerError>;

    /// Atomically persist a new generation-bound snapshot matching a staged pending
    /// Twin Core record (`pending_slot == Some(record.slot)` and uncommitted).
    #[allow(clippy::too_many_arguments)]
    fn stage_snapshot(
        &self,
        admitted: &mut AdmittedLedgerState,
        twin: &dyn TwinCoreEngine,
        record: &CoreSlotRecord,
        version: &str,
        fingerprint: &str,
        entries: Vec<EvolutionEntry>,
        new_entries: Vec<NewEvolutionRecord>,
        guard: &dyn BoundaryGuard,
    ) -> Result<Vec<EvolutionEntry>, LedgerError>;

    /// Update operator selection (`Active` or `Disabled` only) atomically.
    /// Must reject `AbsorbedByUpstream` and `NeedsRebase`.
    fn set_status(
        &self,
        id: &str,
        status: EvolutionStatus,
        guard: &dyn BoundaryGuard,
    ) -> Result<EvolutionEntry, LedgerError>;
}
