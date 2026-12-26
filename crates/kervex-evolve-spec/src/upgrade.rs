//! Intent-based upstream upgrader and `UpgradeAssetHook` port definitions.
//!
//! Decouples `upgrade.rs` from `overlay.rs` via [`UpgradeAssetHook`], allowing
//! `kervex-native` to plug in slot overlay sync (`OverlayAssetHook`) while
//! non-slot consumers (such as Oritaku) use [`NoopUpgradeAssetHook`].

use std::fmt;
use std::path::{Path, PathBuf};

use kervex_core_spec::{CoreSlot, CoreSlotRecord, PreflightPolicy, TwinCoreEngine, TwinError};

use crate::agent::AgentBackend;
use crate::boundary::BoundaryGuard;
use crate::build::{BuildTarget, WorkspaceBuilder};
use crate::evolve::EvolveError;
use crate::ledger::{EvolutionLedgerPort, LedgerError};

/// Sync result comparing a user-layer asset/slot against its seed origin after an upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetSyncStatus {
    UpToDate,
    PendingUpdates(Vec<String>),
    MergedUpdates(Vec<String>),
    ContractChanged {
        seed_sha256: String,
        origin_sha256: String,
    },
    SeedMissing,
    NotFromSeed,
}

impl fmt::Display for AssetSyncStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AssetSyncStatus::UpToDate => f.write_str("up-to-date"),
            AssetSyncStatus::PendingUpdates(items) => {
                write!(f, "pending {} update(s)", items.len())
            }
            AssetSyncStatus::MergedUpdates(items) => {
                write!(f, "merged {} update(s)", items.len())
            }
            AssetSyncStatus::ContractChanged {
                seed_sha256,
                origin_sha256,
            } => write!(
                f,
                "contract changed (origin={}.., seed={}..); user asset preserved",
                &origin_sha256[..origin_sha256.len().min(12)],
                &seed_sha256[..seed_sha256.len().min(12)],
            ),
            AssetSyncStatus::SeedMissing => f.write_str("seed-missing (user asset preserved)"),
            AssetSyncStatus::NotFromSeed => f.write_str("user-native"),
        }
    }
}

/// Named asset sync outcome entry returned by [`UpgradeAssetHook::sync_assets`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetSyncEntry {
    pub name: String,
    pub status: AssetSyncStatus,
}

/// Port decoupling `CoreUpgradeEngine` from platform-specific slot overlays.
///
/// The native adapter (`OverlayAssetHook` in `kervex-native`) holds platform
/// details (such as `host_pal_id`) at construction so this trait stays
/// platform-agnostic.
///
/// See `[QE12]`.
pub trait UpgradeAssetHook: Send + Sync {
    /// Validate seed and user asset directories before any upgrade mutation.
    ///
    /// `[QE12]`: Write-root containment checks MUST also run when `dry_run == true`,
    /// while guaranteeing zero files or directories are created or modified.
    fn validate_targets(
        &self,
        seed_dir: Option<&Path>,
        user_dir: &Path,
        dry_run: bool,
    ) -> Result<(), String>;

    /// Inspect (when `apply == false`) or monotonically sync (when `apply == true`)
    /// user-layer assets against `seed_dir`.
    fn sync_assets(
        &self,
        seed_dir: Option<&Path>,
        user_dir: &Path,
        apply: bool,
    ) -> Result<Vec<AssetSyncEntry>, String>;
}

/// Default no-op [`UpgradeAssetHook`] for consumers without slot overlays (e.g. Oritaku).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopUpgradeAssetHook;

impl UpgradeAssetHook for NoopUpgradeAssetHook {
    fn validate_targets(
        &self,
        _seed_dir: Option<&Path>,
        _user_dir: &Path,
        _dry_run: bool,
    ) -> Result<(), String> {
        Ok(())
    }

    fn sync_assets(
        &self,
        _seed_dir: Option<&Path>,
        _user_dir: &Path,
        _apply: bool,
    ) -> Result<Vec<AssetSyncEntry>, String> {
        Ok(Vec::new())
    }
}

/// Upstream absorption classification for an existing evolution entry (`[QE10]`).
///
/// Resolved fail-closed rules:
/// - Empty `edits` returns `None`.
/// - Deletion hunks (`edit.replace.is_empty()`), insertion/expansion hunks where
///   `edit.find` is a substring of `edit.replace` and matches in the target file,
///   and mixed partial absorption (some edits absorbed, some not) are conservatively
///   classified as `Conflict` so explicit AI/operator rebase runs.
/// - `All` is returned only when every edit's `replace` is present and no
///   independent `find` remains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Absorption {
    None,
    All,
    Conflict,
}

/// Configuration for [`CoreUpgradeEngine::upgrade`].
#[derive(Debug, Clone)]
pub struct UpgradeConfig {
    pub twin_state_dir: PathBuf,
    pub ledger_dir: PathBuf,
    pub work_dir: PathBuf,
    pub new_bin: Option<PathBuf>,
    pub new_source_dir: Option<PathBuf>,
    pub seed_assets_dir: Option<PathBuf>,
    pub user_assets_dir: Option<PathBuf>,
    pub allow_ai_rebase: bool,
    pub dry_run: bool,
    pub skip_clippy: bool,
    pub run_tests: bool,
    pub build_release: bool,
    pub max_rebase_iterations: usize,
    pub per_turn_timeout_ms: u64,
    pub cargo_timeout_ms: u64,
    pub preflight: PreflightPolicy,
    pub developer_dir: Option<PathBuf>,
}

/// High-level execution path taken by [`CoreUpgradeEngine::upgrade`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeMode {
    FastPathBinary,
    RebasedSource,
    DryRunPreview,
}

impl fmt::Display for UpgradeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpgradeMode::FastPathBinary => f.write_str("fast-path-binary"),
            UpgradeMode::RebasedSource => f.write_str("rebased-source"),
            UpgradeMode::DryRunPreview => f.write_str("dry-run"),
        }
    }
}

/// Per-entry outcome during [`CoreUpgradeEngine::upgrade`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryUpgradeAction {
    CleanApplied,
    AbsorbedByUpstream,
    DeferredReplay,
    AiRebased { iterations: usize, summary: String },
    ConflictNeedsAi { detail: String },
}

impl fmt::Display for EntryUpgradeAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EntryUpgradeAction::CleanApplied => f.write_str("clean-applied"),
            EntryUpgradeAction::AbsorbedByUpstream => f.write_str("absorbed-by-upstream"),
            EntryUpgradeAction::DeferredReplay => {
                f.write_str("needs-rebase (not replayed on target baseline)")
            }
            EntryUpgradeAction::AiRebased {
                iterations,
                summary,
            } => write!(f, "ai-rebased ({iterations} iter): {summary}"),
            EntryUpgradeAction::ConflictNeedsAi { detail } => {
                write!(f, "conflict (needs AI rebase): {detail}")
            }
        }
    }
}

/// Summary for one ledger entry assessed during upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryUpgradeResult {
    pub id: String,
    pub goal: String,
    pub action: EntryUpgradeAction,
}

/// Outcome returned by [`CoreUpgradeEngine::upgrade`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeOutcome {
    pub mode: UpgradeMode,
    pub entries: Vec<EntryUpgradeResult>,
    pub asset_syncs: Vec<AssetSyncEntry>,
    pub staged_slot: Option<CoreSlot>,
    pub staged_record: Option<CoreSlotRecord>,
    pub new_version: String,
    pub scratch_dir: Option<PathBuf>,
}

/// Errors returned by [`CoreUpgradeEngine::upgrade`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeError {
    InvalidConfig(String),
    ConflictRequiresAi { entry_id: String, detail: String },
    BackendRequired(String),
    Evolve(EvolveError),
    Ledger(LedgerError),
    Twin(TwinError),
    Io(String),
    VerificationFailed(String),
}

impl fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpgradeError::InvalidConfig(msg) => write!(f, "invalid upgrade config: {msg}"),
            UpgradeError::ConflictRequiresAi { entry_id, detail } => write!(
                f,
                "evolution '{entry_id}' conflicts with new upstream (--no-ai prevents AI rebase): {detail}"
            ),
            UpgradeError::BackendRequired(msg) => write!(f, "AI backend required: {msg}"),
            UpgradeError::Evolve(err) => write!(f, "evolve error during upgrade: {err}"),
            UpgradeError::Ledger(err) => write!(f, "ledger error during upgrade: {err}"),
            UpgradeError::Twin(err) => write!(f, "twin supervisor error during upgrade: {err}"),
            UpgradeError::Io(msg) => write!(f, "upgrade I/O error: {msg}"),
            UpgradeError::VerificationFailed(msg) => {
                write!(f, "upgrade verification failed: {msg}")
            }
        }
    }
}

impl std::error::Error for UpgradeError {}

impl From<EvolveError> for UpgradeError {
    fn from(err: EvolveError) -> Self {
        UpgradeError::Evolve(err)
    }
}

impl From<LedgerError> for UpgradeError {
    fn from(err: LedgerError) -> Self {
        UpgradeError::Ledger(err)
    }
}

impl From<TwinError> for UpgradeError {
    fn from(err: TwinError) -> Self {
        UpgradeError::Twin(err)
    }
}

/// Intent-based upstream upgrade and Evolution Ledger rebase contract.
///
/// Invariants:
/// - `--new-source` (`cfg.new_source_dir`) is required in every upgrade mode.
/// - Fast path (zero selected evolutions) stages `cfg.new_bin` directly without
///   recompilation or AI calls.
/// - Unselected non-absorbed entries transition to `NeedsRebase` on the new baseline.
/// - `AbsorbedByUpstream` entries are never replayed or reclassified.
/// - `dry_run = true` must never stage a Twin slot, mutate the ledger, or write user assets.
/// - On rebase path, binary staging into Twin Core happens BEFORE recording the
///   pending ledger snapshot.
///
/// See `[QE9]`, `[QE10]`, and `[QE12]`.
pub trait CoreUpgradeEngine {
    /// Classify whether `entry` is already absorbed in `scratch_dir` (`[QE10]`).
    fn classify_absorption(
        &self,
        scratch_dir: &Path,
        entry: &crate::ledger::EvolutionEntry,
        guard: &dyn BoundaryGuard,
    ) -> Absorption;

    /// Run an upstream upgrade with readiness callback (`ready(is_fast_path)`).
    #[allow(clippy::too_many_arguments)]
    fn upgrade_with_ready(
        &self,
        backend: Option<&dyn AgentBackend>,
        twin: Option<&mut dyn TwinCoreEngine>,
        ledger: &dyn EvolutionLedgerPort,
        builder: &dyn WorkspaceBuilder,
        guard: &dyn BoundaryGuard,
        assets: &dyn UpgradeAssetHook,
        target: &BuildTarget,
        cfg: &UpgradeConfig,
        ready: &mut dyn FnMut(bool) -> Result<(), UpgradeError>,
    ) -> Result<UpgradeOutcome, UpgradeError>;
}
