//! Two-layer Periphery Overlay (Read-Only Seed + Writable User CoW) boundary.
//!
//! Grounded in `src/overlay.rs`. Coordinates with `kervex-evolve-spec::UpgradeAssetHook`
//! (when feature `rewrite` is enabled) so `upgrade` never depends directly on `overlay`
//! (`[QN9]`, `[QN10]`).

use std::fmt;
use std::path::{Path, PathBuf};

pub const ORIGIN_FILENAME: &str = ".kervex-origin.json";
pub const ORIGIN_SCHEMA_VERSION: u32 = 1;

/// Provenance layer of a discovered Peripheral Slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotOrigin {
    /// Read-only slot from the distributed Seed `slots/` directory.
    Seed,
    /// User-created or imported slot living exclusively in `<home>/slots/`.
    User,
    /// Seed slot materialized Copy-on-Write into `<home>/slots/` and shadowing Seed.
    UserOverride,
}

impl fmt::Display for SlotOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SlotOrigin::Seed => f.write_str("seed"),
            SlotOrigin::User => f.write_str("user"),
            SlotOrigin::UserOverride => f.write_str("user-override"),
        }
    }
}

/// Origin provenance recorded inside `<user_slot>/.kervex-origin.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotOriginMetadata {
    pub schema_version: u32,
    pub seed_dir_name: String,
    pub seed_kervex_version: String,
    pub seed_contract_sha256: String,
    pub seed_suite_sha256: String,
    pub materialized_at_unix_ms: u64,
}

/// Sync result comparing a User Layer slot against its Seed origin after an upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotSyncStatus {
    UpToDate,
    PendingRegressions(Vec<String>),
    MergedRegressions(Vec<String>),
    ContractChanged {
        seed_sha256: String,
        origin_sha256: String,
    },
    SeedMissing,
    NotFromSeed,
}

impl fmt::Display for SlotSyncStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SlotSyncStatus::UpToDate => f.write_str("up-to-date"),
            SlotSyncStatus::PendingRegressions(items) => {
                write!(f, "pending {} regression(s)", items.len())
            }
            SlotSyncStatus::MergedRegressions(items) => {
                write!(f, "merged {} regression(s)", items.len())
            }
            SlotSyncStatus::ContractChanged {
                seed_sha256,
                origin_sha256,
            } => write!(
                f,
                "contract changed (origin={}.., seed={}..); user slot preserved",
                &origin_sha256[..origin_sha256.len().min(12)],
                &seed_sha256[..seed_sha256.len().min(12)],
            ),
            SlotSyncStatus::SeedMissing => f.write_str("seed-missing (user slot preserved)"),
            SlotSyncStatus::NotFromSeed => f.write_str("user-native"),
        }
    }
}

/// Errors produced by Overlay validation, CoW materialization, or monotonic sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayError {
    LayerOverlap(String),
    SymlinkRefused(String),
    InvalidOrigin(String),
    Io(String),
}

impl fmt::Display for OverlayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OverlayError::LayerOverlap(msg) => write!(f, "overlay layer overlap: {msg}"),
            OverlayError::SymlinkRefused(msg) => write!(f, "overlay refused symlink: {msg}"),
            OverlayError::InvalidOrigin(msg) => write!(f, "invalid slot origin metadata: {msg}"),
            OverlayError::Io(msg) => write!(f, "overlay I/O error: {msg}"),
        }
    }
}

impl std::error::Error for OverlayError {}

/// Seed vs User/UserOverride Copy-on-Write Overlay Port (`[QN9]`, `[QN10]`).
///
/// # Invariants
/// - `seed_slots_dir` and `user_slots_dir` MUST be physically disjoint (reject overlap
///   and distribution write roots).
/// - `materialize_slot_cow` MUST refuse symlinks, write `.kervex-origin.json` with a
///   single-component `seed_dir_name`, and never clobber an existing unrelated slot.
/// - `inspect_or_sync_user_slot` with `apply_safe_merge = false` never mutates disk.
/// - When `apply_safe_merge = true`, regression merges are strictly monotonic and
///   `ContractChanged` / `SeedMissing` / `NotFromSeed` preserve the user slot untouched.
pub trait OverlayPort: Send + Sync {
    fn preferred_suite(&self, host_pal_id: &str) -> &'static str;

    fn materialize_slot_cow(
        &self,
        seed_slot_dir: &Path,
        user_slots_dir: &Path,
        suite_filename: &str,
        contract_path: Option<&Path>,
    ) -> Result<PathBuf, OverlayError>;

    fn inspect_or_sync_user_slot(
        &self,
        seed_slots_dir: &Path,
        user_slot_dir: &Path,
        suite_filename: &str,
        apply_safe_merge: bool,
    ) -> Result<SlotSyncStatus, OverlayError>;

    fn inspect_all_user_slots(
        &self,
        seed_slots_dir: &Path,
        user_slots_dir: &Path,
        host_pal_id: &str,
        apply_safe_merge: bool,
    ) -> Result<Vec<(String, SlotSyncStatus)>, OverlayError>;

    fn validate_sync_targets(
        &self,
        seed_slots_dir: &Path,
        user_slots_dir: &Path,
        host_pal_id: &str,
    ) -> Result<(), OverlayError>;
}
