//! Parameterized build target and isolated workspace builder ports.
//!
//! Generalizes `built_kervex_bin`, `--bin kervex`, `KERVEX_CORE_PATCH:`,
//! `pal::target_info().mukoz_routine_target`, `snapshot_source_tree`, and
//! `run_cargo` from `src/evolve.rs` and `src/upgrade.rs`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::boundary::CorePatch;
use crate::evolve::EvolveError;

pub const DEFAULT_EVOLVE_MAX_ITERATIONS: usize = 3;
pub const DEFAULT_EVOLVE_TURN_TIMEOUT_MS: u64 = 600_000;
pub const DEFAULT_EVOLVE_CARGO_TIMEOUT_MS: u64 = 300_000;
pub const DEFAULT_MAX_FEEDBACK_CHARS: usize = 4_096;
pub const DEFAULT_MAX_FOCUS_FILE_CHARS: usize = 12_000;

/// Parameterizes a Cargo-based application target for evolution and upgrade builds.
///
/// See `[QE5]` (scratch runtime exclusion dir) and `[QE6]` (strict manifest
/// version check and multi-crate workspace snapshot rules).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildTarget {
    /// Cargo `[package] name` verified against offline `cargo metadata` (e.g. `"kervex"`).
    pub package_name: String,
    /// Binary target built via `--bin <binary_name>` (e.g. `"kervex"`).
    pub binary_name: String,
    /// Structured patch prefix marker (e.g. `"KERVEX_CORE_PATCH:"`).
    pub patch_marker: String,
    /// Verification/ABI tuple passed in `SynthesisRequest::target_tuple`.
    pub target_tuple: String,
    /// Root-level runtime state directory ignored by `ScratchGuard` (e.g. `".kervex"`).
    pub scratch_runtime_dir: String,
    /// Top-level files copied into isolated scratch snapshots.
    pub snapshot_files: Vec<String>,
    /// Top-level directories copied recursively into isolated scratch snapshots.
    pub snapshot_dirs: Vec<String>,
    /// Directory/file names excluded while copying or indexing snapshots.
    pub ignored_snapshot_entries: Vec<String>,
    /// Whether `Cargo.toml` must declare a direct single-line `[package] version` (`[QE6]`).
    pub require_direct_package_version: bool,
}

impl BuildTarget {
    /// Default Kervex target preserving exact parity with `src/evolve.rs`.
    pub fn kervex(target_tuple: impl Into<String>) -> Self {
        Self {
            package_name: "kervex".to_string(),
            binary_name: "kervex".to_string(),
            patch_marker: "KERVEX_CORE_PATCH:".to_string(),
            target_tuple: target_tuple.into(),
            scratch_runtime_dir: ".kervex".to_string(),
            snapshot_files: vec![
                "Cargo.toml".to_string(),
                "Cargo.lock".to_string(),
                "LICENSE".to_string(),
                "README.md".to_string(),
            ],
            snapshot_dirs: vec![
                "src".to_string(),
                "tests".to_string(),
                "slots".to_string(),
                "crates".to_string(),
            ],
            ignored_snapshot_entries: vec![
                ".mukoz".to_string(),
                "target".to_string(),
                ".git".to_string(),
                ".codegraphen".to_string(),
            ],
            require_direct_package_version: true,
        }
    }

    /// Computes the sibling Cargo output directory (`<scratch>.target`) so
    /// staged binaries are never built from artifacts left inside `scratch_dir`.
    pub fn cargo_target_dir(&self, scratch_dir: &Path) -> PathBuf {
        let mut name = scratch_dir.file_name().unwrap_or_default().to_os_string();
        name.push(".target");
        scratch_dir.with_file_name(name)
    }

    /// Returns the expected path to the built binary inside `cargo_target_dir`.
    pub fn built_binary_path(&self, scratch_dir: &Path, release: bool) -> PathBuf {
        let profile = if release { "release" } else { "debug" };
        self.cargo_target_dir(scratch_dir)
            .join(profile)
            .join(&self.binary_name)
    }
}

/// Summary of an editable source file presented to the synthesis agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceFileEntry {
    pub relative_path: String,
    pub line_count: usize,
}

/// Verification or build step executed inside an isolated scratch workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CargoCommandKind {
    TestAllTargetsOffline,
    ClippyAllTargetsDenyWarningsOffline,
    BuildBinaryOffline { binary_name: String, release: bool },
}

/// Request to execute a Cargo verification/build command inside a scratch tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoBuildRequest {
    pub scratch_dir: PathBuf,
    pub target_dir: PathBuf,
    pub kind: CargoCommandKind,
    pub timeout_ms: u64,
    pub developer_dir: Option<PathBuf>,
}

/// Result of a completed build producing a candidate binary for staging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildArtifact {
    pub binary_path: PathBuf,
    pub release: bool,
}

/// Isolated workspace snapshot, patch application, and offline Cargo builder Port.
///
/// Security / isolation invariants:
/// - `snapshot_source_tree` never mutates `source_dir` and excludes ignored entries.
/// - `run_cargo` executes with a throwaway private `HOME`, `TMPDIR`, app home,
///   Twin state env, `CARGO_NET_OFFLINE=true`, and sibling `CARGO_TARGET_DIR`.
///   Sensitive supervisor env vars (ready file, token) must NOT be forwarded.
/// - `read_package_version` runs offline/frozen metadata and rejects ambiguous TOML
///   when `target.require_direct_package_version` is `true`.
/// - `apply_patch` requires every `find` hunk to match **exactly once** (0 or >1 fails),
///   preserves pristine bytes in `backups`, and verifies editable paths via `BoundaryGuard`.
pub trait WorkspaceBuilder: Send + Sync {
    /// Resolve and validate the package version declared by `source_dir/Cargo.toml`.
    fn read_package_version(
        &self,
        target: &BuildTarget,
        source_dir: &Path,
        timeout_ms: u64,
    ) -> Result<String, EvolveError>;

    /// Copy allowed source files/directories into a fresh isolated `scratch_dir`.
    fn snapshot_source_tree(
        &self,
        target: &BuildTarget,
        source_dir: &Path,
        scratch_dir: &Path,
    ) -> Result<(), EvolveError>;

    /// Apply all edits in `patch` inside `scratch_dir`, saving first-seen originals in `backups`.
    fn apply_patch(
        &self,
        scratch_dir: &Path,
        patch: &CorePatch,
        backups: &mut BTreeMap<PathBuf, Vec<u8>>,
        guard: &dyn crate::boundary::BoundaryGuard,
    ) -> Result<Vec<PathBuf>, EvolveError>;

    /// Restore every file recorded in `backups` to its pristine bytes and clear `backups`.
    fn restore_backups(
        &self,
        scratch_dir: &Path,
        backups: &mut BTreeMap<PathBuf, Vec<u8>>,
        guard: &dyn crate::boundary::BoundaryGuard,
    ) -> Result<(), EvolveError>;

    /// Execute an offline Cargo command (`test`, `clippy`, or `build --bin`) in an
    /// isolated runtime environment, returning sanitized truncated feedback on failure.
    fn run_cargo(&self, req: &CargoBuildRequest) -> Result<(), String>;

    /// List editable workspace files and line counts for prompt construction.
    fn list_editable_files(
        &self,
        scratch_dir: &Path,
        guard: &dyn crate::boundary::BoundaryGuard,
    ) -> Vec<WorkspaceFileEntry>;

    /// Check whether `source_dir` contains non-empty primary source files
    /// (e.g. `src/main.rs` or `src/lib.rs`) required before upgrade builds.
    fn has_nonempty_source(&self, source_dir: &Path) -> bool;

    /// Compute a deterministic SHA-256 fingerprint across editable source files.
    fn compute_source_fingerprint(&self, source_dir: &Path) -> Result<String, EvolveError>;
}
