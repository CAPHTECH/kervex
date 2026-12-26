//! Immutable Boundary Guard and structured Core patch codec contracts.
//!
//! Derived from `src/evolve.rs` (`FORBIDDEN_EXACT_PATHS`, `FORBIDDEN_PREFIXES`,
//! `validate_editable_path`, `CorePatch`, `FileEdit`, `try_parse_core_patch`,
//! `guard_scratch`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::agent::SynthesisResponse;
use crate::evolve::EvolveError;

/// Default marker prefix for structured evolution patches (`KERVEX_CORE_PATCH:`).
pub const DEFAULT_PATCH_MARKER: &str = "KERVEX_CORE_PATCH:";

/// Maximum scalar/container JSON nesting depth accepted by `PatchCodec`.
pub const DEFAULT_PATCH_JSON_DEPTH: usize = 64;

/// Default Kervex immutable trust-root exact file paths protected from AI edits.
///
/// Mirrors `src/evolve.rs::FORBIDDEN_EXACT_PATHS`.
pub const DEFAULT_KERVEX_FORBIDDEN_EXACT_PATHS: &[&str] = &[
    "src/bin/kervex-supervisor.rs",
    "src/twin.rs",
    "src/evolve.rs",
    "src/journal.rs",
    "src/json.rs",
    "src/toml.rs",
    "src/lib.rs",
    "src/paths.rs",
    "src/core.rs",
    "src/slot.rs",
    "src/hostcall.rs",
    "src/linked.rs",
    "src/regression.rs",
    "src/ledger.rs",
    "src/upgrade.rs",
    "src/overlay.rs",
    "src/audit.rs",
    "src/rewrite.rs",
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    "LICENSE",
    ".gitignore",
];

/// Default Kervex immutable directory prefixes protected from AI edits.
///
/// Mirrors `src/evolve.rs::FORBIDDEN_PREFIXES`.
pub const DEFAULT_KERVEX_FORBIDDEN_PREFIXES: &[&str] = &[
    ".git/",
    "slots/",
    "crates/",
    "docs/",
    ".github/",
    "src/pal/",
    "src/gate/",
];

/// Generalized, fail-closed allowlist/denylist boundary policy.
///
/// Allows Kervex and external consumers (such as Oritaku) to protect their own
/// trust roots, manifests, and workspace directories while reusing the same
/// evolution engine.
///
/// See `[QE3]` (multi-crate workspace layouts) and `[QE4]` (case-folding policy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundaryPolicy {
    /// Human-readable policy name (e.g. `"kervex-default"`, `"oritaku-default"`).
    pub name: String,
    /// Relative exact file paths forbidden from editing (matched ASCII case-insensitively).
    pub forbidden_exact_paths: Vec<String>,
    /// Relative directory prefixes forbidden from editing (trailing `/`, matched case-insensitively).
    pub forbidden_prefixes: Vec<String>,
    /// Allowed relative directory prefixes (trailing `/`). Empty means deny-all (fail closed).
    pub allowed_prefixes: Vec<String>,
    /// Allowed file extensions including leading dot (e.g. `".rs"`). Empty means deny-all.
    pub allowed_extensions: Vec<String>,
    /// Whether comparisons against forbidden exact/prefix lists fold ASCII case (`[QE4]`).
    pub case_insensitive_denylist: bool,
    /// Whether on-disk directory enumeration must match edit path spelling exactly (`[QE4]`).
    pub require_exact_disk_spelling: bool,
    /// Whether symlinks anywhere along an editable path are rejected.
    pub reject_symlinks: bool,
}

impl BoundaryPolicy {
    /// Returns the default Kervex Immutable Boundary Policy preserving exact
    /// parity with `src/evolve.rs`.
    pub fn kervex_default() -> Self {
        Self {
            name: "kervex-default".to_string(),
            forbidden_exact_paths: DEFAULT_KERVEX_FORBIDDEN_EXACT_PATHS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            forbidden_prefixes: DEFAULT_KERVEX_FORBIDDEN_PREFIXES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            allowed_prefixes: vec!["src/".to_string(), "tests/".to_string()],
            allowed_extensions: vec![".rs".to_string()],
            case_insensitive_denylist: true,
            require_exact_disk_spelling: true,
            reject_symlinks: true,
        }
    }

    /// Returns a multi-crate workspace policy allowing edits only under the
    /// specified crate prefixes (e.g. `&["crates/oritaku-core/src/"]`) while
    /// keeping manifest/VCS protection and mandatory case-fold, exact-spelling,
    /// and symlink-rejection guards enabled (`[QE3]`, `[QE4]`).
    pub fn for_workspace_crates(name: impl Into<String>, allowed_prefixes: &[&str]) -> Self {
        Self {
            name: name.into(),
            forbidden_exact_paths: vec![
                "Cargo.toml".to_string(),
                "Cargo.lock".to_string(),
                "build.rs".to_string(),
                "LICENSE".to_string(),
                ".gitignore".to_string(),
            ],
            forbidden_prefixes: vec![".git/".to_string(), ".github/".to_string(), "docs/".to_string()],
            allowed_prefixes: allowed_prefixes.iter().map(|s| (*s).to_string()).collect(),
            allowed_extensions: vec![".rs".to_string()],
            case_insensitive_denylist: true,
            require_exact_disk_spelling: true,
            reject_symlinks: true,
        }
    }

    /// Formats the `[Immutable Boundary Rules]` prompt section derived from this policy.
    pub fn render_rules(&self) -> String {
        format!(
            "[Immutable Boundary Rules]\n- You may ONLY edit existing files matching {:?} under {:?}.\n- NEVER edit protected files: {}; protected directories: {}.\n- Do not change files yourself: only the returned patch is applied and built.\n",
            self.allowed_extensions,
            self.allowed_prefixes,
            self.forbidden_exact_paths.join(", "),
            self.forbidden_prefixes.join(", ")
        )
    }
}

/// Fail-closed path validation and scratch-tree integrity guard.
///
/// Preconditions & invariants:
/// - Rejects empty paths, backslashes, NUL bytes, leading `/`, `.`, `..`, prefixes.
/// - Rejects any normalized path matching `policy.forbidden_exact_paths` or starting
///   with `policy.forbidden_prefixes` (ASCII case-folded when `case_insensitive_denylist`).
/// - Rejects paths outside `policy.allowed_prefixes` or without `policy.allowed_extensions`.
/// - When resolving against a workspace root on disk, rejects symlink redirections
///   and case-aliased spellings that differ from on-disk directory entries.
/// - `verify_scratch_unchanged` compares before/after digests so foreign code
///   (agent turns or build scripts) cannot mutate scratch files outside structured patches.
pub trait BoundaryGuard: Send + Sync {
    fn policy(&self) -> &BoundaryPolicy;

    /// Validate a relative path purely lexically against [`BoundaryPolicy`].
    fn validate_editable_path(&self, rel_path: &str) -> Result<PathBuf, EvolveError>;

    /// Validate that `rel_path` exists under `workspace_root` with exact on-disk
    /// spelling and no symlink redirection at any path component.
    fn resolve_workspace_member(
        &self,
        workspace_root: &Path,
        rel_path: &Path,
    ) -> Result<PathBuf, EvolveError>;

    /// Snapshot digests of all entries in `scratch_dir`, excluding `excluded_root_entry`
    /// (e.g. `".kervex"` for Kervex runtime state, see `[QE5]`).
    fn snapshot_scratch_manifest(
        &self,
        scratch_dir: &Path,
        excluded_root_entry: Option<&str>,
    ) -> Result<BTreeMap<PathBuf, String>, EvolveError>;

    /// Fail with `EvolveError::ForbiddenPath` if `after` differs from `before`.
    fn verify_scratch_unchanged(
        &self,
        before: &BTreeMap<PathBuf, String>,
        after: &BTreeMap<PathBuf, String>,
    ) -> Result<(), EvolveError>;
}

/// Single exact search-and-replace edit hunk inside an editable source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEdit {
    pub path: String,
    pub find: String,
    pub replace: String,
}

/// Structured patch emitted by an [`crate::agent::AgentBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorePatch {
    pub summary: String,
    pub edits: Vec<FileEdit>,
}

/// Strict parser for structured patch objects (e.g. `KERVEX_CORE_PATCH: {...}`).
///
/// Invariants:
/// - Rejects non-strict JSON grammar (leading zeroes, incomplete exponents, lone
///   UTF-16 surrogates, trailing garbage) and respects `max_json_depth`.
/// - Ignores unrelated JSON objects lacking an `"edits"` field (e.g. JSON-RPC frames).
/// - Rejects empty `"edits"` arrays and empty `"find"` strings.
/// - Fails closed with `EvolveError::ForbiddenPath` if any edit violates `guard`.
/// - `parse_from_response` prefers `resp.proposed_summary` over `resp.raw_output`.
pub trait PatchCodec: Send + Sync {
    fn marker(&self) -> &str;
    fn max_json_depth(&self) -> usize;

    fn try_parse(
        &self,
        raw: &str,
        guard: &dyn BoundaryGuard,
    ) -> Result<Option<CorePatch>, EvolveError>;

    fn parse(&self, raw: &str, guard: &dyn BoundaryGuard) -> Result<CorePatch, EvolveError>;

    fn parse_from_response(
        &self,
        resp: &SynthesisResponse,
        guard: &dyn BoundaryGuard,
    ) -> Result<CorePatch, EvolveError>;
}
