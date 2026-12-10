//! Core Self-Evolution Loop (`src/evolve.rs`) for Kervex Twin Core.
//!
//! Enables Kervex to safely propose, compile, test, and stage upgrades to its own
//! Rust Core (`Core Slot A` <-> `Core Slot B`) without ever mutating the live
//! working tree or weakening the immutable Layer 0.5 Micro-Supervisor boundary:
//! 1. Snapshots `source_dir` into an isolated scratch directory.
//! 2. Enforces a fail-closed Immutable Boundary Guard (`validate_editable_path`)
//!    protecting itself, supervisor/state/hash/PAL/module/path implementation,
//!    manifests, contracts, and path traversals. It is not a same-UID sandbox.
//! 3. Parses structured `KERVEX_CORE_PATCH` search-and-replace hunks from the
//!    active `AgentBackend` (preferring `proposed_summary` over `raw_output`).
//! 4. Runs `cargo test --offline`, `cargo clippy --offline -- -D warnings`, and
//!    `cargo build` inside the scratch snapshot, feeding compiler/test errors
//!    back to the agent across turns with session preservation. Cargo uses a private
//!    throwaway runtime HOME/env; native tests still have same-UID filesystem access.
//! 5. Stages the verified binary into the standby Twin Core slot via
//!    `TwinSupervisor::stage_candidate` (running `<candidate> self-test` +
//!    optional `ssh-keygen` attestation).

use crate::agent::{AgentBackend, AgentError, SynthesisRequest, SynthesisResponse};
use crate::journal::{open_regular, PrivateDir};
use crate::ledger::{compute_source_fingerprint, LedgerError, LedgerStore, NewEvolutionRecord};
use crate::pal::fs::atomic_write;
use crate::pal::proc::{proc_run, ProcSpec};
use crate::rewrite::sanitize_untrusted_text;
use crate::twin::{CoreSlot, CoreSlotRecord, PreflightPolicy, TwinError, TwinSupervisor};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const DEFAULT_EVOLVE_MAX_ITERATIONS: usize = 3;
pub const DEFAULT_EVOLVE_TURN_TIMEOUT_MS: u64 = 600_000;
pub const DEFAULT_EVOLVE_CARGO_TIMEOUT_MS: u64 = 300_000;

const MAX_FEEDBACK_CHARS: usize = 4_096;
const MAX_FOCUS_FILE_CHARS: usize = 12_000;
static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(1);

/// Forbidden exact paths (Layer 0.5 Micro-Supervisor, Twin Core state machine,
/// and build/licensing roots).
const FORBIDDEN_EXACT_PATHS: &[&str] = &[
    "src/bin/kervex-supervisor.rs",
    "src/twin.rs",
    "src/evolve.rs",
    "src/journal.rs",
    "src/lib.rs",
    "src/paths.rs",
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    "LICENSE",
    ".gitignore",
];

#[cfg(test)]
mod environment_tests {
    use super::*;

    #[test]
    fn protected_case_aliases_cannot_modify_scratch_files() {
        let scratch = std::env::temp_dir().join(format!("guard-alias-{}", std::process::id()));
        std::fs::create_dir_all(scratch.join("src/pal")).unwrap();
        std::fs::write(scratch.join("src/evolve.rs"), "guard").unwrap();
        std::fs::write(scratch.join("src/allowed.rs"), "before").unwrap();
        let alias = "src/Evolve.rs";
        println!(
            "case-insensitive scratch volume: {}",
            scratch.join(alias).exists()
        );
        let patch = |path: &str, find: &str| CorePatch {
            summary: "test".into(),
            edits: vec![FileEdit {
                path: path.into(),
                find: find.into(),
                replace: "after".into(),
            }],
        };
        let mut backups = BTreeMap::new();
        let rejected =
            apply_patch_in_scratch(&scratch, &patch(alias, "guard"), &mut backups).is_err();
        let unchanged = std::fs::read_to_string(scratch.join("src/evolve.rs")).unwrap() == "guard";
        apply_patch_in_scratch(
            &scratch,
            &patch("src/allowed.rs", "before"),
            &mut BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(scratch.join("src/allowed.rs")).unwrap(),
            "after"
        );
        std::fs::remove_dir_all(scratch).unwrap();
        assert!(rejected && unchanged, "case alias edited protected bytes");
    }

    #[test]
    fn every_protected_rust_path_rejects_case_variants() {
        let aliases: Vec<_> = FORBIDDEN_EXACT_PATHS
            .iter()
            .filter(|p| p.ends_with(".rs"))
            .map(|p| {
                let (parent, name) = p.rsplit_once('/').unwrap_or(("", p));
                let name = format!("{}{}", name[..1].to_ascii_uppercase(), &name[1..]);
                if parent.is_empty() { name } else { format!("{parent}/{name}") }
            })
            .chain(["src/Pal/mod.rs".into(), "src/PAL/posix_common.rs".into()])
            .collect();
        let accepted: Vec<_> = aliases
            .iter()
            .filter(|p| validate_editable_path(p).is_ok())
            .collect();
        assert!(
            accepted.is_empty(),
            "accepted protected aliases: {accepted:?}"
        );
    }

    #[test]
    fn candidate_cargo_uses_throwaway_runtime_home() {
        let scratch = std::env::temp_dir().join(format!("cargo-env-{}", std::process::id()));
        std::fs::create_dir_all(scratch.join("src")).unwrap();
        std::fs::write(
            scratch.join("Cargo.toml"),
            "[package]\nname=\"env-probe\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[workspace]\n",
        )
        .unwrap();
        std::fs::write(
            scratch.join("src/lib.rs"),
            r#"
#[test]
fn isolated_home() {
    let cwd = std::env::current_dir().unwrap();
    for name in ["HOME", "KERVEX_HOME", "KERVEX_TWIN_STATE", "TMPDIR"] {
        let path = std::path::PathBuf::from(std::env::var(name).unwrap());
        assert!(path.starts_with(&cwd), "{name} must stay in scratch: {}", path.display());
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("probe"), name).unwrap();
    }
    assert!(std::env::var("KERVEX_TWIN_TOKEN").is_err());
    assert!(std::env::var("KERVEX_TWIN_READY_FILE").is_err());
    std::fs::write(cwd.join("environment-checked"), "ok").unwrap();
}
"#,
        )
        .unwrap();
        let result = run_cargo(&scratch, &["test", "--offline"], 60_000, None);
        assert!(result.is_ok(), "{result:?}");
        assert!(scratch.join("environment-checked").exists());
        assert!(!std::fs::read_dir(&scratch).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".verify-home-")));
        std::fs::remove_dir_all(scratch).unwrap();
    }
}

/// Forbidden top-level directories (contracts, companion crates, Git metadata).
const FORBIDDEN_PREFIXES: &[&str] = &[
    ".git/", "slots/", "crates/", "docs/", ".github/", "src/pal/",
];

/// Errors returned by [`CoreEvolver`], [`validate_editable_path`], or [`parse_core_patch`].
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

impl From<std::io::Error> for EvolveError {
    fn from(err: std::io::Error) -> Self {
        EvolveError::Io(err.to_string())
    }
}

// ---------------------------------------------------------------------------
// Immutable Boundary Guard
// ---------------------------------------------------------------------------

/// Fail-closed allowlist guard validating that `rel_path` is an editable Core
/// Rust source file (`src/**/*.rs` or `tests/**/*.rs`) and NOT part of the
/// immutable Layer 0.5 Micro-Supervisor, Twin Core state machine, Cargo manifest,
/// or contract specifications.
pub fn validate_editable_path(rel_path: &str) -> Result<PathBuf, EvolveError> {
    let trimmed = rel_path.trim();
    if trimmed.is_empty() {
        return Err(EvolveError::ForbiddenPath {
            path: rel_path.to_string(),
            reason: "empty path".to_string(),
        });
    }
    if trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(EvolveError::ForbiddenPath {
            path: rel_path.to_string(),
            reason: "backslashes and NUL bytes are forbidden".to_string(),
        });
    }
    if trimmed.starts_with('/') {
        return Err(EvolveError::ForbiddenPath {
            path: rel_path.to_string(),
            reason: "absolute paths are forbidden".to_string(),
        });
    }

    let path = Path::new(trimmed);
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." {
                    return Err(EvolveError::ForbiddenPath {
                        path: rel_path.to_string(),
                        reason: "invalid path segment".to_string(),
                    });
                }
                normalized.push(seg);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) | Component::CurDir => {
                return Err(EvolveError::ForbiddenPath {
                    path: rel_path.to_string(),
                    reason: "path traversal or non-normalized path component forbidden".to_string(),
                });
            }
        }
    }

    let norm_str = normalized.to_string_lossy().into_owned();
    let folded = norm_str.to_ascii_lowercase();
    if FORBIDDEN_EXACT_PATHS.contains(&folded.as_str()) {
        return Err(EvolveError::ForbiddenPath {
            path: norm_str,
            reason: "protected immutable TCB/supervisor/manifest file".to_string(),
        });
    }
    for prefix in FORBIDDEN_PREFIXES {
        if folded.starts_with(prefix) {
            return Err(EvolveError::ForbiddenPath {
                path: norm_str,
                reason: format!("directory '{prefix}' is immutable during core evolution"),
            });
        }
    }

    let in_allowed_dir = norm_str.starts_with("src/") || norm_str.starts_with("tests/");
    if !in_allowed_dir {
        return Err(EvolveError::ForbiddenPath {
            path: norm_str,
            reason: "only .rs files under src/ or tests/ may be edited".to_string(),
        });
    }
    if !norm_str.ends_with(".rs") {
        return Err(EvolveError::ForbiddenPath {
            path: norm_str,
            reason: "only .rs source files are editable".to_string(),
        });
    }

    Ok(normalized)
}

// ---------------------------------------------------------------------------
// Structured Core Patch Codec
// ---------------------------------------------------------------------------

/// Single exact search-and-replace edit hunk inside an editable Rust file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEdit {
    pub path: String,
    pub find: String,
    pub replace: String,
}

/// Structured Core patch emitted by an [`AgentBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorePatch {
    pub summary: String,
    pub edits: Vec<FileEdit>,
}

/// Attempt to parse a structured `KERVEX_CORE_PATCH` from `raw`, returning `None`
/// if no patch JSON object is present (e.g. raw JSON-RPC protocol frames).
pub fn try_parse_core_patch(raw: &str) -> Result<Option<CorePatch>, EvolveError> {
    let Some(json_slice) = extract_patch_json(raw) else {
        return Ok(None);
    };
    let val = match parse_json(json_slice) {
        Ok(v) => v,
        Err(detail) => {
            if raw.contains("KERVEX_CORE_PATCH:") {
                return Err(EvolveError::InvalidPatch(format!(
                    "malformed KERVEX_CORE_PATCH JSON: {detail}"
                )));
            }
            return Ok(None);
        }
    };
    let Some(obj) = val.as_object() else {
        return Ok(None);
    };
    // Distinguish a real CorePatch object from unrelated JSON-RPC frames (`{"id":1,"result":...}`).
    if obj.get("edits").is_none() {
        return Ok(None);
    }

    let summary = obj
        .get("summary")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("core evolution patch")
        .to_string();

    let edits_arr = obj
        .get("edits")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| EvolveError::InvalidPatch("'edits' must be a JSON array".to_string()))?;
    if edits_arr.is_empty() {
        return Err(EvolveError::InvalidPatch(
            "'edits' array must contain at least one edit".to_string(),
        ));
    }

    let mut edits = Vec::with_capacity(edits_arr.len());
    for (idx, item) in edits_arr.iter().enumerate() {
        let eobj = item.as_object().ok_or_else(|| {
            EvolveError::InvalidPatch(format!("edits[{idx}] must be a JSON object"))
        })?;
        let path = eobj
            .get("path")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| EvolveError::InvalidPatch(format!("edits[{idx}] missing 'path'")))?
            .to_string();
        let find = eobj
            .get("find")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| EvolveError::InvalidPatch(format!("edits[{idx}] missing 'find'")))?
            .to_string();
        let replace = eobj
            .get("replace")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| EvolveError::InvalidPatch(format!("edits[{idx}] missing 'replace'")))?
            .to_string();

        if find.is_empty() {
            return Err(EvolveError::InvalidPatch(format!(
                "edits[{idx}] 'find' must not be empty"
            )));
        }
        // Fail closed on immutable boundary violations right at parse time!
        let _ = validate_editable_path(&path)?;

        edits.push(FileEdit {
            path,
            find,
            replace,
        });
    }

    Ok(Some(CorePatch { summary, edits }))
}

/// Parse a structured [`CorePatch`] from raw text (failing if absent or invalid).
pub fn parse_core_patch(raw: &str) -> Result<CorePatch, EvolveError> {
    match try_parse_core_patch(raw)? {
        Some(patch) => Ok(patch),
        None => Err(EvolveError::InvalidPatch(
            "expected KERVEX_CORE_PATCH: {\"summary\":...,\"edits\":[{\"path\":...,\"find\":...,\"replace\":...}]}".to_string(),
        )),
    }
}

/// Parse a [`CorePatch`] from a [`SynthesisResponse`], preferring `proposed_summary`
/// over `raw_output` so raw JSON-RPC protocol frames never interfere.
pub fn parse_core_patch_from_response(resp: &SynthesisResponse) -> Result<CorePatch, EvolveError> {
    if let Some(patch) = try_parse_core_patch(&resp.proposed_summary)? {
        return Ok(patch);
    }
    if let Some(patch) = try_parse_core_patch(&resp.raw_output)? {
        return Ok(patch);
    }
    Err(EvolveError::InvalidPatch(
        "agent response contained no valid KERVEX_CORE_PATCH JSON object".to_string(),
    ))
}

fn extract_patch_json(raw: &str) -> Option<&str> {
    if let Some(pos) = raw.find("KERVEX_CORE_PATCH:") {
        let after = &raw[pos + "KERVEX_CORE_PATCH:".len()..];
        if let Some(obj) = extract_balanced_json_object(after) {
            return Some(obj);
        }
    }

    let mut search = raw;
    while let Some(fence_start) = search.find("```") {
        let after = &search[fence_start + 3..];
        let Some(nl) = after.find('\n') else {
            break;
        };
        let lang = after[..nl].trim().to_ascii_lowercase();
        let body = &after[nl + 1..];
        let Some(fence_end) = body.find("```") else {
            break;
        };
        let inner = body[..fence_end].trim();
        if (lang.is_empty() || lang == "json") && inner.starts_with('{') {
            if let Some(obj) = extract_balanced_json_object(inner) {
                return Some(obj);
            }
        }
        search = &body[fence_end + 3..];
    }

    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        return extract_balanced_json_object(trimmed);
    }
    None
}

fn extract_balanced_json_object(s: &str) -> Option<&str> {
    let start = s.find('{')?;
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (rel, &b) in bytes[start..].iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(&s[start..=start + rel]);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// CoreEvolveConfig, CoreEvolveOutcome, and CoreEvolver
// ---------------------------------------------------------------------------

/// Configuration for [`CoreEvolver::evolve`].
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
    pub fn new(
        source_dir: impl Into<PathBuf>,
        twin_state_dir: impl Into<PathBuf>,
        work_dir: impl Into<PathBuf>,
        goal: impl Into<String>,
    ) -> Self {
        Self {
            source_dir: source_dir.into(),
            twin_state_dir: twin_state_dir.into(),
            work_dir: work_dir.into(),
            ledger_dir: None,
            goal: goal.into(),
            focus_files: Vec::new(),
            max_iterations: DEFAULT_EVOLVE_MAX_ITERATIONS,
            per_turn_timeout_ms: DEFAULT_EVOLVE_TURN_TIMEOUT_MS,
            cargo_timeout_ms: DEFAULT_EVOLVE_CARGO_TIMEOUT_MS,
            skip_clippy: false,
            run_tests: true,
            build_release: true,
            preflight: PreflightPolicy::default(),
            developer_dir: detect_default_developer_dir(),
        }
    }

    pub fn focus_file(mut self, rel_path: impl Into<PathBuf>) -> Self {
        self.focus_files.push(rel_path.into());
        self
    }

    pub fn focus_files<I, P>(mut self, files: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        self.focus_files.extend(files.into_iter().map(Into::into));
        self
    }

    pub fn max_iterations(mut self, n: usize) -> Self {
        self.max_iterations = n.max(1);
        self
    }

    pub fn per_turn_timeout_ms(mut self, ms: u64) -> Self {
        self.per_turn_timeout_ms = ms;
        self
    }

    pub fn cargo_timeout_ms(mut self, ms: u64) -> Self {
        self.cargo_timeout_ms = ms;
        self
    }

    pub fn skip_clippy(mut self, skip: bool) -> Self {
        self.skip_clippy = skip;
        self
    }

    pub fn run_tests(mut self, enable: bool) -> Self {
        self.run_tests = enable;
        self
    }

    pub fn build_release(mut self, release: bool) -> Self {
        self.build_release = release;
        self
    }

    pub fn preflight(mut self, policy: PreflightPolicy) -> Self {
        self.preflight = policy;
        self
    }

    pub fn developer_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.developer_dir = dir;
        self
    }

    pub fn ledger_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.ledger_dir = Some(dir.into());
        self
    }
}

/// Successful outcome of [`CoreEvolver::evolve`] after building, testing, and
/// staging the new Core binary into the standby Twin Core slot.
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

/// Isolated Core Self-Evolution orchestrator.
pub struct CoreEvolver;

impl CoreEvolver {
    /// Snapshot `cfg.source_dir` into an isolated scratch copy, synthesize and
    /// verify a Rust Core patch via `backend`, build the `kervex` binary offline,
    /// and stage it into the standby Twin Core slot via [`TwinSupervisor::stage_candidate`].
    pub fn evolve(
        backend: &dyn AgentBackend,
        cfg: &CoreEvolveConfig,
    ) -> Result<CoreEvolveOutcome, EvolveError> {
        Self::evolve_with_ready(backend, cfg, || {})
    }

    /// Notify a supervisor after configuration and Twin state admission, before work.
    pub fn evolve_with_ready(
        backend: &dyn AgentBackend,
        cfg: &CoreEvolveConfig,
        ready: impl FnOnce(),
    ) -> Result<CoreEvolveOutcome, EvolveError> {
        if cfg.goal.trim().is_empty() {
            return Err(EvolveError::InvalidConfig(
                "evolution goal must not be empty".to_string(),
            ));
        }
        if cfg.max_iterations == 0 {
            return Err(EvolveError::InvalidConfig(
                "max_iterations must be >= 1".to_string(),
            ));
        }
        require_source_path(&cfg.source_dir)?;
        // Fail fast if Twin Core state is not initialized.
        let _ = TwinSupervisor::open(&cfg.twin_state_dir)?;
        let prior_entries = cfg.ledger_dir.as_ref()
            .map(|dir| LedgerStore::open_or_create(dir)?.active_entries())
            .transpose()?
            .unwrap_or_default();
        let focus_paths = cfg.focus_files.iter().map(|path| {
            let rel = validate_editable_path(path.to_str().ok_or_else(|| {
                EvolveError::InvalidConfig(format!("focus file {} is not UTF-8", path.display()))
            })?).map_err(|err| EvolveError::InvalidConfig(format!("focus file {}: {err}", path.display())))?;
            if rel.components().any(|part| ignored_snapshot_entry(part.as_os_str())) {
                return Err(EvolveError::InvalidConfig(format!("focus file {} is excluded from the scratch snapshot", rel.display())));
            }
            read_focus_file(&cfg.source_dir, &rel)?;
            Ok::<_, EvolveError>(rel)
        }).collect::<Result<Vec<_>, _>>()?;
        let base_version = read_package_version(&cfg.source_dir)?;
        ready();

        // Snapshot source_dir into an isolated scratch directory (NEVER mutates source_dir).
        std::fs::create_dir_all(&cfg.work_dir)?;
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let scratch_dir = cfg.work_dir.join(format!(
            "evolve_{}_{}_{}",
            std::process::id(),
            crate::journal::now_unix_ms(),
            seq
        ));
        snapshot_source_tree(&cfg.source_dir, &scratch_dir)?;
        eprintln!(
            "[evolve] snapshotted scratch workspace: {}",
            scratch_dir.display()
        );

        // Stack all prior active evolutions from the Evolution Ledger onto the
        // scratch snapshot (using a separate backup map so iteration retries
        // preserve stacked prior evolutions).
        let mut stacked_summaries: Vec<String> = Vec::new();
        if !prior_entries.is_empty() {
            let mut prior_backups = BTreeMap::new();
            for entry in prior_entries {
                let patch = CorePatch {
                    summary: entry.summary.clone(),
                    edits: entry.edits.clone(),
                };
                if let Err(err) = apply_patch_in_scratch(&scratch_dir, &patch, &mut prior_backups) {
                    return Err(EvolveError::PatchApplyFailed {
                        path: entry.id.clone(),
                        detail: format!(
                            "prior evolution '{}' no longer applies cleanly to {}; run `kervex upgrade` to rebase evolutions first ({err})",
                            entry.id,
                            cfg.source_dir.display()
                        ),
                    });
                }
                stacked_summaries.push(format!("{}: {}", entry.id, entry.goal));
            }
            if !stacked_summaries.is_empty() {
                eprintln!(
                    "[evolve] stacked {} prior evolution(s) onto scratch workspace",
                    stacked_summaries.len()
                );
            }
        }

        // Read the admitted paths in the stacked scratch snapshot, not arbitrary
        // CLI paths. This is fixed across turns, which restore that same baseline.
        let focus_files = focus_paths.iter().map(|rel| {
            Ok((rel, read_focus_file(&scratch_dir, rel)?))
        }).collect::<Result<Vec<_>, EvolveError>>()?;

        let mut session_id: Option<String> = None;
        let mut prior_feedback: Option<String> = None;
        let mut last_feedback = String::from("no iterations executed");
        let mut modified_backups: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();

        for iter in 1..=cfg.max_iterations {
            // Reset any edits from a failed previous iteration back to the pristine (base + stacked) snapshot.
            restore_backups(&scratch_dir, &mut modified_backups)?;

            let prompt = build_evolve_prompt(&scratch_dir, cfg, &stacked_summaries, &focus_files);
            let mut req = SynthesisRequest::new(
                "core.evolve",
                crate::pal::target_info().mukoz_routine_target,
                prompt,
            );
            req.session_id = session_id.clone();
            req.prior_feedback = prior_feedback.clone();
            req.working_dir = Some(scratch_dir.clone());
            req.timeout_ms = cfg.per_turn_timeout_ms;

            eprintln!(
                "[evolve] iter {}/{}: synthesizing core patch via '{}' (timeout {}s)...",
                iter,
                cfg.max_iterations,
                backend.name(),
                cfg.per_turn_timeout_ms / 1000
            );
            let resp = backend.synthesize(&req)?;
            if let Some(sid) = resp.session_id.clone() {
                session_id = Some(sid);
            }

            // Parse patch; fail closed IMMEDIATELY on ForbiddenPath violations.
            let patch = match parse_core_patch_from_response(&resp) {
                Ok(p) => p,
                Err(err @ EvolveError::ForbiddenPath { .. }) => return Err(err),
                Err(err) => {
                    let fb = format!("Iteration {iter} patch parse error: {err}");
                    last_feedback = fb.clone();
                    prior_feedback = Some(fb);
                    continue;
                }
            };

            let unique_files: BTreeSet<&str> =
                patch.edits.iter().map(|e| e.path.as_str()).collect();
            eprintln!(
                "[evolve] iter {}/{}: applying {} edit(s) across {} file(s)...",
                iter,
                cfg.max_iterations,
                patch.edits.len(),
                unique_files.len()
            );

            // Apply edits in scratch directory, recording pristine backups for clean retry.
            let edited_files = match apply_patch_in_scratch(
                &scratch_dir,
                &patch,
                &mut modified_backups,
            ) {
                Ok(files) => files,
                Err(err @ EvolveError::ForbiddenPath { .. }) => return Err(err),
                Err(err) => {
                    let fb = format!("Iteration {iter} patch apply error: {err}");
                    last_feedback = fb.clone();
                    prior_feedback = Some(fb);
                    continue;
                }
            };

            // Verify inside scratch dir: cargo test, cargo clippy, cargo build --bin kervex.
            if cfg.run_tests {
                eprintln!(
                    "[evolve] iter {}/{}: running cargo test --offline --all-targets...",
                    iter, cfg.max_iterations
                );
                if let Err(err_msg) = run_cargo(
                    &scratch_dir,
                    &["test", "--offline", "--all-targets"],
                    cfg.cargo_timeout_ms,
                    cfg.developer_dir.as_deref(),
                ) {
                    let fb = format!("Iteration {iter} `cargo test` failed:\n{err_msg}");
                    last_feedback = fb.clone();
                    prior_feedback = Some(fb);
                    continue;
                }
            }

            if !cfg.skip_clippy {
                eprintln!(
                    "[evolve] iter {}/{}: running cargo clippy --offline --all-targets -- -D warnings...",
                    iter, cfg.max_iterations
                );
                if let Err(err_msg) = run_cargo(
                    &scratch_dir,
                    &["clippy", "--offline", "--all-targets", "--", "-D", "warnings"],
                    cfg.cargo_timeout_ms,
                    cfg.developer_dir.as_deref(),
                ) {
                    let fb = format!("Iteration {iter} `cargo clippy` failed:\n{err_msg}");
                    last_feedback = fb.clone();
                    prior_feedback = Some(fb);
                    continue;
                }
            }

            let build_args: &[&str] = if cfg.build_release {
                &["build", "--release", "--offline", "--bin", "kervex"]
            } else {
                &["build", "--offline", "--bin", "kervex"]
            };
            eprintln!(
                "[evolve] iter {}/{}: building kervex binary...",
                iter, cfg.max_iterations
            );
            if let Err(err_msg) = run_cargo(
                &scratch_dir,
                build_args,
                cfg.cargo_timeout_ms,
                cfg.developer_dir.as_deref(),
            ) {
                let fb = format!("Iteration {iter} `cargo build` failed:\n{err_msg}");
                last_feedback = fb.clone();
                prior_feedback = Some(fb);
                continue;
            }

            let built_bin = if cfg.build_release {
                scratch_dir.join("target/release/kervex")
            } else {
                scratch_dir.join("target/debug/kervex")
            };
            if !built_bin.is_file() {
                let fb = format!(
                    "Iteration {iter} succeeded build but expected binary missing at {}",
                    built_bin.display()
                );
                last_feedback = fb.clone();
                prior_feedback = Some(fb);
                continue;
            }

            // Stage verified binary into Twin Core standby slot (never overwrites active slot!).
            eprintln!(
                "[evolve] iter {}/{}: staging candidate into Twin Core ({})...",
                iter,
                cfg.max_iterations,
                cfg.twin_state_dir.display()
            );
            let mut sup = TwinSupervisor::open(&cfg.twin_state_dir)?;
            let staged_record =
                match sup.stage_candidate(&built_bin, &patch.summary, &cfg.preflight) {
                    Ok(rec) => rec,
                    Err(TwinError::PreflightFailed(msg)) => {
                        let fb = format!("Iteration {iter} Twin Core preflight failed: {msg}");
                        last_feedback = fb.clone();
                        prior_feedback = Some(fb);
                        continue;
                    }
                    Err(other) => return Err(EvolveError::Twin(other)),
                };

            // Save human-readable verified patch summary in scratch_dir.
            let summary_json = serialize_verified_patch(
                &patch,
                iter,
                staged_record.slot,
                staged_record.generation,
                &staged_record.sha256,
            );
            let _ = atomic_write(&scratch_dir.join("verified_patch.json"), summary_json.as_bytes());

            let ledger_entry_id = if let Some(ref ledger_dir) = cfg.ledger_dir {
                let store = LedgerStore::open_or_create(ledger_dir)?;
                let base_fp = compute_source_fingerprint(&cfg.source_dir)?;
                let focus_strs: Vec<String> = cfg
                    .focus_files
                    .iter()
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .collect();
                let entry = store.record_evolution(NewEvolutionRecord {
                    base_kervex_version: base_version,
                    base_source_fingerprint: base_fp,
                    goal: cfg.goal.clone(),
                    summary: patch.summary.clone(),
                    focus_files: focus_strs,
                    edits: patch.edits.clone(),
                    tests_passed: cfg.run_tests,
                    clippy_passed: !cfg.skip_clippy,
                    resulting_core_sha256: staged_record.sha256.clone(),
                    twin_generation: staged_record.generation,
                })?;
                Some(entry.id)
            } else {
                None
            };

            return Ok(CoreEvolveOutcome {
                staged_slot: staged_record.slot,
                staged_record,
                iterations_used: iter,
                summary: patch.summary.clone(),
                scratch_dir,
                edited_files,
                applied_patch: patch,
                ledger_entry_id,
            });
        }

        Err(EvolveError::MaxIterationsExceeded {
            max_iterations: cfg.max_iterations,
            last_feedback,
        })
    }
}

pub(crate) fn detect_default_developer_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("DEVELOPER_DIR") {
        if !dir.is_empty() {
            return Some(PathBuf::from(dir));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let clt = PathBuf::from("/Library/Developer/CommandLineTools");
        if clt.is_dir() {
            return Some(clt);
        }
    }
    None
}

pub(crate) fn read_package_version(source_dir: &Path) -> Result<String, EvolveError> {
    use crate::gate::json::{parse_json, JsonValue};

    require_source_path(source_dir)?;
    let path = source_dir.join("Cargo.toml");
    let invalid = |message: &str| EvolveError::InvalidConfig(format!("{}: {message}", path.display()));
    let mut raw = String::new();
    open_regular(&path, false, false)
        .and_then(|mut file| file.read_to_string(&mut raw))
        .map_err(|e| invalid(&e.to_string()))?;
    require_package_version_declaration(&raw).map_err(invalid)?;

    let canonical = path.canonicalize().map_err(|e| invalid(&e.to_string()))?;
    let manifest = canonical.to_str().ok_or_else(|| invalid("manifest path is not UTF-8"))?;
    let spec = ProcSpec::new("cargo")
        .args(["metadata", "--offline", "--no-deps", "--format-version=1", "--manifest-path", manifest])
        .env_allowlist(["PATH", "HOME", "TMPDIR", "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN"])
        .env("RUSTUP_AUTO_INSTALL", "0")
        .timeout_ms(DEFAULT_EVOLVE_CARGO_TIMEOUT_MS);
    let result = proc_run(&spec).map_err(|e| invalid(&e.to_string()))?;
    if result.timed_out || result.exit_code != Some(0) {
        let detail = sanitize_untrusted_text(&String::from_utf8_lossy(&result.stderr), MAX_FEEDBACK_CHARS);
        return Err(invalid(&format!("cargo metadata failed (exit={:?}, timeout={}): {detail}", result.exit_code, result.timed_out)));
    }
    let json = parse_json(std::str::from_utf8(&result.stdout).map_err(|e| invalid(&e.to_string()))?)
        .map_err(|e| invalid(&e))?;
    json.get("packages")
        .and_then(JsonValue::as_array)
        .and_then(|packages| packages.iter().find(|pkg| pkg.get("manifest_path").and_then(JsonValue::as_str) == Some(manifest)))
        .and_then(|pkg| pkg.get("version"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
        .ok_or_else(|| invalid("Cargo did not report a package version for this manifest"))
}

fn require_source_path(path: &Path) -> Result<(), EvolveError> {
    if path.as_os_str().is_empty() {
        return Err(EvolveError::InvalidConfig("source path must not be empty".into()));
    }
    Ok(())
}

// Admit only a direct version declaration in an unambiguous, single-line package
// stanza. Cargo still validates the manifest and the version's TOML/SemVer syntax.
fn require_package_version_declaration(raw: &str) -> Result<(), &'static str> {
    const AMBIGUOUS: &str = "ambiguous TOML before or inside [package]; only understood single-line declarations are accepted";
    let mut package = false;
    let mut has_version = false;
    for line in raw.lines() {
        let line = single_line_toml(line).ok_or(AMBIGUOUS)?.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(section) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if package {
                break;
            }
            package = matches!(section.trim(), "package" | "\"package\"" | "'package'");
        } else if package {
            let (key, value) = line.split_once('=').ok_or(AMBIGUOUS)?;
            let key = key.trim();
            let key = ['"', '\''].into_iter()
                .find_map(|q| key.strip_prefix(q).and_then(|s| s.strip_suffix(q)))
                .unwrap_or(key);
            if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
                return Err(AMBIGUOUS);
            }
            if key == "version" {
                let value = value.trim();
                if has_version || value.len() < 2 || !value.starts_with('"') || !value.ends_with('"') {
                    return Err("[package] version must be a single direct basic string");
                }
                has_version = true;
            }
        }
    }
    has_version.then_some(()).ok_or("an explicit [package] version is required")
}

// Reject rather than continue if a line could consume tokens on subsequent
// lines, including before [package] where one could hide a fake table header.
fn single_line_toml(line: &str) -> Option<&str> {
    let mut chars = line.char_indices();
    let mut quote = None;
    let mut closing = Vec::new();
    while let Some((i, ch)) = chars.next() {
        if let Some(q) = quote {
            if ch == '\\' && q == '"' {
                chars.next()?;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '#' => return closing.is_empty().then_some(&line[..i]),
            '"' | '\'' => {
                if line[i + 1..].starts_with(if ch == '"' { "\"\"" } else { "''" }) {
                    return None;
                }
                quote = Some(ch);
            }
            '[' => closing.push(']'),
            '{' => closing.push('}'),
            ']' | '}' if closing.pop() != Some(ch) => return None,
            _ => {}
        }
    }
    (quote.is_none() && closing.is_empty()).then_some(line)
}

pub(crate) fn snapshot_source_tree(source_dir: &Path, scratch_dir: &Path) -> Result<(), EvolveError> {
    std::fs::create_dir_all(scratch_dir)?;

    for file_name in ["Cargo.toml", "Cargo.lock", "LICENSE", "README.md"] {
        let src = source_dir.join(file_name);
        if src.is_file() {
            std::fs::copy(&src, scratch_dir.join(file_name))?;
        }
    }
    for dir_name in ["src", "tests", "slots"] {
        let src = source_dir.join(dir_name);
        if src.is_dir() {
            copy_dir_recursive(&src, &scratch_dir.join(dir_name))?;
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), EvolveError> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if ignored_snapshot_entry(&name) {
            continue;
        }
        let ty = entry.file_type()?;
        let dst_path = dst.join(&name);
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path)?;
        } else if ty.is_file() {
            std::fs::copy(entry.path(), dst_path)?;
        }
    }
    Ok(())
}

fn ignored_snapshot_entry(name: &std::ffi::OsStr) -> bool {
    name == ".mukoz" || name == "target" || name == ".git"
}

pub(crate) fn restore_backups(
    scratch_dir: &Path,
    backups: &mut BTreeMap<PathBuf, Vec<u8>>,
) -> Result<(), EvolveError> {
    for (rel, bytes) in backups.iter() {
        let mut file = editable_file(scratch_dir, rel)?;
        replace_contents(&mut file, bytes)?;
    }
    backups.clear();
    Ok(())
}

fn editable_file(root: &Path, rel: &Path) -> Result<std::fs::File, EvolveError> {
    validate_editable_path(&rel.to_string_lossy())?;
    Ok(open_regular(&workspace_member(root, rel)?, true, false)?)
}

fn workspace_member(root: &Path, rel: &Path) -> Result<PathBuf, EvolveError> {
    let mut path = root.to_path_buf();
    for component in rel.components() {
        let name = component.as_os_str();
        if !std::fs::read_dir(&path)?.any(|entry| entry.is_ok_and(|e| e.file_name() == name)) {
            return Err(EvolveError::ForbiddenPath {
                path: rel.display().to_string(),
                reason: "path must use exact enumerated on-disk spelling".into(),
            });
        }
        path.push(name);
        if std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err(EvolveError::ForbiddenPath {
                path: rel.display().to_string(),
                reason: "source symlink redirection is forbidden".into(),
            });
        }
    }
    Ok(path)
}

fn read_focus_file(root: &Path, rel: &Path) -> Result<String, EvolveError> {
    let read = || -> Result<String, EvolveError> {
        let mut content = String::new();
        open_regular(&workspace_member(root, rel)?, false, false)?.read_to_string(&mut content)?;
        Ok(content)
    };
    read().map_err(|err| EvolveError::InvalidConfig(format!("focus file {}: {err}", rel.display())))
}

fn replace_contents(file: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    file.write_all(bytes)?;
    file.set_len(bytes.len() as u64)
}

pub(crate) fn apply_patch_in_scratch(
    scratch_dir: &Path,
    patch: &CorePatch,
    backups: &mut BTreeMap<PathBuf, Vec<u8>>,
) -> Result<Vec<PathBuf>, EvolveError> {
    let mut edited = BTreeSet::new();

    for edit in &patch.edits {
        let rel = validate_editable_path(&edit.path)?;
        let abs = scratch_dir.join(&rel);
        if !abs.is_file() {
            return Err(EvolveError::PatchApplyFailed {
                path: edit.path.clone(),
                detail: "target file does not exist in scratch snapshot".to_string(),
            });
        }

        let mut file = editable_file(scratch_dir, &rel)?;
        let mut original_bytes = Vec::new();
        file.read_to_end(&mut original_bytes)?;
        backups
            .entry(rel.clone())
            .or_insert_with(|| original_bytes.clone());

        let text = String::from_utf8(original_bytes).map_err(|_| EvolveError::PatchApplyFailed {
            path: edit.path.clone(),
            detail: "target file is not valid UTF-8".to_string(),
        })?;

        let match_count = text.matches(&edit.find).count();
        if match_count == 0 {
            return Err(EvolveError::PatchApplyFailed {
                path: edit.path.clone(),
                detail: "search hunk (`find`) was not found in target file".to_string(),
            });
        }
        if match_count > 1 {
            return Err(EvolveError::PatchApplyFailed {
                path: edit.path.clone(),
                detail: format!(
                    "search hunk (`find`) matched {match_count} locations; provide more surrounding context"
                ),
            });
        }

        let updated = text.replacen(&edit.find, &edit.replace, 1);
        replace_contents(&mut file, updated.as_bytes())?;
        edited.insert(rel);
    }

    Ok(edited.into_iter().collect())
}

pub(crate) fn run_cargo(
    scratch_dir: &Path,
    args: &[&str],
    timeout_ms: u64,
    developer_dir: Option<&Path>,
) -> Result<(), String> {
    let scratch_dir = std::fs::canonicalize(scratch_dir).map_err(|e| e.to_string())?;
    let home = PrivateDir::new(&scratch_dir, "verify-home").map_err(|e| e.to_string())?;
    let original_home = std::env::var_os("HOME").map(PathBuf::from);
    let mut tool_homes = Vec::new();
    for (key, default) in [("RUSTUP_HOME", ".rustup"), ("CARGO_HOME", ".cargo")] {
        if let Some(path) = std::env::var_os(key)
            .map(PathBuf::from)
            .or_else(|| original_home.as_ref().map(|h| h.join(default)))
        {
            tool_homes.push((key, path));
        }
    }
    let mut spec = ProcSpec::new("cargo")
        .args(args.iter().copied())
        .working_dir(&scratch_dir)
        .env_allowlist(["PATH", "USER", "DEVELOPER_DIR", "SDKROOT"])
        .env("HOME", home.0.to_string_lossy())
        .env("KERVEX_HOME", home.0.join("kervex").to_string_lossy())
        .env(
            "KERVEX_TWIN_STATE",
            home.0.join("kervex/twin").to_string_lossy(),
        )
        .env("TMPDIR", home.0.to_string_lossy())
        .env(
            "CARGO_TARGET_DIR",
            scratch_dir.join("target").to_string_lossy(),
        )
        .env("CARGO_NET_OFFLINE", "true")
        .timeout_ms(timeout_ms)
        .max_stdout_bytes(2 * 1024 * 1024)
        .max_stderr_bytes(2 * 1024 * 1024);

    for (key, path) in tool_homes {
        spec = spec.env(key, path.to_string_lossy());
    }

    if let Some(dev_dir) = developer_dir {
        spec = spec.env("DEVELOPER_DIR", dev_dir.to_string_lossy().into_owned());
    }

    let res = proc_run(&spec).map_err(|e| format!("failed to run cargo: {e}"))?;
    if res.timed_out {
        return Err(format!("cargo timed out after {timeout_ms} ms"));
    }
    if res.exit_code != Some(0) {
        let stderr = String::from_utf8_lossy(&res.stderr);
        let stdout = String::from_utf8_lossy(&res.stdout);
        let combined = format!(
            "exit={:?}\n--- stderr ---\n{}\n--- stdout ---\n{}",
            res.exit_code,
            stderr.trim(),
            stdout.trim()
        );
        return Err(sanitize_untrusted_text(&combined, MAX_FEEDBACK_CHARS));
    }
    Ok(())
}

fn collect_editable_workspace_files(scratch_dir: &Path) -> Vec<(String, usize)> {
    let mut files = Vec::new();
    for root in ["src", "tests"] {
        let dir = scratch_dir.join(root);
        if dir.is_dir() {
            collect_rs_files_recursive(scratch_dir, &dir, &mut files);
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

fn collect_rs_files_recursive(base: &Path, dir: &Path, out: &mut Vec<(String, usize)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ty) = entry.file_type() else {
            continue;
        };
        if ty.is_dir() {
            collect_rs_files_recursive(base, &path, out);
        } else if ty.is_file() {
            let Ok(rel) = path.strip_prefix(base) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if validate_editable_path(&rel_str).is_ok() {
                let lines = std::fs::read_to_string(&path)
                    .map(|s| s.lines().count())
                    .unwrap_or(0);
                out.push((rel_str, lines));
            }
        }
    }
}

fn build_evolve_prompt(
    scratch_dir: &Path,
    cfg: &CoreEvolveConfig,
    stacked_summaries: &[String],
    focus_files: &[(&PathBuf, String)],
) -> String {
    let mut out = String::new();
    out.push_str("You are evolving the Kervex Trusted Core Rust codebase inside an isolated Twin Core scratch workspace.\n\n");
    out.push_str("[Evolution Goal]\n");
    out.push_str(cfg.goal.trim());
    if !stacked_summaries.is_empty() {
        out.push_str("\n\n[Stacked Prior User Evolutions Already Applied in This Scratch]\n");
        for item in stacked_summaries {
            out.push_str(&format!("- {item}\n"));
        }
    }
    out.push_str("\n\n[Immutable Boundary Rules]\n");
    out.push_str("- You may ONLY edit existing `.rs` files under `src/` or `tests/`.\n");
    out.push_str(&format!(
        "- NEVER edit protected files: {}; protected directories: {}.\n",
        FORBIDDEN_EXACT_PATHS.join(", "), FORBIDDEN_PREFIXES.join(", ")
    ));
    out.push_str("- Keep zero external crate dependencies (`std` only) and zero `clippy -D warnings` issues.\n\n");
    out.push_str("[Execution Guidance]\n");
    out.push_str("- Your working directory (`cwd`) is the isolated scratch copy of the repository.\n");
    out.push_str("- Read ONLY the specific target files you need; do not run shell commands that mutate files or require interactive approval.\n");
    out.push_str("- Return a concise `KERVEX_CORE_PATCH: {...}` JSON object with small, exact search-and-replace hunks.\n");

    let workspace_files = collect_editable_workspace_files(scratch_dir);
    if !workspace_files.is_empty() {
        out.push_str("\n[Editable Workspace Files]\n");
        for (rel, line_count) in workspace_files {
            out.push_str(&format!("- {rel} ({line_count} lines)\n"));
        }
    }

    out.push_str("\n[Output Format]\n");
    out.push_str("Respond with a single `KERVEX_CORE_PATCH:` JSON object containing exact unique search-and-replace hunks:\n");
    out.push_str("KERVEX_CORE_PATCH: {\"summary\":\"short description\",\"edits\":[{\"path\":\"src/example.rs\",\"find\":\"exact existing lines\",\"replace\":\"updated lines\"}]}\n");

    if !focus_files.is_empty() {
        out.push_str("\n[Focus Files]\n");
        for (rel, content) in focus_files {
            out.push_str(&format!("\n--- {} ---\n", rel.display()));
            if content.chars().count() > MAX_FOCUS_FILE_CHARS {
                let snippet: String = content.chars().take(MAX_FOCUS_FILE_CHARS).collect();
                out.push_str(&snippet);
                out.push_str("\n...[truncated]...\n");
            } else {
                out.push_str(content);
                if !content.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
    }

    out
}

fn serialize_verified_patch(
    patch: &CorePatch,
    iterations_used: usize,
    staged_slot: CoreSlot,
    generation: u64,
    sha256: &str,
) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"summary\":");
    write_json_str(&patch.summary, &mut out);
    out.push_str(",\"iterations_used\":");
    out.push_str(&iterations_used.to_string());
    out.push_str(",\"staged_slot\":");
    write_json_str(staged_slot.as_str(), &mut out);
    out.push_str(",\"generation\":");
    out.push_str(&generation.to_string());
    out.push_str(",\"sha256\":");
    write_json_str(sha256, &mut out);
    out.push_str(",\"edits\":[");
    for (i, e) in patch.edits.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"path\":");
        write_json_str(&e.path, &mut out);
        out.push_str(",\"find\":");
        write_json_str(&e.find, &mut out);
        out.push_str(",\"replace\":");
        write_json_str(&e.replace, &mut out);
        out.push('}');
    }
    out.push_str("]}\n");
    out
}

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

// ---------------------------------------------------------------------------
// Minimal Pure-Std RFC 8259 JSON Parser for KERVEX_CORE_PATCH
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool,
    Number,
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut p = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let v = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing bytes".to_string());
    }
    Ok(v)
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > 64 {
            return Err("max depth exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(JsonValue::Bool)
            }
            Some(b'f') if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(JsonValue::Bool)
            }
            Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(JsonValue::Null)
            }
            Some(b'-' | b'0'..=b'9') => {
                while let Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') = self.peek() {
                    self.pos += 1;
                }
                Ok(JsonValue::Number)
            }
            _ => Err(format!("unexpected token at offset {}", self.pos)),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected string key".to_string());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':'".to_string());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("expected ',' or ']'".to_string()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| "eof in escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("truncated \\u".to_string());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "bad utf8")?;
                            self.pos += 4;
                            let cp = u32::from_str_radix(hex, 16).map_err(|_| "bad hex")?;
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                            }
                        }
                        _ => return Err("unknown escape".to_string()),
                    }
                }
                c if c < 0x20 => return Err("unescaped control".to_string()),
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid utf8")?;
                    let ch = rest.chars().next().ok_or("eof")?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err("unterminated string".to_string())
    }
}
