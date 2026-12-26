//! Persistent boundary specification for `kervex-evolve`.
//!
//! `kervex-evolve` is the zero-dependency, `unsafe`-free crate providing
//! pluggable `AgentBackend` synthesis adapters, fail-closed `BoundaryPolicy` /
//! `BoundaryGuard` protection, isolated `WorkspaceBuilder` execution,
//! generation-bound Evolution Ledger (v4), cumulative Core Self-Evolution Loop,
//! and intent-based upstream Core Upgrader with decoupled `UpgradeAssetHook`
//! usable by both Kervex and external Rust applications (such as Oritaku).
//!
//! # Resolved Phase A Decisions (`[QE1]`..`[QE12]` — approved)
//! - `[QE1]` **Resolved**: `AgentBackend` env var overrides and client identity
//!   are parameterized via `AgentEnvProfile` (`kervex()` / `oritaku()`).
//! - `[QE2]` **Resolved**: Kervex preset default model pins (`gpt-6.2-sol`,
//!   `claude-opus-5-5`, `gemini-4-neon-high`) remain documented defaults; external
//!   consumers override via config.
//! - `[QE3]` **Resolved**: `BoundaryPolicy::kervex_default()` protects all of
//!   `crates/`; external presets (e.g. `BoundaryPolicy::for_workspace_crates`)
//!   may explicitly allow `crates/<target>/src/` while keeping trust-root/manifest
//!   protections intact.
//! - `[QE4]` **Resolved**: ASCII case-folded denylist matching, exact on-disk
//!   directory entry spelling checks, and symlink rejection are mandatory across
//!   all platforms (`case_insensitive_denylist`, `require_exact_disk_spelling`,
//!   `reject_symlinks` are `true` on all standard presets).
//! - `[QE5]` **Resolved**: `ScratchGuard` excludes the root-level runtime dir
//!   specified by `BuildTarget::scratch_runtime_dir` (e.g. `".kervex"` for Kervex)
//!   and Cargo writes to sibling `<scratch>.target`.
//! - `[QE6]` **Resolved**: Strict single-line `[package] version` validation
//!   (`require_direct_package_version = true`) is required on Cargo build targets.
//! - `[QE7]` **Resolved**: Evolution Ledger v4 JSON wire format retains
//!   backward-compatible field names (`base_kervex_version`,
//!   `target_kervex_version`, `twin_state_dir`).
//! - `[QE8]` **Resolved**: Lineage adoption fails closed when `twin_journal.jsonl`
//!   is unreadable or lacks `BootCommitted` for the active generation, while
//!   leaving an unproven standby generation unadopted.
//! - `[QE9]` **Resolved**: `CoreEvolutionEngine` and `CoreUpgradeEngine` keep
//!   object-safe `&dyn` Port signatures, with `DEFAULT_EVOLVE_TURN_TIMEOUT_MS =
//!   600_000`, `DEFAULT_EVOLVE_CARGO_TIMEOUT_MS = 300_000`, and
//!   `DEFAULT_TIMEOUT_MS = 300_000`.
//! - `[QE10]` **Resolved**: Upstream `Absorption` ambiguity (deletion hunks,
//!   embedded `find` inside `replace`, and mixed partial absorption) is
//!   conservatively classified as `Absorption::Conflict` (fail-closed).
//! - `[QE11]` **Resolved**: `CodexTransport` / `CodexTransportFactory` stay in
//!   `kervex-evolve-spec` for in-memory protocol conformance tests.
//! - `[QE12]` **Resolved**: `UpgradeAssetHook::validate_targets(..., dry_run = true)`
//!   also performs write-root checks while guaranteeing zero disk mutation;
//!   `host_pal_id` lives on the native adapter struct (`OverlayAssetHook`).
//!
//! Strictly `std` + `kervex-core-spec` only and `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

pub mod agent;
pub mod boundary;
pub mod build;
pub mod conformance;
pub mod evolve;
pub mod ledger;
pub mod upgrade;

pub use agent::{
    AgentBackend, AgentEnvProfile, AgentError, AgyConfig, ApprovalPolicy, BackendCapabilities,
    BackendDescriptor, BackendFactory, BackendHealth, BackendKind, BackendRegistryPort,
    ClaudeConfig, CodexConfig, CodexTransport, CodexTransportFactory, SynthesisRequest,
    SynthesisResponse, DEFAULT_AGENT_JSON_DEPTH, DEFAULT_AGY_MODEL, DEFAULT_CLAUDE_MODEL,
    DEFAULT_CODEX_MODEL, DEFAULT_TIMEOUT_MS,
};
pub use boundary::{
    BoundaryGuard, BoundaryPolicy, CorePatch, FileEdit, PatchCodec,
    DEFAULT_KERVEX_FORBIDDEN_EXACT_PATHS, DEFAULT_KERVEX_FORBIDDEN_PREFIXES,
    DEFAULT_PATCH_JSON_DEPTH, DEFAULT_PATCH_MARKER,
};
pub use build::{
    BuildArtifact, BuildTarget, CargoBuildRequest, CargoCommandKind, WorkspaceBuilder,
    WorkspaceFileEntry, DEFAULT_EVOLVE_CARGO_TIMEOUT_MS, DEFAULT_EVOLVE_MAX_ITERATIONS,
    DEFAULT_EVOLVE_TURN_TIMEOUT_MS, DEFAULT_MAX_FEEDBACK_CHARS, DEFAULT_MAX_FOCUS_FILE_CHARS,
};
pub use evolve::{CoreEvolutionEngine, CoreEvolveConfig, CoreEvolveOutcome, EvolveError};
pub use ledger::{
    AdmittedLedgerState, EvolutionEntry, EvolutionLedger, EvolutionLedgerPort, EvolutionStatus,
    LedgerError, LedgerSnapshot, NewEvolutionRecord, RebaseRecord, LEDGER_SCHEMA_VERSION,
    LEDGER_WIRE_BASE_VERSION, LEDGER_WIRE_TARGET_VERSION, LEDGER_WIRE_TWIN_STATE_DIR,
    UNKNOWN_BASELINE,
};
pub use upgrade::{
    Absorption, AssetSyncEntry, AssetSyncStatus, CoreUpgradeEngine, EntryUpgradeAction,
    EntryUpgradeResult, NoopUpgradeAssetHook, UpgradeAssetHook, UpgradeConfig, UpgradeError,
    UpgradeMode, UpgradeOutcome,
};
