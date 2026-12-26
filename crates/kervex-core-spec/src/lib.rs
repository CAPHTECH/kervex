//! Persistent boundary specification for `kervex-core`.
//!
//! `kervex-core` is the zero-dependency, zero-LLM, portable-POSIX library providing
//! Twin Core A/B handoff, Micro-Supervisor orchestration, crash-safe file/lock/process
//! primitives, FIPS 180-4 SHA-256 helpers, and minimal JSON/TOML codecs usable by both
//! Kervex and external Rust applications (such as Oritaku).
//!
//! # Resolved Phase A Decisions (approved for Phase B implementation)
//! - `[Q1]` `TwinProfile::oritaku()` uses `env_prefix: "ORITAKU_TWIN"`,
//!   `attestation_namespace: "oritaku-core-attestation"`,
//!   `self_test_args: ["doctor", "--offline"]`, `handoff_exit_code: 75`,
//!   `home_env_var: "ORITAKU_HOME"`.
//! - `[Q2]` `SafeFs` keeps generic associated handle types (`LockGuard`, `PrivateDirGuard`).
//! - `[Q3]` `TwinError::Os(CoreOsError)` stays platform-agnostic; `kervex-native` maps `PalError`.
//! - `[Q4]` `signal_ready_if_supervised` is fail-closed (`Result<ReadySignalOutcome, TwinError>`);
//!   `max_ready_token_bytes` defaults to `128`.
//! - `[Q5]` Cross-POSIX crash classification normalizes signals via `SignalKind`
//!   (`SIGBUS` 10 macOS / 7 Linux; exit `101` panic).
//! - `[Q6]` `TwinProfile::validate()` rejects blank fields, duplicate slot filenames,
//!   `handoff_exit_code` collisions with `0`/`1`/`2`/`101`, and path separators.
//! - `[Q7]` `commit_parents` resets lineage fail-closed on unreadable lines;
//!   `TwinJournalEvent` JSON codecs live in `kervex-core`.
//! - `[Q8]` `json`/`toml` AST lives in `kervex-core-spec`; parsers live in `kervex-core`.
//! - `[Q9]` `ProcessRunner` guarantees observable descendant cleanup on timeout/drop.
//! - `[Q10]` Lock ordering invariant is `state.lock` -> `supervisor.lock` -> `journal.lock`;
//!   preflight runs outside `state.lock` and skips `supervisor.lock` when `pending_slot.is_none()`.
//! - `[Q11]` Pure FIPS 180-4 SHA-256 stays behind `Sha256Hasher` (free helpers optional in impl).
//! - `[Q12]` Path layout/guards live in `kervex-core`; app-specific discovery stays in consumers.
//! - `[Q13]` Generic SafeFS/tail-repair/SHA-256 live in `kervex-core`; slot-specific
//!   `AuditJournal`/manifest live in `kervex-native`.
//!
//! Strictly `std`-only and `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

pub mod conformance;
pub mod json;
pub mod paths;
pub mod ports;
pub mod toml;
pub mod twin;

pub use json::{JsonCodec, JsonValue, SchemaToken};
pub use paths::{
    ExecutableResolver, PathGuardPort, TwinPaths, DEFAULT_ENV_HOME, DEFAULT_ENV_INSTALL_DIR,
};
pub use ports::{
    ChildExit, ChildProcess, Clock, CoreOsError, EnvSource, FileMeta, OsErrorKind,
    PreflightCheck, PreflightOutcome, ProcResult, ProcSpec, ProcessRunner, RandomSource, SafeFs,
    Sha256Hasher, SignalKind, StdioMode,
};
pub use toml::{TomlAssignment, TomlScanner};
pub use twin::{
    is_crash_outcome, CommitParents, CoreAttestationSpec, CoreSlot, CoreSlotRecord,
    PreflightPolicy, ReadySignalOutcome, ReadySignaler, SuperviseLoopOptions, SuperviseOutcome,
    TwinCoreEngine, TwinCoreState, TwinError, TwinJournalEvent, TwinProfile,
    DEFAULT_BOOT_TIMEOUT_MS, DEFAULT_CORE_ATTESTATION_NAMESPACE, DEFAULT_ENV_TWIN_GENERATION,
    DEFAULT_ENV_TWIN_READY_FILE, DEFAULT_ENV_TWIN_SLOT, DEFAULT_ENV_TWIN_STATE,
    DEFAULT_ENV_TWIN_TOKEN, DEFAULT_MAX_CAPTURE_BYTES, DEFAULT_MAX_HANDOFFS,
    DEFAULT_MAX_READY_TOKEN_BYTES, DEFAULT_MAX_RESTARTS, DEFAULT_SELF_TEST_TIMEOUT_MS,
    DEFAULT_TWIN_HANDOFF_EXIT_CODE, LOCK_ORDER,
};
