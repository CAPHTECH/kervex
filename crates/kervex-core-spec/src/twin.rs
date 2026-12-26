//! Twin Core A/B Handoff and Micro-Supervisor boundary definitions.
//!
//! Derived from `src/twin.rs`, `src/bin/kervex-supervisor.rs`, `src/main.rs`,
//! and `docs/TWIN_CORE.md`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::ports::{CoreOsError, EnvSource, SafeFs, SignalKind};

// ---------------------------------------------------------------------------
// Wire-compatibility defaults for `TwinProfile::kervex()`
// ---------------------------------------------------------------------------

pub const DEFAULT_ENV_TWIN_SLOT: &str = "KERVEX_TWIN_SLOT";
pub const DEFAULT_ENV_TWIN_GENERATION: &str = "KERVEX_TWIN_GENERATION";
pub const DEFAULT_ENV_TWIN_READY_FILE: &str = "KERVEX_TWIN_READY_FILE";
pub const DEFAULT_ENV_TWIN_TOKEN: &str = "KERVEX_TWIN_TOKEN";
pub const DEFAULT_ENV_TWIN_STATE: &str = "KERVEX_TWIN_STATE";
pub const DEFAULT_ENV_TWIN_INSTALL_DIR: &str = "KERVEX_TWIN_INSTALL_DIR";

pub const DEFAULT_CORE_ATTESTATION_NAMESPACE: &str = "kervex-core-attestation";
pub const DEFAULT_SELF_TEST_TIMEOUT_MS: u64 = 15_000;
pub const DEFAULT_BOOT_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_TWIN_HANDOFF_EXIT_CODE: i32 = 75;
pub const DEFAULT_MAX_HANDOFFS: usize = 4;
pub const DEFAULT_MAX_RESTARTS: usize = 3;
pub const DEFAULT_MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_READY_TOKEN_BYTES: usize = 128;

/// Mandatory advisory lock acquisition order (`[Q10]`):
/// `supervisor.lock` (non-blocking) -> `state.lock` -> `journal.lock` (innermost).
pub const LOCK_ORDER: [&str; 3] = ["supervisor.lock", "state.lock", "journal.lock"];

// ---------------------------------------------------------------------------
// TwinProfile — consumer parameterization (Kervex, Oritaku, etc.)
// ---------------------------------------------------------------------------

/// Parameterizes all application-specific wire strings, filenames, exit codes,
/// and default limits for Twin Core supervision so `kervex-core` can be embedded
/// unchanged by Kervex and external Rust applications (such as Oritaku).
///
/// Resolved rules (`[Q1]`, `[Q6]`):
/// - `TwinProfile::oritaku()` uses `env_prefix: "ORITAKU_TWIN"`,
///   `attestation_namespace: "oritaku-core-attestation"`,
///   `self_test_args: ["--version"]`, `handoff_exit_code: 75`,
///   `home_env_var: "ORITAKU_HOME"`.
/// - `TwinCoreEngine::validate_profile` rejects blank fields, duplicate slot
///   filenames, `handoff_exit_code` collisions with `0`/`1`/`2`/`101`, and
///   path separators (`/` or `\`) in filenames or `slots_dirname`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwinProfile {
    /// Human-readable application identifier (e.g. `"kervex"`, `"oritaku"`).
    pub app_name: String,
    /// Prefix for Twin Core environment variables (e.g. `"KERVEX_TWIN"`).
    pub env_prefix: String,
    /// Environment variable overriding the application's home directory.
    pub home_env_var: String,
    pub env_slot: String,
    pub env_generation: String,
    pub env_ready_file: String,
    pub env_token: String,
    pub env_state: String,
    pub env_install_dir: String,
    /// CLI arguments passed to a staged candidate during preflight self-test.
    pub self_test_args: Vec<String>,
    /// Default OpenSSH `ssh-keygen -Y verify -n <namespace>` namespace.
    pub attestation_namespace: String,
    /// Exit code signaling an explicit A/B handoff request when a pending slot is staged.
    pub handoff_exit_code: i32,
    /// Base binary filename for Slot A (staged candidates append `-<generation>`).
    pub slot_a_filename: String,
    /// Base binary filename for Slot B (staged candidates append `-<generation>`).
    pub slot_b_filename: String,
    pub state_filename: String,
    pub journal_filename: String,
    pub state_lock_filename: String,
    pub supervisor_lock_filename: String,
    pub journal_lock_filename: String,
    pub slots_dirname: String,
    pub default_self_test_timeout_ms: u64,
    pub default_boot_timeout_ms: u64,
    pub default_max_handoffs: usize,
    pub default_max_restarts: usize,
    pub max_capture_bytes: usize,
    pub max_ready_token_bytes: usize,
    /// Optional exit code treated as a CLI usage/environment error rather than a
    /// candidate failure during a pending boot (keeps `pending_slot` intact without
    /// promoting or rolling back).
    pub usage_exit_code: Option<i32>,
    /// Extra ambient environment variable names permitted during preflight/attestation.
    pub preflight_env_allowlist: Vec<String>,
}

impl TwinProfile {
    /// Default Kervex profile preserving 100% wire compatibility with `src/twin.rs`.
    pub fn kervex() -> Self {
        Self {
            app_name: "kervex".to_string(),
            env_prefix: "KERVEX_TWIN".to_string(),
            home_env_var: "KERVEX_HOME".to_string(),
            env_slot: DEFAULT_ENV_TWIN_SLOT.to_string(),
            env_generation: DEFAULT_ENV_TWIN_GENERATION.to_string(),
            env_ready_file: DEFAULT_ENV_TWIN_READY_FILE.to_string(),
            env_token: DEFAULT_ENV_TWIN_TOKEN.to_string(),
            env_state: DEFAULT_ENV_TWIN_STATE.to_string(),
            env_install_dir: DEFAULT_ENV_TWIN_INSTALL_DIR.to_string(),
            self_test_args: vec!["self-test".to_string()],
            attestation_namespace: DEFAULT_CORE_ATTESTATION_NAMESPACE.to_string(),
            handoff_exit_code: DEFAULT_TWIN_HANDOFF_EXIT_CODE,
            slot_a_filename: "core-a".to_string(),
            slot_b_filename: "core-b".to_string(),
            state_filename: "twin_state.json".to_string(),
            journal_filename: "twin_journal.jsonl".to_string(),
            supervisor_lock_filename: LOCK_ORDER[0].to_string(),
            state_lock_filename: LOCK_ORDER[1].to_string(),
            journal_lock_filename: LOCK_ORDER[2].to_string(),
            slots_dirname: "slots".to_string(),
            default_self_test_timeout_ms: DEFAULT_SELF_TEST_TIMEOUT_MS,
            default_boot_timeout_ms: DEFAULT_BOOT_TIMEOUT_MS,
            default_max_handoffs: DEFAULT_MAX_HANDOFFS,
            default_max_restarts: DEFAULT_MAX_RESTARTS,
            max_capture_bytes: DEFAULT_MAX_CAPTURE_BYTES,
            max_ready_token_bytes: DEFAULT_MAX_READY_TOKEN_BYTES,
            usage_exit_code: None,
            preflight_env_allowlist: vec!["PATH".to_string(), "MUKOZ_EMU".to_string()],
        }
    }

    /// Second-consumer profile for Oritaku (`[Q1]`).
    pub fn oritaku() -> Self {
        Self {
            app_name: "oritaku".to_string(),
            env_prefix: "ORITAKU_TWIN".to_string(),
            home_env_var: "ORITAKU_HOME".to_string(),
            env_slot: "ORITAKU_TWIN_SLOT".to_string(),
            env_generation: "ORITAKU_TWIN_GENERATION".to_string(),
            env_ready_file: "ORITAKU_TWIN_READY_FILE".to_string(),
            env_token: "ORITAKU_TWIN_TOKEN".to_string(),
            env_state: "ORITAKU_TWIN_STATE".to_string(),
            env_install_dir: "ORITAKU_TWIN_INSTALL_DIR".to_string(),
            self_test_args: vec!["--version".to_string()],
            attestation_namespace: "oritaku-core-attestation".to_string(),
            handoff_exit_code: DEFAULT_TWIN_HANDOFF_EXIT_CODE,
            slot_a_filename: "core-a".to_string(),
            slot_b_filename: "core-b".to_string(),
            state_filename: "twin_state.json".to_string(),
            journal_filename: "twin_journal.jsonl".to_string(),
            supervisor_lock_filename: LOCK_ORDER[0].to_string(),
            state_lock_filename: LOCK_ORDER[1].to_string(),
            journal_lock_filename: LOCK_ORDER[2].to_string(),
            slots_dirname: "slots".to_string(),
            default_self_test_timeout_ms: DEFAULT_SELF_TEST_TIMEOUT_MS,
            default_boot_timeout_ms: DEFAULT_BOOT_TIMEOUT_MS,
            default_max_handoffs: DEFAULT_MAX_HANDOFFS,
            default_max_restarts: DEFAULT_MAX_RESTARTS,
            max_capture_bytes: DEFAULT_MAX_CAPTURE_BYTES,
            max_ready_token_bytes: DEFAULT_MAX_READY_TOKEN_BYTES,
            usage_exit_code: Some(2),
            preflight_env_allowlist: vec!["PATH".to_string()],
        }
    }

    /// Return the base binary filename for `slot`.
    pub fn slot_filename(&self, slot: CoreSlot) -> &str {
        match slot {
            CoreSlot::A => &self.slot_a_filename,
            CoreSlot::B => &self.slot_b_filename,
        }
    }

    /// Return the staged binary filename for `slot` and `generation`
    /// (`<slot_filename>-<generation>`), guaranteed not to collide with prior records.
    pub fn staged_slot_filename(&self, slot: CoreSlot, generation: u64) -> String {
        format!("{}-{generation}", self.slot_filename(slot))
    }

    /// Return the mandatory advisory lock acquisition order for this profile.
    pub fn lock_order(&self) -> [&str; 3] {
        [
            &self.supervisor_lock_filename,
            &self.state_lock_filename,
            &self.journal_lock_filename,
        ]
    }
}

// ---------------------------------------------------------------------------
// Core Slot & State Types
// ---------------------------------------------------------------------------

/// Symmetric A/B Core binary slot managed by the Micro-Supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoreSlot {
    A,
    B,
}

impl CoreSlot {
    pub const fn other(self) -> Self {
        match self {
            CoreSlot::A => CoreSlot::B,
            CoreSlot::B => CoreSlot::A,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            CoreSlot::A => "A",
            CoreSlot::B => "B",
        }
    }

    pub const fn index(self) -> usize {
        match self {
            CoreSlot::A => 0,
            CoreSlot::B => 1,
        }
    }
}

impl fmt::Display for CoreSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CoreSlot {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "A" | "CORE-A" | "SLOT-A" => Ok(CoreSlot::A),
            "B" | "CORE-B" | "SLOT-B" => Ok(CoreSlot::B),
            other => Err(format!(
                "invalid core slot '{other}' (expected 'A' or 'B')"
            )),
        }
    }
}

/// Immutable provenance record for one A/B Core slot binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreSlotRecord {
    pub slot: CoreSlot,
    pub binary_path: PathBuf,
    pub sha256: String,
    pub generation: u64,
    pub staged_at_unix_ms: u64,
    pub committed_at_unix_ms: Option<u64>,
    pub description: String,
}

/// Crash-safe persistent state manifest for Twin Core (`twin_state.json`).
///
/// Invariants enforced by `load_state` / `TwinCoreEngine`:
/// - `active_record()` is `Some` and has `committed_at_unix_ms.is_some()`.
/// - `pending_slot != Some(active_slot)`.
/// - If `pending_slot` is `Some(s)`, `slot_record(s)` is `Some` with `committed_at_unix_ms.is_none()`.
/// - Each present record's `binary_path` equals either `<slots>/<slot_filename>` or
///   `<slots>/<slot_filename>-<generation>`, with no symlink redirection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwinCoreState {
    pub active_slot: CoreSlot,
    pub pending_slot: Option<CoreSlot>,
    pub slot_a: Option<CoreSlotRecord>,
    pub slot_b: Option<CoreSlotRecord>,
    pub total_promotions: u64,
    pub total_rollbacks: u64,
    pub last_event: String,
}

impl TwinCoreState {
    pub fn slot_record(&self, slot: CoreSlot) -> Option<&CoreSlotRecord> {
        match slot {
            CoreSlot::A => self.slot_a.as_ref(),
            CoreSlot::B => self.slot_b.as_ref(),
        }
    }

    pub fn active_record(&self) -> Option<&CoreSlotRecord> {
        self.slot_record(self.active_slot)
    }

    pub fn standby_slot(&self) -> CoreSlot {
        self.active_slot.other()
    }
}

/// Committed generation `(generation, sha256)` mapped to the committed generation
/// that was active immediately before it (`None` for an `Initialized` root),
/// replayed from the unauthenticated Twin journal.
///
/// Fail-closed rule (`[Q7]`): a missing, inconsistent, or unreadable journal line
/// resets prior replay state so unproven lineages are omitted rather than guessed.
pub type CommitParents = BTreeMap<(u64, String), Option<(u64, String)>>;

/// Events written to `twin_journal.jsonl` (unauthenticated: no hash chain or sequence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TwinJournalEvent {
    Initialized {
        slot: CoreSlot,
        generation: u64,
        sha256: String,
        description: String,
    },
    CandidateStaged {
        slot: CoreSlot,
        generation: u64,
        sha256: String,
        description: String,
    },
    PreflightPassed {
        slot: CoreSlot,
        generation: u64,
        sha256: String,
        checks: String,
    },
    PreflightFailed {
        slot: CoreSlot,
        generation: u64,
        reason: String,
    },
    BootStarted {
        slot: CoreSlot,
        generation: u64,
        is_pending: bool,
    },
    BootCommitted {
        slot: CoreSlot,
        generation: u64,
        previous_slot: CoreSlot,
        sha256: String,
    },
    BootRolledBack {
        failed_slot: CoreSlot,
        active_slot: CoreSlot,
        active_generation: u64,
        reason: String,
    },
    ManualRollback {
        from_slot: CoreSlot,
        to_slot: CoreSlot,
        to_generation: u64,
    },
    RuntimeCrashRolledBack {
        crashed_slot: CoreSlot,
        rolled_back_to: CoreSlot,
        exit_code: i32,
        restart_count: usize,
        timestamp_unix_ms: u64,
    },
    RuntimeCrashRestarted {
        slot: CoreSlot,
        exit_code: i32,
        restart_count: usize,
        timestamp_unix_ms: u64,
    },
}

impl TwinJournalEvent {
    pub const fn kind(&self) -> &'static str {
        match self {
            TwinJournalEvent::Initialized { .. } => "Initialized",
            TwinJournalEvent::CandidateStaged { .. } => "CandidateStaged",
            TwinJournalEvent::PreflightPassed { .. } => "PreflightPassed",
            TwinJournalEvent::PreflightFailed { .. } => "PreflightFailed",
            TwinJournalEvent::BootStarted { .. } => "BootStarted",
            TwinJournalEvent::BootCommitted { .. } => "BootCommitted",
            TwinJournalEvent::BootRolledBack { .. } => "BootRolledBack",
            TwinJournalEvent::ManualRollback { .. } => "ManualRollback",
            TwinJournalEvent::RuntimeCrashRolledBack { .. } => "RuntimeCrashRolledBack",
            TwinJournalEvent::RuntimeCrashRestarted { .. } => "RuntimeCrashRestarted",
        }
    }
}

// ---------------------------------------------------------------------------
// Preflight & Supervision Policies
// ---------------------------------------------------------------------------

/// Optional OpenSSH `ssh-keygen -Y verify` attestation specification for candidate Core binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreAttestationSpec {
    pub signature_path: PathBuf,
    pub allowed_signers_path: PathBuf,
    pub signer_identity: String,
    pub namespace: String,
}

impl CoreAttestationSpec {
    pub fn new(
        signature_path: impl Into<PathBuf>,
        allowed_signers_path: impl Into<PathBuf>,
        signer_identity: impl Into<String>,
    ) -> Self {
        Self {
            signature_path: signature_path.into(),
            allowed_signers_path: allowed_signers_path.into(),
            signer_identity: signer_identity.into(),
            namespace: DEFAULT_CORE_ATTESTATION_NAMESPACE.to_string(),
        }
    }

    pub fn namespace(mut self, ns: impl Into<String>) -> Self {
        self.namespace = ns.into();
        self
    }
}

/// Preflight gate policy enforced during `TwinCoreEngine::stage_candidate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightPolicy {
    pub run_self_test: bool,
    pub self_test_timeout_ms: u64,
    pub attestation: Option<CoreAttestationSpec>,
    pub verify_sha256_before_launch: bool,
}

impl Default for PreflightPolicy {
    fn default() -> Self {
        Self {
            run_self_test: true,
            self_test_timeout_ms: DEFAULT_SELF_TEST_TIMEOUT_MS,
            attestation: None,
            verify_sha256_before_launch: true,
        }
    }
}

impl PreflightPolicy {
    pub fn run_self_test(mut self, enable: bool) -> Self {
        self.run_self_test = enable;
        self
    }

    pub fn self_test_timeout_ms(mut self, ms: u64) -> Self {
        self.self_test_timeout_ms = ms;
        self
    }

    pub fn attestation(mut self, spec: CoreAttestationSpec) -> Self {
        self.attestation = Some(spec);
        self
    }

    pub fn verify_sha256_before_launch(mut self, enable: bool) -> Self {
        self.verify_sha256_before_launch = enable;
        self
    }
}

/// Options controlling `TwinCoreEngine::supervise_loop`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuperviseLoopOptions {
    pub boot_timeout_ms: u64,
    pub follow_handoff: bool,
    pub max_handoffs: usize,
    pub auto_recover: bool,
    pub max_restarts: usize,
    pub interactive: bool,
}

impl Default for SuperviseLoopOptions {
    fn default() -> Self {
        Self {
            boot_timeout_ms: DEFAULT_BOOT_TIMEOUT_MS,
            follow_handoff: false,
            max_handoffs: DEFAULT_MAX_HANDOFFS,
            auto_recover: false,
            max_restarts: DEFAULT_MAX_RESTARTS,
            interactive: false,
        }
    }
}

impl SuperviseLoopOptions {
    pub fn boot_timeout_ms(mut self, ms: u64) -> Self {
        self.boot_timeout_ms = ms;
        self
    }

    pub fn follow_handoff(mut self, enable: bool) -> Self {
        self.follow_handoff = enable;
        self
    }

    pub fn max_handoffs(mut self, max: usize) -> Self {
        self.max_handoffs = max;
        self
    }

    pub fn auto_recover(mut self, enable: bool) -> Self {
        self.auto_recover = enable;
        self
    }

    pub fn max_restarts(mut self, max: usize) -> Self {
        self.max_restarts = max;
        self
    }

    pub fn interactive(mut self, enable: bool) -> Self {
        self.interactive = enable;
        self
    }
}

/// Structured outcome returned by `supervise_launch` and `supervise_loop`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuperviseOutcome {
    ActiveRan {
        slot: CoreSlot,
        generation: u64,
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    Promoted {
        slot: CoreSlot,
        generation: u64,
        previous_slot: CoreSlot,
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    RolledBackToActive {
        failed_slot: CoreSlot,
        active_slot: CoreSlot,
        active_generation: u64,
        failure_reason: String,
        fallback_exit_code: i32,
        fallback_stdout: String,
        fallback_stderr: String,
    },
}

/// Errors produced by `TwinCoreEngine` operations (`[Q3]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TwinError {
    NotInitialized(PathBuf),
    AlreadyInitialized(PathBuf),
    InvalidProfile(String),
    Io(String),
    StateCorrupt(String),
    PreflightFailed(String),
    AttestationFailed(String),
    DigestMismatch {
        slot: CoreSlot,
        expected: String,
        actual: String,
    },
    NoStandbySlot,
    FallbackFailed(String),
    Os(CoreOsError),
}

impl fmt::Display for TwinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TwinError::NotInitialized(dir) => {
                write!(f, "twin core state not initialized in {}", dir.display())
            }
            TwinError::AlreadyInitialized(dir) => {
                write!(f, "twin core state already initialized in {}", dir.display())
            }
            TwinError::InvalidProfile(msg) => write!(f, "invalid twin profile: {msg}"),
            TwinError::Io(msg) => write!(f, "twin core I/O error: {msg}"),
            TwinError::StateCorrupt(msg) => write!(f, "twin core state corrupt: {msg}"),
            TwinError::PreflightFailed(msg) => write!(f, "candidate preflight failed: {msg}"),
            TwinError::AttestationFailed(msg) => {
                write!(f, "candidate attestation verification failed: {msg}")
            }
            TwinError::DigestMismatch {
                slot,
                expected,
                actual,
            } => write!(
                f,
                "TOCTOU SHA-256 mismatch on Core Slot {slot}: expected={expected}, actual={actual}"
            ),
            TwinError::NoStandbySlot => {
                write!(
                    f,
                    "no previously committed standby Core slot available for rollback"
                )
            }
            TwinError::FallbackFailed(msg) => {
                write!(f, "fallback launch of active Core slot failed: {msg}")
            }
            TwinError::Os(err) => write!(f, "OS error: {err}"),
        }
    }
}

impl std::error::Error for TwinError {}

impl From<CoreOsError> for TwinError {
    fn from(err: CoreOsError) -> Self {
        TwinError::Os(err)
    }
}

// ---------------------------------------------------------------------------
// Readiness Handshake Contract (fail-closed per [Q4])
// ---------------------------------------------------------------------------

/// Outcome of attempting to signal post-initialization readiness to a supervisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadySignalOutcome {
    /// Either `env_ready_file` or `env_token` was unset or empty; process is unsupervised.
    Unsupervised,
    /// Readiness token was atomically written to the supervisor's ready file.
    Signaled { ready_file: PathBuf },
}

/// Fail-closed contract for Core-side readiness signaling (`[Q4]`).
///
/// Preconditions / postconditions:
/// - Called ONLY after argument admission and core initialization succeed,
///   before entering long-running service loops or finite work.
/// - Returns `Ok(ReadySignalOutcome::Unsupervised)` with zero writes when either
///   `profile.env_ready_file` or `profile.env_token` is unset or empty.
/// - Rejects tokens longer than `profile.max_ready_token_bytes` with `Err(_)`.
/// - Writes `<token>\n` atomically via `fs.atomic_write` and returns
///   `Ok(ReadySignalOutcome::Signaled { ready_file })`.
/// - Fails closed by propagating any `fs.atomic_write` error as `Err(_)`.
pub trait ReadySignaler {
    fn signal_ready_if_supervised<E: EnvSource, F: SafeFs>(
        &self,
        profile: &TwinProfile,
        env: &E,
        fs: &F,
    ) -> Result<ReadySignalOutcome, TwinError>;
}

// ---------------------------------------------------------------------------
// Crash Classification Helper ([Q5])
// ---------------------------------------------------------------------------

/// Default crash policy matching `src/twin.rs::is_crash`:
/// - Exit `101` (Rust panic) is a crash.
/// - Synchronous fault signals (`SIGILL`, `SIGTRAP`, `SIGABRT`, `SIGFPE`, `SIGBUS`, `SIGSEGV`)
///   are crashes.
/// - Termination signals (`SIGTERM`, `SIGKILL`, `SIGINT`, `SIGHUP`) and other exit codes are NOT.
pub fn is_crash_outcome(exit_code: Option<i32>, signal: Option<SignalKind>) -> bool {
    match (exit_code, signal) {
        (_, Some(sig)) => sig.is_fault_crash(),
        (Some(101), None) => true,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// TwinCoreEngine Contract Trait
// ---------------------------------------------------------------------------

/// Core Layer 0.5 state machine contract for symmetric A/B Core supervision.
///
/// Lock-ordering invariant (`[Q10]`):
/// - `supervisor.lock` (non-blocking) -> `state.lock` -> `journal.lock` (innermost).
/// - `stage_candidate` runs preflight outside `state.lock` and takes non-blocking
///   `supervisor.lock` only when `pending_slot.is_some()`.
/// - A published record's binary path is never overwritten in place; staged bytes are
///   renamed to `<slot_filename>-<generation>` and directory-synced before manifest publish.
/// - Launching executes a private `0o500` snapshot of the SHA-256-verified bytes.
/// - Supervisor I/O errors are never misattributed as candidate crashes.
pub trait TwinCoreEngine {
    fn profile(&self) -> &TwinProfile;

    fn state_dir(&self) -> &Path;

    fn status(&self) -> &TwinCoreState;

    /// Validate `profile` rules (`[Q6]`) before opening/initializing storage:
    /// - No blank or whitespace-only names/prefixes/env vars/namespace/filenames.
    /// - `slot_a_filename != slot_b_filename`.
    /// - `handoff_exit_code` must not collide with `0`, `1`, `2`, or `101`.
    /// - Filenames and `slots_dirname` must not contain `/` or `\`.
    fn validate_profile(profile: &TwinProfile) -> Result<(), TwinError>
    where
        Self: Sized;

    /// Pure lineage replay from complete JSONL lines (`[Q7]`).
    ///
    /// An unreadable or inconsistent line resets prior replay state so unproven
    /// committed generations have no entry rather than guessing a parent.
    fn replay_commit_parents(lines: &[&str]) -> CommitParents
    where
        Self: Sized;

    /// Reload `twin_state.json` from disk and validate all A/B invariants.
    fn reload_state(&mut self) -> Result<&TwinCoreState, TwinError>;

    /// Return nonempty complete JSONL event lines from `twin_journal.jsonl`.
    /// A torn (unterminated) trailing append is cut on bytes and ignored.
    fn journal_events(&self) -> Result<Vec<String>, TwinError>;

    /// Replay `twin_journal.jsonl` into proven `(generation, sha256) -> Option<parent>` edges.
    fn commit_parents(&self) -> Result<CommitParents, TwinError>;

    /// Stage `candidate_bin` into the standby slot (`active_slot.other()`), running
    /// configured preflight checks before publishing `pending_slot = Some(standby)`.
    fn stage_candidate(
        &mut self,
        candidate_bin: &Path,
        description: &str,
        preflight: &PreflightPolicy,
    ) -> Result<CoreSlotRecord, TwinError>;

    /// Launch `pending_slot` (if present) or `active_slot` once under TOCTOU SHA-256
    /// verification and readiness watchdog monitoring.
    fn supervise_launch(
        &mut self,
        args: &[String],
        boot_timeout_ms: u64,
        interactive: bool,
    ) -> Result<SuperviseOutcome, TwinError>;

    /// Run supervision in a bounded control loop supporting A/B handoffs
    /// (`profile.handoff_exit_code`) and post-boot crash auto-recovery.
    fn supervise_loop(
        &mut self,
        args: &[String],
        opts: &SuperviseLoopOptions,
    ) -> Result<SuperviseOutcome, TwinError>;

    /// Discard `pending_slot` if present without changing active; otherwise verify
    /// and flip active to the previously committed standby slot.
    fn manual_rollback(&mut self) -> Result<CoreSlotRecord, TwinError>;
}
