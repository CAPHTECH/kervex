//! Twin Core (Micro-Supervisor + A/B Core Handoff) state machine for Kervex.
//!
//! Provides the shared Layer 0.5 supervisor state machine, linked by both binaries, managing
//! two symmetric Core binary slots (`CoreSlot::A` and `CoreSlot::B`):
//! - Staging always targets the standby slot (`active_slot.other()`) and NEVER
//!   overwrites the currently active Core binary.
//! - Preflight checks validate the staged standby binary (`<candidate> self-test`
//!   and optional `ssh-keygen -Y verify -n kervex-core-attestation` signature)
//!   before recording `pending_slot`.
//! - Launch executes a private copy of the SHA-256-verified bytes, enforces
//!   a per-boot readiness handshake (`KERVEX_TWIN_READY_FILE` / `KERVEX_TWIN_TOKEN`)
//!   under `boot_timeout_ms`, atomically commits `pending_slot -> active_slot` on
//!   validated post-initialization readiness, and rolls back an unready pending
//!   slot on tamper, crash, bad token, or startup hang. No post-ready liveness guarantee.
//! - Runtime recovery classifies fault-signal deaths and exit101 as crashes, not
//!   ordinary errors or termination signals.
//! - Host permissions must protect the installed supervisor; this is not a same-UID sandbox.

use crate::json::{parse_json_checked, require_unsigned_integer, write_string as write_json_str, JsonValue, SchemaToken};
use crate::journal::{
    append_sync_file, is_valid_sha256_hex, now_unix_ms, open_append, open_regular, random_hex,
    repair_torn_tail, sha256_hex, FileLock, PrivateDir, NONBLOCK,
};
use crate::pal::fs::atomic_write;
use crate::pal::proc::{proc_run, ProcSpec};
use crate::pal::PalError;
use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub const ENV_TWIN_SLOT: &str = "KERVEX_TWIN_SLOT";
pub const ENV_TWIN_GENERATION: &str = "KERVEX_TWIN_GENERATION";
pub const ENV_TWIN_READY_FILE: &str = "KERVEX_TWIN_READY_FILE";
pub const ENV_TWIN_TOKEN: &str = "KERVEX_TWIN_TOKEN";
pub const ENV_TWIN_STATE: &str = "KERVEX_TWIN_STATE";
/// Directory of the supervising installation. A supervised Core executes a private
/// boot copy, so executable-relative lookups must use this instead of its own path.
pub const ENV_TWIN_INSTALL_DIR: &str = "KERVEX_TWIN_INSTALL_DIR";

/// Read a supplied path in the supervisor or supervised CLI. An empty argument
/// is not omission, and must not turn into a path relative to the current directory.
/// The nonempty Unicode Twin-state environment setting, if present.
pub fn twin_state_env() -> Option<String> {
    std::env::var(ENV_TWIN_STATE).ok().filter(|s| !s.is_empty())
}

pub fn next_cli_path<'a>(args: &'a [String], index: &mut usize, flag: &str) -> Result<&'a str, String> {
    *index += 1;
    match args.get(*index).map(String::as_str) {
        Some("") => Err(format!("{flag} path must not be empty")),
        Some(path) => Ok(path),
        None => Err(format!("missing value for {flag}")),
    }
}

pub const DEFAULT_CORE_ATTESTATION_NAMESPACE: &str = "kervex-core-attestation";
pub const DEFAULT_SELF_TEST_TIMEOUT_MS: u64 = 15_000;
pub const DEFAULT_BOOT_TIMEOUT_MS: u64 = 5_000;
/// Exit code returned by a supervised Core when it has staged a new Twin Core
/// candidate into `pending_slot` and requests an immediate A/B handoff.
pub const TWIN_HANDOFF_EXIT_CODE: i32 = 75;
/// Default cap on consecutive A/B handoffs followed in one `supervise_with_handoff` call.
pub const DEFAULT_MAX_HANDOFFS: usize = 4;
/// Default cap on consecutive post-boot crash recoveries in [`TwinSupervisor::supervise_loop`].
pub const DEFAULT_MAX_RESTARTS: usize = 3;

const STATE_FILENAME: &str = "twin_state.json";
const JOURNAL_FILENAME: &str = "twin_journal.jsonl";
const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

static BOOT_NONCE: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Core Types & Error Taxonomy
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

    pub const fn binary_filename(self) -> &'static str {
        match self {
            CoreSlot::A => "core-a",
            CoreSlot::B => "core-b",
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
            other => Err(format!("invalid core slot '{other}' (expected 'A' or 'B')")),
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

    fn set_slot_record(&mut self, record: CoreSlotRecord) -> Option<CoreSlotRecord> {
        match record.slot {
            CoreSlot::A => self.slot_a.replace(record),
            CoreSlot::B => self.slot_b.replace(record),
        }
    }

    fn next_generation(&self) -> u64 {
        let max_a = self.slot_a.as_ref().map(|r| r.generation).unwrap_or(0);
        let max_b = self.slot_b.as_ref().map(|r| r.generation).unwrap_or(0);
        max_a.max(max_b).saturating_add(1)
    }
}

/// Committed generation `(generation, sha256)` -> the generation active before it
/// (`None` for an `Initialized` root), replayed from the journal.
pub type CommitParents = BTreeMap<(u64, String), Option<(u64, String)>>;

/// Advisory events written to `twin_journal.jsonl` (no authenticated chain or sequence).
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
    pub fn kind(&self) -> &'static str {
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

    fn to_json_line(&self, timestamp_ms: u64) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\"timestamp_ms\":");
        out.push_str(&timestamp_ms.to_string());
        out.push_str(",\"kind\":");
        write_json_str(self.kind(), &mut out);
        match self {
            TwinJournalEvent::Initialized {
                slot,
                generation,
                sha256,
                description,
            }
            | TwinJournalEvent::CandidateStaged {
                slot,
                generation,
                sha256,
                description,
            } => {
                out.push_str(",\"slot\":");
                write_json_str(slot.as_str(), &mut out);
                out.push_str(",\"generation\":");
                out.push_str(&generation.to_string());
                out.push_str(",\"sha256\":");
                write_json_str(sha256, &mut out);
                out.push_str(",\"description\":");
                write_json_str(description, &mut out);
            }
            TwinJournalEvent::PreflightPassed {
                slot,
                generation,
                sha256,
                checks,
            } => {
                out.push_str(",\"slot\":");
                write_json_str(slot.as_str(), &mut out);
                out.push_str(",\"generation\":");
                out.push_str(&generation.to_string());
                out.push_str(",\"sha256\":");
                write_json_str(sha256, &mut out);
                out.push_str(",\"checks\":");
                write_json_str(checks, &mut out);
            }
            TwinJournalEvent::PreflightFailed {
                slot,
                generation,
                reason,
            } => {
                out.push_str(",\"slot\":");
                write_json_str(slot.as_str(), &mut out);
                out.push_str(",\"generation\":");
                out.push_str(&generation.to_string());
                out.push_str(",\"reason\":");
                write_json_str(reason, &mut out);
            }
            TwinJournalEvent::BootStarted {
                slot,
                generation,
                is_pending,
            } => {
                out.push_str(",\"slot\":");
                write_json_str(slot.as_str(), &mut out);
                out.push_str(",\"generation\":");
                out.push_str(&generation.to_string());
                out.push_str(",\"is_pending\":");
                out.push_str(if *is_pending { "true" } else { "false" });
            }
            TwinJournalEvent::BootCommitted {
                slot,
                generation,
                previous_slot,
                sha256,
            } => {
                out.push_str(",\"slot\":");
                write_json_str(slot.as_str(), &mut out);
                out.push_str(",\"generation\":");
                out.push_str(&generation.to_string());
                out.push_str(",\"previous_slot\":");
                write_json_str(previous_slot.as_str(), &mut out);
                out.push_str(",\"sha256\":");
                write_json_str(sha256, &mut out);
            }
            TwinJournalEvent::BootRolledBack {
                failed_slot,
                active_slot,
                active_generation,
                reason,
            } => {
                out.push_str(",\"failed_slot\":");
                write_json_str(failed_slot.as_str(), &mut out);
                out.push_str(",\"active_slot\":");
                write_json_str(active_slot.as_str(), &mut out);
                out.push_str(",\"active_generation\":");
                out.push_str(&active_generation.to_string());
                out.push_str(",\"reason\":");
                write_json_str(reason, &mut out);
            }
            TwinJournalEvent::ManualRollback {
                from_slot,
                to_slot,
                to_generation,
            } => {
                out.push_str(",\"from_slot\":");
                write_json_str(from_slot.as_str(), &mut out);
                out.push_str(",\"to_slot\":");
                write_json_str(to_slot.as_str(), &mut out);
                out.push_str(",\"to_generation\":");
                out.push_str(&to_generation.to_string());
            }
            TwinJournalEvent::RuntimeCrashRolledBack {
                crashed_slot,
                rolled_back_to,
                exit_code,
                restart_count,
                timestamp_unix_ms,
            } => {
                out.push_str(",\"crashed_slot\":");
                write_json_str(crashed_slot.as_str(), &mut out);
                out.push_str(",\"rolled_back_to\":");
                write_json_str(rolled_back_to.as_str(), &mut out);
                out.push_str(",\"exit_code\":");
                out.push_str(&exit_code.to_string());
                out.push_str(",\"restart_count\":");
                out.push_str(&restart_count.to_string());
                out.push_str(",\"timestamp_unix_ms\":");
                out.push_str(&timestamp_unix_ms.to_string());
            }
            TwinJournalEvent::RuntimeCrashRestarted {
                slot,
                exit_code,
                restart_count,
                timestamp_unix_ms,
            } => {
                out.push_str(",\"slot\":");
                write_json_str(slot.as_str(), &mut out);
                out.push_str(",\"exit_code\":");
                out.push_str(&exit_code.to_string());
                out.push_str(",\"restart_count\":");
                out.push_str(&restart_count.to_string());
                out.push_str(",\"timestamp_unix_ms\":");
                out.push_str(&timestamp_unix_ms.to_string());
            }
        }
        out.push('}');
        out
    }
}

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

/// Preflight gate policy enforced during [`TwinSupervisor::stage_candidate`].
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

/// Options controlling [`TwinSupervisor::supervise_loop`] (A/B handoffs, post-boot crash
/// auto-recovery, restart caps, and interactive TTY inheritance).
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

/// Structured outcome returned by [`TwinSupervisor::supervise_launch`].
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

/// Errors produced by [`TwinSupervisor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TwinError {
    NotInitialized(PathBuf),
    AlreadyInitialized(PathBuf),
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
    Pal(PalError),
}

impl fmt::Display for TwinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TwinError::NotInitialized(dir) => {
                write!(f, "twin core state not initialized in {}", dir.display())
            }
            TwinError::AlreadyInitialized(dir) => {
                write!(
                    f,
                    "twin core state already initialized in {}",
                    dir.display()
                )
            }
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
            TwinError::Pal(err) => write!(f, "PAL error: {err}"),
        }
    }
}

impl std::error::Error for TwinError {}

impl From<PalError> for TwinError {
    fn from(err: PalError) -> Self {
        TwinError::Pal(err)
    }
}

impl From<std::io::Error> for TwinError {
    fn from(err: std::io::Error) -> Self {
        TwinError::Io(err.to_string())
    }
}

// ---------------------------------------------------------------------------
// TwinSupervisor
// ---------------------------------------------------------------------------

/// Shared Layer 0.5 state machine managing Core Slot A and Core Slot B.
pub struct TwinSupervisor {
    state_dir: PathBuf,
    state: TwinCoreState,
}

impl TwinSupervisor {
    /// Initialize a new Twin Core state directory by installing `initial_core_bin`
    /// into Core Slot A (`generation = 1`, `active_slot = A`).
    pub fn init(
        state_dir: impl AsRef<Path>,
        initial_core_bin: &Path,
        description: impl Into<String>,
    ) -> Result<Self, TwinError> {
        std::fs::create_dir_all(state_dir.as_ref())?;
        let state_dir = std::fs::canonicalize(state_dir.as_ref())?;
        let _lock = FileLock::acquire(&state_dir.join("state.lock"), true)?;
        let state_path = state_dir.join(STATE_FILENAME);
        if state_path.exists() {
            return Err(TwinError::AlreadyInitialized(state_dir));
        }
        if !initial_core_bin.is_file() {
            return Err(TwinError::Io(format!(
                "initial core binary not found: {}",
                initial_core_bin.display()
            )));
        }

        let slots_dir = state_dir.join("slots");
        std::fs::create_dir_all(&slots_dir)?;
        let slots_dir = slot_directory(&state_dir)?;

        let dest = slots_dir.join(CoreSlot::A.binary_filename());
        let sha256 = install_executable_binary(initial_core_bin, &dest)?;
        let now = now_unix_ms();
        let desc = description.into();

        let record_a = CoreSlotRecord {
            slot: CoreSlot::A,
            binary_path: dest,
            sha256: sha256.clone(),
            generation: 1,
            staged_at_unix_ms: now,
            committed_at_unix_ms: Some(now),
            description: desc.clone(),
        };

        let state = TwinCoreState {
            active_slot: CoreSlot::A,
            pending_slot: None,
            slot_a: Some(record_a),
            slot_b: None,
            total_promotions: 0,
            total_rollbacks: 0,
            last_event: "Initialized Slot A (gen-1)".to_string(),
        };

        let sup = Self { state_dir, state };
        sup.save_state()?;
        sup.append_journal(&TwinJournalEvent::Initialized {
            slot: CoreSlot::A,
            generation: 1,
            sha256,
            description: desc,
        })?;
        Ok(sup)
    }

    /// Open and validate an existing Twin Core state directory.
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self, TwinError> {
        if !state_dir.as_ref().join(STATE_FILENAME).exists() {
            return Err(TwinError::NotInitialized(state_dir.as_ref().to_path_buf()));
        }
        let state_dir = std::fs::canonicalize(state_dir.as_ref())?;
        let state = load_twin_state(&state_dir)?;
        Ok(Self { state_dir, state })
    }

    /// Idempotently open an existing Twin Core state directory, or initialize it
    /// with `initial_core_bin` in Slot A (`gen-1`) if not yet initialized.
    ///
    /// Returns `(supervisor, initialized_now)`.
    pub fn open_or_init(
        state_dir: impl AsRef<Path>,
        initial_core_bin: impl AsRef<Path>,
        description: impl Into<String>,
    ) -> Result<(Self, bool), TwinError> {
        let state_dir = state_dir.as_ref();
        if state_dir.join(STATE_FILENAME).is_file() {
            Ok((Self::open(state_dir)?, false))
        } else {
            match Self::init(state_dir, initial_core_bin.as_ref(), description) {
                Ok(sup) => Ok((sup, true)),
                Err(TwinError::AlreadyInitialized(_)) => Ok((Self::open(state_dir)?, false)),
                Err(err) => Err(err),
            }
        }
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn status(&self) -> &TwinCoreState {
        &self.state
    }

    /// Reload `twin_state.json` from disk so external/child staging updates are visible.
    pub fn reload_state(&mut self) -> Result<&TwinCoreState, TwinError> {
        self.state = load_twin_state(&self.state_dir)?;
        Ok(&self.state)
    }

    /// Return all persisted JSONL event lines from `twin_journal.jsonl`. A torn final
    /// append is cut on bytes (it may end inside a multibyte character), and each line
    /// is decoded on its own, so one undecodable line, which an older append could leave
    /// mid-file, does not hide the others.
    pub fn journal_events(&self) -> Result<Vec<String>, TwinError> {
        let path = self.state_dir.join(JOURNAL_FILENAME);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let bytes = crate::gate::read_regular_file(&path)?;
        Ok(bytes[..crate::journal::complete_lines_end(&bytes)]
            .split(|&b| b == b'\n')
            .map(|line| String::from_utf8_lossy(line).trim().to_string())
            .filter(|l| !l.is_empty())
            .collect())
    }

    /// Replay the journal into the proven lineage of committed generations, keyed by
    /// `(generation, sha256)`: `Initialized` has no parent, and `BootCommitted` has the
    /// record committed in the slot that was active just before it. The journal is not
    /// authenticated and can lack lines (a crash between a state save and its append, a
    /// deleted or rotated journal, a torn line left mid-file), so a parent is recorded only
    /// when every event it depends on was replayed: staging into a slot drops the slot's
    /// committed record, a rollback must reach a replayed committed record, a commit must
    /// follow the replayed active slot, and a line that is not a readable event drops
    /// everything replayed before it. A commit whose parent is unproven has no entry.
    pub fn commit_parents(&self) -> Result<CommitParents, TwinError> {
        let mut committed: [Option<(u64, String)>; 2] = [None, None];
        let mut active = None;
        let mut parents = BTreeMap::new();
        for line in self.journal_events()? {
            let event = crate::json::parse_json(&line, 4).ok();
            let field = |key: &str| event.as_ref()?.get(key);
            let slot = |key: &str| field(key)?.as_str()?.parse::<CoreSlot>().ok();
            let generation = |key: &str| field(key)?.as_u64();
            let record = || Some((generation("generation")?, field("sha256")?.as_str()?.to_string()));
            let replayed = match field("kind").and_then(JsonValue::as_str) {
                Some("Initialized") => slot("slot").zip(record()).map(|(slot, record)| {
                    committed = [None, None];
                    parents.insert(record.clone(), None);
                    committed[slot_index(slot)] = Some(record);
                    active = Some(slot);
                }),
                Some("CandidateStaged") => slot("slot").map(|slot| committed[slot_index(slot)] = None),
                Some("BootCommitted") => slot("slot").zip(slot("previous_slot")).zip(record()).map(
                    |((slot, previous), record)| {
                        if let Some(parent) = committed[slot_index(previous)].clone().filter(|_| active == Some(previous)) {
                            parents.insert(record.clone(), Some(parent));
                        }
                        committed[slot_index(slot)] = Some(record);
                        active = Some(slot);
                    },
                ),
                Some("ManualRollback") => slot("to_slot").zip(generation("to_generation")).map(|(to, generation)| {
                    if committed[slot_index(to)].as_ref().map(|r| r.0) != Some(generation) {
                        committed[slot_index(to)] = None;
                    }
                    active = Some(to);
                }),
                Some("RuntimeCrashRolledBack") => slot("rolled_back_to").map(|to| active = Some(to)),
                Some("PreflightPassed" | "PreflightFailed" | "BootStarted" | "BootRolledBack" | "RuntimeCrashRestarted") => Some(()),
                _ => None,
            };
            if replayed.is_none() {
                committed = [None, None];
                active = None;
            }
        }
        Ok(parents)
    }

    /// Stage a candidate Core binary into the standby slot (`active_slot.other()`),
    /// running optional attestation and `<candidate> self-test` preflight checks
    /// before recording `pending_slot = Some(standby)`.
    ///
    /// Never modifies or overwrites the currently active slot binary.
    pub fn stage_candidate(
        &mut self,
        candidate_bin: &Path,
        description: impl Into<String>,
        preflight: &PreflightPolicy,
    ) -> Result<CoreSlotRecord, TwinError> {
        self.reload_state()?;
        if !candidate_bin.is_file() {
            return Err(TwinError::Io(format!(
                "candidate binary not found: {}",
                candidate_bin.display()
            )));
        }

        let standby = self.state.standby_slot();
        let generation = self.state.next_generation();
        let slots_dir = self.state_dir.join("slots");
        std::fs::create_dir_all(&slots_dir)?;

        // Stage into a temp file first so we never clobber the previous standby
        // binary if attestation or preflight fails!
        let temp_staged = slots_dir.join(format!(
            ".{}.staging.{}.{}",
            standby.binary_filename(),
            std::process::id(),
            BOOT_NONCE.fetch_add(1, Ordering::Relaxed)
        ));
        let sha256 = install_executable_binary(candidate_bin, &temp_staged)?;

        let mut checks_passed = Vec::new();

        // 1. Optional OpenSSH cryptographic attestation over candidate binary bytes.
        if let Some(ref att) = preflight.attestation {
            if let Err(err) = verify_core_attestation(&temp_staged, att) {
                let _ = std::fs::remove_file(&temp_staged);
                let _ = self.append_journal(&TwinJournalEvent::PreflightFailed {
                    slot: standby,
                    generation,
                    reason: err.to_string(),
                });
                return Err(err);
            }
            checks_passed.push(format!("attestation({})", att.signer_identity));
        }

        // 2. Optional preflight `<candidate> self-test` execution.
        if preflight.run_self_test {
            let home = PrivateDir::new(&self.state_dir, "preflight")?;
            let spec = ProcSpec::new(&temp_staged)
                .arg("self-test")
                .env("HOME", home.0.to_string_lossy())
                .env("KERVEX_HOME", home.0.to_string_lossy())
                .env("TMPDIR", home.0.to_string_lossy())
                .timeout_ms(preflight.self_test_timeout_ms)
                .max_stdout_bytes(MAX_CAPTURE_BYTES)
                .max_stderr_bytes(MAX_CAPTURE_BYTES);
            match proc_run(&spec) {
                Ok(res) if !res.timed_out && res.exit_code == Some(0) => {
                    checks_passed.push("self-test".to_string());
                }
                Ok(res) => {
                    let _ = std::fs::remove_file(&temp_staged);
                    let detail = if res.timed_out {
                        format!(
                            "preflight self-test timed out after {} ms",
                            preflight.self_test_timeout_ms
                        )
                    } else {
                        let stderr = String::from_utf8_lossy(&res.stderr);
                        format!(
                            "preflight self-test failed (exit={:?}, signal={:?}): {}",
                            res.exit_code,
                            res.signal,
                            stderr.trim()
                        )
                    };
                    let _ = self.append_journal(&TwinJournalEvent::PreflightFailed {
                        slot: standby,
                        generation,
                        reason: detail.clone(),
                    });
                    return Err(TwinError::PreflightFailed(detail));
                }
                Err(err) => {
                    let _ = std::fs::remove_file(&temp_staged);
                    let detail = format!("failed to spawn preflight self-test: {err}");
                    let _ = self.append_journal(&TwinJournalEvent::PreflightFailed {
                        slot: standby,
                        generation,
                        reason: detail.clone(),
                    });
                    return Err(TwinError::PreflightFailed(detail));
                }
            }
        }

        // Atomically move preflight-verified binary into standby slot path.
        let _lock = FileLock::acquire(&self.state_dir.join("state.lock"), true)?;
        self.reload_state()?;
        let _staging_lease = if self.state.pending_slot.is_some() {
            match self.execution_lease() {
                Ok(lease) => Some(lease),
                Err(err) => {
                    let _ = std::fs::remove_file(&temp_staged);
                    return Err(err);
                }
            }
        } else {
            None
        };
        let standby = self.state.standby_slot();
        let generation = self.state.next_generation();

        let desc = description.into();
        let record = CoreSlotRecord {
            slot: standby,
            binary_path: staged_binary_path(&slots_dir, standby, generation),
            sha256: sha256.clone(),
            generation,
            staged_at_unix_ms: now_unix_ms(),
            committed_at_unix_ms: None,
            description: desc.clone(),
        };

        // A published record's file is never written. The bytes move to a path no
        // record names (a generation not yet issued) and become durable before the
        // record that names them is published; the replaced record's file is removed
        // only after that. A reader without the lock, a crash or a failure at any step
        // therefore sees a record whose bytes are on disk, and a failure before the
        // publish keeps the previous standby record.
        std::fs::rename(&temp_staged, &record.binary_path).inspect_err(|_| {
            let _ = std::fs::remove_file(&temp_staged);
        })?;
        std::fs::File::open(&slots_dir)?.sync_all()?;
        let replaced = self.state.set_slot_record(record.clone());
        self.state.pending_slot = Some(standby);
        self.state.last_event = format!("CandidateStaged Slot {standby} (gen-{generation})");
        self.save_state()?;
        if let Some(replaced) = replaced {
            // Unreferenced now; a file left by a failed removal is never read.
            let _ = std::fs::remove_file(replaced.binary_path);
        }

        self.append_journal(&TwinJournalEvent::PreflightPassed {
            slot: standby,
            generation,
            sha256: sha256.clone(),
            checks: if checks_passed.is_empty() {
                "none".to_string()
            } else {
                checks_passed.join(",")
            },
        })?;

        self.append_journal(&TwinJournalEvent::CandidateStaged {
            slot: standby,
            generation,
            sha256,
            description: desc,
        })?;

        Ok(record)
    }

    /// Launch the pending Core candidate (if staged) or active Core slot under
    /// TOCTOU SHA-256 verification and boot-readiness watchdog monitoring.
    ///
    /// - If a verified pending candidate writes the valid per-boot ready token
    ///   within `boot_timeout_ms`, immediately commits `active_slot = pending_slot`.
    /// - If an unready pending candidate is tampered, exits for any reason before
    ///   readiness, writes a bad token, or hangs past `boot_timeout_ms`, clears
    ///   `pending_slot`, logs `BootRolledBack`, and relaunches the intact `active_slot`.
    /// - Ordinary nonzero exits of a ready or active Core are returned as-is; no
    ///   post-ready hang detection.
    pub fn supervise_launch(
        &mut self,
        args: &[String],
        boot_timeout_ms: u64,
    ) -> Result<SuperviseOutcome, TwinError> {
        self.supervise_launch_with_io(args, boot_timeout_ms, false)
    }

    /// Launch the pending Core candidate (if staged) or active Core slot under
    /// TOCTOU SHA-256 verification and boot-readiness watchdog monitoring, optionally
    /// inheriting parent stdio (`interactive = true`) for live TTY REPL sessions.
    pub fn supervise_launch_with_io(
        &mut self,
        args: &[String],
        boot_timeout_ms: u64,
        interactive: bool,
    ) -> Result<SuperviseOutcome, TwinError> {
        let _lease = self.execution_lease()?;
        self.supervise_launch_inner(args, boot_timeout_ms, interactive, None)
    }

    fn execution_lease(&self) -> Result<FileLock, TwinError> {
        FileLock::acquire(&self.state_dir.join("supervisor.lock"), false).map_err(|err| {
            TwinError::Io(if err.kind() == std::io::ErrorKind::WouldBlock {
                format!("already supervising {}", self.state_dir.display())
            } else {
                err.to_string()
            })
        })
    }

    fn commit_ready(&mut self, record: &CoreSlotRecord) -> Result<Option<TwinError>, TwinError> {
        let _lock = FileLock::acquire(&self.state_dir.join("state.lock"), true)?;
        self.reload_state()?;
        if self.state.pending_slot != Some(record.slot) {
            return Ok(None);
        }
        if self.state.slot_record(record.slot) != Some(record) {
            return Err(TwinError::StateCorrupt(
                "pending record changed during boot".into(),
            ));
        }
        let previous_slot = self.state.active_slot;
        let mut committed = record.clone();
        committed.committed_at_unix_ms = Some(now_unix_ms());
        self.state.set_slot_record(committed);
        self.state.active_slot = record.slot;
        self.state.pending_slot = None;
        self.state.total_promotions = self.state.total_promotions.saturating_add(1);
        self.state.last_event = format!(
            "BootCommitted Slot {} (gen-{}) replacing Slot {previous_slot}",
            record.slot, record.generation
        );
        self.save_state()?;
        Ok(self
            .append_journal(&TwinJournalEvent::BootCommitted {
                slot: record.slot,
                generation: record.generation,
                previous_slot,
                sha256: record.sha256.clone(),
            })
            .err())
    }

    fn supervise_launch_inner(
        &mut self,
        args: &[String],
        boot_timeout_ms: u64,
        interactive: bool,
        restart: Option<CoreSlotRecord>,
    ) -> Result<SuperviseOutcome, TwinError> {
        self.reload_state()?;
        let pending = if restart.is_none() {
            self.state.pending_slot
        } else {
            None
        };
        if let Some(pending) = pending {
            let pending_rec = self.state.slot_record(pending).cloned().ok_or_else(|| {
                TwinError::StateCorrupt(format!("pending_slot {pending} missing record"))
            })?;

            self.append_journal(&TwinJournalEvent::BootStarted {
                slot: pending,
                generation: pending_rec.generation,
                is_pending: true,
            })?;

            let prev_active = self.state.active_slot;
            match self.run_monitored_child(&pending_rec, args, boot_timeout_ms, interactive) {
                Ok(child_out) if child_out.ready => {
                    self.reload_state()?;
                    Ok(SuperviseOutcome::Promoted {
                        slot: pending,
                        generation: pending_rec.generation,
                        previous_slot: prev_active,
                        exit_code: child_out.exit_code,
                        stdout: child_out.stdout,
                        stderr: child_out.stderr,
                    })
                }
                Ok(child_out) => {
                    let reason = format!(
                        "pending Core Slot {pending} exited without boot readiness (status {}) ({})",
                        child_out.exit_code,
                        child_out.stderr.trim()
                    );
                    self.rollback_and_launch_active(
                        pending,
                        &reason,
                        args,
                        boot_timeout_ms,
                        interactive,
                    )
                }
                Err(reason @ (TwinError::DigestMismatch { .. } | TwinError::FallbackFailed(_))) => {
                    self.rollback_and_launch_active(
                        pending,
                        &reason.to_string(),
                        args,
                        boot_timeout_ms,
                        interactive,
                    )
                }
                Err(err) => Err(err),
            }
        } else {
            let active = self.state.active_slot;
            let active_rec = restart
                .or_else(|| self.state.active_record().cloned())
                .ok_or_else(|| {
                    TwinError::StateCorrupt(format!("active_slot {active} missing record"))
                })?;

            self.append_journal(&TwinJournalEvent::BootStarted {
                slot: active,
                generation: active_rec.generation,
                is_pending: false,
            })?;

            let child_out =
                self.run_monitored_child(&active_rec, args, boot_timeout_ms, interactive)?;

            Ok(SuperviseOutcome::ActiveRan {
                slot: active,
                generation: active_rec.generation,
                exit_code: child_out.exit_code,
                stdout: child_out.stdout,
                stderr: child_out.stderr,
            })
        }
    }

    /// Launch under supervision in a bounded control loop supporting both A/B handoffs
    /// (`TWIN_HANDOFF_EXIT_CODE = 75`) and Layer 2 post-boot crash auto-recovery (`--auto-recover`).
    ///
    /// - Clean exit (`0`) or exhausted handoff/restart budgets always terminate cleanly
    ///   (never infinite-loops).
    /// - A followed handoff relaunches with the same arguments, so callers running a
    ///   one-shot command disable `follow_handoff` (and `auto_recover`) to run it once.
    /// - On fault-signal death, exit101 (Rust panic), or active startup watchdog failure when
    ///   `opts.auto_recover` is enabled and `restarts < opts.max_restarts`:
    ///   - If the standby slot (`active.other()`) has a previously committed
    ///     (`committed_at_unix_ms.is_some()`) binary whose on-disk SHA-256 matches its
    ///     recorded digest and has not already crashed in this recovery loop, atomically
    ///     flips `active_slot = standby`, increments `total_rollbacks`, logs
    ///     [`TwinJournalEvent::RuntimeCrashRolledBack`], and relaunches immediately.
    ///   - Otherwise logs [`TwinJournalEvent::RuntimeCrashRestarted`] and relaunches
    ///     `active_slot`.
    pub fn supervise_loop(
        &mut self,
        args: &[String],
        opts: &SuperviseLoopOptions,
    ) -> Result<SuperviseOutcome, TwinError> {
        let _lease = self.execution_lease()?;
        let mut handoffs = 0usize;
        let mut restarts = 0usize;
        let mut crashed_slots = [false; 2];
        let mut restart = None;

        loop {
            match self.supervise_launch_inner(
                args,
                opts.boot_timeout_ms,
                opts.interactive,
                restart.take(),
            ) {
                Ok(outcome) => {
                    let (exit_code, ran_slot) = match &outcome {
                        SuperviseOutcome::ActiveRan {
                            exit_code, slot, ..
                        }
                        | SuperviseOutcome::Promoted {
                            exit_code, slot, ..
                        } => (*exit_code, *slot),
                        SuperviseOutcome::RolledBackToActive {
                            fallback_exit_code,
                            active_slot,
                            ..
                        } => (*fallback_exit_code, *active_slot),
                    };

                    if exit_code == 0 {
                        return Ok(outcome);
                    }

                    if exit_code == TWIN_HANDOFF_EXIT_CODE && opts.follow_handoff {
                        self.reload_state()?;
                        if self.state.pending_slot.is_some_and(|slot| slot != ran_slot)
                            && handoffs < opts.max_handoffs
                        {
                            handoffs += 1;
                            crashed_slots = [false, false];
                            continue;
                        }
                        return Ok(outcome);
                    }

                    if is_crash(exit_code) && opts.auto_recover && restarts < opts.max_restarts {
                        restarts += 1;
                        restart = Some(self.recover_after_runtime_crash(
                            exit_code,
                            restarts,
                            &mut crashed_slots,
                            None,
                        )?);
                        continue;
                    }

                    return Ok(outcome);
                }
                Err(TwinError::FallbackFailed(reason))
                    if opts.auto_recover && restarts < opts.max_restarts =>
                {
                    let _ = reason;
                    restarts += 1;
                    restart = Some(self.recover_after_runtime_crash(
                        -1,
                        restarts,
                        &mut crashed_slots,
                        None,
                    )?);
                    continue;
                }
                Err(err @ TwinError::DigestMismatch { .. })
                    if opts.auto_recover && restarts < opts.max_restarts =>
                {
                    restarts += 1;
                    restart = Some(self.recover_after_runtime_crash(
                        -1,
                        restarts,
                        &mut crashed_slots,
                        Some(err),
                    )?);
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn recover_after_runtime_crash(
        &mut self,
        exit_code: i32,
        restart_count: usize,
        crashed_slots: &mut [bool; 2],
        integrity_failure: Option<TwinError>,
    ) -> Result<CoreSlotRecord, TwinError> {
        let _lock = FileLock::acquire(&self.state_dir.join("state.lock"), true)?;
        self.reload_state()?;
        let active = self.state.active_slot;
        crashed_slots[slot_index(active)] = true;
        eprintln!(
            "[kervex-supervisor] active core slot {active} exited unexpectedly (code={exit_code}); recovering..."
        );

        let standby = active.other();
        let standby_candidate = if !crashed_slots[slot_index(standby)] {
            self.state
                .slot_record(standby)
                .cloned()
                .filter(|rec| rec.committed_at_unix_ms.is_some())
        } else {
            None
        };
        let standby_candidate = match standby_candidate {
            Some(rec) => match verify_slot_sha256_strict(&rec) {
                Ok(()) => Some(rec),
                Err(TwinError::DigestMismatch { .. } | TwinError::FallbackFailed(_)) => None,
                Err(host_error) => return Err(host_error),
            },
            None => None,
        };

        let ts = now_unix_ms();
        let target = if let Some(standby_rec) = standby_candidate {
            self.state.active_slot = standby;
            self.state.pending_slot = None;
            self.state.total_rollbacks = self.state.total_rollbacks.saturating_add(1);
            self.state.last_event = format!(
                "RuntimeCrashRolledBack Slot {active} (exit={exit_code}) -> Slot {standby} (gen-{})",
                standby_rec.generation
            );
            self.save_state()?;
            self.append_journal(&TwinJournalEvent::RuntimeCrashRolledBack {
                crashed_slot: active,
                rolled_back_to: standby,
                exit_code,
                restart_count,
                timestamp_unix_ms: ts,
            })?;
            standby_rec
        } else {
            if let Some(err) = integrity_failure {
                return Err(err);
            }
            self.state.last_event = format!(
                "RuntimeCrashRestarted Slot {active} (exit={exit_code}, restart={restart_count})"
            );
            self.save_state()?;
            self.append_journal(&TwinJournalEvent::RuntimeCrashRestarted {
                slot: active,
                exit_code,
                restart_count,
                timestamp_unix_ms: ts,
            })?;
            self.state
                .active_record()
                .cloned()
                .ok_or_else(|| TwinError::StateCorrupt("active record missing".into()))?
        };

        Ok(target)
    }

    /// Launch under supervision and automatically follow A/B handoffs when a running
    /// Core stages a new candidate into `pending_slot` and exits with
    /// [`TWIN_HANDOFF_EXIT_CODE`] (`75`).
    pub fn supervise_with_handoff(
        &mut self,
        args: &[String],
        boot_timeout_ms: u64,
        max_handoffs: usize,
    ) -> Result<SuperviseOutcome, TwinError> {
        self.supervise_with_handoff_with_io(args, boot_timeout_ms, max_handoffs, false)
    }

    /// Launch under supervision with configurable stdio mode (`interactive = true` inherits
    /// parent TTY stdin/stdout/stderr for live `kervex run` REPL sessions) and automatic
    /// A/B handoff following on [`TWIN_HANDOFF_EXIT_CODE`] (`75`).
    pub fn supervise_with_handoff_with_io(
        &mut self,
        args: &[String],
        boot_timeout_ms: u64,
        max_handoffs: usize,
        interactive: bool,
    ) -> Result<SuperviseOutcome, TwinError> {
        let opts = SuperviseLoopOptions::default()
            .boot_timeout_ms(boot_timeout_ms)
            .follow_handoff(true)
            .max_handoffs(max_handoffs)
            .auto_recover(false)
            .interactive(interactive);
        self.supervise_loop(args, &opts)
    }

    /// Discard pending without changing active; otherwise flip to the verified
    /// previously committed standby. Refuses to race a live supervisor.
    pub fn manual_rollback(&mut self) -> Result<CoreSlotRecord, TwinError> {
        let _lease = self.execution_lease()?;
        let _lock = FileLock::acquire(&self.state_dir.join("state.lock"), true)?;
        self.reload_state()?;
        let from_slot = self.state.active_slot;
        if let Some(pending) = self.state.pending_slot {
            self.state.pending_slot = None;
            self.state.total_rollbacks = self.state.total_rollbacks.saturating_add(1);
            self.state.last_event =
                format!("Discarded pending Slot {pending}; active Slot {from_slot} unchanged");
            self.save_state()?;
            let active = self
                .state
                .active_record()
                .cloned()
                .ok_or_else(|| TwinError::StateCorrupt("active record missing".into()))?;
            self.append_journal(&TwinJournalEvent::BootRolledBack {
                failed_slot: pending,
                active_slot: from_slot,
                active_generation: active.generation,
                reason: "operator discarded pending slot".into(),
            })?;
            return Ok(active);
        }
        let to_slot = from_slot.other();
        let target_rec = self
            .state
            .slot_record(to_slot)
            .cloned()
            .filter(|r| r.committed_at_unix_ms.is_some())
            .ok_or(TwinError::NoStandbySlot)?;

        verify_slot_sha256_strict(&target_rec)?;

        self.state.active_slot = to_slot;
        self.state.pending_slot = None;
        self.state.total_rollbacks = self.state.total_rollbacks.saturating_add(1);
        self.state.last_event = format!(
            "ManualRollback Slot {from_slot} -> Slot {to_slot} (gen-{})",
            target_rec.generation
        );
        self.save_state()?;

        self.append_journal(&TwinJournalEvent::ManualRollback {
            from_slot,
            to_slot,
            to_generation: target_rec.generation,
        })?;

        Ok(target_rec)
    }

    fn rollback_and_launch_active(
        &mut self,
        failed_slot: CoreSlot,
        reason: &str,
        args: &[String],
        boot_timeout_ms: u64,
        interactive: bool,
    ) -> Result<SuperviseOutcome, TwinError> {
        let lock = FileLock::acquire(&self.state_dir.join("state.lock"), true)?;
        self.reload_state()?;
        let active_slot = self.state.active_slot;
        let active_rec = self.state.active_record().cloned().ok_or_else(|| {
            TwinError::StateCorrupt(format!("active_slot {active_slot} missing record"))
        })?;

        self.state.pending_slot = None;
        self.state.total_rollbacks = self.state.total_rollbacks.saturating_add(1);
        self.state.last_event = format!(
            "BootRolledBack failed Slot {failed_slot} -> Slot {active_slot} (gen-{}): {reason}",
            active_rec.generation
        );
        self.save_state()?;

        self.append_journal(&TwinJournalEvent::BootRolledBack {
            failed_slot,
            active_slot,
            active_generation: active_rec.generation,
            reason: reason.to_string(),
        })?;
        drop(lock);

        self.append_journal(&TwinJournalEvent::BootStarted {
            slot: active_slot,
            generation: active_rec.generation,
            is_pending: false,
        })?;

        let fallback = self.run_monitored_child(&active_rec, args, boot_timeout_ms, interactive)?;

        Ok(SuperviseOutcome::RolledBackToActive {
            failed_slot,
            active_slot,
            active_generation: active_rec.generation,
            failure_reason: reason.to_string(),
            fallback_exit_code: fallback.exit_code,
            fallback_stdout: fallback.stdout,
            fallback_stderr: fallback.stderr,
        })
    }

    fn run_monitored_child(
        &mut self,
        record: &CoreSlotRecord,
        args: &[String],
        boot_timeout_ms: u64,
        interactive: bool,
    ) -> Result<MonitoredOutput, TwinError> {
        self.run_monitored_child_at_spawn(record, args, boot_timeout_ms, interactive, |_| {})
    }

    fn run_monitored_child_at_spawn(
        &mut self,
        record: &CoreSlotRecord,
        args: &[String],
        boot_timeout_ms: u64,
        interactive: bool,
        before_spawn: impl FnOnce(&Path),
    ) -> Result<MonitoredOutput, TwinError> {
        let boot_dir = PrivateDir::new(&self.state_dir, "boot")?;
        let token = random_hex()?;
        let ready_file = boot_dir.0.join("ready");
        let bytes = verified_slot_bytes(record)?;
        let executable = prepare_executable(&bytes, &boot_dir.0)?;
        before_spawn(&executable);

        let exe = std::env::current_exe()?;
        let install_dir = exe.parent().ok_or_else(|| {
            TwinError::Io(format!("supervisor executable has no directory: {}", exe.display()))
        })?;
        let mut cmd = Command::new(&executable);
        cmd.args(args)
            .env(ENV_TWIN_INSTALL_DIR, install_dir)
            .env(ENV_TWIN_SLOT, record.slot.as_str())
            .env(ENV_TWIN_GENERATION, record.generation.to_string())
            .env(ENV_TWIN_READY_FILE, &ready_file)
            .env(ENV_TWIN_TOKEN, &token)
            .env(ENV_TWIN_STATE, &self.state_dir);

        if interactive {
            cmd.stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());
        } else {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        }

        #[cfg(test)]
        let injected_errno = TEST_SPAWN_ERRNO.with(|errno| errno.take());
        #[cfg(not(test))]
        let injected_errno = None;
        let spawn = match injected_errno {
            Some(errno) => Err(std::io::Error::from_raw_os_error(errno)),
            None => crate::pal::spawn_command(&mut cmd),
        };
        let mut child = spawn.map_err(|e| {
            let message = format!("failed to spawn {}: {e}", record.binary_path.display());
            if rejected_executable(&e, &bytes) {
                TwinError::FallbackFailed(message)
            } else {
                TwinError::Io(message)
            }
        })?;

        let mut capture = match ChildCapture::new(&mut child) {
            Ok(capture) => capture,
            Err(err) => {
                stop_child(&mut child);
                return Err(err.into());
            }
        };

        let timeout_ms = boot_timeout_ms.max(1);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut ready_ok = false;
        let mut exit_status = None;
        let mut failure: Option<TwinError> = None;

        // Phase 1: Wait for valid readiness token within `boot_timeout_ms` (or early exit).
        loop {
            if let Err(err) = capture.drain() {
                failure = Some(err.into());
                break;
            }
            match observe_readiness(&ready_file, &token, record.slot) {
                Ok(true) => {
                    ready_ok = true;
                    break;
                }
                Ok(false) => {}
                Err(err) => {
                    failure = Some(err);
                    break;
                }
            }

            match child.try_wait() {
                Ok(Some(status)) => {
                    // Re-check ready file once in case child wrote it right before exit.
                    match observe_readiness(&ready_file, &token, record.slot) {
                        Ok(ready) => ready_ok = ready,
                        Err(err) => failure = Some(err),
                    }
                    exit_status = Some(status);
                    break;
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        failure = Some(TwinError::FallbackFailed(format!(
                            "boot readiness watchdog timed out after {timeout_ms} ms on Slot {}",
                            record.slot
                        )));
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => {
                    failure = Some(TwinError::Io(format!(
                        "wait error on Slot {}: {err}",
                        record.slot
                    )));
                    break;
                }
            }
        }

        if let Some(err) = failure {
            stop_child(&mut child);
            return Err(err);
        }

        let mut committed_log_error = None;
        if ready_ok {
            match self.commit_ready(record) {
                Ok(log_error) => committed_log_error = log_error,
                Err(err) => {
                    stop_child(&mut child);
                    return Err(err);
                }
            }
        }

        // Phase 2: Readiness verified; wait for process exit.
        let final_status = match exit_status {
            Some(st) => st,
            None if !capture.has_pipes() => match child.wait() {
                Ok(status) => status,
                Err(err) => {
                    stop_child(&mut child);
                    return Err(err.into());
                }
            },
            None => loop {
                if let Err(err) = capture.drain() {
                    stop_child(&mut child);
                    return Err(err.into());
                }
                match child.try_wait() {
                    Ok(Some(status)) => break status,
                    Ok(None) => thread::sleep(Duration::from_millis(5)),
                    Err(err) => {
                        stop_child(&mut child);
                        return Err(err.into());
                    }
                }
            },
        };

        let _ = std::fs::remove_file(&ready_file);
        capture.drain()?;
        if let Some(err) = committed_log_error {
            return Err(err);
        }
        if !ready_ok && final_status.success() {
            return Err(TwinError::FallbackFailed(format!(
                "Core Slot {} exited without boot readiness",
                record.slot
            )));
        }

        Ok(MonitoredOutput {
            ready: ready_ok,
            exit_code: exit_code(final_status),
            stdout: String::from_utf8_lossy(&capture.stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&capture.stderr_bytes).into_owned(),
        })
    }

    fn save_state(&self) -> Result<(), TwinError> {
        let encoded = serialize_twin_state(&self.state);
        atomic_write(&self.state_dir.join(STATE_FILENAME), encoded.as_bytes())?;
        Ok(())
    }

    /// Callers may hold `state.lock`; `journal.lock` is always acquired innermost.
    fn append_journal(&self, event: &TwinJournalEvent) -> Result<(), TwinError> {
        let mut line = event.to_json_line(now_unix_ms());
        line.push('\n');
        let path = self.state_dir.join(JOURNAL_FILENAME);
        let _lock = FileLock::acquire(&self.state_dir.join("journal.lock"), true)?;
        let mut file = open_append(&path)?;
        repair_torn_tail(&mut file, &path)?;
        append_sync_file(&mut file, &path, line.as_bytes())?;
        Ok(())
    }
}

fn slot_index(slot: CoreSlot) -> usize {
    match slot {
        CoreSlot::A => 0,
        CoreSlot::B => 1,
    }
}

struct MonitoredOutput {
    ready: bool,
    exit_code: i32,
    stdout: String,
    stderr: String,
}

/// A process exit code, or the negated signal number of a signal death.
fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| -status.signal().expect("a Unix status without a code has a signal"))
}

/// A Rust panic (exit101) or a fault signal is a crash. Termination signals
/// (TERM/KILL/INT/HUP, e.g. an operator or the OOM killer) are not.
fn is_crash(exit_code: i32) -> bool {
    const SIGILL: i32 = 4;
    const SIGTRAP: i32 = 5;
    const SIGABRT: i32 = 6;
    const SIGFPE: i32 = 8;
    #[cfg(target_os = "macos")]
    const SIGBUS: i32 = 10;
    #[cfg(target_os = "linux")]
    const SIGBUS: i32 = 7;
    const SIGSEGV: i32 = 11;
    exit_code == 101 || [SIGILL, SIGTRAP, SIGABRT, SIGFPE, SIGBUS, SIGSEGV].contains(&-exit_code)
}

#[cfg(test)]
thread_local! {
    static TEST_SPAWN_ERRNO: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
    static TEST_SLOT_OPEN_ERRNO: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
    static TEST_READY_OPEN_ERRNO: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}

fn observe_readiness(path: &Path, token: &str, slot: CoreSlot) -> Result<bool, TwinError> {
    #[cfg(test)]
    let opened = TEST_READY_OPEN_ERRNO.with(|errno| match errno.take() {
        Some(errno) => Err(std::io::Error::from_raw_os_error(errno)),
        None => open_regular(path, false, false),
    });
    #[cfg(not(test))]
    let opened = open_regular(path, false, false);
    let file = match opened {
        Ok(file) => file,
        // Publication can race this open. If the boot directory still exists,
        // an absent token is the normal not-ready observation; poll again.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && has_real_parent(path) => {
            return Ok(false);
        }
        Err(err) => return Err(err.into()),
    };
    let mut content = Vec::new();
    file.take(129).read_to_end(&mut content)?;
    if content.len() <= 128 {
        match std::str::from_utf8(&content).map(str::trim) {
            Ok("") => return Ok(false),
            Ok(value) if value == token => return Ok(true),
            _ => {}
        }
    }
    Err(TwinError::FallbackFailed(format!("invalid readiness token written by Slot {slot}")))
}

fn stop_child(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

struct ChildCapture {
    stdout: Option<std::process::ChildStdout>,
    stderr: Option<std::process::ChildStderr>,
    stdout_bytes: Vec<u8>,
    stderr_bytes: Vec<u8>,
}

impl ChildCapture {
    fn has_pipes(&self) -> bool {
        self.stdout.is_some() || self.stderr.is_some()
    }

    fn new(child: &mut std::process::Child) -> std::io::Result<Self> {
        use std::os::fd::AsRawFd;
        let capture = Self {
            stdout: child.stdout.take(),
            stderr: child.stderr.take(),
            stdout_bytes: Vec::new(),
            stderr_bytes: Vec::new(),
        };
        for fd in [
            capture.stdout.as_ref().map(AsRawFd::as_raw_fd),
            capture.stderr.as_ref().map(AsRawFd::as_raw_fd),
        ]
        .into_iter()
        .flatten()
        {
            extern "C" {
                fn fcntl(fd: i32, command: i32, ...) -> i32;
            }
            // F_GETFL/F_SETFL operate on these still-owned pipe descriptors.
            let flags = unsafe { fcntl(fd, 3) };
            if flags < 0 || unsafe { fcntl(fd, 4, flags | NONBLOCK) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(capture)
    }

    fn drain(&mut self) -> std::io::Result<()> {
        drain_pipe(self.stdout.as_mut(), &mut self.stdout_bytes)?;
        drain_pipe(self.stderr.as_mut(), &mut self.stderr_bytes)
    }
}

fn drain_pipe<R: Read>(reader: Option<&mut R>, buf: &mut Vec<u8>) -> std::io::Result<()> {
    let Some(reader) = reader else {
        return Ok(());
    };
    let mut chunk = [0u8; 4096];
    // Bound each drain even if a descendant continuously writes after its parent exits.
    for _ in 0..(MAX_CAPTURE_BYTES / chunk.len()) {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let rem = MAX_CAPTURE_BYTES.saturating_sub(buf.len());
                if rem > 0 {
                    buf.extend_from_slice(&chunk[..n.min(rem)]);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn install_executable_binary(src: &Path, dest: &Path) -> Result<String, TwinError> {
    let bytes = crate::gate::read_regular_file(src)?;
    if bytes.is_empty() {
        return Err(TwinError::Io(format!(
            "refusing to install empty binary: {}",
            src.display()
        )));
    }
    let sha = sha256_hex(&bytes);
    atomic_write(dest, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o555);
        std::fs::set_permissions(dest, perms)?;
        std::fs::File::open(dest)?.sync_all()?;
    }
    Ok(sha)
}

fn verify_slot_sha256_strict(record: &CoreSlotRecord) -> Result<(), TwinError> {
    verified_slot_bytes(record).map(|_| ())
}

fn verified_slot_bytes(record: &CoreSlotRecord) -> Result<Vec<u8>, TwinError> {
    let bytes = read_slot_bytes(record).map_err(|err| {
        let message = format!("failed to read Core Slot {} binary {}: {err}", record.slot, record.binary_path.display());
        // Open can report ENOENT for an ancestor. Confirm the slot directory still
        // exists and the slot entry itself is absent before blaming the candidate.
        if confirmed_missing(&record.binary_path, &err) {
            TwinError::FallbackFailed(message)
        } else {
            TwinError::Io(message)
        }
    })?;
    let actual = sha256_hex(&bytes);
    if actual != record.sha256 {
        return Err(TwinError::DigestMismatch {
            slot: record.slot,
            expected: record.sha256.clone(),
            actual,
        });
    }
    Ok(bytes)
}

fn confirmed_missing(path: &Path, err: &std::io::Error) -> bool {
    use std::io::ErrorKind::NotFound;
    err.kind() == NotFound
        && has_real_parent(path)
        && std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == NotFound)
}

fn has_real_parent(path: &Path) -> bool {
    path.parent().is_some_and(|dir| {
        std::fs::symlink_metadata(dir).is_ok_and(|meta| meta.file_type().is_dir())
    })
}

fn read_slot_bytes(record: &CoreSlotRecord) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    #[cfg(test)]
    let opened = TEST_SLOT_OPEN_ERRNO.with(|errno| match errno.take() {
        Some(errno) => Err(std::io::Error::from_raw_os_error(errno)),
        None => open_regular(&record.binary_path, false, false),
    });
    #[cfg(not(test))]
    let opened = open_regular(&record.binary_path, false, false);
    let mut file = opened?;
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn rejected_executable(err: &std::io::Error, bytes: &[u8]) -> bool {
    use std::os::unix::ffi::OsStrExt;
    const ENOEXEC: i32 = 8; // Darwin and Linux
    #[cfg(target_os = "macos")]
    const EBADARCH: i32 = 86;
    #[cfg(target_os = "macos")]
    const EBADMACHO: i32 = 88;
    match err.raw_os_error() {
        Some(ENOEXEC) => true,
        #[cfg(target_os = "macos")]
        Some(EBADARCH | EBADMACHO) => true,
        // ENOENT from spawn alone is ambiguous, particularly for native images.
        // A missing interpreter explicitly named by the verified image is evidence.
        _ if err.kind() == std::io::ErrorKind::NotFound => bytes
            .strip_prefix(b"#!")
            .and_then(|script| script.split(|&b| b == b'\n').next())
            .and_then(|line| line.split(u8::is_ascii_whitespace).find(|word| !word.is_empty()))
            .is_some_and(|name| {
                let path = Path::new(std::ffi::OsStr::from_bytes(name));
                path.is_absolute()
                    && std::fs::metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            }),
        _ => false,
    }
}

fn prepare_executable(bytes: &[u8], boot_dir: &Path) -> Result<PathBuf, TwinError> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let path = boot_dir.join("core");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o500)
        .open(&path)?;
    file.write_all(bytes)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o500))?;
    file.sync_all()?;
    Ok(path)
}

fn verify_core_attestation(
    candidate_bin: &Path,
    spec: &CoreAttestationSpec,
) -> Result<(), TwinError> {
    if spec.signer_identity.trim().is_empty() {
        return Err(TwinError::AttestationFailed(
            "signer_identity must not be empty".to_string(),
        ));
    }
    if spec.namespace.trim().is_empty() {
        return Err(TwinError::AttestationFailed(
            "attestation namespace must not be empty".to_string(),
        ));
    }
    if !spec.signature_path.is_file() {
        return Err(TwinError::AttestationFailed(format!(
            "signature file not found: {}",
            spec.signature_path.display()
        )));
    }
    if !spec.allowed_signers_path.is_file() {
        return Err(TwinError::AttestationFailed(format!(
            "allowed_signers file not found: {}",
            spec.allowed_signers_path.display()
        )));
    }

    let binary_bytes = crate::gate::read_regular_file(candidate_bin)?;
    let proc_spec = ProcSpec::new("ssh-keygen")
        .args([
            "-Y",
            "verify",
            "-f",
            spec.allowed_signers_path.to_str().unwrap_or(""),
            "-I",
            spec.signer_identity.as_str(),
            "-n",
            spec.namespace.as_str(),
            "-s",
            spec.signature_path.to_str().unwrap_or(""),
        ])
        .stdin_data(binary_bytes)
        .timeout_ms(10_000);

    let res = proc_run(&proc_spec)
        .map_err(|e| TwinError::AttestationFailed(format!("failed to execute ssh-keygen: {e}")))?;

    if res.timed_out || res.exit_code != Some(0) {
        let stderr = String::from_utf8_lossy(&res.stderr);
        let stdout = String::from_utf8_lossy(&res.stdout);
        return Err(TwinError::AttestationFailed(format!(
            "ssh-keygen -Y verify failed (exit={:?}, timed_out={}): {} {}",
            res.exit_code,
            res.timed_out,
            stdout.trim(),
            stderr.trim()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal Pure-Std JSON Codec for TwinCoreState
// ---------------------------------------------------------------------------

fn serialize_twin_state(state: &TwinCoreState) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"active_slot\":");
    write_json_str(state.active_slot.as_str(), &mut out);
    out.push_str(",\"pending_slot\":");
    match state.pending_slot {
        Some(s) => write_json_str(s.as_str(), &mut out),
        None => out.push_str("null"),
    }
    out.push_str(",\"slot_a\":");
    write_opt_slot_record(state.slot_a.as_ref(), &mut out);
    out.push_str(",\"slot_b\":");
    write_opt_slot_record(state.slot_b.as_ref(), &mut out);
    out.push_str(",\"total_promotions\":");
    out.push_str(&state.total_promotions.to_string());
    out.push_str(",\"total_rollbacks\":");
    out.push_str(&state.total_rollbacks.to_string());
    out.push_str(",\"last_event\":");
    write_json_str(&state.last_event, &mut out);
    out.push_str("}\n");
    out
}

fn write_opt_slot_record(rec: Option<&CoreSlotRecord>, out: &mut String) {
    let Some(r) = rec else {
        out.push_str("null");
        return;
    };
    out.push_str("{\"slot\":");
    write_json_str(r.slot.as_str(), out);
    out.push_str(",\"binary_path\":");
    write_json_str(&r.binary_path.to_string_lossy(), out);
    out.push_str(",\"sha256\":");
    write_json_str(&r.sha256, out);
    out.push_str(",\"generation\":");
    out.push_str(&r.generation.to_string());
    out.push_str(",\"staged_at_unix_ms\":");
    out.push_str(&r.staged_at_unix_ms.to_string());
    out.push_str(",\"committed_at_unix_ms\":");
    match r.committed_at_unix_ms {
        Some(ts) => out.push_str(&ts.to_string()),
        None => out.push_str("null"),
    }
    out.push_str(",\"description\":");
    write_json_str(&r.description, out);
    out.push('}');
}

/// Where `stage` installs generation `generation` of `slot`: a path no earlier record names.
fn staged_binary_path(slots: &Path, slot: CoreSlot, generation: u64) -> PathBuf {
    slots.join(format!("{}-{generation}", slot.binary_filename()))
}

fn slot_directory(state_dir: &Path) -> Result<PathBuf, TwinError> {
    let slots = state_dir.join("slots");
    if !std::fs::symlink_metadata(&slots)?.file_type().is_dir() {
        return Err(TwinError::StateCorrupt(
            "slots must be a directory, not a symlink".into(),
        ));
    }
    Ok(slots)
}

fn load_twin_state(state_dir: &Path) -> Result<TwinCoreState, TwinError> {
    let path = state_dir.join(STATE_FILENAME);
    if !path.exists() {
        return Err(TwinError::NotInitialized(state_dir.to_path_buf()));
    }
    let mut state = parse_twin_state(&crate::gate::read_regular_text(&path)?)?;
    if state
        .active_record()
        .is_none_or(|r| r.committed_at_unix_ms.is_none())
        || state.pending_slot == Some(state.active_slot)
        || state.pending_slot.is_some_and(|slot| {
            state
                .slot_record(slot)
                .is_some_and(|r| r.committed_at_unix_ms.is_some())
        })
    {
        return Err(TwinError::StateCorrupt(
            "invalid active/pending slot relationship".into(),
        ));
    }
    let slots = slot_directory(state_dir)?;
    for slot in [CoreSlot::A, CoreSlot::B] {
        if let Some(mut record) = state.slot_record(slot).cloned() {
            // `init` installs the fixed slot path; `stage` a path named by its generation.
            let allowed = [slots.join(slot.binary_filename()), staged_binary_path(&slots, slot, record.generation)];
            let Some(path) = allowed.iter().find(|path| **path == record.binary_path).filter(|path| {
                !std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
            }) else {
                return Err(TwinError::StateCorrupt(format!(
                    "slot {slot} binary_path must be {} or {} without symlink redirection",
                    allowed[0].display(),
                    allowed[1].display()
                )));
            };
            record.binary_path = path.clone();
            state.set_slot_record(record);
        }
    }
    if state
        .pending_slot
        .is_some_and(|slot| state.slot_record(slot).is_none())
    {
        return Err(TwinError::StateCorrupt(
            "pending slot missing record".into(),
        ));
    }
    Ok(state)
}

fn parse_twin_state(input: &str) -> Result<TwinCoreState, TwinError> {
    let val = parse_json_checked(input, 32, |token| match token {
        SchemaToken::ArrayStart => Err("Twin state does not support arrays"),
        _ => require_unsigned_integer(token),
    })
    .map_err(TwinError::StateCorrupt)?;
    let obj = val
        .as_object()
        .ok_or_else(|| TwinError::StateCorrupt("state root must be JSON object".to_string()))?;

    let active_slot = req_str(obj, "active_slot")?
        .parse::<CoreSlot>()
        .map_err(TwinError::StateCorrupt)?;
    let pending_slot = match obj.get("pending_slot") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => Some(s.parse::<CoreSlot>().map_err(TwinError::StateCorrupt)?),
        _ => {
            return Err(TwinError::StateCorrupt(
                "pending_slot must be string or null".to_string(),
            ));
        }
    };
    let slot_a = parse_opt_slot_record(obj.get("slot_a"), CoreSlot::A)?;
    let slot_b = parse_opt_slot_record(obj.get("slot_b"), CoreSlot::B)?;
    let total_promotions = req_u64(obj, "total_promotions")?;
    let total_rollbacks = req_u64(obj, "total_rollbacks")?;
    let last_event = req_str(obj, "last_event")?.to_string();

    Ok(TwinCoreState {
        active_slot,
        pending_slot,
        slot_a,
        slot_b,
        total_promotions,
        total_rollbacks,
        last_event,
    })
}

fn parse_opt_slot_record(
    val: Option<&JsonValue>,
    expected_slot: CoreSlot,
) -> Result<Option<CoreSlotRecord>, TwinError> {
    match val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => {
            let obj = v.as_object().ok_or_else(|| {
                TwinError::StateCorrupt("slot record must be JSON object".to_string())
            })?;
            let slot = req_str(obj, "slot")?
                .parse::<CoreSlot>()
                .map_err(TwinError::StateCorrupt)?;
            if slot != expected_slot {
                return Err(TwinError::StateCorrupt(format!(
                    "slot record mismatch: expected {expected_slot}, found {slot}"
                )));
            }
            let sha256 = req_str(obj, "sha256")?.to_string();
            if !is_valid_sha256_hex(&sha256) {
                return Err(TwinError::StateCorrupt(format!(
                    "invalid sha256 digest in slot {slot}: '{sha256}'"
                )));
            }
            let committed_at_unix_ms = match obj.get("committed_at_unix_ms") {
                None | Some(JsonValue::Null) => None,
                Some(v) if v.as_u64().is_some() => v.as_u64(),
                _ => {
                    return Err(TwinError::StateCorrupt(
                        "committed_at_unix_ms must be u64 or null".to_string(),
                    ));
                }
            };
            Ok(Some(CoreSlotRecord {
                slot,
                binary_path: PathBuf::from(req_str(obj, "binary_path")?),
                sha256,
                generation: req_u64(obj, "generation")?,
                staged_at_unix_ms: req_u64(obj, "staged_at_unix_ms")?,
                committed_at_unix_ms,
                description: req_str(obj, "description")?.to_string(),
            }))
        }
    }
}

fn req_str<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str) -> Result<&'a str, TwinError> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| TwinError::StateCorrupt(format!("missing or non-string field '{key}'")))
}

fn req_u64(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64, TwinError> {
    obj.get(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| TwinError::StateCorrupt(format!("missing or non-u64 field '{key}'")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicU64;

    static HANDOFF_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    const PARSER_STATE: &str = r#"{"active_slot":"A","total_promotions":0,"total_rollbacks":0,"last_event":"test"}"#;

    #[test]
    fn twin_schema_applies_to_ignored_and_shadowed_members() {
        crate::json::test_support::assert_ignored_member_schema(
            PARSER_STATE,
            |input| parse_twin_state(input).is_ok(),
            "18446744073709551615",
            &["[0]", "-0", "-1", "1.0", "1e0", "18446744073709551616"],
        );
    }

    #[test]
    fn twin_rejects_array_before_traversing_its_contents() {
        // The malformed first element would produce a different error if read.
        let input = crate::json::test_support::append_members(PARSER_STATE, r#""extra":[!"#);
        assert!(matches!(parse_twin_state(&input), Err(TwinError::StateCorrupt(detail))
            if detail == "Twin state does not support arrays"));
    }

    #[test]
    fn twin_json_scalar_depth_boundary() {
        crate::json::test_support::assert_scalar_depth_boundary(PARSER_STATE, 32, |input| {
            parse_twin_state(input).is_ok()
        });
    }

    #[test]
    fn twin_state_checks_json_syntax_and_keeps_unsigned_schema() {
        let state = |promotions, event| format!(r#"{{"active_slot":"A","total_promotions":{promotions},"total_rollbacks":0,"last_event":"{event}"}}"#);
        assert_eq!(parse_twin_state(&state("1", r"A\uD83D\uDE00B")).unwrap().last_event, "A😀B");
        for n in ["01", "1.0", "1e0", "-1", "[]"] {
            assert!(parse_twin_state(&state(n, "event")).is_err(), "{n}");
        }
        for escape in [r"\uD83D", r"\uDE00", r"\uD83D\u0041", r"\u+041"] {
            assert!(parse_twin_state(&state("1", escape)).is_err(), "{escape}");
        }
    }

    #[test]
    fn launch_attribution_distinguishes_loader_errors_and_ready_io() {
        let mut format_errors = vec![8]; // ENOEXEC
        if cfg!(target_os = "macos") {
            format_errors.extend([86, 88]); // EBADARCH, EBADMACHO
        }
        for pending in [false, true] {
            for (format_error, errno) in format_errors.iter().map(|&n| (true, n)).chain([(false, 24)]) {
                let dir = PrivateDir::new(&std::env::temp_dir(), "loader-test").unwrap();
                let a = dir.0.join("a");
                let b = dir.0.join("b");
                let marker = dir.0.join("replacement");
                write_exec(&a, "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\ntouch \"$1\"\necho VERIFIED_A\n");
                write_exec(&b, "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\nexit 0\n");
                let mut sup = TwinSupervisor::init(dir.0.join("state"), &a, "A").unwrap();
                sup.stage_candidate(&b, "B", &PreflightPolicy::default().run_self_test(false)).unwrap();
                if !pending { sup.supervise_launch(&[], 2000).unwrap(); }
                let manifest = sup.state_dir().join(STATE_FILENAME);
                let before = std::fs::read(&manifest).unwrap();
                let injected = if format_error { &TEST_SPAWN_ERRNO } else { &TEST_READY_OPEN_ERRNO };
                injected.with(|cell| cell.set(Some(errno)));
                let out = sup.supervise_loop(&[marker.to_str().unwrap().into()], &SuperviseLoopOptions::default().auto_recover(true));
                if format_error {
                    assert!(out.is_ok(), "loader errno {errno}: {out:?}");
                    assert!(marker.exists());
                    assert_eq!(sup.status().active_slot, CoreSlot::A);
                    assert_eq!(sup.status().pending_slot, None);
                    assert_eq!(sup.status().total_rollbacks, 1);
                } else {
                    assert!(matches!(out, Err(TwinError::Io(ref msg)) if msg.contains("os error 24")), "{out:?}");
                    assert!(!marker.exists());
                    assert_eq!(std::fs::read(manifest).unwrap(), before);
                }
            }
        }
    }

    #[test]
    fn host_spawn_failures_preserve_active_and_pending_state() {
        #[cfg(target_os = "macos")]
        const EAGAIN: i32 = 35;
        #[cfg(target_os = "linux")]
        const EAGAIN: i32 = 11;

        let mut failures = Vec::new();
        for pending in [false, true] {
            for (at_open, errno) in [
                (false, EAGAIN), (false, 24), (false, 23), (false, 12),
                (false, 13), (false, 7), (false, 2), // EACCES, E2BIG, ambiguous ENOENT
                (true, 24), (true, 23), (true, 13), (true, 2),
            ] {
                let dir = PrivateDir::new(&std::env::temp_dir(), "spawn-error-test").unwrap();
                let marker = dir.0.join("executed");
                let binary = dir.0.join("source");
                write_exec(&binary, "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\nprintf '%s' \"$KERVEX_TWIN_SLOT\" > \"$1\"\n");
                let state_dir = dir.0.join("state");
                let mut sup = TwinSupervisor::init(&state_dir, &binary, "A").unwrap();
                let args = [marker.to_str().unwrap().to_owned()];
                sup.stage_candidate(&binary, "B", &PreflightPolicy::default().run_self_test(false)).unwrap();
                if !pending {
                    sup.supervise_launch(&args, 2000).unwrap();
                    assert_eq!(sup.status().active_slot, CoreSlot::B);
                    std::fs::remove_file(&marker).unwrap();
                }
                let manifest = state_dir.join(STATE_FILENAME);
                let before = std::fs::read(&manifest).unwrap();
                if at_open {
                    TEST_SLOT_OPEN_ERRNO.with(|cell| cell.set(Some(errno)));
                } else {
                    TEST_SPAWN_ERRNO.with(|cell| cell.set(Some(errno)));
                }
                let result = sup.supervise_loop(&args, &SuperviseLoopOptions::default().auto_recover(true));
                let io_matches = matches!(&result, Err(TwinError::Io(msg)) if msg.contains(&std::io::Error::from_raw_os_error(errno).to_string()));
                let unchanged = std::fs::read(&manifest).unwrap() == before;
                if !io_matches || !unchanged || marker.exists() {
                    failures.push((pending, at_open, errno, result, unchanged, std::fs::read_to_string(&marker).ok()));
                }
            }
        }
        assert!(failures.is_empty(), "host spawn error changed slot state or launched a replacement: {failures:?}");
    }

    #[test]
    fn missing_interpreter_rejects_active_and_pending_boots() {
        for pending in [false, true] {
            let dir = PrivateDir::new(&std::env::temp_dir(), "interpreter-test").unwrap();
            let interpreter = dir.0.join("sh");
            std::os::unix::fs::symlink("/bin/sh", &interpreter).unwrap();
            let active = dir.0.join("active");
            write_exec(&active, "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\necho VERIFIED_A\n");
            let candidate = dir.0.join("candidate");
            write_exec(&candidate, &format!("#!{}\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\necho VERIFIED_B\n", interpreter.display()));
            let mut sup = TwinSupervisor::init(dir.0.join("state"), &active, "A").unwrap();
            sup.stage_candidate(&candidate, "B", &PreflightPolicy::default().run_self_test(false)).unwrap();
            if !pending {
                assert!(matches!(sup.supervise_launch(&[], 2000).unwrap(), SuperviseOutcome::Promoted { slot: CoreSlot::B, .. }));
            }
            std::fs::remove_file(interpreter).unwrap();
            let outcome = sup.supervise_loop(&[], &SuperviseLoopOptions::default().auto_recover(true)).unwrap();
            match outcome {
                SuperviseOutcome::RolledBackToActive { active_slot: CoreSlot::A, fallback_stdout, fallback_exit_code: 0, .. } if pending => assert_eq!(fallback_stdout, "VERIFIED_A\n"),
                SuperviseOutcome::ActiveRan { slot: CoreSlot::A, stdout, exit_code: 0, .. } if !pending => assert_eq!(stdout, "VERIFIED_A\n"),
                other => panic!("wrong missing-interpreter recovery: {other:?}"),
            }
            let disk = TwinSupervisor::open(sup.state_dir()).unwrap();
            assert_eq!(disk.status().active_slot, CoreSlot::A);
            assert_eq!(disk.status().pending_slot, None);
            assert_eq!(disk.status().total_rollbacks, 1);
        }
    }

    #[test]
    fn integrity_recovery_selects_once_from_locked_current_state() {
        let dir = temp_dir("integrity-selection");
        let source = dir.join("source");
        write_exec(
            &source,
            "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\nexit 0\n",
        );
        let mut sup = TwinSupervisor::init(dir.join("state"), &source, "initial").unwrap();
        sup.stage_candidate(
            &source,
            "B",
            &PreflightPolicy::default().run_self_test(false),
        )
        .unwrap();
        sup.supervise_launch(&[], 1000).unwrap();
        let b = sup.state.active_record().unwrap().clone();
        std::fs::remove_file(&b.binary_path).unwrap();
        write_exec(&b.binary_path, "#!/bin/sh\nexit 2\n");
        let failure = verify_slot_sha256_strict(&b).unwrap_err();
        assert!(verify_slot_sha256_strict(sup.state.slot_record(CoreSlot::A).unwrap()).is_ok());
        let mut stager = TwinSupervisor::open(&sup.state_dir).unwrap();
        stager
            .stage_candidate(
                &source,
                "uncommitted A",
                &PreflightPolicy::default().run_self_test(false),
            )
            .unwrap();
        let before = std::fs::read(sup.state_dir.join(STATE_FILENAME)).unwrap();
        let out = sup.recover_after_runtime_crash(-1, 1, &mut [false; 2], Some(failure.clone()));
        assert_eq!(out.unwrap_err(), failure);
        assert_eq!(
            std::fs::read(sup.state_dir.join(STATE_FILENAME)).unwrap(),
            before
        );
        assert_eq!(sup.state.pending_slot, Some(CoreSlot::A));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn state_admission_rejects_uncommitted_active_and_committed_pending() {
        let dir = temp_dir("commit-admission");
        let binary = dir.join("source");
        write_exec(&binary, "#!/bin/sh\nexit 0\n");
        let mut sup = TwinSupervisor::init(dir.join("state"), &binary, "initial").unwrap();
        sup.stage_candidate(
            &binary,
            "pending",
            &PreflightPolicy::default().run_self_test(false),
        )
        .unwrap();
        let original = sup.state.clone();
        let mut defects = Vec::new();
        for active_defect in [true, false] {
            sup.state = original.clone();
            if active_defect {
                sup.state.active_slot = CoreSlot::B;
                sup.state.pending_slot = None;
            } else {
                sup.state.slot_b.as_mut().unwrap().committed_at_unix_ms = Some(1);
            }
            sup.save_state().unwrap();
            if TwinSupervisor::open(&sup.state_dir).is_ok() || sup.reload_state().is_ok() {
                defects.push(active_defect);
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
        assert!(
            defects.is_empty(),
            "admitted invalid commit states: {defects:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_twin_boot_guards_creation() {
        if !crate::pal::probe_child("twin::tests::darwin_twin_boot_guards_creation", |_| None) { return; }
        let dir = temp_dir("boot-creation");
        let source = dir.join("source");
        write_exec(&source, "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\necho BOOTED\n");
        let mut sup = TwinSupervisor::init(dir.join("state"), &source, "initial").unwrap();
        let record = sup.state.active_record().unwrap().clone();
        crate::pal::assert_one_guarded_creation(|| {
            let out = sup.run_monitored_child(&record, &[], 1000, false).unwrap();
            assert_eq!(out.stdout, "BOOTED\n");
        });
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn launch_snapshot_survives_source_slot_replacement() {
        let dir = temp_dir("snapshot");
        let source = dir.join("source");
        write_exec(&source, "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\necho VERIFIED\n");
        let mut sup = TwinSupervisor::init(dir.join("state"), &source, "initial").unwrap();
        let record = sup.state.active_record().unwrap().clone();
        let output = sup.run_monitored_child_at_spawn(&record, &[], 1000, false, |executable| {
            assert_ne!(executable, record.binary_path);
            std::fs::remove_file(&record.binary_path).unwrap();
            write_exec(&record.binary_path, "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\necho UNVERIFIED\n");
        }).unwrap();
        assert_eq!(output.stdout, "VERIFIED\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = HANDOFF_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-twin-handoff-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_exec(path: &Path, script: &str) {
        std::fs::write(path, script).expect("write script");
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).expect("chmod +x");
    }

    #[test]
    fn test_supervise_with_handoff_no_pending_does_not_loop() {
        let dir = temp_dir("no-pending");
        let state_dir = dir.join("state");
        let core_a = dir.join("core_a.sh");
        write_exec(
            &core_a,
            "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\necho 'exit-75-no-pending'\nexit 75\n",
        );

        let mut sup = TwinSupervisor::init(&state_dir, &core_a, "v1").expect("init");
        let outcome = sup
            .supervise_with_handoff(&[], 2_000, 4)
            .expect("supervise_with_handoff");
        match outcome {
            SuperviseOutcome::ActiveRan {
                slot, exit_code, ..
            } => {
                assert_eq!(slot, CoreSlot::A);
                assert_eq!(exit_code, TWIN_HANDOFF_EXIT_CODE);
            }
            other => panic!("expected ActiveRan(75), got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_supervise_with_handoff_reloads_and_promotes_staged_slot_b() {
        let dir = temp_dir("promote-b");
        let state_dir = dir.join("state");
        let staged_snapshot_dir = dir.join("staged_snap");

        // Core B: healthy evolved core that prints its slot and exits 0.
        let core_b = dir.join("core_b.sh");
        write_exec(
            &core_b,
            "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\necho \"EVOLVED_SLOT=$KERVEX_TWIN_SLOT\"\nexit 0\n",
        );

        // Pre-compute a valid staged `twin_state.json` + `core-b-2` by staging in a helper copy,
        // so Core A's script can simulate `/evolve-core` staging Slot B on disk and exiting 75!
        let core_a_stub = dir.join("core_a.sh");
        let core_a_script = format!(
            "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\ncp '{snap}/slots/core-b-2' \"$KERVEX_TWIN_STATE/slots/core-b-2\"\nchmod +x \"$KERVEX_TWIN_STATE/slots/core-b-2\"\ncp '{snap}/twin_state.json' \"$KERVEX_TWIN_STATE/twin_state.json\"\nexit 75\n",
            snap = staged_snapshot_dir.display()
        );
        write_exec(&core_a_stub, &core_a_script);

        // Initialize real supervisor state (Slot A active, no pending).
        let mut sup = TwinSupervisor::init(&state_dir, &core_a_stub, "v1").expect("init");

        // Build staged snapshot in a separate dir using the exact same paths rewritten to `state_dir`.
        let mut snap_sup =
            TwinSupervisor::init(&staged_snapshot_dir, &core_a_stub, "v1").expect("init snap");
        let policy = PreflightPolicy::default().run_self_test(false);
        snap_sup
            .stage_candidate(&core_b, "v2-evolved", &policy)
            .expect("stage snap b");
        let snap_json = std::fs::read_to_string(staged_snapshot_dir.join(STATE_FILENAME))
            .unwrap()
            .replace(
                staged_snapshot_dir.to_string_lossy().as_ref(),
                state_dir.to_string_lossy().as_ref(),
            );
        std::fs::write(staged_snapshot_dir.join(STATE_FILENAME), snap_json).unwrap();

        // Launch with handoff enabled: Core A stages Slot B and exits 75 -> supervisor reloads & promotes Slot B!
        let outcome = sup
            .supervise_with_handoff(&[], 2_000, 4)
            .expect("supervise_with_handoff");
        match outcome {
            SuperviseOutcome::Promoted {
                slot,
                previous_slot,
                exit_code,
                stdout,
                ..
            } => {
                assert_eq!(slot, CoreSlot::B);
                assert_eq!(previous_slot, CoreSlot::A);
                assert_eq!(exit_code, 0);
                assert!(stdout.contains("EVOLVED_SLOT=B"));
            }
            other => panic!("expected Promoted(B), got {other:?}"),
        }
        assert_eq!(sup.status().active_slot, CoreSlot::B);
        assert_eq!(sup.status().pending_slot, None);
        assert_eq!(sup.status().total_promotions, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
