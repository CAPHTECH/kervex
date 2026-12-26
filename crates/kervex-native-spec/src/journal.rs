//! Slot-specific append-only Audit & Rollback Journal boundary for `kervex-native`.
//!
//! Grounded in `src/journal.rs`. Generic SafeFS, descriptor locking, torn-tail repair,
//! and FIPS 180-4 SHA-256 primitives live in `kervex-core-spec` (`[Q13]`).

use crate::pal::PalError;
use kervex_core_spec::CoreOsError;
use std::fmt;
use std::path::Path;

pub const AUDIT_JOURNAL_FILENAME: &str = "audit_journal.jsonl";
pub const SLOT_MANIFEST_FILENAME: &str = "slot_manifest.json";

/// Errors returned while opening, validating, inspecting, or appending to the Audit Journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalError {
    Pal(PalError),
    CoreOs(CoreOsError),
    Io(String),
    UnterminatedTail {
        line: usize,
    },
    InvalidFormat {
        line: usize,
        detail: String,
    },
    SequenceMismatch {
        line: usize,
        expected: u64,
        found: u64,
    },
    InvalidDigest {
        line: usize,
        field: &'static str,
        value: String,
    },
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JournalError::Pal(err) => write!(f, "PAL error: {err}"),
            JournalError::CoreOs(err) => write!(f, "{err}"),
            JournalError::Io(msg) => write!(f, "journal I/O error: {msg}"),
            JournalError::UnterminatedTail { line } => write!(
                f,
                "unterminated journal tail at line {line}; read-only inspection did not repair it"
            ),
            JournalError::InvalidFormat { line, detail } => write!(
                f,
                "corrupt complete journal record at line {line} (possible tampering): {detail}"
            ),
            JournalError::SequenceMismatch {
                line,
                expected,
                found,
            } => write!(
                f,
                "corrupt complete journal sequence at line {line} (possible tampering): expected {expected}, found {found}"
            ),
            JournalError::InvalidDigest { line, field, value } => write!(
                f,
                "corrupt complete journal digest for '{field}' at line {line} (possible tampering): '{value}'"
            ),
        }
    }
}

impl std::error::Error for JournalError {}

impl From<PalError> for JournalError {
    fn from(err: PalError) -> Self {
        JournalError::Pal(err)
    }
}

impl From<CoreOsError> for JournalError {
    fn from(err: CoreOsError) -> Self {
        JournalError::CoreOs(err)
    }
}

/// Structured lifecycle events persisted in the append-only Audit & Rollback Journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalEvent {
    /// Start a new in-memory lifetime for this slot name at baseline generation 0.
    SlotRegistered { slot_id: String },
    SlotStaged {
        slot_id: String,
        generation: u64,
        artifact_sha256: String,
        size_bytes: usize,
        description: String,
    },
    SlotActivated {
        slot_id: String,
        generation: u64,
        previous_generation: Option<u64>,
        artifact_sha256: String,
    },
    SlotTrapFault {
        slot_id: String,
        generation: u64,
        trap_kind: String,
        fault_addr: u64,
        fault_pc: u64,
    },
    SlotRolledBack {
        slot_id: String,
        from_generation: u64,
        to_generation: u64,
        reason: String,
    },
    VerificationRecorded {
        slot_id: String,
        artifact_sha256: String,
        contract_digest: Option<String>,
        binding_digest: Option<String>,
        suite_digest: Option<String>,
        target: Option<String>,
        admission: String,
        run_id: String,
        limitations: Vec<String>,
        notes: String,
    },
}

impl JournalEvent {
    pub fn kind(&self) -> &'static str {
        match self {
            JournalEvent::SlotRegistered { .. } => "SlotRegistered",
            JournalEvent::SlotStaged { .. } => "SlotStaged",
            JournalEvent::SlotActivated { .. } => "SlotActivated",
            JournalEvent::SlotTrapFault { .. } => "SlotTrapFault",
            JournalEvent::SlotRolledBack { .. } => "SlotRolledBack",
            JournalEvent::VerificationRecorded { .. } => "VerificationRecorded",
        }
    }

    pub fn slot_id(&self) -> &str {
        match self {
            JournalEvent::SlotRegistered { slot_id }
            | JournalEvent::SlotStaged { slot_id, .. }
            | JournalEvent::SlotActivated { slot_id, .. }
            | JournalEvent::SlotTrapFault { slot_id, .. }
            | JournalEvent::SlotRolledBack { slot_id, .. }
            | JournalEvent::VerificationRecorded { slot_id, .. } => slot_id.as_str(),
        }
    }
}

/// Single numbered, timestamped Audit Journal entry stored as one JSONL line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRecord {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub event: JournalEvent,
}

/// Snapshot of a single peripheral slot persisted atomically via `SafeFs::atomic_write`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotManifestEntry {
    pub slot_id: String,
    pub dispatchable: bool,
    pub active_generation: u64,
    pub fallback_generation: u64,
    pub active_sha256: String,
    pub generation_count: usize,
}

/// Crash-safe manifest snapshot of active and fallback generations for all slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotManifestSnapshot {
    pub updated_at_ms: u64,
    pub target: String,
    pub slots: Vec<SlotManifestEntry>,
}

/// Append-only Audit & Rollback Journal Port (`[QN8]`).
///
/// # Critical Read-Only Inspection Invariants
/// - `validate_inspection_path(state_dir)` and `reload_readonly(state_dir)` MUST NEVER
///   create directories, create `audit.lock` (or any lock/temp file), mutate bytes on
///   disk, follow symlinks, or truncate/repair an unterminated trailing line.
/// - `reload_readonly` returns `Err(JournalError::UnterminatedTail { .. })` when bytes
///   follow the last newline.
/// - `append` assigns strictly monotonic `seq` starting at `1` and validates 64-char
///   lowercase hex SHA-256 digests before writing.
pub trait AuditJournalPort: Send + Sync {
    fn validate_inspection_path(&self, state_dir: &Path) -> Result<(), JournalError>;
    fn reload_readonly(&self, state_dir: &Path) -> Result<Vec<JournalRecord>, JournalError>;
    fn open_rw(&self, state_dir: &Path) -> Result<(), JournalError>;
    fn append(&self, event: JournalEvent) -> Result<JournalRecord, JournalError>;
    fn records(&self) -> Vec<JournalRecord>;
    fn records_for_slot(&self, slot_id: &str) -> Vec<JournalRecord>;
    fn last_seq(&self) -> u64;
    fn save_manifest(&self, snapshot: &SlotManifestSnapshot) -> Result<(), JournalError>;
    fn load_manifest(&self, state_dir: &Path) -> Result<Option<SlotManifestSnapshot>, JournalError>;
}
