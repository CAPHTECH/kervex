//! Audit & reproducible slot bundle tooling boundary for `kervex-native`.
//!
//! Grounded in `src/audit.rs`.

use crate::gate::{
    AttestationReport, AttestationRequirement, AttestationScope, GateError, ReplayReport,
    VerificationGatePort,
};
use crate::journal::JournalError;
use crate::pal::PalError;
use kervex_core_spec::{CoreSlot, TwinError};
use std::fmt;
use std::path::{Path, PathBuf};

pub const BUNDLE_SCHEMA: &str = "kervex.audit_bundle/1";

/// Severity of an individual finding emitted by audit or bundle verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditSeverity {
    Info,
    Warning,
    Error,
}

impl AuditSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            AuditSeverity::Info => "INFO",
            AuditSeverity::Warning => "WARN",
            AuditSeverity::Error => "ERROR",
        }
    }
}

impl fmt::Display for AuditSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured diagnostic finding from audit or bundle verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFinding {
    pub severity: AuditSeverity,
    pub code: String,
    pub detail: String,
}

impl AuditFinding {
    pub fn new(
        severity: AuditSeverity,
        code: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            severity,
            code: code.into(),
            detail: detail.into(),
        }
    }
}

/// Aggregate result of auditing an Audit Journal and optional Twin Core state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    pub ok: bool,
    pub journal_records: usize,
    pub verifications_checked: usize,
    pub activations_checked: usize,
    pub rollbacks_seen: usize,
    pub twin_checked: bool,
    pub twin_active_slot: Option<CoreSlot>,
    pub attestation_ok: Option<bool>,
    pub replay_checked: usize,
    pub findings: Vec<AuditFinding>,
}

/// Request describing a self-contained reproducible audit bundle to export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleExportRequest {
    pub slot_id: String,
    pub suite_path: PathBuf,
    pub artifact_path: PathBuf,
    pub journal_dir: PathBuf,
    pub out_dir: PathBuf,
}

/// Provenance entry for a single file inside an exported audit bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleFileEntry {
    pub name: String,
    pub sha256: String,
    pub size_bytes: usize,
}

/// Manifest written as `bundle_manifest.json` inside an exported bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleManifest {
    pub schema: String,
    pub slot_id: String,
    pub created_at_unix_ms: u64,
    pub target: String,
    pub files: Vec<BundleFileEntry>,
}

/// Result of verifying an exported audit bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVerifyReport {
    pub ok: bool,
    pub slot_id: String,
    pub files_verified: usize,
    pub findings: Vec<AuditFinding>,
}

/// Optional live verification gate check executed during bundle import.
pub struct BundleImportVerify<'a> {
    pub gate: &'a dyn VerificationGatePort,
    pub store_dir: &'a Path,
}

/// Request describing how to import a verified audit bundle into `slots_dir`.
pub struct BundleImportRequest<'a> {
    pub bundle_dir: PathBuf,
    pub slots_dir: PathBuf,
    pub slot_dir_name: Option<String>,
    pub overwrite: bool,
    pub verify_gate: Option<BundleImportVerify<'a>>,
}

/// Result of importing a verified audit bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleImportReport {
    pub slot_id: String,
    pub installed_dir: PathBuf,
    pub suite_path: PathBuf,
    pub artifact_path: PathBuf,
    pub artifact_sha256: String,
    pub gate_verified: bool,
    pub files_installed: usize,
}

/// Errors returned by audit and bundle tooling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    Journal(JournalError),
    Twin(TwinError),
    Gate(GateError),
    Pal(PalError),
    Io(String),
    BundleInvalid(String),
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuditError::Journal(err) => write!(f, "journal audit error: {err}"),
            AuditError::Twin(err) => write!(f, "twin core audit error: {err}"),
            AuditError::Gate(err) => write!(f, "gate audit error: {err}"),
            AuditError::Pal(err) => write!(f, "PAL error: {err}"),
            AuditError::Io(msg) => write!(f, "audit I/O error: {msg}"),
            AuditError::BundleInvalid(msg) => write!(f, "invalid audit bundle: {msg}"),
        }
    }
}

impl std::error::Error for AuditError {}

impl From<JournalError> for AuditError {
    fn from(err: JournalError) -> Self {
        AuditError::Journal(err)
    }
}

impl From<TwinError> for AuditError {
    fn from(err: TwinError) -> Self {
        AuditError::Twin(err)
    }
}

impl From<GateError> for AuditError {
    fn from(err: GateError) -> Self {
        AuditError::Gate(err)
    }
}

impl From<PalError> for AuditError {
    fn from(err: PalError) -> Self {
        AuditError::Pal(err)
    }
}

/// Read-only audit & reproducible bundle tooling Port (`[QN8]`).
///
/// # Invariants
/// - `audit_journal` and `verify_slot_bundle` are STRICTLY read-only: they MUST NEVER
///   create directories, create `audit.lock`, repair torn tails, or mutate disk.
/// - `verify_slot_bundle` fails closed on unsafe paths (`../`, absolute, symlinks),
///   schema mismatch, missing files, size mismatch, or SHA-256 mismatch.
pub trait AuditToolPort: Send + Sync {
    fn audit_journal(
        &self,
        journal_dir: &Path,
        twin_state_dir: Option<&Path>,
    ) -> Result<AuditReport, AuditError>;

    fn audit_attestation(
        &self,
        req: &AttestationRequirement,
        expected: AttestationScope<'_>,
    ) -> Result<AttestationReport, AuditError>;

    fn replay_audit_counterexamples(
        &self,
        gate: &dyn VerificationGatePort,
        store_dir: &Path,
        counterexample_ids: &[String],
        artifact: Option<&Path>,
    ) -> Result<Vec<ReplayReport>, AuditError>;

    fn export_slot_bundle(&self, req: &BundleExportRequest) -> Result<BundleManifest, AuditError>;
    fn validate_bundle_inputs(&self, bundle_dir: &Path) -> Result<(), AuditError>;
    fn verify_slot_bundle(&self, bundle_dir: &Path) -> Result<BundleVerifyReport, AuditError>;
    fn import_slot_bundle(
        &self,
        req: &BundleImportRequest<'_>,
        seed_slots_dir: Option<&Path>,
    ) -> Result<BundleImportReport, AuditError>;
}
