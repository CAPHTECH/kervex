//! Reproducible Audit Journal, Twin Core, Attestation, Counterexample Replay,
//! and Self-Contained Audit Bundle tooling for Kervex (Phase 4).
//!
//! Pure `std` (zero external dependencies).

use crate::json::{parse_json_checked, require_unsigned_integer, write_string as write_json_str, JsonValue};
use crate::gate::{
    parse_suite_metadata, verify_attestation, AttestationReport, AttestationRequirement, GateError,
    GateRequest, ReplayReport, VerificationGate,
};
use crate::journal::{
    is_valid_sha256_hex, now_unix_ms, sha256_hex, AuditJournal, JournalError, JournalEvent,
};
use crate::pal::{self, PalError};
use crate::twin::{CoreSlot, TwinError, TwinSupervisor};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};

pub const BUNDLE_SCHEMA: &str = "kervex.audit_bundle/1";
const BUNDLE_MANIFEST_FILENAME: &str = "bundle_manifest.json";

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

/// Structured diagnostic finding from [`audit_journal`] or [`verify_slot_bundle`].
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

/// Aggregate result of auditing a Kervex Audit Journal and optional Twin Core state.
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
#[derive(Debug, Clone)]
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

/// Manifest written atomically as `bundle_manifest.json` inside an exported bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleManifest {
    pub schema: String,
    pub slot_id: String,
    pub created_at_unix_ms: u64,
    pub target: String,
    pub files: Vec<BundleFileEntry>,
}

/// Result of verifying an exported audit bundle via [`verify_slot_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVerifyReport {
    pub ok: bool,
    pub slot_id: String,
    pub files_verified: usize,
    pub findings: Vec<AuditFinding>,
}

/// Optional live [`VerificationGate`] check executed during [`import_slot_bundle`]
/// before atomically installing the slot into `slots_dir`.
pub struct BundleImportVerify<'a> {
    pub gate: &'a VerificationGate,
    pub store_dir: &'a Path,
}

/// Request describing how to import a verified audit bundle into a Kervex `slots/` directory.
pub struct BundleImportRequest<'a> {
    pub bundle_dir: PathBuf,
    pub slots_dir: PathBuf,
    pub slot_dir_name: Option<String>,
    pub overwrite: bool,
    pub verify_gate: Option<BundleImportVerify<'a>>,
}

/// Result of importing a verified audit bundle via [`import_slot_bundle`].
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

impl From<std::io::Error> for AuditError {
    fn from(err: std::io::Error) -> Self {
        AuditError::Io(err.to_string())
    }
}

// ---------------------------------------------------------------------------
// Audit Journal & Twin Core Auditing
// ---------------------------------------------------------------------------

/// Reload and validate the append-only Audit Journal, cross-check manifest vs
/// staged/activated SHA-256 provenance digests, and optionally audit Twin Core
/// state and on-disk Slot A/B binary SHA-256 digests.
pub fn audit_journal(
    journal_dir: &Path,
    twin_state_dir: Option<&Path>,
) -> Result<AuditReport, AuditError> {
    let journal = AuditJournal::reload(journal_dir)?;
    let records = journal.records();

    let mut findings = Vec::new();
    let mut ok = true;
    let mut verifications_checked = 0usize;
    let mut activations_checked = 0usize;
    let mut rollbacks_seen = 0usize;

    // Track (slot_id, generation) -> staged sha256 and latest active generation per slot.
    let mut staged_digests: HashMap<(String, u64), String> = HashMap::new();
    // Missing entry = initial baseline; explicit None = current generation faulted
    // without a subsequent eligible rollback or activation.
    let mut latest_active: HashMap<String, Option<(u64, String)>> = HashMap::new();
    let baseline = |id: &str| (0, sha256_hex(format!("kervex:baseline:{id}").as_bytes()));

    for rec in &records {
        match &rec.event {
            JournalEvent::SlotRegistered { slot_id } => {
                // Generation numbers restart at registration; no older staged
                // digest or fault state is evidence for this lifetime.
                staged_digests.retain(|(id, _), _| id != slot_id);
                latest_active.insert(slot_id.clone(), Some(baseline(slot_id)));
            }
            JournalEvent::VerificationRecorded {
                slot_id,
                artifact_sha256,
                ..
            } => {
                verifications_checked += 1;
                if !is_valid_sha256_hex(artifact_sha256) {
                    ok = false;
                    findings.push(AuditFinding::new(
                        AuditSeverity::Error,
                        "INVALID_VERIFICATION_DIGEST",
                        format!("seq {}: invalid SHA-256 for slot '{slot_id}'", rec.seq),
                    ));
                }
            }
            JournalEvent::SlotStaged {
                slot_id,
                generation,
                artifact_sha256,
                ..
            } => {
                staged_digests.insert((slot_id.clone(), *generation), artifact_sha256.clone());
            }
            JournalEvent::SlotActivated {
                slot_id,
                generation,
                artifact_sha256,
                ..
            } => {
                activations_checked += 1;
                if *generation > 0 {
                    match staged_digests.get(&(slot_id.clone(), *generation)) {
                        Some(staged_sha) if staged_sha == artifact_sha256 => {}
                        Some(staged_sha) => {
                            ok = false;
                            findings.push(AuditFinding::new(
                                AuditSeverity::Error,
                                "ACTIVATION_STAGE_DIGEST_MISMATCH",
                                format!(
                                    "seq {}: slot '{slot_id}' gen-{generation} activated sha={artifact_sha256} != staged sha={staged_sha}",
                                    rec.seq
                                ),
                            ));
                        }
                        None => {
                            ok = false;
                            findings.push(AuditFinding::new(
                                AuditSeverity::Error,
                                "ACTIVATION_WITHOUT_STAGE",
                                format!(
                                    "seq {}: slot '{slot_id}' gen-{generation} activated without prior SlotStaged record",
                                    rec.seq
                                ),
                            ));
                        }
                    }
                }
                latest_active.insert(slot_id.clone(), Some((*generation, artifact_sha256.clone())));
            }
            JournalEvent::SlotRolledBack {
                slot_id,
                to_generation,
                ..
            } => {
                rollbacks_seen += 1;
                if let Some(staged_sha) = staged_digests.get(&(slot_id.clone(), *to_generation)) {
                    latest_active.insert(slot_id.clone(), Some((*to_generation, staged_sha.clone())));
                } else if *to_generation == 0 {
                    latest_active.insert(slot_id.clone(), Some(baseline(slot_id)));
                }
            }
            JournalEvent::SlotTrapFault { slot_id, generation, .. } => {
                let current = match latest_active.get(slot_id) {
                    Some(active) => active.as_ref().map(|(id, _)| *id),
                    None => Some(0),
                };
                if current == Some(*generation) {
                    latest_active.insert(slot_id.clone(), None);
                }
            }
        }
    }

    // Cross-check persisted manifest snapshot (if present) against journal trail.
    if let Some(manifest) = journal.load_manifest()? {
        for entry in &manifest.slots {
            let (dispatchable, (expected_gen, expected_sha)) = match latest_active.get(&entry.slot_id) {
                Some(Some(active)) => (true, active.clone()),
                Some(None) => (false, baseline(&entry.slot_id)),
                None => (true, baseline(&entry.slot_id)),
            };
            if entry.dispatchable != dispatchable
                || entry.active_generation != expected_gen
                || entry.active_sha256 != expected_sha
                || (!dispatchable && entry.fallback_generation != 0)
            {
                ok = false;
                findings.push(AuditFinding::new(
                    AuditSeverity::Error,
                    "MANIFEST_JOURNAL_MISMATCH",
                    format!(
                        "manifest slot '{}' reports dispatchable={}, gen-{} ({}), fallback gen-{} but journal expects dispatchable={}, gen-{} ({})",
                        entry.slot_id,
                        entry.dispatchable,
                        entry.active_generation,
                        entry.active_sha256,
                        entry.fallback_generation,
                        dispatchable,
                        expected_gen,
                        expected_sha
                    ),
                ));
            }
        }
    }

    // Optional Twin Core state & on-disk A/B binary integrity audit.
    let mut twin_checked = false;
    let mut twin_active_slot = None;
    if let Some(twin_dir) = twin_state_dir {
        twin_checked = true;
        let sup = TwinSupervisor::open(twin_dir)?;
        let st = sup.status();
        twin_active_slot = Some(st.active_slot);

        let twin_events = sup.journal_events()?;
        for (idx, line) in twin_events.iter().enumerate() {
            if parse_bundle_json(line).is_err() {
                ok = false;
                findings.push(AuditFinding::new(
                    AuditSeverity::Error,
                    "TWIN_JOURNAL_CORRUPT",
                    format!("twin_journal.jsonl line {} is not valid JSON", idx + 1),
                ));
            }
        }

        for slot in [CoreSlot::A, CoreSlot::B] {
            if let Some(rec) = st.slot_record(slot) {
                match crate::gate::read_regular_file(&rec.binary_path) {
                    Ok(bytes) => {
                        let actual = sha256_hex(&bytes);
                        if actual != rec.sha256 {
                            ok = false;
                            findings.push(AuditFinding::new(
                                AuditSeverity::Error,
                                "TWIN_BINARY_TAMPERED",
                                format!(
                                    "Twin Core Slot {} ({}) SHA-256 mismatch: expected={}, actual={}",
                                    slot,
                                    rec.binary_path.display(),
                                    rec.sha256,
                                    actual
                                ),
                            ));
                        }
                    }
                    Err(err) => {
                        ok = false;
                        findings.push(AuditFinding::new(
                            AuditSeverity::Error,
                            "TWIN_BINARY_MISSING",
                            format!(
                                "Twin Core Slot {} binary unreadable ({}): {err}",
                                slot,
                                rec.binary_path.display()
                            ),
                        ));
                    }
                }
            }
        }
    }

    Ok(AuditReport {
        ok,
        journal_records: records.len(),
        verifications_checked,
        activations_checked,
        rollbacks_seen,
        twin_checked,
        twin_active_slot,
        attestation_ok: None,
        replay_checked: 0,
        findings,
    })
}

/// Verify an OpenSSH `ssh-keygen -Y verify` operator attestation for an audited artifact.
pub fn audit_attestation(
    req: &AttestationRequirement,
    expected: crate::gate::AttestationScope<'_>,
) -> Result<AttestationReport, AuditError> {
    verify_attestation(req, expected).map_err(AuditError::Gate)
}

/// Replay one or more historical counterexamples through `VerificationGate` (`mukoz replay`).
pub fn replay_audit_counterexamples(
    gate: &VerificationGate,
    store_dir: &Path,
    counterexample_ids: &[String],
    artifact: Option<&Path>,
) -> Result<Vec<ReplayReport>, AuditError> {
    let mut reports = Vec::with_capacity(counterexample_ids.len());
    for id in counterexample_ids {
        let rep = gate.replay_counterexample(id, artifact, store_dir)?;
        reports.push(rep);
    }
    Ok(reports)
}

// ---------------------------------------------------------------------------
// Reproducible Audit Bundle Export & Verification
// ---------------------------------------------------------------------------

/// Export a self-contained, SHA-256-sealed audit bundle for `req.slot_id` into `req.out_dir`.
pub fn export_slot_bundle(req: &BundleExportRequest) -> Result<BundleManifest, AuditError> {
    std::fs::create_dir_all(&req.out_dir)?;

    let meta = parse_suite_metadata(&req.suite_path)?;
    let mut files = Vec::new();

    // Always include suite.toml and artifact.bin
    files.push(copy_and_hash(&req.suite_path, &req.out_dir, "suite.toml")?);
    files.push(copy_and_hash(
        &req.artifact_path,
        &req.out_dir,
        "artifact.bin",
    )?);

    if let Some(ref contract) = meta.contract {
        if contract.is_file() {
            files.push(copy_and_hash(contract, &req.out_dir, "contract.toml")?);
        }
    }
    if let Some(ref binding) = meta.binding {
        if binding.is_file() {
            files.push(copy_and_hash(binding, &req.out_dir, "binding.toml")?);
        }
    }
    if let Some(ref base) = meta.base {
        if base.is_file() {
            files.push(copy_and_hash(base, &req.out_dir, "base.bin")?);
        }
    }

    // Filter journal records for this slot into journal_excerpt.jsonl
    let journal = AuditJournal::reload(&req.journal_dir)?;
    let slot_records = journal.records_for_slot(&req.slot_id);
    let mut excerpt = String::new();
    for rec in &slot_records {
        excerpt.push_str(&rec.to_json_line());
        excerpt.push('\n');
    }
    let excerpt_bytes = excerpt.as_bytes();
    pal::fs::atomic_write(&req.out_dir.join("journal_excerpt.jsonl"), excerpt_bytes)?;
    files.push(BundleFileEntry {
        name: "journal_excerpt.jsonl".to_string(),
        sha256: sha256_hex(excerpt_bytes),
        size_bytes: excerpt_bytes.len(),
    });

    let manifest = BundleManifest {
        schema: BUNDLE_SCHEMA.to_string(),
        slot_id: req.slot_id.clone(),
        created_at_unix_ms: now_unix_ms(),
        target: pal::target_info().mukoz_routine_target.to_string(),
        files,
    };

    let manifest_json = serialize_bundle_manifest(&manifest);
    pal::fs::atomic_write(
        &req.out_dir.join(BUNDLE_MANIFEST_FILENAME),
        manifest_json.as_bytes(),
    )?;

    Ok(manifest)
}

/// Verify every file listed in `<bundle_dir>/bundle_manifest.json` against its
/// recorded SHA-256 digest and byte size (fail-closed).
fn open_bundle_manifest(bundle_dir: &Path) -> Result<std::fs::File, AuditError> {
    let manifest_path = bundle_dir.join(BUNDLE_MANIFEST_FILENAME);
    crate::gate::open_regular_file(&manifest_path).map(|(file, _)| file).map_err(|err| {
        AuditError::BundleInvalid(format!("{} must be a regular file: {err}", manifest_path.display()))
    })
}

pub fn validate_bundle_inputs(bundle_dir: &Path) -> Result<(), AuditError> {
    crate::paths::validate_operation_paths(&[], &[bundle_dir], &[]).map_err(AuditError::BundleInvalid)?;
    open_bundle_manifest(bundle_dir).map(drop)
}

pub fn verify_slot_bundle(bundle_dir: &Path) -> Result<BundleVerifyReport, AuditError> {
    use std::io::Read;
    let mut text = String::new();
    open_bundle_manifest(bundle_dir)?.read_to_string(&mut text)?;
    let manifest = parse_bundle_manifest(&text)?;
    if manifest.schema != BUNDLE_SCHEMA {
        return Err(AuditError::BundleInvalid(format!(
            "unsupported bundle schema '{}' (expected '{BUNDLE_SCHEMA}')",
            manifest.schema
        )));
    }

    let mut findings = Vec::new();
    let mut ok = true;
    let mut files_verified = 0usize;

    for entry in &manifest.files {
        if !is_safe_bundle_filename(&entry.name) {
            ok = false;
            findings.push(AuditFinding::new(
                AuditSeverity::Error,
                "UNSAFE_BUNDLE_PATH",
                format!("rejected unsafe bundle filename '{}'", entry.name),
            ));
            continue;
        }
        let path = bundle_dir.join(&entry.name);
        match crate::gate::read_regular_file(&path) {
            Ok(bytes) => {
                let actual_sha = sha256_hex(&bytes);
                if bytes.len() != entry.size_bytes || actual_sha != entry.sha256 {
                    ok = false;
                    findings.push(AuditFinding::new(
                        AuditSeverity::Error,
                        "BUNDLE_FILE_TAMPERED",
                        format!(
                            "file '{}' failed integrity check: expected {} bytes ({}), actual {} bytes ({})",
                            entry.name,
                            entry.size_bytes,
                            entry.sha256,
                            bytes.len(),
                            actual_sha
                        ),
                    ));
                } else {
                    files_verified += 1;
                }
            }
            Err(err) => {
                ok = false;
                findings.push(AuditFinding::new(
                    AuditSeverity::Error,
                    "BUNDLE_FILE_MISSING",
                    format!("file '{}' unreadable: {err}", entry.name),
                ));
            }
        }
    }

    Ok(BundleVerifyReport {
        ok,
        slot_id: manifest.slot_id,
        files_verified,
        findings,
    })
}

struct TempDirCleanup {
    path: PathBuf,
    armed: bool,
}

impl TempDirCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Fail-closed import of an exported Kervex audit bundle into `req.slots_dir`.
///
/// 1. Verifies every file listed in `bundle_manifest.json` via [`verify_slot_bundle`];
///    any missing file, path traversal, or SHA-256 mismatch aborts before touching `slots_dir`.
/// 2. Stages the verified suite, contract, binding, base, and artifact files into a
///    temporary sibling directory preserving the exact relative paths referenced by
///    `suite.toml` (so `suite_digest` stays identical and `SlotCatalog::discover` finds
///    the installed slot immediately).
/// 3. If `req.verify_gate` is set, executes `VerificationGate::verify_candidate` on the
///    staged slot before committing; a denied check cleans up the staging directory and
///    leaves `slots_dir` untouched.
/// 4. Atomically renames the staging directory into `<slots_dir>/<dir_name>`.
pub fn import_slot_bundle(req: &BundleImportRequest<'_>) -> Result<BundleImportReport, AuditError> {
    import_slot_bundle_checked(req, None, || {})
}

/// Notify a supervisor after admitting any explicit destination, before bundle work.
pub(crate) fn import_slot_bundle_checked(
    req: &BundleImportRequest<'_>,
    seed: Option<&Path>,
    ready: impl FnOnce(),
) -> Result<BundleImportReport, AuditError> {
    let custom_name = req.slot_dir_name.as_deref().map(str::trim);
    if let Some(custom) = custom_name.filter(|name| !is_safe_bundle_filename(name)) {
        return Err(AuditError::BundleInvalid(format!(
            "unsafe target slot directory name '{custom}'"
        )));
    }
    if let Some(name) = custom_name {
        validate_import_target(seed, req, &req.slots_dir.join(name))?;
    }
    validate_bundle_inputs(&req.bundle_dir)?;
    for member in ["suite.toml", "artifact.bin"] {
        let path = req.bundle_dir.join(member);
        crate::gate::open_regular_file(&path).map_err(|err| {
            AuditError::BundleInvalid(format!("{} must be a regular file: {err}", path.display()))
        })?;
    }
    crate::paths::validate_operation_paths(&[], &[], &[&req.slots_dir])
        .map_err(AuditError::BundleInvalid)?;
    if let Some(verify) = &req.verify_gate {
        crate::paths::validate_operation_paths(&[], &[], &[verify.store_dir])
            .map_err(AuditError::BundleInvalid)?;
        crate::paths::validate_output_path(seed, verify.store_dir)
            .map_err(AuditError::BundleInvalid)?;
    }
    ready();

    // Step 1: Fail-closed integrity check BEFORE touching `slots_dir`.
    let verify_rep = verify_slot_bundle(&req.bundle_dir)?;
    if !verify_rep.ok {
        let details: Vec<String> = verify_rep
            .findings
            .iter()
            .map(|f| format!("[{}] {}", f.code, f.detail))
            .collect();
        return Err(AuditError::BundleInvalid(format!(
            "bundle verification failed: {}",
            details.join("; ")
        )));
    }

    let manifest_text = crate::gate::read_regular_text(&req.bundle_dir.join(BUNDLE_MANIFEST_FILENAME))?;
    let manifest = parse_bundle_manifest(&manifest_text)?;

    let artifact_entry = manifest
        .files
        .iter()
        .find(|f| f.name == "artifact.bin")
        .ok_or_else(|| {
            AuditError::BundleInvalid("bundle manifest is missing 'artifact.bin'".to_string())
        })?;
    if !manifest.files.iter().any(|f| f.name == "suite.toml") {
        return Err(AuditError::BundleInvalid(
            "bundle manifest is missing 'suite.toml'".to_string(),
        ));
    }

    let dir_name =
        custom_name.map_or_else(|| sanitize_slot_dir_name(&manifest.slot_id), str::to_owned);

    let target_dir = req.slots_dir.join(&dir_name);
    // Parse suite.toml inside the verified bundle to recover exact relative layout.
    let bundle_suite_path = req.bundle_dir.join("suite.toml");
    let suite_meta = parse_suite_metadata(&bundle_suite_path)?;

    let contract_rel = extract_safe_rel_subpath(
        suite_meta.contract.as_deref(),
        &req.bundle_dir,
        Path::new("contract.toml"),
    )?;
    let binding_rel = extract_safe_rel_subpath(
        suite_meta.binding.as_deref(),
        &req.bundle_dir,
        Path::new("binding.toml"),
    )?;
    let base_rel = extract_safe_rel_subpath(
        suite_meta.base.as_deref(),
        &req.bundle_dir,
        Path::new("base.bin"),
    )?;
    let artifact_rel = extract_safe_rel_subpath(
        suite_meta.artifact_path.as_deref(),
        &req.bundle_dir,
        Path::new("artifact.bin"),
    )?;

    let suite_filename = suite_filename_for_target(&manifest.target);

    // Resolve every replacement/cleanup path before creating the staging directory.
    let nonce = now_unix_ms();
    let pid = std::process::id();
    let staging_dir = req.slots_dir.join(format!(
        ".kervex-import-{dir_name}-{pid}-{nonce}"
    ));
    let backup_dir = req.slots_dir.join(format!(
        ".kervex-import-bak-{dir_name}-{pid}-{nonce}"
    ));
    crate::paths::validate_distribution_write_root(&req.slots_dir)
        .map_err(AuditError::BundleInvalid)?;
    let replace_existing = validate_import_target(seed, req, &target_dir)?;
    for path in std::iter::once(&staging_dir).chain(replace_existing.then_some(&backup_dir)) {
        validate_import_destination(seed, &req.slots_dir, path)?;
    }
    if replace_existing {
        match backup_dir.symlink_metadata() {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(AuditError::BundleInvalid(
                    "import backup path already exists".to_string(),
                ));
            }
            Err(err) => return Err(err.into()),
        }
    }
    // Step 2: Stage into a sibling temp directory inside `slots_dir`.
    std::fs::create_dir_all(&req.slots_dir)?;
    // Descendants written below have safe relative paths in this fresh tree.
    std::fs::create_dir(&staging_dir)?;
    let mut staging_guard = TempDirCleanup::new(staging_dir.clone());

    let mut files_installed = 0usize;

    let staged_suite_path = staging_dir.join(suite_filename);
    copy_verified_file(&bundle_suite_path, &staged_suite_path)?;
    files_installed += 1;

    let staged_artifact_path = staging_dir.join(&artifact_rel);
    copy_verified_file(&req.bundle_dir.join("artifact.bin"), &staged_artifact_path)?;
    files_installed += 1;

    if manifest.files.iter().any(|f| f.name == "contract.toml") {
        copy_verified_file(
            &req.bundle_dir.join("contract.toml"),
            &staging_dir.join(&contract_rel),
        )?;
        files_installed += 1;
    }
    if manifest.files.iter().any(|f| f.name == "binding.toml") {
        copy_verified_file(
            &req.bundle_dir.join("binding.toml"),
            &staging_dir.join(&binding_rel),
        )?;
        files_installed += 1;
    }
    if manifest.files.iter().any(|f| f.name == "base.bin") {
        copy_verified_file(&req.bundle_dir.join("base.bin"), &staging_dir.join(&base_rel))?;
        files_installed += 1;
    }
    if manifest.files.iter().any(|f| f.name == "journal_excerpt.jsonl") {
        copy_verified_file(
            &req.bundle_dir.join("journal_excerpt.jsonl"),
            &staging_dir.join("journal_excerpt.jsonl"),
        )?;
        files_installed += 1;
    }
    copy_verified_file(
        &req.bundle_dir.join(BUNDLE_MANIFEST_FILENAME),
        &staging_dir.join(BUNDLE_MANIFEST_FILENAME),
    )?;
    files_installed += 1;

    // Step 3: Optional live VerificationGate admission check before atomic install.
    let mut gate_verified = false;
    if let Some(ref verify) = req.verify_gate {
        let gate_req =
            GateRequest::new(&staged_suite_path, verify.store_dir).artifact(&staged_artifact_path);
        verify.gate.verify_candidate(&gate_req)?;
        gate_verified = true;
    }

    // Step 4: Atomically move staging_dir -> target_dir.
    if replace_existing {
        std::fs::rename(&target_dir, &backup_dir).map_err(|e| {
            AuditError::Io(format!(
                "failed to back up existing slot dir '{}': {e}",
                target_dir.display()
            ))
        })?;
        if let Err(err) = std::fs::rename(&staging_dir, &target_dir) {
            let _ = std::fs::rename(&backup_dir, &target_dir);
            return Err(AuditError::Io(format!(
                "failed to install imported slot into '{}': {err}",
                target_dir.display()
            )));
        }
        let _ = std::fs::remove_dir_all(&backup_dir);
    } else {
        std::fs::rename(&staging_dir, &target_dir).map_err(|e| {
            AuditError::Io(format!(
                "failed to install imported slot into '{}': {e}",
                target_dir.display()
            ))
        })?;
    }

    staging_guard.disarm();

    Ok(BundleImportReport {
        slot_id: manifest.slot_id,
        suite_path: target_dir.join(suite_filename),
        artifact_path: target_dir.join(&artifact_rel),
        installed_dir: target_dir,
        artifact_sha256: artifact_entry.sha256.clone(),
        gate_verified,
        files_installed,
    })
}

fn copy_verified_file(src: &Path, dst: &Path) -> Result<(), AuditError> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let bytes = crate::gate::read_regular_file(src).map_err(|e| {
        AuditError::Io(format!(
            "failed to read verified bundle file '{}': {e}",
            src.display()
        ))
    })?;
    pal::fs::atomic_write(dst, &bytes)?;
    Ok(())
}

fn extract_safe_rel_subpath(
    resolved: Option<&Path>,
    base_dir: &Path,
    default_rel: &Path,
) -> Result<PathBuf, AuditError> {
    let Some(path) = resolved else {
        return Ok(default_rel.to_path_buf());
    };
    let rel = path.strip_prefix(base_dir).map_err(|_| {
        AuditError::BundleInvalid(format!(
            "suite.toml path '{}' escapes bundle root",
            path.display()
        ))
    })?;
    let mut normalized = PathBuf::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => normalized.push(seg),
            std::path::Component::CurDir => {}
            _ => {
                return Err(AuditError::BundleInvalid(format!(
                    "suite.toml path '{}' contains forbidden traversal component",
                    rel.display()
                )));
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Ok(default_rel.to_path_buf());
    }
    Ok(normalized)
}

fn suite_filename_for_target(target: &str) -> &'static str {
    let lower = target.to_ascii_lowercase();
    if lower.contains("arm64") || lower.contains("aarch64") {
        "suite.aarch64.toml"
    } else if lower.contains("x86_64") || lower.contains("x64") {
        "suite.x86_64.toml"
    } else {
        match pal::target_info().pal_id {
            "macos-aarch64" => "suite.aarch64.toml",
            "linux-x86_64" => "suite.x86_64.toml",
            _ => "suite.toml",
        }
    }
}

fn validate_import_destination(seed: Option<&Path>, user: &Path, target: &Path) -> Result<(), AuditError> {
    crate::paths::validate_twin_replacement(target).map_err(AuditError::BundleInvalid)?;
    crate::paths::validate_slot_write(seed, user, target).map_err(AuditError::BundleInvalid)
}

fn validate_import_target(seed: Option<&Path>, req: &BundleImportRequest<'_>, target: &Path) -> Result<bool, AuditError> {
    validate_import_destination(seed, &req.slots_dir, target)?;
    match target.symlink_metadata() {
        Ok(_) if !req.overwrite => Err(AuditError::BundleInvalid(format!(
            "target slot directory already exists: {} (enable overwrite to replace)",
            target.display()
        ))),
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn sanitize_slot_dir_name(slot_id: &str) -> String {
    let sanitized: String = slot_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('_');
    if trimmed.is_empty() {
        "imported_slot".to_string()
    } else {
        trimmed.to_string()
    }
}

fn copy_and_hash(src: &Path, out_dir: &Path, dest_name: &str) -> Result<BundleFileEntry, AuditError> {
    let bytes = crate::gate::read_regular_file(src).map_err(|e| {
        AuditError::Io(format!(
            "failed to read '{}' for bundle export: {e}",
            src.display()
        ))
    })?;
    let sha = sha256_hex(&bytes);
    pal::fs::atomic_write(&out_dir.join(dest_name), &bytes)?;
    Ok(BundleFileEntry {
        name: dest_name.to_string(),
        sha256: sha,
        size_bytes: bytes.len(),
    })
}

fn is_safe_bundle_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && name != "."
        && name != ".."
        && !name.contains("..")
}

// ---------------------------------------------------------------------------
// Minimal Pure-Std JSON Codec for BundleManifest
// ---------------------------------------------------------------------------

fn serialize_bundle_manifest(m: &BundleManifest) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"schema\":");
    write_json_str(&m.schema, &mut out);
    out.push_str(",\"slot_id\":");
    write_json_str(&m.slot_id, &mut out);
    out.push_str(",\"created_at_unix_ms\":");
    out.push_str(&m.created_at_unix_ms.to_string());
    out.push_str(",\"target\":");
    write_json_str(&m.target, &mut out);
    out.push_str(",\"files\":[");
    for (i, f) in m.files.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        write_json_str(&f.name, &mut out);
        out.push_str(",\"sha256\":");
        write_json_str(&f.sha256, &mut out);
        out.push_str(",\"size_bytes\":");
        out.push_str(&f.size_bytes.to_string());
        out.push('}');
    }
    out.push_str("]}\n");
    out
}

fn parse_bundle_manifest(input: &str) -> Result<BundleManifest, AuditError> {
    let val = parse_bundle_json(input).map_err(AuditError::BundleInvalid)?;
    let obj = val
        .as_object()
        .ok_or_else(|| AuditError::BundleInvalid("manifest must be a JSON object".to_string()))?;

    let schema = req_str(obj, "schema")?.to_string();
    let slot_id = req_str(obj, "slot_id")?.to_string();
    let created_at_unix_ms = req_u64(obj, "created_at_unix_ms")?;
    let target = req_str(obj, "target")?.to_string();
    let arr = obj
        .get("files")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| AuditError::BundleInvalid("manifest missing 'files' array".to_string()))?;

    let mut files = Vec::with_capacity(arr.len());
    for item in arr {
        let fobj = item
            .as_object()
            .ok_or_else(|| AuditError::BundleInvalid("file entry must be object".to_string()))?;
        let name = req_str(fobj, "name")?.to_string();
        let sha256 = req_str(fobj, "sha256")?.to_string();
        if !is_valid_sha256_hex(&sha256) {
            return Err(AuditError::BundleInvalid(format!(
                "invalid sha256 for '{name}': '{sha256}'"
            )));
        }
        let size_bytes = usize::try_from(req_u64(fobj, "size_bytes")?)
            .map_err(|_| AuditError::BundleInvalid("size_bytes overflow".to_string()))?;
        files.push(BundleFileEntry {
            name,
            sha256,
            size_bytes,
        });
    }

    Ok(BundleManifest {
        schema,
        slot_id,
        created_at_unix_ms,
        target,
        files,
    })
}

fn parse_bundle_json(input: &str) -> Result<JsonValue, String> {
    parse_json_checked(input, 32, require_unsigned_integer)
}

fn req_str<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str) -> Result<&'a str, AuditError> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| AuditError::BundleInvalid(format!("missing string field '{key}'")))
}

fn req_u64(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64, AuditError> {
    obj.get(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| AuditError::BundleInvalid(format!("missing u64 field '{key}'")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARSER_MANIFEST: &str = r#"{"schema":"bundle","slot_id":"slot","created_at_unix_ms":0,"target":"target","files":[]}"#;

    #[test]
    fn audit_schema_applies_to_ignored_and_shadowed_members() {
        crate::json::test_support::assert_ignored_member_schema(
            PARSER_MANIFEST,
            |input| parse_bundle_manifest(input).is_ok(),
            "[18446744073709551615]",
            &["-0", "-1", "1.0", "1e0", "18446744073709551616"],
        );
    }

    #[test]
    fn audit_json_scalar_depth_boundary() {
        crate::json::test_support::assert_scalar_depth_boundary(PARSER_MANIFEST, 32, |input| {
            parse_bundle_manifest(input).is_ok()
        });
    }

    #[test]
    fn bundle_checks_json_syntax_and_keeps_unsigned_schema() {
        let manifest = |time, slot| format!(r#"{{"schema":"bundle","slot_id":"{slot}","created_at_unix_ms":{time},"target":"target","files":[]}}"#);
        assert_eq!(parse_bundle_manifest(&manifest("1", r"A\uD83D\uDE00B")).unwrap().slot_id, "A😀B");
        for n in ["01", "1.0", "1e0", "-1"] {
            assert!(parse_bundle_manifest(&manifest(n, "slot")).is_err(), "{n}");
        }
        for escape in [r"\uD83D", r"\uDE00", r"\uD83D\u0041", r"\u+041"] {
            assert!(parse_bundle_manifest(&manifest("1", escape)).is_err(), "{escape}");
        }
    }
}
