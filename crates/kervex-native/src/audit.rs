//! Read-only Audit & reproducible slot bundle tooling implementation (`[QN8]`).

use crate::gate::{parse_suite_metadata_impl, verify_attestation_impl};
use crate::journal::DefaultAuditJournal;
use crate::overlay::publish_dir;
use crate::pal::DefaultExecutableMemory;
use crate::util::{
    atomic_write, copy_regular_file, is_single_path_component, now_unix_ms, parse_json,
    random_hex, read_regular_file, read_regular_text, sha256_hex, validate_slot_layers,
    validate_slot_write, write_json_str, JsonValue, GATE_DEPTH,
};
use kervex_native_spec::{
    AttestationReport, AttestationRequirement, AttestationScope, AuditError, AuditFinding,
    AuditJournalPort, AuditReport, AuditSeverity, AuditToolPort, BundleExportRequest,
    BundleFileEntry, BundleImportReport, BundleImportRequest, BundleManifest, BundleVerifyReport,
    ExecutableMemoryPort, GateRequest, JournalEvent, ReplayReport, VerificationGatePort,
    AUDIT_JOURNAL_FILENAME, BUNDLE_SCHEMA,
};
use std::path::{Path, PathBuf};

fn bundle_manifest_to_json(manifest: &BundleManifest) -> String {
    let mut out = String::from("{\"schema\":");
    write_json_str(&manifest.schema, &mut out);
    out.push_str(",\"slot_id\":");
    write_json_str(&manifest.slot_id, &mut out);
    out.push_str(",\"created_at_unix_ms\":");
    out.push_str(&manifest.created_at_unix_ms.to_string());
    out.push_str(",\"target\":");
    write_json_str(&manifest.target, &mut out);
    out.push_str(",\"files\":[");
    for (i, f) in manifest.files.iter().enumerate() {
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

fn bundle_manifest_from_json(raw: &str) -> Result<BundleManifest, AuditError> {
    let val = parse_json(raw, GATE_DEPTH)
        .map_err(|e| AuditError::BundleInvalid(format!("invalid bundle_manifest.json: {e}")))?;
    let schema = val
        .get("schema")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| AuditError::BundleInvalid("missing schema".into()))?
        .to_string();
    if schema != BUNDLE_SCHEMA {
        return Err(AuditError::BundleInvalid(format!(
            "unsupported bundle schema `{schema}` (expected `{BUNDLE_SCHEMA}`)"
        )));
    }
    let slot_id = val
        .get("slot_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| AuditError::BundleInvalid("missing slot_id".into()))?
        .to_string();
    let created_at_unix_ms = val
        .get("created_at_unix_ms")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let target = val
        .get("target")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let files_arr = val
        .get("files")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| AuditError::BundleInvalid("missing files array".into()))?;
    let mut files = Vec::with_capacity(files_arr.len());
    for item in files_arr {
        let name = item
            .get("name")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| AuditError::BundleInvalid("file entry missing name".into()))?
            .to_string();
        if !is_single_path_component(&name) {
            return Err(AuditError::BundleInvalid(format!(
                "unsafe bundle file name `{name}`"
            )));
        }
        let sha256 = item
            .get("sha256")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| AuditError::BundleInvalid("file entry missing sha256".into()))?
            .to_string();
        let size_bytes = item
            .get("size_bytes")
            .and_then(JsonValue::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| AuditError::BundleInvalid("file entry missing size_bytes".into()))?;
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

pub struct DefaultAuditTool;

impl AuditToolPort for DefaultAuditTool {
    fn audit_journal(
        &self,
        journal_dir: &Path,
        twin_state_dir: Option<&Path>,
    ) -> Result<AuditReport, AuditError> {
        let journal = DefaultAuditJournal::new();
        let records = journal.reload_readonly(journal_dir)?;
        let mut findings = Vec::new();
        let mut verifications_checked = 0usize;
        let mut activations_checked = 0usize;
        let mut rollbacks_seen = 0usize;

        for rec in &records {
            match &rec.event {
                JournalEvent::VerificationRecorded { .. } => {
                    verifications_checked += 1;
                }
                JournalEvent::SlotActivated { .. } => {
                    activations_checked += 1;
                }
                JournalEvent::SlotRolledBack {
                    slot_id,
                    from_generation,
                    to_generation,
                    ..
                } => {
                    rollbacks_seen += 1;
                    findings.push(AuditFinding::new(
                        AuditSeverity::Info,
                        "SLOT_ROLLBACK",
                        format!("slot '{slot_id}' rolled back gen-{from_generation} -> gen-{to_generation}"),
                    ));
                }
                _ => {}
            }
        }

        let twin_checked = twin_state_dir.is_some();
        let ok = !findings.iter().any(|f| f.severity == AuditSeverity::Error);
        Ok(AuditReport {
            ok,
            journal_records: records.len(),
            verifications_checked,
            activations_checked,
            rollbacks_seen,
            twin_checked,
            twin_active_slot: None,
            attestation_ok: None,
            replay_checked: 0,
            findings,
        })
    }

    fn audit_attestation(
        &self,
        req: &AttestationRequirement,
        expected: AttestationScope<'_>,
    ) -> Result<AttestationReport, AuditError> {
        verify_attestation_impl(req, expected).map_err(AuditError::Gate)
    }

    fn replay_audit_counterexamples(
        &self,
        gate: &dyn VerificationGatePort,
        store_dir: &Path,
        counterexample_ids: &[String],
        artifact: Option<&Path>,
    ) -> Result<Vec<ReplayReport>, AuditError> {
        let mut reports = Vec::with_capacity(counterexample_ids.len());
        for id in counterexample_ids {
            let report = gate.replay_counterexample(id, artifact, store_dir)?;
            reports.push(report);
        }
        Ok(reports)
    }

    fn export_slot_bundle(&self, req: &BundleExportRequest) -> Result<BundleManifest, AuditError> {
        let suite_meta = parse_suite_metadata_impl(&req.suite_path)?;
        std::fs::create_dir_all(&req.out_dir).map_err(|e| AuditError::Io(e.to_string()))?;

        let mut files = Vec::new();
        let mut copy_entry = |src: &Path, name: &str| -> Result<(), AuditError> {
            let bytes = read_regular_file(src).map_err(|e| {
                AuditError::Io(format!("failed to read {}: {e}", src.display()))
            })?;
            let dst = req.out_dir.join(name);
            atomic_write(&dst, &bytes)?;
            files.push(BundleFileEntry {
                name: name.to_string(),
                sha256: sha256_hex(&bytes),
                size_bytes: bytes.len(),
            });
            Ok(())
        };

        let suite_name = req
            .suite_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "suite.toml".to_string());
        copy_entry(&req.suite_path, &suite_name)?;
        let artifact_name = req
            .artifact_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "artifact.bin".to_string());
        copy_entry(&req.artifact_path, &artifact_name)?;
        if let Some(ref c) = suite_meta.contract {
            if c.is_file() {
                let cname = c
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "contract.toml".to_string());
                copy_entry(c, &cname)?;
            }
        }
        if let Some(ref b) = suite_meta.binding {
            if b.is_file() {
                let bname = b
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "binding.toml".to_string());
                copy_entry(b, &bname)?;
            }
        }
        let jpath = req.journal_dir.join(AUDIT_JOURNAL_FILENAME);
        if jpath.is_file() {
            copy_entry(&jpath, AUDIT_JOURNAL_FILENAME)?;
        }

        let manifest = BundleManifest {
            schema: BUNDLE_SCHEMA.to_string(),
            slot_id: req.slot_id.clone(),
            created_at_unix_ms: now_unix_ms(),
            target: DefaultExecutableMemory.target_info().mukoz_routine_target.to_string(),
            files,
        };
        let manifest_path = req.out_dir.join("bundle_manifest.json");
        atomic_write(&manifest_path, bundle_manifest_to_json(&manifest).as_bytes())?;
        Ok(manifest)
    }

    fn validate_bundle_inputs(&self, bundle_dir: &Path) -> Result<(), AuditError> {
        let meta = std::fs::symlink_metadata(bundle_dir).map_err(|e| {
            AuditError::BundleInvalid(format!(
                "bundle directory unavailable '{}': {e}",
                bundle_dir.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(AuditError::BundleInvalid(format!(
                "bundle directory must not be a symlink: {}",
                bundle_dir.display()
            )));
        }
        if !meta.is_dir() {
            return Err(AuditError::BundleInvalid(format!(
                "bundle path is not a directory: {}",
                bundle_dir.display()
            )));
        }
        let manifest_path = bundle_dir.join("bundle_manifest.json");
        let manifest_raw = read_regular_text(&manifest_path).map_err(|e| {
            AuditError::BundleInvalid(format!(
                "missing or unreadable bundle_manifest.json: {e}"
            ))
        })?;
        let _ = bundle_manifest_from_json(&manifest_raw)?;
        Ok(())
    }

    fn verify_slot_bundle(&self, bundle_dir: &Path) -> Result<BundleVerifyReport, AuditError> {
        self.validate_bundle_inputs(bundle_dir)?;
        let manifest_raw = read_regular_text(&bundle_dir.join("bundle_manifest.json"))
            .map_err(|e| AuditError::Io(e.to_string()))?;
        let manifest = bundle_manifest_from_json(&manifest_raw)?;

        let mut findings = Vec::new();
        let mut verified = 0usize;
        for entry in &manifest.files {
            let path = bundle_dir.join(&entry.name);
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    findings.push(AuditFinding::new(
                        AuditSeverity::Error,
                        "MISSING_FILE",
                        format!("bundle file '{}' missing: {e}", entry.name),
                    ));
                    continue;
                }
            };
            if meta.file_type().is_symlink() {
                findings.push(AuditFinding::new(
                    AuditSeverity::Error,
                    "SYMLINK_REFUSED",
                    format!("bundle file '{}' is a symlink", entry.name),
                ));
                continue;
            }
            let bytes = match read_regular_file(&path) {
                Ok(b) => b,
                Err(e) => {
                    findings.push(AuditFinding::new(
                        AuditSeverity::Error,
                        "UNREADABLE_FILE",
                        format!("failed to read '{}': {e}", entry.name),
                    ));
                    continue;
                }
            };
            if bytes.len() != entry.size_bytes {
                findings.push(AuditFinding::new(
                    AuditSeverity::Error,
                    "SIZE_MISMATCH",
                    format!(
                        "bundle file '{}' size mismatch: expected {}, got {}",
                        entry.name,
                        entry.size_bytes,
                        bytes.len()
                    ),
                ));
                continue;
            }
            let digest = sha256_hex(&bytes);
            if digest != entry.sha256 {
                findings.push(AuditFinding::new(
                    AuditSeverity::Error,
                    "DIGEST_MISMATCH",
                    format!(
                        "bundle file '{}' SHA-256 mismatch: expected {}, got {digest}",
                        entry.name, entry.sha256
                    ),
                ));
                continue;
            }
            verified += 1;
        }

        let ok = !findings.iter().any(|f| f.severity == AuditSeverity::Error);
        Ok(BundleVerifyReport {
            ok,
            slot_id: manifest.slot_id,
            files_verified: verified,
            findings,
        })
    }

    fn import_slot_bundle(
        &self,
        req: &BundleImportRequest<'_>,
        seed_slots_dir: Option<&Path>,
    ) -> Result<BundleImportReport, AuditError> {
        let verification = self.verify_slot_bundle(&req.bundle_dir)?;
        if !verification.ok {
            return Err(AuditError::BundleInvalid(format!(
                "bundle verification failed with {} finding(s)",
                verification.findings.len()
            )));
        }
        validate_slot_layers(seed_slots_dir, &req.slots_dir)
            .map_err(AuditError::BundleInvalid)?;
        let manifest_raw = read_regular_text(&req.bundle_dir.join("bundle_manifest.json"))
            .map_err(|e| AuditError::Io(e.to_string()))?;
        let manifest = bundle_manifest_from_json(&manifest_raw)?;

        let dir_name = req
            .slot_dir_name
            .clone()
            .unwrap_or_else(|| manifest.slot_id.clone());
        if !is_single_path_component(&dir_name) {
            return Err(AuditError::BundleInvalid(format!(
                "invalid target slot directory name `{dir_name}`"
            )));
        }
        let target = req.slots_dir.join(&dir_name);
        validate_slot_write(seed_slots_dir, &req.slots_dir, &target)
            .map_err(AuditError::BundleInvalid)?;
        if target.exists() && !req.overwrite {
            return Err(AuditError::BundleInvalid(format!(
                "target slot directory already exists: {}",
                target.display()
            )));
        }

        std::fs::create_dir_all(&req.slots_dir).map_err(|e| AuditError::Io(e.to_string()))?;
        let nonce = random_hex(16).map_err(|e| AuditError::Io(e.to_string()))?;
        let staging = req.slots_dir.join(format!(".kervex-import-{nonce}"));
        std::fs::create_dir(&staging).map_err(|e| AuditError::Io(e.to_string()))?;

        let mut suite_name = None::<String>;
        let mut artifact_name = None::<String>;
        let mut artifact_sha = String::new();
        for entry in &manifest.files {
            if let Err(e) = copy_regular_file(&req.bundle_dir.join(&entry.name), &staging.join(&entry.name)) {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(AuditError::Io(e.to_string()));
            }
            if entry.name.starts_with("suite") && entry.name.ends_with(".toml") {
                suite_name = Some(entry.name.clone());
            } else if entry.name.ends_with(".bin") {
                artifact_name = Some(entry.name.clone());
                artifact_sha = entry.sha256.clone();
            }
        }

        let suite_rel = suite_name.unwrap_or_else(|| "suite.toml".to_string());
        let artifact_rel = artifact_name.unwrap_or_else(|| "artifact.bin".to_string());
        let mut gate_verified = false;
        if let Some(ref verify) = req.verify_gate {
            let mut g_req = GateRequest::new(staging.join(&suite_rel), verify.store_dir);
            g_req.artifact = Some(staging.join(&artifact_rel));
            if let Err(e) = verify.gate.verify_candidate(&g_req) {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(AuditError::Gate(e));
            }
            gate_verified = true;
        }

        let replace = target.exists();
        if let Err(e) = publish_dir(&staging, &target, replace) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(AuditError::Io(e.to_string()));
        }

        Ok(BundleImportReport {
            slot_id: manifest.slot_id,
            installed_dir: target.clone(),
            suite_path: PathBuf::from(&target).join(suite_rel),
            artifact_path: PathBuf::from(&target).join(artifact_rel),
            artifact_sha256: artifact_sha,
            gate_verified,
            files_installed: manifest.files.len(),
        })
    }
}
