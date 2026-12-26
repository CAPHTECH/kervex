//! Slot-specific append-only Audit & Rollback Journal implementation.
//!
//! Strictly read-only inspection (`validate_inspection_path`, `reload_readonly`)
//! NEVER creates directories, creates `audit.lock`, follows symlinks, or repairs
//! an `UnterminatedTail`.

use crate::util::{
    append_sync_file, is_valid_sha256_hex, now_unix_ms, open_append, open_regular,
    parse_json_unsigned, read_journal_bytes, truncate_torn_tail, write_json_str, FileLock,
    JsonValue, GATE_DEPTH,
};
use kervex_native_spec::{
    AuditJournalPort, JournalError, JournalEvent, JournalRecord, SlotManifestEntry,
    SlotManifestSnapshot, AUDIT_JOURNAL_FILENAME, SLOT_MANIFEST_FILENAME,
};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

fn journal_directory(path: &Path, create: bool) -> io::Result<()> {
    if create {
        std::fs::create_dir_all(path)?;
    }
    let spelling: PathBuf = path.components().collect();
    if !std::fs::symlink_metadata(spelling)?.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "journal directory must not be redirected through a symlink",
        ));
    }
    Ok(())
}

fn validate_event_digests(event: &JournalEvent, line: usize) -> Result<(), JournalError> {
    match event {
        JournalEvent::SlotStaged {
            artifact_sha256, ..
        }
        | JournalEvent::SlotActivated {
            artifact_sha256, ..
        }
        | JournalEvent::VerificationRecorded {
            artifact_sha256, ..
        } => {
            if !is_valid_sha256_hex(artifact_sha256) {
                return Err(JournalError::InvalidDigest {
                    line,
                    field: "artifact_sha256",
                    value: artifact_sha256.clone(),
                });
            }
        }
        JournalEvent::SlotRegistered { .. }
        | JournalEvent::SlotTrapFault { .. }
        | JournalEvent::SlotRolledBack { .. } => {}
    }
    Ok(())
}

fn write_opt_json_str(value: Option<&str>, out: &mut String) {
    match value {
        Some(s) => write_json_str(s, out),
        None => out.push_str("null"),
    }
}

pub(crate) fn record_to_json_line(record: &JournalRecord) -> String {
    let mut out = String::with_capacity(256);
    out.push_str("{\"seq\":");
    out.push_str(&record.seq.to_string());
    out.push_str(",\"timestamp_ms\":");
    out.push_str(&record.timestamp_ms.to_string());
    out.push_str(",\"kind\":");
    write_json_str(record.event.kind(), &mut out);

    match &record.event {
        JournalEvent::SlotRegistered { slot_id } => {
            out.push_str(",\"slot_id\":");
            write_json_str(slot_id, &mut out);
        }
        JournalEvent::SlotStaged {
            slot_id,
            generation,
            artifact_sha256,
            size_bytes,
            description,
        } => {
            out.push_str(",\"slot_id\":");
            write_json_str(slot_id, &mut out);
            out.push_str(",\"generation\":");
            out.push_str(&generation.to_string());
            out.push_str(",\"artifact_sha256\":");
            write_json_str(artifact_sha256, &mut out);
            out.push_str(",\"size_bytes\":");
            out.push_str(&size_bytes.to_string());
            out.push_str(",\"description\":");
            write_json_str(description, &mut out);
        }
        JournalEvent::SlotActivated {
            slot_id,
            generation,
            previous_generation,
            artifact_sha256,
        } => {
            out.push_str(",\"slot_id\":");
            write_json_str(slot_id, &mut out);
            out.push_str(",\"generation\":");
            out.push_str(&generation.to_string());
            out.push_str(",\"previous_generation\":");
            match previous_generation {
                Some(prev) => out.push_str(&prev.to_string()),
                None => out.push_str("null"),
            }
            out.push_str(",\"artifact_sha256\":");
            write_json_str(artifact_sha256, &mut out);
        }
        JournalEvent::SlotTrapFault {
            slot_id,
            generation,
            trap_kind,
            fault_addr,
            fault_pc,
        } => {
            out.push_str(",\"slot_id\":");
            write_json_str(slot_id, &mut out);
            out.push_str(",\"generation\":");
            out.push_str(&generation.to_string());
            out.push_str(",\"trap_kind\":");
            write_json_str(trap_kind, &mut out);
            out.push_str(",\"fault_addr\":");
            out.push_str(&fault_addr.to_string());
            out.push_str(",\"fault_pc\":");
            out.push_str(&fault_pc.to_string());
        }
        JournalEvent::SlotRolledBack {
            slot_id,
            from_generation,
            to_generation,
            reason,
        } => {
            out.push_str(",\"slot_id\":");
            write_json_str(slot_id, &mut out);
            out.push_str(",\"from_generation\":");
            out.push_str(&from_generation.to_string());
            out.push_str(",\"to_generation\":");
            out.push_str(&to_generation.to_string());
            out.push_str(",\"reason\":");
            write_json_str(reason, &mut out);
        }
        JournalEvent::VerificationRecorded {
            slot_id,
            artifact_sha256,
            contract_digest,
            binding_digest,
            suite_digest,
            target,
            admission,
            run_id,
            limitations,
            notes,
        } => {
            out.push_str(",\"slot_id\":");
            write_json_str(slot_id, &mut out);
            out.push_str(",\"artifact_sha256\":");
            write_json_str(artifact_sha256, &mut out);
            out.push_str(",\"contract_digest\":");
            write_opt_json_str(contract_digest.as_deref(), &mut out);
            out.push_str(",\"binding_digest\":");
            write_opt_json_str(binding_digest.as_deref(), &mut out);
            out.push_str(",\"suite_digest\":");
            write_opt_json_str(suite_digest.as_deref(), &mut out);
            out.push_str(",\"target\":");
            write_opt_json_str(target.as_deref(), &mut out);
            out.push_str(",\"admission\":");
            write_json_str(admission, &mut out);
            out.push_str(",\"run_id\":");
            write_json_str(run_id, &mut out);
            out.push_str(",\"limitations\":[");
            for (i, lim) in limitations.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_str(lim, &mut out);
            }
            out.push(']');
            out.push_str(",\"notes\":");
            write_json_str(notes, &mut out);
        }
    }

    out.push('}');
    out
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
    line: usize,
) -> Result<&'a str, JournalError> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| JournalError::InvalidFormat {
            line,
            detail: format!("missing or non-string field '{key}'"),
        })
}

fn opt_str(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    line: usize,
) -> Result<Option<String>, JournalError> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(JournalError::InvalidFormat {
            line,
            detail: format!("field '{key}' must be string or null"),
        }),
    }
}

fn req_u64(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    line: usize,
) -> Result<u64, JournalError> {
    obj.get(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| JournalError::InvalidFormat {
            line,
            detail: format!("missing or invalid integer field '{key}'"),
        })
}

fn opt_u64(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    line: usize,
) -> Result<Option<u64>, JournalError> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| JournalError::InvalidFormat {
                line,
                detail: format!("field '{key}' must be unsigned integer or null"),
            }),
    }
}

fn req_usize(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    line: usize,
) -> Result<usize, JournalError> {
    let val = req_u64(obj, key, line)?;
    usize::try_from(val).map_err(|_| JournalError::InvalidFormat {
        line,
        detail: format!("field '{key}' overflows usize"),
    })
}

fn opt_str_vec(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    line: usize,
) -> Result<Vec<String>, JournalError> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(Vec::new()),
        Some(JsonValue::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| JournalError::InvalidFormat {
                        line,
                        detail: format!("field '{key}' must contain only strings"),
                    })
            })
            .collect(),
        Some(_) => Err(JournalError::InvalidFormat {
            line,
            detail: format!("field '{key}' must be an array of strings"),
        }),
    }
}

pub(crate) fn record_from_json_line(line_no: usize, line: &str) -> Result<JournalRecord, JournalError> {
    let value = parse_json_unsigned(line, GATE_DEPTH).map_err(|detail| JournalError::InvalidFormat {
        line: line_no,
        detail,
    })?;
    let obj = value
        .as_object()
        .ok_or_else(|| JournalError::InvalidFormat {
            line: line_no,
            detail: "record must be a JSON object".to_string(),
        })?;
    let seq = req_u64(obj, "seq", line_no)?;
    let timestamp_ms = req_u64(obj, "timestamp_ms", line_no)?;
    let kind = req_str(obj, "kind", line_no)?;

    let event = match kind {
        "SlotRegistered" => JournalEvent::SlotRegistered {
            slot_id: req_str(obj, "slot_id", line_no)?.to_string(),
        },
        "SlotStaged" => JournalEvent::SlotStaged {
            slot_id: req_str(obj, "slot_id", line_no)?.to_string(),
            generation: req_u64(obj, "generation", line_no)?,
            artifact_sha256: req_str(obj, "artifact_sha256", line_no)?.to_string(),
            size_bytes: req_usize(obj, "size_bytes", line_no)?,
            description: req_str(obj, "description", line_no)?.to_string(),
        },
        "SlotActivated" => JournalEvent::SlotActivated {
            slot_id: req_str(obj, "slot_id", line_no)?.to_string(),
            generation: req_u64(obj, "generation", line_no)?,
            previous_generation: opt_u64(obj, "previous_generation", line_no)?,
            artifact_sha256: req_str(obj, "artifact_sha256", line_no)?.to_string(),
        },
        "SlotTrapFault" => JournalEvent::SlotTrapFault {
            slot_id: req_str(obj, "slot_id", line_no)?.to_string(),
            generation: req_u64(obj, "generation", line_no)?,
            trap_kind: req_str(obj, "trap_kind", line_no)?.to_string(),
            fault_addr: req_u64(obj, "fault_addr", line_no)?,
            fault_pc: req_u64(obj, "fault_pc", line_no)?,
        },
        "SlotRolledBack" => JournalEvent::SlotRolledBack {
            slot_id: req_str(obj, "slot_id", line_no)?.to_string(),
            from_generation: req_u64(obj, "from_generation", line_no)?,
            to_generation: req_u64(obj, "to_generation", line_no)?,
            reason: req_str(obj, "reason", line_no)?.to_string(),
        },
        "VerificationRecorded" => {
            let admission = match obj.get("admission").and_then(JsonValue::as_str) {
                Some(s) => s.to_string(),
                None => req_str(obj, "verdict", line_no)?.to_string(),
            };
            JournalEvent::VerificationRecorded {
                slot_id: req_str(obj, "slot_id", line_no)?.to_string(),
                artifact_sha256: req_str(obj, "artifact_sha256", line_no)?.to_string(),
                contract_digest: opt_str(obj, "contract_digest", line_no)?,
                binding_digest: opt_str(obj, "binding_digest", line_no)?,
                suite_digest: opt_str(obj, "suite_digest", line_no)?,
                target: opt_str(obj, "target", line_no)?,
                admission,
                run_id: req_str(obj, "run_id", line_no)?.to_string(),
                limitations: opt_str_vec(obj, "limitations", line_no)?,
                notes: req_str(obj, "notes", line_no)?.to_string(),
            }
        }
        other => {
            return Err(JournalError::InvalidFormat {
                line: line_no,
                detail: format!("unknown journal event kind '{other}'"),
            });
        }
    };

    validate_event_digests(&event, line_no)?;
    Ok(JournalRecord {
        seq,
        timestamp_ms,
        event,
    })
}

pub(crate) fn manifest_to_json(snapshot: &SlotManifestSnapshot) -> String {
    let mut out = String::with_capacity(256);
    out.push_str("{\"updated_at_ms\":");
    out.push_str(&snapshot.updated_at_ms.to_string());
    out.push_str(",\"target\":");
    write_json_str(&snapshot.target, &mut out);
    out.push_str(",\"slots\":[");
    for (i, slot) in snapshot.slots.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"slot_id\":");
        write_json_str(&slot.slot_id, &mut out);
        out.push_str(",\"dispatchable\":");
        out.push_str(if slot.dispatchable { "true" } else { "false" });
        out.push_str(",\"active_generation\":");
        out.push_str(&slot.active_generation.to_string());
        out.push_str(",\"fallback_generation\":");
        out.push_str(&slot.fallback_generation.to_string());
        out.push_str(",\"active_sha256\":");
        write_json_str(&slot.active_sha256, &mut out);
        out.push_str(",\"generation_count\":");
        out.push_str(&slot.generation_count.to_string());
        out.push('}');
    }
    out.push_str("]}\n");
    out
}

pub(crate) fn manifest_from_json(input: &str) -> Result<SlotManifestSnapshot, JournalError> {
    let val = parse_json_unsigned(input, GATE_DEPTH).map_err(|detail| JournalError::InvalidFormat {
        line: 1,
        detail,
    })?;
    let obj = val.as_object().ok_or_else(|| JournalError::InvalidFormat {
        line: 1,
        detail: "manifest must be a JSON object".to_string(),
    })?;
    let updated_at_ms = req_u64(obj, "updated_at_ms", 1)?;
    let target = req_str(obj, "target", 1)?.to_string();
    let slots_arr = obj
        .get("slots")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| JournalError::InvalidFormat {
            line: 1,
            detail: "manifest missing 'slots' array".to_string(),
        })?;
    let mut slots = Vec::with_capacity(slots_arr.len());
    for (idx, item) in slots_arr.iter().enumerate() {
        let line = idx + 1;
        let entry = item
            .as_object()
            .ok_or_else(|| JournalError::InvalidFormat {
                line,
                detail: "slot manifest entry must be a JSON object".to_string(),
            })?;
        let active_sha256 = req_str(entry, "active_sha256", line)?.to_string();
        if !is_valid_sha256_hex(&active_sha256) {
            return Err(JournalError::InvalidDigest {
                line,
                field: "active_sha256",
                value: active_sha256,
            });
        }
        let dispatchable = match entry.get("dispatchable") {
            Some(JsonValue::Bool(v)) => *v,
            _ => {
                return Err(JournalError::InvalidFormat {
                    line,
                    detail: "slot manifest requires boolean 'dispatchable'".into(),
                });
            }
        };
        slots.push(SlotManifestEntry {
            slot_id: req_str(entry, "slot_id", line)?.to_string(),
            dispatchable,
            active_generation: req_u64(entry, "active_generation", line)?,
            fallback_generation: req_u64(entry, "fallback_generation", line)?,
            active_sha256,
            generation_count: req_usize(entry, "generation_count", line)?,
        });
    }
    Ok(SlotManifestSnapshot {
        updated_at_ms,
        target,
        slots,
    })
}

fn load_journal(file: &mut File, repair: bool) -> Result<(Vec<JournalRecord>, u64), JournalError> {
    let (bytes, end) = read_journal_bytes(file).map_err(|e| JournalError::Io(e.to_string()))?;
    let content = std::str::from_utf8(&bytes[..end]).map_err(|e| JournalError::InvalidFormat {
        line: 1,
        detail: e.to_string(),
    })?;
    let mut records = Vec::new();
    let mut next_seq = 1u64;
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let record = record_from_json_line(idx + 1, trimmed)?;
        if record.seq != next_seq {
            return Err(JournalError::SequenceMismatch {
                line: idx + 1,
                expected: next_seq,
                found: record.seq,
            });
        }
        next_seq = next_seq.saturating_add(1);
        records.push(record);
    }
    if end != bytes.len() {
        if !repair {
            return Err(JournalError::UnterminatedTail {
                line: content.lines().count() + 1,
            });
        }
        truncate_torn_tail(file, end).map_err(|e| JournalError::Io(e.to_string()))?;
    }
    Ok((records, next_seq))
}

struct InnerJournal {
    state_dir: Option<PathBuf>,
    journal_path: Option<PathBuf>,
    manifest_path: Option<PathBuf>,
    records: Vec<JournalRecord>,
    next_seq: u64,
}

impl InnerJournal {
    fn in_memory() -> Self {
        Self {
            state_dir: None,
            journal_path: None,
            manifest_path: None,
            records: Vec::new(),
            next_seq: 1,
        }
    }
}

pub struct DefaultAuditJournal {
    inner: Mutex<InnerJournal>,
}

impl DefaultAuditJournal {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(InnerJournal::in_memory()),
        }
    }
}

impl Default for DefaultAuditJournal {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditJournalPort for DefaultAuditJournal {
    fn validate_inspection_path(&self, state_dir: &Path) -> Result<(), JournalError> {
        journal_directory(state_dir, false).map_err(|e| JournalError::Io(e.to_string()))?;
        open_regular(&state_dir.join(AUDIT_JOURNAL_FILENAME), false, false)
            .map_err(|e| JournalError::Io(e.to_string()))?;
        Ok(())
    }

    fn reload_readonly(&self, state_dir: &Path) -> Result<Vec<JournalRecord>, JournalError> {
        journal_directory(state_dir, false).map_err(|e| JournalError::Io(e.to_string()))?;
        let journal_path = state_dir.join(AUDIT_JOURNAL_FILENAME);
        let mut file =
            open_regular(&journal_path, false, false).map_err(|e| JournalError::Io(e.to_string()))?;
        let (records, _next_seq) = load_journal(&mut file, false)?;
        Ok(records)
    }

    fn open_rw(&self, state_dir: &Path) -> Result<(), JournalError> {
        journal_directory(state_dir, true).map_err(|e| JournalError::Io(e.to_string()))?;
        let journal_path = state_dir.join(AUDIT_JOURNAL_FILENAME);
        let manifest_path = state_dir.join(SLOT_MANIFEST_FILENAME);
        let _lock = FileLock::acquire(&state_dir.join("audit.lock"), true)
            .map_err(|e| JournalError::Io(e.to_string()))?;
        let mut file = open_append(&journal_path).map_err(|e| JournalError::Io(e.to_string()))?;
        let (records, next_seq) = load_journal(&mut file, true)?;
        File::open(state_dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| JournalError::Io(e.to_string()))?;

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.state_dir = Some(state_dir.to_path_buf());
        guard.journal_path = Some(journal_path);
        guard.manifest_path = Some(manifest_path);
        guard.records = records;
        guard.next_seq = next_seq;
        Ok(())
    }

    fn append(&self, event: JournalEvent) -> Result<JournalRecord, JournalError> {
        validate_event_digests(&event, 0)?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let (Some(state_dir), Some(journal_path)) =
            (guard.state_dir.clone(), guard.journal_path.clone())
        {
            let _lock = FileLock::acquire(&state_dir.join("audit.lock"), true)
                .map_err(|e| JournalError::Io(e.to_string()))?;
            let mut file =
                open_append(&journal_path).map_err(|e| JournalError::Io(e.to_string()))?;
            let (records, next_seq) = load_journal(&mut file, true)?;
            guard.records = records;
            guard.next_seq = next_seq;
            let record = JournalRecord {
                seq: guard.next_seq,
                timestamp_ms: now_unix_ms(),
                event,
            };
            let mut line = record_to_json_line(&record);
            line.push('\n');
            append_sync_file(&mut file, &journal_path, line.as_bytes())
                .map_err(|e| JournalError::Io(e.to_string()))?;
            guard.next_seq = guard.next_seq.saturating_add(1);
            guard.records.push(record.clone());
            Ok(record)
        } else {
            let record = JournalRecord {
                seq: guard.next_seq,
                timestamp_ms: now_unix_ms(),
                event,
            };
            guard.next_seq = guard.next_seq.saturating_add(1);
            guard.records.push(record.clone());
            Ok(record)
        }
    }

    fn records(&self) -> Vec<JournalRecord> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .records
            .clone()
    }

    fn records_for_slot(&self, slot_id: &str) -> Vec<JournalRecord> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .records
            .iter()
            .filter(|r| r.event.slot_id() == slot_id)
            .cloned()
            .collect()
    }

    fn last_seq(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .next_seq
            .saturating_sub(1)
    }

    fn save_manifest(&self, snapshot: &SlotManifestSnapshot) -> Result<(), JournalError> {
        let manifest_path = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .manifest_path
            .clone();
        let Some(path) = manifest_path else {
            return Ok(());
        };
        let payload = manifest_to_json(snapshot);
        crate::util::atomic_write(&path, payload.as_bytes()).map_err(JournalError::Pal)
    }

    fn load_manifest(&self, state_dir: &Path) -> Result<Option<SlotManifestSnapshot>, JournalError> {
        journal_directory(state_dir, false).map_err(|e| JournalError::Io(e.to_string()))?;
        let path = state_dir.join(SLOT_MANIFEST_FILENAME);
        let mut file = match open_regular(&path, false, false) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(JournalError::Io(e.to_string())),
        };
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|e| JournalError::Io(e.to_string()))?;
        manifest_from_json(&text).map(Some)
    }
}
