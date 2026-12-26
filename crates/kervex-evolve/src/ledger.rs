//! Crash-safe generation-bound Evolution Ledger (schema v4) implementation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use kervex_core_spec::{CommitParents, CoreSlotRecord, TwinCoreEngine, TwinCoreState, TwinProfile};
use kervex_evolve_spec::{
    AdmittedLedgerState, BoundaryGuard, EvolutionEntry, EvolutionLedger, EvolutionLedgerPort,
    EvolutionStatus, LedgerError, LedgerSnapshot, NewEvolutionRecord, RebaseRecord,
    LEDGER_SCHEMA_VERSION, LEDGER_WIRE_BASE_VERSION, LEDGER_WIRE_TARGET_VERSION,
    LEDGER_WIRE_TWIN_STATE_DIR, UNKNOWN_BASELINE,
};

use crate::util::json::{parse_json, JsonValue, GATE_DEPTH};
use crate::util::{fs as safe_fs, now_unix_ms, sha256_hex, twin_view};

const LEDGER_FILENAME: &str = "ledger.json";

/// Default crash-safe generation-bound Evolution Ledger store (schema v4).
pub struct DefaultLedgerStore {
    root: PathBuf,
    profile: TwinProfile,
}

impl DefaultLedgerStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::with_profile(root, TwinProfile::kervex())
    }

    pub fn with_profile(root: impl Into<PathBuf>, profile: TwinProfile) -> Self {
        Self {
            root: root.into(),
            profile,
        }
    }

    fn ledger_path(&self) -> PathBuf {
        self.root.join(LEDGER_FILENAME)
    }

    fn read_state(&self, guard: Option<&dyn BoundaryGuard>) -> Result<ParsedLedger, LedgerError> {
        let path = self.ledger_path();
        match path.symlink_metadata() {
            Ok(meta) if meta.is_file() => {
                let raw = safe_fs::read_regular_text(&path)
                    .map_err(|e| LedgerError::Io(e.to_string()))?;
                let mut state = parse_state(&raw, guard)?;
                state.twin_dir = state
                    .twin_dir
                    .map(std::fs::canonicalize)
                    .transpose()
                    .map_err(|e| LedgerError::Io(e.to_string()))?;
                state.file_digest = Some(sha256_hex(raw.as_bytes()));
                Ok(state)
            }
            Ok(_) => Err(LedgerError::Io(format!(
                "ledger is not a regular file: {}",
                path.display()
            ))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(ParsedLedger::default()),
            Err(err) => Err(LedgerError::Io(err.to_string())),
        }
    }

    fn write_state(
        &self,
        admitted: &mut AdmittedLedgerState,
        twin_status: &TwinCoreState,
    ) -> Result<(), LedgerError> {
        self.validate_write_path(None)?;
        let twin_dir = admitted.twin_dir.as_ref().ok_or_else(|| {
            LedgerError::Parse("cannot persist ledger without bound Twin state directory".into())
        })?;
        let twin_dir_str = twin_dir
            .to_str()
            .ok_or_else(|| LedgerError::Parse("Twin state path must be UTF-8".to_string()))?;

        admitted.snapshots.retain(|s| {
            [&twin_status.slot_a, &twin_status.slot_b]
                .into_iter()
                .flatten()
                .any(|r| r.generation == s.generation && r.sha256 == s.sha256)
        });

        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_string(),
            JsonValue::Number(LEDGER_SCHEMA_VERSION.to_string()),
        );
        map.insert(
            "next_seq".to_string(),
            JsonValue::Number(admitted.next_seq.max(1).to_string()),
        );
        map.insert(
            LEDGER_WIRE_TWIN_STATE_DIR.to_string(),
            JsonValue::String(twin_dir_str.to_string()),
        );
        map.insert(
            "selection".to_string(),
            JsonValue::Object(
                admitted
                    .selection
                    .iter()
                    .map(|(id, enabled)| (id.clone(), JsonValue::Bool(*enabled)))
                    .collect(),
            ),
        );
        map.insert(
            "snapshots".to_string(),
            JsonValue::Array(
                admitted
                    .snapshots
                    .iter()
                    .map(|s| {
                        let mut smap = BTreeMap::new();
                        smap.insert(
                            "generation".to_string(),
                            JsonValue::Number(s.generation.to_string()),
                        );
                        smap.insert("sha256".to_string(), JsonValue::String(s.sha256.clone()));
                        smap.insert(
                            LEDGER_WIRE_BASE_VERSION.to_string(),
                            JsonValue::String(s.base_version.clone()),
                        );
                        smap.insert(
                            "base_source_fingerprint".to_string(),
                            JsonValue::String(s.base_source_fingerprint.clone()),
                        );
                        smap.insert(
                            "entries".to_string(),
                            JsonValue::Array(s.entries.iter().map(entry_to_json).collect()),
                        );
                        JsonValue::Object(smap)
                    })
                    .collect(),
            ),
        );

        std::fs::create_dir_all(&self.root).map_err(|e| LedgerError::Io(e.to_string()))?;
        let payload = JsonValue::Object(map).to_json_string();
        safe_fs::atomic_write(&self.ledger_path(), payload.as_bytes())
            .map_err(|e| LedgerError::Io(e.to_string()))?;
        admitted.file_digest = Some(sha256_hex(payload.as_bytes()));
        Ok(())
    }
}

#[derive(Default)]
struct ParsedLedger {
    file_digest: Option<String>,
    twin_dir: Option<PathBuf>,
    next_seq: u64,
    snapshots: Vec<LedgerSnapshot>,
    selection: BTreeMap<String, bool>,
}

impl EvolutionLedgerPort for DefaultLedgerStore {
    fn root(&self) -> &Path {
        &self.root
    }

    fn validate_write_path(&self, seed_dir: Option<&Path>) -> Result<(), LedgerError> {
        if self.root.as_os_str().is_empty() {
            return Err(LedgerError::Io("ledger root path must not be empty".into()));
        }
        if self.root.exists() && !self.root.is_dir() {
            return Err(LedgerError::Io("ledger root is not a directory".into()));
        }
        let target = self.ledger_path();
        if let Ok(meta) = target.symlink_metadata() {
            if !meta.is_file() {
                return Err(LedgerError::Io(format!(
                    "ledger path is not a regular file: {}",
                    target.display()
                )));
            }
        }
        if let Some(seed) = seed_dir {
            if let (Ok(seed_abs), Ok(root_abs)) = (canonicalize_prefix(seed), canonicalize_prefix(&self.root)) {
                if root_abs.starts_with(&seed_abs) {
                    return Err(LedgerError::Io(format!(
                        "refusing to write ledger inside seed directory {}",
                        seed.display()
                    )));
                }
            }
        }
        Ok(())
    }

    fn load_ledger(&self) -> Result<EvolutionLedger, LedgerError> {
        let mut state = self.read_state(None)?;
        let next_seq = state.next_seq.max(1);
        let applied = if let Some(dir) = state.twin_dir.clone() {
            let status = twin_view::read_twin_state(&dir).map_err(LedgerError::Io)?;
            let active = committed_record(&status)?.clone();
            adopt_with(
                state.twin_dir.is_some(),
                &mut state.snapshots,
                &status,
                || twin_view::read_commit_parents(&dir).map_err(LedgerError::Io),
            )?;
            snapshot_for(&state.snapshots, &active).cloned()
        } else {
            None
        };
        Ok(EvolutionLedger {
            schema_version: LEDGER_SCHEMA_VERSION,
            base_version: applied
                .as_ref()
                .map(|s| s.base_version.clone())
                .unwrap_or_default(),
            base_source_fingerprint: applied
                .as_ref()
                .map(|s| s.base_source_fingerprint.clone())
                .unwrap_or_default(),
            next_seq,
            entry_ids: applied
                .map(|s| s.entries.iter().map(|e| e.id.clone()).collect())
                .unwrap_or_default(),
        })
    }

    fn list_entries(&self) -> Result<Vec<EvolutionEntry>, LedgerError> {
        let mut state = self.read_state(None)?;
        let entries = if let Some(dir) = state.twin_dir.clone() {
            let status = twin_view::read_twin_state(&dir).map_err(LedgerError::Io)?;
            let active = committed_record(&status)?.clone();
            adopt_with(
                state.twin_dir.is_some(),
                &mut state.snapshots,
                &status,
                || twin_view::read_commit_parents(&dir).map_err(LedgerError::Io),
            )?;
            snapshot_for(&state.snapshots, &active)
                .map_or_else(Vec::new, |s| s.entries.clone())
        } else {
            Vec::new()
        };
        Ok(entries
            .into_iter()
            .map(|mut entry| {
                entry.status = effective_status(&state.selection, &entry);
                entry
            })
            .collect())
    }

    fn load_entry(&self, id: &str) -> Result<EvolutionEntry, LedgerError> {
        validate_entry_id(id)?;
        self.list_entries()?
            .into_iter()
            .find(|entry| entry.id == id)
            .ok_or_else(|| LedgerError::NotFound(id.to_string()))
    }

    fn active_entries(&self) -> Result<Vec<EvolutionEntry>, LedgerError> {
        Ok(self
            .list_entries()?
            .into_iter()
            .filter(|e| e.status == EvolutionStatus::Active)
            .collect())
    }

    fn admit(
        &self,
        twin: Option<&dyn TwinCoreEngine>,
        guard: &dyn BoundaryGuard,
    ) -> Result<AdmittedLedgerState, LedgerError> {
        self.validate_write_path(None)?;
        let mut state = self.read_state(Some(guard))?;
        let (twin_dir, active, twin_status) = if let Some(engine) = twin {
            let dir = engine.state_dir().to_path_buf();
            if dir.to_str().is_none() {
                return Err(LedgerError::Parse(
                    "Twin state path must be UTF-8".to_string(),
                ));
            }
            if state.twin_dir.is_some() && state.twin_dir.as_deref() != Some(dir.as_path()) {
                return Err(LedgerError::Parse(
                    "ledger belongs to a different Twin state directory".to_string(),
                ));
            }
            let status = engine.status().clone();
            let active = committed_record(&status)?.clone();
            adopt_with(
                state.twin_dir.is_some(),
                &mut state.snapshots,
                &status,
                || engine.commit_parents().map_err(|e| LedgerError::Io(e.to_string())),
            )?;
            (Some(dir), Some(active), Some(status))
        } else if let Some(dir) = state.twin_dir.clone() {
            if dir.to_str().is_none() {
                return Err(LedgerError::Parse(
                    "Twin state path must be UTF-8".to_string(),
                ));
            }
            let status = twin_view::read_twin_state(&dir).map_err(LedgerError::Io)?;
            let active = committed_record(&status)?.clone();
            adopt_with(
                state.twin_dir.is_some(),
                &mut state.snapshots,
                &status,
                || twin_view::read_commit_parents(&dir).map_err(LedgerError::Io),
            )?;
            (Some(dir), Some(active), Some(status))
        } else {
            (None, None, None)
        };
        let _ = twin_status;

        Ok(AdmittedLedgerState {
            file_digest: state.file_digest,
            twin_dir: state.twin_dir.or(twin_dir),
            active,
            next_seq: state.next_seq.max(1),
            snapshots: state.snapshots,
            selection: state.selection,
        })
    }

    fn select_entries(
        &self,
        admitted: &AdmittedLedgerState,
        upgrade: bool,
    ) -> Result<(Vec<EvolutionEntry>, Vec<EvolutionEntry>), LedgerError> {
        let entries = current_snapshot(admitted)
            .map_or(&[][..], |snapshot| snapshot.entries.as_slice());
        let replay = entries
            .iter()
            .filter(|entry| {
                if upgrade {
                    is_selected(&admitted.selection, entry)
                } else {
                    effective_status(&admitted.selection, entry) == EvolutionStatus::Active
                }
            })
            .cloned()
            .collect();
        Ok((entries.to_vec(), replay))
    }

    fn validate_evolve_baseline(
        &self,
        admitted: &AdmittedLedgerState,
        version: &str,
        fingerprint: &str,
    ) -> Result<(), LedgerError> {
        if let Some(snapshot) = current_snapshot(admitted) {
            let committed = (
                snapshot.base_version.as_str(),
                snapshot.base_source_fingerprint.as_str(),
            );
            let unused = committed == ("", "") && snapshot.entries.is_empty();
            if !unused && (version, fingerprint) != committed {
                let upgrade_cmd = if self.profile.app_name == "kervex" {
                    "kervex upgrade".to_string()
                } else {
                    format!("{} evolve upgrade", self.profile.app_name)
                };
                return Err(LedgerError::Parse(format!(
                    "evolve package version or source fingerprint differs from the committed ledger baseline; use `{upgrade_cmd}` to change baselines"
                )));
            }
        }
        Ok(())
    }

    fn check_before_ready(&self, admitted: &AdmittedLedgerState) -> Result<(), LedgerError> {
        if let (Some(dir), Some(boot_home), Some(_), Some(_)) = (
            &admitted.twin_dir,
            std::env::var_os(&self.profile.env_state),
            std::env::var_os(&self.profile.env_ready_file).filter(|v| !v.is_empty()),
            std::env::var_os(&self.profile.env_token).filter(|v| !v.is_empty()),
        ) {
            let boot_home =
                std::fs::canonicalize(boot_home).map_err(|e| LedgerError::Io(e.to_string()))?;
            if *dir == boot_home {
                let boot_generation = std::env::var(&self.profile.env_generation)
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok());
                if boot_generation != admitted.active.as_ref().map(|a| a.generation) {
                    return Err(LedgerError::Parse(
                        "cannot mutate the ledger while this Twin home has a boot awaiting readiness"
                            .into(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn require_current(
        &self,
        admitted: &AdmittedLedgerState,
        twin: Option<&dyn TwinCoreEngine>,
        guard: &dyn BoundaryGuard,
    ) -> Result<(), LedgerError> {
        let current = self.admit(twin, guard)?;
        let identity = |record: &Option<CoreSlotRecord>| {
            record.as_ref().map(|r| (r.generation, r.sha256.clone()))
        };
        if admitted.file_digest != current.file_digest
            || (admitted.twin_dir.is_some()
                && current.twin_dir.is_some()
                && admitted.twin_dir != current.twin_dir)
            || identity(&admitted.active) != identity(&current.active)
        {
            return Err(LedgerError::Parse(
                "admitted ledger snapshot changed; refusing to mutate".into(),
            ));
        }
        Ok(())
    }

    fn prepare_stage(
        &self,
        admitted: &mut AdmittedLedgerState,
        twin: &dyn TwinCoreEngine,
        guard: &dyn BoundaryGuard,
    ) -> Result<(), LedgerError> {
        self.require_current(admitted, Some(twin), guard)?;
        let active = committed_record(twin.status())?.clone();
        let has_snapshot = snapshot_for(&admitted.snapshots, &active).is_some();
        if admitted.twin_dir.is_none() || !has_snapshot {
            let dir = twin.state_dir().to_path_buf();
            admitted.twin_dir = Some(dir);
            if !has_snapshot {
                admitted.snapshots.push(LedgerSnapshot {
                    generation: active.generation,
                    sha256: active.sha256.clone(),
                    base_version: String::new(),
                    base_source_fingerprint: String::new(),
                    entries: Vec::new(),
                });
            }
            self.write_state(admitted, twin.status())?;
        }
        Ok(())
    }

    fn stage_snapshot(
        &self,
        admitted: &mut AdmittedLedgerState,
        twin: &dyn TwinCoreEngine,
        record: &CoreSlotRecord,
        version: &str,
        fingerprint: &str,
        mut entries: Vec<EvolutionEntry>,
        new_entries: Vec<NewEvolutionRecord>,
        guard: &dyn BoundaryGuard,
    ) -> Result<Vec<EvolutionEntry>, LedgerError> {
        self.require_current(admitted, Some(twin), guard)?;
        let status = twin.status();
        if status.pending_slot != Some(record.slot)
            || status.active_slot == record.slot
            || record.committed_at_unix_ms.is_some()
            || status
                .slot_record(record.slot)
                .is_none_or(|r| r.generation != record.generation || r.sha256 != record.sha256)
        {
            return Err(LedgerError::Parse(
                "staged ledger does not match Twin state".to_string(),
            ));
        }
        if admitted.twin_dir.as_deref() != Some(twin.state_dir()) {
            return Err(LedgerError::Parse(
                "ledger belongs to a different Twin state directory".to_string(),
            ));
        }
        let mut added = Vec::new();
        for rec in new_entries {
            let seq = admitted.next_seq.max(1);
            admitted.next_seq = seq
                .checked_add(1)
                .ok_or_else(|| LedgerError::Parse("evolution sequence exhausted".to_string()))?;
            let entry = EvolutionEntry {
                schema_version: LEDGER_SCHEMA_VERSION,
                id: format!("evo-{seq:04}"),
                created_at_unix_ms: now_unix_ms(),
                status: EvolutionStatus::Active,
                base_version: rec.base_version,
                base_source_fingerprint: rec.base_source_fingerprint,
                goal: rec.goal,
                summary: rec.summary,
                focus_files: rec.focus_files,
                edits: rec.edits,
                tests_passed: rec.tests_passed,
                clippy_passed: rec.clippy_passed,
                resulting_core_sha256: rec.resulting_core_sha256,
                twin_generation: rec.twin_generation,
                rebased_history: rec.rebased_history,
            };
            added.push(entry.clone());
            entries.push(entry);
        }
        for entry in &entries {
            validate_entry(entry, Some(guard))?;
        }
        admitted
            .snapshots
            .retain(|s| s.generation != record.generation);
        admitted.snapshots.push(LedgerSnapshot {
            generation: record.generation,
            sha256: record.sha256.clone(),
            base_version: version.to_string(),
            base_source_fingerprint: fingerprint.to_string(),
            entries,
        });
        self.write_state(admitted, status)?;
        Ok(added)
    }

    fn set_status(
        &self,
        id: &str,
        status: EvolutionStatus,
        guard: &dyn BoundaryGuard,
    ) -> Result<EvolutionEntry, LedgerError> {
        validate_entry_id(id)?;
        let enabled = match status {
            EvolutionStatus::Active => true,
            EvolutionStatus::Disabled => false,
            EvolutionStatus::AbsorbedByUpstream | EvolutionStatus::NeedsRebase => {
                return Err(LedgerError::Parse(
                    "operator selection must be active or disabled".to_string(),
                ));
            }
        };
        let admitted = self.admit(None, guard)?;
        let mut entry = current_snapshot(&admitted)
            .and_then(|s| s.entries.iter().find(|e| e.id == id))
            .cloned()
            .ok_or_else(|| LedgerError::NotFound(id.to_string()))?;
        self.check_before_ready(&admitted)?;
        let mut updated = admitted.clone();
        self.require_current(&admitted, None, guard)?;
        let twin_dir = updated.twin_dir.as_ref().ok_or_else(|| {
            LedgerError::Parse("ledger has no bound Twin state directory".into())
        })?;
        let twin_status = twin_view::read_twin_state(twin_dir).map_err(LedgerError::Io)?;
        updated.selection.insert(id.to_string(), enabled);
        entry.status = effective_status(&updated.selection, &entry);
        self.write_state(&mut updated, &twin_status)?;
        Ok(entry)
    }
}

fn canonicalize_prefix(path: &Path) -> std::io::Result<PathBuf> {
    if path.exists() {
        return std::fs::canonicalize(path);
    }
    let mut suffix = Vec::new();
    let mut cur = path;
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
        }
        let Some(parent) = cur.parent() else {
            return Ok(path.to_path_buf());
        };
        if parent.as_os_str().is_empty() {
            return Ok(path.to_path_buf());
        }
        cur = parent;
    }
    let mut base = std::fs::canonicalize(cur)?;
    for part in suffix.into_iter().rev() {
        base.push(part);
    }
    Ok(base)
}

fn committed_record(status: &TwinCoreState) -> Result<&CoreSlotRecord, LedgerError> {
    let active = status
        .active_record()
        .ok_or_else(|| LedgerError::Parse("Twin state missing active record".into()))?;
    if active.committed_at_unix_ms.is_none() {
        return Err(LedgerError::Parse(
            "Twin active generation is not committed".into(),
        ));
    }
    Ok(active)
}

fn snapshot_for<'a>(
    snapshots: &'a [LedgerSnapshot],
    active: &CoreSlotRecord,
) -> Option<&'a LedgerSnapshot> {
    snapshots
        .iter()
        .find(|s| s.generation == active.generation && s.sha256 == active.sha256)
}

fn current_snapshot(admitted: &AdmittedLedgerState) -> Option<&LedgerSnapshot> {
    snapshot_for(&admitted.snapshots, admitted.active.as_ref()?)
}

fn effective_status(selection: &BTreeMap<String, bool>, entry: &EvolutionEntry) -> EvolutionStatus {
    match entry.status {
        EvolutionStatus::AbsorbedByUpstream | EvolutionStatus::NeedsRebase => entry.status,
        _ if is_selected(selection, entry) => EvolutionStatus::Active,
        _ => EvolutionStatus::Disabled,
    }
}

fn is_selected(selection: &BTreeMap<String, bool>, entry: &EvolutionEntry) -> bool {
    entry.status != EvolutionStatus::AbsorbedByUpstream
        && selection
            .get(&entry.id)
            .copied()
            .unwrap_or(entry.status != EvolutionStatus::Disabled)
}

fn adopt_with(
    is_bound: bool,
    snapshots: &mut Vec<LedgerSnapshot>,
    twin: &TwinCoreState,
    load_parents: impl FnOnce() -> Result<CommitParents, LedgerError>,
) -> Result<(), LedgerError> {
    let missing: Vec<CoreSlotRecord> = [&twin.slot_a, &twin.slot_b]
        .into_iter()
        .flatten()
        .filter(|r| r.committed_at_unix_ms.is_some() && snapshot_for(snapshots, r).is_none())
        .cloned()
        .collect();
    if !is_bound || missing.is_empty() {
        return Ok(());
    }
    let parents = match load_parents() {
        Ok(parents) => parents,
        Err(_) if missing.iter().all(|r| r.slot != twin.active_slot) => return Ok(()),
        Err(err) => return Err(err),
    };
    for record in missing {
        let mut child = (record.generation, record.sha256.clone());
        let entries = loop {
            let parent = match parents.get(&child) {
                Some(None) => break Ok(Vec::new()),
                Some(Some(parent)) if parent.0 < child.0 => parent.clone(),
                _ => break Err(child.0),
            };
            if let Some(s) = snapshots
                .iter()
                .find(|s| s.generation == parent.0 && s.sha256 == parent.1)
            {
                break Ok(s.entries.clone());
            }
            child = parent;
        };
        let entries = match entries {
            Ok(entries) => entries,
            Err(_) if record.slot != twin.active_slot => continue,
            Err(generation) => {
                return Err(LedgerError::Parse(format!(
                    "Twin journal does not record a consistent commit of generation {generation}; cannot adopt it"
                )));
            }
        };
        snapshots.push(LedgerSnapshot {
            generation: record.generation,
            sha256: record.sha256,
            base_version: UNKNOWN_BASELINE.to_string(),
            base_source_fingerprint: UNKNOWN_BASELINE.to_string(),
            entries: entries
                .into_iter()
                .map(|mut entry| {
                    if entry.status == EvolutionStatus::Active {
                        entry.status = EvolutionStatus::NeedsRebase;
                    }
                    entry
                })
                .collect(),
        });
    }
    Ok(())
}

fn validate_entry_id(id: &str) -> Result<(), LedgerError> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(LedgerError::Parse(format!("invalid entry id '{id}'")));
    }
    Ok(())
}

fn validate_entry(
    entry: &EvolutionEntry,
    guard: Option<&dyn BoundaryGuard>,
) -> Result<(), LedgerError> {
    validate_entry_id(&entry.id)?;
    if let Some(g) = guard {
        for edit in &entry.edits {
            g.validate_editable_path(&edit.path)
                .map_err(|e| LedgerError::InvalidEdit(format!("{}: {e}", entry.id)))?;
        }
    }
    Ok(())
}

fn parse_state(
    raw: &str,
    guard: Option<&dyn BoundaryGuard>,
) -> Result<ParsedLedger, LedgerError> {
    let value = parse_json(raw, GATE_DEPTH).map_err(LedgerError::Parse)?;
    let invalid = || {
        LedgerError::Parse(
            "invalid ledger schema (version 4 required; no legacy migration)".to_string(),
        )
    };
    if value.get("schema_version").and_then(JsonValue::as_u64) != Some(LEDGER_SCHEMA_VERSION as u64)
    {
        return Err(invalid());
    }
    let twin_dir = value
        .get(LEDGER_WIRE_TWIN_STATE_DIR)
        .and_then(JsonValue::as_str)
        .ok_or_else(invalid)?;
    let next_seq = value
        .get("next_seq")
        .and_then(JsonValue::as_u64)
        .filter(|n| *n > 0)
        .ok_or_else(invalid)?;
    let JsonValue::Object(selection_obj) = value.get("selection").ok_or_else(invalid)? else {
        return Err(invalid());
    };
    let selection = selection_obj
        .iter()
        .map(|(id, enabled)| {
            validate_entry_id(id)?;
            Ok((id.clone(), enabled.as_bool().ok_or_else(invalid)?))
        })
        .collect::<Result<BTreeMap<_, _>, LedgerError>>()?;

    let mut snapshots = Vec::new();
    for snapshot in value
        .get("snapshots")
        .and_then(JsonValue::as_array)
        .ok_or_else(invalid)?
    {
        let generation = snapshot
            .get("generation")
            .and_then(JsonValue::as_u64)
            .ok_or_else(invalid)?;
        let sha256 = snapshot
            .get("sha256")
            .and_then(JsonValue::as_str)
            .ok_or_else(invalid)?
            .to_string();
        let base_version = snapshot
            .get(LEDGER_WIRE_BASE_VERSION)
            .and_then(JsonValue::as_str)
            .ok_or_else(invalid)?
            .to_string();
        let base_source_fingerprint = snapshot
            .get("base_source_fingerprint")
            .and_then(JsonValue::as_str)
            .ok_or_else(invalid)?
            .to_string();
        let mut entries = Vec::new();
        for entry in snapshot
            .get("entries")
            .and_then(JsonValue::as_array)
            .ok_or_else(invalid)?
        {
            let entry = parse_entry_value(entry)?;
            validate_entry(&entry, guard)?;
            entries.push(entry);
        }
        snapshots.push(LedgerSnapshot {
            generation,
            sha256,
            base_version,
            base_source_fingerprint,
            entries,
        });
    }

    Ok(ParsedLedger {
        file_digest: None,
        twin_dir: Some(PathBuf::from(twin_dir)),
        next_seq,
        snapshots,
        selection,
    })
}

fn entry_to_json(entry: &EvolutionEntry) -> JsonValue {
    let edits = entry
        .edits
        .iter()
        .map(|e| {
            let mut m = BTreeMap::new();
            m.insert("path".to_string(), JsonValue::String(e.path.clone()));
            m.insert("find".to_string(), JsonValue::String(e.find.clone()));
            m.insert("replace".to_string(), JsonValue::String(e.replace.clone()));
            JsonValue::Object(m)
        })
        .collect();

    let mut verification = BTreeMap::new();
    verification.insert(
        "tests_passed".to_string(),
        JsonValue::Bool(entry.tests_passed),
    );
    verification.insert(
        "clippy_passed".to_string(),
        JsonValue::Bool(entry.clippy_passed),
    );
    verification.insert(
        "resulting_core_sha256".to_string(),
        JsonValue::String(entry.resulting_core_sha256.clone()),
    );
    verification.insert(
        "twin_generation".to_string(),
        JsonValue::Number(entry.twin_generation.to_string()),
    );

    let rebased = entry
        .rebased_history
        .iter()
        .map(|r| {
            let mut m = BTreeMap::new();
            m.insert(
                "rebased_at_unix_ms".to_string(),
                JsonValue::Number(r.rebased_at_unix_ms.to_string()),
            );
            m.insert(
                LEDGER_WIRE_TARGET_VERSION.to_string(),
                JsonValue::String(r.target_version.clone()),
            );
            m.insert(
                "target_source_fingerprint".to_string(),
                JsonValue::String(r.target_source_fingerprint.clone()),
            );
            m.insert("method".to_string(), JsonValue::String(r.method.clone()));
            m.insert("summary".to_string(), JsonValue::String(r.summary.clone()));
            JsonValue::Object(m)
        })
        .collect();

    let mut map = BTreeMap::new();
    map.insert(
        "schema_version".to_string(),
        JsonValue::Number(entry.schema_version.to_string()),
    );
    map.insert("id".to_string(), JsonValue::String(entry.id.clone()));
    map.insert(
        "created_at_unix_ms".to_string(),
        JsonValue::Number(entry.created_at_unix_ms.to_string()),
    );
    map.insert(
        "status".to_string(),
        JsonValue::String(entry.status.as_str().to_string()),
    );
    map.insert(
        LEDGER_WIRE_BASE_VERSION.to_string(),
        JsonValue::String(entry.base_version.clone()),
    );
    map.insert(
        "base_source_fingerprint".to_string(),
        JsonValue::String(entry.base_source_fingerprint.clone()),
    );
    map.insert("goal".to_string(), JsonValue::String(entry.goal.clone()));
    map.insert(
        "summary".to_string(),
        JsonValue::String(entry.summary.clone()),
    );
    map.insert(
        "focus_files".to_string(),
        JsonValue::Array(
            entry
                .focus_files
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    map.insert("edits".to_string(), JsonValue::Array(edits));
    map.insert("verification".to_string(), JsonValue::Object(verification));
    map.insert("rebased_history".to_string(), JsonValue::Array(rebased));

    JsonValue::Object(map)
}

fn parse_entry_value(val: &JsonValue) -> Result<EvolutionEntry, LedgerError> {
    let schema_version = val
        .get("schema_version")
        .and_then(JsonValue::as_u64)
        .unwrap_or(LEDGER_SCHEMA_VERSION as u64) as u32;
    let id = val
        .get("id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| LedgerError::Parse("missing 'id' in evolution entry".to_string()))?
        .to_string();
    validate_entry_id(&id)?;
    let created_at_unix_ms = val
        .get("created_at_unix_ms")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let status = EvolutionStatus::from_str(
        val.get("status")
            .and_then(JsonValue::as_str)
            .unwrap_or("active"),
    )?;
    let base_version = val
        .get(LEDGER_WIRE_BASE_VERSION)
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let base_source_fingerprint = val
        .get("base_source_fingerprint")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let goal = val
        .get("goal")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| LedgerError::Parse(format!("missing 'goal' in '{id}'")))?
        .to_string();
    let summary = val
        .get("summary")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let focus_files = val
        .get("focus_files")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let edits_arr = val
        .get("edits")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| LedgerError::Parse(format!("missing 'edits' array in '{id}'")))?;
    let mut edits = Vec::with_capacity(edits_arr.len());
    for item in edits_arr {
        let path = item
            .get("path")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| LedgerError::Parse(format!("edit missing 'path' in '{id}'")))?
            .to_string();
        let find = item
            .get("find")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| LedgerError::Parse(format!("edit missing 'find' in '{id}'")))?
            .to_string();
        let replace = item
            .get("replace")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| LedgerError::Parse(format!("edit missing 'replace' in '{id}'")))?
            .to_string();
        edits.push(kervex_evolve_spec::FileEdit {
            path,
            find,
            replace,
        });
    }

    let ver = val.get("verification");
    let tests_passed = ver
        .and_then(|v| v.get("tests_passed"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let clippy_passed = ver
        .and_then(|v| v.get("clippy_passed"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let resulting_core_sha256 = ver
        .and_then(|v| v.get("resulting_core_sha256"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let twin_generation = ver
        .and_then(|v| v.get("twin_generation"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);

    let rebased_history = val
        .get("rebased_history")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .map(|r| RebaseRecord {
                    rebased_at_unix_ms: r
                        .get("rebased_at_unix_ms")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0),
                    target_version: r
                        .get(LEDGER_WIRE_TARGET_VERSION)
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    target_source_fingerprint: r
                        .get("target_source_fingerprint")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    method: r
                        .get("method")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    summary: r
                        .get("summary")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(EvolutionEntry {
        schema_version,
        id,
        created_at_unix_ms,
        status,
        base_version,
        base_source_fingerprint,
        goal,
        summary,
        focus_files,
        edits,
        tests_passed,
        clippy_passed,
        resulting_core_sha256,
        twin_generation,
        rebased_history,
    })
}
