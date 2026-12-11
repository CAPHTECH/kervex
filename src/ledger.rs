//! Core Evolution Ledger (`<home>/evolutions/`) for cumulative `/evolve-core`
//! stacking and upstream `kervex upgrade` intent-based rebasing.
//!
//! Verified patches and generation-bound snapshots are stored in one atomic `ledger.json`
//! alongside its natural-language `goal`, verified `FileEdit` hunks, focus files,
//! and verification status. Subsequent `/evolve-core` invocations replay all
//! active entries on top of the clean source tree before proposing new edits,
//! while `kervex upgrade` replays/absorbs/rebases active entries onto new
//! upstream versions.

use crate::evolve::{validate_editable_path, FileEdit};
use crate::json::{parse_json, JsonValue, GATE_DEPTH};
use crate::journal::{now_unix_ms, sha256_hex};
use crate::pal::fs::atomic_write;
use crate::twin::{CoreSlotRecord, TwinSupervisor};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

pub const LEDGER_SCHEMA_VERSION: u32 = 4;

const LEDGER_FILENAME: &str = "ledger.json";
/// Baseline of a committed generation the ledger did not stage. It never equals
/// a Cargo version or source fingerprint, so evolve refuses until `kervex upgrade`.
pub const UNKNOWN_BASELINE: &str = "unknown";

/// Lifecycle status of a single Core evolution entry in the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvolutionStatus {
    /// Actively stacked during `/evolve-core` and rebased on `kervex upgrade`.
    Active,
    /// Upstream incorporated equivalent changes during an upgrade.
    AbsorbedByUpstream,
    /// Manually disabled by the operator; skipped during stacking/upgrade.
    Disabled,
    /// Not proved replayable on this baseline; an upgrade must validate it first.
    NeedsRebase,
}

impl EvolutionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            EvolutionStatus::Active => "active",
            EvolutionStatus::AbsorbedByUpstream => "absorbed_by_upstream",
            EvolutionStatus::Disabled => "disabled",
            EvolutionStatus::NeedsRebase => "needs_rebase",
        }
    }
}

impl fmt::Display for EvolutionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EvolutionStatus {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "active" => Ok(EvolutionStatus::Active),
            "absorbed_by_upstream" => Ok(EvolutionStatus::AbsorbedByUpstream),
            "disabled" => Ok(EvolutionStatus::Disabled),
            "needs_rebase" => Ok(EvolutionStatus::NeedsRebase),
            other => Err(LedgerError::Parse(format!(
                "unknown evolution status '{other}'"
            ))),
        }
    }
}

/// Audit record appended whenever an evolution is re-applied or rebased across upgrades.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebaseRecord {
    pub rebased_at_unix_ms: u64,
    pub target_kervex_version: String,
    pub target_source_fingerprint: String,
    pub method: String,
    pub summary: String,
}

/// Persistent record of one verified Core evolution (`/evolve-core`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvolutionEntry {
    pub schema_version: u32,
    pub id: String,
    pub created_at_unix_ms: u64,
    pub status: EvolutionStatus,
    pub base_kervex_version: String,
    pub base_source_fingerprint: String,
    pub goal: String,
    pub summary: String,
    pub focus_files: Vec<String>,
    pub edits: Vec<FileEdit>,
    pub tests_passed: bool,
    pub clippy_passed: bool,
    pub resulting_core_sha256: String,
    pub twin_generation: u64,
    pub rebased_history: Vec<RebaseRecord>,
}

/// Input parameters to [`LedgerStore::record_evolution`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEvolutionRecord {
    pub base_kervex_version: String,
    pub base_source_fingerprint: String,
    pub goal: String,
    pub summary: String,
    pub focus_files: Vec<String>,
    pub edits: Vec<FileEdit>,
    pub tests_passed: bool,
    pub clippy_passed: bool,
    pub resulting_core_sha256: String,
    pub twin_generation: u64,
    pub rebased_history: Vec<RebaseRecord>,
}

/// Applied baseline and entry index projected from the generation-bound manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvolutionLedger {
    pub schema_version: u32,
    pub base_kervex_version: String,
    pub base_source_fingerprint: String,
    pub next_seq: u64,
    pub entry_ids: Vec<String>,
}

impl Default for EvolutionLedger {
    fn default() -> Self {
        Self {
            schema_version: LEDGER_SCHEMA_VERSION,
            base_kervex_version: String::new(),
            base_source_fingerprint: String::new(),
            next_seq: 1,
            entry_ids: Vec::new(),
        }
    }
}

/// Errors produced while reading, validating, or updating the Evolution Ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    Io(String),
    Parse(String),
    NotFound(String),
    InvalidEdit(String),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerError::Io(msg) => write!(f, "ledger I/O error: {msg}"),
            LedgerError::Parse(msg) => write!(f, "ledger parse error: {msg}"),
            LedgerError::NotFound(id) => write!(f, "evolution entry not found: {id}"),
            LedgerError::InvalidEdit(msg) => write!(f, "invalid evolution edit: {msg}"),
        }
    }
}

impl std::error::Error for LedgerError {}

impl From<std::io::Error> for LedgerError {
    fn from(err: std::io::Error) -> Self {
        LedgerError::Io(err.to_string())
    }
}

/// Crash-safe persistent store for `<home>/evolutions/`.
#[derive(Debug, Clone)]
pub struct LedgerStore {
    root: PathBuf,
}

#[derive(Default)]
struct LedgerState {
    file_digest: Option<String>,
    twin_dir: Option<PathBuf>,
    next_seq: u64,
    snapshots: Vec<LedgerSnapshot>,
    selection: BTreeMap<String, bool>,
}

pub(crate) struct AdmittedLedger {
    state: LedgerState,
    twin_dir: Option<PathBuf>,
    active: Option<CoreSlotRecord>,
}

impl AdmittedLedger {
    pub(crate) fn open_twin(&self) -> Result<TwinSupervisor, LedgerError> {
        let dir = self.twin_dir.as_deref().ok_or_else(|| {
            LedgerError::Parse("staging requires an initialized Twin home".into())
        })?;
        TwinSupervisor::open(dir).map_err(twin_error)
    }

    pub(crate) fn entries(&self, upgrade: bool) -> Result<(Vec<EvolutionEntry>, Vec<EvolutionEntry>), LedgerError> {
        let entries = self.snapshot().map_or(&[][..], |snapshot| snapshot.entries.as_slice());
        let replay = entries.iter().filter(|entry| {
            if upgrade { self.state.selected(entry) }
            else { self.state.effective_status(entry) == EvolutionStatus::Active }
        }).cloned().collect();
        Ok((entries.to_vec(), replay))
    }

    fn snapshot(&self) -> Option<&LedgerSnapshot> {
        self.state.snapshot_for(self.active.as_ref()?)
    }

    pub(crate) fn validate_evolve_baseline(&self, version: &str, fingerprint: &str) -> Result<(), LedgerError> {
        if let Some(snapshot) = self.snapshot() {
            let committed = (snapshot.base_kervex_version.as_str(), snapshot.base_source_fingerprint.as_str());
            let unused = committed == ("", "") && snapshot.entries.is_empty();
            if !unused && (version, fingerprint) != committed {
                return Err(LedgerError::Parse(
                    "evolve package version or source fingerprint differs from the committed ledger baseline; use `kervex upgrade` to change baselines".into(),
                ));
            }
        }
        Ok(())
    }

    // The ready file is a notification, not a synchronous commit acknowledgment.
    // A child that would commit its own pending generation must not send it
    // for a mutation admitted against this same home's older active generation.
    pub(crate) fn check_before_ready(&self) -> Result<(), LedgerError> {
        use crate::twin::{ENV_TWIN_GENERATION, ENV_TWIN_READY_FILE, ENV_TWIN_STATE, ENV_TWIN_TOKEN};
        if let (Some(dir), Some(boot_home), Some(_), Some(_)) = (
            &self.twin_dir, std::env::var_os(ENV_TWIN_STATE),
            std::env::var_os(ENV_TWIN_READY_FILE).filter(|v| !v.is_empty()),
            std::env::var_os(ENV_TWIN_TOKEN).filter(|v| !v.is_empty()),
        ) {
            let boot_home = std::fs::canonicalize(boot_home)?;
            if *dir == boot_home {
                let boot_generation = std::env::var(ENV_TWIN_GENERATION).ok().and_then(|v| v.parse::<u64>().ok());
                if boot_generation != self.active.as_ref().map(|active| active.generation) {
                    return Err(LedgerError::Parse("cannot mutate the ledger while this Twin home has a boot awaiting readiness".into()));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn require_current(&self, store: &LedgerStore) -> Result<(), LedgerError> {
        self.checked_current(store).map(|_| ())
    }

    fn checked_current(&self, store: &LedgerStore) -> Result<Self, LedgerError> {
        let current = store.admit(self.twin_dir.as_deref())?;
        let identity = |record: &Option<CoreSlotRecord>| record.as_ref().map(|r| (r.generation, r.sha256.clone()));
        if self.twin_dir != current.twin_dir || self.state.file_digest != current.state.file_digest
            || identity(&self.active) != identity(&current.active)
        {
            return Err(LedgerError::Parse("admitted ledger snapshot changed; refusing to mutate".into()));
        }
        Ok(current)
    }

    /// Bind the old committed view before staging and advance the expected
    /// digest only to bytes this operation wrote successfully.
    pub(crate) fn prepare_stage(&mut self, store: &LedgerStore) -> Result<(), LedgerError> {
        self.require_current(store)?;
        if self.state.twin_dir.is_none() {
            let (Some(dir), Some(active)) = (&self.twin_dir, &self.active) else {
                return Err(LedgerError::Parse("staging requires an initialized Twin home".into()));
            };
            self.state.twin_dir = Some(dir.clone());
            self.state.snapshots.push(LedgerSnapshot {
                generation: active.generation,
                sha256: active.sha256.clone(),
                base_kervex_version: String::new(),
                base_source_fingerprint: String::new(),
                entries: Vec::new(),
            });
            store.write_state(&mut self.state)?;
        }
        Ok(())
    }
}

struct LedgerSnapshot {
    generation: u64,
    sha256: String,
    base_kervex_version: String,
    base_source_fingerprint: String,
    entries: Vec<EvolutionEntry>,
}

impl LedgerStore {
    /// Bind to `root` (`<home>/evolutions/`). Does not create files on disk until
    /// an evolution is recorded or metadata is updated.
    pub fn open_or_create(root: impl Into<PathBuf>) -> Result<Self, LedgerError> {
        Ok(Self { root: root.into() })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn validate_write_path(&self, seed: Option<&Path>) -> Result<(), LedgerError> {
        crate::paths::validate_output_path(seed, &self.ledger_path()).map_err(LedgerError::Io)
    }

    #[cfg(test)]
    pub(crate) fn validate_binding(&self, twin_dir: &Path) -> Result<(), LedgerError> {
        self.admit(Some(twin_dir)).map(|_| ())
    }

    pub(crate) fn admit(&self, twin_dir: Option<&Path>) -> Result<AdmittedLedger, LedgerError> {
        self.validate_write_path(None)?;
        let state = self.read_state()?;
        let requested = twin_dir.or(state.twin_dir.as_deref());
        let supervisor = match requested.map(TwinSupervisor::open).transpose() {
            Ok(sup) => sup,
            // An unused ledger can be inspected for a preview before Twin is initialized.
            Err(crate::twin::TwinError::NotInitialized(dir))
                if state.twin_dir.is_none() && dir.to_str().is_some() => None,
            Err(err) => return Err(twin_error(err)),
        };
        let twin_dir = supervisor.as_ref().map(|sup| sup.state_dir().to_path_buf());
        if twin_dir.as_ref().is_some_and(|dir| dir.to_str().is_none()) {
            return Err(LedgerError::Parse(
                "Twin state path must be UTF-8".to_string(),
            ));
        }
        if self.root.exists() && !self.root.is_dir() {
            return Err(LedgerError::Io(
                "ledger root is not a directory".to_string(),
            ));
        }
        if state.twin_dir.is_some() && state.twin_dir != twin_dir {
            return Err(LedgerError::Parse(
                "ledger belongs to a different Twin state directory".to_string(),
            ));
        }
        let active = supervisor.as_ref().map(committed_record).transpose()?.cloned();
        let mut state = state;
        if let Some(sup) = &supervisor {
            state.adopt(sup)?;
        }
        Ok(AdmittedLedger { state, twin_dir, active })
    }

    #[cfg(test)]
    pub(crate) fn prepare_stage(&self, twin_dir: &Path) -> Result<(), LedgerError> {
        self.admit(Some(twin_dir))?.prepare_stage(self)
    }

    fn ledger_path(&self) -> PathBuf {
        self.root.join(LEDGER_FILENAME)
    }

    /// Load the baseline selected by Twin's committed active generation.
    pub fn load_ledger(&self) -> Result<EvolutionLedger, LedgerError> {
        let mut state = self.read_state()?;
        let next_seq = state.next_seq.max(1);
        let applied = state.applied()?;
        Ok(EvolutionLedger {
            next_seq,
            base_kervex_version: applied
                .map(|s| s.base_kervex_version.clone())
                .unwrap_or_default(),
            base_source_fingerprint: applied
                .map(|s| s.base_source_fingerprint.clone())
                .unwrap_or_default(),
            entry_ids: applied
                .map(|s| s.entries.iter().map(|e| e.id.clone()).collect())
                .unwrap_or_default(),
            ..EvolutionLedger::default()
        })
    }

    /// Load and validate an individual `EvolutionEntry` by ID (re-checking every
    /// edit path against the Immutable Boundary Guard).
    pub fn load_entry(&self, id: &str) -> Result<EvolutionEntry, LedgerError> {
        validate_entry_id(id)?;
        self.list_entries()?
            .into_iter()
            .find(|entry| entry.id == id)
            .ok_or_else(|| LedgerError::NotFound(id.to_string()))
    }

    /// Load all entries in deterministic ledger order.
    pub fn list_entries(&self) -> Result<Vec<EvolutionEntry>, LedgerError> {
        let mut state = self.read_state()?;
        let entries = state.applied()?.map_or_else(Vec::new, |s| s.entries.clone());
        Ok(entries
            .into_iter()
            .map(|mut entry| {
                entry.status = state.effective_status(&entry);
                entry
            })
            .collect())
    }

    /// Load all entries currently marked [`EvolutionStatus::Active`].
    pub fn active_entries(&self) -> Result<Vec<EvolutionEntry>, LedgerError> {
        Ok(self
            .list_entries()?
            .into_iter()
            .filter(|e| e.status == EvolutionStatus::Active)
            .collect())
    }

    /// Record a staged evolution; it participates in replay only when committed by Twin.
    pub fn record_evolution(
        &self,
        twin_dir: &Path,
        rec: NewEvolutionRecord,
    ) -> Result<EvolutionEntry, LedgerError> {
        let mut expected = self.admit(Some(twin_dir))?;
        self.record_admitted_evolution(&mut expected, rec)
    }

    pub(crate) fn record_admitted_evolution(
        &self,
        expected: &mut AdmittedLedger,
        rec: NewEvolutionRecord,
    ) -> Result<EvolutionEntry, LedgerError> {
        expected.validate_evolve_baseline(&rec.base_kervex_version, &rec.base_source_fingerprint)?;
        let sup = expected.open_twin()?;
        let record = [&sup.status().slot_a, &sup.status().slot_b]
            .into_iter()
            .flatten()
            .find(|r| r.generation == rec.twin_generation && r.sha256 == rec.resulting_core_sha256)
            .ok_or_else(|| {
                LedgerError::Parse("evolution does not match a Twin generation".to_string())
            })?;
        let version = rec.base_kervex_version.clone();
        let fingerprint = rec.base_source_fingerprint.clone();
        let entries = expected.snapshot().map_or_else(Vec::new, |s| s.entries.clone());
        let added =
            self.stage_snapshot(expected, record, &version, &fingerprint, entries, vec![rec])?;
        Ok(added.into_iter().next().expect("one new evolution"))
    }

    /// Update an entry's [`EvolutionStatus`] atomically.
    pub fn set_status(
        &self,
        id: &str,
        status: EvolutionStatus,
    ) -> Result<EvolutionEntry, LedgerError> {
        self.set_status_with_ready(id, status, || {})
    }

    /// Notify readiness only after selecting the same entry the write will update.
    pub fn set_status_with_ready(
        &self,
        id: &str,
        status: EvolutionStatus,
        ready: impl FnOnce(),
    ) -> Result<EvolutionEntry, LedgerError> {
        validate_entry_id(id)?;
        let enabled = match status {
            EvolutionStatus::Active => true,
            EvolutionStatus::Disabled => false,
            EvolutionStatus::AbsorbedByUpstream | EvolutionStatus::NeedsRebase => {
                return Err(LedgerError::Parse(
                    "operator selection must be active or disabled".to_string(),
                ))
            }
        };
        let admitted = self.admit(None)?;
        let mut entry = admitted
            .snapshot()
            .and_then(|s| s.entries.iter().find(|entry| entry.id == id))
            .cloned()
            .ok_or_else(|| LedgerError::NotFound(id.to_string()))?;
        admitted.check_before_ready()?;
        ready();
        let mut state = admitted.checked_current(self)?.state;
        state.selection.insert(id.to_string(), enabled);
        entry.status = state.effective_status(&entry);
        self.write_state(&mut state)?;
        Ok(entry)
    }

    /// Replace entries and baseline together, bound to a staged Twin binary.
    pub(crate) fn stage_snapshot(
        &self,
        expected: &mut AdmittedLedger,
        record: &CoreSlotRecord,
        version: &str,
        fingerprint: &str,
        mut entries: Vec<EvolutionEntry>,
        new_entries: Vec<NewEvolutionRecord>,
    ) -> Result<Vec<EvolutionEntry>, LedgerError> {
        let mut admitted = expected.checked_current(self)?;
        let sup = admitted.open_twin()?;
        if sup.status().pending_slot != Some(record.slot)
            || sup.status().active_slot == record.slot
            || record.committed_at_unix_ms.is_some()
            || sup
                .status()
                .slot_record(record.slot)
                .is_none_or(|r| r.generation != record.generation || r.sha256 != record.sha256)
        {
            return Err(LedgerError::Parse(
                "staged ledger does not match Twin state".to_string(),
            ));
        }
        let state = &mut admitted.state;
        if state.twin_dir.as_deref() != Some(sup.state_dir()) {
            return Err(LedgerError::Parse(
                "ledger belongs to a different Twin state directory".to_string(),
            ));
        }
        let mut added = Vec::new();
        for rec in new_entries {
            let seq = state.next_seq.max(1);
            state.next_seq = seq
                .checked_add(1)
                .ok_or_else(|| LedgerError::Parse("evolution sequence exhausted".to_string()))?;
            let entry = EvolutionEntry {
                schema_version: LEDGER_SCHEMA_VERSION,
                id: format!("evo-{seq:04}"),
                created_at_unix_ms: now_unix_ms(),
                status: EvolutionStatus::Active,
                base_kervex_version: rec.base_kervex_version,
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
            validate_entry(entry)?;
        }
        state
            .snapshots
            .retain(|s| s.generation != record.generation);
        state.snapshots.push(LedgerSnapshot {
            generation: record.generation,
            sha256: record.sha256.clone(),
            base_kervex_version: version.to_string(),
            base_source_fingerprint: fingerprint.to_string(),
            entries,
        });
        self.write_state(state)?;
        expected.state = admitted.state;
        Ok(added)
    }

    fn read_state(&self) -> Result<LedgerState, LedgerError> {
        let path = self.ledger_path();
        match path.symlink_metadata() {
            Ok(metadata) if metadata.is_file() => {
                let mut raw = String::new();
                use std::io::Read;
                crate::journal::open_regular(&path, false, false)?.read_to_string(&mut raw)?;
                let mut state = parse_state(&raw)?;
                state.twin_dir = state.twin_dir.map(std::fs::canonicalize).transpose()?;
                state.file_digest = Some(sha256_hex(raw.as_bytes()));
                Ok(state)
            }
            Ok(_) => Err(LedgerError::Io(format!(
                "ledger is not a regular file: {}",
                path.display()
            ))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(LedgerState::default()),
            Err(err) => Err(err.into()),
        }
    }

    fn write_state(&self, state: &mut LedgerState) -> Result<(), LedgerError> {
        self.validate_write_path(None)?;
        let sup = TwinSupervisor::open(state.twin_dir.as_ref().expect("bound ledger"))
            .map_err(twin_error)?;
        state.snapshots.retain(|s| {
            [&sup.status().slot_a, &sup.status().slot_b]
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
            JsonValue::Number(state.next_seq.max(1).to_string()),
        );
        map.insert(
            "twin_state_dir".to_string(),
            JsonValue::String(
                state
                    .twin_dir
                    .as_ref()
                    .expect("bound ledger")
                    .to_str()
                    .ok_or_else(|| LedgerError::Parse("Twin state path must be UTF-8".to_string()))?
                    .to_string(),
            ),
        );
        map.insert(
            "selection".to_string(),
            JsonValue::Object(
                state
                    .selection
                    .iter()
                    .map(|(id, enabled)| (id.clone(), JsonValue::Bool(*enabled)))
                    .collect(),
            ),
        );
        map.insert(
            "snapshots".to_string(),
            JsonValue::Array(
                state
                    .snapshots
                    .iter()
                    .map(|s| {
                        let mut map = BTreeMap::new();
                        map.insert(
                            "generation".to_string(),
                            JsonValue::Number(s.generation.to_string()),
                        );
                        map.insert("sha256".to_string(), JsonValue::String(s.sha256.clone()));
                        map.insert(
                            "base_kervex_version".to_string(),
                            JsonValue::String(s.base_kervex_version.clone()),
                        );
                        map.insert(
                            "base_source_fingerprint".to_string(),
                            JsonValue::String(s.base_source_fingerprint.clone()),
                        );
                        map.insert(
                            "entries".to_string(),
                            JsonValue::Array(s.entries.iter().map(entry_to_json).collect()),
                        );
                        JsonValue::Object(map)
                    })
                    .collect(),
            ),
        );
        std::fs::create_dir_all(&self.root)?;
        let payload = JsonValue::Object(map).to_json_string();
        atomic_write(&self.ledger_path(), payload.as_bytes())
            .map_err(|e| LedgerError::Io(e.to_string()))?;
        state.file_digest = Some(sha256_hex(payload.as_bytes()));
        Ok(())
    }
}

fn twin_error(err: crate::twin::TwinError) -> LedgerError {
    LedgerError::Io(err.to_string())
}

fn committed_record(sup: &TwinSupervisor) -> Result<&CoreSlotRecord, LedgerError> {
    let active = sup.status().active_record().expect("validated Twin active record");
    if active.committed_at_unix_ms.is_none() {
        return Err(LedgerError::Parse("Twin active generation is not committed".into()));
    }
    Ok(active)
}

fn validate_entry(entry: &EvolutionEntry) -> Result<(), LedgerError> {
    validate_entry_id(&entry.id)?;
    for edit in &entry.edits {
        validate_editable_path(&edit.path)
            .map_err(|e| LedgerError::InvalidEdit(format!("{}: {e}", entry.id)))?;
    }
    Ok(())
}

impl LedgerState {
    fn effective_status(&self, entry: &EvolutionEntry) -> EvolutionStatus {
        match entry.status {
            EvolutionStatus::AbsorbedByUpstream | EvolutionStatus::NeedsRebase => entry.status,
            _ if self.selected(entry) => EvolutionStatus::Active,
            _ => EvolutionStatus::Disabled,
        }
    }

    /// Operator selection for upgrade replay. An absorbed revision is never replayed.
    fn selected(&self, entry: &EvolutionEntry) -> bool {
        entry.status != EvolutionStatus::AbsorbedByUpstream
            && self
                .selection
                .get(&entry.id)
                .copied()
                .unwrap_or(entry.status != EvolutionStatus::Disabled)
    }

    fn applied(&mut self) -> Result<Option<&LedgerSnapshot>, LedgerError> {
        let Some(dir) = &self.twin_dir else {
            return Ok(None);
        };
        let sup = TwinSupervisor::open(dir).map_err(twin_error)?;
        let active = committed_record(&sup)?.clone();
        self.adopt(&sup)?;
        Ok(self.snapshot_for(&active))
    }

    /// Twin, not the ledger, decides which generation is committed. A bound ledger
    /// gives a committed generation it did not stage (supervisor `stage`/`--sync-core`,
    /// evolve without a ledger, or a stage interrupted before recording) an unknown
    /// baseline carrying, as `needs_rebase`, the entries of its nearest ancestor with a
    /// snapshot in the committed lineage replayed from the Twin journal, never those of
    /// a rolled-back or uncommitted candidate: evolve refuses it and `kervex upgrade`
    /// re-establishes the baseline. Both committed slot records are adopted, so a later
    /// write persists their views before it prunes the ancestors they derive from. A
    /// record whose lineage the journal does not prove is never adopted: admission fails
    /// only when it is the active record; an unproven standby stays without a view.
    fn adopt(&mut self, sup: &TwinSupervisor) -> Result<(), LedgerError> {
        let twin = sup.status();
        let missing: Vec<CoreSlotRecord> = [&twin.slot_a, &twin.slot_b]
            .into_iter()
            .flatten()
            .filter(|r| r.committed_at_unix_ms.is_some() && self.snapshot_for(r).is_none())
            .cloned()
            .collect();
        if self.twin_dir.is_none() || missing.is_empty() {
            return Ok(());
        }
        // An unreadable journal proves no lineage; it matters only to an active record.
        let parents = match sup.commit_parents() {
            Ok(parents) => parents,
            Err(_) if missing.iter().all(|r| r.slot != twin.active_slot) => return Ok(()),
            Err(err) => return Err(twin_error(err)),
        };
        for record in missing {
            let mut child = (record.generation, record.sha256.clone());
            let entries = loop {
                let parent = match parents.get(&child) {
                    Some(None) => break Ok(Vec::new()),
                    Some(Some(parent)) if parent.0 < child.0 => parent.clone(),
                    _ => break Err(child.0),
                };
                if let Some(s) = self.snapshots.iter().find(|s| s.generation == parent.0 && s.sha256 == parent.1) {
                    break Ok(s.entries.clone());
                }
                child = parent;
            };
            let entries = match entries {
                Ok(entries) => entries,
                Err(_) if record.slot != twin.active_slot => continue,
                Err(generation) => return Err(LedgerError::Parse(format!(
                    "Twin journal does not record a consistent commit of generation {generation}; cannot adopt it"
                ))),
            };
            self.snapshots.push(LedgerSnapshot {
                generation: record.generation,
                sha256: record.sha256,
                base_kervex_version: UNKNOWN_BASELINE.to_string(),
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

    fn snapshot_for(&self, active: &CoreSlotRecord) -> Option<&LedgerSnapshot> {
        self.snapshots
            .iter()
            .find(|s| s.generation == active.generation && s.sha256 == active.sha256)
    }
}

fn parse_state(raw: &str) -> Result<LedgerState, LedgerError> {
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
        .get("twin_state_dir")
        .and_then(JsonValue::as_str)
        .ok_or_else(invalid)?;
    let next_seq = value
        .get("next_seq")
        .and_then(JsonValue::as_u64)
        .filter(|n| *n > 0)
        .ok_or_else(invalid)?;
    let mut snapshots = Vec::new();
    let JsonValue::Object(selection) = value.get("selection").ok_or_else(invalid)? else {
        return Err(invalid());
    };
    let selection = selection
        .iter()
        .map(|(id, enabled)| {
            validate_entry_id(id)?;
            Ok((id.clone(), enabled.as_bool().ok_or_else(invalid)?))
        })
        .collect::<Result<BTreeMap<_, _>, LedgerError>>()?;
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
        let base_kervex_version = snapshot
            .get("base_kervex_version")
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
            validate_entry(&entry)?;
            entries.push(entry);
        }
        snapshots.push(LedgerSnapshot {
            generation,
            sha256,
            base_kervex_version,
            base_source_fingerprint,
            entries,
        });
    }
    Ok(LedgerState {
        file_digest: None,
        twin_dir: Some(PathBuf::from(twin_dir)),
        next_seq,
        snapshots,
        selection,
    })
}

/// Read the exact Kervex manifest's package version from offline Cargo metadata.
pub(crate) fn source_package_version(cargo: &Path, source: &Path, timeout_ms: u64) -> Result<String, String> {
    read_source_version(cargo, source, timeout_ms)
        .map_err(|err| format!("{}: {err}", source.join("Cargo.toml").display()))
}

fn read_source_version(cargo: &Path, source: &Path, timeout_ms: u64) -> Result<String, String> {
    use crate::pal::proc::{proc_run, ProcSpec};
    use std::io::Read;

    let manifest = source
        .canonicalize()
        .map_err(|err| err.to_string())?
        .join("Cargo.toml");
    let mut raw = String::new();
    crate::journal::open_regular(&manifest, false, false)
        .and_then(|mut file| file.read_to_string(&mut raw))
        .map_err(|err| err.to_string())?;
    crate::evolve::require_package_version_declaration(&raw).map_err(str::to_owned)?;
    let invalid = || "expected the manifest directory of a Kervex package".to_string();
    let manifest_arg = manifest.to_str().ok_or_else(invalid)?;
    let spec = ProcSpec::new(cargo)
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--frozen",
            "--manifest-path",
            manifest_arg,
        ])
        .env_allowlist([
            "PATH",
            "HOME",
            "USER",
            "TMPDIR",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        ])
        .env("RUSTUP_AUTO_INSTALL", "0")
        .timeout_ms(timeout_ms);
    let result = proc_run(&spec).map_err(|err| err.to_string())?;
    if let Some(error) = metadata_failure(&result) {
        return Err(error);
    }
    let output = std::str::from_utf8(&result.stdout).map_err(|_| invalid())?;
    let metadata = parse_json(output, GATE_DEPTH)?;
    metadata
        .get("packages")
        .and_then(JsonValue::as_array)
        .and_then(|packages| {
            packages.iter().find(|package| {
                package
                    .get("manifest_path")
                    .and_then(JsonValue::as_str)
                    .map(Path::new)
                    == Some(manifest.as_path())
                    && package.get("name").and_then(JsonValue::as_str) == Some("kervex")
            })
        })
        .and_then(|package| package.get("version"))
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .ok_or_else(invalid)
}

fn metadata_failure(result: &crate::pal::ProcResult) -> Option<String> {
    const MAX_EXCERPT_CHARS: usize = 4_096;
    let reason = if result.timed_out {
        "command timed out".to_owned()
    } else if result.exit_code != Some(0) {
        format!("exit {:?}, signal {:?}", result.exit_code, result.signal)
    } else if result.stdout_truncated {
        "stdout exceeded capture limit".to_owned()
    } else {
        return None;
    };
    let stderr = String::from_utf8_lossy(&result.stderr);
    let mut detail = crate::rewrite::sanitize_untrusted_text(stderr.trim(), MAX_EXCERPT_CHARS);
    if let Some((end, _)) = detail.char_indices().nth(MAX_EXCERPT_CHARS) {
        detail.truncate(end);
    }
    Some(format!("could not resolve Cargo metadata ({reason}): {detail}"))
}

#[cfg(test)]
#[test]
fn metadata_errors_distinguish_exit_and_timeout_with_a_safe_excerpt() {
    let mut result = crate::pal::ProcResult {
        exit_code: Some(101),
        signal: None,
        timed_out: false,
        stdout: Vec::new(),
        stderr: format!("\x1b[31m{}\x07", "é".repeat(5_000)).into_bytes(),
        stdout_truncated: false,
        stderr_truncated: false,
    };
    let error = metadata_failure(&result).unwrap();
    let (header, excerpt) = error.split_once(": ").unwrap();
    assert!(header.contains("exit Some(101)"));
    assert_eq!(excerpt.chars().count(), 4_096);
    assert!(excerpt.chars().all(|ch| ch == 'é'));
    result.timed_out = true;
    assert!(metadata_failure(&result).unwrap().starts_with("could not resolve Cargo metadata (command timed out)"));
}

/// Computes a deterministic SHA-256 fingerprint across all `.rs` files under
/// `source_dir/src` and `source_dir/tests`.
pub fn compute_source_fingerprint(source_dir: &Path) -> Result<String, LedgerError> {
    let mut files = Vec::new();
    for top in ["src", "tests"] {
        let root = source_dir.join(top);
        if root.is_dir() {
            collect_rs_files(source_dir, &root, &mut files)?;
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut payload = Vec::new();
    for (rel_posix, abs_path) in files {
        let bytes = crate::gate::read_regular_file(&abs_path)?;
        payload.extend_from_slice(rel_posix.as_bytes());
        payload.push(0);
        payload.extend_from_slice(bytes.len().to_string().as_bytes());
        payload.push(0);
        payload.extend_from_slice(&bytes);
    }
    Ok(sha256_hex(&payload))
}

fn collect_rs_files(
    source_root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), LedgerError> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            collect_rs_files(source_root, &path, out)?;
        } else if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(source_root)
                .map_err(|e| LedgerError::Io(e.to_string()))?;
            let rel_posix: Vec<String> = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            out.push((rel_posix.join("/"), path));
        }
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
                "target_kervex_version".to_string(),
                JsonValue::String(r.target_kervex_version.clone()),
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
        "base_kervex_version".to_string(),
        JsonValue::String(entry.base_kervex_version.clone()),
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
    let status = val
        .get("status")
        .and_then(JsonValue::as_str)
        .unwrap_or("active")
        .parse::<EvolutionStatus>()?;
    let base_kervex_version = val
        .get("base_kervex_version")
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
        edits.push(FileEdit {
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
                    target_kervex_version: r
                        .get("target_kervex_version")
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
        base_kervex_version,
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

#[cfg(all(test, unix))]
mod review_tests {
    use super::*;
    use crate::twin::PreflightPolicy;
    use std::os::unix::fs::PermissionsExt;

    struct Fixture {
        root: PathBuf,
        twin: PathBuf,
        bin: PathBuf,
        store: LedgerStore,
    }
    impl Fixture {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("kervex-ledger-review-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap();
            let bin = root.join("core.sh");
            std::fs::write(&bin, "#!/bin/sh\nif [ \"$1\" = self-test ]; then exit 0; fi\nprintf '%s\\n' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\nexit 0\n").unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            let twin = root.join("twin");
            TwinSupervisor::init(&twin, &bin, "initial").unwrap();
            let store = LedgerStore::open_or_create(root.join("ledger")).unwrap();
            Self {
                root,
                twin,
                bin,
                store,
            }
        }
        fn stage(&self) -> CoreSlotRecord {
            TwinSupervisor::open(&self.twin)
                .unwrap()
                .stage_candidate(&self.bin, "candidate", &PreflightPolicy::default())
                .unwrap()
        }
        fn commit(&self) {
            TwinSupervisor::open(&self.twin)
                .unwrap()
                .supervise_launch(&[], 2_000)
                .unwrap();
        }
        fn record(&self, record: &CoreSlotRecord) -> EvolutionEntry {
            self.record_with_version(record, "0.1.0").unwrap()
        }
        fn record_with_version(
            &self,
            record: &CoreSlotRecord,
            version: &str,
        ) -> Result<EvolutionEntry, LedgerError> {
            self.store
                .record_evolution(
                    &self.twin,
                    NewEvolutionRecord {
                        base_kervex_version: version.to_string(),
                        base_source_fingerprint: "base".to_string(),
                        goal: "intent".to_string(),
                        summary: "verified patch".to_string(),
                        focus_files: Vec::new(),
                        edits: vec![FileEdit {
                            path: "src/main.rs".to_string(),
                            find: "old".to_string(),
                            replace: "new".to_string(),
                        }],
                        tests_passed: true,
                        clippy_passed: true,
                        resulting_core_sha256: record.sha256.clone(),
                        twin_generation: record.generation,
                        rebased_history: Vec::new(),
                    },
                )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn round6_recorder_refuses_version_only_baseline_change() {
        let f = Fixture::new("version-only");
        f.store.prepare_stage(&f.twin).unwrap();
        f.record(&f.stage());
        f.commit();
        let pending = f.stage();
        let before = std::fs::read(f.store.ledger_path()).unwrap();
        let result = f.record_with_version(&pending, "0.2.0");
        assert!(
            std::fs::read(f.store.ledger_path()).unwrap() == before,
            "the recorder must not publish a version-mismatched snapshot"
        );
        assert!(result.unwrap_err().to_string().contains("kervex upgrade"));
    }

    #[test]
    fn first_stage_interruption_cannot_be_read_as_unused_ledger() {
        let f = Fixture::new("first-interruption");
        f.store.prepare_stage(&f.twin).unwrap();
        assert!(f.store.list_entries().unwrap().is_empty());
        f.stage(); // Simulate interruption before recording this candidate.
        f.commit();
        let admitted = f.store.admit(Some(&f.twin)).unwrap();
        let refused = admitted.validate_evolve_baseline("0.1.0", "base").unwrap_err();
        assert!(
            refused.to_string().contains("kervex upgrade"),
            "an unrepresented committed generation must not establish a baseline: {refused}"
        );
        assert_eq!(f.store.load_ledger().unwrap().base_kervex_version, UNKNOWN_BASELINE);
    }

    #[test]
    fn generation_staged_outside_the_ledger_stays_repairable_by_upgrade() {
        let f = Fixture::new("outside-stage");
        f.store.prepare_stage(&f.twin).unwrap();
        let entry = f.record(&f.stage());
        f.commit();
        // Supervisor `stage`/`--sync-core` or evolve without a ledger.
        f.stage();
        f.commit();
        let admitted = f.store.admit(Some(&f.twin)).expect("ledger stays admissible");
        let (all, evolve_replay) = admitted.entries(false).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].status, EvolutionStatus::NeedsRebase);
        assert!(evolve_replay.is_empty(), "unverified on this binary: never replayed by evolve");
        assert_eq!(admitted.entries(true).unwrap().1.len(), 1, "upgrade must revalidate it");
        assert!(admitted.validate_evolve_baseline("0.1.0", "base").is_err());
        assert_eq!(f.store.load_entry(&entry.id).unwrap().status, EvolutionStatus::NeedsRebase);
        // `kervex upgrade` path: stage onto the adopted view and record a new baseline.
        let mut admitted = f.store.admit(Some(&f.twin)).unwrap();
        admitted.prepare_stage(&f.store).unwrap();
        let upgraded = f.stage();
        let mut rebased = all[0].clone();
        rebased.status = EvolutionStatus::Active;
        f.store
            .stage_snapshot(&mut admitted, &upgraded, "0.2.0", "upgraded", vec![rebased], Vec::new())
            .unwrap();
        f.commit();
        let ledger = f.store.load_ledger().unwrap();
        assert_eq!(ledger.base_kervex_version, "0.2.0");
        assert_eq!(f.store.load_entry(&entry.id).unwrap().status, EvolutionStatus::Active);
    }

    #[test]
    fn adopted_view_never_carries_a_rolled_back_candidates_entries() {
        let f = Fixture::new("adopt-rolled-back");
        f.store.prepare_stage(&f.twin).unwrap();
        let rejected = f.record(&f.stage());
        TwinSupervisor::open(&f.twin).unwrap().manual_rollback().unwrap();
        // The next generation, staged outside the ledger, overwrites the rejected record.
        f.stage();
        f.commit();
        let (all, _) = f.store.admit(Some(&f.twin)).unwrap().entries(true).unwrap();
        assert!(
            all.iter().all(|entry| entry.id != rejected.id),
            "a never-committed candidate's entry leaked into the adopted view: {:?}",
            all.iter().map(|entry| &entry.id).collect::<Vec<_>>()
        );
    }

    fn adopted_view(f: &Fixture) -> Vec<(String, EvolutionStatus)> {
        let (all, _) = f.store.admit(Some(&f.twin)).unwrap().entries(true).unwrap();
        all.into_iter().map(|entry| (entry.id, entry.status)).collect()
    }

    #[test]
    fn consecutive_commits_outside_the_ledger_keep_the_ancestors_entries() {
        let f = Fixture::new("adopt-chain");
        f.store.prepare_stage(&f.twin).unwrap();
        let entry = f.record(&f.stage());
        f.commit();
        for _ in 0..2 {
            f.stage();
            f.commit();
        }
        assert_eq!(adopted_view(&f), vec![(entry.id, EvolutionStatus::NeedsRebase)]);
    }

    #[test]
    fn adopted_view_follows_a_manual_rollback() {
        let f = Fixture::new("adopt-after-rollback");
        f.store.prepare_stage(&f.twin).unwrap();
        let kept = f.record(&f.stage());
        f.commit();
        let rolled_back = f.record(&f.stage());
        f.commit();
        TwinSupervisor::open(&f.twin).unwrap().manual_rollback().unwrap();
        for _ in 0..2 {
            f.stage();
            f.commit();
        }
        let view = adopted_view(&f);
        assert_eq!(view, vec![(kept.id, EvolutionStatus::NeedsRebase)], "not {}", rolled_back.id);
    }

    #[test]
    fn a_ledger_write_never_prunes_the_lineage_of_a_committed_standby() {
        let f = Fixture::new("adopt-pruned-lineage");
        f.store.prepare_stage(&f.twin).unwrap();
        let entry = f.record(&f.stage());
        f.commit();
        for _ in 0..2 {
            f.stage();
            f.commit();
        }
        // A write while the newest generation is active prunes the overwritten ancestor.
        f.store.set_status(&entry.id, EvolutionStatus::Active).unwrap();
        TwinSupervisor::open(&f.twin).unwrap().manual_rollback().unwrap();
        f.stage();
        f.commit();
        assert_eq!(adopted_view(&f), vec![(entry.id, EvolutionStatus::NeedsRebase)]);
    }

    #[test]
    fn adoption_without_journal_lineage_fails_closed() {
        let f = Fixture::new("adopt-no-journal");
        f.store.prepare_stage(&f.twin).unwrap();
        f.stage();
        f.commit();
        std::fs::remove_file(f.twin.join("twin_journal.jsonl")).unwrap();
        let refused = f.store.admit(Some(&f.twin)).err().expect("adoption needs the commit lineage");
        assert!(refused.to_string().contains("Twin journal"), "{refused}");
    }

    #[test]
    fn an_unproven_committed_standby_stays_unadopted_until_it_is_active() {
        let f = Fixture::new("adopt-unproven-standby");
        f.store.prepare_stage(&f.twin).unwrap();
        let entry = f.record(&f.stage());
        f.commit();
        f.stage();
        f.commit();
        // A crash between commit_ready's state save and its BootCommitted append.
        let journal = f.twin.join("twin_journal.jsonl");
        let mut lines: Vec<String> = std::fs::read_to_string(&journal).unwrap().lines().map(|l| format!("{l}\n")).collect();
        let last = lines.iter().rposition(|line| line.contains("\"BootCommitted\"")).unwrap();
        lines.remove(last);
        std::fs::write(&journal, lines.concat()).unwrap();
        TwinSupervisor::open(&f.twin).unwrap().manual_rollback().unwrap();
        // The active generation has its own snapshot, so the ledger stays admissible.
        assert_eq!(adopted_view(&f), vec![(entry.id.clone(), EvolutionStatus::Active)]);
        assert_eq!(f.store.load_ledger().unwrap().base_kervex_version, "0.1.0");
        // Nor does a journal that cannot be read at all block it.
        let saved = f.root.join("journal.saved");
        std::fs::rename(&journal, &saved).unwrap();
        std::fs::create_dir(&journal).unwrap();
        assert!(TwinSupervisor::open(&f.twin).unwrap().commit_parents().is_err());
        f.store.set_status(&entry.id, EvolutionStatus::Disabled).unwrap();
        assert_eq!(f.store.list_entries().unwrap()[0].status, EvolutionStatus::Disabled);
        std::fs::remove_dir(&journal).unwrap();
        std::fs::rename(&saved, &journal).unwrap();
        // Rolled forward again, the unproven generation is active: admission fails closed.
        TwinSupervisor::open(&f.twin).unwrap().manual_rollback().unwrap();
        let refused = f.store.list_entries().err().expect("an unproven active generation is never adopted");
        assert!(refused.to_string().contains("Twin journal"), "{refused}");
    }

    #[test]
    fn absorbed_revision_is_never_selected_for_upgrade_replay() {
        let f = Fixture::new("absorbed");
        f.store.prepare_stage(&f.twin).unwrap();
        let entry = f.record(&f.stage());
        f.commit();
        let mut absorbed = f.store.load_entry(&entry.id).unwrap();
        absorbed.status = EvolutionStatus::AbsorbedByUpstream;
        let next = f.stage();
        f.store
            .stage_snapshot(
                &mut f.store.admit(Some(&f.twin)).unwrap(),
                &next,
                "0.2.0",
                "upstream",
                vec![absorbed],
                Vec::new(),
            )
            .unwrap();
        f.commit();
        for enabled in [false, true] {
            if enabled {
                f.store.set_status(&entry.id, EvolutionStatus::Active).unwrap();
            }
            let (all, replay) = f.store.admit(Some(&f.twin)).unwrap().entries(true).unwrap();
            assert_eq!(all.len(), 1);
            assert!(replay.is_empty(), "absorbed revision selected for replay (enabled={enabled})");
        }
    }

    #[test]
    fn snapshot_admission_rejects_committed_records() {
        let f = Fixture::new("pending-only");
        f.store.prepare_stage(&f.twin).unwrap();
        let active = TwinSupervisor::open(&f.twin)
            .unwrap()
            .status()
            .active_record()
            .unwrap()
            .clone();
        let before = std::fs::read(f.store.ledger_path()).unwrap();
        assert!(f
            .store
            .stage_snapshot(
                &mut f.store.admit(Some(&f.twin)).unwrap(),
                &active,
                "invented",
                "invented",
                Vec::new(),
                Vec::new()
            )
            .is_err());
        assert_eq!(std::fs::read(f.store.ledger_path()).unwrap(), before);
        let pending = f.stage();
        f.record(&pending);
        f.commit();
        assert!(f
            .store
            .stage_snapshot(
                &mut f.store.admit(Some(&f.twin)).unwrap(),
                &pending,
                "invented",
                "invented",
                Vec::new(),
                Vec::new()
            )
            .is_err());
    }

    #[test]
    fn operator_selection_survives_pending_commit_and_rollback() {
        let f = Fixture::new("selection");
        f.store.prepare_stage(&f.twin).unwrap();
        let first = f.stage();
        let entry = f.record(&first);
        f.commit();
        let second = f.stage();
        f.store
            .stage_snapshot(
                &mut f.store.admit(Some(&f.twin)).unwrap(),
                &second,
                "0.2.0",
                "new-base",
                f.store.list_entries().unwrap(),
                Vec::new(),
            )
            .unwrap();
        f.store
            .set_status(&entry.id, EvolutionStatus::Disabled)
            .unwrap();
        f.commit();
        assert_eq!(
            f.store.load_entry(&entry.id).unwrap().status,
            EvolutionStatus::Disabled
        );
        TwinSupervisor::open(&f.twin)
            .unwrap()
            .manual_rollback()
            .unwrap();
        assert_eq!(
            f.store.load_entry(&entry.id).unwrap().status,
            EvolutionStatus::Disabled
        );
        f.store
            .set_status(&entry.id, EvolutionStatus::Active)
            .unwrap();
        TwinSupervisor::open(&f.twin)
            .unwrap()
            .manual_rollback()
            .unwrap();
        assert_eq!(
            f.store.load_entry(&entry.id).unwrap().status,
            EvolutionStatus::Active
        );
        assert!(f
            .store
            .set_status(&entry.id, EvolutionStatus::AbsorbedByUpstream)
            .is_err());
    }

    #[test]
    fn failed_atomic_replace_preserves_prior_bytes_and_selection() {
        let f = Fixture::new("failed-replace");
        f.store.prepare_stage(&f.twin).unwrap();
        let record = f.stage();
        let entry = f.record(&record);
        f.commit();
        let before = std::fs::read(f.store.ledger_path()).unwrap();
        let mut candidate = f.store.read_state().unwrap();
        candidate.selection.insert(entry.id.clone(), false);
        let moved = f.store.root().join("prior-ledger.json");
        std::fs::rename(f.store.ledger_path(), &moved).unwrap();
        std::fs::create_dir(f.store.ledger_path()).unwrap();
        let marker = f.store.ledger_path().join("not-a-file");
        std::fs::write(&marker, "obstruction").unwrap();
        assert!(
            f.store.write_state(&mut candidate).is_err(),
            "a file cannot atomically replace a directory, even as root"
        );
        assert_eq!(std::fs::read(&moved).unwrap(), before);
        assert_eq!(std::fs::read_to_string(marker).unwrap(), "obstruction");
        std::fs::remove_dir_all(f.store.ledger_path()).unwrap();
        std::fs::rename(moved, f.store.ledger_path()).unwrap();
        assert_eq!(std::fs::read(f.store.ledger_path()).unwrap(), before);
        assert_eq!(
            f.store.load_entry(&entry.id).unwrap().status,
            EvolutionStatus::Active
        );
    }

    #[test]
    fn only_verified_not_found_is_an_empty_ledger() {
        use std::os::unix::fs::symlink;
        let f = Fixture::new("manifest-types");
        assert!(f.store.load_ledger().unwrap().entry_ids.is_empty());
        std::fs::create_dir_all(f.store.root()).unwrap();
        let path = f.store.ledger_path();
        std::fs::create_dir(&path).unwrap();
        assert!(f.store.load_ledger().is_err());
        assert!(f.store.prepare_stage(&f.twin).is_err());
        std::fs::remove_dir(&path).unwrap();
        symlink(f.root.join("missing-manifest"), &path).unwrap();
        assert!(
            f.store.load_ledger().is_err(),
            "dangling link is not verified absence"
        );
        assert!(f.store.list_entries().is_err());
        assert!(f.store.prepare_stage(&f.twin).is_err());
        std::fs::remove_file(&path).unwrap();
        symlink(&path, &path).unwrap();
        assert!(f.store.load_ledger().is_err());
        assert!(f.store.prepare_stage(&f.twin).is_err());
        assert_eq!(
            TwinSupervisor::open(&f.twin).unwrap().status().pending_slot,
            None
        );
    }

    #[test]
    fn non_utf8_twin_binding_is_rejected_without_mutation() {
        use std::os::unix::ffi::OsStringExt;
        let f = Fixture::new("non-utf8");
        let twin = f
            .root
            .join(std::ffi::OsString::from_vec(b"twin-\xff".to_vec()));
        #[cfg(target_os = "linux")]
        std::fs::create_dir_all(&twin).unwrap();
        assert!(f.store.validate_binding(&twin).is_err());
        assert!(f.store.prepare_stage(&twin).is_err());
        assert!(!f.store.ledger_path().exists());
    }
}
