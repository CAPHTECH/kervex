//! Core Evolution Ledger (`<home>/evolutions/`) for cumulative `/evolve-core`
//! stacking and upstream `kervex upgrade` intent-based rebasing.
//!
//! Each verified `/evolve-core` patch is stored immutably in `entries/evo-NNNN.json`
//! alongside its natural-language `goal`, verified `FileEdit` hunks, focus files,
//! and verification status. Subsequent `/evolve-core` invocations replay all
//! active entries on top of the clean source tree before proposing new edits,
//! while `kervex upgrade` replays/absorbs/rebases active entries onto new
//! upstream versions.

use crate::evolve::{validate_editable_path, FileEdit};
use crate::gate::json::{parse_json, JsonValue};
use crate::journal::{now_unix_ms, sha256_hex};
use crate::pal::fs::atomic_write;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

pub const LEDGER_SCHEMA_VERSION: u32 = 1;

const LEDGER_FILENAME: &str = "ledger.json";
const ENTRIES_DIRNAME: &str = "entries";

/// Lifecycle status of a single Core evolution entry in the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvolutionStatus {
    /// Actively stacked during `/evolve-core` and rebased on `kervex upgrade`.
    Active,
    /// Upstream incorporated equivalent changes during an upgrade.
    AbsorbedByUpstream,
    /// Manually disabled by the operator; skipped during stacking/upgrade.
    Disabled,
}

impl EvolutionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            EvolutionStatus::Active => "active",
            EvolutionStatus::AbsorbedByUpstream => "absorbed_by_upstream",
            EvolutionStatus::Disabled => "disabled",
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
}

/// Root manifest stored in `<evolutions_dir>/ledger.json`.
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

impl LedgerStore {
    /// Bind to `root` (`<home>/evolutions/`). Does not create files on disk until
    /// an evolution is recorded or metadata is updated.
    pub fn open_or_create(root: impl Into<PathBuf>) -> Result<Self, LedgerError> {
        Ok(Self { root: root.into() })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn ledger_path(&self) -> PathBuf {
        self.root.join(LEDGER_FILENAME)
    }

    fn entry_path(&self, id: &str) -> Result<PathBuf, LedgerError> {
        validate_entry_id(id)?;
        Ok(self.root.join(ENTRIES_DIRNAME).join(format!("{id}.json")))
    }

    /// Load `ledger.json`, returning an empty default manifest if not yet created.
    pub fn load_ledger(&self) -> Result<EvolutionLedger, LedgerError> {
        let path = self.ledger_path();
        if !path.is_file() {
            return Ok(EvolutionLedger::default());
        }
        let raw = std::fs::read_to_string(&path)?;
        parse_ledger_json(&raw)
    }

    /// Load and validate an individual `EvolutionEntry` by ID (re-checking every
    /// edit path against the Immutable Boundary Guard).
    pub fn load_entry(&self, id: &str) -> Result<EvolutionEntry, LedgerError> {
        let path = self.entry_path(id)?;
        if !path.is_file() {
            return Err(LedgerError::NotFound(id.to_string()));
        }
        let raw = std::fs::read_to_string(&path)?;
        let entry = parse_entry_json(&raw)?;
        for edit in &entry.edits {
            validate_editable_path(&edit.path)
                .map_err(|e| LedgerError::InvalidEdit(format!("{id}: {e}")))?;
        }
        Ok(entry)
    }

    /// Load all entries in deterministic ledger order.
    pub fn list_entries(&self) -> Result<Vec<EvolutionEntry>, LedgerError> {
        let ledger = self.load_ledger()?;
        let mut out = Vec::with_capacity(ledger.entry_ids.len());
        for id in &ledger.entry_ids {
            out.push(self.load_entry(id)?);
        }
        Ok(out)
    }

    /// Load all entries currently marked [`EvolutionStatus::Active`].
    pub fn active_entries(&self) -> Result<Vec<EvolutionEntry>, LedgerError> {
        Ok(self
            .list_entries()?
            .into_iter()
            .filter(|e| e.status == EvolutionStatus::Active)
            .collect())
    }

    /// Persist a newly verified Core evolution atomically and append it to `ledger.json`.
    pub fn record_evolution(&self, rec: NewEvolutionRecord) -> Result<EvolutionEntry, LedgerError> {
        for edit in &rec.edits {
            validate_editable_path(&edit.path)
                .map_err(|e| LedgerError::InvalidEdit(e.to_string()))?;
        }

        let mut ledger = self.load_ledger()?;
        let seq = ledger.next_seq.max(1);
        let id = format!("evo-{seq:04}");
        ledger.next_seq = seq.saturating_add(1);
        if ledger.base_kervex_version.is_empty() {
            ledger.base_kervex_version = rec.base_kervex_version.clone();
        }
        if ledger.base_source_fingerprint.is_empty() {
            ledger.base_source_fingerprint = rec.base_source_fingerprint.clone();
        }
        ledger.entry_ids.push(id.clone());

        let entry = EvolutionEntry {
            schema_version: LEDGER_SCHEMA_VERSION,
            id: id.clone(),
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
            rebased_history: Vec::new(),
        };

        std::fs::create_dir_all(self.root.join(ENTRIES_DIRNAME))?;
        let entry_path = self.entry_path(&id)?;
        atomic_write(&entry_path, serialize_entry_json(&entry).as_bytes())
            .map_err(|e| LedgerError::Io(e.to_string()))?;
        atomic_write(&self.ledger_path(), serialize_ledger_json(&ledger).as_bytes())
            .map_err(|e| LedgerError::Io(e.to_string()))?;

        Ok(entry)
    }

    /// Atomically overwrite an existing `EvolutionEntry` after validating its edits.
    pub fn update_entry(&self, entry: &EvolutionEntry) -> Result<(), LedgerError> {
        for edit in &entry.edits {
            validate_editable_path(&edit.path)
                .map_err(|e| LedgerError::InvalidEdit(format!("{}: {e}", entry.id)))?;
        }
        let path = self.entry_path(&entry.id)?;
        if !path.is_file() {
            return Err(LedgerError::NotFound(entry.id.clone()));
        }
        atomic_write(&path, serialize_entry_json(entry).as_bytes())
            .map_err(|e| LedgerError::Io(e.to_string()))?;
        Ok(())
    }

    /// Update an entry's [`EvolutionStatus`] atomically.
    pub fn set_status(&self, id: &str, status: EvolutionStatus) -> Result<EvolutionEntry, LedgerError> {
        let mut entry = self.load_entry(id)?;
        entry.status = status;
        self.update_entry(&entry)?;
        Ok(entry)
    }

    /// Update the root ledger's baseline upstream version and source fingerprint.
    pub fn update_base_metadata(&self, version: &str, fingerprint: &str) -> Result<(), LedgerError> {
        let mut ledger = self.load_ledger()?;
        ledger.base_kervex_version = version.to_string();
        ledger.base_source_fingerprint = fingerprint.to_string();
        std::fs::create_dir_all(&self.root)?;
        atomic_write(&self.ledger_path(), serialize_ledger_json(&ledger).as_bytes())
            .map_err(|e| LedgerError::Io(e.to_string()))?;
        Ok(())
    }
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
        let bytes = std::fs::read(&abs_path)?;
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

fn serialize_ledger_json(ledger: &EvolutionLedger) -> String {
    let mut map = BTreeMap::new();
    map.insert(
        "schema_version".to_string(),
        JsonValue::Number(ledger.schema_version.to_string()),
    );
    map.insert(
        "base_kervex_version".to_string(),
        JsonValue::String(ledger.base_kervex_version.clone()),
    );
    map.insert(
        "base_source_fingerprint".to_string(),
        JsonValue::String(ledger.base_source_fingerprint.clone()),
    );
    map.insert(
        "next_seq".to_string(),
        JsonValue::Number(ledger.next_seq.to_string()),
    );
    map.insert(
        "entry_ids".to_string(),
        JsonValue::Array(
            ledger
                .entry_ids
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    let mut out = JsonValue::Object(map).to_json_string();
    out.push('\n');
    out
}

fn parse_ledger_json(raw: &str) -> Result<EvolutionLedger, LedgerError> {
    let val = parse_json(raw).map_err(LedgerError::Parse)?;
    let schema_version = val
        .get("schema_version")
        .and_then(JsonValue::as_u64)
        .unwrap_or(LEDGER_SCHEMA_VERSION as u64) as u32;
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
    let next_seq = val
        .get("next_seq")
        .and_then(JsonValue::as_u64)
        .unwrap_or(1);
    let entry_ids = val
        .get("entry_ids")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    Ok(EvolutionLedger {
        schema_version,
        base_kervex_version,
        base_source_fingerprint,
        next_seq,
        entry_ids,
    })
}

fn serialize_entry_json(entry: &EvolutionEntry) -> String {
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

    let mut out = JsonValue::Object(map).to_json_string();
    out.push('\n');
    out
}

fn parse_entry_json(raw: &str) -> Result<EvolutionEntry, LedgerError> {
    let val = parse_json(raw).map_err(LedgerError::Parse)?;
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
