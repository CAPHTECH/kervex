//! Persistent Interactive Agent Loop Host (`kervex run`) for Kervex.
//!
//! Coordinates:
//! - Automatic discovery of Peripheral Slots under `slots/*/` via
//!   `crate::gate::parse_suite_metadata`.
//! - Safe-mode (`gen-0`) registration with optional fail-closed `--auto-load`
//!   verification through `VerificationGate`.
//! - Interactive REPL & single-instruction execution supporting direct operator
//!   slash commands (`/help`, `/slots`, `/use`, `/call`, `/rewrite`, `/journal`,
//!   `/quit`) and natural-language instruction routing through the active
//!   `AgentBackend`.
//! - Auto-healing dispatch can promote a dispatchable `gen-0` baseline before
//!   a natural-language call. After a runtime fault, it attempts repair and
//!   retries only after an actual rollback and successful regression capture.
//!   Both repairs use `SelfRewritingLoop` and the `mukoz` verification gate.

use crate::json::{extract_objects, parse_json, JsonValue};
use crate::agent::proc_util::decode_hex as decode_hex_bytes;
use crate::agent::{BackendKind, SynthesisRequest};
use crate::audit::{BundleImportRequest, BundleImportVerify};
use crate::core::{CoreError, TrustedCore};
use crate::evolve::{
    validate_editable_path, CoreEvolveConfig, CoreEvolver, DEFAULT_EVOLVE_TURN_TIMEOUT_MS,
};
use crate::gate::{
    GateReport, GateRequest, SuiteMetadata, VerificationGate,
};
use crate::journal::{hex_encode, sha256_hex, JournalEvent};
use crate::linked::{
    module_monitor_suite, parse_link_manifest, LinkedAssembly, LinkedError, DEFAULT_IMPORT_TABLE_ADDR,
};
use crate::overlay::{materialize_slot_cow, read_slot_identity, SlotIdentity, SlotOrigin};
use crate::regression::{capture_trap_regression, edit_suite_regression, RegressionError, TrapRegressionTarget};
use crate::rewrite::{
    format_iteration_trace, sanitize_untrusted_text, RewriteConfig, RewriteIterationRecord,
    RewriteOutcome, SelfRewritingLoop,
};
use crate::slot::{DispatchError, GenerationId};
use crate::twin::twin_state_env;
use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

/// Default maximum bytes for dispatch output buffers in the Agent Loop Host.
pub const DEFAULT_DISPATCH_OUT_CAP: usize = 4096;
/// Default per-dispatch watchdog timeout (ms).
pub const DEFAULT_DISPATCH_TIMEOUT_MS: u64 = 500;
/// Default per-turn timeout for natural-language planning and `/extend`
/// proposal synthesis (5 minutes; overrideable via `KERVEX_AGENT_TIMEOUT_MS`).
pub const DEFAULT_PLANNER_TIMEOUT_MS: u64 = 300_000;

/// Errors produced while initializing or operating [`AgentLoopHost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopHostError {
    Io(String),
    Core(CoreError),
    Catalog(String),
}

impl fmt::Display for LoopHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoopHostError::Io(msg) => write!(f, "loop host I/O error: {msg}"),
            LoopHostError::Core(err) => write!(f, "core error: {err}"),
            LoopHostError::Catalog(msg) => write!(f, "slot catalog error: {msg}"),
        }
    }
}

impl std::error::Error for LoopHostError {}

impl From<CoreError> for LoopHostError {
    fn from(err: CoreError) -> Self {
        LoopHostError::Core(err)
    }
}

impl From<std::io::Error> for LoopHostError {
    fn from(err: std::io::Error) -> Self {
        LoopHostError::Io(err.to_string())
    }
}

/// Per-slot runtime counters tracked by [`SlotCatalog`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SlotRuntimeStats {
    pub dispatches: u64,
    pub faults: u64,
    pub rewrites: u64,
    pub last_error: Option<String>,
}

/// Entry ABI convention for a `mukoz.link/1` assembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkedEntryAbi {
    /// Single `u64 -> u64` entry (`extern "C" fn(u64) -> u64`).
    ScalarU64,
    /// C-ABI `SlotEntryFn` with bounded `[regions.src]` / `[regions.dst]` buffers.
    SlotEntry,
}

/// Metadata and runtime statistics for a discovered Peripheral Slot.
#[derive(Debug, Clone)]
pub struct CatalogSlot {
    pub slot_id: String,
    pub origin: SlotOrigin,
    pub suite_path: PathBuf,
    pub contract_path: Option<PathBuf>,
    pub binding_path: Option<PathBuf>,
    pub default_artifact_path: Option<PathBuf>,
    pub link_path: Option<PathBuf>,
    pub entry_symbol: Option<String>,
    pub linked_abi: LinkedEntryAbi,
    pub link_modules: Vec<String>,
    pub import_table_addr: Option<u64>,
    pub imports_summary: Vec<String>,
    pub regression_var: String,
    pub contract_preview: String,
    pub metadata: SuiteMetadata,
    pub stats: SlotRuntimeStats,
}

/// Discovered catalog of Peripheral Slots matching the host PAL target.
#[derive(Debug, Clone, Default)]
pub struct SlotCatalog {
    slots: BTreeMap<String, CatalogSlot>,
}

impl SlotCatalog {
    /// Scan `<slots_dir>/*/` for host-compatible `suite.<isa>.toml` files using
    /// [`parse_suite_metadata`].
    pub fn discover(slots_dir: &Path, host_pal_id: &str) -> Result<Self, LoopHostError> {
        Self::discover_layered(Some(slots_dir), None, host_pal_id)
    }

    /// Discover slots from an optional read-only Seed directory overlaid by an
    /// optional writable User Layer directory (`user_slots_dir`).
    ///
    /// Slots in `user_slots_dir` shadow matching `slot_id`s from `seed_slots_dir`
    /// (`SlotOrigin::UserOverride`) or add new user-only slots (`SlotOrigin::User`).
    pub fn discover_layered(
        seed_slots_dir: Option<&Path>,
        user_slots_dir: Option<&Path>,
        host_pal_id: &str,
    ) -> Result<Self, LoopHostError> {
        if let Some(user) = user_slots_dir {
            crate::paths::validate_slot_layers(seed_slots_dir, user).map_err(LoopHostError::Catalog)?;
        }
        let mut slots = BTreeMap::new();
        if let Some(seed_dir) = seed_slots_dir {
            Self::scan_dir_into(seed_dir, host_pal_id, SlotOrigin::Seed, &mut slots)?;
        }
        if let Some(user_dir) = user_slots_dir {
            if seed_slots_dir != Some(user_dir) {
                let mut user_slots = BTreeMap::new();
                Self::scan_dir_into(user_dir, host_pal_id, SlotOrigin::User, &mut user_slots)?;
                for (slot_id, mut entry) in user_slots {
                    if slots.contains_key(&slot_id) {
                        entry.origin = SlotOrigin::UserOverride;
                    }
                    slots.insert(slot_id, entry);
                }
            }
        }
        Ok(Self { slots })
    }

    fn scan_dir_into(
        slots_dir: &Path,
        host_pal_id: &str,
        origin: SlotOrigin,
        slots: &mut BTreeMap<String, CatalogSlot>,
    ) -> Result<(), LoopHostError> {
        if !slots_dir.exists() {
            return Ok(());
        }
        if !slots_dir.is_dir() {
            return Err(LoopHostError::Catalog(format!(
                "slots path is not a directory: {}",
                slots_dir.display()
            )));
        }

        let mut dirs: Vec<PathBuf> = std::fs::read_dir(slots_dir)?
            .filter_map(|e| e.ok().map(|ent| ent.path()))
            .filter(|p| {
                p.is_dir()
                    && !p
                        .file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with('.'))
            })
            .collect();
        dirs.sort();

        for dir in dirs {
            if let Some(entry) = Self::read_slot_dir(&dir, host_pal_id, origin, &dir)? {
                slots.insert(entry.slot_id.clone(), entry);
            }
        }
        Ok(())
    }

    /// Read only this slot; identity_dir preserves its logical basename while it is staged.
    fn read_slot_dir(
        dir: &Path,
        host_pal_id: &str,
        origin: SlotOrigin,
        identity_dir: &Path,
    ) -> Result<Option<CatalogSlot>, LoopHostError> {
        let Some(SlotIdentity { suite_path, metadata, contract_text, slot_id }) =
            read_slot_identity(dir, host_pal_id, identity_dir).map_err(LoopHostError::Catalog)?
        else {
            return Ok(None);
        };
        let (regression_var, contract_preview) = match contract_text.as_deref() {
            Some(text) => (
                parse_first_input_var(text).unwrap_or_else(|| "src".to_string()),
                truncate_preview(text, 600),
            ),
            None => ("src".to_string(), String::new()),
        };

        let (link_modules, import_table_addr, imports_summary) = if let Some(ref lp) = metadata.link_path {
            if lp.is_file() {
                match parse_link_manifest(lp) {
                    Ok(manifest) => {
                        let mods: Vec<String> = manifest.modules.iter().map(|m| m.name.clone()).collect();
                        let import_addr = manifest.import_table_addr.or(Some(DEFAULT_IMPORT_TABLE_ADDR as u64));
                        let imps: Vec<String> = manifest.imports.iter().map(|(idx, sym)| format!("slot {idx} -> {sym}")).collect();
                        (mods, import_addr, imps)
                    }
                    Err(_) => (Vec::new(), None, Vec::new()),
                }
            } else {
                (Vec::new(), None, Vec::new())
            }
        } else {
            (Vec::new(), None, Vec::new())
        };

        let linked_abi = if metadata.link_path.is_some()
            && metadata
                .binding
                .as_deref()
                .is_some_and(binding_declares_regions)
        {
            LinkedEntryAbi::SlotEntry
        } else {
            LinkedEntryAbi::ScalarU64
        };

        let entry = CatalogSlot {
            slot_id,
            origin,
            suite_path,
            contract_path: metadata.contract.clone(),
            binding_path: metadata.binding.clone(),
            default_artifact_path: metadata.artifact_path.clone(),
            link_path: metadata.link_path.clone(),
            entry_symbol: metadata.entry_symbol.clone(),
            linked_abi,
            link_modules,
            import_table_addr,
            imports_summary,
            regression_var,
            contract_preview,
            metadata,
            stats: SlotRuntimeStats::default(),
        };
        Ok(Some(entry))
    }

    pub fn slots(&self) -> impl Iterator<Item = &CatalogSlot> {
        self.slots.values()
    }

    pub fn get(&self, slot_id: &str) -> Option<&CatalogSlot> {
        self.slots.get(slot_id)
    }

    pub fn get_mut(&mut self, slot_id: &str) -> Option<&mut CatalogSlot> {
        self.slots.get_mut(slot_id)
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Re-scan `slots_dir` for host-compatible slots, preserving runtime stats
    /// for existing slots and returning newly discovered slot IDs.
    pub fn reload(
        &mut self,
        slots_dir: &Path,
        host_pal_id: &str,
    ) -> Result<Vec<String>, LoopHostError> {
        self.reload_layered(Some(slots_dir), None, host_pal_id)
    }

    /// Re-scan Seed + User Layer slot directories, preserving runtime stats
    /// for existing slots and returning newly discovered slot IDs.
    pub fn reload_layered(
        &mut self,
        seed_slots_dir: Option<&Path>,
        user_slots_dir: Option<&Path>,
        host_pal_id: &str,
    ) -> Result<Vec<String>, LoopHostError> {
        let mut fresh = Self::discover_layered(seed_slots_dir, user_slots_dir, host_pal_id)?;
        let mut newly_discovered = Vec::new();
        for (slot_id, slot) in &mut fresh.slots {
            if let Some(prev) = self.slots.get(slot_id) {
                slot.stats = prev.stats.clone();
            } else {
                newly_discovered.push(slot_id.clone());
            }
        }
        self.slots = fresh.slots;
        Ok(newly_discovered)
    }
}

/// Structured planner action returned by an [`crate::agent::AgentBackend`] when
/// routing a free-form natural-language instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopAction {
    Dispatch {
        slot_id: String,
        input_bytes: Vec<u8>,
        auto_heal: bool,
    },
    Rewrite {
        slot_id: String,
        module_name: Option<String>,
        objective: String,
        verify_input: Option<Vec<u8>>,
    },
    Extend {
        slot_id: String,
        module_name: Option<String>,
        objective: String,
        verify_input: Option<Vec<u8>>,
    },
    EvolveCore {
        goal: String,
        focus_files: Vec<PathBuf>,
    },
    Status,
    Respond {
        message: String,
    },
}

/// Attempt to parse a structured [`LoopAction`] from `raw`, returning `Some`
/// **only** when a valid `KERVEX_ACTION` / JSON action object is recognized.
/// Non-action JSON objects (such as raw JSON-RPC protocol frames) return `None`.
pub fn try_parse_loop_action(raw: &str) -> Option<LoopAction> {
    for json_slice in extract_objects(raw, "KERVEX_ACTION:") {
        if let Some(action) = parse_json(json_slice, 64)
            .ok()
            .and_then(|val| interpret_action_value(&val))
        {
            return Some(action);
        }
    }
    None
}

/// Fail-closed parser extracting a structured [`LoopAction`] from agent output.
///
/// Accepts `KERVEX_ACTION: { ... }`, a fenced ```` ```json ... ``` ```` block, or a
/// raw JSON object. Malformed, unknown, or non-JSON text never panics or touches
/// executable memory—it safely degrades to [`LoopAction::Respond`].
pub fn parse_loop_action(raw: &str) -> LoopAction {
    try_parse_loop_action(raw).unwrap_or_else(|| {
        let safe_msg = sanitize_untrusted_text(raw.trim(), 1024);
        LoopAction::Respond {
            message: if safe_msg.is_empty() {
                "(no response from agent)".to_string()
            } else {
                safe_msg
            },
        }
    })
}

struct SlotTargetedAction {
    slot_id: String,
    module_name: Option<String>,
    objective: String,
    verify_input: Option<Vec<u8>>,
}

fn parse_slot_targeted_action(
    obj: &BTreeMap<String, JsonValue>,
    default_prefix: &str,
) -> Option<SlotTargetedAction> {
    let slot_id = obj
        .get("slot_id")
        .or_else(|| obj.get("slot"))
        .and_then(JsonValue::as_str)?
        .trim()
        .to_string();
    if slot_id.is_empty() {
        return None;
    }
    let objective = obj
        .get("objective")
        .or_else(|| obj.get("goal"))
        .or_else(|| obj.get("prompt"))
        .and_then(JsonValue::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{default_prefix} '{slot_id}'"));
    let module_name = obj
        .get("module")
        .or_else(|| obj.get("module_name"))
        .and_then(JsonValue::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let verify_input =
        if let Some(hex_s) = obj.get("verify_input_hex").and_then(JsonValue::as_str) {
            Some(decode_hex_bytes(hex_s)?)
        } else {
            obj.get("verify_input")
                .and_then(JsonValue::as_str)
                .map(|s| s.as_bytes().to_vec())
        };
    Some(SlotTargetedAction {
        slot_id,
        module_name,
        objective,
        verify_input,
    })
}

fn interpret_action_value(val: &JsonValue) -> Option<LoopAction> {
    let obj = val.as_object()?;
    let action_kind = obj
        .get("action")
        .and_then(JsonValue::as_str)?
        .trim()
        .to_ascii_lowercase();

    match action_kind.as_str() {
        "dispatch" | "call" => {
            let slot_id = obj
                .get("slot_id")
                .or_else(|| obj.get("slot"))
                .and_then(JsonValue::as_str)?
                .trim()
                .to_string();
            if slot_id.is_empty() {
                return None;
            }
            let input_bytes = if let Some(hex_s) = obj.get("input_hex").and_then(JsonValue::as_str)
            {
                decode_hex_bytes(hex_s)?
            } else if let Some(s) = obj.get("input").and_then(JsonValue::as_str) {
                s.as_bytes().to_vec()
            } else {
                Vec::new()
            };
            let auto_heal = obj
                .get("auto_heal")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            Some(LoopAction::Dispatch {
                slot_id,
                input_bytes,
                auto_heal,
            })
        }
        "rewrite" | "synthesize" => {
            let parsed = parse_slot_targeted_action(
                obj,
                "Synthesize verified raw machine code for slot",
            )?;
            Some(LoopAction::Rewrite {
                slot_id: parsed.slot_id,
                module_name: parsed.module_name,
                objective: parsed.objective,
                verify_input: parsed.verify_input,
            })
        }
        "extend" => {
            let parsed = parse_slot_targeted_action(
                obj,
                "Extend peripheral slot with append-only verified capabilities for",
            )?;
            Some(LoopAction::Extend {
                slot_id: parsed.slot_id,
                module_name: parsed.module_name,
                objective: parsed.objective,
                verify_input: parsed.verify_input,
            })
        }
        "evolve_core" | "evolve-core" | "evolve" => {
            let goal = obj
                .get("goal")
                .or_else(|| obj.get("objective"))
                .or_else(|| obj.get("prompt"))
                .and_then(JsonValue::as_str)?
                .trim()
                .to_string();
            if goal.is_empty() {
                return None;
            }
            let mut focus_files = Vec::new();
            if let Some(arr) = obj
                .get("focus_files")
                .or_else(|| obj.get("files"))
                .and_then(JsonValue::as_array)
            {
                for item in arr {
                    if let Some(raw_path) = item.as_str() {
                        if let Ok(valid) = validate_editable_path(raw_path) {
                            if !focus_files.contains(&valid) {
                                focus_files.push(valid);
                            }
                        }
                    }
                }
            }
            Some(LoopAction::EvolveCore { goal, focus_files })
        }
        "status" | "slots" => Some(LoopAction::Status),
        "respond" | "reply" | "message" => {
            let msg = obj
                .get("message")
                .or_else(|| obj.get("text"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            Some(LoopAction::Respond {
                message: sanitize_untrusted_text(msg, 1024),
            })
        }
        _ => None,
    }
}

/// Configuration for [`AgentLoopHost`].
#[derive(Debug, Clone)]
pub struct LoopHostConfig {
    /// Optional seed in layered mode; the single-root constructor is writable user-only until user_slots_dir is supplied.
    pub slots_dir: Option<PathBuf>,
    pub user_slots_dir: Option<PathBuf>,
    pub evolutions_dir: Option<PathBuf>,
    pub store_dir: PathBuf,
    pub work_dir: PathBuf,
    pub max_iterations: usize,
    pub enable_optimize: bool,
    pub optimize_budget: Option<usize>,
    pub dispatch_timeout_ms: u64,
    pub dispatch_out_cap: usize,
    pub auto_load: bool,
    pub auto_heal: bool,
    pub planner_timeout_ms: u64,
    pub evolve_turn_timeout_ms: u64,
    pub source_dir: Option<PathBuf>,
    pub twin_state_dir: Option<PathBuf>,
}

impl LoopHostConfig {
    pub fn new(
        slots_dir: impl Into<PathBuf>,
        store_dir: impl Into<PathBuf>,
        work_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            slots_dir: Some(slots_dir.into()),
            user_slots_dir: None,
            evolutions_dir: None,
            store_dir: store_dir.into(),
            work_dir: work_dir.into(),
            max_iterations: 5,
            enable_optimize: false,
            optimize_budget: Some(64),
            dispatch_timeout_ms: DEFAULT_DISPATCH_TIMEOUT_MS,
            dispatch_out_cap: DEFAULT_DISPATCH_OUT_CAP,
            auto_load: false,
            auto_heal: true,
            planner_timeout_ms: crate::agent::resolve_timeout_ms(
                "KERVEX_AGENT_TIMEOUT_MS",
                DEFAULT_PLANNER_TIMEOUT_MS,
            ),
            evolve_turn_timeout_ms: DEFAULT_EVOLVE_TURN_TIMEOUT_MS,
            source_dir: None,
            twin_state_dir: None,
        }
    }

    pub fn max_iterations(mut self, n: usize) -> Self {
        self.max_iterations = n.max(1);
        self
    }

    pub fn enable_optimize(mut self, enable: bool) -> Self {
        self.enable_optimize = enable;
        self
    }

    pub fn optimize_budget(mut self, budget: Option<usize>) -> Self {
        self.optimize_budget = budget;
        self
    }

    pub fn dispatch_timeout_ms(mut self, ms: u64) -> Self {
        self.dispatch_timeout_ms = ms;
        self
    }

    pub fn dispatch_out_cap(mut self, cap: usize) -> Self {
        self.dispatch_out_cap = cap.max(1);
        self
    }

    pub fn auto_load(mut self, enable: bool) -> Self {
        self.auto_load = enable;
        self
    }

    pub fn auto_heal(mut self, enable: bool) -> Self {
        self.auto_heal = enable;
        self
    }

    pub fn planner_timeout_ms(mut self, ms: u64) -> Self {
        self.planner_timeout_ms = ms;
        self
    }

    pub fn evolve_turn_timeout_ms(mut self, ms: u64) -> Self {
        self.evolve_turn_timeout_ms = ms;
        self
    }

    pub fn source_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.source_dir = Some(dir.into());
        self
    }

    pub fn twin_state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.twin_state_dir = Some(dir.into());
        self
    }

    pub fn user_slots_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.user_slots_dir = Some(dir.into());
        self
    }

    pub fn with_seed_slots(mut self, dir: Option<PathBuf>) -> Self {
        self.slots_dir = dir;
        self
    }

    fn seed_dir(&self) -> Option<&Path> {
        self.user_slots_dir.as_ref().and(self.slots_dir.as_deref())
    }

    fn writable_dir(&self) -> Option<&Path> {
        self.user_slots_dir.as_deref().or(self.slots_dir.as_deref())
    }

    pub fn evolutions_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.evolutions_dir = Some(dir.into());
        self
    }
}

/// Structured report returned by [`AgentLoopHost::handle_line`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopTurnReport {
    pub output: String,
    pub exit_requested: bool,
    pub handoff_requested: bool,
    pub ok: bool,
    pub action_taken: String,
    pub dispatch_output: Option<Vec<u8>>,
    pub dispatch_status: Option<i64>,
    pub promoted_generation: Option<u64>,
}

impl LoopTurnReport {
    fn ok(action: impl Into<String>, output: impl Into<String>) -> Self {
        Self {
            output: output.into(),
            exit_requested: false,
            handoff_requested: false,
            ok: true,
            action_taken: action.into(),
            dispatch_output: None,
            dispatch_status: None,
            promoted_generation: None,
        }
    }

    fn err(action: impl Into<String>, output: impl Into<String>) -> Self {
        Self {
            output: output.into(),
            exit_requested: false,
            handoff_requested: false,
            ok: false,
            action_taken: action.into(),
            dispatch_output: None,
            dispatch_status: None,
            promoted_generation: None,
        }
    }
}

/// Persistent Interactive Agent Loop Host managing discovered slots, operator
/// slash commands, natural-language instruction routing, and auto-healing
/// verified self-rewrites.
pub struct AgentLoopHost {
    core: TrustedCore,
    gate: VerificationGate,
    catalog: SlotCatalog,
    config: LoopHostConfig,
    /// Admitted linked sets; at most one is mapped ([`Self::mapped_linked`]).
    linked_assemblies: BTreeMap<String, LinkedAssembly>,
    planner_session_id: Option<String>,
    turn_counter: u64,
    last_panic: Option<String>,
}

impl AgentLoopHost {
    /// Initialize an [`AgentLoopHost`], discovering slots under `config.slots_dir`
    /// and registering them in `core` at safe-mode `gen-0` (optionally verifying
    /// and promoting existing default binaries and `mukoz.link/1` assemblies when
    /// `config.auto_load == true`).
    pub fn new(
        core: TrustedCore,
        gate: VerificationGate,
        config: LoopHostConfig,
    ) -> Result<Self, LoopHostError> {
        for target in [&config.work_dir, &config.store_dir] {
            crate::paths::validate_outside_twin(target).map_err(LoopHostError::Catalog)?;
        }
        let catalog = SlotCatalog::discover_layered(
            config.seed_dir(),
            config.writable_dir(),
            core.target().pal_id,
        )?;

        let slot_ids: Vec<String> = catalog.slots().map(|s| s.slot_id.clone()).collect();
        for slot_id in &slot_ids {
            // Register if not already present in core.
            if core.slot_status(slot_id).is_err() {
                core.register_slot(slot_id)?;
            }
        }

        let auto_load = config.auto_load;
        let mut host = Self {
            core,
            gate,
            catalog,
            config,
            linked_assemblies: BTreeMap::new(),
            planner_session_id: None,
            turn_counter: 0,
            last_panic: None,
        };

        if auto_load {
            for slot_id in &slot_ids {
                if let Err(err) = host.verify_and_activate_slot(slot_id) {
                    if let Some(slot) = host.catalog.get_mut(slot_id) {
                        slot.stats.last_error = Some(format!("auto-load denied: {err}"));
                    }
                }
            }
        }

        Ok(host)
    }

    /// Fail-closed verification & activation for either a `SlotEntryFn` slot or a
    /// `mukoz.link/1` multi-module assembly using its declared suite & artifact.
    pub fn verify_and_activate_slot(&mut self, slot_id: &str) -> Result<(), String> {
        let slot_info = self
            .catalog
            .get(slot_id)
            .ok_or_else(|| format!("slot '{slot_id}' not found"))?
            .clone();

        if slot_info.link_path.is_some() {
            return self.ensure_linked_assembly(&slot_info).map(drop);
        }

        if let Some(ref art) = slot_info.default_artifact_path {
            if art.is_file() {
                let req = GateRequest::new(&slot_info.suite_path, &self.config.store_dir)
                    .artifact(art);
                self.core
                    .verify_and_promote_slot(slot_id, &self.gate, &req)
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    /// Compute terminal display width (0, 1, or 2) via the verified `tty.char_width`
    /// `mukoz.link/1` assembly when loaded, falling back safely to [`char_display_width`].
    pub fn resolve_char_display_width(&mut self, ch: char) -> usize {
        let timeout_ms = self.config.dispatch_timeout_ms;
        if let Ok(assembly) = self.mapped_linked("tty.char_width") {
            match unsafe { assembly.call_u64_1("main.width", ch as u64, timeout_ms) } {
                Ok(w) if w <= 2 => {
                    if let Some(s) = self.catalog.get_mut("tty.char_width") {
                        s.stats.dispatches += 1;
                    }
                    return w as usize;
                }
                Ok(w) => {
                    if let Some(s) = self.catalog.get_mut("tty.char_width") {
                        s.stats.faults += 1;
                        s.stats.last_error =
                            Some(format!("invalid tty.char_width result {w} (expected 0..=2)"));
                    }
                }
                Err(err) => {
                    if let Some(s) = self.catalog.get_mut("tty.char_width") {
                        s.stats.faults += 1;
                        s.stats.last_error = Some(err.to_string());
                    }
                }
            }
        }
        char_display_width(ch)
    }

    /// Compute the next REPL line-editing state via the verified `tty.line_editor`
    /// `mukoz.link/1` assembly when loaded, falling back safely to
    /// [`rust_line_editor_step`] if unloaded or on fault/malformed output.
    pub fn resolve_line_editor_step(
        &mut self,
        chars: &[char],
        cursor: usize,
        op: u8,
        arg: u32,
    ) -> (Vec<char>, usize) {
        let timeout_ms = self.config.dispatch_timeout_ms;
        let clamped_cursor = cursor.min(chars.len());
        if chars.len() <= EDITOR_MAX_LINE_CHARS {
            if let Ok(assembly) = self.mapped_linked("tty.line_editor") {
                let in_buf = encode_line_editor_input(chars, clamped_cursor, op, arg);
                // One char of headroom. With at most EDITOR_MAX_LINE_CHARS chars src stays
                // within the 4104 bytes the check exercised; call_slot_entry caps dst at the
                // same bound, so an insert into a full line returns -1 and the Rust step runs.
                let mut out_buf = vec![0u8; 8 + (chars.len() + 1) * 4];
                let res = unsafe {
                    assembly.call_slot_entry(
                        "main.step",
                        &in_buf,
                        &mut out_buf,
                        timeout_ms,
                    )
                };
                match res {
                    Ok(ret) if ret >= 8 && (ret as usize) <= out_buf.len() => {
                        if let Some((next_chars, next_cursor, _action)) =
                            decode_line_editor_output(&out_buf[..ret as usize])
                        {
                            if let Some(s) = self.catalog.get_mut("tty.line_editor") {
                                s.stats.dispatches += 1;
                            }
                            return (next_chars, next_cursor);
                        }
                        if let Some(s) = self.catalog.get_mut("tty.line_editor") {
                            s.stats.faults += 1;
                            s.stats.last_error = Some(format!(
                                "invalid tty.line_editor output frame (ret={ret})"
                            ));
                        }
                    }
                    Ok(ret) => {
                        if let Some(s) = self.catalog.get_mut("tty.line_editor") {
                            s.stats.faults += 1;
                            s.stats.last_error = Some(format!(
                                "tty.line_editor returned out-of-range status {ret}"
                            ));
                        }
                    }
                    Err(err) => {
                        if let Some(s) = self.catalog.get_mut("tty.line_editor") {
                            s.stats.faults += 1;
                            s.stats.last_error = Some(err.to_string());
                        }
                    }
                }
            }
        }
        rust_line_editor_step(chars, clamped_cursor, op, arg)
    }

    /// Sanitize untrusted text through the promoted `core.sanitize_bytes` `W^X` slot
    /// when active, falling back seamlessly to [`sanitize_untrusted_text`] if unpromoted
    /// or on any runtime trap/validation error.
    pub fn sanitize_untrusted_via_slot(&mut self, input: &str, max_chars: usize) -> String {
        let pre = strip_ansi_csi_and_cr(input);
        let result = self.sanitize_via_slot(pre.as_bytes());
        if let (Some(result), Some(s)) = (&result, self.catalog.get_mut("core.sanitize_bytes")) {
            match result {
                Ok(_) => s.stats.dispatches += 1,
                Err(err) => {
                    s.stats.faults += 1;
                    s.stats.last_error = Some(err.clone());
                }
            }
        }
        match result {
            Some(Ok(clean)) => truncate_chars_with_suffix(&clean, max_chars),
            _ => sanitize_untrusted_text(input, max_chars),
        }
    }

    /// Run `pre` through the promoted slot in chunks no longer than the inputs the
    /// active generation was verified for; `None` when there is no such (nonzero) bound.
    fn sanitize_via_slot(&mut self, pre: &[u8]) -> Option<Result<String, String>> {
        const SLOT: &str = "core.sanitize_bytes";
        let chunk_len = self.core.verified_input_bound(SLOT).filter(|&n| n > 0)?;
        if pre.len() > self.config.dispatch_out_cap {
            return None;
        }
        let mut clean = Vec::with_capacity(pre.len());
        let mut out_buf = vec![0u8; chunk_len];
        for chunk in pre.chunks(chunk_len) {
            // Safety: only active generations promoted for `core.sanitize_bytes` are
            // dispatched here, within its verified bounds and under `pal_trap`.
            let disp = unsafe {
                self.core.dispatch_with_hostcalls(SLOT, chunk, &mut out_buf, self.config.dispatch_timeout_ms)
            };
            match disp {
                Ok((ret, _)) if usize::try_from(ret).ok() == Some(chunk.len()) => {
                    clean.extend_from_slice(&out_buf[..chunk.len()]);
                }
                Ok((ret, _)) => {
                    return Some(Err(format!(
                        "sanitize_bytes length mismatch: ret={ret}, expected={}",
                        chunk.len()
                    )))
                }
                Err(err) => return Some(Err(err.to_string())),
            }
        }
        Some(String::from_utf8(clean).map_err(|e| format!("sanitize_bytes output is not UTF-8: {e}")))
    }

    /// Live-replace one module of a `mukoz.link/1` slot without disturbing its siblings
    /// (an unloaded slot loads its on-disk siblings with the new module). `report` must
    /// have accepted exactly the resulting module set for this host, against the
    /// contract and binding the loaded set was admitted under
    /// ([`LinkedAssembly::hot_swap_module`]); any failure unloads the slot, so its next
    /// use re-verifies the on-disk set.
    pub fn hot_swap_linked_module(
        &mut self,
        slot_id: &str,
        module_name: &str,
        new_bytes: &[u8],
        report: &GateReport,
    ) -> Result<(), String> {
        let swapped = if self.linked_assemblies.contains_key(slot_id) {
            self.mapped_linked(slot_id).and_then(|assembly| {
                assembly.hot_swap_module(module_name, new_bytes, report).map(drop).map_err(|e| e.to_string())
            })
        } else {
            let overrides = BTreeMap::from([(module_name.to_string(), new_bytes.to_vec())]);
            self.load_linked_assembly(slot_id, &overrides, report)
        };
        if swapped.is_err() {
            self.linked_assemblies.remove(slot_id);
        }
        swapped
    }

    pub fn core(&self) -> &TrustedCore {
        &self.core
    }

    pub fn core_mut(&mut self) -> &mut TrustedCore {
        &mut self.core
    }

    pub fn gate(&self) -> &VerificationGate {
        &self.gate
    }

    pub fn catalog(&self) -> &SlotCatalog {
        &self.catalog
    }

    pub fn config(&self) -> &LoopHostConfig {
        &self.config
    }

    /// Return the most recently recovered Core turn panic message, if any.
    pub fn last_panic(&self) -> Option<&str> {
        self.last_panic.as_deref()
    }

    /// Execute a single turn closure inside `catch_unwind`, keeping the REPL
    /// session alive on unexpected Rust panics and recording the panic message
    /// in [`Self::last_panic`] so the user can immediately ask Kervex to fix it.
    pub fn run_guarded_turn<F>(&mut self, f: F) -> LoopTurnReport
    where
        F: FnOnce(&mut Self) -> LoopTurnReport,
    {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(self))) {
            Ok(report) => report,
            Err(payload) => {
                let msg = extract_panic_message(payload.as_ref());
                self.last_panic = Some(msg.clone());
                LoopTurnReport::err(
                    "recovered_panic",
                    format!(
                        "[RECOVERED PANIC] {msg}\n\
                         Session kept alive. Describe the fix or run /evolve-core to repair this bug."
                    ),
                )
            }
        }
    }

    /// Guarded wrapper around [`Self::handle_line`] that catches unexpected turn
    /// panics via [`Self::run_guarded_turn`] instead of terminating the REPL.
    pub fn handle_line_guarded(&mut self, line: &str) -> LoopTurnReport {
        self.run_guarded_turn(|host| host.handle_line(line))
    }

    /// Process a single operator command (`/...`) or natural-language instruction.
    pub fn handle_line(&mut self, line: &str) -> LoopTurnReport {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return LoopTurnReport::ok("noop", "");
        }
        self.turn_counter = self.turn_counter.saturating_add(1);

        if trimmed.starts_with('/') {
            self.handle_slash_command(trimmed)
        } else {
            self.handle_natural_language(trimmed)
        }
    }

    /// Run an interactive REPL reading lines from `reader` and writing output to `writer`.
    pub fn run_repl<R: BufRead, W: Write>(
        &mut self,
        reader: R,
        writer: W,
    ) -> std::io::Result<()> {
        let _ = self.run_repl_with_handoff(reader, writer)?;
        Ok(())
    }

    /// Run an interactive REPL, returning `Ok(true)` if `/evolve-core` staged a
    /// new Twin Core binary and requested a supervisor handoff (`exit 75`).
    pub fn run_repl_with_handoff<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        writer: W,
    ) -> std::io::Result<bool> {
        self.run_repl_input(writer, |_, writer, _| read_pipe_line(&mut reader, writer))
    }

    fn run_repl_input<W: Write>(
        &mut self,
        mut writer: W,
        mut read_line: impl FnMut(&mut Self, &mut W, &str) -> std::io::Result<Option<String>>,
    ) -> std::io::Result<bool> {
        writeln!(
            writer,
            "Kervex Agent Loop Host v{} (target={}, agent={}, slots={})",
            env!("CARGO_PKG_VERSION"),
            self.core.target().pal_id,
            self.core.agent().kind(),
            self.catalog.len()
        )?;
        writeln!(
            writer,
            "Type /help for operator commands, /quit to exit, or enter a natural-language instruction."
        )?;

        loop {
            let kind = self.core.agent().kind();
            let backend = match &kind {
                BackendKind::CodexAppServer => "codex",
                BackendKind::ClaudeCode => "claude",
                BackendKind::Agy | BackendKind::Custom(_) => kind.as_str(),
            };
            let prompt = format!("kervex({backend})> ");
            write!(writer, "{prompt}")?;
            writer.flush()?;
            let line = match read_line(self, &mut writer, &prompt) {
                Ok(Some(line)) => line,
                Ok(None) => return Ok(false),
                Err(err) if is_recoverable_read_error(&err) => {
                    writeln!(writer, "[RECOVERED INPUT ERROR] {err} — continuing session.")?;
                    writer.flush()?;
                    continue;
                }
                Err(err) => return Err(err),
            };
            let report = self.handle_line_guarded(&line);
            if !report.output.is_empty() {
                writeln!(writer, "{}", report.output)?;
            }
            writer.flush()?;
            if report.handoff_requested {
                return Ok(true);
            }
            if report.exit_requested {
                return Ok(false);
            }
        }
    }

    /// Run an interactive REPL attached to process stdio.
    ///
    /// When stdin is a real interactive TTY (`pal::tty::is_stdin_tty()`), enters
    /// non-canonical raw mode (`RawModeGuard::enter_raw_mode()`) during each line
    /// read and uses [`read_tty_line_with_editor`] backed by
    /// [`Self::resolve_char_display_width`] (native `tty.char_width` when loaded,
    /// Rust fallback otherwise) so a single Backspace cleanly deletes one complete
    /// UTF-8 / 2-column CJK character in both memory and terminal display.
    ///
    /// When stdin is piped or redirected, falls back cleanly to
    /// [`Self::run_repl_with_handoff`].
    pub fn run_repl_stdio_with_handoff(&mut self) -> std::io::Result<bool> {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();

        if !crate::pal::tty::is_stdin_tty() {
            return self.run_repl_with_handoff(stdin.lock(), stdout.lock());
        }

        let mut reader = stdin.lock();
        self.run_repl_input(stdout.lock(), |host, writer, prompt| {
            match crate::pal::tty::RawModeGuard::enter_raw_mode() {
                Ok(Some(_raw_guard)) => {
                    // Unknown width: lay the line out as one unbounded row.
                    let term_cols = crate::pal::tty::terminal_columns().unwrap_or(usize::MAX);
                    let prompt_chars: Vec<_> = prompt.chars().collect();
                    let prompt_end = cursor_cell(
                        &prompt_chars,
                        prompt_chars.len(),
                        TtyLayout { prompt_cols: 0, term_cols },
                        &mut WidthAdapter(char_display_width),
                    );
                    // Start editing on the row where the prompt ends.
                    settle_line_end(writer, prompt_end)?;
                    writer.flush()?;
                    let layout = TtyLayout { prompt_cols: prompt_end.1, term_cols };
                    read_tty_line_with_editor(&mut reader, writer, host, layout)
                }
                Ok(None) | Err(_) => read_pipe_line(&mut reader, writer),
            }
        })
    }

    fn handle_slash_command(&mut self, line: &str) -> LoopTurnReport {
        let mut parts = line.splitn(2, char::is_whitespace);
        let cmd = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("").trim();

        match cmd {
            "/help" => LoopTurnReport::ok(
                "help",
                "Commands:\n\
                 \x20 /help                            Show this help message\n\
                 \x20 /slots                           List discovered peripheral slots, active generations, and stats\n\
                 \x20 /use <codex|claude|agy>          Switch the active synthesis agent backend\n\
                 \x20 /call <slot_id> <text|hex:...>   Dispatch a slot (native linked u64 or W^X SlotEntryFn)\n\
                 \x20 /rewrite <slot> [--module <m>] <goal> Run verified raw-binary self-rewrite (hot-swaps module on linked slots)\n\
                 \x20 /extend <slot> [--module <m>] <goal>  Append contract/tests & synthesize new slot feature (CoW + hot-swap)\n\
                 \x20 /import-bundle <dir> [name]      Verify & import a slot audit bundle into slots/ and register it\n\
                 \x20 /evolve-core <goal>              Propose, test, build, and stage a Twin Core upgrade (bypasses NL router)\n\
                 \x20 /journal [n]                     Show the last n audit journal entries (default 10)\n\
                 \x20 /quit                            Exit the REPL\n\
                 Any other input is routed as a natural-language instruction to the active agent.",
            ),
            "/slots" => LoopTurnReport::ok("slots", self.format_slots_status()),
            "/use" => {
                if rest.is_empty() {
                    return LoopTurnReport::err("use", "Usage: /use <codex|claude|agy>");
                }
                match self.core.select_agent_by_name(rest) {
                    Ok(()) => {
                        self.planner_session_id = None;
                        LoopTurnReport::ok(
                            "use",
                            format!(
                                "Active agent backend switched to '{}' ({})",
                                self.core.agent().name(),
                                self.core.agent().kind()
                            ),
                        )
                    }
                    Err(err) => LoopTurnReport::err("use", format!("Failed to switch backend: {err}")),
                }
            }
            "/call" => {
                let mut args = rest.splitn(2, char::is_whitespace);
                let slot_id = args.next().unwrap_or("").trim();
                let payload_arg = args.next().unwrap_or("").trim();
                if slot_id.is_empty() {
                    return LoopTurnReport::err(
                        "call",
                        "Usage: /call <slot_id> <text|hex:...>",
                    );
                }
                let input_bytes = match parse_call_input(payload_arg) {
                    Ok(b) => b,
                    Err(msg) => return LoopTurnReport::err("call", msg),
                };
                self.execute_dispatch(slot_id, &input_bytes, false, None)
            }
            "/rewrite" => {
                let Some((slot_id, module_name, objective)) = parse_slot_module_goal(rest) else {
                    return LoopTurnReport::err(
                        "rewrite",
                        "Usage: /rewrite <slot_id> [--module <name>] <objective>",
                    );
                };
                self.execute_rewrite(slot_id, module_name, objective, None)
            }
            "/extend" => {
                let Some((slot_id, module_name, goal)) = parse_slot_module_goal(rest) else {
                    return LoopTurnReport::err(
                        "extend",
                        "Usage: /extend <slot_id> [--module <name>] <goal>",
                    );
                };
                self.execute_extend(slot_id, module_name, goal, None)
            }
            "/import-bundle" => self.execute_import_bundle(rest),
            "/evolve-core" => {
                if rest.is_empty() {
                    return LoopTurnReport::err("evolve_core", "Usage: /evolve-core <goal>");
                }
                self.execute_evolve_core(rest)
            }
            "/journal" => {
                let limit = if rest.is_empty() {
                    10usize
                } else {
                    match rest.parse::<usize>() {
                        Ok(n) if n > 0 => n,
                        _ => {
                            return LoopTurnReport::err(
                                "journal",
                                "Usage: /journal [positive-count]",
                            );
                        }
                    }
                };
                LoopTurnReport::ok("journal", self.format_journal(limit))
            }
            "/quit" | "/exit" => {
                let mut rep = LoopTurnReport::ok("quit", "Goodbye.");
                rep.exit_requested = true;
                rep
            }
            other => LoopTurnReport::err(
                "unknown_command",
                format!("Unknown command '{other}'. Type /help for available commands."),
            ),
        }
    }

    fn handle_natural_language(&mut self, instruction: &str) -> LoopTurnReport {
        let prompt = self.build_router_prompt(instruction);
        let mut req = SynthesisRequest::new(
            "loop.planner",
            self.core.target().mukoz_routine_target,
            prompt,
        );
        req.session_id = self.planner_session_id.clone();
        req.timeout_ms = self.config.planner_timeout_ms;
        match self.agent_scratch_dir("planner") {
            Ok(dir) => req.working_dir = Some(dir),
            Err(err) => return LoopTurnReport::err("planner_error", err),
        }

        let resp = match self.core.agent().synthesize(&req) {
            Ok(r) => r,
            Err(err) => {
                let err_msg = format!("Agent backend error: {err}");
                let trace = write_failure_trace(
                    &self.config.work_dir,
                    "loop.planner",
                    "loop.planner",
                    self.core.agent().name(),
                    &err_msg,
                    "",
                    "",
                    &[],
                );
                return LoopTurnReport::err(
                    "planner_error",
                    format_denied_with_trace(err_msg, "", trace.as_deref()),
                );
            }
        };

        if let Some(sid) = resp.session_id {
            self.planner_session_id = Some(sid);
        }

        let action = match try_parse_loop_action(&resp.proposed_summary)
            .or_else(|| try_parse_loop_action(&resp.raw_output))
        {
            Some(act) => act,
            None => {
                let fallback = if !resp.proposed_summary.trim().is_empty() {
                    &resp.proposed_summary
                } else {
                    &resp.raw_output
                };
                let safe_msg = self.sanitize_untrusted_via_slot(fallback.trim(), 1024);
                LoopAction::Respond {
                    message: if safe_msg.is_empty() {
                        "(no response from agent)".to_string()
                    } else {
                        safe_msg
                    },
                }
            }
        };

        match action {
            LoopAction::Dispatch {
                slot_id,
                input_bytes,
                auto_heal,
            } => self.execute_dispatch(
                &slot_id,
                &input_bytes,
                auto_heal && self.config.auto_heal,
                Some(instruction),
            ),
            LoopAction::Rewrite {
                slot_id,
                module_name,
                objective,
                verify_input,
            } => self.execute_rewrite(
                &slot_id,
                module_name.as_deref(),
                &objective,
                verify_input.as_deref(),
            ),
            LoopAction::Extend {
                slot_id,
                module_name,
                objective,
                verify_input,
            } => self.execute_extend(
                &slot_id,
                module_name.as_deref(),
                &objective,
                verify_input.as_deref(),
            ),
            LoopAction::EvolveCore { .. } => LoopTurnReport::ok(
                "respond",
                "Core evolution requires an explicit operator command. Run /evolve-core <goal> explicitly.",
            ),
            LoopAction::Status => LoopTurnReport::ok("status", self.format_slots_status()),
            LoopAction::Respond { message } => LoopTurnReport::ok("respond", message),
        }
    }

    fn execute_dispatch(
        &mut self,
        slot_id: &str,
        input_bytes: &[u8],
        allow_auto_heal: bool,
        original_instruction: Option<&str>,
    ) -> LoopTurnReport {
        let Some(slot_info) = self.catalog.get(slot_id).cloned() else {
            return LoopTurnReport::err(
                "call",
                format!(
                    "Unknown slot '{slot_id}'. Run /slots to list available slots."
                ),
            );
        };

        if slot_info.link_path.is_some() {
            return self.execute_linked_dispatch(&slot_info, input_bytes);
        }

        let status = match self.core.slot_status(slot_id) {
            Ok(s) => s,
            Err(err) => {
                return LoopTurnReport::err("call", format!("Slot status error: {err}"));
            }
        };
        if !status.dispatchable {
            return LoopTurnReport::err("call", format!("Slot '{slot_id}' is disabled (no eligible generation)."));
        }

        // Auto-heal when a natural-language Dispatch targets an unpromoted safe-mode gen-0 slot.
        let mut promoted_gen: Option<u64> = None;
        let mut heal_note = String::new();
        if status.active_generation == GenerationId::BASELINE && allow_auto_heal {
            let objective = match original_instruction {
                Some(instr) => format!(
                    "Slot '{slot_id}' is currently at safe-mode baseline gen-0. \
                     Synthesize verified raw machine code satisfying its contract to fulfill: {instr}"
                ),
                None => format!(
                    "Slot '{slot_id}' is at safe-mode baseline gen-0. \
                     Synthesize verified raw machine code satisfying its contract."
                ),
            };
            match self.run_rewrite_for_slot(slot_id, &objective) {
                Ok((gen_id, iters)) => {
                    promoted_gen = Some(gen_id);
                    heal_note = format!(
                        "[auto-heal] Promoted '{slot_id}' to gen-{gen_id} after {iters} iteration(s).\n"
                    );
                }
                Err(msg) => {
                    let current = match self.core.slot_status(slot_id) {
                        Ok(status) if status.dispatchable => {
                            format!("current active generation: {}", status.active_generation)
                        }
                        Ok(_) => "slot is disabled (no eligible generation)".to_string(),
                        Err(err) => format!("current slot status unavailable: {err}"),
                    };
                    return LoopTurnReport::err(
                        "auto_heal_failed",
                        format!("[auto-heal] Promotion reported an error for '{slot_id}' ({current}): {msg}"),
                    );
                }
            }
        }

        // Dispatch under pal_trap + hostcalls + monotonic regression capture
        // (Copy-on-Write materializing Seed slots into user_slots_dir before writing).
        let mut out_buf = vec![0u8; self.config.dispatch_out_cap];
        // In-process REPL execution trusts admitted code to meet the native contract.
        let dispatch_res = unsafe {
            self.core.dispatch_with_hostcalls(
                slot_id,
                input_bytes,
                &mut out_buf,
                self.config.dispatch_timeout_ms,
            )
        };

        match dispatch_res {
            Ok((ret, hc)) => {
                if let Some(s) = self.catalog.get_mut(slot_id) {
                    s.stats.dispatches += 1;
                    s.stats.last_error = None;
                }
                let out_slice = if ret > 0 {
                    let n = (ret as usize).min(out_buf.len());
                    out_buf[..n].to_vec()
                } else {
                    Vec::new()
                };
                let text = format_dispatch_result(slot_id, ret, &out_slice, &hc, &heal_note);
                let action_name = if promoted_gen.is_some() {
                    "auto_heal_dispatch"
                } else {
                    "call"
                };
                let mut report = LoopTurnReport::ok(action_name, text);
                report.dispatch_status = Some(ret);
                report.dispatch_output = Some(out_slice);
                report.promoted_generation = promoted_gen;
                report
            }
            Err(CoreError::Dispatch(trap_err)) if trap_err.is_runtime_fault() => {
                let (mut fault, captured) = self.record_runtime_fault(slot_id, input_bytes, &trap_err);

                if captured && allow_auto_heal && promoted_gen.is_none()
                    && matches!(trap_err, DispatchError::TrappedAndRolledBack { .. })
                {
                    let objective = format!(
                        "Slot '{slot_id}' trapped at runtime ({trap_err}). \
                         The triggering input is recorded in the slot suite. \
                         Synthesize fixed raw machine code satisfying that suite."
                    );
                    if let Ok((gen_id, iters)) = self.run_rewrite_for_slot(slot_id, &objective) {
                        let mut retry_out = vec![0u8; self.config.dispatch_out_cap];
                        let retry = unsafe { self.core.dispatch_with_hostcalls(
                            slot_id,
                            input_bytes,
                            &mut retry_out,
                            self.config.dispatch_timeout_ms,
                        ) };
                        match retry {
                            Ok((ret, hc)) => {
                                if let Some(s) = self.catalog.get_mut(slot_id) {
                                    s.stats.dispatches += 1;
                                    s.stats.last_error = None;
                                }
                                let out_slice = if ret > 0 {
                                    retry_out[..(ret as usize).min(retry_out.len())].to_vec()
                                } else {
                                    Vec::new()
                                };
                                let prefix = format!(
                                    "[auto-heal] Caught runtime fault ({trap_err}), promoted gen-{gen_id} after {iters} iteration(s), and retried.\n"
                                );
                                let mut rep = LoopTurnReport::ok(
                                    "auto_heal_dispatch",
                                    format_dispatch_result(slot_id, ret, &out_slice, &hc, &prefix),
                                );
                                rep.dispatch_status = Some(ret);
                                rep.dispatch_output = Some(out_slice);
                                rep.promoted_generation = Some(gen_id);
                                return rep;
                            }
                            Err(CoreError::Dispatch(err)) if err.is_runtime_fault() => {
                                let (retry_fault, _) = self.record_runtime_fault(slot_id, input_bytes, &err);
                                fault.push_str(&format!("\n[auto-heal] Retry: {retry_fault}"));
                            }
                            Err(err) => {
                                fault.push_str(&format!("\n[auto-heal] Retry dispatch failed: {err}"));
                            }
                        }
                    }
                }

                LoopTurnReport::err("call_trapped", format!("{heal_note}{fault}"))
            }
            Err(err) => {
                if let Some(s) = self.catalog.get_mut(slot_id) {
                    s.stats.last_error = Some(err.to_string());
                }
                LoopTurnReport::err("call", format!("{heal_note}Dispatch failed: {err}"))
            }
        }
    }

    fn record_runtime_fault(&mut self, slot_id: &str, input: &[u8], err: &DispatchError) -> (String, bool) {
        let trap_label = if matches!(err, DispatchError::TrappedAndRolledBack { .. }) {
            "TRAPPED & ROLLED BACK"
        } else {
            "TRAPPED"
        };
        let capture = self.capture_slot_fault(slot_id, input, err);
        let note = match &capture {
            Ok(result) if !result.appended => format!("regression input already present in {}", result.suite_path.display()),
            Ok(result) => format!("regression input recorded in {}", result.suite_path.display()),
            Err(err) => format!("failed to capture regression: {err}"),
        };
        (format!("[{trap_label}] {err} ({note})"), capture.is_ok())
    }

    fn capture_slot_fault(
        &mut self, slot_id: &str, input: &[u8], err: &DispatchError,
    ) -> Result<crate::regression::RegressionAppendOutcome, RegressionError> {
        let slot = self.catalog.get_mut(slot_id)
            .ok_or_else(|| RegressionError::Io(format!("slot '{slot_id}' not found")))?;
        slot.stats.dispatches += 1;
        slot.stats.faults += 1;
        slot.stats.last_error = Some(err.to_string());
        capture_trap_regression(input, |value| {
            // Another process may have published a same-ID user slot under
            // any directory name since this host last discovered the layers.
            self.reload_slots().map_err(|err| {
                RegressionError::Io(format!("failed to refresh slot catalog: {err}"))
            })?;
            let slot = self.catalog.get(slot_id).cloned().ok_or_else(|| {
                RegressionError::Io(format!("slot '{slot_id}' vanished after catalog reload"))
            })?;
            if slot.origin == SlotOrigin::Seed {
                let mut preview = crate::gate::read_regular_text(&slot.suite_path)?;
                if !edit_suite_regression(&mut preview, &slot.suite_path, &slot.regression_var, value)?.0 {
                    return Ok(TrapRegressionTarget::AlreadyPresent(slot.suite_path, slot.regression_var));
                }
            }
            let writable = self.ensure_writable_slot(slot).map_err(|err| {
                RegressionError::Io(format!("failed to materialize writable slot: {err}"))
            })?;
            Ok(TrapRegressionTarget::Writable(writable.suite_path, writable.regression_var))
        })
    }

    /// Re-scan `config.slots_dir` (and optional `config.user_slots_dir`) and
    /// register any newly discovered slots in `TrustedCore`.
    pub fn reload_slots(&mut self) -> Result<Vec<String>, LoopHostError> {
        let host_pal = self.core.target().pal_id;
        let newly_discovered = self.catalog.reload_layered(
            self.config.seed_dir(),
            self.config.writable_dir(),
            host_pal,
        )?;
        for slot in self.catalog.slots() {
            if self.core.slot_status(&slot.slot_id).is_err() {
                self.core.register_slot(&slot.slot_id)?;
            }
        }
        Ok(newly_discovered)
    }

    fn ensure_writable_slot(&mut self, mut slot: CatalogSlot) -> Result<CatalogSlot, String> {
        let user = self.config.writable_dir()
            .ok_or_else(|| "no writable user slot layer configured".to_string())?.to_path_buf();
        crate::paths::validate_distribution_write_root(&user)?;
        if slot.origin == SlotOrigin::Seed {
            let seed_slot_dir = slot.suite_path.parent().ok_or_else(|| {
                format!("seed suite '{}' missing parent dir", slot.suite_path.display())
            })?;
            let suite_filename = slot.suite_path.file_name().and_then(|name| name.to_str())
                .ok_or_else(|| format!("invalid seed suite filename: '{}'", slot.suite_path.display()))?;
            materialize_slot_cow(seed_slot_dir, &user, suite_filename, slot.contract_path.as_deref())?;
            self.reload_slots().map_err(|e| e.to_string())?;
            let slot_id = &slot.slot_id;
            slot = self.catalog.get(slot_id).cloned()
                .ok_or_else(|| format!("slot '{slot_id}' vanished after CoW reload"))?;
            if slot.origin == SlotOrigin::Seed {
                return Err(format!("slot '{}' did not resolve to a writable catalog entry", slot.slot_id));
            }
        }
        crate::paths::validate_slot_write(self.config.seed_dir(), &user, &slot.suite_path)?;
        Ok(slot)
    }

    fn execute_import_bundle(&mut self, rest: &str) -> LoopTurnReport {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let mut positional: Vec<&str> = Vec::new();
        let mut overwrite = false;
        let mut run_verify = false;

        for tok in tokens {
            match tok {
                "--overwrite" => overwrite = true,
                "--verify" => run_verify = true,
                other if other.starts_with('-') => {
                    return LoopTurnReport::err(
                        "import_bundle",
                        format!(
                            "Unknown flag '{other}'. Usage: /import-bundle <bundle_dir> [slot_dir_name] [--verify] [--overwrite]"
                        ),
                    );
                }
                other => positional.push(other),
            }
        }

        let Some(&bundle_dir) = positional.first() else {
            return LoopTurnReport::err(
                "import_bundle",
                "Usage: /import-bundle <bundle_dir> [slot_dir_name] [--verify] [--overwrite]",
            );
        };
        if positional.len() > 2 {
            return LoopTurnReport::err(
                "import_bundle",
                "Too many positional arguments. Usage: /import-bundle <bundle_dir> [slot_dir_name] [--verify] [--overwrite]",
            );
        }
        let slot_dir_name = positional.get(1).map(|s| (*s).to_string());

        let verify_gate = if run_verify {
            Some(BundleImportVerify {
                gate: &self.gate,
                store_dir: &self.config.store_dir,
            })
        } else {
            None
        };

        let req = BundleImportRequest {
            bundle_dir: PathBuf::from(bundle_dir),
            slots_dir: match self.config.writable_dir() {
                Some(user) => user.to_path_buf(),
                None => return LoopTurnReport::err("import_bundle", "no writable user slot layer configured"),
            },
            slot_dir_name,
            overwrite,
            verify_gate,
        };

        match crate::overlay::import_user_bundle(self.config.seed_dir(), &req) {
            Ok(imported) => {
                // A replaced linked slot must re-verify its new on-disk set before running.
                self.linked_assemblies.remove(&imported.slot_id);
                if let Err(err) = self.reload_slots() {
                    return LoopTurnReport::err(
                        "import_bundle",
                        format!(
                            "Imported '{}' to {}, but failed to reload catalog: {err}",
                            imported.slot_id,
                            imported.installed_dir.display()
                        ),
                    );
                }
                let gate_tag = if imported.gate_verified {
                    "gate=ACCEPT_WITHIN_SCOPE"
                } else {
                    "sha256=VERIFIED"
                };
                LoopTurnReport::ok(
                    "import_bundle",
                    format!(
                        "[IMPORTED] Slot '{}' -> {} ({} files, artifact={}.., {})\nSuite: {}",
                        imported.slot_id,
                        imported.installed_dir.display(),
                        imported.files_installed,
                        &imported.artifact_sha256[..12.min(imported.artifact_sha256.len())],
                        gate_tag,
                        imported.suite_path.display()
                    ),
                )
            }
            Err(err) => LoopTurnReport::err("import_bundle", format!("[DENIED] {err}")),
        }
    }

    fn execute_evolve_core(&mut self, goal: &str) -> LoopTurnReport {
        let (source_dir, twin_state_dir, supervised) = match self.evolve_context() {
            Ok(context) => context,
            Err(message) => return LoopTurnReport::err("evolve_core", message),
        };

        let evolve_work = self.config.work_dir.join("evolve_core");
        let mut cfg = CoreEvolveConfig::new(source_dir, twin_state_dir, evolve_work, goal)
            .max_iterations(self.config.max_iterations)
            .per_turn_timeout_ms(self.config.evolve_turn_timeout_ms);
        if let Some(ref ledger_dir) = self.config.evolutions_dir {
            cfg = cfg.ledger_dir(ledger_dir);
        }

        match CoreEvolver::evolve(self.core.agent(), &cfg) {
            Ok(outcome) => {
                self.last_panic = None;
                let files: Vec<String> = outcome
                    .edited_files
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                let mut msg = format!(
                    "[STAGED] Twin Core Slot {} (gen-{}, sha256={}..) after {} iteration(s)\n\
                     Summary:      {}\n\
                     Edited Files: {}\n\
                     Scratch Dir:  {}",
                    outcome.staged_slot,
                    outcome.staged_record.generation,
                    &outcome.staged_record.sha256[..12],
                    outcome.iterations_used,
                    outcome.summary,
                    files.join(", "),
                    outcome.scratch_dir.display()
                );
                let mut report = LoopTurnReport::ok("evolve_core", "");
                report.promoted_generation = Some(outcome.staged_record.generation);
                if supervised {
                    msg.push_str(
                        "\n[HANDOFF] Requesting Twin Core supervisor handoff (exit 75)...",
                    );
                    report.handoff_requested = true;
                    report.exit_requested = true;
                }
                report.output = msg;
                report
            }
            Err(err) => LoopTurnReport::err("evolve_core", format!("[DENIED] {err}")),
        }
    }

    fn ensure_linked_assembly(
        &mut self,
        slot_info: &CatalogSlot,
    ) -> Result<&mut LinkedAssembly, String> {
        let slot_id = &slot_info.slot_id;
        if !self.linked_assemblies.contains_key(slot_id) {
            let report = self
                .gate
                .verify_candidate(&GateRequest::new(&slot_info.suite_path, &self.config.store_dir))
                .map_err(|e| format!("linked slot '{slot_id}' verification denied: {e}"))?;
            self.load_linked_assembly(slot_id, &BTreeMap::new(), &report)?;
        }
        self.mapped_linked(slot_id)
    }

    /// Every linked set is verified at the same module bases (mukoz maps module `i` at
    /// the ISA's code base + `i` MiB), so at most one is mapped: unmap any other set,
    /// then map `slot_id`'s admitted set from its retained verified bytes. A set that
    /// fails to unmap or map is dropped, so its next use re-verifies it.
    fn mapped_linked(&mut self, slot_id: &str) -> Result<&mut LinkedAssembly, String> {
        if !self.linked_assemblies.contains_key(slot_id) {
            return Err(format!("linked assembly '{slot_id}' unavailable"));
        }
        self.unmap_linked_except(slot_id);
        let assembly = self.linked_assemblies.get_mut(slot_id).expect("checked above");
        if let Err(err) = assembly.ensure_mapped() {
            self.linked_assemblies.remove(slot_id);
            return Err(format!("linked assembly '{slot_id}' could not be mapped: {err}"));
        }
        Ok(self.linked_assemblies.get_mut(slot_id).expect("just mapped"))
    }

    fn unmap_linked_except(&mut self, slot_id: &str) {
        self.linked_assemblies
            .retain(|id, assembly| id == slot_id || assembly.is_unmapped() || assembly.unmap().is_ok());
    }

    /// Map the slot's on-disk module set (with `overrides`) only if `report` accepted
    /// those exact bytes for this host ([`LinkedAssembly::load_verified`]).
    fn load_linked_assembly(
        &mut self,
        slot_id: &str,
        overrides: &BTreeMap<String, Vec<u8>>,
        report: &GateReport,
    ) -> Result<(), String> {
        let link_path = self
            .catalog
            .get(slot_id)
            .and_then(|slot| slot.link_path.clone())
            .ok_or_else(|| format!("slot '{slot_id}' has no link manifest"))?;
        let manifest = parse_link_manifest(&link_path)
            .map_err(|e| format!("failed to parse link manifest '{}': {e}", link_path.display()))?;
        self.unmap_linked_except(slot_id);
        let assembly = LinkedAssembly::load_verified(&manifest, overrides, report)
            .map_err(|e| format!("failed to load linked assembly '{slot_id}': {e}"))?;
        self.linked_assemblies.insert(slot_id.to_string(), assembly);
        Ok(())
    }

    fn execute_linked_dispatch(
        &mut self,
        slot_info: &CatalogSlot,
        input_bytes: &[u8],
    ) -> LoopTurnReport {
        let entry_symbol = slot_info
            .entry_symbol
            .clone()
            .unwrap_or_else(|| "main.run".to_string());
        let timeout_ms = self.config.dispatch_timeout_ms;

        if slot_info.linked_abi == LinkedEntryAbi::SlotEntry {
            let out_cap = self.config.dispatch_out_cap;
            let assembly = match self.ensure_linked_assembly(slot_info) {
                Ok(a) => a,
                Err(err) => {
                    if let Some(s) = self.catalog.get_mut(&slot_info.slot_id) {
                        s.stats.last_error = Some(err.clone());
                    }
                    return LoopTurnReport::err("call", err);
                }
            };
            let mut out_buf = vec![0u8; out_cap];
            return match unsafe {
                assembly.call_slot_entry(&entry_symbol, input_bytes, &mut out_buf, timeout_ms)
            } {
                Ok(ret) => {
                    if let Some(s) = self.catalog.get_mut(&slot_info.slot_id) {
                        s.stats.dispatches += 1;
                        s.stats.last_error = None;
                    }
                    let out_slice = if ret > 0 {
                        out_buf[..(ret as usize).min(out_buf.len())].to_vec()
                    } else {
                        Vec::new()
                    };
                    let hc = crate::hostcall::HostcallContext::new(0);
                    let mut report = LoopTurnReport::ok(
                        "call",
                        format_dispatch_result(
                            &slot_info.slot_id,
                            ret,
                            &out_slice,
                            &hc,
                            "[linked] ",
                        ),
                    );
                    report.dispatch_status = Some(ret);
                    report.dispatch_output = Some(out_slice);
                    report
                }
                Err(err) => {
                    if let Some(s) = self.catalog.get_mut(&slot_info.slot_id) {
                        if matches!(err, LinkedError::Trapped(_)) {
                            s.stats.faults += 1;
                        }
                        s.stats.last_error = Some(err.to_string());
                    }
                    LoopTurnReport::err("call", format!("Linked dispatch failed: {err}"))
                }
            };
        }

        let arg_u64 = match parse_linked_u64_input(input_bytes) {
            Ok(v) => v,
            Err(msg) => return LoopTurnReport::err("call", msg),
        };

        let assembly = match self.ensure_linked_assembly(slot_info) {
            Ok(a) => a,
            Err(err) => {
                if let Some(s) = self.catalog.get_mut(&slot_info.slot_id) {
                    s.stats.last_error = Some(err.clone());
                }
                return LoopTurnReport::err("call", err);
            }
        };

        // The linked catalog must supply a trusted scalar-ABI entry and imports.
        match unsafe { assembly.call_u64_1(&entry_symbol, arg_u64, timeout_ms) } {
            Ok(result) => {
                if let Some(s) = self.catalog.get_mut(&slot_info.slot_id) {
                    s.stats.dispatches += 1;
                    s.stats.last_error = None;
                }
                let mut report = LoopTurnReport::ok(
                    "call",
                    format!(
                        "[linked] {}::{}({}) -> {} (0x{:x})",
                        slot_info.slot_id, entry_symbol, arg_u64, result, result
                    ),
                );
                report.dispatch_status = Some(result as i64);
                report.dispatch_output = Some(result.to_string().into_bytes());
                report
            }
            Err(err) => {
                if let Some(s) = self.catalog.get_mut(&slot_info.slot_id) {
                    if matches!(err, LinkedError::Trapped(_)) {
                        s.stats.faults += 1;
                    }
                    s.stats.last_error = Some(err.to_string());
                }
                LoopTurnReport::err("call", format!("Linked dispatch failed: {err}"))
            }
        }
    }

    fn execute_rewrite(
        &mut self,
        slot_id: &str,
        module_name: Option<&str>,
        objective: &str,
        verify_input: Option<&[u8]>,
    ) -> LoopTurnReport {
        let Some(slot_info) = self.catalog.get(slot_id).cloned() else {
            return LoopTurnReport::err(
                "rewrite",
                format!("Unknown slot '{slot_id}'. Run /slots to list available slots."),
            );
        };

        if slot_info.link_path.is_some() {
            return self.execute_linked_rewrite(&slot_info, module_name, objective, verify_input);
        }
        let _ = module_name;

        match self.run_rewrite_for_slot(slot_id, objective) {
            Ok((gen_id, iters)) => {
                let mut msg = format!(
                    "[PROMOTED] Slot '{slot_id}' -> gen-{gen_id} after {iters} iteration(s)."
                );
                let mut report = LoopTurnReport::ok("rewrite", "");
                report.promoted_generation = Some(gen_id);

                if let Some(input_bytes) = verify_input {
                    let mut out_buf = vec![0u8; self.config.dispatch_out_cap];
                    match unsafe { self.core.dispatch_with_hostcalls(
                        slot_id,
                        input_bytes,
                        &mut out_buf,
                        self.config.dispatch_timeout_ms,
                    ) } {
                        Ok((ret, hc)) => {
                            if let Some(s) = self.catalog.get_mut(slot_id) {
                                s.stats.dispatches += 1;
                            }
                            let out_slice = if ret > 0 {
                                out_buf[..(ret as usize).min(out_buf.len())].to_vec()
                            } else {
                                Vec::new()
                            };
                            msg.push('\n');
                            msg.push_str(&format_dispatch_result(
                                slot_id,
                                ret,
                                &out_slice,
                                &hc,
                                "[verify-dispatch] ",
                            ));
                            report.dispatch_status = Some(ret);
                            report.dispatch_output = Some(out_slice);
                        }
                        Err(err) => {
                            report.ok = false;
                            msg.push_str(&format!("\n[verify-dispatch FAILED] {err}"));
                        }
                    }
                }

                report.output = msg;
                report
            }
            Err(err_msg) => LoopTurnReport::err("rewrite", format!("[DENIED] {err_msg}")),
        }
    }

    fn execute_linked_rewrite(
        &mut self,
        slot_info: &CatalogSlot,
        requested_module: Option<&str>,
        objective: &str,
        verify_input: Option<&[u8]>,
    ) -> LoopTurnReport {
        let slot_id = &slot_info.slot_id;
        let target_module = match requested_module {
            Some(m) => m.to_string(),
            None => match select_default_linked_module(slot_info) {
                Some(m) => m,
                None => {
                    return LoopTurnReport::err(
                        "rewrite",
                        format!(
                            "Linked slot '{slot_id}' has no modules declared in its link manifest."
                        ),
                    );
                }
            },
        };

        if !slot_info.link_modules.is_empty()
            && !slot_info.link_modules.iter().any(|m| m == &target_module)
        {
            return LoopTurnReport::err(
                "rewrite",
                format!(
                    "Unknown module '{target_module}' for linked slot '{slot_id}' (available: {}).",
                    slot_info.link_modules.join(", ")
                ),
            );
        }

        let turn_name = format!(
            "turn_{}_{}_{}",
            self.turn_counter,
            sanitize_filename(slot_id),
            sanitize_filename(&target_module)
        );
        let turn_work = self.config.work_dir.join(&turn_name);

        // Module rewrites do not support `mukoz optimize`; the module's monitored
        // leaf suite is verified too, as for `/extend`.
        let mut rw_cfg = RewriteConfig::new(
            slot_id,
            &slot_info.suite_path,
            &self.config.store_dir,
            &turn_work,
            objective,
        )
        .module_name(&target_module)
        .max_iterations(self.config.max_iterations);

        if let Some(ref cp) = slot_info.contract_path {
            rw_cfg = rw_cfg.contract_path(cp);
        }
        if let Some(ref bp) = slot_info.binding_path {
            rw_cfg = rw_cfg.binding_path(bp);
        }
        let manifest = match slot_info.link_path.as_deref().map(parse_link_manifest) {
            Some(Ok(manifest)) => manifest,
            Some(Err(err)) => return LoopTurnReport::err("rewrite", format!("[DENIED] {err}")),
            None => {
                return LoopTurnReport::err(
                    "rewrite",
                    format!("[DENIED] slot '{slot_id}' has no link manifest"),
                )
            }
        };
        if let Some(mon) = module_monitor_suite(&manifest, &target_module) {
            rw_cfg = rw_cfg.monitor_suite_path(mon);
        }

        let live_dir = self.config.work_dir.join(format!("{turn_name}_live"));
        let activated = self
            .pin_live_siblings(slot_id, &target_module, &live_dir, rw_cfg)
            .and_then(|rw_cfg| {
                SelfRewritingLoop::run_module(self.core.agent(), &self.gate, &rw_cfg).map_err(|err| {
                    rewrite_failure(
                        &self.config.work_dir,
                        "rewrite",
                        slot_id,
                        self.core.agent().name(),
                        format!("[DENIED] {err}"),
                        err.history(),
                    )
                })
            })
            .and_then(|outcome| {
                self.hot_swap_linked_module(
                    slot_id,
                    &target_module,
                    &outcome.artifact_bytes,
                    &outcome.gate_report,
                )
                .map_err(|err| format!("[DENIED] live activation failed: {err}"))?;
                Ok(outcome)
            });
        let outcome = match activated {
            Ok(outcome) => outcome,
            Err(err) => {
                if let Some(s) = self.catalog.get_mut(slot_id) {
                    s.stats.last_error = Some(err.clone());
                }
                return LoopTurnReport::err("rewrite", err);
            }
        };

        let _ = self.core.record_verification(
            slot_id,
            &outcome.artifact_sha256,
            outcome.gate_report.admission.as_str(),
            &outcome.gate_report.run_id,
            format!(
                "linked module '{}' verified and hot-swapped ({} iteration(s))",
                target_module, outcome.iterations_used
            ),
        );

        if let Some(s) = self.catalog.get_mut(slot_id) {
            s.stats.rewrites += 1;
            s.stats.last_error = None;
        }

        let mut msg = format!(
            "[HOT-SWAPPED] Linked slot '{slot_id}' module '{}' (sha256={}..) after {} iteration(s).",
            target_module,
            &outcome.artifact_sha256[..12.min(outcome.artifact_sha256.len())],
            outcome.iterations_used
        );
        let mut report = LoopTurnReport::ok("rewrite", "");

        if let Some(input_bytes) = verify_input {
            let disp = self.execute_linked_dispatch(slot_info, input_bytes);
            if disp.ok {
                msg.push_str("\n[verify-dispatch] ");
                msg.push_str(&disp.output);
                report.dispatch_status = disp.dispatch_status;
                report.dispatch_output = disp.dispatch_output;
            } else {
                report.ok = false;
                msg.push_str(&format!("\n[verify-dispatch FAILED] {}", disp.output));
            }
        }

        report.output = msg;
        report
    }

    /// Journal and hot-swap or promote a committed `/extend` outcome without restarting,
    /// or record its failure (`extend.execute` trace).
    fn finish_extension(
        &mut self,
        slot_id: &str,
        result: Result<crate::extend::ExtendOutcome, crate::extend::ExtendError>,
    ) -> Result<crate::extend::ExtendOutcome, String> {
        let outcome = result.map_err(|err| {
            if let Some(s) = self.catalog.get_mut(slot_id) {
                s.stats.last_error = Some(err.to_string());
            }
            let history = match &err {
                crate::extend::ExtendError::Rewrite { error, .. } => error.history(),
                _ => &[],
            };
            rewrite_failure(
                &self.config.work_dir,
                "extend.execute",
                slot_id,
                self.core.agent().name(),
                format!("[DENIED] {err}"),
                history,
            )
        })?;
        // From here on the extension is on disk; failures only affect the live session.
        // Journal the accepted run that admitted the committed slot before any live
        // activation is attempted (activation journals itself only when it happens).
        let _ = self.core.record_verification(
            slot_id,
            &outcome.artifact_sha256,
            outcome.gate_report.admission.as_str(),
            &outcome.gate_report.run_id,
            format!(
                "slot extension committed to {} (+{} ensures, +{} suite values, module={:?}, {} iteration(s))",
                outcome.user_slot_dir.display(),
                outcome.added_ensures,
                outcome.added_suite_values,
                outcome.module_name,
                outcome.iterations_used
            ),
        );
        let not_live = |e: String| {
            format!(
                "[COMMITTED, NOT LIVE] extension committed to {} but live activation failed: {e}",
                outcome.user_slot_dir.display()
            )
        };

        self.reload_slots().map_err(|e| not_live(e.to_string()))?;
        let updated_slot = self
            .catalog
            .get(slot_id)
            .ok_or_else(|| not_live(format!("slot '{slot_id}' missing after reload")))?
            .clone();

        if let Some(ref mod_name) = outcome.module_name {
            let swapped = self.hot_swap_linked_module(
                slot_id,
                mod_name,
                &outcome.artifact_bytes,
                &outcome.gate_report,
            );
            if swapped.is_err() {
                // Live siblings (e.g. session rewrites) are not the committed set the
                // extension was verified with: re-verify and load the committed set.
                self.ensure_linked_assembly(&updated_slot).map(drop).map_err(not_live)?;
            }
        } else if let Some(ref art_path) = updated_slot.default_artifact_path {
            let prom_req = GateRequest::new(&updated_slot.suite_path, &self.config.store_dir)
                .artifact(art_path);
            self.core
                .verify_and_promote_slot(slot_id, &self.gate, &prom_req)
                .map_err(|e| not_live(format!("promotion failed: {e}")))?;
        }

        if let Some(s) = self.catalog.get_mut(slot_id) {
            s.stats.rewrites += 1;
            s.stats.last_error = None;
        }
        Ok(outcome)
    }

    fn execute_extend(
        &mut self,
        slot_id: &str,
        requested_module: Option<&str>,
        goal: &str,
        verify_input: Option<&[u8]>,
    ) -> LoopTurnReport {
        let Some(slot_info) = self.catalog.get(slot_id).cloned() else {
            return LoopTurnReport::err(
                "extend",
                format!("Unknown slot '{slot_id}'. Run /slots to list available slots."),
            );
        };
        let resolved_module = if slot_info.link_path.is_some() {
            match requested_module {
                Some(m) => {
                    if !slot_info.link_modules.is_empty()
                        && !slot_info.link_modules.iter().any(|x| x == m)
                    {
                        return LoopTurnReport::err(
                            "extend",
                            format!(
                                "Unknown module '{m}' for linked slot '{slot_id}' (available: {}).",
                                slot_info.link_modules.join(", ")
                            ),
                        );
                    }
                    Some(m.to_string())
                }
                None => select_default_linked_module(&slot_info),
            }
        } else {
            None
        };

        const MAX_EXTEND_PROPOSAL_ATTEMPTS: usize = 3;
        let prompt = crate::extend::build_extension_proposal_prompt(
            &slot_info,
            resolved_module.as_deref(),
            goal,
        );
        let mut req = SynthesisRequest::new(
            slot_id,
            self.core.target().mukoz_routine_target,
            prompt,
        );
        req.timeout_ms = self.config.planner_timeout_ms;
        match self.agent_scratch_dir("extend_propose") {
            Ok(dir) => req.working_dir = Some(dir),
            Err(err) => return LoopTurnReport::err("extend", err),
        }

        let Some(writable_slots_dir) = self.config.writable_dir().map(Path::to_path_buf) else {
            return LoopTurnReport::err("extend", "no writable slot layer configured".to_string());
        };
        let turn_work = self.config.work_dir.join(format!(
            "extend_turn_{}_{}",
            self.turn_counter,
            sanitize_filename(slot_id)
        ));
        let seed_dir = self.config.seed_dir().map(Path::to_path_buf);
        let ext_req = crate::extend::ExtendRequest {
            slot: &slot_info,
            host_pal_id: self.core.target().pal_id,
            backend: self.core.agent(),
            gate: &self.gate,
            store_dir: &self.config.store_dir,
            work_dir: &turn_work,
            seed_dir: seed_dir.as_deref(),
            writable_slots_dir: &writable_slots_dir,
            objective: goal,
            max_iterations: self.config.max_iterations,
        };

        let mut last_resp_summary = String::new();
        let mut last_resp_raw = String::new();
        // `Some(Ok)`: staged and loaded by mukoz; `Some(Err)`: a final staging error.
        let mut staged = None;
        let mut last_err = None;
        let backend_name = self.core.agent().name().to_string();

        for attempt in 1..=MAX_EXTEND_PROPOSAL_ATTEMPTS {
            eprintln!(
                "[extend] proposing contract/suite extension for '{slot_id}' via {backend_name} (attempt {attempt}/{MAX_EXTEND_PROPOSAL_ATTEMPTS})..."
            );
            let resp = match self.core.agent().synthesize(&req) {
                Ok(r) => r,
                Err(err) => {
                    let err_msg = format!("[DENIED] Agent error: {err}");
                    let trace = write_failure_trace(
                        &self.config.work_dir,
                        "extend.propose",
                        slot_id,
                        &backend_name,
                        &err_msg,
                        &last_resp_summary,
                        &last_resp_raw,
                        &[],
                    );
                    return LoopTurnReport::err(
                        "extend",
                        format_denied_with_trace(err_msg, "", trace.as_deref()),
                    );
                }
            };
            if let Some(ref sid) = resp.session_id {
                if !sid.is_empty() {
                    req.session_id = Some(sid.clone());
                }
            }
            last_resp_summary = resp.proposed_summary.clone();
            last_resp_raw = resp.raw_output.clone();

            // A proposal reaches synthesis only once staged and loaded by mukoz: parse
            // and mukoz load errors go back to the proposer, other errors end the turn.
            let (err, retryable) = match parse_extend_spec_from_response(&resp) {
                Err(err) => {
                    let retryable = matches!(
                        err,
                        crate::extend::ExtendError::InvalidProposal(_)
                            | crate::extend::ExtendError::EmptyProposal
                    );
                    (err, retryable)
                }
                Ok(mut spec) => {
                    match (requested_module, spec.module_name.as_deref()) {
                        (Some(requested), Some(proposed)) if requested != proposed => {
                            return LoopTurnReport::err(
                                "extend",
                                format!(
                                    "[DENIED] proposal targets module '{proposed}' but the operator requested '{requested}'"
                                ),
                            );
                        }
                        (_, None) => spec.module_name = resolved_module.clone(),
                        _ => {}
                    }
                    match crate::extend::stage_slot_extension(&ext_req, &spec) {
                        Err(err @ crate::extend::ExtendError::IllFormedProposal(_)) => (err, true),
                        result => {
                            staged = Some(result);
                            break;
                        }
                    }
                }
            };
            if retryable && attempt < MAX_EXTEND_PROPOSAL_ATTEMPTS {
                req.prior_feedback = Some(format!(
                    "Your previous response was not a usable KERVEX_EXTEND proposal ({err}). Do NOT write prose or placeholder braces; output ONLY a single line starting with `KERVEX_EXTEND: ` followed by one valid RFC 8259 JSON object, or the single `KERVEX_EXTEND_CONFLICT:` line if the goal contradicts an existing [[ensures]]."
                ));
            }
            last_err = Some(err);
            if !retryable {
                break;
            }
        }

        let result = match staged {
            Some(Ok(staged)) => crate::extend::complete_slot_extension(&ext_req, staged),
            Some(Err(err)) => Err(err),
            None => {
                let err_msg = match last_err {
                    Some(err) => format!("[DENIED] {err}"),
                    None => "[DENIED] extension proposal produced no specification".to_string(),
                };
                let trace = write_failure_trace(
                    &self.config.work_dir,
                    "extend.propose",
                    slot_id,
                    &backend_name,
                    &err_msg,
                    &last_resp_summary,
                    &last_resp_raw,
                    &[],
                );
                let excerpt_src = if !last_resp_summary.trim().is_empty() {
                    last_resp_summary.as_str()
                } else {
                    last_resp_raw.as_str()
                };
                return LoopTurnReport::err(
                    "extend",
                    format_denied_with_trace(err_msg, excerpt_src, trace.as_deref()),
                );
            }
        };
        let outcome = match self.finish_extension(slot_id, result) {
            Ok(out) => out,
            Err(err) => return LoopTurnReport::err("extend", err),
        };

        let mod_note = outcome
            .module_name
            .as_deref()
            .map(|m| format!(" module '{m}'"))
            .unwrap_or_default();
        let mut msg = format!(
            "[EXTENDED] Slot '{slot_id}'{mod_note}: +{} ensures, +{} suite case(s), sha256={}.., committed to {} after {} iteration(s).",
            outcome.added_ensures,
            outcome.added_suite_values,
            &outcome.artifact_sha256[..12.min(outcome.artifact_sha256.len())],
            outcome.user_slot_dir.display(),
            outcome.iterations_used,
        );
        let mut report = LoopTurnReport::ok("extend", "");
        if let Some(input_bytes) = verify_input {
            let disp = self.execute_dispatch(slot_id, input_bytes, false, None);
            if disp.ok {
                msg.push_str("\n[verify-dispatch] ");
                msg.push_str(&disp.output);
                report.dispatch_status = disp.dispatch_status;
                report.dispatch_output = disp.dispatch_output;
            } else {
                report.ok = false;
                msg.push_str(&format!("\n[verify-dispatch FAILED] {}", disp.output));
            }
        }
        report.output = msg;
        report
    }

    fn run_rewrite_for_slot(
        &mut self,
        slot_id: &str,
        objective: &str,
    ) -> Result<(u64, usize), String> {
        let slot = self
            .catalog
            .get(slot_id)
            .ok_or_else(|| format!("slot '{slot_id}' not found"))?
            .clone();

        let turn_work = self.config.work_dir.join(format!(
            "turn_{}_{}",
            self.turn_counter,
            sanitize_filename(slot_id)
        ));

        let mut rw_cfg = RewriteConfig::new(
            slot_id,
            &slot.suite_path,
            &self.config.store_dir,
            &turn_work,
            objective,
        )
        .max_iterations(self.config.max_iterations)
        .enable_optimize(self.config.enable_optimize)
        .optimize_budget(self.config.optimize_budget);

        if let Some(ref cp) = slot.contract_path {
            rw_cfg = rw_cfg.contract_path(cp);
        }
        if let Some(ref bp) = slot.binding_path {
            rw_cfg = rw_cfg.binding_path(bp);
        }

        match SelfRewritingLoop::run_with_core_agent(&self.core, &self.gate, &rw_cfg) {
            Ok(RewriteOutcome::Promoted {
                promotion,
                iterations_used,
                ..
            }) => {
                if let Some(s) = self.catalog.get_mut(slot_id) {
                    s.stats.rewrites += 1;
                    s.stats.last_error = None;
                }
                Ok((promotion.generation.id.as_u64(), iterations_used))
            }
            Err(err) => {
                if let Some(s) = self.catalog.get_mut(slot_id) {
                    s.stats.last_error = Some(err.to_string());
                }
                Err(rewrite_failure(
                    &self.config.work_dir,
                    "rewrite",
                    slot_id,
                    self.core.agent().name(),
                    err.to_string(),
                    err.history(),
                ))
            }
        }
    }

    /// Pin `module`'s live siblings (when `slot_id` is loaded) as `--module` overrides, so
    /// a rewrite is verified with exactly the module set it will be hot-swapped into.
    fn pin_live_siblings(
        &self,
        slot_id: &str,
        module: &str,
        dir: &Path,
        mut cfg: RewriteConfig,
    ) -> Result<RewriteConfig, String> {
        let Some(assembly) = self.linked_assemblies.get(slot_id) else {
            return Ok(cfg);
        };
        std::fs::create_dir_all(dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
        for (name, bytes) in assembly.module_bytes().filter(|(name, _)| *name != module) {
            let path = dir.join(format!("{}.bin", sanitize_filename(name)));
            std::fs::write(&path, bytes)
                .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
            cfg = cfg.sibling_module(name, path);
        }
        Ok(cfg)
    }

    /// A scratch working directory for an agent turn, so backends never run in the
    /// process cwd (e.g. a checkout holding an owner policy).
    fn agent_scratch_dir(&self, name: &str) -> Result<PathBuf, String> {
        let dir = self.config.work_dir.join(name);
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create agent scratch dir {}: {e}", dir.display()))?;
        Ok(dir)
    }

    fn evolve_context(&self) -> Result<(PathBuf, PathBuf, bool), &'static str> {
        let source = self.config.source_dir.clone().or_else(|| {
            std::env::current_dir().ok().filter(|cwd| cwd.join("Cargo.toml").is_file())
        })
            .ok_or("Core source directory not configured (pass --source-dir <dir> or run from the Kervex workspace root).")?;
        let env_twin = twin_state_env()
            .map(PathBuf::from);
        let supervised = env_twin.is_some();
        let twin = self.config.twin_state_dir.clone().or(env_twin)
            .ok_or("Twin Core state directory not configured (run under kervex-supervisor or pass --twin-state <dir>).")?;
        Ok((source, twin, supervised))
    }

    fn build_router_prompt(&self, instruction: &str) -> String {
        let mut out = String::new();
        out.push_str("You are the planner for the Kervex Trusted Core Agent Loop.\n");
        out.push_str(&format!(
            "Host PAL Target: {} ({})\n",
            self.core.target().pal_id,
            self.core.target().mukoz_routine_target
        ));
        out.push_str("\nRegistered Peripheral Slots:\n");

        if self.catalog.is_empty() {
            out.push_str("  (none discovered)\n");
        } else {
            for slot in self.catalog.slots() {
                if slot.link_path.is_some() {
                    let entry = slot.entry_symbol.as_deref().unwrap_or("main.run");
                    let imp_addr = slot
                        .import_table_addr
                        .map(|a| format!("{a:#x}"))
                        .unwrap_or_else(|| "default".to_string());
                    out.push_str(&format!(
                        "- {} | type=linked | entry={} | import_table={} | modules=[{}] | dispatches={} faults={} rewrites={}\n",
                        slot.slot_id,
                        entry,
                        imp_addr,
                        slot.link_modules.join(", "),
                        slot.stats.dispatches,
                        slot.stats.faults,
                        slot.stats.rewrites
                    ));
                    if !slot.imports_summary.is_empty() {
                        out.push_str(&format!(
                            "  imports: {}\n",
                            slot.imports_summary.join(", ")
                        ));
                    }
                } else {
                    let status = self.core.slot_status(&slot.slot_id).ok();
                    let gen_label = match status {
                        Some(ref s) if !s.dispatchable => "disabled (no eligible generation)".to_string(),
                        Some(ref s) if s.active_generation == GenerationId::BASELINE => {
                            "gen-0 (safe-mode baseline, unpromoted)".to_string()
                        }
                        Some(ref s) => s.active_generation.to_string(),
                        None => "unregistered".to_string(),
                    };
                    out.push_str(&format!(
                        "- {} | active={} | dispatches={} faults={} rewrites={}\n",
                        slot.slot_id,
                        gen_label,
                        slot.stats.dispatches,
                        slot.stats.faults,
                        slot.stats.rewrites
                    ));
                }
                if !slot.contract_preview.is_empty() {
                    out.push_str("  contract:\n");
                    for line in slot.contract_preview.lines().take(12) {
                        out.push_str("    ");
                        out.push_str(line);
                        out.push('\n');
                    }
                }
            }
        }

        out.push_str(
            "\nMulti-Module-First Strategy: for linked (`type=linked`) slots, prefer targeted single-module rewrites (`\"module\":\"<name>\"`) that reuse existing verified modules through `[imports]` rather than rewriting the whole pipeline.\n\
             \nRespond with a single KERVEX_ACTION JSON object choosing one action:\n\
             - Dispatch a slot (auto_heal=true can promote a dispatchable gen-0 baseline; linked slots take decimal/0x u64 input):\n\
               KERVEX_ACTION: {\"action\":\"dispatch\",\"slot_id\":\"<id>\",\"input\":\"<utf8>\",\"auto_heal\":true}\n\
               (or use \"input_hex\":\"<hex>\" for binary input)\n\
             - Rewrite a slot or targeted module of a linked slot (and optionally dispatch verify_input afterward):\n\
               KERVEX_ACTION: {\"action\":\"rewrite\",\"slot_id\":\"<id>\",\"module\":\"<optional module>\",\"objective\":\"<goal>\",\"verify_input\":\"<optional utf8>\"}\n\
             - Extend an existing slot with new append-only contract guarantees & tests (preferred over /evolve-core for new behavior inside existing slots such as `tty.line_editor`):\n\
               KERVEX_ACTION: {\"action\":\"extend\",\"slot_id\":\"<id>\",\"module\":\"<optional module>\",\"objective\":\"<goal>\"}\n",
        );
        if self.evolve_context().is_ok() {
            out.push_str(
                "- For Core/REPL/agent changes, Respond suggesting the operator run /evolve-core <goal> explicitly. Never execute core evolution through natural-language routing.\n",
            );
        }
        out.push_str(
            "- Show slot status:\n\
               KERVEX_ACTION: {\"action\":\"status\"}\n\
             - Reply directly:\n\
               KERVEX_ACTION: {\"action\":\"respond\",\"message\":\"<text>\"}\n",
        );
        if let Some(ref panic_msg) = self.last_panic {
            out.push_str("\n[Last Recovered Core Panic]\n");
            out.push_str(panic_msg);
            out.push('\n');
        }
        out.push_str("\nUser instruction:\n");
        out.push_str(instruction);
        out.push('\n');
        out
    }

    fn format_slots_status(&self) -> String {
        let mut out = format!(
            "Target: {} | Agent: {} ({}) | Slots: {}\n",
            self.core.target().pal_id,
            self.core.agent().name(),
            self.core.agent().kind(),
            self.catalog.len()
        );
        if self.catalog.is_empty() {
            out.push_str("  (no slots discovered)");
            return out;
        }
        for slot in self.catalog.slots() {
            if let Some(ref link_path) = slot.link_path {
                let entry = slot.entry_symbol.as_deref().unwrap_or("main.run");
                let imp_addr = slot
                    .import_table_addr
                    .map(|a| format!("{a:#x}"))
                    .unwrap_or_else(|| "default".to_string());
                let loaded_tag = if self.linked_assemblies.contains_key(&slot.slot_id) {
                    "loaded"
                } else {
                    "lazy"
                };
                out.push_str(&format!(
                    "  - {:<20} origin={} type=linked({loaded_tag}) entry={entry} import_table={imp_addr} dispatches={} faults={} rewrites={}",
                    slot.slot_id,
                    slot.origin,
                    slot.stats.dispatches,
                    slot.stats.faults,
                    slot.stats.rewrites
                ));
                if let Some(ref err) = slot.stats.last_error {
                    out.push_str(&format!(" last_err=\"{}\"", sanitize_untrusted_text(err, 80)));
                }
                out.push('\n');
                let manifest = parse_link_manifest(link_path).ok();
                let mod_summaries: Vec<String> = slot
                    .link_modules
                    .iter()
                    .map(|name| {
                        let sha = self
                            .linked_assemblies
                            .get(&slot.slot_id)
                            .and_then(|a| a.module_sha256(name))
                            .map(str::to_string)
                            .or_else(|| {
                                manifest.as_ref().and_then(|m| {
                                    m.modules
                                        .iter()
                                        .find(|ms| &ms.name == name)
                                        .and_then(|ms| crate::gate::read_regular_file(&ms.path).ok())
                                        .map(|b| sha256_hex(&b))
                                })
                            });
                        match sha {
                            Some(s) => format!("{name}({}..)", &s[..12.min(s.len())]),
                            None => format!("{name}(unloaded)"),
                        }
                    })
                    .collect();
                if !mod_summaries.is_empty() {
                    out.push_str(&format!("      modules: {}\n", mod_summaries.join(", ")));
                }
                continue;
            }
            let status = self.core.slot_status(&slot.slot_id).ok();
            let (active, fallback, sha) = match status {
                Some(s) if s.dispatchable => (
                    s.active_generation.to_string(),
                    if s.fallback_available { s.fallback_generation.to_string() } else { "none".to_string() },
                    s.active_sha256[..12.min(s.active_sha256.len())].to_string(),
                ),
                Some(_) => ("disabled".to_string(), "none".to_string(), "-".to_string()),
                None => ("none".to_string(), "none".to_string(), "-".to_string()),
            };
            out.push_str(&format!(
                "  - {:<20} origin={} active={:<6} fallback={:<6} sha={}.. dispatches={} faults={} rewrites={}",
                slot.slot_id,
                slot.origin,
                active,
                fallback,
                sha,
                slot.stats.dispatches,
                slot.stats.faults,
                slot.stats.rewrites
            ));
            if let Some(ref err) = slot.stats.last_error {
                out.push_str(&format!(" last_err=\"{}\"", sanitize_untrusted_text(err, 80)));
            }
            out.push('\n');
        }
        out.trim_end().to_string()
    }

    fn format_journal(&self, limit: usize) -> String {
        let records = self.core.journal().records();
        if records.is_empty() {
            return "Audit journal is empty.".to_string();
        }
        let start = records.len().saturating_sub(limit);
        let mut out = format!(
            "Audit journal ({} total, showing last {}):\n",
            records.len(),
            records.len() - start
        );
        for rec in &records[start..] {
            let summary = match &rec.event {
                JournalEvent::SlotRegistered { slot_id } => format!("SlotRegistered slot={slot_id} baseline=gen-0"),
                JournalEvent::SlotStaged {
                    slot_id,
                    generation,
                    size_bytes,
                    ..
                } => format!("SlotStaged slot={slot_id} gen-{generation} ({size_bytes} B)"),
                JournalEvent::SlotActivated {
                    slot_id,
                    generation,
                    previous_generation,
                    ..
                } => format!(
                    "SlotActivated slot={slot_id} gen-{generation} (prev={previous_generation:?})"
                ),
                JournalEvent::SlotTrapFault {
                    slot_id,
                    generation,
                    trap_kind,
                    ..
                } => format!("SlotTrapFault slot={slot_id} gen-{generation} trap={trap_kind}"),
                JournalEvent::SlotRolledBack {
                    slot_id,
                    from_generation,
                    to_generation,
                    ..
                } => format!(
                    "SlotRolledBack slot={slot_id} gen-{from_generation} -> gen-{to_generation}"
                ),
                JournalEvent::VerificationRecorded {
                    slot_id,
                    admission,
                    run_id,
                    ..
                } => format!("VerificationRecorded slot={slot_id} admission={admission} run={run_id}"),
            };
            out.push_str(&format!("  #{} [{}] {}\n", rec.seq, rec.timestamp_ms, summary));
        }
        out.trim_end().to_string()
    }
}

fn format_dispatch_result(
    slot_id: &str,
    ret: i64,
    out_bytes: &[u8],
    hc: &crate::hostcall::HostcallContext,
    prefix: &str,
) -> String {
    let mut s = format!("{prefix}Slot '{slot_id}' returned {ret}");
    if !out_bytes.is_empty() {
        let hex = hex_encode(out_bytes);
        if let Ok(utf8) = std::str::from_utf8(out_bytes) {
            let safe = sanitize_untrusted_text(utf8, 256);
            s.push_str(&format!(" | out=\"{safe}\" (hex={hex})"));
        } else {
            s.push_str(&format!(" | out_hex={hex}"));
        }
    }
    if !hc.logs().is_empty() || !hc.metrics().is_empty() {
        s.push_str(&format!(
            " | hostcalls: {} log(s), {} metric(s)",
            hc.logs().len(),
            hc.metrics().len()
        ));
    }
    s
}

fn parse_slot_module_goal(rest: &str) -> Option<(&str, Option<&str>, &str)> {
    let mut args = rest.splitn(2, char::is_whitespace);
    let slot_id = args.next().unwrap_or("").trim();
    let tail = args.next().unwrap_or("").trim();
    let (module_name, objective) = if let Some(after_flag) = tail.strip_prefix("--module") {
        let after_ws = after_flag.trim_start();
        if after_flag.len() == after_ws.len() {
            (None, tail)
        } else {
            let mut parts = after_ws.splitn(2, char::is_whitespace);
            let m = parts.next().unwrap_or("").trim();
            let obj = parts.next().unwrap_or("").trim();
            if m.is_empty() || obj.is_empty() {
                return None;
            }
            (Some(m), obj)
        }
    } else {
        (None, tail)
    };
    if slot_id.is_empty() || objective.is_empty() {
        return None;
    }
    Some((slot_id, module_name, objective))
}

fn parse_call_input(raw: &str) -> Result<Vec<u8>, String> {
    if let Some(hex_part) = raw.strip_prefix("hex:") {
        decode_hex_bytes(hex_part).ok_or_else(|| format!("invalid hex payload '{hex_part}'"))
    } else {
        Ok(raw.as_bytes().to_vec())
    }
}

fn sanitize_filename(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

fn parse_extend_spec_from_response(
    resp: &crate::agent::SynthesisResponse,
) -> Result<crate::extend::FeatureExtensionSpec, crate::extend::ExtendError> {
    if resp.proposed_summary.trim().is_empty() {
        return crate::extend::parse_feature_extension_spec(&resp.raw_output);
    }
    match crate::extend::parse_feature_extension_spec(&resp.proposed_summary) {
        Ok(spec) => Ok(spec),
        Err(crate::extend::ExtendError::InvalidProposal(ref msg))
            if msg == "missing KERVEX_EXTEND JSON object" && !resp.raw_output.trim().is_empty() =>
        {
            crate::extend::parse_feature_extension_spec(&resp.raw_output)
        }
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn write_failure_trace(
    work_dir: &Path,
    phase: &str,
    slot_id: &str,
    backend: &str,
    error: &str,
    summary: &str,
    raw_output: &str,
    iterations: &[RewriteIterationRecord],
) -> Option<PathBuf> {
    std::fs::create_dir_all(work_dir).ok()?;
    let path = work_dir.join("last_failure.log");
    let mut body = format!(
        "phase: {phase}\nslot: {slot_id}\nbackend: {backend}\nerror: {}\n",
        sanitize_untrusted_text(error, 1024)
    );
    if !summary.trim().is_empty() {
        body.push_str("\n[proposed_summary]\n");
        body.push_str(&sanitize_untrusted_text(summary, 4096));
        body.push('\n');
    }
    if !raw_output.trim().is_empty() {
        body.push_str("\n[raw_output]\n");
        body.push_str(&sanitize_untrusted_text(raw_output, 4096));
        body.push('\n');
    }
    if !iterations.is_empty() {
        body.push_str("\n[iterations]\n");
        body.push_str(&format_iteration_trace(iterations));
    }
    crate::pal::fs::atomic_write(&path, body.as_bytes()).ok()?;
    Some(path)
}

/// A failed rewrite's message, with its iterations written to the failure trace.
fn rewrite_failure(
    work_dir: &Path,
    phase: &str,
    slot_id: &str,
    backend: &str,
    err_msg: String,
    iterations: &[RewriteIterationRecord],
) -> String {
    let trace = write_failure_trace(work_dir, phase, slot_id, backend, &err_msg, "", "", iterations);
    format_denied_with_trace(err_msg, "", trace.as_deref())
}

fn format_denied_with_trace(
    mut err_msg: String,
    response_excerpt_src: &str,
    trace_path: Option<&Path>,
) -> String {
    let excerpt = sanitize_untrusted_text(response_excerpt_src.trim(), 160);
    if !excerpt.is_empty() {
        err_msg.push_str(&format!(" | response: {excerpt}"));
    }
    if let Some(path) = trace_path {
        err_msg.push_str(&format!(" (details saved to {})", path.display()));
    }
    err_msg
}

fn binding_declares_regions(binding_path: &Path) -> bool {
    let Ok(text) = crate::gate::read_regular_text(binding_path) else {
        return false;
    };
    text.lines().any(|raw_line| {
        let trimmed = crate::toml::strip_comment(raw_line).trim();
        trimmed.starts_with("[regions.")
    })
}

fn parse_first_input_var(contract_toml: &str) -> Option<String> {
    let mut in_inputs = false;
    for raw_line in contract_toml.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_inputs = line == "[inputs]";
            continue;
        }
        if in_inputs {
            if let Some((k, _)) = line.split_once('=') {
                let name = k.trim();
                if !name.is_empty()
                    && name
                        .bytes()
                        .all(crate::toml::is_key_byte)
                {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

fn parse_linked_u64_input(input_bytes: &[u8]) -> Result<u64, String> {
    if input_bytes.is_empty() {
        return Ok(0);
    }
    if let Ok(text) = std::str::from_utf8(input_bytes) {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(0);
        }
        if let Some(hex) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            return u64::from_str_radix(hex, 16)
                .map_err(|e| format!("invalid hex u64 input '{trimmed}': {e}"));
        }
        return trimmed
            .parse::<u64>()
            .map_err(|e| format!("invalid u64 input '{trimmed}': {e}"));
    }
    if input_bytes.len() == 8 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(input_bytes);
        return Ok(u64::from_le_bytes(arr));
    }
    Err("linked slot input must be a decimal/0x u64 (or 8-byte LE u64)".to_string())
}

fn select_default_linked_module(slot: &CatalogSlot) -> Option<String> {
    let entry_mod = slot
        .entry_symbol
        .as_deref()
        .and_then(|s| s.split('.').next());
    slot.link_modules
        .iter()
        .rev()
        .find(|m| Some(m.as_str()) != entry_mod)
        .or_else(|| slot.link_modules.first())
        .cloned()
}

fn extract_panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

fn is_recoverable_read_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::InvalidData
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
    )
}

fn read_pipe_line<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> std::io::Result<Option<String>> {
    let mut raw = Vec::new();
    if reader.read_until(b'\n', &mut raw)? == 0 {
        writeln!(writer)?;
        Ok(None)
    } else {
        Ok(Some(decode_line_bytes_utf8_safe(&raw)))
    }
}

// ---------------------------------------------------------------------------
// UTF-8 & CJK Display-Width-Aware Line Input (Pipe-Safe & Raw-TTY Single-BS)
// ---------------------------------------------------------------------------

/// Return the terminal cell width (0, 1, or 2 columns) of a Unicode scalar value.
///
/// Covers East Asian Wide/Fullwidth ranges (CJK Unified Ideographs, Hiragana,
/// Katakana, CJK Symbols & Punctuation, Fullwidth ASCII/punctuation, Hangul
/// Syllables, common Emoji blocks) as 2 columns, combining marks and control
/// characters as 0 columns, and all other characters as 1 column.
pub fn char_display_width(ch: char) -> usize {
    let cp = ch as u32;
    if ch.is_control()
        || matches!(
            cp,
            0x0300..=0x036F // Combining Diacritical Marks
                | 0x1AB0..=0x1AFF // Combining Diacritical Marks Extended
                | 0x1DC0..=0x1DFF // Combining Diacritical Marks Supplement
                | 0x200B..=0x200F // Zero-width space / joiners / directional marks
                | 0x2060..=0x2064 // Word joiner / invisible operators
                | 0x20D0..=0x20FF // Combining Diacritical Marks for Symbols
                | 0x3099..=0x309A // Combining Katakana-Hiragana Voiced Sound Marks
                | 0xFE00..=0xFE0F // Variation Selectors
                | 0xFE20..=0xFE2F // Combining Half Marks
                | 0xFEFF // BOM / ZWNBSP
                | 0xE0100..=0xE01EF // Variation Selectors Supplement
        )
    {
        return 0;
    }

    if matches!(
        cp,
        0x1100..=0x115F // Hangul Jamo init
            | 0x2329..=0x232A // Angle brackets
            | 0x2E80..=0x303E // CJK Radicals .. CJK Symbols & Punctuation
            | 0x3040..=0xA4CF // Hiragana, Katakana, Bopomofo, CJK Unified Ideographs, Yi
            | 0xA960..=0xA97C // Hangul Jamo Extended-A
            | 0xAC00..=0xD7A3 // Hangul Syllables
            | 0xF900..=0xFAFF // CJK Compatibility Ideographs
            | 0xFE10..=0xFE19 // Vertical Forms
            | 0xFE30..=0xFE6F // CJK Compatibility Forms
            | 0xFF00..=0xFF60 // Fullwidth ASCII & Punctuation
            | 0xFFE0..=0xFFE6 // Fullwidth Symbol Variants
            | 0x1F300..=0x1F64F // Misc Symbols & Pictographs / Emoticons
            | 0x1F680..=0x1F6FF // Transport & Map Symbols
            | 0x1F900..=0x1F9FF // Supplemental Symbols & Pictographs
            | 0x1FA70..=0x1FAFF // Symbols & Pictographs Extended-A
            | 0x20000..=0x2FFFD // CJK Unified Ideographs Ext B..F & Compat Supp
            | 0x30000..=0x3FFFD // CJK Unified Ideographs Ext G..
    ) {
        return 2;
    }

    1
}

/// Expected UTF-8 byte length for a valid leading byte, or `None` for
/// continuation / invalid bytes.
fn utf8_lead_len(lead: u8) -> Option<usize> {
    match lead {
        0x00..=0x7F => Some(1),
        0xC2..=0xDF => Some(2),
        0xE0..=0xEF => Some(3),
        0xF0..=0xF4 => Some(4),
        _ => None,
    }
}

/// Pop one complete (or trailing partial) UTF-8 character from a byte buffer.
fn pop_utf8_char_bytes(buf: &mut Vec<u8>) {
    let mut popped_cont = 0usize;
    while popped_cont < 3 {
        match buf.last().copied() {
            Some(b) if (b & 0xC0) == 0x80 => {
                buf.pop();
                popped_cont += 1;
            }
            _ => break,
        }
    }
    if let Some(&last) = buf.last() {
        // Pop the preceding lead/ASCII byte (or a single byte if nothing was popped yet).
        if (last & 0xC0) != 0x80 || popped_cont == 0 {
            buf.pop();
        }
    }
}

/// Strip a trailing incomplete multi-byte UTF-8 sequence (if any) from `buf`.
fn strip_trailing_incomplete_utf8(buf: &mut Vec<u8>) {
    let len = buf.len();
    let max_back = len.min(3);
    for back in 1..=max_back {
        let idx = len - back;
        let b = buf[idx];
        if (b & 0xC0) == 0x80 {
            // Continuation byte — keep scanning backward for its lead byte.
            continue;
        }
        if let Some(expected) = utf8_lead_len(b) {
            if expected > back {
                buf.truncate(idx);
            }
        }
        break;
    }
}

/// Decode a raw line of bytes (as returned by `BufRead::read_until(b'\n', ...)`)
/// safely into a UTF-8 `String` without ever failing on invalid or truncated
/// UTF-8 sequences.
///
/// - Strips trailing `\r\n` / `\n`.
/// - Processes raw `0x08` (BS) and `0x7f` (DEL) bytes on full UTF-8 character
///   boundaries (and cleans up partial multi-byte sequences cleanly).
/// - Strips trailing incomplete multi-byte UTF-8 sequences and decodes any
///   remaining invalid interior bytes lossily.
pub fn decode_line_bytes_utf8_safe(raw: &[u8]) -> String {
    let trimmed = raw.strip_suffix(b"\n").unwrap_or(raw);
    let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);

    let mut buf = Vec::with_capacity(trimmed.len());
    for &b in trimmed {
        if b == 0x08 || b == 0x7F {
            pop_utf8_char_bytes(&mut buf);
        } else {
            buf.push(b);
        }
    }

    strip_trailing_incomplete_utf8(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn read_one_byte_raw<R: Read>(
    reader: &mut R,
    pending: &mut Option<u8>,
) -> std::io::Result<Option<u8>> {
    if let Some(b) = pending.take() {
        return Ok(Some(b));
    }
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(byte[0])),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn erase_terminal_columns<W: Write>(writer: &mut W, cols: usize) -> std::io::Result<()> {
    if cols == 0 {
        return Ok(());
    }
    let bs = "\x08".repeat(cols);
    let sp = " ".repeat(cols);
    writer.write_all(bs.as_bytes())?;
    writer.write_all(sp.as_bytes())?;
    writer.write_all(bs.as_bytes())?;
    writer.flush()
}

/// Read a single line from a raw-mode TTY byte stream with full UTF-8 & CJK
/// display-width-aware single-Backspace editing.
///
/// - Assembles complete 1–4 byte UTF-8 characters into a `Vec<char>` and echoes
///   valid characters immediately.
/// - Backspace (`0x7f` / `0x08`) pops ONE complete `char` and erases its exact
///   terminal column width (`char_display_width(ch)` — 2 columns for CJK,
///   1 column for ASCII) so a single Backspace cleanly removes one Japanese
///   character in both memory and terminal display.
/// - Ctrl-U (`0x15`) clears the entire current line visually and in memory.
/// - Ctrl-D (`0x04`) returns `Ok(None)` (EOF) when the line is empty.
/// - Ctrl-C (`0x03`) exits without executing a partial line (PAL must disable ISIG).
/// - Enter (`\r` / `\n`) echoes `\n` and returns `Ok(Some(line))`.
/// - Ignores ANSI escape sequences (`\x1b[...`, `\x1bO.`) and invalid/truncated
///   UTF-8 byte sequences cleanly without crashing.
fn strip_ansi_csi_and_cr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch != '\r' {
            out.push(ch);
        }
    }
    out
}

fn truncate_chars_with_suffix(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let mut out: String = input.chars().take(max_chars).collect();
    out.push_str("...[truncated]");
    out
}

/// Line-editor opcode for [`tty.line_editor`]: insert character (`arg` = Unicode scalar).
pub const EDITOR_OP_INSERT: u8 = 1;
/// Line-editor opcode for [`tty.line_editor`]: delete character immediately before cursor.
pub const EDITOR_OP_BACKSPACE: u8 = 2;
/// Line-editor opcode for [`tty.line_editor`]: move cursor left by one character.
pub const EDITOR_OP_MOVE_LEFT: u8 = 3;
/// Line-editor opcode for [`tty.line_editor`]: move cursor right by one character.
pub const EDITOR_OP_MOVE_RIGHT: u8 = 4;
/// Line-editor opcode for [`tty.line_editor`]: delete character at cursor.
pub const EDITOR_OP_DELETE_FORWARD: u8 = 5;
/// Line-editor opcode for [`tty.line_editor`]: move cursor to start of line.
pub const EDITOR_OP_HOME: u8 = 6;
/// Line-editor opcode for [`tty.line_editor`]: move cursor to end of line.
pub const EDITOR_OP_END: u8 = 7;
/// Line-editor opcode for [`tty.line_editor`]: clear the entire line.
pub const EDITOR_OP_CLEAR_LINE: u8 = 8;
/// Line-editor opcode reserved for open-world feature growth (`/extend`): kill from cursor to end.
pub const EDITOR_OP_KILL_TO_END: u8 = 9;
/// Line-editor opcode for [`tty.line_editor`]: delete spaces and the preceding word before the cursor.
pub const EDITOR_OP_DELETE_WORD_BACKWARD: u8 = 10;
/// Maximum line length (in Unicode scalar values) sent to `tty.line_editor`; its
/// contract's `max_len` (src 4104 / dst 4108 bytes) covers frames up to this size.
pub const EDITOR_MAX_LINE_CHARS: usize = 1024;

/// Encode a `tty.line_editor` `SlotEntryFn` request frame:
/// `[op: u8, 0, cursor: u16 LE, arg: u32 LE, chars: u32 LE ...]`.
pub fn encode_line_editor_input(chars: &[char], cursor: usize, op: u8, arg: u32) -> Vec<u8> {
    let clamped_cursor = cursor.min(chars.len()).min(u16::MAX as usize) as u16;
    let mut out = Vec::with_capacity(8 + chars.len() * 4);
    out.push(op);
    out.push(0);
    out.extend_from_slice(&clamped_cursor.to_le_bytes());
    out.extend_from_slice(&arg.to_le_bytes());
    for &ch in chars {
        out.extend_from_slice(&(ch as u32).to_le_bytes());
    }
    out
}

/// Decode a `tty.line_editor` response frame into `(chars, cursor, action)`.
pub fn decode_line_editor_output(bytes: &[u8]) -> Option<(Vec<char>, usize, u8)> {
    if bytes.len() < 8 || !(bytes.len() - 8).is_multiple_of(4) {
        return None;
    }
    let new_cursor = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
    let new_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    let action = bytes[4];
    if bytes[5..8] != [0, 0, 0] || action > 3 || new_cursor > new_len {
        return None;
    }
    let actual_chars = (bytes.len() - 8) / 4;
    if new_len != actual_chars {
        return None;
    }
    let mut chars = Vec::with_capacity(new_len);
    for chunk in bytes[8..].as_chunks::<4>().0 {
        let code = u32::from_le_bytes(*chunk);
        chars.push(char::from_u32(code)?);
    }
    Some((chars, new_cursor, action))
}

/// Safe Rust fallback for the seed `tty.line_editor` operations and backward word deletion.
pub fn rust_line_editor_step(chars: &[char], cursor: usize, op: u8, arg: u32) -> (Vec<char>, usize) {
    let len = chars.len();
    let cur = cursor.min(len);
    let mut next = chars.to_vec();
    match op {
        EDITOR_OP_INSERT => {
            if len < EDITOR_MAX_LINE_CHARS {
                if let Some(ch) = char::from_u32(arg) {
                    next.insert(cur, ch);
                    return (next, cur + 1);
                }
            }
            (next, cur)
        }
        EDITOR_OP_BACKSPACE => {
            if cur > 0 {
                next.remove(cur - 1);
                (next, cur - 1)
            } else {
                (next, cur)
            }
        }
        EDITOR_OP_MOVE_LEFT => (next, cur.saturating_sub(1)),
        EDITOR_OP_MOVE_RIGHT => (next, if cur < len { cur + 1 } else { cur }),
        EDITOR_OP_DELETE_FORWARD => {
            if cur < len {
                next.remove(cur);
            }
            (next, cur)
        }
        EDITOR_OP_HOME => (next, 0),
        EDITOR_OP_END => (next, len),
        EDITOR_OP_CLEAR_LINE => (Vec::new(), 0),
        EDITOR_OP_DELETE_WORD_BACKWARD => {
            let mut start = cur;
            while start > 0 && chars[start - 1] == ' ' {
                start -= 1;
            }
            while start > 0 && chars[start - 1] != ' ' {
                start -= 1;
            }
            drop(next.drain(start..cur));
            (next, start)
        }
        _ => (next, cur),
    }
}

/// Strategy trait decoupling raw TTY I/O in the Core from line-editing and
/// character-width verification slots (`tty.line_editor` + `tty.char_width`).
pub trait TtyEditBackend {
    fn char_width(&mut self, ch: char) -> usize;
    fn edit_step(&mut self, chars: &[char], cursor: usize, op: u8, arg: u32) -> (Vec<char>, usize);
}

impl TtyEditBackend for AgentLoopHost {
    fn char_width(&mut self, ch: char) -> usize {
        self.resolve_char_display_width(ch)
    }

    fn edit_step(&mut self, chars: &[char], cursor: usize, op: u8, arg: u32) -> (Vec<char>, usize) {
        self.resolve_line_editor_step(chars, cursor, op, arg)
    }
}

struct WidthAdapter<F>(F);

impl<F: FnMut(char) -> usize> TtyEditBackend for WidthAdapter<F> {
    fn char_width(&mut self, ch: char) -> usize {
        (self.0)(ch)
    }

    fn edit_step(&mut self, chars: &[char], cursor: usize, op: u8, arg: u32) -> (Vec<char>, usize) {
        rust_line_editor_step(chars, cursor, op, arg)
    }
}

pub fn read_tty_line_from_bytes<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> std::io::Result<Option<String>> {
    read_tty_line_from_bytes_with_width(reader, writer, char_display_width)
}

/// Interactive raw-mode line reader parameterized by a character display-width
/// callback, backed by [`read_tty_line_with_editor`] and the safe Rust
/// line-editor fallback.
pub fn read_tty_line_from_bytes_with_width<R: Read, W: Write, F: FnMut(char) -> usize>(
    reader: &mut R,
    writer: &mut W,
    width_fn: F,
) -> std::io::Result<Option<String>> {
    let mut adapter = WidthAdapter(width_fn);
    read_tty_line_with_editor(reader, writer, &mut adapter, TtyLayout::UNWRAPPED)
}

/// Where the edited line sits on screen: the columns the prompt already uses
/// on the first row, and the terminal width (`usize::MAX`: rows never wrap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtyLayout {
    pub prompt_cols: usize,
    pub term_cols: usize,
}

impl TtyLayout {
    /// A single unbounded row with no prompt (byte streams, tests).
    pub const UNWRAPPED: Self = Self { prompt_cols: 0, term_cols: usize::MAX };
}

/// Memoizes display widths for one line read: widths are a pure function of the
/// character, and every redraw would otherwise re-dispatch `tty.char_width` per cell.
struct WidthCache<'a, B> {
    inner: &'a mut B,
    widths: BTreeMap<char, usize>,
}

impl<B: TtyEditBackend> TtyEditBackend for WidthCache<'_, B> {
    fn char_width(&mut self, ch: char) -> usize {
        let inner = &mut self.inner;
        *self.widths.entry(ch).or_insert_with(|| inner.char_width(ch))
    }

    fn edit_step(&mut self, chars: &[char], cursor: usize, op: u8, arg: u32) -> (Vec<char>, usize) {
        self.inner.edit_step(chars, cursor, op, arg)
    }
}

/// Screen `(row, col)` of the cursor placed before `chars[end]`, following
/// terminal autowrap: a character that does not fit on a row starts the next one,
/// and a row filled exactly leaves the cursor at the start of the next row.
fn cursor_cell<B: TtyEditBackend>(
    chars: &[char],
    end: usize,
    layout: TtyLayout,
    backend: &mut B,
) -> (usize, usize) {
    let (mut row, mut col) = (0, layout.prompt_cols);
    for &ch in &chars[..end.min(chars.len())] {
        let w = backend.char_width(ch);
        if col + w > layout.term_cols {
            row += 1;
            col = 0;
        }
        col += w;
    }
    if col >= layout.term_cols {
        (row + 1, 0)
    } else {
        (row, col)
    }
}

/// Move the terminal cursor between two cells of the edited line.
fn move_cursor<W: Write>(
    writer: &mut W,
    from: (usize, usize),
    to: (usize, usize),
) -> std::io::Result<()> {
    if from.0 != to.0 {
        if from.0 > to.0 {
            write!(writer, "\x1b[{}A\r", from.0 - to.0)?;
        } else {
            write!(writer, "\x1b[{}B\r", to.0 - from.0)?;
        }
        if to.1 > 0 {
            write!(writer, "\x1b[{}C", to.1)?;
        }
    } else if to.1 < from.1 {
        write_repeat_byte(writer, b'\x08', from.1 - to.1)?;
    } else if to.1 > from.1 {
        write!(writer, "\x1b[{}C", to.1 - from.1)?;
    }
    Ok(())
}

/// Write `chars` starting at screen column `col`, blanking the cells a wide
/// character skips at the right margin so no stale text survives there.
fn write_line_chars<W: Write, B: TtyEditBackend>(
    writer: &mut W,
    chars: &[char],
    mut col: usize,
    layout: TtyLayout,
    backend: &mut B,
) -> std::io::Result<()> {
    let mut buf = String::new();
    for &ch in chars {
        let w = backend.char_width(ch);
        if col + w > layout.term_cols {
            buf.extend(std::iter::repeat_n(' ', layout.term_cols - col));
            col = 0;
        }
        buf.push(ch);
        col += w;
        if col >= layout.term_cols {
            col = 0;
        }
    }
    writer.write_all(buf.as_bytes())
}

/// Put the cursor after the last character so output that follows the edited
/// line never lands inside its wrapped rows; returns that end cell.
fn move_to_line_end<W: Write, B: TtyEditBackend>(
    writer: &mut W,
    chars: &[char],
    cursor: usize,
    layout: TtyLayout,
    backend: &mut B,
) -> std::io::Result<(usize, usize)> {
    let end = cursor_cell(chars, chars.len(), layout, backend);
    move_cursor(writer, cursor_cell(chars, cursor, layout, backend), end)?;
    Ok(end)
}

/// After text that ends exactly at the right margin the terminal holds a pending
/// wrap; resolve it so the real cursor matches [`cursor_cell`].
fn settle_line_end<W: Write>(writer: &mut W, end: (usize, usize)) -> std::io::Result<()> {
    if end.0 > 0 && end.1 == 0 {
        writer.write_all(b"\r\n")?;
    }
    Ok(())
}

fn write_repeat_byte<W: Write>(writer: &mut W, byte: u8, count: usize) -> std::io::Result<()> {
    if count == 0 {
        return Ok(());
    }
    let chunk = [byte; 64];
    let mut remaining = count;
    while remaining > 0 {
        let n = remaining.min(chunk.len());
        writer.write_all(&chunk[..n])?;
        remaining -= n;
    }
    Ok(())
}

fn render_tty_line_transition<W: Write, B: TtyEditBackend>(
    writer: &mut W,
    backend: &mut B,
    layout: TtyLayout,
    old_chars: &[char],
    old_cursor: usize,
    new_chars: &[char],
    new_cursor: usize,
) -> std::io::Result<()> {
    if new_chars == old_chars && new_cursor == old_cursor {
        return Ok(());
    }
    let old_len = old_chars.len();
    let new_len = new_chars.len();
    let old_pos = cursor_cell(old_chars, old_cursor, layout, backend);
    let old_end = cursor_cell(old_chars, old_len, layout, backend);
    let new_pos = cursor_cell(new_chars, new_cursor, layout, backend);
    let new_end = cursor_cell(new_chars, new_len, layout, backend);

    // Fast path 1: appending one char at end of line (exact streaming echo).
    if old_cursor == old_len
        && new_len == old_len + 1
        && new_cursor == new_len
        && new_chars[..old_len] == *old_chars
    {
        write_line_chars(writer, &new_chars[old_len..], old_end.1, layout, backend)?;
        settle_line_end(writer, new_end)?;
        return writer.flush();
    }

    // Fast path 2: Backspace or Ctrl-U at end of line within the current row
    // (exact 1/2-column erase sequence).
    if old_cursor == old_len
        && new_cursor == new_len
        && new_end.0 == old_end.0
        && *new_chars == old_chars[..new_len]
    {
        return erase_terminal_columns(writer, old_end.1 - new_end.1);
    }

    // Fast path 3: cursor-only movement (Left/Right/Home/End).
    if new_chars == old_chars {
        move_cursor(writer, old_pos, new_pos)?;
        return writer.flush();
    }

    // General redraw from the line start (mid-line edits, kill-to-end, wrapped rows).
    move_cursor(writer, old_pos, (0, layout.prompt_cols))?;
    write_line_chars(writer, new_chars, layout.prompt_cols, layout, backend)?;
    settle_line_end(writer, new_end)?;
    if old_end > new_end {
        writer.write_all(b"\x1b[J")?;
    }
    move_cursor(writer, new_end, new_pos)?;
    writer.flush()
}

fn decode_escape_editor_op<R: Read>(
    reader: &mut R,
    pending: &mut Option<u8>,
) -> std::io::Result<Option<u8>> {
    let Some(b2) = read_one_byte_raw(reader, pending)? else {
        return Ok(None);
    };
    if b2 == 0x03 {
        *pending = Some(0x03);
        return Ok(None);
    }
    if b2 == b'[' {
        let mut params: [u8; 8] = [0; 8];
        let mut param_len = 0usize;
        for _ in 0..32 {
            match read_one_byte_raw(reader, pending)? {
                Some(0x03) => {
                    *pending = Some(0x03);
                    return Ok(None);
                }
                Some(b) if (0x40..=0x7E).contains(&b) => {
                    let p = &params[..param_len];
                    let op = match b {
                        b'D' => Some(EDITOR_OP_MOVE_LEFT),
                        b'C' => Some(EDITOR_OP_MOVE_RIGHT),
                        b'H' => Some(EDITOR_OP_HOME),
                        b'F' => Some(EDITOR_OP_END),
                        b'~' if p == b"3" || p.starts_with(b"3;") => Some(EDITOR_OP_DELETE_FORWARD),
                        b'~' if p == b"1" || p == b"7" => Some(EDITOR_OP_HOME),
                        b'~' if p == b"4" || p == b"8" => Some(EDITOR_OP_END),
                        _ => None,
                    };
                    return Ok(op);
                }
                Some(b) => {
                    if param_len < params.len() {
                        params[param_len] = b;
                        param_len += 1;
                    }
                }
                None => return Ok(None),
            }
        }
        return Ok(None);
    }
    if b2 == b'O' {
        return match read_one_byte_raw(reader, pending)? {
            Some(0x03) => {
                *pending = Some(0x03);
                Ok(None)
            }
            Some(b'D') => Ok(Some(EDITOR_OP_MOVE_LEFT)),
            Some(b'C') => Ok(Some(EDITOR_OP_MOVE_RIGHT)),
            Some(b'H') => Ok(Some(EDITOR_OP_HOME)),
            Some(b'F') => Ok(Some(EDITOR_OP_END)),
            _ => Ok(None),
        };
    }
    Ok(None)
}

/// Thin TTY I/O shell delegating buffer/cursor state transitions and character
/// display width calculation to a [`TtyEditBackend`] (`tty.line_editor` +
/// `tty.char_width` when promoted, safe Rust fallback otherwise).
pub fn read_tty_line_with_editor<R: Read, W: Write, B: TtyEditBackend>(
    reader: &mut R,
    writer: &mut W,
    backend: &mut B,
    layout: TtyLayout,
) -> std::io::Result<Option<String>> {
    let backend = &mut WidthCache { inner: backend, widths: BTreeMap::new() };
    let mut chars: Vec<char> = Vec::new();
    let mut cursor: usize = 0;
    let mut pending: Option<u8> = None;

    loop {
        let Some(first) = read_one_byte_raw(reader, &mut pending)? else {
            if chars.is_empty() {
                return Ok(None);
            }
            return Ok(Some(chars.into_iter().collect()));
        };

        let apply_op = |chars: &mut Vec<char>,
                        cursor: &mut usize,
                        op: u8,
                        arg: u32,
                        writer: &mut W,
                        backend: &mut WidthCache<'_, B>|
         -> std::io::Result<()> {
            let (next_chars, next_cursor) = backend.edit_step(chars, *cursor, op, arg);
            render_tty_line_transition(
                writer,
                backend,
                layout,
                chars,
                *cursor,
                &next_chars,
                next_cursor,
            )?;
            *chars = next_chars;
            *cursor = next_cursor.min(chars.len());
            Ok(())
        };

        match first {
            b'\r' | b'\n' => {
                let end = move_to_line_end(writer, &chars, cursor, layout, backend)?;
                if !(end.0 > 0 && end.1 == 0) {
                    writer.write_all(b"\n")?;
                }
                writer.flush()?;
                return Ok(Some(chars.into_iter().collect()));
            }
            0x04 => {
                // Ctrl-D: EOF only on an empty line
                if chars.is_empty() {
                    writer.write_all(b"\n")?;
                    writer.flush()?;
                    return Ok(None);
                }
            }
            0x03 => {
                // PAL must disable ISIG so Ctrl-C reaches this branch. Returning
                // exits the read scope and restores termios through the guard.
                move_to_line_end(writer, &chars, cursor, layout, backend)?;
                writer.write_all(b"^C\n")?;
                writer.flush()?;
                return Ok(None);
            }
            0x7F | 0x08 => {
                apply_op(&mut chars, &mut cursor, EDITOR_OP_BACKSPACE, 0, writer, backend)?;
            }
            0x15 => {
                apply_op(&mut chars, &mut cursor, EDITOR_OP_CLEAR_LINE, 0, writer, backend)?;
            }
            0x01 => {
                apply_op(&mut chars, &mut cursor, EDITOR_OP_HOME, 0, writer, backend)?;
            }
            0x05 => {
                apply_op(&mut chars, &mut cursor, EDITOR_OP_END, 0, writer, backend)?;
            }
            0x0B => {
                apply_op(&mut chars, &mut cursor, EDITOR_OP_KILL_TO_END, 0, writer, backend)?;
            }
            0x17 => {
                apply_op(
                    &mut chars,
                    &mut cursor,
                    EDITOR_OP_DELETE_WORD_BACKWARD,
                    0,
                    writer,
                    backend,
                )?;
            }
            0x1B => {
                if let Some(op) = decode_escape_editor_op(reader, &mut pending)? {
                    apply_op(&mut chars, &mut cursor, op, 0, writer, backend)?;
                }
            }
            0x00..=0x1F => {
                // Ignore other control characters cleanly
            }
            0x20..=0x7E => {
                apply_op(
                    &mut chars,
                    &mut cursor,
                    EDITOR_OP_INSERT,
                    first as u32,
                    writer,
                    backend,
                )?;
            }
            0x80..=0xFF => {
                let Some(expected) = utf8_lead_len(first) else {
                    // Stray continuation byte or invalid UTF-8 lead — ignore safely
                    continue;
                };
                let mut seq = [0u8; 4];
                seq[0] = first;
                let mut complete = true;
                for slot in seq.iter_mut().take(expected).skip(1) {
                    match read_one_byte_raw(reader, &mut pending)? {
                        Some(b) if (b & 0xC0) == 0x80 => *slot = b,
                        Some(b) => {
                            // Truncated sequence followed by a non-continuation byte (e.g. `\n` or `\x7f`);
                            // preserve that byte for the next loop iteration so we never swallow Enter/BS!
                            pending = Some(b);
                            complete = false;
                            break;
                        }
                        None => {
                            complete = false;
                            break;
                        }
                    }
                }
                if complete {
                    if let Ok(s) = std::str::from_utf8(&seq[..expected]) {
                        for ch in s.chars() {
                            apply_op(
                                &mut chars,
                                &mut cursor,
                                EDITOR_OP_INSERT,
                                ch as u32,
                                writer,
                                backend,
                            )?;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_json_scalar_depth_boundary() {
        crate::json::test_support::assert_scalar_depth_boundary(r#"{"action":"status"}"#, 64, |input| {
            try_parse_loop_action(input) == Some(LoopAction::Status)
        });
    }

    #[test]
    fn routing_rejects_non_json_numbers_and_lone_surrogates() {
        for number in ["01", "-", "1e", "1e+", "1.", "1-2"] {
            let raw = format!(r#"{{"action":"status","extra":{number}}}"#);
            assert_eq!(try_parse_loop_action(&raw), None, "{number}");
            assert!(matches!(parse_loop_action(&raw), LoopAction::Respond { .. }));
        }
        for escape in [r"\uD83D", r"\uDE00", r"\uD83D\u0041", r"\u+041"] {
            let raw = format!(r#"{{"action":"respond","message":"{escape}"}}"#);
            assert_eq!(try_parse_loop_action(&raw), None, "{escape}");
        }
        assert_eq!(
            try_parse_loop_action(r#"{"action":"respond","message":"A\uD83D\uDE00B"}"#),
            Some(LoopAction::Respond { message: "A😀B".into() }),
        );
    }

    #[test]
    fn consolidation_characterizes_loop_metadata_lookup() {
        let top_level = crate::toml::parse_toml_top_level_string;
        assert_eq!(top_level("# intro\nid = \"a#b\" # tail\n[inputs]", "id").as_deref(), Some("a#b"));
        assert_eq!(top_level("[inputs]\nid = \"not top level\"", "id"), None);
        assert_eq!(parse_first_input_var("[inputs]\n# skip\nbad.key = 1\nname_1 = 2").as_deref(), Some("name_1"));
        assert_eq!(parse_first_input_var("[inputs] # not an exact header\nx = 1"), None);
    }

    #[test]
    fn consolidation_characterizes_routing_json_and_envelope() {
        for number in ["0", "-10", "1.25", "1e+3"] {
            assert_eq!(
                try_parse_loop_action(&format!(r#"{{"action":"status","extra":{number}}}"#)),
                Some(LoopAction::Status),
            );
        }
        assert_eq!(
            try_parse_loop_action(
                "```json\n{\"action\":\"status\"}\n```\nKERVEX_ACTION: {\"action\":\"respond\",\"message\":\"}\\\"日本語\"}",
            ),
            Some(LoopAction::Respond { message: "}\"日本語".into() }),
        );
    }

    #[test]
    fn routing_json_long_strings_preserve_current_grammar() {
        for content in ["ascii", "日本語🙂"] {
            let text = content.repeat(32_000);
            let parsed = parse_json(&format!("\"{text}\""), 64).unwrap();
            assert_eq!(parsed.as_str(), Some(text.as_str()));
        }
        assert_eq!(parse_call_input("hex:").unwrap(), Vec::<u8>::new());
        assert_eq!(parse_call_input("hex:0X aB 01").unwrap(), vec![0xab, 1]);
        assert!(parse_call_input("hex:a").is_err());
    }

    #[test]
    fn test_parse_loop_action_variants_and_fail_closed() {
        assert_eq!(
            parse_loop_action(
                "Sure!\nKERVEX_ACTION: {\"action\":\"dispatch\",\"slot_id\":\"slot.xor_transform\",\"input\":\"kervex\",\"auto_heal\":true}"
            ),
            LoopAction::Dispatch {
                slot_id: "slot.xor_transform".to_string(),
                input_bytes: b"kervex".to_vec(),
                auto_heal: true,
            }
        );

        assert_eq!(
            parse_loop_action(
                "```json\n{\"action\":\"rewrite\",\"slot_id\":\"slot.copy_bounded\",\"objective\":\"copy bytes\",\"verify_input_hex\":\"6869\"}\n```"
            ),
            LoopAction::Rewrite {
                slot_id: "slot.copy_bounded".to_string(),
                module_name: None,
                objective: "copy bytes".to_string(),
                verify_input: Some(b"hi".to_vec()),
            }
        );

        assert_eq!(
            parse_loop_action(
                "KERVEX_ACTION: {\"action\":\"rewrite\",\"slot_id\":\"pipeline.double_inc\",\"module\":\"transform\",\"objective\":\"triple input\",\"verify_input\":\"21\"}"
            ),
            LoopAction::Rewrite {
                slot_id: "pipeline.double_inc".to_string(),
                module_name: Some("transform".to_string()),
                objective: "triple input".to_string(),
                verify_input: Some(b"21".to_vec()),
            }
        );

        assert_eq!(
            parse_loop_action("{\"action\":\"status\"}"),
            LoopAction::Status
        );

        // Malformed JSON safely degrades to Respond without panicking
        assert!(matches!(
            parse_loop_action("KERVEX_ACTION: {not valid json"),
            LoopAction::Respond { .. }
        ));
        assert!(matches!(
            parse_loop_action("Just plain conversational text."),
            LoopAction::Respond { ref message } if message == "Just plain conversational text."
        ));

        let noisy_action = "I will return KERVEX_ACTION: {...} shortly.\n\
            KERVEX_ACTION: {\"action\":\"status\"}";
        assert_eq!(try_parse_loop_action(noisy_action), Some(LoopAction::Status));
    }
}
