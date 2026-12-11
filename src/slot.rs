//! Slot Registry & Generation Table for Kervex Trusted Core.
//!
//! Manages named Peripheral Slots with immutable versioned generations:
//! - Generation `0` is immutable baseline code, eligible as fallback only until it faults.
//! - Every custom generation (`1`, `2`, ...) holds its SHA-256 provenance digest
//!   and a sealed `W^X` `pal::CodeRegion`.
//! - Active and fallback generation indices are packed into a single `AtomicU64`
//!   so activation and fault-triggered rollback commit atomically without torn
//!   state across concurrent or sequential dispatches.
//! - `dispatch(...)` executes the active generation inside `pal::trap::trap_run`
//!   + `pal::abi::abi_call`. A hardware trap or watchdog timeout records the fault
//!     and changes the active generation only if that snapshot is still active:
//!     select an eligible older generation, or disable execution if none remains.
//!     Only a real rollback appends `SlotRolledBack`; stale reports return a
//!     superseded outcome and prune ineligible fallback targets.

use crate::journal::{
    now_unix_ms, sha256_hex, AuditJournal, JournalError, JournalEvent, SlotManifestEntry,
    SlotManifestSnapshot,
};
use crate::pal::{self, CodeRegion, HostCtx, PalError, SlotEntryFn, TrapInfo};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

#[cfg(test)]
thread_local! {
    pub(crate) static AFTER_SNAPSHOT: pal::TestHook = pal::TestHook::default();
    pub(crate) static AFTER_FAULT_PUBLICATION: pal::TestHook = pal::TestHook::default();
}

/// Monotonic generation identifier within a Peripheral Slot (`0` = safe-mode baseline).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GenerationId(pub u64);

impl GenerationId {
    pub const BASELINE: Self = Self(0);

    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for GenerationId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for GenerationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "gen-{}", self.0)
    }
}

/// Default safe-mode baseline peripheral implementation (no-op returning `0`).
///
/// # Safety
/// Matches the C-ABI [`SlotEntryFn`] contract; ignores all pointer arguments and
/// performs no memory accesses.
pub unsafe extern "C" fn default_baseline_entry(
    _ctx: *mut HostCtx,
    _in_ptr: *const u8,
    _in_len: usize,
    _out_ptr: *mut u8,
    _out_cap: usize,
) -> i64 {
    0
}

enum GenerationTarget {
    Baseline(SlotEntryFn),
    NativeCode(CodeRegion),
}

/// Immutable, sealed generation stored inside a Peripheral Slot.
pub struct SlotGeneration {
    pub id: GenerationId,
    pub sha256: String,
    pub size_bytes: usize,
    pub description: String,
    /// `Some(n)` for a generation admitted by a check that exercised byte operands of
    /// at most `n` bytes and a null `HostCtx`; dispatch keeps it inside both
    /// ([`verified_out_cap`]). `None` for a baseline or a generation staged unverified.
    pub io_bound: Option<usize>,
    raw_bytes: Option<Vec<u8>>,
    target: GenerationTarget,
}

/// An input longer than the byte operands the code's verification exercised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputOverBound {
    pub len: usize,
    pub bound: usize,
}

impl fmt::Display for InputOverBound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "input of {} bytes exceeds the {} bytes its verification exercised", self.len, self.bound)
    }
}

/// The output capacity code verified for byte operands of at most `bound` bytes may be
/// given (`out_cap` capped at `bound`); an input longer than `bound` is refused, never
/// truncated. `None` (unverified code) leaves `out_cap` as it is.
pub fn verified_out_cap(bound: Option<usize>, in_len: usize, out_cap: usize) -> Result<usize, InputOverBound> {
    match bound {
        Some(bound) if in_len > bound => Err(InputOverBound { len: in_len, bound }),
        Some(bound) => Ok(out_cap.min(bound)),
        None => Ok(out_cap),
    }
}

impl fmt::Debug for SlotGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotGeneration")
            .field("id", &self.id)
            .field("sha256", &self.sha256)
            .field("size_bytes", &self.size_bytes)
            .field("description", &self.description)
            .field("is_baseline", &self.is_baseline())
            .finish()
    }
}

impl SlotGeneration {
    pub fn is_baseline(&self) -> bool {
        matches!(self.target, GenerationTarget::Baseline(_))
    }

    pub fn code_region(&self) -> Option<&CodeRegion> {
        match &self.target {
            GenerationTarget::NativeCode(region) => Some(region),
            GenerationTarget::Baseline(_) => None,
        }
    }

    /// Return the immutable raw machine-code bytes for this generation (`None` for baseline `gen-0`).
    pub fn raw_bytes(&self) -> Option<&[u8]> {
        self.raw_bytes.as_deref()
    }

    pub fn entry_fn(&self) -> Result<SlotEntryFn, PalError> {
        match &self.target {
            GenerationTarget::Baseline(f) => Ok(*f),
            GenerationTarget::NativeCode(region) => region.entry_fn(),
        }
    }
}

/// Point-in-time status snapshot for a registered Peripheral Slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotStatus {
    pub slot_id: String,
    pub active_generation: GenerationId,
    pub fallback_generation: GenerationId,
    pub active_sha256: String,
    pub generation_count: usize,
    /// False means no eligible generation exists; the displayed 0/0 is metadata,
    /// not permission to execute a baseline that has already faulted.
    pub dispatchable: bool,
    /// Whether `fallback_generation` names an eligible older target. A displayed
    /// zero is only metadata when this is false (including an active baseline).
    pub fallback_available: bool,
}

/// Errors produced by slot registration, staging, activation, or manual rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotError {
    SlotAlreadyExists(String),
    SlotNotFound(String),
    GenerationNotFound {
        slot_id: String,
        generation: GenerationId,
    },
    EmptyCode,
    CapacityExceeded(String),
    NoFallbackAvailable(String),
    GenerationTrapped(GenerationId),
    NoEligibleGeneration(String),
    Pal(PalError),
    Journal(JournalError),
    /// Append may have written some/all of the record before failing to sync.
    JournalIntent(JournalError),
}

impl fmt::Display for SlotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SlotError::SlotAlreadyExists(id) => write!(f, "slot '{id}' is already registered"),
            SlotError::SlotNotFound(id) => write!(f, "slot '{id}' is not registered"),
            SlotError::GenerationNotFound {
                slot_id,
                generation,
            } => write!(f, "generation {generation} not found in slot '{slot_id}'"),
            SlotError::EmptyCode => write!(f, "cannot stage empty machine-code artifact"),
            SlotError::CapacityExceeded(id) => {
                write!(f, "slot '{id}' generation table capacity exceeded")
            }
            SlotError::NoFallbackAvailable(id) => {
                write!(f, "slot '{id}' has no fallback generation to roll back to")
            }
            SlotError::GenerationTrapped(id) => write!(f, "generation {id} previously trapped"),
            SlotError::NoEligibleGeneration(id) => write!(f, "slot '{id}' has no eligible generation"),
            SlotError::Pal(err) => write!(f, "PAL error: {err}"),
            SlotError::Journal(err) => write!(f, "journal error: {err}"),
            SlotError::JournalIntent(err) => write!(f, "indeterminate journal intent (record may have been written): {err}"),
        }
    }
}

impl std::error::Error for SlotError {}

impl From<PalError> for SlotError {
    fn from(err: PalError) -> Self {
        SlotError::Pal(err)
    }
}

impl From<JournalError> for SlotError {
    fn from(err: JournalError) -> Self {
        SlotError::Journal(err)
    }
}

/// Errors returned by [`SlotRegistry::dispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchError {
    SlotNotFound(String),
    NoEligibleGeneration(String),
    Pal(PalError),
    /// Refused before execution: see [`verified_out_cap`].
    InputOverBound(InputOverBound),
    /// The active generation triggered a hardware trap or watchdog timeout and
    /// was immediately atomically rolled back to `rolled_back_to`.
    TrappedAndRolledBack {
        slot_id: String,
        trapped_generation: GenerationId,
        rolled_back_to: GenerationId,
        trap_info: TrapInfo,
        journal_error: Option<String>,
    },
    /// A real fault, but a concurrent transition already selected the live state.
    TrappedSuperseded {
        slot_id: String,
        trapped_generation: GenerationId,
        current_generation: Option<GenerationId>,
        trap_info: TrapInfo,
        journal_error: Option<String>,
    },
    /// The fault disabled execution because even the baseline is known bad.
    TrappedNoFallback {
        slot_id: String,
        trapped_generation: GenerationId,
        trap_info: TrapInfo,
        journal_error: Option<String>,
    },
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DispatchError::SlotNotFound(id) => return write!(f, "slot '{id}' not found"),
            DispatchError::NoEligibleGeneration(id) => return write!(f, "slot '{id}' has no eligible generation"),
            DispatchError::Pal(err) => return write!(f, "PAL dispatch error: {err}"),
            DispatchError::InputOverBound(err) => return write!(f, "dispatch refused: {err}"),
            DispatchError::TrappedAndRolledBack {
                slot_id,
                trapped_generation,
                rolled_back_to,
                trap_info,
                ..
            } => {
                write!(
                    f,
                    "slot '{slot_id}' {trapped_generation} trapped ({trap_info}) and rolled back to {rolled_back_to}"
                )?;
            }
            DispatchError::TrappedSuperseded { slot_id, trapped_generation, current_generation, trap_info, .. } => {
                write!(f, "slot '{slot_id}' {trapped_generation} trapped ({trap_info}); superseded by {current_generation:?}, no active switch")?;
            }
            DispatchError::TrappedNoFallback { slot_id, trapped_generation, trap_info, .. } => {
                write!(f, "slot '{slot_id}' {trapped_generation} trapped ({trap_info}); no eligible fallback, execution disabled")?;
            }
        }
        let warning = match self {
            Self::TrappedAndRolledBack { journal_error, .. }
            | Self::TrappedSuperseded { journal_error, .. }
            | Self::TrappedNoFallback { journal_error, .. } => journal_error,
            _ => unreachable!(),
        };
        if let Some(warning) = warning { write!(f, " (journal warning: {warning})")?; }
        Ok(())
    }
}

impl DispatchError {
    pub fn is_runtime_fault(&self) -> bool {
        matches!(self, Self::TrappedAndRolledBack { .. } | Self::TrappedSuperseded { .. } | Self::TrappedNoFallback { .. })
    }
}

impl std::error::Error for DispatchError {}

#[inline]
fn pack_state(active_idx: u32, fallback_idx: u32) -> u64 {
    ((active_idx as u64) << 32) | (fallback_idx as u64)
}

#[inline]
fn unpack_state(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, packed as u32)
}

struct SlotEntry {
    id: String,
    /// Packed `(active_idx: u32 << 32) | (fallback_idx: u32)`.
    /// Updated atomically on activation and fault-triggered rollback.
    state: AtomicU64,
    /// Append-only table of immutable generations; index `0` is always baseline `GenerationId(0)`.
    generations: RwLock<Vec<Arc<SlotGeneration>>>,
    /// Serializes transitions and their journal intents. Every edge strictly decreases.
    history: Mutex<Vec<GenerationHistory>>,
    /// Only staging writers wait for staging I/O; readers/recovery never take it.
    staging: Mutex<()>,
}

#[derive(Default)]
struct GenerationHistory {
    prior: u32,
    trapped: bool,
}

fn eligible_ancestor(history: &[GenerationHistory], mut idx: u32) -> u32 {
    while idx != NO_GENERATION && history[idx as usize].trapped {
        if idx == 0 { return NO_GENERATION; }
        idx = history[idx as usize].prior;
    }
    idx
}

const NO_GENERATION: u32 = u32::MAX;

impl SlotEntry {
    fn new(id: String, baseline_fn: SlotEntryFn, baseline_desc: String) -> Self {
        let baseline_digest = sha256_hex(format!("kervex:baseline:{id}").as_bytes());
        let baseline = Arc::new(SlotGeneration {
            id: GenerationId::BASELINE,
            sha256: baseline_digest,
            size_bytes: 0,
            description: baseline_desc,
            io_bound: None,
            raw_bytes: None,
            target: GenerationTarget::Baseline(baseline_fn),
        });
        Self {
            id,
            state: AtomicU64::new(pack_state(0, 0)),
            generations: RwLock::new(vec![baseline]),
            history: Mutex::new(vec![GenerationHistory::default()]),
            staging: Mutex::new(()),
        }
    }

    fn active_and_fallback(&self) -> (u32, u32) {
        unpack_state(self.state.load(Ordering::Acquire))
    }

    fn generation_by_index(&self, idx: usize) -> Arc<SlotGeneration> {
        let gens = self.generations.read().unwrap_or_else(|e| e.into_inner());
        Arc::clone(&gens[idx])
    }

    fn status(&self) -> SlotStatus {
        let (active_idx, fallback_idx) = self.active_and_fallback();
        let dispatchable = active_idx != NO_GENERATION;
        let fallback_available = dispatchable && active_idx != 0 && fallback_idx != NO_GENERATION;
        let active_idx = if dispatchable { active_idx } else { 0 };
        let fallback_idx = if fallback_idx == NO_GENERATION { 0 } else { fallback_idx };
        let gens = self.generations.read().unwrap_or_else(|e| e.into_inner());
        let active_gen = &gens[active_idx as usize];
        let fallback_gen = &gens[fallback_idx as usize];
        SlotStatus {
            slot_id: self.id.clone(),
            active_generation: active_gen.id,
            fallback_generation: fallback_gen.id,
            active_sha256: active_gen.sha256.clone(),
            generation_count: gens.len(),
            dispatchable,
            fallback_available,
        }
    }
}

/// Thread-safe Registry managing named Peripheral Slots, atomic generation swaps,
/// fault-contained dispatch, and deterministic rollback backed by `AuditJournal`.
pub struct SlotRegistry {
    slots: RwLock<BTreeMap<String, Arc<SlotEntry>>>,
    journal: Arc<AuditJournal>,
}

impl SlotRegistry {
    pub fn new(journal: Arc<AuditJournal>) -> Self {
        Self {
            slots: RwLock::new(BTreeMap::new()),
            journal,
        }
    }

    pub fn journal(&self) -> &Arc<AuditJournal> {
        &self.journal
    }

    /// Register a new Peripheral Slot with the default safe-mode no-op baseline (`gen-0`).
    pub fn register_slot(&self, slot_id: impl Into<String>) -> Result<SlotStatus, SlotError> {
        // SAFETY: the built-in baseline ignores all arguments and returns 0.
        unsafe { self.register_slot_with_baseline(
            slot_id,
            default_baseline_entry,
            "safe-mode default baseline",
        ) }
    }

    /// Register a new Peripheral Slot with a custom safe-mode baseline fallback (`gen-0`).
    /// If that function faults it is recorded as bad like any other generation;
    /// absent another eligible generation the slot becomes non-dispatchable.
    ///
    /// # Safety
    /// `baseline_fn` must meet [`SlotEntryFn`]'s ABI and the non-unwinding,
    /// abandonable guest contract of [`pal::trap::trap_run`] for every dispatch,
    /// including in-process execution via the isolated trusted-baseline path.
    pub unsafe fn register_slot_with_baseline(
        &self,
        slot_id: impl Into<String>,
        baseline_fn: SlotEntryFn,
        baseline_description: impl Into<String>,
    ) -> Result<SlotStatus, SlotError> {
        let id = slot_id.into();
        let entry = Arc::new(SlotEntry::new(
            id.clone(),
            baseline_fn,
            baseline_description.into(),
        ));
        let status = entry.status();

        {
            let mut slots = self.slots.write().unwrap_or_else(|e| e.into_inner());
            if slots.contains_key(&id) {
                return Err(SlotError::SlotAlreadyExists(id));
            }
            // A new registry can reuse this name and generation IDs. Make the
            // lifetime boundary durable before publishing its fresh baseline.
            self.journal
                .append(JournalEvent::SlotRegistered { slot_id: id.clone() })
                .map_err(SlotError::JournalIntent)?;
            slots.insert(id, entry);
        }

        let _ = self.persist_manifest();
        Ok(status)
    }

    /// Stage and seal (`W^X`) raw native machine code as a new immutable generation
    /// for `slot_id` (see [`SlotGeneration::io_bound`]). Does not activate it until
    /// [`activate`](Self::activate) is called.
    pub fn stage(
        &self,
        slot_id: &str,
        code: &[u8],
        description: impl Into<String>,
        io_bound: Option<usize>,
    ) -> Result<Arc<SlotGeneration>, SlotError> {
        if code.is_empty() {
            return Err(SlotError::EmptyCode);
        }

        let slot = self.get_slot(slot_id)?;
        let digest = sha256_hex(code);
        let desc = description.into();

        // W^X lifecycle: allocate RW -> write bytes -> seal RX (+ I-cache invalidate).
        let mut region = pal::mem::alloc_rw(0, code.len())?;
        pal::mem::write(&mut region, 0, code)?;
        pal::mem::seal_rx(&mut region)?;

        let generation = {
            let _writer = slot.staging.lock().unwrap_or_else(|e| e.into_inner());
            let count = slot.generations.read().unwrap_or_else(|e| e.into_inner()).len();
            if count >= (u32::MAX as usize) {
                return Err(SlotError::CapacityExceeded(slot_id.to_string()));
            }
            let gen_id = GenerationId::new(count as u64);
            let gen = Arc::new(SlotGeneration {
                id: gen_id,
                sha256: digest.clone(),
                size_bytes: code.len(),
                description: desc.clone(),
                io_bound,
                raw_bytes: Some(code.to_vec()),
                target: GenerationTarget::NativeCode(region),
            });
            // Do not expose an index that another thread could activate before
            // its staging provenance is durable (or after append failure).
            self.journal.append(JournalEvent::SlotStaged {
                slot_id: slot_id.to_string(),
                generation: gen.id.as_u64(),
                artifact_sha256: digest,
                size_bytes: code.len(),
                description: desc,
            }).map_err(SlotError::JournalIntent)?;
            // Publication lock order is history -> generations, never held over I/O.
            let mut history = slot.history.lock().unwrap_or_else(|e| e.into_inner());
            let mut gens = slot.generations.write().unwrap_or_else(|e| e.into_inner());
            gens.push(Arc::clone(&gen));
            history.push(GenerationHistory::default());
            gen
        };

        self.persist_manifest()?;

        Ok(generation)
    }

    /// Journal then atomically activate `generation`, retaining strictly older,
    /// previously active nonfaulted rollback ancestry. Known-trapped generations
    /// cannot be reactivated, including a failed custom baseline. A healthy
    /// baseline selects `(0, 0)`; no-eligible state never authorizes its execution.
    pub fn activate(&self, slot_id: &str, generation: GenerationId) -> Result<SlotStatus, SlotError> {
        let slot = self.get_slot(slot_id)?;
        let target_idx = u32::try_from(generation.as_u64()).map_err(|_| {
            SlotError::GenerationNotFound {
                slot_id: slot_id.to_string(),
                generation,
            }
        })?;

        let target_gen = {
            let gens = slot.generations.read().unwrap_or_else(|e| e.into_inner());
            gens.get(target_idx as usize)
                .cloned()
                .ok_or_else(|| SlotError::GenerationNotFound {
                    slot_id: slot_id.to_string(),
                    generation,
                })?
        };

        {
            let mut history = slot.history.lock().unwrap_or_else(|e| e.into_inner());
            if history[target_idx as usize].trapped {
                return Err(SlotError::GenerationTrapped(generation));
            }
            let (active, fallback) = slot.active_and_fallback();
            let next_fallback = if target_idx == active {
                fallback
            } else if active < target_idx {
                active
            } else {
                eligible_ancestor(&history, history[target_idx as usize].prior)
            };
            // Durable intent first; the transition lock prevents a losing speculative event.
            self.journal.append(JournalEvent::SlotActivated {
                slot_id: slot_id.to_string(),
                generation: target_gen.id.as_u64(),
                previous_generation: (active != target_idx && active != NO_GENERATION).then_some(active as u64),
                artifact_sha256: target_gen.sha256.clone(),
            }).map_err(SlotError::JournalIntent)?;
            history[target_idx as usize].prior = next_fallback;
            slot.state
                .store(pack_state(target_idx, next_fallback), Ordering::Release);
        }
        self.persist_manifest()?;

        Ok(slot.status())
    }

    /// Convenience helper: stage, seal (`W^X`), and atomically activate a new generation.
    pub fn stage_and_activate(
        &self,
        slot_id: &str,
        code: &[u8],
        description: impl Into<String>,
        io_bound: Option<usize>,
    ) -> Result<Arc<SlotGeneration>, SlotError> {
        let gen = self.stage(slot_id, code, description, io_bound)?;
        self.activate(slot_id, gen.id)?;
        Ok(gen)
    }

    /// Manually roll back `slot_id` atomically to its last-known-good fallback generation.
    pub fn rollback(&self, slot_id: &str, reason: impl Into<String>) -> Result<SlotStatus, SlotError> {
        let slot = self.get_slot(slot_id)?;
        let reason_str = reason.into();

        {
            let history = slot.history.lock().unwrap_or_else(|e| e.into_inner());
            let (active, fallback) = slot.active_and_fallback();
            if active == 0 || active == NO_GENERATION {
                return Err(SlotError::NoFallbackAvailable(slot_id.to_string()));
            }
            let to = eligible_ancestor(&history, fallback);
            if to == NO_GENERATION {
                return Err(SlotError::NoFallbackAvailable(slot_id.to_string()));
            }
            let next_fallback = eligible_ancestor(&history, history[to as usize].prior);
            self.journal.append(JournalEvent::SlotRolledBack {
                slot_id: slot_id.to_string(),
                from_generation: active as u64,
                to_generation: to as u64,
                reason: reason_str,
            }).map_err(SlotError::JournalIntent)?;
            slot.state
                .store(pack_state(to, next_fallback), Ordering::Release);
        }
        self.persist_manifest()?;

        Ok(slot.status())
    }

    /// Execute the active generation of `slot_id` under `pal::trap::trap_run` +
    /// `pal::abi::abi_call` containment.
    ///
    /// On ANY hardware trap (`SIGILL`, `SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGTRAP`)
    /// or watchdog `Timeout`, records the fault and rolls back only if the
    /// snapshotted generation is still active. Stale reports return
    /// `TrappedSuperseded`; no eligible fallback disables execution and returns
    /// `TrappedNoFallback`. A failed baseline is never dispatched again.
    ///
    /// # Safety
    /// The selected image and any callbacks in `ctx` must satisfy the native
    /// memory and non-unwinding trap contract for this invocation. Sealing code
    /// or obtaining a gate verdict alone does not prove that contract.
    pub unsafe fn dispatch(
        &self,
        slot_id: &str,
        ctx: &mut HostCtx,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<i64, DispatchError> {
        let generation = self
            .active_generation(slot_id)
            .map_err(|err| match err {
                SlotError::NoEligibleGeneration(id) => DispatchError::NoEligibleGeneration(id),
                _ => DispatchError::SlotNotFound(slot_id.to_string()),
            })?;
        self.dispatch_snapshot(slot_id, generation, ctx, (input, out_buf), timeout_ms)
    }

    /// Execute exactly the retained snapshot used to construct invocation metadata.
    pub(crate) unsafe fn dispatch_snapshot(
        &self,
        slot_id: &str,
        active_gen: Arc<SlotGeneration>,
        ctx: &mut HostCtx,
        io: (&[u8], *mut [u8]),
        timeout_ms: u64,
    ) -> Result<i64, DispatchError> {
        let (input, out_buf) = io;
        let slot = self
            .get_slot(slot_id)
            .map_err(|_| DispatchError::SlotNotFound(slot_id.to_string()))?;

        // The retained generation stays mapped; no locks are held during trap_run.
        let entry = active_gen.entry_fn().map_err(DispatchError::Pal)?;

        let in_ptr = input.as_ptr();
        let in_len = input.len();
        let out_ptr = out_buf.cast::<u8>();
        let out_cap = verified_out_cap(active_gen.io_bound, in_len, out_buf.len())
            .map_err(DispatchError::InputOverBound)?;
        // Verified code was checked with x0 = bv64(0), never with a HostCtx.
        let ctx_ptr: *mut HostCtx = if active_gen.io_bound.is_some() { std::ptr::null_mut() } else { ctx };

        // Guest execution must not own Rust resources across longjmp. Hostcall
        // callbacks explicitly suspend recovery until their Rust work is finished.
        let run_res = unsafe { pal::trap::trap_run(timeout_ms, || {
            pal::abi::abi_call(entry, ctx_ptr, in_ptr, in_len, out_ptr, out_cap)
        }) };

        match run_res {
            Ok(Ok(status)) => Ok(status),
            Ok(Err(pal_err)) => Err(DispatchError::Pal(pal_err)),
            Err(PalError::Trap(trap_info)) => Err(self.recover_trap(&slot, active_gen.id, trap_info)),
            Err(error) => Err(DispatchError::Pal(error)),
        }
    }

    pub fn slot_status(&self, slot_id: &str) -> Result<SlotStatus, SlotError> {
        let slot = self.get_slot(slot_id)?;
        Ok(slot.status())
    }

    /// Return the currently active generation for `slot_id` (snapshotted atomically).
    pub fn active_generation(&self, slot_id: &str) -> Result<Arc<SlotGeneration>, SlotError> {
        let slot = self.get_slot(slot_id)?;
        let (active_idx, _) = slot.active_and_fallback();
        if active_idx == NO_GENERATION {
            return Err(SlotError::NoEligibleGeneration(slot_id.to_string()));
        }
        let generation = slot.generation_by_index(active_idx as usize);
        #[cfg(test)]
        AFTER_SNAPSHOT.with(|hook| hook.run());
        Ok(generation)
    }

    /// Atomically roll back `slot_id` following a guest trap or watchdog timeout that
    /// happened outside in-process slot dispatch: only `TrustedCore::dispatch_isolated`
    /// reports one, from its `pal::trap::isolated_call` worker. Production dispatch runs
    /// in-process under `pal::trap::trap_run` and recovers its traps directly. Logs
    /// the fault and an actual eligible rollback, if any. Stale/disabled outcomes
    /// are explicit errors, not fictional rollback events or successful switches.
    pub fn rollback_on_external_trap(
        &self,
        slot_id: &str,
        trapped_generation: GenerationId,
        trap_info: TrapInfo,
    ) -> DispatchError {
        let Ok(slot) = self.get_slot(slot_id) else {
            return DispatchError::SlotNotFound(slot_id.to_string());
        };
        self.recover_trap(&slot, trapped_generation, trap_info)
    }

    fn recover_trap(
        &self,
        slot: &SlotEntry,
        trapped_generation: GenerationId,
        trap_info: TrapInfo,
    ) -> DispatchError {
        let slot_id = slot.id.as_str();
        let mut journal_err = None;
        let mut record_error = |result: Result<(), JournalError>| {
            if let Err(err) = result {
                journal_err = Some(match journal_err.take() {
                    Some(prev) => format!("{prev}; {err}"),
                    None => err.to_string(),
                });
            }
        };
        let (switched, next_active);
        {
            let mut history = slot.history.lock().unwrap_or_else(|e| e.into_inner());
            let Ok(idx) = usize::try_from(trapped_generation.0) else {
                return DispatchError::Pal(PalError::InvalidArgument(
                    "invalid trapped generation",
                ));
            };
            let Some(faulted) = history.get_mut(idx) else {
                return DispatchError::Pal(PalError::InvalidArgument(
                    "unknown trapped generation",
                ));
            };
            faulted.trapped = true;
            let (active, fallback) = slot.active_and_fallback();
            let eligible = eligible_ancestor(&history, fallback);
            switched = active as usize == idx;
            next_active = if switched { eligible } else { active };
            let next_fallback = if next_active == NO_GENERATION {
                NO_GENERATION
            } else if switched {
                eligible_ancestor(&history, history[next_active as usize].prior)
            } else {
                eligible
            };
            // Recovery, unlike explicit admission, removes bad code before any
            // potentially slow/failing disk I/O. The lock still serializes events.
            slot.state
                .store(pack_state(next_active, next_fallback), Ordering::Release);
            #[cfg(test)]
            AFTER_FAULT_PUBLICATION.with(|hook| hook.run());
            record_error(
                self.journal.append(JournalEvent::SlotTrapFault {
                    slot_id: slot_id.to_string(),
                    generation: trapped_generation.as_u64(),
                    trap_kind: trap_info.kind.as_str().to_string(),
                    fault_addr: trap_info.fault_addr as u64,
                    fault_pc: trap_info.fault_pc as u64,
                }).map(|_| ()),
            );
            if switched && next_active != NO_GENERATION {
                record_error(
                    self.journal.append(JournalEvent::SlotRolledBack {
                        slot_id: slot_id.to_string(),
                        from_generation: trapped_generation.as_u64(),
                        to_generation: next_active as u64,
                        reason: format!(
                            "runtime trap {} at pc={:#x} addr={:#x}",
                            trap_info.kind, trap_info.fault_pc, trap_info.fault_addr
                        ),
                    }).map(|_| ()),
                );
            }
        }
        record_error(self.persist_manifest());

        if !switched {
            return DispatchError::TrappedSuperseded {
                slot_id: slot_id.to_string(), trapped_generation,
                current_generation: (next_active != NO_GENERATION).then_some(GenerationId(next_active as u64)),
                trap_info, journal_error: journal_err,
            };
        }
        if next_active == NO_GENERATION {
            return DispatchError::TrappedNoFallback {
                slot_id: slot_id.to_string(), trapped_generation, trap_info, journal_error: journal_err,
            };
        }
        DispatchError::TrappedAndRolledBack {
            slot_id: slot_id.to_string(),
            trapped_generation,
            rolled_back_to: GenerationId(next_active as u64),
            trap_info,
            journal_error: journal_err,
        }
    }

    pub fn generation(
        &self,
        slot_id: &str,
        generation: GenerationId,
    ) -> Result<Arc<SlotGeneration>, SlotError> {
        let slot = self.get_slot(slot_id)?;
        let idx = usize::try_from(generation.as_u64()).map_err(|_| {
            SlotError::GenerationNotFound {
                slot_id: slot_id.to_string(),
                generation,
            }
        })?;
        let gens = slot.generations.read().unwrap_or_else(|e| e.into_inner());
        gens.get(idx)
            .cloned()
            .ok_or_else(|| SlotError::GenerationNotFound {
                slot_id: slot_id.to_string(),
                generation,
            })
    }

    pub fn list_slots(&self) -> Vec<SlotStatus> {
        let slots = self.slots.read().unwrap_or_else(|e| e.into_inner());
        slots.values().map(|s| s.status()).collect()
    }

    fn get_slot(&self, slot_id: &str) -> Result<Arc<SlotEntry>, SlotError> {
        let slots = self.slots.read().unwrap_or_else(|e| e.into_inner());
        slots
            .get(slot_id)
            .cloned()
            .ok_or_else(|| SlotError::SlotNotFound(slot_id.to_string()))
    }

    fn persist_manifest(&self) -> Result<(), JournalError> {
        let statuses = self.list_slots();
        let snapshot = SlotManifestSnapshot {
            updated_at_ms: now_unix_ms(),
            target: pal::target_info().pal_id.to_string(),
            slots: statuses
                .into_iter()
                .map(|s| SlotManifestEntry {
                    slot_id: s.slot_id,
                    dispatchable: s.dispatchable,
                    active_generation: s.active_generation.as_u64(),
                    fallback_generation: s.fallback_generation.as_u64(),
                    active_sha256: s.active_sha256,
                    generation_count: s.generation_count,
                })
                .collect(),
        };
        self.journal.save_manifest(&snapshot)
    }
}
