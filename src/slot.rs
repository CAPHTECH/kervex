//! Slot Registry & Generation Table for Kervex Trusted Core.
//!
//! Manages named Peripheral Slots with immutable versioned generations:
//! - Generation `0` is always an immutable safe-mode baseline fallback.
//! - Every custom generation (`1`, `2`, ...) holds its SHA-256 provenance digest
//!   and a sealed `W^X` `pal::CodeRegion`.
//! - Active and fallback generation indices are packed into a single `AtomicU64`
//!   so activation and fault-triggered rollback commit atomically without torn
//!   state across concurrent or sequential dispatches.
//! - `dispatch(...)` executes the active generation inside `pal::trap::trap_run`
//!   + `pal::abi::abi_call`; on ANY hardware trap (`SIGILL`, `SIGSEGV`, `SIGBUS`,
//!     `SIGFPE`, `SIGTRAP`) or watchdog `Timeout`, it immediately atomically rolls
//!     back to the last-known-good generation, appends `SlotTrapFault` and
//!     `SlotRolledBack` to the `AuditJournal`, persists the manifest snapshot, and
//!     returns `Err(DispatchError::TrappedAndRolledBack { .. })`.

use crate::journal::{
    now_unix_ms, sha256_hex, AuditJournal, JournalError, JournalEvent, SlotManifestEntry,
    SlotManifestSnapshot,
};
use crate::pal::{self, CodeRegion, HostCtx, PalError, SlotEntryFn, TrapInfo};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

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
    raw_bytes: Option<Vec<u8>>,
    target: GenerationTarget,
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
    Pal(PalError),
    Journal(JournalError),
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
            SlotError::Pal(err) => write!(f, "PAL error: {err}"),
            SlotError::Journal(err) => write!(f, "journal error: {err}"),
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
    Pal(PalError),
    /// The active generation triggered a hardware trap or watchdog timeout and
    /// was immediately atomically rolled back to `rolled_back_to`.
    TrappedAndRolledBack {
        slot_id: String,
        trapped_generation: GenerationId,
        rolled_back_to: GenerationId,
        trap_info: TrapInfo,
        journal_error: Option<String>,
    },
    /// The safe-mode baseline generation itself trapped (no lower fallback exists).
    TrappedBaseline {
        slot_id: String,
        trap_info: TrapInfo,
    },
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DispatchError::SlotNotFound(id) => write!(f, "slot '{id}' not found"),
            DispatchError::Pal(err) => write!(f, "PAL dispatch error: {err}"),
            DispatchError::TrappedAndRolledBack {
                slot_id,
                trapped_generation,
                rolled_back_to,
                trap_info,
                journal_error,
            } => {
                write!(
                    f,
                    "slot '{slot_id}' {trapped_generation} trapped ({trap_info}) and rolled back to {rolled_back_to}"
                )?;
                if let Some(jerr) = journal_error {
                    write!(f, " (journal warning: {jerr})")?;
                }
                Ok(())
            }
            DispatchError::TrappedBaseline { slot_id, trap_info } => {
                write!(f, "slot '{slot_id}' baseline trapped ({trap_info})")
            }
        }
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
    /// Tracks the fallback generation index that preceded each generation index when active.
    prior_fallback: RwLock<Vec<u32>>,
}

impl SlotEntry {
    fn new(id: String, baseline_fn: SlotEntryFn, baseline_desc: String) -> Self {
        let baseline_digest = sha256_hex(format!("kervex:baseline:{id}").as_bytes());
        let baseline = Arc::new(SlotGeneration {
            id: GenerationId::BASELINE,
            sha256: baseline_digest,
            size_bytes: 0,
            description: baseline_desc,
            raw_bytes: None,
            target: GenerationTarget::Baseline(baseline_fn),
        });
        Self {
            id,
            state: AtomicU64::new(pack_state(0, 0)),
            generations: RwLock::new(vec![baseline]),
            prior_fallback: RwLock::new(vec![0]),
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
        let gens = self.generations.read().unwrap_or_else(|e| e.into_inner());
        let active_gen = &gens[active_idx as usize];
        let fallback_gen = &gens[fallback_idx as usize];
        SlotStatus {
            slot_id: self.id.clone(),
            active_generation: active_gen.id,
            fallback_generation: fallback_gen.id,
            active_sha256: active_gen.sha256.clone(),
            generation_count: gens.len(),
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
        self.register_slot_with_baseline(
            slot_id,
            default_baseline_entry,
            "safe-mode default baseline",
        )
    }

    /// Register a new Peripheral Slot with a custom safe-mode baseline fallback (`gen-0`).
    pub fn register_slot_with_baseline(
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
            slots.insert(id, entry);
        }

        let _ = self.persist_manifest();
        Ok(status)
    }

    /// Stage and seal (`W^X`) raw native machine code as a new immutable generation
    /// for `slot_id`. Does not activate it until [`activate`](Self::activate) is called.
    pub fn stage(
        &self,
        slot_id: &str,
        code: &[u8],
        description: impl Into<String>,
    ) -> Result<Arc<SlotGeneration>, SlotError> {
        self.stage_at(slot_id, 0, code, description)
    }

    /// Stage and seal (`W^X`) raw native machine code with an optional fixed address
    /// hint (`hint_addr = 0` for relocatable guarded placement).
    pub fn stage_at(
        &self,
        slot_id: &str,
        hint_addr: usize,
        code: &[u8],
        description: impl Into<String>,
    ) -> Result<Arc<SlotGeneration>, SlotError> {
        if code.is_empty() {
            return Err(SlotError::EmptyCode);
        }

        let slot = self.get_slot(slot_id)?;
        let digest = sha256_hex(code);
        let desc = description.into();

        // W^X lifecycle: allocate RW -> write bytes -> seal RX (+ I-cache invalidate).
        let mut region = pal::mem::alloc_rw(hint_addr, code.len())?;
        pal::mem::write(&mut region, 0, code)?;
        pal::mem::seal_rx(&mut region)?;

        let generation = {
            let mut gens = slot.generations.write().unwrap_or_else(|e| e.into_inner());
            let mut prior = slot.prior_fallback.write().unwrap_or_else(|e| e.into_inner());
            if gens.len() >= (u32::MAX as usize) {
                return Err(SlotError::CapacityExceeded(slot_id.to_string()));
            }
            let gen_id = GenerationId::new(gens.len() as u64);
            let gen = Arc::new(SlotGeneration {
                id: gen_id,
                sha256: digest.clone(),
                size_bytes: code.len(),
                description: desc.clone(),
                raw_bytes: Some(code.to_vec()),
                target: GenerationTarget::NativeCode(region),
            });
            gens.push(Arc::clone(&gen));
            prior.push(0);
            gen
        };

        self.journal.append(JournalEvent::SlotStaged {
            slot_id: slot_id.to_string(),
            generation: generation.id.as_u64(),
            artifact_sha256: digest,
            size_bytes: code.len(),
            description: desc,
        })?;
        self.persist_manifest()?;

        Ok(generation)
    }

    /// Atomically promote a staged generation to active for `slot_id`, recording the
    /// previously active generation as the last-known-good rollback target.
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

        // Atomically swap (active, fallback) -> (target_idx, prev_active).
        let prev_active_idx = loop {
            let cur = slot.state.load(Ordering::Acquire);
            let (cur_active, cur_fallback) = unpack_state(cur);
            if cur_active == target_idx {
                break cur_active;
            }
            let new_fallback = cur_active;
            let next = pack_state(target_idx, new_fallback);
            if slot
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let mut prior = slot.prior_fallback.write().unwrap_or_else(|e| e.into_inner());
                if (cur_active as usize) < prior.len() {
                    prior[cur_active as usize] = cur_fallback;
                }
                if (target_idx as usize) < prior.len() {
                    prior[target_idx as usize] = new_fallback;
                }
                break cur_active;
            }
        };

        let prev_gen_id = if prev_active_idx == target_idx {
            None
        } else {
            Some(prev_active_idx as u64)
        };

        self.journal.append(JournalEvent::SlotActivated {
            slot_id: slot_id.to_string(),
            generation: target_gen.id.as_u64(),
            previous_generation: prev_gen_id,
            artifact_sha256: target_gen.sha256.clone(),
        })?;
        self.persist_manifest()?;

        Ok(slot.status())
    }

    /// Convenience helper: stage, seal (`W^X`), and atomically activate a new generation.
    pub fn stage_and_activate(
        &self,
        slot_id: &str,
        code: &[u8],
        description: impl Into<String>,
    ) -> Result<Arc<SlotGeneration>, SlotError> {
        let gen = self.stage(slot_id, code, description)?;
        self.activate(slot_id, gen.id)?;
        Ok(gen)
    }

    /// Manually roll back `slot_id` atomically to its last-known-good fallback generation.
    pub fn rollback(&self, slot_id: &str, reason: impl Into<String>) -> Result<SlotStatus, SlotError> {
        let slot = self.get_slot(slot_id)?;
        let reason_str = reason.into();

        let (from_idx, to_idx) = loop {
            let cur = slot.state.load(Ordering::Acquire);
            let (cur_active, cur_fallback) = unpack_state(cur);
            if cur_active == 0 && cur_fallback == 0 {
                return Err(SlotError::NoFallbackAvailable(slot_id.to_string()));
            }
            let next_fallback = {
                let prior = slot.prior_fallback.read().unwrap_or_else(|e| e.into_inner());
                prior.get(cur_fallback as usize).copied().unwrap_or(0)
            };
            let next = pack_state(cur_fallback, next_fallback);
            if slot
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break (cur_active, cur_fallback);
            }
        };

        self.journal.append(JournalEvent::SlotRolledBack {
            slot_id: slot_id.to_string(),
            from_generation: from_idx as u64,
            to_generation: to_idx as u64,
            reason: reason_str,
        })?;
        self.persist_manifest()?;

        Ok(slot.status())
    }

    /// Execute the active generation of `slot_id` under `pal::trap::trap_run` +
    /// `pal::abi::abi_call` containment.
    ///
    /// On ANY hardware trap (`SIGILL`, `SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGTRAP`)
    /// or watchdog `Timeout`, immediately atomically rolls back to the previous
    /// last-known-good generation, logs `SlotTrapFault` + `SlotRolledBack` to
    /// the `AuditJournal`, and returns `Err(DispatchError::TrappedAndRolledBack)`.
    pub fn dispatch(
        &self,
        slot_id: &str,
        ctx: &mut HostCtx,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<i64, DispatchError> {
        let slot = self
            .get_slot(slot_id)
            .map_err(|_| DispatchError::SlotNotFound(slot_id.to_string()))?;

        // Snapshot active generation atomically and release all locks BEFORE trap_run.
        let (active_idx, _) = slot.active_and_fallback();
        let active_gen = slot.generation_by_index(active_idx as usize);
        let entry = active_gen.entry_fn().map_err(DispatchError::Pal)?;

        let ctx_ptr: *mut HostCtx = ctx;
        let in_ptr = input.as_ptr();
        let in_len = input.len();
        let out_ptr = out_buf.as_mut_ptr();
        let out_cap = out_buf.len();

        // Keep the closure allocation-free and lock-free so `siglongjmp` recovery
        // leaks zero resources and never poisons any mutex/rwlock.
        let run_res = pal::trap::trap_run(timeout_ms, || unsafe {
            pal::abi::abi_call(entry, ctx_ptr, in_ptr, in_len, out_ptr, out_cap)
        });

        match run_res {
            Ok(Ok(status)) => Ok(status),
            Ok(Err(pal_err)) => Err(DispatchError::Pal(pal_err)),
            Err(trap_info) => {
                if active_idx == 0 {
                    return Err(DispatchError::TrappedBaseline {
                        slot_id: slot_id.to_string(),
                        trap_info,
                    });
                }

                // Atomically roll back if `active_idx` is still the active generation.
                let rolled_back_idx = loop {
                    let cur = slot.state.load(Ordering::Acquire);
                    let (cur_active, cur_fallback) = unpack_state(cur);
                    if cur_active != active_idx {
                        // Another thread already swapped or rolled back this slot.
                        break cur_active;
                    }
                    let next_fallback = {
                        let prior = slot.prior_fallback.read().unwrap_or_else(|e| e.into_inner());
                        prior.get(cur_fallback as usize).copied().unwrap_or(0)
                    };
                    let next = pack_state(cur_fallback, next_fallback);
                    if slot
                        .state
                        .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        break cur_fallback;
                    }
                };

                let trapped_generation = active_gen.id;
                let rolled_back_to = GenerationId::new(rolled_back_idx as u64);

                let mut journal_err: Option<String> = None;
                if let Err(err) = self.journal.append(JournalEvent::SlotTrapFault {
                    slot_id: slot_id.to_string(),
                    generation: trapped_generation.as_u64(),
                    trap_kind: trap_info.kind.as_str().to_string(),
                    fault_addr: trap_info.fault_addr as u64,
                    fault_pc: trap_info.fault_pc as u64,
                }) {
                    journal_err = Some(err.to_string());
                }

                if let Err(err) = self.journal.append(JournalEvent::SlotRolledBack {
                    slot_id: slot_id.to_string(),
                    from_generation: trapped_generation.as_u64(),
                    to_generation: rolled_back_to.as_u64(),
                    reason: format!(
                        "runtime trap {} at pc={:#x} addr={:#x}",
                        trap_info.kind, trap_info.fault_pc, trap_info.fault_addr
                    ),
                }) {
                    journal_err = Some(match journal_err {
                        Some(prev) => format!("{prev}; {err}"),
                        None => err.to_string(),
                    });
                }

                if let Err(err) = self.persist_manifest() {
                    journal_err = Some(match journal_err {
                        Some(prev) => format!("{prev}; {err}"),
                        None => err.to_string(),
                    });
                }

                Err(DispatchError::TrappedAndRolledBack {
                    slot_id: slot_id.to_string(),
                    trapped_generation,
                    rolled_back_to,
                    trap_info,
                    journal_error: journal_err,
                })
            }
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
        Ok(slot.generation_by_index(active_idx as usize))
    }

    /// Atomically roll back `slot_id` following a hardware trap or watchdog timeout
    /// caught in an external OS-isolated worker (`pal::trap::isolated_call`), logging
    /// `SlotTrapFault` + `SlotRolledBack` and updating the atomic manifest snapshot.
    pub fn rollback_on_external_trap(
        &self,
        slot_id: &str,
        trapped_generation: GenerationId,
        trap_info: TrapInfo,
    ) -> DispatchError {
        let Ok(slot) = self.get_slot(slot_id) else {
            return DispatchError::SlotNotFound(slot_id.to_string());
        };
        let active_idx = trapped_generation.as_u64() as u32;
        if active_idx == 0 {
            return DispatchError::TrappedBaseline {
                slot_id: slot_id.to_string(),
                trap_info,
            };
        }

        let rolled_back_idx = loop {
            let cur = slot.state.load(Ordering::Acquire);
            let (cur_active, cur_fallback) = unpack_state(cur);
            if cur_active != active_idx {
                break cur_active;
            }
            let next_fallback = {
                let prior = slot.prior_fallback.read().unwrap_or_else(|e| e.into_inner());
                prior.get(cur_fallback as usize).copied().unwrap_or(0)
            };
            let next = pack_state(cur_fallback, next_fallback);
            if slot
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break cur_fallback;
            }
        };

        let rolled_back_to = GenerationId::new(rolled_back_idx as u64);
        let mut journal_err: Option<String> = None;

        if let Err(err) = self.journal.append(JournalEvent::SlotTrapFault {
            slot_id: slot_id.to_string(),
            generation: trapped_generation.as_u64(),
            trap_kind: trap_info.kind.as_str().to_string(),
            fault_addr: trap_info.fault_addr as u64,
            fault_pc: trap_info.fault_pc as u64,
        }) {
            journal_err = Some(err.to_string());
        }

        if let Err(err) = self.journal.append(JournalEvent::SlotRolledBack {
            slot_id: slot_id.to_string(),
            from_generation: trapped_generation.as_u64(),
            to_generation: rolled_back_to.as_u64(),
            reason: format!(
                "isolated worker trap {} at pc={:#x} addr={:#x}",
                trap_info.kind, trap_info.fault_pc, trap_info.fault_addr
            ),
        }) {
            journal_err = Some(match journal_err {
                Some(prev) => format!("{prev}; {err}"),
                None => err.to_string(),
            });
        }

        if let Err(err) = self.persist_manifest() {
            journal_err = Some(match journal_err {
                Some(prev) => format!("{prev}; {err}"),
                None => err.to_string(),
            });
        }

        DispatchError::TrappedAndRolledBack {
            slot_id: slot_id.to_string(),
            trapped_generation,
            rolled_back_to,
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
