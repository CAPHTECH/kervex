//! Slot Registry & Generation Table implementation (`[QN6]`, `[QN7]`).

use crate::journal::DefaultAuditJournal;
use crate::pal::{DefaultAbiTrampoline, DefaultCodeRegion, DefaultExecutableMemory, DefaultTrapDispatcher};
use crate::util::{now_unix_ms, sha256_hex};
use kervex_native_spec::{
    AbiTrampolinePort, AuditJournalPort, CodeRegionPort, DispatchError, ExecutableMemoryPort,
    GenerationId, HostCtx, InputOverBound, JournalError, JournalEvent, PalError, SlotEntryFn,
    SlotError, SlotGenerationInfo, SlotManifestEntry, SlotManifestSnapshot, SlotRegistryPort,
    SlotStatus, TrapDispatcherPort, TrapInfo,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

const NO_GENERATION: u32 = u32::MAX;

#[inline]
fn pack_state(active_idx: u32, fallback_idx: u32) -> u64 {
    ((active_idx as u64) << 32) | (fallback_idx as u64)
}

#[inline]
fn unpack_state(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, packed as u32)
}

pub(crate) unsafe extern "C" fn default_baseline_entry(
    _ctx: *mut HostCtx,
    _in_ptr: *const u8,
    _in_len: usize,
    _out_ptr: *mut u8,
    _out_cap: usize,
) -> i64 {
    0
}

pub(crate) fn verified_out_cap(
    bound: Option<usize>,
    in_len: usize,
    out_cap: usize,
) -> Result<usize, InputOverBound> {
    match bound {
        Some(bound) if in_len > bound => Err(InputOverBound { len: in_len, bound }),
        Some(bound) => Ok(out_cap.min(bound)),
        None => Ok(out_cap),
    }
}

enum GenerationTarget {
    Baseline(SlotEntryFn),
    NativeCode(DefaultCodeRegion),
}

pub(crate) struct SlotGeneration {
    pub info: SlotGenerationInfo,
    pub raw_bytes: Option<Vec<u8>>,
    target: GenerationTarget,
}

impl SlotGeneration {
    pub fn entry_fn(&self) -> Result<SlotEntryFn, PalError> {
        match &self.target {
            GenerationTarget::Baseline(f) => Ok(*f),
            GenerationTarget::NativeCode(region) => region.entry_fn(),
        }
    }
}

#[derive(Default)]
struct GenerationHistory {
    prior: u32,
    trapped: bool,
}

fn eligible_ancestor(history: &[GenerationHistory], mut idx: u32) -> u32 {
    while idx != NO_GENERATION {
        let Some(entry) = history.get(idx as usize) else {
            return NO_GENERATION;
        };
        if !entry.trapped {
            break;
        }
        if idx == 0 {
            return NO_GENERATION;
        }
        idx = entry.prior;
    }
    idx
}

struct SlotEntry {
    id: String,
    state: AtomicU64,
    generations: RwLock<Vec<Arc<SlotGeneration>>>,
    history: Mutex<Vec<GenerationHistory>>,
    staging: Mutex<()>,
}

impl SlotEntry {
    fn new(id: String, baseline_fn: SlotEntryFn, baseline_desc: String) -> Self {
        let baseline_digest = sha256_hex(format!("kervex:baseline:{id}").as_bytes());
        let baseline = Arc::new(SlotGeneration {
            info: SlotGenerationInfo {
                id: GenerationId::BASELINE,
                sha256: baseline_digest,
                size_bytes: 0,
                description: baseline_desc,
                io_bound: None,
                is_baseline: true,
            },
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

    fn status(&self) -> SlotStatus {
        let (active_idx, fallback_idx) = self.active_and_fallback();
        let dispatchable = active_idx != NO_GENERATION;
        let fallback_available = dispatchable && active_idx != 0 && fallback_idx != NO_GENERATION;
        let active_idx = if dispatchable { active_idx } else { 0 };
        let fallback_idx = if fallback_idx == NO_GENERATION {
            0
        } else {
            fallback_idx
        };
        let gens = self.generations.read().unwrap_or_else(|e| e.into_inner());
        let active_gen = gens.get(active_idx as usize);
        let fallback_gen = gens.get(fallback_idx as usize);
        SlotStatus {
            slot_id: self.id.clone(),
            active_generation: active_gen.map_or(GenerationId::BASELINE, |g| g.info.id),
            fallback_generation: fallback_gen.map_or(GenerationId::BASELINE, |g| g.info.id),
            active_sha256: active_gen.map_or_else(String::new, |g| g.info.sha256.clone()),
            generation_count: gens.len(),
            dispatchable,
            fallback_available,
        }
    }
}

pub struct DefaultSlotRegistry {
    slots: RwLock<BTreeMap<String, Arc<SlotEntry>>>,
    journal: Arc<DefaultAuditJournal>,
}

impl DefaultSlotRegistry {
    pub fn new() -> Self {
        Self::with_journal(Arc::new(DefaultAuditJournal::new()))
    }

    pub fn with_journal(journal: Arc<DefaultAuditJournal>) -> Self {
        Self {
            slots: RwLock::new(BTreeMap::new()),
            journal,
        }
    }

    fn get_slot(&self, slot_id: &str) -> Result<Arc<SlotEntry>, SlotError> {
        let slots = self.slots.read().unwrap_or_else(|e| e.into_inner());
        slots
            .get(slot_id)
            .cloned()
            .ok_or_else(|| SlotError::SlotNotFound(slot_id.to_string()))
    }

    pub(crate) fn active_generation(&self, slot_id: &str) -> Result<Arc<SlotGeneration>, SlotError> {
        let slot = self.get_slot(slot_id)?;
        let (active_idx, _) = slot.active_and_fallback();
        if active_idx == NO_GENERATION {
            return Err(SlotError::NoEligibleGeneration(slot_id.to_string()));
        }
        let gens = slot.generations.read().unwrap_or_else(|e| e.into_inner());
        gens.get(active_idx as usize)
            .cloned()
            .ok_or_else(|| SlotError::NoEligibleGeneration(slot_id.to_string()))
    }

    fn persist_manifest(&self) -> Result<(), JournalError> {
        let statuses = self.list_slots();
        let snapshot = SlotManifestSnapshot {
            updated_at_ms: now_unix_ms(),
            target: DefaultExecutableMemory.target_info().pal_id.to_string(),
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

    fn recover_trap(
        &self,
        slot: &SlotEntry,
        trapped_generation: GenerationId,
        trap_info: TrapInfo,
    ) -> DispatchError {
        let slot_id = slot.id.as_str();
        let mut journal_err = None::<String>;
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
                history
                    .get(next_active as usize)
                    .map_or(NO_GENERATION, |h| eligible_ancestor(&history, h.prior))
            } else {
                eligible
            };
            // Publish fault state before slow/failing journal I/O (`[QN6]`).
            slot.state
                .store(pack_state(next_active, next_fallback), Ordering::Release);
            record_error(
                self.journal
                    .append(JournalEvent::SlotTrapFault {
                        slot_id: slot_id.to_string(),
                        generation: trapped_generation.as_u64(),
                        trap_kind: trap_info.kind.as_str().to_string(),
                        fault_addr: trap_info.fault_addr as u64,
                        fault_pc: trap_info.fault_pc as u64,
                    })
                    .map(|_| ()),
            );
            if switched && next_active != NO_GENERATION {
                record_error(
                    self.journal
                        .append(JournalEvent::SlotRolledBack {
                            slot_id: slot_id.to_string(),
                            from_generation: trapped_generation.as_u64(),
                            to_generation: next_active as u64,
                            reason: format!(
                                "runtime trap {} at pc={:#x} addr={:#x}",
                                trap_info.kind, trap_info.fault_pc, trap_info.fault_addr
                            ),
                        })
                        .map(|_| ()),
                );
            }
        }
        record_error(self.persist_manifest());

        if !switched {
            return DispatchError::TrappedSuperseded {
                slot_id: slot_id.to_string(),
                trapped_generation,
                current_generation: (next_active != NO_GENERATION)
                    .then_some(GenerationId(next_active as u64)),
                trap_info,
                journal_error: journal_err,
            };
        }
        if next_active == NO_GENERATION {
            return DispatchError::TrappedNoFallback {
                slot_id: slot_id.to_string(),
                trapped_generation,
                trap_info,
                journal_error: journal_err,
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

    pub(crate) unsafe fn dispatch_snapshot(
        &self,
        slot_id: &str,
        active_gen: Arc<SlotGeneration>,
        ctx: &mut HostCtx,
        input: &[u8],
        out_buf: *mut [u8],
        timeout_ms: u64,
    ) -> Result<i64, DispatchError> {
        let slot = self
            .get_slot(slot_id)
            .map_err(|_| DispatchError::SlotNotFound(slot_id.to_string()))?;
        let entry = active_gen.entry_fn().map_err(DispatchError::Pal)?;
        let in_ptr = input.as_ptr();
        let in_len = input.len();
        let out_ptr = out_buf.cast::<u8>();
        let out_cap = verified_out_cap(active_gen.info.io_bound, in_len, out_buf.len())
            .map_err(DispatchError::InputOverBound)?;
        // `[QN7]`: verified code always receives a null HostCtx.
        let ctx_ptr: *mut HostCtx = if active_gen.info.io_bound.is_some() {
            std::ptr::null_mut()
        } else {
            ctx
        };
        let run_res = unsafe {
            DefaultTrapDispatcher.trap_run(timeout_ms, || {
                DefaultAbiTrampoline.abi_call(entry, ctx_ptr, in_ptr, in_len, out_ptr, out_cap)
            })
        };
        match run_res {
            Ok(Ok(status)) => Ok(status),
            Ok(Err(pal_err)) => Err(DispatchError::Pal(pal_err)),
            Err(PalError::Trap(trap_info)) => {
                Err(self.recover_trap(&slot, active_gen.info.id, trap_info))
            }
            Err(error) => Err(DispatchError::Pal(error)),
        }
    }
}

impl Default for DefaultSlotRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SlotRegistryPort for DefaultSlotRegistry {
    fn register_slot(&self, slot_id: &str) -> Result<SlotStatus, SlotError> {
        unsafe {
            self.register_slot_with_baseline(
                slot_id,
                default_baseline_entry,
                "safe-mode default baseline",
            )
        }
    }

    unsafe fn register_slot_with_baseline(
        &self,
        slot_id: &str,
        baseline_fn: SlotEntryFn,
        baseline_description: &str,
    ) -> Result<SlotStatus, SlotError> {
        let id = slot_id.to_string();
        let entry = Arc::new(SlotEntry::new(
            id.clone(),
            baseline_fn,
            baseline_description.to_string(),
        ));
        let status = entry.status();
        {
            let mut slots = self.slots.write().unwrap_or_else(|e| e.into_inner());
            if slots.contains_key(&id) {
                return Err(SlotError::SlotAlreadyExists(id));
            }
            self.journal
                .append(JournalEvent::SlotRegistered { slot_id: id.clone() })
                .map_err(SlotError::JournalIntent)?;
            slots.insert(id, entry);
        }
        let _ = self.persist_manifest();
        Ok(status)
    }

    fn stage(
        &self,
        slot_id: &str,
        code: &[u8],
        description: &str,
        io_bound: Option<usize>,
    ) -> Result<SlotGenerationInfo, SlotError> {
        if code.is_empty() {
            return Err(SlotError::EmptyCode);
        }
        let slot = self.get_slot(slot_id)?;
        let digest = sha256_hex(code);

        let mut region = DefaultExecutableMemory.alloc_code_rw(0, code.len())?;
        region.write(0, code)?;
        region.seal_rx()?;

        let info = {
            let _writer = slot.staging.lock().unwrap_or_else(|e| e.into_inner());
            let count = slot
                .generations
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .len();
            if count >= (u32::MAX as usize) {
                return Err(SlotError::CapacityExceeded(slot_id.to_string()));
            }
            let gen_id = GenerationId::new(count as u64);
            let gen_info = SlotGenerationInfo {
                id: gen_id,
                sha256: digest.clone(),
                size_bytes: code.len(),
                description: description.to_string(),
                io_bound,
                is_baseline: false,
            };
            let gen = Arc::new(SlotGeneration {
                info: gen_info.clone(),
                raw_bytes: Some(code.to_vec()),
                target: GenerationTarget::NativeCode(region),
            });
            self.journal
                .append(JournalEvent::SlotStaged {
                    slot_id: slot_id.to_string(),
                    generation: gen_id.as_u64(),
                    artifact_sha256: digest,
                    size_bytes: code.len(),
                    description: description.to_string(),
                })
                .map_err(SlotError::JournalIntent)?;
            // Publication lock order is history -> generations (`[QN6]`).
            let mut history = slot.history.lock().unwrap_or_else(|e| e.into_inner());
            let mut gens = slot.generations.write().unwrap_or_else(|e| e.into_inner());
            gens.push(gen);
            history.push(GenerationHistory::default());
            gen_info
        };
        self.persist_manifest()?;
        Ok(info)
    }

    fn activate(&self, slot_id: &str, generation: GenerationId) -> Result<SlotStatus, SlotError> {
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
            let Some(entry) = history.get(target_idx as usize) else {
                return Err(SlotError::GenerationNotFound {
                    slot_id: slot_id.to_string(),
                    generation,
                });
            };
            if entry.trapped {
                return Err(SlotError::GenerationTrapped(generation));
            }
            let (active, fallback) = slot.active_and_fallback();
            let next_fallback = if target_idx == active {
                fallback
            } else if active < target_idx {
                active
            } else {
                eligible_ancestor(&history, entry.prior)
            };
            self.journal
                .append(JournalEvent::SlotActivated {
                    slot_id: slot_id.to_string(),
                    generation: target_gen.info.id.as_u64(),
                    previous_generation: (active != target_idx && active != NO_GENERATION)
                        .then_some(active as u64),
                    artifact_sha256: target_gen.info.sha256.clone(),
                })
                .map_err(SlotError::JournalIntent)?;
            if let Some(entry_mut) = history.get_mut(target_idx as usize) {
                entry_mut.prior = next_fallback;
            }
            slot.state
                .store(pack_state(target_idx, next_fallback), Ordering::Release);
        }
        self.persist_manifest()?;
        Ok(slot.status())
    }

    fn rollback(&self, slot_id: &str, reason: &str) -> Result<SlotStatus, SlotError> {
        let slot = self.get_slot(slot_id)?;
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
            let next_fallback = history
                .get(to as usize)
                .map_or(NO_GENERATION, |h| eligible_ancestor(&history, h.prior));
            self.journal
                .append(JournalEvent::SlotRolledBack {
                    slot_id: slot_id.to_string(),
                    from_generation: active as u64,
                    to_generation: to as u64,
                    reason: reason.to_string(),
                })
                .map_err(SlotError::JournalIntent)?;
            slot.state
                .store(pack_state(to, next_fallback), Ordering::Release);
        }
        self.persist_manifest()?;
        Ok(slot.status())
    }

    unsafe fn dispatch(
        &self,
        slot_id: &str,
        ctx: &mut HostCtx,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<i64, DispatchError> {
        let generation = self.active_generation(slot_id).map_err(|err| match err {
            SlotError::NoEligibleGeneration(id) => DispatchError::NoEligibleGeneration(id),
            _ => DispatchError::SlotNotFound(slot_id.to_string()),
        })?;
        let out_ptr = std::ptr::slice_from_raw_parts_mut(out_buf.as_mut_ptr(), out_buf.len());
        unsafe { self.dispatch_snapshot(slot_id, generation, ctx, input, out_ptr, timeout_ms) }
    }

    fn rollback_on_external_trap(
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

    fn slot_status(&self, slot_id: &str) -> Result<SlotStatus, SlotError> {
        let slot = self.get_slot(slot_id)?;
        Ok(slot.status())
    }

    fn generation_info(
        &self,
        slot_id: &str,
        generation: GenerationId,
    ) -> Result<SlotGenerationInfo, SlotError> {
        let slot = self.get_slot(slot_id)?;
        let idx = usize::try_from(generation.as_u64()).map_err(|_| {
            SlotError::GenerationNotFound {
                slot_id: slot_id.to_string(),
                generation,
            }
        })?;
        let gens = slot.generations.read().unwrap_or_else(|e| e.into_inner());
        gens.get(idx)
            .map(|g| g.info.clone())
            .ok_or_else(|| SlotError::GenerationNotFound {
                slot_id: slot_id.to_string(),
                generation,
            })
    }

    fn active_generation_info(&self, slot_id: &str) -> Result<SlotGenerationInfo, SlotError> {
        self.active_generation(slot_id).map(|g| g.info.clone())
    }

    fn list_slots(&self) -> Vec<SlotStatus> {
        let slots = self.slots.read().unwrap_or_else(|e| e.into_inner());
        slots.values().map(|s| s.status()).collect()
    }
}
