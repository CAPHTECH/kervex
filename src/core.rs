//! Trusted Core orchestrator for Kervex.
//!
//! Combines the immutable Trusted Computing Base components:
//! - Host PAL target metadata (`PalTargetInfo`)
//! - Crash-safe append-only `AuditJournal`
//! - Atomic `SlotRegistry` with fault-contained dispatch and rollback
//! - Fail-closed `VerificationGate` promotion (`verify_and_promote_slot`)
//! - Pluggable `Box<dyn AgentBackend>` (defaulting to Codex App Server)

use crate::agent::{
    AgentBackend, AgentError, BackendDescriptor, BackendHealth, BackendRegistry, SynthesisRequest,
    SynthesisResponse,
};
use crate::gate::{resolve_artifact_path, sha256_matches, Admission, GateError, GateReport, GateRequest, VerificationGate};
use crate::hostcall::HostcallContext;
use crate::journal::{
    is_valid_sha256_hex, normalize_sha256_hex, sha256_hex, AuditJournal, JournalError,
    JournalEvent, JournalRecord,
};
use crate::pal::{
    self, HostCtx, IsolatedCallConfig, IsolatedCallOutcome, IsolationStatus, PalTargetInfo,
    SlotEntryFn,
};
use crate::regression::{capture_trap_regression, RegressionError, TrapRegressionTarget};
use crate::slot::{
    DispatchError, GenerationId, SlotError, SlotGeneration, SlotRegistry, SlotStatus,
};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

const ZERO_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Unified error type for Trusted Core orchestration operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    Journal(JournalError),
    Slot(SlotError),
    Dispatch(DispatchError),
    Agent(AgentError),
    Gate(GateError),
    Regression(RegressionError),
    ToctouDigestMismatch { expected: String, actual: String },
    Io(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::Journal(err) => write!(f, "journal error: {err}"),
            CoreError::Slot(err) => write!(f, "slot error: {err}"),
            CoreError::Dispatch(err) => write!(f, "dispatch error: {err}"),
            CoreError::Agent(err) => write!(f, "agent error: {err}"),
            CoreError::Gate(err) => write!(f, "verification gate error: {err}"),
            CoreError::Regression(err) => write!(f, "regression capture error: {err}"),
            CoreError::ToctouDigestMismatch { expected, actual } => write!(
                f,
                "TOCTOU artifact SHA-256 mismatch before W^X staging: expected={expected}, actual={actual}"
            ),
            CoreError::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for CoreError {}

impl From<JournalError> for CoreError {
    fn from(err: JournalError) -> Self {
        CoreError::Journal(err)
    }
}

impl From<SlotError> for CoreError {
    fn from(err: SlotError) -> Self {
        CoreError::Slot(err)
    }
}

impl From<DispatchError> for CoreError {
    fn from(err: DispatchError) -> Self {
        CoreError::Dispatch(err)
    }
}

impl From<AgentError> for CoreError {
    fn from(err: AgentError) -> Self {
        CoreError::Agent(err)
    }
}

impl From<GateError> for CoreError {
    fn from(err: GateError) -> Self {
        CoreError::Gate(err)
    }
}

impl From<RegressionError> for CoreError {
    fn from(err: RegressionError) -> Self {
        CoreError::Regression(err)
    }
}

/// Outcome of a successful fail-closed [`TrustedCore::verify_and_promote_slot`] call.
#[derive(Debug, Clone)]
pub struct PromotionResult {
    pub slot_id: String,
    pub generation: Arc<SlotGeneration>,
    pub status: SlotStatus,
    pub report: GateReport,
    pub verification_record: JournalRecord,
}

/// Minimal agent-immutable Trusted Core runtime.
pub struct TrustedCore {
    target: PalTargetInfo,
    journal: Arc<AuditJournal>,
    slots: SlotRegistry,
    backend_registry: BackendRegistry,
    agent: Box<dyn AgentBackend>,
    /// Per promoted `(slot, generation)`: the input bound of the contract it was verified
    /// against, fixed at promotion (see [`Self::verified_input_bound`]).
    input_bounds: Mutex<BTreeMap<(String, u64), usize>>,
}

impl TrustedCore {
    /// Initialize a `TrustedCore` persisted under `state_dir` using the default
    /// synthesis agent backend (**Codex App Server**).
    pub fn new(state_dir: impl AsRef<Path>) -> Result<Self, CoreError> {
        let backend_registry = BackendRegistry::new();
        let agent = backend_registry.create_default();
        Self::with_registry_and_backend(state_dir, backend_registry, agent)
    }

    /// Initialize a `TrustedCore` with an explicit [`AgentBackend`] implementation.
    pub fn with_backend(
        state_dir: impl AsRef<Path>,
        agent: Box<dyn AgentBackend>,
    ) -> Result<Self, CoreError> {
        Self::with_registry_and_backend(state_dir, BackendRegistry::new(), agent)
    }

    /// Initialize a `TrustedCore` selecting a backend by name or alias
    /// (`"codex"`, `"codex-app-server"`, `"claude"`, `"claude-code"`, `"agy"`).
    pub fn with_backend_name(
        state_dir: impl AsRef<Path>,
        backend_name: &str,
    ) -> Result<Self, CoreError> {
        let backend_registry = BackendRegistry::new();
        let agent = backend_registry.create_by_name(backend_name)?;
        Self::with_registry_and_backend(state_dir, backend_registry, agent)
    }

    fn with_registry_and_backend(
        state_dir: impl AsRef<Path>,
        backend_registry: BackendRegistry,
        agent: Box<dyn AgentBackend>,
    ) -> Result<Self, CoreError> {
        let target = pal::target_info();
        let journal = Arc::new(AuditJournal::open(state_dir)?);
        let slots = SlotRegistry::new(Arc::clone(&journal));
        Ok(Self {
            target,
            journal,
            slots,
            backend_registry,
            agent,
            input_bounds: Mutex::default(),
        })
    }

    /// Host PAL target metadata (`macos-aarch64` or `linux-x86_64`).
    pub fn target(&self) -> PalTargetInfo {
        self.target
    }

    /// Crash-safe append-only Audit & Rollback Journal.
    pub fn journal(&self) -> &Arc<AuditJournal> {
        &self.journal
    }

    /// Peripheral Slot Registry & Generation Table.
    pub fn slots(&self) -> &SlotRegistry {
        &self.slots
    }

    /// Active synthesis agent backend.
    pub fn agent(&self) -> &dyn AgentBackend {
        self.agent.as_ref()
    }

    /// Replace the active synthesis agent backend.
    pub fn set_agent(&mut self, agent: Box<dyn AgentBackend>) {
        self.agent = agent;
    }

    /// Switch the active synthesis agent backend by registered name or alias.
    pub fn select_agent_by_name(&mut self, name: &str) -> Result<(), CoreError> {
        let next = self.backend_registry.create_by_name(name)?;
        self.agent = next;
        Ok(())
    }

    /// Access the backend registry (e.g. to register custom backends).
    pub fn backend_registry(&self) -> &BackendRegistry {
        &self.backend_registry
    }

    /// Mutable access to the backend registry for registering custom adapters.
    pub fn backend_registry_mut(&mut self) -> &mut BackendRegistry {
        &mut self.backend_registry
    }

    /// List descriptors and local availability probes for all registered backends.
    pub fn list_backends(&self) -> Vec<BackendDescriptor> {
        self.backend_registry.list()
    }

    /// Probe the currently selected synthesis agent backend.
    pub fn probe_agent(&self) -> BackendHealth {
        self.agent.probe()
    }

    /// Invoke the active synthesis agent backend for a Peripheral Slot proposal.
    pub fn propose_synthesis(
        &self,
        req: &SynthesisRequest,
    ) -> Result<SynthesisResponse, CoreError> {
        self.agent.synthesize(req).map_err(CoreError::Agent)
    }

    /// Record a `mukoz` verification gate verdict in the Audit Journal.
    pub fn record_verification(
        &self,
        slot_id: impl Into<String>,
        artifact_sha256: impl Into<String>,
        admission: impl Into<String>,
        run_id: impl Into<String>,
        notes: impl Into<String>,
    ) -> Result<JournalRecord, CoreError> {
        let rec = self.journal.append(JournalEvent::VerificationRecorded {
            slot_id: slot_id.into(),
            artifact_sha256: artifact_sha256.into(),
            contract_digest: None,
            binding_digest: None,
            suite_digest: None,
            target: Some(self.target.mukoz_routine_target.to_string()),
            admission: admission.into(),
            run_id: run_id.into(),
            limitations: Vec::new(),
            notes: notes.into(),
        })?;
        Ok(rec)
    }

    /// Fail-closed Phase 2 admission & promotion pipeline:
    ///
    /// 1. Runs `gate.verify_candidate(req)` (never `--fail-fast` for promotion), enforcing
    ///    host PAL target parity (`self.target.mukoz_routine_target`).
    /// 2. Records a `JournalEvent::VerificationRecorded` entry with full `scope` provenance
    ///    on **every** outcome (`ACCEPT_WITHIN_SCOPE`, `REJECT`, `HOLD`, load error, digest
    ///    mismatch, target mismatch, or attestation failure).
    /// 3. On any non-`ACCEPT_WITHIN_SCOPE` or integrity failure, returns `Err` **before**
    ///    touching `pal::mem` (leaving the active slot generation untouched).
    /// 4. Re-reads candidate bytes from disk and re-verifies SHA-256 against
    ///    `report.scope.artifact_digest` (TOCTOU guard) before staging into `W^X` memory
    ///    and atomically swapping the active generation.
    pub fn verify_and_promote_slot(
        &self,
        slot_id: &str,
        gate: &VerificationGate,
        req: &GateRequest,
    ) -> Result<PromotionResult, CoreError> {
        let mut effective_req = req.clone();
        if effective_req.expected_target.is_none() {
            effective_req.expected_target = Some(self.target.mukoz_routine_target.to_string());
        }

        let fallback_disk_sha = effective_req
            .artifact
            .as_deref()
            .and_then(|p| crate::gate::read_regular_file(p).ok())
            .map(|bytes| sha256_hex(&bytes));

        let report = match gate.verify_candidate(&effective_req) {
            Ok(report) => report,
            Err(gate_err) => {
                let _ = self.record_gate_outcome(
                    slot_id,
                    gate_err.report(),
                    gate_err.error_code(),
                    fallback_disk_sha.as_deref(),
                    &gate_err.to_string(),
                );
                return Err(CoreError::Gate(gate_err));
            }
        };

        // Defense-in-depth checks before touching executable memory.
        if report.admission != Admission::AcceptWithinScope {
            let err = GateError::AdmissionDenied {
                admission: report.admission,
                report: Box::new(report.clone()),
            };
            let _ = self.record_gate_outcome(
                slot_id,
                Some(&report),
                err.error_code(),
                fallback_disk_sha.as_deref(),
                &err.to_string(),
            );
            return Err(CoreError::Gate(err));
        }

        if report.scope.target != self.target.mukoz_routine_target {
            let err = GateError::TargetMismatch {
                expected: self.target.mukoz_routine_target.to_string(),
                actual: report.scope.target.clone(),
                report: Box::new(report.clone()),
            };
            let _ = self.record_gate_outcome(
                slot_id,
                Some(&report),
                err.error_code(),
                fallback_disk_sha.as_deref(),
                &err.to_string(),
            );
            return Err(CoreError::Gate(err));
        }

        // Resolve candidate path, re-read bytes, and re-verify SHA-256 (TOCTOU guard).
        let artifact_path = resolve_artifact_path(&effective_req, &report.scope.artifact_path)
            .inspect_err(|err| {
                let _ = self.record_gate_outcome(
                    slot_id,
                    Some(&report),
                    err.error_code(),
                    fallback_disk_sha.as_deref(),
                    &err.to_string(),
                );
            })?;
        let bytes = crate::gate::read_regular_file(&artifact_path).map_err(|e| {
            let msg = format!(
                "failed to read verified artifact {} for staging: {e}",
                artifact_path.display()
            );
            let _ = self.record_gate_outcome(
                slot_id,
                Some(&report),
                "IO_ERROR",
                fallback_disk_sha.as_deref(),
                &msg,
            );
            CoreError::Io(msg)
        })?;

        let actual_sha = sha256_hex(&bytes);
        if !sha256_matches(&actual_sha, &report.scope.artifact_digest) {
            let expected_sha = normalize_sha256_hex(&report.scope.artifact_digest).to_string();
            let note = format!(
                "TOCTOU digest mismatch before W^X staging: expected={expected_sha}, actual={actual_sha}"
            );
            let _ = self.record_gate_outcome(
                slot_id,
                Some(&report),
                "TOCTOU_DIGEST_MISMATCH",
                Some(&actual_sha),
                &note,
            );
            return Err(CoreError::ToctouDigestMismatch {
                expected: expected_sha,
                actual: actual_sha,
            });
        }

        let notes = format!(
            "verified by {} (cases {}/{}, release_authorized={})",
            gate.driver().name(),
            report.scope.cases_completed,
            report.scope.cases_planned,
            report.release_authorized
        );
        let verification_record = self.record_gate_outcome(
            slot_id,
            Some(&report),
            report.admission.as_str(),
            Some(&actual_sha),
            &notes,
        )?;

        let desc = format!(
            "mukoz verified run={} contract={}",
            report.run_id, report.scope.contract_id
        );
        let input_bound = crate::gate::parse_suite_metadata(&effective_req.suite)
            .ok()
            .and_then(|meta| meta.contract)
            .and_then(|contract| crate::gate::read_regular_text(&contract).ok())
            .and_then(|text| contract_min_max_len(&text));
        let generation = self.slots.stage_and_activate(slot_id, &bytes, desc)?;
        if let Some(bound) = input_bound {
            self.input_bounds
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((slot_id.to_string(), generation.id.as_u64()), bound);
        }
        let status = self.slots.slot_status(slot_id)?;

        Ok(PromotionResult {
            slot_id: slot_id.to_string(),
            generation,
            status,
            report,
            verification_record,
        })
    }

    fn record_gate_outcome(
        &self,
        slot_id: &str,
        report: Option<&GateReport>,
        admission: &str,
        fallback_sha: Option<&str>,
        notes: &str,
    ) -> Result<JournalRecord, CoreError> {
        let (artifact_sha256, contract_digest, binding_digest, suite_digest, target, run_id, limitations) =
            if let Some(rep) = report {
                let norm_scope_sha = normalize_sha256_hex(&rep.scope.artifact_digest);
                let sha = if is_valid_sha256_hex(norm_scope_sha) {
                    norm_scope_sha.to_string()
                } else if let Some(disk) = rep.disk_artifact_sha256.as_deref() {
                    let norm_disk = normalize_sha256_hex(disk);
                    if is_valid_sha256_hex(norm_disk) {
                        norm_disk.to_string()
                    } else {
                        ZERO_SHA256.to_string()
                    }
                } else if let Some(fb) = fallback_sha.filter(|s| is_valid_sha256_hex(s)) {
                    fb.to_string()
                } else {
                    ZERO_SHA256.to_string()
                };

                (
                    sha,
                    non_empty(&rep.scope.contract_digest),
                    non_empty(&rep.scope.binding_digest),
                    non_empty(&rep.scope.suite_digest),
                    non_empty(&rep.scope.target),
                    rep.run_id.clone(),
                    rep.limitations.clone(),
                )
            } else {
                let sha = fallback_sha
                    .map(normalize_sha256_hex)
                    .filter(|s| is_valid_sha256_hex(s))
                    .unwrap_or(ZERO_SHA256)
                    .to_string();
                (
                    sha,
                    None,
                    None,
                    None,
                    Some(self.target.mukoz_routine_target.to_string()),
                    String::new(),
                    Vec::new(),
                )
            };

        let rec = self.journal.append(JournalEvent::VerificationRecorded {
            slot_id: slot_id.to_string(),
            artifact_sha256,
            contract_digest,
            binding_digest,
            suite_digest,
            target,
            admission: admission.to_string(),
            run_id,
            limitations,
            notes: notes.to_string(),
        })?;
        Ok(rec)
    }

    /// Register a Peripheral Slot with the default safe-mode baseline (`gen-0`).
    pub fn register_slot(&self, slot_id: impl Into<String>) -> Result<SlotStatus, CoreError> {
        self.slots.register_slot(slot_id).map_err(CoreError::Slot)
    }

    /// Register a Peripheral Slot with a custom safe-mode baseline (`gen-0`).
    /// # Safety
    /// The supplied function must meet [`SlotRegistry::register_slot_with_baseline`]'s
    /// native, non-unwinding contract, including for isolated baseline dispatch.
    /// ```compile_fail,E0133
    /// # use kervex::{core::TrustedCore, pal::HostCtx};
    /// extern "C" fn unchecked(_: *mut HostCtx, _: *const u8, _: usize, _: *mut u8, _: usize) -> i64 { 0 }
    /// fn register(core: &TrustedCore) { let _ = core.register_slot_with_baseline("slot", unchecked, "unchecked"); }
    /// ```
    pub unsafe fn register_slot_with_baseline(
        &self,
        slot_id: impl Into<String>,
        baseline_fn: SlotEntryFn,
        baseline_description: impl Into<String>,
    ) -> Result<SlotStatus, CoreError> {
        self.slots
            .register_slot_with_baseline(slot_id, baseline_fn, baseline_description)
            .map_err(CoreError::Slot)
    }

    /// Stage and seal (`W^X`) a new immutable generation for `slot_id`.
    pub fn stage_generation(
        &self,
        slot_id: &str,
        code: &[u8],
        description: impl Into<String>,
    ) -> Result<Arc<SlotGeneration>, CoreError> {
        self.slots
            .stage(slot_id, code, description)
            .map_err(CoreError::Slot)
    }

    /// Atomically activate a previously staged generation.
    pub fn activate_generation(
        &self,
        slot_id: &str,
        generation: GenerationId,
    ) -> Result<SlotStatus, CoreError> {
        self.slots
            .activate(slot_id, generation)
            .map_err(CoreError::Slot)
    }

    /// Stage, seal (`W^X`), and atomically activate a new generation.
    pub fn stage_and_activate(
        &self,
        slot_id: &str,
        code: &[u8],
        description: impl Into<String>,
    ) -> Result<Arc<SlotGeneration>, CoreError> {
        self.slots
            .stage_and_activate(slot_id, code, description)
            .map_err(CoreError::Slot)
    }

    /// Manually roll back `slot_id` atomically to its last-known-good generation.
    pub fn rollback_slot(
        &self,
        slot_id: &str,
        reason: impl Into<String>,
    ) -> Result<SlotStatus, CoreError> {
        self.slots
            .rollback(slot_id, reason)
            .map_err(CoreError::Slot)
    }

    /// Execute the active generation of `slot_id` inside `pal_trap` + `pal_abi`.
    /// A fault selects an eligible older generation only if this snapshot is
    /// still active; otherwise reports superseded/disabled state explicitly.
    ///
    /// # Safety
    /// The caller must uphold [`SlotRegistry::dispatch`]'s native ABI, memory,
    /// and callback contract for the chosen image (including across activation).
    /// ```compile_fail,E0133
    /// # use kervex::{core::TrustedCore, pal::HostCtx};
    /// fn invoke(core: &TrustedCore, ctx: &mut HostCtx) {
    ///     let _ = core.dispatch("slot", ctx, &[], &mut [], 100);
    /// }
    /// ```
    pub unsafe fn dispatch(
        &self,
        slot_id: &str,
        ctx: &mut HostCtx,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<i64, DispatchError> {
        self.slots.dispatch(slot_id, ctx, input, out_buf, timeout_ms)
    }

    /// Execute the active generation of `slot_id` inside an OS-isolated worker child
    /// (`pal::trap::isolated_call`: Seatbelt deny-default on `macos-aarch64`,
    /// `seccomp` strict mode on `linux-x86_64`, closed FDs, rlimits, and watchdog).
    ///
    /// Worker faults use SlotRegistry recovery: record the fault, select an
    /// eligible older generation, and emit SlotRolledBack only for a real switch.
    /// A stale fault is reported as superseded; absence of an eligible generation
    /// disables dispatch. A trusted baseline runs in-process only when
    /// `require_sandbox` is false; requesting sandboxing rejects it before execution.
    pub fn dispatch_isolated(
        &self,
        slot_id: &str,
        input: &[u8],
        out_cap: usize,
        cfg: &IsolatedCallConfig,
    ) -> Result<IsolatedCallOutcome, CoreError> {
        cfg.validate()
            .map_err(|e| CoreError::Slot(SlotError::Pal(e)))?;
        let active_gen = self.slots.active_generation(slot_id)?;
        let Some(code_bytes) = active_gen.raw_bytes() else {
            if cfg.require_sandbox {
                return Err(CoreError::Slot(SlotError::Pal(pal::PalError::InvalidArgument(
                    "trusted baseline executes in-process and cannot satisfy require_sandbox",
                ))));
            }
            // Safe-mode baseline (gen-0) is a Trusted Core function, not raw untrusted code.
            let mut ctx = HostCtx::empty();
            let mut buf = vec![0u8; out_cap.min(cfg.max_output_bytes)];
            // SAFETY: registration either installed the known built-in baseline
            // or required the caller to attest the custom baseline contract.
            let status = unsafe { self
                .slots
                .dispatch_snapshot(
                    slot_id, active_gen, &mut ctx, (input, buf.as_mut_slice()), cfg.timeout_ms,
                ) }
                .map_err(CoreError::Dispatch)?;
            buf.truncate(pal::status_output_len(status, buf.len()));
            return Ok(IsolatedCallOutcome {
                status,
                output: buf,
                isolation: IsolationStatus {
                    worker_process: false,
                    sandbox_mechanism: "baseline-inproc",
                    sandbox_applied: false,
                    fds_closed: false,
                    rlimits_applied: false,
                },
            });
        };

        let result = pal::trap::isolated_call(code_bytes, input, out_cap, cfg)
            .map_err(|e| CoreError::Slot(SlotError::Pal(e)))?;

        match result {
            Ok(outcome) => Ok(outcome),
            Err(trap_info) => {
                let err = self
                    .slots
                    .rollback_on_external_trap(slot_id, active_gen.id, trap_info);
                Err(CoreError::Dispatch(err))
            }
        }
    }

    /// Execute the active generation of `slot_id` with a bounded [`HostcallContext`]
    /// wired into `HostCtx`, returning both the slot's return status and any captured
    /// sanitized hostcall logs and metrics.
    ///
    /// # Safety
    /// The caller must ensure the selected native image satisfies the ABI,
    /// memory and non-unwinding trap contract. This method supplies and validates
    /// the default hostcall context and buffers, not the machine code itself.
    pub unsafe fn dispatch_with_hostcalls(
        &self,
        slot_id: &str,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<(i64, HostcallContext), CoreError> {
        let generation = self.slots.active_generation(slot_id)?;
        let mut hc = HostcallContext::new(generation.id.as_u64());
        let ret = crate::hostcall::with_invocation(&mut hc, input, out_buf, |host_ctx, out_buf| {
            self.slots.dispatch_snapshot(slot_id, generation, host_ctx, (input, out_buf), timeout_ms)
        }).map_err(CoreError::Dispatch)?;
        Ok((ret, hc))
    }

    /// Execute the active generation of `slot_id` with a bounded [`HostcallContext`],
    /// and on every actual runtime fault (rollback, superseded or no-fallback),
    /// monotonically append `input` into `[generate.vars.<var_name>] values` in `suite_path`
    /// via `pal::fs::atomic_write` before returning the structured fault error.
    ///
    /// # Safety
    /// Same image requirements as [`Self::dispatch_with_hostcalls`].
    pub unsafe fn dispatch_with_regression_capture(
        &self,
        slot_id: &str,
        suite_path: &Path,
        var_name: &str,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<(i64, HostcallContext), CoreError> {
        match self.dispatch_with_hostcalls(slot_id, input, out_buf, timeout_ms) {
            Ok(ok) => Ok(ok),
            Err(CoreError::Dispatch(err)) if err.is_runtime_fault() => {
                capture_trap_regression(input, |_| {
                    Ok(TrapRegressionTarget::Writable(suite_path.into(), var_name.into()))
                })?;
                Err(CoreError::Dispatch(err))
            }
            Err(other) => Err(other),
        }
    }

    /// Query current active/fallback status of `slot_id`.
    pub fn slot_status(&self, slot_id: &str) -> Result<SlotStatus, CoreError> {
        self.slots.slot_status(slot_id).map_err(CoreError::Slot)
    }

    /// The longest byte operand the contract of `slot_id`'s active generation covered,
    /// read when [`Self::verify_and_promote_slot`] promoted it. `None` for a generation
    /// staged without verification or whose contract declares no usable `max_len`.
    pub fn verified_input_bound(&self, slot_id: &str) -> Option<usize> {
        let generation = self.slots.slot_status(slot_id).ok()?.active_generation.as_u64();
        self.input_bounds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(slot_id.to_string(), generation))
            .copied()
    }
}

/// The smallest `max_len` any operand of `contract_toml` declares (`None` if absent,
/// zero, or unparsable): the longest byte operand its verification covered.
fn contract_min_max_len(contract_toml: &str) -> Option<usize> {
    crate::toml::toml_leaf_assignments(contract_toml)
        .ok()?
        .into_iter()
        .filter(|a| a.path.last().is_some_and(|key| key == "max_len"))
        .map(|a| a.value.parse::<usize>().ok().filter(|&n| n > 0))
        .min()?
}

fn non_empty(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::BackendKind;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_state_dir(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-core-test-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn native_seven() -> &'static [u8] {
        #[cfg(target_arch = "aarch64")]
        { &[0xe0, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6] }
        #[cfg(target_arch = "x86_64")]
        { &[0xb8, 7, 0, 0, 0, 0xc3] }
    }

    #[test]
    fn deterministic_snapshot_handoff_covers_hostcalls_and_isolated_baseline() {
        for isolated in [false, true] {
            let dir = temp_state_dir("snapshot-handoff");
            let core = Arc::new(TrustedCore::new(&dir).unwrap());
            core.register_slot("test").unwrap();
            let generation = core.stage_generation("test", native_seven(), "seven").unwrap();
            let activate = core.clone();
            crate::slot::AFTER_SNAPSHOT.with(|hook| hook.set(move || {
                activate.activate_generation("test", generation.id).unwrap();
            }));
            if isolated {
                let result = core.dispatch_isolated("test", &[], 0, &Default::default()).unwrap();
                assert_eq!(result.status, 0, "must execute retained baseline, not new gen-1");
                assert!(!result.isolation.worker_process);
            } else {
                let (status, context) = unsafe { core.dispatch_with_hostcalls("test", &[], &mut [], 100) }.unwrap();
                assert_eq!(status, 0);
                assert_eq!(context.generation_id(), 0);
            }
            assert_eq!(core.slot_status("test").unwrap().active_generation.0, 1);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn staging_wait_does_not_hold_dispatch_or_recovery_locks() {
        use std::sync::mpsc;
        use std::time::Duration;
        let dir = temp_state_dir("staging-availability");
        let core = Arc::new(TrustedCore::new(&dir).unwrap());
        core.register_slot("test").unwrap();
        core.stage_and_activate("test", native_seven(), "active").unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let writer = core.clone();
        let staging = std::thread::spawn(move || {
            // Pause inside the actual append, after its write and before sync.
            crate::journal::BEFORE_APPEND_SYNC.with(|hook| hook.set(move || {
                entered_tx.send(()).unwrap();
                resume_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            }));
            writer.stage_generation("test", native_seven(), "pending").unwrap();
        });
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let (progress_tx, progress_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let reader = core.clone();
        let dispatch = std::thread::spawn(move || {
            let value = unsafe { reader.dispatch("test", &mut HostCtx::empty(), &[], &mut [], 100) }.unwrap();
            let observer = reader.clone();
            crate::slot::AFTER_FAULT_PUBLICATION.with(|hook| hook.set(move || {
                let status = observer.slot_status("test").unwrap();
                progress_tx.send((value, status.active_generation)).unwrap();
            }));
            let error = reader.slots().rollback_on_external_trap("test", GenerationId(1), pal::TrapInfo {
                kind: pal::TrapKind::Ill, fault_addr: 0, fault_pc: 1,
            });
            done_tx.send(error).unwrap();
        });
        let progress = progress_rx.recv_timeout(Duration::from_secs(2));
        let still_journaling = matches!(done_rx.try_recv(), Err(mpsc::TryRecvError::Empty));
        // Always release/join probes before asserting, including on an old locking bug.
        resume_tx.send(()).unwrap();
        staging.join().unwrap(); dispatch.join().unwrap();
        assert_eq!(progress.expect("without a competing transition, staging must not hold publication locks"), (7, GenerationId::BASELINE));
        assert!(still_journaling, "publication is distinct from completion of the fault append");
        assert!(matches!(done_rx.recv().unwrap(), DispatchError::TrappedAndRolledBack { .. }));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn post_write_sync_failure_is_an_indeterminate_intent_not_publication() {
        let dir = temp_state_dir("post-write-error");
        let core = Arc::new(TrustedCore::new(&dir).unwrap());
        core.register_slot("test").unwrap();
        let generation = core.stage_generation("test", native_seven(), "seven").unwrap();
        let observed = Arc::new(AtomicU64::new(u64::MAX));
        let observer = core.clone();
        let seen = observed.clone();
        crate::journal::BEFORE_APPEND_SYNC.with(|hook| hook.set(move || {
            seen.store(observer.slot_status("test").unwrap().active_generation.0, Ordering::SeqCst);
        }));
        crate::journal::FAIL_APPEND_SYNC.with(|flag| flag.set(true));
        let error = core.activate_generation("test", generation.id).unwrap_err();
        let written = std::fs::read_to_string(core.journal().journal_path()).unwrap();
        assert!(written.contains("SlotActivated"), "a complete intent escaped before sync failed");
        assert!(error.to_string().contains("may have been written"));
        assert_eq!(observed.load(Ordering::SeqCst), 0, "no transient publication while sync is pending");
        assert_eq!(core.slot_status("test").unwrap().active_generation.0, 0);
        // F6: a complete line consumes its sequence even if sync failed and
        // publication did not occur. Retry on the same live journal handle.
        let before_retry = AuditJournal::reload(&dir).unwrap().records();
        let escaped = before_retry.last().unwrap();
        assert!(matches!(escaped.event, JournalEvent::SlotActivated { generation: 1, .. }));
        assert_eq!(core.journal().len() + 1, before_retry.len());
        let status = core.activate_generation("test", generation.id).unwrap();
        assert_eq!(status.active_generation, generation.id);
        let after_retry = AuditJournal::reload(&dir).unwrap().records();
        let (last, prefix) = after_retry.split_last().unwrap();
        assert_eq!(prefix.len(), before_retry.len());
        for (record, previous) in prefix.iter().zip(&before_retry) {
            assert_eq!(record.to_json_line(), previous.to_json_line());
        }
        assert_eq!(last.seq, escaped.seq + 1);
        assert!(matches!(last.event, JournalEvent::SlotActivated { generation: 1, .. }));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_trusted_core_defaults_to_codex_app_server() {
        let dir = temp_state_dir("default-agent");
        let mut core = TrustedCore::new(&dir).expect("init core");
        assert_eq!(core.agent().kind(), BackendKind::CodexAppServer);
        assert_eq!(core.target().pal_id, pal::target_info().pal_id);

        core.select_agent_by_name("claude")
            .expect("switch to claude");
        assert_eq!(core.agent().kind(), BackendKind::ClaudeCode);

        core.select_agent_by_name("agy").expect("switch to agy");
        assert_eq!(core.agent().kind(), BackendKind::Agy);

        core.select_agent_by_name("codex")
            .expect("switch back to codex");
        assert_eq!(core.agent().kind(), BackendKind::CodexAppServer);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
