//! Minimal zero-LLM Trusted Core orchestration implementation (`[QN7]`, `[QN13]`).

use crate::hostcall::DefaultHostcall;
use crate::journal::DefaultAuditJournal;
use crate::pal::{DefaultExecutableMemory, DefaultTrapDispatcher};
use crate::regression::DefaultRegressionStore;
use crate::slot::DefaultSlotRegistry;
use crate::util::{read_regular_file, sha256_hex, sha256_matches};
use kervex_native_spec::{
    AuditJournalPort, CoreError, DispatchError, ExecutableMemoryPort, GateRequest, GenerationId,
    HostCtx, HostcallContextSnapshot, HostcallLimits, HostcallPort, IsolatedCallConfig,
    IsolatedCallOutcome, JournalEvent, PalError, PalTargetInfo, PromotionResult,
    RegressionStorePort, SlotEntryFn, SlotRegistryPort, SlotStatus, TrapDispatcherPort,
    TrapRegressionTarget, TrustedCorePort, VerificationGatePort,
};
use std::path::Path;
use std::sync::Arc;

pub struct TrustedCore {
    journal: Arc<DefaultAuditJournal>,
    slots: Arc<DefaultSlotRegistry>,
}

impl Default for TrustedCore {
    fn default() -> Self {
        Self::new()
    }
}

impl TrustedCore {
    pub fn new() -> Self {
        let journal = Arc::new(DefaultAuditJournal::new());
        let slots = Arc::new(DefaultSlotRegistry::with_journal(Arc::clone(&journal)));
        Self { journal, slots }
    }

    pub fn with_components(
        journal: Arc<DefaultAuditJournal>,
        slots: Arc<DefaultSlotRegistry>,
    ) -> Self {
        Self { journal, slots }
    }
}

impl TrustedCorePort for TrustedCore {
    fn target(&self) -> PalTargetInfo {
        DefaultExecutableMemory.target_info()
    }

    fn verify_and_promote_slot(
        &self,
        slot_id: &str,
        gate: &dyn VerificationGatePort,
        req: &GateRequest,
    ) -> Result<PromotionResult, CoreError> {
        let mut scoped_req = req.clone();
        if scoped_req.expected_target.is_none() {
            scoped_req.expected_target = Some(self.target().mukoz_routine_target.to_string());
        }

        let report = match gate.verify_candidate(&scoped_req) {
            Ok(rep) => rep,
            Err(err) => {
                if let Some(rep) = err.report() {
                    let _ = self.journal.append(JournalEvent::VerificationRecorded {
                        slot_id: slot_id.to_string(),
                        artifact_sha256: rep.scope.artifact_digest.clone(),
                        contract_digest: Some(rep.scope.contract_digest.clone()),
                        binding_digest: Some(rep.scope.binding_digest.clone()),
                        suite_digest: Some(rep.scope.suite_digest.clone()),
                        target: Some(rep.scope.target.clone()),
                        admission: rep.admission.as_str().to_string(),
                        run_id: rep.run_id.clone(),
                        limitations: rep.limitations.clone(),
                        notes: err.to_string(),
                    });
                }
                return Err(CoreError::Gate(err));
            }
        };

        // Re-read candidate bytes and verify SHA-256 before W^X staging (TOCTOU guard).
        let artifact_path = scoped_req
            .artifact
            .clone()
            .unwrap_or_else(|| Path::new(&report.scope.artifact_path).to_path_buf());
        let code = read_regular_file(&artifact_path)
            .map_err(|e| CoreError::Io(format!("failed to re-read {}: {e}", artifact_path.display())))?;
        let actual_sha = sha256_hex(&code);
        if !sha256_matches(&actual_sha, &report.scope.artifact_digest) {
            return Err(CoreError::ToctouDigestMismatch {
                expected: report.scope.artifact_digest.clone(),
                actual: actual_sha,
            });
        }

        let verification_record = self.journal.append(JournalEvent::VerificationRecorded {
            slot_id: slot_id.to_string(),
            artifact_sha256: actual_sha,
            contract_digest: Some(report.scope.contract_digest.clone()),
            binding_digest: Some(report.scope.binding_digest.clone()),
            suite_digest: Some(report.scope.suite_digest.clone()),
            target: Some(report.scope.target.clone()),
            admission: report.admission.as_str().to_string(),
            run_id: report.run_id.clone(),
            limitations: report.limitations.clone(),
            notes: "accepted within scope".to_string(),
        })?;

        let generation = self.slots.stage(
            slot_id,
            &code,
            &format!("verified run {}", report.run_id),
            Some(report.scope.io_bound),
        )?;
        let status = self.slots.activate(slot_id, generation.id)?;

        Ok(PromotionResult {
            slot_id: slot_id.to_string(),
            generation,
            status,
            report,
            verification_record,
        })
    }

    fn register_slot(&self, slot_id: &str) -> Result<SlotStatus, CoreError> {
        self.slots.register_slot(slot_id).map_err(CoreError::Slot)
    }

    unsafe fn register_slot_with_baseline(
        &self,
        slot_id: &str,
        baseline_fn: SlotEntryFn,
        baseline_description: &str,
    ) -> Result<SlotStatus, CoreError> {
        unsafe {
            self.slots
                .register_slot_with_baseline(slot_id, baseline_fn, baseline_description)
                .map_err(CoreError::Slot)
        }
    }

    fn stage_generation(
        &self,
        slot_id: &str,
        code: &[u8],
        description: &str,
    ) -> Result<kervex_native_spec::SlotGenerationInfo, CoreError> {
        self.slots
            .stage(slot_id, code, description, None)
            .map_err(CoreError::Slot)
    }

    fn activate_generation(
        &self,
        slot_id: &str,
        generation: GenerationId,
    ) -> Result<SlotStatus, CoreError> {
        self.slots
            .activate(slot_id, generation)
            .map_err(CoreError::Slot)
    }

    fn rollback_slot(&self, slot_id: &str, reason: &str) -> Result<SlotStatus, CoreError> {
        self.slots
            .rollback(slot_id, reason)
            .map_err(CoreError::Slot)
    }

    unsafe fn dispatch(
        &self,
        slot_id: &str,
        ctx: &mut HostCtx,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<i64, DispatchError> {
        unsafe { self.slots.dispatch(slot_id, ctx, input, out_buf, timeout_ms) }
    }

    fn dispatch_isolated(
        &self,
        slot_id: &str,
        input: &[u8],
        out_cap: usize,
        cfg: &IsolatedCallConfig,
    ) -> Result<IsolatedCallOutcome, CoreError> {
        let generation = self.slots.active_generation(slot_id).map_err(CoreError::Slot)?;
        let Some(ref raw_bytes) = generation.raw_bytes else {
            return Err(CoreError::Dispatch(DispatchError::Pal(
                PalError::InvalidArgument("cannot run baseline in isolated worker without bytes"),
            )));
        };
        let bounded_cap = crate::slot::verified_out_cap(generation.info.io_bound, input.len(), out_cap)
            .map_err(|e| CoreError::Dispatch(DispatchError::InputOverBound(e)))?;
        match DefaultTrapDispatcher.isolated_call(raw_bytes, input, bounded_cap, cfg) {
            Ok(Ok(outcome)) => Ok(outcome),
            Ok(Err(trap_info)) => Err(CoreError::Dispatch(
                self.slots
                    .rollback_on_external_trap(slot_id, generation.info.id, trap_info),
            )),
            Err(pal_err) => Err(CoreError::Dispatch(DispatchError::Pal(pal_err))),
        }
    }

    unsafe fn dispatch_with_hostcalls(
        &self,
        slot_id: &str,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<(i64, HostcallContextSnapshot), CoreError> {
        let generation = self.slots.active_generation(slot_id).map_err(CoreError::Slot)?;
        let (res, snap) = DefaultHostcall.with_invocation(
            generation.info.id.as_u64(),
            HostcallLimits::default(),
            input,
            out_buf,
            |raw_ctx, raw_out| unsafe {
                self.slots
                    .dispatch_snapshot(slot_id, generation, raw_ctx, input, raw_out, timeout_ms)
            },
        );
        res.map(|status| (status, snap)).map_err(CoreError::Dispatch)
    }

    unsafe fn dispatch_with_regression_capture(
        &self,
        slot_id: &str,
        suite_path: &Path,
        var_name: &str,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<(i64, HostcallContextSnapshot), CoreError> {
        match unsafe { self.dispatch_with_hostcalls(slot_id, input, out_buf, timeout_ms) } {
            Ok(ok) => Ok(ok),
            Err(CoreError::Dispatch(err)) if err.is_runtime_fault() => {
                let _ = DefaultRegressionStore.capture_trap_regression(input, &mut |_| {
                    Ok(TrapRegressionTarget::Writable(
                        suite_path.to_path_buf(),
                        var_name.to_string(),
                    ))
                });
                Err(CoreError::Dispatch(err))
            }
            Err(other) => Err(other),
        }
    }

    fn slot_status(&self, slot_id: &str) -> Result<SlotStatus, CoreError> {
        self.slots.slot_status(slot_id).map_err(CoreError::Slot)
    }

    fn verified_input_bound(&self, slot_id: &str) -> Option<usize> {
        self.slots
            .active_generation(slot_id)
            .ok()
            .and_then(|g| g.info.io_bound)
    }
}

/// Default unit-struct `TrustedCorePort` exposing host target metadata and failing
/// closed for unregistered slots (used by `tests/conformance.rs`).
pub struct DefaultTrustedCore;

impl TrustedCorePort for DefaultTrustedCore {
    fn target(&self) -> PalTargetInfo {
        DefaultExecutableMemory.target_info()
    }

    fn verify_and_promote_slot(
        &self,
        slot_id: &str,
        gate: &dyn VerificationGatePort,
        req: &GateRequest,
    ) -> Result<PromotionResult, CoreError> {
        TrustedCore::new().verify_and_promote_slot(slot_id, gate, req)
    }

    fn register_slot(&self, slot_id: &str) -> Result<SlotStatus, CoreError> {
        TrustedCore::new().register_slot(slot_id)
    }

    unsafe fn register_slot_with_baseline(
        &self,
        slot_id: &str,
        baseline_fn: SlotEntryFn,
        baseline_description: &str,
    ) -> Result<SlotStatus, CoreError> {
        unsafe { TrustedCore::new().register_slot_with_baseline(slot_id, baseline_fn, baseline_description) }
    }

    fn stage_generation(
        &self,
        slot_id: &str,
        code: &[u8],
        description: &str,
    ) -> Result<kervex_native_spec::SlotGenerationInfo, CoreError> {
        TrustedCore::new().stage_generation(slot_id, code, description)
    }

    fn activate_generation(
        &self,
        slot_id: &str,
        generation: GenerationId,
    ) -> Result<SlotStatus, CoreError> {
        TrustedCore::new().activate_generation(slot_id, generation)
    }

    fn rollback_slot(&self, slot_id: &str, reason: &str) -> Result<SlotStatus, CoreError> {
        TrustedCore::new().rollback_slot(slot_id, reason)
    }

    unsafe fn dispatch(
        &self,
        slot_id: &str,
        ctx: &mut HostCtx,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<i64, DispatchError> {
        unsafe { TrustedCore::new().dispatch(slot_id, ctx, input, out_buf, timeout_ms) }
    }

    fn dispatch_isolated(
        &self,
        slot_id: &str,
        input: &[u8],
        out_cap: usize,
        cfg: &IsolatedCallConfig,
    ) -> Result<IsolatedCallOutcome, CoreError> {
        TrustedCore::new().dispatch_isolated(slot_id, input, out_cap, cfg)
    }

    unsafe fn dispatch_with_hostcalls(
        &self,
        slot_id: &str,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<(i64, HostcallContextSnapshot), CoreError> {
        unsafe { TrustedCore::new().dispatch_with_hostcalls(slot_id, input, out_buf, timeout_ms) }
    }

    unsafe fn dispatch_with_regression_capture(
        &self,
        slot_id: &str,
        suite_path: &Path,
        var_name: &str,
        input: &[u8],
        out_buf: &mut [u8],
        timeout_ms: u64,
    ) -> Result<(i64, HostcallContextSnapshot), CoreError> {
        unsafe {
            TrustedCore::new().dispatch_with_regression_capture(
                slot_id,
                suite_path,
                var_name,
                input,
                out_buf,
                timeout_ms,
            )
        }
    }

    fn slot_status(&self, slot_id: &str) -> Result<SlotStatus, CoreError> {
        Err(CoreError::Slot(kervex_native_spec::SlotError::SlotNotFound(
            slot_id.to_string(),
        )))
    }

    fn verified_input_bound(&self, _slot_id: &str) -> Option<usize> {
        None
    }
}
