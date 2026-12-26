//! Phase A empty stub (Hole) for `kervex-native`.
//!
//! All `[QN1]`–`[QN14]` design decisions are locked in `kervex-native-spec`.
//! ZERO implementation logic is permitted during Phase A (Architect Mode).

use kervex_core_spec::TwinError;
use kervex_native_spec::{
    AttestationReport, AttestationRequirement, AttestationScope, AuditError, AuditJournalPort,
    AuditReport, AuditToolPort, BundleExportRequest, BundleImportReport, BundleImportRequest,
    BundleManifest, BundleVerifyReport, CodeRegionPort, CoreError, CounterexampleDiagnostic,
    DataRegionPort, DispatchError, ExecutableMemoryPort, GateError, GateReport, GateRequest,
    GenerationId, HostCtx, HostcallContextSnapshot, HostcallLimits, HostcallPort, HostcallTable,
    IsolatedCallConfig, IsolatedCallOutcome, JournalError, JournalEvent, JournalRecord,
    LinkManifest, LinkedAssemblyPort, LinkedError, OptimizeReport, OverlayError, OverlayPort,
    PalError, PalTargetInfo, PromotionResult, QualificationReport, RawModeGuardPort,
    RegressionAppendOutcome, RegressionError, RegressionStorePort, RegressionValue, ReplayReport,
    SfiReport, SlotEntryFn, SlotError, SlotGenerationInfo, SlotManifestSnapshot,
    SlotRegistryPort, SlotStatus, SlotSyncStatus, SuiteMetadata, TrapDispatcherPort, TrapInfo,
    TrapRegressionTarget, TrustedCorePort, TtyPort, VerificationGatePort,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub struct DefaultCodeRegion;

impl CodeRegionPort for DefaultCodeRegion {
    fn base_addr(&self) -> usize {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement W^X CodeRegion after finalizing PAL mode")
    }
    fn size(&self) -> usize {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement W^X CodeRegion after finalizing PAL mode")
    }
    fn is_writable(&self) -> bool {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement W^X CodeRegion after finalizing PAL mode")
    }
    fn is_executable(&self) -> bool {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement W^X CodeRegion after finalizing PAL mode")
    }
    fn has_guard_pages(&self) -> bool {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement W^X CodeRegion after finalizing PAL mode")
    }
    fn platform_flags(&self) -> i32 {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement W^X CodeRegion after finalizing PAL mode")
    }
    fn write(&mut self, _offset: usize, _bytes: &[u8]) -> Result<(), PalError> {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement W^X CodeRegion write")
    }
    fn seal_rx(&mut self) -> Result<(), PalError> {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement W^X seal_rx (+ I-cache sync)")
    }
    fn free(&mut self) -> Result<(), PalError> {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement idempotent free")
    }
    fn entry_fn_at(&self, _offset: usize) -> Result<SlotEntryFn, PalError> {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement entry_fn_at")
    }
}

pub struct DefaultDataRegion;

impl DataRegionPort for DefaultDataRegion {
    fn base_addr(&self) -> usize {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement DataRegion")
    }
    fn size(&self) -> usize {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement DataRegion")
    }
    fn is_writable(&self) -> bool {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement DataRegion")
    }
    fn write(&mut self, _offset: usize, _bytes: &[u8]) -> Result<(), PalError> {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement DataRegion write")
    }
    fn seal_ro(&mut self) -> Result<(), PalError> {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement DataRegion seal_ro")
    }
    fn unseal_rw(&mut self) -> Result<(), PalError> {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement DataRegion unseal_rw")
    }
    fn free(&mut self) -> Result<(), PalError> {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement DataRegion free")
    }
    fn as_slice(&self) -> &[u8] {
        todo!("ASSUMPTION_NEEDED: [QN1] Implement DataRegion as_slice")
    }
}

pub struct DefaultExecutableMemory;

impl ExecutableMemoryPort for DefaultExecutableMemory {
    type CodeRegion = DefaultCodeRegion;
    type DataRegion = DefaultDataRegion;

    fn target_info(&self) -> PalTargetInfo {
        todo!("ASSUMPTION_NEEDED: [QN1] Return host PalTargetInfo")
    }
    fn page_size(&self) -> usize {
        todo!("ASSUMPTION_NEEDED: [QN1] Return OS page size")
    }
    fn alloc_code_rw(&self, _hint_addr: usize, _size: usize) -> Result<Self::CodeRegion, PalError> {
        todo!("ASSUMPTION_NEEDED: [QN1] Allocate RW code region")
    }
    fn alloc_data_rw(&self, _hint_addr: usize, _size: usize) -> Result<Self::DataRegion, PalError> {
        todo!("ASSUMPTION_NEEDED: [QN1] Allocate RW data region")
    }
}

pub struct DefaultTrapDispatcher;

impl TrapDispatcherPort for DefaultTrapDispatcher {
    unsafe fn trap_run<F, T>(&self, _timeout_ms: u64, _f: F) -> Result<T, PalError>
    where
        F: FnOnce() -> T,
    {
        todo!("ASSUMPTION_NEEDED: [QN2] Implement SA_ONSTACK trap recovery after F8/R10a sign-off")
    }

    fn isolated_call(
        &self,
        _code_bytes: &[u8],
        _input: &[u8],
        _out_cap: usize,
        _cfg: &IsolatedCallConfig,
    ) -> Result<Result<IsolatedCallOutcome, TrapInfo>, PalError> {
        todo!("ASSUMPTION_NEEDED: [QN2] Implement isolated worker call")
    }
}

pub struct DefaultRawModeGuard;

impl RawModeGuardPort for DefaultRawModeGuard {}

pub struct DefaultTty;

impl TtyPort for DefaultTty {
    type RawGuard = DefaultRawModeGuard;

    fn is_stdin_tty(&self) -> bool {
        todo!("ASSUMPTION_NEEDED: [QN3] Implement is_stdin_tty")
    }
    fn enter_raw_mode(&self) -> Result<Option<Self::RawGuard>, PalError> {
        todo!("ASSUMPTION_NEEDED: [QN3] Implement enter_raw_mode")
    }
    fn terminal_columns(&self) -> Option<usize> {
        todo!("ASSUMPTION_NEEDED: [QN3] Implement terminal_columns")
    }
}

pub struct DefaultHostcall;

impl HostcallPort for DefaultHostcall {
    fn default_table(&self) -> &'static HostcallTable {
        todo!("ASSUMPTION_NEEDED: [QN7] Expose static C-ABI HostcallTable")
    }
    fn sanitize_untrusted_bytes(&self, _bytes: &[u8], _max_bytes: usize) -> String {
        todo!("ASSUMPTION_NEEDED: [QN7] Implement control-byte escaping sanitizer")
    }
    fn with_invocation<R>(
        &self,
        _generation_id: u64,
        _limits: HostcallLimits,
        _input: &[u8],
        _output: &mut [u8],
        _f: impl FnOnce(&mut HostCtx, *mut [u8]) -> R,
    ) -> (R, HostcallContextSnapshot) {
        todo!("ASSUMPTION_NEEDED: [QN7] Implement scoped hostcall invocation")
    }
}

pub struct DefaultAuditJournal;

impl DefaultAuditJournal {
    pub fn new() -> Self {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }
}

impl Default for DefaultAuditJournal {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditJournalPort for DefaultAuditJournal {
    fn validate_inspection_path(&self, _state_dir: &Path) -> Result<(), JournalError> {
        todo!("ASSUMPTION_NEEDED: [QN8] Implement read-only inspection path validation")
    }
    fn reload_readonly(&self, _state_dir: &Path) -> Result<Vec<JournalRecord>, JournalError> {
        todo!("ASSUMPTION_NEEDED: [QN8] Implement lock-free read-only journal reload")
    }
    fn open_rw(&self, _state_dir: &Path) -> Result<(), JournalError> {
        todo!("ASSUMPTION_NEEDED: [QN8] Implement RW journal open with lock and tail repair")
    }
    fn append(&self, _event: JournalEvent) -> Result<JournalRecord, JournalError> {
        todo!("ASSUMPTION_NEEDED: [QN8] Implement monotonic durable journal append")
    }
    fn records(&self) -> Vec<JournalRecord> {
        todo!("ASSUMPTION_NEEDED: [QN8] Return validated journal records")
    }
    fn records_for_slot(&self, _slot_id: &str) -> Vec<JournalRecord> {
        todo!("ASSUMPTION_NEEDED: [QN8] Filter journal records by slot_id")
    }
    fn last_seq(&self) -> u64 {
        todo!("ASSUMPTION_NEEDED: [QN8] Return last sequence number")
    }
    fn save_manifest(&self, _snapshot: &SlotManifestSnapshot) -> Result<(), JournalError> {
        todo!("ASSUMPTION_NEEDED: [QN8] Implement atomic manifest snapshot save")
    }
    fn load_manifest(&self, _state_dir: &Path) -> Result<Option<SlotManifestSnapshot>, JournalError> {
        todo!("ASSUMPTION_NEEDED: [QN8] Implement read-only manifest snapshot load")
    }
}

pub struct DefaultSlotRegistry;

impl DefaultSlotRegistry {
    pub fn new() -> Self {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }
}

impl Default for DefaultSlotRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SlotRegistryPort for DefaultSlotRegistry {
    fn register_slot(&self, _slot_id: &str) -> Result<SlotStatus, SlotError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Implement slot registration")
    }
    unsafe fn register_slot_with_baseline(
        &self,
        _slot_id: &str,
        _baseline_fn: SlotEntryFn,
        _baseline_description: &str,
    ) -> Result<SlotStatus, SlotError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Implement custom baseline registration")
    }
    fn stage(
        &self,
        _slot_id: &str,
        _code: &[u8],
        _description: &str,
        _io_bound: Option<usize>,
    ) -> Result<SlotGenerationInfo, SlotError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Implement W^X generation staging")
    }
    fn activate(&self, _slot_id: &str, _generation: GenerationId) -> Result<SlotStatus, SlotError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Implement atomic generation activation")
    }
    fn rollback(&self, _slot_id: &str, _reason: &str) -> Result<SlotStatus, SlotError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Implement manual generation rollback")
    }
    unsafe fn dispatch(
        &self,
        _slot_id: &str,
        _ctx: &mut HostCtx,
        _input: &[u8],
        _out_buf: &mut [u8],
        _timeout_ms: u64,
    ) -> Result<i64, DispatchError> {
        todo!("ASSUMPTION_NEEDED: [QN7] Implement trapped slot dispatch")
    }
    fn rollback_on_external_trap(
        &self,
        _slot_id: &str,
        _trapped_generation: GenerationId,
        _trap_info: TrapInfo,
    ) -> DispatchError {
        todo!("ASSUMPTION_NEEDED: [QN6] Implement trap recovery & rollback")
    }
    fn slot_status(&self, _slot_id: &str) -> Result<SlotStatus, SlotError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Return atomic slot status snapshot")
    }
    fn generation_info(
        &self,
        _slot_id: &str,
        _generation: GenerationId,
    ) -> Result<SlotGenerationInfo, SlotError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Return generation metadata")
    }
    fn active_generation_info(&self, _slot_id: &str) -> Result<SlotGenerationInfo, SlotError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Return active generation metadata")
    }
    fn list_slots(&self) -> Vec<SlotStatus> {
        todo!("ASSUMPTION_NEEDED: [QN6] List all registered slots")
    }
}

pub struct DefaultVerificationGate;

impl DefaultVerificationGate {
    pub fn new() -> Self {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    pub fn with_driver(_driver: Box<dyn kervex_native_spec::MukozDriver>) -> Self {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }
}

impl Default for DefaultVerificationGate {
    fn default() -> Self {
        Self::new()
    }
}

impl VerificationGatePort for DefaultVerificationGate {
    fn driver_name(&self) -> &str {
        todo!("ASSUMPTION_NEEDED: [QN4] Return active MukozDriver name")
    }
    fn ensure_qualified(&self, _isa: &str, _store: &Path) -> Result<QualificationReport, GateError> {
        todo!("ASSUMPTION_NEEDED: [QN4] Implement platform probe + qualify")
    }
    fn verify_candidate(&self, _req: &GateRequest) -> Result<GateReport, GateError> {
        todo!("ASSUMPTION_NEEDED: [QN4] [QN5] Implement fail-closed verification gate")
    }
    fn diagnose_fast(&self, _req: &GateRequest) -> Result<GateReport, GateError> {
        todo!("ASSUMPTION_NEEDED: [QN4] Implement diagnostic fast check")
    }
    fn diagnose_counterexample(
        &self,
        _id: &str,
        _store: &Path,
        _shrink_budget: Option<usize>,
        _disasm: bool,
    ) -> Result<CounterexampleDiagnostic, GateError> {
        todo!("ASSUMPTION_NEEDED: [QN4] Implement counterexample show/shrink")
    }
    fn replay_counterexample(
        &self,
        _id: &str,
        _artifact: Option<&Path>,
        _store: &Path,
    ) -> Result<ReplayReport, GateError> {
        todo!("ASSUMPTION_NEEDED: [QN4] Implement counterexample replay")
    }
    fn sfi_check(&self, _artifact: &Path, _profile: Option<&str>) -> Result<SfiReport, GateError> {
        todo!("ASSUMPTION_NEEDED: [QN4] Implement static AArch64 SFI check")
    }
    fn optimize_candidate(
        &self,
        _suite: &Path,
        _seed_artifact: &Path,
        _out_path: &Path,
        _budget: Option<usize>,
        _store: &Path,
    ) -> Result<OptimizeReport, GateError> {
        todo!("ASSUMPTION_NEEDED: [QN4] Implement deletion-only optimize")
    }
    fn verify_attestation(
        &self,
        _req: &AttestationRequirement,
        _expected: AttestationScope<'_>,
    ) -> Result<AttestationReport, GateError> {
        todo!("ASSUMPTION_NEEDED: [QN4] Implement OpenSSH attestation verification")
    }
    fn parse_suite_metadata(&self, _suite_path: &Path) -> Result<SuiteMetadata, GateError> {
        todo!("ASSUMPTION_NEEDED: [QN5] Implement suite/binding metadata parser")
    }
}

pub struct DefaultLinkedAssembly;

impl LinkedAssemblyPort for DefaultLinkedAssembly {
    fn parse_manifest(&self, _path: &Path) -> Result<LinkManifest, LinkedError> {
        todo!("ASSUMPTION_NEEDED: [QN12] Implement mukoz.link/1 manifest parser")
    }
    fn load_verified(
        &mut self,
        _manifest: &LinkManifest,
        _module_overrides: &BTreeMap<String, Vec<u8>>,
        _report: &GateReport,
    ) -> Result<(), LinkedError> {
        todo!("ASSUMPTION_NEEDED: [QN12] Implement verified fixed-address linked loader")
    }
    fn unmap(&mut self) -> Result<(), LinkedError> {
        todo!("ASSUMPTION_NEEDED: [QN12] Implement assembly unmap")
    }
    fn is_unmapped(&self) -> bool {
        todo!("ASSUMPTION_NEEDED: [QN12] Implement unmapped status query")
    }
    fn ensure_mapped(&mut self) -> Result<(), LinkedError> {
        todo!("ASSUMPTION_NEEDED: [QN12] Implement assembly remap")
    }
    fn hot_swap_module(
        &mut self,
        _module_name: &str,
        _new_bytes: &[u8],
        _report: &GateReport,
    ) -> Result<String, LinkedError> {
        todo!("ASSUMPTION_NEEDED: [QN12] Implement verified per-module hot-swap")
    }
    unsafe fn call_u64_1(
        &self,
        _entry_symbol: &str,
        _arg0: u64,
        _timeout_ms: u64,
    ) -> Result<u64, LinkedError> {
        todo!("ASSUMPTION_NEEDED: [QN12] Implement scalar linked dispatch")
    }
    unsafe fn call_slot_entry(
        &self,
        _entry_symbol: &str,
        _input: &[u8],
        _out_buf: &mut [u8],
        _timeout_ms: u64,
    ) -> Result<i64, LinkedError> {
        todo!("ASSUMPTION_NEEDED: [QN7] [QN12] Implement SlotEntryFn linked dispatch")
    }
    fn module_sha256(&self, _name: &str) -> Option<&str> {
        todo!("ASSUMPTION_NEEDED: [QN12] Return loaded module SHA-256")
    }
    fn module_base_addr(&self, _name: &str) -> Option<usize> {
        todo!("ASSUMPTION_NEEDED: [QN12] Return loaded module base address")
    }
    fn import_table_addr(&self) -> usize {
        todo!("ASSUMPTION_NEEDED: [QN12] Return import table base address")
    }
    fn entry_addr(&self, _symbol: &str) -> Result<usize, LinkedError> {
        todo!("ASSUMPTION_NEEDED: [QN5] [QN12] Resolve admitted entry symbol address")
    }
}

pub struct DefaultRegressionStore;

impl RegressionStorePort for DefaultRegressionStore {
    fn append_suite_regression(
        &self,
        _suite: &Path,
        _name: &str,
        _value: &RegressionValue,
    ) -> Result<RegressionAppendOutcome, RegressionError> {
        todo!("ASSUMPTION_NEEDED: [QN11] Implement monotonic regression append")
    }
    fn append_suite_regression_raw(
        &self,
        _suite: &Path,
        _name: &str,
        _value: &str,
    ) -> Result<RegressionAppendOutcome, RegressionError> {
        todo!("ASSUMPTION_NEEDED: [QN11] Implement raw monotonic regression append")
    }
    fn extract_suite_var_values(
        &self,
        _content: &str,
    ) -> Result<Vec<(String, Vec<String>)>, RegressionError> {
        todo!("ASSUMPTION_NEEDED: [QN11] Implement suite regression extraction")
    }
    fn capture_trap_regression(
        &self,
        _input: &[u8],
        _resolve: &mut dyn FnMut(&str) -> Result<TrapRegressionTarget, RegressionError>,
    ) -> Result<RegressionAppendOutcome, RegressionError> {
        todo!("ASSUMPTION_NEEDED: [QN11] Implement Seed-aware trap regression capture")
    }
}

pub struct DefaultOverlay;

impl OverlayPort for DefaultOverlay {
    fn preferred_suite(&self, _host_pal_id: &str) -> &'static str {
        todo!("ASSUMPTION_NEEDED: [QN9] Return preferred suite filename for host PAL")
    }
    fn materialize_slot_cow(
        &self,
        _seed_slot_dir: &Path,
        _user_slots_dir: &Path,
        _suite_filename: &str,
        _contract_path: Option<&Path>,
    ) -> Result<PathBuf, OverlayError> {
        todo!("ASSUMPTION_NEEDED: [QN9] Implement symlink-safe CoW materialization")
    }
    fn inspect_or_sync_user_slot(
        &self,
        _seed_slots_dir: &Path,
        _user_slot_dir: &Path,
        _suite_filename: &str,
        _apply_safe_merge: bool,
    ) -> Result<SlotSyncStatus, OverlayError> {
        todo!("ASSUMPTION_NEEDED: [QN9] Implement single-slot inspection/monotonic merge")
    }
    fn inspect_all_user_slots(
        &self,
        _seed_slots_dir: &Path,
        _user_slots_dir: &Path,
        _host_pal_id: &str,
        _apply_safe_merge: bool,
    ) -> Result<Vec<(String, SlotSyncStatus)>, OverlayError> {
        todo!("ASSUMPTION_NEEDED: [QN9] Implement full user-layer slot inspection/sync")
    }
    fn validate_sync_targets(
        &self,
        _seed_slots_dir: &Path,
        _user_slots_dir: &Path,
        _host_pal_id: &str,
    ) -> Result<(), OverlayError> {
        todo!("ASSUMPTION_NEEDED: [QN9] Implement layer disjointness & write-root validation")
    }
}

pub struct DefaultAuditTool;

impl AuditToolPort for DefaultAuditTool {
    fn audit_journal(
        &self,
        _journal_dir: &Path,
        _twin_state_dir: Option<&Path>,
    ) -> Result<AuditReport, AuditError> {
        todo!("ASSUMPTION_NEEDED: [QN8] Implement read-only journal and Twin Core audit")
    }
    fn audit_attestation(
        &self,
        _req: &AttestationRequirement,
        _expected: AttestationScope<'_>,
    ) -> Result<AttestationReport, AuditError> {
        todo!("ASSUMPTION_NEEDED: [QN8] Implement attestation audit")
    }
    fn replay_audit_counterexamples(
        &self,
        _gate: &dyn VerificationGatePort,
        _store_dir: &Path,
        _counterexample_ids: &[String],
        _artifact: Option<&Path>,
    ) -> Result<Vec<ReplayReport>, AuditError> {
        todo!("ASSUMPTION_NEEDED: [QN8] Implement counterexample audit replay")
    }
    fn export_slot_bundle(&self, _req: &BundleExportRequest) -> Result<BundleManifest, AuditError> {
        todo!("ASSUMPTION_NEEDED: [QN8] Implement reproducible slot bundle export")
    }
    fn validate_bundle_inputs(&self, _bundle_dir: &Path) -> Result<(), AuditError> {
        todo!("ASSUMPTION_NEEDED: [QN8] Implement bundle input path validation")
    }
    fn verify_slot_bundle(&self, _bundle_dir: &Path) -> Result<BundleVerifyReport, AuditError> {
        todo!("ASSUMPTION_NEEDED: [QN8] Implement read-only bundle verification")
    }
    fn import_slot_bundle(
        &self,
        _req: &BundleImportRequest<'_>,
        _seed_slots_dir: Option<&Path>,
    ) -> Result<BundleImportReport, AuditError> {
        todo!("ASSUMPTION_NEEDED: [QN8] Implement atomic bundle import")
    }
}

pub struct DefaultTrustedCore;

impl TrustedCorePort for DefaultTrustedCore {
    fn target(&self) -> PalTargetInfo {
        todo!("ASSUMPTION_NEEDED: [QN1] Return active PalTargetInfo")
    }
    fn verify_and_promote_slot(
        &self,
        _slot_id: &str,
        _gate: &dyn VerificationGatePort,
        _req: &GateRequest,
    ) -> Result<PromotionResult, CoreError> {
        todo!("ASSUMPTION_NEEDED: [QN4] [QN5] Implement TOCTOU-guarded promotion")
    }
    fn register_slot(&self, _slot_id: &str) -> Result<SlotStatus, CoreError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Register slot with default baseline")
    }
    unsafe fn register_slot_with_baseline(
        &self,
        _slot_id: &str,
        _baseline_fn: SlotEntryFn,
        _baseline_description: &str,
    ) -> Result<SlotStatus, CoreError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Register slot with custom baseline")
    }
    fn stage_generation(
        &self,
        _slot_id: &str,
        _code: &[u8],
        _description: &str,
    ) -> Result<SlotGenerationInfo, CoreError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Stage generation")
    }
    fn activate_generation(
        &self,
        _slot_id: &str,
        _generation: GenerationId,
    ) -> Result<SlotStatus, CoreError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Activate generation")
    }
    fn rollback_slot(&self, _slot_id: &str, _reason: &str) -> Result<SlotStatus, CoreError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Roll back slot")
    }
    unsafe fn dispatch(
        &self,
        _slot_id: &str,
        _ctx: &mut HostCtx,
        _input: &[u8],
        _out_buf: &mut [u8],
        _timeout_ms: u64,
    ) -> Result<i64, DispatchError> {
        todo!("ASSUMPTION_NEEDED: [QN7] Dispatch active slot generation")
    }
    fn dispatch_isolated(
        &self,
        _slot_id: &str,
        _input: &[u8],
        _out_cap: usize,
        _cfg: &IsolatedCallConfig,
    ) -> Result<IsolatedCallOutcome, CoreError> {
        todo!("ASSUMPTION_NEEDED: [QN2] Dispatch active slot inside isolated worker")
    }
    unsafe fn dispatch_with_hostcalls(
        &self,
        _slot_id: &str,
        _input: &[u8],
        _out_buf: &mut [u8],
        _timeout_ms: u64,
    ) -> Result<(i64, HostcallContextSnapshot), CoreError> {
        todo!("ASSUMPTION_NEEDED: [QN7] Dispatch with bounded hostcall context")
    }
    unsafe fn dispatch_with_regression_capture(
        &self,
        _slot_id: &str,
        _suite_path: &Path,
        _var_name: &str,
        _input: &[u8],
        _out_buf: &mut [u8],
        _timeout_ms: u64,
    ) -> Result<(i64, HostcallContextSnapshot), CoreError> {
        todo!("ASSUMPTION_NEEDED: [QN11] Dispatch with hostcalls and regression capture")
    }
    fn slot_status(&self, _slot_id: &str) -> Result<SlotStatus, CoreError> {
        todo!("ASSUMPTION_NEEDED: [QN6] Return slot status")
    }
    fn verified_input_bound(&self, _slot_id: &str) -> Option<usize> {
        todo!("ASSUMPTION_NEEDED: [QN7] Return verified io_bound")
    }
}

/// Optional adapter bridging `OverlayPort` into `kervex_evolve_spec::UpgradeAssetHook`.
#[cfg(feature = "rewrite")]
pub struct OverlayAssetHook {
    pub host_pal_id: String,
}

#[cfg(feature = "rewrite")]
impl kervex_evolve_spec::UpgradeAssetHook for OverlayAssetHook {
    fn validate_targets(
        &self,
        _seed_dir: Option<&Path>,
        _user_dir: &Path,
        _dry_run: bool,
    ) -> Result<(), String> {
        todo!("ASSUMPTION_NEEDED: [QN9] [QN10] Implement OverlayAssetHook::validate_targets")
    }

    fn sync_assets(
        &self,
        _seed_dir: Option<&Path>,
        _user_dir: &Path,
        _apply: bool,
    ) -> Result<Vec<kervex_evolve_spec::AssetSyncEntry>, String> {
        todo!("ASSUMPTION_NEEDED: [QN9] [QN10] Implement OverlayAssetHook::sync_assets")
    }
}

#[cfg(feature = "rewrite")]
pub struct DefaultSelfRewritingLoop;

#[cfg(feature = "rewrite")]
impl kervex_native_spec::SelfRewritingLoopPort for DefaultSelfRewritingLoop {
    fn run(
        &self,
        _core: &dyn TrustedCorePort,
        _gate: &dyn VerificationGatePort,
        _agent: &dyn kervex_evolve_spec::AgentBackend,
        _cfg: &kervex_native_spec::RewriteConfig,
    ) -> Result<kervex_native_spec::RewriteOutcome, kervex_native_spec::RewriteError> {
        todo!("ASSUMPTION_NEEDED: [QN13] Implement Option-B SelfRewritingLoop::run")
    }

    fn run_module(
        &self,
        _gate: &dyn VerificationGatePort,
        _agent: &dyn kervex_evolve_spec::AgentBackend,
        _cfg: &kervex_native_spec::RewriteConfig,
    ) -> Result<kervex_native_spec::ModuleRewriteOutcome, kervex_native_spec::RewriteError> {
        todo!("ASSUMPTION_NEEDED: [QN13] Implement Option-B SelfRewritingLoop::run_module")
    }
}

/// Placeholder referencing `TwinError` re-export boundary alignment with `kervex-core-spec`.
pub fn map_twin_error_placeholder(_err: TwinError) -> AuditError {
    todo!("ASSUMPTION_NEEDED: [QN3] Confirm TwinError/CoreOsError -> AuditError/PalError mapping")
}
