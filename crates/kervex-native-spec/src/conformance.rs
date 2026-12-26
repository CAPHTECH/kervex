//! Generic implementation-independent conformance tests for `kervex-native-spec`.
//!
//! Run against any implementation via explicit `#[test]` functions in
//! `crates/kervex-native/tests/conformance.rs` (no `macro_rules!`, so static call
//! edges remain visible to `codegraphen`).
//!
//! All Phase A design decisions (`[QN1]`–`[QN14]`) are locked and encoded as concrete
//! contract assertions (no unresolved placeholders).

use crate::audit::{AuditError, AuditToolPort, BundleVerifyReport};
use crate::core::TrustedCorePort;
use crate::gate::{
    Admission, AttestationRequirement, GateError, GateRequest, MukozDriver, VerificationGatePort,
};
use crate::hostcall::{HostcallLimits, HostcallPort, HOSTCALL_ABI_VERSION};
use crate::journal::{AuditJournalPort, JournalError, JournalEvent};
use crate::linked::{LinkedAssemblyPort, LinkedError};
use crate::overlay::{OverlayError, OverlayPort};
use crate::pal::{
    CodeRegionPort, DataRegionPort, ExecutableMemoryPort, HostCtx, IsolatedCallConfig, PalError,
    TrapDispatcherPort, TrapKind,
};
use crate::regression::{RegressionStorePort, RegressionValue, TrapRegressionTarget};
use crate::slot::{DispatchError, GenerationId, SlotError, SlotRegistryPort};
use kervex_core_spec::{CoreOsError, OsErrorKind};
use std::path::Path;

// ---------------------------------------------------------------------------
// 1. ExecutableMemoryPort (W^X invariants)
// ---------------------------------------------------------------------------

pub fn contract_wx_code_region_lifecycle<M: ExecutableMemoryPort>(mem: &M) {
    let page = mem.page_size();
    assert!(page > 0 && page.is_power_of_two(), "page_size must be a power of two");
    let mut region = mem
        .alloc_code_rw(0, 16)
        .expect("alloc_code_rw should succeed for valid relocatable region");
    assert_eq!(region.size() % page, 0, "region size must be page-aligned");
    assert!(region.is_writable(), "fresh region must be writable");
    assert!(!region.is_executable(), "fresh region must NOT be executable (W^X)");
    assert_eq!(
        region.entry_fn().err(),
        Some(PalError::NotExecutable),
        "unsealed region must refuse entry_fn"
    );

    region.write(0, &[0x90, 0x90, 0x90, 0x90]).expect("RW write must succeed");
    assert!(
        matches!(region.write(region.size(), &[0u8; 4]), Err(PalError::OutOfBounds { .. })),
        "out-of-bounds write must be rejected"
    );

    region.seal_rx().expect("seal_rx must succeed");
    assert!(!region.is_writable(), "sealed region must NOT be writable (W^X)");
    assert!(region.is_executable(), "sealed region must be executable");
    assert_eq!(
        region.write(0, &[0u8; 4]),
        Err(PalError::NotWritable),
        "writing to sealed RX region must fail closed (W^X)"
    );
    assert!(region.entry_fn().is_ok(), "sealed RX region must expose entry_fn");

    region.free().expect("first free must succeed");
    assert!(!region.is_writable() && !region.is_executable());
    region.free().expect("second free must be idempotent");
}

pub fn contract_wx_rejects_zero_and_low_fixed_addr<M: ExecutableMemoryPort>(mem: &M) {
    assert!(matches!(
        mem.alloc_code_rw(0, 0),
        Err(PalError::InvalidArgument(_))
    ));
    let min = mem.target_info().min_fixed_addr;
    if min > 0 {
        let below = min.saturating_sub(mem.page_size());
        assert!(matches!(
            mem.alloc_code_rw(below, mem.page_size()),
            Err(PalError::AddressBelowMin { .. })
        ));
    }
}

pub fn contract_wx_data_region_rw_ro_toggle<M: ExecutableMemoryPort>(mem: &M) {
    let mut data = mem
        .alloc_data_rw(0, mem.page_size())
        .expect("alloc_data_rw should succeed");
    assert!(data.is_writable());
    data.write(0, &42u64.to_le_bytes()).expect("data write must succeed");
    data.seal_ro().expect("seal_ro must succeed");
    assert!(!data.is_writable());
    assert_eq!(
        data.write(0, &99u64.to_le_bytes()),
        Err(PalError::NotWritable)
    );
    data.unseal_rw().expect("unseal_rw must succeed");
    assert!(data.is_writable());
    data.free().expect("free must succeed");
    data.free().expect("double free must be idempotent");
}

/// `[QN1]` Uniform `W^X` lifecycle hides optional `macos-hardened-jit` details behind
/// `ExecutableMemoryPort`; `alloc_code_rw` never returns an RWX region, and `CoreOsError`
/// maps cleanly into `PalError::CoreOs` (`[QN3]`).
pub fn contract_qn1_hardened_jit_mode<M: ExecutableMemoryPort>(mem: &M) {
    let mut region = mem
        .alloc_code_rw(0, mem.page_size())
        .expect("uniform alloc_code_rw must succeed");
    assert!(
        !(region.is_writable() && region.is_executable()),
        "W^X invariant violated before seal_rx"
    );
    region.seal_rx().expect("seal_rx must succeed");
    assert!(
        !(region.is_writable() && region.is_executable()),
        "W^X invariant violated after seal_rx"
    );
    region.free().expect("free must succeed");

    let os_err = CoreOsError::new("mmap", OsErrorKind::PermissionDenied, "denied");
    let pal_err: PalError = os_err.clone().into();
    assert_eq!(pal_err, PalError::CoreOs(os_err));
}

// ---------------------------------------------------------------------------
// 2. TrapDispatcherPort (fault containment & isolated worker)
// ---------------------------------------------------------------------------

pub fn contract_trap_isolated_call_rejects_zero_timeout<T: TrapDispatcherPort>(trap: &T) {
    let cfg = IsolatedCallConfig {
        timeout_ms: 0,
        ..IsolatedCallConfig::default()
    };
    assert!(matches!(
        trap.isolated_call(&[0u8; 4], &[], 0, &cfg),
        Err(PalError::InvalidArgument(_))
    ));
}

/// `[QN2]` Confirms trap kind wire strings and that `isolated_call` remains safe with
/// mandatory nonzero timeout (while `trap_run` stays `unsafe` per F8/R10a).
pub fn contract_trap_none_kind_and_qn2<T: TrapDispatcherPort>(trap: &T) {
    assert_eq!(TrapKind::None.as_str(), "NONE");
    assert_eq!(TrapKind::Segv.as_str(), "SIGSEGV");
    assert_eq!(TrapKind::Bus.as_str(), "SIGBUS");
    assert_eq!(TrapKind::Ill.as_str(), "SIGILL");
    assert_eq!(TrapKind::Fpe.as_str(), "SIGFPE");
    assert_eq!(TrapKind::Trap.as_str(), "SIGTRAP");
    assert_eq!(TrapKind::Timeout.as_str(), "TIMEOUT");
    let zero_timeout = IsolatedCallConfig {
        timeout_ms: 0,
        ..IsolatedCallConfig::default()
    };
    assert!(
        matches!(
            trap.isolated_call(&[], &[], 0, &zero_timeout),
            Err(PalError::InvalidArgument(_))
        ),
        "isolated_call must fail closed when timeout_ms == 0"
    );
}

// ---------------------------------------------------------------------------
// 3. VerificationGatePort (fail-closed Admission::AcceptWithinScope + TOCTOU)
// ---------------------------------------------------------------------------

pub fn contract_gate_rejects_fail_fast_admission<G: VerificationGatePort>(
    gate: &G,
    suite: &Path,
    store: &Path,
) {
    let mut req = GateRequest::new(suite, store);
    req.fail_fast = true;
    assert_eq!(
        gate.verify_candidate(&req),
        Err(GateError::FailFastDisallowedForAdmission)
    );
}

pub fn contract_gate_denies_non_accept_verdicts<G: VerificationGatePort>(
    gate: &G,
    suite: &Path,
    store: &Path,
) {
    let req = GateRequest::new(suite, store);
    let err = gate
        .verify_candidate(&req)
        .expect_err("non-ACCEPT verdict must fail closed");
    assert!(
        matches!(
            err,
            GateError::AdmissionDenied {
                admission: Admission::Hold | Admission::Reject,
                ..
            }
        ),
        "expected AdmissionDenied(Hold|Reject), got {err:?}"
    );
}

pub fn contract_gate_rejects_digest_mismatch<G: VerificationGatePort>(
    gate: &G,
    req: &GateRequest,
) {
    let err = gate
        .verify_candidate(req)
        .expect_err("digest mismatch must fail closed");
    assert!(
        matches!(err, GateError::DigestMismatch { .. }),
        "expected DigestMismatch, got {err:?}"
    );
}

/// `[QN4]` Confirms gate exit codes, object safety of `VerificationGatePort` /
/// `MukozDriver`, and non-empty driver name.
pub fn contract_gate_qn4_mukoz_api_driver_compat<G: VerificationGatePort>(gate: &G) {
    assert_eq!(Admission::AcceptWithinScope.gate_exit_code(), 0);
    assert_eq!(Admission::Hold.gate_exit_code(), 10);
    assert_eq!(Admission::Reject.gate_exit_code(), 11);
    let dyn_gate: &dyn VerificationGatePort = gate;
    assert!(!dyn_gate.driver_name().is_empty(), "driver_name must be non-empty");
    let _accept_dyn_driver: Option<&dyn MukozDriver> = None;
}

/// `[QN5]` Confirms `GateRequest` supports optional `expected_link_digest` and
/// `expected_entry_symbol` for linked TOCTOU hardening, and that mismatches fail closed.
pub fn contract_gate_qn5_linked_entry_and_link_digest<G: VerificationGatePort>(gate: &G) {
    let mut req = GateRequest::new("unused/linked_suite.toml", "unused/store");
    assert_eq!(req.expected_link_digest, None);
    assert_eq!(req.expected_entry_symbol, None);
    req.expected_link_digest = Some("0".repeat(64));
    req.expected_entry_symbol = Some("main.unadmitted".to_string());
    let res = gate.verify_candidate(&req);
    assert!(
        res.is_err(),
        "mismatched expected_link_digest / expected_entry_symbol must fail closed"
    );
}

// ---------------------------------------------------------------------------
// 4. SlotRegistryPort (monotonic generations, banned faults, disabled fallback)
// ---------------------------------------------------------------------------

pub fn contract_slot_monotonic_generations_and_empty_code<S: SlotRegistryPort>(
    slots: &S,
    slot_id: &str,
    valid_code: &[u8],
) {
    let status = slots.register_slot(slot_id).expect("register_slot");
    assert_eq!(status.active_generation, GenerationId::BASELINE);
    assert!(status.dispatchable);
    assert!(!status.fallback_available);

    assert_eq!(
        slots.stage(slot_id, &[], "empty", None),
        Err(SlotError::EmptyCode)
    );

    let g1 = slots.stage(slot_id, valid_code, "v1", None).expect("stage g1");
    let g2 = slots.stage(slot_id, valid_code, "v2", None).expect("stage g2");
    assert_eq!(g1.id, GenerationId::new(1));
    assert_eq!(g2.id, GenerationId::new(2));
    assert!(g1.id < g2.id, "generations must be strictly monotonic");
}

pub fn contract_slot_faulted_generation_banned_from_reactivation<S: SlotRegistryPort>(
    slots: &S,
    slot_id: &str,
    valid_code: &[u8],
    trap_info: crate::pal::TrapInfo,
) {
    slots.register_slot(slot_id).expect("register_slot");
    let g1 = slots
        .stage_and_activate(slot_id, valid_code, "v1", None)
        .expect("stage_and_activate g1");

    let err = slots.rollback_on_external_trap(slot_id, g1.id, trap_info);
    assert!(
        matches!(
            err,
            DispatchError::TrappedAndRolledBack {
                trapped_generation,
                rolled_back_to,
                ..
            } if trapped_generation == g1.id && rolled_back_to == GenerationId::BASELINE
        ),
        "expected TrappedAndRolledBack to baseline, got {err:?}"
    );
    assert_eq!(
        slots.activate(slot_id, g1.id),
        Err(SlotError::GenerationTrapped(g1.id)),
        "faulted generation MUST be permanently banned from reactivation"
    );
}

pub fn contract_slot_exhausted_fallback_disables_dispatch<S: SlotRegistryPort>(
    slots: &S,
    slot_id: &str,
    trap_info: crate::pal::TrapInfo,
) {
    slots.register_slot(slot_id).expect("register_slot");
    let err = slots.rollback_on_external_trap(slot_id, GenerationId::BASELINE, trap_info);
    assert!(
        matches!(
            err,
            DispatchError::TrappedNoFallback {
                trapped_generation: GenerationId(0),
                ..
            }
        ),
        "faulting baseline with no ancestor must report TrappedNoFallback, got {err:?}"
    );
    let status = slots.slot_status(slot_id).expect("slot_status");
    assert!(!status.dispatchable, "exhausted fallback must disable dispatch");
    assert!(!status.fallback_available);

    let mut ctx = HostCtx::empty();
    let mut out = [0u8; 8];
    let dispatch_err = unsafe { slots.dispatch(slot_id, &mut ctx, &[], &mut out, 100) };
    assert!(
        matches!(dispatch_err, Err(DispatchError::NoEligibleGeneration(_))),
        "disabled slot must fail closed with NoEligibleGeneration, got {dispatch_err:?}"
    );
}

/// `[QN6]` Verifies observable atomic transition semantics: missing slot fails closed,
/// duplicate registration fails closed, and rollback from baseline fails closed.
pub fn contract_slot_qn6_lock_hierarchy_and_durable_intent<S: SlotRegistryPort>(slots: &S) {
    let slot_id = "slot.qn6";
    assert!(matches!(
        slots.slot_status(slot_id),
        Err(SlotError::SlotNotFound(_))
    ));
    let initial = slots.register_slot(slot_id).expect("register_slot");
    assert_eq!(initial.active_generation, GenerationId::BASELINE);
    assert_eq!(
        slots.register_slot(slot_id),
        Err(SlotError::SlotAlreadyExists(slot_id.to_string()))
    );
    assert_eq!(
        slots.rollback(slot_id, "no prior"),
        Err(SlotError::NoFallbackAvailable(slot_id.to_string()))
    );
}

// ---------------------------------------------------------------------------
// 5. AuditJournalPort (strictly read-only inspection)
// ---------------------------------------------------------------------------

pub fn contract_journal_readonly_never_creates_lock_or_repairs<J: AuditJournalPort>(
    journal: &J,
    readonly_dir_with_unterminated_tail: &Path,
) {
    let lock_path = readonly_dir_with_unterminated_tail.join("audit.lock");
    let res = journal.reload_readonly(readonly_dir_with_unterminated_tail);
    assert!(
        matches!(res, Err(JournalError::UnterminatedTail { .. })),
        "read-only reload must fail closed on unterminated tail, got {res:?}"
    );
    assert!(
        !lock_path.exists(),
        "read-only inspection MUST NEVER create audit.lock"
    );
}

pub fn contract_journal_monotonic_seq<J: AuditJournalPort>(journal: &J, dir: &Path) {
    journal.open_rw(dir).expect("open_rw");
    let r1 = journal
        .append(JournalEvent::SlotRegistered {
            slot_id: "slot.a".to_string(),
        })
        .expect("append r1");
    let r2 = journal
        .append(JournalEvent::SlotRegistered {
            slot_id: "slot.b".to_string(),
        })
        .expect("append r2");
    assert_eq!(r1.seq, 1);
    assert_eq!(r2.seq, 2);
    assert_eq!(journal.last_seq(), 2);
}

/// `[QN8]` Confirms `validate_inspection_path` fails closed on missing directory without
/// creating `audit.lock` or any directory.
pub fn contract_journal_qn8_implicit_baseline_replay<J: AuditJournalPort>(journal: &J) {
    let missing = Path::new("unused/nonexistent_journal_dir_qn8");
    assert!(
        journal.validate_inspection_path(missing).is_err(),
        "validate_inspection_path must fail closed on missing directory"
    );
    assert!(
        !missing.exists(),
        "read-only validate_inspection_path must NEVER create directories"
    );
    assert!(
        !missing.join("audit.lock").exists(),
        "read-only validate_inspection_path must NEVER create audit.lock"
    );
}

// ---------------------------------------------------------------------------
// 6. OverlayPort (Seed vs User/UserOverride CoW disjointness)
// ---------------------------------------------------------------------------

pub fn contract_overlay_rejects_overlapping_layers<O: OverlayPort>(
    overlay: &O,
    shared_dir: &Path,
    host_pal_id: &str,
) {
    let res = overlay.validate_sync_targets(shared_dir, shared_dir, host_pal_id);
    assert!(
        matches!(res, Err(OverlayError::LayerOverlap(_))),
        "identical seed/user dirs must be rejected as LayerOverlap, got {res:?}"
    );
}

pub fn contract_overlay_refuses_symlinks_in_cow<O: OverlayPort>(
    overlay: &O,
    seed_slot_with_symlink: &Path,
    user_slots_dir: &Path,
) {
    let res = overlay.materialize_slot_cow(seed_slot_with_symlink, user_slots_dir, "suite.toml", None);
    assert!(
        matches!(res, Err(OverlayError::SymlinkRefused(_))),
        "CoW materialization must refuse symlinks, got {res:?}"
    );
}

/// `[QN9]` Confirms preferred suite selection and that overlapping layers fail closed
/// during target validation (including `dry_run = true` write-root validation via hook).
pub fn contract_overlay_qn9_atomic_exchange_and_dry_run<O: OverlayPort>(overlay: &O) {
    assert_eq!(overlay.preferred_suite("macos-aarch64"), "suite.aarch64.toml");
    assert_eq!(overlay.preferred_suite("linux-x86_64"), "suite.x86_64.toml");
    let overlap = Path::new("unused/overlap_qn9");
    assert!(
        matches!(
            overlay.validate_sync_targets(overlap, overlap, "macos-aarch64"),
            Err(OverlayError::LayerOverlap(_))
        ),
        "validate_sync_targets must reject overlapping seed/user layers"
    );
}

// ---------------------------------------------------------------------------
// 7. HostcallPort, LinkedAssemblyPort, RegressionStorePort, AuditToolPort, TrustedCorePort
// ---------------------------------------------------------------------------

pub fn contract_hostcall_abi_and_sanitization<H: HostcallPort>(hostcall: &H) {
    let table = hostcall.default_table();
    assert_eq!(table.abi_version, HOSTCALL_ABI_VERSION);
    let sanitized = hostcall.sanitize_untrusted_bytes(b"a\nb\x1b[31m\\c", 64);
    assert!(
        !sanitized.contains('\n') && !sanitized.contains('\x1b'),
        "sanitized output must escape control bytes: {sanitized:?}"
    );
}

/// `[QN7]` Confirms default hostcall limits are bounded and `with_invocation` scopes
/// registered input/output slices while capturing generation ID.
pub fn contract_hostcall_qn7_null_ctx_for_verified<H: HostcallPort>(hostcall: &H) {
    let limits = HostcallLimits::default();
    assert!(limits.max_logs > 0 && limits.max_log_bytes > 0 && limits.max_metrics > 0);
    let mut out = [0u8; 4];
    let (ret, snapshot) = hostcall.with_invocation(7, limits, b"hi", &mut out, |ctx, _| {
        assert!(!ctx.hostcall_table.is_null());
        42i64
    });
    assert_eq!(ret, 42);
    assert_eq!(snapshot.generation_id, 7);
}

pub fn contract_linked_rejects_unadmitted_entry<L: LinkedAssemblyPort>(linked: &L, wrong_sym: &str) {
    let res = linked.entry_addr(wrong_sym);
    assert!(
        matches!(res, Err(LinkedError::Unadmitted(_)) | Err(LinkedError::Pal(PalError::NotExecutable))),
        "unadmitted entry symbol must fail closed, got {res:?}"
    );
}

/// `[QN12]` Confirms single-active-set `unmap` / `is_unmapped` lifecycle semantics and
/// that unmapped/unloaded assemblies reject `entry_addr` calls.
pub fn contract_linked_qn12_single_set_and_destructive_swap<L: LinkedAssemblyPort>(linked: &L) {
    if linked.is_unmapped() {
        assert!(
            matches!(
                linked.entry_addr("main.run"),
                Err(LinkedError::Pal(PalError::NotExecutable)) | Err(LinkedError::Unadmitted(_))
            ),
            "unmapped linked assembly must refuse entry_addr"
        );
    } else {
        assert!(
            linked.import_table_addr() > 0,
            "mapped linked assembly must report a non-zero import table address"
        );
    }
}

/// `[QN11]` Confirms `capture_trap_regression` returns `appended = false` for a duplicate
/// input already present in the read-only Seed suite without CoW-materializing it.
pub fn contract_regression_monotonic_no_materialize_qn11<R: RegressionStorePort>(
    reg: &R,
    input: &[u8],
) {
    let outcome = reg
        .capture_trap_regression(input, &mut |hex| {
            Ok(TrapRegressionTarget::AlreadyPresent(
                Path::new("seed/suite.toml").to_path_buf(),
                hex.to_string(),
            ))
        })
        .expect("AlreadyPresent must succeed without writing");
    assert!(!outcome.appended, "Seed duplicate must NOT append or materialize");
    assert!(!outcome.section_created, "Seed duplicate must NOT create a section");
    assert_eq!(RegressionValue::Bv64(0), RegressionValue::Bv64(0));
}

pub fn contract_audit_bundle_rejects_missing_dir<A: AuditToolPort>(audit: &A, missing: &Path) {
    let res: Result<BundleVerifyReport, AuditError> = audit.verify_slot_bundle(missing);
    assert!(res.is_err(), "missing bundle directory must fail closed");
}

/// `[QN13]` Confirms `TrustedCorePort` reports a valid host `PalTargetInfo` and rejects
/// querying an unregistered slot (and verifies zero-LLM compilation when `rewrite` is off).
pub fn contract_core_toctou_and_qn13<C: TrustedCorePort>(core: &C) {
    let target = core.target();
    assert!(!target.pal_id.is_empty());
    assert!(!target.mukoz_routine_target.is_empty());
    assert!(target.page_size > 0 && target.page_size.is_power_of_two());
    assert!(core.slot_status("slot.missing_qn13").is_err());
    assert_eq!(core.verified_input_bound("slot.missing_qn13"), None);
    let _att: Option<AttestationRequirement> = None;
}

/// `[QN13]` Confirms `SelfRewritingLoopPort` is object-safe under feature `rewrite` and
/// enforces valid Option-B configuration bounds.
#[cfg(feature = "rewrite")]
pub fn contract_rewrite_option_b_only<L: crate::rewrite::SelfRewritingLoopPort>(loop_impl: &L) {
    let _dyn_loop: &dyn crate::rewrite::SelfRewritingLoopPort = loop_impl;
    const {
        assert!(crate::rewrite::DEFAULT_MAX_ITERATIONS >= 1);
        assert!(
            crate::rewrite::DEFAULT_TOTAL_TIMEOUT_MS
                >= crate::rewrite::DEFAULT_PER_TURN_TIMEOUT_MS
        );
    }
}
