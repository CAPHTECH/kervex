//! Persistent conformance test runner for `kervex-native`.
//!
//! All tests are explicit `#[test]` functions (NO `macro_rules!`) so static call
//! edges remain visible to `codegraphen`. Do not edit during Phase B.

use kervex_native::{
    DefaultAuditJournal, DefaultAuditTool, DefaultExecutableMemory, DefaultHostcall,
    DefaultLinkedAssembly, DefaultOverlay, DefaultRegressionStore, DefaultSlotRegistry,
    DefaultTrapDispatcher, DefaultTrustedCore, DefaultVerificationGate,
};
use kervex_native_spec::conformance;
use kervex_native_spec::{GateRequest, TrapInfo, TrapKind};
use std::path::Path;

#[test]
fn wx_code_region_lifecycle() {
    conformance::contract_wx_code_region_lifecycle(&DefaultExecutableMemory);
}

#[test]
fn wx_rejects_zero_and_low_fixed_addr() {
    conformance::contract_wx_rejects_zero_and_low_fixed_addr(&DefaultExecutableMemory);
}

#[test]
fn wx_data_region_rw_ro_toggle() {
    conformance::contract_wx_data_region_rw_ro_toggle(&DefaultExecutableMemory);
}

#[test]
fn wx_qn1_hardened_jit_mode() {
    conformance::contract_qn1_hardened_jit_mode(&DefaultExecutableMemory);
}

#[test]
fn trap_isolated_call_rejects_zero_timeout() {
    conformance::contract_trap_isolated_call_rejects_zero_timeout(&DefaultTrapDispatcher);
}

#[test]
fn trap_qn2_f8_r10a_boundary() {
    conformance::contract_trap_none_kind_and_qn2(&DefaultTrapDispatcher);
}

#[test]
fn gate_rejects_fail_fast_admission() {
    conformance::contract_gate_rejects_fail_fast_admission(
        &DefaultVerificationGate,
        Path::new("unused/suite.toml"),
        Path::new("unused/store"),
    );
}

#[test]
fn gate_denies_non_accept_verdicts() {
    conformance::contract_gate_denies_non_accept_verdicts(
        &DefaultVerificationGate,
        Path::new("unused/suite.toml"),
        Path::new("unused/store"),
    );
}

#[test]
fn gate_rejects_digest_mismatch() {
    let req = GateRequest::new("unused/suite.toml", "unused/store");
    conformance::contract_gate_rejects_digest_mismatch(&DefaultVerificationGate, &req);
}

#[test]
fn gate_qn4_mukoz_api_driver_compat() {
    conformance::contract_gate_qn4_mukoz_api_driver_compat(&DefaultVerificationGate);
}

#[test]
fn gate_qn5_linked_entry_and_link_digest() {
    conformance::contract_gate_qn5_linked_entry_and_link_digest(&DefaultVerificationGate);
}

#[test]
fn slot_monotonic_generations_and_empty_code() {
    conformance::contract_slot_monotonic_generations_and_empty_code(
        &DefaultSlotRegistry,
        "slot.test",
        &[0x90, 0xc3],
    );
}

#[test]
fn slot_faulted_generation_banned_from_reactivation() {
    let trap = TrapInfo {
        kind: TrapKind::Ill,
        fault_addr: 0,
        fault_pc: 0,
    };
    conformance::contract_slot_faulted_generation_banned_from_reactivation(
        &DefaultSlotRegistry,
        "slot.fault",
        &[0x90, 0xc3],
        trap,
    );
}

#[test]
fn slot_exhausted_fallback_disables_dispatch() {
    let trap = TrapInfo {
        kind: TrapKind::Segv,
        fault_addr: 0,
        fault_pc: 0,
    };
    conformance::contract_slot_exhausted_fallback_disables_dispatch(
        &DefaultSlotRegistry,
        "slot.disabled",
        trap,
    );
}

#[test]
fn slot_qn6_lock_hierarchy_and_durable_intent() {
    conformance::contract_slot_qn6_lock_hierarchy_and_durable_intent(&DefaultSlotRegistry);
}

#[test]
fn journal_readonly_never_creates_lock_or_repairs() {
    conformance::contract_journal_readonly_never_creates_lock_or_repairs(
        &DefaultAuditJournal,
        Path::new("unused/journal"),
    );
}

#[test]
fn journal_monotonic_seq() {
    conformance::contract_journal_monotonic_seq(
        &DefaultAuditJournal,
        Path::new("unused/journal"),
    );
}

#[test]
fn journal_qn8_implicit_baseline_replay() {
    conformance::contract_journal_qn8_implicit_baseline_replay(&DefaultAuditJournal);
}

#[test]
fn overlay_rejects_overlapping_layers() {
    conformance::contract_overlay_rejects_overlapping_layers(
        &DefaultOverlay,
        Path::new("unused/shared"),
        "macos-aarch64",
    );
}

#[test]
fn overlay_refuses_symlinks_in_cow() {
    conformance::contract_overlay_refuses_symlinks_in_cow(
        &DefaultOverlay,
        Path::new("unused/seed"),
        Path::new("unused/user"),
    );
}

#[test]
fn overlay_qn9_atomic_exchange_and_dry_run() {
    conformance::contract_overlay_qn9_atomic_exchange_and_dry_run(&DefaultOverlay);
}

#[test]
fn hostcall_abi_and_sanitization() {
    conformance::contract_hostcall_abi_and_sanitization(&DefaultHostcall);
}

#[test]
fn hostcall_qn7_null_ctx_for_verified() {
    conformance::contract_hostcall_qn7_null_ctx_for_verified(&DefaultHostcall);
}

#[test]
fn linked_rejects_unadmitted_entry() {
    conformance::contract_linked_rejects_unadmitted_entry(&DefaultLinkedAssembly, "other.sym");
}

#[test]
fn linked_qn12_single_set_and_destructive_swap() {
    conformance::contract_linked_qn12_single_set_and_destructive_swap(&DefaultLinkedAssembly);
}

#[test]
fn regression_monotonic_no_materialize_qn11() {
    conformance::contract_regression_monotonic_no_materialize_qn11(&DefaultRegressionStore, b"boom");
}

#[test]
fn audit_bundle_rejects_missing_dir() {
    conformance::contract_audit_bundle_rejects_missing_dir(
        &DefaultAuditTool,
        Path::new("unused/missing_bundle"),
    );
}

#[test]
fn core_toctou_and_qn13() {
    conformance::contract_core_toctou_and_qn13(&DefaultTrustedCore);
}

#[cfg(feature = "rewrite")]
#[test]
fn rewrite_option_b_only() {
    conformance::contract_rewrite_option_b_only(&kervex_native::DefaultSelfRewritingLoop);
}
