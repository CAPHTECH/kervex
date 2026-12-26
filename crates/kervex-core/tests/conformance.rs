//! Persistent conformance test runner for `kervex-core`.
//!
//! Uses explicit `#[test]` functions (no `macro_rules!`) so every test edge
//! remains visible to static AST analysis (`codegraphen`).

use kervex_core::{
    DefaultPathGuard, DefaultReadySignaler, PureSha256Hasher, StdJsonCodec, StdTomlScanner,
    TwinSupervisor,
};
use kervex_core_spec::conformance;

#[test]
fn kervex_profile_wire_compatibility() {
    conformance::contract_kervex_profile_wire_compatibility();
}

#[test]
fn oritaku_profile_isolation() {
    conformance::contract_oritaku_profile_isolation();
}

#[test]
fn profile_validation() {
    conformance::contract_profile_validation::<TwinSupervisor>();
}

#[test]
fn core_slot_symmetry() {
    conformance::contract_core_slot_symmetry();
}

#[test]
fn crash_classification() {
    conformance::contract_crash_classification();
}

#[test]
fn sha256_nist_vectors() {
    conformance::contract_sha256_nist_vectors(&PureSha256Hasher);
}

#[test]
fn json_checked_rejects_shadowed_tokens() {
    conformance::contract_json_checked_rejects_shadowed_tokens(&StdJsonCodec);
}

#[test]
fn toml_scanner_invariants() {
    conformance::contract_toml_scanner_invariants(&StdTomlScanner);
}

#[test]
fn next_cli_path_rejects_empty() {
    conformance::contract_next_cli_path_rejects_empty(&DefaultPathGuard);
}

#[test]
fn ready_signal_handshake() {
    conformance::contract_ready_signal_handshake(&DefaultReadySignaler);
}

#[test]
fn commit_parents_lineage_fail_closed() {
    conformance::contract_commit_parents_lineage_fail_closed::<TwinSupervisor>();
}

#[test]
fn lock_ordering_and_pending_stage_exclusion() {
    conformance::contract_lock_ordering_and_pending_stage_exclusion();
}
