//! Persistent conformance test runner for `kervex-evolve`.
//!
//! Uses explicit `#[test]` functions (no `macro_rules!`) so static call-graph
//! analyzers (e.g. `codegraphen`) observe every contract test edge directly.

use kervex_evolve::{
    DefaultBackendRegistry, DefaultBoundaryGuard, DefaultCoreUpgrader, DefaultLedgerStore,
    DefaultPatchCodec,
};
use kervex_evolve_spec::{conformance, BoundaryPolicy};

#[test]
fn backend_kind_parsing() {
    conformance::contract_backend_kind_parsing();
}

#[test]
fn synthesis_request_defaults_and_render() {
    conformance::contract_synthesis_request_defaults_and_render();
}

#[test]
fn backend_registry_builtins_and_custom() {
    let mut reg = DefaultBackendRegistry;
    conformance::contract_backend_registry_builtins_and_custom(&mut reg);
}

#[test]
fn agent_env_profile_and_defaults() {
    conformance::contract_agent_env_profile_and_defaults();
}

#[test]
fn boundary_guard_kervex_default() {
    let guard = DefaultBoundaryGuard::new(BoundaryPolicy::kervex_default());
    conformance::contract_boundary_guard_kervex_default(&guard);
}

#[test]
fn boundary_guard_rejects_case_variants() {
    let guard = DefaultBoundaryGuard::new(BoundaryPolicy::kervex_default());
    conformance::contract_boundary_guard_rejects_case_variants(&guard);
}

#[test]
fn scratch_manifest_detects_mutation() {
    let guard = DefaultBoundaryGuard::new(BoundaryPolicy::kervex_default());
    conformance::contract_scratch_manifest_detects_mutation(&guard);
}

#[test]
fn patch_codec_strict_and_fail_closed() {
    let guard = DefaultBoundaryGuard::new(BoundaryPolicy::kervex_default());
    let codec = DefaultPatchCodec;
    conformance::contract_patch_codec_strict_and_fail_closed(&codec, &guard);
}

#[test]
fn boundary_policy_multi_crate_and_case_rules() {
    conformance::contract_boundary_policy_multi_crate_and_case_rules();
}

#[test]
fn build_target_sibling_output_dir() {
    conformance::contract_build_target_sibling_output_dir();
}

#[test]
fn evolve_config_argument_validation() {
    conformance::contract_evolve_config_argument_validation();
}

#[test]
fn build_target_manifest_and_scratch_exclusions() {
    conformance::contract_build_target_manifest_and_scratch_exclusions();
}

#[test]
fn evolution_status_round_trip() {
    conformance::contract_evolution_status_round_trip();
}

#[test]
fn ledger_rejects_non_operator_status() {
    let guard = DefaultBoundaryGuard::new(BoundaryPolicy::kervex_default());
    let ledger = DefaultLedgerStore::new("/tmp/kervex-conformance-ledger");
    conformance::contract_ledger_rejects_non_operator_status(&ledger, &guard);
}

#[test]
fn ledger_v4_schema_and_lineage_adoption() {
    let ledger = DefaultLedgerStore::new("/tmp/kervex-conformance-ledger");
    conformance::contract_ledger_v4_schema_and_lineage_adoption(&ledger);
}

#[test]
fn noop_upgrade_asset_hook() {
    conformance::contract_noop_upgrade_asset_hook();
}

#[test]
fn upgrade_absorption_and_asset_hook_semantics() {
    let upgrader = DefaultCoreUpgrader;
    let guard = DefaultBoundaryGuard::new(BoundaryPolicy::kervex_default());
    conformance::contract_upgrade_absorption_and_asset_hook_semantics(&upgrader, &guard);
}
