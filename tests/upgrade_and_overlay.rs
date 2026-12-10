//! End-to-end integration tests for Upstream Update & User Evolution Isolation:
//! - Phase A: Two-layer Periphery Overlay (Seed + User Layer), Copy-on-Write
//!   materialization, runtime trap regression capture isolation, monotonic
//!   suite merge, and ContractChanged protection.
//! - Phase B: Core Evolution Ledger (`src/ledger.rs`), cumulative `/evolve-core`
//!   stacking, Fast-Path binary upgrade, Clean Apply + Absorbed detection,
//!   Dry-Run / `--no-ai` fail-closed conflict handling, Intent-Based AI Rebase
//!   with Immutable Boundary Guard enforcement, and CLI subcommands (`upgrade`,
//!   `evolutions`, `slots`).

use kervex::agent::{
    AgentBackend, AgentError, BackendCapabilities, BackendHealth, BackendKind, SynthesisRequest,
    SynthesisResponse,
};
use kervex::core::TrustedCore;
use kervex::evolve::{CoreEvolveConfig, CoreEvolver, EvolveError};
use kervex::gate::{CliMukozDriver, VerificationGate};
use kervex::journal::sha256_hex;
use kervex::ledger::{EvolutionStatus, LedgerStore};
use kervex::loop_host::{AgentLoopHost, LoopHostConfig, SlotCatalog};
use kervex::overlay::{
    inspect_or_sync_user_slot, materialize_slot_cow, SlotOrigin, SlotOriginMetadata,
    SlotSyncStatus, ORIGIN_FILENAME,
};
use kervex::pal;
use kervex::regression::{append_suite_regression_raw, extract_suite_var_values};
use kervex::twin::{CoreSlot, PreflightPolicy, TwinSupervisor};
use kervex::upgrade::{CoreUpgrader, EntryUpgradeAction, UpgradeConfig, UpgradeError, UpgradeMode};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("kervex-upov-{tag}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ScriptedBackend {
    responses: Mutex<Vec<SynthesisResponse>>,
    requests: Mutex<Vec<SynthesisRequest>>,
}

impl ScriptedBackend {
    fn new(responses: Vec<SynthesisResponse>) -> Self {
        Self {
            responses: Mutex::new(responses),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn seen_requests(&self) -> Vec<SynthesisRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl AgentBackend for ScriptedBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Custom("upgrade-mock".to_string())
    }
    fn name(&self) -> &str {
        "Upgrade Mock Agent"
    }
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_streaming: false,
            supports_sessions: true,
            protocol: "mock".to_string(),
        }
    }
    fn probe(&self) -> BackendHealth {
        BackendHealth {
            available: true,
            binary_path: None,
            detail: "mock".to_string(),
        }
    }
    fn synthesize(&self, req: &SynthesisRequest) -> Result<SynthesisResponse, AgentError> {
        self.requests.lock().unwrap().push(req.clone());
        let mut q = self.responses.lock().unwrap();
        if q.is_empty() {
            return Err(AgentError::InvalidResponse {
                backend: "upgrade-mock".to_string(),
                detail: "no scripted responses remaining".to_string(),
            });
        }
        Ok(q.remove(0))
    }
}

fn mock_patch(session: &str, patch_json: &str) -> SynthesisResponse {
    SynthesisResponse {
        backend_kind: BackendKind::CodexAppServer,
        session_id: Some(session.to_string()),
        proposed_summary: format!("KERVEX_CORE_PATCH: {patch_json}"),
        raw_output: String::new(),
        artifact_bytes: None,
        artifact_path: None,
        metadata: BTreeMap::new(),
    }
}

fn copy_dir_all(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else if ty.is_file() {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn suite_filename_for_host() -> &'static str {
    match pal::target_info().pal_id {
        "macos-aarch64" => "suite.aarch64.toml",
        "linux-x86_64" => "suite.x86_64.toml",
        _ => "suite.toml",
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn host_ok_code() -> Vec<u8> {
    // mov x0, #0 ; ret
    [0xD280_0000u32, 0xD65F_03C0u32]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn host_ok_code() -> Vec<u8> {
    // xor eax, eax ; ret
    vec![0x31, 0xC0, 0xC3]
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn host_sigill_code() -> Vec<u8> {
    0x0000_0000u32.to_le_bytes().to_vec()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn host_sigill_code() -> Vec<u8> {
    vec![0x0F, 0x0B]
}

fn build_synthetic_project(dir: &Path, version: &str, main_rs: &str) -> PathBuf {
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        format!("[package]\nname = \"kervex\"\nversion = \"{version}\"\nedition = \"2021\"\n\n[workspace]\n"),
    )
    .unwrap();
    std::fs::write(dir.join("src/main.rs"), main_rs).unwrap();

    let mut cmd = Command::new("cargo");
    cmd.args(["build", "--offline", "--bin", "kervex"])
        .current_dir(dir);
    #[cfg(target_os = "macos")]
    if Path::new("/Library/Developer/CommandLineTools").is_dir() {
        cmd.env("DEVELOPER_DIR", "/Library/Developer/CommandLineTools");
    }
    let st = cmd.status().expect("cargo build synthetic");
    assert!(st.success(), "cargo build failed for {}", dir.display());
    dir.join("target/debug/kervex")
}

fn write_synthetic_v1(dir: &Path, version: &str) -> PathBuf {
    build_synthetic_project(
        dir,
        version,
        r#"use std::env;
use std::process::ExitCode;

pub fn feature_a() -> &'static str {
    "base-a"
}

pub fn feature_b() -> &'static str {
    "base-b"
}

fn signal_ready() {
    if let (Ok(path), Ok(tok)) = (env::var("KERVEX_TWIN_READY_FILE"), env::var("KERVEX_TWIN_TOKEN")) {
        let _ = std::fs::write(path, format!("{tok}\n"));
    }
}

fn main() -> ExitCode {
    signal_ready();
    let arg = env::args().nth(1).unwrap_or_default();
    if arg == "self-test" {
        println!("[PASS] synthetic self-test");
        return ExitCode::SUCCESS;
    }
    println!("a={} b={}", feature_a(), feature_b());
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_features_non_empty() {
        assert!(!feature_a().is_empty());
        assert!(!feature_b().is_empty());
    }
}
"#,
    )
}

// ---------------------------------------------------------------------------
// Test 1: Phase A — Periphery Two-Layer Overlay & Copy-on-Write
// ---------------------------------------------------------------------------

#[test]
fn test_periphery_two_layer_overlay_cow_preserves_seed_dir() {
    let tmp = TempDirGuard::new("overlay-cow");
    let seed_slots = tmp.path().join("seed_slots");
    let user_slots = tmp.path().join("user_slots");
    let journal_dir = tmp.path().join("journal");
    let store_dir = tmp.path().join("store");
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&user_slots).unwrap();

    let repo_copy_bounded = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded");
    copy_dir_all(&repo_copy_bounded, &seed_slots.join("copy_bounded"));

    let pal_id = pal::target_info().pal_id;
    let suite_name = suite_filename_for_host();
    let seed_suite = seed_slots.join("copy_bounded").join(suite_name);
    let seed_suite_sha_before = sha256_hex(&std::fs::read(&seed_suite).unwrap());

    // Initially, slot comes exclusively from Seed layer.
    let initial = SlotCatalog::discover_layered(Some(&seed_slots), Some(&user_slots), pal_id)
        .expect("discover layered");
    let slot = initial
        .get("slot.copy_bounded")
        .expect("seed slot discovered");
    assert_eq!(slot.origin, SlotOrigin::Seed);

    // Prepare TrustedCore with a trapping Gen-2 on slot.copy_bounded so /call triggers
    // runtime fault -> CoW materialization -> regression append into user_slots only.
    let core = TrustedCore::new(&journal_dir).expect("core");
    core.register_slot("slot.copy_bounded").expect("reg");
    core.stage_and_activate("slot.copy_bounded", &host_ok_code(), "ok gen1")
        .expect("gen1");
    core.stage_and_activate("slot.copy_bounded", &host_sigill_code(), "sigill gen2")
        .expect("gen2");

    let gate = VerificationGate::with_cli(CliMukozDriver::from_env_or_default());
    let cfg = LoopHostConfig::new(&seed_slots, &store_dir, &work_dir).user_slots_dir(&user_slots);
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("loop host");

    let rep = host.handle_line("/call slot.copy_bounded boom");
    assert!(!rep.ok, "trapped call must report error: {}", rep.output);
    assert!(rep.output.contains("TRAPPED & ROLLED BACK"));

    // Seed suite file MUST be byte-for-byte untouched!
    let seed_suite_sha_after = sha256_hex(&std::fs::read(&seed_suite).unwrap());
    assert_eq!(
        seed_suite_sha_before, seed_suite_sha_after,
        "Seed Layer suite.toml must NEVER be modified on runtime trap!"
    );

    // User Layer CoW copy and .kervex-origin.json MUST exist and contain regression "626f6f6d".
    let user_slot_dir = user_slots.join("copy_bounded");
    assert!(user_slot_dir.join(ORIGIN_FILENAME).is_file());
    let origin_meta = SlotOriginMetadata::from_json_str(
        &std::fs::read_to_string(user_slot_dir.join(ORIGIN_FILENAME)).unwrap(),
    )
    .expect("parse origin json");
    assert_eq!(origin_meta.seed_dir_name, "copy_bounded");

    let user_suite_text = std::fs::read_to_string(user_slot_dir.join(suite_name)).unwrap();
    let user_vars = extract_suite_var_values(&user_suite_text);
    assert!(
        user_vars
            .iter()
            .any(|(_, vals)| vals.iter().any(|v| v == "626f6f6d")),
        "expected regression hex for 'boom' in user suite:\n{user_suite_text}"
    );

    // Re-discovering layered catalog now shows UserOverride shadowing Seed.
    let overlaid = SlotCatalog::discover_layered(Some(&seed_slots), Some(&user_slots), pal_id)
        .expect("discover overlaid");
    assert_eq!(
        overlaid.get("slot.copy_bounded").unwrap().origin,
        SlotOrigin::UserOverride
    );
    assert!(host
        .handle_line("/slots")
        .output
        .contains("origin=user-override"));
}

// ---------------------------------------------------------------------------
// Test 2: Phase A — Monotonic Suite Merge & ContractChanged Protection
// ---------------------------------------------------------------------------

#[test]
fn test_seed_suite_monotonic_merge_and_contract_change_protection() {
    let tmp = TempDirGuard::new("overlay-sync");
    let seed_slots = tmp.path().join("seed_slots");
    let user_slots = tmp.path().join("user_slots");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed_slots.join("copy_bounded"),
    );

    let suite_name = suite_filename_for_host();
    let seed_slot_dir = seed_slots.join("copy_bounded");
    let seed_contract = seed_slot_dir.join("contract.toml");
    let user_slot_dir = materialize_slot_cow(
        &seed_slot_dir,
        &user_slots,
        suite_name,
        Some(&seed_contract),
    )
    .expect("cow materialize");

    let user_suite = user_slot_dir.join(suite_name);
    let seed_suite = seed_slot_dir.join(suite_name);

    // User records a private regression case ("1122").
    append_suite_regression_raw(&user_suite, "src", "1122").expect("append user regression");

    // Upstream adds a new test case ("aabb") to Seed's suite without touching contract.toml.
    append_suite_regression_raw(&seed_suite, "src", "aabb").expect("append seed regression");

    // Dry-run inspection detects the pending merge without modifying user_suite yet.
    let preview =
        inspect_or_sync_user_slot(&seed_slots, &user_slot_dir, suite_name, false).expect("preview");
    assert_eq!(
        preview,
        SlotSyncStatus::PendingRegressions(vec!["src=aabb".to_string()])
    );

    // Real merge adds "aabb" monotonically while preserving user's "1122"!
    let synced =
        inspect_or_sync_user_slot(&seed_slots, &user_slot_dir, suite_name, true).expect("sync");
    assert_eq!(
        synced,
        SlotSyncStatus::MergedRegressions(vec!["src=aabb".to_string()])
    );
    let merged_vars = extract_suite_var_values(&std::fs::read_to_string(&user_suite).unwrap());
    let src_vals = &merged_vars.iter().find(|(k, _)| k == "src").unwrap().1;
    assert!(src_vals.iter().any(|v| v == "1122"));
    assert!(src_vals.iter().any(|v| v == "aabb"));

    // Second sync reports UpToDate.
    assert_eq!(
        inspect_or_sync_user_slot(&seed_slots, &user_slot_dir, suite_name, true).unwrap(),
        SlotSyncStatus::UpToDate
    );

    // Upstream breaking change to contract.toml MUST trigger ContractChanged and
    // leave user's contract.toml intact!
    let user_contract_before =
        std::fs::read_to_string(user_slot_dir.join("contract.toml")).unwrap();
    std::fs::write(
        &seed_contract,
        format!("{user_contract_before}\n# breaking change\n"),
    )
    .unwrap();
    let contract_status = inspect_or_sync_user_slot(&seed_slots, &user_slot_dir, suite_name, true)
        .expect("contract check");
    assert!(matches!(
        contract_status,
        SlotSyncStatus::ContractChanged { .. }
    ));
    assert_eq!(
        std::fs::read_to_string(user_slot_dir.join("contract.toml")).unwrap(),
        user_contract_before
    );
}

// ---------------------------------------------------------------------------
// Test 3: Phase B — Ledger Persistence & Cumulative `/evolve-core` Stacking
// ---------------------------------------------------------------------------

#[test]
fn test_ledger_persistence_and_cumulative_evolve_stacking() {
    let tmp = TempDirGuard::new("cumulative-evolve");
    let src_dir = tmp.path().join("src_v1");
    let twin_dir = tmp.path().join("twin");
    let work_dir = tmp.path().join("work");
    let ledger_dir = tmp.path().join("evolutions");

    let v1_bin = write_synthetic_v1(&src_dir, "0.1.0");
    TwinSupervisor::init(&twin_dir, &v1_bin, "v1").expect("init twin");

    // Evolution 1: customize feature_a() -> "evolved-a"
    let agent1 = ScriptedBackend::new(vec![mock_patch(
        "s1",
        "{\"summary\":\"upgrade feature_a\",\"edits\":[{\"path\":\"src/main.rs\",\"find\":\"pub fn feature_a() -> &'static str {\\n    \\\"base-a\\\"\\n}\",\"replace\":\"pub fn feature_a() -> &'static str {\\n    \\\"evolved-a\\\"\\n}\"}]}",
    )]);
    let cfg1 = CoreEvolveConfig::new(
        &src_dir,
        &twin_dir,
        &work_dir,
        "Upgrade feature_a to evolved-a",
    )
    .ledger_dir(&ledger_dir)
    .build_release(false)
    .skip_clippy(true)
    .preflight(PreflightPolicy::default().run_self_test(true));
    let out1 = CoreEvolver::evolve(&agent1, &cfg1).expect("evolve 1");
    assert_eq!(out1.ledger_entry_id.as_deref(), Some("evo-0001"));
    assert_eq!(out1.staged_slot, CoreSlot::B);

    // Promote Slot B -> A/B simulated via launch so next stage targets Slot A, or run launch self-test.
    let mut sup = TwinSupervisor::open(&twin_dir).unwrap();
    sup.supervise_launch(&["self-test".to_string()], 5_000)
        .expect("commit evo 1");

    // Evolution 2: customize feature_b() -> "evolved-b" WITHOUT losing evo-0001's feature_a()!
    let agent2 = ScriptedBackend::new(vec![mock_patch(
        "s2",
        "{\"summary\":\"upgrade feature_b\",\"edits\":[{\"path\":\"src/main.rs\",\"find\":\"pub fn feature_b() -> &'static str {\\n    \\\"base-b\\\"\\n}\",\"replace\":\"pub fn feature_b() -> &'static str {\\n    \\\"evolved-b\\\"\\n}\"}]}",
    )]);
    let cfg2 = CoreEvolveConfig::new(
        &src_dir,
        &twin_dir,
        &work_dir,
        "Upgrade feature_b to evolved-b",
    )
    .ledger_dir(&ledger_dir)
    .build_release(false)
    .skip_clippy(true)
    .preflight(PreflightPolicy::default().run_self_test(true));
    let out2 = CoreEvolver::evolve(&agent2, &cfg2).expect("evolve 2");
    assert_eq!(out2.ledger_entry_id.as_deref(), Some("evo-0002"));
    assert!(
        agent2.seen_requests()[0]
            .prompt
            .contains("[Stacked Prior User Evolutions"),
        "second evolution prompt must announce stacked prior evolutions"
    );

    // Commit Slot A and verify the running binary has BOTH evolved-a AND evolved-b!
    let mut sup = TwinSupervisor::open(&twin_dir).unwrap();
    let launch = sup.supervise_launch(&[], 5_000).expect("commit evo 2");
    match launch {
        kervex::twin::SuperviseOutcome::Promoted { stdout, .. } => {
            assert!(
                stdout.contains("a=evolved-a b=evolved-b"),
                "expected stacked evolutions in output, got: {stdout}"
            );
        }
        other => panic!("expected Promoted, got {other:?}"),
    }

    let store = LedgerStore::open_or_create(&ledger_dir).unwrap();
    let entries = store.list_entries().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].id, "evo-0001");
    assert_eq!(entries[1].id, "evo-0002");
}

// ---------------------------------------------------------------------------
// Test 4: Phase B — Fast-Path Binary Upgrade (Empty Ledger)
// ---------------------------------------------------------------------------

#[test]
fn test_upgrade_fast_path_binary_when_ledger_empty() {
    let tmp = TempDirGuard::new("upgrade-fast");
    let v1_dir = tmp.path().join("src_v1");
    let v2_dir = tmp.path().join("src_v2");
    let twin_dir = tmp.path().join("twin");
    let ledger_dir = tmp.path().join("evolutions");
    let work_dir = tmp.path().join("work");

    let v1_bin = write_synthetic_v1(&v1_dir, "0.1.0");
    let v2_bin = write_synthetic_v1(&v2_dir, "0.2.0");
    TwinSupervisor::init(&twin_dir, &v1_bin, "v0.1.0").expect("init twin");

    let cfg = UpgradeConfig::new(&twin_dir, &ledger_dir, &work_dir)
        .new_bin(&v2_bin)
        .new_source_dir(&v2_dir)
        .build_release(false);
    let outcome = CoreUpgrader::upgrade(None, &cfg).expect("fast path upgrade");
    assert_eq!(outcome.mode, UpgradeMode::FastPathBinary);
    assert_eq!(outcome.staged_slot, Some(CoreSlot::B));
    assert!(outcome.entries.is_empty());

    let sup = TwinSupervisor::open(&twin_dir).unwrap();
    assert_eq!(sup.status().pending_slot, Some(CoreSlot::B));
}

// ---------------------------------------------------------------------------
// Test 5: Phase B — Clean Apply & Absorbed-By-Upstream Detection
// ---------------------------------------------------------------------------

#[test]
fn test_upgrade_clean_apply_and_absorbed_detection() {
    let tmp = TempDirGuard::new("upgrade-clean-absorbed");
    let v1_dir = tmp.path().join("src_v1");
    let v2_dir = tmp.path().join("src_v2");
    let twin_dir = tmp.path().join("twin");
    let evolve_work = tmp.path().join("evolve_work");
    let upgrade_work = tmp.path().join("upgrade_work");
    let ledger_dir = tmp.path().join("evolutions");

    let v1_bin = write_synthetic_v1(&v1_dir, "0.1.0");
    TwinSupervisor::init(&twin_dir, &v1_bin, "v0.1.0").expect("init");

    // evo-0001: clean-applies on v2
    let a1 = ScriptedBackend::new(vec![mock_patch(
        "s1",
        "{\"summary\":\"custom feature_a\",\"edits\":[{\"path\":\"src/main.rs\",\"find\":\"pub fn feature_a() -> &'static str {\\n    \\\"base-a\\\"\\n}\",\"replace\":\"pub fn feature_a() -> &'static str {\\n    \\\"user-a\\\"\\n}\"}]}",
    )]);
    CoreEvolver::evolve(
        &a1,
        &CoreEvolveConfig::new(&v1_dir, &twin_dir, &evolve_work, "Customize feature_a")
            .ledger_dir(&ledger_dir)
            .build_release(false)
            .skip_clippy(true),
    )
    .expect("evo 1");
    TwinSupervisor::open(&twin_dir)
        .unwrap()
        .supervise_launch(&["self-test".to_string()], 5_000)
        .unwrap();

    // evo-0002: will be absorbed by upstream v0.2.0
    let a2 = ScriptedBackend::new(vec![mock_patch(
        "s2",
        "{\"summary\":\"fix feature_b\",\"edits\":[{\"path\":\"src/main.rs\",\"find\":\"pub fn feature_b() -> &'static str {\\n    \\\"base-b\\\"\\n}\",\"replace\":\"pub fn feature_b() -> &'static str {\\n    \\\"upstream-fixed-b\\\"\\n}\"}]}",
    )]);
    CoreEvolver::evolve(
        &a2,
        &CoreEvolveConfig::new(&v1_dir, &twin_dir, &evolve_work, "Fix feature_b")
            .ledger_dir(&ledger_dir)
            .build_release(false)
            .skip_clippy(true),
    )
    .expect("evo 2");
    TwinSupervisor::open(&twin_dir)
        .unwrap()
        .supervise_launch(&["self-test".to_string()], 5_000)
        .unwrap();

    // Upstream v0.2.0 already incorporates `upstream-fixed-b` and leaves `feature_a` clean to apply,
    // plus adds `v0.2.0` greeting marker in output!
    build_synthetic_project(
        &v2_dir,
        "0.2.0",
        r#"use std::env;
use std::process::ExitCode;

pub fn feature_a() -> &'static str {
    "base-a"
}

pub fn feature_b() -> &'static str {
    "upstream-fixed-b"
}

fn signal_ready() {
    if let (Ok(path), Ok(tok)) = (env::var("KERVEX_TWIN_READY_FILE"), env::var("KERVEX_TWIN_TOKEN")) {
        let _ = std::fs::write(path, format!("{tok}\n"));
    }
}

fn main() -> ExitCode {
    signal_ready();
    let arg = env::args().nth(1).unwrap_or_default();
    if arg == "self-test" {
        println!("[PASS] synthetic v0.2.0");
        return ExitCode::SUCCESS;
    }
    println!("v0.2.0 a={} b={}", feature_a(), feature_b());
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_features_non_empty() {
        assert!(!feature_a().is_empty());
        assert!(!feature_b().is_empty());
    }
}
"#,
    );

    // Run upgrade with --no-ai (backend = None): must succeed cleanly without LLM!
    let up_cfg = UpgradeConfig::new(&twin_dir, &ledger_dir, &upgrade_work)
        .new_source_dir(&v2_dir)
        .allow_ai_rebase(false)
        .build_release(false)
        .skip_clippy(true);
    let outcome = CoreUpgrader::upgrade(None, &up_cfg).expect("clean + absorbed upgrade");
    assert_eq!(outcome.mode, UpgradeMode::RebasedSource);
    assert_eq!(outcome.new_version, "0.2.0");
    assert_eq!(outcome.entries[0].action, EntryUpgradeAction::CleanApplied);
    assert_eq!(
        outcome.entries[1].action,
        EntryUpgradeAction::AbsorbedByUpstream
    );

    let mut sup = TwinSupervisor::open(&twin_dir).unwrap();
    match sup.supervise_launch(&[], 5_000).expect("launch upgraded") {
        kervex::twin::SuperviseOutcome::Promoted { stdout, .. } => {
            assert!(
                stdout.contains("v0.2.0 a=user-a b=upstream-fixed-b"),
                "unexpected upgraded output: {stdout}"
            );
        }
        other => panic!("expected Promoted, got {other:?}"),
    }

    let store = LedgerStore::open_or_create(&ledger_dir).unwrap();
    assert_eq!(store.load_ledger().unwrap().base_kervex_version, "0.2.0");
    assert_eq!(
        store.load_entry("evo-0001").unwrap().status,
        EvolutionStatus::Active
    );
    assert_eq!(
        store.load_entry("evo-0002").unwrap().status,
        EvolutionStatus::AbsorbedByUpstream
    );
}

// ---------------------------------------------------------------------------
// Test 6: Phase B — Conflict Dry-Run, --no-ai Fail-Closed & Intent-Based AI Rebase
// ---------------------------------------------------------------------------

#[test]
fn test_upgrade_conflict_dry_run_no_ai_and_ai_intent_rebase() {
    let tmp = TempDirGuard::new("upgrade-conflict");
    let v1_dir = tmp.path().join("src_v1");
    let v2_dir = tmp.path().join("src_v2");
    let twin_dir = tmp.path().join("twin");
    let evolve_work = tmp.path().join("evolve_work");
    let upgrade_work = tmp.path().join("upgrade_work");
    let ledger_dir = tmp.path().join("evolutions");

    let v1_bin = write_synthetic_v1(&v1_dir, "0.1.0");
    TwinSupervisor::init(&twin_dir, &v1_bin, "v0.1.0").expect("init");

    let a1 = ScriptedBackend::new(vec![mock_patch(
        "s1",
        "{\"summary\":\"use user-a\",\"edits\":[{\"path\":\"src/main.rs\",\"find\":\"pub fn feature_a() -> &'static str {\\n    \\\"base-a\\\"\\n}\",\"replace\":\"pub fn feature_a() -> &'static str {\\n    \\\"user-a\\\"\\n}\"}]}",
    )]);
    CoreEvolver::evolve(
        &a1,
        &CoreEvolveConfig::new(
            &v1_dir,
            &twin_dir,
            &evolve_work,
            "Return user-a from feature_a",
        )
        .ledger_dir(&ledger_dir)
        .build_release(false)
        .skip_clippy(true),
    )
    .expect("evo 1");
    TwinSupervisor::open(&twin_dir)
        .unwrap()
        .supervise_launch(&["self-test".to_string()], 5_000)
        .unwrap();

    // Upstream v0.2.0 refactored `feature_a` signature & return text -> conflicts with old `find`!
    build_synthetic_project(
        &v2_dir,
        "0.2.0",
        r#"use std::env;
use std::process::ExitCode;

pub fn feature_a(prefix: &str) -> String {
    format!("{prefix}:v2-base-a")
}

fn signal_ready() {
    if let (Ok(path), Ok(tok)) = (env::var("KERVEX_TWIN_READY_FILE"), env::var("KERVEX_TWIN_TOKEN")) {
        let _ = std::fs::write(path, format!("{tok}\n"));
    }
}

fn main() -> ExitCode {
    signal_ready();
    let arg = env::args().nth(1).unwrap_or_default();
    if arg == "self-test" {
        println!("[PASS] synthetic v0.2.0");
        return ExitCode::SUCCESS;
    }
    println!("v0.2.0 {}", feature_a("tag"));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_features_non_empty() {
        assert!(!feature_a("x").is_empty());
    }
}
"#,
    );

    // 1) Dry-run detects ConflictNeedsAi with zero mutation to ledger or Twin Core.
    let dry_cfg = UpgradeConfig::new(&twin_dir, &ledger_dir, &upgrade_work)
        .new_source_dir(&v2_dir)
        .dry_run(true)
        .build_release(false)
        .skip_clippy(true);
    let dry = CoreUpgrader::upgrade(None, &dry_cfg).expect("dry run");
    assert_eq!(dry.mode, UpgradeMode::DryRunPreview);
    assert!(matches!(
        dry.entries[0].action,
        EntryUpgradeAction::ConflictNeedsAi { .. }
    ));
    assert!(TwinSupervisor::open(&twin_dir)
        .unwrap()
        .status()
        .pending_slot
        .is_none());

    // 2) --no-ai fails closed with ConflictRequiresAi.
    let no_ai_cfg = UpgradeConfig::new(&twin_dir, &ledger_dir, &upgrade_work)
        .new_source_dir(&v2_dir)
        .allow_ai_rebase(false)
        .build_release(false)
        .skip_clippy(true);
    let err = CoreUpgrader::upgrade(None, &no_ai_cfg).expect_err("must fail without AI");
    assert!(matches!(err, UpgradeError::ConflictRequiresAi { .. }));

    // 3) AI rebase emitting a forbidden file (`src/twin.rs`) MUST be rejected fail-closed!
    let evil_agent = ScriptedBackend::new(vec![mock_patch(
        "evil",
        "{\"summary\":\"tamper supervisor\",\"edits\":[{\"path\":\"src/twin.rs\",\"find\":\"a\",\"replace\":\"b\"}]}",
    )]);
    let ai_cfg = UpgradeConfig::new(&twin_dir, &ledger_dir, &upgrade_work)
        .new_source_dir(&v2_dir)
        .allow_ai_rebase(true)
        .build_release(false)
        .skip_clippy(true);
    let evil_err = CoreUpgrader::upgrade(Some(&evil_agent), &ai_cfg)
        .expect_err("forbidden edit during AI rebase must fail closed");
    assert!(matches!(
        evil_err,
        UpgradeError::Evolve(EvolveError::ForbiddenPath { .. })
    ));

    // 4) Valid AI rebase preserves the user's intent adapted to the new `prefix` signature!
    let good_agent = ScriptedBackend::new(vec![mock_patch(
        "rebase-1",
        "{\"summary\":\"adapt user-a intent to v0.2.0 feature_a signature\",\"edits\":[{\"path\":\"src/main.rs\",\"find\":\"pub fn feature_a(prefix: &str) -> String {\\n    format!(\\\"{prefix}:v2-base-a\\\")\\n}\",\"replace\":\"pub fn feature_a(prefix: &str) -> String {\\n    format!(\\\"{prefix}:user-a\\\")\\n}\"}]}",
    )]);
    let rebased = CoreUpgrader::upgrade(Some(&good_agent), &ai_cfg).expect("AI rebase succeeds");
    assert_eq!(rebased.mode, UpgradeMode::RebasedSource);
    assert!(matches!(
        rebased.entries[0].action,
        EntryUpgradeAction::AiRebased { iterations: 1, .. }
    ));

    // Verify AI received original goal & upstream file content in prompt.
    let prompt = &good_agent.seen_requests()[0].prompt;
    assert!(prompt.contains("Return user-a from feature_a"));
    assert!(prompt.contains("pub fn feature_a(prefix: &str) -> String"));

    // Launch staged binary -> emits `v0.2.0 tag:user-a`!
    let mut sup = TwinSupervisor::open(&twin_dir).unwrap();
    match sup.supervise_launch(&[], 5_000).expect("launch rebased") {
        kervex::twin::SuperviseOutcome::Promoted { stdout, .. } => {
            assert!(
                stdout.contains("v0.2.0 tag:user-a"),
                "expected rebased output, got: {stdout}"
            );
        }
        other => panic!("expected Promoted, got {other:?}"),
    }

    let updated_entry = LedgerStore::open_or_create(&ledger_dir)
        .unwrap()
        .load_entry("evo-0001")
        .unwrap();
    assert_eq!(updated_entry.rebased_history.len(), 1);
    assert_eq!(updated_entry.rebased_history[0].method, "ai_rebased");
}

// ---------------------------------------------------------------------------
// Test 7: CLI Subcommands (`evolutions`, `slots`, `upgrade --dry-run`)
// ---------------------------------------------------------------------------

#[test]
fn test_cli_evolutions_slots_and_upgrade_subcommands() {
    let kervex_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    let tmp = TempDirGuard::new("cli-evo-slots");

    let ev = Command::new(&kervex_bin)
        .args(["evolutions", "list", "--home", tmp.path().to_str().unwrap()])
        .output()
        .expect("run kervex evolutions list");
    assert!(ev.status.success());
    let ev_out = String::from_utf8_lossy(&ev.stdout);
    assert!(ev_out.contains("Kervex Core Evolution Ledger"));

    let sl = Command::new(&kervex_bin)
        .args(["slots", "status", "--home", tmp.path().to_str().unwrap()])
        .output()
        .expect("run kervex slots status");
    assert!(sl.status.success());
    let sl_out = String::from_utf8_lossy(&sl.stdout);
    assert!(sl_out.contains("Kervex Layered Peripheral Slots"));
    assert!(sl_out.contains("slot.copy_bounded"));

    let up = Command::new(&kervex_bin)
        .args([
            "upgrade",
            "--dry-run",
            "--new-source",
            env!("CARGO_MANIFEST_DIR"),
            "--home",
            tmp.path().to_str().unwrap(),
        ])
        .output()
        .expect("run kervex upgrade --dry-run");
    assert!(
        up.status.success(),
        "upgrade --dry-run failed: {}",
        String::from_utf8_lossy(&up.stderr)
    );
    let up_out = String::from_utf8_lossy(&up.stdout);
    assert!(up_out.contains("Kervex Upgrade Result"));
    assert!(up_out.contains("Mode:           dry-run"));
}

#[test]
fn cow_collision_never_stamps_unrelated_user_directory() {
    let tmp = TempDirGuard::new("cow-collision");
    let seed = tmp.path().join("seed/copy_bounded");
    let user = tmp.path().join("user");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed,
    );
    let destination = user.join("copy_bounded");
    copy_dir_all(&seed, &destination);
    let unrelated_contract = std::fs::read_to_string(destination.join("contract.toml"))
        .unwrap()
        .replace("slot.copy_bounded", "slot.unrelated");
    std::fs::write(destination.join("contract.toml"), &unrelated_contract).unwrap();
    let result = materialize_slot_cow(
        &seed,
        &user,
        suite_filename_for_host(),
        Some(&seed.join("contract.toml")),
    );
    assert!(
        result.is_err(),
        "an unprovenanced destination must not be adopted"
    );
    assert!(!user.join("copy_bounded").join(ORIGIN_FILENAME).exists());
    let valid_user = tmp.path().join("valid-user");
    let valid = materialize_slot_cow(
        &seed,
        &valid_user,
        suite_filename_for_host(),
        Some(&seed.join("contract.toml")),
    )
    .unwrap();
    assert_eq!(
        materialize_slot_cow(
            &seed,
            &valid_user,
            suite_filename_for_host(),
            Some(&seed.join("contract.toml"))
        )
        .unwrap(),
        valid
    );
    std::fs::copy(
        valid.join(ORIGIN_FILENAME),
        destination.join(ORIGIN_FILENAME),
    )
    .unwrap();
    assert!(
        materialize_slot_cow(
            &seed,
            &user,
            suite_filename_for_host(),
            Some(&seed.join("contract.toml"))
        )
        .is_err(),
        "matching directory provenance is not sufficient when slot IDs differ"
    );
    assert_eq!(
        std::fs::read_to_string(destination.join("contract.toml")).unwrap(),
        unrelated_contract
    );
}

#[test]
fn cow_origin_failure_does_not_publish_slot() {
    let tmp = TempDirGuard::new("cow-origin-failure");
    let seed = tmp.path().join("seed/copy_bounded");
    let user = tmp.path().join("user");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed,
    );
    std::fs::create_dir_all(seed.join(ORIGIN_FILENAME)).unwrap();
    assert!(materialize_slot_cow(
        &seed,
        &user,
        suite_filename_for_host(),
        Some(&seed.join("contract.toml"))
    )
    .is_err());
    assert!(
        !user.join("copy_bounded").exists(),
        "origin must be written before publication"
    );
}

#[test]
fn pending_slot_status_does_not_claim_merged() {
    let tmp = TempDirGuard::new("pending-status");
    let seed = tmp.path().join("seed/copy_bounded");
    let user = tmp.path().join("user");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed,
    );
    let suite = suite_filename_for_host();
    let dest =
        materialize_slot_cow(&seed, &user, suite, Some(&seed.join("contract.toml"))).unwrap();
    append_suite_regression_raw(&seed.join(suite), "src", "abcd1234").unwrap();
    let before = std::fs::read(dest.join(suite)).unwrap();
    let preview = inspect_or_sync_user_slot(seed.parent().unwrap(), &dest, suite, false).unwrap();
    assert!(
        preview.to_string().contains("pending"),
        "preview: {preview}"
    );
    assert_eq!(std::fs::read(dest.join(suite)).unwrap(), before);
}

#[test]
fn staged_upgrade_baseline_waits_for_commit() {
    let tmp = TempDirGuard::new("pending-ledger");
    let old_bin = write_synthetic_v1(&tmp.path().join("old"), "0.1.0");
    let source = tmp.path().join("new");
    let new_bin = write_synthetic_v1(&source, "0.2.0");
    let seed_slot = source.join("slots/copy_bounded");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed_slot,
    );
    let user = tmp.path().join("user");
    let suite = suite_filename_for_host();
    let user_slot = materialize_slot_cow(
        &seed_slot,
        &user,
        suite,
        Some(&seed_slot.join("contract.toml")),
    )
    .unwrap();
    append_suite_regression_raw(&seed_slot.join(suite), "src", "abcd9876").unwrap();
    let twin = tmp.path().join("twin");
    TwinSupervisor::init(&twin, &old_bin, "old").unwrap();
    let ledger = tmp.path().join("ledger");
    let cfg = UpgradeConfig::new(&twin, &ledger, tmp.path().join("work"))
        .new_source_dir(&source)
        .new_bin(&new_bin)
        .user_slots_dir(&user);
    CoreUpgrader::upgrade(None, &cfg).unwrap();
    assert!(
        std::fs::read_to_string(user_slot.join(suite))
            .unwrap()
            .contains("abcd9876"),
        "sync must use new-source/slots without an explicit seed override"
    );
    let store = LedgerStore::open_or_create(&ledger).unwrap();
    assert_eq!(
        store.load_ledger().unwrap().base_kervex_version,
        "",
        "staging must not change applied baseline"
    );
    let previous = std::fs::read(ledger.join("ledger.json")).unwrap();
    let sup = TwinSupervisor::open(&twin).unwrap();
    let record = sup.status().slot_b.as_ref().unwrap();
    let rejected = store.record_evolution(
        &twin,
        kervex::ledger::NewEvolutionRecord {
            base_kervex_version: "bad".to_string(),
            base_source_fingerprint: "bad".to_string(),
            goal: "forbidden".to_string(),
            summary: "forbidden".to_string(),
            focus_files: Vec::new(),
            edits: vec![kervex::evolve::FileEdit {
                path: "src/twin.rs".to_string(),
                find: "a".to_string(),
                replace: "b".to_string(),
            }],
            tests_passed: true,
            clippy_passed: true,
            resulting_core_sha256: record.sha256.clone(),
            twin_generation: record.generation,
        },
    );
    assert!(rejected.is_err());
    assert_eq!(
        std::fs::read(ledger.join("ledger.json")).unwrap(),
        previous,
        "invalid batch must not partially persist entries or baseline"
    );
    TwinSupervisor::open(&twin)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    assert_eq!(store.load_ledger().unwrap().base_kervex_version, "0.2.0");
}

#[test]
fn legacy_ledger_is_rejected_not_silently_reset() {
    let tmp = TempDirGuard::new("legacy-ledger");
    std::fs::write(
        tmp.path().join("ledger.json"),
        "{\"schema_version\":1,\"entry_ids\":[\"evo-0001\"]}",
    )
    .unwrap();
    let store = LedgerStore::open_or_create(tmp.path()).unwrap();
    assert!(store.list_entries().is_err());
    assert!(store.load_ledger().is_err());
}

#[test]
fn rejected_upgrade_leaves_user_origin_and_suite_unchanged() {
    let tmp = TempDirGuard::new("rejected-upgrade-sync");
    let source = tmp.path().join("new");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("Cargo.toml"),
        "[package]\nname = \"kervex\"\nversion = \"0.2.0\"\n",
    )
    .unwrap();
    let seed = source.join("slots/copy_bounded");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed,
    );
    let user = tmp.path().join("user");
    let suite = suite_filename_for_host();
    let dest =
        materialize_slot_cow(&seed, &user, suite, Some(&seed.join("contract.toml"))).unwrap();
    append_suite_regression_raw(&seed.join(suite), "src", "0123abcd").unwrap();
    let before_suite = std::fs::read(dest.join(suite)).unwrap();
    let before_origin = std::fs::read(dest.join(ORIGIN_FILENAME)).unwrap();
    let cfg = UpgradeConfig::new(
        tmp.path().join("twin"),
        tmp.path().join("ledger"),
        tmp.path().join("work"),
    )
    .new_source_dir(&source)
    .seed_slots_dir(seed.parent().unwrap())
    .user_slots_dir(&user)
    .new_bin(tmp.path().join("missing-bin"));
    assert!(CoreUpgrader::upgrade(None, &cfg).is_err());
    assert_eq!(
        std::fs::read(dest.join(suite)).unwrap(),
        before_suite,
        "failed validation must not sync suite"
    );
    assert_eq!(
        std::fs::read(dest.join(ORIGIN_FILENAME)).unwrap(),
        before_origin
    );
}

#[test]
fn upgrade_requires_explicit_target_source() {
    let tmp = TempDirGuard::new("explicit-upgrade-source");
    let output = Command::new(env!("CARGO_BIN_EXE_kervex"))
        .args(["upgrade", "--dry-run", "--home"])
        .arg(tmp.path())
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "upgrade must not infer the old checkout"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("--new-source"));
}

#[test]
fn rewrite_only_attempts_do_not_pin_seed_slots() {
    let tmp = TempDirGuard::new("rewrite-not-cow");
    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let user = tmp.path().join("user");
    let core = TrustedCore::with_backend(
        tmp.path().join("journal"),
        Box::new(ScriptedBackend::new(Vec::new())),
    )
    .unwrap();
    let cfg = LoopHostConfig::new(&seed, tmp.path().join("store"), tmp.path().join("work"))
        .user_slots_dir(&user);
    let mut host = AgentLoopHost::new(
        core,
        VerificationGate::with_cli(CliMukozDriver::from_env_or_default()),
        cfg,
    )
    .unwrap();
    for command in [
        "/rewrite slot.copy_bounded improve",
        "/rewrite pipeline.double_inc improve",
    ] {
        let result = host.handle_line(command);
        assert!(
            !result.ok,
            "empty scripted backend must stop before verification"
        );
        assert!(
            !user.exists(),
            "rewrite-only attempt must not materialize a seed: {}",
            result.output
        );
    }
    let mut response = mock_patch("plan", "unused");
    response.proposed_summary = "KERVEX_ACTION: {\"action\":\"dispatch\",\"slot_id\":\"slot.copy_bounded\",\"input\":\"hello\",\"auto_heal\":true}".to_string();
    let core = TrustedCore::with_backend(
        tmp.path().join("heal-journal"),
        Box::new(ScriptedBackend::new(vec![response])),
    )
    .unwrap();
    let cfg = LoopHostConfig::new(
        &seed,
        tmp.path().join("store"),
        tmp.path().join("heal-work"),
    )
    .user_slots_dir(&user);
    let mut host = AgentLoopHost::new(
        core,
        VerificationGate::with_cli(CliMukozDriver::from_env_or_default()),
        cfg,
    )
    .unwrap();
    let result = host.handle_line("please copy hello");
    assert!(result.output.contains("auto-heal"), "{}", result.output);
    assert!(!user.exists(), "gen-0 auto-heal is not a regression append");
}

#[test]
fn explicit_seed_cli_keeps_default_user_overlay_and_import_destination() {
    use kervex::audit::{export_slot_bundle, BundleExportRequest};
    let tmp = TempDirGuard::new("cli-layer-isolation");
    let seed = tmp.path().join("seed");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed.join("copy_bounded"),
    );
    let home = tmp.path().join("home");
    let suite = suite_filename_for_host();
    let seed_suite = seed.join("copy_bounded").join(suite);
    let metadata = kervex::gate::parse_suite_metadata(&seed_suite).unwrap();
    let bundle = tmp.path().join("bundle");
    TrustedCore::new(tmp.path().join("journal")).unwrap();
    export_slot_bundle(&BundleExportRequest {
        slot_id: "slot.copy_bounded".to_string(),
        suite_path: seed_suite.clone(),
        artifact_path: metadata.artifact_path.unwrap(),
        journal_dir: tmp.path().join("journal"),
        out_dir: bundle.clone(),
    })
    .unwrap();
    let before = std::fs::read(&seed_suite).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_kervex"))
        .args(["import-bundle", "--bundle"])
        .arg(&bundle)
        .arg("--home")
        .arg(&home)
        .arg("--slots-dir")
        .arg(&seed)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read(&seed_suite).unwrap(), before);
    let user_catalog =
        SlotCatalog::discover(&home.join("slots"), pal::target_info().pal_id).unwrap();
    assert!(user_catalog.get("slot.copy_bounded").is_some());
    let output = Command::new(env!("CARGO_BIN_EXE_kervex"))
        .args(["run", "--backend", "codex", "--home"])
        .arg(&home)
        .arg("--slots-dir")
        .arg(&seed)
        .args(["--once", "/slots"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("origin=user-override"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn failed_boot_and_superseded_candidate_do_not_change_applied_ledger() {
    let tmp = TempDirGuard::new("ledger-rollback");
    let old = tmp.path().join("old");
    let old_bin = write_synthetic_v1(&old, "0.1.0");
    let twin = tmp.path().join("twin");
    TwinSupervisor::init(&twin, &old_bin, "old").unwrap();
    let source = tmp.path().join("new");
    let bin = write_synthetic_v1(&source, "0.2.0");
    let ledger = tmp.path().join("ledger");
    let cfg = UpgradeConfig::new(&twin, &ledger, tmp.path().join("work"))
        .new_source_dir(&source)
        .new_bin(&bin);
    CoreUpgrader::upgrade(None, &cfg).unwrap();
    let store = LedgerStore::open_or_create(&ledger).unwrap();
    let pending = TwinSupervisor::open(&twin)
        .unwrap()
        .status()
        .slot_b
        .as_ref()
        .unwrap()
        .binary_path
        .clone();
    std::fs::write(pending, "tampered").unwrap();
    TwinSupervisor::open(&twin)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    assert_eq!(store.load_ledger().unwrap().base_kervex_version, "");
    CoreUpgrader::upgrade(None, &cfg).unwrap();
    let source3 = tmp.path().join("third");
    let bin3 = write_synthetic_v1(&source3, "0.3.0");
    let cfg3 = UpgradeConfig::new(&twin, &ledger, tmp.path().join("work"))
        .new_source_dir(&source3)
        .new_bin(bin3);
    CoreUpgrader::upgrade(None, &cfg3).unwrap();
    let raw = std::fs::read_to_string(ledger.join("ledger.json")).unwrap();
    assert!(
        !raw.contains("0.2.0"),
        "superseded snapshots must be pruned"
    );
    TwinSupervisor::open(&twin)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    assert_eq!(store.load_ledger().unwrap().base_kervex_version, "0.3.0");
    TwinSupervisor::open(&twin)
        .unwrap()
        .manual_rollback()
        .unwrap();
    assert_eq!(store.load_ledger().unwrap().base_kervex_version, "");
}

#[test]
fn semantic_repair_is_replayed_after_upgrade() {
    assert_semantic_repair_replay(false);
}

#[test]
fn semantic_repair_is_retained_when_all_prior_entries_are_absorbed() {
    assert_semantic_repair_replay(true);
}

fn assert_semantic_repair_replay(absorbed: bool) {
    let tmp = TempDirGuard::new(if absorbed {
        "repair-absorbed"
    } else {
        "repair-replay"
    });
    let source = tmp.path().join("old");
    let old_bin = write_synthetic_v1(&source, "0.1.0");
    let twin = tmp.path().join("twin");
    TwinSupervisor::init(&twin, &old_bin, "old").unwrap();
    let ledger = tmp.path().join("ledger");
    let patch = "{\"summary\":\"customize a\",\"edits\":[{\"path\":\"src/main.rs\",\"find\":\"pub fn feature_a() -> &'static str {\\n    \\\"base-a\\\"\\n}\",\"replace\":\"pub fn feature_a() -> &'static str {\\n    \\\"user-a\\\"\\n}\"}]}";
    CoreEvolver::evolve(
        &ScriptedBackend::new(vec![mock_patch("evolve", patch)]),
        &CoreEvolveConfig::new(&source, &twin, tmp.path().join("work"), "customize a")
            .ledger_dir(&ledger)
            .build_release(false)
            .skip_clippy(true),
    )
    .unwrap();
    let store = LedgerStore::open_or_create(&ledger).unwrap();
    assert!(
        store.active_entries().unwrap().is_empty(),
        "staged evolution is not yet applied"
    );
    TwinSupervisor::open(&twin)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    let new_source = tmp.path().join("new");
    write_synthetic_v1(&new_source, "0.2.0");
    let main_path = new_source.join("src/main.rs");
    let mut upstream = std::fs::read_to_string(&main_path).unwrap().replace(
        "assert!(!feature_a().is_empty());",
        "assert_eq!(feature_a(), \"base-a\");",
    );
    if absorbed {
        upstream = upstream.replace("    \"base-a\"", "    \"user-a\"");
    }
    std::fs::write(&main_path, &upstream).unwrap();
    let repair = "{\"summary\":\"preserve custom a in upgraded assertion\",\"edits\":[{\"path\":\"src/main.rs\",\"find\":\"assert_eq!(feature_a(), \\\"base-a\\\");\",\"replace\":\"assert_eq!(feature_a(), \\\"user-a\\\");\"}]}";
    let backend = ScriptedBackend::new(vec![mock_patch("repair", repair)]);
    let cfg = UpgradeConfig::new(&twin, &ledger, tmp.path().join("upgrade"))
        .new_source_dir(&new_source)
        .build_release(false)
        .skip_clippy(true);
    let outcome = CoreUpgrader::upgrade(Some(&backend), &cfg).unwrap();
    TwinSupervisor::open(&twin)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    let entries = store.active_entries().unwrap();
    assert_eq!(
        store.list_entries().unwrap().len(),
        2,
        "semantic repair needs exactly one ordered replay entry"
    );
    let mut replay = upstream;
    for entry in &entries {
        for edit in &entry.edits {
            assert_eq!(replay.matches(&edit.find).count(), 1);
            replay = replay.replacen(&edit.find, &edit.replace, 1);
        }
    }
    assert_eq!(
        replay,
        std::fs::read_to_string(outcome.scratch_dir.unwrap().join("src/main.rs")).unwrap()
    );
    assert_eq!(backend.seen_requests().len(), 1);
    let next_patch = "{\"summary\":\"customize b\",\"edits\":[{\"path\":\"src/main.rs\",\"find\":\"\\\"base-b\\\"\",\"replace\":\"\\\"user-b\\\"\"}]}";
    CoreEvolver::evolve(
        &ScriptedBackend::new(vec![mock_patch("next-evolution", next_patch)]),
        &CoreEvolveConfig::new(
            &new_source,
            &twin,
            tmp.path().join("next-work"),
            "customize b",
        )
        .ledger_dir(&ledger)
        .build_release(false)
        .skip_clippy(true),
    )
    .unwrap();
    assert_eq!(
        store.active_entries().unwrap().len(),
        entries.len(),
        "next staged evolution stays pending"
    );
    TwinSupervisor::open(&twin)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    assert_eq!(store.active_entries().unwrap().len(), entries.len() + 1);
}
