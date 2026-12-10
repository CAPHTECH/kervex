//! End-to-end integration tests for Upstream Update & User Evolution Isolation:
//! - Phase A: Two-layer Periphery Overlay (Seed + User Layer), Copy-on-Write
//!   materialization, runtime trap regression capture isolation, monotonic
//!   suite merge, and ContractChanged protection.
//! - Phase B: Core Evolution Ledger (`src/ledger.rs`), cumulative `/evolve-core`
//!   stacking, Fast-Path binary upgrade, Clean Apply + Absorbed detection,
//!   Dry-Run / `--no-ai` fail-closed conflict handling, Intent-Based AI Rebase
//!   with Immutable Boundary Guard enforcement, and CLI subcommands (`upgrade`,
//!   `evolutions`, `slots`).

use kervex::pal::TestCommandExt;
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
    before_turn: Option<Box<dyn Fn(usize) + Send + Sync>>,
}

impl ScriptedBackend {
    fn new(responses: Vec<SynthesisResponse>) -> Self {
        Self {
            responses: Mutex::new(responses),
            requests: Mutex::new(Vec::new()),
            before_turn: None,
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
        let turn = {
            let mut requests = self.requests.lock().unwrap();
            requests.push(req.clone());
            requests.len()
        };
        if let Some(before_turn) = &self.before_turn {
            before_turn(turn);
        }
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
    let st = cmd.status_guarded().expect("cargo build synthetic");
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

#[test]
fn first_ledger_evolve_retry_accepts_its_own_write_but_not_an_external_edit() {
    for external_edit in [false, true] {
        let tmp = TempDirGuard::new("first-ledger-retry");
        let source = tmp.path().join("source");
        let twin = tmp.path().join("twin");
        let ledger = tmp.path().join("ledger");
        let ledger_path = ledger.join("ledger.json");
        let bin = write_synthetic_v1(&source, "0.1.0");
        TwinSupervisor::init(&twin, &bin, "A").unwrap();
        let manifest = twin.join("twin_state.json");
        let before = std::fs::read(&manifest).unwrap();
        assert!(!ledger_path.exists());

        let mut backend = ScriptedBackend::new(vec![
            mock_patch("retry", r#"{"summary":"fails self-test","edits":[{"path":"src/main.rs","find":"return ExitCode::SUCCESS;","replace":"return ExitCode::FAILURE;"}]}"#),
            mock_patch("retry", r#"{"summary":"corrected candidate","edits":[{"path":"src/main.rs","find":"\"base-a\"","replace":"\"corrected-a\""}]}"#),
        ]);
        let change_path = ledger_path.clone();
        backend.before_turn = Some(Box::new(move |turn| {
            if turn == 2 {
                let initialized = std::fs::read_to_string(&change_path).expect("first candidate initialized the ledger before preflight");
                if external_edit {
                    // Valid JSON and unchanged Twin identity; the bytes were not produced by this evolve.
                    std::fs::write(&change_path, format!("{initialized}\n")).unwrap();
                }
            }
        }));
        let outcome = CoreEvolver::evolve(&backend,
            &CoreEvolveConfig::new(&source, &twin, tmp.path().join("work"), "retry preflight")
                .ledger_dir(&ledger).max_iterations(2).build_release(false));
        let requests = backend.seen_requests();
        assert_eq!(requests.len(), 2);
        assert!(requests[1].prior_feedback.as_deref().is_some_and(|text| text.contains("Twin Core preflight failed")));
        if external_edit {
            assert!(outcome.unwrap_err().to_string().contains("admitted ledger snapshot changed"));
            assert_eq!(std::fs::read(&manifest).unwrap(), before);
            assert!(std::fs::read_to_string(&ledger_path).unwrap().ends_with('\n'));
        } else {
            let outcome = outcome.unwrap();
            assert_eq!(outcome.iterations_used, 2);
            assert!(outcome.ledger_entry_id.is_some());
            assert_eq!(TwinSupervisor::open(&twin).unwrap().status().pending_slot, Some(outcome.staged_slot));
            assert!(std::fs::read_to_string(&ledger_path).unwrap().contains("corrected candidate"));
        }
    }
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
    let user_vars = extract_suite_var_values(&user_suite_text).unwrap();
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
    // An upstream suite may spell the same value twice. Preview and apply
    // must both count a single append.
    let upstream = std::fs::read_to_string(&seed_suite).unwrap();
    std::fs::write(&seed_suite, upstream.replace("\"aabb\"", "\"aabb\", \"AABB\"")).unwrap();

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
    let merged_vars = extract_suite_var_values(&std::fs::read_to_string(&user_suite).unwrap()).unwrap();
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

    // With the only replayable entry disabled, the absorbed entry must not force
    // a source replay: the fast path applies and the absorption stays final.
    store.set_status("evo-0001", EvolutionStatus::Disabled).unwrap();
    let preview = CoreUpgrader::upgrade(None, &up_cfg.clone().dry_run(true)).expect("preview");
    assert_eq!(preview.scratch_dir, None, "an absorbed revision was selected for replay");
    assert!(preview.entries.iter().all(|e| e.id != "evo-0002"), "{:?}", preview.entries);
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
        .output_guarded()
        .expect("run kervex evolutions list");
    assert!(ev.status.success());
    let ev_out = String::from_utf8_lossy(&ev.stdout);
    assert!(ev_out.contains("Kervex Core Evolution Ledger"));

    let sl = Command::new(&kervex_bin)
        .args(["slots", "status", "--home", tmp.path().to_str().unwrap()])
        .output_guarded()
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
        .output_guarded()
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
            rebased_history: Vec::new(),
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
    let store = LedgerStore::open_or_create(tmp.path()).unwrap();
    for schema in [1, 2, 3] {
        std::fs::write(
            tmp.path().join("ledger.json"),
            format!("{{\"schema_version\":{schema},\"entry_ids\":[\"evo-0001\"]}}"),
        )
        .unwrap();
        assert!(store.list_entries().is_err());
        assert!(store.load_ledger().is_err());
    }
}

#[test]
fn rejected_upgrade_leaves_user_origin_and_suite_unchanged() {
    let tmp = TempDirGuard::new("rejected-upgrade-sync");
    let source = tmp.path().join("new");
    std::fs::create_dir_all(source.join("src")).unwrap();
    std::fs::write(source.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(
        source.join("Cargo.toml"),
        "[workspace]\n[package]\nname = \"kervex\"\nversion = \"0.2.0\"\n",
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
    assert!(CoreUpgrader::upgrade(None, &cfg)
        .unwrap_err()
        .to_string()
        .contains("new core binary not found"));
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
        .output_guarded()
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
    let tmp = TempDirGuard::new("cli-layer-isolation");
    let seed = tmp.path().join("seed");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed.join("copy_bounded"),
    );
    let home = tmp.path().join("home");
    let suite = suite_filename_for_host();
    let seed_suite = seed.join("copy_bounded").join(suite);
    let bundle = export_reference_bundle(tmp.path(), &seed.join("copy_bounded"));
    let before = std::fs::read(&seed_suite).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_kervex"))
        .args(["import-bundle", "--bundle"])
        .arg(&bundle)
        .arg("--home")
        .arg(&home)
        .arg("--slots-dir")
        .arg(&seed)
        .output_guarded()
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
        .output_guarded()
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
    // Twin's installed slots are read-only; model deliberate owner-level tampering.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&pending, std::fs::Permissions::from_mode(0o755)).unwrap();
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
    let repair_entry = store.list_entries().unwrap().pop().unwrap();
    assert_eq!(repair_entry.rebased_history.len(), 1);
    assert_eq!(repair_entry.rebased_history[0].method, "ai_semantic_repair");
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

#[test]
fn review_rejects_overlapping_slot_roots_in_both_directions() {
    let tmp = TempDirGuard::new("overlapping-roots");
    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(&seed).unwrap();
    for user in [seed.join("private"), tmp.path().to_path_buf()] {
        assert!(
            kervex::paths::validate_slot_layers(Some(&seed), &user).is_err(),
            "overlapping writable root: {}",
            user.display()
        );
    }
}

#[test]
fn review_wrong_ledger_twin_is_rejected_before_stage_and_in_preview() {
    let tmp = TempDirGuard::new("wrong-ledger-twin");
    let source = tmp.path().join("source");
    let bin = write_synthetic_v1(&source, "0.2.0");
    let twin_a = tmp.path().join("twin-a");
    let twin_b = tmp.path().join("twin-b");
    TwinSupervisor::init(&twin_a, &bin, "a").unwrap();
    TwinSupervisor::init(&twin_b, &bin, "b").unwrap();
    let ledger = tmp.path().join("ledger");
    let cfg_a = UpgradeConfig::new(&twin_a, &ledger, tmp.path().join("work"))
        .new_bin(&bin)
        .new_source_dir(&source);
    CoreUpgrader::upgrade(None, &cfg_a).unwrap();
    let cfg_b = UpgradeConfig::new(&twin_b, &ledger, tmp.path().join("work"))
        .new_bin(&bin)
        .new_source_dir(&source);
    assert_upgrade_binding_rejection(&cfg_b, &twin_b, &ledger);
    TwinSupervisor::open(&twin_a)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    CoreEvolver::evolve(
        &ScriptedBackend::new(vec![main_patch(&[("\"base-b\"", "\"user-b\"")])]),
        &CoreEvolveConfig::new(&source, &twin_a, tmp.path().join("evolve"), "custom b")
            .ledger_dir(&ledger)
            .skip_clippy(true)
            .build_release(false),
    )
    .unwrap();
    TwinSupervisor::open(&twin_a)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    assert_upgrade_binding_rejection(&cfg_b, &twin_b, &ledger);
}

fn assert_upgrade_binding_rejection(cfg: &UpgradeConfig, twin: &Path, ledger: &Path) {
    let before_twin = tree_bytes(twin);
    let before_ledger = tree_bytes(ledger);
    for dry in [true, false] {
        assert!(CoreUpgrader::upgrade(None, &cfg.clone().dry_run(dry)).is_err());
        assert_eq!(
            tree_bytes(twin),
            before_twin,
            "rejected pairing must not publish a candidate"
        );
        assert_eq!(tree_bytes(ledger), before_ledger);
    }
}

#[test]
fn review_rejects_source_without_real_package_metadata() {
    let tmp = TempDirGuard::new("source-metadata");
    let bin = write_synthetic_v1(&tmp.path().join("old"), "0.1.0");
    let twin = tmp.path().join("twin");
    TwinSupervisor::init(&twin, &bin, "old").unwrap();
    let source = tmp.path().join("workspace-only");
    std::fs::create_dir_all(&source).unwrap();
    let before = std::fs::read(twin.join("twin_state.json")).unwrap();
    let cfg = UpgradeConfig::new(&twin, tmp.path().join("ledger"), tmp.path().join("work"))
        .new_bin(&bin)
        .new_source_dir(&source);
    std::fs::create_dir_all(source.join("src")).unwrap();
    for (manifest, rust) in [
        ("[workspace]\n", "fn main() {}"),
        ("[workspace]\n[workspace.metadata]\nexample = '''\n[package]\nname = \"kervex\"\nversion = \"0.2.0\"\n'''\n", "fn main() {}"),
        ("[workspace]\n[package]\nname = \"kervex\"\nversion = \"0.2.0\"\n[dependencies\n", "fn main() {}"),
        (
            "[package]\nname=\"other\"\nversion=\"0.2.0\"\n",
            "fn main() {}",
        ),
        (
            "[package]\nname=\"kervex\"\nversion={workspace=true}\n",
            "fn main() {}",
        ),
        (
            "[package]\nname=\"kervex\"\nversion=\"0.2.0-\"\n",
            "fn main() {}",
        ),
        ("[package]\nname=\"kervex\"\nversion=\"0.2.0\"\n", ""),
    ] {
        std::fs::write(source.join("Cargo.toml"), manifest).unwrap();
        std::fs::write(source.join("src/main.rs"), rust).unwrap();
        assert!(
            CoreUpgrader::upgrade(None, &cfg).is_err(),
            "invalid source cannot establish a baseline: {manifest}"
        );
        assert_eq!(std::fs::read(twin.join("twin_state.json")).unwrap(), before);
        assert!(!tmp.path().join("ledger").exists());
    }
    std::fs::write(
        source.join("Cargo.toml"),
        "[workspace]\n[package]\n\"name\" = 'kervex'\n\"version\" = '0.2.0'\n",
    )
    .unwrap();
    std::fs::write(source.join("src/main.rs"), "fn main() {}\n").unwrap();
    let before_source = tree_bytes(&source);
    let preview = CoreUpgrader::upgrade(None, &cfg.clone().dry_run(true)).unwrap();
    assert_eq!(preview.new_version, "0.2.0");
    assert_eq!(
        tree_bytes(&source),
        before_source,
        "metadata must not write checkout files"
    );
    assert!(!tmp.path().join("ledger").exists());
}

#[test]
fn enabled_patch_cannot_resurrect_absorption_and_replays_after_rollback() {
    check_absorption_after_upgrade("enabled");
}

#[test]
fn round5_evolve_cannot_relabel_absorbed_entry_on_different_checkout() {
    check_absorption_after_upgrade("baseline");
}

#[test]
fn round6_evolve_cannot_change_only_the_baseline_package_version() {
    check_absorption_after_upgrade("baseline-version");
}

#[test]
fn skipped_patch_is_reclassified_before_fast_upgrade_commit() {
    check_absorption_after_upgrade("fast");
}

#[test]
fn skipped_patch_is_reclassified_before_rebased_upgrade_commit() {
    check_absorption_after_upgrade("rebase");
}

#[test]
fn skipped_unproved_patch_waits_for_a_verifying_upgrade_after_enable() {
    check_absorption_after_upgrade("deferred");
}

fn check_absorption_after_upgrade(mode: &str) {
    let fast = matches!(mode, "fast" | "deferred");
    let absorbed = mode != "deferred";
    let tmp = TempDirGuard::new(mode);
    let old = tmp.path().join("old");
    let old_bin = write_synthetic_v1(&old, "0.1.0");
    let twin = tmp.path().join("twin");
    TwinSupervisor::init(&twin, &old_bin, "old").unwrap();
    let ledger = tmp.path().join("ledger");
    let store = LedgerStore::open_or_create(&ledger).unwrap();
    let find = "fn main() -> ExitCode {\n";
    let inserted = "fn main() -> ExitCode {\n    println!(\"once\");\n";
    let evolve = |src: &Path, label: &str| {
        CoreEvolveConfig::new(src, &twin, tmp.path().join(label), "check replay")
            .ledger_dir(&ledger)
            .build_release(false)
            .skip_clippy(true)
    };
    CoreEvolver::evolve(
        &ScriptedBackend::new(vec![main_patch(&[(find, inserted)])]),
        &evolve(&old, "first"),
    )
    .unwrap();
    TwinSupervisor::open(&twin)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    let first = store.active_entries().unwrap().remove(0);
    if mode == "rebase" {
        CoreEvolver::evolve(
            &ScriptedBackend::new(vec![main_patch(&[("\"base-b\"", "\"user-b\"")])]),
            &evolve(&old, "second"),
        )
        .unwrap();
        TwinSupervisor::open(&twin)
            .unwrap()
            .supervise_launch(&[], 5_000)
            .unwrap();
    }
    store
        .set_status(&first.id, EvolutionStatus::Disabled)
        .unwrap();
    assert!(!store
        .active_entries()
        .unwrap()
        .iter()
        .any(|entry| entry.id == first.id));

    if matches!(mode, "enabled" | "baseline" | "baseline-version") {
        assert_eq!(
            store
                .set_status(&first.id, EvolutionStatus::Active)
                .unwrap()
                .status,
            EvolutionStatus::Active
        );
    }

    let new = tmp.path().join("new");
    let mut binary = write_synthetic_v1(&new, "0.2.0");
    let manifest_path = new.join("Cargo.toml");
    if mode == "baseline-version" {
        // Cargo recognizes quoted keys; the pre-existing line scanner does not.
        let manifest = std::fs::read_to_string(&manifest_path).unwrap();
        let quoted = manifest.replace("version = \"0.2.0\"", "\"version\" = \"0.2.0\"");
        assert_ne!(quoted, manifest);
        std::fs::write(&manifest_path, quoted).unwrap();
    }
    let new_main = new.join("src/main.rs");
    let mut upstream = std::fs::read_to_string(&new_main).unwrap();
    if absorbed {
        upstream = upstream.replacen(find, inserted, 1);
    }
    std::fs::write(&new_main, &upstream).unwrap();
    if fast {
        binary = build_synthetic_project(&new, "0.2.0", &upstream);
    }
    let up = UpgradeConfig::new(&twin, &ledger, tmp.path().join("upgrade"))
        .new_source_dir(&new)
        .new_bin(binary)
        .build_release(false)
        .skip_clippy(true)
        .allow_ai_rebase(false);
    let outcome = CoreUpgrader::upgrade(None, &up).unwrap();
    assert_eq!(
        outcome.mode,
        if fast {
            UpgradeMode::FastPathBinary
        } else {
            UpgradeMode::RebasedSource
        }
    );
    if mode == "enabled" {
        assert_eq!(
            outcome.entries[0].action,
            EntryUpgradeAction::AbsorbedByUpstream
        );
    }
    if fast {
        // A change to eligibility made between stage and boot must not bypass B's applicability.
        store
            .set_status(&first.id, EvolutionStatus::Active)
            .unwrap();
    }
    TwinSupervisor::open(&twin)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    let expected_status = if absorbed {
        EvolutionStatus::AbsorbedByUpstream
    } else {
        EvolutionStatus::NeedsRebase
    };
    assert_eq!(store.load_entry(&first.id).unwrap().status, expected_status);
    let fingerprint = kervex::ledger::compute_source_fingerprint(&new).unwrap();
    assert!(store
        .list_entries()
        .unwrap()
        .iter()
        .all(|entry| entry.base_kervex_version == "0.2.0"
            && entry.base_source_fingerprint == fingerprint));
    assert_eq!(
        store
            .set_status(&first.id, EvolutionStatus::Active)
            .unwrap()
            .status,
        expected_status
    );
    assert!(!store
        .active_entries()
        .unwrap()
        .iter()
        .any(|entry| entry.id == first.id));

    if matches!(mode, "baseline" | "baseline-version") {
        let wrong = tmp.path().join("changed-checkout");
        if mode == "baseline-version" {
            assert_eq!(store.load_ledger().unwrap().base_kervex_version, "0.2.0");
            copy_dir_all(&new.join("src"), &wrong.join("src"));
            let manifest = std::fs::read_to_string(&manifest_path).unwrap();
            let changed = manifest.replace("\"version\" = \"0.2.0\"", "\"version\" = \"0.3.0\"");
            assert_ne!(changed, manifest);
            std::fs::write(wrong.join("Cargo.toml"), changed).unwrap();
            assert_eq!(
                kervex::ledger::compute_source_fingerprint(&wrong).unwrap(),
                fingerprint
            );
        } else {
            write_synthetic_v1(&wrong, "0.2.0");
            assert_ne!(
                kervex::ledger::compute_source_fingerprint(&wrong).unwrap(),
                fingerprint
            );
        }
        let unrelated =
            || ScriptedBackend::new(vec![main_patch(&[("\"base-b\"", "\"unrelated-b\"")])]);
        let twin_before = tree_bytes(&twin);
        let ledger_before = tree_bytes(&ledger);
        let unexpected = CoreEvolver::evolve(&unrelated(), &evolve(&wrong, "wrong-source"));
        assert!(
            tree_bytes(&twin) == twin_before,
            "mismatched evolve must not stage"
        );
        assert_eq!(tree_bytes(&ledger), ledger_before);
        assert!(unexpected.unwrap_err().to_string().contains("kervex upgrade"));
        let matching = CoreEvolver::evolve(&unrelated(), &evolve(&new, "matching-source")).unwrap();
        let source = std::fs::read_to_string(matching.scratch_dir.join("src/main.rs")).unwrap();
        assert_eq!(source.matches("println!(\"once\")").count(), 1);
        assert!(source.contains("\"unrelated-b\""));
        TwinSupervisor::open(&twin)
            .unwrap()
            .supervise_launch(&[], 5_000)
            .unwrap();
        assert_eq!(
            store.load_entry(&first.id).unwrap().status,
            EvolutionStatus::AbsorbedByUpstream
        );
        let committed = store.load_ledger().unwrap();
        assert_eq!(committed.base_source_fingerprint, fingerprint);
        assert_eq!(committed.base_kervex_version, "0.2.0");
        return;
    }

    // Observe the next evolve's actual stacked source at agent invocation without
    // publishing another candidate: A/B must still retain the generation to roll back to.
    let observe_replay = |src: &Path, label: &str| {
        let observer = ScriptedBackend::new(Vec::new());
        assert!(CoreEvolver::evolve(&observer, &evolve(src, label)).is_err());
        let requests = observer.seen_requests();
        assert_eq!(
            requests.len(),
            1,
            "stacking must succeed before the scripted stop"
        );
        std::fs::read_to_string(
            requests[0]
                .working_dir
                .as_ref()
                .unwrap()
                .join("src/main.rs"),
        )
        .unwrap()
    };
    let expected = if mode == "rebase" {
        upstream.replace("\"base-b\"", "\"user-b\"")
    } else {
        upstream.clone()
    };
    assert_eq!(observe_replay(&new, "absorbed"), expected);
    TwinSupervisor::open(&twin)
        .unwrap()
        .manual_rollback()
        .unwrap();
    assert_eq!(
        store.load_entry(&first.id).unwrap().status,
        EvolutionStatus::Active
    );
    let old_main = std::fs::read_to_string(old.join("src/main.rs")).unwrap();
    let restored = observe_replay(&old, "rolled-back");
    let expected = old_main.replacen(find, inserted, 1);
    let expected = if mode == "rebase" {
        expected.replace("\"base-b\"", "\"user-b\"")
    } else {
        expected
    };
    assert_eq!(restored, expected);
    assert_eq!(restored.matches("println!(\"once\")").count(), 1);
    if !absorbed {
        TwinSupervisor::open(&twin)
            .unwrap()
            .manual_rollback()
            .unwrap();
        let resumed = CoreUpgrader::upgrade(None, &up).unwrap();
        assert_eq!(resumed.mode, UpgradeMode::RebasedSource);
        assert_eq!(resumed.entries[0].action, EntryUpgradeAction::CleanApplied);
        TwinSupervisor::open(&twin)
            .unwrap()
            .supervise_launch(&[], 5_000)
            .unwrap();
        assert_eq!(
            store.load_entry(&first.id).unwrap().status,
            EvolutionStatus::Active
        );
        assert_eq!(
            observe_replay(&new, "verified"),
            upstream.replacen(find, inserted, 1)
        );
    }
}

fn export_reference_bundle(root: &Path, slot: &Path) -> PathBuf {
    use kervex::audit::{export_slot_bundle, BundleExportRequest};
    let suite = slot.join(suite_filename_for_host());
    let metadata = kervex::gate::parse_suite_metadata(&suite).unwrap();
    let journal_dir = root.join("export-journal");
    TrustedCore::new(&journal_dir).unwrap();
    let out_dir = root.join("bundle");
    export_slot_bundle(&BundleExportRequest {
        slot_id: "slot.copy_bounded".to_string(),
        suite_path: suite,
        artifact_path: metadata.artifact_path.unwrap(),
        journal_dir,
        out_dir: out_dir.clone(),
    })
    .unwrap();
    out_dir
}

#[test]
fn implicit_checkout_seed_cannot_be_selected_as_the_user_layer() {
    let tmp = TempDirGuard::new("checkout-alias");
    let checkout = tmp.path().join("checkout");
    let seed = checkout.join("slots");
    std::fs::create_dir_all(checkout.join("src")).unwrap();
    std::fs::write(checkout.join("src/lib.rs"), "").unwrap();
    std::fs::write(
        checkout.join("Cargo.toml"),
        "[package]\nname = \"kervex\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    let slot = seed.join("copy_bounded");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &slot,
    );
    let bundle = export_reference_bundle(tmp.path(), &slot);
    let before = tree_bytes(&seed);
    for command in ["run", "import-bundle", "slots"] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kervex"));
        cmd.current_dir(&checkout)
            .arg(command)
            .arg("--home")
            .arg(tmp.path().join("home"))
            .arg("--user-slots-dir")
            .arg(&seed);
        match command {
            "run" => {
                cmd.args(["--once", "/slots"]);
            }
            "import-bundle" => {
                cmd.arg("--bundle")
                    .arg(&bundle)
                    .args(["--name", "must-not-publish"]);
            }
            _ => {}
        }
        let output = cmd.output_guarded().unwrap();
        assert!(
            !output.status.success(),
            "{command} admitted the checkout as writable"
        );
        assert_eq!(tree_bytes(&seed), before);
        assert!(!seed.join("must-not-publish").exists());
    }
}

#[test]
fn import_cannot_replace_populated_twin_storage_or_an_ancestor() {
    use kervex::audit::BundleImportRequest;
    let tmp = TempDirGuard::new("protected-twin-install");
    let seed_slot = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded");
    let bundle = export_reference_bundle(tmp.path(), &seed_slot);
    let user = tmp.path().join("user");
    let twin = user.join("state");
    let bin = write_synthetic_v1(&tmp.path().join("source"), "0.1.0");
    let mut sup = TwinSupervisor::init(&twin, &bin, "active").unwrap();
    sup.stage_candidate(&bin, "pending", &PreflightPolicy::default())
        .unwrap();
    let before = tree_bytes(&twin);
    assert!(
        before.contains_key(Path::new("slots/core-a"))
            && before.contains_key(Path::new("slots/core-b"))
    );
    for (root, name) in [
        (&twin, "twin_journal.jsonl"),
        (&twin, "slots"),
        (&user, "state"),
        (&twin, "twin_state.json"),
    ] {
        let result = kervex::overlay::import_user_bundle(
            None,
            &BundleImportRequest {
                bundle_dir: bundle.clone(),
                slots_dir: root.clone(),
                slot_dir_name: Some(name.to_string()),
                overwrite: true,
                verify_gate: None,
            },
        );
        assert!(result.unwrap_err().contains("Twin"));
        assert_eq!(tree_bytes(&twin), before);
        assert!(!TwinSupervisor::open(&twin)
            .unwrap()
            .journal_events()
            .unwrap()
            .is_empty());
        assert!(!std::fs::read_dir(root).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".kervex-import-")));
    }
    let arbitrary = twin.join("some/nested/location");
    assert!(kervex::paths::validate_outside_twin(&arbitrary).is_err());
    let req = BundleImportRequest {
        bundle_dir: bundle,
        slots_dir: arbitrary,
        slot_dir_name: Some("new-slot".to_string()),
        overwrite: false,
        verify_gate: None,
    };
    assert!(kervex::audit::import_slot_bundle(&req)
        .unwrap_err()
        .to_string()
        .contains("Twin"));
    assert_eq!(tree_bytes(&twin), before);
}

#[test]
fn explicit_import_rejections_leave_ready_and_destination_untouched() {
    let tmp = TempDirGuard::new("import-target-ready");
    let seed_slot = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded");
    let bundle = export_reference_bundle(tmp.path(), &seed_slot);
    let user = tmp.path().join("user");
    let protected = user.join("protected");
    let core = Path::new(env!("CARGO_BIN_EXE_kervex"));
    TwinSupervisor::init(&protected, core, "protected").unwrap();
    let existing = user.join("existing");
    std::fs::create_dir(&existing).unwrap();
    std::fs::write(existing.join("sentinel"), "unchanged").unwrap();
    let before = tree_bytes(&user);
    let home = tmp.path().join("home");
    let ready = tmp.path().join("ready");
    let state = tmp.path().join("supervised");
    let mut sup = TwinSupervisor::init(&state, core, "A").unwrap();
    sup.stage_candidate(core, "B", &PreflightPolicy::default().run_self_test(false)).unwrap();
    let pending = std::fs::read(state.join("twin_state.json")).unwrap();
    let bad_bundle = tmp.path().join("not-a-bundle-directory");
    let bad_store = tmp.path().join("not-a-store-directory");
    let missing_mukoz = tmp.path().join("missing-mukoz");
    let missing_manifest = tmp.path().join("missing-manifest");
    std::fs::create_dir(&missing_manifest).unwrap();
    let missing_suite = tmp.path().join("missing-suite");
    let wrong_suite = tmp.path().join("wrong-suite");
    let missing_artifact = tmp.path().join("missing-artifact");
    let wrong_artifact = tmp.path().join("wrong-artifact");
    for (path, leaf, wrong_type) in [
        (&missing_suite, "suite.toml", false), (&wrong_suite, "suite.toml", true),
        (&missing_artifact, "artifact.bin", false), (&wrong_artifact, "artifact.bin", true),
    ] {
        std::fs::create_dir(path).unwrap();
        copy_dir_all(&bundle, path);
        std::fs::remove_file(path.join(leaf)).unwrap();
        if wrong_type { std::fs::create_dir(path.join(leaf)).unwrap(); }
    }
    for file in [&bad_bundle, &bad_store] { std::fs::write(file, "sentinel").unwrap(); }
    for (input, name, extra, expected, exit_code) in [
        (&bundle, "protected", &["--overwrite"][..], "is inside Twin state directory", 1),
        (&bundle, "existing", &[][..], "target slot directory already exists", 1),
        (&bundle, "new", &["--verify", "--mukoz", missing_mukoz.to_str().unwrap()], "configured mukoz binary not found or not executable", 2),
        (&bad_bundle, "new", &[], "not-a-bundle-directory must be a directory", 1),
        (&missing_manifest, "new", &[], "bundle_manifest.json must be a regular file", 1),
        (&missing_suite, "new", &[], "suite.toml must be a regular file", 1),
        (&wrong_suite, "new", &[], "suite.toml must be a regular file", 1),
        (&missing_artifact, "new", &[], "artifact.bin must be a regular file", 1),
        (&wrong_artifact, "new", &[], "artifact.bin must be a regular file", 1),
        (&bundle, "new", &["--verify", "--mukoz", "/usr/bin/false", "--store", bad_store.to_str().unwrap()], "not-a-store-directory must be a directory", 1),
    ] {
        let args: Vec<_> = ["import-bundle", "--bundle", input.to_str().unwrap(), "--home", home.to_str().unwrap(),
            "--user-slots-dir", user.to_str().unwrap(), "--name", name]
            .into_iter().chain(extra.iter().copied()).map(str::to_owned).collect();
        let direct = Command::new(core).args(&args)
            .env("KERVEX_TWIN_READY_FILE", &ready).env("KERVEX_TWIN_TOKEN", "test")
            .output_guarded().unwrap();
        assert!(!direct.status.success());
        let diagnostic = String::from_utf8_lossy(&direct.stderr);
        assert!(diagnostic.contains(expected), "{diagnostic}");
        assert!(!ready.exists());
        // The unready pending candidate is rejected; the active Core refuses the same request.
        let result = sup.supervise_launch(&args, 5_000).unwrap();
        assert!(matches!(result, kervex::twin::SuperviseOutcome::RolledBackToActive { fallback_exit_code: actual, .. } if actual == exit_code), "{result:?}");
        assert_eq!(tree_bytes(&user), before);
        std::fs::write(state.join("twin_state.json"), &pending).unwrap();
    }
    let args = vec!["verify-bundle".to_owned(), "--bundle".to_owned(), missing_manifest.to_str().unwrap().to_owned()];
    let direct = Command::new(core).args(&args)
        .env("KERVEX_TWIN_READY_FILE", &ready).env("KERVEX_TWIN_TOKEN", "test")
        .output_guarded().unwrap();
    assert_eq!(direct.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&direct.stderr).contains("bundle_manifest.json must be a regular file"));
    assert!(!ready.exists());
    let result = sup.supervise_launch(&args, 5_000).unwrap();
    assert!(matches!(result, kervex::twin::SuperviseOutcome::RolledBackToActive { fallback_exit_code: 2, .. }), "{result:?}");
    std::fs::write(state.join("twin_state.json"), &pending).unwrap();
    assert!(std::fs::read_dir(missing_manifest).unwrap().next().is_none());
    let direct = Command::new(core)
        .args(["import-bundle", "--verify", "--bundle", bundle.to_str().unwrap(), "--home", home.to_str().unwrap(), "--user-slots-dir", user.to_str().unwrap(), "--name", "new"])
        .env("MUKOZ_BIN", missing_mukoz)
        .env("KERVEX_TWIN_READY_FILE", &ready).env("KERVEX_TWIN_TOKEN", "test")
        .output_guarded().unwrap();
    assert_eq!(direct.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&direct.stderr).contains("MUKOZ_BIN binary not found or not executable"));
    assert!(!ready.exists());
    assert_eq!(tree_bytes(&user), before);
}

#[test]
fn relocated_distribution_cannot_be_used_as_home_even_with_an_explicit_seed() {
    let tmp = TempDirGuard::new("relocated-distribution");
    let prefix = tmp.path().join("installation");
    let cwd = tmp.path().join("unrelated");
    std::fs::create_dir_all(prefix.join("bin")).unwrap();
    std::fs::create_dir_all(&cwd).unwrap();
    let exe = prefix.join("bin/kervex");
    std::fs::copy(env!("CARGO_BIN_EXE_kervex"), &exe).unwrap();
    let seed = prefix.join("slots");
    let slot = seed.join("copy_bounded");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &slot,
    );
    let bundle = export_reference_bundle(tmp.path(), &slot);
    let other = tmp.path().join("explicit-seed");
    std::fs::create_dir_all(&other).unwrap();
    let before = tree_bytes(&seed);
    let supervisor = TwinSupervisor::init(prefix.join("twin"), &exe, "packaged core").unwrap();
    let copied_exe = &supervisor.status().active_record().unwrap().binary_path;
    for launched in [&exe, copied_exe] {
        for explicit in [None, Some(other.as_path())] {
            let mut child = Command::new(launched);
            child
                .current_dir(&cwd)
                .args(["import-bundle", "--home"])
                .arg(&prefix)
                .arg("--bundle")
                .arg(&bundle)
                .args(["--name", "must-not-publish"]);
            if let Some(path) = explicit {
                child.arg("--slots-dir").arg(path);
            }
            let out = child.output_guarded().unwrap();
            assert_eq!(
                tree_bytes(&seed),
                before,
                "relocated seed must remain untouched"
            );
            assert!(
                !out.status.success(),
                "relocated distribution is not a writable home"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn unrelated_read_only_links_do_not_block_import_status_or_upgrade() {
    use std::os::unix::fs::symlink;
    let tmp = TempDirGuard::new("unrelated-read-only-link");
    let user = tmp.path().join("user");
    let target = tmp.path().join("target-source");
    let bin = write_synthetic_v1(&target, "0.2.0");
    let seed = target.join("slots");
    let seed_slot = seed.join("copy_bounded");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed_slot,
    );
    let bundle = export_reference_bundle(tmp.path(), &seed_slot);
    let external = tmp.path().join("immutable-artifact");
    std::fs::write(&external, "external read dependency").unwrap();
    let native = user.join("native");
    std::fs::create_dir_all(&native).unwrap();
    std::fs::write(native.join("suite.toml"), "schema = \"mukoz.suite/1\"\n").unwrap();
    symlink(&external, native.join("artifact.bin")).unwrap();
    let key = suite_filename_for_host();
    let cow = materialize_slot_cow(
        &seed_slot,
        &user,
        key,
        Some(&seed_slot.join("contract.toml")),
    )
    .unwrap();
    symlink(&external, cow.join("read-only-sidecar")).unwrap();
    append_suite_regression_raw(&seed_slot.join(key), "src", "bd1234").unwrap();
    assert!(kervex::overlay::inspect_all_user_slots(
        &seed,
        &user,
        pal::target_info().pal_id,
        false
    )
    .is_ok());
    let req = kervex::audit::BundleImportRequest {
        bundle_dir: bundle,
        slots_dir: user.clone(),
        slot_dir_name: Some("new-import".to_string()),
        overwrite: false,
        verify_gate: None,
    };
    assert_eq!(
        kervex::overlay::import_user_bundle(Some(&seed), &req)
            .unwrap()
            .installed_dir,
        user.join("new-import")
    );
    let twin = tmp.path().join("twin");
    TwinSupervisor::init(&twin, &bin, "old").unwrap();
    let cfg = UpgradeConfig::new(&twin, tmp.path().join("ledger"), tmp.path().join("work"))
        .new_bin(bin)
        .new_source_dir(&target)
        .user_slots_dir(&user);
    CoreUpgrader::upgrade(None, &cfg).unwrap();
    assert!(std::fs::read_to_string(cow.join(key))
        .unwrap()
        .contains("bd1234"));
    assert_eq!(
        std::fs::read_to_string(&external).unwrap(),
        "external read dependency"
    );
    assert_eq!(
        std::fs::read_link(native.join("artifact.bin")).unwrap(),
        external
    );
}

fn tree_bytes(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        if !dir.exists() {
            return;
        }
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            if kind.is_symlink() {
                out.insert(
                    path.strip_prefix(root).unwrap().to_path_buf(),
                    std::fs::read_link(&path)
                        .unwrap()
                        .to_string_lossy()
                        .as_bytes()
                        .to_vec(),
                );
            } else if kind.is_dir() {
                visit(root, &path, out);
            } else {
                out.insert(
                    path.strip_prefix(root).unwrap().to_path_buf(),
                    std::fs::read(path).unwrap(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    visit(root, root, &mut out);
    out
}

fn main_patch(edits: &[(&str, &str)]) -> SynthesisResponse {
    let edits: Vec<_> = edits
        .iter()
        .map(|(find, replace)| {
            assert!(
                find.is_ascii() && replace.is_ascii(),
                "debug escaping is JSON-compatible for these ASCII fixtures"
            );
            format!("{{\"path\":\"src/main.rs\",\"find\":{find:?},\"replace\":{replace:?}}}")
        })
        .collect();
    mock_patch(
        "review",
        &format!(
            "{{\"summary\":\"preserve test intent\",\"edits\":[{}]}}",
            edits.join(",")
        ),
    )
}

#[test]
fn review_supervised_discovery_with_populated_user_and_seedless_origin() {
    let tmp = TempDirGuard::new("supervised-user-discovery");
    let home = tmp.path().join("home");
    let user = home.join("slots");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &user.join("copy_bounded"),
    );
    let twin = home.join("twin");
    let sup =
        TwinSupervisor::init(&twin, Path::new(env!("CARGO_BIN_EXE_kervex")), "real core").unwrap();
    let cwd = tmp.path().join("outside-project");
    std::fs::create_dir_all(&cwd).unwrap();
    let output = Command::new(&sup.status().active_record().unwrap().binary_path)
        .args(["run", "--home"])
        .arg(&home)
        .args(["--backend", "codex", "--once", "/slots"])
        .current_dir(&cwd)
        .output_guarded()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("origin=user-override"), "{text}");
    assert!(
        text.contains("pipeline.double_inc"),
        "distributed seed must still be discovered: {text}"
    );
    let custom = tmp.path().join("custom-user");
    let output = Command::new(&sup.status().active_record().unwrap().binary_path)
        .args(["run", "--home"])
        .arg(&home)
        .arg("--user-slots-dir")
        .arg(&custom)
        .args(["--backend", "codex", "--once", "/slots"])
        .current_dir(&cwd)
        .output_guarded()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains("pipeline.double_inc") && !text.contains("user-override"),
        "default home must not become the seed for an overridden writable layer: {text}"
    );
    let cfg = LoopHostConfig::new(&user, tmp.path().join("store"), tmp.path().join("work"))
        .with_seed_slots(None)
        .user_slots_dir(&user);
    let host = AgentLoopHost::new(
        TrustedCore::new(tmp.path().join("journal")).unwrap(),
        VerificationGate::with_cli(CliMukozDriver::from_env_or_default()),
        cfg,
    )
    .unwrap();
    let slot = host.catalog().get("slot.copy_bounded").unwrap();
    assert_eq!(slot.origin, SlotOrigin::User);
    assert!(slot.suite_path.starts_with(&user));
}

#[test]
fn review_cli_and_repl_import_reject_nested_and_parent_layers_without_seed_mutation() {
    use kervex::audit::BundleImportRequest;
    let tmp = TempDirGuard::new("nested-imports");
    let seed = tmp.path().join("seed");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed.join("copy_bounded"),
    );
    let bundle = export_reference_bundle(tmp.path(), &seed.join("copy_bounded"));
    let before = tree_bytes(&seed);
    for user in [seed.join("private"), tmp.path().to_path_buf()] {
        let req = BundleImportRequest {
            bundle_dir: bundle.clone(),
            slots_dir: user.clone(),
            slot_dir_name: Some("seed".to_string()),
            overwrite: true,
            verify_gate: None,
        };
        assert!(kervex::overlay::import_user_bundle(Some(&seed), &req).is_err());
        let host = AgentLoopHost::new(
            TrustedCore::new(tmp.path().join("journal")).unwrap(),
            VerificationGate::from_driver(ReviewAcceptDriver),
            LoopHostConfig::new(&seed, tmp.path().join("store"), tmp.path().join("work"))
                .user_slots_dir(&user),
        );
        assert!(
            host.is_err(),
            "REPL must reject the overlapping configuration before any import can run"
        );
        let output = Command::new(env!("CARGO_BIN_EXE_kervex"))
            .args(["import-bundle", "--bundle"])
            .arg(&req.bundle_dir)
            .arg("--slots-dir")
            .arg(&seed)
            .arg("--user-slots-dir")
            .arg(&user)
            .arg("--overwrite")
            .args(["--name", "seed"])
            .output_guarded()
            .unwrap();
        assert!(!output.status.success());
        assert_eq!(tree_bytes(&seed), before);
        assert!(!seed.join("private").exists());
    }
}

#[cfg(unix)]
#[test]
fn review_user_slot_aliases_cannot_write_into_seed() {
    use std::os::unix::fs::symlink;
    let tmp = TempDirGuard::new("aliased-user-slots");
    let seed = tmp.path().join("seed");
    let seed_slot = seed.join("copy_bounded");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed_slot,
    );
    let suite = suite_filename_for_host();
    let provenance = materialize_slot_cow(
        &seed_slot,
        &tmp.path().join("origin-reference"),
        suite,
        Some(&seed_slot.join("contract.toml")),
    )
    .unwrap();
    std::fs::copy(
        provenance.join(ORIGIN_FILENAME),
        seed_slot.join(ORIGIN_FILENAME),
    )
    .unwrap();
    append_suite_regression_raw(&seed_slot.join(suite), "src", "af5521").unwrap();
    let before = tree_bytes(&seed);
    for alias in ["directory", "suite"] {
        let user = tmp.path().join(alias);
        std::fs::create_dir_all(&user).unwrap();
        let dest = user.join("copy_bounded");
        if alias == "directory" {
            symlink(&seed_slot, &dest).unwrap();
        } else {
            copy_dir_all(&seed_slot, &dest);
            std::fs::remove_file(dest.join(suite)).unwrap();
            symlink(seed_slot.join(suite), dest.join(suite)).unwrap();
        }
        assert!(inspect_or_sync_user_slot(&seed, &dest, suite, true).is_err());
        let core = TrustedCore::new(tmp.path().join(format!("journal-{alias}"))).unwrap();
        core.register_slot("slot.copy_bounded").unwrap();
        core.stage_and_activate("slot.copy_bounded", &host_ok_code(), "good")
            .unwrap();
        core.stage_and_activate("slot.copy_bounded", &host_sigill_code(), "bad")
            .unwrap();
        let mut host = AgentLoopHost::new(
            core,
            VerificationGate::with_cli(CliMukozDriver::from_env_or_default()),
            LoopHostConfig::new(&seed, tmp.path().join("store"), tmp.path().join("work"))
                .user_slots_dir(&user),
        )
        .unwrap();
        let result = host.handle_line("/call slot.copy_bounded alias-input");
        assert!(!result.ok);
        assert!(
            result.output.contains("escapes the user layer"),
            "{}",
            result.output
        );
        assert_eq!(
            host.core()
                .slot_status("slot.copy_bounded")
                .unwrap()
                .active_generation
                .as_u64(),
            1
        );
        assert_eq!(tree_bytes(&seed), before);
    }
    let alias = tmp.path().join("root-alias");
    symlink(&seed, &alias).unwrap();
    assert!(kervex::paths::validate_slot_layers(Some(&seed), &alias).is_err());
}

#[cfg(unix)]
#[test]
fn round5_capture_rejects_protected_physical_parent_even_with_user_leaf() {
    use std::os::unix::fs::symlink;
    for twin_parent in [true, false] {
        let tmp = TempDirGuard::new(if twin_parent {
            "parent-twin"
        } else {
            "parent-seed"
        });
        let twin = tmp.path().join("twin");
        TwinSupervisor::init(
            &twin,
            Path::new(env!("CARGO_BIN_EXE_kervex")),
            "parent fixture",
        )
        .unwrap();
        let seed = tmp.path().join("seed");
        let user = tmp.path().join("user");
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded");
        copy_dir_all(&source, &seed.join("copy_bounded"));
        let leaf = user.join(".read-only-inputs/suite.toml");
        std::fs::create_dir_all(leaf.parent().unwrap()).unwrap();
        let suite = suite_filename_for_host();
        std::fs::copy(source.join(suite), &leaf).unwrap();
        let parent = if twin_parent {
            twin.join("ordinary/protected")
        } else {
            seed.join(".protected")
        };
        copy_dir_all(&source, &parent);
        let protected_link = parent.join(suite);
        std::fs::remove_file(&protected_link).unwrap();
        symlink(&leaf, &protected_link).unwrap();
        symlink(&parent, user.join("copy_bounded")).unwrap();
        let twin_before = tree_bytes(&twin);
        let seed_before = tree_bytes(&seed);
        let leaf_before = std::fs::read(&leaf).unwrap();
        let core = TrustedCore::new(tmp.path().join("journal")).unwrap();
        core.register_slot("slot.copy_bounded").unwrap();
        core.stage_and_activate("slot.copy_bounded", &host_ok_code(), "good")
            .unwrap();
        core.stage_and_activate("slot.copy_bounded", &host_sigill_code(), "bad")
            .unwrap();
        let cfg = LoopHostConfig::new(&seed, tmp.path().join("store"), tmp.path().join("work"))
            .user_slots_dir(&user);
        let mut host = AgentLoopHost::new(
            core,
            VerificationGate::with_cli(CliMukozDriver::from_env_or_default()),
            cfg,
        )
        .unwrap();
        assert_eq!(std::fs::read(&protected_link).unwrap(), leaf_before);
        let result = host.handle_line("/call slot.copy_bounded no-parent-write");
        assert!(!result.ok);
        assert_eq!(
            host.core()
                .slot_status("slot.copy_bounded")
                .unwrap()
                .active_generation
                .as_u64(),
            1
        );
        assert!(
            tree_bytes(&twin) == twin_before,
            "capture must not write in a Twin parent"
        );
        assert!(
            tree_bytes(&seed) == seed_before,
            "capture must not write in a seed parent"
        );
        assert_eq!(std::fs::read_link(&protected_link).unwrap(), leaf);
        assert_eq!(std::fs::read(&leaf).unwrap(), leaf_before);
        assert!(
            result.output.contains("failed to materialize writable slot"),
            "{}",
            result.output
        );
    }
}

#[test]
fn review_explicit_binary_storage_is_invalid_for_every_command() {
    let tmp = TempDirGuard::new("explicit-twin-slots");
    let twin = tmp.path().join("twin");
    TwinSupervisor::init(&twin, Path::new(env!("CARGO_BIN_EXE_kervex")), "core").unwrap();
    let seed = twin.join("slots");
    let before = tree_bytes(&twin);
    for command in ["run", "doctor", "slots", "import-bundle"] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kervex"));
        cmd.arg(command)
            .arg("--slots-dir")
            .arg(&seed)
            .arg("--home")
            .arg(tmp.path().join("home"));
        if command == "run" {
            cmd.args(["--once", "/slots"]);
        }
        if command == "import-bundle" {
            cmd.arg("--bundle").arg(tmp.path().join("missing"));
        }
        let output = cmd.output_guarded().unwrap();
        assert!(!output.status.success(), "{command} accepted Twin storage");
        assert!(String::from_utf8_lossy(&output.stderr).contains("invalid explicit seed"));
        assert_eq!(tree_bytes(&twin), before);
    }
    let source = tmp.path().join("source");
    std::fs::create_dir_all(source.join("src")).unwrap();
    std::fs::write(
        source.join("Cargo.toml"),
        "[workspace]\n[package]\nname=\"kervex\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(source.join("src/main.rs"), "fn main() {}\n").unwrap();
    for explicit in [&seed, &tmp.path().join("missing-seed")] {
        let cfg = UpgradeConfig::new(&twin, tmp.path().join("ledger"), tmp.path().join("work"))
            .new_source_dir(&source)
            .new_bin(env!("CARGO_BIN_EXE_kervex"))
            .seed_slots_dir(explicit);
        assert!(
            CoreUpgrader::upgrade(None, &cfg)
                .unwrap_err()
                .to_string()
                .contains("invalid explicit seed"),
            "an explicit upgrade seed must be valid even when slot sync is disabled"
        );
        assert_eq!(tree_bytes(&twin), before);
        assert!(!tmp.path().join("ledger").exists());
    }
}

#[test]
fn review_cow_validates_only_the_target_before_publication() {
    let tmp = TempDirGuard::new("single-slot-validation");
    let seed = tmp.path().join("seed/copy_bounded");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed,
    );
    let bad_sibling = tmp.path().join("seed/unrelated-broken");
    std::fs::create_dir_all(&bad_sibling).unwrap();
    let suite = suite_filename_for_host();
    std::fs::write(bad_sibling.join(suite), "schema = \"invalid\"\n").unwrap();
    let user = tmp.path().join("user");
    let dest =
        materialize_slot_cow(&seed, &user, suite, Some(&seed.join("contract.toml"))).unwrap();
    assert!(dest.join(ORIGIN_FILENAME).is_file());
    let invalid_user = tmp.path().join("invalid-user");
    assert!(materialize_slot_cow(&bad_sibling, &invalid_user, suite, None).is_err());
    assert!(!invalid_user.join("unrelated-broken").exists());
    assert!(
        std::fs::read_dir(&invalid_user).unwrap().next().is_none(),
        "failed staging must be cleaned up"
    );
    let unnamed = tmp.path().join("seed/basename-identity");
    std::fs::create_dir_all(&unnamed).unwrap();
    std::fs::write(unnamed.join(suite), "schema = \"mukoz.suite/1\"\n").unwrap();
    assert!(
        materialize_slot_cow(&unnamed, &user, suite, None)
            .unwrap()
            .join(ORIGIN_FILENAME)
            .is_file(),
        "staging must preserve the logical directory-name identity too"
    );
}

#[test]
fn review_failed_readiness_preserves_the_old_applied_view() {
    let tmp = TempDirGuard::new("failed-readiness");
    let old = write_synthetic_v1(&tmp.path().join("old"), "0.1.0");
    let source = tmp.path().join("new");
    let bin = build_synthetic_project(&source, "0.2.0", "fn main() { if std::env::args().nth(1).as_deref() == Some(\"self-test\") { return; } std::process::exit(1); }\n");
    let twin = tmp.path().join("twin");
    TwinSupervisor::init(&twin, &old, "old").unwrap();
    let ledger = tmp.path().join("ledger");
    CoreUpgrader::upgrade(
        None,
        &UpgradeConfig::new(&twin, &ledger, tmp.path().join("work"))
            .new_source_dir(&source)
            .new_bin(bin),
    )
    .unwrap();
    let store = LedgerStore::open_or_create(&ledger).unwrap();
    let before = std::fs::read(ledger.join("ledger.json")).unwrap();
    assert_eq!(store.load_ledger().unwrap().base_kervex_version, "");
    TwinSupervisor::open(&twin)
        .unwrap()
        .supervise_launch(&[], 1_000)
        .unwrap();
    assert_eq!(
        TwinSupervisor::open(&twin)
            .unwrap()
            .status()
            .active_record()
            .unwrap()
            .generation,
        1
    );
    assert_eq!(store.load_ledger().unwrap().base_kervex_version, "");
    assert_eq!(std::fs::read(ledger.join("ledger.json")).unwrap(), before);
}

#[test]
fn review_mixed_absorption_conflicts_then_explicit_rebase_replays_once() {
    let tmp = TempDirGuard::new("mixed-absorption");
    let source = tmp.path().join("old");
    let old_bin = write_synthetic_v1(&source, "0.1.0");
    let twin = tmp.path().join("twin");
    TwinSupervisor::init(&twin, &old_bin, "old").unwrap();
    let ledger = tmp.path().join("ledger");
    let find = "fn main() -> ExitCode {\n";
    let inserted = "fn main() -> ExitCode {\n    println!(\"inserted\");\n";
    let backend = ScriptedBackend::new(vec![main_patch(&[
        (find, inserted),
        ("\"base-b\"", "\"user-b\""),
    ])]);
    CoreEvolver::evolve(
        &backend,
        &CoreEvolveConfig::new(
            &source,
            &twin,
            tmp.path().join("evolve"),
            "insert once and customize b",
        )
        .ledger_dir(&ledger)
        .skip_clippy(true)
        .build_release(false),
    )
    .unwrap();
    TwinSupervisor::open(&twin)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    let target = tmp.path().join("new");
    write_synthetic_v1(&target, "0.2.0");
    let upstream = std::fs::read_to_string(target.join("src/main.rs"))
        .unwrap()
        .replace(find, inserted);
    std::fs::write(target.join("src/main.rs"), &upstream).unwrap();
    let cfg = UpgradeConfig::new(&twin, &ledger, tmp.path().join("upgrade"))
        .new_source_dir(&target)
        .allow_ai_rebase(false)
        .skip_clippy(true)
        .build_release(false);
    let before_twin = tree_bytes(&twin);
    let before_ledger = tree_bytes(&ledger);
    let preview = CoreUpgrader::upgrade(None, &cfg.clone().dry_run(true)).unwrap();
    assert!(matches!(
        preview.entries[0].action,
        EntryUpgradeAction::ConflictNeedsAi { .. }
    ));
    assert!(matches!(
        CoreUpgrader::upgrade(None, &cfg),
        Err(UpgradeError::ConflictRequiresAi { .. })
    ));
    assert_eq!(tree_bytes(&twin), before_twin);
    assert_eq!(tree_bytes(&ledger), before_ledger);
    let backend = ScriptedBackend::new(vec![main_patch(&[("\"base-b\"", "\"user-b\"")])]);
    let outcome = CoreUpgrader::upgrade(Some(&backend), &cfg.allow_ai_rebase(true)).unwrap();
    let staged_source =
        std::fs::read_to_string(outcome.scratch_dir.unwrap().join("src/main.rs")).unwrap();
    assert_eq!(staged_source.matches("println!(\"inserted\")").count(), 1);
    TwinSupervisor::open(&twin)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    let mut replay = upstream;
    for entry in LedgerStore::open_or_create(&ledger)
        .unwrap()
        .active_entries()
        .unwrap()
    {
        for edit in entry.edits {
            assert_eq!(replay.matches(&edit.find).count(), 1);
            replay = replay.replacen(&edit.find, &edit.replace, 1);
        }
    }
    assert_eq!(replay, staged_source);
}

#[test]
fn review_absent_deletion_find_is_not_proof_of_absorption() {
    let tmp = TempDirGuard::new("ambiguous-deletion");
    let source = tmp.path().join("old");
    let bin = write_synthetic_v1(&source, "0.1.0");
    let main = source.join("src/main.rs");
    std::fs::write(
        &main,
        format!(
            "{}\n// remove this user marker\n",
            std::fs::read_to_string(&main).unwrap()
        ),
    )
    .unwrap();
    let twin = tmp.path().join("twin");
    TwinSupervisor::init(&twin, &bin, "old").unwrap();
    let ledger = tmp.path().join("ledger");
    CoreEvolver::evolve(
        &ScriptedBackend::new(vec![main_patch(&[("// remove this user marker\n", "")])]),
        &CoreEvolveConfig::new(&source, &twin, tmp.path().join("evolve"), "remove marker")
            .ledger_dir(&ledger)
            .skip_clippy(true)
            .build_release(false),
    )
    .unwrap();
    TwinSupervisor::open(&twin)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    let target = tmp.path().join("new");
    write_synthetic_v1(&target, "0.2.0");
    let main = target.join("src/main.rs");
    std::fs::write(
        &main,
        format!(
            "{}\n// upstream rewrote marker\n",
            std::fs::read_to_string(&main).unwrap()
        ),
    )
    .unwrap();
    let cfg = UpgradeConfig::new(&twin, &ledger, tmp.path().join("upgrade"))
        .new_source_dir(&target)
        .allow_ai_rebase(false);
    let before = tree_bytes(&twin);
    let preview = CoreUpgrader::upgrade(None, &cfg.clone().dry_run(true)).unwrap();
    assert!(matches!(
        preview.entries[0].action,
        EntryUpgradeAction::ConflictNeedsAi { .. }
    ));
    assert!(matches!(
        CoreUpgrader::upgrade(None, &cfg),
        Err(UpgradeError::ConflictRequiresAi { .. })
    ));
    assert_eq!(tree_bytes(&twin), before);
}

struct ReviewAcceptDriver;
impl kervex::gate::MukozDriver for ReviewAcceptDriver {
    fn name(&self) -> &str {
        "review-accept"
    }
    fn platform_probe(&self, _: &Path) -> Result<String, kervex::gate::GateError> {
        Ok("{}".to_string())
    }
    fn platform_qualify(&self, _: &str, _: &Path) -> Result<String, kervex::gate::GateError> {
        Ok("{\"passed\":true}".to_string())
    }
    fn check(
        &self,
        req: &kervex::gate::DriverCheckRequest,
    ) -> Result<kervex::gate::DriverCheckOutput, kervex::gate::GateError> {
        let artifact = match (&req.artifact, req.modules.first()) {
            (Some(artifact), _) => artifact,
            (None, Some((_, module))) => module,
            _ => panic!("fixture requires an artifact or explicit module"),
        };
        let bytes = std::fs::read(artifact).unwrap();
        let digest = sha256_hex(&bytes);
        let context_digest = sha256_hex(b"review-scope");
        let target = pal::target_info().mukoz_routine_target;
        let modules: Vec<_> = req
            .modules
            .iter()
            .map(|(name, path)| {
                let bytes = std::fs::read(path).unwrap();
                format!(
                    r#"{{"name":"{name}","base":"0x8000200000","bytes":{},"digest":"{}"}}"#,
                    bytes.len(),
                    sha256_hex(&bytes)
                )
            })
            .collect();
        let modules = modules.join(",");
        let data_json = format!(
            r#"{{"run_id":"review-accept","assessment":{{"admission":"ACCEPT_WITHIN_SCOPE","release_authorized":false,"reasons":[],"limitations":[],"scope":{{"contract":"review","binding":"review@host","contract_digest":"{context_digest}","binding_digest":"{context_digest}","suite_digest":"{context_digest}","evaluator":"emulated","target":"{target}","artifact":{{"path":"{}","digest":"{digest}","bytes":{}}},"modules":[{modules}],"cases_planned":1,"cases_completed":1,"cases_failed":0,"cases_skipped":0}}}},"findings":[]}}"#,
            artifact.display(),
            bytes.len()
        );
        Ok(kervex::gate::DriverCheckOutput {
            exit_code: Some(0),
            raw_stdout: data_json.clone(),
            data_json,
        })
    }
    fn show(&self, _: &str, _: bool, _: &Path) -> Result<String, kervex::gate::GateError> {
        unreachable!("accept fixture must not request diagnostics")
    }
    fn shrink(
        &self,
        _: &str,
        _: Option<usize>,
        _: &Path,
    ) -> Result<String, kervex::gate::GateError> {
        unreachable!("accept fixture must not shrink")
    }
    fn replay(
        &self,
        _: &str,
        _: Option<&Path>,
        _: &Path,
    ) -> Result<String, kervex::gate::GateError> {
        unreachable!("accept fixture must not replay")
    }
    fn sfi_check(&self, _: &Path, _: Option<&str>) -> Result<String, kervex::gate::GateError> {
        Ok("{\"allowed\":true}".to_string())
    }
}

#[test]
fn review_successful_rewrites_and_gen_zero_heal_do_not_pin_seed() {
    let tmp = TempDirGuard::new("successful-no-cow");
    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let before = tree_bytes(&seed);
    for mode in ["ordinary", "linked", "heal"] {
        let root = tmp.path().join(mode);
        let user = root.join("user");
        let mut artifact = mock_patch("artifact", "unused");
        artifact.artifact_bytes = Some(host_ok_code());
        let mut responses = Vec::new();
        if mode == "heal" {
            let mut planner = mock_patch("plan", "unused");
            planner.proposed_summary = "KERVEX_ACTION: {\"action\":\"dispatch\",\"slot_id\":\"slot.copy_bounded\",\"input\":\"hello\",\"auto_heal\":true}".to_string();
            responses.push(planner);
        }
        responses.push(artifact);
        let core = TrustedCore::with_backend(
            root.join("journal"),
            Box::new(ScriptedBackend::new(responses)),
        )
        .unwrap();
        let cfg = LoopHostConfig::new(&seed, root.join("store"), root.join("work"))
            .user_slots_dir(&user)
            .max_iterations(1);
        let mut host =
            AgentLoopHost::new(core, VerificationGate::from_driver(ReviewAcceptDriver), cfg)
                .unwrap();
        let command = match mode {
            "ordinary" => "/rewrite slot.copy_bounded improve",
            "linked" => "/rewrite pipeline.double_inc improve",
            _ => "please copy hello",
        };
        let result = host.handle_line(command);
        assert!(result.ok, "{mode}: {}", result.output);
        if mode != "linked" {
            assert_eq!(result.promoted_generation, Some(1));
        } else {
            assert!(result.output.contains("HOT-SWAPPED"));
        }
        assert!(
            !user.exists(),
            "successful {mode} must not materialize a seed"
        );
        assert_eq!(tree_bytes(&seed), before);
    }
}

#[test]
fn review_duplicate_trap_requires_no_materialization() {
    let tmp = TempDirGuard::new("duplicate-trap");
    let seed = tmp.path().join("seed");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed.join("copy_bounded"),
    );
    append_suite_regression_raw(
        &seed.join("copy_bounded").join(suite_filename_for_host()),
        "src",
        "647570",
    )
    .unwrap();
    let before = tree_bytes(&seed);
    let user = tmp.path().join("user");
    let core = TrustedCore::new(tmp.path().join("journal")).unwrap();
    core.register_slot("slot.copy_bounded").unwrap();
    core.stage_and_activate("slot.copy_bounded", &host_ok_code(), "good")
        .unwrap();
    core.stage_and_activate("slot.copy_bounded", &host_sigill_code(), "bad")
        .unwrap();
    let cfg = LoopHostConfig::new(&seed, tmp.path().join("store"), tmp.path().join("work"))
        .user_slots_dir(&user)
        .auto_heal(false);
    let mut host =
        AgentLoopHost::new(core, VerificationGate::from_driver(ReviewAcceptDriver), cfg).unwrap();
    let result = host.handle_line("/call slot.copy_bounded dup");
    assert!(!result.ok);
    assert_eq!(
        host.core()
            .slot_status("slot.copy_bounded")
            .unwrap()
            .active_generation
            .as_u64(),
        1
    );
    assert_eq!(tree_bytes(&seed), before);
    assert!(
        !user.exists(),
        "a duplicate trap is not an actual suite write"
    );
}

#[test]
fn trap_records_seed_duplicate_under_published_override_input_name() {
    trap_records_under_published_override_input_name("dup", false);
}

#[test]
fn trap_records_new_value_under_published_override_input_name() {
    trap_records_under_published_override_input_name("new", false);
}

#[test]
fn trap_records_seed_duplicate_under_differently_named_import() {
    trap_records_under_published_override_input_name("dup", true);
}

#[test]
fn trap_records_new_value_under_differently_named_import() {
    trap_records_under_published_override_input_name("new", true);
}

fn trap_records_under_published_override_input_name(input: &str, import_bundle: bool) {
    let tmp = TempDirGuard::new("published-cow");
    let seed = tmp.path().join("seed");
    let seed_slot = seed.join("copy_bounded");
    let suite_name = suite_filename_for_host();
    let seed_suite = seed_slot.join(suite_name);
    copy_dir_all(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed_slot,
    );
    let original_suite = std::fs::read(&seed_suite).unwrap();
    append_suite_regression_raw(&seed_suite, "src", "647570").unwrap(); // "dup"
    let before = tree_bytes(&seed);
    let user = tmp.path().join("user");
    let id = "slot.copy_bounded";
    let core = TrustedCore::new(tmp.path().join("journal")).unwrap();
    core.register_slot(id).unwrap();
    core.stage_and_activate(id, &host_ok_code(), "good").unwrap();
    core.stage_and_activate(id, &host_sigill_code(), "bad").unwrap();
    let cfg = LoopHostConfig::new(&seed, tmp.path().join("store"), tmp.path().join("work"))
        .user_slots_dir(&user)
        .auto_heal(false);
    let mut host =
        AgentLoopHost::new(core, VerificationGate::from_driver(ReviewAcceptDriver), cfg).unwrap();
    let entry = host.catalog().get(id).unwrap();
    assert_eq!(entry.origin, SlotOrigin::Seed);
    assert_eq!(entry.regression_var, "src");

    // Prepare a same-ID override after the host cached its Seed entry.
    let dest = if import_bundle {
        let source = tmp.path().join("import-source");
        copy_dir_all(&seed_slot, &source);
        source
    } else {
        materialize_slot_cow(&seed_slot, &user, suite_name, Some(&seed_slot.join("contract.toml"))).unwrap()
    };
    let contract = dest.join("contract.toml");
    let text = std::fs::read_to_string(&contract).unwrap();
    std::fs::write(&contract, text.replace("src", "payload")).unwrap();
    let binding = dest.join("bindings").join(kervex::pal::target_info().pal_id).join("binding.toml");
    let text = std::fs::read_to_string(&binding).unwrap();
    std::fs::write(&binding, text.replace("src", "payload")).unwrap();
    let user_suite = dest.join(suite_name);
    std::fs::write(&user_suite, original_suite).unwrap();
    append_suite_regression_raw(&user_suite, "payload", "dead").unwrap();
    let user_suite = if import_bundle {
        let bundle_dir = export_reference_bundle(tmp.path(), &dest);
        let installed = kervex::overlay::import_user_bundle(Some(&seed), &kervex::audit::BundleImportRequest {
            bundle_dir,
            slots_dir: user.clone(),
            slot_dir_name: None,
            overwrite: false,
            verify_gate: None,
        }).unwrap();
        assert_eq!(installed.installed_dir, user.join("slot_copy_bounded"));
        installed.suite_path
    } else {
        user_suite
    };

    let report = host.handle_line(&format!("/call {id} {input}"));
    assert_eq!(report.action_taken, "call_trapped");
    if import_bundle {
        assert!(!user.join("copy_bounded").exists(), "must not materialize a second user slot: {}", report.output);
    }
    let values = extract_suite_var_values(&std::fs::read_to_string(&user_suite).unwrap()).unwrap();
    assert_eq!(values, vec![("payload".into(), vec!["dead".into(), kervex::journal::hex_encode(input.as_bytes())])], "{}", report.output);
    assert_eq!(tree_bytes(&seed), before);
    let entry = host.catalog().get(id).unwrap();
    assert_eq!(entry.origin, SlotOrigin::UserOverride);
    assert_eq!(entry.suite_path, user_suite);
    assert_eq!(entry.regression_var, "payload");
    assert_eq!(entry.stats.faults, 1);
}

#[test]
fn review_evolve_binding_and_upgrade_layer_errors_precede_stage() {
    let tmp = TempDirGuard::new("early-admission");
    let source = tmp.path().join("source");
    let bin = write_synthetic_v1(&source, "0.1.0");
    let twin_a = tmp.path().join("twin-a");
    let twin_b = tmp.path().join("twin-b");
    TwinSupervisor::init(&twin_a, &bin, "a").unwrap();
    TwinSupervisor::init(&twin_b, &bin, "b").unwrap();
    let ledger_a = tmp.path().join("ledger-a");
    CoreUpgrader::upgrade(
        None,
        &UpgradeConfig::new(&twin_a, &ledger_a, tmp.path().join("work"))
            .new_source_dir(&source)
            .new_bin(&bin),
    )
    .unwrap();
    let before_twin = tree_bytes(&twin_b);
    let before_ledger = tree_bytes(&ledger_a);
    let backend = ScriptedBackend::new(vec![main_patch(&[("\"base-b\"", "\"user-b\"")])]);
    let cfg = CoreEvolveConfig::new(&source, &twin_b, tmp.path().join("evolve"), "custom b")
        .ledger_dir(&ledger_a)
        .skip_clippy(true)
        .build_release(false);
    assert!(CoreEvolver::evolve(&backend, &cfg).is_err());
    assert_eq!(tree_bytes(&twin_b), before_twin);
    assert_eq!(tree_bytes(&ledger_a), before_ledger);
    let seed = source.join("slots");
    std::fs::create_dir_all(&seed).unwrap();
    for user in [seed.clone(), seed.join("nested"), source.clone()] {
        let ledger = tmp.path().join("unused-ledger");
        let cfg = UpgradeConfig::new(&twin_b, &ledger, tmp.path().join("upgrade"))
            .new_source_dir(&source)
            .new_bin(&bin)
            .user_slots_dir(&user);
        for dry in [true, false] {
            assert!(CoreUpgrader::upgrade(None, &cfg.clone().dry_run(dry)).is_err());
            assert_eq!(tree_bytes(&twin_b), before_twin);
            assert!(!ledger.exists());
        }
    }
}

#[test]
fn review_sync_is_delayed_past_conflict_cargo_and_preflight_failures() {
    let tmp = TempDirGuard::new("late-upgrade-failures");
    let source = tmp.path().join("old");
    let bin = write_synthetic_v1(&source, "0.1.0");
    let twin = tmp.path().join("twin");
    TwinSupervisor::init(&twin, &bin, "old").unwrap();
    let ledger = tmp.path().join("ledger");
    let find = "pub fn feature_a() -> &'static str {\n    \"base-a\"\n}";
    let replace = "pub fn feature_a() -> &'static str {\n    \"user-a\"\n}";
    CoreEvolver::evolve(
        &ScriptedBackend::new(vec![main_patch(&[(find, replace)])]),
        &CoreEvolveConfig::new(&source, &twin, tmp.path().join("evolve"), "custom a")
            .ledger_dir(&ledger)
            .skip_clippy(true)
            .build_release(false),
    )
    .unwrap();
    TwinSupervisor::open(&twin)
        .unwrap()
        .supervise_launch(&[], 5_000)
        .unwrap();
    let target = tmp.path().join("new");
    write_synthetic_v1(&target, "0.2.0");
    let target_main = std::fs::read_to_string(target.join("src/main.rs")).unwrap();
    let seed_slot = target.join("slots/copy_bounded");
    copy_dir_all(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &seed_slot,
    );
    let user = tmp.path().join("user");
    let suite = suite_filename_for_host();
    materialize_slot_cow(
        &seed_slot,
        &user,
        suite,
        Some(&seed_slot.join("contract.toml")),
    )
    .unwrap();
    append_suite_regression_raw(&seed_slot.join(suite), "src", "ccdd0123").unwrap();
    let before_user = tree_bytes(&user);
    let before_ledger = tree_bytes(&ledger);
    let cfg = UpgradeConfig::new(&twin, &ledger, tmp.path().join("upgrade"))
        .new_source_dir(&target)
        .user_slots_dir(&user)
        .allow_ai_rebase(false)
        .skip_clippy(true)
        .build_release(false);
    for kind in ["conflict", "cargo", "preflight"] {
        let text = match kind {
            "conflict" => target_main.replace(
                find,
                "pub fn feature_a() -> &'static str {\n    \"refactored-a\"\n}",
            ),
            "cargo" => target_main.replace(
                "assert!(!feature_a().is_empty());",
                "assert_eq!(feature_a(), \"base-a\");",
            ),
            _ => target_main.replace("return ExitCode::SUCCESS;", "return ExitCode::FAILURE;"),
        };
        std::fs::write(target.join("src/main.rs"), text).unwrap();
        let err = CoreUpgrader::upgrade(None, &cfg).unwrap_err();
        match kind {
            "conflict" => assert!(
                matches!(err, UpgradeError::ConflictRequiresAi { .. }),
                "{err}"
            ),
            "cargo" => assert!(matches!(err, UpgradeError::VerificationFailed(_)), "{err}"),
            _ => assert!(matches!(err, UpgradeError::Twin(_)), "{err}"),
        }
        assert_eq!(
            tree_bytes(&user),
            before_user,
            "{kind} must not sync user files"
        );
        assert_eq!(
            tree_bytes(&ledger),
            before_ledger,
            "{kind} must not change the recorded ledger"
        );
    }
}

fn wait_until(mut condition: impl FnMut() -> bool, millis: u64) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(millis);
    while std::time::Instant::now() < deadline {
        if condition() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    condition()
}

#[test]
fn pending_child_can_preview_but_cannot_apply_an_upgrade_to_its_home() {
    use kervex::twin::SuperviseOutcome;

    let tmp = TempDirGuard::new("pending-upgrade-preview");
    let source = tmp.path().join("source");
    let bin = write_synthetic_v1(&source, "0.2.0");
    let twin = tmp.path().join("twin");
    let ledger = tmp.path().join("ledger");
    let core = Path::new(env!("CARGO_BIN_EXE_kervex"));
    let mut sup = TwinSupervisor::init(&twin, &bin, "A").unwrap();
    let outcome = CoreUpgrader::upgrade(None,
        &UpgradeConfig::new(&twin, &ledger, tmp.path().join("work"))
            .new_source_dir(&source).new_bin(core)
            .preflight(PreflightPolicy::default().run_self_test(false)),
    ).unwrap();
    let pending = outcome.staged_record.unwrap();
    let ledger_path = ledger.join("ledger.json");
    let alias = tmp.path().join("same-twin");
    std::os::unix::fs::symlink(&twin, &alias).unwrap();
    let raw = std::fs::read_to_string(&ledger_path).unwrap();
    let aliased = raw.replace(twin.canonicalize().unwrap().to_str().unwrap(), alias.to_str().unwrap());
    assert_ne!(raw, aliased);
    std::fs::write(&ledger_path, &aliased).unwrap();
    let manifest = twin.join("twin_state.json");
    let before = std::fs::read(&manifest).unwrap();
    let args: Vec<_> = ["upgrade", "--home", tmp.path().to_str().unwrap(), "--ledger", ledger.to_str().unwrap(),
        "--new-source", source.to_str().unwrap()].into_iter().map(str::to_owned).collect();

    let token = tmp.path().join("apply-ready");
    let applying = Command::new(core).args(&args).arg("--new-bin").arg(core)
        .env("KERVEX_TWIN_STATE", &alias)
        .env("KERVEX_TWIN_GENERATION", pending.generation.to_string())
        .env("KERVEX_TWIN_READY_FILE", &token).env("KERVEX_TWIN_TOKEN", "test")
        .output_guarded().unwrap();
    let diagnostic = String::from_utf8_lossy(&applying.stderr);
    assert!(!applying.status.success() && diagnostic.contains("boot awaiting readiness"), "{diagnostic}");
    assert!(!token.exists());
    assert_eq!(std::fs::read(&manifest).unwrap(), before);
    assert_eq!(std::fs::read_to_string(&ledger_path).unwrap(), aliased);

    let mut preview = args;
    preview.push("--dry-run".into());
    let result = sup.supervise_launch(&preview, 5_000).unwrap();
    assert!(matches!(result, SuperviseOutcome::Promoted { slot, generation, exit_code: 0, ref stdout, .. }
        if slot == pending.slot && generation == pending.generation && stdout.contains("Target Version: 0.2.0")), "{result:?}");
    let disk = TwinSupervisor::open(&twin).unwrap();
    assert_eq!(disk.status().active_record().unwrap().sha256, pending.sha256);
    assert!(disk.status().pending_slot.is_none(), "preview staged another generation");
    assert_eq!(std::fs::read_to_string(&ledger_path).unwrap(), aliased);
}

#[test]
fn successful_candidate_preflight_cannot_replace_the_admitted_ledger() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDirGuard::new("ledger-final-preflight");
    let source = tmp.path().join("source");
    let initial = write_synthetic_v1(&source, "0.2.0");
    let twin = tmp.path().join("twin");
    let ledger = tmp.path().join("ledger");
    let ledger_path = ledger.join("ledger.json");
    TwinSupervisor::init(&twin, &initial, "A").unwrap();
    let candidate = tmp.path().join("candidate.sh");
    std::fs::write(&candidate, format!("#!/bin/sh\n[ \"$1\" = self-test ] || exit 1\nprintf '\\n' >> '{}' || exit 1\nexit 0\n", ledger_path.display())).unwrap();
    std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o700)).unwrap();
    let outcome = CoreUpgrader::upgrade(None,
        &UpgradeConfig::new(&twin, &ledger, tmp.path().join("work"))
            .new_source_dir(&source).new_bin(candidate),
    );
    let error = outcome.unwrap_err().to_string();
    assert!(error.contains("admitted ledger snapshot changed"), "{error}");
    let raw = std::fs::read_to_string(&ledger_path).unwrap();
    assert!(raw.ends_with('\n'), "the edit made by successful preflight must be preserved");
    assert!(!raw.contains("0.2.0"), "must not append the pending ledger revision");
    let sup = TwinSupervisor::open(&twin).unwrap();
    assert_eq!(sup.status().active_slot, CoreSlot::A);
    assert_eq!(sup.status().pending_slot, Some(CoreSlot::B), "preflight succeeded and staging may remain pending");
}

#[test]
fn cli_selection_writes_only_the_exact_committed_entry_id() {
    use kervex::ledger::{EvolutionStatus, NewEvolutionRecord};

    let tmp = TempDirGuard::new("exact-selection-id");
    let source = tmp.path().join("source");
    let bin = write_synthetic_v1(&source, "0.2.0");
    let twin = tmp.path().join("twin");
    let ledger = tmp.path().join("ledger");
    let mut sup = TwinSupervisor::init(&twin, &bin, "initial").unwrap();
    let cfg = UpgradeConfig::new(&twin, &ledger, tmp.path().join("work"))
        .new_source_dir(&source).new_bin(&bin);
    let outcome = CoreUpgrader::upgrade(None, &cfg).unwrap();
    let record = outcome.staged_record.unwrap();
    let store = LedgerStore::open_or_create(&ledger).unwrap();
    let entry = store.record_evolution(&twin, NewEvolutionRecord {
        base_kervex_version: "0.2.0".into(),
        base_source_fingerprint: kervex::ledger::compute_source_fingerprint(&source).unwrap(),
        goal: "fixture".into(),
        summary: "fixture".into(),
        focus_files: vec![],
        edits: vec![],
        tests_passed: true,
        clippy_passed: true,
        resulting_core_sha256: record.sha256,
        twin_generation: record.generation,
        rebased_history: vec![],
    }).unwrap();
    let ledger_path = ledger.join("ledger.json");
    let before = std::fs::read(&ledger_path).unwrap();
    let twin_manifest = twin.join("twin_state.json");
    let pending_manifest = std::fs::read(&twin_manifest).unwrap();
    let boot_ready = tmp.path().join("pending-ready");
    let core = Path::new(env!("CARGO_BIN_EXE_kervex"));
    let same_home = Command::new(core).args(["upgrade", "--no-ai"])
        .arg("--home").arg(tmp.path().join("home"))
        .arg("--new-source").arg(&source)
        .arg("--new-bin").arg(&bin)
        .arg("--ledger").arg(&ledger).arg("--twin-state").arg(&twin)
        .env("KERVEX_TWIN_STATE", &twin).env("KERVEX_TWIN_GENERATION", record.generation.to_string())
        .env("KERVEX_TWIN_READY_FILE", &boot_ready).env("KERVEX_TWIN_TOKEN", "test")
        .output_guarded().unwrap();
    let diagnostic = String::from_utf8_lossy(&same_home.stderr);
    assert!(!same_home.status.success() && diagnostic.contains("boot awaiting readiness"), "{diagnostic}");
    assert!(!boot_ready.exists());
    assert_eq!(std::fs::read(&twin_manifest).unwrap(), pending_manifest);
    assert_eq!(std::fs::read(&ledger_path).unwrap(), before);

    let mut committed_manifest = None;
    assert!(store.active_entries().unwrap().is_empty(), "A selects nothing");
    let upgrade = CoreUpgrader::upgrade_with_ready(None, &cfg, |fast_path| {
        assert!(fast_path, "A admits the binary path");
        sup.supervise_launch(&[], 5_000).unwrap();
        assert_eq!(store.active_entries().unwrap()[0].id, entry.id, "B selects the evolution");
        committed_manifest = Some(std::fs::read(&twin_manifest).unwrap());
        Ok(())
    });
    assert!(upgrade.unwrap_err().to_string().contains("admitted ledger snapshot changed"));
    assert_eq!(std::fs::read(&twin_manifest).unwrap(), committed_manifest.unwrap(), "must not stage into A");
    assert_eq!(std::fs::read(&ledger_path).unwrap(), before, "no new ledger snapshot");

    let foreign = tmp.path().join("foreign-twin");
    let mut foreign_sup = TwinSupervisor::init(&foreign, core, "A").unwrap();
    foreign_sup.stage_candidate(core, "B", &PreflightPolicy::default().run_self_test(false)).unwrap();
    let manifest = foreign.join("twin_state.json");
    let pending = std::fs::read(&manifest).unwrap();
    let scratch = tmp.path().join("no-scratch");
    let foreign_ready = tmp.path().join("foreign-ready");
    let result = Command::new(core).args(["evolve-core", "--goal", "fixture", "--backend", "codex"])
        .arg("--ledger").arg(&ledger).arg("--twin-state").arg(&foreign)
        .arg("--source-dir").arg(&source).arg("--work-dir").arg(&scratch)
        .env("KERVEX_CODEX_BIN", "/usr/bin/false")
        .env("KERVEX_TWIN_READY_FILE", &foreign_ready).env("KERVEX_TWIN_TOKEN", "test")
        .output_guarded().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("ledger belongs to a different Twin state directory"));
    assert!(!foreign_ready.exists() && !scratch.exists());
    assert_eq!(std::fs::read(&manifest).unwrap(), pending);
    assert_eq!(std::fs::read(&ledger_path).unwrap(), before);

    let alias = tmp.path().join("same-home");
    std::os::unix::fs::symlink(&twin, &alias).unwrap();
    let canonical = std::fs::read_to_string(&ledger_path).unwrap();
    let aliased = canonical.replace(twin.canonicalize().unwrap().to_str().unwrap(), alias.to_str().unwrap());
    assert_ne!(aliased, canonical);
    std::fs::write(&ledger_path, aliased).unwrap();
    let ready = tmp.path().join("ready");
    let invoke = |action: &str| {
        Command::new(env!("CARGO_BIN_EXE_kervex"))
            .args(["evolutions", action, entry.id.as_str(), "--ledger"])
            .arg(&ledger)
            .env("KERVEX_TWIN_READY_FILE", &ready)
            .env("KERVEX_TWIN_TOKEN", "test")
            .output_guarded().unwrap()
    };
    for (action, status) in [("disable", EvolutionStatus::Disabled), ("enable", EvolutionStatus::Active)] {
        let output = invoke(action);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(ready.exists());
        std::fs::remove_file(&ready).unwrap();
        assert_eq!(store.load_entry(&entry.id).unwrap().status, status);
    }
    let path = ledger.join("ledger.json");
    let valid = std::fs::read_to_string(&path).unwrap();
    let mismatched = valid.replace(&format!(r#""id":"{}""#, entry.id), r#""id":"evo-0099""#);
    assert_ne!(mismatched, valid, "must change the embedded entry ID, not the lookup argument");
    std::fs::write(&path, &mismatched).unwrap();
    for action in ["disable", "enable"] {
        let output = invoke(action);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(&format!("evolution entry not found: {}", entry.id)));
        assert!(!ready.exists());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), mismatched);
    }
}

#[test]
fn review_committed_ledger_is_visible_while_ready_child_is_alive() {
    let tmp = TempDirGuard::new("live-ready-commit");
    let old = write_synthetic_v1(&tmp.path().join("old"), "0.1.0");
    let target = tmp.path().join("new");
    let bin = build_synthetic_project(
        &target,
        "0.2.0",
        r#"use std::{env,fs,thread,time::Duration,path::PathBuf};
fn main() {
    let arg = env::args().nth(1).unwrap_or_default();
    if arg == "self-test" { return; }
    let root = PathBuf::from(arg);
    fs::write(root.join("started"), "").unwrap();
    while !root.join("allow-ready").exists() { thread::sleep(Duration::from_millis(5)); }
    fs::write(env::var("KERVEX_TWIN_READY_FILE").unwrap(), format!("{}\n",env::var("KERVEX_TWIN_TOKEN").unwrap())).unwrap();
    while !root.join("allow-exit").exists() { thread::sleep(Duration::from_millis(5)); }
}
"#,
    );
    let twin = tmp.path().join("twin");
    TwinSupervisor::init(&twin, &old, "old").unwrap();
    let ledger = tmp.path().join("ledger");
    CoreUpgrader::upgrade(
        None,
        &UpgradeConfig::new(&twin, &ledger, tmp.path().join("work"))
            .new_source_dir(&target)
            .new_bin(bin),
    )
    .unwrap();
    let control = tmp.path().join("control");
    std::fs::create_dir_all(&control).unwrap();
    let twin_child = twin.clone();
    let control_child = control.clone();
    let child = std::thread::spawn(move || {
        TwinSupervisor::open(&twin_child)
            .unwrap()
            .supervise_launch(&[control_child.to_str().unwrap().to_string()], 5_000)
    });
    let started = wait_until(|| control.join("started").is_file(), 2_000);
    let store = LedgerStore::open_or_create(&ledger).unwrap();
    let before_ready = store.load_ledger().unwrap().base_kervex_version;
    std::fs::write(control.join("allow-ready"), "").unwrap();
    let committed_while_alive = wait_until(
        || {
            store
                .load_ledger()
                .is_ok_and(|view| view.base_kervex_version == "0.2.0")
        },
        1_000,
    );
    std::fs::write(control.join("allow-exit"), "").unwrap();
    child.join().unwrap().unwrap();
    assert!(started);
    assert_eq!(before_ready, "");
    assert!(
        committed_while_alive,
        "ledger must reflect handshake commit before child exit is allowed"
    );
}
