//! Phase 4 Hardening, OS-Isolated Worker Dispatch, Audit/Bundle Integrity,
//! and Multi-Module `mukoz.link/1` Blame E2E tests.
//!
//! Structure:
//! 1. Offline deterministic tests (strict sandbox safe):
//!    - `TrustedCore::dispatch_isolated`: executes real native `copy_bounded` inside
//!      the OS-isolated worker child (`seatbelt_deny_default` on macOS / `seccomp_strict`
//!      on Linux), returning exact copied bytes, AND contains `SIGILL`, `SIGSEGV`, and
//!      `Timeout` with automatic atomic rollback to last-known-good!
//!    - `audit_journal` + Twin Core state audit: passes when intact, catches a 1-byte
//!      tampered Twin Core binary (`TWIN_BINARY_TAMPERED`).
//!    - `export_slot_bundle` + `verify_slot_bundle`: roundtrip verification passes for
//!      both `copy_bounded` and `slot_surgery` (with `base.bin`), and catches 1-byte
//!      tampering (`BUNDLE_FILE_TAMPERED`).
//!    - Multi-module blame-aware `SelfRewritingLoop`: mock gate returns `callee` blame +
//!      `return_to` on turn 1 -> turn 2 receives `blame=callee` feedback -> repairs & passes!
//! 2. Real live `mukoz` E2E test (`slots/linked_pipeline/`, gracefully skips only when
//!    `mukoz` is unavailable in strict sandbox; runs in full with `../mukoz`):
//!    - `mut_bad_transform.bin` via `--module transform=...` -> `REJECT` with `callee` blame!
//!    - Repair with `transform.bin` -> `ACCEPT_WITHIN_SCOPE`!
//!    - `mut_bad_caller.bin` via `--module main=...` -> `REJECT` with `caller` blame + `return_to`!

use kervex::agent::{
    AgentBackend, AgentError, BackendCapabilities, BackendHealth, BackendKind, SynthesisRequest,
    SynthesisResponse,
};
use kervex::audit::{
    audit_journal, export_slot_bundle, verify_slot_bundle, BundleExportRequest,
};
use kervex::core::{CoreError, TrustedCore};
use kervex::gate::{
    Admission, CliMukozDriver, DriverCheckOutput, DriverCheckRequest, GateError, GateRequest,
    MukozDriver, VerificationGate,
};
use kervex::journal::{hex_encode, sha256_hex};
use kervex::pal::{self, IsolatedCallConfig, TrapKind};
use kervex::rewrite::{RewriteConfig, RewriteOutcome, SelfRewritingLoop};
use kervex::slot::{DispatchError, GenerationId};
use kervex::twin::{CoreSlot, PreflightPolicy, TwinSupervisor};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-p4-e2e-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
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

fn host_binding_dir() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macos-aarch64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x86_64"
    }
}

fn host_suite_name() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "suite.aarch64.toml"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "suite.x86_64.toml"
    }
}

fn host_isa() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64"
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn code_fault_sigill() -> Vec<u8> {
    0x0000_0000u32.to_le_bytes().to_vec()
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn code_fault_sigsegv() -> Vec<u8> {
    [0xD280_0009u32, 0xF940_0120, 0xD65F_03C0]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect()
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn code_fault_timeout() -> Vec<u8> {
    0x1400_0000u32.to_le_bytes().to_vec()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn code_fault_sigill() -> Vec<u8> {
    vec![0x0F, 0x0B]
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn code_fault_sigsegv() -> Vec<u8> {
    vec![0x31, 0xC0, 0x48, 0x8B, 0x00, 0xC3]
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn code_fault_timeout() -> Vec<u8> {
    vec![0xEB, 0xFE]
}

// ---------------------------------------------------------------------------
// Test 1: OS-Isolated Worker Dispatch + Fault Containment & Atomic Rollback
// ---------------------------------------------------------------------------

#[test]
fn offline_isolated_dispatch_executes_and_rolls_back_on_faults() {
    let tmp = TempDirGuard::new("isolated-dispatch");
    let core = TrustedCore::new(tmp.path().join("state")).expect("init core");
    let slot_id = "slot.copy_bounded";
    core.register_slot(slot_id).expect("register slot");

    let copy_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("slots/copy_bounded/bindings")
        .join(host_binding_dir())
        .join("copy_bounded.bin");
    let good_bytes = std::fs::read(&copy_bin).expect("read copy_bounded.bin");

    let gen1 = core
        .stage_and_activate(slot_id, &good_bytes, "gen1 copy_bounded")
        .expect("stage gen1");
    assert_eq!(gen1.id, GenerationId::new(1));

    let cfg = IsolatedCallConfig::default();
    let outcome = core
        .dispatch_isolated(slot_id, b"isolated-ok!", 64, &cfg)
        .expect("isolated dispatch of valid copy_bounded must succeed");

    assert_eq!(outcome.status, 12);
    assert_eq!(&outcome.output[..12], b"isolated-ok!");
    assert!(outcome.isolation.worker_process);
    assert!(outcome.isolation.fds_closed);
    assert!(outcome.isolation.rlimits_applied);
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    assert_eq!(outcome.isolation.sandbox_mechanism, "seatbelt_deny_default");
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    assert_eq!(outcome.isolation.sandbox_mechanism, "seccomp_strict");

    // 1. SIGILL in isolated worker -> catches TrapKind::Ill & atomically rolls back to Gen 1!
    core.stage_and_activate(slot_id, &code_fault_sigill(), "gen2 sigill")
        .unwrap();
    let err_ill = core
        .dispatch_isolated(slot_id, b"x", 16, &cfg)
        .expect_err("SIGILL must trap and roll back");
    assert!(matches!(
        err_ill,
        CoreError::Dispatch(DispatchError::TrappedAndRolledBack {
            trapped_generation,
            rolled_back_to,
            trap_info,
            ..
        }) if trapped_generation == GenerationId::new(2)
            && rolled_back_to == GenerationId::new(1)
            && trap_info.kind == TrapKind::Ill
    ));
    assert_eq!(
        core.slot_status(slot_id).unwrap().active_generation,
        GenerationId::new(1)
    );

    // 2. SIGSEGV in isolated worker -> catches Segv/Bus & rolls back to Gen 1!
    core.stage_and_activate(slot_id, &code_fault_sigsegv(), "gen3 sigsegv")
        .unwrap();
    let err_segv = core
        .dispatch_isolated(slot_id, b"x", 16, &cfg)
        .expect_err("SIGSEGV must trap and roll back");
    assert!(matches!(
        err_segv,
        CoreError::Dispatch(DispatchError::TrappedAndRolledBack {
            trapped_generation,
            rolled_back_to,
            trap_info,
            ..
        }) if trapped_generation == GenerationId::new(3)
            && rolled_back_to == GenerationId::new(1)
            && matches!(trap_info.kind, TrapKind::Segv | TrapKind::Bus)
    ));

    // 3. Infinite loop in isolated worker -> watchdog SIGKILL -> TrapKind::Timeout & rollback!
    core.stage_and_activate(slot_id, &code_fault_timeout(), "gen4 timeout")
        .unwrap();
    let short_cfg = IsolatedCallConfig {
        timeout_ms: 150,
        ..IsolatedCallConfig::default()
    };
    let err_to = core
        .dispatch_isolated(slot_id, b"x", 16, &short_cfg)
        .expect_err("infinite loop must trigger Timeout and roll back");
    assert!(matches!(
        err_to,
        CoreError::Dispatch(DispatchError::TrappedAndRolledBack {
            trapped_generation,
            rolled_back_to,
            trap_info,
            ..
        }) if trapped_generation == GenerationId::new(4)
            && rolled_back_to == GenerationId::new(1)
            && trap_info.kind == TrapKind::Timeout
    ));

    // Subsequent isolated dispatch succeeds on Gen 1!
    let recovered = core
        .dispatch_isolated(slot_id, b"recovered", 64, &cfg)
        .expect("post-rollback isolated dispatch must succeed");
    assert_eq!(recovered.status, 9);
    assert_eq!(&recovered.output[..9], b"recovered");
}

// ---------------------------------------------------------------------------
// Test 2: Audit Journal + Twin Core Integrity Audit (Intact & Tampered)
// ---------------------------------------------------------------------------

#[test]
fn offline_audit_journal_and_twin_core_detects_tamper() {
    let tmp = TempDirGuard::new("audit-twin");
    let journal_dir = tmp.path().join("journal");
    let twin_dir = tmp.path().join("twin");

    // Populate slot journal with verification + stage + activate + fault rollback
    let core = TrustedCore::new(&journal_dir).expect("init core");
    core.register_slot("slot.audit").unwrap();
    let copy_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("slots/copy_bounded/bindings")
        .join(host_binding_dir())
        .join("copy_bounded.bin");
    let good = std::fs::read(&copy_bin).unwrap();
    core.record_verification(
        "slot.audit",
        sha256_hex(&good),
        "ACCEPT_WITHIN_SCOPE",
        "run-audit-1",
        "ok",
    )
    .unwrap();
    core.stage_and_activate("slot.audit", &good, "gen1").unwrap();
    core.stage_and_activate("slot.audit", &code_fault_sigill(), "gen2 bad")
        .unwrap();
    let _ = core.dispatch_isolated(
        "slot.audit",
        b"a",
        16,
        &IsolatedCallConfig::default(),
    );

    // Populate Twin Core A -> B using real compiled kervex binary
    let kervex_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    let mut sup = TwinSupervisor::init(&twin_dir, &kervex_bin, "core A").unwrap();
    sup.stage_candidate(&kervex_bin, "core B", &PreflightPolicy::default().run_self_test(false))
        .unwrap();
    sup.supervise_launch(&["twin-status".to_string()], 5_000)
        .unwrap();
    assert_eq!(sup.status().active_slot, CoreSlot::B);

    // Intact audit MUST pass!
    let report = audit_journal(&journal_dir, Some(&twin_dir)).expect("audit intact");
    assert!(report.ok, "intact audit failed: {:?}", report.findings);
    assert_eq!(report.verifications_checked, 1);
    assert_eq!(report.activations_checked, 2);
    assert_eq!(report.rollbacks_seen, 1);
    assert!(report.twin_checked);
    assert_eq!(report.twin_active_slot, Some(CoreSlot::B));
    assert!(report.findings.is_empty());

    // Tamper 1 byte in Twin Core Slot B binary -> audit MUST detect TWIN_BINARY_TAMPERED!
    let slot_b_bin = sup.status().slot_b.as_ref().unwrap().binary_path.clone();
    let mut bytes = std::fs::read(&slot_b_bin).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    // Model an owner-level attacker: installed slots are deliberately read-only.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&slot_b_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(&slot_b_bin, &bytes).unwrap();

    let tampered_report = audit_journal(&journal_dir, Some(&twin_dir)).expect("audit tampered");
    assert!(!tampered_report.ok);
    assert!(
        tampered_report
            .findings
            .iter()
            .any(|f| f.code == "TWIN_BINARY_TAMPERED"),
        "expected TWIN_BINARY_TAMPERED, got {:?}",
        tampered_report.findings
    );
}

// ---------------------------------------------------------------------------
// Test 3: Reproducible Audit Bundle Export & Verification (Intact & Tampered)
// ---------------------------------------------------------------------------

#[test]
fn offline_export_and_verify_slot_bundle_detects_tamper() {
    let tmp = TempDirGuard::new("audit-bundle");
    let journal_dir = tmp.path().join("journal");
    let bundle_dir = tmp.path().join("bundle");

    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let suite_path = workspace
        .join("slots/slot_surgery")
        .join(host_suite_name());
    let artifact_path = workspace
        .join("slots/slot_surgery/bindings")
        .join(host_binding_dir())
        .join("good_slot.bin");

    let core = TrustedCore::new(&journal_dir).expect("init core");
    core.register_slot("slot.xor_transform").unwrap();
    let good = std::fs::read(&artifact_path).unwrap();
    core.stage_and_activate("slot.xor_transform", &good, "good_slot")
        .unwrap();

    let manifest = export_slot_bundle(&BundleExportRequest {
        slot_id: "slot.xor_transform".to_string(),
        suite_path,
        artifact_path,
        journal_dir,
        out_dir: bundle_dir.clone(),
    })
    .expect("export bundle");

    let names: Vec<&str> = manifest.files.iter().map(|f| f.name.as_str()).collect();
    assert!(names.contains(&"suite.toml"));
    assert!(names.contains(&"contract.toml"));
    assert!(names.contains(&"binding.toml"));
    assert!(names.contains(&"artifact.bin"));
    assert!(names.contains(&"base.bin"));
    assert!(names.contains(&"journal_excerpt.jsonl"));

    let ok_rep = verify_slot_bundle(&bundle_dir).expect("verify intact bundle");
    assert!(ok_rep.ok, "intact bundle failed: {:?}", ok_rep.findings);
    assert_eq!(ok_rep.slot_id, "slot.xor_transform");
    assert_eq!(ok_rep.files_verified, manifest.files.len());

    // Flip 1 byte in artifact.bin inside bundle -> verification MUST fail closed!
    let bundled_art = bundle_dir.join("artifact.bin");
    let mut b = std::fs::read(&bundled_art).unwrap();
    b[0] ^= 0x01;
    std::fs::write(&bundled_art, &b).unwrap();

    let bad_rep = verify_slot_bundle(&bundle_dir).expect("verify tampered bundle");
    assert!(!bad_rep.ok);
    assert!(
        bad_rep
            .findings
            .iter()
            .any(|f| f.code == "BUNDLE_FILE_TAMPERED"),
        "expected BUNDLE_FILE_TAMPERED, got {:?}",
        bad_rep.findings
    );
}

// ---------------------------------------------------------------------------
// Test 4: Multi-Module Blame-Aware Self-Rewriting Loop (Offline)
// ---------------------------------------------------------------------------

struct ScriptedBlameAgent {
    responses: Mutex<Vec<SynthesisResponse>>,
    seen_requests: Mutex<Vec<SynthesisRequest>>,
}

impl ScriptedBlameAgent {
    fn new(responses: Vec<SynthesisResponse>) -> Self {
        Self {
            responses: Mutex::new(responses),
            seen_requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<SynthesisRequest> {
        self.seen_requests.lock().unwrap().clone()
    }
}

impl AgentBackend for ScriptedBlameAgent {
    fn kind(&self) -> BackendKind {
        BackendKind::Custom("blame-mock".to_string())
    }
    fn name(&self) -> &str {
        "Blame Mock Agent"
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
        self.seen_requests.lock().unwrap().push(req.clone());
        Ok(self.responses.lock().unwrap().remove(0))
    }
}

struct MockBlameDriver {
    good_sha: String,
}

impl MukozDriver for MockBlameDriver {
    fn name(&self) -> &str {
        "mock-blame-driver"
    }
    fn platform_probe(&self, _store: &Path) -> Result<String, GateError> {
        Ok("{\"host\":\"mock\"}".to_string())
    }
    fn platform_qualify(&self, isa: &str, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"isa\":\"{isa}\",\"passed\":true}}"))
    }
    fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
        assert_eq!(req.modules.len(), 1, "expected --module override");
        assert_eq!(req.modules[0].0, "transform");
        let mod_path = &req.modules[0].1;
        let bytes = std::fs::read(mod_path).unwrap();
        let sha = sha256_hex(&bytes);
        let target = pal::target_info().mukoz_routine_target;
        let cd = sha256_hex(b"link-contract");
        let bd = sha256_hex(b"link-binding");
        let sd = sha256_hex(b"link-suite");

        let (exit_code, admission, findings, failed) = if sha == self.good_sha {
            (0, "ACCEPT_WITHIN_SCOPE", "[]", 0)
        } else {
            (
                11,
                "REJECT",
                "[{\"counterexample_id\":\"cex-link-1\",\"property\":\"link.transform.apply.ensures\",\"case_id\":\"case-0\",\"reason\":\"callee ensures failed\",\"detail\":{\"blame\":\"callee\",\"violations\":[{\"return_to\":\"main+0x18\"}]}}]",
                1,
            )
        };

        let data_json = format!(
            "{{\
              \"run_id\":\"run-blame-1\",\
              \"assessment\":{{\
                \"admission\":\"{admission}\",\
                \"release_authorized\":false,\
                \"reasons\":[],\
                \"limitations\":[],\
                \"scope\":{{\
                  \"contract\":\"pipeline.double_inc\",\
                  \"binding\":\"pipeline@host\",\
                  \"contract_digest\":\"{cd}\",\
                  \"binding_digest\":\"{bd}\",\
                  \"suite_digest\":\"{sd}\",\
                  \"evaluator\":\"emulated\",\
                  \"target\":\"{target}\",\
                  \"artifact\":{{\"path\":\"{}\",\"digest\":\"{sha}\",\"bytes\":{}}},\
                  \"cases_planned\":64,\
                  \"cases_completed\":64,\
                  \"cases_failed\":{failed},\
                  \"cases_skipped\":0\
                }}\
              }},\
              \"findings\":{findings}\
            }}",
            mod_path.display(),
            bytes.len()
        );
        Ok(DriverCheckOutput {
            exit_code: Some(exit_code),
            raw_stdout: data_json.clone(),
            data_json,
        })
    }
    fn show(&self, id: &str, _disasm: bool, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\"}}"))
    }
    fn shrink(&self, id: &str, _budget: Option<usize>, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\"}}"))
    }
    fn replay(&self, id: &str, _art: Option<&Path>, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\"}}"))
    }
    fn sfi_check(&self, _art: &Path, _profile: Option<&str>) -> Result<String, GateError> {
        Ok("{\"allowed\":true}".to_string())
    }
}

#[test]
fn offline_multimodule_blame_aware_rewrite_loop() {
    let tmp = TempDirGuard::new("blame-loop");
    let suite_path = tmp.path().join("suite.toml");
    std::fs::write(&suite_path, "schema = \"mukoz.suite/1\"\n").unwrap();

    let copy_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("slots/copy_bounded/bindings")
        .join(host_binding_dir())
        .join("copy_bounded.bin");
    let good_bytes = std::fs::read(&copy_bin).unwrap();
    let bad_bytes = vec![0x01, 0x02, 0x03, 0x04];
    let good_sha = sha256_hex(&good_bytes);

    let agent = ScriptedBlameAgent::new(vec![
        SynthesisResponse {
            backend_kind: BackendKind::Custom("blame-mock".to_string()),
            session_id: Some("blame-sess".to_string()),
            proposed_summary: "turn 1".to_string(),
            raw_output: String::new(),
            artifact_bytes: Some(bad_bytes),
            artifact_path: None,
            metadata: BTreeMap::new(),
        },
        SynthesisResponse {
            backend_kind: BackendKind::Custom("blame-mock".to_string()),
            session_id: Some("blame-sess".to_string()),
            proposed_summary: "turn 2".to_string(),
            raw_output: format!("KERVEX_ARTIFACT_HEX: {}", hex_encode(&good_bytes)),
            artifact_bytes: None,
            artifact_path: None,
            metadata: BTreeMap::new(),
        },
    ]);

    let core = TrustedCore::new(tmp.path().join("state")).unwrap();
    core.register_slot("pipeline.double_inc").unwrap();
    let gate = VerificationGate::from_driver(MockBlameDriver { good_sha });

    let cfg = RewriteConfig::new(
        "pipeline.double_inc",
        &suite_path,
        tmp.path().join("store"),
        tmp.path().join("work"),
        "Fix transform callee module",
    )
    .module_name("transform")
    .max_iterations(3);

    let outcome = SelfRewritingLoop::run(&core, &agent, &gate, &cfg)
        .expect("blame-aware rewrite must repair on turn 2");
    match outcome {
        RewriteOutcome::Promoted {
            iterations_used, ..
        } => assert_eq!(iterations_used, 2),
    }

    let reqs = agent.requests();
    assert_eq!(reqs.len(), 2);
    let fb = reqs[1]
        .prior_feedback
        .as_deref()
        .expect("turn 2 must receive blame feedback");
    assert!(
        fb.contains("callee"),
        "feedback must surface blame=callee: {fb}"
    );
    assert!(
        fb.contains("main+0x18"),
        "feedback must surface return_to: {fb}"
    );
}

// ---------------------------------------------------------------------------
// Test 5: Real Live `mukoz.link/1` Blame Verification (`slots/linked_pipeline/`)
// ---------------------------------------------------------------------------

fn is_executable_and_runnable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    Command::new(path)
        .arg("--help")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn find_live_mukoz_bin() -> Option<PathBuf> {
    if let Ok(env_bin) = std::env::var("MUKOZ_BIN") {
        let p = PathBuf::from(env_bin);
        if is_executable_and_runnable(&p) {
            return Some(p);
        }
    }
    let sibling = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mukoz/target/release/mukoz");
    if is_executable_and_runnable(&sibling) {
        return Some(sibling);
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("mukoz");
            if is_executable_and_runnable(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

#[test]
fn live_mukoz_linked_pipeline_module_blame_and_repair() {
    let Some(mukoz_bin) = find_live_mukoz_bin() else {
        eprintln!(
            "[skip] live mukoz binary not accessible in this environment; skipping live linked_pipeline test"
        );
        return;
    };

    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let pipe_dir = workspace.join("slots/linked_pipeline");
    let suite_path = pipe_dir.join(host_suite_name());
    let bind_dir = pipe_dir.join("bindings").join(host_binding_dir());

    let good_transform = bind_dir.join("transform.bin");
    let bad_transform = bind_dir.join("mut_bad_transform.bin");
    let bad_caller = bind_dir.join("mut_bad_caller.bin");

    let tmp = TempDirGuard::new("live-linked-pipeline");
    let store_dir = tmp.path().join("mukoz_store");

    let gate = VerificationGate::with_cli(CliMukozDriver::with_binary(&mukoz_bin));
    let qual = gate
        .ensure_qualified(host_isa(), &store_dir)
        .expect("live mukoz qualify");
    assert!(qual.passed);

    // 1. Callee mutant (`--module transform=mut_bad_transform.bin`) -> REJECT with blame=callee!
    let req_bad_callee =
        GateRequest::new(&suite_path, &store_dir).module("transform", &bad_transform);
    let rep_bad_callee = gate
        .diagnose_fast(&req_bad_callee)
        .expect("check bad transform module");
    assert_eq!(rep_bad_callee.admission, Admission::Reject);
    assert!(
        rep_bad_callee
            .findings
            .iter()
            .any(|f| f.blame.as_deref() == Some("callee")),
        "expected callee blame finding, got {:?}",
        rep_bad_callee.findings
    );

    // 2. Repair with good `transform.bin` -> ACCEPT_WITHIN_SCOPE!
    let req_good_callee =
        GateRequest::new(&suite_path, &store_dir).module("transform", &good_transform);
    let rep_good_callee = gate
        .diagnose_fast(&req_good_callee)
        .expect("check good transform module");
    assert_eq!(rep_good_callee.admission, Admission::AcceptWithinScope);

    // 3. Caller mutant (`--module main=mut_bad_caller.bin`) -> REJECT with blame=caller + return_to!
    let req_bad_caller = GateRequest::new(&suite_path, &store_dir).module("main", &bad_caller);
    let rep_bad_caller = gate
        .diagnose_fast(&req_bad_caller)
        .expect("check bad caller module");
    assert_eq!(rep_bad_caller.admission, Admission::Reject);
    assert!(
        rep_bad_caller
            .findings
            .iter()
            .any(|f| f.blame.as_deref() == Some("caller") && f.return_to.is_some()),
        "expected caller blame + return_to finding, got {:?}",
        rep_bad_caller.findings
    );
}
