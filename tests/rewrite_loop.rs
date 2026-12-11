//! Phase 3 Self-Rewriting Agent Loop, Hostcall Table & Regression Capture E2E tests.
//!
//! Structure:
//! 1. Offline deterministic tests (always run in strict standalone sandbox):
//!    - Multi-turn mock `AgentBackend`: turn 1 buggy raw bytes -> `REJECT` + counterexample
//!      -> turn 2 verifies `session_id` preserved & `prior_feedback` carries counterexample
//!      -> emits valid native bytes -> full gate `ACCEPT_WITHIN_SCOPE` -> promoted & dispatched live!
//!    - Strict Option B enforcement: agent returning assembly text (`mov x0, #0; ret`) is
//!      rejected with `InvalidRawArtifact` (zero assembler invoked!).
//!    - Non-recoverable `HOLD` (`ENGINE_NOT_QUALIFIED`) aborts fail-closed immediately;
//!      `max_iterations` cap terminates cleanly.
//!    - Real native Hostcall E2E test (`macos-aarch64` & `linux-x86_64`): native machine-code
//!      routine calls `log_bytes`, `record_metric`, and `get_generation` via `HostcallTable`
//!      and verifies sanitized log, metric value, and generation ID.
//!    - Runtime trap (`SIGILL`) -> atomic rollback -> monotonic `suite.toml` regression capture.
//! 2. Real live `mukoz` E2E test (runs in full when `mukoz` is accessible; gracefully skips
//!    in a strict standalone sandbox without `../mukoz`):
//!    - Copies `slots/copy_bounded/` to a temp dir (never mutates repo files).
//!    - Multi-turn `mut_wrong_result.bin` (`REJECT` + real `show --disasm`/`shrink`) ->
//!      repair with `copy_bounded.bin` (hex block) -> optional `mukoz optimize` -> full
//!      `mukoz check --gate` -> live `W^X` dispatch.
//!    - Runtime trap (`SIGILL`) via `dispatch_with_regression_capture` -> atomic rollback ->
//!      appends hex input to temp `suite.toml` -> re-verified by real `mukoz check --gate`!

use kervex::pal::TestCommandExt;
use kervex::agent::{
    AgentBackend, AgentError, BackendCapabilities, BackendHealth, BackendKind, SynthesisRequest,
    SynthesisResponse,
};
use kervex::core::{CoreError, TrustedCore};
use kervex::gate::{
    Admission, CliMukozDriver, DriverCheckOutput, DriverCheckRequest, GateError, GateRequest,
    MukozDriver, VerificationGate,
};
use kervex::journal::{hex_encode, sha256_hex};
use kervex::pal::{self, HostCtx, TrapKind};
use kervex::rewrite::{
    extract_raw_artifact_bytes, RewriteConfig, RewriteError, RewriteIterationOutcome,
    RewriteOutcome, SelfRewritingLoop,
};
use kervex::slot::{DispatchError, GenerationId};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
mod common;
use common::find_live_mukoz_bin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-rewrite-e2e-{}-{}-{}",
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

// ---------------------------------------------------------------------------
// Real Host Native Machine Code Payloads
// ---------------------------------------------------------------------------

/// Native bounded copy matching `SlotEntryFn`: copies `min(in_len, out_cap)` bytes, returns count.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn native_copy_code() -> Vec<u8> {
    let insns: &[u32] = &[
        0xEB04_005F, // cmp x2, x4
        0x9A84_9042, // csel x2, x2, x4, ls
        0xD280_0005, // mov x5, #0
        0xEB02_00BF, // loop: cmp x5, x2
        0x5400_00A2, // b.hs done (+20)
        0x3865_6826, // ldrb w6, [x1, x5]
        0x3825_6866, // strb w6, [x3, x5]
        0x9100_04A5, // add x5, x5, #1
        0x17FF_FFFB, // b loop (-20)
        0xAA05_03E0, // done: mov x0, x5
        0xD65F_03C0, // ret
    ];
    insns.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn native_buggy_code() -> Vec<u8> {
    // mov x0, #99; ret (wrong return value)
    let insns: &[u32] = &[0xD280_0C60, 0xD65F_03C0];
    insns.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn native_sigill_code() -> Vec<u8> {
    0x0000_0000u32.to_le_bytes().to_vec()
}

/// Real AArch64 (`apple-arm64`) routine invoking all 3 `HostcallTable` callbacks:
/// - `log_bytes(user_data, level=2, in_ptr, in_len)`
/// - `record_metric(user_data, metric_id=42, value=1337)`
/// - `gen = get_generation(user_data)`, stores LE u64 to `out_ptr` if `out_cap >= 8`, returns `gen`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn native_hostcall_code() -> Vec<u8> {
    let insns: &[u32] = &[
        0xA9BC_7BFD, // stp x29, x30, [sp, #-0x40]!
        0x9100_03FD, // mov x29, sp
        0xA901_53F3, // stp x19, x20, [sp, #0x10]
        0xA902_5BF5, // stp x21, x22, [sp, #0x20]
        0xA903_63F7, // stp x23, x24, [sp, #0x30]
        0xF940_0013, // ldr x19, [x0]          ; user_data
        0xF940_0414, // ldr x20, [x0, #8]      ; hostcall_table
        0xAA01_03F5, // mov x21, x1            ; in_ptr
        0xAA02_03F6, // mov x22, x2            ; in_len
        0xAA03_03F7, // mov x23, x3            ; out_ptr
        0xAA04_03F8, // mov x24, x4            ; out_cap
        0xAA13_03E0, // mov x0, x19
        0x5280_0041, // mov w1, #2
        0xAA15_03E2, // mov x2, x21
        0xAA16_03E3, // mov x3, x22
        0xF940_0689, // ldr x9, [x20, #8]      ; log_bytes
        0xD63F_0120, // blr x9
        0xAA13_03E0, // mov x0, x19
        0x5280_0541, // mov w1, #42
        0xD280_A722, // mov x2, #1337
        0xF940_0A89, // ldr x9, [x20, #16]     ; record_metric
        0xD63F_0120, // blr x9
        0xAA13_03E0, // mov x0, x19
        0xF940_0E89, // ldr x9, [x20, #24]     ; get_generation
        0xD63F_0120, // blr x9
        0xF100_231F, // cmp x24, #8
        0x5400_0043, // b.lo done
        0xF900_02E0, // str x0, [x23]
        0xA943_63F7, // done: ldp x23, x24, [sp, #0x30]
        0xA942_5BF5, // ldp x21, x22, [sp, #0x20]
        0xA941_53F3, // ldp x19, x20, [sp, #0x10]
        0xA8C4_7BFD, // ldp x29, x30, [sp], #0x40
        0xD65F_03C0, // ret
    ];
    insns.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn native_copy_code() -> Vec<u8> {
    vec![
        0x4C, 0x39, 0xC2, 0x49, 0x0F, 0x47, 0xD0, 0x31, 0xC0, 0x48, 0x39, 0xD0, 0x73, 0x0D, 0x44,
        0x8A, 0x0C, 0x06, 0x44, 0x88, 0x0C, 0x01, 0x48, 0xFF, 0xC0, 0xEB, 0xEE, 0xC3,
    ]
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn native_buggy_code() -> Vec<u8> {
    // mov eax, 99; ret
    vec![0xB8, 0x63, 0x00, 0x00, 0x00, 0xC3]
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn native_sigill_code() -> Vec<u8> {
    vec![0x0F, 0x0B]
}

/// Real x86-64 (`sysv-x86_64`) routine invoking all 3 `HostcallTable` callbacks.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn native_hostcall_code() -> Vec<u8> {
    vec![
        0x55, 0x48, 0x89, 0xE5, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83,
        0xEC, 0x08, 0x48, 0x8B, 0x1F, 0x4C, 0x8B, 0x67, 0x08, 0x49, 0x89, 0xF5, 0x49, 0x89, 0xD6,
        0x49, 0x89, 0xCF, 0x4C, 0x89, 0x45, 0xD0, 0x48, 0x89, 0xDF, 0xBE, 0x02, 0x00, 0x00, 0x00,
        0x4C, 0x89, 0xEA, 0x4C, 0x89, 0xF1, 0x41, 0xFF, 0x54, 0x24, 0x08, 0x48, 0x89, 0xDF, 0xBE,
        0x2A, 0x00, 0x00, 0x00, 0x48, 0xC7, 0xC2, 0x39, 0x05, 0x00, 0x00, 0x41, 0xFF, 0x54, 0x24,
        0x10, 0x48, 0x89, 0xDF, 0x41, 0xFF, 0x54, 0x24, 0x18, 0x48, 0x83, 0x7D, 0xD0, 0x08, 0x72,
        0x03, 0x49, 0x89, 0x07, 0x48, 0x83, 0xC4, 0x08, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41,
        0x5C, 0x5B, 0x5D, 0xC3,
    ]
}

// ---------------------------------------------------------------------------
// Mock Agent Backend & Mock Verification Driver for Offline Tests
// ---------------------------------------------------------------------------

type TurnAction = dyn Fn(usize, &SynthesisRequest) + Send + Sync;

struct ScriptedAgent {
    responses: Mutex<Vec<SynthesisResponse>>,
    seen_requests: Mutex<Vec<SynthesisRequest>>,
    edit: Option<(usize, PathBuf)>,
    action: Option<Box<TurnAction>>,
}

impl ScriptedAgent {
    fn new(responses: Vec<SynthesisResponse>) -> Self {
        Self {
            responses: Mutex::new(responses),
            seen_requests: Mutex::new(Vec::new()),
            edit: None,
            action: None,
        }
    }

    fn requests(&self) -> Vec<SynthesisRequest> {
        self.seen_requests.lock().unwrap().clone()
    }
}

impl AgentBackend for ScriptedAgent {
    fn kind(&self) -> BackendKind {
        BackendKind::Custom("scripted-mock".to_string())
    }

    fn name(&self) -> &str {
        "Scripted Mock Agent"
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_streaming: false,
            supports_sessions: true,
            protocol: "in-memory-mock".to_string(),
        }
    }

    fn probe(&self) -> BackendHealth {
        BackendHealth {
            available: true,
            binary_path: None,
            detail: "in-memory test mock".to_string(),
        }
    }

    fn synthesize(&self, req: &SynthesisRequest) -> Result<SynthesisResponse, AgentError> {
        let mut seen = self.seen_requests.lock().unwrap();
        seen.push(req.clone());
        if let Some(action) = &self.action {
            action(seen.len(), req);
        }
        if let Some((turn, path)) = &self.edit {
            if *turn == seen.len() {
                std::fs::write(path, "# changed in synthesis\n").unwrap();
            }
        }
        let mut queue = self.responses.lock().unwrap();
        if queue.is_empty() {
            return Err(AgentError::InvalidResponse {
                backend: "scripted-mock".to_string(),
                detail: "no scripted responses remaining".to_string(),
            });
        }
        Ok(queue.remove(0))
    }
}

fn make_response(
    session_id: Option<&str>,
    summary: &str,
    raw_output: &str,
    artifact_bytes: Option<Vec<u8>>,
) -> SynthesisResponse {
    SynthesisResponse {
        backend_kind: BackendKind::Custom("scripted-mock".to_string()),
        session_id: session_id.map(str::to_string),
        proposed_summary: summary.to_string(),
        raw_output: raw_output.to_string(),
        artifact_bytes,
        artifact_path: None,
        metadata: BTreeMap::new(),
    }
}

enum MockGateMode {
    AcceptOnlySha(String),
    AlwaysReject,
    /// Like `AlwaysReject`, with counterexample `cex-call<N>` for the N-th check.
    NumberedReject,
    NonRecoverableHold,
    SpecDrift(&'static str),
    OptimizedDenial(bool),
    FirstDenial {
        hold: bool,
        drift: Option<&'static str>,
    },
}

struct MockRewriteDriver {
    mode: MockGateMode,
    check_calls: std::sync::Arc<AtomicUsize>,
}

impl MockRewriteDriver {
    fn new(mode: MockGateMode) -> Self {
        Self {
            mode,
            check_calls: Default::default(),
        }
    }
}

impl MukozDriver for MockRewriteDriver {
    fn name(&self) -> &str {
        "mock-rewrite-driver"
    }

    fn platform_probe(&self, _store: &Path) -> Result<String, GateError> {
        Ok("{\"host\":\"mock\"}".to_string())
    }

    fn platform_qualify(&self, isa: &str, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"isa\":\"{isa}\",\"passed\":true}}"))
    }

    fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
        let call = self.check_calls.fetch_add(1, Ordering::Relaxed);
        let art = req
            .artifact
            .as_ref()
            .or_else(|| req.modules.first().map(|pair| &pair.1))
            .expect("candidate path set");
        let bytes = std::fs::read(art).unwrap();
        let sha = sha256_hex(&bytes);
        let target = pal::target_info().mukoz_routine_target;
        let drift = |field| {
            (!req.fail_fast && matches!(self.mode, MockGateMode::SpecDrift(f) if f == field))
                || (call > 0
                    && matches!(self.mode, MockGateMode::FirstDenial { drift: Some(f), .. } if f == field))
        };
        let contract_d = sha256_hex(if drift("contract") {
            b"changed"
        } else {
            b"mock-contract"
        });
        let binding_d = sha256_hex(if drift("binding") {
            b"changed"
        } else {
            b"mock-binding"
        });
        let suite_d = sha256_hex(&std::fs::read(&req.suite).unwrap());

        let (exit_code, admission, reasons, findings, failed) = match &self.mode {
            MockGateMode::AcceptOnlySha(good_sha) if &sha == good_sha => {
                (0, "ACCEPT_WITHIN_SCOPE", "[]", "[]", 0)
            }
            MockGateMode::AcceptOnlySha(_) | MockGateMode::AlwaysReject | MockGateMode::NumberedReject => (
                11,
                "REJECT",
                "[\"ensures mismatch\"]",
                "[{\"counterexample_id\":\"cex-1\",\"property\":\"ensures.copied\",\"case_id\":\"case-0\",\"reason\":\"returned 99 instead of len\"}]",
                1,
            ),
            MockGateMode::NonRecoverableHold => {
                (10, "HOLD", "[\"ENGINE_NOT_QUALIFIED\"]", "[]", 0)
            }
            MockGateMode::OptimizedDenial(hold) if !req.fail_fast => {
                if *hold { (10, "HOLD", "[]", "[]", 0) } else { (11, "REJECT", "[]", "[]", 1) }
            }
            MockGateMode::SpecDrift(_) | MockGateMode::OptimizedDenial(_) => (0, "ACCEPT_WITHIN_SCOPE", "[]", "[]", 0),
            MockGateMode::FirstDenial { hold, .. } if call == 0 => if *hold { (10, "HOLD", "[]", "[]", 0) } else { (11, "REJECT", "[]", "[]", 1) },
            MockGateMode::FirstDenial { .. } => (0, "ACCEPT_WITHIN_SCOPE", "[]", "[]", 0),
        };
        let (artifact_path, artifact_sha, modules) = if let Some((name, _)) = req.modules.first() {
            (
                String::new(),
                sha256_hex(b"composite"),
                format!(r#", "modules":[{{"name":"{name}","base":"0x8000200000","bytes":{},"digest":"{sha}"}}]"#, bytes.len()),
            )
        } else {
            (art.display().to_string(), sha, r#", "modules":[]"#.to_string())
        };

        let data_json = format!(
            "{{\
              \"run_id\":\"run-mock-rw\",\
              \"assessment\":{{\
                \"admission\":\"{admission}\",\
                \"release_authorized\":false,\
                \"reasons\":{reasons},\
                \"limitations\":[] ,\
                \"scope\":{{\
                  \"contract\":\"slot.rewrite_mock\",\
                  \"binding\":\"slot.rewrite_mock@host\",\
                  \"contract_digest\":\"{contract_d}\",\
                  \"binding_digest\":\"{binding_d}\",\
                  \"suite_digest\":\"{suite_d}\",\
                  \"evaluator\":\"emulated\",\
                  \"target\":\"{target}\",\
                  \"artifact\":{{\"path\":\"{artifact_path}\",\"digest\":\"{artifact_sha}\",\"bytes\":{}}}{modules},\
                  \"input_summary\":{{\"input.src\":{{\"type\":\"bytes\",\"len_max\":64}}}},\
                  \"cases_planned\":64,\
                  \"cases_completed\":64,\
                  \"cases_failed\":{failed},\
                  \"cases_skipped\":0\
                }}\
              }},\
              \"claims\":[],\
              \"findings\":{findings}\
            }}",
            bytes.len()
        );
        let data_json = match self.mode {
            MockGateMode::NumberedReject => data_json.replace("cex-1", &format!("cex-call{call}")),
            _ => data_json,
        };
        if call == 0 && matches!(self.mode, MockGateMode::FirstDenial { drift: None, .. }) {
            kervex::regression::append_suite_regression_raw(&req.suite, "src", "aabb").unwrap();
        }
        Ok(DriverCheckOutput {
            exit_code: Some(exit_code),
            raw_stdout: data_json.clone(),
            data_json,
        })
    }

    fn show(&self, id: &str, _disasm: bool, _store: &Path) -> Result<String, GateError> {
        Ok(format!(
            "{{\"id\":\"{id}\",\"property\":\"ensures.copied\",\"disasm\":\"mov x0, #99; ret\"}}"
        ))
    }

    fn shrink(
        &self,
        counterexample_id: &str,
        _budget: Option<usize>,
        _store: &Path,
    ) -> Result<String, GateError> {
        Ok(format!(
            "{{\"id\":\"{counterexample_id}\",\"minimal_input\":\"61\"}}"
        ))
    }

    fn replay(
        &self,
        counterexample_id: &str,
        _artifact: Option<&Path>,
        _store: &Path,
    ) -> Result<String, GateError> {
        Ok(format!(
            "{{\"id\":\"{counterexample_id}\",\"passed\":true}}"
        ))
    }

    fn sfi_check(&self, _artifact: &Path, _profile: Option<&str>) -> Result<String, GateError> {
        Ok("{\"allowed\":true}".to_string())
    }

    fn optimize(
        &self,
        _: &Path,
        _: &Path,
        out: &Path,
        _: Option<usize>,
        _: &Path,
    ) -> Result<String, GateError> {
        assert!(matches!(self.mode, MockGateMode::OptimizedDenial(_)));
        std::fs::write(out, b"optimized").unwrap();
        Ok(r#"{"admission":"ACCEPT_WITHIN_SCOPE"}"#.into())
    }
}

// ---------------------------------------------------------------------------
// 1. Offline Deterministic Tests
// ---------------------------------------------------------------------------

#[test]
fn rewrite_spec_graph_is_guarded_in_both_entry_points() {
    for module in [false, true] {
        for (edit, delete, fail) in [
            ("contract.toml", false, false),
            ("binding.toml", true, false),
            ("link.toml", false, true),
            ("monitor.toml", false, false),
            ("nested-link.toml", true, true),
            ("nested-contract.toml", false, false),
            ("policy.toml", false, true),
            ("base.bin", false, false),
        ] {
            let tmp = TempDirGuard::new("reference-graph");
            for (file, text) in [
                ("suite.toml", "\"contr\\u0061ct\" = 'contract.toml'\n'binding' = 'binding.toml'\n['artifact']\n'base' = 'base.bin'\n"),
                ("binding.toml", "'link' = 'link.toml'\n"),
                ("link.toml", "schema = 'mukoz.link/1'\n[\"monitors\"]\n'worker.run' = 'monitor.toml'\n"),
                ("monitor.toml", "contract = 'contract.toml'\nbinding = 'monitor-binding.toml'\n"),
                ("monitor-binding.toml", "\"link\" = 'nested-link.toml'\n"),
                ("nested-link.toml", "schema = 'mukoz.link/1'\nmonitors.'worker.run' = 'nested-suite.toml'\n"),
                ("nested-suite.toml", "'contract' = 'nested-contract.toml'\nbinding = 'leaf-binding.toml'\n"),
                ("contract.toml", "# contract\n"), ("nested-contract.toml", "# nested contract\n"),
                ("leaf-binding.toml", "# binding\n"), ("policy.toml", "# policy\n"), ("base.bin", "base fixture"),
            ] { std::fs::write(tmp.path().join(file), text).unwrap(); }
            let mut cfg =
                test_rewrite_config(tmp.path(), module).policy_path(tmp.path().join("policy.toml"));
            cfg.max_iterations = 1;
            let path = tmp.path().join(edit);
            let mut agent = ScriptedAgent::new(if fail {
                vec![]
            } else {
                vec![fixture_response()]
            });
            agent.action = Some(Box::new(move |_, _| {
                if delete {
                    std::fs::remove_file(&path).unwrap();
                } else {
                    std::fs::write(&path, b"# changed\n").unwrap();
                }
            }));
            let driver = MockRewriteDriver::new(MockGateMode::AcceptOnlySha(sha256_hex(
                &native_copy_code(),
            )));
            let checks = driver.check_calls.clone();
            let gate = VerificationGate::from_driver(driver);
            let core = test_rewrite_core(tmp.path());
            let err = run_test_rewrite(module, &core, &agent, &gate, &cfg).unwrap_err();
            assert!(
                err.to_string().contains("changed during synthesis")
                    && err.to_string().contains(edit),
                "module={module}, edit={edit}: {err}"
            );
            assert_eq!(agent.requests().len(), 1);
            assert_eq!(checks.load(Ordering::Relaxed), 0);
            assert_eq!(
                core.slot_status("slot.test").unwrap().active_generation,
                GenerationId::BASELINE
            );
        }
    }
}

fn fixture_response() -> SynthesisResponse {
    make_response(None, "candidate", "", Some(native_copy_code()))
}

fn test_rewrite_config(dir: &Path, module: bool) -> RewriteConfig {
    let cfg = RewriteConfig::new(
        "slot.test",
        dir.join("suite.toml"),
        dir,
        dir.join("work"),
        "test",
    );
    if module {
        cfg.module_name("worker")
    } else {
        cfg
    }
}

fn test_rewrite_core(dir: &Path) -> TrustedCore {
    let core = TrustedCore::new(dir.join("state")).unwrap();
    core.register_slot("slot.test").unwrap();
    core
}

fn run_test_rewrite(
    module: bool,
    core: &TrustedCore,
    agent: &ScriptedAgent,
    gate: &VerificationGate,
    cfg: &RewriteConfig,
) -> Result<Vec<u8>, RewriteError> {
    if module {
        SelfRewritingLoop::run_module(agent, gate, cfg).map(|out| out.artifact_bytes)
    } else {
        SelfRewritingLoop::run(core, agent, gate, cfg).map(
            |RewriteOutcome::Promoted { promotion, .. }| {
                promotion.generation.raw_bytes().unwrap().to_vec()
            },
        )
    }
}

#[test]
fn rewrite_refuses_unclassified_spec_layout_before_synthesis() {
    for module in [false, true] {
        for (binding, link) in [
            (
                "link = 'link.toml'\n",
                "schema = 'mukoz.link/1'\nmonitors = { 'worker.run' = 'unknown-suite.toml' }\n",
            ),
            ("link.file = 'link.toml'\n", ""),
        ] {
            let tmp = TempDirGuard::new("unclassified-spec");
            let cfg = test_rewrite_config(tmp.path(), module);
            std::fs::write(&cfg.suite_path, "binding = 'binding.toml'\n").unwrap();
            std::fs::write(tmp.path().join("binding.toml"), binding).unwrap();
            std::fs::write(tmp.path().join("link.toml"), link).unwrap();
            let core = test_rewrite_core(tmp.path());
            let agent = ScriptedAgent::new(vec![fixture_response()]);
            let driver = MockRewriteDriver::new(MockGateMode::AlwaysReject);
            let checks = driver.check_calls.clone();
            let gate = VerificationGate::from_driver(driver);
            assert!(matches!(
                run_test_rewrite(module, &core, &agent, &gate, &cfg),
                Err(RewriteError::InvalidConfig(_))
            ));
            assert!(agent.requests().is_empty());
            assert_eq!(checks.load(Ordering::Relaxed), 0);
            assert_eq!(
                core.slot_status("slot.test").unwrap().active_generation,
                GenerationId::BASELINE
            );
        }
    }
}

fn watchdog_child(test: &str) -> bool {
    use kervex::pal::proc::{proc_run, ProcSpec};
    const CHILD: &str = "KERVEX_REWRITE_FIFO_CHILD";
    if std::env::var(CHILD).as_deref() != Ok(test) {
        let exe = std::env::current_exe().unwrap();
        let output = proc_run(
            &ProcSpec::new(exe)
                .args(["--exact", test])
                .env_allowlist(["PATH", "TMPDIR"])
                .env(CHILD, test)
                .timeout_ms(5_000),
        )
        .unwrap();
        assert!(!output.timed_out, "{test}: opening an agent FIFO blocked");
        assert_eq!(
            output.exit_code,
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return false;
    }
    true
}

fn make_fifo(path: &Path) {
    assert!(std::process::Command::new("/usr/bin/mkfifo")
        .arg(path)
        .status_guarded()
        .unwrap()
        .success());
}

#[test]
fn rewrite_rejects_agent_fifo_without_blocking_in_both_modes() {
    if !watchdog_child("rewrite_rejects_agent_fifo_without_blocking_in_both_modes") {
        return;
    }
    for module in [false, true] {
        let tmp = TempDirGuard::new("artifact-fifo");
        let cfg = test_rewrite_config(tmp.path(), module);
        std::fs::write(&cfg.suite_path, "# suite\n").unwrap();
        std::fs::create_dir(&cfg.work_dir).unwrap();
        make_fifo(&cfg.work_dir.join("candidate.bin"));
        let mut response = make_response(None, "file", "", None);
        response.artifact_path = Some("candidate.bin".into());
        let agent = ScriptedAgent::new(vec![response]);
        let driver = MockRewriteDriver::new(MockGateMode::AlwaysReject);
        let checks = driver.check_calls.clone();
        let gate = VerificationGate::from_driver(driver);
        let core = test_rewrite_core(tmp.path());
        assert!(matches!(
            run_test_rewrite(module, &core, &agent, &gate, &cfg),
            Err(RewriteError::InvalidRawArtifact(_))
        ));
        assert_eq!(checks.load(Ordering::Relaxed), 0);
        assert_eq!(
            core.slot_status("slot.test").unwrap().active_generation,
            GenerationId::BASELINE
        );
    }
}

#[test]
fn rewrite_rejects_protected_file_replaced_with_fifo_without_blocking() {
    if !watchdog_child("rewrite_rejects_protected_file_replaced_with_fifo_without_blocking") {
        return;
    }
    for module in [false, true] {
        for fail in [false, true] {
            for name in ["contract.toml", "link.toml"] {
                let tmp = TempDirGuard::new("spec-fifo");
                let cfg = test_rewrite_config(tmp.path(), module);
                write_linked_rewrite_fixture(tmp.path(), "", true);
                let protected = tmp.path().join(name);
                let mut agent = ScriptedAgent::new(if fail {
                    vec![]
                } else {
                    vec![fixture_response()]
                });
                agent.action = Some(Box::new(move |_, _| {
                    std::fs::remove_file(&protected).unwrap();
                    make_fifo(&protected);
                }));
                let core = test_rewrite_core(tmp.path());
                let driver = MockRewriteDriver::new(MockGateMode::AlwaysReject);
                let checks = driver.check_calls.clone();
                let gate = VerificationGate::from_driver(driver);
                let err = run_test_rewrite(module, &core, &agent, &gate, &cfg).unwrap_err();
                assert!(
                    err.to_string().contains("changed during synthesis")
                        && err.to_string().contains(name),
                    "{err}"
                );
                assert_eq!(agent.requests().len(), 1);
                assert_eq!(checks.load(Ordering::Relaxed), 0);
                assert_eq!(
                    core.slot_status("slot.test").unwrap().active_generation,
                    GenerationId::BASELINE
                );
            }
        }
    }
}

#[test]
fn rewrite_refuses_preexisting_nonregular_spec_without_blocking() {
    if !watchdog_child("rewrite_refuses_preexisting_nonregular_spec_without_blocking") {
        return;
    }
    for module in [false, true] {
        for name in ["suite.toml", "binding.toml", "link.toml", "base.bin"] {
            let tmp = TempDirGuard::new("preexisting-spec-fifo");
            let cfg = test_rewrite_config(tmp.path(), module);
            write_linked_rewrite_fixture(tmp.path(), "", true);
            std::fs::write(&cfg.suite_path, "binding = 'binding.toml'\n[artifact]\nbase = 'base.bin'\nslot = { offset = 0, len = 1 }\n").unwrap();
            if name != "base.bin" {
                std::fs::write(tmp.path().join("base.bin"), [0]).unwrap();
                std::fs::remove_file(tmp.path().join(name)).unwrap();
            }
            make_fifo(&tmp.path().join(name));
            let core = test_rewrite_core(tmp.path());
            let agent = ScriptedAgent::new(vec![fixture_response()]);
            let driver = MockRewriteDriver::new(MockGateMode::AlwaysReject);
            let checks = driver.check_calls.clone();
            let gate = VerificationGate::from_driver(driver);
            let err = run_test_rewrite(module, &core, &agent, &gate, &cfg).unwrap_err();
            assert!(
                err.to_string().contains(name) && err.to_string().contains("regular file"),
                "{err}"
            );
            assert!(agent.requests().is_empty());
            assert_eq!(checks.load(Ordering::Relaxed), 0);
        }
    }
}

fn write_linked_rewrite_fixture(dir: &Path, manifest_body: &str, worker_exists: bool) {
    for (name, text) in [
        (
            "suite.toml",
            "contract = 'contract.toml'\nbinding = 'binding.toml'\n",
        ),
        ("contract.toml", "# contract\n"),
        (
            "binding.toml",
            "link = 'link.toml'\n[entry]\nkind = 'symbol'\nsymbol = 'main.run'\n",
        ),
    ] {
        std::fs::write(dir.join(name), text).unwrap();
    }
    std::fs::write(
        dir.join("link.toml"),
        format!("schema = 'mukoz.link/1'\n{manifest_body}"),
    )
    .unwrap();
    std::fs::write(dir.join("main.bin"), b"main fixture").unwrap();
    if worker_exists {
        std::fs::write(dir.join("worker.bin"), b"worker fixture").unwrap();
    }
}

const TWO_EXPORT_TABLES: &str = "[[modules]]\nname = 'main'\npath = 'main.bin'\n[modules.exports]\nrun = 0\n[[modules]]\nname = 'worker'\npath = 'worker.bin'\n[modules.exports]\nrun = 0\n";

#[test]
fn rewrite_scopes_duplicate_keys_to_the_link_module_element() {
    for (body, duplicate) in [
        (TWO_EXPORT_TABLES.to_owned(), false),
        (format!("{TWO_EXPORT_TABLES}run = 0\n"), true),
        (
            TWO_EXPORT_TABLES.replace(
                "path = 'worker.bin'",
                "path = 'worker.bin'\npath = 'worker.bin'",
            ),
            true,
        ),
    ] {
        let tmp = TempDirGuard::new("module-toml-scope");
        write_linked_rewrite_fixture(tmp.path(), &body, true);
        let cfg = test_rewrite_config(tmp.path(), true).max_iterations(1);
        let core = test_rewrite_core(tmp.path());
        let agent = ScriptedAgent::new(vec![fixture_response()]);
        let driver =
            MockRewriteDriver::new(MockGateMode::AcceptOnlySha(sha256_hex(&native_copy_code())));
        let checks = driver.check_calls.clone();
        let gate = VerificationGate::from_driver(driver);
        let outcome = run_test_rewrite(true, &core, &agent, &gate, &cfg);
        if duplicate {
            assert!(
                matches!(outcome, Err(RewriteError::InvalidConfig(message)) if message.contains("duplicate key"))
            );
            assert_eq!(agent.requests().len(), 0);
            assert_eq!(checks.load(Ordering::Relaxed), 0);
        } else {
            assert_eq!(outcome.unwrap(), native_copy_code());
            assert_eq!(agent.requests().len(), 1);
            assert_eq!(checks.load(Ordering::Relaxed), 2);
        }
    }
}

#[test]
fn rewrite_decodes_context_hints_strictly_without_following_references() {
    for module in [false, true] {
        for invalid in [None, Some("contract"), Some("binding")] {
            let tmp = TempDirGuard::new("rewrite-context-hints");
            let contract_hint = tmp.path().join("contract-hint.toml");
            let binding_hint = tmp.path().join("binding-hint.toml");
            let text = "link = 'hint-only-missing.toml'\n# café\n";
            for (kind, path) in [("contract", &contract_hint), ("binding", &binding_hint)] {
                let bytes = if invalid == Some(kind) {
                    &[0xff]
                } else {
                    text.as_bytes()
                };
                std::fs::write(path, bytes).unwrap();
            }
            let cfg = test_rewrite_config(tmp.path(), module)
                .contract_path(&contract_hint)
                .binding_path(&binding_hint)
                .max_iterations(1);
            std::fs::write(&cfg.suite_path, "# suite\n").unwrap();
            let core = test_rewrite_core(tmp.path());
            let agent = ScriptedAgent::new(vec![fixture_response()]);
            let driver = MockRewriteDriver::new(MockGateMode::AcceptOnlySha(sha256_hex(
                &native_copy_code(),
            )));
            let checks = driver.check_calls.clone();
            let gate = VerificationGate::from_driver(driver);
            let result = run_test_rewrite(module, &core, &agent, &gate, &cfg);
            if let Some(kind) = invalid {
                assert!(
                    matches!(&result, Err(RewriteError::Io(message)) if message.contains(&format!("{kind}-hint.toml")) && message.contains("UTF-8")),
                    "module={module}, hint={kind}: {result:?}"
                );
                assert!(agent.requests().is_empty());
                assert_eq!(checks.load(Ordering::Relaxed), 0);
                assert_eq!(
                    core.slot_status("slot.test").unwrap().active_generation,
                    GenerationId::BASELINE
                );
            } else {
                assert_eq!(result.unwrap(), native_copy_code());
                let requests = agent.requests();
                assert_eq!(requests.len(), 1);
                assert_eq!(requests[0].contract_context.as_deref(), Some(text));
                assert_eq!(requests[0].binding_context.as_deref(), Some(text));
                assert_eq!(checks.load(Ordering::Relaxed), 2);
            }
        }
    }
}

#[test]
fn rewrite_ignores_changes_to_existing_overridden_artifact() {
    assert_unused_default_can_change(false);
}

#[test]
fn module_rewrite_ignores_changes_to_existing_overridden_module() {
    assert_unused_default_can_change(true);
}

fn assert_unused_default_can_change(module: bool) {
    let tmp = TempDirGuard::new("existing-overridden-default");
    let cfg = test_rewrite_config(tmp.path(), module).max_iterations(1);
    let default = if module {
        write_linked_rewrite_fixture(tmp.path(), TWO_EXPORT_TABLES, true);
        tmp.path().join("worker.bin")
    } else {
        let path = tmp.path().join("default.bin");
        std::fs::write(&cfg.suite_path, "[artifact]\npath = 'default.bin'\n").unwrap();
        std::fs::write(&path, b"unused default").unwrap();
        path
    };
    assert!(default.is_file());
    let mut agent = ScriptedAgent::new(vec![fixture_response()]);
    let path = default.clone();
    agent.action = Some(Box::new(move |_, _| {
        std::fs::write(&path, b"changed unused default").unwrap()
    }));
    let core = test_rewrite_core(tmp.path());
    let driver =
        MockRewriteDriver::new(MockGateMode::AcceptOnlySha(sha256_hex(&native_copy_code())));
    let checks = driver.check_calls.clone();
    let gate = VerificationGate::from_driver(driver);
    let result = run_test_rewrite(module, &core, &agent, &gate, &cfg);
    assert_eq!(
        result.unwrap_or_else(|err| panic!("module={module}: {err}")),
        native_copy_code()
    );
    assert_eq!(std::fs::read(default).unwrap(), b"changed unused default");
    assert_eq!(agent.requests().len(), 1);
    assert_eq!(checks.load(Ordering::Relaxed), 2);
}

#[test]
fn rewrite_uses_generated_candidate_without_a_default_artifact() {
    for relative in [false, true] {
        let tmp = TempDirGuard::new("missing-default");
        let cfg = test_rewrite_config(tmp.path(), false).max_iterations(1);
        std::fs::write(&cfg.suite_path, "[artifact]\npath = 'missing.bin'\n").unwrap();
        let mut response = fixture_response();
        if relative {
            response.artifact_bytes = None;
            response.artifact_path = Some("generated.bin".into());
        }
        let mut agent = ScriptedAgent::new(vec![response]);
        if relative {
            agent.action = Some(Box::new(|_, req| {
                std::fs::write(
                    req.working_dir.as_ref().unwrap().join("generated.bin"),
                    native_copy_code(),
                )
                .unwrap()
            }));
        }
        let core = test_rewrite_core(tmp.path());
        let driver =
            MockRewriteDriver::new(MockGateMode::AcceptOnlySha(sha256_hex(&native_copy_code())));
        let checks = driver.check_calls.clone();
        let gate = VerificationGate::from_driver(driver);
        assert_eq!(
            run_test_rewrite(false, &core, &agent, &gate, &cfg).unwrap(),
            native_copy_code()
        );
        assert_eq!(agent.requests().len(), 1);
        assert_eq!(checks.load(Ordering::Relaxed), 2);
        assert!(!tmp.path().join("missing.bin").exists());
    }
}

#[test]
fn module_rewrite_requires_unreplaced_siblings_but_not_target_default() {
    for missing_sibling in [false, true] {
        let tmp = TempDirGuard::new("missing-module-default");
        let body = TWO_EXPORT_TABLES.replace("[modules.exports]\nrun = 0", "exports = { run = 0 }");
        write_linked_rewrite_fixture(tmp.path(), &body, false);
        if missing_sibling {
            std::fs::remove_file(tmp.path().join("main.bin")).unwrap();
        }
        let cfg = test_rewrite_config(tmp.path(), true).max_iterations(1);
        let core = test_rewrite_core(tmp.path());
        let agent = ScriptedAgent::new(vec![fixture_response()]);
        let driver =
            MockRewriteDriver::new(MockGateMode::AcceptOnlySha(sha256_hex(&native_copy_code())));
        let checks = driver.check_calls.clone();
        let gate = VerificationGate::from_driver(driver);
        let outcome = run_test_rewrite(true, &core, &agent, &gate, &cfg);
        if missing_sibling {
            assert!(
                matches!(outcome, Err(RewriteError::Io(message)) if message.contains("main.bin"))
            );
            assert!(agent.requests().is_empty());
            assert_eq!(checks.load(Ordering::Relaxed), 0);
        } else {
            assert_eq!(outcome.unwrap(), native_copy_code());
            assert_eq!(agent.requests().len(), 1);
            assert_eq!(checks.load(Ordering::Relaxed), 2);
        }
        assert!(!tmp.path().join("worker.bin").exists());
    }
}

#[test]
fn rewrite_overrides_do_not_exempt_monitor_artifacts_or_static_bases() {
    for module in [false, true] {
        let tmp = TempDirGuard::new("consumed-default");
        let body = "[monitors]\n'worker.run' = 'monitor.toml'\n";
        write_linked_rewrite_fixture(tmp.path(), body, false);
        std::fs::write(
            tmp.path().join("monitor.toml"),
            "[artifact]\npath = 'monitor.bin'\n",
        )
        .unwrap();
        let cfg = test_rewrite_config(tmp.path(), module).max_iterations(1);
        let core = test_rewrite_core(tmp.path());
        let agent = ScriptedAgent::new(vec![fixture_response()]);
        let driver = MockRewriteDriver::new(MockGateMode::AlwaysReject);
        let checks = driver.check_calls.clone();
        let gate = VerificationGate::from_driver(driver);
        let err = run_test_rewrite(module, &core, &agent, &gate, &cfg).unwrap_err();
        assert!(matches!(err, RewriteError::Io(message) if message.contains("monitor.bin")));
        assert!(agent.requests().is_empty());

        std::fs::write(tmp.path().join("monitor.bin"), b"monitor fixture").unwrap();
        let mut suite = std::fs::read_to_string(&cfg.suite_path).unwrap();
        suite.push_str("[artifact]\nbase = 'base.bin'\n");
        std::fs::write(&cfg.suite_path, suite).unwrap();
        let err = run_test_rewrite(module, &core, &agent, &gate, &cfg).unwrap_err();
        assert!(matches!(err, RewriteError::Io(message) if message.contains("base.bin")));
        assert!(agent.requests().is_empty());
        assert_eq!(checks.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn module_rewrite_refuses_a_second_turn_spec_mutation() {
    let tmp = TempDirGuard::new("module-second-turn");
    write_linked_rewrite_fixture(tmp.path(), "", true);
    let cfg = test_rewrite_config(tmp.path(), true);
    let core = test_rewrite_core(tmp.path());
    let mut agent = ScriptedAgent::new(vec![fixture_response(), fixture_response()]);
    agent.edit = Some((2, tmp.path().join("contract.toml")));
    let driver = MockRewriteDriver::new(MockGateMode::FirstDenial {
        hold: false,
        drift: None,
    });
    let checks = driver.check_calls.clone();
    let gate = VerificationGate::from_driver(driver);
    let err = run_test_rewrite(true, &core, &agent, &gate, &cfg).unwrap_err();
    assert!(
        err.to_string()
            .contains("contract.toml changed during synthesis"),
        "{err}"
    );
    assert_eq!(agent.requests().len(), 2);
    assert_eq!(checks.load(Ordering::Relaxed), 1);
    assert_eq!(
        core.slot_status("slot.test").unwrap().active_generation,
        GenerationId::BASELINE
    );
}

#[test]
fn rewrite_pins_first_denial_but_allows_regression_growth_in_both_modes() {
    for module in [false, true] {
        for hold in [false, true] {
            for drift in [Some("contract"), Some("binding"), None] {
                let tmp = TempDirGuard::new("first-denial");
                let cfg = test_rewrite_config(tmp.path(), module);
                std::fs::write(&cfg.suite_path, "# suite\n").unwrap();
                let core = test_rewrite_core(tmp.path());
                let agent = ScriptedAgent::new(vec![fixture_response(), fixture_response()]);
                let driver = MockRewriteDriver::new(MockGateMode::FirstDenial { hold, drift });
                let checks = driver.check_calls.clone();
                let gate = VerificationGate::from_driver(driver);
                let result = run_test_rewrite(module, &core, &agent, &gate, &cfg);
                assert_eq!(agent.requests().len(), 2);
                if let Some(field) = drift {
                    // Raised on iteration 2, so it carries iteration 1's denial.
                    let err = result.unwrap_err();
                    assert_eq!(err.history().len(), 1, "{err:?}");
                    assert!(
                        matches!(err.into_inner(), RewriteError::Gate(GateError::DigestMismatch { field: actual, .. }) if field == actual)
                    );
                    assert_eq!(checks.load(Ordering::Relaxed), 2);
                    assert_eq!(
                        core.slot_status("slot.test").unwrap().active_generation,
                        GenerationId::BASELINE
                    );
                } else {
                    assert_eq!(result.unwrap(), native_copy_code());
                    assert_eq!(checks.load(Ordering::Relaxed), 3);
                    assert!(agent.requests()[1]
                        .suite_context
                        .as_deref()
                        .unwrap()
                        .contains("aabb"));
                }
            }
        }
    }
}

#[test]
fn rewrite_uses_pinned_root_for_agent_artifact_paths_in_both_modes() {
    for module in [false, true] {
        for case in ["relative", "absolute", "parent", "symlink", "replaced-root"] {
            let tmp = TempDirGuard::new("artifact-entry-point");
            let cfg = test_rewrite_config(tmp.path(), module).max_iterations(1);
            std::fs::write(&cfg.suite_path, "# suite\n").unwrap();
            let outside = tmp.path().join("outside.bin");
            std::fs::write(&outside, native_copy_code()).unwrap();
            let mut response = make_response(None, "file", "", None);
            response.artifact_path = Some(match case {
                "absolute" => outside.clone(),
                "parent" => "../outside.bin".into(),
                _ => "candidate.bin".into(),
            });
            let mut agent = ScriptedAgent::new(vec![response]);
            agent.action = Some(Box::new(move |_, request| {
                let work = request.working_dir.as_deref().unwrap();
                let path = work.join("candidate.bin");
                match case {
                    "symlink" => std::os::unix::fs::symlink(&outside, &path).unwrap(),
                    "relative" => std::fs::write(path, native_copy_code()).unwrap(),
                    "replaced-root" => {
                        std::fs::write(&path, native_copy_code()).unwrap();
                        std::fs::rename(work, work.with_extension("original")).unwrap();
                        std::fs::create_dir(work).unwrap();
                        std::fs::write(path, native_buggy_code()).unwrap();
                    }
                    _ => {}
                }
            }));
            let driver = MockRewriteDriver::new(MockGateMode::AcceptOnlySha(sha256_hex(
                &native_copy_code(),
            )));
            let checks = driver.check_calls.clone();
            let gate = VerificationGate::from_driver(driver);
            let core = test_rewrite_core(tmp.path());
            let result = run_test_rewrite(module, &core, &agent, &gate, &cfg);
            if matches!(case, "relative" | "replaced-root") {
                assert_eq!(
                    result.unwrap(),
                    native_copy_code(),
                    "module={module}, case={case}"
                );
                assert_eq!(checks.load(Ordering::Relaxed), 2);
            } else {
                assert!(
                    matches!(result, Err(RewriteError::InvalidRawArtifact(_))),
                    "module={module}, case={case}: {result:?}"
                );
                assert_eq!(checks.load(Ordering::Relaxed), 0);
                assert_eq!(
                    core.slot_status("slot.test").unwrap().active_generation,
                    GenerationId::BASELINE
                );
            }
        }
    }
}

/// Kervex writes each candidate into the agent's working directory: a link an agent
/// turn planted at that name is replaced, never followed, so the bytes cannot be
/// redirected to another path before (or instead of) verification.
#[test]
fn candidate_writes_replace_links_the_agent_planted_in_both_modes() {
    for module in [false, true] {
        let tmp = TempDirGuard::new("planted-candidate-link");
        let victim = tmp.path().join("victim");
        std::fs::write(&victim, "untouched").unwrap();
        let cfg = test_rewrite_config(tmp.path(), module).max_iterations(1);
        std::fs::write(&cfg.suite_path, "# suite\n").unwrap();
        let mut agent = ScriptedAgent::new(vec![fixture_response()]);
        let planted = victim.clone();
        agent.action = Some(Box::new(move |_, request| {
            let work = request.working_dir.as_deref().unwrap();
            std::os::unix::fs::symlink(&planted, work.join("iter_1.bin")).unwrap();
        }));
        let gate = VerificationGate::from_driver(MockRewriteDriver::new(
            MockGateMode::AcceptOnlySha(sha256_hex(&native_copy_code())),
        ));
        let core = test_rewrite_core(tmp.path());
        let result = run_test_rewrite(module, &core, &agent, &gate, &cfg);
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched", "module={module}");
        assert_eq!(result.unwrap(), native_copy_code(), "module={module}");
        let written = std::fs::symlink_metadata(cfg.work_dir.join("iter_1.bin")).unwrap();
        assert!(written.file_type().is_file(), "module={module}");
    }
}

#[test]
fn rewrite_rejects_agent_spec_mutation() {
    for (field, turn) in [("suite", 1), ("contract", 2), ("binding", 1)] {
        let tmp = TempDirGuard::new("spec-edit");
        let suite = tmp.path().join("suite.toml");
        std::fs::write(
            &suite,
            "contract = 'contract.toml'\nbinding = 'binding.toml'\n",
        )
        .unwrap();
        for file in ["contract.toml", "binding.toml"] {
            std::fs::write(tmp.path().join(file), "# fixture\n").unwrap();
        }
        let core = TrustedCore::new(tmp.path().join("state")).unwrap();
        core.register_slot("slot.test").unwrap();
        let config = RewriteConfig::new(
            "slot.test",
            suite,
            tmp.path(),
            tmp.path().join("work"),
            "test",
        );
        let candidate = native_copy_code();
        let gate = VerificationGate::from_driver(MockRewriteDriver::new(
            MockGateMode::AcceptOnlySha(sha256_hex(&candidate)),
        ));
        let mut agent = ScriptedAgent::new(if turn == 1 {
            vec![make_response(None, "candidate", "", Some(candidate))]
        } else {
            vec![
                make_response(None, "first", "", Some(native_buggy_code())),
                make_response(None, "candidate", "", Some(candidate)),
            ]
        });
        agent.edit = Some((turn, tmp.path().join(format!("{field}.toml"))));
        let err = SelfRewritingLoop::run(&core, &agent, &gate, &config)
            .expect_err("agent spec mutation must block promotion");
        assert!(
            err.to_string().contains("changed during synthesis"),
            "{err}"
        );
        assert_eq!(
            core.slot_status("slot.test").unwrap().active_generation,
            GenerationId::BASELINE
        );
    }
}

#[test]
fn rewrite_pins_first_report_contract_and_binding() {
    for field in ["contract", "binding"] {
        let tmp = TempDirGuard::new("spec-drift");
        let suite = tmp.path().join("suite.toml");
        std::fs::write(&suite, "# suite\n").unwrap();
        let core = TrustedCore::new(tmp.path().join("state")).unwrap();
        core.register_slot("slot.test").unwrap();
        let config = RewriteConfig::new(
            "slot.test",
            suite,
            tmp.path(),
            tmp.path().join("work"),
            "test",
        );
        let gate =
            VerificationGate::from_driver(MockRewriteDriver::new(MockGateMode::SpecDrift(field)));
        let agent = ScriptedAgent::new(vec![make_response(
            None,
            "candidate",
            "",
            Some(native_copy_code()),
        )]);
        assert!(
            matches!(SelfRewritingLoop::run(&core, &agent, &gate, &config), Err(RewriteError::Core(CoreError::Gate(GateError::DigestMismatch { field: actual, .. }))) if actual == field)
        );
        assert_eq!(
            core.slot_status("slot.test").unwrap().active_generation,
            GenerationId::BASELINE
        );
    }
}

#[test]
fn optimized_denial_history_matches_selected_candidate() {
    for hold in [false, true] {
        let tmp = TempDirGuard::new("optimized-history");
        let suite = tmp.path().join("suite.toml");
        std::fs::write(&suite, "# suite\n").unwrap();
        let core = TrustedCore::new(tmp.path().join("state")).unwrap();
        core.register_slot("slot.test").unwrap();
        let config = RewriteConfig::new(
            "slot.test",
            suite,
            tmp.path(),
            tmp.path().join("work"),
            "test",
        )
        .max_iterations(1)
        .enable_optimize(true);
        let gate = VerificationGate::from_driver(MockRewriteDriver::new(
            MockGateMode::OptimizedDenial(hold),
        ));
        let mut agent = ScriptedAgent::new(vec![make_response(
            None,
            "candidate",
            "",
            Some(native_copy_code()),
        )]);
        // `mukoz optimize` writes its output path as given; a link the agent planted
        // there is replaced before the call, so the output cannot be redirected.
        let victim = tmp.path().join("victim");
        std::fs::write(&victim, "untouched").unwrap();
        let planted = victim.clone();
        agent.action = Some(Box::new(move |_, request| {
            let work = request.working_dir.as_deref().unwrap();
            std::os::unix::fs::symlink(&planted, work.join("iter_1_opt.bin")).unwrap();
        }));
        let Err(RewriteError::MaxIterationsExceeded { history, .. }) =
            SelfRewritingLoop::run(&core, &agent, &gate, &config)
        else {
            panic!("expected full denial")
        };
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        let record = &history[0];
        let bytes = std::fs::read(record.artifact_path.as_ref().unwrap()).unwrap();
        assert_eq!(bytes, b"optimized");
        assert_eq!(record.artifact_bytes_len, Some(bytes.len()));
        assert_eq!(record.artifact_sha256, Some(sha256_hex(&bytes)));
    }
}

#[test]
fn offline_multiturn_reject_repair_and_promote() {
    let dir = TempDirGuard::new("offline-multiturn");
    let state_dir = dir.path().join("state");
    let store_dir = dir.path().join("store");
    let work_dir = dir.path().join("work");
    let suite_path = dir.path().join("suite.toml");
    std::fs::write(&suite_path, "schema = \"mukoz.suite/1\"\n").unwrap();

    let buggy = native_buggy_code();
    let good = native_copy_code();
    let good_sha = sha256_hex(&good);

    let agent = ScriptedAgent::new(vec![
        // Turn 1: buggy raw bytes -> REJECT
        make_response(Some("sess-1"), "attempt 1", "", Some(buggy)),
        // Turn 2: fixed raw bytes via Option B KERVEX_ARTIFACT_HEX -> ACCEPT
        make_response(
            Some("sess-1"),
            "fixed attempt 2",
            &format!("KERVEX_ARTIFACT_HEX: {}", hex_encode(&good)),
            None,
        ),
    ]);

    let gate = VerificationGate::from_driver(MockRewriteDriver::new(MockGateMode::AcceptOnlySha(
        good_sha.clone(),
    )));
    let core = TrustedCore::new(&state_dir).expect("init core");
    core.register_slot("slot.rewrite_mock").unwrap();

    let cfg = RewriteConfig::new(
        "slot.rewrite_mock",
        &suite_path,
        &store_dir,
        &work_dir,
        "Synthesize bounded copy routine",
    )
    .max_iterations(4);

    let outcome = SelfRewritingLoop::run(&core, &agent, &gate, &cfg)
        .expect("turn 2 repair must verify and promote");

    match outcome {
        RewriteOutcome::Promoted {
            promotion,
            iterations_used,
            session_id,
            history,
            ..
        } => {
            assert_eq!(iterations_used, 2);
            assert_eq!(session_id.as_deref(), Some("sess-1"));
            assert_eq!(promotion.generation.id, GenerationId::new(1));
            assert_eq!(promotion.generation.sha256, good_sha);
            assert_eq!(history.len(), 2);
            assert!(matches!(
                history[0].outcome,
                RewriteIterationOutcome::Rejected { .. }
            ));
            assert!(matches!(
                history[1].outcome,
                RewriteIterationOutcome::Promoted { .. }
            ));
        }
    }

    // Verify turn 2 received preserved session_id + structured counterexample feedback
    let reqs = agent.requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].session_id, None);
    assert_eq!(reqs[0].prior_feedback, None);
    assert_eq!(reqs[1].session_id.as_deref(), Some("sess-1"));
    let fb = reqs[1]
        .prior_feedback
        .as_deref()
        .expect("turn 2 must receive prior_feedback");
    assert!(
        fb.contains("cex-1"),
        "feedback must include counterexample ID: {fb}"
    );
    assert!(
        fb.contains("ensures"),
        "feedback must include failing property: {fb}"
    );

    // Live W^X dispatch succeeds with promoted Generation 1
    let mut out = [0u8; 32];
    let (n, _hc) = unsafe { core.dispatch_with_hostcalls("slot.rewrite_mock", b"repaired!", &mut out, 500) }
        .expect("live dispatch after rewrite");
    assert_eq!(n, 9);
    assert_eq!(&out[..9], b"repaired!");
}

#[test]
fn offline_option_b_rejects_assembly_text_without_assembler() {
    let dir = TempDirGuard::new("offline-option-b");
    let state_dir = dir.path().join("state");
    let store_dir = dir.path().join("store");
    let work_dir = dir.path().join("work");
    let suite_path = dir.path().join("suite.toml");
    std::fs::write(&suite_path, "schema = \"mukoz.suite/1\"\n").unwrap();

    let asm_resp = make_response(
        Some("sess-asm"),
        "Here is assembly",
        "```asm\nmov x0, #0\nret\n```\n",
        None,
    );
    // Direct materializer check fails closed with InvalidRawArtifact
    assert!(matches!(
        extract_raw_artifact_bytes(&asm_resp, &std::fs::File::open(dir.path()).unwrap()),
        Err(RewriteError::InvalidRawArtifact(_))
    ));

    let agent = ScriptedAgent::new(vec![asm_resp]);
    let gate = VerificationGate::from_driver(MockRewriteDriver::new(MockGateMode::AlwaysReject));
    let core = TrustedCore::new(&state_dir).unwrap();
    core.register_slot("slot.optb").unwrap();

    let cfg = RewriteConfig::new("slot.optb", &suite_path, &store_dir, &work_dir, "emit raw")
        .max_iterations(1);

    let err = SelfRewritingLoop::run(&core, &agent, &gate, &cfg)
        .expect_err("assembly text must fail closed");
    assert!(
        matches!(&err, RewriteError::MaxIterationsExceeded { history, .. }
            if matches!(history[..], [ref only] if matches!(only.outcome, RewriteIterationOutcome::InvalidArtifact { .. }))),
        "expected one InvalidArtifact attempt, got {err:?}"
    );

    // Active slot generation remained strictly at baseline gen-0
    assert_eq!(
        core.slot_status("slot.optb").unwrap().active_generation,
        GenerationId::BASELINE
    );
}

#[test]
fn exhausted_iterations_summarize_every_attempt_not_only_the_last() {
    let dir = TempDirGuard::new("offline-summary");
    let suite_path = dir.path().join("suite.toml");
    std::fs::write(&suite_path, "schema = \"mukoz.suite/1\"\n").unwrap();
    let asm = || make_response(Some("s"), "asm", "```asm\nret\n```\n", None);
    let raw = || make_response(Some("s"), "raw", "", Some(vec![0xc0, 0x03, 0x5f, 0xd6]));
    let odd = make_response(Some("s"), "KERVEX_ARTIFACT_HEX: abc", "", None);
    let agent = ScriptedAgent::new(vec![raw(), asm(), raw(), odd]);
    let gate = VerificationGate::from_driver(MockRewriteDriver::new(MockGateMode::AlwaysReject));
    let core = TrustedCore::new(dir.path().join("state")).unwrap();
    core.register_slot("slot.sum").unwrap();
    let cfg = RewriteConfig::new(
        "slot.sum",
        &suite_path,
        dir.path().join("store"),
        dir.path().join("work"),
        "emit raw",
    )
    .max_iterations(4);
    let err = SelfRewritingLoop::run(&core, &agent, &gate, &cfg).expect_err("all attempts fail");
    let shown = err.to_string();
    // Distinct no-artifact reasons form distinct groups.
    assert!(
        shown.contains(
            "4 attempts: 2 REJECT (ensures mismatch), 1 no artifact (agent response contained neither"
        ),
        "{shown}"
    );
    assert!(
        shown.ends_with(", 1 no artifact (odd number of hex digits (3) in KERVEX_ARTIFACT_HEX))"),
        "{shown}"
    );
}

/// Until a new verdict replaces it, every follow-up prompt carries the latest verifier
/// feedback, also after turns that returned no artifact (where it adds the format reminder).
#[test]
fn no_artifact_feedback_keeps_latest_verdict_in_both_modes() {
    for module in [false, true] {
        let tmp = TempDirGuard::new("verdict-kept");
        let cfg = test_rewrite_config(tmp.path(), module).max_iterations(4);
        std::fs::write(&cfg.suite_path, "# suite\n").unwrap();
        let core = test_rewrite_core(tmp.path());
        let text = || make_response(Some("s"), "I need more context first.", "", None);
        let agent = ScriptedAgent::new(vec![fixture_response(), text(), text(), text()]);
        let gate = VerificationGate::from_driver(MockRewriteDriver::new(MockGateMode::AlwaysReject));
        let err = run_test_rewrite(module, &core, &agent, &gate, &cfg).expect_err("never accepted");
        assert!(matches!(err, RewriteError::MaxIterationsExceeded { .. }), "{err:?}");

        let reqs = agent.requests();
        assert_eq!(reqs.len(), 4);
        let verdict = reqs[1].prior_feedback.clone().expect("REJECT feedback");
        assert!(verdict.contains("cex-1") && verdict.contains("ensures.copied"), "{verdict}");
        for req in &reqs[2..] {
            let fb = req.prior_feedback.as_deref().expect("no-artifact feedback");
            assert!(fb.contains("KERVEX_ARTIFACT_HEX"), "module={module}: {fb}");
            // The latest verdict once, not every earlier feedback.
            assert_eq!(fb.matches(verdict.as_str()).count(), 1, "module={module}: {fb}");
            assert_eq!(fb.matches("Previous response was rejected").count(), 1, "{fb}");
        }
    }
}

/// A new verdict replaces the earlier one: after "REJECT A, no artifact, REJECT B, no
/// artifact" the next prompt carries B's feedback and not A's.
#[test]
fn no_artifact_feedback_carries_only_the_newest_verdict_in_both_modes() {
    for module in [false, true] {
        let tmp = TempDirGuard::new("newest-verdict");
        let cfg = test_rewrite_config(tmp.path(), module).max_iterations(5);
        std::fs::write(&cfg.suite_path, "# suite\n").unwrap();
        let core = test_rewrite_core(tmp.path());
        let text = || make_response(Some("s"), "No hex yet.", "", None);
        let agent = ScriptedAgent::new(vec![
            fixture_response(),
            text(),
            fixture_response(),
            text(),
            text(),
        ]);
        let gate = VerificationGate::from_driver(MockRewriteDriver::new(MockGateMode::NumberedReject));
        run_test_rewrite(module, &core, &agent, &gate, &cfg).expect_err("never accepted");
        let reqs = agent.requests();
        assert_eq!(reqs.len(), 5);
        let fb = |i: usize| reqs[i].prior_feedback.clone().unwrap();
        assert!(fb(2).contains("cex-call0") && fb(3).contains("cex-call1"), "module={module}");
        let last = fb(4);
        assert!(last.contains("KERVEX_ARTIFACT_HEX") && last.contains(&fb(3)), "module={module}: {last}");
        assert!(!last.contains("cex-call0"), "module={module}: {last}");
    }
}

/// A non-recoverable HOLD records the iteration that produced it before the loop stops.
#[test]
fn non_recoverable_hold_records_its_iteration_in_both_modes() {
    for module in [false, true] {
        let tmp = TempDirGuard::new("hold-record");
        let cfg = test_rewrite_config(tmp.path(), module);
        std::fs::write(&cfg.suite_path, "# suite\n").unwrap();
        let core = test_rewrite_core(tmp.path());
        let agent = ScriptedAgent::new(vec![fixture_response()]);
        let gate = VerificationGate::from_driver(MockRewriteDriver::new(MockGateMode::NonRecoverableHold));
        let err = run_test_rewrite(module, &core, &agent, &gate, &cfg).expect_err("HOLD stops");
        let RewriteError::NonRecoverableHold { history, .. } = &err else {
            panic!("module={module}: {err:?}");
        };
        let [record] = &history[..] else { panic!("module={module}: {history:?}") };
        assert_eq!(record.iteration, 1);
        assert_eq!(record.artifact_bytes_len, Some(native_copy_code().len()));
        assert_eq!(record.artifact_sha256.as_deref(), Some(sha256_hex(&native_copy_code()).as_str()));
        assert!(
            matches!(&record.outcome, RewriteIterationOutcome::HoldNonRecoverable { reasons } if reasons == &["ENGINE_NOT_QUALIFIED"]),
            "{record:?}"
        );
        assert_eq!(record.feedback_sent, None, "no further turn receives feedback");
    }
}

/// An error raised inside the loop after an iteration keeps that iteration's record,
/// and its message is unchanged.
#[test]
fn in_loop_error_after_an_iteration_keeps_the_history_in_both_modes() {
    for module in [false, true] {
        let tmp = TempDirGuard::new("agent-error-history");
        let cfg = test_rewrite_config(tmp.path(), module).max_iterations(3);
        std::fs::write(&cfg.suite_path, "# suite\n").unwrap();
        let core = test_rewrite_core(tmp.path());
        // Turn 2 has no scripted response: the agent call fails.
        let agent = ScriptedAgent::new(vec![fixture_response()]);
        let gate = VerificationGate::from_driver(MockRewriteDriver::new(MockGateMode::AlwaysReject));
        let err = run_test_rewrite(module, &core, &agent, &gate, &cfg).expect_err("agent fails");
        assert!(
            err.to_string().starts_with("synthesis agent error: ") && err.to_string().contains("no scripted responses remaining"),
            "module={module}: {err}"
        );
        assert_eq!(err.history().len(), 1, "module={module}: {err:?}");
        assert!(matches!(err.history()[0].outcome, RewriteIterationOutcome::Rejected { .. }));
    }
}

#[test]
fn offline_non_recoverable_hold_and_max_iterations_stop_fail_closed() {
    let dir = TempDirGuard::new("offline-hold-max");
    let state_dir = dir.path().join("state");
    let store_dir = dir.path().join("store");
    let work_dir = dir.path().join("work");
    let suite_path = dir.path().join("suite.toml");
    std::fs::write(&suite_path, "schema = \"mukoz.suite/1\"\n").unwrap();

    let core = TrustedCore::new(&state_dir).unwrap();
    core.register_slot("slot.hold").unwrap();

    // 1. Non-recoverable HOLD (ENGINE_NOT_QUALIFIED) stops immediately on iteration 1
    let agent_hold = ScriptedAgent::new(vec![
        make_response(None, "iter 1", "", Some(native_buggy_code())),
        make_response(None, "iter 2 should not run", "", Some(native_copy_code())),
    ]);
    let gate_hold =
        VerificationGate::from_driver(MockRewriteDriver::new(MockGateMode::NonRecoverableHold));
    let cfg = RewriteConfig::new("slot.hold", &suite_path, &store_dir, &work_dir, "test")
        .max_iterations(5);
    let err = SelfRewritingLoop::run(&core, &agent_hold, &gate_hold, &cfg)
        .expect_err("non-recoverable HOLD must stop immediately");
    assert!(matches!(err, RewriteError::NonRecoverableHold { .. }));
    assert_eq!(
        agent_hold.requests().len(),
        1,
        "must not waste further iterations after non-recoverable HOLD"
    );

    // 2. Persistent REJECT stops cleanly at max_iterations
    let agent_reject = ScriptedAgent::new(vec![
        make_response(None, "r1", "", Some(native_buggy_code())),
        make_response(None, "r2", "", Some(native_buggy_code())),
    ]);
    let gate_reject =
        VerificationGate::from_driver(MockRewriteDriver::new(MockGateMode::AlwaysReject));
    let cfg2 = RewriteConfig::new("slot.hold", &suite_path, &store_dir, &work_dir, "test")
        .max_iterations(2);
    let err2 = SelfRewritingLoop::run(&core, &agent_reject, &gate_reject, &cfg2)
        .expect_err("must stop at max_iterations");
    match err2 {
        RewriteError::MaxIterationsExceeded {
            max_iterations,
            history,
        } => {
            assert_eq!(max_iterations, 2);
            assert_eq!(history.len(), 2);
        }
        other => panic!("expected MaxIterationsExceeded, got {other:?}"),
    }
    assert_eq!(agent_reject.requests().len(), 2);
}

#[test]
fn offline_real_native_hostcall_e2e() {
    let dir = TempDirGuard::new("offline-hostcall");
    let core = TrustedCore::new(dir.path()).expect("init core");
    core.register_slot("slot.hc").expect("register slot");

    let gen1 = core
        .stage_and_activate(
            "slot.hc",
            &native_hostcall_code(),
            "native hostcall routine",
        )
        .expect("stage & activate hostcall routine");
    assert_eq!(gen1.id, GenerationId::new(1));

    let mut out = [0u8; 16];
    let payload = b"hello\x07\nworld";
    let (ret, hc) = unsafe { core.dispatch_with_hostcalls("slot.hc", payload, &mut out, 500) }
        .expect("dispatch_with_hostcalls must succeed");

    // Verify get_generation() returned 1 and was written to out_buf[0..8]
    assert_eq!(ret, 1);
    assert_eq!(u64::from_le_bytes(out[..8].try_into().unwrap()), 1);
    assert_eq!(hc.generation_id(), 1);

    // Verify sanitized log entry captured via log_bytes()
    assert_eq!(hc.logs().len(), 1);
    assert_eq!(hc.logs()[0].level, 2);
    assert!(
        !hc.logs()[0].message.contains('\x07') && !hc.logs()[0].message.contains('\n'),
        "control characters must be escaped/sanitized: {:?}",
        hc.logs()[0].message
    );
    assert!(hc.logs()[0].message.contains("hello"));
    assert!(hc.logs()[0].message.contains("world"));

    // Verify metric captured via record_metric()
    assert_eq!(hc.metrics().len(), 1);
    assert_eq!(hc.metrics()[0].metric_id, 42);
    assert_eq!(hc.metrics()[0].value, 1337);
    assert_eq!(hc.dropped_logs(), 0);
    assert_eq!(hc.dropped_metrics(), 0);
}

#[test]
fn offline_runtime_trap_rolls_back_and_captures_suite_regression() {
    let dir = TempDirGuard::new("offline-reg-capture");
    let suite_path = dir.path().join("suite.toml");
    std::fs::write(
        &suite_path,
        "# Original suite comment\nschema = \"mukoz.suite/1\"\n\n[generate]\nseed = \"42\"\n",
    )
    .unwrap();

    let core = TrustedCore::new(dir.path().join("state")).expect("init core");
    core.register_slot("slot.cap").unwrap();
    core.stage_and_activate("slot.cap", &native_copy_code(), "gen1 good copy")
        .unwrap();
    core.stage_and_activate("slot.cap", &native_sigill_code(), "gen2 trapping sigill")
        .unwrap();

    let trigger_input = [0xde, 0xad, 0xbe, 0xef];
    let mut out = [0u8; 16];
    let err = unsafe {
        core.dispatch_with_regression_capture(
            "slot.cap",
            &suite_path,
            "src",
            &trigger_input,
            &mut out,
            500,
        )
    }
    .expect_err("trapping gen2 must roll back and capture regression");

    match err {
        CoreError::Dispatch(DispatchError::TrappedAndRolledBack {
            trapped_generation,
            rolled_back_to,
            trap_info,
            ..
        }) => {
            assert_eq!(trapped_generation, GenerationId::new(2));
            assert_eq!(rolled_back_to, GenerationId::new(1));
            assert_eq!(trap_info.kind, TrapKind::Ill);
        }
        other => panic!("expected TrappedAndRolledBack(SIGILL), got {other:?}"),
    }

    // Verify monotonic suite.toml update preserved original comment & appended "deadbeef"
    let updated = std::fs::read_to_string(&suite_path).unwrap();
    assert!(updated.contains("# Original suite comment"));
    assert!(updated.contains("[generate.vars.src]"));
    assert!(updated.contains("\"deadbeef\""));

    // Verify rolled-back Gen 1 still dispatches cleanly
    let (n, _hc) = unsafe { core.dispatch_with_hostcalls("slot.cap", b"safe", &mut out, 500) }
        .expect("gen1 healthy after rollback");
    assert_eq!(n, 4);
    assert_eq!(&out[..4], b"safe");
}

// ---------------------------------------------------------------------------
// 2. Real Live `mukoz` E2E Test (Full Self-Rewriting Loop + Regression Capture)
// ---------------------------------------------------------------------------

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

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("mkdir dst");
    for entry in std::fs::read_dir(src).expect("read_dir src") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file_type");
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else {
            std::fs::copy(entry.path(), dst_path).expect("copy file");
        }
    }
}

#[test]
fn live_mukoz_multiturn_rewrite_optimize_and_regression_capture() {
    let mukoz_bin = find_live_mukoz_bin().expect("live mukoz binary required; set MUKOZ_BIN");

    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let tmp = TempDirGuard::new("live-rewrite-e2e");
    let slot_copy = tmp.path().join("copy_bounded");
    copy_dir_recursive(&workspace.join("slots/copy_bounded"), &slot_copy);

    let suite_path = slot_copy.join(host_suite_name());
    let contract_path = slot_copy.join("contract.toml");
    let bind_dir = slot_copy.join("bindings").join(host_binding_dir());
    let binding_path = bind_dir.join("binding.toml");
    let good_bytes = std::fs::read(bind_dir.join("copy_bounded.bin")).unwrap();
    let bad_bytes = std::fs::read(bind_dir.join("mut_wrong_result.bin")).unwrap();

    let store_dir = tmp.path().join("mukoz_store");
    let state_dir = tmp.path().join("core_state");
    let work_dir = tmp.path().join("rewrite_work");

    let gate = VerificationGate::with_cli(CliMukozDriver::with_binary(&mukoz_bin));
    let qual = gate
        .ensure_qualified(host_isa(), &store_dir)
        .expect("live mukoz platform qualify");
    assert!(qual.passed);

    let core = TrustedCore::new(&state_dir).expect("init core");
    core.register_slot("slot.copy_bounded")
        .expect("register slot");

    // Turn 1: emits mut_wrong_result.bin -> real mukoz --fail-fast REJECT + show --disasm + shrink
    // Turn 2: emits copy_bounded.bin via Option B hex block -> optimize -> full gate ACCEPT -> promote!
    let agent = ScriptedAgent::new(vec![
        make_response(Some("live-sess-1"), "turn 1 buggy", "", Some(bad_bytes)),
        make_response(
            Some("live-sess-1"),
            "turn 2 repaired",
            &format!("```hex\n{}\n```\n", hex_encode(&good_bytes)),
            None,
        ),
    ]);

    let cfg = RewriteConfig::new(
        "slot.copy_bounded",
        &suite_path,
        &store_dir,
        &work_dir,
        "Synthesize raw machine code satisfying slot.copy_bounded",
    )
    .contract_path(&contract_path)
    .binding_path(&binding_path)
    .max_iterations(3)
    .shrink_budget(Some(32))
    .enable_optimize(true)
    .optimize_budget(Some(16));

    let outcome = SelfRewritingLoop::run(&core, &agent, &gate, &cfg)
        .expect("live multi-turn rewrite must verify and promote");

    let promoted_artifact = match outcome {
        RewriteOutcome::Promoted {
            promotion,
            iterations_used,
            session_id,
            artifact_path,
            optimized,
            history,
        } => {
            assert_eq!(iterations_used, 2);
            assert_eq!(session_id.as_deref(), Some("live-sess-1"));
            assert_eq!(promotion.generation.id, GenerationId::new(1));
            assert_eq!(promotion.report.admission, Admission::AcceptWithinScope);
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            assert!(
                optimized.is_some(),
                "mukoz optimize should succeed on AArch64 copy_bounded"
            );
            #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
            let _ = optimized;
            assert_eq!(history.len(), 2);
            assert!(matches!(
                history[0].outcome,
                RewriteIterationOutcome::Rejected { .. }
            ));
            assert!(matches!(
                history[1].outcome,
                RewriteIterationOutcome::Promoted { .. }
            ));
            artifact_path
        }
    };

    // Confirm turn 2 received real mukoz counterexample diagnostics
    let reqs = agent.requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[1].session_id.as_deref(), Some("live-sess-1"));
    assert!(
        reqs[1]
            .prior_feedback
            .as_deref()
            .unwrap_or("")
            .contains("REJECT"),
        "turn 2 must receive real REJECT diagnostics"
    );

    // Live W^X dispatch succeeds on newly promoted Generation 1
    let mut ctx = HostCtx::empty();
    let mut out = [0xAAu8; 16];
    let n = unsafe { core.dispatch("slot.copy_bounded", &mut ctx, b"phase3!", &mut out, 500) }
        .expect("live dispatch promoted copy_bounded");
    assert_eq!(n, 7);
    assert_eq!(&out[..7], b"phase3!");

    // Now simulate a live runtime trap: stage trapping Gen 2, run dispatch_with_regression_capture
    core.stage_and_activate("slot.copy_bounded", &native_sigill_code(), "gen2 trap")
        .expect("stage trapping gen2");

    let fault_input = [0xde, 0xad, 0xbe, 0xef];
    let err = unsafe { core.dispatch_with_regression_capture(
            "slot.copy_bounded",
            &suite_path,
            "src",
            &fault_input,
            &mut out,
            500,
        ) }
        .expect_err("SIGILL gen2 must trap, roll back, and append regression");
    assert!(matches!(
        err,
        CoreError::Dispatch(DispatchError::TrappedAndRolledBack {
            trapped_generation,
            rolled_back_to,
            trap_info,
            ..
        }) if trapped_generation == GenerationId::new(2)
            && rolled_back_to == GenerationId::new(1)
            && trap_info.kind == TrapKind::Ill
    ));

    // Confirm temp suite.toml now contains [generate.vars.src] values = ["deadbeef"]
    let suite_text = std::fs::read_to_string(&suite_path).unwrap();
    assert!(suite_text.contains("[generate.vars.src]"));
    assert!(suite_text.contains("\"deadbeef\""));

    // Confirm REAL `mukoz check --gate` parses and accepts the updated temp suite.toml!
    let recheck = gate
        .verify_candidate(&GateRequest::new(&suite_path, &store_dir).artifact(&promoted_artifact))
        .expect("real mukoz check must pass on suite.toml with appended regression value");
    assert_eq!(recheck.admission, Admission::AcceptWithinScope);
}
