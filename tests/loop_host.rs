//! End-to-end integration tests for the Persistent Interactive Agent Loop Host
//! (`src/loop_host.rs` / `kervex run`).
//!
//! Covers:
//! 1. Offline deterministic tests (strict sandbox safe):
//!    - `SlotCatalog::discover` against `slots/` (`slot.copy_bounded`, `slot.xor_transform`).
//!    - Piped REPL slash commands and active-backend prompts after successful and failed `/use`.
//!    - Natural-language auto-heal E2E: user asks to transform `"kervex"` while `slot.xor_transform`
//!      is at unpromoted `gen-0` -> planner routes `Dispatch { auto_heal: true }` -> host
//!      automatically invokes `SelfRewritingLoop` (turn 1 buggy -> `REJECT` -> turn 2 repaired)
//!      -> promotes verified binary -> retries dispatch -> returns exact `"dj}yjw"`!
//!    - Natural-language `Rewrite` + `verify_input`: routes `Rewrite { verify_input: "hello" }` ->
//!      promotes -> live `W^X` dispatch returns `"hello"`.
//!    - Fail-closed safety: denied rewrite or malformed planner JSON leaves active generation
//!      intact and REPL healthy.
//! 2. Real live `mukoz` E2E test (gracefully skips only if `mukoz` is unavailable in strict
//!    sandbox; runs in full with `../mukoz`):
//!    - Copies `slots/slot_surgery/` to a temp dir, runs `AgentLoopHost` with a natural-language
//!      instruction -> real `mukoz` repair loop (`base.bin` `REJECT` -> `good_slot.bin`
//!      `ACCEPT_WITHIN_SCOPE`) -> `W^X` hot-swap -> live dispatch returns exact XOR output!

use kervex::agent::{
    AgentBackend, AgentError, BackendCapabilities, BackendHealth, BackendKind, SynthesisRequest,
    SynthesisResponse,
};
use kervex::core::TrustedCore;
use kervex::gate::{
    CliMukozDriver, DriverCheckOutput, DriverCheckRequest, GateError, MukozDriver, VerificationGate,
};
use kervex::journal::{hex_encode, sha256_hex};
use kervex::loop_host::{
    char_display_width, decode_line_bytes_utf8_safe, parse_loop_action, read_tty_line_from_bytes,
    read_tty_line_with_editor, rust_line_editor_step, try_parse_loop_action, AgentLoopHost,
    LinkedEntryAbi, LoopAction, LoopHostConfig, SlotCatalog, TtyEditBackend, TtyLayout,
};
use kervex::pal;
use kervex::slot::GenerationId;
use kervex::twin::TwinSupervisor;
use std::collections::BTreeMap;
use std::io::{self, BufRead, Cursor, Read};
use std::path::{Path, PathBuf};
mod common;
#[path = "common/repl_pty.rs"]
mod repl_pty;
use common::find_live_mukoz_bin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-loop-e2e-{}-{}-{}",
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
// Native Payloads (matching host ISA & exact `SlotEntryFn` ABI)
// ---------------------------------------------------------------------------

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

fn read_slot_bin(rel: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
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

// ---------------------------------------------------------------------------
// Scripted Mock Agent & Mock Gate Driver
// ---------------------------------------------------------------------------

struct ScriptedAgent {
    responses: Mutex<Vec<SynthesisResponse>>,
    seen_requests: Option<Arc<Mutex<Vec<SynthesisRequest>>>>,
}

impl ScriptedAgent {
    fn new(responses: Vec<SynthesisResponse>) -> Self {
        Self {
            responses: Mutex::new(responses),
            seen_requests: None,
        }
    }

    fn with_recorder(
        responses: Vec<SynthesisResponse>,
        recorder: Arc<Mutex<Vec<SynthesisRequest>>>,
    ) -> Self {
        Self {
            responses: Mutex::new(responses),
            seen_requests: Some(recorder),
        }
    }
}

impl AgentBackend for ScriptedAgent {
    fn kind(&self) -> BackendKind {
        BackendKind::Custom("loop-mock".to_string())
    }

    fn name(&self) -> &str {
        "Loop Mock Agent"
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
        if let Some(ref rec) = self.seen_requests {
            rec.lock().unwrap().push(req.clone());
        }
        let mut q = self.responses.lock().unwrap();
        if q.is_empty() {
            return Err(AgentError::InvalidResponse {
                backend: "loop-mock".to_string(),
                detail: "no scripted responses left".to_string(),
            });
        }
        Ok(q.remove(0))
    }
}

fn mock_resp(session: Option<&str>, raw_output: &str, bytes: Option<Vec<u8>>) -> SynthesisResponse {
    SynthesisResponse {
        backend_kind: BackendKind::Custom("loop-mock".to_string()),
        session_id: session.map(str::to_string),
        proposed_summary: raw_output.to_string(),
        raw_output: raw_output.to_string(),
        artifact_bytes: bytes,
        artifact_path: None,
        metadata: BTreeMap::new(),
    }
}

struct MockShaDriver {
    accepted_shas: Vec<String>,
}

impl MockShaDriver {
    fn accepting(shas: Vec<String>) -> Self {
        Self { accepted_shas: shas }
    }
}

impl MukozDriver for MockShaDriver {
    fn name(&self) -> &str {
        "mock-sha-driver"
    }

    fn platform_probe(&self, _store: &Path) -> Result<String, GateError> {
        Ok("{\"host\":\"mock\"}".to_string())
    }

    fn platform_qualify(&self, isa: &str, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"isa\":\"{isa}\",\"passed\":true}}"))
    }

    fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
        // A bare linked-suite check names no artifact: hash the suite, which is never accepted.
        let art = req.artifact.as_ref().unwrap_or(&req.suite);
        let bytes = std::fs::read(art).unwrap();
        let sha = sha256_hex(&bytes);
        let target = pal::target_info().mukoz_routine_target;
        let cd = sha256_hex(b"mock-contract");
        let bd = sha256_hex(b"mock-binding");
        let sd = sha256_hex(b"mock-suite");

        let accepted = self.accepted_shas.contains(&sha);
        let (exit_code, admission, reasons, findings, failed) = if accepted {
            (0, "ACCEPT_WITHIN_SCOPE", "[]", "[]", 0)
        } else {
            (
                11,
                "REJECT",
                "[\"ensures mismatch\"]",
                "[{\"counterexample_id\":\"cex-loop-1\",\"property\":\"ensures.xor\",\"case_id\":\"case-0\",\"reason\":\"output mismatch\"}]",
                1,
            )
        };

        let data_json = format!(
            "{{\
              \"run_id\":\"run-loop-mock\",\
              \"assessment\":{{\
                \"admission\":\"{admission}\",\
                \"release_authorized\":false,\
                \"reasons\":{reasons},\
                \"limitations\":[],\
                \"scope\":{{\
                  \"contract\":\"slot.mock\",\
                  \"binding\":\"slot.mock@host\",\
                  \"contract_digest\":\"{cd}\",\
                  \"binding_digest\":\"{bd}\",\
                  \"suite_digest\":\"{sd}\",\
                  \"evaluator\":\"emulated\",\
                  \"target\":\"{target}\",\
                  \"artifact\":{{\"path\":\"{}\",\"digest\":\"{sha}\",\"bytes\":{}}},\
                  \"modules\":[],\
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
            art.display(),
            bytes.len()
        );
        Ok(DriverCheckOutput {
            exit_code: Some(exit_code),
            raw_stdout: data_json.clone(),
            data_json,
        })
    }

    fn show(&self, id: &str, _disasm: bool, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\",\"disasm\":\"nop\"}}"))
    }

    fn shrink(
        &self,
        counterexample_id: &str,
        _budget: Option<usize>,
        _store: &Path,
    ) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{counterexample_id}\",\"shrunk\":true}}"))
    }

    fn replay(
        &self,
        counterexample_id: &str,
        _artifact: Option<&Path>,
        _store: &Path,
    ) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{counterexample_id}\",\"passed\":true}}"))
    }

    fn sfi_check(&self, _artifact: &Path, _profile: Option<&str>) -> Result<String, GateError> {
        Ok("{\"allowed\":true}".to_string())
    }
}

// ---------------------------------------------------------------------------
// 1. Offline Deterministic Tests
// ---------------------------------------------------------------------------

#[test]
fn offline_catalog_discovers_reference_slots() {
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let catalog = SlotCatalog::discover(&slots_dir, pal::target_info().pal_id)
        .expect("discover reference slots");

    assert_eq!(catalog.len(), 6);
    let cb = catalog
        .get("slot.copy_bounded")
        .expect("slot.copy_bounded discovered");
    assert_eq!(cb.regression_var, "src");
    assert!(cb.contract_path.as_deref().unwrap().is_file());
    assert!(cb.binding_path.as_deref().unwrap().is_file());

    let xor = catalog
        .get("slot.xor_transform")
        .expect("slot.xor_transform discovered");
    assert_eq!(xor.regression_var, "src");
    assert!(xor.metadata.base.is_some());
    assert!(xor.metadata.slot.is_some());

    assert!(
        catalog.get("pipeline.double_inc").is_some(),
        "linked_pipeline slot should be discovered"
    );
    assert!(
        catalog.get("tty.char_width").is_some(),
        "dogfood tty.char_width slot should be discovered"
    );
    assert!(
        catalog.get("core.sanitize_bytes").is_some(),
        "dogfood core.sanitize_bytes slot should be discovered"
    );
    let le = catalog
        .get("tty.line_editor")
        .expect("dogfood tty.line_editor slot should be discovered");
    assert_eq!(le.linked_abi, LinkedEntryAbi::SlotEntry);
    assert_eq!(le.link_modules, vec!["main".to_string(), "cursor".to_string()]);
}

#[test]
fn offline_repl_slash_commands_work_over_piped_stdio() {
    let dir = TempDirGuard::new("repl-slash");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let mut core = TrustedCore::new(dir.path().join("state")).expect("init core");
    core.backend_registry_mut()
        .register_custom("loop-mock", || Box::new(ScriptedAgent::new(vec![])));
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
    let cfg = LoopHostConfig::new(&slots_dir, dir.path().join("store"), dir.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init loop host");

    let script = concat!(
        "/help\n/slots\n/use claude\n/use antigravity\n",
        "/use missing-backend\n/use loop-mock\n/use codex\n/journal\n/quit\n",
    );
    let mut out = Vec::new();
    host.run_repl(Cursor::new(script.as_bytes()), &mut out)
        .expect("run_repl");

    let text = String::from_utf8(out).expect("utf8 output");
    assert!(text.contains("Kervex Agent Loop Host"));
    assert!(text.contains("/slots"));
    assert!(text.contains("slot.copy_bounded"));
    assert!(text.contains("slot.xor_transform"));
    assert!(text.contains("claude-code"));
    assert!(text.contains("codex-app-server"));
    assert!(text.contains("Failed to switch backend"));
    assert!(text.contains("Goodbye."));

    let backends: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let (name, _) = line.strip_prefix("kervex(")?.split_once(")> ")?;
            Some(name)
        })
        .collect();
    assert_eq!(
        backends,
        ["codex", "codex", "codex", "claude", "agy", "agy", "loop-mock", "codex", "codex"]
    );
}

#[test]
fn offline_natural_language_auto_heal_promotes_and_dispatches_xor() {
    let dir = TempDirGuard::new("nl-auto-heal");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");

    let bad_xor = read_slot_bin(&format!(
        "slots/slot_surgery/bindings/{}/base.bin",
        host_binding_dir()
    ));
    let good_xor = read_slot_bin(&format!(
        "slots/slot_surgery/bindings/{}/good_slot.bin",
        host_binding_dir()
    ));
    let good_sha = sha256_hex(&good_xor);

    let agent = ScriptedAgent::new(vec![
        // 1. Planner routes free-form instruction to Dispatch with auto_heal=true
        mock_resp(
            Some("plan-1"),
            "KERVEX_ACTION: {\"action\":\"dispatch\",\"slot_id\":\"slot.xor_transform\",\"input\":\"kervex\",\"auto_heal\":true}",
            None,
        ),
        // 2. Auto-heal rewrite turn 1: buggy base.bin -> REJECT
        mock_resp(Some("rw-1"), "attempt 1", Some(bad_xor)),
        // 3. Auto-heal rewrite turn 2: good_slot.bin via hex -> ACCEPT -> promote -> retry dispatch!
        mock_resp(
            Some("rw-1"),
            &format!("KERVEX_ARTIFACT_HEX: {}", hex_encode(&good_xor)),
            None,
        ),
    ]);

    let core =
        TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).expect("init core");
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![good_sha]));
    let cfg = LoopHostConfig::new(&slots_dir, dir.path().join("store"), dir.path().join("work"))
        .max_iterations(3);
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init host");

    // Starts at safe-mode baseline gen-0
    assert_eq!(
        host.core()
            .slot_status("slot.xor_transform")
            .unwrap()
            .active_generation,
        GenerationId::BASELINE
    );

    let report = host.handle_line("Transform 'kervex' with slot.xor_transform");
    assert!(report.ok, "auto-heal dispatch failed: {}", report.output);
    assert_eq!(report.action_taken, "auto_heal_dispatch");
    assert_eq!(report.promoted_generation, Some(1));
    assert_eq!(report.dispatch_status, Some(6));

    // "kervex" XOR 0x0f == "dj}yjw"
    let expected: Vec<u8> = b"kervex".iter().map(|b| b ^ 0x0f).collect();
    assert_eq!(expected, b"dj}yjw");
    assert_eq!(report.dispatch_output.as_deref(), Some(b"dj}yjw".as_slice()));
    assert!(report.output.contains("dj}yjw"));
    assert_eq!(
        host.core()
            .slot_status("slot.xor_transform")
            .unwrap()
            .active_generation,
        GenerationId::new(1)
    );
}

#[test]
fn offline_disabled_slot_is_not_auto_healed_or_advertised_as_a_fresh_baseline() {
    let (mut host, _dir, requests) = host_with_faulting_baseline();
    let initial = host.handle_line("/call slot.copy_bounded first");
    assert!(!initial.ok);
    assert!(!host.core().slot_status("slot.copy_bounded").unwrap().dispatchable);

    let status = host.handle_line("/slots");
    let report = host.handle_line("Copy bytes");
    let requests = requests.lock().unwrap();
    let prompt = requests[0].render_prompt();
    assert!(status.output.contains("disabled"), "{}", status.output);
    assert!(prompt.contains("disabled") && !prompt.contains("unpromoted"), "{prompt}");
    assert_eq!(report.action_taken, "call", "{}", report.output);
    assert!(report.output.contains("disabled"), "{}", report.output);
    assert_eq!(requests.len(), 1, "disabled slot must not start a rewrite");
}

#[test]
fn offline_no_fallback_trap_is_captured_without_claiming_a_rollback() {
    let (mut host, _dir, _) = host_with_faulting_baseline();
    let report = host.handle_line("/call slot.copy_bounded first");
    assert!(!report.ok);
    assert_eq!(report.action_taken, "call_trapped", "{}", report.output);
    assert!(report.output.contains("execution disabled"), "{}", report.output);
    assert!(!report.output.contains("TRAPPED & ROLLED BACK"), "{}", report.output);
    let slot = host.catalog().get("slot.copy_bounded").unwrap();
    assert_eq!(slot.stats.dispatches, 1);
    assert_eq!(slot.stats.faults, 1);
    let suite = std::fs::read_to_string(&slot.suite_path).unwrap();
    let values = kervex::regression::extract_suite_var_values(&suite).unwrap();
    assert!(values.iter().any(|(name, items)| name == &slot.regression_var && items.contains(&hex_encode(b"first"))), "{values:?}");
}

fn host_with_faulting_baseline() -> (AgentLoopHost, TempDirGuard, Arc<Mutex<Vec<SynthesisRequest>>>) {
    unsafe extern "C" fn fault(_: *mut pal::HostCtx, _: *const u8, _: usize, _: *mut u8, _: usize) -> i64 {
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("udf #0", options(noreturn));
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("ud2", options(noreturn));
    }

    let dir = TempDirGuard::new("disabled-baseline");
    let slots = dir.path().join("slots");
    copy_dir_recursive(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &slots.join("copy_bounded"),
    );
    let requests = Arc::new(Mutex::new(Vec::new()));
    let agent = ScriptedAgent::with_recorder(vec![mock_resp(None,
        r#"KERVEX_ACTION: {"action":"dispatch","slot_id":"slot.copy_bounded","input":"first","auto_heal":true}"#,
        None,
    )], Arc::clone(&requests));
    let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).unwrap();
    // SAFETY: intentional native trap, with no unwinding or memory access.
    unsafe { core.register_slot_with_baseline("slot.copy_bounded", fault, "fault probe") }.unwrap();
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
    let cfg = LoopHostConfig::new(slots, dir.path().join("store"), dir.path().join("work"));
    (AgentLoopHost::new(core, gate, cfg).unwrap(), dir, requests)
}

#[test]
fn offline_failed_auto_heal_reports_current_slot_status() {
    let dir = TempDirGuard::new("auto-heal-status");
    let slots = Path::new(env!("CARGO_MANIFEST_DIR")).join("slots");
    let agent = ScriptedAgent::new(vec![mock_resp(None,
        r#"KERVEX_ACTION: {"action":"dispatch","slot_id":"slot.copy_bounded","input":"bytes","auto_heal":true}"#,
        None,
    )]); // The planner responds, but the rewrite has no response.
    let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).unwrap();
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
    let cfg = LoopHostConfig::new(slots, dir.path().join("store"), dir.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).unwrap();
    let report = host.handle_line("Copy bytes");
    assert!(!report.ok);
    assert_eq!(report.action_taken, "auto_heal_failed");
    let status = host.core().slot_status("slot.copy_bounded").unwrap();
    assert!(status.dispatchable);
    assert!(report.output.contains(&format!("current active generation: {}", status.active_generation)), "{}", report.output);
}

/// Reads `last_failure.log` from the trace path named in a denied report.
fn failure_trace(output: &str, work_dir: &Path) -> String {
    let path = work_dir.join("last_failure.log");
    assert!(output.contains(&format!("(details saved to {})", path.display())), "{output}");
    std::fs::read_to_string(path).expect("last_failure.log")
}

/// Every iteration of a failed rewrite is in the trace: its outcome, its full reason,
/// and what the agent returned when no artifact was extracted.
#[test]
fn offline_failed_rewrite_trace_records_every_iteration() {
    for line in [
        "/rewrite slot.copy_bounded fix it",
        "/rewrite pipeline.double_inc --module transform fix it",
    ] {
        let dir = TempDirGuard::new("rewrite-trace");
        let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
        let work_dir = dir.path().join("work");
        let agent = ScriptedAgent::new(vec![
            mock_resp(None, "candidate", Some(vec![0xc0, 0x03, 0x5f, 0xd6])),
            mock_resp(None, "I cannot emit hex: need the ABI first.", None),
        ]);
        let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).unwrap();
        let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
        let cfg = LoopHostConfig::new(&slots_dir, dir.path().join("store"), &work_dir).max_iterations(2);
        let mut host = AgentLoopHost::new(core, gate, cfg).unwrap();

        let report = host.handle_line(line);
        assert!(!report.ok, "{line}");
        assert!(report.output.contains("2 attempts: 1 REJECT (ensures mismatch), 1 no artifact ("), "{}", report.output);
        let trace = failure_trace(&report.output, &work_dir);
        for want in [
            "phase: rewrite",
            "iter 1: REJECT",
            "  reason: ensures mismatch",
            "  counterexample: cex-loop-1",
            "iter 2: no artifact",
            "  reason: agent response contained neither artifact_bytes, a .bin artifact_path, KERVEX_ARTIFACT_HEX:, nor a ```hex / ```binhex block (assembly/source text is rejected under Option B)",
            "I cannot emit hex: need the ABI first.",
        ] {
            assert!(trace.contains(want), "{line}: missing {want:?} in\n{trace}");
        }
    }
}

/// An agent error on iteration 2 still leaves iteration 1 in the trace.
#[test]
fn offline_rewrite_agent_error_trace_keeps_earlier_iterations() {
    for line in [
        "/rewrite slot.copy_bounded fix it",
        "/rewrite pipeline.double_inc --module transform fix it",
    ] {
        let dir = TempDirGuard::new("rewrite-agent-error-trace");
        let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
        let work_dir = dir.path().join("work");
        let agent = ScriptedAgent::new(vec![mock_resp(None, "candidate", Some(vec![0xc0, 0x03, 0x5f, 0xd6]))]);
        let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).unwrap();
        let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
        let cfg = LoopHostConfig::new(&slots_dir, dir.path().join("store"), &work_dir).max_iterations(2);
        let mut host = AgentLoopHost::new(core, gate, cfg).unwrap();

        let report = host.handle_line(line);
        assert!(report.output.contains("synthesis agent error"), "{line}: {}", report.output);
        let trace = failure_trace(&report.output, &work_dir);
        assert!(trace.contains("iter 1: REJECT") && trace.contains("  counterexample: cex-loop-1"), "{line}:\n{trace}");
    }
}

#[test]
fn offline_failed_auto_heal_writes_rewrite_trace() {
    let dir = TempDirGuard::new("auto-heal-trace");
    let slots = Path::new(env!("CARGO_MANIFEST_DIR")).join("slots");
    let work_dir = dir.path().join("work");
    let agent = ScriptedAgent::new(vec![
        mock_resp(None,
            r#"KERVEX_ACTION: {"action":"dispatch","slot_id":"slot.copy_bounded","input":"bytes","auto_heal":true}"#,
            None,
        ),
        mock_resp(None, "Which register holds the length?", None),
    ]);
    let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).unwrap();
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
    let cfg = LoopHostConfig::new(slots, dir.path().join("store"), &work_dir).max_iterations(1);
    let mut host = AgentLoopHost::new(core, gate, cfg).unwrap();
    let report = host.handle_line("Copy bytes");
    assert_eq!(report.action_taken, "auto_heal_failed");
    let trace = failure_trace(&report.output, &work_dir);
    assert!(trace.contains("iter 1: no artifact"), "{trace}");
    assert!(trace.contains("Which register holds the length?"), "{trace}");
}

#[test]
fn offline_auto_heal_retry_fault_is_counted_and_reported() {
    let dir = TempDirGuard::new("retry-fault");
    let slots = dir.path().join("slots");
    copy_dir_recursive(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("slots/copy_bounded"),
        &slots.join("copy_bounded"),
    );
    #[cfg(target_arch = "aarch64")]
    let fault_code = [0, 0, 0, 0]; // UDF
    #[cfg(target_arch = "x86_64")]
    let fault_code = [0x0f, 0x0b]; // UD2

    let requests = Arc::new(Mutex::new(Vec::new()));
    let agent = ScriptedAgent::with_recorder(vec![
        mock_resp(None, r#"KERVEX_ACTION: {"action":"dispatch","slot_id":"slot.copy_bounded","input":"retry","auto_heal":true}"#, None),
        mock_resp(None, "deliberate fault probe", Some(fault_code.to_vec())),
    ], Arc::clone(&requests));
    let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).unwrap();
    core.register_slot("slot.copy_bounded").unwrap();
    core.stage_and_activate("slot.copy_bounded", &fault_code, "initial fault probe").unwrap();
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![sha256_hex(&fault_code)]));
    let cfg = LoopHostConfig::new(slots, dir.path().join("store"), dir.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).unwrap();

    let report = host.handle_line("Copy bytes");
    assert!(!report.ok);
    assert_eq!(report.action_taken, "call_trapped", "{}", report.output);
    let stats = &host.catalog().get("slot.copy_bounded").unwrap().stats;
    assert_eq!(stats.faults, 2, "{}", report.output);
    assert_eq!(stats.dispatches, 2);
    assert!(report.output.contains("gen-1 trapped") && report.output.contains("gen-2 trapped"), "{}", report.output);
    let prompt = requests.lock().unwrap()[0].render_prompt();
    assert!(prompt.contains("| active=gen-1 |"), "{prompt}");
}

#[test]
fn offline_natural_language_rewrite_and_verify_dispatch() {
    let dir = TempDirGuard::new("nl-rewrite-verify");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");

    let good_copy = read_slot_bin(&format!(
        "slots/copy_bounded/bindings/{}/copy_bounded.bin",
        host_binding_dir()
    ));
    let good_sha = sha256_hex(&good_copy);

    let agent = ScriptedAgent::new(vec![
        mock_resp(
            Some("plan-2"),
            "```json\n{\"action\":\"rewrite\",\"slot_id\":\"slot.copy_bounded\",\"objective\":\"copy bounded bytes\",\"verify_input\":\"hello\"}\n```",
            None,
        ),
        mock_resp(Some("rw-2"), "good copy bytes", Some(good_copy)),
    ]);

    let core =
        TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).expect("init core");
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![good_sha]));
    let cfg = LoopHostConfig::new(&slots_dir, dir.path().join("store"), dir.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init host");

    let report = host.handle_line("Rewrite slot.copy_bounded and verify with 'hello'");
    assert!(report.ok, "rewrite+verify failed: {}", report.output);
    assert_eq!(report.action_taken, "rewrite");
    assert_eq!(report.promoted_generation, Some(1));
    assert_eq!(report.dispatch_status, Some(5));
    assert_eq!(report.dispatch_output.as_deref(), Some(b"hello".as_slice()));
    assert!(report.output.contains("hello"));
}

#[test]
fn offline_planner_and_extend_proposer_run_in_scratch_dirs_under_work_dir() {
    let dir = TempDirGuard::new("agent-scratch");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let work_dir = dir.path().join("work");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let agent = ScriptedAgent::with_recorder(Vec::new(), Arc::clone(&seen));
    let core =
        TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).expect("init core");
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(Vec::new()));
    let cfg = LoopHostConfig::new(&slots_dir, dir.path().join("store"), &work_dir);
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init host");

    assert!(!host.handle_line("please copy hello").ok);
    assert!(!host.handle_line("/extend slot.copy_bounded add a checksum").ok);
    let seen = seen.lock().unwrap();
    assert!(seen.len() >= 2, "planner and proposer must both reach the agent");
    for req in seen.iter() {
        let wd = req.working_dir.as_deref().expect("agent turn needs a working_dir");
        assert!(wd.starts_with(&work_dir) && wd.is_dir(), "{}", wd.display());
    }
}

#[test]
fn offline_rejected_linked_slot_never_executes() {
    let dir = TempDirGuard::new("linked-reject");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(ScriptedAgent::new(Vec::new())))
        .expect("init core");
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(Vec::new()));
    let cfg = LoopHostConfig::new(&slots_dir, dir.path().join("store"), dir.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init host");

    let call = host.handle_line("/call pipeline.double_inc 21");
    assert!(!call.ok, "{}", call.output);
    assert_eq!(call.dispatch_status, None);
    assert!(call.output.contains("verification denied"), "{}", call.output);
    let slots = host.handle_line("/slots").output;
    let line = slots.lines().find(|l| l.contains("- pipeline.double_inc ")).expect("listed");
    assert!(!line.contains("linked(loaded)"), "{line}");
}

#[test]
fn offline_fail_closed_on_malformed_planner_and_denied_rewrite() {
    let dir = TempDirGuard::new("fail-closed");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let bad_copy = read_slot_bin(&format!(
        "slots/copy_bounded/bindings/{}/mut_wrong_result.bin",
        host_binding_dir()
    ));

    let agent = ScriptedAgent::new(vec![
        // 1. Malformed planner JSON -> safely degrades to Respond without touching pal::mem
        mock_resp(None, "KERVEX_ACTION: {broken json", None),
        // 2. Denied rewrite -> gate rejects every attempt; active gen remains gen-0!
        mock_resp(
            None,
            "KERVEX_ACTION: {\"action\":\"rewrite\",\"slot_id\":\"slot.copy_bounded\",\"objective\":\"try bad\"}",
            None,
        ),
        mock_resp(None, "bad bytes", Some(bad_copy)),
    ]);

    let core =
        TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).expect("init core");
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
    let cfg = LoopHostConfig::new(&slots_dir, dir.path().join("store"), dir.path().join("work"))
        .max_iterations(1);
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init host");

    let r1 = host.handle_line("Say something weird");
    assert!(r1.ok);
    assert_eq!(r1.action_taken, "respond");
    assert_eq!(
        host.core()
            .slot_status("slot.copy_bounded")
            .unwrap()
            .active_generation,
        GenerationId::BASELINE
    );

    let r2 = host.handle_line("Rewrite slot.copy_bounded with broken code");
    assert!(!r2.ok);
    assert_eq!(r2.action_taken, "rewrite");
    assert_eq!(
        host.core()
            .slot_status("slot.copy_bounded")
            .unwrap()
            .active_generation,
        GenerationId::BASELINE
    );

    // REPL remains completely healthy after denied rewrite
    let r3 = host.handle_line("/slots");
    assert!(r3.ok);
    assert!(r3.output.contains("slot.copy_bounded"));
}

#[test]
fn offline_planner_prefers_proposed_summary_over_jsonrpc_raw_output() {
    let dir = TempDirGuard::new("prefer-summary");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");

    let wire_transcript = "{\"id\":1,\"result\":{\"userAgent\":\"kervex\"}}\n\
                           {\"method\":\"configWarning\",\"params\":{\"message\":\"test\"}}";

    let agent = ScriptedAgent::new(vec![
        // Case 1: proposed_summary contains KERVEX_ACTION while raw_output starts with JSON-RPC frame
        SynthesisResponse {
            backend_kind: BackendKind::CodexAppServer,
            session_id: Some("codex-thread-1".to_string()),
            proposed_summary:
                "KERVEX_ACTION: {\"action\":\"respond\",\"message\":\"こんにちは！\"}".to_string(),
            raw_output: wire_transcript.to_string(),
            artifact_bytes: None,
            artifact_path: None,
            metadata: BTreeMap::new(),
        },
        // Case 2: proposed_summary is plain conversational text while raw_output starts with JSON-RPC frame
        SynthesisResponse {
            backend_kind: BackendKind::CodexAppServer,
            session_id: Some("codex-thread-1".to_string()),
            proposed_summary: "こんにちは！".to_string(),
            raw_output: wire_transcript.to_string(),
            artifact_bytes: None,
            artifact_path: None,
            metadata: BTreeMap::new(),
        },
    ]);

    let core =
        TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).expect("init core");
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
    let cfg = LoopHostConfig::new(&slots_dir, dir.path().join("store"), dir.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init host");

    let r1 = host.handle_line("こんにちは");
    assert!(r1.ok);
    assert_eq!(r1.action_taken, "respond");
    assert_eq!(r1.output, "こんにちは！");
    assert!(!r1.output.contains("userAgent"));
    assert!(!r1.output.contains("configWarning"));

    let r2 = host.handle_line("もう一度挨拶して");
    assert!(r2.ok);
    assert_eq!(r2.action_taken, "respond");
    assert_eq!(r2.output, "こんにちは！");
    assert!(!r2.output.contains("userAgent"));
    assert!(!r2.output.contains("configWarning"));
}

#[test]
fn offline_parse_loop_action_evolve_core_filters_forbidden_focus_files() {
    let raw = r#"KERVEX_ACTION: {"action":"evolve_core","goal":"Fix REPL UTF-8 backspace handling","focus_files":["src/loop_host.rs","src/twin.rs","src/bin/kervex-supervisor.rs","Cargo.toml","../escape.rs","tests/loop_host.rs","src/loop_host.rs"]}"#;
    let parsed = try_parse_loop_action(raw).expect("evolve_core action should parse");
    assert_eq!(
        parsed,
        LoopAction::EvolveCore {
            goal: "Fix REPL UTF-8 backspace handling".to_string(),
            focus_files: vec![
                PathBuf::from("src/loop_host.rs"),
                PathBuf::from("tests/loop_host.rs"),
            ],
        }
    );

    // Aliases ("evolve-core", "objective", "files") also work and drop forbidden entries
    let alias_raw = r#"{"action":"evolve-core","objective":"Improve status output","files":["src/main.rs","slots/copy_bounded/contract.toml"]}"#;
    let alias_parsed = try_parse_loop_action(alias_raw).expect("evolve-core alias should parse");
    assert_eq!(
        alias_parsed,
        LoopAction::EvolveCore {
            goal: "Improve status output".to_string(),
            focus_files: vec![PathBuf::from("src/main.rs")],
        }
    );

    // Missing or empty goal fails closed (returns None from try_parse_loop_action -> Respond)
    let empty_goal = r#"KERVEX_ACTION: {"action":"evolve_core","goal":"   "}"#;
    assert_eq!(try_parse_loop_action(empty_goal), None);
    assert!(matches!(
        parse_loop_action(empty_goal),
        LoopAction::Respond { .. }
    ));
}

#[test]
fn offline_natural_language_evolve_core_only_suggests_explicit_command() {
    let dir = TempDirGuard::new("nl-evolve-core");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let src_dir = dir.path().join("synthetic_src");
    let twin_dir = dir.path().join("twin_state");

    std::fs::create_dir_all(src_dir.join("src")).expect("mkdir src");
    std::fs::write(
        src_dir.join("Cargo.toml"),
        "[package]\nname = \"kervex\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
    )
    .expect("write Cargo.toml");
    std::fs::write(
        src_dir.join("src/loop_host.rs"),
        "// FOCUS_MARKER_LOOP_HOST_SENTINEL\npub fn repl_stub() {}\n",
    )
    .expect("write loop_host.rs");
    std::fs::write(src_dir.join("src/main.rs"), "fn main() {}\n").expect("write main.rs");

    let dummy_bin = dir.path().join("dummy_core.sh");
    std::fs::write(&dummy_bin, "#!/bin/sh\nexit 0\n").expect("write dummy bin");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dummy_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod dummy bin");
    }
    let _ = TwinSupervisor::init(&twin_dir, &dummy_bin, "init").expect("init twin supervisor");
    let twin_before = std::fs::read(twin_dir.join("twin_state.json")).unwrap();

    let seen = Arc::new(Mutex::new(Vec::<SynthesisRequest>::new()));
    let agent = ScriptedAgent::with_recorder(
        vec![
            // Turn 1: Natural-language planner routes to evolve_core with one valid + one forbidden focus file
            mock_resp(
                Some("plan-evolve-1"),
                r#"KERVEX_ACTION: {"action":"evolve_core","goal":"Fix REPL UTF-8 backspace","focus_files":["src/loop_host.rs","src/twin.rs"]}"#,
                None,
            ),
            // Poison response: a second call would show unauthorized CoreEvolver execution.
            mock_resp(
                Some("evolve-1"),
                r#"KERVEX_CORE_PATCH: {"summary":"illegal touch","edits":[{"path":"src/twin.rs","find":"x","replace":"y"}]}"#,
                None,
            ),
        ],
        Arc::clone(&seen),
    );

    let core =
        TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).expect("init core");
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
    let cfg = LoopHostConfig::new(
        &slots_dir,
        dir.path().join("store"),
        dir.path().join("work"),
    )
    .source_dir(&src_dir)
    .twin_state_dir(&twin_dir)
    .max_iterations(1);
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init host");

    let report = host.handle_line("日本語入力でBackspaceを押すとUTF-8エラーになるので直して");
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "NL must not call CoreEvolver"
    );
    assert!(report.ok);
    assert_eq!(report.action_taken, "respond");
    assert!(report.output.contains("/evolve-core"));
    assert!(!report.handoff_requested);
    assert!(!report.exit_requested);
    assert!(!dir.path().join("work/evolve_core").exists());
    assert_eq!(
        std::fs::read(twin_dir.join("twin_state.json")).unwrap(),
        twin_before
    );
    assert_eq!(
        std::fs::read_to_string(src_dir.join("src/loop_host.rs")).unwrap(),
        "// FOCUS_MARKER_LOOP_HOST_SENTINEL\npub fn repl_stub() {}\n"
    );

    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 1, "expected only planner call");
    assert_eq!(reqs[0].slot_id, "loop.planner");
    assert!(
        !reqs[0].prompt.contains("\"action\":\"evolve_core\""),
        "router must never advertise executable NL evolution"
    );
}

#[test]
fn offline_natural_language_evolve_core_fails_closed_without_twin_state() {
    let dir = TempDirGuard::new("nl-evolve-no-twin");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");

    let seen = Arc::new(Mutex::new(Vec::<SynthesisRequest>::new()));
    let agent = ScriptedAgent::with_recorder(
        vec![mock_resp(
            Some("plan-evolve-no-twin"),
            r#"KERVEX_ACTION: {"action":"evolve_core","goal":"Fix REPL UTF-8 backspace","focus_files":["src/loop_host.rs"]}"#,
            None,
        )],
        Arc::clone(&seen),
    );

    let core =
        TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).expect("init core");
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
    let cfg = LoopHostConfig::new(
        &slots_dir,
        dir.path().join("store"),
        dir.path().join("work"),
    );
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init host");

    let report = host.handle_line("REPLのバグを直して");
    assert!(report.ok);
    assert_eq!(report.action_taken, "respond");
    assert!(
        report.output.contains("/evolve-core"),
        "expected explicit command guidance, got: {}",
        report.output
    );

    let reqs = seen.lock().unwrap();
    assert_eq!(
        reqs.len(),
        1,
        "CoreEvolver must NOT be invoked when twin_state_dir is unconfigured"
    );
    assert!(
        !reqs[0].prompt.contains("\"action\":\"evolve_core\""),
        "router prompt must NOT advertise evolve_core when source_dir/twin_state_dir are unconfigured"
    );
}

#[test]
fn tty_ctrl_c_exits_without_dispatching_partial_line() {
    for input in [
        b"\x03".as_slice(),
        b"partial\x03\n",
        b"\xe3\x81\x03\n",
        b"partial\x1b[\x03\n",
        b"partial\x1bO\x03\n",
        b"partial\x1b\x03\n",
    ] {
        let mut out = Vec::new();
        assert_eq!(
            read_tty_line_from_bytes(&mut Cursor::new(input), &mut out).unwrap(),
            None
        );
    }
}

#[test]
fn evolve_core_suggestion_and_explicit_command_share_cwd_prerequisites() {
    assert!(std::env::current_dir()
        .unwrap()
        .join("Cargo.toml")
        .is_file());
    let dir = TempDirGuard::new("evolve-prerequisites");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut response = mock_resp(None, "not an action", None);
    // A stale/malicious planner may put the alias only in raw_output.
    response.raw_output = r#"{"action":"evolve-core","goal":"change core"}"#.into();
    let agent = ScriptedAgent::with_recorder(vec![response], Arc::clone(&seen));
    let core = TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).unwrap();
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
    let cfg = LoopHostConfig::new(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots"),
        dir.path().join("store"),
        dir.path().join("work"),
    )
    .twin_state_dir(dir.path().join("uninitialized-twin"));
    let mut host = AgentLoopHost::new(core, gate, cfg).unwrap();
    let report = host.handle_line("please change core");
    assert_eq!(report.action_taken, "respond");
    assert!(report.output.contains("/evolve-core"));
    assert!(!report.handoff_requested);
    assert!(!dir.path().join("work/evolve_core").exists());
    let requests = seen.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].prompt.contains("operator run /evolve-core"));
    drop(requests);
    let explicit = host.handle_line("/evolve-core explicitly authorized change");
    // Prerequisites resolved identically; the uninitialized twin is then denied
    // by CoreEvolver, not by a contradictory host eligibility guard.
    assert_eq!(explicit.action_taken, "evolve_core");
    assert!(explicit.output.contains("[DENIED]"), "{}", explicit.output);
    assert!(!explicit.output.contains("not configured"));
}

#[test]
fn offline_decode_line_bytes_utf8_safe_handles_cjk_del_empty_and_invalid_utf8() {
    // Valid Japanese UTF-8
    assert_eq!(decode_line_bytes_utf8_safe("あい\n".as_bytes()), "あい");

    // Single DEL / BS pops one complete multi-byte Japanese char
    let mut del_one = "あい".as_bytes().to_vec();
    del_one.push(0x7F);
    assert_eq!(decode_line_bytes_utf8_safe(&del_one), "あ");

    let mut bs_one = "漢字".as_bytes().to_vec();
    bs_one.extend_from_slice(&[0x08, b'\r', b'\n']);
    assert_eq!(decode_line_bytes_utf8_safe(&bs_one), "漢");

    // Deleting ALL Japanese characters + Return yields clean empty string
    let mut del_all = "あい".as_bytes().to_vec();
    del_all.extend_from_slice(&[0x7F, 0x7F, b'\n']);
    assert_eq!(decode_line_bytes_utf8_safe(&del_all), "");

    // Extra backspaces past start of line do not panic or corrupt
    let mut over_del = "あ".as_bytes().to_vec();
    over_del.extend_from_slice(&[0x7F, 0x7F, 0x7F, b'\n']);
    assert_eq!(decode_line_bytes_utf8_safe(&over_del), "");

    // Truncated/invalid UTF-8 bytes never panic or error
    assert_eq!(decode_line_bytes_utf8_safe(&[0xE3, 0x81, b'\n']), "");

    // Valid prefix + truncated multi-byte tail strips only the incomplete tail
    assert_eq!(
        decode_line_bytes_utf8_safe(&[0xE3, 0x81, 0x82, 0xE3, 0x81, b'\n']),
        "あ"
    );

    // Partial UTF-8 bytes followed by DEL cleanly removes the partial sequence
    assert_eq!(
        decode_line_bytes_utf8_safe(&[0xE3, 0x81, 0x82, 0xE3, 0x81, 0x7F, b'\n']),
        "あ"
    );

    // Invalid interior byte decodes lossily instead of failing
    assert_eq!(
        decode_line_bytes_utf8_safe(&[b'a', 0xFF, b'b', b'\n']),
        "a\u{FFFD}b"
    );
}

#[test]
fn offline_read_tty_line_from_bytes_single_backspace_cjk_and_controls() {
    // Display width checks
    assert_eq!(char_display_width('あ'), 2);
    assert_eq!(char_display_width('漢'), 2);
    assert_eq!(char_display_width('。'), 2);
    assert_eq!(char_display_width('！'), 2);
    assert_eq!(char_display_width('a'), 1);
    assert_eq!(char_display_width('ｱ'), 1); // halfwidth katakana is 1 column
    assert_eq!(char_display_width('\u{3099}'), 0); // combining dakuten is 0 columns

    // 1. "あい" + 1 Backspace (0x7f) + Return -> returns "あ" AND emits 2-column erase!
    let mut input = "あい".as_bytes().to_vec();
    input.extend_from_slice(&[0x7F, b'\r']);
    let mut out = Vec::new();
    let line = read_tty_line_from_bytes(&mut Cursor::new(input), &mut out).expect("read tty line");
    assert_eq!(line.as_deref(), Some("あ"));
    let mut expected_out = "あい".as_bytes().to_vec();
    expected_out.extend_from_slice(b"\x08\x08  \x08\x08\n");
    assert_eq!(out, expected_out);

    // 2. "あい" + 2 Backspaces + Return -> returns "" cleanly with two 2-column erases!
    let mut input = "あい".as_bytes().to_vec();
    input.extend_from_slice(&[0x7F, 0x7F, b'\n']);
    let mut out = Vec::new();
    let line = read_tty_line_from_bytes(&mut Cursor::new(input), &mut out).expect("read tty line");
    assert_eq!(line.as_deref(), Some(""));
    let mut expected_out = "あい".as_bytes().to_vec();
    expected_out.extend_from_slice(b"\x08\x08  \x08\x08\x08\x08  \x08\x08\n");
    assert_eq!(out, expected_out);

    // 3. Extra Backspaces at empty line do not over-erase
    let mut input = "あ".as_bytes().to_vec();
    input.extend_from_slice(&[0x7F, 0x7F, 0x7F, b'\r']);
    let mut out = Vec::new();
    let line = read_tty_line_from_bytes(&mut Cursor::new(input), &mut out).expect("read tty line");
    assert_eq!(line.as_deref(), Some(""));
    let mut expected_out = "あ".as_bytes().to_vec();
    expected_out.extend_from_slice(b"\x08\x08  \x08\x08\n");
    assert_eq!(out, expected_out);

    // 4. ASCII "ab" + 1 Backspace -> emits 1-column erase ("\x08 \x08")
    let mut out = Vec::new();
    let line =
        read_tty_line_from_bytes(&mut Cursor::new(b"ab\x7f\r".as_slice()), &mut out).expect("tty");
    assert_eq!(line.as_deref(), Some("a"));
    assert_eq!(out, b"ab\x08 \x08\n");

    // 5. Ctrl-U clears entire CJK line (4 columns) cleanly
    let mut input = "あい".as_bytes().to_vec();
    input.push(0x15);
    input.extend_from_slice(b"ok\r");
    let mut out = Vec::new();
    let line = read_tty_line_from_bytes(&mut Cursor::new(input), &mut out).expect("tty ctrl-u");
    assert_eq!(line.as_deref(), Some("ok"));
    let mut expected_out = "あい".as_bytes().to_vec();
    expected_out.extend_from_slice(b"\x08\x08\x08\x08    \x08\x08\x08\x08ok\n");
    assert_eq!(out, expected_out);

    // 6. Ctrl-D on empty line returns EOF (None); on non-empty line is ignored
    let mut out = Vec::new();
    assert_eq!(
        read_tty_line_from_bytes(&mut Cursor::new([0x04]), &mut out).expect("ctrl-d eof"),
        None
    );
    let mut out = Vec::new();
    assert_eq!(
        read_tty_line_from_bytes(&mut Cursor::new(b"a\x04b\r".as_slice()), &mut out)
            .expect("ctrl-d non-empty")
            .as_deref(),
        Some("ab")
    );

    // 7. Escape sequences (arrows / delete / SS3) and truncated UTF-8 never crash or corrupt
    let mut input = b"\x1b[A\x1b[3~\x1bOA".to_vec();
    input.extend_from_slice("日本語".as_bytes());
    input.push(b'\r');
    let mut out = Vec::new();
    assert_eq!(
        read_tty_line_from_bytes(&mut Cursor::new(input), &mut out)
            .expect("escape seq")
            .as_deref(),
        Some("日本語")
    );

    // Truncated UTF-8 followed immediately by '\n' does NOT swallow '\n'
    let mut out = Vec::new();
    assert_eq!(
        read_tty_line_from_bytes(&mut Cursor::new([0xE3, 0x81, b'\n']), &mut out)
            .expect("truncated utf8")
            .as_deref(),
        Some("")
    );
}

#[test]
fn offline_run_repl_survives_piped_invalid_utf8_and_japanese_backspace() {
    let dir = TempDirGuard::new("repl-invalid-utf8");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let core = TrustedCore::new(dir.path().join("state")).expect("init core");
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
    let cfg = LoopHostConfig::new(&slots_dir, dir.path().join("store"), dir.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init loop host");

    // Raw bytes: truncated Japanese UTF-8 + newline, Japanese deleted completely + newline,
    // invalid 0xFF/0xFE bytes + newline (empty after slash? no -> send /slots with DEL then /quit!)
    let mut script = Vec::new();
    script.extend_from_slice(&[0xE3, 0x81, b'\n']); // truncated UTF-8 -> empty line (no-op!)
    script.extend_from_slice("あい".as_bytes());
    script.extend_from_slice(&[0x7F, 0x7F, b'\n']); // deleted all Japanese chars -> empty line (no-op!)
    script.extend_from_slice(b"/slots");
    script.extend_from_slice("あ".as_bytes());
    script.extend_from_slice(&[0x7F, b'\n']); // "/slotsあ\x7f\n" -> "/slots"
    script.extend_from_slice(b"/quit\n");

    let mut out = Vec::new();
    host.run_repl(Cursor::new(script), &mut out)
        .expect("run_repl must NOT fail on invalid UTF-8 bytes");

    let text = String::from_utf8(out).expect("utf8 output");
    assert!(text.contains("slot.copy_bounded"));
    assert!(text.contains("Goodbye."));
}

#[test]
fn offline_turn_panic_is_caught_keeps_session_alive_and_exposes_last_panic() {
    let dir = TempDirGuard::new("turn-panic-catch");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");

    let seen = Arc::new(Mutex::new(Vec::<SynthesisRequest>::new()));
    let agent = ScriptedAgent::with_recorder(
        vec![mock_resp(
            Some("after-panic"),
            "KERVEX_ACTION: {\"action\":\"respond\",\"message\":\"I see the panic\"}",
            None,
        )],
        Arc::clone(&seen),
    );

    let core =
        TrustedCore::with_backend(dir.path().join("state"), Box::new(agent)).expect("init core");
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
    let cfg = LoopHostConfig::new(&slots_dir, dir.path().join("store"), dir.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init host");

    assert_eq!(host.last_panic(), None);

    // Inject a real panic inside a guarded turn
    let panic_rep = host.run_guarded_turn(|_| {
        panic!("byte index 1 is not a char boundary");
    });
    assert!(!panic_rep.ok);
    assert_eq!(panic_rep.action_taken, "recovered_panic");
    assert!(!panic_rep.exit_requested);
    assert!(panic_rep.output.contains("[RECOVERED PANIC]"));
    assert!(panic_rep
        .output
        .contains("byte index 1 is not a char boundary"));
    assert_eq!(
        host.last_panic(),
        Some("byte index 1 is not a char boundary")
    );

    // Subsequent operator turn succeeds cleanly (session stayed alive!)
    let slots_rep = host.handle_line_guarded("/slots");
    assert!(slots_rep.ok);
    assert!(slots_rep.output.contains("slot.copy_bounded"));

    // Subsequent natural-language turn surfaces [Last Recovered Core Panic] to the planner
    let nl_rep = host.handle_line_guarded("直前のパニックを直して");
    assert!(nl_rep.ok);
    assert_eq!(nl_rep.action_taken, "respond");

    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(
        reqs[0].prompt.contains("[Last Recovered Core Panic]"),
        "router prompt must include [Last Recovered Core Panic]"
    );
    assert!(
        reqs[0]
            .prompt
            .contains("byte index 1 is not a char boundary"),
        "router prompt must surface exact last_panic text"
    );
}

struct FaultyFirstReadBuf {
    failed_once: bool,
    inner: Cursor<Vec<u8>>,
}

impl Read for FaultyFirstReadBuf {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl BufRead for FaultyFirstReadBuf {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if !self.failed_once {
            self.failed_once = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stream did not contain valid UTF-8",
            ));
        }
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.inner.consume(amt);
    }
}

#[test]
fn offline_repl_recovers_from_invalid_data_read_error() {
    let dir = TempDirGuard::new("repl-invalid-data-recover");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let core = TrustedCore::new(dir.path().join("state")).expect("init core");
    let gate = VerificationGate::from_driver(MockShaDriver::accepting(vec![]));
    let cfg = LoopHostConfig::new(&slots_dir, dir.path().join("store"), dir.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init loop host");

    let reader = FaultyFirstReadBuf {
        failed_once: false,
        inner: Cursor::new(b"/slots\n/quit\n".to_vec()),
    };
    let mut out = Vec::new();
    host.run_repl(reader, &mut out)
        .expect("REPL must recover from InvalidData read error");

    let text = String::from_utf8(out).expect("utf8 output");
    assert!(
        text.contains("[RECOVERED INPUT ERROR]"),
        "expected [RECOVERED INPUT ERROR] banner:\n{text}"
    );
    assert!(text.contains("slot.copy_bounded"));
    assert!(text.contains("Goodbye."));
}

// ---------------------------------------------------------------------------
// 2. Real Live `mukoz` E2E Test
// ---------------------------------------------------------------------------

#[test]
fn live_mukoz_loop_host_natural_language_auto_heal_slot_surgery() {
    let mukoz_bin = find_live_mukoz_bin().expect("live mukoz binary required; set MUKOZ_BIN");

    let tmp = TempDirGuard::new("live-loop-surgery");
    let temp_slots = tmp.path().join("slots");
    copy_dir_recursive(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/slot_surgery"),
        &temp_slots.join("slot_surgery"),
    );

    let store_dir = tmp.path().join("mukoz_store");
    let state_dir = tmp.path().join("core_state");
    let work_dir = tmp.path().join("work");

    let gate = VerificationGate::with_cli(CliMukozDriver::with_binary(&mukoz_bin));
    let qual = gate
        .ensure_qualified(host_isa(), &store_dir)
        .expect("live mukoz qualify");
    assert!(qual.passed);

    let bad_base = read_slot_bin(&format!(
        "slots/slot_surgery/bindings/{}/base.bin",
        host_binding_dir()
    ));
    let good_slot = read_slot_bin(&format!(
        "slots/slot_surgery/bindings/{}/good_slot.bin",
        host_binding_dir()
    ));

    let agent = ScriptedAgent::new(vec![
        // Planner routes natural-language instruction to Dispatch (auto_heal=true)
        mock_resp(
            Some("live-plan"),
            "KERVEX_ACTION: {\"action\":\"dispatch\",\"slot_id\":\"slot.xor_transform\",\"input\":\"kervex\",\"auto_heal\":true}",
            None,
        ),
        // Auto-heal turn 1: unpatched base.bin -> REAL mukoz REJECT + show --disasm + shrink
        mock_resp(Some("live-rw"), "try base", Some(bad_base)),
        // Auto-heal turn 2: good_slot.bin -> REAL mukoz ACCEPT_WITHIN_SCOPE -> W^X promote -> live dispatch!
        mock_resp(
            Some("live-rw"),
            &format!("```hex\n{}\n```", hex_encode(&good_slot)),
            None,
        ),
    ]);

    let core = TrustedCore::with_backend(&state_dir, Box::new(agent)).expect("init core");
    let cfg = LoopHostConfig::new(&temp_slots, &store_dir, &work_dir).max_iterations(3);
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init live loop host");

    let report = host.handle_line("Apply XOR transform to 'kervex' using slot.xor_transform");
    assert!(report.ok, "live auto-heal failed: {}", report.output);
    assert_eq!(report.action_taken, "auto_heal_dispatch");
    assert_eq!(report.promoted_generation, Some(1));
    assert_eq!(report.dispatch_status, Some(6));
    assert_eq!(report.dispatch_output.as_deref(), Some(b"dj}yjw".as_slice()));
}

/// Rust line editor whose width calls are counted.
struct CountingEditor {
    width_calls: usize,
}

impl TtyEditBackend for CountingEditor {
    fn char_width(&mut self, ch: char) -> usize {
        self.width_calls += 1;
        char_display_width(ch)
    }

    fn edit_step(&mut self, chars: &[char], cursor: usize, op: u8, arg: u32) -> (Vec<char>, usize) {
        rust_line_editor_step(chars, cursor, op, arg)
    }
}

/// Minimal VT100 screen: autowrap with pending wrap, wide chars that do not fit
/// wrap to the next row, BS, CR, LF, CUU/CUD/CUF and ED (erase below).
struct VirtualTerminal {
    cols: usize,
    rows: Vec<Vec<Option<char>>>,
    row: usize,
    col: usize,
    pending_wrap: bool,
}

impl VirtualTerminal {
    fn new(cols: usize, prompt: &str) -> Self {
        let mut vt = Self { cols, rows: vec![vec![None; cols]], row: 0, col: 0, pending_wrap: false };
        for ch in prompt.chars() {
            vt.put(ch);
        }
        vt
    }

    fn ensure_row(&mut self) {
        while self.rows.len() <= self.row {
            self.rows.push(vec![None; self.cols]);
        }
    }

    fn put(&mut self, ch: char) {
        let w = char_display_width(ch);
        if w == 0 {
            return;
        }
        if self.pending_wrap || self.col + w > self.cols {
            self.row += 1;
            self.col = 0;
            self.pending_wrap = false;
        }
        self.ensure_row();
        self.rows[self.row][self.col] = Some(ch);
        if w == 2 {
            self.rows[self.row][self.col + 1] = Some('\0');
        }
        self.col += w;
        if self.col == self.cols {
            self.col = self.cols - 1;
            self.pending_wrap = true;
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let mut it = text.chars().peekable();
        while let Some(ch) = it.next() {
            match ch {
                '\r' => {
                    self.col = 0;
                    self.pending_wrap = false;
                }
                '\n' => {
                    self.row += 1;
                    self.col = 0;
                    self.pending_wrap = false;
                    self.ensure_row();
                }
                '\x08' => {
                    self.pending_wrap = false;
                    self.col = self.col.saturating_sub(1);
                }
                '\x1b' => {
                    assert_eq!(it.next(), Some('['));
                    let mut n = String::new();
                    while it.peek().is_some_and(|c| c.is_ascii_digit()) {
                        n.push(it.next().unwrap());
                    }
                    let n: usize = n.parse().unwrap_or(1);
                    self.pending_wrap = false;
                    match it.next().unwrap() {
                        'A' => self.row -= n,
                        'B' => self.row += n,
                        'C' => self.col = (self.col + n).min(self.cols - 1),
                        'J' => {
                            for c in self.col..self.cols {
                                self.rows[self.row][c] = None;
                            }
                            self.rows.truncate(self.row + 1);
                        }
                        other => panic!("unexpected CSI {other}"),
                    }
                }
                c => self.put(c),
            }
        }
    }

    /// Text after the prompt, read row by row (blank and erased cells skipped).
    fn line_text(&self, prompt_cols: usize) -> String {
        let mut out = String::new();
        for (r, row) in self.rows.iter().enumerate() {
            let start = if r == 0 { prompt_cols } else { 0 };
            out.extend(row[start..].iter().flatten().filter(|c| **c != '\0' && **c != ' '));
        }
        out
    }
}

#[test]
fn offline_editor_redraw_keeps_wrapped_lines_and_cursor_consistent() {
    const PROMPT: &str = "kervex> ";
    let keys: [&[u8]; 10] = [
        b"a", b"b", "あ".as_bytes(), b"\x1b[D", b"\x1b[C", b"\x01", b"\x05", b"\x7f", b"\x1b[3~", b"\x15",
    ];
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for cols in [10usize, 11, 13] {
        for _ in 0..300 {
            let mut input = Vec::new();
            for _ in 0..24 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                // Bias towards typing so lines regularly span several rows.
                let k = (seed % 16) as usize;
                input.extend_from_slice(keys[if k >= keys.len() { k % 3 } else { k }]);
            }
            // A marker typed last lands at the cursor, so screen == line also
            // proves the real cursor matched the logical one.
            input.extend_from_slice(b"Z");
            let layout = TtyLayout { prompt_cols: PROMPT.len(), term_cols: cols };
            let mut out = Vec::new();
            let mut editor = CountingEditor { width_calls: 0 };
            let line = read_tty_line_with_editor(&mut Cursor::new(&input), &mut out, &mut editor, layout)
                .unwrap()
                .unwrap();
            let mut vt = VirtualTerminal::new(cols, PROMPT);
            vt.feed(&out);
            assert_eq!(vt.line_text(PROMPT.len()), line, "cols={cols} input={:?} out={:?}", String::from_utf8_lossy(&input), String::from_utf8_lossy(&out));
            // Widths are memoized per line read: one call per distinct character.
            assert!(editor.width_calls <= 4, "width calls {}", editor.width_calls);

            // Enter leaves the cursor below the whole wrapped line.
            let mut enter = input.clone();
            enter.push(b'\r');
            let mut out = Vec::new();
            read_tty_line_with_editor(&mut Cursor::new(&enter), &mut out, &mut CountingEditor { width_calls: 0 }, layout)
                .unwrap();
            let mut vt = VirtualTerminal::new(cols, PROMPT);
            vt.feed(&out);
            assert_eq!((vt.row, vt.col), (vt.rows.len() - 1, 0), "cols={cols} input={enter:?}");
        }
    }
}
