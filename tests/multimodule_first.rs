//! End-to-end integration tests for Multi-Module-First `AgentLoopHost`
//! (`src/loop_host.rs`, `src/rewrite.rs`, `src/linked.rs`).
//!
//! Covers:
//! 1. `SlotCatalog::discover("slots")` discovers `pipeline.double_inc` as a linked
//!    multi-module slot with `modules = ["main", "transform"]`, `entry_symbol = "main.run"`,
//!    and `import_table_addr = Some(0x80_000f_0000)` on macOS (`Some(0x000f_0000)` on Linux).
//! 2. REPL `/slots` displays linked module metadata + per-module SHA-256 prefixes and
//!    `/call pipeline.double_inc 21` executes natively on host CPU -> `43`.
//! 3. Natural-language `KERVEX_ACTION: {"action":"rewrite","slot_id":"pipeline.double_inc",
//!    "module":"transform","objective":"triple input","verify_input":"21"}` invokes
//!    `SelfRewritingLoop::run_module`, logs `VerificationRecorded`, hot-swaps `"transform"`
//!    live into `LinkedAssembly` without touching `"main"`, and dispatches `main.run(21)` -> `64`!
//! 4. Live `mukoz` E2E (skips gracefully only if `mukoz` unavailable in strict sandbox;
//!    runs in full with `../mukoz`): Turn 1 emits `mut_bad_transform.bin` -> REAL `mukoz`
//!    returns `REJECT` (`blame=callee`) -> Turn 2 receives blame feedback & emits
//!    `transform.bin` -> REAL `mukoz check --gate` returns `ACCEPT_WITHIN_SCOPE` ->
//!    `AgentLoopHost` hot-swaps `"transform"` live -> native execution `main.run(21)` -> `43`!

use kervex::agent::{
    AgentBackend, AgentError, BackendCapabilities, BackendHealth, BackendKind, SynthesisRequest,
    SynthesisResponse,
};
use kervex::core::TrustedCore;
use kervex::gate::{
    CliMukozDriver, DriverCheckOutput, DriverCheckRequest, GateError, MukozDriver, VerificationGate,
};
use kervex::journal::{hex_encode, sha256_hex, JournalEvent};
use kervex::loop_host::{AgentLoopHost, LoopHostConfig, SlotCatalog};
use kervex::pal;
use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
mod common;
use common::find_live_mukoz_bin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);
static LINKED_FIXED_LAYOUT_LOCK: Mutex<()> = Mutex::new(());

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-mmf-e2e-{}-{}-{}",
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

fn expected_host_import_table_addr() -> u64 {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        0x80_000f_0000
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        0x000f_0000
    }
}

/// Native machine code computing `f(x) = 3 * x` (`u64 -> u64`) for live `transform` hot-swap.
fn triple_transform_bytes() -> Vec<u8> {
    #[cfg(target_arch = "aarch64")]
    {
        // add x0, x0, x0, lsl #1 ; ret
        vec![0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6]
    }
    #[cfg(target_arch = "x86_64")]
    {
        // lea rax, [rdi + rdi*2] ; ret
        vec![0x48, 0x8d, 0x04, 0x7f, 0xc3]
    }
}

fn read_repo_file(rel: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

// ---------------------------------------------------------------------------
// Scripted Mock Agent & Linked-Module Mock Gate Driver
// ---------------------------------------------------------------------------

struct ScriptedAgent {
    responses: Mutex<Vec<SynthesisResponse>>,
    seen_requests: Option<Arc<Mutex<Vec<SynthesisRequest>>>>,
}

impl ScriptedAgent {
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
        BackendKind::Custom("mmf-mock".to_string())
    }

    fn name(&self) -> &str {
        "Multi-Module Mock Agent"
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
                backend: "mmf-mock".to_string(),
                detail: "no scripted responses left".to_string(),
            });
        }
        Ok(q.remove(0))
    }
}

fn mock_resp(session: Option<&str>, text: &str, bytes: Option<Vec<u8>>) -> SynthesisResponse {
    SynthesisResponse {
        backend_kind: BackendKind::Custom("mmf-mock".to_string()),
        session_id: session.map(str::to_string),
        proposed_summary: text.to_string(),
        raw_output: text.to_string(),
        artifact_bytes: bytes,
        artifact_path: None,
        metadata: BTreeMap::new(),
    }
}

/// Reports what mukoz reports for the requested module set (composite digest over the
/// manifest's modules with `--module` overrides; plain digest for a standalone suite),
/// accepting unless the candidate for `accepted_module` differs from `accepted_sha`.
struct MockLinkedModuleDriver {
    accepted_module: String,
    accepted_sha: String,
    /// Every check, in order.
    checks: Arc<Mutex<Vec<CheckSeen>>>,
    /// Swap the candidate file during the full standalone monitor check (TOCTOU probe).
    tamper_monitor: bool,
}

/// A check's suite and its `--module` override names.
type CheckSeen = (PathBuf, Vec<String>);

impl MukozDriver for MockLinkedModuleDriver {
    fn name(&self) -> &str {
        "mock-linked-module-driver"
    }

    fn platform_probe(&self, _store: &Path) -> Result<String, GateError> {
        Ok("{\"host\":\"mock\"}".to_string())
    }

    fn platform_qualify(&self, isa: &str, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"isa\":\"{isa}\",\"passed\":true}}"))
    }

    fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
        self.checks.lock().unwrap().push((
            req.suite.clone(),
            req.modules.iter().map(|(name, _)| name.clone()).collect(),
        ));
        let candidate = req
            .modules
            .iter()
            .find(|(n, _)| n == &self.accepted_module)
            .map(|(_, path)| path)
            .or(req.artifact.as_ref());
        let accepted = candidate.is_none_or(|path| {
            sha256_hex(&std::fs::read(path).expect("read candidate")) == self.accepted_sha
        });
        let (artifact_path, digest, artifact_bytes, modules) =
            match common::linked_scope(&req.suite, &req.modules) {
                Some(scope) if req.artifact.is_none() => (
                    scope.artifact_path,
                    scope.composite,
                    scope.artifact_bytes,
                    scope.modules_json,
                ),
                _ => {
                    let path = req.artifact.clone().expect("standalone check needs --artifact");
                    if self.tamper_monitor && !req.fail_fast {
                        std::fs::write(&path, b"tampered after the linked check").unwrap();
                    }
                    let bytes = std::fs::read(&path).expect("read artifact");
                    (path, sha256_hex(&bytes), bytes.len(), String::new())
                }
            };
        let target = pal::target_info().mukoz_routine_target;
        let cd = sha256_hex(b"linked-contract");
        let bd = sha256_hex(b"linked-binding");
        let sd = sha256_hex(b"linked-suite");

        let (exit_code, admission, reasons, findings, failed) = if accepted {
            (0, "ACCEPT_WITHIN_SCOPE", "[]", "[]", 0)
        } else {
            (
                11,
                "REJECT",
                "[\"monitor violation in transform.apply\"]",
                "[{\"counterexample_id\":\"cex-mmf-1\",\"property\":\"monitor.transform.apply\",\"case_id\":\"case-0\",\"reason\":\"callee violated contract\",\"blame\":\"callee\"}]",
                1,
            )
        };

        let data_json = format!(
            "{{\
              \"run_id\":\"run-mmf-mock\",\
              \"assessment\":{{\
                \"admission\":\"{admission}\",\
                \"release_authorized\":false,\
                \"reasons\":{reasons},\
                \"limitations\":[],\
                \"scope\":{{\
                  \"contract\":\"pipeline.double_inc\",\
                  \"binding\":\"pipeline.double_inc@host\",\
                  \"contract_digest\":\"{cd}\",\
                  \"binding_digest\":\"{bd}\",\
                  \"suite_digest\":\"{sd}\",\
                  \"evaluator\":\"emulated\",\
                  \"target\":\"{target}\",\
                  \"artifact\":{{\"path\":\"{}\",\"digest\":\"{digest}\",\"bytes\":{artifact_bytes}}},\
                  \"modules\":[{modules}],\
                  \"input_summary\":{{\"input.n\":{{\"type\":\"bv64\",\"min\":\"0x0\",\"max\":\"0xffff\"}}}},\
                  \"cases_planned\":64,\
                  \"cases_completed\":64,\
                  \"cases_failed\":{failed},\
                  \"cases_skipped\":0\
                }}\
              }},\
              \"claims\":[],\
              \"findings\":{findings}\
            }}",
            artifact_path.display(),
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
        id: &str,
        _budget: Option<usize>,
        _store: &Path,
    ) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\",\"shrunk\":true}}"))
    }

    fn replay(
        &self,
        id: &str,
        _artifact: Option<&Path>,
        _store: &Path,
    ) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\",\"passed\":true}}"))
    }

    fn sfi_check(&self, _artifact: &Path, _profile: Option<&str>) -> Result<String, GateError> {
        Ok("{\"allowed\":true}".to_string())
    }
}

// ---------------------------------------------------------------------------
// Test 1: SlotCatalog::discover Discovers pipeline.double_inc as Linked Slot
// ---------------------------------------------------------------------------

#[test]
fn test_1_discover_detects_linked_pipeline_modules_entry_and_import_table() {
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let catalog =
        SlotCatalog::discover(&slots_dir, pal::target_info().pal_id).expect("discover slots");

    let linked = catalog
        .get("pipeline.double_inc")
        .expect("pipeline.double_inc discovered");
    assert!(linked.link_path.as_deref().is_some_and(Path::is_file));
    assert_eq!(linked.entry_symbol.as_deref(), Some("main.run"));
    assert_eq!(
        linked.link_modules,
        vec!["main".to_string(), "transform".to_string()]
    );
    assert_eq!(
        linked.import_table_addr,
        Some(expected_host_import_table_addr())
    );
    assert!(linked
        .imports_summary
        .iter()
        .any(|s| s.contains("transform.apply")));

    // Single-module slots stay non-linked
    let cb = catalog.get("slot.copy_bounded").expect("copy_bounded");
    assert_eq!(cb.link_path, None);
    assert_eq!(cb.entry_symbol, None);
    assert!(cb.link_modules.is_empty());
}

// ---------------------------------------------------------------------------
// Test 2: REPL /slots Shows Linked Details & /call Executes Natively (-> 43)
// ---------------------------------------------------------------------------

#[test]
fn test_2_repl_slots_and_call_execute_linked_pipeline_natively() {
    let _fixed_layout_guard = LINKED_FIXED_LAYOUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let tmp = TempDirGuard::new("t2-repl-linked-call");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let core = TrustedCore::new(tmp.path().join("state")).expect("init core");
    let gate = VerificationGate::with_cli(CliMukozDriver::from_env_or_default());
    let cfg = LoopHostConfig::new(&slots_dir, tmp.path().join("store"), tmp.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init host");

    let script = "/slots\n/call pipeline.double_inc 21\n/slots\n/quit\n";
    let mut out = Vec::new();
    host.run_repl(Cursor::new(script.as_bytes()), &mut out)
        .expect("run_repl");

    let text = String::from_utf8(out).expect("utf8 output");
    assert!(
        text.contains("type=linked") && text.contains("entry=main.run"),
        "expected linked metadata in /slots:\n{text}"
    );
    let expected_addr = format!("{:#x}", expected_host_import_table_addr());
    assert!(
        text.contains(&expected_addr),
        "expected import_table={expected_addr} in /slots:\n{text}"
    );
    assert!(
        text.contains("main(") && text.contains("transform("),
        "expected per-module SHA prefixes in /slots:\n{text}"
    );
    assert!(
        text.contains("[linked] pipeline.double_inc::main.run(21) -> 43"),
        "expected native linked execution result 43:\n{text}"
    );
    assert!(
        text.contains("type=linked(loaded)") && text.contains("dispatches=1"),
        "expected loaded state and dispatch counter after /call:\n{text}"
    );
}

// ---------------------------------------------------------------------------
// Test 3: NL Targeted Module Rewrite -> Live Hot-Swap -> main.run(21) == 64
// ---------------------------------------------------------------------------

#[test]
fn test_3_natural_language_targeted_module_rewrite_hot_swaps_live_to_64() {
    let _fixed_layout_guard = LINKED_FIXED_LAYOUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let tmp = TempDirGuard::new("t3-nl-module-hotswap");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");

    let main_bytes = read_repo_file(&format!(
        "slots/linked_pipeline/bindings/{}/main.bin",
        host_binding_dir()
    ));
    let main_sha = sha256_hex(&main_bytes);
    let main_prefix = &main_sha[..12];

    let triple_bytes = triple_transform_bytes();
    let triple_sha = sha256_hex(&triple_bytes);
    let triple_prefix = &triple_sha[..12];

    let seen = Arc::new(Mutex::new(Vec::<SynthesisRequest>::new()));
    let agent = ScriptedAgent::with_recorder(
        vec![
            // Turn 1: Planner routes NL instruction to targeted module rewrite on `transform`
            mock_resp(
                Some("plan-mmf"),
                r#"KERVEX_ACTION: {"action":"rewrite","slot_id":"pipeline.double_inc","module":"transform","objective":"triple input","verify_input":"21"}"#,
                None,
            ),
            // Turn 2: Synthesis emits verified `3*x` raw machine code for `transform`
            mock_resp(
                Some("rw-mmf"),
                &format!("KERVEX_ARTIFACT_HEX: {}", hex_encode(&triple_bytes)),
                None,
            ),
        ],
        Arc::clone(&seen),
    );

    let core =
        TrustedCore::with_backend(tmp.path().join("state"), Box::new(agent)).expect("init core");
    let checks = Arc::new(Mutex::new(Vec::new()));
    let gate = VerificationGate::from_driver(MockLinkedModuleDriver {
        accepted_module: "transform".to_string(),
        accepted_sha: triple_sha.clone(),
        checks: Arc::clone(&checks),
        tamper_monitor: false,
    });
    // `--optimize` is a no-op for module rewrites rather than a failure.
    let cfg = LoopHostConfig::new(&slots_dir, tmp.path().join("store"), tmp.path().join("work"))
        .max_iterations(2)
        .enable_optimize(true);
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init host");

    // Baseline call before rewrite: 2 * 21 + 1 = 43
    let before = host.handle_line("/call pipeline.double_inc 21");
    assert!(before.ok);
    assert_eq!(before.dispatch_status, Some(43));

    // Natural-language targeted module rewrite -> hot-swap -> live verify_input=21 -> 64!
    let report = host.handle_line("Update transform in pipeline.double_inc to triple the input");
    assert!(report.ok, "linked module rewrite failed: {}", report.output);
    assert_eq!(report.action_taken, "rewrite");
    assert_eq!(report.dispatch_status, Some(64));
    assert_eq!(report.dispatch_output.as_deref(), Some(b"64".as_slice()));
    assert!(report.output.contains("[HOT-SWAPPED]"));
    assert!(report.output.contains("module 'transform'"));
    assert!(report.output.contains(triple_prefix));
    assert!(report.output.contains("-> 64"));

    // The candidate was verified together with the live `main` (pinned via `--module`)
    // and against the transform's monitored leaf suite.
    let checks = checks.lock().unwrap().clone();
    let linked_suite = host.catalog().get("pipeline.double_inc").unwrap().suite_path.clone();
    let monitor = slots_dir.join(format!("linked_pipeline/transform/suite.{}.toml", host_isa()));
    assert!(
        checks.iter().any(|(suite, mods)| *suite == linked_suite
            && mods.contains(&"transform".to_string())
            && mods.contains(&"main".to_string())),
        "{checks:?}"
    );
    assert!(checks.iter().any(|(suite, _)| *suite == monitor), "{checks:?}");

    // Verify `main` module stayed untouched while `transform` updated in `/slots`
    let slots_out = host.handle_line("/slots").output;
    assert!(
        slots_out.contains(&format!("main({main_prefix}..)")),
        "main SHA must remain untouched:\n{slots_out}"
    );
    assert!(
        slots_out.contains(&format!("transform({triple_prefix}..)")),
        "transform SHA must reflect hot-swapped triple bytes:\n{slots_out}"
    );

    // Verify AuditJournal recorded VerificationRecorded for the hot-swapped module
    let has_verif = host.core().journal().records().iter().any(|r| {
        matches!(
            &r.event,
            JournalEvent::VerificationRecorded {
                slot_id,
                artifact_sha256,
                admission,
                ..
            } if slot_id == "pipeline.double_inc"
                && artifact_sha256 == &triple_sha
                && admission == "ACCEPT_WITHIN_SCOPE"
        )
    });
    assert!(
        has_verif,
        "AuditJournal must log VerificationRecorded for hot-swapped module"
    );

    // Verify router prompt advertised Multi-Module-First strategy and module prompt included import table
    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert!(reqs[0].prompt.contains("Multi-Module-First"));
    assert!(reqs[0].prompt.contains("modules=[main, transform]"));
    assert!(reqs[1]
        .prompt
        .contains("Multi-Module Composition (mukoz.link/1)"));
}

#[test]
fn module_rewrite_monitor_verdict_must_cover_the_returned_bytes() {
    let _fixed_layout_guard = LINKED_FIXED_LAYOUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let tmp = TempDirGuard::new("monitor-toctou");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let triple = triple_transform_bytes();
    let agent = ScriptedAgent::with_recorder(
        vec![mock_resp(Some("rw"), &format!("KERVEX_ARTIFACT_HEX: {}", hex_encode(&triple)), None)],
        Arc::new(Mutex::new(Vec::new())),
    );
    let core = TrustedCore::with_backend(tmp.path().join("state"), Box::new(agent)).expect("core");
    let gate = VerificationGate::from_driver(MockLinkedModuleDriver {
        accepted_module: "transform".to_string(),
        accepted_sha: sha256_hex(&triple),
        checks: Arc::new(Mutex::new(Vec::new())),
        tamper_monitor: true,
    });
    let cfg = LoopHostConfig::new(&slots_dir, tmp.path().join("store"), tmp.path().join("work"))
        .max_iterations(1);
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("host");

    let report = host.handle_line("/rewrite pipeline.double_inc --module transform triple");
    assert!(!report.ok, "{}", report.output);
    assert!(report.output.contains("monitor artifact"), "{}", report.output);
    assert_eq!(host.handle_line("/call pipeline.double_inc 21").dispatch_status, Some(43));
}

// ---------------------------------------------------------------------------
// Test 4: Live `mukoz` E2E — Blame Repair -> Hot-Swap -> Native Execution (43)
// ---------------------------------------------------------------------------

#[test]
fn test_4_live_mukoz_blame_repair_and_live_hotswap_native_exec() {
    let _fixed_layout_guard = LINKED_FIXED_LAYOUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mukoz_bin = find_live_mukoz_bin().expect("live mukoz binary required; set MUKOZ_BIN");

    let tmp = TempDirGuard::new("t4-live-mmf");
    let slots_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let store_dir = tmp.path().join("mukoz_store");

    let gate = VerificationGate::with_cli(CliMukozDriver::with_binary(&mukoz_bin));
    let qual = gate
        .ensure_qualified(host_isa(), &store_dir)
        .expect("live mukoz qualify");
    assert!(qual.passed);

    let bad_transform = read_repo_file(&format!(
        "slots/linked_pipeline/bindings/{}/mut_bad_transform.bin",
        host_binding_dir()
    ));
    let good_transform = read_repo_file(&format!(
        "slots/linked_pipeline/bindings/{}/transform.bin",
        host_binding_dir()
    ));

    let seen = Arc::new(Mutex::new(Vec::<SynthesisRequest>::new()));
    let agent = ScriptedAgent::with_recorder(
        vec![
            // Turn 1: Planner routes to targeted rewrite of `transform` with verify_input=21
            mock_resp(
                Some("live-plan-mmf"),
                r#"KERVEX_ACTION: {"action":"rewrite","slot_id":"pipeline.double_inc","module":"transform","objective":"implement double transform","verify_input":"21"}"#,
                None,
            ),
            // Turn 2 (rewrite iter 1): Broken callee `mut_bad_transform.bin` -> REAL mukoz REJECT (blame=callee)
            mock_resp(Some("live-rw-mmf"), "attempt 1 bad callee", Some(bad_transform)),
            // Turn 3 (rewrite iter 2): Repaired `transform.bin` -> REAL mukoz ACCEPT_WITHIN_SCOPE -> hot-swap -> 43!
            mock_resp(
                Some("live-rw-mmf"),
                &format!("KERVEX_ARTIFACT_HEX: {}", hex_encode(&good_transform)),
                None,
            ),
        ],
        Arc::clone(&seen),
    );

    let core =
        TrustedCore::with_backend(tmp.path().join("state"), Box::new(agent)).expect("init core");
    let cfg = LoopHostConfig::new(&slots_dir, &store_dir, tmp.path().join("work")).max_iterations(3);
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init live host");

    let report = host.handle_line("Repair transform module in pipeline.double_inc and test 21");
    assert!(report.ok, "live multimodule rewrite failed: {}", report.output);
    assert_eq!(report.action_taken, "rewrite");
    assert_eq!(report.dispatch_status, Some(43));
    assert_eq!(report.dispatch_output.as_deref(), Some(b"43".as_slice()));
    assert!(report.output.contains("[HOT-SWAPPED]"));

    // Confirm turn 3 received real `blame=callee` feedback from mukoz!
    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 3);
    let fb = reqs[2].prior_feedback.as_deref().unwrap_or("");
    assert!(
        fb.contains("blame=callee"),
        "expected real mukoz blame=callee feedback on iter 2, got:\n{fb}"
    );
}
