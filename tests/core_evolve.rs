//! End-to-end integration tests for Core Self-Evolution Loop (`src/evolve.rs`,
//! `/evolve-core` REPL slash command, and `TwinSupervisor::supervise_with_handoff`).
//!
//! Offline strict-sandbox safe:
//! 1. `validate_editable_path` rejects immutable Layer 0.5 supervisor, `src/twin.rs`,
//!    `Cargo.toml`, `Cargo.lock`, `build.rs`, `slots/**`, traversals, and absolute paths,
//!    and accepts editable `.rs` files under `src/` and `tests/`.
//! 2. Multi-turn `CoreEvolver::evolve` on a tiny synthetic Cargo scratch project:
//!    - Turn 1 emits a broken Rust patch (compile error).
//!    - Turn 2 receives the compiler error feedback with preserved `session_id` and emits
//!      a valid patch.
//!    - `cargo test --offline` + `cargo build --offline` passes -> `TwinSupervisor::stage_candidate`
//!      runs `self-test` and stages into Slot B.
//!    - `TwinSupervisor::supervise_with_handoff` boots the pending Slot B to readiness and
//!      promotes it (the in-Core exit-75 handoff is covered in `tests/twin_core.rs`).
//!    - Foreign code that changes the scratch tree outside the structured patch is refused.
//! 3. `/evolve-core` slash command in `AgentLoopHost` bypasses natural-language routing
//!    and refuses forbidden immutable-file patches cleanly.

mod common;

use kervex::pal::TestCommandExt;
use kervex::agent::{
    AgentBackend, AgentError, BackendCapabilities, BackendHealth, BackendKind, SynthesisRequest,
    SynthesisResponse,
};
use kervex::core::TrustedCore;
use kervex::evolve::{
    parse_core_patch_from_response, validate_editable_path, CoreEvolveConfig, CoreEvolver,
    EvolveError, DEFAULT_EVOLVE_CARGO_TIMEOUT_MS, DEFAULT_EVOLVE_TURN_TIMEOUT_MS,
};
use kervex::gate::{CliMukozDriver, VerificationGate};
use kervex::loop_host::{AgentLoopHost, LoopHostConfig};
use kervex::twin::{
    CoreSlot, PreflightPolicy, SuperviseOutcome, TwinSupervisor, TWIN_HANDOFF_EXIT_CODE,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-evolve-e2e-{}-{}-{}",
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

struct ScriptedEvolveAgent {
    responses: Mutex<Vec<SynthesisResponse>>,
    seen_requests: Mutex<Vec<SynthesisRequest>>,
    /// Runs in the agent's working directory during each turn.
    side_effect: Option<fn(&Path)>,
}

impl ScriptedEvolveAgent {
    fn new(responses: Vec<SynthesisResponse>) -> Self {
        Self {
            responses: Mutex::new(responses),
            seen_requests: Mutex::new(Vec::new()),
            side_effect: None,
        }
    }

    fn requests(&self) -> Vec<SynthesisRequest> {
        self.seen_requests.lock().unwrap().clone()
    }
}

impl AgentBackend for ScriptedEvolveAgent {
    fn kind(&self) -> BackendKind {
        BackendKind::Custom("evolve-mock".to_string())
    }
    fn name(&self) -> &str {
        "Evolve Mock Agent"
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
        if let (Some(effect), Some(dir)) = (self.side_effect, &req.working_dir) {
            effect(dir);
        }
        let mut q = self.responses.lock().unwrap();
        if q.is_empty() {
            return Err(AgentError::InvalidResponse {
                backend: "evolve-mock".to_string(),
                detail: "no responses left".to_string(),
            });
        }
        Ok(q.remove(0))
    }
}

fn mock_patch_resp(session: &str, proposed_summary: &str, raw_output: &str) -> SynthesisResponse {
    SynthesisResponse {
        backend_kind: BackendKind::CodexAppServer,
        session_id: Some(session.to_string()),
        proposed_summary: proposed_summary.to_string(),
        raw_output: raw_output.to_string(),
        artifact_bytes: None,
        artifact_path: None,
        metadata: BTreeMap::new(),
    }
}

/// Create a tiny, zero-dependency synthetic Cargo crate named `kervex` that compiles in ~0.5s
/// offline and implements `self-test`, Twin Core ready-file handshake, and `banner`.
fn create_synthetic_core_project(dir: &Path) {
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"kervex\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/main.rs"),
        r#"use std::env;
use std::process::ExitCode;

pub fn greeting() -> &'static str {
    "core-v1"
}

fn signal_ready() {
    if let (Ok(path), Ok(tok)) = (env::var("KERVEX_TWIN_READY_FILE"), env::var("KERVEX_TWIN_TOKEN")) {
        let _ = std::fs::write(path, format!("{tok}\n"));
    }
}

fn main() -> ExitCode {
    signal_ready();
    let arg = env::args().nth(1).unwrap_or_default();
    match arg.as_str() {
        "self-test" => {
            println!("[PASS] synthetic {}", greeting());
            ExitCode::SUCCESS
        }
        "handoff-trigger" => {
            println!("handoff from {} slot={}", greeting(), env::var("KERVEX_TWIN_SLOT").unwrap_or_default());
            if greeting() == "core-v1" {
                ExitCode::from(75)
            } else {
                ExitCode::SUCCESS
            }
        }
        _ => {
            println!("running {} slot={}", greeting(), env::var("KERVEX_TWIN_SLOT").unwrap_or_default());
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_greeting_non_empty() {
        assert!(!greeting().is_empty());
    }
}
"#,
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// Test 1: Immutable Boundary Guard (`validate_editable_path`) & Patch Parser
// ---------------------------------------------------------------------------

#[test]
fn test_1_immutable_boundary_guard_and_patch_parser() {
    let forbidden = [
        "src/evolve.rs",
        "src/journal.rs",
        "src/json.rs",
        "src/toml.rs",
        "src/pal/mod.rs",
        "src/pal/posix_common.rs",
        "src/lib.rs",
        "src/paths.rs",
        "src/bin/kervex-supervisor.rs",
        "src/twin.rs",
        "src/core.rs",
        "src/slot.rs",
        "src/hostcall.rs",
        "src/linked.rs",
        "src/regression.rs",
        "src/ledger.rs",
        "src/upgrade.rs",
        "src/overlay.rs",
        "src/audit.rs",
        "src/rewrite.rs",
        "src/gate/mod.rs",
        "src/gate/cli.rs",
        "src/gate/attest.rs",
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        "LICENSE",
        ".gitignore",
        ".git/config",
        "slots/copy_bounded/contract.toml",
        "crates/kervex-mukoz-api/src/lib.rs",
        "docs/TWIN_CORE.md",
        "docs/VERIFICATION.md",
        "../escape.rs",
        "/etc/passwd",
        "src/foo.toml",
        "",
    ];
    for p in forbidden {
        assert!(
            matches!(validate_editable_path(p), Err(EvolveError::ForbiddenPath { .. })),
            "expected ForbiddenPath for '{p}'"
        );
    }

    assert_eq!(
        validate_editable_path("src/loop_host.rs").unwrap(),
        PathBuf::from("src/loop_host.rs")
    );
    assert_eq!(
        validate_editable_path("tests/loop_host.rs").unwrap(),
        PathBuf::from("tests/loop_host.rs")
    );

    // Patch parser prefers proposed_summary over raw JSON-RPC wire frames
    let resp = mock_patch_resp(
        "s1",
        "KERVEX_CORE_PATCH: {\"summary\":\"ok\",\"edits\":[{\"path\":\"src/main.rs\",\"find\":\"a\",\"replace\":\"b\"}]}",
        "{\"id\":1,\"result\":{\"userAgent\":\"kervex\"}}",
    );
    let patch = parse_core_patch_from_response(&resp).expect("parse valid patch");
    assert_eq!(patch.summary, "ok");
    assert_eq!(patch.edits.len(), 1);
    assert_eq!(patch.edits[0].path, "src/main.rs");
}

// ---------------------------------------------------------------------------
// Test 2: Multi-Turn CoreEvolver E2E + Twin Core --follow-handoff Promotion
// ---------------------------------------------------------------------------

#[test]
fn test_2_multiturn_core_evolve_and_twin_pending_promotion() {
    let tmp = TempDirGuard::new("t2-evolve-handoff");
    let src_dir = tmp.path().join("synthetic_src");
    let twin_dir = tmp.path().join("twin_state");
    let work_dir = tmp.path().join("work");
    create_synthetic_core_project(&src_dir);

    // Build initial v1 synthetic binary and initialize Twin Core Slot A
    let v1_bin = common::build_synthetic_kervex(&src_dir);

    let sup = TwinSupervisor::init(&twin_dir, &v1_bin, "synthetic v1").expect("init twin A");
    assert_eq!(sup.status().active_slot, CoreSlot::A);

    // Scripted agent:
    // Turn 1: broken syntax patch -> cargo test fails -> compiler feedback fed to Turn 2
    // Turn 2: valid patch changing "core-v1" -> "core-v2" -> passes & stages into Slot B!
    let turn1_patch = "KERVEX_CORE_PATCH: {\"summary\":\"broken attempt\",\"edits\":[{\"path\":\"src/main.rs\",\"find\":\"pub fn greeting() -> &'static str {\\n    \\\"core-v1\\\"\\n}\",\"replace\":\"pub fn greeting() -> &'static str {\\n    this_is_a_compile_error(\\n}\"}]}";
    let turn2_patch = "KERVEX_CORE_PATCH: {\"summary\":\"upgrade to core-v2\",\"edits\":[{\"path\":\"src/main.rs\",\"find\":\"pub fn greeting() -> &'static str {\\n    \\\"core-v1\\\"\\n}\",\"replace\":\"pub fn greeting() -> &'static str {\\n    \\\"core-v2\\\"\\n}\"}]}";

    let agent = ScriptedEvolveAgent::new(vec![
        mock_patch_resp(
            "evolve-sess-1",
            turn1_patch,
            "{\"id\":1,\"result\":{\"userAgent\":\"kervex\"}}",
        ),
        mock_patch_resp(
            "evolve-sess-1",
            turn2_patch,
            "{\"id\":2,\"result\":{\"userAgent\":\"kervex\"}}",
        ),
    ]);

    let cfg = CoreEvolveConfig::new(&src_dir, &twin_dir, &work_dir, "Upgrade greeting to core-v2")
        .focus_file("src/main.rs")
        .max_iterations(3)
        .build_release(false)
        .skip_clippy(true)
        .preflight(PreflightPolicy::default().run_self_test(true));

    let outcome = CoreEvolver::evolve(&agent, &cfg).expect("turn 2 must compile, test, and stage");
    assert_eq!(outcome.iterations_used, 2);
    assert_eq!(outcome.staged_slot, CoreSlot::B);
    assert_eq!(outcome.staged_record.generation, 2);
    assert_eq!(outcome.summary, "upgrade to core-v2");
    assert!(outcome.scratch_dir.join("verified_patch.json").is_file());

    // Original source_dir must remain 100% untouched!
    let orig_main = std::fs::read_to_string(src_dir.join("src/main.rs")).unwrap();
    assert!(orig_main.contains("\"core-v1\""));
    assert!(!orig_main.contains("\"core-v2\""));

    // Turn 1 received [Editable Workspace Files] map with line counts and 10-minute default timeout
    let reqs = agent.requests();
    assert_eq!(reqs.len(), 2);
    for req in &reqs {
        assert!(req.prompt.contains("[Focus Files]\n\n--- src/main.rs ---\n"));
        assert!(req.prompt.contains("\"core-v1\""));
    }
    assert_eq!(DEFAULT_EVOLVE_TURN_TIMEOUT_MS, 600_000);
    assert_eq!(DEFAULT_EVOLVE_CARGO_TIMEOUT_MS, 300_000);
    assert_eq!(reqs[0].timeout_ms, 600_000);
    assert!(
        reqs[0].prompt.contains("[Editable Workspace Files]")
            && reqs[0].prompt.contains("- src/main.rs ("),
        "prompt must include editable workspace file map with line counts: {}",
        reqs[0].prompt
    );
    assert_eq!(reqs[1].session_id.as_deref(), Some("evolve-sess-1"));
    assert!(
        reqs[1]
            .prior_feedback
            .as_deref()
            .unwrap_or("")
            .contains("cargo test"),
        "turn 2 must receive cargo test failure feedback"
    );

    // The staged candidate is pending, so the next supervised launch boots Slot B
    // directly and promotes it on readiness.
    let mut sup_reloaded = TwinSupervisor::open(&twin_dir).expect("reopen twin");
    assert_eq!(sup_reloaded.status().pending_slot, Some(CoreSlot::B));
    let promoted = sup_reloaded
        .supervise_with_handoff(&["handoff-trigger".to_string()], 5_000, 4)
        .expect("supervise_with_handoff must promote Slot B");
    match promoted {
        SuperviseOutcome::Promoted {
            slot,
            generation,
            previous_slot,
            exit_code,
            stdout,
            ..
        } => {
            assert_eq!(slot, CoreSlot::B);
            assert_eq!(generation, 2);
            assert_eq!(previous_slot, CoreSlot::A);
            assert_eq!(exit_code, 0);
            assert!(stdout.contains("handoff from core-v2 slot=B"));
        }
        other => panic!("expected Promoted(B), got {other:?}"),
    }
    assert_eq!(TWIN_HANDOFF_EXIT_CODE, 75);
    assert_eq!(sup_reloaded.status().active_slot, CoreSlot::B);
}

#[test]
fn agent_changes_outside_the_patch_are_refused_before_building() {
    // A planted build script, and planted Cargo output a build could reuse as fresh.
    let plant_build_rs: fn(&Path) = |dir| std::fs::write(dir.join("build.rs"), "fn main() {}\n").unwrap();
    let plant_target: fn(&Path) = |dir| {
        std::fs::create_dir_all(dir.join("target/debug")).unwrap();
        std::fs::write(dir.join("target/debug/kervex"), "#!/bin/sh\n").unwrap();
    };
    for (tag, effect, planted) in [
        ("build-rs", plant_build_rs, "build.rs"),
        ("target", plant_target, "target/debug/kervex"),
    ] {
        let tmp = TempDirGuard::new(&format!("scratch-guard-{tag}"));
        let src_dir = tmp.path().join("synthetic_src");
        let twin_dir = tmp.path().join("twin_state");
        create_synthetic_core_project(&src_dir);
        // A committed lockfile, so Cargo's own runs leave the scratch tree unchanged.
        let lock = std::process::Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&src_dir)
            .status_guarded()
            .expect("cargo generate-lockfile");
        assert!(lock.success());
        // Any executable is a valid active slot; the evolve must fail before staging.
        let sup = TwinSupervisor::init(&twin_dir, Path::new(env!("CARGO_BIN_EXE_kervex")), "v1").unwrap();
        let before = std::fs::read(twin_dir.join("twin_state.json")).unwrap();
        let patch = "KERVEX_CORE_PATCH: {\"summary\":\"v2\",\"edits\":[{\"path\":\"src/main.rs\",\"find\":\"\\\"core-v1\\\"\\n}\",\"replace\":\"\\\"core-v2\\\"\\n}\"}]}";
        let mut agent = ScriptedEvolveAgent::new(vec![mock_patch_resp("s", patch, "")]);
        agent.side_effect = Some(effect);
        let cfg = CoreEvolveConfig::new(&src_dir, &twin_dir, tmp.path().join("work"), "v2")
            .max_iterations(1)
            .build_release(false)
            .skip_clippy(true);
        let err = CoreEvolver::evolve(&agent, &cfg).unwrap_err();
        assert!(
            matches!(&err, EvolveError::ForbiddenPath { path, .. } if path == planted),
            "{tag}: {err:?}"
        );
        assert_eq!(sup.status().pending_slot, None);
        assert_eq!(std::fs::read(twin_dir.join("twin_state.json")).unwrap(), before);
    }
}

// ---------------------------------------------------------------------------
// Test 3: `/evolve-core` Slash Command Bypasses NL Router & Refuses Forbidden Paths
// ---------------------------------------------------------------------------

#[test]
fn test_3_repl_evolve_core_bypasses_nl_router_and_blocks_immutable_files() {
    let tmp = TempDirGuard::new("t3-repl-evolve");
    let src_dir = tmp.path().join("synthetic_src");
    let twin_dir = tmp.path().join("twin_state");
    create_synthetic_core_project(&src_dir);

    // Initialize Twin Core Slot A with a tiny dummy executable so TwinSupervisor::open succeeds
    let dummy_bin = tmp.path().join("dummy_core.sh");
    std::fs::write(&dummy_bin, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dummy_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let _ = TwinSupervisor::init(&twin_dir, &dummy_bin, "init").unwrap();

    // Agent tries to illegally patch `src/bin/kervex-supervisor.rs`!
    let evil_patch = "KERVEX_CORE_PATCH: {\"summary\":\"bypass supervisor\",\"edits\":[{\"path\":\"src/bin/kervex-supervisor.rs\",\"find\":\"fn main\",\"replace\":\"// pwned\"}]}";
    let agent = ScriptedEvolveAgent::new(vec![mock_patch_resp("evolve-s", evil_patch, "")]);

    let core =
        TrustedCore::with_backend(tmp.path().join("state"), Box::new(agent)).expect("init core");
    let gate = VerificationGate::with_cli(CliMukozDriver::from_env_or_default());
    let cfg = LoopHostConfig::new(
        tmp.path().join("empty_slots"),
        tmp.path().join("store"),
        tmp.path().join("work"),
    )
    .source_dir(&src_dir)
    .twin_state_dir(&twin_dir)
    .max_iterations(2);

    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init host");

    // `/evolve-core` goes straight to CoreEvolver (never invokes natural-language planner!)
    let report = host.handle_line("/evolve-core disable the supervisor");
    assert!(!report.ok);
    assert_eq!(report.action_taken, "evolve_core");
    assert!(!report.handoff_requested);
    assert!(
        report.output.contains("immutable boundary violation"),
        "expected immutable boundary denial: {}",
        report.output
    );
}

#[test]
fn snapshot_real_repo_includes_crates_and_cargo_metadata_succeeds() {
    let tmp = TempDirGuard::new("c1-real-repo-snapshot");
    let scratch = tmp.path().join("scratch");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));

    kervex::evolve::snapshot_source_tree(repo_root, &scratch)
        .expect("snapshot_source_tree on real repo root must succeed");
    assert!(
        scratch.join("crates/kervex-core/Cargo.toml").is_file(),
        "snapshot must include crates/kervex-core/Cargo.toml"
    );
    assert!(
        scratch.join("crates/kervex-core-spec/Cargo.toml").is_file(),
        "snapshot must include crates/kervex-core-spec/Cargo.toml"
    );

    let output = std::process::Command::new("cargo")
        .args([
            "metadata",
            "--offline",
            "--frozen",
            "--no-deps",
            "--manifest-path",
        ])
        .arg(scratch.join("Cargo.toml"))
        .output_guarded()
        .expect("run cargo metadata on snapshot");
    assert!(
        output.status.success(),
        "cargo metadata failed on snapshot: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn snapshot_source_tree_ignores_codegraphen() {
    let tmp = TempDirGuard::new("c1-ignore-codegraphen");
    let src = tmp.path().join("src_root");
    let scratch = tmp.path().join("scratch");
    std::fs::create_dir_all(src.join("crates/.codegraphen")).unwrap();
    std::fs::create_dir_all(src.join("crates/demo")).unwrap();
    std::fs::write(src.join("crates/.codegraphen/index.db"), "ignored").unwrap();
    std::fs::write(src.join("crates/demo/Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();

    kervex::evolve::snapshot_source_tree(&src, &scratch).expect("snapshot");
    assert!(scratch.join("crates/demo/Cargo.toml").is_file());
    assert!(!scratch.join("crates/.codegraphen").exists());
}
