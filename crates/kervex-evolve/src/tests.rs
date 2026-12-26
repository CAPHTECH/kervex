//! Unit tests for `kervex-evolve` Phase-B implementations.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use kervex_core_spec::{
    CommitParents, CoreSlot, CoreSlotRecord, PreflightPolicy, SuperviseLoopOptions,
    SuperviseOutcome, TwinCoreEngine, TwinCoreState, TwinError, TwinProfile,
};
use kervex_evolve_spec::{
    AgentBackend, AgentError, BoundaryGuard, BoundaryPolicy, CodexConfig,
    CodexTransport, CodexTransportFactory, CorePatch, EvolutionLedgerPort, EvolutionStatus,
    EvolveError, FileEdit, NewEvolutionRecord, PatchCodec, SynthesisRequest, WorkspaceBuilder,
    DEFAULT_PATCH_MARKER,
};

use crate::agent::{default_codex_config, CodexAppServerBackend};
use crate::boundary::DefaultBoundaryGuard;
use crate::boundary::DefaultPatchCodec;
use crate::build::DefaultWorkspaceBuilder;
use crate::ledger::DefaultLedgerStore;
use crate::util::{fs as safe_fs, sha256_hex};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "kervex-evolve-unit-{tag}-{}-{}",
            std::process::id(),
            crate::util::now_unix_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct FakeTwin {
    profile: TwinProfile,
    state_dir: PathBuf,
    state: TwinCoreState,
    parents: CommitParents,
}

impl FakeTwin {
    fn new(state_dir: PathBuf, active_gen: u64, active_sha: &str) -> Self {
        let active = CoreSlotRecord {
            slot: CoreSlot::A,
            binary_path: state_dir.join(format!("slots/core-a-{active_gen}")),
            sha256: active_sha.to_string(),
            generation: active_gen,
            staged_at_unix_ms: 1,
            committed_at_unix_ms: Some(2),
            description: "init".to_string(),
        };
        let mut parents = CommitParents::new();
        parents.insert((active_gen, active_sha.to_string()), None);
        Self {
            profile: TwinProfile::kervex(),
            state_dir,
            state: TwinCoreState {
                active_slot: CoreSlot::A,
                pending_slot: None,
                slot_a: Some(active),
                slot_b: None,
                total_promotions: 0,
                total_rollbacks: 0,
                last_event: "Initialized".to_string(),
            },
            parents,
        }
    }

    fn stage_pending(&mut self, generation: u64, sha: &str) -> CoreSlotRecord {
        let rec = CoreSlotRecord {
            slot: CoreSlot::B,
            binary_path: self.state_dir.join(format!("slots/core-b-{generation}")),
            sha256: sha.to_string(),
            generation,
            staged_at_unix_ms: 10,
            committed_at_unix_ms: None,
            description: "candidate".to_string(),
        };
        self.state.pending_slot = Some(CoreSlot::B);
        self.state.slot_b = Some(rec.clone());
        rec
    }
}

impl TwinCoreEngine for FakeTwin {
    fn profile(&self) -> &TwinProfile {
        &self.profile
    }
    fn state_dir(&self) -> &Path {
        &self.state_dir
    }
    fn status(&self) -> &TwinCoreState {
        &self.state
    }
    fn validate_profile(_profile: &TwinProfile) -> Result<(), TwinError> {
        Ok(())
    }
    fn replay_commit_parents(_lines: &[&str]) -> CommitParents {
        CommitParents::new()
    }
    fn reload_state(&mut self) -> Result<&TwinCoreState, TwinError> {
        Ok(&self.state)
    }
    fn journal_events(&self) -> Result<Vec<String>, TwinError> {
        Ok(Vec::new())
    }
    fn commit_parents(&self) -> Result<CommitParents, TwinError> {
        Ok(self.parents.clone())
    }
    fn stage_candidate(
        &mut self,
        _candidate_bin: &Path,
        _description: &str,
        _preflight: &PreflightPolicy,
    ) -> Result<CoreSlotRecord, TwinError> {
        Err(TwinError::Io("unused".to_string()))
    }
    fn supervise_launch(
        &mut self,
        _args: &[String],
        _boot_timeout_ms: u64,
        _interactive: bool,
    ) -> Result<SuperviseOutcome, TwinError> {
        Err(TwinError::Io("unused".to_string()))
    }
    fn supervise_loop(
        &mut self,
        _args: &[String],
        _opts: &SuperviseLoopOptions,
    ) -> Result<SuperviseOutcome, TwinError> {
        Err(TwinError::Io("unused".to_string()))
    }
    fn manual_rollback(&mut self) -> Result<CoreSlotRecord, TwinError> {
        Err(TwinError::NoStandbySlot)
    }
}

#[test]
fn fips_sha256_known_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn patch_codec_strict_surrogate_and_empty_edits() {
    let guard = DefaultBoundaryGuard::new(BoundaryPolicy::kervex_default());
    let codec = DefaultPatchCodec;
    let valid = format!(
        "{DEFAULT_PATCH_MARKER} {{\"summary\":\"A\\uD83D\\uDE00B\",\"edits\":[{{\"path\":\"src/example.rs\",\"find\":\"old\",\"replace\":\"new\"}}]}}"
    );
    assert_eq!(codec.parse(&valid, &guard).expect("valid").summary, "A😀B");

    for bad_escape in [r"\uD83D", r"\uDE00", r"\uD83D\u0041"] {
        let raw = format!(
            "{DEFAULT_PATCH_MARKER} {{\"summary\":\"{bad_escape}\",\"edits\":[{{\"path\":\"src/example.rs\",\"find\":\"a\",\"replace\":\"b\"}}]}}"
        );
        assert!(codec.try_parse(&raw, &guard).is_err(), "{bad_escape}");
    }

    let empty = format!("{DEFAULT_PATCH_MARKER} {{\"summary\":\"s\",\"edits\":[]}}");
    assert!(matches!(
        codec.parse(&empty, &guard),
        Err(EvolveError::InvalidPatch(_))
    ));
}

#[test]
fn workspace_builder_apply_patch_unique_and_restore() {
    let tmp = TempDir::new("patch");
    std::fs::create_dir_all(tmp.path().join("src")).expect("mkdir");
    let target_file = tmp.path().join("src/sample.rs");
    std::fs::write(&target_file, "fn a() { 1 }\nfn b() { 1 }\n").expect("write");

    let guard = DefaultBoundaryGuard::new(BoundaryPolicy::kervex_default());
    let builder = DefaultWorkspaceBuilder;
    let mut backups = BTreeMap::new();

    // Non-unique match fails.
    let dup = CorePatch {
        summary: "dup".to_string(),
        edits: vec![FileEdit {
            path: "src/sample.rs".to_string(),
            find: "{ 1 }".to_string(),
            replace: "{ 2 }".to_string(),
        }],
    };
    assert!(matches!(
        builder.apply_patch(tmp.path(), &dup, &mut backups, &guard),
        Err(EvolveError::PatchApplyFailed { .. })
    ));

    // Unique match succeeds, then restore_backups returns original bytes.
    let unique = CorePatch {
        summary: "ok".to_string(),
        edits: vec![FileEdit {
            path: "src/sample.rs".to_string(),
            find: "fn a() { 1 }".to_string(),
            replace: "fn a() { 42 }".to_string(),
        }],
    };
    builder
        .apply_patch(tmp.path(), &unique, &mut backups, &guard)
        .expect("unique patch applies");
    assert!(safe_fs::read_regular_text(&target_file)
        .expect("read")
        .contains("42"));
    builder
        .restore_backups(tmp.path(), &mut backups, &guard)
        .expect("restore");
    assert_eq!(
        safe_fs::read_regular_text(&target_file).expect("read"),
        "fn a() { 1 }\nfn b() { 1 }\n"
    );
    assert!(backups.is_empty());
}

#[cfg(unix)]
#[test]
fn boundary_guard_rejects_symlink_redirection() {
    let tmp = TempDir::new("symlink");
    std::fs::create_dir_all(tmp.path().join("src")).expect("mkdir");
    let secret = tmp.path().join("secret.rs");
    std::fs::write(&secret, "secret").expect("write");
    std::os::unix::fs::symlink(&secret, tmp.path().join("src/link.rs")).expect("symlink");

    let guard = DefaultBoundaryGuard::new(BoundaryPolicy::kervex_default());
    assert!(matches!(
        guard.resolve_workspace_member(tmp.path(), Path::new("src/link.rs")),
        Err(EvolveError::ForbiddenPath { .. })
    ));
}

#[test]
fn ledger_stage_snapshot_and_lineage_adoption() {
    let tmp = TempDir::new("ledger");
    let twin_dir = std::fs::canonicalize(tmp.path()).expect("canon").join("twin");
    std::fs::create_dir_all(&twin_dir).expect("mkdir twin");
    let ledger_dir = tmp.path().join("ledger");

    let guard = DefaultBoundaryGuard::new(BoundaryPolicy::kervex_default());
    let store = DefaultLedgerStore::new(&ledger_dir);
    let mut twin = FakeTwin::new(twin_dir.clone(), 1, "a".repeat(64).as_str());

    let mut admitted = store.admit(Some(&twin), &guard).expect("admit unused");
    store
        .prepare_stage(&mut admitted, &twin, &guard)
        .expect("prepare stage");
    let pending = twin.stage_pending(2, "b".repeat(64).as_str());
    let added = store
        .stage_snapshot(
            &mut admitted,
            &twin,
            &pending,
            "0.1.0",
            "fp1",
            Vec::new(),
            vec![NewEvolutionRecord {
                base_version: "0.1.0".to_string(),
                base_source_fingerprint: "fp1".to_string(),
                goal: "add helper".to_string(),
                summary: "added helper".to_string(),
                focus_files: vec!["src/loop_host.rs".to_string()],
                edits: vec![FileEdit {
                    path: "src/loop_host.rs".to_string(),
                    find: "old".to_string(),
                    replace: "new".to_string(),
                }],
                tests_passed: true,
                clippy_passed: true,
                resulting_core_sha256: pending.sha256.clone(),
                twin_generation: pending.generation,
                rebased_history: Vec::new(),
            }],
            &guard,
        )
        .expect("stage snapshot");
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].id, "evo-0001");

    // Promote generation 2, then add an unproven generation 3 with valid parent edge.
    twin.state.active_slot = CoreSlot::B;
    twin.state.pending_slot = None;
    if let Some(ref mut r) = twin.state.slot_b {
        r.committed_at_unix_ms = Some(20);
    }
    twin.parents.insert(
        (2, "b".repeat(64)),
        Some((1, "a".repeat(64))),
    );
    let gen3_sha = "c".repeat(64);
    twin.state.slot_a = Some(CoreSlotRecord {
        slot: CoreSlot::A,
        binary_path: twin_dir.join("slots/core-a-3"),
        sha256: gen3_sha.clone(),
        generation: 3,
        staged_at_unix_ms: 30,
        committed_at_unix_ms: Some(40),
        description: "outside".to_string(),
    });
    twin.state.active_slot = CoreSlot::A;
    twin.parents
        .insert((3, gen3_sha), Some((2, "b".repeat(64))));

    let adopted = store.admit(Some(&twin), &guard).expect("adopt gen 3");
    let (all, evolve_replay) = store.select_entries(&adopted, false).expect("select");
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].status, EvolutionStatus::NeedsRebase);
    assert!(evolve_replay.is_empty());
    let (_, upgrade_replay) = store.select_entries(&adopted, true).expect("upgrade select");
    assert_eq!(upgrade_replay.len(), 1);
}

#[test]
fn codex_backend_in_memory_protocol_handshake_and_approval_decline() {
    struct MockTransport {
        sent: Arc<Mutex<Vec<String>>>,
        incoming: VecDeque<String>,
    }
    impl CodexTransport for MockTransport {
        fn send_line(&mut self, line: &str) -> Result<(), AgentError> {
            self.sent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(line.to_string());
            Ok(())
        }
        fn recv_line_timeout(&mut self, _timeout_ms: u64) -> Result<Option<String>, AgentError> {
            Ok(self.incoming.pop_front())
        }
        fn shutdown(&mut self) {}
    }
    struct MockFactory(Arc<Mutex<Vec<String>>>);
    impl CodexTransportFactory for MockFactory {
        fn open(
            &self,
            _config: &CodexConfig,
            _working_dir: Option<&Path>,
            _timeout_ms: u64,
        ) -> Result<Box<dyn CodexTransport>, AgentError> {
            Ok(Box::new(MockTransport {
                sent: self.0.clone(),
                incoming: VecDeque::from([
                    r#"{"id":1,"result":{"serverInfo":{"name":"mock"}}}"#.to_string(),
                    r#"{"id":2,"result":{"thread":{"id":"th-1"}}}"#.to_string(),
                    r#"{"id":99,"method":"item/commandExecution/requestApproval","params":{}}"#
                        .to_string(),
                    r#"{"id":3,"result":{"turn":{"id":"tu-1"}}}"#.to_string(),
                    r#"{"method":"item/agentMessage/delta","params":{"delta":"hello "}}"#
                        .to_string(),
                    r#"{"method":"item/agentMessage/delta","params":{"delta":"world"}}"#
                        .to_string(),
                    r#"{"method":"turn/completed","params":{"turn":{"status":"completed"}}}"#
                        .to_string(),
                ]),
            }))
        }
    }

    let sent = Arc::new(Mutex::new(Vec::new()));
    let backend = CodexAppServerBackend::with_transport_factory(
        default_codex_config(&kervex_evolve_spec::AgentEnvProfile::kervex()),
        Arc::new(MockFactory(sent.clone())),
    );
    let resp = backend
        .synthesize(&SynthesisRequest::new("core.evolve", "t", "goal"))
        .expect("synthesize");
    assert_eq!(resp.session_id.as_deref(), Some("th-1"));
    assert_eq!(resp.proposed_summary, "hello world");
    assert_eq!(
        resp.metadata.get("approval_requests_handled").map(String::as_str),
        Some("1")
    );
    let frames = sent.lock().unwrap_or_else(|e| e.into_inner());
    assert!(frames
        .iter()
        .any(|f| f.contains("\"decision\":\"decline\"")));
}

#[cfg(unix)]
#[test]
fn proc_run_timeout_kills_grandchild_holding_pipes_open() {
    let spec = crate::util::proc::ProcSpec::new("/bin/sh")
        .args(["-c", "sleep 30 & wait"])
        .timeout_ms(300);
    let started = std::time::Instant::now();
    let res = crate::util::proc::proc_run(&spec).expect("proc_run should return timeout result");
    let elapsed = started.elapsed();
    assert!(res.timed_out, "expected timed_out == true");
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "expected elapsed < 2.0s, got {elapsed:?}"
    );
}

#[cfg(unix)]
#[test]
fn codex_timeout_kills_grandchild_holding_pipes_open() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new("codex-pg-timeout");
    let fake_codex = tmp.path().join("fake-codex");
    std::fs::write(&fake_codex, "#!/bin/sh\nsleep 30 &\nwait\n").expect("write fake codex");
    std::fs::set_permissions(&fake_codex, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake codex");

    let mut cfg = default_codex_config(&kervex_evolve_spec::AgentEnvProfile::kervex());
    cfg.binary = fake_codex;
    let backend = CodexAppServerBackend::with_config(cfg);
    let mut req = SynthesisRequest::new("core.evolve", "t", "goal");
    req.timeout_ms = 500;
    let started = std::time::Instant::now();
    let res = backend.synthesize(&req);
    let elapsed = started.elapsed();
    assert!(matches!(res, Err(AgentError::Timeout { .. })), "got {res:?}");
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "codex shutdown must kill grandchild process group promptly, took {elapsed:?}"
    );
}
