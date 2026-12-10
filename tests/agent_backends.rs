use kervex::pal::TestCommandExt;
use kervex::agent::codex::{CodexTransport, CodexTransportFactory};
use kervex::agent::{
    AgentBackend, AgentError, AgyBackend, AgyConfig, ApprovalPolicy, BackendCapabilities,
    BackendHealth, BackendKind, BackendRegistry, ClaudeCodeBackend, ClaudeConfig,
    CodexAppServerBackend, CodexConfig, SynthesisRequest, SynthesisResponse, DEFAULT_AGY_MODEL,
    DEFAULT_CLAUDE_MODEL, DEFAULT_CODEX_MODEL, DEFAULT_TIMEOUT_MS,
};
use kervex::loop_host::{LoopHostConfig, DEFAULT_PLANNER_TIMEOUT_MS};
use kervex::rewrite::{RewriteConfig, DEFAULT_PER_TURN_TIMEOUT_MS, DEFAULT_TOTAL_TIMEOUT_MS};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Creates a unique temporary directory under `std::env::temp_dir()` and removes it on Drop.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("kervex-agent-test-{label}-{pid}-{id}"));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write_script(&self, name: &str, body: &str) -> PathBuf {
        let script_path = self.path.join(name);
        fs::write(&script_path, body).expect("write mock script");
        let mut perms = fs::metadata(&script_path)
            .expect("script metadata")
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).expect("chmod +x mock script");
        script_path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_request() -> SynthesisRequest {
    let mut req = SynthesisRequest::new(
        "slot.copy_bounded",
        "aarch64/raw/apple-arm64/none",
        "Emit an AArch64 routine satisfying contract.toml",
    );
    req.contract_context = Some("id = \"slot.copy_bounded\"".to_string());
    req.prior_feedback = Some("reg-001: off-by-one on len=0".to_string());
    req.timeout_ms = 5_000;
    req
}

#[test]
fn auto_selection_retains_the_backend_that_was_probed() {
    if let Some(root) = std::env::var_os("KERVEX_TEST_AUTO_BACKEND") {
        let root = PathBuf::from(root);
        let selected = kervex::paths::auto_detect_backend(None).unwrap();
        let admitted = root.join("admitted/agy");
        assert!(selected.available);
        assert_eq!(selected.name, "agy");
        assert_eq!(selected.backend.probe().binary_path.as_deref(), Some(admitted.as_path()));

        let early = root.join("earlier/agy");
        fs::write(&early, "#!/bin/sh\nprintf '%s\\n' '{\"result\":\"late candidate\"}'\n").unwrap();
        fs::set_permissions(&early, fs::Permissions::from_mode(0o755)).unwrap();
        let core = kervex::core::TrustedCore::with_backend(root.join("journal"), selected.backend).unwrap();
        let response = core.agent().synthesize(&sample_request()).unwrap();
        assert_eq!(response.proposed_summary, "admitted candidate");
        return;
    }

    let tmp = TempDir::new("selected-backend");
    for dir in ["earlier", "admitted"] { fs::create_dir(tmp.path().join(dir)).unwrap(); }
    tmp.write_script("admitted/agy", "#!/bin/sh\nprintf '%s\\n' '{\"result\":\"admitted candidate\"}'\n");
    let path = std::env::join_paths([tmp.path().join("earlier"), tmp.path().join("admitted")]).unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "auto_selection_retains_the_backend_that_was_probed"])
        .env("KERVEX_TEST_AUTO_BACKEND", tmp.path()).env("PATH", path)
        .env_remove("KERVEX_BACKEND").env_remove("KERVEX_CODEX_BIN")
        .env_remove("KERVEX_CLAUDE_BIN").env_remove("KERVEX_AGY_BIN")
        .output_guarded().unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(result.status.success(), "{stdout}\n{}", String::from_utf8_lossy(&result.stderr));
    assert!(stdout.contains("1 passed; 0 failed"));
}

#[test]
fn a_relative_backend_launches_the_executable_admitted_in_the_caller() {
    if std::env::var_os("KERVEX_TEST_RELATIVE_BACKEND").is_some() {
        let caller = std::env::current_dir().unwrap();
        let child_dir = caller.join("child");
        for has_decoy in [true, false] {
            if !has_decoy { fs::remove_file(child_dir.join("fixture")).unwrap(); }
            for name in ["codex", "claude", "agy"] {
                let agent = BackendRegistry::new().create_by_name(name).unwrap();
                assert_eq!(agent.probe().binary_path, Some(caller.join("fixture")));
                let mut req = sample_request();
                req.working_dir = Some(child_dir.clone());
                assert!(agent.synthesize(&req).is_err(), "fixture exits rather than serving a protocol");
                assert_eq!(fs::read_to_string(child_dir.join("which-backend")).unwrap(), "admitted");
                fs::remove_file(child_dir.join("which-backend")).unwrap();
            }
        }
        return;
    }
    let tmp = TempDir::new("relative-backend");
    fs::create_dir(tmp.path().join("child")).unwrap();
    tmp.write_script("fixture", "#!/bin/sh\nprintf admitted > which-backend\nexit 42\n");
    tmp.write_script("child/fixture", "#!/bin/sh\nprintf wrong > which-backend\nexit 42\n");
    let result = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "a_relative_backend_launches_the_executable_admitted_in_the_caller"])
        .current_dir(tmp.path())
        .env("KERVEX_TEST_RELATIVE_BACKEND", "1")
        .env("KERVEX_CODEX_BIN", "./fixture")
        .env("KERVEX_CLAUDE_BIN", "./fixture")
        .env("KERVEX_AGY_BIN", "./fixture")
        .output_guarded().unwrap();
    assert!(result.status.success(), "{}\n{}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

// ---------------------------------------------------------------------------
// 1. Registry & Extensibility Tests
// ---------------------------------------------------------------------------

struct DummyCustomBackend;

impl AgentBackend for DummyCustomBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Custom("local-synth".to_string())
    }

    fn name(&self) -> &str {
        "Local Synth"
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_streaming: false,
            supports_sessions: false,
            protocol: "in-process-custom".to_string(),
        }
    }

    fn probe(&self) -> BackendHealth {
        BackendHealth {
            available: true,
            binary_path: None,
            detail: "in-process custom backend ready".to_string(),
        }
    }

    fn synthesize(&self, req: &SynthesisRequest) -> Result<SynthesisResponse, AgentError> {
        Ok(SynthesisResponse {
            backend_kind: self.kind(),
            session_id: None,
            proposed_summary: format!("custom synthesis for {}", req.slot_id),
            raw_output: "ok".to_string(),
            artifact_bytes: None,
            artifact_path: None,
            metadata: BTreeMap::new(),
        })
    }
}

#[test]
fn registry_defaults_to_codex_and_resolves_aliases() {
    let registry = BackendRegistry::new();
    assert_eq!(registry.default_kind(), BackendKind::CodexAppServer);

    let default_backend = registry.create_default();
    assert_eq!(default_backend.kind(), BackendKind::CodexAppServer);
    assert_eq!(default_backend.name(), "Codex App Server");
    assert!(default_backend.capabilities().supports_streaming);
    assert!(default_backend.capabilities().supports_sessions);
    assert_eq!(
        default_backend.capabilities().protocol,
        "json-rpc-2.0-stdio"
    );

    for (alias, expected) in [
        ("codex", BackendKind::CodexAppServer),
        ("codex-app-server", BackendKind::CodexAppServer),
        ("CODEX_APP_SERVER", BackendKind::CodexAppServer),
        ("claude", BackendKind::ClaudeCode),
        ("claude-code", BackendKind::ClaudeCode),
        ("agy", BackendKind::Agy),
        ("antigravity", BackendKind::Agy),
    ] {
        let backend = registry
            .create_by_name(alias)
            .unwrap_or_else(|e| panic!("failed to resolve '{alias}': {e}"));
        assert_eq!(backend.kind(), expected, "alias '{alias}' mismatch");
    }

    let err = registry.create_by_name("nonexistent-agent").err().unwrap();
    assert!(matches!(err, AgentError::UnknownBackend(_)));

    let listed = registry.list();
    assert_eq!(listed.len(), 3);
    assert_eq!(listed[0].kind, BackendKind::CodexAppServer);
    assert!(listed[0].is_default);
    assert!(!listed[1].is_default);
    assert!(!listed[2].is_default);
}

#[test]
fn registry_supports_custom_backend_registration() {
    let mut registry = BackendRegistry::new();
    registry.register_custom("local-synth", || Box::new(DummyCustomBackend));

    let backend = registry
        .create_by_name("local-synth")
        .expect("resolve custom backend");
    assert_eq!(backend.kind(), BackendKind::Custom("local-synth".into()));

    let resp = backend.synthesize(&sample_request()).expect("synthesize");
    assert_eq!(
        resp.proposed_summary,
        "custom synthesis for slot.copy_bounded"
    );

    let listed = registry.list();
    assert_eq!(listed.len(), 4);
    assert!(listed
        .iter()
        .any(|d| d.kind == BackendKind::Custom("local-synth".into())));
}

// ---------------------------------------------------------------------------
// 2. Codex App Server (Primary Backend) Tests — Subprocess Stdio + In-Memory
// ---------------------------------------------------------------------------

#[test]
fn codex_stdio_full_jsonrpc_handshake_streaming_and_approval() {
    let tmp = TempDir::new("codex-ok");
    let log_file = tmp.path().join("received.jsonl");

    // Mock `codex app-server` script implementing the real JSONL wire protocol:
    // initialize -> initialized -> thread/start -> turn/start + approval request
    // + item/agentMessage/delta + item/completed + turn/completed.
    let script = tmp.write_script(
        "mock-codex",
        &format!(
            r#"#!/bin/sh
LOG="{log}"
echo "mock codex stderr trace" >&2
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG"
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"id":1,"result":{{"userAgent":"codex-mock/0.1","serverInfo":{{"name":"codex-app-server"}}}}}}'
      ;;
    *'"method":"initialized"'*)
      ;;
    *'"method":"thread/start"'*)
      printf '%s\n' '{{"id":2,"result":{{"thread":{{"id":"thr_kervex_42"}}}}}}'
      ;;
    *'"method":"turn/start"'*)
      printf '%s\n' '{{"id":3,"result":{{"turn":{{"id":"turn_001","status":"inProgress"}}}}}}'
      printf '%s\n' '{{"method":"turn/started","params":{{"threadId":"thr_kervex_42","turn":{{"id":"turn_001"}}}}}}'
      printf '%s\n' '{{"id":99,"method":"item/commandExecution/requestApproval","params":{{"command":"rm -rf /"}}}}'
      ;;
    *'"id":99'*)
      printf '%s\n' '{{"method":"item/agentMessage/delta","params":{{"threadId":"thr_kervex_42","turnId":"turn_001","delta":"Candidate routine "}}}}'
      printf '%s\n' '{{"method":"item/agentMessage/delta","params":{{"threadId":"thr_kervex_42","turnId":"turn_001","delta":"ready for mukoz."}}}}'
      printf '%s\n' '{{"method":"item/completed","params":{{"threadId":"thr_kervex_42","turnId":"turn_001","item":{{"id":"item_1","type":"agentMessage","text":"Candidate routine ready for mukoz.","artifactHex":"000080d2c0035fd6"}}}}}}'
      printf '%s\n' '{{"method":"turn/completed","params":{{"threadId":"thr_kervex_42","turn":{{"id":"turn_001","status":"completed"}}}}}}'
      exit 0
      ;;
  esac
done
"#,
            log = log_file.display()
        ),
    );

    let backend = CodexAppServerBackend::with_config(
        CodexConfig::default()
            .with_binary(&script)
            .with_args(["app-server"])
            .with_model("gpt-5.4")
            .with_approval_policy(ApprovalPolicy::Decline),
    );

    let health = backend.probe();
    assert!(health.available);
    assert_eq!(health.binary_path.as_deref(), Some(script.as_path()));

    let resp = backend
        .synthesize(&sample_request())
        .expect("codex synthesis should succeed");

    assert_eq!(resp.backend_kind, BackendKind::CodexAppServer);
    assert_eq!(resp.session_id.as_deref(), Some("thr_kervex_42"));
    assert_eq!(resp.proposed_summary, "Candidate routine ready for mukoz.");
    assert_eq!(
        resp.artifact_bytes.as_deref(),
        Some(&[0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6][..])
    );
    assert_eq!(
        resp.metadata.get("turn_id").map(String::as_str),
        Some("turn_001")
    );
    assert_eq!(
        resp.metadata.get("turn_status").map(String::as_str),
        Some("completed")
    );
    assert_eq!(
        resp.metadata.get("server_name").map(String::as_str),
        Some("codex-app-server")
    );
    assert_eq!(
        resp.metadata
            .get("approval_requests_handled")
            .map(String::as_str),
        Some("1")
    );

    // Verify exact outgoing wire protocol messages sent by Kervex
    let sent = fs::read_to_string(&log_file).expect("read sent frames");
    let lines: Vec<&str> = sent.lines().collect();
    assert_eq!(lines.len(), 5, "expected 5 client frames: {lines:?}");
    assert!(lines[0].contains(r#""method":"initialize""#));
    assert!(lines[0].contains(r#""name":"kervex""#));
    assert!(lines[1].contains(r#""method":"initialized""#));
    assert!(lines[2].contains(r#""method":"thread/start""#));
    assert!(lines[2].contains(r#""model":"gpt-5.4""#));
    assert!(lines[2].contains(r#""approvalPolicy":"never""#));
    assert!(lines[2].contains(r#""sandbox":"read-only""#));
    assert!(lines[3].contains(r#""method":"turn/start""#));
    assert!(lines[3].contains(r#""threadId":"thr_kervex_42""#));
    assert!(lines[3].contains("slot.copy_bounded"));
    assert!(lines[4].contains(r#""id":99"#));
    assert!(lines[4].contains(r#""decision":"decline""#));
}

#[test]
fn codex_rpc_error_is_reported_cleanly() {
    let tmp = TempDir::new("codex-rpc-err");
    let script = tmp.write_script(
        "mock-codex-err",
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"id":1,"result":{"serverInfo":{"name":"codex-app-server"}}}'
      ;;
    *'"method":"thread/start"'*)
      printf '%s\n' '{"id":2,"error":{"code":-32602,"message":"invalid model parameter"}}'
      exit 0
      ;;
  esac
done
"#,
    );

    let backend = CodexAppServerBackend::with_config(CodexConfig::default().with_binary(&script));
    let err = backend.synthesize(&sample_request()).unwrap_err();
    match err {
        AgentError::RpcError {
            backend,
            code,
            message,
        } => {
            assert_eq!(backend, "codex-app-server");
            assert_eq!(code, -32602);
            assert_eq!(message, "invalid model parameter");
        }
        other => panic!("expected RpcError, got {other:?}"),
    }
}

#[test]
fn codex_malformed_json_returns_protocol_error() {
    let tmp = TempDir::new("codex-bad-json");
    let script = tmp.write_script(
        "mock-codex-bad",
        r#"#!/bin/sh
IFS= read -r _line
printf '%s\n' 'NOT VALID JSON {{'
exit 0
"#,
    );

    let backend = CodexAppServerBackend::with_config(CodexConfig::default().with_binary(&script));
    let err = backend.synthesize(&sample_request()).unwrap_err();
    assert!(
        matches!(err, AgentError::Protocol { .. }),
        "expected Protocol error, got {err:?}"
    );
}

#[test]
fn codex_timeout_aborts_stalled_server() {
    let tmp = TempDir::new("codex-timeout");
    let script = tmp.write_script(
        "mock-codex-hang",
        r#"#!/bin/sh
IFS= read -r _line
printf '%s\n' '{"id":1,"result":{}}'
sleep 3
"#,
    );

    let backend = CodexAppServerBackend::with_config(CodexConfig::default().with_binary(&script));
    let mut req = sample_request();
    req.timeout_ms = 200;

    let started = Instant::now();
    let err = backend.synthesize(&req).unwrap_err();
    assert!(
        matches!(
            err,
            AgentError::Timeout {
                timeout_ms: 200,
                ..
            }
        ),
        "expected Timeout, got {err:?}"
    );
    assert!(
        started.elapsed().as_millis() < 1_500,
        "timeout took too long: {:?}",
        started.elapsed()
    );
}

struct InMemoryTransport {
    sent: Arc<Mutex<Vec<String>>>,
    incoming: VecDeque<String>,
}

impl CodexTransport for InMemoryTransport {
    fn write_line(
        &mut self,
        line: &str,
        _deadline: Instant,
        _timeout_ms: u64,
    ) -> Result<(), AgentError> {
        self.sent.lock().unwrap().push(line.to_string());
        Ok(())
    }

    fn read_line_until(
        &mut self,
        _deadline: Instant,
        _timeout_ms: u64,
    ) -> Result<Option<String>, AgentError> {
        Ok(self.incoming.pop_front())
    }

    fn close(&mut self) -> Result<(), AgentError> {
        Ok(())
    }
}

struct InMemoryFactory {
    sent: Arc<Mutex<Vec<String>>>,
    scripted_replies: Vec<String>,
}

impl CodexTransportFactory for InMemoryFactory {
    fn open(&self, _req: &SynthesisRequest) -> Result<Box<dyn CodexTransport>, AgentError> {
        Ok(Box::new(InMemoryTransport {
            sent: Arc::clone(&self.sent),
            incoming: self.scripted_replies.iter().cloned().collect(),
        }))
    }
}

#[test]
fn codex_in_memory_transport_supports_thread_resume_and_deltas() {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let factory = Arc::new(InMemoryFactory {
        sent: Arc::clone(&sent),
        scripted_replies: vec![
            r#"{"id":1,"result":{"serverInfo":{"name":"in-mem-codex"}}}"#.to_string(),
            r#"{"id":2,"result":{"thread":{"id":"thr_existing_7"}}}"#.to_string(),
            r#"{"id":3,"result":{"turn":{"id":"turn_resume_2"}}}"#.to_string(),
            r#"{"method":"item/agentMessage/delta","params":{"delta":"Fixed boundary "}}"#
                .to_string(),
            r#"{"method":"item/agentMessage/delta","params":{"delta":"check."}}"#.to_string(),
            r#"{"method":"turn/completed","params":{"turn":{"id":"turn_resume_2","status":"completed"}}}"#
                .to_string(),
        ],
    });

    let backend = CodexAppServerBackend::with_transport_factory(
        CodexConfig::default().with_model("test-model"),
        factory,
    );
    let mut req = sample_request();
    req.session_id = Some("thr_existing_7".to_string());
    req.working_dir = Some(PathBuf::from("/confined/work"));

    let resp = backend.synthesize(&req).expect("resume should succeed");
    assert_eq!(resp.session_id.as_deref(), Some("thr_existing_7"));
    assert_eq!(resp.proposed_summary, "Fixed boundary check.");

    let frames = sent.lock().unwrap();
    assert!(frames[2].contains(r#""method":"thread/resume""#));
    assert!(frames[2].contains(r#""threadId":"thr_existing_7""#));
    assert!(frames[2].contains(r#""sandbox":"read-only""#));
    assert!(frames[2].contains(r#""approvalPolicy":"never""#));
    assert!(frames[2].contains(r#""model":"test-model""#));
    assert!(frames[2].contains(r#""cwd":"/confined/work""#));
}

#[test]
fn codex_in_memory_transport_respects_custom_sandbox_and_approval_policy() {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let factory = Arc::new(InMemoryFactory {
        sent: Arc::clone(&sent),
        scripted_replies: vec![
            r#"{"id":1,"result":{"serverInfo":{"name":"in-mem-codex"}}}"#.to_string(),
            r#"{"id":2,"result":{"thread":{"id":"thr_custom_9"}}}"#.to_string(),
            r#"{"id":3,"result":{"turn":{"id":"turn_custom_9"}}}"#.to_string(),
            r#"{"method":"item/completed","params":{"item":{"type":"agentMessage","phase":"final_answer","text":"ok"}}}"#.to_string(),
            r#"{"method":"turn/completed","params":{"turn":{"id":"turn_custom_9","status":"completed"}}}"#.to_string(),
        ],
    });

    let cfg = CodexConfig::default()
        .with_rpc_approval_policy(Some("on-request".to_string()))
        .with_sandbox_mode(Some("workspace-write".to_string()));
    let backend = CodexAppServerBackend::with_transport_factory(cfg, factory);
    let resp = backend.synthesize(&sample_request()).expect("ok");
    assert_eq!(resp.proposed_summary, "ok");

    let frames = sent.lock().unwrap();
    assert!(frames[2].contains(r#""method":"thread/start""#));
    assert!(frames[2].contains(r#""approvalPolicy":"on-request""#));
    assert!(frames[2].contains(r#""sandbox":"workspace-write""#));
}

// ---------------------------------------------------------------------------
// 3. Claude Code (Secondary Backend) Tests
// ---------------------------------------------------------------------------

#[test]
fn claude_builds_expected_headless_json_args_and_parses_response() {
    let tmp = TempDir::new("claude-ok");
    let args_log = tmp.path().join("claude_args.txt");

    let script = tmp.write_script(
        "mock-claude",
        &format!(
            r#"#!/bin/sh
for a in "$@"; do
  printf '%s\n' "$a" >> "{log}"
done
printf '%s\n' '{{"type":"result","subtype":"success","is_error":false,"result":"Generated AArch64 candidate","session_id":"sess_claude_9","total_cost_usd":0.0125,"duration_ms":420,"num_turns":2,"artifact_hex":"d65f03c0"}}'
"#,
            log = args_log.display()
        ),
    );

    let backend = ClaudeCodeBackend::with_config(
        ClaudeConfig::default()
            .with_binary(&script)
            .with_model("sonnet")
            .with_permission_mode("dontAsk")
            .with_allowed_tools(["Read", "Grep"])
            .with_bare(true),
    );

    let mut req = sample_request();
    req.session_id = Some("sess_prev".to_string());

    let args = backend.build_args(&req);
    assert_eq!(args[0], "-p");
    assert!(!args.iter().any(|arg| arg.contains("slot.copy_bounded")));
    assert!(args.windows(2).any(|w| w == ["--output-format", "json"]));
    assert!(args.windows(2).any(|w| w == ["--model", "sonnet"]));
    assert!(args
        .windows(2)
        .any(|w| w == ["--permission-mode", "dontAsk"]));
    assert!(args
        .windows(2)
        .any(|w| w == ["--allowedTools", "Read,Grep"]));
    assert!(args.windows(2).any(|w| w == ["--resume", "sess_prev"]));
    assert!(args.iter().any(|a| a == "--bare"));

    assert!(backend.probe().available);

    let resp = backend.synthesize(&req).expect("claude should succeed");
    assert_eq!(resp.backend_kind, BackendKind::ClaudeCode);
    assert_eq!(resp.session_id.as_deref(), Some("sess_claude_9"));
    assert_eq!(resp.proposed_summary, "Generated AArch64 candidate");
    assert_eq!(
        resp.artifact_bytes.as_deref(),
        Some(&[0xd6, 0x5f, 0x03, 0xc0][..])
    );
    assert_eq!(
        resp.metadata.get("subtype").map(String::as_str),
        Some("success")
    );
    assert_eq!(
        resp.metadata.get("num_turns").map(String::as_str),
        Some("2")
    );
    assert_eq!(
        resp.metadata.get("duration_ms").map(String::as_str),
        Some("420")
    );

    let logged = fs::read_to_string(&args_log).expect("read logged args");
    assert!(logged.contains("--output-format"));
    assert!(logged.contains("--bare"));
}

#[test]
fn claude_handles_nonzero_exit_and_is_error_payload() {
    let tmp = TempDir::new("claude-err");

    let fail_script = tmp.write_script(
        "mock-claude-fail",
        r#"#!/bin/sh
echo "authentication missing" >&2
exit 2
"#,
    );
    let backend = ClaudeCodeBackend::with_config(ClaudeConfig::default().with_binary(&fail_script));
    let err = backend.synthesize(&sample_request()).unwrap_err();
    match err {
        AgentError::ProcessFailed {
            backend,
            exit_code,
            stderr,
        } => {
            assert_eq!(backend, "claude-code");
            assert_eq!(exit_code, Some(2));
            assert!(stderr.contains("authentication missing"));
        }
        other => panic!("expected ProcessFailed, got {other:?}"),
    }

    let is_error_script = tmp.write_script(
        "mock-claude-is-err",
        r#"#!/bin/sh
printf '%s\n' '{"is_error":true,"result":"budget exceeded"}'
"#,
    );
    let backend2 =
        ClaudeCodeBackend::with_config(ClaudeConfig::default().with_binary(&is_error_script));
    let err2 = backend2.synthesize(&sample_request()).unwrap_err();
    assert!(
        matches!(err2, AgentError::InvalidResponse { ref detail, .. } if detail.contains("budget exceeded")),
        "unexpected error: {err2:?}"
    );

    let bad_json_script = tmp.write_script(
        "mock-claude-bad-json",
        r#"#!/bin/sh
echo "not valid json"
"#,
    );
    let backend3 =
        ClaudeCodeBackend::with_config(ClaudeConfig::default().with_binary(&bad_json_script));
    let err3 = backend3.synthesize(&sample_request()).unwrap_err();
    assert!(matches!(err3, AgentError::InvalidResponse { .. }));

    let hang_script = tmp.write_script(
        "mock-claude-hang",
        r#"#!/bin/sh
sleep 3
"#,
    );
    let backend4 =
        ClaudeCodeBackend::with_config(ClaudeConfig::default().with_binary(&hang_script));
    let mut req = sample_request();
    req.timeout_ms = 150;
    let started = Instant::now();
    let err4 = backend4.synthesize(&req).unwrap_err();
    assert!(matches!(
        err4,
        AgentError::Timeout {
            timeout_ms: 150,
            ..
        }
    ));
    assert!(
        started.elapsed().as_millis() < 1_500,
        "claude timeout took too long: {:?}",
        started.elapsed()
    );
}

#[test]
fn codex_turn_failed_status_and_missing_binary_fail_closed() {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let factory = Arc::new(InMemoryFactory {
        sent,
        scripted_replies: vec![
            r#"{"id":1,"result":{"serverInfo":{"name":"in-mem-codex"}}}"#.to_string(),
            r#"{"id":2,"result":{"thread":{"id":"thr_fail_1"}}}"#.to_string(),
            r#"{"id":3,"result":{"turn":{"id":"turn_fail_1"}}}"#.to_string(),
            r#"{"method":"turn/completed","params":{"turn":{"id":"turn_fail_1","status":"failed","error":{"message":"sandbox denied"}}}}"#.to_string(),
        ],
    });
    let backend = CodexAppServerBackend::with_transport_factory(CodexConfig::default(), factory);
    let err = backend.synthesize(&sample_request()).unwrap_err();
    assert!(
        matches!(err, AgentError::Protocol { ref detail, .. } if detail.contains("sandbox denied")),
        "expected Protocol error for failed turn, got {err:?}"
    );

    let missing = CodexAppServerBackend::with_config(
        CodexConfig::default().with_binary("/nonexistent/kervex-missing-codex-bin"),
    );
    let health = missing.probe();
    assert!(!health.available);
    assert!(health.binary_path.is_none());
    let err2 = missing.synthesize(&sample_request()).unwrap_err();
    assert!(matches!(err2, AgentError::BinaryNotFound { .. }));
}

// ---------------------------------------------------------------------------
// 4. AGY / Antigravity CLI (Secondary Backend) Tests
// ---------------------------------------------------------------------------

#[test]
fn agy_builds_expected_args_and_parses_json_and_text_modes() {
    let tmp = TempDir::new("agy-ok");
    let args_log = tmp.path().join("agy_args.txt");

    let json_script = tmp.write_script(
        "mock-agy-json",
        &format!(
            r#"#!/bin/sh
for a in "$@"; do
  printf '%s\n' "$a" >> "{log}"
done
printf '%s\n' '{{"result":"Optimized slot patch ready","conversation_id":"conv_agy_77","model":"gemini-pro","duration_ms":310,"artifact_path":"/tmp/candidate.bin"}}'
"#,
            log = args_log.display()
        ),
    );

    let backend = AgyBackend::with_config(
        AgyConfig::default()
            .with_binary(&json_script)
            .with_model("gemini-pro")
            .with_mode("plan")
            .with_effort("high")
            .with_sandbox(true),
    );

    let mut req = sample_request();
    req.session_id = Some("conv_prev".to_string());

    let args = backend.build_args(&req);
    assert_eq!(args[0], "--print");
    assert!(args[1].contains("slot.copy_bounded"));
    assert_eq!(args[2], "--output-format");
    assert_eq!(args[3], "json");
    assert!(args.windows(2).any(|w| w == ["--print-timeout", "5000ms"]));
    assert!(args.windows(2).any(|w| w == ["--model", "gemini-pro"]));
    assert!(args.windows(2).any(|w| w == ["--mode", "plan"]));
    assert!(args.windows(2).any(|w| w == ["--effort", "high"]));
    assert!(args
        .windows(2)
        .any(|w| w == ["--conversation", "conv_prev"]));
    assert!(args.iter().any(|a| a == "--sandbox"));
    assert!(args.iter().any(|a| a == "--disable-slash-commands"));

    assert!(backend.probe().available);

    let resp = backend.synthesize(&req).expect("agy json should succeed");
    assert_eq!(resp.backend_kind, BackendKind::Agy);
    assert_eq!(resp.session_id.as_deref(), Some("conv_agy_77"));
    assert_eq!(resp.proposed_summary, "Optimized slot patch ready");
    assert_eq!(
        resp.artifact_path.as_deref(),
        Some(Path::new("/tmp/candidate.bin"))
    );
    assert_eq!(
        resp.metadata.get("model").map(String::as_str),
        Some("gemini-pro")
    );

    // Also verify text output mode
    let text_script = tmp.write_script(
        "mock-agy-text",
        r#"#!/bin/sh
echo "Plain text synthesis summary"
"#,
    );
    let text_backend = AgyBackend::with_config(
        AgyConfig::default()
            .with_binary(&text_script)
            .with_output_format("text"),
    );
    let text_resp = text_backend
        .synthesize(&sample_request())
        .expect("agy text mode should succeed");
    assert_eq!(text_resp.proposed_summary, "Plain text synthesis summary");
}

#[test]
fn agy_handles_nonzero_exit_malformed_json_and_timeout() {
    let tmp = TempDir::new("agy-err");

    let fail_script = tmp.write_script(
        "mock-agy-fail",
        r#"#!/bin/sh
echo "quota exhausted" >&2
exit 1
"#,
    );
    let backend = AgyBackend::with_config(AgyConfig::default().with_binary(&fail_script));
    let err = backend.synthesize(&sample_request()).unwrap_err();
    assert!(matches!(
        err,
        AgentError::ProcessFailed {
            exit_code: Some(1),
            ..
        }
    ));

    let bad_json_script = tmp.write_script(
        "mock-agy-bad-json",
        r#"#!/bin/sh
echo "not-json"
"#,
    );
    let backend2 = AgyBackend::with_config(AgyConfig::default().with_binary(&bad_json_script));
    let err2 = backend2.synthesize(&sample_request()).unwrap_err();
    assert!(matches!(err2, AgentError::InvalidResponse { .. }));

    let hang_script = tmp.write_script(
        "mock-agy-hang",
        r#"#!/bin/sh
sleep 3
"#,
    );
    let backend3 = AgyBackend::with_config(AgyConfig::default().with_binary(&hang_script));
    let mut req = sample_request();
    req.timeout_ms = 150;
    let started = Instant::now();
    let err3 = backend3.synthesize(&req).unwrap_err();
    assert!(matches!(
        err3,
        AgentError::Timeout {
            timeout_ms: 150,
            ..
        }
    ));
    assert!(
        started.elapsed().as_millis() < 1_500,
        "agy timeout took too long: {:?}",
        started.elapsed()
    );
}

#[test]
fn default_backends_use_restrictive_flags_on_every_turn() {
    let mut req = sample_request();
    for session in [None, Some("resumed".to_string())] {
        req.session_id = session;
        let claude = ClaudeCodeBackend::default().build_args(&req);
        assert!(claude
            .windows(2)
            .any(|w| w == ["--permission-mode", "plan"]));
        assert!(claude.iter().any(|a| a == "--restricted"));
        assert!(claude.iter().any(|a| a == "--strict-mcp-config"));
        assert!(claude
            .windows(2)
            .any(|w| w == ["--tools", "Read,Grep,Glob"]));
        let agy = AgyBackend::default().build_args(&req);
        assert!(agy.windows(2).any(|w| w == ["--mode", "plan"]));
        assert!(agy.iter().any(|a| a == "--sandbox"));
    }
}

#[test]
fn default_backends_forward_configured_default_models_and_allow_clearing() {
    assert_eq!(DEFAULT_CODEX_MODEL, "gpt-6.2-sol");
    assert_eq!(DEFAULT_CLAUDE_MODEL, "claude-opus-5-5");
    assert_eq!(DEFAULT_AGY_MODEL, "gemini-4-neon-high");

    let mut req = sample_request();
    let expected_codex = std::env::var("KERVEX_CODEX_MODEL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_CODEX_MODEL.to_string());
    let expected_claude = std::env::var("KERVEX_CLAUDE_MODEL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_CLAUDE_MODEL.to_string());
    let expected_agy = std::env::var("KERVEX_AGY_MODEL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_AGY_MODEL.to_string());

    assert_eq!(CodexConfig::default().model.as_deref(), Some(expected_codex.as_str()));
    assert_eq!(ClaudeConfig::default().model.as_deref(), Some(expected_claude.as_str()));
    assert_eq!(AgyConfig::default().model.as_deref(), Some(expected_agy.as_str()));

    for session in [None, Some("resumed".to_string())] {
        req.session_id = session.clone();
        let claude = ClaudeCodeBackend::default().build_args(&req);
        assert!(
            claude
                .windows(2)
                .any(|w| w == ["--model", expected_claude.as_str()]),
            "missing default claude model in {claude:?}"
        );
        let claude_no_model =
            ClaudeCodeBackend::with_config(ClaudeConfig::default().without_model()).build_args(&req);
        assert!(!claude_no_model.iter().any(|a| a == "--model"));

        let agy = AgyBackend::default().build_args(&req);
        assert!(
            agy.windows(2)
                .any(|w| w == ["--model", expected_agy.as_str()]),
            "missing default agy model in {agy:?}"
        );
        let agy_no_model =
            AgyBackend::with_config(AgyConfig::default().without_model()).build_args(&req);
        assert!(!agy_no_model.iter().any(|a| a == "--model"));

        let sent = Arc::new(Mutex::new(Vec::new()));
        let factory = Arc::new(InMemoryFactory {
            sent: Arc::clone(&sent),
            scripted_replies: vec![
                r#"{"id":1,"result":{"serverInfo":{"name":"in-mem-codex"}}}"#.to_string(),
                r#"{"id":2,"result":{"thread":{"id":"thr_def"}}}"#.to_string(),
                r#"{"id":3,"result":{"turn":{"id":"turn_def"}}}"#.to_string(),
                r#"{"method":"item/completed","params":{"item":{"type":"agentMessage","phase":"final_answer","text":"ok"}}}"#.to_string(),
                r#"{"method":"turn/completed","params":{"turn":{"id":"turn_def","status":"completed"}}}"#.to_string(),
            ],
        });
        let codex = CodexAppServerBackend::with_transport_factory(CodexConfig::default(), factory);
        codex.synthesize(&req).expect("default codex request should succeed");
        let frames = sent.lock().unwrap();
        let expected_model_field = format!(r#""model":"{expected_codex}""#);
        assert!(
            frames[2].contains(&expected_model_field),
            "missing {expected_model_field} in {}",
            frames[2]
        );
    }

    let sent_no_model = Arc::new(Mutex::new(Vec::new()));
    let factory_no_model = Arc::new(InMemoryFactory {
        sent: Arc::clone(&sent_no_model),
        scripted_replies: vec![
            r#"{"id":1,"result":{"serverInfo":{"name":"in-mem-codex"}}}"#.to_string(),
            r#"{"id":2,"result":{"thread":{"id":"thr_nomodel"}}}"#.to_string(),
            r#"{"id":3,"result":{"turn":{"id":"turn_nomodel"}}}"#.to_string(),
            r#"{"method":"item/completed","params":{"item":{"type":"agentMessage","phase":"final_answer","text":"ok"}}}"#.to_string(),
            r#"{"method":"turn/completed","params":{"turn":{"id":"turn_nomodel","status":"completed"}}}"#.to_string(),
        ],
    });
    let codex_no_model = CodexAppServerBackend::with_transport_factory(
        CodexConfig::default().without_model(),
        factory_no_model,
    );
    codex_no_model
        .synthesize(&sample_request())
        .expect("codex without_model should succeed");
    assert!(!sent_no_model.lock().unwrap()[2].contains(r#""model":"#));
}

#[test]
fn default_synthesis_planner_and_rewrite_timeouts_are_300s_plus() {
    assert_eq!(DEFAULT_TIMEOUT_MS, 300_000);
    assert_eq!(DEFAULT_PLANNER_TIMEOUT_MS, 300_000);
    assert_eq!(DEFAULT_PER_TURN_TIMEOUT_MS, 300_000);
    assert_eq!(DEFAULT_TOTAL_TIMEOUT_MS, 1_200_000);

    let req = SynthesisRequest::new("slot.copy_bounded", "aarch64/raw/apple-arm64/none", "noop");
    assert_eq!(req.effective_timeout_ms(), DEFAULT_TIMEOUT_MS);

    let expected_override = std::env::var("KERVEX_AGENT_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0);
    let expected_turn = expected_override.unwrap_or(300_000);

    let host_cfg = LoopHostConfig::new("slots", "store", "work");
    assert_eq!(host_cfg.planner_timeout_ms, expected_turn);

    let rw_cfg = RewriteConfig::new("slot.copy_bounded", "suite.toml", "store", "work", "noop");
    assert_eq!(rw_cfg.per_turn_timeout_ms, expected_turn);
    assert_eq!(
        rw_cfg.total_timeout_ms,
        DEFAULT_TOTAL_TIMEOUT_MS.max(expected_turn)
    );
}

#[test]
fn claude_large_prompt_is_stdin_only() {
    let tmp = TempDir::new("claude-stdin");
    let input = tmp.path().join("stdin");
    let args = tmp.path().join("argv");
    let script = tmp.write_script("mock", &format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\ncat > '{}'\nprintf '%s\\n' '{{\"result\":\"ok\"}}'\n",
        args.display(), input.display()));
    let backend = ClaudeCodeBackend::with_config(ClaudeConfig::default().with_binary(script));
    let mut req = sample_request();
    req.prompt = "PRIVATE_PROMPT".repeat(20_000);
    backend.synthesize(&req).unwrap();
    assert_eq!(fs::read_to_string(input).unwrap(), req.render_prompt());
    assert!(!fs::read_to_string(args).unwrap().contains("PRIVATE_PROMPT"));
}

#[test]
fn agy_oversized_prompt_rejected_before_spawn() {
    let tmp = TempDir::new("agy-size");
    let marker = tmp.path().join("spawned");
    let script = tmp.write_script(
        "mock",
        &format!(
            "#!/bin/sh\ntouch '{}'\nprintf '%s\\n' '{{\"result\":\"ok\"}}'\n",
            marker.display()
        ),
    );
    let backend = AgyBackend::with_config(AgyConfig::default().with_binary(script));
    let mut req = sample_request();
    req.prompt = "x".repeat(128 * 1024);
    let err = backend
        .synthesize(&req)
        .expect_err("oversized argv must be rejected");
    assert!(
        matches!(err, AgentError::InvalidResponse { ref detail, .. } if detail.contains("prompt size")),
        "{err:?}"
    );
    assert!(!marker.exists());
}

fn scripted_codex(incoming: Vec<String>) -> CodexAppServerBackend {
    CodexAppServerBackend::with_transport_factory(
        CodexConfig::default(),
        Arc::new(InMemoryFactory {
            sent: Arc::new(Mutex::new(Vec::new())),
            scripted_replies: incoming,
        }),
    )
}

fn setup_frames() -> Vec<String> {
    vec![
        r#"{"id":1,"result":{}}"#.into(),
        r#"{"id":2,"result":{"thread":{"id":"t"}}}"#.into(),
        r#"{"id":3,"result":{}}"#.into(),
    ]
}

#[test]
fn codex_rejects_buffer_overflow() {
    for (method, repeats, expected) in [
        ("noise", 1, "frame size"),
        ("noise", 10, "transcript size"),
        ("item/agentMessage/delta", 5, "message size"),
    ] {
        let mut frames = setup_frames();
        let size = if repeats == 1 {
            1024 * 1024 + 1
        } else {
            900_000
        };
        let payload = "x".repeat(size);
        frames.extend(
            (0..repeats)
                .map(|_| format!(r#"{{"method":"{method}","params":{{"delta":"{payload}"}}}}"#)),
        );
        frames.push(r#"{"method":"turn/completed","params":{}}"#.into());
        let err = scripted_codex(frames)
            .synthesize(&sample_request())
            .expect_err("overflow must not succeed");
        assert!(
            matches!(err, AgentError::Protocol { ref detail, .. } if detail.contains(expected)),
            "{expected}: {err:?}"
        );
    }
}

#[test]
fn cli_rejects_capture_overflow() {
    let tmp = TempDir::new("capture-overflow");
    let script = tmp.write_script(
        "mock",
        "#!/bin/sh\ndd if=/dev/zero bs=1048576 count=9 2>/dev/null | tr '\\000' x\n",
    );
    let backend = AgyBackend::with_config(
        AgyConfig::default()
            .with_binary(script)
            .with_output_format("text"),
    );
    let err = backend
        .synthesize(&sample_request())
        .expect_err("capture overflow must not truncate successfully");
    assert!(
        matches!(err, AgentError::Io { ref detail, .. } if detail.contains("capture size")),
        "{err:?}"
    );
}

#[test]
fn backend_cleanup_terminates_descendants_even_after_parent_exit() {
    for codex in [false, true] {
        for parent_exits in [false, true] {
            let tmp = TempDir::new("descendants");
            let marker = tmp.path().join("mutation");
            let ready = tmp.path().join("ready");
            let launch = format!(
                "(sleep 2; printf mutation > '{}') &\nprintf ready > '{}'\n",
                marker.display(),
                ready.display()
            );
            let finish = if !parent_exits {
                "sleep 3"
            } else if codex {
                "printf '%s\\n' '{\"id\":3,\"result\":{}}' '{\"method\":\"turn/completed\",\"params\":{\"turn\":{\"status\":\"completed\"}}}'"
            } else {
                "printf '%s\\n' '{\"result\":\"ok\"}'"
            };
            let action = format!("{launch}{finish}\n");
            let body = if codex {
                codex_script_at_phase("turn/start", &action)
            } else {
                format!("#!/bin/sh\n{action}")
            };
            let script = tmp.write_script("mock", &body);
            let backend = mock_backend(if codex { "codex" } else { "agy" }, &script);
            let mut req = sample_request();
            req.timeout_ms = 1_500;
            let result = backend.synthesize(&req);
            assert!(ready.exists(), "fixture must have launched descendant: codex={codex}, parent_exits={parent_exits}, result={result:?}");
            if parent_exits {
                result.unwrap();
            } else {
                assert!(
                    matches!(result, Err(AgentError::Timeout { .. })),
                    "{result:?}"
                );
            }
            // Old code has only finite-lived descendants, so red tests also clean up.
            std::thread::sleep(std::time::Duration::from_millis(2_200));
            assert!(
                !marker.exists(),
                "descendant mutated after return: codex={codex}, parent_exits={parent_exits}"
            );
        }
    }
}

#[test]
fn codex_nonreading_stdin_times_out() {
    let tmp = TempDir::new("blocked-write");
    let script = tmp.write_script(
        "mock",
        &codex_script_at_phase(
            "thread/start",
            r#"
# Observe a prefix of the actual turn frame, then stop consuming the pipe.
dd bs=1 count=64 of=/dev/null 2>/dev/null
printf '%s\n' "$$" > write-phase
sleep 8
printf voluntary > voluntary-exit
exit 0
"#,
        ),
    );
    let mut host = HostFixture::spawn(&tmp, "blocked-write", "codex", &script, 1);
    let group = host.groups[0].clone();
    assert!(
        wait_until(Duration::from_secs(5), || group
            .join("write-phase")
            .exists()),
        "turn frame never reached the nonreading pipe"
    );
    let status = host
        .wait(Duration::from_secs(3))
        .expect("blocked-write watchdog: host did not return by the I/O deadline");
    assert!(
        status.success(),
        "{}",
        fs::read_to_string(tmp.path().join("host.log")).unwrap()
    );
    let result = fs::read_to_string(group.join("result")).unwrap();
    assert!(result.contains("Timeout"), "{result}");
    assert!(
        !group.join("voluntary-exit").exists(),
        "mock must not end the write by voluntarily exiting"
    );
}

#[test]
fn cli_stdin_nonreader_respects_deadline() {
    let tmp = TempDir::new("cli-nonreader");
    let script = tmp.write_script("mock", "#!/bin/sh\nsleep 3\n");
    let backend = ClaudeCodeBackend::with_config(ClaudeConfig::default().with_binary(script));
    let mut req = sample_request();
    req.prompt = "x".repeat(8 * 1024 * 1024);
    req.timeout_ms = 1_000;
    let started = Instant::now();
    assert!(matches!(
        backend.synthesize(&req),
        Err(AgentError::Timeout { .. })
    ));
    assert!(
        started.elapsed().as_millis() < 2_000,
        "stdin delivery escaped budget"
    );
}

#[test]
fn codex_start_and_resume_share_custom_thread_params() {
    let config = CodexConfig::default()
        .with_model("test-model")
        .with_sandbox_mode(Some("workspace-write".into()))
        .with_rpc_approval_policy(Some("on-request".into()));
    for session in [None, Some("existing".into())] {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut frames = setup_frames();
        frames.push(r#"{"method":"turn/completed","params":{"turn":{"status":"completed"}}}"#.into());
        let factory = Arc::new(InMemoryFactory {
            sent: Arc::clone(&sent),
            scripted_replies: frames,
        });
        let backend = CodexAppServerBackend::with_transport_factory(config.clone(), factory);
        let mut req = sample_request();
        req.session_id = session;
        req.working_dir = Some("/work/scratch".into());
        backend.synthesize(&req).unwrap();
        let frames = sent.lock().unwrap();
        for field in [
            r#""sandbox":"workspace-write""#,
            r#""approvalPolicy":"on-request""#,
            r#""model":"test-model""#,
            r#""cwd":"/work/scratch""#,
        ] {
            assert!(frames[2].contains(field), "missing {field}: {}", frames[2]);
        }
    }
}

#[test]
fn codex_stdio_limits_unterminated_frames_and_joins_bounded_reader() {
    let tmp = TempDir::new("codex-line-cap");
    for body in [
        // No newline: the reader must stop allocation before read_line can finish.
        "dd if=/dev/zero bs=1048576 count=2 2>/dev/null | tr '\\000' x\nsleep 3\n",
        // Queue producer blocks after two frames while the consumer rejects the
        // first malformed frame. Closing must disconnect it before joining.
        "printf '%s\\n' bad-json\ni=0; while [ $i -lt 5000 ]; do printf '%s\\n' '{}'; i=$((i+1)); done\nsleep 3\n",
    ] {
        let script = tmp.write_script("mock", &format!("#!/bin/sh\n{body}"));
        let backend = CodexAppServerBackend::with_config(CodexConfig::default().with_binary(script));
        let mut req = sample_request();
        req.timeout_ms = 2_000;
        let started = Instant::now();
        let err = backend.synthesize(&req).unwrap_err();
        assert!(matches!(err, AgentError::Protocol { .. } | AgentError::Io { .. }), "{err:?}");
        assert!(started.elapsed().as_millis() < 2_500);
    }
}

fn mock_backend(kind: &str, script: &Path) -> Box<dyn AgentBackend> {
    match kind {
        "claude" => Box::new(ClaudeCodeBackend::with_config(
            ClaudeConfig::default().with_binary(script),
        )),
        "agy" => Box::new(AgyBackend::with_config(
            AgyConfig::default().with_binary(script),
        )),
        "codex" => Box::new(CodexAppServerBackend::with_config(
            CodexConfig::default().with_binary(script),
        )),
        _ => panic!("unknown fixture backend"),
    }
}

fn codex_script_at_phase(phase: &str, body: &str) -> String {
    let on_start = if phase == "thread/start" { body } else { "" };
    let on_turn = if phase == "turn/start" { body } else { "" };
    format!(
        r#"#!/bin/sh
while IFS= read -r line; do
case "$line" in
*'"method":"initialize"'*) printf '%s\n' '{{"id":1,"result":{{}}}}';;
*'"method":"thread/start"'*) printf '%s\n' '{{"id":2,"result":{{"thread":{{"id":"t"}}}}}}'
{on_start}
;;
*'"method":"turn/start"'*) {on_turn}
exit 0;;
esac
done
"#
    )
}

fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while !condition() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

fn send_signal(pid: i32, signal: i32) {
    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }
    unsafe {
        kill(pid, signal);
    }
}

/// A real host process, with an independent watchdog and cleanup even when a
/// deliberately regressed host leaves its backend groups alive.
struct HostFixture {
    child: Child,
    groups: Vec<PathBuf>,
}

impl HostFixture {
    fn spawn(tmp: &TempDir, mode: &str, kind: &str, script: &Path, count: usize) -> Self {
        let groups: Vec<_> = (0..count)
            .map(|i| tmp.path().join(format!("group-{i}")))
            .collect();
        for group in &groups {
            fs::create_dir(group).unwrap();
        }
        let log = fs::File::create(tmp.path().join("host.log")).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "backend_host_fixture", "--nocapture"])
            .env("KERVEX_TEST_HOST_MODE", mode)
            .env("KERVEX_TEST_HOST_KIND", kind)
            .env("KERVEX_TEST_HOST_SCRIPT", script)
            .env("KERVEX_TEST_HOST_ROOT", tmp.path())
            .env("KERVEX_TEST_HOST_COUNT", count.to_string())
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn_guarded()
            .unwrap();
        Self { child, groups }
    }

    fn wait(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let mut status = None;
        wait_until(timeout, || {
            status = self.child.try_wait().unwrap();
            status.is_some()
        });
        status
    }
}

impl Drop for HostFixture {
    fn drop(&mut self) {
        let cleanup_groups = self.child.try_wait().unwrap().is_none() || std::thread::panicking();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if !cleanup_groups {
            return;
        }
        for group in &self.groups {
            for name in ["ready", "write-phase"] {
                if let Ok(pid) = fs::read_to_string(group.join(name)) {
                    if let Ok(pid) = pid.trim().parse::<i32>() {
                        if pid > 0 {
                            send_signal(-pid, 9);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn backend_host_fixture() {
    let Ok(mode) = std::env::var("KERVEX_TEST_HOST_MODE") else {
        return;
    };
    let root = PathBuf::from(std::env::var_os("KERVEX_TEST_HOST_ROOT").unwrap());
    let script = PathBuf::from(std::env::var_os("KERVEX_TEST_HOST_SCRIPT").unwrap());
    let kind = std::env::var("KERVEX_TEST_HOST_KIND").unwrap();
    let count: usize = std::env::var("KERVEX_TEST_HOST_COUNT")
        .unwrap()
        .parse()
        .unwrap();
    std::thread::scope(|scope| {
        for i in 0..count {
            let (root, script, kind, mode) = (&root, &script, &kind, &mode);
            scope.spawn(move || {
                let mut req = sample_request();
                req.working_dir = Some(root.join(format!("group-{i}")));
                req.timeout_ms = if mode == "blocked-write" {
                    2_000
                } else {
                    10_000
                };
                if mode == "blocked-write" {
                    req.prompt = "x".repeat(8 * 1024 * 1024);
                }
                let backend = mock_backend(kind, script);
                let result = backend.synthesize(&req);
                if mode == "blocked-write" {
                    fs::write(
                        req.working_dir.as_ref().unwrap().join("result"),
                        format!("{result:?}"),
                    )
                    .unwrap();
                    return;
                }
                panic!("interrupt fixture unexpectedly returned: mode={mode}, result={result:?}");
            });
        }
    });
}

#[test]
fn host_termination_kills_every_backend_group_before_exit() {
    use std::os::unix::process::ExitStatusExt;
    for kind in ["claude", "agy", "codex"] {
        for signal in [2, 15, 1] {
            let tmp = TempDir::new("host-signal");
            let body = r#"(
i=0
while [ ! -f release ] && [ "$i" -lt 200 ]; do sleep 0.02; i=$((i+1)); done
if [ -f release ]; then sleep 0.2; printf mutation > sentinel; fi
) &
printf '%s\n' "$$" > ready
sleep 10
"#;
            let source = if kind == "codex" {
                codex_script_at_phase("turn/start", body)
            } else {
                format!("#!/bin/sh\n{body}")
            };
            let script = tmp.write_script("mock", &source);
            let mut host = HostFixture::spawn(&tmp, "interrupt", kind, &script, 2);
            assert!(
                wait_until(Duration::from_secs(5), || host
                    .groups
                    .iter()
                    .all(|dir| dir.join("ready").exists())),
                "both backend groups must be running"
            );
            assert!(host.groups.iter().all(|dir| !dir.join("sentinel").exists()));
            send_signal(host.child.id() as i32, signal);
            let status = host
                .wait(Duration::from_secs(2))
                .expect("host termination watchdog");
            assert_eq!(
                status.signal(),
                Some(signal),
                "preserve default signal termination"
            );
            for dir in &host.groups {
                fs::write(dir.join("release"), "go").unwrap();
            }
            std::thread::sleep(Duration::from_millis(600));
            assert!(
                host.groups.iter().all(|dir| !dir.join("sentinel").exists()),
                "orphaned backend mutated after host signal: {kind}, signal={signal}"
            );
        }
    }
}

#[test]
fn cli_process_cwd_is_the_supplied_scratch_on_fresh_and_resumed_turns() {
    let tmp = TempDir::new("cli-cwd");
    let scratch = tmp.path().join("authorized-scratch");
    fs::create_dir(&scratch).unwrap();
    let observed = tmp.path().join("observed-cwd");
    let script = tmp.write_script(
        "mock",
        &format!(
            "#!/bin/sh\ncat > /dev/null\npwd > '{}'\nprintf '%s\\n' '{{\"result\":\"ok\"}}'\n",
            observed.display()
        ),
    );
    for kind in ["claude", "agy"] {
        for session in [None, Some("resumed".into())] {
            let mut req = sample_request();
            req.working_dir = Some(scratch.clone());
            req.session_id = session;
            mock_backend(kind, &script).synthesize(&req).unwrap();
            let actual = fs::read_to_string(&observed).unwrap();
            assert_eq!(
                Path::new(actual.trim()),
                fs::canonicalize(&scratch).unwrap(),
                "backend={kind}, session={:?}",
                req.session_id
            );
        }
    }
}

#[test]
fn spawned_backends_do_not_inherit_the_spawn_signal_block() {
    let tmp = TempDir::new("child-signal-mask");
    for kind in ["claude", "agy", "codex"] {
        let body = if kind == "codex" {
            codex_script_at_phase("turn/start", "kill -TERM $$\nprintf '%s\\n' '{\"id\":3,\"result\":{}}' '{\"method\":\"turn/completed\",\"params\":{}}'")
        } else {
            "#!/bin/sh\nkill -TERM $$\nprintf '%s\\n' '{\"result\":\"SIGTERM was incorrectly blocked\"}'\n".into()
        };
        let script = tmp.write_script("mock", &body);
        assert!(
            mock_backend(kind, &script)
                .synthesize(&sample_request())
                .is_err(),
            "{kind} must receive its own SIGTERM normally"
        );
    }
}

#[test]
fn codex_turn_outcome_requires_explicit_completed_status_and_survives_retries() {
    let completed = r#"{"method":"turn/completed","params":{"turn":{"status":"completed"}}}"#;
    let mut retried = setup_frames();
    retried.push(r#"{"method":"error","params":{"willRetry":true,"error":{"message":"stream reset"}}}"#.into());
    retried.push(r#"{"method":"item/completed","params":{"item":{"type":"agentMessage","text":"done"}}}"#.into());
    retried.push(completed.into());
    let resp = scripted_codex(retried)
        .synthesize(&sample_request())
        .expect("retryable error continues the turn");
    assert_eq!(resp.proposed_summary, "done");

    let mut fatal = setup_frames();
    fatal.push(r#"{"method":"error","params":{"willRetry":false,"error":{"message":"quota"}}}"#.into());
    fatal.push(completed.into());
    assert!(scripted_codex(fatal).synthesize(&sample_request()).is_err());

    let mut missing = setup_frames();
    missing.push(r#"{"method":"turn/completed","params":{}}"#.into());
    let err = scripted_codex(missing)
        .synthesize(&sample_request())
        .expect_err("missing status is not success");
    assert!(
        matches!(err, AgentError::Protocol { ref detail, .. } if detail.contains("missing")),
        "{err:?}"
    );
}

#[test]
fn invalid_inline_artifact_hex_fails_closed_for_every_backend() {
    for hex in [r#""zz""#, r#""""#, "42"] {
        let mut frames = setup_frames();
        frames.push(format!(
            r#"{{"method":"item/completed","params":{{"item":{{"type":"agentMessage","text":"x","artifactHex":{hex}}}}}}}"#
        ));
        frames.push(r#"{"method":"turn/completed","params":{"turn":{"status":"completed"}}}"#.into());
        let err = scripted_codex(frames)
            .synthesize(&sample_request())
            .expect_err("codex must reject");
        assert!(matches!(err, AgentError::InvalidResponse { .. }), "codex {hex}: {err:?}");

        let tmp = TempDir::new("bad-hex");
        let script = tmp.write_script(
            "mock",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' '{{\"type\":\"result\",\"is_error\":false,\"result\":\"x\",\"artifact_hex\":{hex}}}'\n"
            ),
        );
        for kind in ["claude", "agy"] {
            let err = mock_backend(kind, &script)
                .synthesize(&sample_request())
                .expect_err("must reject");
            assert!(matches!(err, AgentError::InvalidResponse { .. }), "{kind} {hex}: {err:?}");
        }
    }
}
