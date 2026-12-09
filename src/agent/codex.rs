//! Primary AI agent backend: **Codex App Server** (`codex app-server`).
//!
//! Communicates over newline-delimited JSON-RPC 2.0 on `stdin`/`stdout`
//! (`stderr` is drained separately for diagnostics so tracing logs never
//! corrupt the JSONL wire stream):
//!
//! 1. Client -> Server: `initialize` request (`id = 1`)
//! 2. Server -> Client: `initialize` response (`id = 1`)
//! 3. Client -> Server: `initialized` notification
//! 4. Client -> Server: `thread/start` (or `thread/resume` when `session_id` is set, `id = 2`)
//! 5. Server -> Client: thread response (`result.thread.id`)
//! 6. Client -> Server: `turn/start` (`id = 3`) with `threadId` and text `input`
//! 7. Server -> Client: `turn/start` ack + streaming notifications
//!    (`item/agentMessage/delta`, `item/completed`, `turn/completed`, etc.)
//!
//! A [`CodexTransport`] + [`CodexTransportFactory`] abstraction separates wire
//! protocol logic from process spawning so tests can exercise both real child
//! stdio scripts and deterministic in-memory transports without network calls.

use crate::agent::json::{self, JsonValue};
use crate::agent::proc_util;
use crate::agent::{
    AgentBackend, AgentError, BackendCapabilities, BackendHealth, BackendKind, SynthesisRequest,
    SynthesisResponse,
};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const BACKEND_ID: &str = "codex-app-server";
const MAX_STDERR_BYTES: usize = 256 * 1024;

/// Policy applied if `codex app-server` sends a server-initiated approval request
/// (e.g. `item/commandExecution/requestApproval` or `item/fileChange/requestApproval`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalPolicy {
    /// Fail-closed default for autonomous Kervex synthesis: decline privileged side effects.
    #[default]
    Decline,
    /// Explicitly allow server-requested approvals when configured by the operator.
    Accept,
}

impl ApprovalPolicy {
    fn decision_str(self) -> &'static str {
        match self {
            ApprovalPolicy::Decline => "decline",
            ApprovalPolicy::Accept => "accept",
        }
    }
}

/// Configuration for [`CodexAppServerBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexConfig {
    /// Executable path or name in `PATH` (default: `"codex"`).
    pub binary: PathBuf,
    /// Arguments passed to spawn the app server (default: `["app-server"]`).
    pub args: Vec<String>,
    /// Client name sent in `initialize.params.clientInfo.name`.
    pub client_name: String,
    /// Client version sent in `initialize.params.clientInfo.version`.
    pub client_version: String,
    /// Optional model override sent in `thread/start.params.model`.
    pub model: Option<String>,
    /// Policy for handling server-initiated approval requests.
    pub approval_policy: ApprovalPolicy,
    /// Optional `thread/start.params.approvalPolicy` sent to `codex app-server`
    /// (`"never"`, `"on-request"`, or `"untrusted"`). Defaults to `Some("never")`
    /// so non-interactive synthesis never stalls in approval loops.
    pub rpc_approval_policy: Option<String>,
    /// Optional `thread/start.params.sandbox` sent to `codex app-server`
    /// (`"read-only"`, `"workspace-write"`, or `"danger-full-access"`).
    /// Defaults to `Some("read-only")` for safe read-only workspace inspection.
    pub sandbox_mode: Option<String>,
    /// Optional extra environment variables passed to the spawned process.
    pub env: Vec<(String, String)>,
}

impl Default for CodexConfig {
    fn default() -> Self {
        let binary = std::env::var_os("KERVEX_CODEX_BIN")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("codex"));
        Self {
            binary,
            args: vec!["app-server".to_string()],
            client_name: "kervex".to_string(),
            client_version: env!("CARGO_PKG_VERSION").to_string(),
            model: None,
            approval_policy: ApprovalPolicy::Decline,
            rpc_approval_policy: Some("never".to_string()),
            sandbox_mode: Some("read-only".to_string()),
            env: Vec::new(),
        }
    }
}

impl CodexConfig {
    /// Sets a custom executable path (useful for pinned installs or test scripts).
    pub fn with_binary(mut self, binary: impl Into<PathBuf>) -> Self {
        self.binary = binary.into();
        self
    }

    /// Overrides the CLI arguments passed to the binary.
    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Sets an optional model identifier forwarded in `thread/start`.
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    /// Sets the approval policy for server-initiated approval requests.
    pub fn with_approval_policy(mut self, policy: ApprovalPolicy) -> Self {
        self.approval_policy = policy;
        self
    }

    /// Sets `thread/start.params.approvalPolicy` (e.g. `"never"`, `"on-request"`, `"untrusted"`).
    pub fn with_rpc_approval_policy(mut self, policy: Option<String>) -> Self {
        self.rpc_approval_policy = policy;
        self
    }

    /// Sets `thread/start.params.sandbox` (e.g. `"read-only"`, `"workspace-write"`).
    pub fn with_sandbox_mode(mut self, mode: Option<String>) -> Self {
        self.sandbox_mode = mode;
        self
    }

    /// Adds an environment variable override for the spawned app-server process.
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }
}

/// Line-oriented bidirectional transport abstraction for Codex App Server JSONL messages.
pub trait CodexTransport: Send {
    /// Writes a single JSONL frame (without trailing newline; transport appends `\n` and flushes).
    fn write_line(&mut self, line: &str) -> Result<(), AgentError>;

    /// Reads the next JSONL frame before `deadline`.
    ///
    /// Returns `Ok(None)` on clean EOF, `Err(AgentError::Timeout { .. })` when
    /// `deadline` expires, or `Err(AgentError::Io { .. })` on read error.
    fn read_line_until(
        &mut self,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<Option<String>, AgentError>;

    /// Returns any captured `stderr` diagnostics from the transport.
    fn stderr_summary(&mut self) -> String {
        String::new()
    }

    /// Shuts down the transport cleanly (closing stdin and reaping any child process).
    fn close(&mut self);
}

/// Factory opening a fresh [`CodexTransport`] session for a synthesis request.
pub trait CodexTransportFactory: Send + Sync {
    fn open(&self, req: &SynthesisRequest) -> Result<Box<dyn CodexTransport>, AgentError>;
}

/// Default process-backed transport factory spawning `codex app-server`.
struct StdioProcessTransportFactory {
    config: CodexConfig,
}

impl CodexTransportFactory for StdioProcessTransportFactory {
    fn open(&self, req: &SynthesisRequest) -> Result<Box<dyn CodexTransport>, AgentError> {
        let mut cmd = Command::new(&self.config.binary);
        cmd.args(&self.config.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(ref dir) = req.working_dir {
            cmd.current_dir(dir);
        }
        for (k, v) in &self.config.env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                AgentError::BinaryNotFound {
                    backend: BACKEND_ID.to_string(),
                    binary: self.config.binary.display().to_string(),
                }
            } else {
                AgentError::SpawnFailed {
                    backend: BACKEND_ID.to_string(),
                    detail: err.to_string(),
                }
            }
        })?;

        let stdin = child.stdin.take().ok_or_else(|| AgentError::SpawnFailed {
            backend: BACKEND_ID.to_string(),
            detail: "failed to capture child stdin".to_string(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| AgentError::SpawnFailed {
            backend: BACKEND_ID.to_string(),
            detail: "failed to capture child stdout".to_string(),
        })?;
        let stderr = child.stderr.take();

        let (tx, rx) = mpsc::channel::<Result<Option<String>, String>>();
        let stdout_thread = thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        let _ = tx.send(Ok(None));
                        break;
                    }
                    Ok(_) => {
                        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
                        if tx.send(Ok(Some(trimmed))).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err.to_string()));
                        break;
                    }
                }
            }
        });

        let stderr_thread = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut err_pipe) = stderr {
                let mut chunk = [0u8; 4096];
                loop {
                    match err_pipe.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            let rem = MAX_STDERR_BYTES.saturating_sub(buf.len());
                            if rem > 0 {
                                buf.extend_from_slice(&chunk[..n.min(rem)]);
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        });

        Ok(Box::new(StdioProcessTransport {
            child,
            stdin: Some(stdin),
            rx,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
            stderr_cache: None,
            closed: false,
        }))
    }
}

struct StdioProcessTransport {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<Result<Option<String>, String>>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<String>>,
    stderr_cache: Option<String>,
    closed: bool,
}

impl CodexTransport for StdioProcessTransport {
    fn write_line(&mut self, line: &str) -> Result<(), AgentError> {
        let stdin = self.stdin.as_mut().ok_or_else(|| AgentError::Io {
            backend: BACKEND_ID.to_string(),
            detail: "stdin already closed".to_string(),
        })?;
        stdin
            .write_all(line.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .and_then(|_| stdin.flush())
            .map_err(|err| AgentError::Io {
                backend: BACKEND_ID.to_string(),
                detail: format!("failed to write JSON-RPC frame: {err}"),
            })
    }

    fn read_line_until(
        &mut self,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<Option<String>, AgentError> {
        let now = Instant::now();
        if now >= deadline {
            return Err(AgentError::Timeout {
                backend: BACKEND_ID.to_string(),
                timeout_ms,
            });
        }
        let remaining = deadline.saturating_duration_since(now);
        match self.rx.recv_timeout(remaining) {
            Ok(Ok(opt_line)) => Ok(opt_line),
            Ok(Err(err)) => Err(AgentError::Io {
                backend: BACKEND_ID.to_string(),
                detail: err,
            }),
            Err(RecvTimeoutError::Timeout) => Err(AgentError::Timeout {
                backend: BACKEND_ID.to_string(),
                timeout_ms,
            }),
            Err(RecvTimeoutError::Disconnected) => Ok(None),
        }
    }

    fn stderr_summary(&mut self) -> String {
        if let Some(ref cached) = self.stderr_cache {
            return cached.clone();
        }
        self.close();
        self.stderr_cache.clone().unwrap_or_default()
    }

    fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        // Close stdin first to signal graceful shutdown.
        self.stdin.take();

        // Give the child a brief window to exit cleanly, then terminate it.
        let grace_deadline = Instant::now() + Duration::from_millis(150);
        let mut force_killed = false;
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if Instant::now() >= grace_deadline {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        force_killed = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    force_killed = true;
                    break;
                }
            }
        }

        // Only block joining pipe reader threads if the child exited cleanly on its own.
        // If we had to force-kill (e.g. on timeout), a grandchild may still hold the pipe
        // FD open; detaching the reader threads avoids stalling teardown.
        if !force_killed {
            if let Some(handle) = self.stdout_thread.take() {
                let _ = handle.join();
            }
            if let Some(handle) = self.stderr_thread.take() {
                self.stderr_cache = handle.join().ok();
            }
        } else {
            self.stdout_thread.take();
            self.stderr_thread.take();
        }
    }
}

impl Drop for StdioProcessTransport {
    fn drop(&mut self) {
        self.close();
    }
}

/// Primary Kervex agent backend driving **Codex App Server** (`codex app-server`).
pub struct CodexAppServerBackend {
    config: CodexConfig,
    transport_factory: Arc<dyn CodexTransportFactory>,
}

impl Default for CodexAppServerBackend {
    fn default() -> Self {
        Self::with_config(CodexConfig::default())
    }
}

impl CodexAppServerBackend {
    /// Creates a Codex App Server backend with default configuration (`codex app-server`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a Codex App Server backend using explicit [`CodexConfig`].
    pub fn with_config(config: CodexConfig) -> Self {
        let factory = Arc::new(StdioProcessTransportFactory {
            config: config.clone(),
        });
        Self {
            config,
            transport_factory: factory,
        }
    }

    /// Creates a Codex App Server backend backed by a custom [`CodexTransportFactory`]
    /// (for deterministic in-memory unit/integration testing).
    pub fn with_transport_factory(
        config: CodexConfig,
        factory: Arc<dyn CodexTransportFactory>,
    ) -> Self {
        Self {
            config,
            transport_factory: factory,
        }
    }

    /// Returns the active [`CodexConfig`].
    pub fn config(&self) -> &CodexConfig {
        &self.config
    }

    fn send_request(
        transport: &mut dyn CodexTransport,
        id: i64,
        method: &str,
        params: JsonValue,
    ) -> Result<(), AgentError> {
        let msg = json::obj([
            ("jsonrpc", JsonValue::String("2.0".to_string())),
            ("id", JsonValue::Int(id)),
            ("method", JsonValue::String(method.to_string())),
            ("params", params),
        ]);
        transport.write_line(&msg.to_json_string())
    }

    fn send_notification(
        transport: &mut dyn CodexTransport,
        method: &str,
        params: JsonValue,
    ) -> Result<(), AgentError> {
        let msg = json::obj([
            ("jsonrpc", JsonValue::String("2.0".to_string())),
            ("method", JsonValue::String(method.to_string())),
            ("params", params),
        ]);
        transport.write_line(&msg.to_json_string())
    }

    fn send_server_request_reply(
        transport: &mut dyn CodexTransport,
        id: &JsonValue,
        policy: ApprovalPolicy,
    ) -> Result<(), AgentError> {
        let msg = json::obj([
            ("jsonrpc", JsonValue::String("2.0".to_string())),
            ("id", id.clone()),
            (
                "result",
                json::obj([(
                    "decision",
                    JsonValue::String(policy.decision_str().to_string()),
                )]),
            ),
        ]);
        transport.write_line(&msg.to_json_string())
    }

    fn read_next_json(
        transport: &mut dyn CodexTransport,
        deadline: Instant,
        timeout_ms: u64,
        raw_lines: &mut Vec<String>,
        phase: &str,
    ) -> Result<JsonValue, AgentError> {
        loop {
            let line = match transport.read_line_until(deadline, timeout_ms)? {
                Some(line) => line,
                None => {
                    let stderr = transport.stderr_summary();
                    let detail = if stderr.trim().is_empty() {
                        format!("unexpected EOF from codex app-server while waiting for {phase}")
                    } else {
                        format!(
                            "unexpected EOF from codex app-server while waiting for {phase} (stderr: {})",
                            stderr.trim()
                        )
                    };
                    return Err(AgentError::Protocol {
                        backend: BACKEND_ID.to_string(),
                        detail,
                    });
                }
            };

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            raw_lines.push(trimmed.to_string());
            let parsed = json::parse(trimmed).map_err(|err| AgentError::Protocol {
                backend: BACKEND_ID.to_string(),
                detail: format!("malformed JSON-RPC frame during {phase}: {err}"),
            })?;
            if parsed.as_object().is_none() {
                return Err(AgentError::Protocol {
                    backend: BACKEND_ID.to_string(),
                    detail: format!("expected JSON object frame during {phase}"),
                });
            }
            return Ok(parsed);
        }
    }

    fn check_rpc_error(msg: &JsonValue) -> Result<(), AgentError> {
        if let Some(err_obj) = msg.get("error") {
            let code = err_obj
                .get("code")
                .and_then(JsonValue::as_i64)
                .unwrap_or(-32000);
            let message = err_obj
                .get("message")
                .and_then(JsonValue::as_str)
                .unwrap_or("unspecified JSON-RPC error")
                .to_string();
            return Err(AgentError::RpcError {
                backend: BACKEND_ID.to_string(),
                code,
                message,
            });
        }
        Ok(())
    }

    /// Reads frames until a JSON-RPC response matching `expected_id` arrives.
    fn await_response(
        &self,
        transport: &mut dyn CodexTransport,
        expected_id: i64,
        session: &mut SessionState,
        phase: &str,
    ) -> Result<JsonValue, AgentError> {
        loop {
            let msg = Self::read_next_json(
                transport,
                session.deadline,
                session.timeout_ms,
                &mut session.raw_lines,
                phase,
            )?;
            if msg.get("id").is_some() && msg.get("method").is_some() {
                // Server-initiated bidirectional request (e.g. approval).
                if let Some(req_id) = msg.get("id") {
                    Self::send_server_request_reply(
                        transport,
                        req_id,
                        self.config.approval_policy,
                    )?;
                    session.approval_count += 1;
                }
                continue;
            }
            if msg.get("id").and_then(JsonValue::as_i64) == Some(expected_id) {
                Self::check_rpc_error(&msg)?;
                return msg
                    .get("result")
                    .cloned()
                    .ok_or_else(|| AgentError::Protocol {
                        backend: BACKEND_ID.to_string(),
                        detail: format!(
                            "JSON-RPC response id={expected_id} missing both 'result' and 'error'"
                        ),
                    });
            }
            // Otherwise ignore unsolicited notifications during setup handshake.
        }
    }
}

struct SessionState {
    deadline: Instant,
    timeout_ms: u64,
    raw_lines: Vec<String>,
    approval_count: usize,
}

impl AgentBackend for CodexAppServerBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::CodexAppServer
    }

    fn name(&self) -> &str {
        "Codex App Server"
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_streaming: true,
            supports_sessions: true,
            protocol: "json-rpc-2.0-stdio".to_string(),
        }
    }

    fn probe(&self) -> BackendHealth {
        proc_util::probe_binary(&self.config.binary, "codex app-server JSON-RPC 2.0 stdio")
    }

    fn synthesize(&self, req: &SynthesisRequest) -> Result<SynthesisResponse, AgentError> {
        let timeout_ms = req.effective_timeout_ms();
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut transport = self.transport_factory.open(req)?;
        let result = self.run_session(transport.as_mut(), req, deadline, timeout_ms);
        transport.close();
        result
    }
}

impl CodexAppServerBackend {
    fn run_session(
        &self,
        transport: &mut dyn CodexTransport,
        req: &SynthesisRequest,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<SynthesisResponse, AgentError> {
        let mut session = SessionState {
            deadline,
            timeout_ms,
            raw_lines: Vec::new(),
            approval_count: 0,
        };
        let mut metadata = BTreeMap::new();
        metadata.insert("protocol".to_string(), "json-rpc-2.0-stdio".to_string());

        // 1. initialize handshake (id = 1)
        let init_params = json::obj([(
            "clientInfo",
            json::obj([
                ("name", JsonValue::String(self.config.client_name.clone())),
                (
                    "version",
                    JsonValue::String(self.config.client_version.clone()),
                ),
            ]),
        )]);
        Self::send_request(transport, 1, "initialize", init_params)?;
        let init_result = self.await_response(transport, 1, &mut session, "initialize")?;
        if let Some(ua) = init_result.get("userAgent").and_then(JsonValue::as_str) {
            metadata.insert("server_user_agent".to_string(), ua.to_string());
        }
        if let Some(server_name) = init_result
            .get_path(&["serverInfo", "name"])
            .and_then(JsonValue::as_str)
        {
            metadata.insert("server_name".to_string(), server_name.to_string());
        }

        // 2. initialized notification
        Self::send_notification(transport, "initialized", json::obj([]))?;

        // 3. thread/start or thread/resume (id = 2)
        let thread_id = if let Some(ref existing_tid) = req.session_id {
            let resume_params =
                json::obj([("threadId", JsonValue::String(existing_tid.clone()))]);
            Self::send_request(transport, 2, "thread/resume", resume_params)?;
            let res = self.await_response(transport, 2, &mut session, "thread/resume")?;
            extract_thread_id(&res).unwrap_or_else(|| existing_tid.clone())
        } else {
            let mut params_map = BTreeMap::new();
            if let Some(ref model) = self.config.model {
                params_map.insert("model".to_string(), JsonValue::String(model.clone()));
            }
            if let Some(ref dir) = req.working_dir {
                params_map.insert(
                    "cwd".to_string(),
                    JsonValue::String(dir.display().to_string()),
                );
            }
            if let Some(ref policy) = self.config.rpc_approval_policy {
                params_map.insert(
                    "approvalPolicy".to_string(),
                    JsonValue::String(policy.clone()),
                );
            }
            if let Some(ref sandbox) = self.config.sandbox_mode {
                params_map.insert("sandbox".to_string(), JsonValue::String(sandbox.clone()));
            }
            Self::send_request(transport, 2, "thread/start", JsonValue::Object(params_map))?;
            let res = self.await_response(transport, 2, &mut session, "thread/start")?;
            extract_thread_id(&res).ok_or_else(|| AgentError::InvalidResponse {
                backend: BACKEND_ID.to_string(),
                detail: "thread/start response missing result.thread.id".to_string(),
            })?
        };
        metadata.insert("thread_id".to_string(), thread_id.clone());

        // 4. turn/start (id = 3)
        let rendered_prompt = req.render_prompt();
        let turn_params = json::obj([
            ("threadId", JsonValue::String(thread_id.clone())),
            (
                "input",
                JsonValue::Array(vec![json::obj([
                    ("type", JsonValue::String("text".to_string())),
                    ("text", JsonValue::String(rendered_prompt)),
                ])]),
            ),
        ]);
        Self::send_request(transport, 3, "turn/start", turn_params)?;

        // 5. Event loop: await turn/start ack (id = 3) + streaming notifications until turn/completed.
        let mut turn_start_acked = false;
        let mut turn_completed = false;
        let mut turn_id: Option<String> = None;
        let mut delta_buf = String::new();
        let mut finalized_text: Option<String> = None;
        let mut final_answer_text: Option<String> = None;
        let mut notifications_received: usize = 0;
        let mut artifact_path: Option<PathBuf> = None;
        let mut artifact_bytes: Option<Vec<u8>> = None;

        while !(turn_start_acked && turn_completed) {
            let msg = Self::read_next_json(
                transport,
                session.deadline,
                session.timeout_ms,
                &mut session.raw_lines,
                "turn/start + streaming turn completion",
            )?;

            // Server-initiated request (has both id and method)
            if msg.get("id").is_some() && msg.get("method").is_some() {
                if let Some(req_id) = msg.get("id") {
                    Self::send_server_request_reply(
                        transport,
                        req_id,
                        self.config.approval_policy,
                    )?;
                    session.approval_count += 1;
                }
                continue;
            }

            // Response to turn/start (id = 3)
            if msg.get("id").and_then(JsonValue::as_i64) == Some(3) {
                Self::check_rpc_error(&msg)?;
                let res = msg.get("result").ok_or_else(|| AgentError::Protocol {
                    backend: BACKEND_ID.to_string(),
                    detail: "turn/start response missing both 'result' and 'error'".to_string(),
                })?;
                if let Some(tid) = res
                    .get_path(&["turn", "id"])
                    .or_else(|| res.get("turnId"))
                    .and_then(JsonValue::as_str)
                {
                    turn_id = Some(tid.to_string());
                }
                turn_start_acked = true;
                continue;
            }

            // Asynchronous notifications
            if let Some(method) = msg.get("method").and_then(JsonValue::as_str) {
                notifications_received += 1;
                let params = msg.get("params");
                match method {
                    "item/agentMessage/delta"
                    | "agentMessage/delta"
                    | "codex/event/agent_message_delta" => {
                        if let Some(delta) = params
                            .and_then(|p| p.get("delta"))
                            .and_then(JsonValue::as_str)
                        {
                            delta_buf.push_str(delta);
                        }
                    }
                    "item/completed" => {
                        if let Some(item) = params.and_then(|p| p.get("item")) {
                            let item_type = item
                                .get("type")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("");
                            if matches!(item_type, "agentMessage" | "agent_message") {
                                if let Some(text) = extract_item_text(item) {
                                    if item.get("phase").and_then(JsonValue::as_str)
                                        == Some("final_answer")
                                    {
                                        final_answer_text = Some(text.clone());
                                    }
                                    finalized_text = Some(text);
                                }
                            }
                            if artifact_path.is_none() {
                                artifact_path = item
                                    .get("artifactPath")
                                    .or_else(|| item.get("artifact_path"))
                                    .and_then(JsonValue::as_str)
                                    .map(PathBuf::from);
                            }
                            if artifact_bytes.is_none() {
                                artifact_bytes = item
                                    .get("artifactHex")
                                    .or_else(|| item.get("artifact_hex"))
                                    .and_then(JsonValue::as_str)
                                    .and_then(proc_util::decode_hex);
                            }
                        }
                    }
                    "turn/started" if turn_id.is_none() => {
                        turn_id = params
                            .and_then(|p| {
                                p.get_path(&["turn", "id"]).or_else(|| p.get("turnId"))
                            })
                            .and_then(JsonValue::as_str)
                            .map(ToString::to_string);
                    }
                    "turn/completed" => {
                        if turn_id.is_none() {
                            turn_id = params
                                .and_then(|p| {
                                    p.get_path(&["turn", "id"]).or_else(|| p.get("turnId"))
                                })
                                .and_then(JsonValue::as_str)
                                .map(ToString::to_string);
                        }

                        let status = params
                            .and_then(|p| {
                                p.get_path(&["turn", "status"]).or_else(|| p.get("status"))
                            })
                            .and_then(JsonValue::as_str)
                            .unwrap_or("completed");

                        metadata.insert("turn_status".to_string(), status.to_string());

                        if matches!(status, "failed" | "error" | "interrupted" | "cancelled") {
                            let err_msg = params
                                .and_then(|p| {
                                    p.get_path(&["turn", "error", "message"])
                                        .or_else(|| p.get_path(&["error", "message"]))
                                        .or_else(|| p.get("message"))
                                })
                                .and_then(JsonValue::as_str)
                                .unwrap_or("turn did not complete successfully");
                            return Err(AgentError::Protocol {
                                backend: BACKEND_ID.to_string(),
                                detail: format!("turn {status}: {err_msg}"),
                            });
                        }

                        // Fallback: check turn.items for an agentMessage if no delta/item text arrived.
                        if finalized_text.is_none() && delta_buf.is_empty() {
                            if let Some(items) = params
                                .and_then(|p| p.get_path(&["turn", "items"]))
                                .and_then(JsonValue::as_array)
                            {
                                for item in items.iter().rev() {
                                    let ty = item
                                        .get("type")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("");
                                    if matches!(ty, "agentMessage" | "agent_message") {
                                        if let Some(text) = extract_item_text(item) {
                                            finalized_text = Some(text);
                                            break;
                                        }
                                    }
                                }
                            }
                        }

                        turn_completed = true;
                    }
                    "turn/failed" | "error" => {
                        let detail = params
                            .and_then(|p| {
                                p.get_path(&["error", "message"])
                                    .or_else(|| p.get("message"))
                                    .or_else(|| p.get("error"))
                            })
                            .and_then(JsonValue::as_str)
                            .unwrap_or("codex app-server reported turn failure");
                        return Err(AgentError::Protocol {
                            backend: BACKEND_ID.to_string(),
                            detail: detail.to_string(),
                        });
                    }
                    _ => {}
                }
            }
        }

        if let Some(tid) = turn_id {
            metadata.insert("turn_id".to_string(), tid);
        }
        metadata.insert(
            "notifications_received".to_string(),
            notifications_received.to_string(),
        );
        if session.approval_count > 0 {
            metadata.insert(
                "approval_requests_handled".to_string(),
                session.approval_count.to_string(),
            );
        }

        let proposed_summary = final_answer_text
            .filter(|s| !s.is_empty())
            .or_else(|| finalized_text.filter(|s| !s.is_empty()))
            .unwrap_or(delta_buf);

        Ok(SynthesisResponse {
            backend_kind: BackendKind::CodexAppServer,
            session_id: Some(thread_id),
            proposed_summary,
            raw_output: session.raw_lines.join("\n"),
            artifact_bytes,
            artifact_path,
            metadata,
        })
    }
}

fn extract_thread_id(result: &JsonValue) -> Option<String> {
    result
        .get_path(&["thread", "id"])
        .or_else(|| result.get("threadId"))
        .or_else(|| result.get("id"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn extract_item_text(item: &JsonValue) -> Option<String> {
    if let Some(text) = item.get("text").and_then(JsonValue::as_str) {
        return Some(text.to_string());
    }
    if let Some(parts) = item.get("content").and_then(JsonValue::as_array) {
        let mut combined = String::new();
        for part in parts {
            if let Some(t) = part.get("text").and_then(JsonValue::as_str) {
                combined.push_str(t);
            }
        }
        if !combined.is_empty() {
            return Some(combined);
        }
    }
    None
}
