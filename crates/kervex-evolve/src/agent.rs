//! Multi-backend AI synthesis agent implementations and registry.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use kervex_evolve_spec::{
    AgentBackend, AgentEnvProfile, AgentError, AgyConfig, ApprovalPolicy, BackendCapabilities,
    BackendDescriptor, BackendFactory, BackendHealth, BackendKind, BackendRegistryPort,
    ClaudeConfig, CodexConfig, CodexTransport, CodexTransportFactory, SynthesisRequest,
    SynthesisResponse, DEFAULT_AGENT_JSON_DEPTH, DEFAULT_AGY_MODEL, DEFAULT_CLAUDE_MODEL,
    DEFAULT_CODEX_MODEL,
};

use crate::util::json::{self, JsonValue};
use crate::util::proc::{self, CommandOutput, DeadlineWriter, PinnedBinary};

const CODEX_BACKEND_ID: &str = "codex-app-server";
const CLAUDE_BACKEND_ID: &str = "claude-code";
const AGY_BACKEND_ID: &str = "agy";

const MAX_STDERR_BYTES: usize = 256 * 1024;
const MAX_FRAME_BYTES: usize = 1024 * 1024;
const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
// Linux MAX_ARG_STRLEN is 128 KiB including NUL. Reserve the final byte.
const MAX_PROMPT_BYTES: usize = 128 * 1024 - 1;

fn resolve_default_model(env_var: &str, default_model: &str) -> String {
    std::env::var(env_var)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default_model.to_string())
}

fn resolve_bin(env_var: &str, fallback: &str) -> PathBuf {
    std::env::var_os(env_var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(fallback))
}

fn validate_cli_output<'a>(
    backend: &str,
    output: &'a CommandOutput,
) -> Result<&'a str, AgentError> {
    if output.exit_code != Some(0) {
        let detail = if output.stderr.trim().is_empty() {
            &output.stdout
        } else {
            &output.stderr
        };
        return Err(AgentError::ProcessFailed {
            backend: backend.to_string(),
            exit_code: output.exit_code,
            stderr: detail.trim().to_string(),
        });
    }
    let trimmed = output.stdout.trim();
    if trimmed.is_empty() {
        return Err(AgentError::InvalidResponse {
            backend: backend.to_string(),
            detail: "backend returned empty stdout".to_string(),
        });
    }
    Ok(trimmed)
}

fn parse_json_payload(trimmed: &str) -> Result<JsonValue, String> {
    let value = match json::parse_json(trimmed, DEFAULT_AGENT_JSON_DEPTH) {
        Ok(value) => value,
        Err(_) => {
            let last_line = trimmed
                .lines()
                .rev()
                .find(|line| !line.trim().is_empty())
                .ok_or_else(|| "no JSON object found in stdout".to_string())?
                .trim();
            json::parse_json(last_line, DEFAULT_AGENT_JSON_DEPTH)?
        }
    };
    if value.as_object().is_some() {
        Ok(value)
    } else {
        Err("expected top-level JSON object".to_string())
    }
}

// ---------------------------------------------------------------------------
// Config helpers parameterized by AgentEnvProfile
// ---------------------------------------------------------------------------

pub fn default_codex_config(profile: &AgentEnvProfile) -> CodexConfig {
    CodexConfig {
        binary: resolve_bin(&profile.codex_bin_env, "codex"),
        args: vec!["app-server".to_string()],
        client_name: profile.client_name.clone(),
        client_version: profile.client_version.clone(),
        model: Some(resolve_default_model(
            &profile.codex_model_env,
            DEFAULT_CODEX_MODEL,
        )),
        approval_policy: ApprovalPolicy::Decline,
        rpc_approval_policy: Some("never".to_string()),
        sandbox_mode: Some("read-only".to_string()),
        env: Vec::new(),
    }
}

pub fn default_claude_config(profile: &AgentEnvProfile) -> ClaudeConfig {
    ClaudeConfig {
        binary: resolve_bin(&profile.claude_bin_env, "claude"),
        model: Some(resolve_default_model(
            &profile.claude_model_env,
            DEFAULT_CLAUDE_MODEL,
        )),
        permission_mode: Some("plan".to_string()),
        allowed_tools: Vec::new(),
        bare: false,
        extra_args: Vec::new(),
        env: Vec::new(),
    }
}

pub fn default_agy_config(profile: &AgentEnvProfile) -> AgyConfig {
    AgyConfig {
        binary: resolve_bin(&profile.agy_bin_env, "agy"),
        output_format: "json".to_string(),
        model: Some(resolve_default_model(
            &profile.agy_model_env,
            DEFAULT_AGY_MODEL,
        )),
        mode: Some("plan".to_string()),
        effort: None,
        sandbox: true,
        disable_slash_commands: true,
        extra_args: Vec::new(),
        env: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Codex App Server backend
// ---------------------------------------------------------------------------

struct StdioProcessTransportFactory {
    binary: PinnedBinary,
}

impl CodexTransportFactory for StdioProcessTransportFactory {
    fn open(
        &self,
        config: &CodexConfig,
        working_dir: Option<&Path>,
        _timeout_ms: u64,
    ) -> Result<Box<dyn CodexTransport>, AgentError> {
        let mut cmd = Command::new(self.binary.path(CODEX_BACKEND_ID)?);
        cmd.args(&config.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(dir) = working_dir {
            cmd.current_dir(dir);
        }
        for (k, v) in &config.env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                AgentError::BinaryNotFound {
                    backend: CODEX_BACKEND_ID.to_string(),
                    binary: config.binary.display().to_string(),
                }
            } else {
                AgentError::SpawnFailed {
                    backend: CODEX_BACKEND_ID.to_string(),
                    detail: err.to_string(),
                }
            }
        })?;

        let stdin = child.stdin.take().ok_or_else(|| AgentError::Io {
            backend: CODEX_BACKEND_ID.to_string(),
            detail: "missing piped stdin".to_string(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| AgentError::Io {
            backend: CODEX_BACKEND_ID.to_string(),
            detail: "missing piped stdout".to_string(),
        })?;
        let stderr = child.stderr.take().ok_or_else(|| AgentError::Io {
            backend: CODEX_BACKEND_ID.to_string(),
            detail: "missing piped stderr".to_string(),
        })?;

        let (tx, rx) = mpsc::sync_channel::<Result<Option<String>, String>>(1);
        let stdout_thread = thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut bytes = Vec::new();
                let result = reader
                    .by_ref()
                    .take((MAX_FRAME_BYTES + 1) as u64)
                    .read_until(b'\n', &mut bytes)
                    .and_then(|n| {
                        if bytes.len() > MAX_FRAME_BYTES {
                            return Err(io::Error::other("frame size limit exceeded"));
                        }
                        let line = String::from_utf8(bytes)
                            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                        Ok((n, line))
                    });
                match result {
                    Ok((0, _)) => {
                        let _ = tx.send(Ok(None));
                        break;
                    }
                    Ok((_, line)) => {
                        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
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
            proc::read_capped(stderr, MAX_STDERR_BYTES)
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        });

        Ok(Box::new(StdioProcessTransport {
            child,
            writer: DeadlineWriter::new(stdin),
            rx: Some(rx),
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
            closed: false,
        }))
    }
}

struct StdioProcessTransport {
    child: Child,
    writer: DeadlineWriter,
    rx: Option<Receiver<Result<Option<String>, String>>>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<io::Result<String>>>,
    closed: bool,
}

impl CodexTransport for StdioProcessTransport {
    fn send_line(&mut self, line: &str) -> Result<(), AgentError> {
        let mut bytes = line.as_bytes().to_vec();
        bytes.push(b'\n');
        let deadline = Instant::now() + Duration::from_secs(30);
        self.writer
            .write_until(bytes, CODEX_BACKEND_ID, deadline, 30_000)
    }

    fn recv_line_timeout(&mut self, timeout_ms: u64) -> Result<Option<String>, AgentError> {
        let rx = self.rx.as_ref().ok_or_else(|| AgentError::Io {
            backend: CODEX_BACKEND_ID.to_string(),
            detail: "transport closed".to_string(),
        })?;
        match rx.recv_timeout(Duration::from_millis(timeout_ms)) {
            Ok(Ok(opt_line)) => Ok(opt_line),
            Ok(Err(err)) => Err(AgentError::Io {
                backend: CODEX_BACKEND_ID.to_string(),
                detail: err,
            }),
            Err(RecvTimeoutError::Timeout) => Err(AgentError::Timeout {
                backend: CODEX_BACKEND_ID.to_string(),
                timeout_ms,
            }),
            Err(RecvTimeoutError::Disconnected) => Ok(None),
        }
    }

    fn shutdown(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.writer.close();
        self.rx.take();
        proc::stop_child(&mut self.child);
        self.writer.join();
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for StdioProcessTransport {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub struct CodexAppServerBackend {
    config: CodexConfig,
    binary: PinnedBinary,
    transport_factory: Arc<dyn CodexTransportFactory>,
}

impl Default for CodexAppServerBackend {
    fn default() -> Self {
        Self::with_config(default_codex_config(&AgentEnvProfile::kervex()))
    }
}

impl CodexAppServerBackend {
    pub fn with_profile(profile: &AgentEnvProfile) -> Self {
        Self::with_config(default_codex_config(profile))
    }

    pub fn with_config(config: CodexConfig) -> Self {
        let binary = PinnedBinary::new(&config.binary, &config.env);
        let factory = Arc::new(StdioProcessTransportFactory {
            binary: binary.clone(),
        });
        Self {
            config,
            binary,
            transport_factory: factory,
        }
    }

    pub fn with_transport_factory(
        config: CodexConfig,
        factory: Arc<dyn CodexTransportFactory>,
    ) -> Self {
        let binary = PinnedBinary::new(&config.binary, &config.env);
        Self {
            config,
            binary,
            transport_factory: factory,
        }
    }

    pub fn config(&self) -> &CodexConfig {
        &self.config
    }

    fn thread_params(&self, req: &SynthesisRequest) -> BTreeMap<String, JsonValue> {
        let mut params = BTreeMap::new();
        for (key, value) in [
            ("model", self.config.model.clone()),
            (
                "cwd",
                req.working_dir
                    .as_ref()
                    .map(|dir| dir.display().to_string()),
            ),
            ("approvalPolicy", self.config.rpc_approval_policy.clone()),
            ("sandbox", self.config.sandbox_mode.clone()),
        ] {
            if let Some(value) = value {
                params.insert(key.to_string(), JsonValue::String(value));
            }
        }
        params
    }

    fn send_request(
        transport: &mut dyn CodexTransport,
        id: i64,
        method: &str,
        params: JsonValue,
    ) -> Result<(), AgentError> {
        let msg = json::obj([
            ("jsonrpc", JsonValue::String("2.0".to_string())),
            ("id", JsonValue::Number(id.to_string())),
            ("method", JsonValue::String(method.to_string())),
            ("params", params),
        ]);
        transport.send_line(&msg.to_json_string())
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
        transport.send_line(&msg.to_json_string())
    }

    fn handle_server_request(
        &self,
        transport: &mut dyn CodexTransport,
        msg: &JsonValue,
        session: &mut SessionState,
    ) -> Result<bool, AgentError> {
        if let (Some(id), Some(_)) = (msg.get("id"), msg.get("method")) {
            let reply = json::obj([
                ("jsonrpc", JsonValue::String("2.0".to_string())),
                ("id", reply_id(id.clone())),
                (
                    "result",
                    json::obj([(
                        "decision",
                        JsonValue::String(self.config.approval_policy.decision_str().to_string()),
                    )]),
                ),
            ]);
            transport.send_line(&reply.to_json_string())?;
            session.approval_count += 1;
            return Ok(true);
        }
        Ok(false)
    }

    fn read_next_json(
        transport: &mut dyn CodexTransport,
        session: &mut SessionState,
        phase: &str,
    ) -> Result<JsonValue, AgentError> {
        loop {
            let now = Instant::now();
            if now >= session.deadline {
                return Err(AgentError::Timeout {
                    backend: CODEX_BACKEND_ID.to_string(),
                    timeout_ms: session.timeout_ms,
                });
            }
            let remaining_ms = session
                .deadline
                .saturating_duration_since(now)
                .as_millis()
                .min(u128::from(u64::MAX)) as u64;
            let line = match transport.recv_line_timeout(remaining_ms.max(1))? {
                Some(line) => line,
                None => {
                    return Err(AgentError::Protocol {
                        backend: CODEX_BACKEND_ID.to_string(),
                        detail: format!(
                            "unexpected EOF from codex app-server while waiting for {phase}"
                        ),
                    });
                }
            };
            check_size(line.len(), MAX_FRAME_BYTES, "frame size")?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            session.raw_bytes += trimmed.len() + 1;
            check_size(
                session.raw_bytes,
                proc::MAX_CAPTURE_BYTES,
                "transcript size",
            )?;
            session.raw_lines.push(trimmed.to_string());
            let parsed = json::parse_json(trimmed, DEFAULT_AGENT_JSON_DEPTH).map_err(|err| {
                AgentError::Protocol {
                    backend: CODEX_BACKEND_ID.to_string(),
                    detail: format!("malformed JSON-RPC frame during {phase}: {err}"),
                }
            })?;
            if parsed.as_object().is_none() {
                return Err(AgentError::Protocol {
                    backend: CODEX_BACKEND_ID.to_string(),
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
                backend: CODEX_BACKEND_ID.to_string(),
                code,
                message,
            });
        }
        Ok(())
    }

    fn await_response(
        &self,
        transport: &mut dyn CodexTransport,
        expected_id: i64,
        session: &mut SessionState,
        phase: &str,
    ) -> Result<JsonValue, AgentError> {
        loop {
            let msg = Self::read_next_json(transport, session, phase)?;
            if self.handle_server_request(transport, &msg, session)? {
                continue;
            }
            if msg.get("id").and_then(JsonValue::as_i64) == Some(expected_id) {
                Self::check_rpc_error(&msg)?;
                return msg.get("result").cloned().ok_or_else(|| AgentError::Protocol {
                    backend: CODEX_BACKEND_ID.to_string(),
                    detail: format!(
                        "JSON-RPC response id={expected_id} missing both 'result' and 'error'"
                    ),
                });
            }
        }
    }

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
            raw_bytes: 0,
            approval_count: 0,
        };
        let mut metadata = BTreeMap::new();
        metadata.insert("protocol".to_string(), "json-rpc-2.0-stdio".to_string());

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

        Self::send_notification(transport, "initialized", json::obj([]))?;

        let thread_id = if let Some(ref existing_tid) = req.session_id {
            let mut params = self.thread_params(req);
            params.insert("threadId".to_string(), JsonValue::String(existing_tid.clone()));
            Self::send_request(transport, 2, "thread/resume", JsonValue::Object(params))?;
            let res = self.await_response(transport, 2, &mut session, "thread/resume")?;
            extract_thread_id(&res).unwrap_or_else(|| existing_tid.clone())
        } else {
            Self::send_request(
                transport,
                2,
                "thread/start",
                JsonValue::Object(self.thread_params(req)),
            )?;
            let res = self.await_response(transport, 2, &mut session, "thread/start")?;
            extract_thread_id(&res).ok_or_else(|| AgentError::InvalidResponse {
                backend: CODEX_BACKEND_ID.to_string(),
                detail: "thread/start response missing result.thread.id".to_string(),
            })?
        };
        metadata.insert("thread_id".to_string(), thread_id.clone());

        let turn_params = json::obj([
            ("threadId", JsonValue::String(thread_id.clone())),
            (
                "input",
                JsonValue::Array(vec![json::obj([
                    ("type", JsonValue::String("text".to_string())),
                    ("text", JsonValue::String(req.render_prompt())),
                ])]),
            ),
        ]);
        Self::send_request(transport, 3, "turn/start", turn_params)?;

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
                &mut session,
                "turn/start + streaming turn completion",
            )?;
            if self.handle_server_request(transport, &msg, &mut session)? {
                continue;
            }
            if msg.get("id").and_then(JsonValue::as_i64) == Some(3) {
                Self::check_rpc_error(&msg)?;
                let res = msg.get("result").ok_or_else(|| AgentError::Protocol {
                    backend: CODEX_BACKEND_ID.to_string(),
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
                            check_size(
                                delta_buf.len().saturating_add(delta.len()),
                                MAX_MESSAGE_BYTES,
                                "message size",
                            )?;
                            delta_buf.push_str(delta);
                        }
                    }
                    "item/completed" => {
                        if let Some(item) = params.and_then(|p| p.get("item")) {
                            let item_type =
                                item.get("type").and_then(JsonValue::as_str).unwrap_or("");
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
                                artifact_bytes = proc::artifact_hex_field(
                                    CODEX_BACKEND_ID,
                                    item.get("artifactHex").or_else(|| item.get("artifact_hex")),
                                )?;
                            }
                        }
                    }
                    "turn/started" if turn_id.is_none() => {
                        turn_id = params
                            .and_then(|p| p.get_path(&["turn", "id"]).or_else(|| p.get("turnId")))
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
                            .unwrap_or("missing");
                        metadata.insert("turn_status".to_string(), status.to_string());
                        if status != "completed" {
                            let err_msg = params
                                .and_then(|p| {
                                    p.get_path(&["turn", "error", "message"])
                                        .or_else(|| p.get_path(&["error", "message"]))
                                        .or_else(|| p.get("message"))
                                })
                                .and_then(JsonValue::as_str)
                                .unwrap_or("turn did not complete successfully");
                            return Err(AgentError::Protocol {
                                backend: CODEX_BACKEND_ID.to_string(),
                                detail: format!("turn {status}: {err_msg}"),
                            });
                        }
                        if finalized_text.is_none() && delta_buf.is_empty() {
                            if let Some(items) = params
                                .and_then(|p| p.get_path(&["turn", "items"]))
                                .and_then(JsonValue::as_array)
                            {
                                for item in items.iter().rev() {
                                    let ty =
                                        item.get("type").and_then(JsonValue::as_str).unwrap_or("");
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
                    "error"
                        if params
                            .and_then(|p| p.get("willRetry"))
                            .and_then(JsonValue::as_bool)
                            == Some(true) => {}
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
                            backend: CODEX_BACKEND_ID.to_string(),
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

struct SessionState {
    deadline: Instant,
    timeout_ms: u64,
    raw_lines: Vec<String>,
    raw_bytes: usize,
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
        self.binary.probe("codex app-server JSON-RPC 2.0 stdio")
    }

    fn synthesize(&self, req: &SynthesisRequest) -> Result<SynthesisResponse, AgentError> {
        let timeout_ms = req.effective_timeout_ms();
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut transport =
            self.transport_factory
                .open(&self.config, req.working_dir.as_deref(), timeout_ms)?;
        let result = self.run_session(transport.as_mut(), req, deadline, timeout_ms);
        transport.shutdown();
        result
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

fn check_size(size: usize, limit: usize, label: &str) -> Result<(), AgentError> {
    if size > limit {
        Err(AgentError::Protocol {
            backend: CODEX_BACKEND_ID.to_string(),
            detail: format!("{label} limit exceeded ({limit} bytes)"),
        })
    } else {
        Ok(())
    }
}

fn reply_id(id: JsonValue) -> JsonValue {
    match id {
        JsonValue::Number(raw) => {
            if let Ok(n) = raw.parse::<i64>() {
                JsonValue::Number(n.to_string())
            } else if let Some(n) = raw.parse::<f64>().ok().filter(|n| n.is_finite()) {
                JsonValue::Number(n.to_string())
            } else {
                JsonValue::Null
            }
        }
        JsonValue::Object(map) => {
            JsonValue::Object(map.into_iter().map(|(k, v)| (k, reply_id(v))).collect())
        }
        JsonValue::Array(items) => JsonValue::Array(items.into_iter().map(reply_id).collect()),
        other => other,
    }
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

// ---------------------------------------------------------------------------
// Claude Code backend
// ---------------------------------------------------------------------------

pub struct ClaudeCodeBackend {
    config: ClaudeConfig,
    binary: PinnedBinary,
}

impl Default for ClaudeCodeBackend {
    fn default() -> Self {
        Self::with_config(default_claude_config(&AgentEnvProfile::kervex()))
    }
}

impl ClaudeCodeBackend {
    pub fn with_profile(profile: &AgentEnvProfile) -> Self {
        Self::with_config(default_claude_config(profile))
    }

    pub fn with_config(config: ClaudeConfig) -> Self {
        let binary = PinnedBinary::new(&config.binary, &config.env);
        Self { config, binary }
    }

    pub fn config(&self) -> &ClaudeConfig {
        &self.config
    }

    pub fn build_args(&self, req: &SynthesisRequest) -> Vec<String> {
        let mut args = vec![
            "-p".to_string(),
            "--output-format".to_string(),
            "json".to_string(),
            "--restricted".to_string(),
            "--strict-mcp-config".to_string(),
            "--tools".to_string(),
            "Read,Grep,Glob".to_string(),
        ];
        if let Some(ref model) = self.config.model {
            args.push("--model".to_string());
            args.push(model.clone());
        }
        if let Some(ref mode) = self.config.permission_mode {
            args.push("--permission-mode".to_string());
            args.push(mode.clone());
        }
        if !self.config.allowed_tools.is_empty() {
            args.push("--allowedTools".to_string());
            args.push(self.config.allowed_tools.join(","));
        }
        if let Some(ref session_id) = req.session_id {
            args.push("--resume".to_string());
            args.push(session_id.clone());
        }
        if self.config.bare {
            args.push("--bare".to_string());
        }
        args.extend(self.config.extra_args.iter().cloned());
        args
    }
}

impl AgentBackend for ClaudeCodeBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::ClaudeCode
    }

    fn name(&self) -> &str {
        "Claude Code"
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_streaming: false,
            supports_sessions: true,
            protocol: "cli-headless-json".to_string(),
        }
    }

    fn probe(&self) -> BackendHealth {
        self.binary.probe("claude -p --output-format json")
    }

    fn synthesize(&self, req: &SynthesisRequest) -> Result<SynthesisResponse, AgentError> {
        let args = self.build_args(req);
        let output = proc::run_command_with_timeout(
            CLAUDE_BACKEND_ID,
            self.binary.path(CLAUDE_BACKEND_ID)?,
            &args,
            req.working_dir.as_deref(),
            &self.config.env,
            req.effective_timeout_ms(),
            Some(req.render_prompt().into_bytes()),
        )?;
        let trimmed = validate_cli_output(CLAUDE_BACKEND_ID, &output)?;
        let parsed = parse_json_payload(trimmed).map_err(|err| AgentError::InvalidResponse {
            backend: CLAUDE_BACKEND_ID.to_string(),
            detail: format!("failed to parse claude JSON output: {err}"),
        })?;
        if parsed
            .get("is_error")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
        {
            let err_text = parsed
                .get("result")
                .or_else(|| parsed.get("error"))
                .and_then(JsonValue::as_str)
                .unwrap_or("claude reported is_error=true");
            return Err(AgentError::InvalidResponse {
                backend: CLAUDE_BACKEND_ID.to_string(),
                detail: err_text.to_string(),
            });
        }
        let proposed_summary = parsed
            .get("result")
            .and_then(JsonValue::as_str)
            .map(ToString::to_string)
            .or_else(|| {
                parsed
                    .get("structured_output")
                    .map(JsonValue::to_json_string)
            })
            .ok_or_else(|| AgentError::InvalidResponse {
                backend: CLAUDE_BACKEND_ID.to_string(),
                detail: "claude JSON response missing 'result' field".to_string(),
            })?;
        let session_id = parsed
            .get("session_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let artifact_path = parsed
            .get("artifact_path")
            .and_then(JsonValue::as_str)
            .map(PathBuf::from);
        let artifact_bytes =
            proc::artifact_hex_field(CLAUDE_BACKEND_ID, parsed.get("artifact_hex"))?;

        let mut metadata = BTreeMap::new();
        metadata.insert("protocol".to_string(), "cli-headless-json".to_string());
        if let Some(subtype) = parsed.get("subtype").and_then(JsonValue::as_str) {
            metadata.insert("subtype".to_string(), subtype.to_string());
        }
        if let Some(cost) = parsed
            .get("total_cost_usd")
            .or_else(|| parsed.get("cost_usd"))
            .and_then(JsonValue::as_f64)
        {
            metadata.insert("total_cost_usd".to_string(), format!("{cost:.6}"));
        }
        if let Some(duration) = parsed.get("duration_ms").and_then(JsonValue::as_i64) {
            metadata.insert("duration_ms".to_string(), duration.to_string());
        }
        if let Some(turns) = parsed.get("num_turns").and_then(JsonValue::as_i64) {
            metadata.insert("num_turns".to_string(), turns.to_string());
        }

        Ok(SynthesisResponse {
            backend_kind: BackendKind::ClaudeCode,
            session_id,
            proposed_summary,
            raw_output: output.stdout,
            artifact_bytes,
            artifact_path,
            metadata,
        })
    }
}

// ---------------------------------------------------------------------------
// AGY / Antigravity CLI backend
// ---------------------------------------------------------------------------

pub struct AgyBackend {
    config: AgyConfig,
    binary: PinnedBinary,
}

impl Default for AgyBackend {
    fn default() -> Self {
        Self::with_config(default_agy_config(&AgentEnvProfile::kervex()))
    }
}

impl AgyBackend {
    pub fn with_profile(profile: &AgentEnvProfile) -> Self {
        Self::with_config(default_agy_config(profile))
    }

    pub fn with_config(config: AgyConfig) -> Self {
        let binary = PinnedBinary::new(&config.binary, &config.env);
        Self { config, binary }
    }

    pub fn config(&self) -> &AgyConfig {
        &self.config
    }

    pub fn build_args(&self, req: &SynthesisRequest) -> Vec<String> {
        let mut args = vec![
            "--print".to_string(),
            req.render_prompt(),
            "--output-format".to_string(),
            self.config.output_format.clone(),
            "--print-timeout".to_string(),
            format!("{}ms", req.effective_timeout_ms()),
        ];
        if let Some(ref model) = self.config.model {
            args.push("--model".to_string());
            args.push(model.clone());
        }
        if let Some(ref mode) = self.config.mode {
            args.push("--mode".to_string());
            args.push(mode.clone());
        }
        if let Some(ref effort) = self.config.effort {
            args.push("--effort".to_string());
            args.push(effort.clone());
        }
        if let Some(ref conv_id) = req.session_id {
            args.push("--conversation".to_string());
            args.push(conv_id.clone());
        }
        if self.config.sandbox {
            args.push("--sandbox".to_string());
        }
        if self.config.disable_slash_commands {
            args.push("--disable-slash-commands".to_string());
        }
        args.extend(self.config.extra_args.iter().cloned());
        args
    }
}

impl AgentBackend for AgyBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Agy
    }

    fn name(&self) -> &str {
        "AGY (Antigravity CLI)"
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_streaming: false,
            supports_sessions: true,
            protocol: format!("cli-print-{}", self.config.output_format),
        }
    }

    fn probe(&self) -> BackendHealth {
        self.binary.probe("agy --print --output-format json")
    }

    fn synthesize(&self, req: &SynthesisRequest) -> Result<SynthesisResponse, AgentError> {
        let args = self.build_args(req);
        if args[1].len() > MAX_PROMPT_BYTES {
            return Err(AgentError::InvalidResponse {
                backend: AGY_BACKEND_ID.to_string(),
                detail: format!(
                    "prompt size {} bytes exceeds argv limit of {MAX_PROMPT_BYTES} bytes",
                    args[1].len()
                ),
            });
        }
        let output = proc::run_command_with_timeout(
            AGY_BACKEND_ID,
            self.binary.path(AGY_BACKEND_ID)?,
            &args,
            req.working_dir.as_deref(),
            &self.config.env,
            req.effective_timeout_ms(),
            None,
        )?;
        let trimmed = validate_cli_output(AGY_BACKEND_ID, &output)?;
        let mut metadata = BTreeMap::new();
        metadata.insert(
            "protocol".to_string(),
            format!("cli-print-{}", self.config.output_format),
        );

        if self.config.output_format.eq_ignore_ascii_case("text") {
            return Ok(SynthesisResponse {
                backend_kind: BackendKind::Agy,
                session_id: req.session_id.clone(),
                proposed_summary: trimmed.to_string(),
                raw_output: output.stdout,
                artifact_bytes: None,
                artifact_path: None,
                metadata,
            });
        }

        let parsed = parse_json_payload(trimmed).map_err(|err| AgentError::InvalidResponse {
            backend: AGY_BACKEND_ID.to_string(),
            detail: format!("failed to parse agy JSON output: {err}"),
        })?;
        if parsed
            .get("is_error")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
        {
            let err_msg = parsed
                .get("error")
                .or_else(|| parsed.get("result"))
                .or_else(|| parsed.get("message"))
                .and_then(JsonValue::as_str)
                .unwrap_or("agy reported is_error=true");
            return Err(AgentError::InvalidResponse {
                backend: AGY_BACKEND_ID.to_string(),
                detail: err_msg.to_string(),
            });
        }
        if let Some(err_str) = parsed.get("error").and_then(JsonValue::as_str) {
            if !err_str.is_empty() {
                return Err(AgentError::InvalidResponse {
                    backend: AGY_BACKEND_ID.to_string(),
                    detail: err_str.to_string(),
                });
            }
        }
        let proposed_summary = parsed
            .get("result")
            .or_else(|| parsed.get("response"))
            .or_else(|| parsed.get("text"))
            .or_else(|| parsed.get("output"))
            .or_else(|| parsed.get("message"))
            .and_then(JsonValue::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| AgentError::InvalidResponse {
                backend: AGY_BACKEND_ID.to_string(),
                detail: "agy JSON response missing text field ('result'/'response'/'text')"
                    .to_string(),
            })?;
        let session_id = parsed
            .get("conversation_id")
            .or_else(|| parsed.get("conversationId"))
            .or_else(|| parsed.get("session_id"))
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| req.session_id.clone());
        let artifact_path = parsed
            .get("artifact_path")
            .and_then(JsonValue::as_str)
            .map(PathBuf::from);
        let artifact_bytes = proc::artifact_hex_field(AGY_BACKEND_ID, parsed.get("artifact_hex"))?;

        if let Some(status) = parsed.get("status").and_then(JsonValue::as_str) {
            metadata.insert("status".to_string(), status.to_string());
        }
        if let Some(model) = parsed.get("model").and_then(JsonValue::as_str) {
            metadata.insert("model".to_string(), model.to_string());
        }
        if let Some(duration) = parsed.get("duration_ms").and_then(JsonValue::as_i64) {
            metadata.insert("duration_ms".to_string(), duration.to_string());
        } else if let Some(secs) = parsed.get("duration_seconds").and_then(JsonValue::as_f64) {
            metadata.insert(
                "duration_ms".to_string(),
                format!("{}", (secs * 1000.0) as u64),
            );
        }
        if let Some(turns) = parsed.get("num_turns").and_then(JsonValue::as_i64) {
            metadata.insert("num_turns".to_string(), turns.to_string());
        }

        Ok(SynthesisResponse {
            backend_kind: BackendKind::Agy,
            session_id,
            proposed_summary,
            raw_output: output.stdout,
            artifact_bytes,
            artifact_path,
            metadata,
        })
    }
}

// ---------------------------------------------------------------------------
// Backend Registry
// ---------------------------------------------------------------------------

type SharedFactory = Arc<dyn Fn() -> Box<dyn AgentBackend> + Send + Sync>;

fn custom_registry() -> &'static Mutex<BTreeMap<String, SharedFactory>> {
    static REG: OnceLock<Mutex<BTreeMap<String, SharedFactory>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn create_builtin(kind: &BackendKind, profile: &AgentEnvProfile) -> Option<Box<dyn AgentBackend>> {
    match kind {
        BackendKind::CodexAppServer => Some(Box::new(CodexAppServerBackend::with_profile(profile))),
        BackendKind::ClaudeCode => Some(Box::new(ClaudeCodeBackend::with_profile(profile))),
        BackendKind::Agy => Some(Box::new(AgyBackend::with_profile(profile))),
        BackendKind::Custom(_) => None,
    }
}

/// Default unit-struct registry matching the frozen `tests/conformance.rs` runner.
pub struct DefaultBackendRegistry;

impl BackendRegistryPort for DefaultBackendRegistry {
    fn default_kind(&self) -> BackendKind {
        BackendKind::CodexAppServer
    }

    fn create_default(&self) -> Box<dyn AgentBackend> {
        Box::new(CodexAppServerBackend::default())
    }

    fn register_custom(&mut self, name: &str, factory: BackendFactory) {
        let key = name.trim().to_ascii_lowercase();
        let mut map = custom_registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.insert(key, Arc::new(move || factory()));
    }

    fn create(&self, kind: &BackendKind) -> Result<Box<dyn AgentBackend>, AgentError> {
        if let Some(backend) = create_builtin(kind, &AgentEnvProfile::kervex()) {
            return Ok(backend);
        }
        match kind {
            BackendKind::Custom(name) => {
                let key = name.trim().to_ascii_lowercase();
                let factory = custom_registry()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&key)
                    .cloned();
                match factory {
                    Some(f) => Ok(f()),
                    None => Err(AgentError::UnknownBackend(name.clone())),
                }
            }
            _ => Err(AgentError::UnknownBackend(kind.to_string())),
        }
    }

    fn create_by_name(&self, name: &str) -> Result<Box<dyn AgentBackend>, AgentError> {
        let normalized = name.trim().to_ascii_lowercase();
        if let Some(factory) = custom_registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&normalized)
            .cloned()
        {
            return Ok(factory());
        }
        let kind = BackendKind::from_str(&normalized)?;
        self.create(&kind)
    }

    fn list(&self) -> Vec<BackendDescriptor> {
        let profile = AgentEnvProfile::kervex();
        let mut descriptors = Vec::new();
        for kind in [
            BackendKind::CodexAppServer,
            BackendKind::ClaudeCode,
            BackendKind::Agy,
        ] {
            if let Some(backend) = create_builtin(&kind, &profile) {
                descriptors.push(BackendDescriptor {
                    is_default: kind == BackendKind::CodexAppServer,
                    kind: backend.kind(),
                    name: backend.name().to_string(),
                    capabilities: backend.capabilities(),
                    health: backend.probe(),
                });
            }
        }
        let customs: Vec<(String, SharedFactory)> = custom_registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (name, factory) in customs {
            let backend = factory();
            let kind = BackendKind::Custom(name);
            descriptors.push(BackendDescriptor {
                is_default: false,
                kind,
                name: backend.name().to_string(),
                capabilities: backend.capabilities(),
                health: backend.probe(),
            });
        }
        descriptors
    }
}

/// Instance-scoped registry parameterized by [`AgentEnvProfile`].
pub struct BackendRegistry {
    profile: AgentEnvProfile,
    default_kind: BackendKind,
    custom_factories: BTreeMap<String, BackendFactory>,
}

impl Default for BackendRegistry {
    fn default() -> Self {
        Self::new(AgentEnvProfile::kervex())
    }
}

impl BackendRegistry {
    pub fn new(profile: AgentEnvProfile) -> Self {
        Self {
            profile,
            default_kind: BackendKind::CodexAppServer,
            custom_factories: BTreeMap::new(),
        }
    }
}

impl BackendRegistryPort for BackendRegistry {
    fn default_kind(&self) -> BackendKind {
        self.default_kind.clone()
    }

    fn create_default(&self) -> Box<dyn AgentBackend> {
        create_builtin(&self.default_kind, &self.profile)
            .unwrap_or_else(|| Box::new(CodexAppServerBackend::with_profile(&self.profile)))
    }

    fn register_custom(&mut self, name: &str, factory: BackendFactory) {
        let key = name.trim().to_ascii_lowercase();
        self.custom_factories.insert(key, factory);
    }

    fn create(&self, kind: &BackendKind) -> Result<Box<dyn AgentBackend>, AgentError> {
        if let Some(backend) = create_builtin(kind, &self.profile) {
            return Ok(backend);
        }
        match kind {
            BackendKind::Custom(name) => {
                let key = name.trim().to_ascii_lowercase();
                self.custom_factories
                    .get(&key)
                    .map(|f| f())
                    .ok_or_else(|| AgentError::UnknownBackend(name.clone()))
            }
            _ => Err(AgentError::UnknownBackend(kind.to_string())),
        }
    }

    fn create_by_name(&self, name: &str) -> Result<Box<dyn AgentBackend>, AgentError> {
        let normalized = name.trim().to_ascii_lowercase();
        if let Some(factory) = self.custom_factories.get(&normalized) {
            return Ok(factory());
        }
        let kind = BackendKind::from_str(&normalized)?;
        self.create(&kind)
    }

    fn list(&self) -> Vec<BackendDescriptor> {
        let mut descriptors = Vec::new();
        for kind in [
            BackendKind::CodexAppServer,
            BackendKind::ClaudeCode,
            BackendKind::Agy,
        ] {
            if let Some(backend) = create_builtin(&kind, &self.profile) {
                descriptors.push(BackendDescriptor {
                    is_default: kind == self.default_kind,
                    kind: backend.kind(),
                    name: backend.name().to_string(),
                    capabilities: backend.capabilities(),
                    health: backend.probe(),
                });
            }
        }
        for (name, factory) in &self.custom_factories {
            let backend = factory();
            descriptors.push(BackendDescriptor {
                is_default: false,
                kind: BackendKind::Custom(name.clone()),
                name: backend.name().to_string(),
                capabilities: backend.capabilities(),
                health: backend.probe(),
            });
        }
        descriptors
    }
}
