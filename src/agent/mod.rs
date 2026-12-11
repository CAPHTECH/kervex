//! Multi-backend AI synthesis agent abstraction for Kervex.
//!
//! Kervex treats the AI synthesis engine as a pluggable, untrusted proposer
//! sitting above the fail-closed `mukoz` Verification Gate and Trusted Core.
//! The primary backend is **Codex App Server** (`codex app-server`, JSON-RPC
//! 2.0 over stdio), alongside secondary adapters for **Claude Code** (`claude`)
//! and **AGY / Antigravity CLI** (`agy`), plus runtime registration for custom
//! backends.
//!
//! This module intentionally uses only the Rust standard library (`std`) to
//! keep the Kervex Trusted Computing Base minimal and offline-buildable.

pub mod agy;
pub mod claude;
pub mod codex;

pub use agy::{AgyBackend, AgyConfig, DEFAULT_AGY_MODEL};
pub use claude::{ClaudeCodeBackend, ClaudeConfig, DEFAULT_CLAUDE_MODEL};
pub use codex::{ApprovalPolicy, CodexAppServerBackend, CodexConfig, DEFAULT_CODEX_MODEL};

use crate::json;

const JSON_DEPTH: usize = 128;
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

/// Default synthesis timeout (5 minutes / 300,000 ms) used when a request leaves
/// `timeout_ms` unset (`0`).
pub const DEFAULT_TIMEOUT_MS: u64 = 300_000;

/// Supported AI agent backend identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum BackendKind {
    /// Primary backend: OpenAI Codex App Server (`codex app-server`, JSON-RPC 2.0 over stdio).
    #[default]
    CodexAppServer,
    /// Secondary backend: Anthropic Claude Code CLI (`claude -p ... --output-format json`).
    ClaudeCode,
    /// Secondary backend: Antigravity CLI (`agy --print ... --output-format json`).
    Agy,
    /// User-registered custom backend identified by name.
    Custom(String),
}

impl BackendKind {
    /// Canonical lowercase identifier string for this backend kind.
    pub fn as_str(&self) -> &str {
        match self {
            BackendKind::CodexAppServer => "codex-app-server",
            BackendKind::ClaudeCode => "claude-code",
            BackendKind::Agy => "agy",
            BackendKind::Custom(name) => name.as_str(),
        }
    }
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BackendKind {
    type Err = AgentError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let normalized = s.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "codex" | "codex-app-server" | "codex_app_server" => Ok(BackendKind::CodexAppServer),
            "claude" | "claude-code" | "claude_code" => Ok(BackendKind::ClaudeCode),
            "agy" | "antigravity" | "antigravity-cli" => Ok(BackendKind::Agy),
            "" => Err(AgentError::UnknownBackend(s.to_string())),
            other => {
                if let Some(custom) = other.strip_prefix("custom:") {
                    if custom.is_empty() {
                        Err(AgentError::UnknownBackend(s.to_string()))
                    } else {
                        Ok(BackendKind::Custom(custom.to_string()))
                    }
                } else {
                    Err(AgentError::UnknownBackend(s.to_string()))
                }
            }
        }
    }
}

/// Request sent to an [`AgentBackend`] to synthesize or repair a Peripheral Slot candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthesisRequest {
    /// Target peripheral slot identifier (e.g. `"slot.copy_bounded"`).
    pub slot_id: String,
    /// Target `mukoz` tuple (e.g. `"aarch64/raw/apple-arm64/none"` or `"x86_64/raw/sysv-x86_64/none"`).
    pub target_tuple: String,
    /// Optional `contract.toml` contents or path context.
    pub contract_context: Option<String>,
    /// Optional `binding.toml` contents or path context.
    pub binding_context: Option<String>,
    /// Optional `suite.toml` contents or path context.
    pub suite_context: Option<String>,
    /// Core task instruction for the backend agent.
    pub prompt: String,
    /// Optional prior `mukoz` counterexample or `pal_trap` fault feedback for iterative repair.
    pub prior_feedback: Option<String>,
    /// Optional session / thread / conversation ID to resume across repair turns.
    pub session_id: Option<String>,
    /// Optional working directory for the backend process.
    pub working_dir: Option<PathBuf>,
    /// End-to-end execution budget in milliseconds (`0` uses [`DEFAULT_TIMEOUT_MS`]).
    pub timeout_ms: u64,
}

impl SynthesisRequest {
    /// Constructs a new synthesis request with sensible defaults.
    pub fn new(
        slot_id: impl Into<String>,
        target_tuple: impl Into<String>,
        prompt: impl Into<String>,
    ) -> Self {
        Self {
            slot_id: slot_id.into(),
            target_tuple: target_tuple.into(),
            contract_context: None,
            binding_context: None,
            suite_context: None,
            prompt: prompt.into(),
            prior_feedback: None,
            session_id: None,
            working_dir: None,
            timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }

    /// Returns the effective timeout in milliseconds (substituting [`DEFAULT_TIMEOUT_MS`] for `0`).
    pub fn effective_timeout_ms(&self) -> u64 {
        if self.timeout_ms == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            self.timeout_ms
        }
    }

    /// Formats a deterministic, structured prompt containing slot metadata,
    /// contract/binding/suite context, task instruction, and any prior feedback.
    pub fn render_prompt(&self) -> String {
        let mut out = String::new();
        out.push_str("Kervex Peripheral Slot Synthesis Request\n");
        out.push_str(&format!("Slot: {}\n", self.slot_id));
        out.push_str(&format!("Target: {}\n", self.target_tuple));

        if let Some(ref contract) = self.contract_context {
            out.push_str("\n[contract.toml]\n");
            out.push_str(contract.trim());
            out.push('\n');
        }
        if let Some(ref binding) = self.binding_context {
            out.push_str("\n[binding.toml]\n");
            out.push_str(binding.trim());
            out.push('\n');
        }
        if let Some(ref suite) = self.suite_context {
            out.push_str("\n[suite.toml]\n");
            out.push_str(suite.trim());
            out.push('\n');
        }
        if let Some(ref feedback) = self.prior_feedback {
            out.push_str("\n[Prior Verification / Trap Feedback]\n");
            out.push_str(feedback.trim());
            out.push('\n');
        }

        out.push_str("\n[Task]\n");
        out.push_str(self.prompt.trim());
        out.push('\n');
        out
    }
}

/// Structured response returned by an [`AgentBackend`] after a synthesis turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthesisResponse {
    /// Backend that produced this response.
    pub backend_kind: BackendKind,
    /// Optional thread / session / conversation ID for multi-turn repair loops.
    pub session_id: Option<String>,
    /// Concise agent message / proposed synthesis summary.
    pub proposed_summary: String,
    /// Raw protocol payload / stdout captured from the backend for auditability.
    pub raw_output: String,
    /// Optional raw candidate artifact bytes (if returned inline or decoded).
    pub artifact_bytes: Option<Vec<u8>>,
    /// Optional candidate artifact filesystem path (if emitted by the backend).
    pub artifact_path: Option<PathBuf>,
    /// Backend-specific key-value metadata (turn ID, model, cost, notification counts, etc.).
    pub metadata: BTreeMap<String, String>,
}

/// Feature and transport capabilities advertised by an [`AgentBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendCapabilities {
    /// Whether the backend streams incremental deltas/events during synthesis.
    pub supports_streaming: bool,
    /// Whether the backend supports stateful multi-turn sessions / threads.
    pub supports_sessions: bool,
    /// Short protocol descriptor (e.g. `"json-rpc-2.0-stdio"`, `"cli-headless-json"`).
    pub protocol: String,
}

/// Result of probing whether a backend's local binary/runtime is available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendHealth {
    /// `true` if the configured binary was located and appears executable.
    pub available: bool,
    /// Resolved executable path, when found.
    pub binary_path: Option<PathBuf>,
    /// Human-readable status summary.
    pub detail: String,
}

/// Summary descriptor returned by [`BackendRegistry::list`] for CLI/status reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendDescriptor {
    pub kind: BackendKind,
    pub name: String,
    pub is_default: bool,
    pub capabilities: BackendCapabilities,
    pub health: BackendHealth,
}

/// Errors produced by agent backend resolution, transport, or protocol handling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// Requested backend name is not recognized or not registered.
    UnknownBackend(String),
    /// Configured backend executable was not found in `PATH` or at the specified path.
    BinaryNotFound { backend: String, binary: String },
    /// Backend child process failed to spawn.
    SpawnFailed { backend: String, detail: String },
    /// Underlying I/O failure communicating with the backend.
    Io { backend: String, detail: String },
    /// Backend exceeded its execution timeout budget.
    Timeout { backend: String, timeout_ms: u64 },
    /// Wire-protocol violation (malformed JSON, unexpected framing, interrupted turn, etc.).
    Protocol { backend: String, detail: String },
    /// Structured JSON-RPC error object returned by the backend server.
    RpcError {
        backend: String,
        code: i64,
        message: String,
    },
    /// Backend subprocess exited with a non-zero exit status or reported a fatal error.
    ProcessFailed {
        backend: String,
        exit_code: Option<i32>,
        stderr: String,
    },
    /// Response could not be interpreted into a valid [`SynthesisResponse`].
    InvalidResponse { backend: String, detail: String },
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentError::UnknownBackend(name) => write!(f, "unknown agent backend: '{name}'"),
            AgentError::BinaryNotFound { backend, binary } => {
                write!(f, "backend '{backend}' binary not found: '{binary}'")
            }
            AgentError::SpawnFailed { backend, detail } => {
                write!(f, "backend '{backend}' failed to spawn: {detail}")
            }
            AgentError::Io { backend, detail } => {
                write!(f, "backend '{backend}' I/O error: {detail}")
            }
            AgentError::Timeout {
                backend,
                timeout_ms,
            } => {
                write!(f, "backend '{backend}' timed out after {timeout_ms} ms")
            }
            AgentError::Protocol { backend, detail } => {
                write!(f, "backend '{backend}' protocol error: {detail}")
            }
            AgentError::RpcError {
                backend,
                code,
                message,
            } => {
                write!(f, "backend '{backend}' JSON-RPC error ({code}): {message}")
            }
            AgentError::ProcessFailed {
                backend,
                exit_code,
                stderr,
            } => {
                let code_str = exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".to_string());
                if stderr.trim().is_empty() {
                    write!(f, "backend '{backend}' exited with status {code_str}")
                } else {
                    write!(
                        f,
                        "backend '{backend}' exited with status {code_str}: {}",
                        stderr.trim()
                    )
                }
            }
            AgentError::InvalidResponse { backend, detail } => {
                write!(f, "backend '{backend}' invalid response: {detail}")
            }
        }
    }
}

impl std::error::Error for AgentError {}

/// Pluggable synthesis agent interface.
///
/// Every AI backend—whether a stateful JSON-RPC server (`codex app-server`) or
/// a headless CLI (`claude`, `agy`, or a custom adapter)—implements this trait.
/// Backends remain strictly untrusted proposers: all outputs must pass through
/// the `mukoz` Verification Gate before entering executable memory.
pub trait AgentBackend: Send + Sync {
    /// Returns the backend's [`BackendKind`] identifier.
    fn kind(&self) -> BackendKind;

    /// Returns a human-readable display name for the backend.
    fn name(&self) -> &str;

    /// Returns transport and session capabilities supported by this backend.
    fn capabilities(&self) -> BackendCapabilities;

    /// Probes local availability of the backend executable without making network calls.
    fn probe(&self) -> BackendHealth;

    /// Executes a single synthesis or counterexample-repair turn.
    fn synthesize(&self, req: &SynthesisRequest) -> Result<SynthesisResponse, AgentError>;
}

type BackendFactory = Box<dyn Fn() -> Box<dyn AgentBackend> + Send + Sync>;

/// Factory and discovery registry for built-in and custom [`AgentBackend`] implementations.
///
/// Defaults to [`BackendKind::CodexAppServer`].
pub struct BackendRegistry {
    default_kind: BackendKind,
    custom_factories: BTreeMap<String, BackendFactory>,
}

impl Default for BackendRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl BackendRegistry {
    /// Creates a registry pre-configured with built-in backends (`codex-app-server`
    /// as default, `claude-code`, and `agy`).
    pub fn new() -> Self {
        Self {
            default_kind: BackendKind::CodexAppServer,
            custom_factories: BTreeMap::new(),
        }
    }

    /// Returns the default [`BackendKind`] (`BackendKind::CodexAppServer`).
    pub fn default_kind(&self) -> BackendKind {
        self.default_kind.clone()
    }

    /// Instantiates the default backend (`CodexAppServerBackend`).
    pub fn create_default(&self) -> Box<dyn AgentBackend> {
        self.create(&self.default_kind)
            .expect("default built-in backend must always construct")
    }

    /// Registers a custom backend factory under `name` (normalized to lowercase).
    ///
    /// Once registered, it can be constructed via `create_by_name(name)` or
    /// `create(&BackendKind::Custom(name))` and appears in `list()`.
    pub fn register_custom<F>(&mut self, name: impl Into<String>, factory: F)
    where
        F: Fn() -> Box<dyn AgentBackend> + Send + Sync + 'static,
    {
        let key = name.into().trim().to_ascii_lowercase();
        self.custom_factories.insert(key, Box::new(factory));
    }

    /// Resolves a built-in backend name or alias into a [`BackendKind`].
    pub fn resolve_kind(name: &str) -> Result<BackendKind, AgentError> {
        BackendKind::from_str(name)
    }

    /// Instantiates a backend by [`BackendKind`].
    pub fn create(&self, kind: &BackendKind) -> Result<Box<dyn AgentBackend>, AgentError> {
        match kind {
            BackendKind::CodexAppServer => Ok(Box::new(CodexAppServerBackend::default())),
            BackendKind::ClaudeCode => Ok(Box::new(ClaudeCodeBackend::default())),
            BackendKind::Agy => Ok(Box::new(AgyBackend::default())),
            BackendKind::Custom(name) => {
                let key = name.trim().to_ascii_lowercase();
                if let Some(factory) = self.custom_factories.get(&key) {
                    Ok(factory())
                } else {
                    Err(AgentError::UnknownBackend(name.clone()))
                }
            }
        }
    }

    /// Instantiates a backend by name or alias (e.g. `"codex"`, `"codex-app-server"`,
    /// `"claude"`, `"claude-code"`, `"agy"`, `"antigravity"`, or any registered custom name).
    pub fn create_by_name(&self, name: &str) -> Result<Box<dyn AgentBackend>, AgentError> {
        let normalized = name.trim().to_ascii_lowercase();
        if let Some(factory) = self.custom_factories.get(&normalized) {
            return Ok(factory());
        }
        let kind = Self::resolve_kind(&normalized)?;
        self.create(&kind)
    }

    /// Lists descriptors (capabilities + local health probe) for every built-in
    /// and custom backend, starting with the default backend.
    pub fn list(&self) -> Vec<BackendDescriptor> {
        let mut descriptors = Vec::new();
        let builtins = [
            BackendKind::CodexAppServer,
            BackendKind::ClaudeCode,
            BackendKind::Agy,
        ];

        for kind in builtins {
            if let Ok(backend) = self.create(&kind) {
                descriptors.push(BackendDescriptor {
                    is_default: kind == self.default_kind,
                    kind: backend.kind(),
                    name: backend.name().to_string(),
                    capabilities: backend.capabilities(),
                    health: backend.probe(),
                });
            }
        }

        for (custom_name, factory) in &self.custom_factories {
            let backend = factory();
            let kind = BackendKind::Custom(custom_name.clone());
            descriptors.push(BackendDescriptor {
                is_default: kind == self.default_kind,
                kind: backend.kind(),
                name: backend.name().to_string(),
                capabilities: backend.capabilities(),
                health: backend.probe(),
            });
        }

        descriptors
    }
}

/// Resolves an optional environment-variable model override, falling back to
/// `default_model` when the variable is unset or blank.
pub(crate) fn resolve_default_model(env_var: &str, default_model: &str) -> String {
    std::env::var(env_var)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default_model.to_string())
}

/// Resolves a positive millisecond timeout from `env_var`, falling back to
/// `default_ms` when unset, blank, zero, or not a valid integer.
pub(crate) fn resolve_timeout_ms(env_var: &str, default_ms: u64) -> u64 {
    std::env::var(env_var)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .unwrap_or(default_ms)
}

/// Shared zero-dependency process helpers for agent backends.
pub(crate) mod proc_util {
    use super::{AgentError, BackendHealth};
    use std::io::{self, Read, Write};
    use std::path::{Path, PathBuf};
    use std::process::{ChildStdin, Command, Stdio};
    use std::sync::mpsc::{self, SyncSender};
    use std::thread;
    use std::time::{Duration, Instant};

    /// Maximum bytes captured from stdout or stderr per CLI invocation (8 MiB).
    pub(crate) const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;

    pub(crate) use crate::pal::ProcessGroup;

    pub(crate) fn spawn_group(cmd: &mut Command, backend: &str) -> Result<ProcessGroup, AgentError> {
        ProcessGroup::spawn(cmd).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                AgentError::BinaryNotFound {
                    backend: backend.into(),
                    binary: cmd.get_program().to_string_lossy().into_owned(),
                }
            } else {
                AgentError::SpawnFailed {
                    backend: backend.into(),
                    detail: err.to_string(),
                }
            }
        })
    }

    type WriteJob = (Vec<u8>, mpsc::Sender<io::Result<()>>);

    /// One owned writer per child. Kill the process group before joining it.
    pub(crate) struct DeadlineWriter {
        tx: Option<SyncSender<WriteJob>>,
        thread: Option<thread::JoinHandle<()>>,
    }

    impl DeadlineWriter {
        pub(crate) fn new(mut stdin: ChildStdin) -> Self {
            let (tx, rx) = mpsc::sync_channel::<WriteJob>(1);
            let thread = thread::spawn(move || {
                while let Ok((bytes, reply)) = rx.recv() {
                    let result = stdin.write_all(&bytes).and_then(|_| stdin.flush());
                    let failed = result.is_err();
                    let _ = reply.send(result);
                    if failed {
                        break;
                    }
                }
            });
            Self {
                tx: Some(tx),
                thread: Some(thread),
            }
        }

        pub(crate) fn write_until(
            &self,
            bytes: Vec<u8>,
            backend: &str,
            deadline: Instant,
            timeout_ms: u64,
        ) -> Result<(), AgentError> {
            let timeout = || AgentError::Timeout {
                backend: backend.into(),
                timeout_ms,
            };
            if Instant::now() >= deadline {
                return Err(timeout());
            }
            let (tx, rx) = mpsc::channel();
            self.tx
                .as_ref()
                .ok_or_else(|| AgentError::Io {
                    backend: backend.into(),
                    detail: "stdin closed".into(),
                })?
                .try_send((bytes, tx))
                .map_err(|err| AgentError::Io {
                    backend: backend.into(),
                    detail: err.to_string(),
                })?;
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(result) => result.map_err(|err| AgentError::Io {
                    backend: backend.into(),
                    detail: format!("stdin write: {err}"),
                }),
                Err(mpsc::RecvTimeoutError::Timeout) => Err(timeout()),
                Err(err) => Err(AgentError::Io {
                    backend: backend.into(),
                    detail: err.to_string(),
                }),
            }
        }

        pub(crate) fn close(&mut self) {
            self.tx.take();
        }

        pub(crate) fn join(&mut self) {
            self.close();
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    /// Captured output from a completed subprocess.
    pub(crate) struct CommandOutput {
        pub exit_code: Option<i32>,
        pub stdout: String,
        pub stderr: String,
    }

    /// One selection shared by health reporting and the actual transport.
    #[derive(Debug, Clone)]
    pub(crate) struct PinnedBinary {
        requested: PathBuf,
        resolved: Option<PathBuf>,
    }

    impl PinnedBinary {
        pub(crate) fn new(requested: &Path, overrides: &[(String, String)]) -> Self {
            let path = overrides.iter().rev().find(|(key, _)| key == "PATH")
                .map(|(_, value)| std::ffi::OsString::from(value)).or_else(|| std::env::var_os("PATH"));
            let resolved = crate::paths::resolve_executable_with_path(requested, path.as_deref(), None);
            Self { requested: requested.to_path_buf(), resolved }
        }

        pub(crate) fn path(&self, backend: &str) -> Result<&Path, AgentError> {
            self.resolved.as_deref().ok_or_else(|| AgentError::BinaryNotFound {
                backend: backend.into(), binary: self.requested.display().to_string(),
            })
        }

        pub(crate) fn probe(&self, protocol_hint: &str) -> BackendHealth {
            match self.resolved.clone() {
            Some(resolved) => BackendHealth {
                available: true,
                detail: format!(
                    "found executable at {} ({protocol_hint})",
                    resolved.display()
                ),
                binary_path: Some(resolved),
            },
            None => BackendHealth {
                available: false,
                binary_path: None,
                detail: format!(
                    "executable '{}' not found in PATH ({protocol_hint})",
                    self.requested.display()
                ),
            },
            }
        }
    }

    pub(crate) fn read_capped<R: Read>(mut reader: R, limit: usize) -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if n > limit.saturating_sub(buf.len()) {
                        return Err(io::Error::other("capture size limit exceeded"));
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(buf)
    }

    /// Runs a non-interactive CLI subprocess with bounded stdout/stderr capture and
    /// a shared I/O deadline; OS spawn/reap and scheduling can add overhead.
    pub(crate) fn run_command_with_timeout(
        backend: &str,
        binary: &Path,
        args: &[String],
        cwd: Option<&Path>,
        env_overrides: &[(String, String)],
        timeout_ms: u64,
        input: Option<Vec<u8>>,
    ) -> Result<CommandOutput, AgentError> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut cmd = Command::new(binary);
        cmd.args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        for (k, v) in env_overrides {
            cmd.env(k, v);
        }

        let mut process = spawn_group(&mut cmd, backend)?;
        let (stdin, stdout, stderr) = process.take_pipes();
        let stdout_handle = thread::spawn(move || read_capped(stdout, MAX_CAPTURE_BYTES));
        let stderr_handle = thread::spawn(move || read_capped(stderr, MAX_CAPTURE_BYTES));
        let mut writer = stdin.map(DeadlineWriter::new);
        let write_result = match (&writer, input) {
            (Some(writer), Some(input)) => writer.write_until(input, backend, deadline, timeout_ms),
            _ => Ok(()),
        };
        if let Some(writer) = &mut writer {
            writer.close();
        }
        let status = if matches!(write_result, Err(AgentError::Timeout { .. })) {
            Err(write_result.clone().unwrap_err())
        } else {
            loop {
                match process.try_finish() {
                    Ok(Some(status)) => break Ok(status),
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            break Err(AgentError::Timeout {
                                backend: backend.to_string(),
                                timeout_ms,
                            });
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(err) => {
                        break Err(AgentError::Io {
                            backend: backend.to_string(),
                            detail: err.to_string(),
                        });
                    }
                }
            }
        };
        process.stop();
        if let Some(writer) = &mut writer {
            writer.join();
        }
        let collect = |handle: thread::JoinHandle<io::Result<Vec<u8>>>| {
            handle
                .join()
                .map_err(|_| io::Error::other("capture worker panicked"))?
        };
        let stdout_bytes = collect(stdout_handle);
        let stderr_bytes = collect(stderr_handle);
        let status = status?;
        let io_error = |err: io::Error| AgentError::Io {
            backend: backend.into(),
            detail: err.to_string(),
        };
        let stdout_bytes = stdout_bytes.map_err(io_error)?;
        let stderr_bytes = stderr_bytes.map_err(io_error)?;
        if status.success() {
            write_result?;
        }

        Ok(CommandOutput {
            exit_code: status.code(),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        })
    }

    /// Decodes a hexadecimal byte string (optional `0x` prefix, ignoring whitespace).
    pub(crate) fn decode_hex(input: &str) -> Option<Vec<u8>> {
        let trimmed = input.trim();
        let stripped = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let hex: String = stripped
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if !hex.len().is_multiple_of(2) {
            return None;
        }
        let mut out = Vec::with_capacity(hex.len() / 2);
        let bytes = hex.as_bytes();
        for pair in bytes.as_chunks::<2>().0 {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
        }
        Some(out)
    }

    /// An optional inline artifact hex field: absent or `null` is `None`; anything but
    /// a non-empty hex string fails closed rather than falling back to text scanning.
    pub(crate) fn artifact_hex_field(
        backend: &str,
        value: Option<&crate::json::JsonValue>,
    ) -> Result<Option<Vec<u8>>, AgentError> {
        match value {
            None | Some(crate::json::JsonValue::Null) => Ok(None),
            Some(value) => value
                .as_str()
                .and_then(decode_hex)
                .filter(|bytes| !bytes.is_empty())
                .map(Some)
                .ok_or_else(|| AgentError::InvalidResponse {
                    backend: backend.to_string(),
                    detail: "inline artifact hex is not a non-empty hex string".to_string(),
                }),
        }
    }

}

/// Shared CLI status/empty-output validation (also used by AGY text mode).
fn validate_cli_output<'a>(
    backend: &str,
    output: &'a proc_util::CommandOutput,
) -> Result<&'a str, AgentError> {
    if output.exit_code != Some(0) {
        let detail = if output.stderr.trim().is_empty() {
            &output.stdout
        } else {
            &output.stderr
        };
        return Err(AgentError::ProcessFailed {
            backend: backend.into(),
            exit_code: output.exit_code,
            stderr: detail.trim().into(),
        });
    }
    let trimmed = output.stdout.trim();
    if trimmed.is_empty() {
        return Err(AgentError::InvalidResponse {
            backend: backend.into(),
            detail: "backend returned empty stdout".into(),
        });
    }
    Ok(trimmed)
}

/// Preserve the existing CLI envelope contract, including leading diagnostic lines.
fn parse_json_payload(trimmed: &str) -> Result<json::JsonValue, String> {
    let value = match json::parse_json(trimmed, JSON_DEPTH) {
        Ok(value) => value,
        Err(_) => json::parse_json(
            trimmed
                .lines()
                .rev()
                .find(|line| !line.trim().is_empty())
                .ok_or("no JSON object found in stdout")?
                .trim(),
            JSON_DEPTH,
        )?,
    };
    if value.as_object().is_some() {
        Ok(value)
    } else {
        Err("expected top-level JSON object".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_cli_envelope_and_hex_contracts() {
        for prefix in ["", "diagnostic\n"] {
            let parsed = parse_json_payload(&format!("{prefix}{{\"result\":\"ok\"}}\n")).unwrap();
            assert_eq!(
                parsed.get("result").and_then(json::JsonValue::as_str),
                Some("ok")
            );
        }
        for invalid in ["", "[]", "42", "not-json"] {
            assert!(parse_json_payload(invalid).is_err());
        }
        let hex_field = |value: json::JsonValue| proc_util::artifact_hex_field("test", Some(&value));
        for empty in ["", " \t", "0x", "0X  "] {
            assert_eq!(proc_util::decode_hex(empty), Some(Vec::new()));
            assert!(hex_field(json::JsonValue::String(empty.into())).is_err());
        }
        for invalid in ["a", "gg", "é", "d65f03c"] {
            assert!(hex_field(json::JsonValue::String(invalid.into())).is_err(), "{invalid}");
        }
        assert!(hex_field(json::JsonValue::Number("12".into())).is_err());
        assert_eq!(hex_field(json::JsonValue::Null).unwrap(), None);
        assert_eq!(proc_util::artifact_hex_field("test", None).unwrap(), None);
        assert_eq!(hex_field(json::JsonValue::String("0xd65f".into())).unwrap(), Some(vec![0xd6, 0x5f]));
        assert_eq!(proc_util::decode_hex(" 0X aB 01 \n"), Some(vec![0xab, 1]));
        for invalid in ["a", "gg", "é"] {
            assert_eq!(proc_util::decode_hex(invalid), None);
        }
        for backend in ["claude-code", "agy"] {
            let output = proc_util::CommandOutput {
                exit_code: Some(0),
                stdout: "\n".into(),
                stderr: String::new(),
            };
            assert!(matches!(
                validate_cli_output(backend, &output),
                Err(AgentError::InvalidResponse { .. })
            ));
        }
    }

    #[test]
    fn agent_envelope_json_scalar_depth_boundary() {
        json::test_support::assert_scalar_depth_boundary(r#"{"result":"ok"}"#, 128, |input| {
            parse_json_payload(input).is_ok()
        });
    }

    #[test]
    fn agent_json_long_strings_preserve_scalars_and_escapes() {
        for content in ["ascii", "日本語🙂", "escaped\n\t\"\\"] {
            let text = content.repeat(32_000);
            let value = json::JsonValue::String(text.clone());
            assert_eq!(
                json::parse_json(&value.to_json_string(), JSON_DEPTH).unwrap().as_str(),
                Some(text.as_str())
            );
        }
        assert_eq!(
            json::parse_json(r#""\uD83D\uDE00""#, JSON_DEPTH).unwrap().as_str(),
            Some("😀")
        );
        for invalid in [r#""\uD83D""#, r#""\uDE00""#, "\"unescaped\n\""] {
            assert!(json::parse_json(invalid, JSON_DEPTH).is_err());
        }
    }
}
