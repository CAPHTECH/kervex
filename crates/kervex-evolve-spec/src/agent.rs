//! Multi-backend AI synthesis agent boundary definitions.
//!
//! Derived from `src/agent/{mod,codex,claude,agy}.rs`.
//! Backends remain strictly untrusted proposers sitting above the verification
//! gate and trusted core.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

/// Default synthesis timeout (5 minutes / 300,000 ms) used when a request leaves
/// `timeout_ms` unset (`0`).
pub const DEFAULT_TIMEOUT_MS: u64 = 300_000;

/// Default JSON envelope parsing depth for CLI agent responses.
pub const DEFAULT_AGENT_JSON_DEPTH: usize = 128;

/// Default Codex model identifier when env override is unset (`[QE2]`).
pub const DEFAULT_CODEX_MODEL: &str = "gpt-6.2-sol";

/// Default Claude Code model identifier when env override is unset (`[QE2]`).
pub const DEFAULT_CLAUDE_MODEL: &str = "claude-opus-5-5";

/// Default AGY / Antigravity model identifier when env override is unset (`[QE2]`).
pub const DEFAULT_AGY_MODEL: &str = "gemini-4-neon-high";

/// Parameterizes environment variable names and client identity for agent
/// backends so non-Kervex consumers (such as Oritaku) are not tied to `KERVEX_*`.
///
/// See `[QE1]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEnvProfile {
    pub client_name: String,
    pub client_version: String,
    pub codex_bin_env: String,
    pub codex_model_env: String,
    pub claude_bin_env: String,
    pub claude_model_env: String,
    pub agy_bin_env: String,
    pub agy_model_env: String,
}

impl AgentEnvProfile {
    /// Default Kervex environment variable names preserving compatibility with
    /// `src/agent/{codex,claude,agy}.rs`.
    pub fn kervex() -> Self {
        Self {
            client_name: "kervex".to_string(),
            client_version: env!("CARGO_PKG_VERSION").to_string(),
            codex_bin_env: "KERVEX_CODEX_BIN".to_string(),
            codex_model_env: "KERVEX_CODEX_MODEL".to_string(),
            claude_bin_env: "KERVEX_CLAUDE_BIN".to_string(),
            claude_model_env: "KERVEX_CLAUDE_MODEL".to_string(),
            agy_bin_env: "KERVEX_AGY_BIN".to_string(),
            agy_model_env: "KERVEX_AGY_MODEL".to_string(),
        }
    }

    /// Second-consumer environment profile template for Oritaku (`[QE1]`).
    pub fn oritaku() -> Self {
        Self {
            client_name: "oritaku".to_string(),
            client_version: env!("CARGO_PKG_VERSION").to_string(),
            codex_bin_env: "ORITAKU_CODEX_BIN".to_string(),
            codex_model_env: "ORITAKU_CODEX_MODEL".to_string(),
            claude_bin_env: "ORITAKU_CLAUDE_BIN".to_string(),
            claude_model_env: "ORITAKU_CLAUDE_MODEL".to_string(),
            agy_bin_env: "ORITAKU_AGY_BIN".to_string(),
            agy_model_env: "ORITAKU_AGY_MODEL".to_string(),
        }
    }
}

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
    /// User-registered custom backend identified by lowercase name.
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

/// Request sent to an [`AgentBackend`] to synthesize or repair a slot or core patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthesisRequest {
    /// Target identifier (e.g. `"slot.copy_bounded"`, `"core.evolve"`, `"core.upgrade.evo-0001"`).
    pub slot_id: String,
    /// Target verification/ABI tuple (e.g. `"aarch64/raw/apple-arm64/none"`).
    pub target_tuple: String,
    /// Optional contract contents or path context.
    pub contract_context: Option<String>,
    /// Optional binding contents or path context.
    pub binding_context: Option<String>,
    /// Optional suite contents or path context.
    pub suite_context: Option<String>,
    /// Core task instruction for the backend agent.
    pub prompt: String,
    /// Optional prior verification, compiler, test, or trap feedback for iterative repair.
    pub prior_feedback: Option<String>,
    /// Optional session / thread / conversation ID to resume across repair turns.
    pub session_id: Option<String>,
    /// Optional working directory for the backend process.
    pub working_dir: Option<PathBuf>,
    /// End-to-end execution budget in milliseconds (`0` uses [`DEFAULT_TIMEOUT_MS`]).
    pub timeout_ms: u64,
}

impl SynthesisRequest {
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
    pub supports_streaming: bool,
    pub supports_sessions: bool,
    pub protocol: String,
}

/// Result of probing whether a backend's local binary/runtime is available.
///
/// Contract: `probe()` must not perform network calls, and the binary resolved
/// during `probe()` should remain pinned for subsequent `synthesize()` calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendHealth {
    pub available: bool,
    pub binary_path: Option<PathBuf>,
    pub detail: String,
}

/// Summary descriptor returned by [`BackendRegistryPort::list`].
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
    UnknownBackend(String),
    BinaryNotFound { backend: String, binary: String },
    SpawnFailed { backend: String, detail: String },
    Io { backend: String, detail: String },
    Timeout { backend: String, timeout_ms: u64 },
    Protocol { backend: String, detail: String },
    RpcError {
        backend: String,
        code: i64,
        message: String,
    },
    ProcessFailed {
        backend: String,
        exit_code: Option<i32>,
        stderr: String,
    },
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

/// Policy applied when `codex app-server` sends a server-initiated approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalPolicy {
    /// Fail-closed default: decline privileged side effects.
    #[default]
    Decline,
    /// Explicitly allow server-requested approvals when configured by the operator.
    Accept,
}

impl ApprovalPolicy {
    pub const fn decision_str(self) -> &'static str {
        match self {
            ApprovalPolicy::Decline => "decline",
            ApprovalPolicy::Accept => "accept",
        }
    }
}

/// Configuration for the Codex App Server backend (`codex app-server`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexConfig {
    pub binary: PathBuf,
    pub args: Vec<String>,
    pub client_name: String,
    pub client_version: String,
    pub model: Option<String>,
    pub approval_policy: ApprovalPolicy,
    pub rpc_approval_policy: Option<String>,
    pub sandbox_mode: Option<String>,
    pub env: Vec<(String, String)>,
}

/// Configuration for the Claude Code CLI backend (`claude`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaudeConfig {
    pub binary: PathBuf,
    pub model: Option<String>,
    pub permission_mode: Option<String>,
    pub allowed_tools: Vec<String>,
    pub bare: bool,
    pub extra_args: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// Configuration for the AGY / Antigravity CLI backend (`agy`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgyConfig {
    pub binary: PathBuf,
    pub output_format: String,
    pub model: Option<String>,
    pub mode: Option<String>,
    pub effort: Option<String>,
    pub sandbox: bool,
    pub disable_slash_commands: bool,
    pub extra_args: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// Pluggable synthesis agent interface.
///
/// Backends remain strictly untrusted proposers: all outputs must pass through
/// the verification gate (or boundary guard + scratch build + preflight) before
/// entering executable memory or a Twin Core slot.
pub trait AgentBackend: Send + Sync {
    /// Returns the backend's [`BackendKind`] identifier.
    fn kind(&self) -> BackendKind;

    /// Returns a human-readable display name for the backend.
    fn name(&self) -> &str;

    /// Returns transport and session capabilities supported by this backend.
    fn capabilities(&self) -> BackendCapabilities;

    /// Probes local availability of the backend executable without network calls.
    fn probe(&self) -> BackendHealth;

    /// Executes a single synthesis or feedback-repair turn.
    fn synthesize(&self, req: &SynthesisRequest) -> Result<SynthesisResponse, AgentError>;
}

/// Factory closure type registered in a [`BackendRegistryPort`].
pub type BackendFactory = Box<dyn Fn() -> Box<dyn AgentBackend> + Send + Sync>;

/// Discovery and construction contract for built-in and custom [`AgentBackend`]s.
pub trait BackendRegistryPort {
    fn default_kind(&self) -> BackendKind;
    fn create_default(&self) -> Box<dyn AgentBackend>;
    fn register_custom(&mut self, name: &str, factory: BackendFactory);
    fn create(&self, kind: &BackendKind) -> Result<Box<dyn AgentBackend>, AgentError>;
    fn create_by_name(&self, name: &str) -> Result<Box<dyn AgentBackend>, AgentError>;
    fn list(&self) -> Vec<BackendDescriptor>;
}

/// Optional transport seam for line-delimited JSON-RPC backends (`[QE11]`).
pub trait CodexTransport: Send {
    fn send_line(&mut self, line: &str) -> Result<(), AgentError>;
    fn recv_line_timeout(&mut self, timeout_ms: u64) -> Result<Option<String>, AgentError>;
    fn shutdown(&mut self);
}

/// Factory creating [`CodexTransport`] sessions (`[QE11]`).
pub trait CodexTransportFactory: Send + Sync {
    fn open(
        &self,
        config: &CodexConfig,
        working_dir: Option<&std::path::Path>,
        timeout_ms: u64,
    ) -> Result<Box<dyn CodexTransport>, AgentError>;
}
