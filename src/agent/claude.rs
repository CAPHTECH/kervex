//! Secondary AI agent backend: **Claude Code** (`claude`).
//!
//! Invokes the `claude` CLI in non-interactive headless JSON mode:
//! ```text
//! claude -p --output-format json --restricted --strict-mcp-config --tools Read,Grep,Glob
//! ```
//! and parses the structured JSON envelope returned on stdout.

use crate::json::JsonValue;
use crate::agent::proc_util;
use crate::agent::{
    AgentBackend, AgentError, BackendCapabilities, BackendHealth, BackendKind, SynthesisRequest,
    SynthesisResponse,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

const BACKEND_ID: &str = "claude-code";

/// Default model identifier passed via `--model` when `KERVEX_CLAUDE_MODEL`
/// is unset.
pub const DEFAULT_CLAUDE_MODEL: &str = "claude-opus-5-5";

/// Configuration for [`ClaudeCodeBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaudeConfig {
    /// Executable path or binary name in `PATH` (default: `"claude"`).
    pub binary: PathBuf,
    /// Optional model name (`--model <model>`, defaults to [`DEFAULT_CLAUDE_MODEL`],
    /// overrideable via `KERVEX_CLAUDE_MODEL`).
    pub model: Option<String>,
    /// Optional permission mode (`--permission-mode <mode>`, e.g. `"dontAsk"` or `"acceptEdits"`).
    pub permission_mode: Option<String>,
    /// Optional tool allowlist (`--allowedTools <csv>`).
    pub allowed_tools: Vec<String>,
    /// Whether to pass `--bare` for minimal execution (not a security boundary).
    pub bare: bool,
    /// Additional raw CLI flags appended to the command line.
    pub extra_args: Vec<String>,
    /// Optional environment variable overrides.
    pub env: Vec<(String, String)>,
}

impl Default for ClaudeConfig {
    fn default() -> Self {
        let binary = std::env::var_os("KERVEX_CLAUDE_BIN")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("claude"));
        let model = crate::agent::resolve_default_model("KERVEX_CLAUDE_MODEL", DEFAULT_CLAUDE_MODEL);
        Self {
            binary,
            model: Some(model),
            permission_mode: Some("plan".into()),
            allowed_tools: Vec::new(),
            bare: false,
            extra_args: Vec::new(),
            env: Vec::new(),
        }
    }
}

impl ClaudeConfig {
    /// Sets a custom executable path (useful for pinned installs or test scripts).
    pub fn with_binary(mut self, binary: impl Into<PathBuf>) -> Self {
        self.binary = binary.into();
        self
    }

    /// Sets the Claude model (`--model`).
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    /// Clears any default or previously configured `--model` flag.
    pub fn without_model(mut self) -> Self {
        self.model = None;
        self
    }

    /// Sets `--permission-mode` (e.g. `"dontAsk"`).
    pub fn with_permission_mode(mut self, mode: impl Into<String>) -> Self {
        self.permission_mode = Some(mode.into());
        self
    }

    /// Sets `--allowedTools`.
    pub fn with_allowed_tools<I, S>(mut self, tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_tools = tools.into_iter().map(Into::into).collect();
        self
    }

    /// Enables or disables `--bare`.
    pub fn with_bare(mut self, bare: bool) -> Self {
        self.bare = bare;
        self
    }

    /// Appends extra CLI arguments.
    pub fn with_extra_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.extra_args.extend(args.into_iter().map(Into::into));
        self
    }
}

/// Secondary Kervex agent backend wrapping the **Claude Code** CLI (`claude`).
#[derive(Debug, Clone)]
pub struct ClaudeCodeBackend {
    config: ClaudeConfig,
    binary: proc_util::PinnedBinary,
}

impl Default for ClaudeCodeBackend {
    fn default() -> Self { Self::with_config(ClaudeConfig::default()) }
}

impl ClaudeCodeBackend {
    /// Creates a Claude Code backend with default configuration (`claude`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a Claude Code backend with explicit [`ClaudeConfig`].
    pub fn with_config(config: ClaudeConfig) -> Self {
        let binary = proc_util::PinnedBinary::new(&config.binary, &config.env);
        Self { config, binary }
    }

    /// Returns the active [`ClaudeConfig`].
    pub fn config(&self) -> &ClaudeConfig {
        &self.config
    }

    /// Constructs the headless CLI argument vector for `req`.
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
        let output = proc_util::run_command_with_timeout(
            BACKEND_ID,
            self.binary.path(BACKEND_ID)?,
            &args,
            req.working_dir.as_deref(),
            &self.config.env,
            req.effective_timeout_ms(),
            Some(req.render_prompt().into_bytes()),
        )?;
        let trimmed = super::validate_cli_output(BACKEND_ID, &output)?;
        let parsed =
            super::parse_json_payload(trimmed).map_err(|err| AgentError::InvalidResponse {
                backend: BACKEND_ID.to_string(),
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
                backend: BACKEND_ID.to_string(),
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
                backend: BACKEND_ID.to_string(),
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
        let artifact_bytes = parsed
            .get("artifact_hex")
            .and_then(JsonValue::as_str)
            .and_then(proc_util::decode_artifact_hex);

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
