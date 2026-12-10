//! Secondary AI agent backend: **AGY / Antigravity CLI** (`agy`).
//!
//! Invokes `agy` in non-interactive print mode verified against `agy --help`:
//! ```text
//! agy --print <prompt> --output-format json [--print-timeout <ms>ms] [--model <m>] [--mode <mode>] [--effort <e>] [--conversation <id>] [--sandbox] [--disable-slash-commands]
//! ```
//! Supports both structured JSON (`--output-format json`, default) and plain
//! text (`--output-format text`) responses.

use crate::json::JsonValue;
use crate::agent::proc_util;
use crate::agent::{
    AgentBackend, AgentError, BackendCapabilities, BackendHealth, BackendKind, SynthesisRequest,
    SynthesisResponse,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

const BACKEND_ID: &str = "agy";

/// Default model identifier passed via `--model` when `KERVEX_AGY_MODEL` is
/// unset.
pub const DEFAULT_AGY_MODEL: &str = "gemini-4-neon-high";
// Linux MAX_ARG_STRLEN is 128 KiB including NUL. Reserve the final byte.
const MAX_PROMPT_BYTES: usize = 128 * 1024 - 1;

/// Configuration for [`AgyBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgyConfig {
    /// Executable path or binary name in `PATH` (default: `"agy"`).
    pub binary: PathBuf,
    /// Output format for print mode (`"json"` default, or `"text"`).
    pub output_format: String,
    /// Optional model name (`--model <model>`, defaults to [`DEFAULT_AGY_MODEL`],
    /// overrideable via `KERVEX_AGY_MODEL`).
    pub model: Option<String>,
    /// Optional execution mode (`--mode <accept-edits|auto|plan>`).
    pub mode: Option<String>,
    /// Optional reasoning effort (`--effort <none|low|medium|high|xhigh|max>`).
    pub effort: Option<String>,
    /// Whether to pass `--sandbox` for terminal-restricted execution.
    pub sandbox: bool,
    /// Whether to pass `--disable-slash-commands` in print mode.
    pub disable_slash_commands: bool,
    /// Additional raw CLI flags appended to the command line.
    pub extra_args: Vec<String>,
    /// Optional environment variable overrides.
    pub env: Vec<(String, String)>,
}

impl Default for AgyConfig {
    fn default() -> Self {
        let binary = std::env::var_os("KERVEX_AGY_BIN")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("agy"));
        let model = crate::agent::resolve_default_model("KERVEX_AGY_MODEL", DEFAULT_AGY_MODEL);
        Self {
            binary,
            output_format: "json".to_string(),
            model: Some(model),
            mode: Some("plan".into()),
            effort: None,
            sandbox: true,
            disable_slash_commands: true,
            extra_args: Vec::new(),
            env: Vec::new(),
        }
    }
}

impl AgyConfig {
    /// Sets a custom executable path (useful for pinned installs or test scripts).
    pub fn with_binary(mut self, binary: impl Into<PathBuf>) -> Self {
        self.binary = binary.into();
        self
    }

    /// Sets `--output-format` (e.g. `"json"` or `"text"`).
    pub fn with_output_format(mut self, fmt: impl Into<String>) -> Self {
        self.output_format = fmt.into();
        self
    }

    /// Sets `--model`.
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    /// Clears any default or previously configured `--model` flag.
    pub fn without_model(mut self) -> Self {
        self.model = None;
        self
    }

    /// Sets `--mode` (`"accept-edits"`, `"auto"`, or `"plan"`).
    pub fn with_mode(mut self, mode: impl Into<String>) -> Self {
        self.mode = Some(mode.into());
        self
    }

    /// Sets `--effort` (`"none"`, `"low"`, `"medium"`, `"high"`, `"xhigh"`, `"max"`).
    pub fn with_effort(mut self, effort: impl Into<String>) -> Self {
        self.effort = Some(effort.into());
        self
    }

    /// Enables or disables `--sandbox`.
    pub fn with_sandbox(mut self, sandbox: bool) -> Self {
        self.sandbox = sandbox;
        self
    }

    /// Enables or disables `--disable-slash-commands`.
    pub fn with_disable_slash_commands(mut self, disable: bool) -> Self {
        self.disable_slash_commands = disable;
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

/// Secondary Kervex agent backend wrapping the **AGY / Antigravity CLI** (`agy`).
#[derive(Debug, Clone)]
pub struct AgyBackend {
    config: AgyConfig,
    binary: proc_util::PinnedBinary,
}

impl Default for AgyBackend {
    fn default() -> Self { Self::with_config(AgyConfig::default()) }
}

impl AgyBackend {
    /// Creates an AGY backend with default configuration (`agy`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an AGY backend with explicit [`AgyConfig`].
    pub fn with_config(config: AgyConfig) -> Self {
        let binary = proc_util::PinnedBinary::new(&config.binary, &config.env);
        Self { config, binary }
    }

    /// Returns the active [`AgyConfig`].
    pub fn config(&self) -> &AgyConfig {
        &self.config
    }

    /// Constructs the non-interactive CLI argument vector for `req`.
    pub fn build_args(&self, req: &SynthesisRequest) -> Vec<String> {
        let mut args = vec![
            "--print".to_string(),
            req.render_prompt(),
            "--output-format".to_string(),
            self.config.output_format.clone(),
        ];

        let timeout_ms = req.effective_timeout_ms();
        args.push("--print-timeout".to_string());
        args.push(format!("{timeout_ms}ms"));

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
                backend: BACKEND_ID.into(),
                detail: format!(
                    "prompt size {} bytes exceeds argv limit of {MAX_PROMPT_BYTES} bytes",
                    args[1].len()
                ),
            });
        }
        let output = proc_util::run_command_with_timeout(
            BACKEND_ID,
            self.binary.path(BACKEND_ID)?,
            &args,
            req.working_dir.as_deref(),
            &self.config.env,
            req.effective_timeout_ms(),
            None,
        )?;
        let trimmed = super::validate_cli_output(BACKEND_ID, &output)?;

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

        let parsed =
            super::parse_json_payload(trimmed).map_err(|err| AgentError::InvalidResponse {
                backend: BACKEND_ID.to_string(),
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
                backend: BACKEND_ID.to_string(),
                detail: err_msg.to_string(),
            });
        }
        if let Some(err_str) = parsed.get("error").and_then(JsonValue::as_str) {
            if !err_str.is_empty() {
                return Err(AgentError::InvalidResponse {
                    backend: BACKEND_ID.to_string(),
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
                backend: BACKEND_ID.to_string(),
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
        let artifact_bytes = parsed
            .get("artifact_hex")
            .and_then(JsonValue::as_str)
            .and_then(proc_util::decode_artifact_hex);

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
