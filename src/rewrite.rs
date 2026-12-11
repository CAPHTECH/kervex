//! Raw-binary autonomous Self-Rewriting Loop (Phase 3 — Option B).
//!
//! Orchestrates the full Kervex synthesis & verification cycle:
//! ```text
//! Observe -> Synthesize (AgentBackend, raw machine-code bytes only)
//!         -> Fast Verify (mukoz --fail-fast; show --disasm + shrink on REJECT)
//!         -> Optional Deletion Search (mukoz optimize)
//!         -> Full Fail-Closed Confirmation Gate & Atomic W^X Promotion
//! ```
//!
//! **Strict Option B Invariant:** This module NEVER invokes an assembler or
//! compiler. Every candidate emitted by an [`AgentBackend`] must already be raw
//! machine-code bytes (`SynthesisResponse::artifact_bytes`, a `.bin` file via
//! `SynthesisResponse::artifact_path`, or an explicit hex block). Any assembly
//! source or non-hex text fails closed with [`RewriteError::InvalidRawArtifact`].

use crate::agent::{AgentBackend, AgentError, SynthesisRequest, SynthesisResponse};
use crate::core::{CoreError, PromotionResult, TrustedCore};
use crate::gate::{
    module_digest, parse_suite_metadata, read_regular_file, regular_metadata, sha256_matches,
    Admission, AttestationRequirement, CounterexampleDiagnostic, GateError, GateReport,
    write_new_file, GateRequest, OptimizeReport, SuiteMetadata, VerificationGate, NONBLOCK,
};
use crate::journal::sha256_hex;
use crate::linked::{parse_link_manifest, DEFAULT_IMPORT_TABLE_ADDR};
use crate::pal;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Maximum raw artifact size accepted by the rewrite loop (16 MiB).
const MAX_RAW_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum sanitized snippet length included from `mukoz show` / `mukoz shrink`
/// JSON in repair feedback prompts.
const MAX_FEEDBACK_SNIPPET_CHARS: usize = 2_048;

/// Default maximum synthesis/repair iterations per rewrite attempt.
pub const DEFAULT_MAX_ITERATIONS: usize = 5;

/// Default total wall-clock budget for a rewrite loop (20 minutes).
pub const DEFAULT_TOTAL_TIMEOUT_MS: u64 = 1_200_000;

/// Default per-turn timeout for agent synthesis and gate checks (5 minutes;
/// overrideable via `KERVEX_AGENT_TIMEOUT_MS`).
pub const DEFAULT_PER_TURN_TIMEOUT_MS: u64 = 300_000;

/// File extensions explicitly refused as non-binary source/text artifacts.
const FORBIDDEN_SOURCE_EXTENSIONS: &[&str] = &[
    "s", "asm", "c", "cc", "cpp", "cxx", "h", "hpp", "rs", "py", "sh", "zsh", "bash", "txt", "md",
    "toml", "json", "yaml", "yml", "ll", "bc",
];

/// Non-recoverable `HOLD` reasons where retrying agent synthesis cannot fix the
/// underlying environment or policy blocker.
const NON_RECOVERABLE_HOLD_MARKERS: &[&str] = &[
    "ENGINE_NOT_QUALIFIED",
    "NATIVE_NOT_PERMITTED",
    "HOST_CANNOT_EXECUTE_TARGET",
    "REQUIRED_CAPABILITY_UNAVAILABLE",
    "REGRESSION_LIMIT_EXCEEDED",
    "VACUOUS_SCOPE",
    "LOW_ADMITTED_CASES",
];

/// Recoverable load-time driver error codes that an agent can fix by emitting a
/// conforming raw binary on the next turn.
const RECOVERABLE_LOAD_ERROR_CODES: &[&str] = &[
    "SFI_VIOLATION",
    "SLOT_MISMATCH",
    "ARTIFACT_TOO_LARGE",
    "FORMAT_MISMATCH",
];

/// Configuration for [`SelfRewritingLoop::run`].
#[derive(Debug, Clone)]
pub struct RewriteConfig {
    /// Target peripheral slot identifier (e.g. `"slot.copy_bounded"`).
    pub slot_id: String,
    /// Path to the slot's `suite.toml` (read-only context + gate verification).
    pub suite_path: PathBuf,
    /// Optional path to `contract.toml` for read-only agent context.
    pub contract_path: Option<PathBuf>,
    /// Optional path to `binding.toml` for read-only agent context.
    pub binding_path: Option<PathBuf>,
    /// Directory for the `mukoz` evidence/qualification store.
    pub store_dir: PathBuf,
    /// Scratch directory where per-iteration raw candidate binaries (`iter_<n>.bin`) are written.
    pub work_dir: PathBuf,
    /// Synthesis task description / optimization objective.
    pub objective: String,
    /// Maximum synthesis/repair iterations (`>= 1`).
    pub max_iterations: usize,
    /// Total wall-clock timeout across all iterations in milliseconds.
    pub total_timeout_ms: u64,
    /// Timeout per agent turn and per gate check in milliseconds.
    pub per_turn_timeout_ms: u64,
    /// Optional execution budget passed to `mukoz shrink` (`None` skips shrinking).
    pub shrink_budget: Option<usize>,
    /// Whether to run `mukoz optimize` before full confirmation promotion.
    pub enable_optimize: bool,
    /// Optional check budget passed to `mukoz optimize`.
    pub optimize_budget: Option<usize>,
    /// Expected `mukoz` target tuple (defaults to host PAL routine target if `None`).
    pub expected_target: Option<String>,
    /// Optional pinned canonical `contract.toml` SHA-256 digest.
    pub expected_contract_digest: Option<String>,
    /// Optional pinned canonical `binding.toml` SHA-256 digest.
    pub expected_binding_digest: Option<String>,
    /// Optional pinned canonical `suite.toml` SHA-256 digest.
    pub expected_suite_digest: Option<String>,
    /// Optional `mukoz.link/1` module name to replace via `--module <name>=<file>`.
    pub module_name: Option<String>,
    /// Optional monitored standalone suite for `module_name` verified alongside the linked suite.
    pub monitor_suite_path: Option<PathBuf>,
    /// Sibling `mukoz.link/1` modules pinned via `--module <name>=<file>` (e.g. the live
    /// assembly's bytes), so the candidate is verified with exactly those siblings.
    pub sibling_modules: Vec<(String, PathBuf)>,
    /// Optional owner `policy.toml` path forwarded via `--policy <file>` (e.g., native trial zones).
    pub policy_path: Option<PathBuf>,
    /// Optional `ssh-keygen -Y verify -n mukoz-attestation` requirement for promotion.
    pub attestation: Option<AttestationRequirement>,
}

impl RewriteConfig {
    /// Constructs a [`RewriteConfig`] with safe defaults (`max_iterations = 5`,
    /// `enable_optimize = false`, `shrink_budget = Some(200)`).
    pub fn new(
        slot_id: impl Into<String>,
        suite_path: impl Into<PathBuf>,
        store_dir: impl Into<PathBuf>,
        work_dir: impl Into<PathBuf>,
        objective: impl Into<String>,
    ) -> Self {
        let per_turn_timeout_ms = crate::agent::resolve_timeout_ms(
            "KERVEX_AGENT_TIMEOUT_MS",
            DEFAULT_PER_TURN_TIMEOUT_MS,
        );
        let total_timeout_ms = DEFAULT_TOTAL_TIMEOUT_MS.max(per_turn_timeout_ms);
        Self {
            slot_id: slot_id.into(),
            suite_path: suite_path.into(),
            contract_path: None,
            binding_path: None,
            store_dir: store_dir.into(),
            work_dir: work_dir.into(),
            objective: objective.into(),
            max_iterations: DEFAULT_MAX_ITERATIONS,
            total_timeout_ms,
            per_turn_timeout_ms,
            shrink_budget: Some(200),
            enable_optimize: false,
            optimize_budget: Some(64),
            expected_target: None,
            expected_contract_digest: None,
            expected_binding_digest: None,
            expected_suite_digest: None,
            module_name: None,
            monitor_suite_path: None,
            sibling_modules: Vec::new(),
            policy_path: None,
            attestation: None,
        }
    }

    pub fn contract_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.contract_path = Some(path.into());
        self
    }

    pub fn binding_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.binding_path = Some(path.into());
        self
    }

    pub fn max_iterations(mut self, max_iterations: usize) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    pub fn total_timeout_ms(mut self, total_timeout_ms: u64) -> Self {
        self.total_timeout_ms = total_timeout_ms;
        self
    }

    pub fn per_turn_timeout_ms(mut self, per_turn_timeout_ms: u64) -> Self {
        self.per_turn_timeout_ms = per_turn_timeout_ms;
        self
    }

    pub fn shrink_budget(mut self, shrink_budget: Option<usize>) -> Self {
        self.shrink_budget = shrink_budget;
        self
    }

    pub fn enable_optimize(mut self, enable: bool) -> Self {
        self.enable_optimize = enable;
        self
    }

    pub fn optimize_budget(mut self, optimize_budget: Option<usize>) -> Self {
        self.optimize_budget = optimize_budget;
        self
    }

    pub fn expected_target(mut self, target: impl Into<String>) -> Self {
        self.expected_target = Some(target.into());
        self
    }

    pub fn expected_contract_digest(mut self, digest: impl Into<String>) -> Self {
        self.expected_contract_digest = Some(digest.into());
        self
    }

    pub fn expected_binding_digest(mut self, digest: impl Into<String>) -> Self {
        self.expected_binding_digest = Some(digest.into());
        self
    }

    pub fn expected_suite_digest(mut self, digest: impl Into<String>) -> Self {
        self.expected_suite_digest = Some(digest.into());
        self
    }

    pub fn module_name(mut self, module_name: impl Into<String>) -> Self {
        self.module_name = Some(module_name.into());
        self
    }

    pub fn monitor_suite_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.monitor_suite_path = Some(path.into());
        self
    }

    pub fn sibling_module(mut self, name: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        self.sibling_modules.push((name.into(), path.into()));
        self
    }

    pub fn policy_path(mut self, policy_path: impl Into<PathBuf>) -> Self {
        self.policy_path = Some(policy_path.into());
        self
    }

    pub fn attestation(mut self, attestation: AttestationRequirement) -> Self {
        self.attestation = Some(attestation);
        self
    }
}

/// Outcome recorded for a single iteration of [`SelfRewritingLoop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteIterationOutcome {
    Rejected {
        reasons: Vec<String>,
        counterexample_id: Option<String>,
    },
    HoldRecoverable {
        reasons: Vec<String>,
    },
    LoadRejected {
        code: String,
        message: String,
    },
    InvalidArtifact {
        reason: String,
        /// Sanitized, bounded excerpt of the agent's answer (`proposed_summary`).
        response_excerpt: String,
    },
    Promoted {
        generation_id: u64,
        artifact_sha256: String,
        optimized: bool,
    },
}

/// Per-iteration audit trace captured by [`SelfRewritingLoop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteIterationRecord {
    pub iteration: usize,
    pub session_id: Option<String>,
    pub artifact_path: Option<PathBuf>,
    pub artifact_bytes_len: Option<usize>,
    pub artifact_sha256: Option<String>,
    pub outcome: RewriteIterationOutcome,
    pub feedback_sent: Option<String>,
}

/// Successful terminal outcome of [`SelfRewritingLoop::run`].
#[derive(Debug, Clone)]
pub enum RewriteOutcome {
    Promoted {
        promotion: PromotionResult,
        iterations_used: usize,
        session_id: Option<String>,
        artifact_path: PathBuf,
        optimized: Option<OptimizeReport>,
        history: Vec<RewriteIterationRecord>,
    },
}

/// Successful terminal outcome of [`SelfRewritingLoop::run_module`] for a
/// `mukoz.link/1` multi-module peripheral slot.
#[derive(Debug, Clone)]
pub struct ModuleRewriteOutcome {
    pub module_name: Option<String>,
    pub artifact_path: PathBuf,
    pub artifact_bytes: Vec<u8>,
    pub artifact_sha256: String,
    pub gate_report: GateReport,
    pub iterations_used: usize,
    pub session_id: Option<String>,
    pub history: Vec<RewriteIterationRecord>,
}

/// Fail-closed error taxonomy for [`SelfRewritingLoop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteError {
    InvalidConfig(String),
    Io(String),
    Timeout {
        elapsed_ms: u64,
        budget_ms: u64,
        history: Vec<RewriteIterationRecord>,
    },
    Agent(AgentError),
    InvalidRawArtifact(String),
    NonRecoverableHold {
        reasons: Vec<String>,
        report: Box<GateReport>,
        history: Vec<RewriteIterationRecord>,
    },
    Gate(GateError),
    Core(CoreError),
    MaxIterationsExceeded {
        max_iterations: usize,
        history: Vec<RewriteIterationRecord>,
    },
}

impl fmt::Display for RewriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RewriteError::InvalidConfig(msg) => write!(f, "invalid rewrite config: {msg}"),
            RewriteError::Io(msg) => write!(f, "rewrite I/O error: {msg}"),
            RewriteError::Timeout {
                elapsed_ms,
                budget_ms,
                history,
            } => write!(
                f,
                "rewrite loop timed out after {elapsed_ms} ms (budget {budget_ms} ms, {} iterations completed: {})",
                history.len(),
                summarize_history(history)
            ),
            RewriteError::Agent(err) => write!(f, "synthesis agent error: {err}"),
            RewriteError::InvalidRawArtifact(msg) => {
                write!(f, "invalid raw machine-code artifact (Option B): {msg}")
            }
            RewriteError::NonRecoverableHold { reasons, .. } => {
                write!(f, "non-recoverable mukoz HOLD: {reasons:?}")
            }
            RewriteError::Gate(err) => write!(f, "verification gate error: {err}"),
            RewriteError::Core(err) => write!(f, "trusted core error: {err}"),
            RewriteError::MaxIterationsExceeded {
                max_iterations,
                history,
            } => write!(
                f,
                "rewrite loop exhausted max_iterations={max_iterations} without ACCEPT_WITHIN_SCOPE ({} attempts: {})",
                history.len(),
                summarize_history(history)
            ),
        }
    }
}

impl std::error::Error for RewriteError {}

/// Per-iteration outcomes, grouped in first-seen order, e.g. `2 REJECT (VIOLATED: x), 1 no artifact`.
fn summarize_history(history: &[RewriteIterationRecord]) -> String {
    let mut groups: Vec<(String, usize)> = Vec::new();
    for record in history {
        let with_reason = |kind: &str, reasons: &[String]| match reasons.first() {
            Some(reason) => format!("{kind} ({})", sanitize_untrusted_text(reason, 120)),
            None => kind.to_string(),
        };
        let label = match &record.outcome {
            RewriteIterationOutcome::Rejected { reasons, .. } => with_reason("REJECT", reasons),
            RewriteIterationOutcome::HoldRecoverable { reasons } => with_reason("HOLD", reasons),
            RewriteIterationOutcome::LoadRejected { code, .. } => format!("load error ({code})"),
            RewriteIterationOutcome::InvalidArtifact { reason, .. } => {
                with_reason("no artifact", std::slice::from_ref(reason))
            }
            RewriteIterationOutcome::Promoted { .. } => "accepted".to_string(),
        };
        match groups.iter_mut().find(|(l, _)| *l == label) {
            Some((_, count)) => *count += 1,
            None => groups.push((label, 1)),
        }
    }
    let parts: Vec<String> = groups.into_iter().map(|(label, n)| format!("{n} {label}")).collect();
    parts.join(", ")
}

impl RewriteError {
    /// The iterations attempted before this error, for the errors that carry them.
    pub fn history(&self) -> &[RewriteIterationRecord] {
        match self {
            RewriteError::Timeout { history, .. }
            | RewriteError::NonRecoverableHold { history, .. }
            | RewriteError::MaxIterationsExceeded { history, .. } => history,
            _ => &[],
        }
    }
}

/// Every iteration's outcome with its full reason, for a failure trace such as `last_failure.log`.
pub fn format_iteration_trace(history: &[RewriteIterationRecord]) -> String {
    let mut out = String::new();
    for record in history {
        let (kind, fields): (&str, Vec<(&str, &str)>) = match &record.outcome {
            RewriteIterationOutcome::Rejected {
                reasons,
                counterexample_id,
            } => (
                "REJECT",
                reasons
                    .iter()
                    .map(|r| ("reason", r.as_str()))
                    .chain(counterexample_id.as_deref().map(|id| ("counterexample", id)))
                    .collect(),
            ),
            RewriteIterationOutcome::HoldRecoverable { reasons } => {
                ("HOLD", reasons.iter().map(|r| ("reason", r.as_str())).collect())
            }
            RewriteIterationOutcome::LoadRejected { code, message } => {
                ("load error", vec![("code", code), ("message", message)])
            }
            RewriteIterationOutcome::InvalidArtifact {
                reason,
                response_excerpt,
            } => (
                "no artifact",
                vec![("reason", reason), ("response", response_excerpt)],
            ),
            RewriteIterationOutcome::Promoted { .. } => ("accepted", Vec::new()),
        };
        out.push_str(&format!("iter {}: {kind}", record.iteration));
        if let (Some(len), Some(sha)) = (record.artifact_bytes_len, &record.artifact_sha256) {
            out.push_str(&format!(" ({len} bytes, sha256={sha})"));
        }
        out.push('\n');
        for (name, value) in fields {
            let value = sanitize_untrusted_text(value, MAX_FEEDBACK_SNIPPET_CHARS);
            out.push_str(&format!("  {name}: {}\n", value.replace('\n', "\n    ")));
        }
    }
    out
}

impl From<AgentError> for RewriteError {
    fn from(err: AgentError) -> Self {
        RewriteError::Agent(err)
    }
}

impl From<GateError> for RewriteError {
    fn from(err: GateError) -> Self {
        RewriteError::Gate(err)
    }
}

impl From<CoreError> for RewriteError {
    fn from(err: CoreError) -> Self {
        RewriteError::Core(err)
    }
}

/// Strictly extracts raw machine-code bytes from a [`SynthesisResponse`] under
/// Kervex Option B (zero assembler, zero compiler).
///
/// Resolution order:
/// 1. `resp.artifact_bytes` (must be non-empty).
/// 2. `resp.artifact_path` (a relative path to a regular binary file below `working_root`, without symlinks; source
///    extensions such as `.s`/`.asm`/`.c`/`.rs`/`.txt` are rejected).
/// 3. Explicit hex payload inside `resp.proposed_summary` or `resp.raw_output`:
///    - A line beginning with `KERVEX_ARTIFACT_HEX: <hex>`, OR
///    - A fenced code block ```` ```hex ... ``` ```` / ```` ```binhex ... ``` ````.
///
/// Any assembly source, empty payload, odd-length hex, or non-hex token fails
/// closed with [`RewriteError::InvalidRawArtifact`].
pub fn extract_raw_artifact_bytes(
    resp: &SynthesisResponse,
    working_root: &File,
) -> Result<Vec<u8>, RewriteError> {
    if let Some(ref bytes) = resp.artifact_bytes {
        return validate_raw_bytes(bytes.clone(), "response.artifact_bytes");
    }

    if let Some(ref path) = resp.artifact_path {
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let ext_lower = ext.to_ascii_lowercase();
            if FORBIDDEN_SOURCE_EXTENSIONS.contains(&ext_lower.as_str()) {
                return Err(RewriteError::InvalidRawArtifact(format!(
                    "refusing source/text file '{}' (extension '.{ext_lower}'): Option B requires raw machine-code bytes, no assembler/compiler",
                    path.display()
                )));
            }
        }
        let bytes = read_confined_artifact(working_root, path).map_err(|e| {
            RewriteError::InvalidRawArtifact(format!(
                "failed to read artifact_path '{}': {e}",
                path.display()
            ))
        })?;
        let has_binary_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| matches!(e.to_ascii_lowercase().as_str(), "bin" | "raw" | "code"))
            .unwrap_or(false);
        if !has_binary_ext && looks_like_text_source(&bytes) {
            return Err(RewriteError::InvalidRawArtifact(format!(
                "artifact_path '{}' appears to contain ASCII text/assembly rather than raw machine code",
                path.display()
            )));
        }
        return validate_raw_bytes(bytes, "response.artifact_path");
    }

    // Try explicit hex payloads in proposed_summary first, then raw_output.
    for (source_name, text) in [
        ("proposed_summary", resp.proposed_summary.as_str()),
        ("raw_output", resp.raw_output.as_str()),
    ] {
        if let Some(hex_res) = extract_hex_from_text(text) {
            let bytes = hex_res?;
            return validate_raw_bytes(bytes, source_name);
        }
    }

    Err(RewriteError::InvalidRawArtifact(
        "agent response contained neither artifact_bytes, a .bin artifact_path, KERVEX_ARTIFACT_HEX:, nor a ```hex / ```binhex block (assembly/source text is rejected under Option B)"
            .to_string(),
    ))
}

fn read_confined_artifact(root: &File, path: &Path) -> io::Result<Vec<u8>> {
    use std::ffi::{c_char, c_int, CString};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    #[cfg(target_os = "macos")]
    const FLAGS: (c_int, c_int, c_int) = (0x100, 0x1000000, 0x100000);
    #[cfg(target_os = "linux")]
    const FLAGS: (c_int, c_int, c_int) = (0x20000, 0x80000, 0x10000);
    let (no_follow, cloexec, directory) = FLAGS;
    unsafe extern "C" {
        fn openat(dirfd: c_int, path: *const c_char, flags: c_int, ...) -> c_int;
    }

    let mut components = path
        .components()
        .filter(|part| *part != Component::CurDir)
        .peekable();
    let mut parent = None::<File>;
    while let Some(part) = components.next() {
        let Component::Normal(name) = part else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a relative path without parent components",
            ));
        };
        let name = CString::new(name.as_bytes())?;
        let leaf = components.peek().is_none();
        let flags = no_follow | cloexec | if leaf { NONBLOCK } else { directory };
        // SAFETY: name is one NUL-terminated path component; the directory fd is live.
        // No O_CREAT flag is set, so openat needs no variadic mode argument.
        let fd = unsafe {
            openat(
                parent.as_ref().unwrap_or(root).as_raw_fd(),
                name.as_ptr(),
                flags,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a fresh owned file descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        if leaf {
            if regular_metadata(&file)?.len() > MAX_RAW_ARTIFACT_BYTES as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected a regular file within the artifact size limit",
                ));
            }
            return read_limited_artifact(file);
        }
        parent = Some(file);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "empty artifact path",
    ))
}

fn read_limited_artifact(file: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(MAX_RAW_ARTIFACT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_RAW_ARTIFACT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "artifact grew beyond its size limit",
        ));
    }
    Ok(bytes)
}

fn validate_raw_bytes(bytes: Vec<u8>, source: &str) -> Result<Vec<u8>, RewriteError> {
    if bytes.is_empty() {
        return Err(RewriteError::InvalidRawArtifact(format!(
            "{source} produced 0 bytes"
        )));
    }
    if bytes.len() > MAX_RAW_ARTIFACT_BYTES {
        return Err(RewriteError::InvalidRawArtifact(format!(
            "{source} produced {} bytes (limit {MAX_RAW_ARTIFACT_BYTES})",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn looks_like_text_source(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let lower = text.to_ascii_lowercase();
    lower.contains(".text")
        || lower.contains(".global")
        || lower.contains("mov ")
        || lower.contains("ret\n")
        || lower.contains("fn ")
        || lower.contains("int ")
}

/// Searches `text` for either a `KERVEX_ARTIFACT_HEX:` line or a fenced
/// ```` ```hex ```` / ```` ```binhex ```` block.
///
/// Returns:
/// - `None` if no explicit hex marker/fence is present.
/// - `Some(Ok(bytes))` if valid raw bytes were decoded.
/// - `Some(Err(RewriteError::InvalidRawArtifact(_)))` if a marker/fence was
///   found but contained invalid/empty/odd-length hex.
fn strip_optional_bullet_and_backticks(raw: &str) -> &str {
    let s = raw.trim();
    let s = s
        .strip_prefix("- ")
        .or_else(|| s.strip_prefix("* "))
        .map_or(s, str::trim);
    s.strip_prefix('`')
        .and_then(|inner| inner.strip_suffix('`'))
        .map_or(s, str::trim)
}

fn extract_hex_from_text(text: &str) -> Option<Result<Vec<u8>, RewriteError>> {
    // 1. Explicit marker line: `KERVEX_ARTIFACT_HEX: <hex>` (tolerating optional bullet/backticks)
    for line in text.lines() {
        let trimmed = strip_optional_bullet_and_backticks(line);
        if let Some(rest) = trimmed.strip_prefix("KERVEX_ARTIFACT_HEX:") {
            let cleaned = strip_optional_bullet_and_backticks(rest);
            return Some(decode_strict_hex(cleaned, "KERVEX_ARTIFACT_HEX"));
        }
    }

    // 2. Fenced ```hex or ```binhex block
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if let Some(fence_lang) = trimmed.strip_prefix("```") {
            let lang = fence_lang.trim().to_ascii_lowercase();
            if lang == "hex" || lang == "binhex" {
                let mut body = String::new();
                let mut closed = false;
                for inner in lines.by_ref() {
                    if inner.trim().starts_with("```") {
                        closed = true;
                        break;
                    }
                    body.push_str(inner);
                    body.push('\n');
                }
                if !closed {
                    return Some(Err(RewriteError::InvalidRawArtifact(
                        "unterminated ```hex fenced block".to_string(),
                    )));
                }
                return Some(decode_strict_hex(&body, "```hex block"));
            }
        }
    }

    None
}

fn decode_strict_hex(raw: &str, label: &str) -> Result<Vec<u8>, RewriteError> {
    let mut cleaned = String::new();
    for token in raw.split_whitespace() {
        let stripped = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .unwrap_or(token);
        if stripped.is_empty() {
            return Err(RewriteError::InvalidRawArtifact(format!(
                "empty hex token in {label}"
            )));
        }
        for ch in stripped.chars() {
            if !ch.is_ascii_hexdigit() {
                return Err(RewriteError::InvalidRawArtifact(format!(
                    "non-hex character '{ch}' in {label} (assembly/text is not permitted)"
                )));
            }
            cleaned.push(ch);
        }
    }

    if cleaned.is_empty() {
        return Err(RewriteError::InvalidRawArtifact(format!(
            "empty hex payload in {label}"
        )));
    }
    if !cleaned.len().is_multiple_of(2) {
        return Err(RewriteError::InvalidRawArtifact(format!(
            "odd number of hex digits ({}) in {label}",
            cleaned.len()
        )));
    }

    let bytes = cleaned.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = (hi_b as char)
            .to_digit(16)
            .ok_or_else(|| RewriteError::InvalidRawArtifact(format!("invalid hex in {label}")))?;
        let lo = (lo_b as char)
            .to_digit(16)
            .ok_or_else(|| RewriteError::InvalidRawArtifact(format!("invalid hex in {label}")))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

/// Sanitizes untrusted strings (subject outputs, counterexample fields, stderr)
/// before injecting them into agent prompts (mukoz `docs/08-security.md` §8.6,
/// prompt-injection hygiene): strips ANSI CSI sequences, escapes control bytes, and truncates
/// cleanly at a UTF-8 char boundary.
pub fn sanitize_untrusted_text(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut chars = input.chars().peekable();
    let mut count = 0usize;

    while let Some(ch) = chars.next() {
        if count >= max_chars {
            out.push_str("...[truncated]");
            break;
        }
        // Strip ANSI escape sequences (`ESC [ ... final_byte`).
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        match ch {
            '\n' | '\t' => {
                out.push(ch);
                count += 1;
            }
            '\r' => {}
            c if (c as u32) < 0x20 || c == '\x7f' => {
                let esc = format!("\\u{{{:04x}}}", c as u32);
                out.push_str(&esc);
                count += esc.len();
            }
            c => {
                out.push(c);
                count += 1;
            }
        }
    }

    out
}

/// Returns `true` if a `HOLD` report represents an environmental or policy
/// blocker that retrying synthesis cannot resolve.
pub fn is_non_recoverable_hold(report: &GateReport) -> bool {
    if report.admission != Admission::Hold {
        return false;
    }
    let has_marker = |s: &str| {
        NON_RECOVERABLE_HOLD_MARKERS
            .iter()
            .any(|marker| s.contains(marker))
    };
    report.reasons.iter().any(|r| has_marker(r)) || report.limitations.iter().any(|l| has_marker(l))
}

/// Formats structured repair guidance from a [`GateReport`] and optional
/// [`CounterexampleDiagnostic`] (`mukoz show --disasm` + `mukoz shrink`).
pub fn format_report_feedback(
    report: &GateReport,
    diag: Option<&CounterexampleDiagnostic>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Verification failed with admission={} (run_id={}, target={}).\n",
        report.admission,
        sanitize_untrusted_text(&report.run_id, 128),
        sanitize_untrusted_text(&report.scope.target, 128),
    ));

    if !report.reasons.is_empty() {
        out.push_str("Reasons:\n");
        for reason in report.reasons.iter().take(8) {
            out.push_str("  - ");
            out.push_str(&sanitize_untrusted_text(reason, 256));
            out.push('\n');
        }
    }

    if !report.findings.is_empty() {
        out.push_str("Findings:\n");
        for finding in report.findings.iter().take(4) {
            out.push_str(&format!(
                "  - property={} case={} counterexample={}",
                sanitize_untrusted_text(&finding.property, 128),
                sanitize_untrusted_text(&finding.case_id, 128),
                sanitize_untrusted_text(&finding.counterexample_id, 128),
            ));
            if let Some(ref blame) = finding.blame {
                out.push_str(" blame=");
                out.push_str(&sanitize_untrusted_text(blame, 64));
            }
            if let Some(ref return_to) = finding.return_to {
                out.push_str(" return_to=");
                out.push_str(&sanitize_untrusted_text(return_to, 128));
            }
            if let Some(ref reason) = finding.reason {
                out.push_str(" reason=");
                out.push_str(&sanitize_untrusted_text(reason, 256));
            }
            out.push('\n');
        }
        // Surface explicit boundary-blame repair guidance for `mukoz.link/1` monitors.
        let mut saw_caller = false;
        let mut saw_callee = false;
        for finding in &report.findings {
            match finding.blame.as_deref() {
                Some("caller") => saw_caller = true,
                Some("callee") => saw_callee = true,
                _ => {}
            }
        }
        if saw_caller {
            out.push_str(
                "Boundary Blame Hint (caller): A callee precondition (`requires`) was violated by the caller; inspect arguments passed at `return_to`.\n",
            );
        }
        if saw_callee {
            out.push_str(
                "Boundary Blame Hint (callee): The callee violated its own `ensures` contract or callee-saved ABI; fix the callee module implementation.\n",
            );
        }
    } else if !report.counterexample_ids.is_empty() {
        out.push_str("Counterexample IDs: ");
        let ids: Vec<String> = report
            .counterexample_ids
            .iter()
            .take(4)
            .map(|id| sanitize_untrusted_text(id, 128))
            .collect();
        out.push_str(&ids.join(", "));
        out.push('\n');
    }

    if let Some(d) = diag {
        out.push_str(&format!(
            "\n[Counterexample Show ({})]\n{}\n",
            sanitize_untrusted_text(&d.counterexample_id, 128),
            sanitize_untrusted_text(&d.show_json, MAX_FEEDBACK_SNIPPET_CHARS)
        ));
        if let Some(ref shrink) = d.shrink_json {
            out.push_str(&format!(
                "\n[Shrunk Counterexample]\n{}\n",
                sanitize_untrusted_text(shrink, MAX_FEEDBACK_SNIPPET_CHARS)
            ));
        }
    }

    out.push_str(
        "\nRepair Requirement (Option B): Emit ONLY corrected raw machine-code bytes via `artifact_bytes`, a `.bin` `artifact_path`, `KERVEX_ARTIFACT_HEX: <hex>`, or a ```hex block. Do NOT emit assembly or source code.\n",
    );
    out
}

/// Formats structured repair guidance from a [`GateError`] and optional
/// [`CounterexampleDiagnostic`].
pub fn format_counterexample_feedback(
    gate_err: &GateError,
    diag: Option<&CounterexampleDiagnostic>,
) -> String {
    if let Some(report) = gate_err.report() {
        let mut text = format_report_feedback(report, diag);
        if matches!(
            gate_err,
            GateError::DigestMismatch { .. } | GateError::TargetMismatch { .. }
        ) {
            text.push_str("Integrity detail: ");
            text.push_str(&sanitize_untrusted_text(&gate_err.to_string(), 512));
            text.push('\n');
        }
        return text;
    }

    let mut out = String::new();
    out.push_str(&format!(
        "Verification rejected candidate with error code {}:\n  {}\n",
        sanitize_untrusted_text(gate_err.error_code(), 128),
        sanitize_untrusted_text(&gate_err.to_string(), 1024),
    ));

    if let Some(d) = diag {
        out.push_str(&format!(
            "\n[Counterexample Show ({})]\n{}\n",
            sanitize_untrusted_text(&d.counterexample_id, 128),
            sanitize_untrusted_text(&d.show_json, MAX_FEEDBACK_SNIPPET_CHARS)
        ));
        if let Some(ref shrink) = d.shrink_json {
            out.push_str(&format!(
                "\n[Shrunk Counterexample]\n{}\n",
                sanitize_untrusted_text(shrink, MAX_FEEDBACK_SNIPPET_CHARS)
            ));
        }
    }

    out.push_str(
        "\nRepair Requirement (Option B): Fix the violation and emit ONLY raw machine-code bytes (via `artifact_bytes`, a `.bin` `artifact_path`, `KERVEX_ARTIFACT_HEX: <hex>`, or a ```hex block). Do NOT emit assembly or source code.\n",
    );
    out
}

/// Autonomous Phase 3 Self-Rewriting Loop orchestrator.
pub struct SelfRewritingLoop;

impl SelfRewritingLoop {
    /// Runs the autonomous Observe -> Synthesize -> Verify (`--fail-fast` +
    /// `show`/`shrink`) -> optional `mukoz optimize` -> Full Confirmation Gate
    /// & Atomic `W^X` Promotion loop using `core.agent()`.
    pub fn run_with_core_agent(
        core: &TrustedCore,
        gate: &VerificationGate,
        cfg: &RewriteConfig,
    ) -> Result<RewriteOutcome, RewriteError> {
        Self::run(core, core.agent(), gate, cfg)
    }

    /// Runs the autonomous self-rewriting loop against an explicit
    /// [`AgentBackend`], [`VerificationGate`], and [`TrustedCore`].
    pub fn run(
        core: &TrustedCore,
        backend: &dyn AgentBackend,
        gate: &VerificationGate,
        cfg: &RewriteConfig,
    ) -> Result<RewriteOutcome, RewriteError> {
        if cfg.slot_id.trim().is_empty() {
            return Err(RewriteError::InvalidConfig(
                "slot_id must not be empty".to_string(),
            ));
        }
        if cfg.max_iterations == 0 {
            return Err(RewriteError::InvalidConfig(
                "max_iterations must be >= 1".to_string(),
            ));
        }
        if cfg.module_name.is_some() {
            return Err(RewriteError::InvalidConfig(
                "use run_module for linked module rewrites".into(),
            ));
        }

        std::fs::create_dir_all(&cfg.work_dir).map_err(|e| {
            RewriteError::Io(format!(
                "failed to create rewrite work_dir {}: {e}",
                cfg.work_dir.display()
            ))
        })?;

        let root = File::open(&cfg.work_dir).map_err(|e| RewriteError::Io(e.to_string()))?;
        let specs = RewriteSpecs::load(cfg)?;
        let mut cfg = cfg.clone();

        let target_tuple = cfg
            .expected_target
            .clone()
            .unwrap_or_else(|| core.target().mukoz_routine_target.to_string());

        let mut base_prompt =
            build_option_b_prompt(&cfg.objective, &target_tuple, Some(&specs.metadata));
        append_spec_contexts(
            &mut base_prompt,
            specs.contract.as_deref(),
            specs.binding.as_deref(),
            "Contract (contract.toml)",
            "Binding (binding.toml)",
        );

        let started = Instant::now();
        let mut session_id: Option<String> = None;
        let mut prior_feedback: Option<String> = None;
        let mut history: Vec<RewriteIterationRecord> = Vec::new();

        for iter in 1..=cfg.max_iterations {
            check_total_deadline(started, cfg.total_timeout_ms, &history)?;

            let remaining_ms = remaining_budget_ms(started, cfg.total_timeout_ms);
            let turn_timeout = cfg.per_turn_timeout_ms.min(remaining_ms).max(1);
            eprintln!(
                "[rewrite] {} ({}) iter {iter}/{}: invoking {} (timeout {}s)...",
                cfg.slot_id,
                target_tuple,
                cfg.max_iterations,
                backend.name(),
                turn_timeout / 1000
            );

            let mut synth_req = SynthesisRequest::new(&cfg.slot_id, &target_tuple, &base_prompt);
            synth_req.prior_feedback = prior_feedback.clone();
            synth_req.session_id = session_id.clone();
            synth_req.working_dir = Some(cfg.work_dir.clone());
            synth_req.timeout_ms = turn_timeout;

            let resp = specs.synthesize(backend, synth_req)?;
            if let Some(ref sid) = resp.session_id {
                if !sid.is_empty() {
                    session_id = Some(sid.clone());
                }
            }

            // Strict Option B: extract raw machine-code bytes only (zero assembler/compiler).
            let raw_bytes = match extract_raw_or_retry_feedback(
                &resp,
                &root,
                iter,
                &session_id,
                &mut history,
                &mut prior_feedback,
            )? {
                Some(b) => b,
                None => continue,
            };

            let artifact_sha = sha256_hex(&raw_bytes);
            let candidate_path = cfg.work_dir.join(format!("iter_{iter}.bin"));
            write_candidate(&candidate_path, &raw_bytes)?;

            check_total_deadline(started, cfg.total_timeout_ms, &history)?;

            // Stage 3a: Fast iterative check (`--fail-fast`).
            let fast_timeout = cfg
                .per_turn_timeout_ms
                .min(remaining_budget_ms(started, cfg.total_timeout_ms))
                .max(1);
            let fast_req =
                build_gate_request(&cfg, &candidate_path, &target_tuple, true, fast_timeout);

            match diagnose_with_pins(gate, &fast_req, &mut cfg) {
                Ok(report) => match report.admission {
                    Admission::AcceptWithinScope => {
                        // Passed fast loop — continue to optional optimize + full gate confirmation.
                    }
                    Admission::Reject => {
                        let cx_id = first_counterexample_id(&report);
                        let diag = cx_id.as_deref().and_then(|id| {
                            gate.diagnose_counterexample(
                                id,
                                &cfg.store_dir,
                                cfg.shrink_budget,
                                true,
                            )
                            .ok()
                        });
                        let feedback = format_report_feedback(&report, diag.as_ref());
                        history.push(RewriteIterationRecord {
                            iteration: iter,
                            session_id: session_id.clone(),
                            artifact_path: Some(candidate_path),
                            artifact_bytes_len: Some(raw_bytes.len()),
                            artifact_sha256: Some(artifact_sha),
                            outcome: RewriteIterationOutcome::Rejected {
                                reasons: report.reasons.clone(),
                                counterexample_id: cx_id,
                            },
                            feedback_sent: Some(feedback.clone()),
                        });
                        prior_feedback = Some(feedback);
                        continue;
                    }
                    Admission::Hold => {
                        if is_non_recoverable_hold(&report) {
                            return Err(RewriteError::NonRecoverableHold {
                                reasons: report.reasons.clone(),
                                report: Box::new(report),
                                history,
                            });
                        }
                        let feedback = format_report_feedback(&report, None);
                        history.push(RewriteIterationRecord {
                            iteration: iter,
                            session_id: session_id.clone(),
                            artifact_path: Some(candidate_path),
                            artifact_bytes_len: Some(raw_bytes.len()),
                            artifact_sha256: Some(artifact_sha),
                            outcome: RewriteIterationOutcome::HoldRecoverable {
                                reasons: report.reasons.clone(),
                            },
                            feedback_sent: Some(feedback.clone()),
                        });
                        prior_feedback = Some(feedback);
                        continue;
                    }
                },
                Err(gate_err) => {
                    if let GateError::DriverError {
                        ref code,
                        ref message,
                        ..
                    } = gate_err
                    {
                        if is_recoverable_load_error(code) {
                            let feedback = format_counterexample_feedback(&gate_err, None);
                            history.push(RewriteIterationRecord {
                                iteration: iter,
                                session_id: session_id.clone(),
                                artifact_path: Some(candidate_path),
                                artifact_bytes_len: Some(raw_bytes.len()),
                                artifact_sha256: Some(artifact_sha),
                                outcome: RewriteIterationOutcome::LoadRejected {
                                    code: code.clone(),
                                    message: message.clone(),
                                },
                                feedback_sent: Some(feedback.clone()),
                            });
                            prior_feedback = Some(feedback);
                            continue;
                        }
                    }
                    return Err(RewriteError::Gate(gate_err));
                }
            }

            check_total_deadline(started, cfg.total_timeout_ms, &history)?;

            // Stage 3b: Optional `mukoz optimize` deletion search.
            let mut promote_path = candidate_path.clone();
            let mut promote_sha = artifact_sha;
            let mut promote_len = raw_bytes.len();
            let mut optimized_report: Option<OptimizeReport> = None;
            if cfg.enable_optimize {
                let opt_path = cfg.work_dir.join(format!("iter_{iter}_opt.bin"));
                // `mukoz optimize` writes `opt_path` as given: hand it a file Kervex made.
                write_candidate(&opt_path, &[])?;
                if let Ok(opt) = gate.optimize_candidate(
                    &cfg.suite_path,
                    &candidate_path,
                    &opt_path,
                    cfg.optimize_budget,
                    &cfg.store_dir,
                ) {
                    if opt.admission == Some(Admission::AcceptWithinScope)
                        && std::fs::metadata(&opt_path)
                            .map(|m| m.is_file() && m.len() > 0)
                            .unwrap_or(false)
                    {
                        promote_path = opt_path;
                        let bytes = read_regular_file(&promote_path)
                            .map_err(|e| RewriteError::Io(e.to_string()))?;
                        promote_len = bytes.len();
                        promote_sha = sha256_hex(&bytes);
                        optimized_report = Some(opt);
                    }
                }
            }

            check_total_deadline(started, cfg.total_timeout_ms, &history)?;

            // Stage 3c + 4: Full confirmation gate (NO `--fail-fast`) & atomic W^X promotion.
            let full_timeout = cfg
                .per_turn_timeout_ms
                .min(remaining_budget_ms(started, cfg.total_timeout_ms))
                .max(1);
            let full_req =
                build_gate_request(&cfg, &promote_path, &target_tuple, false, full_timeout);

            match core.verify_and_promote_slot(&cfg.slot_id, gate, &full_req) {
                Ok(promotion) => {
                    let final_sha = promotion.generation.sha256.clone();
                    history.push(RewriteIterationRecord {
                        iteration: iter,
                        session_id: session_id.clone(),
                        artifact_path: Some(promote_path.clone()),
                        artifact_bytes_len: Some(promotion.generation.size_bytes),
                        artifact_sha256: Some(final_sha.clone()),
                        outcome: RewriteIterationOutcome::Promoted {
                            generation_id: promotion.generation.id.as_u64(),
                            artifact_sha256: final_sha,
                            optimized: optimized_report.is_some(),
                        },
                        feedback_sent: None,
                    });
                    return Ok(RewriteOutcome::Promoted {
                        promotion,
                        iterations_used: iter,
                        session_id,
                        artifact_path: promote_path,
                        optimized: optimized_report,
                        history,
                    });
                }
                Err(CoreError::Gate(GateError::AdmissionDenied {
                    admission: Admission::Reject,
                    report,
                })) => {
                    let cx_id = first_counterexample_id(&report);
                    let diag = cx_id.as_deref().and_then(|id| {
                        gate.diagnose_counterexample(id, &cfg.store_dir, cfg.shrink_budget, true)
                            .ok()
                    });
                    let feedback = format_report_feedback(&report, diag.as_ref());
                    history.push(RewriteIterationRecord {
                        iteration: iter,
                        session_id: session_id.clone(),
                        artifact_path: Some(promote_path),
                        artifact_bytes_len: Some(promote_len),
                        artifact_sha256: Some(promote_sha),
                        outcome: RewriteIterationOutcome::Rejected {
                            reasons: report.reasons.clone(),
                            counterexample_id: cx_id,
                        },
                        feedback_sent: Some(feedback.clone()),
                    });
                    prior_feedback = Some(feedback);
                }
                Err(CoreError::Gate(GateError::AdmissionDenied {
                    admission: Admission::Hold,
                    report,
                })) => {
                    if is_non_recoverable_hold(&report) {
                        return Err(RewriteError::NonRecoverableHold {
                            reasons: report.reasons.clone(),
                            report,
                            history,
                        });
                    }
                    let feedback = format_report_feedback(&report, None);
                    history.push(RewriteIterationRecord {
                        iteration: iter,
                        session_id: session_id.clone(),
                        artifact_path: Some(promote_path),
                        artifact_bytes_len: Some(promote_len),
                        artifact_sha256: Some(promote_sha),
                        outcome: RewriteIterationOutcome::HoldRecoverable {
                            reasons: report.reasons.clone(),
                        },
                        feedback_sent: Some(feedback.clone()),
                    });
                    prior_feedback = Some(feedback);
                }
                Err(core_err) => {
                    return Err(RewriteError::Core(core_err));
                }
            }
        }

        Err(RewriteError::MaxIterationsExceeded {
            max_iterations: cfg.max_iterations,
            history,
        })
    }

    /// Runs the autonomous Option B raw-binary repair loop without promoting,
    /// returning the verified raw bytes and full [`GateReport`]. With
    /// `cfg.module_name = Some(m)` the candidate replaces `mukoz.link/1` module
    /// `m` (ready for [`crate::linked::LinkedAssembly::hot_swap_module`]); with
    /// `None` it replaces the suite's standalone artifact (any target ISA).
    ///
    /// Unlike [`SelfRewritingLoop::run`], this method does not promote into a
    /// single-binary [`TrustedCore`] slot; instead, it runs `--fail-fast`
    /// diagnosis (`show --disasm` + `shrink` + caller/callee boundary blame)
    /// followed by full [`VerificationGate::verify_candidate`] (NO `--fail-fast`),
    /// and verifies that the reported module (or artifact) digest matches the
    /// candidate's on-disk SHA-256 before returning.
    pub fn run_module(
        backend: &dyn AgentBackend,
        gate: &VerificationGate,
        cfg: &RewriteConfig,
    ) -> Result<ModuleRewriteOutcome, RewriteError> {
        if cfg.enable_optimize {
            return Err(RewriteError::InvalidConfig(
                "module rewrites do not support optimization".into(),
            ));
        }
        if cfg.slot_id.trim().is_empty() {
            return Err(RewriteError::InvalidConfig(
                "slot_id must not be empty".to_string(),
            ));
        }
        if cfg.max_iterations == 0 {
            return Err(RewriteError::InvalidConfig(
                "max_iterations must be >= 1".to_string(),
            ));
        }
        let module_name = cfg
            .module_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        std::fs::create_dir_all(&cfg.work_dir).map_err(|e| {
            RewriteError::Io(format!(
                "failed to create rewrite work_dir {}: {e}",
                cfg.work_dir.display()
            ))
        })?;

        let root = File::open(&cfg.work_dir).map_err(|e| RewriteError::Io(e.to_string()))?;
        let specs = RewriteSpecs::load(cfg)?;
        let mut cfg = cfg.clone();

        let target_tuple = cfg
            .expected_target
            .clone()
            .unwrap_or_else(|| pal::target_info().mukoz_routine_target.to_string());

        let mut base_prompt =
            build_option_b_prompt(&cfg.objective, &target_tuple, Some(&specs.metadata));
        if let Some(ref m) = module_name {
            append_module_target_section(
                &mut base_prompt,
                m,
                Some(&specs.metadata),
                specs.contract.as_deref(),
            );
        }

        let started = Instant::now();
        let mut session_id: Option<String> = None;
        let mut prior_feedback: Option<String> = None;
        let mut history: Vec<RewriteIterationRecord> = Vec::new();

        for iter in 1..=cfg.max_iterations {
            check_total_deadline(started, cfg.total_timeout_ms, &history)?;

            let remaining_ms = remaining_budget_ms(started, cfg.total_timeout_ms);
            let turn_timeout = cfg.per_turn_timeout_ms.min(remaining_ms).max(1);
            eprintln!(
                "[rewrite] {} ({}) iter {iter}/{}: invoking {} (timeout {}s)...",
                cfg.slot_id,
                target_tuple,
                cfg.max_iterations,
                backend.name(),
                turn_timeout / 1000
            );

            let mut synth_req = SynthesisRequest::new(&cfg.slot_id, &target_tuple, &base_prompt);
            synth_req.prior_feedback = prior_feedback.clone();
            synth_req.session_id = session_id.clone();
            synth_req.working_dir = Some(cfg.work_dir.clone());
            synth_req.timeout_ms = turn_timeout;

            let resp = specs.synthesize(backend, synth_req)?;
            if let Some(ref sid) = resp.session_id {
                if !sid.is_empty() {
                    session_id = Some(sid.clone());
                }
            }

            // Strict Option B: extract raw machine-code bytes only (zero assembler/compiler).
            let raw_bytes = match extract_raw_or_retry_feedback(
                &resp,
                &root,
                iter,
                &session_id,
                &mut history,
                &mut prior_feedback,
            )? {
                Some(b) => b,
                None => continue,
            };
            let artifact_sha = sha256_hex(&raw_bytes);
            let candidate_path = cfg.work_dir.join(format!("iter_{iter}.bin"));
            write_candidate(&candidate_path, &raw_bytes)?;

            check_total_deadline(started, cfg.total_timeout_ms, &history)?;

            // Stage 3a: Fast iterative check (`--fail-fast` + `--module <name>=<file>`).
            let fast_timeout = cfg
                .per_turn_timeout_ms
                .min(remaining_budget_ms(started, cfg.total_timeout_ms))
                .max(1);
            let fast_req =
                build_gate_request(&cfg, &candidate_path, &target_tuple, true, fast_timeout);

            if !handle_fast_gate_outcome(
                diagnose_with_pins(gate, &fast_req, &mut cfg),
                gate,
                &cfg,
                iter,
                &session_id,
                &candidate_path,
                raw_bytes.len(),
                &artifact_sha,
                &mut history,
                &mut prior_feedback,
            )? {
                continue;
            }

            if let Some(ref mon_suite) = cfg.monitor_suite_path {
                let mon_fast_timeout = cfg
                    .per_turn_timeout_ms
                    .min(remaining_budget_ms(started, cfg.total_timeout_ms))
                    .max(1);
                let mon_req = GateRequest::new(mon_suite, &cfg.store_dir)
                    .artifact(&candidate_path)
                    .fail_fast(true)
                    .timeout_ms(mon_fast_timeout)
                    .expected_target(&target_tuple);
                if !handle_fast_gate_outcome(
                    gate.diagnose_fast(&mon_req),
                    gate,
                    &cfg,
                    iter,
                    &session_id,
                    &candidate_path,
                    raw_bytes.len(),
                    &artifact_sha,
                    &mut history,
                    &mut prior_feedback,
                )? {
                    continue;
                }
            }

            check_total_deadline(started, cfg.total_timeout_ms, &history)?;

            // Stage 3c: Full confirmation gate WITHOUT `--fail-fast`.
            let full_timeout = cfg
                .per_turn_timeout_ms
                .min(remaining_budget_ms(started, cfg.total_timeout_ms))
                .max(1);
            let full_req =
                build_gate_request(&cfg, &candidate_path, &target_tuple, false, full_timeout);

            match gate.verify_candidate(&full_req) {
                Ok(report) => {
                    // Re-read candidate bytes from disk (TOCTOU guard) and confirm
                    // `report.scope.modules` reports the exact SHA-256 for `module_name`.
                    let disk_bytes = read_regular_file(&candidate_path).map_err(|e| {
                        RewriteError::Io(format!(
                            "failed to re-read verified module candidate {}: {e}",
                            candidate_path.display()
                        ))
                    })?;
                    let disk_sha = sha256_hex(&disk_bytes);
                    let (field, reported_mod_digest) = match module_name.as_deref() {
                        Some(m) => ("module", module_digest(&report.scope, m)?),
                        None => ("artifact", report.scope.artifact_digest.as_str()),
                    };
                    if !sha256_matches(reported_mod_digest, &disk_sha) {
                        return Err(RewriteError::Gate(GateError::DigestMismatch {
                            field,
                            expected: reported_mod_digest.to_string(),
                            actual: disk_sha,
                            report: Box::new(report),
                        }));
                    }

                    if let Some(ref mon_suite) = cfg.monitor_suite_path {
                        let mon_full_timeout = cfg
                            .per_turn_timeout_ms
                            .min(remaining_budget_ms(started, cfg.total_timeout_ms))
                            .max(1);
                        let mon_req = GateRequest::new(mon_suite, &cfg.store_dir)
                            .artifact(&candidate_path)
                            .timeout_ms(mon_full_timeout)
                            .expected_target(&target_tuple);
                        // The monitor verdict must cover the same bytes this call returns.
                        let mon_res = match gate.verify_candidate(&mon_req) {
                            Ok(mon) if !sha256_matches(&mon.scope.artifact_digest, &disk_sha) => {
                                return Err(RewriteError::Gate(GateError::DigestMismatch {
                                    field: "monitor artifact",
                                    expected: disk_sha,
                                    actual: mon.scope.artifact_digest.clone(),
                                    report: Box::new(mon),
                                }));
                            }
                            res => res,
                        };
                        if !handle_full_denial(
                            mon_res,
                            gate,
                            &cfg,
                            iter,
                            &session_id,
                            &candidate_path,
                            raw_bytes.len(),
                            &artifact_sha,
                            &mut history,
                            &mut prior_feedback,
                        )? {
                            continue;
                        }
                    }

                    history.push(RewriteIterationRecord {
                        iteration: iter,
                        session_id: session_id.clone(),
                        artifact_path: Some(candidate_path.clone()),
                        artifact_bytes_len: Some(disk_bytes.len()),
                        artifact_sha256: Some(disk_sha.clone()),
                        outcome: RewriteIterationOutcome::Promoted {
                            generation_id: 0,
                            artifact_sha256: disk_sha.clone(),
                            optimized: false,
                        },
                        feedback_sent: None,
                    });
                    return Ok(ModuleRewriteOutcome {
                        module_name,
                        artifact_path: candidate_path,
                        artifact_bytes: disk_bytes,
                        artifact_sha256: disk_sha,
                        gate_report: report,
                        iterations_used: iter,
                        session_id,
                        history,
                    });
                }
                err_res => {
                    let _ = handle_full_denial(
                        err_res,
                        gate,
                        &cfg,
                        iter,
                        &session_id,
                        &candidate_path,
                        raw_bytes.len(),
                        &artifact_sha,
                        &mut history,
                        &mut prior_feedback,
                    )?;
                }
            }
        }

        Err(RewriteError::MaxIterationsExceeded {
            max_iterations: cfg.max_iterations,
            history,
        })
    }
}

fn resolve_import_table_addr(suite_meta: Option<&SuiteMetadata>) -> u64 {
    if let Some(link_path) = suite_meta.and_then(|m| m.link_path.as_deref()) {
        if let Ok(manifest) = parse_link_manifest(link_path) {
            if let Some(addr) = manifest.import_table_addr {
                return addr;
            }
        }
    }
    DEFAULT_IMPORT_TABLE_ADDR as u64
}

fn read_prompt_snippet(path: &Path, max_bytes: usize) -> Option<String> {
    let bytes = read_regular_file(path).ok()?;
    let truncated = bytes.len() > max_bytes;
    let slice = if truncated { &bytes[..max_bytes] } else { &bytes };
    let text = String::from_utf8_lossy(slice).into_owned();
    if truncated {
        Some(format!("{text}\n...[truncated]"))
    } else {
        Some(text)
    }
}

fn append_spec_contexts(
    prompt: &mut String,
    contract: Option<&Path>,
    binding: Option<&Path>,
    contract_heading: &str,
    binding_heading: &str,
) {
    if let Some(cp) = contract {
        if let Some(text) = read_prompt_snippet(cp, 16_384) {
            prompt.push_str(&format!("\n\n[{contract_heading}]\n{}", text.trim_end()));
        }
    }
    if let Some(bp) = binding {
        if let Some(text) = read_prompt_snippet(bp, 8_192) {
            prompt.push_str(&format!("\n\n[{binding_heading}]\n{}", text.trim_end()));
        }
    }
}

/// Write a candidate into the work directory, which is the agent's working directory.
/// An entry there that cannot be replaced ends the rewrite (see [`write_new_file`]).
fn write_candidate(path: &Path, bytes: &[u8]) -> Result<(), RewriteError> {
    write_new_file(path, bytes).map_err(|e| {
        RewriteError::Io(format!("failed to write candidate {}: {e}", path.display()))
    })
}

fn extract_raw_or_retry_feedback(
    resp: &SynthesisResponse,
    working_root: &File,
    iter: usize,
    session_id: &Option<String>,
    history: &mut Vec<RewriteIterationRecord>,
    prior_feedback: &mut Option<String>,
) -> Result<Option<Vec<u8>>, RewriteError> {
    match extract_raw_artifact_bytes(resp, working_root) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(RewriteError::InvalidRawArtifact(reason))
            if resp.artifact_path.is_none() && resp.artifact_bytes.is_none() =>
        {
            let mut feedback = format!(
                "Previous response was rejected (Option B): {reason}\n\
                 Do NOT ask questions, do NOT emit assembly source or explanations without machine-code hex.\n\
                 Synthesize the complete raw machine-code bytes and output ONLY:\n\
                 KERVEX_ARTIFACT_HEX: <lowercase_hex_bytes>"
            );
            // The latest verdict's feedback stays in force until a new verdict replaces it.
            let latest_verdict = history
                .iter()
                .rev()
                .find(|r| !matches!(r.outcome, RewriteIterationOutcome::InvalidArtifact { .. }))
                .and_then(|r| r.feedback_sent.as_deref());
            if let Some(verdict) = latest_verdict {
                feedback.push_str("\n\nThe latest verification verdict still applies:\n");
                feedback.push_str(verdict);
            }
            history.push(RewriteIterationRecord {
                iteration: iter,
                session_id: session_id.clone(),
                artifact_path: None,
                artifact_bytes_len: None,
                artifact_sha256: None,
                outcome: RewriteIterationOutcome::InvalidArtifact {
                    reason: reason.clone(),
                    response_excerpt: sanitize_untrusted_text(
                        resp.proposed_summary.trim(),
                        MAX_FEEDBACK_SNIPPET_CHARS,
                    ),
                },
                feedback_sent: Some(feedback.clone()),
            });
            *prior_feedback = Some(feedback);
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_fast_gate_outcome(
    res: Result<GateReport, GateError>,
    gate: &VerificationGate,
    cfg: &RewriteConfig,
    iter: usize,
    session_id: &Option<String>,
    candidate_path: &Path,
    raw_len: usize,
    artifact_sha: &str,
    history: &mut Vec<RewriteIterationRecord>,
    prior_feedback: &mut Option<String>,
) -> Result<bool, RewriteError> {
    match res {
        Ok(report) => match report.admission {
            Admission::AcceptWithinScope => Ok(true),
            Admission::Reject => {
                let cx_id = first_counterexample_id(&report);
                let diag = cx_id.as_deref().and_then(|id| {
                    gate.diagnose_counterexample(id, &cfg.store_dir, cfg.shrink_budget, true)
                        .ok()
                });
                let feedback = format_report_feedback(&report, diag.as_ref());
                history.push(RewriteIterationRecord {
                    iteration: iter,
                    session_id: session_id.clone(),
                    artifact_path: Some(candidate_path.to_path_buf()),
                    artifact_bytes_len: Some(raw_len),
                    artifact_sha256: Some(artifact_sha.to_string()),
                    outcome: RewriteIterationOutcome::Rejected {
                        reasons: report.reasons.clone(),
                        counterexample_id: cx_id,
                    },
                    feedback_sent: Some(feedback.clone()),
                });
                *prior_feedback = Some(feedback);
                Ok(false)
            }
            Admission::Hold => {
                if is_non_recoverable_hold(&report) {
                    return Err(RewriteError::NonRecoverableHold {
                        reasons: report.reasons.clone(),
                        report: Box::new(report),
                        history: std::mem::take(history),
                    });
                }
                let feedback = format_report_feedback(&report, None);
                history.push(RewriteIterationRecord {
                    iteration: iter,
                    session_id: session_id.clone(),
                    artifact_path: Some(candidate_path.to_path_buf()),
                    artifact_bytes_len: Some(raw_len),
                    artifact_sha256: Some(artifact_sha.to_string()),
                    outcome: RewriteIterationOutcome::HoldRecoverable {
                        reasons: report.reasons.clone(),
                    },
                    feedback_sent: Some(feedback.clone()),
                });
                *prior_feedback = Some(feedback);
                Ok(false)
            }
        },
        Err(gate_err) => {
            if let GateError::DriverError {
                ref code,
                ref message,
                ..
            } = gate_err
            {
                if is_recoverable_load_error(code) {
                    let feedback = format_counterexample_feedback(&gate_err, None);
                    history.push(RewriteIterationRecord {
                        iteration: iter,
                        session_id: session_id.clone(),
                        artifact_path: Some(candidate_path.to_path_buf()),
                        artifact_bytes_len: Some(raw_len),
                        artifact_sha256: Some(artifact_sha.to_string()),
                        outcome: RewriteIterationOutcome::LoadRejected {
                            code: code.clone(),
                            message: message.clone(),
                        },
                        feedback_sent: Some(feedback.clone()),
                    });
                    *prior_feedback = Some(feedback);
                    return Ok(false);
                }
            }
            Err(RewriteError::Gate(gate_err))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_full_denial(
    res: Result<GateReport, GateError>,
    gate: &VerificationGate,
    cfg: &RewriteConfig,
    iter: usize,
    session_id: &Option<String>,
    candidate_path: &Path,
    raw_len: usize,
    artifact_sha: &str,
    history: &mut Vec<RewriteIterationRecord>,
    prior_feedback: &mut Option<String>,
) -> Result<bool, RewriteError> {
    match res {
        Ok(_) => Ok(true),
        Err(GateError::AdmissionDenied {
            admission: Admission::Reject,
            report,
        }) => {
            let cx_id = first_counterexample_id(&report);
            let diag = cx_id.as_deref().and_then(|id| {
                gate.diagnose_counterexample(id, &cfg.store_dir, cfg.shrink_budget, true)
                    .ok()
            });
            let feedback = format_report_feedback(&report, diag.as_ref());
            history.push(RewriteIterationRecord {
                iteration: iter,
                session_id: session_id.clone(),
                artifact_path: Some(candidate_path.to_path_buf()),
                artifact_bytes_len: Some(raw_len),
                artifact_sha256: Some(artifact_sha.to_string()),
                outcome: RewriteIterationOutcome::Rejected {
                    reasons: report.reasons.clone(),
                    counterexample_id: cx_id,
                },
                feedback_sent: Some(feedback.clone()),
            });
            *prior_feedback = Some(feedback);
            Ok(false)
        }
        Err(GateError::AdmissionDenied {
            admission: Admission::Hold,
            report,
        }) => {
            if is_non_recoverable_hold(&report) {
                return Err(RewriteError::NonRecoverableHold {
                    reasons: report.reasons.clone(),
                    report,
                    history: std::mem::take(history),
                });
            }
            let feedback = format_report_feedback(&report, None);
            history.push(RewriteIterationRecord {
                iteration: iter,
                session_id: session_id.clone(),
                artifact_path: Some(candidate_path.to_path_buf()),
                artifact_bytes_len: Some(raw_len),
                artifact_sha256: Some(artifact_sha.to_string()),
                outcome: RewriteIterationOutcome::HoldRecoverable {
                    reasons: report.reasons.clone(),
                },
                feedback_sent: Some(feedback.clone()),
            });
            *prior_feedback = Some(feedback);
            Ok(false)
        }
        Err(gate_err) => Err(RewriteError::Gate(gate_err)),
    }
}

fn append_module_target_section(
    prompt: &mut String,
    mod_name: &str,
    suite_meta: Option<&SuiteMetadata>,
    root_contract: Option<&Path>,
) {
    let import_addr = resolve_import_table_addr(suite_meta);
    prompt.push_str(&format!(
        "\n\n[Multi-Module Target (mukoz.link/1)]\n\
         - Target module to replace via `--module {mod_name}=<file>`: `{mod_name}`.\n\
         - Note: the outer `[Target & C-ABI Contract]` describes the root entry; `{mod_name}`'s own ABI registers, inputs, and results are defined by `[Target Module `{mod_name}` Binding]` below.\n\
         - Reuse existing verified sibling modules via `[imports]` at import table `0x{import_addr:x}`; synthesize ONLY `{mod_name}` in raw machine code (strict Option B, zero assembler/compiler).\n\
         - Satisfy all boundary `[monitors]` (`requires`, `ensures`, and callee-saved ABI) across `0x{import_addr:x}`."
    ));
    append_spec_contexts(prompt, root_contract, None, "Root Contract (contract.toml)", "");

    if let Some(link_path) = suite_meta.and_then(|m| m.link_path.as_deref()) {
        if let Ok(manifest) = parse_link_manifest(link_path) {
            if let Some(mod_spec) = manifest.modules.iter().find(|m| m.name == mod_name) {
                if let Ok(existing) = read_regular_file(&mod_spec.path) {
                    if !existing.is_empty() && existing.len() <= 4096 {
                        prompt.push_str(&format!(
                            "\n\n[Existing `{mod_name}` Binary Hex ({} bytes)]\n{}",
                            existing.len(),
                            encode_hex_lower(&existing)
                        ));
                    }
                }
            }
            let prefix = format!("{mod_name}.");
            if let Some((_, mon_suite)) = manifest
                .monitors
                .iter()
                .find(|(sym, _)| sym.starts_with(&prefix))
            {
                if let Ok(mon_meta) = parse_suite_metadata(mon_suite) {
                    if mon_meta.max_bytes.is_some() || mon_meta.sfi_profile.is_some() {
                        prompt.push_str(&format!("\n\n[Target Module `{mod_name}` Constraints]"));
                        if let Some(max_bytes) = mon_meta.max_bytes {
                            prompt.push_str(&format!("\n- Maximum artifact size: {max_bytes} bytes."));
                        }
                        if let Some(ref profile) = mon_meta.sfi_profile {
                            prompt.push_str(&format!("\n- SFI profile: {profile}"));
                            if profile.starts_with("aarch64-") {
                                prompt.push_str(
                                    "\n  * Leaf SFI rules: only leaf allowlisted instructions; NEVER write x18 or x30 (no BL/BLR); final word MUST be `B` or `RET` (c0035fd6).",
                                );
                            }
                        }
                    }
                    append_spec_contexts(
                        prompt,
                        mon_meta.contract.as_deref(),
                        mon_meta.binding.as_deref(),
                        &format!("Target Module `{mod_name}` Contract"),
                        &format!("Target Module `{mod_name}` Binding"),
                    );
                }
            }
        }
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Builds a calibrated Option B raw-machine-code synthesis prompt enriched with
/// target ABI register mapping, `max_bytes`, `sfi_profile` rules, and ADR-33
/// `base.bin` + `slot = { offset, len }` byte-window hex when configured.
pub fn build_option_b_prompt(
    objective: &str,
    target_tuple: &str,
    suite_meta: Option<&SuiteMetadata>,
) -> String {
    let mut out = String::new();
    out.push_str(objective.trim());
    out.push_str("\n\n[Target & C-ABI Contract]\n");
    out.push_str(&format!("- Target tuple: {target_tuple}\n"));
    if target_tuple.starts_with("aarch64/") {
        out.push_str(
            "- SlotEntryFn C-ABI (apple-arm64): x0=ctx, x1=in_ptr (src), x2=in_len, x3=out_ptr (dst), x4=out_cap -> return i64 in x0.\n",
        );
        out.push_str("- Little-endian 32-bit AArch64 instruction words.\n");
    } else if target_tuple.starts_with("x86_64/") {
        out.push_str(
            "- SlotEntryFn C-ABI (sysv-x86_64): rdi=ctx, rsi=in_ptr (src), rdx=in_len, rcx=out_ptr (dst), r8=out_cap -> return i64 in rax.\n",
        );
        out.push_str("- Preserve callee-saved registers (rbx, rbp, r12-r15) and keep DF=0.\n");
    }

    if let Some(meta) = suite_meta {
        if let Some(max_bytes) = meta.max_bytes {
            out.push_str(&format!("- Maximum artifact size: {max_bytes} bytes.\n"));
        }
        if let Some(ref profile) = meta.sfi_profile {
            out.push_str(&format!("- SFI profile: {profile}\n"));
            if profile.starts_with("aarch64-") {
                out.push_str(
                    "  * SFI rules: every 4-byte word must be in the allowlist; NEVER write x18 (Darwin reserved) or x30 (no BL/BLR); all direct branch targets must be 4-byte aligned within [0, len); the final 4-byte word MUST be `B` or `RET` (c0035fd6).\n",
                );
            }
        }
        if let (Some(ref base_path), Some((offset, len))) = (&meta.base, meta.slot) {
            let end = offset.saturating_add(len);
            out.push_str("\n[Static Slot Surgery Constraints (ADR-33)]\n");
            out.push_str(&format!(
                "- Editable byte window: offset={offset} (0x{offset:x}), len={len}, range=[{offset}, {end}) (0x{offset:x}..0x{end:x}).\n"
            ));
            if let Ok(base_bytes) = read_regular_file(base_path) {
                out.push_str(&format!(
                    "- Exact required binary length: {} bytes (MUST match base.bin byte-for-byte outside [{offset}, {end})).\n",
                    base_bytes.len()
                ));
                out.push_str(&format!(
                    "- Full base.bin hex ({} bytes): {}\n",
                    base_bytes.len(),
                    encode_hex_lower(&base_bytes)
                ));
                if end <= base_bytes.len() {
                    out.push_str(&format!(
                        "- Current placeholder bytes at [{offset}..{end}): {}\n",
                        encode_hex_lower(&base_bytes[offset..end])
                    ));
                }
            }
            out.push_str(
                "- Return the COMPLETE candidate binary hex with ONLY bytes in the slot window modified.\n",
            );
        }
        if let Some(ref link_path) = meta.link_path {
            if let Ok(manifest) = parse_link_manifest(link_path) {
                let import_addr = manifest.import_table_addr.unwrap_or(DEFAULT_IMPORT_TABLE_ADDR as u64);
                out.push_str("\n[Multi-Module Composition (mukoz.link/1)]\n");
                out.push_str(
                    "- Multi-Module-First Strategy: reuse existing verified modules via `[imports]` instead of emitting a monolithic binary; synthesize ONLY the targeted small module in raw machine code.\n",
                );
                out.push_str(&format!("- Import table address: 0x{import_addr:x}\n"));
                if target_tuple.starts_with("aarch64/") {
                    if import_addr == 0x80_000f_0000 {
                        out.push_str(
                            "- AArch64 import call sequence (slot k): `movz x16, #0x80, lsl #32; movk x16, #0xf, lsl #16; ldr x16, [x16, #8*k]; blr x16` (save/restore x30 around BLR).\n",
                        );
                    } else {
                        out.push_str(&format!(
                            "- AArch64 import call sequence (slot k): load 0x{import_addr:x} into x16 (e.g. `movz`/`movk`), then `ldr x16, [x16, #8*k]; blr x16` (save/restore x30 around BLR).\n"
                        ));
                    }
                } else if target_tuple.starts_with("x86_64/") {
                    out.push_str(&format!(
                        "- x86-64 import call sequence (slot k): `mov rax, 0x{import_addr:x}; call qword ptr [rax + 8*k]`.\n"
                    ));
                }
                if let Some(ref entry_sym) = meta.entry_symbol {
                    out.push_str(&format!("- Entry symbol: `{entry_sym}`\n"));
                }
                if !manifest.modules.is_empty() {
                    out.push_str("- Modules:\n");
                    for m in &manifest.modules {
                        let size_desc = std::fs::metadata(&m.path)
                            .map(|md| format!("{} bytes", md.len()))
                            .unwrap_or_else(|_| "size unknown".to_string());
                        let exports_desc = if m.exports.is_empty() {
                            "(none)".to_string()
                        } else {
                            m.exports
                                .iter()
                                .map(|(sym, off)| format!("{sym}@0x{off:x}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        out.push_str(&format!(
                            "  * `{}` ({size_desc}): exports=[{exports_desc}]\n",
                            m.name
                        ));
                    }
                }
                if !manifest.imports.is_empty() {
                    out.push_str("- Imports:\n");
                    for (slot, sym) in &manifest.imports {
                        out.push_str(&format!("  * slot {slot} -> `{sym}`\n"));
                    }
                }
                if !manifest.monitors.is_empty() {
                    out.push_str("- Boundary monitors:\n");
                    for sym in manifest.monitors.keys() {
                        out.push_str(&format!("  * `{sym}`\n"));
                    }
                }
            }
        }
    }

    out.push_str(
        "\n[Output Format — STRICT Option B (Raw Machine Code Only)]\n\
         - Emit ONLY raw executable machine-code bytes as a single line:\n\
           KERVEX_ARTIFACT_HEX: <lowercase_hex_bytes>\n\
           (or a ```hex ... ``` fenced block).\n\
         - Do NOT emit assembly or source code, and do NOT run shell/file tools; Kervex never invokes an assembler or compiler.\n\
         - Candidate must satisfy contract.toml, binding.toml, and suite.toml constraints.",
    );
    out
}

struct RewriteSpecs {
    metadata: SuiteMetadata,
    suite: PathBuf,
    module: Option<String>,
    policy: Option<PathBuf>,
    attestation: Option<AttestationRequirement>,
    contract: Option<PathBuf>,
    binding: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SpecKind {
    Suite,
    Contract,
    Binding,
    Link,
    Policy,
    Binary,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CandidateOverride<'a> {
    Artifact,
    Module(&'a str),
}

impl<'a> CandidateOverride<'a> {
    fn from_module_name(name: Option<&'a str>) -> Self {
        name.map_or(Self::Artifact, |name| Self::Module(name.trim()))
    }

    fn apply(self, req: GateRequest, path: &Path) -> GateRequest {
        match self {
            Self::Artifact => req.artifact(path),
            Self::Module(name) => req.module(name, path),
        }
    }
}

impl SpecKind {
    /// Only layouts with classifiable reference positions may cross the synthesis boundary.
    fn references(
        self,
        path: &Path,
        bytes: &[u8],
        candidate: Option<CandidateOverride<'_>>,
    ) -> Result<Vec<(SpecKind, PathBuf)>, RewriteError> {
        use SpecKind::*;
        if self == Binary {
            return Ok(Vec::new());
        }
        let invalid = |detail: &str| {
            RewriteError::InvalidConfig(format!(
                "unsupported verification layout in {}: {detail}",
                path.display()
            ))
        };
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("expected UTF-8 TOML"))?;
        let mut refs = Vec::new();
        let mut modules = BTreeMap::<usize, (Option<String>, Option<PathBuf>)>::new();
        let string = |value| crate::toml::decode_toml_string(value).map_err(invalid);
        let file_ref = |value| {
            let reference = string(value)?;
            if reference.is_empty() {
                return Err(invalid("empty file reference"));
            }
            Ok(path.parent().unwrap_or(Path::new("")).join(reference))
        };
        for entry in crate::toml::toml_assignments(text).map_err(invalid)? {
            let parts = entry.path.iter().map(String::as_str).collect::<Vec<_>>();
            if let (Link, ["modules", field @ ("name" | "path")], Some(element)) =
                (self, parts.as_slice(), entry.array_element)
            {
                let module = modules.entry(element).or_default();
                if *field == "name" {
                    module.0 = Some(string(entry.value)?);
                } else {
                    module.1 = Some(file_ref(entry.value)?);
                }
                continue;
            }
            let kind = match (self, parts.as_slice(), entry.array_element.is_some()) {
                (Suite, ["contract"], false) => Some(Contract),
                (Suite, ["binding"], false) => Some(Binding),
                (Suite, ["policy"], false) => Some(Policy),
                (Suite, ["artifact", "path" | "base"], false) => Some(Binary),
                (Binding, ["link"], false) => Some(Link),
                (Link, ["monitors", _], false) => Some(Suite),
                (Suite, ["id" | "executors"], false)
                | (Suite, ["artifact", "max_bytes" | "sfi_profile" | "slot"], false)
                | (Suite, ["artifact", "slot", "offset" | "len"], false)
                | (Suite, ["generate" | "limits" | "regressions" | "cases", ..], _)
                | (Binding, ["id" | "contract" | "target"], false)
                | (
                    Binding,
                    ["entry" | "arguments" | "results" | "regions" | "stack" | "completion"
                    | "patch", ..],
                    _,
                )
                | (Link, ["import_table_addr"], false)
                | (Link, ["imports", _], false)
                | (Link, ["modules", "base" | "exports"], true)
                | (Link, ["modules", "exports", _], true)
                | (
                    Contract,
                    ["id" | "boundary" | "modifies" | "inputs" | "state" | "results" | "requires"
                    | "ensures" | "effects" | "termination", ..],
                    _,
                )
                | (
                    Policy,
                    ["native_trial_zones", "id"
                    | "artifact_dir"
                    | "executors"
                    | "targets"
                    | "require_isolation"
                    | "max_wall_ms_per_case"],
                    true,
                ) => None,
                (_, ["schema"], false) => {
                    let expected = match self {
                        Suite => "mukoz.suite/1",
                        Contract => "mukoz.contract/1",
                        Binding => "mukoz.binding/1",
                        Link => "mukoz.link/1",
                        Policy => "mukoz.policy/1",
                        Binary => unreachable!(),
                    };
                    if crate::toml::decode_toml_string(entry.value).map_err(invalid)?
                        != expected
                    {
                        return Err(invalid("unrecognized schema"));
                    }
                    None
                }
                _ => return Err(invalid(&format!("unclassified key {}", parts.join(".")))),
            };
            if let Some(kind) = kind {
                let reference = file_ref(entry.value)?;
                if !(self == Suite
                    && parts == ["artifact", "path"]
                    && candidate == Some(CandidateOverride::Artifact))
                {
                    refs.push((kind, reference));
                }
            }
        }
        let mut names = BTreeSet::new();
        for (name, path) in modules.into_values() {
            let (Some(name), Some(path)) = (name, path) else {
                return Err(invalid("module is missing name or path"));
            };
            let overridden = candidate == Some(CandidateOverride::Module(&name));
            if name.is_empty() || !names.insert(name) {
                return Err(invalid("empty or duplicate module name"));
            }
            if !overridden {
                refs.push((Binary, path));
            }
        }
        Ok(refs)
    }
}

impl RewriteSpecs {
    fn load(cfg: &RewriteConfig) -> Result<Self, RewriteError> {
        let metadata = parse_suite_metadata(&cfg.suite_path)?;
        Ok(Self {
            contract: cfg
                .contract_path
                .clone()
                .or_else(|| metadata.contract.clone()),
            binding: cfg
                .binding_path
                .clone()
                .or_else(|| metadata.binding.clone()),
            suite: cfg.suite_path.clone(),
            module: cfg.module_name.clone(),
            policy: cfg.policy_path.clone(),
            attestation: cfg.attestation.clone(),
            metadata,
        })
    }

    fn synthesize(
        &self,
        backend: &dyn AgentBackend,
        mut request: SynthesisRequest,
    ) -> Result<SynthesisResponse, RewriteError> {
        let candidate = CandidateOverride::from_module_name(self.module.as_deref());
        let mut pending = vec![(SpecKind::Suite, self.suite.clone(), Some(candidate))];
        // Context hints alone do not add verifier dependencies. The actual
        // suite traversal below classifies those files when they are used.
        pending.extend(
            [
                (SpecKind::Binary, &self.contract),
                (SpecKind::Binary, &self.binding),
                (SpecKind::Policy, &self.policy),
            ]
            .into_iter()
            .filter_map(|(kind, path)| path.clone().map(|path| (kind, path, None))),
        );
        if let Some(attestation) = &self.attestation {
            pending.extend(
                [
                    &attestation.allowed_signers_path,
                    &attestation.signature_path,
                    &attestation.signed_check_json_path,
                ]
                .into_iter()
                .cloned()
                .map(|path| (SpecKind::Binary, path, None)),
            );
        }
        let mut snapshot = BTreeMap::new();
        let mut seen = BTreeSet::new();
        while let Some((kind, path, candidate)) = pending.pop() {
            let io_err =
                |e| RewriteError::Io(format!("failed to read spec {}: {e}", path.display()));
            let resolved = std::fs::canonicalize(&path).map_err(io_err)?;
            if let std::collections::btree_map::Entry::Vacant(entry) = snapshot.entry(path.clone())
            {
                entry.insert((
                    resolved.clone(),
                    read_regular_file(&resolved).map_err(io_err)?,
                ));
            }
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let parent = std::fs::canonicalize(parent).map_err(io_err)?;
            if matches!(kind, SpecKind::Suite | SpecKind::Binding | SpecKind::Link)
                && resolved.parent() != Some(parent.as_path())
            {
                return Err(RewriteError::InvalidConfig(format!(
                    "ambiguous base directory for specification {}",
                    path.display()
                )));
            }
            if seen.insert((kind, resolved, parent, candidate)) {
                pending.extend(
                    kind.references(&path, &snapshot[&path].1, candidate)?
                        .into_iter()
                        .map(|(child, path)| {
                            // Monitor suites are loaded from their own specifications,
                            // not from the top-level CLI candidate override.
                            let candidate = candidate
                                .filter(|_| matches!(child, SpecKind::Binding | SpecKind::Link));
                            (child, path, candidate)
                        }),
                );
            }
        }
        let context = |path: &Path| {
            std::str::from_utf8(&snapshot[path].1)
                .map(str::to_owned)
                .map_err(|e| {
                    RewriteError::Io(format!(
                        "verification context {} is not UTF-8: {e}",
                        path.display()
                    ))
                })
        };
        request.contract_context = self.contract.as_deref().map(context).transpose()?;
        request.binding_context = self.binding.as_deref().map(context).transpose()?;
        request.suite_context = Some(context(&self.suite)?);
        let response = backend.synthesize(&request);
        for (path, (resolved, bytes)) in snapshot {
            if !std::fs::canonicalize(&path).is_ok_and(|current| current == resolved)
                || !read_regular_file(&resolved).is_ok_and(|actual| actual == bytes)
            {
                return Err(RewriteError::Io(format!(
                    "verification input {} changed during synthesis",
                    path.display()
                )));
            }
        }
        Ok(response?)
    }
}

fn diagnose_with_pins(
    gate: &VerificationGate,
    req: &GateRequest,
    cfg: &mut RewriteConfig,
) -> Result<GateReport, GateError> {
    let report = gate.diagnose_fast(req)?;
    for (field, pin, actual) in [
        (
            "contract",
            &mut cfg.expected_contract_digest,
            &report.scope.contract_digest,
        ),
        (
            "binding",
            &mut cfg.expected_binding_digest,
            &report.scope.binding_digest,
        ),
    ] {
        let expected = pin.as_deref().unwrap_or(actual);
        if !sha256_matches(expected, actual) {
            return Err(GateError::DigestMismatch {
                field,
                expected: expected.to_owned(),
                actual: actual.clone(),
                report: Box::new(report.clone()),
            });
        }
        pin.get_or_insert_with(|| actual.clone());
    }
    Ok(report)
}

fn build_gate_request(
    cfg: &RewriteConfig,
    artifact_path: &Path,
    target_tuple: &str,
    fail_fast: bool,
    timeout_ms: u64,
) -> GateRequest {
    let mut req = GateRequest::new(&cfg.suite_path, &cfg.store_dir)
        .fail_fast(fail_fast)
        .timeout_ms(timeout_ms)
        .expected_target(target_tuple);

    req = CandidateOverride::from_module_name(cfg.module_name.as_deref()).apply(req, artifact_path);
    for (name, path) in &cfg.sibling_modules {
        req = req.module(name, path);
    }
    if let Some(ref policy_path) = cfg.policy_path {
        req = req.policy(policy_path.clone());
    }
    if let Some(ref d) = cfg.expected_contract_digest {
        req = req.expected_contract_digest(d.clone());
    }
    if let Some(ref d) = cfg.expected_binding_digest {
        req = req.expected_binding_digest(d.clone());
    }
    if let Some(ref d) = cfg.expected_suite_digest {
        req = req.expected_suite_digest(d.clone());
    }
    if !fail_fast {
        if let Some(ref att) = cfg.attestation {
            req = req.attestation(att.clone());
        }
    }
    req
}

fn first_counterexample_id(report: &GateReport) -> Option<String> {
    report
        .counterexample_ids
        .first()
        .cloned()
        .or_else(|| report.findings.first().map(|f| f.counterexample_id.clone()))
        .filter(|s| !s.is_empty())
}

fn is_recoverable_load_error(code: &str) -> bool {
    RECOVERABLE_LOAD_ERROR_CODES
        .iter()
        .any(|c| code.eq_ignore_ascii_case(c))
}

fn remaining_budget_ms(started: Instant, total_timeout_ms: u64) -> u64 {
    if total_timeout_ms == 0 {
        return DEFAULT_TOTAL_TIMEOUT_MS;
    }
    let elapsed = started.elapsed().as_millis() as u64;
    total_timeout_ms.saturating_sub(elapsed)
}

fn check_total_deadline(
    started: Instant,
    total_timeout_ms: u64,
    history: &[RewriteIterationRecord],
) -> Result<(), RewriteError> {
    if total_timeout_ms == 0 {
        return Ok(());
    }
    let elapsed = started.elapsed().as_millis() as u64;
    if elapsed >= total_timeout_ms {
        return Err(RewriteError::Timeout {
            elapsed_ms: elapsed,
            budget_ms: total_timeout_ms,
            history: history.to_vec(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::BackendKind;
    use crate::gate::{FindingSummary, ScopeInfo};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_response(
        summary: &str,
        raw_output: &str,
        artifact_bytes: Option<Vec<u8>>,
        artifact_path: Option<PathBuf>,
    ) -> SynthesisResponse {
        SynthesisResponse {
            backend_kind: BackendKind::CodexAppServer,
            session_id: Some("thr_test".to_string()),
            proposed_summary: summary.to_string(),
            raw_output: raw_output.to_string(),
            artifact_bytes,
            artifact_path,
            metadata: BTreeMap::new(),
        }
    }

    fn temp_file(ext: &str, contents: &[u8]) -> PathBuf {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "kervex-rewrite-unit-{}-{id}.{ext}",
            std::process::id()
        ));
        std::fs::write(&p, contents).expect("write temp file");
        p
    }

    #[test]
    fn artifact_path_rejects_outside_absolute_bin() {
        let outside = temp_file("bin", &[1, 2, 3]);
        let response = make_response("ok", "", None, Some(outside.clone()));
        let result = extract_raw_artifact_bytes(&response, &File::open(".").unwrap());
        std::fs::remove_file(outside).unwrap();
        assert!(matches!(result, Err(RewriteError::InvalidRawArtifact(_))));
    }

    #[test]
    fn artifact_read_is_bounded_when_file_grows_after_metadata() {
        use std::io::Seek;
        let path = temp_file("bin", b"fixture");
        let mut reader = File::open(&path).unwrap();
        assert_eq!(reader.metadata().unwrap().len(), 7);
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(MAX_RAW_ARTIFACT_BYTES as u64 + 17)
            .unwrap();
        assert_eq!(
            read_limited_artifact(&mut reader).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            reader.stream_position().unwrap(),
            MAX_RAW_ARTIFACT_BYTES as u64 + 1
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn artifact_path_confines_relative_paths_and_rejects_symlinks() {
        use std::os::unix::fs::symlink;
        let outside = temp_file("bin", &[1, 2, 3]);
        let root_path = outside.with_extension("dir");
        std::fs::create_dir(&root_path).unwrap();
        std::fs::create_dir(root_path.join("nested")).unwrap();
        std::fs::write(root_path.join("nested/candidate.bin"), [4, 5, 6]).unwrap();
        symlink(&outside, root_path.join("linked.bin")).unwrap();
        symlink(outside.parent().unwrap(), root_path.join("linked-dir")).unwrap();
        let root = File::open(&root_path).unwrap();
        let read_path = |path: PathBuf| {
            extract_raw_artifact_bytes(&make_response("fixture", "", None, Some(path)), &root)
        };
        for rejected in [
            Path::new("..").join(outside.file_name().unwrap()),
            PathBuf::from("linked.bin"),
            Path::new("linked-dir").join(outside.file_name().unwrap()),
            PathBuf::from("nested"),
        ] {
            assert!(matches!(
                read_path(rejected),
                Err(RewriteError::InvalidRawArtifact(_))
            ));
        }
        assert_eq!(read_path("nested/candidate.bin".into()).unwrap(), [4, 5, 6]);
        std::fs::remove_dir_all(root_path).unwrap();
        std::fs::remove_file(outside).unwrap();
    }

    fn extract(response: &SynthesisResponse) -> Result<Vec<u8>, RewriteError> {
        extract_raw_artifact_bytes(response, &File::open(".").unwrap())
    }

    #[test]
    fn extract_accepts_inline_artifact_bytes_and_rejects_empty() {
        let resp = make_response("ok", "", Some(vec![0xc0, 0x03, 0x5f, 0xd6]), None);
        let bytes = extract(&resp).expect("inline bytes");
        assert_eq!(bytes, vec![0xc0, 0x03, 0x5f, 0xd6]);

        let empty = make_response("ok", "", Some(Vec::new()), None);
        assert!(matches!(
            extract(&empty),
            Err(RewriteError::InvalidRawArtifact(_))
        ));
    }

    #[test]
    fn extract_accepts_bin_path_and_rejects_assembly_source_paths() {
        let bin_path = temp_file("bin", &[0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6]);
        let resp = make_response("ok", "", None, Some(bin_path.file_name().unwrap().into()));
        let root = File::open(bin_path.parent().unwrap()).unwrap();
        let bytes = extract_raw_artifact_bytes(&resp, &root).expect("bin file");
        assert_eq!(bytes.len(), 8);
        let _ = std::fs::remove_file(&bin_path);

        let asm_path = temp_file("s", b".text\nmov x0, #0\nret\n");
        let resp_asm = make_response("ok", "", None, Some(asm_path.file_name().unwrap().into()));
        assert!(matches!(
            extract_raw_artifact_bytes(&resp_asm, &root),
            Err(RewriteError::InvalidRawArtifact(_))
        ));
        let _ = std::fs::remove_file(&asm_path);
    }

    #[test]
    fn extract_accepts_marker_and_hex_fences_and_rejects_assembly_or_odd_hex() {
        let resp_marker = make_response(
            "Candidate ready.\nKERVEX_ARTIFACT_HEX: 0x000080d2 c0035fd6\n",
            "",
            None,
            None,
        );
        assert_eq!(
            extract(&resp_marker).unwrap(),
            vec![0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6]
        );

        let resp_fence = make_response(
            "Here is the machine code:\n```binhex\n48 c7 c0 00 00 00 00\nc3\n```\n",
            "",
            None,
            None,
        );
        assert_eq!(
            extract(&resp_fence).unwrap(),
            vec![0x48, 0xc7, 0xc0, 0x00, 0x00, 0x00, 0x00, 0xc3]
        );

        // Reject assembly text
        let resp_asm = make_response("```asm\nmov x0, #0\nret\n```", "", None, None);
        assert!(matches!(
            extract(&resp_asm),
            Err(RewriteError::InvalidRawArtifact(_))
        ));

        // Reject odd-length hex
        let resp_odd = make_response("KERVEX_ARTIFACT_HEX: abc", "", None, None);
        assert!(matches!(
            extract(&resp_odd),
            Err(RewriteError::InvalidRawArtifact(_))
        ));

        // Reject non-hex inside ```hex fence
        let resp_bad_fence = make_response("```hex\nmov x0, #0\n```", "", None, None);
        assert!(matches!(
            extract(&resp_bad_fence),
            Err(RewriteError::InvalidRawArtifact(_))
        ));
    }

    #[test]
    fn sanitize_strips_ansi_escapes_controls_and_truncates() {
        let dirty = "\x1b[31mINJECT\x1b[0m\x00\x07hello\nworld";
        let clean = sanitize_untrusted_text(dirty, 100);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x00'));
        assert!(clean.contains("INJECT\\u{0000}\\u{0007}hello\nworld"));

        let short = sanitize_untrusted_text("abcdefghij", 4);
        assert_eq!(short, "abcd...[truncated]");
    }

    #[test]
    fn feedback_and_hold_classification_work() {
        let report = GateReport {
            run_id: "run_42".to_string(),
            admission: Admission::Reject,
            release_authorized: false,
            scope: ScopeInfo {
                contract_id: "slot.copy_bounded".to_string(),
                binding_id: "slot.copy_bounded@macos-aarch64".to_string(),
                contract_digest: "aa".repeat(32),
                binding_digest: "bb".repeat(32),
                suite_digest: "cc".repeat(32),
                evaluator: "mukoz".to_string(),
                target: "aarch64/raw/apple-arm64/none".to_string(),
                artifact_path: "iter_1.bin".to_string(),
                artifact_digest: "dd".repeat(32),
                artifact_bytes: 52,
                modules: Vec::new(),
                io_bound: 64,
                scalar_range: None,
                entry_symbol: None,
                cases_planned: 272,
                cases_completed: 1,
                cases_failed: 1,
                cases_skipped: 271,
            },
            limitations: vec!["fail_fast_skipped_271".to_string()],
            reasons: vec!["VIOLATED: slot.copy_bounded/written_or_error".to_string()],
            counterexample_ids: vec!["cx_1".to_string()],
            findings: vec![FindingSummary {
                counterexample_id: "cx_1".to_string(),
                property: "slot.copy_bounded/written_or_error".to_string(),
                case_id: "case_0".to_string(),
                reason: Some("expected 0, got 1".to_string()),
                blame: Some("callee".to_string()),
                return_to: Some("main+0x18".to_string()),
            }],
            disk_artifact_sha256: None,
            attestation: None,
            raw_data_json: "{}".to_string(),
            raw_output: "{}".to_string(),
        };

        let diag = CounterexampleDiagnostic {
            counterexample_id: "cx_1".to_string(),
            show_json: "{\"disasm\":\"add x0, x2, #1\"}".to_string(),
            shrink_json: Some("{\"src\":\"\"}".to_string()),
        };

        let fb = format_report_feedback(&report, Some(&diag));
        assert!(fb.contains("admission=REJECT"));
        assert!(fb.contains("cx_1"));
        assert!(fb.contains("blame=callee"));
        assert!(fb.contains("return_to=main+0x18"));
        assert!(fb.contains("Boundary Blame Hint (callee)"));
        assert!(fb.contains("add x0, x2, #1"));
        assert!(fb.contains("Option B"));

        // Verify caller blame hint & module/policy GateRequest forwarding
        let mut caller_report = report.clone();
        caller_report.findings[0].blame = Some("caller".to_string());
        let caller_fb = format_report_feedback(&caller_report, None);
        assert!(caller_fb.contains("blame=caller"));
        assert!(caller_fb.contains("Boundary Blame Hint (caller)"));

        let mod_cfg =
            RewriteConfig::new("pipeline.double_inc", "suite.toml", "store", "work", "fix")
                .module_name("transform")
                .policy_path("policy.toml");
        let greq = build_gate_request(
            &mod_cfg,
            Path::new("iter_1.bin"),
            "aarch64/raw/apple-arm64/none",
            true,
            5_000,
        );
        assert!(greq.artifact.is_none());
        assert_eq!(
            greq.modules,
            vec![("transform".to_string(), PathBuf::from("iter_1.bin"))]
        );
        assert_eq!(greq.policy.as_deref(), Some(Path::new("policy.toml")));

        let mut non_rec = report.clone();
        non_rec.admission = Admission::Hold;
        non_rec.reasons = vec!["ENGINE_NOT_QUALIFIED".to_string()];
        assert!(is_non_recoverable_hold(&non_rec));

        let mut rec = report;
        rec.admission = Admission::Hold;
        rec.reasons = vec!["INCONCLUSIVE: machine.returned (BUDGET_EXHAUSTED)".to_string()];
        assert!(!is_non_recoverable_hold(&rec));
    }

    #[test]
    fn build_option_b_prompt_includes_abi_sfi_and_slot_surgery_hex() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

        let cb_meta =
            parse_suite_metadata(&root.join("slots/copy_bounded/suite.aarch64.toml")).unwrap();
        let cb_prompt = build_option_b_prompt(
            "Synthesize copy_bounded",
            "aarch64/raw/apple-arm64/none",
            Some(&cb_meta),
        );
        assert!(cb_prompt.contains("x0=ctx, x1=in_ptr"));
        assert!(cb_prompt.contains("Maximum artifact size: 256 bytes"));
        assert!(cb_prompt.contains("SFI profile: aarch64-leaf-v1"));
        assert!(cb_prompt.contains("NEVER write x18"));
        assert!(cb_prompt.contains("KERVEX_ARTIFACT_HEX:"));

        let ss_meta =
            parse_suite_metadata(&root.join("slots/slot_surgery/suite.aarch64.toml")).unwrap();
        let ss_prompt = build_option_b_prompt(
            "Patch XOR 0x0f into slot",
            "aarch64/raw/apple-arm64/none",
            Some(&ss_meta),
        );
        assert!(ss_prompt.contains("Static Slot Surgery Constraints (ADR-33)"));
        assert!(ss_prompt.contains("offset=24 (0x18), len=4, range=[24, 28)"));
        assert!(ss_prompt.contains("Exact required binary length: 56 bytes"));
        assert!(ss_prompt.contains("1f2003d5"));
        assert!(ss_prompt.contains("5f0004eb"));
    }

    #[test]
    fn build_option_b_prompt_includes_multimodule_composition_from_link_manifest() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let linked_meta =
            parse_suite_metadata(&root.join("slots/linked_pipeline/suite.aarch64.toml")).unwrap();
        let prompt = build_option_b_prompt(
            "Optimize transform module",
            "aarch64/raw/apple-arm64/none",
            Some(&linked_meta),
        );
        assert!(prompt.contains("[Multi-Module Composition (mukoz.link/1)]"));
        assert!(prompt.contains("Multi-Module-First Strategy"));
        assert!(prompt.contains("0x80000f0000"));
        assert!(prompt.contains("movz x16, #0x80, lsl #32; movk x16, #0xf, lsl #16"));
        assert!(prompt.contains("Entry symbol: `main.run`"));
        assert!(prompt.contains("`main` (32 bytes): exports=[run@0x0]"));
        assert!(prompt.contains("`transform` (8 bytes): exports=[apply@0x0]"));
        assert!(prompt.contains("slot 0 -> `transform.apply`"));
        assert!(prompt.contains("Boundary monitors:"));
    }

    #[test]
    fn run_module_repairs_until_verified() {
        use crate::agent::{BackendCapabilities, BackendHealth};
        use crate::gate::{DriverCheckOutput, DriverCheckRequest, MukozDriver};
        use std::sync::Mutex;

        struct MockModuleAgent {
            captured_prompts: Mutex<Vec<String>>,
            captured_feedback: Mutex<Vec<Option<String>>>,
        }

        impl AgentBackend for MockModuleAgent {
            fn kind(&self) -> BackendKind {
                BackendKind::Custom("mock-module".to_string())
            }
            fn name(&self) -> &str {
                "mock-module"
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
                let mut prompts = self.captured_prompts.lock().unwrap();
                prompts.push(req.prompt.clone());
                let turn = prompts.len();
                self.captured_feedback
                    .lock()
                    .unwrap()
                    .push(req.prior_feedback.clone());

                let bytes = if turn == 1 {
                    // Turn 1: buggy transform (`add x0, x0, #0; ret`)
                    vec![0x00, 0x00, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6]
                } else {
                    // Turn 2: fixed transform (`add x0, x0, x0; ret`)
                    vec![0x00, 0x00, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6]
                };
                Ok(SynthesisResponse {
                    backend_kind: self.kind(),
                    session_id: Some("sess_mod_1".to_string()),
                    proposed_summary: format!("turn {turn}"),
                    raw_output: String::new(),
                    artifact_bytes: Some(bytes),
                    artifact_path: None,
                    metadata: BTreeMap::new(),
                })
            }
        }

        struct MockLinkedDriver {
            seen_fail_fast: Mutex<Vec<bool>>,
            seen_modules: Mutex<Vec<Vec<(String, PathBuf)>>>,
        }

        impl MukozDriver for MockLinkedDriver {
            fn name(&self) -> &str {
                "mock-linked"
            }
            fn platform_probe(&self, _store: &Path) -> Result<String, GateError> {
                Ok("{}".to_string())
            }
            fn platform_qualify(&self, _isa: &str, _store: &Path) -> Result<String, GateError> {
                Ok("{\"passed\":true}".to_string())
            }
            fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
                self.seen_fail_fast.lock().unwrap().push(req.fail_fast);
                self.seen_modules.lock().unwrap().push(req.modules.clone());
                assert!(req.artifact.is_none());
                assert_eq!(req.modules.len(), 1);
                let (mod_name, mod_path) = &req.modules[0];
                assert_eq!(mod_name, "transform");
                let bytes = std::fs::read(mod_path).unwrap();
                let mod_sha = sha256_hex(&bytes);
                let is_good = bytes == vec![0x00, 0x00, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6];
                let (admission, exit_code, cases_failed, reasons, findings) = if is_good {
                    ("ACCEPT_WITHIN_SCOPE", 0, 0, "[]", "[]")
                } else {
                    (
                        "REJECT",
                        11,
                        1,
                        r#"["VIOLATED: monitor/transform.apply/doubles"]"#,
                        r#"[{"counterexample_id":"cx_mod_1","property":"monitor/transform.apply/doubles","case_id":"case_0","detail":{"blame":"callee","violations":[{"return_to":"main+0x18"}]}}]"#,
                    )
                };
                let composite_sha = sha256_hex(format!("composite:{mod_sha}").as_bytes());
                let data_json = format!(
                    r#"{{
                      "run_id": "run_mod",
                      "assessment": {{
                        "admission": "{admission}",
                        "release_authorized": {auth},
                        "scope": {{
                          "contract": "pipeline.double_inc",
                          "binding": "pipeline.double_inc@macos-aarch64",
                          "contract_digest": "{cd}",
                          "binding_digest": "{bd}",
                          "suite_digest": "{sd}",
                          "evaluator": "mukoz",
                          "target": "aarch64/raw/apple-arm64/none",
                          "artifact": {{
                            "path": "",
                            "digest": "{composite_sha}",
                            "bytes": {len}
                          }},
                          "modules": [
                            {{"name": "main", "base": "0x8000100000", "bytes": 32, "digest": "{main_sha}"}},
                            {{"name": "transform", "base": "0x8000200000", "bytes": {len}, "digest": "{mod_sha}"}}
                          ],
                          "input_summary": {{ "input.n": {{ "type": "bv64", "min": "0x0", "max": "0xffff" }} }},
                          "cases_planned": 8,
                          "cases_completed": 8,
                          "cases_failed": {cases_failed},
                          "cases_skipped": 0
                        }},
                        "limitations": [],
                        "reasons": {reasons}
                      }},
                      "claims": [],
                      "findings": {findings}
                    }}"#,
                    auth = is_good,
                    cd = "11".repeat(32),
                    bd = "22".repeat(32),
                    sd = "33".repeat(32),
                    main_sha = "44".repeat(32),
                    len = bytes.len(),
                );
                Ok(DriverCheckOutput {
                    exit_code: Some(exit_code),
                    raw_stdout: data_json.clone(),
                    data_json,
                })
            }
            fn show(&self, id: &str, _disasm: bool, _store: &Path) -> Result<String, GateError> {
                Ok(format!(r#"{{"id":"{id}","disasm":"add x0, x0, #0; ret"}}"#))
            }
            fn shrink(
                &self,
                id: &str,
                _budget: Option<usize>,
                _store: &Path,
            ) -> Result<String, GateError> {
                Ok(format!(r#"{{"id":"{id}","input":1}}"#))
            }
            fn replay(
                &self,
                _id: &str,
                _artifact: Option<&Path>,
                _store: &Path,
            ) -> Result<String, GateError> {
                Ok("{}".to_string())
            }
            fn sfi_check(
                &self,
                _artifact: &Path,
                _profile: Option<&str>,
            ) -> Result<String, GateError> {
                Ok(r#"{"allowed":true,"profile":"aarch64-leaf-v1","sha256":"00"}"#.to_string())
            }
        }

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let suite = root.join("slots/linked_pipeline/suite.aarch64.toml");
        let work_dir = std::env::temp_dir().join(format!(
            "kervex-run-module-unit-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let store_dir = work_dir.join("store");

        let agent = MockModuleAgent {
            captured_prompts: Mutex::new(Vec::new()),
            captured_feedback: Mutex::new(Vec::new()),
        };
        let gate = VerificationGate::from_driver(MockLinkedDriver {
            seen_fail_fast: Mutex::new(Vec::new()),
            seen_modules: Mutex::new(Vec::new()),
        });

        // Scoped module rewrite repairs on turn 2 and verifies module digest.
        let cfg = RewriteConfig::new(
            "pipeline.double_inc",
            &suite,
            &store_dir,
            &work_dir,
            "Implement transform.apply = x * 2",
        )
        .expected_target("aarch64/raw/apple-arm64/none")
        .module_name("transform")
        .max_iterations(3);
        let outcome = SelfRewritingLoop::run_module(&agent, &gate, &cfg).expect("run_module ok");
        assert_eq!(outcome.module_name.as_deref(), Some("transform"));
        assert_eq!(outcome.iterations_used, 2);
        assert_eq!(outcome.session_id.as_deref(), Some("sess_mod_1"));
        assert_eq!(
            outcome.artifact_bytes,
            vec![0x00, 0x00, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6]
        );
        assert_eq!(outcome.artifact_sha256, sha256_hex(&outcome.artifact_bytes));
        assert_eq!(outcome.gate_report.admission, Admission::AcceptWithinScope);
        assert_eq!(outcome.history.len(), 2);

        let prompts = agent.captured_prompts.lock().unwrap();
        assert_eq!(prompts.len(), 2);
        assert!(prompts[0].contains("0x80000f0000"));
        assert!(prompts[0].contains("transform.apply"));
        assert!(prompts[0].contains("--module transform=<file>"));

        let feedback = agent.captured_feedback.lock().unwrap();
        assert!(feedback[0].is_none());
        let fb1 = feedback[1].as_deref().expect("turn 2 feedback");
        assert!(fb1.contains("blame=callee"));
        assert!(fb1.contains("Boundary Blame Hint (callee)"));
        assert!(fb1.contains("return_to=main+0x18"));

        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[test]
    fn extract_handles_markdown_bullet_and_backtick_artifact_hex() {
        for raw in [
            "- KERVEX_ARTIFACT_HEX: `000080d2 c0035fd6`",
            "* `KERVEX_ARTIFACT_HEX: 000080d2c0035fd6`",
            "  KERVEX_ARTIFACT_HEX: `00 00 80 d2 c0 03 5f d6`",
        ] {
            let resp = make_response(raw, "", None, None);
            assert_eq!(
                extract(&resp).unwrap(),
                vec![0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6],
                "failed on {raw}"
            );
        }
        let asm = make_response("- KERVEX_ARTIFACT_HEX: `mov x0, #0`", "", None, None);
        assert!(matches!(extract(&asm), Err(RewriteError::InvalidRawArtifact(_))));
    }

    #[test]
    fn run_module_prompt_enriches_specs_and_retries_text_only_response() {
        use crate::agent::{BackendCapabilities, BackendHealth};
        use crate::gate::{DriverCheckOutput, DriverCheckRequest, MukozDriver};
        use std::sync::Mutex;

        struct TextThenHexAgent {
            prompts: Mutex<Vec<String>>,
            feedbacks: Mutex<Vec<Option<String>>>,
        }

        impl AgentBackend for TextThenHexAgent {
            fn kind(&self) -> BackendKind {
                BackendKind::Custom("retry-mock".to_string())
            }
            fn name(&self) -> &str {
                "retry-mock"
            }
            fn capabilities(&self) -> BackendCapabilities {
                BackendCapabilities {
                    supports_streaming: false,
                    supports_sessions: false,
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
                let mut prompts = self.prompts.lock().unwrap();
                prompts.push(req.prompt.clone());
                let turn = prompts.len();
                self.feedbacks.lock().unwrap().push(req.prior_feedback.clone());
                if turn == 1 {
                    Ok(make_response("Should I edit slots/tty_line_editor directly?", "", None, None))
                } else {
                    Ok(make_response(
                        "KERVEX_ARTIFACT_HEX: c0035fd6",
                        "",
                        None,
                        None,
                    ))
                }
            }
        }

        struct AcceptModuleDriver;
        impl MukozDriver for AcceptModuleDriver {
            fn name(&self) -> &str { "accept-mod" }
            fn platform_probe(&self, _store: &Path) -> Result<String, GateError> { Ok("{}".into()) }
            fn platform_qualify(&self, _isa: &str, _store: &Path) -> Result<String, GateError> { Ok("{}".into()) }
            fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
                let path = req
                    .modules
                    .first()
                    .map(|(_, p)| p.clone())
                    .or_else(|| req.artifact.clone())
                    .unwrap();
                let sha = sha256_hex(&std::fs::read(&path).unwrap());
                let cd = sha256_hex(b"contract");
                let bd = sha256_hex(b"binding");
                let sd = sha256_hex(b"suite");
                let mods_json = if req.modules.is_empty() {
                    "[]".to_string()
                } else {
                    format!(r#"[{{"name":"cursor","base":"0x8000200000","bytes":4,"digest":"{sha}"}}]"#)
                };
                let data_json = format!(
                    r#"{{"run_id":"r-ok","assessment":{{"admission":"ACCEPT_WITHIN_SCOPE","release_authorized":false,"reasons":[],"limitations":[],"scope":{{"contract":"c","binding":"b","contract_digest":"{cd}","binding_digest":"{bd}","suite_digest":"{sd}","evaluator":"emulated","target":"aarch64/raw/apple-arm64/none","artifact":{{"path":"{}","digest":"{sha}","bytes":4}},"modules":{mods_json},"input_summary":{{}},"cases_planned":1,"cases_completed":1,"cases_failed":0,"cases_skipped":0}}}},"claims":[],"findings":[]}}"#,
                    path.display()
                );
                Ok(DriverCheckOutput {
                    exit_code: Some(0),
                    raw_stdout: data_json.clone(),
                    data_json,
                })
            }
            fn show(&self, _id: &str, _disasm: bool, _store: &Path) -> Result<String, GateError> { Ok("{}".into()) }
            fn shrink(&self, _id: &str, _b: Option<usize>, _s: &Path) -> Result<String, GateError> { Ok("{}".into()) }
            fn replay(&self, _id: &str, _a: Option<&Path>, _s: &Path) -> Result<String, GateError> { Ok("{}".into()) }
            fn sfi_check(&self, _a: &Path, _p: Option<&str>) -> Result<String, GateError> { Ok("{}".into()) }
        }

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let suite = root.join("slots/tty_line_editor/suite.aarch64.toml");
        let mon_suite = root.join("slots/tty_line_editor/cursor/suite.aarch64.toml");
        let work_dir = std::env::temp_dir().join(format!(
            "kervex-run-module-retry-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let store_dir = work_dir.join("store");

        let agent = TextThenHexAgent {
            prompts: Mutex::new(Vec::new()),
            feedbacks: Mutex::new(Vec::new()),
        };
        let gate = VerificationGate::from_driver(AcceptModuleDriver);
        let cfg = RewriteConfig::new("tty.line_editor", &suite, &store_dir, &work_dir, "Extend cursor")
            .module_name("cursor")
            .monitor_suite_path(&mon_suite)
            .expected_target("aarch64/raw/apple-arm64/none")
            .max_iterations(2);

        let outcome = SelfRewritingLoop::run_module(&agent, &gate, &cfg).expect("retries and succeeds");
        assert_eq!(outcome.iterations_used, 2);
        assert_eq!(outcome.artifact_bytes, vec![0xc0, 0x03, 0x5f, 0xd6]);
        assert!(matches!(
            outcome.history[0].outcome,
            RewriteIterationOutcome::InvalidArtifact { .. }
        ));
        let prompts = agent.prompts.lock().unwrap();
        assert!(prompts[0].contains("[Root Contract (contract.toml)]"));
        assert!(prompts[0].contains("[Existing `cursor` Binary Hex (212 bytes)]"));
        assert!(prompts[0].contains("[Target Module `cursor` Contract]"));
        assert!(prompts[0].contains("[Target Module `cursor` Binding]"));
        assert!(prompts[0].contains("SFI profile: aarch64-leaf-v1"));
        let feedbacks = agent.feedbacks.lock().unwrap();
        assert!(feedbacks[0].is_none());
        assert!(feedbacks[1]
            .as_deref()
            .unwrap()
            .contains("KERVEX_ARTIFACT_HEX:"));

        let _ = std::fs::remove_dir_all(&work_dir);
    }
}
