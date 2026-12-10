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

pub use agy::{AgyBackend, AgyConfig};
pub use claude::{ClaudeCodeBackend, ClaudeConfig};
pub use codex::{ApprovalPolicy, CodexAppServerBackend, CodexConfig};

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

/// Default synthesis timeout (60 seconds) used when a request leaves
/// `timeout_ms` unset (`0`).
pub const DEFAULT_TIMEOUT_MS: u64 = 60_000;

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

/// Shared zero-dependency process helpers for agent backends.
pub(crate) mod proc_util {
    use super::{AgentError, BackendHealth};
    use std::env;
    use std::io::{self, Read, Write};
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
    use std::sync::mpsc::{self, SyncSender};
    use std::sync::OnceLock;
    use std::thread;
    use std::time::{Duration, Instant};

    /// Maximum bytes captured from stdout or stderr per CLI invocation (8 MiB).
    pub(crate) const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;

    const TERMINATION_SIGNALS: [i32; 3] = [2, 15, 1]; // SIGINT, SIGTERM, SIGHUP
    const SIGKILL: i32 = 9;
    static REGISTRY: GroupRegistry = GroupRegistry::new();
    static OWNER_PID: AtomicI32 = AtomicI32::new(0);
    static SIGNAL_HANDLERS: OnceLock<Result<SignalSet, String>> = OnceLock::new();

    #[cfg(target_os = "macos")]
    type SignalSet = u32;
    #[cfg(target_os = "linux")]
    type SignalSet = [u64; 16];

    // Native libc ABI on macOS arm64 and Linux x86_64, matching the PAL.
    #[derive(Clone, Copy)]
    #[repr(C)]
    struct SignalAction {
        handler: usize,
        mask: SignalSet,
        flags: i32,
        #[cfg(target_os = "linux")]
        _pad: i32,
        #[cfg(target_os = "linux")]
        restorer: usize,
    }

    impl SignalAction {
        const DEFAULT: Self = Self {
            handler: 0,
            #[cfg(target_os = "macos")]
            mask: 0,
            #[cfg(target_os = "linux")]
            mask: [0; 16],
            flags: 0,
            #[cfg(target_os = "linux")]
            _pad: 0,
            #[cfg(target_os = "linux")]
            restorer: 0,
        };
    }

    // SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV, SIGALRM, SIGUSR2.
    #[cfg(target_os = "macos")]
    const PAL_SIGNALS: [i32; 7] = [4, 5, 10, 8, 11, 14, 31];
    #[cfg(target_os = "linux")]
    const PAL_SIGNALS: [i32; 7] = [4, 5, 7, 8, 11, 14, 12];

    #[cfg(target_os = "macos")]
    const SIG_BLOCK: i32 = 1;
    #[cfg(target_os = "linux")]
    const SIG_BLOCK: i32 = 0;
    #[cfg(target_os = "macos")]
    const SIG_SETMASK: i32 = 3;
    #[cfg(target_os = "linux")]
    const SIG_SETMASK: i32 = 2;

    const P_PID: i32 = 1;
    const ECHILD: i32 = 10;
    const WNOHANG: i32 = 1;
    const WEXITED: i32 = 4;
    #[cfg(target_os = "macos")]
    const WNOWAIT: i32 = 0x20;
    #[cfg(target_os = "linux")]
    const WNOWAIT: i32 = 0x0100_0000;

    // siginfo_t starts with si_signo on both libc ABIs. The rest is opaque.
    // Zero initialization also covers platforms that leave it untouched when
    // WNOHANG succeeds with no waitable child.
    #[repr(C, align(8))]
    struct WaitInfo {
        signo: i32,
        rest: [u8; 124],
    }

    unsafe extern "C" {
        fn sigaction(signum: i32, act: *const SignalAction, old: *mut SignalAction) -> i32;
        fn kill(pid: i32, signal: i32) -> i32;
        fn getpid() -> i32;
        fn waitid(id_type: i32, id: u32, info: *mut WaitInfo, options: i32) -> i32;
        fn sigemptyset(set: *mut SignalSet) -> i32;
        fn sigaddset(set: *mut SignalSet, signal: i32) -> i32;
        fn pthread_sigmask(how: i32, set: *const SignalSet, old: *mut SignalSet) -> i32;
        fn sigprocmask(how: i32, set: *const SignalSet, old: *mut SignalSet) -> i32;
    }

    struct GroupRegistry {
        groups: [AtomicI32; 64],
        publishers: AtomicUsize,
        // 0: running; positive: requested; negative: scanning; MIN: scanned.
        termination: AtomicI32,
    }

    impl GroupRegistry {
        const SCANNED: i32 = i32::MIN;

        const fn new() -> Self {
            Self {
                groups: [const { AtomicI32::new(0) }; 64],
                publishers: AtomicUsize::new(0),
                termination: AtomicI32::new(0),
            }
        }

        fn finish_if_ready(&self, mut signal_group: impl FnMut(i32), reraise: impl FnOnce(i32)) {
            // Read the request BEFORE the count: after the request, no new
            // publisher can pass admission. Scan AFTER observing zero, even
            // when the last publisher hasn't resumed to finish termination.
            let signum = self.termination.load(Ordering::SeqCst);
            if signum <= 0
                || self.publishers.load(Ordering::SeqCst) != 0
                || self
                    .termination
                    .compare_exchange(signum, -signum, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
            {
                return;
            }
            for group in &self.groups {
                let pgid = group.load(Ordering::SeqCst);
                if pgid > 0 {
                    signal_group(pgid);
                }
            }
            self.termination.store(Self::SCANNED, Ordering::SeqCst);
            reraise(signum);
        }

        fn retire(&self, slot: usize, mut yield_to_scanner: impl FnMut()) {
            self.groups[slot].store(0, Ordering::SeqCst);
            // A scanner that could have read the old pgid must finish using
            // it before wait() can release the kernel's pin on that identity.
            // A new scan after retirement cannot read the old entry.
            loop {
                let phase = self.termination.load(Ordering::SeqCst);
                if phase >= 0 || phase == Self::SCANNED {
                    break;
                }
                yield_to_scanner();
            }
        }
    }

    fn kill_group(pgid: i32) {
        unsafe {
            kill(-pgid, SIGKILL);
        }
    }

    fn reraise_host_signal(signum: i32) {
        unsafe {
            sigaction(signum, &SignalAction::DEFAULT, std::ptr::null_mut());
            kill(getpid(), signum);
        }
    }

    extern "C" fn terminate_backend_groups(signum: i32) {
        // Raw PAL fork children cannot signal the parent's groups or wait on
        // publishers that only exist in the parent. Check before any registry use.
        if unsafe { getpid() } != OWNER_PID.load(Ordering::SeqCst) {
            reraise_host_signal(signum);
            return;
        }
        if REGISTRY
            .termination
            .compare_exchange(0, signum, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            // Native atomics and async-signal-safe calls only. If a spawn is
            // in flight, its last publisher runs the same final scan instead.
            REGISTRY.finish_if_ready(kill_group, reraise_host_signal);
        }
    }

    struct SpawnSignals {
        original: SignalSet,
    }

    impl SpawnSignals {
        fn enter(backend: &str) -> Result<Self, AgentError> {
            let io_error = |detail| AgentError::Io {
                backend: backend.into(),
                detail,
            };
            let mask = SIGNAL_HANDLERS
                .get_or_init(|| install_handlers().map_err(|err| err.to_string()))
                .as_ref()
                .map_err(|err| io_error(err.clone()))?;
            if unsafe { getpid() } != OWNER_PID.load(Ordering::SeqCst) {
                return Err(io_error(
                    "backend ownership belongs to the parent process".into(),
                ));
            }
            let mut original = SignalAction::DEFAULT.mask;
            unsafe {
                // The last publisher can run the final scan outside the signal
                // handler. Protect that path from PAL nonlocal transfer too.
                let error = pthread_sigmask(SIG_BLOCK, mask, &mut original);
                if error != 0 {
                    return Err(io_error(io::Error::from_raw_os_error(error).to_string()));
                }
            }
            REGISTRY.publishers.fetch_add(1, Ordering::SeqCst);
            let guard = Self { original };
            if REGISTRY.termination.load(Ordering::SeqCst) != 0 {
                return Err(io_error("host is terminating".into()));
            }
            Ok(guard)
        }
    }

    impl Drop for SpawnSignals {
        fn drop(&mut self) {
            if REGISTRY.publishers.fetch_sub(1, Ordering::SeqCst) == 1 {
                REGISTRY.finish_if_ready(kill_group, reraise_host_signal);
            }
            unsafe {
                pthread_sigmask(SIG_SETMASK, &self.original, std::ptr::null_mut());
            }
        }
    }

    fn install_handlers() -> io::Result<SignalSet> {
        let mut action = SignalAction {
            handler: terminate_backend_groups as *const () as usize,
            ..SignalAction::DEFAULT
        };
        unsafe {
            if sigemptyset(&mut action.mask) != 0 {
                return Err(io::Error::last_os_error());
            }
            for signum in TERMINATION_SIGNALS.into_iter().chain(PAL_SIGNALS) {
                if sigaddset(&mut action.mask, signum) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            OWNER_PID.store(getpid(), Ordering::SeqCst);
            for signum in TERMINATION_SIGNALS {
                if sigaction(signum, &action, std::ptr::null_mut()) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok(action.mask)
    }

    /// Owns the entire backend process group, even if its leader exits first.
    pub(crate) struct ProcessGroup {
        child: Child,
        registry_slot: Option<usize>,
    }

    impl ProcessGroup {
        pub(crate) fn spawn(cmd: &mut Command, backend: &str) -> Result<Self, AgentError> {
            let signals = SpawnSignals::enter(backend)?;
            let slot = REGISTRY
                .groups
                .iter()
                .position(|entry| {
                    entry
                        .compare_exchange(0, -1, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                })
                .ok_or_else(|| AgentError::SpawnFailed {
                    backend: backend.into(),
                    detail: "live backend group registry is full".into(),
                })?;
            cmd.process_group(0);
            let original = signals.original;
            unsafe {
                cmd.pre_exec(move || {
                    // Do not run the parent's registry handler in the forked
                    // child, or retain the publisher's temporary signal mask.
                    for signum in TERMINATION_SIGNALS {
                        if sigaction(signum, &SignalAction::DEFAULT, std::ptr::null_mut()) != 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    if sigprocmask(SIG_SETMASK, &original, std::ptr::null_mut()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let child = cmd.spawn().map_err(|err| {
                REGISTRY.groups[slot].store(0, Ordering::SeqCst);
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
            })?;
            REGISTRY.groups[slot].store(child.id() as i32, Ordering::SeqCst);
            drop(signals);
            Ok(Self {
                child,
                registry_slot: Some(slot),
            })
        }

        pub(crate) fn take_pipes(&mut self) -> (Option<ChildStdin>, ChildStdout, ChildStderr) {
            (
                self.child.stdin.take(),
                self.child.stdout.take().expect("piped stdout"),
                self.child.stderr.take().expect("piped stderr"),
            )
        }

        fn try_finish(&mut self) -> io::Result<Option<ExitStatus>> {
            let mut info = WaitInfo {
                signo: 0,
                rest: [0; 124],
            };
            // Child::try_wait would reap here and unpin the registry's pgid.
            let rc = unsafe {
                waitid(
                    P_PID,
                    self.child.id(),
                    &mut info,
                    WEXITED | WNOHANG | WNOWAIT,
                )
            };
            if rc != 0 {
                let error = io::Error::last_os_error();
                // ECHILD means the leader was reaped outside this owner (or
                // auto-reaped by a foreign SIGCHLD policy). Do not send another
                // group signal to an identity we can no longer pin.
                if error.raw_os_error() == Some(ECHILD) {
                    if let Some(slot) = self.registry_slot.take() {
                        REGISTRY.retire(slot, thread::yield_now);
                    }
                }
                return Err(error);
            }
            if info.signo == 0 {
                return Ok(None);
            }
            self.reap().map(Some)
        }

        fn reap(&mut self) -> io::Result<ExitStatus> {
            if let Some(slot) = self.registry_slot.take() {
                // Signal descendants while the leader is still unreaped.
                kill_group(self.child.id() as i32);
                REGISTRY.retire(slot, thread::yield_now);
            }
            self.child.wait()
        }

        pub(crate) fn stop(&mut self) {
            if self.registry_slot.is_some() {
                let _ = self.reap();
            }
        }
    }

    impl Drop for ProcessGroup {
        fn drop(&mut self) {
            self.stop();
        }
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

    /// Checks whether `path` points to an existing executable file.
    pub(crate) fn is_executable_file(path: &Path) -> bool {
        let Ok(meta) = std::fs::metadata(path) else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            (meta.permissions().mode() & 0o111) != 0
        }
        #[cfg(not(unix))]
        {
            true
        }
    }

    /// Resolves `binary` either directly (if it contains a path separator) or across `PATH`.
    pub(crate) fn find_in_path(binary: &Path) -> Option<PathBuf> {
        if binary.components().count() > 1 || binary.is_absolute() {
            return is_executable_file(binary).then(|| binary.to_path_buf());
        }

        let path_var = env::var_os("PATH")?;
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(binary);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    /// Builds a [`BackendHealth`] report by probing `binary`.
    pub(crate) fn probe_binary(binary: &Path, protocol_hint: &str) -> BackendHealth {
        match find_in_path(binary) {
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
                    binary.display()
                ),
            },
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

        let mut process = ProcessGroup::spawn(&mut cmd, backend)?;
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

    pub(crate) fn decode_artifact_hex(input: &str) -> Option<Vec<u8>> {
        decode_hex(input).filter(|bytes| !bytes.is_empty())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::os::unix::process::ExitStatusExt;
        use std::sync::atomic::AtomicBool;

        const TEST_TIMEOUT: Duration = Duration::from_secs(5);

        #[test]
        fn last_publication_precedes_final_scan_even_if_publisher_pauses() {
            let registry = GroupRegistry::new();
            registry.publishers.store(1, Ordering::SeqCst);
            registry.groups[0].store(-1, Ordering::SeqCst);
            registry.groups[1].store(43, Ordering::SeqCst);
            registry.termination.store(15, Ordering::SeqCst);
            registry.finish_if_ready(|_| panic!("early scan"), |_| panic!("early re-raise"));
            registry.groups[0].store(42, Ordering::SeqCst);
            assert_eq!(registry.publishers.fetch_sub(1, Ordering::SeqCst), 1);
            // The handler can now observe zero before the publisher resumes.
            // A snapshot from the prior phase would miss 42.
            let events = std::cell::RefCell::new(Vec::new());
            registry.finish_if_ready(
                |pgid| events.borrow_mut().push(pgid),
                |sig| events.borrow_mut().push(-sig),
            );
            registry.finish_if_ready(|_| panic!("second scan"), |_| panic!("second re-raise"));
            assert_eq!(events.into_inner(), [42, 43, -15]);
        }

        #[test]
        fn retired_group_cannot_be_recycled_while_a_scan_holds_its_identity() {
            let registry = GroupRegistry::new();
            registry.groups[0].store(42, Ordering::SeqCst);
            registry.termination.store(15, Ordering::SeqCst);
            let recycled = AtomicBool::new(false);
            let (loaded, saw_load) = mpsc::channel();
            let (waiting, saw_wait) = mpsc::channel();
            let (release, resume) = mpsc::channel();
            thread::scope(|scope| {
                let (scan_registry, recycled) = (&registry, &recycled);
                scope.spawn(move || {
                    scan_registry.finish_if_ready(
                        |pgid| {
                            assert_eq!(pgid, 42);
                            loaded.send(()).unwrap();
                            resume.recv_timeout(TEST_TIMEOUT).unwrap();
                            assert!(
                                !recycled.load(Ordering::SeqCst),
                                "stale signal would hit recycled identity"
                            );
                        },
                        |_| {},
                    )
                });
                saw_load.recv_timeout(TEST_TIMEOUT).unwrap();
                let retire_registry = &registry;
                scope.spawn(move || {
                    let mut waiting = Some(waiting);
                    retire_registry.retire(0, || {
                        if let Some(tx) = waiting.take() {
                            tx.send(true).unwrap();
                        }
                        thread::yield_now();
                    });
                    // Simulate immediate kernel reuse after wait() reaps us.
                    recycled.store(true, Ordering::SeqCst);
                    if let Some(tx) = waiting.take() {
                        tx.send(false).unwrap();
                    }
                });
                let waited = saw_wait.recv_timeout(TEST_TIMEOUT).unwrap();
                assert_eq!(registry.groups[0].load(Ordering::SeqCst), 0);
                release.send(()).unwrap();
                assert!(waited, "reap must wait for the in-flight signal to finish");
            });
            assert!(recycled.load(Ordering::SeqCst));
        }

        fn wait_for(mut condition: impl FnMut() -> bool) -> bool {
            let deadline = Instant::now() + TEST_TIMEOUT;
            while !condition() {
                if Instant::now() >= deadline {
                    return false;
                }
                thread::sleep(Duration::from_millis(5));
            }
            true
        }

        fn wait_for_host(host: &mut Child) -> ExitStatus {
            let mut status = None;
            if !wait_for(|| {
                status = host.try_wait().unwrap();
                status.is_some()
            }) {
                let _ = host.kill();
                let _ = host.wait();
                panic!("host termination watchdog");
            }
            status.unwrap()
        }

        fn spawn_fixture(test: &str, name: &str, value: impl AsRef<std::ffi::OsStr>) -> Child {
            Command::new(env::current_exe().unwrap())
                .args(["--exact", test, "--nocapture"])
                .env(name, value)
                .stdin(Stdio::null())
                .spawn()
                .unwrap()
        }

        #[test]
        fn signal_abi_fixture() {
            let Ok(mode) = env::var("KERVEX_TEST_SIGNAL_ABI_MODE") else {
                return;
            };
            drop(SpawnSignals::enter("signal-abi-fixture").unwrap());
            unsafe extern "C" {
                fn sigismember(mask: *const SignalSet, sig: i32) -> i32;
                fn raise(sig: i32) -> i32;
                fn fork() -> i32;
                fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
                fn _exit(status: i32) -> !;
            }
            if mode == "trap" {
                for signum in TERMINATION_SIGNALS {
                    let mut action = SignalAction::DEFAULT;
                    assert_eq!(
                        unsafe { sigaction(signum, std::ptr::null(), &mut action) },
                        0
                    );
                    for masked in TERMINATION_SIGNALS.into_iter().chain(PAL_SIGNALS) {
                        assert_eq!(
                            unsafe { sigismember(&action.mask, masked) },
                            1,
                            "signal {masked} can interrupt termination handler {signum}"
                        );
                    }
                }
                // Thread-directed signal guarantees the termination handler
                // runs on the same thread as the armed PAL trap frame.
                // SAFETY: The closure owns no resources, cannot unwind, and only
                // raises SIGTERM; it does not modify signal masks or handlers.
                let _ = unsafe { crate::pal::trap::trap_run(2_000, || raise(15)) };
                panic!("SIGTERM must terminate inside a PAL trap frame");
            }

            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", "IFS= read -r message; printf '%s' \"$message\""])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut process = ProcessGroup::spawn(&mut cmd, "fork-owner-fixture").unwrap();
            let (stdin, mut stdout, _) = process.take_pipes();
            for outstanding in [0, 1] {
                // Model the count the PAL child could inherit from a different
                // spawning host thread. The live group itself is real.
                REGISTRY.publishers.store(outstanding, Ordering::SeqCst);
                let pid = unsafe { fork() };
                if pid == 0 {
                    unsafe {
                        raise(15);
                        _exit(90);
                    }
                }
                assert!(pid > 0);
                let mut status = 0;
                assert_eq!(unsafe { waitpid(pid, &mut status, 0) }, pid);
                assert_eq!(
                    ExitStatus::from_raw(status).signal(),
                    Some(15),
                    "non-exec child must not defer to a copied publisher"
                );
            }
            REGISTRY.publishers.store(0, Ordering::SeqCst);
            stdin
                .unwrap()
                .write_all(b"still owned\n")
                .expect("fork child must not kill parent's live backend");
            let mut message = String::new();
            stdout.read_to_string(&mut message).unwrap();
            assert_eq!(message, "still owned");
        }

        #[test]
        fn termination_mask_protects_an_active_pal_trap_frame() {
            let mut host = spawn_fixture(
                "agent::proc_util::tests::signal_abi_fixture",
                "KERVEX_TEST_SIGNAL_ABI_MODE",
                "trap",
            );
            assert_eq!(wait_for_host(&mut host).signal(), Some(15));
        }

        #[test]
        fn forked_non_owner_terminates_without_signalling_parent_backend() {
            let mut host = spawn_fixture(
                "agent::proc_util::tests::signal_abi_fixture",
                "KERVEX_TEST_SIGNAL_ABI_MODE",
                "fork",
            );
            assert!(wait_for_host(&mut host).success());
        }

        #[test]
        fn spawn_signal_fixture() {
            let Some(root) = env::var_os("KERVEX_TEST_SPAWN_SIGNAL_ROOT") else {
                return;
            };
            let root = PathBuf::from(root);
            let listener = UnixListener::bind(root.join("socket")).unwrap();
            // The filesystem socket can appear during bind, before listen completes.
            std::fs::File::create(root.join("listening")).unwrap();
            let (mut release, _) = listener.accept().unwrap();
            let mut ready = std::fs::File::create(root.join("child-pid")).unwrap();
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", "sleep 0.2; printf mutation > sentinel"])
                .current_dir(&root)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            unsafe {
                cmd.pre_exec(move || {
                    ready.write_all(&getpid().to_ne_bytes())?;
                    let mut byte = [0];
                    // EOF also releases the child, so killing the host before
                    // publication cannot falsely pass by cancelling this read.
                    let _ = release.read(&mut byte)?;
                    Ok(())
                });
            }
            let _process = ProcessGroup::spawn(&mut cmd, "spawn-signal-fixture").unwrap();
            panic!("host must terminate after publishing the in-flight group");
        }

        #[test]
        fn termination_during_spawn_waits_for_published_group_cleanup() {
            struct Fixture {
                host: Child,
                root: PathBuf,
            }
            impl Drop for Fixture {
                fn drop(&mut self) {
                    let _ = self.host.kill();
                    let _ = self.host.wait();
                    if std::thread::panicking() {
                        if let Ok(bytes) = std::fs::read(self.root.join("child-pid")) {
                            if let Ok(bytes) = <[u8; 4]>::try_from(bytes.as_slice()) {
                                let pid = i32::from_ne_bytes(bytes);
                                if pid > 0 {
                                    unsafe {
                                        kill(-pid, SIGKILL);
                                    }
                                }
                            }
                        }
                    }
                    let _ = std::fs::remove_dir_all(&self.root);
                }
            }
            let root = env::temp_dir().join(format!("kervex-spawn-signal-{}", std::process::id()));
            std::fs::create_dir(&root).unwrap();
            let host = spawn_fixture(
                "agent::proc_util::tests::spawn_signal_fixture",
                "KERVEX_TEST_SPAWN_SIGNAL_ROOT",
                &root,
            );
            let mut fixture = Fixture { host, root };
            assert!(wait_for(|| fixture.root.join("listening").exists()));
            let mut release = UnixStream::connect(fixture.root.join("socket")).unwrap();
            assert!(wait_for(|| std::fs::metadata(
                fixture.root.join("child-pid")
            )
            .is_ok_and(|meta| meta.len() == 4)));
            unsafe {
                kill(fixture.host.id() as i32, 15);
            }
            thread::sleep(Duration::from_millis(100));
            assert!(
                fixture.host.try_wait().unwrap().is_none(),
                "must not die before in-flight group publication"
            );
            release.write_all(&[1]).unwrap();
            assert_eq!(wait_for_host(&mut fixture.host).signal(), Some(15));
            thread::sleep(Duration::from_millis(500));
            assert!(
                !fixture.root.join("sentinel").exists(),
                "in-flight backend escaped termination cleanup"
            );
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
    let value = match json::parse(trimmed) {
        Ok(value) => value,
        Err(_) => json::parse(
            trimmed
                .lines()
                .rev()
                .find(|line| !line.trim().is_empty())
                .ok_or("no JSON object found in stdout")?
                .trim(),
        )?,
    };
    if value.as_object().is_some() {
        Ok(value)
    } else {
        Err("expected top-level JSON object".into())
    }
}

/// Minimal, strict, zero-dependency RFC 8259 JSON parser and single-line serializer.
pub(crate) mod json {
    use std::collections::BTreeMap;

    const MAX_DEPTH: usize = 128;

    #[derive(Debug, Clone, PartialEq)]
    pub(crate) enum JsonValue {
        Null,
        Bool(bool),
        Int(i64),
        Float(f64),
        String(String),
        Array(Vec<JsonValue>),
        Object(BTreeMap<String, JsonValue>),
    }

    impl JsonValue {
        pub(crate) fn as_str(&self) -> Option<&str> {
            match self {
                JsonValue::String(s) => Some(s.as_str()),
                _ => None,
            }
        }

        pub(crate) fn as_bool(&self) -> Option<bool> {
            match self {
                JsonValue::Bool(b) => Some(*b),
                _ => None,
            }
        }

        pub(crate) fn as_i64(&self) -> Option<i64> {
            match self {
                JsonValue::Int(i) => Some(*i),
                JsonValue::Float(f) if f.fract() == 0.0 => Some(*f as i64),
                _ => None,
            }
        }

        pub(crate) fn as_f64(&self) -> Option<f64> {
            match self {
                JsonValue::Float(f) => Some(*f),
                JsonValue::Int(i) => Some(*i as f64),
                _ => None,
            }
        }

        pub(crate) fn as_array(&self) -> Option<&[JsonValue]> {
            match self {
                JsonValue::Array(arr) => Some(arr.as_slice()),
                _ => None,
            }
        }

        pub(crate) fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
            match self {
                JsonValue::Object(map) => Some(map),
                _ => None,
            }
        }

        pub(crate) fn get(&self, key: &str) -> Option<&JsonValue> {
            self.as_object()?.get(key)
        }

        pub(crate) fn get_path(&self, path: &[&str]) -> Option<&JsonValue> {
            let mut cur = self;
            for segment in path {
                cur = cur.get(segment)?;
            }
            Some(cur)
        }

        /// Serializes this value into compact single-line JSON (suitable for JSONL/stdio).
        pub(crate) fn to_json_string(&self) -> String {
            let mut out = String::new();
            self.write_to(&mut out);
            out
        }

        fn write_to(&self, out: &mut String) {
            match self {
                JsonValue::Null => out.push_str("null"),
                JsonValue::Bool(true) => out.push_str("true"),
                JsonValue::Bool(false) => out.push_str("false"),
                JsonValue::Int(i) => out.push_str(&i.to_string()),
                JsonValue::Float(f) => {
                    if f.is_finite() {
                        out.push_str(&f.to_string());
                    } else {
                        out.push_str("null");
                    }
                }
                JsonValue::String(s) => write_escaped_str(s, out),
                JsonValue::Array(items) => {
                    out.push('[');
                    for (idx, item) in items.iter().enumerate() {
                        if idx > 0 {
                            out.push(',');
                        }
                        item.write_to(out);
                    }
                    out.push(']');
                }
                JsonValue::Object(map) => {
                    out.push('{');
                    for (idx, (k, v)) in map.iter().enumerate() {
                        if idx > 0 {
                            out.push(',');
                        }
                        write_escaped_str(k, out);
                        out.push(':');
                        v.write_to(out);
                    }
                    out.push('}');
                }
            }
        }
    }

    pub(crate) fn write_escaped_str(s: &str, out: &mut String) {
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\x08' => out.push_str("\\b"),
                '\x0c' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
                c => out.push(c),
            }
        }
        out.push('"');
    }

    pub(crate) fn obj(entries: impl IntoIterator<Item = (&'static str, JsonValue)>) -> JsonValue {
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            map.insert(k.to_string(), v);
        }
        JsonValue::Object(map)
    }

    pub(crate) fn parse(input: &str) -> Result<JsonValue, String> {
        let mut parser = Parser {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        };
        let val = parser.parse_value(0)?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!("unexpected trailing byte at offset {}", parser.pos));
        }
        Ok(val)
    }

    struct Parser<'a> {
        input: &'a str,
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> Parser<'a> {
        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }

        fn skip_ws(&mut self) {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }

        fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
            if depth > MAX_DEPTH {
                return Err("JSON nesting depth exceeded".to_string());
            }
            self.skip_ws();
            match self.peek() {
                Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
                Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
                Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
                Some(b'"') => self.parse_string().map(JsonValue::String),
                Some(b'[') => self.parse_array(depth + 1),
                Some(b'{') => self.parse_object(depth + 1),
                Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
                Some(other) => Err(format!(
                    "unexpected byte '{}' at offset {}",
                    other as char, self.pos
                )),
                None => Err("unexpected end of JSON input".to_string()),
            }
        }

        fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
            if self.bytes[self.pos..].starts_with(lit) {
                self.pos += lit.len();
                Ok(val)
            } else {
                Err(format!("invalid literal at offset {}", self.pos))
            }
        }

        fn parse_string(&mut self) -> Result<String, String> {
            if self.peek() != Some(b'"') {
                return Err(format!("expected '\"' at offset {}", self.pos));
            }
            self.pos += 1;
            let mut out = String::new();
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                if b == b'"' {
                    self.pos += 1;
                    return Ok(out);
                }
                if b == b'\\' {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| "unterminated string escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // UTF-16 high surrogate: expect \uXXXX low surrogate
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err("missing low surrogate escape".to_string());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate value".to_string());
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| "invalid unicode scalar".to_string())?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or_else(|| "invalid unicode escape".to_string())?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(format!("invalid escape '\\{}'", other as char));
                        }
                    }
                } else if b < 0x20 {
                    return Err(format!(
                        "unescaped control byte 0x{b:02x} at offset {}",
                        self.pos
                    ));
                } else {
                    // Input is already UTF-8; positions here are scalar boundaries.
                    let ch = self.input[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| "unterminated JSON string".to_string())?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
            Err("unterminated JSON string".to_string())
        }

        fn parse_hex4(&mut self) -> Result<u16, String> {
            if self.pos + 4 > self.bytes.len() {
                return Err("truncated \\uXXXX escape".to_string());
            }
            let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                .map_err(|_| "invalid UTF-8 in \\uXXXX escape".to_string())?;
            let val =
                u16::from_str_radix(slice, 16).map_err(|_| format!("invalid hex in \\u{slice}"))?;
            self.pos += 4;
            Ok(val)
        }

        fn parse_number(&mut self) -> Result<JsonValue, String> {
            let start = self.pos;
            if self.peek() == Some(b'-') {
                self.pos += 1;
            }
            match self.peek() {
                Some(b'0') => self.pos += 1,
                Some(b'1'..=b'9') => {
                    self.pos += 1;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.pos += 1;
                    }
                }
                _ => return Err(format!("invalid number at offset {start}")),
            }
            let mut is_float = false;
            if self.peek() == Some(b'.') {
                is_float = true;
                self.pos += 1;
                if !matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("invalid fractional number at offset {start}"));
                }
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            if matches!(self.peek(), Some(b'e' | b'E')) {
                is_float = true;
                self.pos += 1;
                if matches!(self.peek(), Some(b'+' | b'-')) {
                    self.pos += 1;
                }
                if !matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("invalid exponent at offset {start}"));
                }
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            let text = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| "invalid UTF-8 in number".to_string())?;
            if !is_float {
                if let Ok(i) = text.parse::<i64>() {
                    return Ok(JsonValue::Int(i));
                }
            }
            let f = text
                .parse::<f64>()
                .map_err(|_| format!("invalid number '{text}'"))?;
            Ok(JsonValue::Float(f))
        }

        fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
            self.pos += 1; // skip '['
            self.skip_ws();
            let mut items = Vec::new();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(JsonValue::Array(items));
            }
            loop {
                let item = self.parse_value(depth)?;
                items.push(item);
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b']') => {
                        self.pos += 1;
                        return Ok(JsonValue::Array(items));
                    }
                    _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
                }
            }
        }

        fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
            self.pos += 1; // skip '{'
            self.skip_ws();
            let mut map = BTreeMap::new();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(JsonValue::Object(map));
            }
            loop {
                self.skip_ws();
                let key = self.parse_string()?;
                self.skip_ws();
                if self.peek() != Some(b':') {
                    return Err(format!("expected ':' at offset {}", self.pos));
                }
                self.pos += 1;
                let value = self.parse_value(depth)?;
                map.insert(key, value);
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b'}') => {
                        self.pos += 1;
                        return Ok(JsonValue::Object(map));
                    }
                    _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
                }
            }
        }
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
        for empty in ["", " \t", "0x", "0X  "] {
            assert_eq!(proc_util::decode_hex(empty), Some(Vec::new()));
            assert_eq!(proc_util::decode_artifact_hex(empty), None);
        }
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
    fn agent_json_long_strings_preserve_scalars_and_escapes() {
        for content in ["ascii", "日本語🙂", "escaped\n\t\"\\"] {
            let text = content.repeat(32_000);
            let value = json::JsonValue::String(text.clone());
            assert_eq!(
                json::parse(&value.to_json_string()).unwrap().as_str(),
                Some(text.as_str())
            );
        }
        assert_eq!(
            json::parse(r#""\uD83D\uDE00""#).unwrap().as_str(),
            Some("😀")
        );
        for invalid in [r#""\uD83D""#, r#""\uDE00""#, "\"unescaped\n\""] {
            assert!(json::parse(invalid).is_err());
        }
    }
}
