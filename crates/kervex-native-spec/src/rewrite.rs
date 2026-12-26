//! Optional autonomous Option-B `SelfRewritingLoop` boundary for `kervex-native`.
//!
//! Enabled via feature `rewrite` (default on) so `--no-default-features` keeps
//! `kervex-native` completely zero-LLM (`[QN13]`). Grounded in `src/rewrite.rs`.

use crate::core::{CoreError, PromotionResult, TrustedCorePort};
use crate::gate::{
    AttestationRequirement, GateError, GateReport, OptimizeReport, VerificationGatePort,
};
use kervex_evolve_spec::{AgentBackend, AgentError};
use std::fmt;
use std::path::PathBuf;

/// Default maximum synthesis/repair iterations per rewrite attempt.
pub const DEFAULT_MAX_ITERATIONS: usize = 5;
/// Default total wall-clock budget for a rewrite loop (20 minutes).
pub const DEFAULT_TOTAL_TIMEOUT_MS: u64 = 1_200_000;
/// Default per-turn timeout for agent synthesis and gate checks (5 minutes).
pub const DEFAULT_PER_TURN_TIMEOUT_MS: u64 = 300_000;

/// Configuration for [`SelfRewritingLoopPort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteConfig {
    pub slot_id: String,
    pub suite_path: PathBuf,
    pub contract_path: Option<PathBuf>,
    pub binding_path: Option<PathBuf>,
    pub store_dir: PathBuf,
    pub work_dir: PathBuf,
    pub objective: String,
    pub max_iterations: usize,
    pub total_timeout_ms: u64,
    pub per_turn_timeout_ms: u64,
    pub shrink_budget: Option<usize>,
    pub enable_optimize: bool,
    pub optimize_budget: Option<usize>,
    pub expected_target: Option<String>,
    pub expected_contract_digest: Option<String>,
    pub expected_binding_digest: Option<String>,
    pub expected_suite_digest: Option<String>,
    pub module_name: Option<String>,
    pub monitor_suite_path: Option<PathBuf>,
    pub sibling_modules: Vec<(String, PathBuf)>,
    pub policy_path: Option<PathBuf>,
    pub attestation: Option<AttestationRequirement>,
}

/// Outcome recorded for a single iteration of `SelfRewritingLoop`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteIterationOutcome {
    Rejected {
        reasons: Vec<String>,
        counterexample_id: Option<String>,
    },
    HoldRecoverable {
        reasons: Vec<String>,
    },
    HoldNonRecoverable {
        reasons: Vec<String>,
    },
    LoadRejected {
        code: String,
        message: String,
    },
    InvalidArtifact {
        reason: String,
        response_excerpt: String,
    },
    Promoted {
        generation_id: u64,
        artifact_sha256: String,
        optimized: bool,
    },
}

/// Per-iteration audit trace captured by `SelfRewritingLoop`.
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

/// Successful terminal outcome of [`SelfRewritingLoopPort::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// Successful terminal outcome of [`SelfRewritingLoopPort::run_module`].
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// Fail-closed error taxonomy for [`SelfRewritingLoopPort`].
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
    AfterIterations {
        source: Box<RewriteError>,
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
                ..
            } => write!(
                f,
                "rewrite loop timed out after {elapsed_ms} ms (budget {budget_ms} ms)"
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
            RewriteError::MaxIterationsExceeded { max_iterations, .. } => write!(
                f,
                "rewrite loop exhausted max_iterations={max_iterations} without ACCEPT_WITHIN_SCOPE"
            ),
            RewriteError::AfterIterations { source, .. } => write!(f, "{source}"),
        }
    }
}

impl std::error::Error for RewriteError {}

/// Autonomous Option-B Self-Rewriting Loop Port (`[QN13]`).
///
/// # Invariants
/// - Strict Option B: NEVER invokes an assembler or compiler; non-raw artifacts fail closed
///   with `RewriteError::InvalidRawArtifact`.
/// - Promotion ALWAYS runs a full non-`--fail-fast` verification check after fast iteration.
/// - Non-recoverable `HOLD` reasons (`ENGINE_NOT_QUALIFIED`, `VACUOUS_SCOPE`, etc.) abort
///   immediately instead of retrying.
pub trait SelfRewritingLoopPort: Send + Sync {
    fn run(
        &self,
        core: &dyn TrustedCorePort,
        gate: &dyn VerificationGatePort,
        agent: &dyn AgentBackend,
        cfg: &RewriteConfig,
    ) -> Result<RewriteOutcome, RewriteError>;

    fn run_module(
        &self,
        gate: &dyn VerificationGatePort,
        agent: &dyn AgentBackend,
        cfg: &RewriteConfig,
    ) -> Result<ModuleRewriteOutcome, RewriteError>;
}
