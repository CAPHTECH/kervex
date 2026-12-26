//! Side-effect isolation Ports for `kervex-core`.
//!
//! All time, randomness, environment variables, filesystem/lock operations,
//! subprocess execution, preflight checks, and hashing are injected through
//! these traits so `kervex-core` implementations remain testable and deterministic.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Portable OS Error Taxonomy (see [Q3])
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsErrorKind {
    NotFound,
    AlreadyExists,
    PermissionDenied,
    WouldBlock,
    InvalidData,
    InvalidInput,
    NotExecutableFormat,
    BadArchitecture,
    TimedOut,
    Interrupted,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreOsError {
    pub op: String,
    pub kind: OsErrorKind,
    pub errno: Option<i32>,
    pub detail: String,
}

impl CoreOsError {
    pub fn new(op: impl Into<String>, kind: OsErrorKind, detail: impl Into<String>) -> Self {
        Self {
            op: op.into(),
            kind,
            errno: None,
            detail: detail.into(),
        }
    }

    pub fn with_errno(mut self, errno: i32) -> Self {
        self.errno = Some(errno);
        self
    }
}

impl fmt::Display for CoreOsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.errno {
            Some(code) => write!(f, "{} failed (errno={code}): {}", self.op, self.detail),
            None => write!(f, "{} failed: {}", self.op, self.detail),
        }
    }
}

impl std::error::Error for CoreOsError {}

// ---------------------------------------------------------------------------
// Clock, RandomSource, EnvSource, Sha256Hasher
// ---------------------------------------------------------------------------

/// Wall-clock and monotonic deadline source.
pub trait Clock {
    fn now_unix_ms(&self) -> u64;
    fn monotonic_ms(&self) -> u64;
    fn sleep_ms(&self, ms: u64);
}

/// Cryptographically unpredictable randomness source (e.g. `/dev/urandom`).
pub trait RandomSource {
    fn fill_bytes(&self, out: &mut [u8]) -> Result<(), CoreOsError>;

    fn random_hex_32(&self) -> Result<String, CoreOsError> {
        let mut bytes = [0u8; 32];
        self.fill_bytes(&mut bytes)?;
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for b in bytes {
            out.push(LUT[(b >> 4) as usize] as char);
            out.push(LUT[(b & 0x0f) as usize] as char);
        }
        Ok(out)
    }
}

/// Environment variable and host context source (no direct `std::env::var` in impl).
pub trait EnvSource {
    fn get_var_os(&self, key: &str) -> Option<OsString>;

    fn get_var_utf8(&self, key: &str) -> Option<String> {
        self.get_var_os(key).and_then(|v| v.into_string().ok())
    }

    fn current_dir(&self) -> Result<PathBuf, CoreOsError>;

    fn current_exe(&self) -> Result<PathBuf, CoreOsError>;

    fn current_pid(&self) -> u32;
}

/// Pure FIPS 180-4 SHA-256 hashing contract (`[Q11]`).
pub trait Sha256Hasher {
    fn sha256(&self, data: &[u8]) -> [u8; 32];

    fn sha256_hex(&self, data: &[u8]) -> String {
        let digest = self.sha256(data);
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for b in digest {
            out.push(LUT[(b >> 4) as usize] as char);
            out.push(LUT[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn normalize_sha256_hex<'a>(&self, s: &'a str) -> &'a str {
        s.strip_prefix("sha256:").unwrap_or(s)
    }

    fn is_valid_sha256_hex(&self, s: &str) -> bool {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}

// ---------------------------------------------------------------------------
// SafeFs Port (see [Q2], [Q13])
// ---------------------------------------------------------------------------

/// Metadata snapshot returned by `SafeFs::symlink_metadata` / `file_metadata`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    pub is_file: bool,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub len: u64,
    pub nlink: u64,
    pub mode: u32,
}

/// Crash-safe, descriptor-confined POSIX filesystem and advisory locking Port.
///
/// Implementations MUST enforce:
/// - `O_NOFOLLOW | O_NONBLOCK` and `nlink == 1` on `read_regular_file`, `open_append_sync`,
///   and `acquire_lock`.
/// - `atomic_write` writes a sibling temp file, fsyncs (`F_FULLFSYNC` on macOS, `fsync` on
///   Linux), atomically renames into place, and syncs the parent directory.
/// - `append_line_repairing_tail` truncates any unterminated trailing line on the SAME
///   validated file descriptor before appending and syncing (never reopens by path).
/// - `acquire_lock` releases the advisory lock on drop ONLY if the dropping PID matches
///   the owning PID (preventing fork children from dropping a parent's live lease).
/// - Lock files are never unlinked on drop.
/// - `create_private_dir` creates an unpredictable `0o700` directory removed on drop.
///
/// See `[Q2]` on associated handle types vs object safety.
pub trait SafeFs {
    type LockGuard;
    type PrivateDirGuard: AsRef<Path>;

    fn canonicalize(&self, path: &Path) -> Result<PathBuf, CoreOsError>;
    fn exists(&self, path: &Path) -> bool;
    fn symlink_metadata(&self, path: &Path) -> Result<FileMeta, CoreOsError>;
    fn create_dir_all(&self, path: &Path) -> Result<(), CoreOsError>;
    fn sync_dir(&self, path: &Path) -> Result<(), CoreOsError>;

    fn read_regular_file(&self, path: &Path) -> Result<Vec<u8>, CoreOsError>;
    fn read_regular_file_capped(
        &self,
        path: &Path,
        max_bytes: usize,
    ) -> Result<Vec<u8>, CoreOsError>;
    fn write_new_executable(
        &self,
        path: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> Result<(), CoreOsError>;
    fn atomic_write(&self, path: &Path, data: &[u8]) -> Result<(), CoreOsError>;
    fn set_permissions(&self, path: &Path, mode: u32) -> Result<(), CoreOsError>;
    fn rename(&self, from: &Path, to: &Path) -> Result<(), CoreOsError>;
    fn remove_file(&self, path: &Path) -> Result<(), CoreOsError>;

    /// Truncate any torn (unterminated) trailing line on the opened descriptor,
    /// append `line_with_newline`, fsync file, and sync parent directory.
    fn append_line_repairing_tail(
        &self,
        path: &Path,
        line_with_newline: &[u8],
    ) -> Result<Option<usize>, CoreOsError>;

    fn acquire_lock(&self, path: &Path, wait: bool) -> Result<Self::LockGuard, CoreOsError>;
    fn create_private_dir(
        &self,
        parent: &Path,
        prefix: &str,
    ) -> Result<Self::PrivateDirGuard, CoreOsError>;

    /// Return `true` iff `path` has execute permission and passes OS `access(X_OK)`.
    fn is_executable_file(&self, path: &Path) -> bool;
}

// ---------------------------------------------------------------------------
// ProcessRunner & Signal Taxonomy (see [Q5], [Q9])
// ---------------------------------------------------------------------------

/// Normalized POSIX signal categories relevant to Twin Core crash attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalKind {
    // Fault / crash signals (trigger `--auto-recover`)
    SigIll,
    SigTrap,
    SigAbrt,
    SigFpe,
    SigBus,
    SigSegv,
    // Termination signals (do NOT trigger `--auto-recover`)
    SigHup,
    SigInt,
    SigKill,
    SigTerm,
    Other(i32),
}

impl SignalKind {
    /// Returns `true` iff this signal represents an unexpected Core crash.
    pub const fn is_fault_crash(self) -> bool {
        matches!(
            self,
            SignalKind::SigIll
                | SignalKind::SigTrap
                | SignalKind::SigAbrt
                | SignalKind::SigFpe
                | SignalKind::SigBus
                | SignalKind::SigSegv
        )
    }

    /// Negated POSIX signal convention used in `SuperviseOutcome` exit codes.
    pub fn negated_signal_number(self, bus_signal: i32) -> i32 {
        let num = match self {
            SignalKind::SigHup => 1,
            SignalKind::SigInt => 2,
            SignalKind::SigIll => 4,
            SignalKind::SigTrap => 5,
            SignalKind::SigAbrt => 6,
            SignalKind::SigBus => bus_signal,
            SignalKind::SigFpe => 8,
            SignalKind::SigKill => 9,
            SignalKind::SigSegv => 11,
            SignalKind::SigTerm => 15,
            SignalKind::Other(n) => n,
        };
        -num
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioMode {
    PipedNonBlocking,
    Inherit,
}

/// Clean allowlisted-env subprocess specification matching `src/pal/mod.rs::ProcSpec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcSpec {
    pub program: OsString,
    pub args: Vec<String>,
    pub working_dir: Option<PathBuf>,
    pub env_allowlist: Vec<String>,
    pub env_extra: Vec<(String, String)>,
    pub stdin_data: Option<Vec<u8>>,
    pub timeout_ms: u64,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

impl ProcSpec {
    pub fn new(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            working_dir: None,
            env_allowlist: vec!["PATH".to_string()],
            env_extra: Vec::new(),
            stdin_data: None,
            timeout_ms: 30_000,
            max_stdout_bytes: 16 * 1024 * 1024,
            max_stderr_bytes: 4 * 1024 * 1024,
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn working_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.working_dir = Some(dir.into());
        self
    }

    pub fn env_allowlist<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.env_allowlist = keys.into_iter().map(Into::into).collect();
        self
    }

    pub fn env(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.env_extra.push((key.into(), val.into()));
        self
    }

    pub fn stdin_data(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.stdin_data = Some(data.into());
        self
    }

    pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn max_stdout_bytes(mut self, max_bytes: usize) -> Self {
        self.max_stdout_bytes = max_bytes;
        self
    }

    pub fn max_stderr_bytes(mut self, max_bytes: usize) -> Self {
        self.max_stderr_bytes = max_bytes;
        self
    }
}

/// Captured outcome of a completed `ProcessRunner::proc_run` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcResult {
    pub exit_code: Option<i32>,
    pub signal: Option<SignalKind>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

/// Exit status of a supervised child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildExit {
    pub exit_code: Option<i32>,
    pub signal: Option<SignalKind>,
    /// Numeric convention: `code` when exited, or `-signal` when terminated by signal.
    pub supervisor_code: i32,
}

/// Handle to a spawned supervised Core child process.
pub trait ChildProcess {
    fn id(&self) -> u32;
    fn try_wait(&mut self) -> Result<Option<ChildExit>, CoreOsError>;
    fn wait(&mut self) -> Result<ChildExit, CoreOsError>;
    fn drain_pipes(
        &mut self,
        stdout_buf: &mut Vec<u8>,
        stderr_buf: &mut Vec<u8>,
        max_bytes: usize,
    ) -> Result<(), CoreOsError>;
    fn has_pipes(&self) -> bool;
    /// Terminate the child (and its process group when supported, `[Q9]`) and reap it.
    fn kill_and_wait(&mut self) -> Result<(), CoreOsError>;
}

/// Subprocess execution Port covering both bounded batch runs and supervised boots.
pub trait ProcessRunner {
    type Child: ChildProcess;

    fn proc_run(&self, spec: &ProcSpec) -> Result<ProcResult, CoreOsError>;

    fn spawn_supervised(
        &self,
        executable: &Path,
        args: &[String],
        env_extra: &[(String, String)],
        stdio: StdioMode,
    ) -> Result<Self::Child, CoreOsError>;

    /// Resolve a bare executable name on `PATH` or a slash-bearing path relative to caller.
    fn resolve_executable(
        &self,
        binary: &Path,
        path_env: Option<&OsStr>,
        child_dir: Option<&Path>,
    ) -> Option<PathBuf>;
}

// ---------------------------------------------------------------------------
// PreflightCheck Port
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightOutcome {
    /// Comma-joined names of passed checks (e.g. `"attestation(id),self-test"` or `"none"`).
    pub checks_passed: String,
}

/// Candidate Core preflight gate (self-test + optional OpenSSH attestation).
///
/// Extracted behind a Port so `TwinCoreEngine::stage_candidate` can be tested
/// deterministically without spawning `ssh-keygen` or a real binary.
pub trait PreflightCheck {
    fn run_preflight(
        &self,
        profile: &crate::twin::TwinProfile,
        state_dir: &Path,
        staged_bin: &Path,
        policy: &crate::twin::PreflightPolicy,
    ) -> Result<PreflightOutcome, crate::twin::TwinError>;
}
