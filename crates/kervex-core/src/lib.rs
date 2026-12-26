//! Phase A empty stub (Hole) for `kervex-core`.
//!
//! No implementation logic is permitted here during Phase A (Architect Mode).
//! Every method returns `todo!("ASSUMPTION_NEEDED: [Q...] ...")` until all
//! open questions in `kervex-core-spec` are resolved and locked in git.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use kervex_core_spec::{
    Clock, CommitParents, CoreOsError, CoreSlotRecord, EnvSource, ExecutableResolver, FileMeta,
    JsonCodec, JsonValue, PathGuardPort, PreflightCheck, PreflightOutcome, PreflightPolicy,
    ProcResult, ProcSpec, ProcessRunner, RandomSource, ReadySignalOutcome, ReadySignaler, SafeFs,
    SchemaToken, Sha256Hasher, StdioMode, SuperviseLoopOptions, SuperviseOutcome, TomlAssignment,
    TomlScanner, TwinCoreEngine, TwinCoreState, TwinError, TwinJournalEvent, TwinProfile,
    ChildExit, ChildProcess,
};

pub struct PosixClock;

impl Clock for PosixClock {
    fn now_unix_ms(&self) -> u64 {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement POSIX wall-clock adapter in Phase B")
    }

    fn monotonic_ms(&self) -> u64 {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement POSIX monotonic clock adapter in Phase B")
    }

    fn sleep_ms(&self, _ms: u64) {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement POSIX sleep adapter in Phase B")
    }
}

pub struct OsRandomSource;

impl RandomSource for OsRandomSource {
    fn fill_bytes(&self, _out: &mut [u8]) -> Result<(), CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement /dev/urandom adapter in Phase B")
    }
}

pub struct StdEnvSource;

impl EnvSource for StdEnvSource {
    fn get_var_os(&self, _key: &str) -> Option<OsString> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement std::env adapter in Phase B")
    }

    fn current_dir(&self) -> Result<PathBuf, CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement std::env::current_dir adapter in Phase B")
    }

    fn current_exe(&self) -> Result<PathBuf, CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement std::env::current_exe adapter in Phase B")
    }

    fn current_pid(&self) -> u32 {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement std::process::id adapter in Phase B")
    }
}

pub struct PureSha256Hasher;

impl Sha256Hasher for PureSha256Hasher {
    fn sha256(&self, _data: &[u8]) -> [u8; 32] {
        todo!("ASSUMPTION_NEEDED: [Q11] Port FIPS 180-4 SHA-256 from src/journal.rs in Phase B")
    }
}

pub struct PosixLockGuard;

pub struct PosixPrivateDir(PathBuf);

impl AsRef<Path> for PosixPrivateDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

pub struct PosixSafeFs;

impl SafeFs for PosixSafeFs {
    type LockGuard = PosixLockGuard;
    type PrivateDirGuard = PosixPrivateDir;

    fn canonicalize(&self, _path: &Path) -> Result<PathBuf, CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement SafeFs::canonicalize in Phase B")
    }

    fn exists(&self, _path: &Path) -> bool {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement SafeFs::exists in Phase B")
    }

    fn symlink_metadata(&self, _path: &Path) -> Result<FileMeta, CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement SafeFs::symlink_metadata in Phase B")
    }

    fn create_dir_all(&self, _path: &Path) -> Result<(), CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement SafeFs::create_dir_all in Phase B")
    }

    fn sync_dir(&self, _path: &Path) -> Result<(), CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement SafeFs::sync_dir in Phase B")
    }

    fn read_regular_file(&self, _path: &Path) -> Result<Vec<u8>, CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement O_NOFOLLOW|O_NONBLOCK nlink==1 read in Phase B")
    }

    fn read_regular_file_capped(
        &self,
        _path: &Path,
        _max_bytes: usize,
    ) -> Result<Vec<u8>, CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement capped regular file read in Phase B")
    }

    fn write_new_executable(
        &self,
        _path: &Path,
        _bytes: &[u8],
        _mode: u32,
    ) -> Result<(), CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement O_EXCL 0o500 executable snapshot write in Phase B")
    }

    fn atomic_write(&self, _path: &Path, _data: &[u8]) -> Result<(), CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement atomic_write with fsync/F_FULLFSYNC in Phase B")
    }

    fn set_permissions(&self, _path: &Path, _mode: u32) -> Result<(), CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement set_permissions in Phase B")
    }

    fn rename(&self, _from: &Path, _to: &Path) -> Result<(), CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement rename in Phase B")
    }

    fn remove_file(&self, _path: &Path) -> Result<(), CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement remove_file in Phase B")
    }

    fn append_line_repairing_tail(
        &self,
        _path: &Path,
        _line_with_newline: &[u8],
    ) -> Result<Option<usize>, CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q13] Implement descriptor-confined torn-tail repair & append in Phase B")
    }

    fn acquire_lock(&self, _path: &Path, _wait: bool) -> Result<Self::LockGuard, CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement fork-safe advisory FileLock in Phase B")
    }

    fn create_private_dir(
        &self,
        _parent: &Path,
        _prefix: &str,
    ) -> Result<Self::PrivateDirGuard, CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement 0o700 PrivateDir in Phase B")
    }

    fn is_executable_file(&self, _path: &Path) -> bool {
        todo!("ASSUMPTION_NEEDED: [Q2] Implement mode & access(X_OK) check in Phase B")
    }
}

pub struct PosixChild;

impl ChildProcess for PosixChild {
    fn id(&self) -> u32 {
        todo!("ASSUMPTION_NEEDED: [Q9] Implement PosixChild::id in Phase B")
    }

    fn try_wait(&mut self) -> Result<Option<ChildExit>, CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q5] Implement PosixChild::try_wait with SignalKind normalization")
    }

    fn wait(&mut self) -> Result<ChildExit, CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q5] Implement PosixChild::wait with SignalKind normalization")
    }

    fn drain_pipes(
        &mut self,
        _stdout_buf: &mut Vec<u8>,
        _stderr_buf: &mut Vec<u8>,
        _max_bytes: usize,
    ) -> Result<(), CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q9] Implement bounded nonblocking pipe drain in Phase B")
    }

    fn has_pipes(&self) -> bool {
        todo!("ASSUMPTION_NEEDED: [Q9] Implement PosixChild::has_pipes in Phase B")
    }

    fn kill_and_wait(&mut self) -> Result<(), CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q9] Implement process group kill and reap in Phase B")
    }
}

pub struct PosixProcessRunner;

impl ProcessRunner for PosixProcessRunner {
    type Child = PosixChild;

    fn proc_run(&self, _spec: &ProcSpec) -> Result<ProcResult, CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q9] Port proc_run and ProcessGroup cleanup from src/pal/ in Phase B")
    }

    fn spawn_supervised(
        &self,
        _executable: &Path,
        _args: &[String],
        _env_extra: &[(String, String)],
        _stdio: StdioMode,
    ) -> Result<Self::Child, CoreOsError> {
        todo!("ASSUMPTION_NEEDED: [Q9] Implement supervised child spawn in Phase B")
    }

    fn resolve_executable(
        &self,
        _binary: &Path,
        _path_env: Option<&OsStr>,
        _child_dir: Option<&Path>,
    ) -> Option<PathBuf> {
        todo!("ASSUMPTION_NEEDED: [Q12] Port resolve_executable_with_path from src/paths.rs in Phase B")
    }
}

pub struct DefaultPreflightCheck;

impl PreflightCheck for DefaultPreflightCheck {
    fn run_preflight(
        &self,
        _profile: &TwinProfile,
        _state_dir: &Path,
        _staged_bin: &Path,
        _policy: &PreflightPolicy,
    ) -> Result<PreflightOutcome, TwinError> {
        todo!("ASSUMPTION_NEEDED: [Q1] Implement self-test and OpenSSH attestation preflight in Phase B")
    }
}

pub struct DefaultReadySignaler;

impl ReadySignaler for DefaultReadySignaler {
    fn signal_ready_if_supervised<E: EnvSource, F: SafeFs>(
        &self,
        _profile: &TwinProfile,
        _env: &E,
        _fs: &F,
    ) -> Result<ReadySignalOutcome, TwinError> {
        todo!("ASSUMPTION_NEEDED: [Q4] Confirm fail-closed vs best-effort ready signaling semantics")
    }
}

pub struct StdExecutableResolver;

impl ExecutableResolver for StdExecutableResolver {
    fn installed_exe_dir(&self) -> Option<PathBuf> {
        todo!("ASSUMPTION_NEEDED: [Q12] Port installed_exe_dir from src/paths.rs in Phase B")
    }

    fn executable_on_path(&self, _name: &OsStr) -> Option<PathBuf> {
        todo!("ASSUMPTION_NEEDED: [Q12] Port executable_on_path from src/paths.rs in Phase B")
    }

    fn find_sibling_or_path_binary(&self, _name: &str) -> Option<PathBuf> {
        todo!("ASSUMPTION_NEEDED: [Q12] Port find_sibling_or_path_binary from src/paths.rs in Phase B")
    }
}

pub struct DefaultPathGuard;

impl PathGuardPort for DefaultPathGuard {
    fn next_cli_path<'a>(
        &self,
        _args: &'a [String],
        _index: &mut usize,
        _flag: &str,
    ) -> Result<&'a str, String> {
        todo!("ASSUMPTION_NEEDED: [Q12] Port next_cli_path from src/twin.rs in Phase B")
    }

    fn validate_outside_twin(&self, _target: &Path) -> Result<(), String> {
        todo!("ASSUMPTION_NEEDED: [Q12] Port validate_outside_twin from src/paths.rs in Phase B")
    }

    fn validate_operation_paths(
        &self,
        _files: &[&Path],
        _input_dirs: &[&Path],
        _output_dirs: &[&Path],
    ) -> Result<(), String> {
        todo!("ASSUMPTION_NEEDED: [Q12] Port validate_operation_paths from src/paths.rs in Phase B")
    }
}

pub struct StdJsonCodec;

impl JsonCodec for StdJsonCodec {
    fn parse(&self, _input: &str, _max_depth: usize) -> Result<JsonValue, String> {
        todo!("ASSUMPTION_NEEDED: [Q8] Port bounded JSON parser from src/json.rs in Phase B")
    }

    fn parse_checked(
        &self,
        _input: &str,
        _max_depth: usize,
        _check: &dyn Fn(SchemaToken<'_>) -> Result<(), &'static str>,
    ) -> Result<JsonValue, String> {
        todo!("ASSUMPTION_NEEDED: [Q8] Port parse_json_checked from src/json.rs in Phase B")
    }

    fn write_string(&self, _s: &str, _out: &mut String) {
        todo!("ASSUMPTION_NEEDED: [Q8] Port write_string from src/json.rs in Phase B")
    }

    fn to_json_string(&self, _value: &JsonValue) -> String {
        todo!("ASSUMPTION_NEEDED: [Q8] Port JsonValue::to_json_string from src/json.rs in Phase B")
    }

    fn extract_objects<'a>(&self, _raw: &'a str, _marker: &str) -> Vec<&'a str> {
        todo!("ASSUMPTION_NEEDED: [Q8] Port extract_objects from src/json.rs in Phase B")
    }
}

pub struct StdTomlScanner;

impl TomlScanner for StdTomlScanner {
    fn assignments<'a>(&self, _text: &'a str) -> Result<Vec<TomlAssignment<'a>>, &'static str> {
        todo!("ASSUMPTION_NEEDED: [Q8] Port toml_assignments from src/toml.rs in Phase B")
    }

    fn leaf_assignments<'a>(
        &self,
        _text: &'a str,
    ) -> Result<Vec<TomlAssignment<'a>>, &'static str> {
        todo!("ASSUMPTION_NEEDED: [Q8] Port toml_leaf_assignments from src/toml.rs in Phase B")
    }

    fn decode_string(&self, _text: &str) -> Result<String, &'static str> {
        todo!("ASSUMPTION_NEEDED: [Q8] Port decode_toml_string from src/toml.rs in Phase B")
    }

    fn parse_top_level_string(&self, _content: &str, _key: &str) -> Option<String> {
        todo!("ASSUMPTION_NEEDED: [Q8] Port parse_toml_top_level_string from src/toml.rs in Phase B")
    }

    fn single_line<'a>(&self, _line: &'a str) -> Option<&'a str> {
        todo!("ASSUMPTION_NEEDED: [Q8] Port single_line from src/toml.rs in Phase B")
    }

    fn unsigned_token(&self, _raw: &str) -> (String, bool) {
        todo!("ASSUMPTION_NEEDED: [Q8] Port unsigned_token from src/toml.rs in Phase B")
    }
}

pub struct TwinSupervisor {
    _profile: TwinProfile,
    _state_dir: PathBuf,
    _state: TwinCoreState,
}

impl TwinSupervisor {
    pub fn init(
        _profile: TwinProfile,
        _state_dir: impl AsRef<Path>,
        _initial_core_bin: &Path,
        _description: impl Into<String>,
    ) -> Result<Self, TwinError> {
        todo!("ASSUMPTION_NEEDED: [Q1],[Q6],[Q10] Port TwinSupervisor::init parameterized by TwinProfile")
    }

    pub fn open(
        _profile: TwinProfile,
        _state_dir: impl AsRef<Path>,
    ) -> Result<Self, TwinError> {
        todo!("ASSUMPTION_NEEDED: [Q3],[Q6],[Q10] Port TwinSupervisor::open parameterized by TwinProfile")
    }

    pub fn open_or_init(
        _profile: TwinProfile,
        _state_dir: impl AsRef<Path>,
        _initial_core_bin: impl AsRef<Path>,
        _description: impl Into<String>,
    ) -> Result<(Self, bool), TwinError> {
        todo!("ASSUMPTION_NEEDED: [Q1],[Q6],[Q10] Port TwinSupervisor::open_or_init parameterized by TwinProfile")
    }

    pub fn append_journal_event(&self, _event: &TwinJournalEvent) -> Result<(), TwinError> {
        todo!("ASSUMPTION_NEEDED: [Q7],[Q10] Confirm TwinJournalEvent codec location and journal lock order")
    }
}

impl TwinCoreEngine for TwinSupervisor {
    fn profile(&self) -> &TwinProfile {
        todo!("ASSUMPTION_NEEDED: [Q1] Return active TwinProfile in Phase B")
    }

    fn state_dir(&self) -> &Path {
        todo!("ASSUMPTION_NEEDED: [Q2] Return canonical state_dir in Phase B")
    }

    fn status(&self) -> &TwinCoreState {
        todo!("ASSUMPTION_NEEDED: [Q7] Return current TwinCoreState in Phase B")
    }

    fn validate_profile(_profile: &TwinProfile) -> Result<(), TwinError> {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn replay_commit_parents(_lines: &[&str]) -> CommitParents {
        todo!("ASSUMPTION_NEEDED: Phase B implementation")
    }

    fn reload_state(&mut self) -> Result<&TwinCoreState, TwinError> {
        todo!("ASSUMPTION_NEEDED: [Q7],[Q10] Port reload_state from src/twin.rs in Phase B")
    }

    fn journal_events(&self) -> Result<Vec<String>, TwinError> {
        todo!("ASSUMPTION_NEEDED: [Q7] Port journal_events from src/twin.rs in Phase B")
    }

    fn commit_parents(&self) -> Result<CommitParents, TwinError> {
        todo!("ASSUMPTION_NEEDED: [Q7] Port commit_parents lineage replay from src/twin.rs in Phase B")
    }

    fn stage_candidate(
        &mut self,
        _candidate_bin: &Path,
        _description: &str,
        _preflight: &PreflightPolicy,
    ) -> Result<CoreSlotRecord, TwinError> {
        todo!("ASSUMPTION_NEEDED: [Q10] Port stage_candidate from src/twin.rs in Phase B")
    }

    fn supervise_launch(
        &mut self,
        _args: &[String],
        _boot_timeout_ms: u64,
        _interactive: bool,
    ) -> Result<SuperviseOutcome, TwinError> {
        todo!("ASSUMPTION_NEEDED: [Q4],[Q5],[Q9] Port supervise_launch from src/twin.rs in Phase B")
    }

    fn supervise_loop(
        &mut self,
        _args: &[String],
        _opts: &SuperviseLoopOptions,
    ) -> Result<SuperviseOutcome, TwinError> {
        todo!("ASSUMPTION_NEEDED: [Q5],[Q9],[Q10] Port supervise_loop from src/twin.rs in Phase B")
    }

    fn manual_rollback(&mut self) -> Result<CoreSlotRecord, TwinError> {
        todo!("ASSUMPTION_NEEDED: [Q10] Port manual_rollback from src/twin.rs in Phase B")
    }
}
