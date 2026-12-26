//! Layer 0 Platform Abstraction Layer (PAL) boundary contracts for `kervex-native`.
//!
//! Grounded in `src/pal/mod.rs` and `docs/PLATFORM_ABSTRACTION.md`.
//! Covers `pal_mem` (`W^X` executable code & RO/RW data regions), `pal_abi`
//! (uniform C-ABI trampoline), `pal_trap` (in-process `SA_ONSTACK` trap recovery
//! and OS-isolated worker execution), and `pal_tty` (raw-mode terminal helper).

use kervex_core_spec::CoreOsError;
use std::ffi::c_void;
use std::fmt;
use std::ptr;

/// Host PAL target metadata aligned with `mukoz` `<isa>/<format>/<abi>/<os>` tuples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PalTargetInfo {
    pub pal_id: &'static str,
    pub mukoz_routine_target: &'static str,
    pub mukoz_process_target: &'static str,
    pub abi: &'static str,
    pub page_size: usize,
    pub min_fixed_addr: usize,
    pub default_code_base: usize,
}

/// Classification of a synchronous hardware trap or watchdog timeout caught by `pal_trap`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapKind {
    None = 0,
    Segv = 1,
    Bus = 2,
    Ill = 3,
    Fpe = 4,
    Trap = 5,
    Timeout = 6,
}

impl TrapKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TrapKind::None => "NONE",
            TrapKind::Segv => "SIGSEGV",
            TrapKind::Bus => "SIGBUS",
            TrapKind::Ill => "SIGILL",
            TrapKind::Fpe => "SIGFPE",
            TrapKind::Trap => "SIGTRAP",
            TrapKind::Timeout => "TIMEOUT",
        }
    }
}

impl fmt::Display for TrapKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fault diagnostics captured when `trap_run` or `isolated_call` catches a signal or timeout.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrapInfo {
    pub kind: TrapKind,
    pub fault_addr: usize,
    pub fault_pc: usize,
}

impl TrapInfo {
    pub const fn none() -> Self {
        Self {
            kind: TrapKind::None,
            fault_addr: 0,
            fault_pc: 0,
        }
    }
}

impl fmt::Display for TrapInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "trap={} fault_addr={:#x} fault_pc={:#x}",
            self.kind, self.fault_addr, self.fault_pc
        )
    }
}

/// Errors returned by native PAL primitives (`[QN3]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PalError {
    Trap(TrapInfo),
    InvalidArgument(&'static str),
    OutOfBounds {
        offset: usize,
        len: usize,
        capacity: usize,
    },
    NotWritable,
    NotExecutable,
    AddressBelowMin {
        addr: usize,
        min: usize,
    },
    FixedPlacementFailed {
        addr: usize,
        code: i32,
    },
    OsError {
        op: &'static str,
        errno: i32,
    },
    MachError {
        op: &'static str,
        kern_return: i32,
    },
    SpawnFailed {
        op: &'static str,
        errno: i32,
    },
    Timeout,
    CoreOs(CoreOsError),
    Io(String),
}

impl fmt::Display for PalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PalError::Trap(info) => write!(f, "guest trap: {info}"),
            PalError::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            PalError::OutOfBounds {
                offset,
                len,
                capacity,
            } => write!(
                f,
                "out of bounds: offset={offset}, len={len}, capacity={capacity}"
            ),
            PalError::NotWritable => write!(f, "code region is not writable (W^X violation)"),
            PalError::NotExecutable => write!(f, "code region is not sealed executable"),
            PalError::AddressBelowMin { addr, min } => {
                write!(f, "fixed address {addr:#x} is below target minimum {min:#x}")
            }
            PalError::FixedPlacementFailed { addr, code } => {
                write!(f, "fixed placement at {addr:#x} failed (code={code})")
            }
            PalError::OsError { op, errno } => write!(f, "OS error in {op} (errno={errno})"),
            PalError::MachError { op, kern_return } => {
                write!(f, "Mach VM error in {op} (kern_return={kern_return})")
            }
            PalError::SpawnFailed { op, errno } => {
                write!(f, "subprocess {op} failed (errno={errno})")
            }
            PalError::Timeout => write!(f, "operation timed out"),
            PalError::CoreOs(err) => write!(f, "{err}"),
            PalError::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for PalError {}

impl From<CoreOsError> for PalError {
    fn from(err: CoreOsError) -> Self {
        PalError::CoreOs(err)
    }
}

// ---------------------------------------------------------------------------
// 1. ExecutableMemoryPort (pal_mem — W^X invariants, [QN1])
// ---------------------------------------------------------------------------

/// Handle to a page-aligned `W^X` executable code region.
///
/// # Invariants
/// - A region is NEVER simultaneously writable and executable:
///   `!(self.is_writable() && self.is_executable())`.
/// - `alloc_rw` returns `(is_writable == true, is_executable == false)`.
/// - `write` succeeds only while writable and within `[0, size)`.
/// - `seal_rx` transitions to `(is_writable == false, is_executable == true)` and
///   synchronizes the instruction cache on split I/D architectures (AArch64).
/// - `entry_fn_at` fails with `PalError::NotExecutable` unless sealed RX.
/// - `free` is idempotent and clears both writable and executable flags.
pub trait CodeRegionPort: Send + Sync {
    fn base_addr(&self) -> usize;
    fn size(&self) -> usize;
    fn is_writable(&self) -> bool;
    fn is_executable(&self) -> bool;
    fn has_guard_pages(&self) -> bool;
    fn platform_flags(&self) -> i32;
    fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), PalError>;
    fn seal_rx(&mut self) -> Result<(), PalError>;
    fn free(&mut self) -> Result<(), PalError>;
    fn entry_fn(&self) -> Result<SlotEntryFn, PalError> {
        self.entry_fn_at(0)
    }
    fn entry_fn_at(&self, offset: usize) -> Result<SlotEntryFn, PalError>;
}

/// Handle to a page-aligned non-executable data region (`RW <-> RO`), used for
/// fixed-address read-only `mukoz.link/1` import tables.
pub trait DataRegionPort: Send + Sync {
    fn base_addr(&self) -> usize;
    fn size(&self) -> usize;
    fn is_writable(&self) -> bool;
    fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), PalError>;
    fn seal_ro(&mut self) -> Result<(), PalError>;
    fn unseal_rw(&mut self) -> Result<(), PalError>;
    fn free(&mut self) -> Result<(), PalError>;
    fn as_slice(&self) -> &[u8];
}

/// `W^X` executable and data region allocator Port (`[QN1]`).
///
/// # Preconditions / Postconditions
/// - `alloc_code_rw(hint_addr, size)`: when `hint_addr != 0`, MUST enforce exact fixed
///   placement without overwriting existing mappings (`MAP_FIXED_NOREPLACE` /
///   `mach_vm_allocate(VM_FLAGS_FIXED)`), and reject addresses below `min_fixed_addr`.
/// - `size` is rounded up to `target_info().page_size` (16 KiB on `macos-aarch64`,
///   4 KiB on `linux-x86_64`).
/// - Zero-length allocations MUST fail with `PalError::InvalidArgument`.
pub trait ExecutableMemoryPort: Send + Sync {
    type CodeRegion: CodeRegionPort;
    type DataRegion: DataRegionPort;

    fn target_info(&self) -> PalTargetInfo;
    fn page_size(&self) -> usize;
    fn alloc_code_rw(&self, hint_addr: usize, size: usize) -> Result<Self::CodeRegion, PalError>;
    fn alloc_data_rw(&self, hint_addr: usize, size: usize) -> Result<Self::DataRegion, PalError>;
}

// ---------------------------------------------------------------------------
// 2. AbiTrampolinePort (pal_abi)
// ---------------------------------------------------------------------------

/// Opaque C-ABI Core hostcall & state context passed as the first argument to every slot.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HostCtx {
    pub user_data: *mut c_void,
    pub hostcall_table: *const c_void,
    pub flags: u64,
}

impl HostCtx {
    pub const fn empty() -> Self {
        Self {
            user_data: ptr::null_mut(),
            hostcall_table: ptr::null(),
            flags: 0,
        }
    }
}

impl Default for HostCtx {
    fn default() -> Self {
        Self::empty()
    }
}

/// Uniform C-ABI entry signature for every verified Kervex peripheral slot.
pub type SlotEntryFn = unsafe extern "C" fn(
    ctx: *mut HostCtx,
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64;

/// C-ABI trampoline contract preserving callee-saved registers, clearing x86-64 `DF`,
/// leaving AArch64 SME streaming mode (`smstop`) when present, and restoring FP control state.
pub trait AbiTrampolinePort: Send + Sync {
    /// Invoke a sealed peripheral entry point through the platform C-ABI trampoline.
    ///
    /// # Safety
    /// `entry` must point to valid sealed machine code conforming to `SlotEntryFn`, and
    /// `in_ptr`/`out_ptr` must be valid for `in_len`/`out_cap` bytes respectively.
    /// Rejects null `in_ptr` when `in_len > 0` and null `out_ptr` when `out_cap > 0`.
    unsafe fn abi_call(
        &self,
        entry: SlotEntryFn,
        ctx: *mut HostCtx,
        in_ptr: *const u8,
        in_len: usize,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> Result<i64, PalError>;
}

// ---------------------------------------------------------------------------
// 3. TrapDispatcherPort (pal_trap, [QN2])
// ---------------------------------------------------------------------------

/// Configuration for OS-isolated worker execution via [`TrapDispatcherPort::isolated_call`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedCallConfig {
    /// Required nonzero parent wall-clock watchdog timeout in milliseconds.
    pub timeout_ms: u64,
    /// Soft `RLIMIT_CPU` budget in seconds (hard limit is `soft + 1`).
    pub cpu_limit_secs: u64,
    /// Maximum output buffer bytes transferred back from the worker child.
    pub max_output_bytes: usize,
    /// Reject execution paths that cannot enter the OS sandbox (e.g. trusted in-process baseline).
    pub require_sandbox: bool,
}

impl Default for IsolatedCallConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 1_000,
            cpu_limit_secs: 2,
            max_output_bytes: 65_536,
            require_sandbox: false,
        }
    }
}

/// Isolation controls actually applied inside the worker child for `isolated_call`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsolationStatus {
    pub worker_process: bool,
    pub sandbox_mechanism: &'static str,
    pub sandbox_applied: bool,
    pub fds_closed: bool,
    pub rlimits_applied: bool,
}

/// Successful return outcome from `isolated_call`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedCallOutcome {
    pub status: i64,
    pub output: Vec<u8>,
    pub isolation: IsolationStatus,
}

/// Fault-containment and OS-isolated worker execution Port (`[QN2]`).
///
/// # Contracts
/// - `trap_run`: installs `SA_SIGINFO | SA_ONSTACK` handlers on a dedicated `sigaltstack`,
///   rejects nested recovery and blocked synchronous fault signals, saves/restores FP
///   control state, drains pending `SIGUSR2` after watchdog join, and restores the caller
///   signal mask. Returns `Err(PalError::Trap(_))` only for guest-caused faults/timeouts.
/// - `isolated_call`: MUST reject `cfg.timeout_ms == 0` before fork. Fails closed if FD
///   closure, rlimits, trap handler, or OS sandbox cannot be applied. Uses a guest-entry
///   marker on the result pipe so setup failures return `Err(PalError)` (never blaming
///   or rolling back the generation), while post-entry ends return `Ok(Err(TrapInfo))`.
///   Passes a null `HostCtx` to the guest.
pub trait TrapDispatcherPort: Send + Sync {
    /// Execute a native guest closure under synchronous trap & timeout containment.
    ///
    /// # Safety
    /// Native guest boundary only: `f` must not panic/unwind, own resources abandoned by
    /// `siglongjmp`, or mutate signal masks/handlers. See `[QN2]` for F8 and R10a residuals.
    unsafe fn trap_run<F, T>(&self, timeout_ms: u64, f: F) -> Result<T, PalError>
    where
        F: FnOnce() -> T;

    /// Execute raw peripheral machine code inside an OS-isolated worker child process.
    fn isolated_call(
        &self,
        code_bytes: &[u8],
        input: &[u8],
        out_cap: usize,
        cfg: &IsolatedCallConfig,
    ) -> Result<Result<IsolatedCallOutcome, TrapInfo>, PalError>;
}

// ---------------------------------------------------------------------------
// 4. TtyPort (pal_tty)
// ---------------------------------------------------------------------------

/// RAII handle restoring saved `termios` state on drop.
pub trait RawModeGuardPort {}

/// Minimal TTY raw-mode and terminal-dimension Port for interactive line editing.
pub trait TtyPort: Send + Sync {
    type RawGuard: RawModeGuardPort;

    fn is_stdin_tty(&self) -> bool;
    fn enter_raw_mode(&self) -> Result<Option<Self::RawGuard>, PalError>;
    fn terminal_columns(&self) -> Option<usize>;
}
