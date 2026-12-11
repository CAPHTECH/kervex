//! Thin Platform Abstraction Layer (PAL) for Kervex.
//!
//! Exposes only the six minimal OS/ISA primitives specified in `docs/PLATFORM_ABSTRACTION.md`:
//! - `mem`  (`pal_mem`):  `W^X` executable code regions, guard pages, fixed guest placement, I-cache sync.
//! - `abi`  (`pal_abi`):  Fixed C-ABI trampoline (`apple-arm64` / `sysv-x86_64`).
//! - `trap` (`pal_trap`): Synchronous hardware fault (`SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`/`SIGTRAP`)
//!   and watchdog `Timeout` containment using `SA_SIGINFO | SA_ONSTACK` + `sigsetjmp`/`siglongjmp`.
//! - `proc` (`pal_proc`): Clean allowlisted-env subprocess runner (`proc_run`) and streaming stdio child (`PalChild`).
//! - `fs`   (`pal_fs`):   Crash-safe atomic write (`atomic_write`) and durable append (`append_sync`).
//! - `tty`  (`pal_tty`):  Raw-mode guard for interactive UTF-8 line editing.

use std::ffi::c_void;
use std::fmt;
use std::path::Path;
use std::ptr;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod macos_aarch64;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use macos_aarch64 as sys;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_x86_64;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use linux_x86_64 as sys;

#[cfg(not(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "x86_64")
)))]
compile_error!("Kervex PAL currently supports only macos-aarch64 and linux-x86_64");

mod posix_common;
mod process_group;

pub(crate) use process_group::ProcessGroup;

pub use posix_common::PalChild;
pub(crate) use posix_common::spawn_command;
pub(crate) use posix_common::spawn_at_boundary;
#[doc(hidden)]
pub use posix_common::{open_test_pty, TestCommandExt};
#[cfg(test)]
pub(crate) use posix_common::fork_test_child;
#[cfg(all(test, target_os = "macos"))]
pub(crate) use posix_common::assert_one_guarded_creation;
#[cfg(target_os = "macos")]
pub(crate) use posix_common::lock_process_creation;
#[cfg(all(test, target_os = "macos"))]
pub(crate) use posix_common::process_creation_is_locked;
pub(crate) use posix_common::hostcall as run_hostcall;
#[cfg(test)]
pub(crate) use posix_common::TestHook;
#[cfg(test)]
pub(crate) use posix_common::probe_child;
#[cfg(test)]
pub(crate) use posix_common::{probe_child_exit, probe_child_signal, HOST_FAULT_EXIT};

#[allow(dead_code)]
pub(crate) const REGION_FLAG_GUARDED: i32 = 1 << 0;
#[allow(dead_code)]
pub(crate) const REGION_FLAG_FIXED: i32 = 1 << 1;
#[allow(dead_code)]
pub(crate) const REGION_FLAG_MACH_VM: i32 = 1 << 2;
#[allow(dead_code)]
pub(crate) const REGION_FLAG_MAP_JIT: i32 = 1 << 3;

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

/// Errors returned by PAL primitives.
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
            PalError::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for PalError {}

/// Return target metadata for the active PAL backend.
pub fn target_info() -> PalTargetInfo {
    sys::TARGET_INFO
}

/// Return the OS page granularity enforced by this PAL target
/// (`16384` on `macos-aarch64`, `4096` on `linux-x86_64`).
pub fn page_size() -> usize {
    sys::PAGE_SIZE
}

// ---------------------------------------------------------------------------
// 1. pal_mem — Executable Memory & W^X
// ---------------------------------------------------------------------------

/// Page-aligned `W^X` executable code region managed by `pal_mem`.
///
/// Lifecycle:
/// 1. `CodeRegion::alloc_rw(hint_addr, size)` -> writable, non-executable.
/// 2. `region.write(offset, bytes)` -> copies verified bytes into RW staging memory.
/// 3. `region.seal_rx()` -> transitions to RX (non-writable) + I-cache invalidation.
/// 4. `region.entry_fn()` -> obtains C-ABI entry function pointer for `abi_call`.
/// 5. `region.free()` (or `Drop`) -> releases OS mapping and guard pages.
#[derive(Debug)]
pub struct CodeRegion {
    base: *mut u8,
    size: usize,
    alloc_base: *mut u8,
    alloc_size: usize,
    writable: bool,
    executable: bool,
    platform_flags: i32,
}

// Soundness: mutation (`write`, `seal_rx`, `free`) requires `&mut self`, while
// shared `&self` access only reads immutable metadata or invokes sealed RX code.
unsafe impl Send for CodeRegion {}
unsafe impl Sync for CodeRegion {}

impl CodeRegion {
    pub(crate) fn from_raw(
        base: *mut u8,
        size: usize,
        alloc_base: *mut u8,
        alloc_size: usize,
        platform_flags: i32,
    ) -> Self {
        Self {
            base,
            size,
            alloc_base,
            alloc_size,
            writable: true,
            executable: false,
            platform_flags,
        }
    }

    pub(crate) fn base_mut(&mut self) -> *mut u8 {
        self.base
    }

    pub(crate) fn mark_sealed(&mut self) {
        self.writable = false;
        self.executable = true;
    }

    pub(crate) fn take_alloc(&mut self) -> (*mut u8, usize, i32) {
        let out = (self.alloc_base, self.alloc_size, self.platform_flags);
        self.base = ptr::null_mut();
        self.size = 0;
        self.alloc_base = ptr::null_mut();
        self.alloc_size = 0;
        self.writable = false;
        self.executable = false;
        self.platform_flags = 0;
        out
    }

    /// Allocate a page-aligned RW staging region.
    /// When `hint_addr != 0`, requires exact fixed placement without overwriting existing mappings.
    pub fn alloc_rw(hint_addr: usize, size: usize) -> Result<Self, PalError> {
        sys::mem_alloc_rw(hint_addr, size)
    }

    /// Copy verified code bytes into the region while in RW staging mode.
    pub fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), PalError> {
        sys::mem_write(self, offset, bytes)
    }

    /// Transition the region to Read+Execute (non-writable) and invalidate I-cache on AArch64.
    pub fn seal_rx(&mut self) -> Result<(), PalError> {
        sys::mem_seal_rx(self)
    }

    /// Release the underlying OS mapping (idempotent; also invoked automatically on `Drop`).
    pub fn free(&mut self) -> Result<(), PalError> {
        sys::mem_free(self)
    }

    pub fn base(&self) -> *const u8 {
        self.base as *const u8
    }

    pub fn base_addr(&self) -> usize {
        self.base as usize
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn is_writable(&self) -> bool {
        self.writable
    }

    pub fn is_executable(&self) -> bool {
        self.executable
    }

    pub fn has_guard_pages(&self) -> bool {
        (self.platform_flags & REGION_FLAG_GUARDED) != 0
    }

    pub fn platform_flags(&self) -> i32 {
        self.platform_flags
    }

    /// Obtain the C-ABI entry function pointer at offset 0 of a sealed executable region.
    pub fn entry_fn(&self) -> Result<SlotEntryFn, PalError> {
        self.entry_fn_at(0)
    }

    /// Obtain a C-ABI entry function pointer at `offset` inside a sealed executable region.
    /// Sealing does not establish the entry's calling convention or memory contract;
    /// invocation of the returned pointer is unsafe.
    pub fn entry_fn_at(&self, offset: usize) -> Result<SlotEntryFn, PalError> {
        if !self.executable || self.writable || self.base.is_null() {
            return Err(PalError::NotExecutable);
        }
        if offset >= self.size {
            return Err(PalError::OutOfBounds {
                offset,
                len: 1,
                capacity: self.size,
            });
        }
        let ptr = unsafe { (self.base as *const u8).add(offset) };
        Ok(unsafe { std::mem::transmute::<*const u8, SlotEntryFn>(ptr) })
    }
}

impl Drop for CodeRegion {
    fn drop(&mut self) {
        let _ = self.free();
    }
}

/// Page-aligned non-executable data region supporting fixed-address placement and
/// `RW <-> RO` protection transitions (used for read-only `mukoz.link/1` import tables).
#[derive(Debug)]
pub struct DataRegion {
    base: *mut u8,
    size: usize,
    writable: bool,
    platform_flags: i32,
}

unsafe impl Send for DataRegion {}
unsafe impl Sync for DataRegion {}

impl DataRegion {
    pub(crate) fn from_raw(base: *mut u8, size: usize, platform_flags: i32) -> Self {
        Self {
            base,
            size,
            writable: true,
            platform_flags,
        }
    }

    pub(crate) fn base_mut(&mut self) -> *mut u8 {
        self.base
    }

    pub(crate) fn set_writable(&mut self, writable: bool) {
        self.writable = writable;
    }

    pub(crate) fn take_alloc(&mut self) -> (*mut u8, usize, i32) {
        let out = (self.base, self.size, self.platform_flags);
        self.base = ptr::null_mut();
        self.size = 0;
        self.writable = false;
        self.platform_flags = 0;
        out
    }

    /// Allocate a page-aligned RW non-executable data region.
    /// When `hint_addr != 0`, requires exact fixed placement without clobbering existing mappings.
    pub fn alloc_rw(hint_addr: usize, size: usize) -> Result<Self, PalError> {
        sys::data_alloc_rw(hint_addr, size)
    }

    /// Copy bytes into the region while writable (`PROT_READ | PROT_WRITE`).
    pub fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), PalError> {
        sys::data_write(self, offset, bytes)
    }

    /// Transition the region to read-only (`PROT_READ`, strictly non-writable and non-executable).
    pub fn seal_ro(&mut self) -> Result<(), PalError> {
        sys::data_seal_ro(self)
    }

    /// Temporarily restore `PROT_READ | PROT_WRITE` for controlled import-table hot-swap updates.
    pub fn unseal_rw(&mut self) -> Result<(), PalError> {
        sys::data_unseal_rw(self)
    }

    /// Release the underlying OS mapping (idempotent; also invoked automatically on `Drop`).
    pub fn free(&mut self) -> Result<(), PalError> {
        sys::data_free(self)
    }

    pub fn base(&self) -> *const u8 {
        self.base as *const u8
    }

    pub fn base_addr(&self) -> usize {
        self.base as usize
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn is_writable(&self) -> bool {
        self.writable
    }

    pub fn as_slice(&self) -> &[u8] {
        if self.base.is_null() || self.size == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.base as *const u8, self.size) }
        }
    }
}

impl Drop for DataRegion {
    fn drop(&mut self) {
        let _ = self.free();
    }
}

pub mod mem {
    //! `pal_mem` free functions matching `docs/PLATFORM_ABSTRACTION.md`.

    pub use super::{CodeRegion, DataRegion};
    use super::{sys, PalError};

    pub fn page_size() -> usize {
        sys::PAGE_SIZE
    }

    pub fn alloc_rw(hint_addr: usize, size: usize) -> Result<CodeRegion, PalError> {
        CodeRegion::alloc_rw(hint_addr, size)
    }

    pub fn write(region: &mut CodeRegion, offset: usize, bytes: &[u8]) -> Result<(), PalError> {
        region.write(offset, bytes)
    }

    pub fn seal_rx(region: &mut CodeRegion) -> Result<(), PalError> {
        region.seal_rx()
    }

    pub fn free(region: &mut CodeRegion) -> Result<(), PalError> {
        region.free()
    }
}

// ---------------------------------------------------------------------------
// 2. pal_abi — ABI Trampoline & Calling Convention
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
/// Recovery additionally requires non-unwinding native execution: entries must
/// not invoke Rust panic machinery or allocating/locking Rust callbacks while
/// armed. Only the supplied suspended/validated hostcall path provides that
/// host-Rust transition; arbitrary custom Rust tables are not automatically safe.
pub type SlotEntryFn = unsafe extern "C" fn(
    ctx: *mut HostCtx,
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64;

pub mod abi {
    //! `pal_abi` C-ABI trampoline functions.

    use super::{sys, CodeRegion, HostCtx, PalError, SlotEntryFn};

    /// Invoke a peripheral entry point through the platform C-ABI trampoline.
    ///
    /// # Safety
    /// `entry` must point to valid sealed machine code conforming to `SlotEntryFn`,
    /// and `in_ptr`/`out_ptr` must be valid for `in_len`/`out_cap` bytes respectively.
    /// Callers should wrap untrusted invocations in `pal::trap::trap_run`.
    pub unsafe fn abi_call(
        entry: SlotEntryFn,
        ctx: *mut HostCtx,
        in_ptr: *const u8,
        in_len: usize,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> Result<i64, PalError> {
        if in_len > 0 && in_ptr.is_null() {
            return Err(PalError::InvalidArgument("null in_ptr with non-zero in_len"));
        }
        if out_cap > 0 && out_ptr.is_null() {
            return Err(PalError::InvalidArgument(
                "null out_ptr with non-zero out_cap",
            ));
        }
        Ok(sys::abi_call_trampoline(
            entry, ctx, in_ptr, in_len, out_ptr, out_cap,
        ))
    }

    /// Safe-buffer convenience wrapper invoking offset 0 of a sealed `CodeRegion`.
    ///
    /// # Safety
    /// The code in `region` must follow the `SlotEntryFn` calling convention.
    /// Wrap calls in `pal::trap::trap_run` for fault & timeout containment.
    pub unsafe fn call_region(
        region: &CodeRegion,
        ctx: *mut HostCtx,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<i64, PalError> {
        let entry = region.entry_fn()?;
        abi_call(
            entry,
            ctx,
            input.as_ptr(),
            input.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    }
}

// ---------------------------------------------------------------------------
// 3. pal_trap — Fault Containment & Execution Timeout
// ---------------------------------------------------------------------------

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
    pub(crate) fn from_u32(v: u32) -> Self {
        match v {
            1 => TrapKind::Segv,
            2 => TrapKind::Bus,
            3 => TrapKind::Ill,
            4 => TrapKind::Fpe,
            5 => TrapKind::Trap,
            6 => TrapKind::Timeout,
            _ => TrapKind::None,
        }
    }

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

/// Fault diagnostics captured when `trap_run` catches a signal or timeout.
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

/// Configuration for OS-isolated worker execution via [`trap::isolated_call`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedCallConfig {
    /// Required nonzero parent wall-clock watchdog timeout in milliseconds.
    pub timeout_ms: u64,
    /// Hard `RLIMIT_CPU` budget in seconds applied inside the worker child.
    pub cpu_limit_secs: u64,
    /// Maximum output buffer bytes transferred back from the worker child.
    pub max_output_bytes: usize,
    /// Reject execution paths that cannot enter the OS sandbox: Core's in-process
    /// trusted baseline (`TrustedCore::dispatch_isolated`). The PAL worker itself
    /// always fails closed when its sandbox cannot be applied.
    pub require_sandbox: bool,
}

impl IsolatedCallConfig {
    pub(crate) fn validate(&self) -> Result<(), PalError> {
        if self.timeout_ms == 0 {
            return Err(PalError::InvalidArgument("isolated_call requires a nonzero timeout"));
        }
        Ok(())
    }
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

/// Isolation controls actually applied inside the worker child for [`trap::isolated_call`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsolationStatus {
    pub worker_process: bool,
    pub sandbox_mechanism: &'static str,
    pub sandbox_applied: bool,
    pub fds_closed: bool,
    pub rlimits_applied: bool,
}

/// Successful return outcome from [`trap::isolated_call`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedCallOutcome {
    pub status: i64,
    /// The first `status` output bytes (see [`status_output_len`]).
    pub output: Vec<u8>,
    pub isolation: IsolationStatus,
}

/// Length of a slot's result in its output buffer: the first `status` bytes,
/// clamped to `out_cap`; none for a non-positive status.
pub(crate) fn status_output_len(status: i64, out_cap: usize) -> usize {
    usize::try_from(status).map_or(0, |len| len.min(out_cap))
}

pub mod trap {
    //! `pal_trap` synchronous fault & watchdog timeout containment, plus OS-isolated
    //! worker-process execution (`isolated_call`), which production dispatch does not use.

    pub use super::{IsolatedCallConfig, IsolatedCallOutcome, IsolationStatus};
    use super::{PalError, TrapInfo};

    /// Execute `f` under synchronous hardware trap (`SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`/`SIGTRAP`)
    /// and optional watchdog timeout (`timeout_ms > 0`) containment.
    ///
    /// Returns `PalError::Trap` for a recovered guest fault. Nested recovery
    /// is rejected before resource-owning setup. SIGUSR2 is temporarily
    /// unblocked only for the guest, then pending sends are drained and the exact
    /// caller mask is restored.
    /// Entry with any supported synchronous fault signal blocked is rejected.
    ///
    /// # Safety
    /// This is a native guest boundary, NOT a safe arbitrary-Rust closure API.
    /// `f` must not panic/unwind (including hooks/destructors), own resources that
    /// longjmp could abandon, or change signal masks/handlers. Guest callbacks
    /// must suspend recovery before host Rust. SIGUSR2 is reserved to Kervex.
    /// A signal between return and disarm can still discard success (R10a).
    /// Native assembly owns setjmp's landing point; target TLS signal-safety
    /// remains an embedding precondition, not a portable POSIX guarantee.
    /// ```compile_fail
    /// let _: Result<(), _> = kervex::pal::trap::trap_run(100, || panic!("Rust unwind is unsupported"));
    /// ```
    pub unsafe fn trap_run<F, T>(timeout_ms: u64, f: F) -> Result<T, PalError>
    where
        F: FnOnce() -> T,
    {
        super::posix_common::trap_run(timeout_ms, f)
    }

    /// Execute raw peripheral machine code inside an OS-isolated forked worker child
    /// (trap handler, FD closure, removed environment enumeration, rlimits, and Seatbelt
    /// deny-default on `macos-aarch64` or `SECCOMP_MODE_STRICT` on `linux-x86_64`).
    /// The worker marks guest entry on its result pipe; the parent classifies by it.
    ///
    /// - `Ok(Ok(outcome))`: peripheral returned cleanly with `status`, the first `status`
    ///   output bytes, and `isolation` (every control above was applied).
    /// - `Ok(Err(trap))`: after guest entry the peripheral faulted (`SIGILL`/`SIGSEGV`/
    ///   `SIGBUS`/`SIGFPE`/`SIGTRAP`), exceeded `cfg.timeout_ms` (`TrapKind::Timeout`), or
    ///   ended without a valid result frame, contained without affecting the Trusted Core process.
    /// - `Err(pal_err)`: the guest was never entered, fail closed: FD closure, rlimits, trap
    ///   handler or OS sandbox could not be applied (e.g. Seatbelt nested in an outer sandbox),
    ///   or setup faulted or died (`PalError::Io`) or was still running at the deadline
    ///   (`PalError::Timeout`). It never blames, or rolls back, the generation.
    ///
    /// `cfg.timeout_ms` must be nonzero. Workers inherit Core memory: this is fault
    /// containment, not confidentiality, and environment removal is not erasure.
    /// The guest is called with a null `HostCtx`, exactly as verification calls it: the
    /// worker has no hostcalls, and an attempt is a guest fault like any other.
    /// Seatbelt setup and `clearenv` after multithreaded fork can still deadlock; the
    /// deadline bounds waiting, and such a hang is a setup `PalError::Timeout`.
    pub fn isolated_call(
        code_bytes: &[u8],
        input: &[u8],
        out_cap: usize,
        cfg: &IsolatedCallConfig,
    ) -> Result<Result<IsolatedCallOutcome, TrapInfo>, PalError> {
        cfg.validate()?;
        super::posix_common::isolated_call(code_bytes, input, out_cap, cfg)
    }
}

// ---------------------------------------------------------------------------
// 4. pal_proc — Clean Subprocess & Streaming Child Execution
// ---------------------------------------------------------------------------

/// Specification for spawning a subprocess with a clean allowlisted environment,
/// bounded stdout/stderr capture, and deadline enforcement.
#[derive(Debug, Clone)]
pub struct ProcSpec {
    /// Native OS string. A bare name requires PATH in the final child environment;
    /// relative or empty PATH entries use the child's effective working directory.
    /// A slash-bearing selection is resolved in the caller's working directory.
    pub program: std::ffi::OsString,
    pub args: Vec<String>,
    pub working_dir: Option<std::path::PathBuf>,
    /// Ambient environment variable names permitted to pass through (default: `PATH`, `MUKOZ_EMU`).
    pub env_allowlist: Vec<String>,
    /// Explicit environment key-value pairs injected by the caller.
    pub env_extra: Vec<(String, String)>,
    /// Optional bytes written to child stdin (used by `proc_run`).
    pub stdin_data: Option<Vec<u8>>,
    /// Deadline in milliseconds (`0` disables timeout).
    pub timeout_ms: u64,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

impl ProcSpec {
    pub fn new(program: impl Into<std::ffi::OsString>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            working_dir: None,
            env_allowlist: vec!["PATH".to_string(), "MUKOZ_EMU".to_string()],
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

    pub fn working_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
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

/// Captured outcome of a completed `proc_run` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcResult {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

pub mod proc {
    //! `pal_proc` clean subprocess execution and interactive stdio child handles.

    pub use super::posix_common::PalChild;
    pub use super::{ProcResult, ProcSpec};
    use super::{posix_common, PalError};

    /// Run a subprocess to completion with allowlisted env, bounded output capture,
    /// and deadline enforcement.
    pub fn proc_run(spec: &ProcSpec) -> Result<ProcResult, PalError> {
        posix_common::proc_run(spec)
    }
}

// ---------------------------------------------------------------------------
// 5. pal_fs — Crash-Safe Atomic Persistence
// ---------------------------------------------------------------------------

pub mod fs {
    //! `pal_fs` crash-safe atomic write and durable journal append.

    use super::{posix_common, PalError};
    use std::path::Path;

    /// Atomically replace `target_path` with `data` using a sibling temp file,
    /// durable flush (`F_FULLFSYNC` with fallback on macOS, `fsync` on Linux),
    /// atomic `rename`, and parent directory sync.
    pub fn atomic_write(target_path: &Path, data: &[u8]) -> Result<(), PalError> {
        posix_common::atomic_write(target_path, data)
    }

    /// Append `data` to `journal_path` and flush to durable storage.
    pub fn append_sync(journal_path: &Path, data: &[u8]) -> Result<(), PalError> {
        posix_common::append_sync(journal_path, data)
    }
}

/// Top-level convenience re-export of `pal_fs::atomic_write`.
pub fn atomic_write(target_path: &Path, data: &[u8]) -> Result<(), PalError> {
    fs::atomic_write(target_path, data)
}

/// Top-level convenience re-export of `pal_fs::append_sync`.
pub fn append_sync(journal_path: &Path, data: &[u8]) -> Result<(), PalError> {
    fs::append_sync(journal_path, data)
}

// ---------------------------------------------------------------------------
// 6. pal_tty — Minimal TTY raw-mode guard for UTF-8/CJK interactive line editing
// ---------------------------------------------------------------------------

pub mod tty {
    //! Minimal zero-dependency TTY raw-mode helpers (`isatty`, `tcgetattr`/`tcsetattr`).

    use super::{sys, PalError};

    /// Return `true` iff file descriptor `0` (`stdin`) is connected to a TTY.
    pub fn is_stdin_tty() -> bool {
        sys::is_stdin_tty()
    }

    /// RAII guard that disables `ICANON`, `ECHO`, and `ISIG` (control bytes such as
    /// Ctrl-C reach the line reader, with `VMIN = 1`, `VTIME = 0`) and restores the
    /// saved `termios` state on [`Drop`].
    #[derive(Debug)]
    pub struct RawModeGuard {
        orig: sys::Termios,
    }

    impl RawModeGuard {
        /// Enter non-canonical, no-echo TTY mode on stdin if `is_stdin_tty()`.
        /// Returns `Ok(None)` when stdin is not a TTY (pipes, files, tests).
        pub fn enter_raw_mode() -> Result<Option<Self>, PalError> {
            match sys::tty_enter_raw_mode()? {
                Some(orig) => Ok(Some(Self { orig })),
                None => Ok(None),
            }
        }
    }

    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            sys::tty_restore_mode(&self.orig);
        }
    }

    /// Convenience function delegating to [`RawModeGuard::enter_raw_mode`].
    pub fn enter_raw_mode() -> Result<Option<RawModeGuard>, PalError> {
        RawModeGuard::enter_raw_mode()
    }

    /// Columns of the terminal on stdout (`TIOCGWINSZ`), or `None` when stdout is
    /// not a terminal or reports no size.
    pub fn terminal_columns() -> Option<usize> {
        super::posix_common::terminal_columns()
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn trapped<T: fmt::Debug>(result: Result<T, PalError>) -> TrapInfo {
        match result {
            Err(PalError::Trap(info)) => info,
            other => panic!("expected a guest trap, got {other:?}"),
        }
    }

    fn temp_test_dir(tag: &str) -> std::path::PathBuf {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-pal-test-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    /// Machine code for host ISA that writes `in_len` bytes copied from `in_ptr` to `out_ptr`
    /// (up to `out_cap`) with each byte XOR 0x20, or returns `in_len as i64`:
    /// Here: minimal routine returning `in_len + 7` (`x2 + 7` on aarch64, `rdx + 7` on x86-64).
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn code_return_in_len_plus_7() -> &'static [u8] {
        // add x0, x2, #7   -> 0x91001c40
        // ret              -> 0xd65f03c0
        &[0x40, 0x1c, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6]
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn code_return_in_len_plus_7() -> &'static [u8] {
        // lea rax, [rdx + 7] -> 48 8d 42 07
        // ret                -> c3
        &[0x48, 0x8d, 0x42, 0x07, 0xc3]
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn code_illegal_insn() -> &'static [u8] {
        // udf #0 -> 0x0000_0000
        &[0x00, 0x00, 0x00, 0x00]
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn code_illegal_insn() -> &'static [u8] {
        // ud2 -> 0x0f, 0x0b
        &[0x0f, 0x0b]
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn code_null_deref() -> &'static [u8] {
        // mov x9, #0      -> 0xd2800009
        // ldr x0, [x9]    -> 0xf9400120
        // ret             -> 0xd65f03c0
        &[
            0x09, 0x00, 0x80, 0xd2, 0x20, 0x01, 0x40, 0xf9, 0xc0, 0x03, 0x5f, 0xd6,
        ]
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn code_null_deref() -> &'static [u8] {
        // xor rax, rax    -> 48 31 c0
        // mov rax, [rax]  -> 48 8b 00
        // ret             -> c3
        &[0x48, 0x31, 0xc0, 0x48, 0x8b, 0x00, 0xc3]
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn code_infinite_loop() -> &'static [u8] {
        // b . -> 0x1400_0000
        &[0x00, 0x00, 0x00, 0x14]
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn code_infinite_loop() -> &'static [u8] {
        // jmp . -> eb fe
        &[0xeb, 0xfe]
    }

    #[test]
    fn test_pal_target_and_page_size() {
        let info = target_info();
        assert_eq!(info.page_size, page_size());
        assert_eq!(mem::page_size(), page_size());
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            assert_eq!(info.pal_id, "macos-aarch64");
            assert_eq!(info.abi, "apple-arm64");
            assert_eq!(info.page_size, 16 * 1024);
            assert_eq!(info.min_fixed_addr, 0x80_0000_0000);
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            assert_eq!(info.pal_id, "linux-x86_64");
            assert_eq!(info.abi, "sysv-x86_64");
            assert_eq!(info.page_size, 4 * 1024);
            assert_eq!(info.default_code_base, 0x10_0000);
        }
    }

    #[test]
    fn test_pal_mem_wx_lifecycle_and_guards() {
        let mut region = mem::alloc_rw(0, 64).expect("alloc_rw");
        assert_eq!(region.size(), page_size());
        assert!(region.is_writable());
        assert!(!region.is_executable());
        assert!(region.entry_fn().is_err());

        // Write valid code
        mem::write(&mut region, 0, code_return_in_len_plus_7()).expect("write");
        // Out-of-bounds write rejected
        assert!(matches!(
            mem::write(&mut region, page_size(), &[0u8; 4]),
            Err(PalError::OutOfBounds { .. })
        ));

        // Seal RX
        mem::seal_rx(&mut region).expect("seal_rx");
        assert!(!region.is_writable());
        assert!(region.is_executable());

        // Writing after seal violates W^X and must fail
        assert_eq!(mem::write(&mut region, 0, &[0u8; 4]), Err(PalError::NotWritable));

        // Guard page fault test (only when guarded relocatable mapping)
        if region.has_guard_pages() {
            let guard_ptr = region.base().wrapping_add(region.size());
            let res = unsafe { trap::trap_run(0, || {
                #[cfg(target_arch = "aarch64")]
                core::arch::asm!("ldrb wzr, [{addr}]", addr = in(reg) guard_ptr, options(nostack));
                #[cfg(target_arch = "x86_64")]
                core::arch::asm!("mov al, byte ptr [{addr}]", addr = in(reg) guard_ptr, out("al") _, options(nostack));
            }) };
            let trap_info = trapped(res);
            assert!(
                matches!(trap_info.kind, TrapKind::Segv | TrapKind::Bus),
                "expected SEGV or BUS on guard page, got {:?}",
                trap_info
            );
        }

        // Execute sealed code via pal_abi
        let mut ctx = HostCtx::empty();
        let input = b"hello";
        let mut out = [0u8; 16];
        let ret = unsafe { abi::call_region(&region, &mut ctx, input, &mut out) }.expect("call");
        assert_eq!(ret, (input.len() as i64) + 7);

        // Explicit free + idempotent double free
        mem::free(&mut region).expect("free");
        mem::free(&mut region).expect("double free is safe no-op");
    }

    #[test]
    fn test_pal_mem_fixed_address_placement() {
        let info = target_info();
        // Below minimum address must be rejected cleanly
        let low_err = mem::alloc_rw(info.page_size, info.page_size).unwrap_err();
        assert!(matches!(low_err, PalError::AddressBelowMin { .. }));

        // Fixed placement at high guest address (use a distinct high slot to avoid colliding)
        let fixed_addr = info.default_code_base + 16 * info.page_size;
        let mut r1 = mem::alloc_rw(fixed_addr, info.page_size).expect("fixed alloc");
        assert_eq!(r1.base_addr(), fixed_addr);
        mem::write(&mut r1, 0, code_return_in_len_plus_7()).expect("write fixed");
        mem::seal_rx(&mut r1).expect("seal fixed");

        // Second fixed placement at same address must fail without overwriting r1!
        let dup_err = mem::alloc_rw(fixed_addr, info.page_size).unwrap_err();
        assert!(matches!(dup_err, PalError::FixedPlacementFailed { .. }));

        // Verify r1 still executes intact
        let mut ctx = HostCtx::empty();
        let mut out = [0u8; 8];
        let ret = unsafe { abi::call_region(&r1, &mut ctx, b"abc", &mut out) }.expect("call r1");
        assert_eq!(ret, 10);

        mem::free(&mut r1).expect("free fixed");
    }

    #[test]
    fn test_pal_trap_ill_segv_and_timeout() {
        // 1. SIGILL
        let mut ill_region = mem::alloc_rw(0, 64).expect("alloc ill");
        ill_region.write(0, code_illegal_insn()).expect("write ill");
        ill_region.seal_rx().expect("seal ill");

        for _ in 0..3 {
            let mut ctx = HostCtx::empty();
            let mut out = [0u8; 8];
            let err = trapped(unsafe { trap::trap_run(500, || {
                abi::call_region(&ill_region, &mut ctx, b"", &mut out)
            }) });
            assert_eq!(err.kind, TrapKind::Ill);
            assert_ne!(err.fault_pc, 0);
        }

        // 2. SIGSEGV / SIGBUS
        let mut segv_region = mem::alloc_rw(0, 64).expect("alloc segv");
        segv_region.write(0, code_null_deref()).expect("write segv");
        segv_region.seal_rx().expect("seal segv");

        for _ in 0..3 {
            let mut ctx = HostCtx::empty();
            let mut out = [0u8; 8];
            let err = trapped(unsafe { trap::trap_run(500, || {
                abi::call_region(&segv_region, &mut ctx, b"", &mut out)
            }) });
            assert!(
                matches!(err.kind, TrapKind::Segv | TrapKind::Bus),
                "expected Segv or Bus, got {:?}",
                err
            );
            assert_eq!(err.fault_addr, 0);
            assert_ne!(err.fault_pc, 0);
        }

        // 3. Timeout on infinite loop
        let mut loop_region = mem::alloc_rw(0, 64).expect("alloc loop");
        loop_region
            .write(0, code_infinite_loop())
            .expect("write loop");
        loop_region.seal_rx().expect("seal loop");

        let mut ctx = HostCtx::empty();
        let mut out = [0u8; 8];
        let err = trapped(unsafe { trap::trap_run(60, || {
            abi::call_region(&loop_region, &mut ctx, b"", &mut out)
        }) });
        assert_eq!(err.kind, TrapKind::Timeout);

        // 4. Concurrent multi-threaded trap containment
        let ill_shared = std::sync::Arc::new(ill_region);
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let r = std::sync::Arc::clone(&ill_shared);
                std::thread::spawn(move || {
                    let mut c = HostCtx::empty();
                    let mut b = [0u8; 4];
                    let e = trapped(unsafe { trap::trap_run(200, || {
                        abi::call_region(&r, &mut c, b"", &mut b)
                    }) });
                    assert_eq!(e.kind, TrapKind::Ill);
                })
            })
            .collect();
        for h in handles {
            h.join().expect("worker thread joined cleanly");
        }
    }

    /// Without SME the guest's `smstart` itself is an illegal instruction.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn core_leaves_sme_streaming_mode_after_every_guest_end() {
        // A failure kills the process with SIGILL: observe it in a probe process.
        if !probe_child("pal::tests::core_leaves_sme_streaming_mode_after_every_guest_end", |_| None) {
            return;
        }
        let simd = || {
            let lanes: u64;
            unsafe { core::arch::asm!("movi v0.16b, #1", "addv b0, v0.16b", "fmov {:w}, s0", out(reg) lanes, out("v0") _) };
            lanes
        };
        const SMSTART: [u8; 4] = 0xd503_477f_u32.to_le_bytes(); // SM and ZA
        let guest = |tail: [u8; 4]| {
            let mut region = mem::alloc_rw(0, 64).unwrap();
            region.write(0, &[SMSTART, tail].concat()).unwrap();
            region.seal_rx().unwrap();
            let (mut ctx, mut out) = (HostCtx::empty(), [0u8; 8]);
            unsafe { trap::trap_run(0, || abi::call_region(&region, &mut ctx, b"", &mut out).map(drop)) }
        };
        let ended = [
            ("normal return", guest(0xd65f_03c0_u32.to_le_bytes()).and_then(|r| r)), // ret
            ("signal recovery", guest(0_u32.to_le_bytes()).and_then(|r| r)),         // udf #0
            ("hostcall deadline recovery", unsafe { trap::trap_run(50, || {
                core::arch::asm!(".inst 0xd503477f");
                run_hostcall(|| {
                    std::hint::black_box(simd()); // Core code before any watchdog signal
                    std::thread::sleep(std::time::Duration::from_millis(200));
                });
            }) }),
        ];
        for (end, result) in ended {
            assert!(matches!(result, Ok(()) | Err(PalError::Trap(_))), "{end}: {result:?}");
            assert_eq!(simd(), 16, "{end}: Advanced SIMD in Core code after the guest");
        }
    }

    #[test]
    fn test_pal_proc_env_isolation_bounds_and_timeout() {
        // Ambient secret should NOT leak to child when not allowlisted.
        std::env::set_var("KERVEX_TEST_SECRET_ENV", "supersecret");

        let spec = ProcSpec::new("/bin/sh")
            .args(["-c", "printf 'SECRET=%s|EXTRA=%s' \"$KERVEX_TEST_SECRET_ENV\" \"$KERVEX_EXTRA\""])
            .env("KERVEX_EXTRA", "ok")
            .timeout_ms(5_000);
        let res = proc::proc_run(&spec).expect("proc_run env");
        assert_eq!(res.exit_code, Some(0));
        assert!(!res.timed_out);
        assert_eq!(String::from_utf8_lossy(&res.stdout), "SECRET=|EXTRA=ok");

        // Output truncation bound test
        let cap_spec = ProcSpec::new("/bin/sh")
            .args(["-c", "printf '0123456789abcdef'"])
            .max_stdout_bytes(8)
            .timeout_ms(5_000);
        let cap_res = proc::proc_run(&cap_spec).expect("proc_run cap");
        assert_eq!(cap_res.exit_code, Some(0));
        assert_eq!(cap_res.stdout, b"01234567");
        assert!(cap_res.stdout_truncated);

        // Timeout test
        let slow_spec = ProcSpec::new("/bin/sh")
            .args(["-c", "sleep 5"])
            .timeout_ms(80);
        let slow_res = proc::proc_run(&slow_spec).expect("proc_run timeout");
        assert!(slow_res.timed_out);
    }

    #[test]
    fn proc_descendants_do_not_outlive_their_owner() {
        extern "C" { fn kill(pid: i32, sig: i32) -> i32; }
        let gone = |pid: i32| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while unsafe { kill(pid, 0) } == 0 {
                if std::time::Instant::now() >= deadline {
                    unsafe { kill(pid, 9) };
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            true
        };
        let pid_of = |out: &[u8]| String::from_utf8_lossy(out).trim().parse::<i32>().unwrap();
        let grandchild = ["-c", "sleep 30 & echo $!; wait"];

        let timed_out = proc::proc_run(&ProcSpec::new("/bin/sh").args(grandchild).timeout_ms(300)).unwrap();
        assert!(timed_out.timed_out);
        assert!(gone(pid_of(&timed_out.stdout)), "a deadline must kill the whole group");

        // Without a deadline, a descendant holding stdout must not block forever.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(proc::proc_run(&ProcSpec::new("/bin/sh").args(["-c", "sleep 30 & echo $!"])));
        });
        let exited = rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("proc_run must return once the leader exits").unwrap();
        assert_eq!(exited.exit_code, Some(0));
        assert!(gone(pid_of(&exited.stdout)), "reaping the leader must kill its group");

        for drop_only in [false, true] {
            let mut child = PalChild::spawn(&ProcSpec::new("/bin/sh").args(grandchild)).unwrap();
            let pid = pid_of(child.read_line_timeout(2_000, 64).unwrap().unwrap().as_bytes());
            if !drop_only { child.kill().unwrap(); }
            drop(child);
            assert!(gone(pid), "PalChild kill/drop must kill the whole group");
        }
    }

    #[test]
    fn pal_child_status_stays_available_after_the_reap() {
        let mut child = PalChild::spawn(&ProcSpec::new("/bin/sh").args(["-c", "exit 3"])).unwrap();
        assert_eq!(child.wait_timeout(5_000), Ok(Some(3)));
        // The reaped PID may already name another process: never wait on it again.
        assert_eq!(child.try_wait(), Ok(Some(3)));
        child.kill().unwrap();
        assert_eq!(child.wait_timeout(0), Ok(Some(3)));
    }

    #[test]
    fn test_pal_child_interactive_stdio() {
        let spec = ProcSpec::new("/bin/sh")
            .args([
                "-c",
                "while IFS= read -r line; do printf 'echo:%s\\n' \"$line\"; done",
            ]);
        let mut child = PalChild::spawn(&spec).expect("spawn PalChild");
        child.write_line("hello-jsonrpc").expect("write line 1");
        let l1 = child
            .read_line_timeout(2_000, 4096)
            .expect("read line 1")
            .expect("some line 1");
        assert_eq!(l1, "echo:hello-jsonrpc");

        child.write_line("second-frame").expect("write line 2");
        let l2 = child
            .read_line_timeout(2_000, 4096)
            .expect("read line 2")
            .expect("some line 2");
        assert_eq!(l2, "echo:second-frame");

        child.close_stdin();
        let eof = child.read_line_timeout(2_000, 4096).expect("read eof");
        assert_eq!(eof, None);
        let code = child.wait_timeout(2_000).expect("wait child");
        assert_eq!(code, Some(0));
    }

    #[test]
    fn test_pal_fs_atomic_write_and_append_sync() {
        let dir = temp_test_dir("fs");
        let manifest = dir.join("manifest.json");
        fs::atomic_write(&manifest, b"{\"gen\":1}\n").expect("atomic_write 1");
        assert_eq!(std::fs::read(&manifest).unwrap(), b"{\"gen\":1}\n");

        fs::atomic_write(&manifest, b"{\"gen\":2}\n").expect("atomic_write 2");
        assert_eq!(std::fs::read(&manifest).unwrap(), b"{\"gen\":2}\n");

        let journal = dir.join("audit.jsonl");
        fs::append_sync(&journal, b"{\"event\":\"staged\"}\n").expect("append 1");
        fs::append_sync(&journal, b"{\"event\":\"activated\"}\n").expect("append 2");
        assert_eq!(
            std::fs::read(&journal).unwrap(),
            b"{\"event\":\"staged\"}\n{\"event\":\"activated\"}\n"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_pal_proc_run_guards_creation() {
        if !probe_child("pal::tests::darwin_pal_proc_run_guards_creation", |_| None) { return; }
        assert_one_guarded_creation(|| {
            assert_eq!(proc::proc_run(&ProcSpec::new("/usr/bin/true")).unwrap().exit_code, Some(0));
        });
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_pal_child_guards_creation() {
        if !probe_child("pal::tests::darwin_pal_child_guards_creation", |_| None) { return; }
        assert_one_guarded_creation(|| {
            let _child = PalChild::spawn(&ProcSpec::new("/usr/bin/true")).unwrap();
        });
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_isolated_fork_guards_creation() {
        if !probe_child("pal::tests::darwin_isolated_fork_guards_creation", |_| None) { return; }
        assert_one_guarded_creation(|| {
            let outcome = trap::isolated_call(code_return_in_len_plus_7(), b"", 8, &IsolatedCallConfig::default()).unwrap().unwrap();
            assert_eq!(outcome.status, 7);
        });
    }

    #[test]
    fn test_pal_trap_isolated_call_ok_and_fault_containment() {
        let cfg = IsolatedCallConfig::default();

        // 1. Valid native routine inside isolated worker process
        let outcome = trap::isolated_call(code_return_in_len_plus_7(), b"kervex", 16, &cfg)
            .expect("isolated_call setup ok")
            .expect("valid routine should succeed");
        assert_eq!(outcome.status, 13); // 6 + 7
        assert_eq!(outcome.output.len(), 13, "output is the first `status` bytes");
        assert!(outcome.isolation.worker_process);
        assert!(outcome.isolation.sandbox_applied);
        assert!(outcome.isolation.fds_closed);
        assert!(outcome.isolation.rlimits_applied);
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        assert_eq!(outcome.isolation.sandbox_mechanism, "seatbelt_deny_default");
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        assert_eq!(outcome.isolation.sandbox_mechanism, "seccomp_strict");
        let clamped = trap::isolated_call(code_return_in_len_plus_7(), b"kervex", 8, &cfg)
            .expect("isolated_call setup ok")
            .expect("valid routine should succeed");
        assert_eq!((clamped.status, clamped.output.len()), (13, 8), "output is clamped to out_cap");

        // 2. SIGILL contained cleanly in worker child
        let ill = trap::isolated_call(code_illegal_insn(), b"", 8, &cfg)
            .expect("isolated_call setup ok")
            .expect_err("SIGILL must be contained");
        assert_eq!(ill.kind, TrapKind::Ill);
        assert_ne!(ill.fault_pc, 0);

        // 3. SIGSEGV / SIGBUS contained cleanly in worker child
        let segv = trap::isolated_call(code_null_deref(), b"", 8, &cfg)
            .expect("isolated_call setup ok")
            .expect_err("null deref must be contained");
        assert!(matches!(segv.kind, TrapKind::Segv | TrapKind::Bus));
        assert_eq!(segv.fault_addr, 0);
        assert_ne!(segv.fault_pc, 0);

        // 4. Infinite loop killed by parent watchdog -> TrapKind::Timeout
        let short_cfg = IsolatedCallConfig {
            timeout_ms: 80,
            ..IsolatedCallConfig::default()
        };
        let to = trap::isolated_call(code_infinite_loop(), b"", 8, &short_cfg)
            .expect("isolated_call setup ok")
            .expect_err("infinite loop must time out");
        assert_eq!(to.kind, TrapKind::Timeout);
    }

    #[test]
    fn isolated_cpu_limit_exhaustion_is_a_timeout() {
        let cfg = IsolatedCallConfig { timeout_ms: 20_000, cpu_limit_secs: 1, ..IsolatedCallConfig::default() };
        let start = std::time::Instant::now();
        let trap = trap::isolated_call(code_infinite_loop(), b"", 8, &cfg).unwrap().unwrap_err();
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "the CPU limit, not the parent deadline, must end it");
        assert_eq!(trap.kind, TrapKind::Timeout);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn isolated_call_fails_closed_when_sandbox_cannot_be_entered() {
        // Sandboxes this process permanently: run alone.
        if !probe_child("pal::tests::isolated_call_fails_closed_when_sandbox_cannot_be_entered", |_| None) {
            return;
        }
        extern "C" {
            fn sandbox_init(profile: *const std::ffi::c_char, flags: u64, err: *mut *mut std::ffi::c_char) -> i32;
        }
        let mut err = ptr::null_mut();
        let outer = unsafe { sandbox_init(c"(version 1)(allow default)".as_ptr(), 0, &mut err) };
        assert_eq!(outer, 0, "outer sandbox must apply");
        // Seatbelt cannot be re-entered: the worker must refuse to run the guest.
        let result = trap::isolated_call(code_return_in_len_plus_7(), b"", 8, &IsolatedCallConfig::default());
        assert!(
            matches!(result, Err(PalError::OsError { op: "isolated_sandbox_init", .. })),
            "{result:?}"
        );
    }

    #[test]
    fn host_fault_chains_to_previous_handler_and_keeps_guest_recovery() {
        // Installs process-wide handlers before the trap runtime: run alone.
        if !probe_child("pal::tests::host_fault_chains_to_previous_handler_and_keeps_guest_recovery", |_| None) {
            return;
        }
        static CHAINED: AtomicU64 = AtomicU64::new(0);
        extern "C" fn previous(_: i32) {
            CHAINED.fetch_add(1, Ordering::SeqCst);
        }
        extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
            fn raise(sig: i32) -> i32;
        }
        const SIGTRAP: i32 = 5;
        unsafe { signal(SIGTRAP, previous as *const () as usize) };
        assert_eq!(unsafe { trap::trap_run(0, || 1) }, Ok(1), "installs Kervex over `previous`");
        assert_eq!(unsafe { raise(SIGTRAP) }, 0);
        assert_eq!(CHAINED.load(Ordering::SeqCst), 1, "a host fault must reach the previous handler");
        for _ in 0..2 {
            let trap = trapped(unsafe { trap::trap_run::<_, ()>(0, || {
                #[cfg(target_arch = "aarch64")]
                core::arch::asm!("brk #0", options(noreturn));
                #[cfg(target_arch = "x86_64")]
                core::arch::asm!("int3", options(noreturn));
            }) });
            assert_eq!(trap.kind, TrapKind::Trap, "guest faults must still be contained");
        }
        assert_eq!(CHAINED.load(Ordering::SeqCst), 1, "guest faults must not be chained");
    }

    #[test]
    fn ignored_signals_sent_by_a_process_stay_ignored() {
        // Installs process-wide dispositions before the trap runtime: run alone.
        if !probe_child("pal::tests::ignored_signals_sent_by_a_process_stay_ignored", |_| None) {
            return;
        }
        extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
            fn raise(sig: i32) -> i32;
            fn kill(pid: i32, sig: i32) -> i32;
        }
        const SIG_IGN: usize = 1;
        const SENT: [i32; 2] = [5, 8]; // SIGTRAP, SIGFPE
        for sig in SENT {
            unsafe { signal(sig, SIG_IGN) };
        }
        assert_eq!(unsafe { trap::trap_run(0, || 1) }, Ok(1), "installs Kervex over SIG_IGN");
        for sig in SENT {
            assert_eq!(unsafe { raise(sig) }, 0);
            assert_eq!(unsafe { kill(std::process::id() as i32, sig) }, 0);
        }
        std::thread::sleep(std::time::Duration::from_millis(100)); // process-directed delivery
        let trap = trapped(unsafe { trap::trap_run::<_, ()>(0, || {
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("brk #0", options(noreturn));
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("int3", options(noreturn));
        }) });
        assert_eq!(trap.kind, TrapKind::Trap, "guest faults must still be contained");
    }

    #[test]
    fn signals_sent_during_a_guest_are_not_guest_outcomes() {
        // Installs process-wide dispositions before the trap runtime: run alone.
        if !probe_child("pal::tests::signals_sent_during_a_guest_are_not_guest_outcomes", |_| None) {
            return;
        }
        use std::sync::atomic::AtomicBool;
        use std::time::{Duration, Instant};
        static CHAINED: AtomicU64 = AtomicU64::new(0);
        static SENT: AtomicBool = AtomicBool::new(false);
        extern "C" fn previous(_: i32) {
            CHAINED.fetch_add(1, Ordering::SeqCst);
        }
        extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
        }
        const SIGTRAP: i32 = 5;
        const SIGFPE: i32 = 8;
        unsafe {
            signal(SIGTRAP, previous as *const () as usize);
            signal(SIGFPE, 1); // SIG_IGN
        }
        let guest_thread = unsafe { sys::pthread_self() } as usize;
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            for sig in [SIGTRAP, SIGFPE] {
                assert_eq!(unsafe { sys::pthread_kill(guest_thread as _, sig) }, 0);
            }
            SENT.store(true, Ordering::SeqCst);
        });
        let result = unsafe { trap::trap_run(5_000, || {
            while !SENT.load(Ordering::SeqCst) { core::hint::spin_loop() }
            let settle = Instant::now();
            while settle.elapsed() < Duration::from_millis(50) {}
            7
        }) };
        sender.join().unwrap();
        assert_eq!(result, Ok(7), "a signal another thread sent is not a guest fault");
        assert_eq!(CHAINED.load(Ordering::SeqCst), 1, "it gets the disposition it had without Kervex");
        // Kervex's own watchdog signal stays a guest timeout.
        let spin = trapped(unsafe { trap::trap_run::<_, ()>(50, || loop { core::hint::spin_loop() }) });
        assert_eq!(spin.kind, TrapKind::Timeout);
    }

    /// What Rust's stack-overflow handler does for a fault outside a guard page.
    extern "C" fn reset_to_default(sig: i32) {
        extern "C" { fn signal(sig: i32, handler: usize) -> usize; }
        unsafe { signal(sig, 0) };
    }

    fn guest_brk() -> Result<(), PalError> {
        unsafe { trap::trap_run::<_, ()>(0, || {
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("brk #0", options(noreturn));
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("int3", options(noreturn));
        }) }
    }

    #[test]
    fn a_chained_handler_that_resets_its_disposition_cannot_disarm_recovery() {
        // Installs process-wide dispositions before the trap runtime: run alone.
        if !probe_child("pal::tests::a_chained_handler_that_resets_its_disposition_cannot_disarm_recovery", |_| None) {
            return;
        }
        extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
            fn raise(sig: i32) -> i32;
        }
        const SIGTRAP: i32 = 5;
        unsafe { signal(SIGTRAP, reset_to_default as *const () as usize) };
        assert_eq!(unsafe { trap::trap_run(0, || 1) }, Ok(1), "installs Kervex over `reset_to_default`");
        assert_eq!(unsafe { raise(SIGTRAP) }, 0, "a sent signal is chained and swallowed");
        for _ in 0..2 {
            assert_eq!(trapped(guest_brk()).kind, TrapKind::Trap, "guest faults must still be contained");
        }
        // The reported case: Linux tells a sent SIGSEGV apart and chains it to
        // Rust's real stack-overflow handler.
        #[cfg(target_os = "linux")]
        {
            assert_eq!(unsafe { raise(11) }, 0);
            let segv = trapped(unsafe { trap::trap_run::<_, ()>(0, || {
                core::arch::asm!("xor eax, eax", "mov eax, [rax]", options(noreturn));
            }) });
            assert_eq!(segv.kind, TrapKind::Segv, "guest faults must still be contained");
        }
    }

    #[test]
    fn a_host_fault_its_chained_handler_gives_up_on_terminates() {
        // Kervex's handler must not be reinstalled under a real fault: the
        // fault would recur forever (or, after int3, the host would run on).
        if !probe_child_signal("pal::tests::a_host_fault_its_chained_handler_gives_up_on_terminates", 5) {
            return;
        }
        extern "C" { fn signal(sig: i32, handler: usize) -> usize; }
        unsafe { signal(5, reset_to_default as *const () as usize) };
        assert_eq!(unsafe { trap::trap_run(0, || 1) }, Ok(1), "installs Kervex over `reset_to_default`");
        #[cfg(target_arch = "aarch64")]
        unsafe { core::arch::asm!("brk #0") };
        #[cfg(target_arch = "x86_64")]
        unsafe { core::arch::asm!("int3") };
        panic!("a host SIGTRAP must terminate");
    }

    #[test]
    fn only_kervex_watchdog_signal_is_a_guest_timeout() {
        // Installs a process-wide disposition before the trap runtime: run alone.
        if !probe_child("pal::tests::only_kervex_watchdog_signal_is_a_guest_timeout", |_| None) {
            return;
        }
        use std::sync::atomic::AtomicBool;
        use std::time::{Duration, Instant};
        static CHAINED: AtomicU64 = AtomicU64::new(0);
        static SENT: AtomicBool = AtomicBool::new(false);
        extern "C" fn previous(_: i32) {
            CHAINED.fetch_add(1, Ordering::SeqCst);
        }
        extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
            fn kill(pid: i32, sig: i32) -> i32;
            fn getppid() -> i32;
            fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
            fn _exit(status: i32) -> !;
        }
        unsafe { signal(sys::SIGUSR2, previous as *const () as usize) };
        let guest = |timeout_ms| unsafe { trap::trap_run(timeout_ms, || {
            while !SENT.load(Ordering::SeqCst) { core::hint::spin_loop() }
            let settle = Instant::now();
            while settle.elapsed() < Duration::from_millis(50) {}
            7
        }) };
        let guest_thread = unsafe { sys::pthread_self() } as usize;
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(unsafe { sys::pthread_kill(guest_thread as _, sys::SIGUSR2) }, 0);
            SENT.store(true, Ordering::SeqCst);
        });
        assert_eq!(guest(5_000), Ok(7), "before the deadline no SIGUSR2 is a timeout");
        sender.join().unwrap();
        assert_eq!(CHAINED.load(Ordering::SeqCst), 1, "it gets the disposition it had without Kervex");

        SENT.store(false, Ordering::SeqCst);
        let sender = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            let pid = unsafe { fork_test_child() };
            if pid == 0 {
                unsafe { kill(getppid(), sys::SIGUSR2); _exit(0) }
            }
            assert!(pid > 0);
            assert_eq!(unsafe { waitpid(pid, &mut 0, 0) }, pid);
            SENT.store(true, Ordering::SeqCst);
        });
        assert_eq!(guest(0), Ok(7), "without a deadline no SIGUSR2 is a timeout");
        sender.join().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2); // process-directed: any thread
        while CHAINED.load(Ordering::SeqCst) < 2 && Instant::now() < deadline { std::thread::yield_now() }
        assert_eq!(CHAINED.load(Ordering::SeqCst), 2, "it gets the disposition it had without Kervex");

        let spin = trapped(unsafe { trap::trap_run::<_, ()>(50, || loop { core::hint::spin_loop() }) });
        assert_eq!(spin.kind, TrapKind::Timeout, "Kervex's own watchdog signal stays a guest timeout");
    }

    /// Kernel `siginfo` values of faults (which still terminate under a previous
    /// SIG_IGN) and of sent signals (which stay ignored).
    #[test]
    fn sent_signals_are_told_apart_from_faults() {
        let info = |code: i32, pid: i32| {
            let mut raw = [0u8; 128];
            raw[sys::SIGINFO_SI_CODE_OFFSET..][..4].copy_from_slice(&code.to_ne_bytes());
            raw[sys::SIGINFO_SI_PID_OFFSET..][..4].copy_from_slice(&pid.to_ne_bytes());
            raw
        };
        let sent = |sig: i32, code: i32, pid: i32| unsafe { sys::sent_by_process(sig, info(code, pid).as_ptr().cast()) };
        #[cfg(target_os = "macos")]
        {
            // Observed on XNU arm64: brk, kill/raise of SIGTRAP and SIGFPE, udf.
            assert!(!sent(5, 0, 0) && sent(5, 0, 4242) && sent(8, 0, 0));
            assert!(!sent(8, 1, 0) && !sent(4, 2, 0) && !sent(11, 2, 0));
        }
        #[cfg(target_os = "linux")]
        {
            // TRAP_BRKPT, SI_KERNEL (int3), FPE_INTDIV; SI_USER, SI_QUEUE, SI_TKILL.
            assert!(!sent(5, 1, 0) && !sent(5, 0x80, 0) && !sent(8, 1, 0));
            assert!(sent(5, 0, 4242) && sent(8, -1, 4242) && sent(5, -6, 4242));
        }
    }

    #[test]
    fn recovered_faults_keep_alt_stack_for_guest_with_corrupt_stack() {
        // A failure kills the process: observe it in a dedicated probe process.
        if !probe_child("pal::tests::recovered_faults_keep_alt_stack_for_guest_with_corrupt_stack", |_| None) {
            return;
        }
        for _ in 0..3 {
            let trap = trapped(unsafe { trap::trap_run::<_, ()>(0, || {
                #[cfg(target_arch = "aarch64")]
                core::arch::asm!("mov x9, #0", "mov sp, x9", "udf #0", options(noreturn));
                #[cfg(target_arch = "x86_64")]
                core::arch::asm!("xor esp, esp", "ud2", options(noreturn));
            }) });
            assert_eq!(trap.kind, TrapKind::Ill);
        }
    }

    #[test]
    fn test_pal_tty_raw_mode_guard_on_non_tty_or_tty() {
        // Under cargo test stdin is normally not a TTY; either way enter_raw_mode must
        // succeed cleanly and restore terminal state on drop without panicking.
        let guard = tty::enter_raw_mode().expect("enter_raw_mode");
        assert_eq!(guard.is_some(), tty::is_stdin_tty());
        drop(guard);
    }

    #[test]
    fn raw_mode_clears_isig_and_restores_original_termios() {
        extern "C" {
            fn tcgetattr(fd: i32, term: *mut sys::Termios) -> i32;
        }
        if !posix_common::probe_child("pal::tests::raw_mode_clears_isig_and_restores_original_termios", |command| {
            let (master, slave) = open_test_pty().unwrap();
            command.stdin(slave);
            Some(master)
        }) {
            return;
        }
        let read = || {
            let mut value = std::mem::MaybeUninit::<sys::Termios>::uninit();
            assert_eq!(unsafe { tcgetattr(0, value.as_mut_ptr()) }, 0);
            unsafe { value.assume_init() }
        };
        let before = read();
        let guard = tty::enter_raw_mode().unwrap().unwrap();
        let raw = read();
        #[cfg(target_os = "macos")]
        let mask = 0x188;
        #[cfg(target_os = "linux")]
        let mask = 0xb;
        assert_eq!(raw.c_lflag & mask, 0, "ISIG/ICANON/ECHO must all be clear");
        drop(guard);
        let restored = read();
        // Darwin sets kernel-managed PENDIN when restoring canonical mode; it
        // describes reprocessing pending input, not a changed user raw-mode flag.
        #[cfg(target_os = "macos")]
        let kernel_pending = 0x2000_0000;
        #[cfg(target_os = "linux")]
        let kernel_pending = 0;
        assert_eq!(restored.c_lflag & !kernel_pending, before.c_lflag & !kernel_pending);
        assert_eq!(restored.c_iflag, before.c_iflag);
        assert_eq!(restored.c_oflag, before.c_oflag);
        assert_eq!(restored.c_cflag, before.c_cflag);
        assert_eq!(restored.c_cc, before.c_cc);
        assert_eq!(restored.c_ispeed, before.c_ispeed);
        assert_eq!(restored.c_ospeed, before.c_ospeed);
    }

    #[test]
    fn test_pal_mem_data_region_fixed_ro_and_unseal() {
        let info = target_info();
        let fixed_addr = info.default_code_base + 32 * info.page_size;
        let mut data = DataRegion::alloc_rw(fixed_addr, info.page_size).expect("alloc data");
        assert_eq!(data.base_addr(), fixed_addr);
        assert!(data.is_writable());

        data.write(0, &0x1122_3344_5566_7788u64.to_le_bytes())
            .expect("write data");
        data.seal_ro().expect("seal_ro");
        assert!(!data.is_writable());
        assert_eq!(
            &data.as_slice()[..8],
            &0x1122_3344_5566_7788u64.to_le_bytes()
        );
        assert_eq!(data.write(0, &[0u8; 8]), Err(PalError::NotWritable));

        // Hardware write to RO page must fault cleanly under pal_trap
        let ro_ptr = data.base() as *mut u8;
        let trap = trapped(unsafe { trap::trap_run(0, || {
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("strb wzr, [{addr}]", addr = in(reg) ro_ptr, options(nostack));
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("mov byte ptr [{addr}], 0", addr = in(reg) ro_ptr, options(nostack));
        }) });
        assert!(matches!(trap.kind, TrapKind::Segv | TrapKind::Bus));

        // Controlled unseal -> rewrite -> reseal works cleanly
        data.unseal_rw().expect("unseal_rw");
        assert!(data.is_writable());
        data.write(0, &0xaabb_ccdd_eeff_0011u64.to_le_bytes())
            .expect("rewrite data");
        data.seal_ro().expect("reseal_ro");
        assert_eq!(
            &data.as_slice()[..8],
            &0xaabb_ccdd_eeff_0011u64.to_le_bytes()
        );

        data.free().expect("free data");
        data.free().expect("double free data is safe");
    }
}
