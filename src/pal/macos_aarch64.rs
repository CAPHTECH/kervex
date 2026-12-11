//! `macos-aarch64` (`apple-arm64`) Platform Abstraction Layer backend.
//!
//! Key invariants (per `docs/PLATFORM_ABSTRACTION.md` and `mukoz` ADR-26/27):
//! - Page size: **16 KiB** (`0x4000`).
//! - Fixed guest mappings: **`>= 0x80_0000_0000`** (above macOS 4 GiB `__PAGEZERO`),
//!   allocated via `mach_vm_allocate(..., VM_FLAGS_FIXED)` to avoid `MAP_FIXED` clobbering.
//! - Default ad-hoc `W^X`: `RW -> mprotect(RX) -> sys_icache_invalidate`.
//! - Optional Hardened Runtime `MAP_JIT` path gated behind Cargo feature `macos-hardened-jit`.
//! - `pal_trap`: `SA_SIGINFO | SA_ONSTACK` on a 128 KiB per-thread `sigaltstack` +
//!   `sigsetjmp`/`siglongjmp` + per-thread watchdog via `pthread_kill(..., SIGUSR2)`.
//! - `pal_fs`: `fcntl(fd, F_FULLFSYNC)` with `fsync` fallback + parent directory sync.

use std::ffi::{c_char, c_void, CString};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

#[cfg(not(feature = "macos-hardened-jit"))]
use super::REGION_FLAG_GUARDED;
use super::{
    CodeRegion, DataRegion, HostCtx, PalError, PalTargetInfo, SlotEntryFn, TrapKind,
    REGION_FLAG_MACH_VM, REGION_FLAG_MAP_JIT,
};

pub const PAGE_SIZE: usize = 16 * 1024; // 0x4000 (16 KiB)
pub const MIN_FIXED_ADDR: usize = 0x80_0000_0000;
pub const DEFAULT_CODE_BASE: usize = 0x80_0010_0000;

pub const TARGET_INFO: PalTargetInfo = PalTargetInfo {
    pal_id: "macos-aarch64",
    mukoz_routine_target: "aarch64/raw/apple-arm64/none",
    mukoz_process_target: "aarch64/macho/apple-arm64/darwin",
    abi: "apple-arm64",
    page_size: PAGE_SIZE,
    min_fixed_addr: MIN_FIXED_ADDR,
    default_code_base: DEFAULT_CODE_BASE,
};

// Constants verified against macOS arm64 SDK headers.
pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 35;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const O_NONBLOCK: i32 = 0x4;
pub type NfdsT = u32;

const F_FULLFSYNC: i32 = 51;
const F_SETFD: i32 = 2;
const FD_CLOEXEC: i32 = 1;
const O_RDONLY: i32 = 0;
const O_DIRECTORY: i32 = 0x10_0000;
const O_CLOEXEC: i32 = 0x100_0000;

pub(crate) const RLIMIT_CPU: i32 = 0;
const RLIMIT_FSIZE: i32 = 1;
const RLIMIT_CORE: i32 = 4;
const PROC_PIDLISTFDS: i32 = 1;

const TTY_ICANON: u64 = 0x100;
const TTY_ECHO: u64 = 0x8;
const TTY_ISIG: u64 = 0x80;
const TTY_VMIN: usize = 16;
const TTY_VTIME: usize = 17;
const TCSANOW: i32 = 0;
pub(crate) const TIOCGWINSZ: std::ffi::c_ulong = 0x4008_7468;

#[cfg(not(feature = "macos-hardened-jit"))]
const PROT_NONE: i32 = 0x0;
const PROT_READ: i32 = 0x1;
const PROT_WRITE: i32 = 0x2;
const PROT_EXEC: i32 = 0x4;

const MAP_PRIVATE: i32 = 0x0002;
const MAP_ANON: i32 = 0x1000;
#[cfg(feature = "macos-hardened-jit")]
const MAP_JIT: i32 = 0x0800;

const VM_FLAGS_FIXED: i32 = 0;
const KERN_SUCCESS: i32 = 0;

const SIGILL: i32 = 4;
const SIGTRAP: i32 = 5;
const SIGFPE: i32 = 8;
const SIGBUS: i32 = 10;
const SIGSEGV: i32 = 11;
const SIGALRM: i32 = 14;
pub(crate) const SIGUSR2: i32 = 31;
pub(crate) const FAULT_SIGNALS: [i32; 5] = [SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP];

const SA_ONSTACK: i32 = 0x0001;
const SA_SIGINFO: i32 = 0x0040;
const SS_DISABLE: i32 = 0x0004;

// Offsets verified against macOS arm64 SDK:
//   siginfo_t.si_addr = 24
//   ucontext_t.uc_mcontext = 48
//   __darwin_mcontext64.__ss = 16
//   __darwin_arm_thread_state64.__pc = 256
const SIGINFO_SI_ADDR_OFFSET: usize = 24;
pub(crate) const SIGINFO_SI_CODE_OFFSET: usize = 8;
pub(crate) const SIGINFO_SI_PID_OFFSET: usize = 12;
const UCONTEXT_MCONTEXT_OFFSET: usize = 48;
const MCONTEXT_SS_PC_OFFSET: usize = 16 + 256;

type MachPort = u32;
type PthreadT = usize;
pub(crate) type PthreadKey = usize;
pub(crate) type SigSet = u32;
pub(crate) const SIG_BLOCK: i32 = 1;
pub(crate) const SIG_UNBLOCK: i32 = 2;
pub(crate) const SIG_SETMASK: i32 = 3;

// sizeof(sigjmp_buf) == 196 on macOS arm64; 200 bytes (8-byte aligned) safely holds it.
type SigJmpBuf = [u64; 25];

#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction {
    sa_sigaction: usize,
    sa_mask: SigSet,
    sa_flags: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct StackT {
    ss_sp: *mut c_void,
    ss_size: usize,
    ss_flags: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RLimit {
    rlim_cur: u64,
    rlim_max: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcFdInfo {
    proc_fd: i32,
    proc_fdtype: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Termios {
    pub c_iflag: u64,
    pub c_oflag: u64,
    pub c_cflag: u64,
    pub c_lflag: u64,
    pub c_cc: [u8; 20],
    pub c_ispeed: u64,
    pub c_ospeed: u64,
}

const _: () = assert!(std::mem::size_of::<Termios>() == 72);

extern "C" {
    static mach_task_self_: MachPort;

    fn __error() -> *mut i32;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
    fn munmap(addr: *mut c_void, len: usize) -> i32;

    fn mach_vm_allocate(target: MachPort, address: *mut u64, size: u64, flags: i32) -> i32;
    fn mach_vm_deallocate(target: MachPort, address: u64, size: u64) -> i32;

    fn sys_icache_invalidate(start: *mut c_void, len: usize);

    #[cfg(feature = "macos-hardened-jit")]
    fn pthread_jit_write_protect_np(enabled: i32);

    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn fsync(fd: i32) -> i32;
    fn open(path: *const c_char, oflag: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn _exit(status: i32) -> !;
    fn syscall(number: i32, ...) -> i32;
    fn getpid() -> i32;
    fn setrlimit(resource: i32, rlp: *const RLimit) -> i32;
    fn sysctlbyname(name: *const c_char, old: *mut c_void, oldlen: *mut usize, new: *mut c_void, newlen: usize) -> i32;
    fn proc_pidinfo(
        pid: i32,
        flavor: i32,
        arg: u64,
        buffer: *mut c_void,
        buffersize: i32,
    ) -> i32;
    fn _NSGetEnviron() -> *mut *mut *mut c_char;
    fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> i32;
    fn sandbox_free_error(errorbuf: *mut c_char);
    fn isatty(fd: i32) -> i32;
    fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
    fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;

    fn sigaction(sig: i32, act: *const SigAction, oact: *mut SigAction) -> i32;
    fn sigaltstack(ss: *const StackT, oss: *mut StackT) -> i32;
    pub(crate) fn siglongjmp(env: *mut SigJmpBuf, val: i32) -> !;
    pub(crate) fn pthread_sigmask(how: i32, set: *const SigSet, old: *mut SigSet) -> i32;
    pub(crate) fn sigemptyset(set: *mut SigSet) -> i32;
    pub(crate) fn sigaddset(set: *mut SigSet, sig: i32) -> i32;
    pub(crate) fn sigdelset(set: *mut SigSet, sig: i32) -> i32;
    pub(crate) fn sigismember(set: *const SigSet, sig: i32) -> i32;
    pub(crate) fn sigpending(set: *mut SigSet) -> i32;
    pub(crate) fn kervex_trap_boundary(env: *mut SigJmpBuf, invoke: unsafe extern "C" fn(*mut c_void), context: *mut c_void) -> i32;

    pub(crate) fn pthread_self() -> PthreadT;
    pub(crate) fn pthread_kill(thread: PthreadT, sig: i32) -> i32;
    pub(crate) fn pthread_key_create(
        key: *mut PthreadKey,
        destructor: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> i32;
    pub(crate) fn pthread_setspecific(key: PthreadKey, value: *const c_void) -> i32;
    pub(crate) fn pthread_getspecific(key: PthreadKey) -> *mut c_void;
}

// Only this native frame returns twice. Rust resource owners stay above it;
// callback frames may be abandoned only under trap_run's non-unwinding contract.
// savemask=0: Darwin's mask-restoring longjmp uses sigprocmask, which XNU applies
// to every thread of the process; recovery restores the caller mask itself.
core::arch::global_asm!(
    ".text", ".p2align 2", ".globl _kervex_trap_boundary",
    "_kervex_trap_boundary:",
    "stp x29, x30, [sp, #-32]!", "stp x19, x20, [sp, #16]",
    "mov x29, sp", "mov x19, x1", "mov x20, x2", "mov w1, #0",
    "bl _sigsetjmp", "cbnz w0, 2f", "mov x0, x20", "blr x19", "mov w0, #0",
    "2:", "ldp x19, x20, [sp, #16]", "ldp x29, x30, [sp], #32", "ret",
);

#[inline]
pub fn last_errno() -> i32 {
    unsafe { *__error() }
}

fn round_up_page(size: usize) -> Result<usize, PalError> {
    let min_size = size.max(1);
    let rem = min_size % PAGE_SIZE;
    if rem == 0 {
        Ok(min_size)
    } else {
        min_size
            .checked_add(PAGE_SIZE - rem)
            .ok_or(PalError::InvalidArgument("size overflow"))
    }
}

// ---------------------------------------------------------------------------
// pal_mem
// ---------------------------------------------------------------------------

pub fn mem_alloc_rw(hint_addr: usize, size: usize) -> Result<CodeRegion, PalError> {
    let usable_size = round_up_page(size)?;

    if hint_addr != 0 {
        if hint_addr < MIN_FIXED_ADDR {
            return Err(PalError::AddressBelowMin {
                addr: hint_addr,
                min: MIN_FIXED_ADDR,
            });
        }
        if !hint_addr.is_multiple_of(PAGE_SIZE) {
            return Err(PalError::InvalidArgument(
                "hint_addr must be aligned to 16 KiB page size on macos-aarch64",
            ));
        }

        let mut addr = hint_addr as u64;
        let kr = unsafe {
            mach_vm_allocate(
                mach_task_self_,
                &mut addr,
                usable_size as u64,
                VM_FLAGS_FIXED,
            )
        };
        if kr != KERN_SUCCESS {
            return Err(PalError::FixedPlacementFailed {
                addr: hint_addr,
                code: kr,
            });
        }

        let base = addr as *mut u8;
        let rc = unsafe { mprotect(base as *mut c_void, usable_size, PROT_READ | PROT_WRITE) };
        if rc != 0 {
            let errno = last_errno();
            unsafe {
                let _ = mach_vm_deallocate(mach_task_self_, addr, usable_size as u64);
            }
            return Err(PalError::OsError {
                op: "mprotect(RW)",
                errno,
            });
        }

        return Ok(CodeRegion::from_raw(
            base,
            usable_size,
            base,
            usable_size,
            REGION_FLAG_MACH_VM,
        ));
    }

    #[cfg(feature = "macos-hardened-jit")]
    {
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                usable_size,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANON | MAP_JIT,
                -1,
                0,
            )
        };
        if ptr == usize::MAX as *mut c_void {
            return Err(PalError::OsError {
                op: "mmap(MAP_JIT)",
                errno: last_errno(),
            });
        }
        // Keep thread in execute (write-protected) mode except during explicit write calls.
        unsafe { pthread_jit_write_protect_np(1) };
        Ok(CodeRegion::from_raw(
            ptr as *mut u8,
            usable_size,
            ptr as *mut u8,
            usable_size,
            REGION_FLAG_MAP_JIT,
        ))
    }

    #[cfg(not(feature = "macos-hardened-jit"))]
    {
        // Default ad-hoc path: allocate [guard | RW usable pages | guard] with 16 KiB pages.
        let total = usable_size
            .checked_add(2 * PAGE_SIZE)
            .ok_or(PalError::InvalidArgument("guarded allocation size overflow"))?;
        let raw = unsafe {
            mmap(
                ptr::null_mut(),
                total,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANON,
                -1,
                0,
            )
        };
        if raw == usize::MAX as *mut c_void {
            return Err(PalError::OsError {
                op: "mmap(PROT_NONE)",
                errno: last_errno(),
            });
        }

        let base = unsafe { (raw as *mut u8).add(PAGE_SIZE) };
        let rc = unsafe { mprotect(base as *mut c_void, usable_size, PROT_READ | PROT_WRITE) };
        if rc != 0 {
            let errno = last_errno();
            unsafe {
                let _ = munmap(raw, total);
            }
            return Err(PalError::OsError {
                op: "mprotect(RW)",
                errno,
            });
        }

        Ok(CodeRegion::from_raw(
            base,
            usable_size,
            raw as *mut u8,
            total,
            REGION_FLAG_GUARDED,
        ))
    }
}

pub fn mem_write(region: &mut CodeRegion, offset: usize, bytes: &[u8]) -> Result<(), PalError> {
    if !region.is_writable() || region.is_executable() {
        return Err(PalError::NotWritable);
    }
    let end = offset
        .checked_add(bytes.len())
        .ok_or(PalError::OutOfBounds {
            offset,
            len: bytes.len(),
            capacity: region.size(),
        })?;
    if end > region.size() {
        return Err(PalError::OutOfBounds {
            offset,
            len: bytes.len(),
            capacity: region.size(),
        });
    }
    if bytes.is_empty() {
        return Ok(());
    }

    #[cfg(feature = "macos-hardened-jit")]
    let is_jit = (region.platform_flags() & REGION_FLAG_MAP_JIT) != 0;

    #[cfg(feature = "macos-hardened-jit")]
    if is_jit {
        unsafe { pthread_jit_write_protect_np(0) };
    }

    unsafe {
        let dst = region.base_mut().add(offset);
        ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
    }

    #[cfg(feature = "macos-hardened-jit")]
    if is_jit {
        unsafe { pthread_jit_write_protect_np(1) };
    }

    Ok(())
}

pub fn mem_seal_rx(region: &mut CodeRegion) -> Result<(), PalError> {
    if !region.is_writable() || region.is_executable() {
        return Err(PalError::NotWritable);
    }
    let base = region.base_mut();
    if base.is_null() {
        return Err(PalError::InvalidArgument("cannot seal freed region"));
    }

    if (region.platform_flags() & REGION_FLAG_MAP_JIT) != 0 {
        #[cfg(feature = "macos-hardened-jit")]
        unsafe {
            pthread_jit_write_protect_np(1);
        }
    } else {
        let rc = unsafe { mprotect(base as *mut c_void, region.size(), PROT_READ | PROT_EXEC) };
        if rc != 0 {
            return Err(PalError::OsError {
                op: "mprotect(RX)",
                errno: last_errno(),
            });
        }
    }

    // Required on AArch64 split I/D caches after writing code bytes.
    unsafe {
        sys_icache_invalidate(base as *mut c_void, region.size());
    }

    region.mark_sealed();
    Ok(())
}

pub fn mem_free(region: &mut CodeRegion) -> Result<(), PalError> {
    let (alloc_base, alloc_size, flags) = region.take_alloc();
    if alloc_base.is_null() || alloc_size == 0 {
        return Ok(());
    }

    if (flags & REGION_FLAG_MACH_VM) != 0 {
        let kr = unsafe { mach_vm_deallocate(mach_task_self_, alloc_base as u64, alloc_size as u64) };
        if kr != KERN_SUCCESS {
            return Err(PalError::MachError {
                op: "mach_vm_deallocate",
                kern_return: kr,
            });
        }
    } else {
        let rc = unsafe { munmap(alloc_base as *mut c_void, alloc_size) };
        if rc != 0 {
            return Err(PalError::OsError {
                op: "munmap",
                errno: last_errno(),
            });
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// pal_mem DataRegion (fixed-address RW <-> RO non-executable mapping)
// ---------------------------------------------------------------------------

pub fn data_alloc_rw(hint_addr: usize, size: usize) -> Result<DataRegion, PalError> {
    let usable_size = round_up_page(size)?;

    if hint_addr != 0 {
        if hint_addr < MIN_FIXED_ADDR {
            return Err(PalError::AddressBelowMin {
                addr: hint_addr,
                min: MIN_FIXED_ADDR,
            });
        }
        if !hint_addr.is_multiple_of(PAGE_SIZE) {
            return Err(PalError::InvalidArgument(
                "hint_addr must be aligned to 16 KiB page size on macos-aarch64",
            ));
        }

        let mut addr = hint_addr as u64;
        let kr = unsafe {
            mach_vm_allocate(
                mach_task_self_,
                &mut addr,
                usable_size as u64,
                VM_FLAGS_FIXED,
            )
        };
        if kr != KERN_SUCCESS {
            return Err(PalError::FixedPlacementFailed {
                addr: hint_addr,
                code: kr,
            });
        }

        let base = addr as *mut u8;
        let rc = unsafe { mprotect(base as *mut c_void, usable_size, PROT_READ | PROT_WRITE) };
        if rc != 0 {
            let errno = last_errno();
            unsafe {
                let _ = mach_vm_deallocate(mach_task_self_, addr, usable_size as u64);
            }
            return Err(PalError::OsError {
                op: "mprotect(RW)",
                errno,
            });
        }

        return Ok(DataRegion::from_raw(base, usable_size, REGION_FLAG_MACH_VM));
    }

    let raw = unsafe {
        mmap(
            ptr::null_mut(),
            usable_size,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANON,
            -1,
            0,
        )
    };
    if raw == usize::MAX as *mut c_void {
        return Err(PalError::OsError {
            op: "mmap(RW)",
            errno: last_errno(),
        });
    }
    Ok(DataRegion::from_raw(raw as *mut u8, usable_size, 0))
}

pub fn data_write(region: &mut DataRegion, offset: usize, bytes: &[u8]) -> Result<(), PalError> {
    if !region.is_writable() {
        return Err(PalError::NotWritable);
    }
    let end = offset
        .checked_add(bytes.len())
        .ok_or(PalError::OutOfBounds {
            offset,
            len: bytes.len(),
            capacity: region.size(),
        })?;
    if end > region.size() {
        return Err(PalError::OutOfBounds {
            offset,
            len: bytes.len(),
            capacity: region.size(),
        });
    }
    if bytes.is_empty() {
        return Ok(());
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), region.base_mut().add(offset), bytes.len());
    }
    Ok(())
}

pub fn data_seal_ro(region: &mut DataRegion) -> Result<(), PalError> {
    let base = region.base_mut();
    if base.is_null() {
        return Err(PalError::InvalidArgument("cannot seal freed data region"));
    }
    let rc = unsafe { mprotect(base as *mut c_void, region.size(), PROT_READ) };
    if rc != 0 {
        return Err(PalError::OsError {
            op: "mprotect(RO)",
            errno: last_errno(),
        });
    }
    region.set_writable(false);
    Ok(())
}

pub fn data_unseal_rw(region: &mut DataRegion) -> Result<(), PalError> {
    let base = region.base_mut();
    if base.is_null() {
        return Err(PalError::InvalidArgument("cannot unseal freed data region"));
    }
    let rc = unsafe { mprotect(base as *mut c_void, region.size(), PROT_READ | PROT_WRITE) };
    if rc != 0 {
        return Err(PalError::OsError {
            op: "mprotect(RW)",
            errno: last_errno(),
        });
    }
    region.set_writable(true);
    Ok(())
}

pub fn data_free(region: &mut DataRegion) -> Result<(), PalError> {
    let (base, size, flags) = region.take_alloc();
    if base.is_null() || size == 0 {
        return Ok(());
    }
    if (flags & REGION_FLAG_MACH_VM) != 0 {
        let kr = unsafe { mach_vm_deallocate(mach_task_self_, base as u64, size as u64) };
        if kr != KERN_SUCCESS {
            return Err(PalError::MachError {
                op: "mach_vm_deallocate",
                kern_return: kr,
            });
        }
    } else {
        let rc = unsafe { munmap(base as *mut c_void, size) };
        if rc != 0 {
            return Err(PalError::OsError {
                op: "munmap",
                errno: last_errno(),
            });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// pal_abi
// ---------------------------------------------------------------------------

/// `apple-arm64` C-ABI trampoline (`x0..x4` -> `x0`, 16-byte `sp`, `x18` reserved by ABI).
#[inline(never)]
pub unsafe fn abi_call_trampoline(
    entry: SlotEntryFn,
    ctx: *mut HostCtx,
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    compiler_fence(Ordering::SeqCst);
    leave_streaming_mode(); // detects SME before the guest can enter streaming mode
    let ret = entry(ctx, in_ptr, in_len, out_ptr, out_cap);
    leave_streaming_mode();
    compiler_fence(Ordering::SeqCst);
    ret
}

// ---------------------------------------------------------------------------
// pal_trap
// ---------------------------------------------------------------------------

/// Install `handler` (`SA_SIGINFO | SA_ONSTACK`) for `sig`. Returns the previous
/// disposition as `(handler, uses SA_SIGINFO)`, or `None` if `sigaction` failed.
pub(crate) unsafe fn set_handler(sig: i32, handler: usize) -> Option<(usize, bool)> {
    let act = SigAction {
        sa_sigaction: handler,
        sa_mask: 0,
        sa_flags: SA_SIGINFO | SA_ONSTACK,
    };
    let mut old = act;
    (sigaction(sig, &act, &mut old) == 0)
        .then_some((old.sa_sigaction, old.sa_flags & SA_SIGINFO != 0))
}

/// The calling thread's floating-point control state (`FPCR`: rounding mode,
/// flush-to-zero, default NaN, trap enables). Neither `setjmp` nor signal
/// recovery restores it.
#[inline(always)]
pub(crate) fn fp_control() -> u64 {
    let value: u64;
    unsafe { core::arch::asm!("mrs {}, fpcr", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}

#[inline(always)]
pub(crate) unsafe fn set_fp_control(value: u64) {
    core::arch::asm!("msr fpcr, {}", in(reg) value, options(nomem, nostack, preserves_flags));
}

/// Leave SME streaming mode and turn ZA off (`smstop`): a guest can enter them
/// with `smstart`, and Advanced SIMD in Core code is illegal in streaming mode.
/// XNU keeps them across signal delivery and does not restore them on
/// `sigreturn`. The first call reads `hw.optional.arm.FEAT_SME` (`smstop` is
/// undefined without SME); it must come before any guest can enter streaming
/// mode, and outside a signal handler.
pub(crate) fn leave_streaming_mode() {
    static HAS_SME: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        let (mut value, mut len) = (0i32, std::mem::size_of::<i32>());
        let rc = unsafe {
            sysctlbyname(c"hw.optional.arm.FEAT_SME".as_ptr(), (&raw mut value).cast(), &mut len, ptr::null_mut(), 0)
        };
        rc == 0 && value == 1
    });
    if *HAS_SME {
        // Leaving streaming mode zeroes the vector registers.
        unsafe {
            core::arch::asm!(
                ".inst 0xd503467f", clobber_abi("C"),
                out("v8") _, out("v9") _, out("v10") _, out("v11") _,
                out("v12") _, out("v13") _, out("v14") _, out("v15") _,
                options(nomem, nostack),
            );
        }
    }
}

/// Install (`Some`) or disable (`None`) the calling thread's alternate signal stack.
pub(crate) unsafe fn set_alt_stack(stack: Option<(*mut u8, usize)>) -> bool {
    let (sp, size) = stack.unwrap_or((ptr::null_mut(), 0));
    let ss = StackT {
        ss_sp: sp.cast(),
        ss_size: size,
        ss_flags: if stack.is_some() { 0 } else { SS_DISABLE },
    };
    sigaltstack(&ss, ptr::null_mut()) == 0
}

/// Clear the calling thread's "on alternate stack" flag after leaving a handler by
/// longjmp. XNU records it per thread and clears it only in sigreturn, so without
/// this the next guest fault would be delivered on the (possibly corrupt) guest
/// stack. This is the per-thread call libc longjmp makes (`_sigunaltstack`).
pub(crate) fn leave_alt_stack() {
    const SYS_SIGRETURN: i32 = 184;
    const UC_RESET_ALT_STACK: i32 = 0x8000_0000_u32 as i32;
    if unsafe { syscall(SYS_SIGRETURN, ptr::null_mut::<c_void>(), UC_RESET_ALT_STACK, 0) } != 0 {
        std::process::abort(); // later guest faults could no longer be contained
    }
}

pub(crate) fn signal_to_trap_kind(sig: i32) -> TrapKind {
    match sig {
        SIGSEGV => TrapKind::Segv,
        SIGBUS => TrapKind::Bus,
        SIGILL => TrapKind::Ill,
        SIGFPE => TrapKind::Fpe,
        SIGTRAP => TrapKind::Trap,
        SIGUSR2 | SIGALRM | 24 /* SIGXCPU */ => TrapKind::Timeout,
        _ => TrapKind::None,
    }
}

/// Whether a process or thread sent `sig` (kill, raise, pthread_kill) rather than
/// a fault of the interrupted instruction. XNU reports only the sender's pid for
/// SIGTRAP and a zero code for a sent SIGFPE; it fills a sent SIGILL, SIGBUS or
/// SIGSEGV with fault codes, so those cannot be told apart and count as faults.
pub(crate) unsafe fn sent_by_process(sig: i32, info: *const c_void) -> bool {
    let field = |offset: usize| ptr::read_unaligned((info as *const u8).add(offset) as *const i32);
    match sig {
        SIGTRAP => field(SIGINFO_SI_PID_OFFSET) != 0,
        SIGFPE => field(SIGINFO_SI_CODE_OFFSET) == 0,
        _ => false,
    }
}

pub(crate) unsafe fn extract_fault_addr(sig: i32, info: *const c_void) -> usize {
    if sig == SIGUSR2 || info.is_null() {
        return 0;
    }
    let ptr = (info as *const u8).add(SIGINFO_SI_ADDR_OFFSET) as *const usize;
    ptr::read_unaligned(ptr)
}

pub(crate) unsafe fn extract_fault_pc(ucontext: *const c_void) -> usize {
    if ucontext.is_null() {
        return 0;
    }
    let mctx_ptr_addr = (ucontext as *const u8).add(UCONTEXT_MCONTEXT_OFFSET) as *const *const u8;
    let mctx = ptr::read_unaligned(mctx_ptr_addr);
    if mctx.is_null() {
        return 0;
    }
    let pc_ptr = mctx.add(MCONTEXT_SS_PC_OFFSET) as *const u64;
    ptr::read_unaligned(pc_ptr) as usize
}

// ---------------------------------------------------------------------------
// pal_fs helpers
// ---------------------------------------------------------------------------

pub fn sync_fd(fd: i32) -> Result<(), PalError> {
    // Prefer F_FULLFSYNC on macOS for true non-volatile flush; fallback to fsync
    // on filesystems where F_FULLFSYNC is unsupported.
    let rc = unsafe { fcntl(fd, F_FULLFSYNC) };
    if rc == 0 {
        return Ok(());
    }
    let fsync_rc = unsafe { fsync(fd) };
    if fsync_rc == 0 {
        Ok(())
    } else {
        Err(PalError::OsError {
            op: "fsync",
            errno: last_errno(),
        })
    }
}

pub fn sync_parent_dir(path: &Path) -> Result<(), PalError> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let cpath = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| PalError::InvalidArgument("directory path contains NUL byte"))?;
    let fd = unsafe { open(cpath.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if fd < 0 {
        return Err(PalError::OsError {
            op: "open(parent dir)",
            errno: last_errno(),
        });
    }
    let res = sync_fd(fd);
    unsafe {
        let _ = close(fd);
    }
    res
}

// ---------------------------------------------------------------------------
// pal_trap::isolated_call — worker primitives (shared flow in posix_common)
// ---------------------------------------------------------------------------

pub(crate) const SANDBOX_MECHANISM: &str = "seatbelt_deny_default";

pub(crate) unsafe fn raw_sys_exit(code: usize) -> ! { _exit(code as i32) }

/// Close every descriptor except `keep_fd`, re-listing until only `keep_fd`
/// remains: any descriptor count fits a fixed buffer without allocating after fork.
pub(crate) unsafe fn child_close_fds_except(keep_fd: i32) -> bool {
    let mut buf = [ProcFdInfo {
        proc_fd: 0,
        proc_fdtype: 0,
    }; 256];
    loop {
        let size = std::mem::size_of_val(&buf) as i32;
        let n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, buf.as_mut_ptr().cast(), size);
        if n <= 0 {
            return false;
        }
        let listed = &buf[..n as usize / std::mem::size_of::<ProcFdInfo>()];
        let mut closed_any = false;
        for info in listed.iter().filter(|info| info.proc_fd != keep_fd) {
            if close(info.proc_fd) != 0 {
                return false;
            }
            closed_any = true;
        }
        if !closed_any {
            return true;
        }
    }
}

/// Worker limits besides `RLIMIT_CPU` as `(resource, soft, hard)`.
/// `RLIMIT_AS` returns EINVAL on macOS.
pub(crate) const WORKER_RLIMITS: &[(i32, u64, u64)] = &[(RLIMIT_FSIZE, 16 << 20, 16 << 20), (RLIMIT_CORE, 0, 0)];

pub(crate) unsafe fn set_rlimit(resource: i32, soft: u64, hard: u64) -> bool {
    setrlimit(resource, &RLimit { rlim_cur: soft, rlim_max: hard }) == 0
}

pub(crate) unsafe fn child_scrub_env() {
    static mut EMPTY_ENV: [*mut c_char; 1] = [ptr::null_mut()];
    let env_ptr = _NSGetEnviron();
    if !env_ptr.is_null() {
        *env_ptr = (&raw mut EMPTY_ENV) as *mut *mut c_char;
    }
}

/// Enter the Seatbelt deny-default profile; `Err(errno)` if it was not applied.
pub(crate) unsafe fn child_enter_sandbox() -> Result<(), i32> {
    let mut err_buf: *mut c_char = ptr::null_mut();
    let rc = sandbox_init(c"(version 1)(deny default)".as_ptr(), 0, &mut err_buf);
    let errno = last_errno();
    if !err_buf.is_null() {
        sandbox_free_error(err_buf);
    }
    if rc == 0 { Ok(()) } else { Err(errno) }
}

/// Darwin lacks `pipe2`: set CLOEXEC immediately; cooperating launches are
/// excluded from this window by the process-creation boundary.
pub(crate) fn isolated_pipe() -> Result<(i32, i32), PalError> {
    let mut fds = [-1i32; 2];
    if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
        return Err(PalError::OsError {
            op: "pipe(isolated_call)",
            errno: last_errno(),
        });
    }
    if fds.iter().any(|&fd| unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } < 0) {
        let errno = last_errno();
        unsafe { close(fds[0]); close(fds[1]); }
        return Err(PalError::OsError { op: "fcntl(CLOEXEC isolated pipe)", errno });
    }
    Ok((fds[0], fds[1]))
}

// ---------------------------------------------------------------------------
// pal_tty — Minimal raw-mode TTY helpers for UTF-8/CJK interactive line editing
// ---------------------------------------------------------------------------

pub fn is_stdin_tty() -> bool {
    unsafe { isatty(0) == 1 }
}

pub(crate) fn tty_enter_raw_mode() -> Result<Option<Termios>, PalError> {
    if !is_stdin_tty() {
        return Ok(None);
    }
    let mut orig = MaybeUninit::<Termios>::zeroed();
    if unsafe { tcgetattr(0, orig.as_mut_ptr()) } != 0 {
        return Err(PalError::OsError {
            op: "tcgetattr",
            errno: last_errno(),
        });
    }
    let orig = unsafe { orig.assume_init() };
    let mut raw = orig;
    raw.c_lflag &= !(TTY_ICANON | TTY_ECHO | TTY_ISIG);
    raw.c_cc[TTY_VMIN] = 1;
    raw.c_cc[TTY_VTIME] = 0;

    if unsafe { tcsetattr(0, TCSANOW, &raw) } != 0 {
        return Err(PalError::OsError {
            op: "tcsetattr(raw)",
            errno: last_errno(),
        });
    }
    Ok(Some(orig))
}

pub(crate) fn tty_restore_mode(orig: &Termios) {
    unsafe {
        let _ = tcsetattr(0, TCSANOW, orig);
    }
}

#[cfg(test)]
mod isolation_tests {
    use super::*;
    use super::super::posix_common::raw_write_all;
    extern "C" {
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn getrlimit(resource: i32, limit: *mut RLimit) -> i32;
        fn dup(fd: i32) -> i32;
        fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    }
    const RLIMIT_NOFILE: i32 = 8;
    const F_GETFD: i32 = 1;

    #[test]
    fn darwin_close_fds_closes_more_than_one_listing_buffer() {
        let (read_fd, write_fd) = isolated_pipe().unwrap(); // actual production constructor
        let pid = unsafe { super::super::fork_test_child() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe {
                // More descriptors than both the listing buffer and the old 1024 cap.
                let mut limit = RLimit { rlim_cur: 0, rlim_max: 0 };
                let mut ready = getrlimit(RLIMIT_NOFILE, &mut limit) == 0;
                limit.rlim_cur = limit.rlim_max.min(4096);
                ready &= setrlimit(RLIMIT_NOFILE, &limit) == 0;
                let mut highest = write_fd;
                for _ in 0..1100 {
                    let fd = dup(write_fd);
                    ready &= fd >= 0;
                    highest = highest.max(fd);
                }
                let closed = child_close_fds_except(write_fd);
                let only_pipe = (0..=highest).all(|fd| (fcntl(fd, F_GETFD) != -1) == (fd == write_fd));
                raw_write_all(write_fd, &[u8::from(ready && closed && only_pipe)]);
                _exit(0);
            }
        }
        unsafe { close(write_fd) };
        let mut report = [0u8; 1];
        let n = unsafe { read(read_fd, report.as_mut_ptr().cast(), 1) };
        let mut status = 0;
        assert_eq!(unsafe { waitpid(pid, &mut status, 0) }, pid);
        unsafe { close(read_fd) };
        assert_eq!((n, report, status), (1, [1], 0));
    }
}
