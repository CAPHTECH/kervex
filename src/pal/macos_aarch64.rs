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

use std::cell::UnsafeCell;
use std::ffi::{c_char, c_void, CString};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{compiler_fence, AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Once};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[cfg(not(feature = "macos-hardened-jit"))]
use super::REGION_FLAG_GUARDED;
use super::posix_common::{
    encode_isolated_ok_header, encode_isolated_setup_err_header, encode_isolated_trap_header,
    isolated_parent_wait, raw_write_all, ISO_FLAG_FDS_CLOSED, ISO_FLAG_RLIMITS_APPLIED,
    ISO_FLAG_SANDBOX_APPLIED,
};
use super::{
    CodeRegion, DataRegion, HostCtx, IsolatedCallConfig, IsolatedCallOutcome, PalError,
    PalTargetInfo, SlotEntryFn, TrapInfo, TrapKind, REGION_FLAG_MACH_VM, REGION_FLAG_MAP_JIT,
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

const RLIMIT_CPU: i32 = 0;
const RLIMIT_FSIZE: i32 = 1;
const RLIMIT_CORE: i32 = 4;
const PROC_PIDLISTFDS: i32 = 1;

const TTY_ICANON: u64 = 0x100;
const TTY_ECHO: u64 = 0x8;
const TTY_ISIG: u64 = 0x80;
const TTY_VMIN: usize = 16;
const TTY_VTIME: usize = 17;
const TCSANOW: i32 = 0;

const PROT_NONE_ALL: i32 = 0x0;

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
const SIGUSR2: i32 = 31;

const SA_ONSTACK: i32 = 0x0001;
const SA_SIGINFO: i32 = 0x0040;
const SS_DISABLE: i32 = 0x0004;
const SIG_DFL: usize = 0;
const ALT_STACK_SIZE: usize = 128 * 1024; // SIGSTKSZ on macOS arm64

// Offsets verified against macOS arm64 SDK:
//   siginfo_t.si_addr = 24
//   ucontext_t.uc_mcontext = 48
//   __darwin_mcontext64.__ss = 16
//   __darwin_arm_thread_state64.__pc = 256
const SIGINFO_SI_ADDR_OFFSET: usize = 24;
const UCONTEXT_MCONTEXT_OFFSET: usize = 48;
const MCONTEXT_SS_PC_OFFSET: usize = 16 + 256;

type MachPort = u32;
type PthreadT = usize;
type PthreadKey = usize;
type SigSet = u32;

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
    fn fork() -> i32;
    fn _exit(status: i32) -> !;
    fn getpid() -> i32;
    fn setrlimit(resource: i32, rlp: *const RLimit) -> i32;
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
    fn sigsetjmp(env: *mut SigJmpBuf, savemask: i32) -> i32;
    fn siglongjmp(env: *mut SigJmpBuf, val: i32) -> !;

    fn pthread_self() -> PthreadT;
    fn pthread_kill(thread: PthreadT, sig: i32) -> i32;
    fn pthread_key_create(
        key: *mut PthreadKey,
        destructor: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> i32;
    fn pthread_setspecific(key: PthreadKey, value: *const c_void) -> i32;
    fn pthread_getspecific(key: PthreadKey) -> *mut c_void;
}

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
    let ret = entry(ctx, in_ptr, in_len, out_ptr, out_cap);
    compiler_fence(Ordering::SeqCst);
    ret
}

// ---------------------------------------------------------------------------
// pal_trap
// ---------------------------------------------------------------------------

static TRAP_INIT: Once = Once::new();
static TRAP_TLS_KEY: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
struct TrapFrame {
    jmp_buf: SigJmpBuf,
    active: AtomicBool,
    trap_kind: AtomicU32,
    fault_addr: AtomicUsize,
    fault_pc: AtomicUsize,
    prev: *mut TrapFrame,
}

struct AltStackGuard {
    buf: *mut u8,
    len: usize,
}

impl AltStackGuard {
    fn install() -> Self {
        let mut v = vec![0u8; ALT_STACK_SIZE].into_boxed_slice();
        let ptr = v.as_mut_ptr();
        let len = v.len();
        std::mem::forget(v);

        let ss = StackT {
            ss_sp: ptr as *mut c_void,
            ss_size: len,
            ss_flags: 0,
        };
        let rc = unsafe { sigaltstack(&ss, ptr::null_mut()) };
        debug_assert_eq!(rc, 0, "sigaltstack install failed");
        Self { buf: ptr, len }
    }
}

impl Drop for AltStackGuard {
    fn drop(&mut self) {
        let ss = StackT {
            ss_sp: ptr::null_mut(),
            ss_size: 0,
            ss_flags: SS_DISABLE,
        };
        unsafe {
            let _ = sigaltstack(&ss, ptr::null_mut());
            let slice = ptr::slice_from_raw_parts_mut(self.buf, self.len);
            drop(Box::from_raw(slice));
        }
    }
}

thread_local! {
    static THREAD_ALT_STACK: AltStackGuard = AltStackGuard::install();
}

pub(crate) fn signal_to_trap_kind(sig: i32) -> TrapKind {
    match sig {
        SIGSEGV => TrapKind::Segv,
        SIGBUS => TrapKind::Bus,
        SIGILL => TrapKind::Ill,
        SIGFPE => TrapKind::Fpe,
        SIGTRAP => TrapKind::Trap,
        SIGUSR2 | SIGALRM => TrapKind::Timeout,
        _ => TrapKind::None,
    }
}

unsafe fn extract_fault_addr(sig: i32, info: *const c_void) -> usize {
    if sig == SIGUSR2 || info.is_null() {
        return 0;
    }
    let ptr = (info as *const u8).add(SIGINFO_SI_ADDR_OFFSET) as *const usize;
    ptr::read_unaligned(ptr)
}

unsafe fn extract_fault_pc(ucontext: *const c_void) -> usize {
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

unsafe extern "C" fn trap_signal_handler(
    sig: i32,
    info: *const c_void,
    ucontext: *const c_void,
) {
    let key = TRAP_TLS_KEY.load(Ordering::Acquire) as PthreadKey;
    let frame_ptr = pthread_getspecific(key) as *mut TrapFrame;

    if !frame_ptr.is_null() {
        let frame = &mut *frame_ptr;
        if frame
            .active
            .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            let kind = signal_to_trap_kind(sig);
            let fault_addr = extract_fault_addr(sig, info);
            let fault_pc = extract_fault_pc(ucontext);

            frame.trap_kind.store(kind as u32, Ordering::SeqCst);
            frame.fault_addr.store(fault_addr, Ordering::SeqCst);
            frame.fault_pc.store(fault_pc, Ordering::SeqCst);

            siglongjmp(&mut frame.jmp_buf as *mut SigJmpBuf, 1);
        }
    }

    // Late or stray watchdog signal after trap_run disarmed: ignore cleanly.
    if sig == SIGUSR2 {
        return;
    }

    // Genuine fault outside trap_run: restore default action and let the OS terminate cleanly.
    let dfl = SigAction {
        sa_sigaction: SIG_DFL,
        sa_mask: 0,
        sa_flags: 0,
    };
    let _ = sigaction(sig, &dfl, ptr::null_mut());
}

fn ensure_trap_runtime_initialized() {
    TRAP_INIT.call_once(|| {
        let mut key: PthreadKey = 0;
        let kr = unsafe { pthread_key_create(&mut key, None) };
        assert_eq!(kr, 0, "pthread_key_create failed");
        TRAP_TLS_KEY.store(key as usize, Ordering::Release);

        let act = SigAction {
            sa_sigaction: trap_signal_handler as *const () as usize,
            sa_mask: 0,
            sa_flags: SA_SIGINFO | SA_ONSTACK,
        };
        for sig in [SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGUSR2] {
            let rc = unsafe { sigaction(sig, &act, ptr::null_mut()) };
            assert_eq!(rc, 0, "sigaction install failed for signal {sig}");
        }
    });

    // Ensure current thread has its 128 KiB sigaltstack installed.
    THREAD_ALT_STACK.with(|_| {});
}

#[inline(never)]
unsafe fn invoke_trapped<F, T>(
    frame: *mut TrapFrame,
    timeout_ms: u64,
    watchdog_state: &Arc<(Mutex<bool>, Condvar)>,
    watchdog_handle: *mut Option<JoinHandle<()>>,
    f_slot: *mut Option<F>,
    out_slot: *mut MaybeUninit<T>,
) where
    F: FnOnce() -> T,
{
    if timeout_ms > 0 {
        let target_tid = pthread_self();
        let state = Arc::clone(watchdog_state);
        let handle = thread::spawn(move || {
            let (lock, cvar) = &*state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let (mut guard, _) = cvar
                .wait_timeout_while(guard, Duration::from_millis(timeout_ms), |done| !*done)
                .unwrap_or_else(|e| e.into_inner());
            while !*guard {
                drop(guard);
                let _ = pthread_kill(target_tid, SIGUSR2);
                let g = lock.lock().unwrap_or_else(|e| e.into_inner());
                let (g2, _) = cvar
                    .wait_timeout_while(g, Duration::from_millis(5), |done| !*done)
                    .unwrap_or_else(|e| e.into_inner());
                guard = g2;
            }
        });
        ptr::write_volatile(watchdog_handle, Some(handle));
    }

    (*frame).active.store(true, Ordering::SeqCst);
    compiler_fence(Ordering::SeqCst);

    let f = (*f_slot).take().expect("trapped closure present");
    let val = f();

    compiler_fence(Ordering::SeqCst);
    (*frame).active.store(false, Ordering::SeqCst);
    (*out_slot).write(val);
}

#[inline(never)]
pub fn trap_run<F, T>(timeout_ms: u64, f: F) -> Result<T, TrapInfo>
where
    F: FnOnce() -> T,
{
    ensure_trap_runtime_initialized();

    let key = TRAP_TLS_KEY.load(Ordering::Acquire) as PthreadKey;
    let prev = unsafe { pthread_getspecific(key) as *mut TrapFrame };

    let mut frame = Box::new(TrapFrame {
        jmp_buf: [0u64; 25],
        active: AtomicBool::new(false),
        trap_kind: AtomicU32::new(TrapKind::None as u32),
        fault_addr: AtomicUsize::new(0),
        fault_pc: AtomicUsize::new(0),
        prev,
    });
    let frame_ptr: *mut TrapFrame = &mut *frame;

    let watchdog_state = Arc::new((Mutex::new(false), Condvar::new()));
    let watchdog_handle = UnsafeCell::new(None::<JoinHandle<()>>);
    let mut f_slot = Some(f);
    let mut out_slot = MaybeUninit::<T>::uninit();

    unsafe {
        let rc = pthread_setspecific(key, frame_ptr as *const c_void);
        assert_eq!(rc, 0, "pthread_setspecific failed");
    }

    compiler_fence(Ordering::SeqCst);
    let jumped = unsafe { sigsetjmp(&mut (*frame_ptr).jmp_buf as *mut SigJmpBuf, 1) };
    compiler_fence(Ordering::SeqCst);

    if jumped == 0 {
        unsafe {
            invoke_trapped(
                frame_ptr,
                timeout_ms,
                &watchdog_state,
                watchdog_handle.get(),
                &mut f_slot,
                &mut out_slot,
            );
        }
    }

    // Disarm frame and restore previous trap frame before joining watchdog.
    unsafe {
        (*frame_ptr).active.store(false, Ordering::SeqCst);
        let _ = pthread_setspecific(key, (*frame_ptr).prev as *const c_void);
    }

    // Always stop and join watchdog so no stale SIGUSR2 can fire later.
    {
        let (lock, cvar) = &*watchdog_state;
        let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
        *done = true;
        cvar.notify_all();
    }
    if let Some(handle) = unsafe { (*watchdog_handle.get()).take() } {
        let _ = handle.join();
    }

    if jumped == 0 {
        Ok(unsafe { out_slot.assume_init() })
    } else {
        let kind = TrapKind::from_u32(frame.trap_kind.load(Ordering::SeqCst));
        let fault_addr = frame.fault_addr.load(Ordering::SeqCst);
        let fault_pc = frame.fault_pc.load(Ordering::SeqCst);
        Err(TrapInfo {
            kind,
            fault_addr,
            fault_pc,
        })
    }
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
// pal_trap::isolated_call — OS-isolated forked worker + Seatbelt deny-default
// ---------------------------------------------------------------------------

static ISOLATED_CHILD_PIPE_FD: AtomicI32 = AtomicI32::new(-1);

unsafe extern "C" fn isolated_child_trap_handler(
    sig: i32,
    info: *const c_void,
    ucontext: *const c_void,
) {
    let fd = ISOLATED_CHILD_PIPE_FD.load(Ordering::Acquire);
    if fd >= 0 {
        let kind = signal_to_trap_kind(sig);
        let fault_addr = extract_fault_addr(sig, info);
        let fault_pc = extract_fault_pc(ucontext);
        let hdr = encode_isolated_trap_header(kind, fault_addr, fault_pc);
        raw_write_all(fd, &hdr);
    }
    _exit(0);
}

unsafe fn child_close_fds_except(keep_fd: i32) -> bool {
    let mut buf = [ProcFdInfo {
        proc_fd: 0,
        proc_fdtype: 0,
    }; 1024];
    let size = std::mem::size_of_val(&buf) as i32;
    let n = proc_pidinfo(
        getpid(),
        PROC_PIDLISTFDS,
        0,
        buf.as_mut_ptr() as *mut c_void,
        size,
    );
    if n <= 0 || n >= size {
        return false;
    }
    let count = (n as usize) / std::mem::size_of::<ProcFdInfo>();
    for info in &buf[..count] {
        if info.proc_fd >= 0 && info.proc_fd != keep_fd {
            let _ = close(info.proc_fd);
        }
    }
    true
}

unsafe fn child_apply_rlimits(cpu_limit_secs: u64) -> bool {
    let cpu = RLimit {
        rlim_cur: cpu_limit_secs.max(1),
        rlim_max: cpu_limit_secs.max(1),
    };
    let fsize = RLimit {
        rlim_cur: 16 * 1024 * 1024,
        rlim_max: 16 * 1024 * 1024,
    };
    let core = RLimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // Note: RLIMIT_AS returns EINVAL on macOS; apply RLIMIT_CPU, RLIMIT_FSIZE, and RLIMIT_CORE.
    setrlimit(RLIMIT_CPU, &cpu) == 0
        && setrlimit(RLIMIT_FSIZE, &fsize) == 0
        && setrlimit(RLIMIT_CORE, &core) == 0
}

unsafe fn child_scrub_env() {
    static mut EMPTY_ENV: [*mut c_char; 1] = [ptr::null_mut()];
    let env_ptr = _NSGetEnviron();
    if !env_ptr.is_null() {
        *env_ptr = (&raw mut EMPTY_ENV) as *mut *mut c_char;
    }
}

pub fn isolated_call(
    code_bytes: &[u8],
    input: &[u8],
    out_cap: usize,
    cfg: &IsolatedCallConfig,
) -> Result<Result<IsolatedCallOutcome, TrapInfo>, PalError> {
    if code_bytes.is_empty() {
        return Err(PalError::InvalidArgument(
            "isolated_call requires non-empty code_bytes",
        ));
    }

    let effective_out_cap = out_cap.min(cfg.max_output_bytes);
    let mut fds = [-1i32; 2];
    if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
        return Err(PalError::OsError {
            op: "pipe(isolated_call)",
            errno: last_errno(),
        });
    }
    let pipe_rd = fds[0];
    let pipe_wr = fds[1];

    unsafe {
        let _ = fcntl(pipe_rd, F_SETFD, FD_CLOEXEC);
        let _ = fcntl(pipe_wr, F_SETFD, FD_CLOEXEC);
    }

    let pid = unsafe { fork() };
    if pid < 0 {
        let errno = last_errno();
        unsafe {
            let _ = close(pipe_rd);
            let _ = close(pipe_wr);
        }
        return Err(PalError::OsError {
            op: "fork(isolated_call)",
            errno,
        });
    }

    if pid == 0 {
        // Child worker: zero heap allocations, zero locks (async-signal-safe after fork).
        unsafe {
            let _ = close(pipe_rd);
            let fds_closed = child_close_fds_except(pipe_wr);
            child_scrub_env();
            let rlimits_applied = child_apply_rlimits(cfg.cpu_limit_secs);

            // 1. Allocate guarded W^X code pages (16 KiB granularity) before entering sandbox.
            let usable_code = match round_up_page(code_bytes.len()) {
                Ok(sz) => sz,
                Err(_) => {
                    let hdr = encode_isolated_setup_err_header(1, 22);
                    raw_write_all(pipe_wr, &hdr);
                    _exit(0);
                }
            };
            let total_code = usable_code + 2 * PAGE_SIZE;
            let raw_code = mmap(
                ptr::null_mut(),
                total_code,
                PROT_NONE_ALL,
                MAP_PRIVATE | MAP_ANON,
                -1,
                0,
            );
            if raw_code == usize::MAX as *mut c_void {
                let hdr = encode_isolated_setup_err_header(1, last_errno());
                raw_write_all(pipe_wr, &hdr);
                _exit(0);
            }
            let code_base = (raw_code as *mut u8).add(PAGE_SIZE);
            if mprotect(code_base as *mut c_void, usable_code, PROT_READ | PROT_WRITE) != 0 {
                let hdr = encode_isolated_setup_err_header(1, last_errno());
                raw_write_all(pipe_wr, &hdr);
                _exit(0);
            }
            ptr::copy_nonoverlapping(code_bytes.as_ptr(), code_base, code_bytes.len());
            if mprotect(code_base as *mut c_void, usable_code, PROT_READ | PROT_EXEC) != 0 {
                let hdr = encode_isolated_setup_err_header(2, last_errno());
                raw_write_all(pipe_wr, &hdr);
                _exit(0);
            }
            sys_icache_invalidate(code_base as *mut c_void, usable_code);

            // 2. Allocate output buffer via raw mmap (zero heap allocations).
            let out_ptr: *mut u8 = if effective_out_cap > 0 {
                let out_pages = match round_up_page(effective_out_cap) {
                    Ok(sz) => sz,
                    Err(_) => {
                        let hdr = encode_isolated_setup_err_header(1, 22);
                        raw_write_all(pipe_wr, &hdr);
                        _exit(0);
                    }
                };
                let p = mmap(
                    ptr::null_mut(),
                    out_pages,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANON,
                    -1,
                    0,
                );
                if p == usize::MAX as *mut c_void {
                    let hdr = encode_isolated_setup_err_header(1, last_errno());
                    raw_write_all(pipe_wr, &hdr);
                    _exit(0);
                }
                p as *mut u8
            } else {
                ptr::null_mut()
            };

            // 3. Install 128 KiB sigaltstack + SA_ONSTACK trap handlers (prevents DiagnosticReports).
            let alt_mem = mmap(
                ptr::null_mut(),
                ALT_STACK_SIZE,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANON,
                -1,
                0,
            );
            if alt_mem != usize::MAX as *mut c_void {
                let ss = StackT {
                    ss_sp: alt_mem,
                    ss_size: ALT_STACK_SIZE,
                    ss_flags: 0,
                };
                let _ = sigaltstack(&ss, ptr::null_mut());
            }
            ISOLATED_CHILD_PIPE_FD.store(pipe_wr, Ordering::Release);
            let act = SigAction {
                sa_sigaction: isolated_child_trap_handler as *const () as usize,
                sa_mask: 0,
                sa_flags: SA_SIGINFO | SA_ONSTACK,
            };
            for sig in [SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGALRM] {
                let _ = sigaction(sig, &act, ptr::null_mut());
            }

            // 4. Enter Seatbelt deny-default profile right before jumping to peripheral code.
            let profile = b"(version 1)(deny default)\0";
            let mut err_buf: *mut c_char = ptr::null_mut();
            let sb_rc = sandbox_init(profile.as_ptr() as *const c_char, 0, &mut err_buf);
            if !err_buf.is_null() {
                sandbox_free_error(err_buf);
            }
            let sandbox_applied = sb_rc == 0;
            if !sandbox_applied && cfg.require_sandbox {
                let hdr = encode_isolated_setup_err_header(3, last_errno());
                raw_write_all(pipe_wr, &hdr);
                _exit(0);
            }

            // 5. Execute sealed peripheral entry point through apple-arm64 C-ABI trampoline.
            let entry: SlotEntryFn = std::mem::transmute::<*const u8, SlotEntryFn>(code_base);
            let in_ptr = if input.is_empty() {
                ptr::null()
            } else {
                input.as_ptr()
            };
            let status = abi_call_trampoline(
                entry,
                ptr::null_mut(),
                in_ptr,
                input.len(),
                out_ptr,
                effective_out_cap,
            );

            // 6. Send OK frame + output bytes over pipe and exit cleanly.
            let mut flags = 0u8;
            if sandbox_applied {
                flags |= ISO_FLAG_SANDBOX_APPLIED;
            }
            if fds_closed {
                flags |= ISO_FLAG_FDS_CLOSED;
            }
            if rlimits_applied {
                flags |= ISO_FLAG_RLIMITS_APPLIED;
            }
            let hdr = encode_isolated_ok_header(status, effective_out_cap as u32, flags);
            raw_write_all(pipe_wr, &hdr);
            if effective_out_cap > 0 && !out_ptr.is_null() {
                let out_slice = std::slice::from_raw_parts(out_ptr, effective_out_cap);
                raw_write_all(pipe_wr, out_slice);
            }
            _exit(0);
        }
    }

    // Parent: close write end and wait on pipe with watchdog timeout.
    unsafe {
        let _ = close(pipe_wr);
    }
    isolated_parent_wait(
        pid,
        pipe_rd,
        effective_out_cap,
        cfg,
        "seatbelt_deny_default",
    )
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
    raw.c_lflag &= !(TTY_ICANON | TTY_ECHO);
    raw.c_lflag |= TTY_ISIG;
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
