//! `linux-x86_64` (`sysv-x86_64`) Platform Abstraction Layer backend.
//!
//! Key invariants (per `docs/PLATFORM_ABSTRACTION.md`):
//! - Page size: **4 KiB** (`0x1000`).
//! - Fixed guest mappings: `mmap(..., MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE)`
//!   with exact-address verification (`CODE_BASE = 0x100000`).
//! - Relocatable `W^X`: `[guard | RW usable pages | guard]` -> `mprotect(RX)`.
//! - `pal_abi`: System V AMD64 C-ABI trampoline (`rdi, rsi, rdx, rcx, r8` -> `rax`),
//!   explicitly clearing `DF` (`cld`) upon return.
//! - `pal_trap`: `SA_SIGINFO | SA_ONSTACK` on a 128 KiB per-thread `sigaltstack` +
//!   glibc `__sigsetjmp`/`siglongjmp` + per-thread watchdog via `pthread_kill(..., SIGUSR2)`.
//! - `pal_fs`: `fsync(fd)` on data file and parent directory.

use std::ffi::{c_char, c_void, CString};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{compiler_fence, AtomicI32, AtomicU32, Ordering};
use std::sync::Once;
use super::posix_common::TrapFrame;

use super::posix_common::{
    encode_isolated_ok_header, encode_isolated_setup_err_header, encode_isolated_trap_header,
    isolated_parent_wait, isolated_host_ctx, raw_write_all, ISO_FLAG_FDS_CLOSED, ISO_FLAG_RLIMITS_APPLIED,
    ISO_FLAG_SANDBOX_APPLIED,
};
use super::{
    CodeRegion, DataRegion, HostCtx, IsolatedCallConfig, IsolatedCallOutcome, PalError,
    PalTargetInfo, SlotEntryFn, TrapInfo, TrapKind, REGION_FLAG_FIXED, REGION_FLAG_GUARDED,
};

pub const PAGE_SIZE: usize = 4 * 1024; // 0x1000 (4 KiB)
pub const MIN_FIXED_ADDR: usize = 0x10000; // 64 KiB (standard mmap_min_addr floor)
pub const DEFAULT_CODE_BASE: usize = 0x10_0000; // 1 MiB (per docs/PLATFORM_ABSTRACTION.md)

pub const TARGET_INFO: PalTargetInfo = PalTargetInfo {
    pal_id: "linux-x86_64",
    mukoz_routine_target: "x86_64/raw/sysv-x86_64/none",
    mukoz_process_target: "x86_64/elf/sysv-x86_64/linux",
    abi: "sysv-x86_64",
    page_size: PAGE_SIZE,
    min_fixed_addr: MIN_FIXED_ADDR,
    default_code_base: DEFAULT_CODE_BASE,
};

// Constants matching Linux x86-64 / glibc ABI.
pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const O_NONBLOCK: i32 = 0x800;
pub type NfdsT = u64;

const O_RDONLY: i32 = 0;
const O_DIRECTORY: i32 = 0x1_0000;
const O_CLOEXEC: i32 = 0x8_0000;

const RLIMIT_CPU: i32 = 0;
const RLIMIT_FSIZE: i32 = 1;
const RLIMIT_CORE: i32 = 4;
const RLIMIT_NOFILE: i32 = 7;

const PR_SET_SECCOMP: i32 = 22;
const PR_SET_NO_NEW_PRIVS: i32 = 38;
const SECCOMP_MODE_STRICT: usize = 1;

const TTY_ICANON: u32 = 0x2;
const TTY_ECHO: u32 = 0x8;
const TTY_ISIG: u32 = 0x1;
const TTY_VMIN: usize = 6;
const TTY_VTIME: usize = 5;
const TCSANOW: i32 = 0;
pub(crate) const TIOCGWINSZ: std::ffi::c_ulong = 0x5413;

const PROT_NONE: i32 = 0x0;
const PROT_READ: i32 = 0x1;
const PROT_WRITE: i32 = 0x2;
const PROT_EXEC: i32 = 0x4;

const MAP_PRIVATE: i32 = 0x02;
const MAP_ANONYMOUS: i32 = 0x20;
const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;

const SIGILL: i32 = 4;
const SIGTRAP: i32 = 5;
const SIGBUS: i32 = 7;
const SIGFPE: i32 = 8;
const SIGSEGV: i32 = 11;
pub(crate) const SIGUSR2: i32 = 12;
pub(crate) const FAULT_SIGNALS: [i32; 5] = [SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP];
const SIGALRM: i32 = 14;
const SIGSYS: i32 = 31;

const SA_SIGINFO: i32 = 0x0000_0004;
const SA_ONSTACK: i32 = 0x0800_0000;
const SS_DISABLE: i32 = 0x0002;
const SIG_DFL: usize = 0;
const ALT_STACK_SIZE: usize = 128 * 1024;

// Linux x86-64 glibc struct offsets:
//   siginfo_t._sifields._sigfault.si_addr = 16
//   ucontext_t.uc_mcontext.gregs[REG_RIP (16)] = 40 + 16 * 8 = 168
const SIGINFO_SI_ADDR_OFFSET: usize = 16;
const UCONTEXT_REG_RIP_OFFSET: usize = 40 + 16 * 8;

type PthreadT = usize;
type PthreadKey = u32;
pub(crate) type SigSet = [u64; 16]; // 128 bytes in glibc
pub(crate) const SIG_BLOCK: i32 = 0;
pub(crate) const SIG_UNBLOCK: i32 = 1;
pub(crate) const SIG_SETMASK: i32 = 2;

// glibc x86-64 sigjmp_buf: __jmpbuf ([i64; 8]) + __mask_was_saved (i32 + pad) + __saved_mask (128B) = 200B
type SigJmpBuf = [u64; 25];

// glibc userspace `struct sigaction` on Linux x86-64 (152 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction {
    sa_sigaction: usize,
    sa_mask: SigSet,
    sa_flags: i32,
    _pad: i32,
    sa_restorer: usize,
}

// Linux `stack_t` on x86-64 (24 bytes): note ss_flags precedes ss_size!
#[repr(C)]
#[derive(Clone, Copy)]
struct StackT {
    ss_sp: *mut c_void,
    ss_flags: i32,
    _pad: i32,
    ss_size: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RLimit {
    rlim_cur: u64,
    rlim_max: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Termios {
    pub c_iflag: u32,
    pub c_oflag: u32,
    pub c_cflag: u32,
    pub c_lflag: u32,
    pub c_line: u8,
    pub c_cc: [u8; 32],
    pub c_ispeed: u32,
    pub c_ospeed: u32,
}

const _: () = assert!(std::mem::size_of::<Termios>() == 60);

extern "C" {
    fn __errno_location() -> *mut i32;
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

    #[cfg(test)]
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn fsync(fd: i32) -> i32;
    fn open(path: *const c_char, oflag: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn pipe2(fds: *mut i32, flags: i32) -> i32;
    fn syscall(number: isize, ...) -> isize;
    fn setrlimit(resource: i32, rlp: *const RLimit) -> i32;
    fn clearenv() -> i32;
    fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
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
    fn pthread_key_create(
        key: *mut PthreadKey,
        destructor: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> i32;
    fn pthread_setspecific(key: PthreadKey, value: *const c_void) -> i32;
    fn pthread_getspecific(key: PthreadKey) -> *mut c_void;
}

core::arch::global_asm!(
    ".text", ".p2align 4", ".globl kervex_trap_boundary",
    ".type kervex_trap_boundary,@function", "kervex_trap_boundary:",
    "push rbp", "push rbx", "push r12", "mov rbx, rsi", "mov r12, rdx",
    "xor esi, esi", "call __sigsetjmp", "test eax, eax", "jnz 2f",
    "mov rdi, r12", "call rbx", "xor eax, eax",
    "2:", "pop r12", "pop rbx", "pop rbp", "ret",
    ".size kervex_trap_boundary, .-kervex_trap_boundary",
);

#[inline]
pub fn last_errno() -> i32 {
    unsafe { *__errno_location() }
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
                "hint_addr must be aligned to 4 KiB page size on linux-x86_64",
            ));
        }

        let ptr = unsafe {
            mmap(
                hint_addr as *mut c_void,
                usable_size,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        if ptr == usize::MAX as *mut c_void {
            return Err(PalError::FixedPlacementFailed {
                addr: hint_addr,
                code: last_errno(),
            });
        }
        // Defense-in-depth on kernels < 4.17 that ignore MAP_FIXED_NOREPLACE.
        if ptr as usize != hint_addr {
            unsafe {
                let _ = munmap(ptr, usable_size);
            }
            return Err(PalError::FixedPlacementFailed {
                addr: hint_addr,
                code: 17, // EEXIST
            });
        }

        return Ok(CodeRegion::from_raw(
            ptr as *mut u8,
            usable_size,
            ptr as *mut u8,
            usable_size,
            REGION_FLAG_FIXED,
        ));
    }

    // Relocatable: allocate [4 KiB guard | RW usable pages | 4 KiB guard].
    let total = usable_size
        .checked_add(2 * PAGE_SIZE)
        .ok_or(PalError::InvalidArgument("guarded allocation size overflow"))?;
    let raw = unsafe {
        mmap(
            ptr::null_mut(),
            total,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS,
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

    unsafe {
        let dst = region.base_mut().add(offset);
        ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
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

    let rc = unsafe { mprotect(base as *mut c_void, region.size(), PROT_READ | PROT_EXEC) };
    if rc != 0 {
        return Err(PalError::OsError {
            op: "mprotect(RX)",
            errno: last_errno(),
        });
    }

    region.mark_sealed();
    Ok(())
}

pub fn mem_free(region: &mut CodeRegion) -> Result<(), PalError> {
    let (alloc_base, alloc_size, _flags) = region.take_alloc();
    if alloc_base.is_null() || alloc_size == 0 {
        return Ok(());
    }

    let rc = unsafe { munmap(alloc_base as *mut c_void, alloc_size) };
    if rc != 0 {
        return Err(PalError::OsError {
            op: "munmap",
            errno: last_errno(),
        });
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
                "hint_addr must be aligned to 4 KiB page size on linux-x86_64",
            ));
        }

        let ptr = unsafe {
            mmap(
                hint_addr as *mut c_void,
                usable_size,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        if ptr == usize::MAX as *mut c_void {
            return Err(PalError::FixedPlacementFailed {
                addr: hint_addr,
                code: last_errno(),
            });
        }
        if ptr as usize != hint_addr {
            unsafe {
                let _ = munmap(ptr, usable_size);
            }
            return Err(PalError::FixedPlacementFailed {
                addr: hint_addr,
                code: 17,
            });
        }
        return Ok(DataRegion::from_raw(
            ptr as *mut u8,
            usable_size,
            REGION_FLAG_FIXED,
        ));
    }

    let raw = unsafe {
        mmap(
            ptr::null_mut(),
            usable_size,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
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
    let (base, size, _flags) = region.take_alloc();
    if base.is_null() || size == 0 {
        return Ok(());
    }
    let rc = unsafe { munmap(base as *mut c_void, size) };
    if rc != 0 {
        return Err(PalError::OsError {
            op: "munmap",
            errno: last_errno(),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// pal_abi
// ---------------------------------------------------------------------------

/// `sysv-x86_64` C-ABI trampoline (`rdi, rsi, rdx, rcx, r8` -> `rax`).
/// Clears x86 `DF` (direction flag) on return per `docs/PLATFORM_ABSTRACTION.md`.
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
    core::arch::asm!("cld", options(nomem, nostack));
    compiler_fence(Ordering::SeqCst);
    ret
}

// ---------------------------------------------------------------------------
// pal_trap
// ---------------------------------------------------------------------------

static TRAP_INIT: Once = Once::new();
static TRAP_TLS_KEY: AtomicU32 = AtomicU32::new(0);

pub(crate) fn current_trap_frame() -> *mut TrapFrame {
    if !TRAP_INIT.is_completed() { return ptr::null_mut(); }
    unsafe { pthread_getspecific(TRAP_TLS_KEY.load(Ordering::Acquire)) as *mut TrapFrame }
}

pub(crate) unsafe fn set_trap_frame(frame: *mut TrapFrame) {
    let rc = pthread_setspecific(TRAP_TLS_KEY.load(Ordering::Acquire), frame.cast());
    assert_eq!(rc, 0, "pthread_setspecific failed");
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
            ss_flags: 0,
            _pad: 0,
            ss_size: len,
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
            ss_flags: SS_DISABLE,
            _pad: 0,
            ss_size: 0,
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

/// Linux derives "on alternate stack" from the stack pointer: nothing to reset.
pub(crate) fn leave_alt_stack() {}

pub(crate) fn signal_to_trap_kind(sig: i32) -> TrapKind {
    match sig {
        SIGSEGV => TrapKind::Segv,
        SIGBUS => TrapKind::Bus,
        SIGILL | SIGSYS => TrapKind::Ill,
        SIGFPE => TrapKind::Fpe,
        SIGTRAP => TrapKind::Trap,
        SIGUSR2 | SIGALRM | 24 /* SIGXCPU */ => TrapKind::Timeout,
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
    let rip_ptr = (ucontext as *const u8).add(UCONTEXT_REG_RIP_OFFSET) as *const u64;
    ptr::read_unaligned(rip_ptr) as usize
}

unsafe extern "C" fn trap_signal_handler(
    sig: i32,
    info: *const c_void,
    ucontext: *const c_void,
) {
    let key: PthreadKey = TRAP_TLS_KEY.load(Ordering::Acquire);
    // Target embedding assumption, not a POSIX guarantee: initialized libpthread
    // TLS lookup must be usable in a signal handler. See F8 residual in PAL docs.
    let frame_ptr = pthread_getspecific(key) as *mut TrapFrame;

    if !frame_ptr.is_null() {
        let frame = &*frame_ptr;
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

            siglongjmp(frame.jmp_buf.get(), 1);
        }
    }

    if sig == SIGUSR2 {
        return;
    }
    #[cfg(test)]
    super::posix_common::exit_on_host_fault_probe();

    let dfl = SigAction {
        sa_sigaction: SIG_DFL,
        sa_mask: [0u64; 16],
        sa_flags: 0,
        _pad: 0,
        sa_restorer: 0,
    };
    let _ = sigaction(sig, &dfl, ptr::null_mut());
}

pub(crate) fn ensure_trap_runtime_initialized() {
    TRAP_INIT.call_once(|| {
        let mut key: PthreadKey = 0;
        let kr = unsafe { pthread_key_create(&mut key, None) };
        assert_eq!(kr, 0, "pthread_key_create failed");
        TRAP_TLS_KEY.store(key, Ordering::Release);

        let act = SigAction {
            sa_sigaction: trap_signal_handler as *const () as usize,
            sa_mask: [0u64; 16],
            sa_flags: SA_SIGINFO | SA_ONSTACK,
            _pad: 0,
            sa_restorer: 0,
        };
        for sig in FAULT_SIGNALS.into_iter().chain([SIGUSR2]) {
            let rc = unsafe { sigaction(sig, &act, ptr::null_mut()) };
            assert_eq!(rc, 0, "sigaction install failed for signal {sig}");
        }
    });

    THREAD_ALT_STACK.with(|_| {});
}

// ---------------------------------------------------------------------------
// pal_fs helpers
// ---------------------------------------------------------------------------

pub fn sync_fd(fd: i32) -> Result<(), PalError> {
    let rc = unsafe { fsync(fd) };
    if rc == 0 {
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
// pal_trap::isolated_call — OS-isolated forked worker + SECCOMP_MODE_STRICT
// ---------------------------------------------------------------------------

static ISOLATED_CHILD_PIPE_FD: AtomicI32 = AtomicI32::new(-1);

/// Raw Linux x86-64 `SYS_exit` (60) — required under `SECCOMP_MODE_STRICT` because
/// glibc `_exit` invokes `exit_group` (231), which strict seccomp kills with SIGKILL.
#[inline(always)]
pub(crate) unsafe fn raw_sys_exit(code: usize) -> ! {
    core::arch::asm!(
        "syscall",
        in("rax") 60usize,
        in("rdi") code,
        options(noreturn)
    )
}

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
    raw_sys_exit(0);
}

unsafe fn child_close_fds_except(keep_fd: i32) -> bool {
    // Linux >= 5.9, no capped loop or old-kernel fallback. Preserve only the pipe.
    let below = keep_fd == 0 || close_fd_range(0, (keep_fd - 1) as u32);
    let above = close_fd_range((keep_fd + 1) as u32, u32::MAX);
    below && above
}

unsafe fn close_fd_range(first: u32, last: u32) -> bool {
    syscall(436, first as usize, last as usize, 0usize) == 0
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
    let nofile = RLimit {
        rlim_cur: 64,
        rlim_max: 64,
    };
    let core = RLimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    setrlimit(RLIMIT_CPU, &cpu) == 0
        && setrlimit(RLIMIT_FSIZE, &fsize) == 0
        && setrlimit(RLIMIT_NOFILE, &nofile) == 0
        && setrlimit(RLIMIT_CORE, &core) == 0
}

fn isolated_pipe() -> Result<(i32, i32), PalError> {
    let mut fds = [-1i32; 2];
    if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) } != 0 {
        return Err(PalError::OsError {
            op: "pipe2(isolated_call)",
            errno: last_errno(),
        });
    }
    Ok((fds[0], fds[1]))
}

pub fn isolated_call(
    code_bytes: &[u8], input: &[u8], out_cap: usize, cfg: &IsolatedCallConfig,
) -> Result<Result<IsolatedCallOutcome, TrapInfo>, PalError> {
    if code_bytes.is_empty() {
        return Err(PalError::InvalidArgument("isolated_call requires non-empty code_bytes"));
    }
    let effective_out_cap = out_cap.min(cfg.max_output_bytes);
    let (pipe_rd, pipe_wr) = isolated_pipe()?;

    let pid = unsafe { super::posix_common::fork_at_boundary() };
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
        unsafe {
            let _ = close(pipe_rd);
            let fds_closed = child_close_fds_except(pipe_wr);
            // clearenv is not POSIX async-signal-safe; libc environment locks may
            // be inherited locked after multithreaded fork (bounded by parent).
            let _ = clearenv();
            let rlimits_applied = child_apply_rlimits(cfg.cpu_limit_secs);

            // 1. Allocate guarded W^X code pages (4 KiB granularity) before seccomp.
            let usable_code = match round_up_page(code_bytes.len()) {
                Ok(sz) => sz,
                Err(_) => {
                    let hdr = encode_isolated_setup_err_header(1, 22);
                    raw_write_all(pipe_wr, &hdr);
                    raw_sys_exit(0);
                }
            };
            let total_code = usable_code + 2 * PAGE_SIZE;
            let raw_code = mmap(
                ptr::null_mut(),
                total_code,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            );
            if raw_code == usize::MAX as *mut c_void {
                let hdr = encode_isolated_setup_err_header(1, last_errno());
                raw_write_all(pipe_wr, &hdr);
                raw_sys_exit(0);
            }
            let code_base = (raw_code as *mut u8).add(PAGE_SIZE);
            if mprotect(code_base as *mut c_void, usable_code, PROT_READ | PROT_WRITE) != 0 {
                let hdr = encode_isolated_setup_err_header(1, last_errno());
                raw_write_all(pipe_wr, &hdr);
                raw_sys_exit(0);
            }
            ptr::copy_nonoverlapping(code_bytes.as_ptr(), code_base, code_bytes.len());
            if mprotect(code_base as *mut c_void, usable_code, PROT_READ | PROT_EXEC) != 0 {
                let hdr = encode_isolated_setup_err_header(2, last_errno());
                raw_write_all(pipe_wr, &hdr);
                raw_sys_exit(0);
            }

            // 2. Allocate output buffer via raw mmap before seccomp.
            let out_ptr: *mut u8 = if effective_out_cap > 0 {
                let out_pages = match round_up_page(effective_out_cap) {
                    Ok(sz) => sz,
                    Err(_) => {
                        let hdr = encode_isolated_setup_err_header(1, 22);
                        raw_write_all(pipe_wr, &hdr);
                        raw_sys_exit(0);
                    }
                };
                let p = mmap(
                    ptr::null_mut(),
                    out_pages,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    -1,
                    0,
                );
                if p == usize::MAX as *mut c_void {
                    let hdr = encode_isolated_setup_err_header(1, last_errno());
                    raw_write_all(pipe_wr, &hdr);
                    raw_sys_exit(0);
                }
                p as *mut u8
            } else {
                ptr::null_mut()
            };

            // 3. Install 128 KiB sigaltstack + SA_ONSTACK trap handlers before seccomp.
            let alt_mem = mmap(
                ptr::null_mut(),
                ALT_STACK_SIZE,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            );
            if alt_mem != usize::MAX as *mut c_void {
                let ss = StackT {
                    ss_sp: alt_mem,
                    ss_flags: 0,
                    _pad: 0,
                    ss_size: ALT_STACK_SIZE,
                };
                let _ = sigaltstack(&ss, ptr::null_mut());
            }
            ISOLATED_CHILD_PIPE_FD.store(pipe_wr, Ordering::Release);
            let act = SigAction {
                sa_sigaction: isolated_child_trap_handler as *const () as usize,
                sa_mask: [0u64; 16],
                sa_flags: SA_SIGINFO | SA_ONSTACK,
                _pad: 0,
                sa_restorer: 0,
            };
            for sig in [SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGALRM] {
                let _ = sigaction(sig, &act, ptr::null_mut());
            }

            // 4. Enter SECCOMP_MODE_STRICT (read/write/SYS_exit/rt_sigreturn only).
            let nnp_ok = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0;
            let sc_ok = nnp_ok && prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT, 0, 0, 0) == 0;
            if !sc_ok && cfg.require_sandbox {
                let hdr = encode_isolated_setup_err_header(3, last_errno());
                raw_write_all(pipe_wr, &hdr);
                raw_sys_exit(0);
            }

            // 5. Invoke sealed peripheral via sysv-x86_64 C-ABI trampoline (clears DF on return).
            let entry: SlotEntryFn = std::mem::transmute::<*const u8, SlotEntryFn>(code_base);
            let in_ptr = if input.is_empty() {
                ptr::null()
            } else {
                input.as_ptr()
            };
            let mut host_ctx = isolated_host_ctx(pipe_wr);
            let status = abi_call_trampoline(
                entry,
                &mut host_ctx,
                in_ptr,
                input.len(),
                out_ptr,
                effective_out_cap,
            );

            // 6. Write OK frame + output bytes over pipe and exit via raw SYS_exit(0).
            let mut flags = 0u8;
            if sc_ok {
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
            raw_sys_exit(0);
        }
    }

    unsafe {
        let _ = close(pipe_wr);
    }
    isolated_parent_wait(pid, pipe_rd, effective_out_cap, cfg, "seccomp_strict")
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
    use std::io::Read;
    use std::os::fd::FromRawFd;
    extern "C" {
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn getrlimit(resource: i32, limit: *mut RLimit) -> i32;
    }

    #[test]
    fn linux_close_range_preserves_pipe_and_closes_high_fd() {
        let (read, write) = isolated_pipe().unwrap(); // actual production constructor
        let fds = [read, write];
        for fd in fds { assert_eq!(unsafe { fcntl(fd, 1) } & 1, 1, "pipe2 must set CLOEXEC atomically"); }
        let mut limit = RLimit { rlim_cur: 0, rlim_max: 0 };
        assert_eq!(unsafe { getrlimit(RLIMIT_NOFILE, &mut limit) }, 0);
        let minimum = limit.rlim_cur.saturating_sub(1).min(8192) as i32;
        if minimum < 4096 {
            unsafe { close(read); close(write); }
            assert!(!unsafe { close_fd_range(10, 9) });
            eprintln!("high-FD runtime probe unavailable at RLIMIT_NOFILE={}", limit.rlim_cur);
            return;
        }
        let high = unsafe { fcntl(fds[1], 1030, minimum) }; // F_DUPFD_CLOEXEC
        assert!(high >= minimum);
        let pid = unsafe { super::super::fork_test_child() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe {
                let closed = child_close_fds_except(fds[1]);
                let inaccessible = fcntl(high, 1) == -1 && last_errno() == 9;
                raw_write_all(fds[1], &[u8::from(closed && inaccessible)]);
                raw_sys_exit(0);
            }
        }
        unsafe { close(high); close(fds[1]); }
        let mut report = Vec::new();
        unsafe { std::fs::File::from_raw_fd(fds[0]) }.read_to_end(&mut report).unwrap();
        let mut status = 0;
        assert_eq!(unsafe { waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(status, 0);
        assert_eq!(report, [1]);
        assert!(!unsafe { close_fd_range(10, 9) }, "failed syscall must not report closure success");
    }
}
