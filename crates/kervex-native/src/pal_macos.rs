//! `macos-aarch64` (`apple-arm64`) backend for `crates/kervex-native/src/pal.rs`.
//!
//! Ported from `src/pal/macos_aarch64.rs` with zero external dependencies and
//! `#![deny(unsafe_op_in_unsafe_fn)]`.

use kervex_native_spec::{HostCtx, PalError, PalTargetInfo, SlotEntryFn, TrapKind};
use std::ffi::{c_char, c_void};
use std::mem::MaybeUninit;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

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

pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 35;
pub const ECHILD: i32 = 10;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const O_NONBLOCK: i32 = 0x4;
pub type NfdsT = u32;

const F_SETFD: i32 = 2;
const FD_CLOEXEC: i32 = 1;

pub const PROT_NONE: i32 = 0x0;
pub const PROT_READ: i32 = 0x1;
pub const PROT_WRITE: i32 = 0x2;
pub const PROT_EXEC: i32 = 0x4;

pub const MAP_PRIVATE: i32 = 0x0002;
pub const MAP_ANONYMOUS: i32 = 0x1000;

const VM_FLAGS_FIXED: i32 = 0;
const KERN_SUCCESS: i32 = 0;

pub const SIGILL: i32 = 4;
pub const SIGTRAP: i32 = 5;
pub const SIGFPE: i32 = 8;
pub const SIGBUS: i32 = 10;
pub const SIGSEGV: i32 = 11;
pub const SIGALRM: i32 = 14;
pub const SIGXCPU: i32 = 24;
pub const SIGUSR2: i32 = 31;
pub const FAULT_SIGNALS: [i32; 5] = [SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP];

const SA_ONSTACK: i32 = 0x0001;
const SA_SIGINFO: i32 = 0x0040;
const SS_DISABLE: i32 = 0x0004;

pub const SIG_BLOCK: i32 = 1;
pub const SIG_SETMASK: i32 = 3;

const SIGINFO_SI_CODE_OFFSET: usize = 8;
const SIGINFO_SI_PID_OFFSET: usize = 12;
const SIGINFO_SI_ADDR_OFFSET: usize = 24;
const UCONTEXT_MCONTEXT_OFFSET: usize = 48;
const MCONTEXT_SS_PC_OFFSET: usize = 16 + 256;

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
pub const TIOCGWINSZ: std::ffi::c_ulong = 0x4008_7468;

pub const SANDBOX_MECHANISM: &str = "seatbelt_deny_default";

type MachPort = u32;
pub type PthreadT = usize;
pub type PthreadKey = usize;
pub type SigSet = u32;
pub type SigJmpBuf = [u64; 25];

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
pub struct Termios {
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
    pub fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    pub fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
    pub fn munmap(addr: *mut c_void, len: usize) -> i32;

    fn mach_vm_allocate(target: MachPort, address: *mut u64, size: u64, flags: i32) -> i32;
    fn mach_vm_deallocate(target: MachPort, address: u64, size: u64) -> i32;
    fn sys_icache_invalidate(start: *mut c_void, len: usize);

    fn pipe(fds: *mut i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn _exit(status: i32) -> !;
    fn syscall(number: i32, ...) -> i32;
    fn getpid() -> i32;
    fn setrlimit(resource: i32, rlp: *const RLimit) -> i32;
    fn sysctlbyname(
        name: *const c_char,
        old: *mut c_void,
        oldlen: *mut usize,
        new: *mut c_void,
        newlen: usize,
    ) -> i32;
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
    pub fn isatty(fd: i32) -> i32;
    pub fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
    pub fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
    pub fn ioctl(fd: i32, request: std::ffi::c_ulong, ...) -> i32;

    fn sigaction(sig: i32, act: *const SigAction, oact: *mut SigAction) -> i32;
    fn sigaltstack(ss: *const StackT, oss: *mut StackT) -> i32;
    pub fn siglongjmp(env: *mut SigJmpBuf, val: i32) -> !;
    pub fn pthread_sigmask(how: i32, set: *const SigSet, old: *mut SigSet) -> i32;
    pub fn sigemptyset(set: *mut SigSet) -> i32;
    pub fn sigaddset(set: *mut SigSet, sig: i32) -> i32;
    pub fn sigdelset(set: *mut SigSet, sig: i32) -> i32;
    pub fn sigismember(set: *const SigSet, sig: i32) -> i32;
    pub fn sigpending(set: *mut SigSet) -> i32;
    fn sigwait(set: *const SigSet, sig: *mut i32) -> i32;
    pub fn kervex_native_trap_boundary(
        env: *mut SigJmpBuf,
        invoke: unsafe extern "C" fn(*mut c_void),
        context: *mut c_void,
    ) -> i32;

    pub fn pthread_self() -> PthreadT;
    pub fn pthread_kill(thread: PthreadT, sig: i32) -> i32;
    pub fn pthread_key_create(
        key: *mut PthreadKey,
        destructor: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> i32;
    pub fn pthread_setspecific(key: PthreadKey, value: *const c_void) -> i32;
    pub fn pthread_getspecific(key: PthreadKey) -> *mut c_void;
}

core::arch::global_asm!(
    ".text",
    ".p2align 2",
    ".globl _kervex_native_trap_boundary",
    "_kervex_native_trap_boundary:",
    "stp x29, x30, [sp, #-32]!",
    "stp x19, x20, [sp, #16]",
    "mov x29, sp",
    "mov x19, x1",
    "mov x20, x2",
    "mov w1, #0",
    "bl _sigsetjmp",
    "cbnz w0, 2f",
    "mov x0, x20",
    "blr x19",
    "mov w0, #0",
    "2:",
    "ldp x19, x20, [sp, #16]",
    "ldp x29, x30, [sp], #32",
    "ret",
);

#[inline]
pub fn empty_sigset() -> SigSet {
    0
}

#[inline]
pub fn last_errno() -> i32 {
    unsafe { *__error() }
}

pub fn alloc_fixed_rw(hint_addr: usize, usable_size: usize) -> Result<(*mut u8, i32), PalError> {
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
    let rc = unsafe { mprotect(base.cast(), usable_size, PROT_READ | PROT_WRITE) };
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
    Ok((base, super::REGION_FLAG_MACH_VM))
}

pub fn dealloc_region(base: *mut u8, size: usize, flags: i32) -> Result<(), PalError> {
    if (flags & super::REGION_FLAG_MACH_VM) != 0 {
        let kr = unsafe { mach_vm_deallocate(mach_task_self_, base as u64, size as u64) };
        if kr != KERN_SUCCESS {
            return Err(PalError::MachError {
                op: "mach_vm_deallocate",
                kern_return: kr,
            });
        }
    } else {
        let rc = unsafe { munmap(base.cast(), size) };
        if rc != 0 {
            return Err(PalError::OsError {
                op: "munmap",
                errno: last_errno(),
            });
        }
    }
    Ok(())
}

#[inline]
pub fn sync_icache(addr: *const u8, len: usize) {
    unsafe {
        sys_icache_invalidate(addr as *mut c_void, len);
    }
}

pub fn leave_streaming_mode() {
    static HAS_SME: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        let (mut value, mut len) = (0i32, std::mem::size_of::<i32>());
        let rc = unsafe {
            sysctlbyname(
                c"hw.optional.arm.FEAT_SME".as_ptr(),
                (&raw mut value).cast(),
                &mut len,
                ptr::null_mut(),
                0,
            )
        };
        rc == 0 && value == 1
    });
    if *HAS_SME {
        unsafe {
            core::arch::asm!(
                ".inst 0xd503467f",
                clobber_abi("C"),
                out("v8") _,
                out("v9") _,
                out("v10") _,
                out("v11") _,
                out("v12") _,
                out("v13") _,
                out("v14") _,
                out("v15") _,
                options(nomem, nostack),
            );
        }
    }
}

pub fn leave_alt_stack() {
    const SYS_SIGRETURN: i32 = 184;
    const UC_RESET_ALT_STACK: i32 = 0x8000_0000_u32 as i32;
    if unsafe { syscall(SYS_SIGRETURN, ptr::null_mut::<c_void>(), UC_RESET_ALT_STACK, 0) } != 0 {
        std::process::abort();
    }
}

#[inline]
pub fn fp_control() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mrs {}, fpcr", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

#[inline]
pub unsafe fn set_fp_control(value: u64) {
    unsafe {
        core::arch::asm!("msr fpcr, {}", in(reg) value, options(nomem, nostack, preserves_flags));
    }
}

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
    leave_streaming_mode();
    let ret = unsafe { entry(ctx, in_ptr, in_len, out_ptr, out_cap) };
    leave_streaming_mode();
    compiler_fence(Ordering::SeqCst);
    ret
}

pub unsafe fn set_handler(sig: i32, handler: usize) -> Option<(usize, bool)> {
    let act = SigAction {
        sa_sigaction: handler,
        sa_mask: 0,
        sa_flags: SA_SIGINFO | SA_ONSTACK,
    };
    let mut old = act;
    (unsafe { sigaction(sig, &act, &mut old) } == 0)
        .then_some((old.sa_sigaction, old.sa_flags & SA_SIGINFO != 0))
}

pub unsafe fn set_alt_stack(stack: Option<(*mut u8, usize)>) -> bool {
    let (sp, size) = stack.unwrap_or((ptr::null_mut(), 0));
    let ss = StackT {
        ss_sp: sp.cast(),
        ss_size: size,
        ss_flags: if stack.is_some() { 0 } else { SS_DISABLE },
    };
    unsafe { sigaltstack(&ss, ptr::null_mut()) == 0 }
}

/// Consume any pending `SIGUSR2` while it is already blocked on the calling thread.
/// Uses `sigwait` only when `sigismember(&pending, SIGUSR2) == 1` so it never blocks.
pub fn drain_pending_sigusr2() {
    let mut set = empty_sigset();
    unsafe {
        sigemptyset(&mut set);
        sigaddset(&mut set, SIGUSR2);
    }
    loop {
        let mut pending = empty_sigset();
        if unsafe { sigpending(&mut pending) } != 0 {
            break;
        }
        if unsafe { sigismember(&pending, SIGUSR2) } != 1 {
            break;
        }
        let mut caught: i32 = 0;
        let rc = unsafe { sigwait(&set, &mut caught) };
        if rc != 0 && rc != EINTR {
            break;
        }
    }
}

pub fn signal_to_trap_kind(sig: i32) -> TrapKind {
    match sig {
        SIGSEGV => TrapKind::Segv,
        SIGBUS => TrapKind::Bus,
        SIGILL => TrapKind::Ill,
        SIGFPE => TrapKind::Fpe,
        SIGTRAP => TrapKind::Trap,
        SIGUSR2 | SIGALRM | SIGXCPU => TrapKind::Timeout,
        _ => TrapKind::None,
    }
}

pub unsafe fn sent_by_process(sig: i32, info: *const c_void) -> bool {
    if info.is_null() {
        return false;
    }
    let field =
        |offset: usize| unsafe { ptr::read_unaligned((info as *const u8).add(offset) as *const i32) };
    match sig {
        SIGTRAP => field(SIGINFO_SI_PID_OFFSET) != 0,
        SIGFPE => field(SIGINFO_SI_CODE_OFFSET) == 0,
        _ => false,
    }
}

pub unsafe fn extract_fault_addr(sig: i32, info: *const c_void) -> usize {
    if sig == SIGUSR2 || info.is_null() {
        return 0;
    }
    unsafe {
        let p = (info as *const u8).add(SIGINFO_SI_ADDR_OFFSET) as *const usize;
        ptr::read_unaligned(p)
    }
}

pub unsafe fn extract_fault_pc(ucontext: *const c_void) -> usize {
    if ucontext.is_null() {
        return 0;
    }
    unsafe {
        let mctx_ptr_addr =
            (ucontext as *const u8).add(UCONTEXT_MCONTEXT_OFFSET) as *const *const u8;
        let mctx = ptr::read_unaligned(mctx_ptr_addr);
        if mctx.is_null() {
            return 0;
        }
        let pc_ptr = mctx.add(MCONTEXT_SS_PC_OFFSET) as *const u64;
        ptr::read_unaligned(pc_ptr) as usize
    }
}

pub unsafe fn raw_sys_exit(code: usize) -> ! {
    unsafe { _exit(code as i32) }
}

pub fn isolated_pipe() -> Result<(i32, i32), PalError> {
    let mut fds = [-1i32; 2];
    if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
        return Err(PalError::OsError {
            op: "pipe(isolated_call)",
            errno: last_errno(),
        });
    }
    if fds
        .iter()
        .any(|&fd| unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } < 0)
    {
        let errno = last_errno();
        unsafe {
            let _ = close(fds[0]);
            let _ = close(fds[1]);
        }
        return Err(PalError::OsError {
            op: "fcntl(CLOEXEC isolated pipe)",
            errno,
        });
    }
    Ok((fds[0], fds[1]))
}

pub unsafe fn child_close_fds_except(keep_fd: i32) -> bool {
    let mut buf = [ProcFdInfo {
        proc_fd: 0,
        proc_fdtype: 0,
    }; 256];
    loop {
        let size = std::mem::size_of_val(&buf) as i32;
        let n = unsafe { proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, buf.as_mut_ptr().cast(), size) };
        if n <= 0 {
            return false;
        }
        let listed = &buf[..n as usize / std::mem::size_of::<ProcFdInfo>()];
        let mut closed_any = false;
        for info in listed.iter().filter(|info| info.proc_fd != keep_fd) {
            if unsafe { close(info.proc_fd) } != 0 {
                return false;
            }
            closed_any = true;
        }
        if !closed_any {
            return true;
        }
    }
}

pub unsafe fn child_apply_rlimits(cpu_secs: u64) -> bool {
    let cpu = cpu_secs.max(1);
    let limits = [
        (RLIMIT_CPU, cpu, cpu.saturating_add(1)),
        (RLIMIT_FSIZE, 16 << 20, 16 << 20),
        (RLIMIT_CORE, 0, 0),
    ];
    limits.iter().all(|&(res, soft, hard)| unsafe {
        setrlimit(
            res,
            &RLimit {
                rlim_cur: soft,
                rlim_max: hard,
            },
        ) == 0
    })
}

pub unsafe fn child_scrub_env() {
    static mut EMPTY_ENV: [*mut c_char; 1] = [ptr::null_mut()];
    let env_ptr = unsafe { _NSGetEnviron() };
    if !env_ptr.is_null() {
        unsafe {
            *env_ptr = (&raw mut EMPTY_ENV).cast();
        }
    }
}

pub unsafe fn child_enter_sandbox() -> Result<(), i32> {
    let mut err_buf: *mut c_char = ptr::null_mut();
    let rc = unsafe { sandbox_init(c"(version 1)(deny default)".as_ptr(), 0, &mut err_buf) };
    let errno = last_errno();
    if !err_buf.is_null() {
        unsafe { sandbox_free_error(err_buf) };
    }
    if rc == 0 {
        Ok(())
    } else {
        Err(errno)
    }
}

pub fn enter_raw_mode() -> Result<Option<Termios>, PalError> {
    if unsafe { isatty(0) != 1 } {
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

pub fn restore_mode(orig: &Termios) {
    unsafe {
        let _ = tcsetattr(0, TCSANOW, orig);
    }
}
