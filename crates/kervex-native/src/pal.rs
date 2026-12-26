//! Layer 0 Platform Abstraction Layer implementation for `kervex-native`.
//!
//! Implements `CodeRegionPort`, `DataRegionPort`, `ExecutableMemoryPort`,
//! `AbiTrampolinePort`, `TrapDispatcherPort`, `RawModeGuardPort`, and `TtyPort`
//! with zero external dependencies and `#![deny(unsafe_op_in_unsafe_fn)]`.

use kervex_native_spec::{
    AbiTrampolinePort, CodeRegionPort, DataRegionPort, ExecutableMemoryPort, HostCtx,
    IsolatedCallConfig, IsolatedCallOutcome, IsolationStatus, PalError, PalTargetInfo,
    RawModeGuardPort, SlotEntryFn, TrapDispatcherPort, TrapInfo, TrapKind, TtyPort,
};
use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{compiler_fence, AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Once};
use std::time::{Duration, Instant};

#[allow(dead_code)]
const REGION_FLAG_GUARDED: i32 = 1 << 0;
#[allow(dead_code)]
const REGION_FLAG_FIXED: i32 = 1 << 1;
#[allow(dead_code)]
const REGION_FLAG_MACH_VM: i32 = 1 << 2;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod sys {
    use super::*;

    pub const PAGE_SIZE: usize = 4 * 1024;
    pub const MIN_FIXED_ADDR: usize = 0x10000;
    pub const DEFAULT_CODE_BASE: usize = 0x10_0000;

    pub const TARGET_INFO: PalTargetInfo = PalTargetInfo {
        pal_id: "linux-x86_64",
        mukoz_routine_target: "x86_64/raw/sysv-x86_64/none",
        mukoz_process_target: "x86_64/elf/sysv-x86_64/linux",
        abi: "sysv-x86_64",
        page_size: PAGE_SIZE,
        min_fixed_addr: MIN_FIXED_ADDR,
        default_code_base: DEFAULT_CODE_BASE,
    };

    pub const EINTR: i32 = 4;
    pub const EAGAIN: i32 = 11;
    pub const ECHILD: i32 = 10;
    pub const F_GETFL: i32 = 3;
    pub const F_SETFL: i32 = 4;
    pub const O_NONBLOCK: i32 = 0x800;
    pub type NfdsT = u64;

    pub const PROT_NONE: i32 = 0x0;
    pub const PROT_READ: i32 = 0x1;
    pub const PROT_WRITE: i32 = 0x2;
    pub const PROT_EXEC: i32 = 0x4;
    pub const MAP_PRIVATE: i32 = 0x02;
    pub const MAP_ANONYMOUS: i32 = 0x20;
    pub const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;
    pub const O_CLOEXEC: i32 = 0x8_0000;

    pub const SIGILL: i32 = 4;
    pub const SIGTRAP: i32 = 5;
    pub const SIGBUS: i32 = 7;
    pub const SIGFPE: i32 = 8;
    pub const SIGSEGV: i32 = 11;
    pub const SIGUSR2: i32 = 12;
    pub const SIGALRM: i32 = 14;
    pub const SIGSYS: i32 = 31;
    pub const FAULT_SIGNALS: [i32; 5] = [SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP];

    pub const SA_SIGINFO: i32 = 0x0000_0004;
    pub const SA_ONSTACK: i32 = 0x0800_0000;
    pub const SS_DISABLE: i32 = 0x0002;
    pub const SIG_BLOCK: i32 = 0;
    pub const SIG_SETMASK: i32 = 2;

    const SIGINFO_SI_CODE_OFFSET: usize = 8;
    const SIGINFO_SI_ADDR_OFFSET: usize = 16;
    const UCONTEXT_REG_RIP_OFFSET: usize = 40 + 16 * 8;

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
    pub const TIOCGWINSZ: std::ffi::c_ulong = 0x5413;

    pub const SANDBOX_MECHANISM: &str = "seccomp_strict";

    pub type PthreadT = usize;
    pub type PthreadKey = u32;
    pub type SigSet = [u64; 16];
    pub type SigJmpBuf = [u64; 25];

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SigAction {
        pub sa_sigaction: usize,
        pub sa_mask: SigSet,
        pub sa_flags: i32,
        pub _pad: i32,
        pub sa_restorer: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct StackT {
        pub ss_sp: *mut c_void,
        pub ss_flags: i32,
        pub _pad: i32,
        pub ss_size: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RLimit {
        rlim_cur: u64,
        rlim_max: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct Termios {
        pub c_iflag: u32,
        pub c_oflag: u32,
        pub c_cflag: u32,
        pub c_lflag: u32,
        pub c_line: u8,
        pub c_cc: [u8; 32],
        pub c_ispeed: u32,
        pub c_ospeed: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TimeSpec {
        tv_sec: i64,
        tv_nsec: i64,
    }

    extern "C" {
        fn __errno_location() -> *mut i32;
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
        pub fn pipe2(fds: *mut i32, flags: i32) -> i32;
        fn syscall(number: isize, ...) -> isize;
        fn setrlimit(resource: i32, rlp: *const RLimit) -> i32;
        fn clearenv() -> i32;
        fn prctl(option: i32, ...) -> i32;
        pub fn isatty(fd: i32) -> i32;
        pub fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
        pub fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
        pub fn ioctl(fd: i32, request: std::ffi::c_ulong, ...) -> i32;
        pub fn sigaction(sig: i32, act: *const SigAction, oact: *mut SigAction) -> i32;
        pub fn sigaltstack(ss: *const StackT, oss: *mut StackT) -> i32;
        pub fn siglongjmp(env: *mut SigJmpBuf, val: i32) -> !;
        pub fn pthread_sigmask(how: i32, set: *const SigSet, old: *mut SigSet) -> i32;
        pub fn sigemptyset(set: *mut SigSet) -> i32;
        pub fn sigaddset(set: *mut SigSet, sig: i32) -> i32;
        pub fn sigdelset(set: *mut SigSet, sig: i32) -> i32;
        pub fn sigismember(set: *const SigSet, sig: i32) -> i32;
        fn sigtimedwait(set: *const SigSet, info: *mut c_void, timeout: *const TimeSpec) -> i32;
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
        ".p2align 4",
        ".globl kervex_native_trap_boundary",
        ".type kervex_native_trap_boundary,@function",
        "kervex_native_trap_boundary:",
        "push rbp",
        "push rbx",
        "push r12",
        "mov rbx, rsi",
        "mov r12, rdx",
        "xor esi, esi",
        "call __sigsetjmp",
        "test eax, eax",
        "jnz 2f",
        "mov rdi, r12",
        "call rbx",
        "xor eax, eax",
        "2:",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
        ".size kervex_native_trap_boundary, .-kervex_native_trap_boundary",
    );

    #[inline]
    pub fn empty_sigset() -> SigSet {
        [0u64; 16]
    }

    #[inline]
    pub fn last_errno() -> i32 {
        unsafe { *__errno_location() }
    }

    pub fn alloc_fixed_rw(hint_addr: usize, usable_size: usize) -> Result<(*mut u8, i32), PalError> {
        let p = unsafe {
            mmap(
                hint_addr as *mut c_void,
                usable_size,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        if p == usize::MAX as *mut c_void {
            return Err(PalError::FixedPlacementFailed {
                addr: hint_addr,
                code: last_errno(),
            });
        }
        if p as usize != hint_addr {
            unsafe {
                let _ = munmap(p, usable_size);
            }
            return Err(PalError::FixedPlacementFailed {
                addr: hint_addr,
                code: 17,
            });
        }
        Ok((p.cast(), REGION_FLAG_FIXED))
    }

    pub fn dealloc_region(base: *mut u8, size: usize, _flags: i32) -> Result<(), PalError> {
        let rc = unsafe { munmap(base.cast(), size) };
        if rc != 0 {
            return Err(PalError::OsError {
                op: "munmap",
                errno: last_errno(),
            });
        }
        Ok(())
    }

    #[inline]
    pub fn sync_icache(_addr: *const u8, _len: usize) {}

    #[inline]
    pub fn leave_streaming_mode() {}

    #[inline]
    pub fn leave_alt_stack() {}

    #[inline]
    pub fn fp_control() -> u64 {
        let (mut mxcsr, mut cw) = (0u32, 0u16);
        unsafe {
            core::arch::asm!(
                "stmxcsr [{m}]",
                "fnstcw [{c}]",
                m = in(reg) &mut mxcsr,
                c = in(reg) &mut cw,
                options(nostack, preserves_flags),
            );
        }
        u64::from(mxcsr) | (u64::from(cw) << 32)
    }

    #[inline]
    pub unsafe fn set_fp_control(value: u64) {
        let (mxcsr, cw) = (value as u32, (value >> 32) as u16);
        unsafe {
            core::arch::asm!(
                "ldmxcsr [{m}]",
                "fldcw [{c}]",
                m = in(reg) &mxcsr,
                c = in(reg) &cw,
                options(nostack, preserves_flags, readonly),
            );
        }
    }

    #[inline]
    pub unsafe fn abi_call_trampoline(
        entry: SlotEntryFn,
        ctx: *mut HostCtx,
        in_ptr: *const u8,
        in_len: usize,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> i64 {
        compiler_fence(Ordering::SeqCst);
        let ret = unsafe { entry(ctx, in_ptr, in_len, out_ptr, out_cap) };
        unsafe {
            core::arch::asm!("cld", options(nomem, nostack));
        }
        compiler_fence(Ordering::SeqCst);
        ret
    }

    pub unsafe fn set_handler(sig: i32, handler: usize) -> Option<(usize, bool)> {
        let act = SigAction {
            sa_sigaction: handler,
            sa_mask: [0u64; 16],
            sa_flags: SA_SIGINFO | SA_ONSTACK,
            _pad: 0,
            sa_restorer: 0,
        };
        let mut old = act;
        let rc = unsafe { sigaction(sig, &act, &mut old) };
        (rc == 0).then_some((old.sa_sigaction, old.sa_flags & SA_SIGINFO != 0))
    }

    pub unsafe fn set_alt_stack(stack: Option<(*mut u8, usize)>) -> bool {
        let (sp, size) = stack.unwrap_or((ptr::null_mut(), 0));
        let ss = StackT {
            ss_sp: sp.cast(),
            ss_flags: if stack.is_some() { 0 } else { SS_DISABLE },
            _pad: 0,
            ss_size: size,
        };
        unsafe { sigaltstack(&ss, ptr::null_mut()) == 0 }
    }

    /// Consume any pending `SIGUSR2` while it is blocked on the calling thread.
    pub fn drain_pending_sigusr2() {
        let mut set = empty_sigset();
        unsafe {
            sigemptyset(&mut set);
            sigaddset(&mut set, SIGUSR2);
        }
        let zero = TimeSpec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        loop {
            let rc = unsafe { sigtimedwait(&set, ptr::null_mut(), &zero) };
            if rc > 0 {
                continue;
            }
            if rc < 0 && last_errno() == EINTR {
                continue;
            }
            break;
        }
    }

    pub fn signal_to_trap_kind(sig: i32) -> TrapKind {
        match sig {
            SIGSEGV => TrapKind::Segv,
            SIGBUS => TrapKind::Bus,
            SIGILL | SIGSYS => TrapKind::Ill,
            SIGFPE => TrapKind::Fpe,
            SIGTRAP => TrapKind::Trap,
            SIGUSR2 | SIGALRM | 24 => TrapKind::Timeout,
            _ => TrapKind::None,
        }
    }

    pub unsafe fn sent_by_process(_sig: i32, info: *const c_void) -> bool {
        if info.is_null() {
            return true;
        }
        unsafe {
            ptr::read_unaligned((info as *const u8).add(SIGINFO_SI_CODE_OFFSET) as *const i32) <= 0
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
            let rip_ptr = (ucontext as *const u8).add(UCONTEXT_REG_RIP_OFFSET) as *const u64;
            ptr::read_unaligned(rip_ptr) as usize
        }
    }

    pub unsafe fn raw_sys_exit(code: usize) -> ! {
        unsafe {
            core::arch::asm!(
                "syscall",
                in("rax") 60usize,
                in("rdi") code,
                options(noreturn)
            );
        }
    }

    pub fn isolated_pipe() -> Result<(i32, i32), PalError> {
        let mut fds = [-1i32; 2];
        if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) } != 0 {
            return Err(PalError::OsError {
                op: "pipe2(isolated_call)",
                errno: last_errno(),
            });
        }
        Ok((fds[0], fds[1]))
    }

    pub unsafe fn child_close_fds_except(keep_fd: i32) -> bool {
        let ok_low = keep_fd == 0
            || unsafe { syscall(436, 0usize, (keep_fd - 1) as usize, 0usize) == 0 };
        let ok_high = unsafe { syscall(436, (keep_fd + 1) as usize, u32::MAX as usize, 0usize) == 0 };
        ok_low && ok_high
    }

    pub unsafe fn child_apply_rlimits(cpu_secs: u64) -> bool {
        let cpu = cpu_secs.max(1);
        let limits = [
            (RLIMIT_CPU, cpu, cpu.saturating_add(1)),
            (RLIMIT_FSIZE, 16 << 20, 16 << 20),
            (RLIMIT_NOFILE, 64, 64),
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
        unsafe {
            let _ = clearenv();
        }
    }

    pub unsafe fn child_enter_sandbox() -> Result<(), i32> {
        let ok = unsafe {
            prctl(PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) == 0
                && prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT, 0usize, 0usize, 0usize) == 0
        };
        if ok {
            Ok(())
        } else {
            Err(last_errno())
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
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[path = "pal_macos.rs"]
mod sys;

#[cfg(not(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64"),
)))]
compile_error!("crates/kervex-native supports only linux-x86_64 and macos-aarch64");

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

const SIGKILL_POSIX: i32 = 9;
const WNOHANG_POSIX: i32 = 1;

extern "C" {
    fn fork() -> i32;
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn poll(fds: *mut PollFd, nfds: sys::NfdsT, timeout: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
}

fn round_up_page(size: usize) -> Result<usize, PalError> {
    if size == 0 {
        return Err(PalError::InvalidArgument("allocation size must be nonzero"));
    }
    let rem = size % sys::PAGE_SIZE;
    if rem == 0 {
        Ok(size)
    } else {
        size.checked_add(sys::PAGE_SIZE - rem)
            .ok_or(PalError::InvalidArgument("size overflow"))
    }
}

// ---------------------------------------------------------------------------
// 1. DefaultCodeRegion / DefaultDataRegion / DefaultExecutableMemory
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct DefaultCodeRegion {
    base: *mut u8,
    size: usize,
    alloc_base: *mut u8,
    alloc_size: usize,
    writable: bool,
    executable: bool,
    platform_flags: i32,
}

unsafe impl Send for DefaultCodeRegion {}
unsafe impl Sync for DefaultCodeRegion {}

impl DefaultCodeRegion {
    fn from_raw(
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
}

impl CodeRegionPort for DefaultCodeRegion {
    fn base_addr(&self) -> usize {
        self.base as usize
    }

    fn size(&self) -> usize {
        self.size
    }

    fn is_writable(&self) -> bool {
        self.writable
    }

    fn is_executable(&self) -> bool {
        self.executable
    }

    fn has_guard_pages(&self) -> bool {
        (self.platform_flags & REGION_FLAG_GUARDED) != 0
    }

    fn platform_flags(&self) -> i32 {
        self.platform_flags
    }

    fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), PalError> {
        if !self.writable || self.executable {
            return Err(PalError::NotWritable);
        }
        let end = offset
            .checked_add(bytes.len())
            .ok_or(PalError::OutOfBounds {
                offset,
                len: bytes.len(),
                capacity: self.size,
            })?;
        if end > self.size {
            return Err(PalError::OutOfBounds {
                offset,
                len: bytes.len(),
                capacity: self.size,
            });
        }
        if bytes.is_empty() {
            return Ok(());
        }
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), self.base.add(offset), bytes.len());
        }
        Ok(())
    }

    fn seal_rx(&mut self) -> Result<(), PalError> {
        if !self.writable || self.executable {
            return Err(PalError::NotWritable);
        }
        if self.base.is_null() {
            return Err(PalError::InvalidArgument("cannot seal freed region"));
        }
        let rc = unsafe { sys::mprotect(self.base.cast(), self.size, sys::PROT_READ | sys::PROT_EXEC) };
        if rc != 0 {
            return Err(PalError::OsError {
                op: "mprotect(RX)",
                errno: sys::last_errno(),
            });
        }
        sys::sync_icache(self.base, self.size);
        self.writable = false;
        self.executable = true;
        Ok(())
    }

    fn free(&mut self) -> Result<(), PalError> {
        let alloc_base = self.alloc_base;
        let alloc_size = self.alloc_size;
        let flags = self.platform_flags;
        self.base = ptr::null_mut();
        self.size = 0;
        self.alloc_base = ptr::null_mut();
        self.alloc_size = 0;
        self.writable = false;
        self.executable = false;
        self.platform_flags = 0;
        if alloc_base.is_null() || alloc_size == 0 {
            return Ok(());
        }
        sys::dealloc_region(alloc_base, alloc_size, flags)
    }

    fn entry_fn_at(&self, offset: usize) -> Result<SlotEntryFn, PalError> {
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
        let p = unsafe { (self.base as *const u8).add(offset) };
        Ok(unsafe { std::mem::transmute::<*const u8, SlotEntryFn>(p) })
    }
}

impl Drop for DefaultCodeRegion {
    fn drop(&mut self) {
        let _ = self.free();
    }
}

#[derive(Debug)]
pub struct DefaultDataRegion {
    base: *mut u8,
    size: usize,
    writable: bool,
    platform_flags: i32,
}

unsafe impl Send for DefaultDataRegion {}
unsafe impl Sync for DefaultDataRegion {}

impl DataRegionPort for DefaultDataRegion {
    fn base_addr(&self) -> usize {
        self.base as usize
    }

    fn size(&self) -> usize {
        self.size
    }

    fn is_writable(&self) -> bool {
        self.writable
    }

    fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), PalError> {
        if !self.writable {
            return Err(PalError::NotWritable);
        }
        let end = offset
            .checked_add(bytes.len())
            .ok_or(PalError::OutOfBounds {
                offset,
                len: bytes.len(),
                capacity: self.size,
            })?;
        if end > self.size {
            return Err(PalError::OutOfBounds {
                offset,
                len: bytes.len(),
                capacity: self.size,
            });
        }
        if bytes.is_empty() {
            return Ok(());
        }
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), self.base.add(offset), bytes.len());
        }
        Ok(())
    }

    fn seal_ro(&mut self) -> Result<(), PalError> {
        if self.base.is_null() {
            return Err(PalError::InvalidArgument("cannot seal freed data region"));
        }
        let rc = unsafe { sys::mprotect(self.base.cast(), self.size, sys::PROT_READ) };
        if rc != 0 {
            return Err(PalError::OsError {
                op: "mprotect(RO)",
                errno: sys::last_errno(),
            });
        }
        self.writable = false;
        Ok(())
    }

    fn unseal_rw(&mut self) -> Result<(), PalError> {
        if self.base.is_null() {
            return Err(PalError::InvalidArgument("cannot unseal freed data region"));
        }
        let rc = unsafe {
            sys::mprotect(
                self.base.cast(),
                self.size,
                sys::PROT_READ | sys::PROT_WRITE,
            )
        };
        if rc != 0 {
            return Err(PalError::OsError {
                op: "mprotect(RW)",
                errno: sys::last_errno(),
            });
        }
        self.writable = true;
        Ok(())
    }

    fn free(&mut self) -> Result<(), PalError> {
        let base = self.base;
        let size = self.size;
        let flags = self.platform_flags;
        self.base = ptr::null_mut();
        self.size = 0;
        self.writable = false;
        self.platform_flags = 0;
        if base.is_null() || size == 0 {
            return Ok(());
        }
        sys::dealloc_region(base, size, flags)
    }

    fn as_slice(&self) -> &[u8] {
        if self.base.is_null() || self.size == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.base as *const u8, self.size) }
        }
    }
}

impl Drop for DefaultDataRegion {
    fn drop(&mut self) {
        let _ = self.free();
    }
}

pub struct DefaultExecutableMemory;

impl ExecutableMemoryPort for DefaultExecutableMemory {
    type CodeRegion = DefaultCodeRegion;
    type DataRegion = DefaultDataRegion;

    fn target_info(&self) -> PalTargetInfo {
        sys::TARGET_INFO
    }

    fn page_size(&self) -> usize {
        sys::PAGE_SIZE
    }

    fn alloc_code_rw(&self, hint_addr: usize, size: usize) -> Result<Self::CodeRegion, PalError> {
        let usable_size = round_up_page(size)?;
        if hint_addr != 0 {
            if hint_addr < sys::MIN_FIXED_ADDR {
                return Err(PalError::AddressBelowMin {
                    addr: hint_addr,
                    min: sys::MIN_FIXED_ADDR,
                });
            }
            if !hint_addr.is_multiple_of(sys::PAGE_SIZE) {
                return Err(PalError::InvalidArgument(
                    "hint_addr must be aligned to page size",
                ));
            }
            let (base, flags) = sys::alloc_fixed_rw(hint_addr, usable_size)?;
            return Ok(DefaultCodeRegion::from_raw(
                base,
                usable_size,
                base,
                usable_size,
                flags,
            ));
        }

        let total = usable_size
            .checked_add(2 * sys::PAGE_SIZE)
            .ok_or(PalError::InvalidArgument("guarded allocation size overflow"))?;
        let raw = unsafe {
            sys::mmap(
                ptr::null_mut(),
                total,
                sys::PROT_NONE,
                sys::MAP_PRIVATE | sys::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == usize::MAX as *mut c_void {
            return Err(PalError::OsError {
                op: "mmap(PROT_NONE)",
                errno: sys::last_errno(),
            });
        }
        let base = unsafe { (raw as *mut u8).add(sys::PAGE_SIZE) };
        let rc = unsafe { sys::mprotect(base.cast(), usable_size, sys::PROT_READ | sys::PROT_WRITE) };
        if rc != 0 {
            let errno = sys::last_errno();
            unsafe {
                let _ = sys::munmap(raw, total);
            }
            return Err(PalError::OsError {
                op: "mprotect(RW)",
                errno,
            });
        }
        Ok(DefaultCodeRegion::from_raw(
            base,
            usable_size,
            raw.cast(),
            total,
            REGION_FLAG_GUARDED,
        ))
    }

    fn alloc_data_rw(&self, hint_addr: usize, size: usize) -> Result<Self::DataRegion, PalError> {
        let usable_size = round_up_page(size)?;
        if hint_addr != 0 {
            if hint_addr < sys::MIN_FIXED_ADDR {
                return Err(PalError::AddressBelowMin {
                    addr: hint_addr,
                    min: sys::MIN_FIXED_ADDR,
                });
            }
            if !hint_addr.is_multiple_of(sys::PAGE_SIZE) {
                return Err(PalError::InvalidArgument(
                    "hint_addr must be aligned to page size",
                ));
            }
            let (base, flags) = sys::alloc_fixed_rw(hint_addr, usable_size)?;
            return Ok(DefaultDataRegion {
                base,
                size: usable_size,
                writable: true,
                platform_flags: flags,
            });
        }

        let raw = unsafe {
            sys::mmap(
                ptr::null_mut(),
                usable_size,
                sys::PROT_READ | sys::PROT_WRITE,
                sys::MAP_PRIVATE | sys::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == usize::MAX as *mut c_void {
            return Err(PalError::OsError {
                op: "mmap(RW)",
                errno: sys::last_errno(),
            });
        }
        Ok(DefaultDataRegion {
            base: raw.cast(),
            size: usable_size,
            writable: true,
            platform_flags: 0,
        })
    }
}

// ---------------------------------------------------------------------------
// 2. AbiTrampolinePort
// ---------------------------------------------------------------------------

pub struct DefaultAbiTrampoline;

impl AbiTrampolinePort for DefaultAbiTrampoline {
    unsafe fn abi_call(
        &self,
        entry: SlotEntryFn,
        ctx: *mut HostCtx,
        in_ptr: *const u8,
        in_len: usize,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> Result<i64, PalError> {
        if in_len > 0 && in_ptr.is_null() {
            return Err(PalError::InvalidArgument("null in_ptr with nonzero in_len"));
        }
        if out_cap > 0 && out_ptr.is_null() {
            return Err(PalError::InvalidArgument(
                "null out_ptr with nonzero out_cap",
            ));
        }
        let ret = unsafe { sys::abi_call_trampoline(entry, ctx, in_ptr, in_len, out_ptr, out_cap) };
        Ok(ret)
    }
}

// ---------------------------------------------------------------------------
// 3. DefaultTrapDispatcher (SA_ONSTACK trap recovery + isolated worker)
// ---------------------------------------------------------------------------

#[repr(C)]
struct TrapFrame {
    jmp_buf: UnsafeCell<sys::SigJmpBuf>,
    active: AtomicBool,
    trap_kind: AtomicU32,
    fault_addr: AtomicUsize,
    fault_pc: AtomicUsize,
    deadline: Option<Instant>,
    guest_mask: sys::SigSet,
    core_fp: u64,
}

const ALT_STACK_SIZE: usize = 128 * 1024;
const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;

static TRAP_INIT: Once = Once::new();
static TRAP_TLS_KEY: AtomicUsize = AtomicUsize::new(0);
static TRAP_INIT_OK: AtomicBool = AtomicBool::new(false);
static PREVIOUS_HANDLER: [AtomicUsize; sys::FAULT_SIGNALS.len() + 1] =
    [const { AtomicUsize::new(SIG_DFL) }; sys::FAULT_SIGNALS.len() + 1];
static PREVIOUS_SIGINFO: [AtomicBool; sys::FAULT_SIGNALS.len() + 1] =
    [const { AtomicBool::new(false) }; sys::FAULT_SIGNALS.len() + 1];

fn trap_signals() -> impl Iterator<Item = i32> {
    sys::FAULT_SIGNALS.into_iter().chain([sys::SIGUSR2])
}

fn current_trap_frame() -> *mut TrapFrame {
    if !TRAP_INIT_OK.load(Ordering::Acquire) {
        return ptr::null_mut();
    }
    unsafe { sys::pthread_getspecific(TRAP_TLS_KEY.load(Ordering::Acquire) as sys::PthreadKey).cast() }
}

unsafe fn set_trap_frame(frame: *mut TrapFrame) -> Result<(), PalError> {
    let rc = unsafe {
        sys::pthread_setspecific(
            TRAP_TLS_KEY.load(Ordering::Acquire) as sys::PthreadKey,
            frame.cast(),
        )
    };
    if rc != 0 {
        return Err(PalError::OsError {
            op: "pthread_setspecific",
            errno: rc,
        });
    }
    Ok(())
}

struct AltStackGuard(*mut [u8]);

impl AltStackGuard {
    fn install() -> Result<Self, PalError> {
        let stack = Box::into_raw(vec![0u8; ALT_STACK_SIZE].into_boxed_slice());
        if unsafe { sys::set_alt_stack(Some((stack.cast(), ALT_STACK_SIZE))) } {
            return Ok(Self(stack));
        }
        let errno = sys::last_errno();
        drop(unsafe { Box::from_raw(stack) });
        Err(PalError::OsError {
            op: "sigaltstack",
            errno,
        })
    }
}

impl Drop for AltStackGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = sys::set_alt_stack(None);
            drop(Box::from_raw(self.0));
        }
    }
}

thread_local! {
    static THREAD_ALT_STACK: Result<AltStackGuard, PalError> = AltStackGuard::install();
    static HOSTCALL_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

unsafe fn chain_previous_handler(sig: i32, sent: bool, info: *const c_void, ucontext: *const c_void) {
    let Some(index) = trap_signals().position(|s| s == sig) else {
        return;
    };
    let terminate = || unsafe {
        let _ = sys::set_handler(sig, SIG_DFL);
        let _ = sys::pthread_kill(sys::pthread_self(), sig);
    };
    match PREVIOUS_HANDLER[index].load(Ordering::Acquire) {
        SIG_IGN if sent => {}
        SIG_DFL | SIG_IGN => terminate(),
        handler => {
            if PREVIOUS_SIGINFO[index].load(Ordering::Acquire) {
                let f = unsafe {
                    std::mem::transmute::<usize, unsafe extern "C" fn(i32, *const c_void, *const c_void)>(
                        handler,
                    )
                };
                unsafe { f(sig, info, ucontext) };
            } else {
                let f = unsafe { std::mem::transmute::<usize, unsafe extern "C" fn(i32)>(handler) };
                unsafe { f(sig) };
            }
            let ours = trap_signal_handler as *const () as usize;
            let kept = unsafe { sys::set_handler(sig, ours) }.map(|(left, _)| left);
            if kept != Some(ours) && !sent {
                terminate();
            }
        }
    }
}

unsafe extern "C" fn trap_signal_handler(sig: i32, info: *const c_void, ucontext: *const c_void) {
    sys::leave_streaming_mode();
    let frame = current_trap_frame();
    let timeout = sig == sys::SIGUSR2;
    let sent = timeout || unsafe { sys::sent_by_process(sig, info) };
    let ours = if timeout {
        !frame.is_null() && unsafe { (*frame).deadline.is_some_and(|d| Instant::now() >= d) }
    } else {
        !sent
    };
    if ours && !frame.is_null() {
        let frame_ref = unsafe { &*frame };
        if frame_ref
            .active
            .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            frame_ref
                .trap_kind
                .store(sys::signal_to_trap_kind(sig) as u32, Ordering::SeqCst);
            frame_ref
                .fault_addr
                .store(unsafe { sys::extract_fault_addr(sig, info) }, Ordering::SeqCst);
            frame_ref
                .fault_pc
                .store(unsafe { sys::extract_fault_pc(ucontext) }, Ordering::SeqCst);
            unsafe { sys::siglongjmp(frame_ref.jmp_buf.get(), 1) };
        }
    }
    if timeout && ours {
        return;
    }
    unsafe { chain_previous_handler(sig, sent, info, ucontext) };
}

fn ensure_trap_runtime() -> Result<(), PalError> {
    TRAP_INIT.call_once(|| {
        let mut key: sys::PthreadKey = 0;
        if unsafe { sys::pthread_key_create(&mut key, None) } != 0 {
            return;
        }
        TRAP_TLS_KEY.store(key as usize, Ordering::Release);
        sys::leave_streaming_mode();
        let handler = trap_signal_handler as *const () as usize;
        for (index, sig) in trap_signals().enumerate() {
            let Some((previous, siginfo)) = (unsafe { sys::set_handler(sig, handler) }) else {
                return;
            };
            PREVIOUS_HANDLER[index].store(previous, Ordering::Release);
            PREVIOUS_SIGINFO[index].store(siginfo, Ordering::Release);
        }
        TRAP_INIT_OK.store(true, Ordering::Release);
    });
    if !TRAP_INIT_OK.load(Ordering::Acquire) {
        return Err(PalError::OsError {
            op: "trap_runtime_init",
            errno: sys::last_errno(),
        });
    }
    THREAD_ALT_STACK.with(|res| match res {
        Ok(_) => Ok(()),
        Err(e) => Err(e.clone()),
    })
}

fn timeout_set() -> sys::SigSet {
    let mut set = sys::empty_sigset();
    unsafe {
        sys::sigemptyset(&mut set);
        sys::sigaddset(&mut set, sys::SIGUSR2);
    }
    set
}

fn require_mask(operation: i32, set: &sys::SigSet) {
    if unsafe { sys::pthread_sigmask(operation, set, ptr::null_mut()) } != 0 {
        std::process::abort();
    }
}

struct TimeoutMask(sys::SigSet);

fn block_timeout() -> Result<TimeoutMask, PalError> {
    let mut old = sys::empty_sigset();
    let set = timeout_set();
    let rc = unsafe { sys::pthread_sigmask(sys::SIG_BLOCK, &set, &mut old) };
    if rc != 0 {
        return Err(PalError::OsError {
            op: "pthread_sigmask",
            errno: rc,
        });
    }
    Ok(TimeoutMask(old))
}

impl Drop for TimeoutMask {
    fn drop(&mut self) {
        require_mask(sys::SIG_SETMASK, &self.0);
    }
}

struct TrapGuard {
    frame: *mut TrapFrame,
    watchdog_state: Arc<(Mutex<bool>, Condvar)>,
    watchdog: Option<std::thread::JoinHandle<()>>,
}

impl Drop for TrapGuard {
    fn drop(&mut self) {
        unsafe { (*self.frame).active.store(false, Ordering::SeqCst) };
        let _drain_mask = block_timeout().unwrap_or_else(|_| std::process::abort());
        let (lock, cvar) = &*self.watchdog_state;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cvar.notify_all();
        if let Some(handle) = self.watchdog.take() {
            let _ = handle.join();
        }
        // Watchdog is joined and SIGUSR2 is blocked; consume any pending SIGUSR2
        // while the trap frame is still installed, then clear the frame.
        sys::drain_pending_sigusr2();
        let _ = unsafe { set_trap_frame(ptr::null_mut()) };
    }
}

fn trap_kind_from_u32(v: u32) -> TrapKind {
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

/// Suspend trap recovery while inside a hostcall callback so Rust frames always unwind cleanly.
pub(crate) fn run_in_hostcall<T>(f: impl FnOnce() -> T) -> T {
    let frame = current_trap_frame();
    if frame.is_null() {
        return f();
    }
    let depth = HOSTCALL_DEPTH.with(|d| {
        let cur = d.get();
        d.set(cur.saturating_add(1));
        cur
    });
    if depth == 0 {
        unsafe { (*frame).active.store(false, Ordering::SeqCst) };
    }
    struct Guard(*mut TrapFrame, usize);
    impl Drop for Guard {
        fn drop(&mut self) {
            HOSTCALL_DEPTH.with(|d| d.set(self.1));
            if self.1 == 0 && !self.0.is_null() {
                unsafe { (*self.0).active.store(true, Ordering::SeqCst) };
            }
        }
    }
    let _g = Guard(frame, depth);
    f()
}

struct IsolatedChildGuard {
    pid: i32,
    pipe: Option<OwnedFd>,
}

impl IsolatedChildGuard {
    fn reap(&mut self, options: i32) -> Result<Option<i32>, PalError> {
        if self.pid <= 0 {
            return Ok(None);
        }
        loop {
            let mut status = 0;
            let r = unsafe { waitpid(self.pid, &mut status, options) };
            if r == self.pid {
                self.pid = 0;
                return Ok(Some(status));
            }
            if r == 0 {
                return Ok(None);
            }
            let errno = sys::last_errno();
            if errno == sys::EINTR {
                continue;
            }
            if errno == sys::ECHILD {
                self.pid = 0;
            }
            return Err(PalError::OsError {
                op: "waitpid(isolated_call)",
                errno,
            });
        }
    }
}

impl Drop for IsolatedChildGuard {
    fn drop(&mut self) {
        drop(self.pipe.take());
        if self.pid > 0 {
            unsafe {
                let _ = kill(self.pid, SIGKILL_POSIX);
            }
            let _ = self.reap(0);
        }
    }
}

unsafe fn raw_write_all(fd: i32, buf: &[u8]) {
    let mut off = 0usize;
    while off < buf.len() {
        let n = unsafe { write(fd, buf.as_ptr().add(off).cast(), buf.len() - off) };
        if n > 0 {
            off += n as usize;
        } else if n < 0 && sys::last_errno() == sys::EINTR {
            continue;
        } else {
            break;
        }
    }
}

fn set_nonblocking(fd: i32) -> Result<(), PalError> {
    let flags = unsafe { fcntl(fd, sys::F_GETFL) };
    if flags < 0 {
        return Err(PalError::OsError {
            op: "fcntl(F_GETFL)",
            errno: sys::last_errno(),
        });
    }
    let rc = unsafe { fcntl(fd, sys::F_SETFL, flags | sys::O_NONBLOCK) };
    if rc < 0 {
        return Err(PalError::OsError {
            op: "fcntl(F_SETFL, O_NONBLOCK)",
            errno: sys::last_errno(),
        });
    }
    Ok(())
}

fn drain_fd_bounded(
    fd: i32,
    out: &mut Vec<u8>,
    max_bytes: usize,
    truncated: &mut bool,
) -> Result<bool, PalError> {
    let mut chunk = [0u8; 4096];
    loop {
        let n = unsafe { read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n > 0 {
            let n = n as usize;
            if out.len() < max_bytes {
                let take = n.min(max_bytes - out.len());
                out.extend_from_slice(&chunk[..take]);
                if take < n {
                    *truncated = true;
                }
            } else {
                *truncated = true;
            }
        } else if n == 0 {
            return Ok(true);
        } else {
            let err = sys::last_errno();
            if err == sys::EINTR {
                continue;
            }
            if err == sys::EAGAIN {
                return Ok(false);
            }
            return Err(PalError::OsError {
                op: "read(isolated_call)",
                errno: err,
            });
        }
    }
}

fn remaining_ms(deadline: Instant) -> Option<i32> {
    let now = Instant::now();
    if now >= deadline {
        None
    } else {
        let rem = deadline.duration_since(now).as_millis();
        Some(rem.min(i32::MAX as u128) as i32)
    }
}

fn decode_isolated_result(
    buf: &[u8],
    status_code: i32,
    timed_out: bool,
    out_cap: usize,
) -> Result<Result<IsolatedCallOutcome, TrapInfo>, PalError> {
    if buf.first().copied() != Some(1) {
        if timed_out {
            return Err(PalError::Timeout);
        }
        let exit_code = if (status_code & 0x7f) == 0 {
            (status_code >> 8) & 0xff
        } else {
            status_code
        };
        return Err(PalError::SpawnFailed {
            op: "isolated_worker_setup",
            errno: exit_code,
        });
    }
    if timed_out {
        return Ok(Err(TrapInfo {
            kind: TrapKind::Timeout,
            fault_addr: 0,
            fault_pc: 0,
        }));
    }
    if (status_code & 0x7f) != 0 {
        let sig = status_code & 0x7f;
        return Ok(Err(TrapInfo {
            kind: sys::signal_to_trap_kind(sig),
            fault_addr: 0,
            fault_pc: 0,
        }));
    }
    let exit_code = (status_code >> 8) & 0xff;
    if exit_code != 0 || buf.len() < 18 {
        return Ok(Err(TrapInfo {
            kind: TrapKind::Ill,
            fault_addr: 0,
            fault_pc: 0,
        }));
    }
    let sandbox_applied = buf[1] != 0;
    let mut s_bytes = [0u8; 8];
    s_bytes.copy_from_slice(&buf[2..10]);
    let ret_status = i64::from_le_bytes(s_bytes);
    let mut l_bytes = [0u8; 8];
    l_bytes.copy_from_slice(&buf[10..18]);
    let out_len = (u64::from_le_bytes(l_bytes) as usize)
        .min(buf.len() - 18)
        .min(out_cap);
    let output = buf[18..18 + out_len].to_vec();

    Ok(Ok(IsolatedCallOutcome {
        status: ret_status,
        output,
        isolation: IsolationStatus {
            worker_process: true,
            sandbox_mechanism: sys::SANDBOX_MECHANISM,
            sandbox_applied,
            fds_closed: true,
            rlimits_applied: true,
        },
    }))
}

pub struct DefaultTrapDispatcher;

impl TrapDispatcherPort for DefaultTrapDispatcher {
    unsafe fn trap_run<F, T>(&self, timeout_ms: u64, f: F) -> Result<T, PalError>
    where
        F: FnOnce() -> T,
    {
        let mask = block_timeout()?;
        if !current_trap_frame().is_null() {
            return Err(PalError::InvalidArgument("nested trap_run is forbidden"));
        }
        for sig in trap_signals() {
            if unsafe { sys::sigismember(&mask.0, sig) } == 1 {
                return Err(PalError::InvalidArgument(
                    "synchronous fault signal or SIGUSR2 is blocked by caller",
                ));
            }
        }
        ensure_trap_runtime()?;
        sys::drain_pending_sigusr2();

        let mut guest_mask = mask.0;
        unsafe { sys::sigdelset(&mut guest_mask, sys::SIGUSR2) };

        struct Invocation<F, T> {
            frame: TrapFrame,
            func: Option<F>,
            out: MaybeUninit<T>,
        }
        unsafe extern "C" fn invoke_trapped<F: FnOnce() -> T, T>(ptr: *mut c_void) {
            let inv = unsafe { &mut *(ptr as *mut Invocation<F, T>) };
            let frame_ptr = ptr::addr_of!(inv.frame);
            let Some(f) = inv.func.take() else {
                return;
            };
            unsafe {
                (*frame_ptr).active.store(true, Ordering::SeqCst);
                require_mask(sys::SIG_SETMASK, &(*frame_ptr).guest_mask);
            }
            let val = f();
            unsafe {
                (*frame_ptr).active.store(false, Ordering::SeqCst);
                require_mask(sys::SIG_BLOCK, &timeout_set());
            }
            inv.out.write(val);
        }

        let deadline = (timeout_ms > 0).then(|| Instant::now() + Duration::from_millis(timeout_ms));
        let mut invocation = Box::new(Invocation {
            frame: TrapFrame {
                jmp_buf: UnsafeCell::new([0u64; 25]),
                active: AtomicBool::new(false),
                trap_kind: AtomicU32::new(TrapKind::None as u32),
                fault_addr: AtomicUsize::new(0),
                fault_pc: AtomicUsize::new(0),
                deadline,
                guest_mask,
                core_fp: sys::fp_control(),
            },
            func: Some(f),
            out: MaybeUninit::uninit(),
        });
        let inv_ptr = (&mut *invocation) as *mut Invocation<F, T>;
        let frame_ptr = unsafe { ptr::addr_of_mut!((*inv_ptr).frame) };
        let mut guard = TrapGuard {
            frame: frame_ptr,
            watchdog_state: Arc::new((Mutex::new(false), Condvar::new())),
            watchdog: None,
        };
        unsafe { set_trap_frame(frame_ptr)? };

        if timeout_ms > 0 {
            let thread = unsafe { sys::pthread_self() };
            let state = Arc::clone(&guard.watchdog_state);
            guard.watchdog = Some(std::thread::spawn(move || {
                let (lock, cvar) = &*state;
                let done = lock.lock().unwrap_or_else(|e| e.into_inner());
                let (mut done, _) = cvar
                    .wait_timeout_while(done, Duration::from_millis(timeout_ms), |d| !*d)
                    .unwrap_or_else(|e| e.into_inner());
                while !*done {
                    drop(done);
                    unsafe {
                        let _ = sys::pthread_kill(thread, sys::SIGUSR2);
                    }
                    let g = lock.lock().unwrap_or_else(|e| e.into_inner());
                    (done, _) = cvar
                        .wait_timeout_while(g, Duration::from_millis(5), |d| !*d)
                        .unwrap_or_else(|e| e.into_inner());
                }
            }));
        }

        let jumped = unsafe {
            sys::kervex_native_trap_boundary(
                (*frame_ptr).jmp_buf.get(),
                invoke_trapped::<F, T>,
                inv_ptr.cast(),
            )
        };
        let _recovered_mask = block_timeout().unwrap_or_else(|_| std::process::abort());
        unsafe { sys::set_fp_control((*frame_ptr).core_fp) };
        if jumped != 0 {
            sys::leave_alt_stack();
        }
        let result = if jumped != 0 {
            Err(PalError::Trap(TrapInfo {
                kind: trap_kind_from_u32(unsafe { (*frame_ptr).trap_kind.load(Ordering::SeqCst) }),
                fault_addr: unsafe { (*frame_ptr).fault_addr.load(Ordering::SeqCst) },
                fault_pc: unsafe { (*frame_ptr).fault_pc.load(Ordering::SeqCst) },
            }))
        } else {
            Ok(unsafe { (*inv_ptr).out.assume_init_read() })
        };
        // Join watchdog, consume pending SIGUSR2, and clear trap frame BEFORE
        // `_recovered_mask` and `mask` restore the caller's signal mask.
        drop(guard);
        result
    }

    fn isolated_call(
        &self,
        code_bytes: &[u8],
        input: &[u8],
        out_cap: usize,
        cfg: &IsolatedCallConfig,
    ) -> Result<Result<IsolatedCallOutcome, TrapInfo>, PalError> {
        if cfg.timeout_ms == 0 {
            return Err(PalError::InvalidArgument(
                "isolated_call requires timeout_ms > 0",
            ));
        }
        if code_bytes.is_empty() {
            return Err(PalError::InvalidArgument("code_bytes must not be empty"));
        }
        if out_cap > cfg.max_output_bytes {
            return Err(PalError::InvalidArgument(
                "out_cap exceeds cfg.max_output_bytes",
            ));
        }

        // Pre-allocate RX region and output buffer in parent so child does zero
        // heap allocation after fork (and inside sandbox).
        let mem = DefaultExecutableMemory;
        let mut region = mem.alloc_code_rw(0, code_bytes.len())?;
        region.write(0, code_bytes)?;
        region.seal_rx()?;
        let entry = region.entry_fn()?;
        let mut out = vec![0u8; out_cap];

        let (r_raw, w_raw) = sys::isolated_pipe()?;
        let read_fd = unsafe { OwnedFd::from_raw_fd(r_raw) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(w_raw) };

        let pid = unsafe { fork() };
        if pid < 0 {
            return Err(PalError::SpawnFailed {
                op: "fork",
                errno: sys::last_errno(),
            });
        }
        if pid == 0 {
            // Child process: zero heap allocation after fork. Close read end,
            // enforce FDs, rlimits, env scrub, and sandbox unconditionally.
            drop(read_fd);
            let wfd = write_fd.into_raw_fd();
            if !unsafe { sys::child_close_fds_except(wfd) } {
                unsafe { sys::raw_sys_exit(101) };
            }
            if !unsafe { sys::child_apply_rlimits(cfg.cpu_limit_secs) } {
                unsafe { sys::raw_sys_exit(102) };
            }
            unsafe { sys::child_scrub_env() };
            if unsafe { sys::child_enter_sandbox().is_err() } {
                unsafe { sys::raw_sys_exit(103) };
            }
            // Write guest-entry marker byte (0x01) before entering untrusted code.
            unsafe { raw_write_all(wfd, &[1u8]) };
            let status = unsafe {
                sys::abi_call_trampoline(
                    entry,
                    ptr::null_mut(),
                    input.as_ptr(),
                    input.len(),
                    out.as_mut_ptr(),
                    out_cap,
                )
            };
            let mut hdr = [0u8; 17];
            hdr[0] = 1u8;
            hdr[1..9].copy_from_slice(&status.to_le_bytes());
            hdr[9..17].copy_from_slice(&(out_cap as u64).to_le_bytes());
            unsafe { raw_write_all(wfd, &hdr) };
            if !out.is_empty() {
                unsafe { raw_write_all(wfd, &out) };
            }
            unsafe { sys::raw_sys_exit(0) };
        }

        // Parent: drop write end and unused output buffer, then drain read_fd
        // concurrently via poll() + non-blocking read() until EOF or deadline.
        drop(write_fd);
        drop(out);
        let rfd = read_fd.as_raw_fd();
        let mut child = IsolatedChildGuard {
            pid,
            pipe: Some(read_fd),
        };
        set_nonblocking(rfd)?;

        let deadline = Instant::now() + Duration::from_millis(cfg.timeout_ms);
        let max_frame = 1usize.saturating_add(17).saturating_add(out_cap);
        let mut buf = Vec::with_capacity(max_frame.min(4096));
        let mut status_code: i32 = 0;
        let mut child_exited = false;
        let mut timed_out = false;
        let mut eof = false;
        let mut truncated = false;

        while !eof {
            if !child_exited {
                if let Some(st) = child.reap(WNOHANG_POSIX)? {
                    status_code = st;
                    child_exited = true;
                }
            }
            let Some(rem_ms) = remaining_ms(deadline) else {
                timed_out = true;
                break;
            };
            let mut pfd = PollFd {
                fd: rfd,
                events: POLLIN,
                revents: 0,
            };
            let rc = unsafe { poll(&mut pfd, 1 as sys::NfdsT, rem_ms) };
            if rc < 0 {
                let err = sys::last_errno();
                if err == sys::EINTR {
                    continue;
                }
                return Err(PalError::OsError {
                    op: "poll(isolated_call)",
                    errno: err,
                });
            }
            if rc == 0 {
                timed_out = true;
                break;
            }
            if (pfd.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0
                && drain_fd_bounded(rfd, &mut buf, max_frame, &mut truncated)?
            {
                eof = true;
            }
        }

        if timed_out {
            let _ = drain_fd_bounded(rfd, &mut buf, max_frame, &mut truncated);
            drop(child.pipe.take());
            if !child_exited {
                unsafe {
                    let _ = kill(pid, SIGKILL_POSIX);
                }
                if let Some(st) = child.reap(0)? {
                    status_code = st;
                }
            }
        } else {
            drop(child.pipe.take());
            if !child_exited {
                let reap_deadline = Instant::now() + Duration::from_millis(200);
                loop {
                    if let Some(st) = child.reap(WNOHANG_POSIX)? {
                        status_code = st;
                        break;
                    }
                    if Instant::now() >= reap_deadline {
                        unsafe {
                            let _ = kill(pid, SIGKILL_POSIX);
                        }
                        if let Some(st) = child.reap(0)? {
                            status_code = st;
                        }
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        }

        decode_isolated_result(&buf, status_code, timed_out, out_cap)
    }
}

// ---------------------------------------------------------------------------
// 4. DefaultRawModeGuard / DefaultTty
// ---------------------------------------------------------------------------

pub struct DefaultRawModeGuard {
    orig: sys::Termios,
}

impl RawModeGuardPort for DefaultRawModeGuard {}

impl Drop for DefaultRawModeGuard {
    fn drop(&mut self) {
        sys::restore_mode(&self.orig);
    }
}

pub struct DefaultTty;

impl TtyPort for DefaultTty {
    type RawGuard = DefaultRawModeGuard;

    fn is_stdin_tty(&self) -> bool {
        unsafe { sys::isatty(0) == 1 }
    }

    fn enter_raw_mode(&self) -> Result<Option<Self::RawGuard>, PalError> {
        sys::enter_raw_mode().map(|opt| opt.map(|orig| DefaultRawModeGuard { orig }))
    }

    fn terminal_columns(&self) -> Option<usize> {
        #[repr(C)]
        struct Winsize {
            row: u16,
            col: u16,
            xpixel: u16,
            ypixel: u16,
        }
        let mut ws = Winsize {
            row: 0,
            col: 0,
            xpixel: 0,
            ypixel: 0,
        };
        let ok = unsafe { sys::ioctl(1, sys::TIOCGWINSZ, &mut ws as *mut Winsize) } == 0;
        (ok && ws.col > 0).then_some(usize::from(ws.col))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn code_return_zero() -> &'static [u8] {
        // xor eax, eax; ret
        &[0x31, 0xc0, 0xc3]
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn code_return_zero() -> &'static [u8] {
        // mov x0, #0; ret
        &[0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6]
    }

    #[test]
    fn isolated_call_drains_large_output_without_deadlock() {
        let disp = DefaultTrapDispatcher;
        let stub = code_return_zero();

        // Default 64 KiB cap (fills Linux pipe buffer).
        let cfg_64k = IsolatedCallConfig::default();
        assert_eq!(cfg_64k.max_output_bytes, 65_536);
        let res_64k = disp
            .isolated_call(stub, b"", 65_536, &cfg_64k)
            .expect("setup ok for 64 KiB")
            .expect("no trap/timeout for 64 KiB");
        assert_eq!(res_64k.status, 0);
        assert_eq!(res_64k.output.len(), 65_536);
        assert!(res_64k.isolation.sandbox_applied);

        // 128 KiB cap (2x default Linux pipe buffer).
        let cfg_128k = IsolatedCallConfig {
            max_output_bytes: 131_072,
            timeout_ms: 2_000,
            ..IsolatedCallConfig::default()
        };
        let res_128k = disp
            .isolated_call(stub, b"", 131_072, &cfg_128k)
            .expect("setup ok for 128 KiB")
            .expect("no trap/timeout for 128 KiB");
        assert_eq!(res_128k.status, 0);
        assert_eq!(res_128k.output.len(), 131_072);
        assert!(res_128k.isolation.sandbox_applied);
    }

    #[test]
    fn isolated_call_pre_marker_failures_are_setup_errors() {
        for code in [101i32, 102, 103] {
            let res = decode_isolated_result(&[], code << 8, false, 8);
            assert_eq!(
                res,
                Err(PalError::SpawnFailed {
                    op: "isolated_worker_setup",
                    errno: code,
                }),
                "exit code {code} before marker must return setup error"
            );
        }
        let timed_out = decode_isolated_result(&[], 0, true, 8);
        assert_eq!(timed_out, Err(PalError::Timeout));

        // Even with require_sandbox = false, the worker unconditionally enforces the sandbox.
        let cfg = IsolatedCallConfig {
            require_sandbox: false,
            ..IsolatedCallConfig::default()
        };
        let outcome = DefaultTrapDispatcher
            .isolated_call(code_return_zero(), b"", 8, &cfg)
            .expect("setup ok")
            .expect("guest ok");
        assert!(outcome.isolation.sandbox_applied);
    }

    #[test]
    fn trap_run_16_threads_short_timeout_stress() {
        let handles: Vec<_> = (0..16)
            .map(|tid| {
                std::thread::spawn(move || {
                    let disp = DefaultTrapDispatcher;
                    for iter in 0..40 {
                        if (tid + iter) % 2 == 0 {
                            let res = unsafe { disp.trap_run(1, || iter) };
                            match res {
                                Ok(v) => assert_eq!(v, iter),
                                Err(PalError::Trap(info)) => {
                                    assert_eq!(info.kind, TrapKind::Timeout);
                                }
                                Err(e) => panic!("unexpected error: {e:?}"),
                            }
                        } else {
                            let res = unsafe {
                                disp.trap_run(2, || {
                                    let deadline = Instant::now() + Duration::from_millis(20);
                                    while Instant::now() < deadline {
                                        core::hint::spin_loop();
                                    }
                                    42usize
                                })
                            };
                            match res {
                                Err(PalError::Trap(info)) => {
                                    assert_eq!(info.kind, TrapKind::Timeout);
                                }
                                Ok(42) => {}
                                other => panic!("unexpected timeout stress result: {other:?}"),
                            }
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("stress thread must join without SIGUSR2 kill");
        }
    }

    #[test]
    fn trap_run_chains_to_previous_handler() {
        const PROBE_ENV: &str = "KERVEX_NATIVE_TRAP_CHAIN_PROBE";
        if std::env::var(PROBE_ENV).as_deref() != Ok("1") {
            let exe = std::env::current_exe().expect("current_exe");
            let out = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "pal::tests::trap_run_chains_to_previous_handler",
                    "--nocapture",
                ])
                .env(PROBE_ENV, "1")
                .output()
                .expect("spawn probe");
            assert!(
                out.status.success(),
                "probe failed: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        static CHAINED: AtomicUsize = AtomicUsize::new(0);
        extern "C" fn prev(_: i32) {
            CHAINED.fetch_add(1, Ordering::SeqCst);
        }
        extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
            fn raise(sig: i32) -> i32;
        }
        unsafe { signal(sys::SIGTRAP, prev as *const () as usize) };
        let disp = DefaultTrapDispatcher;
        assert_eq!(unsafe { disp.trap_run(0, || 7) }, Ok(7));
        assert_eq!(unsafe { raise(sys::SIGTRAP) }, 0);
        assert_eq!(CHAINED.load(Ordering::SeqCst), 1);

        let trap = unsafe {
            disp.trap_run::<_, ()>(0, || {
                #[cfg(target_arch = "x86_64")]
                core::arch::asm!("int3", options(noreturn));
                #[cfg(target_arch = "aarch64")]
                core::arch::asm!("brk #0", options(noreturn));
            })
        };
        assert!(
            matches!(trap, Err(PalError::Trap(info)) if info.kind == TrapKind::Trap),
            "expected TrapKind::Trap, got {trap:?}"
        );
        assert_eq!(CHAINED.load(Ordering::SeqCst), 1);
    }
}
