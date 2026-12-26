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
use std::os::fd::{FromRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{compiler_fence, AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Once;
use std::time::{Duration, Instant};

#[allow(dead_code)]
const REGION_FLAG_GUARDED: i32 = 1 << 0;
#[allow(dead_code)]
const REGION_FLAG_FIXED: i32 = 1 << 1;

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
        pub fn fork() -> i32;
        pub fn pipe2(fds: *mut i32, flags: i32) -> i32;
        pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        pub fn kill(pid: i32, sig: i32) -> i32;
        pub fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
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
        pub fn sigismember(set: *const SigSet, sig: i32) -> i32;
        pub fn sigpending(set: *mut SigSet) -> i32;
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
    pub fn last_errno() -> i32 {
        unsafe { *__errno_location() }
    }

    #[inline]
    pub fn sync_icache(_addr: *const u8, _len: usize) {}

    #[inline]
    pub fn leave_streaming_mode() {}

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

    pub unsafe fn child_close_fds_except(keep_fd: i32) -> bool {
        let ok_low = keep_fd == 0
            || unsafe { syscall(436, 0usize, (keep_fd - 1) as usize, 0usize) == 0 };
        let ok_high = unsafe { syscall(436, (keep_fd + 1) as usize, u32::MAX as usize, 0usize) == 0 };
        ok_low && ok_high
    }

    pub unsafe fn child_apply_rlimits(cpu_secs: u64) -> bool {
        let limits = [
            (RLIMIT_CPU, cpu_secs, cpu_secs.saturating_add(1)),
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

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("crates/kervex-native currently implements linux-x86_64; add macos-aarch64 backend when building on macOS");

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
        let rc = unsafe { sys::munmap(alloc_base.cast(), alloc_size) };
        if rc != 0 {
            return Err(PalError::OsError {
                op: "munmap",
                errno: sys::last_errno(),
            });
        }
        Ok(())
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
        self.base = ptr::null_mut();
        self.size = 0;
        self.writable = false;
        self.platform_flags = 0;
        if base.is_null() || size == 0 {
            return Ok(());
        }
        let rc = unsafe { sys::munmap(base.cast(), size) };
        if rc != 0 {
            return Err(PalError::OsError {
                op: "munmap",
                errno: sys::last_errno(),
            });
        }
        Ok(())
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
            let p = unsafe {
                sys::mmap(
                    hint_addr as *mut c_void,
                    usable_size,
                    sys::PROT_READ | sys::PROT_WRITE,
                    sys::MAP_PRIVATE | sys::MAP_ANONYMOUS | sys::MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            if p == usize::MAX as *mut c_void {
                return Err(PalError::FixedPlacementFailed {
                    addr: hint_addr,
                    code: sys::last_errno(),
                });
            }
            if p as usize != hint_addr {
                unsafe {
                    let _ = sys::munmap(p, usable_size);
                }
                return Err(PalError::FixedPlacementFailed {
                    addr: hint_addr,
                    code: 17,
                });
            }
            return Ok(DefaultCodeRegion::from_raw(
                p.cast(),
                usable_size,
                p.cast(),
                usable_size,
                REGION_FLAG_FIXED,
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
            let p = unsafe {
                sys::mmap(
                    hint_addr as *mut c_void,
                    usable_size,
                    sys::PROT_READ | sys::PROT_WRITE,
                    sys::MAP_PRIVATE | sys::MAP_ANONYMOUS | sys::MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            if p == usize::MAX as *mut c_void {
                return Err(PalError::FixedPlacementFailed {
                    addr: hint_addr,
                    code: sys::last_errno(),
                });
            }
            if p as usize != hint_addr {
                unsafe {
                    let _ = sys::munmap(p, usable_size);
                }
                return Err(PalError::FixedPlacementFailed {
                    addr: hint_addr,
                    code: 17,
                });
            }
            return Ok(DefaultDataRegion {
                base: p.cast(),
                size: usable_size,
                writable: true,
                platform_flags: REGION_FLAG_FIXED,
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
static TRAP_INIT: Once = Once::new();
static TRAP_TLS_KEY: AtomicUsize = AtomicUsize::new(0);
static TRAP_INIT_OK: AtomicBool = AtomicBool::new(false);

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

unsafe extern "C" fn trap_signal_handler(sig: i32, info: *const c_void, ucontext: *const c_void) {
    sys::leave_streaming_mode();
    let frame = current_trap_frame();
    let timeout = sig == sys::SIGUSR2;
    let sent = timeout || unsafe { sys::sent_by_process(sig, info) };
    let ours = if timeout {
        !frame.is_null()
            && unsafe { (*frame).deadline.is_some_and(|d| Instant::now() >= d) }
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
    // Re-raise fatal unhandled fault under default disposition.
    let dfl = sys::SigAction {
        sa_sigaction: 0,
        sa_mask: [0u64; 16],
        sa_flags: 0,
        _pad: 0,
        sa_restorer: 0,
    };
    unsafe {
        let _ = sys::sigaction(sig, &dfl, ptr::null_mut());
        let _ = sys::pthread_kill(sys::pthread_self(), sig);
    }
}

fn ensure_trap_runtime() -> Result<(), PalError> {
    TRAP_INIT.call_once(|| {
        let mut key: sys::PthreadKey = 0;
        if unsafe { sys::pthread_key_create(&mut key, None) } != 0 {
            return;
        }
        TRAP_TLS_KEY.store(key as usize, Ordering::Release);
        for sig in sys::FAULT_SIGNALS.into_iter().chain([sys::SIGUSR2]) {
            if unsafe { sys::set_handler(sig, trap_signal_handler as *const () as usize) }.is_none()
            {
                return;
            }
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

pub struct DefaultTrapDispatcher;

impl TrapDispatcherPort for DefaultTrapDispatcher {
    unsafe fn trap_run<F, T>(&self, timeout_ms: u64, f: F) -> Result<T, PalError>
    where
        F: FnOnce() -> T,
    {
        if !current_trap_frame().is_null() {
            return Err(PalError::InvalidArgument("nested trap_run is forbidden"));
        }
        ensure_trap_runtime()?;

        let mut old_mask: sys::SigSet = [0u64; 16];
        let mut guest_mask: sys::SigSet = [0u64; 16];
        unsafe {
            sys::sigemptyset(&mut guest_mask);
            sys::pthread_sigmask(sys::SIG_BLOCK, ptr::null(), &mut old_mask);
            for sig in sys::FAULT_SIGNALS.into_iter().chain([sys::SIGUSR2]) {
                if sys::sigismember(&old_mask, sig) == 1 {
                    return Err(PalError::InvalidArgument(
                        "synchronous fault signal or SIGUSR2 is blocked by caller",
                    ));
                }
            }
        }
        let deadline = (timeout_ms > 0).then(|| Instant::now() + Duration::from_millis(timeout_ms));
        let core_fp = sys::fp_control();
        let mut frame = TrapFrame {
            jmp_buf: UnsafeCell::new([0u64; 25]),
            active: AtomicBool::new(true),
            trap_kind: AtomicU32::new(TrapKind::None as u32),
            fault_addr: AtomicUsize::new(0),
            fault_pc: AtomicUsize::new(0),
            deadline,
            guest_mask,
            core_fp,
        };
        unsafe { set_trap_frame(&mut frame)? };

        let done = std::sync::Arc::new(AtomicBool::new(false));
        let watchdog = if let Some(dl) = deadline {
            let thread = unsafe { sys::pthread_self() };
            let done_ref = std::sync::Arc::clone(&done);
            Some(std::thread::spawn(move || {
                while !done_ref.load(Ordering::Acquire) {
                    let now = Instant::now();
                    if now >= dl {
                        unsafe {
                            let _ = sys::pthread_kill(thread, sys::SIGUSR2);
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    } else {
                        std::thread::sleep((dl - now).min(Duration::from_millis(5)));
                    }
                }
            }))
        } else {
            None
        };

        struct InvokeCtx<F, T> {
            func: Option<F>,
            out: Option<T>,
        }
        unsafe extern "C" fn trampoline<F, T>(ptr: *mut c_void)
        where
            F: FnOnce() -> T,
        {
            let ctx = unsafe { &mut *(ptr as *mut InvokeCtx<F, T>) };
            if let Some(f) = ctx.func.take() {
                ctx.out = Some(f());
            }
        }

        let mut invoke_ctx = InvokeCtx {
            func: Some(f),
            out: None,
        };
        let jumped = unsafe {
            sys::kervex_native_trap_boundary(
                frame.jmp_buf.get(),
                trampoline::<F, T>,
                (&mut invoke_ctx as *mut InvokeCtx<F, T>).cast(),
            )
        };
        frame.active.store(false, Ordering::SeqCst);
        done.store(true, Ordering::Release);
        if let Some(handle) = watchdog {
            let _ = handle.join();
        }
        unsafe {
            sys::set_fp_control(frame.core_fp);
            let _ = set_trap_frame(ptr::null_mut());
            // Drain any pending SIGUSR2 left by the watchdog before returning.
            let mut pending: sys::SigSet = [0u64; 16];
            sys::sigpending(&mut pending);
            if sys::sigismember(&pending, sys::SIGUSR2) == 1 {
                let mut block: sys::SigSet = [0u64; 16];
                sys::sigemptyset(&mut block);
                sys::sigaddset(&mut block, sys::SIGUSR2);
                let _ = sys::pthread_sigmask(sys::SIG_BLOCK, &block, ptr::null_mut());
            }
            let _ = sys::pthread_sigmask(sys::SIG_SETMASK, &frame.guest_mask, ptr::null_mut());
            let _ = sys::pthread_sigmask(sys::SIG_SETMASK, &old_mask, ptr::null_mut());
        }

        if jumped != 0 {
            return Err(PalError::Trap(TrapInfo {
                kind: trap_kind_from_u32(frame.trap_kind.load(Ordering::SeqCst)),
                fault_addr: frame.fault_addr.load(Ordering::SeqCst),
                fault_pc: frame.fault_pc.load(Ordering::SeqCst),
            }));
        }
        invoke_ctx.out.ok_or(PalError::Trap(TrapInfo {
            kind: TrapKind::Timeout,
            fault_addr: 0,
            fault_pc: 0,
        }))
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

        // Pre-allocate RX region in parent so child avoids allocating after fork.
        let mem = DefaultExecutableMemory;
        let mut region = mem.alloc_code_rw(0, code_bytes.len())?;
        region.write(0, code_bytes)?;
        region.seal_rx()?;
        let entry = region.entry_fn()?;

        let mut fds = [-1i32; 2];
        if unsafe { sys::pipe2(fds.as_mut_ptr(), sys::O_CLOEXEC) } != 0 {
            return Err(PalError::OsError {
                op: "pipe2(isolated_call)",
                errno: sys::last_errno(),
            });
        }
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        let pid = unsafe { sys::fork() };
        if pid < 0 {
            return Err(PalError::SpawnFailed {
                op: "fork",
                errno: sys::last_errno(),
            });
        }
        if pid == 0 {
            // Child process: close read end, enforce FDs, rlimits, env scrub, sandbox.
            use std::os::fd::IntoRawFd;
            drop(read_fd);
            let wfd = write_fd.into_raw_fd();
            if !unsafe { sys::child_close_fds_except(wfd) } {
                unsafe { sys::raw_sys_exit(101) };
            }
            if !unsafe { sys::child_apply_rlimits(cfg.cpu_limit_secs) } {
                unsafe { sys::raw_sys_exit(102) };
            }
            unsafe { sys::child_scrub_env() };
            let sandbox_ok = unsafe { sys::child_enter_sandbox().is_ok() };
            if cfg.require_sandbox && !sandbox_ok {
                unsafe { sys::raw_sys_exit(103) };
            }
            // Write guest-entry marker byte (0x01) before entering untrusted code.
            let marker = [1u8];
            let _ = unsafe { sys::write(wfd, marker.as_ptr().cast(), 1) };
            let mut out = vec![0u8; out_cap];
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
            hdr[0] = u8::from(sandbox_ok);
            hdr[1..9].copy_from_slice(&status.to_le_bytes());
            hdr[9..17].copy_from_slice(&(out_cap as u64).to_le_bytes());
            let _ = unsafe { sys::write(wfd, hdr.as_ptr().cast(), hdr.len()) };
            if !out.is_empty() {
                let _ = unsafe { sys::write(wfd, out.as_ptr().cast(), out.len()) };
            }
            unsafe { sys::raw_sys_exit(0) };
        }

        // Parent: drop write end, wait up to timeout_ms, collect result.
        use std::os::fd::AsRawFd;
        drop(write_fd);
        let rfd = read_fd.as_raw_fd();
        let deadline = Instant::now() + Duration::from_millis(cfg.timeout_ms);
        let mut status_code: i32 = 0;
        let mut timed_out = false;
        loop {
            let w = unsafe { sys::waitpid(pid, &mut status_code, 1 /* WNOHANG */) };
            if w == pid {
                break;
            }
            if w < 0 {
                break;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                unsafe {
                    let _ = sys::kill(pid, 9 /* SIGKILL */);
                    let _ = sys::waitpid(pid, &mut status_code, 0);
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }

        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = unsafe { sys::read(rfd, chunk.as_mut_ptr().cast(), chunk.len()) };
            if n <= 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n as usize]);
            if buf.len() > cfg.max_output_bytes + 64 {
                break;
            }
        }

        if buf.first().copied() != Some(1) {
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
        let out_len = (u64::from_le_bytes(l_bytes) as usize).min(buf.len() - 18);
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
