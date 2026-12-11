//! Shared POSIX implementations for `pal_proc` and `pal_fs`.
//!
//! Platform-specific constants (`O_NONBLOCK`, `EAGAIN`, `F_FULLFSYNC` vs `fsync`,
//! `errno` accessors, and `sync_parent_dir`) are supplied by the active target module
//! (`macos_aarch64` or `linux_x86_64`).

use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Once};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::process_group::ProcessGroup;
use super::{
    sys, IsolatedCallConfig, IsolatedCallOutcome, IsolationStatus, PalError, ProcResult, ProcSpec,
    TrapInfo, TrapKind,
};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Columns of the terminal on stdout, or `None` when stdout is not a terminal
/// or the terminal reports no size.
pub(crate) fn terminal_columns() -> Option<usize> {
    #[repr(C)]
    struct Winsize {
        row: u16,
        col: u16,
        xpixel: u16,
        ypixel: u16,
    }
    extern "C" {
        fn ioctl(fd: i32, request: std::ffi::c_ulong, ...) -> i32;
    }
    let mut ws = Winsize { row: 0, col: 0, xpixel: 0, ypixel: 0 };
    let ok = unsafe { ioctl(1, sys::TIOCGWINSZ, &mut ws as *mut Winsize) } == 0;
    (ok && ws.col > 0).then_some(usize::from(ws.col))
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct TestHook(std::cell::RefCell<Option<Box<dyn FnOnce()>>>);

#[cfg(test)]
impl TestHook {
    pub fn set(&self, hook: impl FnOnce() + 'static) { *self.0.borrow_mut() = Some(Box::new(hook)); }
    pub fn run(&self) {
        let hook = self.0.borrow_mut().take();
        if let Some(hook) = hook { hook(); }
    }
}

/// Run resource-number/TTY probes alone, without rebinding the test runner's
/// stdin or racing unrelated tests that may reuse a just-closed descriptor.
#[cfg(test)]
pub(crate) fn probe_child(
    name: &str,
    configure: impl FnOnce(&mut Command) -> Option<File>,
) -> bool {
    probe_child_impl(name, configure, None)
}

#[cfg(test)]
pub(crate) fn probe_child_exit(name: &str, exit: i32) -> bool {
    probe_child_impl(name, |_| None, Some((Some(exit), None)))
}

#[cfg(test)]
pub(crate) fn probe_child_signal(name: &str, signal: i32) -> bool {
    probe_child_impl(name, |_| None, Some((None, Some(signal))))
}

/// `expected_end`: the probe's `(exit code, terminating signal)`; `None` for a passing test.
#[cfg(test)]
fn probe_child_impl(
    name: &str, configure: impl FnOnce(&mut Command) -> Option<File>, expected_end: Option<(Option<i32>, Option<i32>)>,
) -> bool {
    if std::env::var("KERVEX_PAL_PROBE").as_deref() == Ok(name) {
        return true;
    }
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", name, "--nocapture"]).env("KERVEX_PAL_PROBE", name);
    let _keep_alive = configure(&mut command);
    let mut child = spawn_command(command.stdout(Stdio::piped()).stderr(Stdio::piped())).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap(); child.wait().unwrap();
            panic!("probe timed out: {name}");
        }
        thread::sleep(Duration::from_millis(2));
    }
    let output = child.wait_with_output().unwrap();
    if let Some(end) = expected_end {
        assert_eq!((output.status.code(), output.status.signal()), end,
            "probe must hit its explicit termination witness: {}", String::from_utf8_lossy(&output.stderr));
        return false;
    }
    assert!(output.status.success(), "{}{}",
        String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(name) && stdout.contains("1 passed; 0 failed"),
        "probe did not execute the requested test: {stdout}");
    false
}

#[cfg(test)]
pub(crate) static HOST_FAULT_EXIT: AtomicBool = AtomicBool::new(false);

/// Ends the whole probe process, from whichever thread faulted: `_exit` is
/// `exit_group` on Linux, where `raw_sys_exit` would end only that thread.
#[cfg(test)]
pub(crate) fn exit_on_host_fault_probe() {
    extern "C" { fn _exit(status: i32) -> !; }
    if HOST_FAULT_EXIT.load(Ordering::Relaxed) { unsafe { _exit(120) } }
}

/// Storage outlives both the signal recovery point and watchdog. Fields touched
/// by the handler are atomic; host-only deadline is read only while disarmed.
#[repr(C)]
pub(crate) struct TrapFrame {
    pub jmp_buf: UnsafeCell<[u64; 25]>,
    pub active: AtomicBool,
    pub trap_kind: AtomicU32,
    pub fault_addr: AtomicUsize,
    pub fault_pc: AtomicUsize,
    deadline: Option<Instant>,
    guest_mask: sys::SigSet,
    /// The Core's FP control state at entry, for Core code during and after the guest.
    core_fp: u64,
}

const ALT_STACK_SIZE: usize = 128 * 1024;
const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;

static TRAP_INIT: Once = Once::new();
static TRAP_TLS_KEY: AtomicUsize = AtomicUsize::new(0);
/// Dispositions of `trap_signals()` replaced at install: `(handler, SA_SIGINFO)`.
static PREVIOUS_HANDLER: [AtomicUsize; sys::FAULT_SIGNALS.len() + 1] =
    [const { AtomicUsize::new(SIG_DFL) }; sys::FAULT_SIGNALS.len() + 1];
static PREVIOUS_SIGINFO: [AtomicBool; sys::FAULT_SIGNALS.len() + 1] =
    [const { AtomicBool::new(false) }; sys::FAULT_SIGNALS.len() + 1];

/// The fault signals and the watchdog's `SIGUSR2`: Kervex's handler owns each
/// for the life of the trap runtime.
fn trap_signals() -> impl Iterator<Item = i32> {
    sys::FAULT_SIGNALS.into_iter().chain([sys::SIGUSR2])
}

fn current_trap_frame() -> *mut TrapFrame {
    if !TRAP_INIT.is_completed() {
        return std::ptr::null_mut();
    }
    unsafe { sys::pthread_getspecific(TRAP_TLS_KEY.load(Ordering::Acquire) as sys::PthreadKey).cast() }
}

unsafe fn set_trap_frame(frame: *mut TrapFrame) {
    let rc = sys::pthread_setspecific(TRAP_TLS_KEY.load(Ordering::Acquire) as sys::PthreadKey, frame.cast());
    assert_eq!(rc, 0, "pthread_setspecific failed");
}

struct AltStackGuard(*mut [u8]);

#[cfg(test)]
thread_local! { static ALT_STACK_TOO_SMALL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

impl AltStackGuard {
    /// Fails closed: without an alternate stack a guest fault with a corrupt SP
    /// would kill the process instead of being contained.
    fn install() -> Result<Self, PalError> {
        let stack = Box::into_raw(vec![0u8; ALT_STACK_SIZE].into_boxed_slice());
        #[cfg(test)]
        let size = if ALT_STACK_TOO_SMALL.get() { 1 } else { ALT_STACK_SIZE };
        #[cfg(not(test))]
        let size = ALT_STACK_SIZE;
        if unsafe { sys::set_alt_stack(Some((stack.cast(), size))) } {
            return Ok(Self(stack));
        }
        let errno = sys::last_errno();
        drop(unsafe { Box::from_raw(stack) });
        Err(PalError::OsError { op: "sigaltstack", errno })
    }
}

impl Drop for AltStackGuard {
    fn drop(&mut self) {
        unsafe {
            sys::set_alt_stack(None);
            drop(Box::from_raw(self.0));
        }
    }
}

thread_local! {
    static THREAD_ALT_STACK: Result<AltStackGuard, PalError> = AltStackGuard::install();
}

unsafe extern "C" fn trap_signal_handler(sig: i32, info: *const c_void, ucontext: *const c_void) {
    // XNU delivers signals in the interrupted thread's SME mode; this is Core code.
    sys::leave_streaming_mode();
    // Target embedding assumption, not a POSIX guarantee: initialized libpthread
    // TLS lookup must be usable in a signal handler. See F8 residual in PAL docs.
    let frame = current_trap_frame();
    // A guest outcome is only what the guest caused, or a timeout once the
    // frame's deadline has passed (only then does the watchdog send SIGUSR2).
    // Every other signal gets its pre-Kervex disposition, even while a guest runs.
    let timeout = sig == sys::SIGUSR2;
    let sent = timeout || sys::sent_by_process(sig, info);
    let ours = if timeout {
        !frame.is_null() && (*frame).deadline.is_some_and(|deadline| Instant::now() >= deadline)
    } else {
        !sent
    };
    if ours
        && !frame.is_null()
        && (*frame).active.compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst).is_ok()
    {
        (*frame).trap_kind.store(sys::signal_to_trap_kind(sig) as u32, Ordering::SeqCst);
        (*frame).fault_addr.store(sys::extract_fault_addr(sig, info), Ordering::SeqCst);
        (*frame).fault_pc.store(sys::extract_fault_pc(ucontext), Ordering::SeqCst);
        sys::siglongjmp((*frame).jmp_buf.get(), 1);
    }
    // A timeout during a hostcall (which checks the deadline on return) or
    // after the frame disarmed.
    if timeout && ours {
        return;
    }
    #[cfg(test)]
    exit_on_host_fault_probe();
    chain_previous_handler(sig, sent, info, ucontext);
}

/// A signal that is no guest outcome belongs to the host: hand it to the
/// disposition replaced at install (e.g. Rust's stack-overflow reporter). An
/// ignored signal that was sent stays ignored. A fault under a default or
/// ignored disposition, and a sent signal under a default one, is re-raised
/// under `SIG_DFL`, which terminates for every trap signal (an ignored hardware
/// fault cannot be resumed). Kervex's handler stays installed whatever a chained
/// handler does. Rust's resets its own disposition to `SIG_DFL` for a fault
/// outside a guard page: after a sent signal Kervex's handler is reinstalled,
/// and a fault ends here under `SIG_DFL`, as it asked, rather than recurring
/// into Kervex's handler forever.
unsafe fn chain_previous_handler(sig: i32, sent: bool, info: *const c_void, ucontext: *const c_void) {
    extern "C" { fn raise(sig: i32) -> i32; }
    let Some(index) = trap_signals().position(|s| s == sig) else { return };
    let terminate = || {
        sys::set_handler(sig, SIG_DFL);
        raise(sig);
    };
    match PREVIOUS_HANDLER[index].load(Ordering::Acquire) {
        SIG_IGN if sent => {}
        SIG_DFL | SIG_IGN => terminate(),
        handler => {
            if PREVIOUS_SIGINFO[index].load(Ordering::Acquire) {
                std::mem::transmute::<usize, unsafe extern "C" fn(i32, *const c_void, *const c_void)>(handler)(
                    sig, info, ucontext,
                );
            } else {
                std::mem::transmute::<usize, unsafe extern "C" fn(i32)>(handler)(sig);
            }
            let ours = trap_signal_handler as *const () as usize;
            if sys::set_handler(sig, ours).map(|(left, _)| left) != Some(ours) && !sent {
                terminate();
            }
        }
    }
}

fn ensure_trap_runtime_initialized() -> Result<(), PalError> {
    TRAP_INIT.call_once(|| {
        let mut key: sys::PthreadKey = 0;
        let rc = unsafe { sys::pthread_key_create(&mut key, None) };
        assert_eq!(rc, 0, "pthread_key_create failed");
        TRAP_TLS_KEY.store(key as usize, Ordering::Release);

        sys::leave_streaming_mode(); // detects SME before the handler can need it
        let handler = trap_signal_handler as *const () as usize;
        for (index, sig) in trap_signals().enumerate() {
            let (previous, siginfo) = unsafe { sys::set_handler(sig, handler) }
                .unwrap_or_else(|| panic!("sigaction install failed for signal {sig}"));
            PREVIOUS_HANDLER[index].store(previous, Ordering::Release);
            PREVIOUS_SIGINFO[index].store(siginfo, Ordering::Release);
        }
    });

    // The current thread must have its 128 KiB sigaltstack installed.
    THREAD_ALT_STACK.with(|stack| stack.as_ref().map(|_| ()).map_err(Clone::clone))
}

struct TrapGuard {
    frame: *mut TrapFrame,
    watchdog_state: Arc<(Mutex<bool>, Condvar)>,
    watchdog: Option<JoinHandle<()>>,
}

#[cfg(test)]
static WATCHDOG_EXITS: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
thread_local! { static BEFORE_DRAIN: TestHook = TestHook::default(); }

struct TimeoutMask(sys::SigSet);

fn timeout_set() -> sys::SigSet {
    let mut set = unsafe { std::mem::zeroed() };
    unsafe { sys::sigemptyset(&mut set); sys::sigaddset(&mut set, sys::SIGUSR2); }
    set
}

fn block_timeout() -> Result<TimeoutMask, PalError> {
    let mut old = unsafe { std::mem::zeroed() };
    let rc = unsafe { sys::pthread_sigmask(sys::SIG_BLOCK, &timeout_set(), &mut old) };
    if rc != 0 { return Err(PalError::OsError { op: "pthread_sigmask", errno: rc }); }
    Ok(TimeoutMask(old))
}

fn require_mask(operation: i32, set: &sys::SigSet) {
    if unsafe { sys::pthread_sigmask(operation, set, std::ptr::null_mut()) } != 0 {
        std::process::abort(); // continuing with an unknown signal mask is unsafe
    }
}

impl Drop for TimeoutMask {
    fn drop(&mut self) {
        require_mask(sys::SIG_SETMASK, &self.0);
    }
}

fn timeout_pending() -> bool {
    let mut pending = unsafe { std::mem::zeroed() };
    if unsafe { sys::sigpending(&mut pending) } != 0 {
        std::process::abort();
    }
    unsafe { sys::sigismember(&pending, sys::SIGUSR2) == 1 }
}

fn drain_timeout() {
    let set = timeout_set();
    // No sender remains and the frame is inactive. POSIX only promises at
    // least one pending unblocked signal per unmask, not necessarily SIGUSR2.
    // Check this signal again while blocked; never wait for a future delivery.
    while timeout_pending() {
        require_mask(sys::SIG_UNBLOCK, &set);
        require_mask(sys::SIG_BLOCK, &set);
    }
}

impl Drop for TrapGuard {
    fn drop(&mut self) {
        unsafe { (*self.frame).active.store(false, Ordering::SeqCst); }
        let _mask = block_timeout().unwrap_or_else(|_| std::process::abort());
        let (lock, cvar) = &*self.watchdog_state;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cvar.notify_all();
        if let Some(handle) = self.watchdog.take() {
            let _ = handle.join();
        }
        // Joining prevents future sends, draining consumes already-pending sends.
        // SIGUSR2 is reserved to Kervex; no nested invocation can receive it.
        #[cfg(test)]
        BEFORE_DRAIN.with(|hook| hook.run());
        drain_timeout();
        unsafe { set_trap_frame(std::ptr::null_mut()) };
    }
}

#[inline(never)]
unsafe extern "C" fn invoke_trapped<F: FnOnce() -> T, T>(data: *mut c_void) {
    let invocation = data.cast::<Invocation<F, T>>();
    let frame = std::ptr::addr_of!((*invocation).frame);
    let f = (*invocation).f.take().expect("trapped closure present");
    (*frame).active.store(true, Ordering::SeqCst);
    require_mask(sys::SIG_SETMASK, &(*frame).guest_mask);
    let val = f();
    (*frame).active.store(false, Ordering::SeqCst);
    // Normal return blocks SIGUSR2 before leaving the callback. Recovery is
    // already disarmed by the handler/host scope and masks immediately on return.
    require_mask(sys::SIG_BLOCK, &timeout_set());
    (*invocation).out.write(val);
}

struct Invocation<F, T> { frame: TrapFrame, f: Option<F>, out: MaybeUninit<T> }

#[inline(never)]
pub unsafe fn trap_run<F: FnOnce() -> T, T>(timeout_ms: u64, f: F) -> Result<T, PalError> {
    // Reject nesting before allocating a frame or spawning/owning resources.
    let mask = block_timeout()?;
    if !current_trap_frame().is_null() {
        return Err(PalError::InvalidArgument("nested guest recovery is unsupported"));
    }
    if sys::FAULT_SIGNALS.iter().any(|&signal| sys::sigismember(&mask.0, signal) == 1) {
        return Err(PalError::InvalidArgument("synchronous fault signals must be unblocked on guest entry"));
    }
    let mut guest_mask = mask.0;
    sys::sigdelset(&mut guest_mask, sys::SIGUSR2);
    ensure_trap_runtime_initialized()?;
    drain_timeout();
    let mut invocation = Box::new(Invocation {
        frame: TrapFrame {
            jmp_buf: UnsafeCell::new([0; 25]),
            active: AtomicBool::new(false),
            trap_kind: AtomicU32::new(TrapKind::None as u32),
            fault_addr: AtomicUsize::new(0),
            fault_pc: AtomicUsize::new(0),
            deadline: (timeout_ms > 0).then(|| Instant::now() + Duration::from_millis(timeout_ms)),
            guest_mask,
            core_fp: sys::fp_control(),
        },
        f: Some(f), out: MaybeUninit::uninit(),
    });
    let invocation_ptr = (&mut *invocation) as *mut Invocation<F, T>;
    let frame = std::ptr::addr_of_mut!((*invocation_ptr).frame);
    let mut guard = TrapGuard {
        frame,
        watchdog_state: Arc::new((Mutex::new(false), Condvar::new())),
        watchdog: None,
    };
    unsafe { set_trap_frame(frame) };
        if timeout_ms > 0 {
            let tid = unsafe { sys::pthread_self() };
            let state = Arc::clone(&guard.watchdog_state);
            let handle = thread::spawn(move || {
                let (lock, cvar) = &*state;
                let done = lock.lock().unwrap_or_else(|e| e.into_inner());
                let (mut done, _) = cvar
                    .wait_timeout_while(done, Duration::from_millis(timeout_ms), |done| !*done)
                    .unwrap_or_else(|e| e.into_inner());
                while !*done {
                    drop(done);
                    unsafe {
                        sys::pthread_kill(tid, sys::SIGUSR2);
                    }
                    let g = lock.lock().unwrap_or_else(|e| e.into_inner());
                    (done, _) = cvar
                        .wait_timeout_while(g, Duration::from_millis(5), |d| !*d)
                        .unwrap_or_else(|e| e.into_inner());
                }
                #[cfg(test)]
                WATCHDOG_EXITS.fetch_add(1, Ordering::SeqCst);
            });
            guard.watchdog = Some(handle);
        }
    // The native frame owns the returns-twice landing point. This Rust call
    // returns exactly once; all resource-owning Rust locals remain above it.
    let jumped = sys::kervex_trap_boundary(
        (*frame).jmp_buf.get(), invoke_trapped::<F, T>,
        invocation_ptr.cast(),
    );
    // Every guest end (return, signal or hostcall-deadline recovery) lands here.
    sys::set_fp_control((*frame).core_fp);
    // Do not let libc siglongjmp restore a setup-time mask: the exact caller
    // mask is restored explicitly with pthread_sigmask by TimeoutMask instead.
    let _recovered_mask = block_timeout().unwrap_or_else(|_| std::process::abort());
    if jumped != 0 {
        // Recovery left the signal frame without sigreturn.
        sys::leave_alt_stack();
    }
    let result = if jumped == 0 {
        Ok((*invocation_ptr).out.assume_init_read())
    } else {
        Err(PalError::Trap(TrapInfo {
            kind: TrapKind::from_u32((*frame).trap_kind.load(Ordering::SeqCst)),
            fault_addr: (*frame).fault_addr.load(Ordering::SeqCst),
            fault_pc: (*frame).fault_pc.load(Ordering::SeqCst),
        }))
    };
    drop(guard);
    result
}

/// All callbacks return scalars: no host-owned result/destructor may be skipped
/// when the expired guest deadline is delivered after host Rust has finished.
pub(crate) fn hostcall<F: FnOnce() -> T, T: Copy>(f: F) -> T {
    // SysV requires DF=0 on entry to Core code; the guest may have left it set.
    // This also covers the deadline siglongjmp below (signal entry clears DF).
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("cld", options(nomem, nostack));
    }
    // A guest calls a non-streaming function, like the Core, outside SME streaming mode.
    sys::leave_streaming_mode();
    let frame = current_trap_frame();
    if frame.is_null() || !unsafe { (*frame).active.swap(false, Ordering::SeqCst) } {
        return f();
    }
    // Core code runs with the Core's FP control state; the guest gets its own back.
    let guest_fp = sys::fp_control();
    unsafe { sys::set_fp_control((*frame).core_fp) };
    let result = f(); // callbacks catch Rust panics before leaving this scope
    unsafe {
        if (*frame).deadline.is_some_and(|d| Instant::now() >= d) {
            (*frame).trap_kind.store(TrapKind::Timeout as u32, Ordering::SeqCst);
            sys::siglongjmp((*frame).jmp_buf.get(), 1);
        }
        sys::set_fp_control(guest_fp);
        (*frame).active.store(true, Ordering::SeqCst);
    }
    result
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

extern "C" {
    fn poll(fds: *mut PollFd, nfds: sys::NfdsT, timeout: i32) -> i32;
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn close(fd: i32) -> i32;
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

fn build_command(spec: &ProcSpec, pipe_stdin: bool) -> Result<Command, PalError> {
    use std::ffi::{OsStr, OsString};
    let env: std::collections::BTreeMap<OsString, OsString> = spec.env_allowlist.iter()
        .filter_map(|key| std::env::var_os(key).map(|value| (key.into(), value)))
        .chain(spec.env_extra.iter().map(|(key, value)| (key.into(), value.into())))
        .collect();
    let program = crate::paths::resolve_executable_with_path(
        Path::new(&spec.program), env.get(OsStr::new("PATH")).map(OsString::as_os_str),
        spec.working_dir.as_deref(),
    ).ok_or_else(|| {
        PalError::Io(format!("executable not found or not executable: {:?}", spec.program))
    })?;
    let mut cmd = Command::new(program);
    cmd.args(&spec.args);
    cmd.env_clear().envs(env);

    if let Some(dir) = &spec.working_dir {
        cmd.current_dir(dir);
    }

    cmd.stdin(if pipe_stdin {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    Ok(cmd)
}

fn map_spawn_error(err: io::Error) -> PalError {
    if let Some(code) = err.raw_os_error() {
        PalError::SpawnFailed {
            op: "spawn",
            errno: code,
        }
    } else {
        PalError::Io(err.to_string())
    }
}

fn remaining_ms(deadline: Option<Instant>) -> Option<i32> {
    match deadline {
        None => Some(-1),
        Some(dl) => {
            let now = Instant::now();
            if now >= dl {
                None
            } else {
                let rem = dl.duration_since(now).as_millis();
                Some(rem.min(i32::MAX as u128) as i32)
            }
        }
    }
}

fn drain_fd_bounded(
    fd: i32,
    out: &mut Vec<u8>,
    max_bytes: usize,
    truncated: &mut bool,
) -> Result<bool, PalError> {
    let mut chunk = [0u8; 4096];
    loop {
        let n = unsafe { read(fd, chunk.as_mut_ptr() as *mut c_void, chunk.len()) };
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
            return Ok(true); // EOF
        } else {
            let err = sys::last_errno();
            if err == sys::EINTR {
                continue;
            }
            if err == sys::EAGAIN {
                return Ok(false); // Would block; keep polling
            }
            return Err(PalError::OsError {
                op: "read",
                errno: err,
            });
        }
    }
}

// Darwin std creates launch pipes with pipe() then fcntl(CLOEXEC). No
// cooperating fork/spawn may copy those descriptors during that window.
#[cfg(target_os = "macos")]
static PROCESS_CREATION: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_os = "macos")]
pub(crate) fn lock_process_creation() -> std::sync::MutexGuard<'static, ()> {
    // The mutex guards ordering, not mutable data that panic could corrupt.
    PROCESS_CREATION.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(all(test, target_os = "macos"))]
pub(crate) fn process_creation_is_locked() -> bool {
    matches!(PROCESS_CREATION.try_lock(), Err(std::sync::TryLockError::WouldBlock))
}

pub(crate) fn spawn_command(cmd: &mut Command) -> io::Result<Child> {
    #[cfg(target_os = "macos")]
    let _creation = lock_process_creation();
    spawn_at_boundary(cmd)
}

// The caller already owns the Darwin creation boundary (including Agent's
// signal-masked publication path). Other Command users call spawn_command.
pub(crate) fn spawn_at_boundary(cmd: &mut Command) -> io::Result<Child> {
    #[cfg(all(test, target_os = "macos"))]
    observe_creation();
    cmd.spawn()
}

#[cfg(all(test, target_os = "macos"))]
thread_local! {
    static CREATION_OBSERVATION: std::cell::Cell<Option<(usize, bool)>> = const { std::cell::Cell::new(None) };
}

#[cfg(all(test, target_os = "macos"))]
pub(super) fn observe_creation() {
    CREATION_OBSERVATION.with(|observed| {
        if let Some((count, held)) = observed.get() {
            observed.set(Some((count + 1, held && process_creation_is_locked())));
        }
    });
}

// Use in an exact-test subprocess, with no other creation thread.
#[cfg(all(test, target_os = "macos"))]
pub(crate) fn assert_one_guarded_creation(run: impl FnOnce()) {
    CREATION_OBSERVATION.with(|observed| {
        observed.set(Some((0, true)));
        run();
        assert_eq!(observed.take(), Some((1, true)), "creation must hold the shared boundary");
    });
}

#[doc(hidden)]
pub trait TestCommandExt {
    fn spawn_guarded(&mut self) -> io::Result<Child>;
    fn status_guarded(&mut self) -> io::Result<ExitStatus>;
    fn output_guarded(&mut self) -> io::Result<std::process::Output>;
    fn output_guarded_with_stdin(&mut self) -> io::Result<std::process::Output>;
}

impl TestCommandExt for Command {
    fn spawn_guarded(&mut self) -> io::Result<Child> { spawn_command(self) }
    fn status_guarded(&mut self) -> io::Result<ExitStatus> { self.spawn_guarded()?.wait() }
    fn output_guarded(&mut self) -> io::Result<std::process::Output> {
        self.stdin(Stdio::null()).output_guarded_with_stdin()
    }
    fn output_guarded_with_stdin(&mut self) -> io::Result<std::process::Output> {
        self.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn_guarded()?.wait_with_output()
    }
}

/// On Darwin the caller must hold the boundary through fork and the parent
/// must close any launch-only writer before releasing it. The child exits
/// without unlocking. Linux prepares its isolation pipes with pipe2(CLOEXEC).
pub(super) unsafe fn fork_at_boundary() -> i32 {
    unsafe extern "C" { fn fork() -> i32; }
    #[cfg(all(test, target_os = "macos"))]
    observe_creation();
    unsafe { fork() }
}

#[cfg(test)]
pub(crate) unsafe fn fork_test_child() -> i32 {
    #[cfg(target_os = "macos")]
    let creation = lock_process_creation();
    let pid = unsafe { fork_at_boundary() };
    #[cfg(target_os = "macos")]
    if pid == 0 { std::mem::forget(creation); }
    pid
}

#[doc(hidden)]
pub fn open_test_pty() -> io::Result<(std::fs::File, std::fs::File)> {
    use std::os::fd::FromRawFd;
    #[cfg_attr(target_os = "linux", link(name = "util"))]
    unsafe extern "C" {
        fn openpty(master: *mut i32, slave: *mut i32, name: *mut u8, term: *const c_void, size: *const c_void) -> i32;
    }
    #[cfg(target_os = "macos")]
    let _creation = lock_process_creation();
    let (mut master, mut slave) = (-1, -1);
    if unsafe { openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), std::ptr::null()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let pair = unsafe { (std::fs::File::from_raw_fd(master), std::fs::File::from_raw_fd(slave)) };
    const F_SETFD: i32 = 2;
    const FD_CLOEXEC: i32 = 1;
    for fd in [master, slave] {
        if unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(pair)
}

pub fn proc_run(spec: &ProcSpec) -> Result<ProcResult, PalError> {
    if spec.program.is_empty() {
        return Err(PalError::InvalidArgument("empty program name"));
    }

    let mut cmd = build_command(spec, spec.stdin_data.is_some())?;
    // Dropping the group on any error path kills and reaps it.
    let mut group = ProcessGroup::spawn(&mut cmd).map_err(map_spawn_error)?;
    collect_child(&mut group, spec)
}

/// Longest wait between checks for the leader's exit while its pipes stay open.
const EXIT_POLL_MS: i32 = 10;

fn collect_child(group: &mut ProcessGroup, spec: &ProcSpec) -> Result<ProcResult, PalError> {
    let (mut stdin_handle, stdout, stderr) = group.take_pipes();
    let (mut stdout_handle, mut stderr_handle) = (Some(stdout), Some(stderr));

    if let Some(ref f) = stdin_handle {
        set_nonblocking(f.as_raw_fd())?;
    }
    if let Some(ref f) = stdout_handle {
        set_nonblocking(f.as_raw_fd())?;
    }
    if let Some(ref f) = stderr_handle {
        set_nonblocking(f.as_raw_fd())?;
    }

    let stdin_bytes = spec.stdin_data.as_deref().unwrap_or(&[]);
    let mut stdin_off = 0usize;
    if stdin_bytes.is_empty() {
        stdin_handle = None; // Close stdin immediately if nothing to write.
    }

    let deadline = if spec.timeout_ms > 0 {
        Some(Instant::now() + Duration::from_millis(spec.timeout_ms))
    } else {
        None
    };

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let mut timed_out = false;
    let io_error = |e: io::Error| PalError::Io(e.to_string());

    // Until the leader exits: a descendant may hold a pipe open after that.
    let status = loop {
        if let Some(status) = group.try_finish().map_err(io_error)? {
            break status;
        }
        let Some(remaining) = remaining_ms(deadline) else {
            timed_out = true;
            break group.reap().map_err(io_error)?;
        };
        let timeout = if remaining < 0 { EXIT_POLL_MS } else { remaining.min(EXIT_POLL_MS) };

        let mut fds = [
            PollFd {
                fd: -1,
                events: 0,
                revents: 0,
            };
            3
        ];
        let mut nfds = 0usize;
        let mut stdin_idx = None;
        let mut stdout_idx = None;
        let mut stderr_idx = None;

        if let Some(ref f) = stdin_handle {
            stdin_idx = Some(nfds);
            fds[nfds] = PollFd {
                fd: f.as_raw_fd(),
                events: POLLOUT,
                revents: 0,
            };
            nfds += 1;
        }
        if let Some(ref f) = stdout_handle {
            stdout_idx = Some(nfds);
            fds[nfds] = PollFd {
                fd: f.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if let Some(ref f) = stderr_handle {
            stderr_idx = Some(nfds);
            fds[nfds] = PollFd {
                fd: f.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            };
            nfds += 1;
        }

        let rc = unsafe { poll(fds.as_mut_ptr(), nfds as sys::NfdsT, timeout) };
        if rc < 0 {
            let err = sys::last_errno();
            if err == sys::EINTR {
                continue;
            }
            return Err(PalError::OsError {
                op: "poll",
                errno: err,
            });
        }
        if let Some(idx) = stdin_idx {
            let rev = fds[idx].revents;
            if (rev & (POLLERR | POLLHUP | POLLNVAL)) != 0 {
                stdin_handle = None;
            } else if (rev & POLLOUT) != 0 {
                if let Some(ref f) = stdin_handle {
                    let rem = &stdin_bytes[stdin_off..];
                    let n = unsafe { write(f.as_raw_fd(), rem.as_ptr() as *const c_void, rem.len()) };
                    if n > 0 {
                        stdin_off += n as usize;
                        if stdin_off >= stdin_bytes.len() {
                            stdin_handle = None;
                        }
                    } else if n < 0 {
                        let err = sys::last_errno();
                        if err != sys::EINTR && err != sys::EAGAIN {
                            // EPIPE or closed reader: stop writing.
                            stdin_handle = None;
                        }
                    }
                }
            }
        }

        if let Some(idx) = stdout_idx {
            let rev = fds[idx].revents;
            if (rev & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
                if let Some(ref f) = stdout_handle {
                    if drain_fd_bounded(
                        f.as_raw_fd(),
                        &mut stdout_buf,
                        spec.max_stdout_bytes,
                        &mut stdout_truncated,
                    )? {
                        stdout_handle = None;
                    }
                }
            }
        }

        if let Some(idx) = stderr_idx {
            let rev = fds[idx].revents;
            if (rev & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
                if let Some(ref f) = stderr_handle {
                    if drain_fd_bounded(
                        f.as_raw_fd(),
                        &mut stderr_buf,
                        spec.max_stderr_bytes,
                        &mut stderr_truncated,
                    )? {
                        stderr_handle = None;
                    }
                }
            }
        }
    };

    // The group is dead: take what it wrote without waiting for an escaped descendant.
    if let Some(f) = &stdout_handle {
        drain_fd_bounded(f.as_raw_fd(), &mut stdout_buf, spec.max_stdout_bytes, &mut stdout_truncated)?;
    }
    if let Some(f) = &stderr_handle {
        drain_fd_bounded(f.as_raw_fd(), &mut stderr_buf, spec.max_stderr_bytes, &mut stderr_truncated)?;
    }

    Ok(ProcResult {
        exit_code: status.code(),
        signal: status.signal(),
        timed_out,
        stdout: stdout_buf,
        stderr: stderr_buf,
        stdout_truncated,
        stderr_truncated,
    })
}

/// Interactive/streaming stdio child process handle with clean allowlisted environment
/// and `poll(2)`-enforced line read timeouts (designed for protocols such as
/// `codex app-server` newline-delimited JSON-RPC over stdio).
pub struct PalChild {
    child: ProcessGroup,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    stdout_buf: Vec<u8>,
    stdout_eof: bool,
}

impl PalChild {
    /// Spawn a child process with piped `stdin`, `stdout`, and `stderr`, clearing
    /// ambient environment variables except `spec.env_allowlist` + `spec.env_extra`.
    pub fn spawn(spec: &ProcSpec) -> Result<Self, PalError> {
        if spec.program.is_empty() {
            return Err(PalError::InvalidArgument("empty program name"));
        }
        let mut cmd = build_command(spec, true)?;
        let mut child = ProcessGroup::spawn(&mut cmd).map_err(map_spawn_error)?;
        // Own the group first: an error below drops it, which kills and reaps.
        let (stdin, stdout, stderr) = child.take_pipes();
        let pal_child = Self {
            stdin,
            stdout: Some(stdout),
            stderr: Some(stderr),
            child,
            stdout_buf: Vec::new(),
            stdout_eof: false,
        };
        if let Some(f) = &pal_child.stdout {
            set_nonblocking(f.as_raw_fd())?;
        }
        if let Some(f) = &pal_child.stderr {
            set_nonblocking(f.as_raw_fd())?;
        }
        Ok(pal_child)
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn write_all_stdin(&mut self, data: &[u8]) -> Result<(), PalError> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or(PalError::InvalidArgument("child stdin already closed"))?;
        stdin
            .write_all(data)
            .and_then(|_| stdin.flush())
            .map_err(|e| PalError::Io(e.to_string()))
    }

    /// Write a single newline-delimited frame to child `stdin` and flush immediately.
    pub fn write_line(&mut self, line: &str) -> Result<(), PalError> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or(PalError::InvalidArgument("child stdin already closed"))?;
        stdin
            .write_all(line.as_bytes())
            .and_then(|_| {
                if !line.ends_with('\n') {
                    stdin.write_all(b"\n")?;
                }
                stdin.flush()
            })
            .map_err(|e| PalError::Io(e.to_string()))
    }

    pub fn close_stdin(&mut self) {
        self.stdin = None;
    }

    /// Read one newline-delimited UTF-8 line from child `stdout` with a deadline (`timeout_ms`;
    /// `0` waits indefinitely) and a hard byte cap (`max_bytes`).
    ///
    /// Trailing `\r\n` or `\n` is stripped. Returns `Ok(None)` on clean EOF.
    pub fn read_line_timeout(
        &mut self,
        timeout_ms: u64,
        max_bytes: usize,
    ) -> Result<Option<String>, PalError> {
        let cap = max_bytes.max(1);
        let deadline = if timeout_ms > 0 {
            Some(Instant::now() + Duration::from_millis(timeout_ms))
        } else {
            None
        };

        loop {
            if let Some(pos) = self.stdout_buf.iter().position(|&b| b == b'\n') {
                let mut line_bytes: Vec<u8> = self.stdout_buf.drain(..=pos).collect();
                line_bytes.pop(); // remove '\n'
                if line_bytes.last() == Some(&b'\r') {
                    line_bytes.pop();
                }
                let s = String::from_utf8(line_bytes)
                    .map_err(|e| PalError::Io(format!("non-UTF-8 child stdout line: {e}")))?;
                return Ok(Some(s));
            }

            if self.stdout_eof {
                if self.stdout_buf.is_empty() {
                    return Ok(None);
                }
                let mut rem = std::mem::take(&mut self.stdout_buf);
                if rem.last() == Some(&b'\r') {
                    rem.pop();
                }
                let s = String::from_utf8(rem)
                    .map_err(|e| PalError::Io(format!("non-UTF-8 child stdout tail: {e}")))?;
                return Ok(Some(s));
            }

            if self.stdout_buf.len() >= cap {
                return Err(PalError::OutOfBounds {
                    offset: self.stdout_buf.len(),
                    len: 1,
                    capacity: cap,
                });
            }

            let fd = match self.stdout.as_ref() {
                Some(f) => f.as_raw_fd(),
                None => {
                    self.stdout_eof = true;
                    continue;
                }
            };

            let timeout = match remaining_ms(deadline) {
                Some(ms) => ms,
                None => return Err(PalError::Timeout),
            };

            let mut pfd = PollFd {
                fd,
                events: POLLIN,
                revents: 0,
            };
            let rc = unsafe { poll(&mut pfd, 1 as sys::NfdsT, timeout) };
            if rc < 0 {
                let err = sys::last_errno();
                if err == sys::EINTR {
                    continue;
                }
                return Err(PalError::OsError {
                    op: "poll(child stdout)",
                    errno: err,
                });
            }
            if rc == 0 {
                return Err(PalError::Timeout);
            }

            let mut chunk = [0u8; 4096];
            loop {
                let room = cap.saturating_sub(self.stdout_buf.len());
                if room == 0 {
                    break;
                }
                let to_read = chunk.len().min(room);
                let n = unsafe { read(fd, chunk.as_mut_ptr() as *mut c_void, to_read) };
                if n > 0 {
                    self.stdout_buf.extend_from_slice(&chunk[..n as usize]);
                    if self.stdout_buf.contains(&b'\n') {
                        break;
                    }
                } else if n == 0 {
                    self.stdout_eof = true;
                    break;
                } else {
                    let err = sys::last_errno();
                    if err == sys::EINTR {
                        continue;
                    }
                    if err == sys::EAGAIN {
                        break;
                    }
                    return Err(PalError::OsError {
                        op: "read(child stdout)",
                        errno: err,
                    });
                }
            }
        }
    }

    /// Non-blocking bounded drain of any currently buffered bytes from child `stderr`.
    pub fn drain_stderr_nonblocking(&mut self, max_bytes: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut truncated = false;
        if let Some(ref f) = self.stderr {
            let _ = drain_fd_bounded(f.as_raw_fd(), &mut out, max_bytes, &mut truncated);
        }
        out
    }

    pub fn try_wait(&mut self) -> Result<Option<i32>, PalError> {
        match self
            .child
            .try_finish()
            .map_err(|e| PalError::Io(e.to_string()))?
        {
            Some(status) => Ok(Some(
                status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
            )),
            None => Ok(None),
        }
    }

    pub fn wait_timeout(&mut self, timeout_ms: u64) -> Result<Option<i32>, PalError> {
        let deadline = if timeout_ms > 0 {
            Some(Instant::now() + Duration::from_millis(timeout_ms))
        } else {
            None
        };
        loop {
            if let Some(code) = self.try_wait()? {
                return Ok(Some(code));
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return Ok(None);
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn kill(&mut self) -> Result<(), PalError> {
        self.child.stop();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// pal_fs — Crash-safe atomic persistence
// ---------------------------------------------------------------------------

fn parent_dir(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

pub fn atomic_write(target_path: &Path, data: &[u8]) -> Result<(), PalError> {
    let dir = parent_dir(target_path);
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");

    let pid = std::process::id();
    let mut tmp_path = None;
    let mut tmp_file: Option<File> = None;

    for _ in 0..64 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".kervex-tmp-{pid}-{seq}-{file_name}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                tmp_path = Some(candidate);
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(PalError::Io(e.to_string())),
        }
    }

    let tmp_path = tmp_path.ok_or_else(|| PalError::Io("failed to allocate unique temp file".into()))?;
    let mut tmp_file = tmp_file.expect("temp file opened");

    let write_res = (|| -> Result<(), PalError> {
        tmp_file
            .write_all(data)
            .map_err(|e| PalError::Io(e.to_string()))?;
        sys::sync_fd(tmp_file.as_raw_fd())?;
        Ok(())
    })();

    drop(tmp_file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PalError::Io(err.to_string()));
    }

    sys::sync_parent_dir(target_path)?;
    Ok(())
}

pub fn append_sync(journal_path: &Path, data: &[u8]) -> Result<(), PalError> {
    let existed = journal_path.exists();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(journal_path)
        .map_err(|e| PalError::Io(e.to_string()))?;

    file.write_all(data)
        .map_err(|e| PalError::Io(e.to_string()))?;
    sys::sync_fd(file.as_raw_fd())?;
    drop(file);

    if !existed {
        sys::sync_parent_dir(journal_path)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// pal_trap::isolated_call shared wire framing & parent watchdog
// ---------------------------------------------------------------------------

pub(crate) const ISOLATED_TAG_OK: u8 = 1;
pub(crate) const ISOLATED_TAG_TRAP: u8 = 2;
pub(crate) const ISOLATED_TAG_SETUP_ERR: u8 = 3;
/// Written by the trusted worker right before guest entry. Bytes before it come
/// only from setup; from it on, every outcome (including bytes the guest writes
/// to its result descriptor) is the guest's.
const ISOLATED_TAG_ENTERED: u8 = 4;
pub(crate) const ISOLATED_HEADER_LEN: usize = 24;

// Setup-error steps carried in a SETUP_ERR frame.
const STEP_MAP: u8 = 1;
const STEP_SEAL: u8 = 2;
const STEP_SANDBOX: u8 = 3;
const STEP_RLIMIT: u8 = 4;
const STEP_CLOSE_FDS: u8 = 6;
const STEP_TRAP_HANDLER: u8 = 7;

pub(crate) fn isolated_call(
    code_bytes: &[u8],
    input: &[u8],
    out_cap: usize,
    cfg: &IsolatedCallConfig,
) -> Result<Result<IsolatedCallOutcome, TrapInfo>, PalError> {
    if code_bytes.is_empty() {
        return Err(PalError::InvalidArgument("isolated_call requires non-empty code_bytes"));
    }
    let out_cap = out_cap.min(cfg.max_output_bytes);
    // Darwin: hold the creation boundary through fork until the parent has
    // closed its writer (see fork_at_boundary); the child never unlocks it.
    #[cfg(target_os = "macos")]
    let creation = lock_process_creation();
    let (pipe_rd, pipe_wr) = sys::isolated_pipe()?;
    let pid = unsafe { fork_at_boundary() };
    if pid == 0 {
        unsafe { isolated_child(pipe_wr, code_bytes, input, out_cap, cfg) }
    }
    let fork_errno = sys::last_errno();
    unsafe { close(pipe_wr) };
    #[cfg(target_os = "macos")]
    drop(creation);
    if pid < 0 {
        unsafe { close(pipe_rd) };
        return Err(PalError::OsError { op: "fork(isolated_call)", errno: fork_errno });
    }
    isolated_parent_wait(pid, pipe_rd, out_cap, cfg)
}

static ISOLATED_CHILD_PIPE_FD: AtomicI32 = AtomicI32::new(-1);

/// The parent classifies this frame by `ISOLATED_TAG_ENTERED`: without the
/// marker it is a worker setup fault and never rolls back a healthy generation.
unsafe extern "C" fn isolated_child_trap_handler(sig: i32, info: *const c_void, ucontext: *const c_void) {
    let kind = sys::signal_to_trap_kind(sig);
    let hdr = encode_isolated_trap_header(kind, sys::extract_fault_addr(sig, info), sys::extract_fault_pc(ucontext));
    raw_write_all(ISOLATED_CHILD_PIPE_FD.load(Ordering::Acquire), &hdr);
    sys::raw_sys_exit(0)
}

unsafe fn child_fail(pipe_wr: i32, step: u8, errno: i32) -> ! {
    raw_write_all(pipe_wr, &encode_isolated_setup_err_header(step, errno));
    sys::raw_sys_exit(0)
}

fn pal_errno(err: PalError) -> i32 {
    match err {
        PalError::OsError { errno, .. } => errno,
        _ => 22, // EINVAL
    }
}

/// Forked worker. Fail closed: the guest runs only after its trap handler, FD
/// closure, rlimits and OS sandbox all succeeded, so an OK frame proves all of
/// them. Raw mappings only: no Rust allocation after a multithreaded fork.
unsafe fn isolated_child(
    pipe_wr: i32,
    code_bytes: &[u8],
    input: &[u8],
    out_cap: usize,
    cfg: &IsolatedCallConfig,
) -> ! {
    // Handlers first, so any later setup fault is reported as setup, not guest.
    ISOLATED_CHILD_PIPE_FD.store(pipe_wr, Ordering::Release);
    let mut alt_stack = sys::data_alloc_rw(0, ALT_STACK_SIZE)
        .unwrap_or_else(|e| child_fail(pipe_wr, STEP_TRAP_HANDLER, pal_errno(e)));
    let handler = isolated_child_trap_handler as *const () as usize;
    if !sys::set_alt_stack(Some((alt_stack.base_mut(), alt_stack.size())))
        || sys::FAULT_SIGNALS.into_iter().any(|sig| sys::set_handler(sig, handler).is_none())
    {
        child_fail(pipe_wr, STEP_TRAP_HANDLER, sys::last_errno());
    }
    if !sys::child_close_fds_except(pipe_wr) {
        child_fail(pipe_wr, STEP_CLOSE_FDS, sys::last_errno());
    }
    sys::child_scrub_env();
    if !child_apply_rlimits(cfg.cpu_limit_secs) {
        child_fail(pipe_wr, STEP_RLIMIT, sys::last_errno());
    }
    // The same W^X path as in-process generations (incl. macos-hardened-jit).
    let mut code = sys::mem_alloc_rw(0, code_bytes.len())
        .unwrap_or_else(|e| child_fail(pipe_wr, STEP_MAP, pal_errno(e)));
    let entry = sys::mem_write(&mut code, 0, code_bytes)
        .and_then(|()| sys::mem_seal_rx(&mut code))
        .and_then(|()| code.entry_fn())
        .unwrap_or_else(|e| child_fail(pipe_wr, STEP_SEAL, pal_errno(e)));
    let mut out = sys::data_alloc_rw(0, out_cap)
        .unwrap_or_else(|e| child_fail(pipe_wr, STEP_MAP, pal_errno(e)));
    if let Err(errno) = sys::child_enter_sandbox() {
        child_fail(pipe_wr, STEP_SANDBOX, errno);
    }

    raw_write_all(pipe_wr, &[ISOLATED_TAG_ENTERED]);
    // Exactly as verified: x0 = 0, no HostCtx and so no hostcalls.
    let status = sys::abi_call_trampoline(
        entry, std::ptr::null_mut(), input.as_ptr(), input.len(), out.base_mut(), out_cap,
    );
    let out_len = super::status_output_len(status, out_cap);
    raw_write_all(pipe_wr, &encode_isolated_ok_header(status, out_len as u32));
    raw_write_all(pipe_wr, &out.as_slice()[..out_len]);
    sys::raw_sys_exit(0)
}

/// Soft < hard CPU limit: the kernel sends SIGXCPU, a Timeout, at the soft
/// limit. With soft == hard Linux sends only SIGKILL, which reads as a trap.
unsafe fn child_apply_rlimits(cpu_limit_secs: u64) -> bool {
    let cpu = cpu_limit_secs.max(1);
    std::iter::once((sys::RLIMIT_CPU, cpu, cpu.saturating_add(1)))
        .chain(sys::WORKER_RLIMITS.iter().copied())
        .all(|(resource, soft, hard)| unsafe { sys::set_rlimit(resource, soft, hard) })
}

const SIGKILL_POSIX: i32 = 9;
const WNOHANG_POSIX: i32 = 1;

struct IsolatedChild {
    // Embedding precondition: exclusive reaping ownership and a compatible
    // SIGCHLD disposition (no SIG_IGN/SA_NOCLDWAIT or independent waitpid(-1)).
    // Without it a numeric PID can be reused before Drop; ECHILD after an observed
    // wait is not a race-free identity guarantee for an externally reaped child.
    pid: i32,
    pipe: Option<OwnedFd>,
}

impl IsolatedChild {
    fn reap(&mut self, options: i32) -> Result<Option<i32>, PalError> {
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
            // ECHILD: ownership is gone; never signal a potentially reused PID.
            if errno == 10 {
                self.pid = 0;
            }
            return Err(PalError::OsError {
                op: "waitpid(isolated_call)",
                errno,
            });
        }
    }
}

impl Drop for IsolatedChild {
    fn drop(&mut self) {
        drop(self.pipe.take());
        if self.pid > 0 {
            unsafe {
                kill(self.pid, SIGKILL_POSIX);
            }
            let _ = self.reap(0);
        }
    }
}

/// Async-signal-safe raw write loop for child worker -> parent pipe.
pub(crate) unsafe fn raw_write_all(fd: i32, buf: &[u8]) {
    let mut off = 0usize;
    while off < buf.len() {
        let n = write(
            fd,
            buf.as_ptr().add(off) as *const c_void,
            buf.len() - off,
        );
        if n > 0 {
            off += n as usize;
        } else if n < 0 && sys::last_errno() == sys::EINTR {
            continue;
        } else {
            break;
        }
    }
}

fn encode_isolated_ok_header(status: i64, out_len: u32) -> [u8; ISOLATED_HEADER_LEN] {
    let mut hdr = [0u8; ISOLATED_HEADER_LEN];
    hdr[0] = ISOLATED_TAG_OK;
    hdr[4..8].copy_from_slice(&out_len.to_le_bytes());
    hdr[8..16].copy_from_slice(&status.to_le_bytes());
    hdr
}

pub(crate) fn encode_isolated_trap_header(
    kind: TrapKind,
    fault_addr: usize,
    fault_pc: usize,
) -> [u8; ISOLATED_HEADER_LEN] {
    let mut hdr = [0u8; ISOLATED_HEADER_LEN];
    hdr[0] = ISOLATED_TAG_TRAP;
    hdr[4..8].copy_from_slice(&(kind as u32).to_le_bytes());
    hdr[8..16].copy_from_slice(&(fault_addr as u64).to_le_bytes());
    hdr[16..24].copy_from_slice(&(fault_pc as u64).to_le_bytes());
    hdr
}

pub(crate) fn encode_isolated_setup_err_header(
    step: u8,
    errno: i32,
) -> [u8; ISOLATED_HEADER_LEN] {
    let mut hdr = [0u8; ISOLATED_HEADER_LEN];
    hdr[0] = ISOLATED_TAG_SETUP_ERR;
    hdr[1] = step;
    hdr[4..8].copy_from_slice(&errno.to_le_bytes());
    hdr
}

/// Parent-side watchdog & result decoder for `pal::trap::isolated_call`.
pub(crate) fn isolated_parent_wait(
    child_pid: i32,
    pipe_rd: i32,
    effective_out_cap: usize,
    cfg: &IsolatedCallConfig,
) -> Result<Result<IsolatedCallOutcome, TrapInfo>, PalError> {
    let mut child = IsolatedChild {
        pid: child_pid,
        pipe: Some(unsafe { OwnedFd::from_raw_fd(pipe_rd) }),
    };
    set_nonblocking(pipe_rd)?;

    let max_frame = (1 + ISOLATED_HEADER_LEN).saturating_add(effective_out_cap);
    let mut buf = Vec::with_capacity(ISOLATED_HEADER_LEN.min(max_frame));
    let deadline = if cfg.timeout_ms > 0 {
        Some(Instant::now() + Duration::from_millis(cfg.timeout_ms))
    } else {
        None
    };

    let mut timed_out = false;
    let mut eof = false;
    let mut truncated = false;

    while !eof {
        let timeout = match remaining_ms(deadline) {
            Some(ms) => ms,
            None => {
                timed_out = true;
                break;
            }
        };

        let mut pfd = PollFd {
            fd: pipe_rd,
            events: POLLIN,
            revents: 0,
        };
        let rc = unsafe { poll(&mut pfd, 1 as sys::NfdsT, timeout) };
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
            && drain_fd_bounded(pipe_rd, &mut buf, max_frame, &mut truncated)?
        {
            eof = true;
        }
    }

    if timed_out {
        // Classify by everything written by the deadline, notably the marker;
        // the guard then closes the pipe and kills and reaps the child.
        drain_fd_bounded(pipe_rd, &mut buf, max_frame, &mut truncated)?;
        return decode_isolated_result(&buf, None, effective_out_cap);
    }
    drop(child.pipe.take());

    // Bound reaping even if a guest closes its result descriptor then loops.
    let reap_deadline = Instant::now() + Duration::from_millis(200);
    let wstatus = loop {
        if let Some(status) = child.reap(WNOHANG_POSIX)? {
            break status;
        }
        if Instant::now() >= reap_deadline {
            unsafe {
                kill(child.pid, SIGKILL_POSIX);
            }
            break child.reap(0)?.expect("blocking wait reaps child");
        }
        std::thread::sleep(Duration::from_millis(2));
    };

    decode_isolated_result(&buf, Some(wstatus), effective_out_cap)
}

/// Before `ISOLATED_TAG_ENTERED` any end (frame, death or deadline, `wstatus ==
/// None`) is a worker setup error; after it any end is a guest outcome.
fn decode_isolated_result(
    buf: &[u8], wstatus: Option<i32>, effective_out_cap: usize,
) -> Result<Result<IsolatedCallOutcome, TrapInfo>, PalError> {
    let Some((&ISOLATED_TAG_ENTERED, frame)) = buf.split_first() else {
        return Err(isolated_setup_error(buf, wstatus));
    };
    let Some(wstatus) = wstatus else {
        return Ok(Err(TrapInfo { kind: TrapKind::Timeout, fault_addr: 0, fault_pc: 0 }));
    };
    let tag = if frame.len() < ISOLATED_HEADER_LEN { 0 } else { frame[0] };
    match tag {
        ISOLATED_TAG_OK => {
            let take = (le_u32(frame, 4) as usize).min(frame.len() - ISOLATED_HEADER_LEN).min(effective_out_cap);
            Ok(Ok(IsolatedCallOutcome {
                status: le_u64(frame, 8) as i64,
                output: frame[ISOLATED_HEADER_LEN..ISOLATED_HEADER_LEN + take].to_vec(),
                // The worker enters the guest only after every control was applied.
                isolation: IsolationStatus {
                    worker_process: true,
                    sandbox_mechanism: sys::SANDBOX_MECHANISM,
                    sandbox_applied: true,
                    fds_closed: true,
                    rlimits_applied: true,
                },
            }))
        }
        ISOLATED_TAG_TRAP => Ok(Err(TrapInfo {
            kind: TrapKind::from_u32(le_u32(frame, 4)),
            fault_addr: le_u64(frame, 8) as usize,
            fault_pc: le_u64(frame, 16) as usize,
        })),
        _ => {
            // The guest ended without a result frame (e.g. a Linux SECCOMP_MODE_STRICT
            // SIGKILL) or wrote some other bytes to its result descriptor.
            let kind = match wstatus & 0x7f {
                0 | 0x7f => TrapKind::None,
                sig => sys::signal_to_trap_kind(sig),
            };
            let kind = if kind == TrapKind::None { TrapKind::Trap } else { kind };
            Ok(Err(TrapInfo { kind, fault_addr: 0, fault_pc: 0 }))
        }
    }
}

fn le_u32(frame: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(frame[at..at + 4].try_into().expect("4-byte field"))
}

fn le_u64(frame: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(frame[at..at + 8].try_into().expect("8-byte field"))
}

/// Bytes before guest entry come only from the trusted worker.
fn isolated_setup_error(buf: &[u8], wstatus: Option<i32>) -> PalError {
    if buf.len() >= ISOLATED_HEADER_LEN {
        let word = le_u32(buf, 4);
        match buf[0] {
            ISOLATED_TAG_TRAP => {
                let kind = TrapKind::from_u32(word).as_str();
                return PalError::Io(format!("isolated worker setup faulted ({kind})"));
            }
            ISOLATED_TAG_SETUP_ERR => {
                let op = match buf[1] {
                    STEP_MAP => "isolated_mmap",
                    STEP_SEAL => "isolated_seal_rx",
                    STEP_SANDBOX => "isolated_sandbox_init",
                    STEP_RLIMIT => "isolated_rlimit",
                    STEP_CLOSE_FDS => "isolated_close_fds",
                    STEP_TRAP_HANDLER => "isolated_trap_handler",
                    _ => "isolated_setup",
                };
                return PalError::OsError { op, errno: word as i32 };
            }
            _ => {}
        }
    }
    match wstatus {
        None => PalError::Timeout,
        Some(status) => PalError::Io(format!("isolated worker ended before guest entry (wait status {status:#x})")),
    }
}

#[cfg(test)]
mod isolation_tests {
    use super::*;
    use std::os::fd::IntoRawFd;
    extern "C" { fn pause() -> i32; fn raise(sig: i32) -> i32; }

    #[test]
    fn isolated_parent_read_error_cleans_up_child_and_pipe() {
        // Descriptor numbers can be reused by other test threads immediately
        // after close. Observe EBADF/ECHILD in a dedicated single-test process.
        if !probe_child("pal::posix_common::isolation_tests::isolated_parent_read_error_cleans_up_child_and_pipe", |_| None) {
            return;
        }
        let fd = File::open(std::env::temp_dir()).unwrap().into_raw_fd();
        let pid = unsafe { fork_test_child() };
        assert!(pid >= 0);
        if pid == 0 { loop { unsafe { pause(); } } }
        let result = isolated_parent_wait(pid, fd, 0, &IsolatedCallConfig::default());
        // Observe both resources even before asserting the original error, so a
        // failing pre-fix test cleans up its deliberately created probe child.
        let fd_closed = unsafe { fcntl(fd, sys::F_GETFL) } < 0 && sys::last_errno() == 9;
        let mut status = 0;
        let reaped = unsafe { waitpid(pid, &mut status, WNOHANG_POSIX) } == -1
            && sys::last_errno() == 10;
        if !fd_closed { unsafe { close(fd); } }
        if !reaped { unsafe { kill(pid, SIGKILL_POSIX); waitpid(pid, &mut status, 0); } }
        assert!(matches!(result, Err(PalError::OsError { op: "read", .. })), "{result:?}");
        assert!(fd_closed, "read error must close owned descriptor");
        assert!(reaped, "read error must kill and reap child");
    }

    #[test]
    fn isolated_sigxcpu_is_timeout() {
        let result = decode_isolated_result(&[ISOLATED_TAG_ENTERED], Some(24), 0).unwrap().unwrap_err();
        assert_eq!(result.kind, TrapKind::Timeout, "production empty-frame decoder must map SIGXCPU");
    }

    /// Fork a stand-in worker running `child` and classify what it wrote with
    /// the production parent.
    fn classify_worker(timeout_ms: u64, child: impl FnOnce(i32)) -> Result<Result<IsolatedCallOutcome, TrapInfo>, PalError> {
        let (pipe_rd, pipe_wr) = sys::isolated_pipe().unwrap();
        let pid = unsafe { fork_test_child() };
        assert!(pid >= 0);
        if pid == 0 {
            child(pipe_wr);
            unsafe { sys::raw_sys_exit(0) }
        }
        unsafe { close(pipe_wr) };
        isolated_parent_wait(pid, pipe_rd, 0, &IsolatedCallConfig { timeout_ms, ..IsolatedCallConfig::default() })
    }

    fn enter_guest(fd: i32) { unsafe { raw_write_all(fd, &[ISOLATED_TAG_ENTERED]) } }
    fn hang() { loop { unsafe { pause(); } } }
    fn die() { unsafe { raise(SIGKILL_POSIX); } }

    #[test]
    fn isolated_fault_before_guest_entry_is_setup_error_not_trap() {
        let result = classify_worker(5_000, |fd| unsafe {
            ISOLATED_CHILD_PIPE_FD.store(fd, Ordering::Release);
            isolated_child_trap_handler(sys::FAULT_SIGNALS[0], std::ptr::null(), std::ptr::null());
        });
        assert!(matches!(result, Err(PalError::Io(ref m)) if m.contains("setup faulted")), "{result:?}");
    }

    #[test]
    fn isolated_setup_death_or_hang_before_guest_entry_is_not_a_guest_outcome() {
        let hung = classify_worker(50, |_| hang());
        assert!(matches!(hung, Err(PalError::Timeout)), "{hung:?}");
        for died in [classify_worker(5_000, |_| ()), classify_worker(5_000, |_| die())] {
            assert!(matches!(died, Err(PalError::Io(ref m)) if m.contains("before guest entry")), "{died:?}");
        }
    }

    #[test]
    fn isolated_outcomes_after_guest_entry_are_guest_outcomes() {
        let forged = classify_worker(5_000, |fd| {
            enter_guest(fd);
            unsafe { raw_write_all(fd, &encode_isolated_setup_err_header(STEP_SANDBOX, 1)) };
        });
        assert!(matches!(forged, Ok(Err(TrapInfo { kind: TrapKind::Trap, .. }))), "forged setup error: {forged:?}");
        let died = classify_worker(5_000, |fd| { enter_guest(fd); die() });
        assert!(matches!(died, Ok(Err(TrapInfo { kind: TrapKind::Trap, .. }))), "{died:?}");
        let hung = classify_worker(50, |fd| { enter_guest(fd); hang() });
        assert!(matches!(hung, Ok(Err(TrapInfo { kind: TrapKind::Timeout, .. }))), "{hung:?}");
    }

    #[test]
    fn guest_never_runs_without_an_alternate_signal_stack() {
        let ran = AtomicBool::new(false);
        let result = thread::scope(|scope| scope.spawn(|| {
            ALT_STACK_TOO_SMALL.set(true); // a real sigaltstack failure (ENOMEM)
            unsafe { trap_run(0, || ran.store(true, Ordering::SeqCst)) }
        }).join());
        assert!(matches!(result, Ok(Err(PalError::OsError { op: "sigaltstack", .. }))), "{result:?}");
        assert!(!ran.load(Ordering::SeqCst), "a corrupt guest SP could not be contained");
    }

    #[test]
    fn core_fp_control_is_restored_after_every_guest_end() {
        #[cfg(target_arch = "aarch64")]
        const GUEST_MODE: u64 = 0b11 << 22; // FPCR.RMode: toward zero
        #[cfg(target_arch = "x86_64")]
        const GUEST_MODE: u64 = 0b11 << 13 | 0b11 << (32 + 10); // MXCSR.RC, x87 CW.RC
        let core = sys::fp_control();
        let guest = || unsafe { sys::set_fp_control(core ^ GUEST_MODE) };
        assert_eq!(unsafe { trap_run(0, guest) }, Ok(()));
        assert_eq!(sys::fp_control(), core, "normal return");
        let fault = unsafe { trap_run::<_, ()>(0, || {
            guest();
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("udf #0", options(noreturn));
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("ud2", options(noreturn));
        }) };
        assert!(matches!(fault, Err(PalError::Trap(TrapInfo { kind: TrapKind::Ill, .. }))));
        assert_eq!(sys::fp_control(), core, "signal recovery");
        let seen = unsafe { trap_run(0, || {
            guest();
            (hostcall(sys::fp_control), sys::fp_control())
        }) };
        assert_eq!(seen, Ok((core, core ^ GUEST_MODE)), "hostcalls run with the Core's state, then the guest's");
        let late = unsafe { trap_run(5, || {
            guest();
            hostcall(|| thread::sleep(Duration::from_millis(30)));
        }) };
        assert!(matches!(late, Err(PalError::Trap(TrapInfo { kind: TrapKind::Timeout, .. }))));
        assert_eq!(sys::fp_control(), core, "hostcall deadline recovery");
    }

    #[test]
    fn probe_requires_a_test_to_have_executed() {
        let result = std::panic::catch_unwind(|| probe_child("nonexistent_pal_probe_test", |_| None));
        assert!(result.is_err(), "zero filtered tests must not masquerade as a successful probe");
    }

    #[test]
    fn queued_timeout_is_drained_and_sender_stopped() {
        if !probe_child("pal::posix_common::isolation_tests::queued_timeout_is_drained_and_sender_stopped", |_| None) { return; }
        BEFORE_DRAIN.with(|hook| hook.set(|| {
            thread::sleep(Duration::from_millis(250)); // past the deadline, as the watchdog sends
            assert_eq!(unsafe { raise(sys::SIGUSR2) }, 0);
            assert!(timeout_pending(), "probe must actually queue SIGUSR2");
        }));
        let caller_mask = block_timeout().unwrap();
        assert_eq!(unsafe { trap_run(200, || 7) }, Ok(7));
        assert_eq!(WATCHDOG_EXITS.load(Ordering::SeqCst), 1, "sender must actually terminate before return");
        assert!(current_trap_frame().is_null());
        assert!(!timeout_pending(), "teardown must consume reserved signal before the next call can drain it");
        drop(caller_mask);
        assert_eq!(unsafe { trap_run(100, || 9) }, Ok(9), "pending old signal must not hit a new frame");
        assert_eq!(WATCHDOG_EXITS.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn nesting_is_rejected_and_caller_mask_restored() {
        if !probe_child("pal::posix_common::isolation_tests::nesting_is_rejected_and_caller_mask_restored", |_| None) { return; }
        // The inner body must never run; no outer resources are abandoned.
        let inner_ran = AtomicBool::new(false);
        let result = unsafe { trap_run(100, || trap_run(1, || inner_ran.store(true, Ordering::SeqCst))) };
        assert!(matches!(result, Ok(Err(PalError::InvalidArgument(_)))));
        assert!(!inner_ran.load(Ordering::SeqCst));
        assert_eq!(WATCHDOG_EXITS.load(Ordering::SeqCst), 1, "nested call must not create a sender");
        let mask = block_timeout().unwrap();
        #[cfg(target_os = "macos")]
        const UNRELATED: i32 = 30; // SIGUSR1
        #[cfg(target_os = "linux")]
        const UNRELATED: i32 = 10;
        let mut set = timeout_set();
        unsafe { sys::sigaddset(&mut set, UNRELATED) };
        require_mask(sys::SIG_BLOCK, &set);
        for fault in [false, true] {
            let result = unsafe { trap_run(0, || {
                if fault {
                    #[cfg(target_arch = "aarch64")]
                    core::arch::asm!("udf #0", options(noreturn));
                    #[cfg(target_arch = "x86_64")]
                    core::arch::asm!("ud2", options(noreturn));
                }
                3
            }) };
            if fault {
                assert!(matches!(result, Err(PalError::Trap(TrapInfo { kind: TrapKind::Ill, .. }))));
            } else {
                assert_eq!(result, Ok(3));
            }
            let observed = block_timeout().unwrap();
            for signal in [sys::SIGUSR2, UNRELATED] {
                assert_eq!(unsafe { sys::sigismember(&observed.0, signal) }, 1, "caller mask must be restored");
            }
        }
        drop(mask);
        for signal in sys::FAULT_SIGNALS {
            let restore = block_timeout().unwrap();
            let mut blocked = timeout_set();
            unsafe { sys::sigaddset(&mut blocked, signal); }
            require_mask(sys::SIG_BLOCK, &blocked);
            assert!(matches!(unsafe { trap_run(1, || ()) }, Err(PalError::InvalidArgument(_))));
            drop(restore);
        }
        assert_eq!(WATCHDOG_EXITS.load(Ordering::SeqCst), 1, "blocked fault rejection must not create senders");
        assert_eq!(unsafe { trap_run(100, || 7) }, Ok(7));
    }
}
