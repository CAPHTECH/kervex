//! Isolated POSIX libc FFI helpers for `kervex-core`.
//!
//! All `unsafe` code in `kervex-core` is strictly confined to this module.
//! Supports `linux` (x86_64/aarch64 glibc ABI) and `macos` (aarch64/x86_64 Darwin ABI).

#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::{c_char, c_void, CString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use kervex_core_spec::{CoreOsError, OsErrorKind, SignalKind};

// ---------------------------------------------------------------------------
// Platform constants
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
pub(crate) const NOFOLLOW: i32 = 0x100;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(crate) const NOFOLLOW: i32 = 0x8000;
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
pub(crate) const NOFOLLOW: i32 = 0x20000;

#[cfg(target_os = "macos")]
pub(crate) const NONBLOCK: i32 = 0x4;
#[cfg(target_os = "linux")]
pub(crate) const NONBLOCK: i32 = 0x800;

#[cfg(target_os = "macos")]
pub(crate) const EINTR: i32 = 4;
#[cfg(target_os = "linux")]
pub(crate) const EINTR: i32 = 4;

#[cfg(target_os = "macos")]
pub(crate) const EAGAIN: i32 = 35;
#[cfg(target_os = "linux")]
pub(crate) const EAGAIN: i32 = 11;

pub(crate) const F_GETFL: i32 = 3;
pub(crate) const F_SETFL: i32 = 4;

#[cfg(target_os = "macos")]
const F_FULLFSYNC: i32 = 51;
const O_RDONLY: i32 = 0;
#[cfg(target_os = "macos")]
const O_DIRECTORY: i32 = 0x10_0000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_DIRECTORY: i32 = 0x4000;
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
const O_DIRECTORY: i32 = 0x1_0000;
#[cfg(target_os = "macos")]
const O_CLOEXEC: i32 = 0x100_0000;
#[cfg(target_os = "linux")]
const O_CLOEXEC: i32 = 0x8_0000;

#[cfg(target_os = "macos")]
pub(crate) type NfdsT = u32;
#[cfg(target_os = "linux")]
pub(crate) type NfdsT = u64;

#[cfg(target_os = "macos")]
pub(crate) const SIGBUS_NUM: i32 = 10;
#[cfg(target_os = "linux")]
pub(crate) const SIGBUS_NUM: i32 = 7;

#[cfg(target_os = "macos")]
const EBADARCH: i32 = 86;
#[cfg(target_os = "macos")]
const EBADMACHO: i32 = 88;
const ENOEXEC: i32 = 8;
const ECHILD: i32 = 10;

pub(crate) const POLLIN: i16 = 0x0001;
pub(crate) const POLLOUT: i16 = 0x0004;
pub(crate) const POLLERR: i16 = 0x0008;
pub(crate) const POLLHUP: i16 = 0x0010;
pub(crate) const POLLNVAL: i16 = 0x0020;

const X_OK: i32 = 1;

const TERMINATION_SIGNALS: [i32; 3] = [2, 15, 1]; // SIGINT, SIGTERM, SIGHUP
const SIGINT: i32 = 2;
const SIGKILL: i32 = 9;
const SIGTERM: i32 = 15;
const TERM_GRACE_MS: u64 = 3_000;
const TERM_POLL_MS: u64 = 10;

#[cfg(target_os = "macos")]
const SA_SIGINFO: i32 = 0x0040;
#[cfg(target_os = "linux")]
const SA_SIGINFO: i32 = 0x0000_0004;
#[cfg(target_os = "linux")]
const SI_KERNEL: i32 = 0x80;

#[repr(C)]
struct SigInfoHeader {
    si_signo: i32,
    si_errno: i32,
    si_code: i32,
    #[cfg(target_os = "macos")]
    si_pid: i32,
}

#[cfg(target_os = "macos")]
const PAL_SIGNALS: [i32; 7] = [4, 5, 10, 8, 11, 14, 31];
#[cfg(target_os = "linux")]
const PAL_SIGNALS: [i32; 7] = [4, 5, 7, 8, 11, 14, 12];

#[cfg(target_os = "macos")]
const SIG_BLOCK: i32 = 1;
#[cfg(target_os = "linux")]
const SIG_BLOCK: i32 = 0;
#[cfg(target_os = "macos")]
const SIG_SETMASK: i32 = 3;
#[cfg(target_os = "linux")]
const SIG_SETMASK: i32 = 2;

const P_PID: i32 = 1;
const WNOHANG: i32 = 1;
const WEXITED: i32 = 4;
#[cfg(target_os = "macos")]
const WNOWAIT: i32 = 0x20;
#[cfg(target_os = "linux")]
const WNOWAIT: i32 = 0x0100_0000;

#[cfg(target_os = "macos")]
type SignalSet = u32;
#[cfg(target_os = "linux")]
type SignalSet = [u64; 16];

#[derive(Clone, Copy)]
#[repr(C)]
struct SignalAction {
    handler: usize,
    mask: SignalSet,
    flags: i32,
    #[cfg(target_os = "linux")]
    _pad: i32,
    #[cfg(target_os = "linux")]
    restorer: usize,
}

impl SignalAction {
    const DEFAULT: Self = Self {
        handler: 0,
        #[cfg(target_os = "macos")]
        mask: 0,
        #[cfg(target_os = "linux")]
        mask: [0; 16],
        flags: 0,
        #[cfg(target_os = "linux")]
        _pad: 0,
        #[cfg(target_os = "linux")]
        restorer: 0,
    };
}

#[repr(C, align(8))]
struct WaitInfo {
    signo: i32,
    _rest: [u8; 124],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct PollFd {
    pub(crate) fd: i32,
    pub(crate) events: i16,
    pub(crate) revents: i16,
}

unsafe extern "C" {
    #[cfg(target_os = "linux")]
    fn __errno_location() -> *mut i32;
    #[cfg(target_os = "macos")]
    fn __error() -> *mut i32;

    fn access(path: *const c_char, mode: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn fsync(fd: i32) -> i32;
    fn getpid() -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn open(path: *const c_char, oflag: i32, ...) -> i32;
    fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: i32) -> i32;
    fn pthread_sigmask(how: i32, set: *const SignalSet, old: *mut SignalSet) -> i32;
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn setsid() -> i32;
    fn sigaction(signum: i32, act: *const SignalAction, old: *mut SignalAction) -> i32;
    fn sigaddset(set: *mut SignalSet, signal: i32) -> i32;
    fn sigemptyset(set: *mut SignalSet) -> i32;
    fn sigprocmask(how: i32, set: *const SignalSet, old: *mut SignalSet) -> i32;
    fn waitid(id_type: i32, id: u32, info: *mut WaitInfo, options: i32) -> i32;
    fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
}

// ---------------------------------------------------------------------------
// Error & Signal normalization
// ---------------------------------------------------------------------------

pub(crate) fn last_errno() -> i32 {
    // SAFETY: libc returns a valid thread-local errno pointer.
    unsafe {
        #[cfg(target_os = "linux")]
        {
            *__errno_location()
        }
        #[cfg(target_os = "macos")]
        {
            *__error()
        }
    }
}

pub(crate) fn signal_from_raw(sig: i32) -> SignalKind {
    match sig {
        1 => SignalKind::SigHup,
        2 => SignalKind::SigInt,
        4 => SignalKind::SigIll,
        5 => SignalKind::SigTrap,
        6 => SignalKind::SigAbrt,
        8 => SignalKind::SigFpe,
        9 => SignalKind::SigKill,
        11 => SignalKind::SigSegv,
        15 => SignalKind::SigTerm,
        n if n == SIGBUS_NUM => SignalKind::SigBus,
        other => SignalKind::Other(other),
    }
}

pub(crate) fn os_err_kind_from_io(err: &io::Error) -> OsErrorKind {
    if let Some(code) = err.raw_os_error() {
        if code == ENOEXEC {
            return OsErrorKind::NotExecutableFormat;
        }
        #[cfg(target_os = "macos")]
        if code == EBADARCH || code == EBADMACHO {
            return OsErrorKind::BadArchitecture;
        }
    }
    match err.kind() {
        io::ErrorKind::NotFound => OsErrorKind::NotFound,
        io::ErrorKind::AlreadyExists => OsErrorKind::AlreadyExists,
        io::ErrorKind::PermissionDenied => OsErrorKind::PermissionDenied,
        io::ErrorKind::WouldBlock => OsErrorKind::WouldBlock,
        io::ErrorKind::InvalidData => OsErrorKind::InvalidData,
        io::ErrorKind::InvalidInput => OsErrorKind::InvalidInput,
        io::ErrorKind::TimedOut => OsErrorKind::TimedOut,
        io::ErrorKind::Interrupted => OsErrorKind::Interrupted,
        _ => OsErrorKind::Other,
    }
}

pub(crate) fn io_error_to_core_os(op: &str, err: io::Error) -> CoreOsError {
    let kind = os_err_kind_from_io(&err);
    let errno = err.raw_os_error();
    let out = CoreOsError::new(op, kind, err.to_string());
    match errno {
        Some(code) => out.with_errno(code),
        None => out,
    }
}

pub(crate) fn errno_to_core_os(op: &str, errno: i32) -> CoreOsError {
    io_error_to_core_os(op, io::Error::from_raw_os_error(errno))
}

// ---------------------------------------------------------------------------
// File / Descriptor helpers
// ---------------------------------------------------------------------------

pub(crate) fn access_x_ok(path: &Path) -> bool {
    let Ok(name) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `name` is a valid NUL-terminated C string.
    unsafe { access(name.as_ptr(), X_OK) == 0 }
}

pub(crate) fn set_nonblocking(fd: i32) -> Result<(), CoreOsError> {
    // SAFETY: caller passes an open fd owned by caller.
    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags < 0 {
        return Err(errno_to_core_os("fcntl(F_GETFL)", last_errno()));
    }
    // SAFETY: setting O_NONBLOCK on the same valid open fd.
    let rc = unsafe { fcntl(fd, F_SETFL, flags | NONBLOCK) };
    if rc < 0 {
        return Err(errno_to_core_os("fcntl(F_SETFL, O_NONBLOCK)", last_errno()));
    }
    Ok(())
}

pub(crate) fn sync_fd(fd: i32) -> Result<(), CoreOsError> {
    #[cfg(target_os = "macos")]
    {
        // Prefer F_FULLFSYNC on macOS; fall back to fsync on filesystems that reject it.
        // SAFETY: caller passes a valid open fd.
        if unsafe { fcntl(fd, F_FULLFSYNC) } == 0 {
            return Ok(());
        }
    }
    // SAFETY: caller passes a valid open fd.
    if unsafe { fsync(fd) } == 0 {
        Ok(())
    } else {
        Err(errno_to_core_os("fsync", last_errno()))
    }
}

pub(crate) fn sync_dir(dir: &Path) -> Result<(), CoreOsError> {
    let target = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let cpath = CString::new(target.as_os_str().as_bytes()).map_err(|_| {
        CoreOsError::new(
            "open(dir)",
            OsErrorKind::InvalidInput,
            "directory path contains NUL byte",
        )
    })?;
    // SAFETY: `cpath` is a valid NUL-terminated C string.
    let fd = unsafe { open(cpath.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if fd < 0 {
        return Err(errno_to_core_os("open(dir)", last_errno()));
    }
    let res = sync_fd(fd);
    // SAFETY: `fd` is uniquely owned here and closed exactly once.
    unsafe {
        let _ = close(fd);
    }
    res
}

pub(crate) fn poll_fds(fds: &mut [PollFd], timeout_ms: i32) -> Result<i32, i32> {
    // SAFETY: `fds` points to a valid mutable slice of `fds.len()` PollFd entries.
    let rc = unsafe { poll(fds.as_mut_ptr(), fds.len() as NfdsT, timeout_ms) };
    if rc < 0 {
        Err(last_errno())
    } else {
        Ok(rc)
    }
}

pub(crate) fn read_fd(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    // SAFETY: `buf` is a valid writable buffer of `buf.len()` bytes.
    let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
    if n < 0 {
        Err(last_errno())
    } else {
        Ok(n as usize)
    }
}

pub(crate) fn write_fd(fd: i32, buf: &[u8]) -> Result<usize, i32> {
    // SAFETY: `buf` is a valid readable buffer of `buf.len()` bytes.
    let n = unsafe { write(fd, buf.as_ptr() as *const c_void, buf.len()) };
    if n < 0 {
        Err(last_errno())
    } else {
        Ok(n as usize)
    }
}

// ---------------------------------------------------------------------------
// Owned Child Process Group Registry (ported from src/pal/process_group.rs)
// ---------------------------------------------------------------------------

static REGISTRY: GroupRegistry = GroupRegistry::new();
static OWNER_PID: AtomicI32 = AtomicI32::new(0);
static TERMINATION_SIGNUM: AtomicI32 = AtomicI32::new(0);
static TERMINATION_FROM_TTY: AtomicBool = AtomicBool::new(false);
static ACTIVE_WAITERS: AtomicUsize = AtomicUsize::new(0);
static SIGNAL_HANDLERS: OnceLock<Result<SignalSet, String>> = OnceLock::new();

#[cfg(target_os = "macos")]
static PROCESS_CREATION: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) struct TerminationWaitGuard;

impl Drop for TerminationWaitGuard {
    fn drop(&mut self) {
        ACTIVE_WAITERS.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) fn enter_termination_wait() -> TerminationWaitGuard {
    ACTIVE_WAITERS.fetch_add(1, Ordering::SeqCst);
    TerminationWaitGuard
}

pub(crate) fn pending_termination_signal() -> i32 {
    TERMINATION_SIGNUM.load(Ordering::SeqCst)
}

pub(crate) fn reraise_if_terminating() {
    let signum = TERMINATION_SIGNUM.load(Ordering::SeqCst);
    if signum > 0 {
        reraise_host_signal(signum);
    }
}

struct GroupRegistry {
    groups: [AtomicI32; 64],
    detached: [AtomicBool; 64],
    publishers: AtomicUsize,
    termination: AtomicI32,
}

impl GroupRegistry {
    const SCANNED: i32 = i32::MIN;

    const fn new() -> Self {
        Self {
            groups: [const { AtomicI32::new(0) }; 64],
            detached: [const { AtomicBool::new(false) }; 64],
            publishers: AtomicUsize::new(0),
            termination: AtomicI32::new(0),
        }
    }

    fn finish_if_ready(&self, mut signal_entry: impl FnMut(i32, bool), reraise: impl FnOnce(i32)) {
        let signum = self.termination.load(Ordering::SeqCst);
        if signum <= 0
            || self.publishers.load(Ordering::SeqCst) != 0
            || self
                .termination
                .compare_exchange(signum, -signum, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
        {
            return;
        }
        for (slot, group) in self.groups.iter().enumerate() {
            let pgid = group.load(Ordering::SeqCst);
            if pgid > 0 {
                let detached = self.detached[slot].load(Ordering::SeqCst);
                signal_entry(pgid, detached);
            }
        }
        self.termination.store(Self::SCANNED, Ordering::SeqCst);
        reraise(signum);
    }

    fn retire(&self, slot: usize, mut yield_to_scanner: impl FnMut()) {
        self.groups[slot].store(0, Ordering::SeqCst);
        loop {
            let phase = self.termination.load(Ordering::SeqCst);
            if phase >= 0 || phase == Self::SCANNED {
                break;
            }
            yield_to_scanner();
        }
    }
}

fn signal_entry(pid: i32, detached: bool, signum: i32) {
    if pid <= 0 {
        return;
    }
    // SAFETY: signals process group `-pid` (when detached leader) or `pid`
    // only while the leader is unreaped and pinned by the registry.
    unsafe {
        if detached {
            kill(-pid, signum);
        } else {
            kill(pid, signum);
        }
    }
}

#[cfg(test)]
pub(crate) fn signal_pid(pid: i32, signum: i32) {
    signal_entry(pid, false, signum);
}

fn reraise_host_signal(signum: i32) {
    // SAFETY: resets signal handler to default and re-raises on current process.
    unsafe {
        sigaction(signum, &SignalAction::DEFAULT, std::ptr::null_mut());
        kill(getpid(), signum);
    }
}

fn is_kernel_tty_sigint(signum: i32, info: *const SigInfoHeader) -> bool {
    if signum != SIGINT || info.is_null() {
        return false;
    }
    // SAFETY: kernel supplies a valid `siginfo_t` pointer when `SA_SIGINFO` is set.
    let hdr = unsafe { &*info };
    #[cfg(target_os = "linux")]
    {
        hdr.si_code == SI_KERNEL
    }
    #[cfg(target_os = "macos")]
    {
        hdr.si_code == 0 && hdr.si_pid == 0
    }
}

fn forward_termination_signal(pgid: i32, detached: bool, signum: i32) {
    // Terminal Ctrl-C already delivers SIGINT to non-detached foreground children;
    // only skip forwarding when SIGINT came from the kernel TTY driver (not kill -INT).
    if !detached && signum == SIGINT && TERMINATION_FROM_TTY.load(Ordering::SeqCst) {
        return;
    }
    signal_entry(pgid, detached, signum);
}

extern "C" fn terminate_backend_groups(
    signum: i32,
    info: *const SigInfoHeader,
    _ucontext: *mut c_void,
) {
    // SAFETY: async-signal-safe calls only (getpid, atomics, kill, sigaction).
    if unsafe { getpid() } != OWNER_PID.load(Ordering::SeqCst) {
        reraise_host_signal(signum);
        return;
    }
    match REGISTRY
        .termination
        .compare_exchange(0, signum, Ordering::SeqCst, Ordering::SeqCst)
    {
        Ok(_) => {
            let from_tty = is_kernel_tty_sigint(signum, info);
            TERMINATION_FROM_TTY.store(from_tty, Ordering::SeqCst);
            TERMINATION_SIGNUM.store(signum, Ordering::SeqCst);
            REGISTRY.finish_if_ready(
                |pgid, detached| forward_termination_signal(pgid, detached, signum),
                |sig| {
                    if ACTIVE_WAITERS.load(Ordering::SeqCst) == 0 {
                        reraise_host_signal(sig);
                    }
                },
            );
        }
        Err(GroupRegistry::SCANNED) => {
            // Second termination signal: escalate immediately to SIGKILL and exit.
            if REGISTRY
                .termination
                .compare_exchange(
                    GroupRegistry::SCANNED,
                    -signum,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
            {
                for (slot, group) in REGISTRY.groups.iter().enumerate() {
                    let pgid = group.load(Ordering::SeqCst);
                    if pgid > 0 {
                        let detached = REGISTRY.detached[slot].load(Ordering::SeqCst);
                        signal_entry(pgid, detached, SIGKILL);
                    }
                }
                REGISTRY
                    .termination
                    .store(GroupRegistry::SCANNED, Ordering::SeqCst);
                reraise_host_signal(signum);
            }
        }
        Err(_) => {}
    }
}

struct SpawnSignals {
    original: SignalSet,
    #[cfg(target_os = "macos")]
    creation: Option<std::sync::MutexGuard<'static, ()>>,
}

impl SpawnSignals {
    fn enter() -> io::Result<Self> {
        let mask = SIGNAL_HANDLERS
            .get_or_init(|| install_handlers().map_err(|err| err.to_string()))
            .as_ref()
            .map_err(|err| io::Error::other(err.clone()))?;
        // SAFETY: async-signal-safe syscall.
        if unsafe { getpid() } != OWNER_PID.load(Ordering::SeqCst) {
            return Err(io::Error::other(
                "child process group ownership belongs to the parent process",
            ));
        }
        let mut original = SignalAction::DEFAULT.mask;
        // SAFETY: `mask` and `original` are valid SignalSet pointers.
        let error = unsafe { pthread_sigmask(SIG_BLOCK, mask, &mut original) };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error));
        }
        #[cfg(target_os = "macos")]
        let creation = Some(
            PROCESS_CREATION
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        REGISTRY.publishers.fetch_add(1, Ordering::SeqCst);
        let guard = Self {
            original,
            #[cfg(target_os = "macos")]
            creation,
        };
        if REGISTRY.termination.load(Ordering::SeqCst) != 0 {
            return Err(io::Error::other("host is terminating"));
        }
        Ok(guard)
    }
}

impl Drop for SpawnSignals {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        drop(self.creation.take());
        if REGISTRY.publishers.fetch_sub(1, Ordering::SeqCst) == 1 {
            let signum = TERMINATION_SIGNUM.load(Ordering::SeqCst);
            if signum > 0 {
                REGISTRY.finish_if_ready(
                    |pgid, detached| forward_termination_signal(pgid, detached, signum),
                    |sig| {
                        if ACTIVE_WAITERS.load(Ordering::SeqCst) == 0 {
                            reraise_host_signal(sig);
                        }
                    },
                );
            }
        }
        // SAFETY: restores the original thread signal mask saved in `enter`.
        unsafe {
            pthread_sigmask(SIG_SETMASK, &self.original, std::ptr::null_mut());
        }
    }
}

fn install_handlers() -> io::Result<SignalSet> {
    let mut action = SignalAction {
        handler: terminate_backend_groups as *const () as usize,
        flags: SA_SIGINFO,
        ..SignalAction::DEFAULT
    };
    // SAFETY: `action.mask` is initialized by `sigemptyset` and populated with valid signals.
    unsafe {
        if sigemptyset(&mut action.mask) != 0 {
            return Err(io::Error::last_os_error());
        }
        for signum in TERMINATION_SIGNALS.into_iter().chain(PAL_SIGNALS) {
            if sigaddset(&mut action.mask, signum) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        OWNER_PID.store(getpid(), Ordering::SeqCst);
        for signum in TERMINATION_SIGNALS {
            let mut current = SignalAction::DEFAULT;
            if sigaction(signum, std::ptr::null(), &mut current) != 0
                || (current.handler == SignalAction::DEFAULT.handler
                    && sigaction(signum, &action, std::ptr::null_mut()) != 0)
            {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(action.mask)
}

pub(crate) struct ProcessGroup {
    child: Child,
    registry_slot: Option<usize>,
    status: Option<ExitStatus>,
}

impl ProcessGroup {
    pub(crate) fn spawn(cmd: &mut Command) -> io::Result<Self> {
        Self::spawn_with_mode(cmd, true)
    }

    pub(crate) fn spawn_with_mode(cmd: &mut Command, detached: bool) -> io::Result<Self> {
        let signals = SpawnSignals::enter()?;
        let slot = REGISTRY
            .groups
            .iter()
            .position(|entry| {
                entry
                    .compare_exchange(0, -1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            })
            .ok_or_else(|| io::Error::other("live child process group registry is full"))?;
        REGISTRY.detached[slot].store(detached, Ordering::SeqCst);
        // SAFETY: pre_exec closure invokes only async-signal-safe `setsid` (for
        // non-interactive detached groups) and `sigprocmask`.
        unsafe {
            cmd.pre_exec(move || {
                if detached && setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                if sigprocmask(
                    SIG_SETMASK,
                    &SignalAction::DEFAULT.mask,
                    std::ptr::null_mut(),
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().inspect_err(|_| {
            REGISTRY.groups[slot].store(0, Ordering::SeqCst);
        })?;
        REGISTRY.groups[slot].store(child.id() as i32, Ordering::SeqCst);
        drop(signals);
        Ok(Self {
            child,
            registry_slot: Some(slot),
            status: None,
        })
    }

    pub(crate) fn id(&self) -> u32 {
        self.child.id()
    }

    pub(crate) fn take_pipes(
        &mut self,
    ) -> (Option<ChildStdin>, Option<ChildStdout>, Option<ChildStderr>) {
        (
            self.child.stdin.take(),
            self.child.stdout.take(),
            self.child.stderr.take(),
        )
    }

    pub(crate) fn try_finish(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.registry_slot.is_none() {
            return self.reap().map(Some);
        }
        let mut info = WaitInfo {
            signo: 0,
            _rest: [0; 124],
        };
        // SAFETY: waitid writes into the properly aligned `WaitInfo` struct without reaping.
        let rc = unsafe {
            waitid(
                P_PID,
                self.child.id(),
                &mut info,
                WEXITED | WNOHANG | WNOWAIT,
            )
        };
        if rc != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ECHILD) {
                if let Some(slot) = self.registry_slot.take() {
                    REGISTRY.retire(slot, thread::yield_now);
                }
            }
            return Err(error);
        }
        if info.signo == 0 {
            return Ok(None);
        }
        self.reap().map(Some)
    }

    pub(crate) fn wait_and_reap(&mut self) -> io::Result<ExitStatus> {
        if self.registry_slot.is_none() {
            return self.reap();
        }
        loop {
            if pending_termination_signal() != 0 {
                self.stop();
                return Err(io::Error::from_raw_os_error(EINTR));
            }
            let mut info = WaitInfo {
                signo: 0,
                _rest: [0; 124],
            };
            // Block until the leader exits without reaping, keeping its PGID pinned.
            // SAFETY: waitid writes into the properly aligned `WaitInfo` struct.
            let rc = unsafe { waitid(P_PID, self.child.id(), &mut info, WEXITED | WNOWAIT) };
            if rc != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(EINTR) {
                    if pending_termination_signal() != 0 {
                        self.stop();
                        return Err(error);
                    }
                    continue;
                }
                if error.raw_os_error() == Some(ECHILD) {
                    if let Some(slot) = self.registry_slot.take() {
                        REGISTRY.retire(slot, thread::yield_now);
                    }
                }
                return Err(error);
            }
            return self.reap();
        }
    }

    fn poll_exited_no_reap(&self) -> Result<bool, i32> {
        let mut info = WaitInfo {
            signo: 0,
            _rest: [0; 124],
        };
        // SAFETY: waitid writes into the properly aligned `WaitInfo` struct without reaping.
        let rc = unsafe {
            waitid(
                P_PID,
                self.child.id(),
                &mut info,
                WEXITED | WNOHANG | WNOWAIT,
            )
        };
        if rc != 0 {
            Err(last_errno())
        } else {
            Ok(info.signo != 0)
        }
    }

    pub(crate) fn reap(&mut self) -> io::Result<ExitStatus> {
        if let Some(slot) = self.registry_slot.take() {
            let detached = REGISTRY.detached[slot].load(Ordering::SeqCst);
            if detached {
                signal_entry(self.child.id() as i32, true, SIGKILL);
            }
            REGISTRY.retire(slot, thread::yield_now);
            self.status = Some(self.child.wait()?);
        }
        self.status
            .ok_or_else(|| io::Error::from_raw_os_error(ECHILD))
    }

    pub(crate) fn terminate_and_reap(&mut self) -> io::Result<ExitStatus> {
        if let Some(slot) = self.registry_slot.take() {
            let pid = self.child.id() as i32;
            let detached = REGISTRY.detached[slot].load(Ordering::SeqCst);
            let mut exited = false;
            let mut unpinned = false;
            match self.poll_exited_no_reap() {
                Ok(true) => exited = true,
                Err(ECHILD) => unpinned = true,
                _ => {}
            }
            if !exited && !unpinned {
                // Only send SIGTERM if the signal handler hasn't already forwarded one.
                if REGISTRY.termination.load(Ordering::SeqCst) == 0 {
                    signal_entry(pid, detached, SIGTERM);
                }
                let deadline = Instant::now() + Duration::from_millis(TERM_GRACE_MS);
                while Instant::now() < deadline {
                    match self.poll_exited_no_reap() {
                        Ok(true) => {
                            exited = true;
                            break;
                        }
                        Err(ECHILD) => {
                            unpinned = true;
                            break;
                        }
                        _ => thread::sleep(Duration::from_millis(TERM_POLL_MS)),
                    }
                }
            }
            if !unpinned {
                if detached {
                    signal_entry(pid, true, SIGKILL);
                } else if !exited {
                    signal_entry(pid, false, SIGKILL);
                }
            }
            REGISTRY.retire(slot, thread::yield_now);
            if !unpinned {
                self.status = Some(self.child.wait()?);
            }
        }
        self.status
            .ok_or_else(|| io::Error::from_raw_os_error(ECHILD))
    }

    pub(crate) fn stop(&mut self) {
        if self.registry_slot.is_some() {
            let _ = self.terminate_and_reap();
        }
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        self.stop();
    }
}
