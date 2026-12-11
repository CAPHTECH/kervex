//! Owned child process groups for every PAL `Command` child (`proc_run`,
//! `PalChild`) and Agent backends.
//!
//! Invariant: a child leads its own session and process group, the group is signalled only
//! while the unreaped leader pins its numeric identity, and every reap of the
//! leader is preceded by SIGKILL to the group. Host SIGINT/SIGTERM/SIGHUP kill
//! every live group before the host terminates. No descendant outlives its owner
//! (except one that deliberately leaves the group, e.g. with `setsid`).

use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::thread;

const TERMINATION_SIGNALS: [i32; 3] = [2, 15, 1]; // SIGINT, SIGTERM, SIGHUP
const SIGKILL: i32 = 9;
static REGISTRY: GroupRegistry = GroupRegistry::new();
static OWNER_PID: AtomicI32 = AtomicI32::new(0);
static SIGNAL_HANDLERS: OnceLock<Result<SignalSet, String>> = OnceLock::new();

#[cfg(target_os = "macos")]
type SignalSet = u32;
#[cfg(target_os = "linux")]
type SignalSet = [u64; 16];

// Native libc ABI on macOS arm64 and Linux x86_64, matching the PAL.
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

// SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV, SIGALRM, SIGUSR2.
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
const ECHILD: i32 = 10;
const WNOHANG: i32 = 1;
const WEXITED: i32 = 4;
#[cfg(target_os = "macos")]
const WNOWAIT: i32 = 0x20;
#[cfg(target_os = "linux")]
const WNOWAIT: i32 = 0x0100_0000;

// siginfo_t starts with si_signo on both libc ABIs. The rest is opaque.
// Zero initialization also covers platforms that leave it untouched when
// WNOHANG succeeds with no waitable child.
#[repr(C, align(8))]
struct WaitInfo {
    signo: i32,
    rest: [u8; 124],
}

unsafe extern "C" {
    fn sigaction(signum: i32, act: *const SignalAction, old: *mut SignalAction) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn getpid() -> i32;
    fn waitid(id_type: i32, id: u32, info: *mut WaitInfo, options: i32) -> i32;
    fn sigemptyset(set: *mut SignalSet) -> i32;
    fn sigaddset(set: *mut SignalSet, signal: i32) -> i32;
    fn pthread_sigmask(how: i32, set: *const SignalSet, old: *mut SignalSet) -> i32;
    fn sigprocmask(how: i32, set: *const SignalSet, old: *mut SignalSet) -> i32;
    fn setsid() -> i32;
}

struct GroupRegistry {
    groups: [AtomicI32; 64],
    publishers: AtomicUsize,
    // 0: running; positive: requested; negative: scanning; MIN: scanned.
    termination: AtomicI32,
}

impl GroupRegistry {
    const SCANNED: i32 = i32::MIN;

    const fn new() -> Self {
        Self {
            groups: [const { AtomicI32::new(0) }; 64],
            publishers: AtomicUsize::new(0),
            termination: AtomicI32::new(0),
        }
    }

    fn finish_if_ready(&self, mut signal_group: impl FnMut(i32), reraise: impl FnOnce(i32)) {
        // Read the request BEFORE the count: after the request, no new
        // publisher can pass admission. Scan AFTER observing zero, even
        // when the last publisher hasn't resumed to finish termination.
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
        for group in &self.groups {
            let pgid = group.load(Ordering::SeqCst);
            if pgid > 0 {
                signal_group(pgid);
            }
        }
        self.termination.store(Self::SCANNED, Ordering::SeqCst);
        reraise(signum);
    }

    fn retire(&self, slot: usize, mut yield_to_scanner: impl FnMut()) {
        self.groups[slot].store(0, Ordering::SeqCst);
        // A scanner that could have read the old pgid must finish using
        // it before wait() can release the kernel's pin on that identity.
        // A new scan after retirement cannot read the old entry.
        loop {
            let phase = self.termination.load(Ordering::SeqCst);
            if phase >= 0 || phase == Self::SCANNED {
                break;
            }
            yield_to_scanner();
        }
    }
}

fn kill_group(pgid: i32) {
    unsafe {
        kill(-pgid, SIGKILL);
    }
}

fn reraise_host_signal(signum: i32) {
    unsafe {
        sigaction(signum, &SignalAction::DEFAULT, std::ptr::null_mut());
        kill(getpid(), signum);
    }
}

extern "C" fn terminate_backend_groups(signum: i32) {
    // Raw PAL fork children cannot signal the parent's groups or wait on
    // publishers that only exist in the parent. Check before any registry use.
    if unsafe { getpid() } != OWNER_PID.load(Ordering::SeqCst) {
        reraise_host_signal(signum);
        return;
    }
    if REGISTRY
        .termination
        .compare_exchange(0, signum, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        // Native atomics and async-signal-safe calls only. If a spawn is
        // in flight, its last publisher runs the same final scan instead.
        REGISTRY.finish_if_ready(kill_group, reraise_host_signal);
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
        if unsafe { getpid() } != OWNER_PID.load(Ordering::SeqCst) {
            return Err(io::Error::other("child process group ownership belongs to the parent process"));
        }
        let mut original = SignalAction::DEFAULT.mask;
        unsafe {
            // The last publisher can run the final scan outside the signal
            // handler. Protect that path from PAL nonlocal transfer too.
            let error = pthread_sigmask(SIG_BLOCK, mask, &mut original);
            if error != 0 {
                return Err(io::Error::from_raw_os_error(error));
            }
        }
        // On Darwin, block PAL recovery before acquiring the shared
        // fork/exec lock. Queued callers are not admitted publishers.
        #[cfg(target_os = "macos")]
        let creation = Some(super::lock_process_creation());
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
        // The parent's spawn has completed and its PGID is published (or
        // the reservation cleared). Never hold the lock across re-raise.
        #[cfg(target_os = "macos")]
        drop(self.creation.take());
        if REGISTRY.publishers.fetch_sub(1, Ordering::SeqCst) == 1 {
            REGISTRY.finish_if_ready(kill_group, reraise_host_signal);
        }
        unsafe {
            pthread_sigmask(SIG_SETMASK, &self.original, std::ptr::null_mut());
        }
    }
}

fn install_handlers() -> io::Result<SignalSet> {
    let mut action = SignalAction {
        handler: terminate_backend_groups as *const () as usize,
        ..SignalAction::DEFAULT
    };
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
        // Only where the signal would terminate the host: an inherited
        // SIG_IGN (nohup, a background job) stays, for the host and its children.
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

/// Owns the child's entire process group, even if its leader exits first.
pub(crate) struct ProcessGroup {
    child: Child,
    registry_slot: Option<usize>,
    /// The reaped leader's status: its PID may by then name another process.
    status: Option<ExitStatus>,
}

impl ProcessGroup {
    pub(crate) fn spawn(cmd: &mut Command) -> io::Result<Self> {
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
        // A new session is also a new process group, without a controlling
        // terminal: no descendant can be stopped by the host's terminal
        // (SIGTTIN/SIGTTOU), which would hang a wait for exit. The child
        // starts with an empty signal mask (std keeps the spawning thread's).
        // Exec resets the registry handler; before exec it re-raises under
        // the default disposition here.
        unsafe {
            cmd.pre_exec(|| {
                if setsid() < 0 || sigprocmask(SIG_SETMASK, &SignalAction::DEFAULT.mask, std::ptr::null_mut()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = super::spawn_at_boundary(cmd).inspect_err(|_| {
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

    pub(crate) fn take_pipes(&mut self) -> (Option<ChildStdin>, ChildStdout, ChildStderr) {
        (
            self.child.stdin.take(),
            self.child.stdout.take().expect("piped stdout"),
            self.child.stderr.take().expect("piped stderr"),
        )
    }

    /// Reaps (and kills the group) once the leader has exited; `None` while it runs.
    pub(crate) fn try_finish(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.registry_slot.is_none() {
            return self.reap().map(Some);
        }
        let mut info = WaitInfo {
            signo: 0,
            rest: [0; 124],
        };
        // Child::try_wait would reap here and unpin the registry's pgid.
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
            // ECHILD means the leader was reaped outside this owner (or
            // auto-reaped by a foreign SIGCHLD policy). Do not send another
            // group signal to an identity we can no longer pin.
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

    pub(crate) fn reap(&mut self) -> io::Result<ExitStatus> {
        if let Some(slot) = self.registry_slot.take() {
            // Signal descendants while the leader is still unreaped.
            kill_group(self.child.id() as i32);
            REGISTRY.retire(slot, thread::yield_now);
            self.status = Some(self.child.wait()?);
        }
        // Never wait on the leader's PID again once it is reaped or unpinned.
        self.status.ok_or_else(|| io::Error::from_raw_os_error(ECHILD))
    }

    pub(crate) fn stop(&mut self) {
        if self.registry_slot.is_some() {
            let _ = self.reap();
        }
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use crate::pal::TestCommandExt;
    use super::*;
    use std::env;
    use std::io::{Read, Write};
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::ExitStatusExt;
    use std::sync::atomic::AtomicBool;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn last_publication_precedes_final_scan_even_if_publisher_pauses() {
        let registry = GroupRegistry::new();
        registry.publishers.store(1, Ordering::SeqCst);
        registry.groups[0].store(-1, Ordering::SeqCst);
        registry.groups[1].store(43, Ordering::SeqCst);
        registry.termination.store(15, Ordering::SeqCst);
        registry.finish_if_ready(|_| panic!("early scan"), |_| panic!("early re-raise"));
        registry.groups[0].store(42, Ordering::SeqCst);
        assert_eq!(registry.publishers.fetch_sub(1, Ordering::SeqCst), 1);
        // The handler can now observe zero before the publisher resumes.
        // A snapshot from the prior phase would miss 42.
        let events = std::cell::RefCell::new(Vec::new());
        registry.finish_if_ready(
            |pgid| events.borrow_mut().push(pgid),
            |sig| events.borrow_mut().push(-sig),
        );
        registry.finish_if_ready(|_| panic!("second scan"), |_| panic!("second re-raise"));
        assert_eq!(events.into_inner(), [42, 43, -15]);
    }

    #[test]
    fn retired_group_cannot_be_recycled_while_a_scan_holds_its_identity() {
        let registry = GroupRegistry::new();
        registry.groups[0].store(42, Ordering::SeqCst);
        registry.termination.store(15, Ordering::SeqCst);
        let recycled = AtomicBool::new(false);
        let (loaded, saw_load) = mpsc::channel();
        let (waiting, saw_wait) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        thread::scope(|scope| {
            let (scan_registry, recycled) = (&registry, &recycled);
            scope.spawn(move || {
                scan_registry.finish_if_ready(
                    |pgid| {
                        assert_eq!(pgid, 42);
                        loaded.send(()).unwrap();
                        resume.recv_timeout(TEST_TIMEOUT).unwrap();
                        assert!(
                            !recycled.load(Ordering::SeqCst),
                            "stale signal would hit recycled identity"
                        );
                    },
                    |_| {},
                )
            });
            saw_load.recv_timeout(TEST_TIMEOUT).unwrap();
            let retire_registry = &registry;
            scope.spawn(move || {
                let mut waiting = Some(waiting);
                retire_registry.retire(0, || {
                    if let Some(tx) = waiting.take() {
                        tx.send(true).unwrap();
                    }
                    thread::yield_now();
                });
                // Simulate immediate kernel reuse after wait() reaps us.
                recycled.store(true, Ordering::SeqCst);
                if let Some(tx) = waiting.take() {
                    tx.send(false).unwrap();
                }
            });
            let waited = saw_wait.recv_timeout(TEST_TIMEOUT).unwrap();
            assert_eq!(registry.groups[0].load(Ordering::SeqCst), 0);
            release.send(()).unwrap();
            assert!(waited, "reap must wait for the in-flight signal to finish");
        });
        assert!(recycled.load(Ordering::SeqCst));
    }

    fn wait_for(mut condition: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + TEST_TIMEOUT;
        while !condition() {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        true
    }

    fn wait_for_host(host: &mut Child) -> ExitStatus {
        let mut status = None;
        if !wait_for(|| {
            status = host.try_wait().unwrap();
            status.is_some()
        }) {
            let _ = host.kill();
            let _ = host.wait();
            panic!("host termination watchdog");
        }
        status.unwrap()
    }

    fn spawn_fixture(test: &str, name: &str, value: impl AsRef<std::ffi::OsStr>) -> Child {
        Command::new(env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env(name, value)
            .stdin(Stdio::null())
            .spawn_guarded()
            .unwrap()
    }

    #[test]
    fn signal_abi_fixture() {
        let Ok(mode) = env::var("KERVEX_TEST_SIGNAL_ABI_MODE") else {
            return;
        };
        // Whatever the test environment ignores: handlers install over SIG_DFL only.
        for signum in TERMINATION_SIGNALS {
            assert_eq!(unsafe { sigaction(signum, &SignalAction::DEFAULT, std::ptr::null_mut()) }, 0);
        }
        drop(SpawnSignals::enter().unwrap());
        unsafe extern "C" {
            fn sigismember(mask: *const SignalSet, sig: i32) -> i32;
            fn raise(sig: i32) -> i32;
            fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
            fn _exit(status: i32) -> !;
        }
        if mode == "trap" {
            for signum in TERMINATION_SIGNALS {
                let mut action = SignalAction::DEFAULT;
                assert_eq!(
                    unsafe { sigaction(signum, std::ptr::null(), &mut action) },
                    0
                );
                for masked in TERMINATION_SIGNALS.into_iter().chain(PAL_SIGNALS) {
                    assert_eq!(
                        unsafe { sigismember(&action.mask, masked) },
                        1,
                        "signal {masked} can interrupt termination handler {signum}"
                    );
                }
            }
            // Thread-directed signal guarantees the termination handler
            // runs on the same thread as the armed PAL trap frame.
            // SAFETY: The closure owns no resources, cannot unwind, and only
            // raises SIGTERM; it does not modify signal masks or handlers.
            let _ = unsafe { crate::pal::trap::trap_run(2_000, || raise(15)) };
            panic!("SIGTERM must terminate inside a PAL trap frame");
        }

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "IFS= read -r message; printf '%s' \"$message\""])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut process = ProcessGroup::spawn(&mut cmd).unwrap();
        let (stdin, mut stdout, _) = process.take_pipes();
        for outstanding in [0, 1] {
            // Model the count the PAL child could inherit from a different
            // spawning host thread. The live group itself is real.
            REGISTRY.publishers.store(outstanding, Ordering::SeqCst);
            let pid = unsafe { crate::pal::fork_test_child() };
            if pid == 0 {
                unsafe {
                    raise(15);
                    _exit(90);
                }
            }
            assert!(pid > 0);
            let mut status = 0;
            assert_eq!(unsafe { waitpid(pid, &mut status, 0) }, pid);
            assert_eq!(
                ExitStatus::from_raw(status).signal(),
                Some(15),
                "non-exec child must not defer to a copied publisher"
            );
        }
        REGISTRY.publishers.store(0, Ordering::SeqCst);
        stdin
            .unwrap()
            .write_all(b"still owned\n")
            .expect("fork child must not kill parent's live backend");
        let mut message = String::new();
        stdout.read_to_string(&mut message).unwrap();
        assert_eq!(message, "still owned");
    }

    fn run_sh(script: &str) -> crate::pal::ProcResult {
        crate::pal::proc::proc_run(&crate::pal::ProcSpec::new("/bin/sh").args(["-c", script]).timeout_ms(5_000))
            .unwrap()
    }

    #[test]
    fn termination_signals_the_environment_ignores_stay_ignored() {
        // Sets a process-wide disposition before the first spawn: run alone.
        if !crate::pal::probe_child(
            "pal::process_group::tests::termination_signals_the_environment_ignores_stay_ignored",
            |_| None,
        ) {
            return;
        }
        const SIGHUP: i32 = 1;
        const SIG_IGN: usize = 1;
        let ignore = SignalAction { handler: SIG_IGN, ..SignalAction::DEFAULT };
        assert_eq!(unsafe { sigaction(SIGHUP, &ignore, std::ptr::null_mut()) }, 0); // as nohup does
        let child = run_sh("kill -HUP $$; echo alive");
        assert_eq!(child.stdout, b"alive\n", "children inherit the ignored disposition: {child:?}");
        let mut host = SignalAction::DEFAULT;
        assert_eq!(unsafe { sigaction(SIGHUP, std::ptr::null(), &mut host) }, 0);
        assert_eq!(host.handler, SIG_IGN, "the host keeps it ignored");
    }

    #[test]
    fn children_start_with_an_empty_signal_mask() {
        #[cfg(target_os = "macos")]
        const SIGUSR1: i32 = 30;
        #[cfg(target_os = "linux")]
        const SIGUSR1: i32 = 10;
        let (mut blocked, mut original) = (SignalAction::DEFAULT.mask, SignalAction::DEFAULT.mask);
        unsafe {
            sigemptyset(&mut blocked);
            sigaddset(&mut blocked, SIGUSR1);
            assert_eq!(pthread_sigmask(SIG_BLOCK, &blocked, &mut original), 0);
        }
        let child = run_sh("kill -USR1 $$; echo survived");
        unsafe { pthread_sigmask(SIG_SETMASK, &original, std::ptr::null_mut()) };
        assert_eq!(child.signal, Some(SIGUSR1), "the spawning thread's mask leaked: {child:?}");
    }

    #[test]
    fn children_cannot_be_stopped_by_the_host_terminal() {
        unsafe extern "C" {
            fn setsid() -> i32;
            fn ioctl(fd: i32, request: std::ffi::c_ulong, ...) -> i32;
        }
        #[cfg(target_os = "macos")]
        const TIOCSCTTY: std::ffi::c_ulong = 0x2000_7461;
        #[cfg(target_os = "linux")]
        const TIOCSCTTY: std::ffi::c_ulong = 0x540E;
        // The probe leads a session whose controlling terminal is a pty.
        if !crate::pal::probe_child("pal::process_group::tests::children_cannot_be_stopped_by_the_host_terminal", |command| {
            let (master, slave) = crate::pal::open_test_pty().unwrap();
            command.stdin(slave);
            unsafe {
                command.pre_exec(|| {
                    if setsid() < 0 || ioctl(0, TIOCSCTTY, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            Some(master)
        }) {
            return;
        }
        let (done, result) = mpsc::channel();
        thread::spawn(move || done.send(run_sh("read line < /dev/tty")));
        let child = result.recv_timeout(TEST_TIMEOUT).expect("a child reading the terminal stopped");
        // Not stopped (and on Darwin, whose waitid reports the stop, not killed).
        assert!(child.exit_code.is_some_and(|code| code != 0), "children have no controlling terminal: {child:?}");
    }

    #[test]
    fn termination_mask_protects_an_active_pal_trap_frame() {
        let mut host = spawn_fixture(
            "pal::process_group::tests::signal_abi_fixture",
            "KERVEX_TEST_SIGNAL_ABI_MODE",
            "trap",
        );
        assert_eq!(wait_for_host(&mut host).signal(), Some(15));
    }

    #[test]
    fn forked_non_owner_terminates_without_signalling_parent_backend() {
        let mut host = spawn_fixture(
            "pal::process_group::tests::signal_abi_fixture",
            "KERVEX_TEST_SIGNAL_ABI_MODE",
            "fork",
        );
        assert!(wait_for_host(&mut host).success());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_backend_spawn_excludes_other_process_creation_until_exec() {
        const FIXTURE: &str = "KERVEX_TEST_PROCESS_CREATION";
        if env::var_os(FIXTURE).is_none() {
            let mut host = spawn_fixture(
                "pal::process_group::tests::darwin_backend_spawn_excludes_other_process_creation_until_exec",
                FIXTURE,
                "1",
            );
            assert!(wait_for_host(&mut host).success());
            return;
        }

        let (mut parent, mut child) = UnixStream::pair().unwrap();
        parent.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let publisher = thread::spawn(move || {
            let mut cmd = Command::new("/usr/bin/true");
            // A real child stalls before exec, while the parent's spawn
            // status pipe must still be private to this launch.
            unsafe {
                cmd.pre_exec(move || {
                    child.write_all(&[1])?;
                    child.read_exact(&mut [0])?;
                    Ok(())
                });
            }
            ProcessGroup::spawn(&mut cmd)
        });
        let ready = parent.read_exact(&mut [0]);
        let excluded = crate::pal::process_creation_is_locked();
        let release = parent.write_all(&[1]);
        drop(parent);
        drop(publisher.join().unwrap().unwrap());
        ready.unwrap();
        release.unwrap();
        assert!(excluded, "another launch could inherit the in-flight spawn's status pipe");
    }

    #[test]
    fn spawn_signal_fixture() {
        let Some(root) = env::var_os("KERVEX_TEST_SPAWN_SIGNAL_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        let listener = UnixListener::bind(root.join("socket")).unwrap();
        // The filesystem socket can appear during bind, before listen completes.
        std::fs::File::create(root.join("listening")).unwrap();
        let (mut release, _) = listener.accept().unwrap();
        let mut ready = std::fs::File::create(root.join("child-pid")).unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 0.2; printf mutation > sentinel"])
            .current_dir(&root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(move || {
                ready.write_all(&getpid().to_ne_bytes())?;
                let mut byte = [0];
                // EOF also releases the child, so killing the host before
                // publication cannot falsely pass by cancelling this read.
                let _ = release.read(&mut byte)?;
                Ok(())
            });
        }
        let _process = ProcessGroup::spawn(&mut cmd).unwrap();
        panic!("host must terminate after publishing the in-flight group");
    }

    #[test]
    fn termination_during_spawn_waits_for_published_group_cleanup() {
        struct Fixture {
            host: Child,
            root: PathBuf,
        }
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = self.host.kill();
                let _ = self.host.wait();
                if std::thread::panicking() {
                    if let Ok(bytes) = std::fs::read(self.root.join("child-pid")) {
                        if let Ok(bytes) = <[u8; 4]>::try_from(bytes.as_slice()) {
                            let pid = i32::from_ne_bytes(bytes);
                            if pid > 0 {
                                unsafe {
                                    kill(-pid, SIGKILL);
                                }
                            }
                        }
                    }
                }
                let _ = std::fs::remove_dir_all(&self.root);
            }
        }
        let root = env::temp_dir().join(format!("kervex-spawn-signal-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let host = spawn_fixture(
            "pal::process_group::tests::spawn_signal_fixture",
            "KERVEX_TEST_SPAWN_SIGNAL_ROOT",
            &root,
        );
        let mut fixture = Fixture { host, root };
        assert!(wait_for(|| fixture.root.join("listening").exists()));
        let mut release = {
            #[cfg(target_os = "macos")]
            let _creation = crate::pal::lock_process_creation();
            UnixStream::connect(fixture.root.join("socket")).unwrap()
        };
        assert!(wait_for(|| std::fs::metadata(
            fixture.root.join("child-pid")
        )
        .is_ok_and(|meta| meta.len() == 4)));
        unsafe {
            kill(fixture.host.id() as i32, 15);
        }
        thread::sleep(Duration::from_millis(100));
        assert!(
            fixture.host.try_wait().unwrap().is_none(),
            "must not die before in-flight group publication"
        );
        release.write_all(&[1]).unwrap();
        assert_eq!(wait_for_host(&mut fixture.host).signal(), Some(15));
        thread::sleep(Duration::from_millis(500));
        assert!(
            !fixture.root.join("sentinel").exists(),
            "in-flight backend escaped termination cleanup"
        );
    }
}
