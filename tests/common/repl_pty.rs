//! Drive the actual CLI through a controlling terminal, not a reader double or
//! a directly delivered SIGINT. `stty` provides a portable termios snapshot.

use kervex::pal::TestCommandExt;
use super::TempDirGuard;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
const TIOCSCTTY: std::ffi::c_ulong = 0x20007461;
#[cfg(target_os = "linux")]
const TIOCSCTTY: std::ffi::c_ulong = 0x540e;

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[cfg(target_os = "macos")]
type PollCount = std::ffi::c_uint;
#[cfg(target_os = "linux")]
type PollCount = std::ffi::c_ulong;

unsafe extern "C" {
    fn ioctl(fd: i32, request: std::ffi::c_ulong, ...) -> i32;
    fn setsid() -> i32;
    fn poll(fds: *mut PollFd, count: PollCount, timeout: i32) -> i32;
    fn getpgid(pid: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

fn stty(slave: &File, args: &[&str]) -> String {
    let out = Command::new("stty")
        .args(args)
        .env("LC_ALL", "C")
        .stdin(slave.try_clone().unwrap())
        .output_guarded_with_stdin()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    String::from_utf8(out.stdout).unwrap()
}

fn wait_for<T>(mut ready: impl FnMut() -> Option<T>, description: &str) -> T {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(value) = ready() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {description}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn fixture_pids(path: &Path) -> Option<(i32, i32)> {
    let text = std::fs::read_to_string(path).ok()?;
    let (group, worker) = text.strip_suffix('\n')?.split_once(' ')?;
    let (group, worker) = (group.parse::<i32>().ok()?, worker.parse::<i32>().ok()?);
    (group > 1 && worker > 1).then_some((group, worker))
}

fn tty_settings(master: &File) -> String {
    let mut snapshot = stty(master, &["-g"]);
    if cfg!(target_os = "macos") {
        // The kernel may set PENDIN when returning from noncanonical to
        // canonical input. It describes retyping pending input, not a mode
        // selected by the host. Compare all remaining settings verbatim.
        let start = snapshot.find(":lflag=").unwrap() + ":lflag=".len();
        let end = start + snapshot[start..].find(':').unwrap();
        let flags = u64::from_str_radix(&snapshot[start..end], 16).unwrap();
        snapshot.replace_range(start..end, &format!("{:x}", flags & !0x2000_0000));
    }
    snapshot
}

struct Repl {
    owner: Child,
    pids: PathBuf,
    master: Option<File>,
    original: String,
    output: String,
}

impl Repl {
    fn start(dir: &Path) -> Self {
        let backend = dir.join("fake-claude");
        std::fs::write(&backend, concat!(
            "#!/bin/sh\n",
            "/bin/sleep 60 &\n",
            "printf '%s %s\\n' \"$$\" \"$!\" > \"$PTY_BACKEND_PIDS\"\n",
            "wait\n",
        )).unwrap();
        std::fs::set_permissions(&backend, std::fs::Permissions::from_mode(0o700)).unwrap();
        let pids = dir.join("pids");
        let slots = dir.join("empty-slots");
        std::fs::create_dir(&slots).unwrap();
        let (master, slave) = kervex::pal::open_test_pty().unwrap();
        stty(&slave, &["sane", "isig", "intr", "^C"]);
        let original = tty_settings(&master);
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "repl_pty::pty_session_owner", "--nocapture"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", dir)
            .env("KERVEX_TEST_PTY_OWNER", dir)
            .env("KERVEX_CLAUDE_BIN", backend)
            .env("PTY_BACKEND_PIDS", &pids)
            .current_dir(dir)
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap());
        // SAFETY: std has already installed slave stdin in the forked child.
        // Only native syscalls run before exec; the new session owns this PTY.
        unsafe {
            cmd.pre_exec(|| {
                if setsid() < 0 || ioctl(0, TIOCSCTTY, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let owner = cmd.spawn_guarded().unwrap();
        let mut repl = Self { owner, pids, master: Some(master), original, output: String::new() };
        repl.wait_output("kervex(claude)> ");
        wait_for(|| {
            stty(repl.master.as_ref().unwrap(), &["-a"]).split(|c: char| c.is_whitespace() || c == ';')
                .any(|flag| flag == "-isig").then_some(())
        }, "line input to clear ISIG");
        repl
    }

    fn wait_output(&mut self, expected: &str) {
        wait_for(|| {
            let master = self.master.as_mut().unwrap();
            let mut fd = PollFd { fd: master.as_raw_fd(), events: 1, revents: 0 };
            if unsafe { poll(&mut fd, 1, 0) } > 0 {
                let mut chunk = [0; 4096];
                let n = master.read(&mut chunk).unwrap();
                self.output.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
            self.output.contains(expected).then_some(())
        }, expected);
    }

    fn wait_exit(&mut self) -> ExitStatus {
        let exit = self.pids.with_file_name("exit");
        wait_for(|| {
            let raw = std::fs::read_to_string(&exit).ok()?;
            Some(ExitStatus::from_raw(raw.strip_suffix('\n')?.parse().ok()?))
        }, "REPL exit")
    }
}

impl Drop for Repl {
    fn drop(&mut self) {
        if let Some((group, _)) = fixture_pids(&self.pids) {
            // Failure path: clean up only the fixture's own backend group.
            unsafe { kill(-group, 9) };
        }
        let _ = std::fs::write(self.pids.with_file_name("release"), []);
        // Close the master before waiting for controlling-terminal teardown.
        drop(self.master.take());
        if !self.pids.with_file_name("exit").exists() {
            unsafe { kill(-(self.owner.id() as i32), 9) };
        }
        let _ = self.owner.wait();
    }
}

#[test]
fn pty_session_owner() {
    let Some(dir) = std::env::var_os("KERVEX_TEST_PTY_OWNER").map(PathBuf::from) else { return };
    // Keep the controlling session alive, like an interactive shell, so the
    // parent can inspect termios after the CLI exits. A caught (not ignored)
    // disposition resets to default on exec in the CLI itself.
    extern "C" fn ignore_in_owner(_: i32) {}
    assert_ne!(unsafe { signal(2, ignore_in_owner) }, usize::MAX);
    let status = Command::new(env!("CARGO_BIN_EXE_kervex"))
        .args(["run", "--backend", "claude", "--slots-dir"])
        .arg(dir.join("empty-slots"))
        .arg("--home").arg(dir.join("home"))
        .args(["--mukoz", "/usr/bin/false"])
        .status_guarded().unwrap();
    std::fs::write(dir.join("exit"), format!("{}\n", status.into_raw())).unwrap();
    wait_for(|| dir.join("release").exists().then_some(()), "test to release PTY");
}

#[test]
fn real_pty_prompt_switches_backend_at_terminal_margin() {
    let dir = TempDirGuard::new("pty-prompt");
    let mut repl = Repl::start(dir.path());
    let cols = "kervex(codex)> ".len().to_string();
    stty(repl.master.as_ref().unwrap(), &["cols", &cols]);

    let master = repl.master.as_mut().unwrap();
    master.write_all(b"/use codex\n").unwrap();
    repl.wait_output("kervex(codex)> \r");

    repl.master.as_mut().unwrap().write_all(b"/quit\n").unwrap();
    repl.wait_output("Goodbye.");
    assert!(repl.wait_exit().success());
}

#[test]
fn real_pty_ctrl_c_discards_unsubmitted_line_and_restores_termios() {
    let dir = TempDirGuard::new("pty-input");
    let mut repl = Repl::start(dir.path());
    repl.master.as_mut().unwrap().write_all(b"do not submit this fragment").unwrap();
    repl.wait_output("do not submit this fragment");
    repl.master.as_mut().unwrap().write_all(b"\x03").unwrap();
    repl.wait_output("^C");
    assert!(repl.wait_exit().success());
    assert!(!repl.pids.exists(), "discarded input must not start the backend");
    assert_eq!(tty_settings(repl.master.as_ref().unwrap()), repl.original);
}

fn backend_process_stopped(pid: i32) -> bool {
    let result = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output_guarded()
        .unwrap();
    assert!(result.stderr.is_empty(), "ps failed for PID {pid}: {result:?}");
    let state = std::str::from_utf8(&result.stdout).unwrap().trim();
    if result.status.success() {
        // A killed orphan may remain a zombie until its reaper runs.
        assert_eq!(state.split_whitespace().count(), 1, "bad process state for PID {pid}: {result:?}");
        return state.starts_with('Z');
    }

    // BSD and GNU ps return 1 with no row for a missing PID. An empty
    // query result is not itself evidence that the process is gone.
    assert!(result.status.code() == Some(1) && state.is_empty(), "ps failed for PID {pid}: {result:?}");
    if unsafe { kill(pid, 0) } == 0 {
        return false;
    }
    const ESRCH: i32 = 3; // Darwin and Linux.
    let err = io::Error::last_os_error();
    assert_eq!(err.raw_os_error(), Some(ESRCH), "failed to observe PID {pid}: {err}");
    true
}

#[test]
fn real_pty_ctrl_c_during_backend_turn_exits_and_kills_the_group() {
    let dir = TempDirGuard::new("pty-turn");
    let mut repl = Repl::start(dir.path());
    repl.master.as_mut().unwrap().write_all(b"start the fixture backend\n").unwrap();
    let (group, worker) = wait_for(|| fixture_pids(&repl.pids), "backend and worker PIDs");
    assert_eq!(unsafe { getpgid(group) }, group);
    assert_eq!(unsafe { getpgid(worker) }, group);
    assert_ne!(group as u32, repl.owner.id());
    assert_eq!(tty_settings(repl.master.as_ref().unwrap()), repl.original, "ISIG must be restored before the turn");
    repl.master.as_mut().unwrap().write_all(b"\x03").unwrap();
    assert_eq!(repl.wait_exit().signal(), Some(2));
    wait_for(|| {
        [group, worker].into_iter().all(backend_process_stopped).then_some(())
    }, "backend group to be killed");
    assert_eq!(tty_settings(repl.master.as_ref().unwrap()), repl.original);
    std::fs::remove_file(&repl.pids).unwrap();
}
