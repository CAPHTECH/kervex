//! Subprocess runner and supervised child process adapters backed by `sys::ProcessGroup`.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use kervex_core_spec::{
    ChildExit, ChildProcess, CoreOsError, OsErrorKind, ProcResult, ProcSpec, ProcessRunner, SafeFs,
    StdioMode,
};

use crate::fs::PosixSafeFs;
use crate::sys::{self, PollFd, ProcessGroup};

const EXIT_POLL_MS: i32 = 10;

fn exit_status_to_child_exit(status: ExitStatus) -> ChildExit {
    match status.code() {
        Some(code) => ChildExit {
            exit_code: Some(code),
            signal: None,
            supervisor_code: code,
        },
        None => {
            let raw_sig = status.signal();
            let sig = raw_sig.map(sys::signal_from_raw);
            let supervisor_code = sig
                .map(|s| s.negated_signal_number(sys::SIGBUS_NUM))
                .unwrap_or(-1);
            ChildExit {
                exit_code: None,
                signal: sig,
                supervisor_code,
            }
        }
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
                Some(dl.duration_since(now).as_millis().min(i32::MAX as u128) as i32)
            }
        }
    }
}

fn drain_fd_bounded(
    fd: i32,
    out: &mut Vec<u8>,
    max_bytes: usize,
    truncated: &mut bool,
) -> Result<bool, CoreOsError> {
    let mut chunk = [0u8; 4096];
    loop {
        match sys::read_fd(fd, &mut chunk) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                if out.len() < max_bytes {
                    let take = n.min(max_bytes - out.len());
                    out.extend_from_slice(&chunk[..take]);
                    if take < n {
                        *truncated = true;
                    }
                } else {
                    *truncated = true;
                }
            }
            Err(err) if err == sys::EINTR => continue,
            Err(err) if err == sys::EAGAIN => return Ok(false),
            Err(err) => return Err(sys::errno_to_core_os("read", err)),
        }
    }
}

fn drain_pipe_reader<R: Read>(
    reader: Option<&mut R>,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<(), CoreOsError> {
    let Some(reader) = reader else {
        return Ok(());
    };
    let mut chunk = [0u8; 4096];
    let max_iters = (max_bytes / chunk.len()).max(1);
    for _ in 0..max_iters {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let rem = max_bytes.saturating_sub(buf.len());
                if rem > 0 {
                    buf.extend_from_slice(&chunk[..n.min(rem)]);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(sys::io_error_to_core_os("drain_pipe", err)),
        }
    }
    Ok(())
}

/// Owned supervised child process with optional non-blocking piped stdio.
pub struct PosixChild {
    group: ProcessGroup,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
}

impl ChildProcess for PosixChild {
    fn id(&self) -> u32 {
        self.group.id()
    }

    fn try_wait(&mut self) -> Result<Option<ChildExit>, CoreOsError> {
        self.group
            .try_finish()
            .map(|opt| opt.map(exit_status_to_child_exit))
            .map_err(|e| sys::io_error_to_core_os("try_wait", e))
    }

    fn wait(&mut self) -> Result<ChildExit, CoreOsError> {
        self.group
            .wait_and_reap()
            .map(exit_status_to_child_exit)
            .map_err(|e| sys::io_error_to_core_os("wait", e))
    }

    fn drain_pipes(
        &mut self,
        stdout_buf: &mut Vec<u8>,
        stderr_buf: &mut Vec<u8>,
        max_bytes: usize,
    ) -> Result<(), CoreOsError> {
        drain_pipe_reader(self.stdout.as_mut(), stdout_buf, max_bytes)?;
        drain_pipe_reader(self.stderr.as_mut(), stderr_buf, max_bytes)
    }

    fn has_pipes(&self) -> bool {
        self.stdout.is_some() || self.stderr.is_some()
    }

    fn kill_and_wait(&mut self) -> Result<(), CoreOsError> {
        self.group.stop();
        Ok(())
    }
}

/// Default POSIX subprocess runner implementing `ProcessRunner`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PosixProcessRunner;

impl PosixProcessRunner {
    fn executable_path(candidate: &Path) -> Option<PathBuf> {
        let path = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            std::env::current_dir().ok()?.join(candidate)
        };
        PosixSafeFs.is_executable_file(&path).then_some(())?;
        std::path::absolute(path).ok()
    }

    fn lookup_on_path(
        name: &OsStr,
        path_env: Option<&OsStr>,
        child_dir: Option<&Path>,
    ) -> Option<PathBuf> {
        let base = child_dir.unwrap_or_else(|| Path::new(""));
        std::env::split_paths(path_env?)
            .find_map(|dir| Self::executable_path(&base.join(dir).join(name)))
    }
}

impl ProcessRunner for PosixProcessRunner {
    type Child = PosixChild;

    fn proc_run(&self, spec: &ProcSpec) -> Result<ProcResult, CoreOsError> {
        if spec.program.is_empty() {
            return Err(CoreOsError::new(
                "proc_run",
                OsErrorKind::InvalidInput,
                "empty program name",
            ));
        }

        let env: BTreeMap<OsString, OsString> = spec
            .env_allowlist
            .iter()
            .filter_map(|key| std::env::var_os(key).map(|value| (key.into(), value)))
            .chain(
                spec.env_extra
                    .iter()
                    .map(|(key, value)| (key.into(), value.into())),
            )
            .collect();

        let program = self
            .resolve_executable(
                Path::new(&spec.program),
                env.get(OsStr::new("PATH")).map(OsString::as_os_str),
                spec.working_dir.as_deref(),
            )
            .ok_or_else(|| {
                CoreOsError::new(
                    "proc_run",
                    OsErrorKind::NotFound,
                    format!("executable not found or not executable: {:?}", spec.program),
                )
            })?;

        let mut cmd = Command::new(program);
        cmd.args(&spec.args);
        cmd.env_clear().envs(env);
        if let Some(dir) = &spec.working_dir {
            cmd.current_dir(dir);
        }
        cmd.stdin(if spec.stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let _term_guard = sys::enter_termination_wait();
        let mut group = match ProcessGroup::spawn(&mut cmd) {
            Ok(group) => group,
            Err(e) => {
                drop(_term_guard);
                sys::reraise_if_terminating();
                return Err(sys::io_error_to_core_os("spawn", e));
            }
        };
        let (mut stdin_handle, mut stdout_handle, mut stderr_handle) = group.take_pipes();

        if let Some(ref f) = stdin_handle {
            sys::set_nonblocking(f.as_raw_fd())?;
        }
        if let Some(ref f) = stdout_handle {
            sys::set_nonblocking(f.as_raw_fd())?;
        }
        if let Some(ref f) = stderr_handle {
            sys::set_nonblocking(f.as_raw_fd())?;
        }

        let stdin_bytes = spec.stdin_data.as_deref().unwrap_or(&[]);
        let mut stdin_off = 0usize;
        if stdin_bytes.is_empty() {
            stdin_handle = None;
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

        let status = loop {
            if sys::pending_termination_signal() != 0 {
                let _ = group.terminate_and_reap();
                drop(_term_guard);
                sys::reraise_if_terminating();
                return Err(sys::errno_to_core_os("proc_run", sys::EINTR));
            }
            if let Some(st) = group
                .try_finish()
                .map_err(|e| sys::io_error_to_core_os("try_finish", e))?
            {
                break st;
            }
            let Some(remaining) = remaining_ms(deadline) else {
                timed_out = true;
                break group
                    .terminate_and_reap()
                    .map_err(|e| sys::io_error_to_core_os("terminate_and_reap", e))?;
            };
            let timeout = if remaining < 0 {
                EXIT_POLL_MS
            } else {
                remaining.min(EXIT_POLL_MS)
            };

            let mut fds = [PollFd {
                fd: -1,
                events: 0,
                revents: 0,
            }; 3];
            let mut nfds = 0usize;
            let mut stdin_idx = None;
            let mut stdout_idx = None;
            let mut stderr_idx = None;

            if let Some(ref f) = stdin_handle {
                stdin_idx = Some(nfds);
                fds[nfds] = PollFd {
                    fd: f.as_raw_fd(),
                    events: sys::POLLOUT,
                    revents: 0,
                };
                nfds += 1;
            }
            if let Some(ref f) = stdout_handle {
                stdout_idx = Some(nfds);
                fds[nfds] = PollFd {
                    fd: f.as_raw_fd(),
                    events: sys::POLLIN,
                    revents: 0,
                };
                nfds += 1;
            }
            if let Some(ref f) = stderr_handle {
                stderr_idx = Some(nfds);
                fds[nfds] = PollFd {
                    fd: f.as_raw_fd(),
                    events: sys::POLLIN,
                    revents: 0,
                };
                nfds += 1;
            }

            if let Err(err) = sys::poll_fds(&mut fds[..nfds], timeout) {
                if err == sys::EINTR {
                    continue;
                }
                return Err(sys::errno_to_core_os("poll", err));
            }

            if let Some(idx) = stdin_idx {
                let rev = fds[idx].revents;
                if (rev & (sys::POLLERR | sys::POLLHUP | sys::POLLNVAL)) != 0 {
                    stdin_handle = None;
                } else if (rev & sys::POLLOUT) != 0 {
                    if let Some(ref f) = stdin_handle {
                        match sys::write_fd(f.as_raw_fd(), &stdin_bytes[stdin_off..]) {
                            Ok(n) => {
                                stdin_off += n;
                                if stdin_off >= stdin_bytes.len() {
                                    stdin_handle = None;
                                }
                            }
                            Err(err) if err == sys::EINTR || err == sys::EAGAIN => {}
                            Err(_) => stdin_handle = None,
                        }
                    }
                }
            }

            if let Some(idx) = stdout_idx {
                let rev = fds[idx].revents;
                if (rev & (sys::POLLIN | sys::POLLHUP | sys::POLLERR | sys::POLLNVAL)) != 0 {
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
                if (rev & (sys::POLLIN | sys::POLLHUP | sys::POLLERR | sys::POLLNVAL)) != 0 {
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

        if let Some(ref f) = stdout_handle {
            drain_fd_bounded(
                f.as_raw_fd(),
                &mut stdout_buf,
                spec.max_stdout_bytes,
                &mut stdout_truncated,
            )?;
        }
        if let Some(ref f) = stderr_handle {
            drain_fd_bounded(
                f.as_raw_fd(),
                &mut stderr_buf,
                spec.max_stderr_bytes,
                &mut stderr_truncated,
            )?;
        }

        drop(_term_guard);
        sys::reraise_if_terminating();

        Ok(ProcResult {
            exit_code: status.code(),
            signal: status.signal().map(sys::signal_from_raw),
            timed_out,
            stdout: stdout_buf,
            stderr: stderr_buf,
            stdout_truncated,
            stderr_truncated,
        })
    }

    fn spawn_supervised(
        &self,
        executable: &Path,
        args: &[String],
        env_extra: &[(String, String)],
        stdio: StdioMode,
    ) -> Result<Self::Child, CoreOsError> {
        let mut cmd = Command::new(executable);
        cmd.args(args);
        for (key, value) in env_extra {
            cmd.env(key, value);
        }
        let detached = match stdio {
            StdioMode::Inherit => {
                cmd.stdin(Stdio::inherit())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit());
                false
            }
            StdioMode::PipedNonBlocking => {
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                true
            }
        };
        let mut group = ProcessGroup::spawn_with_mode(&mut cmd, detached)
            .map_err(|e| sys::io_error_to_core_os("spawn", e))?;
        let (_, stdout, stderr) = group.take_pipes();
        if let Some(ref f) = stdout {
            sys::set_nonblocking(f.as_raw_fd())?;
        }
        if let Some(ref f) = stderr {
            sys::set_nonblocking(f.as_raw_fd())?;
        }
        Ok(PosixChild {
            group,
            stdout,
            stderr,
        })
    }

    fn resolve_executable(
        &self,
        binary: &Path,
        path_env: Option<&OsStr>,
        child_dir: Option<&Path>,
    ) -> Option<PathBuf> {
        use std::os::unix::ffi::OsStrExt;
        if binary.as_os_str().as_bytes().contains(&b'/') {
            Self::executable_path(binary)
        } else {
            Self::lookup_on_path(binary.as_os_str(), path_env, child_dir)
        }
    }
}

/// Bidirectional piped subprocess running in its own detached process group so
/// shutdown/timeout terminates the entire process tree (never stranding grandchildren).
pub struct PosixPipedProcess {
    group: ProcessGroup,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
}

impl PosixPipedProcess {
    pub fn spawn(
        program: &Path,
        args: &[String],
        working_dir: Option<&Path>,
        env_extra: &[(String, String)],
    ) -> std::io::Result<Self> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = working_dir {
            cmd.current_dir(dir);
        }
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().contains("_TWIN_") {
                cmd.env_remove(&k);
            }
        }
        for (k, v) in env_extra {
            cmd.env(k, v);
        }
        let mut group = ProcessGroup::spawn_with_mode(&mut cmd, true)?;
        let (stdin, stdout, stderr) = group.take_pipes();
        Ok(Self {
            group,
            stdin,
            stdout,
            stderr,
        })
    }

    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.stderr.take()
    }

    pub fn stop_and_reap(&mut self) {
        self.stdin.take();
        self.stdout.take();
        self.stderr.take();
        self.group.stop();
    }
}
