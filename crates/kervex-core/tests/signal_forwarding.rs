use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-sigfwd-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn supervisor_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kervex-twin-supervisor")
}

fn write_executable(path: &Path, body: &str) {
    fs::write(path, body).expect("write script");
    let mut perms = fs::metadata(path).expect("stat script").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).expect("chmod script");
}

fn wait_for_file(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {}", path.display());
}

fn init_script_state(state_dir: &Path, script: &Path) {
    let out = Command::new(supervisor_bin())
        .args([
            "--profile",
            "oritaku",
            "init",
            "--state-dir",
            state_dir.to_str().expect("utf8 state_dir"),
            "--core-bin",
            script.to_str().expect("utf8 script"),
            "--desc",
            "sigfwd-slot-a",
        ])
        .output()
        .expect("init state");
    assert!(
        out.status.success(),
        "init failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn kill_int_to_supervisor_forwards_sigint_to_interactive_core() {
    let tmp = TempDir::new("kill-int");
    let state_dir = tmp.path().join("twin");
    let script = tmp.path().join("core.sh");
    let marker = tmp.path().join("ready.marker");
    let log = tmp.path().join("sigint.log");

    write_executable(
        &script,
        &format!(
            "#!/bin/sh\n\
if [ \"$1\" = \"--version\" ]; then echo \"core 1.0\"; exit 0; fi\n\
if [ -n \"$ORITAKU_TWIN_READY_FILE\" ] && [ -n \"$ORITAKU_TWIN_TOKEN\" ]; then\n\
  printf '%s\\n' \"$ORITAKU_TWIN_TOKEN\" > \"$ORITAKU_TWIN_READY_FILE\"\n\
fi\n\
LOG='{log}'\n\
sleep_pid=''\n\
trap 'echo CAUGHT >> \"$LOG\"; if [ -n \"$sleep_pid\" ]; then kill \"$sleep_pid\" 2>/dev/null || true; fi; sleep 0.1; exit 0' INT\n\
: > '{marker}'\n\
sleep 30 &\n\
sleep_pid=$!\n\
wait \"$sleep_pid\"\n",
            log = log.display(),
            marker = marker.display()
        ),
    );
    init_script_state(&state_dir, &script);

    let child = Command::new(supervisor_bin())
        .args([
            "--profile",
            "oritaku",
            "start",
            "--state-dir",
            state_dir.to_str().expect("utf8 state_dir"),
            "--core-bin",
            script.to_str().expect("utf8 script"),
            "--no-auto-recover",
            "--no-follow-handoff",
            "--",
            "run",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn supervisor");

    wait_for_file(&marker, Duration::from_secs(5));
    let start = Instant::now();
    let kill_status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("run kill -INT");
    assert!(kill_status.success(), "kill -INT failed");

    let output = child.wait_with_output().expect("wait supervisor");
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "expected graceful SIGINT shutdown in <2s, took {elapsed:?} (status={:?}, stderr={})",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let logged = fs::read_to_string(&log).unwrap_or_default();
    let caught = logged.lines().filter(|l| *l == "CAUGHT").count();
    assert_eq!(
        caught, 1,
        "expected core SIGINT trap to run exactly once, got log:\n{logged}"
    );
}

#[test]
fn tty_ctrl_c_delivers_sigint_once_to_interactive_core() {
    let tmp = TempDir::new("tty-ctrl-c");
    let state_dir = tmp.path().join("twin");
    let script = tmp.path().join("core.sh");
    let marker = tmp.path().join("ready.marker");
    let log = tmp.path().join("sigint.log");

    write_executable(
        &script,
        &format!(
            "#!/bin/sh\n\
if [ \"$1\" = \"--version\" ]; then echo \"core 1.0\"; exit 0; fi\n\
if [ -n \"$ORITAKU_TWIN_READY_FILE\" ] && [ -n \"$ORITAKU_TWIN_TOKEN\" ]; then\n\
  printf '%s\\n' \"$ORITAKU_TWIN_TOKEN\" > \"$ORITAKU_TWIN_READY_FILE\"\n\
fi\n\
LOG='{log}'\n\
sleep_pid=''\n\
trap 'echo CAUGHT >> \"$LOG\"; if [ -n \"$sleep_pid\" ]; then kill \"$sleep_pid\" 2>/dev/null || true; fi; sleep 0.1; exit 0' INT\n\
: > '{marker}'\n\
sleep 30 &\n\
sleep_pid=$!\n\
wait \"$sleep_pid\"\n",
            log = log.display(),
            marker = marker.display()
        ),
    );
    init_script_state(&state_dir, &script);

    let py = r#"
import fcntl, os, pty, select, subprocess, sys, termios, time

sup, state_dir, core_bin, marker = sys.argv[1:5]
master, slave = pty.openpty()

def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(
    [
        sup, "--profile", "oritaku", "start",
        "--state-dir", state_dir,
        "--core-bin", core_bin,
        "--no-auto-recover",
        "--no-follow-handoff",
        "--", "run",
    ],
    stdin=slave, stdout=slave, stderr=slave,
    preexec_fn=preexec,
)
os.close(slave)

deadline = time.monotonic() + 5.0
while not os.path.exists(marker):
    if time.monotonic() > deadline:
        proc.kill()
        raise RuntimeError("timed out waiting for marker")
    time.sleep(0.01)

t0 = time.monotonic()
os.write(master, b"\x03")

exit_deadline = time.monotonic() + 5.0
while proc.poll() is None:
    r, _, _ = select.select([master], [], [], 0.05)
    if r:
        try:
            os.read(master, 4096)
        except OSError:
            pass
    if time.monotonic() > exit_deadline:
        proc.kill()
        raise RuntimeError("timed out waiting for supervisor exit")
elapsed = time.monotonic() - t0
os.close(master)
print(f"ELAPSED={elapsed:.3f} RC={proc.returncode}")
"#;

    let out = Command::new("python3")
        .args([
            "-c",
            py,
            supervisor_bin(),
            state_dir.to_str().expect("utf8 state_dir"),
            script.to_str().expect("utf8 script"),
            marker.to_str().expect("utf8 marker"),
        ])
        .output()
        .expect("run python3 pty driver");
    assert!(
        out.status.success(),
        "pty driver failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let elapsed_s: f64 = stdout
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("ELAPSED="))
        .expect("ELAPSED field")
        .parse()
        .expect("parse ELAPSED");
    assert!(
        elapsed_s < 2.0,
        "expected graceful Ctrl-C shutdown in <2s, got {elapsed_s}s ({stdout})"
    );
    let logged = fs::read_to_string(&log).unwrap_or_default();
    let caught = logged.lines().filter(|l| *l == "CAUGHT").count();
    assert_eq!(
        caught, 1,
        "expected core SIGINT trap to run exactly once on TTY Ctrl-C, got log:\n{logged}"
    );
}

#[test]
fn pending_usage_exit_code_prints_rollback_hint() {
    let tmp = TempDir::new("usage-hint");
    let state_dir = tmp.path().join("twin");
    let script_a = tmp.path().join("core_a.sh");
    let script_b = tmp.path().join("core_b.sh");

    let body = "#!/bin/sh\n\
if [ \"$1\" = \"--version\" ]; then echo \"core 1.0\"; exit 0; fi\n\
if [ \"$1\" = \"--bogus\" ]; then echo \"bad arg\" >&2; exit 2; fi\n\
exit 0\n";
    write_executable(&script_a, body);
    write_executable(&script_b, body);

    init_script_state(&state_dir, &script_a);
    let stage = Command::new(supervisor_bin())
        .args([
            "--profile",
            "oritaku",
            "stage",
            "--state-dir",
            state_dir.to_str().expect("utf8 state_dir"),
            "--candidate",
            script_b.to_str().expect("utf8 script_b"),
            "--desc",
            "slot-b-candidate",
        ])
        .output()
        .expect("stage B");
    assert!(
        stage.status.success(),
        "stage failed:\n{}",
        String::from_utf8_lossy(&stage.stderr)
    );

    let launch = Command::new(supervisor_bin())
        .args([
            "--profile",
            "oritaku",
            "launch",
            "--state-dir",
            state_dir.to_str().expect("utf8 state_dir"),
            "--",
            "--bogus",
        ])
        .output()
        .expect("launch --bogus");
    assert_eq!(launch.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&launch.stderr);
    assert!(
        stderr.contains("keeping slot B pending"),
        "expected stderr to explain pending slot B kept, got:\n{stderr}"
    );
    assert!(
        stderr.contains("rollback --state-dir"),
        "expected stderr to include rollback hint, got:\n{stderr}"
    );

    let status = Command::new(supervisor_bin())
        .args([
            "--profile",
            "oritaku",
            "status",
            "--state-dir",
            state_dir.to_str().expect("utf8 state_dir"),
        ])
        .output()
        .expect("status");
    let status_out = String::from_utf8_lossy(&status.stdout);
    assert!(
        status_out.contains("pending_slot:     B"),
        "expected pending_slot B preserved:\n{status_out}"
    );
}
