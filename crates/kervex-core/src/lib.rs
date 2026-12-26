//! Zero-dependency, zero-LLM, portable-POSIX Twin Core A/B, Supervisor,
//! SafeFS/Proc/Crypto library implementing `kervex-core-spec`.
//!
//! All `unsafe` code is strictly isolated inside `crate::sys` (POSIX libc FFI).

#![deny(unsafe_op_in_unsafe_fn)]

mod fs;
mod json;
mod paths;
mod proc;
mod sha256;
pub mod supervisor_cli;
mod sys;
mod toml;
mod twin;

pub use fs::{
    complete_lines_end, OsRandomSource, PosixClock, PosixLockGuard, PosixPrivateDir, PosixSafeFs,
    StdEnvSource,
};
pub use json::StdJsonCodec;
pub use paths::{DefaultPathGuard, StdExecutableResolver};
pub use proc::{PosixChild, PosixPipedProcess, PosixProcessRunner};
pub use sha256::{hex_encode, sha256, sha256_hex, PureSha256Hasher};
pub use toml::StdTomlScanner;
pub use twin::{
    encode_journal_event, DefaultPreflightCheck, DefaultReadySignaler, TwinSupervisor,
};

#[cfg(test)]
mod tests {
    use super::*;
    use kervex_core_spec::{
        CoreSlot, JsonCodec, PreflightPolicy, ProcessRunner, ProcSpec, SafeFs, SuperviseLoopOptions,
        SuperviseOutcome, TwinCoreEngine, TwinProfile,
    };
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn write_exec(path: &Path, script: &str) {
        fs::write(path, script).expect("write script");
        fs::set_permissions(path, Permissions::from_mode(0o755)).expect("chmod script");
    }

    #[test]
    fn safe_fs_torn_tail_repair_and_atomic_write() {
        let dir = PosixSafeFs
            .create_private_dir(&std::env::temp_dir(), "core-safefs-test")
            .expect("create private dir");
        let file = dir.as_ref().join("journal.jsonl");
        let first = b"{\"a\":1}\n";
        let torn = b"{\"a\":1}\n{\"b\":2";
        PosixSafeFs.atomic_write(&file, torn).expect("atomic write");
        assert_eq!(
            PosixSafeFs.read_regular_file(&file).expect("read"),
            torn.to_vec()
        );
        let discarded = PosixSafeFs
            .append_line_repairing_tail(&file, b"{\"c\":3}\n")
            .expect("repair and append");
        assert_eq!(discarded, Some(torn.len() - first.len()));
        assert_eq!(
            PosixSafeFs.read_regular_file(&file).expect("read after"),
            b"{\"a\":1}\n{\"c\":3}\n".to_vec()
        );
    }

    #[test]
    fn process_runner_captures_output_and_times_out() {
        let spec = ProcSpec::new("/bin/sh")
            .args(["-c", "echo hello; echo world >&2"])
            .timeout_ms(5_000);
        let res = PosixProcessRunner.proc_run(&spec).expect("proc_run ok");
        assert!(!res.timed_out);
        assert_eq!(res.exit_code, Some(0));
        assert_eq!(res.stdout, b"hello\n");
        assert_eq!(res.stderr, b"world\n");

        let slow = ProcSpec::new("/bin/sh")
            .args(["-c", "sleep 5"])
            .timeout_ms(80);
        let timed = PosixProcessRunner.proc_run(&slow).expect("proc_run timeout");
        assert!(timed.timed_out);
    }

    #[test]
    fn twin_supervisor_stage_promote_rollback_with_oritaku_profile() {
        let dir = PosixSafeFs
            .create_private_dir(&std::env::temp_dir(), "core-twin-test")
            .expect("create private dir");
        let profile = TwinProfile::oritaku();
        let bin_a = dir.as_ref().join("bin-a");
        let bin_b = dir.as_ref().join("bin-b");
        let state_dir = dir.as_ref().join("state");

        write_exec(
            &bin_a,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then exit 0; fi\n\
             printf '%s\\n' \"$ORITAKU_TWIN_TOKEN\" > \"$ORITAKU_TWIN_READY_FILE\"\n\
             echo FROM_A\n",
        );
        write_exec(
            &bin_b,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then exit 0; fi\n\
             printf '%s\\n' \"$ORITAKU_TWIN_TOKEN\" > \"$ORITAKU_TWIN_READY_FILE\"\n\
             echo FROM_B\n",
        );

        let mut sup =
            TwinSupervisor::init(profile.clone(), &state_dir, &bin_a, "init-a").expect("init");
        let rec_b = sup
            .stage_candidate(&bin_b, "cand-b", &PreflightPolicy::default())
            .expect("stage b");
        assert_eq!(rec_b.slot, CoreSlot::B);
        assert_eq!(sup.status().pending_slot, Some(CoreSlot::B));

        let out = sup
            .supervise_loop(&[], &SuperviseLoopOptions::default())
            .expect("launch b");
        match out {
            SuperviseOutcome::Promoted {
                slot,
                generation,
                previous_slot,
                exit_code,
                stdout,
                ..
            } => {
                assert_eq!(slot, CoreSlot::B);
                assert_eq!(generation, 2);
                assert_eq!(previous_slot, CoreSlot::A);
                assert_eq!(exit_code, 0);
                assert_eq!(stdout, "FROM_B\n");
            }
            other => panic!("expected Promoted, got {other:?}"),
        }

        let parents = sup.commit_parents().expect("commit_parents");
        let sha_a = sup.status().slot_a.as_ref().expect("slot_a").sha256.clone();
        let sha_b = sup.status().slot_b.as_ref().expect("slot_b").sha256.clone();
        assert_eq!(parents.get(&(1, sha_a.clone())), Some(&None));
        assert_eq!(parents.get(&(2, sha_b)), Some(&Some((1, sha_a))));

        let rolled = sup.manual_rollback().expect("manual rollback");
        assert_eq!(rolled.slot, CoreSlot::A);
        assert_eq!(sup.status().active_slot, CoreSlot::A);
    }

    #[test]
    fn twin_supervisor_rolls_back_unready_pending_candidate() {
        let dir = PosixSafeFs
            .create_private_dir(&std::env::temp_dir(), "core-twin-rb-test")
            .expect("create private dir");
        let bin_a = dir.as_ref().join("bin-a");
        let bin_bad = dir.as_ref().join("bin-bad");
        let state_dir = dir.as_ref().join("state");

        write_exec(
            &bin_a,
            "#!/bin/sh\n\
             printf '%s\\n' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\n\
             echo GOOD_A\n",
        );
        write_exec(&bin_bad, "#!/bin/sh\nexit 1\n");

        let mut sup =
            TwinSupervisor::init(TwinProfile::kervex(), &state_dir, &bin_a, "good-a").expect("init");
        sup.stage_candidate(
            &bin_bad,
            "bad-b",
            &PreflightPolicy::default().run_self_test(false),
        )
        .expect("stage bad");

        let outcome = sup
            .supervise_launch(&[], 1_000, false)
            .expect("launch rolls back");
        match outcome {
            SuperviseOutcome::RolledBackToActive {
                failed_slot,
                active_slot,
                fallback_exit_code,
                fallback_stdout,
                ..
            } => {
                assert_eq!(failed_slot, CoreSlot::B);
                assert_eq!(active_slot, CoreSlot::A);
                assert_eq!(fallback_exit_code, 0);
                assert_eq!(fallback_stdout, "GOOD_A\n");
            }
            other => panic!("expected RolledBackToActive, got {other:?}"),
        }
        assert_eq!(sup.status().pending_slot, None);
        assert_eq!(sup.status().active_slot, CoreSlot::A);
    }

    #[test]
    fn json_roundtrip_and_extract_objects() {
        let codec = StdJsonCodec;
        let raw = "prefix\n```json\n{\"ok\":true,\"n\":42}\n```\n";
        let objs = codec.extract_objects(raw, "MARKER:");
        assert_eq!(objs, vec!["{\"ok\":true,\"n\":42}"]);
        let parsed = codec.parse(objs[0], 16).expect("parse json");
        assert_eq!(codec.to_json_string(&parsed), r#"{"n":42,"ok":true}"#);
    }

    #[test]
    fn interactive_sigterm_supervisor_fixture() {
        let Some(state_dir) = std::env::var_os("KERVEX_TEST_INTERACTIVE_TERM_STATE") else {
            return;
        };
        let mut sup = TwinSupervisor::open(TwinProfile::kervex(), state_dir).expect("open state");
        let opts = SuperviseLoopOptions::default()
            .boot_timeout_ms(5_000)
            .interactive(true);
        let _ = sup.supervise_loop(&[], &opts);
    }

    #[test]
    fn interactive_supervised_child_receives_sigterm_and_reaps_grandchild() {
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        struct PidCleanup(Option<i32>);
        impl Drop for PidCleanup {
            fn drop(&mut self) {
                if let Some(pid) = self.0.take() {
                    crate::sys::signal_pid(pid, 9);
                }
            }
        }

        let dir = PosixSafeFs
            .create_private_dir(&std::env::temp_dir(), "core-interactive-term-test")
            .expect("create private dir");
        let state_dir = dir.as_ref().join("state");
        let core_bin = dir.as_ref().join("core-interactive");
        let marker_file = dir.as_ref().join("marker");
        let grandchild_pid_file = dir.as_ref().join("grandchild.pid");
        let ready_flag = dir.as_ref().join("ready.flag");

        let script = format!(
            "#!/bin/sh\n\
             sleep 60 &\n\
             gcpid=$!\n\
             printf '%s\\n' \"$gcpid\" > '{gc}'\n\
             trap 'kill -TERM \"$gcpid\" 2>/dev/null || true; wait \"$gcpid\" 2>/dev/null || true; printf \"trapped\\n\" > \"{marker}\"; exit 0' TERM\n\
             printf '%s\\n' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\n\
             printf 'ready\\n' > '{ready}'\n\
             while :; do\n\
               sleep 1 &\n\
               wait $! || true\n\
             done\n",
            gc = grandchild_pid_file.display(),
            marker = marker_file.display(),
            ready = ready_flag.display(),
        );
        write_exec(&core_bin, &script);

        let _ = TwinSupervisor::init(TwinProfile::kervex(), &state_dir, &core_bin, "init")
            .expect("init twin state");

        let mut sup_child = Command::new(std::env::current_exe().expect("current_exe"))
            .args([
                "--exact",
                "tests::interactive_sigterm_supervisor_fixture",
                "--nocapture",
            ])
            .env("KERVEX_TEST_INTERACTIVE_TERM_STATE", &state_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn supervisor fixture");

        let deadline = Instant::now() + Duration::from_secs(5);
        while !(ready_flag.exists() && grandchild_pid_file.exists()) {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for interactive child readiness"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        let gc_pid: i32 = fs::read_to_string(&grandchild_pid_file)
            .expect("read grandchild pid")
            .trim()
            .parse()
            .expect("parse grandchild pid");
        let mut cleanup = PidCleanup(Some(gc_pid));
        assert!(
            Path::new(&format!("/proc/{gc_pid}")).exists()
                || Command::new("kill")
                    .args(["-0", &gc_pid.to_string()])
                    .status()
                    .is_ok_and(|s| s.success()),
            "grandchild sleep should be running before SIGTERM"
        );

        crate::sys::signal_pid(sup_child.id() as i32, 15);

        let exit_deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(st) = sup_child.try_wait().expect("try_wait supervisor") {
                break st;
            }
            if Instant::now() >= exit_deadline {
                let _ = sup_child.kill();
                let _ = sup_child.wait();
                panic!("supervisor fixture did not terminate after SIGTERM");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.signal(), Some(15), "supervisor should exit on SIGTERM");

        assert!(
            marker_file.exists(),
            "interactive child SIGTERM trap must write marker file"
        );
        assert_eq!(
            fs::read_to_string(&marker_file).expect("read marker"),
            "trapped\n"
        );

        let gone_deadline = Instant::now() + Duration::from_millis(500);
        let mut gone = false;
        while Instant::now() < gone_deadline {
            let alive = Command::new("kill")
                .args(["-0", &gc_pid.to_string()])
                .status()
                .is_ok_and(|s| s.success());
            if !alive {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(gone, "grandchild sleep pid {gc_pid} must be gone after supervisor termination");
        cleanup.0 = None;
    }

    #[test]
    fn pending_usage_exit_code_preserves_pending_slot_for_oritaku() {
        let dir = PosixSafeFs
            .create_private_dir(&std::env::temp_dir(), "core-usage-exit-test")
            .expect("create private dir");
        let bin_a = dir.as_ref().join("bin-a");
        let bin_b = dir.as_ref().join("bin-b");
        let state_dir = dir.as_ref().join("state");

        write_exec(
            &bin_a,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo v1; exit 0; fi\n\
             printf '%s\\n' \"$ORITAKU_TWIN_TOKEN\" > \"$ORITAKU_TWIN_READY_FILE\"\n\
             echo FROM_A\n",
        );
        write_exec(
            &bin_b,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo v2; exit 0; fi\n\
             if [ \"$1\" = \"--bogus\" ]; then echo bad >&2; exit 2; fi\n\
             printf '%s\\n' \"$ORITAKU_TWIN_TOKEN\" > \"$ORITAKU_TWIN_READY_FILE\"\n\
             echo FROM_B\n",
        );

        let mut sup = TwinSupervisor::init(TwinProfile::oritaku(), &state_dir, &bin_a, "v1")
            .expect("init");
        sup.stage_candidate(&bin_b, "v2", &PreflightPolicy::default())
            .expect("stage");

        let err_out = sup
            .supervise_launch(&["--bogus".to_string()], 2_000, false)
            .expect("usage exit returns outcome without rolling back");
        match err_out {
            SuperviseOutcome::ActiveRan { exit_code, .. } => assert_eq!(exit_code, 2),
            other => panic!("expected ActiveRan(2), got {other:?}"),
        }
        assert_eq!(sup.status().active_slot, CoreSlot::A);
        assert_eq!(sup.status().pending_slot, Some(CoreSlot::B));
        assert_eq!(sup.status().total_promotions, 0);
        assert_eq!(sup.status().total_rollbacks, 0);

        // Next valid launch promotes the preserved pending Slot B.
        let ok_out = sup
            .supervise_launch(&[], 2_000, false)
            .expect("valid launch promotes B");
        assert!(matches!(
            ok_out,
            SuperviseOutcome::Promoted {
                slot: CoreSlot::B,
                exit_code: 0,
                ..
            }
        ));
    }
}
