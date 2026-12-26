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
pub use proc::{PosixChild, PosixProcessRunner};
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
             if [ \"$1\" = \"doctor\" ] && [ \"$2\" = \"--offline\" ]; then exit 0; fi\n\
             printf '%s\\n' \"$ORITAKU_TWIN_TOKEN\" > \"$ORITAKU_TWIN_READY_FILE\"\n\
             echo FROM_A\n",
        );
        write_exec(
            &bin_b,
            "#!/bin/sh\n\
             if [ \"$1\" = \"doctor\" ] && [ \"$2\" = \"--offline\" ]; then exit 0; fi\n\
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
}
