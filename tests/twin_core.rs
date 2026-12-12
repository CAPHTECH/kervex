//! End-to-end integration tests for Twin Core (Micro-Supervisor + A/B Core Handoff).
//!
//! Covers all 8 lifecycle and security scenarios:
//! 1. `init` Slot A -> `supervise_launch` active Slot A -> ready handshake & SHA-256.
//! 2. `stage_candidate` healthy Core B -> `supervise_launch` -> commits A -> B -> persists across `open`.
//! 3. Crashing Core A' candidate (exits non-zero without ready token) -> automatic rollback + relaunch of Slot B + `BootRolledBack` journal record.
//! 4. Hanging Core candidate (sleeps past `boot_timeout_ms = 250ms`) -> watchdog kills hung child + automatic rollback & relaunch of active slot.
//! 5. TOCTOU tampered candidate binary (1 byte flipped after `stage_candidate`) -> rejected BEFORE execution + automatic fallback to intact active slot.
//! 6. `manual_rollback` flips B -> A cleanly with on-disk SHA-256 verification.
//! 7. Real `ssh-keygen -Y sign/verify -n kervex-core-attestation` preflight test (valid sig stages; tampered binary or bad sig rejected).
//! 8. Real compiled `kervex` binary (`env!("CARGO_BIN_EXE_kervex")`) supervised end-to-end (`init` -> `launch self-test` -> `stage` -> `launch twin-status` confirming `slot=B`).

mod common;

use kervex::pal::TestCommandExt;
use kervex::journal::sha256_hex;
use kervex::twin::{
    CoreAttestationSpec, CoreSlot, PreflightPolicy, SuperviseLoopOptions, SuperviseOutcome,
    TwinError, TwinSupervisor, TWIN_HANDOFF_EXIT_CODE,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-twin-e2e-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_exec_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, body).expect("write script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod +x script");
    }
    path
}

fn make_healthy_core_script(dir: &Path, name: &str, label: &str) -> PathBuf {
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"self-test\" ]; then\n\
           echo \"[PASS] {label} self-test\"\n\
           exit 0\n\
         fi\n\
         if [ -n \"$KERVEX_TWIN_READY_FILE\" ] && [ -n \"$KERVEX_TWIN_TOKEN\" ]; then\n\
           printf '%s\\n' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\n\
         fi\n\
         echo \"label={label} slot=$KERVEX_TWIN_SLOT gen=$KERVEX_TWIN_GENERATION args=$*\"\n\
         exit 0\n"
    );
    write_exec_script(dir, name, &body)
}

fn make_crashing_core_script(dir: &Path, name: &str) -> PathBuf {
    let body = "#!/bin/sh\n\
        if [ \"$1\" = \"self-test\" ]; then\n\
          exit 0\n\
        fi\n\
        echo \"simulated crash before ready\" >&2\n\
        kill -SEGV $$\n";
    write_exec_script(dir, name, body)
}

fn make_hanging_core_script(dir: &Path, name: &str) -> PathBuf {
    let body = "#!/bin/sh\n\
        if [ \"$1\" = \"self-test\" ]; then\n\
          exit 0\n\
        fi\n\
        sleep 10\n\
        exit 0\n";
    write_exec_script(dir, name, body)
}

// ---------------------------------------------------------------------------
// Test 1: init Slot A -> supervise_launch active Slot A
// ---------------------------------------------------------------------------

#[test]
fn test_1_init_and_launch_active_slot_a() {
    let tmp = TempDirGuard::new("t1-init");
    let state_dir = tmp.path().join("twin_state");
    let core_a = make_healthy_core_script(tmp.path(), "core_v1.sh", "core-v1");
    let expected_sha = sha256_hex(&std::fs::read(&core_a).unwrap());

    let mut sup = TwinSupervisor::init(&state_dir, &core_a, "initial v1").expect("init twin");
    assert_eq!(sup.status().active_slot, CoreSlot::A);
    assert_eq!(sup.status().pending_slot, None);
    let rec_a = sup.status().slot_a.as_ref().expect("slot_a record");
    assert_eq!(rec_a.generation, 1);
    assert_eq!(rec_a.sha256, expected_sha);

    let outcome = sup
        .supervise_launch(&["hello".to_string()], 3_000)
        .expect("launch active slot A");
    match outcome {
        SuperviseOutcome::ActiveRan {
            slot,
            generation,
            exit_code,
            stdout,
            ..
        } => {
            assert_eq!(slot, CoreSlot::A);
            assert_eq!(generation, 1);
            assert_eq!(exit_code, 0);
            assert!(stdout.contains("label=core-v1 slot=A gen=1 args=hello"));
        }
        other => panic!("expected ActiveRan, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Test 2: stage_candidate healthy Core B -> launch commits A -> B -> reload
// ---------------------------------------------------------------------------

#[test]
fn test_2_stage_and_promote_core_a_to_core_b_persists_across_open() {
    let tmp = TempDirGuard::new("t2-promote");
    let state_dir = tmp.path().join("twin_state");
    let core_v1 = make_healthy_core_script(tmp.path(), "core_v1.sh", "core-v1");
    let core_v2 = make_healthy_core_script(tmp.path(), "core_v2.sh", "core-v2");
    let sha_v2 = sha256_hex(&std::fs::read(&core_v2).unwrap());

    let mut sup = TwinSupervisor::init(&state_dir, &core_v1, "v1").expect("init");
    let staged = sup
        .stage_candidate(&core_v2, "v2 upgrade", &PreflightPolicy::default())
        .expect("stage v2");
    assert_eq!(staged.slot, CoreSlot::B);
    assert_eq!(staged.generation, 2);
    assert_eq!(staged.sha256, sha_v2);
    assert_eq!(sup.status().active_slot, CoreSlot::A);
    assert_eq!(sup.status().pending_slot, Some(CoreSlot::B));

    let outcome = sup
        .supervise_launch(&["check".to_string()], 3_000)
        .expect("launch pending slot B");
    match outcome {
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
            assert!(stdout.contains("label=core-v2 slot=B gen=2 args=check"));
        }
        other => panic!("expected Promoted(B), got {other:?}"),
    }

    // Reload from disk via TwinSupervisor::open and confirm committed state
    let reopened = TwinSupervisor::open(&state_dir).expect("reopen twin state");
    assert_eq!(reopened.status().active_slot, CoreSlot::B);
    assert_eq!(reopened.status().pending_slot, None);
    assert_eq!(reopened.status().total_promotions, 1);
    assert_eq!(reopened.status().total_rollbacks, 0);
    assert_eq!(reopened.status().slot_b.as_ref().unwrap().sha256, sha_v2);
    assert!(reopened
        .status()
        .slot_b
        .as_ref()
        .unwrap()
        .committed_at_unix_ms
        .is_some());
}

// ---------------------------------------------------------------------------
// Test 3: Crashing Core A' candidate -> automatic rollback & relaunch of B
// ---------------------------------------------------------------------------

#[test]
fn test_3_crashing_candidate_rolls_back_and_relaunches_active_slot() {
    let tmp = TempDirGuard::new("t3-crash");
    let state_dir = tmp.path().join("twin_state");
    let core_v1 = make_healthy_core_script(tmp.path(), "core_v1.sh", "core-v1");
    let core_v2 = make_healthy_core_script(tmp.path(), "core_v2.sh", "core-v2");
    let crashing = make_crashing_core_script(tmp.path(), "core_crash.sh");

    let mut sup = TwinSupervisor::init(&state_dir, &core_v1, "v1").unwrap();
    sup.stage_candidate(&core_v2, "v2", &PreflightPolicy::default())
        .unwrap();
    sup.supervise_launch(&[], 3_000).unwrap();
    assert_eq!(sup.status().active_slot, CoreSlot::B);

    // Stage crashing candidate into standby Slot A
    let staged = sup
        .stage_candidate(&crashing, "crashing v3", &PreflightPolicy::default())
        .expect("stage crashing candidate (passes self-test, crashes at boot)");
    assert_eq!(staged.slot, CoreSlot::A);
    assert_eq!(sup.status().pending_slot, Some(CoreSlot::A));

    let outcome = sup
        .supervise_launch(&["run-arg".to_string()], 3_000)
        .expect("crashing candidate must roll back and relaunch Slot B");
    match outcome {
        SuperviseOutcome::RolledBackToActive {
            failed_slot,
            active_slot,
            active_generation,
            fallback_exit_code,
            fallback_stdout,
            ..
        } => {
            assert_eq!(failed_slot, CoreSlot::A);
            assert_eq!(active_slot, CoreSlot::B);
            assert_eq!(active_generation, 2);
            assert_eq!(fallback_exit_code, 0);
            assert!(fallback_stdout.contains("label=core-v2 slot=B gen=2 args=run-arg"));
        }
        other => panic!("expected RolledBackToActive(B), got {other:?}"),
    }

    assert_eq!(sup.status().active_slot, CoreSlot::B);
    assert_eq!(sup.status().pending_slot, None);
    assert_eq!(sup.status().total_rollbacks, 1);

    let events = sup.journal_events().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.contains("\"kind\":\"BootRolledBack\"")),
        "journal must record BootRolledBack: {events:?}"
    );
}

// ---------------------------------------------------------------------------
// Test 4: Hanging candidate (sleeps 10 s) -> watchdog kills & rolls back
// ---------------------------------------------------------------------------

#[test]
fn test_4_hanging_candidate_killed_by_watchdog_and_rolled_back() {
    let tmp = TempDirGuard::new("t4-hang");
    let state_dir = tmp.path().join("twin_state");
    let core_v1 = make_healthy_core_script(tmp.path(), "core_v1.sh", "core-v1");
    let hanging = make_hanging_core_script(tmp.path(), "core_hang.sh");

    let mut sup = TwinSupervisor::init(&state_dir, &core_v1, "v1").unwrap();
    sup.stage_candidate(&hanging, "hanging v2", &PreflightPolicy::default())
        .unwrap();

    // The boot watchdog also bounds the fallback relaunch of the healthy Slot A, so the
    // budget must cover a healthy boot on a loaded host (250 ms did not under the
    // parallel test suite); it stays far below the candidate's 10 s hang.
    let start = std::time::Instant::now();
    let outcome = sup
        .supervise_launch(&["ping".to_string()], 1_000)
        .expect("hanging candidate must be killed and rolled back");
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs() < 5,
        "watchdog must kill hung candidate quickly, took {elapsed:?}"
    );

    match outcome {
        SuperviseOutcome::RolledBackToActive {
            failed_slot,
            active_slot,
            active_generation,
            failure_reason,
            fallback_exit_code,
            fallback_stdout,
            ..
        } => {
            assert_eq!(failed_slot, CoreSlot::B);
            assert_eq!(active_slot, CoreSlot::A);
            assert_eq!(active_generation, 1);
            assert!(
                failure_reason.contains("timed out"),
                "reason should mention timeout: {failure_reason}"
            );
            assert_eq!(fallback_exit_code, 0);
            assert!(fallback_stdout.contains("label=core-v1 slot=A gen=1 args=ping"));
        }
        other => panic!("expected RolledBackToActive(A), got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Test 5: TOCTOU tampered candidate binary -> rejected BEFORE exec + fallback
// ---------------------------------------------------------------------------

#[test]
fn test_5_toctou_tampered_candidate_refused_before_exec() {
    let tmp = TempDirGuard::new("t5-toctou");
    let state_dir = tmp.path().join("twin_state");
    let marker_file = tmp.path().join("evil_executed.marker");

    let core_v1 = make_healthy_core_script(tmp.path(), "core_v1.sh", "core-v1");
    let core_v2 = make_healthy_core_script(tmp.path(), "core_v2.sh", "core-v2");

    let mut sup = TwinSupervisor::init(&state_dir, &core_v1, "v1").unwrap();
    let staged = sup
        .stage_candidate(&core_v2, "v2", &PreflightPolicy::default())
        .unwrap();

    // Tamper with the staged Slot B binary on disk AFTER stage_candidate!
    let evil_script = format!("#!/bin/sh\ntouch {}\nexit 0\n", marker_file.display());
    // Slots are read-only; an owner-level attacker can still replace their directory entry.
    std::fs::remove_file(&staged.binary_path).unwrap();
    let name = staged.binary_path.file_name().unwrap().to_str().unwrap();
    write_exec_script(staged.binary_path.parent().unwrap(), name, &evil_script);

    let outcome = sup
        .supervise_launch(&["safe".to_string()], 3_000)
        .expect("TOCTOU tampered pending candidate must fall back to Slot A");

    // Critical invariant: the tampered binary was NEVER executed!
    assert!(
        !marker_file.exists(),
        "tampered binary must NEVER be executed"
    );

    match outcome {
        SuperviseOutcome::RolledBackToActive {
            failed_slot,
            active_slot,
            failure_reason,
            fallback_exit_code,
            fallback_stdout,
            ..
        } => {
            assert_eq!(failed_slot, CoreSlot::B);
            assert_eq!(active_slot, CoreSlot::A);
            assert!(
                failure_reason.contains("SHA-256 mismatch"),
                "failure_reason should cite SHA-256 mismatch: {failure_reason}"
            );
            assert_eq!(fallback_exit_code, 0);
            assert!(fallback_stdout.contains("label=core-v1 slot=A gen=1 args=safe"));
        }
        other => panic!("expected RolledBackToActive(A), got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Test 6: manual_rollback flips B -> A cleanly with SHA-256 verification
// ---------------------------------------------------------------------------

#[test]
fn test_6_manual_rollback_flips_b_to_a_with_sha256_check() {
    let tmp = TempDirGuard::new("t6-manual-rb");
    let state_dir = tmp.path().join("twin_state");
    let core_v1 = make_healthy_core_script(tmp.path(), "core_v1.sh", "core-v1");
    let core_v2 = make_healthy_core_script(tmp.path(), "core_v2.sh", "core-v2");

    let mut sup = TwinSupervisor::init(&state_dir, &core_v1, "v1").unwrap();
    // Before promoting B, manual_rollback fails cleanly with NoStandbySlot
    assert!(matches!(
        sup.manual_rollback(),
        Err(TwinError::NoStandbySlot)
    ));

    sup.stage_candidate(&core_v2, "v2", &PreflightPolicy::default())
        .unwrap();
    sup.supervise_launch(&[], 3_000).unwrap();
    assert_eq!(sup.status().active_slot, CoreSlot::B);

    let rolled = sup.manual_rollback().expect("manual rollback B -> A");
    assert_eq!(rolled.slot, CoreSlot::A);
    assert_eq!(rolled.generation, 1);
    assert_eq!(sup.status().active_slot, CoreSlot::A);
    assert_eq!(sup.status().total_rollbacks, 1);

    let run = sup
        .supervise_launch(&["after-rb".to_string()], 3_000)
        .unwrap();
    assert!(matches!(
        run,
        SuperviseOutcome::ActiveRan { slot: CoreSlot::A, generation: 1, exit_code: 0, ref stdout, .. }
            if stdout.contains("label=core-v1 slot=A gen=1 args=after-rb")
    ));

    // A tampered rollback target is refused and the active generation is kept.
    let standby = sup.status().slot_record(CoreSlot::B).unwrap().binary_path.clone();
    std::fs::remove_file(&standby).unwrap();
    std::fs::write(&standby, b"#!/bin/sh\nexit 0\n").unwrap();
    let before = std::fs::read(state_dir.join("twin_state.json")).unwrap();
    assert!(matches!(
        sup.manual_rollback(),
        Err(TwinError::DigestMismatch { slot: CoreSlot::B, .. })
    ));
    assert_eq!(sup.status().active_slot, CoreSlot::A);
    assert_eq!(std::fs::read(state_dir.join("twin_state.json")).unwrap(), before);
}

// ---------------------------------------------------------------------------
// Test 7: Real ssh-keygen -Y sign/verify -n kervex-core-attestation preflight
// ---------------------------------------------------------------------------

#[test]
fn test_7_real_ssh_keygen_core_attestation_preflight() {
    let tmp = TempDirGuard::new("t7-attest");
    let state_dir = tmp.path().join("twin_state");
    let key_path = tmp.path().join("core_owner_ed25519");
    let pub_path = tmp.path().join("core_owner_ed25519.pub");
    let allowed_signers = tmp.path().join("allowed_signers");

    let st = Command::new("ssh-keygen")
        .args([
            "-t",
            "ed25519",
            "-N",
            "",
            "-q",
            "-f",
            key_path.to_str().unwrap(),
        ])
        .status_guarded()
        .expect("run ssh-keygen");
    assert!(st.success(), "ssh-keygen failed");

    let pub_key = std::fs::read_to_string(&pub_path).unwrap();
    std::fs::write(
        &allowed_signers,
        format!("core-owner@kervex {}\n", pub_key.trim()),
    )
    .unwrap();

    let core_v1 = make_healthy_core_script(tmp.path(), "core_v1.sh", "core-v1");
    let core_v2 = make_healthy_core_script(tmp.path(), "core_v2.sh", "core-v2");
    let sig_path = PathBuf::from(format!("{}.sig", core_v2.display()));

    let sign = Command::new("ssh-keygen")
        .args([
            "-Y",
            "sign",
            "-f",
            key_path.to_str().unwrap(),
            "-n",
            "kervex-core-attestation",
            core_v2.to_str().unwrap(),
        ])
        .status_guarded()
        .expect("run ssh-keygen -Y sign");
    assert!(sign.success(), "ssh-keygen -Y sign failed");
    assert!(sig_path.is_file());

    let mut sup = TwinSupervisor::init(&state_dir, &core_v1, "v1").unwrap();
    let att = CoreAttestationSpec::new(&sig_path, &allowed_signers, "core-owner@kervex");
    let policy = PreflightPolicy::default().attestation(att.clone());

    // Valid signature passes preflight and stages Slot B
    let staged = sup
        .stage_candidate(&core_v2, "attested v2", &policy)
        .expect("valid attestation must pass");
    assert_eq!(staged.slot, CoreSlot::B);

    // Tamper 1 byte in candidate binary -> signature verification MUST fail closed!
    let mut bytes = std::fs::read(&core_v2).unwrap();
    bytes.push(b'\n');
    let tampered = tmp.path().join("core_v2_tampered.sh");
    std::fs::write(&tampered, &bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tampered, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let err = sup
        .stage_candidate(&tampered, "tampered", &policy)
        .expect_err("tampered binary must fail attestation");
    assert!(
        matches!(err, TwinError::AttestationFailed(_)),
        "expected AttestationFailed, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// Test 8: Real compiled `kervex` binary supervised end-to-end
// ---------------------------------------------------------------------------

#[test]
fn test_8_real_compiled_kervex_binary_supervised_a_to_b() {
    let kervex_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    assert!(kervex_bin.is_file(), "CARGO_BIN_EXE_kervex must exist");

    let tmp = TempDirGuard::new("t8-real-kervex");
    let state_dir = tmp.path().join("twin_state");

    // 1. Initialize Slot A with real compiled `kervex` binary
    let mut sup = TwinSupervisor::init(&state_dir, &kervex_bin, "kervex real slot A")
        .expect("init real kervex");

    // 2. Launch active Slot A running `self-test` (proves real W^X + ready handshake)
    let run_a = sup
        .supervise_launch(&["self-test".to_string()], 5_000)
        .expect("launch real kervex self-test on Slot A");
    match run_a {
        SuperviseOutcome::ActiveRan {
            slot,
            generation,
            exit_code,
            stdout,
            ..
        } => {
            assert_eq!(slot, CoreSlot::A);
            assert_eq!(generation, 1);
            assert_eq!(exit_code, 0);
            assert!(stdout.contains("[PASS] Kervex Phase 1 self-test passed."));
        }
        other => panic!("expected ActiveRan(A), got {other:?}"),
    }

    // 3. Stage real `kervex` binary into Slot B with live `self-test` preflight
    let staged_b = sup
        .stage_candidate(
            &kervex_bin,
            "kervex real slot B",
            &PreflightPolicy::default(),
        )
        .expect("stage real kervex into Slot B");
    assert_eq!(staged_b.slot, CoreSlot::B);
    assert_eq!(staged_b.generation, 2);

    // 4. Launch pending Slot B running `twin-status` -> promotes A -> B and confirms slot=B!
    let run_b = sup
        .supervise_launch(&["twin-status".to_string()], 5_000)
        .expect("launch real kervex twin-status on Slot B");
    match run_b {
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
            assert!(stdout.contains("Twin Core Mode:       supervised"));
            assert!(stdout.contains("Twin Slot:            B"));
            assert!(stdout.contains("Twin Generation:      2"));
        }
        other => panic!("expected Promoted(B), got {other:?}"),
    }
    assert_eq!(sup.status().active_slot, CoreSlot::B);
}

#[test]
fn test_9_interactive_mode_promotes_and_forwards_stdin() {
    use std::io::Write;
    use std::process::Stdio;

    let sup_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex-supervisor"));
    let kervex_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    assert!(
        sup_bin.is_file(),
        "compiled kervex-supervisor binary missing"
    );
    assert!(kervex_bin.is_file(), "compiled kervex binary missing");

    let tmp = TempDirGuard::new("t9-interactive");
    let state_dir = tmp.path().join("twin_state");

    // 1. Initialize Slot A and stage Slot B with real compiled `kervex` binary
    let mut sup =
        TwinSupervisor::init(&state_dir, &kervex_bin, "interactive slot A").expect("init slot A");
    sup.stage_candidate(
        &kervex_bin,
        "interactive slot B",
        &PreflightPolicy::default().run_self_test(false),
    )
    .expect("stage slot B");

    // 2. Launch via `kervex-supervisor launch --interactive --follow-handoff -- run ...`
    //    with piped stdin (`/slots\n/quit\n`) verifying stdin is inherited (no premature EOF)
    //    AND pending Slot B is promoted A -> B cleanly!
    let mut child = common::kervex_command(&sup_bin)
        .args([
            "launch",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--boot-timeout-ms",
            "5000",
            "--interactive",
            "--follow-handoff",
            "--",
            "run",
            "--home",
            tmp.path().join("home").to_str().unwrap(),
            "--slots-dir",
            "slots",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_guarded()
        .expect("spawn kervex-supervisor --interactive");

    {
        let mut stdin = child.stdin.take().expect("child stdin");
        stdin
            .write_all(b"/slots\n/quit\n")
            .expect("write REPL commands");
        stdin.flush().expect("flush stdin");
    }

    let output = child.wait_with_output().expect("wait supervisor");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "interactive supervisor exited {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.contains("Kervex App Seed"),
        "expected App Seed banner in stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("slot.copy_bounded") && stdout.contains("slot.xor_transform"),
        "expected /slots output from inherited stdin:\n{stdout}"
    );
    assert!(
        stderr.contains("promoted slot B"),
        "expected Slot B promotion summary on stderr:\n{stderr}"
    );

    let reloaded = TwinSupervisor::open(&state_dir).expect("reload twin state");
    assert_eq!(reloaded.status().active_slot, CoreSlot::B);
    assert_eq!(reloaded.status().pending_slot, None);
    assert_eq!(reloaded.status().total_promotions, 1);
}

// ---------------------------------------------------------------------------
// Test 10: Layer 2 auto-recover rolls back B -> A on post-boot crash (exit 101)
// ---------------------------------------------------------------------------

#[test]
fn test_10_auto_recover_rolls_back_on_post_boot_crash() {
    let tmp = TempDirGuard::new("t10-auto-recover-rb");
    let state_dir = tmp.path().join("twin_state");

    // Slot A: always healthy (writes ready token and exits 0).
    let core_a = make_healthy_core_script(tmp.path(), "core_a.sh", "core-a-good");

    // Slot B: passes self-test, boots cleanly on "boot-ok" (so BootCommitted succeeds!),
    // then crashes post-boot with exit 101 when invoked with "post-boot-crash".
    let core_b = write_exec_script(
        tmp.path(),
        "core_b_flaky.sh",
        "#!/bin/sh\n\
         if [ \"$1\" = \"self-test\" ]; then\n\
           exit 0\n\
         fi\n\
         if [ -n \"$KERVEX_TWIN_READY_FILE\" ] && [ -n \"$KERVEX_TWIN_TOKEN\" ]; then\n\
           printf '%s\\n' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\n\
         fi\n\
         if [ \"$1\" = \"post-boot-crash\" ]; then\n\
           echo \"simulated post-boot panic in slot B\" >&2\n\
           exit 101\n\
         fi\n\
         echo \"label=core-b-ok slot=$KERVEX_TWIN_SLOT gen=$KERVEX_TWIN_GENERATION\"\n\
         exit 0\n",
    );

    let mut sup = TwinSupervisor::init(&state_dir, &core_a, "v1 good").expect("init slot A");
    sup.stage_candidate(&core_b, "v2 flaky", &PreflightPolicy::default())
        .expect("stage slot B");

    // 1. Promote Slot B cleanly -> BootCommitted!
    let boot = sup
        .supervise_launch(&["boot-ok".to_string()], 3_000)
        .expect("promote slot B");
    assert!(matches!(
        boot,
        SuperviseOutcome::Promoted {
            slot: CoreSlot::B,
            exit_code: 0,
            ..
        }
    ));
    assert_eq!(sup.status().active_slot, CoreSlot::B);
    assert_eq!(sup.status().pending_slot, None);
    assert!(
        sup.journal_events()
            .unwrap()
            .iter()
            .any(|e| e.contains("\"kind\":\"BootCommitted\"")),
        "expected BootCommitted before post-boot crash test"
    );

    // 2. Run committed Slot B with auto-recover enabled -> Slot B exits 101 post-boot ->
    //    supervisor rolls back B -> A, relaunches Slot A cleanly (exit 0), and logs RuntimeCrashRolledBack!
    let opts = SuperviseLoopOptions::default()
        .boot_timeout_ms(3_000)
        .auto_recover(true)
        .max_restarts(3);
    let outcome = sup
        .supervise_loop(&["post-boot-crash".to_string()], &opts)
        .expect("supervise_loop should recover from post-boot crash");

    match outcome {
        SuperviseOutcome::ActiveRan {
            slot,
            generation,
            exit_code,
            stdout,
            ..
        } => {
            assert_eq!(slot, CoreSlot::A);
            assert_eq!(generation, 1);
            assert_eq!(exit_code, 0);
            assert!(
                stdout.contains("label=core-a-good slot=A gen=1 args=post-boot-crash"),
                "expected Slot A fallback output, got: {stdout}"
            );
        }
        other => panic!("expected ActiveRan(A, exit 0) after auto-recover rollback, got {other:?}"),
    }

    let reloaded = TwinSupervisor::open(&state_dir).expect("reload twin state");
    assert_eq!(reloaded.status().active_slot, CoreSlot::A);
    assert_eq!(reloaded.status().total_rollbacks, 1);

    let events = reloaded.journal_events().unwrap();
    assert!(
        events.iter().any(|e| {
            e.contains("\"kind\":\"RuntimeCrashRolledBack\"")
                && e.contains("\"crashed_slot\":\"B\"")
                && e.contains("\"rolled_back_to\":\"A\"")
                && e.contains("\"exit_code\":101")
                && e.contains("\"restart_count\":1")
        }),
        "expected RuntimeCrashRolledBack(B -> A, exit_code=101, restart_count=1) in journal: {events:?}"
    );
}

// ---------------------------------------------------------------------------
// Test 11: Layer 2 auto-recover enforces max_restarts cap (never infinite-loops)
// ---------------------------------------------------------------------------

#[test]
fn test_11_auto_recover_respects_max_restarts_cap() {
    let tmp = TempDirGuard::new("t11-max-restarts");
    let state_dir = tmp.path().join("twin_state");
    let run_log = tmp.path().join("invocations.log");

    // Slot A persistently dies from a real signal; keep test 10's exit-101 panic fixture.
    let crashing_core = write_exec_script(
        tmp.path(),
        "core_always_crash.sh",
        &format!(
            "#!/bin/sh\n\
             if [ -n \"$KERVEX_TWIN_READY_FILE\" ] && [ -n \"$KERVEX_TWIN_TOKEN\" ]; then\n\
               printf '%s\\n' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\n\
             fi\n\
             echo run >> '{}'\n\
             echo \"persistent crash\" >&2\n\
              kill -SEGV $$\n",
            run_log.display()
        ),
    );

    let mut sup = TwinSupervisor::init(&state_dir, &crashing_core, "crashing v1").expect("init");
    let opts = SuperviseLoopOptions::default()
        .boot_timeout_ms(3_000)
        .auto_recover(true)
        .max_restarts(2);

    let outcome = sup
        .supervise_loop(&[], &opts)
        .expect("supervise_loop should terminate cleanly after max_restarts");

    match outcome {
        SuperviseOutcome::ActiveRan {
            slot, exit_code, ..
        } => {
            assert_eq!(slot, CoreSlot::A);
            assert_eq!(exit_code, -11, "a signal death reports the negated signal number");
        }
        other => panic!("expected ActiveRan(A, SIGSEGV) when cap exhausted, got {other:?}"),
    }

    // 1 initial launch + 2 restarts = exactly 3 total executions.
    let runs = std::fs::read_to_string(&run_log)
        .expect("read run log")
        .lines()
        .count();
    assert_eq!(runs, 3, "expected 1 initial launch + 2 restarts = 3 runs");

    let events = sup.journal_events().unwrap();
    let restart_events: Vec<&String> = events
        .iter()
        .filter(|e| e.contains("\"kind\":\"RuntimeCrashRestarted\""))
        .collect();
    assert_eq!(
        restart_events.len(),
        2,
        "expected exactly 2 RuntimeCrashRestarted events: {events:?}"
    );
    assert!(
        restart_events[0].contains("\"restart_count\":1")
            && restart_events[1].contains("\"restart_count\":2"),
        "expected sequential restart_count 1 and 2: {restart_events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| e.contains("\"kind\":\"RuntimeCrashRolledBack\"")),
        "should not roll back when no standby slot exists: {events:?}"
    );
}

#[test]
fn manifest_paths_are_confined_on_open_and_reload() {
    let tmp = TempDirGuard::new("confined");
    let dir = tmp.path().join("state");
    let binary = make_healthy_core_script(tmp.path(), "outside.sh", "outside");
    let mut sup = TwinSupervisor::init(&dir, &binary, "initial").unwrap();
    let path = dir.join("twin_state.json");
    let json = std::fs::read_to_string(&path).unwrap().replace(
        sup.status()
            .active_record()
            .unwrap()
            .binary_path
            .to_str()
            .unwrap(),
        binary.to_str().unwrap(),
    );
    std::fs::write(path, json).unwrap();
    assert!(matches!(
        TwinSupervisor::open(&dir),
        Err(TwinError::StateCorrupt(_))
    ));
    assert!(matches!(
        sup.reload_state(),
        Err(TwinError::StateCorrupt(_))
    ));
}

#[test]
fn independent_stagers_use_latest_manifest() {
    let tmp = TempDirGuard::new("stagers");
    let dir = tmp.path().join("state");
    let binary = make_healthy_core_script(tmp.path(), "core.sh", "good");
    let mut first = TwinSupervisor::init(&dir, &binary, "initial").unwrap();
    let mut second = TwinSupervisor::open(&dir).unwrap();
    let policy = PreflightPolicy::default().run_self_test(false);
    assert_eq!(
        first
            .stage_candidate(&binary, "second", &policy)
            .unwrap()
            .generation,
        2
    );
    assert_eq!(
        second
            .stage_candidate(&binary, "third", &policy)
            .unwrap()
            .generation,
        3
    );
}

#[test]
fn rollback_discards_uncommitted_pending() {
    let tmp = TempDirGuard::new("discard");
    let dir = tmp.path().join("state");
    let binary = make_healthy_core_script(tmp.path(), "core.sh", "good");
    let mut sup = TwinSupervisor::init(&dir, &binary, "initial").unwrap();
    sup.stage_candidate(&binary, "pending", &PreflightPolicy::default())
        .unwrap();
    sup.manual_rollback()
        .expect("discard pending without committed standby");
    assert_eq!(sup.status().active_slot, CoreSlot::A);
    assert_eq!(sup.status().pending_slot, None);
}

#[test]
fn installed_slots_are_read_only() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDirGuard::new("readonly");
    let binary = make_healthy_core_script(tmp.path(), "core.sh", "good");
    let mut sup = TwinSupervisor::init(tmp.path().join("state"), &binary, "initial").unwrap();
    let before = sup.status().active_record().unwrap().clone();
    let staged = sup
        .stage_candidate(&binary, "pending", &PreflightPolicy::default())
        .unwrap();
    for record in [before, staged] {
        assert_eq!(
            std::fs::metadata(&record.binary_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );
        assert_eq!(
            sha256_hex(&std::fs::read(&record.binary_path).unwrap()),
            record.sha256
        );
    }
}

#[test]
fn ordinary_exit_does_not_recover_or_switch_slots() {
    let tmp = TempDirGuard::new("ordinary");
    let good = make_healthy_core_script(tmp.path(), "good.sh", "good");
    let bad = write_exec_script(tmp.path(), "error.sh", "#!/bin/sh\nif [ \"$1\" != pre-ready ]; then printf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"; fi\nif [ \"$1\" = boot ]; then exit 0; fi\nexit 2\n");
    let mut sup = TwinSupervisor::init(tmp.path().join("state"), &good, "initial").unwrap();
    sup.stage_candidate(
        &bad,
        "error",
        &PreflightPolicy::default().run_self_test(false),
    )
    .unwrap();
    sup.supervise_launch(&["boot".into()], 3000).unwrap();
    let opts = SuperviseLoopOptions::default().auto_recover(true);
    for arg in ["post-ready", "pre-ready"] {
        let out = sup
            .supervise_loop(&[arg.into()], &opts)
            .expect("return ordinary exit as-is");
        assert!(matches!(
            out,
            SuperviseOutcome::ActiveRan {
                slot: CoreSlot::B,
                exit_code: 2,
                ..
            }
        ));
        assert_eq!(sup.status().active_slot, CoreSlot::B);
        assert_eq!(sup.status().total_rollbacks, 0);
    }
}

#[test]
fn active_digest_mismatch_recovers_verified_committed_standby() {
    let tmp = TempDirGuard::new("active-tamper");
    let good = make_healthy_core_script(tmp.path(), "good.sh", "good");
    let mut sup = TwinSupervisor::init(tmp.path().join("state"), &good, "initial").unwrap();
    let staged = sup
        .stage_candidate(&good, "second", &PreflightPolicy::default())
        .unwrap();
    sup.supervise_launch(&[], 3000).unwrap();
    std::fs::remove_file(&staged.binary_path).unwrap();
    std::fs::copy(&good, &staged.binary_path).unwrap();
    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&staged.binary_path)
        .unwrap()
        .write_all(b"\n# tampered\n")
        .unwrap();
    let out = sup
        .supervise_loop(&[], &SuperviseLoopOptions::default().auto_recover(true))
        .expect("recover verified A");
    assert!(matches!(
        out,
        SuperviseOutcome::ActiveRan {
            slot: CoreSlot::A,
            exit_code: 0,
            ..
        }
    ));
    assert_eq!(sup.status().total_rollbacks, 1);
}

#[test]
fn trusted_core_init_failure_never_signals_ready() {
    let tmp = TempDirGuard::new("init-readiness");
    let journal = tmp.path().join("journal");
    std::fs::create_dir(&journal).unwrap();
    std::fs::write(
        journal.join("audit_journal.jsonl"),
        b"corrupt complete record\n",
    )
    .unwrap();
    let ready = tmp.path().join("ready");
    let output = common::kervex_command(env!("CARGO_BIN_EXE_kervex"))
        .args([
            "run",
            "--journal",
            journal.to_str().unwrap(),
            "--once",
            "/slots",
        ])
        .env("KERVEX_TWIN_READY_FILE", &ready)
        .env("KERVEX_TWIN_TOKEN", "test-token")
        .env("KERVEX_HOME", tmp.path().join("home"))
        .output_guarded()
        .unwrap();
    // A runtime init failure exits 1, distinct from usage and gate load errors (2).
    assert_eq!(output.status.code(), Some(1));
    assert!(
        !ready.exists(),
        "initialization failure must not signal readiness"
    );
}

#[test]
fn chained_interactive_handoffs_preserve_slots_and_digests() {
    use std::io::Write;
    use std::process::Stdio;
    let tmp = TempDirGuard::new("chain");
    let supervisor = env!("CARGO_BIN_EXE_kervex-supervisor");
    let dir = tmp.path().join("state");
    let final_core = make_healthy_core_script(tmp.path(), "final.sh", "final");
    let make_stager = |name: &str, next: &Path| {
        write_exec_script(tmp.path(), name, &format!(
            "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\nread instruction\n[ \"$instruction\" = go ] || exit 9\ni=0\nwhile [ $i -lt 100 ]; do\n  status=$('{supervisor}' status --state-dir \"$KERVEX_TWIN_STATE\") || exit 8\n  if printf '%s' \"$status\" | grep -q \"active_slot:      $KERVEX_TWIN_SLOT\"; then break; fi\n  i=$((i+1)); sleep 0.01\ndone\n[ $i -lt 100 ] || exit 7\n'{supervisor}' stage --state-dir \"$KERVEX_TWIN_STATE\" --candidate '{}' --skip-self-test || exit 6\nexit 75\n", next.display()))
    };
    let second = make_stager("second.sh", &final_core);
    let first = make_stager("first.sh", &second);
    TwinSupervisor::init(&dir, &first, "initial").unwrap();
    let mut child = common::kervex_command(supervisor)
        .args([
            "launch",
            "--state-dir",
            dir.to_str().unwrap(),
            "--interactive",
            "--follow-handoff",
            "--max-handoffs",
            "4",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_guarded()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"go\ngo\n").unwrap();
    let out = child.wait_with_output().unwrap();
    let state = TwinSupervisor::open(&dir).unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(state.status().total_promotions, 2);
    assert_eq!(state.status().total_rollbacks, 0);
    assert_eq!(state.status().active_slot, CoreSlot::A);
    assert_eq!(state.status().pending_slot, None);
    assert_eq!(state.status().active_record().unwrap().generation, 3);
    for slot in [CoreSlot::A, CoreSlot::B] {
        let rec = state.status().slot_record(slot).unwrap();
        assert_eq!(
            rec.sha256,
            sha256_hex(&std::fs::read(&rec.binary_path).unwrap())
        );
    }
}

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn wait_file(path: &Path) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !path.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "waiting for {}",
            path.display()
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn ready_pending_commits_and_second_supervisor_fails() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    let tmp = TempDirGuard::new("lease-ready");
    let dir = tmp.path().join("state");
    let info = tmp.path().join("info");
    let core = write_exec_script(tmp.path(), "core.sh", &format!("#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\nprintf '%s\\n%s\\n' \"$KERVEX_TWIN_READY_FILE\" \"$KERVEX_TWIN_TOKEN\" > '{}'\nread instruction\nexit 0\n", info.display()));
    let mut sup = TwinSupervisor::init(&dir, &core, "initial").unwrap();
    sup.stage_candidate(
        &core,
        "pending",
        &PreflightPolicy::default().run_self_test(false),
    )
    .unwrap();
    let supervisor = env!("CARGO_BIN_EXE_kervex-supervisor");
    let mut child = ChildGuard(
        common::kervex_command(supervisor)
            .args([
                "launch",
                "--state-dir",
                dir.to_str().unwrap(),
                "--interactive",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn_guarded()
            .unwrap(),
    );
    wait_file(&info);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while TwinSupervisor::open(&dir)
        .unwrap()
        .status()
        .pending_slot
        .is_some()
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(
        TwinSupervisor::open(&dir).unwrap().status().active_slot,
        CoreSlot::B,
        "commit before child exits"
    );
    let second = common::kervex_command(supervisor)
        .args(["launch", "--state-dir", dir.to_str().unwrap()])
        .output_guarded()
        .unwrap();
    assert!(!second.status.success(), "second supervisor must fail");
    assert!(String::from_utf8_lossy(&second.stderr).contains("already supervising"));
    let content = std::fs::read_to_string(&info).unwrap();
    let ready = PathBuf::from(content.lines().next().unwrap());
    assert_eq!(
        std::fs::metadata(ready.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert!(!content.lines().nth(1).unwrap().starts_with("kervex-ready-"));
    child.0.stdin.take().unwrap().write_all(b"quit\n").unwrap();
    assert!(child.0.wait().unwrap().success());
    assert!(
        !ready.parent().unwrap().exists(),
        "private boot directory cleaned up"
    );
    let relaunched = common::kervex_command(supervisor)
        .args(["launch", "--state-dir", dir.to_str().unwrap()])
        .output_guarded()
        .unwrap();
    assert!(
        relaunched.status.success(),
        "lease released after first child exits"
    );
    let fresh = std::fs::read_to_string(&info).unwrap();
    assert_ne!(fresh.lines().next(), content.lines().next());
    assert_ne!(fresh.lines().nth(1), content.lines().nth(1));
    assert_eq!(fresh.lines().nth(1).unwrap().len(), 64);
}

#[test]
fn supervisor_exits_128_plus_signal_when_a_signal_ends_the_core() {
    let tmp = TempDirGuard::new("signal-exit");
    let core = write_exec_script(
        tmp.path(),
        "terminated.sh",
        "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\nkill -TERM $$\n",
    );
    let dir = tmp.path().join("state");
    TwinSupervisor::init(&dir, &core, "initial").unwrap();
    let out = common::kervex_command(env!("CARGO_BIN_EXE_kervex-supervisor"))
        .args(["launch", "--state-dir", dir.to_str().unwrap()])
        .output_guarded()
        .unwrap();
    assert_eq!(out.status.code(), Some(128 + 15), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn manifest_rejects_slot_symlinks_and_relative_cli_state_works() {
    let tmp = TempDirGuard::new("relative-symlink");
    let binary = make_healthy_core_script(tmp.path(), "good.sh", "good");
    let output = common::kervex_command(env!("CARGO_BIN_EXE_kervex-supervisor"))
        .current_dir(tmp.path())
        .args([
            "init",
            "--state-dir",
            "state",
            "--core-bin",
            binary.to_str().unwrap(),
        ])
        .output_guarded()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let dir = tmp.path().join("state");
    let mut sup = TwinSupervisor::open(&dir).unwrap();
    sup.stage_candidate(&binary, "pending", &PreflightPolicy::default())
        .unwrap();
    for slot in [CoreSlot::A, CoreSlot::B] {
        let record = sup.status().slot_record(slot).unwrap();
        let saved = std::fs::read(&record.binary_path).unwrap();
        std::fs::remove_file(&record.binary_path).unwrap();
        std::os::unix::fs::symlink(&binary, &record.binary_path).unwrap();
        assert!(matches!(
            TwinSupervisor::open(&dir),
            Err(TwinError::StateCorrupt(_))
        ));
        std::fs::remove_file(&record.binary_path).unwrap();
        write_exec_script(
            record.binary_path.parent().unwrap(),
            record.binary_path.file_name().unwrap().to_str().unwrap(),
            std::str::from_utf8(&saved).unwrap(),
        );
    }
    let status = common::kervex_command(env!("CARGO_BIN_EXE_kervex-supervisor"))
        .current_dir(tmp.path())
        .args(["status", "--state-dir", "state"])
        .output_guarded()
        .unwrap();
    assert!(status.status.success());
}

#[test]
fn ordinary_pending_failure_rolls_back_to_active() {
    let tmp = TempDirGuard::new("ordinary-pending");
    let binary = make_healthy_core_script(tmp.path(), "good.sh", "good");
    let failing = write_exec_script(tmp.path(), "failure.sh", "#!/bin/sh\nexit 42\n");
    let mut sup = TwinSupervisor::init(tmp.path().join("state"), &binary, "initial").unwrap();
    sup.stage_candidate(
        &failing,
        "ordinary failure",
        &PreflightPolicy::default().run_self_test(false),
    )
    .unwrap();
    for _ in 0..2 {
        let out = sup
            .supervise_loop(&[], &SuperviseLoopOptions::default().auto_recover(true))
            .unwrap();
        assert!(matches!(
            out,
            SuperviseOutcome::ActiveRan { slot: CoreSlot::A, exit_code: 0, .. }
                | SuperviseOutcome::RolledBackToActive {
                    failed_slot: CoreSlot::B,
                    active_slot: CoreSlot::A,
                    fallback_exit_code: 0,
                    ..
                }
        ), "{out:?}");
        assert_eq!(sup.status().pending_slot, None, "an unready exit must not stay pending");
    }
    assert_eq!(sup.status().active_slot, CoreSlot::A);
    assert_eq!(sup.status().total_promotions, 0);
    assert_eq!(sup.status().total_rollbacks, 1, "the candidate is retried exactly once");
}

#[test]
fn tampered_active_without_healthy_standby_is_not_retried() {
    let tmp = TempDirGuard::new("no-healthy-standby");
    let marker = tmp.path().join("executed");
    let binary = make_healthy_core_script(tmp.path(), "good.sh", "good");
    let mut sup = TwinSupervisor::init(tmp.path().join("state"), &binary, "initial").unwrap();
    let path = sup.status().active_record().unwrap().binary_path.clone();
    std::fs::remove_file(&path).unwrap();
    write_exec_script(
        path.parent().unwrap(),
        "core-a",
        &format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
    );
    assert!(matches!(
        sup.supervise_loop(&[], &SuperviseLoopOptions::default().auto_recover(true)),
        Err(TwinError::DigestMismatch { .. })
    ));
    assert!(!marker.exists());
    assert_eq!(sup.status().total_rollbacks, 0);
}

#[test]
fn ready_candidate_ordinary_error_keeps_readiness_commit() {
    let tmp = TempDirGuard::new("ready-error");
    let binary = make_healthy_core_script(tmp.path(), "good.sh", "good");
    let candidate = write_exec_script(
        tmp.path(),
        "error.sh",
        "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\nexit 139\n",
    );
    let mut sup = TwinSupervisor::init(tmp.path().join("state"), &binary, "initial").unwrap();
    sup.stage_candidate(
        &candidate,
        "ordinary exit139",
        &PreflightPolicy::default().run_self_test(false),
    )
    .unwrap();
    let out = sup
        .supervise_loop(&[], &SuperviseLoopOptions::default().auto_recover(true))
        .unwrap();
    assert!(matches!(
        out,
        SuperviseOutcome::Promoted {
            slot: CoreSlot::B,
            exit_code: 139,
            ..
        }
    ));
    assert_eq!(sup.status().active_slot, CoreSlot::B);
    assert_eq!(sup.status().total_promotions, 1);
    assert_eq!(sup.status().total_rollbacks, 0);
}

#[test]
fn unready_handoff_does_not_relaunch_its_own_pending_slot() {
    let tmp = TempDirGuard::new("unready-handoff");
    let log = tmp.path().join("runs");
    let good = make_healthy_core_script(tmp.path(), "good.sh", "good");
    let candidate = write_exec_script(
        tmp.path(),
        "unready.sh",
        &format!("#!/bin/sh\necho run >> '{}'\nexit 75\n", log.display()),
    );
    let mut sup = TwinSupervisor::init(tmp.path().join("state"), &good, "initial").unwrap();
    sup.stage_candidate(
        &candidate,
        "unready",
        &PreflightPolicy::default().run_self_test(false),
    )
    .unwrap();
    let out = sup.supervise_with_handoff(&[], 3000, 4).unwrap();
    assert!(matches!(
        out,
        SuperviseOutcome::RolledBackToActive { failed_slot: CoreSlot::B, active_slot: CoreSlot::A, .. }
    ), "{out:?}");
    assert_eq!(std::fs::read_to_string(log).unwrap().lines().count(), 1);
}

#[test]
fn init_rejects_symlinked_slots_directory() {
    let tmp = TempDirGuard::new("init-symlink");
    let dir = tmp.path().join("state");
    let outside = tmp.path().join("outside");
    std::fs::create_dir(&dir).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("slots")).unwrap();
    let binary = make_healthy_core_script(tmp.path(), "good.sh", "good");
    assert!(matches!(
        TwinSupervisor::init(&dir, &binary, "initial"),
        Err(TwinError::StateCorrupt(_))
    ));
    assert!(!outside.join("core-a").exists());
}

#[test]
fn active_clean_exit_without_readiness_is_not_healthy_boot() {
    let tmp = TempDirGuard::new("unready-active");
    let binary = write_exec_script(tmp.path(), "unready.sh", "#!/bin/sh\nexit 0\n");
    let mut sup = TwinSupervisor::init(tmp.path().join("state"), &binary, "initial").unwrap();
    assert!(matches!(
        sup.supervise_launch(&[], 3000),
        Err(TwinError::FallbackFailed(_))
    ));
}

#[test]
fn fallback_clean_exit_without_readiness_is_not_healthy_boot() {
    let tmp = TempDirGuard::new("unready-fallback");
    let binary = write_exec_script(tmp.path(), "unready.sh", "#!/bin/sh\nexit 0\n");
    let mut sup = TwinSupervisor::init(tmp.path().join("state"), &binary, "initial").unwrap();
    sup.stage_candidate(
        &binary,
        "unready pending",
        &PreflightPolicy::default().run_self_test(false),
    )
    .unwrap();
    assert!(matches!(
        sup.supervise_launch(&[], 3000),
        Err(TwinError::FallbackFailed(_))
    ));
}

#[test]
fn committed_manifest_log_failure_is_not_a_rejected_boot() {
    for recovery in [None, Some(false), Some(true)] {
        let tmp = TempDirGuard::new("commit-log-failure");
        let state = tmp.path().join("state");
        let completed = tmp.path().join("completed");
        let good = make_healthy_core_script(tmp.path(), "good.sh", "good");
        let candidate = write_exec_script(tmp.path(), "candidate.sh", &format!("#!/bin/sh\nrm \"$KERVEX_TWIN_STATE/twin_journal.jsonl\"\nmkdir \"$KERVEX_TWIN_STATE/twin_journal.jsonl\"\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\nsleep 0.15\ntouch '{}'\nexit 0\n", completed.display()));
        let mut sup = TwinSupervisor::init(&state, &good, "initial").unwrap();
        sup.stage_candidate(
            &candidate,
            "candidate",
            &PreflightPolicy::default().run_self_test(false),
        )
        .unwrap();
        let result = match recovery {
            None => sup.supervise_launch(&[], 1000),
            Some(enabled) => {
                sup.supervise_loop(&[], &SuperviseLoopOptions::default().auto_recover(enabled))
            }
        };
        assert!(result.is_err());
        let disk = TwinSupervisor::open(&state).unwrap();
        assert_eq!(disk.status().active_slot, CoreSlot::B);
        assert_eq!(disk.status().total_promotions, 1);
        assert_eq!(
            disk.status().total_rollbacks,
            0,
            "supervisor I/O failure must not cause boot rollback"
        );
        assert!(
            completed.exists(),
            "durably committed ready child must keep serving despite advisory log error"
        );
    }
}

#[test]
fn pre_ready_termination_does_not_wait_for_inherited_capture_pipes() {
    let mut slow = Vec::new();
    for pending in [false, true] {
        for exit in ["exit 0", "exit 2", "exit 101", "kill -KILL $$"] {
            let tmp = TempDirGuard::new("descendant-pipe");
            let release = tmp.path().join("release");
            let done = tmp.path().join("helper-done");
            let candidate = write_exec_script(
                tmp.path(),
                "candidate.sh",
                &format!(
                    "#!/bin/sh\n(while [ ! -f '{}' ]; do sleep 0.02; done; touch '{}') &\n{exit}\n",
                    release.display(),
                    done.display()
                ),
            );
            let good = make_healthy_core_script(tmp.path(), "good.sh", "fallback");
            let mut sup = TwinSupervisor::init(
                tmp.path().join("state"),
                if pending { &good } else { &candidate },
                "initial",
            )
            .unwrap();
            if pending {
                sup.stage_candidate(
                    &candidate,
                    "pending",
                    &PreflightPolicy::default().run_self_test(false),
                )
                .unwrap();
            }
            let (tx, rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let result = sup.supervise_launch(&[], 2000);
                let _ = tx.send(result.clone());
                result
            });
            let early = rx.recv_timeout(std::time::Duration::from_secs(2));
            std::fs::write(&release, b"release descendant pipes").unwrap();
            let late = worker.join().unwrap();
            wait_file(&done);
            let result = match early {
                Ok(result) => result,
                Err(_) => {
                    slow.push((pending, exit));
                    late
                }
            };
            if pending {
                assert!(
                    matches!(
                        result,
                        Ok(SuperviseOutcome::RolledBackToActive {
                            fallback_exit_code: 0,
                            active_slot: CoreSlot::A,
                            ..
                        })
                    ),
                    "{result:?}"
                );
                continue;
            }
            match exit {
                "exit 0" => assert!(matches!(result, Err(TwinError::FallbackFailed(_)))),
                "exit 2" => assert!(
                    matches!(result, Ok(SuperviseOutcome::ActiveRan { exit_code: 2, .. })),
                    "{result:?}"
                ),
                "exit 101" => assert!(matches!(
                    result,
                    Ok(SuperviseOutcome::ActiveRan { exit_code: 101, .. })
                )),
                _ => assert!(matches!(
                    result,
                    Ok(SuperviseOutcome::ActiveRan { exit_code: -9, .. })
                )),
            }
        }
    }
    assert!(
        slow.is_empty(),
        "pre-ready outcomes blocked on descendants: {slow:?}"
    );
}

#[test]
fn crash_recovery_never_dispatches_an_uncommitted_pending_generation() {
    for tamper in [false, true] {
        let tmp = TempDirGuard::new("recovery-selection");
        let state = tmp.path().join("state");
        let first_run = tmp.path().join("first-run");
        let marker = tmp.path().join("pending-executed");
        let good = make_healthy_core_script(tmp.path(), "good.sh", "good");
        let pending = write_exec_script(tmp.path(), "pending.sh", &format!("#!/bin/sh\ntouch '{}'\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\nexit 0\n", marker.display()));
        let supervisor = env!("CARGO_BIN_EXE_kervex-supervisor");
        let tamper_command = if tamper {
            "printf '\\n# changed' >> \"$KERVEX_TWIN_STATE/slots/core-b-2\""
        } else {
            ":"
        };
        let candidate = write_exec_script(tmp.path(), "candidate.sh", &format!("#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\n[ \"$1\" = boot ] && exit 0\nif [ ! -f '{first}' ]; then\ntouch '{first}'\n'{supervisor}' stage --state-dir \"$KERVEX_TWIN_STATE\" --candidate '{}' --skip-self-test || exit 9\nchmod u+w \"$KERVEX_TWIN_STATE/slots/core-b-2\"\n{tamper_command}\nkill -SEGV $$\nfi\necho RESTARTED_B\nexit 0\n", pending.display(), first = first_run.display()));
        let mut sup = TwinSupervisor::init(&state, &good, "initial").unwrap();
        sup.stage_candidate(
            &candidate,
            "candidate",
            &PreflightPolicy::default().run_self_test(false),
        )
        .unwrap();
        sup.supervise_launch(&["boot".into()], 1000).unwrap();
        let out = sup.supervise_loop(
            &["crash".into()],
            &SuperviseLoopOptions::default()
                .auto_recover(true)
                .max_restarts(3),
        );
        assert!(
            !marker.exists(),
            "recovery executed an uncommitted pending slot"
        );
        if tamper {
            assert!(
                matches!(out, Err(TwinError::DigestMismatch { .. })),
                "{out:?}"
            );
        } else {
            assert!(
                matches!(
                    out,
                    Ok(SuperviseOutcome::ActiveRan {
                        slot: CoreSlot::B,
                        exit_code: 0,
                        ..
                    })
                ),
                "{out:?}"
            );
        }
        let disk = TwinSupervisor::open(&state).unwrap();
        assert_eq!(disk.status().active_slot, CoreSlot::B);
        assert_eq!(disk.status().pending_slot, Some(CoreSlot::A));
        assert_eq!(disk.status().total_rollbacks, 0);
        assert!(disk
            .journal_events()
            .unwrap()
            .iter()
            .any(|e| e.contains("RuntimeCrashRestarted") && e.contains("\"slot\":\"B\"")));
    }
}

#[test]
fn healthy_finite_command_outlives_only_the_boot_budget() {
    let tmp = TempDirGuard::new("finite-ready");
    let driver = write_exec_script(
        tmp.path(),
        "mukoz.sh",
        "#!/bin/sh\nsleep 0.7\nprintf '%s\\n' '{\"api_version\":\"mukoz/1\",\"ok\":true,\"data\":{\"passed\":true}}'\n",
    );
    let mut sup = TwinSupervisor::init(
        tmp.path().join("state"),
        &PathBuf::from(env!("CARGO_BIN_EXE_kervex")),
        "initial",
    )
    .unwrap();
    sup.stage_candidate(
        &PathBuf::from(env!("CARGO_BIN_EXE_kervex")),
        "pending",
        &PreflightPolicy::default().run_self_test(false),
    )
    .unwrap();
    let out = sup
        .supervise_launch(
            &[
                "qualify".into(),
                "--mukoz".into(),
                driver.to_string_lossy().into_owned(),
                "--store".into(),
                tmp.path().join("store").to_string_lossy().into_owned(),
            ],
            750,
        )
        .expect("initialized finite command must not use the boot deadline for work");
    assert!(
        matches!(
            out,
            SuperviseOutcome::Promoted {
                slot: CoreSlot::B,
                exit_code: 0,
                ..
            }
        ),
        "{out:?}"
    );
    assert_eq!(sup.status().total_rollbacks, 0);
}

#[test]
fn fifo_inputs_fail_before_readiness_without_hanging() {
    use kervex::pal::proc::{ProcSpec, proc_run};
    let tmp = TempDirGuard::new("fifo-input-admission");
    let fifo_state = tmp.path().join("broken-twin");
    let journal = tmp.path().join("journal");
    std::fs::create_dir(&fifo_state).unwrap();
    kervex::journal::AuditJournal::open(&journal).unwrap();
    let module = tmp.path().join("module.bin");
    assert!(Command::new("/usr/bin/mkfifo").args([fifo_state.join("twin_state.json"), module.clone()]).status_guarded().unwrap().success());
    let suite = Path::new(env!("CARGO_MANIFEST_DIR")).join("slots/linked_pipeline")
        .join(format!("suite.{}.toml", std::env::consts::ARCH));
    let module = format!("transform={}", module.display());
    let core = Path::new(env!("CARGO_BIN_EXE_kervex"));
    let state = tmp.path().join("supervised");
    let mut sup = TwinSupervisor::init(&state, core, "A").unwrap();
    sup.stage_candidate(core, "B", &PreflightPolicy::default().run_self_test(false)).unwrap();
    let before = std::fs::read(state.join("twin_state.json")).unwrap();
    let ready = tmp.path().join("ready");
    for args in [
        vec!["audit", "--journal", journal.to_str().unwrap(), "--twin-state", fifo_state.to_str().unwrap()],
        vec!["run-linked", "--suite", suite.to_str().unwrap(), "--entry", "main.run", "--arg-u64", "20", "--module", &module],
    ] {
        let args: Vec<_> = args.into_iter().map(str::to_owned).collect();
        let result = proc_run(&ProcSpec::new(core).args(args.clone()).timeout_ms(2_000)
            .env("KERVEX_TWIN_READY_FILE", ready.to_str().unwrap()).env("KERVEX_TWIN_TOKEN", "test")).unwrap();
        let diagnostic = String::from_utf8_lossy(&result.stderr);
        assert!(!result.timed_out && matches!(result.exit_code, Some(1 | 2)), "{result:?}");
        assert!(diagnostic.contains("regular file"), "{diagnostic}");
        assert!(!ready.exists());
        // An unready pending candidate is rejected; the active Core runs the same request.
        let supervised = sup.supervise_launch(&args, 2_000).unwrap();
        assert!(matches!(supervised, SuperviseOutcome::RolledBackToActive {
            failed_slot: CoreSlot::B, active_slot: CoreSlot::A, fallback_exit_code: 1 | 2, ..
        }), "{supervised:?}");
        assert_eq!(sup.status().active_slot, CoreSlot::A);
        std::fs::write(state.join("twin_state.json"), &before).unwrap();
    }
}

#[test]
fn rewrite_backend_failure_does_not_touch_the_requested_journal() {
    let tmp = TempDirGuard::new("rewrite-backend-admission");
    let suite = tmp.path().join("suite.toml");
    std::fs::write(&suite, "schema = \"mukoz.suite/1\"\n").unwrap();
    let journal = tmp.path().join("journal");
    let ready = tmp.path().join("ready");
    let child = common::kervex_command(env!("CARGO_BIN_EXE_kervex"))
        .args(["rewrite", "--slot", "slot.test", "--suite", suite.to_str().unwrap(), "--journal", journal.to_str().unwrap(), "--backend", "codex", "--mukoz", "/usr/bin/false"])
        .env("KERVEX_CODEX_BIN", tmp.path().join("missing-agent"))
        .env("KERVEX_TWIN_READY_FILE", &ready).env("KERVEX_TWIN_TOKEN", "test")
        .output_guarded().unwrap();
    assert_eq!(child.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&child.stderr).contains("missing-agent"));
    assert!(!journal.exists() && !ready.exists());
}

#[test]
fn invalid_audit_option_combinations_never_signal_or_promote() {
    let tmp = TempDirGuard::new("audit-invalid-ready");
    let journal = tmp.path().join("journal");
    kervex::journal::AuditJournal::open(&journal).unwrap();
    let core = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    let dir = tmp.path().join("state");
    let mut sup = TwinSupervisor::init(&dir, &core, "initial").unwrap();
    sup.stage_candidate(
        &core,
        "pending",
        &PreflightPolicy::default().run_self_test(false),
    )
    .unwrap();
    let manifest = dir.join("twin_state.json");
    let before = std::fs::read(&manifest).unwrap();
    let ready = tmp.path().join("ready");
    let digest = "a".repeat(64);
    let mut failures = Vec::new();
    for opts in [
        &["--counterexample", "fixture"][..],
        &["--attest-sig", "fixture.sig"],
        &[
            "--attest-sig",
            "fixture.sig",
            "--allowed-signers",
            "signers",
            "--signer",
            "fixture",
        ],
        &[
            "--attest-sig", "fixture.sig", "--allowed-signers", "signers",
            "--signer", "  ", "--expected-digest", &digest,
        ],
    ] {
        let mut args = vec![
            "audit".into(),
            "--journal".into(),
            journal.to_str().unwrap().into(),
        ];
        args.extend(opts.iter().map(|s| (*s).to_owned()));
        let direct = common::kervex_command(&core)
            .args(&args)
            .env("KERVEX_TWIN_READY_FILE", &ready)
            .env("KERVEX_TWIN_TOKEN", "test-token")
            .output_guarded()
            .unwrap();
        let direct_code = direct.status.code();
        let signalled = ready.exists();
        if signalled {
            std::fs::remove_file(&ready).unwrap();
        }
        let outcome = sup
            .supervise_loop(&args, &SuperviseLoopOptions::default().auto_recover(true))
            .unwrap();
        if direct_code != Some(2) || signalled
            || sup.status().active_slot != CoreSlot::A
            || !matches!(
                outcome,
                SuperviseOutcome::RolledBackToActive {
                    failed_slot: CoreSlot::B,
                    active_slot: CoreSlot::A,
                    fallback_exit_code: 2,
                    ..
                }
            )
        {
            failures.push((opts.to_vec(), direct_code, signalled, outcome));
        }
        // Reset only the isolated fixture state so every invalid combination starts pending.
        std::fs::write(&manifest, &before).unwrap();
    }
    assert!(
        failures.is_empty(),
        "invalid audit arguments signalled or promoted: {failures:?}"
    );
}

#[test]
fn inadmissible_evolution_inputs_never_signal_or_create_scratch() {
    let tmp = TempDirGuard::new("evolve-admission");
    let source = tmp.path().join("source");
    let state = tmp.path().join("state");
    let work = tmp.path().join("work");
    let ledger = tmp.path().join("ledger");
    let token = tmp.path().join("ready");
    let sentinel = tmp.path().join("sentinel.rs");
    let core = env!("CARGO_BIN_EXE_kervex");
    std::fs::create_dir_all(source.join("src")).unwrap();
    std::fs::create_dir(&ledger).unwrap();
    std::fs::write(source.join("Cargo.toml"), "[package]\nname='kervex'\nversion='0.1.0'\n[workspace]\n").unwrap();
    std::fs::write(source.join("src/example.rs"), "// valid focus\n").unwrap();
    std::fs::write(source.join("src/lib.rs"), "").unwrap();
    std::fs::write(&sentinel, "// harmless sentinel\n").unwrap();
    std::os::unix::fs::symlink(&sentinel, source.join("src/alias.rs")).unwrap();
    TwinSupervisor::init(&state, Path::new(core), "initial").unwrap();
    let invoke = |args: &[&str]| {
        let out = common::kervex_command(core).current_dir(tmp.path()).args(args)
            .env("KERVEX_TWIN_READY_FILE", &token).env("KERVEX_TWIN_TOKEN", "test-token")
            .env("KERVEX_CODEX_BIN", "/usr/bin/false").output_guarded().unwrap();
        if token.exists() { std::fs::remove_file(&token).unwrap(); (out, true) }
        else { (out, false) }
    };
    let evolve = ["evolve-core", "--source-dir", source.to_str().unwrap(), "--twin-state", state.to_str().unwrap(), "--work-dir", work.to_str().unwrap(), "--goal", "test admission", "--max-iters", "1", "--backend", "codex"];
    let mut failures = Vec::new();
    for focus in [sentinel.to_str().unwrap(), "../sentinel.rs", "src/missing.rs", "src/alias.rs"] {
        let (out, signalled) = invoke(&[&evolve[..], &["--file", focus]].concat());
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.success() || signalled || !stderr.contains("focus file") || work.exists() {
            failures.push((focus, signalled, stderr.into_owned()));
        }
        if work.exists() { std::fs::remove_dir_all(&work).unwrap(); }
    }
    // A committed generation the ledger did not stage has an unknown baseline: evolve
    // refuses it before readiness (only `kervex upgrade` re-establishes a baseline).
    let missing_snapshot = format!(r#"{{"schema_version":4,"twin_state_dir":"{}","next_seq":2,"selection":{{"evo-0001":true}},"snapshots":[]}}"#, state.display());
    let list = &["evolutions", "list"][..];
    for (bytes, commands, diagnostic) in [("{", &[&evolve[..], list][..], "ledger parse error"), (&missing_snapshot, &[&evolve[..]][..], "use `kervex upgrade`")] {
        std::fs::write(ledger.join("ledger.json"), bytes).unwrap();
        for args in commands.iter().copied() {
            let (out, signalled) = invoke(&[args, &["--ledger", ledger.to_str().unwrap()]].concat());
            let stderr = String::from_utf8_lossy(&out.stderr);
            if out.status.success() || signalled || !stderr.contains(diagnostic) || work.exists() {
                failures.push((args[0], signalled, stderr.into_owned()));
            }
            if work.exists() { std::fs::remove_dir_all(&work).unwrap(); }
        }
    }
    assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "// harmless sentinel\n");
    assert!(failures.is_empty(), "invalid evolution input signalled or started work: {failures:?}");
}

#[test]
fn unused_verification_options_and_unknown_modules_are_not_admitted() {
    use kervex::audit::{export_slot_bundle, BundleExportRequest};
    use kervex::journal::AuditJournal;

    let tmp = TempDirGuard::new("orphan-options");
    let core = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    let journal = tmp.path().join("journal");
    AuditJournal::open(&journal).unwrap();
    let state = tmp.path().join("state");
    let mut sup = TwinSupervisor::init(&state, &core, "active").unwrap();
    sup.stage_candidate(&core, "pending", &PreflightPolicy::default().run_self_test(false)).unwrap();
    let manifest = state.join("twin_state.json");
    let pending = std::fs::read(&manifest).unwrap();
    let ready = tmp.path().join("ready");
    let store = tmp.path().join("store");
    let destination = tmp.path().join("imported");
    let bundle = tmp.path().join("bundle");
    let suite = tmp.path().join("suite.toml");
    let artifact = tmp.path().join("artifact.bin");
    std::fs::write(&suite, "schema = \"mukoz.suite/1\"\n").unwrap();
    std::fs::write(&artifact, b"fixture bytes").unwrap();
    export_slot_bundle(&BundleExportRequest {
        slot_id: "slot.fixture".into(), suite_path: suite, artifact_path: artifact.clone(),
        journal_dir: journal.clone(), out_dir: bundle.clone(),
    }).unwrap();

    let linked = Path::new(env!("CARGO_MANIFEST_DIR")).join("slots/linked_pipeline");
    let arch = if cfg!(target_arch = "aarch64") { "aarch64" } else { "x86_64" };
    let link_path = linked.join(format!("link.{arch}.toml"));
    let linked_suite = linked.join(format!("suite.{arch}.toml"));
    let link = kervex::linked::parse_link_manifest(&link_path).unwrap();
    let transform = link.modules.iter().find(|m| m.name == "transform").unwrap();
    let unknown = format!("typo={}", transform.path.display());
    let known = format!("transform={}", transform.path.display());
    let journal = journal.to_str().unwrap();
    let store = store.to_str().unwrap();
    let audit = ["audit", "--journal", journal];
    let import = ["import-bundle", "--bundle", bundle.to_str().unwrap(), "--user-slots-dir", destination.to_str().unwrap()];
    let run = ["run-linked", "--suite", linked_suite.to_str().unwrap(), "--entry", "main.run", "--arg-u64", "20"];
    let rewrite = ["rewrite", "--slot", "slot.fixture", "--suite", linked_suite.to_str().unwrap(), "--backend", "codex", "--max-iters", "1"];
    let gate = ["gate-check", "--suite", linked_suite.to_str().unwrap(), "--mukoz", "/usr/bin/false", "--fail-fast"];
    let digest = "a".repeat(64);
    let spec_digests = ["--expected-contract-digest", "--expected-binding-digest", "--expected-suite-digest"];
    let cli = |args: &[&str]| {
        common::kervex_command(&core).args(args).current_dir(tmp.path())
            .env("KERVEX_HOME", tmp.path().join("home"))
            .env("KERVEX_CODEX_BIN", "/usr/bin/false")
            .env("KERVEX_TWIN_READY_FILE", &ready).env("KERVEX_TWIN_TOKEN", "test")
            .output_guarded().unwrap()
    };
    let cases: &[(&[&str], &[&str], &str)] = &[
        (&audit, &["--replay-store", store, "--artifact", artifact.to_str().unwrap()], "require --counterexample"),
        (&audit, &["--replay-store", store], "require --counterexample"),
        (&audit, &["--artifact", artifact.to_str().unwrap()], "require --counterexample"),
        (&audit, &["--mukoz", "/usr/bin/false"], "require --counterexample"),
        (&audit, &["--counterexample", " ", "--replay-store", store, "--mukoz", "/usr/bin/false"], "--counterexample must not be blank"),
        (&audit, &["--attest-sig", "input.sig", "--allowed-signers", "signers", "--signer", "fixture", "--expected-digest", &digest, "--expected-target", " "], "--expected-target must not be blank"),
        (&import, &["--store", store, "--mukoz", "/usr/bin/false"], "require --verify"),
        (&import, &["--store", store], "require --verify"),
        (&import, &["--mukoz", "/usr/bin/false"], "require --verify"),
        (&run, &["--module", &unknown], "unknown module"),
        (&run, &["--module", &known, "--module", &known], "duplicate module override"),
        // Do not launch a real synthesis backend in a red test.
        (&rewrite, &["--module", "typo"], "unknown module"),
        (&rewrite, &["--module", "transform", "--optimize"], "--optimize"),
        (&rewrite, &["--contract", "missing"], "--contract must name a file"),
        (&rewrite, &["--binding", "missing"], "--binding must name a file"),
        (&gate, &["--attest-sig", "input.sig", "--allowed-signers", "signers", "--signer", "fixture"], "--fail-fast"),
        (&["upgrade", "--dry-run", "--home", "."], &["--backend", "codex"], "require AI rebase"),
        (&["upgrade", "--dry-run", "--home", "."], &["--max-iters", "3"], "require AI rebase"),
        (&["upgrade", "--dry-run", "--home", "."], &["--evolve-timeout-ms", "600000"], "require AI rebase"),
    ];
    let mut cases = cases.iter().map(|(base, flags, diagnostic)| {
        ([*base, *flags].concat(), (*diagnostic).to_owned())
    }).collect::<Vec<_>>();
    let signed_audit = [&audit, &[
        "--attest-sig", "input.sig", "--allowed-signers", "signers", "--signer", "fixture", "--expected-digest", &digest,
    ][..]].concat();
    for flag in spec_digests {
        cases.push(([&audit[..], &[flag, &digest]].concat(), format!("{flag} requires attestation options")));
        for value in [None, Some(""), Some("bad-digest")] {
            let mut args = signed_audit.clone();
            for other in spec_digests {
                let digest_value = if flag == other { value } else { Some(digest.as_str()) };
                if let Some(digest_value) = digest_value {
                    args.extend([other, digest_value]);
                }
            }
            cases.push((args, format!("{flag} <sha256> is required")));
        }
    }
    let mut failures = Vec::new();
    for (args, diagnostic) in cases {
        let direct = cli(&args);
        let signalled = ready.exists();
        if signalled { std::fs::remove_file(&ready).unwrap(); }
        let installed = destination.exists();
        if installed { std::fs::remove_dir_all(&destination).unwrap(); }
        let outcome = if matches!(args[0], "audit" | "import-bundle" | "run-linked") {
            let supervised: Vec<_> = args.iter().map(|s| (*s).to_owned()).collect();
            Some(sup.supervise_launch(&supervised, 5000).unwrap())
        } else { None };
        let stderr = String::from_utf8_lossy(&direct.stderr);
        if direct.status.code() != Some(2) || !stderr.contains(&diagnostic) || signalled
            || !direct.stdout.is_empty() || installed || destination.exists()
            || sup.status().active_slot != CoreSlot::A
            || outcome.is_none() && std::fs::read(&manifest).unwrap() != pending
            || outcome.as_ref().is_some_and(|r| !matches!(r, SuperviseOutcome::RolledBackToActive { failed_slot: CoreSlot::B, active_slot: CoreSlot::A, fallback_exit_code: 2, fallback_stdout, .. } if fallback_stdout.is_empty()))
        {
            failures.push((args, direct.status.code(), signalled, installed, outcome, stderr.into_owned()));
        }
        if destination.exists() { std::fs::remove_dir_all(&destination).unwrap(); }
        std::fs::write(&manifest, &pending).unwrap();
    }
    for args in [&audit[..], &import, &[&run[..], &["--module", &known]].concat()] {
        let out = cli(args);
        assert!(out.status.success(), "{args:?}: {:?}", out.stderr);
        assert!(ready.exists(), "{args:?} should retain ordinary readiness");
        std::fs::remove_file(&ready).unwrap();
    }
    assert!(destination.is_dir(), "ordinary import must still install the bundle");
    assert!(failures.is_empty(), "invalid CLI request admitted: {failures:?}");
}

#[test]
fn upgrade_consumes_explicit_source_metadata_in_apply_and_preview() {
    let tmp = TempDirGuard::new("upgrade-source-admission");
    let state = tmp.path().join("state");
    let ledger = tmp.path().join("ledger");
    let ready = tmp.path().join("ready");
    let preflight = tmp.path().join("preflight-ran");
    let core = write_exec_script(tmp.path(), "candidate.sh", &format!("#!/bin/sh\nif [ \"$1\" = self-test ]; then touch '{}'; else printf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"; fi\n", preflight.display()));
    TwinSupervisor::init(&state, &core, "initial").unwrap();
    let manifest = state.join("twin_state.json");
    let before = std::fs::read(&manifest).unwrap();
    let seed_slots = tmp.path().join("seed");
    let user_slots = tmp.path().join("user");
    std::fs::create_dir(&seed_slots).unwrap();
    std::fs::create_dir(&user_slots).unwrap();
    let source = tmp.path().join("source");
    std::fs::create_dir_all(source.join("src")).unwrap();
    std::fs::write(source.join("src/main.rs"), "fn main() {}\n").unwrap();
    let cargo = source.join("Cargo.toml");
    let invoke = |preview: bool, explicit: Option<&Path>| {
        let mut cmd = common::kervex_command(env!("CARGO_BIN_EXE_kervex"));
        cmd.current_dir(&source)
            .arg("upgrade").arg("--no-ai").arg("--ledger").arg(&ledger)
            .arg("--seed-slots").arg(&seed_slots).arg("--user-slots").arg(&user_slots)
            .env("KERVEX_TWIN_READY_FILE", &ready).env("KERVEX_TWIN_TOKEN", "test");
        if preview { cmd.arg("--dry-run"); }
        else { cmd.arg("--twin-state").arg(&state).arg("--new-bin").arg(&core); }
        if let Some(explicit) = explicit { cmd.arg("--new-source").arg(explicit); }
        cmd.output_guarded().unwrap()
    };
    let mut failures = Vec::new();
    for (explicit, contents, expected_error) in [
        (&tmp.path().join("missing-source"), "", "missing-source/Cargo.toml: No such file"),
        (&source, "[package]\nname = \"kervex\"\n[workspace]\n", "an explicit [package] version is required"),
        (&source, "[package]\nname = \"kervex\"\nversion = \"not-semver\"\n[workspace]\n", "while parsing major version number"),
        (&source, "[package]\nname = \"kervex\"\ndescription = \"\"\"\nversion = \"8.9.1\"\n\"\"\"\n[workspace]\n", "ambiguous TOML before or inside [package]"),
        (&source, "[package]\nname = \"kervex\"\nversion = \"8.9.1\"\ndescription = '''\nambiguous after a real version\n'''\n[workspace]\n", "ambiguous TOML before or inside [package]"),
        (&source, "[package]\nname = \"kervex\"\nversion = \"8.9.1\"\nmetadata = {\nkey = \"value\"\n}\n[workspace]\n", "ambiguous TOML before or inside [package]"),
        (&PathBuf::new(), "[package]\nname = \"kervex\"\nversion = \"8.9.1\"\n[workspace]\n", "--new-source path must not be empty"),
    ] {
        std::fs::write(&cargo, contents).unwrap();
        for preview in [false, true] {
            let out = invoke(preview, Some(explicit));
            let diagnostic = String::from_utf8_lossy(&out.stderr);
            if out.status.success() || !diagnostic.contains(expected_error) || ready.exists()
                || preflight.exists() || ledger.exists() || std::fs::read(&manifest).unwrap() != before
                || std::fs::read_dir(&user_slots).unwrap().next().is_some()
            {
                failures.push((explicit.display().to_string(), preview, out.status.code(), ready.exists(), preflight.exists(), diagnostic.into_owned()));
            }
            if ready.exists() { std::fs::remove_file(&ready).unwrap(); }
            if preflight.exists() { std::fs::remove_file(&preflight).unwrap(); }
            if ledger.exists() { std::fs::remove_dir_all(&ledger).unwrap(); }
            std::fs::write(&manifest, &before).unwrap();
        }
    }
    std::fs::write(&cargo, "[package]\nname = \"kervex\"\nversion = \"8.9.1\"\n[workspace]\n").unwrap();
    let mut sup = TwinSupervisor::open(&state).unwrap();
    sup.stage_candidate(&core, "already pending", &PreflightPolicy::default().run_self_test(false)).unwrap();
    assert_eq!(sup.status().pending_slot, Some(CoreSlot::B));
    let pending = std::fs::read(&manifest).unwrap();
    for preview in [true, false] {
        let out = invoke(preview, None);
        let diagnostic = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{diagnostic}");
        assert!(diagnostic.contains("--new-source <dir> is required for every upgrade mode"), "{diagnostic}");
        assert!(!ready.exists() && !preflight.exists() && !ledger.exists());
        assert_eq!(std::fs::read(&manifest).unwrap(), pending);
        assert!(std::fs::read_dir(&user_slots).unwrap().next().is_none());
    }
    std::fs::write(&manifest, &before).unwrap();
    for (preview, explicit, expected, version) in [
        (true, Some(Path::new(".")), "0.0.0", "version = \"0.0.0\""),
        (false, Some(Path::new(".")), "0.0.0", "version = \"0.0.0\""),
        (true, Some(Path::new(".")), "8.9.1", "\"version\" = \"8.9.1\" # project version"),
        (false, Some(Path::new(".")), "8.9.1", "\"version\" = \"8.9.1\" # project version"),
    ] {
        std::fs::write(&cargo, format!("[package]\nname = \"kervex\"\n{version}\n[workspace]\n")).unwrap();
        let out = invoke(preview, explicit);
        let text = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() || !ready.exists() || !text.contains(&format!("Target Version: {expected}\n")) {
            failures.push((format!("positive: {expected}"), preview, out.status.code(), ready.exists(), preflight.exists(), text.into_owned()));
        }
        if ready.exists() { std::fs::remove_file(&ready).unwrap(); }
        if !preview {
            let store = kervex::ledger::LedgerStore::open_or_create(&ledger).unwrap();
            let mut sup = TwinSupervisor::open(&state).unwrap();
            assert_eq!(sup.status().pending_slot, Some(CoreSlot::B));
            assert_eq!(store.load_ledger().unwrap().base_kervex_version, "");
            assert!(matches!(sup.supervise_launch(&[], 5_000).unwrap(), SuperviseOutcome::Promoted { slot: CoreSlot::B, .. }));
            assert_eq!(store.load_ledger().unwrap().base_kervex_version, expected);
            // Keep the two valid versions independent applied-upgrade trials.
            std::fs::write(&manifest, &before).unwrap();
            std::fs::remove_dir_all(&ledger).unwrap();
        }
    }
    assert!(failures.is_empty(), "upgrade substituted or discarded source input: {failures:?}");
    assert!(preflight.exists());
}

#[test]
fn every_cli_path_option_rejects_explicit_empty_before_ready() {
    let tmp = TempDirGuard::new("empty-cli-paths");
    let ready = tmp.path().join("ready");
    let cases: &[(&str, &[&str])] = &[
        ("start", &["--home"]),
        ("doctor", &["--home", "--slots-dir", "--source-dir", "--mukoz"]),
        ("qualify", &["--store", "--mukoz"]),
        ("gate-check", &["--suite", "--artifact", "--store", "--mukoz", "--policy", "--attest-sig", "--allowed-signers", "--signed-json"]),
        ("promote", &["--suite", "--artifact", "--store", "--journal", "--mukoz", "--attest-sig", "--allowed-signers", "--signed-json"]),
        ("rewrite", &["--suite", "--contract", "--binding", "--store", "--journal", "--work-dir", "--mukoz", "--policy"]),
        ("run", &["--home", "--slots-dir", "--user-slots-dir", "--store", "--journal", "--work-dir", "--mukoz", "--source-dir", "--twin-state"]),
        ("audit", &["--journal", "--twin-state", "--replay-store", "--artifact", "--mukoz", "--attest-sig", "--allowed-signers", "--signed-json"]),
        ("export-bundle", &["--suite", "--artifact", "--journal", "--out"]),
        ("verify-bundle", &["--bundle"]),
        ("import-bundle", &["--bundle", "--slots-dir", "--home", "--user-slots-dir", "--name", "--store", "--mukoz"]),
        ("run-linked", &["--suite", "--store", "--mukoz"]),
        ("evolve-core", &["--source-dir", "--twin-state", "--work-dir", "--ledger", "--file"]),
        ("upgrade", &["--home", "--twin-state", "--ledger", "--work-dir", "--new-bin", "--new-source", "--seed-slots", "--user-slots"]),
        ("evolutions", &["--home", "--ledger"]),
        ("slots", &["--home", "--slots-dir", "--user-slots-dir"]),
    ];
    let supervisor_cases: &[(&str, &[&str])] = &[
        ("start", &["--home", "--state-dir", "--core-bin"]),
        ("init", &["--state-dir", "--core-bin"]),
        ("status", &["--state-dir"]),
        ("stage", &["--state-dir", "--candidate", "--attest-sig", "--allowed-signers"]),
        ("launch", &["--state-dir"]),
        ("rollback", &["--state-dir"]),
        ("journal", &["--state-dir"]),
    ];
    let mut failures = Vec::new();
    for (binary, cases) in [(env!("CARGO_BIN_EXE_kervex"), cases), (env!("CARGO_BIN_EXE_kervex-supervisor"), supervisor_cases)] {
        for (command, options) in cases {
            for option in *options {
                let mut cmd = common::kervex_command(binary);
                cmd.current_dir(tmp.path()).arg(command).arg(option).arg("")
                    .env("KERVEX_HOME", tmp.path().join("home"))
                    .env("KERVEX_TWIN_READY_FILE", &ready).env("KERVEX_TWIN_TOKEN", "test");
                if binary == env!("CARGO_BIN_EXE_kervex") && *command == "start" {
                    cmd.arg("--no-supervisor");
                }
                // Keeps the pre-fix run nonmutating; must not mask the earlier empty path.
                let out = cmd.arg("--round7-invalid-tail").output_guarded().unwrap();
                let diagnostic = String::from_utf8_lossy(&out.stderr);
                if out.status.code() != Some(2) || ready.exists() || !diagnostic.contains(&format!("{option} path must not be empty")) {
                    failures.push((*command, *option, diagnostic.into_owned()));
                }
            }
        }
    }
    assert!(failures.is_empty(), "unvalidated path arguments: {failures:?}");
    for value in ["", "transform="] {
        let out = common::kervex_command(env!("CARGO_BIN_EXE_kervex"))
            .current_dir(tmp.path())
            .args(["run-linked", "--module", value, "--round7-invalid-tail"])
            .env("KERVEX_TWIN_READY_FILE", &ready)
            .env("KERVEX_TWIN_TOKEN", "test")
            .output_guarded().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("--module expects <name>=<file>"));
        assert!(!ready.exists());
    }
}

#[test]
fn gate_check_sends_fail_fast_only_in_diagnostic_mode() {
    let tmp = TempDirGuard::new("gate-check-argv");
    let argv = tmp.path().join("argv");
    let suite = tmp.path().join("suite.toml");
    let policy = tmp.path().join("policy.toml");
    let fixture = write_exec_script(tmp.path(), "verifier.sh", &format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' '{{\"api_version\":\"mukoz/1\",\"command\":\"check\",\"ok\":true,\"data\":{{\"run_id\":\"test-run\",\"assessment\":{{\"admission\":\"REJECT\",\"release_authorized\":false,\"reasons\":[],\"limitations\":[],\"scope\":{{\"contract\":\"c\",\"binding\":\"b\",\"contract_digest\":\"\",\"binding_digest\":\"\",\"suite_digest\":\"\",\"evaluator\":\"e\",\"target\":\"t\",\"artifact\":{{\"path\":\"a.bin\",\"digest\":\"\",\"bytes\":0}},\"modules\":[],\"input_summary\":{{}},\"cases_planned\":1,\"cases_completed\":1,\"cases_failed\":1,\"cases_skipped\":0}}}},\"claims\":[],\"findings\":[]}}}}'\nexit 11\n",
        argv.display()
    ));
    std::fs::write(&suite, "schema = \"mukoz.suite/1\"\n").unwrap();
    std::fs::write(&policy, "# argv fixture\n").unwrap();
    for fast in [false, true] {
        let mut cmd = common::kervex_command(env!("CARGO_BIN_EXE_kervex"));
        cmd.arg("gate-check").arg("--suite").arg(&suite).arg("--policy").arg(&policy)
            .arg("--mukoz").arg(&fixture).arg("--store").arg(tmp.path().join("store"));
        if fast { cmd.arg("--fail-fast"); }
        let out = cmd.output_guarded().unwrap();
        let recorded = std::fs::read_to_string(&argv).unwrap();
        assert_eq!(recorded.lines().filter(|&arg| arg == "--fail-fast").count(), usize::from(fast), "{recorded}");
        assert!(recorded.contains(&format!("--policy\n{}\n", policy.display())));
        assert_eq!(out.status.code(), Some(11), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("test-run"), "{:?}", out);
        assert_eq!(String::from_utf8_lossy(&out.stdout).contains("[DIAGNOSTIC --fail-fast]"), fast);
    }
}

#[test]
fn upgrade_rejects_options_unused_by_the_resolved_mode() {
    let tmp = TempDirGuard::new("upgrade-option-mode");
    std::fs::create_dir(tmp.path().join("src")).unwrap();
    std::fs::write(tmp.path().join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(tmp.path().join("Cargo.toml"), "[package]\nname = \"kervex\"\nversion = \"1.0.0\"\n[workspace]\n").unwrap();
    let ready = tmp.path().join("ready");
    let mut failures = Vec::new();
    for (options, diagnostic) in [
        (&["--work-dir", "unused"][..], "--work-dir requires"),
        (&["--new-bin", "unused"][..], "--new-bin requires"),
        (&["--twin-state", "unused"][..], "--twin-state requires"),
        (&["--debug-build"][..], "rebase build options require"),
        (&["--skip-clippy"][..], "rebase build options require"),
        (&["--no-tests"][..], "rebase build options require"),
    ] {
        let out = common::kervex_command(env!("CARGO_BIN_EXE_kervex"))
            .current_dir(tmp.path())
            .args(["upgrade", "--dry-run", "--home", "home", "--new-source", "."])
            .args(options)
            .env("KERVEX_TWIN_READY_FILE", &ready)
            .env("KERVEX_TWIN_TOKEN", "test")
            .output_guarded().unwrap();
        let signalled = ready.exists();
        if signalled { std::fs::remove_file(&ready).unwrap(); }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.success() || signalled || !stderr.contains(diagnostic) {
            failures.push((options, out.status.code(), signalled, stderr.into_owned()));
        }
    }
    assert!(failures.is_empty(), "inapplicable upgrade options passed: {failures:?}");
}

#[test]
fn supervisor_rejects_budget_and_stage_options_without_their_modes() {
    let tmp = TempDirGuard::new("supervisor-option-mode");
    let performed = tmp.path().join("launched");
    let core = write_exec_script(tmp.path(), "core", &format!(
        "#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\ntouch '{}'\n", performed.display()
    ));
    let mut failures = Vec::new();
    for (idx, (subcommand, flags, diagnostic)) in [
        ("stage", &["--skip-self-test", "--attest-namespace", "namespace"][..], "attestation requires"),
        ("stage", &["--skip-self-test", "--self-test-timeout-ms", "5000"], "requires self-test"),
        ("launch", &["--max-handoffs", "10"], "--max-handoffs requires"),
        ("launch", &["--max-restarts", "5"], "--max-restarts requires"),
        ("start", &["--no-follow-handoff", "--max-handoffs", "10"], "--max-handoffs requires"),
        ("start", &["--no-auto-recover", "--max-restarts", "5"], "--max-restarts requires"),
    ].iter().enumerate() {
        let state = tmp.path().join(format!("state-{idx}"));
        TwinSupervisor::init(&state, &core, "active").unwrap();
        let manifest = state.join("twin_state.json");
        let before = std::fs::read(&manifest).unwrap();
        let mut cmd = common::kervex_command(env!("CARGO_BIN_EXE_kervex-supervisor"));
        cmd.args([*subcommand, "--state-dir", state.to_str().unwrap()]).args(*flags);
        match *subcommand {
            "stage" => { cmd.arg("--candidate").arg(&core); }
            "start" => { cmd.arg("--core-bin").arg(&core); }
            _ => {}
        }
        let out = cmd.output_guarded().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.code() != Some(2) || !stderr.contains(diagnostic) || performed.exists()
            || std::fs::read(&manifest).unwrap() != before
            || std::fs::read_to_string(state.join("twin_journal.jsonl")).unwrap().contains("BootStarted")
        {
            failures.push((*subcommand, flags.to_vec(), out.status.code(), stderr.into_owned()));
        }
        if performed.exists() { std::fs::remove_file(&performed).unwrap(); }
    }
    assert!(failures.is_empty(), "orphaned supervisor options passed: {failures:?}");
}

#[test]
fn invalid_arguments_in_other_cli_families_do_not_signal() {
    let tmp = TempDirGuard::new("finite-arguments");
    let ready = tmp.path().join("ready");
    let ledger = tmp.path().join("ledger");
    let ledger = ledger.to_str().unwrap();
    let rewrite_journal = tmp.path().join("rejected-rewrite-journal");
    let cases: &[(&[&str], &str)] = &[
        (
            &["qualify", "--isa", "invalid", "--mukoz", "/invalid-mukoz"],
            "--isa must",
        ),
        (
            &["gate-check", "--attest-sig", "s.sig", "--suite", "missing"],
            "--allowed-signers",
        ),
        (&["promote", "--slot", "slot.fixture"], "--suite"),
        (
            &[
                "rewrite",
                "--slot",
                "slot.fixture",
                "--suite",
                    "missing",
                    "--module",
                    "",
                    "--journal",
                    rewrite_journal.to_str().unwrap(),
            ],
            "must not be empty",
        ),
        (&["doctor", "--slots-dir"], "missing value"),
        (&["run", "--max-iters", "0"], "--max-iters"),
        (&["run", "--backend", " ", "--ephemeral", "--once", "/slots"], "--backend must not be blank"),
        (&["export-bundle", "--out", "unused"], "are all required"),
        (&["verify-bundle"], "--bundle"),
        (
            &[
                "import-bundle",
                "--bundle",
                "missing",
                "--user-slots-dir",
                "slots",
                "--name",
                "../invalid",
            ],
            "unsafe target slot directory name",
        ),
        (
            &["run-linked", "--suite", "suite.toml", "--module", "bad"],
            "--module expects",
        ),
        (
            &[
                "evolve-core",
                "--source-dir",
                ".",
                "--twin-state",
                "state",
                "--work-dir",
                "work",
                "--goal",
                "",
            ],
            "goal must not be empty",
        ),
        (
            &["upgrade", "--no-ai", "--ledger", ledger, "--new-source", env!("CARGO_MANIFEST_DIR")],
            "requires `--new-bin",
        ),
        (
            &["evolutions", "--ledger", ledger, "show", "../invalid"],
            "invalid entry id",
        ),
        (
            &["evolutions", "--ledger", ledger, "enable", "../invalid"],
            "invalid entry id",
        ),
        (
            &["evolutions", "--ledger", ledger, "disable", "../invalid"],
            "invalid entry id",
        ),
        (
            &["evolutions", "--ledger", ledger, "list", "extra"],
            "unexpected positional arguments",
        ),
        (
            &["slots", "sync", "extra"],
            "unexpected positional arguments",
        ),
        (&["start", "--no-supervisor", "--unknown"], "Unknown option"),
        (&["status", "--unknown"], "takes no arguments"),
        (&["twin-status", "--unknown"], "takes no arguments"),
        (&["backends", "--unknown"], "takes no arguments"),
        (&["self-test", "--unknown"], "takes no arguments"),
        (&["--version", "--unknown"], "takes no arguments"),
        (&["help", "--unknown"], "takes no arguments"),
    ];
    // No AI backend is installed: a usage error must not depend on one.
    let missing_backend = tmp.path().join("missing-backend");
    for (args, diagnostic) in cases {
        let out = common::kervex_command(env!("CARGO_BIN_EXE_kervex"))
            .current_dir(tmp.path())
            .args(*args)
            .env("KERVEX_CODEX_BIN", &missing_backend)
            .env("KERVEX_CLAUDE_BIN", &missing_backend)
            .env("KERVEX_AGY_BIN", &missing_backend)
            .env("KERVEX_HOME", tmp.path().join("home"))
            .env("KERVEX_TWIN_READY_FILE", &ready)
            .env("KERVEX_TWIN_TOKEN", "test-token")
            .output_guarded()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains(diagnostic),
            "{args:?}: {stderr}"
        );
        assert!(
            !ready.exists(),
            "{args:?} wrote the ready signal before admission"
        );
    }
    assert!(!rewrite_journal.exists(), "invalid module initialized a journal");
}

#[test]
fn twin_journal_append_rejects_redirection_without_changing_sentinel() {
    for hard_link in [false, true] {
        let tmp = TempDirGuard::new("twin-log-alias");
        let binary = make_healthy_core_script(tmp.path(), "good.sh", "good");
        let state = tmp.path().join("state");
        let mut sup = TwinSupervisor::init(&state, &binary, "initial").unwrap();
        let log = state.join("twin_journal.jsonl");
        let sentinel = tmp.path().join("sentinel");
        std::fs::write(&sentinel, b"unrelated").unwrap();
        std::fs::remove_file(&log).unwrap();
        if hard_link {
            std::fs::hard_link(&sentinel, &log).unwrap();
        } else {
            std::os::unix::fs::symlink(&sentinel, &log).unwrap();
        }
        assert!(sup.supervise_launch(&[], 1000).is_err());
        assert_eq!(std::fs::read(sentinel).unwrap(), b"unrelated");
    }
}

#[test]
fn unusable_pending_binary_is_rejected_not_a_supervisor_persistence_failure() {
    for missing in [false, true] {
        let tmp = TempDirGuard::new("pending-admission-error");
        let good = make_healthy_core_script(tmp.path(), "good.sh", "fallback");
        let bad = write_exec_script(
            tmp.path(),
            "bad",
            "#!/definitely-missing-kervex-interpreter\n",
        );
        let mut sup = TwinSupervisor::init(tmp.path().join("state"), &good, "initial").unwrap();
        let rec = sup
            .stage_candidate(
                &bad,
                "bad",
                &PreflightPolicy::default().run_self_test(false),
            )
            .unwrap();
        if missing {
            std::fs::remove_file(rec.binary_path).unwrap();
        }
        let out = sup
            .supervise_launch(&[], 1000)
            .expect("reject bad candidate and keep the verified active");
        assert!(matches!(
            out,
            SuperviseOutcome::RolledBackToActive {
                active_slot: CoreSlot::A,
                fallback_exit_code: 0,
                ..
            }
        ));
        assert_eq!(sup.status().total_promotions, 0);
        assert_eq!(sup.status().total_rollbacks, 1);
    }
}

#[test]
fn bounded_ready_read_never_accepts_a_truncated_valid_prefix() {
    let tmp = TempDirGuard::new("oversized-ready");
    let good = make_healthy_core_script(tmp.path(), "good.sh", "good");
    let candidate = write_exec_script(tmp.path(), "candidate.sh", "#!/bin/sh\nprintf '%s%200sBAD' \"$KERVEX_TWIN_TOKEN\" '' > \"$KERVEX_TWIN_READY_FILE\"\nexit 0\n");
    let mut sup = TwinSupervisor::init(tmp.path().join("state"), &good, "initial").unwrap();
    sup.stage_candidate(
        &candidate,
        "oversized ready",
        &PreflightPolicy::default().run_self_test(false),
    )
    .unwrap();
    let out = sup.supervise_launch(&[], 1000).unwrap();
    assert!(
        matches!(
            out,
            SuperviseOutcome::RolledBackToActive {
                active_slot: CoreSlot::A,
                ..
            }
        ),
        "{out:?}"
    );
    assert_eq!(sup.status().total_promotions, 0);
}

#[test]
fn supervised_boot_snapshot_can_write_into_home_slots() {
    use kervex::audit::{export_slot_bundle, BundleExportRequest};
    use kervex::journal::AuditJournal;

    let tmp = TempDirGuard::new("boot-writes-home-slots");
    let core = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    let home = tmp.path().join("custom_home");
    let slots = home.join("slots");
    let twin = home.join("twin");
    std::fs::create_dir_all(&slots).unwrap();

    let journal = tmp.path().join("journal");
    AuditJournal::open(&journal).unwrap();
    let suite = tmp.path().join("suite.toml");
    let artifact = tmp.path().join("artifact.bin");
    let bundle = tmp.path().join("bundle");
    std::fs::write(&suite, "schema = \"mukoz.suite/1\"\n").unwrap();
    std::fs::write(&artifact, b"fixture bytes").unwrap();
    export_slot_bundle(&BundleExportRequest {
        slot_id: "slot.fixture".into(),
        suite_path: suite,
        artifact_path: artifact,
        journal_dir: journal,
        out_dir: bundle.clone(),
    })
    .unwrap();

    let mut sup = TwinSupervisor::init(&twin, &core, "initial").unwrap();
    let args = [
        "import-bundle".to_string(),
        "--home".to_string(),
        home.display().to_string(),
        "--bundle".to_string(),
        bundle.display().to_string(),
        "--name".to_string(),
        "imported_under_supervisor".to_string(),
    ];
    let outcome = sup
        .supervise_launch(&args, 5_000)
        .expect("supervised import-bundle into <home>/slots must succeed");

    match outcome {
        SuperviseOutcome::ActiveRan {
            exit_code,
            stdout,
            stderr,
            ..
        } => {
            assert_eq!(exit_code, 0, "stdout={stdout}\nstderr={stderr}");
        }
        other => panic!("unexpected supervise outcome: {other:?}"),
    }
    assert!(slots.join("imported_under_supervisor").is_dir());
    assert!(slots.join("imported_under_supervisor/artifact.bin").is_file());
    let suite_name = if cfg!(target_arch = "aarch64") {
        "suite.aarch64.toml"
    } else {
        "suite.x86_64.toml"
    };
    assert!(slots
        .join("imported_under_supervisor")
        .join(suite_name)
        .is_file());
}

#[test]
fn supervised_boot_snapshot_executes_extend_cow_and_persists_user_layer() {
    let tmp = TempDirGuard::new("boot-extend-cow");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let seed_slots = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let aarch64_bytes =
        std::fs::read(seed_slots.join("copy_bounded/bindings/macos-aarch64/copy_bounded.bin"))
            .unwrap();
    let x86_64_bytes =
        std::fs::read(seed_slots.join("copy_bounded/bindings/linux-x86_64/copy_bounded.bin"))
            .unwrap();
    let to_hex = |bytes: &[u8]| -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    };
    let (host_hex, other_hex) = if cfg!(target_arch = "aarch64") {
        (to_hex(&aarch64_bytes), to_hex(&x86_64_bytes))
    } else {
        (to_hex(&x86_64_bytes), to_hex(&aarch64_bytes))
    };

    // Mock `claude` CLI: emit a noisy placeholder first on proposal turn (testing P0 recovery)
    // and emit verified copy_bounded machine code hex for both ISAs on rewrite turns.
    let counter_file = tmp.path().join("claude_call_count");
    let mock_claude = write_exec_script(
        tmp.path(),
        "mock-claude",
        &format!(
            r#"#!/bin/sh
cat > /dev/null
n=0
if [ -f "{counter}" ]; then
  n=$(cat "{counter}")
fi
n=$((n + 1))
printf '%s' "$n" > "{counter}"
if [ "$n" = "1" ]; then
  cat <<'EOF'
{{"type":"result","subtype":"success","is_error":false,"session_id":"mock-s1","result":"I will emit KERVEX_EXTEND: {{...}} cleanly.\nKERVEX_EXTEND: {{\"ensures\":[{{\"id\":\"smoke_prop\",\"expr\":\"true\"}}],\"suite_values\":{{\"src\":[\"4142\"]}}}}"}}
EOF
elif [ "$n" = "2" ]; then
  printf '{{"type":"result","subtype":"success","is_error":false,"result":"KERVEX_ARTIFACT_HEX: {host_hex}"}}\n'
else
  printf '{{"type":"result","subtype":"success","is_error":false,"result":"KERVEX_ARTIFACT_HEX: {other_hex}"}}\n'
fi
"#,
            counter = counter_file.display(),
            host_hex = host_hex,
            other_hex = other_hex,
        ),
    );

    // Mock `mukoz` CLI matching CliMukozDriver (`api_version: "mukoz/1"`).
    let mock_mukoz = write_exec_script(
        tmp.path(),
        "mock-mukoz",
        r#"#!/bin/sh
cmd="$1"
shift
if [ "$cmd" = "platform" ]; then
  sub="$1"
  if [ "$sub" = "probe" ]; then
    printf '{"api_version":"mukoz/1","ok":true,"data":{"host":"mock"}}\n'
    exit 0
  fi
  if [ "$sub" = "qualify" ]; then
    printf '{"api_version":"mukoz/1","ok":true,"data":{"isa":"mock","passed":true}}\n'
    exit 0
  fi
fi
if [ "$cmd" = "check" ]; then
  suite="$1"
  shift
  art=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --artifact) art="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  target="aarch64/raw/apple-arm64/none"
  case "$suite" in
    *x86_64*) target="x86_64/raw/sysv-x86_64/none" ;;
  esac
  if command -v shasum >/dev/null 2>&1; then
    digest=$(shasum -a 256 "$art" | awk '{print $1}')
  else
    digest=$(sha256sum "$art" | awk '{print $1}')
  fi
  bytes=$(wc -c < "$art" | tr -d ' ')
  cd="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  bd="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  sd="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
  printf '{"api_version":"mukoz/1","ok":true,"data":{"run_id":"mock-sup-extend","assessment":{"admission":"ACCEPT_WITHIN_SCOPE","release_authorized":false,"reasons":[],"limitations":[],"scope":{"contract":"slot.copy_bounded","binding":"slot.copy_bounded@host","contract_digest":"%s","binding_digest":"%s","suite_digest":"%s","evaluator":"emulated","target":"%s","artifact":{"path":"%s","digest":"%s","bytes":%s},"modules":[],"input_summary":{"input.src":{"type":"bytes","len_max":64}},"cases_planned":64,"cases_completed":64,"cases_failed":0,"cases_skipped":0}},"claims":[],"findings":[]}}\n' \
    "$cd" "$bd" "$sd" "$target" "$art" "$digest" "$bytes"
  exit 0
fi
if [ "$cmd" = "consistency" ]; then
  printf '{"api_version":"mukoz/1","ok":true,"data":{"schema":"mukoz.consistency/1","verdict":"NO_CONTRADICTION_FOUND"}}\n'
  exit 0
fi
exit 2
"#,
    );

    let supervisor_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex-supervisor"));
    let kervex_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    let out = common::kervex_command(&supervisor_bin)
        .env("KERVEX_CLAUDE_BIN", &mock_claude)
        .args([
            "start",
            "--no-interactive",
            "--home",
            home.to_str().unwrap(),
            "--core-bin",
            kervex_bin.to_str().unwrap(),
            "--",
            "--slots-dir",
            seed_slots.to_str().unwrap(),
            "--backend",
            "claude",
            "--mukoz",
            mock_mukoz.to_str().unwrap(),
            "--once",
            "/extend slot.copy_bounded append smoke_prop",
        ])
        .output_guarded()
        .expect("run supervised /extend");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "supervised /extend failed ({}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
    assert!(stdout.contains("[EXTENDED]"), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        home.join("slots/copy_bounded/.kervex-origin.json").is_file(),
        "CoW provenance missing"
    );
    let extended_contract = std::fs::read_to_string(home.join("slots/copy_bounded/contract.toml")).unwrap();
    assert!(extended_contract.contains("smoke_prop"), "{extended_contract}");
}

#[test]
fn supervisor_start_sync_core_stages_and_promotes_newer_binary() {
    let tmp = TempDirGuard::new("sync-core");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let v1 = make_healthy_core_script(tmp.path(), "core_v1.sh", "v1");
    let v2 = make_healthy_core_script(tmp.path(), "core_v2.sh", "v2");
    let supervisor_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex-supervisor"));

    // Boot 1 initializes Slot A = v1.
    let out1 = common::kervex_command(&supervisor_bin)
        .args([
            "start",
            "--no-interactive",
            "--home",
            home.to_str().unwrap(),
            "--core-bin",
            v1.to_str().unwrap(),
            "--",
            "boot1",
        ])
        .output_guarded()
        .expect("boot 1");
    assert!(out1.status.success(), "{}", String::from_utf8_lossy(&out1.stderr));

    // Boot 2 without --sync-core warns and keeps v1 active.
    let out2 = common::kervex_command(&supervisor_bin)
        .args([
            "start",
            "--no-interactive",
            "--home",
            home.to_str().unwrap(),
            "--core-bin",
            v2.to_str().unwrap(),
            "--",
            "boot2",
        ])
        .output_guarded()
        .expect("boot 2");
    assert!(out2.status.success());
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(stderr2.contains("WARNING:"), "expected stale warning: {stderr2}");
    assert!(stderr2.contains("--sync-core"), "expected --sync-core hint: {stderr2}");
    assert!(stdout2.contains("label=v1"), "must keep v1 without --sync-core: {stdout2}");

    // Boot 3 with --sync-core stages v2 into Slot B and promotes it cleanly.
    let out3 = common::kervex_command(&supervisor_bin)
        .args([
            "start",
            "--no-interactive",
            "--home",
            home.to_str().unwrap(),
            "--core-bin",
            v2.to_str().unwrap(),
            "--sync-core",
            "--",
            "boot3",
        ])
        .output_guarded()
        .expect("boot 3");
    assert!(out3.status.success(), "{}", String::from_utf8_lossy(&out3.stderr));
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    assert!(stdout3.contains("label=v2"), "expected v2 after --sync-core: {stdout3}");

    let sup = TwinSupervisor::open(home.join("twin")).unwrap();
    assert_eq!(sup.status().active_slot, CoreSlot::B);
    assert_eq!(sup.status().total_promotions, 1);
}

#[test]
fn termination_signals_are_not_crashes_and_never_flip_generations() {
    for signal in ["TERM", "KILL", "INT", "HUP"] {
        let tmp = TempDirGuard::new("termination");
        let good = make_healthy_core_script(tmp.path(), "good.sh", "good");
        let core = write_exec_script(
            tmp.path(),
            "core.sh",
            &format!("#!/bin/sh\nprintf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\n[ \"$1\" = boot ] && exit 0\nkill -{signal} $$\n"),
        );
        let mut sup = TwinSupervisor::init(tmp.path().join("state"), &good, "initial").unwrap();
        sup.stage_candidate(&core, "second", &PreflightPolicy::default().run_self_test(false))
            .unwrap();
        sup.supervise_launch(&["boot".into()], 3000).unwrap();
        let out = sup
            .supervise_loop(&["work".into()], &SuperviseLoopOptions::default().auto_recover(true))
            .unwrap();
        assert!(
            matches!(out, SuperviseOutcome::ActiveRan { slot: CoreSlot::B, exit_code, .. } if exit_code < 0),
            "{signal}: {out:?}"
        );
        assert_eq!(sup.status().active_slot, CoreSlot::B, "{signal} flipped the active generation");
        assert!(!sup.journal_events().unwrap().iter().any(|e| e.contains("RuntimeCrashRestarted")));
    }
}

#[test]
fn one_shot_handoff_boots_the_candidate_without_replaying_the_command() {
    let tmp = TempDirGuard::new("once-handoff");
    let log = tmp.path().join("one-shot-runs");
    let supervisor = env!("CARGO_BIN_EXE_kervex-supervisor");
    let record = format!("case \" $* \" in *' --once '*) echo \"$KERVEX_TWIN_SLOT\" >> '{}';; esac\n", log.display());
    let candidate = write_exec_script(
        tmp.path(),
        "candidate.sh",
        &format!("#!/bin/sh\n{record}printf '%s' \"$KERVEX_TWIN_TOKEN\" > \"$KERVEX_TWIN_READY_FILE\"\necho \"args=$* install=$KERVEX_TWIN_INSTALL_DIR\"\nexit 0\n"),
    );
    let core = write_exec_script(
        tmp.path(),
        "core.sh",
        &format!("#!/bin/sh\n{record}'{supervisor}' stage --state-dir \"$KERVEX_TWIN_STATE\" --candidate '{}' --skip-self-test >&2 || exit 9\nexit 75\n", candidate.display()),
    );
    let state = tmp.path().join("state");
    // The supervision `kervex --once` requests: no handoff following, no crash restarts.
    let once = common::kervex_command(supervisor)
        .args(["start", "--state-dir", state.to_str().unwrap(), "--core-bin", core.to_str().unwrap()])
        .args(["--no-follow-handoff", "--no-auto-recover", "--", "--once", "/evolve-core"])
        .output_guarded()
        .unwrap();
    assert_eq!(once.status.code(), Some(TWIN_HANDOFF_EXIT_CODE), "{}", String::from_utf8_lossy(&once.stderr));
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "A\n");

    // The staged candidate boots on the next launch, which runs only its own command.
    let mut sup = TwinSupervisor::open(&state).unwrap();
    assert_eq!(sup.status().pending_slot, Some(CoreSlot::B));
    let out = sup.supervise_launch(&["twin-status".into()], 3000).unwrap();
    let install = std::env::current_exe().unwrap().parent().unwrap().display().to_string();
    assert!(
        matches!(&out, SuperviseOutcome::Promoted { slot: CoreSlot::B, exit_code: 0, stdout, .. }
            if stdout.trim() == format!("args=twin-status install={install}")),
        "{out:?}"
    );
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "A\n", "the one-shot command ran more than once");
}

#[test]
fn twin_journal_append_repairs_a_torn_final_line() {
    // The second tear splits a multibyte UTF-8 character of a description.
    let multibyte = "{\"torn\":\"日".as_bytes();
    for (index, torn) in [&b"{\"torn\":"[..], &multibyte[..multibyte.len() - 1]].into_iter().enumerate() {
        let tmp = TempDirGuard::new(&format!("twin-torn-{index}"));
        let good = make_healthy_core_script(tmp.path(), "good.sh", "good");
        let state = tmp.path().join("state");
        let mut sup = TwinSupervisor::init(&state, &good, "初期").unwrap();
        let before = sup.journal_events().unwrap();
        use std::io::Write;
        std::fs::OpenOptions::new()
            .append(true)
            .open(state.join("twin_journal.jsonl"))
            .unwrap()
            .write_all(torn)
            .unwrap();
        // Before any repairing append, readers already ignore the torn final append,
        // so lineage replay (ledger admission) is not blocked by it.
        assert_eq!(sup.journal_events().unwrap(), before, "a torn final append is not a record");
        sup.commit_parents().expect("lineage replay must ignore a torn final append");
        sup.supervise_launch(&[], 3000).unwrap();
        let after = sup.journal_events().unwrap();
        assert_eq!(after[..before.len()], before[..], "complete lines must be kept");
        assert!(after.len() > before.len());
        assert!(after.iter().all(|line| !line.contains("torn") && line.ends_with('}')), "{after:?}");
    }
}

#[test]
fn commit_lineage_needs_every_event_it_depends_on() {
    let tmp = TempDirGuard::new("lineage-replay");
    let good = make_healthy_core_script(tmp.path(), "good.sh", "good");
    let state = tmp.path().join("state");
    let sup = TwinSupervisor::init(&state, &good, "initial").unwrap();
    let rec = |generation: u64| (generation, format!("{generation:064x}"));
    let line = |kind: &str, fields: String| format!("{{\"timestamp_ms\":1,\"kind\":\"{kind}\",{fields}}}\n");
    let staged = |slot: &str, g: u64| line("CandidateStaged", format!("\"slot\":\"{slot}\",\"generation\":{g},\"sha256\":\"{}\",\"description\":\"\"", rec(g).1));
    let committed = |slot: &str, g: u64, previous: &str| line("BootCommitted", format!("\"slot\":\"{slot}\",\"generation\":{g},\"previous_slot\":\"{previous}\",\"sha256\":\"{}\"", rec(g).1));
    let crash_to = |slot: &str| line("RuntimeCrashRolledBack", format!("\"crashed_slot\":\"A\",\"rolled_back_to\":\"{slot}\",\"exit_code\":-11,\"restart_count\":1,\"timestamp_unix_ms\":1"));
    let history = [
        line("Initialized", format!("\"slot\":\"A\",\"generation\":1,\"sha256\":\"{}\",\"description\":\"\"", rec(1).1)),
        staged("B", 2),
        committed("B", 2, "A"),
        // Generation 3 is committed into A, but its BootCommitted line is lost.
        staged("A", 3),
        crash_to("B"),
        crash_to("A"),
        // Generation 4's parent is generation 3, which the journal does not prove.
        staged("B", 4),
        committed("B", 4, "A"),
    ]
    .concat();
    let journal = state.join("twin_journal.jsonl");
    std::fs::write(&journal, &history).unwrap();
    let proven: kervex::twin::CommitParents =
        [(rec(1), None), (rec(2), Some(rec(1)))].into_iter().collect();
    assert_eq!(sup.commit_parents().unwrap(), proven, "a lost commit must not be replaced by an older record of its slot");

    // A line that is not a readable event (a torn line left mid-file, an unknown kind)
    // drops what was replayed before it, and the replay goes on after it.
    // An older append that tore inside a multibyte character leaves invalid UTF-8 mid-file.
    let split = "{\"timestamp_ms\":1,\"kind\":\"CandidateStaged\",\"description\":\"日".as_bytes();
    let unreadables = [b"{\"timestamp_ms\":1,\"kind\":\"BootComm\n".to_vec(), b"{\"kind\":\"Unknown\"}\n".to_vec(), [&split[..split.len() - 1], b"\n"].concat()];
    for unreadable in unreadables {
        let after = [staged("A", 5), committed("A", 5, "B"), staged("B", 6), committed("B", 6, "A")].concat();
        std::fs::write(&journal, [history.as_bytes(), &unreadable, after.as_bytes()].concat()).unwrap();
        let mut expected = proven.clone();
        expected.insert(rec(6), Some(rec(5)));
        assert_eq!(sup.commit_parents().unwrap(), expected, "after {:?}", String::from_utf8_lossy(&unreadable));
    }
}

#[test]
fn a_stage_that_cannot_install_keeps_the_committed_standby() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDirGuard::new("stage-install-fails");
    let good = make_healthy_core_script(tmp.path(), "good.sh", "good");
    let state = tmp.path().join("state");
    let mut sup = TwinSupervisor::init(&state, &good, "initial").unwrap();
    sup.stage_candidate(&good, "second", &PreflightPolicy::default()).unwrap();
    sup.supervise_launch(&[], 3000).unwrap();
    let before = std::fs::read_to_string(state.join("twin_state.json")).unwrap();
    let standby = sup.status().slot_record(CoreSlot::A).unwrap().clone();
    assert!(standby.committed_at_unix_ms.is_some() && sup.status().active_slot == CoreSlot::B);
    // Its self-test makes the slots directory read-only, so the verified bytes cannot be
    // moved into place after preflight.
    let sabotage = write_exec_script(
        tmp.path(),
        "sabotage.sh",
        "#!/bin/sh\n[ \"$1\" = self-test ] && chmod a-w \"$(dirname \"$0\")\"\nexit 0\n",
    );
    let staged = sup.stage_candidate(&sabotage, "uninstallable", &PreflightPolicy::default());
    let slots = state.join("slots");
    std::fs::set_permissions(&slots, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(staged.is_err(), "{staged:?}");
    assert_eq!(std::fs::read_to_string(state.join("twin_state.json")).unwrap(), before, "the rollback target was overwritten");
    // A stage that installs replaces the standby record and only then removes its file.
    let mut sup = TwinSupervisor::open(&state).unwrap();
    assert_eq!(sup.manual_rollback().unwrap(), standby);
    let previous = sup.status().slot_record(CoreSlot::B).unwrap().clone();
    let staged = sup.stage_candidate(&good, "third", &PreflightPolicy::default()).unwrap();
    assert_eq!(staged.slot, CoreSlot::B);
    assert!(!previous.binary_path.exists() && staged.binary_path.is_file() && standby.binary_path.is_file());
}
