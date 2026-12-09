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

use kervex::journal::sha256_hex;
use kervex::twin::{
    CoreAttestationSpec, CoreSlot, PreflightPolicy, SuperviseOutcome, TwinError, TwinSupervisor,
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
        exit 42\n";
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
        events.iter().any(|e| e.contains("\"kind\":\"BootRolledBack\"")),
        "journal must record BootRolledBack: {events:?}"
    );
}

// ---------------------------------------------------------------------------
// Test 4: Hanging candidate (sleeps past 250ms) -> watchdog kills & rolls back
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

    let start = std::time::Instant::now();
    let outcome = sup
        .supervise_launch(&["ping".to_string()], 250)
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
    let evil_script = format!(
        "#!/bin/sh\ntouch {}\nexit 0\n",
        marker_file.display()
    );
    std::fs::write(&staged.binary_path, evil_script).unwrap();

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
    assert!(matches!(sup.manual_rollback(), Err(TwinError::NoStandbySlot)));

    sup.stage_candidate(&core_v2, "v2", &PreflightPolicy::default())
        .unwrap();
    sup.supervise_launch(&[], 3_000).unwrap();
    assert_eq!(sup.status().active_slot, CoreSlot::B);

    let rolled = sup.manual_rollback().expect("manual rollback B -> A");
    assert_eq!(rolled.slot, CoreSlot::A);
    assert_eq!(rolled.generation, 1);
    assert_eq!(sup.status().active_slot, CoreSlot::A);
    assert_eq!(sup.status().total_rollbacks, 1);

    let run = sup.supervise_launch(&["after-rb".to_string()], 3_000).unwrap();
    assert!(matches!(
        run,
        SuperviseOutcome::ActiveRan { slot: CoreSlot::A, generation: 1, exit_code: 0, ref stdout, .. }
            if stdout.contains("label=core-v1 slot=A gen=1 args=after-rb")
    ));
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
        .args(["-t", "ed25519", "-N", "", "-q", "-f", key_path.to_str().unwrap()])
        .status()
        .expect("run ssh-keygen");
    assert!(st.success(), "ssh-keygen failed");

    let pub_key = std::fs::read_to_string(&pub_path).unwrap();
    std::fs::write(&allowed_signers, format!("core-owner@kervex {}\n", pub_key.trim())).unwrap();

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
        .status()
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
        .stage_candidate(&kervex_bin, "kervex real slot B", &PreflightPolicy::default())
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
    use std::process::{Command, Stdio};

    let sup_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex-supervisor"));
    let kervex_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    assert!(sup_bin.is_file(), "compiled kervex-supervisor binary missing");
    assert!(kervex_bin.is_file(), "compiled kervex binary missing");

    let tmp = TempDirGuard::new("t9-interactive");
    let state_dir = tmp.path().join("twin_state");

    // 1. Initialize Slot A and stage Slot B with real compiled `kervex` binary
    let mut sup = TwinSupervisor::init(&state_dir, &kervex_bin, "interactive slot A")
        .expect("init slot A");
    sup.stage_candidate(
        &kervex_bin,
        "interactive slot B",
        &PreflightPolicy::default().run_self_test(false),
    )
    .expect("stage slot B");

    // 2. Launch via `kervex-supervisor launch --interactive --follow-handoff -- run ...`
    //    with piped stdin (`/slots\n/quit\n`) verifying stdin is inherited (no premature EOF)
    //    AND pending Slot B is promoted A -> B cleanly!
    let mut child = Command::new(&sup_bin)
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
            "--slots-dir",
            "slots",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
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
