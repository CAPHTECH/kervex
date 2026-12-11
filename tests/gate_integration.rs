//! Phase 2 Verification Gate & Trusted Core E2E integration tests.
//!
//! Structure:
//! 1. Offline deterministic mock-driver tests (zero external binaries required):
//!    - `ACCEPT_WITHIN_SCOPE` -> W^X promotion + live native dispatch + full journal provenance
//!    - Tampered artifact (disk SHA-256 != `scope.artifact.digest`) -> blocked before `pal_mem`
//!    - `REJECT` (exit 11) -> blocked with counterexample IDs + journal record
//!    - `HOLD` (exit 10: `BUDGET_EXHAUSTED`, `ENGINE_NOT_QUALIFIED`) -> blocked (fail-closed)
//!    - Load errors (exit 2: `SFI_VIOLATION`, `SLOT_MISMATCH`) -> blocked
//!    - `--fail-fast` rejected on promotion path
//!    - Real `ssh-keygen -Y sign` + `ssh-keygen -Y verify -n mukoz-attestation` (valid & tampered)
//! 2. Real live `mukoz` E2E tests against `slots/copy_bounded/` and `slots/slot_surgery/`
//!    (using a cleaned temp `--store` so the workspace stays spotless; skipped gracefully if
//!    no `mukoz` binary is accessible in a standalone checkout/sandbox):
//!    - Host qualification (`platform probe` + `platform qualify`)
//!    - `copy_bounded.bin` -> `ACCEPT_WITHIN_SCOPE` -> live `TrustedCore` dispatch
//!    - `mut_wrong_result.bin` -> `REJECT` -> blocked + `show`/`shrink`/`replay` diagnostics
//!    - `mut_infinite_loop.bin` -> `HOLD` (`BUDGET_EXHAUSTED`) -> blocked
//!    - `mut_sfi_x18.bin` (AArch64) -> `SFI_VIOLATION` -> blocked
//!    - `slot_surgery/good_slot.bin` -> `ACCEPT_WITHIN_SCOPE` -> live `TrustedCore` dispatch
//!    - `slot_surgery/bad_outside_slot.bin` -> `SLOT_MISMATCH` -> blocked

use kervex::pal::TestCommandExt;
use kervex::core::{CoreError, TrustedCore};
use kervex::gate::{
    Admission, AttestationRequirement, CliMukozDriver, DriverCheckOutput, DriverCheckRequest,
    GateError, GateRequest, MukozDriver, VerificationGate,
};
use kervex::journal::{sha256_hex, AuditJournal, JournalEvent};
use kervex::pal::{self, HostCtx};
use kervex::slot::GenerationId;
use std::path::{Path, PathBuf};
use std::process::Command;

mod common;
use common::find_live_mukoz_bin;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "kervex-gate-e2e-{}-{}-{}",
        tag,
        std::process::id(),
        seq
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        Self(temp_dir(tag))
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

// ---------------------------------------------------------------------------
// Minimal Host Native Machine Code for Offline Mock-Driver Tests
// ---------------------------------------------------------------------------

/// Native bounded copy matching `SlotEntryFn`: copies `min(in_len, out_cap)` bytes, returns count.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn native_copy_code() -> Vec<u8> {
    let insns: &[u32] = &[
        0xEB04_005F, // cmp x2, x4
        0x9A84_9042, // csel x2, x2, x4, ls
        0xD280_0005, // mov x5, #0
        0xEB02_00BF, // loop: cmp x5, x2
        0x5400_00A2, // b.hs done (+20)
        0x3865_6826, // ldrb w6, [x1, x5]
        0x3825_6866, // strb w6, [x3, x5]
        0x9100_04A5, // add x5, x5, #1
        0x17FF_FFFB, // b loop (-20)
        0xAA05_03E0, // done: mov x0, x5
        0xD65F_03C0, // ret
    ];
    insns.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn native_copy_code() -> Vec<u8> {
    vec![
        0x4C, 0x39, 0xC2, 0x49, 0x0F, 0x47, 0xD0, 0x31, 0xC0, 0x48, 0x39, 0xD0, 0x73, 0x0D, 0x44,
        0x8A, 0x0C, 0x06, 0x44, 0x88, 0x0C, 0x01, 0x48, 0xFF, 0xC0, 0xEB, 0xEE, 0xC3,
    ]
}

// ---------------------------------------------------------------------------
// Deterministic Offline Mock Driver
// ---------------------------------------------------------------------------

enum MockOutcome {
    Check(DriverCheckOutput),
    Error(GateError),
}

struct MockDriver {
    outcome: MockOutcome,
}

impl MockDriver {
    fn from_data_json(exit_code: i32, data_json: String) -> Self {
        let envelope = format!(
            "{{\"api_version\":\"mukoz/1\",\"command\":\"check\",\"ok\":true,\"data\":{data_json},\"errors\":[]}}"
        );
        Self {
            outcome: MockOutcome::Check(DriverCheckOutput {
                exit_code: Some(exit_code),
                data_json,
                raw_stdout: envelope,
            }),
        }
    }

    fn from_error(err: GateError) -> Self {
        Self {
            outcome: MockOutcome::Error(err),
        }
    }
}

impl MukozDriver for MockDriver {
    fn name(&self) -> &str {
        "mock-mukoz"
    }

    fn platform_probe(&self, _store: &Path) -> Result<String, GateError> {
        Ok("{\"host\":\"mock\"}".to_string())
    }

    fn platform_qualify(&self, isa: &str, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"isa\":\"{isa}\",\"passed\":true}}"))
    }

    fn check(&self, _req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
        match &self.outcome {
            MockOutcome::Check(out) => Ok(out.clone()),
            MockOutcome::Error(err) => Err(err.clone()),
        }
    }

    fn show(&self, id: &str, _disasm: bool, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\"}}"))
    }

    fn shrink(
        &self,
        counterexample_id: &str,
        _budget: Option<usize>,
        _store: &Path,
    ) -> Result<String, GateError> {
        Ok(format!(
            "{{\"id\":\"{counterexample_id}\",\"shrunk\":true}}"
        ))
    }

    fn replay(
        &self,
        counterexample_id: &str,
        _artifact: Option<&Path>,
        _store: &Path,
    ) -> Result<String, GateError> {
        Ok(format!(
            "{{\"id\":\"{counterexample_id}\",\"passed\":true}}"
        ))
    }

    fn sfi_check(&self, _artifact: &Path, profile: Option<&str>) -> Result<String, GateError> {
        Ok(format!(
            "{{\"allowed\":true,\"profile\":\"{}\",\"sha256\":\"{}\"}}",
            profile.unwrap_or("aarch64-leaf-v1"),
            "0".repeat(64)
        ))
    }
}

fn mock_check_data_json(
    admission: &str,
    artifact_path: &Path,
    artifact_digest: &str,
    target: &str,
    reasons: &[&str],
    counterexample_ids: &[&str],
    limitations: &[&str],
) -> String {
    let reasons_json: Vec<String> = reasons.iter().map(|r| format!("\"{r}\"")).collect();
    let findings_json: Vec<String> = counterexample_ids
        .iter()
        .map(|c| {
            format!(
                "{{\"counterexample_id\":\"{c}\",\"property\":\"ensures\",\"case_id\":\"case-0\",\"reason\":\"mismatch\"}}"
            )
        })
        .collect();
    let lims_json: Vec<String> = limitations.iter().map(|l| format!("\"{l}\"")).collect();
    let contract_digest = sha256_hex(b"mock-contract");
    let binding_digest = sha256_hex(b"mock-binding");
    let suite_digest = sha256_hex(b"mock-suite");
    let failed = if admission == "REJECT" { 1 } else { 0 };
    format!(
        "{{\
          \"run_id\":\"run-mock-001\",\
          \"assessment\":{{\
            \"admission\":\"{admission}\",\
            \"release_authorized\":false,\
            \"reasons\":[{}],\
            \"limitations\":[{}],\
            \"scope\":{{\
              \"contract\":\"slot.mock\",\
              \"binding\":\"slot.mock@host\",\
              \"contract_digest\":\"{contract_digest}\",\
              \"binding_digest\":\"{binding_digest}\",\
              \"suite_digest\":\"{suite_digest}\",\
              \"evaluator\":\"emulated\",\
              \"target\":\"{target}\",\
              \"artifact\":{{\
                \"path\":\"{}\",\
                \"digest\":\"{artifact_digest}\",\
                \"bytes\":44\
              }},\
              \"modules\":[],\
              \"input_summary\":{{\
                \"input.src\":{{\"type\":\"bytes\",\"len_min\":0,\"len_max\":64}},\
                \"before.dst\":{{\"type\":\"bytes\",\"len_min\":0,\"len_max\":64}}\
              }},\
              \"cases_planned\":128,\
              \"cases_completed\":128,\
              \"cases_failed\":{failed},\
              \"cases_skipped\":0\
            }}\
          }},\
          \"claims\":[],\
          \"findings\":[{}]\
        }}",
        reasons_json.join(","),
        lims_json.join(","),
        artifact_path.display(),
        findings_json.join(",")
    )
}

// ---------------------------------------------------------------------------
// 1. Offline Mock-Driver Tests
// ---------------------------------------------------------------------------

#[test]
fn offline_accept_promotes_executes_and_logs_full_provenance() {
    let dir = TempDirGuard::new("offline-accept");
    let state_dir = dir.path().join("state");
    let store_dir = dir.path().join("store");
    let suite_path = dir.path().join("suite.toml");
    let artifact_path = dir.path().join("cand.bin");

    let code = native_copy_code();
    let sha = sha256_hex(&code);
    std::fs::write(&suite_path, "# mock suite\n").unwrap();
    std::fs::write(&artifact_path, &code).unwrap();

    let target = pal::target_info().mukoz_routine_target;
    let data_json = mock_check_data_json(
        "ACCEPT_WITHIN_SCOPE",
        &artifact_path,
        &sha,
        target,
        &[],
        &[],
        &["enumerated_cases_only"],
    );
    let gate = VerificationGate::from_driver(MockDriver::from_data_json(0, data_json));

    let core = TrustedCore::new(&state_dir).expect("init core");
    core.register_slot("slot.mock").expect("register slot");

    let req = GateRequest::new(&suite_path, &store_dir).artifact(&artifact_path);
    let promo = core
        .verify_and_promote_slot("slot.mock", &gate, &req)
        .expect("verified candidate must promote");

    assert_eq!(promo.generation.id, GenerationId::new(1));
    assert_eq!(promo.generation.sha256, sha);
    assert_eq!(promo.status.active_generation, GenerationId::new(1));
    assert_eq!(promo.report.admission, Admission::AcceptWithinScope);

    // Live W^X native dispatch works
    let mut ctx = HostCtx::empty();
    let mut out = [0u8; 32];
    let n = unsafe { core.dispatch("slot.mock", &mut ctx, b"verified!", &mut out, 500) }
        .expect("dispatch promoted gen");
    assert_eq!(n, 9);
    assert_eq!(&out[..9], b"verified!");

    // Reload Audit Journal and confirm VerificationRecorded + SlotStaged + SlotActivated
    let reloaded = AuditJournal::reload(&state_dir).expect("reload journal");
    let recs = reloaded.records_for_slot("slot.mock");
    assert_eq!(recs.len(), 4);
    let (registration, recs) = recs.split_first().unwrap();
    assert!(matches!(&registration.event, JournalEvent::SlotRegistered { slot_id } if slot_id == "slot.mock"));
    assert!(matches!(
        &recs[0].event,
        JournalEvent::VerificationRecorded {
            artifact_sha256,
            contract_digest: Some(_),
            binding_digest: Some(_),
            suite_digest: Some(_),
            target: Some(t),
            admission,
            run_id,
            limitations,
            ..
        } if artifact_sha256 == &sha
            && t == target
            && admission == "ACCEPT_WITHIN_SCOPE"
            && run_id == "run-mock-001"
            && limitations == &vec!["enumerated_cases_only".to_string()]
    ));
    assert!(matches!(
        &recs[1].event,
        JournalEvent::SlotStaged { generation: 1, .. }
    ));
    assert!(matches!(
        &recs[2].event,
        JournalEvent::SlotActivated { generation: 1, .. }
    ));
}

#[test]
fn the_input_bound_is_what_the_accepting_report_exercised_not_the_contract_on_disk() {
    let dir = TempDirGuard::new("bound-from-report");
    let suite_path = dir.path().join("suite.toml");
    let artifact_path = dir.path().join("cand.bin");
    let code = native_copy_code();
    std::fs::write(&suite_path, "schema = \"mukoz.suite/1\"\ncontract = \"contract.toml\"\n").unwrap();
    // The contract on disk (which mukoz's canonical contract digest does not bind) claims more.
    std::fs::write(dir.path().join("contract.toml"), "[inputs]\nsrc = { type = \"bytes\", max_len = 4096 }\n").unwrap();
    std::fs::write(&artifact_path, &code).unwrap();
    let data_json = mock_check_data_json(
        "ACCEPT_WITHIN_SCOPE", &artifact_path, &sha256_hex(&code), pal::target_info().mukoz_routine_target, &[], &[], &[],
    )
    .replace("\"input.src\":{\"type\":\"bytes\",\"len_min\":0,\"len_max\":64}", "\"input.src\":{\"type\":\"bytes\",\"len_min\":0,\"len_max\":8}");
    let gate = VerificationGate::from_driver(MockDriver::from_data_json(0, data_json));
    let core = TrustedCore::new(dir.path().join("state")).expect("init core");
    core.register_slot("slot.mock").expect("register slot");
    core.verify_and_promote_slot("slot.mock", &gate, &GateRequest::new(&suite_path, dir.path().join("store")).artifact(&artifact_path))
        .expect("promote");
    assert_eq!(core.verified_input_bound("slot.mock"), Some(8));
}

/// Returns its out_cap argument (`mov x0, x4` / `mov rax, r8`).
#[cfg(target_arch = "aarch64")]
fn returning_out_cap_code() -> Vec<u8> {
    [0xAA04_03E0u32, 0xD65F_03C0].iter().flat_map(|w| w.to_le_bytes()).collect()
}
#[cfg(target_arch = "x86_64")]
fn returning_out_cap_code() -> Vec<u8> {
    vec![0x4C, 0x89, 0xC0, 0xC3]
}

/// Returns its HostCtx argument (`ret` / `mov rax, rdi`).
#[cfg(target_arch = "aarch64")]
fn returning_ctx_code() -> Vec<u8> {
    0xD65F_03C0u32.to_le_bytes().to_vec()
}
#[cfg(target_arch = "x86_64")]
fn returning_ctx_code() -> Vec<u8> {
    vec![0x48, 0x89, 0xF8, 0xC3]
}

/// Promote `code` under a mock ACCEPT whose check exercised byte operands of at most 64 bytes.
fn promote_mock(dir: &Path, core: &TrustedCore, slot: &str, code: &[u8]) {
    let artifact_path = dir.join(format!("{slot}.bin"));
    std::fs::write(&artifact_path, code).unwrap();
    std::fs::write(dir.join("suite.toml"), "# mock suite\n").unwrap();
    let data_json = mock_check_data_json(
        "ACCEPT_WITHIN_SCOPE", &artifact_path, &sha256_hex(code), pal::target_info().mukoz_routine_target, &[], &[], &[],
    );
    let gate = VerificationGate::from_driver(MockDriver::from_data_json(0, data_json));
    core.register_slot(slot).expect("register slot");
    core.verify_and_promote_slot(slot, &gate, &GateRequest::new(dir.join("suite.toml"), dir.join("store")).artifact(&artifact_path))
        .expect("promote");
}

#[test]
fn verified_code_runs_only_inside_the_operands_its_check_exercised() {
    let dir = TempDirGuard::new("verified-env");
    let core = TrustedCore::new(dir.path().join("state")).expect("init core");
    promote_mock(dir.path(), &core, "slot.cap", &returning_out_cap_code());
    promote_mock(dir.path(), &core, "slot.ctx", &returning_ctx_code());

    // In-process dispatch (/call, NL dispatch, auto-heal retry, /rewrite --verify-input).
    let mut out = vec![0u8; 4096];
    let (status, _) = unsafe { core.dispatch_with_hostcalls("slot.cap", &[0u8; 64], &mut out, 500) }.expect("within bound");
    assert_eq!(status, 64, "out_cap is capped at the verified 64 bytes");
    let over = unsafe { core.dispatch_with_hostcalls("slot.cap", &[0u8; 65], &mut out, 500) };
    assert!(matches!(over, Err(CoreError::Dispatch(ref e)) if !e.is_runtime_fault()), "65 input bytes are refused: {over:?}");
    assert_eq!(core.slot_status("slot.cap").unwrap().active_generation, GenerationId::new(1), "a refusal is not a fault");
    // Every binding pins x0 = bv64(0): verified code never saw a HostCtx.
    let (ctx, _) = unsafe { core.dispatch_with_hostcalls("slot.ctx", &[], &mut out, 500) }.expect("ctx probe");
    assert_eq!(ctx, 0, "verified code receives the null HostCtx it was verified with");

    // Isolated dispatch.
    let cfg = pal::IsolatedCallConfig::default();
    assert_eq!(core.dispatch_isolated("slot.cap", &[], 4096, &cfg).expect("isolated").status, 64);
    assert!(core.dispatch_isolated("slot.cap", &[0u8; 65], 4096, &cfg).is_err(), "isolated over-bound input is refused");
}

#[test]
fn offline_tampered_artifact_digest_blocked_before_pal_mem() {
    let dir = TempDirGuard::new("offline-tamper");
    let state_dir = dir.path().join("state");
    let store_dir = dir.path().join("store");
    let suite_path = dir.path().join("suite.toml");
    let artifact_path = dir.path().join("cand.bin");

    let code = native_copy_code();
    std::fs::write(&suite_path, "# mock\n").unwrap();
    std::fs::write(&artifact_path, &code).unwrap();

    // Report claims a DIFFERENT SHA-256 than what is on disk.
    let fake_digest = sha256_hex(b"different-bytes");
    let target = pal::target_info().mukoz_routine_target;
    let data_json = mock_check_data_json(
        "ACCEPT_WITHIN_SCOPE",
        &artifact_path,
        &fake_digest,
        target,
        &[],
        &[],
        &[],
    );
    let gate = VerificationGate::from_driver(MockDriver::from_data_json(0, data_json));

    let core = TrustedCore::new(&state_dir).expect("init core");
    core.register_slot("slot.tamper").expect("register slot");

    let req = GateRequest::new(&suite_path, &store_dir).artifact(&artifact_path);
    let err = core
        .verify_and_promote_slot("slot.tamper", &gate, &req)
        .expect_err("tampered digest must be rejected fail-closed");

    assert!(matches!(
        err,
        CoreError::Gate(GateError::DigestMismatch {
            field: "artifact",
            ..
        })
    ));

    // Active generation untouched (remains gen-0 baseline; NO SlotStaged recorded!)
    let status = core.slot_status("slot.tamper").unwrap();
    assert_eq!(status.active_generation, GenerationId::BASELINE);
    assert_eq!(status.generation_count, 1);

    let recs = core.journal().records_for_slot("slot.tamper");
    assert_eq!(recs.len(), 2);
    let (registration, recs) = recs.split_first().unwrap();
    assert!(matches!(&registration.event, JournalEvent::SlotRegistered { slot_id } if slot_id == "slot.tamper"));
    assert!(matches!(
        &recs[0].event,
        JournalEvent::VerificationRecorded { admission, .. } if admission == "DIGEST_MISMATCH"
    ));
}

#[test]
fn offline_reject_hold_load_errors_and_fail_fast_all_block_promotion() {
    let dir = TempDirGuard::new("offline-denials");
    let state_dir = dir.path().join("state");
    let store_dir = dir.path().join("store");
    let suite_path = dir.path().join("suite.toml");
    let artifact_path = dir.path().join("cand.bin");

    let code = native_copy_code();
    let sha = sha256_hex(&code);
    std::fs::write(&suite_path, "# mock\n").unwrap();
    std::fs::write(&artifact_path, &code).unwrap();

    let target = pal::target_info().mukoz_routine_target;
    let core = TrustedCore::new(&state_dir).expect("init core");
    core.register_slot("slot.deny").expect("register slot");
    let req = GateRequest::new(&suite_path, &store_dir).artifact(&artifact_path);

    // 1. REJECT (exit 11) with counterexample IDs
    let reject_json = mock_check_data_json(
        "REJECT",
        &artifact_path,
        &sha,
        target,
        &["ensures failed"],
        &["cex-001"],
        &[],
    );
    let gate_reject = VerificationGate::from_driver(MockDriver::from_data_json(11, reject_json));
    let err = core
        .verify_and_promote_slot("slot.deny", &gate_reject, &req)
        .expect_err("REJECT must block");
    match err {
        CoreError::Gate(GateError::AdmissionDenied { admission, report }) => {
            assert_eq!(admission, Admission::Reject);
            assert_eq!(report.counterexample_ids, vec!["cex-001".to_string()]);
        }
        other => panic!("expected AdmissionDenied(Reject), got {other:?}"),
    }

    // 2. HOLD (exit 10: BUDGET_EXHAUSTED)
    let hold_budget = mock_check_data_json(
        "HOLD",
        &artifact_path,
        &sha,
        target,
        &["BUDGET_EXHAUSTED"],
        &[],
        &[],
    );
    let gate_hold1 = VerificationGate::from_driver(MockDriver::from_data_json(10, hold_budget));
    let err = core
        .verify_and_promote_slot("slot.deny", &gate_hold1, &req)
        .expect_err("HOLD BUDGET_EXHAUSTED must block");
    assert!(matches!(
        err,
        CoreError::Gate(GateError::AdmissionDenied {
            admission: Admission::Hold,
            ..
        })
    ));

    // 3. HOLD (exit 10: ENGINE_NOT_QUALIFIED)
    let hold_qual = mock_check_data_json(
        "HOLD",
        &artifact_path,
        &sha,
        target,
        &["ENGINE_NOT_QUALIFIED"],
        &[],
        &[],
    );
    let gate_hold2 = VerificationGate::from_driver(MockDriver::from_data_json(10, hold_qual));
    let err = core
        .verify_and_promote_slot("slot.deny", &gate_hold2, &req)
        .expect_err("HOLD ENGINE_NOT_QUALIFIED must block");
    assert!(matches!(
        err,
        CoreError::Gate(GateError::AdmissionDenied {
            admission: Admission::Hold,
            ..
        })
    ));

    // 4. Load error (exit 2: SFI_VIOLATION)
    let gate_sfi = VerificationGate::from_driver(MockDriver::from_error(GateError::DriverError {
        op: "check",
        code: "SFI_VIOLATION".to_string(),
        message: "forbidden instruction writing x18".to_string(),
        exit_code: Some(2),
    }));
    let err = core
        .verify_and_promote_slot("slot.deny", &gate_sfi, &req)
        .expect_err("SFI_VIOLATION must block");
    assert!(matches!(
        err,
        CoreError::Gate(GateError::DriverError { ref code, exit_code: Some(2), .. })
            if code == "SFI_VIOLATION"
    ));

    // 5. Load error (exit 2: SLOT_MISMATCH)
    let gate_slot = VerificationGate::from_driver(MockDriver::from_error(GateError::DriverError {
        op: "check",
        code: "SLOT_MISMATCH".to_string(),
        message: "byte modified outside slot window".to_string(),
        exit_code: Some(2),
    }));
    let err = core
        .verify_and_promote_slot("slot.deny", &gate_slot, &req)
        .expect_err("SLOT_MISMATCH must block");
    assert!(matches!(
        err,
        CoreError::Gate(GateError::DriverError { ref code, exit_code: Some(2), .. })
            if code == "SLOT_MISMATCH"
    ));

    // 6. --fail-fast is disallowed on admission path
    let ff_req = req.clone().fail_fast(true);
    let err = core
        .verify_and_promote_slot("slot.deny", &gate_reject, &ff_req)
        .expect_err("fail-fast must be disallowed for promotion");
    assert!(matches!(
        err,
        CoreError::Gate(GateError::FailFastDisallowedForAdmission)
    ));

    // Confirm slot remained strictly at baseline gen-0 across all 6 denials, and all 6 were logged!
    let status = core.slot_status("slot.deny").unwrap();
    assert_eq!(status.active_generation, GenerationId::BASELINE);
    assert_eq!(status.generation_count, 1);

    let recs = core.journal().records_for_slot("slot.deny");
    assert_eq!(recs.len(), 7);
    let (registration, recs) = recs.split_first().unwrap();
    assert!(matches!(&registration.event, JournalEvent::SlotRegistered { slot_id } if slot_id == "slot.deny"));
    let admissions: Vec<&str> = recs
        .iter()
        .map(|r| match &r.event {
            JournalEvent::VerificationRecorded { admission, .. } => admission.as_str(),
            other => panic!("expected VerificationRecorded, got {other:?}"),
        })
        .collect();
    assert_eq!(
        admissions,
        vec![
            "REJECT",
            "HOLD",
            "HOLD",
            "SFI_VIOLATION",
            "SLOT_MISMATCH",
            "FAIL_FAST_DISALLOWED",
        ]
    );
}

#[test]
fn admission_rejects_excluded_or_limited_regressions() {
    let dir = TempDirGuard::new("regression-limits");
    let artifact = dir.path().join("candidate.bin");
    let bytes = b"fixture";
    std::fs::write(&artifact, bytes).unwrap();
    let req = GateRequest::new(dir.path().join("suite.toml"), dir.path()).artifact(&artifact);
    for limitation in ["regression_cases_excluded", "regression_limit_reached_1"] {
        let data = mock_check_data_json(
            "ACCEPT_WITHIN_SCOPE",
            &artifact,
            &sha256_hex(bytes),
            pal::target_info().mukoz_routine_target,
            &[],
            &[],
            &[limitation],
        );
        let gate = VerificationGate::from_driver(MockDriver::from_data_json(0, data));
        assert!(
            gate.verify_candidate(&req).is_err(),
            "admitted {limitation}"
        );
    }
}

#[test]
fn admission_rejects_skipped_cases() {
    let dir = TempDirGuard::new("skipped-cases");
    let artifact = dir.path().join("candidate.bin");
    let bytes = b"fixture";
    std::fs::write(&artifact, bytes).unwrap();
    let req = GateRequest::new(dir.path().join("suite.toml"), dir.path()).artifact(&artifact);
    let accept = |limitations: &[&str]| {
        mock_check_data_json(
            "ACCEPT_WITHIN_SCOPE",
            &artifact,
            &sha256_hex(bytes),
            pal::target_info().mukoz_routine_target,
            &[],
            &[],
            limitations,
        )
    };
    let skipped = accept(&[]).replace("\"cases_skipped\":0", "\"cases_skipped\":3");
    assert!(skipped.contains("\"cases_skipped\":3"));
    for data in [skipped, accept(&["fail_fast_skipped_5_cases"])] {
        let gate = VerificationGate::from_driver(MockDriver::from_data_json(0, data));
        assert!(matches!(
            gate.verify_candidate(&req),
            Err(GateError::FailFastDisallowedForAdmission)
        ));
    }
    let gate = VerificationGate::from_driver(MockDriver::from_data_json(0, accept(&[])));
    assert!(gate.verify_candidate(&req).is_ok(), "control must admit");
}

#[test]
fn offline_real_ssh_keygen_attestation_passes_and_detects_tamper() {
    let dir = TempDirGuard::new("offline-attest");
    let state_dir = dir.path().join("state");
    let store_dir = dir.path().join("store");
    let suite_path = dir.path().join("suite.toml");
    let artifact_path = dir.path().join("cand.bin");
    let key_path = dir.path().join("owner_ed25519");
    let pub_key_path = dir.path().join("owner_ed25519.pub");
    let allowed_signers_path = dir.path().join("allowed_signers");
    let check_json_path = dir.path().join("check.json");
    let sig_path = dir.path().join("check.json.sig");

    // Generate ephemeral ed25519 key with empty passphrase
    let keygen = Command::new("ssh-keygen")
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
        .expect("invoke ssh-keygen to create ephemeral key");
    assert!(keygen.success(), "ssh-keygen key generation failed");

    let pub_key = std::fs::read_to_string(&pub_key_path).expect("read public key");
    let pub_key_trimmed = pub_key.trim();
    std::fs::write(
        &allowed_signers_path,
        format!("owner@kervex {pub_key_trimmed}\n"),
    )
    .expect("write allowed_signers");

    let code = native_copy_code();
    let sha = sha256_hex(&code);
    let target = pal::target_info().mukoz_routine_target;
    std::fs::write(&suite_path, "# mock\n").unwrap();
    std::fs::write(&artifact_path, &code).unwrap();

    let data_json = mock_check_data_json(
        "ACCEPT_WITHIN_SCOPE",
        &artifact_path,
        &sha,
        target,
        &[],
        &[],
        &[],
    );
    let envelope = format!(
        "{{\"api_version\":\"mukoz/1\",\"command\":\"check\",\"ok\":true,\"data\":{data_json},\"errors\":[]}}\n"
    );
    std::fs::write(&check_json_path, &envelope).unwrap();

    // Sign check.json with namespace `mukoz-attestation`
    let sign = Command::new("ssh-keygen")
        .args([
            "-Y",
            "sign",
            "-f",
            key_path.to_str().unwrap(),
            "-n",
            "mukoz-attestation",
            check_json_path.to_str().unwrap(),
        ])
        .status_guarded()
        .expect("invoke ssh-keygen -Y sign");
    assert!(sign.success(), "ssh-keygen -Y sign failed");
    assert!(
        sig_path.is_file(),
        "signature file check.json.sig must exist"
    );

    let gate = VerificationGate::from_driver(MockDriver::from_data_json(0, data_json.clone()));
    let core = TrustedCore::new(&state_dir).expect("init core");
    core.register_slot("slot.attested").expect("register slot");

    let att = AttestationRequirement::new(
        &sig_path,
        &allowed_signers_path,
        "owner@kervex",
        &check_json_path,
    );
    let req = GateRequest::new(&suite_path, &store_dir)
        .artifact(&artifact_path)
        .attestation(att.clone());

    // Valid attestation succeeds and promotes
    let promo = core
        .verify_and_promote_slot("slot.attested", &gate, &req)
        .expect("valid ssh-keygen attestation must succeed");
    assert_eq!(promo.generation.id, GenerationId::new(1));
    assert_eq!(
        promo.report.attestation.as_ref().unwrap().signer_identity,
        "owner@kervex"
    );

    for field in ["contract", "binding", "suite"] {
        let changed = data_json.replace(
            &sha256_hex(format!("mock-{field}").as_bytes()),
            &"9".repeat(64),
        );
        let changed_gate = VerificationGate::from_driver(MockDriver::from_data_json(0, changed));
        assert!(
            matches!(
                changed_gate.verify_candidate(&req),
                Err(GateError::AttestationFailed(_))
            ),
            "accepted different {field} scope"
        );
    }
    // A report without a target is malformed: refused before attestation is consulted.
    let missing_target = data_json.replace(&format!("\"target\":\"{target}\""), "\"target\":null");
    let missing_gate = VerificationGate::from_driver(MockDriver::from_data_json(0, missing_target));
    assert!(matches!(
        missing_gate.verify_candidate(&req),
        Err(GateError::Protocol(_))
    ));

    // Tamper 1 byte in check.json (flip '0' -> '1' in run_id) -> must fail closed!
    let mut tampered = std::fs::read(&check_json_path).unwrap();
    let idx = tampered
        .windows(11)
        .position(|w| w == b"run-mock-00")
        .expect("find run_id in check.json");
    tampered[idx + 10] = b'9';
    std::fs::write(&check_json_path, &tampered).unwrap();

    let err = core
        .verify_and_promote_slot("slot.attested", &gate, &req)
        .expect_err("1-byte tamper in signed check.json must fail attestation");
    assert!(matches!(
        err,
        CoreError::Gate(GateError::AttestationFailed(_))
    ));

    // Slot generation count did NOT advance on tampered attestation
    assert_eq!(
        core.slot_status("slot.attested").unwrap().generation_count,
        2 // baseline + gen-1 only
    );
}

// ---------------------------------------------------------------------------
// 2. Real Live `mukoz` E2E Tests (CLI driver against `slots/*`)
// ---------------------------------------------------------------------------

fn host_isa() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64"
    }
}

fn host_binding_dir() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macos-aarch64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x86_64"
    }
}

fn host_suite_name() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "suite.aarch64.toml"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "suite.x86_64.toml"
    }
}

#[test]
fn live_mukoz_copy_bounded_e2e_promote_deny_and_diagnose() {
    let mukoz_bin = find_live_mukoz_bin().expect("live mukoz binary required; set MUKOZ_BIN");
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let slot_dir = workspace.join("slots/copy_bounded");
    let suite = slot_dir.join(host_suite_name());
    let bind_dir = slot_dir.join("bindings").join(host_binding_dir());

    let good_bin = bind_dir.join("copy_bounded.bin");
    let mut_wrong = bind_dir.join("mut_wrong_result.bin");
    let mut_loop = bind_dir.join("mut_infinite_loop.bin");

    let tmp = TempDirGuard::new("live-copy-bounded");
    let store = tmp.path().join("mukoz_store");
    let state_dir = tmp.path().join("core_state");

    let gate = VerificationGate::with_cli(CliMukozDriver::with_binary(&mukoz_bin));

    // 1. Platform probe & qualify
    let qual = gate
        .ensure_qualified(host_isa(), &store)
        .expect("mukoz platform qualify must pass");
    assert!(qual.passed);

    // 2. Promote verified copy_bounded.bin and execute live!
    let core = TrustedCore::new(&state_dir).expect("init core");
    core.register_slot("slot.copy_bounded")
        .expect("register slot");

    let req_good = GateRequest::new(&suite, &store).artifact(&good_bin);
    let promo = core
        .verify_and_promote_slot("slot.copy_bounded", &gate, &req_good)
        .expect("copy_bounded.bin must verify and promote");
    assert_eq!(promo.generation.id, GenerationId::new(1));
    assert_eq!(promo.report.admission, Admission::AcceptWithinScope);
    assert!(!promo.report.release_authorized);
    assert_eq!(
        promo.report.scope.target,
        pal::target_info().mukoz_routine_target
    );

    let mut ctx = HostCtx::empty();
    let mut out = [0xAAu8; 16];
    let ret = unsafe { core.dispatch("slot.copy_bounded", &mut ctx, b"Kervex!", &mut out, 500) }
        .expect("live dispatch copy_bounded");
    assert_eq!(ret, 7);
    assert_eq!(&out[..7], b"Kervex!");
    assert_eq!(&out[7..], &[0xAAu8; 9]);

    // Overflow case: in_len > out_cap returns -1 and leaves out_buf untouched
    let mut small = [0x55u8; 3];
    let ret_err = unsafe { core.dispatch("slot.copy_bounded", &mut ctx, b"too-long", &mut small, 500) }
        .expect("live dispatch copy_bounded overflow");
    assert_eq!(ret_err, -1);
    assert_eq!(&small, &[0x55u8; 3]);

    // 3. mut_wrong_result.bin -> REJECT -> blocked; active gen stays 1; show + shrink + replay
    let req_wrong = GateRequest::new(&suite, &store).artifact(&mut_wrong);
    let err_wrong = core
        .verify_and_promote_slot("slot.copy_bounded", &gate, &req_wrong)
        .expect_err("mut_wrong_result.bin must be REJECTed");
    let cex_id = match err_wrong {
        CoreError::Gate(GateError::AdmissionDenied { admission, report }) => {
            assert_eq!(admission, Admission::Reject);
            assert!(
                !report.counterexample_ids.is_empty(),
                "REJECT must emit at least one counterexample ID"
            );
            report.counterexample_ids[0].clone()
        }
        other => panic!("expected AdmissionDenied(Reject), got {other:?}"),
    };
    assert_eq!(
        core.slot_status("slot.copy_bounded")
            .unwrap()
            .active_generation,
        GenerationId::new(1)
    );

    let diag = gate
        .diagnose_counterexample(&cex_id, &store, Some(32), true)
        .expect("show + shrink counterexample");
    assert!(!diag.show_json.is_empty());
    assert!(diag.shrink_json.is_some());

    let replay = gate
        .replay_counterexample(&cex_id, Some(&good_bin), &store)
        .expect("replay counterexample against fixed copy_bounded.bin");
    assert!(!replay.raw_json.is_empty());

    // 4. mut_infinite_loop.bin -> HOLD (BUDGET_EXHAUSTED) -> blocked
    let req_loop = GateRequest::new(&suite, &store).artifact(&mut_loop);
    let err_loop = core
        .verify_and_promote_slot("slot.copy_bounded", &gate, &req_loop)
        .expect_err("mut_infinite_loop.bin must HOLD");
    assert!(matches!(
        err_loop,
        CoreError::Gate(GateError::AdmissionDenied {
            admission: Admission::Hold,
            ..
        })
    ));

    // 5. AArch64 SFI mutant -> load-time SFI_VIOLATION (exit 2) -> blocked
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        let mut_sfi = bind_dir.join("mut_sfi_x18.bin");
        let req_sfi = GateRequest::new(&suite, &store).artifact(&mut_sfi);
        let err_sfi = core
            .verify_and_promote_slot("slot.copy_bounded", &gate, &req_sfi)
            .expect_err("mut_sfi_x18.bin must fail SFI_VIOLATION");
        assert!(matches!(
            err_sfi,
            CoreError::Gate(GateError::DriverError { ref code, exit_code: Some(2), .. })
                if code == "SFI_VIOLATION"
        ));
    }

    // Active generation is STILL gen-1 and healthy!
    assert_eq!(
        core.slot_status("slot.copy_bounded")
            .unwrap()
            .active_generation,
        GenerationId::new(1)
    );
    let ret2 = unsafe { core.dispatch("slot.copy_bounded", &mut ctx, b"ok", &mut out, 500) }
        .expect("gen-1 still healthy after denied candidates");
    assert_eq!(ret2, 2);
    assert_eq!(&out[..2], b"ok");
}

#[test]
fn live_mukoz_slot_surgery_e2e_promote_and_slot_mismatch() {
    let mukoz_bin = find_live_mukoz_bin().expect("live mukoz binary required; set MUKOZ_BIN");
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let slot_dir = workspace.join("slots/slot_surgery");
    let suite = slot_dir.join(host_suite_name());
    let bind_dir = slot_dir.join("bindings").join(host_binding_dir());

    let good_slot = bind_dir.join("good_slot.bin");
    let bad_outside = bind_dir.join("bad_outside_slot.bin");

    let tmp = TempDirGuard::new("live-slot-surgery");
    let store = tmp.path().join("mukoz_store");
    let state_dir = tmp.path().join("core_state");

    let gate = VerificationGate::with_cli(CliMukozDriver::with_binary(&mukoz_bin));
    gate.ensure_qualified(host_isa(), &store)
        .expect("qualify host");

    let core = TrustedCore::new(&state_dir).expect("init core");
    core.register_slot("slot.xor_transform")
        .expect("register slot");

    // 1. good_slot.bin -> ACCEPT_WITHIN_SCOPE -> promoted & executed live (out[i] = in[i] ^ 0x0f)
    let req_good = GateRequest::new(&suite, &store).artifact(&good_slot);
    let promo = core
        .verify_and_promote_slot("slot.xor_transform", &gate, &req_good)
        .expect("good_slot.bin must verify and promote");
    assert_eq!(promo.generation.id, GenerationId::new(1));
    assert_eq!(promo.report.admission, Admission::AcceptWithinScope);

    let mut ctx = HostCtx::empty();
    let input = b"ABCD";
    let mut out = [0xCCu8; 8];
    let ret = unsafe { core.dispatch("slot.xor_transform", &mut ctx, input, &mut out, 500) }
        .expect("live dispatch slot_surgery good_slot");
    assert_eq!(ret, 4);
    let expected: Vec<u8> = input.iter().map(|b| b ^ 0x0f).collect();
    assert_eq!(&out[..4], expected.as_slice());
    assert_eq!(&out[4..], &[0xCCu8; 4]);

    // 2. bad_outside_slot.bin -> load-time SLOT_MISMATCH (exit 2) -> blocked!
    let req_bad = GateRequest::new(&suite, &store).artifact(&bad_outside);
    let err_bad = core
        .verify_and_promote_slot("slot.xor_transform", &gate, &req_bad)
        .expect_err("bad_outside_slot.bin must fail SLOT_MISMATCH");
    assert!(matches!(
        err_bad,
        CoreError::Gate(GateError::DriverError { ref code, exit_code: Some(2), .. })
            if code == "SLOT_MISMATCH"
    ));

    // Active generation remains Gen 1 (good_slot.bin)
    assert_eq!(
        core.slot_status("slot.xor_transform")
            .unwrap()
            .active_generation,
        GenerationId::new(1)
    );
}
