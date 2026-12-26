//! Persistent conformance test runner for `kervex-native`.
//!
//! All tests are explicit `#[test]` functions (NO `macro_rules!`) so static call
//! edges remain visible to `codegraphen`. Do not edit during Phase B.

use kervex_native::{
    DefaultAuditJournal, DefaultAuditTool, DefaultExecutableMemory, DefaultHostcall,
    DefaultLinkedAssembly, DefaultOverlay, DefaultRegressionStore, DefaultSlotRegistry,
    DefaultTrapDispatcher, DefaultTrustedCore, DefaultVerificationGate,
};
use kervex_native_spec::conformance;
use kervex_native_spec::{
    Admission, DriverCheckOutput, DriverCheckRequest, GateError, GateRequest, MukozDriver,
    TrapInfo, TrapKind,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "kervex-native-conf-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

struct StubMukozDriver {
    admission: Admission,
    artifact_digest: String,
}

impl StubMukozDriver {
    fn hold() -> Self {
        Self {
            admission: Admission::Hold,
            artifact_digest: "0".repeat(64),
        }
    }

    fn accept_with_digest(digest: &str) -> Self {
        Self {
            admission: Admission::AcceptWithinScope,
            artifact_digest: digest.to_string(),
        }
    }
}

impl MukozDriver for StubMukozDriver {
    fn name(&self) -> &str {
        "stub"
    }

    fn platform_probe(&self, _store: &Path) -> Result<String, GateError> {
        Ok(r#"{"host_id":"stub-host"}"#.to_string())
    }

    fn platform_qualify(&self, isa: &str, _store: &Path) -> Result<String, GateError> {
        Ok(format!(r#"{{"isa":"{}","passed":true}}"#, json_escape(isa)))
    }

    fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
        let artifact_path = req
            .artifact
            .as_deref()
            .map(|p| json_escape(&p.display().to_string()))
            .unwrap_or_else(|| "artifact.bin".to_string());
        let artifact_bytes = req
            .artifact
            .as_deref()
            .and_then(|p| std::fs::metadata(p).ok())
            .map_or(0, |m| m.len());
        let cases_failed = u64::from(self.admission == Admission::Reject);
        let data_json = format!(
            r#"{{"run_id":"run-stub-1","execution":"completed","assessment":{{"admission":"{admission}","reasons":[],"release_authorized":false,"scope":{{"contract":"slot.stub","binding":"slot.stub@test","contract_digest":"{c}","binding_digest":"{b}","suite_digest":"{s}","evaluator":"mukoz-0.1.0","target":"x86_64/raw/sysv-x86_64/none","artifact":{{"path":"{artifact_path}","digest":"{d}","bytes":{artifact_bytes}}},"modules":[],"input_summary":{{"input.src":{{"type":"bytes","len_min":0,"len_max":64}}}},"cases_planned":1,"cases_completed":1,"cases_failed":{cases_failed},"cases_skipped":0}},"limitations":[]}},"claims":[],"findings":[]}}"#,
            admission = self.admission.as_str(),
            c = "a".repeat(64),
            b = "b".repeat(64),
            s = "c".repeat(64),
            d = json_escape(&self.artifact_digest),
        );
        let raw_stdout = format!(
            r#"{{"api_version":"mukoz/1","command":"check","ok":true,"data":{data_json},"errors":[]}}"#
        );
        Ok(DriverCheckOutput {
            exit_code: Some(self.admission.gate_exit_code()),
            data_json,
            raw_stdout,
        })
    }

    fn show(&self, id: &str, _disasm: bool, _store: &Path) -> Result<String, GateError> {
        Ok(format!(
            r#"{{"id":"{}","kind":"counterexample"}}"#,
            json_escape(id)
        ))
    }

    fn shrink(
        &self,
        id: &str,
        _budget: Option<usize>,
        _store: &Path,
    ) -> Result<String, GateError> {
        Ok(format!(r#"{{"id":"{}","shrunk":true}}"#, json_escape(id)))
    }

    fn replay(
        &self,
        id: &str,
        _artifact: Option<&Path>,
        _store: &Path,
    ) -> Result<String, GateError> {
        Ok(format!(
            r#"{{"id":"{}","replayed":true}}"#,
            json_escape(id)
        ))
    }

    fn sfi_check(&self, _artifact: &Path, profile: Option<&str>) -> Result<String, GateError> {
        Ok(format!(
            r#"{{"allowed":true,"profile":"{}","sha256":"{}"}}"#,
            json_escape(profile.unwrap_or("aarch64-leaf-v1")),
            "0".repeat(64)
        ))
    }
}

#[test]
fn wx_code_region_lifecycle() {
    conformance::contract_wx_code_region_lifecycle(&DefaultExecutableMemory);
}

#[test]
fn wx_rejects_zero_and_low_fixed_addr() {
    conformance::contract_wx_rejects_zero_and_low_fixed_addr(&DefaultExecutableMemory);
}

#[test]
fn wx_data_region_rw_ro_toggle() {
    conformance::contract_wx_data_region_rw_ro_toggle(&DefaultExecutableMemory);
}

#[test]
fn wx_qn1_hardened_jit_mode() {
    conformance::contract_qn1_hardened_jit_mode(&DefaultExecutableMemory);
}

#[test]
fn trap_isolated_call_rejects_zero_timeout() {
    conformance::contract_trap_isolated_call_rejects_zero_timeout(&DefaultTrapDispatcher);
}

#[test]
fn trap_qn2_f8_r10a_boundary() {
    conformance::contract_trap_none_kind_and_qn2(&DefaultTrapDispatcher);
}

#[test]
fn gate_rejects_fail_fast_admission() {
    let tmp = TestTempDir::new("gate_fail_fast");
    let suite = tmp.path().join("suite.toml");
    let store = tmp.path().join("store");
    std::fs::write(&suite, "").expect("write suite.toml");
    std::fs::create_dir_all(&store).expect("create store dir");
    let gate = DefaultVerificationGate::with_driver(Box::new(StubMukozDriver::hold()));
    conformance::contract_gate_rejects_fail_fast_admission(&gate, &suite, &store);
}

#[test]
fn gate_denies_non_accept_verdicts() {
    let tmp = TestTempDir::new("gate_hold");
    let suite = tmp.path().join("suite.toml");
    let store = tmp.path().join("store");
    std::fs::write(&suite, "").expect("write suite.toml");
    std::fs::create_dir_all(&store).expect("create store dir");
    let gate = DefaultVerificationGate::with_driver(Box::new(StubMukozDriver::hold()));
    conformance::contract_gate_denies_non_accept_verdicts(&gate, &suite, &store);
}

#[test]
fn gate_rejects_digest_mismatch() {
    let tmp = TestTempDir::new("gate_digest_mismatch");
    let suite = tmp.path().join("suite.toml");
    let store = tmp.path().join("store");
    let artifact = tmp.path().join("artifact.bin");
    std::fs::write(&suite, "").expect("write suite.toml");
    std::fs::create_dir_all(&store).expect("create store dir");
    std::fs::write(&artifact, b"kervex-artifact").expect("write artifact.bin");
    let gate = DefaultVerificationGate::with_driver(Box::new(
        StubMukozDriver::accept_with_digest(&"0".repeat(64)),
    ));
    let mut req = GateRequest::new(&suite, &store);
    req.artifact = Some(artifact);
    conformance::contract_gate_rejects_digest_mismatch(&gate, &req);
}

#[test]
fn gate_qn4_mukoz_api_driver_compat() {
    let gate = DefaultVerificationGate::with_driver(Box::new(StubMukozDriver::hold()));
    conformance::contract_gate_qn4_mukoz_api_driver_compat(&gate);
}

#[test]
fn gate_qn5_linked_entry_and_link_digest() {
    let gate = DefaultVerificationGate::with_driver(Box::new(StubMukozDriver::hold()));
    conformance::contract_gate_qn5_linked_entry_and_link_digest(&gate);
}

#[test]
fn slot_monotonic_generations_and_empty_code() {
    let slots = DefaultSlotRegistry::new();
    conformance::contract_slot_monotonic_generations_and_empty_code(
        &slots,
        "slot.test",
        &[0x90, 0xc3],
    );
}

#[test]
fn slot_faulted_generation_banned_from_reactivation() {
    let slots = DefaultSlotRegistry::new();
    let trap = TrapInfo {
        kind: TrapKind::Ill,
        fault_addr: 0,
        fault_pc: 0,
    };
    conformance::contract_slot_faulted_generation_banned_from_reactivation(
        &slots,
        "slot.fault",
        &[0x90, 0xc3],
        trap,
    );
}

#[test]
fn slot_exhausted_fallback_disables_dispatch() {
    let slots = DefaultSlotRegistry::new();
    let trap = TrapInfo {
        kind: TrapKind::Segv,
        fault_addr: 0,
        fault_pc: 0,
    };
    conformance::contract_slot_exhausted_fallback_disables_dispatch(
        &slots,
        "slot.disabled",
        trap,
    );
}

#[test]
fn slot_qn6_lock_hierarchy_and_durable_intent() {
    let slots = DefaultSlotRegistry::new();
    conformance::contract_slot_qn6_lock_hierarchy_and_durable_intent(&slots);
}

#[test]
fn journal_readonly_never_creates_lock_or_repairs() {
    let tmp = TestTempDir::new("journal_ro");
    std::fs::write(tmp.path().join("audit_journal.jsonl"), b"{\"seq\":1")
        .expect("write unterminated journal");
    let journal = DefaultAuditJournal::new();
    conformance::contract_journal_readonly_never_creates_lock_or_repairs(&journal, tmp.path());
}

#[test]
fn journal_monotonic_seq() {
    let tmp = TestTempDir::new("journal_seq");
    let journal = DefaultAuditJournal::new();
    conformance::contract_journal_monotonic_seq(&journal, tmp.path());
}

#[test]
fn journal_qn8_implicit_baseline_replay() {
    let journal = DefaultAuditJournal::new();
    conformance::contract_journal_qn8_implicit_baseline_replay(&journal);
}

#[test]
fn overlay_rejects_overlapping_layers() {
    let tmp = TestTempDir::new("overlay_overlap");
    conformance::contract_overlay_rejects_overlapping_layers(
        &DefaultOverlay,
        tmp.path(),
        "macos-aarch64",
    );
}

#[test]
fn overlay_refuses_symlinks_in_cow() {
    let tmp = TestTempDir::new("overlay_symlink");
    let seed_slot = tmp.path().join("seed").join("seed_slot");
    let user_slots = tmp.path().join("user_slots");
    let target = tmp.path().join("target_suite.toml");
    std::fs::create_dir_all(&seed_slot).expect("create seed_slot dir");
    std::fs::create_dir_all(&user_slots).expect("create user_slots dir");
    std::fs::write(&target, "").expect("write symlink target");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, seed_slot.join("suite.toml")).expect("create symlink");
    conformance::contract_overlay_refuses_symlinks_in_cow(
        &DefaultOverlay,
        &seed_slot,
        &user_slots,
    );
}

#[test]
fn overlay_qn9_atomic_exchange_and_dry_run() {
    conformance::contract_overlay_qn9_atomic_exchange_and_dry_run(&DefaultOverlay);
}

#[test]
fn hostcall_abi_and_sanitization() {
    conformance::contract_hostcall_abi_and_sanitization(&DefaultHostcall);
}

#[test]
fn hostcall_qn7_null_ctx_for_verified() {
    conformance::contract_hostcall_qn7_null_ctx_for_verified(&DefaultHostcall);
}

#[test]
fn linked_rejects_unadmitted_entry() {
    conformance::contract_linked_rejects_unadmitted_entry(&DefaultLinkedAssembly, "other.sym");
}

#[test]
fn linked_qn12_single_set_and_destructive_swap() {
    conformance::contract_linked_qn12_single_set_and_destructive_swap(&DefaultLinkedAssembly);
}

#[test]
fn regression_monotonic_no_materialize_qn11() {
    conformance::contract_regression_monotonic_no_materialize_qn11(&DefaultRegressionStore, b"boom");
}

#[test]
fn audit_bundle_rejects_missing_dir() {
    let tmp = TestTempDir::new("audit_missing");
    let missing = tmp.path().join("missing_bundle");
    conformance::contract_audit_bundle_rejects_missing_dir(&DefaultAuditTool, &missing);
}

#[test]
fn core_toctou_and_qn13() {
    conformance::contract_core_toctou_and_qn13(&DefaultTrustedCore);
}

#[cfg(feature = "rewrite")]
#[test]
fn rewrite_option_b_only() {
    conformance::contract_rewrite_option_b_only(&kervex_native::DefaultSelfRewritingLoop);
}
