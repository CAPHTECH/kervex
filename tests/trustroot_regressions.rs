use kervex::core::TrustedCore;
use kervex::journal::JournalEvent;
use kervex::pal::{HostCtx, TrapInfo, TrapKind};
use kervex::slot::{GenerationId, SlotError};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);
static BASELINE_CALLS: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" fn counted_baseline(_: *mut HostCtx, _: *const u8, _: usize, _: *mut u8, _: usize) -> i64 {
    BASELINE_CALLS.fetch_add(1, Ordering::SeqCst);
    0
}

struct Fixture {
    dir: PathBuf,
    core: TrustedCore,
}

fn state_dir() -> PathBuf {
    std::env::temp_dir().join(format!(
        "trustroot-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ))
}

impl Fixture {
    fn new() -> Self {
        let dir = state_dir();
        let core = TrustedCore::new(&dir).unwrap();
        core.register_slot("test").unwrap();
        for _ in 0..2 {
            core.stage_and_activate("test", returning_code(), "return").unwrap();
        }
        Self { dir, core }
    }

    fn state(&self) -> (u64, u64) {
        let status = self.core.slot_status("test").unwrap();
        (status.active_generation.0, status.fallback_generation.0)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

fn returning_code() -> &'static [u8] {
    #[cfg(target_arch = "aarch64")]
    { &[0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6] }
    #[cfg(target_arch = "x86_64")]
    { &[0x31, 0xc0, 0xc3] }
}

fn trap() -> TrapInfo {
    TrapInfo { kind: TrapKind::Ill, fault_addr: 0, fault_pc: 1 }
}

#[test]
fn reactivating_older_generation_rolls_back_strictly_to_baseline() {
    let f = Fixture::new();
    f.core.activate_generation("test", GenerationId(1)).unwrap();
    f.core.rollback_slot("test", "manual").unwrap();
    assert_eq!(f.state(), (0, 0));
    assert!(matches!(f.core.slots().rollback("test", "again"), Err(SlotError::NoFallbackAvailable(_))));
}

#[test]
fn activating_baseline_cannot_create_forward_rollback() {
    let f = Fixture::new();
    f.core.activate_generation("test", GenerationId(0)).unwrap();
    assert_eq!(f.state(), (0, 0));
    assert!(matches!(f.core.slots().rollback("test", "again"), Err(SlotError::NoFallbackAvailable(_))));
}

#[test]
fn stale_external_trap_does_not_journal_rollback_or_remain_a_fallback() {
    let f = Fixture::new();
    let before = f.core.journal().records().len();
    let error = f.core.slots().rollback_on_external_trap("test", GenerationId(1), trap());
    assert!(!error.to_string().contains("rolled back"), "stale report is not a switch: {error}");
    assert_eq!(f.state(), (2, 0));
    let records = f.core.journal().records();
    assert!(matches!(records[before].event, JournalEvent::SlotTrapFault { generation: 1, .. }));
    assert!(!records[before..].iter().any(|r| matches!(r.event, JournalEvent::SlotRolledBack { .. })));
    assert!(f.core.activate_generation("test", GenerationId(1)).is_err());
    f.core.slots().rollback_on_external_trap("test", GenerationId(2), trap());
    assert_eq!(f.state(), (0, 0));
}

#[test]
fn failed_baseline_is_journaled_and_never_selected_again() {
    let f = Fixture::new();
    f.core.activate_generation("test", GenerationId(0)).unwrap();
    let before = f.core.journal().len();
    let _ = f.core.slots().rollback_on_external_trap("test", GenerationId(0), trap());
    assert_eq!(f.core.journal().len(), before + 1, "baseline fault needs audit evidence");
    assert!(f.core.activate_generation("test", GenerationId(0)).is_err());
    let mut ctx = HostCtx::empty();
    assert!(unsafe { f.core.dispatch("test", &mut ctx, &[], &mut [], 100) }.is_err(), "failed baseline must not execute");
    f.core.activate_generation("test", GenerationId(1)).unwrap();
    assert!(!f.core.slot_status("test").unwrap().fallback_available);
    assert!(f.core.rollback_slot("test", "failed baseline unavailable").is_err());
    let _ = f.core.slots().rollback_on_external_trap("test", GenerationId(1), trap());
    assert!(f.core.slots().active_generation("test").is_err(), "no eligible rollback target remains");
    assert!(unsafe { f.core.dispatch("test", &mut ctx, &[], &mut [], 100) }.is_err());
    let report = kervex::audit::audit_journal(&f.dir, None).unwrap();
    assert!(report.ok, "clean disabled transition must audit: {:?}", report.findings);
    let journal = f.core.journal();
    let mut manifest = journal.load_manifest().unwrap().unwrap();
    assert!(!manifest.slots[0].dispatchable);
    let incomplete = manifest.to_json_string().replace(",\"dispatchable\":false", "");
    assert!(kervex::journal::SlotManifestSnapshot::from_json_str(&incomplete).is_err());
    manifest.slots[0].dispatchable = true;
    journal.save_manifest(&manifest).unwrap();
    assert!(!kervex::audit::audit_journal(&f.dir, None).unwrap().ok, "audit must reject a false enabled status");

    f.core.activate_generation("test", GenerationId(2)).unwrap();
    let mut manifest = journal.load_manifest().unwrap().unwrap();
    assert!(manifest.slots[0].dispatchable);
    assert_eq!(manifest.slots[0].active_generation, 2);
    assert!(kervex::audit::audit_journal(&f.dir, None).unwrap().ok);
    manifest.slots[0].active_sha256 = "0".repeat(64);
    journal.save_manifest(&manifest).unwrap();
    assert!(!kervex::audit::audit_journal(&f.dir, None).unwrap().ok, "enabled digest mismatch must still fail");
}

#[test]
fn isolated_baseline_rejects_required_sandbox_before_execution() {
    let f = Fixture::new();
    unsafe { f.core.register_slot_with_baseline("counted", counted_baseline, "counter") }.unwrap();
    let before = BASELINE_CALLS.load(Ordering::SeqCst);
    let config = kervex::pal::IsolatedCallConfig { require_sandbox: true, ..Default::default() };
    assert!(f.core.dispatch_isolated("counted", &[], 0, &config).is_err());
    assert_eq!(BASELINE_CALLS.load(Ordering::SeqCst), before, "policy rejection must precede baseline side effects");
}

unsafe extern "C" fn faulting_baseline(_: *mut HostCtx, _: *const u8, _: usize, _: *mut u8, _: usize) -> i64 {
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!("udf #0", options(noreturn));
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!("ud2", options(noreturn));
}

#[test]
fn real_custom_baseline_fault_disables_and_captures_regression() {
    let f = Fixture::new();
    unsafe { f.core.register_slot_with_baseline("bad", faulting_baseline, "faulting custom baseline") }.unwrap();
    let suite = f.dir.join("suite.toml");
    std::fs::write(&suite, "schema = \"mukoz.suite/1\"\n").unwrap();
    let error = unsafe { f.core.dispatch_with_regression_capture("bad", &suite, "input", b"bad", &mut [], 100) }.unwrap_err();
    assert!(matches!(error, kervex::core::CoreError::Dispatch(kervex::slot::DispatchError::TrappedNoFallback { .. })));
    assert!(!f.core.slot_status("bad").unwrap().dispatchable);
    assert!(f.core.slots().active_generation("bad").is_err());
    assert!(std::fs::read_to_string(suite).unwrap().contains("626164"));
    assert!(f.core.journal().records_for_slot("bad").iter().any(|r| matches!(r.event, JournalEvent::SlotTrapFault { generation: 0, .. })));
}

#[test]
fn audit_distinguishes_new_registration_from_forged_reenable_after_fault() {
    let dir = state_dir();
    let old = TrustedCore::new(&dir).unwrap();
    let slot = "restart";
    let audit = || kervex::audit::audit_journal(&dir, None).unwrap();
    // SAFETY: this fixture executes one native illegal instruction, with no Rust
    // unwinding, resource ownership, or guest memory writes.
    unsafe { old.register_slot_with_baseline(slot, faulting_baseline, "fault probe") }.unwrap();
    let error = old.dispatch_isolated(slot, &[], 0, &Default::default()).unwrap_err();
    assert!(matches!(error, kervex::core::CoreError::Dispatch(kervex::slot::DispatchError::TrappedNoFallback { .. })));
    let journal = old.journal();
    let mut manifest = journal.load_manifest().unwrap().unwrap();
    assert!(!manifest.slots[0].dispatchable);
    assert!(audit().ok, "the original disabled lifetime must audit");

    assert!(matches!(old.slots().register_slot(slot), Err(SlotError::SlotAlreadyExists(_))));
    manifest.slots[0].dispatchable = true;
    journal.save_manifest(&manifest).unwrap();
    let forged = audit();
    assert!(!forged.ok);
    assert!(forged.findings.iter().any(|finding| finding.code == "MANIFEST_JOURNAL_MISMATCH"));
    manifest.slots[0].dispatchable = false;
    journal.save_manifest(&manifest).unwrap();

    drop(old);

    let fresh = TrustedCore::new(&dir).unwrap();
    let status = fresh.register_slot(slot).unwrap();
    assert_eq!(status.active_generation, GenerationId::BASELINE);
    assert_eq!(status.generation_count, 1);
    assert!(status.dispatchable);
    assert_eq!(fresh.dispatch_isolated(slot, &[], 0, &Default::default()).unwrap().status, 0);
    let report = audit();
    let events = fresh.journal().records_for_slot(slot);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(report.ok, "clean restart and registration must audit without promotion: {:?}", report.findings);
    assert_eq!(events.iter().map(|rec| rec.event.kind()).collect::<Vec<_>>(), [
        "SlotRegistered", "SlotTrapFault", "SlotRegistered",
    ]);
}

#[test]
fn append_failure_does_not_publish_explicit_transitions_but_faults_recover() {
    let f = Fixture::new();
    let path = f.core.journal().journal_path();
    let backup = path.with_extension("backup");
    std::fs::rename(path, &backup).unwrap();
    std::fs::create_dir(path).unwrap();
    let count = f.core.journal().len();
    assert!(f.core.activate_generation("test", GenerationId(1)).is_err());
    assert_eq!(f.state(), (2, 1), "append failure must not publish activation");
    assert!(f.core.rollback_slot("test", "manual").is_err());
    assert_eq!(f.state(), (2, 1), "append failure must not publish manual rollback");
    assert!(f.core.stage_generation("test", returning_code(), "failed stage").is_err());
    assert_eq!(f.core.slot_status("test").unwrap().generation_count, 3, "failed staging must not expose an unjournaled generation");
    let err = f.core.slots().rollback_on_external_trap("test", GenerationId(2), trap());
    assert!(matches!(err, kervex::slot::DispatchError::TrappedAndRolledBack { journal_error: Some(_), .. }));
    assert_eq!(f.state(), (1, 0));
    assert_eq!(f.core.journal().len(), count);
    std::fs::remove_dir(path).unwrap();
    std::fs::rename(backup, path).unwrap();
    let mut ctx = HostCtx::empty();
    assert_eq!(unsafe { f.core.dispatch("test", &mut ctx, &[], &mut [], 100) }.unwrap(), 0);
}

#[test]
fn isolated_zero_timeout_is_rejected_before_fork() {
    let cfg = kervex::pal::IsolatedCallConfig { timeout_ms: 0, ..Default::default() };
    assert!(matches!(kervex::pal::trap::isolated_call(returning_code(), &[], 0, &cfg),
        Err(kervex::pal::PalError::InvalidArgument(_))));
}

fn hostcall_code(index: u32) -> Vec<u8> {
    #[cfg(target_arch = "aarch64")]
    {
        // Save LR; load hostcall table then callback; invoke with non-null user data.
        [0xa9bf7bfdu32, 0xf9400409, 0xf9400129 | ((1 + index) << 10),
            0xf9400000, 0xd63f0120, 0xa8c17bfd, 0xd65f03c0]
            .into_iter().flat_map(u32::to_le_bytes).collect()
    }
    #[cfg(target_arch = "x86_64")]
    {
        vec![0x48,0x83,0xec,0x08, 0x48,0x8b,0x47,0x08,
            0x48,0x8b,0x40,(8 + index * 8) as u8, 0x48,0x8b,0x3f,
            0xff,0xd0, 0x48,0x83,0xc4,0x08, 0xc3]
    }
}

/// The worker calls code exactly as verification did: with a null `HostCtx`.
/// No hostcall path exists there, so an attempt is a guest fault and rolls back.
#[test]
fn isolated_hostcall_attempt_is_a_guest_fault_and_rolls_back() {
    use kervex::core::CoreError;
    use kervex::slot::DispatchError;
    let f = Fixture::new();
    for index in 0..3 {
        f.core.stage_and_activate("test", &hostcall_code(index), "hostcall").unwrap();
        let (active, fallback) = f.state();
        let count = f.core.journal().len();
        let err = f.core.dispatch_isolated("test", &[], 0, &Default::default()).unwrap_err();
        assert!(matches!(err, CoreError::Dispatch(DispatchError::TrappedAndRolledBack {
            trapped_generation, rolled_back_to, journal_error: None,
            trap_info: TrapInfo { kind: TrapKind::Segv | TrapKind::Bus, .. }, ..
        }) if trapped_generation.0 == active && rolled_back_to.0 == fallback), "{err:?}");
        assert_eq!(f.state().0, fallback);
        assert!(f.core.journal().len() > count, "the rollback must be journaled");
    }
}

#[test]
fn native_invalid_log_buffer_is_rejected_without_core_fault_or_rollback() {
    let f = Fixture::new();
    let mut code = hostcall_code(0);
    #[cfg(target_arch = "aarch64")]
    code.splice(16..16, [0x52800001u32, 0xd2800022, 0xd2800083].into_iter().flat_map(u32::to_le_bytes));
    #[cfg(target_arch = "x86_64")]
    code.splice(15..15, [0x31, 0xf6, 0xba, 1, 0, 0, 0, 0xb9, 4, 0, 0, 0]);
    // Arguments to log_bytes: live registered ctx, level=0, ptr=1, len=4.
    f.core.stage_and_activate("test", &code, "invalid log pointer").unwrap();
    let before = f.core.journal().len();
    let state = f.state();
    let (result, context) = unsafe { f.core.dispatch_with_hostcalls("test", &[], &mut [], 100) }.unwrap();
    assert_eq!(result, -3);
    assert!(context.logs().is_empty());
    assert_eq!(f.state(), state);
    assert_eq!(f.core.journal().len(), before);
}

fn generation_tagged_code(tag: u32) -> Vec<u8> {
    let mut code = hostcall_code(2);
    #[cfg(target_arch = "aarch64")]
    {
        code.truncate(code.len() - 4); // replace final ret
        for insn in [0xd37cec00, 0x91000000 | (tag << 10), 0xd65f03c0] {
            code.extend(insn.to_le_bytes()); // lsl x0,#4; add x0,#tag; ret
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        code.pop();
        code.extend([0x48, 0xc1, 0xe0, 0x04, 0x48, 0x83, 0xc0, tag as u8, 0xc3]);
    }
    code
}

#[test]
fn concurrent_hostcall_generation_matches_executed_code() {
    let f = Fixture::new();
    // Tag each body with its immutable generation id, independently of hostcalls.
    for id in 3..=4 {
        let generation = f.core.stage_generation("test", &generation_tagged_code(id), "tagged").unwrap();
        assert_eq!(generation.id.0, id as u64);
    }
    f.core.activate_generation("test", GenerationId(3)).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for i in 0..100 {
                f.core.activate_generation("test", GenerationId(3 + i % 2)).unwrap();
            }
        });
        for _ in 0..100 {
            let (ret, hc) = unsafe { f.core.dispatch_with_hostcalls("test", &[], &mut [], 500) }.unwrap();
            assert_eq!(ret as u64 & 15, hc.generation_id(), "metadata must match immutable code tag");
            assert_eq!(ret as u64 >> 4, hc.generation_id(), "native get_generation must match");
        }
    });
}
