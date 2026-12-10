use kervex::core::TrustedCore;
use kervex::journal::JournalEvent;
use kervex::pal::{HostCtx, TrapInfo, TrapKind};
use kervex::slot::{GenerationId, SlotError};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    dir: PathBuf,
    core: TrustedCore,
}

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trustroot-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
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
    f.core.slots().rollback_on_external_trap("test", GenerationId(1), trap());
    assert_eq!(f.state(), (2, 0));
    let records = f.core.journal().records();
    assert!(matches!(records[before].event, JournalEvent::SlotTrapFault { generation: 1, .. }));
    assert!(!records[before..].iter().any(|r| matches!(r.event, JournalEvent::SlotRolledBack { .. })));
    assert!(f.core.activate_generation("test", GenerationId(1)).is_err());
    f.core.slots().rollback_on_external_trap("test", GenerationId(2), trap());
    assert_eq!(f.state(), (0, 0));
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
    assert_eq!(f.core.dispatch("test", &mut ctx, &[], &mut [], 100).unwrap(), 0);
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

#[test]
fn isolated_hostcall_attempt_is_explicit_error_without_rollback() {
    let f = Fixture::new();
    for index in 0..3 {
        f.core.stage_and_activate("test", &hostcall_code(index), "hostcall").unwrap();
        let state = f.state();
        let count = f.core.journal().len();
        let err = f.core.dispatch_isolated("test", &[], 0, &Default::default()).unwrap_err();
        assert!(err.to_string().contains("hostcall"), "expected explicit unsupported hostcall error: {err}");
        assert_eq!(f.state(), state);
        assert_eq!(f.core.journal().len(), count);
    }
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
            let (ret, hc) = f.core.dispatch_with_hostcalls("test", &[], &mut [], 500).unwrap();
            assert_eq!(ret as u64 & 15, hc.generation_id(), "metadata must match immutable code tag");
            assert_eq!(ret as u64 >> 4, hc.generation_id(), "native get_generation must match");
        }
    });
}
