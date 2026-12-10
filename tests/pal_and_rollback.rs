//! End-to-end Phase 1 integration tests for Kervex Trusted Core & Thin PAL.
//!
//! Uses REAL native machine code for the active host ISA:
//! - `macos-aarch64` (`apple-arm64`)
//! - `linux-x86_64`  (`sysv-x86_64`)
//!
//! Covers:
//! 1. W^X stage, seal, and native dispatch of Generation 1.
//! 2. Atomic swap to Generation 2 and journal verification.
//! 3. Fault injection (`SIGILL`) -> containment + atomic rollback to Gen 2 + recovery.
//! 4. Fault injection (`SIGSEGV` / `SIGBUS` null dereference) -> rollback to Gen 2 + recovery.
//! 5. Fault injection (`Timeout` infinite loop) -> rollback to Gen 2 + recovery.
//! 6. Audit Journal reload from disk verifying provenance SHA-256 digests, rollback trail,
//!    and atomic manifest snapshot.

use kervex::core::TrustedCore;
use kervex::journal::{sha256_hex, AuditJournal, JournalEvent};
use kervex::pal::{HostCtx, PalError, TrapInfo, TrapKind};
use kervex::slot::{DispatchError, GenerationId};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_state_dir(tag: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "kervex-e2e-{}-{}-{}",
        tag,
        std::process::id(),
        seq
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

// ---------------------------------------------------------------------------
// Native Machine Code Payloads (Host ISA)
//
// C-ABI signature (`SlotEntryFn`):
//   extern "C" fn(ctx: *mut HostCtx, in_ptr: *const u8, in_len: usize,
//                 out_ptr: *mut u8, out_cap: usize) -> i64
//
// AArch64 (`apple-arm64`): x0=ctx, x1=in_ptr, x2=in_len, x3=out_ptr, x4=out_cap -> x0
// x86-64  (`sysv-x86_64`): rdi=ctx, rsi=in_ptr, rdx=in_len, rcx=out_ptr, r8=out_cap -> rax
// ---------------------------------------------------------------------------

/// Generation 1: Bounded copy `in_ptr[0..n]` -> `out_ptr[0..n]` (`n = min(in_len, out_cap)`),
/// returning `n as i64`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn code_gen1_bounded_copy() -> Vec<u8> {
    let insns: &[u32] = &[
        0xEB04_005F, // cmp x2, x4
        0x9A84_9042, // csel x2, x2, x4, ls
        0xD280_0005, // mov x5, #0
        0xEB02_00BF, // loop: cmp x5, x2
        0x5400_00A2, // b.hs done (+20 bytes)
        0x3865_6826, // ldrb w6, [x1, x5]
        0x3825_6866, // strb w6, [x3, x5]
        0x9100_04A5, // add x5, x5, #1
        0x17FF_FFFB, // b loop (-20 bytes)
        0xAA05_03E0, // done: mov x0, x5
        0xD65F_03C0, // ret
    ];
    insns.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Generation 2: Bounded deterministic transform `out_ptr[i] = in_ptr[i].wrapping_add(1)`
/// for `i < min(in_len, out_cap)`, returning `n as i64`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn code_gen2_inc_bytes() -> Vec<u8> {
    let insns: &[u32] = &[
        0xEB04_005F, // cmp x2, x4
        0x9A84_9042, // csel x2, x2, x4, ls
        0xD280_0005, // mov x5, #0
        0xEB02_00BF, // loop: cmp x5, x2
        0x5400_00C2, // b.hs done (+24 bytes)
        0x3865_6826, // ldrb w6, [x1, x5]
        0x1100_04C6, // add w6, w6, #1
        0x3825_6866, // strb w6, [x3, x5]
        0x9100_04A5, // add x5, x5, #1
        0x17FF_FFFA, // b loop (-24 bytes)
        0xAA05_03E0, // done: mov x0, x5
        0xD65F_03C0, // ret
    ];
    insns.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Fault payload: Illegal instruction (`udf #0` = `0x0000_0000`).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn code_fault_sigill() -> Vec<u8> {
    0x0000_0000u32.to_le_bytes().to_vec()
}

/// Fault payload: Null-pointer dereference read (`mov x9, #0; ldr x0, [x9]; ret`).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn code_fault_sigsegv() -> Vec<u8> {
    let insns: &[u32] = &[
        0xD280_0009, // mov x9, #0
        0xF940_0120, // ldr x0, [x9]
        0xD65F_03C0, // ret
    ];
    insns.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Fault payload: Infinite loop (`b .` = `0x1400_0000`).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn code_fault_timeout() -> Vec<u8> {
    0x1400_0000u32.to_le_bytes().to_vec()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn code_gen1_bounded_copy() -> Vec<u8> {
    vec![
        0x4C, 0x39, 0xC2, // cmp rdx, r8
        0x49, 0x0F, 0x47, 0xD0, // cmova rdx, r8
        0x31, 0xC0, // xor eax, eax
        0x48, 0x39, 0xD0, // loop: cmp rax, rdx
        0x73, 0x0D, // jae done (+13)
        0x44, 0x8A, 0x0C, 0x06, // mov r9b, [rsi + rax]
        0x44, 0x88, 0x0C, 0x01, // mov [rcx + rax], r9b
        0x48, 0xFF, 0xC0, // inc rax
        0xEB, 0xEE, // jmp loop (-18)
        0xC3, // done: ret
    ]
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn code_gen2_inc_bytes() -> Vec<u8> {
    vec![
        0x4C, 0x39, 0xC2, // cmp rdx, r8
        0x49, 0x0F, 0x47, 0xD0, // cmova rdx, r8
        0x31, 0xC0, // xor eax, eax
        0x48, 0x39, 0xD0, // loop: cmp rax, rdx
        0x73, 0x10, // jae done (+16)
        0x44, 0x8A, 0x0C, 0x06, // mov r9b, [rsi + rax]
        0x41, 0xFE, 0xC1, // inc r9b
        0x44, 0x88, 0x0C, 0x01, // mov [rcx + rax], r9b
        0x48, 0xFF, 0xC0, // inc rax
        0xEB, 0xEB, // jmp loop (-21)
        0xC3, // done: ret
    ]
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn code_fault_sigill() -> Vec<u8> {
    // ud2
    vec![0x0F, 0x0B]
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn code_fault_sigsegv() -> Vec<u8> {
    // xor eax, eax; mov rax, [rax]; ret
    vec![0x31, 0xC0, 0x48, 0x8B, 0x00, 0xC3]
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn code_fault_timeout() -> Vec<u8> {
    // jmp .
    vec![0xEB, 0xFE]
}

fn setup_slot_with_gen1_and_gen2(
    tag: &str,
) -> (PathBuf, TrustedCore, &'static str, String, String) {
    let dir = temp_state_dir(tag);
    let core = TrustedCore::new(&dir).expect("init TrustedCore");
    let slot_id = "slot.transform";
    core.register_slot(slot_id).expect("register slot");

    let g1_code = code_gen1_bounded_copy();
    let g1 = core
        .stage_and_activate(slot_id, &g1_code, "gen1 bounded copy")
        .expect("stage & activate gen1");
    assert_eq!(g1.id, GenerationId::new(1));

    let g2_code = code_gen2_inc_bytes();
    let g2 = core
        .stage_and_activate(slot_id, &g2_code, "gen2 increment bytes")
        .expect("stage & activate gen2");
    assert_eq!(g2.id, GenerationId::new(2));

    (dir, core, slot_id, g1.sha256.clone(), g2.sha256.clone())
}

// ---------------------------------------------------------------------------
// Test 1: Stage & seal (W^X) valid Generation 1 machine code and dispatch
// ---------------------------------------------------------------------------

#[test]
fn test_1_stage_seal_wx_and_dispatch_gen1() {
    let dir = temp_state_dir("t1-gen1");
    let core = TrustedCore::new(&dir).expect("init TrustedCore");
    let slot_id = "slot.copy";
    let initial = core.register_slot(slot_id).expect("register slot");
    assert_eq!(initial.active_generation, GenerationId::BASELINE);

    // Safe-mode baseline (gen-0) works before any custom code is staged.
    let mut ctx = HostCtx::empty();
    let mut out = [0u8; 32];
    let baseline_ret = unsafe { core.dispatch(slot_id, &mut ctx, b"abc", &mut out, 500) }
        .expect("baseline dispatch");
    assert_eq!(baseline_ret, 0);

    // Stage & seal (W^X) Gen 1
    let g1_bytes = code_gen1_bounded_copy();
    let expected_sha = sha256_hex(&g1_bytes);
    let gen1 = core
        .stage_generation(slot_id, &g1_bytes, "gen1 bounded copy")
        .expect("stage gen1");
    assert_eq!(gen1.id, GenerationId::new(1));
    assert_eq!(gen1.sha256, expected_sha);

    let region = gen1.code_region().expect("native code region");
    assert!(!region.is_writable(), "W^X: sealed region must not be writable");
    assert!(region.is_executable(), "W^X: sealed region must be executable");
    // The hardware, not only the Rust flags, must reject writes to sealed code.
    let code_ptr = region.base() as *mut u8;
    let write = unsafe { kervex::pal::trap::trap_run(0, || {
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("strb wzr, [{addr}]", addr = in(reg) code_ptr, options(nostack));
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov byte ptr [{addr}], 0", addr = in(reg) code_ptr, options(nostack));
    }) };
    assert!(
        matches!(write, Err(PalError::Trap(TrapInfo { kind: TrapKind::Segv | TrapKind::Bus, .. }))),
        "W^X: a store to a sealed region must fault: {write:?}"
    );

    // Activate Gen 1
    let status = core
        .activate_generation(slot_id, gen1.id)
        .expect("activate gen1");
    assert_eq!(status.active_generation, GenerationId::new(1));
    assert_eq!(status.fallback_generation, GenerationId::BASELINE);

    // Dispatch exact copy
    let input = b"Hello, Kervex!";
    let written = unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 500) }
        .expect("dispatch gen1");
    assert_eq!(written, input.len() as i64);
    assert_eq!(&out[..input.len()], input);

    // Dispatch respects bounded out_cap < in_len
    let mut small = [0u8; 5];
    let bounded = unsafe { core.dispatch(slot_id, &mut ctx, input, &mut small, 500) }
        .expect("dispatch gen1 bounded");
    assert_eq!(bounded, 5);
    assert_eq!(&small, b"Hello");

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Test 2: Atomically swap to valid Generation 2 & verify journal records
// ---------------------------------------------------------------------------

#[test]
fn test_2_atomic_swap_to_gen2_and_journal() {
    let dir = temp_state_dir("t2-gen2");
    let core = TrustedCore::new(&dir).expect("init TrustedCore");
    let slot_id = "slot.swap";
    core.register_slot(slot_id).expect("register slot");

    let mut ctx = HostCtx::empty();
    let input = b"ABCD";
    let mut out = [0u8; 16];

    let g1_bytes = code_gen1_bounded_copy();
    let g1 = core
        .stage_and_activate(slot_id, &g1_bytes, "gen1 copy")
        .expect("gen1");
    let n1 = unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 500) }
        .expect("dispatch gen1");
    assert_eq!(n1, 4);
    assert_eq!(&out[..4], b"ABCD");

    // Record verification verdict and atomically swap to Gen 2 (+1 transform)
    let g2_bytes = code_gen2_inc_bytes();
    let g2_sha = sha256_hex(&g2_bytes);
    core.record_verification(
        slot_id,
        &g2_sha,
        "ACCEPT_WITHIN_SCOPE",
        "run-phase1-smoke",
        "verified byte increment transform",
    )
    .expect("record verification");

    let g2 = core
        .stage_and_activate(slot_id, &g2_bytes, "gen2 inc")
        .expect("gen2");
    assert_eq!(g2.id, GenerationId::new(2));
    assert_eq!(g2.sha256, g2_sha);

    let status = core.slot_status(slot_id).expect("status");
    assert_eq!(status.active_generation, GenerationId::new(2));
    assert_eq!(status.fallback_generation, GenerationId::new(1));

    out.fill(0);
    let n2 = unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 500) }
        .expect("dispatch gen2");
    assert_eq!(n2, 4);
    assert_eq!(&out[..4], b"BCDE");

    // Verify journal recorded staging, verification, and activation
    let records = core.journal().records_for_slot(slot_id);
    assert_eq!(records.len(), 6);
    let (registration, records) = records.split_first().unwrap();
    assert!(matches!(&registration.event, JournalEvent::SlotRegistered { slot_id: id } if id == slot_id));
    assert!(matches!(
        &records[0].event,
        JournalEvent::SlotStaged { generation: 1, artifact_sha256, .. }
            if artifact_sha256 == &g1.sha256
    ));
    assert!(matches!(
        &records[1].event,
        JournalEvent::SlotActivated { generation: 1, previous_generation: Some(0), .. }
    ));
    assert!(matches!(
        &records[2].event,
        JournalEvent::VerificationRecorded { admission, artifact_sha256, .. }
            if admission == "ACCEPT_WITHIN_SCOPE" && artifact_sha256 == &g2_sha
    ));
    assert!(matches!(
        &records[3].event,
        JournalEvent::SlotStaged { generation: 2, artifact_sha256, .. }
            if artifact_sha256 == &g2_sha
    ));
    assert!(matches!(
        &records[4].event,
        JournalEvent::SlotActivated { generation: 2, previous_generation: Some(1), .. }
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Test 3: Fault injection (SIGILL) -> containment + atomic rollback to Gen 2
// ---------------------------------------------------------------------------

#[test]
fn test_3_fault_injection_sigill_rolls_back_to_gen2() {
    let (dir, core, slot_id, _g1_sha, _g2_sha) = setup_slot_with_gen1_and_gen2("t3-sigill");

    let g3 = core
        .stage_and_activate(slot_id, &code_fault_sigill(), "gen3 illegal instruction")
        .expect("stage & activate gen3");
    assert_eq!(g3.id, GenerationId::new(3));

    let mut ctx = HostCtx::empty();
    let input = b"kervex";
    let mut out = [0u8; 16];

    let err = unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 500) }
        .expect_err("SIGILL generation must trap and roll back");

    match err {
        DispatchError::TrappedAndRolledBack {
            slot_id: sid,
            trapped_generation,
            rolled_back_to,
            trap_info,
            journal_error,
        } => {
            assert_eq!(sid, slot_id);
            assert_eq!(trapped_generation, GenerationId::new(3));
            assert_eq!(rolled_back_to, GenerationId::new(2));
            assert_eq!(trap_info.kind, TrapKind::Ill);
            assert_eq!(journal_error, None);
        }
        other => panic!("expected TrappedAndRolledBack(SIGILL), got {other:?}"),
    }

    // Slot is now atomically back on Generation 2
    let status = core.slot_status(slot_id).expect("status");
    assert_eq!(status.active_generation, GenerationId::new(2));

    // Subsequent dispatch succeeds with Generation 2 (+1 transform)
    out.fill(0);
    let written = unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 500) }
        .expect("post-rollback dispatch must succeed with gen2");
    assert_eq!(written, input.len() as i64);
    assert_eq!(&out[..input.len()], b"lfswfy");

    // Verify fault and rollback records in journal
    let records = core.journal().records_for_slot(slot_id);
    assert!(records.iter().any(|r| matches!(
        &r.event,
        JournalEvent::SlotTrapFault { generation: 3, trap_kind, .. } if trap_kind == "SIGILL"
    )));
    assert!(records.iter().any(|r| matches!(
        &r.event,
        JournalEvent::SlotRolledBack { from_generation: 3, to_generation: 2, .. }
    )));

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Test 4: Fault injection (SIGSEGV / SIGBUS) -> rollback to Gen 2
// ---------------------------------------------------------------------------

#[test]
fn test_4_fault_injection_sigsegv_rolls_back_to_gen2() {
    let (dir, core, slot_id, _g1_sha, _g2_sha) = setup_slot_with_gen1_and_gen2("t4-sigsegv");

    let g3 = core
        .stage_and_activate(slot_id, &code_fault_sigsegv(), "gen3 null deref")
        .expect("stage & activate gen3");
    assert_eq!(g3.id, GenerationId::new(3));

    let mut ctx = HostCtx::empty();
    let input = b"abc";
    let mut out = [0u8; 16];

    let err = unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 500) }
        .expect_err("null deref must trap and roll back");

    match err {
        DispatchError::TrappedAndRolledBack {
            trapped_generation,
            rolled_back_to,
            trap_info,
            journal_error,
            ..
        } => {
            assert_eq!(trapped_generation, GenerationId::new(3));
            assert_eq!(rolled_back_to, GenerationId::new(2));
            assert!(
                matches!(trap_info.kind, TrapKind::Segv | TrapKind::Bus),
                "expected Segv or Bus, got {:?}",
                trap_info
            );
            assert_eq!(journal_error, None);
        }
        other => panic!("expected TrappedAndRolledBack(SEGV/BUS), got {other:?}"),
    }

    assert_eq!(
        core.slot_status(slot_id).unwrap().active_generation,
        GenerationId::new(2)
    );

    // Subsequent dispatch succeeds with Generation 2
    let written = unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 500) }
        .expect("post-rollback dispatch must succeed with gen2");
    assert_eq!(written, 3);
    assert_eq!(&out[..3], b"bcd");

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Test 5: Fault injection (Timeout / infinite loop) -> rollback to Gen 2
// ---------------------------------------------------------------------------

#[test]
fn test_5_fault_injection_timeout_rolls_back_to_gen2() {
    let (dir, core, slot_id, _g1_sha, _g2_sha) = setup_slot_with_gen1_and_gen2("t5-timeout");

    let g3 = core
        .stage_and_activate(slot_id, &code_fault_timeout(), "gen3 infinite loop")
        .expect("stage & activate gen3");
    assert_eq!(g3.id, GenerationId::new(3));

    let mut ctx = HostCtx::empty();
    let input = b"xyz";
    let mut out = [0u8; 16];

    let err = unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 100) }
        .expect_err("infinite loop must trigger watchdog timeout and roll back");

    match err {
        DispatchError::TrappedAndRolledBack {
            trapped_generation,
            rolled_back_to,
            trap_info,
            journal_error,
            ..
        } => {
            assert_eq!(trapped_generation, GenerationId::new(3));
            assert_eq!(rolled_back_to, GenerationId::new(2));
            assert_eq!(trap_info.kind, TrapKind::Timeout);
            assert_eq!(journal_error, None);
        }
        other => panic!("expected TrappedAndRolledBack(Timeout), got {other:?}"),
    }

    assert_eq!(
        core.slot_status(slot_id).unwrap().active_generation,
        GenerationId::new(2)
    );

    // Subsequent dispatch succeeds with Generation 2
    let written = unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 500) }
        .expect("post-timeout rollback dispatch must succeed with gen2");
    assert_eq!(written, 3);
    assert_eq!(&out[..3], b"yz{");

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Test 6: Reload Audit Journal from disk & verify provenance + rollback trail
// ---------------------------------------------------------------------------

#[test]
fn test_6_reload_audit_journal_and_verify_provenance_and_rollbacks() {
    let (dir, core, slot_id, g1_sha, g2_sha) = setup_slot_with_gen1_and_gen2("t6-journal");
    let mut ctx = HostCtx::empty();
    let mut out = [0u8; 16];

    // Exercise all three fault modes in sequence against the same slot (always rolling back to Gen 2).
    let g3_code = code_fault_sigill();
    let g3_sha = sha256_hex(&g3_code);
    core.stage_and_activate(slot_id, &g3_code, "gen3 sigill")
        .expect("gen3");
    assert!(unsafe { core.dispatch(slot_id, &mut ctx, b"a", &mut out, 200) }.is_err());

    let g4_code = code_fault_sigsegv();
    let g4_sha = sha256_hex(&g4_code);
    core.stage_and_activate(slot_id, &g4_code, "gen4 sigsegv")
        .expect("gen4");
    assert!(unsafe { core.dispatch(slot_id, &mut ctx, b"a", &mut out, 200) }.is_err());

    let g5_code = code_fault_timeout();
    let g5_sha = sha256_hex(&g5_code);
    core.stage_and_activate(slot_id, &g5_code, "gen5 timeout")
        .expect("gen5");
    assert!(unsafe { core.dispatch(slot_id, &mut ctx, b"a", &mut out, 100) }.is_err());

    // Confirm live Gen 2 dispatch still works after 3 consecutive fault rollbacks
    let n = unsafe { core.dispatch(slot_id, &mut ctx, b"123", &mut out, 500) }
        .expect("gen2 healthy after 3 rollbacks");
    assert_eq!(n, 3);
    assert_eq!(&out[..3], b"234");

    // Drop core and reload journal strictly from disk
    let original_count = core.journal().len();
    drop(core);

    let reloaded = AuditJournal::reload(&dir).expect("reload journal from disk");
    assert_eq!(reloaded.len(), original_count);

    let records = reloaded.records_for_slot(slot_id);
    // Monotonic sequence numbers 1..=N
    for (idx, rec) in records.iter().enumerate() {
        assert_eq!(rec.seq, (idx + 1) as u64);
    }

    // Verify all staged SHA-256 digests are preserved intact
    let staged_digests: Vec<(u64, String)> = records
        .iter()
        .filter_map(|r| match &r.event {
            JournalEvent::SlotStaged {
                generation,
                artifact_sha256,
                ..
            } => Some((*generation, artifact_sha256.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        staged_digests,
        vec![
            (1, g1_sha),
            (2, g2_sha.clone()),
            (3, g3_sha),
            (4, g4_sha),
            (5, g5_sha),
        ]
    );

    // Verify all 3 fault -> rollback pairs landed cleanly back on Gen 2
    let faults: Vec<(u64, String)> = records
        .iter()
        .filter_map(|r| match &r.event {
            JournalEvent::SlotTrapFault {
                generation,
                trap_kind,
                ..
            } => Some((*generation, trap_kind.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(faults.len(), 3);
    assert_eq!(faults[0], (3, "SIGILL".to_string()));
    assert!(faults[1].0 == 4 && (faults[1].1 == "SIGSEGV" || faults[1].1 == "SIGBUS"));
    assert_eq!(faults[2], (5, "TIMEOUT".to_string()));

    let rollbacks: Vec<(u64, u64)> = records
        .iter()
        .filter_map(|r| match &r.event {
            JournalEvent::SlotRolledBack {
                from_generation,
                to_generation,
                ..
            } => Some((*from_generation, *to_generation)),
            _ => None,
        })
        .collect();
    assert_eq!(rollbacks, vec![(3, 2), (4, 2), (5, 2)]);

    // Verify crash-safe atomic manifest snapshot matches final active Gen 2 state
    let manifest = reloaded
        .load_manifest()
        .expect("load manifest")
        .expect("manifest must exist");
    assert_eq!(manifest.slots.len(), 1);
    assert_eq!(manifest.slots[0].slot_id, slot_id);
    assert_eq!(manifest.slots[0].active_generation, 2);
    assert_eq!(manifest.slots[0].active_sha256, g2_sha);
    assert_eq!(manifest.slots[0].generation_count, 6); // baseline + 5 staged gens

    let _ = std::fs::remove_dir_all(&dir);
}
