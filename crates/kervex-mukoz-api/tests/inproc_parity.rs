//! Integration tests verifying exact parity between `InProcessMukozDriver`
//! (`kervex-mukoz-api`, ADR-29 warm worker) and `CliMukozDriver`, plus live
//! `TrustedCore::verify_and_promote_slot` and `W^X` dispatch on both reference slots.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use kervex::core::{CoreError, TrustedCore};
use kervex::gate::{
    Admission, CliMukozDriver, GateError, GateRequest, MukozDriver, VerificationGate,
};
use kervex::pal::HostCtx;
use kervex::slot::GenerationId;
use kervex_mukoz_api::{
    inproc_gate, inproc_gate_from_env_or_default, InProcessMukozConfig, InProcessMukozDriver,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "kervex-mukoz-api-test-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self(path)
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

fn kervex_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/kervex-mukoz-api -> kervex root")
        .to_path_buf()
}

fn sibling_mukoz_bin() -> PathBuf {
    if let Ok(env_bin) = std::env::var("MUKOZ_BIN") {
        let p = PathBuf::from(env_bin);
        if p.is_file() {
            return p;
        }
    }
    let root = kervex_root();
    let workspace = root.parent().expect("workspace parent");
    let rel = workspace.join("mukoz/target/release/mukoz");
    if rel.is_file() {
        return rel;
    }
    workspace.join("mukoz/target/debug/mukoz")
}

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

fn host_suite_name() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "suite.aarch64.toml"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "suite.x86_64.toml"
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

#[test]
fn inproc_driver_probe_and_qualify_succeed() {
    let tmp = TempDirGuard::new("probe-qualify");
    let store = tmp.path().join("store");

    let driver = InProcessMukozDriver::from_env_or_default();
    assert_eq!(driver.name(), "inproc-mukoz-api");
    let probe = driver.platform_probe(&store).expect("platform_probe");
    assert!(probe.contains("host_id") || probe.contains("os"));

    let gate = inproc_gate(InProcessMukozConfig {
        emu_bin: driver.config().emu_bin.clone(),
    });
    let qual = gate
        .ensure_qualified(host_isa(), &store)
        .expect("ensure_qualified");
    assert!(qual.passed);
}

#[test]
fn inproc_matches_cli_on_copy_bounded_and_promotes_live() {
    let tmp = TempDirGuard::new("copy-bounded-parity");
    let cli_store = tmp.path().join("cli_store");
    let inproc_store = tmp.path().join("inproc_store");
    let state_dir = tmp.path().join("core_state");

    let slot_dir = kervex_root().join("slots/copy_bounded");
    let suite = slot_dir.join(host_suite_name());
    let bind_dir = slot_dir.join("bindings").join(host_binding_dir());

    let good_bin = bind_dir.join("copy_bounded.bin");
    let mut_wrong = bind_dir.join("mut_wrong_result.bin");
    let mut_loop = bind_dir.join("mut_infinite_loop.bin");

    let cli_gate = VerificationGate::with_cli(CliMukozDriver::with_binary(sibling_mukoz_bin()));
    let inproc_gate = inproc_gate_from_env_or_default();

    cli_gate
        .ensure_qualified(host_isa(), &cli_store)
        .expect("cli qualify");
    inproc_gate
        .ensure_qualified(host_isa(), &inproc_store)
        .expect("inproc qualify");

    // 1. ACCEPT_WITHIN_SCOPE exact digest & scope parity between CLI and in-process drivers
    let cli_rep = cli_gate
        .verify_candidate(&GateRequest::new(&suite, &cli_store).artifact(&good_bin))
        .expect("cli accept copy_bounded");
    let inproc_rep = inproc_gate
        .verify_candidate(
            &GateRequest::new(&suite, &inproc_store)
                .artifact(&good_bin)
                .timeout_ms(0),
        )
        .expect("inproc accept copy_bounded");

    assert_eq!(cli_rep.admission, Admission::AcceptWithinScope);
    assert_eq!(inproc_rep.admission, cli_rep.admission);
    assert_eq!(inproc_rep.scope.target, cli_rep.scope.target);
    assert_eq!(
        inproc_rep.scope.contract_digest,
        cli_rep.scope.contract_digest
    );
    assert_eq!(
        inproc_rep.scope.binding_digest,
        cli_rep.scope.binding_digest
    );
    assert_eq!(inproc_rep.scope.suite_digest, cli_rep.scope.suite_digest);
    assert_eq!(
        inproc_rep.scope.artifact_digest,
        cli_rep.scope.artifact_digest
    );

    // 2. Promote through TrustedCore using InProcessMukozDriver and execute live W^X native code!
    let core = TrustedCore::new(&state_dir).expect("init core");
    core.register_slot("slot.copy_bounded")
        .expect("register slot");

    let promo = core
        .verify_and_promote_slot(
            "slot.copy_bounded",
            &inproc_gate,
            &GateRequest::new(&suite, &inproc_store)
                .artifact(&good_bin)
                .timeout_ms(0),
        )
        .expect("promote copy_bounded via inproc gate");
    assert_eq!(promo.generation.id, GenerationId::new(1));
    assert_eq!(promo.report.admission, Admission::AcceptWithinScope);

    let mut ctx = HostCtx::empty();
    let mut out = [0xAAu8; 10];
    let ret = unsafe { core.dispatch("slot.copy_bounded", &mut ctx, b"kervex", &mut out, 500) }
        .expect("live dispatch copy_bounded");
    assert_eq!(ret, 6);
    assert_eq!(&out[..6], b"kervex");
    assert_eq!(&out[6..], &[0xAAu8; 4]);

    // 3. REJECT mutant -> denied + show/shrink/replay via inproc driver
    let rej_err = core
        .verify_and_promote_slot(
            "slot.copy_bounded",
            &inproc_gate,
            &GateRequest::new(&suite, &inproc_store)
                .artifact(&mut_wrong)
                .timeout_ms(0),
        )
        .expect_err("mut_wrong_result must REJECT");
    let cex_id = match rej_err {
        CoreError::Gate(GateError::AdmissionDenied {
            admission: Admission::Reject,
            report,
        }) => report
            .counterexample_ids
            .first()
            .cloned()
            .expect("counterexample id"),
        other => panic!("expected Reject, got {other:?}"),
    };
    let diag = inproc_gate
        .diagnose_counterexample(&cex_id, &inproc_store, Some(32), true)
        .expect("inproc show + shrink");
    assert!(!diag.show_json.is_empty());
    assert!(diag.shrink_json.is_some());
    let replay = inproc_gate
        .replay_counterexample(&cex_id, Some(&good_bin), &inproc_store)
        .expect("inproc replay");
    assert!(!replay.raw_json.is_empty());

    // 4. HOLD mutant -> denied
    let hold_err = core
        .verify_and_promote_slot(
            "slot.copy_bounded",
            &inproc_gate,
            &GateRequest::new(&suite, &inproc_store)
                .artifact(&mut_loop)
                .timeout_ms(0),
        )
        .expect_err("mut_infinite_loop must HOLD");
    assert!(matches!(
        hold_err,
        CoreError::Gate(GateError::AdmissionDenied {
            admission: Admission::Hold,
            ..
        })
    ));

    // 5. AArch64 SFI mutant -> SFI_VIOLATION parity
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        let mut_sfi = bind_dir.join("mut_sfi_x18.bin");
        let sfi_err = core
            .verify_and_promote_slot(
                "slot.copy_bounded",
                &inproc_gate,
                &GateRequest::new(&suite, &inproc_store)
                    .artifact(&mut_sfi)
                    .timeout_ms(0),
            )
            .expect_err("mut_sfi_x18 must fail SFI_VIOLATION");
        assert!(matches!(
            sfi_err,
            CoreError::Gate(GateError::DriverError { ref code, .. }) if code == "SFI_VIOLATION"
        ));
    }

    // Active generation remained Gen 1 throughout all denials.
    assert_eq!(
        core.slot_status("slot.copy_bounded")
            .unwrap()
            .active_generation,
        GenerationId::new(1)
    );
}

#[test]
fn inproc_matches_cli_on_slot_surgery_and_promotes_live() {
    let tmp = TempDirGuard::new("slot-surgery-parity");
    let cli_store = tmp.path().join("cli_store");
    let inproc_store = tmp.path().join("inproc_store");
    let state_dir = tmp.path().join("core_state");

    let slot_dir = kervex_root().join("slots/slot_surgery");
    let suite = slot_dir.join(host_suite_name());
    let bind_dir = slot_dir.join("bindings").join(host_binding_dir());

    let good_slot = bind_dir.join("good_slot.bin");
    let bad_outside = bind_dir.join("bad_outside_slot.bin");

    let cli_gate = VerificationGate::with_cli(CliMukozDriver::with_binary(sibling_mukoz_bin()));
    let inproc_gate = inproc_gate_from_env_or_default();

    cli_gate
        .ensure_qualified(host_isa(), &cli_store)
        .expect("cli qualify");
    inproc_gate
        .ensure_qualified(host_isa(), &inproc_store)
        .expect("inproc qualify");

    let cli_rep = cli_gate
        .verify_candidate(&GateRequest::new(&suite, &cli_store).artifact(&good_slot))
        .expect("cli accept slot_surgery");
    let inproc_rep = inproc_gate
        .verify_candidate(
            &GateRequest::new(&suite, &inproc_store)
                .artifact(&good_slot)
                .timeout_ms(0),
        )
        .expect("inproc accept slot_surgery");

    assert_eq!(inproc_rep.admission, Admission::AcceptWithinScope);
    assert_eq!(inproc_rep.scope.target, cli_rep.scope.target);
    assert_eq!(
        inproc_rep.scope.contract_digest,
        cli_rep.scope.contract_digest
    );
    assert_eq!(
        inproc_rep.scope.binding_digest,
        cli_rep.scope.binding_digest
    );
    assert_eq!(inproc_rep.scope.suite_digest, cli_rep.scope.suite_digest);
    assert_eq!(
        inproc_rep.scope.artifact_digest,
        cli_rep.scope.artifact_digest
    );

    let core = TrustedCore::new(&state_dir).expect("init core");
    core.register_slot("slot.xor_transform")
        .expect("register slot");

    let promo = core
        .verify_and_promote_slot(
            "slot.xor_transform",
            &inproc_gate,
            &GateRequest::new(&suite, &inproc_store)
                .artifact(&good_slot)
                .timeout_ms(0),
        )
        .expect("promote slot_surgery via inproc gate");
    assert_eq!(promo.generation.id, GenerationId::new(1));

    let mut ctx = HostCtx::empty();
    let input = b"kervex";
    let mut out = [0xCCu8; 8];
    let ret = unsafe { core.dispatch("slot.xor_transform", &mut ctx, input, &mut out, 500) }
        .expect("live dispatch slot_surgery");
    assert_eq!(ret, 6);
    let expected: Vec<u8> = input.iter().map(|b| b ^ 0x0f).collect();
    assert_eq!(&out[..6], expected.as_slice());
    assert_eq!(&out[6..], &[0xCCu8; 2]);

    // SLOT_MISMATCH denied fail-closed
    let bad_err = core
        .verify_and_promote_slot(
            "slot.xor_transform",
            &inproc_gate,
            &GateRequest::new(&suite, &inproc_store)
                .artifact(&bad_outside)
                .timeout_ms(0),
        )
        .expect_err("bad_outside_slot must fail SLOT_MISMATCH");
    assert!(matches!(
        bad_err,
        CoreError::Gate(GateError::DriverError { ref code, .. }) if code == "SLOT_MISMATCH"
    ));
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn inproc_and_cli_optimize_candidate_parity_on_copy_bounded() {
    let tmp = TempDirGuard::new("optimize-parity");
    let cli_store = tmp.path().join("cli_store");
    let inproc_store = tmp.path().join("inproc_store");

    let slot_dir = kervex_root().join("slots/copy_bounded");
    let suite = slot_dir.join("suite.aarch64.toml");
    let good_bin = slot_dir.join("bindings/macos-aarch64/copy_bounded.bin");

    // Prepend a redundant AArch64 `nop` (0xd503201f LE) to the verified 52-byte binary -> 56 bytes.
    let orig = std::fs::read(&good_bin).expect("read copy_bounded.bin");
    let mut padded = Vec::with_capacity(orig.len() + 4);
    padded.extend_from_slice(&[0x1f, 0x20, 0x03, 0xd5]);
    padded.extend_from_slice(&orig);
    let seed_bin = tmp.path().join("padded_seed.bin");
    std::fs::write(&seed_bin, &padded).expect("write padded seed");

    let cli_out = tmp.path().join("cli_opt.bin");
    let inproc_out = tmp.path().join("inproc_opt.bin");

    let cli_gate = VerificationGate::with_cli(CliMukozDriver::with_binary(sibling_mukoz_bin()));
    let inproc_gate = inproc_gate_from_env_or_default();

    cli_gate
        .ensure_qualified("aarch64", &cli_store)
        .expect("cli qualify");
    inproc_gate
        .ensure_qualified("aarch64", &inproc_store)
        .expect("inproc qualify");

    let cli_opt = cli_gate
        .optimize_candidate(&suite, &seed_bin, &cli_out, Some(32), &cli_store)
        .expect("cli optimize");
    let inproc_opt = inproc_gate
        .optimize_candidate(&suite, &seed_bin, &inproc_out, Some(32), &inproc_store)
        .expect("inproc optimize");

    assert_eq!(cli_opt.seed_bytes, Some(padded.len() as u64));
    assert_eq!(inproc_opt.seed_bytes, cli_opt.seed_bytes);
    assert_eq!(cli_opt.best_bytes, Some(orig.len() as u64));
    assert_eq!(inproc_opt.best_bytes, cli_opt.best_bytes);
    assert_eq!(cli_opt.admission, Some(Admission::AcceptWithinScope));
    assert_eq!(inproc_opt.admission, cli_opt.admission);
    assert_eq!(inproc_opt.best_digest, cli_opt.best_digest);
    assert_eq!(std::fs::read(&cli_out).unwrap(), orig);
    assert_eq!(std::fs::read(&inproc_out).unwrap(), orig);
}
