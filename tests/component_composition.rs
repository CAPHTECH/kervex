//! End-to-end integration tests for Kervex Component Reuse & Multi-Module
//! Native Composition (`src/audit.rs`, `src/loop_host.rs`, `src/linked.rs`).
//!
//! Covers:
//! 1. `export-bundle` -> `import-bundle` roundtrip -> `SlotCatalog::discover` ->
//!    promote -> live `W^X` dispatch.
//! 2. Fail-closed rejection of tampered bundles (`BUNDLE_FILE_TAMPERED`) leaving
//!    the target `slots/` directory completely untouched.
//! 3. Interactive REPL `/import-bundle` dynamic registration visible immediately
//!    in `/slots`.
//! 4. Runtime `LinkedAssembly` native multi-module execution of `slots/linked_pipeline`
//!    (`main.run(21) == 43`) + live per-module `hot_swap_module("transform", triple)`
//!    (`main.run(21) == 64`) without touching `main`.
//! 5. Live `mukoz` E2E: verifies `slots/linked_pipeline` via REAL `mukoz check --gate`
//!    (`ACCEPT_WITHIN_SCOPE`) and executes the exact verified modules natively in
//!    `LinkedAssembly`.

use kervex::audit::{
    export_slot_bundle, import_slot_bundle, BundleExportRequest, BundleImportRequest,
    BundleImportVerify,
};
use kervex::core::TrustedCore;
use kervex::gate::{
    Admission, CliMukozDriver, DriverCheckOutput, DriverCheckRequest, GateError, GateRequest,
    MukozDriver, VerificationGate,
};
use kervex::journal::sha256_hex;
use kervex::linked::{parse_link_manifest, LinkedAssembly, LinkedError};
use kervex::loop_host::{AgentLoopHost, LoopHostConfig, SlotCatalog};
use kervex::pal;
use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
mod common;
use common::find_live_mukoz_bin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);
static LINKED_FIXED_LAYOUT_LOCK: Mutex<()> = Mutex::new(());

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-comp-e2e-{}-{}-{}",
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

fn host_suite_filename() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "suite.aarch64.toml"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "suite.x86_64.toml"
    }
}

fn host_link_filename() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "link.aarch64.toml"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "link.x86_64.toml"
    }
}

/// Native machine code computing `f(x) = 3 * x` (`u64 -> u64`) for live `transform` hot-swap.
fn triple_transform_bytes() -> Vec<u8> {
    #[cfg(target_arch = "aarch64")]
    {
        // add x0, x0, x0, lsl #1  (0x8b00_0400)
        // ret                     (0xd65f_03c0)
        vec![0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6]
    }
    #[cfg(target_arch = "x86_64")]
    {
        // lea rax, [rdi + rdi*2]  (48 8d 04 7f)
        // ret                     (c3)
        vec![0x48, 0x8d, 0x04, 0x7f, 0xc3]
    }
}

struct MockAcceptDriver;

impl MukozDriver for MockAcceptDriver {
    fn name(&self) -> &str {
        "mock-accept-driver"
    }

    fn platform_probe(&self, _store: &Path) -> Result<String, GateError> {
        Ok("{\"host\":\"mock\"}".to_string())
    }

    fn platform_qualify(&self, isa: &str, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"isa\":\"{isa}\",\"passed\":true}}"))
    }

    fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
        let art = req.artifact.as_ref().expect("artifact path");
        let bytes = std::fs::read(art).unwrap();
        let sha = sha256_hex(&bytes);
        let target = pal::target_info().mukoz_routine_target;
        let cd = sha256_hex(b"mock-contract");
        let bd = sha256_hex(b"mock-binding");
        let sd = sha256_hex(b"mock-suite");

        let data_json = format!(
            "{{\
              \"run_id\":\"run-comp-mock\",\
              \"assessment\":{{\
                \"admission\":\"ACCEPT_WITHIN_SCOPE\",\
                \"release_authorized\":false,\
                \"reasons\":[],\
                \"limitations\":[],\
                \"scope\":{{\
                  \"contract\":\"slot.xor_transform\",\
                  \"binding\":\"slot.xor_transform@host\",\
                  \"contract_digest\":\"{cd}\",\
                  \"binding_digest\":\"{bd}\",\
                  \"suite_digest\":\"{sd}\",\
                  \"evaluator\":\"emulated\",\
                  \"target\":\"{target}\",\
                  \"artifact\":{{\"path\":\"{}\",\"digest\":\"{sha}\",\"bytes\":{}}},\
                  \"modules\":[],\
                  \"input_summary\":{{\"input.src\":{{\"type\":\"bytes\",\"len_max\":64}}}},\
                  \"cases_planned\":64,\
                  \"cases_completed\":64,\
                  \"cases_failed\":0,\
                  \"cases_skipped\":0\
                }}\
              }},\
              \"claims\":[],\
              \"findings\":[]\
            }}",
            art.display(),
            bytes.len()
        );
        Ok(DriverCheckOutput {
            exit_code: Some(0),
            raw_stdout: data_json.clone(),
            data_json,
        })
    }

    fn show(&self, id: &str, _disasm: bool, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\"}}"))
    }

    fn shrink(
        &self,
        id: &str,
        _budget: Option<usize>,
        _store: &Path,
    ) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\"}}"))
    }

    fn replay(
        &self,
        id: &str,
        _artifact: Option<&Path>,
        _store: &Path,
    ) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\",\"passed\":true}}"))
    }

    fn sfi_check(&self, _artifact: &Path, _profile: Option<&str>) -> Result<String, GateError> {
        Ok("{\"allowed\":true}".to_string())
    }
}

fn export_slot_surgery_bundle(tmp: &Path) -> (PathBuf, String) {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let suite_path = manifest_dir
        .join("slots/slot_surgery")
        .join(host_suite_filename());
    let artifact_path = manifest_dir
        .join("slots/slot_surgery/bindings")
        .join(host_binding_dir())
        .join("good_slot.bin");

    let journal_dir = tmp.join("export_journal");
    let store_dir = tmp.join("export_store");
    let core = TrustedCore::new(&journal_dir).expect("init core for export");
    core.register_slot("slot.xor_transform")
        .expect("register slot");

    let gate = VerificationGate::from_driver(MockAcceptDriver);
    let _ = core
        .verify_and_promote_slot(
            "slot.xor_transform",
            &gate,
            &GateRequest::new(&suite_path, &store_dir).artifact(&artifact_path),
        )
        .expect("promote before export");

    let bundle_dir = tmp.join("bundle_xor");
    let manifest = export_slot_bundle(&BundleExportRequest {
        slot_id: "slot.xor_transform".to_string(),
        suite_path,
        artifact_path,
        journal_dir,
        out_dir: bundle_dir.clone(),
    })
    .expect("export_slot_bundle");

    let art_sha = manifest
        .files
        .iter()
        .find(|f| f.name == "artifact.bin")
        .expect("artifact.bin entry")
        .sha256
        .clone();

    (bundle_dir, art_sha)
}

// ---------------------------------------------------------------------------
// Test 1: export-bundle -> import-bundle -> SlotCatalog::discover -> W^X run
// ---------------------------------------------------------------------------

#[test]
fn test_1_export_import_bundle_roundtrip_discover_promote_and_dispatch() {
    let tmp = TempDirGuard::new("t1-bundle-roundtrip");
    let (bundle_dir, expected_sha) = export_slot_surgery_bundle(tmp.path());

    let imported_slots_dir = tmp.path().join("fresh_slots");
    let verify_store = tmp.path().join("import_verify_store");
    let gate = VerificationGate::from_driver(MockAcceptDriver);

    let report = import_slot_bundle(&BundleImportRequest {
        bundle_dir,
        slots_dir: imported_slots_dir.clone(),
        slot_dir_name: Some("xor_reused".to_string()),
        overwrite: false,
        verify_gate: Some(BundleImportVerify {
            gate: &gate,
            store_dir: &verify_store,
        }),
    })
    .expect("import_slot_bundle");

    assert_eq!(report.slot_id, "slot.xor_transform");
    assert_eq!(report.artifact_sha256, expected_sha);
    assert!(report.gate_verified);
    assert!(report.suite_path.is_file());
    assert!(report.artifact_path.is_file());
    assert_eq!(report.installed_dir, imported_slots_dir.join("xor_reused"));

    // Discover from brand-new slots_dir
    let catalog = SlotCatalog::discover(&imported_slots_dir, pal::target_info().pal_id)
        .expect("discover imported slot");
    assert_eq!(catalog.len(), 1);
    let slot = catalog
        .get("slot.xor_transform")
        .expect("slot.xor_transform discovered");
    assert_eq!(slot.suite_path, report.suite_path);
    assert_eq!(
        slot.default_artifact_path.as_deref(),
        Some(report.artifact_path.as_path())
    );

    // Promote and execute live W^X on the imported component
    let core2 = TrustedCore::new(tmp.path().join("core2_state")).expect("init core2");
    core2
        .register_slot("slot.xor_transform")
        .expect("register slot in core2");
    let promo = core2
        .verify_and_promote_slot(
            "slot.xor_transform",
            &gate,
            &GateRequest::new(&slot.suite_path, &verify_store)
                .artifact(slot.default_artifact_path.as_ref().unwrap()),
        )
        .expect("promote imported slot");
    assert_eq!(promo.generation.sha256, expected_sha);

    let mut out = [0u8; 32];
    let (ret, _) = unsafe { core2.dispatch_with_hostcalls("slot.xor_transform", b"kervex", &mut out, 500) }
        .expect("dispatch imported slot");
    assert_eq!(ret, 6);
    assert_eq!(&out[..6], b"dj}yjw");
}

// ---------------------------------------------------------------------------
// Test 2: Tampered Bundle Rejected Fail-Closed (Leaves slots_dir Untouched)
// ---------------------------------------------------------------------------

#[test]
fn test_2_tampered_bundle_rejected_fail_closed_leaves_slots_dir_empty() {
    let tmp = TempDirGuard::new("t2-bundle-tamper");
    let (bundle_dir, _) = export_slot_surgery_bundle(tmp.path());

    // Tamper 1 byte in artifact.bin
    let art_path = bundle_dir.join("artifact.bin");
    let mut bytes = std::fs::read(&art_path).expect("read artifact.bin");
    bytes[0] ^= 0xFF;
    std::fs::write(&art_path, &bytes).expect("write tampered artifact.bin");

    let target_slots = tmp.path().join("untouched_slots");
    let err = import_slot_bundle(&BundleImportRequest {
        bundle_dir,
        slots_dir: target_slots.clone(),
        slot_dir_name: None,
        overwrite: false,
        verify_gate: None,
    })
    .expect_err("tampered bundle must be rejected");

    let msg = err.to_string();
    assert!(
        msg.contains("BUNDLE_FILE_TAMPERED"),
        "expected BUNDLE_FILE_TAMPERED, got: {msg}"
    );
    assert!(
        !target_slots.exists(),
        "target slots_dir must remain untouched when bundle verification fails"
    );
}

// ---------------------------------------------------------------------------
// Test 3: REPL `/import-bundle` Dynamically Registers & Lists in `/slots`
// ---------------------------------------------------------------------------

#[test]
fn test_3_repl_import_bundle_dynamically_registers_and_lists_in_slots() {
    let tmp = TempDirGuard::new("t3-repl-import");
    let (bundle_dir, _) = export_slot_surgery_bundle(tmp.path());

    let repl_slots = tmp.path().join("repl_slots");
    std::fs::create_dir_all(&repl_slots).expect("mkdir repl_slots");

    let core = TrustedCore::new(tmp.path().join("repl_state")).expect("init core");
    let gate = VerificationGate::from_driver(MockAcceptDriver);
    let cfg = LoopHostConfig::new(&repl_slots, tmp.path().join("store"), tmp.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("init loop host");

    assert_eq!(host.catalog().len(), 0);

    let script = format!(
        "/slots\n/import-bundle {} xor_from_repl\n/slots\n/quit\n",
        bundle_dir.display()
    );
    let mut out = Vec::new();
    host.run_repl(Cursor::new(script.as_bytes()), &mut out)
        .expect("run_repl");

    let text = String::from_utf8(out).expect("utf8 output");
    assert!(
        text.contains("[IMPORTED] Slot 'slot.xor_transform'"),
        "expected import confirmation in REPL output:\n{text}"
    );
    assert!(
        text.contains("Slots: 1") && text.contains("slot.xor_transform"),
        "expected imported slot to appear immediately in /slots:\n{text}"
    );
    assert_eq!(host.catalog().len(), 1);
    assert!(host.core().slot_status("slot.xor_transform").is_ok());
}

// ---------------------------------------------------------------------------
// Test 4: Runtime LinkedAssembly Native Execution + Live Per-Module Hot-Swap
// ---------------------------------------------------------------------------

#[test]
fn test_4_linked_assembly_native_execution_and_live_module_hot_swap() {
    let _fixed_layout_guard = LINKED_FIXED_LAYOUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let link_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("slots/linked_pipeline")
        .join(host_link_filename());
    let manifest = parse_link_manifest(&link_path).expect("parse linked_pipeline manifest");

    let mut assembly = common::load_accepted_linked(&manifest, &common::LINKED_PIPELINE);

    let main_sha_before = assembly
        .module_sha256("main")
        .expect("main sha256")
        .to_string();
    let transform_sha_before = assembly
        .module_sha256("transform")
        .expect("transform sha256")
        .to_string();

    // Baseline pipeline: 2 * 21 + 1 = 43
    let r1 = unsafe { assembly.call_u64_1("main.run", 21, 500) }
        .expect("call baseline main.run(21)");
    assert_eq!(r1, 43);

    // Hot-swap needs the report an accepted check gives for the resulting set.
    let verified = |transform: Vec<u8>| {
        common::accepted_linked_report(&manifest, &BTreeMap::from([("transform".to_string(), transform)]), &common::LINKED_PIPELINE)
    };
    let transform_before = std::fs::read(&manifest.modules[1].path).unwrap();
    assert!(matches!(
        assembly.hot_swap_module("transform", &triple_transform_bytes(), &verified(transform_before)),
        Err(LinkedError::Unverified { .. })
    ));

    // Hot-swap ONLY `transform` to `3 * x`; `main` stays untouched!
    let new_transform_sha = assembly
        .hot_swap_module("transform", &triple_transform_bytes(), &verified(triple_transform_bytes()))
        .expect("hot_swap_module(transform)");
    assert_ne!(new_transform_sha, transform_sha_before);
    assert_eq!(
        assembly.module_sha256("main"),
        Some(main_sha_before.as_str()),
        "main module must remain untouched during transform hot-swap"
    );

    // Evolved pipeline: 3 * 21 + 1 = 64
    let r2 = unsafe { assembly.call_u64_1("main.run", 21, 500) }
        .expect("call hot-swapped main.run(21)");
    assert_eq!(r2, 64);
}

// ---------------------------------------------------------------------------
// Test 5: Live `mukoz` E2E — Verify linked_pipeline & Execute Natively
// ---------------------------------------------------------------------------

#[test]
fn test_5_live_mukoz_verified_linked_pipeline_executes_natively() {
    let _fixed_layout_guard = LINKED_FIXED_LAYOUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mukoz_bin = find_live_mukoz_bin().expect("live mukoz binary required; set MUKOZ_BIN");

    let tmp = TempDirGuard::new("t5-live-linked");
    let store_dir = tmp.path().join("mukoz_store");

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let suite_path = manifest_dir
        .join("slots/linked_pipeline")
        .join(host_suite_filename());
    let link_path = manifest_dir
        .join("slots/linked_pipeline")
        .join(host_link_filename());

    let gate = VerificationGate::with_cli(CliMukozDriver::with_binary(&mukoz_bin));
    let qual = gate
        .ensure_qualified(host_isa(), &store_dir)
        .expect("live mukoz qualify");
    assert!(qual.passed);

    let report = gate
        .verify_candidate(&GateRequest::new(&suite_path, &store_dir))
        .expect("live mukoz check --gate on slots/linked_pipeline");
    assert_eq!(report.admission, Admission::AcceptWithinScope);

    // Load the EXACT SAME verified link manifest & modules into LinkedAssembly and execute natively!
    let manifest = parse_link_manifest(&link_path).expect("parse verified link manifest");
    let assembly = LinkedAssembly::load_verified(
        &manifest,
        &BTreeMap::new(),
        &report,
    )
    .expect("load verified linked_pipeline natively");

    // Verify per-module SHA-256 provenance matches mukoz's `scope.modules[]` digests!
    let main_scope = report
        .scope
        .modules
        .iter()
        .find(|m| m.name == "main")
        .expect("scope.modules must include 'main'");
    let transform_scope = report
        .scope
        .modules
        .iter()
        .find(|m| m.name == "transform")
        .expect("scope.modules must include 'transform'");
    assert_eq!(
        assembly.module_sha256("main"),
        Some(main_scope.digest.as_str())
    );
    assert_eq!(
        assembly.module_sha256("transform"),
        Some(transform_scope.digest.as_str())
    );

    assert_eq!(
        unsafe { assembly.call_u64_1("main.run", 21, 500) }
            .expect("native main.run(21)"),
        43
    );
    assert_eq!(
        unsafe { assembly.call_u64_1("main.run", 0, 500) }
            .expect("native main.run(0)"),
        1
    );
}

#[test]
fn run_linked_executes_only_a_module_set_mukoz_accepted() {
    use kervex::pal::TestCommandExt;
    let mukoz = find_live_mukoz_bin().expect("live mukoz binary required; set MUKOZ_BIN");
    let tmp = TempDirGuard::new("run-linked-verified");
    let linked = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/linked_pipeline");
    let suite = linked.join(host_link_filename().replace("link.", "suite."));
    let manifest = parse_link_manifest(&linked.join(host_link_filename())).unwrap();
    let main_bin = &manifest.modules.iter().find(|m| m.name == "main").unwrap().path;
    let run_with = |arg: &str, extra: &[String]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_kervex"))
            .args(["run-linked", "--suite", suite.to_str().unwrap(), "--entry", "main.run", "--arg-u64", arg])
            .args(["--store", tmp.path().join("store").to_str().unwrap(), "--mukoz", mukoz.to_str().unwrap()])
            .args(extra)
            .output_guarded()
            .unwrap()
    };
    let run = |extra: &[String]| run_with("20", extra);
    let accepted = run(&[]);
    assert!(accepted.status.success(), "{}", String::from_utf8_lossy(&accepted.stderr));
    assert!(String::from_utf8_lossy(&accepted.stdout).contains("Result (u64):   41"));

    // The check exercised `input.n` over 0x0..=0xffff: one past it is never executed.
    let out_of_range = run_with("65536", &[]);
    assert_eq!(out_of_range.status.code(), Some(1), "{}", String::from_utf8_lossy(&out_of_range.stdout));
    assert!(!String::from_utf8_lossy(&out_of_range.stdout).contains("Result"));
    assert!(String::from_utf8_lossy(&out_of_range.stderr).contains("0x10000"), "{}", String::from_utf8_lossy(&out_of_range.stderr));

    // The check entered the set only through the binding's `main.run`: another export,
    // here the monitored callee `transform.apply`, is never called directly.
    let other_entry = std::process::Command::new(env!("CARGO_BIN_EXE_kervex"))
        .args(["run-linked", "--suite", suite.to_str().unwrap(), "--entry", "transform.apply", "--arg-u64", "20"])
        .args(["--store", tmp.path().join("store").to_str().unwrap(), "--mukoz", mukoz.to_str().unwrap()])
        .output_guarded()
        .unwrap();
    assert_eq!(other_entry.status.code(), Some(1), "{}", String::from_utf8_lossy(&other_entry.stdout));
    assert!(!String::from_utf8_lossy(&other_entry.stdout).contains("Result"));
    assert!(String::from_utf8_lossy(&other_entry.stderr).contains("main.run"), "{}", String::from_utf8_lossy(&other_entry.stderr));

    // A set mukoz rejects is never mapped or executed.
    let tampered = run(&["--module".into(), format!("transform={}", main_bin.display())]);
    assert_eq!(tampered.status.code(), Some(11), "{}", String::from_utf8_lossy(&tampered.stderr));
    assert!(!String::from_utf8_lossy(&tampered.stdout).contains("Result"));
}

/// A `mukoz` that runs the real verifier but rewrites `from` to `to` in its report.
fn rewriting_mukoz(dir: &Path, from: &str, to: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let mukoz = find_live_mukoz_bin().expect("live mukoz binary required; set MUKOZ_BIN");
    let script = dir.join("mukoz-rewriting.sh");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(&script, format!(
        "#!/bin/sh\n\"{}\" \"$@\" > \"{out}\"\nrc=$?\nsed 's#{from}#{to}#g' \"{out}\"\nexit $rc\n",
        mukoz.display(), out = dir.join("mukoz.out").display(),
    )).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

/// A `mukoz` that runs the real verifier but reports another ISA's target.
fn wrong_target_mukoz(dir: &Path) -> PathBuf {
    let host = pal::target_info().mukoz_routine_target;
    let other = if host.starts_with("aarch64/") { "x86_64/raw/sysv-x86_64/none" } else { "aarch64/raw/apple-arm64/none" };
    rewriting_mukoz(dir, host, other)
}

#[test]
fn linked_admission_requires_the_host_target() {
    use kervex::pal::TestCommandExt;
    let _fixed_layout_guard = LINKED_FIXED_LAYOUT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDirGuard::new("linked-wrong-target");
    let mukoz = wrong_target_mukoz(&tmp.path().join("bin"));
    let slots = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
    let suite = slots.join("linked_pipeline").join(host_suite_filename());

    // run-linked
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_kervex"))
        .args(["run-linked", "--suite", suite.to_str().unwrap(), "--entry", "main.run", "--arg-u64", "21"])
        .args(["--store", tmp.path().join("store").to_str().unwrap(), "--mukoz", mukoz.to_str().unwrap()])
        .output_guarded()
        .unwrap();
    assert!(!out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("Result"));

    // Loop host: lazy admission on /call, and a live hot-swap under such a report.
    let core = TrustedCore::new(tmp.path().join("state")).expect("core");
    let gate = VerificationGate::with_cli(CliMukozDriver::with_binary(&mukoz));
    let cfg = LoopHostConfig::new(&slots, tmp.path().join("store"), tmp.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("host");
    let call = host.handle_line("/call pipeline.double_inc 21");
    assert!(!call.ok && !call.output.contains("-> 43"), "{}", call.output);

    let report = host
        .gate()
        .verify_candidate(&GateRequest::new(&suite, tmp.path().join("store")))
        .expect("the wrapper still reports ACCEPT_WITHIN_SCOPE");
    let manifest = parse_link_manifest(&slots.join("linked_pipeline").join(host_link_filename())).unwrap();
    let transform = std::fs::read(&manifest.modules[1].path).unwrap();
    let swapped = host.hot_swap_linked_module("pipeline.double_inc", "transform", &transform, &report);
    assert!(swapped.is_err(), "a report for another target must not admit a module set");
}

#[test]
fn run_linked_maps_modules_only_at_the_bases_mukoz_verified() {
    use kervex::pal::TestCommandExt;
    let tmp = TempDirGuard::new("linked-wrong-base");
    let second = pal::target_info().default_code_base + kervex::linked::MODULE_STRIDE;
    let mukoz = rewriting_mukoz(
        &tmp.path().join("bin"),
        &format!("\"0x{second:x}\""),
        &format!("\"0x{:x}\"", second + kervex::linked::MODULE_STRIDE),
    );
    let suite = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots/linked_pipeline").join(host_suite_filename());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_kervex"))
        .args(["run-linked", "--suite", suite.to_str().unwrap(), "--entry", "main.run", "--arg-u64", "21"])
        .args(["--store", tmp.path().join("store").to_str().unwrap(), "--mukoz", mukoz.to_str().unwrap()])
        .output_guarded()
        .unwrap();
    assert!(String::from_utf8_lossy(&std::fs::read(tmp.path().join("bin/mukoz.out")).unwrap()).contains(&format!("0x{second:x}")));
    assert!(!out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("Result"));
}
