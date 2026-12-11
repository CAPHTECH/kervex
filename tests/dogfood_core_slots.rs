//! End-to-end tests proving Kervex dogfoods its own pure-compute Core logic
//! through `mukoz`-verified peripheral slots (`tty.char_width` and
//! `core.sanitize_bytes`) with zero compiler/assembler at runtime and
//! deterministic safe-mode Rust fallback on faults or unpromoted state.

mod common;

use kervex::core::TrustedCore;
use kervex::gate::{
    CliMukozDriver, DriverCheckOutput, DriverCheckRequest, GateError, GateRequest, MukozDriver,
    VerificationGate,
};
use kervex::linked::parse_link_manifest;
use kervex::loop_host::{
    char_display_width, read_tty_line_from_bytes_with_width, AgentLoopHost, LoopHostConfig,
};
use kervex::pal;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);
static DOGFOOD_LOCK: Mutex<()> = Mutex::new(());

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kervex-dogfood-{tag}-{}-{seq}",
            std::process::id()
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

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn host_link_path() -> PathBuf {
    #[cfg(target_arch = "aarch64")]
    {
        repo_root().join("slots/tty_char_width/link.aarch64.toml")
    }
    #[cfg(target_arch = "x86_64")]
    {
        repo_root().join("slots/tty_char_width/link.x86_64.toml")
    }
}

fn host_sanitize_bin_path() -> PathBuf {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        repo_root().join("slots/sanitize_bytes/bindings/macos-aarch64/sanitize_bytes.bin")
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        repo_root().join("slots/sanitize_bytes/bindings/linux-x86_64/sanitize_bytes.bin")
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn wide_override_only_ascii_a() -> Vec<u8> {
    [
        0x7101_041Fu32, // cmp w0, #0x41
        0x5400_0060u32, // b.eq +12
        0xD280_0000u32, // mov x0, #0
        0xD65F_03C0u32, // ret
        0xD280_0020u32, // mov x0, #1
        0xD65F_03C0u32, // ret
    ]
    .iter()
    .flat_map(|w| w.to_le_bytes())
    .collect()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn wide_override_only_ascii_a() -> Vec<u8> {
    vec![0x31, 0xC0, 0x83, 0xFF, 0x41, 0x0F, 0x94, 0xC0, 0xC3]
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn host_sigill_code() -> Vec<u8> {
    0x0000_0000u32.to_le_bytes().to_vec()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn host_sigill_code() -> Vec<u8> {
    vec![0x0F, 0x0B]
}

/// Accepts every candidate: the tests using it exercise dispatch of verified (promoted)
/// generations, not mukoz itself.
struct AcceptingDriver;

impl MukozDriver for AcceptingDriver {
    fn name(&self) -> &str {
        "accepting-driver"
    }
    fn platform_probe(&self, _store: &Path) -> Result<String, GateError> {
        Ok("{}".to_string())
    }
    fn platform_qualify(&self, isa: &str, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"isa\":\"{isa}\",\"passed\":true}}"))
    }
    fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
        let art = req.artifact.as_ref().expect("candidate artifact");
        let bytes = std::fs::read(art).unwrap();
        let sha = kervex::journal::sha256_hex(&bytes);
        let mock = kervex::journal::sha256_hex(b"mock");
        let data_json = format!(
            r#"{{"run_id":"accepting","assessment":{{"admission":"ACCEPT_WITHIN_SCOPE","release_authorized":false,"reasons":[],"limitations":[],"scope":{{"contract":"core.sanitize_bytes","binding":"mock","contract_digest":"{mock}","binding_digest":"{mock}","suite_digest":"{mock}","evaluator":"emulated","target":"{}","artifact":{{"path":"{}","digest":"{sha}","bytes":{}}},"modules":[],"input_summary":{{"input.src":{{"type":"bytes","len_max":64}},"before.dst":{{"type":"bytes","len_max":64}}}},"cases_planned":1,"cases_completed":1,"cases_failed":0,"cases_skipped":0}}}},"claims":[],"findings":[]}}"#,
            pal::target_info().mukoz_routine_target,
            art.display(),
            bytes.len()
        );
        Ok(DriverCheckOutput { exit_code: Some(0), raw_stdout: data_json.clone(), data_json })
    }
    fn show(&self, id: &str, _disasm: bool, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\"}}"))
    }
    fn shrink(&self, id: &str, _budget: Option<usize>, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\"}}"))
    }
    fn replay(&self, id: &str, _artifact: Option<&Path>, _store: &Path) -> Result<String, GateError> {
        Ok(format!("{{\"id\":\"{id}\"}}"))
    }
    fn sfi_check(&self, _artifact: &Path, _profile: Option<&str>) -> Result<String, GateError> {
        Ok("{\"allowed\":true}".to_string())
    }
}

/// Promote `code` as a verified generation of `core.sanitize_bytes` through the host's gate.
fn promote_sanitize(host: &AgentLoopHost, dir: &Path, code: &[u8]) {
    let art = dir.join(format!("candidate-{}.bin", TEST_SEQ.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&art, code).unwrap();
    let suite = &host.catalog().get("core.sanitize_bytes").unwrap().suite_path;
    let req = GateRequest::new(suite, &host.config().store_dir).artifact(&art);
    host.core()
        .verify_and_promote_slot("core.sanitize_bytes", host.gate(), &req)
        .expect("promote sanitize_bytes candidate");
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let to = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).unwrap();
        }
    }
}

/// Stand-in that holds the contract's input bound: returns `src_len` when it is at most
/// 64 (the verified `max_len`) and -1 otherwise, leaving `dst` untouched.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn host_bounded_len_code() -> Vec<u8> {
    [0xF101_005Fu32, 0x5400_0068, 0xAA02_03E0, 0xD65F_03C0, 0x9280_0000, 0xD65F_03C0]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn host_bounded_len_code() -> Vec<u8> {
    vec![
        0x48, 0x83, 0xFA, 0x40, 0x77, 0x04, 0x48, 0x89, 0xD0, 0xC3, 0x48, 0xC7, 0xC0, 0xFF, 0xFF,
        0xFF, 0xFF, 0xC3,
    ]
}

#[test]
fn sanitize_slot_never_receives_inputs_beyond_its_verified_max_len() {
    let _guard = DOGFOOD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDirGuard::new("sanitize-bounds");
    let slots = tmp.path().join("slots");
    copy_dir(&repo_root().join("slots/sanitize_bytes"), &slots.join("sanitize_bytes"));
    let core = TrustedCore::new(tmp.path().join("journal")).expect("core");
    let gate = VerificationGate::from_driver(AcceptingDriver);
    let cfg = LoopHostConfig::new(&slots, tmp.path().join("store"), tmp.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("host");
    let stats = |host: &AgentLoopHost| {
        let s = &host.catalog().get("core.sanitize_bytes").unwrap().stats;
        (s.dispatches, s.faults)
    };
    let long = "a\x07".repeat(75);

    // A generation staged without verification has no verified bound: never dispatched.
    host.core()
        .stage_and_activate("core.sanitize_bytes", &host_bounded_len_code(), "unverified")
        .expect("activate unverified probe");
    host.sanitize_untrusted_via_slot(&long, 4096);
    assert_eq!(stats(&host), (0, 0), "an unverified generation must not be dispatched");

    promote_sanitize(&host, tmp.path(), &host_bounded_len_code());
    host.sanitize_untrusted_via_slot(&long, 4096);
    assert_eq!(stats(&host), (1, 0), "every dispatch must stay within max_len = 64");

    // Widening the contract on disk without re-verification must not widen the inputs.
    let contract = slots.join("sanitize_bytes/contract.toml");
    let text = std::fs::read_to_string(&contract).unwrap();
    std::fs::write(&contract, text.replace("max_len = 64", "max_len = 4096")).unwrap();
    host.sanitize_untrusted_via_slot(&long, 4096);
    assert_eq!(stats(&host), (2, 0), "the bound is the one the active generation was verified with");

    let bin_bytes = std::fs::read(host_sanitize_bin_path()).expect("read sanitize_bytes.bin");
    promote_sanitize(&host, tmp.path(), &bin_bytes);
    assert_eq!(host.sanitize_untrusted_via_slot(&long, 4096), "a?".repeat(75));
    assert_eq!(stats(&host), (3, 0));
}

#[test]
fn test_1_tty_char_width_native_matches_rust_across_all_unicode_boundaries() {
    let _guard = DOGFOOD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let manifest = parse_link_manifest(&host_link_path()).expect("parse tty_char_width link");
    let assembly = common::load_accepted_linked(&manifest, &common::TTY_CHAR_WIDTH);

    let samples: &[u32] = &[
        0x00, 0x09, 0x0A, 0x1F, 0x20, 0x41, 0x7E, 0x7F, 0x9F, 0xA0, 0x02FF, 0x0300, 0x036F,
        0x0370, 0x10FF, 0x1100, 0x115F, 0x1160, 0x1AAF, 0x1AB0, 0x1AFF, 0x1B00, 0x1DBF,
        0x1DC0, 0x1DFF, 0x1E00, 0x200A, 0x200B, 0x200F, 0x2010, 0x205F, 0x2060, 0x2064,
        0x2065, 0x20CF, 0x20D0, 0x20FF, 0x2100, 0x2328, 0x2329, 0x232A, 0x232B, 0x2E7F,
        0x2E80, 0x303E, 0x303F, 0x3040, 0x3042, 0x3098, 0x3099, 0x309A, 0x309B, 0x30A2,
        0x4E00, 0x65E5, 0xA4CF, 0xA4D0, 0xA95F, 0xA960, 0xA97C, 0xA97D, 0xABFF, 0xAC00,
        0xD7A3, 0xD7A4, 0xF8FF, 0xF900, 0xFAFF, 0xFB00, 0xFDFF, 0xFE00, 0xFE0F, 0xFE10,
        0xFE19, 0xFE1A, 0xFE20, 0xFE2F, 0xFE30, 0xFE6F, 0xFE70, 0xFEFE, 0xFEFF, 0xFF00,
        0xFF60, 0xFF61, 0xFFDF, 0xFFE0, 0xFFE6, 0xFFE7, 0x1F2FF, 0x1F300, 0x1F600, 0x1F64F,
        0x1F650, 0x1F680, 0x1F6FF, 0x1F700, 0x1F900, 0x1F9FF, 0x1FA70, 0x1FAFF, 0x1FB00,
        0x20000, 0x2FFFD, 0x2FFFE, 0x30000, 0x3FFFD, 0x3FFFE, 0xE00FF, 0xE0100, 0xE01EF,
        0xE01F0, 0x10FFFF,
    ];

    for &cp in samples {
        let ch = char::from_u32(cp).expect("valid Unicode scalar value");
        let native = unsafe {
            assembly
                .call_u64_1("main.width", u64::from(cp), 500)
                .expect("native tty.char_width dispatch")
        };
        let rust = char_display_width(ch) as u64;
        assert_eq!(
            native, rust,
            "width mismatch at U+{cp:04X}: native={native}, rust={rust}"
        );
    }
}

#[test]
fn test_2_tty_char_width_and_linked_pipeline_coexist_and_hotswap_live_repl() {
    let _guard = DOGFOOD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDirGuard::new("coexist-hotswap");
    let core = TrustedCore::new(tmp.path().join("journal")).expect("core");
    let gate = VerificationGate::with_cli(CliMukozDriver::from_env_or_default());
    let cfg = LoopHostConfig::new(
        repo_root().join("slots"),
        tmp.path().join("store"),
        tmp.path().join("work"),
    );
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("host");

    // Load and call BOTH multi-module assemblies in the same process (distinct code_base allocations).
    let pipe = host.handle_line("/call pipeline.double_inc 21");
    assert!(pipe.ok, "pipeline failed: {}", pipe.output);
    assert!(pipe.output.contains("-> 43"));

    let cw = host.handle_line("/call tty.char_width 0x3042");
    assert!(cw.ok, "tty.char_width failed: {}", cw.output);
    assert!(cw.output.contains("-> 2"));

    // A scalar outside what the accepting check exercised (`n <= 0xffff`,
    // `cp <= 0x10ffff`) is refused before it reaches the code.
    for (call, result) in [
        ("/call pipeline.double_inc 65536", "-> 131073"),
        ("/call tty.char_width 0x110000", "-> "),
    ] {
        let refused = host.handle_line(call);
        assert!(!refused.ok && !refused.output.contains(result), "{call}: {}", refused.output);
        assert!(refused.output.contains("exercised"), "{call}: {}", refused.output);
    }

    // Drive the live REPL reader using `host.resolve_char_display_width`:
    // Typing "あい" then Backspace (`0x7f`) then Return must erase 2 columns (`\x08 \x08\x08 \x08`).
    let mut out1 = Vec::new();
    let line1 = read_tty_line_from_bytes_with_width(
        &mut Cursor::new("あい\x7f\r".as_bytes()),
        &mut out1,
        |ch| host.resolve_char_display_width(ch),
    )
    .expect("read line1")
    .expect("some line1");
    assert_eq!(line1, "あ");
    let echoed1 = String::from_utf8(out1).unwrap();
    assert!(
        echoed1.contains("あい\x08\x08  \x08\x08\n"),
        "expected 2-column CJK erase sequence, got: {echoed1:?}"
    );

    // A `wide` module claiming ASCII 'A' (0x41) is 2 columns wide violates the contract, so
    // no accepted report covers it: a live hot-swap against the report for the verified set
    // is refused and unloads the slot instead of mapping unverified code.
    let suite = host.catalog().get("tty.char_width").unwrap().suite_path.clone();
    let report = host
        .gate()
        .verify_candidate(&GateRequest::new(&suite, tmp.path().join("store")))
        .expect("verify tty.char_width");
    let err = host
        .hot_swap_linked_module("tty.char_width", "wide", &wide_override_only_ascii_a(), &report)
        .expect_err("unverified module must not be hot-swapped");
    assert!(err.contains("does not match verified digest"), "{err}");
    let slots = host.handle_line("/slots").output;
    let line = slots.lines().find(|l| l.contains("- tty.char_width ")).expect("listed");
    assert!(line.contains("type=linked(") && !line.contains("linked(loaded)"), "{line}");

    let mut out2 = Vec::new();
    let line2 = read_tty_line_from_bytes_with_width(
        &mut Cursor::new(b"A\x7f\r".as_slice()),
        &mut out2,
        |ch| host.resolve_char_display_width(ch),
    )
    .expect("read line2")
    .expect("some line2");
    assert_eq!(line2, "");
    let echoed2 = String::from_utf8(out2).unwrap();
    assert_eq!(echoed2, "A\x08 \x08\n", "ASCII keeps its verified 1-column width");

    // The next use re-verifies the on-disk set and loads it again.
    let cw = host.handle_line("/call tty.char_width 0x41");
    assert!(cw.ok && cw.output.contains("-> 1"), "{}", cw.output);
}

#[test]
fn test_3_sanitize_bytes_native_dispatch_and_safe_fallback() {
    let _guard = DOGFOOD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDirGuard::new("sanitize-bytes");
    let core = TrustedCore::new(tmp.path().join("journal")).expect("core");
    let gate = VerificationGate::from_driver(AcceptingDriver);
    let cfg = LoopHostConfig::new(
        repo_root().join("slots"),
        tmp.path().join("store"),
        tmp.path().join("work"),
    );
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("host");

    // 1. At gen-0, fallback Rust sanitizer handles control characters cleanly.
    let gen0 = host.sanitize_untrusted_via_slot("\x1b[31mhi\x07\n", 64);
    assert_eq!(gen0, "hi\\u{0007}\n");
    assert_eq!(
        host.catalog()
            .get("core.sanitize_bytes")
            .unwrap()
            .stats
            .dispatches,
        0
    );

    // 2. Promote verified sanitize_bytes.bin -> active_generation 1 -> dispatches natively in W^X!
    let bin_bytes = std::fs::read(host_sanitize_bin_path()).expect("read sanitize_bytes.bin");
    promote_sanitize(&host, tmp.path(), &bin_bytes);

    let native = host.sanitize_untrusted_via_slot("\x1b[31mこんにちは\x07\t\n\x7fOK", 64);
    assert_eq!(native, "こんにちは?\t\n?OK");
    assert_eq!(
        host.catalog()
            .get("core.sanitize_bytes")
            .unwrap()
            .stats
            .dispatches,
        1
    );

    // 3. Inject SIGILL as gen2 -> trap is contained, rolled back to gen1, fault recorded,
    //    AND fallback safely returns a sanitized string without crashing!
    promote_sanitize(&host, tmp.path(), &host_sigill_code());
    let recovered = host.sanitize_untrusted_via_slot("\x1b[31mabc\x07\n", 64);
    assert_eq!(recovered, "abc\\u{0007}\n");
    assert_eq!(
        host.catalog()
            .get("core.sanitize_bytes")
            .unwrap()
            .stats
            .faults,
        1
    );
    assert_eq!(
        host.core()
            .slot_status("core.sanitize_bytes")
            .unwrap()
            .active_generation
            .as_u64(),
        1
    );
}

#[test]
fn live_mukoz_dogfood_slots_verify_both_isas_and_auto_load() {
    let _guard = DOGFOOD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mukoz_bin = common::find_live_mukoz_bin().expect("live mukoz binary required; set MUKOZ_BIN");
    let driver = CliMukozDriver::with_binary(mukoz_bin);
    let gate = VerificationGate::with_cli(driver);

    let tmp = TempDirGuard::new("live-dogfood");
    let store_dir = tmp.path().join("store");
    gate.ensure_qualified("aarch64", &store_dir)
        .expect("qualify aarch64");
    gate.ensure_qualified("x86_64", &store_dir)
        .expect("qualify x86_64");

    let suites = [
        "slots/tty_char_width/wide/suite.aarch64.toml",
        "slots/tty_char_width/wide/suite.x86_64.toml",
        "slots/tty_char_width/suite.aarch64.toml",
        "slots/tty_char_width/suite.x86_64.toml",
        "slots/sanitize_bytes/suite.aarch64.toml",
        "slots/sanitize_bytes/suite.x86_64.toml",
    ];
    for rel in suites {
        let rep = gate
            .verify_candidate(&GateRequest::new(repo_root().join(rel), &store_dir))
            .unwrap_or_else(|e| panic!("live mukoz verification failed for {rel}: {e}"));
        assert_eq!(
            rep.scope.cases_skipped, 0,
            "{rel} had skipped cases"
        );
    }

    // Boot AgentLoopHost with auto_load=true -> both dogfooded slots verify & activate live!
    let core = TrustedCore::new(tmp.path().join("journal")).expect("core");
    let cfg = LoopHostConfig::new(
        repo_root().join("slots"),
        &store_dir,
        tmp.path().join("work"),
    )
    .auto_load(true);
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("auto_load host");

    assert_eq!(
        host.resolve_char_display_width('あ'),
        2,
        "tty.char_width must be active via auto_load"
    );
    assert!(
        host.catalog()
            .get("tty.char_width")
            .unwrap()
            .stats
            .dispatches
            >= 1
    );

    assert_eq!(
        host.core()
            .slot_status("core.sanitize_bytes")
            .unwrap()
            .active_generation
            .as_u64(),
        1
    );
    let clean = host.sanitize_untrusted_via_slot("ok\x07\x7f!", 32);
    assert_eq!(clean, "ok??!");
    assert_eq!(
        host.catalog()
            .get("core.sanitize_bytes")
            .unwrap()
            .stats
            .dispatches,
        1
    );
    assert_eq!(pal::target_info().pal_id, pal::target_info().pal_id);
}

#[test]
fn a_linked_hot_swap_needs_a_report_for_the_contract_the_slot_was_admitted_under() {
    let _guard = DOGFOOD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDirGuard::new("hotswap-foreign-contract");
    let core = TrustedCore::new(tmp.path().join("journal")).expect("core");
    let gate = VerificationGate::with_cli(CliMukozDriver::from_env_or_default());
    let cfg = LoopHostConfig::new(repo_root().join("slots"), tmp.path().join("store"), tmp.path().join("work"));
    let mut host = AgentLoopHost::new(core, gate, cfg).expect("host");
    let pipe = host.handle_line("/call pipeline.double_inc 21");
    assert!(pipe.ok && pipe.output.contains("-> 43"), "{}", pipe.output);

    // The same link file and modules under a contract that promises nothing.
    let loose = tmp.path().join("loose");
    copy_dir(&repo_root().join("slots/linked_pipeline"), &loose);
    let contract = std::fs::read_to_string(loose.join("contract.toml")).unwrap();
    let vacuous = contract.replace(r#"expr = "result.out == (input.n + input.n + bv64(1))""#, r#"expr = "true""#);
    assert_ne!(vacuous, contract);
    std::fs::write(loose.join("contract.toml"), vacuous).unwrap();
    let suite = format!("suite.{}.toml", std::env::consts::ARCH);
    let admitted = host
        .gate()
        .verify_candidate(&GateRequest::new(repo_root().join("slots/linked_pipeline").join(&suite), tmp.path().join("store")))
        .expect("verify pipeline");
    let foreign = host
        .gate()
        .verify_candidate(&GateRequest::new(loose.join(&suite), tmp.path().join("store")))
        .expect("verify the looser contract");
    assert_eq!(foreign.scope.artifact_digest, admitted.scope.artifact_digest, "same module set");
    assert_ne!(foreign.scope.contract_digest, admitted.scope.contract_digest);

    let manifest = parse_link_manifest(&repo_root().join(format!("slots/linked_pipeline/link.{}.toml", std::env::consts::ARCH))).unwrap();
    let transform = std::fs::read(&manifest.modules[1].path).unwrap();
    let err = host
        .hot_swap_linked_module("pipeline.double_inc", "transform", &transform, &foreign)
        .expect_err("a report for another contract must not admit a hot-swap");
    assert!(err.contains("contract"), "{err}");
    host.hot_swap_linked_module("pipeline.double_inc", "transform", &transform, &admitted)
        .expect("the slot's own contract admits it");
}
