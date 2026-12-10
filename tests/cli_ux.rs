//! Integration tests for Kervex zero-configuration public CLI UX (`kervex`,
//! `kervex doctor`, `kervex --no-supervisor`, `kervex-supervisor start`, and
//! `kervex::paths` / `TwinSupervisor::open_or_init`).

use kervex::paths::{detect_source_dir, resolve_home, resolve_seed_slots_dir, KervexPaths};
use kervex::twin::TwinSupervisor;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn test_paths_resolution_and_source_detection() {
    let explicit_home = PathBuf::from("/tmp/kervex-ux-explicit-home");
    assert_eq!(resolve_home(Some(&explicit_home)), explicit_home);

    let paths = KervexPaths::from_home(explicit_home.clone());
    assert_eq!(paths.twin_dir, explicit_home.join("twin"));
    assert_eq!(paths.journal_dir, explicit_home.join("journal"));
    assert_eq!(paths.work_dir, explicit_home.join("work"));
    assert_eq!(paths.mukoz_store, explicit_home.join("mukoz"));

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let slots = resolve_seed_slots_dir(None, &paths.user_slots_dir, &paths.user_slots_dir).unwrap();
    assert_eq!(slots, Some(manifest_dir.join("slots")));

    let detected_source = detect_source_dir(None);
    assert_eq!(detected_source, Some(manifest_dir));
}

#[test]
fn test_twin_open_or_init_is_idempotent() {
    let tmp = TempDir::new("kervex-ux-open-or-init");
    let twin_dir = tmp.path().join("twin");
    let kervex_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    assert!(kervex_bin.is_file(), "CARGO_BIN_EXE_kervex must exist");

    let (sup1, init1) =
        TwinSupervisor::open_or_init(&twin_dir, &kervex_bin, "initial core").expect("first init");
    assert!(init1, "first open_or_init must initialize slot A");
    let rec1 = sup1
        .status()
        .active_record()
        .expect("active record after init")
        .clone();

    let (sup2, init2) =
        TwinSupervisor::open_or_init(&twin_dir, &kervex_bin, "initial core").expect("second open");
    assert!(!init2, "second open_or_init must reuse existing state");
    let rec2 = sup2
        .status()
        .active_record()
        .expect("active record on reopen");
    assert_eq!(rec1.slot, rec2.slot);
    assert_eq!(rec1.generation, rec2.generation);
    assert_eq!(rec1.sha256, rec2.sha256);
}

#[test]
fn test_zero_config_kervex_delegates_to_supervisor_and_persists() {
    // Ensure both binaries are referenced so Cargo builds them into the same dir.
    let _sup_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex-supervisor"));
    let kervex_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    let tmp = TempDir::new("kervex-ux-zero-config");

    let out1 = Command::new(&kervex_bin)
        .args([
            "--home",
            tmp.path().to_str().unwrap(),
            "--once",
            "/slots",
        ])
        .output()
        .expect("run zero-config kervex first time");
    assert!(
        out1.status.success(),
        "first zero-config kervex failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(
        stdout1.contains("slot.copy_bounded") && stdout1.contains("pipeline.double_inc"),
        "expected discovered slots in stdout, got:\n{stdout1}"
    );
    assert!(
        tmp.path().join("twin/twin_state.json").is_file(),
        "expected auto-initialized twin_state.json"
    );
    assert!(
        tmp.path().join("journal").is_dir(),
        "expected persistent journal dir"
    );

    // Second invocation reuses the same Twin Core home idempotently without error.
    let out2 = Command::new(&kervex_bin)
        .args([
            "--home",
            tmp.path().to_str().unwrap(),
            "--once",
            "/slots",
        ])
        .output()
        .expect("run zero-config kervex second time");
    assert!(
        out2.status.success(),
        "second zero-config kervex failed: stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(stdout2.contains("slot.copy_bounded"));
}

#[test]
fn test_no_supervisor_mode_skips_twin_state() {
    let kervex_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    let tmp = TempDir::new("kervex-ux-no-sup");

    let out = Command::new(&kervex_bin)
        .args([
            "--no-supervisor",
            "--home",
            tmp.path().to_str().unwrap(),
            "--once",
            "/slots",
        ])
        .output()
        .expect("run kervex --no-supervisor");
    assert!(
        out.status.success(),
        "kervex --no-supervisor failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("slot.copy_bounded"));
    assert!(
        !tmp.path().join("twin").exists(),
        "--no-supervisor must not initialize twin directory"
    );
}

#[test]
fn test_supervisor_start_defaults_core_and_state() {
    let _kervex_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    let sup_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex-supervisor"));
    let tmp = TempDir::new("kervex-ux-sup-start");

    let out = Command::new(&sup_bin)
        .args([
            "start",
            "--home",
            tmp.path().to_str().unwrap(),
            "--",
            "--once",
            "/slots",
        ])
        .output()
        .expect("run kervex-supervisor start");
    assert!(
        out.status.success(),
        "kervex-supervisor start failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("slot.copy_bounded"));
    assert!(tmp.path().join("twin/twin_state.json").is_file());
}

#[test]
fn test_kervex_doctor_and_version() {
    let kervex_bin = PathBuf::from(env!("CARGO_BIN_EXE_kervex"));
    let tmp = TempDir::new("kervex-ux-doctor");

    let ver = Command::new(&kervex_bin)
        .arg("--version")
        .output()
        .expect("run kervex --version");
    assert!(ver.status.success());
    let ver_stdout = String::from_utf8_lossy(&ver.stdout);
    assert!(
        ver_stdout.starts_with("kervex "),
        "unexpected --version output: {ver_stdout}"
    );

    let doc = Command::new(&kervex_bin)
        .args(["doctor", "--home", tmp.path().to_str().unwrap()])
        .output()
        .expect("run kervex doctor");
    // In sandboxed CI/dev without mukoz installed on PATH, exit code may be 1,
    // while diagnostics must still be printed cleanly.
    let doc_stdout = String::from_utf8_lossy(&doc.stdout);
    for section in [
        "Host Platform",
        "Kervex Home",
        "Twin Core Supervisor",
        "Verification Gate (mukoz)",
        "AI Growth Drivers",
    ] {
        assert!(
            doc_stdout.contains(section),
            "doctor output missing '{section}':\n{doc_stdout}"
        );
    }
}
