//! Integration tests for Kervex zero-configuration public CLI UX (`kervex`,
//! `kervex doctor`, `kervex --no-supervisor`, `kervex-supervisor start`, and
//! `kervex::paths` / `TwinSupervisor::open_or_init`).

mod common;

use kervex::pal::TestCommandExt;
use kervex::paths::{detect_source_dir, resolve_home, resolve_seed_slots_dir, KervexPaths};
use kervex::twin::TwinSupervisor;
use std::fs;
use std::os::unix::fs::PermissionsExt;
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

    let out1 = common::kervex_command(&kervex_bin)
        .args([
            "--home",
            tmp.path().to_str().unwrap(),
            "--once",
            "/slots",
        ])
        .output_guarded()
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
    let out2 = common::kervex_command(&kervex_bin)
        .args([
            "--home",
            tmp.path().to_str().unwrap(),
            "--once",
            "/slots",
        ])
        .output_guarded()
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

    let out = common::kervex_command(&kervex_bin)
        .args([
            "--no-supervisor",
            "--home",
            tmp.path().to_str().unwrap(),
            "--once",
            "/slots",
        ])
        .output_guarded()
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

    let out = common::kervex_command(&sup_bin)
        .args([
            "start",
            "--home",
            tmp.path().to_str().unwrap(),
            "--",
            "--once",
            "/slots",
        ])
        .output_guarded()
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

    let ver = common::kervex_command(&kervex_bin)
        .arg("--version")
        .output_guarded()
        .expect("run kervex --version");
    assert!(ver.status.success());
    let ver_stdout = String::from_utf8_lossy(&ver.stdout);
    assert!(
        ver_stdout.starts_with("kervex "),
        "unexpected --version output: {ver_stdout}"
    );

    let doc = common::kervex_command(&kervex_bin)
        .args(["doctor", "--home", tmp.path().to_str().unwrap()])
        .output_guarded()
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

fn assert_mukoz_selection(selection: &str, directory: &str, marker: &str) {
    let tmp = TempDir::new("kervex-ux-verifier");
    let cwd = tmp.path().canonicalize().unwrap();
    fs::create_dir(cwd.join("path-bin")).unwrap();
    for (directory, marker) in [(".", "local"), ("path-bin", "path")] {
        let emulator = cwd.join(directory).join("mukoz-emu-icicle");
        fs::write(&emulator, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(emulator, fs::Permissions::from_mode(0o700)).unwrap();
        let script = cwd.join(directory).join("fixture-mukoz");
        fs::write(
            &script,
            format!(
                r#"#!/bin/sh
printf '%s %s\n' '{marker}' "$0" >> invoked
printf '%s\n' '{{"api_version":"mukoz/1","ok":true,"data":{{"passed":true}}}}'
"#
            ),
        )
        .unwrap();
        fs::set_permissions(script, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let expected = cwd.join(directory).join("fixture-mukoz");
    for from_env in [false, true] {
        fs::write(cwd.join("invoked"), []).unwrap();
        let command = |subcommand: &str| {
            let mut cmd = common::kervex_command(env!("CARGO_BIN_EXE_kervex"));
            cmd.arg(subcommand)
                .current_dir(&cwd)
                .env("HOME", &cwd)
                .env("PATH", "path-bin")
                .env_remove("MUKOZ_BIN")
                .env_remove("MUKOZ_EMU");
            if from_env {
                cmd.env("MUKOZ_BIN", selection);
            } else {
                cmd.args(["--mukoz", selection]);
            }
            cmd
        };
        let doctor = command("doctor").args(["--home", "home"]).output_guarded().unwrap();
        let qualify = command("qualify").output_guarded().unwrap();
        for output in [&doctor, &qualify] {
            assert!(
                output.status.success(),
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let stdout = String::from_utf8(doctor.stdout).unwrap();
        let reported = stdout
            .lines()
            .find_map(|line| line.strip_prefix("  [OK] mukoz: "))
            .unwrap();
        let invoked = fs::read_to_string(cwd.join("invoked")).unwrap();
        assert_eq!(
            (reported, invoked.as_str()),
            (
                expected.to_str().unwrap(),
                format!("{marker} {}\n", expected.display()).repeat(2).as_str(),
            ),
            "selection={selection}, MUKOZ_BIN={from_env}"
        );
    }
}

#[test]
fn doctor_reports_an_inadmissible_ledger() {
    let tmp = TempDir::new("kervex-ux-doctor-ledger");
    let cwd = tmp.path().canonicalize().unwrap();
    for (name, body) in [("mukoz-emu-icicle", "#!/bin/sh\nexit 0\n"), ("mukoz", "#!/bin/sh\nexit 0\n")] {
        fs::write(cwd.join(name), body).unwrap();
        fs::set_permissions(cwd.join(name), fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::create_dir_all(cwd.join("home/evolutions")).unwrap();
    fs::write(cwd.join("home/evolutions/ledger.json"), "{}").unwrap();
    let out = common::kervex_command(env!("CARGO_BIN_EXE_kervex"))
        .args(["doctor", "--home", "home"])
        .current_dir(&cwd)
        .env("HOME", &cwd)
        .env("MUKOZ_BIN", cwd.join("mukoz"))
        .env_remove("MUKOZ_EMU")
        .output_guarded()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success() && stdout.contains("[FAIL] Evolutions:") && stdout.contains("invalid ledger schema"),
        "an unreadable ledger must not look like an empty one:\n{stdout}"
    );
}

#[test]
fn mukoz_bare_selection_matches_doctor() {
    assert_mukoz_selection("fixture-mukoz", "path-bin", "path");
}

#[test]
fn mukoz_dotted_selection_matches_doctor() {
    assert_mukoz_selection("./fixture-mukoz", "", "local");
}

#[test]
fn supervised_core_resolves_siblings_beside_the_installed_executable() {
    let tmp = TempDir::new("kervex-ux-install-dir");
    let root = tmp.path().canonicalize().unwrap();
    let install = root.join("install");
    fs::create_dir(&install).unwrap();
    for name in ["mukoz", "kervex-supervisor"] {
        fs::write(install.join(name), "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(install.join(name), fs::Permissions::from_mode(0o700)).unwrap();
    }
    // A supervised Core runs a boot copy elsewhere; its supervisor names the installation.
    let doctor = common::kervex_command(env!("CARGO_BIN_EXE_kervex"))
        .args(["doctor", "--home", root.join("home").to_str().unwrap()])
        .current_dir(&root)
        .env("HOME", &root)
        .env("PATH", "/usr/bin:/bin")
        .env_remove("MUKOZ_BIN")
        .env(kervex::twin::ENV_TWIN_INSTALL_DIR, &install)
        .output_guarded()
        .unwrap();
    let stdout = String::from_utf8_lossy(&doctor.stdout);
    for name in ["mukoz", "kervex-supervisor"] {
        let line = format!("[OK] {name}: {}", install.join(name).display());
        assert!(stdout.contains(&line), "missing `{line}`:\n{stdout}");
    }
}

#[test]
fn ephemeral_session_keeps_all_state_in_a_removed_temporary_home() {
    let tmp = TempDir::new("kervex-ux-ephemeral");
    let root = tmp.path().canonicalize().unwrap();
    fs::create_dir(root.join("tmp")).unwrap();
    let kervex = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_kervex"))
            .args(args)
            .current_dir(&root)
            .env_clear()
            .env("HOME", &root)
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", root.join("tmp"))
            .env("KERVEX_HOME", root.join("home"))
            .output_guarded()
            .unwrap()
    };
    let out = kervex(&["--ephemeral", "--once", "/slots"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("slot.copy_bounded"));
    // Neither the configured home (journal, store, slots, evolutions, Twin state) nor the
    // working directory was written, and the temporary home is gone.
    let left: Vec<_> = fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(left, ["tmp"], "persistent state written");
    assert_eq!(fs::read_dir(root.join("tmp")).unwrap().count(), 0, "temporary home not removed");

    for (args, diagnostic) in [
        (&["--ephemeral", "--home", "elsewhere", "--once", "/slots"][..], "cannot be combined with --home"),
        (&["--ephemeral", "--sync-core"], "--sync-core requires the supervisor"),
        (&["--no-supervisor", "--sync-core"], "--sync-core requires the supervisor"),
    ] {
        let out = kervex(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains(diagnostic), "{args:?}");
    }
}

#[test]
fn start_forwards_option_values_without_interpreting_them() {
    let tmp = TempDir::new("kervex-ux-once-value");
    let root = tmp.path().canonicalize().unwrap();
    // `--sync-core` is the one-shot instruction, not a launcher flag; with no AI backend
    // on PATH the instruction is attempted and fails at the backend.
    let out = Command::new(env!("CARGO_BIN_EXE_kervex"))
        .args(["--no-supervisor", "--home", root.join("home").to_str().unwrap(), "--once", "--sync-core"])
        .current_dir(&root)
        .env_clear()
        .env("HOME", &root)
        .env("PATH", "/usr/bin:/bin")
        .output_guarded()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(!stderr.contains("--sync-core requires") && !stderr.contains("missing value"), "{stderr}");
}

#[test]
fn doctor_fails_without_the_emulator_mukoz_would_start() {
    let tmp = TempDir::new("kervex-ux-emulator");
    let root = tmp.path().canonicalize().unwrap();
    let install = root.join("install");
    fs::create_dir(&install).unwrap();
    for name in ["mukoz", "mukoz-emu-icicle"] {
        fs::write(install.join(name), "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(install.join(name), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let doctor = |mukoz_emu: Option<&str>| {
        let mut cmd = common::kervex_command(env!("CARGO_BIN_EXE_kervex"));
        cmd.args(["doctor", "--home", root.join("home").to_str().unwrap(), "--mukoz"])
            .arg(install.join("mukoz"))
            .current_dir(&root)
            .env("PATH", "/usr/bin:/bin")
            .env_remove("MUKOZ_EMU");
        if let Some(emu) = mukoz_emu {
            cmd.env("MUKOZ_EMU", emu);
        }
        let out = cmd.output_guarded().unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let (code, stdout) = doctor(None);
    let found = format!("[OK] mukoz-emu-icicle: {}", install.join("mukoz-emu-icicle").display());
    assert_eq!(code, Some(0), "{stdout}");
    assert!(stdout.contains(&found), "{stdout}");

    // `$MUKOZ_EMU` takes precedence, as in mukoz.
    let (code, stdout) = doctor(Some("missing-emulator"));
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stdout.contains("[FAIL] mukoz-emu-icicle not found") && stdout.contains("README"), "{stdout}");

    fs::remove_file(install.join("mukoz-emu-icicle")).unwrap();
    let (code, stdout) = doctor(None);
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stdout.contains("[FAIL] mukoz-emu-icicle not found"), "{stdout}");
}
