//! Implementation-independent conformance tests for `kervex-core-spec`.
//!
//! All Phase A open questions (`[Q1]`..`[Q13]`) are resolved; every contract
//! test in this module contains concrete assertions with no unresolved placeholders.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::json::{JsonCodec, SchemaToken};
use crate::paths::PathGuardPort;
use crate::ports::{CoreOsError, EnvSource, FileMeta, OsErrorKind, SafeFs, Sha256Hasher, SignalKind};
use crate::toml::TomlScanner;
use crate::twin::{
    is_crash_outcome, CoreSlot, ReadySignalOutcome, ReadySignaler, TwinCoreEngine, TwinProfile,
    DEFAULT_BOOT_TIMEOUT_MS, DEFAULT_CORE_ATTESTATION_NAMESPACE, DEFAULT_ENV_TWIN_GENERATION,
    DEFAULT_ENV_TWIN_INSTALL_DIR, DEFAULT_ENV_TWIN_READY_FILE, DEFAULT_ENV_TWIN_SLOT,
    DEFAULT_ENV_TWIN_STATE, DEFAULT_ENV_TWIN_TOKEN, DEFAULT_MAX_CAPTURE_BYTES,
    DEFAULT_MAX_HANDOFFS, DEFAULT_MAX_READY_TOKEN_BYTES, DEFAULT_MAX_RESTARTS,
    DEFAULT_SELF_TEST_TIMEOUT_MS, DEFAULT_TWIN_HANDOFF_EXIT_CODE, LOCK_ORDER,
};

/// Verify `TwinProfile::kervex()` preserves 100% wire compatibility with `src/twin.rs`.
pub fn contract_kervex_profile_wire_compatibility() {
    let p = TwinProfile::kervex();
    assert_eq!(p.env_prefix, "KERVEX_TWIN");
    assert_eq!(p.home_env_var, "KERVEX_HOME");
    assert_eq!(p.env_slot, DEFAULT_ENV_TWIN_SLOT);
    assert_eq!(p.env_generation, DEFAULT_ENV_TWIN_GENERATION);
    assert_eq!(p.env_ready_file, DEFAULT_ENV_TWIN_READY_FILE);
    assert_eq!(p.env_token, DEFAULT_ENV_TWIN_TOKEN);
    assert_eq!(p.env_state, DEFAULT_ENV_TWIN_STATE);
    assert_eq!(p.env_install_dir, DEFAULT_ENV_TWIN_INSTALL_DIR);
    assert_eq!(p.attestation_namespace, DEFAULT_CORE_ATTESTATION_NAMESPACE);
    assert_eq!(p.handoff_exit_code, DEFAULT_TWIN_HANDOFF_EXIT_CODE);
    assert_eq!(p.self_test_args, vec!["self-test".to_string()]);
    assert_eq!(p.slot_filename(CoreSlot::A), "core-a");
    assert_eq!(p.slot_filename(CoreSlot::B), "core-b");
    assert_eq!(p.staged_slot_filename(CoreSlot::A, 3), "core-a-3");
    assert_eq!(p.staged_slot_filename(CoreSlot::B, 4), "core-b-4");
    assert_eq!(p.state_filename, "twin_state.json");
    assert_eq!(p.journal_filename, "twin_journal.jsonl");
    assert_eq!(p.lock_order(), LOCK_ORDER);
    assert_eq!(p.default_self_test_timeout_ms, DEFAULT_SELF_TEST_TIMEOUT_MS);
    assert_eq!(p.default_boot_timeout_ms, DEFAULT_BOOT_TIMEOUT_MS);
    assert_eq!(p.default_max_handoffs, DEFAULT_MAX_HANDOFFS);
    assert_eq!(p.default_max_restarts, DEFAULT_MAX_RESTARTS);
    assert_eq!(p.max_capture_bytes, DEFAULT_MAX_CAPTURE_BYTES);
    assert_eq!(p.max_ready_token_bytes, DEFAULT_MAX_READY_TOKEN_BYTES);
}

/// Verify `TwinProfile::oritaku()` matches the approved `[Q1]` values and stays disjoint from `kervex()`.
pub fn contract_oritaku_profile_isolation() {
    let k = TwinProfile::kervex();
    let o = TwinProfile::oritaku();
    assert_eq!(o.app_name, "oritaku");
    assert_eq!(o.env_prefix, "ORITAKU_TWIN");
    assert_eq!(o.home_env_var, "ORITAKU_HOME");
    assert_eq!(o.attestation_namespace, "oritaku-core-attestation");
    assert_eq!(o.self_test_args, vec!["doctor".to_string(), "--offline".to_string()]);
    assert_eq!(o.handoff_exit_code, 75);
    assert_eq!(o.env_slot, "ORITAKU_TWIN_SLOT");
    assert_eq!(o.env_generation, "ORITAKU_TWIN_GENERATION");
    assert_eq!(o.env_ready_file, "ORITAKU_TWIN_READY_FILE");
    assert_eq!(o.env_token, "ORITAKU_TWIN_TOKEN");
    assert_eq!(o.env_state, "ORITAKU_TWIN_STATE");
    assert_eq!(o.env_install_dir, "ORITAKU_TWIN_INSTALL_DIR");

    assert_ne!(k.app_name, o.app_name);
    assert_ne!(k.env_prefix, o.env_prefix);
    assert_ne!(k.home_env_var, o.home_env_var);
    assert_ne!(k.env_slot, o.env_slot);
    assert_ne!(k.env_ready_file, o.env_ready_file);
    assert_ne!(k.env_token, o.env_token);
    assert_ne!(k.env_state, o.env_state);
    assert_ne!(k.attestation_namespace, o.attestation_namespace);
}

/// Verify `TwinCoreEngine::validate_profile` enforces all approved `[Q6]` rules.
pub fn contract_profile_validation<E: TwinCoreEngine>() {
    assert!(E::validate_profile(&TwinProfile::kervex()).is_ok());
    assert!(E::validate_profile(&TwinProfile::oritaku()).is_ok());

    let mut blank_prefix = TwinProfile::kervex();
    blank_prefix.env_prefix = "   ".to_string();
    assert!(E::validate_profile(&blank_prefix).is_err(), "blank env_prefix must fail");

    let mut blank_ns = TwinProfile::kervex();
    blank_ns.attestation_namespace = String::new();
    assert!(E::validate_profile(&blank_ns).is_err(), "blank attestation_namespace must fail");

    let mut dup_slots = TwinProfile::kervex();
    dup_slots.slot_b_filename = dup_slots.slot_a_filename.clone();
    assert!(E::validate_profile(&dup_slots).is_err(), "duplicate slot filenames must fail");

    for reserved in [0, 1, 2, 101] {
        let mut bad_exit = TwinProfile::kervex();
        bad_exit.handoff_exit_code = reserved;
        assert!(
            E::validate_profile(&bad_exit).is_err(),
            "handoff_exit_code={reserved} collides with reserved exit codes"
        );
    }

    let mut slash_name = TwinProfile::kervex();
    slash_name.state_filename = "sub/twin_state.json".to_string();
    assert!(E::validate_profile(&slash_name).is_err(), "slash in filename must fail");

    let mut backslash_name = TwinProfile::kervex();
    backslash_name.slots_dirname = "a\\b".to_string();
    assert!(E::validate_profile(&backslash_name).is_err(), "backslash in dirname must fail");
}

/// Verify `CoreSlot` symmetry and parsing invariants.
pub fn contract_core_slot_symmetry() {
    assert_eq!(CoreSlot::A.other(), CoreSlot::B);
    assert_eq!(CoreSlot::B.other(), CoreSlot::A);
    assert_eq!(CoreSlot::A.other().other(), CoreSlot::A);
    assert_eq!("a".parse::<CoreSlot>(), Ok(CoreSlot::A));
    assert_eq!("core-b".parse::<CoreSlot>(), Ok(CoreSlot::B));
    assert_eq!("SLOT-A".parse::<CoreSlot>(), Ok(CoreSlot::A));
    assert!("C".parse::<CoreSlot>().is_err());
}

/// Verify crash classification matches `src/twin.rs::is_crash` semantics (`[Q5]`).
pub fn contract_crash_classification() {
    assert!(is_crash_outcome(Some(101), None));
    assert!(is_crash_outcome(None, Some(SignalKind::SigSegv)));
    assert!(is_crash_outcome(None, Some(SignalKind::SigBus)));
    assert!(is_crash_outcome(None, Some(SignalKind::SigIll)));
    assert!(is_crash_outcome(None, Some(SignalKind::SigFpe)));
    assert!(is_crash_outcome(None, Some(SignalKind::SigTrap)));
    assert!(is_crash_outcome(None, Some(SignalKind::SigAbrt)));

    // Termination signals and ordinary nonzero exits are NOT crashes.
    assert!(!is_crash_outcome(Some(0), None));
    assert!(!is_crash_outcome(Some(1), None));
    assert!(!is_crash_outcome(Some(2), None));
    assert!(!is_crash_outcome(Some(139), None));
    assert!(!is_crash_outcome(Some(75), None));
    assert!(!is_crash_outcome(None, Some(SignalKind::SigTerm)));
    assert!(!is_crash_outcome(None, Some(SignalKind::SigKill)));
    assert!(!is_crash_outcome(None, Some(SignalKind::SigInt)));
    assert!(!is_crash_outcome(None, Some(SignalKind::SigHup)));
}

/// Verify NIST FIPS 180-4 SHA-256 test vectors and hex validation invariants (`[Q11]`).
pub fn contract_sha256_nist_vectors<H: Sha256Hasher>(hasher: &H) {
    assert_eq!(
        hasher.sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hasher.sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hasher.sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let repeated = vec![b'a'; 1000];
    assert_eq!(
        hasher.sha256_hex(&repeated),
        "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
    );
    let valid = hasher.sha256_hex(b"abc");
    assert!(hasher.is_valid_sha256_hex(&valid));
    assert_eq!(hasher.normalize_sha256_hex(&format!("sha256:{valid}")), valid);
    assert!(!hasher.is_valid_sha256_hex(&valid.to_ascii_uppercase()));
    assert!(!hasher.is_valid_sha256_hex("not-a-sha256"));
}

/// Verify JSON strict schema token rejection prevents shadowed duplicate keys from bypassing checks (`[Q8]`).
pub fn contract_json_checked_rejects_shadowed_tokens<J: JsonCodec>(codec: &J) {
    let input = r#"{"extra":1.0,"extra":0}"#;
    let res = codec.parse_checked(input, 32, &|token| match token {
        SchemaToken::NonIntegerNumber | SchemaToken::NegativeNumberStart => Err("unsigned only"),
        SchemaToken::Number(raw) => raw.parse::<u64>().map(|_| ()).map_err(|_| "unsigned only"),
        SchemaToken::ArrayStart => Err("no arrays"),
    });
    assert!(res.is_err(), "shadowed float token must be rejected eagerly");
    let nested = "{\"a\":".repeat(33) + "0" + &"}".repeat(33);
    assert!(codec.parse(&nested, 32).is_err(), "nesting beyond max_depth must fail closed");
}

/// Verify TOML scanner rejects duplicate keys and multiline continuation lines where required (`[Q8]`).
pub fn contract_toml_scanner_invariants<T: TomlScanner>(scanner: &T) {
    assert!(scanner.assignments("[package]\nname = \"a\"\nname = \"b\"\n").is_err());
    assert!(scanner.single_line("version = \"\"\"0.1.0").is_none());
    assert_eq!(
        scanner.parse_top_level_string("id = \"slot.demo\"\n[cases]\n", "id"),
        Some("slot.demo".to_string())
    );
    assert_eq!(scanner.unsigned_token("0x1_00"), ("100".to_string(), true));
}

/// Verify `PathGuardPort::next_cli_path` rejects missing and empty (`""`) paths (`[Q12]`).
pub fn contract_next_cli_path_rejects_empty<G: PathGuardPort>(guard: &G) {
    let args = vec!["--state-dir".to_string(), String::new()];
    let mut i = 0;
    assert!(guard.next_cli_path(&args, &mut i, "--state-dir").is_err());
    let missing = vec!["--state-dir".to_string()];
    let mut j = 0;
    assert!(guard.next_cli_path(&missing, &mut j, "--state-dir").is_err());
    let ok_args = vec!["--state-dir".to_string(), ".".to_string()];
    let mut k = 0;
    assert_eq!(guard.next_cli_path(&ok_args, &mut k, "--state-dir"), Ok("."));
}

// ---------------------------------------------------------------------------
// Minimal In-Memory Fakes for Contract Tests
// ---------------------------------------------------------------------------

struct FakeEnv(BTreeMap<String, String>);

impl EnvSource for FakeEnv {
    fn get_var_os(&self, key: &str) -> Option<OsString> {
        self.0.get(key).map(OsString::from)
    }

    fn current_dir(&self) -> Result<PathBuf, CoreOsError> {
        Ok(PathBuf::from("/tmp"))
    }

    fn current_exe(&self) -> Result<PathBuf, CoreOsError> {
        Ok(PathBuf::from("/tmp/fake-core"))
    }

    fn current_pid(&self) -> u32 {
        1
    }
}

struct FakePrivateDir(PathBuf);

impl AsRef<Path> for FakePrivateDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

struct FakeSafeFs {
    writes: RefCell<Vec<(PathBuf, Vec<u8>)>>,
    fail_atomic_write: bool,
}

impl FakeSafeFs {
    fn new(fail_atomic_write: bool) -> Self {
        Self {
            writes: RefCell::new(Vec::new()),
            fail_atomic_write,
        }
    }
}

impl SafeFs for FakeSafeFs {
    type LockGuard = ();
    type PrivateDirGuard = FakePrivateDir;

    fn canonicalize(&self, path: &Path) -> Result<PathBuf, CoreOsError> {
        Ok(path.to_path_buf())
    }

    fn exists(&self, _path: &Path) -> bool {
        false
    }

    fn symlink_metadata(&self, _path: &Path) -> Result<FileMeta, CoreOsError> {
        Err(CoreOsError::new("symlink_metadata", OsErrorKind::NotFound, "absent"))
    }

    fn create_dir_all(&self, _path: &Path) -> Result<(), CoreOsError> {
        Ok(())
    }

    fn sync_dir(&self, _path: &Path) -> Result<(), CoreOsError> {
        Ok(())
    }

    fn read_regular_file(&self, _path: &Path) -> Result<Vec<u8>, CoreOsError> {
        Err(CoreOsError::new("read_regular_file", OsErrorKind::NotFound, "absent"))
    }

    fn read_regular_file_capped(&self, _path: &Path, _max: usize) -> Result<Vec<u8>, CoreOsError> {
        Err(CoreOsError::new("read_regular_file_capped", OsErrorKind::NotFound, "absent"))
    }

    fn write_new_executable(&self, _p: &Path, _b: &[u8], _m: u32) -> Result<(), CoreOsError> {
        Ok(())
    }

    fn atomic_write(&self, path: &Path, data: &[u8]) -> Result<(), CoreOsError> {
        if self.fail_atomic_write {
            return Err(CoreOsError::new(
                "atomic_write",
                OsErrorKind::PermissionDenied,
                "injected write failure",
            ));
        }
        self.writes.borrow_mut().push((path.to_path_buf(), data.to_vec()));
        Ok(())
    }

    fn set_permissions(&self, _path: &Path, _mode: u32) -> Result<(), CoreOsError> {
        Ok(())
    }

    fn rename(&self, _from: &Path, _to: &Path) -> Result<(), CoreOsError> {
        Ok(())
    }

    fn remove_file(&self, _path: &Path) -> Result<(), CoreOsError> {
        Ok(())
    }

    fn append_line_repairing_tail(
        &self,
        _path: &Path,
        _line_with_newline: &[u8],
    ) -> Result<Option<usize>, CoreOsError> {
        Ok(None)
    }

    fn acquire_lock(&self, _path: &Path, _wait: bool) -> Result<(), CoreOsError> {
        Ok(())
    }

    fn create_private_dir(
        &self,
        parent: &Path,
        prefix: &str,
    ) -> Result<FakePrivateDir, CoreOsError> {
        Ok(FakePrivateDir(parent.join(prefix)))
    }

    fn is_executable_file(&self, _path: &Path) -> bool {
        false
    }
}

/// Verify fail-closed `signal_ready_if_supervised` contract (`[Q4]`).
pub fn contract_ready_signal_handshake<R: ReadySignaler>(signaler: &R) {
    let profile = TwinProfile::kervex();

    // Unsupervised when env vars are missing or empty -> no write.
    let empty_env = FakeEnv(BTreeMap::new());
    let fs = FakeSafeFs::new(false);
    assert_eq!(
        signaler.signal_ready_if_supervised(&profile, &empty_env, &fs),
        Ok(ReadySignalOutcome::Unsupervised)
    );
    assert!(fs.writes.borrow().is_empty());

    // Valid supervised env -> atomic write of `<token>\n`.
    let mut vars = BTreeMap::new();
    vars.insert(profile.env_ready_file.clone(), "/tmp/boot/ready".to_string());
    vars.insert(profile.env_token.clone(), "deadbeef".to_string());
    let ok_env = FakeEnv(vars.clone());
    assert_eq!(
        signaler.signal_ready_if_supervised(&profile, &ok_env, &fs),
        Ok(ReadySignalOutcome::Signaled {
            ready_file: PathBuf::from("/tmp/boot/ready"),
        })
    );
    assert_eq!(
        *fs.writes.borrow(),
        vec![(PathBuf::from("/tmp/boot/ready"), b"deadbeef\n".to_vec())]
    );

    // Oversized token must be rejected without writing.
    let mut big_vars = vars.clone();
    big_vars.insert(
        profile.env_token.clone(),
        "a".repeat(profile.max_ready_token_bytes + 1),
    );
    let big_fs = FakeSafeFs::new(false);
    assert!(signaler
        .signal_ready_if_supervised(&profile, &FakeEnv(big_vars), &big_fs)
        .is_err());
    assert!(big_fs.writes.borrow().is_empty());

    // Write failure must propagate fail-closed.
    let failing_fs = FakeSafeFs::new(true);
    assert!(signaler
        .signal_ready_if_supervised(&profile, &ok_env, &failing_fs)
        .is_err());
}

/// Verify `replay_commit_parents` fails closed on unreadable or inconsistent journal lines (`[Q7]`).
pub fn contract_commit_parents_lineage_fail_closed<E: TwinCoreEngine>() {
    let sha1 = "1".repeat(64);
    let sha2 = "2".repeat(64);
    let init = format!(
        r#"{{"timestamp_ms":1,"kind":"Initialized","slot":"A","generation":1,"sha256":"{sha1}","description":"init"}}"#
    );
    let staged_b = format!(
        r#"{{"timestamp_ms":2,"kind":"CandidateStaged","slot":"B","generation":2,"sha256":"{sha2}","description":"b"}}"#
    );
    let commit_b = format!(
        r#"{{"timestamp_ms":3,"kind":"BootCommitted","slot":"B","generation":2,"previous_slot":"A","sha256":"{sha2}"}}"#
    );

    // Clean lineage records root -> None and commit -> Some(parent).
    let clean = E::replay_commit_parents(&[&init, &staged_b, &commit_b]);
    assert_eq!(clean.get(&(1, sha1.clone())), Some(&None));
    assert_eq!(clean.get(&(2, sha2.clone())), Some(&Some((1, sha1.clone()))));

    // Unreadable mid-file line resets prior replay state (fail-closed).
    let broken = E::replay_commit_parents(&[&init, "{corrupt", &staged_b, &commit_b]);
    assert!(
        !broken.contains_key(&(2, sha2.clone())),
        "commit after unreadable journal line must remain unproven"
    );

    // Staging into the active slot drops its committed record before commit.
    let staged_a = format!(
        r#"{{"timestamp_ms":2,"kind":"CandidateStaged","slot":"A","generation":2,"sha256":"{sha2}","description":"overwrite"}}"#
    );
    let clobbered = E::replay_commit_parents(&[&init, &staged_a, &commit_b]);
    assert!(!clobbered.contains_key(&(2, sha2)));
}

/// Verify canonical lock ordering invariant (`state.lock -> supervisor.lock -> journal.lock`) (`[Q10]`).
pub fn contract_lock_ordering_and_pending_stage_exclusion() {
    let profile = TwinProfile::kervex();
    assert_eq!(profile.lock_order(), ["state.lock", "supervisor.lock", "journal.lock"]);
    assert_ne!(profile.state_lock_filename, profile.supervisor_lock_filename);
    assert_ne!(profile.supervisor_lock_filename, profile.journal_lock_filename);
    assert_ne!(profile.state_lock_filename, profile.journal_lock_filename);

    let oritaku = TwinProfile::oritaku();
    assert_eq!(oritaku.lock_order(), ["state.lock", "supervisor.lock", "journal.lock"]);
}
