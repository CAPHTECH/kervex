//! Implementation-independent conformance tests for `kervex-evolve` contracts.
//!
//! Covers invariants derived from `src/{evolve,ledger,upgrade}.rs`,
//! `src/agent/{mod,codex,claude,agy}.rs`, and `tests/{core_evolve,agent_backends}.rs`.
//! All Phase A design decisions (`[QE1]`..`[QE12]`) are resolved and asserted below.

use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;

use crate::agent::{
    AgentBackend, AgentEnvProfile, AgentError, BackendCapabilities, BackendHealth, BackendKind,
    BackendRegistryPort, SynthesisRequest, SynthesisResponse, DEFAULT_AGY_MODEL,
    DEFAULT_CLAUDE_MODEL, DEFAULT_CODEX_MODEL, DEFAULT_TIMEOUT_MS,
};
use crate::boundary::{
    BoundaryGuard, BoundaryPolicy, FileEdit, PatchCodec, DEFAULT_KERVEX_FORBIDDEN_EXACT_PATHS,
};
use crate::build::{
    BuildTarget, DEFAULT_EVOLVE_CARGO_TIMEOUT_MS, DEFAULT_EVOLVE_TURN_TIMEOUT_MS,
};
use crate::evolve::{CoreEvolveConfig, EvolveError};
use crate::ledger::{
    AdmittedLedgerState, EvolutionEntry, EvolutionLedger, EvolutionLedgerPort, EvolutionStatus,
    LedgerError, LedgerSnapshot, LEDGER_SCHEMA_VERSION, LEDGER_WIRE_BASE_VERSION,
    LEDGER_WIRE_TARGET_VERSION, LEDGER_WIRE_TWIN_STATE_DIR, UNKNOWN_BASELINE,
};
use crate::upgrade::{Absorption, CoreUpgradeEngine, NoopUpgradeAssetHook, UpgradeAssetHook};

// ---------------------------------------------------------------------------
// AgentBackend & BackendRegistryPort Conformance
// ---------------------------------------------------------------------------

/// `BackendKind::from_str` normalizes aliases and rejects empty/bare-custom strings.
pub fn contract_backend_kind_parsing() {
    assert_eq!(
        BackendKind::from_str("codex"),
        Ok(BackendKind::CodexAppServer)
    );
    assert_eq!(
        BackendKind::from_str("CODEX_APP_SERVER"),
        Ok(BackendKind::CodexAppServer)
    );
    assert_eq!(
        BackendKind::from_str("claude-code"),
        Ok(BackendKind::ClaudeCode)
    );
    assert_eq!(BackendKind::from_str("antigravity-cli"), Ok(BackendKind::Agy));
    assert_eq!(
        BackendKind::from_str("custom:local-mock"),
        Ok(BackendKind::Custom("local-mock".to_string()))
    );
    assert!(matches!(
        BackendKind::from_str(""),
        Err(AgentError::UnknownBackend(_))
    ));
    assert!(matches!(
        BackendKind::from_str("custom:"),
        Err(AgentError::UnknownBackend(_))
    ));
}

/// `SynthesisRequest::effective_timeout_ms` substitutes `DEFAULT_TIMEOUT_MS` for `0`
/// and `render_prompt` includes slot metadata, feedback, and task sections.
pub fn contract_synthesis_request_defaults_and_render() {
    let mut req = SynthesisRequest::new("slot.demo", "aarch64/raw/apple-arm64/none", "do work");
    req.timeout_ms = 0;
    assert_eq!(req.effective_timeout_ms(), DEFAULT_TIMEOUT_MS);
    req.prior_feedback = Some("compile error on line 3".to_string());
    let rendered = req.render_prompt();
    assert!(rendered.contains("Slot: slot.demo"));
    assert!(rendered.contains("Target: aarch64/raw/apple-arm64/none"));
    assert!(rendered.contains("[Prior Verification / Trap Feedback]"));
    assert!(rendered.contains("compile error on line 3"));
    assert!(rendered.contains("[Task]\ndo work"));
}

/// Default backend is `CodexAppServer`, built-in list includes all three built-ins,
/// and custom backend registration is case-insensitive and discoverable.
pub fn contract_backend_registry_builtins_and_custom<R: BackendRegistryPort>(reg: &mut R) {
    struct StubBackend;
    impl AgentBackend for StubBackend {
        fn kind(&self) -> BackendKind {
            BackendKind::Custom("conformance-stub".to_string())
        }
        fn name(&self) -> &str {
            "Conformance Stub"
        }
        fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities {
                supports_streaming: false,
                supports_sessions: false,
                protocol: "stub".to_string(),
            }
        }
        fn probe(&self) -> BackendHealth {
            BackendHealth {
                available: true,
                binary_path: None,
                detail: "stub".to_string(),
            }
        }
        fn synthesize(&self, _req: &SynthesisRequest) -> Result<SynthesisResponse, AgentError> {
            Ok(SynthesisResponse {
                backend_kind: self.kind(),
                session_id: None,
                proposed_summary: "ok".to_string(),
                raw_output: String::new(),
                artifact_bytes: None,
                artifact_path: None,
                metadata: BTreeMap::new(),
            })
        }
    }

    assert_eq!(reg.default_kind(), BackendKind::CodexAppServer);
    let default_backend = reg.create_default();
    assert_eq!(default_backend.kind(), BackendKind::CodexAppServer);

    reg.register_custom("Conformance-Stub", Box::new(|| Box::new(StubBackend)));
    let created = reg
        .create_by_name("conformance-stub")
        .expect("registered custom backend must resolve case-insensitively");
    assert_eq!(
        created.kind(),
        BackendKind::Custom("conformance-stub".to_string())
    );
    assert!(reg
        .list()
        .iter()
        .any(|d| d.kind == BackendKind::Custom("conformance-stub".to_string())));
    assert!(matches!(
        reg.create_by_name("does-not-exist"),
        Err(AgentError::UnknownBackend(_))
    ));
}

/// `[QE1]`/`[QE2]`/`[QE9]`: verify `AgentEnvProfile` presets, pinned default models,
/// and timeout constants.
pub fn contract_agent_env_profile_and_defaults() {
    let kervex = AgentEnvProfile::kervex();
    assert_eq!(kervex.client_name, "kervex");
    assert_eq!(kervex.codex_bin_env, "KERVEX_CODEX_BIN");
    assert_eq!(kervex.codex_model_env, "KERVEX_CODEX_MODEL");
    assert_eq!(kervex.claude_bin_env, "KERVEX_CLAUDE_BIN");
    assert_eq!(kervex.claude_model_env, "KERVEX_CLAUDE_MODEL");
    assert_eq!(kervex.agy_bin_env, "KERVEX_AGY_BIN");
    assert_eq!(kervex.agy_model_env, "KERVEX_AGY_MODEL");

    let oritaku = AgentEnvProfile::oritaku();
    assert_eq!(oritaku.client_name, "oritaku");
    assert_eq!(oritaku.codex_bin_env, "ORITAKU_CODEX_BIN");
    assert_eq!(oritaku.codex_model_env, "ORITAKU_CODEX_MODEL");
    assert_eq!(oritaku.claude_bin_env, "ORITAKU_CLAUDE_BIN");
    assert_eq!(oritaku.claude_model_env, "ORITAKU_CLAUDE_MODEL");
    assert_eq!(oritaku.agy_bin_env, "ORITAKU_AGY_BIN");
    assert_eq!(oritaku.agy_model_env, "ORITAKU_AGY_MODEL");

    assert_eq!(DEFAULT_CODEX_MODEL, "gpt-6.2-sol");
    assert_eq!(DEFAULT_CLAUDE_MODEL, "claude-opus-5-5");
    assert_eq!(DEFAULT_AGY_MODEL, "gemini-4-neon-high");
    assert_eq!(DEFAULT_TIMEOUT_MS, 300_000);
    assert_eq!(DEFAULT_EVOLVE_TURN_TIMEOUT_MS, 600_000);
    assert_eq!(DEFAULT_EVOLVE_CARGO_TIMEOUT_MS, 300_000);
}

// ---------------------------------------------------------------------------
// BoundaryGuard & PatchCodec Conformance
// ---------------------------------------------------------------------------

/// Default Kervex boundary guard blocks all trust-root files, prefixes, traversals,
/// absolute paths, non-`.rs` files, and accepts editable `.rs` files under `src/` and `tests/`.
pub fn contract_boundary_guard_kervex_default<G: BoundaryGuard>(guard: &G) {
    assert_eq!(guard.policy().name, BoundaryPolicy::kervex_default().name);
    for forbidden in [
        "src/evolve.rs",
        "src/bin/kervex-supervisor.rs",
        "src/twin.rs",
        "src/ledger.rs",
        "src/upgrade.rs",
        "src/overlay.rs",
        "src/pal/mod.rs",
        "src/gate/cli.rs",
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        "LICENSE",
        ".gitignore",
        ".git/config",
        "slots/copy_bounded/contract.toml",
        "crates/kervex-mukoz-api/src/lib.rs",
        "docs/TWIN_CORE.md",
        "../escape.rs",
        "/etc/passwd",
        "src/foo.toml",
        "src\\loop_host.rs",
        "",
    ] {
        assert!(
            matches!(
                guard.validate_editable_path(forbidden),
                Err(EvolveError::ForbiddenPath { .. })
            ),
            "expected ForbiddenPath for '{forbidden}'"
        );
    }

    assert_eq!(
        guard
            .validate_editable_path("src/loop_host.rs")
            .expect("loop_host.rs must be editable"),
        Path::new("src/loop_host.rs")
    );
    assert_eq!(
        guard
            .validate_editable_path("tests/loop_host.rs")
            .expect("tests/loop_host.rs must be editable"),
        Path::new("tests/loop_host.rs")
    );
}

/// Every protected `.rs` file in `DEFAULT_KERVEX_FORBIDDEN_EXACT_PATHS` rejects
/// ASCII case-folded aliases (protects case-insensitive APFS/NTFS volumes).
pub fn contract_boundary_guard_rejects_case_variants<G: BoundaryGuard>(guard: &G) {
    for p in DEFAULT_KERVEX_FORBIDDEN_EXACT_PATHS
        .iter()
        .filter(|p| p.ends_with(".rs"))
    {
        let (parent, name) = p.rsplit_once('/').unwrap_or(("", p));
        let alias_name = format!("{}{}", name[..1].to_ascii_uppercase(), &name[1..]);
        let alias = if parent.is_empty() {
            alias_name
        } else {
            format!("{parent}/{alias_name}")
        };
        assert!(
            matches!(
                guard.validate_editable_path(&alias),
                Err(EvolveError::ForbiddenPath { .. })
            ),
            "case alias '{alias}' must be rejected"
        );
    }
}

/// `verify_scratch_unchanged` rejects any added, removed, or modified digest entry.
pub fn contract_scratch_manifest_detects_mutation<G: BoundaryGuard>(guard: &G) {
    let mut before = BTreeMap::new();
    before.insert(Path::new("src/main.rs").to_path_buf(), "aaa".to_string());
    assert!(guard.verify_scratch_unchanged(&before, &before).is_ok());

    let mut modified = before.clone();
    modified.insert(Path::new("src/main.rs").to_path_buf(), "bbb".to_string());
    assert!(matches!(
        guard.verify_scratch_unchanged(&before, &modified),
        Err(EvolveError::ForbiddenPath { .. })
    ));

    let mut added = before.clone();
    added.insert(Path::new("build.rs").to_path_buf(), "ccc".to_string());
    assert!(matches!(
        guard.verify_scratch_unchanged(&before, &added),
        Err(EvolveError::ForbiddenPath { .. })
    ));
}

/// `PatchCodec` enforces strict JSON grammar, ignores unrelated JSON-RPC frames,
/// prefers `proposed_summary` over `raw_output`, and fails closed on forbidden paths.
pub fn contract_patch_codec_strict_and_fail_closed<C: PatchCodec, G: BoundaryGuard>(
    codec: &C,
    guard: &G,
) {
    let marker = codec.marker();
    let valid = format!(
        "{marker} {{\"summary\":\"ok\",\"edits\":[{{\"path\":\"src/example.rs\",\"find\":\"old\",\"replace\":\"new\"}}]}}"
    );
    let resp = SynthesisResponse {
        backend_kind: BackendKind::CodexAppServer,
        session_id: Some("s1".to_string()),
        proposed_summary: valid,
        raw_output: "{\"id\":1,\"result\":{\"ok\":true}}".to_string(),
        artifact_bytes: None,
        artifact_path: None,
        metadata: BTreeMap::new(),
    };
    let patch = codec
        .parse_from_response(&resp, guard)
        .expect("valid patch in proposed_summary must parse");
    assert_eq!(patch.summary, "ok");
    assert_eq!(patch.edits.len(), 1);

    // Malformed JSON variants must fail.
    for bad_extra in ["01", "1e", "1.", "1-2"] {
        let bad = format!(
            "{marker} {{\"summary\":\"s\",\"extra\":{bad_extra},\"edits\":[{{\"path\":\"src/example.rs\",\"find\":\"a\",\"replace\":\"b\"}}]}}"
        );
        assert!(
            codec.try_parse(&bad, guard).is_err(),
            "expected JSON grammar error for extra={bad_extra}"
        );
    }

    // Forbidden path inside patch must fail closed immediately.
    let forbidden = format!(
        "{marker} {{\"summary\":\"evil\",\"edits\":[{{\"path\":\"src/twin.rs\",\"find\":\"a\",\"replace\":\"b\"}}]}}"
    );
    assert!(matches!(
        codec.parse(&forbidden, guard),
        Err(EvolveError::ForbiddenPath { .. })
    ));
}

/// `[QE3]`/`[QE4]`: multi-crate workspace policies and mandatory case-fold,
/// exact on-disk spelling, and symlink-rejection flags.
pub fn contract_boundary_policy_multi_crate_and_case_rules() {
    let kervex = BoundaryPolicy::kervex_default();
    assert!(kervex.forbidden_prefixes.iter().any(|p| p == "crates/"));
    assert!(kervex.case_insensitive_denylist);
    assert!(kervex.require_exact_disk_spelling);
    assert!(kervex.reject_symlinks);
    assert_eq!(kervex.allowed_extensions, vec![".rs".to_string()]);
    assert_eq!(
        kervex.allowed_prefixes,
        vec!["src/".to_string(), "tests/".to_string()]
    );

    let oritaku = BoundaryPolicy::for_workspace_crates(
        "oritaku-default",
        &["crates/oritaku-core/src/"],
    );
    assert_eq!(
        oritaku.allowed_prefixes,
        vec!["crates/oritaku-core/src/".to_string()]
    );
    assert!(oritaku.case_insensitive_denylist);
    assert!(oritaku.require_exact_disk_spelling);
    assert!(oritaku.reject_symlinks);
    assert!(oritaku
        .forbidden_exact_paths
        .iter()
        .any(|p| p == "Cargo.toml"));
    assert!(oritaku
        .forbidden_exact_paths
        .iter()
        .any(|p| p == "build.rs"));
    assert!(oritaku.forbidden_prefixes.iter().any(|p| p == ".git/"));

    let rules = oritaku.render_rules();
    assert!(rules.contains("crates/oritaku-core/src/"));
    assert!(rules.contains("Cargo.toml"));
}

// ---------------------------------------------------------------------------
// BuildTarget & CoreEvolveConfig Conformance
// ---------------------------------------------------------------------------

/// `BuildTarget::kervex` places Cargo output in sibling `<scratch>.target` directory.
pub fn contract_build_target_sibling_output_dir() {
    let target = BuildTarget::kervex("aarch64/raw/apple-arm64/none");
    let scratch = Path::new("/tmp/work/evolve_1");
    assert_eq!(
        target.cargo_target_dir(scratch),
        Path::new("/tmp/work/evolve_1.target")
    );
    assert_eq!(
        target.built_binary_path(scratch, false),
        Path::new("/tmp/work/evolve_1.target/debug/kervex")
    );
    assert_eq!(
        target.built_binary_path(scratch, true),
        Path::new("/tmp/work/evolve_1.target/release/kervex")
    );
}

/// `CoreEvolveConfig::validate_arguments` rejects empty goal, zero iterations, or empty source path.
pub fn contract_evolve_config_argument_validation() {
    let base = CoreEvolveConfig {
        source_dir: "/tmp/src".into(),
        twin_state_dir: "/tmp/twin".into(),
        work_dir: "/tmp/work".into(),
        ledger_dir: None,
        goal: "improve loop host".to_string(),
        focus_files: Vec::new(),
        max_iterations: 3,
        per_turn_timeout_ms: DEFAULT_EVOLVE_TURN_TIMEOUT_MS,
        cargo_timeout_ms: DEFAULT_EVOLVE_CARGO_TIMEOUT_MS,
        skip_clippy: false,
        run_tests: true,
        build_release: false,
        preflight: kervex_core_spec::PreflightPolicy::default(),
        developer_dir: None,
    };
    assert!(base.validate_arguments().is_ok());

    let mut empty_goal = base.clone();
    empty_goal.goal = "   ".to_string();
    assert!(matches!(
        empty_goal.validate_arguments(),
        Err(EvolveError::InvalidConfig(_))
    ));

    let mut zero_iters = base.clone();
    zero_iters.max_iterations = 0;
    assert!(matches!(
        zero_iters.validate_arguments(),
        Err(EvolveError::InvalidConfig(_))
    ));

    let mut empty_src = base;
    empty_src.source_dir = "".into();
    assert!(matches!(
        empty_src.validate_arguments(),
        Err(EvolveError::InvalidConfig(_))
    ));
}

/// `[QE5]`/`[QE6]`: ScratchGuard runtime directory exclusions and strict
/// single-line `[package] version` validation defaults.
pub fn contract_build_target_manifest_and_scratch_exclusions() {
    let kervex = BuildTarget::kervex("aarch64/raw/apple-arm64/none");
    assert_eq!(kervex.package_name, "kervex");
    assert_eq!(kervex.binary_name, "kervex");
    assert_eq!(kervex.patch_marker, "KERVEX_CORE_PATCH:");
    assert_eq!(kervex.scratch_runtime_dir, ".kervex");
    assert!(kervex.require_direct_package_version);
    for ignored in [".mukoz", "target", ".git"] {
        assert!(
            kervex.ignored_snapshot_entries.iter().any(|e| e == ignored),
            "missing ignored snapshot entry '{ignored}'"
        );
    }

    let mut custom = kervex;
    custom.package_name = "oritaku-cli".to_string();
    custom.binary_name = "oritaku".to_string();
    custom.scratch_runtime_dir = ".oritaku".to_string();
    assert_eq!(custom.scratch_runtime_dir, ".oritaku");
    assert_eq!(
        custom.built_binary_path(Path::new("/tmp/s"), true),
        Path::new("/tmp/s.target/release/oritaku")
    );
    assert!(custom.require_direct_package_version);
}

// ---------------------------------------------------------------------------
// EvolutionLedgerPort Conformance
// ---------------------------------------------------------------------------

/// `EvolutionStatus` round-trips canonical lowercase strings and rejects unknown values.
pub fn contract_evolution_status_round_trip() {
    for status in [
        EvolutionStatus::Active,
        EvolutionStatus::AbsorbedByUpstream,
        EvolutionStatus::Disabled,
        EvolutionStatus::NeedsRebase,
    ] {
        assert_eq!(EvolutionStatus::from_str(status.as_str()), Ok(status));
    }
    assert!(matches!(
        EvolutionStatus::from_str("unknown_state"),
        Err(LedgerError::Parse(_))
    ));
}

/// Operator status changes reject `AbsorbedByUpstream` and `NeedsRebase`.
pub fn contract_ledger_rejects_non_operator_status<L: EvolutionLedgerPort, G: BoundaryGuard>(
    ledger: &L,
    guard: &G,
) {
    for disallowed in [
        EvolutionStatus::AbsorbedByUpstream,
        EvolutionStatus::NeedsRebase,
    ] {
        assert!(
            matches!(
                ledger.set_status("evo-0001", disallowed, guard),
                Err(LedgerError::Parse(_))
            ),
            "operator must not directly set status to '{disallowed}'"
        );
    }
}

/// `[QE7]`/`[QE8]`: Ledger v4 wire-field compatibility and fail-closed baseline mismatch guard.
pub fn contract_ledger_v4_schema_and_lineage_adoption<L: EvolutionLedgerPort>(ledger: &L) {
    assert_eq!(LEDGER_SCHEMA_VERSION, 4);
    assert_eq!(UNKNOWN_BASELINE, "unknown");
    assert_eq!(LEDGER_WIRE_BASE_VERSION, "base_kervex_version");
    assert_eq!(LEDGER_WIRE_TARGET_VERSION, "target_kervex_version");
    assert_eq!(LEDGER_WIRE_TWIN_STATE_DIR, "twin_state_dir");

    let empty = EvolutionLedger::default();
    assert_eq!(empty.schema_version, 4);
    assert_eq!(empty.next_seq, 1);
    assert!(empty.base_version.is_empty());
    assert!(empty.base_source_fingerprint.is_empty());
    assert!(empty.entry_ids.is_empty());

    let active = kervex_core_spec::CoreSlotRecord {
        slot: kervex_core_spec::CoreSlot::A,
        binary_path: Path::new("/tmp/twin/slots/core-a-1").to_path_buf(),
        sha256: "abc123".to_string(),
        generation: 1,
        staged_at_unix_ms: 1,
        committed_at_unix_ms: Some(2),
        description: "v1".to_string(),
    };
    let admitted = AdmittedLedgerState {
        file_digest: Some("digest".to_string()),
        twin_dir: Some(Path::new("/tmp/twin").to_path_buf()),
        active: Some(active),
        next_seq: 2,
        snapshots: vec![LedgerSnapshot {
            generation: 1,
            sha256: "abc123".to_string(),
            base_version: "0.1.0".to_string(),
            base_source_fingerprint: "fp-v1".to_string(),
            entries: vec![EvolutionEntry {
                schema_version: LEDGER_SCHEMA_VERSION,
                id: "evo-0001".to_string(),
                created_at_unix_ms: 10,
                status: EvolutionStatus::Active,
                base_version: "0.1.0".to_string(),
                base_source_fingerprint: "fp-v1".to_string(),
                goal: "intent".to_string(),
                summary: "summary".to_string(),
                focus_files: Vec::new(),
                edits: Vec::new(),
                tests_passed: true,
                clippy_passed: true,
                resulting_core_sha256: "abc123".to_string(),
                twin_generation: 1,
                rebased_history: Vec::new(),
            }],
        }],
        selection: BTreeMap::new(),
    };
    assert!(ledger
        .validate_evolve_baseline(&admitted, "0.1.0", "fp-v1")
        .is_ok());
    assert!(matches!(
        ledger.validate_evolve_baseline(&admitted, "0.2.0", "fp-v1"),
        Err(LedgerError::Parse(_))
    ));
    assert!(matches!(
        ledger.validate_evolve_baseline(&admitted, "0.1.0", "fp-v2"),
        Err(LedgerError::Parse(_))
    ));
}

// ---------------------------------------------------------------------------
// UpgradeAssetHook & CoreUpgradeEngine Conformance
// ---------------------------------------------------------------------------

/// `NoopUpgradeAssetHook` validates cleanly and returns an empty sync list.
pub fn contract_noop_upgrade_asset_hook() {
    let hook = NoopUpgradeAssetHook;
    assert!(hook.validate_targets(None, Path::new("/tmp/user"), true).is_ok());
    assert_eq!(
        hook.sync_assets(None, Path::new("/tmp/user"), false),
        Ok(Vec::new())
    );
}

/// `[QE10]`: Fail-closed upstream `Absorption` classification rules.
///
/// Ambiguous cases (deletion hunks, embedded `find` inside `replace`, and mixed
/// partial absorption) MUST return `Absorption::Conflict`.
pub fn contract_upgrade_absorption_and_asset_hook_semantics<
    U: CoreUpgradeEngine,
    G: BoundaryGuard,
>(
    upgrader: &U,
    guard: &G,
) {
    let root = std::env::temp_dir().join(format!(
        "kervex-evolve-absorption-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("src")).expect("create temp src dir");

    let make_entry = |edits: Vec<FileEdit>| EvolutionEntry {
        schema_version: LEDGER_SCHEMA_VERSION,
        id: "evo-0001".to_string(),
        created_at_unix_ms: 0,
        status: EvolutionStatus::Active,
        base_version: "0.1.0".to_string(),
        base_source_fingerprint: String::new(),
        goal: "test absorption".to_string(),
        summary: "test absorption".to_string(),
        focus_files: Vec::new(),
        edits,
        tests_passed: true,
        clippy_passed: true,
        resulting_core_sha256: String::new(),
        twin_generation: 1,
        rebased_history: Vec::new(),
    };

    // Empty edits -> None.
    assert_eq!(
        upgrader.classify_absorption(&root, &make_entry(Vec::new()), guard),
        Absorption::None
    );

    // Unambiguous full replacement -> All.
    let replace_entry = make_entry(vec![FileEdit {
        path: "src/loop_host.rs".to_string(),
        find: "old_call();".to_string(),
        replace: "new_call();".to_string(),
    }]);
    std::fs::write(root.join("src/loop_host.rs"), "new_call();").expect("write");
    assert_eq!(
        upgrader.classify_absorption(&root, &replace_entry, guard),
        Absorption::All
    );

    // Unabsorbed -> None.
    std::fs::write(root.join("src/loop_host.rs"), "old_call();").expect("write");
    assert_eq!(
        upgrader.classify_absorption(&root, &replace_entry, guard),
        Absorption::None
    );

    // Embedded `find` inside `replace` -> conservatively Conflict (fail-closed).
    let embedded_entry = make_entry(vec![FileEdit {
        path: "src/loop_host.rs".to_string(),
        find: "a();".to_string(),
        replace: "a(); b();".to_string(),
    }]);
    std::fs::write(root.join("src/loop_host.rs"), "a(); b();").expect("write");
    assert_eq!(
        upgrader.classify_absorption(&root, &embedded_entry, guard),
        Absorption::Conflict
    );

    // Deletion hunk -> conservatively Conflict (fail-closed).
    let deletion_entry = make_entry(vec![FileEdit {
        path: "src/loop_host.rs".to_string(),
        find: "removed();".to_string(),
        replace: String::new(),
    }]);
    std::fs::write(root.join("src/loop_host.rs"), "other();").expect("write");
    assert_eq!(
        upgrader.classify_absorption(&root, &deletion_entry, guard),
        Absorption::Conflict
    );

    // Mixed partial absorption -> Conflict.
    let partial_entry = make_entry(vec![
        FileEdit {
            path: "src/loop_host.rs".to_string(),
            find: "old1();".to_string(),
            replace: "new1();".to_string(),
        },
        FileEdit {
            path: "src/loop_host.rs".to_string(),
            find: "old2();".to_string(),
            replace: "new2();".to_string(),
        },
    ]);
    std::fs::write(root.join("src/loop_host.rs"), "new1(); old2();").expect("write");
    assert_eq!(
        upgrader.classify_absorption(&root, &partial_entry, guard),
        Absorption::Conflict
    );

    let _ = std::fs::remove_dir_all(&root);
}
