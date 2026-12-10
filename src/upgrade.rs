//! Upstream Kervex upgrade engine (`kervex upgrade`) preserving both
//! Periphery User Layer slots and Core Evolution Ledger customizations.
//!
//! - When no active Core evolutions exist in `<home>/evolutions/`, `upgrade`
//!   takes a **Fast Path**: it stages `--new-bin` directly into the standby
//!   Twin Core slot with zero recompilation and zero AI calls.
//! - When active Core evolutions exist, `upgrade` snapshots `--new-source` into
//!   an isolated scratch workspace, detects evolutions already absorbed upstream,
//!   clean-applies non-conflicting patches, and (unless `--no-ai`) runs an
//!   intent-based AI rebase for conflicting entries using their original `goal`,
//!   `summary`, and prior `edits`, enforcing the Immutable Boundary Guard
//!   (`validate_editable_path`) at every step before running `cargo test`,
//!   `cargo clippy`, and `cargo build` and staging into Twin Core.

use crate::agent::{AgentBackend, SynthesisRequest};
use crate::evolve::{
    apply_patch_in_scratch, detect_default_developer_dir, parse_core_patch_from_response,
    restore_backups, run_cargo, snapshot_source_tree, validate_editable_path, CorePatch,
    EvolveError, DEFAULT_EVOLVE_CARGO_TIMEOUT_MS, DEFAULT_EVOLVE_TURN_TIMEOUT_MS,
};
use crate::journal::now_unix_ms;
use crate::ledger::{
    compute_source_fingerprint, EvolutionEntry, EvolutionStatus, LedgerError, LedgerStore,
    NewEvolutionRecord, RebaseRecord,
};
use crate::overlay::{inspect_all_user_slots, SlotSyncStatus};
use crate::pal;
use crate::twin::{CoreSlot, CoreSlotRecord, PreflightPolicy, TwinError, TwinSupervisor};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_REBASE_FILE_CHARS: usize = 12_000;
static UPGRADE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration for [`CoreUpgrader::upgrade`].
#[derive(Debug, Clone)]
pub struct UpgradeConfig {
    pub twin_state_dir: PathBuf,
    pub ledger_dir: PathBuf,
    pub work_dir: PathBuf,
    pub new_bin: Option<PathBuf>,
    pub new_source_dir: Option<PathBuf>,
    pub seed_slots_dir: Option<PathBuf>,
    pub user_slots_dir: Option<PathBuf>,
    pub allow_ai_rebase: bool,
    pub dry_run: bool,
    pub skip_clippy: bool,
    pub run_tests: bool,
    pub build_release: bool,
    pub max_rebase_iterations: usize,
    pub per_turn_timeout_ms: u64,
    pub cargo_timeout_ms: u64,
    pub preflight: PreflightPolicy,
    pub developer_dir: Option<PathBuf>,
}

impl UpgradeConfig {
    pub fn new(
        twin_state_dir: impl Into<PathBuf>,
        ledger_dir: impl Into<PathBuf>,
        work_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            twin_state_dir: twin_state_dir.into(),
            ledger_dir: ledger_dir.into(),
            work_dir: work_dir.into(),
            new_bin: None,
            new_source_dir: None,
            seed_slots_dir: None,
            user_slots_dir: None,
            allow_ai_rebase: true,
            dry_run: false,
            skip_clippy: false,
            run_tests: true,
            build_release: true,
            max_rebase_iterations: 3,
            per_turn_timeout_ms: DEFAULT_EVOLVE_TURN_TIMEOUT_MS,
            cargo_timeout_ms: DEFAULT_EVOLVE_CARGO_TIMEOUT_MS,
            preflight: PreflightPolicy::default(),
            developer_dir: detect_default_developer_dir(),
        }
    }

    pub fn new_bin(mut self, bin: impl Into<PathBuf>) -> Self {
        self.new_bin = Some(bin.into());
        self
    }

    pub fn new_source_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.new_source_dir = Some(dir.into());
        self
    }

    pub fn seed_slots_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.seed_slots_dir = Some(dir.into());
        self
    }

    pub fn user_slots_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.user_slots_dir = Some(dir.into());
        self
    }

    pub fn allow_ai_rebase(mut self, allow: bool) -> Self {
        self.allow_ai_rebase = allow;
        self
    }

    pub fn dry_run(mut self, dry: bool) -> Self {
        self.dry_run = dry;
        self
    }

    pub fn skip_clippy(mut self, skip: bool) -> Self {
        self.skip_clippy = skip;
        self
    }

    pub fn run_tests(mut self, enable: bool) -> Self {
        self.run_tests = enable;
        self
    }

    pub fn build_release(mut self, release: bool) -> Self {
        self.build_release = release;
        self
    }

    pub fn max_rebase_iterations(mut self, n: usize) -> Self {
        self.max_rebase_iterations = n.max(1);
        self
    }

    pub fn per_turn_timeout_ms(mut self, ms: u64) -> Self {
        self.per_turn_timeout_ms = ms;
        self
    }

    pub fn cargo_timeout_ms(mut self, ms: u64) -> Self {
        self.cargo_timeout_ms = ms;
        self
    }

    pub fn preflight(mut self, policy: PreflightPolicy) -> Self {
        self.preflight = policy;
        self
    }

    pub fn developer_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.developer_dir = dir;
        self
    }
}

/// High-level execution path taken by [`CoreUpgrader::upgrade`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeMode {
    FastPathBinary,
    RebasedSource,
    DryRunPreview,
}

impl fmt::Display for UpgradeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpgradeMode::FastPathBinary => f.write_str("fast-path-binary"),
            UpgradeMode::RebasedSource => f.write_str("rebased-source"),
            UpgradeMode::DryRunPreview => f.write_str("dry-run"),
        }
    }
}

/// Per-entry outcome during [`CoreUpgrader::upgrade`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryUpgradeAction {
    CleanApplied,
    AbsorbedByUpstream,
    DeferredReplay,
    AiRebased { iterations: usize, summary: String },
    ConflictNeedsAi { detail: String },
}

impl fmt::Display for EntryUpgradeAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EntryUpgradeAction::CleanApplied => f.write_str("clean-applied"),
            EntryUpgradeAction::AbsorbedByUpstream => f.write_str("absorbed-by-upstream"),
            EntryUpgradeAction::DeferredReplay => {
                f.write_str("needs-rebase (not replayed on target baseline)")
            }
            EntryUpgradeAction::AiRebased {
                iterations,
                summary,
            } => {
                write!(f, "ai-rebased ({iterations} iter): {summary}")
            }
            EntryUpgradeAction::ConflictNeedsAi { detail } => {
                write!(f, "conflict (needs AI rebase): {detail}")
            }
        }
    }
}

/// Summary for one active ledger entry processed during upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryUpgradeResult {
    pub id: String,
    pub goal: String,
    pub action: EntryUpgradeAction,
}

/// Outcome returned by [`CoreUpgrader::upgrade`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeOutcome {
    pub mode: UpgradeMode,
    pub entries: Vec<EntryUpgradeResult>,
    pub slot_syncs: Vec<(String, SlotSyncStatus)>,
    pub staged_slot: Option<CoreSlot>,
    pub staged_record: Option<CoreSlotRecord>,
    pub new_version: String,
    pub scratch_dir: Option<PathBuf>,
}

/// Errors returned by [`CoreUpgrader::upgrade`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeError {
    InvalidConfig(String),
    ConflictRequiresAi { entry_id: String, detail: String },
    BackendRequired(String),
    Evolve(EvolveError),
    Ledger(LedgerError),
    Twin(TwinError),
    Io(String),
    VerificationFailed(String),
}

impl fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpgradeError::InvalidConfig(msg) => write!(f, "invalid upgrade config: {msg}"),
            UpgradeError::ConflictRequiresAi { entry_id, detail } => write!(
                f,
                "evolution '{entry_id}' conflicts with new upstream (--no-ai prevents AI rebase): {detail}"
            ),
            UpgradeError::BackendRequired(msg) => write!(f, "AI backend required: {msg}"),
            UpgradeError::Evolve(err) => write!(f, "evolve error during upgrade: {err}"),
            UpgradeError::Ledger(err) => write!(f, "ledger error during upgrade: {err}"),
            UpgradeError::Twin(err) => write!(f, "twin supervisor error during upgrade: {err}"),
            UpgradeError::Io(msg) => write!(f, "upgrade I/O error: {msg}"),
            UpgradeError::VerificationFailed(msg) => {
                write!(f, "upgrade verification failed: {msg}")
            }
        }
    }
}

impl std::error::Error for UpgradeError {}

impl From<EvolveError> for UpgradeError {
    fn from(err: EvolveError) -> Self {
        UpgradeError::Evolve(err)
    }
}

impl From<LedgerError> for UpgradeError {
    fn from(err: LedgerError) -> Self {
        UpgradeError::Ledger(err)
    }
}

impl From<TwinError> for UpgradeError {
    fn from(err: TwinError) -> Self {
        UpgradeError::Twin(err)
    }
}

impl From<std::io::Error> for UpgradeError {
    fn from(err: std::io::Error) -> Self {
        UpgradeError::Io(err.to_string())
    }
}

/// Upstream upgrade and intent-based Evolution Ledger rebase orchestrator.
pub struct CoreUpgrader;

impl CoreUpgrader {
    /// Upgrade Kervex safely onto a new upstream binary or source tree while
    /// preserving Periphery User Layer slots and active Core Evolution Ledger entries.
    pub fn upgrade(
        backend: Option<&dyn AgentBackend>,
        cfg: &UpgradeConfig,
    ) -> Result<UpgradeOutcome, UpgradeError> {
        let new_source = cfg.new_source_dir.as_ref().ok_or_else(|| {
            UpgradeError::InvalidConfig(
                "--new-source <dir> is required for every upgrade mode".to_string(),
            )
        })?;
        let new_version = target_package_version(new_source, cfg.cargo_timeout_ms)?;
        let new_fp = compute_source_fingerprint(new_source)?;
        let seed = upgrade_seed(cfg);
        let store = LedgerStore::open_or_create(&cfg.ledger_dir)?;
        store.validate_write_path(Some(&seed))?;
        store.validate_binding(&cfg.twin_state_dir)?;
        if let Some(seed) = cfg.seed_slots_dir.as_deref() {
            crate::paths::validate_explicit_seed(seed).map_err(UpgradeError::InvalidConfig)?;
        }
        if let Some(user) = cfg.user_slots_dir.as_deref() {
            if cfg.dry_run {
                crate::paths::validate_distribution_write_root(user)
                    .and_then(|()| crate::paths::validate_slot_layers(Some(&seed), user))
            } else {
                crate::overlay::validate_sync_targets(&seed, user, pal::target_info().pal_id)
            }
            .map_err(UpgradeError::InvalidConfig)?;
        }
        let (mut all_entries, active_entries) = store.upgrade_entries()?;
        let now_ms = now_unix_ms();
        let mut entry_results = Vec::with_capacity(all_entries.len());
        for entry in &mut all_entries {
            // Even unselected entries need a new applicability decision. Only
            // upstream itself can prove absorption without replaying this entry.
            if active_entries.iter().any(|active| active.id == entry.id) {
                continue;
            }
            let action = if classify_absorption(new_source, entry) == Absorption::All {
                record_absorption(entry, &new_version, &new_fp, now_ms);
                EntryUpgradeAction::AbsorbedByUpstream
            } else {
                entry.status = EvolutionStatus::NeedsRebase;
                EntryUpgradeAction::DeferredReplay
            };
            entry.base_kervex_version.clone_from(&new_version);
            entry.base_source_fingerprint.clone_from(&new_fp);
            entry_results.push(EntryUpgradeResult {
                id: entry.id.clone(),
                goal: entry.goal.clone(),
                action,
            });
        }

        if active_entries.is_empty() {
            if cfg.dry_run {
                return Ok(UpgradeOutcome {
                    mode: UpgradeMode::DryRunPreview,
                    entries: entry_results,
                    slot_syncs: sync_slots(cfg, false)?,
                    staged_slot: None,
                    staged_record: None,
                    new_version,
                    scratch_dir: None,
                });
            }

            let Some(ref new_bin) = cfg.new_bin else {
                return Err(UpgradeError::InvalidConfig(
                    "fast-path upgrade requires `--new-bin <path>` when no evolutions are selected"
                        .to_string(),
                ));
            };
            if !new_bin.is_file() {
                return Err(UpgradeError::InvalidConfig(format!(
                    "new core binary not found: {}",
                    new_bin.display()
                )));
            }

            let mut sup = TwinSupervisor::open(&cfg.twin_state_dir)?;
            store.prepare_stage(&cfg.twin_state_dir)?;
            let staged = sup.stage_candidate(
                new_bin,
                format!("upstream upgrade ({new_version})"),
                &cfg.preflight,
            )?;

            store.stage_snapshot(
                &cfg.twin_state_dir,
                &staged,
                &new_version,
                &new_fp,
                all_entries,
                Vec::new(),
            )?;

            return Ok(UpgradeOutcome {
                mode: UpgradeMode::FastPathBinary,
                entries: entry_results,
                slot_syncs: sync_slots(cfg, true)?,
                staged_slot: Some(staged.slot),
                staged_record: Some(staged),
                new_version,
                scratch_dir: None,
            });
        }

        // Rebase path: active Core evolutions must be replayed on the new upstream source tree.
        if !cfg.dry_run {
            let _ = TwinSupervisor::open(&cfg.twin_state_dir)?;
        }

        crate::paths::validate_output_path(Some(&seed), &cfg.work_dir)
            .map_err(UpgradeError::InvalidConfig)?;
        std::fs::create_dir_all(&cfg.work_dir)?;
        let seq = UPGRADE_SEQ.fetch_add(1, Ordering::Relaxed);
        let scratch_dir = cfg.work_dir.join(format!(
            "upgrade_{}_{}_{}",
            std::process::id(),
            now_unix_ms(),
            seq
        ));
        // Do not reuse a pre-existing tree or follow its directory entries.
        std::fs::create_dir(&scratch_dir)?;
        snapshot_source_tree(new_source, &scratch_dir)?;

        let mut pending_updates: Vec<EvolutionEntry> = Vec::with_capacity(active_entries.len());

        for entry in &active_entries {
            let mut updated = entry.clone();
            updated.status = EvolutionStatus::Active;
            updated.base_kervex_version.clone_from(&new_version);
            updated.base_source_fingerprint.clone_from(&new_fp);

            let absorption = classify_absorption(&scratch_dir, entry);
            if absorption == Absorption::All {
                record_absorption(&mut updated, &new_version, &new_fp, now_ms);
                entry_results.push(EntryUpgradeResult {
                    id: entry.id.clone(),
                    goal: entry.goal.clone(),
                    action: EntryUpgradeAction::AbsorbedByUpstream,
                });
                pending_updates.push(updated);
                continue;
            }

            let patch = CorePatch {
                summary: entry.summary.clone(),
                edits: entry.edits.clone(),
            };
            let mut entry_backups = BTreeMap::new();
            let application = match absorption {
                Absorption::Conflict => Err(EvolveError::PatchApplyFailed {
                    path: entry.id.clone(),
                    detail:
                        "mixed absorption or ambiguous upstream deletion; explicit rebase required"
                            .to_string(),
                }),
                _ => apply_patch_in_scratch(&scratch_dir, &patch, &mut entry_backups),
            };
            match application {
                Ok(_) => {
                    updated.rebased_history.push(RebaseRecord {
                        rebased_at_unix_ms: now_ms,
                        target_kervex_version: new_version.clone(),
                        target_source_fingerprint: new_fp.clone(),
                        method: "clean".to_string(),
                        summary: entry.summary.clone(),
                    });
                    entry_results.push(EntryUpgradeResult {
                        id: entry.id.clone(),
                        goal: entry.goal.clone(),
                        action: EntryUpgradeAction::CleanApplied,
                    });
                    pending_updates.push(updated);
                }
                Err(err @ EvolveError::ForbiddenPath { .. }) => {
                    return Err(UpgradeError::Evolve(err));
                }
                Err(err) => {
                    restore_backups(&scratch_dir, &mut entry_backups)?;
                    let detail = err.to_string();

                    if cfg.dry_run {
                        entry_results.push(EntryUpgradeResult {
                            id: entry.id.clone(),
                            goal: entry.goal.clone(),
                            action: EntryUpgradeAction::ConflictNeedsAi { detail },
                        });
                        pending_updates.push(updated);
                        continue;
                    }

                    if !cfg.allow_ai_rebase {
                        return Err(UpgradeError::ConflictRequiresAi {
                            entry_id: entry.id.clone(),
                            detail,
                        });
                    }

                    let Some(agent) = backend else {
                        return Err(UpgradeError::BackendRequired(format!(
                            "evolution '{}' conflicts with new upstream ({detail}); configure an AI backend or rerun with dry-run",
                            entry.id
                        )));
                    };

                    let (rebased_patch, iterations) = rebase_entry_with_ai(
                        agent,
                        &scratch_dir,
                        entry,
                        &detail,
                        &new_version,
                        cfg.max_rebase_iterations,
                        cfg.per_turn_timeout_ms,
                    )?;

                    updated.edits = rebased_patch.edits;
                    updated.summary = rebased_patch.summary.clone();
                    updated.rebased_history.push(RebaseRecord {
                        rebased_at_unix_ms: now_ms,
                        target_kervex_version: new_version.clone(),
                        target_source_fingerprint: new_fp.clone(),
                        method: "ai_rebased".to_string(),
                        summary: rebased_patch.summary.clone(),
                    });
                    entry_results.push(EntryUpgradeResult {
                        id: entry.id.clone(),
                        goal: entry.goal.clone(),
                        action: EntryUpgradeAction::AiRebased {
                            iterations,
                            summary: rebased_patch.summary,
                        },
                    });
                    pending_updates.push(updated);
                }
            }
        }

        if cfg.dry_run {
            return Ok(UpgradeOutcome {
                mode: UpgradeMode::DryRunPreview,
                entries: entry_results,
                slot_syncs: sync_slots(cfg, false)?,
                staged_slot: None,
                staged_record: None,
                new_version,
                scratch_dir: Some(scratch_dir),
            });
        }

        // Verify stacked upstream + rebased source via cargo test, clippy, and build.
        let (built_bin, repair) = verify_and_build_with_optional_repair(
            backend,
            &scratch_dir,
            &active_entries,
            &new_version,
            cfg,
        )?;

        // Stage verified binary into Twin Core standby slot BEFORE committing ledger updates.
        let mut sup = TwinSupervisor::open(&cfg.twin_state_dir)?;
        store.prepare_stage(&cfg.twin_state_dir)?;
        let active_count = pending_updates
            .iter()
            .filter(|e| e.status == EvolutionStatus::Active)
            .count();
        let staged = sup.stage_candidate(
            &built_bin,
            format!("upgraded ({new_version}, {active_count} active evolution(s))"),
            &cfg.preflight,
        )?;

        // Persist a pending snapshot atomically; Twin's committed active record selects it.
        for updated in &mut pending_updates {
            if updated.status == EvolutionStatus::Active {
                updated.resulting_core_sha256 = staged.sha256.clone();
                updated.twin_generation = staged.generation;
            }
        }
        let entries = all_entries
            .into_iter()
            .map(|entry| {
                pending_updates
                    .iter()
                    .find(|updated| updated.id == entry.id)
                    .cloned()
                    .unwrap_or(entry)
            })
            .collect();
        let repairs = repair
            .into_iter()
            .map(|patch| NewEvolutionRecord {
                base_kervex_version: new_version.clone(),
                base_source_fingerprint: new_fp.clone(),
                goal: format!("Preserve stacked evolution intents on upstream {new_version}"),
                summary: patch.summary.clone(),
                focus_files: patch.edits.iter().map(|e| e.path.clone()).collect(),
                edits: patch.edits,
                tests_passed: cfg.run_tests,
                clippy_passed: !cfg.skip_clippy,
                resulting_core_sha256: staged.sha256.clone(),
                twin_generation: staged.generation,
                rebased_history: vec![RebaseRecord {
                    rebased_at_unix_ms: now_unix_ms(),
                    target_kervex_version: new_version.clone(),
                    target_source_fingerprint: new_fp.clone(),
                    method: "ai_semantic_repair".to_string(),
                    summary: patch.summary.clone(),
                }],
            })
            .collect();
        store.stage_snapshot(
            &cfg.twin_state_dir,
            &staged,
            &new_version,
            &new_fp,
            entries,
            repairs,
        )?;

        Ok(UpgradeOutcome {
            mode: UpgradeMode::RebasedSource,
            entries: entry_results,
            slot_syncs: sync_slots(cfg, true)?,
            staged_slot: Some(staged.slot),
            staged_record: Some(staged),
            new_version,
            scratch_dir: Some(scratch_dir),
        })
    }
}

fn record_absorption(entry: &mut EvolutionEntry, version: &str, fingerprint: &str, now_ms: u64) {
    entry.status = EvolutionStatus::AbsorbedByUpstream;
    entry.rebased_history.push(RebaseRecord {
        rebased_at_unix_ms: now_ms,
        target_kervex_version: version.to_string(),
        target_source_fingerprint: fingerprint.to_string(),
        method: "absorbed".to_string(),
        summary: "Equivalent change already present in target source stack".to_string(),
    });
}

fn sync_slots(
    cfg: &UpgradeConfig,
    apply: bool,
) -> Result<Vec<(String, SlotSyncStatus)>, UpgradeError> {
    let Some(user) = cfg.user_slots_dir.as_deref() else {
        return Ok(Vec::new());
    };
    let seed = upgrade_seed(cfg);
    inspect_all_user_slots(&seed, user, pal::target_info().pal_id, apply).map_err(UpgradeError::Io)
}

fn upgrade_seed(cfg: &UpgradeConfig) -> PathBuf {
    cfg.seed_slots_dir.clone().unwrap_or_else(|| {
        cfg.new_source_dir
            .as_ref()
            .expect("validated source")
            .join("slots")
    })
}

fn target_package_version(source: &Path, timeout_ms: u64) -> Result<String, UpgradeError> {
    use crate::gate::json::{parse_json, JsonValue};
    use crate::pal::proc::{proc_run, ProcSpec};

    let source = source.canonicalize()?;
    let manifest = source.join("Cargo.toml");
    let invalid = || {
        UpgradeError::InvalidConfig("--new-source must name the manifest directory of a Kervex package with nonempty Rust source".to_string())
    };
    let manifest_arg = manifest.to_str().ok_or_else(invalid)?;
    let spec = ProcSpec::new("cargo")
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--frozen",
            "--manifest-path",
            manifest_arg,
        ])
        .env_allowlist([
            "PATH",
            "HOME",
            "USER",
            "TMPDIR",
            "CARGO_HOME",
            "RUSTUP_HOME",
        ])
        .env("RUSTUP_AUTO_INSTALL", "0")
        .timeout_ms(timeout_ms);
    let result = proc_run(&spec).map_err(|err| UpgradeError::Io(err.to_string()))?;
    if result.timed_out || result.stdout_truncated || result.exit_code != Some(0) {
        return Err(UpgradeError::InvalidConfig(format!(
            "could not resolve Cargo metadata for --new-source: {}",
            String::from_utf8_lossy(&result.stderr).trim()
        )));
    }
    let output = std::str::from_utf8(&result.stdout).map_err(|_| invalid())?;
    let metadata = parse_json(output).map_err(UpgradeError::InvalidConfig)?;
    let package = metadata
        .get("packages")
        .and_then(JsonValue::as_array)
        .and_then(|packages| {
            packages.iter().find(|package| {
                package
                    .get("manifest_path")
                    .and_then(JsonValue::as_str)
                    .map(Path::new)
                    == Some(manifest.as_path())
                    && package.get("name").and_then(JsonValue::as_str) == Some("kervex")
            })
        })
        .ok_or_else(invalid)?;
    if !["src/main.rs", "src/lib.rs"].iter().any(|path| {
        std::fs::read_to_string(source.join(path)).is_ok_and(|text| !text.trim().is_empty())
    }) {
        return Err(invalid());
    }
    package
        .get("version")
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .ok_or_else(invalid)
}

#[derive(PartialEq, Eq)]
enum Absorption {
    None,
    All,
    Conflict,
}

fn classify_absorption(scratch_dir: &Path, entry: &EvolutionEntry) -> Absorption {
    if entry.edits.is_empty() {
        return Absorption::None;
    }
    let mut absorbed = 0;
    for edit in &entry.edits {
        let Ok(rel) = validate_editable_path(&edit.path) else {
            return Absorption::None;
        };
        let abs = scratch_dir.join(&rel);
        let Ok(text) = std::fs::read_to_string(&abs) else {
            return Absorption::None;
        };
        if edit.replace.is_empty() {
            if !text.contains(&edit.find) {
                return Absorption::Conflict;
            }
            continue;
        }
        if !text.contains(&edit.replace) {
            continue;
        }
        let replacements: Vec<_> = text
            .match_indices(&edit.replace)
            .map(|(start, _)| start..start + edit.replace.len())
            .collect();
        if edit.find != edit.replace
            && text.match_indices(&edit.find).any(|(start, _)| {
                !replacements
                    .iter()
                    .any(|range| range.start <= start && start + edit.find.len() <= range.end)
            })
        {
            continue;
        }
        absorbed += 1;
    }
    if absorbed == entry.edits.len() {
        Absorption::All
    } else if absorbed == 0 {
        Absorption::None
    } else {
        Absorption::Conflict
    }
}

fn rebase_entry_with_ai(
    backend: &dyn AgentBackend,
    scratch_dir: &Path,
    entry: &EvolutionEntry,
    conflict_detail: &str,
    new_version: &str,
    max_iters: usize,
    timeout_ms: u64,
) -> Result<(CorePatch, usize), UpgradeError> {
    let mut session_id: Option<String> = None;
    let mut prior_feedback: Option<String> = None;
    let mut last_error = conflict_detail.to_string();
    let mut attempt_backups = BTreeMap::new();

    for iter in 1..=max_iters.max(1) {
        restore_backups(scratch_dir, &mut attempt_backups)?;

        let prompt = build_rebase_prompt(scratch_dir, entry, conflict_detail, new_version);
        let mut req = SynthesisRequest::new(
            format!("core.upgrade.{}", entry.id),
            pal::target_info().mukoz_routine_target,
            prompt,
        );
        req.session_id = session_id.clone();
        req.prior_feedback = prior_feedback.clone();
        req.working_dir = Some(scratch_dir.to_path_buf());
        req.timeout_ms = timeout_ms;

        let resp = backend.synthesize(&req).map_err(EvolveError::Agent)?;
        if let Some(sid) = resp.session_id.clone() {
            session_id = Some(sid);
        }

        let patch = match parse_core_patch_from_response(&resp) {
            Ok(p) => p,
            Err(err @ EvolveError::ForbiddenPath { .. }) => return Err(UpgradeError::Evolve(err)),
            Err(err) => {
                let fb = format!("Iteration {iter} patch parse error: {err}");
                last_error = fb.clone();
                prior_feedback = Some(fb);
                continue;
            }
        };

        match apply_patch_in_scratch(scratch_dir, &patch, &mut attempt_backups) {
            Ok(_) => return Ok((patch, iter)),
            Err(err @ EvolveError::ForbiddenPath { .. }) => return Err(UpgradeError::Evolve(err)),
            Err(err) => {
                let fb = format!("Iteration {iter} patch apply error: {err}");
                last_error = fb.clone();
                prior_feedback = Some(fb);
            }
        }
    }

    restore_backups(scratch_dir, &mut attempt_backups)?;
    Err(UpgradeError::VerificationFailed(format!(
        "failed to rebase evolution '{}' after {} AI iteration(s): {last_error}",
        entry.id, max_iters
    )))
}

fn verify_and_build_with_optional_repair(
    backend: Option<&dyn AgentBackend>,
    scratch_dir: &Path,
    active_entries: &[EvolutionEntry],
    new_version: &str,
    cfg: &UpgradeConfig,
) -> Result<(PathBuf, Option<CorePatch>), UpgradeError> {
    match verify_and_build_once(scratch_dir, cfg) {
        Ok(bin) => Ok((bin, None)),
        Err(first_err) => {
            if !cfg.allow_ai_rebase {
                return Err(UpgradeError::VerificationFailed(first_err));
            }
            let Some(agent) = backend else {
                return Err(UpgradeError::VerificationFailed(first_err));
            };

            let mut session_id: Option<String> = None;
            let mut prior_feedback = Some(first_err.clone());
            let mut last_err = first_err;
            let mut repair_backups = BTreeMap::new();

            for iter in 1..=cfg.max_rebase_iterations.max(1) {
                restore_backups(scratch_dir, &mut repair_backups)?;

                let prompt = build_repair_prompt(scratch_dir, active_entries, new_version);
                let mut req = SynthesisRequest::new(
                    "core.upgrade.repair",
                    pal::target_info().mukoz_routine_target,
                    prompt,
                );
                req.session_id = session_id.clone();
                req.prior_feedback = prior_feedback.clone();
                req.working_dir = Some(scratch_dir.to_path_buf());
                req.timeout_ms = cfg.per_turn_timeout_ms;

                let resp = agent.synthesize(&req).map_err(EvolveError::Agent)?;
                if let Some(sid) = resp.session_id.clone() {
                    session_id = Some(sid);
                }

                let patch = match parse_core_patch_from_response(&resp) {
                    Ok(p) => p,
                    Err(err @ EvolveError::ForbiddenPath { .. }) => {
                        return Err(UpgradeError::Evolve(err));
                    }
                    Err(err) => {
                        let fb = format!("Repair iteration {iter} parse error: {err}");
                        last_err = fb.clone();
                        prior_feedback = Some(fb);
                        continue;
                    }
                };

                if let Err(err) = apply_patch_in_scratch(scratch_dir, &patch, &mut repair_backups) {
                    if matches!(err, EvolveError::ForbiddenPath { .. }) {
                        return Err(UpgradeError::Evolve(err));
                    }
                    let fb = format!("Repair iteration {iter} apply error: {err}");
                    last_err = fb.clone();
                    prior_feedback = Some(fb);
                    continue;
                }

                match verify_and_build_once(scratch_dir, cfg) {
                    Ok(bin) => {
                        return Ok((bin, Some(patch)));
                    }
                    Err(err) => {
                        last_err = err.clone();
                        prior_feedback = Some(err);
                    }
                }
            }

            Err(UpgradeError::VerificationFailed(last_err))
        }
    }
}

fn verify_and_build_once(scratch_dir: &Path, cfg: &UpgradeConfig) -> Result<PathBuf, String> {
    if cfg.run_tests {
        run_cargo(
            scratch_dir,
            &["test", "--offline", "--all-targets"],
            cfg.cargo_timeout_ms,
            cfg.developer_dir.as_deref(),
        )?;
    }
    if !cfg.skip_clippy {
        run_cargo(
            scratch_dir,
            &[
                "clippy",
                "--offline",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ],
            cfg.cargo_timeout_ms,
            cfg.developer_dir.as_deref(),
        )?;
    }
    let build_args: &[&str] = if cfg.build_release {
        &["build", "--release", "--offline", "--bin", "kervex"]
    } else {
        &["build", "--offline", "--bin", "kervex"]
    };
    run_cargo(
        scratch_dir,
        build_args,
        cfg.cargo_timeout_ms,
        cfg.developer_dir.as_deref(),
    )?;

    let built_bin = if cfg.build_release {
        scratch_dir.join("target/release/kervex")
    } else {
        scratch_dir.join("target/debug/kervex")
    };
    if !built_bin.is_file() {
        return Err(format!(
            "cargo build succeeded but binary missing at {}",
            built_bin.display()
        ));
    }
    Ok(built_bin)
}

fn build_rebase_prompt(
    scratch_dir: &Path,
    entry: &EvolutionEntry,
    conflict_detail: &str,
    new_version: &str,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "You are rebasing user Core evolution '{}' onto Kervex upstream version {}.\n\n",
        entry.id, new_version
    ));
    out.push_str("[Original User Goal (Preserve This Intent)]\n");
    out.push_str(entry.goal.trim());
    out.push_str("\n\n[Prior Summary]\n");
    out.push_str(entry.summary.trim());
    out.push_str("\n\n[Why the Old Patch Conflicted]\n");
    out.push_str(conflict_detail.trim());

    out.push_str("\n\n[Prior Edits From Previous Version (Intent Reference)]\n");
    for (idx, edit) in entry.edits.iter().enumerate() {
        out.push_str(&format!(
            "Edit {}: path={}\n--- old find ---\n{}\n--- old replace ---\n{}\n",
            idx + 1,
            edit.path,
            edit.find,
            edit.replace
        ));
    }

    out.push_str("\n[Immutable Boundary Rules]\n");
    out.push_str("- You may ONLY edit existing `.rs` files under `src/` or `tests/`.\n");
    out.push_str("- NEVER edit `src/bin/kervex-supervisor.rs`, `src/twin.rs`, `Cargo.toml`, `Cargo.lock`, `build.rs`, `slots/**`, or `crates/**`.\n");
    out.push_str("- Respond with a single `KERVEX_CORE_PATCH: {\"summary\":...,\"edits\":[{\"path\":...,\"find\":...,\"replace\":...}]}` JSON object.\n");

    out.push_str("\n[Current Upstream Target File Contents]\n");
    for edit in &entry.edits {
        let abs = scratch_dir.join(&edit.path);
        if let Ok(content) = std::fs::read_to_string(&abs) {
            out.push_str(&format!("\n--- {} ---\n", edit.path));
            if content.chars().count() > MAX_REBASE_FILE_CHARS {
                let snippet: String = content.chars().take(MAX_REBASE_FILE_CHARS).collect();
                out.push_str(&snippet);
                out.push_str("\n...[truncated]...\n");
            } else {
                out.push_str(&content);
                if !content.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
    }
    out
}

fn build_repair_prompt(
    _scratch_dir: &Path,
    active_entries: &[EvolutionEntry],
    new_version: &str,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Post-rebase verification failed on Kervex upstream version {}.\n\n",
        new_version
    ));
    out.push_str("[Active User Evolutions That Must Keep Working]\n");
    for entry in active_entries {
        out.push_str(&format!(
            "- {}: {} ({})\n",
            entry.id, entry.goal, entry.summary
        ));
    }
    out.push_str("\n[Immutable Boundary Rules]\n");
    out.push_str("- You may ONLY edit existing `.rs` files under `src/` or `tests/`.\n");
    out.push_str("- NEVER edit `src/bin/kervex-supervisor.rs`, `src/twin.rs`, `Cargo.toml`, `Cargo.lock`, `build.rs`, `slots/**`, or `crates/**`.\n");
    out.push_str("- Return a single `KERVEX_CORE_PATCH: {...}` fixing the test/compile issue described in Prior Feedback.\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evolve::FileEdit;

    #[test]
    fn insertion_absorption_accounts_for_embedded_find_only() {
        let root = std::env::temp_dir().join(format!("kervex-absorption-{}", std::process::id()));
        std::fs::create_dir_all(root.join("src")).unwrap();
        let entry = EvolutionEntry {
            schema_version: crate::ledger::LEDGER_SCHEMA_VERSION,
            id: "evo-0001".to_string(),
            created_at_unix_ms: 0,
            status: EvolutionStatus::Active,
            base_kervex_version: "0.1.0".to_string(),
            base_source_fingerprint: String::new(),
            goal: "add b".to_string(),
            summary: "add b".to_string(),
            focus_files: Vec::new(),
            edits: vec![FileEdit {
                path: "src/main.rs".to_string(),
                find: "a();".to_string(),
                replace: "a(); b();".to_string(),
            }],
            tests_passed: true,
            clippy_passed: true,
            resulting_core_sha256: String::new(),
            twin_generation: 1,
            rebased_history: Vec::new(),
        };
        std::fs::write(root.join("src/main.rs"), "a(); b();").unwrap();
        assert!(
            classify_absorption(&root, &entry) == Absorption::All,
            "find inside the inserted replacement is already absorbed"
        );
        std::fs::write(root.join("src/main.rs"), "a(); b(); a();").unwrap();
        assert!(
            classify_absorption(&root, &entry) != Absorption::All,
            "independent find must not be hidden by replacement elsewhere"
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
