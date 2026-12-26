//! Intent-based upstream Core Upgrader implementation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use kervex_core_spec::TwinCoreEngine;
use kervex_evolve_spec::{
    Absorption, AgentBackend, AssetSyncEntry, BoundaryGuard, BuildTarget, CargoBuildRequest,
    CargoCommandKind, CorePatch, CoreUpgradeEngine, EntryUpgradeAction, EntryUpgradeResult,
    EvolutionEntry, EvolutionLedgerPort, EvolutionStatus, EvolveError, NewEvolutionRecord,
    PatchCodec, RebaseRecord, SynthesisRequest, UpgradeAssetHook, UpgradeConfig, UpgradeError,
    UpgradeMode, UpgradeOutcome, WorkspaceBuilder, DEFAULT_MAX_FOCUS_FILE_CHARS,
};

use crate::boundary::{guard_scratch, ConfiguredPatchCodec};
use crate::util::{fs as safe_fs, now_unix_ms};

static UPGRADE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Default intent-based upstream Core Upgrader.
pub struct DefaultCoreUpgrader;

impl CoreUpgradeEngine for DefaultCoreUpgrader {
    fn classify_absorption(
        &self,
        scratch_dir: &Path,
        entry: &EvolutionEntry,
        guard: &dyn BoundaryGuard,
    ) -> Absorption {
        if entry.edits.is_empty() {
            return Absorption::None;
        }
        let mut absorbed = 0usize;
        for edit in &entry.edits {
            let Ok(rel) = guard.validate_editable_path(&edit.path) else {
                return Absorption::None;
            };
            let Ok(resolved) = guard.resolve_workspace_member(scratch_dir, &rel) else {
                return Absorption::None;
            };
            let Ok(text) = safe_fs::read_regular_text(&resolved) else {
                return Absorption::None;
            };
            // [QE10]: deletion hunks are conservatively classified as Conflict.
            if edit.replace.is_empty() {
                return Absorption::Conflict;
            }
            // [QE10]: insertion/expansion hunks where `find` is a substring of
            // `replace` and matches in the target file are conservatively Conflict.
            if edit.find != edit.replace
                && edit.replace.contains(&edit.find)
                && text.contains(&edit.find)
            {
                return Absorption::Conflict;
            }
            if !text.contains(&edit.replace) {
                continue;
            }
            if edit.find != edit.replace && text.contains(&edit.find) {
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

    fn upgrade_with_ready(
        &self,
        backend: Option<&dyn AgentBackend>,
        twin: Option<&mut dyn TwinCoreEngine>,
        ledger: &dyn EvolutionLedgerPort,
        builder: &dyn WorkspaceBuilder,
        guard: &dyn BoundaryGuard,
        assets: &dyn UpgradeAssetHook,
        target: &BuildTarget,
        cfg: &UpgradeConfig,
        ready: &mut dyn FnMut(bool) -> Result<(), UpgradeError>,
    ) -> Result<UpgradeOutcome, UpgradeError> {
        let new_source = cfg
            .new_source_dir
            .as_ref()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                UpgradeError::InvalidConfig(
                    "--new-source <dir> is required for every upgrade mode".to_string(),
                )
            })?;

        let new_version = builder
            .read_package_version(target, new_source, cfg.cargo_timeout_ms)
            .map_err(|e| UpgradeError::InvalidConfig(format!("--new-source: {e}")))?;
        if !builder.has_nonempty_source(new_source) {
            return Err(UpgradeError::InvalidConfig(
                "--new-source must contain nonempty Rust source".to_string(),
            ));
        }
        let new_fp = builder.compute_source_fingerprint(new_source)?;

        let seed = cfg
            .seed_assets_dir
            .clone()
            .unwrap_or_else(|| new_source.join("slots"));
        ledger.validate_write_path(Some(&seed))?;

        let twin_ref: Option<&dyn TwinCoreEngine> = twin.as_deref();
        let mut admitted = ledger.admit(twin_ref, guard)?;

        if let Some(user_dir) = cfg.user_assets_dir.as_deref() {
            assets
                .validate_targets(Some(&seed), user_dir, cfg.dry_run)
                .map_err(UpgradeError::InvalidConfig)?;
        }

        let (mut all_entries, active_entries) = ledger.select_entries(&admitted, true)?;
        let fast_path = active_entries.is_empty();

        if fast_path && !cfg.dry_run {
            let new_bin = cfg.new_bin.as_ref().ok_or_else(|| {
                UpgradeError::InvalidConfig(
                    "fast-path upgrade requires `--new-bin <path>` when no evolutions are selected"
                        .to_string(),
                )
            })?;
            if !new_bin.is_file() {
                return Err(UpgradeError::InvalidConfig(format!(
                    "new core binary not found: {}",
                    new_bin.display()
                )));
            }
        }

        if !cfg.dry_run {
            if twin.is_none() {
                return Err(UpgradeError::InvalidConfig(
                    "Twin Core engine is required for non-dry-run upgrade".to_string(),
                ));
            }
            ledger.check_before_ready(&admitted)?;
        }

        ready(fast_path)?;

        let mut twin = twin;
        if !cfg.dry_run {
            let twin_ref: Option<&dyn TwinCoreEngine> = twin.as_deref();
            ledger.require_current(&admitted, twin_ref, guard)?;
        }

        let now_ms = now_unix_ms();
        let mut entry_results = Vec::with_capacity(all_entries.len());
        for entry in &mut all_entries {
            if entry.status == EvolutionStatus::AbsorbedByUpstream
                || active_entries.iter().any(|active| active.id == entry.id)
            {
                continue;
            }
            let action = if self.classify_absorption(new_source, entry, guard) == Absorption::All {
                record_absorption(entry, &new_version, &new_fp, now_ms);
                EntryUpgradeAction::AbsorbedByUpstream
            } else {
                entry.status = EvolutionStatus::NeedsRebase;
                EntryUpgradeAction::DeferredReplay
            };
            entry.base_version.clone_from(&new_version);
            entry.base_source_fingerprint.clone_from(&new_fp);
            entry_results.push(EntryUpgradeResult {
                id: entry.id.clone(),
                goal: entry.goal.clone(),
                action,
            });
        }

        if fast_path {
            if cfg.dry_run {
                return Ok(UpgradeOutcome {
                    mode: UpgradeMode::DryRunPreview,
                    entries: entry_results,
                    asset_syncs: sync_assets(assets, &seed, cfg, false)?,
                    staged_slot: None,
                    staged_record: None,
                    new_version,
                    scratch_dir: None,
                });
            }
            let twin_mut = twin.as_deref_mut().ok_or_else(|| {
                UpgradeError::InvalidConfig("Twin Core engine missing on fast path".to_string())
            })?;
            let new_bin = cfg.new_bin.as_ref().ok_or_else(|| {
                UpgradeError::InvalidConfig("new binary missing on fast path".to_string())
            })?;
            ledger.prepare_stage(&mut admitted, twin_mut, guard)?;
            let staged = twin_mut.stage_candidate(
                new_bin,
                &format!("upstream upgrade ({new_version})"),
                &cfg.preflight,
            )?;
            ledger.stage_snapshot(
                &mut admitted,
                twin_mut,
                &staged,
                &new_version,
                &new_fp,
                all_entries,
                Vec::new(),
                guard,
            )?;
            return Ok(UpgradeOutcome {
                mode: UpgradeMode::FastPathBinary,
                entries: entry_results,
                asset_syncs: sync_assets(assets, &seed, cfg, true)?,
                staged_slot: Some(staged.slot),
                staged_record: Some(staged),
                new_version,
                scratch_dir: None,
            });
        }

        // Rebase path
        std::fs::create_dir_all(&cfg.work_dir).map_err(|e| UpgradeError::Io(e.to_string()))?;
        let seq = UPGRADE_SEQ.fetch_add(1, Ordering::Relaxed);
        let scratch_dir = cfg.work_dir.join(format!(
            "upgrade_{}_{}_{}",
            std::process::id(),
            now_unix_ms(),
            seq
        ));
        std::fs::create_dir(&scratch_dir).map_err(|e| UpgradeError::Io(e.to_string()))?;
        builder.snapshot_source_tree(target, new_source, &scratch_dir)?;

        let codec = ConfiguredPatchCodec::new(
            &target.patch_marker,
            kervex_evolve_spec::DEFAULT_PATCH_JSON_DEPTH,
        );
        let excluded = Some(target.scratch_runtime_dir.as_str());
        let mut pending_updates: Vec<EvolutionEntry> = Vec::with_capacity(active_entries.len());

        for entry in &active_entries {
            let mut updated = entry.clone();
            updated.status = EvolutionStatus::Active;
            updated.base_version.clone_from(&new_version);
            updated.base_source_fingerprint.clone_from(&new_fp);

            let absorption = self.classify_absorption(&scratch_dir, entry, guard);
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
                Absorption::None | Absorption::All => {
                    builder.apply_patch(&scratch_dir, &patch, &mut entry_backups, guard)
                }
            };

            match application {
                Ok(_) => {
                    updated.rebased_history.push(RebaseRecord {
                        rebased_at_unix_ms: now_ms,
                        target_version: new_version.clone(),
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
                    builder.restore_backups(&scratch_dir, &mut entry_backups, guard)?;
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
                        builder,
                        guard,
                        &codec,
                        target,
                        &scratch_dir,
                        excluded,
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
                        target_version: new_version.clone(),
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
                asset_syncs: sync_assets(assets, &seed, cfg, false)?,
                staged_slot: None,
                staged_record: None,
                new_version,
                scratch_dir: Some(scratch_dir),
            });
        }

        let (built_bin, repair) = verify_and_build_with_optional_repair(
            backend,
            builder,
            guard,
            &codec,
            target,
            &scratch_dir,
            excluded,
            &active_entries,
            &new_version,
            cfg,
        )?;

        let twin_mut = twin.ok_or_else(|| {
            UpgradeError::InvalidConfig("Twin Core engine missing on rebase path".to_string())
        })?;
        ledger.prepare_stage(&mut admitted, twin_mut, guard)?;
        let active_count = pending_updates
            .iter()
            .filter(|e| e.status == EvolutionStatus::Active)
            .count();
        let staged = twin_mut.stage_candidate(
            &built_bin,
            &format!("upgraded ({new_version}, {active_count} active evolution(s))"),
            &cfg.preflight,
        )?;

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
                base_version: new_version.clone(),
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
                    target_version: new_version.clone(),
                    target_source_fingerprint: new_fp.clone(),
                    method: "ai_semantic_repair".to_string(),
                    summary: patch.summary.clone(),
                }],
            })
            .collect();
        ledger.stage_snapshot(
            &mut admitted,
            twin_mut,
            &staged,
            &new_version,
            &new_fp,
            entries,
            repairs,
            guard,
        )?;

        Ok(UpgradeOutcome {
            mode: UpgradeMode::RebasedSource,
            entries: entry_results,
            asset_syncs: sync_assets(assets, &seed, cfg, true)?,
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
        target_version: version.to_string(),
        target_source_fingerprint: fingerprint.to_string(),
        method: "absorbed".to_string(),
        summary: "Equivalent change already present in target source stack".to_string(),
    });
}

fn sync_assets(
    assets: &dyn UpgradeAssetHook,
    seed: &Path,
    cfg: &UpgradeConfig,
    apply: bool,
) -> Result<Vec<AssetSyncEntry>, UpgradeError> {
    let Some(user_dir) = cfg.user_assets_dir.as_deref() else {
        return Ok(Vec::new());
    };
    assets
        .sync_assets(Some(seed), user_dir, apply)
        .map_err(UpgradeError::Io)
}

#[allow(clippy::too_many_arguments)]
fn rebase_entry_with_ai(
    backend: &dyn AgentBackend,
    builder: &dyn WorkspaceBuilder,
    guard: &dyn BoundaryGuard,
    codec: &dyn PatchCodec,
    target: &BuildTarget,
    scratch_dir: &Path,
    excluded: Option<&str>,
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
        builder.restore_backups(scratch_dir, &mut attempt_backups, guard)?;

        let prompt =
            build_rebase_prompt(guard, codec, target, scratch_dir, entry, conflict_detail, new_version);
        let mut req = SynthesisRequest::new(
            format!("core.upgrade.{}", entry.id),
            &target.target_tuple,
            prompt,
        );
        req.session_id = session_id.clone();
        req.prior_feedback = prior_feedback.clone();
        req.working_dir = Some(scratch_dir.to_path_buf());
        req.timeout_ms = timeout_ms;

        let resp = guard_scratch(guard, scratch_dir, excluded, || backend.synthesize(&req))?
            .map_err(EvolveError::Agent)?;
        if let Some(sid) = resp.session_id.clone() {
            session_id = Some(sid);
        }

        let patch = match codec.parse_from_response(&resp, guard) {
            Ok(p) => p,
            Err(err @ EvolveError::ForbiddenPath { .. }) => return Err(UpgradeError::Evolve(err)),
            Err(err) => {
                let fb = format!("Iteration {iter} patch parse error: {err}");
                last_error = fb.clone();
                prior_feedback = Some(fb);
                continue;
            }
        };

        match builder.apply_patch(scratch_dir, &patch, &mut attempt_backups, guard) {
            Ok(_) => return Ok((patch, iter)),
            Err(err @ EvolveError::ForbiddenPath { .. }) => return Err(UpgradeError::Evolve(err)),
            Err(err) => {
                let fb = format!("Iteration {iter} patch apply error: {err}");
                last_error = fb.clone();
                prior_feedback = Some(fb);
            }
        }
    }

    builder.restore_backups(scratch_dir, &mut attempt_backups, guard)?;
    Err(UpgradeError::VerificationFailed(format!(
        "failed to rebase evolution '{}' after {} AI iteration(s): {last_error}",
        entry.id, max_iters
    )))
}

#[allow(clippy::too_many_arguments)]
fn verify_and_build_with_optional_repair(
    backend: Option<&dyn AgentBackend>,
    builder: &dyn WorkspaceBuilder,
    guard: &dyn BoundaryGuard,
    codec: &dyn PatchCodec,
    target: &BuildTarget,
    scratch_dir: &Path,
    excluded: Option<&str>,
    active_entries: &[EvolutionEntry],
    new_version: &str,
    cfg: &UpgradeConfig,
) -> Result<(PathBuf, Option<CorePatch>), UpgradeError> {
    match guard_scratch(guard, scratch_dir, excluded, || {
        verify_and_build_once(builder, target, scratch_dir, cfg)
    })? {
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
                builder.restore_backups(scratch_dir, &mut repair_backups, guard)?;

                let prompt = build_repair_prompt(guard, codec, target, active_entries, new_version);
                let mut req =
                    SynthesisRequest::new("core.upgrade.repair", &target.target_tuple, prompt);
                req.session_id = session_id.clone();
                req.prior_feedback = prior_feedback.clone();
                req.working_dir = Some(scratch_dir.to_path_buf());
                req.timeout_ms = cfg.per_turn_timeout_ms;

                let resp =
                    guard_scratch(guard, scratch_dir, excluded, || agent.synthesize(&req))?
                        .map_err(EvolveError::Agent)?;
                if let Some(sid) = resp.session_id.clone() {
                    session_id = Some(sid);
                }

                let patch = match codec.parse_from_response(&resp, guard) {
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

                if let Err(err) =
                    builder.apply_patch(scratch_dir, &patch, &mut repair_backups, guard)
                {
                    if matches!(err, EvolveError::ForbiddenPath { .. }) {
                        return Err(UpgradeError::Evolve(err));
                    }
                    let fb = format!("Repair iteration {iter} apply error: {err}");
                    last_err = fb.clone();
                    prior_feedback = Some(fb);
                    continue;
                }

                match guard_scratch(guard, scratch_dir, excluded, || {
                    verify_and_build_once(builder, target, scratch_dir, cfg)
                })? {
                    Ok(bin) => return Ok((bin, Some(patch))),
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

fn verify_and_build_once(
    builder: &dyn WorkspaceBuilder,
    target: &BuildTarget,
    scratch_dir: &Path,
    cfg: &UpgradeConfig,
) -> Result<PathBuf, String> {
    let target_dir = target.cargo_target_dir(scratch_dir);
    if cfg.run_tests {
        builder.run_cargo(&CargoBuildRequest {
            scratch_dir: scratch_dir.to_path_buf(),
            target_dir: target_dir.clone(),
            kind: CargoCommandKind::TestAllTargetsOffline,
            timeout_ms: cfg.cargo_timeout_ms,
            developer_dir: cfg.developer_dir.clone(),
        })?;
    }
    if !cfg.skip_clippy {
        builder.run_cargo(&CargoBuildRequest {
            scratch_dir: scratch_dir.to_path_buf(),
            target_dir: target_dir.clone(),
            kind: CargoCommandKind::ClippyAllTargetsDenyWarningsOffline,
            timeout_ms: cfg.cargo_timeout_ms,
            developer_dir: cfg.developer_dir.clone(),
        })?;
    }
    builder.run_cargo(&CargoBuildRequest {
        scratch_dir: scratch_dir.to_path_buf(),
        target_dir,
        kind: CargoCommandKind::BuildBinaryOffline {
            binary_name: target.binary_name.clone(),
            release: cfg.build_release,
        },
        timeout_ms: cfg.cargo_timeout_ms,
        developer_dir: cfg.developer_dir.clone(),
    })?;

    let built_bin = target.built_binary_path(scratch_dir, cfg.build_release);
    if !built_bin.is_file() {
        return Err(format!(
            "cargo build succeeded but binary missing at {}",
            built_bin.display()
        ));
    }
    Ok(built_bin)
}

fn build_rebase_prompt(
    guard: &dyn BoundaryGuard,
    codec: &dyn PatchCodec,
    target: &BuildTarget,
    scratch_dir: &Path,
    entry: &EvolutionEntry,
    conflict_detail: &str,
    new_version: &str,
) -> String {
    let marker = codec.marker();
    let mut out = String::new();
    out.push_str(&format!(
        "You are rebasing user Core evolution '{}' onto {} upstream version {}.\n\n",
        entry.id, target.package_name, new_version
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

    out.push('\n');
    out.push_str(&guard.policy().render_rules());
    out.push_str(&format!(
        "- Respond with a single `{marker} {{\"summary\":...,\"edits\":[{{\"path\":...,\"find\":...,\"replace\":...}}]}}` JSON object.\n"
    ));

    out.push_str("\n[Current Upstream Target File Contents]\n");
    for edit in &entry.edits {
        let Ok(rel) = guard.validate_editable_path(&edit.path) else {
            continue;
        };
        let Ok(resolved) = guard.resolve_workspace_member(scratch_dir, &rel) else {
            continue;
        };
        if let Ok(content) = safe_fs::read_regular_text(&resolved) {
            out.push_str(&format!("\n--- {} ---\n", edit.path));
            if content.chars().count() > DEFAULT_MAX_FOCUS_FILE_CHARS {
                let snippet: String = content.chars().take(DEFAULT_MAX_FOCUS_FILE_CHARS).collect();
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
    guard: &dyn BoundaryGuard,
    codec: &dyn PatchCodec,
    target: &BuildTarget,
    active_entries: &[EvolutionEntry],
    new_version: &str,
) -> String {
    let marker = codec.marker();
    let mut out = String::new();
    out.push_str(&format!(
        "Post-rebase verification failed on {} upstream version {}.\n\n",
        target.package_name, new_version
    ));
    out.push_str("[Active User Evolutions That Must Keep Working]\n");
    for entry in active_entries {
        out.push_str(&format!(
            "- {}: {} ({})\n",
            entry.id, entry.goal, entry.summary
        ));
    }
    out.push('\n');
    out.push_str(&guard.policy().render_rules());
    out.push_str(&format!(
        "- Return a single `{marker} {{...}}` fixing the test/compile issue described in Prior Feedback.\n"
    ));
    out
}
