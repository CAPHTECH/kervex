//! Isolated Core Self-Evolution Loop implementation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use kervex_core_spec::{CoreSlot, TwinCoreEngine, TwinError};
use kervex_evolve_spec::{
    AgentBackend, BoundaryGuard, BuildTarget, CargoBuildRequest, CargoCommandKind,
    CoreEvolutionEngine, CoreEvolveConfig, CoreEvolveOutcome, CorePatch, EvolutionLedgerPort,
    EvolveError, NewEvolutionRecord, PatchCodec, SynthesisRequest, WorkspaceBuilder,
    DEFAULT_MAX_FOCUS_FILE_CHARS,
};

use crate::boundary::guard_scratch;
use crate::util::json::write_string as write_json_str;
use crate::util::{fs as safe_fs, now_unix_ms};

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(1);

/// Default Core Self-Evolution Loop orchestrator.
pub struct DefaultCoreEvolver;

impl CoreEvolutionEngine for DefaultCoreEvolver {
    fn evolve_with_ready(
        &self,
        backend: &dyn AgentBackend,
        twin: &mut dyn TwinCoreEngine,
        ledger: Option<&dyn EvolutionLedgerPort>,
        builder: &dyn WorkspaceBuilder,
        guard: &dyn BoundaryGuard,
        codec: &dyn PatchCodec,
        target: &BuildTarget,
        cfg: &CoreEvolveConfig,
        ready: &mut dyn FnMut(),
    ) -> Result<CoreEvolveOutcome, EvolveError> {
        cfg.validate_arguments()?;

        let mut admitted_opt = ledger
            .map(|l| l.admit(Some(twin), guard))
            .transpose()?;
        let (all_entries, prior_entries) = match (ledger, &admitted_opt) {
            (Some(l), Some(admitted)) => l.select_entries(admitted, false)?,
            _ => (Vec::new(), Vec::new()),
        };

        let focus_paths = cfg
            .focus_files
            .iter()
            .map(|path| {
                let raw = path.to_str().ok_or_else(|| {
                    EvolveError::InvalidConfig(format!(
                        "focus file {} is not UTF-8",
                        path.display()
                    ))
                })?;
                let rel = guard.validate_editable_path(raw).map_err(|err| {
                    EvolveError::InvalidConfig(format!("focus file {}: {err}", path.display()))
                })?;
                if rel.components().any(|part| {
                    let s = part.as_os_str().to_string_lossy();
                    target
                        .ignored_snapshot_entries
                        .iter()
                        .any(|ig| ig == s.as_ref())
                }) {
                    return Err(EvolveError::InvalidConfig(format!(
                        "focus file {} is excluded from the scratch snapshot",
                        rel.display()
                    )));
                }
                read_focus_file(&cfg.source_dir, &rel, guard)?;
                Ok(rel)
            })
            .collect::<Result<Vec<_>, EvolveError>>()?;

        let version = builder.read_package_version(target, &cfg.source_dir, cfg.cargo_timeout_ms)?;
        let src_fp = builder.compute_source_fingerprint(&cfg.source_dir)?;
        if let (Some(l), Some(admitted)) = (ledger, &admitted_opt) {
            l.check_before_ready(admitted)?;
            l.validate_evolve_baseline(admitted, &version, &src_fp)?;
        }

        ready();

        if let (Some(l), Some(admitted)) = (ledger, &admitted_opt) {
            l.require_current(admitted, Some(twin), guard)?;
        }

        std::fs::create_dir_all(&cfg.work_dir).map_err(|e| EvolveError::Io(e.to_string()))?;
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let scratch_dir = cfg.work_dir.join(format!(
            "evolve_{}_{}_{}",
            std::process::id(),
            now_unix_ms(),
            seq
        ));
        builder.snapshot_source_tree(target, &cfg.source_dir, &scratch_dir)?;

        let baseline = if ledger.is_some() {
            Some((
                builder.read_package_version(target, &scratch_dir, cfg.cargo_timeout_ms)?,
                builder.compute_source_fingerprint(&scratch_dir)?,
            ))
        } else {
            None
        };

        // Stack active ledger entries with a separate backup map so iteration retries
        // restore the stacked baseline cleanly.
        let mut stacked_summaries = Vec::new();
        if !prior_entries.is_empty() {
            let mut prior_backups = BTreeMap::new();
            for entry in prior_entries {
                let patch = CorePatch {
                    summary: entry.summary.clone(),
                    edits: entry.edits.clone(),
                };
                if let Err(err) =
                    builder.apply_patch(&scratch_dir, &patch, &mut prior_backups, guard)
                {
                    return Err(EvolveError::PatchApplyFailed {
                        path: entry.id.clone(),
                        detail: format!(
                            "prior evolution '{}' no longer applies cleanly to {} ({err})",
                            entry.id,
                            cfg.source_dir.display()
                        ),
                    });
                }
                stacked_summaries.push(format!("{}: {}", entry.id, entry.goal));
            }
        }

        let focus_files = focus_paths
            .iter()
            .map(|rel| Ok((rel, read_focus_file(&scratch_dir, rel, guard)?)))
            .collect::<Result<Vec<_>, EvolveError>>()?;

        let excluded = Some(target.scratch_runtime_dir.as_str());
        let target_dir = target.cargo_target_dir(&scratch_dir);
        let mut session_id: Option<String> = None;
        let mut prior_feedback: Option<String> = None;
        let mut last_feedback = String::from("no iterations executed");
        let mut modified_backups: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();

        for iter in 1..=cfg.max_iterations {
            builder.restore_backups(&scratch_dir, &mut modified_backups, guard)?;

            let prompt = build_evolve_prompt(
                builder,
                guard,
                target,
                codec,
                &scratch_dir,
                cfg,
                &stacked_summaries,
                &focus_files,
            );
            let mut req = SynthesisRequest::new("core.evolve", &target.target_tuple, prompt);
            req.session_id = session_id.clone();
            req.prior_feedback = prior_feedback.clone();
            req.working_dir = Some(scratch_dir.clone());
            req.timeout_ms = cfg.per_turn_timeout_ms;

            let resp = guard_scratch(guard, &scratch_dir, excluded, || backend.synthesize(&req))??;
            if let Some(sid) = resp.session_id.clone() {
                session_id = Some(sid);
            }

            let patch = match codec.parse_from_response(&resp, guard) {
                Ok(p) => p,
                Err(err @ EvolveError::ForbiddenPath { .. }) => return Err(err),
                Err(err) => {
                    let fb = format!("Iteration {iter} patch parse error: {err}");
                    last_feedback = fb.clone();
                    prior_feedback = Some(fb);
                    continue;
                }
            };

            let edited_files =
                match builder.apply_patch(&scratch_dir, &patch, &mut modified_backups, guard) {
                    Ok(files) => files,
                    Err(err @ EvolveError::ForbiddenPath { .. }) => return Err(err),
                    Err(err) => {
                        let fb = format!("Iteration {iter} patch apply error: {err}");
                        last_feedback = fb.clone();
                        prior_feedback = Some(fb);
                        continue;
                    }
                };

            if cfg.run_tests {
                let test_req = CargoBuildRequest {
                    scratch_dir: scratch_dir.clone(),
                    target_dir: target_dir.clone(),
                    kind: CargoCommandKind::TestAllTargetsOffline,
                    timeout_ms: cfg.cargo_timeout_ms,
                    developer_dir: cfg.developer_dir.clone(),
                };
                if let Err(err_msg) =
                    guard_scratch(guard, &scratch_dir, excluded, || builder.run_cargo(&test_req))?
                {
                    let fb = format!("Iteration {iter} `cargo test` failed:\n{err_msg}");
                    last_feedback = fb.clone();
                    prior_feedback = Some(fb);
                    continue;
                }
            }

            if !cfg.skip_clippy {
                let clippy_req = CargoBuildRequest {
                    scratch_dir: scratch_dir.clone(),
                    target_dir: target_dir.clone(),
                    kind: CargoCommandKind::ClippyAllTargetsDenyWarningsOffline,
                    timeout_ms: cfg.cargo_timeout_ms,
                    developer_dir: cfg.developer_dir.clone(),
                };
                if let Err(err_msg) =
                    guard_scratch(guard, &scratch_dir, excluded, || builder.run_cargo(&clippy_req))?
                {
                    let fb = format!("Iteration {iter} `cargo clippy` failed:\n{err_msg}");
                    last_feedback = fb.clone();
                    prior_feedback = Some(fb);
                    continue;
                }
            }

            let build_req = CargoBuildRequest {
                scratch_dir: scratch_dir.clone(),
                target_dir: target_dir.clone(),
                kind: CargoCommandKind::BuildBinaryOffline {
                    binary_name: target.binary_name.clone(),
                    release: cfg.build_release,
                },
                timeout_ms: cfg.cargo_timeout_ms,
                developer_dir: cfg.developer_dir.clone(),
            };
            if let Err(err_msg) =
                guard_scratch(guard, &scratch_dir, excluded, || builder.run_cargo(&build_req))?
            {
                let fb = format!("Iteration {iter} `cargo build` failed:\n{err_msg}");
                last_feedback = fb.clone();
                prior_feedback = Some(fb);
                continue;
            }

            let built_bin = target.built_binary_path(&scratch_dir, cfg.build_release);
            if !built_bin.is_file() {
                let fb = format!(
                    "Iteration {iter} succeeded build but expected binary missing at {}",
                    built_bin.display()
                );
                last_feedback = fb.clone();
                prior_feedback = Some(fb);
                continue;
            }

            if let (Some(l), Some(admitted), Some((base_ver, base_fp))) =
                (ledger, admitted_opt.as_mut(), baseline.as_ref())
            {
                l.validate_evolve_baseline(admitted, base_ver, base_fp)?;
                l.prepare_stage(admitted, twin, guard)?;
            }

            let staged_record =
                match twin.stage_candidate(&built_bin, &patch.summary, &cfg.preflight) {
                    Ok(rec) => rec,
                    Err(TwinError::PreflightFailed(msg)) => {
                        let fb = format!("Iteration {iter} Twin Core preflight failed: {msg}");
                        last_feedback = fb.clone();
                        prior_feedback = Some(fb);
                        continue;
                    }
                    Err(other) => return Err(EvolveError::Twin(other)),
                };

            let summary_json = serialize_verified_patch(
                &patch,
                iter,
                staged_record.slot,
                staged_record.generation,
                &staged_record.sha256,
            );
            let _ = safe_fs::atomic_write(
                &scratch_dir.join("verified_patch.json"),
                summary_json.as_bytes(),
            );

            let ledger_entry_id = if let (Some(l), Some(admitted), Some((base_ver, base_fp))) =
                (ledger, admitted_opt.as_mut(), baseline.as_ref())
            {
                let focus_strs: Vec<String> = cfg
                    .focus_files
                    .iter()
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .collect();
                let added = l.stage_snapshot(
                    admitted,
                    twin,
                    &staged_record,
                    base_ver,
                    base_fp,
                    all_entries.clone(),
                    vec![NewEvolutionRecord {
                        base_version: base_ver.clone(),
                        base_source_fingerprint: base_fp.clone(),
                        goal: cfg.goal.clone(),
                        summary: patch.summary.clone(),
                        focus_files: focus_strs,
                        edits: patch.edits.clone(),
                        tests_passed: cfg.run_tests,
                        clippy_passed: !cfg.skip_clippy,
                        resulting_core_sha256: staged_record.sha256.clone(),
                        twin_generation: staged_record.generation,
                        rebased_history: Vec::new(),
                    }],
                    guard,
                )?;
                added.into_iter().next().map(|e| e.id)
            } else {
                None
            };

            return Ok(CoreEvolveOutcome {
                staged_slot: staged_record.slot,
                staged_record,
                iterations_used: iter,
                summary: patch.summary.clone(),
                scratch_dir,
                edited_files,
                applied_patch: patch,
                ledger_entry_id,
            });
        }

        Err(EvolveError::MaxIterationsExceeded {
            max_iterations: cfg.max_iterations,
            last_feedback,
        })
    }
}

fn read_focus_file(
    root: &Path,
    rel: &Path,
    guard: &dyn BoundaryGuard,
) -> Result<String, EvolveError> {
    let resolved = guard
        .resolve_workspace_member(root, rel)
        .map_err(|err| EvolveError::InvalidConfig(format!("focus file {}: {err}", rel.display())))?;
    safe_fs::read_regular_text(&resolved).map_err(|err| {
        EvolveError::InvalidConfig(format!("focus file {}: {err}", rel.display()))
    })
}

#[allow(clippy::too_many_arguments)]
fn build_evolve_prompt(
    builder: &dyn WorkspaceBuilder,
    guard: &dyn BoundaryGuard,
    target: &BuildTarget,
    codec: &dyn PatchCodec,
    scratch_dir: &Path,
    cfg: &CoreEvolveConfig,
    stacked_summaries: &[String],
    focus_files: &[(&PathBuf, String)],
) -> String {
    let marker = codec.marker();
    let mut out = String::new();
    out.push_str(&format!(
        "You are evolving the {} Trusted Core Rust codebase inside an isolated Twin Core scratch workspace.\n\n",
        target.package_name
    ));
    out.push_str("[Evolution Goal]\n");
    out.push_str(cfg.goal.trim());
    if !stacked_summaries.is_empty() {
        out.push_str("\n\n[Stacked Prior User Evolutions Already Applied in This Scratch]\n");
        for item in stacked_summaries {
            out.push_str(&format!("- {item}\n"));
        }
    }
    out.push_str("\n\n");
    out.push_str(&guard.policy().render_rules());
    if target.package_name == "kervex" {
        out.push_str("- Keep zero external crate dependencies (`std` only) and zero `clippy -D warnings` issues.\n\n");
    } else {
        out.push_str("- Do not add new external crate dependencies to Cargo.toml, and keep zero `clippy -D warnings` issues.\n\n");
    }
    out.push_str("[Execution Guidance]\n");
    out.push_str("- Your working directory (`cwd`) is the isolated scratch copy of the repository.\n");
    out.push_str("- Read ONLY the specific target files you need; do not run shell commands that mutate files or require interactive approval.\n");
    out.push_str(&format!(
        "- Return a concise `{marker} {{...}}` JSON object with small, exact search-and-replace hunks.\n"
    ));

    let workspace_files = builder.list_editable_files(scratch_dir, guard);
    if !workspace_files.is_empty() {
        out.push_str("\n[Editable Workspace Files]\n");
        for entry in workspace_files {
            out.push_str(&format!("- {} ({} lines)\n", entry.relative_path, entry.line_count));
        }
    }

    out.push_str("\n[Output Format]\n");
    out.push_str(&format!(
        "Respond with a single `{marker}` JSON object containing exact unique search-and-replace hunks:\n"
    ));
    out.push_str(&format!(
        "{marker} {{\"summary\":\"short description\",\"edits\":[{{\"path\":\"src/example.rs\",\"find\":\"exact existing lines\",\"replace\":\"updated lines\"}}]}}\n"
    ));

    if !focus_files.is_empty() {
        out.push_str("\n[Focus Files]\n");
        for (rel, content) in focus_files {
            out.push_str(&format!("\n--- {} ---\n", rel.display()));
            if content.chars().count() > DEFAULT_MAX_FOCUS_FILE_CHARS {
                let snippet: String = content.chars().take(DEFAULT_MAX_FOCUS_FILE_CHARS).collect();
                out.push_str(&snippet);
                out.push_str("\n...[truncated]...\n");
            } else {
                out.push_str(content);
                if !content.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
    }

    out
}

fn serialize_verified_patch(
    patch: &CorePatch,
    iterations_used: usize,
    staged_slot: CoreSlot,
    generation: u64,
    sha256: &str,
) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"summary\":");
    write_json_str(&patch.summary, &mut out);
    out.push_str(",\"iterations_used\":");
    out.push_str(&iterations_used.to_string());
    out.push_str(",\"staged_slot\":");
    write_json_str(staged_slot.as_str(), &mut out);
    out.push_str(",\"generation\":");
    out.push_str(&generation.to_string());
    out.push_str(",\"sha256\":");
    write_json_str(sha256, &mut out);
    out.push_str(",\"edits\":[");
    for (i, e) in patch.edits.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"path\":");
        write_json_str(&e.path, &mut out);
        out.push_str(",\"find\":");
        write_json_str(&e.find, &mut out);
        out.push_str(",\"replace\":");
        write_json_str(&e.replace, &mut out);
        out.push('}');
    }
    out.push_str("]}\n");
    out
}
