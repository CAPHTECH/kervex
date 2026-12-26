//! Optional autonomous Option-B `SelfRewritingLoop` and `OverlayAssetHook` (`[QN10]`, `[QN13]`).

use crate::overlay::DefaultOverlay;
use crate::util::{atomic_write, read_regular_file, sha256_hex};
use kervex_evolve_spec::{
    AgentBackend, AssetSyncEntry, AssetSyncStatus, SynthesisRequest, UpgradeAssetHook,
};
use kervex_native_spec::{
    Admission, GateError, GateRequest, ModuleRewriteOutcome, OverlayPort, RewriteConfig,
    RewriteError, RewriteIterationOutcome, RewriteIterationRecord, RewriteOutcome,
    SelfRewritingLoopPort, SlotSyncStatus, TrustedCorePort, VerificationGatePort,
};
use std::path::Path;
use std::time::Instant;

/// Adapter bridging `OverlayPort` into `kervex_evolve_spec::UpgradeAssetHook` (`[QN10]`).
pub struct OverlayAssetHook {
    pub host_pal_id: String,
}

impl UpgradeAssetHook for OverlayAssetHook {
    fn validate_targets(
        &self,
        seed_dir: Option<&Path>,
        user_dir: &Path,
        _dry_run: bool,
    ) -> Result<(), String> {
        // `[QN9]`: write-root containment checks also run when dry_run == true.
        if let Some(seed) = seed_dir {
            DefaultOverlay
                .validate_sync_targets(seed, user_dir, &self.host_pal_id)
                .map_err(|e| e.to_string())
        } else {
            crate::util::validate_slot_layers(None, user_dir)
        }
    }

    fn sync_assets(
        &self,
        seed_dir: Option<&Path>,
        user_dir: &Path,
        apply: bool,
    ) -> Result<Vec<AssetSyncEntry>, String> {
        let Some(seed) = seed_dir else {
            return Ok(Vec::new());
        };
        let rows = DefaultOverlay
            .inspect_all_user_slots(seed, user_dir, &self.host_pal_id, apply)
            .map_err(|e| e.to_string())?;
        Ok(rows
            .into_iter()
            .map(|(name, status)| AssetSyncEntry {
                name,
                status: match status {
                    SlotSyncStatus::UpToDate => AssetSyncStatus::UpToDate,
                    SlotSyncStatus::PendingRegressions(v) => AssetSyncStatus::PendingUpdates(v),
                    SlotSyncStatus::MergedRegressions(v) => AssetSyncStatus::MergedUpdates(v),
                    SlotSyncStatus::ContractChanged {
                        seed_sha256,
                        origin_sha256,
                    } => AssetSyncStatus::ContractChanged {
                        seed_sha256,
                        origin_sha256,
                    },
                    SlotSyncStatus::SeedMissing => AssetSyncStatus::SeedMissing,
                    SlotSyncStatus::NotFromSeed => AssetSyncStatus::NotFromSeed,
                },
            })
            .collect())
    }
}

fn is_non_recoverable_hold(reasons: &[String]) -> bool {
    reasons.iter().any(|r| {
        matches!(
            r.as_str(),
            "ENGINE_NOT_QUALIFIED"
                | "VACUOUS_SCOPE"
                | "UNSUPPORTED_TARGET"
                | "CONTRACT_INVALID"
                | "BINDING_INVALID"
        )
    })
}

fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#') && !l.trim().starts_with("```"))
        .collect::<Vec<_>>()
        .join("");
    let compact: String = trimmed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_' && *c != ':')
        .collect();
    if compact.is_empty() {
        return Err("agent response contained no hex machine-code bytes".into());
    }
    if !compact.len().is_multiple_of(2) || !compact.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("agent response is not valid raw hexadecimal machine code".into());
    }
    let mut bytes = Vec::with_capacity(compact.len() / 2);
    for i in (0..compact.len()).step_by(2) {
        let b = u8::from_str_radix(&compact[i..i + 2], 16)
            .map_err(|e| format!("invalid hex byte: {e}"))?;
        bytes.push(b);
    }
    Ok(bytes)
}

pub struct DefaultSelfRewritingLoop;

impl SelfRewritingLoopPort for DefaultSelfRewritingLoop {
    fn run(
        &self,
        core: &dyn TrustedCorePort,
        gate: &dyn VerificationGatePort,
        agent: &dyn AgentBackend,
        cfg: &RewriteConfig,
    ) -> Result<RewriteOutcome, RewriteError> {
        if cfg.max_iterations == 0 {
            return Err(RewriteError::InvalidConfig(
                "max_iterations must be >= 1".into(),
            ));
        }
        std::fs::create_dir_all(&cfg.work_dir).map_err(|e| RewriteError::Io(e.to_string()))?;
        let started = Instant::now();
        let mut history = Vec::new();
        let mut session_id: Option<String> = None;
        let mut feedback: Option<String> = None;

        for iteration in 1..=cfg.max_iterations {
            let elapsed_ms = started.elapsed().as_millis() as u64;
            if elapsed_ms >= cfg.total_timeout_ms {
                return Err(RewriteError::Timeout {
                    elapsed_ms,
                    budget_ms: cfg.total_timeout_ms,
                    history,
                });
            }
            let target_tuple = cfg
                .expected_target
                .clone()
                .unwrap_or_else(|| core.target().mukoz_routine_target.to_string());
            let mut syn_req = SynthesisRequest::new(&cfg.slot_id, target_tuple, &cfg.objective);
            syn_req.prior_feedback = feedback.clone();
            syn_req.session_id = session_id.clone();
            syn_req.working_dir = Some(cfg.work_dir.clone());
            syn_req.timeout_ms = cfg.per_turn_timeout_ms;
            let turn = agent
                .synthesize(&syn_req)
                .map_err(|e| RewriteError::AfterIterations {
                    source: Box::new(RewriteError::Agent(e)),
                    history: history.clone(),
                })?;
            session_id = turn.session_id.clone();

            let raw_res = if let Some(bytes) = turn.artifact_bytes {
                Ok(bytes)
            } else if let Some(ref p) = turn.artifact_path {
                read_regular_file(p).map_err(|e| e.to_string())
            } else {
                decode_hex_bytes(&turn.proposed_summary)
            };
            let raw_bytes = match raw_res {
                Ok(b) => b,
                Err(reason) => {
                    let excerpt: String = turn.proposed_summary.chars().take(160).collect();
                    history.push(RewriteIterationRecord {
                        iteration,
                        session_id: session_id.clone(),
                        artifact_path: None,
                        artifact_bytes_len: None,
                        artifact_sha256: None,
                        outcome: RewriteIterationOutcome::InvalidArtifact {
                            reason: reason.clone(),
                            response_excerpt: excerpt,
                        },
                        feedback_sent: Some(reason.clone()),
                    });
                    feedback = Some(format!("Provide raw hex machine-code bytes only: {reason}"));
                    continue;
                }
            };
            let sha = sha256_hex(&raw_bytes);
            let artifact_path = cfg.work_dir.join(format!("candidate_iter_{iteration}.bin"));
            atomic_write(&artifact_path, &raw_bytes)
                .map_err(|e| RewriteError::Io(e.to_string()))?;

            let mut gate_req = GateRequest::new(&cfg.suite_path, &cfg.store_dir);
            gate_req.artifact = Some(artifact_path.clone());
            gate_req.policy = cfg.policy_path.clone();
            gate_req.modules = cfg.sibling_modules.clone();
            gate_req.fail_fast = true;
            gate_req.timeout_ms = cfg.per_turn_timeout_ms;
            gate_req.expected_target = cfg.expected_target.clone();
            gate_req.expected_contract_digest = cfg.expected_contract_digest.clone();
            gate_req.expected_binding_digest = cfg.expected_binding_digest.clone();
            gate_req.expected_suite_digest = cfg.expected_suite_digest.clone();
            gate_req.attestation = cfg.attestation.clone();

            let fast = gate.diagnose_fast(&gate_req).map_err(|e| RewriteError::AfterIterations {
                source: Box::new(RewriteError::Gate(e)),
                history: history.clone(),
            })?;
            match fast.admission {
                Admission::Reject => {
                    let cx_id = fast.counterexample_ids.first().cloned();
                    let fb = format!("REJECT: {:?}", fast.reasons);
                    history.push(RewriteIterationRecord {
                        iteration,
                        session_id: session_id.clone(),
                        artifact_path: Some(artifact_path),
                        artifact_bytes_len: Some(raw_bytes.len()),
                        artifact_sha256: Some(sha),
                        outcome: RewriteIterationOutcome::Rejected {
                            reasons: fast.reasons,
                            counterexample_id: cx_id,
                        },
                        feedback_sent: Some(fb.clone()),
                    });
                    feedback = Some(fb);
                }
                Admission::Hold if is_non_recoverable_hold(&fast.reasons) => {
                    history.push(RewriteIterationRecord {
                        iteration,
                        session_id: session_id.clone(),
                        artifact_path: Some(artifact_path),
                        artifact_bytes_len: Some(raw_bytes.len()),
                        artifact_sha256: Some(sha),
                        outcome: RewriteIterationOutcome::HoldNonRecoverable {
                            reasons: fast.reasons.clone(),
                        },
                        feedback_sent: None,
                    });
                    return Err(RewriteError::NonRecoverableHold {
                        reasons: fast.reasons.clone(),
                        report: Box::new(fast),
                        history,
                    });
                }
                Admission::Hold => {
                    let fb = format!("HOLD: {:?}", fast.reasons);
                    history.push(RewriteIterationRecord {
                        iteration,
                        session_id: session_id.clone(),
                        artifact_path: Some(artifact_path),
                        artifact_bytes_len: Some(raw_bytes.len()),
                        artifact_sha256: Some(sha),
                        outcome: RewriteIterationOutcome::HoldRecoverable {
                            reasons: fast.reasons,
                        },
                        feedback_sent: Some(fb.clone()),
                    });
                    feedback = Some(fb);
                }
                Admission::AcceptWithinScope => {
                    gate_req.fail_fast = false;
                    let promotion = core
                        .verify_and_promote_slot(&cfg.slot_id, gate, &gate_req)
                        .map_err(|e| RewriteError::AfterIterations {
                            source: Box::new(RewriteError::Core(e)),
                            history: history.clone(),
                        })?;
                    history.push(RewriteIterationRecord {
                        iteration,
                        session_id: session_id.clone(),
                        artifact_path: Some(artifact_path.clone()),
                        artifact_bytes_len: Some(raw_bytes.len()),
                        artifact_sha256: Some(sha.clone()),
                        outcome: RewriteIterationOutcome::Promoted {
                            generation_id: promotion.generation.id.as_u64(),
                            artifact_sha256: sha,
                            optimized: false,
                        },
                        feedback_sent: None,
                    });
                    return Ok(RewriteOutcome::Promoted {
                        promotion,
                        iterations_used: iteration,
                        session_id,
                        artifact_path,
                        optimized: None,
                        history,
                    });
                }
            }
        }

        Err(RewriteError::MaxIterationsExceeded {
            max_iterations: cfg.max_iterations,
            history,
        })
    }

    fn run_module(
        &self,
        gate: &dyn VerificationGatePort,
        agent: &dyn AgentBackend,
        cfg: &RewriteConfig,
    ) -> Result<ModuleRewriteOutcome, RewriteError> {
        if cfg.max_iterations == 0 {
            return Err(RewriteError::InvalidConfig(
                "max_iterations must be >= 1".into(),
            ));
        }
        std::fs::create_dir_all(&cfg.work_dir).map_err(|e| RewriteError::Io(e.to_string()))?;
        let started = Instant::now();
        let mut history = Vec::new();
        let mut session_id: Option<String> = None;
        let mut feedback: Option<String> = None;

        for iteration in 1..=cfg.max_iterations {
            let elapsed_ms = started.elapsed().as_millis() as u64;
            if elapsed_ms >= cfg.total_timeout_ms {
                return Err(RewriteError::Timeout {
                    elapsed_ms,
                    budget_ms: cfg.total_timeout_ms,
                    history,
                });
            }
            let target_tuple = cfg
                .expected_target
                .clone()
                .unwrap_or_default();
            let mut syn_req = SynthesisRequest::new(&cfg.slot_id, target_tuple, &cfg.objective);
            syn_req.prior_feedback = feedback.clone();
            syn_req.session_id = session_id.clone();
            syn_req.working_dir = Some(cfg.work_dir.clone());
            syn_req.timeout_ms = cfg.per_turn_timeout_ms;
            let turn = agent
                .synthesize(&syn_req)
                .map_err(|e| RewriteError::AfterIterations {
                    source: Box::new(RewriteError::Agent(e)),
                    history: history.clone(),
                })?;
            session_id = turn.session_id.clone();

            let raw_res = if let Some(bytes) = turn.artifact_bytes {
                Ok(bytes)
            } else if let Some(ref p) = turn.artifact_path {
                read_regular_file(p).map_err(|e| e.to_string())
            } else {
                decode_hex_bytes(&turn.proposed_summary)
            };
            let raw_bytes = match raw_res {
                Ok(b) => b,
                Err(reason) => {
                    let excerpt: String = turn.proposed_summary.chars().take(160).collect();
                    history.push(RewriteIterationRecord {
                        iteration,
                        session_id: session_id.clone(),
                        artifact_path: None,
                        artifact_bytes_len: None,
                        artifact_sha256: None,
                        outcome: RewriteIterationOutcome::InvalidArtifact {
                            reason: reason.clone(),
                            response_excerpt: excerpt,
                        },
                        feedback_sent: Some(reason.clone()),
                    });
                    feedback = Some(reason);
                    continue;
                }
            };
            let artifact_path = cfg.work_dir.join(format!("module_iter_{iteration}.bin"));
            atomic_write(&artifact_path, &raw_bytes)
                .map_err(|e| RewriteError::Io(e.to_string()))?;

            let mut gate_req = GateRequest::new(&cfg.suite_path, &cfg.store_dir);
            gate_req.artifact = Some(artifact_path.clone());
            gate_req.policy = cfg.policy_path.clone();
            gate_req.modules = cfg.sibling_modules.clone();
            gate_req.fail_fast = false;
            gate_req.timeout_ms = cfg.per_turn_timeout_ms;
            gate_req.expected_target = cfg.expected_target.clone();
            gate_req.expected_contract_digest = cfg.expected_contract_digest.clone();
            gate_req.expected_binding_digest = cfg.expected_binding_digest.clone();
            gate_req.expected_suite_digest = cfg.expected_suite_digest.clone();
            gate_req.attestation = cfg.attestation.clone();

            match gate.verify_candidate(&gate_req) {
                Ok(rep) => {
                    let verified_bytes = read_regular_file(&artifact_path)
                        .map_err(|e| RewriteError::Io(e.to_string()))?;
                    let sha = sha256_hex(&verified_bytes);
                    history.push(RewriteIterationRecord {
                        iteration,
                        session_id: session_id.clone(),
                        artifact_path: Some(artifact_path.clone()),
                        artifact_bytes_len: Some(verified_bytes.len()),
                        artifact_sha256: Some(sha.clone()),
                        outcome: RewriteIterationOutcome::Promoted {
                            generation_id: 0,
                            artifact_sha256: sha.clone(),
                            optimized: false,
                        },
                        feedback_sent: None,
                    });
                    return Ok(ModuleRewriteOutcome {
                        module_name: cfg.module_name.clone(),
                        artifact_path,
                        artifact_bytes: verified_bytes,
                        artifact_sha256: sha,
                        gate_report: rep,
                        iterations_used: iteration,
                        session_id,
                        history,
                    });
                }
                Err(GateError::AdmissionDenied {
                    admission: Admission::Hold,
                    report,
                }) if is_non_recoverable_hold(&report.reasons) => {
                    return Err(RewriteError::NonRecoverableHold {
                        reasons: report.reasons.clone(),
                        report,
                        history,
                    });
                }
                Err(err) => {
                    let fb = err.to_string();
                    history.push(RewriteIterationRecord {
                        iteration,
                        session_id: session_id.clone(),
                        artifact_path: Some(artifact_path),
                        artifact_bytes_len: Some(raw_bytes.len()),
                        artifact_sha256: Some(sha256_hex(&raw_bytes)),
                        outcome: RewriteIterationOutcome::LoadRejected {
                            code: err.error_code().to_string(),
                            message: fb.clone(),
                        },
                        feedback_sent: Some(fb.clone()),
                    });
                    feedback = Some(fb);
                }
            }
        }

        Err(RewriteError::MaxIterationsExceeded {
            max_iterations: cfg.max_iterations,
            history,
        })
    }
}
