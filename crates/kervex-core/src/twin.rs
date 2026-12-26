//! Profile-parameterized Twin Core A/B Handoff and Micro-Supervisor state machine.
//!
//! All side effects inside the state-machine logic are routed through the
//! `kervex-core-spec` Ports (`SafeFs`, `Clock`, `RandomSource`, `EnvSource`,
//! `ProcessRunner`, `PreflightCheck`, `Sha256Hasher`, `JsonCodec`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use kervex_core_spec::{
    is_crash_outcome, ChildExit, ChildProcess, Clock, CommitParents, CoreAttestationSpec,
    CoreOsError, CoreSlot, CoreSlotRecord, EnvSource, JsonCodec, JsonValue, OsErrorKind,
    PreflightCheck, PreflightOutcome, PreflightPolicy, ProcSpec, ProcessRunner, RandomSource,
    ReadySignalOutcome, ReadySignaler, SafeFs, SchemaToken, Sha256Hasher, StdioMode,
    SuperviseLoopOptions, SuperviseOutcome, TwinCoreEngine, TwinCoreState, TwinError,
    TwinJournalEvent, TwinProfile,
};

use crate::fs::{
    complete_lines_end, read_source_binary, OsRandomSource, PosixClock, PosixSafeFs, StdEnvSource,
};
use crate::json::{require_unsigned_integer, StdJsonCodec};
use crate::proc::PosixProcessRunner;
use crate::sha256::PureSha256Hasher;

static BOOT_NONCE: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// ReadySignaler (fail-closed per [Q4])
// ---------------------------------------------------------------------------

/// Default fail-closed readiness handshake adapter implementing `ReadySignaler`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultReadySignaler;

impl ReadySignaler for DefaultReadySignaler {
    fn signal_ready_if_supervised<E: EnvSource, F: SafeFs>(
        &self,
        profile: &TwinProfile,
        env: &E,
        fs: &F,
    ) -> Result<ReadySignalOutcome, TwinError> {
        let Some(raw_ready) = env.get_var_os(&profile.env_ready_file) else {
            return Ok(ReadySignalOutcome::Unsupervised);
        };
        if raw_ready.is_empty() {
            return Ok(ReadySignalOutcome::Unsupervised);
        }
        let Some(raw_token) = env.get_var_os(&profile.env_token) else {
            return Ok(ReadySignalOutcome::Unsupervised);
        };
        if raw_token.is_empty() {
            return Ok(ReadySignalOutcome::Unsupervised);
        }

        let ready_file = PathBuf::from(raw_ready);
        let token = raw_token.into_string().map_err(|_| {
            TwinError::Io(format!("{} must be valid UTF-8", profile.env_token))
        })?;
        if token.len() > profile.max_ready_token_bytes {
            return Err(TwinError::Io(format!(
                "readiness token exceeds max_ready_token_bytes ({})",
                profile.max_ready_token_bytes
            )));
        }

        let mut payload = String::with_capacity(token.len() + 1);
        payload.push_str(&token);
        payload.push('\n');
        fs.atomic_write(&ready_file, payload.as_bytes())?;
        Ok(ReadySignalOutcome::Signaled { ready_file })
    }
}

// ---------------------------------------------------------------------------
// PreflightCheck
// ---------------------------------------------------------------------------

/// Default preflight gate running optional OpenSSH attestation and candidate self-test.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultPreflightCheck;

impl DefaultPreflightCheck {
    pub fn run_preflight_with<F: SafeFs, P: ProcessRunner>(
        profile: &TwinProfile,
        state_dir: &Path,
        staged_bin: &Path,
        policy: &PreflightPolicy,
        fs: &F,
        proc_runner: &P,
    ) -> Result<PreflightOutcome, TwinError> {
        let mut checks_passed = Vec::new();

        if let Some(ref att) = policy.attestation {
            verify_core_attestation_with(profile, staged_bin, att, fs, proc_runner)?;
            checks_passed.push(format!("attestation({})", att.signer_identity));
        }

        if policy.run_self_test {
            let home = fs.create_private_dir(state_dir, "preflight")?;
            let home_str = home.as_ref().to_string_lossy().into_owned();
            let mut spec = ProcSpec::new(staged_bin.as_os_str())
                .args(profile.self_test_args.iter().cloned())
                .env_allowlist(profile.preflight_env_allowlist.iter().cloned())
                .env("HOME", home_str.clone())
                .env(profile.home_env_var.clone(), home_str.clone())
                .env("TMPDIR", home_str)
                .timeout_ms(policy.self_test_timeout_ms)
                .max_stdout_bytes(profile.max_capture_bytes)
                .max_stderr_bytes(profile.max_capture_bytes);
            if profile.self_test_args.is_empty() {
                spec.args.clear();
            }
            match proc_runner.proc_run(&spec) {
                Ok(res) if !res.timed_out && res.exit_code == Some(0) => {
                    checks_passed.push("self-test".to_string());
                }
                Ok(res) => {
                    let detail = if res.timed_out {
                        format!(
                            "preflight self-test timed out after {} ms",
                            policy.self_test_timeout_ms
                        )
                    } else {
                        let stderr = String::from_utf8_lossy(&res.stderr);
                        format!(
                            "preflight self-test failed (exit={:?}, signal={:?}): {}",
                            res.exit_code,
                            res.signal,
                            stderr.trim()
                        )
                    };
                    return Err(TwinError::PreflightFailed(detail));
                }
                Err(err) => {
                    return Err(TwinError::PreflightFailed(format!(
                        "failed to spawn preflight self-test: {err}"
                    )));
                }
            }
        }

        Ok(PreflightOutcome {
            checks_passed: if checks_passed.is_empty() {
                "none".to_string()
            } else {
                checks_passed.join(",")
            },
        })
    }
}

impl PreflightCheck for DefaultPreflightCheck {
    fn run_preflight(
        &self,
        profile: &TwinProfile,
        state_dir: &Path,
        staged_bin: &Path,
        policy: &PreflightPolicy,
    ) -> Result<PreflightOutcome, TwinError> {
        Self::run_preflight_with(
            profile,
            state_dir,
            staged_bin,
            policy,
            &PosixSafeFs,
            &PosixProcessRunner,
        )
    }
}

fn verify_core_attestation_with<F: SafeFs, P: ProcessRunner>(
    profile: &TwinProfile,
    candidate_bin: &Path,
    spec: &CoreAttestationSpec,
    fs: &F,
    proc_runner: &P,
) -> Result<(), TwinError> {
    if spec.signer_identity.trim().is_empty() {
        return Err(TwinError::AttestationFailed(
            "signer_identity must not be empty".to_string(),
        ));
    }
    if spec.namespace.trim().is_empty() {
        return Err(TwinError::AttestationFailed(
            "attestation namespace must not be empty".to_string(),
        ));
    }
    if !spec.signature_path.is_file() {
        return Err(TwinError::AttestationFailed(format!(
            "signature file not found: {}",
            spec.signature_path.display()
        )));
    }
    if !spec.allowed_signers_path.is_file() {
        return Err(TwinError::AttestationFailed(format!(
            "allowed_signers file not found: {}",
            spec.allowed_signers_path.display()
        )));
    }

    let binary_bytes = fs.read_regular_file(candidate_bin)?;
    let proc_spec = ProcSpec::new("ssh-keygen")
        .env_allowlist(profile.preflight_env_allowlist.iter().cloned())
        .args([
            "-Y",
            "verify",
            "-f",
            spec.allowed_signers_path.to_str().unwrap_or(""),
            "-I",
            spec.signer_identity.as_str(),
            "-n",
            spec.namespace.as_str(),
            "-s",
            spec.signature_path.to_str().unwrap_or(""),
        ])
        .stdin_data(binary_bytes)
        .timeout_ms(10_000);

    let res = proc_runner
        .proc_run(&proc_spec)
        .map_err(|e| TwinError::AttestationFailed(format!("failed to execute ssh-keygen: {e}")))?;

    if res.timed_out || res.exit_code != Some(0) {
        let stderr = String::from_utf8_lossy(&res.stderr);
        let stdout = String::from_utf8_lossy(&res.stdout);
        return Err(TwinError::AttestationFailed(format!(
            "ssh-keygen -Y verify failed (exit={:?}, timed_out={}): {} {}",
            res.exit_code,
            res.timed_out,
            stdout.trim(),
            stderr.trim()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Profile validation ([Q6])
// ---------------------------------------------------------------------------

fn validate_non_blank(field: &str, value: &str) -> Result<(), TwinError> {
    if value.trim().is_empty() {
        Err(TwinError::InvalidProfile(format!(
            "{field} must not be blank"
        )))
    } else {
        Ok(())
    }
}

fn validate_single_segment(field: &str, value: &str) -> Result<(), TwinError> {
    validate_non_blank(field, value)?;
    if value.contains('/') || value.contains('\\') {
        return Err(TwinError::InvalidProfile(format!(
            "{field} must not contain path separators: '{value}'"
        )));
    }
    if value == "." || value == ".." {
        return Err(TwinError::InvalidProfile(format!(
            "{field} must not be '.' or '..'"
        )));
    }
    Ok(())
}

fn validate_profile_impl(profile: &TwinProfile) -> Result<(), TwinError> {
    validate_non_blank("app_name", &profile.app_name)?;
    validate_non_blank("env_prefix", &profile.env_prefix)?;
    validate_non_blank("home_env_var", &profile.home_env_var)?;
    validate_non_blank("env_slot", &profile.env_slot)?;
    validate_non_blank("env_generation", &profile.env_generation)?;
    validate_non_blank("env_ready_file", &profile.env_ready_file)?;
    validate_non_blank("env_token", &profile.env_token)?;
    validate_non_blank("env_state", &profile.env_state)?;
    validate_non_blank("env_install_dir", &profile.env_install_dir)?;
    validate_non_blank("attestation_namespace", &profile.attestation_namespace)?;

    validate_single_segment("slot_a_filename", &profile.slot_a_filename)?;
    validate_single_segment("slot_b_filename", &profile.slot_b_filename)?;
    validate_single_segment("state_filename", &profile.state_filename)?;
    validate_single_segment("journal_filename", &profile.journal_filename)?;
    validate_single_segment("state_lock_filename", &profile.state_lock_filename)?;
    validate_single_segment(
        "supervisor_lock_filename",
        &profile.supervisor_lock_filename,
    )?;
    validate_single_segment("journal_lock_filename", &profile.journal_lock_filename)?;
    validate_single_segment("slots_dirname", &profile.slots_dirname)?;

    if profile.slot_a_filename == profile.slot_b_filename {
        return Err(TwinError::InvalidProfile(
            "slot_a_filename and slot_b_filename must differ".to_string(),
        ));
    }
    if profile.state_filename == profile.journal_filename {
        return Err(TwinError::InvalidProfile(
            "state_filename and journal_filename must differ".to_string(),
        ));
    }
    if profile.state_lock_filename == profile.supervisor_lock_filename
        || profile.supervisor_lock_filename == profile.journal_lock_filename
        || profile.state_lock_filename == profile.journal_lock_filename
    {
        return Err(TwinError::InvalidProfile(
            "lock filenames must be pairwise distinct".to_string(),
        ));
    }
    if matches!(profile.handoff_exit_code, 0 | 1 | 2 | 101) {
        return Err(TwinError::InvalidProfile(format!(
            "handoff_exit_code={} collides with reserved exit codes (0, 1, 2, 101)",
            profile.handoff_exit_code
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// TwinJournalEvent JSONL codec ([Q7])
// ---------------------------------------------------------------------------

/// Encode a `TwinJournalEvent` into a compact single-line JSON object (no trailing newline).
pub fn encode_journal_event<J: JsonCodec>(
    codec: &J,
    event: &TwinJournalEvent,
    timestamp_ms: u64,
) -> String {
    let mut out = String::with_capacity(256);
    out.push_str("{\"timestamp_ms\":");
    out.push_str(&timestamp_ms.to_string());
    out.push_str(",\"kind\":");
    codec.write_string(event.kind(), &mut out);
    match event {
        TwinJournalEvent::Initialized {
            slot,
            generation,
            sha256,
            description,
        }
        | TwinJournalEvent::CandidateStaged {
            slot,
            generation,
            sha256,
            description,
        } => {
            out.push_str(",\"slot\":");
            codec.write_string(slot.as_str(), &mut out);
            out.push_str(",\"generation\":");
            out.push_str(&generation.to_string());
            out.push_str(",\"sha256\":");
            codec.write_string(sha256, &mut out);
            out.push_str(",\"description\":");
            codec.write_string(description, &mut out);
        }
        TwinJournalEvent::PreflightPassed {
            slot,
            generation,
            sha256,
            checks,
        } => {
            out.push_str(",\"slot\":");
            codec.write_string(slot.as_str(), &mut out);
            out.push_str(",\"generation\":");
            out.push_str(&generation.to_string());
            out.push_str(",\"sha256\":");
            codec.write_string(sha256, &mut out);
            out.push_str(",\"checks\":");
            codec.write_string(checks, &mut out);
        }
        TwinJournalEvent::PreflightFailed {
            slot,
            generation,
            reason,
        } => {
            out.push_str(",\"slot\":");
            codec.write_string(slot.as_str(), &mut out);
            out.push_str(",\"generation\":");
            out.push_str(&generation.to_string());
            out.push_str(",\"reason\":");
            codec.write_string(reason, &mut out);
        }
        TwinJournalEvent::BootStarted {
            slot,
            generation,
            is_pending,
        } => {
            out.push_str(",\"slot\":");
            codec.write_string(slot.as_str(), &mut out);
            out.push_str(",\"generation\":");
            out.push_str(&generation.to_string());
            out.push_str(",\"is_pending\":");
            out.push_str(if *is_pending { "true" } else { "false" });
        }
        TwinJournalEvent::BootCommitted {
            slot,
            generation,
            previous_slot,
            sha256,
        } => {
            out.push_str(",\"slot\":");
            codec.write_string(slot.as_str(), &mut out);
            out.push_str(",\"generation\":");
            out.push_str(&generation.to_string());
            out.push_str(",\"previous_slot\":");
            codec.write_string(previous_slot.as_str(), &mut out);
            out.push_str(",\"sha256\":");
            codec.write_string(sha256, &mut out);
        }
        TwinJournalEvent::BootRolledBack {
            failed_slot,
            active_slot,
            active_generation,
            reason,
        } => {
            out.push_str(",\"failed_slot\":");
            codec.write_string(failed_slot.as_str(), &mut out);
            out.push_str(",\"active_slot\":");
            codec.write_string(active_slot.as_str(), &mut out);
            out.push_str(",\"active_generation\":");
            out.push_str(&active_generation.to_string());
            out.push_str(",\"reason\":");
            codec.write_string(reason, &mut out);
        }
        TwinJournalEvent::ManualRollback {
            from_slot,
            to_slot,
            to_generation,
        } => {
            out.push_str(",\"from_slot\":");
            codec.write_string(from_slot.as_str(), &mut out);
            out.push_str(",\"to_slot\":");
            codec.write_string(to_slot.as_str(), &mut out);
            out.push_str(",\"to_generation\":");
            out.push_str(&to_generation.to_string());
        }
        TwinJournalEvent::RuntimeCrashRolledBack {
            crashed_slot,
            rolled_back_to,
            exit_code,
            restart_count,
            timestamp_unix_ms,
        } => {
            out.push_str(",\"crashed_slot\":");
            codec.write_string(crashed_slot.as_str(), &mut out);
            out.push_str(",\"rolled_back_to\":");
            codec.write_string(rolled_back_to.as_str(), &mut out);
            out.push_str(",\"exit_code\":");
            out.push_str(&exit_code.to_string());
            out.push_str(",\"restart_count\":");
            out.push_str(&restart_count.to_string());
            out.push_str(",\"timestamp_unix_ms\":");
            out.push_str(&timestamp_unix_ms.to_string());
        }
        TwinJournalEvent::RuntimeCrashRestarted {
            slot,
            exit_code,
            restart_count,
            timestamp_unix_ms,
        } => {
            out.push_str(",\"slot\":");
            codec.write_string(slot.as_str(), &mut out);
            out.push_str(",\"exit_code\":");
            out.push_str(&exit_code.to_string());
            out.push_str(",\"restart_count\":");
            out.push_str(&restart_count.to_string());
            out.push_str(",\"timestamp_unix_ms\":");
            out.push_str(&timestamp_unix_ms.to_string());
        }
    }
    out.push('}');
    out
}

fn replay_commit_parents_with<J: JsonCodec>(codec: &J, lines: &[&str]) -> CommitParents {
    let mut committed: [Option<(u64, String)>; 2] = [None, None];
    let mut active = None;
    let mut parents = BTreeMap::new();
    for line in lines {
        let event = codec.parse(line, 4).ok();
        let field = |key: &str| event.as_ref()?.get(key);
        let slot = |key: &str| field(key)?.as_str()?.parse::<CoreSlot>().ok();
        let generation = |key: &str| field(key)?.as_u64();
        let record = || Some((generation("generation")?, field("sha256")?.as_str()?.to_string()));
        let replayed = match field("kind").and_then(JsonValue::as_str) {
            Some("Initialized") => slot("slot").zip(record()).map(|(slot, record)| {
                committed = [None, None];
                parents.insert(record.clone(), None);
                committed[slot.index()] = Some(record);
                active = Some(slot);
            }),
            Some("CandidateStaged") => slot("slot").map(|slot| committed[slot.index()] = None),
            Some("BootCommitted") => slot("slot").zip(slot("previous_slot")).zip(record()).map(
                |((slot, previous), record)| {
                    if let Some(parent) = committed[previous.index()]
                        .clone()
                        .filter(|_| active == Some(previous))
                    {
                        parents.insert(record.clone(), Some(parent));
                    }
                    committed[slot.index()] = Some(record);
                    active = Some(slot);
                },
            ),
            Some("ManualRollback") => {
                slot("to_slot")
                    .zip(generation("to_generation"))
                    .map(|(to, generation)| {
                        if committed[to.index()].as_ref().map(|r| r.0) != Some(generation) {
                            committed[to.index()] = None;
                        }
                        active = Some(to);
                    })
            }
            Some("RuntimeCrashRolledBack") => slot("rolled_back_to").map(|to| active = Some(to)),
            Some(
                "PreflightPassed"
                | "PreflightFailed"
                | "BootStarted"
                | "BootRolledBack"
                | "RuntimeCrashRestarted",
            ) => Some(()),
            _ => None,
        };
        if replayed.is_none() {
            committed = [None, None];
            active = None;
        }
    }
    parents
}

// ---------------------------------------------------------------------------
// TwinCoreState JSON codec & validation
// ---------------------------------------------------------------------------

fn serialize_twin_state<J: JsonCodec>(codec: &J, state: &TwinCoreState) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"active_slot\":");
    codec.write_string(state.active_slot.as_str(), &mut out);
    out.push_str(",\"pending_slot\":");
    match state.pending_slot {
        Some(s) => codec.write_string(s.as_str(), &mut out),
        None => out.push_str("null"),
    }
    out.push_str(",\"slot_a\":");
    write_opt_slot_record(codec, state.slot_a.as_ref(), &mut out);
    out.push_str(",\"slot_b\":");
    write_opt_slot_record(codec, state.slot_b.as_ref(), &mut out);
    out.push_str(",\"total_promotions\":");
    out.push_str(&state.total_promotions.to_string());
    out.push_str(",\"total_rollbacks\":");
    out.push_str(&state.total_rollbacks.to_string());
    out.push_str(",\"last_event\":");
    codec.write_string(&state.last_event, &mut out);
    out.push_str("}\n");
    out
}

fn write_opt_slot_record<J: JsonCodec>(
    codec: &J,
    rec: Option<&CoreSlotRecord>,
    out: &mut String,
) {
    let Some(r) = rec else {
        out.push_str("null");
        return;
    };
    out.push_str("{\"slot\":");
    codec.write_string(r.slot.as_str(), out);
    out.push_str(",\"binary_path\":");
    codec.write_string(&r.binary_path.to_string_lossy(), out);
    out.push_str(",\"sha256\":");
    codec.write_string(&r.sha256, out);
    out.push_str(",\"generation\":");
    out.push_str(&r.generation.to_string());
    out.push_str(",\"staged_at_unix_ms\":");
    out.push_str(&r.staged_at_unix_ms.to_string());
    out.push_str(",\"committed_at_unix_ms\":");
    match r.committed_at_unix_ms {
        Some(ts) => out.push_str(&ts.to_string()),
        None => out.push_str("null"),
    }
    out.push_str(",\"description\":");
    codec.write_string(&r.description, out);
    out.push('}');
}

fn parse_twin_state<J: JsonCodec, H: Sha256Hasher>(
    codec: &J,
    hasher: &H,
    input: &str,
) -> Result<TwinCoreState, TwinError> {
    let val = codec
        .parse_checked(input, 32, &|token| match token {
            SchemaToken::ArrayStart => Err("Twin state does not support arrays"),
            _ => require_unsigned_integer(token),
        })
        .map_err(TwinError::StateCorrupt)?;
    let obj = val
        .as_object()
        .ok_or_else(|| TwinError::StateCorrupt("state root must be JSON object".to_string()))?;

    let active_slot = req_str(obj, "active_slot")?
        .parse::<CoreSlot>()
        .map_err(TwinError::StateCorrupt)?;
    let pending_slot = match obj.get("pending_slot") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => Some(s.parse::<CoreSlot>().map_err(TwinError::StateCorrupt)?),
        _ => {
            return Err(TwinError::StateCorrupt(
                "pending_slot must be string or null".to_string(),
            ));
        }
    };
    let slot_a = parse_opt_slot_record(hasher, obj.get("slot_a"), CoreSlot::A)?;
    let slot_b = parse_opt_slot_record(hasher, obj.get("slot_b"), CoreSlot::B)?;
    let total_promotions = req_u64(obj, "total_promotions")?;
    let total_rollbacks = req_u64(obj, "total_rollbacks")?;
    let last_event = req_str(obj, "last_event")?.to_string();

    Ok(TwinCoreState {
        active_slot,
        pending_slot,
        slot_a,
        slot_b,
        total_promotions,
        total_rollbacks,
        last_event,
    })
}

fn parse_opt_slot_record<H: Sha256Hasher>(
    hasher: &H,
    val: Option<&JsonValue>,
    expected_slot: CoreSlot,
) -> Result<Option<CoreSlotRecord>, TwinError> {
    match val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => {
            let obj = v.as_object().ok_or_else(|| {
                TwinError::StateCorrupt("slot record must be JSON object".to_string())
            })?;
            let slot = req_str(obj, "slot")?
                .parse::<CoreSlot>()
                .map_err(TwinError::StateCorrupt)?;
            if slot != expected_slot {
                return Err(TwinError::StateCorrupt(format!(
                    "slot record mismatch: expected {expected_slot}, found {slot}"
                )));
            }
            let sha256 = req_str(obj, "sha256")?.to_string();
            if !hasher.is_valid_sha256_hex(&sha256) {
                return Err(TwinError::StateCorrupt(format!(
                    "invalid sha256 digest in slot {slot}: '{sha256}'"
                )));
            }
            let committed_at_unix_ms = match obj.get("committed_at_unix_ms") {
                None | Some(JsonValue::Null) => None,
                Some(v) if v.as_u64().is_some() => v.as_u64(),
                _ => {
                    return Err(TwinError::StateCorrupt(
                        "committed_at_unix_ms must be u64 or null".to_string(),
                    ));
                }
            };
            Ok(Some(CoreSlotRecord {
                slot,
                binary_path: PathBuf::from(req_str(obj, "binary_path")?),
                sha256,
                generation: req_u64(obj, "generation")?,
                staged_at_unix_ms: req_u64(obj, "staged_at_unix_ms")?,
                committed_at_unix_ms,
                description: req_str(obj, "description")?.to_string(),
            }))
        }
    }
}

fn req_str<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str) -> Result<&'a str, TwinError> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| TwinError::StateCorrupt(format!("missing or non-string field '{key}'")))
}

fn req_u64(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64, TwinError> {
    obj.get(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| TwinError::StateCorrupt(format!("missing or non-u64 field '{key}'")))
}

fn set_slot_record(state: &mut TwinCoreState, record: CoreSlotRecord) -> Option<CoreSlotRecord> {
    match record.slot {
        CoreSlot::A => state.slot_a.replace(record),
        CoreSlot::B => state.slot_b.replace(record),
    }
}

fn next_generation(state: &TwinCoreState) -> u64 {
    let max_a = state.slot_a.as_ref().map(|r| r.generation).unwrap_or(0);
    let max_b = state.slot_b.as_ref().map(|r| r.generation).unwrap_or(0);
    max_a.max(max_b).saturating_add(1)
}

// ---------------------------------------------------------------------------
// Port-based Twin Core helpers
// ---------------------------------------------------------------------------

struct MonitoredOutput {
    ready: bool,
    exit: ChildExit,
    stdout: String,
    stderr: String,
}

fn slot_directory<F: SafeFs>(
    profile: &TwinProfile,
    state_dir: &Path,
    fs: &F,
) -> Result<PathBuf, TwinError> {
    let slots = state_dir.join(&profile.slots_dirname);
    if !fs.symlink_metadata(&slots)?.is_dir {
        return Err(TwinError::StateCorrupt(format!(
            "{} must be a directory, not a symlink",
            profile.slots_dirname
        )));
    }
    Ok(slots)
}

fn load_twin_state_with<F: SafeFs, J: JsonCodec, H: Sha256Hasher>(
    profile: &TwinProfile,
    state_dir: &Path,
    fs: &F,
    codec: &J,
    hasher: &H,
) -> Result<TwinCoreState, TwinError> {
    let path = state_dir.join(&profile.state_filename);
    if !fs.exists(&path) {
        return Err(TwinError::NotInitialized(state_dir.to_path_buf()));
    }
    let bytes = fs.read_regular_file(&path)?;
    let text = String::from_utf8(bytes)
        .map_err(|e| TwinError::StateCorrupt(format!("state file is not valid UTF-8: {e}")))?;
    let mut state = parse_twin_state(codec, hasher, &text)?;
    if state
        .active_record()
        .is_none_or(|r| r.committed_at_unix_ms.is_none())
        || state.pending_slot == Some(state.active_slot)
        || state.pending_slot.is_some_and(|slot| {
            state
                .slot_record(slot)
                .is_some_and(|r| r.committed_at_unix_ms.is_some())
        })
    {
        return Err(TwinError::StateCorrupt(
            "invalid active/pending slot relationship".into(),
        ));
    }
    let slots = slot_directory(profile, state_dir, fs)?;
    for slot in [CoreSlot::A, CoreSlot::B] {
        if let Some(mut record) = state.slot_record(slot).cloned() {
            let allowed = [
                slots.join(profile.slot_filename(slot)),
                slots.join(profile.staged_slot_filename(slot, record.generation)),
            ];
            let Some(valid_path) = allowed
                .iter()
                .find(|candidate| **candidate == record.binary_path)
                .filter(|candidate| !fs.symlink_metadata(candidate).is_ok_and(|m| m.is_symlink))
            else {
                return Err(TwinError::StateCorrupt(format!(
                    "slot {slot} binary_path must be {} or {} without symlink redirection",
                    allowed[0].display(),
                    allowed[1].display()
                )));
            };
            record.binary_path = valid_path.clone();
            set_slot_record(&mut state, record);
        }
    }
    if state
        .pending_slot
        .is_some_and(|slot| state.slot_record(slot).is_none())
    {
        return Err(TwinError::StateCorrupt(
            "pending slot missing record".into(),
        ));
    }
    Ok(state)
}

fn install_executable_binary_with<F: SafeFs, H: Sha256Hasher>(
    src: &Path,
    dest: &Path,
    fs: &F,
    hasher: &H,
) -> Result<String, TwinError> {
    let bytes = read_source_binary(src)?;
    if bytes.is_empty() {
        return Err(TwinError::Io(format!(
            "refusing to install empty binary: {}",
            src.display()
        )));
    }
    let sha = hasher.sha256_hex(&bytes);
    fs.atomic_write(dest, &bytes)?;
    fs.set_permissions(dest, 0o555)?;
    Ok(sha)
}

fn has_real_parent<F: SafeFs>(path: &Path, fs: &F) -> bool {
    path.parent()
        .is_some_and(|dir| fs.symlink_metadata(dir).is_ok_and(|m| m.is_dir))
}

fn confirmed_missing<F: SafeFs>(path: &Path, err: &CoreOsError, fs: &F) -> bool {
    err.kind == OsErrorKind::NotFound
        && has_real_parent(path, fs)
        && fs
            .symlink_metadata(path)
            .is_err_and(|e| e.kind == OsErrorKind::NotFound)
}

fn verified_slot_bytes_with<F: SafeFs, H: Sha256Hasher>(
    record: &CoreSlotRecord,
    fs: &F,
    hasher: &H,
) -> Result<Vec<u8>, TwinError> {
    let bytes = fs.read_regular_file(&record.binary_path).map_err(|err| {
        let message = format!(
            "failed to read Core Slot {} binary {}: {err}",
            record.slot,
            record.binary_path.display()
        );
        if confirmed_missing(&record.binary_path, &err, fs) {
            TwinError::FallbackFailed(message)
        } else {
            TwinError::Os(err)
        }
    })?;
    let actual = hasher.sha256_hex(&bytes);
    if actual != record.sha256 {
        return Err(TwinError::DigestMismatch {
            slot: record.slot,
            expected: record.sha256.clone(),
            actual,
        });
    }
    Ok(bytes)
}

fn rejected_executable_with<F: SafeFs>(err: &CoreOsError, bytes: &[u8], fs: &F) -> bool {
    use std::os::unix::ffi::OsStrExt;
    match err.kind {
        OsErrorKind::NotExecutableFormat | OsErrorKind::BadArchitecture => true,
        OsErrorKind::NotFound => bytes
            .strip_prefix(b"#!")
            .and_then(|script| script.split(|&b| b == b'\n').next())
            .and_then(|line| {
                line.split(u8::is_ascii_whitespace)
                    .find(|word| !word.is_empty())
            })
            .is_some_and(|name| {
                let path = Path::new(std::ffi::OsStr::from_bytes(name));
                path.is_absolute()
                    && fs
                        .symlink_metadata(path)
                        .is_err_and(|e| e.kind == OsErrorKind::NotFound)
            }),
        _ => false,
    }
}

fn observe_readiness_with<F: SafeFs>(
    profile: &TwinProfile,
    path: &Path,
    token: &str,
    slot: CoreSlot,
    fs: &F,
) -> Result<bool, TwinError> {
    let cap = profile.max_ready_token_bytes.saturating_add(2);
    let content = match fs.read_regular_file_capped(path, cap) {
        Ok(bytes) => bytes,
        Err(err) if err.kind == OsErrorKind::NotFound && has_real_parent(path, fs) => {
            return Ok(false);
        }
        Err(err) => return Err(TwinError::Os(err)),
    };
    if content.len() <= profile.max_ready_token_bytes.saturating_add(1) {
        match std::str::from_utf8(&content).map(str::trim) {
            Ok("") => return Ok(false),
            Ok(value) if value == token => return Ok(true),
            _ => {}
        }
    }
    Err(TwinError::FallbackFailed(format!(
        "invalid readiness token written by Slot {slot}"
    )))
}

// ---------------------------------------------------------------------------
// TwinSupervisor
// ---------------------------------------------------------------------------

/// Concrete Twin Core A/B supervisor implementing `TwinCoreEngine`.
pub struct TwinSupervisor {
    profile: TwinProfile,
    state_dir: PathBuf,
    state: TwinCoreState,
}

impl TwinSupervisor {
    /// Initialize a new Twin Core state directory by installing `initial_core_bin`
    /// into Core Slot A (`generation = 1`, `active_slot = A`).
    pub fn init(
        profile: TwinProfile,
        state_dir: impl AsRef<Path>,
        initial_core_bin: &Path,
        description: impl Into<String>,
    ) -> Result<Self, TwinError> {
        Self::init_with(
            profile,
            state_dir.as_ref(),
            initial_core_bin,
            description.into(),
            &PosixSafeFs,
            &PosixClock,
            &PureSha256Hasher,
            &StdJsonCodec,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn init_with<F: SafeFs, C: Clock, H: Sha256Hasher, J: JsonCodec>(
        profile: TwinProfile,
        state_dir: &Path,
        initial_core_bin: &Path,
        description: String,
        fs: &F,
        clock: &C,
        hasher: &H,
        codec: &J,
    ) -> Result<Self, TwinError> {
        validate_profile_impl(&profile)?;
        fs.create_dir_all(state_dir)?;
        let state_dir = fs.canonicalize(state_dir)?;
        let _lock = fs.acquire_lock(&state_dir.join(&profile.state_lock_filename), true)?;
        let state_path = state_dir.join(&profile.state_filename);
        if fs.exists(&state_path) {
            return Err(TwinError::AlreadyInitialized(state_dir));
        }
        if !fs
            .symlink_metadata(initial_core_bin)
            .is_ok_and(|m| m.is_file)
            && !fs.exists(initial_core_bin)
        {
            return Err(TwinError::Io(format!(
                "initial core binary not found: {}",
                initial_core_bin.display()
            )));
        }

        let slots_dir = state_dir.join(&profile.slots_dirname);
        fs.create_dir_all(&slots_dir)?;
        let slots_dir = slot_directory(&profile, &state_dir, fs)?;
        let dest = slots_dir.join(profile.slot_filename(CoreSlot::A));
        let sha256 = install_executable_binary_with(initial_core_bin, &dest, fs, hasher)?;
        let now = clock.now_unix_ms();

        let record_a = CoreSlotRecord {
            slot: CoreSlot::A,
            binary_path: dest,
            sha256: sha256.clone(),
            generation: 1,
            staged_at_unix_ms: now,
            committed_at_unix_ms: Some(now),
            description: description.clone(),
        };

        let state = TwinCoreState {
            active_slot: CoreSlot::A,
            pending_slot: None,
            slot_a: Some(record_a),
            slot_b: None,
            total_promotions: 0,
            total_rollbacks: 0,
            last_event: "Initialized Slot A (gen-1)".to_string(),
        };

        let sup = Self {
            profile,
            state_dir,
            state,
        };
        sup.save_state_with(fs, codec)?;
        sup.append_journal_with(
            &TwinJournalEvent::Initialized {
                slot: CoreSlot::A,
                generation: 1,
                sha256,
                description,
            },
            fs,
            clock,
            codec,
        )?;
        Ok(sup)
    }

    /// Open and validate an existing Twin Core state directory.
    pub fn open(profile: TwinProfile, state_dir: impl AsRef<Path>) -> Result<Self, TwinError> {
        Self::open_with(
            profile,
            state_dir.as_ref(),
            &PosixSafeFs,
            &StdJsonCodec,
            &PureSha256Hasher,
        )
    }

    fn open_with<F: SafeFs, J: JsonCodec, H: Sha256Hasher>(
        profile: TwinProfile,
        state_dir: &Path,
        fs: &F,
        codec: &J,
        hasher: &H,
    ) -> Result<Self, TwinError> {
        validate_profile_impl(&profile)?;
        if !fs.exists(&state_dir.join(&profile.state_filename)) {
            return Err(TwinError::NotInitialized(state_dir.to_path_buf()));
        }
        let state_dir = fs.canonicalize(state_dir)?;
        let state = load_twin_state_with(&profile, &state_dir, fs, codec, hasher)?;
        Ok(Self {
            profile,
            state_dir,
            state,
        })
    }

    /// Idempotently open an existing Twin Core state directory, or initialize it
    /// with `initial_core_bin` in Slot A (`gen-1`) if not yet initialized.
    pub fn open_or_init(
        profile: TwinProfile,
        state_dir: impl AsRef<Path>,
        initial_core_bin: impl AsRef<Path>,
        description: impl Into<String>,
    ) -> Result<(Self, bool), TwinError> {
        validate_profile_impl(&profile)?;
        let state_dir = state_dir.as_ref();
        let state_path = state_dir.join(&profile.state_filename);
        if PosixSafeFs
            .symlink_metadata(&state_path)
            .is_ok_and(|m| m.is_file)
        {
            Ok((Self::open(profile, state_dir)?, false))
        } else {
            match Self::init(
                profile.clone(),
                state_dir,
                initial_core_bin.as_ref(),
                description,
            ) {
                Ok(sup) => Ok((sup, true)),
                Err(TwinError::AlreadyInitialized(_)) => {
                    Ok((Self::open(profile, state_dir)?, false))
                }
                Err(err) => Err(err),
            }
        }
    }

    /// Append an event to the Twin journal under `journal.lock` (innermost lock).
    pub fn append_journal_event(&self, event: &TwinJournalEvent) -> Result<(), TwinError> {
        self.append_journal_with(event, &PosixSafeFs, &PosixClock, &StdJsonCodec)
    }

    fn save_state_with<F: SafeFs, J: JsonCodec>(&self, fs: &F, codec: &J) -> Result<(), TwinError> {
        let encoded = serialize_twin_state(codec, &self.state);
        fs.atomic_write(
            &self.state_dir.join(&self.profile.state_filename),
            encoded.as_bytes(),
        )?;
        Ok(())
    }

    fn append_journal_with<F: SafeFs, C: Clock, J: JsonCodec>(
        &self,
        event: &TwinJournalEvent,
        fs: &F,
        clock: &C,
        codec: &J,
    ) -> Result<(), TwinError> {
        let mut line = encode_journal_event(codec, event, clock.now_unix_ms());
        line.push('\n');
        let path = self.state_dir.join(&self.profile.journal_filename);
        let _lock = fs.acquire_lock(
            &self.state_dir.join(&self.profile.journal_lock_filename),
            true,
        )?;
        fs.append_line_repairing_tail(&path, line.as_bytes())?;
        Ok(())
    }

    fn execution_lease_with<F: SafeFs>(&self, fs: &F) -> Result<F::LockGuard, TwinError> {
        let lock_path = self.state_dir.join(&self.profile.supervisor_lock_filename);
        fs.acquire_lock(&lock_path, false).map_err(|err| {
            if err.kind == OsErrorKind::WouldBlock {
                TwinError::Io(format!("already supervising {}", self.state_dir.display()))
            } else {
                TwinError::Os(err)
            }
        })
    }

    fn reload_state_with<F: SafeFs, J: JsonCodec, H: Sha256Hasher>(
        &mut self,
        fs: &F,
        codec: &J,
        hasher: &H,
    ) -> Result<&TwinCoreState, TwinError> {
        self.state = load_twin_state_with(&self.profile, &self.state_dir, fs, codec, hasher)?;
        Ok(&self.state)
    }

    fn journal_events_with<F: SafeFs>(&self, fs: &F) -> Result<Vec<String>, TwinError> {
        let path = self.state_dir.join(&self.profile.journal_filename);
        if !fs.exists(&path) {
            return Ok(Vec::new());
        }
        let bytes = fs.read_regular_file(&path)?;
        Ok(bytes[..complete_lines_end(&bytes)]
            .split(|&b| b == b'\n')
            .map(|line| String::from_utf8_lossy(line).trim().to_string())
            .filter(|l| !l.is_empty())
            .collect())
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_candidate_with<
        F: SafeFs,
        C: Clock,
        E: EnvSource,
        H: Sha256Hasher,
        J: JsonCodec,
        PF: PreflightCheck,
    >(
        &mut self,
        candidate_bin: &Path,
        description: &str,
        preflight: &PreflightPolicy,
        fs: &F,
        clock: &C,
        env: &E,
        hasher: &H,
        codec: &J,
        preflight_check: &PF,
    ) -> Result<CoreSlotRecord, TwinError> {
        self.reload_state_with(fs, codec, hasher)?;
        if !fs.exists(candidate_bin) {
            return Err(TwinError::Io(format!(
                "candidate binary not found: {}",
                candidate_bin.display()
            )));
        }

        let standby = self.state.standby_slot();
        let generation = next_generation(&self.state);
        let slots_dir = self.state_dir.join(&self.profile.slots_dirname);
        fs.create_dir_all(&slots_dir)?;

        let temp_staged = slots_dir.join(format!(
            ".{}.staging.{}.{}",
            self.profile.slot_filename(standby),
            env.current_pid(),
            BOOT_NONCE.fetch_add(1, Ordering::Relaxed)
        ));
        let sha256 = install_executable_binary_with(candidate_bin, &temp_staged, fs, hasher)?;

        let checks = match preflight_check.run_preflight(
            &self.profile,
            &self.state_dir,
            &temp_staged,
            preflight,
        ) {
            Ok(outcome) => outcome.checks_passed,
            Err(err) => {
                let _ = fs.remove_file(&temp_staged);
                let reason = match &err {
                    TwinError::PreflightFailed(detail) => detail.clone(),
                    other => other.to_string(),
                };
                let _ = self.append_journal_with(
                    &TwinJournalEvent::PreflightFailed {
                        slot: standby,
                        generation,
                        reason,
                    },
                    fs,
                    clock,
                    codec,
                );
                return Err(err);
            }
        };

        // Blocking lock order ([Q10]): supervisor.lock (non-blocking) -> state.lock -> journal.lock.
        // Staging takes state.lock first and acquires supervisor.lock non-blocking only when pending_slot is set.
        let _state_lock = fs.acquire_lock(
            &self.state_dir.join(&self.profile.state_lock_filename),
            true,
        )?;
        self.reload_state_with(fs, codec, hasher)?;
        let _staging_lease = if self.state.pending_slot.is_some() {
            match self.execution_lease_with(fs) {
                Ok(lease) => Some(lease),
                Err(err) => {
                    let _ = fs.remove_file(&temp_staged);
                    return Err(err);
                }
            }
        } else {
            None
        };

        let standby = self.state.standby_slot();
        let generation = next_generation(&self.state);
        let desc = description.to_string();
        let record = CoreSlotRecord {
            slot: standby,
            binary_path: slots_dir.join(self.profile.staged_slot_filename(standby, generation)),
            sha256: sha256.clone(),
            generation,
            staged_at_unix_ms: clock.now_unix_ms(),
            committed_at_unix_ms: None,
            description: desc.clone(),
        };

        if let Err(err) = fs.rename(&temp_staged, &record.binary_path) {
            let _ = fs.remove_file(&temp_staged);
            return Err(TwinError::Os(err));
        }
        fs.sync_dir(&slots_dir)?;

        let replaced = set_slot_record(&mut self.state, record.clone());
        self.state.pending_slot = Some(standby);
        self.state.last_event = format!("CandidateStaged Slot {standby} (gen-{generation})");
        self.save_state_with(fs, codec)?;
        if let Some(prev) = replaced {
            let _ = fs.remove_file(&prev.binary_path);
        }

        self.append_journal_with(
            &TwinJournalEvent::PreflightPassed {
                slot: standby,
                generation,
                sha256: sha256.clone(),
                checks,
            },
            fs,
            clock,
            codec,
        )?;
        self.append_journal_with(
            &TwinJournalEvent::CandidateStaged {
                slot: standby,
                generation,
                sha256,
                description: desc,
            },
            fs,
            clock,
            codec,
        )?;

        Ok(record)
    }

    fn commit_ready_with<F: SafeFs, C: Clock, H: Sha256Hasher, J: JsonCodec>(
        &mut self,
        record: &CoreSlotRecord,
        fs: &F,
        clock: &C,
        hasher: &H,
        codec: &J,
    ) -> Result<Option<TwinError>, TwinError> {
        let _lock = fs.acquire_lock(
            &self.state_dir.join(&self.profile.state_lock_filename),
            true,
        )?;
        self.reload_state_with(fs, codec, hasher)?;
        if self.state.pending_slot != Some(record.slot) {
            return Ok(None);
        }
        if self.state.slot_record(record.slot) != Some(record) {
            return Err(TwinError::StateCorrupt(
                "pending record changed during boot".into(),
            ));
        }
        let previous_slot = self.state.active_slot;
        let mut committed = record.clone();
        committed.committed_at_unix_ms = Some(clock.now_unix_ms());
        set_slot_record(&mut self.state, committed);
        self.state.active_slot = record.slot;
        self.state.pending_slot = None;
        self.state.total_promotions = self.state.total_promotions.saturating_add(1);
        self.state.last_event = format!(
            "BootCommitted Slot {} (gen-{}) replacing Slot {previous_slot}",
            record.slot, record.generation
        );
        self.save_state_with(fs, codec)?;
        Ok(self
            .append_journal_with(
                &TwinJournalEvent::BootCommitted {
                    slot: record.slot,
                    generation: record.generation,
                    previous_slot,
                    sha256: record.sha256.clone(),
                },
                fs,
                clock,
                codec,
            )
            .err())
    }

    #[allow(clippy::too_many_arguments)]
    fn run_monitored_child_with<
        F: SafeFs,
        C: Clock,
        R: RandomSource,
        E: EnvSource,
        P: ProcessRunner,
        H: Sha256Hasher,
        J: JsonCodec,
    >(
        &mut self,
        record: &CoreSlotRecord,
        args: &[String],
        boot_timeout_ms: u64,
        interactive: bool,
        fs: &F,
        clock: &C,
        rng: &R,
        env: &E,
        proc_runner: &P,
        hasher: &H,
        codec: &J,
    ) -> Result<MonitoredOutput, TwinError> {
        let boot_dir = fs.create_private_dir(&self.state_dir, "boot")?;
        let token = rng.random_hex_32()?;
        let ready_file = boot_dir.as_ref().join("ready");
        let bytes = verified_slot_bytes_with(record, fs, hasher)?;
        let executable = boot_dir.as_ref().join("core");
        fs.write_new_executable(&executable, &bytes, 0o500)?;

        let exe = env.current_exe()?;
        let install_dir = exe.parent().ok_or_else(|| {
            TwinError::Io(format!(
                "supervisor executable has no directory: {}",
                exe.display()
            ))
        })?;

        let env_extra = vec![
            (
                self.profile.env_install_dir.clone(),
                install_dir.to_string_lossy().into_owned(),
            ),
            (
                self.profile.env_slot.clone(),
                record.slot.as_str().to_string(),
            ),
            (
                self.profile.env_generation.clone(),
                record.generation.to_string(),
            ),
            (
                self.profile.env_ready_file.clone(),
                ready_file.to_string_lossy().into_owned(),
            ),
            (self.profile.env_token.clone(), token.clone()),
            (
                self.profile.env_state.clone(),
                self.state_dir.to_string_lossy().into_owned(),
            ),
        ];

        let stdio = if interactive {
            StdioMode::Inherit
        } else {
            StdioMode::PipedNonBlocking
        };

        let term_guard = crate::sys::enter_termination_wait();
        let mut child = match proc_runner.spawn_supervised(&executable, args, &env_extra, stdio) {
            Ok(child) => child,
            Err(err) => {
                drop(term_guard);
                crate::sys::reraise_if_terminating();
                let message = format!("failed to spawn {}: {err}", record.binary_path.display());
                return Err(if rejected_executable_with(&err, &bytes, fs) {
                    TwinError::FallbackFailed(message)
                } else {
                    TwinError::Os(err)
                });
            }
        };

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let max_bytes = self.profile.max_capture_bytes;
        let timeout_ms = boot_timeout_ms.max(1);
        let deadline = clock.monotonic_ms().saturating_add(timeout_ms);
        let mut ready_ok = false;
        let mut exit_status: Option<ChildExit> = None;
        let mut failure: Option<TwinError> = None;

        // Phase 1: Wait for readiness token within `boot_timeout_ms` or early exit.
        loop {
            if crate::sys::pending_termination_signal() != 0 {
                failure = Some(TwinError::Os(CoreOsError::new(
                    "wait_ready",
                    OsErrorKind::Interrupted,
                    "supervisor terminating",
                )));
                break;
            }
            if let Err(err) = child.drain_pipes(&mut stdout_buf, &mut stderr_buf, max_bytes) {
                failure = Some(TwinError::Os(err));
                break;
            }
            match observe_readiness_with(&self.profile, &ready_file, &token, record.slot, fs) {
                Ok(true) => {
                    ready_ok = true;
                    break;
                }
                Ok(false) => {}
                Err(err) => {
                    failure = Some(err);
                    break;
                }
            }

            match child.try_wait() {
                Ok(Some(status)) => {
                    match observe_readiness_with(
                        &self.profile,
                        &ready_file,
                        &token,
                        record.slot,
                        fs,
                    ) {
                        Ok(ready) => ready_ok = ready,
                        Err(err) => failure = Some(err),
                    }
                    exit_status = Some(status);
                    break;
                }
                Ok(None) => {
                    if clock.monotonic_ms() >= deadline {
                        failure = Some(TwinError::FallbackFailed(format!(
                            "boot readiness watchdog timed out after {timeout_ms} ms on Slot {}",
                            record.slot
                        )));
                        break;
                    }
                    clock.sleep_ms(5);
                }
                Err(err) => {
                    failure = Some(TwinError::Os(err));
                    break;
                }
            }
        }

        if let Some(err) = failure {
            let _ = child.kill_and_wait();
            drop(term_guard);
            crate::sys::reraise_if_terminating();
            return Err(err);
        }

        let mut committed_log_error = None;
        if ready_ok {
            match self.commit_ready_with(record, fs, clock, hasher, codec) {
                Ok(log_error) => committed_log_error = log_error,
                Err(err) => {
                    let _ = child.kill_and_wait();
                    drop(term_guard);
                    crate::sys::reraise_if_terminating();
                    return Err(err);
                }
            }
        }

        // Phase 2: Readiness verified; wait for exit.
        let final_exit = match exit_status {
            Some(st) => st,
            None if !child.has_pipes() => match child.wait() {
                Ok(st) => st,
                Err(err) => {
                    let _ = child.kill_and_wait();
                    drop(term_guard);
                    crate::sys::reraise_if_terminating();
                    return Err(TwinError::Os(err));
                }
            },
            None => loop {
                if crate::sys::pending_termination_signal() != 0 {
                    let _ = child.kill_and_wait();
                    drop(term_guard);
                    crate::sys::reraise_if_terminating();
                    return Err(TwinError::Os(CoreOsError::new(
                        "wait",
                        OsErrorKind::Interrupted,
                        "supervisor terminating",
                    )));
                }
                if let Err(err) = child.drain_pipes(&mut stdout_buf, &mut stderr_buf, max_bytes) {
                    let _ = child.kill_and_wait();
                    drop(term_guard);
                    crate::sys::reraise_if_terminating();
                    return Err(TwinError::Os(err));
                }
                match child.try_wait() {
                    Ok(Some(st)) => break st,
                    Ok(None) => clock.sleep_ms(5),
                    Err(err) => {
                        let _ = child.kill_and_wait();
                        drop(term_guard);
                        crate::sys::reraise_if_terminating();
                        return Err(TwinError::Os(err));
                    }
                }
            },
        };

        let _ = fs.remove_file(&ready_file);
        child.drain_pipes(&mut stdout_buf, &mut stderr_buf, max_bytes)?;
        drop(term_guard);
        crate::sys::reraise_if_terminating();

        if let Some(err) = committed_log_error {
            return Err(err);
        }
        if !ready_ok && final_exit.exit_code == Some(0) && final_exit.signal.is_none() {
            return Err(TwinError::FallbackFailed(format!(
                "Core Slot {} exited without boot readiness",
                record.slot
            )));
        }

        Ok(MonitoredOutput {
            ready: ready_ok,
            exit: final_exit,
            stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn rollback_and_launch_active_with<
        F: SafeFs,
        C: Clock,
        R: RandomSource,
        E: EnvSource,
        P: ProcessRunner,
        H: Sha256Hasher,
        J: JsonCodec,
    >(
        &mut self,
        failed_slot: CoreSlot,
        reason: &str,
        args: &[String],
        boot_timeout_ms: u64,
        interactive: bool,
        fs: &F,
        clock: &C,
        rng: &R,
        env: &E,
        proc_runner: &P,
        hasher: &H,
        codec: &J,
    ) -> Result<(SuperviseOutcome, ChildExit), TwinError> {
        let lock = fs.acquire_lock(
            &self.state_dir.join(&self.profile.state_lock_filename),
            true,
        )?;
        self.reload_state_with(fs, codec, hasher)?;
        let active_slot = self.state.active_slot;
        let active_rec = self.state.active_record().cloned().ok_or_else(|| {
            TwinError::StateCorrupt(format!("active_slot {active_slot} missing record"))
        })?;

        self.state.pending_slot = None;
        self.state.total_rollbacks = self.state.total_rollbacks.saturating_add(1);
        self.state.last_event = format!(
            "BootRolledBack failed Slot {failed_slot} -> Slot {active_slot} (gen-{}): {reason}",
            active_rec.generation
        );
        self.save_state_with(fs, codec)?;
        self.append_journal_with(
            &TwinJournalEvent::BootRolledBack {
                failed_slot,
                active_slot,
                active_generation: active_rec.generation,
                reason: reason.to_string(),
            },
            fs,
            clock,
            codec,
        )?;
        drop(lock);

        self.append_journal_with(
            &TwinJournalEvent::BootStarted {
                slot: active_slot,
                generation: active_rec.generation,
                is_pending: false,
            },
            fs,
            clock,
            codec,
        )?;

        let fallback = self.run_monitored_child_with(
            &active_rec,
            args,
            boot_timeout_ms,
            interactive,
            fs,
            clock,
            rng,
            env,
            proc_runner,
            hasher,
            codec,
        )?;

        Ok((
            SuperviseOutcome::RolledBackToActive {
                failed_slot,
                active_slot,
                active_generation: active_rec.generation,
                failure_reason: reason.to_string(),
                fallback_exit_code: fallback.exit.supervisor_code,
                fallback_stdout: fallback.stdout,
                fallback_stderr: fallback.stderr,
            },
            fallback.exit,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn supervise_launch_inner_with<
        F: SafeFs,
        C: Clock,
        R: RandomSource,
        E: EnvSource,
        P: ProcessRunner,
        H: Sha256Hasher,
        J: JsonCodec,
    >(
        &mut self,
        args: &[String],
        boot_timeout_ms: u64,
        interactive: bool,
        restart: Option<CoreSlotRecord>,
        fs: &F,
        clock: &C,
        rng: &R,
        env: &E,
        proc_runner: &P,
        hasher: &H,
        codec: &J,
    ) -> Result<(SuperviseOutcome, ChildExit), TwinError> {
        self.reload_state_with(fs, codec, hasher)?;
        let pending = if restart.is_none() {
            self.state.pending_slot
        } else {
            None
        };
        if let Some(pending) = pending {
            let pending_rec = self.state.slot_record(pending).cloned().ok_or_else(|| {
                TwinError::StateCorrupt(format!("pending_slot {pending} missing record"))
            })?;
            self.append_journal_with(
                &TwinJournalEvent::BootStarted {
                    slot: pending,
                    generation: pending_rec.generation,
                    is_pending: true,
                },
                fs,
                clock,
                codec,
            )?;

            let prev_active = self.state.active_slot;
            match self.run_monitored_child_with(
                &pending_rec,
                args,
                boot_timeout_ms,
                interactive,
                fs,
                clock,
                rng,
                env,
                proc_runner,
                hasher,
                codec,
            ) {
                Ok(child_out) if child_out.ready => {
                    self.reload_state_with(fs, codec, hasher)?;
                    Ok((
                        SuperviseOutcome::Promoted {
                            slot: pending,
                            generation: pending_rec.generation,
                            previous_slot: prev_active,
                            exit_code: child_out.exit.supervisor_code,
                            stdout: child_out.stdout,
                            stderr: child_out.stderr,
                        },
                        child_out.exit,
                    ))
                }
                Ok(child_out) => {
                    if self.profile.usage_exit_code.is_some()
                        && child_out.exit.exit_code == self.profile.usage_exit_code
                    {
                        return Ok((
                            SuperviseOutcome::ActiveRan {
                                slot: pending,
                                generation: pending_rec.generation,
                                exit_code: child_out.exit.supervisor_code,
                                stdout: child_out.stdout,
                                stderr: child_out.stderr,
                            },
                            child_out.exit,
                        ));
                    }
                    let reason = format!(
                        "pending Core Slot {pending} exited without boot readiness (status {}) ({})",
                        child_out.exit.supervisor_code,
                        child_out.stderr.trim()
                    );
                    self.rollback_and_launch_active_with(
                        pending,
                        &reason,
                        args,
                        boot_timeout_ms,
                        interactive,
                        fs,
                        clock,
                        rng,
                        env,
                        proc_runner,
                        hasher,
                        codec,
                    )
                }
                Err(reason @ (TwinError::DigestMismatch { .. } | TwinError::FallbackFailed(_))) => {
                    self.rollback_and_launch_active_with(
                        pending,
                        &reason.to_string(),
                        args,
                        boot_timeout_ms,
                        interactive,
                        fs,
                        clock,
                        rng,
                        env,
                        proc_runner,
                        hasher,
                        codec,
                    )
                }
                Err(err) => Err(err),
            }
        } else {
            let active = self.state.active_slot;
            let active_rec = restart
                .or_else(|| self.state.active_record().cloned())
                .ok_or_else(|| {
                    TwinError::StateCorrupt(format!("active_slot {active} missing record"))
                })?;

            self.append_journal_with(
                &TwinJournalEvent::BootStarted {
                    slot: active,
                    generation: active_rec.generation,
                    is_pending: false,
                },
                fs,
                clock,
                codec,
            )?;

            let child_out = self.run_monitored_child_with(
                &active_rec,
                args,
                boot_timeout_ms,
                interactive,
                fs,
                clock,
                rng,
                env,
                proc_runner,
                hasher,
                codec,
            )?;

            Ok((
                SuperviseOutcome::ActiveRan {
                    slot: active,
                    generation: active_rec.generation,
                    exit_code: child_out.exit.supervisor_code,
                    stdout: child_out.stdout,
                    stderr: child_out.stderr,
                },
                child_out.exit,
            ))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn recover_after_runtime_crash_with<F: SafeFs, C: Clock, H: Sha256Hasher, J: JsonCodec>(
        &mut self,
        exit_code: i32,
        restart_count: usize,
        crashed_slots: &mut [bool; 2],
        integrity_failure: Option<TwinError>,
        fs: &F,
        clock: &C,
        hasher: &H,
        codec: &J,
    ) -> Result<CoreSlotRecord, TwinError> {
        let _lock = fs.acquire_lock(
            &self.state_dir.join(&self.profile.state_lock_filename),
            true,
        )?;
        self.reload_state_with(fs, codec, hasher)?;
        let active = self.state.active_slot;
        crashed_slots[active.index()] = true;
        let supervisor_label = if self.profile.app_name == "kervex" {
            "kervex-supervisor".to_string()
        } else {
            format!("{}-supervisor", self.profile.app_name)
        };
        eprintln!(
            "[{supervisor_label}] active core slot {active} exited unexpectedly (code={exit_code}); recovering..."
        );

        let standby = active.other();
        let standby_candidate = if !crashed_slots[standby.index()] {
            self.state
                .slot_record(standby)
                .cloned()
                .filter(|rec| rec.committed_at_unix_ms.is_some())
        } else {
            None
        };
        let standby_candidate = match standby_candidate {
            Some(rec) => match verified_slot_bytes_with(&rec, fs, hasher) {
                Ok(_) => Some(rec),
                Err(TwinError::DigestMismatch { .. } | TwinError::FallbackFailed(_)) => None,
                Err(host_error) => return Err(host_error),
            },
            None => None,
        };

        let ts = clock.now_unix_ms();
        if let Some(standby_rec) = standby_candidate {
            self.state.active_slot = standby;
            self.state.pending_slot = None;
            self.state.total_rollbacks = self.state.total_rollbacks.saturating_add(1);
            self.state.last_event = format!(
                "RuntimeCrashRolledBack Slot {active} (exit={exit_code}) -> Slot {standby} (gen-{})",
                standby_rec.generation
            );
            self.save_state_with(fs, codec)?;
            self.append_journal_with(
                &TwinJournalEvent::RuntimeCrashRolledBack {
                    crashed_slot: active,
                    rolled_back_to: standby,
                    exit_code,
                    restart_count,
                    timestamp_unix_ms: ts,
                },
                fs,
                clock,
                codec,
            )?;
            Ok(standby_rec)
        } else {
            if let Some(err) = integrity_failure {
                return Err(err);
            }
            self.state.last_event = format!(
                "RuntimeCrashRestarted Slot {active} (exit={exit_code}, restart={restart_count})"
            );
            self.save_state_with(fs, codec)?;
            self.append_journal_with(
                &TwinJournalEvent::RuntimeCrashRestarted {
                    slot: active,
                    exit_code,
                    restart_count,
                    timestamp_unix_ms: ts,
                },
                fs,
                clock,
                codec,
            )?;
            self.state
                .active_record()
                .cloned()
                .ok_or_else(|| TwinError::StateCorrupt("active record missing".into()))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn supervise_loop_with<
        F: SafeFs,
        C: Clock,
        R: RandomSource,
        E: EnvSource,
        P: ProcessRunner,
        H: Sha256Hasher,
        J: JsonCodec,
    >(
        &mut self,
        args: &[String],
        opts: &SuperviseLoopOptions,
        fs: &F,
        clock: &C,
        rng: &R,
        env: &E,
        proc_runner: &P,
        hasher: &H,
        codec: &J,
    ) -> Result<SuperviseOutcome, TwinError> {
        let _lease = self.execution_lease_with(fs)?;
        let mut handoffs = 0usize;
        let mut restarts = 0usize;
        let mut crashed_slots = [false; 2];
        let mut restart = None;

        loop {
            match self.supervise_launch_inner_with(
                args,
                opts.boot_timeout_ms,
                opts.interactive,
                restart.take(),
                fs,
                clock,
                rng,
                env,
                proc_runner,
                hasher,
                codec,
            ) {
                Ok((outcome, child_exit)) => {
                    let ran_slot = match &outcome {
                        SuperviseOutcome::ActiveRan { slot, .. }
                        | SuperviseOutcome::Promoted { slot, .. } => *slot,
                        SuperviseOutcome::RolledBackToActive { active_slot, .. } => *active_slot,
                    };

                    if child_exit.exit_code == Some(0) && child_exit.signal.is_none() {
                        return Ok(outcome);
                    }

                    if child_exit.exit_code == Some(self.profile.handoff_exit_code)
                        && child_exit.signal.is_none()
                        && opts.follow_handoff
                    {
                        self.reload_state_with(fs, codec, hasher)?;
                        if self.state.pending_slot.is_some_and(|slot| slot != ran_slot)
                            && handoffs < opts.max_handoffs
                        {
                            handoffs += 1;
                            crashed_slots = [false, false];
                            continue;
                        }
                        return Ok(outcome);
                    }

                    if is_crash_outcome(child_exit.exit_code, child_exit.signal)
                        && opts.auto_recover
                        && restarts < opts.max_restarts
                    {
                        restarts += 1;
                        restart = Some(self.recover_after_runtime_crash_with(
                            child_exit.supervisor_code,
                            restarts,
                            &mut crashed_slots,
                            None,
                            fs,
                            clock,
                            hasher,
                            codec,
                        )?);
                        continue;
                    }

                    return Ok(outcome);
                }
                Err(TwinError::FallbackFailed(_))
                    if opts.auto_recover && restarts < opts.max_restarts =>
                {
                    restarts += 1;
                    restart = Some(self.recover_after_runtime_crash_with(
                        -1,
                        restarts,
                        &mut crashed_slots,
                        None,
                        fs,
                        clock,
                        hasher,
                        codec,
                    )?);
                }
                Err(err @ TwinError::DigestMismatch { .. })
                    if opts.auto_recover && restarts < opts.max_restarts =>
                {
                    restarts += 1;
                    restart = Some(self.recover_after_runtime_crash_with(
                        -1,
                        restarts,
                        &mut crashed_slots,
                        Some(err),
                        fs,
                        clock,
                        hasher,
                        codec,
                    )?);
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn manual_rollback_with<F: SafeFs, C: Clock, H: Sha256Hasher, J: JsonCodec>(
        &mut self,
        fs: &F,
        clock: &C,
        hasher: &H,
        codec: &J,
    ) -> Result<CoreSlotRecord, TwinError> {
        let _lease = self.execution_lease_with(fs)?;
        let _lock = fs.acquire_lock(
            &self.state_dir.join(&self.profile.state_lock_filename),
            true,
        )?;
        self.reload_state_with(fs, codec, hasher)?;
        let from_slot = self.state.active_slot;
        if let Some(pending) = self.state.pending_slot {
            self.state.pending_slot = None;
            self.state.total_rollbacks = self.state.total_rollbacks.saturating_add(1);
            self.state.last_event =
                format!("Discarded pending Slot {pending}; active Slot {from_slot} unchanged");
            self.save_state_with(fs, codec)?;
            let active = self
                .state
                .active_record()
                .cloned()
                .ok_or_else(|| TwinError::StateCorrupt("active record missing".into()))?;
            self.append_journal_with(
                &TwinJournalEvent::BootRolledBack {
                    failed_slot: pending,
                    active_slot: from_slot,
                    active_generation: active.generation,
                    reason: "operator discarded pending slot".into(),
                },
                fs,
                clock,
                codec,
            )?;
            return Ok(active);
        }

        let to_slot = from_slot.other();
        let target_rec = self
            .state
            .slot_record(to_slot)
            .cloned()
            .filter(|r| r.committed_at_unix_ms.is_some())
            .ok_or(TwinError::NoStandbySlot)?;
        verified_slot_bytes_with(&target_rec, fs, hasher)?;

        self.state.active_slot = to_slot;
        self.state.pending_slot = None;
        self.state.total_rollbacks = self.state.total_rollbacks.saturating_add(1);
        self.state.last_event = format!(
            "ManualRollback Slot {from_slot} -> Slot {to_slot} (gen-{})",
            target_rec.generation
        );
        self.save_state_with(fs, codec)?;
        self.append_journal_with(
            &TwinJournalEvent::ManualRollback {
                from_slot,
                to_slot,
                to_generation: target_rec.generation,
            },
            fs,
            clock,
            codec,
        )?;
        Ok(target_rec)
    }
}

impl TwinCoreEngine for TwinSupervisor {
    fn profile(&self) -> &TwinProfile {
        &self.profile
    }

    fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    fn status(&self) -> &TwinCoreState {
        &self.state
    }

    fn validate_profile(profile: &TwinProfile) -> Result<(), TwinError> {
        validate_profile_impl(profile)
    }

    fn replay_commit_parents(lines: &[&str]) -> CommitParents {
        replay_commit_parents_with(&StdJsonCodec, lines)
    }

    fn reload_state(&mut self) -> Result<&TwinCoreState, TwinError> {
        self.reload_state_with(&PosixSafeFs, &StdJsonCodec, &PureSha256Hasher)
    }

    fn journal_events(&self) -> Result<Vec<String>, TwinError> {
        self.journal_events_with(&PosixSafeFs)
    }

    fn commit_parents(&self) -> Result<CommitParents, TwinError> {
        let events = self.journal_events()?;
        let refs: Vec<&str> = events.iter().map(String::as_str).collect();
        Ok(Self::replay_commit_parents(&refs))
    }

    fn stage_candidate(
        &mut self,
        candidate_bin: &Path,
        description: &str,
        preflight: &PreflightPolicy,
    ) -> Result<CoreSlotRecord, TwinError> {
        self.stage_candidate_with(
            candidate_bin,
            description,
            preflight,
            &PosixSafeFs,
            &PosixClock,
            &StdEnvSource,
            &PureSha256Hasher,
            &StdJsonCodec,
            &DefaultPreflightCheck,
        )
    }

    fn supervise_launch(
        &mut self,
        args: &[String],
        boot_timeout_ms: u64,
        interactive: bool,
    ) -> Result<SuperviseOutcome, TwinError> {
        let _lease = self.execution_lease_with(&PosixSafeFs)?;
        let (outcome, _) = self.supervise_launch_inner_with(
            args,
            boot_timeout_ms,
            interactive,
            None,
            &PosixSafeFs,
            &PosixClock,
            &OsRandomSource,
            &StdEnvSource,
            &PosixProcessRunner,
            &PureSha256Hasher,
            &StdJsonCodec,
        )?;
        Ok(outcome)
    }

    fn supervise_loop(
        &mut self,
        args: &[String],
        opts: &SuperviseLoopOptions,
    ) -> Result<SuperviseOutcome, TwinError> {
        self.supervise_loop_with(
            args,
            opts,
            &PosixSafeFs,
            &PosixClock,
            &OsRandomSource,
            &StdEnvSource,
            &PosixProcessRunner,
            &PureSha256Hasher,
            &StdJsonCodec,
        )
    }

    fn manual_rollback(&mut self) -> Result<CoreSlotRecord, TwinError> {
        self.manual_rollback_with(&PosixSafeFs, &PosixClock, &PureSha256Hasher, &StdJsonCodec)
    }
}
