//! Fail-closed `mukoz` Verification Gate and `CliMukozDriver` implementation (`[QN4]`, `[QN5]`).

use crate::util::{
    decode_toml_string, discover_binary, inline_items, normalize_lexical, parse_json,
    read_regular_file, read_regular_text, resolve_executable, sha256_hex, sha256_matches,
    toml_leaf_assignments, unsigned_token, JsonValue, GATE_DEPTH,
};
use kervex_native_spec::{
    Admission, AttestationReport, AttestationRequirement, AttestationScope, Consistency,
    Contradiction, CoreClaim, CounterexampleDiagnostic, DriverCheckOutput, DriverCheckRequest,
    FindingSummary, GateError, GateReport, GateRequest, ModuleScopeInfo, MukozDriver,
    OptimizeReport, QualificationReport, ReplayReport, ScopeInfo, SfiReport, SuiteMetadata,
    VerificationGatePort,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::ops::RangeInclusive;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DEFAULT_TIMEOUT_MS: u64 = 60_000;
const CONSISTENCY_TIMEOUT_MS: u64 = 180_000;

struct CommandOutput {
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    timed_out: bool,
}

fn run_command_bounded(
    program: &Path,
    args: &[String],
    env_allowlist: &[&str],
    env_extra: &[(&str, String)],
    stdin_data: Option<&[u8]>,
    timeout_ms: u64,
) -> Result<CommandOutput, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    for &key in env_allowlist {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    for (k, v) in env_extra {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().map_err(|e| format!("spawn {}: {e}", program.display()))?;
    if let Some(bytes) = stdin_data {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(bytes);
        }
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break None,
        }
    };
    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    Ok(CommandOutput {
        exit_code: status.and_then(|s| s.code()),
        stdout,
        stderr,
        timed_out,
    })
}

#[derive(Debug, Clone)]
pub struct CliMukozDriver {
    mukoz_bin: Option<PathBuf>,
    emu_bin: Option<PathBuf>,
    default_timeout_ms: u64,
}

impl CliMukozDriver {
    pub fn from_env_or_default() -> Self {
        Self {
            mukoz_bin: None,
            emu_bin: None,
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }

    pub fn with_binary(mukoz_bin: impl Into<PathBuf>) -> Self {
        Self {
            mukoz_bin: Some(mukoz_bin.into()),
            emu_bin: None,
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }

    pub fn with_emu_binary(mut self, emu_bin: impl Into<PathBuf>) -> Self {
        self.emu_bin = Some(emu_bin.into());
        self
    }

    fn resolve_binary(&self) -> Result<PathBuf, GateError> {
        if let Some(ref explicit) = self.mukoz_bin {
            return resolve_executable(explicit).ok_or_else(|| {
                GateError::BinaryNotFound(format!(
                    "configured mukoz binary not found or not executable: {}",
                    explicit.display()
                ))
            });
        }
        if let Some(env_bin) = std::env::var_os("MUKOZ_BIN").filter(|v| !v.is_empty()) {
            return resolve_executable(Path::new(&env_bin)).ok_or_else(|| {
                GateError::BinaryNotFound(format!(
                    "MUKOZ_BIN binary not found or not executable: {}",
                    Path::new(&env_bin).display()
                ))
            });
        }
        discover_binary("mukoz").ok_or_else(|| {
            GateError::BinaryNotFound(
                "could not locate `mukoz` binary (set MUKOZ_BIN or add to PATH)".into(),
            )
        })
    }

    fn run_mukoz(
        &self,
        op: &'static str,
        args: &[String],
        timeout_ms: u64,
    ) -> Result<(Option<i32>, String, String), GateError> {
        let bin = self.resolve_binary()?;
        let effective = if timeout_ms > 0 {
            timeout_ms
        } else {
            self.default_timeout_ms
        };
        let mut extra = Vec::new();
        if let Some(ref emu) = self.emu_bin {
            extra.push(("MUKOZ_EMU", emu.to_string_lossy().into_owned()));
        }
        let CommandOutput {
            exit_code,
            stdout: stdout_raw,
            stderr: stderr_raw,
            timed_out,
        } = run_command_bounded(
            &bin,
            args,
            &["PATH", "MUKOZ_EMU", "MUKOZ_SAT_SOLVER", "MUKOZ_DRAT_CHECKER"],
            &extra,
            None,
            effective,
        )
        .map_err(GateError::Io)?;
        if timed_out {
            return Err(GateError::Timeout {
                op,
                timeout_ms: effective,
            });
        }
        let stdout = String::from_utf8(stdout_raw)
            .map_err(|e| GateError::Protocol(format!("{op}: stdout not UTF-8: {e}")))?;
        let stderr = String::from_utf8_lossy(&stderr_raw).trim().to_string();
        Ok((exit_code, stdout, stderr))
    }

    fn parse_envelope(
        &self,
        op: &'static str,
        exit_code: Option<i32>,
        stdout: &str,
        stderr: &str,
    ) -> Result<JsonValue, GateError> {
        let trimmed = stdout.trim();
        if trimmed.is_empty() {
            return Err(GateError::DriverError {
                op,
                code: exit_code_to_default_code(exit_code).to_string(),
                message: if stderr.is_empty() {
                    format!("mukoz {op} produced empty stdout (exit={exit_code:?})")
                } else {
                    stderr.to_string()
                },
                exit_code,
            });
        }
        let env = parse_json(trimmed, GATE_DEPTH)
            .map_err(|e| GateError::Protocol(format!("{op}: invalid JSON envelope: {e}")))?;
        require_envelope_version(&env)?;
        let ok = env
            .get("ok")
            .and_then(JsonValue::as_bool)
            .ok_or_else(|| GateError::Protocol(format!("{op}: envelope missing `ok`")))?;
        if !ok {
            let (code, message) = extract_envelope_error(&env, exit_code, stderr);
            return Err(GateError::DriverError {
                op,
                code,
                message,
                exit_code,
            });
        }
        env.get("data")
            .cloned()
            .ok_or_else(|| GateError::Protocol(format!("{op}: envelope missing `data`")))
    }
}

fn exit_code_to_default_code(code: Option<i32>) -> &'static str {
    match code {
        Some(2) => "USAGE_ERROR",
        Some(10) => "HOLD",
        Some(11) => "REJECT",
        _ => "DRIVER_ERROR",
    }
}

fn extract_envelope_error(
    env: &JsonValue,
    exit_code: Option<i32>,
    stderr: &str,
) -> (String, String) {
    if let Some(first) = env
        .get("errors")
        .and_then(JsonValue::as_array)
        .and_then(|arr| arr.first())
    {
        let code = first
            .get("code")
            .and_then(JsonValue::as_str)
            .unwrap_or_else(|| exit_code_to_default_code(exit_code))
            .to_string();
        let msg = first
            .get("message")
            .and_then(JsonValue::as_str)
            .unwrap_or(stderr)
            .to_string();
        return (code, msg);
    }
    (
        exit_code_to_default_code(exit_code).to_string(),
        stderr.to_string(),
    )
}

impl MukozDriver for CliMukozDriver {
    fn name(&self) -> &str {
        "cli"
    }

    fn platform_probe(&self, store: &Path) -> Result<String, GateError> {
        let args = vec![
            "platform".to_string(),
            "probe".to_string(),
            "--store".to_string(),
            store.to_string_lossy().into_owned(),
        ];
        let (exit_code, stdout, stderr) = self.run_mukoz("platform_probe", &args, 0)?;
        let data = self.parse_envelope("platform_probe", exit_code, &stdout, &stderr)?;
        if exit_code != Some(0) {
            return Err(GateError::DriverError {
                op: "platform_probe",
                code: exit_code_to_default_code(exit_code).to_string(),
                message: format!("unexpected exit code {exit_code:?}"),
                exit_code,
            });
        }
        Ok(data.to_json_string())
    }

    fn platform_qualify(&self, isa: &str, store: &Path) -> Result<String, GateError> {
        let args = vec![
            "platform".to_string(),
            "qualify".to_string(),
            "--isa".to_string(),
            isa.to_string(),
            "--store".to_string(),
            store.to_string_lossy().into_owned(),
        ];
        let (exit_code, stdout, stderr) = self.run_mukoz("platform_qualify", &args, 0)?;
        let data = self.parse_envelope("platform_qualify", exit_code, &stdout, &stderr)?;
        if !matches!(exit_code, Some(0) | Some(1)) {
            return Err(GateError::DriverError {
                op: "platform_qualify",
                code: exit_code_to_default_code(exit_code).to_string(),
                message: format!("unexpected exit code {exit_code:?}"),
                exit_code,
            });
        }
        Ok(data.to_json_string())
    }

    fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
        let mut args = vec![
            "check".to_string(),
            req.suite.to_string_lossy().into_owned(),
            "--store".to_string(),
            req.store.to_string_lossy().into_owned(),
            "--gate".to_string(),
        ];
        if let Some(ref art) = req.artifact {
            args.push("--artifact".to_string());
            args.push(art.to_string_lossy().into_owned());
        }
        if let Some(ref policy) = req.policy {
            args.push("--policy".to_string());
            args.push(policy.to_string_lossy().into_owned());
        }
        for (name, path) in &req.modules {
            args.push("--module".to_string());
            args.push(format!("{name}={}", path.display()));
        }
        if req.fail_fast {
            args.push("--fail-fast".to_string());
        }
        let (exit_code, stdout, stderr) = self.run_mukoz("check", &args, req.timeout_ms)?;
        let data = self.parse_envelope("check", exit_code, &stdout, &stderr)?;
        Ok(DriverCheckOutput {
            exit_code,
            data_json: data.to_json_string(),
            raw_stdout: stdout,
        })
    }

    fn show(&self, id: &str, disasm: bool, store: &Path) -> Result<String, GateError> {
        let mut args = vec![
            "show".to_string(),
            id.to_string(),
            "--store".to_string(),
            store.to_string_lossy().into_owned(),
        ];
        if disasm {
            args.push("--disasm".to_string());
        }
        let (exit_code, stdout, stderr) = self.run_mukoz("show", &args, 0)?;
        let data = self.parse_envelope("show", exit_code, &stdout, &stderr)?;
        Ok(data.to_json_string())
    }

    fn shrink(
        &self,
        counterexample_id: &str,
        budget: Option<usize>,
        store: &Path,
    ) -> Result<String, GateError> {
        let mut args = vec![
            "shrink".to_string(),
            counterexample_id.to_string(),
            "--store".to_string(),
            store.to_string_lossy().into_owned(),
        ];
        if let Some(b) = budget {
            args.push("--budget".to_string());
            args.push(b.to_string());
        }
        let (exit_code, stdout, stderr) = self.run_mukoz("shrink", &args, 0)?;
        let data = self.parse_envelope("shrink", exit_code, &stdout, &stderr)?;
        Ok(data.to_json_string())
    }

    fn replay(
        &self,
        counterexample_id: &str,
        artifact: Option<&Path>,
        store: &Path,
    ) -> Result<String, GateError> {
        let mut args = vec![
            "replay".to_string(),
            counterexample_id.to_string(),
            "--store".to_string(),
            store.to_string_lossy().into_owned(),
        ];
        if let Some(art) = artifact {
            args.push("--artifact".to_string());
            args.push(art.to_string_lossy().into_owned());
        }
        let (exit_code, stdout, stderr) = self.run_mukoz("replay", &args, 0)?;
        let data = self.parse_envelope("replay", exit_code, &stdout, &stderr)?;
        Ok(data.to_json_string())
    }

    fn sfi_check(&self, artifact: &Path, profile: Option<&str>) -> Result<String, GateError> {
        let mut args = vec![
            "sfi".to_string(),
            artifact.to_string_lossy().into_owned(),
        ];
        if let Some(p) = profile {
            args.push("--profile".to_string());
            args.push(p.to_string());
        }
        let (exit_code, stdout, stderr) = self.run_mukoz("sfi_check", &args, 0)?;
        let data = self.parse_envelope("sfi_check", exit_code, &stdout, &stderr)?;
        Ok(data.to_json_string())
    }

    fn optimize(
        &self,
        suite: &Path,
        seed_artifact: &Path,
        out_path: &Path,
        budget: Option<usize>,
        store: &Path,
    ) -> Result<String, GateError> {
        let mut args = vec![
            "optimize".to_string(),
            suite.to_string_lossy().into_owned(),
            "--seed".to_string(),
            seed_artifact.to_string_lossy().into_owned(),
            "--out".to_string(),
            out_path.to_string_lossy().into_owned(),
            "--store".to_string(),
            store.to_string_lossy().into_owned(),
        ];
        if let Some(b) = budget {
            args.push("--budget".to_string());
            args.push(b.to_string());
        }
        let (exit_code, stdout, stderr) = self.run_mukoz("optimize", &args, 0)?;
        let data = self.parse_envelope("optimize", exit_code, &stdout, &stderr)?;
        Ok(data.to_json_string())
    }

    fn consistency(&self, suite: &Path, store: &Path) -> Result<Consistency, GateError> {
        let args = vec![
            "consistency".to_string(),
            suite.to_string_lossy().into_owned(),
            "--store".to_string(),
            store.to_string_lossy().into_owned(),
            "--gate".to_string(),
        ];
        let (exit_code, stdout, stderr) =
            self.run_mukoz("consistency", &args, CONSISTENCY_TIMEOUT_MS)?;
        let data = self.parse_envelope("consistency", exit_code, &stdout, &stderr)?;
        parse_consistency(&data)
    }
}

fn require_envelope_version(envelope: &JsonValue) -> Result<(), GateError> {
    if envelope.get("api_version").and_then(JsonValue::as_str) != Some("mukoz/1") {
        return Err(GateError::Protocol(
            "expected envelope api_version `mukoz/1`".into(),
        ));
    }
    Ok(())
}

fn field<'a, T>(
    obj: &'a JsonValue,
    key: &str,
    ty: &str,
    as_ty: impl FnOnce(&'a JsonValue) -> Option<T>,
) -> Result<T, GateError> {
    obj.get(key)
        .and_then(as_ty)
        .ok_or_else(|| GateError::Protocol(format!("mukoz data `{key}` is missing or not {ty}")))
}

fn object_field<'a>(obj: &'a JsonValue, key: &str) -> Result<&'a JsonValue, GateError> {
    field(obj, key, "an object", |v| v.as_object().map(|_| v))
}

fn str_field(obj: &JsonValue, key: &str) -> Result<String, GateError> {
    field(obj, key, "a string", JsonValue::as_str).map(str::to_string)
}

fn u64_field(obj: &JsonValue, key: &str) -> Result<u64, GateError> {
    field(obj, key, "an unsigned integer", JsonValue::as_u64)
}

fn usize_field(obj: &JsonValue, key: &str) -> Result<usize, GateError> {
    field(obj, key, "a size", |v| usize::try_from(v.as_u64()?).ok())
}

fn hex_field(obj: &JsonValue, key: &str) -> Result<u64, GateError> {
    field(obj, key, "a 0x-prefixed hex string", |v| {
        u64::from_str_radix(v.as_str()?.strip_prefix("0x")?, 16).ok()
    })
}

fn str_vec_field(obj: &JsonValue, key: &str) -> Result<Vec<String>, GateError> {
    field(obj, key, "an array of strings", |v| {
        v.as_array()?
            .iter()
            .map(|item| item.as_str().map(str::to_string))
            .collect()
    })
}

fn parse_check_admission(data: &JsonValue) -> Result<Admission, GateError> {
    let admission = data
        .get("assessment")
        .and_then(|a| a.get("admission"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| GateError::Protocol("check data missing `assessment.admission`".into()))?;
    admission
        .parse()
        .map_err(|_| GateError::Protocol(format!("unrecognized admission verdict `{admission}`")))
}

fn parse_consistency(data: &JsonValue) -> Result<Consistency, GateError> {
    let schema = str_field(data, "schema")?;
    if schema != "mukoz.consistency/1" {
        return Err(GateError::Protocol(format!(
            "unsupported consistency schema `{schema}`"
        )));
    }
    match str_field(data, "verdict")?.as_str() {
        "NO_CONTRADICTION_FOUND" => Ok(Consistency::NoContradictionFound),
        "UNDECIDED" => {
            let reasons = field(data, "undecided", "an array", JsonValue::as_array)?
                .iter()
                .map(|u| {
                    Ok(format!(
                        "{}: {}",
                        str_field(u, "reason")?,
                        str_field(u, "message")?
                    ))
                })
                .collect::<Result<Vec<_>, GateError>>()?;
            Ok(Consistency::Undecided(reasons.join("; ")))
        }
        "CONTRADICTION" => {
            let conflict = object_field(data, "conflict")?;
            let checker = object_field(object_field(conflict, "certificate")?, "checker")?;
            let values = field(conflict, "values", "an object", JsonValue::as_object)?
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        v.as_str()
                            .map_or_else(|| v.to_json_string(), str::to_string),
                    )
                })
                .collect();
            let core = field(conflict, "core", "an array", JsonValue::as_array)?
                .iter()
                .map(|c| {
                    Ok(CoreClaim {
                        property: str_field(c, "property")?,
                        residual: str_field(c, "residual")?,
                    })
                })
                .collect::<Result<Vec<_>, GateError>>()?;
            let result = str_field(checker, "result")?;
            if result != "VERIFIED (UNSAT)" {
                return Err(GateError::Protocol(format!(
                    "consistency CONTRADICTION checker result `{result}` is not `VERIFIED (UNSAT)`"
                )));
            }
            let program = str_field(checker, "program")?;
            let name = Path::new(&program)
                .file_name()
                .map_or(program.clone(), |n| n.to_string_lossy().into_owned());
            Ok(Consistency::Contradiction(Contradiction {
                case_id: str_field(conflict, "case_id")?,
                values,
                core,
                checker: format!("{name}: {result}"),
            }))
        }
        other => Err(GateError::Protocol(format!(
            "unrecognized consistency verdict `{other}`"
        ))),
    }
}

fn parse_input_bounds(scope: &JsonValue) -> Result<(usize, Option<RangeInclusive<u64>>), GateError> {
    let operands = field(scope, "input_summary", "an object", JsonValue::as_object)?;
    let mut io_bound = None::<usize>;
    let mut scalar_range = None;
    for operand in operands.values() {
        match str_field(operand, "type")?.as_str() {
            "bytes" => {
                let len_max = usize_field(operand, "len_max")?;
                io_bound = Some(io_bound.map_or(len_max, |bound| bound.min(len_max)));
            }
            "bool" => {}
            ty if ty.starts_with("bv") => {
                scalar_range = Some(hex_field(operand, "min")?..=hex_field(operand, "max")?);
            }
            ty => {
                return Err(GateError::Protocol(format!(
                    "check data `input_summary` operand has unknown type `{ty}`"
                )));
            }
        }
    }
    Ok((
        io_bound.unwrap_or(0),
        scalar_range.filter(|_| operands.len() == 1),
    ))
}

fn parse_gate_report(output: &DriverCheckOutput) -> Result<GateReport, GateError> {
    let data = parse_json(&output.data_json, GATE_DEPTH)
        .map_err(|e| GateError::Protocol(format!("failed to parse check data JSON: {e}")))?;
    let assessment = object_field(&data, "assessment")?;
    let admission = parse_check_admission(&data)?;
    let scope_val = object_field(assessment, "scope")?;
    let artifact = object_field(scope_val, "artifact")?;
    let modules = field(scope_val, "modules", "an array", JsonValue::as_array)?
        .iter()
        .map(|item| {
            Ok(ModuleScopeInfo {
                name: str_field(item, "name")?,
                base: str_field(item, "base")?,
                bytes: usize_field(item, "bytes")?,
                digest: str_field(item, "digest")?,
            })
        })
        .collect::<Result<_, GateError>>()?;
    let (io_bound, scalar_range) = parse_input_bounds(scope_val)?;
    let scope = ScopeInfo {
        contract_id: str_field(scope_val, "contract")?,
        binding_id: str_field(scope_val, "binding")?,
        contract_digest: str_field(scope_val, "contract_digest")?,
        binding_digest: str_field(scope_val, "binding_digest")?,
        suite_digest: str_field(scope_val, "suite_digest")?,
        evaluator: str_field(scope_val, "evaluator")?,
        target: str_field(scope_val, "target")?,
        artifact_path: str_field(artifact, "path")?,
        artifact_digest: str_field(artifact, "digest")?,
        artifact_bytes: usize_field(artifact, "bytes")?,
        modules,
        io_bound,
        scalar_range,
        link_digest: scope_val
            .get("link_digest")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        entry_symbol: scope_val
            .get("entry_symbol")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        cases_planned: u64_field(scope_val, "cases_planned")?,
        cases_completed: u64_field(scope_val, "cases_completed")?,
        cases_failed: u64_field(scope_val, "cases_failed")?,
        cases_skipped: u64_field(scope_val, "cases_skipped")?,
    };
    if admission == Admission::AcceptWithinScope
        && (scope.cases_failed != 0
            || scope.cases_completed == 0
            || scope.cases_completed != scope.cases_planned)
    {
        return Err(GateError::Protocol(format!(
            "accepted report has inconsistent case counts: {} planned, {} completed, {} failed",
            scope.cases_planned, scope.cases_completed, scope.cases_failed
        )));
    }

    let mut findings = Vec::new();
    let mut counterexample_ids = Vec::new();
    for item in field(&data, "findings", "an array", JsonValue::as_array)? {
        let cx_id = str_field(item, "counterexample_id")?;
        let detail = item.get("detail");
        let blame = detail
            .and_then(|d| d.get("blame"))
            .or_else(|| item.get("blame"))
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        let return_to = detail
            .and_then(|d| d.get("return_to"))
            .and_then(JsonValue::as_str)
            .or_else(|| {
                detail
                    .and_then(|d| d.get("violations"))
                    .and_then(JsonValue::as_array)
                    .and_then(|vs| {
                        vs.iter()
                            .find_map(|v| v.get("return_to").and_then(JsonValue::as_str))
                    })
            })
            .or_else(|| item.get("return_to").and_then(JsonValue::as_str))
            .map(str::to_string);
        if !cx_id.is_empty() && !counterexample_ids.contains(&cx_id) {
            counterexample_ids.push(cx_id.clone());
        }
        findings.push(FindingSummary {
            counterexample_id: cx_id,
            property: str_field(item, "property")?,
            case_id: str_field(item, "case_id")?,
            reason: item
                .get("reason")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            blame,
            return_to,
        });
    }
    for claim in field(&data, "claims", "an array", JsonValue::as_array)? {
        if claim.get("counterexamples").is_none() {
            continue;
        }
        for cx_id in str_vec_field(claim, "counterexamples")? {
            if !cx_id.is_empty() && !counterexample_ids.contains(&cx_id) {
                counterexample_ids.push(cx_id);
            }
        }
    }

    Ok(GateReport {
        run_id: str_field(&data, "run_id")?,
        admission,
        release_authorized: field(
            assessment,
            "release_authorized",
            "a boolean",
            JsonValue::as_bool,
        )?,
        scope,
        limitations: str_vec_field(assessment, "limitations")?,
        reasons: str_vec_field(assessment, "reasons")?,
        counterexample_ids,
        findings,
        disk_artifact_sha256: None,
        attestation: None,
        raw_data_json: output.data_json.clone(),
        raw_output: output.raw_stdout.clone(),
    })
}

fn module_digest<'a>(scope: &'a ScopeInfo, name: &str) -> Result<&'a str, GateError> {
    let mut matches = scope.modules.iter().filter(|m| m.name == name);
    let first = matches.next().filter(|_| matches.next().is_none());
    first
        .map(|m| m.digest.as_str())
        .ok_or_else(|| GateError::Protocol(format!("expected exactly one scope module named {name}")))
}

struct ArtifactFile {
    bytes_path: PathBuf,
    identity: (u64, u64),
}

impl ArtifactFile {
    fn open(path: &Path) -> Result<Self, std::io::Error> {
        let (_, meta) = crate::util::open_regular_read(path)?;
        Ok(Self {
            bytes_path: path.to_owned(),
            identity: (meta.dev(), meta.ino()),
        })
    }

    fn digest(self) -> Result<String, GateError> {
        let bytes = read_regular_file(&self.bytes_path)
            .map_err(|e| GateError::Io(format!("failed to read {}: {e}", self.bytes_path.display())))?;
        Ok(sha256_hex(&bytes))
    }
}

fn open_artifact(req: &GateRequest, scope_path: &str) -> Result<ArtifactFile, GateError> {
    if let Some(ref p) = req.artifact {
        return ArtifactFile::open(p)
            .map_err(|e| GateError::Io(format!("failed to read artifact {}: {e}", p.display())));
    }
    if scope_path.is_empty() {
        return Err(GateError::Protocol("missing artifact path".into()));
    }
    let path = Path::new(scope_path);
    let candidates = std::iter::once(path.to_owned()).chain(
        req.suite
            .parent()
            .filter(|_| path.is_relative())
            .map(|dir| dir.join(path)),
    );
    let mut resolved: Option<ArtifactFile> = None;
    for candidate in candidates {
        match ArtifactFile::open(&candidate) {
            Ok(file)
                if resolved
                    .as_ref()
                    .is_some_and(|first| first.identity != file.identity) =>
            {
                return Err(GateError::Protocol(format!(
                    "ambiguous verifier artifact path `{scope_path}`"
                )));
            }
            Ok(file) => {
                resolved.get_or_insert(file);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(GateError::Io(format!(
                    "failed to read artifact {}: {err}",
                    candidate.display()
                )));
            }
        }
    }
    resolved.ok_or_else(|| GateError::Io(format!("artifact not found: {scope_path}")))
}

fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, String> {
    let items = inline_items(raw.trim(), '[', ']')
        .ok_or_else(|| format!("expected TOML array, got `{raw}`"))?;
    let mut out = Vec::new();
    for item in items {
        out.push(decode_toml_string(item.trim()).map_err(str::to_owned)?);
    }
    Ok(out)
}

fn parse_toml_usize(raw: &str) -> Result<usize, String> {
    let (cleaned, hex) = unsigned_token(raw);
    if hex {
        usize::from_str_radix(&cleaned, 16).map_err(|e| format!("invalid hex `{raw}`: {e}"))
    } else {
        cleaned
            .parse::<usize>()
            .map_err(|e| format!("invalid int `{raw}`: {e}"))
    }
}

pub(crate) fn parse_suite_metadata_impl(suite_path: &Path) -> Result<SuiteMetadata, GateError> {
    let text = read_regular_text(suite_path).map_err(|e| {
        GateError::Io(format!(
            "failed to read suite file {}: {e}",
            suite_path.display()
        ))
    })?;
    let suite_dir = suite_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut suite_id = None;
    let mut contract = None;
    let mut binding = None;
    let mut executors = Vec::new();
    let mut artifact_path = None;
    let mut max_bytes = None;
    let mut sfi_profile = None;
    let mut base = None;
    let mut slot_offset = None;
    let mut slot_len = None;

    let assignments = toml_leaf_assignments(&text)
        .map_err(|e| GateError::Protocol(format!("suite TOML error: {e}")))?;
    for entry in assignments {
        match entry.path.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            ["id"] => suite_id = decode_toml_string(entry.value).ok(),
            ["contract"] => {
                if let Ok(s) = decode_toml_string(entry.value) {
                    contract = Some(normalize_lexical(&suite_dir.join(s)));
                }
            }
            ["binding"] => {
                if let Ok(s) = decode_toml_string(entry.value) {
                    binding = Some(normalize_lexical(&suite_dir.join(s)));
                }
            }
            ["executors"] => {
                if let Ok(arr) = parse_toml_string_array(entry.value) {
                    executors = arr;
                }
            }
            ["artifact", "path"] => {
                if let Ok(s) = decode_toml_string(entry.value) {
                    artifact_path = Some(normalize_lexical(&suite_dir.join(s)));
                }
            }
            ["artifact", "max_bytes"] => max_bytes = parse_toml_usize(entry.value).ok(),
            ["artifact", "sfi_profile"] => sfi_profile = decode_toml_string(entry.value).ok(),
            ["artifact", "base"] => {
                if let Ok(s) = decode_toml_string(entry.value) {
                    base = Some(normalize_lexical(&suite_dir.join(s)));
                }
            }
            ["artifact", "slot", "offset"] => slot_offset = parse_toml_usize(entry.value).ok(),
            ["artifact", "slot", "len"] => slot_len = parse_toml_usize(entry.value).ok(),
            _ => {}
        }
    }

    let mut link_path = None;
    let mut entry_symbol = None;
    if let Some(ref bpath) = binding {
        if let Ok(btext) = read_regular_text(bpath) {
            let bdir = bpath
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            if let Ok(bassigns) = toml_leaf_assignments(&btext) {
                for entry in bassigns {
                    match entry.path.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
                        ["link"] => {
                            if let Ok(s) = decode_toml_string(entry.value) {
                                link_path = Some(normalize_lexical(&bdir.join(s)));
                            }
                        }
                        ["entry", "symbol"] => {
                            entry_symbol = decode_toml_string(entry.value).ok();
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    Ok(SuiteMetadata {
        suite_id,
        contract,
        binding,
        executors,
        artifact_path,
        max_bytes,
        sfi_profile,
        base,
        slot: slot_offset.zip(slot_len),
        link_path,
        entry_symbol,
    })
}

pub(crate) fn verify_attestation_impl(
    req: &AttestationRequirement,
    expected: AttestationScope<'_>,
) -> Result<AttestationReport, GateError> {
    if req.signer_identity.trim().is_empty() {
        return Err(GateError::AttestationFailed(
            "signer_identity must not be empty".into(),
        ));
    }
    if req.namespace.trim().is_empty() {
        return Err(GateError::AttestationFailed(
            "attestation namespace must not be empty".into(),
        ));
    }
    for (label, path) in [
        ("signature file", req.signature_path.as_path()),
        ("allowed_signers file", req.allowed_signers_path.as_path()),
        ("signed check JSON file", req.signed_check_json_path.as_path()),
    ] {
        if !path.is_file() {
            return Err(GateError::AttestationFailed(format!(
                "{label} not found: {}",
                path.display()
            )));
        }
    }
    let signed_bytes = read_regular_file(&req.signed_check_json_path).map_err(|e| {
        GateError::AttestationFailed(format!(
            "failed to read signed check JSON {}: {e}",
            req.signed_check_json_path.display()
        ))
    })?;
    let ssh_keygen = match &req.ssh_keygen {
        Some(p) => p.clone(),
        None => discover_binary("ssh-keygen").ok_or_else(|| {
            GateError::AttestationFailed("requires an executable ssh-keygen on PATH".into())
        })?,
    };
    let args = vec![
        "-Y".to_string(),
        "verify".to_string(),
        "-f".to_string(),
        req.allowed_signers_path.to_string_lossy().into_owned(),
        "-I".to_string(),
        req.signer_identity.clone(),
        "-n".to_string(),
        req.namespace.clone(),
        "-s".to_string(),
        req.signature_path.to_string_lossy().into_owned(),
    ];
    let CommandOutput {
        exit_code,
        stdout: stdout_raw,
        stderr: stderr_raw,
        timed_out,
    } = run_command_bounded(
        &ssh_keygen,
        &args,
        &["PATH"],
        &[],
        Some(&signed_bytes),
        10_000,
    )
    .map_err(|e| GateError::AttestationFailed(format!("failed to invoke ssh-keygen: {e}")))?;
    if timed_out {
        return Err(GateError::AttestationFailed(
            "ssh-keygen -Y verify timed out".into(),
        ));
    }
    let stdout_str = String::from_utf8_lossy(&stdout_raw).trim().to_string();
    let stderr_str = String::from_utf8_lossy(&stderr_raw).trim().to_string();
    if exit_code != Some(0) {
        return Err(GateError::AttestationFailed(format!(
            "ssh-keygen signature verification failed (exit={exit_code:?}): {}",
            if stderr_str.is_empty() {
                stdout_str
            } else {
                stderr_str
            }
        )));
    }

    let signed_text = std::str::from_utf8(&signed_bytes).map_err(|e| {
        GateError::AttestationFailed(format!("signed check payload is not valid UTF-8: {e}"))
    })?;
    let parsed = parse_json(signed_text, GATE_DEPTH).map_err(|e| {
        GateError::AttestationFailed(format!("signed check payload is not valid JSON: {e}"))
    })?;
    let data = if parsed.get("api_version").is_some() || parsed.get("data").is_some() {
        require_envelope_version(&parsed)
            .map_err(|e| GateError::AttestationFailed(e.to_string()))?;
        if parsed.get("ok").and_then(JsonValue::as_bool) != Some(true) {
            return Err(GateError::AttestationFailed(
                "signed mukoz envelope has ok != true".into(),
            ));
        }
        parsed
            .get("data")
            .ok_or_else(|| GateError::AttestationFailed("signed envelope missing `data`".into()))?
    } else {
        &parsed
    };
    let admission =
        parse_check_admission(data).map_err(|e| GateError::AttestationFailed(e.to_string()))?;
    if admission != Admission::AcceptWithinScope {
        return Err(GateError::AttestationFailed(format!(
            "signed payload admission is {admission}, expected ACCEPT_WITHIN_SCOPE"
        )));
    }
    let scope = data
        .get("assessment")
        .and_then(|a| a.get("scope"))
        .ok_or_else(|| {
            GateError::AttestationFailed("signed payload missing `assessment.scope`".into())
        })?;
    let signed_artifact_digest = scope
        .get("artifact")
        .and_then(|a| a.get("digest"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            GateError::AttestationFailed("signed payload missing artifact digest".into())
        })?
        .to_string();
    let signed_target = scope
        .get("target")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| GateError::AttestationFailed("signed payload missing target".into()))?
        .to_string();
    for (field, signed, exp) in [
        ("artifact", Some(signed_artifact_digest.as_str()), expected.artifact_digest),
        ("contract", scope.get("contract_digest").and_then(JsonValue::as_str), expected.contract_digest),
        ("binding", scope.get("binding_digest").and_then(JsonValue::as_str), expected.binding_digest),
        ("suite", scope.get("suite_digest").and_then(JsonValue::as_str), expected.suite_digest),
    ] {
        if !signed.is_some_and(|s| sha256_matches(s, exp)) {
            return Err(GateError::AttestationFailed(format!(
                "signed {field} digest missing or mismatched"
            )));
        }
    }
    if expected.target.trim().is_empty() || signed_target != expected.target {
        return Err(GateError::AttestationFailed(format!(
            "signed target mismatch: signed={signed_target}, expected={}",
            expected.target
        )));
    }
    Ok(AttestationReport {
        signer_identity: req.signer_identity.clone(),
        namespace: req.namespace.clone(),
        signed_artifact_digest,
        signed_target,
        verifier_stdout: stdout_str,
    })
}

pub struct DefaultVerificationGate {
    driver: Box<dyn MukozDriver>,
}

impl DefaultVerificationGate {
    pub fn new() -> Self {
        Self::with_driver(Box::new(CliMukozDriver::from_env_or_default()))
    }

    pub fn with_driver(driver: Box<dyn MukozDriver>) -> Self {
        Self { driver }
    }
}

impl Default for DefaultVerificationGate {
    fn default() -> Self {
        Self::new()
    }
}

impl VerificationGatePort for DefaultVerificationGate {
    fn driver_name(&self) -> &str {
        self.driver.name()
    }

    fn ensure_qualified(&self, isa: &str, store: &Path) -> Result<QualificationReport, GateError> {
        let probe_json = self.driver.platform_probe(store)?;
        let qualify_json = self.driver.platform_qualify(isa, store)?;
        let qval = parse_json(&qualify_json, GATE_DEPTH)
            .map_err(|e| GateError::Protocol(format!("platform_qualify invalid JSON: {e}")))?;
        let passed = qval
            .get("passed")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        if !passed {
            return Err(GateError::NotQualified(format!(
                "mukoz platform qualify --isa {isa} did not pass"
            )));
        }
        Ok(QualificationReport {
            isa: isa.to_string(),
            passed,
            probe_json,
            qualify_json,
        })
    }

    fn verify_candidate(&self, req: &GateRequest) -> Result<GateReport, GateError> {
        if req.fail_fast {
            return Err(GateError::FailFastDisallowedForAdmission);
        }
        let driver_req = req.to_driver_request();
        let output = self.driver.check(&driver_req)?;
        let mut report = parse_gate_report(&output)?;

        if report.admission != Admission::AcceptWithinScope {
            return Err(GateError::AdmissionDenied {
                admission: report.admission,
                report: Box::new(report),
            });
        }
        if report.scope.cases_skipped > 0
            || report
                .limitations
                .iter()
                .any(|l| l.starts_with("fail_fast_skipped_"))
        {
            return Err(GateError::FailFastDisallowedForAdmission);
        }
        if let Some(lim) = report.limitations.iter().find(|l| {
            *l == "regression_cases_excluded" || l.starts_with("regression_limit_reached_")
        }) {
            return Err(GateError::Protocol(format!(
                "incomplete regression coverage forbids admission: {lim}"
            )));
        }

        if report.scope.modules.is_empty() {
            if !req.modules.is_empty() {
                return Err(GateError::Protocol(
                    "missing linked module provenance".into(),
                ));
            }
            let disk_sha = open_artifact(req, &report.scope.artifact_path)?.digest()?;
            report.disk_artifact_sha256 = Some(disk_sha.clone());
            if !sha256_matches(&disk_sha, &report.scope.artifact_digest) {
                return Err(GateError::DigestMismatch {
                    field: "artifact",
                    expected: report.scope.artifact_digest.clone(),
                    actual: disk_sha,
                    report: Box::new(report),
                });
            }
        } else {
            let suite_meta = parse_suite_metadata_impl(&req.suite)?;
            if report.scope.entry_symbol.is_none() {
                report.scope.entry_symbol = suite_meta.entry_symbol;
            }
            let mut identities = BTreeMap::new();
            let mut names = BTreeSet::new();
            for (mod_name, mod_path) in &req.modules {
                let artifact = ArtifactFile::open(mod_path).map_err(|e| {
                    GateError::Io(format!("failed to read module {}: {e}", mod_path.display()))
                })?;
                if !names.insert(mod_name)
                    || identities
                        .insert(artifact.identity, mod_name.as_str())
                        .is_some()
                {
                    return Err(GateError::Protocol(
                        "ambiguous linked module override".into(),
                    ));
                }
                let mod_sha = artifact.digest()?;
                let expected = module_digest(&report.scope, mod_name)?;
                if !sha256_matches(&mod_sha, expected) {
                    return Err(GateError::DigestMismatch {
                        field: "module",
                        expected: expected.to_owned(),
                        actual: mod_sha,
                        report: Box::new(report),
                    });
                }
            }
            if req.artifact.is_some() || !report.scope.artifact_path.is_empty() {
                let artifact = open_artifact(req, &report.scope.artifact_path)?;
                let named = identities.get(&artifact.identity).copied();
                let expected = if let Some(name) = named.filter(|_| req.artifact.is_none()) {
                    module_digest(&report.scope, name)?.to_owned()
                } else {
                    let entry = report
                        .scope
                        .entry_symbol
                        .as_deref()
                        .and_then(|s| s.split_once('.'))
                        .map(|(n, _)| n)
                        .ok_or_else(|| {
                            GateError::Protocol("linked suite has no qualified entry symbol".into())
                        })?;
                    if named.is_some_and(|name| name != entry) {
                        return Err(GateError::Protocol(
                            "entry artifact aliases a different module override".into(),
                        ));
                    }
                    module_digest(&report.scope, entry)?.to_owned()
                };
                let disk_sha = artifact.digest()?;
                report.disk_artifact_sha256 = Some(disk_sha.clone());
                if !sha256_matches(&disk_sha, &expected) {
                    return Err(GateError::DigestMismatch {
                        field: "artifact",
                        expected,
                        actual: disk_sha,
                        report: Box::new(report),
                    });
                }
            } else if req.modules.is_empty() {
                return Err(GateError::Protocol(
                    "missing linked artifact and module overrides".into(),
                ));
            }
        }

        if let Some(ref exp) = req.expected_target {
            if &report.scope.target != exp {
                return Err(GateError::TargetMismatch {
                    expected: exp.clone(),
                    actual: report.scope.target.clone(),
                    report: Box::new(report),
                });
            }
        }
        if let Some(ref exp) = req.expected_contract_digest {
            if !sha256_matches(&report.scope.contract_digest, exp) {
                return Err(GateError::DigestMismatch {
                    field: "contract",
                    expected: exp.clone(),
                    actual: report.scope.contract_digest.clone(),
                    report: Box::new(report),
                });
            }
        }
        if let Some(ref exp) = req.expected_binding_digest {
            if !sha256_matches(&report.scope.binding_digest, exp) {
                return Err(GateError::DigestMismatch {
                    field: "binding",
                    expected: exp.clone(),
                    actual: report.scope.binding_digest.clone(),
                    report: Box::new(report),
                });
            }
        }
        if let Some(ref exp) = req.expected_suite_digest {
            if !sha256_matches(&report.scope.suite_digest, exp) {
                return Err(GateError::DigestMismatch {
                    field: "suite",
                    expected: exp.clone(),
                    actual: report.scope.suite_digest.clone(),
                    report: Box::new(report),
                });
            }
        }
        // `[QN5]`: linked verification TOCTOU hardening.
        if let Some(ref exp) = req.expected_link_digest {
            let actual = report.scope.link_digest.clone().unwrap_or_default();
            if !sha256_matches(&actual, exp) {
                return Err(GateError::DigestMismatch {
                    field: "link",
                    expected: exp.clone(),
                    actual,
                    report: Box::new(report),
                });
            }
        }
        if let Some(ref exp) = req.expected_entry_symbol {
            let actual = report.scope.entry_symbol.clone().unwrap_or_default();
            if &actual != exp {
                return Err(GateError::DigestMismatch {
                    field: "entry_symbol",
                    expected: exp.clone(),
                    actual,
                    report: Box::new(report),
                });
            }
        }
        if let Some(ref att_req) = req.attestation {
            let att_report = verify_attestation_impl(att_req, (&report.scope).into())?;
            report.attestation = Some(att_report);
        }
        Ok(report)
    }

    fn diagnose_fast(&self, req: &GateRequest) -> Result<GateReport, GateError> {
        let output = self.driver.check(&req.to_driver_request())?;
        parse_gate_report(&output)
    }

    fn diagnose_counterexample(
        &self,
        id: &str,
        store: &Path,
        shrink_budget: Option<usize>,
        disasm: bool,
    ) -> Result<CounterexampleDiagnostic, GateError> {
        let show_json = self.driver.show(id, disasm, store)?;
        let shrink_json = match shrink_budget {
            Some(budget) => Some(self.driver.shrink(id, Some(budget), store)?),
            None => None,
        };
        Ok(CounterexampleDiagnostic {
            counterexample_id: id.to_string(),
            show_json,
            shrink_json,
        })
    }

    fn replay_counterexample(
        &self,
        id: &str,
        artifact: Option<&Path>,
        store: &Path,
    ) -> Result<ReplayReport, GateError> {
        let raw_json = self.driver.replay(id, artifact, store)?;
        Ok(ReplayReport {
            counterexample_id: id.to_string(),
            raw_json,
        })
    }

    fn sfi_check(&self, artifact: &Path, profile: Option<&str>) -> Result<SfiReport, GateError> {
        let raw_json = self.driver.sfi_check(artifact, profile)?;
        let parsed = parse_json(&raw_json, GATE_DEPTH)
            .map_err(|e| GateError::Protocol(format!("sfi_check invalid JSON: {e}")))?;
        let allowed = parsed
            .get("allowed")
            .and_then(JsonValue::as_bool)
            .ok_or_else(|| GateError::Protocol("sfi_check JSON missing `allowed`".into()))?;
        Ok(SfiReport {
            allowed,
            profile: parsed
                .get("profile")
                .and_then(JsonValue::as_str)
                .unwrap_or(profile.unwrap_or("aarch64-leaf-v1"))
                .to_string(),
            sha256: parsed
                .get("sha256")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_string(),
            raw_json,
        })
    }

    fn optimize_candidate(
        &self,
        suite: &Path,
        seed_artifact: &Path,
        out_path: &Path,
        budget: Option<usize>,
        store: &Path,
    ) -> Result<OptimizeReport, GateError> {
        let raw_json = self
            .driver
            .optimize(suite, seed_artifact, out_path, budget, store)?;
        let parsed = parse_json(&raw_json, GATE_DEPTH)
            .map_err(|e| GateError::Protocol(format!("optimize invalid JSON: {e}")))?;
        let resolved_out = parsed
            .get("out")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| out_path.to_path_buf());
        Ok(OptimizeReport {
            seed_bytes: parsed.get("seed_bytes").and_then(JsonValue::as_u64),
            best_bytes: parsed.get("best_bytes").and_then(JsonValue::as_u64),
            best_digest: parsed
                .get("best_digest")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
            checks_used: parsed.get("checks_used").and_then(JsonValue::as_u64),
            out_path: resolved_out,
            admission: parsed
                .get("admission")
                .and_then(JsonValue::as_str)
                .and_then(|s| s.parse().ok()),
            raw_json,
        })
    }

    fn verify_attestation(
        &self,
        req: &AttestationRequirement,
        expected: AttestationScope<'_>,
    ) -> Result<AttestationReport, GateError> {
        verify_attestation_impl(req, expected)
    }

    fn parse_suite_metadata(&self, suite_path: &Path) -> Result<SuiteMetadata, GateError> {
        parse_suite_metadata_impl(suite_path)
    }
}
