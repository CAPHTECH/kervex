//! Default zero-dependency CLI driver invoking the `mukoz` binary via `pal::proc::proc_run`.

use std::path::{Path, PathBuf};

use crate::pal::proc::{proc_run, ProcSpec};

use super::json::{parse_json, JsonValue};
use super::{Admission, DriverCheckOutput, DriverCheckRequest, GateError, MukozDriver};

const DEFAULT_TIMEOUT_MS: u64 = 60_000;
const DEFAULT_MAX_STDOUT_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_MAX_STDERR_BYTES: usize = 4 * 1024 * 1024;

/// Configuration for [`CliMukozDriver`].
#[derive(Debug, Clone)]
pub struct CliMukozConfig {
    /// Explicit path to the `mukoz` executable (overrides `$MUKOZ_BIN` / sibling / `PATH`).
    pub mukoz_bin: Option<PathBuf>,
    /// Optional explicit path to `mukoz-emu-icicle` passed via `MUKOZ_EMU`.
    pub emu_bin: Option<PathBuf>,
    /// Default timeout for non-check commands (`platform`, `show`, `shrink`, `replay`, `sfi`).
    pub default_timeout_ms: u64,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

impl Default for CliMukozConfig {
    fn default() -> Self {
        Self {
            mukoz_bin: None,
            emu_bin: None,
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
            max_stdout_bytes: DEFAULT_MAX_STDOUT_BYTES,
            max_stderr_bytes: DEFAULT_MAX_STDERR_BYTES,
        }
    }
}

/// CLI-backed [`MukozDriver`] using `pal::proc::proc_run` with a clean allowlisted environment.
#[derive(Debug, Clone)]
pub struct CliMukozDriver {
    config: CliMukozConfig,
}

impl CliMukozDriver {
    pub fn new(config: CliMukozConfig) -> Self {
        Self { config }
    }

    pub fn with_binary(mukoz_bin: impl Into<PathBuf>) -> Self {
        Self {
            config: CliMukozConfig {
                mukoz_bin: Some(mukoz_bin.into()),
                ..CliMukozConfig::default()
            },
        }
    }

    pub fn from_env_or_default() -> Self {
        Self::new(CliMukozConfig::default())
    }

    pub fn config(&self) -> &CliMukozConfig {
        &self.config
    }

    /// Resolve the `mukoz` executable path using deterministic precedence:
    /// 1. Explicit `config.mukoz_bin`
    /// 2. `$MUKOZ_BIN`
    /// 3. Sibling workspace build (`../mukoz/target/{release,debug}/mukoz`)
    /// 4. `mukoz` on `$PATH`
    pub fn resolve_binary(&self) -> Result<PathBuf, GateError> {
        if let Some(ref explicit) = self.config.mukoz_bin {
            if explicit.is_file() {
                return Ok(explicit.clone());
            }
            if explicit.components().count() == 1 {
                if let Some(found) = find_in_path(&explicit.to_string_lossy()) {
                    return Ok(found);
                }
            }
            return Err(GateError::BinaryNotFound(format!(
                "configured mukoz binary not found: {}",
                explicit.display()
            )));
        }

        if let Ok(env_bin) = std::env::var("MUKOZ_BIN") {
            let trimmed = env_bin.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.is_file() {
                    return Ok(p);
                }
                if p.components().count() == 1 {
                    if let Some(found) = find_in_path(trimmed) {
                        return Ok(found);
                    }
                }
                return Err(GateError::BinaryNotFound(format!(
                    "MUKOZ_BIN points to missing binary: {trimmed}"
                )));
            }
        }

        for candidate in sibling_mukoz_candidates() {
            if candidate.is_file() {
                return Ok(candidate);
            }
        }

        if let Some(found) = find_in_path("mukoz") {
            return Ok(found);
        }

        Err(GateError::BinaryNotFound(
            "could not locate `mukoz` binary (set MUKOZ_BIN, pass --mukoz, build ../mukoz, or add to PATH)"
                .to_string(),
        ))
    }

    fn run_mukoz(
        &self,
        op: &'static str,
        args: Vec<String>,
        timeout_ms: u64,
    ) -> Result<(Option<i32>, String, String), GateError> {
        let bin = self.resolve_binary()?;
        let effective_timeout = if timeout_ms > 0 {
            timeout_ms
        } else {
            self.config.default_timeout_ms
        };

        let mut spec = ProcSpec::new(bin.to_string_lossy().into_owned())
            .args(args)
            .env_allowlist(["PATH", "MUKOZ_EMU"])
            .timeout_ms(effective_timeout)
            .max_stdout_bytes(self.config.max_stdout_bytes)
            .max_stderr_bytes(self.config.max_stderr_bytes);

        if let Some(ref emu) = self.config.emu_bin {
            spec = spec.env("MUKOZ_EMU", emu.to_string_lossy().into_owned());
        }

        let res = proc_run(&spec).map_err(GateError::Pal)?;
        if res.timed_out {
            return Err(GateError::Timeout {
                op,
                timeout_ms: effective_timeout,
            });
        }

        let stdout = String::from_utf8(res.stdout).map_err(|e| {
            GateError::Protocol(format!("{op}: mukoz stdout is not valid UTF-8: {e}"))
        })?;
        let stderr = String::from_utf8_lossy(&res.stderr).trim().to_string();

        Ok((res.exit_code, stdout, stderr))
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

        let env = parse_json(trimmed).map_err(|e| {
            GateError::Protocol(format!(
                "{op}: failed to parse mukoz JSON envelope: {e} (stderr={stderr})"
            ))
        })?;

        if let Some(ver) = env.get("api_version").and_then(JsonValue::as_str) {
            if ver != "mukoz/1" {
                return Err(GateError::Protocol(format!(
                    "{op}: unsupported mukoz api_version `{ver}` (expected `mukoz/1`)"
                )));
            }
        }

        let ok = env.get("ok").and_then(JsonValue::as_bool).ok_or_else(|| {
            GateError::Protocol(format!("{op}: mukoz envelope missing boolean `ok` field"))
        })?;

        if !ok {
            let (code, message) = extract_envelope_error(&env, exit_code, stderr);
            return Err(GateError::DriverError {
                op,
                code,
                message,
                exit_code,
            });
        }

        let data = env.get("data").cloned().ok_or_else(|| {
            GateError::Protocol(format!("{op}: mukoz envelope missing `data` field"))
        })?;
        Ok(data)
    }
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
        let (exit_code, stdout, stderr) = self.run_mukoz("platform_probe", args, 0)?;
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
        let (exit_code, stdout, stderr) = self.run_mukoz("platform_qualify", args, 0)?;
        let data = self.parse_envelope("platform_qualify", exit_code, &stdout, &stderr)?;
        // `mukoz platform qualify` returns 0 on passed == true and 1 on passed == false.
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
            args.push(format!("{}={}", name, path.to_string_lossy()));
        }
        if req.fail_fast {
            args.push("--fail-fast".to_string());
        }

        let (exit_code, stdout, stderr) = self.run_mukoz("check", args, req.timeout_ms)?;
        let data = self.parse_envelope("check", exit_code, &stdout, &stderr)?;

        let admission_str = data
            .get("assessment")
            .and_then(|a| a.get("admission"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                GateError::Protocol("check: missing `data.assessment.admission`".to_string())
            })?;
        let admission: Admission = admission_str.parse().map_err(|_| {
            GateError::Protocol(format!("check: unknown admission `{admission_str}`"))
        })?;

        // Fail closed if `--gate` exit code disagrees with JSON admission verdict.
        let expected_exit = admission.gate_exit_code();
        if exit_code != Some(expected_exit) {
            return Err(GateError::Protocol(format!(
                "check: --gate exit code {exit_code:?} disagrees with admission {admission} (expected {expected_exit})"
            )));
        }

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
        let (exit_code, stdout, stderr) = self.run_mukoz("show", args, 0)?;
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
        let (exit_code, stdout, stderr) = self.run_mukoz("shrink", args, 0)?;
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
        let (exit_code, stdout, stderr) = self.run_mukoz("replay", args, 0)?;
        let data = self.parse_envelope("replay", exit_code, &stdout, &stderr)?;
        Ok(data.to_json_string())
    }

    fn sfi_check(&self, artifact: &Path, profile: Option<&str>) -> Result<String, GateError> {
        let mut args = vec![
            "sfi".to_string(),
            "check".to_string(),
            artifact.to_string_lossy().into_owned(),
        ];
        if let Some(p) = profile {
            args.push("--profile".to_string());
            args.push(p.to_string());
        }
        let (exit_code, stdout, stderr) = self.run_mukoz("sfi_check", args, 0)?;
        let data = self.parse_envelope("sfi_check", exit_code, &stdout, &stderr)?;
        // `mukoz sfi check` returns 0 when allowed == true and 1 when violations exist.
        if !matches!(exit_code, Some(0) | Some(1)) {
            return Err(GateError::DriverError {
                op: "sfi_check",
                code: exit_code_to_default_code(exit_code).to_string(),
                message: format!("unexpected exit code {exit_code:?}"),
                exit_code,
            });
        }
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
            "--artifact".to_string(),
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
        let (exit_code, stdout, stderr) = self.run_mukoz("optimize", args, 0)?;
        let data = self.parse_envelope("optimize", exit_code, &stdout, &stderr)?;
        if exit_code != Some(0) {
            return Err(GateError::DriverError {
                op: "optimize",
                code: exit_code_to_default_code(exit_code).to_string(),
                message: format!("unexpected exit code {exit_code:?}"),
                exit_code,
            });
        }
        Ok(data.to_json_string())
    }
}

fn exit_code_to_default_code(exit_code: Option<i32>) -> &'static str {
    match exit_code {
        Some(2) => "LOAD_OR_USAGE_ERROR",
        Some(3) => "INTERNAL_ERROR",
        Some(4) => "STORE_ERROR",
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
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| exit_code_to_default_code(exit_code))
            .to_string();
        let message = first
            .get("message")
            .and_then(JsonValue::as_str)
            .unwrap_or(stderr)
            .to_string();
        return (code, message);
    }

    (
        exit_code_to_default_code(exit_code).to_string(),
        if stderr.is_empty() {
            format!("mukoz returned ok=false (exit={exit_code:?})")
        } else {
            stderr.to_string()
        },
    )
}

fn sibling_mukoz_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join("mukoz"));
        }
    }
    if let Some(manifest_dir) = option_env!("CARGO_MANIFEST_DIR") {
        let root = PathBuf::from(manifest_dir);
        if let Some(parent) = root.parent() {
            out.push(parent.join("mukoz/target/release/mukoz"));
            out.push(parent.join("mukoz/target/debug/mukoz"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(parent) = cwd.parent() {
            out.push(parent.join("mukoz/target/release/mukoz"));
            out.push(parent.join("mukoz/target/debug/mukoz"));
        }
    }
    out.push(crate::paths::resolve_home(None).join("bin/mukoz"));
    out
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}
