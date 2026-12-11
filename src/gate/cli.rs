//! Default zero-dependency CLI driver invoking the `mukoz` binary via `pal::proc::proc_run`.

#[cfg(test)]
use crate::pal::TestCommandExt;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use crate::paths::{executable_on_path, executable_path, resolve_executable};

use crate::pal::proc::{proc_run, ProcSpec};

use crate::json::{parse_json, JsonValue, GATE_DEPTH};
use super::{
    parse_check_admission, parse_consistency, require_envelope_version, Consistency,
    DriverCheckOutput, DriverCheckRequest, GateError, MukozDriver,
};

const DEFAULT_TIMEOUT_MS: u64 = 60_000;
/// mukoz stops `consistency` solving at 120 s and ends at most one case's encoding later;
/// the rest covers loading and planning, as for a check.
const CONSISTENCY_TIMEOUT_MS: u64 = 180_000;
const DEFAULT_MAX_STDOUT_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_MAX_STDERR_BYTES: usize = 4 * 1024 * 1024;

/// Configuration for [`CliMukozDriver`].
#[derive(Debug, Clone)]
pub struct CliMukozConfig {
    /// Explicit `mukoz` executable name or path (overrides environment and discovery).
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

    pub fn has_explicit_binary(&self) -> bool {
        self.config.mukoz_bin.is_some() || std::env::var_os("MUKOZ_BIN").is_some_and(|v| !v.is_empty())
    }

    /// Admit the verifier without running it and pin the resolved executable for operation time.
    pub fn admit(mut self) -> Result<Self, GateError> {
        self.config.mukoz_bin = Some(self.resolve_binary()?);
        Ok(self)
    }

    /// Resolve the absolute `mukoz` executable path using deterministic precedence:
    /// 1. Explicit `config.mukoz_bin`
    /// 2. `$MUKOZ_BIN`
    /// 3. `mukoz` on `$PATH`, then `~/bin`, then executable-adjacent
    ///
    /// Explicit selections without a slash are looked up only in PATH. A
    /// selection containing a slash (including `./`) names just that path.
    pub fn resolve_binary(&self) -> Result<PathBuf, GateError> {
        if let Some(ref explicit) = self.config.mukoz_bin {
            return resolve_executable(explicit).ok_or_else(|| {
                GateError::BinaryNotFound(format!(
                    "configured mukoz binary not found or not executable: {}",
                    explicit.display()
                ))
            });
        }

        if let Some(env_bin) = std::env::var_os("MUKOZ_BIN").filter(|value| !value.is_empty()) {
            return resolve_executable(Path::new(&env_bin)).ok_or_else(|| {
                GateError::BinaryNotFound(format!(
                    "MUKOZ_BIN binary not found or not executable: {}",
                    Path::new(&env_bin).display()
                ))
            });
        }

        discover_binary("mukoz").ok_or_else(|| {
            GateError::BinaryNotFound(
                "could not locate `mukoz` binary (set MUKOZ_BIN, pass --mukoz, or add to PATH)"
                    .into(),
            )
        })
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

        let mut spec = ProcSpec::new(bin)
            .args(args)
            .env_allowlist(["PATH", "MUKOZ_EMU", "MUKOZ_SAT_SOLVER", "MUKOZ_DRAT_CHECKER"])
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

        let env = parse_json(trimmed, GATE_DEPTH).map_err(|e| {
            GateError::Protocol(format!(
                "{op}: failed to parse mukoz JSON envelope: {e} (stderr={stderr})"
            ))
        })?;

        require_envelope_version(&env)?;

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

        let admission = parse_check_admission(&data)?;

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
        validate_diagnostic_id("show", id)?;
        let mut args = vec![
            "show".to_string(),
            "--store".to_string(),
            store.to_string_lossy().into_owned(),
        ];
        if disasm {
            args.push("--disasm".to_string());
        }
        args.push(id.to_string());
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
        validate_diagnostic_id("shrink", counterexample_id)?;
        let mut args = vec![
            "shrink".to_string(),
            "--store".to_string(),
            store.to_string_lossy().into_owned(),
        ];
        if let Some(b) = budget {
            args.push("--budget".to_string());
            args.push(b.to_string());
        }
        args.push(counterexample_id.to_string());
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
        validate_diagnostic_id("replay", counterexample_id)?;
        let mut args = vec![
            "replay".to_string(),
            "--store".to_string(),
            store.to_string_lossy().into_owned(),
        ];
        if let Some(art) = artifact {
            args.push("--artifact".to_string());
            args.push(art.to_string_lossy().into_owned());
        }
        args.push(counterexample_id.to_string());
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

    fn consistency(&self, suite: &Path, store: &Path) -> Result<Consistency, GateError> {
        let args = vec![
            "consistency".to_string(),
            suite.to_string_lossy().into_owned(),
            "--store".to_string(),
            store.to_string_lossy().into_owned(),
            "--gate".to_string(),
        ];
        let (exit_code, stdout, stderr) =
            self.run_mukoz("consistency", args, CONSISTENCY_TIMEOUT_MS)?;
        let data = self.parse_envelope("consistency", exit_code, &stdout, &stderr)?;
        let verdict = parse_consistency(&data)?;
        let expected_exit = match verdict {
            Consistency::NoContradictionFound => 0,
            Consistency::Undecided(_) => 10,
            Consistency::Contradiction(_) => 11,
        };
        if exit_code != Some(expected_exit) {
            return Err(GateError::Protocol(format!(
                "consistency: --gate exit code {exit_code:?} disagrees with its verdict (expected {expected_exit})"
            )));
        }
        Ok(verdict)
    }
}

fn validate_diagnostic_id(op: &'static str, id: &str) -> Result<(), GateError> {
    if id.is_empty()
        || id.starts_with('-')
        || id.bytes().any(|b| b == 0 || b.is_ascii_whitespace())
    {
        return Err(GateError::Protocol(format!(
            "{op}: invalid diagnostic id '{id}' (must be non-empty, not start with '-', and contain no whitespace/NUL)"
        )));
    }
    Ok(())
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

/// Look for a verifier executable in PATH, home/bin, then beside the installed
/// Kervex executable. Returns an absolute path without resolving symlinks.
pub fn discover_binary(binary: &str) -> Option<PathBuf> {
    executable_on_path(OsStr::new(binary))
        .or_else(|| {
            std::env::var_os("HOME")
                .and_then(|home| executable_path(&PathBuf::from(home).join("bin").join(binary)))
        })
        .or_else(|| executable_path(&crate::paths::installed_exe_dir()?.join(binary)))
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn path_verifier_precedes_development_candidates() {
        if let Some(expected) = std::env::var_os("KERVEX_TEST_EXPECTED_MUKOZ") {
            assert_eq!(
                CliMukozDriver::from_env_or_default()
                    .resolve_binary()
                    .unwrap(),
                PathBuf::from(&expected)
            );
            assert_eq!(
                CliMukozDriver::with_binary(&expected)
                    .resolve_binary()
                    .unwrap(),
                PathBuf::from(&expected)
            );
            assert!(matches!(
                CliMukozDriver::with_binary("local-only").resolve_binary(),
                Err(GateError::BinaryNotFound(_))
            ));
            assert!(matches!(
                CliMukozDriver::with_binary("./mukoz").resolve_binary(),
                Err(GateError::BinaryNotFound(_))
            ));
            assert!(matches!(
                CliMukozDriver::with_binary(Path::new(&expected).join(".")).resolve_binary(),
                Err(GateError::BinaryNotFound(_))
            ));
            return;
        }
        let dir = super::super::tests::temp_dir("discovery");
        let cwd = dir.join("work");
        let bin = dir.join("path-bin");
        std::fs::create_dir(&cwd).unwrap();
        std::fs::create_dir(&bin).unwrap();
        let development = dir.join("mukoz/target/release");
        std::fs::create_dir_all(&development).unwrap();
        let non_executable = dir.join("non-executable");
        std::fs::create_dir(&non_executable).unwrap();
        std::fs::write(non_executable.join("mukoz"), []).unwrap();
        for path in [bin.join("mukoz"), cwd.join("local-only"), development.join("mukoz")] {
            std::fs::write(&path, []).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "gate::cli::tests::path_verifier_precedes_development_candidates",
            ])
            .current_dir(cwd)
            .env_remove("MUKOZ_BIN")
            .env("PATH", std::env::join_paths([non_executable, bin.clone()]).unwrap())
            .env("HOME", &dir)
            .env("KERVEX_TEST_EXPECTED_MUKOZ", bin.join("mukoz"))
            .status_guarded()
            .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        assert!(status.success());
    }

    #[test]
    fn diagnostic_ids_reject_option_like_values_and_pass_valid_ids() {
        let dir = super::super::tests::temp_dir("diagnostic_argv");
        let verifier = dir.join("mock-verifier");
        std::fs::write(
            &verifier,
            r#"#!/bin/sh
last=""
for arg in "$@"; do
  [ "$arg" = "--" ] && exit 2
  last="$arg"
done
[ "$last" = "cex-001" ] || exit 2
printf '%s\n' '{"api_version":"mukoz/1","ok":true,"data":{}}'
"#,
        )
        .unwrap();
        std::fs::set_permissions(&verifier, std::fs::Permissions::from_mode(0o700)).unwrap();
        let driver = CliMukozDriver::with_binary(verifier);

        for invalid in ["", "-h", "--help", "cex 1", "cex\n1"] {
            assert!(matches!(
                driver.show(invalid, true, &dir),
                Err(GateError::Protocol(_))
            ));
            assert!(matches!(
                driver.shrink(invalid, Some(1), &dir),
                Err(GateError::Protocol(_))
            ));
            assert!(matches!(
                driver.replay(invalid, Some(Path::new("fixture.bin")), &dir),
                Err(GateError::Protocol(_))
            ));
        }

        assert!(driver.show("cex-001", true, &dir).is_ok());
        assert!(driver.shrink("cex-001", Some(1), &dir).is_ok());
        assert!(driver
            .replay("cex-001", Some(Path::new("fixture.bin")), &dir)
            .is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn consistency_parses_verdicts_and_refuses_a_disagreeing_exit_code() {
        let dir = super::super::tests::temp_dir("consistency");
        let calls = std::cell::Cell::new(0);
        // A new file per call: rewriting an executable that just ran can fail with ETXTBSY.
        let run = |exit: i32, data: &str| {
            calls.set(calls.get() + 1);
            let verifier = dir.join(format!("mock-verifier-{}", calls.get()));
            std::fs::write(&verifier, format!(
                "#!/bin/sh\n[ \"$1 $3 $5\" = \"consistency --store --gate\" ] || exit 2\nprintf '%s\\n' '{{\"api_version\":\"mukoz/1\",\"ok\":true,\"data\":{data}}}'\nexit {exit}\n"
            )).unwrap();
            std::fs::set_permissions(&verifier, std::fs::Permissions::from_mode(0o700)).unwrap();
            CliMukozDriver::with_binary(&verifier).consistency(Path::new("suite.toml"), &dir)
        };
        let contradiction = r#"{"schema":"mukoz.consistency/1","verdict":"CONTRADICTION","conflict":{"case_id":"bnd-1","values":{"input.cp":"0x1f1e6"},"core":[{"property":"c/a","residual":"(result.w == bv64(0x1))","abstracted":false},{"property":"c/b","residual":"(result.w == bv64(0x2))","abstracted":false}],"certificate":{"checker":{"program":"/bin/xiryu-kernel","result":"VERIFIED (UNSAT)"}}}}"#;
        assert_eq!(
            run(11, contradiction),
            Ok(Consistency::Contradiction(super::super::Contradiction {
                case_id: "bnd-1".into(),
                values: vec![("input.cp".into(), "0x1f1e6".into())],
                core: [("c/a", "(result.w == bv64(0x1))"), ("c/b", "(result.w == bv64(0x2))")]
                    .map(|(p, r)| super::super::CoreClaim { property: p.into(), residual: r.into() })
                    .into(),
                checker: "xiryu-kernel: VERIFIED (UNSAT)".into(),
            }))
        );
        assert!(matches!(run(0, contradiction), Err(GateError::Protocol(_))));
        let rejected = contradiction.replace("VERIFIED (UNSAT)", "REJECTED");
        assert!(matches!(run(11, &rejected), Err(GateError::Protocol(_))), "an unaccepted proof is no contradiction");
        let other_schema = contradiction.replace("mukoz.consistency/1", "mukoz.consistency/2");
        assert!(matches!(run(11, &other_schema), Err(GateError::Protocol(_))));
        let undecided = r#"{"schema":"mukoz.consistency/1","verdict":"UNDECIDED","conflict":null,"undecided":[{"reason":"CHECKER_UNAVAILABLE","message":"m1"},{"case_id":"c2","reason":"TIME_LIMIT","message":"m2"}]}"#;
        assert_eq!(
            run(10, undecided),
            Ok(Consistency::Undecided("CHECKER_UNAVAILABLE: m1; TIME_LIMIT: m2".into()))
        );
        let none = r#"{"schema":"mukoz.consistency/1","verdict":"NO_CONTRADICTION_FOUND"}"#;
        assert_eq!(run(0, none), Ok(Consistency::NoContradictionFound));
        assert!(matches!(run(10, none), Err(GateError::Protocol(_))));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cli_rejects_unversioned_envelope() {
        let driver = CliMukozDriver::from_env_or_default();
        for envelope in [
            r#"{"ok":true,"data":{}}"#,
            r#"{"ok":true,"api_version":null,"data":{}}"#,
        ] {
            assert!(matches!(
                driver.parse_envelope("check", Some(0), envelope, ""),
                Err(GateError::Protocol(_))
            ));
        }
    }
}
