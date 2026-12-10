//! Optional in-process `mukoz::api` driver for Kervex (ADR-29).
//!
//! Lives in an excluded companion crate (`crates/kervex-mukoz-api/`) so root `kervex`
//! remains 100% standalone with zero external dependencies and no path reference to
//! `../mukoz`. Calls `mukoz::api::*` directly inside the Trusted Core process, reusing
//! `mukoz`'s persistent `mukoz-emu-icicle` worker child for sub-millisecond warm checks
//! and sharing gate admission rules with [`kervex::gate::CliMukozDriver`].
//! In-process checks require an explicitly unbounded request (`timeout_ms = 0`).

use std::path::{Path, PathBuf};

use kervex::gate::{
    check_data_admission, cli::discover_binary, DriverCheckOutput, DriverCheckRequest, GateError,
    MukozDriver, VerificationGate,
};

/// Configuration for [`InProcessMukozDriver`].
#[derive(Debug, Clone, Default)]
pub struct InProcessMukozConfig {
    /// Optional required emulator path; must agree with externally set `MUKOZ_EMU`.
    pub emu_bin: Option<PathBuf>,
}

/// In-process [`MukozDriver`] calling `mukoz::api::*` directly.
#[derive(Debug, Clone)]
pub struct InProcessMukozDriver {
    config: InProcessMukozConfig,
}

impl InProcessMukozDriver {
    pub fn new(config: InProcessMukozConfig) -> Self {
        Self { config }
    }

    pub fn with_emu_bin(emu_bin: impl Into<PathBuf>) -> Self {
        Self {
            config: InProcessMukozConfig {
                emu_bin: Some(emu_bin.into()),
            },
        }
    }

    /// Select the emulator from `$MUKOZ_EMU`, PATH, home/bin or beside the executable.
    /// An auto-discovered selection must still be set in `$MUKOZ_EMU` by the operator.
    pub fn from_env_or_default() -> Self {
        let emu_bin = std::env::var_os("MUKOZ_EMU")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| discover_binary("mukoz-emu-icicle"));
        Self {
            config: InProcessMukozConfig { emu_bin },
        }
    }

    pub fn config(&self) -> &InProcessMukozConfig {
        &self.config
    }

    fn ensure_emu_configured(&self) -> Result<(), GateError> {
        let configured = std::env::var_os("MUKOZ_EMU").map(PathBuf::from);
        if let Some(emu) = &self.config.emu_bin {
            if !emu.is_file() || configured.as_deref() != Some(emu.as_path()) {
                return Err(GateError::BinaryNotFound(format!(
                    "set MUKOZ_EMU to the configured emulator file {} before starting the process",
                    emu.display()
                )));
            }
        }
        if !configured.is_some_and(|path| path.is_file()) {
            return Err(GateError::BinaryNotFound(
                "MUKOZ_EMU must point to an emulator file".into(),
            ));
        }
        Ok(())
    }
}

/// Construct a [`VerificationGate`] backed by [`InProcessMukozDriver`].
pub fn inproc_gate(config: InProcessMukozConfig) -> VerificationGate {
    VerificationGate::from_driver(InProcessMukozDriver::new(config))
}

/// Construct a [`VerificationGate`] backed by [`InProcessMukozDriver::from_env_or_default`].
pub fn inproc_gate_from_env_or_default() -> VerificationGate {
    VerificationGate::from_driver(InProcessMukozDriver::from_env_or_default())
}

impl MukozDriver for InProcessMukozDriver {
    fn name(&self) -> &str {
        "inproc-mukoz-api"
    }

    fn platform_probe(&self, store: &Path) -> Result<String, GateError> {
        self.ensure_emu_configured()?;
        let val =
            mukoz::api::platform_probe(store).map_err(|e| map_api_error("platform_probe", e))?;
        serialize_value("platform_probe", &val)
    }

    fn platform_qualify(&self, isa: &str, store: &Path) -> Result<String, GateError> {
        self.ensure_emu_configured()?;
        let val = mukoz::api::platform_qualify(isa, store)
            .map_err(|e| map_api_error("platform_qualify", e))?;
        serialize_value("platform_qualify", &val)
    }

    fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
        if req.timeout_ms != 0 {
            return Err(GateError::DriverError {
                op: "check",
                code: "UNSUPPORTED_FEATURE".into(),
                message:
                    "the in-process API cannot enforce a timeout; use the CLI for bounded checks"
                        .into(),
                exit_code: None,
            });
        }
        self.ensure_emu_configured()?;
        let modules: Vec<(&str, &Path)> = req
            .modules
            .iter()
            .map(|(name, path)| (name.as_str(), path.as_path()))
            .collect();
        let opts = mukoz::api::CheckOptions {
            policy: req.policy.as_deref(),
            modules,
            fail_fast: req.fail_fast,
        };
        let val =
            mukoz::api::check_with_options(&req.suite, req.artifact.as_deref(), &req.store, &opts)
                .map_err(|e| map_api_error("check", e))?;

        let data_json = serialize_value("check", &val)?;
        let admission = check_data_admission(&data_json)?;
        Ok(DriverCheckOutput {
            exit_code: Some(admission.gate_exit_code()),
            raw_stdout: data_json.clone(),
            data_json,
        })
    }

    fn show(&self, id: &str, disasm: bool, store: &Path) -> Result<String, GateError> {
        self.ensure_emu_configured()?;
        let val =
            mukoz::api::show(id, None, disasm, store).map_err(|e| map_api_error("show", e))?;
        serialize_value("show", &val)
    }

    fn shrink(
        &self,
        counterexample_id: &str,
        budget: Option<usize>,
        store: &Path,
    ) -> Result<String, GateError> {
        self.ensure_emu_configured()?;
        let val = mukoz::api::shrink(counterexample_id, budget, store)
            .map_err(|e| map_api_error("shrink", e))?;
        serialize_value("shrink", &val)
    }

    fn replay(
        &self,
        counterexample_id: &str,
        artifact: Option<&Path>,
        store: &Path,
    ) -> Result<String, GateError> {
        self.ensure_emu_configured()?;
        let val = mukoz::api::replay(counterexample_id, artifact, store)
            .map_err(|e| map_api_error("replay", e))?;
        serialize_value("replay", &val)
    }

    fn sfi_check(&self, artifact: &Path, profile: Option<&str>) -> Result<String, GateError> {
        let val =
            mukoz::api::sfi_check(artifact, profile).map_err(|e| map_api_error("sfi_check", e))?;
        serialize_value("sfi_check", &val)
    }

    fn optimize(
        &self,
        suite: &Path,
        seed_artifact: &Path,
        out_path: &Path,
        budget: Option<usize>,
        store: &Path,
    ) -> Result<String, GateError> {
        self.ensure_emu_configured()?;
        let val = mukoz::api::optimize(suite, seed_artifact, budget, Some(out_path), store)
            .map_err(|e| map_api_error("optimize", e))?;
        serialize_value("optimize", &val)
    }
}

fn serialize_value(op: &'static str, val: &serde_json::Value) -> Result<String, GateError> {
    serde_json::to_string(val)
        .map_err(|e| GateError::Protocol(format!("{op}: failed to serialize mukoz value: {e}")))
}

fn extract_error_code(msg: &str) -> String {
    let head = msg.split(':').next().unwrap_or("");
    if !head.is_empty() && head.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
        head.to_string()
    } else {
        "INPUT_ERROR".to_string()
    }
}

fn map_api_error(op: &'static str, err: impl std::fmt::Display) -> GateError {
    let message = format!("{err:#}");
    let code = extract_error_code(&message);
    GateError::DriverError {
        op,
        code,
        message,
        exit_code: Some(2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_finite_timeout_before_api() {
        let driver = InProcessMukozDriver::new(InProcessMukozConfig::default());
        let req = DriverCheckRequest::new("unused-suite", "unused-store").timeout_ms(1);
        assert!(
            matches!(driver.check(&req), Err(GateError::DriverError { code, .. }) if code == "UNSUPPORTED_FEATURE")
        );
    }

    #[test]
    fn rejects_invalid_emu_without_changing_environment() {
        let before = std::env::var_os("MUKOZ_EMU");
        let driver = InProcessMukozDriver::with_emu_bin("");
        assert!(matches!(
            driver.ensure_emu_configured(),
            Err(GateError::BinaryNotFound(_))
        ));
        assert_eq!(std::env::var_os("MUKOZ_EMU"), before);
    }
}
