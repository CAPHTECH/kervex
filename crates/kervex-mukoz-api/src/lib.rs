//! Optional in-process `mukoz::api` driver for Kervex (ADR-29).
//!
//! Lives in an excluded companion crate (`crates/kervex-mukoz-api/`) so root `kervex`
//! remains 100% standalone with zero external dependencies and no path reference to
//! `../mukoz`. Calls `mukoz::api::*` directly inside the Trusted Core process, reusing
//! `mukoz`'s persistent `mukoz-emu-icicle` worker child for sub-millisecond warm checks
//! while preserving exact parity with [`kervex::gate::CliMukozDriver`].

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use kervex::gate::{
    Admission, DriverCheckOutput, DriverCheckRequest, GateError, MukozDriver, VerificationGate,
};

static EMU_ENV_LOCK: Mutex<()> = Mutex::new(());

/// Configuration for [`InProcessMukozDriver`].
#[derive(Debug, Clone, Default)]
pub struct InProcessMukozConfig {
    /// Optional explicit path to `mukoz-emu-icicle` set into `MUKOZ_EMU` before calling `mukoz::api`.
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

    /// Build a driver using `$MUKOZ_EMU` if set, or auto-discovering a sibling
    /// `mukoz/target/{release,debug}/mukoz-emu-icicle`.
    pub fn from_env_or_sibling() -> Self {
        let emu_bin = std::env::var_os("MUKOZ_EMU")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(find_sibling_emu);
        Self {
            config: InProcessMukozConfig { emu_bin },
        }
    }

    pub fn config(&self) -> &InProcessMukozConfig {
        &self.config
    }

    fn ensure_emu_configured(&self) {
        let Some(ref emu) = self.config.emu_bin else {
            return;
        };
        let _guard = EMU_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let needs_set = match std::env::var_os("MUKOZ_EMU") {
            Some(existing) if !existing.is_empty() => Path::new(&existing) != emu.as_path(),
            _ => true,
        };
        if needs_set && emu.is_file() {
            std::env::set_var("MUKOZ_EMU", emu);
        }
    }
}

/// Construct a [`VerificationGate`] backed by [`InProcessMukozDriver`].
pub fn inproc_gate(config: InProcessMukozConfig) -> VerificationGate {
    VerificationGate::from_driver(InProcessMukozDriver::new(config))
}

/// Construct a [`VerificationGate`] backed by [`InProcessMukozDriver::from_env_or_sibling`].
pub fn inproc_gate_from_env_or_sibling() -> VerificationGate {
    VerificationGate::from_driver(InProcessMukozDriver::from_env_or_sibling())
}

impl MukozDriver for InProcessMukozDriver {
    fn name(&self) -> &str {
        "inproc-mukoz-api"
    }

    fn platform_probe(&self, store: &Path) -> Result<String, GateError> {
        self.ensure_emu_configured();
        let val = mukoz::api::platform_probe(store)
            .map_err(|e| map_api_error("platform_probe", e))?;
        serialize_value("platform_probe", &val)
    }

    fn platform_qualify(&self, isa: &str, store: &Path) -> Result<String, GateError> {
        self.ensure_emu_configured();
        let val = mukoz::api::platform_qualify(isa, store)
            .map_err(|e| map_api_error("platform_qualify", e))?;
        serialize_value("platform_qualify", &val)
    }

    fn check(&self, req: &DriverCheckRequest) -> Result<DriverCheckOutput, GateError> {
        self.ensure_emu_configured();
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
        let val = mukoz::api::check_with_options(
            &req.suite,
            req.artifact.as_deref(),
            &req.store,
            &opts,
        )
        .map_err(|e| map_api_error("check", e))?;

        let admission_str = val
            .get("assessment")
            .and_then(|a| a.get("admission"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                GateError::Protocol("check: mukoz::api output missing assessment.admission".into())
            })?;
        let admission: Admission = admission_str.parse().map_err(|_| {
            GateError::Protocol(format!("check: unknown admission `{admission_str}`"))
        })?;

        let data_json = serialize_value("check", &val)?;
        Ok(DriverCheckOutput {
            exit_code: Some(admission.gate_exit_code()),
            raw_stdout: data_json.clone(),
            data_json,
        })
    }

    fn show(&self, id: &str, disasm: bool, store: &Path) -> Result<String, GateError> {
        self.ensure_emu_configured();
        let val = mukoz::api::show(id, None, disasm, store)
            .map_err(|e| map_api_error("show", e))?;
        serialize_value("show", &val)
    }

    fn shrink(
        &self,
        counterexample_id: &str,
        budget: Option<usize>,
        store: &Path,
    ) -> Result<String, GateError> {
        self.ensure_emu_configured();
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
        self.ensure_emu_configured();
        let val = mukoz::api::replay(counterexample_id, artifact, store)
            .map_err(|e| map_api_error("replay", e))?;
        serialize_value("replay", &val)
    }

    fn sfi_check(&self, artifact: &Path, profile: Option<&str>) -> Result<String, GateError> {
        let val = mukoz::api::sfi_check(artifact, profile)
            .map_err(|e| map_api_error("sfi_check", e))?;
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
        self.ensure_emu_configured();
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

fn find_sibling_emu() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(manifest_dir) = option_env!("CARGO_MANIFEST_DIR") {
        let crate_dir = PathBuf::from(manifest_dir);
        // crates/kervex-mukoz-api -> crates -> kervex -> workspace parent
        if let Some(workspace_parent) = crate_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        {
            candidates.push(workspace_parent.join("mukoz/target/release/mukoz-emu-icicle"));
            candidates.push(workspace_parent.join("mukoz/target/debug/mukoz-emu-icicle"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(parent) = cwd.parent() {
            candidates.push(parent.join("mukoz/target/release/mukoz-emu-icicle"));
            candidates.push(parent.join("mukoz/target/debug/mukoz-emu-icicle"));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}
