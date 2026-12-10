//! Optional operator cryptographic attestation verification using
//! `ssh-keygen -Y verify -n mukoz-attestation` (per `docs/VERIFICATION.md` and `mukoz` docs/08 §8.8).

use std::path::{Path, PathBuf};

use crate::pal::proc::{proc_run, ProcSpec};

use crate::json::{parse_json, JsonValue, GATE_DEPTH};
use super::{
    parse_check_admission, require_envelope_version, sha256_matches, Admission, GateError,
    ScopeInfo,
};

pub const DEFAULT_ATTESTATION_NAMESPACE: &str = "mukoz-attestation";

/// Operator attestation verification inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationRequirement {
    ssh_keygen: Option<PathBuf>,
    /// Detached signature produced by `ssh-keygen -Y sign -n mukoz-attestation`.
    pub signature_path: PathBuf,
    /// OpenSSH `allowed_signers` file mapping signer identities to trusted public keys.
    pub allowed_signers_path: PathBuf,
    /// Expected principal identity in `allowed_signers` (e.g. `owner@kervex`).
    pub signer_identity: String,
    /// The check JSON payload whose exact bytes were signed.
    pub signed_check_json_path: PathBuf,
    /// Signature namespace (default: `"mukoz-attestation"`).
    pub namespace: String,
}

impl AttestationRequirement {
    pub fn new(
        signature_path: impl Into<PathBuf>,
        allowed_signers_path: impl Into<PathBuf>,
        signer_identity: impl Into<String>,
        signed_check_json_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            ssh_keygen: None,
            signature_path: signature_path.into(),
            allowed_signers_path: allowed_signers_path.into(),
            signer_identity: signer_identity.into(),
            signed_check_json_path: signed_check_json_path.into(),
            namespace: DEFAULT_ATTESTATION_NAMESPACE.to_string(),
        }
    }

    /// Select the executable at admission; later verification launches this path.
    pub fn admit_tool(&mut self) -> Result<(), GateError> {
        if self.ssh_keygen.is_none() {
            self.ssh_keygen = Some(crate::paths::require_tool("ssh-keygen")
                .map_err(GateError::AttestationFailed)?);
        }
        Ok(())
    }

    pub fn namespace(mut self, ns: impl Into<String>) -> Self {
        self.namespace = ns.into();
        self
    }
}

/// Verified operator attestation summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationReport {
    pub signer_identity: String,
    pub namespace: String,
    pub signed_artifact_digest: String,
    pub signed_target: String,
    pub verifier_stdout: String,
}

/// The provenance that must agree between signed and current check data.
#[derive(Debug, Clone, Copy)]
pub struct AttestationScope<'a> {
    pub artifact_digest: &'a str,
    pub target: &'a str,
    pub contract_digest: &'a str,
    pub binding_digest: &'a str,
    pub suite_digest: &'a str,
}

impl<'a> From<&'a ScopeInfo> for AttestationScope<'a> {
    fn from(scope: &'a ScopeInfo) -> Self {
        Self {
            artifact_digest: &scope.artifact_digest,
            target: &scope.target,
            contract_digest: &scope.contract_digest,
            binding_digest: &scope.binding_digest,
            suite_digest: &scope.suite_digest,
        }
    }
}

fn check_file_exists(path: &Path, label: &str) -> Result<(), GateError> {
    if !path.is_file() {
        return Err(GateError::AttestationFailed(format!(
            "{label} not found: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Verify an OpenSSH `ssh-keygen -Y verify` signature over a `mukoz check` JSON payload
/// and confirm that the signed payload asserts `ACCEPT_WITHIN_SCOPE` for the exact
/// expected artifact, target, contract, binding, and suite.
pub fn verify_attestation(
    req: &AttestationRequirement,
    expected: AttestationScope<'_>,
) -> Result<AttestationReport, GateError> {
    if req.signer_identity.trim().is_empty() {
        return Err(GateError::AttestationFailed(
            "signer_identity must not be empty".to_string(),
        ));
    }
    if req.namespace.trim().is_empty() {
        return Err(GateError::AttestationFailed(
            "attestation namespace must not be empty".to_string(),
        ));
    }

    check_file_exists(&req.signature_path, "signature file")?;
    check_file_exists(&req.allowed_signers_path, "allowed_signers file")?;
    check_file_exists(&req.signed_check_json_path, "signed check JSON file")?;

    let signed_bytes = super::read_regular_file(&req.signed_check_json_path).map_err(|e| {
        GateError::AttestationFailed(format!(
            "failed to read signed check JSON {}: {e}",
            req.signed_check_json_path.display()
        ))
    })?;

    let mut admitted = req.clone();
    admitted.admit_tool()?;
    let spec = ProcSpec::new(admitted.ssh_keygen.expect("attestation tool was admitted"))
        .args([
            "-Y",
            "verify",
            "-f",
            &req.allowed_signers_path.to_string_lossy(),
            "-I",
            &req.signer_identity,
            "-n",
            &req.namespace,
            "-s",
            &req.signature_path.to_string_lossy(),
        ])
        .env_allowlist(["PATH"])
        .stdin_data(signed_bytes.clone())
        .timeout_ms(10_000)
        .max_stdout_bytes(64 * 1024)
        .max_stderr_bytes(64 * 1024);

    let res = proc_run(&spec).map_err(|e| {
        GateError::AttestationFailed(format!("failed to invoke ssh-keygen -Y verify: {e}"))
    })?;

    if res.timed_out {
        return Err(GateError::AttestationFailed(
            "ssh-keygen -Y verify timed out".to_string(),
        ));
    }

    let stdout_str = String::from_utf8_lossy(&res.stdout).trim().to_string();
    let stderr_str = String::from_utf8_lossy(&res.stderr).trim().to_string();

    if res.exit_code != Some(0) {
        return Err(GateError::AttestationFailed(format!(
            "ssh-keygen signature verification failed (exit={:?}): {}",
            res.exit_code,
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

    let data = extract_check_data(&parsed)?;

    let admission =
        parse_check_admission(data).map_err(|err| GateError::AttestationFailed(err.to_string()))?;
    if admission != Admission::AcceptWithinScope {
        return Err(GateError::AttestationFailed(format!(
            "signed payload admission is {admission}, expected ACCEPT_WITHIN_SCOPE"
        )));
    }

    let scope = data
        .get("assessment")
        .and_then(|assessment| assessment.get("scope"))
        .ok_or_else(|| {
            GateError::AttestationFailed("signed payload missing `assessment.scope`".to_string())
        })?;

    let signed_artifact_digest = scope
        .get("artifact")
        .and_then(|a| a.get("digest"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            GateError::AttestationFailed(
                "signed payload missing `assessment.scope.artifact.digest`".to_string(),
            )
        })?
        .to_string();

    let signed_target = scope
        .get("target")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            GateError::AttestationFailed(
                "signed payload missing `assessment.scope.target`".to_string(),
            )
        })?
        .to_string();

    for (field, signed, expected) in [
        (
            "artifact",
            Some(signed_artifact_digest.as_str()),
            expected.artifact_digest,
        ),
        (
            "contract",
            scope.get("contract_digest").and_then(JsonValue::as_str),
            expected.contract_digest,
        ),
        (
            "binding",
            scope.get("binding_digest").and_then(JsonValue::as_str),
            expected.binding_digest,
        ),
        (
            "suite",
            scope.get("suite_digest").and_then(JsonValue::as_str),
            expected.suite_digest,
        ),
    ] {
        if !signed.is_some_and(|signed| sha256_matches(signed, expected)) {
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

fn extract_check_data(root: &JsonValue) -> Result<&JsonValue, GateError> {
    if root.get("api_version").is_some() || root.get("data").is_some() {
        require_envelope_version(root)
            .map_err(|err| GateError::AttestationFailed(err.to_string()))?;
        let ok = root.get("ok").and_then(JsonValue::as_bool).unwrap_or(false);
        if !ok {
            return Err(GateError::AttestationFailed(
                "signed mukoz envelope has ok != true".to_string(),
            ));
        }
        root.get("data").ok_or_else(|| {
            GateError::AttestationFailed("signed mukoz envelope missing `data`".to_string())
        })
    } else {
        Ok(root)
    }
}
