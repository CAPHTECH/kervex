//! Optional operator cryptographic attestation verification using
//! `ssh-keygen -Y verify -n mukoz-attestation` (per `docs/VERIFICATION.md` and `mukoz` docs/08 §8.8).

use std::path::{Path, PathBuf};

use crate::pal::proc::{proc_run, ProcSpec};

use super::json::{parse_json, JsonValue};
use super::{Admission, GateError};

pub const DEFAULT_ATTESTATION_NAMESPACE: &str = "mukoz-attestation";

/// Operator attestation verification inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationRequirement {
    /// Detached signature produced by `ssh-keygen -Y sign -n mukoz-attestation`.
    pub signature_path: PathBuf,
    /// OpenSSH `allowed_signers` file mapping signer identities to trusted public keys.
    pub allowed_signers_path: PathBuf,
    /// Expected principal identity in `allowed_signers` (e.g. `owner@kervex`).
    pub signer_identity: String,
    /// Exact `mukoz check --gate` JSON bytes that were signed.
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
            signature_path: signature_path.into(),
            allowed_signers_path: allowed_signers_path.into(),
            signer_identity: signer_identity.into(),
            signed_check_json_path: signed_check_json_path.into(),
            namespace: DEFAULT_ATTESTATION_NAMESPACE.to_string(),
        }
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
/// `expected_artifact_digest` and `expected_target`.
pub fn verify_attestation(
    req: &AttestationRequirement,
    expected_artifact_digest: &str,
    expected_target: &str,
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

    let signed_bytes = std::fs::read(&req.signed_check_json_path).map_err(|e| {
        GateError::AttestationFailed(format!(
            "failed to read signed check JSON {}: {e}",
            req.signed_check_json_path.display()
        ))
    })?;

    let spec = ProcSpec::new("ssh-keygen")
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
    let parsed = parse_json(signed_text).map_err(|e| {
        GateError::AttestationFailed(format!("signed check payload is not valid JSON: {e}"))
    })?;

    let data = extract_check_data(&parsed)?;

    let assessment = data.get("assessment").ok_or_else(|| {
        GateError::AttestationFailed("signed payload missing `assessment` object".to_string())
    })?;
    let admission_str = assessment
        .get("admission")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            GateError::AttestationFailed(
                "signed payload missing `assessment.admission`".to_string(),
            )
        })?;
    let admission: Admission = admission_str.parse().map_err(|_| {
        GateError::AttestationFailed(format!(
            "signed payload has unrecognized admission `{admission_str}`"
        ))
    })?;
    if admission != Admission::AcceptWithinScope {
        return Err(GateError::AttestationFailed(format!(
            "signed payload admission is {admission}, expected ACCEPT_WITHIN_SCOPE"
        )));
    }

    let scope = assessment.get("scope").ok_or_else(|| {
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

    if signed_artifact_digest != expected_artifact_digest {
        return Err(GateError::AttestationFailed(format!(
            "signed artifact digest mismatch: signed={signed_artifact_digest}, expected={expected_artifact_digest}"
        )));
    }
    if !expected_target.is_empty() && signed_target != expected_target {
        return Err(GateError::AttestationFailed(format!(
            "signed target mismatch: signed={signed_target}, expected={expected_target}"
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
