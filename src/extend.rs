//! Monotonic append-only Feature Growth (`/extend`) for Kervex peripheral slots.
//!
//! Unlike `/evolve-core` (which modifies Rust Core sources across Twin Core A/B)
//! and `/rewrite` (which optimizes/repairs an existing frozen contract), `/extend`
//! grows new ordinary application capabilities inside peripheral slots by:
//!
//! 1. Copying the target slot into an isolated staging directory.
//! 2. Monotonically appending new `[[ensures]]` clauses to `contract.toml` and new
//!    boundary test cases to `suite.*.toml` while strictly preserving existing
//!    bytes as a prefix (never removing or weakening prior guarantees).
//! 3. Synthesizing updated raw machine code via the active `AgentBackend` and
//!    running fail-closed `mukoz check --gate` verification on BOTH the linked
//!    assembly (`[monitors]`) and any standalone leaf suite (`sfi_profile`).
//! 4. Copy-on-Write materializing the Seed slot into `<home>/slots/` (preserving
//!    Seed `slots/` unchanged) and atomically committing verified changes.

use crate::agent::AgentBackend;
use crate::core::TrustedCore;
use crate::gate::{
    parse_suite_metadata, read_regular_file, read_regular_text, GateRequest, VerificationGate,
};
use crate::journal::sha256_hex;
use crate::json::{extract_object, parse_json, JsonValue};
use crate::linked::parse_link_manifest;
use crate::loop_host::CatalogSlot;
use crate::overlay::{copy_slot_dir_exclusive, materialize_slot_cow, preferred_suite, SlotOrigin};
use crate::pal;
use crate::paths::validate_slot_write;
use crate::regression::edit_suite_regression;
use crate::rewrite::{RewriteConfig, RewriteOutcome, SelfRewritingLoop};
use crate::toml::{decode_toml_string, is_key_byte, toml_assignments};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// One append-only `[[ensures]]` clause proposed for `contract.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractEnsureSpec {
    pub id: String,
    pub expr: String,
}

/// Declarative specification for a monotonic append-only feature extension.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FeatureExtensionSpec {
    pub module_name: Option<String>,
    pub root_ensures: Vec<ContractEnsureSpec>,
    pub module_ensures: Vec<ContractEnsureSpec>,
    pub root_suite_values: BTreeMap<String, Vec<String>>,
    pub module_suite_values: BTreeMap<String, Vec<String>>,
}

impl FeatureExtensionSpec {
    pub fn is_empty(&self) -> bool {
        self.root_ensures.is_empty()
            && self.module_ensures.is_empty()
            && self.root_suite_values.values().all(Vec::is_empty)
            && self.module_suite_values.values().all(Vec::is_empty)
    }
}

/// Errors returned by [`parse_feature_extension_spec`] and [`execute_slot_extension`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendError {
    EmptyProposal,
    InvalidProposal(String),
    DuplicateEnsureId(String),
    InvalidEnsure(String),
    MonotonicityViolation(String),
    Rewrite(String),
    Overlay(String),
    Io(String),
}

impl fmt::Display for ExtendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExtendError::EmptyProposal => write!(
                f,
                "feature extension proposal contains no new ensures or test cases"
            ),
            ExtendError::InvalidProposal(msg) => write!(f, "invalid extension proposal: {msg}"),
            ExtendError::DuplicateEnsureId(id) => {
                write!(f, "duplicate [[ensures]] id '{id}' violates monotonicity")
            }
            ExtendError::InvalidEnsure(msg) => write!(f, "invalid [[ensures]] clause: {msg}"),
            ExtendError::MonotonicityViolation(msg) => {
                write!(f, "monotonicity violation: {msg}")
            }
            ExtendError::Rewrite(msg) => write!(f, "verification/synthesis failed: {msg}"),
            ExtendError::Overlay(msg) => write!(f, "user layer overlay error: {msg}"),
            ExtendError::Io(msg) => write!(f, "extension I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ExtendError {}

/// Successful outcome of verifying and committing a peripheral slot extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendOutcome {
    pub slot_id: String,
    pub module_name: Option<String>,
    pub added_ensures: usize,
    pub added_suite_values: usize,
    pub artifact_sha256: String,
    pub iterations_used: usize,
    pub user_slot_dir: PathBuf,
    pub artifact_bytes: Vec<u8>,
}

/// Request parameters for executing an isolated-stage, fail-closed slot extension.
pub struct ExtendRequest<'a> {
    pub slot: &'a CatalogSlot,
    pub host_pal_id: &'a str,
    pub default_target_triple: &'a str,
    pub backend: &'a dyn AgentBackend,
    pub gate: &'a VerificationGate,
    pub store_dir: &'a Path,
    pub work_dir: &'a Path,
    pub seed_dir: Option<&'a Path>,
    pub writable_slots_dir: &'a Path,
    pub objective: &'a str,
    pub max_iterations: usize,
}

fn validate_ensure_spec(spec: &ContractEnsureSpec) -> Result<(), ExtendError> {
    let id = spec.id.trim();
    if id.is_empty() || !id.bytes().all(is_key_byte) {
        return Err(ExtendError::InvalidEnsure(format!(
            "invalid ensure id '{}': must match [A-Za-z0-9_-]+",
            spec.id
        )));
    }
    let expr = spec.expr.trim();
    if expr.is_empty() || expr.contains('\n') || expr.contains('\r') || expr.contains('\0') {
        return Err(ExtendError::InvalidEnsure(format!(
            "invalid ensure expr for '{id}'"
        )));
    }
    Ok(())
}

fn format_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Extract all declared `[[ensures]]` IDs from a `mukoz.contract/1` TOML document.
pub fn extract_contract_ensure_ids(contract_toml: &str) -> Result<BTreeSet<String>, ExtendError> {
    let assignments = toml_assignments(contract_toml)
        .map_err(|e| ExtendError::Io(format!("malformed contract.toml: {e}")))?;
    let mut ids = BTreeSet::new();
    for entry in assignments {
        if entry.path.len() == 2 && entry.path[0] == "ensures" && entry.path[1] == "id" {
            let decoded = decode_toml_string(entry.value)
                .map_err(|e| ExtendError::Io(format!("invalid ensures id literal: {e}")))?;
            ids.insert(decoded);
        }
    }
    Ok(ids)
}

/// Monotonically append new `[[ensures]]` clauses to `contract_path`, preserving
/// the exact original file bytes as a strict prefix and failing closed on duplicate IDs.
pub fn append_contract_ensures(
    contract_path: &Path,
    ensures: &[ContractEnsureSpec],
) -> Result<usize, ExtendError> {
    if ensures.is_empty() {
        return Ok(0);
    }
    let orig = read_regular_text(contract_path).map_err(|e| {
        ExtendError::Io(format!(
            "failed to read {}: {e}",
            contract_path.display()
        ))
    })?;
    let mut existing = extract_contract_ensure_ids(&orig)?;

    let mut batch_seen = BTreeSet::new();
    for item in ensures {
        validate_ensure_spec(item)?;
        let id = item.id.trim();
        if existing.contains(id) || !batch_seen.insert(id.to_string()) {
            return Err(ExtendError::DuplicateEnsureId(id.to_string()));
        }
        existing.insert(id.to_string());
    }

    let mut updated = orig.clone();
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    for item in ensures {
        let id = item.id.trim();
        let expr = item.expr.trim();
        updated.push_str("\n[[ensures]]\n");
        updated.push_str(&format!("id = {}\n", format_toml_basic_string(id)));
        updated.push_str(&format!("expr = {}\n", format_toml_basic_string(expr)));
    }

    if !updated.as_bytes().starts_with(orig.as_bytes()) {
        return Err(ExtendError::MonotonicityViolation(format!(
            "updated contract '{}' failed prefix preservation check",
            contract_path.display()
        )));
    }

    pal::fs::atomic_write(contract_path, updated.as_bytes())
        .map_err(|e| ExtendError::Io(format!("failed to write {}: {e}", contract_path.display())))?;
    Ok(ensures.len())
}

/// Monotonically append new values to `[generate.vars.<name>]` in `suite_path`
/// without altering or removing any existing test vectors or regressions.
pub fn append_suite_values_monotonic(
    suite_path: &Path,
    values: &BTreeMap<String, Vec<String>>,
) -> Result<usize, ExtendError> {
    if values.values().all(Vec::is_empty) {
        return Ok(0);
    }
    let mut text = read_regular_text(suite_path).map_err(|e| {
        ExtendError::Io(format!("failed to read {}: {e}", suite_path.display()))
    })?;
    let mut added = 0usize;
    for (var, vals) in values {
        for val in vals {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (appended, _) = edit_suite_regression(&mut text, suite_path, var, trimmed)
                .map_err(|e| ExtendError::InvalidProposal(format!("invalid suite value: {e}")))?;
            if appended {
                added += 1;
            }
        }
    }
    if added > 0 {
        pal::fs::atomic_write(suite_path, text.as_bytes()).map_err(|e| {
            ExtendError::Io(format!("failed to write {}: {e}", suite_path.display()))
        })?;
    }
    Ok(added)
}

fn parse_ensures_array(val: Option<&JsonValue>, field: &str) -> Result<Vec<ContractEnsureSpec>, ExtendError> {
    let Some(arr_val) = val else {
        return Ok(Vec::new());
    };
    let arr = arr_val
        .as_array()
        .ok_or_else(|| ExtendError::InvalidProposal(format!("'{field}' must be an array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item.as_object().ok_or_else(|| {
            ExtendError::InvalidProposal(format!("each entry in '{field}' must be an object"))
        })?;
        let id = obj
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| ExtendError::InvalidProposal(format!("missing string 'id' in '{field}'")))?
            .trim()
            .to_string();
        let expr = obj
            .get("expr")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| ExtendError::InvalidProposal(format!("missing string 'expr' in '{field}'")))?
            .trim()
            .to_string();
        let spec = ContractEnsureSpec { id, expr };
        validate_ensure_spec(&spec)?;
        out.push(spec);
    }
    Ok(out)
}

fn parse_suite_values_map(
    val: Option<&JsonValue>,
    field: &str,
) -> Result<BTreeMap<String, Vec<String>>, ExtendError> {
    let Some(map_val) = val else {
        return Ok(BTreeMap::new());
    };
    let obj = map_val
        .as_object()
        .ok_or_else(|| ExtendError::InvalidProposal(format!("'{field}' must be an object")))?;
    let mut out = BTreeMap::new();
    for (var, list_val) in obj {
        if var.is_empty() || !var.bytes().all(is_key_byte) {
            return Err(ExtendError::InvalidProposal(format!(
                "invalid variable name '{var}' in '{field}'"
            )));
        }
        let arr = list_val.as_array().ok_or_else(|| {
            ExtendError::InvalidProposal(format!("'{field}.{var}' must be an array of strings"))
        })?;
        let mut items = Vec::with_capacity(arr.len());
        for entry in arr {
            let s = entry.as_str().ok_or_else(|| {
                ExtendError::InvalidProposal(format!("'{field}.{var}' entries must be strings"))
            })?;
            items.push(s.to_string());
        }
        out.insert(var.clone(), items);
    }
    Ok(out)
}

fn merge_suite_values(
    dst: &mut BTreeMap<String, Vec<String>>,
    src: BTreeMap<String, Vec<String>>,
) {
    for (k, v) in src {
        dst.entry(k).or_default().extend(v);
    }
}

/// Parse a `KERVEX_EXTEND: { ... }` (or fenced JSON) extension proposal returned
/// by an [`AgentBackend`].
pub fn parse_feature_extension_spec(raw: &str) -> Result<FeatureExtensionSpec, ExtendError> {
    let slice = extract_object(raw, "KERVEX_EXTEND:")
        .ok_or_else(|| ExtendError::InvalidProposal("missing KERVEX_EXTEND JSON object".into()))?;
    let val = parse_json(slice, 64)
        .map_err(|e| ExtendError::InvalidProposal(format!("malformed KERVEX_EXTEND JSON: {e}")))?;
    let obj = val
        .as_object()
        .ok_or_else(|| ExtendError::InvalidProposal("KERVEX_EXTEND must be a JSON object".into()))?;

    let module_name = obj
        .get("module")
        .or_else(|| obj.get("module_name"))
        .and_then(JsonValue::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut root_ensures = parse_ensures_array(obj.get("root_ensures"), "root_ensures")?;
    let mut module_ensures = parse_ensures_array(obj.get("module_ensures"), "module_ensures")?;
    let generic_ensures = parse_ensures_array(obj.get("ensures"), "ensures")?;
    if !generic_ensures.is_empty() {
        if module_name.is_some() {
            module_ensures.extend(generic_ensures);
        } else {
            root_ensures.extend(generic_ensures);
        }
    }

    let mut root_suite_values =
        parse_suite_values_map(obj.get("root_suite_values"), "root_suite_values")?;
    let mut module_suite_values =
        parse_suite_values_map(obj.get("module_suite_values"), "module_suite_values")?;
    let generic_values = parse_suite_values_map(obj.get("suite_values"), "suite_values")?;
    if !generic_values.is_empty() {
        if module_name.is_some() {
            merge_suite_values(&mut module_suite_values, generic_values);
        } else {
            merge_suite_values(&mut root_suite_values, generic_values);
        }
    }

    let spec = FeatureExtensionSpec {
        module_name,
        root_ensures,
        module_ensures,
        root_suite_values,
        module_suite_values,
    };
    if spec.is_empty() {
        return Err(ExtendError::EmptyProposal);
    }
    Ok(spec)
}

/// Build an isolated prompt asking an [`AgentBackend`] to propose append-only
/// contract guarantees and test inputs (`KERVEX_EXTEND: { ... }`) for `goal`.
pub fn build_extension_proposal_prompt(
    slot: &CatalogSlot,
    module_name: Option<&str>,
    goal: &str,
) -> String {
    let mut out = String::new();
    out.push_str(
        "Propose a STRICTLY MONOTONIC, APPEND-ONLY feature extension for a Kervex peripheral slot.\n\
         Existing [[ensures]] clauses and suite test vectors MUST NOT be edited or deleted.\n\
         Respond with a single KERVEX_EXTEND JSON object containing ONLY new clauses/vectors.\n\n",
    );
    out.push_str(&format!("Slot: {}\nGoal: {}\n", slot.slot_id, goal));
    if let Some(m) = module_name {
        out.push_str(&format!("Target module: {m}\n"));
    }
    if let Some(ref cp) = slot.contract_path {
        if let Ok(text) = read_regular_text(cp) {
            out.push_str("\n[Root contract.toml]\n");
            out.push_str(&text);
            out.push('\n');
        }
    }
    if let Ok(text) = read_regular_text(&slot.suite_path) {
        out.push_str("\n[Root suite.toml]\n");
        out.push_str(&text);
        out.push('\n');
    }
    if let (Some(ref lp), Some(m)) = (&slot.link_path, module_name) {
        if let Ok(manifest) = parse_link_manifest(lp) {
            let prefix = format!("{m}.");
            if let Some((_, mon_suite)) = manifest
                .monitors
                .iter()
                .find(|(sym, _)| sym.starts_with(&prefix))
            {
                if let Ok(mon_meta) = parse_suite_metadata(mon_suite) {
                    if let Some(ref mcp) = mon_meta.contract {
                        if let Ok(text) = read_regular_text(mcp) {
                            out.push_str(&format!("\n[Module '{m}' contract.toml]\n{text}\n"));
                        }
                    }
                }
                if let Ok(text) = read_regular_text(mon_suite) {
                    out.push_str(&format!("\n[Module '{m}' suite.toml]\n{text}\n"));
                }
            }
        }
    }
    out.push_str(
        "\nReturn JSON schema:\n\
         KERVEX_EXTEND: {\"module\":\"<optional module>\",\"root_ensures\":[{\"id\":\"...\",\"expr\":\"...\"}],\"module_ensures\":[{\"id\":\"...\",\"expr\":\"...\"}],\"root_suite_values\":{\"src\":[\"<hex>\"]},\"module_suite_values\":{\"op\":[\"9\"]}}\n",
    );
    out
}

fn host_suite_filenames() -> [&'static str; 3] {
    ["suite.aarch64.toml", "suite.x86_64.toml", "suite.toml"]
}

fn ensure_within_dir(root: &Path, target: &Path) -> Result<(), ExtendError> {
    let canon_root = std::fs::canonicalize(root)
        .map_err(|e| ExtendError::Io(format!("failed to canonicalize {}: {e}", root.display())))?;
    let canon_target = std::fs::canonicalize(target).map_err(|e| {
        ExtendError::Io(format!("failed to canonicalize {}: {e}", target.display()))
    })?;
    if !canon_target.starts_with(&canon_root) {
        return Err(ExtendError::InvalidProposal(format!(
            "path '{}' escapes slot directory '{}'",
            canon_target.display(),
            canon_root.display()
        )));
    }
    Ok(())
}

fn rel_inside(base: &Path, full: &Path) -> Result<PathBuf, ExtendError> {
    let canon_base = std::fs::canonicalize(base)
        .map_err(|e| ExtendError::Io(format!("failed to canonicalize {}: {e}", base.display())))?;
    let canon_full = std::fs::canonicalize(full)
        .map_err(|e| ExtendError::Io(format!("failed to canonicalize {}: {e}", full.display())))?;
    canon_full
        .strip_prefix(&canon_base)
        .map(Path::to_path_buf)
        .map_err(|_| {
            ExtendError::Io(format!(
                "internal path '{}' not under '{}'",
                canon_full.display(),
                canon_base.display()
            ))
        })
}

fn append_values_to_matching_suites(
    slot_dir: &Path,
    values: &BTreeMap<String, Vec<String>>,
    modified: &mut Vec<PathBuf>,
    stage_root: &Path,
) -> Result<usize, ExtendError> {
    let mut added = 0usize;
    for fname in host_suite_filenames() {
        let candidate = slot_dir.join(fname);
        if candidate.is_file() {
            ensure_within_dir(stage_root, &candidate)?;
            let count = append_suite_values_monotonic(&candidate, values)?;
            added += count;
            if count > 0 {
                modified.push(rel_inside(stage_root, &candidate)?);
            }
        }
    }
    Ok(added)
}

/// Execute an isolated, monotonic, fail-closed feature extension against `req.slot`:
/// stages in `work_dir`, applies append-only edits, synthesizes raw machine code,
/// verifies via `mukoz check --gate`, and only on `ACCEPT_WITHIN_SCOPE` commits
/// Copy-on-Write into `req.writable_slots_dir`.
pub fn execute_slot_extension(
    req: &ExtendRequest<'_>,
    spec: &FeatureExtensionSpec,
) -> Result<ExtendOutcome, ExtendError> {
    if spec.is_empty() {
        return Err(ExtendError::EmptyProposal);
    }

    let src_slot_dir = req.slot.suite_path.parent().ok_or_else(|| {
        ExtendError::Io(format!(
            "slot '{}' suite '{}' has no parent directory",
            req.slot.slot_id,
            req.slot.suite_path.display()
        ))
    })?;
    let dir_name = src_slot_dir.file_name().ok_or_else(|| {
        ExtendError::Io(format!(
            "slot directory '{}' has no basename",
            src_slot_dir.display()
        ))
    })?;

    std::fs::create_dir_all(req.work_dir)
        .map_err(|e| ExtendError::Io(format!("failed to create work_dir: {e}")))?;

    let stage_parent = req.work_dir.join("extend_stage");
    if stage_parent.exists() {
        std::fs::remove_dir_all(&stage_parent)
            .map_err(|e| ExtendError::Io(format!("failed to clean stage dir: {e}")))?;
    }
    std::fs::create_dir_all(&stage_parent)
        .map_err(|e| ExtendError::Io(format!("failed to create stage dir: {e}")))?;

    let stage_slot = stage_parent.join(dir_name);
    copy_slot_dir_exclusive(src_slot_dir, &stage_slot).map_err(ExtendError::Io)?;

    let staged_suite_name = preferred_suite(req.host_pal_id);
    let staged_suite_path = if stage_slot.join(staged_suite_name).is_file() {
        stage_slot.join(staged_suite_name)
    } else {
        stage_slot.join("suite.toml")
    };
    let staged_meta = parse_suite_metadata(&staged_suite_path)
        .map_err(|e| ExtendError::Io(format!("failed to parse staged suite: {e}")))?;

    let mut modified_rel_paths: Vec<PathBuf> = Vec::new();
    let mut added_ensures = 0usize;
    let mut added_values = 0usize;

    if !spec.root_ensures.is_empty() {
        let Some(ref root_contract) = staged_meta.contract else {
            return Err(ExtendError::InvalidProposal(format!(
                "slot '{}' has no root contract.toml",
                req.slot.slot_id
            )));
        };
        ensure_within_dir(&stage_slot, root_contract)?;
        added_ensures += append_contract_ensures(root_contract, &spec.root_ensures)?;
        modified_rel_paths.push(rel_inside(&stage_slot, root_contract)?);
    }
    added_values += append_values_to_matching_suites(
        &stage_slot,
        &spec.root_suite_values,
        &mut modified_rel_paths,
        &stage_slot,
    )?;

    let (target_module, artifact_bytes, artifact_sha256, iterations_used, artifact_rel_dest) =
        if let Some(ref stage_link_path) = staged_meta.link_path {
            let manifest = parse_link_manifest(stage_link_path)
                .map_err(|e| ExtendError::Io(format!("failed to parse staged link.toml: {e}")))?;
            let chosen_module = spec
                .module_name
                .clone()
                .or_else(|| {
                    manifest
                        .modules
                        .iter()
                        .rev()
                        .find(|m| !m.name.eq_ignore_ascii_case("main"))
                        .map(|m| m.name.clone())
                })
                .or_else(|| manifest.modules.first().map(|m| m.name.clone()))
                .ok_or_else(|| {
                    ExtendError::InvalidProposal("linked manifest declares no modules".into())
                })?;

            let module_spec = manifest
                .modules
                .iter()
                .find(|m| m.name == chosen_module)
                .ok_or_else(|| {
                    ExtendError::InvalidProposal(format!(
                        "unknown module '{chosen_module}' in linked slot '{}'",
                        req.slot.slot_id
                    ))
                })?;
            ensure_within_dir(&stage_slot, &module_spec.path)?;
            let mod_artifact_rel = rel_inside(&stage_slot, &module_spec.path)?;

            let prefix = format!("{chosen_module}.");
            let monitor_suite = manifest
                .monitors
                .iter()
                .find(|(sym, _)| sym.starts_with(&prefix))
                .map(|(_, path)| path.clone());

            if (!spec.module_ensures.is_empty()
                || !spec.module_suite_values.values().all(Vec::is_empty))
                && monitor_suite.is_none()
            {
                return Err(ExtendError::InvalidProposal(format!(
                    "module '{chosen_module}' has no [monitors] suite for module-level extension"
                )));
            }

            let mut host_monitored_suite: Option<PathBuf> = None;
            if let Some(ref mon_suite_path) = monitor_suite {
                ensure_within_dir(&stage_slot, mon_suite_path)?;
                let mon_dir = mon_suite_path.parent().unwrap_or(&stage_slot);
                let mon_meta = parse_suite_metadata(mon_suite_path).map_err(|e| {
                    ExtendError::Io(format!("failed to parse monitor suite: {e}"))
                })?;
                if !spec.module_ensures.is_empty() {
                    let Some(ref mon_contract) = mon_meta.contract else {
                        return Err(ExtendError::InvalidProposal(format!(
                            "monitor suite for '{chosen_module}' has no contract.toml"
                        )));
                    };
                    ensure_within_dir(&stage_slot, mon_contract)?;
                    added_ensures += append_contract_ensures(mon_contract, &spec.module_ensures)?;
                    modified_rel_paths.push(rel_inside(&stage_slot, mon_contract)?);
                }
                added_values += append_values_to_matching_suites(
                    mon_dir,
                    &spec.module_suite_values,
                    &mut modified_rel_paths,
                    &stage_slot,
                )?;
                host_monitored_suite = Some(mon_suite_path.clone());
            }

            let rw_work = req.work_dir.join("extend_rw");
            let mut rw_cfg = RewriteConfig::new(
                &req.slot.slot_id,
                &staged_suite_path,
                req.store_dir,
                &rw_work,
                req.objective,
            )
            .module_name(&chosen_module)
            .max_iterations(req.max_iterations)
            .enable_optimize(false);
            if let Some(ref cp) = staged_meta.contract {
                rw_cfg = rw_cfg.contract_path(cp);
            }
            if let Some(ref bp) = staged_meta.binding {
                rw_cfg = rw_cfg.binding_path(bp);
            }

            let outcome = SelfRewritingLoop::run_module(req.backend, req.gate, &rw_cfg)
                .map_err(|e| ExtendError::Rewrite(e.to_string()))?;

            if let Some(mon_suite) = host_monitored_suite {
                let mon_req = GateRequest::new(&mon_suite, req.store_dir)
                    .artifact(&outcome.artifact_path);
                req.gate
                    .verify_candidate(&mon_req)
                    .map_err(|e| ExtendError::Rewrite(format!("monitored module gate failed: {e}")))?;
            }

            pal::fs::atomic_write(&module_spec.path, &outcome.artifact_bytes)
                .map_err(|e| ExtendError::Io(format!("failed to update staged module bin: {e}")))?;

            (
                Some(chosen_module),
                outcome.artifact_bytes,
                outcome.artifact_sha256,
                outcome.iterations_used,
                Some(mod_artifact_rel),
            )
        } else {
            let scratch_dir = req.work_dir.join("extend_scratch_core");
            if scratch_dir.exists() {
                let _ = std::fs::remove_dir_all(&scratch_dir);
            }
            let scratch_core = TrustedCore::new(&scratch_dir)
                .map_err(|e| ExtendError::Io(format!("failed to create scratch core: {e}")))?;
            scratch_core
                .register_slot(&req.slot.slot_id)
                .map_err(|e| ExtendError::Io(format!("failed to register scratch slot: {e}")))?;

            let rw_work = req.work_dir.join("extend_rw");
            let mut rw_cfg = RewriteConfig::new(
                &req.slot.slot_id,
                &staged_suite_path,
                req.store_dir,
                &rw_work,
                req.objective,
            )
            .max_iterations(req.max_iterations)
            .expected_target(req.default_target_triple)
            .enable_optimize(false);
            if let Some(ref cp) = staged_meta.contract {
                rw_cfg = rw_cfg.contract_path(cp);
            }
            if let Some(ref bp) = staged_meta.binding {
                rw_cfg = rw_cfg.binding_path(bp);
            }

            let RewriteOutcome::Promoted {
                iterations_used,
                artifact_path,
                ..
            } = SelfRewritingLoop::run(&scratch_core, req.backend, req.gate, &rw_cfg)
                .map_err(|e| ExtendError::Rewrite(e.to_string()))?;

            let bytes = read_regular_file(&artifact_path)
                .map_err(|e| ExtendError::Io(format!("failed to read verified artifact: {e}")))?;
            let sha = sha256_hex(&bytes);
            let rel_art = match staged_meta.artifact_path {
                Some(ref dest_art) if ensure_within_dir(&stage_slot, dest_art).is_ok() => {
                    pal::fs::atomic_write(dest_art, &bytes).map_err(|e| {
                        ExtendError::Io(format!("failed to stage artifact bytes: {e}"))
                    })?;
                    Some(rel_inside(&stage_slot, dest_art)?)
                }
                _ => None,
            };
            (None, bytes, sha, iterations_used, rel_art)
        };

    // Gate succeeded! Materialize User Layer (if Seed) and commit atomically.
    let dest_slot_dir = req.writable_slots_dir.join(dir_name);
    validate_slot_write(req.seed_dir, req.writable_slots_dir, &dest_slot_dir)
        .map_err(ExtendError::Overlay)?;

    if req.seed_dir.is_some()
        && req.slot.origin == SlotOrigin::Seed
        && !dest_slot_dir.exists()
    {
        materialize_slot_cow(
            src_slot_dir,
            req.writable_slots_dir,
            preferred_suite(req.host_pal_id),
            req.slot.contract_path.as_deref(),
        )
        .map_err(ExtendError::Overlay)?;
    } else if !dest_slot_dir.exists() {
        std::fs::create_dir_all(req.writable_slots_dir).map_err(|e| {
            ExtendError::Io(format!(
                "failed to create writable slots dir '{}': {e}",
                req.writable_slots_dir.display()
            ))
        })?;
        copy_slot_dir_exclusive(&stage_slot, &dest_slot_dir).map_err(ExtendError::Overlay)?;
    }

    if let Some(rel) = artifact_rel_dest {
        modified_rel_paths.push(rel);
    }
    let mut seen_rel = BTreeSet::new();
    for rel in modified_rel_paths {
        if !seen_rel.insert(rel.clone()) {
            continue;
        }
        let src_file = stage_slot.join(&rel);
        let dst_file = dest_slot_dir.join(&rel);
        if let Some(parent) = dst_file.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                ExtendError::Io(format!("failed to create '{}': {e}", parent.display()))
            })?;
        }
        let data = read_regular_file(&src_file)
            .map_err(|e| ExtendError::Io(format!("failed to read staged '{}': {e}", src_file.display())))?;
        pal::fs::atomic_write(&dst_file, &data)
            .map_err(|e| ExtendError::Io(format!("failed to commit '{}': {e}", dst_file.display())))?;
    }

    Ok(ExtendOutcome {
        slot_id: req.slot.slot_id.clone(),
        module_name: target_module,
        added_ensures,
        added_suite_values: added_values,
        artifact_sha256,
        iterations_used,
        user_slot_dir: dest_slot_dir,
        artifact_bytes,
    })
}
