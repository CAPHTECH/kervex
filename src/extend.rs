//! Monotonic append-only Feature Growth (`/extend`) for Kervex peripheral slots.
//!
//! Unlike `/evolve-core` (which modifies Rust Core sources across Twin Core A/B)
//! and `/rewrite` (which optimizes/repairs an existing frozen contract), `/extend`
//! grows new ordinary application capabilities inside peripheral slots by:
//!
//! 1. Copying the target slot into an isolated staging directory.
//! 2. Monotonically appending new `[[ensures]]` clauses to `contract.toml` and new
//!    boundary test cases to `suite.*.toml` while strictly preserving existing
//!    bytes as a prefix (never removing or weakening prior guarantees), then
//!    requiring `mukoz check` to load every staged contract and suite and
//!    `mukoz consistency` to find no certified contradiction in it, so an ill-formed,
//!    ill-typed or self-contradictory proposal goes back to the proposer before synthesis.
//! 3. Synthesizing updated raw machine code via the active `AgentBackend` for
//!    every ISA suite of the slot and running fail-closed `mukoz check --gate`
//!    verification on each linked assembly (plus its `[monitors]` leaf suite)
//!    or standalone artifact.
//! 4. Copy-on-Write materializing the Seed slot into `<home>/slots/` (preserving
//!    Seed `slots/` unchanged) and swapping in the verified slot directory with a
//!    single rename.

use crate::agent::AgentBackend;
use crate::gate::{
    parse_suite_metadata, read_regular_file, read_regular_text, Consistency, Contradiction,
    GateError, GateReport, GateRequest, SuiteMetadata, VerificationGate,
};
use crate::json::{extract_objects, parse_json, JsonValue};
use crate::linked::{module_monitor_suite, parse_link_manifest};
use crate::loop_host::CatalogSlot;
use crate::toml::parse_toml_top_level_string;
use crate::overlay::{
    copy_slot_dir_exclusive, install_staged_dir, materialize_slot_cow, preferred_suite, SlotOrigin,
};
use crate::pal;
use crate::paths::validate_slot_write;
use crate::regression::edit_suite_regression;
use crate::rewrite::{sanitize_untrusted_text, RewriteConfig, RewriteError, SelfRewritingLoop};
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

/// Errors returned by [`parse_feature_extension_spec`], [`stage_slot_extension`] and
/// [`complete_slot_extension`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendError {
    EmptyProposal,
    InvalidProposal(String),
    /// The proposing agent declined with `KERVEX_EXTEND_CONFLICT:`: it reports that
    /// the goal contradicts an existing clause. Unverified; it only ever denies.
    ProposalDeclined(String),
    /// `mukoz` refused to load a staged contract or suite (e.g. `CONTRACT_TYPE_ERROR`) or
    /// certified that a proposed clause contradicts the contract; before synthesis.
    IllFormedProposal(String),
    /// A pre-synthesis check failed with an error that names nothing the proposal
    /// added (e.g. `EMULATOR_UNAVAILABLE`, a committed binary that fails to load); final.
    NotFromProposal(String),
    DuplicateEnsureId(String),
    InvalidEnsure(String),
    MonotonicityViolation(String),
    /// The rewrite for one build target failed.
    Rewrite { target: String, error: RewriteError },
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
            ExtendError::ProposalDeclined(claim) => write!(
                f,
                "proposing agent declined: goal conflicts with the existing contract (unverified agent claim; nothing staged): {claim}"
            ),
            ExtendError::IllFormedProposal(msg) => {
                write!(f, "mukoz rejects the extended contract or suite: {msg}")
            }
            ExtendError::NotFromProposal(msg) => write!(
                f,
                "environment or committed-slot failure, not attributable to the proposal; not retried: {msg}"
            ),
            ExtendError::DuplicateEnsureId(id) => {
                write!(f, "duplicate [[ensures]] id '{id}' violates monotonicity")
            }
            ExtendError::InvalidEnsure(msg) => write!(f, "invalid [[ensures]] clause: {msg}"),
            ExtendError::MonotonicityViolation(msg) => {
                write!(f, "monotonicity violation: {msg}")
            }
            ExtendError::Rewrite { target, error } => {
                write!(f, "verification/synthesis failed: {target}: {error}")
            }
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
    /// Accepted report for the host ISA build (`artifact_bytes`).
    pub gate_report: GateReport,
}

/// Request parameters for executing an isolated-stage, fail-closed slot extension.
pub struct ExtendRequest<'a> {
    pub slot: &'a CatalogSlot,
    pub host_pal_id: &'a str,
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

fn parse_extension_candidate(slice: &str) -> Result<FeatureExtensionSpec, ExtendError> {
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

fn extension_error_rank(err: &ExtendError) -> u8 {
    match err {
        ExtendError::InvalidEnsure(_) | ExtendError::DuplicateEnsureId(_) => 3,
        ExtendError::EmptyProposal => 2,
        ExtendError::InvalidProposal(msg) if !msg.starts_with("malformed KERVEX_EXTEND JSON:") => 2,
        _ => 1,
    }
}

/// Parse a `KERVEX_EXTEND: { ... }` (or fenced JSON) extension proposal returned
/// by an [`AgentBackend`], scanning all candidate blocks so an earlier prose
/// placeholder does not shadow the actual JSON payload.
///
/// A line starting with `KERVEX_EXTEND_CONFLICT:` is a decline and wins over any
/// proposal in the same response (fail closed).
pub fn parse_feature_extension_spec(raw: &str) -> Result<FeatureExtensionSpec, ExtendError> {
    if let Some(claim) = raw
        .lines()
        .find_map(|line| line.trim().strip_prefix("KERVEX_EXTEND_CONFLICT:"))
    {
        return Err(ExtendError::ProposalDeclined(sanitize_untrusted_text(claim.trim(), 400)));
    }
    let candidates = extract_objects(raw, "KERVEX_EXTEND:");
    let mut best_err: Option<ExtendError> = None;
    for slice in candidates {
        match parse_extension_candidate(slice) {
            Ok(spec) => return Ok(spec),
            Err(err) => {
                if best_err
                    .as_ref()
                    .is_none_or(|prev| extension_error_rank(&err) > extension_error_rank(prev))
                {
                    best_err = Some(err);
                }
            }
        }
    }
    Err(best_err.unwrap_or_else(|| {
        ExtendError::InvalidProposal("missing KERVEX_EXTEND JSON object".into())
    }))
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
         Appended [[ensures]] must be satisfiable together with every existing one: an extension may only constrain results the existing clauses leave open. \
         If the goal needs a result that an existing [[ensures]] already rules out for some input, do not propose; output ONLY a single line `KERVEX_EXTEND_CONFLICT: <existing ensures id> at <input>: <reason>`.\n\
         All required contract and suite files are already inlined below; do NOT run tools to scan the repository—emit the KERVEX_EXTEND JSON object directly.\n\
         Otherwise output ONLY a single line starting with `KERVEX_EXTEND: ` followed by one valid RFC 8259 JSON object—no prose preamble, no placeholder braces, and no markdown fences.\n\n",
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
        "\nWhen a target module has its own `[monitors]` contract/suite (e.g. `cursor`), include matching `module_ensures` and `module_suite_values` alongside `root_ensures` and `root_suite_values` so both levels stay synchronized.\n\
         Return JSON schema:\n\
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

/// One ISA build of the slot: its staged suite, target tuple, the staged file the
/// verified bytes replace, and the `[monitors]` suite guarding the target module.
struct IsaBuild {
    suite: PathBuf,
    meta: SuiteMetadata,
    target: String,
    artifact_dest: PathBuf,
    monitor_suite: Option<PathBuf>,
}

/// Staged ISA suites of the slot, host suite first (its bytes are the ones that go live).
fn staged_isa_suites(stage_slot: &Path, host_pal_id: &str) -> Result<Vec<PathBuf>, ExtendError> {
    let host = [preferred_suite(host_pal_id), "suite.toml"]
        .into_iter()
        .map(|name| stage_slot.join(name))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            ExtendError::Io(format!("no host suite in staged slot '{}'", stage_slot.display()))
        })?;
    let mut suites = vec![host.clone()];
    suites.extend(
        host_suite_filenames()
            .into_iter()
            .map(|name| stage_slot.join(name))
            .filter(|p| p.is_file() && *p != host),
    );
    Ok(suites)
}

fn binding_target(meta: &SuiteMetadata, suite: &Path) -> Result<String, ExtendError> {
    let binding = meta.binding.as_deref().ok_or_else(|| {
        ExtendError::InvalidProposal(format!("suite '{}' declares no binding", suite.display()))
    })?;
    let text = read_regular_text(binding)
        .map_err(|e| ExtendError::Io(format!("failed to read {}: {e}", binding.display())))?;
    parse_toml_top_level_string(&text, "target").ok_or_else(|| {
        ExtendError::InvalidProposal(format!("binding '{}' declares no target", binding.display()))
    })
}

fn default_module(link_path: &Path) -> Result<String, ExtendError> {
    let manifest = parse_link_manifest(link_path)
        .map_err(|e| ExtendError::Io(format!("failed to parse staged link.toml: {e}")))?;
    manifest
        .modules
        .iter()
        .rev()
        .find(|m| !m.name.eq_ignore_ascii_case("main"))
        .or_else(|| manifest.modules.first())
        .map(|m| m.name.clone())
        .ok_or_else(|| ExtendError::InvalidProposal("linked manifest declares no modules".into()))
}

/// Resolve where one ISA's verified bytes go, failing before any synthesis if
/// the proposal cannot be applied to this ISA.
fn plan_isa_build(
    stage_slot: &Path,
    suite: PathBuf,
    module: Option<&str>,
    has_module_edits: bool,
) -> Result<IsaBuild, ExtendError> {
    let meta = parse_suite_metadata(&suite)
        .map_err(|e| ExtendError::Io(format!("failed to parse staged suite: {e}")))?;
    let target = binding_target(&meta, &suite)?;
    let (artifact_dest, monitor_suite) = match (module, meta.link_path.as_deref()) {
        (Some(module), Some(link_path)) => {
            let manifest = parse_link_manifest(link_path)
                .map_err(|e| ExtendError::Io(format!("failed to parse staged link.toml: {e}")))?;
            let module_spec = manifest.modules.iter().find(|m| m.name == module).ok_or_else(|| {
                ExtendError::InvalidProposal(format!(
                    "unknown module '{module}' in '{}'",
                    link_path.display()
                ))
            })?;
            let monitor = module_monitor_suite(&manifest, module);
            if has_module_edits && monitor.is_none() {
                return Err(ExtendError::InvalidProposal(format!(
                    "module '{module}' has no [monitors] suite for module-level extension"
                )));
            }
            (module_spec.path.clone(), monitor)
        }
        (None, None) => {
            if has_module_edits {
                return Err(ExtendError::InvalidProposal(
                    "module_ensures/module_suite_values require a linked slot".into(),
                ));
            }
            let dest = meta.artifact_path.clone().ok_or_else(|| {
                ExtendError::InvalidProposal(format!(
                    "suite '{}' declares no [artifact] path to commit the verified binary to",
                    suite.display()
                ))
            })?;
            (dest, None)
        }
        _ => {
            return Err(ExtendError::InvalidProposal(format!(
                "suite '{}' does not match the slot's linked/standalone layout",
                suite.display()
            )))
        }
    };
    ensure_within_dir(stage_slot, &artifact_dest)?;
    if let Some(ref mon) = monitor_suite {
        ensure_within_dir(stage_slot, mon)?;
    }
    Ok(IsaBuild { suite, meta, target, artifact_dest, monitor_suite })
}

/// Append `ensures` once to each distinct contract (contracts are shared across ISAs),
/// recording their ids under the contract's path relative to `stage_slot`.
fn append_to_contracts(
    stage_slot: &Path,
    contracts: BTreeSet<PathBuf>,
    ensures: &[ContractEnsureSpec],
    modified: &mut Vec<PathBuf>,
    proposed: &mut BTreeMap<PathBuf, BTreeSet<String>>,
) -> Result<usize, ExtendError> {
    let mut added = 0;
    for contract in contracts {
        ensure_within_dir(stage_slot, &contract)?;
        added += append_contract_ensures(&contract, ensures)?;
        let rel = rel_inside(stage_slot, &contract)?;
        proposed.entry(rel.clone()).or_default().extend(ensures.iter().map(|e| e.id.trim().to_string()));
        modified.push(rel);
    }
    Ok(added)
}

/// Swap the committed slot directory for a fully built copy in one rename, so
/// the User Layer never holds a contract without its matching binaries.
fn commit_staged_slot(
    req: &ExtendRequest<'_>,
    src_slot_dir: &Path,
    dir_name: &std::ffi::OsStr,
    stage_slot: &Path,
    modified_rel_paths: Vec<PathBuf>,
) -> Result<PathBuf, ExtendError> {
    let dest = req.writable_slots_dir.join(dir_name);
    validate_slot_write(req.seed_dir, req.writable_slots_dir, &dest).map_err(ExtendError::Overlay)?;
    if req.seed_dir.is_some() && req.slot.origin == SlotOrigin::Seed && !dest.exists() {
        materialize_slot_cow(
            src_slot_dir,
            req.writable_slots_dir,
            preferred_suite(req.host_pal_id),
            req.slot.contract_path.as_deref(),
        )
        .map_err(ExtendError::Overlay)?;
    }
    std::fs::create_dir_all(req.writable_slots_dir).map_err(|e| {
        ExtendError::Io(format!(
            "failed to create writable slots dir '{}': {e}",
            req.writable_slots_dir.display()
        ))
    })?;

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tag = format!("{}-{}-{nonce}", dir_name.to_string_lossy(), std::process::id());
    let staging = req.writable_slots_dir.join(format!(".kervex-extend-{tag}"));
    let replace = dest.exists();
    copy_slot_dir_exclusive(if replace { &dest } else { stage_slot }, &staging)
        .map_err(ExtendError::Overlay)?;

    let result = (|| {
        let mut seen = BTreeSet::new();
        for rel in modified_rel_paths {
            if !seen.insert(rel.clone()) {
                continue;
            }
            let src_file = stage_slot.join(&rel);
            let dst_file = staging.join(&rel);
            let data = read_regular_file(&src_file).map_err(|e| {
                ExtendError::Io(format!("failed to read staged '{}': {e}", src_file.display()))
            })?;
            pal::fs::atomic_write(&dst_file, &data).map_err(|e| {
                ExtendError::Io(format!("failed to stage '{}': {e}", dst_file.display()))
            })?;
        }
        install_staged_dir(&staging, &dest, replace).map_err(ExtendError::Overlay)
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    result.map(|()| dest)
}

/// A proposal applied to a staged copy of the slot whose every suite `mukoz` loads;
/// [`complete_slot_extension`] synthesizes, verifies and commits it.
pub struct StagedExtension {
    src_slot_dir: PathBuf,
    dir_name: std::ffi::OsString,
    stage_slot: PathBuf,
    builds: Vec<IsaBuild>,
    module: Option<String>,
    modified_rel_paths: Vec<PathBuf>,
    added_ensures: usize,
    added_values: usize,
}

/// Stage `spec` in `work_dir`: copy the slot, plan every ISA build, apply the append-only
/// edits, then have `mukoz check` load every staged suite (each ISA's suite, which also
/// loads its `[monitors]` contracts, and each `[monitors]` suite) against the committed
/// binaries, and `mukoz consistency` check each such suite's own contract. A load error
/// naming a clause or variable the proposal added, or a certified contradiction whose
/// core holds a clause the proposal appended to that contract file, is
/// [`ExtendError::IllFormedProposal`]; any other failure is final
/// ([`ExtendError::NotFromProposal`]). The check verdict is ignored, and so are
/// consistency verdicts other than a contradiction (an `UNDECIDED` reason is printed).
pub fn stage_slot_extension(
    req: &ExtendRequest<'_>,
    spec: &FeatureExtensionSpec,
) -> Result<StagedExtension, ExtendError> {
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

    // Plan every ISA build before editing or synthesizing anything.
    let suites = staged_isa_suites(&stage_slot, req.host_pal_id)?;
    let host_meta = parse_suite_metadata(&suites[0])
        .map_err(|e| ExtendError::Io(format!("failed to parse staged suite: {e}")))?;
    let module = match host_meta.link_path.as_deref() {
        Some(link_path) => Some(match spec.module_name.clone() {
            Some(m) => m,
            None => default_module(link_path)?,
        }),
        None => None,
    };
    let has_module_edits =
        !spec.module_ensures.is_empty() || !spec.module_suite_values.values().all(Vec::is_empty);
    let builds = suites
        .into_iter()
        .map(|suite| plan_isa_build(&stage_slot, suite, module.as_deref(), has_module_edits))
        .collect::<Result<Vec<_>, _>>()?;

    // Append-only edits to every contract and suite the builds are verified against.
    let mut modified_rel_paths: Vec<PathBuf> = Vec::new();
    let mut added_ensures = 0usize;
    let mut added_values = 0usize;
    let mut proposed_ids = BTreeMap::new();
    if !spec.root_ensures.is_empty() {
        let contracts = builds
            .iter()
            .map(|b| {
                b.meta.contract.clone().ok_or_else(|| {
                    ExtendError::InvalidProposal(format!(
                        "suite '{}' has no contract.toml",
                        b.suite.display()
                    ))
                })
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        added_ensures +=
            append_to_contracts(&stage_slot, contracts, &spec.root_ensures, &mut modified_rel_paths, &mut proposed_ids)?;
    }
    added_values += append_values_to_matching_suites(
        &stage_slot,
        &spec.root_suite_values,
        &mut modified_rel_paths,
        &stage_slot,
    )?;
    if has_module_edits {
        let monitors: BTreeSet<PathBuf> =
            builds.iter().filter_map(|b| b.monitor_suite.clone()).collect();
        let mut contracts = BTreeSet::new();
        let mut mon_dirs = BTreeSet::new();
        for mon in &monitors {
            let mon_meta = parse_suite_metadata(mon)
                .map_err(|e| ExtendError::Io(format!("failed to parse monitor suite: {e}")))?;
            let contract = mon_meta.contract.ok_or_else(|| {
                ExtendError::InvalidProposal(format!(
                    "monitor suite '{}' has no contract.toml",
                    mon.display()
                ))
            })?;
            contracts.insert(contract);
            mon_dirs.insert(mon.parent().unwrap_or(&stage_slot).to_path_buf());
        }
        if !spec.module_ensures.is_empty() {
            added_ensures += append_to_contracts(
                &stage_slot,
                contracts,
                &spec.module_ensures,
                &mut modified_rel_paths,
                &mut proposed_ids,
            )?;
        }
        for mon_dir in mon_dirs {
            added_values += append_values_to_matching_suites(
                &mon_dir,
                &spec.module_suite_values,
                &mut modified_rel_paths,
                &stage_slot,
            )?;
        }
    }

    // mukoz must load every staged suite before synthesis spends a turn on it. A scratch
    // store keeps this check's runs out of the real one, seeded with its regressions,
    // which the gate plans first (mukoz store.rs:97-100, run.rs:442).
    let store = req.work_dir.join("extend_wellformed_store");
    if store.exists() {
        std::fs::remove_dir_all(&store)
            .map_err(|e| ExtendError::Io(format!("failed to clean check store: {e}")))?;
    }
    std::fs::create_dir_all(&store)
        .map_err(|e| ExtendError::Io(format!("failed to create check store: {e}")))?;
    let regressions = req.store_dir.join("regressions");
    if regressions.is_dir() {
        copy_slot_dir_exclusive(&regressions, &store.join("regressions")).map_err(ExtendError::Io)?;
    }
    // A standalone suite names its committed binary (its own `[artifact]` path); linked
    // and `[monitors]` suites load theirs from the link manifest or their `[artifact]`.
    let suites: BTreeMap<&Path, Option<&Path>> = builds
        .iter()
        .flat_map(|b| {
            let own = b.meta.link_path.is_none().then_some(b.artifact_dest.as_path());
            std::iter::once((b.suite.as_path(), own))
                .chain(b.monitor_suite.as_deref().map(|m| (m, None)))
        })
        .collect();
    for (suite, artifact) in suites {
        let mut check = GateRequest::new(suite, &store).fail_fast(true);
        if let Some(artifact) = artifact {
            check = check.artifact(artifact);
        }
        match req.gate.diagnose_fast(&check) {
            Ok(_) => {}
            Err(GateError::DriverError { message, .. }) if names_proposed_item(spec, &message) => {
                return Err(ExtendError::IllFormedProposal(format!(
                    "{}: {}",
                    rel_inside(&stage_slot, suite)?.display(),
                    sanitize_untrusted_text(&message, 400)
                )))
            }
            Err(e) => {
                return Err(ExtendError::NotFromProposal(format!(
                    "mukoz could not check staged suite '{}': {}",
                    rel_inside(&stage_slot, suite)?.display(),
                    sanitize_untrusted_text(&e.to_string(), 400)
                )))
            }
        }
        let rel = rel_inside(&stage_slot, suite)?;
        match req.gate.driver().consistency(suite, &store) {
            Ok(Consistency::Contradiction(c)) => {
                // The clauses the proposal appended to the contract this suite checks.
                let contract = parse_suite_metadata(suite)
                    .map_err(|e| ExtendError::Io(format!("failed to parse staged suite: {e}")))?
                    .contract;
                let proposed = match contract {
                    Some(c) => proposed_ids.get(&rel_inside(&stage_slot, &c)?),
                    None => None,
                };
                let is_proposed = |property: &str| {
                    property.rsplit_once('/').is_some_and(|(_, id)| proposed.is_some_and(|p| p.contains(id)))
                };
                let msg = contradiction_message(&rel, &c, is_proposed);
                return Err(if c.core.iter().any(|claim| is_proposed(&claim.property)) {
                    ExtendError::IllFormedProposal(msg)
                } else {
                    ExtendError::NotFromProposal(msg)
                });
            }
            Ok(Consistency::NoContradictionFound) => {}
            Ok(Consistency::Undecided(reason)) => eprintln!(
                "[extend] consistency of '{}' UNDECIDED, nothing certified: {}",
                rel.display(),
                sanitize_untrusted_text(&reason, 400)
            ),
            Err(e) => {
                return Err(ExtendError::NotFromProposal(format!(
                    "mukoz could not check the consistency of staged suite '{}': {}",
                    rel.display(),
                    sanitize_untrusted_text(&e.to_string(), 400)
                )))
            }
        }
    }

    Ok(StagedExtension {
        src_slot_dir: src_slot_dir.to_path_buf(),
        dir_name: dir_name.to_os_string(),
        stage_slot,
        builds,
        module,
        modified_rel_paths,
        added_ensures,
        added_values,
    })
}

/// A certified contradiction in staged suite `rel`, each core claim marked existing or
/// proposed, sanitized for the proposer's feedback and the operator's denial.
fn contradiction_message(rel: &Path, c: &Contradiction, is_proposed: impl Fn(&str) -> bool) -> String {
    let values: Vec<String> = c.values.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let claims: Vec<String> = c
        .core
        .iter()
        .map(|claim| {
            let origin = if is_proposed(&claim.property) { "proposed" } else { "existing" };
            format!("{origin} {} reduces to {}", claim.property, claim.residual)
        })
        .collect();
    sanitize_untrusted_text(
        &format!(
            "{}: contradiction certified by mukoz consistency, proof checked by {}: no result satisfies these claims together at case {} ({}): {}",
            rel.display(),
            c.checker,
            c.case_id,
            values.join(", "),
            claims.join("; ")
        ),
        2000,
    )
}

/// Whether a mukoz load diagnostic names an `[[ensures]]` id or suite variable `spec`
/// added: the only load errors a proposal can cause. mukoz reports these as
/// `CONTRACT_TYPE_ERROR: ensures `<id>`...` (spec.rs:194-198),
/// `CONTRACT_GAP: duplicate ensures id `<id>`` (spec.rs:201) and
/// `generate.vars.<var>...` (plan.rs:84-343), the last under the fallback code
/// `INPUT_ERROR` (cli.rs:64-71) that also covers unreadable files; a `[monitors]` load
/// error carries the prefix ``monitor `<sym>`: `` (image.rs:692-694).
fn names_proposed_item(spec: &FeatureExtensionSpec, message: &str) -> bool {
    let msg = message
        .strip_prefix("monitor `")
        .and_then(|rest| rest.split_once("`: "))
        .map_or(message, |(_, inner)| inner);
    spec.root_ensures.iter().chain(&spec.module_ensures).any(|e| {
        msg.starts_with(&format!("CONTRACT_TYPE_ERROR: ensures `{}`", e.id))
            || msg == format!("CONTRACT_GAP: duplicate ensures id `{}`", e.id)
    }) || spec
        .root_suite_values
        .keys()
        .chain(spec.module_suite_values.keys())
        .any(|v| {
            msg.starts_with(&format!("generate.vars.{v}:"))
                || msg.starts_with(&format!("generate.vars.{v}."))
        })
}

/// Synthesize raw machine code for every ISA suite of a [`StagedExtension`] (contracts
/// are shared, so every binding must satisfy them), verify each via `mukoz check --gate`,
/// and only when all reach `ACCEPT_WITHIN_SCOPE` swap the result into
/// `req.writable_slots_dir`.
pub fn complete_slot_extension(
    req: &ExtendRequest<'_>,
    staged: StagedExtension,
) -> Result<ExtendOutcome, ExtendError> {
    let StagedExtension {
        src_slot_dir,
        dir_name,
        stage_slot,
        builds,
        module,
        mut modified_rel_paths,
        added_ensures,
        added_values,
    } = staged;
    // Synthesize and verify every ISA; the host build goes first and goes live.
    let mut iterations_used = 0usize;
    let mut host_artifact = None;
    for (idx, build) in builds.iter().enumerate() {
        let mut rw_cfg = RewriteConfig::new(
            &req.slot.slot_id,
            &build.suite,
            req.store_dir,
            req.work_dir.join(format!("extend_rw_{idx}")),
            req.objective,
        )
        .max_iterations(req.max_iterations)
        .expected_target(&build.target)
        .enable_optimize(false);
        if let Some(ref m) = module {
            rw_cfg = rw_cfg.module_name(m);
        }
        if let Some(ref cp) = build.meta.contract {
            rw_cfg = rw_cfg.contract_path(cp);
        }
        if let Some(ref bp) = build.meta.binding {
            rw_cfg = rw_cfg.binding_path(bp);
        }
        if let Some(ref mon) = build.monitor_suite {
            rw_cfg = rw_cfg.monitor_suite_path(mon);
        }

        eprintln!(
            "[extend] [{}/{}] synthesizing & verifying {} for '{}' (max {} iter(s))...",
            idx + 1,
            builds.len(),
            build.target,
            req.slot.slot_id,
            req.max_iterations
        );
        let outcome = SelfRewritingLoop::run_module(req.backend, req.gate, &rw_cfg)
            .map_err(|error| ExtendError::Rewrite {
                target: build.target.clone(),
                error,
            })?;
        pal::fs::atomic_write(&build.artifact_dest, &outcome.artifact_bytes)
            .map_err(|e| ExtendError::Io(format!("failed to stage verified binary: {e}")))?;
        modified_rel_paths.push(rel_inside(&stage_slot, &build.artifact_dest)?);
        iterations_used += outcome.iterations_used;
        host_artifact.get_or_insert(outcome);
    }
    let host = host_artifact.ok_or_else(|| ExtendError::Io("slot has no ISA suites".into()))?;

    let dest_slot_dir =
        commit_staged_slot(req, &src_slot_dir, &dir_name, &stage_slot, modified_rel_paths)?;

    Ok(ExtendOutcome {
        slot_id: req.slot.slot_id.clone(),
        module_name: module,
        added_ensures,
        added_suite_values: added_values,
        artifact_sha256: host.artifact_sha256,
        iterations_used,
        user_slot_dir: dest_slot_dir,
        artifact_bytes: host.artifact_bytes,
        gate_report: host.gate_report,
    })
}
