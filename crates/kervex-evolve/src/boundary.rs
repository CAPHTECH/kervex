//! Immutable [`BoundaryGuard`] and strict JSON [`PatchCodec`] implementations.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use kervex_evolve_spec::{
    BoundaryGuard, BoundaryPolicy, CorePatch, EvolveError, FileEdit, PatchCodec,
    SynthesisResponse, DEFAULT_PATCH_JSON_DEPTH, DEFAULT_PATCH_MARKER,
};

use crate::util::json::{extract_objects, parse_json, JsonValue};
use crate::util::{fs as safe_fs, sha256_hex};

/// Default fail-closed [`BoundaryGuard`] parameterized by [`BoundaryPolicy`].
pub struct DefaultBoundaryGuard {
    policy: BoundaryPolicy,
}

impl DefaultBoundaryGuard {
    pub fn new(policy: BoundaryPolicy) -> Self {
        Self { policy }
    }
}

impl BoundaryGuard for DefaultBoundaryGuard {
    fn policy(&self) -> &BoundaryPolicy {
        &self.policy
    }

    fn validate_editable_path(&self, rel_path: &str) -> Result<PathBuf, EvolveError> {
        let trimmed = rel_path.trim();
        if trimmed.is_empty() {
            return Err(EvolveError::ForbiddenPath {
                path: rel_path.to_string(),
                reason: "empty path".to_string(),
            });
        }
        if trimmed.contains('\\') || trimmed.contains('\0') {
            return Err(EvolveError::ForbiddenPath {
                path: rel_path.to_string(),
                reason: "backslashes and NUL bytes are forbidden".to_string(),
            });
        }
        if trimmed.starts_with('/') {
            return Err(EvolveError::ForbiddenPath {
                path: rel_path.to_string(),
                reason: "absolute paths are forbidden".to_string(),
            });
        }

        let path = Path::new(trimmed);
        let mut normalized = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::Normal(seg) => {
                    let s = seg.to_string_lossy();
                    if s.is_empty() || s == "." || s == ".." {
                        return Err(EvolveError::ForbiddenPath {
                            path: rel_path.to_string(),
                            reason: "invalid path segment".to_string(),
                        });
                    }
                    normalized.push(seg);
                }
                Component::ParentDir
                | Component::RootDir
                | Component::Prefix(_)
                | Component::CurDir => {
                    return Err(EvolveError::ForbiddenPath {
                        path: rel_path.to_string(),
                        reason: "path traversal or non-normalized path component forbidden"
                            .to_string(),
                    });
                }
            }
        }

        let norm_str = normalized.to_string_lossy().into_owned();
        let cmp_target = if self.policy.case_insensitive_denylist {
            norm_str.to_ascii_lowercase()
        } else {
            norm_str.clone()
        };

        let is_exact_forbidden = self.policy.forbidden_exact_paths.iter().any(|entry| {
            if self.policy.case_insensitive_denylist {
                entry.eq_ignore_ascii_case(&cmp_target)
            } else {
                entry == &cmp_target
            }
        });
        if is_exact_forbidden {
            return Err(EvolveError::ForbiddenPath {
                path: norm_str,
                reason: "protected immutable TCB/supervisor/manifest file".to_string(),
            });
        }

        for prefix in &self.policy.forbidden_prefixes {
            let cmp_prefix = if self.policy.case_insensitive_denylist {
                prefix.to_ascii_lowercase()
            } else {
                prefix.clone()
            };
            if cmp_target.starts_with(&cmp_prefix) {
                return Err(EvolveError::ForbiddenPath {
                    path: norm_str,
                    reason: format!("directory '{prefix}' is immutable during core evolution"),
                });
            }
        }

        let in_allowed_dir = self
            .policy
            .allowed_prefixes
            .iter()
            .any(|prefix| norm_str.starts_with(prefix));
        if !in_allowed_dir {
            return Err(EvolveError::ForbiddenPath {
                path: norm_str,
                reason: format!(
                    "path must reside under one of {:?}",
                    self.policy.allowed_prefixes
                ),
            });
        }

        let has_allowed_ext = self
            .policy
            .allowed_extensions
            .iter()
            .any(|ext| norm_str.ends_with(ext));
        if !has_allowed_ext {
            return Err(EvolveError::ForbiddenPath {
                path: norm_str,
                reason: format!(
                    "file extension must match one of {:?}",
                    self.policy.allowed_extensions
                ),
            });
        }

        Ok(normalized)
    }

    fn resolve_workspace_member(
        &self,
        workspace_root: &Path,
        rel_path: &Path,
    ) -> Result<PathBuf, EvolveError> {
        let mut path = workspace_root.to_path_buf();
        for component in rel_path.components() {
            let name = component.as_os_str();
            if self.policy.require_exact_disk_spelling {
                let exists_exact = std::fs::read_dir(&path)
                    .map_err(|e| EvolveError::Io(e.to_string()))?
                    .any(|entry| entry.is_ok_and(|e| e.file_name() == name));
                if !exists_exact {
                    return Err(EvolveError::ForbiddenPath {
                        path: rel_path.display().to_string(),
                        reason: "path must use exact enumerated on-disk spelling".to_string(),
                    });
                }
            }
            path.push(name);
            if self.policy.reject_symlinks {
                let meta = std::fs::symlink_metadata(&path)
                    .map_err(|e| EvolveError::Io(e.to_string()))?;
                if meta.file_type().is_symlink() {
                    return Err(EvolveError::ForbiddenPath {
                        path: rel_path.display().to_string(),
                        reason: "source symlink redirection is forbidden".to_string(),
                    });
                }
            }
        }
        Ok(path)
    }

    fn snapshot_scratch_manifest(
        &self,
        scratch_dir: &Path,
        excluded_root_entry: Option<&str>,
    ) -> Result<BTreeMap<PathBuf, String>, EvolveError> {
        fn walk(
            root: &Path,
            dir: &Path,
            excluded_root_entry: Option<&str>,
            out: &mut BTreeMap<PathBuf, String>,
        ) -> Result<(), EvolveError> {
            let entries = std::fs::read_dir(dir).map_err(|e| EvolveError::Io(e.to_string()))?;
            for entry in entries {
                let entry = entry.map_err(|e| EvolveError::Io(e.to_string()))?;
                let path = entry.path();
                if dir == root {
                    if let Some(excluded) = excluded_root_entry {
                        if entry.file_name() == excluded {
                            continue;
                        }
                    }
                }
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| EvolveError::Io(e.to_string()))?
                    .to_path_buf();
                let ty = entry
                    .file_type()
                    .map_err(|e| EvolveError::Io(e.to_string()))?;
                if ty.is_dir() {
                    walk(root, &path, excluded_root_entry, out)?;
                } else {
                    let digest = if ty.is_file() {
                        let bytes = safe_fs::read_regular_file(&path)
                            .map_err(|e| EvolveError::Io(e.to_string()))?;
                        sha256_hex(&bytes)
                    } else {
                        format!("{ty:?}")
                    };
                    out.insert(rel, digest);
                }
            }
            Ok(())
        }

        let mut out = BTreeMap::new();
        walk(scratch_dir, scratch_dir, excluded_root_entry, &mut out)?;
        Ok(out)
    }

    fn verify_scratch_unchanged(
        &self,
        before: &BTreeMap<PathBuf, String>,
        after: &BTreeMap<PathBuf, String>,
    ) -> Result<(), EvolveError> {
        if let Some(path) = before
            .keys()
            .chain(after.keys())
            .find(|path| before.get(*path) != after.get(*path))
        {
            return Err(EvolveError::ForbiddenPath {
                path: path.display().to_string(),
                reason: "scratch file changed outside the structured patch".to_string(),
            });
        }
        Ok(())
    }
}

/// Parameterized strict JSON [`PatchCodec`] for custom markers or nesting bounds.
#[derive(Debug, Clone)]
pub struct ConfiguredPatchCodec {
    marker: String,
    max_json_depth: usize,
}

impl ConfiguredPatchCodec {
    pub fn new(marker: impl Into<String>, max_json_depth: usize) -> Self {
        Self {
            marker: marker.into(),
            max_json_depth,
        }
    }
}

impl PatchCodec for ConfiguredPatchCodec {
    fn marker(&self) -> &str {
        &self.marker
    }

    fn max_json_depth(&self) -> usize {
        self.max_json_depth
    }

    fn try_parse(
        &self,
        raw: &str,
        guard: &dyn BoundaryGuard,
    ) -> Result<Option<CorePatch>, EvolveError> {
        try_parse_with(&self.marker, self.max_json_depth, raw, guard)
    }

    fn parse(&self, raw: &str, guard: &dyn BoundaryGuard) -> Result<CorePatch, EvolveError> {
        parse_with(&self.marker, self.max_json_depth, raw, guard)
    }

    fn parse_from_response(
        &self,
        resp: &SynthesisResponse,
        guard: &dyn BoundaryGuard,
    ) -> Result<CorePatch, EvolveError> {
        parse_response_with(&self.marker, self.max_json_depth, resp, guard)
    }
}

/// Default strict JSON [`PatchCodec`] for structured search-and-replace hunks.
pub struct DefaultPatchCodec;

impl PatchCodec for DefaultPatchCodec {
    fn marker(&self) -> &str {
        DEFAULT_PATCH_MARKER
    }

    fn max_json_depth(&self) -> usize {
        DEFAULT_PATCH_JSON_DEPTH
    }

    fn try_parse(
        &self,
        raw: &str,
        guard: &dyn BoundaryGuard,
    ) -> Result<Option<CorePatch>, EvolveError> {
        try_parse_with(self.marker(), self.max_json_depth(), raw, guard)
    }

    fn parse(&self, raw: &str, guard: &dyn BoundaryGuard) -> Result<CorePatch, EvolveError> {
        parse_with(self.marker(), self.max_json_depth(), raw, guard)
    }

    fn parse_from_response(
        &self,
        resp: &SynthesisResponse,
        guard: &dyn BoundaryGuard,
    ) -> Result<CorePatch, EvolveError> {
        parse_response_with(self.marker(), self.max_json_depth(), resp, guard)
    }
}

fn try_parse_with(
    marker: &str,
    max_depth: usize,
    raw: &str,
    guard: &dyn BoundaryGuard,
) -> Result<Option<CorePatch>, EvolveError> {
    let mut parse_err: Option<String> = None;
    for json_slice in extract_objects(raw, marker) {
        let val = match parse_json(json_slice, max_depth) {
            Ok(v) => v,
            Err(detail) => {
                if parse_err.is_none() {
                    parse_err = Some(detail);
                }
                continue;
            }
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        if !obj.contains_key("edits") {
            continue;
        }
        return parse_core_patch_object(obj, guard).map(Some);
    }
    if let Some(detail) = parse_err {
        if raw.contains(marker) {
            return Err(EvolveError::InvalidPatch(format!(
                "malformed {marker} JSON: {detail}"
            )));
        }
    }
    Ok(None)
}

fn parse_with(
    marker: &str,
    max_depth: usize,
    raw: &str,
    guard: &dyn BoundaryGuard,
) -> Result<CorePatch, EvolveError> {
    match try_parse_with(marker, max_depth, raw, guard)? {
        Some(patch) => Ok(patch),
        None => Err(EvolveError::InvalidPatch(format!(
            "expected {marker} {{\"summary\":...,\"edits\":[{{\"path\":...,\"find\":...,\"replace\":...}}]}}"
        ))),
    }
}

fn parse_response_with(
    marker: &str,
    max_depth: usize,
    resp: &SynthesisResponse,
    guard: &dyn BoundaryGuard,
) -> Result<CorePatch, EvolveError> {
    if let Some(patch) = try_parse_with(marker, max_depth, &resp.proposed_summary, guard)? {
        return Ok(patch);
    }
    if let Some(patch) = try_parse_with(marker, max_depth, &resp.raw_output, guard)? {
        return Ok(patch);
    }
    Err(EvolveError::InvalidPatch(format!(
        "agent response contained no valid {marker} JSON object"
    )))
}

fn parse_core_patch_object(
    obj: &BTreeMap<String, JsonValue>,
    guard: &dyn BoundaryGuard,
) -> Result<CorePatch, EvolveError> {
    let summary = obj
        .get("summary")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("core evolution patch")
        .to_string();

    let edits_arr = obj
        .get("edits")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| EvolveError::InvalidPatch("'edits' must be a JSON array".to_string()))?;
    if edits_arr.is_empty() {
        return Err(EvolveError::InvalidPatch(
            "'edits' array must contain at least one edit".to_string(),
        ));
    }

    let mut edits = Vec::with_capacity(edits_arr.len());
    for (idx, item) in edits_arr.iter().enumerate() {
        let eobj = item.as_object().ok_or_else(|| {
            EvolveError::InvalidPatch(format!("edits[{idx}] must be a JSON object"))
        })?;
        let path = eobj
            .get("path")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| EvolveError::InvalidPatch(format!("edits[{idx}] missing 'path'")))?
            .to_string();
        let find = eobj
            .get("find")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| EvolveError::InvalidPatch(format!("edits[{idx}] missing 'find'")))?
            .to_string();
        let replace = eobj
            .get("replace")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| EvolveError::InvalidPatch(format!("edits[{idx}] missing 'replace'")))?
            .to_string();

        if find.is_empty() {
            return Err(EvolveError::InvalidPatch(format!(
                "edits[{idx}] 'find' must not be empty"
            )));
        }
        let _ = guard.validate_editable_path(&path)?;

        edits.push(FileEdit {
            path,
            find,
            replace,
        });
    }

    Ok(CorePatch { summary, edits })
}

/// Runs `f` while verifying `scratch_dir` is unchanged (excluding `excluded_root_entry`).
pub(crate) fn guard_scratch<T>(
    guard: &dyn BoundaryGuard,
    scratch_dir: &Path,
    excluded_root_entry: Option<&str>,
    f: impl FnOnce() -> T,
) -> Result<T, EvolveError> {
    let before = guard.snapshot_scratch_manifest(scratch_dir, excluded_root_entry)?;
    let out = f();
    let after = guard.snapshot_scratch_manifest(scratch_dir, excluded_root_entry)?;
    guard.verify_scratch_unchanged(&before, &after)?;
    Ok(out)
}
