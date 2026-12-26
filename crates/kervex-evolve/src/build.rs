//! Isolated Cargo [`WorkspaceBuilder`] implementation.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use kervex_evolve_spec::{
    BoundaryGuard, BuildTarget, CargoBuildRequest, CargoCommandKind, CorePatch, EvolveError,
    WorkspaceBuilder, WorkspaceFileEntry, DEFAULT_MAX_FEEDBACK_CHARS,
};

use crate::util::fs::{self as safe_fs, PrivateDir};
use crate::util::json::{parse_json, JsonValue, GATE_DEPTH};
use crate::util::proc::{proc_run, ProcSpec};
use crate::util::toml::require_package_version_declaration;
use crate::util::{sanitize_untrusted_text, sha256_hex};

/// Configuration parameterizing [`ConfiguredWorkspaceBuilder`] for single-crate
/// or multi-crate virtual Cargo workspaces.
#[derive(Debug, Clone)]
pub struct WorkspaceBuilderConfig {
    pub app_home_env: String,
    pub app_home_subdir: String,
    pub twin_state_env: String,
    pub fingerprint_dirs: Vec<String>,
    pub entry_files: Vec<String>,
    pub create_empty_dirs: Vec<String>,
    pub fingerprint_manifests: bool,
    pub test_args: Option<Vec<String>>,
    pub clippy_args: Option<Vec<String>>,
}

impl WorkspaceBuilderConfig {
    pub fn kervex() -> Self {
        Self {
            app_home_env: "KERVEX_HOME".to_string(),
            app_home_subdir: "kervex".to_string(),
            twin_state_env: "KERVEX_TWIN_STATE".to_string(),
            fingerprint_dirs: vec!["src".to_string(), "tests".to_string()],
            entry_files: vec!["src/main.rs".to_string(), "src/lib.rs".to_string()],
            create_empty_dirs: Vec::new(),
            fingerprint_manifests: false,
            test_args: None,
            clippy_args: None,
        }
    }

    pub fn oritaku() -> Self {
        Self {
            app_home_env: "ORITAKU_HOME".to_string(),
            app_home_subdir: "oritaku".to_string(),
            twin_state_env: "ORITAKU_TWIN_STATE".to_string(),
            fingerprint_dirs: vec!["crates".to_string()],
            entry_files: vec!["crates/oritaku-cli/src/main.rs".to_string()],
            create_empty_dirs: vec!["target".to_string()],
            fingerprint_manifests: true,
            test_args: Some(
                ["test", "--offline", "--all-targets", "--", "--test-threads=1"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
            ),
            clippy_args: Some(
                [
                    "clippy",
                    "--offline",
                    "--workspace",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
            ),
        }
    }
}

/// Configurable isolated Cargo [`WorkspaceBuilder`].
pub struct ConfiguredWorkspaceBuilder {
    config: WorkspaceBuilderConfig,
}

impl ConfiguredWorkspaceBuilder {
    pub fn new(config: WorkspaceBuilderConfig) -> Self {
        Self { config }
    }
}

/// Default isolated Cargo [`WorkspaceBuilder`] preserving Kervex defaults.
pub struct DefaultWorkspaceBuilder;

impl WorkspaceBuilder for DefaultWorkspaceBuilder {
    fn read_package_version(
        &self,
        target: &BuildTarget,
        source_dir: &Path,
        timeout_ms: u64,
    ) -> Result<String, EvolveError> {
        ConfiguredWorkspaceBuilder::new(WorkspaceBuilderConfig::kervex())
            .read_package_version(target, source_dir, timeout_ms)
    }

    fn snapshot_source_tree(
        &self,
        target: &BuildTarget,
        source_dir: &Path,
        scratch_dir: &Path,
    ) -> Result<(), EvolveError> {
        ConfiguredWorkspaceBuilder::new(WorkspaceBuilderConfig::kervex())
            .snapshot_source_tree(target, source_dir, scratch_dir)
    }

    fn apply_patch(
        &self,
        scratch_dir: &Path,
        patch: &CorePatch,
        backups: &mut BTreeMap<PathBuf, Vec<u8>>,
        guard: &dyn BoundaryGuard,
    ) -> Result<Vec<PathBuf>, EvolveError> {
        ConfiguredWorkspaceBuilder::new(WorkspaceBuilderConfig::kervex())
            .apply_patch(scratch_dir, patch, backups, guard)
    }

    fn restore_backups(
        &self,
        scratch_dir: &Path,
        backups: &mut BTreeMap<PathBuf, Vec<u8>>,
        guard: &dyn BoundaryGuard,
    ) -> Result<(), EvolveError> {
        ConfiguredWorkspaceBuilder::new(WorkspaceBuilderConfig::kervex())
            .restore_backups(scratch_dir, backups, guard)
    }

    fn run_cargo(&self, req: &CargoBuildRequest) -> Result<(), String> {
        ConfiguredWorkspaceBuilder::new(WorkspaceBuilderConfig::kervex()).run_cargo(req)
    }

    fn list_editable_files(
        &self,
        scratch_dir: &Path,
        guard: &dyn BoundaryGuard,
    ) -> Vec<WorkspaceFileEntry> {
        ConfiguredWorkspaceBuilder::new(WorkspaceBuilderConfig::kervex())
            .list_editable_files(scratch_dir, guard)
    }

    fn has_nonempty_source(&self, source_dir: &Path) -> bool {
        ConfiguredWorkspaceBuilder::new(WorkspaceBuilderConfig::kervex())
            .has_nonempty_source(source_dir)
    }

    fn compute_source_fingerprint(&self, source_dir: &Path) -> Result<String, EvolveError> {
        ConfiguredWorkspaceBuilder::new(WorkspaceBuilderConfig::kervex())
            .compute_source_fingerprint(source_dir)
    }
}

impl WorkspaceBuilder for ConfiguredWorkspaceBuilder {
    fn read_package_version(
        &self,
        target: &BuildTarget,
        source_dir: &Path,
        timeout_ms: u64,
    ) -> Result<String, EvolveError> {
        let cargo = safe_fs::require_tool("cargo").map_err(EvolveError::InvalidConfig)?;
        let canonical_root = source_dir
            .canonicalize()
            .map_err(|e| EvolveError::InvalidConfig(format!("{}: {e}", source_dir.display())))?;
        let manifest = canonical_root.join("Cargo.toml");
        let raw = safe_fs::read_regular_text(&manifest)
            .map_err(|e| EvolveError::InvalidConfig(format!("{}: {e}", manifest.display())))?;
        if target.require_direct_package_version {
            require_package_version_declaration(&raw)
                .map_err(|msg| EvolveError::InvalidConfig(format!("{}: {msg}", manifest.display())))?;
        }
        let manifest_arg = manifest.to_str().ok_or_else(|| {
            EvolveError::InvalidConfig(format!("{}: manifest path is not UTF-8", manifest.display()))
        })?;
        let spec = ProcSpec::new(cargo)
            .args([
                "metadata",
                "--no-deps",
                "--format-version",
                "1",
                "--frozen",
                "--manifest-path",
                manifest_arg,
            ])
            .env_allowlist([
                "PATH",
                "HOME",
                "USER",
                "TMPDIR",
                "CARGO_HOME",
                "RUSTUP_HOME",
                "RUSTUP_TOOLCHAIN",
            ])
            .env("RUSTUP_AUTO_INSTALL", "0")
            .timeout_ms(timeout_ms);
        let result = proc_run(&spec).map_err(|e| {
            EvolveError::InvalidConfig(format!("{}: {e}", manifest.display()))
        })?;
        if let Some(err) = metadata_failure(&result) {
            return Err(EvolveError::InvalidConfig(format!(
                "{}: {err}",
                manifest.display()
            )));
        }
        let output = std::str::from_utf8(&result.stdout).map_err(|_| {
            EvolveError::InvalidConfig(format!(
                "{}: cargo metadata stdout is not UTF-8",
                manifest.display()
            ))
        })?;
        let metadata = parse_json(output, GATE_DEPTH)
            .map_err(|e| EvolveError::InvalidConfig(format!("{}: {e}", manifest.display())))?;
        metadata
            .get("packages")
            .and_then(JsonValue::as_array)
            .and_then(|packages| {
                packages.iter().find(|package| {
                    let manifest_matches = package
                        .get("manifest_path")
                        .and_then(JsonValue::as_str)
                        .map(Path::new)
                        .is_some_and(|p| {
                            if target.require_direct_package_version {
                                p == manifest.as_path()
                            } else {
                                p.starts_with(&canonical_root)
                            }
                        });
                    manifest_matches
                        && package.get("name").and_then(JsonValue::as_str)
                            == Some(target.package_name.as_str())
                })
            })
            .and_then(|package| package.get("version"))
            .and_then(JsonValue::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                EvolveError::InvalidConfig(format!(
                    "{}: expected manifest for package '{}'",
                    manifest.display(),
                    target.package_name
                ))
            })
    }

    fn snapshot_source_tree(
        &self,
        target: &BuildTarget,
        source_dir: &Path,
        scratch_dir: &Path,
    ) -> Result<(), EvolveError> {
        std::fs::create_dir_all(scratch_dir).map_err(|e| EvolveError::Io(e.to_string()))?;
        for file_name in &target.snapshot_files {
            let src = source_dir.join(file_name);
            if src.is_file() {
                safe_fs::copy_regular_file(&src, &scratch_dir.join(file_name))
                    .map_err(|e| EvolveError::Io(e.to_string()))?;
            }
        }
        for dir_name in &target.snapshot_dirs {
            let src = source_dir.join(dir_name);
            if src.is_dir() {
                copy_dir_recursive(&src, &scratch_dir.join(dir_name), &target.ignored_snapshot_entries)?;
            }
        }
        for rel in &self.config.create_empty_dirs {
            std::fs::create_dir_all(scratch_dir.join(rel))
                .map_err(|e| EvolveError::Io(e.to_string()))?;
        }
        Ok(())
    }

    fn apply_patch(
        &self,
        scratch_dir: &Path,
        patch: &CorePatch,
        backups: &mut BTreeMap<PathBuf, Vec<u8>>,
        guard: &dyn BoundaryGuard,
    ) -> Result<Vec<PathBuf>, EvolveError> {
        let mut edited = BTreeSet::new();
        for edit in &patch.edits {
            let rel = guard.validate_editable_path(&edit.path)?;
            let abs = scratch_dir.join(&rel);
            if !abs.is_file() {
                return Err(EvolveError::PatchApplyFailed {
                    path: edit.path.clone(),
                    detail: "target file does not exist in scratch snapshot".to_string(),
                });
            }
            let resolved = guard.resolve_workspace_member(scratch_dir, &rel)?;
            let mut file =
                safe_fs::open_regular(&resolved, true).map_err(|e| EvolveError::Io(e.to_string()))?;
            let mut original_bytes = Vec::new();
            file.read_to_end(&mut original_bytes)
                .map_err(|e| EvolveError::Io(e.to_string()))?;
            backups
                .entry(rel.clone())
                .or_insert_with(|| original_bytes.clone());

            let text =
                String::from_utf8(original_bytes).map_err(|_| EvolveError::PatchApplyFailed {
                    path: edit.path.clone(),
                    detail: "target file is not valid UTF-8".to_string(),
                })?;
            let match_count = text.matches(&edit.find).count();
            if match_count == 0 {
                return Err(EvolveError::PatchApplyFailed {
                    path: edit.path.clone(),
                    detail: "search hunk (`find`) was not found in target file".to_string(),
                });
            }
            if match_count > 1 {
                return Err(EvolveError::PatchApplyFailed {
                    path: edit.path.clone(),
                    detail: format!(
                        "search hunk (`find`) matched {match_count} locations; provide more surrounding context"
                    ),
                });
            }
            let updated = text.replacen(&edit.find, &edit.replace, 1);
            replace_contents(&mut file, updated.as_bytes())
                .map_err(|e| EvolveError::Io(e.to_string()))?;
            edited.insert(rel);
        }
        Ok(edited.into_iter().collect())
    }

    fn restore_backups(
        &self,
        scratch_dir: &Path,
        backups: &mut BTreeMap<PathBuf, Vec<u8>>,
        guard: &dyn BoundaryGuard,
    ) -> Result<(), EvolveError> {
        for (rel, bytes) in backups.iter() {
            let rel_str = rel.to_string_lossy();
            let validated = guard.validate_editable_path(&rel_str)?;
            let resolved = guard.resolve_workspace_member(scratch_dir, &validated)?;
            let mut file =
                safe_fs::open_regular(&resolved, true).map_err(|e| EvolveError::Io(e.to_string()))?;
            replace_contents(&mut file, bytes).map_err(|e| EvolveError::Io(e.to_string()))?;
        }
        backups.clear();
        Ok(())
    }

    fn run_cargo(&self, req: &CargoBuildRequest) -> Result<(), String> {
        let cargo = safe_fs::require_tool("cargo")?;
        let scratch_dir = std::fs::canonicalize(&req.scratch_dir).map_err(|e| e.to_string())?;
        let home = PrivateDir::new(&scratch_dir, "verify-home").map_err(|e| e.to_string())?;
        let original_home = std::env::var_os("HOME").map(PathBuf::from);
        let mut tool_homes = Vec::new();
        for (key, default) in [("RUSTUP_HOME", ".rustup"), ("CARGO_HOME", ".cargo")] {
            if let Some(path) = std::env::var_os(key)
                .map(PathBuf::from)
                .or_else(|| original_home.as_ref().map(|h| h.join(default)))
            {
                tool_homes.push((key, path));
            }
        }
        let args: Vec<String> = match &req.kind {
            CargoCommandKind::TestAllTargetsOffline => self.config.test_args.clone().unwrap_or_else(
                || {
                    vec!["test", "--offline", "--all-targets"]
                        .into_iter()
                        .map(String::from)
                        .collect()
                },
            ),
            CargoCommandKind::ClippyAllTargetsDenyWarningsOffline => self
                .config
                .clippy_args
                .clone()
                .unwrap_or_else(|| {
                    vec![
                        "clippy",
                        "--offline",
                        "--all-targets",
                        "--",
                        "-D",
                        "warnings",
                    ]
                    .into_iter()
                    .map(String::from)
                    .collect()
                }),
            CargoCommandKind::BuildBinaryOffline {
                binary_name,
                release,
            } => {
                let mut v = vec!["build".to_string()];
                if *release {
                    v.push("--release".to_string());
                }
                v.push("--offline".to_string());
                v.push("--bin".to_string());
                v.push(binary_name.clone());
                v
            }
        };

        let app_home = home.0.join(&self.config.app_home_subdir);
        let mut spec = ProcSpec::new(cargo)
            .args(args)
            .working_dir(&scratch_dir)
            .env_allowlist(["PATH", "USER", "DEVELOPER_DIR", "SDKROOT"])
            .env("HOME", home.0.to_string_lossy())
            .env(&self.config.app_home_env, app_home.to_string_lossy())
            .env(
                &self.config.twin_state_env,
                app_home.join("twin").to_string_lossy(),
            )
            .env("TMPDIR", home.0.to_string_lossy())
            .env("CARGO_TARGET_DIR", req.target_dir.to_string_lossy())
            .env("CARGO_NET_OFFLINE", "true")
            .timeout_ms(req.timeout_ms)
            .max_stdout_bytes(2 * 1024 * 1024)
            .max_stderr_bytes(2 * 1024 * 1024);

        for (key, path) in tool_homes {
            spec = spec.env(key, path.to_string_lossy());
        }
        if let Some(dev_dir) = &req.developer_dir {
            spec = spec.env("DEVELOPER_DIR", dev_dir.to_string_lossy().into_owned());
        }

        let res = proc_run(&spec).map_err(|e| format!("failed to run cargo: {e}"))?;
        if res.timed_out {
            return Err(format!("cargo timed out after {} ms", req.timeout_ms));
        }
        if res.exit_code != Some(0) {
            let stderr = String::from_utf8_lossy(&res.stderr);
            let stdout = String::from_utf8_lossy(&res.stdout);
            let combined = format!(
                "exit={:?}\n--- stderr ---\n{}\n--- stdout ---\n{}",
                res.exit_code,
                stderr.trim(),
                stdout.trim()
            );
            return Err(sanitize_untrusted_text(&combined, DEFAULT_MAX_FEEDBACK_CHARS));
        }
        Ok(())
    }

    fn list_editable_files(
        &self,
        scratch_dir: &Path,
        guard: &dyn BoundaryGuard,
    ) -> Vec<WorkspaceFileEntry> {
        let mut files = Vec::new();
        for prefix in &guard.policy().allowed_prefixes {
            let dir = scratch_dir.join(prefix.trim_end_matches('/'));
            if dir.is_dir() {
                collect_editable_recursive(scratch_dir, &dir, guard, &mut files);
            }
        }
        files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
        files.dedup_by(|a, b| a.relative_path == b.relative_path);
        files
    }

    fn has_nonempty_source(&self, source_dir: &Path) -> bool {
        self.config.entry_files.iter().any(|rel| {
            safe_fs::read_regular_text(&source_dir.join(rel))
                .is_ok_and(|text| !text.trim().is_empty())
        })
    }

    fn compute_source_fingerprint(&self, source_dir: &Path) -> Result<String, EvolveError> {
        let mut files = Vec::new();
        if self.config.fingerprint_manifests {
            for rel in ["Cargo.toml", "Cargo.lock"] {
                let path = source_dir.join(rel);
                if let Ok(meta) = std::fs::symlink_metadata(&path) {
                    if meta.file_type().is_symlink() {
                        return Err(EvolveError::ForbiddenPath {
                            path: path.display().to_string(),
                            reason: "symlink forbidden while fingerprinting source tree"
                                .to_string(),
                        });
                    }
                    if meta.is_file() {
                        files.push((rel.to_string(), path));
                    }
                }
            }
        }
        for top in &self.config.fingerprint_dirs {
            let root = source_dir.join(top);
            if root.is_dir() {
                collect_fingerprint_files(
                    source_dir,
                    &root,
                    self.config.fingerprint_manifests,
                    &mut files,
                )?;
            }
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));

        let mut payload = Vec::new();
        for (rel_posix, abs_path) in files {
            let bytes =
                safe_fs::read_regular_file(&abs_path).map_err(|e| EvolveError::Io(e.to_string()))?;
            payload.extend_from_slice(rel_posix.as_bytes());
            payload.push(0);
            payload.extend_from_slice(bytes.len().to_string().as_bytes());
            payload.push(0);
            payload.extend_from_slice(&bytes);
        }
        Ok(sha256_hex(&payload))
    }
}

fn copy_dir_recursive(
    src: &Path,
    dst: &Path,
    ignored: &[String],
) -> Result<(), EvolveError> {
    std::fs::create_dir_all(dst).map_err(|e| EvolveError::Io(e.to_string()))?;
    let entries = std::fs::read_dir(src).map_err(|e| EvolveError::Io(e.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|e| EvolveError::Io(e.to_string()))?;
        let name = entry.file_name();
        let name_lossy = name.to_string_lossy();
        if ignored.iter().any(|ig| ig == name_lossy.as_ref()) {
            continue;
        }
        let ty = entry
            .file_type()
            .map_err(|e| EvolveError::Io(e.to_string()))?;
        let dst_path = dst.join(&name);
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path, ignored)?;
        } else if ty.is_file() {
            safe_fs::copy_regular_file(&entry.path(), &dst_path)
                .map_err(|e| EvolveError::Io(e.to_string()))?;
        }
    }
    Ok(())
}

fn replace_contents(file: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    file.write_all(bytes)?;
    file.set_len(bytes.len() as u64)
}

fn metadata_failure(result: &crate::util::proc::ProcResult) -> Option<String> {
    let reason = if result.timed_out {
        "command timed out".to_owned()
    } else if result.exit_code != Some(0) {
        format!("exit {:?}", result.exit_code)
    } else if result.stdout_truncated {
        "stdout exceeded capture limit".to_owned()
    } else {
        return None;
    };
    let stderr = String::from_utf8_lossy(&result.stderr);
    let mut detail = sanitize_untrusted_text(stderr.trim(), DEFAULT_MAX_FEEDBACK_CHARS);
    if let Some((end, _)) = detail.char_indices().nth(DEFAULT_MAX_FEEDBACK_CHARS) {
        detail.truncate(end);
    }
    Some(format!(
        "could not resolve Cargo metadata ({reason}): {detail}"
    ))
}

fn collect_editable_recursive(
    base: &Path,
    dir: &Path,
    guard: &dyn BoundaryGuard,
    out: &mut Vec<WorkspaceFileEntry>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ty) = entry.file_type() else {
            continue;
        };
        if ty.is_dir() {
            collect_editable_recursive(base, &path, guard, out);
        } else if ty.is_file() {
            let Ok(rel) = path.strip_prefix(base) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if guard.validate_editable_path(&rel_str).is_ok() {
                let line_count = safe_fs::read_regular_text(&path)
                    .map(|s| s.lines().count())
                    .unwrap_or(0);
                out.push(WorkspaceFileEntry {
                    relative_path: rel_str,
                    line_count,
                });
            }
        }
    }
}

fn collect_fingerprint_files(
    source_root: &Path,
    dir: &Path,
    include_manifests: bool,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), EvolveError> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| EvolveError::Io(e.to_string()))?
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .collect();
    entries.sort();
    for path in entries {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if matches!(name, "target" | ".git" | ".codegraphen") {
            continue;
        }
        let meta = std::fs::symlink_metadata(&path).map_err(|e| EvolveError::Io(e.to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(EvolveError::ForbiddenPath {
                path: path.display().to_string(),
                reason: "symlink forbidden while fingerprinting source tree".to_string(),
            });
        }
        if meta.is_dir() {
            collect_fingerprint_files(source_root, &path, include_manifests, out)?;
        } else if meta.is_file() {
            let ext = path.extension().and_then(|s| s.to_str());
            let include = ext == Some("rs")
                || (include_manifests && (name == "Cargo.toml" || ext == Some("json")));
            if include {
                let rel = path
                    .strip_prefix(source_root)
                    .map_err(|e| EvolveError::Io(e.to_string()))?;
                let rel_posix: Vec<String> = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                out.push((rel_posix.join("/"), path));
            }
        }
    }
    Ok(())
}
