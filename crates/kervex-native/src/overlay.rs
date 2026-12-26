//! Two-layer Periphery Overlay (Read-Only Seed + Writable User CoW) implementation (`[QN9]`).

use crate::gate::parse_suite_metadata_impl;
use crate::regression::{edit_suite_regression, DefaultRegressionStore};
use crate::util::{
    atomic_write, copy_regular_file, is_single_path_component, now_unix_ms, parse_json,
    random_hex, read_regular_file, read_regular_text, sha256_hex, validate_slot_layers,
    validate_slot_write, JsonValue, GATE_DEPTH,
};
use kervex_native_spec::{
    OverlayError, OverlayPort, RegressionStorePort, SlotOriginMetadata, SlotSyncStatus,
    ORIGIN_FILENAME, ORIGIN_SCHEMA_VERSION,
};
use std::collections::BTreeMap;
use std::ffi::{c_char, c_int, c_uint, CString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

fn origin_to_json(meta: &SlotOriginMetadata) -> String {
    let mut map = BTreeMap::new();
    map.insert(
        "schema_version".to_string(),
        JsonValue::Number(meta.schema_version.to_string()),
    );
    map.insert(
        "seed_dir_name".to_string(),
        JsonValue::String(meta.seed_dir_name.clone()),
    );
    map.insert(
        "seed_kervex_version".to_string(),
        JsonValue::String(meta.seed_kervex_version.clone()),
    );
    map.insert(
        "seed_contract_sha256".to_string(),
        JsonValue::String(meta.seed_contract_sha256.clone()),
    );
    map.insert(
        "seed_suite_sha256".to_string(),
        JsonValue::String(meta.seed_suite_sha256.clone()),
    );
    map.insert(
        "materialized_at_unix_ms".to_string(),
        JsonValue::Number(meta.materialized_at_unix_ms.to_string()),
    );
    let mut out = JsonValue::Object(map).to_json_string();
    out.push('\n');
    out
}

fn origin_from_json(raw: &str) -> Result<SlotOriginMetadata, OverlayError> {
    let val = parse_json(raw, GATE_DEPTH).map_err(OverlayError::InvalidOrigin)?;
    let schema_version = val
        .get("schema_version")
        .and_then(JsonValue::as_u64)
        .unwrap_or(u64::from(ORIGIN_SCHEMA_VERSION)) as u32;
    let seed_dir_name = val
        .get("seed_dir_name")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            OverlayError::InvalidOrigin("missing 'seed_dir_name' in .kervex-origin.json".into())
        })?
        .to_string();
    if !is_single_path_component(&seed_dir_name) {
        return Err(OverlayError::InvalidOrigin(format!(
            "'seed_dir_name' must be a single directory name: {seed_dir_name:?}"
        )));
    }
    Ok(SlotOriginMetadata {
        schema_version,
        seed_dir_name,
        seed_kervex_version: val
            .get("seed_kervex_version")
            .and_then(JsonValue::as_str)
            .unwrap_or("0.0.0")
            .to_string(),
        seed_contract_sha256: val
            .get("seed_contract_sha256")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        seed_suite_sha256: val
            .get("seed_suite_sha256")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string(),
        materialized_at_unix_ms: val
            .get("materialized_at_unix_ms")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0),
    })
}

fn copy_slot_dir_exclusive(src: &Path, dst: &Path) -> Result<(), OverlayError> {
    std::fs::create_dir(dst)
        .map_err(|e| OverlayError::Io(format!("failed to create '{}': {e}", dst.display())))?;
    let res = copy_slot_contents(src, dst);
    if res.is_err() {
        let _ = std::fs::remove_dir_all(dst);
    }
    res
}

fn copy_slot_contents(src: &Path, dst: &Path) -> Result<(), OverlayError> {
    let entries = std::fs::read_dir(src)
        .map_err(|e| OverlayError::Io(format!("failed to read '{}': {e}", src.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| OverlayError::Io(format!("read_dir entry error: {e}")))?;
        let name = entry.file_name();
        if name == ".git" || name == ".mukoz" || name == "target" {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let file_type = entry
            .file_type()
            .map_err(|e| OverlayError::Io(format!("failed to inspect '{}': {e}", src_path.display())))?;
        if file_type.is_symlink() {
            return Err(OverlayError::SymlinkRefused(src_path.display().to_string()));
        } else if file_type.is_dir() {
            copy_slot_dir_exclusive(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            copy_regular_file(&src_path, &dst_path).map_err(|e| {
                OverlayError::Io(format!(
                    "failed to copy '{}' -> '{}': {e}",
                    src_path.display(),
                    dst_path.display()
                ))
            })?;
        }
    }
    Ok(())
}

fn sync_tree(dir: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_tree(&entry.path())?;
        } else {
            std::fs::File::open(entry.path())?.sync_all()?;
        }
    }
    std::fs::File::open(dir)?.sync_all()
}

pub(crate) fn exchange_paths(a: &Path, b: &Path) -> std::io::Result<()> {
    let a_c = CString::new(a.as_os_str().as_bytes())?;
    let b_c = CString::new(b.as_os_str().as_bytes())?;
    #[cfg(target_os = "macos")]
    let rc = {
        extern "C" {
            fn renamex_np(from: *const c_char, to: *const c_char, flags: c_uint) -> c_int;
        }
        const RENAME_SWAP: c_uint = 0x2;
        unsafe { renamex_np(a_c.as_ptr(), b_c.as_ptr(), RENAME_SWAP) }
    };
    #[cfg(target_os = "linux")]
    let rc = {
        extern "C" {
            fn renameat2(
                old_dir: c_int,
                old: *const c_char,
                new_dir: c_int,
                new: *const c_char,
                flags: c_uint,
            ) -> c_int;
        }
        const AT_FDCWD: c_int = -100;
        const RENAME_EXCHANGE: c_uint = 2;
        unsafe { renameat2(AT_FDCWD, a_c.as_ptr(), AT_FDCWD, b_c.as_ptr(), RENAME_EXCHANGE) }
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub(crate) fn publish_dir(staging: &Path, target: &Path, replace: bool) -> std::io::Result<()> {
    sync_tree(staging)?;
    if replace {
        exchange_paths(staging, target)?;
    } else {
        std::fs::rename(staging, target)?;
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::File::open(parent)?.sync_all()?;
    if replace {
        let _ = std::fs::remove_dir_all(staging);
    }
    Ok(())
}

fn compute_missing_regressions(
    seed_suite_path: &Path,
    user_suite_path: &Path,
) -> Result<Vec<String>, OverlayError> {
    let seed_text = read_regular_text(seed_suite_path)
        .map_err(|e| OverlayError::Io(format!("failed to read '{}': {e}", seed_suite_path.display())))?;
    let mut user_text = read_regular_text(user_suite_path)
        .map_err(|e| OverlayError::Io(format!("failed to read '{}': {e}", user_suite_path.display())))?;

    let store = DefaultRegressionStore;
    let seed_vars = store
        .extract_suite_var_values(&seed_text)
        .map_err(|e| OverlayError::Io(format!("{}: {e}", seed_suite_path.display())))?;
    if seed_vars.iter().all(|(_, values)| values.is_empty()) {
        store
            .extract_suite_var_values(&user_text)
            .map_err(|e| OverlayError::Io(format!("{}: {e}", user_suite_path.display())))?;
    }
    let mut pending = Vec::new();
    for (var, vals) in seed_vars {
        for val in vals {
            let (appended, _) = edit_suite_regression(&mut user_text, user_suite_path, &var, &val)
                .map_err(|e| {
                    OverlayError::Io(format!("failed to preview regression '{var}={val}': {e}"))
                })?;
            if appended {
                pending.push(format!("{var}={val}"));
            }
        }
    }
    Ok(pending)
}

fn merge_seed_suite_regressions(
    seed_suite_path: &Path,
    user_suite_path: &Path,
) -> Result<Vec<String>, OverlayError> {
    let seed_text = read_regular_text(seed_suite_path)
        .map_err(|e| OverlayError::Io(format!("failed to read '{}': {e}", seed_suite_path.display())))?;
    let store = DefaultRegressionStore;
    let seed_vars = store
        .extract_suite_var_values(&seed_text)
        .map_err(|e| OverlayError::Io(format!("{}: {e}", seed_suite_path.display())))?;
    let mut added = Vec::new();
    for (var, vals) in seed_vars {
        for val in vals {
            let outcome = store
                .append_suite_regression_raw(user_suite_path, &var, &val)
                .map_err(|e| {
                    OverlayError::Io(format!("failed to merge regression '{var}={val}': {e}"))
                })?;
            if outcome.appended {
                added.push(format!("{var}={val}"));
            }
        }
    }
    Ok(added)
}

pub struct DefaultOverlay;

impl OverlayPort for DefaultOverlay {
    fn preferred_suite(&self, host_pal_id: &str) -> &'static str {
        match host_pal_id {
            "macos-aarch64" => "suite.aarch64.toml",
            "linux-x86_64" => "suite.x86_64.toml",
            _ => "suite.toml",
        }
    }

    fn materialize_slot_cow(
        &self,
        seed_slot_dir: &Path,
        user_slots_dir: &Path,
        suite_filename: &str,
        contract_path: Option<&Path>,
    ) -> Result<PathBuf, OverlayError> {
        let seed_meta = std::fs::symlink_metadata(seed_slot_dir).map_err(|e| {
            OverlayError::Io(format!(
                "seed slot directory does not exist '{}': {e}",
                seed_slot_dir.display()
            ))
        })?;
        if seed_meta.file_type().is_symlink() {
            return Err(OverlayError::SymlinkRefused(
                seed_slot_dir.display().to_string(),
            ));
        }
        if !seed_meta.is_dir() {
            return Err(OverlayError::Io(format!(
                "seed slot path is not a directory: {}",
                seed_slot_dir.display()
            )));
        }
        let dir_name = seed_slot_dir.file_name().ok_or_else(|| {
            OverlayError::Io(format!(
                "seed slot directory missing directory name: {}",
                seed_slot_dir.display()
            ))
        })?;
        let dest = user_slots_dir.join(dir_name);
        validate_slot_layers(seed_slot_dir.parent(), user_slots_dir)
            .map_err(OverlayError::LayerOverlap)?;
        validate_slot_write(seed_slot_dir.parent(), user_slots_dir, &dest)
            .map_err(OverlayError::LayerOverlap)?;

        let exists = dest.try_exists().map_err(|e| {
            OverlayError::Io(format!(
                "failed to inspect CoW destination '{}': {e}",
                dest.display()
            ))
        })?;
        if !exists {
            std::fs::create_dir_all(user_slots_dir).map_err(|e| {
                OverlayError::Io(format!(
                    "failed to create user slots dir '{}': {e}",
                    user_slots_dir.display()
                ))
            })?;
            let nonce = random_hex(16)
                .map_err(|e| OverlayError::Io(format!("failed to obtain CoW staging nonce: {e}")))?;
            let stage = user_slots_dir.join(format!(".kervex-cow-{nonce}"));
            validate_slot_write(seed_slot_dir.parent(), user_slots_dir, &stage)
                .map_err(OverlayError::LayerOverlap)?;
            copy_slot_dir_exclusive(seed_slot_dir, &stage)?;

            let contract_sha = contract_path
                .and_then(|p| read_regular_file(p).ok())
                .map(|b| sha256_hex(&b))
                .unwrap_or_default();
            let suite_sha = read_regular_file(&seed_slot_dir.join(suite_filename))
                .map(|b| sha256_hex(&b))
                .unwrap_or_default();
            let meta = SlotOriginMetadata {
                schema_version: ORIGIN_SCHEMA_VERSION,
                seed_dir_name: dir_name.to_string_lossy().into_owned(),
                seed_kervex_version: env!("CARGO_PKG_VERSION").to_string(),
                seed_contract_sha256: contract_sha,
                seed_suite_sha256: suite_sha,
                materialized_at_unix_ms: now_unix_ms(),
            };
            let origin_path = stage.join(ORIGIN_FILENAME);
            if let Err(err) = atomic_write(&origin_path, origin_to_json(&meta).as_bytes()) {
                let _ = std::fs::remove_dir_all(&stage);
                return Err(OverlayError::Io(format!(
                    "failed to write '{}': {err}",
                    origin_path.display()
                )));
            }
            if let Err(err) = publish_dir(&stage, &dest, false) {
                let _ = std::fs::remove_dir_all(&stage);
                if !dest.exists() {
                    return Err(OverlayError::Io(format!(
                        "failed to finalize CoW slot '{}': {err}",
                        dest.display()
                    )));
                }
            } else {
                return Ok(dest);
            }
        }
        let raw = read_regular_text(&dest.join(ORIGIN_FILENAME)).map_err(|e| {
            OverlayError::InvalidOrigin(format!(
                "CoW destination '{}' has no valid origin: {e}",
                dest.display()
            ))
        })?;
        let origin = origin_from_json(&raw)?;
        if Some(std::ffi::OsStr::new(&origin.seed_dir_name)) != seed_slot_dir.file_name() {
            return Err(OverlayError::InvalidOrigin(format!(
                "CoW destination '{}' belongs to another seed",
                dest.display()
            )));
        }
        Ok(dest)
    }

    fn inspect_or_sync_user_slot(
        &self,
        seed_slots_dir: &Path,
        user_slot_dir: &Path,
        suite_filename: &str,
        apply_safe_merge: bool,
    ) -> Result<SlotSyncStatus, OverlayError> {
        let origin_path = user_slot_dir.join(ORIGIN_FILENAME);
        if !origin_path.is_file() {
            return Ok(SlotSyncStatus::NotFromSeed);
        }
        let origin_raw = read_regular_text(&origin_path).map_err(|e| {
            OverlayError::Io(format!("failed to read '{}': {e}", origin_path.display()))
        })?;
        let mut meta = origin_from_json(&origin_raw)?;

        let seed_dir = seed_slots_dir.join(&meta.seed_dir_name);
        if !seed_dir.is_dir() {
            return Ok(SlotSyncStatus::SeedMissing);
        }
        let seed_suite = seed_dir.join(suite_filename);
        if !seed_suite.is_file() {
            return Ok(SlotSyncStatus::SeedMissing);
        }

        let seed_contract_path = parse_suite_metadata_impl(&seed_suite)
            .ok()
            .and_then(|m| m.contract)
            .unwrap_or_else(|| seed_dir.join("contract.toml"));
        if seed_contract_path.is_file() && !meta.seed_contract_sha256.is_empty() {
            let bytes = read_regular_file(&seed_contract_path).map_err(|e| {
                OverlayError::Io(format!(
                    "failed to read '{}': {e}",
                    seed_contract_path.display()
                ))
            })?;
            let current_contract_sha = sha256_hex(&bytes);
            if current_contract_sha != meta.seed_contract_sha256 {
                return Ok(SlotSyncStatus::ContractChanged {
                    seed_sha256: current_contract_sha,
                    origin_sha256: meta.seed_contract_sha256,
                });
            }
        }

        let seed_suite_bytes = read_regular_file(&seed_suite).map_err(|e| {
            OverlayError::Io(format!("failed to read '{}': {e}", seed_suite.display()))
        })?;
        let current_suite_sha = sha256_hex(&seed_suite_bytes);
        if !meta.seed_suite_sha256.is_empty() && current_suite_sha == meta.seed_suite_sha256 {
            return Ok(SlotSyncStatus::UpToDate);
        }

        let user_suite = user_slot_dir.join(suite_filename);
        if !user_suite.is_file() {
            return Ok(SlotSyncStatus::UpToDate);
        }

        if apply_safe_merge {
            let user_root = user_slot_dir.parent().ok_or_else(|| {
                OverlayError::LayerOverlap("user slot has no parent directory".into())
            })?;
            for target in [&user_suite, &origin_path] {
                validate_slot_write(Some(seed_slots_dir), user_root, target)
                    .map_err(OverlayError::LayerOverlap)?;
            }
            let added = merge_seed_suite_regressions(&seed_suite, &user_suite)?;
            meta.seed_suite_sha256 = current_suite_sha;
            meta.seed_kervex_version = env!("CARGO_PKG_VERSION").to_string();
            atomic_write(&origin_path, origin_to_json(&meta).as_bytes()).map_err(|e| {
                OverlayError::Io(format!("failed to update '{}': {e}", origin_path.display()))
            })?;
            if added.is_empty() {
                Ok(SlotSyncStatus::UpToDate)
            } else {
                Ok(SlotSyncStatus::MergedRegressions(added))
            }
        } else {
            let pending = compute_missing_regressions(&seed_suite, &user_suite)?;
            if pending.is_empty() {
                Ok(SlotSyncStatus::UpToDate)
            } else {
                Ok(SlotSyncStatus::PendingRegressions(pending))
            }
        }
    }

    fn inspect_all_user_slots(
        &self,
        seed_slots_dir: &Path,
        user_slots_dir: &Path,
        host_pal_id: &str,
        apply_safe_merge: bool,
    ) -> Result<Vec<(String, SlotSyncStatus)>, OverlayError> {
        validate_slot_layers(Some(seed_slots_dir), user_slots_dir)
            .map_err(OverlayError::LayerOverlap)?;
        if !user_slots_dir.is_dir() {
            return Ok(Vec::new());
        }
        let pref = self.preferred_suite(host_pal_id);
        let mut dirs: Vec<PathBuf> = std::fs::read_dir(user_slots_dir)
            .map_err(|e| {
                OverlayError::Io(format!("failed to read '{}': {e}", user_slots_dir.display()))
            })?
            .filter_map(|e| e.ok().map(|ent| ent.path()))
            .filter(|p| {
                p.is_dir()
                    && !p
                        .file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with('.'))
            })
            .collect();
        dirs.sort();

        let mut results = Vec::new();
        for dir in dirs {
            let name = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let suite_filename = if dir.join(pref).is_file() {
                pref
            } else if dir.join("suite.toml").is_file() {
                "suite.toml"
            } else {
                continue;
            };
            let status =
                self.inspect_or_sync_user_slot(seed_slots_dir, &dir, suite_filename, apply_safe_merge)?;
            results.push((name, status));
        }
        Ok(results)
    }

    fn validate_sync_targets(
        &self,
        seed_slots_dir: &Path,
        user_slots_dir: &Path,
        _host_pal_id: &str,
    ) -> Result<(), OverlayError> {
        validate_slot_layers(Some(seed_slots_dir), user_slots_dir)
            .map_err(OverlayError::LayerOverlap)
    }
}
