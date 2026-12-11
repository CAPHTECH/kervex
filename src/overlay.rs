//! Two-layer Periphery Overlay (Read-Only Seed Layer + Writable User Layer)
//! with Copy-on-Write (CoW) materialization and monotonic suite sync.
//!
//! Ensures upstream Kervex updates never overwrite user-grown peripheral slots,
//! imported bundles, or runtime-captured regression test cases in `suite.toml`.

use crate::json::{parse_json, JsonValue, GATE_DEPTH};
use crate::gate::{parse_suite_metadata, SuiteMetadata};
use crate::journal::{now_unix_ms, sha256_hex};
use crate::pal::fs::atomic_write;
use crate::regression::{append_suite_regression_raw, edit_suite_regression, extract_suite_var_values};
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const ORIGIN_FILENAME: &str = ".kervex-origin.json";
pub const ORIGIN_SCHEMA_VERSION: u32 = 1;

/// Provenance layer of a discovered Peripheral Slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotOrigin {
    /// Read-only slot from the distributed Seed `slots/` directory.
    Seed,
    /// User-created or imported slot living exclusively in `<home>/slots/`.
    User,
    /// Seed slot materialized Copy-on-Write into `<home>/slots/` and shadowing Seed.
    UserOverride,
}

impl fmt::Display for SlotOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SlotOrigin::Seed => f.write_str("seed"),
            SlotOrigin::User => f.write_str("user"),
            SlotOrigin::UserOverride => f.write_str("user-override"),
        }
    }
}

/// Origin provenance recorded inside `<user_slot>/.kervex-origin.json` when a
/// Seed slot is materialized Copy-on-Write into `<home>/slots/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotOriginMetadata {
    pub schema_version: u32,
    pub seed_dir_name: String,
    pub seed_kervex_version: String,
    pub seed_contract_sha256: String,
    pub seed_suite_sha256: String,
    pub materialized_at_unix_ms: u64,
}

impl SlotOriginMetadata {
    pub fn to_json_string(&self) -> String {
        let mut map = BTreeMap::new();
        map.insert(
            "schema_version".to_string(),
            JsonValue::Number(self.schema_version.to_string()),
        );
        map.insert(
            "seed_dir_name".to_string(),
            JsonValue::String(self.seed_dir_name.clone()),
        );
        map.insert(
            "seed_kervex_version".to_string(),
            JsonValue::String(self.seed_kervex_version.clone()),
        );
        map.insert(
            "seed_contract_sha256".to_string(),
            JsonValue::String(self.seed_contract_sha256.clone()),
        );
        map.insert(
            "seed_suite_sha256".to_string(),
            JsonValue::String(self.seed_suite_sha256.clone()),
        );
        map.insert(
            "materialized_at_unix_ms".to_string(),
            JsonValue::Number(self.materialized_at_unix_ms.to_string()),
        );
        let mut out = JsonValue::Object(map).to_json_string();
        out.push('\n');
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let val = parse_json(raw, GATE_DEPTH)?;
        let schema_version = val
            .get("schema_version")
            .and_then(JsonValue::as_u64)
            .unwrap_or(ORIGIN_SCHEMA_VERSION as u64) as u32;
        let seed_dir_name = val
            .get("seed_dir_name")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "missing 'seed_dir_name' in .kervex-origin.json".to_string())?
            .to_string();
        let mut components = Path::new(&seed_dir_name).components();
        if !matches!(
            (components.next(), components.next()),
            (Some(std::path::Component::Normal(name)), None) if name == seed_dir_name.as_str()
        ) {
            return Err(format!(
                "'seed_dir_name' in .kervex-origin.json must be a single directory name: {seed_dir_name:?}"
            ));
        }
        let seed_kervex_version = val
            .get("seed_kervex_version")
            .and_then(JsonValue::as_str)
            .unwrap_or("0.0.0")
            .to_string();
        let seed_contract_sha256 = val
            .get("seed_contract_sha256")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let seed_suite_sha256 = val
            .get("seed_suite_sha256")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let materialized_at_unix_ms = val
            .get("materialized_at_unix_ms")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);

        Ok(Self {
            schema_version,
            seed_dir_name,
            seed_kervex_version,
            seed_contract_sha256,
            seed_suite_sha256,
            materialized_at_unix_ms,
        })
    }
}

/// Sync result comparing a User Layer slot against its Seed origin after an upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotSyncStatus {
    UpToDate,
    PendingRegressions(Vec<String>),
    MergedRegressions(Vec<String>),
    ContractChanged {
        seed_sha256: String,
        origin_sha256: String,
    },
    SeedMissing,
    NotFromSeed,
}

impl fmt::Display for SlotSyncStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SlotSyncStatus::UpToDate => f.write_str("up-to-date"),
            SlotSyncStatus::PendingRegressions(items) => {
                write!(f, "pending {} regression(s)", items.len())
            }
            SlotSyncStatus::MergedRegressions(items) => {
                write!(f, "merged {} regression(s)", items.len())
            }
            SlotSyncStatus::ContractChanged {
                seed_sha256,
                origin_sha256,
            } => write!(
                f,
                "contract changed (origin={}.., seed={}..); user slot preserved",
                &origin_sha256[..origin_sha256.len().min(12)],
                &seed_sha256[..seed_sha256.len().min(12)],
            ),
            SlotSyncStatus::SeedMissing => f.write_str("seed-missing (user slot preserved)"),
            SlotSyncStatus::NotFromSeed => f.write_str("user-native"),
        }
    }
}

/// Copy-on-Write materialize `seed_slot_dir` into `user_slots_dir/<dir_name>` and
/// record `.kervex-origin.json` provenance if not already materialized.
pub fn materialize_slot_cow(
    seed_slot_dir: &Path,
    user_slots_dir: &Path,
    suite_filename: &str,
    contract_path: Option<&Path>,
) -> Result<PathBuf, String> {
    if !seed_slot_dir.is_dir() {
        return Err(format!(
            "seed slot directory does not exist: {}",
            seed_slot_dir.display()
        ));
    }
    let dir_name = seed_slot_dir.file_name().ok_or_else(|| {
        format!(
            "seed slot directory missing directory name: {}",
            seed_slot_dir.display()
        )
    })?;
    let dest = user_slots_dir.join(dir_name);
    crate::paths::validate_distribution_write_root(user_slots_dir)?;
    crate::paths::validate_slot_write(seed_slot_dir.parent(), user_slots_dir, &dest)?;
    if !dest.try_exists().map_err(|e| format!("failed to inspect CoW destination '{}': {e}", dest.display()))? {
        std::fs::create_dir_all(user_slots_dir).map_err(|e| {
            format!("failed to create user slots dir '{}': {e}", user_slots_dir.display())
        })?;
        let mut nonce = [0u8; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut source| source.read_exact(&mut nonce))
            .map_err(|err| format!("failed to obtain CoW staging nonce: {err}"))?;
        let stage = user_slots_dir.join(format!(".kervex-cow-{:032x}", u128::from_le_bytes(nonce)));
        crate::paths::validate_slot_write(seed_slot_dir.parent(), user_slots_dir, &stage)?;
        copy_slot_dir_exclusive(seed_slot_dir, &stage)?;
        let contract_sha = contract_path
            .and_then(|p| crate::gate::read_regular_file(p).ok())
            .map(|b| sha256_hex(&b))
            .unwrap_or_default();
        let suite_sha = crate::gate::read_regular_file(&seed_slot_dir.join(suite_filename))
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
        if let Err(err) = atomic_write(&origin_path, meta.to_json_string().as_bytes()) {
            let _ = std::fs::remove_dir_all(&stage);
            return Err(format!("failed to write {}: {err}", origin_path.display()));
        }
        if let Err(err) = validate_cow_destination(seed_slot_dir, &stage) {
            let _ = std::fs::remove_dir_all(&stage);
            return Err(err);
        }
        if let Err(err) = publish_dir(&stage, &dest, false) {
            let _ = std::fs::remove_dir_all(&stage);
            if !dest.exists() {
                return Err(format!(
                    "failed to finalize CoW slot '{}': {err}",
                    dest.display()
                ));
            }
        } else {
            return Ok(dest);
        }
    }
    validate_cow_destination(seed_slot_dir, &dest)?;
    Ok(dest)
}

fn validate_cow_destination(seed: &Path, dest: &Path) -> Result<(), String> {
    let raw = crate::gate::read_regular_text(&dest.join(ORIGIN_FILENAME)).map_err(|e| {
        format!(
            "CoW destination '{}' has no valid origin: {e}",
            dest.display()
        )
    })?;
    let origin = SlotOriginMetadata::from_json_str(&raw)?;
    if Some(std::ffi::OsStr::new(&origin.seed_dir_name)) != seed.file_name() {
        return Err(format!(
            "CoW destination '{}' belongs to another seed",
            dest.display()
        ));
    }
    let identity = |dir: &Path| -> Result<String, String> {
        read_slot_identity(dir, crate::pal::target_info().pal_id, seed)?
            .map(|identity| identity.slot_id)
            .ok_or_else(|| format!("slot identity missing in '{}'", dir.display()))
    };
    if identity(seed)? != identity(dest)? {
        return Err(format!(
            "CoW destination '{}' has a different slot ID",
            dest.display()
        ));
    }
    Ok(())
}

/// A slot directory's host suite, its metadata and contract text, and the slot ID the
/// catalog and Copy-on-Write checks key on.
pub(crate) struct SlotIdentity {
    pub suite_path: PathBuf,
    pub metadata: SuiteMetadata,
    pub contract_text: Option<String>,
    pub slot_id: String,
}

/// Read `dir`'s host suite (`suite.<isa>.toml`, else `suite.toml`; `None` without one).
/// The slot ID is the contract's top-level `id`, else the suite `id` without its ISA
/// suffix, else the name of `identity_dir`.
pub(crate) fn read_slot_identity(
    dir: &Path,
    host_pal_id: &str,
    identity_dir: &Path,
) -> Result<Option<SlotIdentity>, String> {
    let Some(suite_path) = [preferred_suite(host_pal_id), "suite.toml"]
        .into_iter()
        .map(|name| dir.join(name))
        .find(|path| path.is_file())
    else {
        return Ok(None);
    };
    let metadata = parse_suite_metadata(&suite_path)
        .map_err(|e| format!("failed to parse {}: {e}", suite_path.display()))?;
    let contract_text = metadata
        .contract
        .as_deref()
        .filter(|path| path.is_file())
        .and_then(|path| crate::gate::read_regular_text(path).ok());
    let slot_id = contract_text
        .as_deref()
        .and_then(|text| crate::toml::parse_toml_top_level_string(text, "id"))
        .or_else(|| {
            metadata.suite_id.as_deref().map(|sid| {
                sid.strip_suffix(".aarch64").or_else(|| sid.strip_suffix(".x86_64")).unwrap_or(sid).to_string()
            })
        })
        .unwrap_or_else(|| {
            identity_dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "slot.unnamed".to_string())
        });
    Ok(Some(SlotIdentity { suite_path, metadata, contract_text, slot_id }))
}

pub fn preferred_suite(host_pal_id: &str) -> &'static str {
    match host_pal_id {
        "macos-aarch64" => "suite.aarch64.toml",
        "linux-x86_64" => "suite.x86_64.toml",
        _ => "suite.toml",
    }
}

/// Monotonically append any new `[generate.vars.*] values` entries from `seed_suite_path`
/// into `user_suite_path` without removing or overwriting existing user regressions.
fn merge_seed_suite_regressions(
    seed_suite_path: &Path,
    user_suite_path: &Path,
) -> Result<Vec<String>, String> {
    let seed_text = crate::gate::read_regular_text(seed_suite_path).map_err(|e| {
        format!(
            "failed to read seed suite '{}': {e}",
            seed_suite_path.display()
        )
    })?;
    let seed_vars = extract_suite_var_values(&seed_text).map_err(|e| format!("{}: {e}", seed_suite_path.display()))?;
    let mut added = Vec::new();
    for (var, vals) in seed_vars {
        for val in vals {
            let outcome = append_suite_regression_raw(user_suite_path, &var, &val)
                .map_err(|e| format!("failed to merge regression '{var}={val}': {e}"))?;
            if outcome.appended {
                added.push(format!("{var}={val}"));
            }
        }
    }
    Ok(added)
}

/// Inspect (and optionally monotonically merge) a single User Layer slot against its Seed source.
pub fn inspect_or_sync_user_slot(
    seed_slots_dir: &Path,
    user_slot_dir: &Path,
    suite_filename: &str,
    apply_safe_merge: bool,
) -> Result<SlotSyncStatus, String> {
    inspect_user_slot(
        seed_slots_dir,
        user_slot_dir,
        suite_filename,
        SyncMode::from_apply(apply_safe_merge),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SyncMode {
    Preview,
    Admit,
    Apply,
}

impl SyncMode {
    fn from_apply(apply: bool) -> Self {
        if apply {
            Self::Apply
        } else {
            Self::Preview
        }
    }
}

fn inspect_user_slot(
    seed_slots_dir: &Path,
    user_slot_dir: &Path,
    suite_filename: &str,
    mode: SyncMode,
) -> Result<SlotSyncStatus, String> {
    let origin_path = user_slot_dir.join(ORIGIN_FILENAME);
    if !origin_path.is_file() {
        return Ok(SlotSyncStatus::NotFromSeed);
    }
    let origin_raw = crate::gate::read_regular_text(&origin_path)
        .map_err(|e| format!("failed to read '{}': {e}", origin_path.display()))?;
    let mut meta = SlotOriginMetadata::from_json_str(&origin_raw)?;

    let seed_dir = seed_slots_dir.join(&meta.seed_dir_name);
    if !seed_dir.is_dir() {
        return Ok(SlotSyncStatus::SeedMissing);
    }

    let seed_suite = seed_dir.join(suite_filename);
    if !seed_suite.is_file() {
        return Ok(SlotSyncStatus::SeedMissing);
    }

    let seed_contract_path = parse_suite_metadata(&seed_suite)
        .ok()
        .and_then(|m| m.contract)
        .unwrap_or_else(|| seed_dir.join("contract.toml"));
    if seed_contract_path.is_file() && !meta.seed_contract_sha256.is_empty() {
        let bytes = crate::gate::read_regular_file(&seed_contract_path)
            .map_err(|e| format!("failed to read '{}': {e}", seed_contract_path.display()))?;
        let current_contract_sha = sha256_hex(&bytes);
        if current_contract_sha != meta.seed_contract_sha256 {
            return Ok(SlotSyncStatus::ContractChanged {
                seed_sha256: current_contract_sha,
                origin_sha256: meta.seed_contract_sha256,
            });
        }
    }

    let seed_suite_bytes = crate::gate::read_regular_file(&seed_suite)
        .map_err(|e| format!("failed to read '{}': {e}", seed_suite.display()))?;
    let current_suite_sha = sha256_hex(&seed_suite_bytes);
    if !meta.seed_suite_sha256.is_empty() && current_suite_sha == meta.seed_suite_sha256 {
        return Ok(SlotSyncStatus::UpToDate);
    }

    let user_suite = user_slot_dir.join(suite_filename);
    if !user_suite.is_file() {
        return Ok(SlotSyncStatus::UpToDate);
    }

    if mode != SyncMode::Preview {
        let user_root = user_slot_dir
            .parent()
            .ok_or_else(|| "user slot has no parent".to_string())?;
        crate::paths::validate_distribution_write_root(user_root)?;
        for target in [&user_suite, &origin_path] {
            crate::paths::validate_slot_write(Some(seed_slots_dir), user_root, target)?;
        }
        if mode == SyncMode::Admit {
            return Ok(SlotSyncStatus::UpToDate);
        }
        let added = merge_seed_suite_regressions(&seed_suite, &user_suite)?;
        meta.seed_suite_sha256 = current_suite_sha;
        meta.seed_kervex_version = env!("CARGO_PKG_VERSION").to_string();
        atomic_write(&origin_path, meta.to_json_string().as_bytes())
            .map_err(|e| format!("failed to update '{}': {e}", origin_path.display()))?;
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

/// Inspect (and optionally sync) every User Layer slot directory under `user_slots_dir`.
pub fn inspect_all_user_slots(
    seed_slots_dir: &Path,
    user_slots_dir: &Path,
    host_pal_id: &str,
    apply_safe_merge: bool,
) -> Result<Vec<(String, SlotSyncStatus)>, String> {
    inspect_user_slots(
        seed_slots_dir,
        user_slots_dir,
        host_pal_id,
        SyncMode::from_apply(apply_safe_merge),
    )
}

pub fn validate_sync_targets(
    seed: &Path,
    user: &Path,
    host_pal_id: &str,
) -> Result<(), String> {
    crate::paths::validate_distribution_write_root(user)?;
    inspect_user_slots(seed, user, host_pal_id, SyncMode::Admit).map(|_| ())
}

fn inspect_user_slots(
    seed_slots_dir: &Path,
    user_slots_dir: &Path,
    host_pal_id: &str,
    mode: SyncMode,
) -> Result<Vec<(String, SlotSyncStatus)>, String> {
    crate::paths::validate_slot_layers(Some(seed_slots_dir), user_slots_dir)?;
    if !user_slots_dir.is_dir() {
        return Ok(Vec::new());
    }
    let preferred_suite = preferred_suite(host_pal_id);

    let mut dirs: Vec<PathBuf> = std::fs::read_dir(user_slots_dir)
        .map_err(|e| format!("failed to read '{}': {e}", user_slots_dir.display()))?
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
        let suite_filename = if dir.join(preferred_suite).is_file() {
            preferred_suite
        } else if dir.join("suite.toml").is_file() {
            "suite.toml"
        } else {
            continue;
        };
        let status = inspect_user_slot(seed_slots_dir, &dir, suite_filename, mode)?;
        results.push((name, status));
    }
    Ok(results)
}

/// Import only into an isolated, physically contained writable layer.
pub fn import_user_bundle(
    seed: Option<&Path>,
    req: &crate::audit::BundleImportRequest<'_>,
) -> Result<crate::audit::BundleImportReport, String> {
    import_user_bundle_with_ready(seed, req, || {})
}

pub fn import_user_bundle_with_ready(
    seed: Option<&Path>,
    req: &crate::audit::BundleImportRequest<'_>,
    ready: impl FnOnce(),
) -> Result<crate::audit::BundleImportReport, String> {
    crate::paths::validate_distribution_write_root(&req.slots_dir)?;
    crate::paths::validate_slot_layers(seed, &req.slots_dir)?;
    crate::audit::import_slot_bundle_checked(req, seed, ready).map_err(|e| e.to_string())
}

fn compute_missing_regressions(
    seed_suite_path: &Path,
    user_suite_path: &Path,
) -> Result<Vec<String>, String> {
    let seed_text = crate::gate::read_regular_text(seed_suite_path)
        .map_err(|e| format!("failed to read '{}': {e}", seed_suite_path.display()))?;
    let mut user_text = crate::gate::read_regular_text(user_suite_path)
        .map_err(|e| format!("failed to read '{}': {e}", user_suite_path.display()))?;

    let seed_vars = extract_suite_var_values(&seed_text)
        .map_err(|e| format!("{}: {e}", seed_suite_path.display()))?;
    if seed_vars.iter().all(|(_, values)| values.is_empty()) {
        extract_suite_var_values(&user_text)
            .map_err(|e| format!("{}: {e}", user_suite_path.display()))?;
    }
    let mut pending = Vec::new();
    for (var, vals) in seed_vars {
        for val in vals {
            let (appended, _) = edit_suite_regression(&mut user_text, user_suite_path, &var, &val)
                .map_err(|e| format!("failed to preview regression '{var}={val}': {e}"))?;
            if appended {
                pending.push(format!("{var}={val}"));
            }
        }
    }
    Ok(pending)
}

/// Publish the fully built `staging` directory at `target` (see [`publish_dir`]).
pub(crate) fn install_staged_dir(staging: &Path, target: &Path, replace: bool) -> Result<(), String> {
    publish_dir(staging, target, replace)
        .map_err(|e| format!("failed to install slot into '{}': {e}", target.display()))
}

/// Durably publish `staging` at `target`. Every file and directory in `staging` is
/// fsynced before publication and the parent directory after it, so a crash never
/// exposes a published tree with missing data. Without `replace` this is a rename;
/// with `replace` the old and new trees are exchanged in one atomic call, so
/// `target` is always the complete old or new tree, even across a crash. The old
/// tree is then removed from `staging`; an interrupted removal leaves only that
/// dot-prefixed directory, which slot discovery ignores.
fn publish_dir(staging: &Path, target: &Path, replace: bool) -> std::io::Result<()> {
    sync_tree(staging)?;
    if replace {
        exchange_paths(staging, target)?;
    } else {
        std::fs::rename(staging, target)?;
    }
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::File::open(parent)?.sync_all()?;
    if replace {
        // Best-effort cleanup: `target` is already the complete new tree.
        let _ = std::fs::remove_dir_all(staging);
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

/// Atomically swap two existing paths on the same filesystem.
fn exchange_paths(a: &Path, b: &Path) -> std::io::Result<()> {
    use std::ffi::{c_char, c_int, c_uint, CString};
    use std::os::unix::ffi::OsStrExt;
    let a = CString::new(a.as_os_str().as_bytes())?;
    let b = CString::new(b.as_os_str().as_bytes())?;
    #[cfg(target_os = "macos")]
    let rc = {
        extern "C" {
            fn renamex_np(from: *const c_char, to: *const c_char, flags: c_uint) -> c_int;
        }
        const RENAME_SWAP: c_uint = 0x2;
        // SAFETY: both arguments are valid NUL-terminated paths for the call's duration.
        unsafe { renamex_np(a.as_ptr(), b.as_ptr(), RENAME_SWAP) }
    };
    #[cfg(target_os = "linux")]
    let rc = {
        extern "C" {
            fn renameat2(old_dir: c_int, old: *const c_char, new_dir: c_int, new: *const c_char, flags: c_uint) -> c_int;
        }
        const AT_FDCWD: c_int = -100;
        const RENAME_EXCHANGE: c_uint = 2;
        // SAFETY: both arguments are valid NUL-terminated paths for the call's duration.
        unsafe { renameat2(AT_FDCWD, a.as_ptr(), AT_FDCWD, b.as_ptr(), RENAME_EXCHANGE) }
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub(crate) fn copy_slot_dir_exclusive(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir(dst).map_err(|e| format!("failed to create '{}': {e}", dst.display()))?;
    let result = copy_slot_contents(src, dst);
    if result.is_err() {
        let _ = std::fs::remove_dir_all(dst);
    }
    result
}

fn copy_slot_contents(src: &Path, dst: &Path) -> Result<(), String> {
    let entries =
        std::fs::read_dir(src).map_err(|e| format!("failed to read '{}': {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry error: {e}"))?;
        let name = entry.file_name();
        if name == ".git" || name == ".mukoz" || name == "target" {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let file_type = entry
            .file_type()
            .map_err(|e| format!("failed to inspect '{}': {e}", src_path.display()))?;
        if file_type.is_symlink() {
            return Err(format!("refusing to copy symlink in slot: {}", src_path.display()));
        } else if file_type.is_dir() {
            copy_slot_dir_exclusive(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            crate::gate::copy_regular_file(&src_path, &dst_path).map_err(|e| {
                format!(
                    "failed to copy '{}' -> '{}': {e}",
                    src_path.display(),
                    dst_path.display()
                )
            })?;
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn stale_cow_stage_is_neither_written_into_nor_cleaned_up() {
        let root =
            std::env::temp_dir().join(format!("kervex-cow-collision-{}", std::process::id()));
        let seed = root.join("seed/example");
        let user = root.join("user");
        let stale = user.join(".kervex-cow-00000000000000000000000000000000");
        std::fs::create_dir_all(&seed).unwrap();
        std::fs::create_dir_all(&stale).unwrap();
        std::fs::write(seed.join("suite.toml"), "schema = \"mukoz.suite/1\"\n").unwrap();
        std::fs::write(stale.join("sentinel"), "prior stage only").unwrap();
        let untouched = root.join("outside-stage");
        std::fs::write(&untouched, "must not change").unwrap();
        symlink(&untouched, stale.join("suite.toml")).unwrap();

        assert!(copy_slot_dir_exclusive(&seed, &stale).is_err());
        assert_eq!(
            std::fs::read_to_string(&untouched).unwrap(),
            "must not change"
        );
        assert_eq!(
            std::fs::read_to_string(stale.join("sentinel")).unwrap(),
            "prior stage only"
        );
        assert_eq!(
            std::fs::read_link(stale.join("suite.toml")).unwrap(),
            untouched
        );
        let published = materialize_slot_cow(&seed, &user, "suite.toml", None).unwrap();
        assert!(!published.join("sentinel").exists());
        assert!(published.join(ORIGIN_FILENAME).is_file());
        assert!(!published
            .join("suite.toml")
            .symlink_metadata()
            .unwrap()
            .is_symlink());
        assert!(stale.join("sentinel").is_file());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn slot_copy_refuses_symlinks_instead_of_following_them() {
        let root = std::env::temp_dir().join(format!("kervex-cow-symlink-{}", std::process::id()));
        let seed = root.join("seed/example");
        let outside = root.join("outside");
        std::fs::create_dir_all(&seed).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), "outside the seed").unwrap();
        std::fs::write(seed.join("suite.toml"), "schema = \"mukoz.suite/1\"\n").unwrap();
        symlink(&outside, seed.join("linked")).unwrap();
        let user = root.join("user");
        let err = materialize_slot_cow(&seed, &user, "suite.toml", None).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(!user.join("example").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn origin_seed_dir_name_must_be_one_directory_name() {
        for name in ["../escape", "a/b", "/abs", ".", "..", "", "x/"] {
            let raw = format!("{{\"seed_dir_name\":{}}}", JsonValue::String(name.into()).to_json_string());
            assert!(SlotOriginMetadata::from_json_str(&raw).is_err(), "accepted {name:?}");
        }
        let meta = SlotOriginMetadata::from_json_str("{\"seed_dir_name\":\"copy_bounded\"}").unwrap();
        assert_eq!(meta.seed_dir_name, "copy_bounded");
    }

    #[test]
    fn replacing_install_is_one_exchange_without_a_backup_tree() {
        let root = std::env::temp_dir().join(format!("kervex-install-swap-{}", std::process::id()));
        let target = root.join("slot");
        let staging = root.join(".kervex-import-slot");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(target.join("old"), "old").unwrap();
        std::fs::write(staging.join("new"), "new").unwrap();
        install_staged_dir(&staging, &target, true).unwrap();
        assert_eq!(std::fs::read_to_string(target.join("new")).unwrap(), "new");
        assert!(!target.join("old").exists());
        let left: Vec<_> = std::fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, ["slot"], "no staging or backup tree remains");
        // A missing target is never created by a replacing install.
        std::fs::create_dir_all(&staging).unwrap();
        assert!(install_staged_dir(&staging, &root.join("missing"), true).is_err());
        assert!(staging.is_dir() && !root.join("missing").exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}
