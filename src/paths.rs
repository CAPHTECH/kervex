//! Centralized path, binary, source-tree, and backend auto-discovery for Kervex.
//!
//! Enables zero-configuration public launches (`kervex` / `cargo run`) while
//! keeping every path deterministic and overrideable via CLI flags or environment
//! variables (`KERVEX_HOME`, `KERVEX_BACKEND`, `KERVEX_SOURCE_DIR`).

use crate::agent::{AgentBackend, AgentError, BackendKind, BackendRegistry};
use std::env;
use std::path::{Path, PathBuf};

/// Environment variable overriding the Kervex runtime home directory.
pub const ENV_KERVEX_HOME: &str = "KERVEX_HOME";
/// Environment variable overriding the default AI synthesis backend (`codex|claude|agy|auto`).
pub const ENV_KERVEX_BACKEND: &str = "KERVEX_BACKEND";
/// Environment variable overriding the Rust source root used by `/evolve-core`.
pub const ENV_KERVEX_SOURCE_DIR: &str = "KERVEX_SOURCE_DIR";

/// Resolved runtime directories derived from a Kervex home directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KervexPaths {
    pub home: PathBuf,
    pub twin_dir: PathBuf,
    pub journal_dir: PathBuf,
    pub work_dir: PathBuf,
    pub mukoz_store: PathBuf,
    pub user_slots_dir: PathBuf,
    pub evolutions_dir: PathBuf,
}

impl KervexPaths {
    /// Derives the standard runtime subdirectories under `home`.
    pub fn from_home(home: PathBuf) -> Self {
        let twin_dir = home.join("twin");
        let journal_dir = home.join("journal");
        let work_dir = home.join("work");
        let mukoz_store = home.join("mukoz");
        let user_slots_dir = home.join("slots");
        let evolutions_dir = home.join("evolutions");
        Self {
            home,
            twin_dir,
            journal_dir,
            work_dir,
            mukoz_store,
            user_slots_dir,
            evolutions_dir,
        }
    }
}

/// Resolves the persistent Kervex runtime home directory.
///
/// Precedence:
/// 1. Explicit `--home <dir>`
/// 2. `$KERVEX_HOME` (if set and non-empty)
/// 3. Project-local `./.kervex` when `./.kervex` exists or `./slots` is a directory
/// 4. `$XDG_DATA_HOME/kervex` (if set and non-empty)
/// 5. `$HOME/.kervex` (if set and non-empty)
/// 6. Fallback `./.kervex`
pub fn resolve_home(explicit: Option<&Path>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir.to_path_buf();
    }
    if let Ok(env_home) = env::var(ENV_KERVEX_HOME) {
        let trimmed = env_home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(cwd) = env::current_dir() {
        let local_kervex = cwd.join(".kervex");
        if local_kervex.exists() || cwd.join("slots").is_dir() {
            return local_kervex;
        }
    }
    if let Ok(xdg) = env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("kervex");
        }
    }
    if let Ok(home) = env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".kervex");
        }
    }
    PathBuf::from(".kervex")
}

/// Resolves the read-only Seed Slots directory distributed with Kervex.
///
/// Checks `explicit`, `./slots`, ancestors of `current_exe()` (`exe_dir`,
/// `exe_dir/..`, `exe_dir/../..`), and `CARGO_MANIFEST_DIR/slots`.
pub fn resolve_seed_slots_dir(
    explicit: Option<&Path>,
    user: &Path,
    home_slots: &Path,
) -> Result<Option<PathBuf>, String> {
    discover_seed_slots(
        explicit,
        user,
        home_slots,
        env::current_dir().ok().as_deref(),
        env::current_exe().ok().as_deref(),
        option_env!("CARGO_MANIFEST_DIR").map(Path::new),
    )
}

fn discover_seed_slots(
    explicit: Option<&Path>,
    user: &Path,
    home_slots: &Path,
    cwd: Option<&Path>,
    exe: Option<&Path>,
    manifest: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    validate_slot_layers(None, user)?;
    let candidates = seed_candidates(explicit, home_slots, cwd, exe, manifest)?;
    for seed in &candidates {
        validate_slot_layers(Some(seed), user)?;
    }
    Ok(candidates.into_iter().next())
}

fn seed_candidates(
    explicit: Option<&Path>,
    home_slots: &Path,
    cwd: Option<&Path>,
    exe: Option<&Path>,
    manifest: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    let mut candidates = Vec::new();
    if let Some(dir) = explicit {
        validate_explicit_seed(dir)?;
        candidates.push(dir.to_path_buf());
    }
    // A home coincidence is meaningful only on an actual supervised layout. A
    // relocated bin/kervex beside slots/ must not gain write access via --home.
    let supervised_home = exe.and_then(supervised_home);
    let home_parent = home_slots.parent().map(resolved_path).transpose()?;
    let mut implicit = Vec::new();
    if let Some(cwd) = cwd {
        let slots = cwd.join("slots");
        implicit.push((slots, !is_kervex_source_root(cwd)));
    }
    if let Some(exe_dir) = exe.and_then(Path::parent) {
        implicit.extend(
            exe_dir
                .ancestors()
                .take(3)
                .map(|dir| (dir.join("slots"), true)),
        );
    }
    if let Some(manifest) = manifest {
        implicit.push((manifest.join("slots"), false));
    }
    // A copied core loses the original executable path. When the conventional
    // installation is still visible in the same prefix, keep its seed protected.
    if let Some(home) = &supervised_home {
        if [home.join("bin/kervex"), home.join("kervex")]
            .iter()
            .any(|exe| exe.is_file())
        {
            implicit.push((home.join("slots"), false));
        }
    }
    for (slots, may_be_supervised_home) in implicit {
        if !is_seed_candidate(&slots)? {
            continue;
        }
        // Compare directory entries: the parent of `slots`, not the resolved
        // `slots` leaf. An installation can share the home entry's referent.
        if !(may_be_supervised_home
            && supervised_home.is_some()
            && supervised_home == home_parent
            && home_slots.file_name() == slots.file_name()
            && slots.parent().map(resolved_path).transpose()? == home_parent)
        {
            candidates.push(slots);
        }
    }
    Ok(candidates)
}

pub(crate) fn validate_distribution_write_root(user: &Path) -> Result<(), String> {
    validate_slot_layers(None, user)?;
    validate_seed_writes(None, user, &mutation_parent_and_referent(user)?)
}

fn runtime_seed_candidates() -> Result<Vec<PathBuf>, String> {
    let exe = env::current_exe().ok();
    // Direct write callers have no CLI home. A verified supervised ancestor
    // is sufficient to recover the conventional home used by that executable.
    let home = exe
        .as_deref()
        .and_then(supervised_home)
        .unwrap_or_else(|| resolve_home(None));
    seed_candidates(
        None,
        &home.join("slots"),
        env::current_dir().ok().as_deref(),
        exe.as_deref(),
        option_env!("CARGO_MANIFEST_DIR").map(Path::new),
    )
}

/// Admit a non-slot output (work, journal, ledger or gate store) at its configured path.
pub(crate) fn validate_output_path(seed: Option<&Path>, target: &Path) -> Result<(), String> {
    let location = mutation_parent_and_referent(target)?;
    reject_twin_write(target, &location)?;
    validate_seed_writes(seed, target, &location)
}

/// Check the known type of command paths without opening contents or creating outputs.
pub fn validate_operation_paths(
    files: &[&Path],
    input_dirs: &[&Path],
    output_dirs: &[&Path],
) -> Result<(), String> {
    for (paths, directory, allow_missing) in [
        (files, false, false),
        (input_dirs, true, false),
        (output_dirs, true, true),
    ] {
        for path in paths {
            let kind = if directory { "directory" } else { "regular file" };
            match path.metadata() {
                Ok(meta) if if directory { meta.is_dir() } else { meta.is_file() } => {}
                Err(err) if allow_missing && err.kind() == std::io::ErrorKind::NotFound => {
                    for parent in path.ancestors().take_while(|p| !p.as_os_str().is_empty()) {
                        if parent.is_dir() { break; }
                        match parent.symlink_metadata() {
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                            _ => return Err(format!("{} must be a directory", parent.display())),
                        }
                    }
                }
                Ok(_) => return Err(format!("{} must be a {kind}", path.display())),
                Err(err) => return Err(format!("{} must be a {kind}: {err}", path.display())),
            }
        }
    }
    Ok(())
}

pub(crate) fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if !path.metadata().is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0) {
        return false;
    }
    unsafe extern "C" { fn access(path: *const std::ffi::c_char, mode: i32) -> i32; }
    std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .is_ok_and(|name| unsafe { access(name.as_ptr(), 1) == 0 }) // X_OK
}

pub fn executable_on_path(name: &std::ffi::OsStr) -> Option<PathBuf> {
    lookup_on_path(name, env::var_os("PATH").as_deref(), None)
}

pub(crate) fn require_tool(name: &str) -> Result<PathBuf, String> {
    executable_on_path(std::ffi::OsStr::new(name))
        .ok_or_else(|| format!("requires an executable {name} on PATH"))
}

fn lookup_on_path(name: &std::ffi::OsStr, path: Option<&std::ffi::OsStr>, child_dir: Option<&Path>) -> Option<PathBuf> {
    let base = child_dir.unwrap_or_else(|| Path::new(""));
    env::split_paths(path?).find_map(|dir| executable_path(&base.join(dir).join(name)))
}

/// Resolve a bare name on PATH, or a slash-bearing selection in the caller's
/// directory. Return the accepted absolute spelling, not the symlink referent.
pub(crate) fn resolve_executable(binary: &Path) -> Option<PathBuf> {
    resolve_executable_with_path(binary, env::var_os("PATH").as_deref(), None)
}

pub(crate) fn resolve_executable_with_path(binary: &Path, path: Option<&std::ffi::OsStr>, child_dir: Option<&Path>) -> Option<PathBuf> {
    if binary.as_os_str().as_encoded_bytes().contains(&b'/') {
        executable_path(binary)
    } else {
        lookup_on_path(binary.as_os_str(), path, child_dir)
    }
}

pub(crate) fn executable_path(candidate: &Path) -> Option<PathBuf> {
    let path = if candidate.is_absolute() { candidate.to_path_buf() } else { env::current_dir().ok()?.join(candidate) };
    is_executable_file(&path).then_some(())?;
    std::path::absolute(path).ok()
}

fn validate_seed_writes(
    seed: Option<&Path>,
    target: &Path,
    location: &[PathBuf; 2],
) -> Result<(), String> {
    for seed in runtime_seed_candidates()?.iter().map(PathBuf::as_path).chain(seed) {
        reject_seed_write(seed, target, location)?;
    }
    Ok(())
}

fn is_twin_boot_dir(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .and_then(|s| s.strip_prefix(".boot-"))
        .is_some_and(|hex| {
            hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

fn supervised_home(exe: &Path) -> Option<PathBuf> {
    let exe = exe.canonicalize().ok()?;
    let bin_dir = exe.parent()?;
    let state = bin_dir.parent()?;
    let dir_name = bin_dir.file_name()?;
    let is_slot_dir = dir_name == "slots";
    let is_boot_core = is_twin_boot_dir(dir_name) && exe.file_name()? == "core";
    if (!is_slot_dir && !is_boot_core)
        || state.file_name()? != "twin"
        || is_twin_state_dir(state).ok() != Some(true)
    {
        return None;
    }
    state.parent().map(Path::to_path_buf)
}

pub(crate) fn validate_explicit_seed(dir: &Path) -> Result<(), String> {
    if !is_seed_candidate(dir)? {
        return Err(format!(
            "invalid explicit seed slots directory: {}",
            dir.display()
        ));
    }
    Ok(())
}

fn is_twin_state_dir(dir: &Path) -> Result<bool, String> {
    match dir.join("twin_state.json").symlink_metadata() {
        Ok(_) => Ok(true), // Protect even damaged or incomplete state directories.
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(err) => Err(format!(
            "cannot inspect Twin state at '{}': {err}",
            dir.display()
        )),
    }
}

pub fn validate_outside_twin(target: &Path) -> Result<(), String> {
    reject_twin_write(target, &mutation_parent_and_referent(target)?)
}

fn twin_ancestor(
    target: &Path,
    [parent, referent]: &[PathBuf; 2],
) -> Result<Option<PathBuf>, String> {
    let absolute = std::path::absolute(target).map_err(|err| err.to_string())?;
    for ancestor in absolute
        .ancestors()
        .chain(parent.ancestors())
        .chain(referent.ancestors())
    {
        if is_twin_state_dir(ancestor)? {
            return Ok(Some(ancestor.to_path_buf()));
        }
    }
    Ok(None)
}

fn reject_twin_write(target: &Path, location: &[PathBuf; 2]) -> Result<(), String> {
    if let Some(ancestor) = twin_ancestor(target, location)? {
        return Err(format!(
            "write target '{}' is inside Twin state directory '{}'",
            target.display(),
            ancestor.display()
        ));
    }
    Ok(())
}

fn mutation_parent_and_referent(path: &Path) -> Result<[PathBuf; 2], String> {
    let absolute = std::path::absolute(path).map_err(|err| err.to_string())?;
    let parent = absolute.parent().unwrap_or(&absolute);
    Ok([resolved_path(parent)?, resolved_path(&absolute)?])
}

fn reject_seed_write(
    seed: &Path,
    target: &Path,
    [parent, referent]: &[PathBuf; 2],
) -> Result<(), String> {
    let [seed_parent, seed_referent] = mutation_parent_and_referent(seed)?;
    let seed_entry = seed.file_name().map(|name| seed_parent.join(name));
    let target_entry = target.file_name().map(|name| parent.join(name));
    // Protect both the seed's contents and the entry used to reach them.
    for protected in std::iter::once(&seed_referent).chain(seed_entry.as_ref()) {
        let overlaps = |path: &Path| path.starts_with(protected) || protected.starts_with(path);
        if parent.starts_with(protected)
            || overlaps(referent)
            || target_entry.as_deref().is_some_and(overlaps)
        {
            return Err(format!(
                "write target '{}' or its parent overlaps seed '{}'",
                target.display(),
                seed.display()
            ));
        }
    }
    Ok(())
}

fn contains_twin_storage(dir: &Path) -> Result<bool, String> {
    let metadata = match dir.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.to_string()),
    };
    if !metadata.is_dir() {
        return Ok(false);
    }
    if is_twin_state_dir(dir)? {
        return Ok(true);
    }
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        if contains_twin_storage(&entry.map_err(|e| e.to_string())?.path())? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_seed_candidate(dir: &Path) -> Result<bool, String> {
    Ok(dir.is_dir() && twin_ancestor(dir, &mutation_parent_and_referent(dir)?)?.is_none())
}

/// Resolve existing ancestors physically, including symlinks, before appending a new path.
pub(crate) fn resolved_path(path: &Path) -> Result<PathBuf, String> {
    fn resolve(path: &Path) -> Result<PathBuf, String> {
        match path.canonicalize() {
            Ok(real) => Ok(real),
            Err(err)
                if err.kind() == std::io::ErrorKind::NotFound
                    && path
                        .symlink_metadata()
                        .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) =>
            {
                let parent = path.parent().ok_or_else(|| err.to_string())?;
                let name = path
                    .file_name()
                    .ok_or_else(|| format!("non-normalized path: {}", path.display()))?;
                Ok(resolve(parent)?.join(name))
            }
            Err(err) => Err(format!("cannot resolve '{}': {err}", path.display())),
        }
    }
    resolve(&std::path::absolute(path).map_err(|e| e.to_string())?)
}

/// Reject overlapping layers, not merely equal lexical root names.
pub fn validate_slot_layers(seed: Option<&Path>, user: &Path) -> Result<(), String> {
    let location = mutation_parent_and_referent(user)?;
    reject_twin_write(user, &location)?;
    let referent = &location[1];
    if referent.exists() && !referent.is_dir() {
        return Err("writable slot layer is not a directory".to_string());
    }
    if let Some(seed) = seed {
        if seed.exists() && !seed.is_dir() {
            return Err("seed slot layer is not a directory".to_string());
        }
        reject_seed_write(seed, user, &location)?;
    }
    Ok(())
}

pub(crate) fn validate_slot_write(
    seed: Option<&Path>,
    user: &Path,
    target: &Path,
) -> Result<(), String> {
    validate_slot_layers(seed, user)?;
    let location = mutation_parent_and_referent(target)?;
    reject_twin_write(target, &location)?;
    let [parent, referent] = &location;
    let user = resolved_path(user)?;
    if !referent.starts_with(&user) || !parent.starts_with(&user) {
        return Err(format!(
            "slot write target or its parent escapes the user layer: {}",
            target.display()
        ));
    }
    validate_seed_writes(seed, target, &location)
}

/// Admit a directory replacement without walking unrelated user slots or following read-only links.
pub(crate) fn validate_twin_replacement(target: &Path) -> Result<(), String> {
    validate_outside_twin(target)?;
    if contains_twin_storage(target)? {
        return Err(format!(
            "slot replacement contains Twin storage: {}",
            target.display()
        ));
    }
    Ok(())
}

/// Returns `true` when `dir` looks like a Kervex Rust source root (`src/lib.rs` + `Cargo.toml`).
pub fn is_kervex_source_root(dir: &Path) -> bool {
    if !dir.join("src/lib.rs").is_file() {
        return false;
    }
    let cargo_toml = dir.join("Cargo.toml");
    let Ok(contents) = crate::gate::read_regular_text(&cargo_toml) else {
        return false;
    };
    contents.contains("name = \"kervex\"")
}

/// Detects the Kervex Rust source root for Core Self-Evolution (`/evolve-core`).
pub fn detect_source_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        return Some(dir.to_path_buf());
    }
    if let Ok(env_src) = env::var(ENV_KERVEX_SOURCE_DIR) {
        let trimmed = env_src.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if is_kervex_source_root(&p) {
                return Some(p);
            }
        }
    }
    if let Ok(cwd) = env::current_dir() {
        if is_kervex_source_root(&cwd) {
            return Some(cwd);
        }
    }
    if let Ok(exe) = env::current_exe() {
        let mut cursor = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = cursor {
                if is_kervex_source_root(dir) {
                    return Some(dir.to_path_buf());
                }
                cursor = dir.parent();
            } else {
                break;
            }
        }
    }
    if let Some(manifest_dir) = option_env!("CARGO_MANIFEST_DIR") {
        let p = PathBuf::from(manifest_dir);
        if is_kervex_source_root(&p) {
            return Some(p);
        }
    }
    None
}

/// Searches beside the running executable first, then on `$PATH`, for `name`.
pub fn find_sibling_or_path_binary(name: &str) -> Option<PathBuf> {
    installed_exe_dir()
        .and_then(|dir| executable_path(&dir.join(name)))
        .or_else(|| executable_on_path(std::ffi::OsStr::new(name)))
}

/// Directory of the installed Kervex executables. A supervised Core runs a private
/// boot copy under the Twin home, so it uses the directory its supervisor reports.
pub fn installed_exe_dir() -> Option<PathBuf> {
    match env::var_os(crate::twin::ENV_TWIN_INSTALL_DIR).filter(|dir| !dir.is_empty()) {
        Some(dir) => Some(PathBuf::from(dir)),
        None => env::current_exe().ok()?.parent().map(Path::to_path_buf),
    }
}

/// The backend instance and availability observed at selection, not a name to re-resolve.
pub struct SelectedBackend {
    pub name: String,
    pub backend: Box<dyn AgentBackend>,
    pub available: bool,
}

/// Selects and retains the probed AI synthesis backend.
///
/// Order:
/// 1. Explicit `--backend <name>` (unless empty or `"auto"`)
/// 2. `$KERVEX_BACKEND` (unless empty or `"auto"`)
/// 3. First available built-in backend in order: `codex` -> `claude` -> `agy`
/// 4. The probed Codex instance as a placeholder so offline `/slots` and `/call` still work.
pub fn auto_detect_backend(explicit: Option<&str>) -> Result<SelectedBackend, AgentError> {
    let registry = BackendRegistry::new();
    let probe = |name: &str, backend: Box<dyn AgentBackend>| SelectedBackend {
        available: backend.probe().available,
        name: name.to_owned(),
        backend,
    };
    let configured = env::var(ENV_KERVEX_BACKEND).ok();
    if let Some(name) = explicit.into_iter().chain(configured.as_deref())
        .map(str::trim).find(|name| !name.is_empty() && !name.eq_ignore_ascii_case("auto"))
    {
        return Ok(probe(name, registry.create_by_name(name)?));
    }

    let codex = probe("codex", registry.create(&BackendKind::CodexAppServer)?);
    if codex.available {
        return Ok(codex);
    }
    for (alias, kind) in [
        ("claude", BackendKind::ClaudeCode),
        ("agy", BackendKind::Agy),
    ] {
        let selected = probe(alias, registry.create(&kind)?);
        if selected.available {
            return Ok(selected);
        }
    }
    Ok(codex)
}

pub(crate) fn resolve_relative_path(base_dir: Option<&Path>, raw: &str) -> PathBuf {
    let path = PathBuf::from(raw);
    match base_dir {
        Some(dir) if path.is_relative() => dir.join(path),
        _ => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kervex_paths_layout_matches_home() {
        let p = KervexPaths::from_home(PathBuf::from("/tmp/kervex-home-test"));
        assert_eq!(p.home, PathBuf::from("/tmp/kervex-home-test"));
        assert_eq!(p.twin_dir, PathBuf::from("/tmp/kervex-home-test/twin"));
        assert_eq!(
            p.journal_dir,
            PathBuf::from("/tmp/kervex-home-test/journal")
        );
        assert_eq!(p.work_dir, PathBuf::from("/tmp/kervex-home-test/work"));
        assert_eq!(p.mukoz_store, PathBuf::from("/tmp/kervex-home-test/mukoz"));
        assert_eq!(
            p.user_slots_dir,
            PathBuf::from("/tmp/kervex-home-test/slots")
        );
        assert_eq!(
            p.evolutions_dir,
            PathBuf::from("/tmp/kervex-home-test/evolutions")
        );
    }

    #[test]
    fn detects_kervex_source_root_at_manifest_dir() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        assert!(is_kervex_source_root(&manifest_dir));
        assert!(!is_kervex_source_root(&manifest_dir.join("src")));
        let detected = detect_source_dir(None);
        assert_eq!(detected, Some(manifest_dir));
    }

    #[test]
    fn explicit_overrides_win_for_home_and_slots() {
        let explicit_home = PathBuf::from("/tmp/custom-kervex-home");
        assert_eq!(resolve_home(Some(&explicit_home)), explicit_home);

        let explicit_slots = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("slots");
        assert_eq!(
            resolve_seed_slots_dir(Some(&explicit_slots), &explicit_home, &explicit_home).unwrap(),
            Some(explicit_slots)
        );
    }

    #[test]
    fn twin_binary_storage_is_not_a_seed_candidate() {
        let root = env::temp_dir().join(format!("kervex-paths-twin-{}", std::process::id()));
        let slots = root.join("slots");
        std::fs::create_dir_all(&slots).unwrap();
        assert!(is_seed_candidate(&slots).unwrap());
        std::fs::write(root.join("twin_state.json"), "{}").unwrap();
        assert!(!is_seed_candidate(&slots).unwrap());
        assert!(
            resolve_seed_slots_dir(Some(&slots), &root.join("user"), &root.join("user")).is_err()
        );
        assert!(validate_slot_layers(Some(&slots), &slots).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn discovery_skips_populated_user_ancestors_and_preserves_absence() {
        let root = env::temp_dir().join(format!("kervex-discovery-review-{}", std::process::id()));
        let user = root.join("home/slots");
        let twin = root.join("home/twin");
        let manifest = root.join("distributed");
        for dir in [&user, &twin.join("slots"), &manifest.join("slots")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(twin.join("twin_state.json"), "{}").unwrap();
        let exe = twin.join("slots/core-a");
        std::fs::write(&exe, "fixture executable path").unwrap();
        assert_eq!(
            discover_seed_slots(
                None,
                &user,
                &user,
                Some(&root.join("home")),
                Some(&exe),
                Some(&manifest)
            )
            .unwrap(),
            Some(manifest.join("slots"))
        );
        assert_eq!(
            discover_seed_slots(
                None,
                &user,
                &user,
                Some(&root.join("home")),
                Some(&exe),
                None
            )
            .unwrap(),
            None
        );
        for explicit in [user.clone(), twin.join("slots"), root.join("missing")] {
            assert!(discover_seed_slots(Some(&explicit), &user, &user, None, None, None).is_err());
        }
        assert!(validate_slot_layers(None, &twin.join("slots")).is_err());
        assert!(validate_slot_layers(None, &twin.join("slots/new-user-layer")).is_err());
        assert!(discover_seed_slots(
            None,
            &manifest.join("slots/nested"),
            &user,
            Some(&manifest),
            None,
            None
        )
        .is_err());
        let override_user = root.join("override-user");
        assert_eq!(
            discover_seed_slots(
                None,
                &override_user,
                &user,
                Some(&root.join("home")),
                Some(&exe),
                Some(&manifest)
            )
            .unwrap(),
            Some(manifest.join("slots"))
        );
        assert!(discover_seed_slots(
            None,
            &manifest.join("slots"),
            &user,
            Some(&manifest),
            Some(&exe),
            Some(&manifest)
        )
        .is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn every_seed_candidate_is_protected_even_behind_a_higher_priority_seed() {
        let root = env::temp_dir().join(format!("kervex-all-seed-roots-{}", std::process::id()));
        let cwd = root.join("checkout");
        let manifest = root.join("manifest");
        let prefix = root.join("installation");
        let explicit = root.join("explicit/slots");
        let exe = prefix.join("bin/tools/kervex");
        let candidates = [
            cwd.join("slots"),
            prefix.join("bin/tools/slots"),
            prefix.join("bin/slots"),
            prefix.join("slots"),
            manifest.join("slots"),
            explicit.clone(),
        ];
        for candidate in &candidates {
            std::fs::create_dir_all(candidate).unwrap();
        }
        std::fs::write(&exe, "fixture").unwrap();
        for seed in &candidates {
            for user in [
                seed.clone(),
                seed.join("nested"),
                seed.parent().unwrap().to_path_buf(),
            ] {
                assert!(
                    discover_seed_slots(
                        Some(&explicit),
                        &user,
                        seed,
                        Some(&cwd),
                        Some(&exe),
                        Some(&manifest)
                    )
                    .is_err(),
                    "writable {} must not overlap candidate {}",
                    user.display(),
                    seed.display()
                );
            }
        }
        assert!(discover_seed_slots(
            None,
            &prefix.join("slots"),
            &prefix.join("slots"),
            None,
            Some(&exe),
            None
        )
        .is_err());
        let user = root.join("isolated-user");
        assert_eq!(
            discover_seed_slots(
                Some(&explicit),
                &user,
                &user,
                Some(&cwd),
                Some(&exe),
                Some(&manifest)
            )
            .unwrap(),
            Some(explicit)
        );
        assert_eq!(
            discover_seed_slots(None, &user, &user, Some(&cwd), Some(&exe), Some(&manifest))
                .unwrap(),
            Some(cwd.join("slots"))
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn round5_packaged_cwd_keeps_its_seed_role_through_a_home_alias() {
        let root = env::temp_dir().join(format!("kervex-packaged-cwd-{}", std::process::id()));
        let release = root.join("release");
        let seed = release.join("slots");
        let home = root.join("home");
        let state = home.join("twin");
        let exe = state.join("slots/core-a");
        std::fs::create_dir_all(&seed).unwrap();
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, "core fixture").unwrap();
        std::fs::write(state.join("twin_state.json"), "{}").unwrap();
        std::fs::write(seed.join("sentinel"), "packaged seed").unwrap();
        let home_slots = home.join("slots");
        std::os::unix::fs::symlink(&seed, &home_slots).unwrap();
        let result = discover_seed_slots(
            None, &home_slots, &home_slots, Some(&release), Some(&exe), None,
        );
        assert!(
            result.as_ref().is_err_and(|err| err.contains("overlaps seed")),
            "a distinct packaged cwd seed must not be skipped: {result:?}"
        );
        assert_eq!(
            std::fs::read_to_string(seed.join("sentinel")).unwrap(),
            "packaged seed"
        );
        assert_eq!(std::fs::read_dir(&seed).unwrap().count(), 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn supervised_boot_snapshot_recognizes_home_slots_as_writable_not_seed() {
        let root = env::temp_dir().join(format!("kervex-boot-snapshot-home-{}", std::process::id()));
        let home = root.join("home");
        let user = home.join("slots");
        let twin = home.join("twin");
        let boot_dir = twin.join(format!(".boot-{}", "a".repeat(64)));
        let manifest = root.join("distributed");
        for dir in [&user, &boot_dir, &manifest.join("slots")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(twin.join("twin_state.json"), "{}").unwrap();
        let boot_exe = boot_dir.join("core");
        std::fs::write(&boot_exe, "fixture boot executable").unwrap();

        assert_eq!(
            supervised_home(&boot_exe),
            Some(home.canonicalize().unwrap())
        );
        assert_eq!(
            discover_seed_slots(
                None,
                &user,
                &user,
                Some(&home),
                Some(&boot_exe),
                Some(&manifest)
            )
            .unwrap(),
            Some(manifest.join("slots"))
        );
        assert_eq!(
            discover_seed_slots(None, &user, &user, Some(&home), Some(&boot_exe), None).unwrap(),
            None
        );

        for (dir_name, file_name) in [
            (".boot-short", "core"),
            ("other", "core"),
            (&format!(".boot-{}", "b".repeat(64)), "not-core"),
        ] {
            let bad_dir = twin.join(dir_name);
            std::fs::create_dir_all(&bad_dir).unwrap();
            let bad_exe = bad_dir.join(file_name);
            std::fs::write(&bad_exe, "fixture").unwrap();
            assert_eq!(supervised_home(&bad_exe), None, "{bad_exe:?}");
            assert!(
                discover_seed_slots(None, &user, &user, None, Some(&bad_exe), None).is_err(),
                "{bad_exe:?} must not treat home/slots as supervised"
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
