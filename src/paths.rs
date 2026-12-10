//! Centralized path, binary, source-tree, and backend auto-discovery for Kervex.
//!
//! Enables zero-configuration public launches (`kervex` / `cargo run`) while
//! keeping every path deterministic and overrideable via CLI flags or environment
//! variables (`KERVEX_HOME`, `KERVEX_BACKEND`, `KERVEX_SOURCE_DIR`).

use crate::agent::{BackendKind, BackendRegistry};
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
    validate_distribution_roots(user, cwd, manifest)?;
    if let Some(dir) = explicit {
        validate_explicit_seed(dir)?;
        validate_slot_layers(Some(dir), user)?;
        return Ok(Some(dir.to_path_buf()));
    }
    validate_slot_layers(None, user)?;
    let home_slots = resolved_path(home_slots)?;
    let mut candidates = Vec::new();
    if let Some(cwd) = cwd {
        candidates.push(cwd.join("slots"));
    }
    if let Some(exe_dir) = exe.and_then(Path::parent) {
        candidates.extend(exe_dir.ancestors().take(3).map(|dir| dir.join("slots")));
    }
    if let Some(manifest) = manifest {
        candidates.push(manifest.join("slots"));
    }
    for slots in candidates {
        if is_seed_candidate(&slots) && resolved_path(&slots)? != home_slots {
            validate_slot_layers(Some(&slots), user)?;
            return Ok(Some(slots));
        }
    }
    Ok(None)
}

fn validate_distribution_roots(
    user: &Path,
    cwd: Option<&Path>,
    manifest: Option<&Path>,
) -> Result<(), String> {
    for root in cwd
        .filter(|dir| is_kervex_source_root(dir))
        .into_iter()
        .chain(manifest)
    {
        let seed = root.join("slots");
        if seed.is_dir() {
            validate_slot_layers(Some(&seed), user)?;
        }
    }
    Ok(())
}

pub(crate) fn validate_distribution_write_root(user: &Path) -> Result<(), String> {
    validate_distribution_roots(
        user,
        env::current_dir().ok().as_deref(),
        option_env!("CARGO_MANIFEST_DIR").map(Path::new),
    )
}

pub(crate) fn validate_explicit_seed(dir: &Path) -> Result<(), String> {
    if !dir.is_dir() || is_twin_slots(dir) {
        return Err(format!(
            "invalid explicit seed slots directory: {}",
            dir.display()
        ));
    }
    Ok(())
}

fn is_twin_slots(dir: &Path) -> bool {
    let in_twin_slots = |dir: &Path| {
        dir.ancestors().any(|dir| {
            dir.file_name().is_some_and(|name| name == "slots")
                && dir
                    .parent()
                    .is_some_and(|parent| parent.join("twin_state.json").is_file())
        })
    };
    in_twin_slots(dir) || resolved_path(dir).is_ok_and(|dir| in_twin_slots(&dir))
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
    if dir.join("twin_state.json").is_file() && dir.join("slots").is_dir() {
        return Ok(true);
    }
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        if contains_twin_storage(&entry.map_err(|e| e.to_string())?.path())? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_seed_candidate(dir: &Path) -> bool {
    dir.is_dir() && !is_twin_slots(dir)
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
    if is_twin_slots(user) {
        return Err("Twin binary storage is not a writable slot layer".to_string());
    }
    let user = resolved_path(user)?;
    if user.exists() && !user.is_dir() {
        return Err("writable slot layer is not a directory".to_string());
    }
    if let Some(seed) = seed {
        if is_twin_slots(seed) {
            return Err("Twin binary storage is not a seed slot layer".to_string());
        }
        let seed = resolved_path(seed)?;
        if seed.exists() && !seed.is_dir() {
            return Err("seed slot layer is not a directory".to_string());
        }
        if seed.starts_with(&user) || user.starts_with(&seed) {
            return Err(
                "seed slots and writable user slots must be disjoint directories".to_string(),
            );
        }
    }
    Ok(())
}

pub(crate) fn validate_slot_write(
    seed: Option<&Path>,
    user: &Path,
    target: &Path,
) -> Result<(), String> {
    validate_slot_layers(seed, user)?;
    let physical = resolved_path(target)?;
    let is_state_record = |path: &Path| {
        path.file_name()
            .is_some_and(|name| name == "twin_state.json")
            && path
                .parent()
                .is_some_and(|parent| parent.join("slots").is_dir())
            && path.is_file()
    };
    if is_twin_slots(target) || is_state_record(target) || is_state_record(&physical) {
        return Err(format!(
            "slot write targets Twin state storage: {}",
            target.display()
        ));
    }
    let seed = seed.map(resolved_path).transpose()?;
    if !physical.starts_with(resolved_path(user)?)
        || seed.as_ref().is_some_and(|seed| physical.starts_with(seed))
    {
        return Err(format!(
            "slot write escapes the user layer: {}",
            physical.display()
        ));
    }
    Ok(())
}

/// Admit a directory replacement without walking unrelated user slots or following read-only links.
pub(crate) fn validate_slot_replace(
    seed: Option<&Path>,
    user: &Path,
    target: &Path,
) -> Result<(), String> {
    validate_slot_write(seed, user, target)?;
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
    let Ok(contents) = std::fs::read_to_string(cargo_toml) else {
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
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Auto-detects which AI synthesis backend to use and whether its CLI is locally available.
///
/// Order:
/// 1. Explicit `--backend <name>` (unless empty or `"auto"`)
/// 2. `$KERVEX_BACKEND` (unless empty or `"auto"`)
/// 3. First available built-in backend in order: `codex` -> `claude` -> `agy`
/// 4. Fallback `("codex", false)` so offline `/slots` and `/call` still launch cleanly.
pub fn auto_detect_backend(explicit: Option<&str>) -> (String, bool) {
    let registry = BackendRegistry::new();

    if let Some(raw) = explicit {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("auto") {
            let available = registry
                .create_by_name(trimmed)
                .ok()
                .map(|b| b.probe().available)
                .unwrap_or(true);
            return (trimmed.to_string(), available);
        }
    }

    if let Ok(env_backend) = env::var(ENV_KERVEX_BACKEND) {
        let trimmed = env_backend.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("auto") {
            let available = registry
                .create_by_name(trimmed)
                .ok()
                .map(|b| b.probe().available)
                .unwrap_or(true);
            return (trimmed.to_string(), available);
        }
    }

    for (alias, kind) in [
        ("codex", BackendKind::CodexAppServer),
        ("claude", BackendKind::ClaudeCode),
        ("agy", BackendKind::Agy),
    ] {
        if let Ok(backend) = registry.create(&kind) {
            if backend.probe().available {
                return (alias.to_string(), true);
            }
        }
    }

    ("codex".to_string(), false)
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
        assert!(is_seed_candidate(&slots));
        std::fs::write(root.join("twin_state.json"), "{}").unwrap();
        assert!(!is_seed_candidate(&slots));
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
}
