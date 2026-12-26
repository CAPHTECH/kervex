//! Runtime path layout, CLI path validation, and Twin directory protection contracts.
//!
//! Derived from `src/paths.rs`. See `[Q12]` for which Kervex-specific discovery helpers
//! stay outside `kervex-core`.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

pub const DEFAULT_ENV_HOME: &str = "KERVEX_HOME";
pub const DEFAULT_ENV_INSTALL_DIR: &str = "KERVEX_TWIN_INSTALL_DIR";

/// Standard Twin-managed runtime directories derived from an application home directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwinPaths {
    pub home: PathBuf,
    pub twin_dir: PathBuf,
    pub journal_dir: PathBuf,
    pub work_dir: PathBuf,
    pub user_slots_dir: PathBuf,
    pub evolutions_dir: PathBuf,
}

impl TwinPaths {
    pub fn from_home(home: PathBuf) -> Self {
        let twin_dir = home.join("twin");
        let journal_dir = home.join("journal");
        let work_dir = home.join("work");
        let user_slots_dir = home.join("slots");
        let evolutions_dir = home.join("evolutions");
        Self {
            home,
            twin_dir,
            journal_dir,
            work_dir,
            user_slots_dir,
            evolutions_dir,
        }
    }
}

/// Resolves installed executables relative to the supervising install dir or `PATH`.
pub trait ExecutableResolver {
    fn installed_exe_dir(&self) -> Option<PathBuf>;
    fn executable_on_path(&self, name: &OsStr) -> Option<PathBuf>;
    fn find_sibling_or_path_binary(&self, name: &str) -> Option<PathBuf>;
}

/// Path validation and Twin state confinement guards.
pub trait PathGuardPort {
    /// Read a CLI path flag value, rejecting missing or empty (`""`) values.
    fn next_cli_path<'a>(
        &self,
        args: &'a [String],
        index: &mut usize,
        flag: &str,
    ) -> Result<&'a str, String>;

    /// Reject `target` if it or any ancestor/symlink referent resides inside Twin state.
    fn validate_outside_twin(&self, target: &Path) -> Result<(), String>;

    /// Check expected filesystem types for input files, input dirs, and output dirs
    /// without opening contents or creating missing outputs.
    fn validate_operation_paths(
        &self,
        files: &[&Path],
        input_dirs: &[&Path],
        output_dirs: &[&Path],
    ) -> Result<(), String>;
}
