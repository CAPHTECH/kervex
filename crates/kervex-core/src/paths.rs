//! Executable resolution and Twin path confinement guards.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use kervex_core_spec::{
    ExecutableResolver, PathGuardPort, ProcessRunner, SafeFs, DEFAULT_ENV_INSTALL_DIR,
};

use crate::fs::PosixSafeFs;
use crate::proc::PosixProcessRunner;

/// Default executable resolver checking `KERVEX_TWIN_INSTALL_DIR`, `current_exe()`, and `PATH`.
#[derive(Debug, Clone, Copy, Default)]
pub struct StdExecutableResolver;

impl ExecutableResolver for StdExecutableResolver {
    fn installed_exe_dir(&self) -> Option<PathBuf> {
        match std::env::var_os(DEFAULT_ENV_INSTALL_DIR).filter(|dir| !dir.is_empty()) {
            Some(dir) => Some(PathBuf::from(dir)),
            None => std::env::current_exe()
                .ok()?
                .parent()
                .map(Path::to_path_buf),
        }
    }

    fn executable_on_path(&self, name: &OsStr) -> Option<PathBuf> {
        let path_env = std::env::var_os("PATH");
        PosixProcessRunner.resolve_executable(Path::new(name), path_env.as_deref(), None)
    }

    fn find_sibling_or_path_binary(&self, name: &str) -> Option<PathBuf> {
        self.installed_exe_dir()
            .and_then(|dir| {
                let candidate = dir.join(name);
                let abs = if candidate.is_absolute() {
                    candidate
                } else {
                    std::env::current_dir().ok()?.join(candidate)
                };
                PosixSafeFs
                    .is_executable_file(&abs)
                    .then(|| std::path::absolute(abs).ok())
                    .flatten()
            })
            .or_else(|| self.executable_on_path(OsStr::new(name)))
    }
}

/// Default CLI path validation and Twin state confinement guard.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultPathGuard;

fn is_twin_state_dir(dir: &Path, state_filename: &str) -> Result<bool, String> {
    match std::fs::symlink_metadata(dir.join(state_filename)) {
        Ok(_) => Ok(true),
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(false)
        }
        Err(err) => Err(format!(
            "cannot inspect Twin state at '{}': {err}",
            dir.display()
        )),
    }
}

fn resolved_path(path: &Path) -> Result<PathBuf, String> {
    fn resolve(path: &Path) -> Result<PathBuf, String> {
        match std::fs::canonicalize(path) {
            Ok(real) => Ok(real),
            Err(err)
                if err.kind() == ErrorKind::NotFound
                    && std::fs::symlink_metadata(path)
                        .is_err_and(|e| e.kind() == ErrorKind::NotFound) =>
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
    let abs = std::path::absolute(path).map_err(|e| e.to_string())?;
    resolve(&abs)
}

impl PathGuardPort for DefaultPathGuard {
    fn next_cli_path<'a>(
        &self,
        args: &'a [String],
        index: &mut usize,
        flag: &str,
    ) -> Result<&'a str, String> {
        *index += 1;
        match args.get(*index).map(String::as_str) {
            Some("") => Err(format!("{flag} path must not be empty")),
            Some(path) => Ok(path),
            None => Err(format!("missing value for {flag}")),
        }
    }

    fn validate_outside_twin(&self, target: &Path) -> Result<(), String> {
        let abs = std::path::absolute(target).map_err(|e| e.to_string())?;
        let parent = abs.parent().unwrap_or(&abs);
        let resolved_parent = resolved_path(parent)?;
        let resolved_target = resolved_path(&abs)?;
        for ancestor in abs
            .ancestors()
            .chain(resolved_parent.ancestors())
            .chain(resolved_target.ancestors())
        {
            if is_twin_state_dir(ancestor, "twin_state.json")? {
                return Err(format!(
                    "write target '{}' is inside Twin state directory '{}'",
                    target.display(),
                    ancestor.display()
                ));
            }
        }
        Ok(())
    }

    fn validate_operation_paths(
        &self,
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
                let kind = if directory {
                    "directory"
                } else {
                    "regular file"
                };
                match std::fs::metadata(path) {
                    Ok(meta)
                        if if directory {
                            meta.is_dir()
                        } else {
                            meta.is_file()
                        } => {}
                    Err(err) if allow_missing && err.kind() == ErrorKind::NotFound => {
                        for parent in path.ancestors().take_while(|p| !p.as_os_str().is_empty()) {
                            if parent.is_dir() {
                                break;
                            }
                            match std::fs::symlink_metadata(parent) {
                                Err(err) if err.kind() == ErrorKind::NotFound => {}
                                _ => {
                                    return Err(format!("{} must be a directory", parent.display()))
                                }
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
}
