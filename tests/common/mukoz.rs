use kervex::gate::CliMukozDriver;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub fn resolve_live_mukoz_bin(fixtures: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    let path = match CliMukozDriver::from_env_or_default().resolve_binary() {
        Ok(path) => path,
        Err(_) if std::env::var_os("MUKOZ_BIN").is_none_or(|value| value.is_empty()) => {
            // Existing sibling builds are test fixtures, not a production search path.
            fixtures
                .into_iter()
                .find_map(|fixture| CliMukozDriver::with_binary(fixture).resolve_binary().ok())?
        }
        Err(_) => return None,
    };
    Command::new(&path)
        .arg("--help")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?
        .success()
        .then_some(path)
}
