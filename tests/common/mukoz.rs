use kervex::pal::TestCommandExt;
use kervex::gate::CliMukozDriver;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub fn resolve_live_mukoz_bin(fixtures: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    if std::env::var_os("MUKOZ_BIN").is_some_and(|value| !value.is_empty()) {
        let path = CliMukozDriver::from_env_or_default().resolve_binary()
            .expect("configured MUKOZ_BIN must resolve for live verifier tests");
        assert!(probe(&path), "configured MUKOZ_BIN failed --help: {}", path.display());
        return Some(path);
    }
    // Local test builds precede PATH; probe each candidate before selecting it.
    let path = std::env::var_os("PATH");
    fixtures.into_iter()
        .chain(path.iter().flat_map(|p| std::env::split_paths(p)).map(|dir| {
            if dir.as_os_str().is_empty() { PathBuf::from("./mukoz") } else { dir.join("mukoz") }
        }))
        .filter_map(|candidate| CliMukozDriver::with_binary(candidate).resolve_binary().ok())
        .find(|candidate| probe(candidate))
}

fn probe(path: &std::path::Path) -> bool {
    Command::new(path)
        .arg("--help")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status_guarded()
        .is_ok_and(|status| status.success())
}
