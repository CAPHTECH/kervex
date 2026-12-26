//! Standalone zero-LLM Twin Core Micro-Supervisor supporting `--profile kervex|oritaku`.

use std::env;
use std::process::ExitCode;

use kervex_core::supervisor_cli::{run_with_profile, SupervisorCliConfig};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let (profile_name, rest) = match args.first().map(String::as_str) {
        Some("--profile") => match args.get(1).map(String::as_str) {
            Some(name) if !name.is_empty() => (name, &args[2..]),
            _ => {
                eprintln!("kervex-twin-supervisor error: --profile requires `kervex` or `oritaku`");
                return ExitCode::from(2);
            }
        },
        Some(flag) => match flag.strip_prefix("--profile=") {
            Some(name) if !name.is_empty() => (name, &args[1..]),
            Some(_) => {
                eprintln!("kervex-twin-supervisor error: --profile requires `kervex` or `oritaku`");
                return ExitCode::from(2);
            }
            None => ("kervex", &args[..]),
        },
        None => ("kervex", &args[..]),
    };

    let cfg = match profile_name {
        "kervex" => SupervisorCliConfig::kervex(),
        "oritaku" => SupervisorCliConfig::oritaku(),
        other => {
            eprintln!(
                "kervex-twin-supervisor error: unknown profile `{other}` (expected `kervex` or `oritaku`)"
            );
            return ExitCode::from(2);
        }
    };

    match run_with_profile(rest, &cfg) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("{} error: {err}", cfg.supervisor_name);
            ExitCode::from(2)
        }
    }
}
