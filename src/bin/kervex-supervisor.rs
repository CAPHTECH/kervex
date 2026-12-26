//! Immutable Micro-Supervisor CLI for the Kervex Verified Self-Growing App Seed
//! (Twin Core A/B Handoff).
//!
//! Thin wrapper delegating to `kervex_core::supervisor_cli`.

use std::process::ExitCode;

fn main() -> ExitCode {
    kervex_core::supervisor_cli::run_kervex_supervisor()
}
