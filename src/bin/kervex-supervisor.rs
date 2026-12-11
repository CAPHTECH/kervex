//! Immutable Micro-Supervisor CLI for the Kervex Verified Self-Growing App Seed
//! (Twin Core A/B Handoff).
//!
//! Separate executable linking the kervex library and sharing Twin Core A/B state
//! operations with cooperating Core writers. Host permissions must protect this binary.
//! Coordinates
//! preflight gating (`self-test` + optional `ssh-keygen -Y verify`), pre-exec TOCTOU
//! SHA-256 verification, boot readiness watchdogs, atomic promotion, and deterministic
//! rollback to the last-known-good Core slot.

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use kervex::journal::sha256_hex;
use kervex::paths::{find_sibling_or_path_binary, resolve_home, KervexPaths};
use kervex::twin::{
    next_cli_path, CoreAttestationSpec, CoreSlotRecord, PreflightPolicy, SuperviseLoopOptions, SuperviseOutcome,
    TwinCoreState, TwinSupervisor, DEFAULT_BOOT_TIMEOUT_MS, DEFAULT_CORE_ATTESTATION_NAMESPACE,
    DEFAULT_MAX_HANDOFFS, DEFAULT_MAX_RESTARTS, DEFAULT_SELF_TEST_TIMEOUT_MS,
};

const USAGE: &str = "\
kervex-supervisor — Immutable Micro-Supervisor for the Kervex App Seed (Twin Core A/B)

USAGE:
  kervex-supervisor start [--home <dir>] [--state-dir <dir>] [--core-bin <path>]
                          [--boot-timeout-ms <ms>] [--max-handoffs <n>] [--max-restarts <n>]
                          [--no-interactive] [--no-follow-handoff] [--no-auto-recover]
                          [--sync-core] [--] [core-args...]
  kervex-supervisor init [--state-dir <dir>] [--core-bin <path>] [--desc <text>]
  kervex-supervisor status [--state-dir <dir>]
  kervex-supervisor stage [--state-dir <dir>] --candidate <path> [--desc <text>]
                          [--skip-self-test] [--self-test-timeout-ms <ms>]
                          [--attest-sig <sig> --allowed-signers <file> --signer <id>
                           [--attest-namespace <ns>]]
  kervex-supervisor launch [--state-dir <dir>] [--boot-timeout-ms <ms>]
                           [--interactive] [--follow-handoff [--max-handoffs <n>]]
                           [--auto-recover [--max-restarts <n>]]
                           [--] [core-args...]
  kervex-supervisor rollback [--state-dir <dir>]
  kervex-supervisor journal [--state-dir <dir>] [--limit <n>]
  kervex-supervisor --help";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("kervex-supervisor error: {err}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<u8, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        eprintln!("{USAGE}");
        return Ok(2);
    };

    match cmd {
        "--help" | "-h" | "help" => {
            println!("{USAGE}");
            Ok(0)
        }
        "start" => cmd_start(&args[1..]),
        "init" => cmd_init(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "stage" => cmd_stage(&args[1..]),
        "launch" => cmd_launch(&args[1..]),
        "rollback" => cmd_rollback(&args[1..]),
        "journal" => cmd_journal(&args[1..]),
        other => Err(format!("unknown subcommand `{other}`\n\n{USAGE}")),
    }
}

fn default_state_dir(home_opt: Option<&std::path::Path>) -> PathBuf {
    KervexPaths::from_home(resolve_home(home_opt)).twin_dir
}

fn default_core_bin() -> Result<PathBuf, String> {
    find_sibling_or_path_binary("kervex").ok_or_else(|| {
        "could not locate `kervex` binary (pass --core-bin <path> or place beside kervex-supervisor / on PATH)"
            .to_string()
    })
}

fn cmd_start(args: &[String]) -> Result<u8, String> {
    let mut home_opt: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut core_bin: Option<PathBuf> = None;
    let mut boot_timeout_ms = DEFAULT_BOOT_TIMEOUT_MS;
    let mut max_handoffs = None;
    let mut max_restarts = None;
    let mut interactive = true;
    let mut follow_handoff = true;
    let mut auto_recover = true;
    let mut sync_core = false;
    let mut core_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(0);
            }
            "--home" => home_opt = Some(PathBuf::from(next_cli_path(args, &mut i, "--home")?)),
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?))
            }
            "--core-bin" => core_bin = Some(PathBuf::from(next_cli_path(args, &mut i, "--core-bin")?)),
            "--boot-timeout-ms" => {
                let raw = next_value(args, &mut i, "--boot-timeout-ms")?;
                boot_timeout_ms = parse_u64(raw, "--boot-timeout-ms")?;
            }
            "--max-handoffs" => {
                let raw = next_value(args, &mut i, "--max-handoffs")?;
                max_handoffs = Some(parse_usize(raw, "--max-handoffs")?);
            }
            "--max-restarts" => {
                let raw = next_value(args, &mut i, "--max-restarts")?;
                max_restarts = Some(parse_usize(raw, "--max-restarts")?);
            }
            "--no-interactive" => interactive = false,
            "--no-follow-handoff" => follow_handoff = false,
            "--no-auto-recover" => auto_recover = false,
            "--sync-core" => sync_core = true,
            "--" => {
                core_args.extend_from_slice(&args[i + 1..]);
                break;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown option for start: `{other}` (use `--` before core flags)"
                ));
            }
            _ => {
                core_args.extend_from_slice(&args[i..]);
                break;
            }
        }
        i += 1;
    }

    if core_args.is_empty() {
        core_args.push("run".to_string());
    } else if core_args[0].starts_with('-') {
        core_args.insert(0, "run".to_string());
    }
    if let Some(ref home) = home_opt {
        if core_args.first().map(String::as_str) == Some("run")
            && !core_args.iter().any(|a| a == "--home")
        {
            core_args.insert(1, "--home".to_string());
            core_args.insert(2, home.to_string_lossy().into_owned());
        }
    }

    let (max_handoffs, max_restarts) = admit_budgets(follow_handoff, max_handoffs, auto_recover, max_restarts)?;
    let state_dir = state_dir.unwrap_or_else(|| default_state_dir(home_opt.as_deref()));
    let core_bin = match core_bin {
        Some(p) => p,
        None => default_core_bin()?,
    };

    let (mut sup, initialized_now) =
        TwinSupervisor::open_or_init(&state_dir, &core_bin, "initial core")
            .map_err(|e| e.to_string())?;

    if !initialized_now && sup.status().pending_slot.is_none() {
        if let (Some(active_rec), Ok(bytes)) =
            (sup.status().active_record(), kervex::gate::read_regular_file(&core_bin))
        {
            let current_sha = sha256_hex(&bytes);
            if current_sha != active_rec.sha256 {
                let active_short = &active_rec.sha256[..12.min(active_rec.sha256.len())];
                let current_short = &current_sha[..12.min(current_sha.len())];
                if sync_core {
                    let rec = sup
                        .stage_candidate(
                            &core_bin,
                            "sync-core from launcher binary",
                            &PreflightPolicy::default(),
                        )
                        .map_err(|e| e.to_string())?;
                    eprintln!(
                        "[kervex-supervisor] staged updated core binary {} (sha {current_short}) into slot {} (gen {}) for A/B promotion.",
                        core_bin.display(),
                        rec.slot,
                        rec.generation,
                    );
                } else {
                    eprintln!(
                        "[kervex-supervisor] WARNING: {} (sha {current_short}) differs from active Twin slot {} (gen {}, sha {active_short}). Running OLD active slot; pass `kervex --sync-core` or run `kervex-supervisor stage --state-dir {} --candidate {}` to upgrade.",
                        core_bin.display(),
                        active_rec.slot,
                        active_rec.generation,
                        state_dir.display(),
                        core_bin.display(),
                    );
                }
            }
        }
    }

    let opts = SuperviseLoopOptions::default()
        .boot_timeout_ms(boot_timeout_ms)
        .follow_handoff(follow_handoff)
        .max_handoffs(max_handoffs)
        .auto_recover(auto_recover)
        .max_restarts(max_restarts)
        .interactive(interactive);
    let outcome = sup
        .supervise_loop(&core_args, &opts)
        .map_err(|e| e.to_string())?;
    Ok(handle_supervise_outcome(outcome))
}

fn next_value<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn parse_u64(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("{flag} expects a non-negative integer, got `{raw}`"))
}

fn parse_usize(raw: &str, flag: &str) -> Result<usize, String> {
    raw.parse::<usize>()
        .map_err(|_| format!("{flag} expects a non-negative integer, got `{raw}`"))
}

fn admit_budgets(
    follow: bool,
    handoffs: Option<usize>,
    recover: bool,
    restarts: Option<usize>,
) -> Result<(usize, usize), String> {
    if !follow && handoffs.is_some() {
        return Err("--max-handoffs requires handoff following".into());
    }
    if !recover && restarts.is_some() {
        return Err("--max-restarts requires auto-recovery".into());
    }
    Ok((handoffs.unwrap_or(DEFAULT_MAX_HANDOFFS), restarts.unwrap_or(DEFAULT_MAX_RESTARTS)))
}

fn cmd_init(args: &[String]) -> Result<u8, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut core_bin: Option<PathBuf> = None;
    let mut desc = "initial core".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(0);
            }
            "--state-dir" => state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?)),
            "--core-bin" => core_bin = Some(PathBuf::from(next_cli_path(args, &mut i, "--core-bin")?)),
            "--desc" => desc = next_value(args, &mut i, "--desc")?.to_string(),
            other => return Err(format!("unknown option for init: `{other}`")),
        }
        i += 1;
    }

    let state_dir = state_dir.unwrap_or_else(|| default_state_dir(None));
    let core_bin = match core_bin {
        Some(p) => p,
        None => default_core_bin()?,
    };

    let sup = TwinSupervisor::init(&state_dir, &core_bin, &desc)
        .map_err(|e| e.to_string())?;
    let st = sup.status();
    let rec = st
        .active_record()
        .ok_or("active slot record missing after init")?;

    println!("Twin Core initialized:");
    println!("  state_dir:  {}", sup.state_dir().display());
    println!("  active:     slot {} (gen {})", st.active_slot, rec.generation);
    println!("  binary:     {}", rec.binary_path.display());
    println!("  sha256:     {}", rec.sha256);
    println!("  desc:       {}", rec.description);
    Ok(0)
}

fn cmd_status(args: &[String]) -> Result<u8, String> {
    let mut state_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(0);
            }
            "--state-dir" => state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?)),
            other => return Err(format!("unknown option for status: `{other}`")),
        }
        i += 1;
    }

    let state_dir = state_dir.unwrap_or_else(|| default_state_dir(None));
    let sup = TwinSupervisor::open(&state_dir).map_err(|e| e.to_string())?;
    print_status(sup.state_dir(), sup.status());
    Ok(0)
}

fn print_status(state_dir: &std::path::Path, st: &TwinCoreState) {
    println!("Kervex Twin Core Status");
    println!("  state_dir:        {}", state_dir.display());
    println!("  active_slot:      {}", st.active_slot);
    println!(
        "  pending_slot:     {}",
        st.pending_slot
            .map(|s| s.to_string())
            .unwrap_or_else(|| "none".to_string())
    );
    println!("  total_promotions: {}", st.total_promotions);
    println!("  total_rollbacks:  {}", st.total_rollbacks);
    println!("  last_event:       {}", st.last_event);
    print_slot("slot_a", st.slot_a.as_ref());
    print_slot("slot_b", st.slot_b.as_ref());
}

fn print_slot(label: &str, rec: Option<&CoreSlotRecord>) {
    match rec {
        Some(r) => {
            println!("  {label}:");
            println!("    generation:   {}", r.generation);
            println!("    binary_path:  {}", r.binary_path.display());
            println!("    sha256:       {}", r.sha256);
            println!("    staged_ms:    {}", r.staged_at_unix_ms);
            println!(
                "    committed_ms: {}",
                r.committed_at_unix_ms
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "uncommitted".to_string())
            );
            println!("    description:  {}", r.description);
        }
        None => println!("  {label}: empty"),
    }
}

fn cmd_stage(args: &[String]) -> Result<u8, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut candidate: Option<PathBuf> = None;
    let mut desc = "staged candidate".to_string();
    let mut skip_self_test = false;
    let mut self_test_timeout_ms = None;
    let mut attest_sig: Option<PathBuf> = None;
    let mut allowed_signers: Option<PathBuf> = None;
    let mut signer: Option<String> = None;
    let mut attest_namespace = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(0);
            }
            "--state-dir" => state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?)),
            "--candidate" => candidate = Some(PathBuf::from(next_cli_path(args, &mut i, "--candidate")?)),
            "--desc" => desc = next_value(args, &mut i, "--desc")?.to_string(),
            "--skip-self-test" => skip_self_test = true,
            "--self-test-timeout-ms" => {
                let raw = next_value(args, &mut i, "--self-test-timeout-ms")?;
                self_test_timeout_ms = Some(parse_u64(raw, "--self-test-timeout-ms")?);
            }
            "--attest-sig" => {
                attest_sig = Some(PathBuf::from(next_cli_path(args, &mut i, "--attest-sig")?));
            }
            "--allowed-signers" => {
                allowed_signers = Some(PathBuf::from(next_cli_path(
                    args,
                    &mut i,
                    "--allowed-signers",
                )?));
            }
            "--signer" => signer = Some(next_value(args, &mut i, "--signer")?.to_string()),
            "--attest-namespace" => {
                attest_namespace = Some(next_value(args, &mut i, "--attest-namespace")?);
            }
            other => return Err(format!("unknown option for stage: `{other}`")),
        }
        i += 1;
    }

    let state_dir = state_dir.unwrap_or_else(|| default_state_dir(None));
    let candidate = candidate.ok_or("stage requires --candidate <path>")?;

    if skip_self_test && self_test_timeout_ms.is_some() {
        return Err("--self-test-timeout-ms requires self-test (no --skip-self-test)".into());
    }
    let attestation = match (attest_sig, allowed_signers, signer) {
        (None, None, None) if attest_namespace.is_none() => None,
        (Some(sig), Some(allowed), Some(id)) => {
            let namespace = attest_namespace.unwrap_or(DEFAULT_CORE_ATTESTATION_NAMESPACE);
            if id.trim().is_empty() || namespace.trim().is_empty() {
                return Err("--signer and --attest-namespace must not be blank".into());
            }
            Some(CoreAttestationSpec::new(sig, allowed, id).namespace(namespace))
        }
        _ => {
            return Err(
                "attestation requires all three of --attest-sig, --allowed-signers, and --signer"
                    .to_string(),
            );
        }
    };

    let mut policy = PreflightPolicy::default()
        .run_self_test(!skip_self_test)
        .self_test_timeout_ms(self_test_timeout_ms.unwrap_or(DEFAULT_SELF_TEST_TIMEOUT_MS));
    if let Some(att) = attestation {
        policy = policy.attestation(att);
    }

    let mut sup = TwinSupervisor::open(&state_dir).map_err(|e| e.to_string())?;
    let rec = sup
        .stage_candidate(&candidate, &desc, &policy)
        .map_err(|e| e.to_string())?;

    println!("Twin Core candidate staged:");
    println!("  pending:    slot {} (gen {})", rec.slot, rec.generation);
    println!("  binary:     {}", rec.binary_path.display());
    println!("  sha256:     {}", rec.sha256);
    println!("  self_test:  {}", if skip_self_test { "skipped" } else { "passed" });
    println!("  desc:       {}", rec.description);
    Ok(0)
}

fn cmd_launch(args: &[String]) -> Result<u8, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut boot_timeout_ms = DEFAULT_BOOT_TIMEOUT_MS;
    let mut interactive = false;
    let mut follow_handoff = false;
    let mut max_handoffs = None;
    let mut auto_recover = false;
    let mut max_restarts = None;
    let mut core_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(0);
            }
            "--state-dir" => state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?)),
            "--boot-timeout-ms" => {
                let raw = next_value(args, &mut i, "--boot-timeout-ms")?;
                boot_timeout_ms = parse_u64(raw, "--boot-timeout-ms")?;
            }
            "--interactive" => interactive = true,
            "--follow-handoff" => follow_handoff = true,
            "--max-handoffs" => {
                let raw = next_value(args, &mut i, "--max-handoffs")?;
                max_handoffs = Some(parse_usize(raw, "--max-handoffs")?);
            }
            "--auto-recover" => auto_recover = true,
            "--max-restarts" => {
                let raw = next_value(args, &mut i, "--max-restarts")?;
                max_restarts = Some(parse_usize(raw, "--max-restarts")?);
            }
            "--" => {
                core_args.extend_from_slice(&args[i + 1..]);
                break;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown option for launch: `{other}` (use `--` before core flags)"
                ));
            }
            _ => {
                core_args.extend_from_slice(&args[i..]);
                break;
            }
        }
        i += 1;
    }

    let (max_handoffs, max_restarts) = admit_budgets(follow_handoff, max_handoffs, auto_recover, max_restarts)?;
    let state_dir = state_dir.unwrap_or_else(|| default_state_dir(None));
    let mut sup = TwinSupervisor::open(&state_dir).map_err(|e| e.to_string())?;
    let opts = SuperviseLoopOptions::default()
        .boot_timeout_ms(boot_timeout_ms)
        .follow_handoff(follow_handoff)
        .max_handoffs(max_handoffs)
        .auto_recover(auto_recover)
        .max_restarts(max_restarts)
        .interactive(interactive);
    let outcome = sup
        .supervise_loop(&core_args, &opts)
        .map_err(|e| e.to_string())?;

    Ok(handle_supervise_outcome(outcome))
}

fn handle_supervise_outcome(outcome: SuperviseOutcome) -> u8 {
    match outcome {
        SuperviseOutcome::ActiveRan {
            exit_code,
            stdout,
            stderr,
            ..
        } => {
            forward_streams(&stdout, &stderr);
            to_exit_u8(exit_code)
        }
        SuperviseOutcome::Promoted {
            slot,
            generation,
            previous_slot,
            exit_code,
            stdout,
            stderr,
        } => {
            forward_streams(&stdout, &stderr);
            eprintln!(
                "[kervex-supervisor] promoted slot {slot} (gen {generation}, previous slot {previous_slot})"
            );
            to_exit_u8(exit_code)
        }
        SuperviseOutcome::RolledBackToActive {
            failed_slot,
            active_slot,
            active_generation,
            failure_reason,
            fallback_exit_code,
            fallback_stdout,
            fallback_stderr,
        } => {
            forward_streams(&fallback_stdout, &fallback_stderr);
            eprintln!(
                "[kervex-supervisor] rolled back failed candidate slot {failed_slot} ({failure_reason}); relaunched active slot {active_slot} (gen {active_generation})"
            );
            to_exit_u8(fallback_exit_code)
        }
    }
}

fn forward_streams(stdout: &str, stderr: &str) {
    if !stdout.is_empty() {
        let mut out = io::stdout().lock();
        let _ = out.write_all(stdout.as_bytes());
        let _ = out.flush();
    }
    if !stderr.is_empty() {
        let mut err = io::stderr().lock();
        let _ = err.write_all(stderr.as_bytes());
        let _ = err.flush();
    }
}

/// The supervisor's exit status for a Core exit: its code, or `128 + N` (the shell
/// convention) when signal `N` ended it, which `supervise_loop` reports as `-N`.
fn to_exit_u8(code: i32) -> u8 {
    match code {
        0..=255 => code as u8,
        -127..=-1 => (128 - code) as u8,
        _ => 1,
    }
}

fn cmd_rollback(args: &[String]) -> Result<u8, String> {
    let mut state_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(0);
            }
            "--state-dir" => state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?)),
            other => return Err(format!("unknown option for rollback: `{other}`")),
        }
        i += 1;
    }

    let state_dir = state_dir.unwrap_or_else(|| default_state_dir(None));
    let mut sup = TwinSupervisor::open(&state_dir).map_err(|e| e.to_string())?;
    let rec = sup.manual_rollback().map_err(|e| e.to_string())?;

    println!("Twin Core rollback: {}", sup.status().last_event);
    println!("  active:     slot {} (gen {})", rec.slot, rec.generation);
    println!("  binary:     {}", rec.binary_path.display());
    println!("  sha256:     {}", rec.sha256);
    println!("  desc:       {}", rec.description);
    Ok(0)
}

fn cmd_journal(args: &[String]) -> Result<u8, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut limit: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(0);
            }
            "--state-dir" => state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?)),
            "--limit" => {
                let raw = next_value(args, &mut i, "--limit")?;
                limit = Some(parse_usize(raw, "--limit")?);
            }
            other => return Err(format!("unknown option for journal: `{other}`")),
        }
        i += 1;
    }

    let state_dir = state_dir.unwrap_or_else(|| default_state_dir(None));
    let sup = TwinSupervisor::open(&state_dir).map_err(|e| e.to_string())?;
    let events = sup.journal_events().map_err(|e| e.to_string())?;

    let slice = match limit {
        Some(n) if n < events.len() => &events[events.len() - n..],
        _ => &events[..],
    };
    for line in slice {
        println!("{line}");
    }
    Ok(0)
}
