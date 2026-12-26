//! Reusable profile-parameterized Twin Core Micro-Supervisor CLI.
//!
//! Provides exact CLI flag, subcommand, exit code, and wire-format parity with
//! `kervex-supervisor`, usable by both Kervex and external Rust applications
//! (such as Oritaku).

use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use kervex_core_spec::{
    CoreAttestationSpec, CoreSlotRecord, PathGuardPort, PreflightPolicy, ProcessRunner, SafeFs,
    Sha256Hasher, SuperviseLoopOptions, SuperviseOutcome, TwinCoreEngine, TwinCoreState,
    TwinPaths, TwinProfile,
};

use crate::fs::{read_source_binary, PosixSafeFs};
use crate::paths::DefaultPathGuard;
use crate::proc::PosixProcessRunner;
use crate::sha256::PureSha256Hasher;
use crate::twin::TwinSupervisor;

/// Configuration parameterizing the Micro-Supervisor CLI for an application profile.
#[derive(Debug, Clone)]
pub struct SupervisorCliConfig {
    pub profile: TwinProfile,
    pub supervisor_name: String,
    pub default_core_bin: String,
    pub default_core_args: Vec<String>,
    pub default_state_dir: fn(Option<&Path>) -> PathBuf,
}

impl SupervisorCliConfig {
    /// Default Kervex Micro-Supervisor CLI configuration preserving 100% parity
    /// with the standalone `kervex-supervisor` binary.
    pub fn kervex() -> Self {
        Self {
            profile: TwinProfile::kervex(),
            supervisor_name: "kervex-supervisor".to_string(),
            default_core_bin: "kervex".to_string(),
            default_core_args: vec!["run".to_string()],
            default_state_dir: default_kervex_state_dir,
        }
    }

    /// Oritaku Micro-Supervisor CLI configuration (`--version` preflight so the
    /// existing `oritaku` binary passes out of the box).
    pub fn oritaku() -> Self {
        let mut profile = TwinProfile::oritaku();
        profile.self_test_args = vec!["--version".to_string()];
        Self {
            profile,
            supervisor_name: "oritaku-supervisor".to_string(),
            default_core_bin: "oritaku".to_string(),
            default_core_args: vec!["--version".to_string()],
            default_state_dir: default_oritaku_state_dir,
        }
    }
}

fn resolve_app_home(explicit: Option<&Path>, app_name: &str, home_env_var: &str) -> PathBuf {
    if let Some(dir) = explicit {
        return dir.to_path_buf();
    }
    if let Ok(env_home) = env::var(home_env_var) {
        let trimmed = env_home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let dot_dir_name = format!(".{app_name}");
    if app_name == "kervex" {
        if let Ok(cwd) = env::current_dir() {
            let local_app = cwd.join(&dot_dir_name);
            if local_app.exists() || cwd.join("slots").is_dir() {
                return local_app;
            }
        }
    }
    if let Ok(xdg) = env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(app_name);
        }
    }
    if let Ok(home) = env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(&dot_dir_name);
        }
    }
    PathBuf::from(dot_dir_name)
}

fn default_kervex_state_dir(home_opt: Option<&Path>) -> PathBuf {
    TwinPaths::from_home(resolve_app_home(home_opt, "kervex", "KERVEX_HOME")).twin_dir
}

fn default_oritaku_state_dir(home_opt: Option<&Path>) -> PathBuf {
    TwinPaths::from_home(resolve_app_home(home_opt, "oritaku", "ORITAKU_HOME")).twin_dir
}

fn format_usage(cfg: &SupervisorCliConfig) -> String {
    let name = &cfg.supervisor_name;
    let title = if cfg.profile.app_name == "kervex" {
        "Immutable Micro-Supervisor for the Kervex App Seed (Twin Core A/B)".to_string()
    } else {
        format!(
            "Immutable Micro-Supervisor for {} (Twin Core A/B)",
            cfg.profile.app_name
        )
    };
    format!(
        "\
{name} — {title}

USAGE:
  {name} start [--home <dir>] [--state-dir <dir>] [--core-bin <path>]
                          [--boot-timeout-ms <ms>] [--max-handoffs <n>] [--max-restarts <n>]
                          [--no-interactive] [--no-follow-handoff] [--no-auto-recover]
                          [--sync-core] [--] [core-args...]
  {name} init [--state-dir <dir>] [--core-bin <path>] [--desc <text>]
  {name} status [--state-dir <dir>]
  {name} stage [--state-dir <dir>] --candidate <path> [--desc <text>]
                          [--skip-self-test] [--self-test-timeout-ms <ms>]
                          [--attest-sig <sig> --allowed-signers <file> --signer <id>
                           [--attest-namespace <ns>]]
  {name} launch [--state-dir <dir>] [--boot-timeout-ms <ms>]
                           [--interactive] [--follow-handoff [--max-handoffs <n>]]
                           [--auto-recover [--max-restarts <n>]]
                           [--] [core-args...]
  {name} rollback [--state-dir <dir>]
  {name} journal [--state-dir <dir>] [--limit <n>]
  {name} --help"
    )
}

/// Entry point for the `kervex-supervisor` binary.
pub fn run_kervex_supervisor() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let cfg = SupervisorCliConfig::kervex();
    match run_with_profile(&args, &cfg) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("{} error: {err}", cfg.supervisor_name);
            ExitCode::from(2)
        }
    }
}

/// Run the Micro-Supervisor CLI against `args` using `cfg`.
pub fn run_with_profile(args: &[String], cfg: &SupervisorCliConfig) -> Result<u8, String> {
    let usage = format_usage(cfg);
    let Some(cmd) = args.first().map(String::as_str) else {
        eprintln!("{usage}");
        return Ok(2);
    };

    match cmd {
        "--help" | "-h" | "help" => {
            println!("{usage}");
            Ok(0)
        }
        "start" => cmd_start(&args[1..], cfg, &usage),
        "init" => cmd_init(&args[1..], cfg, &usage),
        "status" => cmd_status(&args[1..], cfg, &usage),
        "stage" => cmd_stage(&args[1..], cfg, &usage),
        "launch" => cmd_launch(&args[1..], cfg, &usage),
        "rollback" => cmd_rollback(&args[1..], cfg, &usage),
        "journal" => cmd_journal(&args[1..], cfg, &usage),
        other => Err(format!("unknown subcommand `{other}`\n\n{usage}")),
    }
}

fn find_default_core_bin(cfg: &SupervisorCliConfig) -> Result<PathBuf, String> {
    let name = &cfg.default_core_bin;
    let install_dir = env::var_os(&cfg.profile.env_install_dir)
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::current_exe().ok()?.parent().map(Path::to_path_buf));

    let found = install_dir
        .and_then(|dir| {
            let candidate = dir.join(name);
            let abs = if candidate.is_absolute() {
                candidate
            } else {
                env::current_dir().ok()?.join(candidate)
            };
            PosixSafeFs
                .is_executable_file(&abs)
                .then(|| std::path::absolute(abs).ok())
                .flatten()
        })
        .or_else(|| {
            let path_env = env::var_os("PATH");
            PosixProcessRunner.resolve_executable(Path::new(name), path_env.as_deref(), None)
        });

    found.ok_or_else(|| {
        format!(
            "could not locate `{name}` binary (pass --core-bin <path> or place beside {} / on PATH)",
            cfg.supervisor_name
        )
    })
}

fn next_cli_path<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    DefaultPathGuard.next_cli_path(args, i, flag)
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
    cfg: &SupervisorCliConfig,
) -> Result<(usize, usize), String> {
    if !follow && handoffs.is_some() {
        return Err("--max-handoffs requires handoff following".into());
    }
    if !recover && restarts.is_some() {
        return Err("--max-restarts requires auto-recovery".into());
    }
    Ok((
        handoffs.unwrap_or(cfg.profile.default_max_handoffs),
        restarts.unwrap_or(cfg.profile.default_max_restarts),
    ))
}

fn cmd_start(args: &[String], cfg: &SupervisorCliConfig, usage: &str) -> Result<u8, String> {
    let mut home_opt: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut core_bin: Option<PathBuf> = None;
    let mut boot_timeout_ms = cfg.profile.default_boot_timeout_ms;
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
                println!("{usage}");
                return Ok(0);
            }
            "--home" => home_opt = Some(PathBuf::from(next_cli_path(args, &mut i, "--home")?)),
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?))
            }
            "--core-bin" => {
                core_bin = Some(PathBuf::from(next_cli_path(args, &mut i, "--core-bin")?))
            }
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
        core_args.extend(cfg.default_core_args.iter().cloned());
    } else if core_args[0].starts_with('-') && cfg.profile.app_name == "kervex" {
        core_args.insert(0, "run".to_string());
    }
    if let Some(ref home) = home_opt {
        if cfg.profile.app_name == "kervex"
            && core_args.first().map(String::as_str) == Some("run")
            && !core_args.iter().any(|a| a == "--home")
        {
            core_args.insert(1, "--home".to_string());
            core_args.insert(2, home.to_string_lossy().into_owned());
        }
    }

    let (max_handoffs, max_restarts) =
        admit_budgets(follow_handoff, max_handoffs, auto_recover, max_restarts, cfg)?;
    let state_dir = state_dir.unwrap_or_else(|| (cfg.default_state_dir)(home_opt.as_deref()));
    let core_bin = match core_bin {
        Some(p) => p,
        None => find_default_core_bin(cfg)?,
    };

    let (mut sup, initialized_now) =
        TwinSupervisor::open_or_init(cfg.profile.clone(), &state_dir, &core_bin, "initial core")
            .map_err(|e| e.to_string())?;

    if !initialized_now && sup.status().pending_slot.is_none() {
        if let (Some(active_rec), Ok(bytes)) = (
            sup.status().active_record(),
            read_source_binary(&core_bin),
        ) {
            let current_sha = PureSha256Hasher.sha256_hex(&bytes);
            if current_sha != active_rec.sha256 {
                let active_short = &active_rec.sha256[..12.min(active_rec.sha256.len())];
                let current_short = &current_sha[..12.min(current_sha.len())];
                if sync_core {
                    let rec = sup
                        .stage_candidate(
                            &core_bin,
                            "sync-core from launcher binary",
                            &PreflightPolicy::default()
                                .self_test_timeout_ms(cfg.profile.default_self_test_timeout_ms),
                        )
                        .map_err(|e| e.to_string())?;
                    eprintln!(
                        "[{}] staged updated core binary {} (sha {current_short}) into slot {} (gen {}) for A/B promotion.",
                        cfg.supervisor_name,
                        core_bin.display(),
                        rec.slot,
                        rec.generation,
                    );
                } else {
                    let sync_hint = if cfg.profile.app_name == "kervex" {
                        format!("{} --sync-core", cfg.default_core_bin)
                    } else {
                        format!(
                            "{} start --state-dir {} --sync-core",
                            cfg.supervisor_name,
                            state_dir.display()
                        )
                    };
                    eprintln!(
                        "[{}] WARNING: {} (sha {current_short}) differs from active Twin slot {} (gen {}, sha {active_short}). Running OLD active slot; pass `{sync_hint}` or run `{} stage --state-dir {} --candidate {}` to upgrade.",
                        cfg.supervisor_name,
                        core_bin.display(),
                        active_rec.slot,
                        active_rec.generation,
                        cfg.supervisor_name,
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
    Ok(handle_supervise_outcome(
        outcome,
        &cfg.supervisor_name,
        &state_dir,
        sup.status().pending_slot,
    ))
}

fn cmd_init(args: &[String], cfg: &SupervisorCliConfig, usage: &str) -> Result<u8, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut core_bin: Option<PathBuf> = None;
    let mut desc = "initial core".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{usage}");
                return Ok(0);
            }
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?))
            }
            "--core-bin" => {
                core_bin = Some(PathBuf::from(next_cli_path(args, &mut i, "--core-bin")?))
            }
            "--desc" => desc = next_value(args, &mut i, "--desc")?.to_string(),
            other => return Err(format!("unknown option for init: `{other}`")),
        }
        i += 1;
    }

    let state_dir = state_dir.unwrap_or_else(|| (cfg.default_state_dir)(None));
    let core_bin = match core_bin {
        Some(p) => p,
        None => find_default_core_bin(cfg)?,
    };

    let sup = TwinSupervisor::init(cfg.profile.clone(), &state_dir, &core_bin, &desc)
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

fn cmd_status(args: &[String], cfg: &SupervisorCliConfig, usage: &str) -> Result<u8, String> {
    let mut state_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{usage}");
                return Ok(0);
            }
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?))
            }
            other => return Err(format!("unknown option for status: `{other}`")),
        }
        i += 1;
    }

    let state_dir = state_dir.unwrap_or_else(|| (cfg.default_state_dir)(None));
    let sup = TwinSupervisor::open(cfg.profile.clone(), &state_dir).map_err(|e| e.to_string())?;
    print_status(sup.state_dir(), sup.status(), &cfg.profile.app_name);
    Ok(0)
}

fn print_status(state_dir: &Path, st: &TwinCoreState, app_name: &str) {
    if app_name == "kervex" {
        println!("Kervex Twin Core Status");
    } else {
        println!("{app_name} Twin Core Status");
    }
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

fn cmd_stage(args: &[String], cfg: &SupervisorCliConfig, usage: &str) -> Result<u8, String> {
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
                println!("{usage}");
                return Ok(0);
            }
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?))
            }
            "--candidate" => {
                candidate = Some(PathBuf::from(next_cli_path(args, &mut i, "--candidate")?))
            }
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

    let state_dir = state_dir.unwrap_or_else(|| (cfg.default_state_dir)(None));
    let candidate = candidate.ok_or("stage requires --candidate <path>")?;

    if skip_self_test && self_test_timeout_ms.is_some() {
        return Err("--self-test-timeout-ms requires self-test (no --skip-self-test)".into());
    }
    let attestation = match (attest_sig, allowed_signers, signer) {
        (None, None, None) if attest_namespace.is_none() => None,
        (Some(sig), Some(allowed), Some(id)) => {
            let namespace = attest_namespace.unwrap_or(cfg.profile.attestation_namespace.as_str());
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
        .self_test_timeout_ms(
            self_test_timeout_ms.unwrap_or(cfg.profile.default_self_test_timeout_ms),
        );
    if let Some(att) = attestation {
        policy = policy.attestation(att);
    }

    let mut sup =
        TwinSupervisor::open(cfg.profile.clone(), &state_dir).map_err(|e| e.to_string())?;
    let rec = sup
        .stage_candidate(&candidate, &desc, &policy)
        .map_err(|e| e.to_string())?;

    println!("Twin Core candidate staged:");
    println!("  pending:    slot {} (gen {})", rec.slot, rec.generation);
    println!("  binary:     {}", rec.binary_path.display());
    println!("  sha256:     {}", rec.sha256);
    println!(
        "  self_test:  {}",
        if skip_self_test { "skipped" } else { "passed" }
    );
    println!("  desc:       {}", rec.description);
    Ok(0)
}

fn cmd_launch(args: &[String], cfg: &SupervisorCliConfig, usage: &str) -> Result<u8, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut boot_timeout_ms = cfg.profile.default_boot_timeout_ms;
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
                println!("{usage}");
                return Ok(0);
            }
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?))
            }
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

    let (max_handoffs, max_restarts) =
        admit_budgets(follow_handoff, max_handoffs, auto_recover, max_restarts, cfg)?;
    let state_dir = state_dir.unwrap_or_else(|| (cfg.default_state_dir)(None));
    let mut sup =
        TwinSupervisor::open(cfg.profile.clone(), &state_dir).map_err(|e| e.to_string())?;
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

    Ok(handle_supervise_outcome(
        outcome,
        &cfg.supervisor_name,
        &state_dir,
        sup.status().pending_slot,
    ))
}

fn handle_supervise_outcome(
    outcome: SuperviseOutcome,
    supervisor_name: &str,
    state_dir: &Path,
    pending_slot: Option<kervex_core_spec::CoreSlot>,
) -> u8 {
    match outcome {
        SuperviseOutcome::ActiveRan {
            slot,
            generation,
            exit_code,
            stdout,
            stderr,
        } => {
            forward_streams(&stdout, &stderr);
            if pending_slot == Some(slot) {
                eprintln!(
                    "[{supervisor_name}] pending slot {slot} (gen {generation}) exited with usage/argument error (code {exit_code}) before readiness; keeping slot {slot} pending. Run `{supervisor_name} rollback --state-dir {}` if this candidate is broken.",
                    state_dir.display()
                );
            }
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
                "[{supervisor_name}] promoted slot {slot} (gen {generation}, previous slot {previous_slot})"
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
                "[{supervisor_name}] rolled back failed candidate slot {failed_slot} ({failure_reason}); relaunched active slot {active_slot} (gen {active_generation})"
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

fn to_exit_u8(code: i32) -> u8 {
    match code {
        0..=255 => code as u8,
        -127..=-1 => (128 - code) as u8,
        _ => 1,
    }
}

fn cmd_rollback(args: &[String], cfg: &SupervisorCliConfig, usage: &str) -> Result<u8, String> {
    let mut state_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{usage}");
                return Ok(0);
            }
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?))
            }
            other => return Err(format!("unknown option for rollback: `{other}`")),
        }
        i += 1;
    }

    let state_dir = state_dir.unwrap_or_else(|| (cfg.default_state_dir)(None));
    let mut sup =
        TwinSupervisor::open(cfg.profile.clone(), &state_dir).map_err(|e| e.to_string())?;
    let rec = sup.manual_rollback().map_err(|e| e.to_string())?;

    println!("Twin Core rollback: {}", sup.status().last_event);
    println!("  active:     slot {} (gen {})", rec.slot, rec.generation);
    println!("  binary:     {}", rec.binary_path.display());
    println!("  sha256:     {}", rec.sha256);
    println!("  desc:       {}", rec.description);
    Ok(0)
}

fn cmd_journal(args: &[String], cfg: &SupervisorCliConfig, usage: &str) -> Result<u8, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut limit: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{usage}");
                return Ok(0);
            }
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_cli_path(args, &mut i, "--state-dir")?))
            }
            "--limit" => {
                let raw = next_value(args, &mut i, "--limit")?;
                limit = Some(parse_usize(raw, "--limit")?);
            }
            other => return Err(format!("unknown option for journal: `{other}`")),
        }
        i += 1;
    }

    let state_dir = state_dir.unwrap_or_else(|| (cfg.default_state_dir)(None));
    let sup = TwinSupervisor::open(cfg.profile.clone(), &state_dir).map_err(|e| e.to_string())?;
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
