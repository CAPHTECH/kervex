//! CLI entrypoint for the Kervex Verified Self-Growing App Seed (Kernel + Verify + Extend).
//!
//! Subcommands:
//! - `status`     — Print host PAL target metadata, page size, default & available agent backends.
//! - `backends`   — List all supported synthesis agent backends, capabilities, and probe status.
//! - `self-test`  — Run live W^X staging, atomic swap, fault containment (`SIGILL`),
//!   deterministic rollback, and Audit Journal reload verification.
//! - `qualify`    — Run `mukoz platform probe` + `mukoz platform qualify` for the target ISA.
//! - `gate-check` — Run fail-closed `mukoz` verification (or `--fail-fast` diagnostic check).
//! - `promote`    — Verify a candidate via `mukoz`, promote into `W^X` memory, and smoke-dispatch.
//! - `rewrite`     — Run the raw-binary self-rewriting loop (Synthesize -> Verify -> Optimize -> Promote).
//! - `run`           — Start the persistent interactive Agent Loop Host REPL (or `--once` instruction).
//! - `twin-status`   — Show Twin Core supervision status (`KERVEX_TWIN_SLOT`, generation, state dir).
//! - `audit`         — Audit journal/manifest/Twin Core provenance, attestations, and replay counterexamples.
//! - `export-bundle` — Export a self-contained SHA-256-sealed slot audit bundle.
//! - `verify-bundle` — Verify all files and SHA-256 digests in an exported audit bundle.
//! - `import-bundle` — Verify and import an audit bundle into a Kervex `slots/` directory.
//! - `run-linked`    — Load and execute a `mukoz.link/1` multi-module assembly natively.
//! - `evolve-core`   — Propose, test, build, and stage a verified Twin Core upgrade in isolation.

use kervex::agent::BackendRegistry;
use kervex::audit::{
    audit_attestation, audit_journal, export_slot_bundle,
    replay_audit_counterexamples, verify_slot_bundle, BundleExportRequest, BundleImportRequest,
    BundleImportVerify,
};
use kervex::core::{CoreError, TrustedCore};
use kervex::evolve::{CoreEvolveConfig, CoreEvolver, DEFAULT_EVOLVE_TURN_TIMEOUT_MS};
use kervex::gate::{
    parse_suite_metadata, Admission, AttestationRequirement, CliMukozDriver, GateError, GateReport, GateRequest,
    VerificationGate,
};
use kervex::journal::{sha256_hex, AuditJournal, JournalEvent};
use kervex::ledger::{EvolutionStatus, LedgerStore};
use kervex::linked::{parse_link_manifest, LinkManifest, LinkedAssembly};
use kervex::loop_host::{AgentLoopHost, LoopHostConfig, SlotCatalog};
use kervex::overlay::inspect_all_user_slots;
use kervex::pal::{self, HostCtx, TrapKind};
use kervex::paths::{
    auto_detect_backend, detect_source_dir, find_sibling_or_path_binary, resolve_home,
    resolve_seed_slots_dir, KervexPaths,
};
use kervex::rewrite::{RewriteConfig, RewriteError, RewriteOutcome, SelfRewritingLoop};
use kervex::slot::{DispatchError, GenerationId};
use kervex::twin::{
    next_cli_path, TwinSupervisor, ENV_TWIN_GENERATION, ENV_TWIN_READY_FILE, ENV_TWIN_SLOT, twin_state_env,
    ENV_TWIN_TOKEN, TWIN_HANDOFF_EXIT_CODE,
};
use kervex::upgrade::{CoreUpgrader, UpgradeConfig};

const TWIN_HANDOFF_EXIT_U8: u8 = TWIN_HANDOFF_EXIT_CODE as u8;
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

fn signal_twin_ready_if_supervised() {
    if let (Ok(ready_file), Ok(token)) = (env::var(ENV_TWIN_READY_FILE), env::var(ENV_TWIN_TOKEN)) {
        if !ready_file.is_empty() && !token.is_empty() {
            let mut payload = token;
            payload.push('\n');
            let _ = pal::fs::atomic_write(Path::new(&ready_file), payload.as_bytes());
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(first) = args.first().map(String::as_str) else {
        return cmd_start(&[]);
    };
    if args.len() > 1
        && matches!(first, "status" | "twin-status" | "backends" | "self-test" | "-V" | "--version" | "-h" | "--help" | "help")
    {
        return argument_error(format_args!("Error: '{first}' takes no arguments"));
    }

    let code = match first {
        "start" => cmd_start(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        "status" => {
            cmd_status();
            ExitCode::SUCCESS
        }
        "twin-status" => {
            cmd_twin_status();
            ExitCode::SUCCESS
        }
        "backends" => {
            cmd_backends();
            ExitCode::SUCCESS
        }
        "self-test" => match cmd_self_test() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("[FAIL] self-test failed: {err}");
                ExitCode::FAILURE
            }
        },
        "qualify" => cmd_qualify(args.get(1..).unwrap_or(&[])),
        "gate-check" => cmd_gate_check(args.get(1..).unwrap_or(&[])),
        "promote" => cmd_promote(args.get(1..).unwrap_or(&[])),
        "rewrite" => cmd_rewrite(args.get(1..).unwrap_or(&[])),
        "extend" => cmd_extend(args.get(1..).unwrap_or(&[])),
        "run" => cmd_run(args.get(1..).unwrap_or(&[])),
        "audit" => cmd_audit(args.get(1..).unwrap_or(&[])),
        "export-bundle" => cmd_export_bundle(args.get(1..).unwrap_or(&[])),
        "verify-bundle" => cmd_verify_bundle(args.get(1..).unwrap_or(&[])),
        "import-bundle" => cmd_import_bundle(args.get(1..).unwrap_or(&[])),
        "run-linked" => cmd_run_linked(args.get(1..).unwrap_or(&[])),
        "evolve-core" => cmd_evolve_core(args.get(1..).unwrap_or(&[])),
        "upgrade" => cmd_upgrade(args.get(1..).unwrap_or(&[])),
        "evolutions" => cmd_evolutions(args.get(1..).unwrap_or(&[])),
        "slots" => cmd_slots(args.get(1..).unwrap_or(&[])),
        "-V" | "--version" => {
            println!("kervex {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other if other.starts_with('-') => cmd_start(&args),
        other => {
            let code = argument_error(format_args!("Unknown subcommand: '{other}'\n"));
            print_usage();
            code
        }
    };
    if code == ExitCode::SUCCESS {
        signal_twin_ready_if_supervised();
    }
    code
}

fn argument_error(message: std::fmt::Arguments<'_>) -> ExitCode {
    eprintln!("{message}");
    ExitCode::from(2)
}

/// A runtime (not usage) failure: exit 1, distinct from usage and gate load errors (2).
fn runtime_error(message: std::fmt::Arguments<'_>) -> ExitCode {
    eprintln!("{message}");
    ExitCode::FAILURE
}

fn init_cli_core(
    state_dir: &Path,
    backend: Box<dyn kervex::agent::AgentBackend>,
    cleanup_journal: bool,
) -> Result<TrustedCore, ExitCode> {
    TrustedCore::with_backend(state_dir, backend).map_err(|err| {
        let code = runtime_error(format_args!("[FAIL] TrustedCore init failed: {err}"));
        if cleanup_journal {
            let _ = std::fs::remove_dir_all(state_dir);
        }
        code
    })
}

fn print_usage() {
    println!(
        "kervex {} — Verified self-growing App Seed (Kernel + Verify + Extend)\n\
         \n\
         QUICK START:\n\
         \x20 kervex                  Launch interactive App Seed (auto-supervised Twin Core + persistent home)\n\
         \x20 kervex doctor           Check host platform, mukoz gate, Twin Core supervisor, and AI backends\n\
         \x20 kervex --once \"/slots\"  Run one instruction or operator command non-interactively\n\
         \n\
         USAGE:\n\
         \x20 kervex [start] [OPTIONS]\n\
         \x20 kervex <SUBCOMMAND> [OPTIONS]\n\
         \n\
         PRIMARY SUBCOMMANDS:\n\
         \x20 start        Start persistent App Seed (under kervex-supervisor by default; --no-supervisor to bypass)\n\
         \x20 doctor       Diagnose environment readiness (mukoz, AI backends, slots, Twin Core, source tree)\n\
         \x20 run          Run Agent Loop Host directly with smart defaults (--home, --slots-dir, --backend, --ephemeral)\n\
         \x20 status       Show host PAL target metadata, page size, and agent backend status\n\
         \x20 backends     List supported AI synthesis backends and local availability\n\
         \x20 self-test    Run live W^X load, atomic swap, fault containment, and rollback smoke test\n\
         \n\
         VERIFICATION & SLOT MANAGEMENT:\n\
         \x20 qualify      Probe host & qualify mukoz emulator [--isa <aarch64|x86_64>] [--store <dir>] [--mukoz <bin>]\n\
         \x20 gate-check   Verify a candidate artifact via mukoz --suite <toml> --artifact <file> [options]\n\
         \x20 promote      Verify via mukoz, stage W^X, activate slot, and smoke-dispatch --slot <id> --suite <toml> --artifact <file>\n\
         \x20 rewrite      Run raw-binary self-rewriting loop --slot <id> --suite <toml> [options]\n\
         \x20 extend       Grow a slot monotonically --slot <id> [--module <m>] --goal <text> [options]\n\
         \x20 run-linked   Load and execute a mukoz.link/1 multi-module assembly natively\n\
         \n\
         TWIN CORE, AUDIT & BUNDLES:\n\
         \x20 twin-status    Show Twin Core supervision slot, generation, and state directory\n\
         \x20 evolve-core    Propose, test, build, and stage a verified Twin Core upgrade\n\
         \x20 upgrade        Upgrade Kervex safely while preserving User Layer slots & Core evolutions\n\
         \x20 evolutions     List, inspect, disable, or enable entries in the Core Evolution Ledger\n\
         \x20 slots          Inspect or safely merge Seed/User layered peripheral slots\n\
         \x20 audit          Audit journal, Twin Core binaries, attestation, and counterexample replay\n\
         \x20 export-bundle  Export a reproducible SHA-256-sealed slot audit bundle\n\
         \x20 verify-bundle  Verify integrity of an exported slot audit bundle\n\
         \x20 import-bundle  Verify and import an exported audit bundle into slots/\n\
         \x20 help           Print this help message",
        env!("CARGO_PKG_VERSION")
    );
}

fn host_isa() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64"
    }
}

fn make_cli_driver(mukoz_bin: Option<&Path>) -> CliMukozDriver {
    mukoz_bin.map_or_else(
        CliMukozDriver::from_env_or_default,
        CliMukozDriver::with_binary,
    )
}

fn admit_cli_gate(mukoz_bin: Option<&Path>) -> Result<VerificationGate, ExitCode> {
    make_cli_driver(mukoz_bin).admit().map(VerificationGate::with_cli).map_err(|err| {
        argument_error(format_args!("Error: {err}"))
    })
}

fn admit_paths(files: &[&Path], dirs: &[&Path], outputs: &[&Path]) -> bool {
    if let Err(err) = kervex::paths::validate_operation_paths(files, dirs, outputs) {
        eprintln!("Error: {err}");
        return false;
    }
    true
}

fn admit_inspection(journal: &Path, twin: Option<&Path>) -> bool {
    let admitted = AuditJournal::validate_inspection_path(journal).map_err(|err| err.to_string())
        .and_then(|()| twin.map(TwinSupervisor::open).transpose().map(|_| ()).map_err(|err| err.to_string()));
    if let Err(err) = admitted {
        eprintln!("Error: {err}");
        return false;
    }
    true
}

fn attestation_files(req: &AttestationRequirement) -> [&Path; 3] {
    [&req.signature_path, &req.allowed_signers_path, &req.signed_check_json_path]
}

fn admit_attestation_tool(req: Option<&mut AttestationRequirement>) -> bool {
    if let Some(req) = req {
        if let Err(err) = req.admit_tool() {
            eprintln!("Error: {err}");
            return false;
        }
    }
    true
}

fn admit_gate_paths(req: &mut GateRequest) -> bool {
    let files: Vec<_> = std::iter::once(req.suite.as_path())
        .chain(req.artifact.as_deref()).chain(req.policy.as_deref())
        .chain(req.attestation.iter().flat_map(attestation_files))
        .collect();
    admit_paths(&files, &[], &[&req.store]) && admit_attestation_tool(req.attestation.as_mut())
}

fn next_arg<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn next_backend(args: &[String], idx: &mut usize) -> Result<String, String> {
    let backend = next_arg(args, idx, "--backend")?;
    if backend.trim().is_empty() {
        return Err("--backend must not be blank".into());
    }
    Ok(backend.to_owned())
}

fn build_attestation(
    sig: Option<PathBuf>,
    allowed: Option<PathBuf>,
    signer: Option<String>,
    signed_json: Option<PathBuf>,
) -> Result<Option<AttestationRequirement>, String> {
    if sig.is_none() && allowed.is_none() && signer.is_none() && signed_json.is_none() {
        return Ok(None);
    }
    let sig_path = sig.ok_or_else(|| "--attest-sig is required for attestation".to_string())?;
    let allowed_path =
        allowed.ok_or_else(|| "--allowed-signers is required with --attest-sig".to_string())?;
    let signer_id = signer.ok_or_else(|| "--signer is required with --attest-sig".to_string())?;
    if signer_id.trim().is_empty() {
        return Err("--signer must not be blank".to_string());
    }
    let json_path = match signed_json {
        Some(p) => p,
        None => {
            let s = sig_path.to_string_lossy();
            if let Some(stripped) = s.strip_suffix(".sig") {
                PathBuf::from(stripped)
            } else {
                return Err(
                    "--signed-json is required when --attest-sig does not end in '.sig'"
                        .to_string(),
                );
            }
        }
    };
    Ok(Some(AttestationRequirement::new(
        sig_path,
        allowed_path,
        signer_id,
        json_path,
    )))
}

fn exit_code_for_gate_error(err: &GateError) -> ExitCode {
    match err {
        GateError::AdmissionDenied { admission, .. } => {
            ExitCode::from(admission.gate_exit_code() as u8)
        }
        GateError::DriverError {
            exit_code: Some(code),
            ..
        } if (1..=255).contains(code) => ExitCode::from(*code as u8),
        _ => ExitCode::from(2),
    }
}

fn print_gate_report(report: &GateReport) {
    println!("Admission:          {}", report.admission);
    println!("Run ID:             {}", report.run_id);
    println!("Release Authorized: {}", report.release_authorized);
    println!("Target:             {}", report.scope.target);
    println!("Artifact SHA-256:   {}", report.scope.artifact_digest);
    if !report.scope.contract_digest.is_empty() {
        println!("Contract Digest:    {}", report.scope.contract_digest);
    }
    if !report.scope.binding_digest.is_empty() {
        println!("Binding Digest:     {}", report.scope.binding_digest);
    }
    if !report.scope.suite_digest.is_empty() {
        println!("Suite Digest:       {}", report.scope.suite_digest);
    }
    println!(
        "Cases:              {}/{} completed ({} failed, {} skipped)",
        report.scope.cases_completed,
        report.scope.cases_planned,
        report.scope.cases_failed,
        report.scope.cases_skipped
    );
    if !report.limitations.is_empty() {
        println!("Limitations:        {}", report.limitations.join(", "));
    }
    if !report.reasons.is_empty() {
        println!("Reasons:            {}", report.reasons.join(", "));
    }
    if !report.counterexample_ids.is_empty() {
        println!("Counterexamples:    {}", report.counterexample_ids.join(", "));
    }
    if let Some(ref att) = report.attestation {
        println!(
            "Attestation:        VERIFIED (signer={}, namespace={})",
            att.signer_identity, att.namespace
        );
    }
}

fn cmd_qualify(args: &[String]) -> ExitCode {
    let mut isa = host_isa().to_string();
    let mut store = PathBuf::from(".mukoz");
    let mut mukoz_bin: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--isa" => match next_arg(args, &mut i, "--isa") {
                Ok(v) => isa = v.to_string(),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--store" => match next_cli_path(args, &mut i, "--store") {
                Ok(v) => store = PathBuf::from(v),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--mukoz" => match next_cli_path(args, &mut i, "--mukoz") {
                Ok(v) => mukoz_bin = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex qualify [--isa <aarch64|x86_64>] [--store <dir>] [--mukoz <bin>]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                return argument_error(format_args!("Unknown option for qualify: '{other}'"));
            }
        }
        i += 1;
    }

    if !matches!(isa.as_str(), "aarch64" | "x86_64") {
        return argument_error(format_args!("Error: --isa must be aarch64 or x86_64"));
    }
    if !admit_paths(&[], &[], &[&store]) { return ExitCode::from(2); }
    let Ok(gate) = admit_cli_gate(mukoz_bin.as_deref()) else { return ExitCode::from(2); };
    signal_twin_ready_if_supervised();
    match gate.ensure_qualified(&isa, &store) {
        Ok(rep) => {
            println!(
                "[OK] Host qualified via {} (isa={}, passed={}, store={})",
                gate.driver().name(),
                rep.isa,
                rep.passed,
                store.display()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("[FAIL] qualify failed: {err}");
            exit_code_for_gate_error(&err)
        }
    }
}

fn cmd_gate_check(args: &[String]) -> ExitCode {
    let mut suite: Option<PathBuf> = None;
    let mut artifact: Option<PathBuf> = None;
    let mut store = PathBuf::from(".mukoz");
    let mut mukoz_bin: Option<PathBuf> = None;
    let mut policy: Option<PathBuf> = None;
    let mut fail_fast = false;
    let mut attest_sig: Option<PathBuf> = None;
    let mut allowed_signers: Option<PathBuf> = None;
    let mut signer: Option<String> = None;
    let mut signed_json: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--suite" => match next_cli_path(args, &mut i, "--suite") {
                Ok(v) => suite = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--artifact" => match next_cli_path(args, &mut i, "--artifact") {
                Ok(v) => artifact = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--store" => match next_cli_path(args, &mut i, "--store") {
                Ok(v) => store = PathBuf::from(v),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--mukoz" => match next_cli_path(args, &mut i, "--mukoz") {
                Ok(v) => mukoz_bin = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--policy" => match next_cli_path(args, &mut i, "--policy") {
                Ok(v) => policy = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--fail-fast" => fail_fast = true,
            "--attest-sig" => match next_cli_path(args, &mut i, "--attest-sig") {
                Ok(v) => attest_sig = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--allowed-signers" => match next_cli_path(args, &mut i, "--allowed-signers") {
                Ok(v) => allowed_signers = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--signer" => match next_arg(args, &mut i, "--signer") {
                Ok(v) => signer = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--signed-json" => match next_cli_path(args, &mut i, "--signed-json") {
                Ok(v) => signed_json = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex gate-check --suite <suite.toml> [--artifact <file>] [--store <dir>] [--mukoz <bin>] [--policy <file>]\nUse either diagnostic-only --fail-fast or attestation options: --attest-sig <sig> --allowed-signers <file> --signer <id> [--signed-json <file>]."
                );
                return ExitCode::SUCCESS;
            }
            other => {
                return argument_error(format_args!("Unknown option for gate-check: '{other}'"));
            }
        }
        i += 1;
    }

    let Some(suite_path) = suite else {
        return argument_error(format_args!("Error: --suite <suite.toml> is required"));
    };

    let attestation = match build_attestation(attest_sig, allowed_signers, signer, signed_json) {
        Ok(att) => att,
        Err(e) => return argument_error(format_args!("Error: {e}")),
    };

    if fail_fast && attestation.is_some() {
        return argument_error(format_args!("Error: attestation options cannot be used with diagnostic-only --fail-fast"));
    }
    let mut req = GateRequest::new(suite_path, store).fail_fast(fail_fast);
    if let Some(art) = artifact {
        req = req.artifact(art);
    }
    if let Some(pol) = policy {
        req = req.policy(pol);
    }
    if let Some(att) = attestation {
        req = req.attestation(att);
    }

    if !admit_gate_paths(&mut req) { return ExitCode::from(2); }
    let Ok(gate) = admit_cli_gate(mukoz_bin.as_deref()) else { return ExitCode::from(2); };
    signal_twin_ready_if_supervised();
    if fail_fast {
        match gate.diagnose_fast(&req) {
            Ok(report) => {
                println!("[DIAGNOSTIC --fail-fast] Not valid for admission/promotion.");
                print_gate_report(&report);
                ExitCode::from(report.admission.gate_exit_code() as u8)
            }
            Err(err) => {
                eprintln!("[FAIL] gate-check --fail-fast failed: {err}");
                exit_code_for_gate_error(&err)
            }
        }
    } else {
        match gate.verify_candidate(&req) {
            Ok(report) => {
                print_gate_report(&report);
                ExitCode::SUCCESS
            }
            Err(err) => {
                if let Some(report) = err.report() {
                    print_gate_report(report);
                }
                eprintln!("[DENIED] {err}");
                exit_code_for_gate_error(&err)
            }
        }
    }
}

fn cmd_promote(args: &[String]) -> ExitCode {
    let mut slot_id: Option<String> = None;
    let mut suite: Option<PathBuf> = None;
    let mut artifact: Option<PathBuf> = None;
    let mut store = PathBuf::from(".mukoz");
    let mut journal_dir: Option<PathBuf> = None;
    let mut mukoz_bin: Option<PathBuf> = None;
    let mut attest_sig: Option<PathBuf> = None;
    let mut allowed_signers: Option<PathBuf> = None;
    let mut signer: Option<String> = None;
    let mut signed_json: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--slot" => match next_arg(args, &mut i, "--slot") {
                Ok(v) => slot_id = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--suite" => match next_cli_path(args, &mut i, "--suite") {
                Ok(v) => suite = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--artifact" => match next_cli_path(args, &mut i, "--artifact") {
                Ok(v) => artifact = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--store" => match next_cli_path(args, &mut i, "--store") {
                Ok(v) => store = PathBuf::from(v),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--journal" => match next_cli_path(args, &mut i, "--journal") {
                Ok(v) => journal_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--mukoz" => match next_cli_path(args, &mut i, "--mukoz") {
                Ok(v) => mukoz_bin = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--attest-sig" => match next_cli_path(args, &mut i, "--attest-sig") {
                Ok(v) => attest_sig = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--allowed-signers" => match next_cli_path(args, &mut i, "--allowed-signers") {
                Ok(v) => allowed_signers = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--signer" => match next_arg(args, &mut i, "--signer") {
                Ok(v) => signer = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--signed-json" => match next_cli_path(args, &mut i, "--signed-json") {
                Ok(v) => signed_json = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex promote --slot <id> --suite <suite.toml> --artifact <file> [--store <dir>] [--journal <dir>] [--mukoz <bin>]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                return argument_error(format_args!("Unknown option for promote: '{other}'"));
            }
        }
        i += 1;
    }

    let Some(slot_id) = slot_id else {
        return argument_error(format_args!("Error: --slot <id> is required"));
    };
    let Some(suite_path) = suite else {
        return argument_error(format_args!("Error: --suite <suite.toml> is required"));
    };
    let Some(artifact_path) = artifact else {
        return argument_error(format_args!("Error: --artifact <file> is required"));
    };

    let attestation = match build_attestation(attest_sig, allowed_signers, signer, signed_json) {
        Ok(att) => att,
        Err(e) => return argument_error(format_args!("Error: {e}")),
    };

    let (state_dir, cleanup_temp) = match journal_dir {
        Some(dir) => (dir, false),
        None => {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            (
                env::temp_dir().join(format!("kervex-promote-{}-{}", std::process::id(), nonce)),
                true,
            )
        }
    };

    let code = run_promote(
        &state_dir,
        &slot_id,
        &suite_path,
        &artifact_path,
        &store,
        mukoz_bin.as_deref(),
        attestation,
    );

    if cleanup_temp {
        let _ = std::fs::remove_dir_all(&state_dir);
    }
    code
}

fn run_promote(
    state_dir: &Path,
    slot_id: &str,
    suite_path: &Path,
    artifact_path: &Path,
    store: &Path,
    mukoz_bin: Option<&Path>,
    attestation: Option<AttestationRequirement>,
) -> ExitCode {
    let mut req = GateRequest::new(suite_path, store).artifact(artifact_path);
    if let Some(att) = attestation {
        req = req.attestation(att);
    }
    if !admit_gate_paths(&mut req) || !admit_paths(&[], &[], &[state_dir]) { return ExitCode::from(2); }
    let Ok(gate) = admit_cli_gate(mukoz_bin) else { return ExitCode::from(2); };
    let core = match TrustedCore::new(state_dir) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("[FAIL] TrustedCore init failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = core.register_slot(slot_id) {
        eprintln!("[FAIL] register_slot failed: {err}");
        return ExitCode::FAILURE;
    }

    signal_twin_ready_if_supervised();
    match core.verify_and_promote_slot(slot_id, &gate, &req) {
        Ok(promo) => {
            assert_eq!(promo.report.admission, Admission::AcceptWithinScope);
            println!("[PROMOTED] Slot '{}' -> {}", promo.slot_id, promo.generation.id);
            print_gate_report(&promo.report);
            println!("Journal Path:       {}", core.journal().journal_path().display());

            // Live W^X smoke dispatch under pal_trap containment
            let mut ctx = HostCtx::empty();
            let input = b"kervex";
            let mut out = [0u8; 64];
            // Native CLI execution trusts the selected artifact's ABI and memory contract.
            match unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 500) } {
                Ok(ret) => {
                    let preview_len = if ret > 0 {
                        (ret as usize).min(out.len())
                    } else {
                        0
                    };
                    println!(
                        "Smoke Dispatch:     OK (ret={}, out_hex={})",
                        ret,
                        kervex::journal::hex_encode(&out[..preview_len])
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("[FAIL] Smoke dispatch trapped/failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(CoreError::Gate(gate_err)) => {
            if let Some(report) = gate_err.report() {
                print_gate_report(report);
            }
            eprintln!("[DENIED] Promotion blocked (fail-closed): {gate_err}");
            exit_code_for_gate_error(&gate_err)
        }
        Err(err) => {
            eprintln!("[FAIL] Promotion failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_rewrite(args: &[String]) -> ExitCode {
    let mut slot_id: Option<String> = None;
    let mut suite: Option<PathBuf> = None;
    let mut contract: Option<PathBuf> = None;
    let mut binding: Option<PathBuf> = None;
    let mut backend: Option<String> = None;
    let mut store = PathBuf::from(".mukoz");
    let mut journal_dir: Option<PathBuf> = None;
    let mut work_dir: Option<PathBuf> = None;
    let mut mukoz_bin: Option<PathBuf> = None;
    let mut max_iters: usize = 5;
    let mut enable_optimize = false;
    let mut module_name: Option<String> = None;
    let mut policy: Option<PathBuf> = None;
    let mut prompt = "Synthesize raw machine code bytes satisfying the contract and binding."
        .to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--slot" => match next_arg(args, &mut i, "--slot") {
                Ok(v) => slot_id = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--suite" => match next_cli_path(args, &mut i, "--suite") {
                Ok(v) => suite = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--contract" => match next_cli_path(args, &mut i, "--contract") {
                Ok(v) => contract = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--binding" => match next_cli_path(args, &mut i, "--binding") {
                Ok(v) => binding = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--backend" => match next_backend(args, &mut i) {
                Ok(v) => backend = Some(v),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--store" => match next_cli_path(args, &mut i, "--store") {
                Ok(v) => store = PathBuf::from(v),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--journal" => match next_cli_path(args, &mut i, "--journal") {
                Ok(v) => journal_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--work-dir" => match next_cli_path(args, &mut i, "--work-dir") {
                Ok(v) => work_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--mukoz" => match next_cli_path(args, &mut i, "--mukoz") {
                Ok(v) => mukoz_bin = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--max-iters" => match next_arg(args, &mut i, "--max-iters") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) if n > 0 => max_iters = n,
                    _ => {
                        return argument_error(format_args!("Error: --max-iters must be a positive integer"));
                    }
                },
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--optimize" => enable_optimize = true,
            "--module" => match next_arg(args, &mut i, "--module") {
                Ok(v) => module_name = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--policy" => match next_cli_path(args, &mut i, "--policy") {
                Ok(v) => policy = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--prompt" => match next_arg(args, &mut i, "--prompt") {
                Ok(v) => prompt = v.to_string(),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex rewrite --slot <id> --suite <suite.toml> [--module <name>] [--policy <file>] [--contract <file>] [--binding <file>] [--backend auto|codex|claude|agy] [--store <dir>] [--journal <dir>] [--work-dir <dir>] [--mukoz <bin>] [--max-iters N] [--optimize] [--prompt \"...\"]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                return argument_error(format_args!("Unknown option for rewrite: '{other}'"));
            }
        }
        i += 1;
    }

    let Some(slot_id) = slot_id else {
        return argument_error(format_args!("Error: --slot <id> is required"));
    };
    let Some(suite_path) = suite else {
        return argument_error(format_args!("Error: --suite <suite.toml> is required"));
    };

    if slot_id.trim().is_empty()
        || module_name.as_deref().is_some_and(|name| name.trim().is_empty())
    {
        return argument_error(format_args!("Error: --slot and any supplied --module must not be empty"));
    }
    for (option, path) in [("--contract", contract.as_deref()), ("--binding", binding.as_deref())] {
        if path.is_some_and(|path| !path.is_file()) {
            return argument_error(format_args!("Error: {option} must name a file"));
        }
    }
    if let Some(name) = module_name.as_deref() {
        if enable_optimize {
            return argument_error(format_args!("Error: --optimize is unavailable in --module mode"));
        }
        let module = (|| {
            let meta = parse_suite_metadata(&suite_path).map_err(|err| err.to_string())?;
            let link = meta.link_path.ok_or("--module requires a linked suite")?;
            let manifest = parse_link_manifest(&link).map_err(|err| err.to_string())?;
            require_link_module(&manifest, name.trim())
        })();
        if let Err(err) = module {
            return argument_error(format_args!("Error: {err}"));
        }
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let (state_dir, cleanup_journal) = match journal_dir {
        Some(dir) => (dir, false),
        None => (
            env::temp_dir().join(format!("kervex-rewrite-journal-{}-{}", std::process::id(), nonce)),
            true,
        ),
    };
    let (work_path, cleanup_work) = match work_dir {
        Some(dir) => (dir, false),
        None => (
            env::temp_dir().join(format!("kervex-rewrite-work-{}-{}", std::process::id(), nonce)),
            true,
        ),
    };

    let files: Vec<_> = std::iter::once(suite_path.as_path()).chain(policy.as_deref()).collect();
    if !admit_paths(&files, &[], &[&store, &state_dir, &work_path]) { return ExitCode::from(2); }
    let Ok(gate) = admit_cli_gate(mukoz_bin.as_deref()) else { return ExitCode::from(2); };
    let Ok(agent) = admit_available_backend(backend.as_deref()) else { return ExitCode::from(2); };
    let core = match init_cli_core(&state_dir, agent, cleanup_journal) {
        Ok(c) => c,
        Err(code) => return code,
    };
    if let Err(err) = core.register_slot(&slot_id) {
        eprintln!("[FAIL] register_slot failed: {err}");
        if cleanup_journal {
            let _ = std::fs::remove_dir_all(&state_dir);
        }
        return ExitCode::FAILURE;
    }

    let mut cfg = RewriteConfig::new(&slot_id, &suite_path, &store, &work_path, &prompt)
        .max_iterations(max_iters)
        .enable_optimize(enable_optimize);
    if let Some(c) = contract {
        cfg = cfg.contract_path(c);
    }
    if let Some(b) = binding {
        cfg = cfg.binding_path(b);
    }
    if let Some(ref m) = module_name {
        cfg = cfg.module_name(m);
    }
    if let Some(p) = policy {
        cfg = cfg.policy_path(p);
    }

    signal_twin_ready_if_supervised();
    let code = if let Some(ref m) = module_name {
        match SelfRewritingLoop::run_module(core.agent(), &gate, &cfg).map_err(RewriteError::into_inner) {
            Ok(outcome) => {
                let _ = core.record_verification(
                    &slot_id,
                    &outcome.artifact_sha256,
                    outcome.gate_report.admission.as_str(),
                    &outcome.gate_report.run_id,
                    format!(
                        "module '{}' verified via kervex rewrite --module ({} iteration(s))",
                        m, outcome.iterations_used
                    ),
                );
                println!(
                    "[VERIFIED MODULE] Slot '{}' module '{}' after {} iteration(s) via {}",
                    slot_id,
                    m,
                    outcome.iterations_used,
                    core.agent().name()
                );
                println!("Module SHA-256:     {}", outcome.artifact_sha256);
                println!("Artifact Path:      {}", outcome.artifact_path.display());
                print_gate_report(&outcome.gate_report);
                ExitCode::SUCCESS
            }
            Err(RewriteError::NonRecoverableHold { reasons, report, .. }) => {
                print_gate_report(&report);
                eprintln!("[HOLD] Non-recoverable hold: {}", reasons.join(", "));
                ExitCode::from(10)
            }
            Err(RewriteError::Gate(gate_err)) => {
                if let Some(report) = gate_err.report() {
                    print_gate_report(report);
                }
                eprintln!("[DENIED] {gate_err}");
                exit_code_for_gate_error(&gate_err)
            }
            Err(err) => {
                eprintln!("[FAIL] module rewrite failed: {err}");
                ExitCode::FAILURE
            }
        }
    } else {
        match SelfRewritingLoop::run_with_core_agent(&core, &gate, &cfg).map_err(RewriteError::into_inner) {
            Ok(RewriteOutcome::Promoted {
                promotion,
                iterations_used,
                artifact_path,
                optimized,
                ..
            }) => {
                println!(
                    "[PROMOTED] Slot '{}' -> {} after {} iteration(s) via {}",
                    promotion.slot_id,
                    promotion.generation.id,
                    iterations_used,
                    core.agent().name()
                );
                println!("Artifact Path:      {}", artifact_path.display());
                if let Some(opt) = optimized {
                    println!(
                        "Optimized:          {:?} -> {:?} bytes (checks={:?})",
                        opt.seed_bytes, opt.best_bytes, opt.checks_used
                    );
                }
                print_gate_report(&promotion.report);
                ExitCode::SUCCESS
            }
            Err(RewriteError::NonRecoverableHold { reasons, report, .. }) => {
                print_gate_report(&report);
                eprintln!("[HOLD] Non-recoverable hold: {}", reasons.join(", "));
                ExitCode::from(10)
            }
            Err(RewriteError::Gate(gate_err)) => {
                if let Some(report) = gate_err.report() {
                    print_gate_report(report);
                }
                eprintln!("[DENIED] {gate_err}");
                exit_code_for_gate_error(&gate_err)
            }
            Err(err) => {
                eprintln!("[FAIL] rewrite failed: {err}");
                ExitCode::FAILURE
            }
        }
    };

    if cleanup_journal {
        let _ = std::fs::remove_dir_all(&state_dir);
    }
    if cleanup_work {
        let _ = std::fs::remove_dir_all(&work_path);
    }
    code
}

/// `kervex run` options whose next argument is a value `kervex start` must forward untouched.
const RUN_VALUE_OPTIONS: &[&str] = &[
    "--slots-dir", "--user-slots-dir", "--backend", "--store", "--journal", "--work-dir", "--mukoz",
    "--max-iters", "--once", "--source-dir", "--twin-state", "--evolve-timeout-ms",
];

fn cmd_start(args: &[String]) -> ExitCode {
    let mut no_supervisor = false;
    let mut sync_core = false;
    let mut one_shot = false;
    let mut ephemeral = false;
    let mut home_opt: Option<PathBuf> = None;
    let mut forwarded: Vec<String> = Vec::with_capacity(args.len());

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex [start] [--no-supervisor] [--sync-core] [--home <dir>] [--backend <auto|codex|claude|agy>] [--slots-dir <dir>] [--store <dir>] [--journal <dir>] [--work-dir <dir>] [--source-dir <dir>] [--mukoz <bin>] [--ephemeral] [--optimize] [--auto-load] [--once \"<instruction>\"]\n\
                     \n\
                     By default, `kervex` locates `kervex-supervisor`, initializes Twin Core A/B state under your Kervex home if needed, and starts the interactive App Seed with crash recovery and live core handoffs enabled. A one-shot (--once) run is supervised without handoff following or crash restarts, so it never runs twice; --ephemeral runs unsupervised in a temporary home."
                );
                return ExitCode::SUCCESS;
            }
            "--no-supervisor" => {
                no_supervisor = true;
            }
            "--sync-core" => {
                sync_core = true;
            }
            "--home" => {
                forwarded.push(args[i].clone());
                match next_cli_path(args, &mut i, "--home") {
                    Ok(v) => {
                        home_opt = Some(PathBuf::from(v));
                        forwarded.push(v.to_string());
                    }
                    Err(e) => return argument_error(format_args!("Error: {e}")),
                }
            }
            flag if RUN_VALUE_OPTIONS.contains(&flag) => {
                one_shot |= flag == "--once";
                forwarded.extend(args[i..].iter().take(2).cloned());
                i += 1;
            }
            other => {
                ephemeral |= other == "--ephemeral";
                forwarded.push(other.to_string());
            }
        }
        i += 1;
    }
    if sync_core && (no_supervisor || ephemeral) {
        return argument_error(format_args!("Error: --sync-core requires the supervisor (not --no-supervisor or --ephemeral)"));
    }

    let already_supervised = twin_state_env()
        .is_some_and(|s| !s.trim().is_empty());

    if !no_supervisor && !ephemeral && !already_supervised {
        if !admit_paths(&[], &[], &[&resolve_home(home_opt.as_deref())]) {
            return ExitCode::from(2);
        }
        if let Some(sup_bin) = find_sibling_or_path_binary("kervex-supervisor") {
            let mut cmd = supervisor_command(&sup_bin, home_opt.as_deref(), sync_core, one_shot, &forwarded);

            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                let err = cmd.exec();
                return runtime_error(format_args!("[FAIL] failed to exec {}: {err}", sup_bin.display()));
            }
            #[cfg(not(unix))]
            {
                return match cmd.status() {
                    Ok(st) => match st.code() {
                        Some(code) if (0..=255).contains(&code) => ExitCode::from(code as u8),
                        _ => ExitCode::FAILURE,
                    },
                    Err(err) => {
                        runtime_error(format_args!("[FAIL] failed to spawn {}: {err}", sup_bin.display()))
                    }
                };
            }
        } else {
            eprintln!(
                "[info] kervex-supervisor not found; starting unsupervised (run 'cargo build --release' or 'cargo install --path .' for Twin Core A/B & crash recovery)"
            );
        }
    }

    cmd_run(&forwarded)
}

/// The supervised launch of `kervex run <forwarded>`. A one-shot run neither follows a
/// handoff nor restarts after a crash, either of which would run its command again; a
/// Core it stages boots (and is promoted or rolled back) on the next launch.
fn supervisor_command(
    sup_bin: &Path,
    home: Option<&Path>,
    sync_core: bool,
    one_shot: bool,
    forwarded: &[String],
) -> std::process::Command {
    let self_exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("kervex"));
    let mut cmd = std::process::Command::new(sup_bin);
    cmd.arg("start");
    if let Some(home) = home {
        cmd.arg("--home").arg(home);
    }
    if sync_core {
        cmd.arg("--sync-core");
    }
    if one_shot {
        cmd.args(["--no-follow-handoff", "--no-auto-recover"]);
    }
    cmd.arg("--core-bin").arg(&self_exe).arg("--").arg("run").args(forwarded);
    cmd
}

#[cfg(test)]
#[test]
fn one_shot_supervision_never_reruns_the_command() {
    let args = |one_shot| -> Vec<String> {
        supervisor_command(Path::new("sup"), None, false, one_shot, &["--once".into(), "--no-follow-handoff".into()])
            .get_args().map(|arg| arg.to_string_lossy().into_owned()).collect()
    };
    let core_args = |all: &[String]| all.iter().position(|arg| arg == "--").unwrap();
    let once = args(true);
    let before_core = &once[..core_args(&once)];
    assert!(before_core.contains(&"--no-follow-handoff".into()) && before_core.contains(&"--no-auto-recover".into()), "{once:?}");
    let interactive = args(false);
    assert!(!interactive[..core_args(&interactive)].iter().any(|arg| arg.starts_with("--no-")), "{interactive:?}");
}

fn resolve_cli_seed(explicit: Option<&Path>, user: &Path, home_slots: &Path) -> Result<Option<PathBuf>, ExitCode> {
    resolve_seed_slots_dir(explicit, user, home_slots).map_err(|err| {
        argument_error(format_args!("Error: {err}"))
    })
}

fn cmd_doctor(args: &[String]) -> ExitCode {
    doctor_with_hooks(args, signal_twin_ready_if_supervised, || {})
}

fn doctor_with_hooks(args: &[String], ready: impl FnOnce(), start_report: impl FnOnce()) -> ExitCode {
    let mut home_opt: Option<PathBuf> = None;
    let mut slots_opt: Option<PathBuf> = None;
    let mut source_opt: Option<PathBuf> = None;
    let mut mukoz_opt: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--home" => match next_cli_path(args, &mut i, "--home") {
                Ok(v) => home_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--slots-dir" => match next_cli_path(args, &mut i, "--slots-dir") {
                Ok(v) => slots_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--source-dir" => match next_cli_path(args, &mut i, "--source-dir") {
                Ok(v) => source_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--mukoz" => match next_cli_path(args, &mut i, "--mukoz") {
                Ok(v) => mukoz_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex doctor [--home <dir>] [--slots-dir <dir>] [--source-dir <dir>] [--mukoz <bin>]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                return argument_error(format_args!("Unknown option for doctor: '{other}'"));
            }
        }
        i += 1;
    }

    let target = pal::target_info();
    let paths = KervexPaths::from_home(resolve_home(home_opt.as_deref()));
    let slots_dir = match resolve_cli_seed(slots_opt.as_deref(), &paths.user_slots_dir, &paths.user_slots_dir) {
        Ok(seed) => seed,
        Err(code) => return code,
    };
    if !admit_paths(&[], &source_opt.as_deref().into_iter().collect::<Vec<_>>(), &[&paths.home]) {
        return ExitCode::from(2);
    }
    let driver = make_cli_driver(mukoz_opt.as_deref());
    let mukoz_res = driver.resolve_binary();
    if !driver.has_explicit_binary() || mukoz_res.is_ok() {
        ready();
    }
    start_report();
    let source_dir = detect_source_dir(source_opt.as_deref());
    let slot_count = |dir: &Path| SlotCatalog::discover(dir, target.pal_id).map(|c| c.len()).unwrap_or(0);
    let evo_entries = LedgerStore::open_or_create(&paths.evolutions_dir).and_then(|s| s.list_entries());

    let sup_bin = find_sibling_or_path_binary("kervex-supervisor");
    let emulator = mukoz_res.as_ref().ok().map(|mukoz| mukoz_emulator(mukoz));
    let mukoz_ok = matches!(emulator, Some(Some(_)));

    let registry = BackendRegistry::new();
    let selected_backend = auto_detect_backend(None);
    let cargo_bin = find_sibling_or_path_binary("cargo");

    println!("Kervex Environment Doctor (v{})", env!("CARGO_PKG_VERSION"));
    println!();
    println!("Host Platform:");
    println!(
        "  [OK] Target: {} ({}, page={} B)",
        target.pal_id, target.mukoz_routine_target, target.page_size
    );

    println!("Kervex Home:");
    println!("  [OK] Home:       {}", paths.home.display());
    if let Some(ref slots_dir) = slots_dir {
        println!(
            "  [OK] Seed Slots: {} ({} compatible seed slot(s))",
            slots_dir.display(),
            slot_count(slots_dir)
        );
    } else {
        println!(
            "  [WARN] Slots:    none (pass --slots-dir <dir> to select a seed)"
        );
    }
    println!(
        "  [OK] User Slots: {} ({} user/CoW slot(s))",
        paths.user_slots_dir.display(),
        slot_count(&paths.user_slots_dir)
    );
    match &evo_entries {
        Ok(entries) => println!(
            "  [OK] Evolutions: {} ({} active / {} total)",
            paths.evolutions_dir.display(),
            entries.iter().filter(|e| e.status == EvolutionStatus::Active).count(),
            entries.len()
        ),
        Err(err) => println!("  [FAIL] Evolutions: {}: {err}", paths.evolutions_dir.display()),
    }
    match TwinSupervisor::open(&paths.twin_dir) {
        Ok(sup) => {
            let st = sup.status();
            let gen = st.active_record().map(|r| r.generation).unwrap_or(0);
            println!(
                "  [OK] Twin State: {} (active Slot {}, gen-{})",
                paths.twin_dir.display(),
                st.active_slot,
                gen
            );
        }
        Err(_) => {
            println!(
                "  [INFO] Twin State: {} (will auto-initialize on first `kervex` launch)",
                paths.twin_dir.display()
            );
        }
    }

    println!("Twin Core Supervisor:");
    match sup_bin {
        Some(ref path) => println!("  [OK] kervex-supervisor: {}", path.display()),
        None => println!(
            "  [WARN] kervex-supervisor not found (run `cargo build --release` or `cargo install --path .`)"
        ),
    }

    println!("Verification Gate (mukoz):");
    match mukoz_res {
        Ok(ref path) => println!("  [OK] mukoz: {}", path.display()),
        Err(ref err) => println!("  [FAIL] mukoz not found: {err}"),
    }
    match emulator {
        Some(Some(ref path)) => println!("  [OK] {MUKOZ_EMULATOR}: {}", path.display()),
        Some(None) => println!(
            "  [FAIL] {MUKOZ_EMULATOR} not found ($MUKOZ_EMU, beside mukoz, or on PATH); every check fails with EMULATOR_UNAVAILABLE"
        ),
        None => {}
    }
    if !mukoz_ok {
        println!("         Build CAPHTECH/mukoz as in the Kervex README (Prerequisites): `cargo build --release` in a mukoz checkout builds `mukoz` and `{MUKOZ_EMULATOR}` side by side; then set `MUKOZ_BIN=/path/to/mukoz` or put it on PATH.");
    }

    println!("AI Growth Drivers:");
    for b in registry.list() {
        let tag = if b.health.available { "OK" } else { "MISSING" };
        println!("  [{tag}] {:<18} — {}", b.kind.as_str(), b.health.detail);
    }
    match selected_backend {
        Ok(selected) if selected.available => println!("  Auto-selected default: {}", selected.name),
        Ok(selected) => println!(
            "  [INFO] No synthesis backend on PATH (selected `{}` placeholder; `/slots` & `/call` work offline)", selected.name
        ),
        Err(err) => println!("  [WARN] Could not select a synthesis backend: {err}"),
    }

    println!("Core Self-Evolution:");
    match (&source_dir, &cargo_bin, &sup_bin) {
        (Some(src), Some(cargo), Some(_)) => println!(
            "  [OK] Ready (source={}, cargo={})",
            src.display(),
            cargo.display()
        ),
        _ => {
            println!(
                "  [INFO] Partial: source_dir={}, cargo={}, supervisor={}",
                source_dir
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "none".to_string()),
                cargo_bin
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "missing".to_string()),
                sup_bin
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "missing".to_string()),
            );
        }
    }

    if mukoz_ok && evo_entries.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

const MUKOZ_EMULATOR: &str = "mukoz-emu-icicle";

/// The emulator `mukoz` would start: `$MUKOZ_EMU`, else `mukoz-emu-icicle` beside the
/// (symlink-resolved) `mukoz`, else on PATH.
fn mukoz_emulator(mukoz: &Path) -> Option<PathBuf> {
    if let Some(emu) = env::var_os("MUKOZ_EMU") {
        return kervex::paths::resolve_executable(Path::new(&emu));
    }
    std::fs::canonicalize(mukoz).ok()
        .and_then(|mukoz| kervex::paths::resolve_executable(&mukoz.with_file_name(MUKOZ_EMULATOR)))
        .or_else(|| kervex::paths::resolve_executable(Path::new(MUKOZ_EMULATOR)))
}

#[cfg(test)]
#[test]
fn doctor_emits_readiness_before_report_scans() {
    let install = env::temp_dir().join(format!("kervex-doctor-ready-{}", std::process::id()));
    std::fs::create_dir_all(&install).unwrap();
    for name in ["mukoz", MUKOZ_EMULATOR] {
        std::fs::copy("/usr/bin/false", install.join(name)).unwrap();
    }
    let mukoz = install.join("mukoz").display().to_string();
    let ready = std::cell::Cell::new(false);
    let code = doctor_with_hooks(&["--mukoz".into(), mukoz],
        || ready.set(true), || assert!(ready.get(), "doctor scans began before readiness"));
    std::fs::remove_dir_all(&install).unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
}

fn cmd_extend(args: &[String]) -> ExitCode {
    const USAGE: &str = "USAGE: kervex extend --slot <id> [--module <name>] --goal <text> [--home <dir>] [--slots-dir <dir>] [--user-slots-dir <dir>] [--backend auto|codex|claude|agy] [--store <dir>] [--journal <dir>] [--work-dir <dir>] [--mukoz <bin>] [--max-iters N]";
    let mut slot_opt: Option<String> = None;
    let mut module_opt: Option<String> = None;
    let mut goal_opt: Option<String> = None;
    let mut forwarded: Vec<String> = Vec::with_capacity(args.len() + 2);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--slot" => match next_arg(args, &mut i, "--slot") {
                Ok(v) => slot_opt = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--module" => match next_arg(args, &mut i, "--module") {
                Ok(v) => module_opt = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--goal" => match next_arg(args, &mut i, "--goal") {
                Ok(v) => goal_opt = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--home" | "--slots-dir" | "--user-slots-dir" | "--backend" | "--store"
            | "--journal" | "--work-dir" | "--mukoz" | "--max-iters" => {
                let flag = args[i].clone();
                match next_arg(args, &mut i, &flag) {
                    Ok(v) => {
                        forwarded.push(flag);
                        forwarded.push(v.to_string());
                    }
                    Err(e) => return argument_error(format_args!("Error: {e}")),
                }
            }
            other => {
                return argument_error(format_args!("Unknown option for extend: '{other}'"));
            }
        }
        i += 1;
    }

    let Some(slot_id) = slot_opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        return argument_error(format_args!("Error: --slot is required\n{USAGE}"));
    };
    let Some(goal) = goal_opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        return argument_error(format_args!("Error: --goal is required\n{USAGE}"));
    };
    let module = module_opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    // The flags are re-joined into one `/extend` command line, so they must
    // survive that command's whitespace split unchanged.
    if slot_id.contains(char::is_whitespace)
        || module.as_deref().is_some_and(|m| m.contains(char::is_whitespace))
        || (module.is_none() && goal.starts_with("--module"))
    {
        return argument_error(format_args!(
            "Error: --slot/--module must not contain whitespace, and --goal must not start with --module\n{USAGE}"
        ));
    }
    let mut cmd = format!("/extend {slot_id} ");
    if let Some(m) = module {
        cmd.push_str(&format!("--module {m} "));
    }
    cmd.push_str(&goal);
    forwarded.push("--once".to_string());
    forwarded.push(cmd);
    cmd_run(&forwarded)
}

fn cmd_run(args: &[String]) -> ExitCode {
    let mut home_opt: Option<PathBuf> = None;
    let mut slots_dir_opt: Option<PathBuf> = None;
    let mut user_slots_opt: Option<PathBuf> = None;
    let mut backend_opt: Option<String> = None;
    let mut store_opt: Option<PathBuf> = None;
    let mut journal_dir: Option<PathBuf> = None;
    let mut work_dir: Option<PathBuf> = None;
    let mut ephemeral = false;
    let mut mukoz_bin: Option<PathBuf> = None;
    let mut max_iters: usize = 5;
    let mut enable_optimize = false;
    let mut auto_load = false;
    let mut once: Option<String> = None;
    let mut evolve_timeout_ms: u64 = DEFAULT_EVOLVE_TURN_TIMEOUT_MS;
    let mut source_dir_opt: Option<PathBuf> = None;
    let mut twin_state_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--home" => match next_cli_path(args, &mut i, "--home") {
                Ok(v) => home_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--ephemeral" => ephemeral = true,
            "--slots-dir" => match next_cli_path(args, &mut i, "--slots-dir") {
                Ok(v) => slots_dir_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--user-slots-dir" => match next_cli_path(args, &mut i, "--user-slots-dir") {
                Ok(v) => user_slots_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--backend" => match next_backend(args, &mut i) {
                Ok(v) => backend_opt = Some(v),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--store" => match next_cli_path(args, &mut i, "--store") {
                Ok(v) => store_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--journal" => match next_cli_path(args, &mut i, "--journal") {
                Ok(v) => journal_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--work-dir" => match next_cli_path(args, &mut i, "--work-dir") {
                Ok(v) => work_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--mukoz" => match next_cli_path(args, &mut i, "--mukoz") {
                Ok(v) => mukoz_bin = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--max-iters" => match next_arg(args, &mut i, "--max-iters") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) if n > 0 => max_iters = n,
                    _ => {
                        return argument_error(format_args!("Error: --max-iters must be a positive integer"));
                    }
                },
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--optimize" => enable_optimize = true,
            "--auto-load" => auto_load = true,
            "--once" => match next_arg(args, &mut i, "--once") {
                Ok(v) => once = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--source-dir" => match next_cli_path(args, &mut i, "--source-dir") {
                Ok(v) => source_dir_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--twin-state" => match next_cli_path(args, &mut i, "--twin-state") {
                Ok(v) => twin_state_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--evolve-timeout-ms" => match next_arg(args, &mut i, "--evolve-timeout-ms") {
                Ok(v) => match v.parse::<u64>() {
                    Ok(ms) if ms > 0 => evolve_timeout_ms = ms,
                    _ => {
                        return argument_error(format_args!("Error: --evolve-timeout-ms must be a positive integer"));
                    }
                },
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex run [--home <dir>] [--slots-dir <dir>] [--user-slots-dir <dir>] [--backend auto|codex|claude|agy] [--store <dir>] [--journal <dir>] [--work-dir <dir>] [--ephemeral] [--source-dir <dir>] [--twin-state <dir>] [--evolve-timeout-ms <ms>] [--mukoz <bin>] [--max-iters N] [--optimize] [--auto-load] [--once \"<instruction>\"]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                return argument_error(format_args!("Unknown option for run: '{other}'"));
            }
        }
        i += 1;
    }

    if ephemeral && home_opt.is_some() {
        return argument_error(format_args!("Error: --ephemeral uses a temporary home; it cannot be combined with --home"));
    }
    // An ephemeral session is not bound to any supervisor's Twin state.
    let twin_state_dir = twin_state_dir.or_else(|| (!ephemeral).then(twin_state_env).flatten().map(PathBuf::from));
    let ephemeral_home = match ephemeral.then(EphemeralHome::create).transpose() {
        Ok(home) => home,
        Err(err) => return runtime_error(format_args!("[FAIL] could not create ephemeral home: {err}")),
    };
    let home = ephemeral_home.as_ref().map(|home| home.0.clone()).unwrap_or_else(|| resolve_home(home_opt.as_deref()));
    let paths = KervexPaths::from_home(home);
    let user_dir = user_slots_opt.unwrap_or_else(|| paths.user_slots_dir.clone());
    let slots_dir = match resolve_cli_seed(slots_dir_opt.as_deref(), &user_dir, &paths.user_slots_dir) {
        Ok(seed) => seed,
        Err(code) => return code,
    };
    let store = store_opt.unwrap_or_else(|| paths.mukoz_store.clone());
    let dirs: Vec<_> = source_dir_opt.as_deref().into_iter().chain(twin_state_dir.as_deref()).collect();
    if !admit_paths(&[], &dirs, &[&paths.home, &store]) { return ExitCode::from(2); }
    if let Some(twin) = twin_state_dir.as_deref() {
        if let Err(err) = TwinSupervisor::open(twin) {
            return argument_error(format_args!("Error: {err}"));
        }
    }
    let source_dir = detect_source_dir(source_dir_opt.as_deref());
    let Ok(selected) = admit_backend(backend_opt.as_deref()) else { return ExitCode::from(2); };
    let backend_available = selected.available;
    let driver = make_cli_driver(mukoz_bin.as_deref());
    let explicit_verifier = driver.has_explicit_binary();
    let (driver, mukoz_available) = match driver.clone().admit() {
        Ok(admitted) => (admitted, true),
        Err(err) if explicit_verifier => {
            return argument_error(format_args!("Error: {err}"));
        }
        Err(_) => (driver, false),
    };
    let gate = VerificationGate::with_cli(driver);

    let state_dir = journal_dir.unwrap_or_else(|| paths.journal_dir.clone());
    let work_path = work_dir.unwrap_or_else(|| paths.work_dir.clone());
    if !admit_paths(&[], &[], &[&state_dir, &work_path]) { return ExitCode::from(2); }

    for target in [&work_path, &state_dir, &store] {
        if let Err(err) = kervex::paths::validate_outside_twin(target) {
            return argument_error(format_args!("[FAIL] {err}"));
        }
    }
    if let Err(err) = std::fs::create_dir_all(&work_path) {
        return runtime_error(format_args!("[FAIL] could not create work_dir {}: {err}", work_path.display()));
    }

    let core = match init_cli_core(&state_dir, selected.backend, false) {
        Ok(c) => c,
        Err(code) => return code,
    };


    let mut cfg = LoopHostConfig::new(&user_dir, store, &work_path)
        .with_seed_slots(slots_dir.clone())
        .user_slots_dir(&user_dir)
        .max_iterations(max_iters)
        .enable_optimize(enable_optimize)
        .auto_load(auto_load)
        .evolve_turn_timeout_ms(evolve_timeout_ms)
        .evolutions_dir(&paths.evolutions_dir);
    if let Some(src) = source_dir {
        cfg = cfg.source_dir(src);
    }
    if let Some(twin) = twin_state_dir {
        cfg = cfg.twin_state_dir(twin);
    }

    let code = match AgentLoopHost::new(core, gate, cfg) {
        Ok(mut host) => {
            signal_twin_ready_if_supervised();
            if let Some(instr) = once {
                let report = host.handle_line(&instr);
                if !report.output.is_empty() {
                    println!("{}", report.output);
                }
                if report.handoff_requested {
                    ExitCode::from(TWIN_HANDOFF_EXIT_U8)
                } else if report.ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            } else {
                println!(
                    "Kervex App Seed v{} — Verified Self-Growing Kernel (Kernel + Verify + Extend)",
                    env!("CARGO_PKG_VERSION")
                );
                let exe_sha = env::current_exe()
                    .ok()
                    .and_then(|p| kervex::gate::read_regular_file(&p).ok())
                    .map(|bytes| {
                        let hex = sha256_hex(&bytes);
                        hex[..12.min(hex.len())].to_string()
                    })
                    .unwrap_or_else(|| "unknown".to_string());
                let twin_label = match (
                    env::var(ENV_TWIN_SLOT).ok().filter(|s| !s.is_empty()),
                    env::var(ENV_TWIN_GENERATION).ok().filter(|s| !s.is_empty()),
                ) {
                    (Some(slot), Some(gen)) => format!("Slot {slot} (gen {gen}, sha {exe_sha})"),
                    _ => format!("unsupervised (sha {exe_sha})"),
                };
                println!(
                    "  Home: {} | Twin Core: {} | Slots: {}",
                    paths.home.display(),
                    twin_label,
                    slots_dir.as_ref().map(|dir| dir.display().to_string()).unwrap_or_else(|| "none".to_string())
                );
                if !backend_available {
                    eprintln!(
                        "[hint] No AI synthesis CLI (codex/claude/agy) found on PATH; `/slots` & `/call` work now, or run `kervex doctor`."
                    );
                }
                if !mukoz_available {
                    eprintln!(
                        "[hint] `mukoz` binary not found; verification/rewrite requires CAPHTECH/mukoz (run `kervex doctor` for setup instructions)."
                    );
                }
                match host.run_repl_stdio_with_handoff() {
                    Ok(true) => ExitCode::from(TWIN_HANDOFF_EXIT_U8),
                    Ok(false) => ExitCode::SUCCESS,
                    Err(err) => {
                        eprintln!("[FAIL] REPL I/O error: {err}");
                        ExitCode::FAILURE
                    }
                }
            }
        }
        Err(err) => {
            eprintln!("[FAIL] AgentLoopHost init failed: {err}");
            ExitCode::FAILURE
        }
    };
    drop(ephemeral_home);
    code
}

/// A fresh temporary Kervex home (journal, work, mukoz store, user slots, evolutions),
/// removed with everything in it when dropped.
struct EphemeralHome(PathBuf);

impl EphemeralHome {
    fn create() -> std::io::Result<Self> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let dir = env::temp_dir().join(format!("kervex-ephemeral-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for EphemeralHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cmd_audit(args: &[String]) -> ExitCode {
    let mut journal_dir: Option<PathBuf> = None;
    let mut twin_state: Option<PathBuf> = None;
    let mut replay_store: Option<PathBuf> = None;
    let mut counterexamples: Vec<String> = Vec::new();
    let mut artifact: Option<PathBuf> = None;
    let mut mukoz_bin: Option<PathBuf> = None;
    let mut attest_sig: Option<PathBuf> = None;
    let mut allowed_signers: Option<PathBuf> = None;
    let mut signer: Option<String> = None;
    let mut signed_json: Option<PathBuf> = None;
    let mut expected_digest: Option<String> = None;
    let mut expected_specs = [None, None, None];
    let spec_flags = [
        "--expected-contract-digest",
        "--expected-binding-digest",
        "--expected-suite-digest",
    ];
    let mut expected_target: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--journal" => match next_cli_path(args, &mut i, "--journal") {
                Ok(v) => journal_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--twin-state" => match next_cli_path(args, &mut i, "--twin-state") {
                Ok(v) => twin_state = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--replay-store" => match next_cli_path(args, &mut i, "--replay-store") {
                Ok(v) => replay_store = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--counterexample" => match next_arg(args, &mut i, "--counterexample") {
                Ok(v) => counterexamples.push(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--artifact" => match next_cli_path(args, &mut i, "--artifact") {
                Ok(v) => artifact = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--mukoz" => match next_cli_path(args, &mut i, "--mukoz") {
                Ok(v) => mukoz_bin = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--attest-sig" => match next_cli_path(args, &mut i, "--attest-sig") {
                Ok(v) => attest_sig = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--allowed-signers" => match next_cli_path(args, &mut i, "--allowed-signers") {
                Ok(v) => allowed_signers = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--signer" => match next_arg(args, &mut i, "--signer") {
                Ok(v) => signer = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--signed-json" => match next_cli_path(args, &mut i, "--signed-json") {
                Ok(v) => signed_json = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--expected-digest" => match next_arg(args, &mut i, "--expected-digest") {
                Ok(v) => expected_digest = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--expected-target" => match next_arg(args, &mut i, "--expected-target") {
                Ok(v) => expected_target = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            flag if spec_flags.contains(&flag) => match next_arg(args, &mut i, flag) {
                Ok(v) => {
                    let index = spec_flags.iter().position(|&opt| opt == flag).unwrap();
                    expected_specs[index] = Some(v);
                }
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex audit --journal <dir> [--twin-state <dir>] [--replay-store <dir> --counterexample <id>... [--artifact <file>] [--mukoz <bin>]] [--attest-sig <sig> --allowed-signers <file> --signer <id> [--signed-json <file>] --expected-digest <hex> --expected-contract-digest <hex> --expected-binding-digest <hex> --expected-suite-digest <hex> [--expected-target <tuple>]]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                return argument_error(format_args!("Unknown option for audit: '{other}'"));
            }
        }
        i += 1;
    }

    let Some(journal_dir) = journal_dir else {
        return argument_error(format_args!("Error: --journal <dir> is required"));
    };

    let attestation = match build_attestation(attest_sig, allowed_signers, signer, signed_json) {
        Ok(request) => request,
        Err(e) => return argument_error(format_args!("Error: {e}")),
    };
    let mut attestation = if let Some(att_req) = attestation {
        let Some(exp_digest) = expected_digest.as_deref() else {
            return argument_error(format_args!("Error: --expected-digest <hex> is required with --attest-sig"));
        };
        if !kervex::journal::is_valid_sha256_hex(exp_digest) {
            return argument_error(format_args!("Error: --expected-digest must be a lowercase SHA-256 hex digest"));
        }
        if expected_target.as_deref().is_some_and(|target| target.trim().is_empty()) {
            return argument_error(format_args!("Error: --expected-target must not be blank"));
        }
        let [contract_digest, binding_digest, suite_digest] =
            expected_specs.map(Option::unwrap_or_default);
        for (flag, digest) in spec_flags.into_iter().zip([contract_digest, binding_digest, suite_digest]) {
            if !kervex::gate::sha256_matches(digest, digest) {
                return argument_error(format_args!("Error: {flag} <sha256> is required with --attest-sig"));
            }
        }
        let expected = kervex::gate::AttestationScope {
            artifact_digest: exp_digest,
            target: expected_target.as_deref().unwrap_or_else(|| pal::target_info().mukoz_routine_target),
            contract_digest,
            binding_digest,
            suite_digest,
        };
        Some((att_req, expected))
    } else {
        if expected_digest.is_some() || expected_target.is_some() {
            return argument_error(format_args!("Error: --expected-digest and --expected-target require attestation options"));
        }
        for (flag, digest) in spec_flags.into_iter().zip(expected_specs) {
            if digest.is_some() {
                return argument_error(format_args!("Error: {flag} requires attestation options"));
            }
        }
        None
    };
    let replay = if counterexamples.is_empty() {
        if replay_store.is_some() || artifact.is_some() || mukoz_bin.is_some() {
            return argument_error(format_args!("Error: --replay-store, --artifact and --mukoz require --counterexample"));
        }
        None
    } else {
        let Some(store) = replay_store else {
            return argument_error(format_args!("Error: --replay-store <dir> is required with --counterexample"));
        };
        if counterexamples.iter().any(|id| id.trim().is_empty()) {
            return argument_error(format_args!("Error: --counterexample must not be blank"));
        }
        if !admit_paths(&[], &[&store], &[]) { return ExitCode::from(2); }
        let Ok(gate) = admit_cli_gate(mukoz_bin.as_deref()) else { return ExitCode::from(2); };
        Some((gate, store))
    };

    let files: Vec<_> = artifact.as_deref().into_iter()
        .chain(attestation.iter().flat_map(|(req, _)| attestation_files(req)))
        .collect();
    let dirs: Vec<_> = std::iter::once(journal_dir.as_path()).chain(twin_state.as_deref()).collect();
    if !admit_paths(&files, &dirs, &[]) || !admit_attestation_tool(attestation.as_mut().map(|(req, _)| req)) {
        return ExitCode::from(2);
    }
    if !admit_inspection(&journal_dir, twin_state.as_deref()) { return ExitCode::from(2); }
    signal_twin_ready_if_supervised();
    let mut report = match audit_journal(&journal_dir, twin_state.as_deref()) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("[FAIL] audit failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Some((att_req, expected)) = attestation {
        match audit_attestation(&att_req, expected) {
            Ok(att_rep) => {
                report.attestation_ok = Some(true);
                println!(
                    "Attestation:          VERIFIED (signer={}, namespace={})",
                    att_rep.signer_identity, att_rep.namespace
                );
            }
            Err(err) => {
                report.attestation_ok = Some(false);
                report.ok = false;
                eprintln!("[FAIL] attestation check failed: {err}");
            }
        }
    }

    if let Some((gate, store)) = replay {
        match replay_audit_counterexamples(&gate, &store, &counterexamples, artifact.as_deref()) {
            Ok(replays) => {
                report.replay_checked = replays.len();
            }
            Err(err) => {
                report.ok = false;
                eprintln!("[FAIL] counterexample replay failed: {err}");
            }
        }
    }

    println!("Audit Status:         {}", if report.ok { "PASS" } else { "FAIL" });
    println!("Journal Records:      {}", report.journal_records);
    println!("Verifications:        {}", report.verifications_checked);
    println!("Activations:          {}", report.activations_checked);
    println!("Rollbacks Observed:   {}", report.rollbacks_seen);
    if report.twin_checked {
        println!(
            "Twin Core Active:     {}",
            report
                .twin_active_slot
                .map(|s| s.to_string())
                .unwrap_or_else(|| "none".to_string())
        );
    }
    if report.replay_checked > 0 {
        println!("Counterexamples Replayed: {}", report.replay_checked);
    }
    for f in &report.findings {
        println!("  [{}] {}: {}", f.severity, f.code, f.detail);
    }

    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_export_bundle(args: &[String]) -> ExitCode {
    let mut slot_id: Option<String> = None;
    let mut suite: Option<PathBuf> = None;
    let mut artifact: Option<PathBuf> = None;
    let mut journal_dir: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--slot" => match next_arg(args, &mut i, "--slot") {
                Ok(v) => slot_id = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--suite" => match next_cli_path(args, &mut i, "--suite") {
                Ok(v) => suite = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--artifact" => match next_cli_path(args, &mut i, "--artifact") {
                Ok(v) => artifact = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--journal" => match next_cli_path(args, &mut i, "--journal") {
                Ok(v) => journal_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--out" => match next_cli_path(args, &mut i, "--out") {
                Ok(v) => out_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex export-bundle --slot <id> --suite <suite.toml> --artifact <file> --journal <dir> --out <dir>"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                return argument_error(format_args!("Unknown option for export-bundle: '{other}'"));
            }
        }
        i += 1;
    }

    let (Some(slot_id), Some(suite_path), Some(artifact_path), Some(journal_dir), Some(out_dir)) =
        (slot_id, suite, artifact, journal_dir, out_dir)
    else {
        return argument_error(format_args!(
            "Error: --slot, --suite, --artifact, --journal, and --out are all required"
        ));
    };

    let req = BundleExportRequest {
        slot_id,
        suite_path,
        artifact_path,
        journal_dir,
        out_dir,
    };

    if !admit_paths(&[&req.suite_path, &req.artifact_path], &[&req.journal_dir], &[&req.out_dir]) {
        return ExitCode::from(2);
    }
    if !admit_inspection(&req.journal_dir, None) { return ExitCode::from(2); }
    signal_twin_ready_if_supervised();
    match export_slot_bundle(&req) {
        Ok(manifest) => {
            println!(
                "[OK] Exported audit bundle for '{}' to {} ({} files)",
                manifest.slot_id,
                req.out_dir.display(),
                manifest.files.len()
            );
            for f in &manifest.files {
                println!("  - {:<24} {} ({} B)", f.name, f.sha256, f.size_bytes);
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("[FAIL] export-bundle failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_verify_bundle(args: &[String]) -> ExitCode {
    let mut bundle_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => match next_cli_path(args, &mut i, "--bundle") {
                Ok(v) => bundle_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!("USAGE: kervex verify-bundle --bundle <dir>");
                return ExitCode::SUCCESS;
            }
            other => {
                return argument_error(format_args!("Unknown option for verify-bundle: '{other}'"));
            }
        }
        i += 1;
    }

    let Some(bundle_dir) = bundle_dir else {
        return argument_error(format_args!("Error: --bundle <dir> is required"));
    };

    if let Err(err) = kervex::audit::validate_bundle_inputs(&bundle_dir) {
        return argument_error(format_args!("Error: {err}"));
    }
    signal_twin_ready_if_supervised();
    match verify_slot_bundle(&bundle_dir) {
        Ok(report) => {
            println!(
                "Bundle Verify:        {} (slot='{}', files_verified={})",
                if report.ok { "PASS" } else { "FAIL" },
                report.slot_id,
                report.files_verified
            );
            for f in &report.findings {
                println!("  [{}] {}: {}", f.severity, f.code, f.detail);
            }
            if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("[FAIL] verify-bundle failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_import_bundle(args: &[String]) -> ExitCode {
    let mut bundle_dir: Option<PathBuf> = None;
    let mut slots_dir: Option<PathBuf> = None;
    let mut home: Option<PathBuf> = None;
    let mut user_slots: Option<PathBuf> = None;
    let mut slot_dir_name: Option<String> = None;
    let mut overwrite = false;
    let mut run_verify = false;
    let mut store: Option<PathBuf> = None;
    let mut mukoz_bin: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => match next_cli_path(args, &mut i, "--bundle") {
                Ok(v) => bundle_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--slots-dir" => match next_cli_path(args, &mut i, "--slots-dir") {
                Ok(v) => slots_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--home" | "--user-slots-dir" => {
                let flag = args[i].as_str();
                match next_cli_path(args, &mut i, flag) {
                    Ok(value) => {
                        if flag == "--home" {
                            home = Some(PathBuf::from(value));
                        } else {
                            user_slots = Some(PathBuf::from(value));
                        }
                    }
                    Err(err) => return argument_error(format_args!("Error: {err}")),
                }
            }
            "--name" => match next_cli_path(args, &mut i, "--name") {
                Ok(v) => slot_dir_name = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--verify" => run_verify = true,
            "--overwrite" => overwrite = true,
            "--store" => match next_cli_path(args, &mut i, "--store") {
                Ok(v) => store = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--mukoz" => match next_cli_path(args, &mut i, "--mukoz") {
                Ok(v) => mukoz_bin = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex import-bundle --bundle <dir> [--home <dir>] [--slots-dir <seed-dir>] [--user-slots-dir <dir>] [--name <slot_dir>] [--verify [--store <dir>] [--mukoz <bin>]] [--overwrite]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                return argument_error(format_args!("Unknown option for import-bundle: '{other}'"));
            }
        }
        i += 1;
    }

    let Some(bundle_dir) = bundle_dir else {
        return argument_error(format_args!("Error: --bundle <dir> is required"));
    };
    let paths = KervexPaths::from_home(resolve_home(home.as_deref()));
    let seed_opt = slots_dir;
    let slots_dir = user_slots.unwrap_or_else(|| paths.user_slots_dir.clone());
    let seed = match resolve_cli_seed(seed_opt.as_deref(), &slots_dir, &paths.user_slots_dir) {
        Ok(seed) => seed,
        Err(code) => return code,
    };

    if !run_verify && (store.is_some() || mukoz_bin.is_some()) {
        return argument_error(format_args!("Error: --store and --mukoz require --verify"));
    }

    let gate_holder = if run_verify {
        let Ok(gate) = admit_cli_gate(mukoz_bin.as_deref()) else { return ExitCode::from(2); };
        Some(gate)
    } else {
        None
    };
    let store_path = store.unwrap_or_else(|| env::temp_dir().join("kervex-mukoz-store"));
    let verify_gate = gate_holder.as_ref().map(|gate| BundleImportVerify {
        gate,
        store_dir: &store_path,
    });

    let req = BundleImportRequest {
        bundle_dir,
        slots_dir,
        slot_dir_name,
        overwrite,
        verify_gate,
    };

    match kervex::overlay::import_user_bundle_with_ready(seed.as_deref(), &req, signal_twin_ready_if_supervised) {
        Ok(report) => {
            println!("[OK] Imported slot bundle '{}'", report.slot_id);
            println!("  Installed Dir:  {}", report.installed_dir.display());
            println!("  Suite:          {}", report.suite_path.display());
            println!("  Artifact:       {}", report.artifact_path.display());
            println!("  SHA-256:        {}", report.artifact_sha256);
            println!(
                "  Gate Verified:  {}",
                if report.gate_verified {
                    "yes (ACCEPT_WITHIN_SCOPE)"
                } else {
                    "no (bundle SHA-256 verified)"
                }
            );
            println!("  Files Installed: {}", report.files_installed);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("[FAIL] import-bundle failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn parse_u64_dec_or_hex(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|e| format!("invalid hex u64 '{raw}': {e}"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|e| format!("invalid u64 '{raw}': {e}"))
    }
}

fn require_link_module(manifest: &LinkManifest, name: &str) -> Result<(), String> {
    if manifest.modules.iter().any(|module| module.name == name) {
        Ok(())
    } else {
        Err(format!("unknown module '{name}' in link manifest"))
    }
}

fn cmd_run_linked(args: &[String]) -> ExitCode {
    let mut suite_path: Option<PathBuf> = None;
    let mut store = PathBuf::from(".mukoz");
    let mut mukoz_bin: Option<PathBuf> = None;
    let mut entry: Option<String> = None;
    let mut arg_u64: Option<u64> = None;
    let mut module_override_paths: Vec<(String, PathBuf)> = Vec::new();
    let mut timeout_ms: u64 = 500;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--suite" => match next_cli_path(args, &mut i, "--suite") {
                Ok(v) => suite_path = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--store" => match next_cli_path(args, &mut i, "--store") {
                Ok(v) => store = PathBuf::from(v),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--mukoz" => match next_cli_path(args, &mut i, "--mukoz") {
                Ok(v) => mukoz_bin = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--entry" => match next_arg(args, &mut i, "--entry") {
                Ok(v) => entry = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--arg-u64" => match next_arg(args, &mut i, "--arg-u64") {
                Ok(v) => match parse_u64_dec_or_hex(v) {
                    Ok(n) => arg_u64 = Some(n),
                    Err(e) => return argument_error(format_args!("Error: {e}")),
                },
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--module" => match next_arg(args, &mut i, "--module") {
                Ok(v) => match v.split_once('=') {
                    Some((name, file)) if !name.trim().is_empty() && !file.trim().is_empty() => {
                        module_override_paths
                            .push((name.trim().to_string(), PathBuf::from(file.trim())));
                    }
                    _ => {
                        return argument_error(format_args!("Error: --module expects <name>=<file>, got '{v}'"));
                    }
                },
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--timeout-ms" => match next_arg(args, &mut i, "--timeout-ms") {
                Ok(v) => match v.parse::<u64>() {
                    Ok(ms) if ms > 0 => timeout_ms = ms,
                    _ => {
                        return argument_error(format_args!("Error: --timeout-ms must be a positive integer"));
                    }
                },
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex run-linked --suite <suite.toml> --entry <module.symbol> --arg-u64 <n> [--module <name>=<file>]... [--store <dir>] [--mukoz <bin>] [--timeout-ms <ms>]\nThe suite's link manifest, with any --module overrides, is verified by mukoz and mapped only as the accepted module set."
                );
                return ExitCode::SUCCESS;
            }
            other => {
                return argument_error(format_args!("Unknown option for run-linked: '{other}'"));
            }
        }
        i += 1;
    }

    let (Some(suite_path), Some(entry), Some(arg_u64)) = (suite_path, entry, arg_u64) else {
        return argument_error(format_args!("Error: --suite <suite.toml>, --entry <module.symbol>, and --arg-u64 <n> are required"));
    };

    let link_path = match parse_suite_metadata(&suite_path).map(|meta| meta.link_path) {
        Ok(Some(link)) => link,
        Ok(None) => return argument_error(format_args!("Error: --suite must name a linked (mukoz.link/1) suite")),
        Err(err) => {
            eprintln!("[FAIL] Failed to parse suite '{}': {err}", suite_path.display());
            return ExitCode::FAILURE;
        }
    };
    let manifest = match parse_link_manifest(&link_path) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("[FAIL] Failed to parse link manifest '{}': {err}", link_path.display());
            return ExitCode::FAILURE;
        }
    };

    let mut overrides = BTreeMap::new();
    for (name, path) in &module_override_paths {
        if let Err(err) = require_link_module(&manifest, name) {
            return argument_error(format_args!("Error: {err}"));
        }
        if overrides.contains_key(name) {
            return argument_error(format_args!("Error: duplicate module override '{name}'"));
        }
        match kervex::gate::read_regular_file(path) {
            Ok(bytes) => {
                overrides.insert(name.clone(), bytes);
            }
            Err(err) => {
                eprintln!(
                    "[FAIL] Failed to read --module override '{name}' ({}): {err}",
                    path.display()
                );
                return ExitCode::FAILURE;
            }
        }
    }

    let mut req = GateRequest::new(suite_path, store);
    for (name, path) in module_override_paths {
        req = req.module(name, path);
    }
    if !admit_gate_paths(&mut req) { return ExitCode::from(2); }
    let Ok(gate) = admit_cli_gate(mukoz_bin.as_deref()) else { return ExitCode::from(2); };
    let report = match gate.verify_candidate(&req) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("[DENIED] {err}");
            return exit_code_for_gate_error(&err);
        }
    };
    let assembly = match LinkedAssembly::load_verified(&manifest, &overrides, &report) {
        Ok(a) => a,
        Err(err) => {
            eprintln!("[FAIL] Failed to load linked assembly: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = assembly.entry_addr(&entry) {
        eprintln!("[FAIL] Linked execution failed: {err}");
        return ExitCode::FAILURE;
    }
    signal_twin_ready_if_supervised();
    // The operator-selected entry and imports must meet the scalar native ABI.
    match unsafe { assembly.call_u64_1(&entry, arg_u64, timeout_ms) } {
        Ok(result) => {
            println!("Link Manifest:  {}", link_path.display());
            println!("Import Table:   {:#x}", assembly.import_table_addr());
            println!("Entry:          {entry}");
            println!("Modules:");
            for m in &manifest.modules {
                let base = assembly.module_base_addr(&m.name).unwrap_or(0);
                let sha = assembly.module_sha256(&m.name).unwrap_or("-");
                println!(
                    "  - {:<16} base={:#x} sha256={}..",
                    m.name,
                    base,
                    &sha[..12.min(sha.len())]
                );
            }
            println!("Input (u64):    {arg_u64}");
            println!("Result (u64):   {result}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("[FAIL] Linked execution failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_evolve_core(args: &[String]) -> ExitCode {
    let mut source_dir: Option<PathBuf> = None;
    let mut twin_state: Option<PathBuf> = twin_state_env()
        .map(PathBuf::from);
    let mut work_dir: Option<PathBuf> = None;
    let mut ledger_dir: Option<PathBuf> = None;
    let mut backend_name: Option<String> = None;
    let mut focus_files: Vec<PathBuf> = Vec::new();
    let mut max_iters: usize = 3;
    let mut evolve_timeout_ms: u64 = DEFAULT_EVOLVE_TURN_TIMEOUT_MS;
    let mut build_release = true;
    let mut skip_clippy = false;
    let mut goal: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--source-dir" => match next_cli_path(args, &mut i, "--source-dir") {
                Ok(v) => source_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--twin-state" => match next_cli_path(args, &mut i, "--twin-state") {
                Ok(v) => twin_state = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--work-dir" => match next_cli_path(args, &mut i, "--work-dir") {
                Ok(v) => work_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--ledger" => match next_cli_path(args, &mut i, "--ledger") {
                Ok(v) => ledger_dir = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--backend" => match next_backend(args, &mut i) {
                Ok(v) => backend_name = Some(v),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--file" => match next_cli_path(args, &mut i, "--file") {
                Ok(v) => focus_files.push(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--max-iters" => match next_arg(args, &mut i, "--max-iters") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) if n > 0 => max_iters = n,
                    _ => {
                        return argument_error(format_args!("Error: --max-iters must be a positive integer"));
                    }
                },
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--debug-build" => build_release = false,
            "--skip-clippy" => skip_clippy = true,
            "--evolve-timeout-ms" => match next_arg(args, &mut i, "--evolve-timeout-ms") {
                Ok(v) => match v.parse::<u64>() {
                    Ok(ms) if ms > 0 => evolve_timeout_ms = ms,
                    _ => {
                        return argument_error(format_args!("Error: --evolve-timeout-ms must be a positive integer"));
                    }
                },
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--goal" => match next_arg(args, &mut i, "--goal") {
                Ok(v) => goal = Some(v.to_string()),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex evolve-core --source-dir <dir> --twin-state <dir> --work-dir <dir> [--ledger <dir>] [--backend auto|codex|claude|agy] [--file <rel_path>]... [--max-iters N] [--evolve-timeout-ms <ms>] [--debug-build] [--skip-clippy] --goal \"<text>\""
                );
                return ExitCode::SUCCESS;
            }
            other => {
                return argument_error(format_args!("Unknown option for evolve-core: '{other}'"));
            }
        }
        i += 1;
    }

    let (Some(source_dir), Some(twin_state), Some(work_dir), Some(goal)) =
        (source_dir, twin_state, work_dir, goal)
    else {
        return argument_error(format_args!(
            "Error: --source-dir, --twin-state, --work-dir, and --goal are all required"
        ));
    };

    let mut cfg = CoreEvolveConfig::new(source_dir, twin_state, work_dir, goal)
        .focus_files(focus_files)
        .max_iterations(max_iters)
        .per_turn_timeout_ms(evolve_timeout_ms)
        .build_release(build_release)
        .skip_clippy(skip_clippy);
    if let Some(ref ldir) = ledger_dir {
        cfg = cfg.ledger_dir(ldir);
    }
    if let Err(err) = cfg.validate_arguments() {
        return argument_error(format_args!("Error: {err}"));
    }
    let Ok(backend) = admit_available_backend(backend_name.as_deref()) else { return ExitCode::from(2); };

    match CoreEvolver::evolve_with_ready(backend.as_ref(), &cfg, signal_twin_ready_if_supervised) {
        Ok(outcome) => {
            println!(
                "[STAGED] Twin Core Slot {} (gen-{}, sha256={}) after {} iteration(s)",
                outcome.staged_slot,
                outcome.staged_record.generation,
                outcome.staged_record.sha256,
                outcome.iterations_used
            );
            if let Some(ref eid) = outcome.ledger_entry_id {
                println!("Ledger Entry: {eid}");
            }
            println!("Summary:      {}", outcome.summary);
            println!("Scratch Dir:  {}", outcome.scratch_dir.display());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("[FAIL] evolve-core failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_upgrade(args: &[String]) -> ExitCode {
    let mut home_opt: Option<PathBuf> = None;
    let mut twin_opt: Option<PathBuf> = None;
    let mut ledger_opt: Option<PathBuf> = None;
    let mut work_opt: Option<PathBuf> = None;
    let mut new_bin_opt: Option<PathBuf> = None;
    let mut new_source_opt: Option<PathBuf> = None;
    let mut seed_slots_opt: Option<PathBuf> = None;
    let mut user_slots_opt: Option<PathBuf> = None;
    let mut backend_opt: Option<String> = None;
    let mut no_ai = false;
    let mut dry_run = false;
    let mut build_release = true;
    let mut skip_clippy = false;
    let mut run_tests = true;
    let mut max_iters = None;
    let mut timeout_ms = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--home" => match next_cli_path(args, &mut i, "--home") {
                Ok(v) => home_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--twin-state" => match next_cli_path(args, &mut i, "--twin-state") {
                Ok(v) => twin_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--ledger" => match next_cli_path(args, &mut i, "--ledger") {
                Ok(v) => ledger_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--work-dir" => match next_cli_path(args, &mut i, "--work-dir") {
                Ok(v) => work_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--new-bin" => match next_cli_path(args, &mut i, "--new-bin") {
                Ok(v) => new_bin_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--new-source" => match next_cli_path(args, &mut i, "--new-source") {
                Ok(v) => new_source_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--seed-slots" => match next_cli_path(args, &mut i, "--seed-slots") {
                Ok(v) => seed_slots_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--user-slots" => match next_cli_path(args, &mut i, "--user-slots") {
                Ok(v) => user_slots_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--backend" => match next_backend(args, &mut i) {
                Ok(v) => backend_opt = Some(v),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--no-ai" => no_ai = true,
            "--dry-run" => dry_run = true,
            "--debug-build" => build_release = false,
            "--skip-clippy" => skip_clippy = true,
            "--no-tests" => run_tests = false,
            "--max-iters" => match next_arg(args, &mut i, "--max-iters") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) if n > 0 => max_iters = Some(n),
                    _ => {
                        return argument_error(format_args!("Error: --max-iters must be a positive integer"));
                    }
                },
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--evolve-timeout-ms" => match next_arg(args, &mut i, "--evolve-timeout-ms") {
                Ok(v) => match v.parse::<u64>() {
                    Ok(ms) if ms > 0 => timeout_ms = Some(ms),
                    _ => {
                        return argument_error(format_args!("Error: --evolve-timeout-ms must be a positive integer"));
                    }
                },
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex upgrade --new-source <dir> [--home <dir>] [--ledger <dir>] [--seed-slots <dir>] [--user-slots <dir>] [--no-ai] [--dry-run]\nApplying only: [--twin-state <dir>]. Applying binary path: --new-bin <path>.\nSource rebase: [--work-dir <dir>]. Applying source rebase: [--debug-build] [--skip-clippy] [--no-tests].\nAI-enabled applying source rebase: [--backend auto|codex|claude|agy] [--max-iters N] [--evolve-timeout-ms <ms>]."
                );
                return ExitCode::SUCCESS;
            }
            other => {
                return argument_error(format_args!("Unknown option for upgrade: '{other}'"));
            }
        }
        i += 1;
    }

    let ai_options = backend_opt.is_some() || max_iters.is_some() || timeout_ms.is_some();
    if ai_options && (no_ai || dry_run) {
        return argument_error(format_args!("Error: --backend, --max-iters and --evolve-timeout-ms require AI rebase (no --no-ai or --dry-run)"));
    }
    let explicit_twin = twin_opt.is_some();
    let explicit_work = work_opt.is_some();
    let explicit_binary = new_bin_opt.is_some();
    let build_options = !build_release || skip_clippy || !run_tests;
    let paths = KervexPaths::from_home(resolve_home(home_opt.as_deref()));
    let twin_dir = twin_opt.unwrap_or_else(|| paths.twin_dir.clone());
    let ledger_dir = ledger_opt.unwrap_or_else(|| paths.evolutions_dir.clone());
    let work_dir = work_opt.unwrap_or_else(|| paths.work_dir.join("upgrade"));
    let seed_slots = seed_slots_opt;
    let user_slots = user_slots_opt.unwrap_or_else(|| paths.user_slots_dir.clone());
    let Some(new_source) = new_source_opt else {
        return argument_error(format_args!("Error: --new-source <dir> is required for every upgrade mode"));
    };

    let mut cfg = UpgradeConfig::new(twin_dir, ledger_dir, work_dir)
        .allow_ai_rebase(!no_ai)
        .dry_run(dry_run)
        .build_release(build_release)
        .skip_clippy(skip_clippy)
        .run_tests(run_tests)
        .max_rebase_iterations(max_iters.unwrap_or(3))
        .per_turn_timeout_ms(timeout_ms.unwrap_or(DEFAULT_EVOLVE_TURN_TIMEOUT_MS))
        .user_slots_dir(user_slots);
    if let Some(bin) = new_bin_opt {
        cfg = cfg.new_bin(bin);
    }
    cfg = cfg.new_source_dir(new_source);
    if let Some(seed) = seed_slots {
        cfg = cfg.seed_slots_dir(seed);
    }

    let backend_box = if !no_ai && !dry_run {
        let Ok(selected) = admit_backend(backend_opt.as_deref()) else { return ExitCode::from(2); };
        (selected.available || backend_opt.is_some()).then_some(selected.backend)
    } else {
        None
    };

    let admit = |fast_path: bool| {
        let unused = if dry_run && explicit_twin {
            Some("--twin-state requires an applying upgrade")
        } else if explicit_binary && (dry_run || !fast_path) {
            Some("--new-bin requires an applying binary upgrade")
        } else if explicit_work && fast_path {
            Some("--work-dir requires a source rebase")
        } else if build_options && (dry_run || fast_path) {
            Some("rebase build options require an applying source rebase")
        } else if ai_options && fast_path {
            Some("--backend, --max-iters and --evolve-timeout-ms require AI rebase")
        } else {
            None
        };
        if let Some(reason) = unused {
            return Err(kervex::upgrade::UpgradeError::InvalidConfig(reason.into()));
        }
        signal_twin_ready_if_supervised();
        Ok(())
    };
    match CoreUpgrader::upgrade_with_ready(backend_box.as_deref(), &cfg, admit) {
        Ok(outcome) => {
            println!("Kervex Upgrade Result");
            println!("  Mode:           {}", outcome.mode);
            println!("  Target Version: {}", outcome.new_version);
            if let (Some(slot), Some(rec)) = (outcome.staged_slot, outcome.staged_record.as_ref()) {
                println!(
                    "  Staged Core:    Slot {} (gen-{}, sha256={}..)",
                    slot,
                    rec.generation,
                    &rec.sha256[..12.min(rec.sha256.len())]
                );
            }
            if !outcome.entries.is_empty() {
                println!("  Evolutions ({}):", outcome.entries.len());
                for e in &outcome.entries {
                    println!("    - {} [{}] {}", e.id, e.action, e.goal);
                }
            }
            if !outcome.slot_syncs.is_empty() {
                println!("  User Slot Sync ({}):", outcome.slot_syncs.len());
                for (name, st) in &outcome.slot_syncs {
                    println!("    - {}: {}", name, st);
                }
            }
            if let Some(ref sdir) = outcome.scratch_dir {
                println!("  Scratch Dir:    {}", sdir.display());
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("[FAIL] upgrade failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn admit_backend(explicit: Option<&str>) -> Result<kervex::paths::SelectedBackend, ()> {
    auto_detect_backend(explicit).map_err(|err| eprintln!("[FAIL] invalid backend: {err}"))
}

/// The backend the REPL would select (`--backend`, `KERVEX_BACKEND`, then auto-detection),
/// for commands that cannot run without it.
fn admit_available_backend(explicit: Option<&str>) -> Result<Box<dyn kervex::agent::AgentBackend>, ()> {
    let selected = admit_backend(explicit)?;
    if !selected.available {
        eprintln!("Error: backend '{}' unavailable: {}", selected.name, selected.backend.probe().detail);
        return Err(());
    }
    Ok(selected.backend)
}

fn cmd_evolutions(args: &[String]) -> ExitCode {
    let mut home_opt: Option<PathBuf> = None;
    let mut ledger_opt: Option<PathBuf> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--home" => match next_cli_path(args, &mut i, "--home") {
                Ok(v) => home_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--ledger" => match next_cli_path(args, &mut i, "--ledger") {
                Ok(v) => ledger_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex evolutions [list | show <id> | disable <id> | enable <id>] [--home <dir>] [--ledger <dir>]"
                );
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => {
                return argument_error(format_args!("Unknown option for evolutions: '{other}'"));
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    let paths = KervexPaths::from_home(resolve_home(home_opt.as_deref()));
    let ledger_dir = ledger_opt.unwrap_or_else(|| paths.evolutions_dir.clone());
    let store = match LedgerStore::open_or_create(&ledger_dir) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("[FAIL] could not open ledger: {err}");
            return ExitCode::FAILURE;
        }
    };

    let action = positional.first().map(String::as_str).unwrap_or("list");
    let allowed = if matches!(action, "show" | "enable" | "disable") {
        2
    } else {
        1
    };
    if positional.len() > allowed {
        return argument_error(format_args!("Error: unexpected positional arguments for evolutions {action}"));
    }
    match action {
        "list" => {
            match (store.load_ledger(), store.list_entries()) {
                (Ok(ledger), Ok(entries)) => {
                    signal_twin_ready_if_supervised();
                    println!("Kervex Core Evolution Ledger ({})", store.root().display());
                    if !ledger.base_kervex_version.is_empty() {
                        println!(
                            "  Baseline: v{} ({}..)",
                            ledger.base_kervex_version,
                            &ledger.base_source_fingerprint
                                [..12.min(ledger.base_source_fingerprint.len())]
                        );
                    }
                    if entries.is_empty() {
                        println!("  (no recorded Core evolutions)");
                    } else {
                        for e in entries {
                            println!(
                                "  - {} [{}] edits={} rebased={} | {}",
                                e.id,
                                e.status,
                                e.edits.len(),
                                e.rebased_history.len(),
                                e.goal
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                (Err(err), _) | (_, Err(err)) => {
                    eprintln!("[FAIL] could not read evolution ledger: {err}");
                    ExitCode::FAILURE
                }
            }
        },
        "show" => {
            let Some(id) = positional.get(1) else {
                return argument_error(format_args!("Error: `evolutions show <id>` requires an entry ID"));
            };
            match store.load_entry(id) {
                Ok(e) => {
                    signal_twin_ready_if_supervised();
                    println!("Evolution {}", e.id);
                    println!("  Status:       {}", e.status);
                    println!("  Base Version: v{}", e.base_kervex_version);
                    println!("  Twin Gen:     {}", e.twin_generation);
                    println!("  Goal:         {}", e.goal);
                    println!("  Summary:      {}", e.summary);
                    if !e.focus_files.is_empty() {
                        println!("  Focus Files:  {}", e.focus_files.join(", "));
                    }
                    println!("  Edits:        {}", e.edits.len());
                    for (idx, edit) in e.edits.iter().enumerate() {
                        println!("    [{}] {}", idx + 1, edit.path);
                    }
                    if !e.rebased_history.is_empty() {
                        println!("  Rebase History ({}):", e.rebased_history.len());
                        for r in &e.rebased_history {
                            println!(
                                "    - v{} [{}]: {}",
                                r.target_kervex_version, r.method, r.summary
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("[FAIL] {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "disable" | "enable" => {
            let Some(id) = positional.get(1) else {
                return argument_error(format_args!("Error: `evolutions {action} <id>` requires an entry ID"));
            };
            let new_status = if action == "disable" {
                EvolutionStatus::Disabled
            } else {
                EvolutionStatus::Active
            };
            let entry = store.set_status_with_ready(id, new_status, signal_twin_ready_if_supervised);
            match entry {
                Ok(e) => {
                    println!("[OK] Evolution {} is now {}", e.id, e.status);
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("[FAIL] {err}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            argument_error(format_args!("Unknown action for evolutions: '{other}' (expected list|show|disable|enable)"))
        }
    }
}

fn cmd_slots(args: &[String]) -> ExitCode {
    let mut home_opt: Option<PathBuf> = None;
    let mut slots_opt: Option<PathBuf> = None;
    let mut user_slots_opt: Option<PathBuf> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--home" => match next_cli_path(args, &mut i, "--home") {
                Ok(v) => home_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--slots-dir" => match next_cli_path(args, &mut i, "--slots-dir") {
                Ok(v) => slots_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "--user-slots-dir" => match next_cli_path(args, &mut i, "--user-slots-dir") {
                Ok(v) => user_slots_opt = Some(PathBuf::from(v)),
                Err(e) => return argument_error(format_args!("Error: {e}")),
            },
            "-h" | "--help" => {
                println!(
                    "USAGE: kervex slots [status | sync] [--home <dir>] [--slots-dir <dir>] [--user-slots-dir <dir>]"
                );
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => {
                return argument_error(format_args!("Unknown option for slots: '{other}'"));
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    let target = pal::target_info();
    let paths = KervexPaths::from_home(resolve_home(home_opt.as_deref()));
    let user_dir = user_slots_opt.unwrap_or_else(|| paths.user_slots_dir.clone());
    let seed_dir = match resolve_cli_seed(slots_opt.as_deref(), &user_dir, &paths.user_slots_dir) {
        Ok(seed) => seed,
        Err(code) => return code,
    };
    let action = positional.first().map(String::as_str).unwrap_or("status");
    if positional.len() > 1 {
        return argument_error(format_args!("Error: unexpected positional arguments for slots {action}"));
    }

    let apply_sync = match action {
        "status" => false,
        "sync" => true,
        other => {
            return argument_error(format_args!("Unknown action for slots: '{other}' (expected status|sync)"));
        }
    };
    if !admit_paths(&[], &[], &[&paths.home, &user_dir]) { return ExitCode::from(2); }
    if let Some(seed) = seed_dir.as_deref().filter(|_| apply_sync) {
        if let Err(err) = kervex::overlay::validate_sync_targets(seed, &user_dir, target.pal_id) {
            eprintln!("[FAIL] slot sync admission failed: {err}");
            return ExitCode::FAILURE;
        }
    }

    let catalog = match SlotCatalog::discover_layered(
        seed_dir.as_deref(),
        Some(&user_dir),
        target.pal_id,
    ) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("[FAIL] slot discovery failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    signal_twin_ready_if_supervised();
    println!("Kervex Layered Peripheral Slots ({})", target.pal_id);
    println!(
        "  Seed Layer: {}",
        seed_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".to_string())
    );
    println!("  User Layer: {}", user_dir.display());
    println!("  Discovered ({}):", catalog.len());
    for slot in catalog.slots() {
        println!(
            "    - {:<20} origin={:<13} suite={}",
            slot.slot_id,
            slot.origin.to_string(),
            slot.suite_path.display()
        );
    }

    if let Some(ref seed) = seed_dir {
        match inspect_all_user_slots(seed, &user_dir, target.pal_id, apply_sync) {
            Ok(syncs) if !syncs.is_empty() => {
                println!(
                    "  User Layer {} ({}):",
                    if apply_sync { "Sync" } else { "Status" },
                    syncs.len()
                );
                for (name, st) in &syncs {
                    println!("    - {}: {}", name, st);
                }
            }
            Ok(_) => {}
            Err(err) => {
                eprintln!("[FAIL] user slot inspection failed: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    ExitCode::SUCCESS
}

fn cmd_twin_status() {
    let slot = env::var(ENV_TWIN_SLOT).ok().filter(|s| !s.is_empty());
    let generation = env::var(ENV_TWIN_GENERATION).ok().filter(|s| !s.is_empty());
    let state = twin_state_env();

    match (slot, generation, state) {
        (Some(s), g, st) => {
            println!("Twin Core Mode:       supervised");
            println!("Twin Slot:            {s}");
            println!(
                "Twin Generation:      {}",
                g.unwrap_or_else(|| "unknown".to_string())
            );
            println!(
                "Twin State Dir:       {}",
                st.unwrap_or_else(|| "unknown".to_string())
            );
        }
        (None, _, _) => {
            println!("Twin Core Mode:       unsupervised");
        }
    }
}

fn cmd_status() {
    let target = pal::target_info();
    let registry = BackendRegistry::new();
    let backends = registry.list();

    println!("Kervex Trusted Core v{}", env!("CARGO_PKG_VERSION"));
    println!("PAL Target:           {}", target.pal_id);
    println!("mukoz Routine Target: {}", target.mukoz_routine_target);
    println!("mukoz Process Target: {}", target.mukoz_process_target);
    println!("Calling Convention:   {}", target.abi);
    println!("OS Page Size:         {} bytes", target.page_size);
    println!("Min Fixed Address:    {:#x}", target.min_fixed_addr);
    println!("Default Code Base:    {:#x}", target.default_code_base);
    println!("Default Agent:        {}", registry.default_kind());
    println!("Agent Backends:");
    for b in backends {
        let marker = if b.is_default { " (default)" } else { "" };
        let avail = if b.health.available {
            "available"
        } else {
            "unavailable"
        };
        println!(
            "  - {:<18} [{}] {}{} — {}",
            b.kind.as_str(),
            avail,
            b.name,
            marker,
            b.health.detail
        );
    }
}

fn cmd_backends() {
    let registry = BackendRegistry::new();
    let backends = registry.list();

    println!("Supported Kervex Synthesis Agent Backends:");
    for b in backends {
        let default_tag = if b.is_default { " [DEFAULT]" } else { "" };
        let status = if b.health.available {
            "AVAILABLE"
        } else {
            "NOT FOUND"
        };
        println!("\n* {} ({}){}", b.name, b.kind.as_str(), default_tag);
        println!("  Protocol:   {}", b.capabilities.protocol);
        println!("  Streaming:  {}", b.capabilities.supports_streaming);
        println!("  Sessions:   {}", b.capabilities.supports_sessions);
        println!("  Status:     {} — {}", status, b.health.detail);
        if let Some(path) = b.health.binary_path {
            println!("  Binary:     {}", path.display());
        }
    }
}

// ---------------------------------------------------------------------------
// Host Native Machine Code Payloads for `kervex self-test`
// ---------------------------------------------------------------------------

/// Gen 1: Bounded copy `in_ptr[0..n]` -> `out_ptr[0..n]`, where `n = min(in_len, out_cap)`.
/// Returns `n` as `i64`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn code_gen1_copy() -> Vec<u8> {
    let insns: &[u32] = &[
        0xEB04_005F, // cmp x2, x4
        0x9A84_9042, // csel x2, x2, x4, ls
        0xD280_0005, // mov x5, #0
        0xEB02_00BF, // loop: cmp x5, x2
        0x5400_00A2, // b.hs done (+20 bytes)
        0x3865_6826, // ldrb w6, [x1, x5]
        0x3825_6866, // strb w6, [x3, x5]
        0x9100_04A5, // add x5, x5, #1
        0x17FF_FFFB, // b loop (-20 bytes)
        0xAA05_03E0, // done: mov x0, x5
        0xD65F_03C0, // ret
    ];
    insns.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Gen 2: Bounded transform `out_ptr[i] = in_ptr[i].wrapping_add(1)` for `i < min(in_len, out_cap)`.
/// Returns `n` as `i64`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn code_gen2_inc() -> Vec<u8> {
    let insns: &[u32] = &[
        0xEB04_005F, // cmp x2, x4
        0x9A84_9042, // csel x2, x2, x4, ls
        0xD280_0005, // mov x5, #0
        0xEB02_00BF, // loop: cmp x5, x2
        0x5400_00C2, // b.hs done (+24 bytes)
        0x3865_6826, // ldrb w6, [x1, x5]
        0x1100_04C6, // add w6, w6, #1
        0x3825_6866, // strb w6, [x3, x5]
        0x9100_04A5, // add x5, x5, #1
        0x17FF_FFFA, // b loop (-24 bytes)
        0xAA05_03E0, // done: mov x0, x5
        0xD65F_03C0, // ret
    ];
    insns.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn code_gen3_sigill() -> Vec<u8> {
    // udf #0
    0x0000_0000u32.to_le_bytes().to_vec()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn code_gen1_copy() -> Vec<u8> {
    vec![
        0x4C, 0x39, 0xC2, // cmp rdx, r8
        0x49, 0x0F, 0x47, 0xD0, // cmova rdx, r8
        0x31, 0xC0, // xor eax, eax
        0x48, 0x39, 0xD0, // loop: cmp rax, rdx
        0x73, 0x0D, // jae done (+13)
        0x44, 0x8A, 0x0C, 0x06, // mov r9b, [rsi + rax]
        0x44, 0x88, 0x0C, 0x01, // mov [rcx + rax], r9b
        0x48, 0xFF, 0xC0, // inc rax
        0xEB, 0xEE, // jmp loop (-18)
        0xC3, // done: ret
    ]
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn code_gen2_inc() -> Vec<u8> {
    vec![
        0x4C, 0x39, 0xC2, // cmp rdx, r8
        0x49, 0x0F, 0x47, 0xD0, // cmova rdx, r8
        0x31, 0xC0, // xor eax, eax
        0x48, 0x39, 0xD0, // loop: cmp rax, rdx
        0x73, 0x10, // jae done (+16)
        0x44, 0x8A, 0x0C, 0x06, // mov r9b, [rsi + rax]
        0x41, 0xFE, 0xC1, // inc r9b
        0x44, 0x88, 0x0C, 0x01, // mov [rcx + rax], r9b
        0x48, 0xFF, 0xC0, // inc rax
        0xEB, 0xEB, // jmp loop (-21)
        0xC3, // done: ret
    ]
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn code_gen3_sigill() -> Vec<u8> {
    // ud2
    vec![0x0F, 0x0B]
}

fn cmd_self_test() -> Result<(), String> {
    let target = pal::target_info();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let state_dir = env::temp_dir().join(format!(
        "kervex-selftest-{}-{}",
        std::process::id(),
        nonce
    ));

    let result = run_self_test(&state_dir, target.pal_id);
    let _ = std::fs::remove_dir_all(&state_dir);
    result
}

fn run_self_test(state_dir: &Path, pal_id: &str) -> Result<(), String> {
    println!("Running Kervex Phase 1 self-test on target '{pal_id}'...");

    let core = TrustedCore::new(state_dir).map_err(|e| e.to_string())?;
    let slot_id = "slot.selftest";
    core.register_slot(slot_id).map_err(|e| e.to_string())?;
    signal_twin_ready_if_supervised();

    let mut ctx = HostCtx::empty();
    let input = b"kervex";
    let mut out = [0u8; 16];

    // 1. Stage & seal (W^X) Gen 1 copy routine
    let gen1 = core
        .stage_and_activate(slot_id, &code_gen1_copy(), "selftest gen1 copy")
        .map_err(|e| e.to_string())?;
    let n1 = unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 500) }
        .map_err(|e| e.to_string())?;
    if n1 != input.len() as i64 || &out[..input.len()] != input {
        return Err(format!(
            "gen1 dispatch mismatch: ret={n1}, out={:?}",
            &out[..input.len()]
        ));
    }
    println!(
        "  [OK] W^X Gen 1 ({}, sha256={}..) copied {} bytes",
        gen1.id,
        &gen1.sha256[..12],
        n1
    );

    // 2. Atomically swap to Gen 2 (+1 byte transform)
    out.fill(0);
    let gen2 = core
        .stage_and_activate(slot_id, &code_gen2_inc(), "selftest gen2 inc")
        .map_err(|e| e.to_string())?;
    let n2 = unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 500) }
        .map_err(|e| e.to_string())?;
    let expected_gen2: Vec<u8> = input.iter().map(|b| b.wrapping_add(1)).collect();
    if n2 != input.len() as i64 || &out[..input.len()] != expected_gen2.as_slice() {
        return Err(format!("gen2 dispatch mismatch: ret={n2}"));
    }
    println!(
        "  [OK] Atomic swap to Gen 2 ({}, sha256={}..) transformed {} bytes",
        gen2.id,
        &gen2.sha256[..12],
        n2
    );

    // 3. Inject SIGILL in Gen 3 -> verify containment + atomic rollback to Gen 2
    let gen3 = core
        .stage_and_activate(slot_id, &code_gen3_sigill(), "selftest gen3 sigill")
        .map_err(|e| e.to_string())?;
    match unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 500) } {
        Err(DispatchError::TrappedAndRolledBack {
            trapped_generation,
            rolled_back_to,
            trap_info,
            ..
        }) => {
            if trapped_generation != gen3.id
                || rolled_back_to != GenerationId::new(2)
                || trap_info.kind != TrapKind::Ill
            {
                return Err(format!(
                    "unexpected rollback details: trapped={trapped_generation}, to={rolled_back_to}, trap={trap_info}"
                ));
            }
            println!(
                "  [OK] Caught {} in {} -> atomically rolled back to {}",
                trap_info.kind, trapped_generation, rolled_back_to
            );
        }
        other => {
            return Err(format!(
                "expected TrappedAndRolledBack(SIGILL), got {other:?}"
            ));
        }
    }

    // 4. Subsequent dispatch succeeds with Gen 2
    out.fill(0);
    let n_after = unsafe { core.dispatch(slot_id, &mut ctx, input, &mut out, 500) }
        .map_err(|e| e.to_string())?;
    if n_after != input.len() as i64 || &out[..input.len()] != expected_gen2.as_slice() {
        return Err(format!("post-rollback dispatch mismatch: ret={n_after}"));
    }
    println!("  [OK] Post-rollback dispatch succeeded with Gen 2");

    // 5. Reload Audit Journal from disk & verify provenance + rollback trail
    let reloaded = AuditJournal::reload(state_dir).map_err(|e| e.to_string())?;
    let has_fault = reloaded.records().iter().any(|r| {
        matches!(
            &r.event,
            JournalEvent::SlotTrapFault {
                generation: 3,
                trap_kind,
                ..
            } if trap_kind == "SIGILL"
        )
    });
    let has_rollback = reloaded.records().iter().any(|r| {
        matches!(
            &r.event,
            JournalEvent::SlotRolledBack {
                from_generation: 3,
                to_generation: 2,
                ..
            }
        )
    });
    if !has_fault || !has_rollback {
        return Err("reloaded journal missing fault/rollback trail".to_string());
    }
    println!(
        "  [OK] Reloaded Audit Journal ({} records validated)",
        reloaded.len()
    );
    println!("[PASS] Kervex Phase 1 self-test passed.");
    Ok(())
}
