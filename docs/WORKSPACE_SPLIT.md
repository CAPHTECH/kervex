# Kervex Workspace Split

Kervex is organized as a zero-dependency, offline-buildable Rust workspace that separates **persistent boundary specifications** (`crates/*-spec`) from **disposable, regenerable implementations** (`crates/kervex-{core,evolve,native}`), keeping the root `kervex` App Seed binary and optional `kervex-mukoz-api` companion crate decoupled.

## 1. Crate Architecture & Dependency DAG

| Layer | Spec Crate | Impl Crate | Purpose | `unsafe` Policy | LLM / Network |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Core** | `kervex-core-spec` | `kervex-core` | Twin Core A/B handoff, Micro-Supervisor (`supervisor_cli`, `kervex-twin-supervisor`), SafeFS/locking/torn-tail repair, bounded `ProcessRunner`, FIPS 180-4 SHA-256, minimal JSON/TOML codecs, `ReadySignaler`. | Spec: `#![forbid(unsafe_code)]`; Impl: `#![deny(unsafe_op_in_unsafe_fn)]`, all `unsafe` isolated in `src/sys.rs` (POSIX libc FFI). | Zero-LLM, zero-network. |
| **Evolve** | `kervex-evolve-spec` | `kervex-evolve` | Pluggable `AgentBackend` adapters (`codex-app-server`, `claude-code`, `agy`, custom registry), fail-closed `BoundaryPolicy`/`BoundaryGuard`/`PatchCodec`, isolated Cargo `WorkspaceBuilder`, Evolution Ledger v4, Core Self-Evolution Loop, intent-based upstream `CoreUpgradeEngine` + `UpgradeAssetHook`. | `#![forbid(unsafe_code)]` on both spec and impl. | Untrusted proposer orchestration only; offline Cargo verification. |
| **Native** | `kervex-native-spec` | `kervex-native` | W^X executable memory, C-ABI trampoline, `SA_ONSTACK` trap recovery, hostcall table, `AuditJournal`, `SlotRegistry`, `VerificationGate`, `LinkedAssembly`, `RegressionStore`, CoW `Overlay`, reproducible bundle export/import, and optional `rewrite` loop (`OverlayAssetHook`). | Spec: `#![deny(unsafe_op_in_unsafe_fn)]`; Impl: `#![deny(unsafe_op_in_unsafe_fn)]`, `unsafe` confined to OS/ISA W^X, ABI trampoline, trap handling, and `unsafe fn` contracts. | Zero-LLM when built with `--no-default-features` (drops `kervex-evolve-spec`). |
| **App Seed** | — | `kervex` (root `.`) | Thin CLI facade and `kervex-supervisor` wrapper binary (cut over to `kervex-core::supervisor_cli::run_kervex_supervisor()`). | Inherits workspace minimal-TCB discipline. | Delegates to crates above. |
| **Excluded** | — | `crates/kervex-mukoz-api` | Optional in-process `mukoz::api` fast path (excluded from default workspace members). | Companion crate. | Optional. |

```mermaid
flowchart TD
    CoreSpec["kervex-core-spec (std only, forbid unsafe)"]
    Core["kervex-core (sys.rs FFI only, zero-LLM)"]
    EvolveSpec["kervex-evolve-spec (forbid unsafe)"]
    Evolve["kervex-evolve (forbid unsafe)"]
    NativeSpec["kervex-native-spec (rewrite optional)"]
    Native["kervex-native (rewrite optional)"]
    Root["kervex / kervex-supervisor"]

    Core --> CoreSpec
    EvolveSpec --> CoreSpec
    Evolve --> EvolveSpec
    Evolve --> Core
    Evolve --> CoreSpec
    NativeSpec --> CoreSpec
    NativeSpec -. "feature: rewrite" .-> EvolveSpec
    Native --> NativeSpec
    Native --> CoreSpec
    Native -. "feature: rewrite" .-> EvolveSpec
    Root --> Core
    Root --> CoreSpec
```

### Invariants Enforced Across the Workspace
- **Zero external crates.io dependencies**: Every member crate uses only `std` and local workspace `*-spec` / `kervex-core` path dependencies.
- **Zero-LLM native split**: `kervex-native` enables `default = ["rewrite"]`, which pulls in `kervex-evolve-spec` optionally. Building with `--no-default-features` completely removes `kervex-evolve-spec` from the dependency graph (`cargo tree --offline -p kervex-native --no-default-features`).
- **Strict panic hygiene**: No `unwrap()`, `expect()`, `panic!()`, `todo!()`, or `unimplemented!()` in non-test code inside `crates/kervex-{core,evolve,native}/src/**`.
- **Single-direction `unsafe` containment**: `kervex-evolve` is 100% safe Rust (`#![forbid(unsafe_code)]`); `kervex-core` isolates all POSIX libc FFI in `crates/kervex-core/src/sys.rs`; `kervex-native` restricts `unsafe` to low-level W^X, ABI, and signal-recovery seams.
- **Lock-ordering contract**: Twin Core supervision enforces `supervisor.lock` (non-blocking) -> `state.lock` -> `journal.lock` (`kervex_core_spec::LOCK_ORDER`).

## 2. Boundary-Driven Development (Phase A / Phase B)

Each library crate follows the BoDD **Persistent Boundaries, Disposable Implementations** workflow:

- **Persistent (Read-Only during Phase B)**:
  - `crates/kervex-{core,evolve,native}-spec/src/**` — domain types, error taxonomies, Port traits, resolved design decisions (`[Q1..Q13]`, `[QE1..QE12]`, `[QN1..QN14]`), and implementation-independent conformance test functions (`conformance.rs`).
  - `crates/kervex-{core,evolve,native}/tests/conformance.rs` — permanent explicit `#[test]` runners (no `macro_rules!`, so static call-graph analyzers see every contract edge).
- **Disposable (Owned by Phase B Implementer)**:
  - `crates/kervex-{core,evolve,native}/src/**` — pure implementations wired against the frozen specs. Any contradiction or missing fixture triggers an immediate `SPEC_GAP` escalation back to Phase A rather than editing specs or hardcoding outputs.
- **Verification Gates**:
  - **Read-Only Spec Gate**: `git diff --name-only <baseline>` verifies zero edits to `crates/*-spec/**`, `crates/*/tests/conformance.rs`, or protected root files.
  - **Boundary / Graph Gate**: the `boundary-driven-dev` skill's `scripts/verify_boundary.sh` and `codegraphen` (`sync`, `cycles`, `audit`) verify zero cross-crate cycles and `layer_order_violations == 0`.
  - **Conformance & Lint Gate**:
    ```bash
    cargo clippy --offline --workspace --all-targets -- -D warnings
    cargo clippy --offline -p kervex-native --no-default-features --all-targets -- -D warnings
    cargo test --offline -p kervex-core --all-targets
    cargo test --offline -p kervex-evolve --all-targets
    cargo test --offline -p kervex-native --all-targets
    cargo test --offline -p kervex-native --no-default-features --all-targets
    ```
  - Current Phase B-1 baseline counts: `12` core conformance (+ `5` unit), `17` evolve conformance (+ `6` unit), `29` native conformance (`28` with `--no-default-features`), and `178/178` existing root `kervex --lib` tests.

## 3. External Consumer Quickstart (`oritaku` Example)

Any external Rust binary can reuse Twin Core A/B handoff, preflight checks, and crash-safe rollback with zero LLM dependencies by depending only on `kervex-core` and `kervex-core-spec`.

### 3.1 Child Readiness Handshake (inside the supervised binary)

Call `DefaultReadySignaler::signal_ready_if_supervised` after argument parsing and initialization succeed, before entering the main service loop:

```rust
use kervex_core::{DefaultReadySignaler, PosixSafeFs, StdEnvSource};
use kervex_core_spec::{ReadySignalOutcome, ReadySignaler, TwinProfile};

pub fn notify_supervisor_ready() -> Result<ReadySignalOutcome, kervex_core_spec::TwinError> {
    let profile = TwinProfile::oritaku();
    // Uses ORITAKU_TWIN_READY_FILE / ORITAKU_TWIN_TOKEN; returns Unsupervised when unset.
    DefaultReadySignaler.signal_ready_if_supervised(&profile, &StdEnvSource, &PosixSafeFs)
}
```

`TwinProfile::oritaku()` configures `ORITAKU_TWIN_*` env vars, `ORITAKU_HOME`, `attestation_namespace = "oritaku-core-attestation"`, `self_test_args = ["--version"]`, and `handoff_exit_code = 75`.

### 3.2 Embedded Supervisor CLI Entrypoint

```rust
use kervex_core::supervisor_cli::{run_with_profile, SupervisorCliConfig};

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = SupervisorCliConfig::oritaku();
    match run_with_profile(&args, &cfg) {
        Ok(code) => std::process::ExitCode::from(code),
        Err(msg) => {
            eprintln!("{msg}");
            std::process::ExitCode::FAILURE
        }
    }
}
```

`SupervisorCliConfig::oritaku()` pins `default_core_bin = "oritaku"`, `self_test_args = ["--version"]`, and `default_core_args = ["--version"]` so an existing `oritaku` binary passes preflight without extra flags.

### 3.3 Standalone `kervex-twin-supervisor` Binary

```bash
cargo build --offline -p kervex-core --bin kervex-twin-supervisor

# Initialize Slot A, stage a candidate into Slot B, and atomically promote on ready
target/debug/kervex-twin-supervisor --profile oritaku init --state-dir /tmp/oritaku-twin --core-bin /path/to/oritaku-v1
target/debug/kervex-twin-supervisor --profile oritaku stage --state-dir /tmp/oritaku-twin --candidate /path/to/oritaku-v2
target/debug/kervex-twin-supervisor --profile oritaku launch --state-dir /tmp/oritaku-twin
target/debug/kervex-twin-supervisor --profile oritaku status --state-dir /tmp/oritaku-twin
target/debug/kervex-twin-supervisor --profile oritaku journal --state-dir /tmp/oritaku-twin
```

## 4. Remaining Roadmap

1. **Root facade migration**: Phase B-2 cuts over `src/bin/kervex-supervisor.rs` to `kervex-core::supervisor_cli::run_kervex_supervisor()`. Remaining root `src/*.rs` modules (`twin.rs`, `journal.rs`, `evolve.rs`, `ledger.rs`, `upgrade.rs`, `agent/*`, `slot.rs`, `gate/*`, `overlay.rs`, `audit.rs`, `linked.rs`, `regression.rs`, `rewrite.rs`, `pal/*`) remain in place for regression parity and will be migrated incrementally into thin facades over `kervex-core`, `kervex-evolve`, and `kervex-native`.
2. **macOS `aarch64` verification**: Validate `kervex-core` (`F_FULLFSYNC`, `O_NOFOLLOW`/`O_NONBLOCK`, `SIGBUS = 10`, process-group cleanup) and `kervex-native` (ad-hoc W^X + `sys_icache_invalidate`, optional `macos-hardened-jit` `MAP_JIT` path, `renamex_np(RENAME_SWAP)`) on Apple Silicon hardware.
3. **Consumer integration**: Wire `oritaku` directly to `kervex-core` + `kervex-core-spec` (and optionally `kervex-evolve` with `AgentEnvProfile::oritaku()` and `BoundaryPolicy::for_workspace_crates`).
