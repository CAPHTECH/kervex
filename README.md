# Kervex

**Ker**nel + **V**erify + **Ex**tend — a **Verified Self-Growing App Seed** that starts as a minimal native kernel and safely grows new, hardware-verified capabilities on demand.

Rather than acting as a conventional LLM tool-calling wrapper that pays an inference round-trip on every action, Kervex separates a living application into three distinct roles:

1. **The Seed (Immutable Trust Root & Twin Core):** A tiny, zero-external-dependency **Micro-Supervisor** (`kervex-supervisor`) + thin **Platform Abstraction Layer (PAL)** + fail-closed **Verification Gate** + **Twin Core (A/B)** responsible for capability lifecycle management, verification gating, `W^X` artifact loading, OS-isolated execution, fault containment, and atomic rollback.
2. **Growth Drivers (Pluggable AI Catalysts):** Untrusted AI synthesis backends (**Codex App Server** primary, **Claude Code**, **AGY**, or custom adapters) invoked *only when growing, repairing, or evolving capabilities* in response to user instructions or runtime regressions.
3. **Crystallized Native Capabilities (Self-Growing Periphery):** Versioned, hot-swappable peripheral slots surrounding the Seed that crystallize verified behavior into raw native machine-code routines and multi-module programs—executing deterministically at native CPU speed with zero LLM overhead on subsequent invocations.

Every candidate peripheral growth must pass a fail-closed **Verification Gate** powered by **[CAPHTECH/mukoz](https://github.com/CAPHTECH/mukoz)** (`v0.1.0+`) before entering executable memory. Because `mukoz` executes and inspects machine code directly against declarative contracts (`mukoz.contract/1`, `mukoz.binding/1`, and `mukoz.suite/1`), Kervex never trusts source-to-binary equivalence or external compilers for synthesized capabilities. And when the Core itself needs to grow, Twin Core A/B handoffs (`/evolve-core` + `kervex-supervisor launch --interactive --follow-handoff`) stage, verify, and boot a standby Core without risking bricking the running Seed.

By design, `mukoz` is an evidence engine—its `release_authorized` flag is always `false`, and it intentionally provides no loader (ADR-30). Kervex supplies the missing runtime half: the **App Seed loader, policy enforcement, fault containment, atomic rollback, and Twin Core supervisor**, built atop a thin **PAL** targeting **macOS (Apple Silicon / AArch64)** and **x86-64 Linux**.

---

## Research Experiment — Safety Model & Non-Goals

Kervex is an open research experiment investigating the **Verified Self-Growing App Seed** architecture: software that starts from a minimal immutable core and grows contract-verified native capabilities inside itself rather than outsourcing every operation to repeated LLM round-trips.

- **Self-Contained, Pure-Compute Periphery:** Synthesized peripheral capabilities are strictly **pure-compute, syscall-free, memory-bounded** machine-code routines loaded exclusively into Kervex's own `W^X` memory regions after fail-closed `mukoz` verification (`ACCEPT_WITHIN_SCOPE`, AArch64 static `sfi` leaf allowlist where applicable, emulated byte-level memory contracts, and runtime `pal::trap` / `isolated_call` with macOS Seatbelt deny-default and Linux `SECCOMP_MODE_STRICT`).
- **Read-Only AI Proposers & Isolated Source-Level Core Evolution:** Built-in AI synthesis backends run strictly read-only / plan-only by default (`codex` `sandbox=read-only` + `approvalPolicy=never`, `claude` `--restricted --tools Read,Grep,Glob --permission-mode plan`, `agy` `--mode plan --sandbox`). Core upgrades (`/evolve-core` and `kervex upgrade`) operate on isolated scratch copies of existing `.rs` files under `src/` and `tests/` only (enforced by `validate_editable_path`, blocking `kervex-supervisor.rs`, `twin.rs`, `Cargo.toml`, `build.rs`, `slots/**`, `crates/**`) and validate with `cargo test` + `clippy` before Twin Core A/B handoff. Note: as with any local `cargo test` invocation, running `/evolve-core` executes synthesized Rust unit/integration tests on the host unless Kervex itself is run inside an OS container or sandbox.
- **Explicit Non-Goals:** Kervex does **not** patch external binaries, inject code into other processes, bypass OS code-signing or iOS/App Store execution policies (research targets are macOS and x86-64 Linux only), or execute unverified machine code.

---

## High-Level Architecture

```text
+-----------------------------------------------------------------------+
|             Growth Drivers (Pluggable AI Synthesis Backends)          |
|   Codex App Server (default) | Claude Code | AGY | Custom Adapters    |
|   Invoked to synthesize, repair, or evolve capabilities on demand     |
+-----------------------------------+-----------------------------------+
                                    | Candidate raw machine code / patch
                                    v
+-----------------------------------------------------------------------+
|                    Verification Gate (mukoz)                          |
|   mukoz.contract/1 + mukoz.binding/1 + mukoz.suite/1 (+ mukoz.link/1) |
|   CLI: mukoz check --gate (0/10/11) or crates/kervex-mukoz-api        |
|   Fail-closed admission: ONLY ACCEPT_WITHIN_SCOPE may proceed         |
|   REJECT / HOLD -> counterexamples saved to .mukoz/regressions/       |
+-----------------------------------+-----------------------------------+
                                    | Verified artifact + scope digests
                                    v
+-----------------------------------------------------------------------+
|                  The App Seed: Twin Core (A/B) + Supervisor           |
|  +----------------------+  +-------------------+  +----------------+  |
|  | Slot Registry &      |  | Artifact Loader & |  | Fault Contain- |  |
|  | Generation Table     |  | ABI Trampoline    |  | ment & Watchdog|  |
|  +----------------------+  +-------------------+  +----------------+  |
|  +----------------------+  +-------------------+  +----------------+  |
|  | Hostcall Table &     |  | Audit & Rollback  |  | Micro-Super-   |  |
|  | Agent Loop Host      |  | Journal & Bundles |  | visor (A/B)    |  |
+--+----------------------+--+-------------------+--+----------------+--+
   |                                        ^
   | Thin PAL primitives                    | Fixed C-ABI / Trap boundary
   v                                        v
+-----------------------------------+  +--------------------------------+
|  Platform Abstraction Layer (PAL) |  | Crystallized Native Periphery  |
|  - macos-aarch64 (apple-arm64,    |  |  - Raw native routines         |
|    16 KiB pages, >=0x80_0000_0000)|  |  - Static slot surgery         |
|  - linux-x86_64  (sysv-x86_64,    |  |    ([artifact] base + slot)    |
|    4 KiB pages,  0x100000)        |  |  - Link modules (mukoz.link/1) |
|  pal_mem | pal_abi | pal_trap     |  |    with boundary [monitors]    |
|  pal_proc | pal_fs | isolated_call|  |  - Deterministic native speed  |
+-----------------------------------+  +--------------------------------+
```

---

## Core Principles

- **Minimal TCB & Multi-Module-First Periphery:** Keep the Trusted Core small, auditable, and strictly off-limits to agent self-modification. Complexity grows in the periphery **Multi-Module-First (`mukoz.link/1`)**—preferring small, composable modules connected through a read-only import table (`[imports]`), verified with boundary `[monitors]`, and hot-swapped individually via `--module <name>=<file>` (`LinkedAssembly::hot_swap_module`), while single-binary routines and ADR-33 `[artifact] base` + `slot` patches serve as the 1-module base case.
- **Fail-Closed Verification:** No peripheral artifact is staged or promoted unless `mukoz` returns `ACCEPT_WITHIN_SCOPE` (exit `0` under `--gate`). Both `REJECT` (exit `11`) and `HOLD` (exit `10`), as well as load-time errors such as `SFI_VIOLATION` or `SLOT_MISMATCH` (exit `2`), block admission.
- **Evidence vs. Execution Separation:** `mukoz` evaluates enumerated cases and produces scope digests and evidence (`release_authorized: false`); Kervex's Trusted Core owns attestation verification, `W^X` loading, and execution containment.
- **Thin Platform Abstraction:** Abstract only the minimal OS and ISA primitives (`pal_mem`, `pal_abi`, `pal_trap`, `pal_proc`, `pal_fs`) needed to run identically across **macOS (Apple Silicon / AArch64, `apple-arm64`)** and **x86-64 Linux (`sysv-x86_64`)**.
- **Atomic Swap & Deterministic Rollback:** Peripheral updates commit atomically by slot generation. Runtime faults, traps, or post-activation check failures immediately revert to the last-known-good generation.
- **Monotonic Verification & Regression Accumulation:** The rewrite loop rejects changes to its specification files across agent turns, pins contract and binding digests, and refuses admission when `mukoz` reports skipped, excluded, or limited regressions. `mukoz` stores counterexamples separately; Kervex appends captured runtime inputs to `suite.toml` outside agent turns. These checks do not sandbox an agent's filesystem access.
- **Pluggable Growth Drivers (Multi-Backend Synthesis):** AI synthesis backends are decoupled behind a clean `AgentBackend` trait defaulting to **Codex App Server** (`codex app-server`, JSON-RPC 2.0 over stdio), with built-in adapters for **Claude Code** (`claude`) and **AGY** (`agy`) plus runtime registration for custom backends. Once a capability crystallizes into a verified native slot, it executes deterministically without further LLM calls.
- **Twin Core Resilience (Micro-Supervisor + A/B Core):** An immutable, zero-LLM **Micro-Supervisor** (`kervex-supervisor`) manages two symmetric Core slots (**Core Slot A** and **Core Slot B**) with preflight `self-test`, optional `ssh-keygen -Y` attestation, pre-exec TOCTOU SHA-256 verification, readiness watchdog (`KERVEX_TWIN_READY_FILE`), atomic commit, and automatic fallback relaunch so a broken candidate Core can never brick Kervex.

---

## Documentation Index

| Document | Description |
| :--- | :--- |
| [Architecture](docs/ARCHITECTURE.md) | Layered system design, Core components, Self-Rewriting Periphery patterns (`base`+`slot`, `mukoz.link/1`), lifecycle state machine, and mutability matrix. |
| [Twin Core](docs/TWIN_CORE.md) | Immutable Micro-Supervisor (`kervex-supervisor`) + A/B Core handoff (`Core Slot A` / `Core Slot B`), TOCTOU SHA-256 verification, readiness watchdog, attestation, and automatic rollback. |
| [Platform Abstraction](docs/PLATFORM_ABSTRACTION.md) | Thin PAL specification for `macos-aarch64` (`apple-arm64`) and `linux-x86_64` (`sysv-x86_64`) covering `W^X` memory, page sizes, address layouts, ABI traps, and containment. |
| [Verification](docs/VERIFICATION.md) | Integration with `CAPHTECH/mukoz` (`mukoz.contract/1`, `mukoz.binding/1`, `mukoz.suite/1`, `mukoz.link/1`), CLI `--gate` / `mukoz::api::check`, AArch64 `sfi` allowlists, regressions, and attestation. |
| [Agent Backends](docs/AGENT_BACKENDS.md) | Pluggable multi-backend synthesis agent abstraction with **Codex App Server** (`codex app-server`) as primary backend alongside **Claude Code** (`claude`), **AGY** (`agy`), and custom adapters. |
| [Roadmap](docs/ROADMAP.md) | Phased engineering roadmap from initial specification through verified autonomous self-rewriting. |

---

## Quick Start

### Prerequisites: Install `mukoz`

Peripheral verification, `/rewrite`, `/extend`, and `--auto-load` require **[CAPHTECH/mukoz](https://github.com/CAPHTECH/mukoz)** (`mukoz` + its sibling emulator worker `mukoz-emu-icicle`). Building `mukoz` requires the Rust toolchain pinned in its `rust-toolchain.toml`, a C compiler (for Capstone), and network access on first build:

```sh
# 1. Clone and build mukoz beside kervex (or elsewhere)
git clone https://github.com/CAPHTECH/mukoz.git ../mukoz
(cd ../mukoz && cargo build --release)

# 2. Option A: Install BOTH binaries into ~/bin (or any directory on $PATH)
mkdir -p ~/bin
cp ../mukoz/target/release/mukoz ../mukoz/target/release/mukoz-emu-icicle ~/bin/

# Option B: Keep them in ../mukoz/target/release and point Kervex to `mukoz` via env/flag:
# export MUKOZ_BIN="$PWD/../mukoz/target/release/mukoz"
# (or pass `--mukoz ../mukoz/target/release/mukoz` when launching kervex)
```

> **Note:** Keep `mukoz` and `mukoz-emu-icicle` side by side in the same directory so `emulated` verification does not fail closed with `EMULATOR_UNAVAILABLE`. At least one AI backend CLI (`codex`, `claude`, or `agy`) is also needed for `/rewrite`, `/extend`, `/evolve-core`, or natural-language instructions.

### Zero-Config Launch (3 Commands)

```sh
# 1. Install both `kervex` and `kervex-supervisor` (zero external dependencies)
cargo install --path .

# 2. Check your host platform, `mukoz` verification gate, and available AI backends
kervex doctor

# 3. Start Kervex (auto-initializes Twin Core supervision + persistent home)
#    Add `--auto-load` to verify and activate dogfooded peripheral slots at startup
kervex --auto-load
```

Running from a local source checkout without installing globally:

```sh
cargo build --release
./target/release/kervex doctor
./target/release/kervex
```

You can also run `cargo run` directly (`kervex` is configured as `default-run`), or pass single-shot commands like `kervex --once "/slots"` or `kervex --backend claude`.

**What `kervex` configures automatically:**
- **Twin Core A/B Supervision:** Locates `kervex-supervisor` next to the binary or on `$PATH`, initializes Twin Core A/B state if needed, and enables TTY pass-through (`--interactive`), live Core handoffs (`--follow-handoff`), and post-boot crash recovery (`--auto-recover`). Pass `--no-supervisor` to run unsupervised.
- **Persistent Home & Growth Isolation:** Defaults to `./.kervex` when inside a Kervex checkout/project, or `$XDG_DATA_HOME/kervex` / `$HOME/.kervex` otherwise (override with `--home <dir>` or `$KERVEX_HOME`; pass `--ephemeral` for a temporary session). Imported bundles and runtime regression captures live in the user layer `<home>/slots/` over read-only Seed `slots/`; regression writes use Copy-on-Write (`UserOverride`), while rewrite-only artifacts stay in work_dir/store without pinning seed slots. Verified Core self-evolutions are recorded in a generation-bound `<home>/evolutions/ledger.json` for upstream-safe upgrades (`kervex upgrade`).
- **Auto-Discovery:** Detects `slots/`, the Rust `source_dir` for `/evolve-core`, the `mukoz` verification gate, and the first installed AI synthesis backend (`codex` -> `claude` -> `agy`, overrideable via `--backend` or `$KERVEX_BACKEND`). For `mukoz`, `--mukoz` takes precedence over `MUKOZ_BIN`: a bare name searches `PATH` only, while a value with a slash (e.g. `./mukoz`) selects that path only. With neither override, discovery searches `PATH`, then `~/bin`, then beside the Kervex executable. `kervex doctor` displays the resolved absolute path used for invocation.

### Inside the REPL

- **Operator commands:** `/help`, `/slots`, `/use <codex|claude|agy>`, `/call <slot_id> <text|hex:...>` (or `/call <linked_slot> <n|0x...>` for native `u64` dispatch on `mukoz.link/1` assemblies via `LinkedAssembly`), `/rewrite <slot_id> [--module <name>] <objective>` (on linked multi-module slots, defaults `--module` to the last non-entry module, verifies via `SelfRewritingLoop::run_module`, and hot-swaps live into `LinkedAssembly::hot_swap_module`), `/extend <slot_id> [--module <name>] <goal>` (monotonically appends new `[[ensures]]` clauses and `[generate.vars.*]` cases to `<home>/slots/`, verifies both linked and monitored leaf suites with `mukoz check --gate`, commits Copy-on-Write as `UserOverride`, and hot-swaps live without restarting), `/import-bundle <bundle_dir> [slot_dir_name] [--verify] [--overwrite]`, `/evolve-core <goal>` (bypasses natural-language routing), `/journal [n]`, `/quit`.
- **Natural-language instructions:** routed through the active `AgentBackend` into structured actions (`Dispatch` with automatic `mukoz`-gated self-rewrite auto-healing if a slot is still at `gen-0` safe-mode or traps, `Rewrite` with optional `module` target and immediate verification dispatch, `Extend` for monotonic append-only feature growth inside existing slots, `Status`, or `Respond`). Core evolution is never executed by natural-language routing: it can only suggest that the operator explicitly run `/evolve-core <goal>`.
- **Binary overrides:** set `KERVEX_CODEX_BIN`, `KERVEX_CLAUDE_BIN`, or `KERVEX_AGY_BIN` to pin an explicit backend executable path.
- **Default synthesis models:** defaults to `gpt-6.2-sol` (Codex), `claude-opus-5-5` (Claude Code), and `gemini-4-neon-high` (AGY), overrideable via `KERVEX_CODEX_MODEL`, `KERVEX_CLAUDE_MODEL`, or `KERVEX_AGY_MODEL`. Planning, `/extend`, and `/rewrite` default to a `300,000 ms` (5 min) per-turn budget (`1,200,000 ms` total for `/rewrite`/`/extend`), overrideable via `KERVEX_AGENT_TIMEOUT_MS`.

---

## Advanced CLI Reference

### Build & Run Tests (Zero External Dependencies)

```sh
# Default build: pure Rust std + minimal OS FFI (no external crates)
cargo test --all-targets

# Inspect host PAL target, agent backends, and run live W^X + fault-rollback self-test
cargo run -- status
cargo run -- backends
cargo run -- self-test
```

### Verify, Promote & Self-Rewrite Peripheral Slots with `mukoz`

Six verified cross-platform reference slots (`macos-aarch64` + `linux-x86_64`) are included—three of which are **dogfooded live by Kervex itself** at runtime (with automatic safe-mode Rust fallback when unpromoted or on fault):
- [`slots/tty_line_editor`](slots/tty_line_editor/README.md) — **Live Dogfooded REPL Line Editor (`tty.line_editor`)**: two-module `mukoz.link/1` `SlotEntryFn` assembly (`main` + `cursor`, `[monitors] cursor.plan`) separating thin TTY I/O in Core (`read_tty_line_with_editor`) from buffer/cursor editing logic (`←`/`→`, mid-line UTF-8/CJK insert & Backspace, Delete, Home, End, Ctrl-U), open to append-only growth via `/extend` / `kervex extend`.
- [`slots/tty_char_width`](slots/tty_char_width/README.md) — **Live Dogfooded REPL Display Width (`tty.char_width`)**: two-module `mukoz.link/1` assembly (`main` + `wide`, `[monitors] wide.is_wide`) called natively during Backspace / Ctrl-U / cursor redraw and hot-swappable without restarting Kervex.
- [`slots/sanitize_bytes`](slots/sanitize_bytes/README.md) — **Live Dogfooded Byte Sanitizer (`core.sanitize_bytes`)**: `SlotEntryFn` leaf routine (`sfi_profile = "aarch64-leaf-v1"`) invoked natively by `AgentLoopHost` to neutralize unsafe control/DEL bytes in untrusted planner responses.
- [`slots/copy_bounded`](slots/copy_bounded/README.md) — bounded byte copy (`SlotEntryFn`, `sfi_profile = "aarch64-leaf-v1"`).
- [`slots/slot_surgery`](slots/slot_surgery/README.md) — static slot surgery (`[artifact] base` + `slot`, ADR-33).
- [`slots/linked_pipeline`](slots/linked_pipeline/README.md) — multi-module `mukoz.link/1` assembly with `[monitors]` caller/callee blame (`--module <name>=<file>`) and `policy.example.toml` (`[[native_trial_zones]]`).

```sh
# Qualify the local mukoz emulator in a temporary store
cargo run -- qualify --isa aarch64 --store /tmp/kervex-mukoz-store

# Run a fail-closed gate check against a reference slot
cargo run -- gate-check \
  --suite slots/copy_bounded/suite.aarch64.toml \
  --artifact slots/copy_bounded/bindings/macos-aarch64/copy_bounded.bin \
  --store /tmp/kervex-mukoz-store

# Verify, stage into W^X memory, and promote into TrustedCore
cargo run -- promote \
  --slot slot.copy_bounded \
  --suite slots/copy_bounded/suite.aarch64.toml \
  --artifact slots/copy_bounded/bindings/macos-aarch64/copy_bounded.bin \
  --store /tmp/kervex-mukoz-store

# Run the autonomous raw-binary self-rewriting loop (Option B: raw machine code only)
# Multi-Module-First (default strategy): synthesize & verify ONLY one module in a mukoz.link/1 assembly
cargo run -- rewrite \
  --slot pipeline.double_inc \
  --suite slots/linked_pipeline/suite.aarch64.toml \
  --module transform \
  --backend codex \
  --store /tmp/kervex-mukoz-store \
  --max-iters 5

# Extend an existing slot monotonically (append contract ensures + test vectors, verify, CoW commit + hot-swap)
cargo run -- extend \
  --slot tty.line_editor \
  --module cursor \
  --goal "Add Ctrl-K kill-to-end (op=9)" \
  --backend codex

# Single-binary 1-module base case (also supports --policy <file> and --optimize)
cargo run -- rewrite \
  --slot slot.copy_bounded \
  --suite slots/copy_bounded/suite.aarch64.toml \
  --contract slots/copy_bounded/contract.toml \
  --binding slots/copy_bounded/bindings/macos-aarch64/binding.toml \
  --backend codex \
  --store /tmp/kervex-mukoz-store \
  --max-iters 5 \
  --optimize
```

### Direct Agent Loop (`kervex run`)

Start the persistent interactive REPL directly (or run a single instruction with `--once`) with smart home/slot/backend defaults:

```sh
kervex run
kervex run --ephemeral --auto-load
kervex run --once "/slots"
```

Supported flags: `--home <dir>`, `--slots-dir <dir>`, `--backend <auto|codex|claude|agy>`, `--store <dir>`, `--journal <dir>`, `--work-dir <dir>`, `--ephemeral`, `--source-dir <dir>`, `--twin-state <dir>`, `--mukoz <bin>`, `--max-iters <n>`, `--optimize`, `--auto-load`, `--once "<instruction>"`.

### Live Real-Agent Verification

Kervex's Option B raw-binary self-rewriting loop (`kervex rewrite`) has been verified live on Apple Silicon (`macos-aarch64`, `aarch64/raw/apple-arm64/none`, `sfi_profile = "aarch64-leaf-v1"`, ADR-33 `[24, 28)` slot surgery with reference solution deleted from scratch dir) against real local agent runtimes with zero assembler or compiler:
- **Codex App Server** (`codex-cli 0.174.0 app-server`, JSON-RPC 2.0 over stdio): synthesized raw 56-byte AArch64 machine code (`sha256: 4e6feb2639b963f56e2af3e5f30f3195ae553b610ef4cd851411006f06e990b8`) in 1 iteration -> `mukoz check --gate` `ACCEPT_WITHIN_SCOPE` (272/272) -> promoted into `W^X` memory -> live native smoke dispatch `OK (ret=6, out_hex=646a7d796a77)`.
- **Claude Code** (`claude 2.1.340`, `-p --output-format json`): synthesized identical verified 56-byte AArch64 machine code (`sha256: 4e6feb2639b963f56e2af3e5f30f3195ae553b610ef4cd851411006f06e990b8`) in 1 iteration -> `mukoz check --gate` `ACCEPT_WITHIN_SCOPE` (272/272) -> promoted into `W^X` memory.

### Twin Core Supervision (`kervex-supervisor`)

For typical usage, `kervex` automatically delegates to `kervex-supervisor start` (or run `kervex-supervisor start` directly without manual `--state-dir` / `--core-bin` setup). For explicit low-level A/B slot control (see [TWIN_CORE.md](docs/TWIN_CORE.md)):

```sh
cargo build --bins

# One-command zero-config supervised REPL (auto-inits Slot A, --interactive, --follow-handoff, --auto-recover)
target/debug/kervex-supervisor start

# Explicit A/B workflow:
target/debug/kervex-supervisor init --state-dir /tmp/kervex-twin --core-bin target/debug/kervex --desc "v0.1.0"
target/debug/kervex-supervisor launch --state-dir /tmp/kervex-twin -- self-test

# Stage a candidate Core into standby Slot B (runs preflight `self-test` + optional ssh-keygen attestation)
target/debug/kervex-supervisor stage --state-dir /tmp/kervex-twin --candidate target/debug/kervex --desc "v0.2.0"

# Launch pending Slot B; commits A -> B on ready handshake, or rolls back & relaunches Slot A on crash/hang/tamper
target/debug/kervex-supervisor launch --state-dir /tmp/kervex-twin -- twin-status
target/debug/kervex-supervisor status --state-dir /tmp/kervex-twin
target/debug/kervex-supervisor rollback --state-dir /tmp/kervex-twin
```

### Audit, Component Reuse & Multi-Module Execution (`audit`, `export-bundle`, `import-bundle`, `run-linked`)

Inspect historical Audit Journal & Twin Core provenance, export/import tamper-evident slot bundles across App Seed instances, or execute verified `mukoz.link/1` multi-module assemblies natively with per-module hot-swap:

```sh
# Audit journal + Twin Core A/B binary SHA-256 digests
cargo run -- audit --journal /tmp/kervex-journal --twin-state /tmp/kervex-twin

# Export, verify, and import a self-contained slot bundle into another home's user layer
cargo run -- export-bundle \
  --slot slot.copy_bounded \
  --suite slots/copy_bounded/suite.aarch64.toml \
  --artifact slots/copy_bounded/bindings/macos-aarch64/copy_bounded.bin \
  --journal /tmp/kervex-journal \
  --out /tmp/kervex-bundle
cargo run -- verify-bundle --bundle /tmp/kervex-bundle
cargo run -- import-bundle \
  --bundle /tmp/kervex-bundle \
  --home /tmp/other-kervex-home \
  --slots-dir /tmp/other-seed/slots \
  --verify --store /tmp/kervex-mukoz-store

# Execute a verified mukoz.link/1 multi-module assembly natively (uses 0x80000f0000 on macOS arm64)
cargo run --bin kervex -- run-linked \
  --link slots/linked_pipeline/link.aarch64.toml \
  --entry main.run \
  --arg-u64 21
```

### Upstream Upgrades & Growth Isolation (`upgrade`, `evolutions`, `slots`)

Kervex keeps distributed **Seed** assets strictly separate from **User Growth** under `<home>` so pulling or installing a newer Kervex release never clobbers user-evolved capabilities:

- **Periphery Two-Layer Overlay (`kervex slots`):** Distributed `slots/` stays read-only (`origin=seed`), including with explicit `--slots-dir` (which always selects the seed). Runtime-fault regression writes Copy-on-Write materialize the slot into `<home>/slots/` (`origin=user-override` + `.kervex-origin.json`); rewrite-only operations do not materialize it. CLI/REPL imports install directly in the user layer, classified as `user` for new IDs or `user-override` for matching seed IDs, without creating seed origin metadata. Run `kervex slots status` to inspect origins/pending additions without merging, or `kervex slots sync` to monotonically merge safe upstream tests while preserving private regressions and warning on breaking contract changes. Override the writable layer with `--user-slots-dir` on run/slots/import-bundle.
- **Core Evolution Ledger & Intent-Based Rebase (`kervex evolutions`, `kervex upgrade`):** Verified `/evolve-core` patches, including successful upgrade repairs with structured audit attribution, are stored in one atomically replaced `<home>/evolutions/ledger.json` and cumulatively stacked from the committed Twin generation. The initial binding is saved before first stage, staged changes remain pending until Twin commit, and the applied view follows generation/SHA through rollback. Operator replay selection persists independently of snapshots; skipped patches must be assessed against the new baseline and cannot replay until verified. Schema 4 does not automatically migrate schema 1–3 manifests or `entries/evo-NNNN.json` files; preserve legacy data separately (see [Twin Core](docs/TWIN_CORE.md#core-evolution-ledger--upstream-upgrades-kervex-evolutions--kervex-upgrade)). Every upgrade mode requires explicit `--new-source` with meaningful package/version/source metadata; pairing its separately supplied binary remains the operator's responsibility. Binding and disjoint layer configuration are validated before stage; sync uses target seed slots only after validation. When upgrading Kervex:

```sh
# Inspect layered Seed/User peripheral slots and Evolution Ledger entries
kervex slots status
kervex evolutions list

# Preview an upstream upgrade without modifying Twin Core or Ledger
kervex upgrade --dry-run --new-source /path/to/new-kervex

# Upgrade: fast-path binary stage if no evolutions are operator-selected, or cumulative rebase
# (absorbs upstream duplicates cleanly, clean-applies non-conflicting patches, and
#  uses AI intent-based rebase under Immutable Boundary Guard for conflicts)
kervex upgrade --new-source /path/to/new-kervex [--new-bin /path/to/new-kervex-bin] [--no-ai]
```

### Optional In-Process `mukoz::api` Fast Path

To reuse a warm `mukoz-emu-icicle` worker in-process via `mukoz::api::check_with_options` without adding dependencies to the standalone `kervex` crate, use the excluded companion crate [`crates/kervex-mukoz-api`](crates/kervex-mukoz-api/Cargo.toml) (requires Rust 1.97+ and a sibling `../mukoz` checkout):

```sh
MUKOZ_EMU="$PWD/../mukoz/target/release/mukoz-emu-icicle" \
MUKOZ_BIN="$PWD/../mukoz/target/release/mukoz" \
  cargo +1.98.0 test --manifest-path crates/kervex-mukoz-api/Cargo.toml
```

---

## FAQ

### Why generate raw machine code directly instead of using a compiler or assembler?

Because Kervex wants **zero gap between what is verified and what the CPU executes**, while keeping compilers and assemblers completely out of the runtime Trusted Computing Base (TCB):

1. **Zero Source-to-Binary Gap:** `mukoz` verifies raw machine-code bytes directly against contracts, memory bounds, and SFI rules. Once `mukoz` returns `ACCEPT_WITHIN_SCOPE` for a SHA-256 digest, Kervex maps those exact verified bytes into `W^X` memory with zero intermediate compiler/linker step that could introduce divergence.
2. **No Runtime Compiler Toolchain Needed for Peripherals:** Prebuilt Kervex installations can synthesize, verify, hot-swap, and execute native peripheral capabilities without `clang`, `as`, or `rustc` installed on the machine.
3. **Direct Control Over Strict Binary Invariants:** Enforcing leaf-only AArch64 `sfi` subsets (no `BL`/`BLR`, no writes to `x18`/`x30`), fixed-offset in-place slot surgery (`[artifact] base` + `slot`), and fixed-address `mukoz.link/1` import tables directly at the machine-code boundary avoids fragile compiler codegen workarounds.
4. **Testing the LLM → Machine Code → Formal Verifier Loop:** Kervex explores whether frontier models paired with a fail-closed binary contract verifier (`mukoz`) and counterexample feedback can synthesize small native routines directly—and intentionally keeps peripheral slots small, pure-compute, and composable (`mukoz.link/1`) rather than writing large host applications in raw machine code.

### Does Kervex require `rustc` at runtime?

- **No** for normal execution (`kervex`, `/call`, `run-linked`) or peripheral self-rewriting (`/rewrite`, `kervex rewrite`)—peripherals use raw machine code and `mukoz` only.
- **Yes** only if you invoke Rust Core evolution (`/evolve-core`, `kervex evolve-core`) or `kervex upgrade` (which compiles/verifies modified Rust core sources in an isolated scratch directory with `cargo` before staging into Twin Core).

---

## Project Status

Kervex has completed **all roadmap phases (Phase 0 through Phase 4 + Twin Core)**:
- **Phase 0–1:** Minimal Trusted Core, thin `macos-aarch64` / `linux-x86_64` PAL (`W^X`, `SA_ONSTACK` trap rollback, crash-safe journal), and pluggable multi-backend agent layer (Codex App Server primary + Claude Code & AGY).
- **Phase 2:** Standalone zero-dependency hybrid `mukoz` Verification Gate + excluded `crates/kervex-mukoz-api` companion crate and cross-platform reference slots (`copy_bounded`, `slot_surgery`).
- **Phase 3 & Live Proof:** Strict Option B raw-binary self-rewriting loop (`kervex rewrite`), C-ABI `HostcallTable`, monotonic `suite.toml` regression capture, persistent `kervex run` REPL, and live real-agent verification against `codex app-server` and `claude`.
- **Twin Core:** Immutable Micro-Supervisor (`kervex-supervisor`) managing A/B Core slots with preflight checks, TOCTOU SHA-256 verification, readiness watchdog, and automatic fallback relaunch.
- **Phase 4:** Multi-Module-First periphery default (`mukoz.link/1` + `[monitors]` boundary blame in `slots/linked_pipeline`, `SelfRewritingLoop::run_module`, `kervex rewrite --module/--policy`, and REPL `/rewrite [--module]` + `/call <u64>` live `LinkedAssembly::hot_swap_module`), OS-isolated worker execution (`pal::trap::isolated_call` with macOS Seatbelt deny-default & Linux `SECCOMP_MODE_STRICT`), and `kervex audit` / `export-bundle` / `verify-bundle` / `import-bundle` tooling.

See [ROADMAP.md](docs/ROADMAP.md) for the full breakdown.
