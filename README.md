# Kervex

**Ker**nel + **V**erify + **Ex**tend — a verified extensible kernel for a self-rewriting AI agent.

Kervex separates an AI agent into two distinct trust domains:

1. **Trusted Core (Kernel):** A minimal, agent-immutable trusted computing base (TCB) responsible for agent lifecycle management, verification gating, artifact loading and dispatch, fault containment, and atomic rollback.
2. **Self-Rewriting Periphery:** Versioned, hot-swappable capability slots surrounding the core that the AI agent may rewrite, optimize, or extend—including native machine-code routines and modular programs—without ever modifying the kernel itself.

Every candidate peripheral rewrite must pass a fail-closed **Verification Gate** powered by **[CAPHTECH/mukoz](https://github.com/CAPHTECH/mukoz)** (`v0.1.0+`) before it can be loaded or activated. Because `mukoz` executes and inspects machine code directly against declarative contracts (`mukoz.contract/1`, `mukoz.binding/1`, and `mukoz.suite/1`), Kervex does not have to trust source-to-binary equivalence or compilers for agent-authored extensions.

By design, `mukoz` is an evidence engine—its `release_authorized` flag is always `false`, and it intentionally provides no loader (ADR-30). Kervex supplies the missing runtime half: the **Trusted Core loader, policy enforcement, fault containment, and atomic rollback**, built atop a thin **Platform Abstraction Layer (PAL)** targeting **macOS (Apple Silicon / AArch64)** and **x86-64 Linux**.

---

## High-Level Architecture

```text
+-----------------------------------------------------------------------+
|                    AI Agent / Synthesis Loop                          |
|   Observes execution, proposes optimizations & new peripheral code    |
+-----------------------------------+-----------------------------------+
                                    | Candidate binary / slot / module
                                    v
+-----------------------------------------------------------------------+
|                    Verification Gate (mukoz)                          |
|   mukoz.contract/1 + mukoz.binding/1 + mukoz.suite/1 (+ mukoz.link/1) |
|   CLI: mukoz check --gate (0/10/11) or Rust: mukoz::api::check        |
|   Fail-closed admission: ONLY ACCEPT_WITHIN_SCOPE may proceed         |
|   REJECT / HOLD -> counterexamples saved to .mukoz/regressions/       |
+-----------------------------------+-----------------------------------+
                                    | Verified artifact + scope digests
                                    v
+-----------------------------------------------------------------------+
|                     Trusted Core (Kernel)                             |
|  +----------------------+  +-------------------+  +----------------+  |
|  | Slot Registry &      |  | Artifact Loader & |  | Fault Contain- |  |
|  | Generation Table     |  | ABI Trampoline    |  | ment & Watchdog|  |
|  +----------------------+  +-------------------+  +----------------+  |
|  +----------------------+  +-------------------+                      |
|  | Hostcall Table &     |  | Audit & Rollback  |                      |
|  | Agent Loop Host      |  | Journal           |                      |
+--+----------------------+--+-------------------+----------------------+
   |                                        ^
   | Thin PAL primitives                    | Fixed C-ABI / Trap boundary
   v                                        v
+-----------------------------------+  +--------------------------------+
|  Platform Abstraction Layer (PAL) |  |  Self-Rewriting Periphery      |
|  - macos-aarch64 (apple-arm64,    |  |  - Raw routines                |
|    16 KiB pages, >=0x80_0000_0000)|  |  - Static slot surgery         |
|  - linux-x86_64  (sysv-x86_64,    |  |    ([artifact] base + slot)    |
|    4 KiB pages,  0x100000)        |  |  - Link modules (mukoz.link/1) |
|  pal_mem | pal_abi | pal_trap     |  |    with boundary [monitors]    |
|  pal_proc | pal_fs                |  |  - Native compute kernels      |
+-----------------------------------+  +--------------------------------+
```

---

## Core Principles

- **Minimal TCB:** Keep the Trusted Core small, auditable, and strictly off-limits to agent self-modification. Complexity lives in replaceable peripheral slots (`[artifact] base` + `slot`, standalone raw routines, or `mukoz.link/1` modules).
- **Fail-Closed Verification:** No peripheral artifact is staged or promoted unless `mukoz` returns `ACCEPT_WITHIN_SCOPE` (exit `0` under `--gate`). Both `REJECT` (exit `11`) and `HOLD` (exit `10`), as well as load-time errors such as `SFI_VIOLATION` or `SLOT_MISMATCH` (exit `2`), block admission.
- **Evidence vs. Execution Separation:** `mukoz` evaluates enumerated cases and produces scope digests and evidence (`release_authorized: false`); Kervex's Trusted Core owns attestation verification, `W^X` loading, and execution containment.
- **Thin Platform Abstraction:** Abstract only the minimal OS and ISA primitives (`pal_mem`, `pal_abi`, `pal_trap`, `pal_proc`, `pal_fs`) needed to run identically across **macOS (Apple Silicon / AArch64, `apple-arm64`)** and **x86-64 Linux (`sysv-x86_64`)**.
- **Atomic Swap & Deterministic Rollback:** Peripheral updates commit atomically by slot generation. Runtime faults, traps, or post-activation check failures immediately revert to the last-known-good generation.
- **Monotonic Verification & Regression Accumulation:** The agent cannot weaken `contract.toml` or delete stored regressions. `mukoz` automatically records every counterexample under `.mukoz/regressions/<contract_digest>/<target>/` (`reg-*` cases run first on future checks), while live runtime faults captured by Kervex are fed back into `suite.toml` (`[generate.vars.<name>] values`).
- **Pluggable Multi-Backend Synthesis:** The AI synthesis loop is decoupled behind a clean `AgentBackend` trait defaulting to **Codex App Server** (`codex app-server`, JSON-RPC 2.0 over stdio), with built-in adapters for **Claude Code** (`claude`) and **AGY** (`agy`) plus runtime registration for custom backends.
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

Three verified cross-platform reference slots (`macos-aarch64` + `linux-x86_64`) are included:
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

### Persistent Interactive Agent Loop (`kervex run`)

Start the persistent interactive REPL (or run a single instruction with `--once`):

```sh
cargo run -- run \
  --slots-dir slots \
  --backend codex \
  --store /tmp/kervex-mukoz-store \
  --auto-load

# Single-shot non-interactive instruction
cargo run -- run --slots-dir slots --backend codex --store /tmp/kervex-mukoz-store --once "/slots"
```

Supported flags: `--slots-dir <dir>`, `--backend <codex|claude|agy>`, `--store <dir>`, `--journal <dir>`, `--work-dir <dir>`, `--source-dir <dir>`, `--twin-state <dir>`, `--mukoz <bin>`, `--max-iters <n>`, `--optimize`, `--auto-load`, `--once "<instruction>"`.

Inside the REPL:
- **Operator commands:** `/help`, `/slots`, `/use <codex|claude|agy>`, `/call <slot_id> <text|hex:...>`, `/rewrite <slot_id> <objective>`, `/evolve-core <goal>` (bypasses natural-language routing), `/journal [n]`, `/quit`.
- **Natural-language instructions:** routed through the active `AgentBackend` into structured actions (`Dispatch` with automatic `mukoz`-gated self-rewrite auto-healing if a slot is still at `gen-0` safe-mode or traps, `Rewrite` with optional immediate verification dispatch, `Status`, or `Respond`).
- **Binary overrides:** set `KERVEX_CODEX_BIN`, `KERVEX_CLAUDE_BIN`, or `KERVEX_AGY_BIN` to pin an explicit backend executable path.

### Live Real-Agent Verification

Kervex's Option B raw-binary self-rewriting loop (`kervex rewrite`) has been verified live on Apple Silicon (`macos-aarch64`, `aarch64/raw/apple-arm64/none`, `sfi_profile = "aarch64-leaf-v1"`, ADR-33 `[24, 28)` slot surgery with reference solution deleted from scratch dir) against real local agent runtimes with zero assembler or compiler:
- **Codex App Server** (`codex-cli 0.174.0 app-server`, JSON-RPC 2.0 over stdio): synthesized raw 56-byte AArch64 machine code (`sha256: 4e6feb2639b963f56e2af3e5f30f3195ae553b610ef4cd851411006f06e990b8`) in 1 iteration -> `mukoz check --gate` `ACCEPT_WITHIN_SCOPE` (272/272) -> promoted into `W^X` memory -> live native smoke dispatch `OK (ret=6, out_hex=646a7d796a77)`.
- **Claude Code** (`claude 2.1.340`, `-p --output-format json`): synthesized identical verified 56-byte AArch64 machine code (`sha256: 4e6feb2639b963f56e2af3e5f30f3195ae553b610ef4cd851411006f06e990b8`) in 1 iteration -> `mukoz check --gate` `ACCEPT_WITHIN_SCOPE` (272/272) -> promoted into `W^X` memory.

### Twin Core Supervision (`kervex-supervisor`)

Run Kervex under the immutable Micro-Supervisor for A/B Core upgrades with preflight checks, TOCTOU SHA-256 verification, readiness watchdog, and automatic rollback (see [TWIN_CORE.md](docs/TWIN_CORE.md)):

```sh
cargo build --bins

# Initialize Core Slot A and launch under supervision
target/debug/kervex-supervisor init --state-dir /tmp/kervex-twin --core-bin target/debug/kervex --desc "v0.1.0"
target/debug/kervex-supervisor launch --state-dir /tmp/kervex-twin -- self-test

# Stage a candidate Core into standby Slot B (runs preflight `self-test` + optional ssh-keygen attestation)
target/debug/kervex-supervisor stage --state-dir /tmp/kervex-twin --candidate target/debug/kervex --desc "v0.2.0"

# Launch pending Slot B; commits A -> B on ready handshake, or rolls back & relaunches Slot A on crash/hang/tamper
target/debug/kervex-supervisor launch --state-dir /tmp/kervex-twin -- twin-status
target/debug/kervex-supervisor status --state-dir /tmp/kervex-twin
target/debug/kervex-supervisor rollback --state-dir /tmp/kervex-twin

# Supervised Core self-evolution: Core A stages Core B via `/evolve-core` (or `kervex evolve-core`),
# exits with code 75, and `--follow-handoff` automatically boots & verifies Slot B
target/debug/kervex-supervisor launch \
  --state-dir /tmp/kervex-twin \
  --follow-handoff \
  --max-handoffs 4 \
  -- run --slots-dir slots --source-dir . --backend codex
```

### Audit & Reproducible Bundle Tooling (`kervex audit`, `export-bundle`, `verify-bundle`)

Inspect historical Audit Journal & Twin Core provenance, replay counterexamples, check `ssh-keygen -Y` attestations, or export/verify tamper-evident slot evidence bundles:

```sh
# Audit journal + Twin Core A/B binary SHA-256 digests
cargo run -- audit --journal /tmp/kervex-journal --twin-state /tmp/kervex-twin

# Export & independently verify a self-contained slot evidence bundle
cargo run -- export-bundle \
  --slot slot.copy_bounded \
  --suite slots/copy_bounded/suite.aarch64.toml \
  --artifact slots/copy_bounded/bindings/macos-aarch64/copy_bounded.bin \
  --journal /tmp/kervex-journal \
  --out /tmp/kervex-bundle
cargo run -- verify-bundle --bundle /tmp/kervex-bundle
```

### Optional In-Process `mukoz::api` Fast Path

To reuse a warm `mukoz-emu-icicle` worker in-process via `mukoz::api::check_with_options` without adding dependencies to the standalone `kervex` crate, use the excluded companion crate [`crates/kervex-mukoz-api`](crates/kervex-mukoz-api/Cargo.toml) (requires Rust 1.97+ and a sibling `../mukoz` checkout):

```sh
MUKOZ_EMU=../mukoz/target/release/mukoz-emu-icicle \
  cargo +1.98.0 test --manifest-path crates/kervex-mukoz-api/Cargo.toml
```

---

## Project Status

Kervex has completed **all roadmap phases (Phase 0 through Phase 4 + Twin Core)**:
- **Phase 0–1:** Minimal Trusted Core, thin `macos-aarch64` / `linux-x86_64` PAL (`W^X`, `SA_ONSTACK` trap rollback, crash-safe journal), and pluggable multi-backend agent layer (Codex App Server primary + Claude Code & AGY).
- **Phase 2:** Standalone zero-dependency hybrid `mukoz` Verification Gate + excluded `crates/kervex-mukoz-api` companion crate and cross-platform reference slots (`copy_bounded`, `slot_surgery`).
- **Phase 3 & Live Proof:** Strict Option B raw-binary self-rewriting loop (`kervex rewrite`), C-ABI `HostcallTable`, monotonic `suite.toml` regression capture, persistent `kervex run` REPL, and live real-agent verification against `codex app-server` and `claude`.
- **Twin Core:** Immutable Micro-Supervisor (`kervex-supervisor`) managing A/B Core slots with preflight checks, TOCTOU SHA-256 verification, readiness watchdog, and automatic fallback relaunch.
- **Phase 4:** Multi-module `mukoz.link/1` + `[monitors]` boundary blame (`slots/linked_pipeline`), OS-isolated worker execution (`pal::trap::isolated_call` with macOS Seatbelt deny-default & Linux `SECCOMP_MODE_STRICT`), and `kervex audit` / `export-bundle` / `verify-bundle` tooling.

See [ROADMAP.md](docs/ROADMAP.md) for the full breakdown.
