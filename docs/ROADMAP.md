# Kervex Development Roadmap

This roadmap traces the staged engineering milestones that built Kervex into a **Verified Self-Growing App Seed** (*Kernel + Verify + Extend*) across **macOS (Apple Silicon / AArch64, `apple-arm64`)** and **x86-64 Linux (`sysv-x86_64`)**—combining an immutable Micro-Supervisor + Twin Core (A/B), pluggable AI growth drivers (**Codex App Server**, **Claude Code**, **AGY**), and crystallized `mukoz`-verified native capabilities.

---

## Phase 0 — Architecture & Documentation (Complete)

**Goal:** Establish a crisp, unambiguous specification for the Trusted Core, thin Platform Abstraction Layer, and `CAPHTECH/mukoz` (`v0.1.0+`) verification workflow before writing runtime code.

### Deliverables
- [README.md](../README.md) — Project overview, core principles, and documentation map.
- [ARCHITECTURE.md](./ARCHITECTURE.md) — Core vs. Self-Rewriting Periphery model (`base`+`slot`, `mukoz.link/1`), lifecycle state machine, and mutability boundaries.
- [PLATFORM_ABSTRACTION.md](./PLATFORM_ABSTRACTION.md) — Thin PAL specification (`pal_mem`, `pal_abi`, `pal_trap`, `pal_proc`, `pal_fs`, later `pal_tty`) covering `macos-aarch64` (`16 KiB` pages, `>= 0x80_0000_0000` layout, `apple-arm64`) and `linux-x86_64` (`4 KiB` pages, `0x100000` layout, `sysv-x86_64`).
- [VERIFICATION.md](./VERIFICATION.md) — `mukoz.contract/1`, `mukoz.binding/1`, `mukoz.suite/1`, `mukoz.link/1`, CLI `--gate` / `mukoz::api::check`, AArch64 `sfi` allowlists, regressions, and `ssh-keygen -Y` attestation.

### Exit Criteria
- All foundational English documentation is reviewed and aligned with `mukoz` `0.1.0+` (including ADR-26 through ADR-33).
- Core TCB boundaries and target ABI invariants (`apple-arm64`, `sysv-x86_64`) are fully specified.

---

## Phase 1 — Minimal Trusted Core, Thin PAL & Multi-Backend Agent Layer (Complete)

**Goal:** Implement the agent-immutable Trusted Core, both PAL backends (`macos-aarch64` and `linux-x86_64`), and the pluggable multi-backend agent abstraction with zero external crate dependencies, proving cross-platform parity on native machine-code test artifacts.

### Deliverables
- PAL backends (`src/pal/*`) implementing:
  - `pal_mem`: `16 KiB`-aligned `mach_vm_allocate(VM_FLAGS_FIXED)` / `mmap(RW)` -> `mprotect(RX)` -> `sys_icache_invalidate` (plus optional `--features macos-hardened-jit` `MAP_JIT` path) on `macos-aarch64`; `MAP_FIXED_NOREPLACE` / `mmap(RW)` -> `mprotect(RX)` on `linux-x86_64`.
  - `pal_abi`: C-ABI trampolines (`SlotEntryFn`) enforcing `apple-arm64` and `sysv-x86_64` stack/register invariants.
  - `pal_trap`: `SA_ONSTACK` signal handlers (`SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`/`SIGTRAP`) and watchdog timeouts (`RLIMIT_CPU` + `RLIMIT_FSIZE` on macOS, avoiding `RLIMIT_AS` `EINVAL`).
  - `pal_proc` & `pal_fs`: clean allowlisted subprocess spawning (`proc_run` + interactive `PalChild`) and crash-safe persistence (`F_FULLFSYNC` on macOS, `fsync` + directory sync on Linux).
- **Slot Registry & Generation Table** (`src/slot.rs`) with lock-free atomic active-slot switching and deterministic rollback to last-known-good generations.
- **Audit & Rollback Journal** (`src/journal.rs`) with pure-Rust SHA-256 and crash-safe JSONL + atomic manifest persistence.
- **Pluggable Multi-Backend Agent Layer** (`src/agent/*`, [AGENT_BACKENDS.md](./AGENT_BACKENDS.md)) defaulting to **Codex App Server** (`codex app-server`, JSON-RPC 2.0 over stdio), alongside **Claude Code** (`claude`), **AGY** (`agy`), and custom backend registration.
- Deliberate native machine-code fault-injection tests (`tests/pal_and_rollback.rs`: `SIGILL`, `SIGSEGV`, `Timeout`) confirming `pal_trap` containment and deterministic rollback.

### Exit Criteria
- Core, PAL, and multi-backend test suites pass with zero external dependencies and zero warnings.
- Fault-injected peripheral slots never crash the Trusted Core and always revert atomically.

---

## Phase 2 — `mukoz` Verification Gate Integration (Complete)

**Goal:** Wire [CAPHTECH/mukoz](https://github.com/CAPHTECH/mukoz) into the Trusted Core as a mandatory fail-closed hybrid gate (standalone zero-dep CLI default + excluded companion crate `crates/kervex-mukoz-api` for in-process `mukoz::api`) and verify cross-platform reference Peripheral Slots.

### Deliverables
- **Hybrid Verification Gate (`src/gate/*` + `crates/kervex-mukoz-api/`):**
  - Default standalone, zero-dependency `CliMukozDriver` invoking `mukoz check --gate`, `platform probe`, `platform qualify`, `show`, `shrink`, `replay`, and `sfi check` via `pal_proc` (builds offline without requiring `../mukoz`); later phases add `optimize` (Phase 3) and `consistency` (before `/extend` synthesis; [VERIFICATION.md](VERIFICATION.md)).
  - Excluded companion crate [`crates/kervex-mukoz-api`](../crates/kervex-mukoz-api/Cargo.toml) exposing `InProcessMukozDriver` (implementing `kervex::gate::MukozDriver`) calling `mukoz::api::check_with_options` (plus `platform_probe`, `platform_qualify`, `show`, `shrink`, `replay`, `sfi_check`) directly in-process with persistent `mukoz-emu-icicle` worker reuse.
- **Fail-Closed Provenance & Attestation:** Recomputes the candidate digest against `scope.artifact.digest` (or the module's `scope.modules[]` digest; linked module sets are bound to the composite digest by `LinkedAssembly::load_verified`), compares `scope.{contract,binding,suite}_digest` and `scope.target` with caller-supplied or pinned values, plus optional `ssh-keygen -Y verify -n mukoz-attestation` signature verification (`src/gate/attest.rs`).
- **TrustedCore Promotion & CLI:** `TrustedCore::verify_and_promote_slot` recording every verdict in the Audit Journal, plus CLI commands `kervex qualify`, `kervex gate-check`, and `kervex promote`.
- **Verified Cross-Platform Reference Slots:**
  - [`slots/copy_bounded/`](../slots/copy_bounded/README.md) (`apple-arm64` + `sfi_profile = "aarch64-leaf-v1"`, `sysv-x86_64`, plus `REJECT` / `HOLD` / `SFI_VIOLATION` fixtures).
  - [`slots/slot_surgery/`](../slots/slot_surgery/README.md) (ADR-33 `[artifact] base` + `slot`, `good_slot.bin`, unpatched `base.bin`, and `SLOT_MISMATCH` fixture).

### Exit Criteria
- Unverified, mismatched, or tampered binaries (`SFI_VIOLATION`, `SLOT_MISMATCH`, digest/attestation mismatch) are rejected before `pal_mem` staging.
- Both `REJECT` and `HOLD` (`BUDGET_EXHAUSTED`, `ENGINE_NOT_QUALIFIED`, `UNSUPPORTED_DURING_RUN`) reliably block slot promotion.
- Counterexample inspection (`show`), minimization (`shrink`), and replay (`replay`) produce deterministic diagnostic reports, and CLI and `crates/kervex-mukoz-api` in-process drivers demonstrate verdict and digest parity.

---

## Phase 3 — Self-Rewriting Agent Loop (Complete)

**Goal:** Connect the AI synthesis loop to the Verification Gate so Kervex can autonomously propose, verify, repair, optimize, promote, and roll back raw-binary peripheral rewrites without introducing an assembler or compiler into the Trusted Core.

### Deliverables
- **Raw-Binary Self-Rewriting Loop (`src/rewrite.rs`, Option B):** `SelfRewritingLoop::run` orchestrating *Observe -> Synthesize (raw machine-code bytes only; zero assembler/compiler) -> Fast Verify (`--fail-fast`, `mukoz show --disasm` + `mukoz shrink`) -> Optional `mukoz optimize` -> Full Confirmation Gate & Atomic `W^X` Promotion*, with session preservation, sanitized counterexample feedback, and fail-closed handling of non-recoverable `HOLD`s and invalid non-binary outputs.
- **`mukoz optimize` Gate Integration (`src/gate/*` + `crates/kervex-mukoz-api/`):** `VerificationGate::optimize_candidate` supported across both the zero-dep CLI driver and the in-process `mukoz::api::optimize` companion crate.
- **Monotonic Runtime-Fault Regression Capture (`src/regression.rs`, `src/core.rs`):** `append_suite_regression` and `TrustedCore::dispatch_with_regression_capture` automatically roll back trapping peripherals and atomically append triggering inputs into `suite.toml` (`[generate.vars.<name>] values`) via `pal::fs::atomic_write`, complementing `mukoz`'s `.mukoz/regressions/` store.
- **Bounded C-ABI Hostcall Table (`src/hostcall.rs`):** Versioned `HostcallTable` wired through `pal::HostCtx` exposing panic-free, bounded `log_bytes` (sanitized for prompt-injection hygiene), `record_metric`, and `get_generation` callbacks to native peripherals.
- **CLI & E2E Tests:** `kervex rewrite` subcommand (`src/main.rs`) and end-to-end tests (`tests/rewrite_loop.rs`) verifying offline multi-turn repair, Option B assembly rejection, live native `HostcallTable` invocation, live `mukoz` multi-turn `REJECT -> show/shrink -> repair -> optimize -> ACCEPT_WITHIN_SCOPE -> W^X dispatch`, and runtime trap -> rollback -> `suite.toml` re-verification.

### Exit Criteria
- End-to-end demonstration of the agent loop iterating through a real `mukoz` `REJECT` counterexample, repairing via `show --disasm`/`shrink`, optionally optimizing, achieving `ACCEPT_WITHIN_SCOPE`, and hot-swapping cleanly at runtime.
- Simulated runtime trap triggers automatic rollback and monotonic addition to `suite.toml` confirmed by `mukoz check`.
- **Live Real-Agent Proof & Persistent REPL (`kervex run`, Complete):**
  - Persistent interactive `AgentLoopHost` (`src/loop_host.rs`, `kervex run`) with `SlotCatalog::discover` (`gate::parse_suite_metadata`), operator slash commands, and natural-language auto-healing dispatch (`tests/loop_host.rs`).
  - Calibrated Option B synthesis prompt (`build_option_b_prompt`) verified live against real **Codex App Server** (`codex-cli 0.174.0`) and **Claude Code** (`claude 2.1.340`) synthesizing raw 56-byte AArch64 machine code (`ACCEPT_WITHIN_SCOPE` 272/272) and executing natively via Apple Silicon `W^X` dispatch.

---

## Phase 3.5 — Twin Core: Immutable Micro-Supervisor + A/B Core Handoff (Complete)

**Goal:** Make Kervex's Core itself rewrite-resilient without allowing a mutated Core to gut verification or rollback guarantees.

### Deliverables
- **Twin Core State Machine (`src/twin.rs`, [TWIN_CORE.md](./TWIN_CORE.md)):** Crash-safe A/B slot manifest (`twin_state.json`), append-only `twin_journal.jsonl`, standby staging (`slots/core-a[-N]`, `slots/core-b[-N]`), preflight `self-test` + optional `ssh-keygen -Y verify -n kervex-core-attestation`, pre-exec TOCTOU SHA-256 verification, per-boot readiness handshake (`KERVEX_TWIN_READY_FILE` / `KERVEX_TWIN_TOKEN`), watchdog timeout rollback, automatic active-slot fallback relaunch, and manual rollback.
- **Immutable Micro-Supervisor Binary (`src/bin/kervex-supervisor.rs`):** Zero-dependency, zero-LLM CLI (`init`, `status`, `stage`, `launch [--follow-handoff] [--max-handoffs N]`, `rollback`, `journal`) alongside `kervex twin-status` and startup ready-handshake in `src/main.rs`.
- **Core Self-Evolution Loop (`src/evolve.rs`, `/evolve-core`, `kervex evolve-core`):** Isolated scratch-snapshot Core evolution with fail-closed `validate_editable_path` Immutable Boundary Guard (protecting the supervisor, Twin, evolve, journal, parsing and path modules, the trust root `core`/`slot`/`hostcall`/`linked`/`regression`/`rewrite`/`ledger`/`upgrade`/`overlay`/`audit`, `src/pal/**`, `src/gate/**`, `Cargo.toml`, `Cargo.lock`, `build.rs`, `slots/**`, `crates/**`, `docs/**`; see [TWIN_CORE.md](./TWIN_CORE.md)), offline `cargo test`/`clippy`/`build` verification, `TwinSupervisor::stage_candidate`, direct `/evolve-core` REPL command bypassing natural-language routing, and `TWIN_HANDOFF_EXIT_CODE (75)` automatic A <-> B handoff (`tests/core_evolve.rs`).
- **End-to-End Supervision Tests (`tests/twin_core.rs`, `tests/core_evolve.rs`):** Active boot, healthy A -> B promotion, crash rollback + relaunch, hang watchdog rollback, TOCTOU tamper detection, manual rollback, real `ssh-keygen` attestation, real compiled `kervex` binary supervision, and multi-turn Core self-evolution handoff.

### Exit Criteria
- A candidate Core that is tampered after staging, hangs, or exits for any reason before signalling readiness is rolled back and the verified active slot is relaunched. After readiness, only fault-signal deaths and panic exit `101` trigger `--auto-recover`.

---

## Phase 4 — Multi-Slot Periphery & Hardening (Complete)

**Goal:** Expand modular self-rewritable capabilities and strengthen OS-level isolation and operational auditability.

### Deliverables
- **Multi-Module-First Periphery & Native Runtime Composition (`slots/linked_pipeline/`, `src/linked.rs`, `src/gate/mod.rs`, `src/rewrite.rs`, `src/loop_host.rs`, `src/main.rs`):** Multi-module `mukoz.link/1` composition established as Kervex's default periphery growth strategy (with 1-module slots as the base case): `SuiteMetadata.{link_path, entry_symbol}`, `build_option_b_prompt` `[Multi-Module Composition (mukoz.link/1)]` enrichment (`import_table_addr = 0x80000f0000` on `macos-aarch64` / `0x000f0000` on `linux-x86_64`, ISA call sequences, module exports/sizes, `[imports]`, `[monitors]`), `SelfRewritingLoop::run_module` + `ModuleRewriteOutcome` with `[monitors]` boundary blame (`FindingSummary.{blame, return_to}` for `caller` vs. `callee`), `kervex rewrite --module <name> --policy <file>`, `policy.example.toml` (`[[native_trial_zones]]`), and native `LinkedAssembly` loading (`pal::mem::DataRegion` RO import table + `W^X` modules + `kervex run-linked` + REPL `/call <linked_slot> <u64>` & `/rewrite <slot_id> [--module <name>] <objective>` live `hot_swap_module`).
- **Hardened OS-Isolated Worker Primitive (`pal::trap::isolated_call`, `TrustedCore::dispatch_isolated`):** Fail-closed forked worker with closed FDs, removed environment enumeration, `rlimit` bounds, `SA_ONSTACK` trap reporting, Seatbelt deny-default (`macos-aarch64`) / `PR_SET_NO_NEW_PRIVS` + `SECCOMP_MODE_STRICT` (`linux-x86_64`), and slot rollback on worker traps/timeouts. It is an explicit API exercised by tests; production dispatch remains in-process (`pal::trap::trap_run`).
- **Reproducible Audit & Component Bundle Reuse (`src/audit.rs`, `src/loop_host.rs`, `src/main.rs`):** `kervex audit` (journal + Twin Core A/B SHA-256 verification + `mukoz replay` + `ssh-keygen -Y verify`), `kervex export-bundle`, `kervex verify-bundle`, and fail-closed `kervex import-bundle` / REPL `/import-bundle` for verified cross-Seed capability reuse.
- **End-to-End Hardening & Composition Suites (`tests/phase4_hardening.rs`, `tests/component_composition.rs`, `tests/multimodule_first.rs`):** Offline and live `mukoz` E2E tests covering OS-isolated dispatch & rollback, Twin Core tamper detection, bundle export/verify/import roundtrip & tamper detection, live `mukoz.link/1` caller/callee blame verification, native Apple Silicon `LinkedAssembly` execution + per-module hot-swap, and full Multi-Module-First REPL/CLI rewrite workflows.

### Exit Criteria
- Multi-module `mukoz.link/1` verification and blame-aware self-rewriting run without TCB compromise.
- The OS-isolated worker API contains native faults and triggers deterministic rollback (production dispatch uses in-process trap containment).
- Historical slot activations, Twin Core states, and exported bundles can be independently audited, signature-checked, and replayed.
