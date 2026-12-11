# Kervex Architecture

## Overview & Design Goals

**Kervex** (*Kernel + Verify + Extend*) is a **Verified Self-Growing App Seed** that separates **immutable trust roots** from **crystallized, contract-bound native capabilities**.

Traditional LLM agents either stay fixed (re-interpreting instructions through slow, non-deterministic inference on every invocation) or allow unrestricted self-modification (introducing silent corruption, memory safety violations, ABI mismatches, and unrecoverable crashes). Kervex resolves this tension by treating AI synthesis backends (**Codex App Server**, **Claude Code**, **AGY**) strictly as untrusted **growth drivers**: when a user requests new or improved functionality, Kervex crystallizes the behavior into `mukoz`-verified native machine-code slots that subsequently run at deterministic native CPU speed—and evolves the Core itself safely via Twin Core A/B handoffs.

Kervex rests on three design goals:

1. **Isolate the Seed Trust Root:** Keep the **Immutable Micro-Supervisor** (`kervex-supervisor`) and **Trusted Core (Twin Core A/B)** minimal, auditable, and protected against unchecked self-modification.
2. **Verify Before Crystallization:** Require every synthesized peripheral artifact—including raw machine-code routines, ADR-33 slot patches, and `mukoz.link/1` multi-module extensions—to pass **[CAPHTECH/mukoz](https://github.com/CAPHTECH/mukoz)** contract verification in fail-closed mode before entering executable memory. Because `mukoz` is strictly an evidence engine (`release_authorized` is always `false`, and it intentionally provides no loader per ADR-30), Kervex's Core owns admission policy, loading, and execution.
3. **Contain and Recover:** Because `mukoz` checks enumerated cases (`ACCEPT_WITHIN_SCOPE` is not an unbounded mathematical proof), Kervex backs every crystallized peripheral with in-process runtime fault containment (`pal_trap`; not an OS sandbox), execution timeouts, atomic generation rollback, and Twin Core A/B fallback for Core evolution.

---

## Layered Architecture

Kervex is organized into three layers with strict downward dependencies and enforced privilege boundaries.

```text
=========================================================================
 Layer 2: Self-Rewriting Periphery (Agent-Mutable, Contract-Bound)
   - Standalone raw routines (entered at byte offset 0)
   - Static slot surgery ([artifact] base + slot = { offset, len })
   - Modular builds (mukoz.link/1 with [monitors] & --module)
=========================================================================
          | Fixed C-ABI / Hostcall Boundary |
          v                                 ^
=========================================================================
 Layer 1: Twin Core / Kernel (Core Slot A <==> Core Slot B)
   - Slot Registry & Generation Table
   - Verification Gate (mukoz CLI --gate or crates/kervex-mukoz-api)
   - Artifact Loader & ABI Trampoline
   - Fault Containment & Watchdog
   - Core Bootstrap & Agent Loop Host (`kervex run`)
   - Audit & Rollback Journal
=========================================================================
          | Process Boundary / Watchdog / Pre-Exec SHA-256 |
          v                                                ^
=========================================================================
 Layer 0.5: Immutable Micro-Supervisor (`kervex-supervisor`)
   - Tiny, zero-LLM, agent-immutable A/B Core supervisor (`src/twin.rs`)
   - Manages Core Slot A / B manifest, preflight `self-test` + attestation,
     boot readiness handshake, atomic commit & automatic fallback relaunch
=========================================================================
          | Thin PAL Primitives |
          v
=========================================================================
 Layer 0: Platform Abstraction Layer (PAL)
   - macos-aarch64 (apple-arm64, 16 KiB pages, layout >= 0x80_0000_0000)
   - linux-x86_64  (sysv-x86_64, 4 KiB pages, code base 0x100000)
=========================================================================
```

### Layer 0: Platform Abstraction Layer (PAL)

The PAL is a deliberately thin OS and ISA shim exposing only the primitives required by the Trusted Core: `W^X` executable memory management (`pal_mem`), C-ABI trampolines (`pal_abi`), synchronous trap and timeout containment (`pal_trap`), clean verifier subprocess spawning (`pal_proc`), crash-safe persistence (`pal_fs`), and raw-mode TTY helpers for the REPL line editor (`pal_tty`).

For full interface contracts and per-target implementations, see [PLATFORM_ABSTRACTION.md](./PLATFORM_ABSTRACTION.md).

### Layer 0.5: Immutable Micro-Supervisor & Twin Core (A/B)

To make Kervex's Core itself upgradeable and crash-resilient without exposing the verification gate to self-modification ("Trusting Trust" / verification-gutting), an immutable **Micro-Supervisor** (`kervex-supervisor`, backed by `src/twin.rs`) sits beneath two symmetric Core slots (**Core Slot A** and **Core Slot B**). Candidate Core binaries stage strictly into the standby slot, pass preflight `self-test` (and optional `ssh-keygen -Y verify -n kervex-core-attestation`), undergo pre-exec TOCTOU SHA-256 verification, and must complete a per-boot `KERVEX_TWIN_READY_FILE` handshake within `boot_timeout_ms` to commit atomically; tamper, a hang, or any exit before readiness rolls the candidate back and relaunches the intact active slot.

For the full A/B state machine, trust invariants, and `kervex-supervisor` CLI reference, see [TWIN_CORE.md](./TWIN_CORE.md).

### Layer 1: Trusted Core (Kernel)

The Trusted Core is the Trusted Computing Base (TCB). `/evolve-core` may not patch its trust-root sources (`src/core.rs`, `slot.rs`, `hostcall.rs`, `linked.rs`, `regression.rs`, `rewrite.rs`, `ledger.rs`, `upgrade.rs`, `overlay.rs`, `audit.rs`, `journal.rs`, `src/gate/**`, `src/pal/**`, and the supervisor/Twin/evolve/path/parsing modules; see `validate_editable_path`). The CLI (`src/main.rs`), the Agent Loop Host (`src/loop_host.rs`), `/extend` (`src/extend.rs`), and the AI backends (`src/agent/**`) are agent-editable through a verified Twin Core handoff. Source guards are a cooperating policy, not a sandbox against same-UID native code.

1. **Slot Registry & Generation Table**
   - Tracks every registered **Peripheral Slot** by identifier, active generation number, fallback (last-known-good) generation, and SHA-256 artifact digest.
   - Performs atomic active-pointer / generation switches so in-flight or subsequent dispatches see either the previous valid generation or the newly committed generation—never a torn state.
   - Retains immutable executable generations in memory for deterministic rollback. Disk state contains journal provenance and a manifest snapshot, not a restorable executable generation table; a new TrustedCore starts with an empty slot registry.
   - Rollback follows strictly older previously active, nonfaulted generations, including baseline 0 only while eligible. Every faulted generation, including a custom baseline, is marked bad and cannot be explicitly reactivated. With no eligible target the slot is disabled: active-generation lookup and dispatch fail closed. `SlotStatus.dispatchable=false` distinguishes disabled state from displayed 0/0 metadata; `fallback_available=false` means the displayed fallback is not an eligible older target. Both derive from one atomic snapshot. The manifest persists required `dispatchable` for audit, not restore. A durable `SlotRegistered` record starts a new lifetime at baseline 0, discarding old staged provenance for that slot name in audit replay. Within a lifetime, a fault of the replayed active generation leaves no active target until an eligible rollback or activation; stale faults do not switch it. The manifest flag cannot by itself re-enable a disabled slot in replay.

2. **Verification Gate**
   - Invokes `mukoz` on candidate peripheral artifacts against the slot's immutable `contract.toml`, target-specific `binding.toml`, and `suite.toml` (plus `link.toml` for multi-module slots).
   - Supports two integration paths provided by `mukoz`:
     - **CLI (`mukoz check <suite.toml> --artifact <file> --gate`)**: Returns the `mukoz/1` JSON envelope on stdout and maps admission to process exit codes (`0` = `ACCEPT_WITHIN_SCOPE`, `10` = `HOLD`, `11` = `REJECT`, `2` = load/usage error such as `SFI_VIOLATION` or `SLOT_MISMATCH`).
     - **Rust Library (`mukoz::api`, ADR-29)**: The excluded companion crate `crates/kervex-mukoz-api` (`InProcessMukozDriver`, not linked by the default `kervex` build) calls `mukoz::api::check_with_options(suite, artifact, store, options)` inside the embedding process, reusing a persistent `mukoz-emu-icicle` worker child for sub-millisecond warm checks (while keeping the emulator isolated as a separate process).
   - Enforces a strict **fail-closed** admission policy: only `ACCEPT_WITHIN_SCOPE` (with `ok == true`, no `HOLD`, and no unaccepted `limitations` per policy) allows staging.
   - Checks provenance: recomputes the on-disk candidate SHA-256 and compares it with `scope.artifact.digest` (single artifact) or with the entry/overridden module's `scope.modules[]` digest (linked suites; the composite `scope.artifact.digest` is checked by `LinkedAssembly::load_verified` against the exact bytes it maps). `scope.target` and `scope.{contract,binding,suite}_digest` are compared only with caller-supplied or pinned expected values; Kervex does not recompute `mukoz`'s canonical TOML digests. Optionally verifies an owner-signed attestation (`ssh-keygen -Y verify -n mukoz-attestation`) when operator sign-off is required.

3. **Artifact Loader & ABI Trampoline**
   - Allocates memory via `pal_mem` under strict `W^X` (Write XOR Execute) discipline: writes occur only in writable non-executable staging pages, which transition to read+execute (with `sys_icache_invalidate` on AArch64) before dispatch.
   - Invokes peripherals through a fixed C-ABI trampoline (`pal_abi`). Admitted code must preserve callee-saved registers, stack discipline, and declared input/output memory bounds; the trampoline passes pointers/lengths but does not dynamically enforce arbitrary guest accesses. In-process out-of-bounds writes can corrupt the Core without a trap. Contract verification checks enumerated cases, not an unbounded memory-safety proof; see the PAL native memory contract. On x86-64 the trampoline clears DF on return and every hostcall clears it on entry to Core code. `trap_run` restores the Core's floating-point control state (`FPCR`, or `MXCSR` and the x87 control word) after every guest end, and hostcalls run with it; on SME hardware the trampoline, every hostcall and the trap signal handler also leave streaming mode (`smstop`).

4. **Three-Layer Fault & Crash Containment (`pal::trap`, `handle_line_guarded`, `kervex-supervisor --auto-recover`)**
   - **Layer 2 (Periphery Containment):** Production dispatch (`/call`, dogfooded slots, `run-linked`) runs in-process under unsafe native-only `pal::trap::trap_run`, which catches guest faults/timeouts. For a registered single-artifact slot (`/call`, `core.sanitize_bytes`) the registry then selects an eligible older generation or disables execution; linked dispatch (`run-linked`, the `tty.*` slots, `/call` on a linked slot) is not rolled back: it reports or counts the fault, and the `tty.*` slots fall back to Rust. The protected native boundary does not support Rust unwind/panic or nested recovery; it is no longer a safe arbitrary-closure API. Native assembly owns the setjmp landing point, with Rust owners outside it; handler TLS signal-safety remains an unproved target embedding precondition (F8), so no complete in-process soundness sign-off is implied. SIGUSR2 is blocked during setup/teardown, pending sends drained after sender join, and the caller mask restored. Default hostcall context identity and log regions are validated before use; allocating Rust/panic hooks execute disarmed. The separate return/disarm instruction race remains R10a.
     - The fork-worker primitive `pal::trap::isolated_call` (used by tests and `TrustedCore::dispatch_isolated`, not by production dispatch) provides fault/write containment, **not inherited-memory confidentiality**: the forked guest can read Core heap/stack/environment strings and return them. Removing environment enumeration does not scrub those bytes. It fails closed: the guest runs only after its trap handler, FD closure, rlimits and OS sandbox were all applied, otherwise the call returns an error, so a successful `IsolationStatus` always reports all of them. Linux uses `close_range` (>=5.9) and atomic `pipe2(O_CLOEXEC)`; macOS sets CLOEXEC right after `pipe` under Kervex's process-creation lock, which excludes cooperating Kervex launches but not foreign forks.
     - Worker timeouts must be nonzero. Public macOS Seatbelt initialization and Linux clearenv are not guaranteed async-signal-safe after multithreaded fork; inherited allocator/environment locks can hang setup. The worker writes a guest-entry marker right before the guest runs, and the parent reports any end without it, including such a hang, as a setup error (`PalError`) without rollback; after it, every end is a guest outcome. Worker cleanup requires exclusive child reaping and compatible SIGCHLD disposition; numeric PID reuse under an external reaper is not solved. The worker calls the guest with a null `HostCtx`, as verification does; it has no hostcalls, so an attempt is a guest fault that rolls back. `dispatch_isolated` runs a retained trusted baseline in-process unless `require_sandbox=true`, which rejects it before executing. See PAL residuals and CPU-signal classification.
   - **Layer 1 (Core Turn Containment):** `AgentLoopHost::handle_line_guarded` wraps every interactive turn in `std::panic::catch_unwind` alongside a recoverable input read loop (`InvalidData` / `Interrupted` never terminate the REPL), preserving `last_panic` in the planner prompt. Self-repair still requires the operator command `/evolve-core`: a planner `LoopAction::EvolveCore` only returns that guidance.
   - **Layer 0.5 (Micro-Supervisor Post-Boot Auto-Recovery):** `kervex-supervisor launch --interactive --follow-handoff --auto-recover [--max-restarts 3]` treats only deaths by fault signals (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGTRAP`, `SIGABRT`) and Rust panic exit `101` as crashes (ordinary nonzero exits and termination signals are returned). It also recovers when the committed active Core fails before readiness: exit `0` without readiness, a readiness-watchdog timeout, an invalid readiness token, or a confirmed-missing or unloadable slot binary (`FallbackFailed`), or a pre-exec digest mismatch (`DigestMismatch`). Recovery flips to a verified previously committed standby slot if one exists (`RuntimeCrashRolledBack`) or restarts the active slot (`RuntimeCrashRestarted`), within the bounded restart budget.

5. **Core Bootstrap & Persistent Agent Loop Host (`src/core.rs`, `src/loop_host.rs`, `src/rewrite.rs`, `src/hostcall.rs`, `src/regression.rs`)**
   - Hosts the persistent interactive loop (`AgentLoopHost` / `kervex run`), auto-discovering host-matching Peripheral Slots (both `mukoz.link/1` multi-module assemblies and 1-module routines) via `SlotCatalog::discover` (`gate::parse_suite_metadata`), supporting operator slash commands (`/help`, `/slots`, `/use`, `/call`, `/rewrite [--module <name>]`, `/extend [--module <name>]`, `/import-bundle`, `/evolve-core`, `/journal`, `/quit`), and routing natural-language instructions through the active `AgentBackend` into fail-closed structured `LoopAction`s (including automatic `mukoz`-gated self-rewrite auto-healing when an unpromoted `gen-0` slot is called or a live slot traps).
   - Drives the autonomous self-rewriting loop (`SelfRewritingLoop::run_module` for `mukoz.link/1` modules and `SelfRewritingLoop::run` for 1-module slots) under strict **Option B (raw machine-code bytes only — zero assembler or compiler in the Core)**. Synthesis prompts (`build_option_b_prompt`) are calibrated from `SuiteMetadata` (including `link_path`, `entry_symbol`, `import_table_addr`, ISA import call sequences, sibling module exports/sizes, `[imports]`, `[monitors]`, `max_bytes`, `sfi_profile` rules, and ADR-33 `base.bin` + `[offset, offset + len)` slot hex). Candidate artifacts must arrive as raw bytes (`artifact_bytes`, a `.bin` `artifact_path`, or an explicit `KERVEX_ARTIFACT_HEX:` / ```` ```hex ```` block); assembly or source text fails closed.
   - Exposes a narrow, versioned C-ABI **Hostcall Table** (`src/hostcall.rs`, wired via `pal::HostCtx`) providing bounded, prompt-injection-sanitized logging (`log_bytes`), telemetry (`record_metric`), and generation inspection (`get_generation`) to baselines and generations staged without verification; admitted generations are called with a null `HostCtx`, matching how their bindings were verified (see [Verification](VERIFICATION.md)). Absence of other syscalls is a verification-time property of the admitted contract cases; it is not enforced at runtime.
   - Captures live runtime trap inputs monotonically into `suite.toml` (`src/regression.rs`, `[generate.vars.<name>] values`) via crash-safe `pal::fs::atomic_write`, never deleting or weakening existing regression cases.

6. **Audit, Component Reuse & Bundle Tooling (`src/journal.rs`, `src/audit.rs`)**
   - Maintains an append-only, crash-safe log (`pal_fs`) recording timestamped slot registration, staging, activation, trap faults and rollbacks, plus a `VerificationRecorded` entry (`scope` SHA-256 digests for `artifact`, `contract`, `binding`, `suite`, the `mukoz` admission, `run_id` and limitations) for each `promote` gate outcome, accepted or not, and each admitted rewrite. Candidates rejected inside a rewrite loop are not journaled, and counterexample IDs have no field of their own.
   - `kervex audit`, `kervex export-bundle`, `kervex verify-bundle`, and `kervex import-bundle` (plus REPL `/import-bundle`) validate journal monotonic sequences, cross-check Twin Core A/B binary digests, replay stored counterexamples, verify `ssh-keygen -Y` attestations, and fail-closed export/import tamper-evident slot bundles across Kervex App Seed instances.

### Layer 2: Crystallized Native Periphery (Multi-Module-First Self-Growing Capability Slots)

The Self-Growing Periphery consists of independent, versioned **Peripheral Slots** surrounding the App Seed. Once a Growth Driver synthesizes a candidate and `mukoz` admits it (`ACCEPT_WITHIN_SCOPE`), the capability crystallizes into `W^X` memory and executes at deterministic native speed without calling an LLM.

Kervex adopts a **Multi-Module-First (`mukoz.link/1`)** periphery growth strategy: rather than synthesizing ever-larger monolithic binaries, the Seed prefers decomposing capabilities into small, focused native modules that reuse already-verified sibling modules via `[imports]` and hot-swap independently. Single-binary slots serve as the 1-module base case:

1. **Multi-Module Assemblies (`mukoz.link/1` with Boundary `[monitors]` & Native `LinkedAssembly` — Default Strategy):**
   - Up to 16 composable modules (up to 1 MiB each, routed through a read-only import table at the link file's `import_table_addr`, else `mukoz`'s default `0x000f_0000` on every ISA; that default lies inside macOS's `__PAGEZERO`, so `macos-aarch64` link files must set `import_table_addr`, e.g. `0x80_000f_0000`).
   - Replacing or evolving one module uses `SelfRewritingLoop::run_module` / `kervex rewrite --module <name>` / REPL `/rewrite <slot_id> [--module <name>] <objective>` backed by `mukoz check --module <name>=<file>`. `[monitors]` attaches callee contracts to import calls and assigns precise blame on failure: `link.<symbol>.requires` (caller blame), `link.<symbol>.ensures` (callee blame), or `link.<symbol>.abi` (callee blame).
   - At runtime, `src/linked.rs` (`LinkedAssembly`, `kervex run-linked`, and REPL `/call <linked_slot> <u64>`) maps each module into `W^X` `CodeRegion`s and the import table into a read-only `pal::mem::DataRegion`, supporting trap-contained native execution and live `hot_swap_module` without reloading sibling modules.
   - The only loader is `LinkedAssembly::load_verified(manifest, overrides, report)`: it maps nothing unless `report` is an `ACCEPT_WITHIN_SCOPE` for the host target whose `scope.modules[]` bases are the mapped addresses and whose composite `scope.artifact.digest` equals `composite_digest` of the exact module bytes (names, link order, and the import table address when the link file sets one). `hot_swap_module` applies the same rule to the resulting set and additionally requires the contract and binding digests of the report that loaded the set. A failed hot swap unloads the slot, so its next use re-verifies the on-disk set.
   - Module `i` is placed at the ISA default code base + `i * MODULE_STRIDE`, where `mukoz` verified it; the import table lives at the manifest's `import_table_addr`. Since every linked set shares those bases, the REPL keeps one set mapped and remaps the one it calls from its retained, already-checked bytes. Overlapping placements fail without clobbering an existing mapping. Fixed modules have no reserved guard pages. Hot swap keeps import addresses unchanged; destructive remap failure permanently disables all assembly entry paths, including sibling entries that could call the missing module. There is no best-effort restoration or automatic recovery of that assembly.
2. **Standalone Raw Routines (1-Module Base Case):**
   - Self-contained native machine-code routines (`aarch64/raw/apple-arm64/none` or `x86_64/raw/sysv-x86_64/none`), entered at byte offset 0. Kervex has no ELF loader, so ELF `ET_REL` (`[entry] kind = "object_symbol"`) artifacts cannot run.
   - Ideal for single-function parsers, tokenizers, scoring heuristics, and native leaf compute kernels.
3. **Static Slot Surgery (`[artifact] base` + `slot`, ADR-33):**
   - A prebuilt host image (`base`) containing a fixed byte window (`slot = { offset, len }`).
   - `mukoz` verifies at load time that the candidate artifact has the exact length of `base` and differs *only* inside `[offset, offset + len)` (otherwise failing with `SLOT_MISMATCH`), while executing from the normal entry point so the contract covers the entire integrated routine.

---

## Self-Rewriting Lifecycle

Every modification to a Peripheral Slot follows a five-stage state machine:

```text
  +-----------+     +--------------+     +----------------------------------+
  | 1.Observe | --> | 2.Synthesize | --> | 3.Verify (mukoz)                 |
  +-----------+     +--------------+     |  a) --fail-fast loop (show/shrink|
        ^                                |  b) optional: mukoz optimize     |
        |                                |  c) full check (no --fail-fast)  |
        |                                +----------------+-----------------+
        |                                                 |
        |                        +------------------------+------------------------+
        |                        |                                                 |
        |           REJECT / HOLD|                                                 | ACCEPT_WITHIN_SCOPE
        |                        v                                                 v
        |            +-----------------------+                          +-------------------+
        |            | Return diagnostics    |                          | 4.Stage & Commit  |
        +------------| (.mukoz/regressions/  |                          | (W^X + atomic swap|
        |            |  auto-updated)        |                          +---------+---------+
        |            +-----------------------+                                    |
        |                                                                         v
        |            +-----------------------+                          +-------------------+
        +------------| Rollback + feed input | <-- Fault / Timeout / ---| 5.Monitor &       |
                     | to suite.toml values  |     Invariant Violation  |   Health Check    |
                     +-----------------------+                          +-------------------+
```

1. **Observe:** The agent or Core telemetry detects a bottleneck, unhandled edge case, bug, or missing capability in a Peripheral Slot.
2. **Synthesize:** The AI agent generates raw machine-code bytes targeting the slot's `contract.toml` and the host's PAL target (`macos-aarch64` or `linux-x86_64`) without invoking any assembler or compiler inside the Trusted Core (strict Option B).
3. **Verify:**
   - **Fast Iterative Repair:** `SelfRewritingLoop` runs `mukoz check suite.toml --module <name>=<candidate> --fail-fast` (for multi-module slots via `SelfRewritingLoop::run_module`) or `--artifact <candidate> --fail-fast` (for 1-module slots via `SelfRewritingLoop::run`) through `VerificationGate::diagnose_fast`. On `REJECT`, `mukoz` automatically stores the counterexample under `.mukoz/regressions/<contract_digest>/<target>/` and returns its ID. The Core runs `mukoz show <id> --disasm` and `mukoz shrink <id>`, surfaces `[monitors]` `caller`/`callee` boundary blame (`return_to`), sanitizes untrusted text, and feeds structured diagnostics back to the agent while preserving its session/thread ID. Recoverable load errors (`SFI_VIOLATION`, `SLOT_MISMATCH`, `ARTIFACT_TOO_LARGE`) and `BUDGET_EXHAUSTED` holds are fed back for repair; environmental/policy holds (e.g. `ENGINE_NOT_QUALIFIED`, `NATIVE_NOT_PERMITTED`, `VACUOUS_SCOPE`, `REGRESSION_LIMIT_EXCEEDED`) fail closed immediately.
   - **Optional Deletion Search (`mukoz optimize`):** For AArch64 raw routines at entry offset `0`, `VerificationGate::optimize_candidate` can optionally minimize code size by greedily deleting instructions while preserving `ACCEPT_WITHIN_SCOPE`.
   - **Full Gate Confirmation:** Before promotion, the Trusted Core runs a complete check **without `--fail-fast`** (`VerificationGate::verify_candidate` checking `scope.modules[]` digest parity for `run_module` + `LinkedAssembly::hot_swap_module`, or `TrustedCore::verify_and_promote_slot` for 1-module slots) so every planned and regression case executes. Only `ACCEPT_WITHIN_SCOPE` admits the artifact.
4. **Stage & Commit:** The Artifact Loader checks `scope` digests (and optional `ssh-keygen` attestation), maps the verified bytes into `W^X` memory (`pal_mem`), invalidates instruction caches if required, records the provenance entry in the Audit Journal (`pal_fs`), and atomically advances the Slot Registry's active generation pointer.
   - Per-slot transition serialization ensures an activation intent is appended durably before publication, without speculative journal records from losing CAS retries. Explicit activation/manual rollback append failure leaves live state unchanged. The manifest is a subsequent, non-transactional snapshot: a crash or manifest-write error after publication does not undo a journaled switch, and startup does not restore executable generations from it.
   - Append errors are **indeterminate writes**: some/all bytes may already exist before sync fails. Explicit slot operations return JournalIntent and do not publish, but do not assert that disk is unchanged or erase an escaped intent. Journal sequence/tail handling is owned by the journal track and requires merge verification (F6). Staging appends without the generation-table or history lock, so staging I/O does not directly exclude active snapshots or recovery publication. Recovery still takes the transition/history lock before publication: a concurrent activation or manual rollback holding it while waiting on the journal (including behind staging sync) can delay recovery. Fault-report journaling can also wait for storage after publication. There is no storage-independent recovery deadline.
5. **Monitor & Rollback:** Each dispatch runs under `pal_trap` with a per-call watchdog. If a registered single-artifact slot traps or times out (a linked slot's fault is reported, not rolled back):
   - The Core reverts to an eligible older generation, or disables execution if even the baseline is known bad.
   - Recovery removes bad code even if journaling fails and returns the warning. Only a real switch to an eligible generation gets SlotRolledBack/TrappedAndRolledBack; stale faults return TrappedSuperseded and disabled outcomes TrappedNoFallback. Core regression capture includes all actual fault outcomes, not just successful rollbacks.
   - Because live runtime faults occur outside `mukoz`'s own check run, the Core captures the triggering input and appends it to the slot's `suite.toml` (`[generate.vars.<name>] values`) so future checks reject the defect before admission.

---

## Mutability & Trust Matrix

| Component | Who May Modify | Verification / Integrity Control | Rollback Mechanism |
| :--- | :--- | :--- | :--- |
| **Trusted Core trust root** (supervisor, Twin, slot registry, loader, gate, ledger, overlay, ...) | Human maintainers only (outside `validate_editable_path`) | Build-time review and tests | Standard OS/package deployment |
| **Platform Abstraction Layer (PAL)** | Human maintainers only (`src/pal/**` protected) | Per-target tests run on each host (`macos-aarch64`, `linux-x86_64`); no CI is configured in this repository | Standard OS/package deployment |
| **CLI, Agent Loop Host, `/extend`, AI backends** (`src/main.rs`, `src/loop_host.rs`, `src/extend.rs`, `src/agent/**`) | Human maintainers + `/evolve-core` structured patches | Scratch build, by default `cargo test`, `clippy -D warnings` and a release build (`kervex evolve-core --skip-clippy`/`--debug-build` and `kervex upgrade --skip-clippy`/`--debug-build`/`--no-tests` relax them), then Twin Core `self-test` preflight and readiness handshake | Twin Core A/B rollback |
| **Peripheral Slot Code / Modules** | AI Agent (via Synthesis Loop) | Mandatory full `mukoz check` returning `ACCEPT_WITHIN_SCOPE` | Atomic generation pointer swap + journal |
| **`contract.toml`** | Human maintainers (or operator-approved monotonic additions) | Monotonic policy; `scope.contract_digest` tracked by Core | None: `/extend` rewrites it in place |
| **`binding.toml` / `link.toml`** | Human maintainers / Core template (per target ABI) | Verified against PAL ABI invariants & `scope.binding_digest` | None: maintained in the repository |
| **`suite.toml`** | Human maintainers + Core append of runtime fault inputs + `/extend` agent-proposed cases | Monotonic policy: existing cases may never be deleted by agent | None: rewritten in place; the journal keeps only `suite_digest` |
| **`.mukoz/` Store & Regressions** | Managed exclusively by `mukoz` (agent read-only) | Content-addressed digests; regressions pruned only by operator (`mukoz regressions prune`) | Immutable store history |
| **`policy.toml` & Attestation Keys** | Host owner only (agents are not denied read access; protect them with host permissions) | Native trial zones (`[[native_trial_zones]]`) & `ssh-keygen -Y` keys | Host owner administration |

For details on the verification pipeline, schemas, and security invariants, see [VERIFICATION.md](./VERIFICATION.md). For platform-specific memory, ABI, and trap semantics, see [PLATFORM_ABSTRACTION.md](./PLATFORM_ABSTRACTION.md).
