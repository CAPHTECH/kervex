# Twin Core Architecture (Micro-Supervisor + A/B App Seed Handoff)

## Motivation — Why Twin Core?

Kervex's **Verified Self-Growing App Seed** crystallizes peripheral capabilities into hot-swappable `W^X` machine-code slots that swap in-process via atomic `AtomicU64` generation indices and roll back on synchronous hardware traps (`SIGILL`, `SIGSEGV`, `SIGBUS`, `SIGFPE`, `Timeout`).

However, growing or upgrading the **Seed Core process itself** (`kervex`) introduces two distinct challenges that in-process slot swaps cannot solve:

1. **Brick Resilience (A/B Core Handoff):** If a candidate Core binary crashes at startup, panics during initialization, deadlocks before serving traffic, or fails integrity checks, an in-place replacement leaves the agent dead. Maintaining two symmetric Core slots (**Core Slot A** and **Core Slot B**) lets a standby candidate boot and prove readiness while the previously committed slot remains untouched on disk for immediate deterministic fallback.
2. **The Verification-Gutting Threat ("Trusting Trust" / Checker Independence):** If Core A and Core B could directly rewrite and promote each other with no immutable layer beneath them, a compromised or buggy Core B could strip out the `mukoz` Verification Gate, weaken `pal_trap` containment, or disable rollback before writing Core A'. Separating a **minimal, agent-immutable Micro-Supervisor (`kervex-supervisor`)** below both Core slots preserves an uncorruptible trust root that enforces preflight checks, cryptographic attestation, TOCTOU SHA-256 verification, boot watchdogs, and automatic rollback.

---

## Three-Layer Trust Hierarchy

```text
===========================================================================
 Layer 2: Self-Rewriting Periphery (In-Process, Sub-Millisecond Hot-Swap)
   - Raw routines (slots/copy_bounded), ADR-33 base+slot (slots/slot_surgery)
   - Gated by mukoz (ACCEPT_WITHIN_SCOPE) -> W^X pal_mem -> pal_trap rollback
===========================================================================
                    | Fixed C-ABI / Hostcall Boundary |
                    v                                 ^
===========================================================================
 Layer 1: Twin Core Slots (Core Slot A  <== A/B Handoff ==>  Core Slot B)
   - Two symmetric Core binaries managed on disk:
       <state_dir>/slots/core-a  |  <state_dir>/slots/core-b
   - Candidate Core stages ONLY into the standby slot (active untouched)
   - Signals readiness via KERVEX_TWIN_READY_FILE + KERVEX_TWIN_TOKEN
===========================================================================
                    | Process Boundary / Watchdog / SHA-256 |
                    v                                       ^
===========================================================================
 Layer 0.5: Immutable Micro-Supervisor (`kervex-supervisor`)
   - Tiny, zero-LLM, zero-external-dep, agent-immutable supervisor binary
   - Owns ONLY:
       * Atomic A/B manifest (<state_dir>/twin_state.json)
       * Append-only audit log (<state_dir>/twin_journal.jsonl)
       * Preflight gate (<staged> self-test + optional ssh-keygen -Y verify)
       * Pre-exec TOCTOU SHA-256 verification
       * Boot readiness watchdog (boot_timeout_ms) & atomic A/B commit
       * Automatic fallback relaunch of last-known-good active slot
===========================================================================
                    | Thin OS Primitives (pal_fs, pal_proc) |
                    v
===========================================================================
 Layer 0: Platform Abstraction Layer (PAL) — macos-aarch64 | linux-x86_64
===========================================================================
```

### Trust Invariants

| Component | Mutability | Integrity Control |
| :--- | :--- | :--- |
| **`kervex-supervisor` (Layer 0.5)** | Human/host-owner immutable (never writable by AI agent or Core) | Minimal auditable pure-`std` binary, zero LLM/network dependencies |
| **`twin_state.json` & `twin_journal.jsonl`** | Written exclusively by `kervex-supervisor` via `pal::fs::atomic_write` / `append_sync` | Crash-safe atomic rename + `F_FULLFSYNC`/`fsync` + parent dir sync |
| **Active Core Slot (`core-a` or `core-b`)** | Read-only while active; never overwritten by `stage` | SHA-256 verified before every launch and before fallback relaunch |
| **Standby Core Slot** | Staged by `kervex-supervisor stage` | Preflight `self-test` + optional `ssh-keygen -Y verify -n kervex-core-attestation` + pre-exec TOCTOU SHA-256 check |

---

## A/B Handoff & Watchdog State Machine

```text
  +------+     stage      +----------------+    preflight    +------------------+
  | Init | -------------> | Copy candidate | --------------> | Set pending_slot |
  | (A)  |                | to standby (B) |  self-test +    | (active stays A) |
  +------+                +----------------+  attestation    +--------+---------+
                                                   |                  |
                                              FAIL |           launch |
                                                   v                  v
                                            [PreflightFailed] +------------------+
                                            (active stays A)  | Pre-exec TOCTOU  |
                                                              | SHA-256 check    |
                                                              +--------+---------+
                                                                       |
                                                    +------------------+------------------+
                                                    | Mismatch                            | Match
                                                    v                                     v
                                           +------------------+                  +------------------+
                                           | BootRolledBack   |                  | Spawn candidate  |
                                           | clear pending &  |                  | with READY_FILE  |
                                           | relaunch active  |                  | + per-boot TOKEN |
                                           +------------------+                  +--------+---------+
                                                    ^                                     |
                                                    | Crash / Non-zero exit /             |
                                                    | Wrong token / Timeout               | Valid token within
                                                    +-------------------------------------+ boot_timeout_ms &
                                                                                          | clean execution
                                                                                          v
                                                                                 +------------------+
                                                                                 |  BootCommitted   |
                                                                                 | active = pending |
                                                                                 | pending = None   |
                                                                                 +------------------+
```

### Step-by-Step Semantics

1. **`init`**: Copies the initial Core binary into `<state_dir>/slots/core-a` (`0o755`), computes its SHA-256 digest, atomically writes `twin_state.json` (`active_slot = A`, `pending_slot = null`), and appends `Initialized` to `twin_journal.jsonl`.
2. **`stage`**: Copies a candidate Core binary strictly into the **standby** slot (`core-b` when `A` is active, `core-a` when `B` is active), sets `0o755`, records its SHA-256 digest, and runs configured preflight gates:
   - **Self-test preflight (default on):** executes `<staged_bin> self-test` under `self_test_timeout_ms`, confirming `W^X` loading, trap containment, and rollback work before marking the slot pending.
   - **Optional cryptographic attestation:** verifies an operator signature over the candidate binary bytes via `ssh-keygen -Y verify -n kervex-core-attestation`.
   - On pass, atomically sets `pending_slot = Some(standby)` and logs `CandidateStaged` + `PreflightPassed`. On failure, logs `PreflightFailed` and leaves `active_slot` untouched.
3. **`launch` (Supervised Boot & Automatic Rollback)**:
   - Targets `pending_slot` if present, otherwise `active_slot`.
   - **TOCTOU SHA-256 guard before `exec`:** recomputes the target binary's on-disk SHA-256 digest and checks it against `CoreSlotRecord.sha256`. If a pending candidate was tampered with after staging, `kervex-supervisor` refuses to execute it, clears `pending_slot`, logs `BootRolledBack`, and falls back to the verified `active_slot`.
   - **Ready handshake:** generates a unique per-boot token and temp ready path, then spawns the Core with:
     - `KERVEX_TWIN_SLOT` (`A` or `B`)
     - `KERVEX_TWIN_GENERATION`
     - `KERVEX_TWIN_READY_FILE`
     - `KERVEX_TWIN_TOKEN`
     - `KERVEX_TWIN_STATE` (`<state_dir>`)
   - On startup, `kervex` (`signal_twin_ready_if_supervised`) atomically writes `KERVEX_TWIN_TOKEN` to `KERVEX_TWIN_READY_FILE`.
   - **Commit vs. Automatic Rollback:** If the child writes the exact token within `boot_timeout_ms` and completes cleanly (`exit_code == 0`), a pending slot is atomically promoted (`active_slot = pending`, `pending_slot = None`, `total_promotions += 1`, `BootCommitted`). If the candidate crashes, exits non-zero, writes an invalid token, or hangs past `boot_timeout_ms`, the supervisor kills the child, clears `pending_slot`, increments `total_rollbacks`, logs `BootRolledBack`, verifies the intact `active_slot`'s SHA-256, and **immediately relaunches `active_slot`**.
4. **`rollback` (Manual Rollback)**: Verifies the previously committed standby slot's on-disk SHA-256 digest, flips `active_slot` back to it atomically, clears any `pending_slot`, and appends `ManualRollback`.

---

## CLI Reference

### Zero-Configuration Supervision (`kervex` & `kervex-supervisor start`)

For day-to-day usage, bare `kervex` (or `kervex start`) automatically locates `kervex-supervisor`, initializes `<home>/twin` if needed via `TwinSupervisor::open_or_init`, and launches with `--interactive`, `--follow-handoff`, and `--auto-recover` enabled:

```sh
# Recommended one-command launch (delegates to `kervex-supervisor start`)
kervex

# Or invoke `kervex-supervisor start` directly (--state-dir / --core-bin auto-resolved)
kervex-supervisor start [--home <dir>] [--] [core-args...]
```

### `kervex-supervisor` Low-Level Commands (Layer 0.5 Immutable Binary)

(`--state-dir` and `init --core-bin` are optional and fall back to `<kervex-home>/twin` and the sibling `kervex` executable.)

```sh
# Initialize Twin Core state with an initial Core binary in Slot A
kervex-supervisor init \
  --state-dir /tmp/kervex-twin \
  --core-bin target/debug/kervex \
  --desc "initial-v0.1.0"

# Inspect active/pending slot generations, SHA-256 digests, and promotion/rollback counters
kervex-supervisor status --state-dir /tmp/kervex-twin

# Stage a candidate Core into the standby slot (runs `self-test` preflight by default)
kervex-supervisor stage \
  --state-dir /tmp/kervex-twin \
  --candidate target/release/kervex \
  --desc "candidate-v0.2.0" \
  [--skip-self-test] \
  [--self-test-timeout-ms 15000] \
  [--attest-sig <sig> --allowed-signers <file> --signer <id> [--attest-namespace kervex-core-attestation]]

# Launch pending (or active) Core under the readiness watchdog with automatic rollback
# - `--interactive`: inherit TTY stdin/stdout/stderr for `kervex run` REPL sessions
# - `--follow-handoff`: automatically relaunch & verify a newly staged standby Core on exit code 75
# - `--auto-recover`: catch post-boot Core crashes, roll back to the last-known-good slot, and restart
kervex-supervisor launch \
  --state-dir /tmp/kervex-twin \
  --boot-timeout-ms 5000 \
  [--interactive] \
  [--follow-handoff] \
  [--max-handoffs 4] \
  [--auto-recover] \
  [--max-restarts 3] \
  -- twin-status

# Manually flip active slot back to the previously committed standby slot
kervex-supervisor rollback --state-dir /tmp/kervex-twin

# Inspect the append-only Twin Core audit journal
kervex-supervisor journal --state-dir /tmp/kervex-twin --limit 20
```

### `kervex twin-status` (Core Introspection)

Inside a supervised Core process, `kervex twin-status` prints the active Twin Core metadata inherited from the Micro-Supervisor (`KERVEX_TWIN_SLOT`, `KERVEX_TWIN_GENERATION`, `KERVEX_TWIN_STATE`), or reports `unsupervised` when invoked directly outside `kervex-supervisor`.

---

## Core Self-Evolution Loop (`/evolve-core` & `kervex evolve-core`)

Beyond operator-driven binary upgrades, Twin Core supports **supervised Core self-evolution** (`src/evolve.rs`) where a running Core A proposes, builds, tests, and stages a new Core B into the standby slot, then hands off cleanly to `kervex-supervisor`:

```text
  Running Core A (kervex run under `kervex-supervisor launch --follow-handoff`)
        |
        | /evolve-core <goal>  (direct slash command — bypasses NL router)
        v
  Snapshot source_dir into isolated scratch dir (source_dir NEVER mutated)
        |
        v
  Synthesis loop (1..=max_iters, session_id preserved):
    1. AgentBackend emits KERVEX_CORE_PATCH: { summary, edits: [{ path, find, replace }] }
    2. Immutable Boundary Guard (`validate_editable_path`) rejects forbidden paths
    3. Apply exact search/replace hunks in scratch snapshot
    4. Offline verify in scratch: `cargo test --offline --all-targets`,
       `cargo clippy --offline --all-targets -- -D warnings`,
       `cargo build --release --offline --bin kervex`
    5. On compile/clippy/test failure -> feed sanitized diagnostics to next turn
        |
        | Build + tests green
        v
  TwinSupervisor::stage_candidate -> copies built binary to standby Slot B + `self-test` preflight
        |
        v
  Core A exits with TWIN_HANDOFF_EXIT_CODE (75)
        |
        v
  kervex-supervisor (--follow-handoff, up to --max-handoffs 4):
    reloads twin_state.json -> verifies Slot B SHA-256 -> spawns Slot B under watchdog
      |-- Ready handshake + clean boot -> BootCommitted (active = B)
      '-- Crash / Hang / Tamper        -> BootRolledBack + relaunches intact Slot A
```

### Safety Invariants

- **Direct Slash Command Bypass:** `/evolve-core <goal>` is handled directly in `AgentLoopHost::handle_slash_command`, completely bypassing the natural-language LLM planner/router. Even if a prior Core regression broke natural-language routing, an operator can still trigger self-repair directly.
- **Immutable Boundary Guard (`validate_editable_path`):** Fail-closed allowlist permitting only existing `.rs` files under `src/` and `tests/` inside the scratch snapshot. All trust-root, supervisor, dependency, and contract files are strictly forbidden:
  - `src/bin/kervex-supervisor.rs`, `src/twin.rs` (Layer 0.5 Micro-Supervisor & A/B state machine)
  - `Cargo.toml`, `Cargo.lock`, `build.rs` (zero-dependency TCB & build scripts)
  - `LICENSE`, `.gitignore`, `.git/**`, `slots/**`, `crates/**`, `docs/**`
  - Absolute paths, `..` traversal, backslashes, or NUL bytes
- **Handoff Guard (`TWIN_HANDOFF_EXIT_CODE = 75`):** If a Core exits with `75` when no `pending_slot` is staged in `twin_state.json`, `supervise_with_handoff` does **not** loop and exits cleanly.

### Evolution CLI Reference

```sh
# Standalone Core self-evolution into standby Twin Core slot
kervex evolve-core \
  --source-dir . \
  --twin-state /tmp/kervex-twin \
  --work-dir /tmp/kervex-evolve-work \
  --backend codex \
  [--file src/loop_host.rs]... \
  [--max-iters 3] \
  [--debug-build] \
  [--skip-clippy] \
  --goal "Improve REPL status formatting"

# Supervised interactive REPL with TTY inheritance, A <-> B self-evolution handoff, and post-boot crash auto-recovery
kervex-supervisor launch \
  --state-dir /tmp/kervex-twin \
  --interactive \
  --follow-handoff \
  --max-handoffs 4 \
  --auto-recover \
  --max-restarts 3 \
  -- run --slots-dir slots --source-dir . --backend codex
# Inside REPL:
#   kervex> /evolve-core <goal>
```

---

## Core Evolution Ledger & Upstream Upgrades (`kervex evolutions` / `kervex upgrade`)

When a user customizes the Core via `/evolve-core` (with `<home>/evolutions/` configured), Kervex records each verified patch in a generation-bound **Evolution Ledger**:

- **`<home>/evolutions/ledger.json`**: one atomically replaced file containing the sequence counter, explicit UTF-8 Twin state directory, operator replay selections, and snapshots of baseline upstream version/source fingerprint (`compute_source_fingerprint`) and ordered entries for Twin's A/B generations. Snapshots no longer referenced by the A/B records are pruned on ledger writes; operator enable/disable intent is stored independently and survives commits and rollback.
- Entries (`evo-NNNN`) retain `goal`, `summary`, `focus_files`, exact `FileEdit` hunks, verification status, `status` (`active`, `absorbed_by_upstream`, `disabled`), and `rebased_history`. Rebase can revise hunks, summaries, and status; records are not immutable. A successful stacked semantic repair is a single final ordered entry, so replay includes the repair exactly once.
- Reads select the snapshot matching the committed active Twin record's generation **and SHA-256**. Staging a candidate alone does not apply its ledger changes; failed or superseded candidates do not change the running generation's ledger view. Twin boot commit and rollback determine that view, independently of when a child exits.
- Verified absence of `ledger.json` means the store is unused. Unreadable metadata, unreadable contents, and non-regular manifests (including symlinks) are errors instead of an empty view.
- Before the first ledger-enabled stage, the old committed view and Twin binding are persisted. If the process stops after publishing a candidate but before recording it, committing that unrepresented candidate makes ledger reads fail closed rather than report an unused empty ledger. Pairing a ledger with another Twin home is rejected before staging, including during upgrade preview. Internal snapshot writes accept only the currently pending, uncommitted standby record, not arbitrary active-generation rewrites.
- This is ledger schema **4**, including applicability on the target baseline for entries omitted from a build. Schema 1–3 manifests and legacy separate `entries/evo-NNNN.json` files are not migrated or accepted automatically. Preserve an old ledger separately before adopting this format; do not discard it expecting an automatic conversion.

### Cumulative Evolution Stacking

Subsequent `/evolve-core` runs snapshot `source_dir` into an isolated scratch directory and **replay the committed generation's selected `active` ledger entries in order before invoking the synthesis agent**. Inspect entries with `kervex evolutions list` or `kervex evolutions show <id>`. `kervex evolutions disable|enable <id>` durably changes eligibility for a future evolve/upgrade; it does not rebuild or alter the running core or an already-staged candidate. An absorbed revision is never replayed, even if enabled. The choice remains available after rollback to a generation where that revision is applicable. The change affects the binary only after a subsequent successful build using that selection and Twin commit. Dependencies between later entries are not checked, so changing selection can cause replay conflicts.

Before staging, evolve requires both the checkout's Cargo package version and source fingerprint to match the committed ledger baseline, even when no entry is replay-active. Use `kervex upgrade` to change an established baseline; the first evolution can establish an unused ledger's baseline.

Both upgrade modes reassess skipped entries against the target checkout instead of inheriting applicability. A proved equivalent is marked `absorbed_by_upstream`; otherwise the skipped entry is marked `needs_rebase`. Enabling a `needs_rebase` entry records intent but does not allow evolve to replay it: run another upgrade with it selected to verify its edits against the target stack. This is conservative; a skipped patch may require that extra upgrade even if it would apply cleanly.

### Upstream Upgrade Flow (`CoreUpgrader::upgrade` / `kervex upgrade`)

```text
  kervex upgrade --new-source <dir> [--new-bin <bin>] [--dry-run] [--no-ai]
        |
        +--> No operator-selected entries? --> Fast Path: stage --new-bin into standby Twin Core slot
        |
        +--> Any operator-selected entries? -> Rebase Path on isolated snapshot of --new-source:
                For each selected entry (including entries not replay-active for evolve):
                  1. Absorbed upstream (replacement present; no independent find remains,
                     including find text embedded in an insertion replacement) -> mark absorbed_by_upstream
                     Mixed absorbed/unabsorbed hunks and unprovable deletions -> conflict, not clean replay
                 2. Clean apply (`find` uniquely matches)               -> apply with zero LLM calls
                 3. Conflict:
                       - `--dry-run`: report ConflictNeedsAi without changing Twin, ledger, or user slots;
                         a scratch source snapshot can be created and retained under work_dir
                      - `--no-ai`:   fail-closed with ConflictRequiresAi
                      - AI rebase:   prompt with original `goal`, `summary`, old `edits`, and new file
                                     under `validate_editable_path` (Immutable Boundary Guard)
               -> Verify offline (`cargo test`, `cargo clippy -- -D warnings`, `cargo build`)
               -> Validate the ledger/Twin binding and persist its initial old view if necessary
               -> Stage candidate into standby Twin Core slot (`self-test` preflight)
               -> Atomically persist pending entries & baseline together after stage passes
               -> Twin's committed active generation selects the applied ledger snapshot
```

Every upgrade mode, including preview and the binary fast path, requires an explicit `--new-source` checkout and local Cargo. Frozen, dependency-free Cargo metadata must identify the Kervex package at that exact manifest, and the source tree must contain nonempty Rust source. Workspace-only manifests, invalid/unresolvable manifests and empty trees cannot establish the baseline. Metadata validation does not compile the package or fetch dependencies. Matching a separately supplied `--new-bin` to that source remains the operator's responsibility. The old running checkout is never auto-selected. Upgrade slot sync defaults to that checkout's `slots/` (override with `--seed-slots`). Layer configuration, eligible sync write paths and ledger/Twin binding are checked before stage; actual user-suite writes remain after validation and Twin preflight/staging succeed. These are separate file operations, not one transaction spanning Twin, ledger, and slot suites; a later I/O failure can leave an already-staged candidate pending.

Meanwhile, peripheral slots use a matching **Two-Layer Overlay** (`src/overlay.rs`): bundled `slots/` remains read-only (`SlotOrigin::Seed`). `--slots-dir` selects the seed, while run/slots/doctor/import use the default `<home>/slots/` user layer (run/slots/import allow `--user-slots-dir`). Runtime-trap regression writes materialize Copy-on-Write copies in the user layer (`SlotOrigin::UserOverride` + `.kervex-origin.json`); rewrite-only work in work_dir/store does not copy or pin seed slots. CLI and REPL bundle imports install directly in the user layer: new IDs are `User`, and matching seed IDs are `UserOverride` by overlay precedence, without manufacturing seed CoW provenance. `kervex slots status` reports pending additions without applying them; `kervex slots sync` merges non-breaking upstream test additions while preserving private regressions and warning on changed contracts.

The writable root must be physically disjoint from **every** seed candidate: explicit selection, cwd, all executable-relative candidates and the compiled distribution. An earlier match does not make later candidates writable. Implicit discovery distinguishes the conventional home of a copied, supervised core from a regular executable-relative installation, even with a writable-layer override. A same-prefix packaged executable still present beside that supervised home keeps its seed protected. A copied core cannot reconstruct the original location of an absent or unconventionally named executable; supply the distribution explicitly in that layout. An invalid explicit seed is an error, not seed absence; genuinely seedless operation classifies slots as `User`.

Checks cover affected suite/origin and installation paths, not unrelated read-only symlinks. Both the resolved target and its physical parent must be within the writable layer for slot writes, outside all seed candidates and the entire identified Twin state directory. An import also cannot replace a subtree containing Twin state. A CoW copy uses an exclusively created, randomly named staging directory and publishes provenance together with the copy. Duplicate trap inputs may still materialize unnecessarily until the deferred shared append/equality consolidation (F4); pending-value counts likewise retain the deferred equality limitation.

---

## Three-Layer Crash Containment

Twin Core completes Kervex's defense-in-depth containment stack so neither peripheral faults, Core panics, nor uncatchable Core crashes can leave the App Seed unresponsive:

| Layer | Mechanism | What It Catches | Recovery Action |
| :--- | :--- | :--- | :--- |
| **Layer 2 (Periphery)** | `pal::trap::trap_run` / `isolated_call` (`Seatbelt` / `SECCOMP_MODE_STRICT`) | Hardware faults (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `Timeout`) inside native peripheral slots | Atomic `SlotRegistry` rollback to last-known-good generation + monotonic `suite.toml` regression append |
| **Layer 1 (Core Turn)** | `AgentLoopHost::handle_line_guarded` (`catch_unwind` + recoverable read loop) | Unexpected Rust panics or `InvalidData`/`Interrupted` input errors during a REPL turn | Keeps session alive, prints `[RECOVERED PANIC]`, and exposes `last_panic` to the planner so the user can trigger self-repair (`/evolve-core` or natural-language `evolve_core`) |
| **Layer 0.5 (Micro-Supervisor)** | `kervex-supervisor launch --auto-recover --max-restarts 3` (`supervise_loop`) | Uncatchable post-boot Core crashes (`SIGSEGV`, `SIGABRT`, non-zero exit) after a slot has already committed | Verifies standby slot SHA-256, flips active slot back (`RuntimeCrashRolledBack`), and restarts automatically (bounded by `--max-restarts`, or logs `RuntimeCrashRestarted` when no prior standby exists) |
