# Twin Core Architecture (Micro-Supervisor + A/B Core Handoff)

## Motivation — Why Twin Core?

Kervex's **Self-Rewriting Periphery** already supports sub-millisecond in-process hot-swapping: verified machine-code slots are staged into `W^X` memory, swapped via atomic `AtomicU64` generation indices, and rolled back on synchronous hardware traps (`SIGILL`, `SIGSEGV`, `SIGBUS`, `SIGFPE`, `Timeout`).

However, upgrading or evolving the **Core process itself** (`kervex`) introduces two distinct challenges that in-process slot swaps cannot solve:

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

### `kervex-supervisor` (Layer 0.5 Immutable Binary)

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
kervex-supervisor launch \
  --state-dir /tmp/kervex-twin \
  --boot-timeout-ms 5000 \
  -- twin-status

# Manually flip active slot back to the previously committed standby slot
kervex-supervisor rollback --state-dir /tmp/kervex-twin

# Inspect the append-only Twin Core audit journal
kervex-supervisor journal --state-dir /tmp/kervex-twin --limit 20
```

### `kervex twin-status` (Core Introspection)

Inside a supervised Core process, `kervex twin-status` prints the active Twin Core metadata inherited from the Micro-Supervisor (`KERVEX_TWIN_SLOT`, `KERVEX_TWIN_GENERATION`, `KERVEX_TWIN_STATE`), or reports `unsupervised` when invoked directly outside `kervex-supervisor`.
