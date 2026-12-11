# Twin Core Architecture (Micro-Supervisor + A/B App Seed Handoff)

## Motivation — Why Twin Core?

Kervex's **Verified Self-Growing App Seed** crystallizes peripheral capabilities into hot-swappable `W^X` machine-code slots that swap in-process via atomic `AtomicU64` generation indices and roll back on synchronous hardware traps (`SIGILL`, `SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGTRAP`) and watchdog timeouts.

However, growing or upgrading the **Seed Core process itself** (`kervex`) introduces two distinct challenges that in-process slot swaps cannot solve:

1. **Brick Resilience (A/B Core Handoff):** If a candidate Core binary crashes at startup, panics during initialization, deadlocks before serving traffic, or fails integrity checks, an in-place replacement leaves the agent dead. Maintaining two symmetric Core slots (**Core Slot A** and **Core Slot B**) lets a standby candidate boot and prove readiness while the previously committed slot remains untouched on disk for immediate deterministic fallback.
2. **Checker Independence:** A separately installed `kervex-supervisor` enforces preflight checks, optional cryptographic attestation, verified execution snapshots, startup readiness deadlines, and rollback independently of the running Core. Core evolution rebuilds only `kervex`, not the installed supervisor. The operator must protect that supervisor and its trusted directories using host permissions; source-edit restrictions and environment redirection are not a security sandbox for malicious same-UID native code.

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
       <state_dir>/slots/core-a[-N]  |  <state_dir>/slots/core-b[-N]
   - Candidate Core stages ONLY into the standby slot (active untouched)
   - Signals readiness via KERVEX_TWIN_READY_FILE + KERVEX_TWIN_TOKEN
===========================================================================
                    | Process Boundary / Watchdog / SHA-256 |
                    v                                       ^
===========================================================================
 Layer 0.5: Immutable Micro-Supervisor (`kervex-supervisor`)
    - Separate executable linking the kervex library (no external crates today)
    - Coordinates:
       * Atomic A/B manifest (<state_dir>/twin_state.json)
        * Advisory JSONL event log (<state_dir>/twin_journal.jsonl)
       * Preflight gate (<staged> self-test + optional ssh-keygen -Y verify)
        * SHA-256-bound private executable snapshots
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
| **`kervex-supervisor` (Layer 0.5)** | Installed executable must be protected by the host owner | Links the kervex Rust library and its PAL OS primitives; currently zero external crate dependencies, not a separately isolated pure-`std` trust base |
| **`twin_state.json` & `twin_journal.jsonl`** | Written by CLI supervisor and cooperating Core code using `TwinSupervisor` in-process | Manifest uses atomic rename and durable sync; state mutations reload under an exclusive lock. Twin JSONL is unauthenticated and has no sequence/hash chain. Supervision does not read it, but the Evolution Ledger proves the lineage of generations it did not stage from it: a lost or unreadable line leaves that lineage unproven (fail closed), while a forged line is not detected |
| **Active Core Slot (`core-a[-N]` or `core-b[-N]`)** | Installed `0o555`; never overwritten by `stage` | Slot path derived from slot and generation; every launch/fallback executes a private copy of the digest-verified bytes. The same owner can still chmod or replace files |
| **Standby Core Slot** | Staged by supervisor CLI or Core evolution | Preflight `self-test` + optional `ssh-keygen -Y verify -n kervex-core-attestation`; the verified bytes are renamed to a path no record names (`core-{a,b}-<generation>`) and directory-synced before the pending record that names them is published, and the replaced record's file is removed only afterwards. A file named by a published record is never written, so a crash, a failure or a reader without the lock never sees a record without its bytes, and a failed stage keeps the previous standby record |

`supervisor.lock` excludes a second supervisor for the entire launch/handoff/recovery loop, with a clear error instead of a second child. A separate short `state.lock` serializes reload/modify/save transactions, allowing child staging while the supervisor is running. Lock files are persistent and must not be removed to bypass a live lock. Pending boots cannot be restaged until readiness commits them; a premature competing stage fails rather than overwriting the running slot.

**Rollout precondition:** both installed Core slots and all staging writers must implement this post-initialization readiness/locking protocol. An older Core signals at main entry using the same wire token and is not compatible with the new readiness guarantee. Install the new protocol in both slots; no compatibility shim or migration for old Cores is provided.

**Trust limits:** cwd-local home auto-detection remains enabled. Manifest `binary_path` must agree with a derived path: `<state_dir>/slots/core-{a,b}` (installed by `init`) or `<state_dir>/slots/core-{a,b}-<generation>` of the record's own generation (installed by `stage`); slot/slots-directory symlink redirection is rejected. This is confinement, **not authentication**: a repository can still ship a binary at such a slot path and a manifest containing its matching digest. Protect the installation/state source or require operator-controlled attestation where authenticity is needed. Private directories protect against other UIDs and shared-temp collisions, not malicious code already running as the same UID or replacement of trusted directory ancestors.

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
                                            (active stays A)  | Verify SHA-256   |
                                                              | & private copy   |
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
                                                    | Pre-ready crash /                   |
                                                    | Bad token / Timeout                 | Valid token within
                                                    +-------------------------------------+ boot_timeout_ms
                                                                                          v
                                                                                 +------------------+
                                                                                 |  BootCommitted   |
                                                                                 | active = pending |
                                                                                 | pending = None   |
                                                                                 +------------------+
```

### Step-by-Step Semantics

1. **`init`**: Copies the initial Core binary into `<state_dir>/slots/core-a` (`0o555`), computes its SHA-256 digest, atomically writes `twin_state.json` (`active_slot = A`, `pending_slot = null`), and appends `Initialized` to `twin_journal.jsonl`.
2. **`stage`**: Copies a candidate Core binary into a temporary file, sets `0o555`, records its SHA-256 digest, and runs configured preflight gates before replacing the **standby** slot record (slot `B` when `A` is active, `A` when `B` is active):
   - **Self-test preflight (default on):** executes `<staged_bin> self-test` under `self_test_timeout_ms`, confirming `W^X` loading, trap containment, and rollback work before marking the slot pending.
   - **Optional cryptographic attestation:** verifies an operator signature over the candidate binary bytes via `ssh-keygen -Y verify -n kervex-core-attestation`.
   - On pass, reloads state under the mutation lock, renames the bytes to `core-{a,b}-<generation>` for the standby slot and the new generation, syncs the slots directory, saves `pending_slot = Some(standby)` with the new record, removes the replaced standby record's file, and logs `PreflightPassed` + `CandidateStaged`. With nothing pending, `stage` takes no execution lease, so it may run while a supervisor runs; with a candidate pending it needs the lease and fails while a supervisor runs. On preflight failure, logs `PreflightFailed` and leaves `active_slot` untouched. Preflight runs outside the state lock and uses a private temporary HOME/TMPDIR.
3. **`launch` (Supervised Boot & Automatic Rollback)**:
   - Targets `pending_slot` if present, otherwise `active_slot`.
   - **Verified execution snapshot:** reads the record's slot path without following a final symlink, checks the bytes against `CoreSlotRecord.sha256`, and writes those exact bytes to an exclusively created read-only executable in a fresh private `0700` boot directory. It executes that copy, never re-resolving the slot for exec. If a pending candidate fails integrity verification, it is not executed: the supervisor clears pending, logs `BootRolledBack`, and relaunches a verified copy of active. With auto-recovery enabled, active digest mismatch can instead select a verified previously committed standby; if none exists, integrity failure is returned.
   - **Ready handshake:** uses OS randomness for an unpredictable per-boot token and private boot directory under state_dir; the ready file lives inside that directory. Boot resources are removed on normal exit and handled failure paths. The Core receives:
     - `KERVEX_TWIN_SLOT` (`A` or `B`)
     - `KERVEX_TWIN_GENERATION`
     - `KERVEX_TWIN_READY_FILE`
     - `KERVEX_TWIN_TOKEN`
     - `KERVEX_TWIN_STATE` (`<state_dir>`)
   - `kervex run` signals only after `TrustedCore` and `AgentLoopHost` initialization succeed, immediately before serving the REPL or `--once` instruction. Finite commands signal after argument admission and initialization, before potentially long qualification, verification, rewriting, evolution, upgrade, bundle or self-test work. Audit admits nonblank signer and complete attestation/replay options before verifying evidence. Evolution admits requested focus files and parses the selected ledger before snapshotting or beginning work. Upgrade checks the binary or source required by the ledger-selected mode before syncing or staging. Short probes/help may signal on successful completion. Readiness does not promise that a signature will verify, a patch will apply, or later work will succeed.
   - **Readiness-bound commit:** the exact token within `boot_timeout_ms` atomically promotes pending immediately (`active_slot = pending`, `pending_slot = None`, `total_promotions += 1`, `BootCommitted`), while the child may continue serving. It does not wait for the REPL lifetime to end. The now-active B can stage A, allowing repeated A→B→A handoffs without overwriting itself or saving stale manifests.
   - **Startup rollback:** any exit of a pending candidate before readiness (signal death, panic, clean or ordinary nonzero exit), an invalid token, or a readiness timeout rejects pending, logs `BootRolledBack`, and immediately relaunches verified active with the same arguments.
   - **Runtime policy:** after readiness, only deaths by a fault signal (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGTRAP`, `SIGABRT`) and exit101 (Rust panic exit) are crashes for `--auto-recover`; termination signals (`SIGTERM`, `SIGKILL`, `SIGINT`, `SIGHUP`, e.g. from an operator or the OOM killer) and other nonzero exits are returned without switching versions. Numeric exit139 is not proof of signal death. A later ordinary command error does not undo an already valid readiness commit. Exit75 remains the explicit handoff request, bounded by `--max-handoffs`. The committed active Core follows the same policy before readiness: a watchdog timeout, an invalid token, exit `0` without readiness, or a crash enters recovery, but an ordinary nonzero exit (or exit75 with nothing pending) is returned without switching versions, because that generation already reached readiness once and such an exit most likely comes from the environment or arguments. If the generation itself is broken, `kervex-supervisor rollback` flips to the committed standby.
   - **Supervisor errors are not child crashes:** only a digest mismatch, a confirmed absent slot file, a loader-format error (`ENOEXEC`, or Darwin `EBADARCH`/`EBADMACHO`), or a spawn failure whose verified script names a confirmed missing interpreter is attributed to the executable. Ambiguous `ENOENT`, `EACCES` (including `noexec` mounts), resource errors, and other open/read/spawn failures propagate without discarding or switching a slot. The existing watchdog and observed child failures are separate from I/O attribution; a missing token alone cannot tell the supervisor whether the child could not write its token. If readiness promotion is durable but its event append fails, the ready child stays supervised and the logging error is returned after exit, without inventing a rollback.
   - **Recovery target selection:** select a committed eligible standby once under the mutation lock; integrity failure without one returns the integrity error. For a crash with no eligible standby, restart the selected committed active record directly. A staged uncommitted pending record remains dormant during recovery instead of being implicitly launched by pending-first dispatch. Execution independently verifies the selected record's snapshot again.
   - **Bounded capture:** stdout/stderr capture uses nonblocking, capped drains; observing/rejecting a direct child's pre-ready exit never waits for inherited pipes to reach EOF in descendants. After readiness, interactive launches inherit stdio and block on the direct child's exit instead of polling. This is not a watchdog for post-ready service work.
   - **No post-ready liveness guarantee:** the watchdog covers startup only. A process that deadlocks after honestly declaring readiness is not timed out. Readiness is a cooperating Core's assertion, not an independent proof of future service correctness.
4. **`rollback` (Manual Rollback)**: With pending present, discards it and retains the current active slot, recording `BootRolledBack`. Without pending, verifies the previously committed standby digest, flips active back to it, and appends `ManualRollback`. A live supervisor lease must end before manual rollback/discard.

`twin_journal.jsonl` is an unauthenticated event log. `journal` returns its nonempty lines, not a verified sequence or hash chain; readers ignore a torn (unterminated) final line, cut on bytes, and decode each line on its own. Each append takes `journal.lock` and first truncates a torn final line, as `AuditJournal` does. Supervision never reads it. The Evolution Ledger replays it to prove which generation was active before each commit (`commit_parents`): a parent is recorded only when every event it depends on is present and consistent, so a lost commit line, a deleted journal or an unreadable line leaves the affected lineage unproven instead of guessing it. An unproven active generation is not admitted by the ledger; an unproven committed standby is just not adopted. Nothing authenticates the lines, so a same-UID writer can still forge a lineage. The optional audit command checks JSON syntax and current slot digests, not history authenticity/completeness. Both journals reject final symlink/hard-link and non-regular-file redirection before mutable append; AuditJournal also rejects a symlinked journal directory. Runtime repair validates and truncates the very same safely opened descriptor and appends through that descriptor, never reopening the validated pathname for truncation.

`AuditJournal` (`audit_journal.jsonl`) checks schema, digest formatting, and contiguous sequence allocation under an append lock. Runtime startup (`open`) and append validate all complete lines, truncate only a final unterminated segment, sync file/directory state, and report file/offset/discarded bytes to stderr. **Inspection (`reload`, audit, source-journal bundle export) is read-only:** no directory or lock-file creation, no writable open, and no repair; it reports an unterminated snapshot tail instead of modifying evidence. Complete corruption remains fatal and is reported as possible tampering. No new recovery event schema is introduced.

---

## CLI Reference

### Zero-Configuration Supervision (`kervex` & `kervex-supervisor start`)

For day-to-day usage, bare `kervex` (or `kervex start`) automatically locates `kervex-supervisor`, initializes `<home>/twin` if needed via `TwinSupervisor::open_or_init`, and launches with `--interactive`, `--follow-handoff`, and `--auto-recover` enabled. Exceptions:

- **One-shot (`kervex --once "<instruction>"`):** `kervex` adds `--no-follow-handoff --no-auto-recover`, so the supervisor never re-runs the command. If it staged a Core (`/evolve-core`, exit `75`), the candidate stays pending and boots on the next launch, where it is promoted on readiness or rolled back.
- **`--ephemeral`:** runs unsupervised with a temporary home; no Twin state is used.
- **`--sync-core`:** if the launcher binary differs from the active slot, stage it (with `self-test` preflight) before launching; without it the supervisor warns and runs the old active slot. Combining it with `--no-supervisor` or `--ephemeral` is a usage error.

The supervisor exports `KERVEX_TWIN_INSTALL_DIR` (its own directory) to the Core, which runs from a private boot copy; executable-relative lookups (`mukoz`, `kervex-supervisor`) use it.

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
# - `--follow-handoff`: on exit code 75, relaunch the newly staged standby Core with the same core-args
# - `--auto-recover`: catch post-boot Core crashes, roll back to the last-known-good slot, and restart
kervex-supervisor launch \
  --state-dir /tmp/kervex-twin \
  --boot-timeout-ms 5000 \
  [--interactive] \
  [--follow-handoff [--max-handoffs 4]] \
  [--auto-recover [--max-restarts 3]] \
  -- twin-status

# Discard pending if present; otherwise flip to the previously committed standby
kervex-supervisor rollback --state-dir /tmp/kervex-twin

# Inspect the unauthenticated Twin Core event log (not cryptographically verified)
kervex-supervisor journal --state-dir /tmp/kervex-twin --limit 20
```

### `kervex twin-status` (Core Introspection)

Inside a supervised Core process, `kervex twin-status` prints the active Twin Core metadata inherited from the Micro-Supervisor (`KERVEX_TWIN_SLOT`, `KERVEX_TWIN_GENERATION`, `KERVEX_TWIN_STATE`), or reports `unsupervised` when invoked directly outside `kervex-supervisor`.

The Core rejects inapplicable explicit options before it signals readiness. For example, `audit` replay settings require `--counterexample`, and `--counterexample` requires `--replay-store`. Import `--store`/`--mukoz` require explicit `--verify`; they do not enable verification on their own. `run-linked` requires every override name to identify a declared module and rejects duplicate overrides. The supervisor likewise rejects handoff/restart budgets for disabled modes and stage settings for disabled or incomplete preflight groups.

Readiness also requires the expected type of command input paths and of existing output directories. Both bundle commands admit `bundle_manifest.json`; import also admits its fixed `suite.toml` and `artifact.bin` before signaling. Commands that invoke `mukoz` resolve and check the verifier before signaling, then use that resolved pathname; the REPL's offline commands still work without an implicitly discovered verifier. A bad explicit verifier override is not treated as optional. Automatic backend selection hands the probed instance to `run` or applying `upgrade`, so its pinned absolute executable is used without a new search. Gate and audit attestation keep the admitted `ssh-keygen` path, and evolution and upgrade use the Cargo selected for source metadata throughout the operation. For a bare PAL executable name, relative or empty entries in the final child PATH are interpreted in the child's working directory; explicit paths with a slash remain relative to the caller. `doctor` resolves its verifier and emits readiness after path admission, before report-only scans. Bundle contents, verification and candidate preflight are work, not readiness checks. Ledger apply paths compare the same admitted revision again at final publication, including after candidate preflight. If it changed, the command preserves the other writer's ledger and reports failure; a candidate already staged may remain pending without a ledger snapshot.

An explicitly named import destination is checked for write confinement, protected Twin storage, and collisions without `--overwrite` before readiness, and checked again before writing. Upgrade, ledger-enabled evolution, and ledger selection changes compare the physical Twin home with the ledger binding (enable/disable use the ledger's binding as their target). For these commands, a pending child cannot signal readiness for a path that stages a candidate or writes ledger or slot data for its own Twin home: the supervisor's asynchronous commit could change the admitted generation. This refusal does not apply to `upgrade --dry-run` or other inspection and preview paths; a rebase preview may use private scratch but does not publish changes. Mutating paths recheck the admitted generation, binary digest, and expected ledger contents after the callback. A successful ledger initialization advances the expected digest to the exact bytes written; evolution can retry a failed preflight without re-admitting the plan or accepting another writer's changes. These checks do not make independent concurrent writers transactional.

`gate-check --fail-fast` sends `--fail-fast` to the verifier and reports a diagnostic verdict, not an admission decision. Evolution and upgrade require a direct `[package]` version key whose value is a single-line TOML string, then validate it with frozen Cargo metadata for the exact manifest before signaling readiness. Ambiguous or multiline constructs before or inside that stanza are rejected rather than interpreted as package metadata. An explicitly declared `0.0.0` is not an omitted version. Every upgrade requires an explicit `--new-source`, including preview and the binary fast path. An explicitly empty CLI path is invalid; use `.` to deliberately select the current directory.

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
    2. Source Boundary Guard (`validate_editable_path`) rejects forbidden paths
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
      |-- Post-init ready handshake    -> BootCommitted immediately (active = B)
      '-- Crash / Hang / Tamper        -> BootRolledBack + relaunches intact Slot A
```

### Safety Invariants

- **Direct Slash Command Bypass:** `/evolve-core <goal>` is handled directly in `AgentLoopHost::handle_slash_command`, completely bypassing the natural-language LLM planner/router. Even if a prior Core regression broke natural-language routing, an operator can still trigger self-repair directly.
- **Source Boundary Guard (`validate_editable_path`):** Structured patches may touch only existing `.rs` files under `src/` and `tests/` in the scratch snapshot. Protected paths (`FORBIDDEN_EXACT_PATHS` / `FORBIDDEN_PREFIXES` in `src/evolve.rs`):
   - `src/bin/kervex-supervisor.rs`, `src/twin.rs` (Layer 0.5 Micro-Supervisor & A/B state machine)
   - `src/evolve.rs` (the guard itself), `src/journal.rs` (hashing/journal/locks), `src/lib.rs` (module wiring), `src/paths.rs` (state-path discovery), `src/json.rs`, `src/toml.rs` (shared parsing)
   - The trust root: `src/core.rs`, `src/slot.rs`, `src/hostcall.rs`, `src/linked.rs`, `src/regression.rs`, `src/ledger.rs`, `src/upgrade.rs`, `src/overlay.rs`, `src/audit.rs`, `src/rewrite.rs`, `src/pal/**`, `src/gate/**`
   - `Cargo.toml`, `Cargo.lock`, `build.rs` (dependency manifests & build scripts)
   - `LICENSE`, `.gitignore`, `.git/**`, `.github/**`, `slots/**`, `crates/**`, `docs/**`
   - Absolute paths, `..` traversal, backslashes, or NUL bytes

   Editable sources are therefore `src/main.rs`, `src/loop_host.rs`, `src/extend.rs`, `src/agent/**`, and `tests/**`. The protected list does not cover everything the trust root depends on. `src/loop_host.rs` holds the linked admission policy (`ensure_linked_assembly`, `hot_swap_linked_module`: when a linked module set is sent to `mukoz` and mapped), and `src/agent/mod.rs` defines the agent interface types that `core.rs`, `rewrite.rs`, `upgrade.rs`, `evolve.rs` and `paths.rs` call. Both stay editable because Evolution Ledger entries change them. A Core evolution that weakens them is caught only by the candidate's own build and tests and by Twin Core preflight, handoff and rollback, not by the path guard.
   - Protected names are rejected case-insensitively; applying/restoring a patch additionally requires exact enumerated on-disk component spelling and a singly linked regular file, with no source symlink components. This prevents case-insensitive filesystem aliases from editing a protected file. Read/replace uses that same admitted descriptor.
   - `--file` focus paths use the same path policy and must name existing, readable UTF-8 workspace files included in the snapshot. Missing, excluded, and redirected paths are rejected before readiness; the prompt uses only the admitted relative paths in the stacked scratch tree.
- **Scratch guard:** Kervex manifests the scratch tree around every agent turn and every Cargo run (tests and build scripts) and refuses any change it did not make through a structured patch (only cwd-local `.kervex/` is excluded; a planted `target/` is refused like any other change), so the built tree is always the snapshot plus the applied patches.
- **Verification environment:** the shared Cargo runner uses a fresh private throwaway HOME, KERVEX_HOME, KERVEX_TWIN_STATE, and TMPDIR for each invocation, and sets CARGO_TARGET_DIR to `<scratch>.target`, a sibling of the scratch snapshot that agent turns do not get as their working directory, so the staged binary is built only from the guarded tree. A write-capable backend that writes outside its working directory by absolute path is not confined by this. It strips ambient Twin credentials, keeps explicitly resolved toolchain/cache access for offline Rust, and removes the temporary home on completion. Agent-written tests are still unsandboxed native code: absolute-path writes, same-UID access, and toolchain/cache modification are not prevented. This guard is a cooperating patch-policy check, not proof that a malicious candidate preserves every checker or readiness assertion. Building `--bin kervex` leaves the installed supervisor unchanged; host permissions must protect that binary independently.
- **Handoff Guard (`TWIN_HANDOFF_EXIT_CODE = 75`):** Follow a staged slot only when it differs from the process that just exited. Exit75 with no pending slot, or from an unready candidate whose own slot remains pending, is returned without relaunching that same candidate.

### Evolution CLI Reference

```sh
# Standalone Core self-evolution into standby Twin Core slot
kervex evolve-core \
  --source-dir . \
  --twin-state /tmp/kervex-twin \
  --work-dir /tmp/kervex-evolve-work \
  [--backend auto|codex|claude|agy] \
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
#   kervex(codex)> /evolve-core <goal>
```

---

## Core Evolution Ledger & Upstream Upgrades (`kervex evolutions` / `kervex upgrade`)

When a user customizes the Core via `/evolve-core` (with `<home>/evolutions/` configured), Kervex records each verified patch in a generation-bound **Evolution Ledger**:

- **`<home>/evolutions/ledger.json`**: one atomically replaced file containing the sequence counter, explicit UTF-8 Twin state directory, operator replay selections, and snapshots of baseline upstream version/source fingerprint (`compute_source_fingerprint`) and ordered entries for Twin's A/B generations. Snapshots no longer referenced by the A/B records are pruned on ledger writes; operator enable/disable intent is stored independently and survives commits and rollback.
- Entries (`evo-NNNN`) retain `goal`, `summary`, `focus_files`, exact `FileEdit` hunks, verification status, `status` (`active`, `absorbed_by_upstream`, `disabled`, `needs_rebase`), and `rebased_history`. Rebase can revise hunks, summaries, and status; records are not immutable. A successful stacked semantic repair is a single final ordered entry, so replay includes the repair exactly once.
- Reads select the snapshot matching the committed active Twin record's generation **and SHA-256**. Staging a candidate alone does not apply its ledger changes; failed or superseded candidates do not change the running generation's ledger view. Twin boot commit and rollback determine that view, independently of when a child exits.
- Verified absence of `ledger.json` means the store is unused. Unreadable metadata, unreadable contents, and non-regular manifests (including symlinks) are errors instead of an empty view.
- Before the first ledger-enabled stage, the old committed view and Twin binding are persisted. A committed generation the ledger did not stage (`kervex-supervisor stage`, `kervex --sync-core`, `evolve-core` without `--ledger`, or a stage interrupted before recording) is adopted with an unknown baseline, carrying as `needs_rebase` the entries of its nearest ancestor with a ledger snapshot in the committed lineage replayed from the Twin journal (never those of a rolled-back or uncommitted candidate): evolve refuses it and `kervex upgrade --new-source <checkout>` re-establishes the baseline by staging onto that view and recording a known baseline. A generation is adopted only if the journal proves its lineage. If it does not, an active generation makes admission fail (every ledger command, `kervex upgrade` included, until `kervex-supervisor rollback` returns to a generation with a provable view), while a committed standby simply stays unadopted and does not block the ledger. Pairing a ledger with another Twin home is rejected before staging, including during upgrade preview. Internal snapshot writes accept only the currently pending, uncommitted standby record, not arbitrary active-generation rewrites.
- This is ledger schema **4**, including applicability on the target baseline for entries omitted from a build. Schema 1–3 manifests and legacy separate `entries/evo-NNNN.json` files are not migrated or accepted automatically. Preserve an old ledger separately before adopting this format; do not discard it expecting an automatic conversion.

### Cumulative Evolution Stacking

Subsequent `/evolve-core` runs snapshot `source_dir` into an isolated scratch directory and **replay the committed generation's selected `active` ledger entries in order before invoking the synthesis agent**. Inspect entries with `kervex evolutions list` or `kervex evolutions show <id>`. `kervex evolutions disable|enable <id>` durably changes eligibility for a future evolve/upgrade; it does not rebuild or alter the running core or an already-staged candidate. An absorbed revision is never replayed or selected for upgrade, even if enabled. The choice remains available after rollback to a generation where that revision is applicable. The change affects the binary only after a subsequent successful build using that selection and Twin commit. Dependencies between later entries are not checked, so changing selection can cause replay conflicts.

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

Meanwhile, peripheral slots use a matching **Two-Layer Overlay** (`src/overlay.rs`): bundled `slots/` remains read-only (`SlotOrigin::Seed`). `--slots-dir` selects the seed, while run/slots/doctor/import use the default `<home>/slots/` user layer (run/extend/slots/import allow `--user-slots-dir`). Runtime-trap regression capture resolves the current catalog entry by slot ID, regardless of its directory name. A regression that changes the effective Seed suite materializes a Copy-on-Write copy in the user layer (`SlotOrigin::UserOverride` + `.kervex-origin.json`); an existing user entry receives the write directly. Rewrite-only work in work_dir/store does not copy or pin seed slots. CLI and REPL bundle imports install directly in the user layer: new IDs are `User`, and matching seed IDs are `UserOverride` by overlay precedence, without manufacturing seed CoW provenance. `kervex slots status` reports pending additions without applying them; `kervex slots sync` merges non-breaking upstream test additions while preserving private regressions and warning on changed contracts.

The writable root must be physically disjoint from **every** seed candidate: explicit selection, cwd, all executable-relative candidates and the compiled distribution. An earlier match does not make later candidates writable. Implicit discovery distinguishes the conventional home of a copied, supervised core from a regular executable-relative installation, even with a writable-layer override. A same-prefix packaged executable still present beside that supervised home keeps its seed protected. A copied core cannot reconstruct the original location of an absent or unconventionally named executable; supply the distribution explicitly in that layout. An invalid explicit seed is an error, not seed absence; genuinely seedless operation classifies slots as `User`.

Checks cover affected suite/origin and installation paths, not unrelated read-only symlinks. Both the resolved target and its physical parent must be within the writable layer for slot writes, outside all seed candidates and the entire identified Twin state directory. An import also cannot replace a subtree containing Twin state. A CoW copy uses an exclusively created, randomly named staging directory and publishes provenance together with the copy. Publication fsyncs the whole staged tree, renames it into place (replacing an existing entry is one atomic exchange, `renamex_np(RENAME_SWAP)` / `renameat2(RENAME_EXCHANGE)`, with no backup tree), then syncs the parent directory. A duplicate trap input in the effective suite does not materialize a Seed copy. Pending-value previews and actual suite appends use the same case-insensitive equality rule.

---

## Three-Layer Crash Containment

Twin Core completes Kervex's defense-in-depth containment stack so neither peripheral faults, Core panics, nor uncatchable Core crashes can leave the App Seed unresponsive:

| Layer | Mechanism | What It Catches | Recovery Action |
| :--- | :--- | :--- | :--- |
| **Layer 2 (Periphery)** | In-process `pal::trap::trap_run` (production dispatch; not an OS sandbox). `isolated_call` (Seatbelt / `SECCOMP_MODE_STRICT` worker) exists as a PAL primitive used by tests and `TrustedCore::dispatch_isolated` | Hardware faults (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGTRAP`) and watchdog timeouts inside native peripheral slots; not silent out-of-bounds writes | Atomic `SlotRegistry` rollback to an eligible older generation + monotonic `suite.toml` regression append (registered single-artifact slots; linked calls report the trap) |
| **Layer 1 (Core Turn)** | `AgentLoopHost::handle_line_guarded` (`catch_unwind` + recoverable read loop) | Unexpected Rust panics or `InvalidData`/`Interrupted` input errors during a REPL turn | Keeps session alive, prints `[RECOVERED PANIC]`, and exposes `last_panic` to the planner; self-repair requires the operator to run `/evolve-core` (natural language only suggests it) |
| **Layer 0.5 (Micro-Supervisor)** | `kervex-supervisor launch --auto-recover --max-restarts 3` (`supervise_loop`) | Deaths by fault signals (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGTRAP`, `SIGABRT`) and exit101 (Rust panic); termination signals and ordinary nonzero exits are not crashes. Also recovers active digest mismatch only when verified committed standby exists | Verifies standby slot SHA-256, flips active slot back (`RuntimeCrashRolledBack`), and restarts automatically (bounded by `--max-restarts`, or logs `RuntimeCrashRestarted` for a crash when no prior standby exists). No post-ready hang detection |
