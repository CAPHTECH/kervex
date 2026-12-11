# xiryu (犀龍) models of Kervex's core state machines

Formal models of four Kervex state machines and two arithmetic proofs, checked with
`xiryu` 0.3.2 (SAT + DRAT/LRAT kernel, CaDiCaL) and `xiryu-tt`. All models were derived
from the code at commit `0ddc499`; every state variable, action and guard carries a
`file:line` comment in the spec.

Results are proofs **about the models**. A model is an abstraction of the code. Each
section below lists what was abstracted away. VERIFIED here never means "the Rust code is
correct". It means "the code, as modelled, satisfies the property".

## Re-run

```sh
specs/xiryu/check.sh        # everything; 1.5 min on the last run, up to ~6 min cold (twin_terminates.xry took 288 s once)
```

Each item can also be run by hand from its directory:

| Item | Command (run in the item's directory) |
| --- | --- |
| Twin safety | `xiryu check twin_safety.xry` / `xiryu meta --depth 12 twin_safety.xry` |
| Twin no-brick (code) | `xiryu check twin_no_brick.xry` (expected VIOLATION) |
| Twin no-brick (assumed) | `xiryu check twin_no_brick_crash_only.xry` / `xiryu meta --depth 12 twin_no_brick_crash_only.xry` |
| Twin termination | `xiryu check twin_terminates.xry` |
| Twin `--once` replay | `xiryu check twin_once_replay.xry` (expected VIOLATION) |
| Linked | `xiryu check linked_admission.xry` / `xiryu meta --depth 8 linked_admission.xry` / `xiryu structure --checks determinism,coverage,scc linked_admission.xry` |
| Ledger | `xiryu check ledger_twin.xry` / `xiryu meta --depth 10 ledger_twin.xry` |
| Overlay | `xiryu check overlay_publish.xry` / `xiryu meta --depth 10 overlay_publish.xry` |
| Proofs | `xiryu prove chunking.xrytt` / `xiryu prove code_base.xrytt` |

`check.sh` exits nonzero if any `check` result differs from the expected one, if any
proof is not `VERIFIED (ALL THEOREMS QED)`, or if the set of surviving `meta` mutants
differs from the documented set below. Only two specs expect VIOLATION. Both are
intentional counterexample demonstrations: T-1 and T-2.

## Latest results (verbatim)

Output of `./check.sh` (2026-12-11, xiryu 0.3.2, macOS arm64; exit 0):

```text
twin/twin_safety.xry                     expected VERIFIED   got VERIFIED   [xiryu] Detail: INFINITE-STEP VERIFIED (k-Induction)
twin/twin_no_brick_crash_only.xry        expected VERIFIED   got VERIFIED   [xiryu] Detail: INFINITE-STEP VERIFIED (complete LTL, steps=24)
twin/twin_terminates.xry                 expected VERIFIED   got VERIFIED   [xiryu] Detail: INFINITE-STEP VERIFIED (complete LTL, steps=32)
twin/twin_no_brick.xry                   expected VIOLATION  got VIOLATION
twin/twin_once_replay.xry                expected VIOLATION  got VIOLATION
twin/twin_safety.xry                     meta base=VERIFIED caught=26 survivors=[core_exit_crash core_exit_handoff core_exit_other core_exit_term core_exit_zero dec_handoff_follow exit_sup judge_active judge_pending_rollback launch_active rec_restart start ]
twin/twin_no_brick_crash_only.xry        meta base=VERIFIED caught=39 survivors=[boot_ready ]
linked/linked_admission.xry              expected VERIFIED   got VERIFIED   [xiryu] Detail: INFINITE-STEP VERIFIED (k-Induction)
linked/linked_admission.xry              meta base=VERIFIED caught=11 survivors=[gate_run hs_unload ]
ledger/ledger_twin.xry                   expected VERIFIED   got VERIFIED   [xiryu] Detail: INFINITE-STEP VERIFIED (k-Induction)
ledger/ledger_twin.xry                   meta base=VERIFIED caught=17 survivors=[select_off_a select_off_b select_on_a select_on_b tw_commit_a tw_commit_b tw_discard ]
overlay/overlay_publish.xry              expected VERIFIED   got VERIFIED   [xiryu] Detail: INFINITE-STEP VERIFIED (k-Induction)
overlay/overlay_publish.xry              meta base=VERIFIED caught=8 survivors=[]
proofs/chunking.xrytt                    VERIFIED (ALL THEOREMS QED) (14 QED)
proofs/code_base.xrytt                   VERIFIED (ALL THEOREMS QED) (8 QED)
check.sh: all results as expected
```

Verbatim lines of the two intentional counterexamples:

```text
$ xiryu check twin_no_brick.xry
[xiryu] Result: VIOLATION
  ---> Step 24 equals Step 5: Steps 5..23 repeat forever (Liveness violated)
$ xiryu check twin_once_replay.xry   # mode bmc, steps 16
[xiryu] Result: VIOLATION
```

Linked structure:

```text
[structure] determinism: CONFLICTS/NON-DETERMINISM FOUND (1 non-deterministic, 21 conflict(s)) (actions=12, disjoint=44, confluent_overlap=1, conflicts=21)
[structure] coverage: COVERED (1-state DRAT-certified); deadlock search TRUNCATED at --max-states=50000 (0 deadlocks in explored prefix; incomplete)
[structure] scc: reachable_states=1 (TRUNCATED at --max-states=50000), partial_scc_count=1, deadlocks_in_prefix=0 (incomplete)
[structure] Result: PASS
```

## 1. Twin Core A/B lifecycle — `twin/`

**Files**
- `twin_model.xry` holds the shared transition system.
- `twin_init.xry` is `TwinSupervisor::init` (twin.rs:659-716).
- `twin_live_init.xry` gives the liveness start states.
- The property files are listed in the table below.

**Sources**
- src/twin.rs: `stage_candidate` 783-937, `commit_ready` 980-1011, `supervise_launch_inner` 1013-1100, `supervise_loop` 1118-1212, `recover_after_runtime_crash` 1214-1286, `manual_rollback` 1321-1371, `rollback_and_launch_active` 1373-1421, `run_monitored_child_at_spawn` 1433-1610, `is_crash` 1655-1666, `load_twin_state` admission 2019-2055.
- src/bin/kervex-supervisor.rs: `start` defaults 97-100, 162; `--sync-core` 173-207; `launch` 444-509.
- src/main.rs: readiness 58-65, 131-133, and `cmd_run` after `AgentLoopHost::new`.

| Property | Spec | Result |
| --- | --- | --- |
| S1 the active slot always holds a committed record | twin_safety | VERIFIED, infinite-step (k-induction) |
| S2 pending ≠ active, and a pending record is never committed | twin_safety | VERIFIED, infinite-step |
| S3 a candidate that never signalled readiness is never committed, so never active (`vch_*` = installed by `init` or observed ready) | twin_safety | VERIFIED, infinite-step |
| S4 a termination-signal exit never changes the active slot | twin_safety | VERIFIED, infinite-step |
| S5 a Core that reached readiness runs digest-verified bytes (twin.rs:1444) | twin_safety | VERIFIED, infinite-step |
| S6 the `--once` command never runs after a followed handoff | twin_safety | VERIFIED, infinite-step |
| S7 decision consistency (only crash/FallbackFailed/DigestMismatch recover; budgets respected) | twin_safety | VERIFIED, infinite-step |
| L1 no brick loop: with a committed, healthy, intact slot, every supervisor invocation reaches readiness | twin_no_brick | **VIOLATION** (real gap T-1) |
| L1' the same, assuming an unhealthy Core never exits with an ordinary nonzero code before readiness | twin_no_brick_crash_only | VERIFIED, complete LTL, steps=24 |
| L2 handoffs and restarts are bounded: every invocation terminates (fairness: a running Core eventually exits) | twin_terminates | VERIFIED, complete LTL, steps=32 |
| P `--once` command runs twice in one invocation | twin_once_replay | VIOLATION, bounded BMC (reachability probe, observation T-2) |

**Meta.** `twin_safety`: 26 mutants caught, 12 WARN. Every WARN loosens a control-flow guard to `true`: start, exit_sup, launch_active, judge_pending_rollback, judge_active, core_exit_zero, core_exit_handoff, core_exit_other, core_exit_crash, core_exit_term, dec_handoff_follow, rec_restart. Such a mutant only adds behaviour that the safety invariants do not forbid. The liveness spec `twin_no_brick_crash_only` catches all 12 (39 caught). Its only survivor is `boot_ready` → `true`, which only adds readiness and is caught by `twin_safety`. Every mutant is therefore caught by at least one spec.

**Abstractions and assumptions**
- Budgets are max_handoffs = max_restarts = 2 (code default 4 / 3). The loop structure is unchanged.
- Binaries are reduced to two ghost bits:
  - `ok_*`: the bytes match the recorded sha256;
  - `good_*`: the binary always becomes ready and never crashes.
- An unhealthy Core may, before readiness:
  - crash (exit 101 or a fault signal);
  - exit 0 (FallbackFailed);
  - or, when `ord_early`, exit with another nonzero code such as 1, 2 or 75.
  `env_term` enables TERM/KILL/INT/HUP. The boot watchdog and bad readiness token (FallbackFailed) are merged into `boot_ffail`.
- Readiness and commit are one atomic step. A crash between `commit_ready` writing state and the Core continuing is not modelled.
- Operator actions happen only while no supervisor runs. While a supervisor runs, they are refused by the execution lease (twin.rs:882-892, 1123, 1321+). Covered operator actions: `stage`, `rollback` (discard/flip) and on-disk tampering. A Core staging its own successor while running is modelled (`core_stage_*`).
- The liveness specs check one supervisor invocation from *every* persisted state that satisfies S1-S3, with operator actions disabled. Because the start state is arbitrary, "every invocation reaches readiness" rules out a brick loop across restarts.

### Counterexample T-1 (real code): an ordinary nonzero exit before readiness is never recovered

The trace from `twin_no_brick.xry` runs as follows:
- Both slots are committed. Active A is unhealthy; B is healthy and intact.
- A boots and exits 75 before readiness (`ord_early`).
- `pending == none`, so the handoff is not followed and the invocation ends at `done` without ever reaching readiness.
- The state is unchanged, so every later invocation repeats this.

The same happens with exit 1. Code path:
1. An `AgentLoopHost` initialisation failure exits 1 before `signal_twin_ready` (src/main.rs `cmd_run`; readiness is signalled only after `AgentLoopHost::new` succeeds).
2. `run_monitored_child_at_spawn` returns `Ok(ready=false, exit_code=1)`. Only a *successful* exit without readiness becomes `FallbackFailed` (twin.rs:1597-1602).
3. The active branch wraps it as `ActiveRan{exit_code: 1}` (twin.rs:1089-1098).
4. In `supervise_loop`, `is_crash(1)` is false (twin.rs:1655-1666), so the loop returns at twin.rs:1183 without `recover_after_runtime_crash`.

The committed, healthy standby is never tried, and every supervisor start repeats this. (A SIGKILL from the OOM killer before readiness behaves the same way, by design, see twin.rs:1653-1654.)

How B becomes the unhealthy active slot naturally:
- It is promoted on readiness, which can come from the `twin-status` probe after a `--once` handoff (twin.rs:1164-1166, main.rs:131-133).
- It then fails initialisation on a later start, for example because of a config or state mismatch.

Suggested regression test:
1. Stage and promote slot B (ready).
2. Make B's binary exit 1 without signalling readiness on its next boot, keeping A committed with a matching digest.
3. Run `supervise_loop` with `auto_recover: true`.
4. Expect a rollback to A and a launch of A. The current behaviour is `ActiveRan{exit_code: 1}` with `active_slot == B`.

The twin.rs:1109-1110 doc comment lists only crash, exit101 and watchdog as recovery triggers. It is therefore consistent with the code, but not with the "no brick loop" goal.

### Observation T-2 (design question): crash recovery replays `--once`

A followed handoff replaces `--once` arguments with the `twin-status` probe (twin.rs:1164-1166). Crash and FallbackFailed recovery relaunch with the *same* arguments (twin.rs:1172-1180, 1185-1209). `twin_once_replay.xry` reaches `once_runs == 2`:
- the Core becomes ready and runs the one-shot command;
- it crashes;
- it is restarted and runs the command again.

Whether a non-idempotent `--once` command may run twice is a product decision. Suggested test: a `--once` Core that panics (exit 101) after readiness, under `supervise_loop` with auto_recover. Assert how often the command ran.

## 2. Linked slot admission and hot-swap — `linked/linked_admission.xry`

**Sources**
- src/loop_host.rs: `hot_swap_linked_module` 989-1009, `ensure_linked_assembly` 1787-1802, `load_linked_assembly` 1806-1826, unload at 1005-1007 and 1703.
- src/linked.rs: `load` 378-554 (digest check 517-524), `hot_swap_module` 562-614, `entry_addr` 705-706.
- src/gate/mod.rs: `verify_candidate` 902-1000 (ACCEPT only 911-917).

| Property | Result |
| --- | --- |
| L1 an executable assembly is always a module set mukoz accepted (ACCEPT_WITHIN_SCOPE) | VERIFIED, infinite-step (k-induction) |
| L1' every dispatch that ran executed an accepted set; a REJECT/HOLD set never executes | VERIFIED, infinite-step |
| L2 a failed hot-swap leaves the old verified set or a non-executable assembly | VERIFIED, infinite-step |
| L3 the host never keeps a failed (non-executable) assembly loaded | VERIFIED, infinite-step |

**Meta**: 2 WARN, all other mutants caught.
- `gate_run` guard → true: a gate run in the middle of a swap is harmless, because the report is consumed before `free`.
- `hs_unload` guard → true: unloading at any time is the fail-safe direction.

**Structure**: `Result: PASS`, but the state exploration is incomplete (truncated; see the verbatim lines above), so deadlock-freedom is not established. The determinism CONFLICTs are intended nondeterminism, e.g. `unload` vs `call`.

**Abstractions**
- One slot, two modules, two possible contents each.
- mukoz's verdict per set is a trusted constant (`assume`: ACCEPT ⇒ the set is accepted).
- The composite digest is the content pair, i.e. no hash collisions.
- The host is single-threaded, so no dispatch runs inside a swap.

## 3. Evolution ledger vs Twin generations — `ledger/ledger_twin.xry`

**Sources**
- src/ledger.rs: `EvolutionStatus` 29-39, `AdmittedLedger::entries` 199-206, `validate_evolve_baseline` 212-223, `prepare_stage` 263-280, `admit` 311-344, `set_status_with_ready` 449-478, `stage_snapshot` 481-552, `write_state` 575-652, `effective_status` 677-683, `selected` 686-693, `adopt` 710-734, `snapshot_for` 736-740.
- src/upgrade.rs: 330, 361-372, 382-421, 438-547, 571-630.
- src/evolve.rs: 678-735, 922-990.

| Property | Result |
| --- | --- |
| P1 once bound, every admission of the committed active generation yields a view of exactly that record: the persisted snapshot if one exists, otherwise an adopted view (also for generations staged outside the ledger) | VERIFIED, infinite-step (k-induction) |
| P2 an AbsorbedByUpstream entry is never replayed (evolve or upgrade) | VERIFIED, infinite-step |
| P3 a NeedsRebase entry becomes Active again only through `kervex upgrade` | VERIFIED, infinite-step |
| P4 evolve never builds on an adopted (unknown-baseline) view | VERIFIED, infinite-step |
| P5 an unused ("") baseline carries no entries | VERIFIED, infinite-step |

**Meta**: 7 WARN.
- `tw_commit_a/b` and `tw_discard` guards → true: the Twin guards are proved by the Twin model, and here they do not affect ledger properties.
- `select_on/off_*` guards → true: selection changes only the selection map.

**Structure**: 5948 reachable states, 0 deadlocks, one trap SCC (the bound-ledger operating region; `bound` never reverts).

**Abstractions**
- One tracked entry `e`.
- Snapshots of overwritten records are not tracked. They only feed `adopt`, whose resulting status for `e` is over-approximated as any non-Active status.
- Entries created by an AI rebase are modelled as Active or Absorbed.

**Observation L-1** (design question, not a confirmed bug). `adopt` copies entries from the snapshot with the highest *generation* (ledger.rs:714-718). After `write_state`, that can be the snapshot of a staged candidate that was rolled back and is still recorded in the standby slot. Its entries then appear as `needs_rebase` in the view of the adopted generation even though that generation never contained them. The doc comment at ledger.rs:706-709 says "newest known entries". It does not say "entries of the generation this one was built from". Suggested test:
1. Stage g(n+1) via the ledger, then roll it back.
2. Stage g(n+2) with `kervex-supervisor stage` and commit it.
3. Check that the adopted view does not contain entries added only in g(n+1).

## 4. Overlay install crash-safety — `overlay/overlay_publish.xry`

**Sources**
- src/overlay.rs: `install_staged_dir` 547-555, `publish_dir` 564-578, `sync_tree` 580-590, `exchange_paths` 593-622, CoW 177-247.
- Callers: audit.rs:731-817, extend.rs:686-724.
- Discovery skips dot-directories: loop_host.rs:186-193.

| Property | Result |
| --- | --- |
| O1 after a crash at any step and restart, a replaced slot is the old or the new tree, never missing | VERIFIED, infinite-step (k-induction) |
| O2 a published new tree is never torn (its data is fsynced before it becomes visible) | VERIFIED, infinite-step |
| O3 a fresh install is absent or the complete new tree | VERIFIED, infinite-step |

**Meta**: all mutants caught (exit 0). This includes removing the `sync_tree` step.

**Structure**: `Result: PASS`. The trap SCCs are crash/restart repeated forever after recovery, which is expected.

**File-system assumptions** (not provable here)
- Data and directory entries are durable only after fsync (Rust `sync_all`).
- `rename`, `renameat2(RENAME_EXCHANGE)` and `renamex_np(RENAME_SWAP)` are atomic.
- A crash before the parent fsync persists either the pre-rename or the post-rename namespace, never a mix.
- "Never mixed" rests on that atomicity: the model has no per-file states inside a published tree.

Out of scope: `inspect_user_slot` (loop_host.rs:349-432) rewrites the user suite and the origin JSON in two separate atomic writes. A crash between them leaves them inconsistent until the next sync, which appears to self-heal; this was not modelled.

## 5. Proof: sanitizer chunking — `proofs/chunking.xrytt` (loop_host.rs:950-966)

**Theorems**
- `chunks_sum`: `∀ c' f r, r ≤ f → run (S c') f r = r`, and `chunks_sum_n`: `∀ c' n, run (S c') n n = n`. With chunk_len ≥ 1, the chunk lengths sum to n.
- `chunk_le_len`: `∀ a b, min a b ≤ a`. Every chunk is ≤ chunk_len.

All definitions are QED, over unbounded Nat. `run` uses fuel only to make the recursion structural, and fuel = n always suffices.

**Code-level answers**
- `chunk_len = 0` cannot occur. `contract_min_max_len` (loop_host.rs:3004-3011) maps every `max_len` to `parse::<usize>().ok().filter(|&n| n > 0)` and takes `.min()?` over `Option`. Because `None < Some`, a single zero, unparsable or missing `max_len` yields `None`, and `sanitize_via_slot` returns `None` (no slot path, fail closed). So `pre.chunks(chunk_len)` (which panics on 0) is unreachable with 0.
- `&out_buf[..chunk.len()]`-style use is in bounds because each chunk is ≤ chunk_len = `out_buf.len()`.
- Inputs longer than `dispatch_out_cap` are rejected first (loop_host.rs:956).
- The sums never exceed n, so no usize overflow is possible.
- Observation, not a bug: `out_buf = vec![0u8; chunk_len]` sizes the buffer from the contract's `max_len` rather than `min(chunk_len, pre.len())`. A very large declared `max_len` therefore allocates that much on every call, and an absurd value aborts on allocation failure.

## 6. Proof: linked code-base allocation — `proofs/code_base.xrytt` (loop_host.rs:1818-1821)

**Theorem.** `code_base_disjoint`: `∀ b i d size k`, with stride S = size + k (so size ≤ S),

    b + (i + 1 + d)·S = (b + i·S + size) + (k + d·S)

So the end of assembly i is ≤ the base of every later assembly j > i: the regions never overlap. QED over unbounded Nat.

**Code-level answers**
- **size ≤ 16 MiB is enforced.** The limit comes from the module count, the module size and the stride:
  - An assembly has 1..=16 modules (`MAX_LINK_MODULES`, linked.rs:19, checked 390-400).
  - Module k is placed at `code_base + k·MODULE_STRIDE` (1 MiB, linked.rs:21, 492).
  - Each module is ≤ `MAX_MODULE_BYTES` = 1 MiB on load (475-481) and on hot-swap (575-579).
  - The span is therefore ≤ 16 MiB = `0x0100_0000`, the stride used at loop_host.rs:1820.
  - Regions are page-rounded with no guard pages, so adjacent assemblies may touch. They do not overlap.
- **Bases are stable per slot.** `linked_code_bases` entries are never removed (`entry().or_insert`), so a reloaded slot keeps its base. A fresh slot always gets index `len()`, which no earlier slot holds.
- **The import table is placed independently.** Its placement is checked against `min_fixed_addr`, page alignment and *this* assembly's code range (linked.rs:405-436), but not against other assemblies' code ranges or other import tables. Shipped manifests use distinct addresses: on x86_64 `slots/tty_char_width` 0xe0000, `slots/tty_line_editor` 0xd0000, and `slots/linked_pipeline` the default 0xf0000; on aarch64 0x80_000e_0000, 0x80_000d_0000 and 0x80_000f_0000. Each lies below its platform's `DEFAULT_CODE_BASE` (0x10_0000 / 0x80_0010_0000), so they cannot overlap any code region. A collision would fail closed: Linux mappings use `MAP_FIXED_NOREPLACE` (pal/linux_x86_64.rs:251, 416) and macOS uses `VM_FLAGS_FIXED`, so `FixedPlacementFailed` is returned rather than clobbering a mapping. Non-overlap with other import tables is a convention, not an invariant.
- **Overflow (not covered by the Nat proof).** `default_code_base + len * 0x0100_0000` uses unchecked usize `+`/`*`: it panics in debug and wraps in release.
  - It would need about 2^40 distinct linked slots, so it is unreachable in practice: the user address space is exhausted at about 2^23 slots on a 47-bit Linux VA, and `mmap` then fails closed.
  - A wrapped base would still be rejected by `AddressBelowMin` or `NOREPLACE`.
  - Inside `load`, `modules_end` uses `checked_add` (linked.rs:426-428). The per-module `code_base + idx·STRIDE` (linked.rs:492) is unchecked but bounded by that checked end.

## Documentation vs code inconsistencies

- twin.rs:1105-1110: the `supervise_loop` doc matches the code (it lists only crash, exit101 and watchdog as recovery triggers).
- README.md:81 ("a broken candidate Core can never brick Kervex") and docs/ROADMAP.md:96 hold for a candidate that fails *before its first readiness*. They do not hold for a Core that signalled readiness once (it is committed then), for example only through the `twin-status` probe after a `--once` handoff, and later exits with an ordinary nonzero code before readiness on every start. Every start then ends with that exit code and the committed standby is never tried (T-1).
- ledger.rs:706-709 ("newest known entries"): see L-1. The code takes the highest generation, which may be a rolled-back candidate.
