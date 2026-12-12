# xiryu (犀龍) models of Kervex's core state machines

Formal models of four Kervex state machines and two arithmetic proofs, checked with
`xiryu` 0.3.2 (SAT + DRAT/LRAT kernel, CaDiCaL) and `xiryu-tt`. The models include the
L-1 fix (journal-lineage adoption in src/ledger.rs and `TwinSupervisor::commit_parents` in
src/twin.rs). Every state variable, action and guard carries a `file:line` comment in the
spec; line references are to the current tree and are kept in step with the code.

Results are proofs **about the models**. A model is an abstraction of the code. Each
section below lists what was abstracted away. VERIFIED here never means "the Rust code is
correct". It means "the code, as modelled, satisfies the property".

## Re-run

```sh
specs/xiryu/check.sh        # everything; 67 s on the last run (twin_terminates.xry dominates and has taken up to ~5 min)
```

Prerequisites: `xiryu` 0.3.2 or later on `PATH`, and CaDiCaL (`cadical` on `PATH` or `$XIRYU_CADICAL`).

Each item can also be run by hand from its directory:

| Item | Command (run in the item's directory) |
| --- | --- |
| Twin safety | `xiryu check twin_safety.xry` / `xiryu meta --depth 12 twin_safety.xry` |
| Twin no-brick (assumption CRASH_ONLY) | `xiryu check twin_no_brick_crash_only.xry` / `xiryu meta --depth 12 twin_no_brick_crash_only.xry` |
| Twin no-brick without CRASH_ONLY | `xiryu check twin_no_brick.xry` (expected VIOLATION, limitation T-1) |
| Twin termination | `xiryu check twin_terminates.xry` |
| Linked | `xiryu check linked_admission.xry` / `xiryu meta --depth 8 linked_admission.xry` / `xiryu structure --checks determinism,coverage,scc linked_admission.xry` |
| Ledger | `xiryu check ledger_twin.xry` / `xiryu meta --depth 10 ledger_twin.xry` / `xiryu structure --checks coverage,scc ledger_twin.xry` |
| Overlay | `xiryu check overlay_publish.xry` / `xiryu meta --depth 10 overlay_publish.xry` |
| Proofs | `xiryu prove chunking.xrytt` / `xiryu prove code_base.xrytt` |

`check.sh` exits nonzero if any `check` result differs from the expected one, if any
proof is not `VERIFIED (ALL THEOREMS QED)`, or if the set of surviving `meta` mutants
differs from the documented set below. Only `twin_no_brick.xry` expects VIOLATION. It
documents limitation T-1 and shows that assumption CRASH_ONLY is needed.

## Latest results (verbatim)

Output of `./check.sh` (2026-12-11, xiryu 0.3.2, macOS arm64; exit 0):

```text
twin/twin_safety.xry                     expected VERIFIED   got VERIFIED   [xiryu] Detail: INFINITE-STEP VERIFIED (k-Induction)
twin/twin_no_brick_crash_only.xry        expected VERIFIED   got VERIFIED   [xiryu] Detail: INFINITE-STEP VERIFIED (complete LTL, steps=24)
twin/twin_terminates.xry                 expected VERIFIED   got VERIFIED   [xiryu] Detail: INFINITE-STEP VERIFIED (complete LTL, steps=32)
twin/twin_no_brick.xry                   expected VIOLATION  got VIOLATION
twin/twin_safety.xry                     meta base=VERIFIED caught=30 survivors=[core_exit_crash core_exit_handoff core_exit_other core_exit_term core_exit_zero exit_sup judge_active start ]
twin/twin_no_brick_crash_only.xry        meta base=VERIFIED caught=40 survivors=[boot_ready ]
linked/linked_admission.xry              expected VERIFIED   got VERIFIED   [xiryu] Detail: INFINITE-STEP VERIFIED (k-Induction)
linked/linked_admission.xry              meta base=VERIFIED caught=13 survivors=[gate_run hs_unload ]
ledger/ledger_twin.xry                   expected VERIFIED   got VERIFIED   [xiryu] Detail: INFINITE-STEP VERIFIED (k-Induction)
ledger/ledger_twin.xry                   meta base=VERIFIED caught=21 survivors=[tw_commit_a tw_commit_b tw_discard ]
overlay/overlay_publish.xry              expected VERIFIED   got VERIFIED   [xiryu] Detail: INFINITE-STEP VERIFIED (k-Induction)
overlay/overlay_publish.xry              meta base=VERIFIED caught=8 survivors=[]
proofs/chunking.xrytt                    VERIFIED (ALL THEOREMS QED) (14 QED)
proofs/code_base.xrytt                   VERIFIED (ALL THEOREMS QED) (8 QED)
check.sh: all results as expected
```

Verbatim lines of the intentional counterexample:

```text
$ xiryu check twin_no_brick.xry
[xiryu] Result: VIOLATION
  [LOOP START] Step 5: active==a, pending==none, rec_a==committed, rec_b==committed, ok_a, ok_b, good_b, vch_a, vch_b, ord_early, pc==done, cur==a, ex==handoff, ...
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
- `twin_init.xry` is `TwinSupervisor::init` (twin.rs:660-717).
- `twin_live_init.xry` gives the liveness start states.
- The property files are listed in the table below.

**Sources**
- src/twin.rs: `stage_candidate` 840-1002, `commit_ready` 1045-1076, `supervise_launch_inner` 1078-1165, `supervise_loop` 1183-1272, `recover_after_runtime_crash` 1274-1346, `manual_rollback` 1381-1431, `rollback_and_launch_active` 1433-1481, `run_monitored_child_at_spawn` 1493-1670, `is_crash` 1715-1726, `load_twin_state` admission 2084-2122.
- src/bin/kervex-supervisor.rs: `start` defaults 97-100, 162; `--no-follow-handoff` / `--no-auto-recover` 128-129; `--sync-core` 173-207; `launch` 444-509.
- src/main.rs: readiness 58-66 and 131-133; one-shot supervisor flags in `supervisor_command` 1109-1130; `cmd_run` signals readiness after `AgentLoopHost::new` (1617-1619).

| Property | Spec | Result |
| --- | --- | --- |
| S1 the active slot always holds a committed record | twin_safety | VERIFIED, infinite-step (k-induction) |
| S2 pending ≠ active, and a pending record is never committed | twin_safety | VERIFIED, infinite-step |
| S3 a candidate that never signalled readiness is never committed, so never active (`vch_*` = installed by `init` or observed ready) | twin_safety | VERIFIED, infinite-step |
| S4 a termination-signal exit never changes the active slot | twin_safety | VERIFIED, infinite-step |
| S5 a Core that reached readiness runs digest-verified bytes (twin.rs:1504) | twin_safety | VERIFIED, infinite-step |
| S6 a one-shot run (`kervex --once`) neither follows a handoff nor auto-recovers | twin_safety | VERIFIED, infinite-step |
| S7 decision consistency (only crash/FallbackFailed/DigestMismatch recover; with recovery and handoff following on, budgets are used up before the loop ends) | twin_safety | VERIFIED, infinite-step |
| S8 a one-shot command runs at most once per supervisor invocation (former probe T-2) | twin_safety | VERIFIED, infinite-step |
| L1 no brick loop: with a committed, healthy, intact slot, every default invocation reaches readiness | twin_no_brick | VIOLATION (limitation T-1, by design) |
| L1' the same under assumption CRASH_ONLY | twin_no_brick_crash_only | VERIFIED, complete LTL, steps=24 |
| L2 handoffs and restarts are bounded: every invocation, one-shot or not, terminates (fairness: a running Core eventually exits) | twin_terminates | VERIFIED, complete LTL, steps=32 |

**Meta.** `twin_safety`: 30 mutants caught, 8 WARN. Every WARN loosens a control-flow guard to `true`: start, exit_sup, judge_active, core_exit_zero, core_exit_handoff, core_exit_other, core_exit_crash, core_exit_term. Such a mutant only adds behaviour that the safety invariants do not forbid. The liveness spec `twin_no_brick_crash_only` catches all 8 (40 caught). Its only survivor is `boot_ready` → `true`, which only adds readiness and is caught by `twin_safety`. Every mutant is therefore caught by at least one spec. Deleting `assume not once` from `twin_no_brick_crash_only` is caught too, so the one-shot scope is needed.

**Abstractions and assumptions**
- Budgets are max_handoffs = max_restarts = 2 (code default 4 / 3). The loop structure is unchanged.
- `once` is a one-shot run as `kervex --once` starts it: `--no-follow-handoff --no-auto-recover` (main.rs:1125-1127). Starting `kervex-supervisor start -- run --once ...` by hand with the default flags is not a one-shot run in this model. It follows handoffs and recovers with the same arguments, so its command can run again (the `supervise_loop` doc, twin.rs:1172-1173, asks such callers to disable both).
- Binaries are reduced to two ghost bits:
  - `ok_*`: the bytes match the recorded sha256;
  - `good_*`: the binary always becomes ready and never crashes.
- An unhealthy Core may, before readiness:
  - crash (exit 101 or a fault signal);
  - exit 0 (FallbackFailed);
  - or, when `ord_early`, exit with another nonzero code such as 1, 2 or 75.
  `env_term` enables TERM/KILL/INT/HUP. The boot watchdog and bad readiness token (FallbackFailed) are merged into `boot_ffail`.
- Readiness and commit are one atomic step. A crash between `commit_ready` writing state and the Core continuing is not modelled.
- Operator `rollback`, and operator `stage` while a candidate is pending, are refused while a supervisor runs: both need the execution lease (twin.rs:939-949, 1188, 1381+). Operator `stage` with nothing pending takes no lease, so it can run during any phase of a supervisor invocation. The model covers it only while the Core runs, where it is the same step as `core_stage_*`; an operator stage during launch, boot, judge, decide or recover is not modelled, nor is on-disk tampering while a supervisor runs. Covered operator actions while no supervisor runs: `stage`, `rollback` (discard/flip) and on-disk tampering. A stage never publishes a record whose bytes are not yet in place (twin.rs:964-981), so a launch that reads state without `state.lock` sees the old record or the new one with its bytes.
- The liveness specs check one supervisor invocation from *every* persisted state that satisfies S1-S3, with operator actions disabled. Because the start state is arbitrary, "every invocation reaches readiness" rules out a brick loop across restarts. The no-brick specs cover default invocations only (`assume not once`).

### T-1 (limitation by design): an ordinary nonzero exit of the committed active Core before readiness is not recovered

`twin_no_brick.xry` shows the limitation:
- Both slots are committed. Active A is unhealthy; B is healthy and intact.
- A boots and exits 75 (or 1, 2, ...) before readiness (`ord_early`).
- `pending == none`, so no handoff is followed. `is_crash` is false (twin.rs:1715-1726), so the loop returns at twin.rs:1243 without recovery. The invocation ends without readiness.
- The state is unchanged, so every later invocation repeats this until the operator acts.

Code path for exit 1: `AgentLoopHost` initialisation fails before `signal_twin_ready_if_supervised` (main.rs:1678-1681). `run_monitored_child_at_spawn` returns `Ok(ready=false, exit_code=1)`; only a *successful* exit without readiness becomes `FallbackFailed` (twin.rs:1657-1662). The active branch wraps it as `ActiveRan{exit_code: 1}` (twin.rs:1154-1163).

**Decision.** This is intended. A generation is committed only after a real run reached readiness, so an ordinary nonzero exit of the committed active Core before readiness most likely comes from the environment or the arguments. An automatic, durable rollback would downgrade a healthy generation. Termination signals are treated the same way. Recovery is operator-driven: `kervex-supervisor rollback` flips to the verified committed standby. The liveness property is therefore proved under the named assumption **CRASH_ONLY** (`init not ord_early` in `twin_no_brick_crash_only.xry`): before readiness, a Core whose generation is broken only crashes, hangs, writes a bad token or exits 0. `twin_no_brick.xry` stays as the counterexample showing that the assumption is needed. README.md and docs/TWIN_CORE.md state the limitation and the remedy.

**Related path (reported, unchanged): exit 0 without readiness.** It is `FallbackFailed` (twin.rs:1657-1662) and enters recovery, which may durably flip to the committed standby (twin.rs:1289-1324). A Kervex Core signals readiness before every successful exit (main.rs:131-133, 1617-1619) but ignores a failed token write (`let _ = atomic_write(...)`, main.rs:58-66). A healthy generation that cannot write its token, for example because the disk is full, therefore exits 0 without readiness and is rolled back durably for a reason outside the binary. The boot watchdog on a slow host behaves the same way. docs/TWIN_CORE.md already notes that a missing token cannot tell the supervisor whether the child could not write it. This is the opposite trade-off to T-1, but no model result depends on it, and it was not changed.

### T-2 (resolved): crash recovery replayed `--once`

At `0ddc499`, crash and FallbackFailed recovery relaunched a one-shot run with the same arguments, so a command could run twice (`once_runs == 2` was reachable in `twin_once_replay.xry`, bmc 16). Since `0eb1631`, `kervex --once` starts the supervisor with `--no-follow-handoff --no-auto-recover`, and the `twin-status` handoff probe was removed. The probe now gives `VERIFIED UP TO 16 STEPS (BMC)` and has become property S8 of `twin_safety.xry` (infinite-step), with S6 stating that one-shot runs neither follow a handoff nor recover.

## 2. Linked slot admission and hot-swap — `linked/linked_admission.xry`

**Sources**
- src/loop_host.rs: `hot_swap_linked_module` 961-980, `ensure_linked_assembly` 1774-1787, `mapped_linked` / `unmap_linked_except` 1789-1809, `load_linked_assembly` 1813-1831, unload at 976-978, 1690, 1800 and 1806-1809.
- src/linked.rs: `check_verified` 158-188 (admission, host target, module bases, composite digest, entry symbol), `load_verified` 429-592, `unmap` 596-603, `ensure_mapped` 613-622, `hot_swap_module` 631-691 (contract/binding pin 665-673), `entry_addr` 789-809.
- src/gate/mod.rs: `verify_candidate` 1008-1186 (ACCEPT only 1017-1023).

| Property | Result |
| --- | --- |
| L1 an executable assembly is always a module set mukoz accepted (ACCEPT_WITHIN_SCOPE) | VERIFIED, infinite-step (k-induction) |
| L1' every dispatch that ran executed an accepted set; a REJECT/HOLD set never executes | VERIFIED, infinite-step |
| L2 a failed hot-swap leaves the old verified set or a non-executable assembly | VERIFIED, infinite-step |
| L3 the host never keeps a failed (non-executable) assembly loaded; a parked (deliberately unmapped) one holds an accepted set | VERIFIED, infinite-step |

**Meta**: 2 WARN, all other mutants caught.
- `gate_run` guard → true: a gate run in the middle of a swap is harmless, because the report is consumed before `free`.
- `hs_unload` guard → true: unloading at any time is the fail-safe direction.

**Structure**: `Result: PASS`, but the state exploration is incomplete (truncated; see the verbatim lines above), so deadlock-freedom is not established. The determinism CONFLICTs are intended nondeterminism, e.g. `unload` vs `call`.

**Abstractions**
- One slot, two modules, two possible contents each.
- mukoz's verdict per set is a trusted constant (`assume`: ACCEPT ⇒ the set is accepted). "Accepted" means ACCEPT_WITHIN_SCOPE for this host's target with every module at the base the loader maps it at; `check_verified` compares all of these, so a report for another target or other bases is a non-accepting verdict here. A hot-swap report must also carry the contract and binding digests of the report that loaded the set (`hot_swap_module`); a report for another contract is likewise non-accepting.
- Residency: every linked set is verified at the same module bases (`mukoz` maps module `i` at the ISA's code base + `i` MiB and a link file cannot choose another), so the host maps at most one set at a time. `park` / `unpark` model `unmap` / `ensure_mapped` of the slot's retained, already-checked bytes; other slots are not modelled.
- The composite digest is the content pair, i.e. no hash collisions.
- Link-file wiring (export offsets, `[imports]`) is not modelled. `mukoz`'s report does not bind it, so L1 is about module contents only (residual in docs/VERIFICATION.md).
- The host is single-threaded, so no dispatch runs inside a swap.

## 3. Evolution ledger vs Twin generations — `ledger/ledger_twin.xry`

**Sources**
- src/ledger.rs: `EvolutionStatus` 29-39, `AdmittedLedger::entries` 199-206, `validate_evolve_baseline` 212-223, `prepare_stage` 263-280, `admit` 311-344, `set_status_with_ready` 449-478, `stage_snapshot` 481-552, `write_state` 575-652, `effective_status` 677-683, `selected` 686-693, `adopt` 705-769, `snapshot_for` 771-775.
- src/twin.rs: `commit_parents` (journal replay) 780-833; `BootCommitted` names the previously active slot (1056, 1069-1074).
- src/upgrade.rs: 330, 361-372, 382-421, 438-547, 571-630.
- src/evolve.rs: 706-763, 946-1014.

| Property | Result |
| --- | --- |
| P1 once bound, every admission of the committed active generation yields a view of exactly that record: the persisted snapshot if one exists, otherwise an adopted view (also for generations staged outside the ledger) | VERIFIED, infinite-step (k-induction) |
| P2 an AbsorbedByUpstream entry is never replayed (evolve or upgrade) | VERIFIED, infinite-step |
| P3 a NeedsRebase entry becomes Active again only through `kervex upgrade` | VERIFIED, infinite-step |
| P4 evolve never builds on an adopted (unknown-baseline) view | VERIFIED, infinite-step |
| P5 an unused ("") baseline carries no entries | VERIFIED, infinite-step |
| P6 an adopted view carries exactly the entries of the nearest ancestor with a snapshot in the committed lineage (Active → NeedsRebase): none lost, none added (L-1) | VERIFIED, infinite-step |
| P7 only committed generations have a lineage (no entries from uncommitted candidates), and a committed record without its own snapshot never loses its ancestor snapshot to pruning | VERIFIED, infinite-step |

**Meta**: 21 mutants caught, 3 WARN: `tw_commit_a/b` and `tw_discard` guards → true. The Twin guards are proved by the Twin model, and here they do not affect ledger properties. The `select_on/off_*` guard mutants, which survived before, are now caught by P7.

**Structure** (`--checks coverage,scc`): `Result: PASS`, 6058 reachable states, 0 deadlocks, one trap SCC (the bound-ledger operating region; `bound` never reverts).

**Abstractions**
- One tracked entry `e`.
- Snapshot contents of overwritten records are not tracked. Instead each slot's committed record carries its lineage view: `inh_*` is e's status in the nearest ancestor snapshot, set at commit from the parent, which is the record active at that time. `dep_*` / `orph_*` / `lost_*` say whether that snapshot belongs to the other slot's record, to an overwritten record, or was pruned by `write_state` (ledger.rs:579-584). The journal replay is abstracted to "the parent is the active record at commit", which `commit_parents` checks against the replayed stages and rollbacks; the model assumes the journal records every commit. A record whose lineage the journal does not prove is not modelled: admission fails if it is the active record, and a committed standby stays unadopted (P6/P7 are about records with a proven lineage).
- Committed snapshots are immutable (only pending records are staged into, and adopted views are written once), so reading the parent's snapshot at commit equals reading it at adoption.
- Entries created by an AI rebase are modelled as Active or Absorbed.

**L-1 (bug, fixed).** `adopt` used to copy entries from the snapshot with the highest *generation*. That could be the snapshot of a candidate staged through the ledger and then rolled back, whose record was later overwritten by a generation staged outside the ledger. Its entries then appeared as `needs_rebase` in a generation that never contained them, and `kervex upgrade` would select them for replay.

Invariant now kept: a generation adopted outside the ledger takes its entries, as `needs_rebase`, from the snapshot of its nearest ancestor in the actual active lineage that has one. That ancestor is the generation active just before it was committed, recursing through ancestors that were themselves committed outside the ledger. It never takes entries from an uncommitted generation, and it never drops entries while an ancestor snapshot exists.
- **Lineage.** `TwinSupervisor::commit_parents` (twin.rs:780-833) replays the journal in order and records a parent only when every event it depends on was replayed:
  - `Initialized` starts a root.
  - `CandidateStaged` drops the slot's committed record, because staging replaces it.
  - `BootCommitted` takes the committed record of `previous_slot` as the parent, if that slot is the replayed active slot and has a replayed record; otherwise the commit has no parent (its lineage is unproven).
  - `ManualRollback` / `RuntimeCrashRolledBack` move the active slot. A rollback can only reach a slot whose committed record was replayed: `ManualRollback` names the generation and a mismatch drops the record; `RuntimeCrashRolledBack` names none, but a staged and never replayed commit already dropped it. A later commit from such a slot is unproven.
  - A line that is not a readable event (invalid JSON or UTF-8, an unknown kind, a lineage kind missing a field, such as a torn line that an older append left mid-file) may have changed any slot, so the replay forgets both slots and the active slot, then goes on.
  - Nothing in the journal is an error; I/O errors are.
- **Identity.** Generations are matched on generation *and* sha256. `next_generation` is the max over both records + 1, so generation numbers are not reused within one Twin state; a re-initialised state restarts at 1, and the digest keeps them apart.
- **Fail closed.** If the journal is unreadable, missing or does not prove the commit of a generation on the walk from the *active* record, admission fails with `Twin journal does not record a consistent commit of generation N` (or the I/O error). It does not fall back. A committed standby whose lineage is unproven stays unadopted instead, so the ledger stays admissible while the active generation's view is provable.
- **Both committed records are adopted** when their lineage is proven (ledger.rs:705-769). Otherwise a write while the newest generation is active prunes an ancestor snapshot that a committed standby still derives from, and a later rollback plus outside commit would lose the entries.

Regression tests in `ledger::review_tests`:
- `adopted_view_never_carries_a_rolled_back_candidates_entries`: failed on the original code (`["evo-0001"]` leaked).
- `consecutive_commits_outside_the_ledger_keep_the_ancestors_entries`: failed on the first, standby-only fix (`left: []`).
- `adopted_view_follows_a_manual_rollback`: failed on the standby-only fix (`left: []`); the original max-generation code would also carry the rolled-back generation's entry.
- `a_ledger_write_never_prunes_the_lineage_of_a_committed_standby`: failed when only the active record was adopted (`left: []`).
- `adoption_without_journal_lineage_fails_closed`.
- `an_unproven_committed_standby_stays_unadopted_until_it_is_active`: failed when every committed record needed a proven lineage (`Twin journal does not record a consistent commit of generation 3`).

Regression test in tests/twin_core.rs: `commit_lineage_needs_every_event_it_depends_on` failed when a crash rollback trusted the slot's older record (generation 4 got generation 1 as its parent) and when an unreadable line was an error.

Model check of the earlier variants. P6/P7 hold for the fixed model. Copies of the spec run as `mode bmc`, `steps 10` give `VIOLATION`:
- with adoption from the committed standby only (P6: an `active` lineage entry adopted as `absent`);
- with adoption of the active record only (P7: a committed standby's ancestor snapshot pruned).

## 4. Overlay install crash-safety — `overlay/overlay_publish.xry`

**Sources**
- src/overlay.rs: `install_staged_dir` 585-588, `publish_dir` 597-611, `sync_tree` 613-623, `exchange_paths` 626-655, CoW 177-247.
- Callers: audit.rs:731-801, extend.rs:729-766.
- Discovery skips dot-directories: loop_host.rs:185-192.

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

Out of scope: `inspect_user_slot` (overlay.rs:388-469) rewrites the user suite and the origin JSON in two separate atomic writes. A crash between them leaves them inconsistent until the next sync, which appears to self-heal; this was not modelled.

## 5. Proof: sanitizer chunking — `proofs/chunking.xrytt` (loop_host.rs:925-953)

**Theorems**
- `chunks_sum`: `∀ c' f r, r ≤ f → run (S c') f r = r`, and `chunks_sum_n`: `∀ c' n, run (S c') n n = n`. With chunk_len ≥ 1, the chunk lengths sum to n.
- `chunk_le_len`: `∀ a b, min a b ≤ a`. Every chunk is ≤ chunk_len.

All definitions are QED, over unbounded Nat. `run` uses fuel only to make the recursion structural, and fuel = n always suffices.

**Code-level answers**
- `chunk_len` is the bound `verify_and_promote_slot` took from the accepted report that promoted the active generation, returned by `verified_input_bound` (core.rs:686-692), stored on the generation as `SlotGeneration::io_bound`. It is `scope.io_bound`, the smallest `len_max` over the `bytes` operands of the report's `scope.input_summary` (`parse_input_bounds`, gate/mod.rs:1632-1656): the longest byte operand `mukoz` actually exercised. A report without `input_summary`, or with a bytes operand without `len_max`, is refused as malformed; a report with no bytes operand gives 0. Nothing is re-read from disk, so a later change to the contract file does not change it.
- `chunk_len = 0` cannot reach `chunks`. `sanitize_via_slot` takes `verified_input_bound(SLOT).filter(|&n| n > 0)?` (loop_host.rs:927): a generation without a bound (staged without verification) or with bound 0 returns `None` (no slot path, fail closed). So `pre.chunks(chunk_len)` (which panics on 0) is unreachable with 0.
- `&out_buf[..chunk.len()]`-style use is in bounds because each chunk is ≤ chunk_len = `out_buf.len()`.
- Inputs longer than `dispatch_out_cap` are rejected before chunking (loop_host.rs:928).
- The sums never exceed n, so no usize overflow is possible.
- Observation, not a bug: `out_buf = vec![0u8; chunk_len]` sizes the buffer from the verified bound rather than `min(chunk_len, pre.len())`. A very large exercised `len_max` therefore allocates that much on every call.

## 6. Proof: linked module placement — `proofs/code_base.xrytt` (linked.rs `load_verified`)

**Theorem.** `code_base_disjoint`: `∀ b i d size k`, with stride S = size + k (so size ≤ S),

    b + (i + 1 + d)·S = (b + i·S + size) + (k + d·S)

So the end of module i is ≤ the base of every later module j > i of the same assembly: modules never overlap. QED over unbounded Nat.

**Code-level answers**
- **Placement is mukoz's.** `mukoz` maps module `i` of a link file at its ISA layout's `code_base + i·MODULE_STRIDE` (0x10_0000 on x86_64, 0x80_0010_0000 on aarch64; a link file cannot choose another base) and reports it as `scope.modules[i].base`. `load_verified` maps module `i` at the host's `default_code_base + i·MODULE_STRIDE`, the same address, and `check_verified` (linked.rs:158-188) refuses a report whose bases, names or order differ. `hot_swap_module` keeps each module's base.
- **size ≤ S is enforced.** Each module is ≤ `MAX_MODULE_BYTES` = 1 MiB = `MODULE_STRIDE` on load and on hot-swap, and an assembly has 1..=16 modules (`MAX_LINK_MODULES`). Regions are page-rounded with no guard pages, so adjacent modules may touch. They do not overlap.
- **Across assemblies.** Every linked set is verified at the same bases, so two sets cannot be mapped at once. The loop host maps at most one: `mapped_linked` unmaps every other set before it maps the one it needs from its retained, already-checked bytes (loop_host.rs:1789-1809). The fixed-address mappings fail closed if two ever collided: Linux uses `MAP_FIXED_NOREPLACE` and macOS `VM_FLAGS_FIXED`, so `FixedPlacementFailed` is returned rather than clobbering a mapping. (Before this scheme the host placed the i-th loaded slot at `default_code_base + i·0x0100_0000`, which mukoz never verified.)
- **The import table** is mapped at the link file's `import_table_addr`, else at `mukoz`'s default `0x000f_0000` on both ISAs (below macOS's 4 GiB `__PAGEZERO`, so such a set is refused there with `ImportTableUnmappable`). It is checked against `min_fixed_addr`, page alignment and this assembly's code range (linked.rs:455-483). Shipped manifests set it explicitly; non-overlap with other sets' tables no longer matters because only one set is mapped.
- **Overflow (not covered by the Nat proof).** `modules_end` uses `checked_add`; the per-module `code_base + idx·STRIDE` is bounded by it.

## Documentation vs code inconsistencies

- None open. Fixed with these results:
  - Section 1 said operator actions are refused while a supervisor runs. Operator `stage` with nothing pending takes no lease; the assumption now says so and what the model covers.
  - Section 3 said a rollback to a generation that was not committed is an error; `commit_parents` checked only `ManualRollback`. Now a rollback to a slot without a replayed committed record (either kind) leaves the following commit unproven, and nothing in the journal is an error.
  - README.md and docs/TWIN_CORE.md did not say that an ordinary nonzero exit of the committed active Core *before readiness* is not recovered. They now state it, its rationale (T-1) and the `kervex-supervisor rollback` remedy.
  - ledger.rs `adopt` ("newest known entries"), docs/TWIN_CORE.md and README.md described the pre-L-1 behaviour. They now describe adoption from the nearest snapshotted ancestor in the journal lineage.
- Earlier citation errors found while resyncing: README section 4 placed `inspect_user_slot` in loop_host.rs (it is in overlay.rs), and two model citations pointed next to the cited code (the hot-swap size check in code_base.xrytt, the bundle copy range in overlay_publish.xry). All three are corrected.
- Found while moving citations to the current tree: twin_model.xry cited a `BootRolledBack` journal field instead of the fallback launch whose error propagates (twin.rs:1470), linked_admission.xry's contract/binding pin range and twin_terminates.xry's termination range each took in one line of the next statement. All three are corrected.
