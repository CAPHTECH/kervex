# Verification with CAPHTECH/mukoz

## Why `CAPHTECH/mukoz`

When Kervex's AI **Growth Drivers** synthesize or optimize native capabilities for the **App Seed**—such as low-level parsers, transforms, or compute routines—source-level testing alone has a fundamental blind spot. Because Kervex crystallizes peripheral slots directly from raw machine-code bytes (Option B, zero assembler or compiler in the Core), source-level checks cannot prove that the final executable bytes respect memory boundaries, ABI calling conventions, or functional contracts.

Kervex uses **[CAPHTECH/mukoz](https://github.com/CAPHTECH/mukoz)** (`v0.1.0+`) as its mandatory fail-closed **Verification Gate** for promotion through the synthesis loop. Lower-level staging and dispatch APIs do not themselves establish verification or native memory safety:

- **Source-Free Binary & Machine-Code Inspection:** `mukoz` executes and evaluates raw machine-code routines, ELF relocatable object functions (`ET_REL`), static Linux ELF executables (`ET_EXEC`), and Mach-O arm64 executables (`MH_EXECUTE`), as well as multi-module programs (`mukoz.link/1`), directly against declarative contracts without requiring source code or debug info.
- **Byte-Level Memory & ABI Enforcement:** In `emulated` mode (`mukoz-emu-icicle`, built on Ghidra SLEIGH/p-code), `mukoz` monitors every instruction and memory access down to a single byte (finer than hardware page protection), varies region alignment (`placement = "varied"`) to expose alignment assumptions, and checks callee-saved registers, stack pointer restoration, reserved registers (`x18` on `apple-arm64`), Apple AMX disablement (`AMX_LEFT_ENABLED`), and x86 `DF` flag hygiene.
- **Evidence Engine vs. Core Loader (ADR-30):** `mukoz` strictly provides evidence (`release_authorized` is always `false`) and intentionally provides no executable loader. Kervex's Trusted Core owns admission policy, cryptographic attestation checks, `W^X` loading (`pal_mem`), and atomic rollback.

---

## Slot Specification Layout & Schemas

Every Peripheral Slot in Kervex is structured around the `mukoz` TOML schemas (`mukoz.contract/1`, `mukoz.binding/1`, `mukoz.suite/1`, and optionally `mukoz.link/1`):

```text
slots/<slot_id>/
├── contract.toml                     # schema = "mukoz.contract/1" (ISA-independent)
├── suite.x86_64.toml                 # schema = "mukoz.suite/1" -> linux-x86_64
├── suite.aarch64.toml                # schema = "mukoz.suite/1" -> macos-aarch64
└── bindings/
    ├── macos-aarch64/
    │   ├── binding.toml              # schema = "mukoz.binding/1" (apple-arm64)
    │   └── candidate.bin             # Agent-proposed AArch64 artifact
    └── linux-x86_64/
        ├── binding.toml              # schema = "mukoz.binding/1" (sysv-x86_64)
        └── candidate.bin             # Agent-proposed x86-64 artifact
```

> **Note:** In `mukoz` `0.1.0`, `suite.toml` references `contract` and `binding` by **relative file path** (referencing by ID is not implemented). A `binding.toml` never hardcodes the candidate artifact path—the path is supplied by `[artifact] path` in the suite or overridden at runtime via `--artifact <file>`.

### Concrete `mukoz.contract/1`, `mukoz.binding/1`, and `mukoz.suite/1` Examples

#### 1. `contract.toml` (`mukoz.contract/1`)

Defines **what must hold**, independent of any CPU architecture or binary layout. Expressions are strongly typed over bit-vectors (`bvN`), `bool`, and `bytes` (integer literals require explicit width such as `bv64(0)`; Community Core does not include floating-point contract values).

```toml
schema = "mukoz.contract/1"
id = "slot.copy_bounded"
boundary = "routine"
modifies = ["dst"]

[inputs]
src = { type = "bytes", max_len = 64 }

[state]
dst = { type = "bytes", max_len = 64 }

[results]
written = "bv64"

[[ensures]]
id = "written_or_error"
expr = "result.written == ite(ule(len(input.src), len(before.dst)), len(input.src), bv64(0xffffffffffffffff))"

[[ensures]]
id = "dst_copied_or_untouched"
expr = "ite(ule(len(input.src), len(before.dst)), slice(after.dst, bv64(0), len(input.src)) == input.src and slice(after.dst, len(input.src), len(before.dst) - len(input.src)) == slice(before.dst, len(input.src), len(before.dst) - len(input.src)), after.dst == before.dst)"

[effects]
allow = []

[termination]
kind = "must_return"
```

#### 2. `binding.toml` (`mukoz.binding/1`)

Maps the ISA-independent contract onto a concrete target `<isa>/<format>/<abi>/<os>` and declares bounded memory regions. `mukoz` places each region separately with unallocated guard zones between them and checks every byte access against `access`.

```toml
# bindings/macos-aarch64/binding.toml
schema = "mukoz.binding/1"
id = "slot.copy_bounded@macos-aarch64"
contract = "slot.copy_bounded"
target = "aarch64/raw/apple-arm64/none"

[entry]
kind = "raw_offset"
offset = 0

[regions.dst]
size = "len(before.dst)"
init = "before.dst"
access = "rw"
observe_as = "after.dst"

[regions.src]
size = "len(input.src)"
init = "input.src"
access = "r"

[arguments]
x0 = "bv64(0)" # null HostCtx: Kervex calls verified code with x0 = 0
x1 = "addr(src)"
x2 = "len(input.src)"
x3 = "addr(dst)"
x4 = "len(before.dst)"

[results]
written = "x0"

[stack]
bytes = 16384

[completion]
kind = "return_to_sentinel"
```

For `linux-x86_64`, the companion `bindings/linux-x86_64/binding.toml` sets `target = "x86_64/raw/sysv-x86_64/none"` and maps the same arguments to `rdi`, `rsi`, `rdx`, `rcx`, and `r8`, with the result in `rax`.

Every `SlotEntryFn` binding in this repository verifies the code with a null `HostCtx`, so Kervex calls an admitted generation the same way: in-process dispatch (`SlotRegistry::dispatch_snapshot`) passes a null `HostCtx` to verified generations, and `LinkedAssembly::call_slot_entry` always does. The isolated worker (`pal::trap::isolated_call`, used by `TrustedCore::dispatch_isolated`) passes a null `HostCtx` to every generation it runs, verified or not, and has no hostcalls.

Baselines and generations staged without verification receive, per path:

| Path | Baseline | Generation staged without verification |
| :--- | :--- | :--- |
| `TrustedCore::dispatch` / `SlotRegistry::dispatch` | the caller's `HostCtx` pointer, unchanged (the CLI passes `HostCtx::empty()`: null table and user data) | the same |
| `TrustedCore::dispatch_with_hostcalls` (Agent Loop Host) / `dispatch_with_regression_capture` (Core API, wraps it) | a live `HostCtx` with the default hostcall table | the same |
| `TrustedCore::dispatch_isolated` | in-process, a pointer to `HostCtx::empty()` (no hostcall table); rejected before execution when `require_sandbox` | the isolated worker, with a null `HostCtx` |

So hostcalls reach only baselines and generations staged without verification, only in-process, and never a verified generation: the hostcall paths always give them the default table, and `TrustedCore::dispatch` gives them whatever table the caller's `HostCtx` carries (none from the CLI).

#### 3. `suite.toml` (`mukoz.suite/1`)

Specifies the executors, case generation parameters, execution limits, and optional load-time artifact policies (`max_bytes`, `sfi_profile`, and static slot surgery via `base` + `slot`):

```toml
# suite.aarch64.toml
schema = "mukoz.suite/1"
id = "slot.copy_bounded.aarch64"
contract = "contract.toml"
binding = "bindings/macos-aarch64/binding.toml"
executors = ["emulated"]

[artifact]
path = "bindings/macos-aarch64/copy_bounded.bin"
max_bytes = 256
sfi_profile = "aarch64-leaf-v1"

[generate]
seed = "20261209"
boundary = "product"
random_cases = 256
placement = "varied"

[limits]
instructions_per_case = 10000
wall_ms_per_case = 1000
```

#### 4. Multi-Module-First Slots (`mukoz.link/1`, Default Growth Strategy) & Template Patching (`[[patch]]`)

- **Multi-Module-First Composition (`mukoz.link/1`):** Kervex treats multi-module composition as the default periphery growth strategy (with single-binary slots as the 1-module base case). Up to 16 small, focused modules (up to 1 MiB each) reuse already-verified siblings through a read-only import table (`mukoz`'s default `0x000f_0000` on every ISA, which only `linux-x86_64` can map natively; `macos-aarch64` link files set `import_table_addr` above `__PAGEZERO`, e.g. `0x80000f0000`) so the exact same verified modules map and execute natively via `src/linked.rs` / `kervex run-linked` / REPL `/call <linked_slot> <u64>`. Module `i` maps at the base `mukoz` verified it at (the ISA's code base + `i` MiB). Every linked set shares those bases, so the REPL keeps one linked set mapped at a time and remaps the one it calls.
  - `gate::parse_suite_metadata` automatically resolves `SuiteMetadata.{link_path, entry_symbol}` from `binding.toml`, and `build_option_b_prompt` embeds `[Multi-Module Composition (mukoz.link/1)]` (import table address, exact AArch64/x86-64 indirect-call sequences, existing module byte sizes & exports, `[imports]`, and `[monitors]`) so Growth Drivers synthesize **only** the targeted small module in raw machine code.
  - `[monitors]` binds callee suites to exported symbols so `SelfRewritingLoop::run_module` (`kervex rewrite --module <name>` / REPL `/rewrite <slot_id> [--module <name>] <objective>`, forwarding `--module <name>=<file>` and optional `--policy <file>` to `mukoz check`) verifies the replaced module in context, feeds back precise `caller` (`link.<symbol>.requires`) vs. `callee` (`link.<symbol>.ensures` / `link.<symbol>.abi`) blame with `return_to`, checks the candidate's `scope.modules[]` SHA-256 (re-reading the file to guard against TOCTOU), and hands the verified bytes to `LinkedAssembly::hot_swap_module`, which maps them only if the resulting live module set hashes to the accepted composite `scope.artifact.digest`.
- **Per-Case Template Patching (`[[patch]]`):** For routines parameterized by compile-time immediates or jump offsets, `binding.toml` can declare `[[patch]]` rules (`aarch64_add_imm12`, `aarch64_movz_movk64`, `aarch64_b_imm26`, `u32_le`, `u64_le`) swept across contract inputs; out-of-range values fail closed (`PATCH_OUT_OF_RANGE` -> `HOLD`).

---

## Executors, Qualification & AArch64 `sfi` Policy

### Host Qualification (`mukoz platform`)

`emulated` checks need a qualified engine in the store. Kervex does **not** qualify automatically on admission; the operator runs `kervex qualify [--isa <x86_64|aarch64>] [--store <dir>]` once per store, which invokes:
1. `mukoz platform probe` — probes host CPU, OS, and OS isolation capabilities (`HostProbe`).
2. `mukoz platform qualify --isa <x86_64|aarch64>` — runs known-answer instruction reference tests for `mukoz-emu-icicle` (`EngineQualification`).

If qualification is missing or fails, `mukoz` refuses to guess and returns `HOLD` (`ENGINE_NOT_QUALIFIED`), which Kervex treats as a non-recoverable denial. `mukoz` **never falls back** automatically from one executor to another.

### Executor Modes

| Executor | Engine / Mechanism | Use in Kervex |
| :--- | :--- | :--- |
| **`emulated`** *(default)* | `mukoz-emu-icicle` (MIT/Apache-2.0, separate child process via `mukoz-emu/1`; optional `mukoz-emu` Unicorn GPL) | Primary verification gate on both `macos-aarch64` and `linux-x86_64`. Enforces byte-level `machine.memory.access`, `machine.abi.*`, `machine.returned`, and syscall effect models. |
| **`native-routine`** | Host CPU inside owner-configured `[[native_trial_zones]]` (`policy.toml`) | Optional differential cross-check (`executors = ["emulated", "native-routine"]` adds claim `differential.emulated_vs_native-routine`). Requires `seccomp_strict` on Linux or `seatbelt_deny_default` + closed FDs + rlimits on `macos-aarch64` (`apple-arm64` only). |
| **`native-process`** | Host OS isolated child (`memfd` + `execveat` + namespaces + `chroot` on Linux) | Differential verification for `x86_64/elf/sysv-x86_64/linux` process slots (`executors = ["emulated", "native-process"]`). Not supported natively on macOS (`HOST_CANNOT_EXECUTE_TARGET`). |

### What `mukoz sfi check` Does (and Does Not) Guarantee

`mukoz sfi check <file> [--profile <name>]` and `[artifact] sfi_profile` enforce a **fail-closed AArch64 instruction-subset / closed-control-flow allowlist** (ADR-28):

- **Supported Profiles:** `aarch64-leaf-v1`, `aarch64-leaf-nopad-v1` (omits NOP/BTI padding), and `aarch64-apple-amx-leaf-v1` (adds Apple AMX encodings).
- **Enforced Properties:** Every 32-bit word must match the allowlist (unmatched words fail with `SFI_VIOLATION` at load time, exit `2`); writes to `x18` and `x30` (including `BL`) are forbidden; direct branches must stay 4-byte aligned inside `[0, len)`; the final word must be `B` or `RET`.
- **Important boundary:** `mukoz sfi` is **not** memory isolation, and **x86-64 SFI is intentionally omitted** because overlapping x86 instructions defeat linear-sweep decoding (ADR-28). The emulated executor checks byte-level accesses only in evaluated cases. In-process dispatch uses the unsafe, native-only `pal::trap::trap_run` contract described below; neither it nor W^X and guard pages enforce the guest's memory bounds.

---

## Verification Gate Protocol & Verdicts

### Invocation Modes & Exit Codes (Hybrid Verification Gate)

Kervex implements a **hybrid Verification Gate** (`src/gate/`) behind the `MukozDriver` trait. Both paths share gate admission, provenance, and attestation checks, but have different execution controls:

- **Default Zero-Dependency CLI Path (`CliMukozDriver`):**
  The default `kervex` build has **zero external crate dependencies**, keeping the Trusted Core TCB minimal. `CliMukozDriver` invokes the `mukoz` CLI via `pal::proc::proc_run`:
  ```sh
  mukoz check <suite.toml> --artifact <candidate.bin> --store <store_dir> --gate
  ```
  `mukoz` writes one JSON envelope to stdout: `{"api_version": "mukoz/1", "command": "check", "ok": ..., "data": ..., "errors": [...]}`.
  - The CLI driver requires `api_version = "mukoz/1"`. `--mukoz` overrides a nonempty `MUKOZ_BIN`; a bare selection uses `PATH` only and a selection containing `/` uses that exact path (including `./`). If neither is set, the driver looks for `mukoz` on `PATH`, then in `~/bin`, then in the installed Kervex executable's directory (for a supervised Core, `KERVEX_TWIN_INSTALL_DIR`, since the Core itself runs from a private boot copy). It executes the resolved absolute path, which is also what `kervex doctor` reports for the same selection and environment.
  - **`ok: true` means the tool completed, NOT that the binary passed.** Always inspect `data.assessment.admission` (and note `data.assessment.release_authorized` is always `false`).
  - **Exit Codes under `--gate`:**
    - `0`: `ACCEPT_WITHIN_SCOPE`
    - `10`: `HOLD`
    - `11`: `REJECT`
    - `2`: Usage or load-time rejection (`FORMAT_MISMATCH`, `ARTIFACT_TOO_LARGE`, `SFI_VIOLATION`, `SLOT_MISMATCH`, `BINDING_MISMATCH`, `CONTRACT_GAP`)
    - `3`: Internal `mukoz` error
    - `4`: Saving evidence to `.mukoz/` failed

    When the gate itself fails, `kervex qualify`, `gate-check`, `promote`, `rewrite` and `run-linked` exit with the verdict code (`10`/`11`) for a denied `HOLD`/`REJECT`, or pass through `mukoz`'s own nonzero exit code. Other gate failures (missing verifier, protocol error, candidate digest mismatch) exit `2`. Outside the gate:
    - `rewrite` exits `10` on a non-recoverable `HOLD` and `1` on every other loop failure, including running out of iterations after `REJECT`s.
    - `run-linked` exits `1` when the accepted report does not admit the module set on this host (another target, other module bases, a composite digest mismatch), when `--entry` is not the suite binding's `[entry] symbol`, when `--arg-u64` lies outside the range the accepting check exercised, or when mapping or execution fails.
    - `promote` exits `1` on a non-gate Core error.
  - Before `/extend` synthesizes, the driver runs `mukoz consistency <suite.toml> --store <scratch store> --gate` (timeout 180 s; mukoz stops solving at 120 s) on each staged suite. Its `--gate` exit code must agree with `data.verdict` (`0` `NO_CONTRADICTION_FOUND`, `10` `UNDECIDED`, `11` `CONTRADICTION`), else it is a protocol error, as is a `data.schema` other than `mukoz.consistency/1` or a `CONTRADICTION` whose `certificate.checker.result` is not `VERIFIED (UNSAT)`. Only `CONTRADICTION` denies anything; the proposer and the operator see the checker's file name, not its path. `InProcessMukozDriver` does not implement it, so with it the check is always `UNDECIDED`.
- **Optional Rust Library Fast Path (`crates/kervex-mukoz-api`, `InProcessMukozDriver`, ADR-29):**
  To keep root `kervex` 100% standalone and zero-dependency (never requiring a sibling `../mukoz` checkout during default builds), the in-process library adapter lives in an excluded companion crate [`crates/kervex-mukoz-api`](../crates/kervex-mukoz-api/Cargo.toml) linking `kervex`, `mukoz`, and `serde_json`. It exposes `InProcessMukozDriver` (implementing `kervex::gate::MukozDriver`) and `inproc_gate(...)`, calling `mukoz::api::check_with_options(suite, artifact, store, &CheckOptions { policy, modules, fail_fast })` alongside `mukoz::api::{platform_probe, platform_qualify, show, shrink, replay, sfi_check}` directly in-process. This reuses the persistent `mukoz-emu-icicle` child worker across checks (~0.34–0.55 ms warm p50 vs ~100 ms cold SLEIGH compile) while keeping the emulator isolated in its own OS process.
  - Because `mukoz` specifies `rust-version = "1.97"`, building the companion crate requires Rust 1.97+ (e.g. `cargo +1.98.0 test --manifest-path crates/kervex-mukoz-api/Cargo.toml`). Set `MUKOZ_EMU` to the emulator file before starting the process; any explicit driver setting must agree. The in-process API refuses finite timeouts; `timeout_ms = 0` opts into an unbounded call. Use the CLI driver for bounded calls, including rewrite loops.
  - `--fail-fast` (`CheckOptions::fail_fast = true`) is permitted only for diagnostic/repair loops; promotion through `VerificationGate` always requires a full check with `fail_fast == false`.

### Reference Peripheral Slots

Six cross-platform reference slots verified against `mukoz check --gate` on both `macos-aarch64` (`apple-arm64` + `sfi_profile = "aarch64-leaf-v1"`) and `linux-x86_64` (`sysv-x86_64`) are included in this repository:

- [`slots/copy_bounded/`](../slots/copy_bounded/README.md) — Standalone bounded byte-copy routine implementing `pal::abi::SlotEntryFn`, with verified good binaries and negative fixtures for `REJECT`, `HOLD` (`BUDGET_EXHAUSTED`), and `SFI_VIOLATION` (`x18` write).
- [`slots/slot_surgery/`](../slots/slot_surgery/README.md) — Static slot surgery (`[artifact] base` + `slot`, ADR-33) implementing a bytewise XOR (`^ 0x0f`) transform inside a 4-byte replaceable window, with verified `good_slot.bin`, unpatched `base.bin` (`REJECT`), and `bad_outside_slot.bin` (`SLOT_MISMATCH`).
- [`slots/linked_pipeline/`](../slots/linked_pipeline/README.md) — Multi-module `mukoz.link/1` assembly (`main` -> `transform` via `import_table_addr = 0x80000f0000` on `macos-aarch64` and `0x000f0000` on `linux-x86_64`, natively executable via `kervex run-linked`) with boundary `[monitors]` exercising `--module <name>=<file>`, `FindingSummary.{blame, return_to}` (`caller` vs. `callee` blame fed directly into `SelfRewritingLoop`), and a `policy.example.toml` (`[[native_trial_zones]]`) template.
- [`slots/sanitize_bytes/`](../slots/sanitize_bytes/README.md) — `core.sanitize_bytes`, the `SlotEntryFn` leaf that neutralizes control bytes in untrusted text before the REPL prints it, chunked to the verified input bound.
- [`slots/tty_char_width/`](../slots/tty_char_width/README.md) — `tty.char_width`, a two-module `mukoz.link/1` assembly classifying Unicode display width for the REPL's line editing.
- [`slots/tty_line_editor/`](../slots/tty_line_editor/README.md) — `tty.line_editor`, a `mukoz.link/1` `SlotEntryFn` assembly implementing the REPL's buffer and cursor editing state machine.

### Fail-Closed Verdict Policy

| `mukoz` Verdict | Meaning | Kervex Core Action |
| :--- | :--- | :--- |
| **`ACCEPT_WITHIN_SCOPE`** | The verifier accepted within its reported scope. | **Admit only after checks:** Verify the on-disk candidate digest (for linked reports, the entry or overridden module's `scope.modules[]` digest), the expected target and pinned or caller-supplied specification digests when applicable, and any required attestation. Refuse skipped cases, `fail_fast_skipped_*`, `regression_cases_excluded`, and `regression_limit_reached_*` before staging. Every linked admission (`LinkedAssembly::load_verified` for the REPL and `run-linked`, `hot_swap_module`) separately requires an ACCEPT for this host's target whose `scope.modules[]` names and bases are exactly where the modules are mapped and whose composite digest matches the mapped bytes; a hot-swap report must also carry the contract and binding digests of the report that loaded the set. Linked code is entered only through the symbol the check entered the set through: `mukoz` does not report it, so `verify_candidate` records the checked suite binding's `[entry] symbol`, read after the check returns (not bound to the report: see the residual below), as `scope.entry_symbol`, a linked admission refuses a report without one, and `LinkedAssembly::entry_addr` (behind every linked call) resolves no other export; a module's other exports, including `[monitors]` symbols that `mukoz` checks only as monitors of the entry's run, are never called directly. Admitted code then runs only with inputs no longer than the shortest bytes-operand `len_max` in the report's `scope.input_summary` (longer inputs are refused; the output capacity is capped at the same bound) and with a null `HostCtx`. A linked scalar entry (`LinkedAssembly::call_u64_1`, behind `/call <linked_slot> <n>`, `run-linked --arg-u64` and the `tty.char_width` lookup) runs only when `scope.input_summary` has exactly one operand and it is a bit-vector, and only with an argument inside that operand's `[min, max]`. The call sets only the first argument register, so a report with any other operand (a second bit-vector, `bytes`, `bool`, or `before.*` state) admits no scalar call: whatever that operand is bound to would hold a value no case exercised. Registers bound to no operand start each case with `mukoz`'s per-case random fill, which stands in for whatever the caller leaves there. The report does not say which register the operand is bound to: Kervex assumes the first argument register (`x0` / `rdi`), and a binding that routes the operand elsewhere, or passes a constant in that register, is not detected. Every report field Kervex reads (run ID, verdict, `release_authorized`, scope identifiers, digests, target, artifact, `modules[]`, `input_summary`, case counts, `limitations`, `reasons`, `claims`, `findings` and each finding's `counterexample_id`, `property` and `case_id`) must be present with its type: a missing or mistyped field refuses the report as a protocol error instead of reading as a default. An ACCEPT is also refused unless its case counts are those `mukoz` reports for one: at least one case completed, every planned case completed, none failed. These input bounds are hulls: `input_summary` covers only the cases that satisfied the contract's `[[requires]]`, and Kervex admits every value inside each `[min, max]` or up to each `len_max`. A `requires` that excludes values inside that hull (a gap in one operand's range such as `input.x != 5`, a relation between operands, or a condition on byte contents) lets through inputs the contract promises nothing about. No slot dispatched today has one: `tty.char_width` and `linked_pipeline` only bound their single operand from above (`ule(input.cp, bv64(0x10ffff))`, `ult(input.n, bv64(0x10000))`), and the bytes slots (`copy_bounded`, `slot_surgery`, `sanitize_bytes`, `tty.line_editor`) have no `requires`. The only relational one, `cursor <= len` in `tty.line_editor/cursor`, belongs to a `[monitors]` symbol that is never called directly. |
| **`REJECT`** | At least one property (`ensures`, `machine.memory.access`, `machine.abi.*`, `effects.no_forbidden`, etc.) failed. | **Deny:** Do not stage. Inspect via `mukoz show <id> --disasm`, minimize via `mukoz shrink <id>`, and return structured counterexample JSON to the agent. |
| **`HOLD`** | Evaluation was incomplete or blocked (`BUDGET_EXHAUSTED`, `UNSUPPORTED_DURING_RUN`, `ENGINE_NOT_QUALIFIED`, `NATIVE_NOT_PERMITTED`, `VACUOUS_SCOPE`, `LOW_ADMITTED_CASES`). | **Deny (Fail-Closed):** Never treat `HOLD` as pass. Abort promotion, surface the `HOLD` reason to the agent or operator, and retain the active slot generation. |

---

## Agent Refinement & Regression Feedback Loop

```text
  Agent proposes candidate binary (single module via --module, or 1-module --artifact)
         |
         v
  [Fast loop] mukoz check <suite> (--module <m>=<cand> | --artifact <cand>) --fail-fast
    |
    |-- REJECT --> Auto-stored in .mukoz/regressions/<contract>/<target>/
    |              Core runs: mukoz show <id> --disasm / mukoz shrink <id>
    |              (surfaces [monitors] caller/callee blame & return_to)
    |              Agent fixes binary & verifies with: mukoz replay <id> --artifact <fixed>
    |
    '-- ACCEPT_WITHIN_SCOPE (on --fail-fast)
         |
         v
  [Optional, single artifact only] mukoz optimize <suite> --artifact <cand> --out <opt.bin>
         |
         v
  [Gate] Full mukoz check (NO --fail-fast, --gate) or mukoz::api::check
         |
         |-- ACCEPT_WITHIN_SCOPE --> Core checks candidate / scope.modules[] digest
         |                           -> Stage & Swap (SlotRegistry, or LinkedAssembly::hot_swap_module
         |                              against the composite scope.artifact.digest)
         |                                                            |
         '-- HOLD / REJECT --> Deny                                   v
                                                              Runtime Monitor (pal_trap)
                                                                      |
                                                         Fault/Timeout v
                                                    Registered slot: roll back if eligible,
                                                    disable if none, or preserve newer state;
                                                    capture input on regression-aware paths
                                                    Linked call: report trap without rollback
```

1. **Automatic Counterexample Regressions (`.mukoz/regressions/`):** Every `REJECT` counterexample is persisted automatically by `mukoz` under `.mukoz/regressions/<contract_digest>/<target>/<case_digest>.json`. Subsequent checks run these `reg-*` cases **first**. (The default cap is 1,024 stored regressions per contract/target; exceeding it fails closed with `REGRESSION_LIMIT_EXCEEDED` until pruned explicitly by an operator via `mukoz regressions prune`.)
2. **Confirmation Without `--fail-fast`:** `--fail-fast` accelerates agent iteration, but Kervex requires a full confirmation check without `--fail-fast` before promotion through the synthesis loop.
3. **Runtime fault feedback:** A fault or watchdog timeout disqualifies the invoked registered generation. If it is still active, the Core selects an eligible older generation or disables the slot; if superseded, it preserves the newer selection. The regression-aware Core API and single-artifact REPL dispatch record the triggering input under `[generate.vars.<name>] values` unless already present, and report write failures. A duplicate in a Seed suite does not create a user-layer override. Bare dispatch does not modify the suite. Linked calls report traps but do not use registered-slot rollback or suite capture.

Linked candidates use `run_module`, not the single-artifact `run`; module optimization is rejected. Agent-returned artifact paths must be relative to the invocation's working directory, without parent components or symlinks, and must resolve to regular files within the candidate size limit. Kervex writes each candidate (`iter_N.bin`, and the `iter_N_opt.bin` output it hands `mukoz optimize`) into that working directory with `write_new_file`: it unlinks whatever entry is there, then creates the file exclusively (`O_EXCL`), so a link an agent planted cannot redirect the bytes. An entry it cannot unlink (a directory) or one planted again before the create fails the write and ends the whole `run` / `run_module` with an I/O error. That is the contract: the agent can stop its own rewrite this way, as it can by returning nothing usable, but never redirect a write. `copy_regular_file` (evolve scratch snapshots, overlay slot copies) creates its destination with the same exclusive create (`create_new_file`) and never unlinks, so any entry already there fails the copy.

---

## Security & Integrity Controls

### Threat Model

- **In-process native execution is unsafe:** The caller must trust the image to obey the target ABI, access only permitted memory, and avoid Rust unwinding or resource-owning Rust frames while recovery is armed. Nested recovery is rejected; default hostcalls disarm recovery before entering allocating or panicking Rust code. The native assembly landing point keeps Rust resource owners outside the frames abandoned by signal recovery. The handler's `pthread_getspecific` lookup is not guaranteed async-signal-safe by POSIX (F8); a watchdog signal between guest return and disarm can still turn a successful return into a timeout (R10a). Production dispatch runs in-process this way; it is not an OS sandbox and does not block syscalls. The fail-closed worker primitive `pal::trap::isolated_call` (fork + FD closure + rlimits + Seatbelt / `SECCOMP_MODE_STRICT`) keeps guest writes out of the Core but is used only by tests and the explicit `TrustedCore::dispatch_isolated` API. See [Platform Abstraction](PLATFORM_ABSTRACTION.md) for the platform boundary.
- **Invalid instructions, unclosed control flow, and memory access:** AArch64 SFI checks the selected static instruction/control-flow policy; emulation checks memory and ABI for evaluated cases. Runtime recovery handles supported faults that actually occur, not silent writes to mapped memory or general ABI violations. Fixed-address mappings and ordinary dispatch buffers have no general guard-page guarantee.
- **Non-termination and effects:** Verification uses instruction/time limits and the declared `[effects]` policy. The in-process watchdog is not OS syscall sandboxing and does not undo side effects.
- **Untrusted output / prompt injection:** `mukoz` isolates subject-controlled strings in escaped fields marked `untrusted`; Kervex's Core never parses subject stdout as agent instructions or admission metadata.

### Specification Immutability & Cryptographic Attestation

- **Rewrite specification snapshots:** Before each synthesis turn, Kervex follows the suite's contract and binding references, linked manifests, and recursively referenced monitor suites. It snapshots those files, unreplaced artifacts and modules, static bases, and configured policy and attestation files. A default replaced by the top-level `--artifact` or the exact named `--module` candidate is not required; sibling modules and monitor inputs still are. Quoted and dotted reference keys are decoded before lookup, duplicate keys are checked within their TOML array element, and unsupported layouts (such as an inline `monitors` map) are refused before synthesis. Snapshot reads open nonblocking and refuse non-regular files before reading. A changed or unreadable input aborts the rewrite even if the agent returns an error. Kervex's own regression appends occur outside turns. Snapshots are not filesystem permissions: they do not contain in-turn change-and-restore, background writers, or arbitrary changes to the evidence store.
- **Digest binding:** The first rewrite report pins the contract and binding digests for subsequent admission. Kervex checks the on-disk candidate digest (or the named module digest), the expected target, and pinned or caller-supplied specification digests. It does not recompute `mukoz`'s canonical TOML digests or independently verify the reported evaluator.
- **Linked wiring is not bound to the accepted run (residual):** For a `mukoz.link/1` suite the composite `scope.artifact.digest` covers module names, module bytes, link order and an explicit `import_table_addr` (`composite_digest` in `src/linked.rs`), and `scope.modules[]` adds each module's base and size. Nothing in `mukoz`'s report covers the rest of the link file: `scope.binding_digest` covers `binding.toml`, which names the link file only by path, and neither `scope.suite_digest` nor `subject_context` includes it. Export offsets and `[imports]` slot wiring are therefore unbound. Kervex reads the link file separately from `mukoz`: the REPL parses it again when it maps an assembly after the check (`load_linked_assembly` in `src/loop_host.rs`), and `kervex run-linked` parses it before the check. A link file changed between the check and Kervex's read is mapped with export offsets and import wiring that no check covered, though the module bytes are still the accepted ones. Closing this needs `mukoz` to report a digest of the exact link-file bytes it parsed (for example `scope.link_digest`, the SHA-256 of the raw file), or to add export and import lines to the composite digest input. Kervex could then read `link.toml` once, compare its hash with that digest and parse those same bytes.
- **The linked entry symbol is not bound to the accepted run (residual):** `mukoz` does not report the `[entry] symbol` it entered a linked set through. `verify_candidate` reads it from the suite's `binding.toml` after `mukoz check` returns (`parse_suite_metadata`) and records it as `scope.entry_symbol`. Nothing compares that read with the run: `scope.binding_digest` is `mukoz`'s SHA-256 of the binding's canonical JSON form, which Kervex does not recompute, and no other report field names the entry. A binding changed between the check and that read selects an export the check did not enter through; `LinkedAssembly::entry_addr` still resolves only that one export, in module bytes that are still the accepted ones. Closing this needs `mukoz` to report the entry symbol, or a digest of the raw binding bytes it parsed, so Kervex can read the binding once and compare.
- **Operator Attestation (`ssh-keygen -Y`):** An operator signs the supplied check JSON payload bytes with `ssh-keygen -Y sign -n mukoz-attestation` using a key **inaccessible to the agent**. Kervex verifies the signature and requires the signed ACCEPT payload to match the current artifact, nonempty target, contract, binding, and suite. The signed bytes need not be identical to the current run's stdout. For `kervex audit --attest-sig`, supply `--expected-digest`, `--expected-contract-digest`, `--expected-binding-digest`, and `--expected-suite-digest`; `--expected-target` defaults to the host routine target.

### Known Scope Boundaries (`mukoz` Community Core)

- No floating-point contract types or operations in Community Core (AArch64 SIMD/Crypto/FP SLEIGH pack, `fold` & IEEE-754 builtins, and coverage audit belong to `mukoz` Enterprise via `--features enterprise`).
- No dynamic linking, PIE (`ET_DYN`), or Windows PE binaries.
- Not a constant-time / timing-side-channel verifier or an exhaustive formal proof engine.
