# Platform Abstraction Layer (PAL)

## Philosophy

The Kervex **Platform Abstraction Layer (PAL)** is the bedrock beneath the **App Seed**. Rather than embedding a bytecode virtual machine or a heavy cross-platform runtime, the PAL exposes only the six small OS and ISA subsystems needed by the Trusted Core and Micro-Supervisor to verify, stage, execute, contain, and persist crystallized native capabilities and to drive the REPL terminal across platforms.

Design constraints for the PAL:

- **Minimal Surface Area:** Six small subsystems (`pal_mem`, `pal_abi`, `pal_trap`, `pal_proc`, `pal_fs`, and `pal_tty` — raw-mode/`isatty`/terminal-width helpers for the REPL line editor). Trap handling installs process-wide signal handlers and a TLS key, with per-thread alternate stacks and invocation frames; isolated children have a process-local result descriptor.
- **Language-Agnostic C-ABI Boundary:** Every primitive is defined with simple C-ABI types (`stdint.h` integers, pointers, lengths, status codes), making the core equally natural to implement in Rust, C, or Zig.
- **Zero-Overhead Native Execution:** Verified peripheral artifacts execute directly at native CPU speed inside strict `W^X` memory regions and ABI trampolines.
- **Alignment with `mukoz` Platform Axes:** Kervex adopts the `mukoz` `<isa>/<format>/<abi>/<os>` target model so that both primary targets share identical Core logic and identical slot `contract.toml` specifications, differing only in their PAL backend and target-specific `binding.toml`.

---

## Supported Targets

| Host / PAL ID | `mukoz` Routine Target | `mukoz` Process Target | Page Size | Guest Layout Base | Calling Convention |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`macos-aarch64`** | `aarch64/raw/apple-arm64/none` | `aarch64/macho/apple-arm64/darwin` *(emulated only in `mukoz` 0.1.0)* | **16 KiB** (`0x4000`) | **>= `0x80_0000_0000`** (`CODE_BASE = 0x80_0010_0000`, above macOS `__PAGEZERO`) | Apple arm64 ABI (`apple-arm64`) |
| **`linux-x86_64`** | `x86_64/raw/sysv-x86_64/none` | `x86_64/elf/sysv-x86_64/linux` | **4 KiB** (`0x1000`) | Low canonical (`CODE_BASE = 0x100000`; fixed placements `>= 0x10000`) | System V AMD64 ABI (`sysv-x86_64`) |

> **`linux-x86_64` is unverified on real hardware.** No part of Kervex has run on a real Linux machine. The Linux PAL is type-checked, and the test suite has run only under `qemu-user` 7.0 x86-64 emulation (non-root, `seccomp=unconfined`). There, signal trap recovery and the `ucontext` RIP offset, `sigaltstack` recovery, `renameat2(RENAME_EXCHANGE)`, the RW→RX `W^X` path, FP control restore and sent-signal handling behaved as specified. The emulator cannot run linked modules (its own image occupies `0x200000` and it ignores `MAP_FIXED_NOREPLACE`), the isolated worker (no `close_range`, and strict seccomp is refused), or spawn-failure detection. Those paths, and every timing-sensitive test, are unverified on Linux.

**`linux-x86_64` kernel requirements:** Kervex has no old-kernel fallback for these; each failure fails closed.
- `close_range` (Linux >= 5.9): the isolated worker closes inherited descriptors with it; without it every isolated call fails.
- `MAP_FIXED_NOREPLACE` (Linux >= 4.17): fixed guest placement. An older kernel treats the flag as a hint, so a displaced mapping is rejected by the exact-address check instead of loaded.
- `renameat2(RENAME_EXCHANGE)` (Linux >= 3.15, on a filesystem that supports it): the overlay's atomic swap.
- `SECCOMP_MODE_STRICT`: the isolated worker's sandbox. The kernel refuses strict mode (`EINVAL`) to a process that already runs under a seccomp filter, which includes Docker's default seccomp profile, so isolated calls fail there; run such a container with `--security-opt seccomp=unconfined` (or a profile that installs no filter).

> **Critical `macos-aarch64` ABI & Layout Notes (ADR-26 / ADR-27):**
> 1. **Use `apple-arm64`, not `aapcs64`, for native macOS execution:** Generic `aapcs64` allows routines to use `x18` as a temporary register, whereas Apple platforms reserve `x18` (and the Darwin kernel may zero it asynchronously). `mukoz` refuses to run `aapcs64` routines natively on macOS.
> 2. **16 KiB Page Granularity:** Apple Silicon macOS uses 16 KiB pages; calling `mprotect` on a 4 KiB-aligned sub-page fails with `EINVAL`. All `pal_mem` allocations and guard pages must be 16 KiB-aligned on `macos-aarch64`.
> 3. **High Guest Layout (`>= 0x80_0000_0000`):** macOS arm64 reserves the low 4 GiB as `__PAGEZERO` (`vmsize = 0x100000000`), causing fixed mappings below `4 GiB` to fail (`EINVAL`/`ENOMEM`). Placing AArch64 guest layouts at `>= 0x80_0000_0000` in both Kervex and `mukoz` preserves exact address parity between emulated and native execution.

---

## Thin PAL Interface Specification

The following C-style signatures are normative for the PAL boundary semantics. Exact language bindings (e.g., Rust FFI structs or C headers) must preserve these invariants.

### 1. `pal_mem` — Executable Memory & `W^X`

Manages page-aligned regions used to stage and execute verified native peripheral code under strict **Write XOR Execute (`W^X`)** guarantees. A page must never be simultaneously writable and executable for the executing thread.

```c
typedef struct {
    void*  base;
    size_t size;       // Rounded up to OS page size (16 KiB on macos-aarch64, 4 KiB on linux-x86_64)
    int    platform_flags;
} pal_code_region_t;

// Allocate a page-aligned region initially writable (non-executable) for staging.
// If hint_addr != 0, require exact fixed placement without overwriting existing mappings.
int pal_mem_alloc_rw(uintptr_t hint_addr, size_t size, pal_code_region_t* out_region);

// Copy verified bytes into the staged region while in RW mode.
int pal_mem_write(pal_code_region_t* region, size_t offset, const void* bytes, size_t len);

// Transition the region to Read+Execute (non-writable) and synchronize instruction cache.
int pal_mem_seal_rx(pal_code_region_t* region);

// Release the executable region on slot unload or rollback cleanup.
int pal_mem_free(pal_code_region_t* region);
```

#### Target Implementation Notes

- **`macos-aarch64`:**
  - **Default Ad-Hoc / Fixed-Address Path (recommended, matching `mukoz` ADR-26/27):**
    - macOS lacks `MAP_FIXED_NOREPLACE` (plain `MAP_FIXED` silently overwrites existing mappings). When exact placement is required (e.g., at `>= 0x80_0000_0000`), reserve with `mach_vm_allocate(..., VM_FLAGS_FIXED)` and map writable (`PROT_READ | PROT_WRITE`). For relocatable slots, standard `mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0)` suffices.
    - `MAP_JIT` is **not** required for ad-hoc-signed binaries—transitioning `PROT_READ | PROT_WRITE` -> `mprotect(..., PROT_READ | PROT_EXEC)` -> `sys_icache_invalidate(base, size)` works directly on ad-hoc builds and supports fixed addresses (`MAP_JIT` cannot be combined with `MAP_FIXED` and ignores address hints).
  - **Hardened Runtime Optional Path:**
    - With Cargo feature `macos-hardened-jit` (for distribution under macOS Hardened Runtime with `com.apple.security.cs.allow-jit`), relocatable regions use `MAP_PRIVATE | MAP_ANON | MAP_JIT`, toggle thread permissions via `pthread_jit_write_protect_np(0)` / `pthread_jit_write_protect_np(1)`, and call `sys_icache_invalidate`. **Caveat:** fixed-address regions (every `mukoz.link/1` module and import table) still use `mach_vm_allocate(VM_FLAGS_FIXED)` + `mprotect(RX)`, because `MAP_JIT` cannot be combined with a fixed address; under a Hardened Runtime that forbids unsigned executable memory those mappings can fail. The feature is off by default and not covered by the default test runs.
  - **I-Cache Coherency:** Always call `sys_icache_invalidate(region->base, region->size)` in `pal_mem_seal_rx` (required on AArch64 split I/D caches; declared via `extern "C"` if absent from system FFI bindings).
- **`linux-x86_64`:**
  - Use `mmap` with `PROT_READ | PROT_WRITE`, `MAP_PRIVATE | MAP_ANONYMOUS` (and `MAP_FIXED_NOREPLACE` when `hint_addr != 0` to fail safely rather than clobbering existing mappings).
  - Transition strictly to `mprotect(region->base, region->size, PROT_READ | PROT_EXEC)` in `pal_mem_seal_rx`.
  - Relocatable code regions have leading/trailing `PROT_NONE` guard pages around the page-rounded mapping. Fixed-address code regions do **not** reserve guards; neither do macOS `MAP_JIT` regions. Guards do not detect accesses within page padding or jumps across them.

#### Native memory contract (not an in-process sandbox)

The ABI passes lengths; it does not enforce guest loads/stores. In-process input/output buffers are ordinary Rust slices, not guarded guest memory. A guest store beyond `out_cap`, or an arbitrary store elsewhere in the Core, can silently corrupt writable Core memory without causing a trap. Callee-saved registers and stack discipline are also obligations of admitted code, not dynamically checked by the trampoline (on x86-64, Kervex clears DF on trampoline return and on entry to every hostcall, since a guest may leave it set).

Verification must check the artifact's declared ABI and memory contract, including input/output region bounds and permitted mutation, for the intended runtime inputs. For example, `slots/copy_bounded/contract.toml` permits mutation only of `dst`; its bindings declare readable `src`, writable `dst`, and pass their lengths. `ACCEPT_WITHIN_SCOPE` covers the enumerated verification cases, not all possible runtime inputs or arbitrary native memory accesses. Direct staging APIs do not run the gate. Callers must supply code satisfying these contracts; in-process trap containment cannot make arbitrary native bytes memory-safe. Production dispatch is in-process; only the explicit isolated worker API (below) keeps guest writes out of parent memory.

---

### 2. `pal_abi` — ABI Trampoline & Calling Convention

Provides a single uniform C-ABI entry contract between the Trusted Core and every loaded Peripheral Slot, regardless of whether the slot was compiled or emitted as raw machine code.

```c
typedef struct pal_host_ctx pal_host_ctx_t; // Opaque Core hostcall & state context

typedef int64_t (*kervex_slot_entry_fn)(
    pal_host_ctx_t* ctx,
    const uint8_t*  in_ptr,
    size_t          in_len,
    uint8_t*        out_ptr,
    size_t          out_cap
);

// Invoke a sealed peripheral entry point inside the platform ABI trampoline.
int pal_abi_call(
    kervex_slot_entry_fn entry,
    pal_host_ctx_t*      ctx,
    const uint8_t*       in_ptr,
    size_t               in_len,
    uint8_t*             out_ptr,
    size_t               out_cap,
    int64_t*             out_status
);
```

#### Target Register & Stack Invariants

| Invariant | `macos-aarch64` (`apple-arm64`) | `linux-x86_64` (`sysv-x86_64`) |
| :--- | :--- | :--- |
| **Argument Registers** | `x0` (`ctx`), `x1` (`in_ptr`), `x2` (`in_len`), `x3` (`out_ptr`), `x4` (`out_cap`) | `rdi` (`ctx`), `rsi` (`in_ptr`), `rdx` (`in_len`), `rcx` (`out_ptr`), `r8` (`out_cap`) |
| **Return Register** | `x0` (`int64_t` status / bytes written) | `rax` (`int64_t` status / bytes written) |
| **Stack Alignment** | 16-byte aligned `sp` at all times | 16-byte aligned `rsp` prior to `call` (8-byte offset upon callee entry) |
| **Callee-Saved Registers** | `x19`–`x28`, `x29` (`fp`), `x30` (`lr`), `d8`–`d15` | `rbx`, `rbp`, `r12`–`r15` |
| **Platform-Specific Rules** | **Must preserve `x18`** (Darwin reserved register); **Apple AMX** (if used via `apple-arm64`) must execute `clr` before returning. | Respect System V 128-byte red zone for leaf routines; clear **`DF` (direction flag)** on return (Kervex also clears it on return and at hostcall entry). Preserve the `MXCSR` and x87 control words (Kervex restores the Core's after every guest end). |

> **Important `x18` Observation Caveat on macOS:** As established in `mukoz` ADR-27, native execution on macOS **cannot reliably observe `x18` writes** because the Darwin kernel may zero `x18` across `svc`, signals, or scheduling quanta. Therefore, Kervex relies on `mukoz`'s `emulated` verification (`machine.abi.reserved`—checking both `x18` and `AMX_LEFT_ENABLED`) and static `mukoz sfi check` allowlists to reject `x18` clobbering *before* admission.

---

### 3. `pal_trap` — Fault Containment & Execution Timeout

Recovers from guest hardware faults and watchdog timeouts. In-process recovery is not a memory sandbox or permission boundary; host Rust faults are not reclassified as guest faults.

```c
typedef enum {
    PAL_TRAP_NONE = 0,
    PAL_TRAP_SEGV,
    PAL_TRAP_BUS,
    PAL_TRAP_ILL,
    PAL_TRAP_FPE,
    PAL_TRAP_TRAP,
    PAL_TRAP_TIMEOUT
} pal_trap_kind_t;

typedef struct {
    pal_trap_kind_t kind;
    uintptr_t       fault_addr;
    uintptr_t       fault_pc;
} pal_trap_info_t;

// Execute a callback under synchronous fault containment and an optional timeout (ms).
int pal_trap_run(
    uint64_t         timeout_ms,
    int            (*fn)(void* user_data),
    void*            user_data,
    pal_trap_info_t* out_trap
);
```

#### Target Implementation Notes

- **In-Process Containment Mode (Fast Path):**
  - Installs `SA_SIGINFO | SA_ONSTACK` signal handlers on a dedicated `sigaltstack` for `SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, and `SIGTRAP`, extracting `fault_addr` (`si_addr`) and `fault_pc` (`__ss.__pc` on `macos-aarch64`, `RIP` on `linux-x86_64`). Fail closed: if the thread's alternate stack cannot be installed, `trap_run` returns `PalError::OsError { op: "sigaltstack" }` and never enters the guest, because a guest fault with a corrupt stack pointer could not be contained.
  - On `macos-aarch64`, catching signals via `SA_ONSTACK` (and recording/exiting cleanly) also prevents macOS from writing crash reports into `~/Library/Logs/DiagnosticReports/` on every trapped peripheral fault.
  - Recovery leaves the handler by `siglongjmp`, not `sigreturn`. XNU records "on alternate stack" per thread and clears it only in `sigreturn`, so after recovery Kervex issues the private Darwin call `sigreturn(NULL, UC_RESET_ALT_STACK)` (`SYS_sigreturn` = 184, as libc's `longjmp` does internally) and aborts the process if it fails; without it the next guest fault would be delivered on the guest stack. This relies on undocumented XNU behavior.
  - A signal that is no guest outcome (a fault in host code, or a sent signal) gets the disposition it had before Kervex installed its handlers. Under a previous `SIG_IGN`, a signal that a process or thread sent (`kill`, `raise`, `sigqueue`, `pthread_kill`) stays ignored. A fault of the interrupted instruction under a previous `SIG_DFL` or `SIG_IGN`, and a sent signal under a previous `SIG_DFL`, is re-raised under `SIG_DFL` and terminates the process (an ignored hardware fault cannot be resumed). A previous handler is called, and Kervex's handlers stay installed for the life of the trap runtime whatever it does: Rust's stack-overflow handler, for example, resets its own disposition to `SIG_DFL` and returns for a fault outside a guard page. After a sent signal Kervex reinstalls its handler (the signal stays swallowed, and later guest faults are still contained); after a fault whose chained handler left another disposition, the process terminates under `SIG_DFL` rather than re-entering the fault forever. Linux tells sent signals apart by `si_code <= 0`. XNU reports only a sender pid for a sent `SIGTRAP` and a zero `si_code` for a sent `SIGFPE`; it fills a sent `SIGILL`, `SIGBUS` or `SIGSEGV` with fault codes, so on macOS those are treated as faults: outside a guest they terminate when previously ignored, and when a previous handler resets its disposition (Rust's does for `SIGSEGV` and `SIGBUS`).
  - **A guest outcome is only what the guest caused.** The same rule applies while a guest frame is armed: a fault signal that another process or thread sent is not recovered as a guest trap and does not roll back the generation. It gets the disposition it would have had without Kervex (chained to the previous handler, ignored, or re-raised under `SIG_DFL`), and the guest continues if that disposition returns. `SIGUSR2` is a guest timeout only once the frame's deadline has passed, which is when Kervex's watchdog sends it. Any other `SIGUSR2` (before the deadline, or with no deadline armed) gets its pre-Kervex disposition, which by default terminates the process. The sender is not identified by `siginfo`: XNU fills `si_pid`/`si_code` of a sent `SIGUSR2` from a per-process slot that a child's exit (`SIGCHLD`) overwrites, so a pending watchdog signal can report a child's pid. Limits: on macOS a sent `SIGILL`, `SIGBUS` or `SIGSEGV` cannot be told from a fault and is still recovered as a guest trap; a `SIGUSR2` that anyone sends after the deadline passed counts as the timeout that has occurred; a signal the guest sends to its own process by a raw syscall also counts as sent (in-process execution does not block syscalls anyway). The isolated worker cannot make this distinction: after the guest-entry marker the parent cannot trust any worker frame, and a worker killed by any signal is a guest outcome.
  - **Floating-point control state:** `trap_run` saves the Core's FP control state (`FPCR` on `macos-aarch64`; `MXCSR` and the x87 control word on `linux-x86_64`) on entry and restores it where the native landing point returns, which every guest end reaches: normal return, signal recovery and the hostcall-deadline `siglongjmp`. Neither `setjmp` nor signal recovery restores it. Hostcall callbacks run with the Core's state, and the guest's state is restored when they return to the guest. A hostcall outside `trap_run` keeps the guest's state.
  - **SME streaming mode (`macos-aarch64`):** a guest can enter SME streaming mode or enable ZA (`smstart`); in streaming mode Advanced SIMD instructions are illegal, so Core code would die with `SIGILL`. mukoz's AArch64 SFI allowlists admit no SME or SVE word, but only suites that set `sfi_profile` are checked, so admission does not exclude it. On CPUs with SME (`hw.optional.arm.FEAT_SME`, read once before any guest runs) Kervex executes `smstop` wherever Core code resumes, as x86-64 clears `DF`: in the trampoline after the guest returns, on entry to every hostcall, and on entry to the trap signal handler (XNU delivers signals in the interrupted thread's SME mode and does not restore it on `sigreturn`). Leaving streaming mode zeroes the vector registers and ZA, so a guest that calls a hostcall in streaming mode (an AAPCS64 violation) or that receives a signal which is not its own outcome resumes outside streaming mode with zeroed vector state. Rust code itself never runs in streaming mode: a `trap_run` closure that executes `smstart` inline is outside the contract.
  - Both targets use a watchdog thread with `pthread_kill(SIGUSR2)`. **`trap_run` is an unsafe native-guest API, not a safe arbitrary-Rust closure runner.** The protected body must not unwind/panic (including panic hooks/destructors), own resources longjmp could abandon, or modify signal state. Drop alone cannot prevent a timeout during a Rust panic hook/unwind. That former safe API/ordinary panic-cleanup promise is withdrawn; supplied hostcallbacks catch panic only while recovery is disarmed.
  - Nested recovery and entry with any of the five supported synchronous fault signals blocked are rejected before frame allocation/watchdog setup. SIGUSR2 is reserved to Kervex: setup and teardown block it. After sender join, teardown checks the specific pending SIGUSR2 while blocked and repeats inactive-handler delivery until `sigpending` confirms it is absent; a single unmask does not guarantee delivery of that particular signal. Then TLS is cleared and the exact caller mask restored. No other in-process producer, handler replacement or guest mask mutation is supported.
  - Hostcall Rust runs disarmed; expired deadlines are delivered only after callback panic hooks, temporaries and destructors finish. Supplied callbacks compare `user_data` with the current registration's address (not an address-reuse-resistant token). After capping length, log reads resolve an offset against the live input/output borrow and derive a new view from that registered base, never from the guest pointer. Mismatched contexts and out-of-range buffers return an error without retry. Genuine Core faults follow the Core/default path. This is not protection against arbitrary native writes.
  - Registering unchecked baseline functions and invoking in-process slot code (including through default hostcalls or regression capture) require an explicit unsafe caller contract. Both linked invocation ABIs are unsafe; the caller must attest the chosen symbol and imports. The built-in baseline registration and isolated worker entry remain safe API paths; a custom baseline used by the isolated API is trusted only through its unsafe registration contract.
  - **F8 boundary qualification:** setjmp/longjmp's returns-twice landing point now resides in small target-native assembly, not an ordinary Rust foreign call. Rust resource owners remain above that native frame; mutable closure/output storage is heap-owned, and handler jump-buffer mutation uses UnsafeCell without an exclusive reference to the interrupted frame. Nevertheless `pthread_getspecific` in each signal handler is **not guaranteed async-signal-safe by POSIX**. Its initialized target-libpthread lookup behavior remains an unproved embedding precondition; this is not a complete soundness sign-off of in-process recovery. Use workers where that precondition cannot be established.
  - Disarming is the first source operation after the protected callback returns, but return and disarm remain separate instructions: a SIGUSR2 in that interval can still discard success as Timeout (R10a). Removing the safe arbitrary-Rust API does not eliminate this distinct instruction window.
- **Isolated Worker Mode (`pal::trap::isolated_call`, Implemented — aligned with `mukoz` `host::run`; used by tests and `TrustedCore::dispatch_isolated`, not by production dispatch):**
  - **Fail closed:** the guest runs only after its trap handler, FD closure, rlimits, code mapping and OS sandbox all succeeded. A successful `IsolatedCallOutcome.isolation` therefore always reports every control as applied.
  - **Guest-entry marker:** right before calling the guest, the worker writes a one-byte marker on its result pipe (`write` is allowed under `SECCOMP_MODE_STRICT`), and the parent classifies by it. Without the marker, every end of the worker (a failed step, a fault, death, or setup still running at the deadline) returns `Err(PalError)`: never a guest trap and never rollback of a healthy generation. After the marker, every end is a guest outcome (`Ok(Err(trap))`), including any bytes the guest itself writes to the result descriptor it inherits, such as a forged setup-error frame.
  - Forks a child with a CLOEXEC result pipe, attempts to close inherited descriptors other than that pipe (including standard descriptors), removes the environment enumeration, applies resource limits (`RLIMIT_CPU` + `RLIMIT_FSIZE` + `RLIMIT_CORE` on macOS; adds `RLIMIT_NOFILE` on Linux), installs alternate-stack signal handlers, and uses a parent `poll` + `SIGKILL` watchdog. `timeout_ms == 0` is rejected before fork: worker setup as well as guest execution must have a finite parent deadline. The parent owns a cleanup guard that closes its pipe and kills/reaps the child on errors, including result-read failures.
  - **Reaping precondition (F7):** Kervex must exclusively own reaping of its worker children. SIGCHLD must not be ignored or use SA_NOCLDWAIT, and no independent waitpid(-1)/process-wide reaper may consume them. The guard's saved numeric PID is not an OS-owned lifetime token: an external reaper could permit PID reuse before cleanup sends SIGKILL. Clearing a PID after observing ECHILD is not a race-free fix for that unsupported embedding. No pidfd/private-platform redesign is claimed.
  - **Fault containment, not confidentiality:** the child inherits a copy of the entire Core address space, including heap/stack data and environment strings. Replacing `environ`/calling `clearenv` is not memory erasure. Native guest code can read inherited secrets and return them as output. Copy-on-write prevents child memory writes from modifying the parent, but this is not protection against disclosure or forged worker results.
  - The worker calls the guest with a null `HostCtx`, exactly as every `SlotEntryFn` binding verifies it (`x0 = 0`). The worker has no hostcalls: a guest that dereferences the context faults, and that is a guest outcome that rolls back the generation like any other. There is no fallback to in-process execution.
  - `IsolatedCallConfig.require_sandbox` concerns only Core's trusted-baseline optimization: `TrustedCore::dispatch_isolated` runs a retained baseline in-process when `require_sandbox=false`; `require_sandbox=true` rejects that baseline before execution. The PAL worker itself always requires its sandbox.
  - Linux uses atomic `pipe2(O_CLOEXEC)` and `close_range` (requires Linux >=5.9) on both sides of the preserved result descriptor. There is no capped-FD/old-kernel fallback; failed closure fails the call. macOS closes every other descriptor listed by `proc_pidinfo(PROC_PIDLISTFDS)`, and sets and checks CLOEXEC immediately after `pipe` (it lacks `pipe2`) while holding Kervex's process-creation lock through `fork`, which excludes cooperating Kervex launches; a foreign concurrent fork/spawn can still inherit an end in that interval, delaying EOF until the finite parent timeout.
  - After guest entry, SIGXCPU is classified as Timeout. The CPU soft limit is `max(cpu_limit_secs, 1)` seconds and the hard limit one second above it, so CPU exhaustion delivers SIGXCPU first on both targets (with equal limits Linux sends only SIGKILL). A hard-limit SIGKILL (a guest that survives SIGXCPU) cannot be distinguished from seccomp or another SIGKILL solely by wait status and remains a generic trap when no frame was produced.
  - **`linux-x86_64`:** Maps `W^X` code, applies `prctl(PR_SET_NO_NEW_PRIVS, 1, ...)` + `prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT, ...)` (`read`, `write`, `_exit`, `sigreturn` only) right before calling `SlotEntryFn`, writes results to the pipe, and terminates via raw `SYS_exit` (`60`).
  - **`macos-aarch64`:** Maps `W^X` code (`mmap(RW)` -> `mprotect(RX)` -> `sys_icache_invalidate`), enters a Seatbelt deny-default profile via `sandbox_init("(version 1)(deny default)", ...)` (`seatbelt_deny_default`) before invoking `SlotEntryFn` (note: Seatbelt returns `EPERM` on forbidden operations rather than killing the process; `sandbox_init` fails with `EPERM` inside an outer Seatbelt sandbox, in which case the call fails closed with an error and the guest never runs).
    - Public `sandbox_init`/`sandbox_free_error` are **not guaranteed async-signal-safe after multithreaded fork**. Raw mapping setup avoids Rust allocation, but cannot make Seatbelt setup allocation/lock-free. An inherited allocator lock may deadlock setup; the nonzero parent deadline bounds waiting, not this API's soundness. Such a hang never writes the guest-entry marker, so it is returned as a setup `Err(PalError::Timeout)`, not as a guest timeout, and does not roll back the generation. No private Seatbelt APIs or exec-based worker redesign are implemented.
  - Linux `clearenv` also lacks a POSIX async-signal-safety guarantee and may acquire libc environment locks or free storage. A Linux setup hang is likewise a setup `Err(PalError::Timeout)`, not guest blame. The finite parent deadline is mitigation, not proof of safe post-fork setup (F9).

---

### 4. `pal_proc` — Verifier Subprocess & Persistent Worker Execution

Executes `mukoz` CLI checks with allowlisted environment, bounded capture and parent deadlines, or interfaces with `mukoz::api::check` (which manages the persistent `mukoz-emu-icicle` worker child).

```c
typedef struct {
    const char*        program;
    const char* const* argv;
    const char*        working_dir;
    uint64_t           timeout_ms;
    size_t             max_stdout_bytes;
    size_t             max_stderr_bytes;
} pal_proc_spec_t;

typedef struct {
    int    exit_code;
    bool   timed_out;
    char*  stdout_buf;
    size_t stdout_len;
    char*  stderr_buf;
    size_t stderr_len;
} pal_proc_result_t;

int pal_proc_run(const pal_proc_spec_t* spec, pal_proc_result_t* out_result);
```

#### Target Implementation Notes

- Clears inherited environment variables except an explicit allowlist (`PATH`, and `MUKOZ_EMU` when the Core process inherited it; the `mukoz` CLI driver also passes `MUKOZ_SAT_SOLVER` and `MUKOZ_DRAT_CHECKER` for `mukoz consistency`). Never leak host credentials, SSH agent sockets, or `HOME` secrets.
- **Both targets:** The Rust implementation uses `std::process::Command` with explicit stdio, an allowlisted environment, bounded capture, and parent `poll` deadline enforcement. Each `proc_run` and `PalChild` child leads its own session and process group (`setsid`), shared with Agent backends (`pal::ProcessGroup`). Without a controlling terminal no descendant can be stopped by the host's terminal (`SIGTTIN`/`SIGTTOU`), which would otherwise hang a wait for the leader's exit, also with `timeout_ms == 0`; a child that opens `/dev/tty` gets an error instead. Children start with an empty signal mask. The group is sent `SIGKILL` before every reap of the leader (deadline, leader exit, error, `PalChild::kill`/drop/`try_wait`), while the unreaped leader pins its numeric identity; after the reap `PalChild::try_wait` returns the cached status and never waits on that PID again. Host `SIGINT`/`SIGTERM`/`SIGHUP` kill every live group before the host terminates. A termination signal the environment ignores (an inherited `SIG_IGN`, e.g. under `nohup` or in a background job) is left ignored, for the host and its children. So descendants do not outlive their owner, unless they deliberately leave the group (for example with `setsid`). `proc_run` stops reading once the leader has exited and its group is killed, so a descendant holding stdout open cannot block it, also with `timeout_ms == 0`. Spawning installs the termination handlers and uses `fork`/`exec` (a `pre_exec` hook that calls `setsid` and empties the signal mask). Reaping must be exclusive to Kervex (no auto-reaping `SIGCHLD` policy or foreign `waitpid(-1)`). The standard library selects its spawning mechanism; this runner does not explicitly set `POSIX_SPAWN_CLOEXEC_DEFAULT` or child rlimits. Do not confuse these verifier subprocesses with the separately hardened fork-worker path.
- **Rust Library Fast Path (`mukoz::api`):** The excluded companion crate `crates/kervex-mukoz-api` calls `mukoz::api::check_with_options(suite, artifact, store, options)`, which reuses a persistent `mukoz-emu-icicle` child process (~0.34–0.55 ms p50 warm vs ~100 ms cold SLEIGH compile), while still keeping the emulator isolated in its own OS process.

---

### 5. `pal_fs` — Atomic Persistence

Provides crash-safe writes for the Slot Registry manifest, `suite.toml` runtime-fault appends, and the Audit & Rollback Journal.

```c
// Atomically replace target_path with data by writing a sibling temp file,
// syncing to durable storage, renaming, and syncing the parent directory.
int pal_fs_atomic_write(const char* target_path, const void* data, size_t len);

// Append a record to a journal file and flush to durable storage.
int pal_fs_append_sync(const char* journal_path, const void* data, size_t len);
```

#### Target Implementation Notes

- Both platforms follow: create sibling temporary file in the same directory -> write full buffer -> flush to disk -> atomic `rename(2)` -> `fsync(2)` parent directory.
- **`macos-aarch64`:** Use `fcntl(fd, F_FULLFSYNC)` (with fallback to `fsync` if unsupported on a filesystem) because standard `fsync` on macOS only flushes to the drive buffer, not necessarily non-volatile storage.
- **`linux-x86_64`:** Standard `fsync(fd)` on the temporary file followed by `rename(2)` and `fsync(dir_fd)` on the parent directory.

---

## Shared Contracts, Per-Target Bindings

A key benefit of Kervex's thin PAL is that **behavior is specified once**, while **machine bindings are mapped per target**:

```text
slots/
└── tokenizer_fast/
    ├── contract.toml                     # schema = "mukoz.contract/1" (shared)
    ├── suite.x86_64.toml                 # schema = "mukoz.suite/1" -> linux-x86_64 binding
    ├── suite.aarch64.toml                # schema = "mukoz.suite/1" -> macos-aarch64 binding
    └── bindings/
        ├── macos-aarch64/
        │   ├── binding.toml              # target = "aarch64/raw/apple-arm64/none"
        │   └── artifact.bin              # Verified AArch64 machine code
        └── linux-x86_64/
            ├── binding.toml              # target = "x86_64/raw/sysv-x86_64/none"
            └── artifact.bin              # Verified x86-64 machine code
```

This separation lets the AI agent specialize native machine code for Apple Silicon (`macos-aarch64`) and x86-64 Linux (`linux-x86_64`) independently while guaranteeing that both targets satisfy the exact same `contract.toml` under `mukoz`.
