# Platform Abstraction Layer (PAL)

## Philosophy

The Kervex **Platform Abstraction Layer (PAL)** is the bedrock beneath the **App Seed**. Rather than embedding a bytecode virtual machine or a heavy cross-platform runtime, the PAL exposes only the five minimal OS and ISA primitives needed by the Trusted Core and Micro-Supervisor to verify, stage, execute, isolate, and persist crystallized native capabilities across platforms.

Design constraints for the PAL:

- **Minimal Surface Area:** Five small subsystems (`pal_mem`, `pal_abi`, `pal_trap`, `pal_proc`, `pal_fs`) with zero hidden global state.
- **Language-Agnostic C-ABI Boundary:** Every primitive is defined with simple C-ABI types (`stdint.h` integers, pointers, lengths, status codes), making the core equally natural to implement in Rust, C, or Zig.
- **Zero-Overhead Native Execution:** Verified peripheral artifacts execute directly at native CPU speed inside strict `W^X` memory regions and ABI trampolines.
- **Alignment with `mukoz` Platform Axes:** Kervex adopts the `mukoz` `<isa>/<format>/<abi>/<os>` target model so that both primary targets share identical Core logic and identical slot `contract.toml` specifications, differing only in their PAL backend and target-specific `binding.toml`.

---

## Supported Targets

| Host / PAL ID | `mukoz` Routine Target | `mukoz` Process Target | Page Size | Guest Layout Base | Calling Convention |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`macos-aarch64`** | `aarch64/raw/apple-arm64/none` | `aarch64/macho/apple-arm64/darwin` *(emulated only in `mukoz` 0.1.0)* | **16 KiB** (`0x4000`) | **>= `0x80_0000_0000`** (`CODE_BASE = 0x80_0010_0000`, above macOS `__PAGEZERO`) | Apple arm64 ABI (`apple-arm64`) |
| **`linux-x86_64`** | `x86_64/raw/sysv-x86_64/none` | `x86_64/elf/sysv-x86_64/linux` | **4 KiB** (`0x1000`) | Low canonical (`CODE_BASE = 0x100000`, `DATA_BASE = 0x10000000`) | System V AMD64 ABI (`sysv-x86_64`) |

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
    - If Kervex is distributed under macOS Hardened Runtime (requiring `com.apple.security.cs.allow-jit`), `pal_mem` may allocate relocatable slots with `MAP_PRIVATE | MAP_ANON | MAP_JIT`, toggle thread permissions via `pthread_jit_write_protect_np(0)` / `pthread_jit_write_protect_np(1)`, and call `sys_icache_invalidate`.
  - **I-Cache Coherency:** Always call `sys_icache_invalidate(region->base, region->size)` in `pal_mem_seal_rx` (required on AArch64 split I/D caches; declared via `extern "C"` if absent from system FFI bindings).
- **`linux-x86_64`:**
  - Use `mmap` with `PROT_READ | PROT_WRITE`, `MAP_PRIVATE | MAP_ANONYMOUS` (and `MAP_FIXED_NOREPLACE` when `hint_addr != 0` to fail safely rather than clobbering existing mappings).
  - Transition strictly to `mprotect(region->base, region->size, PROT_READ | PROT_EXEC)` in `pal_mem_seal_rx`.
  - Surround slot regions with unmapped guard pages (`PROT_NONE`) so sequential overruns fault cleanly.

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
| **Platform-Specific Rules** | **Must preserve `x18`** (Darwin reserved register); **Apple AMX** (if used via `apple-arm64`) must execute `clr` before returning. | Respect System V 128-byte red zone for leaf routines; clear **`DF` (direction flag)** on return. |

> **Important `x18` Observation Caveat on macOS:** As established in `mukoz` ADR-27, native execution on macOS **cannot reliably observe `x18` writes** because the Darwin kernel may zero `x18` across `svc`, signals, or scheduling quanta. Therefore, Kervex relies on `mukoz`'s `emulated` verification (`machine.abi.reserved`—checking both `x18` and `AMX_LEFT_ENABLED`) and static `mukoz sfi check` allowlists to reject `x18` clobbering *before* admission.

---

### 3. `pal_trap` — Fault Containment & Execution Timeout

Contains synchronous hardware faults and bounded execution overruns inside peripheral calls so they cannot terminate the Trusted Core.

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
  - Installs `SA_SIGINFO | SA_ONSTACK` signal handlers on a dedicated `sigaltstack` for `SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, and `SIGTRAP`, extracting `fault_addr` (`si_addr`) and `fault_pc` (`__ss.__pc` on `macos-aarch64`, `RIP` on `linux-x86_64`).
  - On `macos-aarch64`, catching signals via `SA_ONSTACK` (and recording/exiting cleanly) also prevents macOS from writing crash reports into `~/Library/Logs/DiagnosticReports/` on every trapped peripheral fault.
  - Watchdog timing uses `timer_create` + `SIGEV_THREAD_ID` / monotonic checks on `linux-x86_64` and a dedicated watchdog thread / `pthread_kill` (or `RLIMIT_CPU` in forked workers) on `macos-aarch64`.
- **Isolated Worker Mode (`pal::trap::isolated_call`, Implemented — aligned with `mukoz` `host::run`):**
  - Forks an async-signal-safe isolated child process with an `FD_CLOEXEC` result pipe back to the parent, closes all non-essential FDs (`>= 3`), scrubs environment variables, applies resource limits (`RLIMIT_CPU` + `RLIMIT_FSIZE` + `RLIMIT_CORE` on `macos-aarch64` avoiding `RLIMIT_AS` `EINVAL`; adds `RLIMIT_NOFILE` on `linux-x86_64`), installs 128 KiB `SA_ONSTACK` signal handlers, and enforces a parent `poll` + `SIGKILL` watchdog (`IsolatedCallConfig`, `IsolationStatus`, `IsolatedCallOutcome`).
  - **`linux-x86_64`:** Maps `W^X` code, applies `prctl(PR_SET_NO_NEW_PRIVS, 1, ...)` + `prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT, ...)` (`read`, `write`, `_exit`, `sigreturn` only) right before calling `SlotEntryFn`, writes results to the pipe, and terminates via raw `SYS_exit` (`60`).
  - **`macos-aarch64`:** Maps `W^X` code (`mmap(RW)` -> `mprotect(RX)` -> `sys_icache_invalidate`), enters a Seatbelt deny-default profile via `sandbox_init("(version 1)(deny default)", ...)` (`seatbelt_deny_default`) before invoking `SlotEntryFn` (note: Seatbelt returns `EPERM` on forbidden operations rather than killing the process, and `sandbox_init` returns `EPERM` when already inside a nested Seatbelt sandbox, surfaced honestly in `IsolationStatus.sandbox_applied`).

---

### 4. `pal_proc` — Verifier Subprocess & Persistent Worker Execution

Executes `mukoz` CLI checks cleanly with explicit resource limits and deterministic JSON capture, or interfaces with `mukoz::api::check` (which manages the persistent `mukoz-emu-icicle` worker child).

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

- Clears inherited environment variables except an explicit allowlist (`PATH`, `MUKOZ_EMU` if configured by the Core). Never leak host credentials, SSH agent sockets, or `HOME` secrets.
- **`macos-aarch64`:** Uses `posix_spawn` with `POSIX_SPAWN_CLOEXEC_DEFAULT` and `poll`/`kqueue` deadline enforcement.
- **`linux-x86_64`:** Uses `fork`/`execve` (or `posix_spawn`) with `CLOEXEC` pipes, `setrlimit` bounds, and `poll`/`epoll` deadline enforcement.
- **Rust Library Fast Path (`mukoz::api::check`):** When the Core is built in Rust and links `mukoz`, `mukoz::api::check(suite, artifact, store)` reuses a persistent `mukoz-emu-icicle` child process (~0.34–0.55 ms p50 warm vs ~100 ms cold SLEIGH compile), while still keeping the emulator isolated in its own OS process.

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
