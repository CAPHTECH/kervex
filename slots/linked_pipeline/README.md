# Reference Multi-Module Slot: `pipeline.double_inc` (`mukoz.link/1` + `[monitors]`)

Demonstrates a two-module peripheral assembly verified with `mukoz.link/1` and boundary `[monitors]` across **macOS (Apple Silicon / AArch64)** and **x86-64 Linux**, exercising precise **caller vs. callee blame** (`link.<symbol>.requires` vs. `link.<symbol>.ensures`) and per-module hot-swapping via `--module <name>=<file>`.

## Module Layout & Contracts

- **Overall Pipeline (`contract.toml`, `id = "pipeline.double_inc"`):**
  - Input: `n: bv64` (`requires: ult(input.n, bv64(0x10000))`)
  - Result: `out: bv64` (`ensures: result.out == (input.n + input.n + bv64(1))`)
- **Monitored Callee (`transform/contract.toml`, `id = "pipeline.transform_apply"`):**
  - Input: `x: bv64` (`requires: ult(input.x, bv64(0x10000))`)
  - Result: `y: bv64` (`ensures: result.y == (input.x + input.x)`)
- **Link Manifests (`link.aarch64.toml` & `link.x86_64.toml`):**
  - `schema = "mukoz.link/1"`
  - Modules: `main` (`exports = { run = 0 }`) and `transform` (`exports = { apply = 0 }`)
  - Read-only import table: `import_table_addr = 0x80000f0000` on `macos-aarch64` (16 KiB aligned, above macOS 4 GiB `__PAGEZERO`, natively mappable via `kervex run-linked` and `LinkedAssembly`) and default `0x000f0000` on `linux-x86_64`, with `[imports] 0 = "transform.apply"`
  - Boundary monitor: `[monitors] "transform.apply" = "transform/suite.{aarch64,x86_64}.toml"`
- **Owner Policy Template (`policy.example.toml`):**
  - Reference `[[native_trial_zones]]` configuration for differential `executors = ["emulated", "native-routine"]` checks.

---

## `macos-aarch64` (`aarch64/raw/apple-arm64/none`)

Suite: [`suite.aarch64.toml`](./suite.aarch64.toml) | Link: [`link.aarch64.toml`](./link.aarch64.toml)

### Good Binaries

- `bindings/macos-aarch64/main.bin` (32 bytes, SHA-256 `5bfa3e0b...4017b3a1`):
  ```asm
  stp  x29, x30, [sp, #-16]!
  movz x16, #0x80, lsl #32     // import table base 0x80000f0000 (above macOS __PAGEZERO)
  movk x16, #0xf, lsl #16
  ldr  x16, [x16, #0]          // slot 0 -> transform.apply
  blr  x16
  add  x0, x0, #1              // 2*n + 1
  ldp  x29, x30, [sp], #16
  ret
  ```
- `bindings/macos-aarch64/transform.bin` (8 bytes, SHA-256 `51086507...26f2a169`):
  ```asm
  add  x0, x0, x0              // 2*x
  ret
  ```

### Blame Mutants (`macos-aarch64`)

| File | Swap Flag | Defect | Expected `mukoz check --gate` |
| :--- | :--- | :--- | :--- |
| `mut_bad_transform.bin` (8 B) | `--module transform=...` | Returns `x + 1` instead of `2*x` | Exit `11` — `REJECT`, `link.transform.apply.ensures`, **blame: `callee`** |
| `mut_bad_caller.bin` (40 B, SHA-256 `3e32a869...04a0351b`) | `--module main=...` | Adds `0x10000` to `x0` before calling `transform.apply` | Exit `11` — `REJECT`, `link.transform.apply.requires`, **blame: `caller`**, `return_to: "main+0x1c"` |

---

## `linux-x86_64` (`x86_64/raw/sysv-x86_64/none`)

Suite: [`suite.x86_64.toml`](./suite.x86_64.toml) | Link: [`link.x86_64.toml`](./link.x86_64.toml)

### Good Binaries

- `bindings/linux-x86_64/main.bin` (21 bytes, SHA-256 `586158b2...68003734`):
  ```asm
  sub  rsp, 8                  // 16-byte SysV alignment before call
  mov  rax, 0xf0000
  call qword ptr [rax]         // slot 0 -> transform.apply
  inc  rax                     // 2*n + 1
  add  rsp, 8
  ret
  ```
- `bindings/linux-x86_64/transform.bin` (5 bytes, SHA-256 `28e07954...2d538ea6`):
  ```asm
  lea  rax, [rdi + rdi]        // 2*x
  ret
  ```

### Blame Mutants (`linux-x86_64`)

| File | Swap Flag | Defect | Expected `mukoz check --gate` |
| :--- | :--- | :--- | :--- |
| `mut_bad_transform.bin` (5 B) | `--module transform=...` | `lea rax, [rdi + 1]` | Exit `11` — `REJECT`, `link.transform.apply.ensures`, **blame: `callee`** |
| `mut_bad_caller.bin` (28 B) | `--module main=...` | `add rdi, 0x10000` before `call` | Exit `11` — `REJECT`, `link.transform.apply.requires`, **blame: `caller`**, `return_to: "main+0x14"` |

---

## Reproducible Verification

```sh
STORE=/tmp/kervex-mukoz-linked
mukoz platform probe --store "$STORE"
mukoz platform qualify --isa aarch64 --store "$STORE"
mukoz platform qualify --isa x86_64  --store "$STORE"

# Good linked pipelines (exit 0, ACCEPT_WITHIN_SCOPE):
mukoz check slots/linked_pipeline/suite.aarch64.toml --store "$STORE" --gate
mukoz check slots/linked_pipeline/suite.x86_64.toml  --store "$STORE" --gate

# Callee blame (exit 11, REJECT, link.transform.apply.ensures, blame=callee):
mukoz check slots/linked_pipeline/suite.aarch64.toml \
  --module transform=slots/linked_pipeline/bindings/macos-aarch64/mut_bad_transform.bin \
  --store "$STORE" --gate

# Caller blame (exit 11, REJECT, link.transform.apply.requires, blame=caller, return_to=main+0x1c):
mukoz check slots/linked_pipeline/suite.aarch64.toml \
  --module main=slots/linked_pipeline/bindings/macos-aarch64/mut_bad_caller.bin \
  --store "$STORE" --gate

# Verify, then execute exactly the accepted macOS AArch64 module set natively via Kervex (returns 2*21 + 1 = 43):
cargo run --bin kervex -- run-linked \
  --suite slots/linked_pipeline/suite.aarch64.toml \
  --entry main.run \
  --arg-u64 21 \
  --store "$STORE"
```
