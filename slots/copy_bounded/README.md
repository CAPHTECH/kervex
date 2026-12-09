# Reference Peripheral Slot: `slot.copy_bounded`

Cross-platform bounded byte-copy routine implementing Kervex's exact `pal::abi::SlotEntryFn` C-ABI contract across **macOS (Apple Silicon / AArch64)** and **x86-64 Linux**, sharing a single ISA-independent [`contract.toml`](./contract.toml).

## Calling Convention & Contract

```c
int64_t copy_bounded(
    pal_host_ctx_t* ctx,     // AArch64: x0  | x86_64: rdi
    const uint8_t*  in_ptr,  // AArch64: x1  | x86_64: rsi
    size_t          in_len,  // AArch64: x2  | x86_64: rdx
    uint8_t*        out_ptr, // AArch64: x3  | x86_64: rcx
    size_t          out_cap  // AArch64: x4  | x86_64: r8
); // returns int64_t in x0 / rax
```

- When `in_len <= out_cap`: copies `in_ptr[0..in_len]` into `out_ptr[0..in_len]`, preserves `out_ptr[in_len..out_cap]`, and returns `in_len as i64`.
- When `in_len > out_cap`: leaves `out_ptr` completely untouched and returns `-1` (`0xffff_ffff_ffff_ffff`).
- Leaf routine: zero stack frames, zero callee-saved register writes, no syscalls (`[effects] allow = []`), and compliant with `sfi_profile = "aarch64-leaf-v1"` on AArch64.

---

## `macos-aarch64` (`aarch64/raw/apple-arm64/none`)

Suite: [`suite.aarch64.toml`](./suite.aarch64.toml) | Binding: [`bindings/macos-aarch64/binding.toml`](./bindings/macos-aarch64/binding.toml)

### Verified Good Binary: `bindings/macos-aarch64/copy_bounded.bin` (52 bytes)

```asm
// SHA-256: d74e22f7b932f2cbcfb1390299a2ac7045c14cc2808d3b32dbe838e1d3f56257
// offset  word (LE)    instruction
// 0x00    5f 00 04 eb  cmp   x2, x4          // in_len vs out_cap
// 0x04    48 01 00 54  b.hi  0x2c            // overflow -> return -1
// 0x08    05 00 80 d2  mov   x5, #0          // i = 0
// 0x0c    bf 00 02 eb  cmp   x5, x2          // i == in_len?
// 0x10    a0 00 00 54  b.eq  0x24            // done -> return in_len
// 0x14    26 68 65 38  ldrb  w6, [x1, x5]    // tmp = src[i]
// 0x18    66 68 25 38  strb  w6, [x3, x5]    // dst[i] = tmp
// 0x1c    a5 04 00 91  add   x5, x5, #1      // i += 1
// 0x20    fb ff ff 17  b     0x0c            // loop
// 0x24    e0 03 02 aa  mov   x0, x2          // return in_len
// 0x28    c0 03 5f d6  ret
// 0x2c    00 00 80 92  mov   x0, #-1         // return -1
// 0x30    c0 03 5f d6  ret
```

### Negative Fixtures (`macos-aarch64`)

| File | Bytes | Defect | Expected `mukoz check --gate` |
| :--- | :---: | :--- | :--- |
| `mut_wrong_result.bin` | 52 | Returns `in_len + 1` (`add x0, x2, #1` at `0x24`) | Exit `11` — `REJECT` (`slot.copy_bounded/written_or_error`) |
| `mut_infinite_loop.bin` | 4 | Infinite loop (`00 00 00 14` = `b .`) | Exit `10` — `HOLD` (`BUDGET_EXHAUSTED`) |
| `mut_sfi_x18.bin` | 12 | Writes Darwin-reserved `x18` (`mov x18, #1; mov x0, #0; ret`) | Exit `2` — `SFI_VIOLATION` |

---

## `linux-x86_64` (`x86_64/raw/sysv-x86_64/none`)

Suite: [`suite.x86_64.toml`](./suite.x86_64.toml) | Binding: [`bindings/linux-x86_64/binding.toml`](./bindings/linux-x86_64/binding.toml)

### Verified Good Binary: `bindings/linux-x86_64/copy_bounded.bin` (34 bytes)

```asm
// SHA-256: 228986821b8ee01df4c8aec84dc8854810a8c6ab9abf94ccbf4cebbe0c994160
// offset  bytes                 instruction (Intel syntax)
// 0x00    49 39 d0              cmp   r8, rdx
// 0x03    72 15                 jb    0x1a
// 0x05    31 c0                 xor   eax, eax
// 0x07    48 39 d0              cmp   rax, rdx
// 0x0a    74 0d                 je    0x19
// 0x0c    44 8a 0c 06           mov   r9b, byte ptr [rsi + rax]
// 0x10    44 88 0c 01           mov   byte ptr [rcx + rax], r9b
// 0x14    48 ff c0              inc   rax
// 0x17    eb ee                 jmp   0x07
// 0x19    c3                    ret
// 0x1a    48 c7 c0 ff ff ff ff  mov   rax, -1
// 0x21    c3                    ret
```

### Negative Fixtures (`linux-x86_64`)

| File | Bytes | Defect | Expected `mukoz check --gate` |
| :--- | :---: | :--- | :--- |
| `mut_wrong_result.bin` | 37 | Adds `inc rax` before `ret` (`in_len + 1`) | Exit `11` — `REJECT` (`slot.copy_bounded/written_or_error`) |
| `mut_infinite_loop.bin` | 2 | Infinite loop (`eb fe` = `jmp .`) | Exit `10` — `HOLD` (`BUDGET_EXHAUSTED`) |

---

## Reproducible Verification

```sh
STORE=/tmp/kervex-mukoz-store
mukoz platform probe --store "$STORE"
mukoz platform qualify --isa aarch64 --store "$STORE"
mukoz platform qualify --isa x86_64  --store "$STORE"

mukoz check slots/copy_bounded/suite.aarch64.toml --store "$STORE" --gate
mukoz check slots/copy_bounded/suite.x86_64.toml  --store "$STORE" --gate
```
