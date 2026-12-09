# Reference Peripheral Slot: `slot.xor_transform` (Static Slot Surgery, ADR-33)

Demonstrates `mukoz` **static slot surgery** (`[artifact] base` + `slot = { offset, len }`) over Kervex's `pal::abi::SlotEntryFn` C-ABI on both **macOS (Apple Silicon / AArch64)** and **x86-64 Linux**, sharing [`contract.toml`](./contract.toml).

## Concept & Contract

A prebuilt outer shell (`base.bin`) implements bounds checking, loop iteration, byte load, a **4-byte replaceable inner transform window (`slot`)**, byte store, and return epilogue. In `base.bin`, the 4-byte slot contains `nop` padding (an identity copy).

[`contract.toml`](./contract.toml) requires:
- When `in_len <= out_cap`: `dst[i] == src[i] ^ 0x0f` for all `0 <= i < in_len`, tail bytes `dst[in_len..out_cap]` preserved, return `in_len as i64`.
- When `in_len > out_cap`: `dst` untouched, return `-1` (`0xffff_ffff_ffff_ffff`).

At load time, `mukoz` verifies that the candidate binary has the exact byte length of `base.bin` and differs **only** inside `[slot.offset, slot.offset + slot.len)` — any modification outside the slot fails immediately with `SLOT_MISMATCH` (exit `2`).

---

## `macos-aarch64` (`aarch64/raw/apple-arm64/none`)

Suite: [`suite.aarch64.toml`](./suite.aarch64.toml) | Binding: [`bindings/macos-aarch64/binding.toml`](./bindings/macos-aarch64/binding.toml)
- Slot window: `slot = { offset = 24, len = 4 }` (byte range `[0x18, 0x1c)`)
- SFI policy: `sfi_profile = "aarch64-leaf-v1"`

### Assembly Layout (56 bytes)

```asm
// offset  word (LE)    instruction
// 0x00    5f 00 04 eb  cmp   x2, x4
// 0x04    68 01 00 54  b.hi  0x30
// 0x08    05 00 80 d2  mov   x5, #0
// 0x0c    bf 00 02 eb  cmp   x5, x2
// 0x10    c0 00 00 54  b.eq  0x28
// 0x14    26 68 65 38  ldrb  w6, [x1, x5]
// --- SLOT [0x18, 0x1c) ---
// 0x18    1f 20 03 d5  nop               (base.bin)
// 0x18    c6 0c 00 52  eor   w6, w6, #0xf (good_slot.bin)
// -------------------------
// 0x1c    66 68 25 38  strb  w6, [x3, x5]
// 0x20    a5 04 00 91  add   x5, x5, #1
// 0x24    fa ff ff 17  b     0x0c
// 0x28    e0 03 02 aa  mov   x0, x2
// 0x2c    c0 03 5f d6  ret
// 0x30    00 00 80 92  mov   x0, #-1     (bad_outside_slot.bin alters byte 0x30 -> mov x0, #-2)
// 0x34    c0 03 5f d6  ret
```

| File | SHA-256 | Diff vs `base.bin` | Expected `mukoz check --gate` |
| :--- | :--- | :--- | :--- |
| `base.bin` | `581345b7...315843` | none | Exit `11` — `REJECT` (`slot.xor_transform/dst_xor_or_untouched`) |
| `good_slot.bin` | `4e6feb26...6e990b8` | bytes `[24, 28)` only | Exit `0` — `ACCEPT_WITHIN_SCOPE` |
| `bad_outside_slot.bin` | `d1f91f00...fb4112` | bytes `[24, 28)` + byte `48` (`0x30`) | Exit `2` — `SLOT_MISMATCH` |

---

## `linux-x86_64` (`x86_64/raw/sysv-x86_64/none`)

Suite: [`suite.x86_64.toml`](./suite.x86_64.toml) | Binding: [`bindings/linux-x86_64/binding.toml`](./bindings/linux-x86_64/binding.toml)
- Slot window: `slot = { offset = 16, len = 4 }` (byte range `[0x10, 0x14)`)

### Assembly Layout (38 bytes)

```asm
// offset  bytes                 instruction (Intel syntax)
// 0x00    49 39 d0              cmp   r8, rdx
// 0x03    72 19                 jb    0x1e
// 0x05    31 c0                 xor   eax, eax
// 0x07    48 39 d0              cmp   rax, rdx
// 0x0a    74 11                 je    0x1d
// 0x0c    44 8a 0c 06           mov   r9b, byte ptr [rsi + rax]
// --- SLOT [0x10, 0x14) ---
// 0x10    90 90 90 90           nop; nop; nop; nop  (base.bin)
// 0x10    41 80 f1 0f           xor   r9b, 0x0f     (good_slot.bin)
// -------------------------
// 0x14    44 88 0c 01           mov   byte ptr [rcx + rax], r9b
// 0x18    48 ff c0              inc   rax
// 0x1b    eb ea                 jmp   0x07
// 0x1d    c3                    ret
// 0x1e    48 c7 c0 ff ff ff ff  mov   rax, -1       (bad_outside_slot.bin alters byte 0x21 -> -2)
// 0x25    c3                    ret
```

| File | SHA-256 | Diff vs `base.bin` | Expected `mukoz check --gate` |
| :--- | :--- | :--- | :--- |
| `base.bin` | `80ca9269...6d7c88` | none | Exit `11` — `REJECT` (`slot.xor_transform/dst_xor_or_untouched`) |
| `good_slot.bin` | `83283d30...b22d04` | bytes `[16, 20)` only | Exit `0` — `ACCEPT_WITHIN_SCOPE` |
| `bad_outside_slot.bin` | `a802e77d...06bdad` | bytes `[16, 20)` + byte `33` (`0x21`) | Exit `2` — `SLOT_MISMATCH` |

---

## Reproducible Verification

```sh
STORE=/tmp/kervex-mukoz-store
mukoz check slots/slot_surgery/suite.aarch64.toml --store "$STORE" --gate
mukoz check slots/slot_surgery/suite.x86_64.toml  --store "$STORE" --gate

# Expect exit 2 (SLOT_MISMATCH):
mukoz check slots/slot_surgery/suite.aarch64.toml \
  --artifact slots/slot_surgery/bindings/macos-aarch64/bad_outside_slot.bin \
  --store "$STORE" --gate
```
