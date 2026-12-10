# `core.sanitize_bytes` — Dogfooded Untrusted Text Byte Sanitizer (`SlotEntryFn`)

`core.sanitize_bytes` is a verified pure-compute peripheral leaf slot (`sfi_profile = "aarch64-leaf-v1"` on `macos-aarch64`) that enforces byte-level control/DEL neutralization (`< 0x20` except `\t`/`\n`, plus `0x7f` replaced with `?`) inside bounded `[dst]` memory.

- **Contract**: [`contract.toml`](contract.toml) guarantees that either `len(src) <= len(dst)` (returning `len(src)`, sanitizing `dst[0..len(src)]`, and leaving `dst[len(src)..]` untouched) or `dst` is completely untouched (returning `-1`).
- **Live Core Integration**: When promoted in `AgentLoopHost`, `sanitize_untrusted_via_slot` executes this routine natively in `W^X` memory (with ANSI CSI stripping and automatic fallback to Rust `sanitize_untrusted_text` when unpromoted or on fault).
