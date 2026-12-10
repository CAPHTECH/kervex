# `tty.char_width` — Live Dogfooded REPL Display Width Assembly (`mukoz.link/1`)

`tty.char_width` moves Kervex's Unicode / East Asian Width classification out of monolithic Rust code into a `mukoz`-verified, hot-swappable two-module native assembly invoked directly by Kervex's interactive REPL (`src/loop_host.rs`) during Backspace and Ctrl-U line editing.

## Architecture

- **`main.width(cp: u64) -> u64`**: Classifies C0/C1 control codes and combining / zero-width codepoints (`0`), otherwise calls `[imports] 0` (`wide.is_wide`) and returns `is_wide + 1` (`1` or `2`).
- **`wide.is_wide(cp: u64) -> u64`**: Pure ALU leaf routine (`sfi_profile = "aarch64-leaf-v1"` on `macos-aarch64`) returning `1` for Hangul, Hiragana, Katakana, CJK Unified Ideographs, Fullwidth forms, and Emoji blocks, or `0` otherwise.
- **`import_table_addr`**: `0x80000e0000` (`macos-aarch64`) / `0x000e0000` (`linux-x86_64`).
- **Safe Fallback**: If `tty.char_width` is not yet verified/loaded or traps under `pal::trap`, `AgentLoopHost::resolve_char_display_width` deterministically falls back to the trusted Rust width classifier without interrupting the terminal session.
