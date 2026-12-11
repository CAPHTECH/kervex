# `tty.line_editor` (`mukoz.link/1` Multi-Module REPL Line Editor State Machine)

Pure, contract-verified `mukoz.link/1` assembly dogfooded by Kervex's interactive REPL shell (`read_tty_line_with_editor`), separating terminal I/O (`src/loop_host.rs`) from buffer/cursor editing logic (`slots/tty_line_editor/`).

## Modules

- `main` (`main.step`, `SlotEntryFn` C-ABI): validates wire headers, queries `cursor.plan` via read-only `[imports]` slot `0`, validates returned `new_cursor`/`new_len`/`action`, and copies UTF-32 code points into `dst`.
- `cursor` (`cursor.plan(op, cursor, len) -> plan`, leaf `sfi_profile = "aarch64-leaf-v1"`): computes `(new_cursor, new_len, action)` for editing operations (`1=INSERT`, `2=BACKSPACE`, `3=MOVE_LEFT`, `4=MOVE_RIGHT`, `5=DELETE_FORWARD`, `6=HOME`, `7=END`, `8=CLEAR_LINE`), verified both standalone and via `[monitors]`.

## Open-World Extensibility (`/extend`)

The seed binaries treat operations `9+` as a no-op, and so does Core's Rust fallback. Core already sends Ctrl-K as `9=KILL_TO_END` and Ctrl-W as `10=DELETE_WORD_BACKWARD`, so those keys start working once `/extend` adds machine code for them. The seed contracts deliberately leave them unconstrained (only `cursor.plan_in_bounds` applies), so `/extend` can append guarantees for them without contradicting existing clauses, and `main.step` already supports `action = 3` (`TRUNCATE_TO_NEW_LEN`). Using `/extend tty.line_editor --module cursor ...` monotonically appends new `[[ensures]]` and `[generate.vars.*]` cases to `<home>/slots/`, verifies both the leaf and monitored assemblies via `mukoz check --gate`, and hot-swaps `cursor` live without restarting Kervex.
