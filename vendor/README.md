# i-slint-core: no longer vendored

Until Slint 1.19 a patched `i-slint-core` 1.18.1 lived here: a Text that was not drawn for two
frames could lose its repaints for good after a text layout cache sweep (seen live in VibeTrace,
2026-10-19). Slint 1.19.1 passes `tests/repaint.rs` as published, so the copy and its patch
entry were removed with the bump (2026-12-06). The test stays as the guard.

# Every Slint bump

- **The masked password `Field`** (SEC-FTP-1, RINF-9): read
  `InternalKeyEvent::shortcut()` in the new `i-slint-core` (`input.rs`): the `Field` drops
  Ctrl+C, Ctrl+X and Ctrl+Insert; if Slint now maps the Windows-classic Ctrl+Insert or
  Shift+Delete to Copy or Cut, the `Field` must drop that key too. Read the `TextInput` mouse
  paths (`items/text.rs`) as well: selecting copies to the selection clipboard, which on Windows
  writes nothing (`SilentClipboardContext`), and 1.18 has no context menu or drag-out. A new
  copy route, or a Linux build (primary selection), needs the masked field to stay out of it.
