# Vendored crates: the check list

A crate patched in through `[patch.crates-io]` has no registry source in `Cargo.lock`, so
`cargo audit`, `cargo deny` and the family's supply audit (which counts the "from crates.io"
packages) no longer see it: a RustSec advisory for it would not be reported for VibeVerify
(RINF-4 of VibeFTP's input review, 2026-10-28). So, by hand:

| Crate | Tracks upstream | Why it is here |
|---|---|---|
| `i-slint-core` | 1.18.1 (crates.io), two hunks | the text repaint fix (below) |

- **Every family supply audit and every dependency bump:** look the name up in the RustSec
  advisory database (`https://rustsec.org/packages/i-slint-core.html`, or `crates/i-slint-core/`
  in a checkout of `rustsec/advisory-db`) and check the affected versions against 1.18.1. An
  advisory that covers it means: move the vendored copy to the fixed release and carry the patch
  over, or drop the patch if upstream has it.
- **Every Slint bump** (the masked password `Field`, SEC-FTP-1, RINF-9): read
  `InternalKeyEvent::shortcut()` in the new `i-slint-core` (`input.rs`): the `Field` drops
  Ctrl+C, Ctrl+X and Ctrl+Insert; if Slint now maps the Windows-classic Ctrl+Insert or
  Shift+Delete to Copy or Cut, the `Field` must drop that key too. Read the `TextInput` mouse
  paths (`items/text.rs`) as well: selecting copies to the selection clipboard, which on Windows
  writes nothing (`SilentClipboardContext`), and 1.18 has no context menu or drag-out. A new
  copy route, or a Linux build (primary selection), needs the masked field to stay out of it.

# vendor/i-slint-core-1.18.1

Slint's `i-slint-core` 1.18.1, unchanged except for one bug fix, used through `[patch.crates-io]`
in Cargo.toml. Remove it (and the patch entry) once Slint ships the fix upstream.

## The bug

A Text that is not drawn for two frames can lose its repaints for good. The software renderer
shapes text through a per-item text layout cache whose entries carry their own dependency
tracker; the item's partial-rendering tracker depends on the text only *through* that entry.
When the cache sweeps (after more than 1024 misses, which a window with changing rows reaches
within seconds), it drops the entries not used in the last two frames, trackers included, and
nothing tells the item. From then on its text changes mark nothing dirty: the status line stays
on "round 4" while the property says "round 75" (seen live in VibeTrace, 2026-10-19).

## The fix (two hunks, marked "VibeWare patch")

- `properties.rs`: `PropertyTracker::mark_dependents_dirty()`, crate-private.
- `item_rendering.rs`: `ItemCache::retain` and `ItemCache::release` mark the dependents of every
  tracker they drop dirty, so the item is drawn once more and registers on a fresh entry.

`tests/repaint.rs` reproduces it headless (the real software renderer with a reused buffer) and
fails without the patch. Upstream (slint-ui/slint master, read 2026-10-20) still has the bug.
An upstream issue is drafted, not filed yet.
