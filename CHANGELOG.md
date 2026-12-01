# Changelog

## Unreleased

- Search stops at the git root, so a stray `.quarry/index` in a parent folder (such as `~`) no longer takes over a nested repo.
- The index file is written with mode 0600, and leftover `index.tmp.*` files are cleaned up.
- `git ls-files` has a 30-second timeout; on timeout quarry walks the folder instead.
- CI runs `cargo test` on Linux and macOS, plus clippy.

## 0.3.1

See the [GitHub releases](https://github.com/bretperry/code-quarry/releases).
