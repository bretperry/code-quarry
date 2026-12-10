# Changelog

## 0.4.0

First npm release since 0.2.0 (0.3.0 was tagged but never published).

- New `quarry grep`: exact-text search over the same redacted text `search` prints.
- New `quarry setup`: adds the quarry rule to `AGENTS.md`, `CLAUDE.md` and other agents' rules files; the index refreshes itself, no hooks needed.
- New `quarry sensitive-list` and `quarry env-keys` for guards.
- Redaction covers more shapes (YAML, XML, Terraform, nested secret objects, SQL and netrc passwords) and over-redacts less code.
- Per-command help, tips and `--version`.
- Search stops at the git root, so a stray `.quarry/index` in a parent folder (such as `~`) no longer takes over a nested repo.
- The index file is written with mode 0600, and leftover `index.tmp.*` files are cleaned up.
- `git ls-files` has a 30-second timeout; on timeout quarry walks the folder instead.
- CI runs `cargo test` on Linux and macOS, plus clippy.

## 0.3.0 and earlier

See the [GitHub releases](https://github.com/bretperry/code-quarry/releases).
