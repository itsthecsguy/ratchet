# Contributing to Ratchet

Thanks for your interest in contributing to Ratchet!

## Prerequisites

- Rust 1.85+ builds the crates; the tests and Clippy run on the current stable toolchain (`rustup`, with `clippy`)
- `git` and `bash` (for end-to-end tests)

## Architecture Overview

Ratchet is a Cargo workspace with 7 crates (`#![forbid(unsafe_code)]` everywhere):

- `ratchet-core` — pure types, rule matching, artifact/freshness evaluation, message rendering
- `ratchet-shell` — shell command lexer & wrapper unwrapping
- `ratchet-syntax` — strict `checks.yaml` and inline ```` ```rule ```` / ```` ```scenario ```` parsers
- `ratchet-io` — git queries, plan discovery/caching, harness hook writers, local state
- `ratchet-hook` — low-latency tool-call hook handlers with strict exit discipline
- `ratchet-modeltest` — `ratchet test --models` sandbox runner and harness drivers
- `ratchet-cli` — CLI commands, `ratchet lint`, starter packs, toolchain detection

See [ARCHITECTURE.md](ARCHITECTURE.md), [docs/GUIDE.md](docs/GUIDE.md), and [docs/SKILL-FORMAT.md](docs/SKILL-FORMAT.md) for detailed design contracts.

## Local Checks

Before opening a pull request, run the full check suite:

```sh
cargo clippy --workspace --all-targets -- -D warnings
RUSTFLAGS="-D warnings" cargo test --workspace
cargo build --release
bash scripts/e2e.sh target/release/ratchet
```

## Precision corpus

`tests/corpus/manifest.tsv` pins 80 public repositories that have agent guidance files, and `tests/corpus/snapshot.tsv` records two things about each. The repositories are fetched into a cache and never committed; `cargo test` does not use them and needs no network.

- **Precision:** how many diagnostics of each code `ratchet lint --all .` reports. `W102+rule` counts the claims lint offers a rule for, apart from the claims it only lists.
- **Recall:** every file a guidance file names in backticks, and that exists, is moved out of the repository; `recall 7/9` means lint then reported seven of the nine references as stale. The files are moved back afterwards. The number is low by design where lint stays quiet (a bare file name, a path whose first directory is missing too), so compare it between two binaries and do not read it as a score.

```sh
bash scripts/corpus.sh fetch                          # once: clone each repository at its pinned commit
bash scripts/corpus.sh check target/release/ratchet   # fail when a count differs from the snapshot
bash scripts/corpus.sh update target/release/ratchet  # rewrite the snapshot
bash scripts/corpus.sh recall target/release/ratchet  # list each moved file lint did not report
```

Run `check` after a change to a lint check or to the rules lint proposes. A changed count is not a failure in itself: read the output in `~/.cache/ratchet-corpus/results/`, decide whether each new or lost finding is right, and run `update`. A false positive found this way gets a test built from the sentence that caused it (see `crates/ratchet-cli/tests/cli/v020_precision.rs`), and so does a stale reference a change stopped reporting.

## Guidelines

- Keep changes focused, deterministic (`BTreeMap`/`BTreeSet`), and warning-free.
- Preserve the hook hot-path budget (< 5 ms median) and fail-open guarantees on internal errors.
- Add unit or integration tests for new rules, lint diagnostics, harness adapters, or bug fixes.
- Licensed under the [MIT License](LICENSE); contributions are submitted under the same terms.
