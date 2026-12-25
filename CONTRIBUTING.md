# Contributing to Ratchet

Thanks for your interest in contributing to Ratchet!

## Prerequisites

- Rust 1.85+ builds the crates; the tests and Clippy run on the current stable toolchain (`rustup`, with `clippy`)
- `git` and `bash` (for end-to-end tests)

## Architecture Overview

Ratchet is a Cargo workspace with 7 crates (`#![forbid(unsafe_code)]` everywhere):

- `ratchet-core` (package `ratchet-rules-core`: `cargo test -p ratchet-rules-core`) — pure types, rule matching, artifact/freshness evaluation, message rendering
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
bash scripts/check.sh
```

It runs every step below even when one fails, prints one line for each, keeps the whole output in `target/check/<step>.log`, and exits 1 when any step failed:

```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTFLAGS="-D warnings" RATCHET_DEADLINE_SCALE=20 cargo test --workspace --locked --no-fail-fast
# the same tests again with CI=true GITHUB_ACTIONS=true GITHUB_BASE_REF=main: Ratchet prints differently on GitHub
cargo build --release --locked
bash scripts/e2e.sh target/release/ratchet
target/release/ratchet lint AGENTS.md
cargo +1.85 check --workspace --locked   # when that toolchain is installed
```

The `workspace-tests-fresh` rule in [AGENTS.md](AGENTS.md) asks for `cargo test` as a command Ratchet can see, so an agent runs `cargo test --workspace` as well.

### While you work

`cargo build --profile quick` makes a working binary, `target/quick/ratchet`, in a few seconds after an edit. Use it to try a command, and for `scripts/e2e.sh` and `scripts/corpus.sh` until the last run. It is neither small nor fast, and it has the debug checks of a test build: `scripts/timing.py` and the last run before a pull request take the `--release` binary.

`cargo test` tries a short series of guidance files and command lines made at random. After a change to a parser, a lint check or an `init` template, run the long one, or `bash scripts/check.sh --long`:

```sh
RATCHET_RANDOM_FILES=1500 cargo test --profile quick -p ratchet-cli --test cli random_input -- --ignored
```

It is split over all processors; `RATCHET_RANDOM_SHARDS=2` leaves some free. A workflow runs it each week from a new seed.

To wait for a command in the background, wait for its process (`wait`, or `tail --pid=<pid> -f /dev/null`). A loop such as `until ! pgrep -f "<name>"` finds its own command line and never ends.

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

## Releasing

The release workflow builds, attests and publishes everything when a `v*` tag is pushed. Never run `cargo publish` by hand.

1. On a branch, set the version in `Cargo.toml` (`[workspace.package]` and each crate under `[workspace.dependencies]`), run `cargo check --workspace` so that `Cargo.lock` follows, and set `rev:` in the pre-commit example of `docs/GUIDE.md`.
2. In `CHANGELOG.md`, move the entries under `[Unreleased]` to `## [X.Y.Z] - <date>`. The date is the UTC day of this commit; leave it when the tag lands a day later.
3. Run `bash scripts/check.sh --long` and `bash scripts/corpus.sh check target/release/ratchet`, open the pull request, and merge it when CI has passed.
4. Wait until CI has passed on the merge commit on `main` as well. The release checks that commit, not the pull request.
5. Tag the merge commit, check the tag while it is still local, and only then push it:

   ```sh
   git fetch origin
   git tag -a vX.Y.Z -m "Release vX.Y.Z" <merge commit>
   bash scripts/release-preflight.sh vX.Y.Z   # needs a logged-in gh
   git push origin vX.Y.Z
   ```

If the preflight says a job is still running, nothing is lost: wait and run it again.

## Guidelines

- Keep changes focused, deterministic (`BTreeMap`/`BTreeSet`), and warning-free.
- Preserve the hook hot-path budget (< 5 ms median) and fail-open guarantees on internal errors.
- Add unit or integration tests for new rules, lint diagnostics, harness adapters, or bug fixes.
- Licensed under the [MIT License](LICENSE); contributions are submitted under the same terms.
