# Ratchet: guidance for coding agents

Ratchet is a Cargo workspace of seven crates. [ARCHITECTURE.md](ARCHITECTURE.md) has the crate map and the hook contracts, and [CONTRIBUTING.md](CONTRIBUTING.md) lists the checks a pull request has to pass.

This file is checked by Ratchet itself: CI runs `ratchet lint AGENTS.md` with the binary it has just built, so a rule block that does not parse or an example its rule gets wrong fails the build.

## workspace-tests-fresh

Run the workspace tests after your last edit to a crate. They must pass.

```rule
when: finish
level: enforce
require: cargo test
after: crates/**, src/**
ok: edit crates/ratchet-core/src/stop.rs -> run cargo test --workspace -> stop
bad: edit crates/ratchet-core/src/stop.rs -> stop
```

## no-local-publish

The release workflow publishes the crates in dependency order when a `v*` tag is pushed. Never run `cargo publish` by hand.

```rule
when: run
level: enforce
deny: cargo publish *
say: The release workflow publishes the crates when a tag is pushed; a local publish cannot be undone.
ok: cargo build --release
bad: cargo publish -p ratchet-cli
```

## Guidelines

- Clippy runs with `-D warnings` on every target, and the tests run with `RUSTFLAGS="-D warnings"`.
- Output is deterministic: use `BTreeMap` and `BTreeSet` where order reaches a file, a message or a stamp.
- The hook path has a budget of 5 ms at the median and fails open on an internal error. A change there needs a reason and a measurement.
- Before a pull request, run `bash scripts/check.sh`: one line per check and a real exit status. It does not count as the run the rule above asks for; run `cargo test --workspace` as a command of its own as well.
- Rebuild a binary to try something with `cargo build --profile quick` (`target/quick/ratchet`). Timings and the last end-to-end run use `--release`.
- The package in `crates/ratchet-core` is `ratchet-rules-core`; every other package has the name of its folder.
- Every crate has `#![forbid(unsafe_code)]`.
- A new rule kind, lint code, harness adapter or bug fix comes with a test. `bash scripts/e2e.sh target/release/ratchet` covers all nine harnesses.
