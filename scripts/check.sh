#!/usr/bin/env bash
# The checks CONTRIBUTING.md asks for before a pull request, in one run.
#
#   scripts/check.sh          clippy, the workspace tests (plain, and with the
#                             variables GitHub sets), the release binary, the
#                             end-to-end suite, lint of AGENTS.md, the declared
#                             Rust version
#   scripts/check.sh --long   the same and the long random series
#                             (crates/ratchet-cli/tests/cli/random_input.rs)
#
# Every step runs, whatever happened to the one before it, and prints one line.
# The exit status is 1 when any step failed, so do not pipe this script into
# `tail`: there is nothing to cut. The whole output of a step is in
# target/check/<step>.log, and what failed in it is repeated at the end.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2

long=0
case "$#:${1:-}" in
  0:) ;;
  1:--long) long=1 ;;
  *) echo "usage: scripts/check.sh [--long]" >&2; exit 2 ;;
esac

# Exported, so that Cargo builds where this script looks for the binary, also
# when a Cargo configuration names another target folder.
target="${CARGO_TARGET_DIR:-target}"
case "$target" in /* | [A-Za-z]:*) ;; *) target="$PWD/$target" ;; esac
export CARGO_TARGET_DIR="$target"
logs="$target/check"
rm -rf "$logs"
mkdir -p "$logs" || exit 2
ratchet="$target/release/ratchet"
failed=""

# "1200 passed, 0 failed, 3 ignored" from the summaries of a test log, or the
# last line of the end-to-end suite.
counts() {
  awk '/^test result: /{p += $4; f += $6; i += $8; n++}
    /^e2e: /{e2e = substr($0, 6)}
    END {if (n) printf "  %d passed, %d failed, %d ignored", p, f, i; else if (e2e) printf "  %s", e2e}' "$1"
}

# step <name> <command...>
step() {
  local name="$1" start=$SECONDS status
  shift
  printf '%-12s ' "$name"
  "$@" >"$logs/$name.log" 2>&1
  status=$?
  if [ "$status" -eq 0 ]; then
    printf 'ok      %4ds%s\n' "$((SECONDS - start))" "$(counts "$logs/$name.log")"
  else
    failed="$failed $name"
    printf 'FAILED  %4ds%s  (exit %d)\n' "$((SECONDS - start))" "$(counts "$logs/$name.log")" "$status"
  fi
  return "$status"
}

not_run() { printf '%-12s not run  %s\n' "$1" "$2"; }

# As CI runs them. The first run is a plain terminal even where this script
# runs in a workflow; in the second Ratchet prints as it does on GitHub. Cargo
# turns incremental builds off when CI is set, which would build every crate a
# second time, so both runs get the same value.
workspace_tests() {
  RUSTFLAGS="-D warnings" RATCHET_DEADLINE_SCALE=20 CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-1}" \
    env "$@" cargo test --workspace --locked --no-fail-fast
}

# An older binary proves nothing, so it goes before the build. Where Cargo is
# set to build for a named target, the new one is in another folder.
release_binary() {
  rm -f "$ratchet"
  cargo build --release --locked || return
  [ -x "$ratchet" ] && return
  echo "error: the build made no $ratchet; is build.target set in a Cargo configuration, or CARGO_BUILD_TARGET?"
  return 1
}

long_series() {
  RATCHET_RANDOM_FILES="${RATCHET_RANDOM_FILES:-1500}" \
    cargo test --profile quick -p ratchet-cli --locked --test cli random_input -- --ignored --nocapture
}

echo "ratchet $(git rev-parse --short HEAD), $(git status --porcelain | wc -l | tr -d ' ') uncommitted files, logs in $logs"
step clippy cargo clippy --workspace --all-targets --locked -- -D warnings
step test workspace_tests -u CI -u GITHUB_ACTIONS -u GITHUB_BASE_REF
step test-github workspace_tests CI=true GITHUB_ACTIONS=true GITHUB_BASE_REF=main
if step release release_binary; then
  step e2e bash scripts/e2e.sh "$ratchet"
  step lint-agents "$ratchet" lint AGENTS.md
else
  not_run e2e "no release binary"
  not_run lint-agents "no release binary"
fi
rust="$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' Cargo.toml)"
if rustup toolchain list 2>/dev/null | grep -q "^$rust[-.]"; then
  step msrv cargo "+$rust" check --workspace --locked
else
  not_run msrv "Rust $rust is not installed here; CI checks it"
fi
if [ "$long" -eq 1 ]; then
  step random long_series
fi

if [ -z "$failed" ]; then
  echo "All passed."
  exit 0
fi
for name in $failed; do
  echo
  echo "--- $name: $logs/$name.log"
  grep -nE '^error|^test .* FAILED$|panicked at|^ *FAIL ' "$logs/$name.log" | head -n 20
  tail -n 10 "$logs/$name.log"
done
echo
echo "FAILED:$failed"
exit 1
