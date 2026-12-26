#!/usr/bin/env sh
# Runs the installed `ratchet` for the hooks `ratchet-check-installed` and
# `ratchet-lint-installed` of .pre-commit-hooks.yaml:
#
#   scripts/pre-commit-installed.sh check --staged
#
# pre-commit and prek start it from their clone of this repository at the `rev`
# of the user's configuration, so Cargo.toml beside it says which version that
# is. The installed one must be that version or a newer one. Whatever keeps
# this script from knowing that is a failure: a hook that passes without a
# check is worse than one that stops the commit.
set -u

fail() {
  printf 'ratchet: %s\nNothing was checked, so this hook fails. %s\n' "$1" "$2" >&2
  exit 1
}

# at_least 0 10 2 0 9 0: is version 0.10.2 the same as 0.9.0 or newer?
at_least() {
  [ "$1" -gt "$4" ] || { [ "$1" -eq "$4" ] && {
    [ "$2" -gt "$5" ] || { [ "$2" -eq "$5" ] && [ "$3" -ge "$6" ]; }
  }; }
}

number='\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)'
manifest="$(dirname "$0")/../Cargo.toml"
needed="$(sed -n "/^version = /{s/^version = \"$number\".*/\1/p;q;}" "$manifest")"
[ -n "$needed" ] || fail "cannot read the version this hook needs from $manifest." \
  "Remove the clone with \`pre-commit clean\` or \`prek clean\` and run the hook again."

source="use the hook without \`-installed\`, which builds its own"
install="Install Ratchet $needed or newer (https://github.com/itsthecsguy/ratchet#install--update), or $source."
found="$(command -v ratchet)" || fail "there is no \`ratchet\` on PATH." "$install"
version="$(ratchet --version 2>/dev/null | sed -n "1s/^ratchet $number\$/\1/p")"
[ -n "$version" ] || fail "\`$found --version\` does not name a version of Ratchet." "$install"

# Unquoted, to be split at the dots: both are digits and dots only.
# shellcheck disable=SC2086
(IFS=. && at_least $version $needed) ||
  fail "the installed \`ratchet\` ($found) is $version, and the \`rev\` of this hook needs $needed or newer." \
    "Run \`ratchet update\`, or $source."

exec ratchet "$@"
