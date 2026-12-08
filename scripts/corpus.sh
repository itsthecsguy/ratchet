#!/usr/bin/env bash
# Precision corpus for `ratchet lint`: public repositories with agent guidance
# files, pinned by commit in tests/corpus/manifest.tsv.
#
#   scripts/corpus.sh fetch              clone each repository at its pinned commit
#   scripts/corpus.sh run <ratchet>      lint each one and print the totals per code
#   scripts/corpus.sh check <ratchet>    run, and fail when the counts differ from
#                                        tests/corpus/snapshot.tsv
#   scripts/corpus.sh update <ratchet>   run, and rewrite the snapshot
#
# The repositories are kept in $RATCHET_CORPUS_DIR (default
# ${XDG_CACHE_HOME:-~/.cache}/ratchet-corpus) and are never committed here: only
# the manifest and the counts are. `fetch` needs the network; nothing else
# does, and `cargo test` uses none of this. The full lint output of each
# repository is left in $RATCHET_CORPUS_DIR/results/ for reading.
#
# A changed count is not a failure of the change that caused it: read the
# output, decide whether the new or the lost findings are right, and run
# `update`.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
manifest="$here/tests/corpus/manifest.tsv"
snapshot="$here/tests/corpus/snapshot.tsv"
corpus="${RATCHET_CORPUS_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/ratchet-corpus}"

entries() {
  grep -v '^#' "$manifest" | grep -v '^[[:space:]]*$'
}

fetch() {
  mkdir -p "$corpus/repos"
  local failed=0
  while IFS=$'\t' read -r repo commit; do
    local dir="$corpus/repos/${repo//\//__}"
    if [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null || true)" = "$commit" ]; then
      continue
    fi
    rm -rf "$dir"
    mkdir -p "$dir"
    if git -C "$dir" init -q \
      && git -C "$dir" -c protocol.version=2 fetch -q --depth 1 "https://github.com/$repo.git" "$commit" \
      && git -C "$dir" -c advice.detachedHead=false checkout -q FETCH_HEAD; then
      echo "fetched $repo"
    else
      echo "FAILED  $repo ($commit)" >&2
      rm -rf "$dir"
      failed=$((failed + 1))
    fi
  done < <(entries)
  [ "$failed" -eq 0 ] || { echo "$failed repositories could not be fetched" >&2; return 1; }
}

# Prints "repository<TAB>code<TAB>count" for every code that fired, sorted.
counts() {
  local ratchet="$1"
  mkdir -p "$corpus/results"
  while IFS=$'\t' read -r repo _; do
    local dir="$corpus/repos/${repo//\//__}"
    [ -d "$dir" ] || { echo "missing $repo: run \`scripts/corpus.sh fetch\`" >&2; return 1; }
    local out="$corpus/results/${repo//\//__}.txt"
    # No state, no personal rules, no colour: the output depends on the
    # repository and the binary alone.
    (cd "$dir" && RATCHET_STATE_DIR="$corpus/state" RATCHET_CONFIG_DIR="$corpus/no-config" NO_COLOR=1 \
      "$ratchet" lint . > "$out" 2>&1 < /dev/null) || true
    { grep -oE '^[^ ]+: (error|warning)\[[EW][0-9]+\]' "$out" || true; } | sed -E 's/.*\[([EW][0-9]+)\]$/\1/' | sort | uniq -c \
      | while read -r count code; do printf '%s\t%s\t%s\n' "$repo" "$code" "$count"; done || true
  done < <(entries) | LC_ALL=C sort
}

totals() {
  awk -F'\t' '{ n[$2] += $3; r[$2]++ } END { for (c in n) printf "%s\t%d findings in %d repositories\n", c, n[c], r[c] }' \
    | LC_ALL=C sort
}

ratchet_arg() {
  [ $# -ge 1 ] || { echo "usage: scripts/corpus.sh $cmd <path-to-ratchet>" >&2; exit 2; }
  case "$1" in /*) echo "$1" ;; *) echo "$PWD/$1" ;; esac
}

cmd="${1:-}"
shift || true
case "$cmd" in
  fetch) fetch ;;
  run) counts "$(ratchet_arg "$@")" | totals ;;
  update)
    counts "$(ratchet_arg "$@")" > "$snapshot"
    totals < "$snapshot"
    ;;
  check)
    actual="$(mktemp)"
    trap 'rm -f "$actual"' EXIT
    counts "$(ratchet_arg "$@")" > "$actual"
    if diff -u "$snapshot" "$actual"; then
      echo "corpus: counts match tests/corpus/snapshot.tsv"
    else
      echo "corpus: counts differ from the snapshot (read $corpus/results/, then \`scripts/corpus.sh update\`)" >&2
      exit 1
    fi
    ;;
  *)
    sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
