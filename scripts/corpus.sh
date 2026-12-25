#!/usr/bin/env bash
# Precision corpus for `ratchet lint`: public repositories with agent guidance
# files, pinned by commit in tests/corpus/manifest.tsv.
#
#   scripts/corpus.sh fetch              clone each repository at its pinned commit
#   scripts/corpus.sh run <ratchet>      lint each one and print the totals per code
#   scripts/corpus.sh check <ratchet>    run, and fail when the counts differ from
#                                        tests/corpus/snapshot.tsv
#   scripts/corpus.sh update <ratchet>   run, and rewrite the snapshot
#   scripts/corpus.sh recall <ratchet>   print each reference `recall` missed
#
# Two things are counted for each repository. Precision: what `ratchet lint
# --all .` reports, per code, with the claims it offers a rule for counted
# apart as `W102+rule` (a wrong rule costs more than a wrong warning).
# Recall: every file a guidance file names in backticks, and that exists, is
# moved aside; `recall` is how many of those references lint then reports as
# stale, out of how many there are. The files are moved back afterwards.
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
  restore_moved
  while IFS=$'\t' read -r repo _; do
    local dir="$corpus/repos/${repo//\//__}"
    [ -d "$dir" ] || { echo "missing $repo: run \`scripts/corpus.sh fetch\`" >&2; return 1; }
    local out="$corpus/results/${repo//\//__}.txt"
    # No state, no personal rules, no colour: the output depends on the
    # repository and the binary alone.
    lint_repo "$ratchet" "$dir" > "$out"
    { grep -oE '^[^ ]+: (error|warning)\[[EW][0-9]+\]' "$out" || true; } | sed -E 's/.*\[([EW][0-9]+)\]$/\1/' | sort | uniq -c \
      | while read -r count code; do printf '%s\t%s\t%s\n' "$repo" "$code" "$count"; done || true
    local rules
    rules="$(grep -c '^  hint: enforceable as ' "$out" || true)"
    [ "$rules" -eq 0 ] || printf '%s\t%s\t%s\n' "$repo" "W102+rule" "$rules"
    recall_of "$ratchet" "$repo" "$dir"
  done < <(entries) | LC_ALL=C sort
}

# No state, no personal rules, no colour: the output depends on the
# repository and the binary alone.
lint_repo() {
  (cd "$2" && RATCHET_STATE_DIR="$corpus/state" RATCHET_CONFIG_DIR="$corpus/no-config" NO_COLOR=1 \
    "$1" lint --all . 2>&1 < /dev/null) || true
}

guidance='(^|/)(AGENTS|CLAUDE|GEMINI|SKILL)\.md$|\.mdc$|(^|/)copilot-instructions\.md$'

# Prints "guidance file<TAB>token<TAB>the file it names" for every backticked
# path in a tracked guidance file of the repository in the current directory.
references() {
  git ls-files | { grep -E "$guidance" || true; } | while IFS= read -r file; do
    local base
    base="$(dirname "$file")"
    { grep -oE '`[A-Za-z0-9_.@/-]+`' "$file" || true; } | tr -d '`' | LC_ALL=C sort -u | while IFS= read -r token; do
      # `.git/` is the clone's own, not the repository's: whether
      # `.git/info/exclude` exists depends on the git that made the clone.
      case "$token" in /* | *..* | */ | .git/*) continue ;; esac
      case "$token" in */* | *.*) ;; *) continue ;; esac
      local target
      for target in "$base/$token" "$token"; do
        target="${target#./}"
        if [ -f "$target" ] && ! printf '%s\n' "$target" | grep -qE "$guidance"; then
          printf '%s\t%s\t%s\n' "$file" "$token" "$target"
          break
        fi
      done
    done
  done
}

# Files are moved out of the repository, to $corpus/moved/, and not renamed
# in place: a renamed file is still there for lint to read. The repository
# they came from is named in $corpus/moving, so a run that was killed
# half-way is put right by the next one.
restore_moved() {
  local dir
  [ -f "$corpus/moving" ] || return 0
  dir="$(cat "$corpus/moving")"
  if [ -d "$dir" ] && [ -d "$corpus/moved" ]; then
    (cd "$corpus/moved" && find . -type f | while IFS= read -r path; do
      mv "$path" "$dir/$path"
    done)
  fi
  rm -rf "$corpus/moved" "$corpus/moving"
}

# Prints "repository<TAB>recall<TAB>found/of" and leaves the references that
# were not reported in results/<repository>.missed.txt.
recall_of() {
  local ratchet="$1" repo="$2" dir="$3"
  local refs="$corpus/results/${repo//\//__}.refs.tsv"
  local out="$corpus/results/${repo//\//__}.recall.txt"
  local missed="$corpus/results/${repo//\//__}.missed.txt"
  (cd "$dir" && references) > "$refs"
  : > "$missed"
  local of
  of="$(wc -l < "$refs" | tr -d ' ')"
  [ "$of" -gt 0 ] || return 0
  printf '%s\n' "$dir" > "$corpus/moving"
  cut -f3 "$refs" | LC_ALL=C sort -u | while IFS= read -r target; do
    mkdir -p "$corpus/moved/$(dirname "$target")"
    mv "$dir/$target" "$corpus/moved/$target"
  done
  lint_repo "$ratchet" "$dir" > "$out"
  restore_moved
  local found=0 file token target
  while IFS=$'\t' read -r file token target; do
    if grep -F "warning[W103]: \`$token\` does not exist" "$out" | grep -qE "^(\./)?$(printf '%s' "$file" | sed 's/[][\.*^$+?(){}|]/\\&/g'):[0-9]"; then
      found=$((found + 1))
    else
      printf '%s\t%s\t%s\n' "$file" "$token" "$target" >> "$missed"
    fi
  done < "$refs"
  printf '%s\t%s\t%s\n' "$repo" "recall" "$found/$of"
}

totals() {
  awk -F'\t' '
    $2 == "recall" { split($3, part, "/"); found += part[1]; of += part[2]; repos++; next }
    { n[$2] += $3; r[$2]++ }
    END {
      for (c in n) printf "%s\t%d findings in %d repositories\n", c, n[c], r[c]
      if (of) printf "recall\t%d of %d moved files reported stale (%.0f%%) in %d repositories\n", found, of, 100 * found / of, repos
    }' | LC_ALL=C sort
}

trap restore_moved EXIT

cmd="${1:-}"
shift || true
# The binary is checked here, before anything is run or written: a command
# substitution that fails does not stop the script, and `update` without a
# binary would write a snapshot of nothing.
ratchet=""
case "$cmd" in
  recall | run | update | check)
    [ $# -ge 1 ] || { echo "usage: scripts/corpus.sh $cmd <path-to-ratchet>" >&2; exit 2; }
    case "$1" in /*) ratchet="$1" ;; *) ratchet="$PWD/$1" ;; esac
    [ -f "$ratchet" ] && [ -x "$ratchet" ] || { echo "corpus: $ratchet is not a program" >&2; exit 2; }
    ;;
esac
case "$cmd" in
  fetch) fetch ;;
  recall)
    counts "$ratchet" | totals | grep '^recall'
    cat "$corpus"/results/*.missed.txt
    ;;
  run) counts "$ratchet" | totals ;;
  update)
    # The snapshot is replaced only by counts of the whole corpus.
    actual="$(mktemp)"
    trap 'restore_moved; rm -f "$actual"' EXIT
    counts "$ratchet" > "$actual"
    cp "$actual" "$snapshot"
    totals < "$snapshot"
    ;;
  check)
    actual="$(mktemp)"
    trap 'restore_moved; rm -f "$actual"' EXIT
    counts "$ratchet" > "$actual"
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
