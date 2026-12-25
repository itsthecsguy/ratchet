#!/usr/bin/env bash
# Checks a release tag before anything built from it is published:
#
#   1. the tag's commit is on `main`;
#   2. CI ran on that commit, and every `Test (<os>)` job of it passed.
#
# Usage: scripts/release-preflight.sh <tag>
#
# The release workflow runs this for a pushed tag. It needs `git`, `gh`
# (with GH_TOKEN set, or a login) and a clone that has `origin/main` and the
# tag. A tag can be pushed before CI has finished on its commit: this waits
# for it, RATCHET_PREFLIGHT_WAIT seconds at most (45 minutes), asking every
# RATCHET_PREFLIGHT_POLL seconds (20). A failed check ends it at once. A
# check that is red only because GitHub had no runner for a job is waited for,
# as that job can be run again.
set -euo pipefail

tag="${1:?usage: scripts/release-preflight.sh <tag>}"
repo="${GITHUB_REPOSITORY:-itsthecsguy/ratchet}"
jobs=("Test (ubuntu-latest)" "Test (macos-latest)" "Test (windows-latest)")

sha="$(git rev-parse --verify --quiet "refs/tags/${tag}^{commit}")" || {
  echo "ERROR: no tag '${tag}' in this clone" >&2
  exit 1
}
git rev-parse --verify --quiet "refs/remotes/origin/main^{commit}" >/dev/null || {
  echo "ERROR: this clone has no origin/main (fetch it, or check out with fetch-depth: 0)" >&2
  exit 1
}
if ! git merge-base --is-ancestor "$sha" refs/remotes/origin/main; then
  echo "ERROR: ${tag} (${sha}) is not a commit of main; a release is cut from main" >&2
  exit 1
fi
echo "${tag} is ${sha}, a commit of main."

deadline=$((SECONDS + ${RATCHET_PREFLIGHT_WAIT:-2700}))
poll="${RATCHET_PREFLIGHT_POLL:-20}"

while :; do
  # The newest run of each name on the commit, one name and conclusion a line.
  runs="$(gh api --paginate "repos/${repo}/commits/${sha}/check-runs?filter=latest&per_page=100" \
    --jq '.check_runs[] | "\(.name)\t\(.status)\t\(.conclusion)"')"

  # `Test (<os>)` only sums up these jobs. "retry" when none of them failed
  # and at least one is unfinished or was cancelled.
  behind="$(printf '%s\n' "$runs" | awk -F '\t' '
    $1 ~ /^(Clippy|Run tests|Release binary) \(/ {
      if ($2 != "completed" || $3 == "cancelled") retry = 1
      else if ($3 != "success") failed = 1
    }
    END { print (retry && !failed) ? "retry" : "final" }')"

  waiting=0
  failed=0
  report=""
  for job in "${jobs[@]}"; do
    line="$(printf '%s\n' "$runs" | awk -F '\t' -v job="$job" '$1 == job && !n++ { print $2 "\t" $3 }')"
    case "$line" in
      "$(printf 'completed\tsuccess')") report+="${job}: passed."$'\n' ;;
      "") report+="ERROR: CI has no '${job}' run on ${sha}"$'\n'; waiting=1 ;;
      *)
        report+="ERROR: '${job}' on ${sha} is $(printf '%s' "$line" | tr '\t' '/'), not completed/success"$'\n'
        case "$line" in
          "$(printf 'completed\tcancelled')") waiting=1 ;;
          completed*) if [ "$behind" = retry ]; then waiting=1; else failed=1; fi ;;
          *) waiting=1 ;;
        esac
        ;;
    esac
  done

  if [ "$failed" -eq 0 ] && [ "$waiting" -eq 0 ]; then
    printf '%s' "$report"
    exit 0
  fi
  if [ "$failed" -ne 0 ] || [ "$SECONDS" -ge "$deadline" ]; then
    printf '%s' "$report" >&2
    echo "Once CI has passed on ${sha}, run the release workflow again." >&2
    exit 1
  fi
  echo "Waiting for CI on ${sha}."
  sleep "$poll"
done
