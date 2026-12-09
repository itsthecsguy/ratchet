#!/usr/bin/env bash
# Checks a release tag before anything is built from it:
#
#   1. the tag's commit is on `main`;
#   2. CI ran on that commit, and every `Test (<os>)` job of it passed.
#
# Usage: scripts/release-preflight.sh <tag>
#
# The release workflow runs this for a pushed tag. It needs `git`, `gh`
# (with GH_TOKEN set, or a login) and a clone that has `origin/main` and the
# tag. A tag pushed before CI has finished on its commit fails here: wait
# for CI, then run the release workflow again.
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

# The newest run of each name on the commit, one name and conclusion a line.
runs="$(gh api --paginate "repos/${repo}/commits/${sha}/check-runs?filter=latest&per_page=100" \
  --jq '.check_runs[] | "\(.name)\t\(.status)\t\(.conclusion)"')"

failed=0
for job in "${jobs[@]}"; do
  line="$(printf '%s\n' "$runs" | awk -F '\t' -v job="$job" '$1 == job { print $2 "\t" $3 }' | head -n 1)"
  if [ -z "$line" ]; then
    echo "ERROR: CI has no '${job}' run on ${sha}" >&2
    failed=1
  elif [ "$line" != "$(printf 'completed\tsuccess')" ]; then
    echo "ERROR: '${job}' on ${sha} is $(printf '%s' "$line" | tr '\t' '/'), not completed/success" >&2
    failed=1
  else
    echo "${job}: passed."
  fi
done
if [ "$failed" -ne 0 ]; then
  echo "If CI is still running on ${sha}, wait for it and run the release workflow again." >&2
  exit 1
fi
