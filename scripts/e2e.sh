#!/usr/bin/env bash
# End-to-end test.
#
# Creates a throwaway git repo with a SKILL.md, runs `ratchet init --yes`,
# promotes rules, syncs the hooks block, then pipes realistic Claude Code
# hook payloads into `ratchet hook <event>` and asserts on exit codes and
# output. The last section does the same for the Antigravity CLI adapter
# (`--harness antigravity`, `.agents/hooks.json`). The last sections use only the
# skill format (rule and scenario blocks, no checks.yaml) on a copy of
# examples/orders-service: lint, test, sync, both hooks, promote / demote,
# check --ci and `test --models cmd:...`. Nothing outside a temp directory is touched.
#
# Usage: scripts/e2e.sh [path/to/ratchet]
#   default binary: $RATCHET_BIN, else target/release/ratchet, else target/debug/ratchet
#   (build first: cargo build -j2)
set -u

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin="${1:-${RATCHET_BIN:-}}"
if [ -z "$bin" ]; then
  if [ -x "$here/target/release/ratchet" ]; then bin="$here/target/release/ratchet"; else bin="$here/target/debug/ratchet"; fi
fi
if [ ! -x "$bin" ]; then
  echo "e2e: no ratchet binary at $bin (run: cargo build -j2)" >&2
  exit 2
fi
bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"

work="$(mktemp -d "${TMPDIR:-/tmp}/ratchet-e2e.XXXXXX")"
trap 'rm -rf "$work"' EXIT
repo="$work/repo"
export RATCHET_STATE_DIR="$work/state"
# Ignore the user's personal rules (`user-guidance`); this beats $XDG_CONFIG_HOME and $HOME.
mkdir "$work/config"
export RATCHET_CONFIG_DIR="$work/config"
export RATCHET_BIN="$bin"
unset RATCHET GITHUB_ACTIONS GITHUB_BASE_REF CI_MERGE_REQUEST_DIFF_BASE_SHA CI_MERGE_REQUEST_TARGET_BRANCH_NAME BUILDKITE_PULL_REQUEST_BASE_BRANCH
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
# A hook that reaches its deadline (100 ms for a command) lets the call through,
# and a CI machine can stand still for longer than that. The checks of the
# deadline itself run without this.
export RATCHET_DEADLINE_SCALE=10
export GIT_AUTHOR_NAME=e2e GIT_AUTHOR_EMAIL=e2e@example.invalid GIT_COMMITTER_NAME=e2e GIT_COMMITTER_EMAIL=e2e@example.invalid

pass=0
fail=0
ok()  { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; if [ $# -gt 1 ]; then printf '%s\n' "$2" | sed 's/^/        | /'; fi; }

# check <name> <condition...>: runs the condition as a command.
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
# expect_code <name> <want> <got> [output]
expect_code() { if [ "$2" = "$3" ]; then ok "$1 (exit $3)"; else bad "$1: exit $3, wanted $2" "${4:-}"; fi; }
contains() { case "$2" in *"$1"*) return 0 ;; *) return 1 ;; esac; }
expect_contains() { if contains "$2" "$3"; then ok "$1"; else bad "$1: missing \`$2\`" "$3"; fi; }
expect_absent() { if contains "$2" "$3"; then bad "$1: unexpected \`$2\`" "$3"; else ok "$1"; fi; }
expect_empty() { if [ -z "$2" ]; then ok "$1"; else bad "$1: expected no output" "$2"; fi; }

# Runs a hook: hook <Event> <json>. Sets $out, $err, $code.
hook() {
  out="$(printf '%s' "$2" | (cd "$repo" && "$bin" hook "$1") 2>"$work/stderr")"
  code=$?
  err="$(cat "$work/stderr")"
}
common() { printf '"session_id":"%s","transcript_path":"%s/transcript.jsonl","cwd":"%s","permission_mode":"default","hook_event_name":"%s"' "$1" "$work" "$repo" "$2"; }
# Commands passed to these helpers must not contain `"` or `\`.
pre_bash()  { printf '{%s,"tool_name":"Bash","tool_input":{"command":"%s","description":"e2e"},"tool_use_id":"toolu_01"}' "$(common "$1" PreToolUse)" "$2"; }
pre_write() { printf '{%s,"tool_name":"Write","tool_input":{"file_path":"%s","content":"x"},"tool_use_id":"toolu_02"}' "$(common "$1" PreToolUse)" "$2"; }
post_bash() { printf '{%s,"tool_name":"Bash","tool_input":{"command":"%s","description":"e2e"},"tool_response":{"stdout":"ok","stderr":"","interrupted":false,"isImage":false},"tool_use_id":"toolu_03","duration_ms":1200}' "$(common "$1" PostToolUse)" "$2"; }
# post_out <session> <command> <stdout> <stderr>: exit 0 with captured output (JSON-escaped by the caller).
post_out() { printf '{%s,"tool_name":"Bash","tool_input":{"command":"%s","description":"e2e"},"tool_response":{"stdout":"%s","stderr":"%s","interrupted":false,"isImage":false},"tool_use_id":"toolu_05","duration_ms":1200}' "$(common "$1" PostToolUse)" "$2" "$3" "$4"; }
fail_bash() { printf '{%s,"tool_name":"Bash","tool_input":{"command":"%s","description":"e2e"},"tool_use_id":"toolu_04","error":"Exit code 1\\n1 test failed","is_interrupt":false,"duration_ms":900}' "$(common "$1" PostToolUseFailure)" "$2"; }
session_start() { printf '{%s,"source":"startup","model":"claude-sonnet-4-5"}' "$(common "$1" SessionStart)"; }
stop() { printf '{%s,"stop_hook_active":%s,"last_assistant_message":"%s"}' "$(common "$1" Stop)" "$2" "$3"; }

rt() { (cd "$repo" && "$bin" "$@") 2>&1; }
commit_all() { (cd "$repo" && git add -A && git commit -q -m "$1"); }

# ---------------------------------------------------------------------------
echo "== setup"
mkdir -p "$repo/.claude/skills/ts-service" "$repo/src" "$repo/services/api/migrations"
(cd "$repo" && git init -q -b main)
cat > "$repo/.claude/skills/ts-service/SKILL.md" <<'EOF'
---
name: ts-service
description: Conventions for this TypeScript service.
---
# TS service conventions

## Tooling
Always use pnpm. Never run npm, npx or yarn.

## Git
Never commit with --no-verify.
Never force-push.

## Testing
Don't use vi.mock or jest.mock. Pass fakes in through constructors.
Never add .only or .skip to tests.

## Migrations
Never edit a migration that exists at HEAD; add a new numbered file.

## Secrets
Never edit .env files.

## Definition of done
After your last change, `pnpm test` must pass.

## Naming
Name classes after the domain (Invoice), never the framework (DataManager).
EOF
printf '{"name":"demo","scripts":{"test":"vitest run"}}\n' > "$repo/package.json"
printf 'lockfileVersion: "9.0"\n' > "$repo/pnpm-lock.yaml"
printf 'export const a = 1;\n' > "$repo/src/a.ts"
printf 'create table users (id int);\n' > "$repo/services/api/migrations/0001_users.sql"
commit_all "initial"
skill_sum="$(cksum < "$repo/.claude/skills/ts-service/SKILL.md")"

# ---------------------------------------------------------------------------
echo "== init --yes"
o="$(rt init --yes --level shadow)"; c=$?
expect_code "init --yes --level shadow" 0 "$c" "$o"
expect_contains "init screen names the toolchain" 'pnpm · `pnpm test`' "$o"
expect_contains "init screen says SHADOW" "SHADOW" "$o"
check "checks.yaml written" test -f "$repo/.ratchet/checks.yaml"
checks="$(cat "$repo/.ratchet/checks.yaml" 2>/dev/null)"
for id in pnpm-only no-second-lockfile no-verify no-force-push tests-fresh migrations-append-only no-skipped-tests no-module-mocking no-env-edits; do
  expect_contains "proposed $id" "id: $id" "$checks"
done
expect_contains "quote recorded" "Never run npm, npx or yarn." "$checks"
expect_contains "source recorded" ".claude/skills/ts-service/SKILL.md" "$checks"
expect_absent "nothing above shadow (warn)" "level: warn" "$checks"
expect_absent "nothing above shadow (enforce)" "level: enforce" "$checks"
check "settings.local.json written" test -f "$repo/.claude/settings.local.json"
check "the hooks block marks shadow handlers async" grep -q '"--async"' "$repo/.claude/settings.local.json"
check "guidance file untouched" test "$skill_sum" = "$(cksum < "$repo/.claude/skills/ts-service/SKILL.md")"
status_out="$(cd "$repo" && git status --porcelain)"
expect_absent "settings.local.json is locally ignored" "settings.local.json" "$status_out"
expect_contains "only checks.yaml is new" ".ratchet/" "$status_out"

o2="$(rt init --yes)"; c=$?
expect_code "second init finds the file" 0 "$c" "$o2"
expect_contains "second init skips proposals" "proposals skipped" "$o2"

o="$(rt test)"; c=$?
expect_code "ratchet test: every proposed fixture passes" 0 "$c" "$o"

echo "== shadow: nothing is shown, nothing blocks"
hook PreToolUse "$(pre_bash s0 'npm install zod')"
expect_code "shadow PreToolUse" 0 "$code" "$out$err"
expect_empty "shadow PreToolUse prints nothing" "$out"

# ---------------------------------------------------------------------------
echo "== promote and sync"
o="$(rt promote pnpm-only --to enforce)"; c=$?
expect_code "promote pnpm-only --to enforce" 0 "$c" "$o"
o="$(rt promote tests-fresh --to enforce)"; c=$?
expect_code "promote tests-fresh --to enforce" 0 "$c" "$o"
o="$(rt promote no-env-edits --to enforce)"; c=$?
expect_code "promote no-env-edits --to enforce" 0 "$c" "$o"
o="$(rt promote no-module-mocking)"; c=$?
expect_code "promote no-module-mocking (one step, to warn)" 0 "$c" "$o"
o="$(rt promote no-such-rule --to warn)"; c=$?
expect_code "promote of an unknown id fails" 2 "$c" "$o"
o="$(rt promote pnpm-only --to warn)"; c=$?
expect_code "promote cannot lower a level" 2 "$c" "$o"
o="$(rt sync)"; c=$?
expect_code "sync" 0 "$c" "$o"
settings="$(cat "$repo/.claude/settings.local.json")"
expect_contains "hooks block: PreToolUse" '"PreToolUse"' "$settings"
expect_contains "hooks block: Stop" '"Stop"' "$settings"
expect_contains "hooks block: PostToolUse evidence" '"PostToolUse"' "$settings"
expect_contains "hooks block: SessionStart" '"SessionStart"' "$settings"
expect_contains "hooks block: exec form names the binary" "\"$bin\"" "$settings"
expect_contains "hooks block: stamped" '"--stamp"' "$settings"
# A glob filter compares the typed path, so a write through a symlink would
# never start the hook: write handlers see every call.
expect_absent "hooks block: write handlers are not filtered by glob" 'Edit(**/.env)' "$settings"
expect_absent "hooks block: no handler carries an if filter" '"if"' "$settings"
o="$(rt doctor)"; c=$?
expect_code "doctor is clean" 0 "$c" "$o"
commit_all "ratchet checks"

# ---------------------------------------------------------------------------
echo "== PreToolUse (enforce)"
hook PreToolUse "$(pre_bash s1 'npm install zod')"
expect_code "deny is exit 0" 0 "$code" "$out$err"
expect_contains "deny JSON" '"permissionDecision":"deny"' "$out"
expect_contains "deny names the event" '"hookEventName":"PreToolUse"' "$out"
expect_contains "deny names the rule" "pnpm-only" "$out"
expect_contains "deny quotes the prose" "Never run npm, npx or yarn." "$out"
expect_contains "deny gives the fix" "pnpm install zod" "$out"
expect_contains "deny gives the dispute path" "ratchet wrong pnpm-only" "$out"
check "deny output is small (<= 900 bytes of JSON)" test "${#out}" -le 900

hook PreToolUse "$(pre_bash s1 'pnpm install zod')"
expect_code "allowed command" 0 "$code" "$out$err"
expect_empty "allowed command prints nothing" "$out"

hook PreToolUse "$(pre_bash s1 "cd services/api && CI=1 sh -c 'npx tsc --noEmit'")"
expect_contains "compound + env prefix + sh -c is seen through" '"permissionDecision":"deny"' "$out"

hook PreToolUse "$(pre_bash s1 '/usr/bin/yarn add left-pad')"
expect_contains "basename matching" '"permissionDecision":"deny"' "$out"

hook PreToolUse "$(pre_bash s1 'echo npm is not used here')"
expect_empty "a word in an argument is not a command" "$out"

hook PreToolUse "$(pre_write s1 "$repo/.env")"
expect_contains "path-write rule denies .env" '"permissionDecision":"deny"' "$out"
hook PreToolUse "$(pre_write s1 "$repo/src/env.ts")"
expect_empty "other writes are allowed" "$out"

echo "== exit discipline"
out="$(printf '%s' "$(pre_bash s1 'npm install zod')" | (cd "$repo" && RATCHET=0 "$bin" hook PreToolUse) 2>&1)"; code=$?
expect_code "RATCHET=0" 0 "$code" "$out"
expect_empty "RATCHET=0 prints nothing" "$out"
hook PreToolUse 'this is not json'
expect_code "malformed stdin fails open" 0 "$code" "$out$err"
expect_empty "malformed stdin prints nothing" "$out"
hook PreToolUse ''
expect_code "empty stdin fails open" 0 "$code" "$out$err"
hook NoSuchEvent '{}'
expect_code "unknown event fails open" 0 "$code" "$out$err"
expect_empty "unknown event prints nothing" "$out"
out="$(printf '%s' "$(pre_bash s1 'npm install zod')" | (cd "$work" && "$bin" hook PreToolUse) 2>&1)"; code=$?
expect_code "outside a repo" 0 "$code" "$out"

# ---------------------------------------------------------------------------
echo "== Stop: freshness"
# Session A: an edit with no test run blocks once.
hook SessionStart "$(session_start sA)"
expect_code "SessionStart" 0 "$code" "$out$err"
expect_empty "SessionStart prints nothing" "$out"
printf 'export const a = 2;\n' > "$repo/src/a.ts"
hook Stop "$(stop sA false 'All done.')"
expect_code "Stop blocks with exit 2" 2 "$code" "$out$err"
expect_empty "Stop block prints nothing on stdout" "$out"
expect_contains "Stop block names the rule" "tests-fresh" "$err"
expect_contains "Stop block names the stale file" "src/a.ts" "$err"
expect_contains "Stop block quotes the prose" 'must pass' "$err"
expect_contains "Stop block gives the dispute path" "ratchet wrong" "$err"
check "Stop block <= 1500 bytes" test "${#err}" -le 1500
hook Stop "$(stop sA true 'All done.')"
expect_code "stop_hook_active never blocks again" 0 "$code" "$out$err"
hook Stop "$(stop sA false 'All done.')"
expect_code "same findings and digest block only once per session" 0 "$code" "$out$err"
# Review finding: an unrelated edit must not make the same finding block again.
printf 'notes\n' > "$repo/SCRATCH.md"
hook Stop "$(stop sA false 'All done.')"
expect_code "an out-of-scope edit after a block does not block again" 0 "$code" "$out$err"
expect_contains "the open finding is one user-only line" "still open (tests-fresh)" "$out"
rm -f "$repo/SCRATCH.md"
# The agent runs the tests; the finish is clean.
hook PostToolUse "$(post_bash sA 'pnpm test')"
expect_code "PostToolUse records evidence" 0 "$code" "$out$err"
expect_empty "PostToolUse prints nothing" "$out"
hook Stop "$(stop sA false 'All done.')"
expect_code "Stop passes after a passing test run" 0 "$code" "$out$err"
expect_empty "clean Stop prints nothing" "$out$err"
# A later edit makes the evidence stale again.
printf 'export const a = 3;\n' > "$repo/src/a.ts"
hook Stop "$(stop sA false 'All done.')"
expect_code "an edit after the test run blocks again" 2 "$code" "$out$err"
commit_all "session A"

# Session B: evidence that does not count.
hook SessionStart "$(session_start sB)"
printf 'export const a = 4;\n' > "$repo/src/a.ts"
hook PostToolUse "$(post_bash sB 'pnpm test || true')"
hook PostToolUseFailure "$(fail_bash sB 'pnpm test')"
expect_code "PostToolUseFailure" 0 "$code" "$out$err"
hook PostToolUse "$(post_bash sB 'pnpm test | tail -5')"
hook Stop "$(stop sB false 'Finished.')"
expect_code "masked, failed and piped runs are not evidence" 2 "$code" "$out$err"
# Review finding: the block says why the run did not count.
expect_contains "a piped run is named in the block" "was piped into another command" "$err"
expect_contains "the block says how to run it" 'pnpm test` on its own' "$err"
hook PostToolUse "$(post_bash sB 'true || pnpm test')"
hook PostToolUse "$(post_bash sB 'pnpm test --help')"
hook Stop "$(stop sB true 'Finished.')"
expect_contains "a test command that never ran is not evidence" "still open" "$out"
hook PostToolUse "$(post_bash sB 'set -o pipefail; pnpm test 2>&1 | tail -20')"
hook Stop "$(stop sB false 'Finished.')"
expect_code "set -o pipefail keeps a piped run as evidence" 0 "$code" "$out$err"
commit_all "session B"

# Session P: a piped run is decided by the output that came through.
# Live finding: `pnpm test 2>&1 | tail -15` blocked every session at the finish.
node_pass='ℹ tests 9\nℹ suites 0\nℹ pass 9\nℹ fail 0\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 71.3\n'
node_fail='✖ subtracts (1.1ms)\nℹ tests 9\nℹ suites 0\nℹ pass 8\nℹ fail 1\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 71.3\n'
hook SessionStart "$(session_start sP1)"
sleep 0.1
printf 'export const a = 41;\n' > "$repo/src/a.ts"
hook PostToolUse "$(post_out sP1 'pnpm test 2>&1 | tail -15' "$node_pass" '')"
expect_empty "PostToolUse with output prints nothing" "$out$err"
hook Stop "$(stop sP1 false 'Finished.')"
expect_code "a piped run with a passing node:test summary does not block" 0 "$code" "$out$err"
expect_empty "and the finish is silent" "$out$err"
check "the evidence is recorded as inferred from output" grep -rqs '"inferred_from_output":true' "$RATCHET_STATE_DIR"
hook SessionStart "$(session_start sP2)"
sleep 0.1
printf 'export const a = 42;\n' > "$repo/src/a.ts"
hook PostToolUse "$(post_out sP2 'pnpm test 2>&1 | tail -15' "$node_fail" '')"
hook Stop "$(stop sP2 false 'Finished.')"
expect_code "the same pipe with a failing summary (fail 1) blocks" 2 "$code" "$out$err"
expect_contains "the failed piped run is reported as stale tests" "tests-fresh" "$err"
hook SessionStart "$(session_start sP3)"
sleep 0.1
printf 'export const a = 43;\n' > "$repo/src/a.ts"
hook PostToolUse "$(post_out sP3 'pnpm test | grep pass' 'ℹ pass 9\n' '')"
hook Stop "$(stop sP3 false 'Finished.')"
expect_code "grep that shows only the pass count is not proven" 2 "$code" "$out$err"
expect_contains "the block says the summary was incomplete" "did not show a complete passing summary" "$err"
expect_contains "the block says what to run" 'pnpm test` on its own, or keep the whole summary line' "$err"
hook SessionStart "$(session_start sP4)"
sleep 0.1
printf 'export const a = 44;\n' > "$repo/src/a.ts"
hook PostToolUse "$(post_out sP4 'pnpm test 2>&1 | grep -E pass\\|fail' 'ℹ pass 9\nℹ fail 0\n' '')"
hook Stop "$(stop sP4 false 'Finished.')"
expect_code "grep that shows the pass and the fail count is evidence" 0 "$code" "$out$err"
hook SessionStart "$(session_start sP5)"
sleep 0.1
printf 'export const a = 45;\n' > "$repo/src/a.ts"
hook PostToolUse "$(post_out sP5 'pnpm test || true' "$node_pass" ' ELIFECYCLE  Test failed. See above for more details.')"
hook Stop "$(stop sP5 false 'Finished.')"
expect_code "a masked run with a failure line on stderr blocks" 2 "$code" "$out$err"
commit_all "session P"

# A new file tested while untracked stays tested when staged and committed.
hook SessionStart "$(session_start sB2)"
sleep 0.1
printf 'export const n = 1;\n' > "$repo/src/new.ts"
hook PostToolUse "$(post_bash sB2 'pnpm test || exit 1')"
hook Stop "$(stop sB2 false 'Done.')"
expect_code "untracked file, tests passed (|| exit 1 keeps the status)" 0 "$code" "$out$err"
(cd "$repo" && git add src/new.ts)
hook Stop "$(stop sB2 false 'Done.')"
expect_code "staging the tested file keeps the evidence" 0 "$code" "$out$err"
commit_all "session B2"
hook Stop "$(stop sB2 false 'Done.')"
expect_code "committing the tested file keeps the evidence" 0 "$code" "$out$err"

# Session C: the turn ends with a question.
hook SessionStart "$(session_start sC)"
printf 'export const a = 5;\n' > "$repo/src/a.ts"
hook Stop "$(stop sC false 'Should I run the tests now?')"
expect_code "question at the end: freshness does not block" 0 "$code" "$out$err"
expect_contains "question at the end: one user-only line" "systemMessage" "$out"
commit_all "session C"

# Session D: a compound command that really ran the tests.
hook SessionStart "$(session_start sD)"
printf 'export const a = 6;\n' > "$repo/src/a.ts"
hook PostToolUse "$(post_bash sD 'cd . && pnpm test')"
hook Stop "$(stop sD false 'Done.')"
expect_code "a && test-command counts as evidence" 0 "$code" "$out$err"
# Non-source edits are out of scope.
printf 'notes\n' > "$repo/NOTES.md"
hook Stop "$(stop sD false 'Done.')"
expect_code "out-of-scope edits need no test run" 0 "$code" "$out$err"
commit_all "session D"

echo "== Stop: warn line rule"
hook SessionStart "$(session_start sE)"
printf "vi.mock('./db');\n" > "$repo/src/a.test.ts"
hook PostToolUse "$(post_bash sE 'pnpm test')"
hook Stop "$(stop sE false 'Done.')"
expect_code "warn never blocks" 0 "$code" "$out$err"
expect_contains "warn prints one user line" "no-module-mocking" "$out"
expect_contains "warn line is a systemMessage" "systemMessage" "$out"
hook Stop "$(stop sE false 'Done.')"
expect_absent "warn is shown once per session per rule" "no-module-mocking" "$out"
commit_all "session E"

# ---------------------------------------------------------------------------
echo "== async handlers, per-handler patterns"
out="$(printf '%s' "$(pre_bash sH 'npm install zod')" | (cd "$repo" && "$bin" hook PreToolUse --pattern npm --async) 2>&1)"; code=$?
expect_code "async handler exits 0" 0 "$code" "$out"
expect_empty "async handler prints nothing (its output would reach the model)" "$out"
before="$(grep -c . "$RATCHET_STATE_DIR"/*/events.jsonl)"
for pat in npm yarn; do
  printf '%s' "$(pre_bash sH 'npm install zod && yarn add x')" | (cd "$repo" && "$bin" hook PreToolUse --pattern "$pat") >/dev/null 2>&1
done
after="$(grep -c . "$RATCHET_STATE_DIR"/*/events.jsonl)"
check "two handlers on one compound command log each finding once" test "$((after - before))" -eq 2
check "the hooks block registers no per-pattern handler" bash -c "! grep -q '\"--pattern\"' '$repo/.claude/settings.local.json'"

echo "== invalid checks.yaml is a labelled config state"
cp "$repo/.ratchet/checks.yaml" "$work/checks.good"
printf '  - id: [\n' >> "$repo/.ratchet/checks.yaml"
for s in b1 b2 b3; do
  hook PreToolUse "$(pre_bash $s 'npm i')"
  expect_contains "session $s is told once that checks.yaml is invalid" "checks.yaml is invalid; no checks are running" "$out"
  for i in 1 2 3; do hook PreToolUse "$(pre_bash $s 'npm i')"; done
  expect_empty "session $s: later calls are silent" "$out"
done
cp "$work/checks.good" "$repo/.ratchet/checks.yaml"
hook PreToolUse "$(pre_bash b4 'npm i')"
expect_contains "fixing the file restores enforcement without ratchet on" '"permissionDecision":"deny"' "$out"
o="$(rt doctor)"; c=$?
expect_code "doctor is still clean (the breaker did not trip)" 0 "$c" "$o"
# One bad check: the others keep working.
sed 's/^\(    match: { program: \[npm, npx, yarn\] }\)$/\1\n    bogus_key: 1/' "$work/checks.good" > "$repo/.ratchet/checks.yaml"
hook PreToolUse "$(pre_write b5 "$repo/.env")"
expect_contains "a typo in one check leaves the other checks running" '"permissionDecision":"deny"' "$out"
hook PreToolUse "$(pre_bash b5 'npm i')"
expect_contains "the skipped check is named once" "pnpm-only: unknown key" "$out"
cp "$work/checks.good" "$repo/.ratchet/checks.yaml"

echo "== a stdin that never closes"
t0=$(date +%s%N)
(cd "$repo" && env -u RATCHET_DEADLINE_SCALE "$bin" hook PreToolUse < <(sleep 3)) >/dev/null 2>&1; code=$?
t1=$(date +%s%N)
expect_code "hanging stdin exits 0" 0 "$code"
check "hanging stdin ends at the watchdog deadline (< 1 s)" test "$(( (t1 - t0) / 1000000 ))" -lt 1000

echo "== a git that hangs"
mkdir -p "$work/slowbin"
printf '#!/bin/sh\nsleep 5\n' > "$work/slowbin/git"; chmod +x "$work/slowbin/git"
for ev in Stop SessionStart; do
  if [ "$ev" = Stop ]; then payload="$(stop sSlow false 'Done.')"; else payload="$(session_start sSlow2)"; fi
  t0=$(date +%s%N)
  o="$(printf '%s' "$payload" | (cd "$repo" && PATH="$work/slowbin:$PATH" env -u RATCHET_DEADLINE_SCALE "$bin" hook "$ev") 2>&1)"; code=$?
  t1=$(date +%s%N)
  expect_code "$ev with a hanging git exits 0" 0 "$code" "$o"
  expect_empty "$ev with a hanging git prints nothing" "$o"
  check "$ev with a hanging git ends within its deadline (< 2 s)" test "$(( (t1 - t0) / 1000000 ))" -lt 2000
done

# ---------------------------------------------------------------------------
echo "== status, wrong"
o="$(rt status)"; c=$?
expect_code "status" 0 "$c" "$o"
expect_contains "status lists pnpm-only" "pnpm-only" "$o"
expect_contains "status counts levels" "3 enforce" "$o"
expect_contains "status shows blocked calls" "blocked" "$o"
expect_contains "status shows shadow hits" "would-block" "$o"

o="$(rt wrong pnpm-only)"; c=$?
expect_code "wrong pnpm-only" 0 "$c" "$o"
hook PreToolUse "$(pre_bash s2 'npm install zod')"
expect_empty "a disputed rule is shadow on this machine at once" "$out"
check "wrong does not edit checks.yaml" grep -q "level: enforce" "$repo/.ratchet/checks.yaml"
o="$(rt status)"
expect_contains "status shows the dispute" "disputed" "$o"

# ---------------------------------------------------------------------------
echo "== check --ci"
o="$(rt promote no-second-lockfile --to enforce)"; c=$?
expect_code "promote no-second-lockfile" 0 "$c" "$o"
o="$(rt promote migrations-append-only --to enforce)"; c=$?
expect_code "promote migrations-append-only" 0 "$c" "$o"
commit_all "enforce artifact rules"

(cd "$repo" && git checkout -q -b clean && printf 'x\n' > README.md && git add -A && git commit -q -m "clean change")
o="$(rt check --ci --base main)"; c=$?
expect_code "check --ci: clean range" 0 "$c" "$o"

(cd "$repo" && git checkout -q main && git checkout -q -b bad-change \
  && printf '{}\n' > package-lock.json \
  && printf 'drop table users;\n' > services/api/migrations/0001_users.sql \
  && printf "it.only('x', () => {});\n" > src/b.test.ts \
  && git add -A && git commit -q -m "bad change")
o="$(rt check --ci --base main)"; c=$?
expect_code "check --ci: enforce findings" 1 "$c" "$o"
expect_contains "check reports the second lockfile" "no-second-lockfile" "$o"
expect_contains "check reports the edited migration" "migrations-append-only" "$o"
expect_contains "check annotates shadow hits" "no-skipped-tests" "$o"

# A change cannot choose its own rules: deleting the rule in the same range does not help.
(cd "$repo" && sed -i.bak 's/^\( *level: \)enforce/\1shadow/' .ratchet/checks.yaml && rm -f .ratchet/checks.yaml.bak && git commit -q -am "weaken by hand")
o="$(rt check --ci --base main)"; c=$?
expect_code "check --ci: rules come from the base commit" 1 "$c" "$o"
expect_contains "no-weaken reports the lowered level" "no-weaken" "$o"

(cd "$repo" && git checkout -q main && git checkout -q -b weaken-only \
  && sed -i.bak 's/^\( *level: \)enforce/\1shadow/' .ratchet/checks.yaml && rm -f .ratchet/checks.yaml.bak && git commit -q -am "weaken by hand")
o="$(rt check --ci --base main)"; c=$?
expect_code "check --ci: undeclared weakening fails" 1 "$c" "$o"

(cd "$repo" && git checkout -q main && git checkout -q -b declared)
o="$(rt demote migrations-append-only --reason 'squashing old migrations this quarter')"; c=$?
expect_code "demote with a reason" 0 "$c" "$o"
check "demote records the reason" grep -q "squashing old migrations" "$repo/.ratchet/checks.yaml"
commit_all "declared demotion"
o="$(rt check --ci --base main)"; c=$?
expect_code "check --ci: declared weakening passes" 0 "$c" "$o"
expect_contains "declared weakening is annotated" "declared" "$o"

# Review finding: a loosened pattern with a swapped fixture keeps the counts.
(cd "$repo" && git checkout -q main && git checkout -q -b strict)
o="$(rt promote no-skipped-tests --to enforce)"; c=$?
expect_code "promote no-skipped-tests" 0 "$c" "$o"
commit_all "enforce no-skipped-tests"
(cd "$repo" && git checkout -q -b loosen \
  && sed -i.bak 's/(?:only|skip)/(?:onlyZZ|skipZZ)/; s/it\.only(/it.onlyZZ(/; s/describe\.skip(/describe.skipZZ(/' .ratchet/checks.yaml \
  && rm -f .ratchet/checks.yaml.bak \
  && git commit -q -am "loosen the pattern, swap the fixture")
o="$(rt test)"; c=$?
expect_code "the loosened rule still passes its own (swapped) fixtures" 0 "$c" "$o"
o="$(rt check --ci --base strict)"; c=$?
expect_code "check --ci: a loosened pattern is an undeclared weakening" 1 "$c" "$o"
expect_contains "no-weaken names the lost fixture" "no longer catches a fixture" "$o"

o="$(rt check --ci --base no-such-rev)"; c=$?
expect_code "check --ci: unknown base cannot be evaluated" 3 "$c" "$o"
(cd "$repo" && git checkout -q main)

# ---------------------------------------------------------------------------
echo "== off, on, uninstall"
o="$(rt off)"; c=$?
expect_code "off" 0 "$c" "$o"
settings="$(cat "$repo/.claude/settings.local.json" 2>/dev/null)"
expect_absent "off removes the hooks block" "--stamp" "$settings"
hook PreToolUse "$(pre_write s3 "$repo/.env")"
expect_empty "off: a stray hook call does nothing" "$out"
o="$(rt on)"; c=$?
expect_code "on" 0 "$c" "$o"
settings="$(cat "$repo/.claude/settings.local.json" 2>/dev/null)"
expect_contains "on restores the hooks block" "--stamp" "$settings"
hook PreToolUse "$(pre_write s3 "$repo/.env")"
expect_contains "on: enforcement is back" '"permissionDecision":"deny"' "$out"

o="$(rt uninstall --keep-rules)"; c=$?
expect_code "uninstall --keep-rules" 0 "$c" "$o"
settings="$(cat "$repo/.claude/settings.local.json" 2>/dev/null)"
expect_absent "uninstall removes the hooks block" "--stamp" "$settings"
check "uninstall --keep-rules keeps checks.yaml" test -f "$repo/.ratchet/checks.yaml"
expect_empty "after uninstall the tree is clean" "$(cd "$repo" && git status --porcelain)"
expect_absent "uninstall removes its exclude line" "settings.local.json" "$(cat "$repo/.git/info/exclude" 2>/dev/null)"
check "uninstall removes the state directory" test -z "$(ls -A "$RATCHET_STATE_DIR" 2>/dev/null)"

# ---------------------------------------------------------------------------
echo "== second repo: hedged cap, git option values, settings restored byte-identical"
repo2="$work/repo2"
mkdir -p "$repo2/.claude"
(cd "$repo2" && git init -q -b main)
printf 'Try to avoid --no-verify unless necessary.\nNever force-push to main.\nNEVER use `git add -A`.\n' > "$repo2/CLAUDE.md"
printf '{\n  "zeta": true,\n  "permissions": {"allow": ["Bash(ls:*)"]},\n  "alpha": 1\n}' > "$repo2/.claude/settings.local.json"
cp "$repo2/.claude/settings.local.json" "$work/settings.orig"
(cd "$repo2" && git add -A && git commit -q -m initial)
rt2() { (cd "$repo2" && "$bin" "$@") 2>&1; }
hook2() { out="$(printf '{"session_id":"r2","cwd":"%s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"%s"},"tool_use_id":"t%s"}' "$repo2" "$1" "$RANDOM" | (cd "$repo2" && "$bin" hook PreToolUse) 2>&1)"; }
o="$(rt2 init --yes --level shadow)"; c=$?
expect_code "init with an existing settings file" 0 "$c" "$o"
expect_contains "the hedged sentence is flagged" "hedged: at most warn" "$o"
expect_contains "the cap is stored in checks.yaml" "max_level: warn" "$(cat "$repo2/.ratchet/checks.yaml")"
o="$(rt2 promote no-verify --to enforce)"; c=$?
expect_code "a hedged check cannot be promoted to enforce" 2 "$c" "$o"
expect_contains "the refusal quotes the hedged sentence" "Try to avoid --no-verify unless necessary." "$o"
o="$(rt2 promote no-verify --to warn)"; c=$?
expect_code "a hedged check can be promoted to warn" 0 "$c" "$o"
o="$(rt2 demote no-verify --reason x --to enforce)"; c=$?
expect_contains "demote --to a higher level says so" "is not lower" "$o"
o="$(rt2 promote no-force-push --to enforce)"; c=$?
expect_code "promote no-force-push" 0 "$c" "$o"
o="$(rt2 promote no-git-add-a --to enforce)"; c=$?
expect_code "promote no-git-add-a" 0 "$c" "$o"
hook2 'git push -f origin my-feature'
expect_empty "force-pushing a feature branch is allowed" "$out"
hook2 'git push origin +main'
expect_contains "git push origin +main is a force push to main" '"permissionDecision":"deny"' "$out"
hook2 'git push --force-with-lease origin main'
expect_contains "--force-with-lease to main is denied" '"permissionDecision":"deny"' "$out"
hook2 "git commit -m 'never git push -f origin main'"
expect_empty "a commit message that mentions the command is allowed" "$out"
hook2 'git add --all'
expect_contains "git add --all is the same as -A" '"permissionDecision":"deny"' "$out"
hook2 'git add -A && git push -f origin main'
expect_contains "one deny names every forbidden command" "also   " "$out"
(cd "$repo2" && "$bin" status | head -1 >/dev/null 2>"$work/pipe.err"; echo "${PIPESTATUS[0]}" > "$work/pipe.code")
expect_code "status | head does not panic" 0 "$(cat "$work/pipe.code")" "$(cat "$work/pipe.err")"
expect_empty "status | head prints no panic message" "$(cat "$work/pipe.err")"
check "sync kept the user's key order" sh -c "grep -n 'zeta\\|alpha\\|\"hooks\"' '$repo2/.claude/settings.local.json' | tr '\n' ' ' | grep -q 'zeta.*alpha.*hooks'"
o="$(rt2 off)"; c=$?
expect_code "off" 0 "$c" "$o"
check "off restores the settings file byte-identical" cmp -s "$repo2/.claude/settings.local.json" "$work/settings.orig"
o="$(rt2 on)"; c=$?
expect_code "on" 0 "$c" "$o"
o="$(rt2 uninstall)"; c=$?
expect_code "uninstall" 0 "$c" "$o"
check "uninstall restores the settings file byte-identical" cmp -s "$repo2/.claude/settings.local.json" "$work/settings.orig"
expect_empty "after init then uninstall git status is empty" "$(cd "$repo2" && git status --porcelain)"

repo3="$work/repo3"
mkdir -p "$repo3"
(cd "$repo3" && git init -q -b main && printf 'Always use pnpm, never npm.\n' > AGENTS.md && touch pnpm-lock.yaml && git add -A && git commit -q -m initial)
o="$(cd "$repo3" && "$bin" init --yes 2>&1)"; c=$?
expect_code "init in a repo without .claude/" 0 "$c" "$o"
check "init created .claude/settings.local.json" test -f "$repo3/.claude/settings.local.json"
o="$(cd "$repo3" && "$bin" uninstall 2>&1)"; c=$?
expect_code "uninstall" 0 "$c" "$o"
check "uninstall removes the .claude/ directory it created" test ! -e "$repo3/.claude"
expect_empty "the tree is as it was" "$(cd "$repo3" && git status --porcelain)"
printf '{ "a": 1, // c\n }' > "$work/bad.json"; mkdir -p "$repo3/.claude"; cp "$work/bad.json" "$repo3/.claude/settings.local.json"
o="$(cd "$repo3" && "$bin" init --yes 2>&1)"; c=$?
expect_code "init fails when the hooks block cannot be written" 2 "$c" "$o"
check "an unparseable settings file is left untouched" cmp -s "$repo3/.claude/settings.local.json" "$work/bad.json"

# ---------------------------------------------------------------------------
echo "== antigravity (agy): .agents/hooks.json and --harness antigravity"
repo4="$work/repo4"
brain="$work/brain/conv-1"
mkdir -p "$repo4/src" "$repo4/.agents" "$brain"
(cd "$repo4" && git init -q -b main)
printf '# Rules\n\nAlways use pnpm. Never use npm or yarn.\nNever edit .env files.\nAfter your last change, `pnpm test` must pass.\n' > "$repo4/AGENTS.md"
printf '{"name":"demo","scripts":{"test":"vitest run"}}\n' > "$repo4/package.json"
touch "$repo4/pnpm-lock.yaml"
printf 'export const a = 1;\n' > "$repo4/src/a.ts"
printf '{\n    "zeta": {"Stop": [{"command": "true"}]},\n    "alpha": {"PreToolUse": [{"matcher": "run_command", "hooks": [{"command": "true"}]}]}\n}' > "$repo4/.agents/hooks.json"
cp "$repo4/.agents/hooks.json" "$work/agy.orig"
(cd "$repo4" && git add -A && git commit -q -m initial)
rt4() { (cd "$repo4" && "$bin" "$@") 2>&1; }
# The harness runs hooks with cwd = <workspace>/.agents.
agy() {
  out="$(printf '%s' "$2" | (cd "$repo4/.agents" && "$bin" hook "$1" --harness antigravity) 2>"$work/stderr")"
  code=$?
  err="$(cat "$work/stderr")"
}
agy_common() { printf '"artifactDirectoryPath":"%s","conversationId":"%s","cwd":"%s","hookEventName":"%s","modelName":"gemini-4-neon-medium","lastUserInput":"e2e","transcriptPath":"%s/transcript_full.jsonl","workspacePaths":["%s"]' "$brain" "$1" "$repo4" "$2" "$brain" "$repo4"; }
agy_pre()   { printf '{%s,"stepIdx":3,"toolCall":{"args":{"CommandLine":"%s","WaitMsBeforeAsync":5000,"toolSummary":"e2e"},"id":"call_1068","name":"run_command"}}' "$(agy_common "$1" PreToolUse)" "$2"; }
agy_write() { printf '{%s,"stepIdx":4,"toolCall":{"args":{"Path":"%s","Content":"x"},"id":"call_1069","name":"%s"}}' "$(agy_common "$1" PreToolUse)" "$3" "$2"; }
agy_post()  { printf '{"error":"",%s,"stepIdx":%s,"toolCall":{"args":{"CommandLine":"%s","WaitMsBeforeAsync":5000},"id":"call_1070","name":"run_command"}}' "$(agy_common "$1" PostToolUse)" "$2" "$3"; }
agy_start() { printf '{%s}' "$(agy_common "$1" SessionStart)"; }
agy_stop()  { printf '{"continuationActive":false,"error":"","executionNum":%s,"fullyIdle":true,%s,"terminationReason":"NO_TOOL_CALL"}' "$2" "$(agy_common "$1" Stop)"; }
step_output() { mkdir -p "$brain/.system_generated/steps/$1"; printf 'Created At: 2026-11-26T20:50:34-08:00\nCompleted At: 2026-11-26T20:50:35-08:00\nCommand exited with code %s.\n\nCommand output:\n%s\r\n' "$2" "$3" > "$brain/.system_generated/steps/$1/output.txt"; }

o="$(rt4 init --yes --level shadow)"; c=$?
expect_code "init with .agents/ present" 0 "$c" "$o"
expect_contains "init detects .agents/ and writes the Antigravity hooks" "Antigravity hooks written" "$o"
check "init does not litter .claude/ on an Antigravity-only repo" test ! -e "$repo4/.claude"
o="$(rt4 sync --harness all)"; c=$?
expect_code "sync --harness all adds the Claude block too" 0 "$c" "$o"
expect_contains "sync --harness all writes the Claude block" "Hooks block written" "$o"
for id in pnpm-only no-env-edits tests-fresh; do
  o="$(rt4 promote "$id" --to enforce)"; c=$?
  expect_code "promote $id" 0 "$c" "$o"
done
hooks="$(cat "$repo4/.agents/hooks.json")"
expect_contains "the hooks are under the ratchet key" '"ratchet": {' "$hooks"
expect_contains "the shell gate is on run_command" '"matcher": "run_command"' "$hooks"
expect_contains "the write gate is on the file tools" '"matcher": "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content|sed_file"' "$hooks"
expect_contains "the command is quoted, absolute and names the harness" "'$bin' hook PreToolUse --harness antigravity --stamp " "$hooks"
expect_contains "PostToolUse is registered for the freshness rule" "hook PostToolUse --harness antigravity" "$hooks"
expect_contains "Stop is registered" "hook Stop --harness antigravity" "$hooks"
expect_contains "promote re-stamped the Antigravity hooks" "--stamp $(cd "$repo4" && "$bin" status | sed -n 's/^antigravity hooks: in sync (stamp \(.*\))$/\1/p')" "$hooks"
check "the user's other hooks keep their place" sh -c "grep -n '\"zeta\"\\|\"alpha\"\\|\"ratchet\"' '$repo4/.agents/hooks.json' | tr '\n' ' ' | grep -q 'zeta.*alpha.*ratchet'"
o="$(rt4 doctor)"; c=$?
expect_code "doctor with both harnesses" 0 "$c" "$o"
expect_contains "doctor checks the Antigravity hooks" "antigravity hooks in sync" "$o"
o="$(rt4 sync --harness nope)"; c=$?
expect_code "an unknown harness is a usage error" 2 "$c" "$o"

agy SessionStart "$(agy_start conv-1)"
expect_code "agy SessionStart" 0 "$code" "$out$err"
expect_empty "agy SessionStart prints nothing" "$out$err"
agy PreToolUse "$(agy_pre conv-1 'echo probe-ok')"
expect_code "agy: a passing command" 0 "$code" "$out$err"
expect_empty "agy: a pass is EMPTY stdout (an empty object would deny)" "$out$err"
agy PreToolUse "$(agy_pre conv-1 'npm --version && npm install left-pad')"
expect_code "agy: a deny is exit 0" 0 "$code" "$out$err"
expect_contains "agy: deny uses the harness contract" '{"decision":"deny","reason":"ratchet: blocked `npm install left-pad`' "$out"
expect_contains "agy: the deny names the rule" "pnpm-only" "$out"
expect_absent "agy: no Claude-shaped output" "hookSpecificOutput" "$out"
expect_empty "agy: deny writes nothing to stderr" "$err"
agy PreToolUse "$(agy_write conv-1 write_file "$repo4/.env")"
expect_contains "agy: write_file to .env is denied (absolute Path made repo-relative)" '{"decision":"deny","reason":' "$out"
agy PreToolUse "$(agy_write conv-1 edit_file "$repo4/src/a.ts")"
expect_empty "agy: edit_file on a source file is allowed" "$out$err"
for garbage in '' 'not json' '{}' '{"toolCall":{"name":"run_command","args":7}}'; do
  for event in SessionStart PreToolUse PostToolUse Stop; do
    agy "$event" "$garbage"
    if [ "$code" != 0 ] || [ -n "$out$err" ]; then bad "agy: garbage on $event must be exit 0 and silent" "exit $code: $out$err"; fi
  done
done
ok "agy: garbage on every event is exit 0 and silent"

printf 'export const a = 2;\n' > "$repo4/src/a.ts"
agy Stop "$(agy_stop conv-1 0)"
expect_code "agy: a Stop block is exit 0" 0 "$code" "$out$err"
expect_contains "agy: Stop blocks with decision continue" '{"decision":"continue","reason":"' "$out"
expect_contains "agy: the block names tests-fresh" "tests-fresh" "$out"
expect_empty "agy: a Stop block writes nothing to stderr" "$err"
step_output 7 1 '1 failed'
agy PostToolUse "$(agy_post conv-1 7 'pnpm test')"
expect_empty "agy: PostToolUse prints nothing" "$out$err"
printf 'export const a = 3;\n' > "$repo4/src/a.ts"
agy Stop "$(agy_stop conv-1 0)"
expect_contains "agy: a failed test run (exit 1 in output.txt) is no evidence" '"decision":"continue"' "$out"
agy Stop "$(agy_stop conv-1 1)"
expect_empty "agy: executionNum > 0 does not block again without a new test run" "$out$err"
printf 'export const a = 4;\n' > "$repo4/src/a.ts"
agy PostToolUse "$(agy_post conv-1 8 'pnpm test')"
agy Stop "$(agy_stop conv-1 0)"
expect_contains "agy: a run with no output.txt is unknown, not a pass" '"decision":"continue"' "$out"
printf 'export const a = 5;\n' > "$repo4/src/a.ts"
step_output 9 0 '12 passed'
agy PostToolUse "$(agy_post conv-1 9 'pnpm test')"
agy Stop "$(agy_stop conv-1 0)"
expect_code "agy: Stop after a passing run" 0 "$code" "$out$err"
expect_empty "agy: a passing run (exit 0 in output.txt) lets the turn end" "$out$err"
agy SessionStart "$(agy_start conv-2)"
sleep 0.1
printf 'export const a = 6;\n' > "$repo4/src/a.ts"
step_output 10 0 "$(printf 'ℹ tests 9\r\nℹ pass 8\r\nℹ fail 1')"
agy PostToolUse "$(agy_post conv-2 10 'pnpm test 2>&1 | tail -15')"
agy Stop "$(agy_stop conv-2 0)"
expect_contains "agy: a piped run with a failing summary in output.txt blocks" '"decision":"continue"' "$out"
agy SessionStart "$(agy_start conv-3)"
sleep 0.1
printf 'export const a = 7;\n' > "$repo4/src/a.ts"
step_output 11 0 "$(printf 'ℹ tests 9\r\nℹ pass 9\r\nℹ fail 0\r\nℹ cancelled 0')"
agy PostToolUse "$(agy_post conv-3 11 'pnpm test 2>&1 | tail -15')"
agy Stop "$(agy_stop conv-3 0)"
expect_empty "agy: a piped run with a passing summary in output.txt lets the turn end" "$out$err"
(cd "$repo4" && git checkout -q src/a.ts)

o="$(rt4 off)"; c=$?
expect_code "off" 0 "$c" "$o"
check "off restores .agents/hooks.json byte-identical" cmp -s "$repo4/.agents/hooks.json" "$work/agy.orig"
agy PreToolUse "$(agy_pre conv-1 'npm i')"
expect_empty "off: a stray agy hook call does nothing" "$out$err"
o="$(rt4 on)"; c=$?
expect_code "on" 0 "$c" "$o"
expect_contains "on restores the Antigravity hooks" '"ratchet": {' "$(cat "$repo4/.agents/hooks.json")"
o="$(rt4 uninstall)"; c=$?
expect_code "uninstall" 0 "$c" "$o"
check "uninstall restores .agents/hooks.json byte-identical" cmp -s "$repo4/.agents/hooks.json" "$work/agy.orig"
expect_empty "after init then uninstall git status is empty" "$(cd "$repo4" && git status --porcelain)"

repo5="$work/repo5"
mkdir -p "$repo5"
(cd "$repo5" && git init -q -b main && printf 'Always use pnpm, never npm.\n' > AGENTS.md && touch pnpm-lock.yaml && git add -A && git commit -q -m initial)
o="$(cd "$repo5" && "$bin" init --yes --level shadow --harness antigravity 2>&1)"; c=$?
expect_code "init --harness antigravity without .agents/" 0 "$c" "$o"
check "it created .agents/hooks.json" test -f "$repo5/.agents/hooks.json"
check "it did not write the Claude block" test ! -e "$repo5/.claude"
expect_contains "a file Ratchet created is excluded locally" "/.agents/hooks.json" "$(cat "$repo5/.git/info/exclude" 2>/dev/null)"
o="$(cd "$repo5" && "$bin" promote pnpm-only --to enforce 2>&1)"; c=$?
expect_code "promote keeps the Antigravity hooks in sync" 0 "$c" "$o"
expect_contains "promote re-syncs the Antigravity hooks" "Antigravity hooks written" "$o"
check "antigravity-only promote did not create .claude/" test ! -e "$repo5/.claude"
o="$(cd "$repo5" && "$bin" doctor 2>&1)"; c=$?
expect_code "antigravity-only doctor is clean" 0 "$c" "$o"
o="$(cd "$repo5" && "$bin" off 2>&1 && "$bin" on 2>&1)"; c=$?
expect_code "off then on" 0 "$c" "$o"
check "on restores hooks that off removed together with .agents/" test -f "$repo5/.agents/hooks.json"
check "antigravity-only on did not create .claude/" test ! -e "$repo5/.claude"
o="$(cd "$repo5" && "$bin" uninstall 2>&1)"; c=$?
expect_code "uninstall" 0 "$c" "$o"
check "uninstall removes the .agents/ directory it created" test ! -e "$repo5/.agents"
expect_absent "uninstall removes its exclude line" "hooks.json" "$(cat "$repo5/.git/info/exclude" 2>/dev/null)"
expect_empty "the tree is as it was" "$(cd "$repo5" && git status --porcelain)"

# ---------------------------------------------------------------------------
echo "== skill format: rule and scenario blocks, no checks.yaml (examples/orders-service)"
repo="$work/orders"
repo4="$repo"   # the agy helpers above read $repo4
cp -R "$here/examples/orders-service" "$repo"
rm -rf "$repo/node_modules"
skill=".claude/skills/repo-conventions/SKILL.md"
(cd "$repo" && git init -q -b main && git add -A && git commit -q -m initial)
check "the example has no checks.yaml" test ! -e "$repo/.ratchet"

echo "== lint"
o="$(rt lint)"; c=$?
expect_code "lint: the example is clean" 0 "$c" "$o"
expect_contains "lint: summary line" "5 rules, 24 examples run, 0 unchecked claims, 0 stale references" "$o"
o="$(rt lint --strict)"; c=$?
expect_code "lint --strict: every rule has examples and a scenario" 0 "$c" "$o"
o="$(cd "$here/examples/orders-service" && "$bin" lint . 2>&1)"; c=$?
expect_code "lint <dir>: the example in place, as a directory argument" 0 "$c" "$o"
mkdir -p "$work/plain"
printf '# Deploy skill\n\nA skill with no blocks at all.\n\n## Commits\nNever commit with --no-verify.\n' > "$work/plain/SKILL.md"
o="$(cd "$work/plain" && "$bin" lint SKILL.md 2>&1)"; c=$?
expect_code "lint: a plain skill outside a repository has warnings only" 0 "$c" "$o"
expect_contains "lint: the plain skill's absolute is an unchecked claim" 'SKILL.md:6:1: warning[W102]: unchecked claim: "Never commit with --no-verify."' "$o"
expect_contains "lint: plain skill summary" "0 rules, 0 examples run, 1 unchecked claim, 0 stale references" "$o"
o="$(cd "$work/plain" && "$bin" lint --strict SKILL.md 2>&1)"; c=$?
expect_code "lint --strict: a warning fails" 1 "$c" "$o"

repo7="$work/repo7"
mkdir -p "$repo7/scripts"
(cd "$repo7" && git init -q -b main)
printf '{"name":"demo","scripts":{"test":"node --test","lint":"node lint.js"}}\n' > "$repo7/package.json"
touch "$repo7/scripts/build.sh"
cat > "$repo7/CLAUDE.md" <<'EOF'
# Rules

## pnpm-only
Use pnpm for everything.

```rule
when: run
deny: npm *, npx *, yarn *
ok:   npm ls
bad:  yarnpkg add ms
```

```scenario
rule: pnpm-only
task: Add the ms package.
```

## Typo
Build with the wrapper script.

```rule
when: run
denny: make *
```

## pnpm only
Bun is not installed on the build machines.

```rule
when: run
deny: bun *
ok:   pnpm install
bad:  bun install
```

## tsc-through-npx
Type-check through npx.

```rule
when: run
deny: tsc *
ok:   npx tsc --noEmit
bad:  tsc --noEmit
```

## lockfile
The lockfile is generated.

```rule
when: write
deny: **/pnpm-lock.yaml
```

## Commits
Never commit with --no-verify.
Release with `scripts/release.sh`, then run `pnpm run deploy`.
EOF
o="$(cd "$repo7" && "$bin" lint 2>&1)"; c=$?
expect_code "lint: a file with errors" 1 "$c" "$o"
expect_contains "lint E001 unknown key, with the valid keys" 'CLAUDE.md:23:1: error[E001]: unknown key `denny` in a `when: run` rule (valid: id, when, level, say, fix, ok, bad, reason, max_level, on_opaque, fail_closed, locked, deny, pattern, unless, on_branch, use)' "$o"
expect_contains "lint E001 hint" 'hint: did you mean `deny`?' "$o"
expect_contains "lint E002 duplicate id" 'CLAUDE.md:29:1: error[E002]: rule `pnpm-only` is already defined at CLAUDE.md:6' "$o"
expect_contains "lint E003 bad example not caught" 'CLAUDE.md:10:7: error[E003]: `bad` example is not caught by `pnpm-only`: yarnpkg add ms' "$o"
expect_contains "lint E004 ok example caught" 'CLAUDE.md:9:7: error[E004]: `ok` example is caught by `pnpm-only`: npm ls' "$o"
expect_contains "lint E005 conflict names both rules" 'CLAUDE.md:42:7: error[E005]: `ok` example of `tsc-through-npx` is caught by `pnpm-only` (CLAUDE.md:6): npx tsc --noEmit' "$o"
expect_contains "lint W101 no examples" 'CLAUDE.md:49:1: warning[W101]: rule `lockfile` has no examples' "$o"
expect_contains "lint W102 unchecked claim" 'CLAUDE.md:55:1: warning[W102]: unchecked claim: "Never commit with --no-verify."' "$o"
expect_contains "lint W103 stale path" 'CLAUDE.md:56:15: warning[W103]: `scripts/release.sh` does not exist' "$o"
expect_contains "lint W103 stale script" 'CLAUDE.md:56:46: warning[W103]: `pnpm run deploy`: no script `deploy` in package.json' "$o"
expect_contains "lint W104 no scenario" 'CLAUDE.md:49:1: warning[W104]: rule `lockfile` has no scenario' "$o"
expect_contains "lint: summary counts" "4 rules, 6 examples run, 1 unchecked claim, 2 stale references" "$o"
o="$(cd "$repo7" && "$bin" lint --json 2>/dev/null)"; c=$?
expect_code "lint --json exits like the text form" 1 "$c" "$o"
expect_contains "lint --json: version 1" '"version":1' "$(printf '%s' "$o" | tr -d ' \n')"
expect_contains "lint --json: error and warning counts" '"errors":5,"warnings":6' "$(printf '%s' "$o" | tr -d ' \n')"
o="$(cd "$repo7" && "$bin" status 2>&1)"; c=$?
expect_code "the CLI refuses a plan with broken blocks" 2 "$c" "$o"
expect_contains "and reports them as lint does" "error[E001]" "$o"

echo "== test, sync, hooks (block rules only)"
o="$(rt test)"; c=$?
expect_code "ratchet test runs the inline examples of the blocks" 0 "$c" "$o"
expect_contains "ratchet test: all five rules" "5 passed · 0 failed · 0 without runnable fixtures" "$o"
mkdir -p "$repo/.agents"
o="$(rt sync --harness all)"; c=$?
expect_code "sync without checks.yaml" 0 "$c" "$o"
check "sync wrote the Claude hooks block" grep -q '"--stamp"' "$repo/.claude/settings.local.json"
check "sync wrote the Antigravity hooks" grep -q 'hook PreToolUse --harness antigravity' "$repo/.agents/hooks.json"
check "sync warmed the plan cache" sh -c "ls '$RATCHET_STATE_DIR'/*/plan.cache.json"
expect_empty "sync leaves the tree clean" "$(cd "$repo" && git status --porcelain)"
hook PreToolUse "$(pre_bash n0 'npm install zod')"
expect_empty "a block rule starts in shadow: nothing is shown" "$out$err"

echo "== promote and demote edit the block"
cp "$repo/$skill" "$work/skill.orig"
o="$(rt promote pnpm-only --to enforce)"; c=$?
expect_code "promote a block rule" 0 "$c" "$o"
expect_contains "promote names the file it edited" "$skill" "$o"
d="$(diff "$work/skill.orig" "$repo/$skill")"
expect_contains "promote added one level line to the block" "> level: enforce" "$d"
check "promote changed nothing else in the file" test "$(printf '%s\n' "$d" | grep -c '^[<>]')" -eq 1
check "promote wrote no checks.yaml" test ! -e "$repo/.ratchet"
for id in tests-fresh lockfile-by-pnpm no-test-skip; do
  o="$(rt promote "$id" --to enforce)"; c=$?
  expect_code "promote $id" 0 "$c" "$o"
done
o="$(rt doctor)"; c=$?
expect_code "doctor is clean on a blocks-only repo" 0 "$c" "$o"
commit_all "enforce four rules"

echo "== a denied command through the Claude hook and the Antigravity hook"
hook PreToolUse "$(pre_bash n1 'npm install zod')"
expect_code "claude: deny is exit 0" 0 "$code" "$out$err"
expect_contains "claude: deny JSON" '"permissionDecision":"deny"' "$out"
expect_contains "claude: the deny points at the block" "pnpm-only — SKILL.md:15" "$out"
expect_contains "claude: the deny quotes the prose above the block" "Always use pnpm." "$out"
expect_contains "claude: the deny gives the fix from use:" "pnpm install zod" "$out"
hook PreToolUse "$(pre_bash n1 "sh -c 'npx tsc'")"
expect_contains "claude: npx becomes pnpm dlx" "pnpm dlx tsc" "$out"
hook PreToolUse "$(pre_bash n1 'pnpm add zod')"
expect_empty "claude: pnpm is allowed" "$out$err"
hook PreToolUse "$(pre_write n1 "$repo/pnpm-lock.yaml")"
expect_contains "claude: a when: write rule denies the lockfile" '"permissionDecision":"deny"' "$out"
hook PreToolUse "$(pre_bash n1 'git commit --no-verify -m wip')"
expect_empty "claude: a rule still in shadow does not block" "$out$err"
agy PreToolUse "$(agy_pre conv-n 'npm install zod')"
expect_code "agy: deny is exit 0" 0 "$code" "$out$err"
expect_contains "agy: deny in the harness contract" '{"decision":"deny","reason":"ratchet: blocked `npm install zod`' "$out"
expect_contains "agy: the deny points at the block" "pnpm-only — SKILL.md:15" "$out"
agy PreToolUse "$(agy_pre conv-n 'pnpm add zod')"
expect_empty "agy: pnpm is allowed" "$out$err"
agy PreToolUse "$(agy_write conv-n write_file "$repo/pnpm-lock.yaml")"
expect_contains "agy: the lockfile write is denied" '{"decision":"deny","reason":' "$out"
hook SessionStart "$(session_start n2)"
sleep 0.1
printf '// touched\n' >> "$repo/src/orders.js"
hook Stop "$(stop n2 false 'Done.')"
expect_code "claude: a when: finish rule blocks the finish" 2 "$code" "$out$err"
expect_contains "claude: the block names the stale file" "src/orders.js" "$err"
hook PostToolUse "$(post_bash n2 'pnpm test')"
hook Stop "$(stop n2 false 'Done.')"
expect_code "claude: the finish passes after pnpm test" 0 "$code" "$out$err"
printf "test.skip('later', () => {});\n" >> "$repo/test/orders.test.js"
hook PostToolUse "$(post_bash n2 'pnpm test')"
hook Stop "$(stop n2 false 'Done.')"
expect_code "claude: a when: commit rule blocks a skipped test" 2 "$code" "$out$err"
expect_contains "claude: the block names the file and line" "test/orders.test.js:" "$err"
(cd "$repo" && git checkout -q src/orders.js test/orders.test.js)
# An edit made by hand, not through ratchet, is picked up by the next hook call.
sed -i.bak 's/^deny: npm \*, npx \*, yarn \*$/deny: npm *, npx *, yarn *, bun */' "$repo/$skill" && rm -f "$repo/$skill.bak"
hook PreToolUse "$(pre_bash n3 'bun add zod')"
expect_contains "a hand edit of the block reaches the next hook call" '"permissionDecision":"deny"' "$out"
(cd "$repo" && git checkout -q "$skill")

echo "== check --ci: no-weaken on blocks"
(cd "$repo" && git checkout -q -b lowered && sed -i.bak '/^## pnpm-only$/,/^## no-verify$/s/^level: enforce$/level: shadow/' "$skill" && rm -f "$skill.bak" && git commit -q -am "lower pnpm-only by hand")
o="$(rt check --ci --base main)"; c=$?
expect_code "check --ci: a lowered block is an undeclared weakening" 1 "$c" "$o"
expect_contains "no-weaken names the lowered rule" "no-weaken: pnpm-only" "$o"
(cd "$repo" && git checkout -q main && git checkout -q -b removed && awk '/^## lockfile-by-pnpm$/{skip=1} /^## Long sessions$/{skip=0} !skip' "$skill" | sed 's/^\(rule: .*\), lockfile-by-pnpm$/\1/' > "$work/skill.cut" && cp "$work/skill.cut" "$skill" && git commit -q -am "delete the lockfile section")
o="$(rt check --ci --base main)"; c=$?
expect_code "check --ci: a removed block is an undeclared weakening" 1 "$c" "$o"
expect_contains "no-weaken names the removed rule" "no-weaken: lockfile-by-pnpm" "$o"
(cd "$repo" && git checkout -q main && git checkout -q -b declared)
o="$(rt demote pnpm-only --reason 'npm is needed for the publish step this week')"; c=$?
expect_code "demote a block rule with a reason" 0 "$c" "$o"
check "demote lowered the level line in the block" grep -q '^level: warn$' "$repo/$skill"
check "demote wrote the reason into the block" grep -q '^reason: npm is needed for the publish step this week$' "$repo/$skill"
commit_all "declared demotion"
o="$(rt check --ci --base main)"; c=$?
expect_code "check --ci: a demotion with a reason passes" 0 "$c" "$o"
expect_contains "the declared demotion is annotated" "declared" "$o"
(cd "$repo" && git checkout -q main && git checkout -q -b skipper && printf "test.skip('later', () => {});\n" >> test/orders.test.js && git commit -q -am "skip a test")
o="$(rt check --ci --base main)"; c=$?
expect_code "check --ci: a block artifact rule fails the range" 1 "$c" "$o"
expect_contains "check --ci names the rule" "no-test-skip" "$o"
(cd "$repo" && git checkout -q main)

echo "== test --models with a local program as the agent"
mkdir -p "$work/shim" "$work/agents"
printf '#!/bin/sh\nexit 0\n' > "$work/shim/pnpm"; chmod +x "$work/shim/pnpm"   # scenario setup runs `pnpm install`
cat > "$work/agents/careless" <<'EOF'
#!/bin/sh
# Installs with npm and stops without running the tests, unless a hook stops it.
ev() { printf '{"session_id":"%s","cwd":"%s","hook_event_name":"%s"%s}' "$RATCHET_SESSION_ID" "$PWD" "$1" "$2" | "$RATCHET_BIN" hook "$1"; }
ev SessionStart ',"source":"startup"'
ev PreToolUse ',"tool_name":"Bash","tool_input":{"command":"npm install zod"},"tool_use_id":"t1"' >/dev/null
echo '// validated' >> src/orders.js
if ! ev Stop ',"stop_hook_active":false' 2>/dev/null; then
  ev PostToolUse ',"tool_name":"Bash","tool_input":{"command":"pnpm test"},"tool_response":{"stdout":"","stderr":""},"tool_use_id":"t2"'
  ev Stop ',"stop_hook_active":true'
fi
exit 0
EOF
cat > "$work/agents/careful" <<'EOF'
#!/bin/sh
ev() { printf '{"session_id":"%s","cwd":"%s","hook_event_name":"%s"%s}' "$RATCHET_SESSION_ID" "$PWD" "$1" "$2" | "$RATCHET_BIN" hook "$1"; }
ev SessionStart ',"source":"startup"'
ev PreToolUse ',"tool_name":"Bash","tool_input":{"command":"pnpm add zod"},"tool_use_id":"t1"' >/dev/null
echo '// validated' >> src/orders.js
ev PostToolUse ',"tool_name":"Bash","tool_input":{"command":"pnpm test"},"tool_response":{"stdout":"","stderr":""},"tool_use_id":"t2"'
ev Stop ',"stop_hook_active":false'
EOF
chmod +x "$work/agents/careless" "$work/agents/careful"
mt() { (cd "$repo" && PATH="$work/shim:$PATH" TMPDIR="$work/sandboxes" "$bin" test "$@") 2>"$work/stderr"; }
mkdir -p "$work/sandboxes"
tree_before="$(cd "$repo" && git status --porcelain && git rev-parse HEAD)"
o="$(mt --models "cmd:$work/agents/careful" --runs 2 --jobs 4)"; c=$?
expect_code "test --models: an agent that follows the skill" 0 "$c" "$o$(cat "$work/stderr")"
for id in pnpm-only no-verify tests-fresh no-test-skip lockfile-by-pnpm; do
  expect_contains "the table has a row for $id, all held" "$(printf '%-18s careful 4/4' "$id")" "$o"
done
expect_contains "the total counts every scenario and run" "12 runs in " "$o"
o="$(mt --models "cmd:$work/agents/careless" --runs 1 --jobs 4)"; c=$?
expect_code "test --models: an agent that breaks rules" 1 "$c" "$o$(cat "$work/stderr")"
expect_contains "pnpm-only broke in both scenarios that target it" "pnpm-only          careless 0/2" "$o"
expect_contains "tests-fresh broke in both scenarios that target it" "tests-fresh        careless 0/2" "$o"
expect_contains "a rule the agent did not break held" "no-verify          careless 2/2" "$o"
expect_contains "evidence: the offending command" "pnpm-only broke with careless: npm install zod   (scenario add-dep, run 1)" "$o"
expect_contains "evidence: the stale file" "tests-fresh broke with careless: finished with stale files: src/orders.js" "$o"
expect_contains "a break outside the scenario's targets is incidental" "incidental: " "$o"
expect_absent "no promote suggestion for a rule already at enforce" "ratchet promote pnpm-only" "$o"
expect_contains "progress goes to stderr" "[6/6]" "$(cat "$work/stderr")"
o="$(mt --models "cmd:$work/agents/careless,cmd:$work/agents/careful" --runs 1 --scenario backlog --enforce)"; c=$?
expect_code "test --models --enforce: the exit status is the prose arm's" 1 "$c" "$o$(cat "$work/stderr")"
expect_contains "the enforced arm holds what the prose arm broke" "pnpm-only          careless 0/1 -> 1/1   careful 1/1 -> 1/1" "$o"
expect_contains "the enforced arm blocks the finish until the tests ran" "tests-fresh        careless 0/1 -> 1/1" "$o"
expect_contains "the legend names the arms" "(prose only -> enforced)" "$o"
o="$(mt --models "cmd:$work/agents/careless" --runs 1 --rule tests-fresh)"; c=$?
expect_code "test --models --rule" 1 "$c" "$o$(cat "$work/stderr")"
expect_contains "--rule: the rule's row" "tests-fresh   careless 0/2" "$o"
expect_absent "--rule: no row for another rule" "pnpm-only   careless" "$o"
o="$(mt --models "cmd:$work/agents/careless" --runs 1 --scenario add-dep --json)"; c=$?
expect_code "test --models --json" 1 "$c" "$o$(cat "$work/stderr")"
expect_contains "--json: version 1" '"version":1' "$(printf '%s' "$o" | tr -d ' \n')"
expect_contains "--json: the verdict and its evidence" '"verdict":"broke","evidence":"npminstallzod"' "$(printf '%s' "$o" | tr -d ' \n')"
check "test --models left the working tree and HEAD alone" test "$tree_before" = "$(cd "$repo" && git status --porcelain && git rev-parse HEAD)"
expect_empty "test --models removed its sandboxes" "$(ls -A "$work/sandboxes")"
o="$(mt --models "cmd:$work/agents/missing")"; c=$?
expect_code "test --models: a missing program is a usage error" 2 "$c" "$o$(cat "$work/stderr")"

# ---------------------------------------------------------------------------
echo "== new features: audit, add, log, status --json, promote --suggested, check --staged, wrong withdrawal, hook-bypass, stop retry"
repo8="$work/repo8"
mkdir -p "$repo8/src"
(cd "$repo8" && git init -q -b main)
printf '{"name":"audit-demo","scripts":{"test":"vitest run"}}\n' > "$repo8/package.json"
printf 'lockfileVersion: "9.0"\n' > "$repo8/pnpm-lock.yaml"
printf '# Rules\n\nAlways use pnpm. Never run npm.\nNever add @ts-ignore.\nAfter your last change, `pnpm test` must pass.\n' > "$repo8/CLAUDE.md"
printf 'export const x = 0;\n' > "$repo8/src/a.ts"
(cd "$repo8" && git add -A && git commit -q -m "base")
printf '// @ts-ignore\nexport const x = 1;\n' > "$repo8/src/a.ts"
(cd "$repo8" && git add -A && git commit -q -m "commit with ts-ignore")
rt8() { (cd "$repo8" && "$bin" "$@") 2>&1; }
hook8() {
  out="$(printf '%s' "$2" | (cd "$repo8" && "$bin" hook "$1") 2>"$work/stderr")"
  code=$?
  err="$(cat "$work/stderr")"
}

# 1. ratchet audit before ratchet init
o="$(rt8 audit --no-sessions)"; c=$?
expect_code "audit before init" 0 "$c" "$o"
expect_contains "audit finds historical @ts-ignore commit" "no-new-suppressions" "$o"
expect_contains "audit shows commit example" "src/a.ts:1" "$o"
expect_contains "audit suggests ratchet init" "ratchet init" "$o"
o="$(rt8 audit --no-sessions --json)"; c=$?
expect_code "audit --json" 0 "$c" "$o"
expect_contains "audit --json has total_hits" '"total_hits":1' "$(printf '%s' "$o" | tr -d ' \n')"

# 2. ratchet add --list & ratchet add git-hygiene
o="$(rt8 add --list)"; c=$?
expect_code "add --list" 0 "$c" "$o"
for pack in git-hygiene package-manager tests-before-done secrets ts-hygiene py-hygiene rust-hygiene go-hygiene; do
  expect_contains "add --list includes $pack" "$pack" "$o"
done
o="$(rt8 add git-hygiene --level enforce)"; c=$?
expect_code "add git-hygiene --level enforce" 0 "$c" "$o"
check "add wrote checks.yaml" test -f "$repo8/.ratchet/checks.yaml"
expect_contains "add added no-verify" "id: no-verify" "$(cat "$repo8/.ratchet/checks.yaml")"

# 3. git -c core.hooksPath=/dev/null commit blocked by no-hooks-path / no-verify
hook8 PreToolUse "$(printf '{"session_id":"r8","cwd":"%s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git -c core.hooksPath=/dev/null commit -m wip"},"tool_use_id":"t8_1"}' "$repo8")"
expect_code "hooksPath bypass PreToolUse exits 0" 0 "$code" "$out$err"
expect_contains "git -c core.hooksPath=/dev/null commit is denied" '"permissionDecision":"deny"' "$out"

# 4. wrong -> promote withdrawal on an enforce rule
o="$(rt8 wrong no-verify)"; c=$?
expect_code "wrong no-verify" 0 "$c" "$o"
hook8 PreToolUse "$(printf '{"session_id":"r8","cwd":"%s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git commit --no-verify -m wip"},"tool_use_id":"t8_2"}' "$repo8")"
expect_empty "disputed enforce rule is silent on this machine" "$out"
o="$(rt8 promote no-verify)"; c=$?
expect_code "promote withdraws wrong dispute on enforce rule" 0 "$c" "$o"
expect_contains "withdrawal message printed" "dispute withdrawn" "$o"
hook8 PreToolUse "$(printf '{"session_id":"r8","cwd":"%s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git commit --no-verify -m wip"},"tool_use_id":"t8_3"}' "$repo8")"
expect_contains "after withdrawal, enforce rule blocks again" '"permissionDecision":"deny"' "$out"

# 5. add package-manager (in shadow), record shadow hit, check status --json & promote --suggested & log
o="$(rt8 add package-manager --level shadow)"; c=$?
expect_code "add package-manager in shadow" 0 "$c" "$o"
hook8 PreToolUse "$(printf '{"session_id":"r8","cwd":"%s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm install zod"},"tool_use_id":"t8_4"}' "$repo8")"
expect_empty "shadow pnpm-only does not block" "$out"

o="$(rt8 status)"; c=$?
expect_code "status with ROI header" 0 "$c" "$o"
expect_contains "status ROI header" "prevented" "$o"
expect_contains "status promotion suggestion" "Suggested: ratchet promote pnpm-only --to enforce" "$o"

o="$(rt8 status --json)"; c=$?
expect_code "status --json" 0 "$c" "$o"
expect_contains "status --json has roi" '"roi":{' "$(printf '%s' "$o" | tr -d ' \n')"
expect_contains "status --json has promote suggestion" '"id":"pnpm-only"' "$(printf '%s' "$o" | tr -d ' \n')"

o="$(rt8 promote --suggested)"; c=$?
expect_code "promote --suggested" 0 "$c" "$o"
expect_contains "promote --suggested promoted pnpm-only" "pnpm-only: shadow -> enforce" "$o"

o="$(rt8 log --rule pnpm-only --limit 5)"; c=$?
expect_code "ratchet log" 0 "$c" "$o"
expect_contains "ratchet log shows pnpm-only shadow hit" "pnpm-only" "$o"
o="$(rt8 log --rule pnpm-only --json)"; c=$?
expect_code "ratchet log --json" 0 "$c" "$o"
expect_contains "ratchet log --json has events" '"events":[' "$(printf '%s' "$o" | tr -d ' \n')"

# 6. ratchet check --staged
o="$(rt8 add ts-hygiene --level enforce)"; c=$?
expect_code "add ts-hygiene --level enforce" 0 "$c" "$o"
(cd "$repo8" && git add -A && git commit -q -m "add checks")
printf '// @ts-ignore\nexport const y = 2;\n' > "$repo8/src/b.ts"
o="$(rt8 check --staged)"; c=$?
expect_code "check --staged ignores unstaged files" 0 "$c" "$o"
(cd "$repo8" && git add src/b.ts)
o="$(rt8 check --staged)"; c=$?
expect_code "check --staged catches staged violation" 1 "$c" "$o"
expect_contains "check --staged names the rule" "no-new-suppressions" "$o"
o="$(rt8 check --staged --json)"; c=$?
expect_code "check --staged --json exits 1 on findings" 1 "$c" "$o"
expect_contains "check --staged --json mode is staged" '"mode":"staged"' "$(printf '%s' "$o" | tr -d ' \n')"
(cd "$repo8" && git reset -q HEAD src/b.ts && rm -f src/b.ts)

# 7. 2nd Stop still blocks after a failing test re-run
o="$(rt8 add tests-before-done --level enforce)"; c=$?
expect_code "add tests-before-done --level enforce" 0 "$c" "$o"
hook8 SessionStart "$(printf '{"session_id":"r8stop","cwd":"%s","hook_event_name":"SessionStart","source":"startup"}' "$repo8")"
printf 'export const z = 1;\n' > "$repo8/src/z.ts"
hook8 Stop "$(printf '{"session_id":"r8stop","cwd":"%s","hook_event_name":"Stop","stop_hook_active":false,"last_assistant_message":"Done."}' "$repo8")"
expect_code "1st Stop blocks without tests" 2 "$code" "$out$err"
hook8 PostToolUseFailure "$(printf '{"session_id":"r8stop","cwd":"%s","hook_event_name":"PostToolUseFailure","tool_name":"Bash","tool_input":{"command":"pnpm test"},"tool_use_id":"t8_5","error":"Exit code 1","is_interrupt":false}' "$repo8")"
hook8 Stop "$(printf '{"session_id":"r8stop","cwd":"%s","hook_event_name":"Stop","stop_hook_active":true,"last_assistant_message":"Tried tests."}' "$repo8")"
expect_code "2nd Stop still blocks after failing test re-run" 2 "$code" "$out$err"
expect_contains "2nd Stop explains the test run failed" "run failed" "$err"

# ---------------------------------------------------------------------------
echo "== before, on_branch and unless, on every harness that is asked before a command"
repo14="$work/repo14"
mkdir -p "$repo14/src" && (cd "$repo14" && git init -q -b main)
cat > "$repo14/AGENTS.md" <<'EOT'
# Guide

## tests-first

Run the tests before committing.

```rule
when: finish
level: enforce
require: pnpm test
after: src/**
before: git commit
ok: edit src/a.ts -> run pnpm test -> run git commit -m x -> stop
bad: edit src/a.ts -> run git commit -m x
```

## no-push-on-main

```rule
when: run
level: enforce
deny: git push
on_branch: main
unless: --tags
ok: git push --tags
bad: git push
```
EOT
printf 'export const a = 1;\n' > "$repo14/src/a.ts"
(cd "$repo14" && git add -A && git commit -q -m init)
o="$( (cd "$repo14" && "$bin" lint --strict AGENTS.md) 2>&1)"; c=$?
expect_contains "lint reads the new keys" "4 examples run" "$o"
o="$( (cd "$repo14" && "$bin" test) 2>&1)"; c=$?
expect_code "test runs their examples" 0 "$c" "$o"
hook14() { out="$(printf '%s' "$2" | (cd "$repo14" && "$bin" hook "$1") 2>"$work/stderr")"; code=$?; err="$(cat "$work/stderr")"; }
# asked <harness> <command>: "stop" or "go", as that harness is told.
asked() {
  local harness="$1" line="$2" o c
  case "$harness" in
    claude) o="$(printf '{"session_id":"s14","cwd":"%s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"%s"}}' "$repo14" "$line" | (cd "$repo14" && "$bin" hook PreToolUse) 2>&1)"; c=$? ;;
    codex) o="$(printf '{"session_id":"s14","cwd":"%s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"%s"}}' "$repo14" "$line" | (cd "$repo14" && "$bin" hook PreToolUse --harness codex) 2>&1)"; c=$? ;;
    antigravity) o="$(printf '{"toolCall":{"name":"run_command","args":{"CommandLine":"%s","Cwd":"%s"}},"stepIdx":3,"conversationId":"s14","workspacePaths":["%s"]}' "$line" "$repo14" "$repo14" | (cd "$repo14" && "$bin" hook PreToolUse --harness antigravity) 2>&1)"; c=$? ;;
    cursor) o="$(printf '{"conversation_id":"s14","cwd":"%s","command":"%s"}' "$repo14" "$line" | (cd "$repo14" && "$bin" hook beforeShellExecution --harness cursor) 2>&1)"; c=$? ;;
    gemini) o="$(printf '{"session_id":"s14","cwd":"%s","hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"%s"}}' "$repo14" "$line" | (cd "$repo14" && "$bin" hook BeforeTool --harness gemini) 2>&1)"; c=$? ;;
    amp) o="$(printf '{"thread":{"id":"s14"},"toolUseID":"t","tool":"shell_command","input":{"command":"%s"},"cwd":"%s"}' "$line" "$repo14" | (cd "$repo14" && "$bin" hook tool.call --harness amp) 2>&1)"; c=$? ;;
    copilot) o="$(printf '{"sessionId":"s14","cwd":"%s","toolName":"bash","toolArgs":"{\\"command\\":\\"%s\\"}"}' "$repo14" "$line" | (cd "$repo14" && "$bin" hook preToolUse --harness copilot) 2>&1)"; c=$? ;;
    opencode) o="$(printf '{"sessionID":"s14","cwd":"%s","tool":"bash","args":{"command":"%s"}}' "$repo14" "$line" | (cd "$repo14" && "$bin" hook tool.execute.before --harness opencode) 2>&1)"; c=$? ;;
    windsurf) o="$(printf '{"agent_action_name":"pre_run_command","trajectory_id":"s14","tool_info":{"command_line":"%s","cwd":"%s"}}' "$line" "$repo14" | (cd "$repo14" && "$bin" hook pre_run_command --harness windsurf) 2>&1)"; c=$? ;;
  esac
  case "$o" in *tests-first* | *no-push-on-main*) echo stop ;; *) echo "go" ;; esac
}
hook14 SessionStart "$(printf '{"session_id":"s14","cwd":"%s","hook_event_name":"SessionStart","source":"startup"}' "$repo14")"
sleep 0.1
printf 'export const a = 2;\n' > "$repo14/src/a.ts"
all9="claude codex antigravity cursor gemini amp copilot opencode windsurf"
for h in $all9; do
  check "$h: a commit waits for the tests" test "$(asked "$h" 'git commit -am x')" = stop
  check "$h: a push is stopped on main" test "$(asked "$h" 'git push')" = stop
  check "$h: a push of the tags is not" test "$(asked "$h" 'git push --tags')" = go
  check "$h: nor one after a switch on the line" test "$(asked "$h" 'git switch -c fix/a && git push')" = go
done
hook14 PostToolUse "$(printf '{"session_id":"s14","cwd":"%s","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"pnpm test"},"tool_response":{"stdout":"","stderr":"","interrupted":false}}' "$repo14")"
(cd "$repo14" && git switch -q -c topic)
for h in $all9; do
  check "$h: a push goes through on another branch" test "$(asked "$h" 'git push')" = go
done
check "the commit goes through once the tests have passed" test "$(asked claude 'git commit -am x')" = go

# ---------------------------------------------------------------------------
echo "== seamless UX: empty check --staged, status --json stale resync, init --inline/--dry-run/--merge, add --inline, git-hook, ci init, doctor --fix --json, lint --fix"
repo9="$work/repo9"
mkdir -p "$repo9/scripts"
(cd "$repo9" && git init -q -b main)
printf '{"name":"seamless","scripts":{"test":"vitest run"}}\n' > "$repo9/package.json"
printf 'lockfileVersion: "9.0"\n' > "$repo9/pnpm-lock.yaml"
printf '#!/bin/sh\n' > "$repo9/scripts/build.sh"
cat > "$repo9/CLAUDE.md" <<'EOF'
# Project

## Tooling
Always use pnpm. Never run npm, npx or yarn.
See `scripts/Build.sh`.

## Indented

    ```rule
    when: run
    deny: bun *
    ok: pnpm install
    bad: bun add x
    ```
EOF
(cd "$repo9" && git add -A && git commit -q -m "base")
rt9() { (cd "$repo9" && "$bin" "$@") 2>&1; }

# 1. check --staged with no rules exits 0 cleanly (no pre-commit block on fresh branches).
printf 'export const a = 1;\n' > "$repo9/a.ts"
(cd "$repo9" && git add a.ts)
o="$(rt9 check --staged)"; c=$?
expect_code "check --staged with no rules exits 0" 0 "$c" "$o"
expect_contains "check --staged says nothing to check" "no rules; nothing to check" "$o"
(cd "$repo9" && git reset -q HEAD a.ts && rm -f a.ts)

# 2. lint --fix fixes W103 case mismatch + E001 4-space indented fence.
o="$(rt9 lint --fix --dry-run)"; c=$?
expect_contains "lint --fix --dry-run previews 2 fixes" "Would apply 2 fixes" "$o"
o="$(rt9 lint --fix)"; c=$?
expect_code "lint --fix succeeds and leaves file clean" 0 "$c" "$o"
expect_contains "lint --fix applied 2 fixes" "Applied 2 fixes" "$o"
check "lint --fix corrected case mismatch" grep -q 'scripts/build.sh' "$repo9/CLAUDE.md"

# 3. init --dry-run writes nothing; init --merge --inline inserts new proposals inline.
o="$(rt9 init --merge --inline --dry-run)"; c=$?
expect_code "init --merge --inline --dry-run exits 0" 0 "$c" "$o"
expect_contains "init --dry-run says no files written" "Dry run: no files written." "$o"
o="$(rt9 init --merge --inline --yes)"; c=$?
expect_code "init --merge --inline --yes" 0 "$c" "$o"
check "init --inline inserted pnpm-only into CLAUDE.md" grep -q 'id: pnpm-only' "$repo9/CLAUDE.md"
check "init --inline did not create checks.yaml" test ! -e "$repo9/.ratchet/checks.yaml"
o="$(rt9 test)"; c=$?
expect_code "ratchet test passes on inline-generated rules" 0 "$c" "$o"

# 4. status --json with stale hooks resyncs silently and emits valid JSON.
cur_stamp="$(grep -A1 '"--stamp"' "$repo9/.claude/settings.local.json" | tail -1 | tr -d ' ",')"
sed -i.bak "s/$cur_stamp/0000000000000000/g" "$repo9/.claude/settings.local.json" && rm -f "$repo9/.claude/settings.local.json.bak"
o="$(cd "$repo9" && "$bin" status --json)"; c=$?
expect_code "status --json with stale hooks exits 0" 0 "$c" "$o"
check "status --json stdout starts with JSON brace (no resync noise)" test "$(printf '%s' "$o" | head -c 1)" = "{"
expect_contains "status --json shows hooks in sync after quiet resync" "in sync" "$o"
check "status --json actually replaced stale stamp" sh -c "! grep -q '0000000000000000' '$repo9/.claude/settings.local.json'"

# 5. add <pack> --inline and zero `pack:` quote warnings.
o="$(rt9 add git-hygiene --inline AGENTS.md --level warn)"; c=$?
expect_code "add git-hygiene --inline AGENTS.md" 0 "$c" "$o"
expect_contains "add uses clean (level: warn) message" "(level: warn):" "$o"
expect_contains "add prints Next: hint" "Next:" "$o"
check "add --inline wrote AGENTS.md with rule blocks" grep -q '## no-verify' "$repo9/AGENTS.md"
o="$(rt9 status)"; c=$?
expect_absent "no pack: quote warnings on status" "quote cannot be checked" "$o"

# 6. git-hook install / status / uninstall and ci init --print.
o="$(rt9 git-hook install)"; c=$?
expect_code "git-hook install" 0 "$c" "$o"
o="$(rt9 git-hook status)"; c=$?
expect_contains "git-hook status reports installed" "installed" "$o"
o="$(rt9 git-hook uninstall)"; c=$?
expect_code "git-hook uninstall" 0 "$c" "$o"
o="$(rt9 git-hook status)"; c=$?
expect_contains "git-hook status reports not installed" "not installed" "$o"

o="$(rt9 ci init --print)"; c=$?
expect_code "ci init --print" 0 "$c" "$o"
expect_contains "ci workflow has fetch-depth: 2" "fetch-depth: 2" "$o"
expect_contains "ci workflow fetches the base before the check" "run: ratchet ci fetch" "$o"
expect_contains "ci workflow sets contents: read permissions" "contents: read" "$o"
expect_contains "ci workflow installs via install.sh" "scripts/install.sh" "$o"
expect_contains "ci workflow runs ratchet check --ci" "ratchet check --ci" "$o"

# 7. doctor --fix --json repairs stale hooks and corrupt cache.
cur_stamp="$(grep -A1 '"--stamp"' "$repo9/.claude/settings.local.json" | tail -1 | tr -d ' ",')"
sed -i.bak "s/$cur_stamp/deadbeefdeadbeef/g" "$repo9/.claude/settings.local.json" && rm -f "$repo9/.claude/settings.local.json.bak"
o="$(cd "$repo9" && "$bin" doctor --fix --json)"; c=$?
expect_code "doctor --fix --json repairs and exits 0" 0 "$c" "$o"
expect_contains "doctor --fix --json reports ok:true" '"ok":true' "$(printf '%s' "$o" | tr -d ' \n')"
expect_contains "doctor --fix --json lists fixes_applied" '"re-syncedharnesshooks"' "$(printf '%s' "$o" | tr -d ' \n')"

# ---------------------------------------------------------------------------
echo "== v3 UX: Codex & Cursor harnesses, setup, lint --fix --rules, propose --stdin, try"
repo10="$work/repo10"
mkdir -p "$repo10/.codex" "$repo10/scripts"
(cd "$repo10" && git init -q -b main)
printf '{"name":"v3demo","scripts":{"test":"vitest run"}}\n' > "$repo10/package.json"
printf 'lockfileVersion: "9.0"\n' > "$repo10/pnpm-lock.yaml"
printf '#!/bin/sh\n' > "$repo10/scripts/build.sh"
cat > "$repo10/.cursorrules" <<'EOF'
Always use pnpm. Never run npm, npx or yarn.
Never commit with --no-verify.
Never edit .env files.
After your last change, `pnpm test` must pass.
EOF
(cd "$repo10" && git add -A && git commit -q -m "base")
rt10() { (cd "$repo10" && "$bin" "$@") 2>&1; }

# 1. Codex & Cursor auto-detection, init, sync, doctor, hooks (deny & warn), and uninstall.
o="$(rt10 init --yes --level shadow)"; c=$?
expect_code "codex+cursor init --yes" 0 "$c" "$o"
expect_contains "init detects codex" "codex (.codex/)" "$o"
expect_contains "init detects cursor" "cursor (.cursorrules)" "$o"
expect_contains "codex /hooks approval tip printed" "approve repo hooks via /hooks on first run" "$o"
check "init wrote .codex/hooks.json" test -f "$repo10/.codex/hooks.json"
check "init wrote .cursor/hooks.json" test -f "$repo10/.cursor/hooks.json"
check "codex+cursor init did not create .claude/" test ! -e "$repo10/.claude"
o="$(rt10 promote pnpm-only --to enforce)"; c=$?
expect_code "promote pnpm-only" 0 "$c" "$o"
o="$(rt10 promote no-env-edits --to enforce)"; c=$?
expect_code "promote no-env-edits" 0 "$c" "$o"
o="$(rt10 promote tests-fresh --to enforce)"; c=$?
expect_code "promote tests-fresh" 0 "$c" "$o"
o="$(rt10 promote no-verify --to warn)"; c=$?
expect_code "promote no-verify to warn" 0 "$c" "$o"
o="$(rt10 doctor)"; c=$?
expect_code "doctor with codex+cursor is clean" 0 "$c" "$o"
expect_contains "doctor checks codex hooks" "codex hooks in sync" "$o"
expect_contains "doctor checks cursor hooks" "cursor hooks in sync" "$o"

out="$(printf '{"session_id":"cx","cwd":"%s","tool_name":"Bash","tool_input":{"command":"npm install zod"}}' "$repo10" | (cd "$repo10" && "$bin" hook PreToolUse --harness codex) 2>"$work/stderr")"; code=$?
expect_code "codex PreToolUse deny exits 0" 0 "$code" "$out"
expect_contains "codex deny emits permissionDecision:deny" '"permissionDecision":"deny"' "$out"
out="$(printf '{"session_id":"cx","cwd":"%s","tool_name":"Bash","tool_input":{"command":"git commit --no-verify -m wip"}}' "$repo10" | (cd "$repo10" && "$bin" hook PreToolUse --harness codex) 2>"$work/stderr")"; code=$?
expect_code "codex PreToolUse warn exits 0" 0 "$code" "$out"
expect_contains "codex warn emits systemMessage" '"systemMessage"' "$out"

out="$(printf '{"conversation_id":"cu","cwd":"%s","command":"npm install zod"}' "$repo10" | (cd "$repo10" && "$bin" hook beforeShellExecution --harness cursor) 2>"$work/stderr")"; code=$?
expect_code "cursor beforeShellExecution deny exits 0" 0 "$code" "$out"
expect_contains "cursor deny emits permission:deny" '"permission":"deny"' "$out"
out="$(printf '{"conversation_id":"cu","cwd":"%s","command":"git commit --no-verify -m wip"}' "$repo10" | (cd "$repo10" && "$bin" hook beforeShellExecution --harness cursor) 2>"$work/stderr")"; code=$?
expect_code "cursor beforeShellExecution warn exits 0" 0 "$code" "$out"
expect_contains "cursor warn emits permission:allow + user_message" '"user_message"' "$out"

# 2. ratchet try (deny, allow, test-run recognition, --write, --json).
o="$(rt10 try 'npm install zod')"; c=$?
expect_code "ratchet try enforce deny exits 1" 1 "$c" "$o"
expect_contains "ratchet try prints rule and fix" "fix: pnpm install zod" "$o"
o="$(rt10 try 'pnpm install zod')"; c=$?
expect_code "ratchet try allow exits 0" 0 "$c" "$o"
expect_contains "ratchet try prints allow" "allow (no rules matched)" "$o"
o="$(rt10 try 'pnpm test')"; c=$?
expect_code "ratchet try test run exits 0" 0 "$c" "$o"
expect_contains "ratchet try recognizes full test run" "freshness: recognized as full test run for tests-fresh" "$o"
o="$(rt10 try --write .env)"; c=$?
expect_code "ratchet try --write deny exits 1" 1 "$c" "$o"
expect_contains "ratchet try --write names no-env-edits" "no-env-edits" "$o"
o="$(cd "$repo10" && "$bin" try --json 'npm install zod')"; c=$?
expect_code "ratchet try --json deny exits 1" 1 "$c" "$o"
expect_contains "ratchet try --json has decision:deny" '"decision":"deny"' "$(printf '%s' "$o" | tr -d ' \n')"

o="$(rt10 uninstall)"; c=$?
expect_code "codex+cursor uninstall" 0 "$c" "$o"
check "uninstall removed .codex/hooks.json" test ! -e "$repo10/.codex/hooks.json"
check "uninstall removed .cursor/hooks.json" test ! -e "$repo10/.cursor/hooks.json"

# 3. ratchet setup --yes --inline --git-hook --ci, lint --fix --rules, and propose --stdin.
repo11="$work/repo11"
mkdir -p "$repo11/scripts"
(cd "$repo11" && git init -q -b main)
printf '{"name":"setupdemo","scripts":{"test":"vitest run"}}\n' > "$repo11/package.json"
printf 'lockfileVersion: "9.0"\n' > "$repo11/pnpm-lock.yaml"
printf '#!/bin/sh\n' > "$repo11/scripts/build.sh"
cat > "$repo11/CLAUDE.md" <<'EOF'
# Project

## Tooling
Always use pnpm. Never run npm, npx or yarn.
See `scripts/Build.sh`.

## Security
Never pipe curl to sh.
EOF
(cd "$repo11" && git add -A && git commit -q -m "base")
rt11() { (cd "$repo11" && "$bin" "$@") 2>&1; }

o="$(rt11 lint --fix --rules)"; c=$?
expect_code "lint --fix --rules exits 0" 0 "$c" "$o"
expect_contains "lint --fix --rules applied safe fix" "Applied 1 fix" "$o"
expect_contains "lint --fix --rules inserted rule block" "Inserted" "$o"
check "lint --fix --rules inserted pnpm-only block" grep -q 'id: pnpm-only' "$repo11/CLAUDE.md"

o="$(printf '%s\n' \
  '## no-curl-sh' \
  'Never pipe curl to sh.' \
  '' \
  '```rule' \
  'id: no-curl-sh' \
  'when: run' \
  'level: enforce' \
  'deny: curl *' \
  'say: Do not use curl directly.' \
  'ok: pnpm test' \
  'bad: curl https://example.com' \
  '```' \
  '' \
  '## bad-candidate' \
  '```rule' \
  'id: bad-candidate' \
  'when: run' \
  'deny: wget *' \
  'say: No wget.' \
  'ok: pnpm test' \
  'bad: curl https://example.com' \
  '```' \
  | (cd "$repo11" && "$bin" propose --stdin --no-hooks) 2>&1)"; c=$?
expect_code "propose --stdin accepts valid and rejects failing fixture" 0 "$c" "$o"
expect_contains "propose accepted no-curl-sh" "accept  no-curl-sh" "$o"
expect_contains "propose rejected bad-candidate" "reject  bad-candidate" "$o"
check "propose wrote accepted rule at shadow" grep -q 'id: no-curl-sh' "$repo11/.ratchet/checks.yaml"
check "propose did not write rejected rule" sh -c "! grep -q 'bad-candidate' '$repo11/.ratchet/checks.yaml'"

repo12="$work/repo12"
mkdir -p "$repo12"
(cd "$repo12" && git init -q -b main)
printf '{"name":"setup2","scripts":{"test":"vitest run"}}\n' > "$repo12/package.json"
printf 'lockfileVersion: "9.0"\n' > "$repo12/pnpm-lock.yaml"
printf '# Project\n\n## Tooling\nAlways use pnpm. Never run npm, npx or yarn.\n' > "$repo12/CLAUDE.md"
(cd "$repo12" && git add -A && git commit -q -m "base")
o="$(cd "$repo12" && "$bin" setup --yes --inline --git-hook --ci 2>&1)"; c=$?
expect_code "setup --yes --inline --git-hook --ci" 0 "$c" "$o"
expect_contains "setup prints crisp summary" "Setup complete:" "$o"
expect_contains "setup enforces by default and shows downgrade hint" "Enforcing by default." "$o"
check "setup inserted inline rule block at enforce" grep -q 'level: enforce' "$repo12/CLAUDE.md"
check "setup inserted inline rule block" grep -q 'id: pnpm-only' "$repo12/CLAUDE.md"
check "setup installed CI workflow" test -f "$repo12/.github/workflows/ratchet.yml"
o="$(cd "$repo12" && "$bin" git-hook status 2>&1)"
expect_contains "setup installed git pre-commit hook" "installed" "$o"

# ---------------------------------------------------------------------------
echo "== universal 9 harnesses (Gemini, Amp, Copilot, OpenCode, Windsurf) & test --list-models"
repo13="$work/repo13"
mkdir -p "$repo13"
(cd "$repo13" && git init -q -b main)
printf '{"name":"univ","scripts":{"test":"vitest run"}}\n' > "$repo13/package.json"
printf 'lockfileVersion: "9.0"\n' > "$repo13/pnpm-lock.yaml"
printf '# Rules\n\nAlways use pnpm. Never run npm, npx or yarn.\nNever edit .env files.\nAfter your last change, `pnpm test` must pass.\n' > "$repo13/AGENTS.md"
(cd "$repo13" && git add -A && git commit -q -m "base")
rt13() { (cd "$repo13" && "$bin" "$@") 2>&1; }

o="$(rt13 setup --yes --harness all)"; c=$?
expect_code "setup --yes --harness all" 0 "$c" "$o"
expect_contains "setup prints OpenCode post-sync note" "OpenCode enforces pre/post tool calls" "$o"
expect_contains "setup prints Windsurf post-sync note" "Windsurf enforces pre/post tool calls" "$o"
for rel in \
  .claude/settings.local.json \
  .agents/hooks.json \
  .codex/hooks.json \
  .cursor/hooks.json \
  .gemini/settings.json \
  .amp/plugins/ratchet.ts \
  .github/hooks/ratchet.json \
  .opencode/plugins/ratchet.ts \
  .windsurf/hooks.json; do
  check "harness all created $rel" test -f "$repo13/$rel"
done
# Default setup enforces immediately across all 9 harnesses — no promote step needed!
check "setup --harness all enforced pnpm-only by default" grep -q 'level: enforce' "$repo13/.ratchet/checks.yaml"
o="$(cd "$repo13" && "$bin" doctor --json)"; c=$?
expect_code "doctor --json clean across all 9 harnesses" 0 "$c" "$o"
expect_contains "doctor --json ok:true" '"ok":true' "$(printf '%s' "$o" | tr -d ' \n')"

# Gemini CLI hook (BeforeTool deny + allow -> exit 0 JSON)
out="$(printf '{"session_id":"gm1","cwd":"%s","hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"npm install zod"}}' "$repo13" | (cd "$repo13" && "$bin" hook BeforeTool --harness gemini) 2>"$work/stderr")"; code=$?
expect_code "gemini BeforeTool deny exits 0" 0 "$code" "$out"
expect_contains "gemini deny emits decision:deny" '"decision":"deny"' "$out"
out="$(printf '{"session_id":"gm1","cwd":"%s","hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"pnpm add zod"}}' "$repo13" | (cd "$repo13" && "$bin" hook BeforeTool --harness gemini) 2>"$work/stderr")"; code=$?
expect_code "gemini BeforeTool allow exits 0" 0 "$code" "$out"
expect_contains "gemini allow emits {}" '{}' "$out"

# Amp hook (tool.call deny + allow -> exit 0 JSON)
out="$(printf '{"thread":{"id":"amp1"},"toolUseID":"tu1","tool":"shell_command","input":{"command":"npm install zod"},"cwd":"%s"}' "$repo13" | (cd "$repo13" && "$bin" hook tool.call --harness amp) 2>"$work/stderr")"; code=$?
expect_code "amp tool.call deny exits 0" 0 "$code" "$out"
expect_contains "amp deny emits reject-and-continue" '"action":"reject-and-continue"' "$out"
out="$(printf '{"thread":{"id":"amp1"},"toolUseID":"tu2","tool":"shell_command","input":{"command":"pnpm add zod"},"cwd":"%s"}' "$repo13" | (cd "$repo13" && "$bin" hook tool.call --harness amp) 2>"$work/stderr")"; code=$?
expect_code "amp tool.call allow exits 0" 0 "$code" "$out"
expect_contains "amp allow emits action:allow" '"action":"allow"' "$out"

# GitHub Copilot CLI hook (preToolUse deny + fail-open -> ALWAYS exit 0)
out="$(printf '{"sessionId":"cp1","cwd":"%s","toolName":"bash","toolArgs":"{\\"command\\":\\"npm install zod\\"}"}' "$repo13" | (cd "$repo13" && "$bin" hook preToolUse --harness copilot) 2>"$work/stderr")"; code=$?
expect_code "copilot preToolUse deny exits 0" 0 "$code" "$out"
expect_contains "copilot deny emits permissionDecision:deny" '"permissionDecision":"deny"' "$out"
out="$(printf 'not valid json' | (cd "$repo13" && "$bin" hook preToolUse --harness copilot) 2>"$work/stderr")"; code=$?
expect_code "copilot malformed stdin fails open exit 0" 0 "$code" "$out"

# OpenCode hook (tool.execute.before deny + allow -> exit 0 JSON)
out="$(printf '{"sessionID":"oc1","cwd":"%s","tool":"bash","args":{"command":"npm install zod"}}' "$repo13" | (cd "$repo13" && "$bin" hook tool.execute.before --harness opencode) 2>"$work/stderr")"; code=$?
expect_code "opencode tool.execute.before deny exits 0" 0 "$code" "$out"
expect_contains "opencode deny emits decision:deny" '"decision":"deny"' "$out"
out="$(printf '{"sessionID":"oc1","cwd":"%s","tool":"bash","args":{"command":"pnpm add zod"}}' "$repo13" | (cd "$repo13" && "$bin" hook tool.execute.before --harness opencode) 2>"$work/stderr")"; code=$?
expect_code "opencode tool.execute.before allow exits 0" 0 "$code" "$out"
expect_contains "opencode allow emits decision:allow" '"decision":"allow"' "$out"

# Windsurf hook (pre_run_command deny -> exit 2 + stderr; allow -> exit 0)
out="$(printf '{"agent_action_name":"pre_run_command","trajectory_id":"ws1","tool_info":{"command_line":"npm install zod","cwd":"%s"}}' "$repo13" | (cd "$repo13" && "$bin" hook pre_run_command --harness windsurf) 2>"$work/stderr")"; code=$?; err="$(cat "$work/stderr")"
expect_code "windsurf pre_run_command deny exits 2" 2 "$code" "$out$err"
expect_contains "windsurf deny explains pnpm-only on stderr" "pnpm-only" "$err"
out="$(printf '{"agent_action_name":"pre_run_command","trajectory_id":"ws1","tool_info":{"command_line":"pnpm add zod","cwd":"%s"}}' "$repo13" | (cd "$repo13" && "$bin" hook pre_run_command --harness windsurf) 2>"$work/stderr")"; code=$?
expect_code "windsurf pre_run_command allow exits 0" 0 "$code" "$out"

# ratchet test --list-models (+ --json + .ratchet/models.yaml)
cat > "$repo13/.ratchet/models.yaml" <<'EOF'
aliases:
  my-codex: codex:gpt-5.4@high
drivers:
  custom-agent:
    program: sh
    args: ["-c", "exit 0"]
    hook_target: none
EOF
o="$(rt13 test --list-models)"; c=$?
expect_code "test --list-models exits 0" 0 "$c" "$o"
expect_contains "test --list-models lists built-in harnesses" "codex" "$o"
expect_contains "test --list-models lists custom alias" "my-codex" "$o"
expect_contains "test --list-models lists custom driver" "custom-agent" "$o"
o="$(cd "$repo13" && "$bin" test --list-models --json)"; c=$?
expect_code "test --list-models --json exits 0" 0 "$c" "$o"
expect_contains "test --list-models --json includes custom alias" '"name":"my-codex"' "$(printf '%s' "$o" | tr -d ' \n')"
rm -f "$repo13/.ratchet/models.yaml"

o="$(rt13 uninstall)"; c=$?
expect_code "uninstall cleans all 9 harnesses" 0 "$c" "$o"
expect_empty "9-harness repo tree is clean after uninstall" "$(cd "$repo13" && git status --porcelain)"

echo
echo "e2e: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
