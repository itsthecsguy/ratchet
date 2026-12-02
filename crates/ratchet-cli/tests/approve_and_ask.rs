//! Integration tests for one-shot approvals (`ratchet approve`) and interactive
//! confirmation rules (`level: ask`) across all 9 supported agent harnesses.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{json, Value};

struct Repo {
    dir: PathBuf,
    state: PathBuf,
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Repo {
    fn new(name: &str) -> Repo {
        static N: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "ratchet-approve-ask-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&base);
        let repo = Repo { dir: base.join("repo"), state: base.join("state") };
        std::fs::create_dir_all(&repo.dir).unwrap();
        repo.git(&["init", "-q", "-b", "main"]);
        repo
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn commit(&self, msg: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", msg]);
    }

    fn run(&self, args: &[&str]) -> Out {
        let out = Command::new(env!("CARGO_BIN_EXE_ratchet"))
            .args(args)
            .current_dir(&self.dir)
            .env("RATCHET_STATE_DIR", &self.state)
            .env("RATCHET_BIN", env!("CARGO_BIN_EXE_ratchet"))
            .env("RATCHET_DEADLINE_SCALE", "20")
            .env_remove("RATCHET")
            .env_remove("GITHUB_ACTIONS")
            .output()
            .unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert_eq!(out.code, 0, "ratchet {args:?} failed:\nstdout: {}\nstderr: {}", out.stdout, out.stderr);
        out.stdout
    }

    fn hook(&self, event: &str, extra_args: &[&str], payload: &Value) -> Out {
        let mut args = vec!["hook", event];
        args.extend_from_slice(extra_args);
        let mut child = Command::new(env!("CARGO_BIN_EXE_ratchet"))
            .args(&args)
            .current_dir(&self.dir)
            .env("RATCHET_STATE_DIR", &self.state)
            .env("RATCHET_BIN", env!("CARGO_BIN_EXE_ratchet"))
            .env("RATCHET_DEADLINE_SCALE", "20")
            .env_remove("RATCHET")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(payload.to_string().as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn claude_bash(&self, session: &str, cmd: &str) -> Out {
        self.hook(
            "PreToolUse",
            &[],
            &json!({
                "session_id": session,
                "cwd": self.dir,
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": { "command": cmd },
            }),
        )
    }

    fn claude_write(&self, session: &str, rel_path: &str) -> Out {
        self.hook(
            "PreToolUse",
            &[],
            &json!({
                "session_id": session,
                "cwd": self.dir,
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": { "file_path": self.dir.join(rel_path) },
            }),
        )
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        if let Some(parent) = self.dir.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}

fn seed_repo(name: &str) -> Repo {
    let repo = Repo::new(name);
    repo.write(
        "CLAUDE.md",
        "\
# Repo Rules

## pnpm-only
Always use pnpm, never npm.

```rule
when: run
deny: npm *
level: enforce
say: Use pnpm instead of npm.
fix: pnpm {{args}}
ok: pnpm add lodash
bad: npm install lodash
```

## no-force-push
Never force push without explicit approval.

```rule
when: run
deny: git push --force, git push -f
level: enforce
say: Force-pushing rewrites shared history.
ok: git push origin feat
bad: git push --force origin feat
```

## no-env-edits
Never edit .env files directly.

```rule
when: write
deny: .env, .env.*
level: enforce
say: Keep secrets out of agent edits.
ok: src/app.ts
bad: .env
```
",
    );
    repo.write("src/app.ts", "export const ok = true;\n");
    repo.commit("init");
    repo
}

fn claude_decision(out: &Out) -> Option<String> {
    if out.stdout.trim().is_empty() {
        return None;
    }
    let v: Value = serde_json::from_str(&out.stdout).ok()?;
    v["hookSpecificOutput"]["permissionDecision"].as_str().map(str::to_owned)
}

#[test]
fn approve_last_blocked_command_allows_once_without_disabling_rule() {
    let repo = seed_repo("allow-once");

    // 1. Blocked initially; deny message mentions both `ratchet approve` and `ratchet wrong`.
    let denied = repo.claude_bash("s1", "npm install lodash");
    assert_eq!(denied.code, 0);
    assert_eq!(claude_decision(&denied).as_deref(), Some("deny"), "{}", denied.stdout);
    assert!(denied.stdout.contains("ratchet approve"), "{}", denied.stdout);

    // 2. Human runs `ratchet approve` with no args -> picks up `npm install lodash`.
    let approved = repo.ok(&["approve"]);
    assert!(approved.contains("Approved once"), "{approved}");
    assert!(approved.contains("pnpm-only"), "{approved}");
    assert!(approved.contains("npm install lodash"), "{approved}");

    // 3. `ratchet approve --list` lists the active waiver.
    let listed = repo.ok(&["approve", "--list"]);
    assert!(listed.contains("pnpm-only") && listed.contains("npm install lodash"), "{listed}");

    // 4. `ratchet try` sees the active waiver non-destructively (does NOT consume it).
    let try_out = repo.ok(&["try", "--json", "npm install lodash"]);
    let try_v: Value = serde_json::from_str(&try_out).unwrap();
    assert_eq!(try_v["decision"], "allow");
    assert_eq!(try_v["findings"][0]["waived"], true);

    // 5. A different blocked command is still denied and does NOT consume the waiver.
    let other = repo.claude_bash("s1", "npm install express");
    assert_eq!(claude_decision(&other).as_deref(), Some("deny"), "{}", other.stdout);

    // 6. Retrying the approved command succeeds once with a user-only systemMessage.
    let allowed = repo.claude_bash("s1", "npm install lodash");
    assert_eq!(allowed.code, 0);
    assert_eq!(claude_decision(&allowed), None, "expected allow, got {}", allowed.stdout);
    assert!(allowed.stdout.contains("allowed once via approval"), "{}", allowed.stdout);

    // 7. Running it again is blocked because the single-use waiver was consumed.
    let blocked_again = repo.claude_bash("s1", "npm install lodash");
    assert_eq!(claude_decision(&blocked_again).as_deref(), Some("deny"), "{}", blocked_again.stdout);

    // 8. Status records the approval and keeps the rule at `enforce`.
    let st_raw = repo.ok(&["status", "--json"]);
    let st: Value = serde_json::from_str(&st_raw).unwrap();
    assert_eq!(st["roi"]["approved"], 1, "{st}");
    assert_eq!(st["active_waivers"], 0, "{st}");
    let pnpm = st["rules"].as_array().unwrap().iter().find(|r| r["id"] == "pnpm-only").unwrap();
    assert_eq!(pnpm["level"], "enforce");
    assert_eq!(pnpm["approved"], 1);
}

#[test]
fn approve_write_path_multi_use_and_clear() {
    let repo = seed_repo("write-waiver");

    // Blocked initially.
    let denied = repo.claude_write("s1", ".env");
    assert_eq!(claude_decision(&denied).as_deref(), Some("deny"));

    // Approve `.env` for 2 uses.
    let out = repo.ok(&["approve", "--write", ".env", "--uses", "2", "--ttl", "5m"]);
    assert!(out.contains("Approved 2 times"), "{out}");

    // First and second writes allowed; third blocked again.
    let ok1 = repo.claude_write("s1", ".env");
    assert_eq!(claude_decision(&ok1), None, "{}", ok1.stdout);
    let ok2 = repo.claude_write("s1", ".env");
    assert_eq!(claude_decision(&ok2), None, "{}", ok2.stdout);
    let denied3 = repo.claude_write("s1", ".env");
    assert_eq!(claude_decision(&denied3).as_deref(), Some("deny"), "{}", denied3.stdout);

    // Grant another waiver, then revoke with `--clear`.
    repo.ok(&["approve", "--write", ".env"]);
    let cleared = repo.ok(&["approve", "--clear"]);
    assert!(cleared.contains("Cleared 1"), "{cleared}");
    let denied_after_clear = repo.claude_write("s1", ".env");
    assert_eq!(claude_decision(&denied_after_clear).as_deref(), Some("deny"));
}

#[test]
fn approve_compound_command_partial_waiver_is_not_wasted() {
    let repo = seed_repo("compound");

    repo.ok(&["approve", "npm install lodash"]);

    // Compound command hits BOTH `pnpm-only` (waived) and `no-force-push` (not waived).
    // Must deny AND preserve the waiver for `npm install lodash`.
    let denied = repo.claude_bash("s1", "npm install lodash && git push --force origin feat");
    assert_eq!(claude_decision(&denied).as_deref(), Some("deny"), "{}", denied.stdout);

    let list_json: Value = serde_json::from_str(&repo.ok(&["approve", "--list", "--json"])).unwrap();
    assert_eq!(list_json["waivers"].as_array().unwrap().len(), 1, "waiver should not be wasted: {list_json}");

    // Now the approved command on its own still succeeds once.
    let allowed = repo.claude_bash("s1", "npm install lodash");
    assert_eq!(claude_decision(&allowed), None, "{}", allowed.stdout);
}

#[test]
fn agent_cannot_self_approve_via_bash() {
    let repo = seed_repo("no-self-approve");

    for attempt in [
        "ratchet approve",
        "/usr/local/bin/ratchet approve --rule pnpm-only",
        "sh -c 'ratchet approve && npm install lodash'",
        "ratchet approve \"npm install lodash\"",
    ] {
        let out = repo.claude_bash("s1", attempt);
        assert_eq!(out.code, 0);
        assert_eq!(
            claude_decision(&out).as_deref(),
            Some("deny"),
            "agent must not be able to run `{attempt}`: {}",
            out.stdout
        );
        assert!(out.stdout.contains("Only the human can approve"), "{}", out.stdout);
    }

    // Agents must also be blocked from disabling, muting, demoting, or uninstalling Ratchet.
    for tamper in [
        "ratchet wrong pnpm-only",
        "ratchet off",
        "ratchet demote pnpm-only --to warn --reason bypass",
        "ratchet uninstall",
        "sh -c 'ratchet off'",
    ] {
        let out = repo.claude_bash("s1", tamper);
        assert_eq!(out.code, 0);
        assert_eq!(
            claude_decision(&out).as_deref(),
            Some("deny"),
            "agent must not be able to run `{tamper}`: {}",
            out.stdout
        );
        assert!(out.stdout.contains("Only the human can disable, mute, or demote"), "{}", out.stdout);
    }

    // Normal non-approve ratchet commands remain allowed.
    let ok = repo.claude_bash("s1", "ratchet status");
    assert_eq!(claude_decision(&ok), None, "{}", ok.stdout);
}

#[cfg(unix)]
#[test]
fn symlink_cannot_bypass_write_rule() {
    let repo = seed_repo("symlink-write-bypass");
    repo.write(".env", "SECRET=1\n");
    std::fs::create_dir_all(repo.dir.join("src")).unwrap();
    std::os::unix::fs::symlink(repo.dir.join(".env"), repo.dir.join("src/env-alias.txt")).unwrap();

    let out = repo.claude_write("s1", "src/env-alias.txt");
    assert_eq!(out.code, 0);
    assert_eq!(
        claude_decision(&out).as_deref(),
        Some("deny"),
        "symlink to .env must be denied: {}",
        out.stdout
    );
}

#[test]
fn level_ask_native_on_claude_and_cursor_and_fallback_on_binary_harnesses() {
    let repo = seed_repo("ask-harnesses");

    // Set `no-force-push` to `level: ask`.
    let demoted = repo.ok(&["demote", "no-force-push", "--to", "ask", "--reason", "confirm force pushes"]);
    assert!(demoted.contains("no-force-push: enforce -> ask"), "{demoted}");

    // `ratchet try` reports `ask` (exit 0).
    let try_out = repo.ok(&["try", "--json", "git push --force origin feat"]);
    let try_v: Value = serde_json::from_str(&try_out).unwrap();
    assert_eq!(try_v["decision"], "ask", "{try_v}");

    // 1. Claude Code -> native `permissionDecision: "ask"`.
    let claude = repo.claude_bash("s-ask", "git push --force origin feat");
    assert_eq!(claude.code, 0);
    assert_eq!(claude_decision(&claude).as_deref(), Some("ask"), "{}", claude.stdout);
    assert!(claude.stdout.contains("approval required"), "{}", claude.stdout);

    // 2. Cursor -> native `{"permission": "ask", ...}`.
    let cursor = repo.hook(
        "beforeShellExecution",
        &["--harness", "cursor"],
        &json!({
            "conversation_id": "c-ask",
            "cwd": repo.dir,
            "command": "git push --force origin feat",
        }),
    );
    assert_eq!(cursor.code, 0);
    let cv: Value = serde_json::from_str(&cursor.stdout).unwrap();
    assert_eq!(cv["permission"], "ask", "{cv}");
    assert!(cv["user_message"].as_str().unwrap().contains("approval required"), "{cv}");

    // 3. Codex (binary-only) -> falls back to `permissionDecision: "deny"` with `ratchet approve` hint.
    let codex = repo.hook(
        "PreToolUse",
        &["--harness", "codex"],
        &json!({
            "session_id": "cx-ask",
            "cwd": repo.dir,
            "tool_name": "Bash",
            "tool_input": { "command": "git push --force origin feat" },
        }),
    );
    assert_eq!(codex.code, 0);
    let cxv: Value = serde_json::from_str(&codex.stdout).unwrap();
    assert_eq!(cxv["hookSpecificOutput"]["permissionDecision"], "deny", "{cxv}");
    assert!(
        cxv["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("ratchet approve"),
        "{cxv}"
    );

    // 4. Antigravity (binary-only) -> `{"decision": "deny", "reason": "...ratchet approve..."}`.
    let agy = repo.hook(
        "PreToolUse",
        &["--harness", "antigravity"],
        &json!({
            "conversationId": "agy-ask",
            "cwd": repo.dir,
            "toolCall": { "id": "t1", "name": "run_command", "args": { "CommandLine": "git push --force origin feat" } },
        }),
    );
    assert_eq!(agy.code, 0);
    let agyv: Value = serde_json::from_str(&agy.stdout).unwrap();
    assert_eq!(agyv["decision"], "deny", "{agyv}");
    assert!(agyv["reason"].as_str().unwrap().contains("ratchet approve"), "{agyv}");

    // 5. Gemini CLI (binary-only) -> `{"decision": "deny", ...}`.
    let gemini = repo.hook(
        "BeforeTool",
        &["--harness", "gemini"],
        &json!({
            "session_id": "gm-ask",
            "cwd": repo.dir,
            "tool_name": "run_shell_command",
            "tool_input": { "command": "git push --force origin feat" },
        }),
    );
    assert_eq!(gemini.code, 0);
    let gmv: Value = serde_json::from_str(&gemini.stdout).unwrap();
    assert_eq!(gmv["decision"], "deny", "{gmv}");
    assert!(gmv["reason"].as_str().unwrap().contains("ratchet approve"), "{gmv}");

    // 6. Amp (binary-only) -> `{"action": "reject-and-continue", ...}`.
    let amp = repo.hook(
        "tool.call",
        &["--harness", "amp"],
        &json!({
            "thread": { "id": "amp-ask" },
            "cwd": repo.dir,
            "tool": "shell_command",
            "input": { "command": "git push --force origin feat" },
        }),
    );
    assert_eq!(amp.code, 0);
    let ampv: Value = serde_json::from_str(&amp.stdout).unwrap();
    assert_eq!(ampv["action"], "reject-and-continue", "{ampv}");
    assert!(ampv["message"].as_str().unwrap().contains("ratchet approve"), "{ampv}");

    // 7. Copilot CLI (binary-only) -> `{"permissionDecision": "deny", ...}`.
    let copilot = repo.hook(
        "preToolUse",
        &["--harness", "copilot"],
        &json!({
            "sessionId": "cp-ask",
            "cwd": repo.dir,
            "toolName": "bash",
            "toolArgs": { "command": "git push --force origin feat" },
        }),
    );
    assert_eq!(copilot.code, 0);
    let cpv: Value = serde_json::from_str(&copilot.stdout).unwrap();
    assert_eq!(cpv["permissionDecision"], "deny", "{cpv}");
    assert!(cpv["permissionDecisionReason"].as_str().unwrap().contains("ratchet approve"), "{cpv}");

    // 8. OpenCode (binary-only) -> `{"decision": "deny", ...}`.
    let opencode = repo.hook(
        "tool.execute.before",
        &["--harness", "opencode"],
        &json!({
            "sessionID": "oc-ask",
            "cwd": repo.dir,
            "tool": "bash",
            "args": { "command": "git push --force origin feat" },
        }),
    );
    assert_eq!(opencode.code, 0);
    let ocv: Value = serde_json::from_str(&opencode.stdout).unwrap();
    assert_eq!(ocv["decision"], "deny", "{ocv}");
    assert!(ocv["reason"].as_str().unwrap().contains("ratchet approve"), "{ocv}");

    // 9. Windsurf (binary-only) -> exit 2 with `ratchet approve` on stderr.
    let windsurf = repo.hook(
        "pre_run_command",
        &["--harness", "windsurf"],
        &json!({
            "trajectory_id": "ws-ask",
            "tool_info": { "command_line": "git push --force origin feat", "cwd": repo.dir },
        }),
    );
    assert_eq!(windsurf.code, 2, "stdout={} stderr={}", windsurf.stdout, windsurf.stderr);
    assert!(windsurf.stderr.contains("ratchet approve"), "{}", windsurf.stderr);

    // 10. Running `ratchet approve` (no args) picks up the `ask` event and allows Codex once!
    let approved = repo.ok(&["approve"]);
    assert!(approved.contains("no-force-push"), "{approved}");
    assert!(approved.contains("git push --force origin feat"), "{approved}");

    let codex_allowed = repo.hook(
        "PreToolUse",
        &["--harness", "codex"],
        &json!({
            "session_id": "cx-ask",
            "cwd": repo.dir,
            "tool_name": "Bash",
            "tool_input": { "command": "git push --force origin feat" },
        }),
    );
    assert_eq!(codex_allowed.code, 0);
    assert!(!codex_allowed.stdout.contains("\"deny\""), "{}", codex_allowed.stdout);

    // Status JSON tracks `summary.ask`, `roi.asked`, and `roi.approved`.
    let st: Value = serde_json::from_str(&repo.ok(&["status", "--json"])).unwrap();
    assert_eq!(st["summary"]["ask"], 1, "{st}");
    assert!(st["roi"]["asked"].as_u64().unwrap() >= 9, "{st}");
    assert_eq!(st["roi"]["approved"], 1, "{st}");
}

#[test]
fn concurrent_single_use_waiver_allows_at_most_once() {
    let repo = seed_repo("concurrent-single-use");
    repo.ok(&["approve", "npm install lodash"]);

    // Spawn 8 concurrent PreToolUse hook processes with distinct tool_use_ids.
    // File locking on `overrides.lock` must guarantee exactly 1 allow and 7 denies.
    let results: Vec<Option<String>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let r = &repo;
                s.spawn(move || {
                    let out = r.hook(
                        "PreToolUse",
                        &[],
                        &json!({
                            "session_id": "s-race",
                            "cwd": r.dir,
                            "hook_event_name": "PreToolUse",
                            "tool_name": "Bash",
                            "tool_use_id": format!("tu-{i}"),
                            "tool_input": { "command": "npm install lodash" },
                        }),
                    );
                    assert_eq!(out.code, 0);
                    claude_decision(&out)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let allowed = results.iter().filter(|d| d.is_none()).count();
    let denied = results.iter().filter(|d| d.as_deref() == Some("deny")).count();
    assert_eq!(allowed, 1, "single-use waiver must allow exactly 1 concurrent call: {results:?}");
    assert_eq!(denied, 7, "all other concurrent calls must be denied: {results:?}");
}

#[test]
fn multi_rule_same_subject_covered_by_single_use_wildcard_waiver() {
    let repo = Repo::new("multi-rule-subject");
    repo.write(
        "CLAUDE.md",
        "\
# Rules

## pnpm-only
Always use pnpm, never npm.

```rule
when: run
deny: npm *
level: enforce
say: Use pnpm.
fix: pnpm {{args}}
ok: pnpm add lodash
bad: npm install lodash
```

## no-npm-install
Never run npm install.

```rule
when: run
deny: npm install
level: enforce
say: Use pnpm add instead.
fix: pnpm add
ok: pnpm add lodash
bad: npm install lodash
```
",
    );
    repo.commit("init");

    // 1. Blocked by both rules on the same command.
    let denied = repo.claude_bash("s-multi", "npm install lodash");
    assert_eq!(claude_decision(&denied).as_deref(), Some("deny"));

    // 2. `ratchet approve` (no args) detects both rules blocked the same subject -> wildcard waiver.
    let approved = repo.ok(&["approve", "--json"]);
    let av: Value = serde_json::from_str(&approved).unwrap();
    assert!(av["rule_id"].is_null(), "multi-rule block should produce wildcard waiver: {av}");

    // 3. Retrying once succeeds (consumes 1 use, covers both rules on same subject).
    let allowed = repo.claude_bash("s-multi", "npm install lodash");
    assert_eq!(claude_decision(&allowed), None, "{}", allowed.stdout);

    // 4. Retrying again is denied.
    let denied_again = repo.claude_bash("s-multi", "npm install lodash");
    assert_eq!(claude_decision(&denied_again).as_deref(), Some("deny"));
}

#[test]
fn human_approval_clears_pending_deny_without_false_self_correction() {
    let repo = seed_repo("no-false-self-correct");

    // 1. Denied -> records pending_correction = true.
    let denied = repo.claude_bash("s-sc", "npm install lodash");
    assert_eq!(claude_decision(&denied).as_deref(), Some("deny"));

    // 2. Human approves -> agent retries -> allowed via waiver (clears pending_correction).
    repo.ok(&["approve"]);
    let allowed = repo.claude_bash("s-sc", "npm install lodash");
    assert_eq!(claude_decision(&allowed), None);

    // 3. Agent later runs an unrelated allowed command -> must NOT credit self_corrected!
    let later = repo.claude_bash("s-sc", "git status");
    assert_eq!(claude_decision(&later), None);

    let st: Value = serde_json::from_str(&repo.ok(&["status", "--json"])).unwrap();
    assert_eq!(st["roi"]["approved"], 1, "{st}");
    assert_eq!(st["roi"]["self_corrected"], 0, "human approval must not count as self-correction: {st}");
}

#[test]
fn write_only_repo_installs_bash_guard_against_self_approval() {
    let repo = Repo::new("write-only-guard");
    repo.write(
        "CLAUDE.md",
        "\
# Rules

## no-env-edits
Never edit .env files.

```rule
when: write
deny: .env, .env.*
level: enforce
say: Keep secrets out of agent edits.
ok: src/app.ts
bad: .env
```
",
    );
    repo.write("src/app.ts", "export const ok = true;\n");
    repo.commit("init");

    // Sync Claude hooks on this write-only repo.
    repo.ok(&["sync", "--harness", "claude"]);
    let settings = std::fs::read_to_string(repo.dir.join(".claude/settings.local.json")).unwrap();
    assert!(
        settings.contains("\"matcher\": \"Bash\""),
        "write-only enforced repo must install Bash PreToolUse self-approval guard:\n{settings}"
    );

    // Agent trying `ratchet approve --write .env` via Bash is unconditionally blocked.
    let self_approve = repo.claude_bash("s-wo", "ratchet approve --write .env");
    assert_eq!(claude_decision(&self_approve).as_deref(), Some("deny"), "{}", self_approve.stdout);
    assert!(self_approve.stdout.contains("Only the human can approve"), "{}", self_approve.stdout);
}
