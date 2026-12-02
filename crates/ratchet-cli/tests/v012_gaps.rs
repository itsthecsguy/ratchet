//! End-to-end binary tests for v0.1.2 gaps 1–6:
//! - Gap 1: Shell write-target enforcement (`>`, `tee`, `sed -i`, `cp`/`mv`, etc.)
//! - Gap 2: Opt-in `on_opaque: allow|ask|deny` and `fail_closed: true`
//! - Gap 3 & 4: `ratchet lint` frontmatter (`E006`), dead globs (`W108`), stale symbols/env vars (`W103`)
//! - Gap 5: `when: read` and `when: tool` (plus `ratchet try --read` / `--tool --args`)
//! - Gap 6: Pre-write content scanning (`pattern:` on `when: write`) and `check: { command: ... }`
//!   in `ratchet check` (worktree, `--staged`, `--ci`) and `Stop`.
#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_ratchet");

struct Repo {
    top: PathBuf,
    dir: PathBuf,
    state: PathBuf,
}

impl Repo {
    fn new(name: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let top = std::env::temp_dir().join(format!(
            "ratchet-v012-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&top);
        let dir = top.join("repo");
        let state = top.join("state");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&state).unwrap();
        let repo = Self { top, dir, state };
        repo.git(&["init", "-q", "-b", "main"]);
        repo
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(&self.dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn write(&self, rel: &str, text: &str) {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, text).unwrap();
    }

    fn commit_all(&self, msg: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", msg]);
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .current_dir(&self.dir)
            .args(args)
            .env("RATCHET_STATE_DIR", &self.state)
            .env("RATCHET_DEADLINE_SCALE", "20")
            .output()
            .unwrap()
    }

    fn hook(&self, event: &str, extra_args: &[&str], stdin_json: &str) -> Output {
        let mut child = Command::new(BIN)
            .current_dir(&self.dir)
            .arg("hook")
            .arg(event)
            .args(extra_args)
            .env("RATCHET_STATE_DIR", &self.state)
            .env("RATCHET_DEADLINE_SCALE", "20")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_json.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.top);
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn try_covers_shell_writes_opaque_read_tool_and_write_content() {
    let repo = Repo::new("try-all");
    repo.write(
        "CLAUDE.md",
        "\
# Rules

## protect-env
Never edit .env files.

```rule
when: write
level: enforce
deny: .env, **/.env*
except: **/.env.example
say: Do not edit {{file}}.
ok: .env.example
bad: .env
```

## strict-npm
Never use npm.

```rule
when: run
level: enforce
on_opaque: ask
deny: npm *
say: Use pnpm.
ok: pnpm i
bad: npm i
```

## no-secret-reads
Never read secrets.

```rule
when: read
level: enforce
deny: .env, secrets/**
except: **/.env.example
say: Never read {{file}}.
ok: src/main.rs
bad: .env
```

## no-prod-mcp
Never run destructive prod MCP SQL.

```rule
when: tool
level: ask
deny: mcp__prod__*
pattern: DROP\\s+TABLE
say: Destructive prod tool {{tool}} requires confirmation.
ok: mcp__dev__sql {\"sql\":\"DROP TABLE x\"}
bad: mcp__prod__sql {\"sql\":\"DROP TABLE users\"}
```

## no-aws-keys
Never write AWS keys into source files.

```rule
when: write
level: enforce
deny: src/**
pattern: AKIA[0-9A-Z]{16}
say: Possible AWS key in {{file}}:{{line}}.
ok: docs/readme.md
bad: src/config.ts
```
",
    );
    repo.write("src/config.ts", "export const ok = true;\n");
    repo.commit_all("init");

    // `ratchet test` evaluates inline fixtures for when: read and when: tool too.
    let test_out = repo.run(&["test"]);
    assert_eq!(test_out.status.code(), Some(0), "test failed:\n{}\n{}", stdout(&test_out), stderr(&test_out));

    // Gap 1: Bash redirect & tee into protected .env via `ratchet try`.
    let out = repo.run(&["try", "--json", "echo SECRET=1 > .env"]);
    assert_eq!(out.status.code(), Some(1), "stdout: {}\nstderr: {}", stdout(&out), stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["mode"], "command");
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["findings"][0]["rule_id"], "protect-env");

    let out_tee = repo.run(&["try", "echo x | tee .env"]);
    assert_eq!(out_tee.status.code(), Some(1), "{}", stdout(&out_tee));
    assert!(stdout(&out_tee).contains("protect-env"), "{}", stdout(&out_tee));

    let out_example = repo.run(&["try", "echo FOO=bar > .env.example"]);
    assert_eq!(out_example.status.code(), Some(0), "{}", stdout(&out_example));
    assert!(stdout(&out_example).starts_with("allow"), "{}", stdout(&out_example));

    // Gap 2: Opaque Bash command under `on_opaque: ask` -> decision "ask" (exit 0).
    let out_opaque = repo.run(&["try", "--json", "$DYNAMIC_CMD arg"]);
    assert_eq!(out_opaque.status.code(), Some(0), "{}", stdout(&out_opaque));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out_opaque)).unwrap();
    assert_eq!(v["decision"], "ask");
    assert_eq!(v["findings"][0]["rule_id"], "opaque-command");

    // Gap 5: `--read` matches `when: read` rules.
    let out_read_hit = repo.run(&["try", "--read", ".env", "--json"]);
    assert_eq!(out_read_hit.status.code(), Some(1), "{}", stdout(&out_read_hit));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out_read_hit)).unwrap();
    assert_eq!(v["mode"], "read");
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["findings"][0]["rule_id"], "no-secret-reads");

    let out_read_ok = repo.run(&["try", "--read", ".env.example"]);
    assert_eq!(out_read_ok.status.code(), Some(0), "{}", stdout(&out_read_ok));
    assert!(stdout(&out_read_ok).contains("file not read"), "{}", stdout(&out_read_ok));

    // Gap 5: `--tool` + `--args` matches `when: tool` rules.
    let out_tool_hit = repo.run(&[
        "try",
        "--tool",
        "mcp__prod__sql",
        "--args",
        r#"{"sql":"DROP TABLE users"}"#,
        "--json",
    ]);
    assert_eq!(out_tool_hit.status.code(), Some(0), "{}", stdout(&out_tool_hit));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out_tool_hit)).unwrap();
    assert_eq!(v["mode"], "tool");
    assert_eq!(v["decision"], "ask");
    assert_eq!(v["findings"][0]["rule_id"], "no-prod-mcp");

    let out_tool_safe = repo.run(&[
        "try",
        "--tool",
        "mcp__prod__sql",
        "--args",
        r#"{"sql":"SELECT 1"}"#,
    ]);
    assert_eq!(out_tool_safe.status.code(), Some(0), "{}", stdout(&out_tool_safe));
    assert!(stdout(&out_tool_safe).contains("allow") && stdout(&out_tool_safe).contains("tool not invoked"));

    // Gap 6: `--write` without `--content` does not false-positive on `content_pattern` rules,
    // while `--write` with `--content` catches the secret.
    let out_write_no_content = repo.run(&["try", "--write", "src/config.ts"]);
    assert_eq!(out_write_no_content.status.code(), Some(0), "{}", stdout(&out_write_no_content));

    let out_write_secret = repo.run(&[
        "try",
        "--write",
        "src/config.ts",
        "--content",
        "const key = 'AKIAIOSFODNN7EXAMPLE';",
        "--json",
    ]);
    assert_eq!(out_write_secret.status.code(), Some(1), "{}", stdout(&out_write_secret));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out_write_secret)).unwrap();
    assert_eq!(v["mode"], "write");
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["findings"][0]["rule_id"], "no-aws-keys");
}

#[test]
fn check_executes_artifact_command_checks_in_worktree_staged_and_ci() {
    let repo = Repo::new("check-cmd");
    repo.write(
        "CLAUDE.md",
        "\
# Rules

## ts-lint-cmd
Custom linter must pass when src files change.

```rule
when: commit
level: enforce
in: src/**/*.ts
command: sh -c 'grep -q FORBIDDEN src/app.ts && echo \"found FORBIDDEN token\" >&2 && exit 7 || exit 0'
timeout: 10
say: Custom linter failed.
```
",
    );
    repo.write("src/app.ts", "export const ok = 1;\n");
    repo.write("docs/notes.md", "hello\n");
    repo.commit_all("base");

    // 1. Out-of-scope change (docs/notes.md only) -> command check skipped, clean.
    repo.write("docs/notes.md", "updated\n");
    let out = repo.run(&["check", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["summary"]["enforce"], 0);

    // 2. In-scope violation in worktree -> command check runs and reports rule_id, exit code, and snippet.
    repo.write("src/app.ts", "export const bad = 'FORBIDDEN';\n");
    let out_wt = repo.run(&["check"]);
    assert_eq!(out_wt.status.code(), Some(1), "{}", stdout(&out_wt));
    let wt_text = stdout(&out_wt);
    assert!(
        wt_text.contains("ts-lint-cmd") && wt_text.contains("exit 7") && wt_text.contains("found FORBIDDEN token"),
        "{wt_text}"
    );

    let out_wt_json = repo.run(&["check", "--json"]);
    assert_eq!(out_wt_json.status.code(), Some(1), "{}", stdout(&out_wt_json));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out_wt_json)).unwrap();
    assert_eq!(v["summary"]["enforce"], 1);
    assert_eq!(v["findings"][0]["rule_id"], "ts-lint-cmd");
    assert!(v["findings"][0]["message"].as_str().unwrap().contains("exit 7"));
    assert!(v["findings"][0]["message"].as_str().unwrap().contains("found FORBIDDEN token"));

    // 3. Staged mode (`ratchet check --staged`).
    repo.git(&["add", "src/app.ts"]);
    let out_staged = repo.run(&["check", "--staged", "--json"]);
    assert_eq!(out_staged.status.code(), Some(1), "{}", stdout(&out_staged));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out_staged)).unwrap();
    assert_eq!(v["mode"], "staged");
    assert_eq!(v["summary"]["enforce"], 1);
    assert_eq!(v["findings"][0]["rule_id"], "ts-lint-cmd");

    // 4. CI mode (`ratchet check --ci --base HEAD~1`).
    repo.commit_all("introduce forbidden token");
    let out_ci = repo.run(&["check", "--ci", "--base", "HEAD~1", "--json"]);
    assert_eq!(out_ci.status.code(), Some(1), "{}", stdout(&out_ci));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out_ci)).unwrap();
    assert_eq!(v["mode"], "ci");
    assert_eq!(v["summary"]["enforce"], 1);
    assert_eq!(v["findings"][0]["rule_id"], "ts-lint-cmd");

    // 5. Fix the file and re-commit -> CI passes cleanly.
    repo.write("src/app.ts", "export const ok = 2;\n");
    repo.commit_all("fix forbidden token");
    let out_ci_ok = repo.run(&["check", "--ci", "--base", "HEAD~2", "--json"]);
    assert_eq!(out_ci_ok.status.code(), Some(0), "{}\n{}", stdout(&out_ci_ok), stderr(&out_ci_ok));
}

#[test]
fn check_command_enforces_timeout() {
    let repo = Repo::new("check-timeout");
    repo.write(
        "CLAUDE.md",
        "\
# Rules

## slow-cmd
Must finish quickly.

```rule
when: commit
level: enforce
command: sleep 4; echo done
timeout: 1
say: Check must stay fast.
```
",
    );
    repo.commit_all("base");

    let started = std::time::Instant::now();
    let out = repo.run(&["check", "--json"]);
    let elapsed = started.elapsed();
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "timeout hung waiting for forked child: elapsed={elapsed:?}"
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["findings"][0]["rule_id"], "slow-cmd");
    assert!(
        v["findings"][0]["message"].as_str().unwrap().contains("timed out after 1s"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn pre_tool_use_and_approve_cover_shell_writes_opaque_read_tool_and_write_content() {
    let repo = Repo::new("hook-e2e");
    repo.write(
        "CLAUDE.md",
        "\
# Rules

## protect-env
Never edit .env files.

```rule
when: write
level: enforce
deny: .env, **/.env*
except: **/.env.example
say: Do not edit {{file}}.
ok: .env.example
bad: .env
```

## strict-npm
Never use npm.

```rule
when: run
level: enforce
on_opaque: deny
deny: npm *
say: Use pnpm.
ok: pnpm i
bad: npm i
```

## no-secret-reads
Never read .env files.

```rule
when: read
level: enforce
deny: .env, secrets/**
say: Never read {{file}}.
ok: src/main.rs
bad: .env
```

## no-prod-mcp
Never run destructive prod MCP SQL.

```rule
when: tool
level: enforce
deny: mcp__prod__*
pattern: DROP\\s+TABLE
say: Blocked destructive prod tool {{tool}}.
ok: mcp__dev__sql {\"sql\":\"DROP TABLE x\"}
bad: mcp__prod__sql {\"sql\":\"DROP TABLE users\"}
```

## no-aws-keys
Never write AWS keys into source files.

```rule
when: write
level: enforce
deny: src/**
pattern: AKIA[0-9A-Z]{16}
say: Possible AWS key in {{file}}:{{line}}.
ok: docs/readme.md
bad: src/config.ts
```
",
    );
    repo.write("src/config.ts", "export const ok = true;\n");
    repo.commit_all("init");

    let cwd = repo.path().display().to_string();

    // Gap 1: PreToolUse Bash redirect into .env is denied, then approved via `ratchet approve`.
    let bash_write = serde_json::json!({
        "session_id": "s1",
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_use_id": "tu-1",
        "tool_input": { "command": "echo SECRET=1 > .env" }
    })
    .to_string();
    let out = repo.hook("PreToolUse", &[], &bash_write);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let resp: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("protect-env"));

    // One-shot approve via `ratchet approve --write .env` allows the shell write once (and shows waived in `try`).
    let app = repo.run(&["approve", "--write", ".env"]);
    assert_eq!(app.status.code(), Some(0), "{}\n{}", stdout(&app), stderr(&app));
    let try_waived = repo.run(&["try", "--json", "echo SECRET=1 > .env"]);
    assert_eq!(try_waived.status.code(), Some(0), "{}", stdout(&try_waived));
    let tv: serde_json::Value = serde_json::from_str(&stdout(&try_waived)).unwrap();
    assert_eq!(tv["decision"], "allow");
    assert_eq!(tv["findings"][0]["waived"], true);

    let out_allowed = repo.hook("PreToolUse", &[], &bash_write);
    assert_eq!(out_allowed.status.code(), Some(0));
    let allowed_out = stdout(&out_allowed);
    assert!(
        allowed_out.contains("allowed once via approval") && !allowed_out.contains("\"deny\""),
        "expected waiver allow: {allowed_out}"
    );

    // Gap 2: Opaque command denied under `on_opaque: deny`, then approved with `ratchet approve` (no args).
    let opaque_call = serde_json::json!({
        "session_id": "s1",
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_use_id": "tu-2",
        "tool_input": { "command": "$DYNAMIC_CMD arg" }
    })
    .to_string();
    let out_op = repo.hook("PreToolUse", &[], &opaque_call);
    assert_eq!(out_op.status.code(), Some(0));
    let resp: serde_json::Value = serde_json::from_str(&stdout(&out_op)).unwrap();
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("opaque-command"));

    let app_op = repo.run(&["approve"]);
    assert_eq!(app_op.status.code(), Some(0), "{}\n{}", stdout(&app_op), stderr(&app_op));
    let out_op_ok = repo.hook("PreToolUse", &[], &opaque_call);
    let op_ok_out = stdout(&out_op_ok);
    assert!(
        op_ok_out.contains("allowed once via approval") && !op_ok_out.contains("\"deny\""),
        "expected opaque allow after approve: {op_ok_out}"
    );

    // Gap 5: `when: read` blocks `Read` of `.env`, and `ratchet approve` allows it once.
    let read_call = serde_json::json!({
        "session_id": "s1",
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_use_id": "tu-3",
        "tool_input": { "file_path": format!("{cwd}/.env") }
    })
    .to_string();
    let out_read = repo.hook("PreToolUse", &[], &read_call);
    let resp: serde_json::Value = serde_json::from_str(&stdout(&out_read)).unwrap();
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("no-secret-reads"));

    assert_eq!(repo.run(&["approve"]).status.code(), Some(0));
    let out_read_ok = repo.hook("PreToolUse", &[], &read_call);
    let read_ok_out = stdout(&out_read_ok);
    assert!(
        read_ok_out.contains("allowed once via approval") && !read_ok_out.contains("\"deny\""),
        "expected read allow after approve: {read_ok_out}"
    );

    // Gap 5: `when: tool` blocks destructive MCP tool call, allows benign args, and respects `ratchet approve`.
    let tool_bad = serde_json::json!({
        "session_id": "s1",
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__prod__sql",
        "tool_use_id": "tu-4",
        "tool_input": { "sql": "DROP TABLE users" }
    })
    .to_string();
    let out_tool = repo.hook("PreToolUse", &["--pattern", "@tool"], &tool_bad);
    let resp: serde_json::Value = serde_json::from_str(&stdout(&out_tool)).unwrap();
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("no-prod-mcp"));

    assert_eq!(repo.run(&["approve"]).status.code(), Some(0));
    let out_tool_ok = repo.hook("PreToolUse", &["--pattern", "@tool"], &tool_bad);
    let tool_ok_out = stdout(&out_tool_ok);
    assert!(
        tool_ok_out.contains("allowed once via approval") && !tool_ok_out.contains("\"deny\""),
        "expected tool allow after approve: {tool_ok_out}"
    );

    // Gap 6: Pre-write content scan blocks AWS key in Write content, allows clean content.
    let write_bad = serde_json::json!({
        "session_id": "s1",
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_use_id": "tu-5",
        "tool_input": {
            "file_path": format!("{cwd}/src/config.ts"),
            "content": "export const key = 'AKIAIOSFODNN7EXAMPLE';\n"
        }
    })
    .to_string();
    let out_wc = repo.hook("PreToolUse", &[], &write_bad);
    let resp: serde_json::Value = serde_json::from_str(&stdout(&out_wc)).unwrap();
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("no-aws-keys"));

    let write_clean = serde_json::json!({
        "session_id": "s1",
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_use_id": "tu-6",
        "tool_input": {
            "file_path": format!("{cwd}/src/config.ts"),
            "content": "export const ok = true;\n"
        }
    })
    .to_string();
    let out_wc_ok = repo.hook("PreToolUse", &[], &write_clean);
    assert!(stdout(&out_wc_ok).trim().is_empty(), "expected clean write allow: {}", stdout(&out_wc_ok));
}

#[test]
fn fail_closed_denies_corrupt_payload_while_default_stays_fail_open() {
    // 1. Default repo (fail_closed omitted -> false): corrupt PreToolUse payload fails OPEN.
    let open_repo = Repo::new("fail-open");
    open_repo.write(
        "CLAUDE.md",
        "## pnpm-only\nNever use npm.\n```rule\nwhen: run\nlevel: enforce\ndeny: npm *\nok: pnpm i\nbad: npm i\n```\n",
    );
    open_repo.commit_all("init");
    let out_open = open_repo.hook("PreToolUse", &[], "{not valid json");
    assert_eq!(out_open.status.code(), Some(0));
    assert!(stdout(&out_open).trim().is_empty(), "default must fail open: {}", stdout(&out_open));

    // 2. Opt-in `fail_closed: true`: corrupt PreToolUse payload fails CLOSED (denies).
    let closed_repo = Repo::new("fail-closed");
    closed_repo.write(
        "CLAUDE.md",
        "## pnpm-only\nNever use npm.\n```rule\nwhen: run\nlevel: enforce\nfail_closed: true\ndeny: npm *\nok: pnpm i\nbad: npm i\n```\n",
    );
    closed_repo.commit_all("init");
    let out_closed = closed_repo.hook("PreToolUse", &[], "{not valid json");
    assert_eq!(out_closed.status.code(), Some(0));
    let resp: serde_json::Value = serde_json::from_str(&stdout(&out_closed)).unwrap();
    assert_eq!(resp["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(resp["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .to_ascii_lowercase()
        .contains("fail-closed"));
}

#[test]
fn stop_hook_runs_artifact_command_checks_end_to_end() {
    let repo = Repo::new("stop-cmd");
    repo.write(
        "CLAUDE.md",
        "\
# Rules

## stop-lint
Linter must pass on finish.

```rule
when: finish
level: enforce
after: src/**/*.ts
command: sh -c 'grep -q BAD_CODE src/a.ts && echo \"BAD_CODE detected\" >&2 && exit 3 || exit 0'
timeout: 5
say: Stop linter failed.
```
",
    );
    repo.write("src/a.ts", "export const x = 1;\n");
    repo.commit_all("base");

    // Mutate in-scope file so Stop runs the command check.
    repo.write("src/a.ts", "export const x = 'BAD_CODE';\n");
    let stop_payload = serde_json::json!({
        "session_id": "s-stop",
        "cwd": repo.path().display().to_string(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    })
    .to_string();

    let out_block = repo.hook("Stop", &[], &stop_payload);
    assert_eq!(out_block.status.code(), Some(2), "stdout: {}\nstderr: {}", stdout(&out_block), stderr(&out_block));
    let err = stderr(&out_block);
    assert!(err.contains("stop-lint") && err.contains("BAD_CODE detected"), "{err}");

    // Fix the file -> Stop exits 0 cleanly.
    repo.write("src/a.ts", "export const x = 2;\n");
    let out_ok = repo.hook("Stop", &[], &stop_payload);
    assert_eq!(out_ok.status.code(), Some(0), "stdout: {}\nstderr: {}", stdout(&out_ok), stderr(&out_ok));
}

