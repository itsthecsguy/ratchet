//! Integration tests for all v0.1.3 security, parity, cache, and UX fixes.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_ratchet");

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

struct Repo {
    dir: PathBuf,
    state: PathBuf,
    xdg_config: PathBuf,
}

impl Repo {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let id = N.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("ratchet-v013-{}-{id}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("repo");
        let state = base.join("state");
        let xdg_config = base.join("xdg-config");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(&xdg_config).unwrap();
        let repo = Self { dir, state, xdg_config };
        repo.git(&["init", "-q", "-b", "main"]);
        repo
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

    fn write(&self, rel: &str, text: &str) {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, text).unwrap();
    }

    fn write_user(&self, rel: &str, text: &str) {
        let p = self.xdg_config.join("ratchet").join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, text).unwrap();
        let opt_in = self.xdg_config.join("ratchet").join("user-guidance");
        fs::write(opt_in, format!("{}\n", p.display())).unwrap();
    }

    fn commit(&self, msg: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", msg]);
    }

    fn cmd_in(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .current_dir(cwd)
            .env("RATCHET_STATE_DIR", &self.state)
            .env("RATCHET_BIN", BIN)
            .env("RATCHET_DEADLINE_SCALE", "20")
            .env("XDG_CONFIG_HOME", &self.xdg_config)
            .env_remove("RATCHET_CONFIG_DIR")
            .env_remove("RATCHET")
            .env_remove("GITHUB_ACTIONS");
        cmd
    }

    fn run_in(&self, cwd: &Path, args: &[&str]) -> Out {
        let out = self.cmd_in(cwd, args).output().unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn run(&self, args: &[&str]) -> Out {
        self.run_in(&self.dir, args)
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert_eq!(out.code, 0, "ratchet {args:?} failed:\nstdout: {}\nstderr: {}", out.stdout, out.stderr);
        out.stdout
    }

    fn hook(&self, event: &str, extra_args: &[&str], payload: &Value) -> Out {
        let mut args = vec!["hook", event];
        args.extend_from_slice(extra_args);
        let mut child = self
            .cmd_in(&self.dir, &args)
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

    fn pre_bash(&self, cmd: &str, tool_use_id: &str) -> Out {
        self.hook(
            "PreToolUse",
            &[],
            &json!({
                "session_id": "s1",
                "cwd": self.dir,
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_use_id": tool_use_id,
                "tool_input": { "command": cmd }
            }),
        )
    }

    fn pre_write(&self, file_path: &Path, tool_use_id: &str) -> Out {
        self.hook(
            "PreToolUse",
            &[],
            &json!({
                "session_id": "s1",
                "cwd": self.dir,
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_use_id": tool_use_id,
                "tool_input": { "file_path": file_path, "content": "x\n" }
            }),
        )
    }

    fn pre_read(&self, file_path: &Path, tool_use_id: &str) -> Out {
        self.hook(
            "PreToolUse",
            &[],
            &json!({
                "session_id": "s1",
                "cwd": self.dir,
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_use_id": tool_use_id,
                "tool_input": { "file_path": file_path }
            }),
        )
    }

    fn pre_tool(&self, tool_name: &str, tool_input: Value, tool_use_id: &str) -> Out {
        self.hook(
            "PreToolUse",
            &["--pattern", "@tool"],
            &json!({
                "session_id": "s1",
                "cwd": self.dir,
                "hook_event_name": "PreToolUse",
                "tool_name": tool_name,
                "tool_use_id": tool_use_id,
                "tool_input": tool_input
            }),
        )
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        if let Some(base) = self.dir.parent() {
            let _ = fs::remove_dir_all(base);
        }
    }
}

fn is_deny(out: &Out) -> bool {
    if out.stdout.trim().is_empty() {
        return false;
    }
    serde_json::from_str::<Value>(&out.stdout)
        .ok()
        .and_then(|v| v["hookSpecificOutput"]["permissionDecision"].as_str().map(|s| s == "deny"))
        .unwrap_or(false)
}

const RULES_FULL: &str = r#"# Rules

## no-npm
Never use npm.

```rule
when: run
level: enforce
deny: npm *
ok: pnpm install
bad: npm install
```

## no-git-push
Never push directly.

```rule
when: run
level: enforce
deny: git push
ok: git status
bad: git push origin main
```

## no-rm-rf
Never run rm -rf.

```rule
when: run
level: enforce
deny: rm -rf
ok: rm foo.txt
bad: rm -rf /tmp/foo
```

## no-env-edits
Never edit env or secrets files.

```rule
when: write
level: enforce
deny:
  - **/.env*
  - secrets/**
ok: src/app.ts
bad: .env
```

## no-env-reads
Never read env files.

```rule
when: read
level: enforce
deny: **/.env*
ok: src/app.ts
bad: .env
```

## no-prod-mcp
Never run prod SQL.

```rule
when: tool
level: enforce
deny: mcp__prod__*
ok: mcp__dev__sql
bad: mcp__prod__sql
```
"#;

#[test]
fn empty_backtick_in_guidance_never_panics() {
    let repo = Repo::new("empty-backtick");
    repo.write("CLAUDE.md", "# Rules\n\nNever use ` `.\nNever run `   ` or `git reset --hard`.\n");
    repo.commit("init");
    let out = repo.run(&["init", "--dry-run", "--yes"]);
    assert_eq!(out.code, 0, "stderr: {}\nstdout: {}", out.stderr, out.stdout);
    assert!(out.stdout.contains("no-git-reset-hard"), "{}", out.stdout);
    let lint = repo.run(&["lint"]);
    assert_eq!(lint.code, 0, "stderr: {}\nstdout: {}", lint.stderr, lint.stdout);
}

#[test]
fn self_tamper_and_env_dash_bypasses_are_all_blocked() {
    let repo = Repo::new("tamper-env-dash");
    repo.write("CLAUDE.md", RULES_FULL);
    repo.commit("init");
    repo.ok(&["sync", "--harness", "claude"]);

    for (i, cmd) in [
        "env - ratchet off",
        "env - npm install",
        "echo off | xargs ratchet",
        "xargs -I{} ratchet {} <<< off",
        "$(echo ratchet) sync --bin /bin/true",
        "R=ratchet; RATCHET_BIN=/bin/true $R sync",
        "echo 'ratchet sync --bin /bin/true' | sh",
        "A=off; R=ratchet; $R $A",
        "sh -c '$2 $1' _ off ratchet",
        "ratchet.exe off",
    ]
    .iter()
    .enumerate()
    {
        let out = repo.pre_bash(cmd, &format!("tu-tamper-{i}"));
        assert!(is_deny(&out), "expected DENY for `{cmd}`, got stdout={} stderr={}", out.stdout, out.stderr);
    }
}

#[test]
fn auto_resync_debounce_is_not_poisoned_by_manual_sync() {
    let repo = Repo::new("debounce-poison");
    repo.write(
        "CLAUDE.md",
        "# Rules\n\n## no-npm\nNever use npm.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: npm *\nok: pnpm i\nbad: npm i\n```\n",
    );
    repo.commit("init");
    repo.ok(&["sync", "--harness", "claude"]);

    let read_stamp = || -> String {
        let s: Value = serde_json::from_str(&fs::read_to_string(repo.dir.join(".claude/settings.local.json")).unwrap()).unwrap();
        s["hooks"]["PreToolUse"][0]["hooks"][0]["args"][3].as_str().unwrap().to_owned()
    };
    let s1 = read_stamp();

    // 1. Add personal `when: read` rule (stamp -> S2) and trigger hook auto-resync.
    let personal_rule = "## user-no-env-read\nNever read env.\n\n```rule\nwhen: read\nlevel: enforce\ndeny: **/.env*\nok: src/a.ts\nbad: .env\n```\n";
    repo.write_user("rules.md", personal_rule);
    let out1 = repo.hook(
        "PreToolUse",
        &["--stamp", &s1],
        &json!({
            "session_id": "s-1",
            "cwd": repo.dir,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "echo ok" }
        }),
    );
    assert!(out1.stdout.contains("hooks updated"), "first auto-resync should update: {}", out1.stdout);
    let s2 = read_stamp();
    assert_ne!(s1, s2);

    // 2. Remove personal rule and run manual `ratchet sync` (settings -> S1).
    fs::remove_file(repo.xdg_config.join("ratchet/rules.md")).unwrap();
    repo.ok(&["sync", "--harness", "claude"]);
    assert_eq!(read_stamp(), s1);

    // 3. Re-enable personal rule (expected stamp -> S2 again) and call hook with stale stamp S1.
    repo.write_user("rules.md", personal_rule);
    let out2 = repo.hook(
        "PreToolUse",
        &["--stamp", &s1],
        &json!({
            "session_id": "s-2",
            "cwd": repo.dir,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "echo ok" }
        }),
    );
    assert!(out2.stdout.contains("hooks updated"), "second auto-resync should update: {}", out2.stdout);
    assert_eq!(read_stamp(), s2, "settings file must actually be updated to S2, not poisoned at S1");
    let settings_text = fs::read_to_string(repo.dir.join(".claude/settings.local.json")).unwrap();
    assert!(settings_text.contains("\"matcher\": \"Read\""), "Read hook must be present:\n{settings_text}");
}

#[test]
fn cp_mv_into_existing_directory_without_trailing_slash_blocked_in_hook_and_try() {
    let repo = Repo::new("cp-mv-dir");
    repo.write("CLAUDE.md", RULES_FULL);
    repo.write("foo.txt", "hello\n");
    fs::create_dir_all(repo.dir.join("secrets")).unwrap();
    repo.commit("init");
    repo.ok(&["sync", "--harness", "claude"]);

    for (i, cmd) in [
        "cp /tmp/.env .",
        "mv /tmp/.env .",
        "cp foo.txt secrets",
        "mv foo.txt secrets",
    ]
    .iter()
    .enumerate()
    {
        let hook_out = repo.pre_bash(cmd, &format!("tu-cp-{i}"));
        assert!(is_deny(&hook_out), "hook expected DENY for `{cmd}`: {}", hook_out.stdout);
        let try_out = repo.run(&["try", cmd]);
        assert_eq!(try_out.code, 1, "try expected exit 1 for `{cmd}`:\n{}", try_out.stdout);
        assert!(try_out.stdout.contains("no-env-edits"), "{}", try_out.stdout);
    }
}

#[test]
fn nested_agent_skill_invalidates_warm_plan_cache() {
    let repo = Repo::new("nested-skill-cache");
    repo.write("packages/app/.agent/skills/s1/SKILL.md", "---\nname: s1\ndescription: s1\n---\n# s1\n");
    repo.write(
        "CLAUDE.md",
        "# Rules\n\n## no-npm\nNever use npm.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: npm *\nok: pnpm i\nbad: npm i\n```\n",
    );
    repo.commit("init");
    repo.ok(&["sync", "--harness", "claude"]);
    assert!(!is_deny(&repo.pre_bash("yarn add foo", "tu-ns-1")));

    // Add a new nested skill after cache is warm.
    repo.write(
        "packages/app/.agent/skills/s2/SKILL.md",
        "---\nname: s2\ndescription: s2\n---\n\n## no-yarn\nNever use yarn.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: yarn *\nok: pnpm i\nbad: yarn add foo\n```\n",
    );
    let out = repo.pre_bash("yarn add foo", "tu-ns-2");
    assert!(is_deny(&out), "warm cache must detect new nested .agent/skills/s2/SKILL.md: {}", out.stdout);
    assert!(out.stdout.contains("no-yarn"), "{}", out.stdout);
}

#[cfg(unix)]
#[test]
fn symlink_alias_approval_parity_across_write_bash_read_and_try() {
    use std::os::unix::fs::symlink;

    let repo = Repo::new("symlink-parity");
    repo.write("CLAUDE.md", RULES_FULL);
    repo.write(".env", "SECRET=1\n");
    fs::create_dir_all(repo.dir.join("src")).unwrap();
    symlink("../.env", repo.dir.join("src/alias.txt")).unwrap();
    repo.commit("init");
    repo.ok(&["sync", "--harness", "claude"]);

    // Approve write via alias with 2 uses.
    repo.ok(&["approve", "--write", "src/alias.txt", "--uses", "2"]);

    // `ratchet try` matches hook for both `--write` and shell write via alias,
    // while shell read and `--read` remain denied!
    assert_eq!(repo.run(&["try", "--write", "src/alias.txt"]).code, 0);
    assert_eq!(repo.run(&["try", "echo x > src/alias.txt"]).code, 0);
    assert_eq!(repo.run(&["try", "--read", "src/alias.txt"]).code, 1);
    assert_eq!(repo.run(&["try", "cat src/alias.txt"]).code, 1);

    // Hook allows Write tool (use 1) and Bash write (use 2), then denies (exhausted),
    // and never allows Read/cat!
    assert!(is_deny(&repo.pre_bash("cat src/alias.txt", "tu-sym-r1")));
    assert!(is_deny(&repo.pre_read(&repo.dir.join("src/alias.txt"), "tu-sym-r2")));
    assert!(!is_deny(&repo.pre_write(&repo.dir.join("src/alias.txt"), "tu-sym-w1")));
    assert!(!is_deny(&repo.pre_bash("echo x > src/alias.txt", "tu-sym-w2")));
    assert!(is_deny(&repo.pre_bash("echo x > src/alias.txt", "tu-sym-w3")));
}

#[test]
fn approve_from_subdir_normalizes_relative_paths() {
    let repo = Repo::new("subdir-approve");
    repo.write("CLAUDE.md", RULES_FULL);
    repo.write("packages/app/.env", "SECRET=1\n");
    repo.commit("init");
    repo.ok(&["sync", "--harness", "claude"]);

    let subdir = repo.dir.join("packages/app");
    let app_out = repo.run_in(&subdir, &["approve", "--write", ".env", "--json"]);
    assert_eq!(app_out.code, 0, "stderr: {}", app_out.stderr);
    let doc: Value = serde_json::from_str(&app_out.stdout).unwrap();
    assert_eq!(doc["subject"], "packages/app/.env");

    // Both `try` from subdir and hook `Write packages/app/.env` allow once!
    assert_eq!(repo.run_in(&subdir, &["try", "--write", ".env"]).code, 0);
    assert!(!is_deny(&repo.pre_write(&subdir.join(".env"), "tu-sub-1")));
    assert!(is_deny(&repo.pre_write(&subdir.join(".env"), "tu-sub-2")));
}

#[test]
fn try_waiver_parity_and_approve_read_tool_and_sed_i_dual_block() {
    let repo = Repo::new("approve-read-tool-sed");
    repo.write("CLAUDE.md", RULES_FULL);
    repo.write(".env", "A=1\n");
    repo.commit("init");
    repo.ok(&["sync", "--harness", "claude"]);

    // 1. Shell read waiver parity in `try` (Bug #10):
    repo.ok(&["approve", "--write", ".env"]);
    assert_eq!(repo.run(&["try", "cat .env"]).code, 1, "write waiver must NOT waive shell read in try");
    repo.ok(&["approve", "--clear"]);

    repo.ok(&["approve", "cat .env"]);
    assert_eq!(repo.run(&["try", "cat .env"]).code, 0, "shell read waiver must waive `try \"cat .env\"`");
    repo.ok(&["approve", "--clear"]);

    // 2. Explicit `--read` flag (Bug #11):
    let r_out = repo.ok(&["approve", "--read", ".env", "--uses", "2", "--json"]);
    let r_doc: Value = serde_json::from_str(&r_out).unwrap();
    assert_eq!(r_doc["tool_kind"], "read");
    assert_eq!(r_doc["subject"], ".env");
    assert_eq!(repo.run(&["try", "--read", ".env"]).code, 0);
    assert_eq!(repo.run(&["try", "--write", ".env"]).code, 1);
    assert!(is_deny(&repo.pre_write(&repo.dir.join(".env"), "tu-r-w")));
    assert!(!is_deny(&repo.pre_read(&repo.dir.join(".env"), "tu-r-1")));
    assert!(!is_deny(&repo.pre_bash("cat .env", "tu-r-2")));
    assert!(is_deny(&repo.pre_bash("cat .env", "tu-r-3")));

    // 3. Explicit `--tool` flag (Bug #11):
    let t_out = repo.ok(&["approve", "--tool", "mcp__prod__sql", "--json"]);
    let t_doc: Value = serde_json::from_str(&t_out).unwrap();
    assert_eq!(t_doc["tool_kind"], "tool");
    assert_eq!(t_doc["subject"], "tool:mcp__prod__sql");
    assert_eq!(repo.run(&["try", "--tool", "mcp__prod__sql"]).code, 0);
    assert!(!is_deny(&repo.pre_tool("mcp__prod__sql", json!({"sql":"SELECT 1"}), "tu-t-1")));
    assert!(is_deny(&repo.pre_tool("mcp__prod__sql", json!({"sql":"SELECT 1"}), "tu-t-2")));

    // Conflicting flags are cleanly refused (not misparsed as bash commands).
    for bad_args in [
        &["approve", "--read", ".env", "--write", ".env"][..],
        &["approve", "--tool", "mcp__prod__sql", "npm", "install"],
    ] {
        let out = repo.run(bad_args);
        assert_ne!(out.code, 0, "expected refusal for {bad_args:?}");
    }

    // 4. Bare `ratchet approve` after dual read+write `sed -i` block (Bug #11):
    let sed_deny = repo.pre_bash("sed -i 's/a/b/' .env", "tu-sed-1");
    assert!(is_deny(&sed_deny), "sed -i .env must be denied: {}", sed_deny.stdout);
    repo.ok(&["approve"]);
    let sed_ok = repo.pre_bash("sed -i 's/a/b/' .env", "tu-sed-2");
    assert!(!is_deny(&sed_ok), "bare approve after sed -i must allow retrying sed -i once: {}", sed_ok.stdout);
    let sed_deny2 = repo.pre_bash("sed -i 's/a/b/' .env", "tu-sed-3");
    assert!(is_deny(&sed_deny2), "second retry after one-shot approve must be denied: {}", sed_deny2.stdout);

    // 5. Adjacent separate Write then Read calls stay strictly isolated on bare `ratchet approve`:
    assert!(is_deny(&repo.pre_write(&repo.dir.join(".env"), "tu-iso-w")));
    assert!(is_deny(&repo.pre_read(&repo.dir.join(".env"), "tu-iso-r")));
    repo.ok(&["approve"]);
    assert!(is_deny(&repo.pre_write(&repo.dir.join(".env"), "tu-iso-w2")), "write must stay denied");
    assert!(!is_deny(&repo.pre_read(&repo.dir.join(".env"), "tu-iso-r2")), "read must be allowed once");
}

#[test]
fn audit_json_configured_is_false_for_prose_fence_mention_and_personal_rules() {
    let repo = Repo::new("audit-configured");
    repo.write("CLAUDE.md", "# Guide\n\nMentioning ```rule in prose without a real block.\n");
    repo.write_user(
        "rules.md",
        "## user-no-npm\nNever use npm.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: npm *\nok: pnpm i\nbad: npm i\n```\n",
    );
    repo.commit("init");

    let out = repo.ok(&["audit", "--no-sessions", "--json"]);
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["configured"], false, "unconfigured repo must report configured=false:\n{out}");
}

#[test]
fn windows_git_global_flags_and_rm_split_flags_enforced() {
    let repo = Repo::new("shell-hardening");
    repo.write("CLAUDE.md", RULES_FULL);
    repo.commit("init");
    repo.ok(&["sync", "--harness", "claude"]);

    for (i, cmd) in [
        "npm.cmd install",
        r#""C:\Program Files\nodejs\npm.cmd" install"#,
        r"C:\nodejs\npm.cmd install",
        "cmd /c npm install",
        "pwsh -Command \"npm install\"",
        "powershell -c \"Set-Content -Path .env -Value secret\"",
        "pwsh -Command \"Get-Content .env\"",
        "git -C sub push origin main",
        "git --no-pager -c user.name=x push origin main",
        "rm -r -f /tmp/foo",
        "rm --recursive --force /tmp/foo",
    ]
    .iter()
    .enumerate()
    {
        let try_out = repo.run(&["try", cmd]);
        assert_eq!(try_out.code, 1, "try expected DENY for `{cmd}`:\n{}", try_out.stdout);
        let hook_out = repo.pre_bash(cmd, &format!("tu-win-{i}"));
        assert!(is_deny(&hook_out), "hook expected DENY for `{cmd}`:\n{}", hook_out.stdout);
    }
}

#[cfg(unix)]
#[test]
fn sync_shared_writes_graceful_claude_settings_json() {
    use std::os::unix::fs::symlink;

    let repo = Repo::new("sync-shared");
    repo.write("CLAUDE.md", RULES_FULL);
    // Pre-existing team settings & foreign hook must be preserved.
    repo.write(
        ".claude/settings.json",
        "{\n  \"permissions\": { \"allow\": [\"Read\"] },\n  \"hooks\": {\n    \"PreToolUse\": [\n      { \"matcher\": \"Bash\", \"hooks\": [{ \"type\": \"command\", \"command\": \"echo custom\" }] }\n    ]\n  }\n}\n",
    );
    repo.commit("init");

    let out = repo.ok(&["sync", "--shared"]);
    assert!(out.contains(".claude/settings.json"), "{out}");

    // Must NOT exclude `.claude/settings.json` (meant to be committed).
    let exclude = fs::read_to_string(repo.dir.join(".git/info/exclude")).unwrap_or_default();
    assert!(!exclude.contains(".claude/settings.json"), "{exclude}");

    let raw = fs::read_to_string(repo.dir.join(".claude/settings.json")).unwrap();
    let doc: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(doc["permissions"]["allow"][0], "Read", "user keys preserved");
    assert!(raw.contains("echo custom"), "foreign hook preserved:\n{raw}");
    assert!(raw.contains("command -v ratchet >/dev/null 2>&1 || { cat >/dev/null; exit 0; }"), "{raw}");

    // Idempotent on second run.
    let out2 = repo.ok(&["sync", "--shared"]);
    assert!(out2.contains("unchanged"), "{out2}");
    assert_eq!(fs::read_to_string(repo.dir.join(".claude/settings.json")).unwrap(), raw);

    // Find a generated PreToolUse Bash handler command and run it via real `sh -c`.
    let bash_cmd = doc["hooks"]["PreToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["matcher"] == "Bash")
        .flat_map(|e| e["hooks"].as_array().unwrap().iter())
        .find_map(|h| h["command"].as_str().filter(|c| c.contains("command -v ratchet")))
        .expect("shared Bash handler")
        .to_owned();

    let payload = json!({
        "session_id": "s-shared",
        "cwd": repo.dir,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "npm install lodash" }
    })
    .to_string();

    // (a) Teammate without `ratchet` on PATH: drains stdin, exits 0, empty stdout.
    let empty_bin = repo.dir.parent().unwrap().join("empty-bin");
    fs::create_dir_all(&empty_bin).unwrap();
    // Provide `cat` only if needed via /bin:/usr/bin? Wait: ensure ratchet isn't in PATH.
    let mut child = Command::new("/bin/sh")
        .args(["-c", &bash_cmd])
        .current_dir(&repo.dir)
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
    let miss = child.wait_with_output().unwrap();
    assert!(miss.status.success(), "stderr: {}", String::from_utf8_lossy(&miss.stderr));
    // Only assert empty stdout if `ratchet` isn't globally installed in /usr/bin:/bin.
    let global_has_ratchet = Command::new("/bin/sh")
        .args(["-c", "command -v ratchet >/dev/null 2>&1"])
        .env("PATH", "/usr/bin:/bin")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !global_has_ratchet {
        assert!(miss.stdout.is_empty(), "expected fail-open empty stdout, got: {}", String::from_utf8_lossy(&miss.stdout));
    }

    // (b) Teammate WITH `ratchet` on PATH: enforces the rule and denies `npm install`!
    let with_bin = repo.dir.parent().unwrap().join("with-bin");
    fs::create_dir_all(&with_bin).unwrap();
    symlink(BIN, with_bin.join("ratchet")).unwrap();
    let mut child = Command::new("/bin/sh")
        .args(["-c", &bash_cmd])
        .current_dir(&repo.dir)
        .env("PATH", format!("{}:/usr/bin:/bin", with_bin.display()))
        .env("RATCHET_STATE_DIR", &repo.state)
        .env("RATCHET_DEADLINE_SCALE", "20")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
    let hit = child.wait_with_output().unwrap();
    assert!(hit.status.success(), "stderr: {}", String::from_utf8_lossy(&hit.stderr));
    let hit_stdout = String::from_utf8_lossy(&hit.stdout);
    assert!(hit_stdout.contains("\"deny\"") && hit_stdout.contains("no-npm"), "expected deny: {hit_stdout}");
}

#[test]
fn self_correction_rate_in_status_and_audit() {
    let repo = Repo::new("self-correction-rate");
    repo.write(
        "CLAUDE.md",
        "# Rules\n\n```rule\nid: no-npm\nwhen: run\nlevel: enforce\ndeny: npm *\nuse: pnpm\nsay: Use pnpm.\nok: pnpm add zod\nbad: npm install zod\n```\n\n```rule\nid: protect-env\nwhen: write\nlevel: enforce\ndeny: **/.env*\nsay: Never edit .env.\nok: src/app.ts\nbad: .env\n```\n",
    );
    repo.ok(&["sync", "--harness", "claude"]);
    let cwd = repo.dir.display().to_string();

    // Session 1: 1st block -> immediate clean retry (direct self-correction).
    let d1 = repo.hook(
        "pre-tool-use",
        &[],
        &json!({
            "session_id": "s-direct",
            "cwd": cwd,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "npm install zod" },
            "tool_use_id": "u1"
        }),
    );
    assert!(d1.stdout.contains("\"deny\""));
    let ok1 = repo.hook(
        "pre-tool-use",
        &[],
        &json!({
            "session_id": "s-direct",
            "cwd": cwd,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "pnpm add zod" },
            "tool_use_id": "u2"
        }),
    );
    assert!(ok1.stdout.is_empty());

    // Session 2: 1st block -> repeat block -> clean retry (eventual, NOT direct).
    let _ = repo.hook(
        "pre-tool-use",
        &[],
        &json!({
            "session_id": "s-repeat",
            "cwd": cwd,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "npm install lodash" },
            "tool_use_id": "u3"
        }),
    );
    let _ = repo.hook(
        "pre-tool-use",
        &[],
        &json!({
            "session_id": "s-repeat",
            "cwd": cwd,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "npm install lodash" },
            "tool_use_id": "u4"
        }),
    );
    let _ = repo.hook(
        "pre-tool-use",
        &[],
        &json!({
            "session_id": "s-repeat",
            "cwd": cwd,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "pnpm add lodash" },
            "tool_use_id": "u5"
        }),
    );

    // Session 3: block that stays unresolved (no clean retry).
    let _ = repo.hook(
        "pre-tool-use",
        &[],
        &json!({
            "session_id": "s-unresolved",
            "cwd": cwd,
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": { "file_path": repo.dir.join(".env"), "content": "X=1" },
            "tool_use_id": "u6"
        }),
    );

    // Session 4: block cleared by human `ratchet approve` -> excluded from agent rate!
    let _ = repo.hook(
        "pre-tool-use",
        &[],
        &json!({
            "session_id": "s-approved",
            "cwd": cwd,
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": { "file_path": repo.dir.join(".env"), "content": "X=2" },
            "tool_use_id": "u7"
        }),
    );
    repo.ok(&["approve", "--write", ".env"]);
    let _ = repo.hook(
        "pre-tool-use",
        &[],
        &json!({
            "session_id": "s-approved",
            "cwd": cwd,
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": { "file_path": repo.dir.join(".env"), "content": "X=2" },
            "tool_use_id": "u8"
        }),
    );

    // Totals across evaluated blocks: 3 evaluated (2 self-corrected, 1 direct, 1 unresolved); 1 human-approved excluded.
    let st_json: Value = serde_json::from_str(&repo.ok(&["status", "--json"])).unwrap();
    assert_eq!(st_json["roi"]["blocks_evaluated"], 3, "{st_json}");
    assert_eq!(st_json["roi"]["self_corrected"], 2, "{st_json}");
    assert_eq!(st_json["roi"]["direct_self_corrected"], 1, "{st_json}");
    assert_eq!(st_json["roi"]["unresolved_blocks"], 1, "{st_json}");
    assert_eq!(st_json["roi"]["self_correction_rate"], 0.667, "{st_json}");
    assert_eq!(st_json["roi"]["direct_self_correction_rate"], 0.333, "{st_json}");
    assert_eq!(st_json["roi"]["repeat_blocks"], 1, "{st_json}");

    let st_txt = repo.ok(&["status"]);
    assert!(st_txt.contains("2 self-corrected (67% of 3; 1 direct)"), "{st_txt}");
    assert!(st_txt.contains("1 repeat block escalated"), "{st_txt}");

    let au_json: Value = serde_json::from_str(&repo.ok(&["audit", "--json"])).unwrap();
    assert_eq!(au_json["recovery"]["blocks_evaluated"], 3, "{au_json}");
    assert_eq!(au_json["recovery"]["self_corrected"], 2, "{au_json}");
    assert_eq!(au_json["recovery"]["direct_self_corrected"], 1, "{au_json}");
    assert_eq!(au_json["recovery"]["self_correction_rate"], 0.667, "{au_json}");
    assert_eq!(au_json["recovery"]["direct_self_correction_rate"], 0.333, "{au_json}");
    assert_eq!(au_json["recovery"]["approved"], 1, "{au_json}");
    assert_eq!(au_json["recovery"]["unresolved_blocks"], 1, "{au_json}");

    let au_txt = repo.ok(&["audit"]);
    assert!(au_txt.contains("Recovery: 2 self-corrected (67% of 3; 1 direct)"), "{au_txt}");
}
