//! Integration tests for v3 seamless UX features:
//! - 4-harness support (`claude`, `antigravity`, `codex`, `cursor`, `all`, comma-separated)
//!   across `init`, `sync`, `status`, `doctor --fix --json`, `off`, `on`, `uninstall`, and hooks.
//! - `ratchet setup [--inline] [--git-hook] [--ci] [--harness ...] [--yes] [--dry-run]`.
//! - `ratchet lint --fix --rules [--dry-run] [--json]`.
//! - `ratchet propose --stdin | --file [--inline] [--dry-run] [--no-hooks]`.
//! - `ratchet try [--write <PATH>] [--json] [COMMAND...]`.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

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
            "ratchet-v3-{name}-{}-{}",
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

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.dir.join(rel)).unwrap()
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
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

    fn run_stdin(&self, args: &[&str], stdin_data: &str) -> Out {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ratchet"))
            .args(args)
            .current_dir(&self.dir)
            .env("RATCHET_STATE_DIR", &self.state)
            .env("RATCHET_BIN", env!("CARGO_BIN_EXE_ratchet"))
            .env("RATCHET_DEADLINE_SCALE", "20")
            .env_remove("RATCHET")
            .env_remove("GITHUB_ACTIONS")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin_data.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert_eq!(out.code, 0, "ratchet {args:?}\nstdout: {}\nstderr: {}", out.stdout, out.stderr);
        out.stdout
    }

    fn state_subdir(&self) -> PathBuf {
        std::fs::read_dir(&self.state).unwrap().flatten().next().unwrap().path()
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        if let Some(base) = self.dir.parent() {
            let _ = std::fs::remove_dir_all(base);
        }
    }
}

#[test]
fn codex_and_cursor_full_lifecycle_and_hooks() {
    let repo = Repo::new("codex-cursor");
    std::fs::create_dir_all(repo.dir.join(".codex")).unwrap();
    repo.write(".cursorrules", "Always use pnpm. Never run npm.\nNever commit with --no-verify.\n");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.write("package.json", r#"{"name":"demo","scripts":{"test":"vitest run"}}"#);
    repo.commit("init");

    // 1. Auto-detects Codex (.codex/) and Cursor (.cursorrules) without littering .claude/ or .agents/.
    let init_out = repo.ok(&["init", "--yes"]);
    assert!(init_out.contains("codex (.codex/)"), "{init_out}");
    assert!(init_out.contains("cursor (.cursorrules)"), "{init_out}");
    assert!(
        init_out.contains("Note: in Codex CLI, approve repo hooks via /hooks on first run."),
        "{init_out}"
    );
    assert!(repo.dir.join(".codex/hooks.json").is_file());
    assert!(repo.dir.join(".cursor/hooks.json").is_file());
    assert!(!repo.dir.join(".claude").exists(), "should not litter .claude/");
    assert!(!repo.dir.join(".agents").exists(), "should not litter .agents/");

    // Local exclude lines added for created hook files.
    let exclude = repo.read(".git/info/exclude");
    assert!(exclude.contains(".codex/hooks.json"), "{exclude}");
    assert!(exclude.contains(".cursor/hooks.json"), "{exclude}");

    // 2. Default is enforce; downgrade no-verify to warn and verify both harnesses re-sync and doctor is clean.
    repo.ok(&["demote", "no-verify", "--to", "warn", "--reason", "exercise warn hook"]);
    let status = repo.ok(&["status"]);
    assert!(status.contains("codex hooks: in sync"), "{status}");
    assert!(status.contains("cursor hooks: in sync"), "{status}");
    assert!(!status.contains("hooks: not installed"), "claude should not be required:\n{status}");

    let doc = repo.ok(&["doctor"]);
    assert!(doc.contains("codex hooks in sync"), "{doc}");
    assert!(doc.contains("cursor hooks in sync"), "{doc}");

    // 3. Codex hook deny (exit 0 + hookSpecificOutput.permissionDecision: deny) and warn (exit 0 + systemMessage).
    let codex_deny = repo.run_stdin(
        &["hook", "PreToolUse", "--harness", "codex"],
        &serde_json::json!({
            "session_id": "cx1",
            "cwd": repo.dir,
            "tool_name": "Bash",
            "tool_input": { "command": "npm install zod" },
        })
        .to_string(),
    );
    assert_eq!(codex_deny.code, 0, "stdout: {}\nstderr: {}", codex_deny.stdout, codex_deny.stderr);
    let cx_val: serde_json::Value = serde_json::from_str(&codex_deny.stdout).unwrap();
    assert_eq!(cx_val["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(
        cx_val["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("pnpm-only")
    );

    let codex_warn = repo.run_stdin(
        &["hook", "PreToolUse", "--harness", "codex"],
        &serde_json::json!({
            "session_id": "cx1",
            "cwd": repo.dir,
            "tool_name": "Bash",
            "tool_input": { "command": "git commit --no-verify -m wip" },
        })
        .to_string(),
    );
    assert_eq!(codex_warn.code, 0, "stdout: {}\nstderr: {}", codex_warn.stdout, codex_warn.stderr);
    let cx_warn_val: serde_json::Value = serde_json::from_str(&codex_warn.stdout).unwrap();
    assert!(cx_warn_val["systemMessage"].as_str().unwrap().contains("no-verify"));

    // 4. Cursor hook deny (exit 0 + permission: deny) and warn (exit 0 + permission: allow + user_message).
    let cursor_deny = repo.run_stdin(
        &["hook", "beforeShellExecution", "--harness", "cursor"],
        &serde_json::json!({
            "conversation_id": "cu1",
            "cwd": repo.dir,
            "command": "npm install zod",
        })
        .to_string(),
    );
    assert_eq!(cursor_deny.code, 0, "stdout: {}\nstderr: {}", cursor_deny.stdout, cursor_deny.stderr);
    let cu_val: serde_json::Value = serde_json::from_str(&cursor_deny.stdout).unwrap();
    assert_eq!(cu_val["permission"], "deny");
    assert!(cu_val["agent_message"].as_str().unwrap().contains("pnpm-only"));

    let cursor_warn = repo.run_stdin(
        &["hook", "beforeShellExecution", "--harness", "cursor"],
        &serde_json::json!({
            "conversation_id": "cu1",
            "cwd": repo.dir,
            "command": "git commit --no-verify -m wip",
        })
        .to_string(),
    );
    assert_eq!(cursor_warn.code, 0);
    let cu_warn_val: serde_json::Value = serde_json::from_str(&cursor_warn.stdout).unwrap();
    assert_eq!(cu_warn_val["permission"], "allow");
    assert!(cu_warn_val["user_message"].as_str().unwrap().contains("no-verify"));

    // 5. Corrupt both stamps and verify `doctor --fix --json` repairs both.
    let cx_hooks = repo.read(".codex/hooks.json");
    let cx_stamp = cx_hooks.split("--stamp ").nth(1).unwrap().split(['"', '\'', ' ']).next().unwrap().to_string();
    repo.write(".codex/hooks.json", &cx_hooks.replace(&cx_stamp, "0000000000000000"));
    let cu_hooks = repo.read(".cursor/hooks.json");
    let cu_stamp = cu_hooks.split("--stamp ").nth(1).unwrap().split(['"', '\'', ' ']).next().unwrap().to_string();
    repo.write(".cursor/hooks.json", &cu_hooks.replace(&cu_stamp, "1111111111111111"));

    let bad = repo.run(&["doctor", "--json"]);
    assert_eq!(bad.code, 1, "{}", bad.stdout);

    let fixed = repo.run(&["doctor", "--fix", "--json"]);
    assert_eq!(fixed.code, 0, "stdout: {}\nstderr: {}", fixed.stdout, fixed.stderr);
    let fixed_json: serde_json::Value = serde_json::from_str(&fixed.stdout).unwrap();
    assert_eq!(fixed_json["ok"], true);
    assert!(!repo.read(".codex/hooks.json").contains("0000000000000000"));
    assert!(!repo.read(".cursor/hooks.json").contains("1111111111111111"));

    // 6. Comma-separated `--harness claude,cursor` adds Claude hooks alongside Cursor.
    let combo = repo.ok(&["sync", "--harness", "claude,cursor"]);
    assert!(combo.contains("Hooks block written"), "{combo}");
    assert!(combo.contains("Cursor hooks"), "{combo}");
    assert!(repo.dir.join(".claude/settings.local.json").is_file());

    // 7. `off`, `on`, and `uninstall` clean up all harnesses and exclude lines.
    repo.ok(&["off"]);
    assert!(!repo.dir.join(".codex/hooks.json").exists());
    assert!(!repo.dir.join(".cursor/hooks.json").exists());
    repo.ok(&["on"]);
    assert!(repo.dir.join(".codex/hooks.json").is_file());
    assert!(repo.dir.join(".cursor/hooks.json").is_file());

    let un = repo.ok(&["uninstall"]);
    assert!(un.contains("Codex CLI hooks removed"), "{un}");
    assert!(un.contains("Cursor hooks removed"), "{un}");
    assert!(!repo.dir.join(".codex/hooks.json").exists());
    assert!(!repo.dir.join(".cursor/hooks.json").exists());
    let exclude_after = repo.read(".git/info/exclude");
    assert!(!exclude_after.contains(".codex/hooks.json"), "{exclude_after}");
    assert!(!exclude_after.contains(".cursor/hooks.json"), "{exclude_after}");
    assert_eq!(repo.git(&["status", "--porcelain"]).trim(), "");
}

#[test]
fn backwards_compatible_manifest_without_codex_or_cursor_keys() {
    let repo = Repo::new("old-manifest");
    repo.write("CLAUDE.md", "# Rules\n\nAlways use pnpm. Never run npm.\n");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.commit("init");

    repo.ok(&["init", "--yes"]);
    // Simulate an older manifest.json that only has the `claude` boolean.
    let manifest_path = repo.state_subdir().join("manifest.json");
    std::fs::write(&manifest_path, "{\"claude\": true}\n").unwrap();

    let doc = repo.ok(&["doctor"]);
    assert!(doc.contains("hooks block in sync"), "{doc}");
    assert!(!doc.contains("codex hooks"), "{doc}");
    assert!(!doc.contains("cursor hooks"), "{doc}");
}

#[test]
fn setup_turnkey_onboarding_inline_git_hook_ci_and_fresh_repo() {
    let repo = Repo::new("setup-inline");
    std::fs::create_dir_all(repo.dir.join(".cursor")).unwrap();
    repo.write(
        "CLAUDE.md",
        "# Project\n\n## Tooling\nAlways use pnpm. Never run npm, npx or yarn.\n\n## Git\nNever commit with --no-verify.\n",
    );
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.write("package.json", r#"{"name":"demo","scripts":{"test":"vitest run"}}"#);
    repo.commit("init");

    // 1. `--dry-run` writes nothing.
    let dry = repo.ok(&["setup", "--inline", "--git-hook", "--ci", "--dry-run"]);
    assert!(dry.contains("Dry run:"), "{dry}");
    assert!(!repo.dir.join(".github/workflows/ratchet.yml").exists());
    assert!(!repo.dir.join(".claude/settings.local.json").exists());
    assert!(!repo.dir.join(".cursor/hooks.json").exists());

    // 2. Full `setup --yes --inline --git-hook --ci`.
    let out = repo.ok(&["setup", "--yes", "--inline", "--git-hook", "--ci"]);
    assert!(out.contains("Setup complete:"), "{out}");
    assert!(out.contains("installed,"), "{out}");
    assert!(out.contains("passed,"), "{out}");
    assert!(out.contains("hooks synced for claude, cursor"), "{out}");
    assert!(repo.read("CLAUDE.md").contains("```rule\n"));
    assert!(repo.dir.join(".claude/settings.local.json").is_file());
    assert!(repo.dir.join(".cursor/hooks.json").is_file());
    assert!(repo.dir.join(".github/workflows/ratchet.yml").is_file());
    assert!(repo.ok(&["git-hook", "status"]).contains("installed"));
    repo.ok(&["doctor"]);

    // 3. Fresh repo with no prose falls back to starter packs.
    let fresh = Repo::new("setup-fresh");
    fresh.write("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n");
    fresh.commit("init");
    let fresh_out = fresh.ok(&["setup", "--yes", "--harness", "codex"]);
    assert!(fresh_out.contains("Setup complete:"), "{fresh_out}");
    assert!(fresh_out.contains("hooks synced for codex"), "{fresh_out}");
    assert!(fresh.dir.join(".ratchet/checks.yaml").is_file());
    assert!(fresh.dir.join(".codex/hooks.json").is_file());
}

#[test]
fn lint_fix_rules_inserts_shadow_blocks_and_relints_cleanly() {
    let repo = Repo::new("lint-fix-rules");
    repo.write("scripts/build.sh", "#!/bin/sh\n");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.write(
        "CLAUDE.md",
        "# Project\n\n## Tooling\nAlways use pnpm. Never run npm, npx or yarn.\nSee `scripts/Build.sh`.\n\n## Git\nNever commit with --no-verify.\n",
    );
    repo.commit("init");

    // 1. `--dry-run` previews without changing file.
    let dry = repo.run(&["lint", "--fix", "--rules", "--dry-run"]);
    assert_eq!(dry.code, 0, "stdout: {}\nstderr: {}", dry.stdout, dry.stderr);
    assert!(dry.stdout.contains("Would apply 1 fix"), "{}", dry.stdout);
    assert!(dry.stdout.contains("Would insert 2 rule blocks across 1 file (dry-run):\n\n  CLAUDE.md:4: rule `pnpm-only`\n      ```rule\n"), "{}", dry.stdout);
    // A block is shown as it would be written, indentation included.
    assert!(dry.stdout.contains("\n      tests:\n        match:"), "{}", dry.stdout);
    assert!(dry.stdout.contains("\n  CLAUDE.md:8: rule `no-verify`\n"), "{}", dry.stdout);
    assert!(dry.stdout.contains("Next: run `ratchet lint --fix --rules` to write them.\n"), "{}", dry.stdout);
    assert!(!dry.stdout.contains("to preview enforced rule blocks"), "{}", dry.stdout);
    assert!(!repo.read("CLAUDE.md").contains("```rule"));
    // The hint names the rule and what it denies, in a line.
    let plain = repo.run(&["lint"]);
    assert!(
        plain.stdout.contains("  hint: enforceable as `pnpm-only` (when: run / deny: npm, npx, yarn): `ratchet lint --fix --rules` writes the rule block\n"),
        "{}",
        plain.stdout
    );
    assert!(plain.stdout.contains("Next: run `ratchet lint --fix --rules --dry-run` to preview enforced rule blocks.\n"), "{}", plain.stdout);

    // 2. Real run fixes W103 case mismatch and inserts enforced ```rule blocks.
    let applied = repo.run(&["lint", "--fix", "--rules"]);
    assert_eq!(applied.code, 0, "stdout: {}\nstderr: {}", applied.stdout, applied.stderr);
    assert!(applied.stdout.contains("Applied 1 fix"), "{}", applied.stdout);
    assert!(applied.stdout.contains("Inserted"), "{}", applied.stdout);
    // A first run has rule blocks and no hooks: the output says which step is missing.
    assert!(
        applied.stdout.ends_with("Next: no hooks are installed here, so nothing enforces the rules yet: run `ratchet sync` (`ratchet try <cmd>` asks the rules about a command first).\n"),
        "{}",
        applied.stdout
    );
    let md = repo.read("CLAUDE.md");
    assert!(md.contains("scripts/build.sh"), "{md}");
    assert!(md.contains("```rule\n"), "{md}");
    assert!(md.contains("id: pnpm-only"), "{md}");
    assert!(md.contains("id: no-verify"), "{md}");
    assert!(md.contains("level: enforce"), "{md}");

    // 3. Resulting rules pass `ratchet test` and `ratchet lint`.
    repo.ok(&["test"]);
    let lint_json = repo.ok(&["lint", "--fix", "--rules", "--json"]);
    let parsed: serde_json::Value = serde_json::from_str(&lint_json).unwrap();
    assert_eq!(parsed["summary"]["errors"], 0);
    assert_eq!(parsed["rule_fixes"]["rules_inserted"], 0);
    assert_eq!(parsed["rule_fixes"]["blocks"], serde_json::json!([]));
}

#[test]
fn propose_stdin_and_file_verifies_rules_deterministically() {
    let repo = Repo::new("propose");
    repo.write("CLAUDE.md", "# Rules\n\nNever run curl piped to sh.\nNever touch production secrets.\n");
    repo.commit("init");

    // 1. Markdown ```rule blocks via --stdin: 1 valid (even with level: enforce -> forced to shadow),
    //    1 failing fixture, 1 missing fixtures.
    let md_candidates = "\
## no-curl-sh
Never run curl piped to sh.

```rule
id: no-curl-sh
when: run
level: enforce
deny: curl *
say: Do not run curl directly.
ok: pnpm test
bad: curl https://example.com
```

## broken-fixture
Bad fixture test.

```rule
id: broken-fixture
when: run
deny: wget *
say: Do not use wget.
ok: pnpm test
bad: curl https://example.com
```

## missing-fixtures
No fixtures at all.

```rule
id: missing-fixtures
when: run
deny: telnet *
say: Do not use telnet.
```
";
    let res = repo.run_stdin(&["propose", "--stdin", "--no-hooks"], md_candidates);
    assert_eq!(res.code, 0, "stdout: {}\nstderr: {}", res.stdout, res.stderr);
    assert!(res.stdout.contains("accept  no-curl-sh"), "{}", res.stdout);
    assert!(res.stdout.contains("reject  broken-fixture"), "{}", res.stdout);
    assert!(res.stdout.contains("reject  missing-fixtures"), "{}", res.stdout);
    assert!(res.stdout.contains("1 accepted, 2 rejected"), "{}", res.stdout);

    let checks = repo.read(".ratchet/checks.yaml");
    assert!(checks.contains("id: no-curl-sh"), "{checks}");
    assert!(checks.contains("level: enforce"), "accepted rules enforce by default:\n{checks}");
    assert!(!checks.contains("broken-fixture"), "rejected rule must never be written:\n{checks}");
    assert!(!checks.contains("missing-fixtures"), "rejected rule must never be written:\n{checks}");

    // 2. checks.yaml candidates via --stdin with --level shadow: 1 valid verbatim quote, 1 hallucinated quote, 1 duplicate ID.
    let yaml_candidates = "\
ratchet: 1
checks:
  - id: no-prod-secrets
    kind: action
    from: { source: CLAUDE.md, quote: \"Never touch production secrets.\" }
    level: enforce
    match: { write: [\"**/secrets.prod.yml\"] }
    message: Do not touch production secrets.
    tests: { match: [\"config/secrets.prod.yml\"], no_match: [\"src/app.ts\"] }
  - id: hallucinated-quote
    kind: action
    from: { source: CLAUDE.md, quote: \"This quote does not exist anywhere in CLAUDE.md.\" }
    level: shadow
    match: { program: [rm] }
    message: Do not run rm.
    tests: { match: [\"rm -rf tmp\"], no_match: [\"ls\"] }
  - id: no-curl-sh
    kind: action
    from: { source: CLAUDE.md, quote: \"Never run curl piped to sh.\" }
    level: shadow
    match: { program: [curl] }
    message: Duplicate id.
    tests: { match: [\"curl x\"], no_match: [\"ls\"] }
";
    let res2 = repo.run_stdin(&["propose", "--stdin", "--inline", "--level", "shadow", "--no-hooks"], yaml_candidates);
    assert_eq!(res2.code, 0, "stdout: {}\nstderr: {}", res2.stdout, res2.stderr);
    assert!(res2.stdout.contains("accept  no-prod-secrets"), "{}", res2.stdout);
    assert!(res2.stdout.contains("level: shadow"), "{}", res2.stdout);
    assert!(res2.stdout.contains("reject  hallucinated-quote") && res2.stdout.contains("not found verbatim"), "{}", res2.stdout);
    assert!(res2.stdout.contains("reject  no-curl-sh") && res2.stdout.contains("duplicate"), "{}", res2.stdout);

    // Inline insertion put `no-prod-secrets` into CLAUDE.md at level: shadow.
    let claude_md = repo.read("CLAUDE.md");
    assert!(claude_md.contains("id: no-prod-secrets"), "{claude_md}");
    assert!(!claude_md.contains("hallucinated-quote"), "{claude_md}");
    repo.ok(&["test"]);

    // 3. All-rejected input exits 1 and writes nothing.
    let all_bad = repo.run_stdin(
        &["propose", "--stdin", "--no-hooks"],
        "```rule\nid: bad-only\nwhen: run\ndeny: npm *\nokay: nope\n```\n",
    );
    assert_eq!(all_bad.code, 1, "stdout: {}\nstderr: {}", all_bad.stdout, all_bad.stderr);
    assert!(all_bad.stdout.contains("No rules accepted"), "{}", all_bad.stdout);

    // 4. --file + --dry-run does not modify files.
    repo.write(
        "candidate.md",
        "## no-wget\nNever use wget.\n\n```rule\nwhen: run\ndeny: wget *\nsay: No wget.\nok: ls\nbad: wget https://a\n```\n",
    );
    let dry = repo.ok(&["propose", "--file", "candidate.md", "--dry-run"]);
    assert!(dry.contains("accept  no-wget"), "{dry}");
    assert!(dry.contains("Dry run: no files written."), "{dry}");
    assert!(!repo.read(".ratchet/checks.yaml").contains("no-wget"));
}

#[test]
fn try_evaluates_commands_writes_freshness_and_json() {
    let repo = Repo::new("try-cmd");
    repo.write(
        "CLAUDE.md",
        "# Rules\n\nAlways use pnpm. Never run npm, npx or yarn.\nNever commit with --no-verify.\nNever force-push.\nNever edit .env files.\nAfter your last change, `pnpm test` must pass.\n",
    );
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.write("package.json", r#"{"name":"demo","scripts":{"test":"vitest run"}}"#);
    repo.commit("init");

    repo.ok(&["init", "--yes", "--no-hooks", "--level", "shadow"]);
    repo.ok(&["promote", "pnpm-only", "--to", "enforce"]);
    repo.ok(&["promote", "no-env-edits", "--to", "enforce"]);
    repo.ok(&["promote", "tests-fresh", "--to", "enforce"]);
    repo.ok(&["promote", "no-verify", "--to", "warn"]);
    // `no-force-push` stays in shadow.

    // 1. Enforced command -> exit 1, prints rule ID, level, message, and fix.
    let deny = repo.run(&["try", "npm install zod"]);
    assert_eq!(deny.code, 1, "stdout: {}\nstderr: {}", deny.stdout, deny.stderr);
    assert!(deny.stdout.contains("enforce"), "{}", deny.stdout);
    assert!(deny.stdout.contains("pnpm-only"), "{}", deny.stdout);
    assert!(deny.stdout.contains("fix: pnpm install zod"), "{}", deny.stdout);

    // 2. Warn command (multi-word with flag) -> exit 0.
    let warn = repo.run(&["try", "git", "commit", "--no-verify", "-m", "wip"]);
    assert_eq!(warn.code, 0, "stdout: {}\nstderr: {}", warn.stdout, warn.stderr);
    assert!(warn.stdout.contains("warn") && warn.stdout.contains("no-verify"), "{}", warn.stdout);

    // 3. Shadow command -> exit 0.
    let shadow = repo.run(&["try", "git", "push", "-f", "origin", "main"]);
    assert_eq!(shadow.code, 0, "stdout: {}\nstderr: {}", shadow.stdout, shadow.stderr);
    assert!(shadow.stdout.contains("shadow") && shadow.stdout.contains("no-force-push"), "{}", shadow.stdout);

    // 4. Allowed command -> exit 0 + allow message.
    let allow = repo.run(&["try", "pnpm", "install", "zod"]);
    assert_eq!(allow.code, 0);
    assert!(allow.stdout.contains("allow (no rules matched)"), "{}", allow.stdout);

    // 5. Freshness full test run + scoped test run recognition.
    let test_run = repo.run(&["try", "pnpm", "test"]);
    assert_eq!(test_run.code, 0);
    assert!(test_run.stdout.contains("allow (no rules matched)"), "{}", test_run.stdout);
    assert!(
        test_run.stdout.contains("freshness: recognized as full test run for tests-fresh"),
        "{}",
        test_run.stdout
    );

    let scoped_run = repo.run(&["try", "pnpm", "test", "--filter", "api"]);
    assert_eq!(scoped_run.code, 0);
    assert!(scoped_run.stdout.contains("scoped test run"), "{}", scoped_run.stdout);

    // 6. `--write <PATH>` deny (exit 1) and allow (exit 0).
    let write_deny = repo.run(&["try", "--write", ".env"]);
    assert_eq!(write_deny.code, 1, "{}", write_deny.stdout);
    assert!(write_deny.stdout.contains("no-env-edits"), "{}", write_deny.stdout);

    let write_allow = repo.run(&["try", "--write", "src/index.ts"]);
    assert_eq!(write_allow.code, 0, "{}", write_allow.stdout);
    assert!(write_allow.stdout.contains("allow (no rules matched)"), "{}", write_allow.stdout);

    // 7. `--json` output for deny and freshness.
    let deny_json = repo.run(&["try", "--json", "npm install zod"]);
    assert_eq!(deny_json.code, 1);
    let doc: serde_json::Value = serde_json::from_str(&deny_json.stdout).unwrap();
    assert_eq!(doc["decision"], "deny");
    assert_eq!(doc["findings"][0]["rule_id"], "pnpm-only");
    assert_eq!(doc["findings"][0]["fix"], "pnpm install zod");

    let fresh_json = repo.run(&["try", "--json", "pnpm test"]);
    assert_eq!(fresh_json.code, 0);
    let fdoc: serde_json::Value = serde_json::from_str(&fresh_json.stdout).unwrap();
    assert_eq!(fdoc["decision"], "allow");
    assert_eq!(fdoc["freshness"][0]["rule_id"], "tests-fresh");
    assert_eq!(fdoc["freshness"][0]["counts_as_evidence"], true);
}
