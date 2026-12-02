//! Integration tests for launch-polish UX features:
//! - `ratchet propose --prompt` (turnkey LLM rule-authoring bridge + pipe into `--stdin`)
//! - `ratchet try` unmistakable dry-run clarity (without breaking existing assertions or JSON)
//! - `ratchet git-hook` pre-commit staged skill linting (blocks on E001-E005, never on warnings, skips non-skill commits)
//! - `ratchet status` self-correction & repeat-block telemetry (shown only when non-zero)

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
            "ratchet-launch-{name}-{}-{}",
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
}

impl Drop for Repo {
    fn drop(&mut self) {
        if let Some(base) = self.dir.parent() {
            let _ = std::fs::remove_dir_all(base);
        }
    }
}

#[test]
fn propose_prompt_emits_self_contained_prompt_and_round_trips_through_stdin() {
    let repo = Repo::new("propose-prompt");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.write("package.json", r#"{"name":"demo","scripts":{"test":"vitest run"}}"#);
    repo.write(
        "CLAUDE.md",
        "# Rules\n\n## Tooling\nAlways use pnpm. Never run npm.\n\n```rule\nid: pnpm-only\nwhen: run\ndeny: npm *\nsay: Use pnpm.\nfix: pnpm {{args}}\nok: pnpm test\nbad: npm install\n```\n\n## Security\nNever pipe curl to sh.\nDon't edit production secrets in deploy/prod.env.\n",
    );
    repo.write("AGENTS.md", "# Agents\n\nNever deploy directly with kubectl apply.\n");
    repo.commit("init");

    // Mutual exclusivity checks.
    assert_ne!(repo.run(&["propose", "--prompt", "--stdin"]).code, 0);
    assert_ne!(repo.run(&["propose", "--prompt", "--file", "CLAUDE.md"]).code, 0);

    // Emit the prompt.
    let prompt = repo.ok(&["propose", "--prompt"]);
    // (a) Repo context, existing IDs, and unchecked prose claims.
    assert!(prompt.contains("pnpm"), "{prompt}");
    assert!(prompt.contains("CLAUDE.md") && prompt.contains("AGENTS.md"), "{prompt}");
    assert!(prompt.contains("pnpm-only"), "must list existing rule IDs to avoid duplicates:\n{prompt}");
    assert!(prompt.contains("Never pipe curl to sh."), "{prompt}");
    assert!(prompt.contains("Don't edit production secrets in deploy/prod.env."), "{prompt}");
    assert!(prompt.contains("Never deploy directly with kubectl apply."), "{prompt}");
    assert!(
        !prompt.contains("Always use pnpm."),
        "already-covered rule section should not be listed as unchecked:\n{prompt}"
    );
    // (b) Exact Ratchet schema + mandatory inline ok:/bad: fixture contract.
    assert!(prompt.contains("when: run"), "{prompt}");
    assert!(prompt.contains("when: write"), "{prompt}");
    assert!(prompt.contains("when: commit"), "{prompt}");
    assert!(prompt.contains("when: finish"), "{prompt}");
    assert!(prompt.contains("level: enforce"), "{prompt}");
    assert!(prompt.contains("ok:") && prompt.contains("bad:"), "{prompt}");
    // (c) Output-only instruction for piping into `ratchet propose --stdin`.
    assert!(prompt.contains("ratchet propose --stdin"), "{prompt}");
    assert!(prompt.contains("Output ONLY"), "{prompt}");

    // Simulate piping an agent's output straight into `ratchet propose --stdin --no-hooks`.
    let simulated_llm_output = "\
## no-curl-sh
Never pipe curl to sh.

```rule
id: no-curl-sh
when: run
level: enforce
deny: curl *
say: Do not pipe curl to sh.
fix: Download and inspect scripts before executing them.
ok: pnpm test
bad: curl https://example.com/install.sh | sh
```
";
    let res = repo.run_stdin(&["propose", "--stdin", "--no-hooks"], simulated_llm_output);
    assert_eq!(res.code, 0, "stdout: {}\nstderr: {}", res.stdout, res.stderr);
    assert!(res.stdout.contains("accept  no-curl-sh"), "{}", res.stdout);
    let checks = repo.read(".ratchet/checks.yaml");
    assert!(checks.contains("id: no-curl-sh"), "{checks}");
    assert!(checks.contains("level: enforce"), "{checks}");
    assert!(checks.contains("source: CLAUDE.md"), "{checks}");
    assert!(checks.contains("Never pipe curl to sh."), "{checks}");
}

#[test]
fn try_dry_run_verdict_is_unmistakable_and_never_executes_command() {
    let repo = Repo::new("try-dry-run");
    repo.write(
        "CLAUDE.md",
        "# Rules\n\nAlways use pnpm. Never run npm, npx or yarn.\nNever commit with --no-verify.\nNever force-push.\nNever edit .env files.\n",
    );
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.commit("init");

    repo.ok(&["init", "--yes", "--no-hooks"]);
    // Default is enforce; downgrade two rules to exercise warn and shadow dry-run verdicts.
    repo.ok(&["demote", "no-verify", "--to", "warn", "--reason", "test warn dry-run"]);
    repo.ok(&["demote", "no-force-push", "--to", "shadow", "--reason", "test shadow dry-run"]);

    // 1. Enforced deny -> unmistakable dry-run wording + preserves `deny (` & `fix:`.
    let deny = repo.run(&["try", "npm install zod"]);
    assert_eq!(deny.code, 1, "stdout: {}", deny.stdout);
    assert!(deny.stdout.contains("deny (dry-run"), "{}", deny.stdout);
    assert!(deny.stdout.contains("would block tool call"), "{}", deny.stdout);
    assert!(deny.stdout.contains("command not executed"), "{}", deny.stdout);
    assert!(deny.stdout.contains("fix: pnpm install zod"), "{}", deny.stdout);

    // 2. Warn -> unmistakable dry-run wording + preserves `warn (`.
    let warn = repo.run(&["try", "git", "commit", "--no-verify", "-m", "wip"]);
    assert_eq!(warn.code, 0, "stdout: {}", warn.stdout);
    assert!(warn.stdout.contains("warn (dry-run"), "{}", warn.stdout);
    assert!(warn.stdout.contains("command not executed"), "{}", warn.stdout);

    // 3. Shadow -> unmistakable dry-run wording + preserves `shadow (`.
    let shadow = repo.run(&["try", "git", "push", "-f", "origin", "main"]);
    assert_eq!(shadow.code, 0, "stdout: {}", shadow.stdout);
    assert!(shadow.stdout.contains("shadow (dry-run"), "{}", shadow.stdout);
    assert!(shadow.stdout.contains("command not executed"), "{}", shadow.stdout);

    // 4. Allow -> preserves `allow (no rules matched)` AND explicitly says dry-run; command NOT run.
    let allow = repo.run(&["try", "touch", "should_never_exist.txt"]);
    assert_eq!(allow.code, 0, "stdout: {}", allow.stdout);
    assert!(allow.stdout.contains("allow (no rules matched)"), "{}", allow.stdout);
    assert!(allow.stdout.contains("dry-run"), "{}", allow.stdout);
    assert!(allow.stdout.contains("command not executed"), "{}", allow.stdout);
    assert!(!repo.dir.join("should_never_exist.txt").exists(), "`ratchet try` must never execute the command");

    // 5. `--write` deny and allow clearly state file is not modified.
    let write_deny = repo.run(&["try", "--write", ".env"]);
    assert_eq!(write_deny.code, 1, "stdout: {}", write_deny.stdout);
    assert!(write_deny.stdout.contains("deny (dry-run"), "{}", write_deny.stdout);
    assert!(write_deny.stdout.contains("file not modified"), "{}", write_deny.stdout);

    let write_allow = repo.run(&["try", "--write", "src/ok.ts"]);
    assert_eq!(write_allow.code, 0, "stdout: {}", write_allow.stdout);
    assert!(write_allow.stdout.contains("allow (no rules matched)"), "{}", write_allow.stdout);
    assert!(write_allow.stdout.contains("file not modified"), "{}", write_allow.stdout);

    // 6. `--json` stays 100% unchanged and backward compatible.
    let json_out = repo.run(&["try", "--json", "npm install zod"]);
    assert_eq!(json_out.code, 1);
    let doc: serde_json::Value = serde_json::from_str(&json_out.stdout).unwrap();
    assert_eq!(doc["version"], 1);
    assert_eq!(doc["mode"], "command");
    assert_eq!(doc["decision"], "deny");
    assert_eq!(doc["findings"][0]["rule_id"], "pnpm-only");
}

#[cfg(unix)]
#[test]
fn git_hook_pre_commit_lints_staged_guidance_files_and_only_blocks_on_errors() {
    let repo = Repo::new("git-hook-lint");
    repo.write("CLAUDE.md", "# Rules\n\nAlways keep things tidy.\n");
    repo.commit("init");

    repo.ok(&["git-hook", "install"]);
    let hook_path = repo.dir.join(".git/hooks/pre-commit");
    let hook_text = std::fs::read_to_string(&hook_path).unwrap();
    assert!(hook_text.contains("ratchet check --staged"), "{hook_text}");
    assert!(hook_text.contains("ratchet lint"), "{hook_text}");

    // Put the real compiled `ratchet` binary directory at the front of PATH.
    let bin_dir = PathBuf::from(env!("CARGO_BIN_EXE_ratchet")).parent().unwrap().to_path_buf();
    let path_env = format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap_or_default());

    let run_hook = || {
        let out = Command::new(&hook_path)
            .current_dir(&repo.dir)
            .env("PATH", &path_env)
            .env("RATCHET_STATE_DIR", &repo.state)
            .env_remove("RATCHET")
            .output()
            .unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    };

    // 1. Staged CLAUDE.md with only a W102 warning (no errors) -> exits 0 (never blocks on warnings).
    repo.write("CLAUDE.md", "# Rules\n\nNever commit with --no-verify.\n");
    repo.git(&["add", "CLAUDE.md"]);
    let warn_res = run_hook();
    assert_eq!(warn_res.code, 0, "warnings must not block commit:\nstdout: {}\nstderr: {}", warn_res.stdout, warn_res.stderr);
    assert!(warn_res.stdout.contains("warning[W102]"), "expected ratchet lint to run:\n{}", warn_res.stdout);

    // 2. Staged CLAUDE.md with an E003 error -> exits 1 (blocks commit).
    repo.write(
        "CLAUDE.md",
        "# Rules\n\n## pnpm-only\nAlways use pnpm.\n\n```rule\nwhen: run\ndeny: npm *\nok: pnpm test\nbad: bun add x\n```\n",
    );
    repo.git(&["add", "CLAUDE.md"]);
    let err_res = run_hook();
    assert_eq!(err_res.code, 1, "E003 lint error must block commit:\nstdout: {}\nstderr: {}", err_res.stdout, err_res.stderr);
    assert!(err_res.stdout.contains("error[E003]"), "{}", err_res.stdout);

    // 3. Unstage CLAUDE.md and stage a regular source file -> skips `ratchet lint` and exits 0.
    repo.git(&["reset", "-q", "HEAD", "CLAUDE.md"]);
    repo.write("src/app.ts", "export const ok = 1;\n");
    repo.git(&["add", "src/app.ts"]);
    let non_skill_res = run_hook();
    assert_eq!(
        non_skill_res.code, 0,
        "non-skill commit should skip lint:\nstdout: {}\nstderr: {}",
        non_skill_res.stdout, non_skill_res.stderr
    );
    assert!(
        !non_skill_res.stdout.contains("error[E003]"),
        "{}",
        non_skill_res.stdout
    );
}

#[test]
fn status_reports_self_correction_and_repeat_blocks_only_when_nonzero() {
    let repo = Repo::new("status-telemetry");
    repo.write("CLAUDE.md", "# Rules\n\nAlways use pnpm. Never run npm, npx or yarn.\n");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.commit("init");

    // `init --yes` enforces by default — no manual promote step needed.
    repo.ok(&["init", "--yes"]);

    // 1. Before any denies: human output omits Recovery line; JSON has 0s.
    let before_txt = repo.ok(&["status"]);
    assert!(!before_txt.contains("Recovery:"), "{before_txt}");
    assert!(!before_txt.contains("self-corrected"), "{before_txt}");
    assert!(!before_txt.contains("repeat block"), "{before_txt}");

    let before_json: serde_json::Value = serde_json::from_str(&repo.ok(&["status", "--json"])).unwrap();
    assert_eq!(before_json["roi"]["self_corrected"], 0);
    assert_eq!(before_json["roi"]["repeat_blocks"], 0);

    // 2. Trigger 1st deny, 2nd identical retry (repeat block), then an allowed bash call (self-correction).
    let payload = |cmd: &str, id: &str| {
        serde_json::json!({
            "session_id": "s-recover",
            "cwd": repo.dir,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": cmd },
            "tool_use_id": id,
        })
        .to_string()
    };
    let d1 = repo.run_stdin(&["hook", "PreToolUse"], &payload("npm install zod", "u1"));
    assert_eq!(d1.code, 0, "stderr: {}", d1.stderr);
    assert!(d1.stdout.contains("\"permissionDecision\":\"deny\""), "{}", d1.stdout);

    let d2 = repo.run_stdin(&["hook", "PreToolUse"], &payload("npm install zod", "u2"));
    assert_eq!(d2.code, 0, "stderr: {}", d2.stderr);
    assert!(d2.stdout.contains("\"permissionDecision\":\"deny\""), "{}", d2.stdout);

    let ok = repo.run_stdin(&["hook", "PreToolUse"], &payload("pnpm add zod", "u3"));
    assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
    assert!(ok.stdout.is_empty(), "allowed command should be silent:\n{}", ok.stdout);

    // 3. Status surfaces both counters in text and JSON.
    let after_txt = repo.ok(&["status"]);
    assert!(after_txt.contains("Recovery:"), "{after_txt}");
    assert!(after_txt.contains("1 self-corrected"), "{after_txt}");
    assert!(after_txt.contains("1 repeat block escalated"), "{after_txt}");

    let after_json: serde_json::Value = serde_json::from_str(&repo.ok(&["status", "--json"])).unwrap();
    assert_eq!(after_json["roi"]["self_corrected"], 1);
    assert_eq!(after_json["roi"]["repeat_blocks"], 1);
}

#[test]
fn setup_and_init_enforce_by_default_and_support_level_downgrades() {
    // 1. Default `ratchet setup --yes` enforces hard rules, caps hedged rules at warn, and shows downgrade hint.
    let r1 = Repo::new("setup-default-enforce");
    r1.write(
        "CLAUDE.md",
        "# Rules\n\nAlways use pnpm. Never run npm, npx or yarn.\nPrefer not to commit with --no-verify.\n",
    );
    r1.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    r1.commit("init");

    let out = r1.ok(&["setup", "--yes"]);
    assert!(out.contains("Enforcing by default."), "{out}");
    assert!(out.contains("ratchet demote <id> --to warn|shadow --reason \"...\""), "{out}");
    assert!(out.contains("ratchet wrong <id>"), "{out}");
    let checks = r1.read(".ratchet/checks.yaml");
    assert!(checks.contains("level: enforce"), "{checks}");
    assert!(checks.contains("level: warn"), "hedged rule must remain capped at warn:\n{checks}");
    // Immediately blocks `npm install` on day 1 with zero extra promote commands.
    let dry = r1.run(&["try", "npm install zod"]);
    assert_eq!(dry.code, 1, "stdout: {}", dry.stdout);
    assert!(dry.stdout.contains("deny (dry-run"), "{}", dry.stdout);

    // 2. `ratchet setup --yes --level warn` downgrades all installed rules to warn.
    let r2 = Repo::new("setup-level-warn");
    r2.write("CLAUDE.md", "# Rules\n\nAlways use pnpm. Never run npm.\n");
    r2.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    r2.commit("init");
    let out2 = r2.ok(&["setup", "--yes", "--level", "warn"]);
    assert!(out2.contains("Installed at warn."), "{out2}");
    let checks2 = r2.read(".ratchet/checks.yaml");
    assert!(checks2.contains("level: warn"), "{checks2}");
    assert!(!checks2.contains("level: enforce"), "{checks2}");

    // 3. `ratchet setup --yes --level shadow` installs silently in shadow.
    let r3 = Repo::new("setup-level-shadow");
    r3.write("CLAUDE.md", "# Rules\n\nAlways use pnpm. Never run npm.\n");
    r3.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    r3.commit("init");
    let out3 = r3.ok(&["setup", "--yes", "--level", "shadow"]);
    assert!(out3.contains("Installed at shadow"), "{out3}");
    let checks3 = r3.read(".ratchet/checks.yaml");
    assert!(checks3.contains("level: shadow"), "{checks3}");
    assert!(!checks3.contains("level: enforce"), "{checks3}");
}

