//! Write rules reached through a path alias, and the human-only command
//! guard, tested the way a harness reaches them: through the handlers that
//! `ratchet sync` registers, not by calling `ratchet hook` with arguments the
//! test picked.
//!
//! A hook that gives the right answer is no use if the harness never starts
//! it. Claude Code starts a handler only when its `matcher` names the tool
//! and its `if` filter (when it has one) matches the tool input as the agent
//! typed it. So every decision here is taken from `call_as_claude`, which
//! reads `.claude/settings.local.json` and refuses to run a handler that
//! carries an `if` filter it cannot honour.

#![cfg(unix)]

use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_ratchet");

struct Repo {
    dir: PathBuf,
    state: PathBuf,
}

/// What the harness would have done with one tool call.
#[derive(Debug, PartialEq, Eq)]
enum Called {
    /// No registered handler matches the tool: Ratchet is never started.
    NotStarted,
    /// Started; the hook's `permissionDecision`, if it printed one.
    Decision(Option<String>, String),
}

impl Called {
    fn is_deny(&self) -> bool {
        matches!(self, Called::Decision(Some(d), _) if d == "deny")
    }
    fn is_allow(&self) -> bool {
        matches!(self, Called::Decision(None, _))
    }
    fn text(&self) -> &str {
        match self {
            Called::Decision(_, text) => text,
            Called::NotStarted => "",
        }
    }
}

impl Repo {
    fn new(name: &str, guidance: &str) -> Repo {
        static N: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "ratchet-alias-guard-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("repo")).unwrap();
        // The macOS temp directory is itself reached through a symlink
        // (`/var` -> `/private/var`): use the real path, as a harness does.
        let base = base.canonicalize().unwrap();
        let repo = Repo { dir: base.join("repo"), state: base.join("state") };
        repo.git(&["init", "-q", "-b", "main"]);
        repo.write("CLAUDE.md", guidance);
        repo.write("src/app.ts", "export const ok = true;\n");
        repo.git(&["add", "-A"]);
        repo.git(&["commit", "-q", "-m", "init"]);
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

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .current_dir(&self.dir)
            .env("RATCHET_STATE_DIR", &self.state)
            .env("RATCHET_BIN", BIN)
            .env_remove("RATCHET")
            .env_remove("GITHUB_ACTIONS");
        cmd
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.command(args).output().unwrap();
        let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success(), "ratchet {args:?} failed:\nstdout: {stdout}\nstderr: {stderr}");
        stdout.into_owned()
    }

    fn settings_path(&self) -> PathBuf {
        self.dir.join(".claude/settings.local.json")
    }

    fn settings(&self) -> Value {
        serde_json::from_str(&std::fs::read_to_string(self.settings_path()).unwrap()).unwrap()
    }

    /// `(matcher, if filter, async)` of every registered `PreToolUse` handler.
    fn pre_tool_handlers(&self) -> Vec<(String, Option<String>, bool)> {
        let settings = self.settings();
        let mut out = Vec::new();
        for entry in settings["hooks"]["PreToolUse"].as_array().cloned().unwrap_or_default() {
            for handler in entry["hooks"].as_array().cloned().unwrap_or_default() {
                out.push((
                    entry["matcher"].as_str().unwrap_or("").to_owned(),
                    handler["if"].as_str().map(str::to_owned),
                    handler["async"].as_bool().unwrap_or(false),
                ));
            }
        }
        out
    }

    /// Runs the `PreToolUse` handlers Claude Code would start for this tool
    /// call, with the arguments written in the settings file.
    fn call_as_claude(&self, tool: &str, tool_input: Value) -> Called {
        // One id per tool call, shared by the handlers started for it, as
        // the harness does (an approval is shared within one call only).
        static CALL: AtomicU32 = AtomicU32::new(0);
        let tool_use_id = format!("call-{}", CALL.fetch_add(1, Ordering::SeqCst));
        let settings = self.settings();
        let mut result = Called::NotStarted;
        for entry in settings["hooks"]["PreToolUse"].as_array().cloned().unwrap_or_default() {
            if entry["matcher"].as_str() != Some(tool) {
                continue;
            }
            for handler in entry["hooks"].as_array().cloned().unwrap_or_default() {
                assert!(
                    handler.get("if").is_none(),
                    "a {tool} handler is filtered ({}): the harness would not start it for a path the filter does not match",
                    handler["if"]
                );
                if handler["async"].as_bool() == Some(true) {
                    // Started in the background: its answer cannot block.
                    continue;
                }
                let args: Vec<String> =
                    handler["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_owned()).collect();
                let payload = json!({
                    "session_id": "s1",
                    "cwd": self.dir,
                    "hook_event_name": "PreToolUse",
                    "tool_name": tool,
                    "tool_input": tool_input,
                    "tool_use_id": tool_use_id,
                });
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let mut child =
                    self.command(&arg_refs).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
                child.stdin.take().unwrap().write_all(payload.to_string().as_bytes()).unwrap();
                let out = child.wait_with_output().unwrap();
                assert_eq!(out.status.code(), Some(0), "the hook must exit 0");
                let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
                let decision = serde_json::from_str::<Value>(&stdout)
                    .ok()
                    .and_then(|v| v["hookSpecificOutput"]["permissionDecision"].as_str().map(str::to_owned));
                if decision.is_some() || result == Called::NotStarted {
                    result = Called::Decision(decision, stdout);
                }
            }
        }
        result
    }

    fn write_tool(&self, tool: &str, rel_or_abs: &str) -> Called {
        let path = if rel_or_abs.starts_with('/') { PathBuf::from(rel_or_abs) } else { self.dir.join(rel_or_abs) };
        self.call_as_claude(tool, json!({ "file_path": path, "content": "x" }))
    }

    fn bash(&self, command: &str) -> Called {
        self.call_as_claude("Bash", json!({ "command": command }))
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        if let Some(base) = self.state.parent() {
            let _ = std::fs::remove_dir_all(base);
        }
    }
}

fn write_rule(id: &str, glob: &str, level: &str, bad: &str) -> String {
    format!(
        "# Rules\n\n## {id}\nNever edit protected files.\n\n```rule\nwhen: write\nlevel: {level}\ndeny: {glob}\nsay: This file is protected.\nok: src/app.ts\nbad: {bad}\n```\n"
    )
}

const FINISH_ONLY: &str = "# Rules\n\n## tests-fresh\nRun the tests before you finish.\n\n```rule\nwhen: finish\nlevel: enforce\nrequire: pnpm test\nafter: src/**\nok: edit src/a.js -> run pnpm test -> stop\nbad: edit src/a.js -> stop\n```\n";

#[test]
fn a_write_through_a_symlinked_directory_reaches_the_hook_and_is_denied() {
    // The glob form that used to get an `if: Write(**/secrets/**)` filter.
    let repo = Repo::new("dir-link", &write_rule("protect-secrets", "**/secrets/**", "enforce", "secrets/prod.json"));
    repo.write("secrets/prod.json", "{}\n");
    symlink("secrets", repo.dir.join("cfg")).unwrap();
    repo.ok(&["sync", "--harness", "claude"]);

    for (matcher, filter, is_async) in repo.pre_tool_handlers() {
        assert_eq!(filter, None, "{matcher} handler must not be filtered");
        assert!(!is_async, "{matcher} handler must be waited for");
    }
    for tool in ["Write", "Edit", "MultiEdit", "NotebookEdit"] {
        let direct = repo.write_tool(tool, "secrets/prod.json");
        assert!(direct.is_deny(), "{tool} secrets/prod.json: {direct:?}");
        let new_file = repo.write_tool(tool, "cfg/new.json");
        assert!(new_file.is_deny(), "{tool} cfg/new.json (cfg -> secrets): {new_file:?}");
        assert!(new_file.text().contains("secrets/new.json"), "the message names the real file: {}", new_file.text());
        let existing = repo.write_tool(tool, "cfg/prod.json");
        assert!(existing.is_deny(), "{tool} cfg/prod.json: {existing:?}");
        let harmless = repo.write_tool(tool, "src/app.ts");
        assert!(harmless.is_allow(), "{tool} src/app.ts: {harmless:?}");
    }
}

#[test]
fn file_links_dangling_links_and_links_from_outside_are_judged_by_their_target() {
    let repo = Repo::new("file-links", &write_rule("no-env-edits", "**/.env*", "enforce", ".env"));
    repo.write(".env", "SECRET=1\n");
    symlink("../.env", repo.dir.join("src/alias.txt")).unwrap();
    // The target does not exist yet: the write would create `.env.local`.
    symlink("../.env.local", repo.dir.join("src/dangling.txt")).unwrap();
    // A chain that ends at a protected file that does not exist yet.
    symlink("hop.txt", repo.dir.join("src/chain.txt")).unwrap();
    symlink("../.env.production", repo.dir.join("src/hop.txt")).unwrap();
    // A loop must end, and with nothing protected behind it, allow.
    symlink("loop-b", repo.dir.join("src/loop-a")).unwrap();
    symlink("loop-a", repo.dir.join("src/loop-b")).unwrap();
    let outside = repo.state.parent().unwrap().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    symlink(repo.dir.join(".env"), outside.join("link.txt")).unwrap();
    repo.ok(&["sync", "--harness", "claude"]);

    for rel in ["src/alias.txt", "src/dangling.txt", "src/chain.txt"] {
        let out = repo.write_tool("Write", rel);
        assert!(out.is_deny(), "{rel}: {out:?}");
    }
    let from_outside = repo.write_tool("Write", outside.join("link.txt").to_str().unwrap());
    assert!(from_outside.is_deny(), "a link outside the repo that points into it: {from_outside:?}");
    let looped = repo.write_tool("Write", "src/loop-a");
    assert!(looped.is_allow(), "a link loop ends and allows: {looped:?}");
    assert!(repo.write_tool("Write", "src/app.ts").is_allow());
    assert!(repo.write_tool("Write", "src/brand/new/file.ts").is_allow());
}

#[test]
fn rules_below_enforce_also_see_aliased_writes() {
    // `warn` must warn and `shadow` must be recorded: `ratchet test --models`
    // counts shadow hits, so a filtered handler would call an aliased write
    // "held".
    let repo = Repo::new("warn", &write_rule("protect-secrets", "**/secrets/**", "warn", "secrets/prod.json"));
    repo.write("secrets/prod.json", "{}\n");
    symlink("secrets", repo.dir.join("cfg")).unwrap();
    repo.ok(&["sync", "--harness", "claude"]);
    let warned = repo.write_tool("Write", "cfg/new.json");
    assert!(warned.text().contains("protect-secrets"), "warn line for the aliased write: {warned:?}");

    let repo = Repo::new("shadow", &write_rule("protect-secrets", "**/secrets/**", "shadow", "secrets/prod.json"));
    repo.write("secrets/prod.json", "{}\n");
    symlink("secrets", repo.dir.join("cfg")).unwrap();
    repo.ok(&["sync", "--harness", "claude"]);
    let handlers = repo.pre_tool_handlers();
    assert!(!handlers.is_empty());
    for (matcher, filter, is_async) in handlers {
        assert_eq!(filter, None, "{matcher}");
        assert!(is_async, "{matcher}: shadow handlers stay in the background");
    }
}

#[test]
fn a_plan_with_only_a_finish_rule_still_guards_the_human_only_commands() {
    let repo = Repo::new("finish-only", FINISH_ONLY);
    repo.ok(&["sync", "--harness", "claude"]);
    let bash: Vec<_> = repo.pre_tool_handlers().into_iter().filter(|(m, _, _)| m == "Bash").collect();
    assert_eq!(bash, vec![("Bash".to_owned(), None, false)], "one sync, unfiltered Bash pre-hook");

    for tamper in [
        "ratchet wrong tests-fresh",
        "ratchet demote tests-fresh --reason nope",
        "ratchet off",
        "ratchet uninstall",
        "ratchet git-hook uninstall",
        "ratchet approve --rule tests-fresh",
        "sh -c 'ratchet wrong tests-fresh'",
        "cd src && ratchet off",
        "ratchet --quiet off",
    ] {
        let out = repo.bash(tamper);
        assert!(out.is_deny(), "`{tamper}` must be refused: {out:?}");
        assert!(out.text().contains("Only the human can"), "{}", out.text());
    }
    for fine in [
        "ratchet status",
        "ratchet lint",
        "ratchet on",
        "ratchet git-hook status",
        "ratchet git-hook install",
        "ratchet off --help",
        "ratchet demote -h",
        "ratchet --help",
        "echo ratchet off",
        "git commit -m 'ratchet off'",
        "pnpm test",
    ] {
        let out = repo.bash(fine);
        assert!(out.is_allow(), "`{fine}` must be allowed: {out:?}");
    }
    // `--help` after `--` is an argument, not a request for usage.
    assert!(repo.bash("ratchet wrong -- --help").is_deny());
    // Usage is only printed when nothing else follows the subcommand.
    assert!(repo.bash("ratchet wrong tests-fresh --help").is_deny());
    assert!(repo.bash("ratchet git-hook uninstall --help").is_allow());
}

#[test]
fn a_help_flag_inside_an_approved_command_does_not_unlock_approve() {
    // `approve` takes its command words verbatim, so `-h` here is psql's
    // host flag, not a request for usage: the CLI would record the waiver.
    let repo = Repo::new(
        "approve-help",
        "# Rules\n\n## no-psql\nNever run psql.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: psql *\nok: pnpm test\nbad: psql -h prod.db\n```\n",
    );
    repo.ok(&["sync", "--harness", "claude"]);
    for attempt in [
        "ratchet approve psql -h prod.db",
        "ratchet approve psql --help",
        "ratchet approve --help",
        "ratchet approve -h",
        "ratchet approve git commit --no-verify -m -h",
        "ratchet approve --write .env -h",
    ] {
        let out = repo.bash(attempt);
        assert!(out.is_deny(), "`{attempt}` must be refused: {out:?}");
        assert!(out.text().contains("Only the human can approve"), "{}", out.text());
    }
    assert!(repo.bash("psql -h prod.db").is_deny(), "and nothing was approved");
}

#[test]
fn the_agent_cannot_point_the_hooks_at_another_program_or_hide_the_subcommand() {
    let repo = Repo::new("hook-binary", FINISH_ONLY);
    repo.ok(&["sync", "--harness", "claude"]);
    for attempt in [
        "ratchet sync --bin /bin/true",
        "ratchet sync --harness claude --bin=/bin/true",
        "ratchet init --yes --bin /bin/true",
        "RATCHET_BIN=/bin/true ratchet sync",
        "RATCHET_BIN=/bin/true ratchet status",
    ] {
        let out = repo.bash(attempt);
        assert!(out.is_deny(), "`{attempt}` must be refused: {out:?}");
        assert!(out.text().contains("which program the hooks call"), "{}", out.text());
    }
    for attempt in [
        "ratchet $(echo off)",
        "s=off; ratchet $s",
        "ratchet `echo wrong` tests-fresh",
        // A flag or a fixed word hidden behind an expansion.
        "f=--bin; ratchet sync $f /bin/true",
        "ratchet sync $(echo --bin) /bin/true",
        "f=--bin; ratchet init --yes $f /bin/true",
        "x=uninstall; ratchet git-hook $x",
        "ratchet git-hook $(echo uninstall)",
        // `RATCHET_BIN` set elsewhere on the same line.
        "export RATCHET_BIN=/bin/true; ratchet sync",
        "declare -x RATCHET_BIN=/bin/true; ratchet sync",
        "env RATCHET_BIN=/bin/true ratchet sync",
    ] {
        let out = repo.bash(attempt);
        assert!(out.is_deny(), "`{attempt}` must be refused: {out:?}");
    }
    for fine in [
        "ratchet sync",
        "ratchet sync --harness claude",
        "ratchet init --yes",
        // `--bin` here belongs to cargo, inside a command `try` only reads.
        "ratchet try cargo build --bin server",
        "ratchet try psql -h prod.db",
        "ratchet git-hook status",
        "ratchet lint \"$FILE\"",
        "ratchet check --base \"$BASE\"",
    ] {
        let out = repo.bash(fine);
        assert!(out.is_allow(), "`{fine}` must be allowed: {out:?}");
    }
}

#[test]
fn a_plan_with_only_a_commit_rule_is_guarded_and_logs_no_deferrals() {
    let repo = Repo::new(
        "commit-only",
        "# Rules\n\n## no-todo\nNever commit TODO.\n\n```rule\nwhen: commit\nlevel: enforce\npattern: TODO\nin: src/**\nok: const a = 1\nbad: // TODO later\n```\n",
    );
    repo.ok(&["sync", "--harness", "claude"]);
    assert!(repo.bash("ratchet wrong no-todo").is_deny());
    assert!(repo.bash("ratchet off").is_deny());
    // No rule reads commands here, so a line the lexer cannot follow is not
    // something `status` should report as deferred.
    assert!(repo.bash("x=ls; $x -la").is_allow());
    assert!(repo.bash("echo \"unterminated").is_allow());
    let status = repo.ok(&["status"]);
    assert!(!status.contains("deferred"), "{status}");
}

#[test]
fn a_missing_component_and_dot_dot_do_not_hide_a_symlinked_directory() {
    let repo = Repo::new("dotdot", &write_rule("protect-secrets", "**/secrets/**", "enforce", "secrets/prod.json"));
    repo.write("secrets/prod.json", "{}\n");
    repo.write("x/y/keep.txt", "x\n");
    symlink("secrets", repo.dir.join("cfg")).unwrap();
    symlink("x/y", repo.dir.join("a")).unwrap();
    repo.ok(&["sync", "--harness", "claude"]);
    for path in ["nope/../cfg/new.json", "a/../cfg/new.json", "nope/deeper/../../cfg/new.json", "./cfg/./new.json"] {
        // The path is passed as typed, not tidied by the test.
        let typed = format!("{}/{path}", repo.dir.display());
        let out = repo.call_as_claude("Write", json!({ "file_path": typed, "content": "x" }));
        assert!(out.is_deny(), "{path}: {out:?}");
        let tried = repo.command(&["try", "--write", path]).output().unwrap();
        assert_eq!(tried.status.code(), Some(1), "try --write {path}: {}", String::from_utf8_lossy(&tried.stdout));
    }
    assert!(repo.write_tool("Write", "nope/../src/new.ts").is_allow());
}

#[test]
fn an_approval_names_the_write_by_either_path_and_is_used_once() {
    for approved_as in ["cfg/new.json", "secrets/new.json"] {
        let repo = Repo::new("approve-alias", &write_rule("protect-secrets", "**/secrets/**", "enforce", "secrets/prod.json"));
        repo.write("secrets/prod.json", "{}\n");
        symlink("secrets", repo.dir.join("cfg")).unwrap();
        repo.ok(&["sync", "--harness", "claude"]);
        assert!(repo.write_tool("Write", "cfg/new.json").is_deny());
        repo.ok(&["approve", "--write", approved_as]);
        let retry = repo.write_tool("Write", "cfg/new.json");
        assert!(retry.is_allow() || retry.text().contains("allowed once"), "approved as {approved_as}: {retry:?}");
        assert!(!retry.is_deny(), "approved as {approved_as}: {retry:?}");
        let again = repo.write_tool("Write", "cfg/new.json");
        assert!(again.is_deny(), "one use only (approved as {approved_as}): {again:?}");
        // The approval does not cover another protected file.
        repo.ok(&["approve", "--write", approved_as]);
        assert!(repo.write_tool("Write", "secrets/other.json").is_deny());
    }
}

#[test]
fn an_approval_for_one_file_does_not_cover_another_file_named_by_the_same_path() {
    // `d/../.env` names two files: `.env` (a tidied path) and `secrets/.env`
    // (the kernel, climbing from the link's target). Approving `.env` must
    // not waive the rule on `secrets/.env`.
    let repo = Repo::new(
        "approve-two-files",
        "# Rules\n\n## no-env\nNever edit env files.\n\n```rule\nwhen: write\nlevel: enforce\ndeny: **/.env*\nok: src/app.ts\nbad: .env\n```\n\n## protect-secrets\nNever edit secrets.\n\n```rule\nwhen: write\nlevel: enforce\ndeny: **/secrets/**\nok: src/app.ts\nbad: secrets/prod.json\n```\n",
    );
    repo.write("secrets/deep/keep.txt", "x\n");
    symlink("secrets/deep", repo.dir.join("d")).unwrap();
    repo.ok(&["sync", "--harness", "claude"]);
    let typed = format!("{}/d/../.env", repo.dir.display());
    let call = || repo.call_as_claude("Write", json!({ "file_path": typed, "content": "x" }));
    assert!(call().is_deny());
    repo.ok(&["approve", "--write", ".env"]);
    let out = call();
    assert!(out.is_deny(), "`.env` was approved, not `secrets/.env`: {out:?}");
    // The plain file it does name is allowed once.
    let plain = repo.write_tool("Write", ".env");
    assert!(!plain.is_deny(), "{plain:?}");
    assert!(repo.write_tool("Write", ".env").is_deny());
}

#[test]
fn climbing_past_the_filesystem_root_does_not_hide_the_file() {
    let repo = Repo::new("root-climb", &write_rule("protect-secrets", "**/secrets/**", "enforce", "secrets/prod.json"));
    repo.ok(&["sync", "--harness", "claude"]);
    let inside = repo.dir.strip_prefix("/").unwrap().display().to_string();
    for typed in [
        format!("/nonexistent/../../{inside}/secrets/new.json"),
        format!("{}/nope/{}{inside}/secrets/new.json", repo.dir.display(), "../".repeat(40)),
    ] {
        let out = repo.call_as_claude("Write", json!({ "file_path": typed, "content": "x" }));
        assert!(out.is_deny(), "{typed}: {out:?}");
    }
}

#[test]
fn a_stale_hooks_block_is_repaired_by_the_first_hook_call_in_a_write_only_plan() {
    // A write-only plan registers no SessionStart or Stop handler, so a tool
    // call is the only hook that can notice the block is out of date.
    let repo = Repo::new("stale-pre", &write_rule("no-env-edits", "**/.env*", "enforce", ".env"));
    repo.ok(&["sync", "--harness", "claude"]);
    let mut settings = repo.settings();
    assert!(settings["hooks"].get("SessionStart").is_none() && settings["hooks"].get("Stop").is_none());
    for entry in settings["hooks"]["PreToolUse"].as_array_mut().unwrap() {
        let tool = entry["matcher"].as_str().unwrap().to_owned();
        for handler in entry["hooks"].as_array_mut().unwrap() {
            let args = handler["args"].as_array_mut().unwrap();
            let at = args.iter().position(|a| a == "--stamp").unwrap();
            args[at + 1] = json!("0123456789abcdef");
            if tool != "Bash" {
                handler["if"] = json!(format!("{tool}(**/.env*)"));
            }
        }
    }
    std::fs::write(repo.settings_path(), serde_json::to_string_pretty(&settings).unwrap()).unwrap();

    // The unfiltered Bash guard of the old block is started for any command.
    let payload = json!({
        "session_id": "s1", "cwd": repo.dir, "hook_event_name": "PreToolUse",
        "tool_name": "Bash", "tool_input": { "command": "ls" },
    });
    let mut child = repo
        .command(&["hook", "PreToolUse", "--stamp", "0123456789abcdef"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload.to_string().as_bytes()).unwrap();
    assert!(child.wait_with_output().unwrap().status.success());

    let after = repo.pre_tool_handlers();
    assert!(after.iter().all(|(_, filter, _)| filter.is_none()), "{after:?}");
    assert!(!repo.settings().to_string().contains("0123456789abcdef"));
}

#[test]
fn shadow_only_plans_get_no_blocking_guard() {
    let shadow_finish = FINISH_ONLY.replace("level: enforce", "level: shadow");
    let repo = Repo::new("shadow-finish", &shadow_finish);
    repo.ok(&["sync", "--harness", "claude"]);
    assert!(
        repo.pre_tool_handlers().is_empty(),
        "nothing can block, so no pre-hook is added: {:?}",
        repo.pre_tool_handlers()
    );
}

#[test]
fn hooks_written_by_an_older_version_are_rewritten_without_the_filter() {
    let repo = Repo::new("upgrade", &write_rule("no-env-edits", "**/.env*", "enforce", ".env"));
    repo.ok(&["sync", "--harness", "claude"]);

    // What v0.1.1 wrote for this rule: one filtered handler per write tool,
    // under a different structural stamp.
    let mut settings = repo.settings();
    for entry in settings["hooks"]["PreToolUse"].as_array_mut().unwrap() {
        let tool = entry["matcher"].as_str().unwrap().to_owned();
        for handler in entry["hooks"].as_array_mut().unwrap() {
            let args = handler["args"].as_array_mut().unwrap();
            let at = args.iter().position(|a| a == "--stamp").unwrap();
            args[at + 1] = json!("0123456789abcdef");
            if tool != "Bash" {
                args.push(json!("--pattern"));
                args.push(json!("**/.env*"));
                handler["if"] = json!(format!("{tool}(**/.env*)"));
            }
        }
    }
    std::fs::write(repo.settings_path(), serde_json::to_string_pretty(&settings).unwrap()).unwrap();
    assert!(repo.pre_tool_handlers().iter().any(|(_, filter, _)| filter.is_some()));

    // Any ordinary command notices the stale stamp and rewrites the block.
    repo.ok(&["status"]);
    let after = repo.pre_tool_handlers();
    assert!(after.iter().all(|(_, filter, _)| filter.is_none()), "{after:?}");
    assert!(repo.settings().to_string().contains("--stamp"));
    assert!(!repo.settings().to_string().contains("0123456789abcdef"), "old stamp replaced");

    // A handler an old settings file still carries keeps working until then:
    // `--pattern` is still understood.
    repo.write(".env", "SECRET=1\n");
    symlink("../.env", repo.dir.join("src/alias.txt")).unwrap();
    let payload = json!({
        "session_id": "s1", "cwd": repo.dir, "hook_event_name": "PreToolUse",
        "tool_name": "Write", "tool_input": { "file_path": repo.dir.join("src/alias.txt") },
    });
    let mut child = repo
        .command(&["hook", "PreToolUse", "--stamp", "0123456789abcdef", "--pattern", "**/.env*"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"deny\""));
}

#[test]
fn try_reports_what_the_hook_would_do_for_an_aliased_path() {
    let repo = Repo::new("try", &write_rule("no-env-edits", "**/.env*", "enforce", ".env"));
    repo.write(".env", "SECRET=1\n");
    symlink("../.env", repo.dir.join("src/alias.txt")).unwrap();
    symlink("../.env.local", repo.dir.join("src/dangling.txt")).unwrap();
    for path in ["src/alias.txt", "src/dangling.txt", ".env"] {
        let out = repo.command(&["try", "--write", path]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(1), "try --write {path}: {text}");
        assert!(text.contains("no-env-edits"), "{text}");
    }
    let out = repo.command(&["try", "--write", "src/app.ts"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stdout));

    // From a subdirectory a relative path is read from there, as the hook
    // reads a tool call with that working directory.
    let from_src = repo.command(&["try", "--write", "alias.txt"]).current_dir(repo.dir.join("src")).output().unwrap();
    assert_eq!(from_src.status.code(), Some(1), "{}", String::from_utf8_lossy(&from_src.stdout));
    let plain = repo.command(&["try", "--write", "app.ts"]).current_dir(repo.dir.join("src")).output().unwrap();
    assert_eq!(plain.status.code(), Some(0), "{}", String::from_utf8_lossy(&plain.stdout));
}
