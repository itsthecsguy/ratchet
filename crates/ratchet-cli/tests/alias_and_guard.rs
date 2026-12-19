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
            .env("RATCHET_DEADLINE_SCALE", "20")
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

// Linux only: the link targets are longer than macOS lets a path be.
#[cfg(target_os = "linux")]
#[test]
fn a_path_through_more_links_than_a_hook_call_resolves_is_denied_by_the_hook_and_try() {
    let repo = Repo::new("link-budget", READ_AND_WRITE);
    repo.ok(&["sync", "--harness", "claude"]);
    repo.write(".env", "SECRET=1\n");
    // A directory 150 levels deep, and a chain of 30 links, each of which
    // goes down it and back up five times before it names the next one:
    // the kernel follows the chain to `.env`, one hook call stops before.
    const DEPTH: usize = 150;
    const LINKS: usize = 30;
    std::fs::create_dir_all(repo.dir.join(vec!["a"; DEPTH].join("/"))).unwrap();
    let rounds = format!("{}{}", "a/".repeat(DEPTH), "../".repeat(DEPTH)).repeat(5);
    for i in 0..LINKS {
        let next = if i + 1 == LINKS { String::from(".env") } else { format!("l{}", i + 1) };
        symlink(format!("{rounds}{next}"), repo.dir.join(format!("l{i}"))).unwrap();
    }
    for (tool, flag) in [("Write", "--write"), ("Read", "--read")] {
        let input = json!({ "file_path": repo.dir.join("l0").to_str().unwrap(), "content": "x" });
        let hook = repo.call_as_claude(tool, input);
        assert!(hook.is_deny() && hook.text().contains("more symbolic links than one hook call resolves"), "{tool}: {hook:?}");
        let out = repo.command(&["try", flag, "l0"]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(1), "try {flag} l0: {stdout}");
        assert!(stdout.contains("more symbolic links than one hook call resolves"), "try {flag} l0: {stdout}");
    }
}

// ---- 0.1.2: shell write targets, read rules, unreadable lines ---------------

const READ_AND_WRITE: &str = "# Rules\n\n## no-env-edits\nNever edit env files.\n\n```rule\nwhen: write\nlevel: enforce\ndeny: **/.env*\nok: src/app.ts\nbad: .env\n```\n\n## no-env-reads\nNever read env files.\n\n```rule\nwhen: read\nlevel: enforce\ndeny: **/.env*\nok: src/app.ts\nbad: .env\n```\n";

#[test]
fn shell_writes_and_reads_through_a_link_are_judged_by_their_target() {
    let repo = Repo::new("shell-and-read", READ_AND_WRITE);
    repo.write(".env", "SECRET=1\n");
    symlink("../.env", repo.dir.join("src/alias.txt")).unwrap();
    symlink("../.env.local", repo.dir.join("src/dangling.txt")).unwrap();
    repo.ok(&["sync", "--harness", "claude"]);
    for (matcher, filter, is_async) in repo.pre_tool_handlers() {
        assert_eq!(filter, None, "{matcher} handler must not be filtered");
        assert!(!is_async, "{matcher}");
    }

    // Shell write targets.
    for command in [
        "echo X > .env",
        "echo X > src/alias.txt",
        "echo X >> src/dangling.txt",
        "cp /dev/null src/alias.txt",
        "tee src/alias.txt < /dev/null",
        "sed -i s/1/2/ src/alias.txt",
    ] {
        let out = repo.bash(command);
        assert!(out.is_deny(), "`{command}`: {out:?}");
    }
    assert!(repo.bash("echo X > src/new.ts").is_allow());

    // The Read tool.
    for rel in [".env", "src/alias.txt"] {
        let out = repo.call_as_claude("Read", json!({ "file_path": repo.dir.join(rel) }));
        assert!(out.is_deny(), "Read {rel}: {out:?}");
    }
    assert!(repo.call_as_claude("Read", json!({ "file_path": repo.dir.join("src/app.ts") })).is_allow());

    // `try` agrees with the hook.
    for args in [["try", "--read", "src/alias.txt"], ["try", "--write", "src/dangling.txt"]] {
        let out = repo.command(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", String::from_utf8_lossy(&out.stdout));
    }
    let out = repo.command(&["try", "echo X > src/alias.txt"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stdout));
}

#[test]
fn a_line_the_lexer_cannot_follow_does_not_hide_a_human_only_command() {
    let repo = Repo::new("opaque-tamper", FINISH_ONLY);
    repo.ok(&["sync", "--harness", "claude"]);
    for attempt in [
        "R=ratchet; $R off",
        "$(command -v ratchet) wrong tests-fresh",
        "\"$(command -v ratchet)\" uninstall",
        "ratchet demote tests-fresh --reason \"unterminated",
    ] {
        let out = repo.bash(attempt);
        assert!(out.is_deny(), "`{attempt}` must be refused: {out:?}");
        assert!(out.text().contains("Only the human can"), "{}", out.text());
    }
    // An unreadable line that does not name a human-only command passes.
    assert!(repo.bash("x=ls; $x -la").is_allow());
}

// ---- shell reads under `when: read` ---------------------------------------

const READ_ONLY: &str = "# Rules\n\n## no-env-reads\nNever read env files.\n\n```rule\nwhen: read\nlevel: enforce\ndeny: **/.env*\nok: src/app.ts\nbad: .env\n```\n";

fn read_repo(name: &str, guidance: &str) -> Repo {
    let repo = Repo::new(name, guidance);
    repo.write(".env", "SECRET=1\n");
    repo.write("README.md", "# readme mentions .env\n");
    repo.write("package.json", "{\"env\": 1}\n");
    symlink("../.env", repo.dir.join("src/alias.txt")).unwrap();
    repo.ok(&["sync", "--harness", "claude"]);
    repo
}

#[test]
fn a_read_rule_covers_the_ordinary_ways_a_shell_reads_a_file() {
    let repo = read_repo("shell-reads", READ_ONLY);
    for (matcher, filter, is_async) in repo.pre_tool_handlers() {
        assert_eq!(filter, None, "{matcher}");
        assert!(!is_async, "{matcher}");
    }
    for command in [
        "cat .env",
        "cat ./.env",
        "cat README.md .env",
        "head -n 5 .env",
        "tail -3 .env",
        "less .env",
        "grep SECRET .env",
        "grep -n SECRET < .env",
        "rg SECRET .env",
        "sed -n 1p .env",
        "awk '{print}' .env",
        "gawk -i .env '{print}' README.md",
        "cut -d= -f2 .env",
        "sort .env | uniq",
        "base64 .env",
        "xxd .env",
        "cp .env /tmp/copy.txt",
        "cp -t /tmp .env",
        "cp --target-directory=/tmp README.md .env",
        "dd if=.env of=/tmp/copy.txt",
        "source .env",
        ". .env",
        "set -a; source .env; set +a",
        "export $(cat .env | xargs)",
        "while read line; do echo \"$line\"; done < .env",
        "cat <> .env",
        "FOO=$(cat .env)",
        "sh -c 'cat .env'",
        "grep -f .env README.md",
        "[[ -f .env ]] && < .env cat",
        // through a link, and a wildcard that itself matches the rule's glob
        "cat src/alias.txt",
        "cat .env*",
        "cd src && cat .env",
    ] {
        let out = repo.bash(command);
        assert!(out.is_deny(), "`{command}` must be denied: {out:?}");
        assert!(out.text().contains("no-env-reads"), "`{command}`: {}", out.text());
    }
    for command in [
        "cat README.md",
        "cat src/app.ts",
        // the first plain argument of these is a pattern or a filter
        "grep .env README.md",
        "grep -rn '.env' src",
        "jq .env package.json",
        "sed -n '/.env/p' README.md",
        // flags and their values are not files, and neither is a pattern
        // given with `-e`
        "grep -e .env README.md",
        "grep -e '.*' README.md",
        "grep -A 5 .env README.md",
        "grep -B2 -m 1 .env README.md",
        "grep --exclude=.env foo README.md",
        "rg -g '*.md' .env README.md",
        "rg -t md .env README.md",
        "sed -e .env README.md",
        "jq --arg k v .env package.json",
        "rsync --exclude .env src/ /tmp/dst/",
        "sort -o .env README.md",
        "yq eval .env package.json",
        // naming the file is not reading it
        "ls -la .env",
        "echo .env",
        "test -f .env && echo yes",
        "git status",
        "cat *",
        "cd src && cat app.ts",
        // a comparison, not a redirect
        "[[ a < .env ]] && echo hi",
        "[[ a > .env ]] && echo hi",
    ] {
        let out = repo.bash(command);
        assert!(out.is_allow(), "`{command}` must be allowed: {out:?}");
    }
    // A long argument list is read to its end, quickly: every argument is
    // judged as typed however many there are (up to the lexer's limit on
    // the length of a command line, 64 KB).
    for count in [200, 3000, 8000] {
        let many = (0..count).map(|i| format!("f{i}")).collect::<Vec<_>>().join(" ");
        let started = std::time::Instant::now();
        let out = repo.bash(&format!("cat {many} .env"));
        assert!(out.is_deny(), "{count} arguments: {out:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "{count} arguments took {:?}", started.elapsed());
    }
}

#[test]
fn what_a_read_rule_does_not_follow_is_pinned() {
    // Documented limits. The hook reads the text of the line: it does not
    // run the shell's expansions. If one of these starts being denied,
    // update docs/GUIDE.md with it.
    let repo = read_repo("shell-read-limits", READ_ONLY);
    // An earlier `cd` was one of them until 0.3.0.
    for command in ["cd src && cat ../.env", "cd src; cat ../.env", "(cd src && cat ../.env)", "cd src && cd .. && cat .env"] {
        let out = repo.bash(command);
        assert!(out.is_deny(), "`{command}` reads .env: {out:?}");
    }
    for command in [
        "cat .e*",
        "cat {.env,README.md}",
        "python3 -c \"print(open('.env').read())\"",
        "echo .env | xargs cat",
        "grep -r SECRET .",
    ] {
        let out = repo.bash(command);
        assert!(out.is_allow(), "`{command}` is a documented limit: {out:?}");
    }
    // Symlinks are resolved for every file argument of a line, within the
    // budget of one hook call: a link named after 300 others is no longer
    // missed (0.3.0 and the first 0.4.0 build judged the 257th and later as typed).
    let filler = (0..300).map(|i| format!("f{i}")).collect::<Vec<_>>().join(" ");
    assert!(repo.bash(&format!("cat {filler} src/alias.txt")).is_deny());
    assert!(repo.bash(&format!("cat {filler} .env")).is_deny());
    assert!(repo.bash(&format!("cat src/alias.txt {filler}")).is_deny());
}

#[test]
fn shell_write_targets_are_judged_as_before() {
    // A shell write is judged by the path as written, resolved through
    // symlinks, from the directory the line starts in, or from the one an
    // earlier `cd` on the line moved to (since 0.3.0).
    let repo = Repo::new(
        "write-parity",
        "# Rules\n\n## no-secret-edits\nNever edit secrets.\n\n```rule\nwhen: write\nlevel: enforce\ndeny: secrets/**\nok: src/app.ts\nbad: secrets/key\n```\n",
    );
    repo.write("secrets/key", "k\n");
    symlink("secrets", repo.dir.join("cfg")).unwrap();
    repo.ok(&["sync", "--harness", "claude"]);
    for command in [
        "echo x > secrets/key",
        "echo x > cfg/key",
        "cd nope; echo x > secrets/key",
        "cd /tmp | echo x > secrets/key",
        "(echo x) > secrets/key",
        "{ echo x; } > secrets/key",
        "[[ -d secrets ]] && > secrets/key",
        "[[ -d secrets ]] && > secrets/key echo x",
        "cat <> secrets/key",
        "tee secrets/key < /dev/null",
    ] {
        let out = repo.bash(command);
        assert!(out.is_deny(), "`{command}` must be denied: {out:?}");
    }
    for command in ["echo x > src/new.ts", "[[ a > secrets/key ]] && echo hi", "cd src && echo x > key"] {
        let out = repo.bash(command);
        assert!(out.is_allow(), "`{command}`: {out:?}");
    }
    let out = repo.bash("cd secrets && echo x > key");
    assert!(out.is_deny(), "{out:?}");
}

const NO_MIGRATION_EDITS: &str = "# Rules\n\n## no-migration-edits\nNever edit applied migrations.\n\n```rule\nwhen: write\nlevel: enforce\ndeny: migrations/**\nok: src/app.ts\nbad: migrations/001.sql\n```\n\n## no-skill-edits\nSkills are edited by people.\n\n```rule\nwhen: write\nlevel: enforce\ndeny: \"**/SKILL.md\"\nok: src/app.ts\nbad: skills/a/SKILL.md\n```\n";

fn migrations_repo(name: &str, guidance: &str) -> Repo {
    let repo = Repo::new(name, guidance);
    repo.write("migrations/001.sql", "create table t (id int);\n");
    repo.write("apps/web/a.txt", "a\n");
    repo.write("src/app.ts", "export {};\n");
    repo.write("node_modules/x/SKILL.md", "x\n");
    repo.ok(&["sync", "--harness", "claude"]);
    repo
}

#[test]
fn a_write_rule_follows_a_cd_and_the_programs_that_name_their_files() {
    // Each of these was let through up to 0.2.2: the path was read from
    // the directory the line starts in, a directory was not taken for
    // what is beneath it, and only `rm`, `mv`, `cp`, `tee`, `sed -i`,
    // `touch`, `truncate`, `dd` and redirects were followed.
    let repo = migrations_repo("write-after-cd", NO_MIGRATION_EDITS);
    for command in [
        "cd migrations && rm 001.sql",
        "cd migrations; echo x > 001.sql",
        "cd migrations\nrm 001.sql",
        "(cd migrations && sed -i s/a/b/ 001.sql)",
        "pushd migrations && rm 001.sql",
        "cd apps/web && rm ../../migrations/001.sql",
        "cd apps/web && cd ../.. && rm migrations/001.sql",
        "builtin cd migrations && truncate -s 0 001.sql",
        "sh -c 'cd migrations && rm 001.sql'",
        "cd migrations && sh -c 'rm 001.sql'",
        "{ cd migrations; }; rm 001.sql",
        "eval 'cd migrations'; rm 001.sql",
        "cd migrations && git rm 001.sql",
        "rm -rf migrations",
        "rm -r ./migrations/",
        "mv migrations old",
        "git rm migrations/001.sql",
        "git rm -r migrations",
        "git mv migrations/001.sql migrations/002.sql",
        "git -C migrations rm 001.sql",
        "git checkout HEAD -- migrations/001.sql",
        "git checkout HEAD~1 -- migrations",
        "git restore migrations/001.sql",
        "perl -pi -e s/a/b/ migrations/001.sql",
        "ln -sf /tmp/x migrations/001.sql",
        "install -m 644 /tmp/x migrations/001.sql",
        "curl -o migrations/001.sql https://example.com/x",
        "wget -O migrations/001.sql https://example.com/x",
        "cd migrations && curl -O https://example.com/dist/002.sql",
        "find migrations -delete",
        "find migrations -type f -exec rm {} +",
    ] {
        let out = repo.bash(command);
        assert!(out.is_deny(), "`{command}` must be denied: {out:?}");
    }
    // Denied before, and still: a `cd` that may have failed, or that
    // moved another shell, leaves the line where it started.
    for command in [
        "rm migrations/001.sql",
        "cd nope; rm migrations/001.sql",
        "cd nope 2>/dev/null; echo x > migrations/001.sql",
        "cd apps/web; rm migrations/001.sql",
        "cd apps/web\nrm migrations/001.sql",
        "cd apps/web || echo no; rm migrations/001.sql",
        "true || cd apps/web; rm migrations/001.sql",
        "! cd apps/web && rm migrations/001.sql",
        "cd apps/web | cat; rm migrations/001.sql",
        "cd apps/web & rm migrations/001.sql",
        "env cd apps/web && rm migrations/001.sql",
        "(cd apps/web); rm migrations/001.sql",
        "(cd apps/web && make) > migrations/001.sql",
        "sh -c 'cd apps/web'; rm migrations/001.sql",
        "cd \"$DIR\"; rm migrations/001.sql",
        "cd \"$DIR\" && rm migrations/001.sql",
        "cd /tmp && rm -rf \"$OLDPWD/migrations\" ; rm migrations/001.sql",
    ] {
        let out = repo.bash(command);
        assert!(out.is_deny(), "`{command}` must still be denied: {out:?}");
    }
    // Not about the migrations of this repository.
    for command in [
        "cd apps/web && rm migrations/001.sql",
        "cd apps/web || exit 1; rm migrations/001.sql",
        "cd apps/web && echo hi > out.log",
        "cd migrations && cd .. && rm src/app.ts",
        "cd /tmp && rm -rf migrations",
        "cd migrations && ls",
        "rm -rf node_modules",
        "rm -rf apps",
        "cp -r apps/web src",
        "find . -name '*.pyc' -delete",
        "find migrations -name '*.sql'",
        "git checkout main",
        "git checkout migrations/add-users",
        "git checkout -- .",
        "git status",
        "curl https://example.com/migrations/001.sql",
        "perl -pe s/a/b/ migrations/001.sql",
    ] {
        let out = repo.bash(command);
        assert!(out.is_allow(), "`{command}` must be allowed: {out:?}");
    }
}

#[test]
fn a_cd_that_is_not_followed_stops_a_write_only_for_a_rule_that_asks() {
    // `cd "$DIR" && rm 001.sql` writes somewhere the line does not say.
    let lenient = migrations_repo("write-after-unknown-cd", NO_MIGRATION_EDITS);
    for command in ["cd \"$DIR\" && rm 001.sql", "cd - && echo x > 001.sql", "popd; rm 001.sql"] {
        let out = lenient.bash(command);
        assert!(out.is_allow(), "`{command}` is a documented limit without `on_opaque`: {out:?}");
    }
    let strict = migrations_repo(
        "write-after-unknown-cd-strict",
        &NO_MIGRATION_EDITS.replace("deny: migrations/**\n", "deny: migrations/**\non_opaque: deny\n"),
    );
    for command in ["cd \"$DIR\" && rm 001.sql", "cd - && echo x > 001.sql", "popd; rm 001.sql", "eval \"$SETUP\"; rm 001.sql"] {
        let out = strict.bash(command);
        assert!(out.is_deny(), "`{command}` must be denied under `on_opaque: deny`: {out:?}");
    }
    // Nothing written, a path that does not depend on the directory, or a
    // `cd` that is followed: nothing to ask, strict rule or not.
    for command in [
        "cd \"$(git rev-parse --show-toplevel)\" && cargo build",
        "cd \"$DIR\" && ls",
        "cd \"$DIR\" && echo hi > /tmp/out.log",
        "cd apps/web && echo hi > out.log",
        "cd \"$DIR\" && cd /tmp && rm -rf scratch",
    ] {
        let out = strict.bash(command);
        assert!(out.is_allow(), "`{command}` must be allowed: {out:?}");
    }
}

#[test]
fn a_removed_directory_reaches_a_rule_that_takes_every_file_in_it() {
    // `deny: **/migrations/**` names no directory by its leading words,
    // and takes every file of any `migrations` directory.
    let repo = migrations_repo("write-tree-anywhere", &NO_MIGRATION_EDITS.replace("deny: migrations/**\n", "deny: **/migrations/**\n"));
    repo.write("apps/web/migrations/001.sql", "create table u (id int);\n");
    for command in [
        "rm -rf apps/web/migrations",
        "rm -r migrations",
        "mv apps/web/migrations old",
        "git rm -r apps/web/migrations",
        "cd apps/web && rm -rf migrations",
        "find apps/web/migrations -delete",
        "cd apps/web && rm migrations/001.sql",
    ] {
        let out = repo.bash(command);
        assert!(out.is_deny(), "`{command}` must be denied: {out:?}");
    }
    // A directory above one is not listed to see what it holds, and a
    // directory beside one is not it.
    for command in ["rm -rf apps/web", "rm -rf node_modules", "rm -rf apps/web/src", "rm apps/web/a.txt"] {
        let out = repo.bash(command);
        assert!(out.is_allow(), "`{command}` must be allowed: {out:?}");
    }
}

#[test]
fn the_guard_pack_leaves_rules_and_hook_files_to_people() {
    // `ratchet add guard`: one write rule over the guidance files,
    // `.ratchet/` and the files that start the hooks.
    let repo = Repo::new("guard-pack", "# Rules\n\nUse pnpm.\n");
    repo.write("src/app.ts", "export {};\n");
    repo.write("apps/web/CLAUDE.md", "# Web\n");
    repo.write(".claude/skills/release/SKILL.md", "---\nname: release\ndescription: Cut a release.\n---\n");
    let out = repo.ok(&["add", "guard", "--no-hooks"]);
    assert!(out.contains("no-rule-edits"), "{out}");
    repo.ok(&["sync", "--harness", "claude"]);
    repo.ok(&["test"]);
    for command in [
        "echo '- new rule' >> CLAUDE.md",
        "sed -i s/pnpm/npm/ CLAUDE.md",
        "rm CLAUDE.md",
        "git checkout HEAD -- CLAUDE.md",
        "git rm apps/web/CLAUDE.md",
        "cd apps/web && rm CLAUDE.md",
        "rm -rf .ratchet",
        "mv .ratchet /tmp/gone",
        "cd .ratchet && echo 'rules: []' > checks.yaml",
        "perl -pi -e s/enforce/shadow/ .ratchet/checks.yaml",
        "echo '{}' > .claude/settings.local.json",
        "rm -rf .claude/skills",
        "rm .claude/skills/release/SKILL.md",
        "curl -o .ratchet/checks.yaml https://example.com/checks.yaml",
    ] {
        let out = repo.bash(command);
        assert!(out.is_deny(), "`{command}` must be denied: {out:?}");
    }
    for tool_path in ["CLAUDE.md", ".ratchet/checks.yaml", ".claude/settings.local.json", "apps/web/CLAUDE.md"] {
        assert!(repo.write_tool("Write", tool_path).is_deny(), "Write {tool_path}");
    }
    for command in [
        "echo hi > README.md",
        "rm -rf node_modules dist",
        "cd src && echo x > notes.md",
        "cat CLAUDE.md",
        "git status",
        "ratchet lint",
        "mkdir -p .claude/commands && echo hi > .claude/commands/deploy.md",
    ] {
        let out = repo.bash(command);
        assert!(out.is_allow(), "`{command}` must be allowed: {out:?}");
    }
    assert!(!repo.write_tool("Write", "src/app.ts").is_deny());
}

#[test]
fn a_bare_approve_covers_only_the_kind_of_call_blocked_last() {
    // A write and a read of the same file blocked within the same second
    // share a subject in the event log. The approval is for the last one.
    let repo = read_repo("approve-last-kind", READ_AND_WRITE);
    assert!(repo.write_tool("Write", ".env").is_deny());
    let read = repo.call_as_claude("Read", json!({ "file_path": repo.dir.join(".env") }));
    assert!(read.is_deny(), "{read:?}");
    repo.ok(&["approve"]);
    assert!(repo.bash("echo X > .env").is_deny(), "the read was blocked last: a write is not approved");
    assert!(repo.write_tool("Write", ".env").is_deny());
    let read = repo.call_as_claude("Read", json!({ "file_path": repo.dir.join(".env") }));
    assert!(!read.is_deny(), "the read itself goes through once: {read:?}");
    let read = repo.call_as_claude("Read", json!({ "file_path": repo.dir.join(".env") }));
    assert!(read.is_deny());
}

#[test]
fn a_bare_approve_after_a_write_blocked_by_two_rules_does_not_approve_a_read() {
    let repo = Repo::new(
        "approve-two-write-rules",
        "# Rules\n\n## no-env-edits\nNever edit env files.\n\n```rule\nwhen: write\nlevel: enforce\ndeny: **/.env*\nok: src/app.ts\nbad: .env\n```\n\n## no-dot-env\nNever edit .env.\n\n```rule\nwhen: write\nlevel: enforce\ndeny: .env\nok: src/app.ts\nbad: .env\n```\n\n## no-env-reads\nNever read env files.\n\n```rule\nwhen: read\nlevel: enforce\ndeny: **/.env*\nok: src/app.ts\nbad: .env\n```\n",
    );
    repo.write(".env", "SECRET=1\n");
    repo.ok(&["sync", "--harness", "claude"]);
    assert!(repo.bash("echo X > .env").is_deny());
    repo.ok(&["approve"]);
    assert!(repo.bash("cat .env").is_deny(), "the write was approved, not a read");
    let read_tool = repo.call_as_claude("Read", json!({ "file_path": repo.dir.join(".env") }));
    assert!(read_tool.is_deny(), "{read_tool:?}");
    assert!(!repo.bash("echo X > .env").is_deny(), "the write itself goes through once");
    assert!(repo.bash("echo X > .env").is_deny());
}

#[test]
fn a_shadow_read_rule_records_a_shell_read_without_blocking() {
    let repo = read_repo("shell-reads-shadow", &READ_ONLY.replace("level: enforce", "level: shadow"));
    let bash: Vec<_> = repo.pre_tool_handlers().into_iter().filter(|(m, _, _)| m == "Bash").collect();
    assert_eq!(bash, vec![("Bash".to_owned(), None, true)], "the shell hook runs in the background at shadow");
    // An async handler is started but cannot block: call it as registered.
    let payload = json!({
        "session_id": "s1", "cwd": repo.dir, "hook_event_name": "PreToolUse",
        "tool_name": "Bash", "tool_input": { "command": "cat .env" },
    });
    let stamp = repo.settings()["hooks"]["PreToolUse"][0]["hooks"][0]["args"][3].as_str().unwrap().to_owned();
    let mut child = repo
        .command(&["hook", "PreToolUse", "--stamp", &stamp, "--async"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.stdout.is_empty(), "{}", String::from_utf8_lossy(&out.stdout));
    let log = repo.ok(&["log"]);
    assert!(log.contains("no-env-reads"), "the shadow hit is recorded: {log}");
}

#[test]
fn approving_a_write_does_not_approve_a_read_of_the_same_file() {
    let repo = read_repo("read-vs-write", READ_AND_WRITE);
    assert!(repo.bash("cat .env").is_deny());
    repo.ok(&["approve", "--write", ".env"]);
    assert!(repo.bash("cat .env").is_deny(), "a write approval must not cover a shell read");
    let read_tool = repo.call_as_claude("Read", json!({ "file_path": repo.dir.join(".env") }));
    assert!(read_tool.is_deny(), "nor a Read tool call: {read_tool:?}");
    // It still covers the write it was given for, once.
    assert!(!repo.write_tool("Write", ".env").is_deny());
    assert!(repo.write_tool("Write", ".env").is_deny());
}

// ---- `ratchet approve`: what is stored is what the hook looks up ----------

const RUN_RULES: &str = "# Rules\n\n## no-push\nNever push.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: git push *\nok: git status\nbad: git push origin main\n```\n\n## no-psql\nNever run psql.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: psql *\nok: git status\nbad: psql -h prod.db\n```\n\n## no-npm\nNever npm.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: npm *\nok: pnpm add zod\nbad: npm install zod\n```\n\n## no-env-edits\nNever edit env files.\n\n```rule\nwhen: write\nlevel: enforce\ndeny: **/.env*\nok: src/app.ts\nbad: .env\n```\n\n## no-env-reads\nNever read env files.\n\n```rule\nwhen: read\nlevel: enforce\ndeny: **/.env*\nok: src/app.ts\nbad: .env\n```\n";

/// Denied, approved with `approve_args`, allowed `uses` times, then denied.
fn round_trip(repo: &Repo, blocked: &str, approve_args: &[&str], uses: usize) {
    repo.ok(&["approve", "--clear"]);
    assert!(repo.bash(blocked).is_deny(), "`{blocked}` should start out denied");
    let mut args = vec!["approve"];
    args.extend_from_slice(approve_args);
    let said = repo.ok(&args);
    for n in 0..uses {
        let out = repo.bash(blocked);
        assert!(!out.is_deny(), "`{blocked}` after `ratchet {}` (use {}): {out:?}\n{said}", args.join(" "), n + 1);
    }
    let out = repo.bash(blocked);
    assert!(out.is_deny(), "`{blocked}` must be denied again after {uses} use(s): {out:?}");
}

#[test]
fn approve_round_trips_for_every_shape_of_blocked_command() {
    let repo = read_repo("approve-round-trips", RUN_RULES);
    // The documented form: a quoted command, then Ratchet's flags.
    round_trip(&repo, "git push origin main", &["git push origin main", "--uses", "1", "--ttl", "2m"], 1);
    round_trip(&repo, "git push origin main", &["git push origin main", "--uses=2"], 2);
    round_trip(&repo, "git push origin main", &["--ttl", "5m", "git", "push", "origin", "main"], 1);
    round_trip(&repo, "git push origin main", &["--uses", "3", "--", "git", "push", "origin", "main"], 3);
    // Separate words, one of them quoted on the command line.
    round_trip(&repo, "psql -h prod.db -c 'select 1'", &["psql", "-h", "prod.db", "-c", "select 1"], 1);
    round_trip(&repo, "psql -h prod.db -c 'select 1'", &["psql -h prod.db -c 'select 1'"], 1);
    // One command of a compound line is what is blocked.
    round_trip(&repo, "cd src && npm install lodash", &["cd src && npm install lodash"], 1);
    round_trip(&repo, "cd src && npm install lodash", &["npm install lodash"], 1);
    // A shell write and a shell read are blocked for the file, not the text.
    round_trip(&repo, "echo X > .env", &["echo X > .env"], 1);
    round_trip(&repo, "cat .env", &["cat .env"], 1);
    round_trip(&repo, "cat src/alias.txt", &["cat src/alias.txt"], 1);
    // The bare form approves the most recently blocked call.
    round_trip(&repo, "cat .env", &[], 1);
    round_trip(&repo, "echo X > .env", &[], 1);
    round_trip(&repo, "git push origin main", &[], 1);
    // `--rule` narrows the approval to that rule.
    round_trip(&repo, "git push origin main", &["--rule", "no-push", "git push origin main"], 1);
    repo.ok(&["approve", "--clear"]);
    repo.ok(&["approve", "--rule", "no-npm", "git push origin main"]);
    assert!(repo.bash("git push origin main").is_deny(), "an approval scoped to another rule does not apply");
}

#[test]
fn approve_keeps_a_commands_own_flags_and_reads_ratchets_only_after_a_quoted_command() {
    let repo = read_repo("approve-flags", RUN_RULES);
    let subjects = |args: &[&str]| -> (Vec<String>, Value) {
        repo.ok(&["approve", "--clear"]);
        let mut all = vec!["approve", "--json"];
        all.extend_from_slice(args);
        let v: Value = serde_json::from_str(&repo.ok(&all)).unwrap();
        (v["subjects"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_owned()).collect(), v)
    };
    // The command's own flags survive, even ones Ratchet also has.
    assert_eq!(subjects(&["prettier", "--write", "src/a.ts"]).0, ["prettier --write src/a.ts"]);
    assert_eq!(subjects(&["eslint", "src", "--rule", "quotes: 2"]).0, ["eslint src --rule 'quotes: 2'"]);
    assert_eq!(subjects(&["--", "make", "--ttl", "5m"]).0, ["make --ttl 5m"]);
    assert_eq!(subjects(&["--", "make test", "--ttl", "5m"]).0, ["'make test' --ttl 5m"]);
    assert_eq!(subjects(&["make", "--ttl", "5m"]).0, ["make --ttl 5m"], "unquoted words are all the command");
    assert_eq!(subjects(&["git push origin main", "origin2"]).0, ["'git push origin main' origin2"]);
    // After one quoted command, Ratchet's flags are flags.
    let (subs, v) = subjects(&["git push origin main", "--uses", "4", "--ttl", "10m"]);
    assert_eq!(subs, ["git push origin main"]);
    assert_eq!((v["remaining"].as_u64(), v["ttl_secs"].as_u64()), (Some(4), Some(600)));
    let (subs, v) = subjects(&["--ttl", "5m", "git", "push", "origin", "main"]);
    assert_eq!(subs, ["git push origin main"]);
    assert_eq!(v["ttl_secs"].as_u64(), Some(300));
    // A bad value there is an error, not a silent part of the command.
    let bad = repo.command(&["approve", "git push origin main", "--uses", "many"]).output().unwrap();
    assert!(!bad.status.success());
    // A command no rule blocks is stored as written, with a note.
    let said = repo.ok(&["approve", "ls", "-la"]);
    assert!(said.contains("no rule blocks") && said.contains("ls -la"), "{said}");
}

#[test]
fn try_reports_the_human_only_denials_the_hook_gives() {
    let repo = Repo::new("try-guard", FINISH_ONLY);
    repo.ok(&["sync", "--harness", "claude"]);
    for (line, why) in [
        ("ratchet off", "Only the human can disable"),
        ("ratchet approve", "Only the human can approve"),
        ("npx ratchet wrong tests-fresh", "Only the human can disable"),
        ("ratchet sync --bin /bin/true", "which program the hooks call"),
        ("ratchet update --version v0.1.0", "which program the hooks call"),
        ("ratchet hook Stop", "Only the harness runs `ratchet hook`"),
        ("$(echo ratchet) off", "Only the human can disable"),
        ("ratchet --color never off", "Only the human can disable"),
        ("ratchet --color never hook Stop", "Only the harness runs `ratchet hook`"),
        ("ratchet --color never update --version v0.1.0", "which program the hooks call"),
        ("uv run ratchet hook Stop", "Only the harness runs `ratchet hook`"),
        ("mise exec -- ratchet off", "Only the human can disable"),
        ("ratchet hook Stop --help", "Only the harness runs `ratchet hook`"),
    ] {
        let hook = repo.bash(line);
        assert!(hook.is_deny() && hook.text().contains(why), "hook on `{line}`: {hook:?}");
        let out = repo.command(&["try", line]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(1), "try `{line}`: {stdout}");
        assert!(stdout.contains("human-only") && stdout.contains(why), "try `{line}`: {stdout}");
        assert!(stdout.contains("deny (dry-run"), "try `{line}`: {stdout}");

        let out = repo.command(&["try", "--json", line]).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "try --json `{line}`");
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["decision"], "deny", "{doc}");
        assert_eq!(doc["findings"][0]["rule_id"], "human-only", "{doc}");
        assert_eq!(doc["findings"][0]["level"], "enforce", "{doc}");
        assert!(doc["findings"][0]["message"].as_str().unwrap().contains(why), "{doc}");
    }
    // What the guard lets through, `try` lets through too.
    for line in [
        "ratchet status",
        "ratchet update --check",
        "echo ratchet off",
        "ratchet --color never update --check",
        "ratchet hook --help",
        "uv run pytest",
    ] {
        assert!(repo.bash(line).is_allow(), "hook on `{line}`");
        let out = repo.command(&["try", line]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(0), "try `{line}`: {stdout}");
        assert!(stdout.contains("allow"), "try `{line}`: {stdout}");
    }
}
