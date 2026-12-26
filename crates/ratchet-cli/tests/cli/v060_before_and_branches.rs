//! 0.6.0: `before:` (a finish rule that also holds a command back),
//! `on_branch:` and `unless:`, through the hook and the commands around it.

use crate::common::{git, TestRepo};
use serde_json::json;

const AGENTS: &str = "\
# Guide

## tests-first

Run the tests before committing.

```rule
when: finish
level: enforce
require: cargo test
after: src/**
before: git commit, gh pr create
ok: edit src/a.rs -> run cargo test -> run git commit -m x -> stop
bad: edit src/a.rs -> run git commit -m x
```

## no-commit-on-main

Never commit on `main`.

```rule
when: run
level: enforce
deny: git commit
on_branch: main, release/*
say: Commit on a branch of your own.
ok: git status
bad: git commit -m x
```
";

const SIGN_OFF: &str = "\
# Guide

## sign-off

Sign off every commit.

```rule
when: run
level: enforce
deny: git commit
unless: -s, --signoff
say: Sign off with -s.
ok: git commit -s -m x
bad: git commit -m x
```
";

/// On `main`, with one commit.
fn repo(tag: &str, guide: &str) -> TestRepo {
    let repo = TestRepo::new("v060", tag);
    repo.git(&["checkout", "-q", "-B", "main"]);
    repo.write("AGENTS.md", guide);
    repo.write("src/a.rs", "fn a() {}\n");
    repo.commit("init");
    repo
}

fn start(repo: &TestRepo) {
    let out = repo.hook("SessionStart", &[], &json!({ "session_id": "s1", "cwd": repo.path(), "hook_event_name": "SessionStart", "source": "startup" }));
    assert_eq!(out.code, 0, "{}", out.combined());
}

fn ran(repo: &TestRepo, command: &str) {
    let payload = json!({
        "session_id": "s1", "cwd": repo.path(), "hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_use_id": "t",
        "tool_input": { "command": command }, "tool_response": { "stdout": "", "stderr": "", "interrupted": false },
    });
    assert_eq!(repo.hook("PostToolUse", &[], &payload).code, 0);
}

/// The rule that denies `command`, or `None`.
fn denied(repo: &TestRepo, command: &str) -> Option<String> {
    denied_with(repo, command, &[])
}

fn denied_with(repo: &TestRepo, command: &str, envs: &[(&str, Option<&str>)]) -> Option<String> {
    let payload = json!({
        "session_id": "s1", "cwd": repo.path(), "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_use_id": command,
        "tool_input": { "command": command },
    });
    let out = repo.hook_raw("PreToolUse", &[], &payload.to_string(), envs);
    assert_eq!(out.code, 0, "{}", out.combined());
    if !out.stdout.contains("\"deny\"") {
        return None;
    }
    let reason = out.json()["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap().to_owned();
    let rule = reason.lines().find_map(|l| l.trim_start().strip_prefix("rule ")).unwrap_or(&reason);
    Some(rule.split_whitespace().next().unwrap().to_owned())
}

#[test]
fn a_commit_waits_for_the_tests() {
    let repo = repo("before", AGENTS);
    repo.git(&["checkout", "-q", "-b", "topic"]);
    start(&repo);
    assert_eq!(denied(&repo, "git commit -m x"), None, "nothing changed yet");
    repo.write("README.md", "changed\n");
    assert_eq!(denied(&repo, "git commit -m x"), None, "nothing the tests are about");
    repo.write("src/a.rs", "fn a() { 1 }\n");
    assert_eq!(denied(&repo, "git add -A && git commit -m x").as_deref(), Some("tests-first"));
    assert_eq!(denied(&repo, "gh pr create --fill").as_deref(), Some("tests-first"));
    assert_eq!(denied(&repo, "git push"), None);
    assert_eq!(denied(&repo, "cargo test && git commit -m x"), None);
    assert_eq!(denied(&repo, "cargo test; git commit -m x").as_deref(), Some("tests-first"));
    ran(&repo, "cargo test");
    assert_eq!(denied(&repo, "git commit -m x"), None);
    // What was committed was tested: a pull request may follow.
    repo.commit("work");
    assert_eq!(denied(&repo, "gh pr create --fill"), None);
    repo.write("src/a.rs", "fn a() { 2 }\n");
    assert_eq!(denied(&repo, "git commit -am y").as_deref(), Some("tests-first"));
}

/// A run after the rebase counts, though the session began on commits that
/// are gone; and without one, the upstream's files are not the session's.
#[test]
fn a_rebased_branch_is_judged_by_its_own_changes() {
    let repo = repo("rebase", AGENTS);
    repo.git(&["checkout", "-q", "-b", "topic"]);
    repo.write("src/mine.rs", "fn mine() {}\n");
    repo.commit("mine");
    start(&repo);
    let onto_upstream = |n: u32| {
        repo.git(&["checkout", "-q", "main"]);
        repo.write(&format!("src/theirs{n}.rs"), "fn theirs() {}\n");
        repo.commit("theirs");
        repo.git(&["checkout", "-q", "topic"]);
        repo.git(&["rebase", "-q", "main"]);
    };
    onto_upstream(1);
    repo.write("src/a.rs", "fn a() { 1 }\n");
    ran(&repo, "cargo test");
    assert_eq!(denied(&repo, "git commit -am x"), None);
    repo.commit("tested");
    onto_upstream(2);
    assert_eq!(denied(&repo, "gh pr create --fill"), None, "the session has nothing uncommitted of its own");
    repo.write("src/a.rs", "fn a() { 2 }\n");
    assert_eq!(denied(&repo, "git commit -am x").as_deref(), Some("tests-first"));
    ran(&repo, "cargo test");
    assert_eq!(denied(&repo, "git commit -am x"), None);
}

/// Without `git` the changes cannot be read: the commit goes through and the
/// log says so, unless the rule fails closed.
#[test]
fn a_gate_that_cannot_look_lets_the_command_through_and_says_so() {
    let no_git: &[(&str, Option<&str>)] = &[("PATH", Some("/nonexistent"))];
    let open = repo("no-git", AGENTS);
    open.git(&["checkout", "-q", "-b", "topic"]);
    start(&open);
    open.write("src/a.rs", "fn a() { 1 }\n");
    assert_eq!(denied(&open, "git commit -m x").as_deref(), Some("tests-first"));
    assert_eq!(denied_with(&open, "git commit -m x", no_git), None);
    let log = open.ok(&["log"]);
    assert!(log.contains("not held back"), "{log}");

    let closed = repo("no-git-closed", &AGENTS.replace("before: git commit", "fail_closed: true\nbefore: git commit"));
    closed.git(&["checkout", "-q", "-b", "topic"]);
    start(&closed);
    closed.write("src/a.rs", "fn a() { 1 }\n");
    assert!(denied_with(&closed, "git commit -m x", no_git).is_some());
    assert_eq!(denied_with(&closed, "git status", no_git), None);
}

#[test]
fn a_branch_rule_follows_the_line_and_the_directory() {
    let repo = repo("branch", AGENTS);
    let other = repo.path().parent().unwrap().join("wt");
    repo.git(&["worktree", "add", "-q", "-b", "topic", other.to_str().unwrap()]);
    let away = other.to_str().unwrap().replace('\\', "/");
    start(&repo);
    let main = Some("no-commit-on-main".to_owned());
    assert_eq!(denied(&repo, "git commit -m x"), main);
    assert_eq!(denied(&repo, "git switch -c fix/a && git commit -m x"), None);
    assert_eq!(denied(&repo, "git checkout -b fix/a; git commit -m x"), None);
    assert_eq!(denied(&repo, &format!("git -C {away} commit -m x")), None);
    assert_eq!(denied(&repo, &format!("cd {away} && git commit -m x")), None);
    assert_eq!(denied(&repo, "bash -c 'git commit -m x'"), main);
    repo.git(&["checkout", "-q", "-b", "release/1.2"]);
    assert_eq!(denied(&repo, "git commit -m x"), main);
    repo.git(&["checkout", "-q", "-b", "fix/b"]);
    assert_eq!(denied(&repo, "git commit -m x"), None);
    assert_eq!(denied(&repo, "git switch main && git commit -m x"), main);
    // The second commit of the line is the one on `main`.
    assert_eq!(denied(&repo, "git commit -m x; git switch main; git commit -m y"), main);
    repo.git(&["checkout", "-q", "--detach"]);
    assert_eq!(denied(&repo, "git commit -m x"), None);
}

/// A branch that is there already cannot be made again, so a line that goes on
/// all the same commits where it was. A new one is made and gone to.
#[test]
fn a_branch_that_may_not_be_made_leaves_the_line_where_it_was() {
    let repo = repo("branch-taken", AGENTS);
    repo.git(&["branch", "topic"]);
    repo.git(&["branch", "team/a"]);
    start(&repo);
    let main = Some("no-commit-on-main".to_owned());
    for line in [
        "git checkout -b fix/a; git commit -m x",
        "git checkout -b fix/a\ngit add .\ngit commit -m x",
        "git checkout -b fix/a 2>&1 | tail -1; git commit -m x",
        "git checkout -b topic && git commit -m x",
        "git checkout -b topic 2>/dev/null || git checkout topic\ngit commit -m x",
        "git branch -D topic 2>/dev/null; git checkout -b topic; git commit -m x",
        "git switch topic; git commit -m x",
        "NAME=x; git checkout -b \"$NAME\"; git commit -m x",
        "git checkout -b \"fix-$(date +%s)\"\ngit commit -m x",
        "git branch -m fix/a && git commit -m x",
        "git switch topic || git switch -c topic && git commit -m x",
        "git show-ref -q fix/a || git checkout -b fix/a && git commit -m x",
        "git show-ref -q topic || { git checkout -b topic && git commit -m x; }",
        "if git show-ref -q topic; then git checkout topic; else git checkout -b topic; fi; git commit -m x",
        // The names are not on the line, or are parts of the new one.
        "B=topic; git branch -D $B; git checkout -b topic; git commit -m x",
        "git branch -D $(git branch --list 'top*'); git checkout -b topic; git commit -m x",
        "git branch | grep -v main | xargs git branch -D; git checkout -b topic; git commit -m x",
        "for b in topic; do git branch -D \"$b\"; done; git checkout -b topic; git commit -m x",
        "git branch -D team/a; git checkout -b team; git commit -m x",
        "git switch -C topic; git commit -m x",
    ] {
        assert_eq!(denied(&repo, line), None, "{line}");
    }
    for line in [
        "git checkout -b topic; git commit -m x",
        "git checkout -b topic\ngit commit -m x",
        "git switch -c topic || true; git commit -m x",
        "git checkout -b team; git commit -m x",
        "git checkout -fbtopic; git commit -m x",
        "git branch -m topic; git commit -m x",
        "git branch -m topic || true; git commit -m x",
        "git switch @ --; git commit -m x",
        "git switch -C team; git commit -m x",
        "git switch -C a..b; git commit -m x",
        // `&&` runs the commit where the guard before `||` succeeds.
        "git show-ref -q topic || git branch -m topic && git commit -m x",
        "git rev-parse -q --verify topic || git branch -M topic && git add . && git commit -m x",
        "test -d src || git branch -m new && git commit -m x",
        "git rev-parse -q --verify topic || git checkout -b topic && git commit -m x",
        "test -d src || sh -c 'git add . && git branch -m new' && git commit -m x",
        "[ -n \"$(git branch --list topic)\" ] || git checkout -b topic && git commit -m x",
    ] {
        assert_eq!(denied(&repo, line), main, "{line}");
    }
}

/// The first commit of a repository has to go somewhere.
#[test]
fn the_first_commit_is_not_held_to_a_branch_rule() {
    let repo = TestRepo::new("v060", "unborn");
    repo.git(&["checkout", "-q", "-B", "main"]);
    repo.write("AGENTS.md", AGENTS);
    assert_eq!(denied(&repo, "git add . && git commit -m init"), None);
    repo.commit("init");
    assert_eq!(denied(&repo, "git commit -m x").as_deref(), Some("no-commit-on-main"));
}

/// Refs that are not files. Skipped by a `git` that has no reftable.
#[test]
fn a_reftable_repository_has_branches_too() {
    let scratch = crate::common::ScratchDir::new("v060", "reftable");
    let probe = crate::common::git_command(&scratch.path).args(["init", "-q", "-b", "main", "--ref-format=reftable"]).output().unwrap();
    if !probe.status.success() {
        return;
    }
    scratch.write("AGENTS.md", AGENTS);
    git(&scratch.path, &["add", "."]);
    git(&scratch.path, &["commit", "-q", "-m", "init"]);
    git(&scratch.path, &["branch", "topic"]);
    let repo = TestRepo::new("v060", "reftable-state");
    let decision = |line: &str| repo.run_in(&scratch.path, &["try", "--json", line]).json()["decision"].as_str().unwrap().to_owned();
    assert_eq!(decision("git commit -m x"), "deny");
    assert_eq!(decision("git checkout topic && git commit -m x"), "allow");
}

#[test]
fn a_flag_lets_the_command_through() {
    let repo = repo("unless", SIGN_OFF);
    for (line, stopped) in [
        ("git commit -m x", true),
        ("git commit -s -m x", false),
        ("git commit -asm x", false),
        ("git commit --signoff -m x", false),
        ("git commit -m -s", true),
        ("git commit -s -m x && git commit -m y", true),
        ("git status -s", false),
    ] {
        assert_eq!(denied(&repo, line).is_some(), stopped, "{line}");
    }
}

#[test]
fn try_approve_and_show_know_the_new_keys() {
    let repo = repo("commands", AGENTS);
    repo.git(&["checkout", "-q", "-b", "topic"]);
    let doc = repo.run(&["try", "--json", "git commit -m x"]).json();
    assert_eq!(doc["decision"], "allow");
    assert_eq!(doc["held"], json!([{ "rule_id": "tests-first", "level": "enforce", "command": "git commit -m x", "until": "cargo test" }]));
    assert_eq!(repo.run(&["try", "--json", "git status"]).json()["held"], json!([]));
    let text = repo.ok(&["try", "git commit -m x"]);
    assert!(text.contains("before: tests-first (enforce): in a session, `git commit -m x` waits until `cargo test` has passed"), "{text}");

    start(&repo);
    repo.write("src/a.rs", "fn a() { 1 }\n");
    assert!(denied(&repo, "git add . && git commit -m x").is_some());
    repo.ok(&["approve", "git add . && git commit -m x"]);
    assert_eq!(denied(&repo, "git add . && git commit -m x"), None);
    assert!(denied(&repo, "git commit -m x").is_some(), "approved once");

    let shown = repo.ok(&["show", "tests-first"]);
    assert!(shown.contains("before      git commit, gh pr create"), "{shown}");
    let shown = repo.ok(&["show", "no-commit-on-main"]);
    assert!(shown.contains("on_branch   main, release/*"), "{shown}");
}

/// What a rule denies on one branch, the guide may ask for on the others.
#[test]
fn lint_and_audit_do_not_take_a_branch_rule_for_a_general_one() {
    let guide = format!("{AGENTS}\n## Steps\n\nRun `git commit -m \"...\"` when the change is ready.\n");
    let repo = repo("lint", &guide);
    let lint = repo.run(&["lint", "--all"]).combined();
    assert!(!lint.contains("W110") && !lint.contains("E005"), "{lint}");
    let audit = repo.run(&["audit", "--json"]).json();
    assert_eq!(audit["rules_not_judged"], json!(["no-commit-on-main"]), "{audit}");
}
