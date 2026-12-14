//! Fixes of 0.4.0 to what the PreToolUse hook matches, each driven through
//! the binary with the payload on a pipe, the way a harness reaches it.

mod common;

use common::{is_deny, Out, TestRepo};
use serde_json::{json, Value};

/// A repository with one guidance file, and `HOME` kept beside it.
fn repo(tag: &str, agents: &str) -> TestRepo {
    let repo = TestRepo::new("v040-core", tag);
    std::fs::create_dir_all(repo.base.join("home")).unwrap();
    repo.write("AGENTS.md", agents);
    repo
}

/// `ratchet hook PreToolUse [extra]` for one tool call.
fn pre(repo: &TestRepo, extra: &[&str], tool_name: &str, tool_input: Value) -> Out {
    let payload = json!({
        "session_id": "s1",
        "cwd": repo.dir,
        "hook_event_name": "PreToolUse",
        "tool_name": tool_name,
        "tool_use_id": "t1",
        "tool_input": tool_input,
    });
    let mut args = vec!["hook", "PreToolUse"];
    args.extend_from_slice(extra);
    let mut cmd = repo.cmd(&args);
    cmd.env("HOME", repo.base.join("home"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), payload.to_string().as_bytes()).unwrap();
    let out = Out::from_output(child.wait_with_output().unwrap());
    assert_eq!(out.code, 0, "{}", out.stderr);
    out
}

fn bash(repo: &TestRepo, command: &str) -> Out {
    pre(repo, &[], "Bash", json!({ "command": command }))
}

/// A guidance file with one enforced rule.
fn rule(id: &str, sentence: &str, body: &str) -> String {
    format!("# Rules\n\n## {id}\n\n{sentence}\n\n```rule\n{body}```\n")
}

/// Audit finding (accuracy-1): `deny: git clean -fd` stopped that spelling
/// only, and the most common one, `git clean -fdx`, ran.
#[test]
fn a_rule_on_a_cluster_of_switches_stops_every_spelling_of_it() {
    let repo = repo(
        "clean",
        &rule(
            "no-git-clean",
            "Do not run `git clean -fd`: it deletes untracked work.",
            "when: run\nlevel: enforce\ndeny: git clean -fd\nok: git clean -n\nbad: git clean -fd\nbad: git clean -fdx\n",
        ),
    );
    for line in [
        "git clean -fd",
        "git clean -df",
        "git clean -fdx",
        "git clean -xdf",
        "git clean -f -d",
        "git clean -d -f",
        "git clean --force -d",
        "git -C . clean -d -x -f",
        "cd sub && git clean -dfx",
    ] {
        assert!(is_deny(&bash(&repo, line)), "{line} was allowed");
    }
    for line in ["git clean -n", "git clean -f", "git clean -d -n", "git clean -f -e -d", "git status"] {
        assert!(!is_deny(&bash(&repo, line)), "{line} was denied");
    }
    // `ratchet lint` agrees with the hook on the rule's own examples.
    let lint = repo.run(&["lint", "AGENTS.md"]);
    assert_eq!(lint.code, 0, "{}", lint.combined());
}
