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

const STRICT_NPM: &str = "when: run\nlevel: enforce\ndeny: npm *\non_opaque: deny\nok: pnpm install\nbad: npm install\n";

/// Audit finding (unwrap-12): with `on_opaque: deny`, a git shell alias
/// (`alias.p='!npm i'`) ran the command the rule is about.
#[test]
fn a_strict_rule_reads_a_git_shell_alias_and_a_named_value() {
    let repo = repo("alias", &rule("no-npm", "Use pnpm, never npm.", STRICT_NPM));
    for line in [
        "git -c alias.p='!npm i' p",
        "git config alias.x '!npm i' && git x",
        "git config --global alias.x '!npm install lodash'",
        "git -c alias.p='!sh -c \"npm i\"' p",
        "git -c alias.n='!npm' n install",
        "mytool X='npm i'",
        "mytool --run='!npm i'",
        // As in 0.3.0: the whole word, read as a script.
        "mytool MSG='run npm i'",
        "mytool --run='npm install'",
    ] {
        let reason = bash(&repo, line);
        assert!(is_deny(&reason), "{line} was allowed");
        assert!(reason.stdout.contains("no-npm") && reason.stdout.contains("on_opaque: deny"), "{line}: {}", reason.stdout);
    }
    for line in [
        "git -c core.editor=vim commit",
        "git -c alias.p='!pnpm i' p",
        "git config alias.st status",
        "git commit -m '!npm i is gone'",
        "mytool --registry=npm install",
        "mytool --note '!important: we moved from npm to pnpm'",
        "mytool X=npm",
        "pnpm install",
    ] {
        assert!(!is_deny(&bash(&repo, line)), "{line} was denied");
    }
}

/// Audit finding (paths-7): Claude Code's `Grep` tool printed a file that a
/// `when: read` rule kept from `Read` and from `grep` in the shell.
#[test]
fn the_grep_tool_is_a_read_of_the_file_it_names() {
    let agents = rule(
        "no-env-reads",
        "Never read `.env`.",
        "when: read\nlevel: enforce\ndeny: .env\nok: src/a.rs\nbad: .env\n",
    ) + &rule("no-grep-tool", "Do not use the Grep tool.", "when: tool\nlevel: enforce\ndeny: Grep\nok: Read\nbad: Grep\n")
        .replace("# Rules\n\n", "");
    let repo = repo("grep", &agents);
    repo.write(".env", "SECRET=1\n");
    repo.write("src/a.rs", "fn main() {}\n");
    let env = repo.dir.join(".env").to_str().unwrap().to_owned();
    for input in [
        json!({ "pattern": "SECRET", "path": ".env", "output_mode": "content" }),
        json!({ "pattern": ".", "path": env }),
        json!({ "pattern": ".", "path": "./src/../.env", "-n": true }),
    ] {
        let out = pre(&repo, &[], "Grep", input.clone());
        assert!(is_deny(&out), "{input} was allowed: {}", out.stdout);
        assert!(out.stdout.contains("blocked read of `.env`") && out.stdout.contains("no-env-reads"), "{}", out.stdout);
    }
    // A search of a directory, or of the working directory, is the
    // recursive search a read rule does not follow.
    for input in [
        json!({ "pattern": "SECRET", "path": "src" }),
        json!({ "pattern": "SECRET" }),
        json!({ "pattern": "SECRET", "path": repo.dir.join("src/a.rs") }),
    ] {
        assert!(!is_deny(&pre(&repo, &[], "Grep", input.clone())), "{input} was denied");
    }
    // The `when: tool` handler still answers for the tool as a whole, with
    // a path or without one.
    for input in [json!({ "pattern": "x", "path": "src/a.rs" }), json!({ "pattern": "x" })] {
        let out = pre(&repo, &["--pattern", "@tool"], "Grep", input.clone());
        assert!(is_deny(&out) && out.stdout.contains("no-grep-tool"), "{input}: {}", out.stdout);
        assert!(!out.stdout.contains("no-env-reads"), "{}", out.stdout);
    }

    // A plan with a tool rule only: the `@tool` handler still stops a
    // search with a path, and another harness's `Grep` stays a tool call.
    let tools = crate::repo("grep-tool", &rule("no-grep-tool", "Do not use the Grep tool.", "when: tool\nlevel: enforce\ndeny: Grep\nok: Read\nbad: Grep\n"));
    tools.write(".env", "SECRET=1\n");
    let input = json!({ "pattern": "x", "path": ".env" });
    assert!(is_deny(&pre(&tools, &["--pattern", "@tool"], "Grep", input.clone())));
    assert!(is_deny(&pre(&tools, &["--harness", "codex"], "Grep", input.clone())));
}
