//! 0.7.1: what the hook missed, and one thing it blocked for nothing.

use serde_json::{json, Value};

use crate::common::TestRepo;

const LOCKFILE: &str = "# lockfile\n\n```rule\nwhen: write\nlevel: enforce\ndeny: pnpm-lock.yaml\nok: src/a.ts\nbad: pnpm-lock.yaml\n```\n";
const NO_DROP: &str =
    "# no-drop\n\n```rule\nwhen: write\nlevel: enforce\ndeny: db/**\npattern: DROP TABLE\nok: SELECT 1;\nbad: DROP TABLE t;\n```\n";

fn repo(tag: &str, agents: &str) -> TestRepo {
    let repo = TestRepo::resolved("v071-hook", tag);
    repo.write("AGENTS.md", agents);
    repo.write("src/a.ts", "export const a = 1;\n");
    repo.commit("init");
    repo
}

/// Whether the answer to a tool call says no, in the words of each harness.
fn blocked(repo: &TestRepo, harness: &str, event: &str, payload: Value) -> bool {
    let out = repo.hook(event, &["--harness", harness], &payload);
    assert_eq!(out.code, 0, "{out:?}");
    out.stdout.contains(r#""deny""#) || out.stdout.contains("reject-and-continue")
}

/// Gemini CLI tells a command's exit status only in the text it gives the
/// model, and only when it is not 0.
#[test]
fn a_failed_run_under_gemini_does_not_prove_the_finish() {
    let shell = |text: &str| json!({ "llmContent": text, "returnDisplay": "" });
    let cases = [
        ("fail", shell("Output: 1 failed | 3 passed (4)\nExit Code: 1"), true),
        ("fail-group", shell("Output: 1 failed\nExit Code: 101\nProcess Group PGID: 7"), true),
        ("cancelled", shell("Command was cancelled by user before it could complete."), true),
        ("background", shell("Command moved to background (PID: 7). Output hidden."), true),
        ("pass", shell("Output: 4 passed\nProcess Group PGID: 7"), false),
        ("quiet-pass", shell("Output: (empty)"), false),
        ("status", json!({ "stdout": "ok", "exit_code": 0 }), false),
        ("bad-status", json!({ "stdout": "", "exit_code": 1 }), true),
    ];
    for (tag, response, stays_open) in cases {
        let repo = repo(
            tag,
            "# tests\n\n```rule\nwhen: finish\nlevel: enforce\nrequire: pnpm test\nafter: src/**\nok: edit src/a.ts -> run pnpm test -> stop\nbad: edit src/a.ts -> stop\n```\n",
        );
        let hook = |event: &str, more: Value| {
            let mut payload = json!({ "session_id": "g1", "cwd": repo.dir });
            payload.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            repo.hook(event, &["--harness", "gemini"], &payload).json()
        };
        hook("SessionStart", json!({}));
        repo.write("src/a.ts", "export const a = 2;\n");
        let input = json!({ "command": "pnpm test" });
        hook("AfterTool", json!({ "tool_name": "run_shell_command", "tool_input": input, "tool_response": response }));
        assert_eq!(hook("AfterAgent", json!({}))["decision"] == "deny", stays_open, "{tag}");
    }
}

/// The paths of a patch are in its text, not in a key of the input.
#[test]
fn a_patch_tool_is_asked_about_every_file_of_the_patch() {
    let repo = repo("patch-tools", LOCKFILE);
    let patch = |file: &str| format!("*** Begin Patch\n*** Update File: src/a.ts\n@@\n+1\n*** Update File: {file}\n@@\n-x\n+y\n*** End Patch");
    for (file, denied) in [("pnpm-lock.yaml", true), ("src/b.ts", false)] {
        let input = json!({ "patchText": patch(file) });
        let opencode = |tool: &str| json!({ "sessionID": "s", "cwd": repo.dir, "tool": tool, "args": input });
        assert_eq!(blocked(&repo, "opencode", "tool.execute.before", opencode("patch")), denied, "{file}");
        assert_eq!(blocked(&repo, "opencode", "tool.execute.before", opencode("apply_patch")), denied, "{file}");
        let amp = json!({ "thread": { "id": "s" }, "cwd": repo.dir, "tool": "apply_patch", "input": input });
        assert_eq!(blocked(&repo, "amp", "tool.call", amp), denied, "{file}");
        // Copilot may send the arguments as text, which need not be JSON.
        for args in [input.clone(), json!(input.to_string()), json!(patch(file))] {
            let copilot = json!({ "sessionId": "s", "cwd": repo.dir, "toolName": "apply_patch", "toolArgs": args });
            assert_eq!(blocked(&repo, "copilot", "preToolUse", copilot), denied, "{file}: {args}");
        }
    }
    // A path of its own is still read, with a patch next to it or without.
    for args in [json!({ "filePath": "pnpm-lock.yaml" }), json!({ "filePath": "pnpm-lock.yaml", "patchText": patch("src/b.ts") })] {
        let payload = json!({ "sessionID": "s", "cwd": repo.dir, "tool": "patch", "args": args });
        assert!(blocked(&repo, "opencode", "tool.execute.before", payload), "{args}");
    }
}

/// A rule about the text of `db/**` is asked about the lines added there.
#[test]
fn each_file_of_a_patch_is_checked_against_its_own_added_lines() {
    let repo = repo("patch-content", NO_DROP);
    let denied = |patch: &str| {
        let input = json!({ "command": format!("*** Begin Patch\n{patch}\n*** End Patch") });
        blocked(&repo, "codex", "PreToolUse", json!({ "session_id": "s", "cwd": repo.dir, "tool_name": "apply_patch", "tool_input": input }))
    };
    let sql = "*** Update File: db/a.sql\n@@\n";
    assert!(!denied(&format!("{sql}+SELECT 1;\n*** Add File: notes.md\n+never DROP TABLE by hand")));
    assert!(!denied("*** Add File: notes.md\n+never DROP TABLE by hand\n*** Delete File: db/old.sql"));
    assert!(denied(&format!("*** Add File: notes.md\n+SELECT 1;\n{sql}+DROP TABLE t;")));
    assert!(denied("*** Update File: x.sql\n*** Move to: db/x.sql\n@@\n+DROP TABLE t;"));
    // A line that starts with `++` itself is an added line too.
    assert!(denied(&format!("{sql}+++DROP TABLE t;")));
    // A line of the file that looks like a header does not end its section.
    assert!(denied(&format!("{sql} *** Update File: notes.md\n+DROP TABLE t;")));
    // Nor does it where a header with a blank before it started the section,
    // and a new name does not take the lines from the old one.
    assert!(denied(" *** Update File: db/a.sql\n@@\n *** Update File: notes.md\n+DROP TABLE t;"));
    assert!(denied("*** Add File: notes.md\n+x\n *** Update File: db/a.sql\n@@\n *** Update File: b.md\n+DROP TABLE t;"));
    assert!(denied(" *** Update File: db/a.sql\n*** Move to: notes.md\n@@\n+DROP TABLE t;"));
    // The next header without a blank does end it.
    assert!(!denied(" *** Update File: db/a.sql\n@@\n+SELECT 1;\n*** Update File: notes.md\n@@\n+DROP TABLE t;"));
}

#[test]
fn the_new_text_of_every_edit_in_a_call_is_read() {
    let repo = repo("many-edits", NO_DROP);
    for (text, denied) in [("DROP TABLE t;", true), ("SELECT 1;", false)] {
        let opencode = json!({ "sessionID": "s", "cwd": repo.dir, "tool": "multiedit", "args": {
            "filePath": "db/a.sql", "edits": [{ "oldString": "a", "newString": "b" }, { "oldString": "DROP TABLE", "newString": text }]
        } });
        assert_eq!(blocked(&repo, "opencode", "tool.execute.before", opencode), denied, "{text}");
        let antigravity = json!({ "conversationId": "s", "cwd": repo.dir, "toolCall": { "id": "1", "name": "multi_replace_file_content", "args": {
            "TargetFile": "db/a.sql", "ReplacementChunks": [{ "ReplacementContent": "b" }, { "TargetContent": "DROP TABLE", "ReplacementContent": text }]
        } } });
        assert_eq!(blocked(&repo, "antigravity", "PreToolUse", antigravity), denied, "{text}");
    }
}

/// A repository with changed files and a command check, and the payload that
/// makes `Stop` run it.
#[cfg(unix)]
fn repo_with_check(tag: &str, run: &str, timeout_secs: u32) -> (TestRepo, Value) {
    let repo = repo(tag, "Keep the build green.\n");
    repo.write(
        ".ratchet/checks.yaml",
        &format!("ratchet: 1\nchecks:\n  - id: slow\n    kind: artifact\n    from: {{ source: AGENTS.md, quote: \"Keep the build green.\" }}\n    level: enforce\n    check: {{ command: {{ run: '{run}', timeout_secs: {timeout_secs} }} }}\n    message: \"The build is red.\"\n"),
    );
    let payload = json!({ "session_id": "s", "cwd": repo.dir });
    repo.hook("SessionStart", &[], &payload);
    repo.write("src/a.ts", "export const a = 2;\n");
    (repo, payload)
}

/// The check's shell starts a program and is not replaced by it.
#[cfg(unix)]
#[test]
fn a_command_check_that_times_out_leaves_nothing_running() {
    let (repo, payload) = repo_with_check("timeout", "sh -c \"sleep 3; touch late\"; true", 1);
    let out = repo.hook("Stop", &[], &payload);
    assert_eq!(out.code, 0, "{out:?}");
    let events = std::fs::read_to_string(repo.state_subdir().join("events.jsonl")).unwrap();
    assert!(events.contains("timed out after 1s"), "{events}");
    std::thread::sleep(std::time::Duration::from_millis(3500));
    assert!(!repo.dir.join("late").exists());
}

/// The hook's time limit is gone with the hook, so the check has to go too.
/// One that ended by itself keeps what it left running.
#[cfg(unix)]
#[test]
fn a_command_check_ends_with_a_hook_that_is_killed() {
    use std::io::Write;
    use std::time::Duration;
    let (repo, payload) = repo_with_check("killed", "touch started; sh -c \"sleep 3; touch late\"; true", 10);
    let mut cmd = repo.cmd(&["hook", "Stop"]);
    let mut hook = cmd.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).spawn().unwrap();
    hook.stdin.take().unwrap().write_all(payload.to_string().as_bytes()).unwrap();
    for _ in 0..1000 {
        if repo.dir.join("started").exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(repo.dir.join("started").exists());
    // The check may be a step ahead of the shell that ends it.
    std::thread::sleep(Duration::from_millis(200));
    assert!(hook.try_wait().unwrap().is_none(), "the hook did not wait for the check");
    hook.kill().unwrap();
    hook.wait().unwrap();

    let (passed, payload) = repo_with_check("passed", "(sleep 1; touch kept) >/dev/null 2>&1 & true", 10);
    assert_eq!(passed.hook("Stop", &[], &payload).code, 0);
    std::thread::sleep(Duration::from_millis(3500));
    assert!(!repo.dir.join("late").exists());
    assert!(passed.dir.join("kept").exists());
}

/// Two readings of one call (Codex names the directory of a call): the time
/// `git` takes for a `before:` rule is no slow hook, as for one reading.
#[cfg(unix)]
#[test]
fn a_before_gate_read_from_two_directories_is_not_a_slow_hook() {
    let repo = repo(
        "slow-batch",
        "# tests\n\n```rule\nwhen: finish\nlevel: enforce\nrequire: pnpm test\nafter: src/**\nbefore: git commit\nok: edit src/a.ts -> run pnpm test -> stop\nbad: edit src/a.ts -> stop\n```\n",
    );
    let bin = repo.base.join("bin");
    let path = std::env::var("PATH").unwrap();
    crate::common::write_executable(&bin.join("git"), &format!("#!/bin/sh\nsleep 0.6\nPATH='{path}' exec git \"$@\"\n"));
    let path = format!("{}:{path}", bin.display());
    let payload = json!({ "session_id": "s", "cwd": repo.dir, "tool_name": "Bash",
        "tool_input": { "command": "git commit -m x", "workdir": "src" } });
    let started = std::time::Instant::now();
    let envs = [("PATH", Some(path.as_str())), ("RATCHET_SLOW_HOOK_MS", Some("1000"))];
    repo.hook_raw("PreToolUse", &["--harness", "codex"], &payload.to_string(), &envs);
    assert!(started.elapsed().as_millis() >= 1000, "git was not asked");
    let events = std::fs::read_to_string(repo.state_subdir().join("events.jsonl")).unwrap_or_default();
    assert!(!events.contains("slow_hook"), "{events}");
}

/// `xargs` gives `ratchet` its subcommand, whatever options stand between.
#[test]
fn xargs_does_not_run_ratchet_behind_an_option_with_a_value() {
    let repo = repo("xargs", LOCKFILE);
    let denied = |tail: &str| repo.pre_bash(&format!("echo off | xargs {tail}"), "t").denied().is_some();
    for tail in [
        "sudo --user root ratchet",
        "env --unset FOO ratchet",
        "env --uns FOO ratchet",
        "nice --adjustment 5 ratchet",
        "timeout --signal KILL 5 ratchet",
        "sudo --chdir /x env --unset FOO ratchet",
        "--process-slot-var X ratchet",
        "--max-a 1 ratchet",
        "--eof ratchet",
        "--max-lines ratchet",
        "--rep=X sudo --user root ratchet X",
    ] {
        assert!(denied(tail), "xargs {tail}");
    }
    for tail in [
        "sudo --user root ratchet status",
        "env --unset FOO ratchet lint",
        "sudo --user root grep -l ratchet",
        "timeout --signal KILL 5 cat ratchet",
        "--process-slot-var ratchet cat",
        "--max-args 1 cat ratchet",
    ] {
        assert!(!denied(tail), "xargs {tail}");
    }
}
