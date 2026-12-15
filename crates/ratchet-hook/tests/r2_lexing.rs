//! The hook on lines that once made the lexer lose its place or its time:
//! `$'...'` strings that end in an escaped backslash, and lines whose
//! reading cost grew faster than their length, so that the hook reached
//! its deadline and let a plain `npm i` through.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Once;

use ratchet_core::types::{HookEventName, HookOutput};
use ratchet_hook::human_only_denial;
use serde_json::{json, Value};

#[test]
fn a_command_after_an_ansi_c_string_with_a_control_backslash_is_seen_by_the_human_only_guard() {
    for line in ["echo $'\\c\\\\' ; ratchet off # '", "echo $'\\c\\' ' ; ratchet off # '", "echo $'\\c\\\\' && ratchet approve x # '"] {
        let denial = human_only_denial(line);
        assert!(denial.is_some_and(|d| d.command.starts_with("ratchet")), "{line}");
    }
    assert!(human_only_denial("echo $'\\c\\\\' ; echo off # '").is_none());
}

static NEXT: AtomicU32 = AtomicU32::new(0);
static INIT: Once = Once::new();

fn scratch(name: &str) -> PathBuf {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("ratchet-r2-lexing-{}-{n}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

fn state_root() {
    let dir = std::env::temp_dir().join(format!("ratchet-r2-lexing-{}-state", std::process::id()));
    INIT.call_once(|| {
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("RATCHET_STATE_DIR", &dir);
        // Debug build, parallel tests: stretch the internal deadlines.
        std::env::set_var("RATCHET_DEADLINE_SCALE", "20");
    });
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

fn write(dir: &Path, rel: &str, content: &str) {
    let path = dir.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

const CHECKS: &str = r#"ratchet: 1
checks:
  - id: no-npm
    kind: action
    from: { source: AGENTS.md, quote: "Use pnpm, never npm." }
    level: enforce
    match: { program: [npm] }
    message: "This repo uses pnpm."
    tests:
      match: ["npm i zod"]
      no_match: ["pnpm i zod"]

  - id: no-env-writes
    kind: action
    from: { source: AGENTS.md, quote: "Never edit .env files." }
    level: enforce
    match: { write: ["**/.env*", ".env*"] }
    message: "{{file}} holds secrets and is edited by hand only."
    tests:
      match: [".env"]
      no_match: ["src/env.ts"]

  - id: no-migration-edits
    kind: action
    from: { source: AGENTS.md, quote: "Never edit a migration." }
    level: enforce
    match: { write: ["migrations/**", "**/migrations/**"] }
    message: "{{file}} is a migration."
    tests:
      match: ["migrations/001.sql"]
      no_match: ["src/a.ts"]
"#;

const AGENTS: &str = "# Rules\n\nUse pnpm, never npm.\nNever edit .env files.\nNever edit a migration.\n";

fn repo(name: &str) -> PathBuf {
    state_root();
    let dir = scratch(name);
    git(&dir, &["init", "-q", "-b", "main"]);
    write(&dir, ".ratchet/checks.yaml", CHECKS);
    write(&dir, "AGENTS.md", AGENTS);
    write(&dir, "migrations/001.sql", "create table a (id int);\n");
    write(&dir, "src/a.ts", "export const a = 1;\n");
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    dir
}

fn bash(dir: &Path, command: &str) -> HookOutput {
    let id = format!("toolu_{}", NEXT.fetch_add(1, Ordering::SeqCst));
    let payload = json!({
        "session_id": "s1",
        "transcript_path": "/nowhere/transcript.jsonl",
        "cwd": dir.to_str().unwrap(),
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
        "tool_use_id": id,
    });
    ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&payload).unwrap(), None)
}

/// The reason of a deny; panics on anything else.
fn deny_reason(out: &HookOutput, what: &str) -> String {
    assert_eq!(out.exit_code, 0, "{what}: a deny is JSON on exit 0");
    let v: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| panic!("{what}: no deny JSON: {out:?}"));
    let h = &v["hookSpecificOutput"];
    assert_eq!(h["permissionDecision"], "deny", "{what}");
    h["permissionDecisionReason"].as_str().unwrap().to_owned()
}

#[test]
fn a_plain_command_on_a_line_that_is_costly_to_read_is_denied() {
    let dir = repo("costly");
    let letters = "a b c d e f g h i j k l m n o p";
    let lines = [
        ("loop substitutions", format!("npm i; for f in {letters}; do : >\"$f$f$f/{}\"; done", "p".repeat(2400))),
        ("double parentheses", format!("npm i\n{})", "(( ".repeat(12_000))),
        // The arithmetic test reads a short line in full, here-document
        // and all, however its `((` nest in what the tokenizer skips.
        ("double parentheses in comments", format!("{}cat <<E\n'\nE\nnpm i\n{}", "(( a #\"$(\n".repeat(10), ")".repeat(20))),
        ("many double parentheses in comments", format!("{}cat <<E\n'\nE\nnpm i\n{}", "(( a #${\n".repeat(3000), ")".repeat(6000))),
        ("trims", format!("F={}; npm i; :{}", "a".repeat(128), " >\"${F%*aaaaaaaaaaaaaab}\"".repeat(2400))),
        ("deep braces", format!("npm i; {}{}", "{ ".repeat(15_000), "for f in a; do :; done; ".repeat(1300))),
        ("launcher readings", format!("{}npm i", "watch :;".repeat(1400))),
        ("piped readings", format!("{}npm i", "echo :|sh;".repeat(1400))),
        ("here-document readings", format!("cat <<E\n{}\nE\nnpm i", "$(:)".repeat(4100))),
        ("a text piped into nested groups", format!("echo '{}' | {}sh; {}; npm i", "a".repeat(30_000), "{ ".repeat(8000), "} ".repeat(8000))),
    ];
    for (what, line) in &lines {
        let reason = deny_reason(&bash(&dir, line), what);
        assert!(reason.contains("no-npm"), "{what}: {reason}");
    }
    // A protected path past the sixty-fourth word of a loop's list.
    let list: String = (0..100).map(|i| format!("src/gen{i}.rs ")).collect();
    let line = format!("for f in {list}migrations/001.sql; do rm \"$f\"; done");
    let reason = deny_reason(&bash(&dir, &line), "a long loop list");
    assert!(reason.contains("no-migration-edits"), "{reason}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `head` and then `body` as many times as a line of 64 KiB has room for.
fn filled(head: String, body: &str) -> String {
    let mut line = head;
    while line.len() + body.len() <= 64 * 1024 {
        line.push_str(body);
    }
    line
}

#[test]
fn a_plain_command_before_assignments_in_deep_groups_is_denied() {
    // Each assignment went through every group around it, and each group
    // copied what the shell carried: past the deadline, the default policy
    // let the `npm i` through.
    let dir = repo("deep-assignments");
    let deep = "{ ".repeat(15_000);
    let deeper = format!("npm i; A=1; {}", "{ ".repeat(16_000));
    let dir_of = |c: char| format!("/{}", c.to_string().repeat(1000));
    let cds: String = "abc".chars().map(|c| format!("cd {}; ", dir_of(c))).collect();
    let pushds: String = "defghijk".chars().map(|c| format!("pushd {}; ", dir_of(c))).collect();
    let lines = [
        ("assignments", format!("npm i; {deep}{}", "A=1; ".repeat(1300))),
        ("exports", format!("npm i; {deep}{}", "export A=1; ".repeat(1300))),
        ("two assignments a statement", format!("npm i; {deep}{}", "A=1 B=2; ".repeat(1300))),
        ("unsets", format!("npm i; A=1; {deep}{}", "unset A; ".repeat(1300))),
        // The same to the end of the line.
        ("more assignments", filled(deeper.clone(), "A=1;")),
        ("more exports", filled(deeper.clone(), "export A=1;")),
        ("more statements of two assignments", filled(deeper.clone(), "A=1 B=2;")),
        ("more unsets", filled(deeper.clone(), "unset A;")),
        ("appends", filled(deeper.clone(), "A+=x;")),
        ("set -o pipefail", filled(deeper, "set -o pipefail;")),
        ("a long assignment, then groups", filled(format!("npm i; A={}; ", "a".repeat(30_000)), "{ ")),
        ("a long assignment, then subshells", filled(format!("npm i; A={}; ", "a".repeat(30_000)), "( ")),
        ("long directories, then groups", filled(format!("npm i; {cds}{pushds}"), "{ ")),
    ];
    // `handle` runs without the watchdog that answers at the deadline, so
    // the deadline is checked here: the one a debug build is given
    // (`RATCHET_DEADLINE_SCALE`, as `state_root` sets it).
    let deadline = ratchet_hook::deadline_for(HookEventName::PreToolUse) * 20;
    for (what, line) in &lines {
        let started = std::time::Instant::now();
        let out = bash(&dir, line);
        let took = started.elapsed();
        let reason = deny_reason(&out, what);
        assert!(reason.contains("no-npm"), "{what}: {reason}");
        assert!(took < deadline, "{what}: {took:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
