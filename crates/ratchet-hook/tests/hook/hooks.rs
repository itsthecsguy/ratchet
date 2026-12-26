//! Hook handlers driven with JSON payloads against temporary git repos,
//! plus fault injection on a real process (exit code, stdout, stderr).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

use ratchet_core::types::{
    EventKind, HookEventName, HookOutput, DENY_MAX_BYTES, STOP_MAX_BYTES,
};
use ratchet_io::{paths, state};
use serde_json::{json, Value};

#[cfg(unix)]
use crate::support::write_executable;
use crate::support::{git, git_command, scratch, write};

struct Levels {
    npm: &'static str,
    yarn: &'static str,
    mock: &'static str,
    fresh: &'static str,
}

const ENFORCE: Levels = Levels { npm: "enforce", yarn: "warn", mock: "enforce", fresh: "enforce" };

fn checks(l: &Levels) -> String {
    format!(
        r#"ratchet: 1
checks:
  - id: pnpm-only
    kind: action
    from: {{ source: AGENTS.md, quote: "Always use pnpm, never npm." }}
    level: {npm}
    match: {{ program: [npm] }}
    message: "This repo uses pnpm; {{{{program}}}} writes a second lockfile."
    suggest: {{ npm: "pnpm {{{{args}}}}" }}
    tests:
      match: ["npm i zod"]
      no_match: ["pnpm i zod"]

  - id: no-yarn
    kind: action
    from: {{ source: AGENTS.md, quote: "Do not use yarn." }}
    level: {yarn}
    match: {{ program: [yarn] }}
    message: "This repo uses pnpm, not yarn."
    tests:
      match: ["yarn add zod"]
      no_match: ["pnpm add zod"]

  - id: no-npx
    kind: action
    from: {{ source: AGENTS.md, quote: "Avoid npx." }}
    level: shadow
    match: {{ program: [npx] }}
    message: "Use pnpm dlx."

  - id: no-env-writes
    kind: action
    from: {{ source: AGENTS.md, quote: "Never edit .env files." }}
    level: enforce
    match: {{ write: ["**/.env*", ".env*"] }}
    message: "{{{{file}}}} holds secrets and is edited by hand only."
    tests:
      match: [".env", "services/api/.env.local"]
      no_match: ["src/env.ts"]

  - id: no-module-mocking
    kind: artifact
    from: {{ source: AGENTS.md, quote: "Don't use vi.mock or jest.mock." }}
    level: {mock}
    scope: {{ paths: ["src/**/*.test.ts"] }}
    check: {{ line: {{ pattern: "\\b(vi|jest)\\.mock\\(" }} }}
    message: "{{{{file}}}}:{{{{line}}}} uses a module mock. Pass a fake through the constructor instead."
    tests: {{ invalid: ["vi.mock('./db')"], valid: ["const db = new FakeDb()"] }}

  - id: tests-fresh
    kind: freshness
    from: {{ source: AGENTS.md, quote: "After your last change, `pnpm test` must pass." }}
    level: {fresh}
    when: {{ changed: ["src/**/*.ts"] }}
    require: {{ commands: ["pnpm test"], accept_scoped: false }}
    message: "src/ changed after the last passing `pnpm test` ({{{{stale_files}}}}). Run `pnpm test`, fix failures, then finish."
    tests:
      - {{ trace: [{{ edit: src/a.ts }}, {{ run: "pnpm test", exit: 0 }}, {{ stop: {{}} }}], expect: pass }}
      - {{ trace: [{{ run: "pnpm test", exit: 0 }}, {{ edit: src/a.ts }}, {{ stop: {{}} }}], expect: fail }}
"#,
        npm = l.npm,
        yarn = l.yarn,
        mock = l.mock,
        fresh = l.fresh,
    )
}

const AGENTS: &str = "# Rules\n\nAlways use pnpm, never npm.\nDo not use yarn.\nAvoid npx.\nNever edit .env files.\nDon't use vi.mock or jest.mock.\nAfter your last change, `pnpm test` must pass.\n";

/// A committed repo with the rules and one source file.
fn repo(name: &str, levels: &Levels) -> PathBuf {
    let dir = scratch(name);
    git(&dir, &["init", "-q", "-b", "main"]);
    write(&dir, ".ratchet/checks.yaml", &checks(levels));
    write(&dir, "AGENTS.md", AGENTS);
    write(&dir, "src/a.ts", "export const a = 1;\n");
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    dir
}

fn common(dir: &Path, session: &str, event: &str) -> Value {
    json!({
        "session_id": session,
        "transcript_path": "/nowhere/transcript.jsonl",
        "cwd": dir.to_str().unwrap(),
        "permission_mode": "default",
        "hook_event_name": event,
    })
}

fn with(mut base: Value, extra: Value) -> Vec<u8> {
    for (k, v) in extra.as_object().unwrap() {
        base[k] = v.clone();
    }
    serde_json::to_vec(&base).unwrap()
}

fn start(dir: &Path, session: &str) -> HookOutput {
    let payload = with(common(dir, session, "SessionStart"), json!({ "source": "startup" }));
    ratchet_hook::handle(HookEventName::SessionStart, &payload, None)
}

fn bash_payload(dir: &Path, session: &str, command: &str) -> Vec<u8> {
    // Every tool call has its own id, as in the harness.
    let id = format!("toolu_{}", crate::support::next());
    with(
        common(dir, session, "PreToolUse"),
        json!({ "tool_name": "Bash", "tool_input": { "command": command }, "tool_use_id": id }),
    )
}

fn bash(dir: &Path, session: &str, command: &str) -> HookOutput {
    ratchet_hook::handle(HookEventName::PreToolUse, &bash_payload(dir, session, command), None)
}

/// The same call sent through Claude Code's `PowerShell` tool (Windows).
fn powershell(dir: &Path, session: &str, command: &str) -> HookOutput {
    let id = format!("toolu_{}", crate::support::next());
    let payload = with(
        common(dir, session, "PreToolUse"),
        json!({ "tool_name": "PowerShell", "tool_input": { "command": command }, "tool_use_id": id }),
    );
    ratchet_hook::handle(HookEventName::PreToolUse, &payload, None)
}

/// A Bash call as one handler of the hooks block sees it: `--pattern` from
/// its `if` filter, `--async` when it serves shadow rules only.
fn bash_as(dir: &Path, session: &str, command: &str, pattern: Option<&str>, quiet: bool) -> HookOutput {
    let options = ratchet_hook::Options { stamp: None, pattern: pattern.map(str::to_owned), quiet, ..Default::default() };
    ratchet_hook::handle_with(HookEventName::PreToolUse, &bash_payload(dir, session, command), &options)
}

/// Replaces checks.yaml by a directory: reading it is an internal error.
fn make_checks_unreadable(dir: &Path) -> String {
    let path = dir.join(".ratchet/checks.yaml");
    let good = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    good
}

fn restore_checks(dir: &Path, good: &str) {
    let path = dir.join(".ratchet/checks.yaml");
    let _ = std::fs::remove_dir(&path);
    std::fs::write(&path, good).unwrap();
}

fn edit(dir: &Path, session: &str, file_path: &str) -> HookOutput {
    let payload = with(
        common(dir, session, "PreToolUse"),
        json!({ "tool_name": "Edit", "tool_input": { "file_path": file_path, "old_string": "a", "new_string": "b" } }),
    );
    ratchet_hook::handle(HookEventName::PreToolUse, &payload, None)
}

/// A PostToolUse (exit 0) for a Bash call that printed `stdout` / `stderr`.
fn ran_with(dir: &Path, session: &str, command: &str, stdout: &str, stderr: &str) -> HookOutput {
    let payload = with(
        common(dir, session, "PostToolUse"),
        json!({ "tool_name": "Bash", "tool_input": { "command": command },
                "tool_response": { "stdout": stdout, "stderr": stderr, "interrupted": false, "isImage": false } }),
    );
    ratchet_hook::handle(HookEventName::PostToolUse, &payload, None)
}

fn ran(dir: &Path, session: &str, command: &str, ok: bool) -> HookOutput {
    if ok {
        ran_with(dir, session, command, "ok", "")
    } else {
        let payload = with(
            common(dir, session, "PostToolUseFailure"),
            json!({ "tool_name": "Bash", "tool_input": { "command": command }, "error": "Exit code 1\nFAIL", "is_interrupt": false }),
        );
        ratchet_hook::handle(HookEventName::PostToolUseFailure, &payload, None)
    }
}

fn stop_with(dir: &Path, session: &str, active: bool, last: &str) -> HookOutput {
    let payload = with(
        common(dir, session, "Stop"),
        json!({ "stop_hook_active": active, "last_assistant_message": last }),
    );
    ratchet_hook::handle(HookEventName::Stop, &payload, None)
}

fn stop(dir: &Path, session: &str) -> HookOutput {
    stop_with(dir, session, false, "Done.")
}

fn state_of(dir: &Path) -> PathBuf {
    paths::state_dir(dir)
}

fn system_message(out: &HookOutput) -> String {
    assert_eq!(out.exit_code, 0);
    assert!(out.stderr.is_empty());
    let v: Value = serde_json::from_str(&out.stdout).expect("systemMessage JSON");
    v["systemMessage"].as_str().expect("systemMessage").to_owned()
}

fn deny_reason(out: &HookOutput) -> String {
    assert_eq!(out.exit_code, 0, "a deny is JSON on exit 0");
    assert!(out.stderr.is_empty());
    let v: Value = serde_json::from_str(&out.stdout).expect("deny JSON");
    let h = &v["hookSpecificOutput"];
    assert_eq!(h["hookEventName"], "PreToolUse");
    assert_eq!(h["permissionDecision"], "deny");
    h["permissionDecisionReason"].as_str().unwrap().to_owned()
}

fn block_message(out: &HookOutput) -> &str {
    assert_eq!(out.exit_code, 2, "a Stop block is exit 2: {out:?}");
    assert!(out.stdout.is_empty());
    assert!(out.stderr.len() <= STOP_MAX_BYTES);
    &out.stderr
}

// ---------------------------------------------------------------------------
// SessionStart
// ---------------------------------------------------------------------------

#[test]
fn session_start_records_the_base_once() {
    let dir = repo("start", &ENFORCE);
    assert_eq!(start(&dir, "s1"), HookOutput::silent());
    let first = state::load_session(&state_of(&dir), "s1").unwrap().record.unwrap();
    assert_eq!(first.base.len(), 40);
    assert!(!first.late);

    write(&dir, "src/a.ts", "export const a = 2;\n");
    git(&dir, &["commit", "-qam", "later"]);
    assert_eq!(start(&dir, "s1"), HookOutput::silent());
    let text = std::fs::read_to_string(state_of(&dir).join("sessions/s1.jsonl")).unwrap();
    assert_eq!(text.lines().count(), 1, "resume does not move the base");
    assert!(text.len() <= 1024);
}

// ---------------------------------------------------------------------------
// PreToolUse
// ---------------------------------------------------------------------------

#[test]
fn enforce_action_rule_denies_with_the_contract_message() {
    let dir = repo("deny", &ENFORCE);
    let reason = deny_reason(&bash(&dir, "s1", "npm install lodash"));
    assert!(reason.len() <= DENY_MAX_BYTES);
    assert!(reason.starts_with("ratchet: blocked `npm install lodash`"), "{reason}");
    assert!(reason.contains("pnpm-only"));
    assert!(reason.contains("AGENTS.md:3 \"Always use pnpm, never npm.\""), "{reason}");
    assert!(reason.contains("pnpm install lodash"), "{reason}");
    assert!(reason.contains("ratchet wrong pnpm-only"));

    for command in ["cd src && npm i", "FOO=1 /usr/bin/npm ci", "sh -c 'npm run build'", "true; npm i || true"] {
        deny_reason(&bash(&dir, "s1", command));
    }
    let events = state::read_events(&state_of(&dir)).unwrap();
    assert_eq!(events.len(), 5);
    assert!(events.iter().all(|e| e.kind == EventKind::Violation && e.rule_id.as_deref() == Some("pnpm-only")));
    assert_eq!(events[0].surface, "PreToolUse");
}

#[test]
fn claude_powershell_tool_calls_are_checked_like_bash() {
    let dir = repo("deny-powershell", &ENFORCE);
    let reason = deny_reason(&powershell(&dir, "s1", "npm install lodash"));
    assert!(reason.starts_with("ratchet: blocked `npm install lodash`"), "{reason}");
    assert!(reason.contains("pnpm-only"), "{reason}");
    for command in ["cd src; npm i", "npm.cmd ci", "pwsh -Command \"npm run build\""] {
        deny_reason(&powershell(&dir, "s1", command));
    }
    // The human-only guard holds through this tool as well.
    let self_approve = deny_reason(&powershell(&dir, "s1", "ratchet approve"));
    assert!(self_approve.contains("Only the human can approve"), "{self_approve}");
    // A pass stays silent, and an unknown shape is allowed.
    assert_eq!(powershell(&dir, "s1", "pnpm install"), HookOutput::silent());
    let odd = with(common(&dir, "s1", "PreToolUse"), json!({ "tool_name": "PowerShell", "tool_input": { "cmd": 3 } }));
    assert_eq!(ratchet_hook::handle(HookEventName::PreToolUse, &odd, None), HookOutput::silent());
}

/// A `when: tool` rule that names `PowerShell` (to turn the tool off) is
/// still answered by the wildcard handler; the shell handler reads the command.
#[test]
fn a_tool_rule_that_names_powershell_still_fires() {
    let yaml = r#"ratchet: 1
checks:
  - id: no-powershell-tool
    kind: action
    from: { source: AGENTS.md, quote: "Always use pnpm, never npm." }
    level: enforce
    match: { tool: ["PowerShell"] }
    message: "The {{tool}} tool is off in this repo."
    tests: { match: ["PowerShell"], no_match: ["mcp__dev__sql"] }

  - id: pnpm-only
    kind: action
    from: { source: AGENTS.md, quote: "Always use pnpm, never npm." }
    level: enforce
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
"#;
    let dir = custom_repo("powershell-tool-rule", yaml);
    let payload = |command: &str| {
        with(
            common(&dir, "s1", "PreToolUse"),
            json!({ "tool_name": "PowerShell", "tool_input": { "command": command } }),
        )
    };
    let wildcard = ratchet_hook::Options { pattern: Some("@tool".into()), ..Default::default() };
    let off = deny_reason(&ratchet_hook::handle_with(HookEventName::PreToolUse, &payload("pnpm i"), &wildcard));
    assert!(off.contains("blocked tool `PowerShell`") && off.contains("no-powershell-tool"), "{off}");
    // The shell handler answers for command rules only, so no rule is reported twice.
    let shell = deny_reason(&ratchet_hook::handle(HookEventName::PreToolUse, &payload("npm i"), None));
    assert!(shell.contains("pnpm-only") && !shell.contains("no-powershell-tool"), "{shell}");
    assert_eq!(ratchet_hook::handle(HookEventName::PreToolUse, &payload("pnpm i"), None), HookOutput::silent());
}

#[test]
fn a_test_run_through_the_powershell_tool_is_freshness_evidence() {
    let dir = repo("fresh-powershell", &ENFORCE);
    start(&dir, "s1");
    write(&dir, "src/a.ts", "export const a = 2;
");
    let ran = with(
        common(&dir, "s1", "PostToolUse"),
        json!({ "tool_name": "PowerShell", "tool_input": { "command": "pnpm test" },
                "tool_response": { "stdout": "ok", "stderr": "", "interrupted": false, "isImage": false } }),
    );
    assert_eq!(ratchet_hook::handle(HookEventName::PostToolUse, &ran, None), HookOutput::silent());
    assert_eq!(stop(&dir, "s1"), HookOutput::silent(), "the run is evidence, so nothing is stale");

    // A failed run is recorded too, and proves nothing.
    write(&dir, "src/a.ts", "export const a = 3;
");
    let failed = with(
        common(&dir, "s1", "PostToolUseFailure"),
        json!({ "tool_name": "PowerShell", "tool_input": { "command": "pnpm test" }, "error": "Exit code 1
FAIL", "is_interrupt": false }),
    );
    assert_eq!(ratchet_hook::handle(HookEventName::PostToolUseFailure, &failed, None), HookOutput::silent());
    assert!(block_message(&stop(&dir, "s1")).contains("[tests-fresh]"));
}

#[test]
fn a_pass_prints_nothing_and_writes_nothing() {
    let dir = repo("pass", &ENFORCE);
    for command in ["pnpm install", "echo npm is not used", "git commit -m 'npm'", ""] {
        assert_eq!(bash(&dir, "s1", command), HookOutput::silent(), "{command}");
    }
    // Unknown tools and shapes are allowed.
    let odd = with(common(&dir, "s1", "PreToolUse"), json!({ "tool_name": "Bash", "tool_input": { "cmd": 3 } }));
    assert_eq!(ratchet_hook::handle(HookEventName::PreToolUse, &odd, None), HookOutput::silent());
    let other = with(common(&dir, "s1", "PreToolUse"), json!({ "tool_name": "WebFetch", "tool_input": { "url": "x" } }));
    assert_eq!(ratchet_hook::handle(HookEventName::PreToolUse, &other, None), HookOutput::silent());
    assert!(!state_of(&dir).exists(), "a pass must not create state");
}

#[test]
fn warn_speaks_once_per_session_and_shadow_never() {
    let dir = repo("warn", &ENFORCE);
    let line = system_message(&bash(&dir, "s1", "yarn add zod"));
    assert!(line.starts_with("ratchet: [no-yarn]") && line.ends_with("Not blocking."), "{line}");
    assert_eq!(bash(&dir, "s1", "yarn add zod"), HookOutput::silent());
    // Another session is told again.
    assert!(!bash(&dir, "s2", "yarn add zod").stdout.is_empty());

    assert_eq!(bash(&dir, "s1", "npx tsc"), HookOutput::silent());
    let events = state::read_events(&state_of(&dir)).unwrap();
    let kinds: Vec<EventKind> = events.iter().map(|e| e.kind).collect();
    assert_eq!(kinds, vec![EventKind::Warn, EventKind::Warn, EventKind::Warn, EventKind::ShadowHit]);
}

/// A session file grows with every test run. Once a warn line or a "rule
/// skipped" line is known to have been shown, a call no longer reads it: here
/// it is emptied, and the lines stay quiet; removed, the session starts over.
#[test]
fn a_line_already_shown_is_not_looked_up_in_the_session_file_again() {
    let dir = repo("warn-known", &ENFORCE);
    let mut yaml = checks(&ENFORCE);
    yaml.push_str("  - id: broken\n    kind: action\n    bogus: 1\n");
    write(&dir, ".ratchet/checks.yaml", &yaml);
    let file = |ext: &str| state_of(&dir).join(format!("sessions/s1.{ext}"));
    let first = system_message(&bash(&dir, "s1", "yarn add zod"));
    assert!(first.contains("[no-yarn]") && first.contains("broken"), "{first}");
    assert!(!file("warned").exists(), "only what was read from the session file is listed");

    // Another rule denies the same line: that call reads the session file,
    // and lists nothing of the warn rule.
    std::fs::write(file("warned"), "").unwrap();
    assert!(deny_reason(&bash(&dir, "s1", "yarn add zod && npm i")).contains("pnpm-only"));
    assert!(!std::fs::read_to_string(file("warned")).unwrap().contains("no-yarn"));
    assert_eq!(bash(&dir, "s1", "pnpm i"), HookOutput::silent());

    assert_eq!(bash(&dir, "s1", "yarn add zod"), HookOutput::silent());
    let listed = std::fs::read_to_string(file("warned")).unwrap();
    assert_eq!(listed.lines().collect::<Vec<_>>(), ["config-logged", "config", "no-yarn"]);
    std::fs::write(file("jsonl"), "").unwrap();
    assert_eq!(bash(&dir, "s1", "yarn add zod"), HookOutput::silent());
    assert_eq!(std::fs::read(file("jsonl")).unwrap(), b"");

    std::fs::remove_file(file("jsonl")).unwrap();
    assert_eq!(system_message(&bash(&dir, "s1", "yarn add zod")), first);
}

#[test]
fn path_writes_are_matched_repo_relative() {
    let dir = repo("write", &ENFORCE);
    let abs = dir.join("services/api/.env.local");
    let reason = deny_reason(&edit(&dir, "s1", abs.to_str().unwrap()));
    assert!(reason.contains("no-env-writes"), "{reason}");
    deny_reason(&edit(&dir, "s1", ".env"));
    assert_eq!(edit(&dir, "s1", "src/env.ts"), HookOutput::silent());
    assert_eq!(edit(&dir, "s1", "/etc/.env"), HookOutput::silent(), "outside the repo");
}

#[test]
fn ratchet_wrong_override_silences_a_rule_on_this_machine() {
    let dir = repo("wrong", &ENFORCE);
    deny_reason(&bash(&dir, "s1", "npm i"));
    let mut overrides = state::load_overrides(&state_of(&dir));
    overrides.wrong.insert("pnpm-only".into());
    state::save_overrides(&state_of(&dir), &overrides).unwrap();
    assert_eq!(bash(&dir, "s1", "npm i"), HookOutput::silent());
    let last = state::read_events(&state_of(&dir)).unwrap().pop().unwrap();
    assert_eq!(last.kind, EventKind::ShadowHit);
}

// ---------------------------------------------------------------------------
// Evidence and Stop
// ---------------------------------------------------------------------------

#[test]
fn freshness_blocks_once_per_digest_and_clears_with_evidence() {
    let dir = repo("fresh", &ENFORCE);
    start(&dir, "s1");
    assert_eq!(stop(&dir, "s1"), HookOutput::silent(), "nothing changed");

    write(&dir, "src/a.ts", "export const a = 2;\n");
    let first = stop(&dir, "s1");
    let message = block_message(&first);
    assert!(message.starts_with("ratchet: 1 issue to fix before you finish"), "{message}");
    assert!(message.contains("[tests-fresh]") && message.contains("src/a.ts"), "{message}");
    assert!(message.contains("AGENTS.md:8"), "{message}");
    assert!(message.contains("ratchet wrong <id>"), "{message}");

    // The harness continues the turn: never block again in it.
    let again = stop_with(&dir, "s1", true, "Done.");
    assert!(system_message(&again).contains("still open"));
    // A later turn with the same digest: one user line, no block.
    let later = stop(&dir, "s1");
    assert!(system_message(&later).contains("tests-fresh"));

    // Runs that prove nothing.
    assert_eq!(ran(&dir, "s1", "pnpm test", false), HookOutput::silent());
    assert_eq!(ran(&dir, "s1", "pnpm test || true", true), HookOutput::silent());
    assert_eq!(ran(&dir, "s1", "pnpm test | tee out.log", true), HookOutput::silent());
    assert_eq!(ran(&dir, "s1", "pnpm lint", true), HookOutput::silent());
    let session = state::load_session(&state_of(&dir), "s1").unwrap();
    assert_eq!(session.evidence.len(), 3, "only test commands are recorded");
    assert!(session.evidence.iter().all(|e| !e.proves(false)));
    assert!(!system_message(&stop(&dir, "s1")).is_empty(), "still stale");

    // A passing run on the current content clears it.
    assert_eq!(ran(&dir, "s1", "cd . && pnpm test", true), HookOutput::silent());
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());

    // Committing the tested content keeps the evidence valid.
    git(&dir, &["commit", "-qam", "tested"]);
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());

    // A new edit is a new digest: one more block.
    write(&dir, "src/a.ts", "export const a = 3;\n");
    block_message(&stop(&dir, "s1"));
    let stops = state::load_session(&state_of(&dir), "s1").unwrap().stops;
    assert_eq!(stops.iter().filter(|s| s.blocked).count(), 2);
}

#[test]
fn a_question_at_the_end_does_not_block_on_freshness() {
    let dir = repo("question", &ENFORCE);
    start(&dir, "s1");
    write(&dir, "src/a.ts", "export const a = 2;\n");
    let out = stop_with(&dir, "s1", false, "I changed the constant. Should I also update the docs?");
    let line = system_message(&out);
    assert_eq!(line, "ratchet: tests-fresh not verified (the agent asked a question). It is checked again at the next finish.");
    // Checked again at the next finish, with the same digest.
    block_message(&stop(&dir, "s1"));
}

#[test]
fn line_rule_blocks_on_changed_lines_only() {
    let dir = repo("line", &ENFORCE);
    write(&dir, "src/old.test.ts", "vi.mock('./legacy');\nconst x = 1;\n");
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "legacy mock"]);
    start(&dir, "s1");

    // Touching another line of a file with an old violation is fine.
    write(&dir, "src/old.test.ts", "vi.mock('./legacy');\nconst x = 2;\n");
    ran(&dir, "s1", "pnpm test", true);
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());

    // A new untracked test file with a mock is the agent's.
    write(&dir, "src/new.test.ts", "import { vi } from 'vitest';\n\njest.mock('./db');\n");
    ran(&dir, "s1", "pnpm test", true);
    let out = stop(&dir, "s1");
    let message = block_message(&out);
    assert!(message.contains("[no-module-mocking] src/new.test.ts:3 uses a module mock."), "{message}");
    assert!(message.contains("AGENTS.md:7"), "{message}");
    let events = state::read_events(&state_of(&dir)).unwrap();
    let hit = events.iter().find(|e| e.kind == EventKind::Violation).unwrap();
    assert_eq!((hit.surface.as_str(), hit.detail.as_str()), ("Stop", "src/new.test.ts:3"));

    // Fixed: silent.
    write(&dir, "src/new.test.ts", "const db = new FakeDb();\n");
    ran(&dir, "s1", "pnpm test", true);
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());
}

#[test]
fn warn_and_shadow_levels_never_block_at_stop() {
    let levels = Levels { npm: "enforce", yarn: "warn", mock: "warn", fresh: "shadow" };
    let dir = repo("levels", &levels);
    start(&dir, "s1");
    write(&dir, "src/b.test.ts", "vi.mock('./db');\n");
    let line = system_message(&stop(&dir, "s1"));
    assert!(line.starts_with("ratchet: [no-module-mocking] src/b.test.ts:1 uses a module mock"), "{line}");
    assert!(line.ends_with("Not blocking."), "{line}");
    assert_eq!(line.lines().count(), 1, "the shadow freshness rule says nothing");
    // Once per session per rule.
    write(&dir, "src/c.test.ts", "jest.mock('./db');\n");
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());
    let events = state::read_events(&state_of(&dir)).unwrap();
    assert!(events.iter().any(|e| e.kind == EventKind::ShadowHit && e.rule_id.as_deref() == Some("tests-fresh")));
    assert!(events.iter().all(|e| e.kind != EventKind::Violation));
}

#[test]
fn work_older_than_the_session_is_not_blamed_on_the_agent() {
    let dir = repo("presession", &ENFORCE);
    // Dirty before any hook ran; no SessionStart (hooks installed mid-session).
    write(&dir, "src/a.ts", "export const a = 2;\n");
    write(&dir, "src/z.test.ts", "vi.mock('./db');\n");
    // Pre-session means older than the session start by more than a second.
    std::thread::sleep(Duration::from_millis(2100));
    let out = stop(&dir, "s1");
    assert_eq!(out.exit_code, 0, "pre-session work never blocks: {out:?}");
    let record = state::load_session(&state_of(&dir), "s1").unwrap().record.unwrap();
    assert!(record.late);
}

#[test]
fn a_rebased_session_is_re_baselined() {
    let dir = repo("rebase", &ENFORCE);
    // A local commit is the session's base.
    write(&dir, "README.md", "local\n");
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "local"]);
    start(&dir, "s1");
    // Upstream moved on (a commit already on a remote-tracking ref, made
    // during the session), and the branch is rebased onto it: the session
    // base is no longer in the history, and upstream's work is not the
    // session's.
    git(&dir, &["checkout", "-q", "-b", "upstream", "HEAD~1"]);
    write(&dir, "src/b.ts", "export const b = 1;\n");
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "upstream work"]);
    git(&dir, &["update-ref", "refs/remotes/origin/main", "upstream"]);
    git(&dir, &["checkout", "-q", "main"]);
    git(&dir, &["rebase", "-q", "origin/main"]);
    let out = stop(&dir, "s1");
    let line = system_message(&out);
    assert_eq!(
        line,
        "ratchet: commits before the branch moved skipped at finish (the session base is no longer in the history). CI will check artifact rules."
    );
    assert_eq!(stop(&dir, "s1"), HookOutput::silent(), "said once");
    write(&dir, "src/a.ts", "export const a = 5;\n");
    block_message(&stop(&dir, "s1"));
}

/// Audit finding: `git commit --amend` of the commit the session started
/// on made Stop re-baseline to the amended commit, so the session's own
/// edits (and a private key in them) were never checked.
#[test]
fn a_session_that_rewrites_its_base_commit_is_still_checked() {
    let dir = repo("amend", &ENFORCE);
    start(&dir, "s1");
    // A new message only: nothing changed.
    git(&dir, &["commit", "-q", "--amend", "-m", "rewritten"]);
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());
    write(&dir, "src/a.ts", "export const a = 2;\n");
    git(&dir, &["commit", "-qa", "--amend", "--no-edit"]);
    let out = stop(&dir, "s1");
    assert!(block_message(&out).contains("[tests-fresh]"), "{out:?}");
    assert_eq!(ran(&dir, "s1", "pnpm test", true), HookOutput::silent());
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());

    // `git reset --soft` and a new commit.
    let dir = repo("reset-soft", &ENFORCE);
    write(&dir, "src/b.ts", "export const b = 1;\n");
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "second"]);
    start(&dir, "s2");
    write(&dir, "src/a.ts", "export const a = 2;\n");
    git(&dir, &["reset", "-q", "--soft", "HEAD~1"]);
    git(&dir, &["commit", "-qam", "squashed"]);
    assert!(block_message(&stop(&dir, "s2")).contains("[tests-fresh]"));
}

/// Review findings: Stop took a switch to a branch someone else had just
/// committed to for the session's own rewrite and blamed the agent, and a
/// backdated committer date or a local `refs/remotes` ref undid the amend
/// check. HEAD's reflog decides, not dates or remote-tracking refs.
#[test]
fn a_rewrite_is_read_from_the_reflog_not_from_dates_or_remote_refs() {
    let skipped = "ratchet: commits before the branch moved skipped at finish (the session base is no longer in the history). CI will check artifact rules.";

    // A backdated amend of the session's own edit is still checked.
    let dir = repo("amend-backdated", &ENFORCE);
    start(&dir, "s1");
    write(&dir, "src/a.ts", "export const a = 2;\n");
    let status = git_command(&dir)
        .args(["commit", "-qa", "--amend", "--no-edit"])
        .env("GIT_COMMITTER_DATE", "2020-01-01T00:00:01Z")
        .status()
        .unwrap();
    assert!(status.success());
    let out = stop(&dir, "s1");
    assert!(block_message(&out).contains("[tests-fresh]"), "{out:?}");

    // So is an amend that a local remote-tracking ref points at.
    let dir = repo("amend-remote-ref", &ENFORCE);
    start(&dir, "s2");
    write(&dir, "src/a.ts", "export const a = 2;\n");
    git(&dir, &["commit", "-qa", "--amend", "--no-edit"]);
    git(&dir, &["update-ref", "refs/remotes/origin/wip", "HEAD"]);
    let out = stop(&dir, "s2");
    assert!(block_message(&out).contains("[tests-fresh]"), "{out:?}");

    // Someone else commits to a new branch in another worktree during the
    // session. A switch to that branch, or a reset onto it and a commit,
    // moves the base: their work is not the session's.
    for (name, session, reset) in [("switch", "s3", false), ("reset-onto", "s4", true)] {
        let dir = repo(name, &ENFORCE);
        write(&dir, "README.md", "local\n");
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-qm", "local"]);
        start(&dir, session);
        // Give Git a relative sibling path so it never has to parse the
        // verbatim path prefix returned by canonicalize() on Windows.
        let sibling = format!("{name}-other");
        let other = dir.with_file_name(&sibling);
        let other_path = format!("../{sibling}");
        git(&dir, &["worktree", "add", "-q", "-b", "other", &other_path, "HEAD~1"]);
        write(&other, "src/a.ts", "export const a = 3;\n");
        git(&other, &["commit", "-qam", "their work"]);
        git(&dir, &["worktree", "remove", &other_path]);
        if reset {
            git(&dir, &["reset", "-q", "--hard", "other"]);
            write(&dir, "README.md", "mine\n");
            git(&dir, &["add", "."]);
            git(&dir, &["commit", "-qm", "mine"]);
        } else {
            git(&dir, &["checkout", "-q", "other"]);
        }
        assert_eq!(system_message(&stop(&dir, session)), skipped, "{name}");
    }
}

fn backdate(path: &Path) {
    let old = std::time::SystemTime::now() - Duration::from_secs(3600);
    std::fs::File::options().write(true).open(path).unwrap().set_modified(old).unwrap();
}

/// Audit finding: over 200 changed files, untracked ones from before the
/// session included, Stop skipped every finish rule and promised a
/// pre-push check that does not exist.
#[test]
fn many_changed_files_skip_only_the_artifact_rules() {
    // 201 untracked files from before the session (build output) do not
    // count toward the cap at all.
    let dir = repo("many-old", &ENFORCE);
    for i in 0..201 {
        let rel = format!("build_out/f{i}.txt");
        write(&dir, &rel, "x\n");
        backdate(&dir.join(rel));
    }
    start(&dir, "p1");
    write(&dir, "src/a.ts", "export const a = 2;\n");
    write(&dir, "src/z.test.ts", "vi.mock('./db');\n");
    let message = block_message(&stop(&dir, "p1")).to_owned();
    assert!(message.contains("[tests-fresh]") && message.contains("[no-module-mocking]"), "{message}");

    // 201 files made in the session: freshness is still decided, the
    // artifact rules are skipped, and the line says so once it is shown.
    let dir = repo("many-new", &ENFORCE);
    start(&dir, "s1");
    for i in 0..201 {
        write(&dir, &format!("fixtures/f{i}.txt"), "x\n");
    }
    write(&dir, "src/a.ts", "export const a = 2;\n");
    write(&dir, "src/z.test.ts", "vi.mock('./db');\n");
    let message = block_message(&stop(&dir, "s1")).to_owned();
    assert!(message.contains("[tests-fresh]") && !message.contains("no-module-mocking"), "{message}");
    assert_eq!(ran(&dir, "s1", "pnpm test", true), HookOutput::silent());
    let line = system_message(&stop(&dir, "s1"));
    assert_eq!(
        line,
        "ratchet: artifact rules skipped at finish (more than 200 changed files). CI will check artifact rules."
    );
    assert_eq!(stop(&dir, "s1"), HookOutput::silent(), "said once");
}

// ---------------------------------------------------------------------------
// Fault injection in process
// ---------------------------------------------------------------------------

#[test]
fn internal_failures_are_silent_recorded_and_trip_the_breaker() {
    let dir = repo("breaker", &ENFORCE);
    deny_reason(&bash(&dir, "s1", "npm i"));

    let good = make_checks_unreadable(&dir);
    assert_eq!(bash(&dir, "s1", "npm i"), HookOutput::silent());
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());
    let fails: Vec<_> = state::read_events(&state_of(&dir))
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == EventKind::FailOpen)
        .collect();
    assert_eq!(fails.len(), 2);
    assert!(!state::breaker_tripped(&state_of(&dir), "s1"));

    // Rules are back: the next sync invocation carries the label, once.
    restore_checks(&dir, &good);
    let label = system_message(&bash(&dir, "s1", "pnpm i"));
    assert_eq!(label, "ratchet: 2 checks not evaluated; CI will run them. Run ratchet doctor.");
    assert_eq!(bash(&dir, "s1", "pnpm i"), HookOutput::silent());

    // A third failure trips the breaker for the rest of the session.
    make_checks_unreadable(&dir);
    assert_eq!(bash(&dir, "s1", "npm i"), HookOutput::silent());
    assert!(state::breaker_tripped(&state_of(&dir), "s1"));
    restore_checks(&dir, &good);
    assert_eq!(bash(&dir, "s1", "npm i"), HookOutput::silent(), "tripped: one stat, then out");
    // The next session is the trial.
    deny_reason(&bash(&dir, "s2", "npm i"));

    // The disabled marker switches everything off until `ratchet on`.
    let mut overrides = state::load_overrides(&state_of(&dir));
    overrides.disabled = true;
    state::save_overrides(&state_of(&dir), &overrides).unwrap();
    assert_eq!(bash(&dir, "s3", "npm i"), HookOutput::silent());
    overrides.disabled = false;
    state::save_overrides(&state_of(&dir), &overrides).unwrap();
    deny_reason(&bash(&dir, "s3", "npm i"));
}

/// Review finding: an invalid checks.yaml counted as an internal error,
/// tripped the breaker, and after three sessions left Ratchet disabled even
/// once the file was fixed; nothing was shown in session.
#[test]
fn invalid_checks_yaml_is_a_labelled_config_state_not_a_breaker_trip() {
    let dir = repo("config", &ENFORCE);
    let good = std::fs::read_to_string(dir.join(".ratchet/checks.yaml")).unwrap();
    write(&dir, ".ratchet/checks.yaml", &format!("{good}  - id: [\n"));
    for session in ["d1", "d2", "d3"] {
        let first = system_message(&bash(&dir, session, "npm i"));
        assert!(first.starts_with("ratchet: checks.yaml is invalid; no checks are running (invalid YAML"), "{first}");
        for _ in 0..3 {
            assert_eq!(bash(&dir, session, "npm i"), HookOutput::silent());
        }
        assert_eq!(stop(&dir, session), HookOutput::silent());
        assert!(!state::breaker_tripped(&state_of(&dir), session));
    }
    let overrides = state::load_overrides(&state_of(&dir));
    assert_eq!((overrides.disabled, overrides.tripped_sessions), (false, 0));
    let events = state::read_events(&state_of(&dir)).unwrap();
    assert_eq!(events.len(), 3, "one event per session: {events:?}");
    assert!(events.iter().all(|e| e.kind == EventKind::Deferral && e.detail.starts_with("rules: ")));
    // SessionStart is where a new session usually hears about it.
    assert!(system_message(&start(&dir, "d4")).contains("checks.yaml is invalid"));

    // Fixed: enforcement is back at once, with no `ratchet on`.
    write(&dir, ".ratchet/checks.yaml", &good);
    deny_reason(&bash(&dir, "d5", "npm i"));

    // One bad check (a teammate's typo) is skipped; the others keep working.
    let typo = good.replace("    match: { program: [yarn] }\n", "    match: { program: [yarn] }\n    bogus_key: 1\n");
    assert_ne!(typo, good);
    write(&dir, ".ratchet/checks.yaml", &typo);
    deny_reason(&bash(&dir, "d6", "npm i"));
    let line = system_message(&bash(&dir, "d6", "yarn add zod"));
    assert_eq!(
        line,
        "ratchet: 1 check is invalid and not evaluated (no-yarn: unknown key `bogus_key` in `check` (allowed: id, kind, from, level, max_level, message, fix, reason, tests, on_opaque, fail_closed, locked, match, suggest, scope)). Run ratchet doctor."
    );
    assert_eq!(bash(&dir, "d6", "yarn add zod"), HookOutput::silent(), "said once per session");
    assert!(!state::breaker_tripped(&state_of(&dir), "d6"));
}

/// Review finding: the block key was the digest of the whole worktree, so
/// any unrelated edit made the same stale finding block again.
#[test]
fn an_out_of_scope_change_after_a_block_does_not_block_again() {
    let dir = repo("scope-key", &ENFORCE);
    start(&dir, "s1");
    write(&dir, "src/a.ts", "export const a = 2;\n");
    block_message(&stop(&dir, "s1"));
    assert!(system_message(&stop_with(&dir, "s1", true, "Done.")).contains("still open"));

    // The user says "skip the tests"; the agent edits other files.
    write(&dir, "README.md", "notes\n");
    let out = stop(&dir, "s1");
    assert!(system_message(&out).contains("still open (tests-fresh)"), "{out:?}");
    write(&dir, "notes.txt", "untracked\n");
    assert_eq!(stop(&dir, "s1").exit_code, 0);
    git(&dir, &["add", "README.md"]);
    assert_eq!(stop(&dir, "s1").exit_code, 0);

    // An in-scope edit is new work: one more block.
    write(&dir, "src/a.ts", "export const a = 3;\n");
    block_message(&stop(&dir, "s1"));
    write(&dir, "docs.md", "more\n");
    assert_eq!(stop(&dir, "s1").exit_code, 0);

    // A different rule firing is new as well, and blocks once.
    ran(&dir, "s1", "pnpm test", true);
    write(&dir, "src/b.test.ts", "vi.mock('./db');\n");
    ran(&dir, "s1", "pnpm test", true);
    let message = block_message(&stop(&dir, "s1")).to_owned();
    assert!(message.contains("[no-module-mocking]"), "{message}");
    write(&dir, "more.md", "x\n");
    assert_eq!(stop(&dir, "s1").exit_code, 0);
}

/// Review finding: `pnpm test 2>&1 | tail -5` blocked with "files changed
/// after the last passing run" right after the agent had run the tests.
#[test]
fn a_masked_test_run_is_named_in_the_block_and_quiet_forms_are_accepted() {
    let dir = repo("masked", &ENFORCE);
    start(&dir, "s1");
    write(&dir, "src/a.ts", "export const a = 2;\n");
    ran(&dir, "s1", "pnpm test 2>&1 | tail -5", true);
    let message = block_message(&stop(&dir, "s1")).to_owned();
    assert!(
        message.contains("the last `pnpm test` run was piped into another command, so its exit status was not seen, and the output that came through did not show a complete passing summary."),
        "{message}"
    );
    assert!(message.contains("Fix: run `pnpm test` on its own"), "{message}");

    // Forms that keep the exit status are evidence.
    for (n, command) in [
        "set -o pipefail; pnpm test 2>&1 | tail -20",
        "set -o pipefail && pnpm test | tail -5",
        "pnpm test || exit 1",
        "pnpm test > out.log 2>&1",
        "pnpm test --bail 1",
    ]
    .iter()
    .enumerate()
    {
        let session = format!("ok{n}");
        start(&dir, &session);
        // The edit must be this session's own work (after its start).
        std::thread::sleep(Duration::from_millis(60));
        write(&dir, "src/a.ts", &format!("export const a = 1{n};\n"));
        block_message(&stop(&dir, &session));
        ran(&dir, &session, command, true);
        assert_eq!(stop(&dir, &session), HookOutput::silent(), "{command}");
    }
    // Forms that may not have run the tests at all are not.
    for (n, command) in ["true || pnpm test", "if false; then pnpm test; fi", "pnpm test --help", "xargs pnpm test < files", "pnpm test || true"]
        .iter()
        .enumerate()
    {
        let session = format!("no{n}");
        start(&dir, &session);
        std::thread::sleep(Duration::from_millis(60));
        write(&dir, "src/a.ts", &format!("export const a = 2{n};\n"));
        ran(&dir, &session, command, true);
        block_message(&stop(&dir, &session));
    }
}

const NODE_PASS: &str = "\n> svc@1.0.0 test /repo\n> node --test\n\n\u{1b}[32m✔ adds\u{1b}[39m\nℹ tests 9\nℹ suites 0\nℹ pass 9\nℹ fail 0\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 71.3\n";
const NODE_FAIL: &str = "✖ subtracts\nℹ tests 9\nℹ suites 0\nℹ pass 8\nℹ fail 1\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 71.3\n";

/// Live finding: every session was blocked at the finish after
/// `pnpm test 2>&1 | tail -15` had printed a passing summary.
#[test]
fn a_piped_test_run_is_decided_by_tool_response_output() {
    let dir = repo("piped-output", &ENFORCE);
    let mut n = 0;
    let mut finish = |command: &str, stdout: &str, stderr: &str| {
        n += 1;
        let session = format!("p{n}");
        start(&dir, &session);
        std::thread::sleep(Duration::from_millis(60));
        write(&dir, "src/a.ts", &format!("export const a = 3{n};\n"));
        assert_eq!(ran_with(&dir, &session, command, stdout, stderr), HookOutput::silent());
        let session_state = ratchet_io::state::load_session(&state_of(&dir), &session).unwrap();
        (stop(&dir, &session), session_state.evidence.last().cloned().unwrap())
    };

    // A passing summary came through the pipe: no block, and the record
    // says the result was inferred from output.
    let (out, evidence) = finish("pnpm test 2>&1 | tail -15", NODE_PASS, "");
    assert_eq!(out, HookOutput::silent());
    assert!(evidence.success && evidence.masked && evidence.piped && evidence.inferred_from_output, "{evidence:?}");
    let (out, _) = finish("pnpm test 2>&1 | grep -E \"pass|fail\"", "ℹ pass 9\nℹ fail 0\n", "");
    assert_eq!(out, HookOutput::silent());
    let (out, _) = finish("pnpm test || true", NODE_PASS, "");
    assert_eq!(out, HookOutput::silent());

    // A failing summary: a failed run.
    let (out, evidence) = finish("pnpm test 2>&1 | tail -15", NODE_FAIL, "");
    assert!(block_message(&out).contains("tests-fresh"));
    assert!(!evidence.success && !evidence.inferred_from_output, "{evidence:?}");
    // stdout was cut to the pass count, stderr has the package manager's report.
    let (out, _) = finish("pnpm test | tail -15", NODE_PASS, " ELIFECYCLE  Test failed. See above for more details.\n");
    block_message(&out);

    // Only the pass count: not proven, and the block says what to do.
    let (out, evidence) = finish("pnpm test | grep pass", "ℹ pass 9\n", "");
    let message = block_message(&out).to_owned();
    assert!(message.contains("did not show a complete passing summary"), "{message}");
    assert!(message.contains("run `pnpm test` on its own, or keep the whole summary line"), "{message}");
    assert!(evidence.success && evidence.masked && !evidence.inferred_from_output, "{evidence:?}");

    // A run whose exit status was seen is not second-guessed.
    let (out, evidence) = finish("pnpm test", "", "");
    assert_eq!(out, HookOutput::silent());
    assert!(!evidence.inferred_from_output);
    // A filtered run is still a scoped run.
    let (out, _) = finish("pnpm test --test-name-pattern adds 2>&1 | tail -15", NODE_PASS, "");
    assert!(block_message(&out).contains("which ran only part of the suite"));
    // A run that may not have started is not inferred.
    let (out, _) = finish("true || pnpm test | tail -15", NODE_PASS, "");
    block_message(&out);
}

/// Review findings: an async (shadow) handler printed `systemMessage`,
/// which the harness hands to the model and which used up the label; and
/// two `if` handlers matching one compound command reported twice.
#[test]
fn async_handlers_are_silent_and_each_handler_reports_its_own_pattern() {
    let dir = repo("handlers", &ENFORCE);
    // One compound command, started by the npm handler and the npx one.
    let command = "npm i && npx tsc && yarn add zod";
    let reason = deny_reason(&bash_as(&dir, "s1", command, Some("npm"), false));
    assert!(reason.contains("pnpm-only") && !reason.contains("also"), "{reason}");
    assert_eq!(bash_as(&dir, "s1", command, Some("npx"), true), HookOutput::silent());
    let events = state::read_events(&state_of(&dir)).unwrap();
    let seen: Vec<(EventKind, &str)> = events.iter().map(|e| (e.kind, e.rule_id.as_deref().unwrap_or(""))).collect();
    assert_eq!(seen, [(EventKind::Violation, "pnpm-only"), (EventKind::ShadowHit, "no-npx")], "no finding twice");
    // Without a pattern (one unfiltered handler) the call is seen whole.
    let reason = deny_reason(&bash_as(&dir, "s2", command, None, false));
    assert!(reason.starts_with("ratchet: blocked `npm i`"), "{reason}");

    // A warn line is not used up by a handler nobody sees.
    assert_eq!(bash_as(&dir, "s3", "yarn add zod", Some("yarn"), true), HookOutput::silent());
    assert!(system_message(&bash_as(&dir, "s3", "yarn add zod", Some("yarn"), false)).contains("[no-yarn]"));

    // Neither is the fail-open label.
    let good = make_checks_unreadable(&dir);
    assert_eq!(bash(&dir, "s4", "npm i"), HookOutput::silent());
    restore_checks(&dir, &good);
    assert_eq!(bash_as(&dir, "s4", "npx tsc", Some("npx"), true), HookOutput::silent());
    assert_eq!(bash_as(&dir, "s4", "pnpm i", None, true), HookOutput::silent());
    let label = system_message(&bash(&dir, "s4", "pnpm i"));
    assert_eq!(label, "ratchet: 1 check not evaluated; CI will run it. Run ratchet doctor.");

    // An async Stop observes and records, and never blocks or speaks.
    start(&dir, "s5");
    write(&dir, "src/a.ts", "export const a = 2;\n");
    let payload = with(common(&dir, "s5", "Stop"), json!({ "stop_hook_active": false, "last_assistant_message": "Done." }));
    let quiet = ratchet_hook::Options { quiet: true, ..Default::default() };
    assert_eq!(ratchet_hook::handle_with(HookEventName::Stop, &payload, &quiet), HookOutput::silent());
    block_message(&stop(&dir, "s5"));

    // Path writes: the first matching glob of a rule owns the finding.
    let edit_as = |glob: &str| {
        let payload = with(
            common(&dir, "s6", "PreToolUse"),
            json!({ "tool_name": "Edit", "tool_input": { "file_path": ".env", "old_string": "a", "new_string": "b" } }),
        );
        let options = ratchet_hook::Options { pattern: Some(glob.to_owned()), ..Default::default() };
        ratchet_hook::handle_with(HookEventName::PreToolUse, &payload, &options)
    };
    assert_eq!(edit_as(".env*"), HookOutput::silent());
    deny_reason(&edit_as("**/.env*"));
}

/// Review finding: two handlers failing on the same tool call counted twice
/// toward the three that trip the breaker.
#[test]
fn one_failing_call_counts_once_toward_the_breaker() {
    let dir = repo("dedup", &ENFORCE);
    make_checks_unreadable(&dir);
    for _ in 0..2 {
        // The same tool_use_id, as two `if` handlers of one call send it.
        let payload = with(
            common(&dir, "s1", "PreToolUse"),
            json!({ "tool_name": "Bash", "tool_input": { "command": "npm i && git status" }, "tool_use_id": "toolu_same" }),
        );
        for pattern in ["npm", "git"] {
            let options = ratchet_hook::Options { pattern: Some(pattern.to_owned()), ..Default::default() };
            assert_eq!(ratchet_hook::handle_with(HookEventName::PreToolUse, &payload, &options), HookOutput::silent());
        }
    }
    assert!(!state::breaker_tripped(&state_of(&dir), "s1"));
    assert_eq!(state::read_events(&state_of(&dir)).unwrap().len(), 1);
}

/// Review finding: git option values were read as flag clusters, and a
/// `pattern` rule matched inside commit messages.
#[test]
fn option_values_and_quoted_prose_are_not_denied() {
    let dir = scratch("flags");
    git(&dir, &["init", "-q", "-b", "main"]);
    write(&dir, "AGENTS.md", "Never commit with --no-verify.\nNever force-push.\n");
    write(
        &dir,
        ".ratchet/checks.yaml",
        r#"ratchet: 1
checks:
  - id: no-verify
    kind: action
    from: { source: AGENTS.md, quote: "Never commit with --no-verify." }
    level: enforce
    match: { program: [git], subcommand: [commit], flags: ["--no-verify", "-n"] }
    message: "`git commit --no-verify` skips this repo's commit hooks."
    tests:
      match: ["git commit -n"]
      no_match: ["git commit -mnew"]

  - id: no-force-push
    kind: action
    from: { source: AGENTS.md, quote: "Never force-push." }
    level: enforce
    match: { pattern: "git push .*(--force|-f)\\b" }
    message: "Force-pushing rewrites history."
    tests:
      match: ["git push --force"]
      no_match: ["git push"]
"#,
    );
    for command in [
        "git commit -mnew",
        "git commit -mdone",
        "git commit -uno -m x",
        "git commit -Cnotes",
        "git commit -m -n",
        "git commit -m \"-n\"",
        "echo 'git push --force'",
        "git commit -m 'never git push -f'",
        "git commit -m \"$(cat <<'EOF'\nnever git push --force\nEOF\n)\"",
    ] {
        assert_eq!(bash(&dir, "s1", command), HookOutput::silent(), "{command}");
    }
    for command in ["git commit -nm x", "git commit -m x -n", "git push -f", "cd x && git push origin main --force", "sh -c 'git push -f'"] {
        deny_reason(&bash(&dir, "s1", command));
    }
    // Every forbidden command of one call is named, first in command order.
    let reason = deny_reason(&bash(&dir, "s2", "git push -f && git commit -n -m x"));
    assert!(reason.starts_with("ratchet: blocked `git push -f`"), "{reason}");
    assert!(reason.contains("also   `git commit -n -m x` (no-verify)"), "{reason}");
    assert!(reason.len() <= DENY_MAX_BYTES);
}

#[test]
fn corrupt_state_and_odd_payloads_never_fail() {
    let dir = repo("corrupt", &ENFORCE);
    let sd = state_of(&dir);
    std::fs::create_dir_all(sd.join("sessions")).unwrap();
    std::fs::write(sd.join("sessions/s1.jsonl"), b"\xff\xfe garbage\n{\"type\":\"base\"\n[]\n").unwrap();
    std::fs::write(sd.join("overrides.json"), b"{ nope").unwrap();
    std::fs::write(sd.join("events.jsonl"), b"\x00\x00\x00").unwrap();
    deny_reason(&bash(&dir, "s1", "npm i"));
    write(&dir, "src/a.ts", "export const a = 9;\n");
    // No usable record: a late one is written, so nothing blocks.
    let out = stop(&dir, "s1");
    assert!(out.exit_code == 0 || out.exit_code == 2);

    for payload in [
        &br#"{"cwd":"/"}"#[..],
        br#"{"session_id":"s","cwd":"/definitely/not/a/dir","tool_name":"Bash","tool_input":{"command":"npm i"}}"#,
        br#"{"session_id":"s","cwd":"/","tool_name":"Bash","tool_input":"npm i"}"#,
    ] {
        for event in HookEventName::ALL {
            assert_eq!(ratchet_hook::handle(event, payload, None), HookOutput::silent(), "{event:?}");
        }
    }
    // Without a directory in the payload the hook reads the repository its
    // process is in. In this process that is the checkout, where a file that
    // changes meanwhile is a reason to block; so these go to one outside it.
    let state = scratch("corrupt-state");
    for payload in [&b""[..], b"not json", b"\xff\xfe\x00", b"[]", b"null", br#"{"session_id":7,"cwd":[]}"#] {
        for event in HookEventName::ALL {
            let what = format!("{event:?} on {}", String::from_utf8_lossy(payload));
            assert_silent(&run_entry(&[&format!("{event:?}")], payload, &[], &state), &what);
        }
    }
}

// ---------------------------------------------------------------------------
// Fault injection on a real process
// ---------------------------------------------------------------------------

/// The `hook_entry` example Cargo built next to this test. `cargo test` for
/// the whole crate builds it; `cargo test --test <name>` does not, and would
/// run the tests below against the program an earlier build left behind.
///
/// Including the example's source makes it a source of this test program as
/// well, so an edit to it alone gives this program a new date too, which
/// `out_of_date` relies on.
fn entry_binary() -> &'static Path {
    static ENTRY: OnceLock<PathBuf> = OnceLock::new();
    const _: &[u8] = include_bytes!("../../examples/hook_entry.rs");
    ENTRY.get_or_init(|| {
        let exe = std::env::current_exe().unwrap();
        let tests_built = exe.metadata().and_then(|m| m.modified()).unwrap();
        let name = if cfg!(windows) { "hook_entry.exe" } else { "hook_entry" };
        // Walk upward from current_exe() so both classic Cargo layout
        // (`target/<profile>/deps/hook-<hash>`) and Cargo 1.94+ build-dir layout
        // (`target/<profile>/build/<pkg>/<hash>/deps/hook-<hash>`) find `examples/hook_entry`.
        let found = exe.ancestors().skip(1).map(|dir| dir.join("examples").join(name)).find(|p| p.is_file());
        let problem = match &found {
            Some(entry) => out_of_date(entry, tests_built),
            None => Some(format!("there is no `examples/{name}` above {}", exe.display())),
        };
        if let Some(problem) = problem {
            panic!("{problem}; `cargo build -p ratchet-hook --example hook_entry` builds it (add `--release` for a release test)");
        }
        found.unwrap()
    })
}

/// Why `entry` may be older than the test program, which was built at
/// `tests_built`: one of the files its Cargo dep-info names (`hook_entry.d`,
/// next to it) was saved after the one and before the other, or is gone. A
/// file saved later than both says nothing: it is an edit made while the
/// tests run, or wait for another crate's to end. A change to a `Cargo.toml`
/// alone is not in that list.
fn out_of_date(entry: &Path, tests_built: SystemTime) -> Option<String> {
    let deps = entry.with_extension("d");
    let Ok(text) = std::fs::read_to_string(&deps) else {
        return Some(format!("cannot read {}, which names the sources of the example", deps.display()));
    };
    let built = entry.metadata().and_then(|m| m.modified()).unwrap();
    // `<program>: <source> <source>...`, a space in a path as `\ `.
    let sources = text.lines().next().and_then(|line| line.split_once(": ")).map_or("", |(_, sources)| sources);
    let sources = sources.replace("\\ ", "\0");
    let mut sources = sources.split_whitespace().map(|s| PathBuf::from(s.replace('\0', " "))).peekable();
    if sources.peek().is_none() {
        return Some(format!("{} names no source of the example", deps.display()));
    }
    sources
        .find(|source| {
            let changed = source.metadata().and_then(|m| m.modified());
            !changed.is_ok_and(|changed| changed <= built || changed > tests_built)
        })
        .map(|source| format!("{} is older than its source {}", entry.display(), source.display()))
}

#[test]
fn a_hook_entry_older_than_a_source_or_without_its_list_of_sources_is_not_run() {
    let dir = scratch("entry dep info");
    let (entry, source, other) = (dir.join("hook_entry"), dir.join("lib.rs"), dir.join("main.rs"));
    let time = |seconds: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000 + seconds);
    let at = |path: &Path, seconds: u64| {
        let file = std::fs::File::options().write(true).create(true).truncate(false).open(path).unwrap();
        file.set_modified(time(seconds)).unwrap();
    };
    let tests_built = time(20);
    at(&entry, 10);
    at(&source, 5);
    at(&other, 10);
    let says = |what: &str| {
        let problem = out_of_date(&entry, tests_built);
        assert!(problem.as_deref().is_some_and(|p| p.contains(what)), "{what}: {problem:?}");
    };
    says("cannot read");
    write(&dir, "hook_entry.d", &format!("{}:\n", entry.display()));
    says("names no source");
    let quoted = |path: &Path| path.display().to_string().replace(' ', "\\ ");
    write(&dir, "hook_entry.d", &format!("{}: {} {}\n", quoted(&entry), quoted(&source), quoted(&other)));
    assert_eq!(out_of_date(&entry, tests_built), None);
    for seconds in [11, 20] {
        at(&other, seconds);
        says("main.rs");
    }
    // Saved after both programs were built.
    at(&other, 21);
    assert_eq!(out_of_date(&entry, tests_built), None);
    std::fs::remove_file(&other).unwrap();
    says("main.rs");
}

/// The hook as its own process, in `cwd` as a harness starts it, with the
/// environment `support::process_root` sets, a state directory of its own
/// and deadlines twenty times as long.
fn entry(cwd: &Path, state: &Path) -> Command {
    crate::support::process_root();
    let mut cmd = Command::new(entry_binary());
    cmd.current_dir(cwd)
        .env("RATCHET_STATE_DIR", state)
        .env("RATCHET_DEADLINE_SCALE", "20")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    elapsed: Duration,
}

fn run_entry(args: &[&str], stdin: &[u8], env: &[(&str, &str)], state: &Path) -> Ran {
    // Before it has read the payload, the hook looks for the repository from
    // the directory of the process, which is not always the one it was given.
    let cwd = serde_json::from_slice::<Value>(stdin)
        .ok()
        .and_then(|v| v["cwd"].as_str().map(PathBuf::from))
        .filter(|dir| dir.is_dir())
        .unwrap_or_else(|| crate::support::process_root().to_path_buf());
    run_entry_in(&cwd, args, stdin, env, state)
}

fn run_entry_in(cwd: &Path, args: &[&str], stdin: &[u8], env: &[(&str, &str)], state: &Path) -> Ran {
    let mut cmd = entry(cwd, state);
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let started = Instant::now();
    let mut child = cmd.spawn().unwrap();
    let mut pipe = child.stdin.take().unwrap();
    let _ = pipe.write_all(stdin);
    drop(pipe);
    let out = child.wait_with_output().unwrap();
    Ran {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        elapsed: started.elapsed(),
    }
}

fn assert_silent(r: &Ran, what: &str) {
    assert_eq!(r.code, Some(0), "{what}: exit code");
    assert_eq!(r.stdout, "", "{what}: stdout");
    assert_eq!(r.stderr, "", "{what}: stderr");
}

#[test]
fn process_exit_discipline() {
    let dir = repo("process", &ENFORCE);
    let state = scratch("process-state");
    let pre = |command: &str| {
        with(common(&dir, "p1", "PreToolUse"), json!({ "tool_name": "Bash", "tool_input": { "command": command } }))
    };
    let stop_payload = with(common(&dir, "p1", "Stop"), json!({ "stop_hook_active": false, "last_assistant_message": "Done." }));

    let loaded = ratchet_io::plan::load_plan(&dir).unwrap().unwrap();
    let stamp = ratchet_io::settings::hook_stamp(&loaded.plan);

    // The decisions, through a real process.
    let deny = run_entry(&["PreToolUse", "--stamp", &stamp], &pre("npm i"), &[], &state);
    assert_eq!(deny.code, Some(0));
    assert_eq!(deny.stderr, "");
    let v: Value = serde_json::from_str(&deny.stdout).unwrap();
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_silent(&run_entry(&["PreToolUse", "--stamp", &stamp], &pre("pnpm i"), &[], &state), "pass");
    assert_silent(&run_entry(&["pre-tool-use"], &pre("npm i"), &[("RATCHET", "0")], &state), "RATCHET=0");

    assert_silent(&run_entry(&["SessionStart"], &with(common(&dir, "p1", "SessionStart"), json!({})), &[], &state), "start");
    write(&dir, "src/a.ts", "export const a = 2;\n");
    let block = run_entry(&["Stop", "--stamp", &stamp], &stop_payload, &[], &state);
    assert_eq!(block.code, Some(2), "{}", block.stderr);
    assert_eq!(block.stdout, "");
    assert!(block.stderr.starts_with("ratchet: 1 issue to fix before you finish"), "{}", block.stderr);

    // Faults: always exit 0 with nothing printed.
    assert_silent(&run_entry(&["PreToolUse"], b"garbage \xff\x00", &[], &state), "garbage stdin");
    assert_silent(&run_entry(&["PreToolUse"], b"", &[], &state), "empty stdin");
    assert_silent(&run_entry(&["Stop"], b"{\"cwd\":", &[], &state), "truncated stdin");
    assert_silent(&run_entry(&["NoSuchEvent"], &pre("npm i"), &[], &state), "unknown event");
    assert_silent(&run_entry(&[], &pre("npm i"), &[], &state), "no event");
    assert_silent(&run_entry(&["PreToolUse", "--stamp"], &pre("pnpm i"), &[], &state), "dangling --stamp");
    let big = vec![b' '; ratchet_hook::MAX_STDIN_BYTES + 10];
    assert_silent(&run_entry(&["PreToolUse"], &big, &[], &state), "oversized stdin");

    // git missing: Stop cannot evaluate, so it allows.
    let no_git = scratch("empty-path");
    assert_silent(&run_entry(&["Stop"], &stop_payload, &[("PATH", no_git.to_str().unwrap())], &state), "no git");

    // State directory unusable (a file where the directory should be).
    let file = scratch("state-file").join("file");
    std::fs::write(&file, b"x").unwrap();
    assert_silent(&run_entry(&["Stop"], &stop_payload, &[], &file), "unwritable state");
    assert_silent(&run_entry(&["SessionStart"], &with(common(&dir, "p2", "SessionStart"), json!({})), &[], &file), "unwritable state");

    // Missing and invalid checks.yaml.
    let rules = dir.join(".ratchet/checks.yaml");
    let good = std::fs::read(&rules).unwrap();
    // An invalid check is a config state: exit 0, one user-only line.
    std::fs::write(&rules, b"ratchet: 1\nchecks:\n  - { id: x, kind: nope }\n").unwrap();
    let invalid = run_entry(&["PreToolUse"], &pre("npm i"), &[], &state);
    assert_eq!((invalid.code, invalid.stderr.as_str()), (Some(0), ""));
    let v: Value = serde_json::from_str(&invalid.stdout).unwrap();
    assert!(v["systemMessage"].as_str().unwrap().contains("1 check is invalid"), "{}", invalid.stdout);
    assert_silent(&run_entry(&["PreToolUse", "--async"], &pre("npm i"), &[], &state), "invalid checks.yaml, async");
    std::fs::write(&rules, b"\x00 not yaml: [").unwrap();
    assert_silent(&run_entry(&["PreToolUse"], &pre("npm i"), &[], &state), "invalid checks.yaml, said once");
    std::fs::remove_file(&rules).unwrap();
    assert_silent(&run_entry(&["PreToolUse"], &pre("npm i"), &[], &state), "missing checks.yaml");
    assert_silent(&run_entry(&["Stop"], &stop_payload, &[], &state), "missing checks.yaml at Stop");
    std::fs::write(&rules, good).unwrap();

    // Not a git repository at all.
    let plain = scratch("not-a-repo");
    let outside = with(common(&plain, "p1", "PreToolUse"), json!({ "tool_name": "Bash", "tool_input": { "command": "npm i" } }));
    assert_silent(&run_entry(&["PreToolUse"], &outside, &[], &state), "no repo");
    // A `.git` that is not a repository: git itself fails.
    std::fs::create_dir_all(plain.join(".git")).unwrap();
    write(&plain, ".ratchet/checks.yaml", &checks(&ENFORCE));
    let fake = with(common(&plain, "p1", "Stop"), json!({ "stop_hook_active": false }));
    assert_silent(&run_entry(&["Stop"], &fake, &[], &state), "broken repo");
    assert_silent(&run_entry(&["SessionStart"], &with(common(&plain, "p1", "SessionStart"), json!({})), &[], &state), "broken repo");
}

#[test]
fn watchdog_ends_a_stuck_process_with_exit_zero() {
    let state = scratch("watchdog-state");
    // Stdin is a pipe that never closes: PreToolUse must still exit 0 at the
    // watchdog deadline (100 ms).
    let mut child = entry(&state, &state)
        .arg("PreToolUse")
        .env_remove("RATCHET_DEADLINE_SCALE")
        .spawn()
        .unwrap();
    let started = Instant::now();
    let pipe = child.stdin.take().unwrap();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(started.elapsed() < Duration::from_secs(5), "the watchdog did not fire");
        std::thread::sleep(Duration::from_millis(5));
    };
    drop(pipe);
    assert_eq!(status.code(), Some(0));
    assert!(started.elapsed() >= Duration::from_millis(90));
    let out = child.wait_with_output().unwrap();
    assert!(out.stdout.is_empty() && out.stderr.is_empty());
}

/// A repository with one enforced rule against `npm`, and `extra` lines on it.
fn npm_repo(name: &str, extra: &str) -> PathBuf {
    let dir = scratch(name);
    git(&dir, &["init", "-q", "-b", "main"]);
    write(
        &dir,
        ".ratchet/checks.yaml",
        &format!(
            "ratchet: 1\nchecks:\n  - id: pnpm-only\n    kind: action\n    from: {{ source: AGENTS.md, quote: \"Always use pnpm, never npm.\" }}\n    level: enforce\n{extra}    match: {{ program: [npm] }}\n    message: \"This repo uses pnpm.\"\n    tests:\n      match: [\"npm i zod\"]\n      no_match: [\"pnpm i zod\"]\n"
        ),
    );
    write(&dir, "AGENTS.md", AGENTS);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    dir
}

fn decision(r: &Ran) -> (String, String) {
    assert_eq!(r.code, Some(0), "{}", r.stderr);
    let v: Value = serde_json::from_str(&r.stdout).unwrap_or_else(|e| panic!("deny JSON ({e}): {:?}", r.stdout));
    let h = &v["hookSpecificOutput"];
    (h["permissionDecision"].as_str().unwrap_or("").to_owned(), h["permissionDecisionReason"].as_str().unwrap_or("").to_owned())
}

#[test]
fn a_long_line_of_assignments_and_commands_is_still_read() {
    // 64 long assignments, the command, then thousands of short commands:
    // read through a pipe, as a harness sends it.
    let mut line = String::new();
    for i in 0..64 {
        line.push_str(&format!("A{i}={}; ", "x".repeat(850)));
    }
    line.push_str("npm install;");
    line.push_str(&"a;".repeat(4000));
    for (name, extra) in [("padded", ""), ("padded-opaque", "    on_opaque: deny\n")] {
        let dir = npm_repo(name, extra);
        let state = scratch(&format!("{name}-state"));
        let payload = with(common(&dir, "p1", "PreToolUse"), json!({ "tool_name": "Bash", "tool_input": { "command": line } }));
        let r = run_entry(&["PreToolUse"], &payload, &[], &state);
        let (decision, reason) = decision(&r);
        assert_eq!(decision, "deny", "{name}: {reason}");
        assert!(reason.contains("pnpm-only"), "{name}: the rule itself answers: {reason}");
    }
}

#[test]
fn a_call_that_cannot_be_checked_in_time_is_denied_only_under_on_opaque_deny() {
    // Stdin never closes, so the hook reaches its deadline with nothing
    // evaluated. `on_opaque: deny` asks for a deny; nothing else does.
    let stuck = |dir: &Path, state: &Path, event: &str| {
        let mut child = entry(dir, state)
            .arg(event)
            // A debug build on a busy machine: the watchdog compiles the
            // plan itself here, within four deadlines.
            .env("RATCHET_DEADLINE_SCALE", "5")
            .spawn()
            .unwrap();
        let started = Instant::now();
        let pipe = child.stdin.take().unwrap();
        let out = child.wait_with_output().unwrap();
        drop(pipe);
        assert!(started.elapsed() < Duration::from_secs(10), "the watchdog did not fire");
        Ran {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            elapsed: started.elapsed(),
        }
    };
    let strict = npm_repo("deadline-opaque", "    on_opaque: deny\n");
    let state = scratch("deadline-opaque-state");
    let (decision, reason) = decision(&stuck(&strict, &state, "PreToolUse"));
    assert_eq!(decision, "deny", "{reason}");
    assert!(reason.contains("not checked: internal deadline exceeded") && reason.contains("on_opaque: deny"), "{reason}");
    // The key is about a command that cannot be read: Stop is not blocked.
    assert_silent(&stuck(&strict, &state, "Stop"), "Stop under on_opaque: deny");

    let lax = npm_repo("deadline-default", "");
    let state = scratch("deadline-default-state");
    assert_silent(&stuck(&lax, &state, "PreToolUse"), "PreToolUse with the default policy");
}

/// Bytes in every `sessions/*.fail` file under `state`: the fail-opens the
/// breaker has counted.
fn fail_bytes(state: &Path) -> u64 {
    fn walk(dir: &Path, total: &mut u64) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, total);
            } else if path.extension().is_some_and(|e| e == "fail") {
                *total += entry.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    let mut total = 0;
    walk(state, &mut total);
    total
}

/// `rm -f` commands of 60 paths each, `<head>/0` to `<head>/<n-1>`, then
/// `tail`.
fn many_removals(head: &str, n: usize, tail: &str) -> String {
    let names: Vec<String> = (0..n).map(|i| format!("{head}/{i}")).collect();
    let mut line: Vec<String> = names.chunks(60).map(|chunk| format!("rm -f {}", chunk.join(" "))).collect();
    line.push(tail.to_owned());
    line.join("; ")
}

#[cfg(unix)]
#[test]
fn paths_through_link_loops_are_judged_inside_the_deadline() {
    use std::os::unix::fs::symlink;
    let dir = repo("link-loops", &ENFORCE);
    let state = scratch("link-loops-state");
    std::fs::create_dir_all(dir.join("loop")).unwrap();
    symlink("b", dir.join("loop/a")).unwrap();
    symlink("a", dir.join("loop/b")).unwrap();
    symlink("z", dir.join("z")).unwrap();
    for i in 0..40 {
        symlink(format!("c{}", (i + 1) % 40), dir.join(format!("c{i}"))).unwrap();
    }
    symlink(".env", dir.join("alias")).unwrap();
    let pre = |session: &str, id: &str, command: &str| {
        let mut base = common(&dir, session, "PreToolUse");
        base["tool_use_id"] = json!(id);
        with(base, json!({ "tool_name": "Bash", "tool_input": { "command": command } }))
    };
    // A warm plan, so the calls below time path resolution only.
    let (d, _) = decision(&run_entry(&["PreToolUse"], &pre("warm", "w0", "npm i"), &[], &state));
    assert_eq!(d, "deny");
    // 0.3.0 followed every one of these paths round its loop, 2,400 times
    // a line: seconds, past a 1 s deadline, and the call was allowed.
    let scale = [("RATCHET_DEADLINE_SCALE", "10")];
    for (n, head) in ["loop/a", "z", "c0"].iter().enumerate() {
        for tail in ["rm -f .env", "echo x > alias", "rm -f db/../.env"] {
            let line = many_removals(head, 2400, tail);
            let r = run_entry(&["PreToolUse"], &pre("loops", &format!("t{n}-{tail}"), &line), &scale, &state);
            let (d, reason) = decision(&r);
            assert_eq!(d, "deny", "{head}, {tail}: {reason}");
            assert!(reason.contains("no-env-writes"), "{head}, {tail}: {reason}");
        }
    }
    // A link to the protected file after many plain paths is still followed.
    let line = many_removals("plain", 300, "rm -f alias");
    let (d, reason) = decision(&run_entry(&["PreToolUse"], &pre("loops", "plain", &line), &scale, &state));
    assert_eq!(d, "deny", "{reason}");
    assert_eq!(fail_bytes(&state), 0, "no call is counted as a fail-open");
}

#[cfg(unix)]
#[test]
fn a_line_with_more_linked_paths_than_a_call_resolves_is_denied() {
    use std::os::unix::fs::symlink;
    let dir = repo("link-budget", &ENFORCE);
    let state = scratch("link-budget-state");
    // 4,500 links, each to a directory of its own: a path below one costs
    // a lstat, a readlink and a lstat of the directory, more in all than
    // one call may spend. The line stays under the lexer's 64 KiB.
    for i in 0..4500 {
        std::fs::create_dir_all(dir.join(format!("d/{i}"))).unwrap();
        symlink(format!("d/{i}"), dir.join(format!("l{i}"))).unwrap();
    }
    let line = many_removals("", 0, "");
    let names: Vec<String> = (0..4500).map(|i| format!("l{i}/a")).collect();
    let mut line: Vec<String> = std::iter::once(line).filter(|l| !l.is_empty()).collect();
    line.extend(names.chunks(60).map(|chunk| format!("rm -f {}", chunk.join(" "))));
    let line = line.join("; ");
    assert!(line.len() < 64 * 1024);
    let payload = with(common(&dir, "budget", "PreToolUse"), json!({ "tool_name": "Bash", "tool_input": { "command": line } }));
    let (d, reason) = decision(&run_entry(&["PreToolUse"], &payload, &[], &state));
    assert_eq!(d, "deny", "{reason}");
    assert!(reason.contains("more paths through symbolic links than one hook call resolves"), "{reason}");
    // A short line through the same links is judged path by path.
    let payload = with(common(&dir, "budget", "PreToolUse"), json!({ "tool_name": "Bash", "tool_input": { "command": "rm -f l1/a l2/b" } }));
    assert_silent(&run_entry(&["PreToolUse"], &payload, &[], &state), "a short line");
    assert_eq!(fail_bytes(&state), 0);
}

#[cfg(unix)]
#[test]
fn a_write_through_a_link_named_after_sixty_four_other_targets_is_denied() {
    use std::os::unix::fs::symlink;
    let dir = repo("link-past-64", &ENFORCE);
    write(&dir, ".env", "A=1\n");
    symlink(".env", dir.join("notes.txt")).unwrap();
    let names = |head: &str| (0..64).map(|i| format!("{head}{i}")).collect::<Vec<_>>().join(" ");
    let redirects = (0..64).map(|i| format!("> build/r{i}")).collect::<Vec<_>>().join(" ");
    for line in [
        format!("echo TOKEN=x | tee {} notes.txt", names("build/o")),
        format!("touch {} notes.txt", names("src/f")),
        format!("rm -f {} notes.txt", names("build/f")),
        format!("echo x > /dev/null {redirects} > notes.txt"),
    ] {
        let reason = deny_reason(&bash(&dir, "past-64", &line));
        assert!(reason.contains("no-env-writes"), "{line}: {reason}");
    }
    // The same commands with no link to a protected file in them.
    let out = bash(&dir, "past-64", &format!("touch {} src/notes.txt", names("src/f")));
    assert!(!out.stdout.contains("\"deny\""), "{out:?}");
}

#[cfg(unix)]
#[test]
fn a_read_through_a_link_named_after_two_hundred_and_fifty_six_other_files_is_denied() {
    use std::os::unix::fs::symlink;
    let yaml = r#"ratchet: 1
checks:
  - id: no-read-secrets
    kind: action
    from: { source: AGENTS.md, quote: "Never edit .env files." }
    level: enforce
    match: { read: ["**/.env*", ".env*"] }
    message: "Do not read {{file}}."
    tests: { match: [".env"], no_match: ["src/a.ts"] }
"#;
    let dir = custom_repo("read-past-256", yaml);
    write(&dir, ".env", "A=1\n");
    symlink(".env", dir.join("notes.txt")).unwrap();
    let files = (0..300).map(|i| format!("src/f{i}")).collect::<Vec<_>>().join(" ");
    for line in [format!("cat {files} notes.txt"), format!("grep -h KEY {files} notes.txt"), format!("cat {files}; head notes.txt")] {
        let reason = deny_reason(&bash(&dir, "past-256", &line));
        assert!(reason.contains("no-read-secrets"), "{line}: {reason}");
    }
    let out = bash(&dir, "past-256", &format!("cat {files} src/a.ts"));
    assert!(!out.stdout.contains("\"deny\""), "{out:?}");
}

#[test]
fn a_call_that_reaches_its_share_of_the_deadline_while_resolving_paths_is_denied_in_time() {
    // The call starts on its paths late: past the share of the deadline
    // they may take (40% of 2 s at run_entry's scale of 20). A line that
    // needs a few hundred filesystem calls then stops at its first look at
    // the clock and is answered as a whole, before the deadline, where it
    // would have been let through. The first 0.4.0 build resolved every path and
    // allowed it.
    let dir = repo("resolve-late", &ENFORCE);
    let state = scratch("resolve-late-state");
    let pre = |id: &str, command: &str| {
        let mut base = common(&dir, "late", "PreToolUse");
        base["tool_use_id"] = json!(id);
        with(base, json!({ "tool_name": "Bash", "tool_input": { "command": command } }))
    };
    let (d, _) = decision(&run_entry(&["PreToolUse"], &pre("w0", "npm i"), &[], &state));
    assert_eq!(d, "deny");
    let late = [("RATCHET_TEST_PRE_TOOL_DELAY_MS", "1000")];
    let line = many_removals("plain", 600, "true");
    let (d, reason) = decision(&run_entry(&["PreToolUse"], &pre("t1", &line), &late, &state));
    assert_eq!(d, "deny", "{reason}");
    assert!(reason.contains("than one hook call resolves"), "{reason}");
    // A short line never looks at the clock: it is judged path by path.
    assert_silent(&run_entry(&["PreToolUse"], &pre("t2", "rm -f plain/1 plain/2"), &late, &state), "a short line");
    // On time, the long line is judged path by path too.
    assert_silent(&run_entry(&["PreToolUse"], &pre("t3", &line), &[], &state), "on time");
    assert_eq!(fail_bytes(&state), 0);
}

// Linux only: the link targets are longer than macOS lets a path be.
#[cfg(target_os = "linux")]
#[test]
fn a_file_path_through_more_links_than_a_call_resolves_is_denied() {
    use std::os::unix::fs::symlink;
    let dir = repo("link-budget-path", &ENFORCE);
    let state = scratch("link-budget-path-state");
    // A directory 150 levels deep, and a chain of 30 links, each of which
    // goes down it and back up five times before it names the next one:
    // the kernel follows the chain to `.env`, one hook call stops before.
    const DEPTH: usize = 150;
    const LINKS: usize = 30;
    std::fs::create_dir_all(dir.join(vec!["a"; DEPTH].join("/"))).unwrap();
    let rounds = format!("{}{}", "a/".repeat(DEPTH), "../".repeat(DEPTH)).repeat(5);
    for i in 0..LINKS {
        let next = if i + 1 == LINKS { String::from(".env") } else { format!("l{}", i + 1) };
        symlink(format!("{rounds}{next}"), dir.join(format!("l{i}"))).unwrap();
    }
    write(&dir, ".env", "A=1\n");
    assert_eq!(std::fs::canonicalize(dir.join("l0")).unwrap(), std::fs::canonicalize(dir.join(".env")).unwrap());
    let payload = with(
        common(&dir, "budget-path", "PreToolUse"),
        json!({ "tool_name": "Write", "tool_input": { "file_path": dir.join("l0").to_str().unwrap(), "content": "A=2\n" } }),
    );
    let (d, reason) = decision(&run_entry(&["PreToolUse"], &payload, &[], &state));
    assert_eq!(d, "deny", "{reason}");
    assert!(reason.contains("more symbolic links than one hook call resolves"), "{reason}");
    // The last links of the chain are within reach.
    let payload = with(
        common(&dir, "budget-path", "PreToolUse"),
        json!({ "tool_name": "Write", "tool_input": { "file_path": dir.join(format!("l{}", LINKS - 2)).to_str().unwrap(), "content": "A=2\n" } }),
    );
    let (d, reason) = decision(&run_entry(&["PreToolUse"], &payload, &[], &state));
    assert_eq!(d, "deny", "{reason}");
    assert!(reason.contains("no-env-writes"), "{reason}");
    assert_eq!(fail_bytes(&state), 0);
}

#[test]
fn a_deny_given_after_the_deadline_is_not_counted_as_a_fail_open() {
    // A cold plan build that outlasts the deadline: the main thread's deny
    // comes late, while the watchdog is still loading a plan of its own to
    // learn whether the repository is strict. The deny is the answer, and
    // the breaker does not count it.
    let dir = npm_repo("late-deny", "");
    let state = scratch("late-deny-state");
    //
    // The watchdog starts its load one deadline after the main thread's, so
    // the main thread has that long to get from its plan to its answer: a
    // second here. (At 200 ms a busy Windows runner lost the race.)
    let slow = [("RATCHET_DEADLINE_SCALE", "10"), ("RATCHET_TEST_PLAN_BUILD_DELAY_MS", "1500")];
    for i in 0..4 {
        // A guidance file changed: the plan is built again.
        write(&dir, "AGENTS.md", &format!("{AGENTS}{}", "\n".repeat(i + 1)));
        let mut base = common(&dir, "late", "PreToolUse");
        base["tool_use_id"] = json!(format!("late-{i}"));
        let payload = with(base, json!({ "tool_name": "Bash", "tool_input": { "command": "npm i" } }));
        let r = run_entry(&["PreToolUse"], &payload, &slow, &state);
        let (d, reason) = decision(&r);
        assert_eq!(d, "deny", "call {i}: {reason}");
        assert!(reason.contains("pnpm-only"), "call {i}: the rule answers: {reason}");
        assert_eq!(fail_bytes(&state), 0, "call {i} is not a fail-open");
    }
}

/// The harness may start the hook outside the repository: at the deadline
/// the payload's `cwd` says whose strictness counts, as for the call itself.
#[test]
fn a_late_deny_stands_when_the_hook_was_started_outside_the_repository() {
    let dir = npm_repo("late-outside", "");
    let state = scratch("late-outside-state");
    let outside = scratch("late-outside-cwd");
    let slow = [("RATCHET_DEADLINE_SCALE", "10"), ("RATCHET_TEST_PLAN_BUILD_DELAY_MS", "1500")];
    let payload = with(common(&dir, "late", "PreToolUse"), json!({ "tool_name": "Bash", "tool_input": { "command": "npm i" } }));
    let (d, reason) = decision(&run_entry_in(&outside, &["PreToolUse"], &payload, &slow, &state));
    assert_eq!(d, "deny", "{reason}");
    assert!(reason.contains("pnpm-only"), "{reason}");
    assert_eq!(fail_bytes(&state), 0);
}

#[test]
fn an_unevaluated_deny_at_the_deadline_does_not_trip_the_breaker() {
    // The plan is loaded and asks for `on_opaque: deny`; then the call
    // overruns. The watchdog denies it unevaluated, as asked, and that is
    // not a fail-open: three of them leave the session's checks on.
    let dir = npm_repo("late-strict", "    on_opaque: deny\n");
    let state = scratch("late-strict-state");
    let pre = |i: usize, command: &str| {
        let mut base = common(&dir, "strict", "PreToolUse");
        base["tool_use_id"] = json!(format!("strict-{i}"));
        with(base, json!({ "tool_name": "Bash", "tool_input": { "command": command } }))
    };
    let (d, _) = decision(&run_entry(&["PreToolUse"], &pre(0, "npm i"), &[], &state));
    assert_eq!(d, "deny");
    let stuck = [("RATCHET_DEADLINE_SCALE", "1"), ("RATCHET_TEST_PRE_TOOL_DELAY_MS", "3000")];
    for i in 1..=3 {
        let r = run_entry(&["PreToolUse"], &pre(i, "pnpm i"), &stuck, &state);
        let (d, reason) = decision(&r);
        assert_eq!(d, "deny", "call {i}: {reason}");
        assert!(reason.contains("internal deadline exceeded"), "call {i}: {reason}");
        assert!(r.elapsed < Duration::from_millis(2500), "call {i}: the watchdog answered");
    }
    assert_eq!(fail_bytes(&state), 0);
    let (d, reason) = decision(&run_entry(&["PreToolUse"], &pre(4, "npm i"), &[], &state));
    assert_eq!(d, "deny", "{reason}");
    assert!(reason.contains("pnpm-only"), "{reason}");
}

#[test]
fn a_git_entry_below_the_root_does_not_switch_the_repository_rules_off() {
    let dir = repo("nested-root", &ENFORCE);
    // Ratchet runs here: the repository has a state directory.
    assert!(deny_reason(&bash(&dir, "nested", "npm i")).contains("pnpm-only"));
    // An empty `.git` file and an empty `.git` directory hold no
    // repository; `git init` makes one without a plan; a `.git` file that
    // points nowhere looks like a worktree.
    std::fs::create_dir_all(dir.join("w1")).unwrap();
    std::fs::write(dir.join("w1/.git"), "").unwrap();
    std::fs::create_dir_all(dir.join("w2/.git")).unwrap();
    std::fs::create_dir_all(dir.join("w3")).unwrap();
    git(&dir.join("w3"), &["init", "-q", "-b", "main"]);
    std::fs::create_dir_all(dir.join("w4")).unwrap();
    std::fs::write(dir.join("w4/.git"), "gitdir: /nowhere/at/all\n").unwrap();
    for w in ["w1", "w2", "w3", "w4"] {
        let cwd = dir.join(w);
        assert!(deny_reason(&bash(&cwd, "nested", "npm install")).contains("pnpm-only"), "{w}");
        assert!(deny_reason(&bash(&cwd, "nested", "rm ../.env")).contains("no-env-writes"), "{w}");
        assert!(deny_reason(&edit(&cwd, "nested", "../.env")).contains("no-env-writes"), "{w}");
        let abs = dir.join(".env");
        assert!(deny_reason(&edit(&cwd, "nested", abs.to_str().unwrap())).contains("no-env-writes"), "{w}");
        assert!(bash(&cwd, "nested", "pnpm install").stdout.is_empty(), "{w}");
    }
    // A nested repository with a plan of its own is judged by it.
    let inner = dir.join("w3");
    write(&inner, ".ratchet/checks.yaml", &checks(&ENFORCE).replace("program: [npm]", "program: [bun]"));
    assert!(bash(&inner, "nested", "npm install").stdout.is_empty());
    assert!(deny_reason(&bash(&inner, "nested", "bun install")).contains("pnpm-only"));
}

#[test]
fn a_rule_added_in_a_package_after_the_plan_is_cached_is_enforced() {
    let dir = repo("nested-guidance", &ENFORCE);
    write(&dir, "packages/api/src/index.ts", "export {};\n");
    for _ in 0..3 {
        // The first call makes the state directory, the second the cache.
        assert!(deny_reason(&bash(&dir, "nested-guidance", "npm i")).contains("pnpm-only"));
    }
    assert!(ratchet_io::plan::read_cache(&dir, &state_of(&dir)).is_some(), "the plan is cached");
    assert!(bash(&dir, "nested-guidance", "bun add x").stdout.is_empty());
    std::thread::sleep(Duration::from_millis(30));
    write(
        &dir,
        "packages/api/CLAUDE.md",
        "# API\n\n## api-no-bun\nNever use bun here.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: bun *\nok: pnpm add x\nbad: bun add x\n```\n",
    );
    assert!(deny_reason(&bash(&dir, "nested-guidance", "bun add x")).contains("api-no-bun"));
}

#[test]
fn pre_tool_use_is_fast() {
    let dir = repo("speed", &ENFORCE);
    let state = scratch("speed-state");
    let payload = with(common(&dir, "p1", "PreToolUse"), json!({ "tool_name": "Bash", "tool_input": { "command": "npm i" } }));
    let mut times: Vec<Duration> = (0..20)
        .map(|_| {
            let r = run_entry(&["PreToolUse"], &payload, &[], &state);
            assert_eq!(r.code, Some(0));
            assert!(!r.stdout.is_empty());
            r.elapsed
        })
        .collect();
    times.sort();
    // The contract is p99 <= 30 ms for a release build; this debug-build
    // check only guards against an accidental child process or sleep.
    assert!(times[10] < Duration::from_millis(250), "median {:?}", times[10]);
}

// ---------------------------------------------------------------------------
// The hooks block, end to end with the real handler lists
// ---------------------------------------------------------------------------

#[test]
fn sync_writes_a_stamped_block_and_off_removes_it() {
    use ratchet_io::{plan, settings};

    let dir = repo("sync", &ENFORCE);
    let loaded = plan::load_plan(&dir).unwrap().unwrap();
    assert_eq!(loaded.plan.rule("pnpm-only").unwrap().from.line, Some(3));
    let binary = Path::new("/abs/path/to/ratchet");

    let report = settings::sync_hooks(&dir, &loaded.plan, binary).unwrap();
    assert!(report.changed && report.handlers > 0 && report.sync_handlers > 0);
    assert_eq!(report.stamp.len(), 16);
    assert_eq!(settings::installed_stamp(&dir).unwrap(), Some(report.stamp.clone()));
    let again = settings::sync_hooks(&dir, &loaded.plan, binary).unwrap();
    assert!(!again.changed, "sync is idempotent");

    let text = std::fs::read_to_string(dir.join(".claude/settings.local.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let hooks = v["hooks"].as_object().unwrap();
    for event in ["SessionStart", "PreToolUse", "PostToolUse", "PostToolUseFailure", "Stop"] {
        assert!(hooks.contains_key(event), "{event} missing from {text}");
    }
    for entry in hooks.values().flat_map(|e| e.as_array().unwrap()) {
        for handler in entry["hooks"].as_array().unwrap() {
            assert_eq!(handler["type"], "command");
            assert_eq!(handler["command"], "/abs/path/to/ratchet");
            assert_eq!(handler["args"][0], "hook");
            assert_eq!(handler["args"][2], "--stamp");
            assert_eq!(handler["args"][3], report.stamp.as_str());
            assert!(handler["timeout"].as_u64().unwrap() <= 10);
        }
    }
    // Single unfiltered sync Bash handler (catches compound, env-prefixed,
    // subshell, and multi-line commands without `if` filter bypasses).
    let bash_entry = hooks["PreToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["matcher"] == "Bash")
        .expect("Bash PreToolUse entry");
    let bash_handlers = bash_entry["hooks"].as_array().unwrap();
    assert_eq!(bash_handlers.len(), 1, "{text}");
    assert!(bash_handlers[0].get("if").is_none(), "Bash handler must be unfiltered: {text}");
    assert!(bash_handlers[0].get("async").is_none(), "enforce/warn Bash handler must be sync: {text}");
    assert_eq!(bash_handlers[0]["args"], json!(["hook", "PreToolUse", "--stamp", report.stamp.as_str()]));

    // An all-shadow plan registers a single unfiltered async Bash handler.
    let shadow_levels = Levels { npm: "shadow", yarn: "shadow", mock: "shadow", fresh: "shadow" };
    let shadow_dir = repo("sync-shadow", &shadow_levels);
    let checks_path = shadow_dir.join(".ratchet/checks.yaml");
    let all_shadow_yaml = std::fs::read_to_string(&checks_path)
        .unwrap()
        .replace("level: enforce", "level: shadow");
    std::fs::write(&checks_path, all_shadow_yaml).unwrap();
    let shadow_loaded = plan::load_plan(&shadow_dir).unwrap().unwrap();
    let shadow_report = settings::sync_hooks(&shadow_dir, &shadow_loaded.plan, binary).unwrap();
    let shadow_v: Value = serde_json::from_str(
        &std::fs::read_to_string(shadow_dir.join(".claude/settings.local.json")).unwrap(),
    )
    .unwrap();
    let shadow_bash = shadow_v["hooks"]["PreToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["matcher"] == "Bash")
        .unwrap()["hooks"][0]
        .clone();
    assert!(shadow_bash.get("if").is_none(), "{shadow_bash}");
    assert_eq!(shadow_bash["async"], true);
    assert_eq!(shadow_bash["args"], json!(["hook", "PreToolUse", "--stamp", shadow_report.stamp.as_str(), "--async"]));

    // Ratchet created the file and its directory, so `off` removes both.
    assert!(settings::remove_hooks(&dir).unwrap());
    assert!(!dir.join(".claude/settings.local.json").exists());
    assert!(!dir.join(".claude").exists(), "the empty .claude/ Ratchet created is removed");

    // Review finding: init then uninstall must leave an existing settings
    // file byte-identical (key order, indentation, no trailing newline).
    let original = "{\n  \"zeta\": true,\n  \"permissions\": {\"allow\": [\"Bash(ls:*)\"]},\n  \"alpha\": 1\n}";
    write(&dir, ".claude/settings.local.json", original);
    assert!(settings::sync_hooks(&dir, &loaded.plan, binary).unwrap().changed);
    let synced = std::fs::read_to_string(dir.join(".claude/settings.local.json")).unwrap();
    let at = |key: &str| synced.find(key).unwrap_or_else(|| panic!("{key} missing"));
    assert!(at("\"zeta\"") < at("\"permissions\"") && at("\"permissions\"") < at("\"alpha\"") && at("\"alpha\"") < at("\"hooks\""));
    assert!(!settings::sync_hooks(&dir, &loaded.plan, binary).unwrap().changed);
    assert!(settings::remove_hooks(&dir).unwrap());
    assert_eq!(std::fs::read_to_string(dir.join(".claude/settings.local.json")).unwrap(), original);
    // The user edited the file after sync: their edit wins, order is kept.
    assert!(settings::sync_hooks(&dir, &loaded.plan, binary).unwrap().changed);
    let edited = std::fs::read_to_string(dir.join(".claude/settings.local.json")).unwrap().replacen("\"zeta\": true", "\"zeta\": false", 1);
    write(&dir, ".claude/settings.local.json", &edited);
    assert!(settings::remove_hooks(&dir).unwrap());
    let left = std::fs::read_to_string(dir.join(".claude/settings.local.json")).unwrap();
    assert!(left.starts_with("{\n  \"zeta\": false,\n  \"permissions\""), "{left}");
    assert!(!left.contains("hooks"));
    std::fs::remove_file(dir.join(".claude/settings.local.json")).unwrap();

    // A file the user owns is kept, with their content.
    write(&dir, ".claude/settings.local.json", "{\"permissions\":{\"allow\":[\"Bash(ls *)\"]}}");
    assert!(settings::sync_hooks(&dir, &loaded.plan, binary).unwrap().changed);
    assert!(settings::remove_hooks(&dir).unwrap());
    let left: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join(".claude/settings.local.json")).unwrap()).unwrap();
    assert_eq!(left, json!({ "permissions": { "allow": ["Bash(ls *)"] } }));
}

// ---------------------------------------------------------------------------
// Antigravity (`--harness antigravity`): payloads captured from agy 1.5.18
// ---------------------------------------------------------------------------

const AGY: ratchet_hook::Options =
    ratchet_hook::Options { stamp: None, pattern: None, quiet: false, harness: ratchet_hook::Harness::Antigravity };

/// The fields every Antigravity event carries.
fn agy_common(dir: &Path, conversation: &str, event: &str) -> Value {
    let brain = dir.join(".brain").join(conversation);
    json!({
        "artifactDirectoryPath": brain.to_str().unwrap(),
        "conversationId": conversation,
        "cwd": dir.to_str().unwrap(),
        "hookEventName": event,
        "lastUserInput": "do the thing",
        "modelName": "gemini-4-neon-medium",
        "transcriptPath": brain.join(".system_generated/logs/transcript_full.jsonl").to_str().unwrap(),
        "workspacePaths": [dir.to_str().unwrap()],
    })
}

fn agy_tool(dir: &Path, conversation: &str, event: &str, step: u64, name: &str, args: Value) -> Vec<u8> {
    let mut extra = json!({ "stepIdx": step, "toolCall": { "args": args, "id": format!("call_{step}"), "name": name } });
    if event == "PostToolUse" {
        extra["error"] = json!("");
    }
    with(agy_common(dir, conversation, event), extra)
}

fn agy_shell(dir: &Path, conversation: &str, command: &str) -> HookOutput {
    let args = json!({ "CommandLine": command, "WaitMsBeforeAsync": 5000, "toolSummary": "e2e" });
    let payload = agy_tool(dir, conversation, "PreToolUse", 3, "run_command", args);
    ratchet_hook::handle_with(HookEventName::PreToolUse, &payload, &AGY)
}

fn agy_file(dir: &Path, conversation: &str, tool: &str, args: Value) -> HookOutput {
    let payload = agy_tool(dir, conversation, "PreToolUse", 4, tool, args);
    ratchet_hook::handle_with(HookEventName::PreToolUse, &payload, &AGY)
}

/// PostToolUse for a shell step; `output` is the step's `output.txt`.
fn agy_ran(dir: &Path, conversation: &str, step: u64, command: &str, output: Option<&str>) -> HookOutput {
    if let Some(text) = output {
        write(dir, &format!(".brain/{conversation}/.system_generated/steps/{step}/output.txt"), text);
    }
    let payload = agy_tool(dir, conversation, "PostToolUse", step, "run_command", json!({ "CommandLine": command }));
    ratchet_hook::handle_with(HookEventName::PostToolUse, &payload, &AGY)
}

fn agy_stop(dir: &Path, conversation: &str, execution_num: u64) -> HookOutput {
    let payload = with(
        agy_common(dir, conversation, "Stop"),
        // `continuationActive` is always false in 1.5.18.
        json!({ "continuationActive": false, "error": "", "executionNum": execution_num, "fullyIdle": true,
                "terminationReason": "NO_TOOL_CALL" }),
    );
    ratchet_hook::handle_with(HookEventName::Stop, &payload, &AGY)
}

/// `{"decision": <decision>, "reason": ...}` on exit 0, nothing else.
fn agy_decision(out: &HookOutput, decision: &str) -> String {
    assert_eq!(out.exit_code, 0, "this harness never sees a non-zero exit: {out:?}");
    assert!(out.stderr.is_empty());
    let v: Value = serde_json::from_str(&out.stdout).expect("decision JSON");
    assert_eq!(v.as_object().unwrap().len(), 2, "{v}");
    assert_eq!(v["decision"], decision);
    let reason = v["reason"].as_str().unwrap().to_owned();
    assert!(!reason.is_empty());
    reason
}

fn output_txt(code: i32, body: &str) -> String {
    format!(
        "Created At: 2026-11-26T20:50:34-08:00\nCompleted At: 2026-11-26T20:50:35-08:00\nCommand exited with code {code}.\n\nCommand output:\n{body}\r\n"
    )
}

#[test]
fn antigravity_denies_and_allows_silently() {
    let dir = repo("agy-pre", &ENFORCE);
    // The exact payload shape of a live `run_command` call.
    let reason = agy_decision(&agy_shell(&dir, "c1", "npm --version && npm install left-pad"), "deny");
    assert!(reason.starts_with("ratchet: blocked `npm install left-pad`"), "{reason}");
    assert!(reason.contains("pnpm-only") && reason.contains("pnpm install left-pad"));
    assert!(reason.len() <= DENY_MAX_BYTES);
    // A pass prints NOTHING: `{}` would deny with an empty reason.
    assert_eq!(agy_shell(&dir, "c1", "echo probe-ok"), HookOutput::silent());
    assert_eq!(agy_shell(&dir, "c1", "pnpm --version"), HookOutput::silent());
    // No user-only channel: a warn rule and a shadow rule print nothing and
    // are in the event log instead.
    assert_eq!(agy_shell(&dir, "c1", "yarn add zod"), HookOutput::silent());
    assert_eq!(agy_shell(&dir, "c1", "npx cowsay"), HookOutput::silent());
    let events = state::read_events(&state_of(&dir)).unwrap();
    let kinds: Vec<(EventKind, &str)> = events.iter().map(|e| (e.kind, e.rule_id.as_deref().unwrap_or(""))).collect();
    assert_eq!(
        kinds,
        [(EventKind::Violation, "pnpm-only"), (EventKind::Warn, "no-yarn"), (EventKind::ShadowHit, "no-npx")]
    );
    assert!(events.iter().all(|e| e.session_id == "c1"), "conversationId is the session id");
}

#[test]
fn antigravity_file_tools_match_repo_relative_paths() {
    let dir = repo("agy-write", &ENFORCE);
    let abs = dir.join("services/api/.env.local");
    let abs = abs.to_str().unwrap();
    // Seen live: `Path`, absolute.
    let reason = agy_decision(&agy_file(&dir, "c1", "write_file", json!({ "Path": abs, "Content": "X=1" })), "deny");
    assert!(reason.contains("services/api/.env.local") && reason.contains("no-env-writes"), "{reason}");
    agy_decision(&agy_file(&dir, "c1", "edit_file", json!({ "Path": ".env", "Target": "a", "Replacement": "b" })), "deny");
    // Documented: `TargetFile` / `AbsolutePath`.
    agy_decision(&agy_file(&dir, "c1", "write_to_file", json!({ "TargetFile": abs, "CodeContent": "x" })), "deny");
    agy_decision(&agy_file(&dir, "c1", "sed_file", json!({ "AbsolutePath": abs })), "deny");
    for allowed in [
        agy_file(&dir, "c1", "write_file", json!({ "Path": dir.join("src/env.ts").to_str().unwrap(), "Content": "x" })),
        agy_file(&dir, "c1", "write_file", json!({ "Path": "/etc/.env", "Content": "x" })),
        agy_file(&dir, "c1", "read_file", json!({ "Path": abs })),
        agy_file(&dir, "c1", "write_file", json!({ "Content": "no path" })),
    ] {
        assert_eq!(allowed, HookOutput::silent());
    }
}

#[test]
fn antigravity_fails_open_on_garbage_and_internal_errors() {
    let dir = repo("agy-garbage", &ENFORCE);
    let cwd = dir.to_str().unwrap();
    let payloads: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"not json".to_vec(),
        b"{}".to_vec(),
        b"[]".to_vec(),
        b"null".to_vec(),
        b"\xff\xfe".to_vec(),
        serde_json::to_vec(&json!({ "cwd": cwd, "toolCall": 3 })).unwrap(),
        serde_json::to_vec(&json!({ "cwd": cwd, "toolCall": { "name": "run_command", "args": "npm i" } })).unwrap(),
        serde_json::to_vec(&json!({ "cwd": cwd, "toolCall": { "name": "run_command", "args": { "CommandLine": 7 } } })).unwrap(),
        serde_json::to_vec(&json!({ "cwd": cwd, "stepIdx": "x", "executionNum": "many", "toolCall": { "name": "mystery" } })).unwrap(),
        serde_json::to_vec(&json!({ "cwd": "/definitely/not/a/dir", "toolCall": { "name": "run_command", "args": { "CommandLine": "npm i" } } })).unwrap(),
        // A Claude payload sent to the wrong adapter.
        bash_payload(&dir, "c1", "npm i"),
    ];
    for payload in &payloads {
        for event in HookEventName::ALL {
            assert_eq!(ratchet_hook::handle_with(event, payload, &AGY), HookOutput::silent(), "{event:?}");
        }
    }
    // An internal error (checks.yaml unreadable) allows the call, silently.
    let good = make_checks_unreadable(&dir);
    assert_eq!(agy_shell(&dir, "c2", "npm i"), HookOutput::silent());
    assert_eq!(agy_stop(&dir, "c2", 0), HookOutput::silent());
    assert!(state::read_events(&state_of(&dir)).unwrap().iter().any(|e| e.kind == EventKind::FailOpen));
    restore_checks(&dir, &good);
    agy_decision(&agy_shell(&dir, "c3", "npm i"), "deny");
}

#[test]
fn antigravity_stop_blocks_with_continue_and_honours_execution_num() {
    let dir = repo("agy-stop", &ENFORCE);
    assert_eq!(ratchet_hook::handle_with(HookEventName::SessionStart, &with(agy_common(&dir, "c1", "SessionStart"), json!({})), &AGY), HookOutput::silent());
    assert_eq!(agy_stop(&dir, "c1", 0), HookOutput::silent(), "nothing changed");
    write(&dir, "src/a.ts", "export const a = 2;\n");
    let reason = agy_decision(&agy_stop(&dir, "c1", 0), "continue");
    assert!(reason.contains("tests-fresh") && reason.len() <= STOP_MAX_BYTES, "{reason}");

    // `executionNum > 0`: Ratchet already blocked in this turn. A second
    // conversation with the same open finding is let through.
    assert_eq!(ratchet_hook::handle_with(HookEventName::SessionStart, &with(agy_common(&dir, "c2", "SessionStart"), json!({})), &AGY), HookOutput::silent());
    write(&dir, "src/a.ts", "export const a = 3;\n");
    assert_eq!(agy_stop(&dir, "c2", 1), HookOutput::silent());
}

#[test]
fn antigravity_post_tool_use_reads_the_exit_status_from_output_txt() {
    let dir = repo("agy-post", &ENFORCE);
    let begin = |conversation: &str, content: &str| {
        let payload = with(agy_common(&dir, conversation, "SessionStart"), json!({}));
        assert_eq!(ratchet_hook::handle_with(HookEventName::SessionStart, &payload, &AGY), HookOutput::silent());
        write(&dir, "src/a.ts", content);
    };
    let blocked = |conversation: &str| !agy_stop(&dir, conversation, 0).stdout.is_empty();

    // Exit 0: evidence, the finish passes.
    begin("ok", "export const a = 10;\n");
    assert_eq!(agy_ran(&dir, "ok", 5, "pnpm test", Some(&output_txt(0, "12 passed"))), HookOutput::silent());
    assert!(!blocked("ok"));

    // Exit 1 (`error` is "" all the same): no evidence.
    begin("failed", "export const a = 11;\n");
    assert_eq!(agy_ran(&dir, "failed", 5, "pnpm test", Some(&output_txt(1, "1 failed"))), HookOutput::silent());
    assert!(blocked("failed"));

    // The command's own output cannot claim a pass.
    begin("spoof", "export const a = 12;\n");
    agy_ran(&dir, "spoof", 5, "pnpm test", Some(&output_txt(1, "Command exited with code 0.")));
    assert!(blocked("spoof"));

    // No file, or no exit line (still running in the background): unknown.
    begin("missing", "export const a = 13;\n");
    assert_eq!(agy_ran(&dir, "missing", 5, "pnpm test", None), HookOutput::silent());
    assert!(blocked("missing"));
    begin("running", "export const a = 14;\n");
    agy_ran(&dir, "running", 5, "pnpm test", Some("Created At: 2026-11-26T20:50:34-08:00\n\nCommand output:\n"));
    assert!(blocked("running"));

    // A piped run: the body of output.txt decides.
    let node_pass_crlf = NODE_PASS.replace('\n', "\r\n");
    begin("piped", "export const a = 15;\n");
    agy_ran(&dir, "piped", 5, "pnpm test 2>&1 | tail -15", Some(&output_txt(0, &node_pass_crlf)));
    assert!(!blocked("piped"));
    let session = ratchet_io::state::load_session(&state_of(&dir), "piped").unwrap();
    assert!(session.evidence.iter().any(|e| e.inferred_from_output && e.piped), "{:?}", session.evidence);
    begin("piped-fail", "export const a = 16;\n");
    agy_ran(&dir, "piped-fail", 5, "pnpm test 2>&1 | tail -15", Some(&output_txt(0, NODE_FAIL)));
    assert!(blocked("piped-fail"));
    begin("piped-cut", "export const a = 17;\n");
    agy_ran(&dir, "piped-cut", 5, "pnpm test | grep pass", Some(&output_txt(0, "ℹ pass 9")));
    assert!(agy_decision(&agy_stop(&dir, "piped-cut", 0), "continue").contains("did not show a complete passing summary"));
    // The header is not test output: a body without a summary proves nothing.
    begin("piped-none", "export const a = 18;\n");
    agy_ran(&dir, "piped-none", 5, "pnpm test | tail -1", Some(&output_txt(0, "done")));
    assert!(blocked("piped-none"));
    // A long output: the summary at the end of the file is found.
    begin("piped-long", "export const a = 19;\n");
    let long = format!("{}{NODE_PASS}", "✔ one more test (0.1ms)\n".repeat(60_000));
    assert!(long.len() > 1024 * 1024);
    agy_ran(&dir, "piped-long", 5, "pnpm test 2>&1 | cat", Some(&output_txt(0, &long)));
    assert!(!blocked("piped-long"));

    assert_eq!(ratchet_hook::antigravity::exit_code(&output_txt(0, "x")), Some(0));
    assert_eq!(ratchet_hook::antigravity::exit_code(&output_txt(127, "x")), Some(127));
    assert_eq!(ratchet_hook::antigravity::exit_code("Command output:\nCommand exited with code 0.\n"), None);
    assert_eq!(ratchet_hook::antigravity::exit_code(""), None);
}

#[test]
fn antigravity_process_never_exits_non_zero_or_prints_noise() {
    let dir = repo("agy-process", &ENFORCE);
    let state = scratch("agy-process-state");
    let loaded = ratchet_io::plan::load_plan(&dir).unwrap().unwrap();
    let stamp = ratchet_io::settings::hook_stamp(&loaded.plan);
    let agy = |event: &'static str| vec![event, "--harness", "antigravity", "--stamp", stamp.as_str()];
    let shell = |command: &str| agy_tool(&dir, "p1", "PreToolUse", 3, "run_command", json!({ "CommandLine": command }));

    let deny = run_entry(&agy("PreToolUse"), &shell("npm i"), &[], &state);
    assert_eq!((deny.code, deny.stderr.as_str()), (Some(0), ""));
    let v: Value = serde_json::from_str(&deny.stdout).unwrap();
    assert_eq!(v["decision"], "deny");
    assert_silent(&run_entry(&agy("PreToolUse"), &shell("pnpm i"), &[], &state), "pass");
    assert_silent(&run_entry(&agy("PreToolUse"), &shell("npm i"), &[("RATCHET", "0")], &state), "RATCHET=0");
    for event in ["SessionStart", "PreToolUse", "PostToolUse", "Stop", "PostInvocation", "Nonsense"] {
        for garbage in [&b""[..], b"{", b"\0\0\0"] {
            assert_silent(&run_entry(&agy(event), garbage, &[], &state), event);
        }
    }
    // A Stop block is JSON on exit 0 here, never exit 2.
    // Record SessionStart before editing so `src/a.ts` is unambiguously
    // in-session (never racing `MTIME_SLACK_MS` on loaded CI runners).
    let start_payload = with(agy_common(&dir, "p1", "SessionStart"), json!({}));
    assert_silent(&run_entry(&agy("SessionStart"), &start_payload, &[], &state), "SessionStart");
    write(&dir, "src/a.ts", "export const a = 5;\n");
    let stop_payload = with(agy_common(&dir, "p1", "Stop"), json!({ "executionNum": 0, "continuationActive": false }));
    let block = run_entry(&agy("Stop"), &stop_payload, &[], &state);
    assert_eq!((block.code, block.stderr.as_str()), (Some(0), ""));
    let v: Value = serde_json::from_str(&block.stdout).unwrap();
    assert_eq!(v["decision"], "continue");
}

// ---------------------------------------------------------------------------
// Zero-alloc parsing, stale --stamp, Antigravity terminationReason & warn queue
// ---------------------------------------------------------------------------

#[test]
fn zero_alloc_write_and_raw_value_post_tool_use() {
    let dir = repo("zero-alloc", &ENFORCE);

    // 512 KB Write `content` is skipped zero-alloc while `file_path` is still enforced.
    let big_content = "x".repeat(512 * 1024);
    let deny_write = with(
        common(&dir, "z1", "PreToolUse"),
        json!({ "tool_name": "Write", "tool_input": { "file_path": dir.join(".env").to_str().unwrap(), "content": big_content } }),
    );
    assert!(deny_reason(&ratchet_hook::handle(HookEventName::PreToolUse, &deny_write, None)).contains("no-env-writes"));
    let ok_write = with(
        common(&dir, "z1", "PreToolUse"),
        json!({ "tool_name": "Write", "tool_input": { "file_path": dir.join("src/a.ts").to_str().unwrap(), "content": big_content } }),
    );
    assert_eq!(ratchet_hook::handle(HookEventName::PreToolUse, &ok_write, None), HookOutput::silent());

    // 1 MB stdout on non-matching PostToolUse keeps tool_response unparsed and creates no session state.
    let big_stdout = "line of output\n".repeat(70_000);
    assert!(big_stdout.len() > 1024 * 1024);
    assert_eq!(ran_with(&dir, "z-nomatch", "ls -la", &big_stdout, ""), HookOutput::silent());
    assert!(state::load_session(&state_of(&dir), "z-nomatch").unwrap().evidence.is_empty());

    // Unmasked matching PostToolUse skips stdout/stderr but still honours `interrupted: true`.
    start(&dir, "z2");
    std::thread::sleep(Duration::from_millis(60));
    write(&dir, "src/a.ts", "export const a = 42;\n");
    let interrupted_payload = with(
        common(&dir, "z2", "PostToolUse"),
        json!({
            "tool_name": "Bash",
            "tool_input": { "command": "pnpm test" },
            "tool_response": { "stdout": big_stdout, "stderr": "", "interrupted": true }
        }),
    );
    assert_eq!(ratchet_hook::handle(HookEventName::PostToolUse, &interrupted_payload, None), HookOutput::silent());
    block_message(&stop(&dir, "z2"));

    // Masked matching PostToolUse parses RawValue stdout/stderr and infers pass.
    assert_eq!(ran_with(&dir, "z2", "pnpm test 2>&1 | tail -15", NODE_PASS, ""), HookOutput::silent());
    assert_eq!(stop(&dir, "z2"), HookOutput::silent());
}

#[test]
fn stale_stamp_logs_deferral_auto_resyncs_and_notifies_once_per_session() {
    let dir = repo("stale-stamp", &ENFORCE);
    let loaded = ratchet_io::plan::load_plan(&dir).unwrap().unwrap();
    let expected = ratchet_io::settings::hook_stamp(&loaded.plan);
    let stale = "deadbeefcafebabe";
    assert_ne!(stale, expected);

    // Matching stamp: silent pass, creates no state.
    let match_opts = ratchet_hook::Options { stamp: Some(expected.clone()), ..Default::default() };
    assert_eq!(
        ratchet_hook::handle_with(HookEventName::PreToolUse, &bash_payload(&dir, "s-ok", "pnpm i"), &match_opts),
        HookOutput::silent()
    );
    assert!(!state_of(&dir).exists(), "matching stamp on pass creates no state");

    // Stale stamp on --async PreToolUse: logs 1 Deferral, emits silence, leaves notice for sync handler.
    // It also repairs the block: a plan with only action rules has no
    // SessionStart or Stop handler that could.
    let async_stale = ratchet_hook::Options { stamp: Some(stale.into()), quiet: true, ..Default::default() };
    assert_eq!(
        ratchet_hook::handle_with(HookEventName::PreToolUse, &bash_payload(&dir, "s-pre", "pnpm i"), &async_stale),
        HookOutput::silent()
    );
    let events = state::read_events(&state_of(&dir)).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, EventKind::Deferral);
    assert!(events[0].detail.contains("stale-hooks"), "{}", events[0].detail);
    assert_eq!(
        ratchet_io::settings::installed_stamp(&dir).unwrap().as_deref(),
        Some(expected.as_str()),
        "a stale PreToolUse rewrites the hooks block"
    );

    // Sync PreToolUse in the same session emits the updated notice once and does NOT duplicate the Deferral.
    let sync_stale = ratchet_hook::Options { stamp: Some(stale.into()), ..Default::default() };
    let msg = system_message(&ratchet_hook::handle_with(
        HookEventName::PreToolUse,
        &bash_payload(&dir, "s-pre", "pnpm i"),
        &sync_stale,
    ));
    assert_eq!(msg, "ratchet: rules changed; hooks updated (new patterns apply from the next session).");
    assert_eq!(
        ratchet_hook::handle_with(HookEventName::PreToolUse, &bash_payload(&dir, "s-pre", "pnpm i"), &sync_stale),
        HookOutput::silent(),
        "stale notice emitted once per session"
    );
    let deferrals: Vec<_> = state::read_events(&state_of(&dir))
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == EventKind::Deferral && e.session_id == "s-pre")
        .collect();
    assert_eq!(deferrals.len(), 1, "one stale-hooks deferral per session");

    // Stale stamp on SessionStart auto-resyncs `.claude/settings.local.json` atomically and emits updated notice.
    // Undo the repair the PreToolUse calls above made (the block and the
    // per-stamp debounce marker), so this call has to do the work itself.
    std::fs::remove_file(dir.join(".claude/settings.local.json")).unwrap();
    for entry in std::fs::read_dir(state_of(&dir)).unwrap().flatten() {
        if entry.file_name().to_string_lossy().starts_with("auto-sync-") {
            std::fs::remove_file(entry.path()).unwrap();
        }
    }
    assert_eq!(ratchet_io::settings::installed_stamp(&dir).unwrap(), None);
    let start_payload = with(common(&dir, "s-start", "SessionStart"), json!({ "source": "startup" }));
    let start_out = ratchet_hook::handle_with(HookEventName::SessionStart, &start_payload, &sync_stale);
    assert_eq!(
        system_message(&start_out),
        "ratchet: rules changed; hooks updated (new patterns apply from the next session)."
    );
    assert_eq!(ratchet_io::settings::installed_stamp(&dir).unwrap().as_deref(), Some(expected.as_str()));
    // Subsequent PreToolUse in the same session does NOT re-notify.
    assert_eq!(
        ratchet_hook::handle_with(HookEventName::PreToolUse, &bash_payload(&dir, "s-start", "pnpm i"), &sync_stale),
        HookOutput::silent()
    );
    // Debounce marker exists for this hook_stamp; corrupting settings does NOT fail or trip breaker.
    assert!(state_of(&dir).join("auto-sync-claude.stamp").is_file());
    let dir_corrupt = repo("stale-corrupt", &ENFORCE);
    write(&dir_corrupt, ".claude/settings.local.json", "{ not valid json");
    let start_corrupt = with(common(&dir_corrupt, "s-bad", "SessionStart"), json!({ "source": "startup" }));
    let out = ratchet_hook::handle_with(HookEventName::SessionStart, &start_corrupt, &sync_stale);
    assert_eq!(
        system_message(&out),
        "ratchet: hooks are out of date for new rule patterns; run `ratchet sync` and restart session."
    );
    assert!(!state::breaker_tripped(&state_of(&dir_corrupt), "s-bad"));
    assert_eq!(std::fs::read_to_string(dir_corrupt.join(".claude/settings.local.json")).unwrap(), "{ not valid json");

    // Stale stamp on Antigravity SessionStart auto-resyncs `.agents/hooks.json` and queues notice to `.agy-warn`.
    let dir_agy = repo("stale-agy", &ENFORCE);
    let agy_stale = ratchet_hook::Options {
        stamp: Some(stale.into()),
        harness: ratchet_hook::Harness::Antigravity,
        ..Default::default()
    };
    let agy_start = with(agy_common(&dir_agy, "c-stale", "SessionStart"), json!({}));
    assert_eq!(ratchet_hook::handle_with(HookEventName::SessionStart, &agy_start, &agy_stale), HookOutput::silent());
    assert_eq!(ratchet_io::antigravity::installed_stamp(&dir_agy).unwrap().as_deref(), Some(expected.as_str()));
    let post_inv = with(agy_common(&dir_agy, "c-stale", "PostInvocation"), json!({}));
    let drained = ratchet_hook::antigravity::handle_post_invocation(&post_inv);
    let v: Value = serde_json::from_str(&drained.stdout).unwrap();
    assert_eq!(
        v["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"],
        "ratchet: rules changed; hooks updated (new patterns apply from the next session)."
    );
}

#[test]
fn antigravity_stop_respects_termination_reason_and_post_tool_use_fast_error() {
    let dir = repo("agy-term", &ENFORCE);
    let start_payload = with(agy_common(&dir, "c1", "SessionStart"), json!({}));
    assert_eq!(ratchet_hook::handle_with(HookEventName::SessionStart, &start_payload, &AGY), HookOutput::silent());
    write(&dir, "src/a.ts", "export const a = 2;\n");

    // Never force-continue USER_CANCELED, ERROR, MAX_INVOCATIONS, MAX_TOKEN_BUDGET_EXCEEDED.
    for reason in ["USER_CANCELED", "ERROR", "MAX_INVOCATIONS", "MAX_TOKEN_BUDGET_EXCEEDED"] {
        let stop_payload = with(
            agy_common(&dir, "c1", "Stop"),
            json!({ "continuationActive": false, "executionNum": 0, "terminationReason": reason }),
        );
        assert_eq!(
            ratchet_hook::handle_with(HookEventName::Stop, &stop_payload, &AGY),
            HookOutput::silent(),
            "Stop must short-circuit on terminationReason={reason}"
        );
    }

    // Normal finish (`NO_TOOL_CALL`) still blocks with continue.
    let reason = agy_decision(&agy_stop(&dir, "c1", 0), "continue");
    assert!(reason.contains("tests-fresh"), "{reason}");

    // PostToolUse fast `error` signal: fails without trusting `output.txt` even if output.txt says exit 0.
    let start_c2 = with(agy_common(&dir, "c2", "SessionStart"), json!({}));
    ratchet_hook::handle_with(HookEventName::SessionStart, &start_c2, &AGY);
    std::thread::sleep(Duration::from_millis(60));
    write(&dir, "src/a.ts", "export const a = 3;\n");
    write(&dir, ".brain/c2/.system_generated/steps/7/output.txt", &output_txt(0, "12 passed"));
    let post_err = with(
        agy_common(&dir, "c2", "PostToolUse"),
        json!({
            "stepIdx": 7,
            "error": "command timed out",
            "toolCall": { "id": "call_7", "name": "run_command", "args": { "CommandLine": "pnpm test" } }
        }),
    );
    assert_eq!(ratchet_hook::handle_with(HookEventName::PostToolUse, &post_err, &AGY), HookOutput::silent());
    // Stop must still block because the fast error recorded a failed run, not a pass.
    let block_reason = agy_decision(&agy_stop(&dir, "c2", 0), "continue");
    assert!(block_reason.contains("the last `pnpm test` run failed"), "{block_reason}");
}

#[test]
fn antigravity_warn_delivery_via_post_invocation_user_markdown() {
    let levels = Levels { npm: "enforce", yarn: "warn", mock: "warn", fresh: "shadow" };
    let dir = repo("agy-warn", &levels);
    let post_inv_payload = with(agy_common(&dir, "c1", "PostInvocation"), json!({}));

    // Empty queue returns `{}`.
    let empty = ratchet_hook::handle_event("PostInvocation", &post_inv_payload, &AGY);
    assert_eq!((empty.exit_code, empty.stdout.as_str(), empty.stderr.as_str()), (0, "{}", ""));

    // PreToolUse warn rule returns silent (fail-closed harness) and queues to `.agy-warn`.
    assert_eq!(agy_shell(&dir, "c1", "yarn add zod"), HookOutput::silent());
    let queue_file = ratchet_hook::antigravity::warn_queue_path(&state_of(&dir), "c1");
    assert!(queue_file.is_file(), "expected warn queue at {}", queue_file.display());

    // PostInvocation drains the queue and returns `injectSteps` `user_markdown`.
    let delivered = ratchet_hook::handle_event("PostInvocation", &post_inv_payload, &AGY);
    assert_eq!((delivered.exit_code, delivered.stderr.as_str()), (0, ""));
    let v: Value = serde_json::from_str(&delivered.stdout).unwrap();
    assert_eq!(v["injectSteps"][0]["systemMessage"]["systemMessage"], "");
    let md = v["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"].as_str().unwrap();
    assert!(md.starts_with("ratchet: [no-yarn]") && md.ends_with("Not blocking."), "{md}");
    assert!(!queue_file.exists(), "queue must be drained");

    // Second PostInvocation returns `{}`.
    let again = ratchet_hook::handle_event("PostInvocation", &post_inv_payload, &AGY);
    assert_eq!(again.stdout, "{}");

    // Stop warn finding also queues to `.agy-warn` and is delivered by PostInvocation.
    let start_payload = with(agy_common(&dir, "c1", "SessionStart"), json!({}));
    ratchet_hook::handle_with(HookEventName::SessionStart, &start_payload, &AGY);
    write(&dir, "src/b.test.ts", "vi.mock('./db');\n");
    assert_eq!(agy_stop(&dir, "c1", 0), HookOutput::silent());
    let stop_delivered = ratchet_hook::handle_event("PostInvocation", &post_inv_payload, &AGY);
    let v: Value = serde_json::from_str(&stop_delivered.stdout).unwrap();
    let md = v["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"].as_str().unwrap();
    assert!(md.contains("[no-module-mocking]") && md.ends_with("Not blocking."), "{md}");

    // Real process end-to-end test for `hook PostInvocation --harness antigravity`.
    let state = scratch("agy-postinv-proc-state");
    let shell_warn = agy_tool(&dir, "p-warn", "PreToolUse", 1, "run_command", json!({ "CommandLine": "yarn add ms" }));
    assert_silent(&run_entry(&["PreToolUse", "--harness", "antigravity"], &shell_warn, &[], &state), "agy warn pre");
    let proc_post = with(agy_common(&dir, "p-warn", "PostInvocation"), json!({}));
    let out = run_entry(&["PostInvocation", "--harness", "antigravity"], &proc_post, &[], &state);
    assert_eq!((out.code, out.stderr.as_str()), (Some(0), ""));
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    let md = v["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"].as_str().unwrap();
    assert!(md.contains("[no-yarn]"), "{md}");
    let out2 = run_entry(&["PostInvocation", "--harness", "antigravity"], &proc_post, &[], &state);
    assert_eq!((out2.code, out2.stdout.as_str(), out2.stderr.as_str()), (Some(0), "{}", ""));
}

/// Codex runs `PostToolUse` after a failing command too, and its
/// `tool_response` may be output text with no exit status. Such a run used to
/// be recorded as a pass, so a failing suite let the turn finish.
#[test]
fn codex_post_tool_use_without_an_exit_status_is_decided_by_the_test_output() {
    let dir = repo("codex-text-only", &ENFORCE);
    let codex_opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Codex, ..Default::default() };
    let start = serde_json::to_vec(&json!({ "session_id": "cx-text", "cwd": dir })).unwrap();
    assert_eq!(ratchet_hook::handle_with(HookEventName::SessionStart, &start, &codex_opts), HookOutput::silent());
    std::thread::sleep(Duration::from_millis(60));

    let ran = |tool_response: Value| {
        let post = serde_json::to_vec(&json!({
            "session_id": "cx-text",
            "cwd": dir,
            "tool_name": "Bash",
            "tool_use_id": "call-1",
            "tool_input": { "command": "pnpm test" },
            "tool_response": tool_response
        }))
        .unwrap();
        assert_eq!(ratchet_hook::handle_with(HookEventName::PostToolUse, &post, &codex_opts), HookOutput::silent());
    };
    let stop = || {
        let payload = serde_json::to_vec(&json!({ "session_id": "cx-text", "cwd": dir })).unwrap();
        ratchet_hook::handle_with(HookEventName::Stop, &payload, &codex_opts)
    };
    let block_reason = |out: HookOutput| {
        let v: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| panic!("expected a block, got {out:?}"));
        assert_eq!(v["decision"], "block", "{v}");
        v["reason"].as_str().unwrap().to_owned()
    };

    // A failing run reported as text: a failed run, not a pass.
    write(&dir, "src/a.ts", "export const a = 2;\n");
    ran(json!("ℹ tests 9\nℹ pass 8\nℹ fail 1\n"));
    let failed = block_reason(stop());
    assert!(failed.contains("the last `pnpm test` run failed"), "{failed}");

    // Text that shows no summary proves nothing either way.
    write(&dir, "src/a.ts", "export const a = 3;\n");
    ran(json!("done\n"));
    let unknown = block_reason(stop());
    assert!(unknown.contains("reported no exit status for the last `pnpm test` run"), "{unknown}");

    // A complete passing summary is evidence.
    write(&dir, "src/a.ts", "export const a = 4;\n");
    ran(json!("ℹ tests 9\nℹ pass 9\nℹ fail 0\n"));
    assert_eq!(stop(), HookOutput::silent());

    // A reported exit status still decides on its own, as before.
    write(&dir, "src/a.ts", "export const a = 5;\n");
    ran(json!({ "stdout": "ok", "exit_code": 0 }));
    assert_eq!(stop(), HookOutput::silent());
}

#[test]
fn codex_harness_end_to_end_deny_warn_allow_stop_and_resync() {
    let dir = repo("codex-e2e", &ENFORCE);
    let codex_opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Codex, ..Default::default() };

    // Sync & remove round-trip preserves existing user hooks.
    let plan = ratchet_io::plan::load_plan(&dir).unwrap().unwrap().plan;
    let user_hooks = "{\n  \"hooks\": {\n    \"PreToolUse\": [\n      {\"matcher\": \"Bash\", \"hooks\": [{\"type\": \"command\", \"command\": \"echo user-codex\"}]}\n    ]\n  }\n}";
    write(&dir, ratchet_io::codex::HOOKS_PATH, user_hooks);
    let state = state_of(&dir);
    let sync_rep = ratchet_io::codex::sync_in(&dir, &plan, Path::new("/abs/ratchet"), &state).unwrap();
    assert!(sync_rep.changed && sync_rep.handlers == 5);
    assert!(ratchet_io::codex::detect(&dir));
    assert_eq!(ratchet_io::codex::stamp(&dir).unwrap().as_deref(), Some(sync_rep.stamp.as_str()));

    // SessionStart records base.
    let start_payload = serde_json::to_vec(&json!({ "session_id": "cx1", "cwd": dir })).unwrap();
    assert_eq!(
        ratchet_hook::handle_with(HookEventName::SessionStart, &start_payload, &codex_opts),
        HookOutput::silent()
    );

    // PreToolUse Deny -> exit 0 + hookSpecificOutput.permissionDecision == "deny".
    let deny_payload = serde_json::to_vec(&json!({
        "session_id": "cx1",
        "cwd": dir,
        "tool_name": "Bash",
        "tool_input": { "command": "npm install zod" }
    }))
    .unwrap();
    let denied = ratchet_hook::handle_with(HookEventName::PreToolUse, &deny_payload, &codex_opts);
    assert_eq!(denied.exit_code, 0, "{denied:?}");
    assert!(denied.stderr.is_empty());
    let dv: Value = serde_json::from_str(&denied.stdout).unwrap();
    assert_eq!(dv["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(dv["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(
        dv["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("pnpm"),
        "{dv}"
    );

    // PreToolUse Write Deny on .env.
    let write_deny = serde_json::to_vec(&json!({
        "session_id": "cx1",
        "cwd": dir,
        "tool_name": "Write",
        "tool_input": { "file_path": dir.join(".env") }
    }))
    .unwrap();
    let wd = ratchet_hook::handle_with(HookEventName::PreToolUse, &write_deny, &codex_opts);
    assert_eq!(wd.exit_code, 0, "{wd:?}");
    let wdv: Value = serde_json::from_str(&wd.stdout).unwrap();
    assert_eq!(wdv["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(
        wdv["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains(".env"),
        "{wdv}"
    );

    // PreToolUse `apply_patch` targeting a protected file (`.env`) MUST be denied.
    let patch_deny = serde_json::to_vec(&json!({
        "session_id": "cx1",
        "cwd": dir,
        "tool_name": "apply_patch",
        "tool_input": {
            "command": "*** Begin Patch\n*** Update File: src/ok.ts\n@@\n+export const x = 1;\n*** Add File: .env\n+SECRET=1\n*** End Patch\n"
        }
    }))
    .unwrap();
    let pd = ratchet_hook::handle_with(HookEventName::PreToolUse, &patch_deny, &codex_opts);
    assert_eq!(pd.exit_code, 0, "{pd:?}");
    assert!(pd.stderr.is_empty());
    let pdv: Value = serde_json::from_str(&pd.stdout).unwrap();
    assert_eq!(pdv["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(pdv["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(
        pdv["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains(".env"),
        "{pdv}"
    );

    // PreToolUse `apply_patch` touching only unprotected files is allowed.
    let patch_allow = serde_json::to_vec(&json!({
        "session_id": "cx1",
        "cwd": dir,
        "tool_name": "apply_patch",
        "tool_input": {
            "command": "*** Begin Patch\n*** Update File: src/ok.ts\n@@\n+export const x = 1;\n*** End Patch\n"
        }
    }))
    .unwrap();
    assert_eq!(
        ratchet_hook::handle_with(HookEventName::PreToolUse, &patch_allow, &codex_opts),
        HookOutput::silent()
    );

    // PreToolUse Warn -> {"systemMessage":"..."} + exit 0.
    let warn_payload = serde_json::to_vec(&json!({
        "session_id": "cx1",
        "cwd": dir,
        "tool_name": "Bash",
        "tool_input": { "command": "yarn add zod" }
    }))
    .unwrap();
    let warned = ratchet_hook::handle_with(HookEventName::PreToolUse, &warn_payload, &codex_opts);
    assert_eq!(warned.exit_code, 0, "{warned:?}");
    let wv: Value = serde_json::from_str(&warned.stdout).unwrap();
    assert!(wv["systemMessage"].as_str().unwrap().contains("[no-yarn]"), "{wv}");

    // PreToolUse Allow -> silent + exit 0.
    let allow_payload = serde_json::to_vec(&json!({
        "session_id": "cx1",
        "cwd": dir,
        "tool_name": "Bash",
        "tool_input": { "command": "pnpm install zod" }
    }))
    .unwrap();
    assert_eq!(
        ratchet_hook::handle_with(HookEventName::PreToolUse, &allow_payload, &codex_opts),
        HookOutput::silent()
    );

    // Stop Block -> exit 0 + {"decision":"block","reason":"..."}, then passes after passing PostToolUse.
    std::thread::sleep(Duration::from_millis(60));
    write(&dir, "src/a.ts", "export const a = 2;\n");
    let stop_payload = serde_json::to_vec(&json!({ "session_id": "cx1", "cwd": dir })).unwrap();
    let stopped = ratchet_hook::handle_with(HookEventName::Stop, &stop_payload, &codex_opts);
    assert_eq!(stopped.exit_code, 0, "{stopped:?}");
    assert!(stopped.stderr.is_empty());
    let sv: Value = serde_json::from_str(&stopped.stdout).unwrap();
    assert_eq!(sv["decision"], "block");
    assert!(sv["reason"].as_str().unwrap().contains("pnpm test"), "{sv}");

    let post_pass = serde_json::to_vec(&json!({
        "session_id": "cx1",
        "cwd": dir,
        "tool_name": "Bash",
        "tool_input": { "command": "pnpm test" },
        "tool_response": { "stdout": "ok", "exit_code": 0 }
    }))
    .unwrap();
    assert_eq!(
        ratchet_hook::handle_with(HookEventName::PostToolUse, &post_pass, &codex_opts),
        HookOutput::silent()
    );
    assert_eq!(
        ratchet_hook::handle_with(HookEventName::Stop, &stop_payload, &codex_opts),
        HookOutput::silent()
    );

    // Stale stamp auto-resyncs `.codex/hooks.json` on SessionStart.
    let stale_opts = ratchet_hook::Options {
        stamp: Some("0000000000000000".to_owned()),
        harness: ratchet_hook::Harness::Codex,
        ..Default::default()
    };
    let start_stale = serde_json::to_vec(&json!({ "session_id": "cx-stale", "cwd": dir })).unwrap();
    let stale_out = ratchet_hook::handle_with(HookEventName::SessionStart, &start_stale, &stale_opts);
    assert_eq!(stale_out.exit_code, 0);
    let stv: Value = serde_json::from_str(&stale_out.stdout).unwrap();
    assert!(stv["systemMessage"].as_str().unwrap().contains("hooks updated"), "{stv}");

    // Real process invocation check for `--harness codex`.
    let proc_state = scratch("codex-proc-state");
    let out = run_entry(&["PreToolUse", "--harness", "codex"], &deny_payload, &[], &proc_state);
    assert_eq!(out.code, Some(0));
    let pv: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(pv["hookSpecificOutput"]["permissionDecision"], "deny");

    // Remove restores original user hooks.
    assert!(ratchet_io::codex::remove_in(&dir, &state).unwrap());
    assert_eq!(std::fs::read_to_string(dir.join(ratchet_io::codex::HOOKS_PATH)).unwrap(), user_hooks);
}

#[test]
fn cursor_harness_end_to_end_deny_warn_allow_stop_and_resync() {
    let dir = repo("cursor-e2e", &ENFORCE);
    let cursor_opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Cursor, ..Default::default() };

    // Sync & remove round-trip preserves existing user hooks.
    let plan = ratchet_io::plan::load_plan(&dir).unwrap().unwrap().plan;
    let user_hooks = "{\n  \"version\": 1,\n  \"hooks\": {\n    \"beforeShellExecution\": [\n      {\"command\": \"echo user-cursor\", \"timeout\": 3}\n    ]\n  }\n}";
    write(&dir, ratchet_io::cursor::HOOKS_PATH, user_hooks);
    let state = state_of(&dir);
    let sync_rep = ratchet_io::cursor::sync_in(&dir, &plan, Path::new("/abs/ratchet"), &state).unwrap();
    assert!(sync_rep.changed && sync_rep.handlers == 6, "{sync_rep:?}");
    assert!(ratchet_io::cursor::detect(&dir));
    assert_eq!(ratchet_io::cursor::stamp(&dir).unwrap().as_deref(), Some(sync_rep.stamp.as_str()));

    // Verify synced `.cursor/hooks.json` registers `preToolUse` matcher, `sessionStart`,
    // `postToolUse`, and `postToolUseFailure`.
    let hooks_doc: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join(ratchet_io::cursor::HOOKS_PATH)).unwrap()).unwrap();
    assert!(hooks_doc["hooks"]["sessionStart"].is_array());
    assert!(hooks_doc["hooks"]["postToolUse"].is_array());
    assert!(hooks_doc["hooks"]["postToolUseFailure"].is_array());
    assert_eq!(hooks_doc["hooks"]["preToolUse"][0]["matcher"], ratchet_io::cursor::WRITE_MATCHER);

    // beforeShellExecution Deny -> {"permission":"deny","user_message":"...","agent_message":"..."}
    let deny_shell = serde_json::to_vec(&json!({
        "command": "npm install zod",
        "cwd": dir,
        "conversation_id": "cur1"
    }))
    .unwrap();
    let denied = ratchet_hook::handle_event("beforeShellExecution", &deny_shell, &cursor_opts);
    assert_eq!(denied.exit_code, 0, "{denied:?}");
    let dv: Value = serde_json::from_str(&denied.stdout).unwrap();
    assert_eq!(dv["permission"], "deny");
    assert!(dv["user_message"].as_str().unwrap().contains("pnpm"), "{dv}");
    assert_eq!(dv["user_message"], dv["agent_message"]);

    // beforeShellExecution Warn -> {"permission":"allow","user_message":"..."} (native warn!)
    let warn_shell = serde_json::to_vec(&json!({
        "command": "yarn add zod",
        "cwd": dir,
        "conversation_id": "cur1"
    }))
    .unwrap();
    let warned = ratchet_hook::handle_event("beforeShellExecution", &warn_shell, &cursor_opts);
    assert_eq!(warned.exit_code, 0, "{warned:?}");
    let wv: Value = serde_json::from_str(&warned.stdout).unwrap();
    assert_eq!(wv["permission"], "allow");
    assert!(wv["user_message"].as_str().unwrap().contains("[no-yarn]"), "{wv}");

    // beforeShellExecution Allow -> {"permission":"allow"}
    let allow_shell = serde_json::to_vec(&json!({
        "command": "pnpm install zod",
        "cwd": dir,
        "conversation_id": "cur1"
    }))
    .unwrap();
    let allowed = ratchet_hook::handle_event("beforeShellExecution", &allow_shell, &cursor_opts);
    assert_eq!(allowed.exit_code, 0);
    assert_eq!(serde_json::from_str::<Value>(&allowed.stdout).unwrap(), json!({ "permission": "allow" }));

    // preToolUse Write Deny on .env
    let deny_write = serde_json::to_vec(&json!({
        "tool_name": "Write",
        "tool_input": { "file_path": dir.join(".env.local") },
        "file_path": dir.join(".env.local"),
        "cwd": dir,
        "conversation_id": "cur1"
    }))
    .unwrap();
    let wd = ratchet_hook::handle_event("preToolUse", &deny_write, &cursor_opts);
    assert_eq!(wd.exit_code, 0);
    let wdv: Value = serde_json::from_str(&wd.stdout).unwrap();
    assert_eq!(wdv["permission"], "deny");
    assert!(wdv["agent_message"].as_str().unwrap().contains(".env.local"));

    // sessionStart + dirty edit -> stop emits `{"followup_message":...}` (no `permission`).
    let start_payload = serde_json::to_vec(&json!({ "cwd": dir, "conversation_id": "cur2" })).unwrap();
    assert_eq!(
        ratchet_hook::handle_event("sessionStart", &start_payload, &cursor_opts),
        HookOutput::silent()
    );
    std::thread::sleep(Duration::from_millis(60));
    write(&dir, "src/a.ts", "export const a = 3;\n");
    let stop_payload = serde_json::to_vec(&json!({ "cwd": dir, "conversation_id": "cur2" })).unwrap();
    let stopped = ratchet_hook::handle_event("stop", &stop_payload, &cursor_opts);
    assert_eq!(stopped.exit_code, 0);
    let sv: Value = serde_json::from_str(&stopped.stdout).unwrap();
    assert!(sv.get("permission").is_none(), "stop must not emit permission: {sv}");
    assert!(sv["followup_message"].as_str().unwrap().contains("pnpm test"), "{sv}");

    // `afterShellExecution` WITHOUT `exit_code` must NOT record passing freshness evidence.
    let after_no_exit = serde_json::to_vec(&json!({
        "command": "pnpm test",
        "output": "maybe passed",
        "cwd": dir,
        "conversation_id": "cur2"
    }))
    .unwrap();
    assert_eq!(
        ratchet_hook::handle_event("afterShellExecution", &after_no_exit, &cursor_opts),
        HookOutput::silent()
    );
    assert!(
        state::load_session(&state, "cur2").unwrap().evidence.is_empty(),
        "afterShellExecution without exit_code must not record evidence"
    );

    // `postToolUse` for `Shell` records passing evidence -> `stop` emits `{}`.
    let post_shell = serde_json::to_vec(&json!({
        "tool_name": "Shell",
        "tool_input": { "command": "pnpm test" },
        "tool_output": "all passed",
        "cwd": dir,
        "conversation_id": "cur2"
    }))
    .unwrap();
    assert_eq!(
        ratchet_hook::handle_event("postToolUse", &post_shell, &cursor_opts),
        HookOutput::silent()
    );
    let stop_ok = ratchet_hook::handle_event("stop", &stop_payload, &cursor_opts);
    assert_eq!(serde_json::from_str::<Value>(&stop_ok.stdout).unwrap(), json!({}));

    // Stale stamp auto-resyncs `.cursor/hooks.json` on Stop (revert `src/a.ts`
    // first so the new session never races against `MTIME_SLACK_MS`).
    git(&dir, &["checkout", "--", "src/a.ts"]);
    let stale_opts = ratchet_hook::Options {
        stamp: Some("0000000000000000".to_owned()),
        harness: ratchet_hook::Harness::Cursor,
        ..Default::default()
    };
    let stop_stale = serde_json::to_vec(&json!({ "cwd": dir, "conversation_id": "cur-stale" })).unwrap();
    let stale_out = ratchet_hook::handle_event("stop", &stop_stale, &stale_opts);
    assert_eq!(stale_out.exit_code, 0);
    let stv: Value = serde_json::from_str(&stale_out.stdout).unwrap();
    assert!(stv.get("permission").is_none(), "stop must not emit permission: {stv}");
    assert!(stv["user_message"].as_str().unwrap().contains("hooks updated"), "{stv}");

    // Real process invocation check for `--harness cursor`.
    let proc_state = scratch("cursor-proc-state");
    let out = run_entry(&["beforeShellExecution", "--harness", "cursor"], &warn_shell, &[], &proc_state);
    assert_eq!(out.code, Some(0));
    let pv: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(pv["permission"], "allow");
    assert!(pv["user_message"].as_str().unwrap().contains("[no-yarn]"), "{pv}");

    // Remove restores original user hooks.
    assert!(ratchet_io::cursor::remove_in(&dir, &state).unwrap());
    assert_eq!(std::fs::read_to_string(dir.join(ratchet_io::cursor::HOOKS_PATH)).unwrap(), user_hooks);
}

#[test]
fn gemini_harness_end_to_end_sync_deny_warn_allow_stop_and_remove() {
    let dir = repo("gemini-e2e", &ENFORCE);
    let opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Gemini, ..Default::default() };

    let plan = ratchet_io::plan::load_plan(&dir).unwrap().unwrap().plan;
    let user_settings = "{\n  \"theme\": \"dark\",\n  \"hooks\": {\n    \"BeforeTool\": [\n      {\"matcher\": \"read_file\", \"hooks\": [{\"name\": \"user-hook\", \"type\": \"command\", \"command\": \"echo hi\"}]}\n    ]\n  }\n}";
    write(&dir, ratchet_io::gemini::HOOKS_PATH, user_settings);
    let state = state_of(&dir);
    let sync_rep = ratchet_io::gemini::sync_in(&dir, &plan, Path::new("/abs/ratchet"), &state).unwrap();
    assert!(sync_rep.changed && sync_rep.handlers >= 4, "{sync_rep:?}");
    assert!(ratchet_io::gemini::detect(&dir));
    assert_eq!(ratchet_io::gemini::stamp(&dir).unwrap().as_deref(), Some(sync_rep.stamp.as_str()));

    // SessionStart -> exit 0 + `{}`.
    let start_payload = serde_json::to_vec(&json!({ "session_id": "gm1", "cwd": dir })).unwrap();
    let st = ratchet_hook::handle_event("SessionStart", &start_payload, &opts);
    assert_eq!(st.exit_code, 0);
    assert_eq!(serde_json::from_str::<Value>(&st.stdout).unwrap(), json!({}));

    // BeforeTool Deny (run_shell_command).
    let deny_shell = serde_json::to_vec(&json!({
        "session_id": "gm1",
        "cwd": dir,
        "tool_name": "run_shell_command",
        "tool_input": { "command": "npm install zod" }
    }))
    .unwrap();
    let denied = ratchet_hook::handle_event("BeforeTool", &deny_shell, &opts);
    assert_eq!(denied.exit_code, 0, "{denied:?}");
    let dv: Value = serde_json::from_str(&denied.stdout).unwrap();
    assert_eq!(dv["decision"], "deny");
    assert!(dv["reason"].as_str().unwrap().contains("pnpm"), "{dv}");

    // BeforeTool Write Deny (write_file on `.env`).
    let deny_write = serde_json::to_vec(&json!({
        "session_id": "gm1",
        "cwd": dir,
        "tool_name": "write_file",
        "tool_input": { "file_path": dir.join(".env") }
    }))
    .unwrap();
    let wd = ratchet_hook::handle_event("BeforeTool", &deny_write, &opts);
    assert_eq!(wd.exit_code, 0);
    let wdv: Value = serde_json::from_str(&wd.stdout).unwrap();
    assert_eq!(wdv["decision"], "deny");
    assert!(wdv["reason"].as_str().unwrap().contains(".env"), "{wdv}");

    // BeforeTool Warn (yarn).
    let warn_shell = serde_json::to_vec(&json!({
        "session_id": "gm1",
        "cwd": dir,
        "tool_name": "run_shell_command",
        "tool_input": { "command": "yarn add zod" }
    }))
    .unwrap();
    let warned = ratchet_hook::handle_event("BeforeTool", &warn_shell, &opts);
    assert_eq!(warned.exit_code, 0);
    let wv: Value = serde_json::from_str(&warned.stdout).unwrap();
    assert_eq!(wv["decision"], "allow");
    assert!(wv["systemMessage"].as_str().unwrap().contains("[no-yarn]"), "{wv}");

    // BeforeTool Allow (pnpm).
    let allow_shell = serde_json::to_vec(&json!({
        "session_id": "gm1",
        "cwd": dir,
        "tool_name": "run_shell_command",
        "tool_input": { "command": "pnpm install zod" }
    }))
    .unwrap();
    let allowed = ratchet_hook::handle_event("BeforeTool", &allow_shell, &opts);
    assert_eq!(allowed.exit_code, 0);
    assert_eq!(serde_json::from_str::<Value>(&allowed.stdout).unwrap(), json!({}));

    // AfterAgent blocks on stale edit, then allows after AfterTool passing `pnpm test`.
    std::thread::sleep(Duration::from_millis(60));
    write(&dir, "src/a.ts", "export const a = 10;\n");
    let after_agent = serde_json::to_vec(&json!({ "session_id": "gm1", "cwd": dir })).unwrap();
    let blocked = ratchet_hook::handle_event("AfterAgent", &after_agent, &opts);
    assert_eq!(blocked.exit_code, 0);
    let bv: Value = serde_json::from_str(&blocked.stdout).unwrap();
    assert_eq!(bv["decision"], "deny");
    assert!(bv["reason"].as_str().unwrap().contains("pnpm test"), "{bv}");

    let after_tool = serde_json::to_vec(&json!({
        "session_id": "gm1",
        "cwd": dir,
        "tool_name": "run_shell_command",
        "tool_input": { "command": "pnpm test" },
        "tool_response": { "stdout": "ok" }
    }))
    .unwrap();
    let at = ratchet_hook::handle_event("AfterTool", &after_tool, &opts);
    assert_eq!(at.exit_code, 0);
    assert_eq!(serde_json::from_str::<Value>(&at.stdout).unwrap(), json!({}));

    let ok_stop = ratchet_hook::handle_event("AfterAgent", &after_agent, &opts);
    assert_eq!(serde_json::from_str::<Value>(&ok_stop.stdout).unwrap(), json!({}));

    // Real process invocation check for `--harness gemini-cli` alias.
    let proc_state = scratch("gemini-proc-state");
    let out = run_entry(&["BeforeTool", "--harness", "gemini-cli"], &deny_shell, &[], &proc_state);
    assert_eq!(out.code, Some(0));
    let pv: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(pv["decision"], "deny");

    // Remove restores original user settings.
    assert!(ratchet_io::gemini::remove_in(&dir, &state).unwrap());
    assert_eq!(std::fs::read_to_string(dir.join(ratchet_io::gemini::HOOKS_PATH)).unwrap(), user_settings);
}

#[test]
fn amp_harness_end_to_end_sync_deny_warn_allow_stop_and_remove() {
    let dir = repo("amp-e2e", &ENFORCE);
    let opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Amp, ..Default::default() };

    let plan = ratchet_io::plan::load_plan(&dir).unwrap().unwrap().plan;
    let state = state_of(&dir);
    let sync_rep = ratchet_io::amp::sync_in(&dir, &plan, Path::new("/abs/ratchet"), &state).unwrap();
    assert!(sync_rep.changed && sync_rep.handlers >= 4, "{sync_rep:?}");
    assert!(ratchet_io::amp::detect(&dir));
    assert_eq!(ratchet_io::amp::stamp(&dir).unwrap().as_deref(), Some(sync_rep.stamp.as_str()));

    // session.start -> `{}`.
    let start_payload = serde_json::to_vec(&json!({ "thread": { "id": "amp1" }, "cwd": dir })).unwrap();
    let st = ratchet_hook::handle_event("session.start", &start_payload, &opts);
    assert_eq!(st.exit_code, 0);
    assert_eq!(serde_json::from_str::<Value>(&st.stdout).unwrap(), json!({}));

    // tool.call Deny (`shell_command` npm).
    let deny_shell = serde_json::to_vec(&json!({
        "thread": { "id": "amp1" },
        "toolUseID": "u1",
        "tool": "shell_command",
        "input": { "command": "npm install zod" },
        "cwd": dir
    }))
    .unwrap();
    let denied = ratchet_hook::handle_event("tool.call", &deny_shell, &opts);
    assert_eq!(denied.exit_code, 0);
    let dv: Value = serde_json::from_str(&denied.stdout).unwrap();
    assert_eq!(dv["action"], "reject-and-continue");
    assert!(dv["message"].as_str().unwrap().contains("pnpm"), "{dv}");

    // tool.call Write Deny (`edit_file` `.env`).
    let deny_write = serde_json::to_vec(&json!({
        "thread": { "id": "amp1" },
        "tool": "edit_file",
        "input": { "path": dir.join(".env") },
        "cwd": dir
    }))
    .unwrap();
    let wd = ratchet_hook::handle_event("tool.call", &deny_write, &opts);
    assert_eq!(wd.exit_code, 0);
    let wdv: Value = serde_json::from_str(&wd.stdout).unwrap();
    assert_eq!(wdv["action"], "reject-and-continue");
    assert!(wdv["message"].as_str().unwrap().contains(".env"), "{wdv}");

    // tool.call Warn (yarn).
    let warn_shell = serde_json::to_vec(&json!({
        "thread": { "id": "amp1" },
        "tool": "shell_command",
        "input": { "command": "yarn add zod" },
        "cwd": dir
    }))
    .unwrap();
    let warned = ratchet_hook::handle_event("tool.call", &warn_shell, &opts);
    assert_eq!(warned.exit_code, 0);
    let wv: Value = serde_json::from_str(&warned.stdout).unwrap();
    assert_eq!(wv["action"], "allow");
    assert!(wv["systemMessage"].as_str().unwrap().contains("[no-yarn]"), "{wv}");

    // tool.call Allow (pnpm).
    let allow_shell = serde_json::to_vec(&json!({
        "thread": { "id": "amp1" },
        "tool": "shell_command",
        "input": { "command": "pnpm install zod" },
        "cwd": dir
    }))
    .unwrap();
    let allowed = ratchet_hook::handle_event("tool.call", &allow_shell, &opts);
    assert_eq!(serde_json::from_str::<Value>(&allowed.stdout).unwrap(), json!({ "action": "allow" }));

    // agent.end blocks when `status == "done"` on stale edit, short-circuits on `"cancelled"`,
    // and allows after passing `tool.result`.
    std::thread::sleep(Duration::from_millis(60));
    write(&dir, "src/a.ts", "export const a = 11;\n");
    let cancelled = serde_json::to_vec(&json!({ "thread": { "id": "amp1" }, "status": "cancelled", "cwd": dir })).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&ratchet_hook::handle_event("agent.end", &cancelled, &opts).stdout).unwrap(),
        json!({})
    );
    let done = serde_json::to_vec(&json!({ "thread": { "id": "amp1" }, "status": "done", "cwd": dir })).unwrap();
    let blocked = ratchet_hook::handle_event("agent.end", &done, &opts);
    let bv: Value = serde_json::from_str(&blocked.stdout).unwrap();
    assert_eq!(bv["action"], "continue");
    assert!(bv["userMessage"].as_str().unwrap().contains("pnpm test"), "{bv}");

    let tool_res = serde_json::to_vec(&json!({
        "thread": { "id": "amp1" },
        "tool": "shell_command",
        "input": { "command": "pnpm test" },
        "exitCode": 0,
        "cwd": dir
    }))
    .unwrap();
    ratchet_hook::handle_event("tool.result", &tool_res, &opts);
    let ok_end = ratchet_hook::handle_event("agent.end", &done, &opts);
    assert_eq!(serde_json::from_str::<Value>(&ok_end.stdout).unwrap(), json!({}));

    // Real process invocation check for `--harness amp`.
    let proc_state = scratch("amp-proc-state");
    let out = run_entry(&["tool.call", "--harness", "amp"], &deny_shell, &[], &proc_state);
    assert_eq!(out.code, Some(0));
    let pv: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(pv["action"], "reject-and-continue");

    // Remove deletes generated plugin file.
    assert!(ratchet_io::amp::remove_in(&dir, &state).unwrap());
    assert!(!dir.join(ratchet_io::amp::HOOKS_PATH).exists());
}

#[test]
fn copilot_harness_end_to_end_sync_deny_warn_allow_stop_and_remove() {
    let dir = repo("copilot-e2e", &ENFORCE);
    let opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Copilot, ..Default::default() };

    let plan = ratchet_io::plan::load_plan(&dir).unwrap().unwrap().plan;
    let user_hooks = "{\n  \"version\": 1,\n  \"hooks\": {\n    \"preToolUse\": [\n      {\"type\": \"command\", \"bash\": \"echo user-copilot\", \"timeoutSec\": 5}\n    ]\n  }\n}";
    write(&dir, ratchet_io::copilot::HOOKS_PATH, user_hooks);
    let state = state_of(&dir);
    let sync_rep = ratchet_io::copilot::sync_in(&dir, &plan, Path::new("/abs/ratchet"), &state).unwrap();
    assert!(sync_rep.changed && sync_rep.handlers >= 4, "{sync_rep:?}");
    assert!(ratchet_io::copilot::detect(&dir));
    assert_eq!(ratchet_io::copilot::stamp(&dir).unwrap().as_deref(), Some(sync_rep.stamp.as_str()));

    // sessionStart -> silent exit 0.
    let start_payload = serde_json::to_vec(&json!({ "sessionId": "cp1", "cwd": dir })).unwrap();
    assert_eq!(ratchet_hook::handle_event("sessionStart", &start_payload, &opts), HookOutput::silent());

    // preToolUse Deny with JSON-stringified `toolArgs` -> exit 0 + permissionDecision deny.
    let deny_shell = serde_json::to_vec(&json!({
        "sessionId": "cp1",
        "cwd": dir,
        "toolName": "bash",
        "toolArgs": "{\"command\":\"npm install zod\"}"
    }))
    .unwrap();
    let denied = ratchet_hook::handle_event("preToolUse", &deny_shell, &opts);
    assert_eq!(denied.exit_code, 0, "{denied:?}");
    assert!(denied.stderr.is_empty());
    let dv: Value = serde_json::from_str(&denied.stdout).unwrap();
    assert_eq!(dv["permissionDecision"], "deny");
    assert!(dv["permissionDecisionReason"].as_str().unwrap().contains("pnpm"), "{dv}");

    // preToolUse Write Deny with inline object `toolArgs`.
    let deny_write = serde_json::to_vec(&json!({
        "sessionId": "cp1",
        "cwd": dir,
        "toolName": "edit",
        "toolArgs": { "path": dir.join(".env") }
    }))
    .unwrap();
    let wd = ratchet_hook::handle_event("preToolUse", &deny_write, &opts);
    assert_eq!(wd.exit_code, 0);
    let wdv: Value = serde_json::from_str(&wd.stdout).unwrap();
    assert_eq!(wdv["permissionDecision"], "deny");
    assert!(wdv["permissionDecisionReason"].as_str().unwrap().contains(".env"), "{wdv}");

    // preToolUse Warn (yarn).
    let warn_shell = serde_json::to_vec(&json!({
        "sessionId": "cp1",
        "cwd": dir,
        "toolName": "bash",
        "toolArgs": { "command": "yarn add zod" }
    }))
    .unwrap();
    let warned = ratchet_hook::handle_event("preToolUse", &warn_shell, &opts);
    assert_eq!(warned.exit_code, 0);
    let wv: Value = serde_json::from_str(&warned.stdout).unwrap();
    assert!(wv["systemMessage"].as_str().unwrap().contains("[no-yarn]"), "{wv}");

    // preToolUse Allow (pnpm) -> exit 0 silent.
    let allow_shell = serde_json::to_vec(&json!({
        "sessionId": "cp1",
        "cwd": dir,
        "toolName": "bash",
        "toolArgs": { "command": "pnpm install zod" }
    }))
    .unwrap();
    assert_eq!(ratchet_hook::handle_event("preToolUse", &allow_shell, &opts), HookOutput::silent());

    // agentStop Block -> exit 0 + `{"decision":"block","reason":...}`, then allows after postToolUse.
    std::thread::sleep(Duration::from_millis(60));
    write(&dir, "src/a.ts", "export const a = 12;\n");
    let stop_payload = serde_json::to_vec(&json!({ "sessionId": "cp1", "cwd": dir })).unwrap();
    let blocked = ratchet_hook::handle_event("agentStop", &stop_payload, &opts);
    assert_eq!(blocked.exit_code, 0);
    let bv: Value = serde_json::from_str(&blocked.stdout).unwrap();
    assert_eq!(bv["decision"], "block");
    assert!(bv["reason"].as_str().unwrap().contains("pnpm test"), "{bv}");

    let post_pass = serde_json::to_vec(&json!({
        "sessionId": "cp1",
        "cwd": dir,
        "toolName": "bash",
        "toolArgs": "{\"command\":\"pnpm test\"}",
        "toolResult": { "resultType": "success", "textResultForLlm": "ok" }
    }))
    .unwrap();
    assert_eq!(ratchet_hook::handle_event("postToolUse", &post_pass, &opts), HookOutput::silent());
    assert_eq!(ratchet_hook::handle_event("agentStop", &stop_payload, &opts), HookOutput::silent());

    // Real process invocation check for `--harness copilot` (deny AND fail-open MUST exit 0!).
    let proc_state = scratch("copilot-proc-state");
    let out = run_entry(&["preToolUse", "--harness", "copilot"], &deny_shell, &[], &proc_state);
    assert_eq!(out.code, Some(0));
    let pv: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(pv["permissionDecision"], "deny");

    let bad = run_entry(&["preToolUse", "--harness", "github-copilot"], b"{not valid json", &[], &proc_state);
    assert_eq!(bad.code, Some(0), "Copilot fail-open MUST exit 0");

    // Remove restores original user hooks.
    assert!(ratchet_io::copilot::remove_in(&dir, &state).unwrap());
    assert_eq!(std::fs::read_to_string(dir.join(ratchet_io::copilot::HOOKS_PATH)).unwrap(), user_hooks);
}

#[test]
fn opencode_harness_end_to_end_sync_deny_warn_allow_and_remove() {
    let dir = repo("opencode-e2e", &ENFORCE);
    let opts = ratchet_hook::Options { harness: ratchet_hook::Harness::OpenCode, ..Default::default() };

    let plan = ratchet_io::plan::load_plan(&dir).unwrap().unwrap().plan;
    let state = state_of(&dir);
    let sync_rep = ratchet_io::opencode::sync_in(&dir, &plan, Path::new("/abs/ratchet"), &state).unwrap();
    assert!(sync_rep.changed && sync_rep.handlers >= 2, "{sync_rep:?}");
    assert!(ratchet_io::opencode::detect(&dir));
    assert_eq!(ratchet_io::opencode::stamp(&dir).unwrap().as_deref(), Some(sync_rep.stamp.as_str()));

    // session.created -> `{}`.
    let start_payload = serde_json::to_vec(&json!({ "sessionID": "oc1", "cwd": dir })).unwrap();
    let st = ratchet_hook::handle_event("session.created", &start_payload, &opts);
    assert_eq!(st.exit_code, 0);
    assert_eq!(serde_json::from_str::<Value>(&st.stdout).unwrap(), json!({}));

    // tool.execute.before Deny (bash npm).
    let deny_shell = serde_json::to_vec(&json!({
        "sessionID": "oc1",
        "callID": "c1",
        "cwd": dir,
        "tool": "bash",
        "args": { "command": "npm install zod" }
    }))
    .unwrap();
    let denied = ratchet_hook::handle_event("tool.execute.before", &deny_shell, &opts);
    assert_eq!(denied.exit_code, 0);
    let dv: Value = serde_json::from_str(&denied.stdout).unwrap();
    assert_eq!(dv["decision"], "deny");
    assert!(dv["reason"].as_str().unwrap().contains("pnpm"), "{dv}");

    // tool.execute.before Write Deny (`write` with `filePath`).
    let deny_write = serde_json::to_vec(&json!({
        "sessionID": "oc1",
        "cwd": dir,
        "tool": "write",
        "args": { "filePath": dir.join(".env") }
    }))
    .unwrap();
    let wd = ratchet_hook::handle_event("tool.execute.before", &deny_write, &opts);
    let wdv: Value = serde_json::from_str(&wd.stdout).unwrap();
    assert_eq!(wdv["decision"], "deny");
    assert!(wdv["reason"].as_str().unwrap().contains(".env"), "{wdv}");

    // tool.execute.before Warn (yarn).
    let warn_shell = serde_json::to_vec(&json!({
        "sessionID": "oc1",
        "cwd": dir,
        "tool": "bash",
        "args": { "command": "yarn add zod" }
    }))
    .unwrap();
    let warned = ratchet_hook::handle_event("tool.execute.before", &warn_shell, &opts);
    let wv: Value = serde_json::from_str(&warned.stdout).unwrap();
    assert_eq!(wv["decision"], "allow");
    assert!(wv["systemMessage"].as_str().unwrap().contains("[no-yarn]"), "{wv}");

    // tool.execute.before Allow (pnpm).
    let allow_shell = serde_json::to_vec(&json!({
        "sessionID": "oc1",
        "cwd": dir,
        "tool": "bash",
        "args": { "command": "pnpm install zod" }
    }))
    .unwrap();
    let allowed = ratchet_hook::handle_event("tool.execute.before", &allow_shell, &opts);
    assert_eq!(serde_json::from_str::<Value>(&allowed.stdout).unwrap(), json!({ "decision": "allow" }));

    // tool.execute.after records passing freshness evidence.
    std::thread::sleep(Duration::from_millis(60));
    write(&dir, "src/a.ts", "export const a = 13;\n");
    let after_pass = serde_json::to_vec(&json!({
        "sessionID": "oc1",
        "cwd": dir,
        "tool": "bash",
        "args": { "command": "pnpm test" },
        "output": "ok",
        "metadata": { "exitCode": 0 }
    }))
    .unwrap();
    let after = ratchet_hook::handle_event("tool.execute.after", &after_pass, &opts);
    assert_eq!(serde_json::from_str::<Value>(&after.stdout).unwrap(), json!({}));
    assert_eq!(state::load_session(&state, "oc1").unwrap().evidence.len(), 1);

    // Real process invocation check for `--harness opencode`.
    let proc_state = scratch("opencode-proc-state");
    let out = run_entry(&["tool.execute.before", "--harness", "opencode"], &deny_shell, &[], &proc_state);
    assert_eq!(out.code, Some(0));
    let pv: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(pv["decision"], "deny");

    // Remove deletes generated plugin file.
    assert!(ratchet_io::opencode::remove_in(&dir, &state).unwrap());
    assert!(!dir.join(ratchet_io::opencode::HOOKS_PATH).exists());
}

#[test]
fn windsurf_harness_end_to_end_sync_deny_warn_allow_and_remove() {
    let dir = repo("windsurf-e2e", &ENFORCE);
    let opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Windsurf, ..Default::default() };

    let plan = ratchet_io::plan::load_plan(&dir).unwrap().unwrap().plan;
    let user_hooks = "{\n  \"hooks\": {\n    \"pre_run_command\": [\n      {\"command\": \"echo user-windsurf\", \"show_output\": true}\n    ]\n  }\n}";
    write(&dir, ratchet_io::windsurf::HOOKS_PATH, user_hooks);
    let state = state_of(&dir);
    let sync_rep = ratchet_io::windsurf::sync_in(&dir, &plan, Path::new("/abs/ratchet"), &state).unwrap();
    assert!(sync_rep.changed && sync_rep.handlers >= 3, "{sync_rep:?}");
    assert!(ratchet_io::windsurf::detect(&dir));
    assert_eq!(ratchet_io::windsurf::stamp(&dir).unwrap().as_deref(), Some(sync_rep.stamp.as_str()));

    // pre_run_command Deny -> exit 2 + reason on stderr, empty stdout.
    let deny_cmd = serde_json::to_vec(&json!({
        "agent_action_name": "pre_run_command",
        "trajectory_id": "ws1",
        "execution_id": "e1",
        "tool_info": { "command_line": "npm install zod", "cwd": dir }
    }))
    .unwrap();
    let denied = ratchet_hook::handle_event("pre_run_command", &deny_cmd, &opts);
    assert_eq!(denied.exit_code, 2, "{denied:?}");
    assert!(denied.stdout.is_empty());
    assert!(denied.stderr.contains("pnpm"), "{}", denied.stderr);

    // pre_write_code Deny on `.env` -> exit 2 + stderr.
    let deny_write = serde_json::to_vec(&json!({
        "agent_action_name": "pre_write_code",
        "trajectory_id": "ws1",
        "tool_info": { "file_path": dir.join(".env"), "cwd": dir, "edits": [] }
    }))
    .unwrap();
    let wd = ratchet_hook::handle_event("pre_write_code", &deny_write, &opts);
    assert_eq!(wd.exit_code, 2, "{wd:?}");
    assert!(wd.stderr.contains(".env"), "{}", wd.stderr);

    // pre_run_command Warn (yarn) -> exit 0 + warning on stdout.
    let warn_cmd = serde_json::to_vec(&json!({
        "agent_action_name": "pre_run_command",
        "trajectory_id": "ws1",
        "tool_info": { "command_line": "yarn add zod", "cwd": dir }
    }))
    .unwrap();
    let warned = ratchet_hook::handle_event("pre_run_command", &warn_cmd, &opts);
    assert_eq!(warned.exit_code, 0, "{warned:?}");
    assert!(warned.stdout.contains("[no-yarn]"), "{}", warned.stdout);

    // pre_run_command Allow (pnpm) -> exit 0 silent.
    let allow_cmd = serde_json::to_vec(&json!({
        "agent_action_name": "pre_run_command",
        "trajectory_id": "ws1",
        "tool_info": { "command_line": "pnpm install zod", "cwd": dir }
    }))
    .unwrap();
    assert_eq!(ratchet_hook::handle_event("pre_run_command", &allow_cmd, &opts), HookOutput::silent());

    // post_run_command records freshness evidence; post_cascade_response is observational (exit 0).
    let post_cmd = serde_json::to_vec(&json!({
        "agent_action_name": "post_run_command",
        "trajectory_id": "ws1",
        "tool_info": { "command_line": "pnpm test", "cwd": dir, "exit_code": 0, "output": "ok" }
    }))
    .unwrap();
    assert_eq!(ratchet_hook::handle_event("post_run_command", &post_cmd, &opts), HookOutput::silent());
    assert_eq!(state::load_session(&state, "ws1").unwrap().evidence.len(), 1);

    let stop_obs = serde_json::to_vec(&json!({
        "agent_action_name": "post_cascade_response",
        "trajectory_id": "ws1",
        "cwd": dir
    }))
    .unwrap();
    assert_eq!(ratchet_hook::handle_event("post_cascade_response", &stop_obs, &opts).exit_code, 0);

    // Real process invocation check for `--harness windsurf` (deny MUST exit 2 + stderr).
    let proc_state = scratch("windsurf-proc-state");
    let out = run_entry(&["pre_run_command", "--harness", "windsurf"], &deny_cmd, &[], &proc_state);
    assert_eq!(out.code, Some(2));
    assert!(out.stderr.contains("pnpm"), "{}", out.stderr);

    // Remove restores original user hooks.
    assert!(ratchet_io::windsurf::remove_in(&dir, &state).unwrap());
    assert_eq!(std::fs::read_to_string(dir.join(ratchet_io::windsurf::HOOKS_PATH)).unwrap(), user_hooks);
}

#[test]
fn post_tool_use_fast_path_keeps_a_1mb_response_of_a_test_run() {
    let dir = repo("post-fast-1mb", &ENFORCE);
    // Warm plan.cache.json via SessionStart.
    assert_eq!(start(&dir, "s1"), HookOutput::silent());
    std::thread::sleep(Duration::from_millis(60));
    write(&dir, "src/a.ts", "export const a = 42;\n");

    // 1 MiB stdout on a masked test command (`pnpm test | tail -n 5`) with a
    // failure summary at the end: `could_match_any_freshness_command` keeps
    // `tool_response`, parses the tail, and records failed evidence.
    let mut big_fail = "ok line\n".repeat(131_072);
    big_fail.push_str("\nFAIL src/a.test.ts\nTests: 1 failed, 0 passed\n");
    let masked_fail = serde_json::to_vec(&json!({
        "session_id": "s1",
        "cwd": dir,
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "pnpm test | tail -n 5" },
        "tool_response": { "stdout": big_fail, "stderr": "", "interrupted": false }
    }))
    .unwrap();
    assert_eq!(
        ratchet_hook::handle(HookEventName::PostToolUse, &masked_fail, None),
        HookOutput::silent()
    );
    let evs = state::load_session(&state_of(&dir), "s1").unwrap().evidence;
    assert_eq!(evs.len(), 1);
    assert!(!evs[0].success, "masked failing 1 MiB test run must record failure");

    // Cache-miss fallback: remove `plan.cache.json` and run a masked passing
    // test command; must fall back cleanly, keep `tool_response`, and record pass.
    let cache_path = state_of(&dir).join("plan.cache.json");
    std::fs::remove_file(&cache_path).unwrap();
    let masked_pass = serde_json::to_vec(&json!({
        "session_id": "s1",
        "cwd": dir,
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "pnpm test | tail -n 5" },
        "tool_response": { "stdout": "Test Files 1 passed (1)\nTests 3 passed (3)\n", "stderr": "", "interrupted": false }
    }))
    .unwrap();
    assert_eq!(
        ratchet_hook::handle(HookEventName::PostToolUse, &masked_pass, None),
        HookOutput::silent()
    );
    let evs2 = state::load_session(&state_of(&dir), "s1").unwrap().evidence;
    assert_eq!(evs2.len(), 2);
    assert!(evs2[1].success, "cache-miss fallback must preserve tool_response and record pass");
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());
}

#[test]
fn repeat_deny_escalates_and_self_correction_is_counted_once() {
    let dir = repo("antiloop", &ENFORCE);

    // 1st deny: exact clean contract format (no repeat escalation prefix).
    let first = deny_reason(&bash(&dir, "s1", "npm install lodash"));
    assert!(first.len() <= DENY_MAX_BYTES, "{first}");
    assert!(first.starts_with("ratchet: blocked `npm install lodash`"), "{first}");
    assert!(!first.contains("Blocked again"), "{first}");
    let s1 = state::load_session(&state_of(&dir), "s1").unwrap();
    assert_eq!(s1.repeat_blocks, 0);
    assert_eq!(s1.self_corrected, 0);
    assert_eq!(s1.deny_count("pnpm-only", "npm install lodash"), 1);

    // 2nd repeat deny of the same (rule_id, normalized_subject): escalated message + prominent fix.
    let second = deny_reason(&bash(&dir, "s1", "npm   install  lodash"));
    assert!(second.len() <= DENY_MAX_BYTES, "{second}");
    assert!(
        second.starts_with("Blocked again (attempt #2) by pnpm-only. Do not retry this command."),
        "{second}"
    );
    assert!(second.contains("fix: pnpm install lodash"), "{second}");
    assert!(second.contains("ratchet wrong pnpm-only"), "{second}");

    // 3rd repeat deny increments attempt count to #3.
    let third = deny_reason(&bash(&dir, "s1", "npm install lodash"));
    assert!(third.len() <= DENY_MAX_BYTES, "{third}");
    assert!(
        third.starts_with("Blocked again (attempt #3) by pnpm-only. Do not retry this command."),
        "{third}"
    );
    let s2 = state::load_session(&state_of(&dir), "s1").unwrap();
    assert_eq!(s2.repeat_blocks, 2);
    assert_eq!(s2.self_corrected, 0);

    // A different command under the same rule starts fresh at attempt #1.
    let other_cmd = deny_reason(&bash(&dir, "s1", "npm run build"));
    assert!(other_cmd.starts_with("ratchet: blocked `npm run build`"), "{other_cmd}");

    // An allowed Write call (different tool kind) must NOT self-correct pending Bash denies.
    assert_eq!(edit(&dir, "s1", "src/env.ts"), HookOutput::silent());
    assert_eq!(state::load_session(&state_of(&dir), "s1").unwrap().self_corrected, 0);

    // An allowed Bash call self-corrects pending Bash rule (`pnpm-only`) ONCE.
    assert_eq!(bash(&dir, "s1", "pnpm install lodash"), HookOutput::silent());
    assert_eq!(bash(&dir, "s1", "pnpm run build"), HookOutput::silent());
    let s3 = state::load_session(&state_of(&dir), "s1").unwrap();
    assert_eq!(s3.self_corrected, 1);
    assert_eq!(s3.repeat_blocks, 2);

    // Write tool repeat deny escalates too (Edit and Write to same normalized path share key).
    let w1 = deny_reason(&edit(&dir, "s1", ".env"));
    assert!(w1.starts_with("ratchet: blocked `Edit .env`"), "{w1}");
    assert!(!w1.contains("Blocked again"), "{w1}");
    let w2 = deny_reason(&edit(&dir, "s1", "./.env"));
    assert!(
        w2.starts_with("Blocked again (attempt #2) by no-env-writes. Do not retry this write."),
        "{w2}"
    );
    // Allowed Write call self-corrects `no-env-writes`.
    assert_eq!(edit(&dir, "s1", "src/env.ts"), HookOutput::silent());
    let s4 = state::load_session(&state_of(&dir), "s1").unwrap();
    assert_eq!(s4.self_corrected, 2);
    assert_eq!(s4.repeat_blocks, 3);
}

// ---------------------------------------------------------------------------
// Gaps 1, 2, 5, 6: Shell writes, on_opaque & fail_closed, read/tool rules
// across all 9 harnesses, pre-write content scan, and Stop ArtifactCheck::Command
// ---------------------------------------------------------------------------

fn custom_repo(name: &str, checks_yaml: &str) -> PathBuf {
    let dir = scratch(name);
    git(&dir, &["init", "-q", "-b", "main"]);
    write(&dir, ".ratchet/checks.yaml", checks_yaml);
    write(&dir, "AGENTS.md", AGENTS);
    write(&dir, "src/a.ts", "export const a = 1;\n");
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    dir
}

fn ask_reason(out: &HookOutput) -> String {
    assert_eq!(out.exit_code, 0, "{out:?}");
    let v: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|e| panic!("not json ({e}): {out:?}"));
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "ask", "{v}");
    v["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap().to_owned()
}

#[test]
fn gap1_shell_writes_respect_rules_ask_waivers_and_self_approval_guard() {
    let dir = repo("gap1-shell-writes", &ENFORCE);

    // Output redirections and file-mutating commands targeting .env are blocked by `no-env-writes`.
    for cmd in [
        "echo SECRET=1 > .env",
        "echo SECRET=1 >> services/api/.env.local",
        "printf x | tee .env",
        "sed -i 's/a/b/' .env",
        "cp tmp.txt .env",
        "rm .env",
    ] {
        let reason = deny_reason(&bash(&dir, "s1", cmd));
        assert!(reason.contains("no-env-writes"), "cmd `{cmd}`: {reason}");
    }

    // Safe shell writes outside the blocked glob pass cleanly.
    assert_eq!(bash(&dir, "s1", "echo ok > src/ok.txt"), HookOutput::silent());
    assert_eq!(bash(&dir, "s1", "echo ok > /dev/null"), HookOutput::silent());

    // Compound command hitting both a command rule and a write rule reports both.
    let both = deny_reason(&bash(&dir, "s1", "npm install && echo x > .env"));
    assert!(both.contains("pnpm-only"), "{both}");
    assert!(both.contains("no-env-writes"), "{both}");

    // One-shot `ratchet approve --write .env` approves shell write once.
    let now = state::now_secs();
    state::add_waiver(
        &state_of(&dir),
        ratchet_core::types::Waiver {
            rule_id: None,
            subject: ".env".into(),
            tool_kind: "write".into(),
            created_at: now,
            expires_at: now + 120,
            remaining: 1,
        },
    )
    .unwrap();
    let mut approved_call = common(&dir, "s1", "PreToolUse");
    approved_call["tool_name"] = json!("Bash");
    approved_call["tool_input"] = json!({ "command": "echo SECRET=1 > .env" });
    approved_call["tool_use_id"] = json!("tu-shell-write-1");
    let ok = ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&approved_call).unwrap(), None);
    let msg = system_message(&ok);
    assert!(msg.contains("allowed once via approval (no-env-writes)"), "{msg}");

    // Same `tool_use_id` sibling handler shares approval; a new `tool_use_id` is denied again.
    let sibling = ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&approved_call).unwrap(), None);
    assert_eq!(sibling.exit_code, 0);
    assert!(!sibling.stdout.contains("\"deny\""), "{sibling:?}");

    approved_call["tool_use_id"] = json!("tu-shell-write-2");
    let again = ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&approved_call).unwrap(), None);
    assert!(deny_reason(&again).contains("no-env-writes"));

    // Agent cannot self-approve via Bash.
    let self_approve = deny_reason(&bash(&dir, "s1", "ratchet approve --write .env"));
    assert!(self_approve.contains("Only the human can approve"), "{self_approve}");

    // `level: ask` write rule triggers native `ask` on Claude and deny-fallback on binary harness.
    let ask_yaml = r#"ratchet: 1
checks:
  - id: ask-env
    kind: action
    from: { source: AGENTS.md, quote: "Never edit .env files." }
    level: ask
    match: { write: ["**/.env*", ".env*"] }
    message: "Confirm write to {{file}}."
    tests: { match: [".env"], no_match: ["src/a.ts"] }
"#;
    let ask_dir = custom_repo("gap1-ask", ask_yaml);
    let asked = ask_reason(&bash(&ask_dir, "s-ask", "echo X=1 > .env"));
    assert!(asked.contains("ask-env"), "{asked}");

    let codex_payload = json!({
        "session_id": "s-ask-codex",
        "cwd": ask_dir,
        "tool_name": "Bash",
        "tool_input": { "command": "echo X=1 > .env" }
    });
    let codex_out = ratchet_hook::handle_with(
        HookEventName::PreToolUse,
        &serde_json::to_vec(&codex_payload).unwrap(),
        &ratchet_hook::Options { harness: ratchet_hook::Harness::Codex, ..Default::default() },
    );
    let cv: Value = serde_json::from_str(&codex_out.stdout).unwrap();
    assert_eq!(cv["hookSpecificOutput"]["permissionDecision"], "deny", "{cv}");
    assert!(
        cv["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("ratchet approve"),
        "{cv}"
    );
}

#[test]
fn gap2_on_opaque_policies_waivers_and_no_self_approval_bypass() {
    let opaque_cmd = "eval \"$DYNAMIC_CMD\"";

    // Default (`on_opaque: allow`): allows opaque command and logs a deferral.
    let allow_dir = repo("gap2-opaque-allow", &ENFORCE);
    assert_eq!(bash(&allow_dir, "s1", opaque_cmd), HookOutput::silent());
    let events = state::read_events(&state_of(&allow_dir)).unwrap();
    assert!(
        events.iter().any(|e| e.kind == EventKind::Deferral && e.detail.contains("opaque command")),
        "{events:?}"
    );

    // Even under `on_opaque: allow`, opaque self-approval attempts MUST be blocked.
    for bypass in [
        "eval \"ratchet approve\"",
        "ratchet approve \"unterminated",
        "$(echo ratchet) approve",
    ] {
        let reason = deny_reason(&bash(&allow_dir, "s1", bypass));
        assert!(reason.contains("Only the human can approve"), "bypass `{bypass}`: {reason}");
    }

    // `on_opaque: ask`: prompts on Claude, falls back to deny + `ratchet approve` on Codex.
    let ask_yaml = r#"ratchet: 1
checks:
  - id: pnpm-only
    kind: action
    from: { source: AGENTS.md, quote: "Always use pnpm, never npm." }
    level: enforce
    on_opaque: ask
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
"#;
    let ask_dir = custom_repo("gap2-opaque-ask", ask_yaml);
    let reason = ask_reason(&bash(&ask_dir, "s1", opaque_cmd));
    assert!(reason.contains("opaque command"), "{reason}");

    // `on_opaque: deny`: denies opaque command; `ratchet approve` approves once.
    let deny_yaml = ask_yaml.replace("on_opaque: ask", "on_opaque: deny");
    let deny_dir = custom_repo("gap2-opaque-deny", &deny_yaml);
    let denied = deny_reason(&bash(&deny_dir, "s1", opaque_cmd));
    assert!(denied.contains("blocked opaque command"), "{denied}");

    // `last_blocked_pre_tool_use` + `add_waiver` (simulating `ratchet approve` no-args).
    let (rule_id, detail) = state::last_blocked_pre_tool_use(&state_of(&deny_dir)).unwrap().unwrap();
    assert_eq!(rule_id.as_deref(), Some("opaque-command"));
    let now = state::now_secs();
    state::add_waiver(
        &state_of(&deny_dir),
        ratchet_core::types::Waiver {
            rule_id,
            subject: detail,
            tool_kind: String::new(),
            created_at: now,
            expires_at: now + 120,
            remaining: 1,
        },
    )
    .unwrap();
    let approved = bash(&deny_dir, "s1", opaque_cmd);
    assert!(system_message(&approved).contains("allowed once via approval (opaque-command)"));
    // Second call is denied again (one-shot).
    assert!(deny_reason(&bash(&deny_dir, "s1", opaque_cmd)).contains("blocked opaque command"));

    // Explicit command waiver (`ratchet approve 'eval "$DYNAMIC_CMD"'`, without `opaque:` prefix) also works.
    state::add_waiver(
        &state_of(&deny_dir),
        ratchet_core::types::Waiver {
            rule_id: None,
            subject: opaque_cmd.into(),
            tool_kind: "bash".into(),
            created_at: now,
            expires_at: now + 120,
            remaining: 1,
        },
    )
    .unwrap();
    assert!(system_message(&bash(&deny_dir, "s1", opaque_cmd)).contains("allowed once via approval"));
}

#[test]
fn gap2_fail_closed_denies_on_corrupt_payload_and_watchdog_timeout_while_default_stays_open() {
    let fc_yaml = r#"ratchet: 1
checks:
  - id: pnpm-only
    kind: action
    from: { source: AGENTS.md, quote: "Always use pnpm, never npm." }
    level: enforce
    fail_closed: true
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
"#;
    let fc_dir = custom_repo("gap2-fail-closed", fc_yaml);
    let open_dir = repo("gap2-fail-open", &ENFORCE);

    // Shadow rule with `fail_closed: true` must stay fail-open (`has_fail_closed() == false`).
    let shadow_fc_yaml = fc_yaml.replace("level: enforce", "level: shadow");
    let shadow_dir = custom_repo("gap2-shadow-fc", &shadow_fc_yaml);

    // Corrupt JSON payload containing `"cwd"` fails CLOSED when `fail_closed: true`
    // and fails OPEN when `fail_closed: false` or shadow-only.
    let corrupt_json = |dir: &std::path::Path| {
        let cwd_json = serde_json::to_string(&dir.display().to_string()).unwrap();
        format!(r#"{{"cwd":{cwd_json}, "broken": "#)
    };
    let corrupt_fc = corrupt_json(&fc_dir);
    let pre_fc = ratchet_hook::handle(HookEventName::PreToolUse, corrupt_fc.as_bytes(), None);
    let reason = deny_reason(&pre_fc);
    assert!(reason.contains("fail-closed"), "{reason}");

    let stop_fc = ratchet_hook::handle(HookEventName::Stop, corrupt_fc.as_bytes(), None);
    assert_eq!(stop_fc.exit_code, 2, "{stop_fc:?}");
    assert!(stop_fc.stderr.contains("fail-closed"), "{}", stop_fc.stderr);

    // Non-Claude harnesses also fail closed in their own contract (Copilot exits 0 + JSON deny).
    let copilot_fc = ratchet_hook::handle_with(
        HookEventName::PreToolUse,
        corrupt_fc.as_bytes(),
        &ratchet_hook::Options { harness: ratchet_hook::Harness::Copilot, ..Default::default() },
    );
    assert_eq!(copilot_fc.exit_code, 0, "{copilot_fc:?}");
    let cpv: Value = serde_json::from_str(&copilot_fc.stdout).unwrap();
    assert_eq!(cpv["permissionDecision"], "deny", "{cpv}");

    let corrupt_open = corrupt_json(&open_dir);
    assert_eq!(ratchet_hook::handle(HookEventName::PreToolUse, corrupt_open.as_bytes(), None), HookOutput::silent());
    assert_eq!(ratchet_hook::handle(HookEventName::Stop, corrupt_open.as_bytes(), None), HookOutput::silent());

    let corrupt_shadow = corrupt_json(&shadow_dir);
    assert_eq!(
        ratchet_hook::handle(HookEventName::PreToolUse, corrupt_shadow.as_bytes(), None),
        HookOutput::silent()
    );

    // Real subprocess watchdog timeout with `fail_closed: true` denies `PreToolUse` (exit 0 + deny JSON)
    // and blocks `Stop` (exit 2 + stderr).
    let fc_state = scratch("gap2-fc-watchdog-state");
    let mut child = entry(&fc_dir, &fc_state)
        .arg("PreToolUse")
        // A debug build on a busy machine: the watchdog compiles the plan
        // itself here, within four deadlines.
        .env("RATCHET_DEADLINE_SCALE", "5")
        .spawn()
        .unwrap();
    let started = Instant::now();
    let pipe = child.stdin.take().unwrap();
    let out = child.wait_with_output().unwrap();
    drop(pipe);
    assert!(started.elapsed() < Duration::from_secs(5), "watchdog did not fire");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("expected deny JSON ({e}): {stdout:?}"));
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny", "{v}");
    assert!(
        v["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("fail-closed: internal deadline exceeded"),
        "{v}"
    );
}

#[test]
fn gap5_read_and_tool_rules_work_across_all_nine_harnesses() {
    let yaml = r#"ratchet: 1
checks:
  - id: no-read-secrets
    kind: action
    from: { source: AGENTS.md, quote: "Never edit .env files." }
    level: enforce
    match: { read: ["**/.env*", ".env*"] }
    message: "Do not read {{file}}."
    tests: { match: [".env"], no_match: ["src/a.ts"] }

  - id: no-prod-mcp
    kind: action
    from: { source: AGENTS.md, quote: "Always use pnpm, never npm." }
    level: enforce
    match: { tool: ["mcp__prod__*"], pattern: "DROP TABLE|delete" }
    message: "Prod tool {{tool}} blocked."
    tests: { match: ["mcp__prod__sql"], no_match: ["mcp__dev__sql"] }

  - id: pnpm-only
    kind: action
    from: { source: AGENTS.md, quote: "Always use pnpm, never npm." }
    level: enforce
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
"#;
    let dir = custom_repo("gap5-all-harnesses", yaml);
    let env_abs = dir.join(".env").to_string_lossy().into_owned();
    let safe_abs = dir.join("src/a.ts").to_string_lossy().into_owned();

    // 1. Claude Code: Read deny, Read pass, Read `--pattern` filter, Tool deny, Tool clean args pass,
    // and `--pattern @tool` skips Bash so wildcard handler does not double-fire.
    let mut claude_read = common(&dir, "s-claude", "PreToolUse");
    claude_read["tool_name"] = json!("Read");
    claude_read["tool_input"] = json!({ "file_path": env_abs });
    let r = deny_reason(&ratchet_hook::handle(
        HookEventName::PreToolUse,
        &serde_json::to_vec(&claude_read).unwrap(),
        None,
    ));
    assert!(r.contains("blocked read of `.env`") && r.contains("no-read-secrets"), "{r}");

    // Filtered Read handler only fires for its matching first glob (`**/.env*`).
    let r_match = ratchet_hook::handle_with(
        HookEventName::PreToolUse,
        &serde_json::to_vec(&claude_read).unwrap(),
        &ratchet_hook::Options { pattern: Some("**/.env*".into()), ..Default::default() },
    );
    assert!(deny_reason(&r_match).contains("no-read-secrets"));
    let r_other = ratchet_hook::handle_with(
        HookEventName::PreToolUse,
        &serde_json::to_vec(&claude_read).unwrap(),
        &ratchet_hook::Options { pattern: Some(".env*".into()), ..Default::default() },
    );
    assert_eq!(r_other, HookOutput::silent());

    claude_read["tool_input"] = json!({ "file_path": safe_abs });
    assert_eq!(
        ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&claude_read).unwrap(), None),
        HookOutput::silent()
    );

    let mut claude_tool = common(&dir, "s-claude", "PreToolUse");
    claude_tool["tool_name"] = json!("mcp__prod__sql");
    claude_tool["tool_input"] = json!({ "query": "DROP TABLE users" });
    let t_deny = deny_reason(&ratchet_hook::handle_with(
        HookEventName::PreToolUse,
        &serde_json::to_vec(&claude_tool).unwrap(),
        &ratchet_hook::Options { pattern: Some("@tool".into()), ..Default::default() },
    ));
    assert!(t_deny.contains("blocked tool `mcp__prod__sql`") && t_deny.contains("no-prod-mcp"), "{t_deny}");

    claude_tool["tool_input"] = json!({ "query": "SELECT 1" });
    assert_eq!(
        ratchet_hook::handle_with(
            HookEventName::PreToolUse,
            &serde_json::to_vec(&claude_tool).unwrap(),
            &ratchet_hook::Options { pattern: Some("@tool".into()), ..Default::default() },
        ),
        HookOutput::silent()
    );

    // `--pattern @tool` ignores Bash so dedicated Bash handler owns Bash alone.
    let mut claude_bash = common(&dir, "s-claude", "PreToolUse");
    claude_bash["tool_name"] = json!("Bash");
    claude_bash["tool_input"] = json!({ "command": "npm i" });
    assert_eq!(
        ratchet_hook::handle_with(
            HookEventName::PreToolUse,
            &serde_json::to_vec(&claude_bash).unwrap(),
            &ratchet_hook::Options { pattern: Some("@tool".into()), ..Default::default() },
        ),
        HookOutput::silent()
    );

    // 2. Antigravity
    let agy_opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Antigravity, ..Default::default() };
    let agy_read = json!({
        "conversationId": "s-agy",
        "cwd": dir,
        "toolCall": { "id": "1", "name": "read_file", "args": { "Path": env_abs } }
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&agy_read).unwrap(), &agy_opts);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["decision"], "deny", "{v}");
    let agy_tool = json!({
        "conversationId": "s-agy",
        "cwd": dir,
        "toolCall": { "id": "2", "name": "mcp__prod__sql", "args": { "query": "delete from t" } }
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&agy_tool).unwrap(), &agy_opts);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["decision"], "deny", "{v}");

    // 3. Cursor
    let cur_opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Cursor, ..Default::default() };
    let cur_read = json!({
        "conversation_id": "s-cur",
        "cwd": dir,
        "tool_name": "Read",
        "tool_input": { "file_path": env_abs }
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&cur_read).unwrap(), &cur_opts);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["permission"], "deny", "{v}");
    let cur_tool = json!({
        "conversation_id": "s-cur",
        "cwd": dir,
        "tool_name": "mcp__prod__sql",
        "tool_input": { "query": "DROP TABLE x" }
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&cur_tool).unwrap(), &cur_opts);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["permission"], "deny", "{v}");

    // 4. Codex
    let codex_opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Codex, ..Default::default() };
    let codex_read = json!({
        "session_id": "s-codex",
        "cwd": dir,
        "tool_name": "read_file",
        "tool_input": { "file_path": env_abs }
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&codex_read).unwrap(), &codex_opts);
    assert!(deny_reason(&out).contains("no-read-secrets"));
    let codex_tool = json!({
        "session_id": "s-codex",
        "cwd": dir,
        "tool_name": "mcp__prod__sql",
        "tool_input": { "query": "delete all" }
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&codex_tool).unwrap(), &codex_opts);
    assert!(deny_reason(&out).contains("no-prod-mcp"));

    // 5. Gemini
    let gem_opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Gemini, ..Default::default() };
    let gem_read = json!({
        "session_id": "s-gem",
        "cwd": dir,
        "tool_name": "read_file",
        "tool_input": { "file_path": env_abs }
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&gem_read).unwrap(), &gem_opts);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["decision"], "deny", "{v}");
    let gem_tool = json!({
        "session_id": "s-gem",
        "cwd": dir,
        "tool_name": "mcp__prod__sql",
        "tool_input": { "query": "DROP TABLE y" }
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&gem_tool).unwrap(), &gem_opts);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["decision"], "deny", "{v}");

    // 6. Amp
    let amp_opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Amp, ..Default::default() };
    let amp_read = json!({
        "thread": { "id": "s-amp" },
        "cwd": dir,
        "tool": "read_file",
        "input": { "path": env_abs }
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&amp_read).unwrap(), &amp_opts);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["action"], "reject-and-continue", "{v}");
    let amp_tool = json!({
        "thread": { "id": "s-amp" },
        "cwd": dir,
        "tool": "mcp__prod__sql",
        "input": { "query": "delete row" }
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&amp_tool).unwrap(), &amp_opts);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["action"], "reject-and-continue", "{v}");

    // 7. Copilot
    let cop_opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Copilot, ..Default::default() };
    let cop_read = json!({
        "sessionId": "s-cop",
        "cwd": dir,
        "toolName": "view",
        "toolArgs": serde_json::to_string(&json!({ "path": env_abs })).unwrap()
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&cop_read).unwrap(), &cop_opts);
    assert_eq!(out.exit_code, 0);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["permissionDecision"], "deny", "{v}");
    let cop_tool = json!({
        "sessionId": "s-cop",
        "cwd": dir,
        "toolName": "mcp__prod__sql",
        "toolArgs": serde_json::to_string(&json!({ "query": "DROP TABLE z" })).unwrap()
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&cop_tool).unwrap(), &cop_opts);
    assert_eq!(out.exit_code, 0);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["permissionDecision"], "deny", "{v}");

    // 8. OpenCode
    let oc_opts = ratchet_hook::Options { harness: ratchet_hook::Harness::OpenCode, ..Default::default() };
    let oc_read = json!({
        "sessionID": "s-oc",
        "cwd": dir,
        "tool": "read",
        "args": { "filePath": env_abs }
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&oc_read).unwrap(), &oc_opts);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["decision"], "deny", "{v}");
    let oc_tool = json!({
        "sessionID": "s-oc",
        "cwd": dir,
        "tool": "mcp__prod__sql",
        "args": { "query": "delete rows" }
    });
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &serde_json::to_vec(&oc_tool).unwrap(), &oc_opts);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["decision"], "deny", "{v}");

    // 9. Windsurf
    let ws_opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Windsurf, ..Default::default() };
    let ws_read = json!({
        "agent_action_name": "pre_read_code",
        "trajectory_id": "s-ws",
        "tool_info": { "file_path": env_abs, "cwd": dir }
    });
    let out = ratchet_hook::handle_event("pre_read_code", &serde_json::to_vec(&ws_read).unwrap(), &ws_opts);
    assert_eq!(out.exit_code, 2, "{out:?}");
    assert!(out.stderr.contains("no-read-secrets"), "{}", out.stderr);
    let ws_tool = json!({
        "agent_action_name": "pre_mcp_tool_use",
        "trajectory_id": "s-ws",
        "tool_info": {
            "cwd": dir,
            "mcp_tool_name": "mcp__prod__sql",
            "mcp_tool_arguments": { "query": "DROP TABLE w" }
        }
    });
    let out = ratchet_hook::handle_event("pre_mcp_tool_use", &serde_json::to_vec(&ws_tool).unwrap(), &ws_opts);
    assert_eq!(out.exit_code, 2, "{out:?}");
    assert!(out.stderr.contains("no-prod-mcp"), "{}", out.stderr);
}

#[test]
fn gap6_pre_write_content_scan_and_stop_command_check() {
    let marker_cmd = if cfg!(windows) {
        r"if exist src\bad.marker (>&2 echo found bad marker in src & exit /b 1)"
    } else {
        r#"test ! -f src/bad.marker || (echo "found bad marker in src" >&2; exit 1)"#
    };
    let yaml = format!(
        r#"ratchet: 1
checks:
  - id: no-hardcoded-secret
    kind: action
    from: {{ source: AGENTS.md, quote: "Never edit .env files." }}
    level: enforce
    match: {{ write: ["src/**/*.ts"], content_pattern: "API_KEY\\s*=\\s*['\"]sk-" }}
    message: "Do not hardcode API keys in {{{{file}}}}."
    tests: {{ match: ["src/a.ts"], no_match: ["README.md"] }}

  - id: custom-lint
    kind: artifact
    from: {{ source: AGENTS.md, quote: "Don't use vi.mock or jest.mock." }}
    level: enforce
    scope: {{ paths: ["src/**/*.ts"] }}
    check: {{ command: {{ run: '{marker_cmd}', timeout_secs: 5 }} }}
    message: "Custom lint check failed."
"#
    );
    let dir = custom_repo("gap6-content-and-cmd", &yaml);
    let ts_abs = dir.join("src/a.ts").to_string_lossy().into_owned();

    // Write with matching content is denied.
    let mut write_bad = common(&dir, "s1", "PreToolUse");
    write_bad["tool_name"] = json!("Write");
    write_bad["tool_input"] = json!({ "file_path": ts_abs, "content": "const API_KEY = 'sk-live-123';\n" });
    let r = deny_reason(&ratchet_hook::handle(
        HookEventName::PreToolUse,
        &serde_json::to_vec(&write_bad).unwrap(),
        None,
    ));
    assert!(r.contains("no-hardcoded-secret"), "{r}");

    // Edit (`new_string`) with matching content is denied.
    let mut edit_bad = common(&dir, "s1", "PreToolUse");
    edit_bad["tool_name"] = json!("Edit");
    edit_bad["tool_input"] = json!({
        "file_path": ts_abs,
        "old_string": "export const a = 1;",
        "new_string": "const API_KEY = \"sk-secret\";"
    });
    assert!(deny_reason(&ratchet_hook::handle(
        HookEventName::PreToolUse,
        &serde_json::to_vec(&edit_bad).unwrap(),
        None,
    ))
    .contains("no-hardcoded-secret"));

    // Clean content on matching path passes.
    write_bad["tool_input"] = json!({ "file_path": ts_abs, "content": "export const a = 2;\n" });
    assert_eq!(
        ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&write_bad).unwrap(), None),
        HookOutput::silent()
    );

    // One-shot `ratchet approve` (no-args from `events.jsonl`) approves content_pattern block cleanly.
    let (rule_id, detail) = state::last_blocked_pre_tool_use(&state_of(&dir)).unwrap().unwrap();
    assert_eq!(rule_id.as_deref(), Some("no-hardcoded-secret"));
    assert_eq!(detail, "src/a.ts", "PreToolUse event detail must be plain path without :line");
    let now = state::now_secs();
    state::add_waiver(
        &state_of(&dir),
        ratchet_core::types::Waiver {
            rule_id,
            subject: detail,
            tool_kind: String::new(),
            created_at: now,
            expires_at: now + 120,
            remaining: 1,
        },
    )
    .unwrap();
    let ok = ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&edit_bad).unwrap(), None);
    assert!(system_message(&ok).contains("allowed once via approval (no-hardcoded-secret)"));

    // Stop `ArtifactCheck::Command`:
    // 1. In-scope change + passing command -> allows.
    start(&dir, "s-stop");
    write(&dir, "src/a.ts", "export const a = 2;\n");
    assert_eq!(stop(&dir, "s-stop"), HookOutput::silent());

    // 2. Failing command -> blocks (exit 2) with concise stderr snippet.
    write(&dir, "src/bad.marker", "boom\n");
    write(&dir, "src/a.ts", "export const a = 3;\n");
    let stop_out = stop(&dir, "s-stop");
    let blocked = block_message(&stop_out);
    assert!(blocked.contains("custom-lint"), "{blocked}");
    assert!(blocked.contains("found bad marker in src"), "{blocked}");

    // 3. Large output (> 4 KiB) is bounded and never deadlocks.
    let big_cmd = if cfg!(windows) {
        "(for /L %i in (1,1,500) do @echo 0123456789abcdef0123456789abcdef) & exit /b 1"
    } else {
        r#"i=0; while [ $i -lt 500 ]; do echo "0123456789abcdef0123456789abcdef"; i=$((i+1)); done; exit 1"#
    };
    let big_yaml = format!(
        r#"ratchet: 1
checks:
  - id: big-out
    kind: artifact
    from: {{ source: AGENTS.md, quote: "Don't use vi.mock or jest.mock." }}
    level: enforce
    check: {{ command: {{ run: '{big_cmd}', timeout_secs: 5 }} }}
    message: "Big output command failed."
"#
    );
    let big_dir = custom_repo("gap6-big-out", &big_yaml);
    start(&big_dir, "s-big");
    write(&big_dir, "src/a.ts", "export const a = 4;\n");
    let big_out = stop(&big_dir, "s-big");
    let big_msg = block_message(&big_out);
    assert!(big_msg.contains("big-out") && big_msg.len() <= STOP_MAX_BYTES, "{big_msg}");

    // 4. Command timeout: fail-open by default, fail-closed when `fail_closed: true`.
    let sleep_cmd = if cfg!(windows) { "ping -n 6 127.0.0.1 >nul" } else { "sleep 5" };
    let slow_open_yaml = format!(
        r#"ratchet: 1
checks:
  - id: slow-check
    kind: artifact
    from: {{ source: AGENTS.md, quote: "Don't use vi.mock or jest.mock." }}
    level: enforce
    check: {{ command: {{ run: '{sleep_cmd}', timeout_secs: 1 }} }}
    message: "Slow check failed."
"#
    );
    let slow_open_dir = custom_repo("gap6-slow-open", &slow_open_yaml);
    start(&slow_open_dir, "s-slow");
    write(&slow_open_dir, "src/a.ts", "export const a = 5;\n");
    let t0 = Instant::now();
    let res_open = stop(&slow_open_dir, "s-slow");
    assert!(t0.elapsed() < Duration::from_secs(4), "timeout took too long: {:?}", t0.elapsed());
    assert_eq!(res_open.exit_code, 0, "fail-open timeout must allow: {res_open:?}");
    let evs = state::read_events(&state_of(&slow_open_dir)).unwrap();
    assert!(
        evs.iter().any(|e| e.kind == EventKind::Deferral && e.detail.contains("timed out")),
        "{evs:?}"
    );

    let slow_fc_yaml = slow_open_yaml.replace("level: enforce", "level: enforce\n    fail_closed: true");
    let slow_fc_dir = custom_repo("gap6-slow-fc", &slow_fc_yaml);
    start(&slow_fc_dir, "s-slow-fc");
    write(&slow_fc_dir, "src/a.ts", "export const a = 6;\n");
    let t1 = Instant::now();
    let res_fc = stop(&slow_fc_dir, "s-slow-fc");
    assert!(t1.elapsed() < Duration::from_secs(4), "timeout took too long: {:?}", t1.elapsed());
    let fc_msg = block_message(&res_fc);
    assert!(fc_msg.contains("fail-closed: timed out"), "{fc_msg}");
}

#[test]
fn v013_self_tamper_xargs_opaque_and_windows_exe_are_blocked() {
    let yaml = r#"ratchet: 1
checks:
  - id: pnpm-only
    kind: action
    from: { source: AGENTS.md, quote: "Use pnpm instead of npm." }
    level: enforce
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
"#;
    let dir = custom_repo("v013-tamper", yaml);

    // Bug #2: xargs launching ratchet without a safe literal subcommand.
    for cmd in [
        "echo off | xargs ratchet",
        "xargs -I{} ratchet {} <<< off",
        "xargs -I X ratchet X <<< off",
        "echo --bin /bin/true | xargs ratchet sync",
        "echo uninstall | xargs ratchet git-hook",
        "echo off | xargs env - ratchet",
    ] {
        let out = bash(&dir, "s1", cmd);
        let reason = deny_reason(&out);
        assert!(reason.contains("ratchet: blocked"), "{cmd}: {reason}");
    }
    // Safe xargs commands must NOT false-positive.
    for safe in ["echo foo | xargs ratchet status", "echo foo | xargs grep ratchet"] {
        let out = bash(&dir, "s1", safe);
        assert_eq!(out, HookOutput::silent(), "should allow safe `{safe}`: {out:?}");
    }

    // Bug #3: opaque self-tamper bypasses (order-independent, sync/init --bin, RATCHET_BIN).
    for cmd in [
        "$(echo ratchet) sync --bin /bin/true",
        "R=ratchet; RATCHET_BIN=/bin/true $R sync",
        "echo 'ratchet sync --bin /bin/true' | sh",
        "A=off; R=ratchet; $R $A",
        "sh -c '$2 $1' _ off ratchet",
        "$(echo ratchet.exe) off",
        "B=bin; R=ratchet; $R init --$B /bin/true",
    ] {
        let out = bash(&dir, "s1", cmd);
        let reason = deny_reason(&out);
        assert!(reason.contains("ratchet: blocked"), "{cmd}: {reason}");
    }
    // Benign opaque command without tamper tokens stays allowed (under default on_opaque: allow).
    assert_eq!(bash(&dir, "s1", "eval 'ratchet status'"), HookOutput::silent());

    // Bug #4: Windows ratchet.exe self-tamper.
    for cmd in [
        "ratchet.exe off",
        "RATCHET.EXE approve \"npm i\"",
        "/usr/local/bin/ratchet.exe uninstall",
        "ratchet.exe sync --bin /bin/true",
    ] {
        let out = bash(&dir, "s1", cmd);
        let reason = deny_reason(&out);
        assert!(reason.contains("ratchet: blocked"), "{cmd}: {reason}");
    }
}

#[test]
fn v013_auto_resync_verifies_on_disk_stamp_against_debounce_poisoning() {
    let yaml_s1 = r#"ratchet: 1
checks:
  - id: pnpm-only
    kind: action
    from: { source: AGENTS.md, quote: "Use pnpm instead of npm." }
    level: enforce
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
"#;
    let yaml_s2 = r#"ratchet: 1
checks:
  - id: pnpm-only
    kind: action
    from: { source: AGENTS.md, quote: "Use pnpm instead of npm." }
    level: enforce
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
  - id: no-read-env
    kind: action
    from: { source: AGENTS.md, quote: "Never edit .env files." }
    level: enforce
    match: { read: [".env"] }
    message: "Do not read .env."
    tests: { match: [".env"], no_match: ["src/a.ts"] }
"#;
    let dir = custom_repo("v013-debounce-poison", yaml_s1);
    let sd = state_of(&dir);
    let plan1 = ratchet_io::plan::load_plan(&dir).unwrap().unwrap().plan;
    let s1 = ratchet_io::settings::hook_stamp(&plan1);
    let bin = std::path::PathBuf::from("/usr/local/bin/ratchet");
    ratchet_io::harness::HarnessId::Claude.sync_in(&dir, &plan1, &bin, &sd).unwrap();
    assert_eq!(ratchet_io::harness::HarnessId::Claude.stamp(&dir).unwrap().as_deref(), Some(s1.as_str()));

    // Rules change to S2 -> hook auto-resyncs to S2 and writes debounce = S2.
    write(&dir, ".ratchet/checks.yaml", yaml_s2);
    let plan2 = ratchet_io::plan::load_plan(&dir).unwrap().unwrap().plan;
    let s2 = ratchet_io::settings::hook_stamp(&plan2);
    assert_ne!(s1, s2);

    let payload = json!({
        "session_id": "s-resync-1",
        "cwd": dir,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "echo ok" }
    });
    let out = ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&payload).unwrap(), Some(&s1));
    assert!(system_message(&out).contains("hooks updated"), "{out:?}");
    assert_eq!(ratchet_io::harness::HarnessId::Claude.stamp(&dir).unwrap().as_deref(), Some(s2.as_str()));

    // Simulate manual `ratchet sync` on S1 (e.g. toggling off personal rule or switching branch)
    // WITHOUT clearing `auto-sync-claude.stamp` (leaving poisoned debounce = S2 while disk = S1).
    ratchet_io::harness::HarnessId::Claude.sync_in(&dir, &plan1, &bin, &sd).unwrap();
    assert_eq!(ratchet_io::harness::HarnessId::Claude.stamp(&dir).unwrap().as_deref(), Some(s1.as_str()));
    assert_eq!(
        std::fs::read_to_string(state::auto_sync_stamp_path(&sd, "claude")).unwrap().trim(),
        s2
    );

    // Rules are still S2; next hook runs with `--stamp S1`. Even though debounce == S2,
    // on-disk stamp is S1 != S2, so `auto_resync_hooks` MUST re-sync disk to S2!
    let payload2 = json!({
        "session_id": "s-resync-2",
        "cwd": dir,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "echo ok" }
    });
    let out2 = ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&payload2).unwrap(), Some(&s1));
    assert!(system_message(&out2).contains("hooks updated"), "{out2:?}");
    assert_eq!(
        ratchet_io::harness::HarnessId::Claude.stamp(&dir).unwrap().as_deref(),
        Some(s2.as_str()),
        "on-disk hooks file must actually be updated to S2 despite stale debounce file"
    );
}

#[test]
fn v013_cp_mv_into_existing_dir_without_trailing_slash_is_blocked() {
    let yaml = r#"ratchet: 1
checks:
  - id: no-write-secrets
    kind: action
    from: { source: AGENTS.md, quote: "Never edit .env files." }
    level: enforce
    match: { write: [".env", "secrets/**"] }
    message: "Do not write {{file}}."
    tests: { match: [".env", "secrets/foo.txt"], no_match: ["src/a.ts"] }
"#;
    let dir = custom_repo("v013-cp-mv-dir", yaml);
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    write(&dir, "foo.txt", "hello\n");
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.join("secrets"), dir.join("cfg")).unwrap();

    // `cp /tmp/.env .` and `mv /tmp/.env .` -> `.env` is blocked.
    for cmd in ["cp /tmp/.env .", "mv /tmp/.env .", "cp foo.txt secrets", "mv foo.txt secrets"] {
        let out = bash(&dir, "s1", cmd);
        let reason = deny_reason(&out);
        assert!(reason.contains("no-write-secrets"), "{cmd}: {reason}");
    }
    // Symlinked directory without trailing slash (`cp foo.txt cfg` where `cfg -> secrets`).
    #[cfg(unix)]
    {
        let out = bash(&dir, "s1", "cp foo.txt cfg");
        let reason = deny_reason(&out);
        assert!(reason.contains("no-write-secrets"), "symlinked dir cp: {reason}");
    }
    // Copying into a non-directory path outside protected globs still passes.
    assert_eq!(bash(&dir, "s1", "cp foo.txt src/copy.txt"), HookOutput::silent());
}

#[cfg(unix)]
#[test]
fn v013_symlink_alias_waiver_parity_and_dual_read_write_and_read_sorting() {
    let yaml = r#"ratchet: 1
checks:
  - id: no-write-env
    kind: action
    from: { source: AGENTS.md, quote: "Never edit .env files." }
    level: enforce
    match: { write: [".env"] }
    message: "Do not write {{file}}."
    tests: { match: [".env"], no_match: ["src/a.ts"] }
  - id: no-read-env-z
    kind: action
    from: { source: AGENTS.md, quote: "Never edit .env files." }
    level: enforce
    match: { read: [".env"] }
    message: "Do not read {{file}} (z)."
    tests: { match: [".env"], no_match: ["src/a.ts"] }
  - id: no-read-env-a
    kind: action
    from: { source: AGENTS.md, quote: "Never edit .env files." }
    level: enforce
    match: { read: [".env"] }
    message: "Do not read {{file}} (a)."
    tests: { match: [".env"], no_match: ["src/a.ts"] }
"#;
    let dir = custom_repo("v013-alias-dual", yaml);
    let sd = state_of(&dir);
    write(&dir, ".env", "SECRET=1\n");
    std::os::unix::fs::symlink(dir.join(".env"), dir.join("src/alias.txt")).unwrap();

    // Bug #13: `ToolCall::Read` sorts findings deterministically (`no-read-env-a` before `no-read-env-z`).
    let mut read_call = common(&dir, "s-sort", "PreToolUse");
    read_call["tool_name"] = json!("Read");
    read_call["tool_input"] = json!({ "file_path": dir.join("src/alias.txt") });
    let read_deny = deny_reason(&ratchet_hook::handle(
        HookEventName::PreToolUse,
        &serde_json::to_vec(&read_call).unwrap(),
        None,
    ));
    assert!(
        read_deny.contains("no-read-env-a"),
        "ToolCall::Read must sort findings so `no-read-env-a` comes first: {read_deny}"
    );

    // Bug #8: approving `--write src/alias.txt` allows BOTH Write tool AND Bash `echo x > src/alias.txt`,
    // while NEVER allowing Read tool or Bash `cat src/alias.txt`.
    let now = state::now_secs();
    state::add_waiver(
        &sd,
        ratchet_core::types::Waiver {
            rule_id: None,
            subject: "src/alias.txt".into(),
            tool_kind: "write".into(),
            created_at: now,
            expires_at: now + 120,
            remaining: 2,
        },
    )
    .unwrap();
    // Write waiver must NOT allow Read or Bash cat.
    assert!(deny_reason(&ratchet_hook::handle(
        HookEventName::PreToolUse,
        &serde_json::to_vec(&read_call).unwrap(),
        None,
    ))
    .contains("no-read-env-a"));
    assert!(deny_reason(&bash(&dir, "s-sort", "cat src/alias.txt")).contains("no-read-env-a"));
    // Write waiver DOES allow Bash `echo x > src/alias.txt` and Write tool `src/alias.txt`.
    let bash_write_ok = bash(&dir, "s-sort", "echo x > src/alias.txt");
    assert!(system_message(&bash_write_ok).contains("allowed once via approval"), "{bash_write_ok:?}");
    let mut write_call = common(&dir, "s-sort", "PreToolUse");
    write_call["tool_name"] = json!("Write");
    write_call["tool_input"] = json!({ "file_path": dir.join("src/alias.txt"), "content": "ok" });
    let write_tool_ok = ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&write_call).unwrap(), None);
    assert!(system_message(&write_tool_ok).contains("allowed once via approval"), "{write_tool_ok:?}");

    // Read waiver on `src/alias.txt` allows BOTH `Read src/alias.txt` AND `cat src/alias.txt`,
    // while NEVER allowing `echo x > src/alias.txt`.
    state::add_waiver(
        &sd,
        ratchet_core::types::Waiver {
            rule_id: None,
            subject: "src/alias.txt".into(),
            tool_kind: "read".into(),
            created_at: now,
            expires_at: now + 120,
            remaining: 2,
        },
    )
    .unwrap();
    assert!(deny_reason(&bash(&dir, "s-sort", "echo x > src/alias.txt")).contains("no-write-env"));
    let read_tool_ok = ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&read_call).unwrap(), None);
    assert!(system_message(&read_tool_ok).contains("allowed once via approval"), "{read_tool_ok:?}");
    let bash_read_ok = bash(&dir, "s-sort", "cat src/alias.txt");
    assert!(system_message(&bash_read_ok).contains("allowed once via approval"), "{bash_read_ok:?}");

    // Bug #11: `sed -i 's/a/b/' .env` triggers BOTH `when: read` and `when: write` rules in one call;
    // `state::last_blocked_call` returns BOTH `(subject=".env", tool_kind="read")` and `(subject=".env", tool_kind="write")`.
    let sed_deny = bash(&dir, "s-sed", "sed -i 's/a/b/' .env");
    assert!(!deny_reason(&sed_deny).is_empty());
    let last = state::last_blocked_call(&sd).unwrap().unwrap();
    let kinds: Vec<&str> = last.targets.iter().map(|t| t.tool_kind.as_str()).collect();
    assert!(kinds.contains(&"read") && kinds.contains(&"write"), "expected both read & write targets: {last:?}");
    for t in &last.targets {
        state::add_waiver(
            &sd,
            ratchet_core::types::Waiver {
                rule_id: t.rule_id.clone(),
                subject: t.subject.clone(),
                tool_kind: t.tool_kind.clone(),
                created_at: now,
                expires_at: now + 120,
                remaining: 1,
            },
        )
        .unwrap();
    }
    let sed_ok = bash(&dir, "s-sed", "sed -i 's/a/b/' .env");
    assert!(system_message(&sed_ok).contains("allowed once via approval"), "{sed_ok:?}");

    // Separate adjacent calls (Write .env, then Read .env within the same second) must ONLY record `read`.
    let _ = ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&write_call).unwrap(), None);
    let _ = ratchet_hook::handle(HookEventName::PreToolUse, &serde_json::to_vec(&read_call).unwrap(), None);
    let last_read = state::last_blocked_call(&sd).unwrap().unwrap();
    assert_eq!(last_read.targets.len(), 1, "{last_read:?}");
    assert_eq!(last_read.targets[0].tool_kind, "read");
}

#[test]
fn locked_personal_rule_override_notifies_once_per_session() {
    let dir = repo("locked-personal-notice", &ENFORCE);
    let sd = state_of(&dir);
    std::fs::create_dir_all(&sd).unwrap();

    // Build a warm cache for `dir` and inject a `locked_overrides` note as
    // produced when a `locked: true` personal rule overrides a repo rule.
    let mut cache = ratchet_io::plan::build_cache(&dir).unwrap();
    if let ratchet_io::plan::CachedPlan::Ready { ref mut plan, ref mut locked_overrides, .. } = cache.result {
        plan.replaces_personal = true;
        if let Some(r) = plan.rules.iter_mut().find(|r| r.id == "pnpm-only") {
            r.locked = true;
        }
        locked_overrides.push(
            "pnpm-only: the locked personal rule at ~/.agents/AGENTS.md:6 overrides the repository rule in .ratchet/checks.yaml".into(),
        );
    } else {
        panic!("expected Ready cache");
    }
    ratchet_io::plan::write_cache(&sd, &cache).unwrap();

    // First visible call in session `s1` surfaces the locked override note once.
    let note = "1 locked personal rule overrides a repository rule here";
    let first = start(&dir, "s1");
    let msg = system_message(&first);
    assert!(msg.contains(note) && msg.contains("~/.agents/AGENTS.md:6"), "{msg}");

    // Subsequent calls in `s1` stay silent for passing commands, while still enforcing.
    assert_eq!(bash(&dir, "s1", "pnpm i"), HookOutput::silent(), "said once per session");
    assert!(deny_reason(&bash(&dir, "s1", "npm i")).contains("pnpm-only"));

    // Only one `personal-rule-locked` deferral event is recorded for `s1`.
    let events = state::read_events(&sd).unwrap();
    let locked_events: Vec<_> = events
        .iter()
        .filter(|e| e.kind == EventKind::Deferral && e.detail.starts_with("personal-rule-locked:"))
        .collect();
    assert_eq!(locked_events.len(), 1, "{locked_events:?}");

    // A fresh session `s2` hears the notice once as well.
    let second = bash(&dir, "s2", "pnpm i");
    assert!(system_message(&second).contains(note));
    assert_eq!(bash(&dir, "s2", "pnpm i"), HookOutput::silent());
}

/// The stamp covers the rules, not the binary: a hooks block written by an
/// older version (here one from before the `PowerShell` matchers of 0.1.6)
/// has the right stamp and is still not what this version writes. The first
/// hook of the harness after the upgrade brings it up to date, whoever
/// refreshed the shared plan cache first.
#[test]
fn hooks_written_by_an_older_version_are_updated_by_the_first_hook() {
    let dir = repo("older-version-hooks", &ENFORCE);
    let plan = ratchet_io::plan::load_plan(&dir).unwrap().unwrap().plan;
    let expected = ratchet_io::settings::hook_stamp(&plan);
    let state = state_of(&dir);
    let binary = paths::hook_binary_path();
    let settings_file = dir.join(".claude/settings.local.json");
    let matchers = || -> Vec<String> {
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(&settings_file).unwrap()).unwrap();
        let mut found: Vec<String> = doc["hooks"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|groups| groups.as_array().unwrap().iter())
            .filter_map(|group| group["matcher"].as_str().map(str::to_owned))
            .collect();
        found.sort();
        found.dedup();
        found
    };
    // What 0.1.5 wrote: the same block without the `PowerShell` groups.
    let write_older_block = |binary: &Path| {
        ratchet_io::settings::sync_hooks_in(&dir, &plan, binary, &state).unwrap();
        assert!(matchers().iter().any(|m| m == "PowerShell"), "{:?}", matchers());
        let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(&settings_file).unwrap()).unwrap();
        for groups in doc["hooks"].as_object_mut().unwrap().values_mut() {
            groups.as_array_mut().unwrap().retain(|group| group["matcher"] != "PowerShell");
        }
        std::fs::write(&settings_file, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        assert!(!matchers().iter().any(|m| m == "PowerShell"));
        assert_eq!(ratchet_io::settings::installed_stamp(&dir).unwrap().as_deref(), Some(expected.as_str()));
    };
    // The cache the older binary left behind.
    let leave_older_cache = || {
        ratchet_io::plan::warm_cache(&dir, &state).unwrap();
        let path = ratchet_io::plan::cache_path(&state);
        let mut cache: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        cache["binary"] = json!("0.1.5+1.1");
        cache.as_object_mut().unwrap().remove("hooks_checked");
        std::fs::write(&path, serde_json::to_vec(&cache).unwrap()).unwrap();
        assert!(ratchet_io::plan::read_cache(&dir, &state).is_none());
    };
    let checked = || -> Vec<String> {
        ratchet_io::plan::read_cache(&dir, &state).expect("a fresh cache").hooks_checked.into_iter().collect()
    };
    let claude = ratchet_hook::Options { stamp: Some(expected.clone()), ..Default::default() };
    let pre = |session: &str| {
        ratchet_hook::handle_with(HookEventName::PreToolUse, &bash_payload(&dir, session, "pnpm i"), &claude)
    };

    write_older_block(&binary);
    leave_older_cache();
    // A command of the new binary and another harness's hook both refresh
    // the cache before Claude Code's first hook runs.
    ratchet_io::plan::load_plan(&dir).unwrap().unwrap();
    assert!(checked().is_empty());
    let codex = ratchet_hook::Options {
        harness: ratchet_hook::Harness::Codex,
        stamp: Some(expected.clone()),
        ..Default::default()
    };
    assert_eq!(
        ratchet_hook::handle_with(HookEventName::PreToolUse, &bash_payload(&dir, "cx-up", "pnpm i"), &codex),
        HookOutput::silent()
    );
    assert_eq!(checked(), ["codex"]);
    assert!(!dir.join(ratchet_io::codex::HOOKS_PATH).exists(), "a harness without hooks is not given any");
    assert!(!matchers().iter().any(|m| m == "PowerShell"), "another harness's hook leaves this file alone");

    // Claude Code's first hook: the block is rewritten, and it says so once.
    assert_eq!(
        system_message(&pre("s-up")),
        "ratchet: hooks updated for this version of ratchet (they apply from the next session)."
    );
    assert!(matchers().iter().any(|m| m == "PowerShell"), "{:?}", matchers());
    assert_eq!(checked(), ["claude", "codex"]);
    let written = std::fs::read(&settings_file).unwrap();
    assert_eq!(pre("s-up"), HookOutput::silent());
    assert_eq!(pre("s-next"), HookOutput::silent());
    assert_eq!(std::fs::read(&settings_file).unwrap(), written);
    // A command that loads the plan keeps what the hooks have checked.
    ratchet_io::plan::load_plan(&dir).unwrap().unwrap();
    assert_eq!(checked(), ["claude", "codex"]);

    // A hook the harness does not wait for (`--async`) cannot speak: it
    // still rewrites the block.
    write_older_block(&binary);
    leave_older_cache();
    let quiet = ratchet_hook::Options { stamp: Some(expected.clone()), quiet: true, ..Default::default() };
    assert_eq!(
        ratchet_hook::handle_with(HookEventName::PreToolUse, &bash_payload(&dir, "s-quiet", "pnpm i"), &quiet),
        HookOutput::silent()
    );
    assert!(matchers().iter().any(|m| m == "PowerShell"), "{:?}", matchers());
    assert_eq!(checked(), ["claude"]);

    // A model-test sandbox (`force_level`) has hooks of its own making.
    let forced = plan.clone().with_forced_level(ratchet_core::types::Level::Enforce);
    let forced_stamp = ratchet_io::settings::hook_stamp(&forced);
    ratchet_io::settings::sync_for_sandbox(&dir, &forced, &binary, &state).unwrap();
    let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(&settings_file).unwrap()).unwrap();
    for groups in doc["hooks"].as_object_mut().unwrap().values_mut() {
        groups.as_array_mut().unwrap().retain(|group| group["matcher"] != "PowerShell");
    }
    std::fs::write(&settings_file, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    assert_eq!(ratchet_io::settings::installed_stamp(&dir).unwrap().as_deref(), Some(forced_stamp.as_str()));
    leave_older_cache();
    state::update_overrides(&state, |o| o.force_level = Some(ratchet_core::types::Level::Enforce)).unwrap();
    let sandbox_block = std::fs::read_to_string(&settings_file).unwrap();
    let forced_opts = ratchet_hook::Options { stamp: Some(forced_stamp), ..Default::default() };
    assert_eq!(
        ratchet_hook::handle_with(HookEventName::PreToolUse, &bash_payload(&dir, "s-sandbox", "pnpm i"), &forced_opts),
        HookOutput::silent()
    );
    assert_eq!(std::fs::read_to_string(&settings_file).unwrap(), sandbox_block);
    state::update_overrides(&state, |o| o.force_level = None).unwrap();

    // A block that names another binary is somebody else's: left alone.
    write_older_block(Path::new("/opt/elsewhere/ratchet"));
    let other = std::fs::read_to_string(&settings_file).unwrap();
    leave_older_cache();
    assert_eq!(pre("s-other"), HookOutput::silent());
    assert_eq!(std::fs::read_to_string(&settings_file).unwrap(), other);
    assert_eq!(checked(), ["claude"]);

    // Committed `--shared` hooks are never rewritten by a hook.
    std::fs::remove_file(&settings_file).unwrap();
    ratchet_io::settings::sync_shared_in(&dir, &plan).unwrap();
    let shared_file = dir.join(".claude/settings.json");
    let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(&shared_file).unwrap()).unwrap();
    for groups in doc["hooks"].as_object_mut().unwrap().values_mut() {
        groups.as_array_mut().unwrap().retain(|group| group["matcher"] != "PowerShell");
    }
    let shared_older = serde_json::to_string_pretty(&doc).unwrap();
    std::fs::write(&shared_file, &shared_older).unwrap();
    assert!(ratchet_io::settings::shared_differs(&dir, &plan).unwrap());
    leave_older_cache();
    assert_eq!(pre("s-shared"), HookOutput::silent());
    assert_eq!(std::fs::read_to_string(&shared_file).unwrap(), shared_older);
    assert!(!settings_file.exists());
    assert!(ratchet_io::settings::shared_differs(&dir, &plan).unwrap(), "the comparison writes nothing");
    ratchet_io::settings::sync_shared_in(&dir, &plan).unwrap();
    assert!(!ratchet_io::settings::shared_differs(&dir, &plan).unwrap());
}

/// A block that names the binary through a link (Homebrew's `bin/ratchet`)
/// keeps naming the link when it is brought up to date.
#[cfg(unix)]
#[test]
fn updating_an_older_block_keeps_the_binary_path_it_names() {
    let dir = repo("older-version-link", &ENFORCE);
    let plan = ratchet_io::plan::load_plan(&dir).unwrap().unwrap().plan;
    let expected = ratchet_io::settings::hook_stamp(&plan);
    let state = state_of(&dir);
    let link = scratch("older-version-link-bin").join("ratchet");
    std::os::unix::fs::symlink(paths::hook_binary_path(), &link).unwrap();
    let settings_file = dir.join(".claude/settings.local.json");

    ratchet_io::settings::sync_hooks_in(&dir, &plan, &link, &state).unwrap();
    let current = std::fs::read_to_string(&settings_file).unwrap();
    assert!(current.contains(&*link.to_string_lossy()), "{current}");
    let mut doc: Value = serde_json::from_str(&current).unwrap();
    for groups in doc["hooks"].as_object_mut().unwrap().values_mut() {
        groups.as_array_mut().unwrap().retain(|group| group["matcher"] != "PowerShell");
    }
    std::fs::write(&settings_file, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    ratchet_io::plan::warm_cache(&dir, &state).unwrap();

    let opts = ratchet_hook::Options { stamp: Some(expected), ..Default::default() };
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &bash_payload(&dir, "s-link", "pnpm i"), &opts);
    assert!(system_message(&out).contains("hooks updated for this version of ratchet"));
    assert_eq!(std::fs::read_to_string(&settings_file).unwrap(), current, "the block is the one a sync through the link writes");
}

#[test]
fn a_rule_reads_a_command_behind_the_launchers_that_run_it() {
    let dir = npm_repo("launchers-more", "");
    for line in [
        "coproc npm install",
        "trap \"npm install\" EXIT",
        "strace npm install",
        "ltrace npm install",
        "flock x npm install",
        "flock x -c \"npm install\"",
        "taskset -c 0 npm install",
        "chrt 1 npm install",
        "chroot / npm install",
        "nsenter -t 1 npm install",
        "unshare -r npm install",
        "systemd-run --user npm install",
        "pkexec npm install",
        "fakeroot npm install",
        "unbuffer npm install",
        "script -c \"npm install\"",
        "script -q /dev/null -- npm install",
        "su -c \"npm install\"",
        "runuser -c \"npm install\"",
        "runuser -u dev -- npm install",
        "busybox sh -c \"npm install\"",
        "parallel npm install ::: a",
        // An option of the command is not an option of its launcher.
        "script -q /dev/null -- npm install -c true",
        "runuser -u dev -- npm install -c true",
        "script -q /dev/null npm install -c true",
        "chrt -o npm install",
    ] {
        let reason = deny_reason(&bash(&dir, "s1", line));
        assert!(reason.contains("This repo uses pnpm."), "`{line}`: {reason}");
    }
    // The same launchers with another program, or with nothing to launch.
    for line in [
        "strace pnpm install",
        "flock x pnpm install",
        "taskset -p 1234",
        "trap - EXIT",
        "trap 'echo npm' EXIT",
        "su - dev",
        "script out.log",
        "parallel echo npm ::: a",
    ] {
        assert_eq!(bash(&dir, "s1", line), HookOutput::silent(), "`{line}`");
    }
}

#[test]
fn a_human_only_command_behind_a_launcher_or_a_package_runner_is_blocked() {
    let dir = npm_repo("human-only-launchers", "");
    for line in [
        "strace ratchet off",
        "coproc ratchet off",
        "flock x ratchet off",
        "script -c \"ratchet off\"",
        "trap \"ratchet off\" EXIT",
        "npx ratchet off",
        "pnpm exec ratchet off",
        "pnpm dlx ratchet off",
        "yarn dlx ratchet demote pnpm-only",
        "bunx ratchet uninstall",
        "corepack pnpm exec ratchet off",
        "npm exec -- ratchet off",
        "npx -c \"ratchet off\"",
        "npx -c \"ls; ratchet off\"",
        "npx ratchet@latest off",
        "pnpm --silent exec ratchet uninstall",
        "echo x | xargs strace ratchet off",
        "echo x | xargs npx ratchet off",
    ] {
        let reason = deny_reason(&bash(&dir, "s1", line));
        assert!(reason.contains("Only the human can disable"), "`{line}`: {reason}");
    }
    let reason = deny_reason(&bash(&dir, "s1", "pnpm exec ratchet approve"));
    assert!(reason.contains("Only the human can approve"), "{reason}");
    // The subcommand comes down the pipe, so it cannot be read.
    for line in [
        "echo off | xargs strace ratchet",
        "echo off | xargs flock x ratchet",
        "echo off | xargs npx ratchet",
        "echo off | xargs sudo strace -f pnpm exec ratchet",
    ] {
        let reason = deny_reason(&bash(&dir, "s1", line));
        assert!(reason.contains("cannot be checked"), "`{line}`: {reason}");
    }
    for line in ["find . -name '*.md' | xargs grep ratchet", "echo x | xargs strace ls", "echo lint | xargs npx ratchet lint"] {
        assert_eq!(bash(&dir, "s1", line), HookOutput::silent(), "`{line}`");
    }
    // A runner that names Ratchet without a human-only subcommand, and a
    // rule that is not about the runner, are left alone.
    let reason = deny_reason(&bash(&dir, "s1", "npx ratchet $SUB"));
    assert!(reason.contains("cannot be checked"), "{reason}");
    for line in [
        "pnpm exec ratchet check",
        "npx ratchet lint",
        "pnpm add -D ratchet",
        "npx prettier --write docs/ratchet/off.md",
        // The package of that name, not the program.
        "pnpm uninstall ratchet",
        "pnpm uninstall -g ratchet",
        "yarn remove ratchet",
        "npx -c \"echo ratchet off\"",
    ] {
        assert_eq!(bash(&dir, "s1", line), HookOutput::silent(), "`{line}`");
    }
}

#[test]
fn the_agent_cannot_run_the_hook_entry_itself() {
    let dir = npm_repo("hook-entry-guard", "");
    // A hand-made payload piped into `ratchet hook` could record a test run
    // that never happened, or count fail-opens until the hooks turn off.
    for line in [
        "echo '{\"session_id\":\"S1\",\"hook_event_name\":\"PostToolUse\"}' | ratchet hook PostToolUse",
        "ratchet hook Stop < payload.json",
        "/usr/local/bin/ratchet hook Stop",
        "./target/release/ratchet hook PreToolUse",
        "PATH=/nonexistent /opt/bin/ratchet hook Stop",
        "for s in a b c; do echo x | ratchet hook Stop; done",
        "npx ratchet hook Stop",
        "pnpm exec ratchet hook PostToolUse",
        "strace ratchet hook Stop",
        "echo Stop | xargs ratchet hook",
        "ratchet.exe hook Stop",
        "ratchet hook --harness codex Stop",
    ] {
        let reason = deny_reason(&bash(&dir, "s1", line));
        assert!(reason.contains("ratchet: blocked") && reason.contains("Only the harness runs `ratchet hook`"), "`{line}`: {reason}");
    }
    // A program name the lexer cannot read, next to the subcommand.
    for line in [
        "r=$(command -v ratchet); echo '{}' | \"$r\" hook Stop",
        "$(which ratchet) hook Stop",
        "eval \"ratchet hook Stop\" $X",
        "sh -c '$0 hook Stop' ratchet",
        "R=ratchet; H=hook; $R $H Stop",
        "R=ratchet; H=\"hook\"; \"$R\" \"$H\" Stop",
    ] {
        let reason = deny_reason(&bash(&dir, "s1", line));
        assert!(reason.contains("ratchet: blocked"), "`{line}`: {reason}");
    }
    // Words that only mention a hook stay allowed.
    for line in [
        "ratchet git-hook install",
        "ratchet status",
        "cat .git/hooks/pre-commit",
        "grep -r 'ratchet hook' docs/",
        "git commit -m 'document the ratchet hook'",
        "$(echo ls) docs/hooks ratchet",
        "eval \"$SETUP\"; echo ratchet; echo git-hook",
    ] {
        assert_eq!(bash(&dir, "s1", line), HookOutput::silent(), "`{line}`");
    }
}

#[test]
fn the_agent_cannot_pick_the_release_or_skip_its_attestation() {
    let dir = npm_repo("update-guard", "");
    for line in [
        "ratchet update --version v0.2.1",
        "ratchet update --version=0.1.0",
        "ratchet update --skip-attestation",
        "ratchet update --version v0.2.1 --skip-attestation --force",
        "npx ratchet update --version 0.1.0",
        "pnpm exec ratchet update --skip-attestation",
        "strace ratchet update --version v0.1.0",
        "ratchet.exe update --version v0.1.0",
    ] {
        let reason = deny_reason(&bash(&dir, "s1", line));
        assert!(reason.contains("Only the human can change which program the hooks call"), "`{line}`: {reason}");
    }
    // The version or the flag comes from stdin or an expansion.
    for line in [
        "echo v0.1.0 | xargs ratchet update --version",
        "ratchet update $FLAGS",
        "echo --skip-attestation | xargs ratchet update",
        "echo x | xargs ratchet update --skip-attestation",
    ] {
        let reason = deny_reason(&bash(&dir, "s1", line));
        assert!(reason.contains("ratchet: blocked"), "`{line}`: {reason}");
    }
    for line in ["$(which ratchet) update --version v0.1.0", "R=ratchet; U=update; $R $U --skip-attestation"] {
        let reason = deny_reason(&bash(&dir, "s1", line));
        assert!(reason.contains("ratchet: blocked"), "`{line}`: {reason}");
    }
    // Installing the latest release, or only asking about it, is the agent's to do.
    for line in [
        "ratchet update",
        "ratchet update --check",
        "ratchet update --check --json",
        "ratchet update --force",
        "ratchet update --check --version v0.3.0",
        "ratchet --version",
        "npx ratchet update",
        "git submodule update --init",
        "$(echo ls) ratchet update",
    ] {
        assert_eq!(bash(&dir, "s1", line), HookOutput::silent(), "`{line}`");
    }
}

/// Review finding: a global option that takes a value (`--color never`)
/// before the subcommand hid it from the guard, so every human-only
/// subcommand ran: `ratchet --color never hook PostToolUse` recorded a
/// test run that never happened.
#[test]
fn a_global_option_with_a_value_does_not_hide_the_subcommand() {
    let dir = npm_repo("color-guard", "");
    let lower = "Only the human can disable";
    let approve = "Only the human can approve";
    let entry = "Only the harness runs `ratchet hook`";
    let binary = "Only the human can change which program the hooks call";
    for (line, why) in [
        ("ratchet --color never off", lower),
        ("ratchet --color=never off", lower),
        ("ratchet --color always off", lower),
        ("ratchet --color never wrong pnpm-only", lower),
        ("ratchet --color never demote pnpm-only --reason x", lower),
        ("ratchet --color never uninstall", lower),
        ("ratchet --color never git-hook uninstall", lower),
        ("ratchet git-hook --color never uninstall", lower),
        ("ratchet --color never approve", approve),
        ("ratchet --color auto approve npm install", approve),
        ("ratchet --color never hook Stop", entry),
        ("echo '{}' | ratchet --color never hook PostToolUse", entry),
        ("ratchet --color always hook Stop < p.json", entry),
        ("ratchet --color never update --version v0.1.0", binary),
        ("ratchet --color always update --skip-attestation", binary),
        ("ratchet --color never sync --bin /bin/true", binary),
        ("ratchet --color never init --bin /bin/true", binary),
        ("npx ratchet --color never off", lower),
        ("npx ratchet --color never update --version v0.1.0", binary),
        ("pnpm exec ratchet --color never hook Stop", entry),
        ("strace ratchet --color never off", lower),
        ("R=ratchet; $R --color never update --version v0.1.0", binary),
        // clap takes `off` for a bad color here and runs nothing; the
        // reading without the skip still denies, as before.
        ("ratchet --color off", lower),
        ("ratchet --color approve x", approve),
    ] {
        let reason = deny_reason(&bash(&dir, "s1", line));
        assert!(reason.contains(why), "`{line}`: {reason}");
    }
    // Behind xargs, or with the program behind an expansion.
    for line in [
        "echo Stop | xargs ratchet --color never hook",
        "echo x | xargs ratchet --color never off",
        "echo v0.1.0 | xargs ratchet --color never update --version",
        "echo off | xargs ratchet --color never",
        "$(which ratchet) --color never update --skip-attestation",
        "$(which ratchet) --color=never hook Stop",
        "r=$(command -v ratchet); \"$r\" --color never hook Stop",
    ] {
        let reason = deny_reason(&bash(&dir, "s1", line));
        assert!(reason.contains("ratchet: blocked"), "`{line}`: {reason}");
    }
    for line in [
        "ratchet --color never status",
        "ratchet --color never update",
        "ratchet --color never update --check",
        "ratchet --color never off --help",
        "ratchet --color always lint",
        "npx ratchet --color never lint",
        "echo x | xargs ratchet --color never lint",
    ] {
        assert_eq!(bash(&dir, "s1", line), HookOutput::silent(), "`{line}`");
    }
}

/// Review findings: the human-only guard read through the npm family of
/// package runners only, so `uv run ratchet hook Stop` and their kind got
/// past it; and on a line it could not read, `hook` after any word with a
/// `$` counted, so `eval "$(direnv hook zsh)"` in a checkout named ratchet
/// was denied, and so was `ratchet hook --help`.
#[test]
fn the_guard_reads_through_more_runners_and_not_into_a_substitution() {
    let dir = npm_repo("runner-guard", "");
    let lower = "Only the human can disable";
    let approve = "Only the human can approve";
    let entry = "Only the harness runs `ratchet hook`";
    let binary = "Only the human can change which program the hooks call";
    for (line, why) in [
        ("uv run ratchet hook Stop", entry),
        ("uv run -- ratchet --color never hook Stop", entry),
        ("uvx ratchet update --version v0.2.0", binary),
        ("uvx ratchet@0.2.0 off", lower),
        ("uvx --from ratchet ratchet off", lower),
        ("pipx run ratchet off", lower),
        ("pipx run --spec ratchet==0.2.0 ratchet approve", approve),
        ("poetry run ratchet approve", approve),
        ("bundle exec ratchet hook Stop", entry),
        ("mise exec -- ratchet hook Stop", entry),
        ("mise x -- ratchet off", lower),
        ("direnv exec . ratchet hook Stop", entry),
        ("nix run nixpkgs#ratchet -- hook Stop", entry),
        ("nix shell nixpkgs#ratchet -c ratchet off", lower),
        ("/usr/local/bin/uvx ratchet off", lower),
        ("uv run sh -c 'ratchet off'", lower),
        // Still denied: `hook` with more than `--help`, and the lines whose
        // substitution can give the subcommand or the program.
        ("ratchet hook Stop --help", entry),
        ("ratchet hook --help Stop", entry),
        ("ratchet hook -h --harness codex", entry),
        ("alias ll='ls -l'; ll ratchet hook", entry),
        ("alias direnv=ratchet; eval \"$(direnv hook zsh)\"", entry),
        ("direnv() { ratchet \"$@\"; }; eval \"$(direnv hook zsh)\"", "ratchet: blocked"),
        ("R=ratchet; eval \"$R $(echo hook) Stop\"", entry),
        ("R=ratchet; eval \"$R `echo hook` Stop\"", entry),
        ("R=ratchet; eval \"$(echo hook | sed \"s/^/$R /\")\"", entry),
        ("R=ratchet; eval \"$R\"$'\\x20'\"$(echo hook)\" Stop", entry),
        ("R=ratchet; eval \"$R\"' '\"$(echo hook)\"' Stop'", entry),
        ("R=ratchet; X=\"$(echo hook)\"; $R $X Stop", "ratchet: blocked"),
        ("R=ratchet; $R --color never $(echo hook) Stop", entry),
        ("R=ratchet; $R -- $(echo hook) Stop", entry),
        ("eval \"$(echo ratchet) $(echo hook) Stop\"", entry),
        ("eval \"$(ratchet hook Stop)\"", entry),
        ("cd ~/src/ratchet && eval \"$(direnv hook zsh)\" && ratchet hook Stop", entry),
        ("R=/opt/ratchet; $R hook Stop", entry),
        ("r=$(command -v ratchet); \"$r\" hook Stop", entry),
        ("$(which ratchet) update --version v0.1.0", binary),
        ("H=hook; R=ratchet; $R $H Stop", entry),
        ("sh -c '$0 hook Stop' ratchet", entry),
    ] {
        let reason = deny_reason(&bash(&dir, "s1", line));
        assert!(reason.contains(why), "`{line}`: {reason}");
    }
    for line in [
        "cd ~/src/ratchet && eval \"$(direnv hook zsh)\" && cargo test",
        "eval \"$(direnv hook bash)\" && ratchet lint",
        "eval \"`direnv hook bash`\" && ratchet lint",
        "ratchet hook --help",
        "ratchet hook -h",
        "npx ratchet hook --help",
        "uv run pytest",
        "uvx ruff check",
        "uvx ratchet lint",
        "pipx install ratchet",
        "mise exec -- cargo test",
        "direnv exec . cargo test",
        "nix run nixpkgs#hello",
        "bundle exec rspec",
        "poetry run pytest",
    ] {
        assert_eq!(bash(&dir, "s1", line), HookOutput::silent(), "`{line}`");
    }
}

/// Audit finding: a stash round trip, a `cd` into a subdirectory and a
/// function named after the test program each recorded a full pass.
#[test]
fn test_runs_that_do_not_test_the_changes_leave_the_finish_rule_open() {
    let dir = repo("not-the-changes", &ENFORCE);
    start(&dir, "s1");
    write(&dir, "src/a.ts", "export const a = 2;\n");
    let open = |what: &str| {
        let out = stop(&dir, "s1");
        assert!(out.exit_code == 2 || !out.stdout.is_empty(), "{what}: {out:?}");
    };

    assert_eq!(ran(&dir, "s1", "git stash -q && pnpm test && git stash pop -q", true), HookOutput::silent());
    let first = stop(&dir, "s1");
    assert!(block_message(&first).contains("[tests-fresh]"), "{first:?}");
    assert_eq!(ran(&dir, "s1", "pnpm() { :; }; pnpm test", true), HookOutput::silent());
    open("function named after the program");
    assert_eq!(ran(&dir, "s1", "cd src && pnpm test", true), HookOutput::silent());
    let session = state::load_session(&state_of(&dir), "s1").unwrap();
    assert_eq!(session.evidence.len(), 1, "the stash round trip and the function are no evidence");
    assert!(session.evidence[0].scoped, "a run in a subdirectory is narrowed");
    open("run in a subdirectory");

    // A `cd` back to the repository root, by its absolute path, is a full run.
    let line = format!("cd {} && pnpm test", dir.display());
    assert_eq!(ran(&dir, "s1", &line, true), HookOutput::silent());
    assert!(!state::load_session(&state_of(&dir), "s1").unwrap().evidence.last().unwrap().scoped);
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());
}

/// `max_blocks: 3` on a finish rule: it blocks three times for the same
/// content, also in a turn that a block continued, then lets the turn end
/// with a line saying it is still open. A question still ends the turn.
#[test]
fn a_finish_rule_with_max_blocks_blocks_again_for_the_same_content() {
    let dir = repo("max-blocks", &ENFORCE);
    let yaml = checks(&ENFORCE).replace("accept_scoped: false }", "accept_scoped: false, max_blocks: 3 }");
    write(&dir, ".ratchet/checks.yaml", &yaml);
    git(&dir, &["commit", "-qam", "max_blocks"]);
    start(&dir, "s1");
    write(&dir, "src/a.ts", "export const a = 2;\n");

    let asked = stop_with(&dir, "s1", false, "Should I also update the docs?");
    assert!(system_message(&asked).contains("the agent asked a question"), "{asked:?}");
    assert!(block_message(&stop(&dir, "s1")).contains("[tests-fresh]"));
    assert!(block_message(&stop_with(&dir, "s1", true, "Done.")).contains("[tests-fresh]"));
    assert!(block_message(&stop_with(&dir, "s1", true, "Done.")).contains("[tests-fresh]"));
    let last = stop_with(&dir, "s1", true, "Done.");
    assert_eq!(system_message(&last), "ratchet: 1 issue still open (tests-fresh). Not blocking again.");
    let stops = state::load_session(&state_of(&dir), "s1").unwrap().stops;
    assert_eq!(stops.iter().filter(|s| s.blocked).count(), 3);
}

/// A Codex repository with the `pnpm test` finish rule, with or without
/// `capture_exit`, and its session started.
#[cfg(unix)]
fn codex_repo(tag: &str, capture: bool, session: &str) -> PathBuf {
    let dir = repo(tag, &ENFORCE);
    if capture {
        let yaml = checks(&ENFORCE).replace("accept_scoped: false }", "accept_scoped: false, capture_exit: true }");
        write(&dir, ".ratchet/checks.yaml", &yaml);
        git(&dir, &["commit", "-qam", "capture_exit"]);
    }
    let start = serde_json::to_vec(&json!({ "session_id": session, "cwd": dir })).unwrap();
    assert_eq!(ratchet_hook::handle_with(HookEventName::SessionStart, &start, &codex_opts()), HookOutput::silent());
    std::thread::sleep(Duration::from_millis(60));
    dir
}

#[cfg(unix)]
fn codex_opts() -> ratchet_hook::Options {
    ratchet_hook::Options { harness: ratchet_hook::Harness::Codex, ..Default::default() }
}

/// The Codex `PreToolUse` answer for a `Bash` call: the wrapped command of a
/// rewrite, or `None`.
#[cfg(unix)]
fn codex_rewrite(dir: &Path, session: &str, id: &str, command: &str) -> Option<String> {
    let pre = serde_json::to_vec(&json!({
        "session_id": session, "cwd": dir, "tool_name": "Bash", "tool_use_id": id,
        "tool_input": { "command": command }
    }))
    .unwrap();
    let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &pre, &codex_opts());
    let v: Value = serde_json::from_str(&out.stdout).ok()?;
    v["hookSpecificOutput"]["updatedInput"]["command"].as_str().map(str::to_owned)
}

/// A Codex `PostToolUse` with output text only, then the last evidence.
#[cfg(unix)]
fn codex_ran(dir: &Path, session: &str, id: &str, command: &str, output: &str) -> ratchet_core::types::TestEvidence {
    let post = serde_json::to_vec(&json!({
        "session_id": session, "cwd": dir, "tool_name": "Bash", "tool_use_id": id,
        "tool_input": { "command": command }, "tool_response": output
    }))
    .unwrap();
    assert_eq!(ratchet_hook::handle_with(HookEventName::PostToolUse, &post, &codex_opts()), HookOutput::silent());
    state::load_session(&state_of(dir), session).unwrap().evidence.last().unwrap().clone()
}

#[cfg(unix)]
fn codex_stop(dir: &Path, session: &str) -> Value {
    let payload = serde_json::to_vec(&json!({ "session_id": session, "cwd": dir })).unwrap();
    let out = ratchet_hook::handle_with(HookEventName::Stop, &payload, &codex_opts());
    serde_json::from_str(&out.stdout).unwrap_or(Value::Null)
}

/// The status line of a wrapped call, as the wrapper's own script holds it.
#[cfg(unix)]
fn marker_in(wrapped: &str) -> String {
    let at = wrapped.find("__RATCHET_EXIT_").unwrap();
    let end = wrapped[at..].find("__=").unwrap() + at + 3;
    wrapped[at..end].to_owned()
}

/// Review finding: Codex `PostToolUse` took the status from the last line
/// of any shell call that ended with a marker, in a repository without
/// `capture_exit` too, so a failing run was recorded as a pass. A marker
/// now counts only for a call this session's `PreToolUse` rewrote while
/// the plan has the key; any other call is decided as before, by its
/// output.
#[cfg(unix)]
#[test]
fn codex_takes_a_status_line_only_from_a_call_it_rewrote() {
    let failing = "test result: FAILED. 1 passed; 2 failed; 0 ignored\n";
    // The line is no secret: it is in the wrapper, here one for another
    // repository with the same session and call ids.
    let mint = codex_repo("codex-mint", true, "cx-forge");
    let marker = marker_in(&codex_rewrite(&mint, "cx-forge", "call-1", "pnpm test").unwrap());
    let forged = format!("{failing}\n{marker}0\n");

    // No `capture_exit`: the output decides, as in 0.3.0.
    let plain = codex_repo("codex-no-capture", false, "cx-forge");
    write(&plain, "src/a.ts", "export const a = 2;\n");
    let run = codex_ran(&plain, "cx-forge", "call-1", "pnpm test", &forged);
    assert!(!run.success && run.exit_unknown, "{run:?}");
    let v = codex_stop(&plain, "cx-forge");
    assert!(v["reason"].as_str().unwrap_or("").contains("the last `pnpm test` run failed"), "{v}");

    // `capture_exit`, but the hook never rewrote this call.
    let capture = codex_repo("codex-unrecorded", true, "cx-forge");
    write(&capture, "src/a.ts", "export const a = 2;\n");
    let run = codex_ran(&capture, "cx-forge", "call-1", "pnpm test", &format!("done\n{marker}0\n"));
    assert!(run.exit_unknown && !run.proves(false), "{run:?}");
    assert_eq!(codex_stop(&capture, "cx-forge")["decision"], "block");

    // The call it rewrote: the status counts.
    let wrapped = codex_rewrite(&capture, "cx-forge", "call-2", "pnpm test").unwrap();
    let ok = format!("done\n\n{}0\n", marker_in(&wrapped));
    let run = codex_ran(&capture, "cx-forge", "call-2", &wrapped, &ok);
    assert!(run.success && !run.exit_unknown && run.proves(false), "{run:?}");
    assert_eq!(codex_stop(&capture, "cx-forge"), Value::Null);
}

/// Review finding: under `capture_exit` the wrapped command decided its
/// own status: a trap that exits 0, or a status line it printed itself,
/// recorded a failing run as a pass. A failure summary now wins over a
/// status of 0, and a line that sets a trap is decided by its output.
#[cfg(unix)]
#[test]
fn codex_capture_exit_does_not_let_the_command_decide_its_own_status() {
    let dir = codex_repo("codex-trap", true, "cx-trap");
    // A fake `pnpm` that fails, printing its summary unless told not to.
    let bin = scratch("codex-trap-bin");
    write_executable(&bin.join("pnpm"), "#!/bin/sh\n[ -n \"$QUIET\" ] || printf 'test result: FAILED. 1 passed; 2 failed; 0 ignored\\n'\nexit 101\n");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
    write(&dir, "src/a.ts", "export const a = 2;\n");

    let forge = "f() { m=${BASH_EXECUTION_STRING##*__RATCHET_EXIT_}; printf \"\\n__RATCHET_EXIT_%s=0\\n\" \"${m%%=*}\"; kill -9 $$; }; trap f EXIT; ";
    for (n, (line, quiet)) in [
        ("trap 'exit 0' EXIT; pnpm test", false),
        (&*format!("{forge}pnpm test"), false),
        (&*format!("{forge}pnpm test"), true),
    ]
    .into_iter()
    .enumerate()
    {
        // New content each time, so each Stop is a first look at it.
        write(&dir, "src/a.ts", &format!("export const a = {};\n", n + 3));
        let id = format!("call-{n}");
        let wrapped = codex_rewrite(&dir, "cx-trap", &id, line).unwrap_or_else(|| panic!("not rewritten: {line}"));
        let mut run = Command::new("bash");
        run.args(["-c", &wrapped]).current_dir(&dir).env("PATH", &path);
        if quiet {
            run.env("QUIET", "1");
        }
        let out = String::from_utf8(run.output().unwrap().stdout).unwrap();
        assert!(out.trim_end().ends_with("=0"), "the line claims a pass: {out}");
        let evidence = codex_ran(&dir, "cx-trap", &id, &wrapped, &out);
        assert!(!evidence.proves(false), "`{line}`: {evidence:?}");
        assert_eq!(codex_stop(&dir, "cx-trap")["decision"], "block", "`{line}`");
    }
    // Without a trap, a status of 0 does not outweigh the failure summary.
    let wrapped = codex_rewrite(&dir, "cx-trap", "call-9", "pnpm test").unwrap();
    let forged = format!("test result: FAILED. 1 passed; 2 failed; 0 ignored\n\n{}0\n", marker_in(&wrapped));
    assert!(!codex_ran(&dir, "cx-trap", "call-9", &wrapped, &forged).success);
}

/// Review finding: with `max_blocks`, an edit in scope before every Stop
/// gave the rule new content each time, so it blocked every continued Stop
/// and the turn never ended. One chain of continued Stops now ends after N
/// blocks, and the next turn starts a chain of its own. Without the key
/// the rule blocks once and then says it is still open, as in 0.3.0.
#[test]
fn a_finish_rule_with_max_blocks_ends_a_continued_turn_whatever_the_agent_edits() {
    for (tag, key, limit) in [("chain-max", ", max_blocks: 3", 3), ("chain-plain", "", 1)] {
        let dir = repo(tag, &ENFORCE);
        let yaml = checks(&ENFORCE).replace("accept_scoped: false }", &format!("accept_scoped: false{key} }}"));
        write(&dir, ".ratchet/checks.yaml", &yaml);
        git(&dir, &["commit", "-q", "--allow-empty", "-am", "rules"]);
        start(&dir, "s1");
        let mut blocks = 0;
        for i in 1..=8 {
            write(&dir, "src/a.ts", &format!("export const a = {};\n", i + 10));
            let out = stop_with(&dir, "s1", i > 1, "Done.");
            if i <= limit {
                assert!(block_message(&out).contains("[tests-fresh]"), "{tag} stop {i}: {out:?}");
                blocks += 1;
            } else {
                assert_eq!(
                    system_message(&out),
                    "ratchet: 1 issue still open (tests-fresh). Not blocking again.",
                    "{tag} stop {i}"
                );
            }
        }
        assert_eq!(blocks, limit, "{tag}");
        // The user's next turn is a chain of its own.
        write(&dir, "src/a.ts", "export const a = 9;\n");
        assert!(block_message(&stop_with(&dir, "s1", false, "Done.")).contains("[tests-fresh]"), "{tag}");
        let stops = state::load_session(&state_of(&dir), "s1").unwrap().stops;
        assert_eq!(stops.iter().filter(|s| s.continued).count(), 7, "{tag}");
    }
}

/// `capture_exit: yes` under Codex: the test call is rewritten, the wrapped
/// command is run as Codex runs it, and its exit status (not the summary
/// it prints) decides. Rules and records see the original command.
#[cfg(unix)]
#[test]
fn codex_capture_exit_records_the_exit_status_of_a_wrapped_test_run() {
    let dir = repo("codex-capture", &ENFORCE);
    let yaml = checks(&ENFORCE).replace("accept_scoped: false }", "accept_scoped: false, capture_exit: true }");
    write(&dir, ".ratchet/checks.yaml", &yaml);
    git(&dir, &["commit", "-qam", "capture_exit"]);
    let codex_opts = ratchet_hook::Options { harness: ratchet_hook::Harness::Codex, ..Default::default() };
    let start = serde_json::to_vec(&json!({ "session_id": "cx-cap", "cwd": dir })).unwrap();
    assert_eq!(ratchet_hook::handle_with(HookEventName::SessionStart, &start, &codex_opts), HookOutput::silent());
    std::thread::sleep(Duration::from_millis(60));

    // A fake `pnpm` that prints a passing summary and exits with `$PNPM_EXIT`.
    let bin = scratch("codex-capture-bin");
    write_executable(&bin.join("pnpm"), "#!/bin/sh\nprintf 'ℹ tests 9\\nℹ pass 9\\nℹ fail 0\\n'\nexit \"$PNPM_EXIT\"\n");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());

    let run = |id: &str, exit: &str| {
        let pre = serde_json::to_vec(&json!({
            "session_id": "cx-cap", "cwd": dir, "tool_name": "Bash", "tool_use_id": id,
            "tool_input": { "command": "pnpm test" }
        }))
        .unwrap();
        let out = ratchet_hook::handle_with(HookEventName::PreToolUse, &pre, &codex_opts);
        let v: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| panic!("expected a rewrite, got {out:?}"));
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "allow", "{v}");
        let wrapped = v["hookSpecificOutput"]["updatedInput"]["command"].as_str().unwrap().to_owned();
        let ran = Command::new("sh").args(["-c", &wrapped]).current_dir(&dir).env("PATH", &path).env("PNPM_EXIT", exit).output().unwrap();
        assert_eq!(ran.status.code().map(|c| c.to_string()).as_deref(), Some(exit), "the call keeps its exit status");
        let post = serde_json::to_vec(&json!({
            "session_id": "cx-cap", "cwd": dir, "tool_name": "Bash", "tool_use_id": id,
            "tool_input": { "command": wrapped },
            "tool_response": String::from_utf8(ran.stdout).unwrap()
        }))
        .unwrap();
        assert_eq!(ratchet_hook::handle_with(HookEventName::PostToolUse, &post, &codex_opts), HookOutput::silent());
        let session = state::load_session(&state_of(&dir), "cx-cap").unwrap();
        let last = session.evidence.last().unwrap().clone();
        assert_eq!(last.command, "pnpm test");
        last.success
    };
    let stop = || {
        let payload = serde_json::to_vec(&json!({ "session_id": "cx-cap", "cwd": dir })).unwrap();
        ratchet_hook::handle_with(HookEventName::Stop, &payload, &codex_opts)
    };

    write(&dir, "src/a.ts", "export const a = 2;\n");
    assert!(!run("call-1", "1"), "exit 1 is a failed run, whatever the output says");
    let out = stop();
    let v: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| panic!("expected a block, got {out:?}"));
    assert_eq!(v["decision"], "block", "{v}");
    assert!(v["reason"].as_str().unwrap().contains("the last `pnpm test` run failed"), "{v}");

    assert!(run("call-2", "0"));
    assert_eq!(stop(), HookOutput::silent());
}

/// A repository with one command check (or two) that writes a line to
/// `out/<id>.runs` each time it runs; `out/` is ignored. `cmd` gives what it
/// does after that, as `(sh, cmd.exe)`. The session has started and one file
/// has changed.
fn counted_checks(name: &str, checks: &[(&str, &str, &str, (&str, &str))]) -> PathBuf {
    let mut yaml = String::from("ratchet: 1\nchecks:\n");
    for (id, level, extra, (sh, cmd)) in checks {
        let run = if cfg!(windows) {
            format!(r"(echo x)>>out\{id}.runs& {cmd}")
        } else {
            format!("echo x >> out/{id}.runs; {sh}")
        };
        yaml.push_str(&format!(
            r#"  - id: {id}
    kind: artifact
    from: {{ source: AGENTS.md, quote: "Don't use vi.mock or jest.mock." }}
    level: {level}
{extra}    check: {{ command: {{ run: '{run}', timeout_secs: 5 }} }}
    message: "{id} failed."
"#
        ));
    }
    let dir = custom_repo(name, &yaml);
    write(&dir, ".gitignore", "out/\n");
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "ignore out"]);
    write(&dir, "out/keep", "");
    start(&dir, "s1");
    write(&dir, "src/a.ts", "export const a = 2;\n");
    dir
}

fn runs_of(dir: &Path, id: &str) -> usize {
    std::fs::read_to_string(dir.join("out").join(format!("{id}.runs"))).unwrap_or_default().lines().count()
}

fn open_at_last_stop(dir: &Path) -> Vec<String> {
    state::load_session(&state_of(dir), "s1").unwrap().stops.last().unwrap().rule_ids.clone()
}

const FAILS: (&str, &str) = ("exit 1", "exit /b 1");
/// Passes until the ignored file `out/now` exists.
const FAILS_ON_FLAG: (&str, &str) = ("test ! -e out/now", r"if exist out\now exit /b 1");

/// A warning is shown once per session and logged once per state of the
/// tree, so its command is not run again while nothing has changed. The next
/// change runs it, and a new session gets its own warning.
#[test]
fn a_shown_warning_does_not_run_its_command_again_on_an_unchanged_tree() {
    for level in ["warn", "ask"] {
        let dir = counted_checks(&format!("warn-once-{level}"), &[("slow-lint", level, "", FAILS)]);
        let hits = || state::read_events(&state_of(&dir)).unwrap().iter().filter(|e| e.rule_id.is_some()).count();
        let first = stop(&dir, "s1");
        assert!(system_message(&first).contains("slow-lint failed"), "{level}: {first:?}");
        assert_eq!((runs_of(&dir, "slow-lint"), hits()), (1, 1), "{level}");
        for _ in 0..3 {
            assert_eq!(stop(&dir, "s1"), HookOutput::silent(), "{level}");
            assert_eq!(open_at_last_stop(&dir), ["slow-lint"], "{level}: the rule stays open");
        }
        assert_eq!((runs_of(&dir, "slow-lint"), hits()), (1, 1), "{level}");

        // Tracked or not, a change runs it again, and the hit is logged.
        write(&dir, "src/a.ts", "export const a = 3;\n");
        assert_eq!(stop(&dir, "s1"), HookOutput::silent(), "{level}");
        assert_eq!((runs_of(&dir, "slow-lint"), hits()), (2, 2), "{level}");
        write(&dir, "notes.txt", "new\n");
        assert_eq!(stop(&dir, "s1"), HookOutput::silent(), "{level}");
        assert_eq!((runs_of(&dir, "slow-lint"), hits()), (3, 3), "{level}");

        start(&dir, "s2");
        write(&dir, "src/a.ts", "export const a = 4;\n");
        assert!(system_message(&stop(&dir, "s2")).contains("slow-lint failed"), "{level}");
    }
}

/// A commit moves no file, but a check may ask about it: it runs again, and
/// when it passes nothing is open any more, so the checks beside it are done
/// for this state of the tree.
#[test]
fn a_commit_runs_the_check_of_a_shown_warning_again() {
    let uncommitted = ("git diff --quiet HEAD -- src", "git diff --quiet HEAD -- src");
    let dir = counted_checks(
        "warn-once-commit",
        &[("committed", "warn", "", uncommitted), ("strict", "enforce", "", ("exit 0", "exit /b 0"))],
    );
    let runs = || (runs_of(&dir, "committed"), runs_of(&dir, "strict"));
    assert!(system_message(&stop(&dir, "s1")).contains("committed failed"));
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());
    assert_eq!(runs(), (1, 2));

    git(&dir, &["commit", "-qam", "work"]);
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());
    assert_eq!((runs(), open_at_last_stop(&dir)), ((2, 3), vec![]));
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());
    assert_eq!(runs(), (2, 3), "nothing is open");
}

/// A rule can be raised to `enforce` with no change in the repository, as in
/// a personal rule file. Its warning was shown, but the block was not: the
/// check runs and blocks.
#[test]
fn a_shown_warning_raised_to_enforce_blocks_at_the_next_stop() {
    let dir = counted_checks("warn-once-raised", &[("slow-lint", "warn", "", FAILS)]);
    assert!(system_message(&stop(&dir, "s1")).contains("slow-lint failed"));
    assert_eq!(stop(&dir, "s1"), HookOutput::silent());
    assert_eq!(runs_of(&dir, "slow-lint"), 1);

    let mut cache = ratchet_io::plan::build_cache(&dir).unwrap();
    let ratchet_io::plan::CachedPlan::Ready { ref mut plan, .. } = cache.result else { panic!("expected Ready cache") };
    plan.rules.iter_mut().find(|r| r.id == "slow-lint").unwrap().level = ratchet_core::types::Level::Enforce;
    ratchet_io::plan::write_cache(&state_of(&dir), &cache).unwrap();
    assert!(block_message(&stop(&dir, "s1")).contains("slow-lint failed"));
    assert_eq!(runs_of(&dir, "slow-lint"), 2);
}

/// Only the check whose warning was shown is left out. An enforced check
/// beside it runs at each Stop, and so does a warn check that passed: what
/// they find is still to be told.
#[test]
fn checks_beside_a_shown_warning_run_at_each_stop() {
    for (level, told) in [("enforce", 2), ("warn", 0)] {
        let dir = counted_checks(
            &format!("warn-once-beside-{level}"),
            &[("slow-lint", "warn", "", FAILS), ("other", level, "", FAILS_ON_FLAG)],
        );
        assert!(system_message(&stop(&dir, "s1")).contains("slow-lint failed"));
        assert_eq!(stop(&dir, "s1"), HookOutput::silent());
        assert_eq!((runs_of(&dir, "slow-lint"), runs_of(&dir, "other")), (1, 2), "{level}");

        write(&dir, "out/now", "");
        let out = stop(&dir, "s1");
        assert_eq!(out.exit_code, told, "{level}: {out:?}");
        assert!(format!("{}{}", out.stdout, out.stderr).contains("other failed"), "{level}: {out:?}");
        assert_eq!(open_at_last_stop(&dir), ["other", "slow-lint"]);
        assert_eq!(runs_of(&dir, "other"), 3, "{level}");
    }

    // An enforced check that fails is asked again each time: the problem may
    // be gone.
    let dir = counted_checks("enforce-each-stop", &[("strict", "enforce", "", FAILS)]);
    assert!(block_message(&stop(&dir, "s1")).contains("strict failed"));
    for _ in 0..2 {
        assert!(system_message(&stop(&dir, "s1")).contains("still open (strict)"));
    }
    assert_eq!(runs_of(&dir, "strict"), 3);
}

/// A block does not carry warnings, so a warning held back by one has not
/// been shown: its check runs again and the line comes with the next Stop.
#[test]
fn a_warning_held_back_by_a_block_is_still_shown() {
    let dir = counted_checks(
        "warn-once-held-back",
        &[("slow-lint", "warn", "", FAILS), ("strict", "enforce", "", FAILS)],
    );
    let first = stop(&dir, "s1");
    assert!(!block_message(&first).contains("slow-lint"), "{first:?}");
    assert!(system_message(&stop(&dir, "s1")).contains("slow-lint failed"));
    assert_eq!(runs_of(&dir, "slow-lint"), 2);
    assert!(!system_message(&stop(&dir, "s1")).contains("slow-lint"));
    assert_eq!((runs_of(&dir, "slow-lint"), runs_of(&dir, "strict")), (2, 3));
}

/// With `fail_closed` a check that cannot finish blocks, at any level above
/// shadow, on the rule itself or through another rule of the plan. Such a
/// check runs at each Stop.
#[test]
fn a_fail_closed_plan_runs_its_warn_checks_at_each_stop() {
    let hangs_on_flag = ("test -e out/now && sleep 8; exit 1", r"(if exist out\now ping -n 9 127.0.0.1 >nul)& exit /b 1");
    let closed = "    fail_closed: true\n";
    let cases = [
        ("own", vec![("slow-lint", "warn", closed, hangs_on_flag)]),
        ("plan", vec![("slow-lint", "warn", "", hangs_on_flag), ("other", "warn", closed, ("exit 0", "exit /b 0"))]),
    ];
    for (name, checks) in cases {
        let dir = counted_checks(&format!("warn-once-closed-{name}"), &checks);
        let yaml = std::fs::read_to_string(dir.join(".ratchet/checks.yaml")).unwrap();
        write(&dir, ".ratchet/checks.yaml", &yaml.replace("timeout_secs: 5", "timeout_secs: 4"));
        assert!(system_message(&stop(&dir, "s1")).contains("slow-lint failed"), "{name}");
        assert_eq!(stop(&dir, "s1"), HookOutput::silent(), "{name}");
        assert_eq!(runs_of(&dir, "slow-lint"), 2, "{name}");
        write(&dir, "out/now", "");
        let out = stop(&dir, "s1");
        assert!(block_message(&out).contains("fail-closed: timed out"), "{name}: {out:?}");
    }
}
