//! The Cursor adapter: `ratchet hook <Event> --harness cursor`.
//!
//! In: JSON payloads from Cursor hooks:
//! - `sessionStart`:
//!   `{cwd, conversation_id | session_id, workspace_roots?, ...}`
//! - `beforeShellExecution` / `afterShellExecution`:
//!   `{command, cwd, conversation_id, ...}` (plus `output`, `exit_code?` on after;
//!   `afterShellExecution` only records passing evidence when `exit_code == Some(0)`)
//! - `preToolUse`:
//!   `{tool_name, tool_input, file_path?, cwd, conversation_id, ...}`
//! - `postToolUse` / `postToolUseFailure`:
//!   `{tool_name, tool_input, tool_output | tool_response, error?, cwd, conversation_id, ...}`
//! - `stop`:
//!   `{cwd, conversation_id, status?, loop_count?, ...}`
//!
//! Out (always exit 0):
//! - `PreToolUse` / `beforeShellExecution`:
//!   - `Deny` -> `{"permission":"deny","user_message":"...","agent_message":"..."}`
//!   - `Ask` -> `{"permission":"ask","user_message":"...","agent_message":"..."}`
//!   - `Warn` -> `{"permission":"allow","user_message":"..."}`
//!   - `Allow` -> `{"permission":"allow"}`
//! - `Stop`:
//!   - Block -> `{"followup_message":"..."}`
//!   - Warn/notice -> `{"user_message":"..."}`
//!   - Allow -> `{}`
//! - `SessionStart` / `PostToolUse` / `PostToolUseFailure` -> silent (or `{"user_message":"..."}` on SessionStart notice).

use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Value};

use crate::translate::{
    allow_json, empty_json, extract_exit_code, extract_system_message, extract_write_path,
    first_non_empty_str, json_output, non_empty_error, non_empty_str, normalize_event_name,
    parse_claude_pre_tool_output, run_adapter_entry, take_post_response, translate_input_bytes,
    EventMeta, HookTranslator, NormalizedTool, PreToolDecision, Translation,
};
use crate::{Harness, Options};

pub use ratchet_io::cursor::HARNESS_ARG;

const SHELL_TOOLS: [&str; 5] = ["Bash", "Shell", "shell", "run_terminal_cmd", "run_terminal_command"];
const EXTRA_WRITE_TOOLS: [&str; 6] = [
    "write_file",
    "edit_file",
    "StrReplace",
    "Delete",
    "create_file",
    "replace_in_file",
];
const EXTRA_READ_TOOLS: [&str; 2] = ["read_file_content", "read"];
const WRITE_PATH_KEYS: [&str; 4] = ["file_path", "notebook_path", "path", "target_file"];

struct CursorTranslator;

/// Parses either a standard Ratchet hook event name (`SessionStart`,
/// `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `Stop`) or a native
/// Cursor hook event name (`sessionStart`, `beforeShellExecution`,
/// `afterShellExecution`, `preToolUse`, `postToolUse`, `postToolUseFailure`,
/// `stop`).
pub fn parse_event(event: &str) -> Option<HookEventName> {
    match normalize_event_name(event).as_str() {
        "sessionstart" => Some(HookEventName::SessionStart),
        "beforeshellexecution" | "pretooluse" => Some(HookEventName::PreToolUse),
        "aftershellexecution" | "posttooluse" => Some(HookEventName::PostToolUse),
        "posttoolusefailure" => Some(HookEventName::PostToolUseFailure),
        "stop" => Some(HookEventName::Stop),
        _ => HookEventName::parse(event),
    }
}

/// Handles one Cursor hook event from raw stdin bytes without exiting.
pub fn handle(event: HookEventName, stdin: &[u8], options: &Options) -> HookOutput {
    handle_entry(event, stdin, options, false, Instant::now())
}

pub(crate) fn handle_entry(
    event: HookEventName,
    stdin: &[u8],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
) -> HookOutput {
    run_adapter_entry(&CursorTranslator, event, stdin, options, arm_watchdog, started)
}

fn extract_cwd(payload: &Value) -> String {
    non_empty_str(payload, "cwd")
        .or_else(|| {
            payload
                .get("workspace_roots")
                .and_then(Value::as_array)
                .and_then(|arr| arr.iter().find_map(|v| v.as_str().filter(|s| !s.is_empty())))
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

fn cursor_write_path(payload: &Value, tool_input: &Value) -> Option<String> {
    extract_write_path(tool_input, &WRITE_PATH_KEYS).or_else(|| non_empty_str(payload, "file_path"))
}

fn is_after_shell_payload(payload: &Value) -> bool {
    if let Some(name) = non_empty_str(payload, "hook_event_name") {
        let norm = normalize_event_name(&name);
        if norm == "aftershellexecution" {
            return true;
        }
        if norm == "posttooluse" {
            return false;
        }
    }
    // Native `afterShellExecution` carries top-level `command` without `tool_name`.
    non_empty_str(payload, "command").is_some() && non_empty_str(payload, "tool_name").is_none()
}

fn take_cursor_response(payload: &mut Value) -> Option<Value> {
    if let Some(Value::String(output)) = payload.as_object_mut()?.shift_remove("output") {
        return Some(json!({ "stdout": output }));
    }
    take_post_response(payload, &["tool_response", "tool_output"])
}

impl HookTranslator for CursorTranslator {
    fn harness(&self) -> Harness {
        Harness::Cursor
    }

    fn corrupt_fallback(&self, _event: HookEventName) -> HookOutput {
        HookOutput::silent()
    }

    fn fail_open_fallback(&self, event: HookEventName) -> HookOutput {
        match event {
            HookEventName::PreToolUse => allow_json("permission", "allow"),
            HookEventName::Stop => empty_json(),
            _ => HookOutput::silent(),
        }
    }

    fn translate_value(&self, event: HookEventName, payload: &mut Value) -> Option<Translation> {
        let meta = EventMeta {
            session_id: first_non_empty_str(payload, &["conversation_id", "session_id", "generation_id"])
                .unwrap_or_default(),
            cwd: extract_cwd(payload),
            transcript_path: non_empty_str(payload, "transcript_path"),
            tool_use_id: non_empty_str(payload, "tool_use_id"),
        };

        let translated = match event {
            HookEventName::SessionStart => meta.session_start(),
            HookEventName::PreToolUse => {
                let tool_input = payload.as_object_mut()?.shift_remove("tool_input").unwrap_or(Value::Null);
                let norm = if let Some(command) = non_empty_str(payload, "command") {
                    NormalizedTool::bash(command, None)
                } else if let Some(tn) = non_empty_str(payload, "tool_name") {
                    if SHELL_TOOLS.contains(&tn.as_str()) {
                        NormalizedTool::bash(first_non_empty_str(&tool_input, &["command", "cmd"])?, None)
                    } else if let Some(&canonical) = WRITE_TOOLS.iter().find(|&&t| t == tn) {
                        NormalizedTool::write(canonical, cursor_write_path(payload, &tool_input)?, Some(tool_input))
                    } else if EXTRA_WRITE_TOOLS.contains(&tn.as_str()) {
                        NormalizedTool::write("Write", cursor_write_path(payload, &tool_input)?, Some(tool_input))
                    } else if READ_TOOLS.contains(&tn.as_str()) || EXTRA_READ_TOOLS.contains(&tn.as_str()) {
                        NormalizedTool::read(cursor_write_path(payload, &tool_input)?)
                    } else {
                        NormalizedTool::other(tn, tool_input)
                    }
                } else {
                    NormalizedTool::write("Write", non_empty_str(payload, "file_path")?, None)
                };
                meta.pre_tool(norm)
            }
            HookEventName::PostToolUse => {
                let after_shell = is_after_shell_payload(payload);
                let tool_input = payload.get("tool_input").unwrap_or(&Value::Null);
                let command = non_empty_str(payload, "command").or_else(|| {
                    let tn = non_empty_str(payload, "tool_name")?;
                    SHELL_TOOLS
                        .contains(&tn.as_str())
                        .then(|| first_non_empty_str(tool_input, &["command", "cmd"]))
                        .flatten()
                })?;
                let norm = NormalizedTool::bash(command, None);
                let exit_code = extract_exit_code(payload, &["tool_response", "tool_output"]);
                let failed_err = payload
                    .get("error")
                    .or_else(|| payload.get("error_message"))
                    .and_then(non_empty_error)
                    .or_else(|| exit_code.filter(|&c| c != 0).map(|c| format!("Exit code {c}")));

                if let Some(err) = failed_err {
                    meta.post_tool_failure(norm, Some(err))
                } else if after_shell && exit_code != Some(0) {
                    // Cursor's `afterShellExecution` does not guarantee `exit_code`;
                    // only treat it as passing evidence when `exit_code == Some(0)`.
                    return None;
                } else {
                    meta.post_tool(norm, take_cursor_response(payload))
                }
            }
            HookEventName::PostToolUseFailure => {
                if non_empty_str(payload, "tool_name").is_some_and(|tn| !SHELL_TOOLS.contains(&tn.as_str())) {
                    return None;
                }
                let tool_input = payload.get("tool_input").unwrap_or(&Value::Null);
                let command = non_empty_str(payload, "command")
                    .or_else(|| first_non_empty_str(tool_input, &["command", "cmd"]))?;
                let err = payload
                    .get("error")
                    .or_else(|| payload.get("error_message"))
                    .or_else(|| payload.get("failure_reason"))
                    .and_then(non_empty_error)
                    .or_else(|| {
                        extract_exit_code(payload, &["tool_response", "tool_output"])
                            .filter(|&c| c != 0)
                            .map(|c| format!("Exit code {c}"))
                    });
                meta.post_tool_failure(NormalizedTool::bash(command, None), err)
            }
            HookEventName::Stop => {
                // Never force-continue aborted or errored sessions.
                if non_empty_str(payload, "status")
                    .is_some_and(|s| matches!(s.as_str(), "aborted" | "error" | "canceled" | "cancelled"))
                {
                    return None;
                }
                let active = payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false)
                    || payload.get("loop_count").and_then(Value::as_u64).unwrap_or(0) > 0;
                meta.stop(active, non_empty_str(payload, "last_assistant_message"))
            }
        };
        Some(Translation::single(translated))
    }

    fn translate_output(&self, event: HookEventName, output: &HookOutput) -> HookOutput {
        translate_output(event, output)
    }
}

/// Translates a Cursor JSON hook payload into Claude-shaped event bytes.
/// Returns `None` for invalid JSON, unsupported tools, `afterShellExecution`
/// lacking an explicit `exit_code`, or aborted/errored stops.
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    translate_input_bytes(&CursorTranslator, event, stdin)
}

/// Translates a Claude-shaped `HookOutput` into the Cursor output contract:
/// - `PreToolUse` Deny -> `{"permission":"deny","user_message":"...","agent_message":"..."}`
/// - `PreToolUse` Ask -> `{"permission":"ask","user_message":"...","agent_message":"..."}`
/// - `PreToolUse` Warn -> `{"permission":"allow","user_message":"..."}`
/// - `PreToolUse` Allow -> `{"permission":"allow"}`
/// - `Stop` Block -> `{"followup_message":"..."}`
/// - `Stop` Warn -> `{"user_message":"..."}`
/// - `Stop` Allow -> `{}`
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    match event {
        HookEventName::PreToolUse => match parse_claude_pre_tool_output(output) {
            PreToolDecision::Deny(reason) => json_output(json!({
                "permission": "deny",
                "user_message": reason,
                "agent_message": reason,
            })),
            PreToolDecision::Ask(reason) => json_output(json!({
                "permission": "ask",
                "user_message": reason,
                "agent_message": reason,
            })),
            PreToolDecision::Warn(msg) => json_output(json!({
                "permission": "allow",
                "user_message": msg,
            })),
            PreToolDecision::Allow => allow_json("permission", "allow"),
        },
        HookEventName::Stop => {
            if output.exit_code == 2 && !output.stderr.trim().is_empty() {
                return json_output(json!({ "followup_message": output.stderr }));
            }
            if let Some(msg) = extract_system_message(output) {
                return json_output(json!({ "user_message": msg }));
            }
            empty_json()
        }
        HookEventName::SessionStart => match extract_system_message(output) {
            Some(msg) => json_output(json!({ "user_message": msg })),
            None => HookOutput::silent(),
        },
        HookEventName::PostToolUse | HookEventName::PostToolUseFailure => HookOutput::silent(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_freshness_repo(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ratchet-cursor-unit-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?}");
        };
        git(&["init", "-q"]);
        std::fs::write(dir.join("src/a.ts"), "export const a = 1;\n").unwrap();
        std::fs::create_dir_all(dir.join(".ratchet")).unwrap();
        std::fs::write(
            dir.join(".ratchet/checks.yaml"),
            "ratchet: 1\nchecks:\n  - id: tests-fresh\n    kind: freshness\n    from: { source: AGENTS.md, quote: run tests }\n    level: enforce\n    when: { changed: [\"src/**\"] }\n    require: { commands: [\"pnpm test\"] }\n    message: \"Run pnpm test for {{stale_files}}.\"\n    tests:\n      - { trace: [{ edit: src/a.ts }, { run: pnpm test, exit: 0 }, { stop: {} }], expect: pass }\n      - { trace: [{ edit: src/a.ts }, { stop: {} }], expect: fail }\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        dir
    }

    #[test]
    fn parses_cursor_and_standard_event_names() {
        assert_eq!(parse_event("sessionStart"), Some(HookEventName::SessionStart));
        assert_eq!(parse_event("beforeShellExecution"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("afterShellExecution"), Some(HookEventName::PostToolUse));
        assert_eq!(parse_event("preToolUse"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("postToolUse"), Some(HookEventName::PostToolUse));
        assert_eq!(parse_event("postToolUseFailure"), Some(HookEventName::PostToolUseFailure));
        assert_eq!(parse_event("stop"), Some(HookEventName::Stop));
        assert_eq!(parse_event("PreToolUse"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("SessionStart"), Some(HookEventName::SessionStart));
        assert_eq!(parse_event("unknownEvent"), None);
    }

    #[test]
    fn translates_deny_warn_allow_and_stop_output() {
        let denied = translate_output(HookEventName::PreToolUse, &HookOutput::deny("Use pnpm."));
        assert_eq!(denied.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&denied.stdout).unwrap(),
            json!({
                "permission": "deny",
                "user_message": "Use pnpm.",
                "agent_message": "Use pnpm."
            })
        );

        let warned = translate_output(
            HookEventName::PreToolUse,
            &HookOutput::system_message(&["ratchet: [no-yarn] Use pnpm. Not blocking.".into()]),
        );
        assert_eq!(warned.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&warned.stdout).unwrap(),
            json!({
                "permission": "allow",
                "user_message": "ratchet: [no-yarn] Use pnpm. Not blocking."
            })
        );

        let allowed = translate_output(HookEventName::PreToolUse, &HookOutput::silent());
        assert_eq!(allowed.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&allowed.stdout).unwrap(),
            json!({ "permission": "allow" })
        );

        // Stop block emits ONLY followup_message (no extraneous permission field).
        let blocked = translate_output(HookEventName::Stop, &HookOutput::stop_block("Run pnpm test."));
        assert_eq!(blocked.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&blocked.stdout).unwrap(),
            json!({ "followup_message": "Run pnpm test." })
        );

        // Stop allow emits `{}` (no extraneous permission field).
        let stop_allow = translate_output(HookEventName::Stop, &HookOutput::silent());
        assert_eq!(stop_allow.exit_code, 0);
        assert_eq!(serde_json::from_str::<Value>(&stop_allow.stdout).unwrap(), json!({}));
    }

    #[test]
    fn translates_session_start_post_tool_use_and_failure() {
        let start = json!({
            "conversation_id": "conv-1",
            "workspace_roots": ["/repo"]
        });
        let (ev, bytes) = translate_input(HookEventName::SessionStart, &serde_json::to_vec(&start).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::SessionStart);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["session_id"], "conv-1");
        assert_eq!(p["cwd"], "/repo");

        let post = json!({
            "hook_event_name": "postToolUse",
            "conversation_id": "conv-1",
            "cwd": "/repo",
            "tool_name": "Shell",
            "tool_input": { "command": "pnpm test" },
            "tool_output": "all tests passed"
        });
        let (ev, bytes) = translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&post).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_name"], "Bash");
        assert_eq!(p["tool_input"]["command"], "pnpm test");
        assert_eq!(p["tool_response"]["stdout"], "all tests passed");

        let post_fail = json!({
            "hook_event_name": "postToolUseFailure",
            "conversation_id": "conv-1",
            "cwd": "/repo",
            "tool_name": "Shell",
            "tool_input": { "command": "pnpm test" },
            "error_message": "Exit code 1"
        });
        let (ev, bytes) =
            translate_input(HookEventName::PostToolUseFailure, &serde_json::to_vec(&post_fail).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUseFailure);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_name"], "Bash");
        assert_eq!(p["error"], "Exit code 1");

        // Non-shell postToolUseFailure is ignored.
        let write_fail = json!({
            "conversation_id": "conv-1",
            "cwd": "/repo",
            "tool_name": "Write",
            "tool_input": { "file_path": "/repo/a.ts" },
            "error": "permission denied"
        });
        assert!(translate_input(HookEventName::PostToolUseFailure, &serde_json::to_vec(&write_fail).unwrap()).is_none());
    }

    #[test]
    fn after_shell_execution_requires_explicit_exit_code_zero() {
        // Missing exit_code must NOT record passing evidence.
        let no_code = json!({
            "command": "pnpm test",
            "output": "FAIL src/a.test.ts",
            "duration": 120,
            "cwd": "/repo",
            "conversation_id": "conv-1"
        });
        assert!(translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&no_code).unwrap()).is_none());

        // Explicit exit_code: 0 records passing evidence.
        let ok_code = json!({
            "command": "pnpm test",
            "output": "PASS",
            "exit_code": 0,
            "cwd": "/repo",
            "conversation_id": "conv-1"
        });
        let (ev, _) = translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&ok_code).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUse);

        // Non-zero exit_code records failure.
        let fail_code = json!({
            "command": "pnpm test",
            "output": "FAIL",
            "exit_code": 1,
            "cwd": "/repo",
            "conversation_id": "conv-1"
        });
        let (ev, _) = translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&fail_code).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUseFailure);
    }

    #[test]
    fn after_shell_without_exit_code_does_not_satisfy_freshness_on_stop() {
        let dir = temp_freshness_repo("after-shell-no-exit");
        let opts = Options { harness: Harness::Cursor, ..Options::default() };

        let start = json!({ "conversation_id": "cur-no-exit", "cwd": dir });
        assert_eq!(handle(HookEventName::SessionStart, &serde_json::to_vec(&start).unwrap(), &opts), HookOutput::silent());

        std::thread::sleep(std::time::Duration::from_millis(60));
        std::fs::write(dir.join("src/a.ts"), "export const a = 2;\n").unwrap();

        // afterShellExecution without exit_code must NOT mark tests as passing.
        let after_no_exit = json!({
            "command": "pnpm test",
            "output": "1 failed",
            "cwd": dir,
            "conversation_id": "cur-no-exit"
        });
        assert_eq!(
            handle(HookEventName::PostToolUse, &serde_json::to_vec(&after_no_exit).unwrap(), &opts),
            HookOutput::silent()
        );

        let stop = json!({ "cwd": dir, "conversation_id": "cur-no-exit" });
        let blocked = handle(HookEventName::Stop, &serde_json::to_vec(&stop).unwrap(), &opts);
        assert_eq!(blocked.exit_code, 0);
        let bv: Value = serde_json::from_str(&blocked.stdout).unwrap();
        assert!(bv.get("permission").is_none(), "stop must not emit permission: {bv}");
        assert!(bv["followup_message"].as_str().unwrap().contains("pnpm test"), "{bv}");

        // Now a postToolUse (or explicit exit_code: 0) satisfies freshness -> stop emits `{}`.
        let post_ok = json!({
            "hook_event_name": "postToolUse",
            "tool_name": "Shell",
            "tool_input": { "command": "pnpm test" },
            "tool_output": "ok",
            "cwd": dir,
            "conversation_id": "cur-no-exit"
        });
        handle(HookEventName::PostToolUse, &serde_json::to_vec(&post_ok).unwrap(), &opts);
        let allowed = handle(HookEventName::Stop, &serde_json::to_vec(&stop).unwrap(), &opts);
        assert_eq!(allowed.exit_code, 0);
        assert_eq!(serde_json::from_str::<Value>(&allowed.stdout).unwrap(), json!({}));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn translates_cursor_shell_write_and_stop_payloads() {
        let shell = json!({
            "command": "npm install",
            "cwd": "/repo",
            "conversation_id": "conv-1"
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&shell).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["session_id"], "conv-1");
        assert_eq!(p["tool_name"], "Bash");
        assert_eq!(p["tool_input"]["command"], "npm install");

        let write = json!({
            "tool_name": "Write",
            "tool_input": { "file_path": "/repo/.env" },
            "file_path": "/repo/.env",
            "cwd": "/repo",
            "conversation_id": "conv-1"
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&write).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_name"], "Write");
        assert_eq!(p["tool_input"]["file_path"], "/repo/.env");

        let aborted = json!({ "cwd": "/repo", "conversation_id": "conv-1", "status": "aborted" });
        assert!(translate_input(HookEventName::Stop, &serde_json::to_vec(&aborted).unwrap()).is_none());
        let aborted_out = handle(
            HookEventName::Stop,
            &serde_json::to_vec(&aborted).unwrap(),
            &Options { harness: Harness::Cursor, ..Options::default() },
        );
        assert_eq!(aborted_out.exit_code, 0);
        assert_eq!(serde_json::from_str::<Value>(&aborted_out.stdout).unwrap(), json!({}));
    }
}
