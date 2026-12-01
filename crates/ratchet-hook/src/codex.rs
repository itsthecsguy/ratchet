//! The Codex CLI adapter: `ratchet hook <Event> --harness codex`.
//!
//! In: JSON with `{tool_name, tool_input, session_id, cwd}` (and optional
//! `tool_use_id`, `transcript_path`, `tool_response`, `error`, `exit_code`,
//! `stop_hook_active`, `last_assistant_message`).
//!
//! For `apply_patch` / `ApplyPatch`, `tool_input.command` contains a patch body
//! with `*** Update File: ...`, `*** Add File: ...`, `*** Delete File: ...`,
//! and `*** Move to: ...` headers; every target path is evaluated against write
//! rules so any matching path denies the call.
//!
//! Out (always exit 0 for structured JSON decisions):
//! - `PreToolUse` Deny -> exit 0 + `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"..."}}`;
//! - `Stop` Block -> exit 0 + `{"decision":"block","reason":"..."}`;
//! - `Warn` / user notices -> exit 0 + `{"systemMessage":"..."}`;
//! - `Allow` / `PostToolUse` / errors -> empty stdout/stderr + exit 0.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Value};

use crate::{copy_write_content, fail_closed_on_corrupt, handle_claude_entry, Harness, Options};

pub use ratchet_io::codex::HARNESS_ARG;

const SHELL_TOOLS: [&str; 4] = ["Bash", "shell", "shell_command", "exec_command"];
const EXTRA_WRITE_TOOLS: [&str; 2] = ["write_file", "edit_file"];
const EXTRA_READ_TOOLS: [&str; 2] = ["read", "view"];
const APPLY_PATCH_TOOLS: [&str; 2] = ["apply_patch", "ApplyPatch"];

/// Parses a Codex / Ratchet hook event name (`SessionStart`, `PreToolUse`,
/// `PostToolUse`, `PostToolUseFailure`, `Stop`).
pub fn parse_event(event: &str) -> Option<HookEventName> {
    HookEventName::parse(event)
}

/// Extracts all unique target file paths from a Codex `apply_patch` body,
/// preserving patch order.
///
/// Recognizes `*** Update File:`, `*** Add File:`, `*** Delete File:`, and
/// `*** Move to:` headers.
pub fn extract_apply_patch_paths(patch: &str) -> Vec<String> {
    const PREFIXES: [&str; 4] = [
        "*** Update File:",
        "*** Add File:",
        "*** Delete File:",
        "*** Move to:",
    ];
    let mut paths = Vec::new();
    for line in patch.lines() {
        let trimmed = line.trim();
        for prefix in PREFIXES {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let path = rest.trim().trim_matches('"').trim_matches('\'');
                if !path.is_empty() && !paths.iter().any(|p| p == path) {
                    paths.push(path.to_owned());
                }
                break;
            }
        }
    }
    paths
}

/// Handles one Codex CLI event from raw stdin bytes without exiting.
/// Anything that cannot be translated fails open to silence (exit 0).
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
    if serde_json::from_slice::<Value>(stdin).ok().is_none_or(|v| !v.is_object()) {
        if let Some(out) = fail_closed_on_corrupt(event, Harness::Codex, stdin, "corrupt hook payload") {
            return out;
        }
        return HookOutput::silent();
    }
    let translated = catch_unwind(AssertUnwindSafe(|| translate_inputs(event, stdin)))
        .ok()
        .unwrap_or_default();
    if translated.is_empty() {
        return HookOutput::silent();
    }
    let inner = Options {
        stamp: options.stamp.clone(),
        pattern: None,
        quiet: options.quiet,
        harness: Harness::Codex,
    };
    if translated.len() == 1 {
        let (inner_event, payload) = &translated[0];
        let output = handle_claude_entry(*inner_event, payload, &inner, arm_watchdog, started);
        return catch_unwind(AssertUnwindSafe(|| translate_output(event, &output))).unwrap_or_default();
    }

    // Multi-file `apply_patch`: evaluate EVERY target path; deny if ANY path
    // matches an enforce write rule, otherwise collect unique warn messages.
    let mut warnings: Vec<String> = Vec::new();
    for (inner_event, payload) in &translated {
        let output = handle_claude_entry(*inner_event, payload, &inner, arm_watchdog, started);
        let out = catch_unwind(AssertUnwindSafe(|| translate_output(event, &output))).unwrap_or_default();
        if is_pre_tool_deny(&out) {
            return out;
        }
        if let Some(msg) = extract_system_message(&out) {
            if !warnings.iter().any(|w| w == &msg) {
                warnings.push(msg);
            }
        }
    }
    if warnings.is_empty() {
        HookOutput::silent()
    } else {
        HookOutput {
            exit_code: 0,
            stdout: json!({ "systemMessage": warnings.join("\n") }).to_string(),
            stderr: String::new(),
        }
    }
}

fn is_pre_tool_deny(output: &HookOutput) -> bool {
    if output.stdout.is_empty() {
        return false;
    }
    serde_json::from_str::<Value>(&output.stdout)
        .ok()
        .is_some_and(|v| v["hookSpecificOutput"]["permissionDecision"] == "deny")
}

fn non_empty_str(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned)
}

fn extract_shell_command(tool_input: &Value) -> Option<String> {
    if let Some(cmd) = non_empty_str(tool_input, "command").or_else(|| non_empty_str(tool_input, "cmd")) {
        return Some(cmd);
    }
    if let Some(arr) = tool_input.get("command").and_then(Value::as_array) {
        let parts: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
        if parts.is_empty() {
            return None;
        }
        // `["bash", "-lc", "npm install"]` -> unwrap the script argument directly.
        if parts.len() >= 3
            && matches!(parts[0], "sh" | "bash" | "zsh" | "/bin/sh" | "/bin/bash")
            && matches!(parts[1], "-c" | "-lc")
        {
            return Some(parts[2].to_owned());
        }
        return Some(parts.join(" "));
    }
    None
}

fn extract_write_path(tool_input: &Value) -> Option<String> {
    ["file_path", "notebook_path", "path", "target_file"]
        .iter()
        .find_map(|k| non_empty_str(tool_input, k))
}

fn extract_apply_patch_targets(tool_input: &Value) -> Vec<String> {
    let patch_text = match tool_input {
        Value::String(s) if !s.is_empty() => Some(s.as_str()),
        Value::Object(_) => ["command", "patch", "input"]
            .iter()
            .find_map(|k| tool_input.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())),
        _ => None,
    };
    if let Some(text) = patch_text {
        let paths = extract_apply_patch_paths(text);
        if !paths.is_empty() {
            return paths;
        }
    }
    extract_write_path(tool_input).into_iter().collect()
}

fn extract_apply_patch_added_content(tool_input: &Value) -> Option<String> {
    let patch_text = match tool_input {
        Value::String(s) if !s.is_empty() => Some(s.as_str()),
        Value::Object(_) => ["command", "patch", "input"]
            .iter()
            .find_map(|k| tool_input.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())),
        _ => None,
    }?;
    let added: Vec<&str> = patch_text
        .lines()
        .filter_map(|line| {
            if line.starts_with('+') && !line.starts_with("+++") {
                Some(&line[1..])
            } else {
                None
            }
        })
        .collect();
    if added.is_empty() {
        None
    } else {
        Some(added.join("\n"))
    }
}

fn normalize_tools(tool_name: &str, tool_input: &Value) -> Vec<(String, Value)> {
    if SHELL_TOOLS.contains(&tool_name) {
        let Some(command) = extract_shell_command(tool_input) else { return Vec::new() };
        let mut input = json!({ "command": command });
        if let Some(bg) = tool_input.get("run_in_background").and_then(Value::as_bool) {
            input["run_in_background"] = json!(bg);
        }
        return vec![("Bash".to_owned(), input)];
    }
    if APPLY_PATCH_TOOLS.contains(&tool_name) {
        let added = extract_apply_patch_added_content(tool_input);
        return extract_apply_patch_targets(tool_input)
            .into_iter()
            .map(|file_path| {
                let mut input = json!({ "file_path": file_path });
                if let Some(ref c) = added {
                    input["content"] = json!(c);
                }
                ("Write".to_owned(), input)
            })
            .collect();
    }
    if let Some(&canonical) = WRITE_TOOLS.iter().find(|&&t| t == tool_name) {
        return extract_write_path(tool_input)
            .map(|file_path| {
                let mut input = json!({ "file_path": file_path });
                copy_write_content(&mut input, tool_input);
                vec![(canonical.to_owned(), input)]
            })
            .unwrap_or_default();
    }
    if EXTRA_WRITE_TOOLS.contains(&tool_name) {
        return extract_write_path(tool_input)
            .map(|file_path| {
                let mut input = json!({ "file_path": file_path });
                copy_write_content(&mut input, tool_input);
                vec![("Write".to_owned(), input)]
            })
            .unwrap_or_default();
    }
    if READ_TOOLS.contains(&tool_name) || EXTRA_READ_TOOLS.contains(&tool_name) {
        return extract_write_path(tool_input)
            .map(|file_path| vec![("Read".to_owned(), json!({ "file_path": file_path }))])
            .unwrap_or_default();
    }
    if !tool_name.is_empty() {
        let input = if tool_input.is_object() { tool_input.clone() } else { json!({}) };
        return vec![(tool_name.to_owned(), input)];
    }
    Vec::new()
}

fn non_empty_error(value: &Value) -> Option<String> {
    match value {
        Value::Null | Value::Bool(false) => None,
        Value::String(s) if s.trim().is_empty() => None,
        Value::String(s) => Some(s.clone()),
        Value::Object(m) if m.is_empty() => None,
        other => Some(other.to_string()),
    }
}

fn response_exit_code(payload: &Value) -> Option<i64> {
    payload
        .get("exit_code")
        .or_else(|| payload.get("exitCode"))
        .and_then(Value::as_i64)
        .or_else(|| {
            let resp = payload.get("tool_response")?;
            resp.get("exit_code").or_else(|| resp.get("exitCode")).and_then(Value::as_i64)
        })
}

fn translate_inputs(event: HookEventName, stdin: &[u8]) -> Vec<(HookEventName, Vec<u8>)> {
    let Ok(payload) = serde_json::from_slice::<Value>(stdin) else { return Vec::new() };
    let Some(object) = payload.as_object() else { return Vec::new() };

    let session_id = non_empty_str(&payload, "session_id")
        .or_else(|| non_empty_str(&payload, "thread_id"))
        .or_else(|| non_empty_str(&payload, "conversation_id"))
        .unwrap_or_default();
    let cwd = non_empty_str(&payload, "cwd").unwrap_or_default();
    let transcript_path = non_empty_str(&payload, "transcript_path");

    let base_obj = || {
        json!({
            "session_id": session_id,
            "cwd": cwd,
            "transcript_path": transcript_path,
        })
    };

    match event {
        HookEventName::SessionStart => {
            let mut out = base_obj();
            out["hook_event_name"] = json!(HookEventName::SessionStart.as_str());
            serde_json::to_vec(&out)
                .ok()
                .map(|bytes| vec![(HookEventName::SessionStart, bytes)])
                .unwrap_or_default()
        }
        HookEventName::PreToolUse => {
            let Some(tool_name) = non_empty_str(&payload, "tool_name") else { return Vec::new() };
            let tool_input = object.get("tool_input").unwrap_or(&Value::Null);
            let tool_use_id = non_empty_str(&payload, "tool_use_id");
            normalize_tools(&tool_name, tool_input)
                .into_iter()
                .filter_map(|(tool, input)| {
                    let mut out = base_obj();
                    out["tool_name"] = json!(tool);
                    out["tool_input"] = input;
                    out["tool_use_id"] = json!(tool_use_id);
                    out["hook_event_name"] = json!(HookEventName::PreToolUse.as_str());
                    serde_json::to_vec(&out).ok().map(|bytes| (HookEventName::PreToolUse, bytes))
                })
                .collect()
        }
        HookEventName::PostToolUse => {
            let Some(tool_name) = non_empty_str(&payload, "tool_name") else { return Vec::new() };
            if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                return Vec::new();
            }
            let tool_input = object.get("tool_input").unwrap_or(&Value::Null);
            let Some((tool, input)) = normalize_tools(&tool_name, tool_input).into_iter().next() else {
                return Vec::new();
            };
            let mut out = base_obj();
            out["tool_name"] = json!(tool);
            out["tool_input"] = input;
            out["tool_use_id"] = json!(non_empty_str(&payload, "tool_use_id"));
            let failed_err = object.get("error").and_then(non_empty_error).or_else(|| {
                response_exit_code(&payload)
                    .filter(|&code| code != 0)
                    .map(|code| format!("Exit code {code}"))
            });
            let inner = if let Some(err) = failed_err {
                out["error"] = json!(err);
                HookEventName::PostToolUseFailure
            } else {
                match object.get("tool_response") {
                    Some(Value::Object(map)) => out["tool_response"] = Value::Object(map.clone()),
                    Some(Value::String(s)) => out["tool_response"] = json!({ "stdout": s }),
                    _ => {}
                }
                HookEventName::PostToolUse
            };
            out["hook_event_name"] = json!(inner.as_str());
            serde_json::to_vec(&out).ok().map(|bytes| vec![(inner, bytes)]).unwrap_or_default()
        }
        HookEventName::PostToolUseFailure => {
            let Some(tool_name) = non_empty_str(&payload, "tool_name") else { return Vec::new() };
            if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                return Vec::new();
            }
            let tool_input = object.get("tool_input").unwrap_or(&Value::Null);
            let Some((tool, input)) = normalize_tools(&tool_name, tool_input).into_iter().next() else {
                return Vec::new();
            };
            let mut out = base_obj();
            out["tool_name"] = json!(tool);
            out["tool_input"] = input;
            out["tool_use_id"] = json!(non_empty_str(&payload, "tool_use_id"));
            if let Some(err) = object.get("error").and_then(non_empty_error) {
                out["error"] = json!(err);
            }
            out["hook_event_name"] = json!(HookEventName::PostToolUseFailure.as_str());
            serde_json::to_vec(&out)
                .ok()
                .map(|bytes| vec![(HookEventName::PostToolUseFailure, bytes)])
                .unwrap_or_default()
        }
        HookEventName::Stop => {
            let mut out = base_obj();
            let active = object.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false);
            out["stop_hook_active"] = json!(active);
            if let Some(msg) = non_empty_str(&payload, "last_assistant_message") {
                out["last_assistant_message"] = json!(msg);
            }
            out["hook_event_name"] = json!(HookEventName::Stop.as_str());
            serde_json::to_vec(&out)
                .ok()
                .map(|bytes| vec![(HookEventName::Stop, bytes)])
                .unwrap_or_default()
        }
    }
}

/// Translates a Codex CLI JSON hook payload into Claude-shaped event bytes.
/// Returns `None` for invalid JSON or unsupported tools (fail open).
///
/// For multi-file `apply_patch` payloads, returns the first target path;
/// `handle` evaluates every target path in the patch.
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    translate_inputs(event, stdin).into_iter().next()
}

fn extract_system_message(output: &HookOutput) -> Option<String> {
    if output.exit_code != 0 || output.stdout.is_empty() {
        return None;
    }
    let value: Value = serde_json::from_str(&output.stdout).ok()?;
    let msg = value.get("systemMessage")?.as_str()?.trim();
    (!msg.is_empty()).then(|| msg.to_owned())
}

/// Translates a Claude-shaped `HookOutput` into the Codex CLI output contract:
/// - `PreToolUse` Deny -> exit 0 + `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"..."}}`;
/// - `Stop` Block -> exit 0 + `{"decision":"block","reason":"..."}`;
/// - `Warn` / notices -> exit 0 + `{"systemMessage":"..."}`;
/// - `Allow` -> silent (exit 0).
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    let sys_msg = |msg: String| HookOutput {
        exit_code: 0,
        stdout: json!({ "systemMessage": msg }).to_string(),
        stderr: String::new(),
    };

    match event {
        HookEventName::PreToolUse => {
            if let Ok(value) = serde_json::from_str::<Value>(&output.stdout) {
                let specific = &value["hookSpecificOutput"];
                if matches!(specific["permissionDecision"].as_str(), Some("deny" | "ask")) {
                    if let Some(reason) = specific["permissionDecisionReason"]
                        .as_str()
                        .filter(|r| !r.trim().is_empty())
                    {
                        return HookOutput {
                            exit_code: 0,
                            stdout: json!({
                                "hookSpecificOutput": {
                                    "hookEventName": "PreToolUse",
                                    "permissionDecision": "deny",
                                    "permissionDecisionReason": reason,
                                }
                            })
                            .to_string(),
                            stderr: String::new(),
                        };
                    }
                }
                if let Some(msg) = value
                    .get("systemMessage")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return sys_msg(msg.to_owned());
                }
            }
            HookOutput::silent()
        }
        HookEventName::Stop => {
            if output.exit_code == 2 && !output.stderr.trim().is_empty() {
                return HookOutput {
                    exit_code: 0,
                    stdout: json!({ "decision": "block", "reason": output.stderr }).to_string(),
                    stderr: String::new(),
                };
            }
            if let Some(msg) = extract_system_message(output) {
                return sys_msg(msg);
            }
            HookOutput::silent()
        }
        HookEventName::SessionStart => match extract_system_message(output) {
            Some(msg) => sys_msg(msg),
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

    fn temp_write_rule_repo(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ratchet-codex-unit-{tag}-{}-{n}", std::process::id()));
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
            r#"ratchet: 1
checks:
  - id: no-lockfile-edit
    kind: action
    from: { source: AGENTS.md, quote: "Do not hand-edit pnpm-lock.yaml" }
    level: enforce
    match: { write: ["pnpm-lock.yaml"] }
    message: "Do not hand-edit pnpm-lock.yaml."
    tests:
      match: ["pnpm-lock.yaml"]
      no_match: ["src/a.ts"]
  - id: no-env-write
    kind: action
    from: { source: AGENTS.md, quote: "Never write .env files" }
    level: enforce
    match: { write: [".env", ".env.*"] }
    message: "Never edit .env files."
    tests:
      match: [".env", ".env.local"]
      no_match: ["src/a.ts"]
"#,
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        dir
    }

    #[test]
    fn translates_deny_warn_allow_and_stop_block() {
        let denied = translate_output(HookEventName::PreToolUse, &HookOutput::deny("Use pnpm."));
        assert_eq!(denied.exit_code, 0);
        assert!(denied.stderr.is_empty());
        assert_eq!(
            serde_json::from_str::<Value>(&denied.stdout).unwrap(),
            json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": "Use pnpm.",
                }
            })
        );

        let warned = translate_output(
            HookEventName::PreToolUse,
            &HookOutput::system_message(&["ratchet: [no-yarn] Use pnpm. Not blocking.".into()]),
        );
        assert_eq!(warned.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&warned.stdout).unwrap(),
            json!({ "systemMessage": "ratchet: [no-yarn] Use pnpm. Not blocking." })
        );

        assert_eq!(translate_output(HookEventName::PreToolUse, &HookOutput::silent()), HookOutput::silent());

        let blocked = translate_output(HookEventName::Stop, &HookOutput::stop_block("Run pnpm test."));
        assert_eq!(blocked.exit_code, 0);
        assert!(blocked.stderr.is_empty());
        assert_eq!(
            serde_json::from_str::<Value>(&blocked.stdout).unwrap(),
            json!({ "decision": "block", "reason": "Run pnpm test." })
        );
    }

    #[test]
    fn translates_codex_inputs_including_array_commands_and_nonzero_post() {
        let pre = json!({
            "session_id": "s1",
            "cwd": "/repo",
            "tool_name": "shell",
            "tool_input": { "command": ["bash", "-lc", "npm install"] }
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&pre).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["tool_name"], "Bash");
        assert_eq!(parsed["tool_input"]["command"], "npm install");

        let post_fail = json!({
            "session_id": "s1",
            "cwd": "/repo",
            "tool_name": "Bash",
            "tool_input": { "command": "pnpm test" },
            "tool_response": { "stdout": "FAIL", "exit_code": 1 }
        });
        let (ev, _) = translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&post_fail).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUseFailure);
    }

    #[test]
    fn extracts_all_apply_patch_header_paths() {
        let patch = "*** Begin Patch\r\n\
*** Update File: src/a.ts\r\n\
@@\r\n\
-old\r\n\
+new\r\n\
*** Add File: .env\r\n\
+SECRET=1\r\n\
*** Delete File: pnpm-lock.yaml\r\n\
*** Update File: src/b.ts\r\n\
*** Move to: .env.local\r\n\
*** End Patch\r\n";
        assert_eq!(
            extract_apply_patch_paths(patch),
            vec!["src/a.ts", ".env", "pnpm-lock.yaml", "src/b.ts", ".env.local"]
        );
    }

    #[test]
    fn apply_patch_denies_when_any_target_path_matches_write_rule() {
        let dir = temp_write_rule_repo("apply-patch");
        let opts = Options { harness: Harness::Codex, ..Options::default() };

        // Allowed patch touching only src/a.ts.
        let ok_patch = json!({
            "session_id": "cx-patch",
            "cwd": dir,
            "tool_name": "apply_patch",
            "tool_input": {
                "command": "*** Begin Patch\n*** Update File: src/a.ts\n@@\n-1\n+2\n*** End Patch"
            }
        });
        let ok_out = handle(HookEventName::PreToolUse, &serde_json::to_vec(&ok_patch).unwrap(), &opts);
        assert_eq!(ok_out, HookOutput::silent());

        // Multi-file patch: benign first file + forbidden second file (pnpm-lock.yaml).
        let lock_patch = json!({
            "session_id": "cx-patch",
            "cwd": dir,
            "tool_name": "apply_patch",
            "tool_input": {
                "command": "*** Begin Patch\n*** Update File: src/a.ts\n@@\n-1\n+2\n*** Update File: pnpm-lock.yaml\n@@\n-a\n+b\n*** End Patch"
            }
        });
        let lock_out = handle(HookEventName::PreToolUse, &serde_json::to_vec(&lock_patch).unwrap(), &opts);
        assert_eq!(lock_out.exit_code, 0, "{lock_out:?}");
        assert!(lock_out.stderr.is_empty());
        let lv: Value = serde_json::from_str(&lock_out.stdout).unwrap();
        assert_eq!(lv["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(lv["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(
            lv["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains("pnpm-lock.yaml"),
            "{lv}"
        );

        // Add File targeting .env is caught and denied.
        let env_patch = json!({
            "session_id": "cx-patch",
            "cwd": dir,
            "tool_name": "apply_patch",
            "tool_input": {
                "command": "*** Begin Patch\n*** Add File: .env\n+TOKEN=abc\n*** End Patch"
            }
        });
        let env_out = handle(HookEventName::PreToolUse, &serde_json::to_vec(&env_patch).unwrap(), &opts);
        assert_eq!(env_out.exit_code, 0, "{env_out:?}");
        let ev: Value = serde_json::from_str(&env_out.stdout).unwrap();
        assert_eq!(ev["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(
            ev["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains(".env"),
            "{ev}"
        );

        // Move to targeting .env.local is also caught and denied.
        let move_patch = json!({
            "session_id": "cx-patch",
            "cwd": dir,
            "tool_name": "apply_patch",
            "tool_input": {
                "command": "*** Begin Patch\n*** Update File: src/a.ts\n*** Move to: .env.local\n*** End Patch"
            }
        });
        let move_out = handle(HookEventName::PreToolUse, &serde_json::to_vec(&move_patch).unwrap(), &opts);
        assert_eq!(move_out.exit_code, 0, "{move_out:?}");
        let mv: Value = serde_json::from_str(&move_out.stdout).unwrap();
        assert_eq!(mv["hookSpecificOutput"]["permissionDecision"], "deny");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
