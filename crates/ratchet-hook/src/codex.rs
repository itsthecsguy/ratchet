//! The Codex CLI adapter: `ratchet hook <Event> --harness codex`.
//!
//! In: JSON with `{tool_name, tool_input, session_id, cwd}` (and optional
//! `tool_use_id`, `transcript_path`, `tool_response`, `error`, `exit_code`,
//! `stop_hook_active`, `last_assistant_message`).
//!
//! For `apply_patch` / `ApplyPatch`, `tool_input.command` contains a patch body
//! with `*** Update File: ...`, `*** Add File: ...`, `*** Delete File: ...`,
//! and `*** Move to: ...` headers; every target path is evaluated against write
//! rules in a single batched pass against one loaded plan so any matching path
//! denies the call.
//!
//! Out (always exit 0 for structured JSON decisions):
//! - `PreToolUse` Deny -> exit 0 + `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"..."}}`;
//! - `Stop` Block -> exit 0 + `{"decision":"block","reason":"..."}`;
//! - `Warn` / user notices -> exit 0 + `{"systemMessage":"..."}`;
//! - `Allow` / `PostToolUse` / errors -> empty stdout/stderr + exit 0.

use std::time::Instant;

use ratchet_core::freshness;
use ratchet_core::types::{HookEventName, HookOutput, Kind, Plan, PreToolUseInput, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::translate::{
    extract_exit_code, extract_system_message, extract_write_path, first_non_empty_str,
    json_output, non_empty_error, non_empty_str, parse_claude_pre_tool_output, run_adapter_entry,
    take_post_response, translate_input_bytes, EventMeta, HookTranslator, NormalizedTool,
    PreToolDecision, TranslatedEvent, Translation,
};
use crate::{Harness, Options};

pub use ratchet_io::codex::HARNESS_ARG;

const SHELL_TOOLS: [&str; 4] = ["Bash", "shell", "shell_command", "exec_command"];
const EXTRA_WRITE_TOOLS: [&str; 2] = ["write_file", "edit_file"];
const EXTRA_READ_TOOLS: [&str; 2] = ["read", "view"];
const APPLY_PATCH_TOOLS: [&str; 2] = ["apply_patch", "ApplyPatch"];
const WRITE_PATH_KEYS: [&str; 4] = ["file_path", "notebook_path", "path", "target_file"];

struct CodexTranslator;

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
    run_adapter_entry(&CodexTranslator, event, stdin, options, arm_watchdog, started)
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

pub(crate) const EXIT_UNVERIFIED: &str = "Ratchet could not verify the test command exit status";

const CAPTURE_START: &str = "(\n";
const CAPTURE_END: &str = "\n)\nratchet_test_exit=$?\n";

fn exit_marker(session_id: &str, tool_use_id: &str, command: &str) -> String {
    let mut hash = Sha256::new();
    for field in [session_id, tool_use_id, command] {
        hash.update(field.len().to_le_bytes());
        hash.update(field);
    }
    format!("__RATCHET_TEST_EXIT_{:x}__=", hash.finalize())
}

fn wrap_command(command: &str, marker: &str) -> String {
    format!("{CAPTURE_START}{command}{CAPTURE_END}printf '\\n{marker}%s\\n' \"$ratchet_test_exit\"\nexit \"$ratchet_test_exit\"")
}

pub(crate) fn capture_test_exit(plan: &Plan, input: &PreToolUseInput, output: HookOutput) -> HookOutput {
    if !cfg!(unix) || !SHELL_TOOLS.contains(&input.tool_name.as_str()) || input.session_id.is_empty() {
        return output;
    }
    let Some(command) = input.tool_input.command.as_deref() else { return output };
    let Some(tool_id) = input.tool_use_id.as_deref().filter(|id| !id.is_empty()) else { return output };
    let decision = parse_claude_pre_tool_output(&output);
    if !matches!(decision, PreToolDecision::Allow | PreToolDecision::Warn(_))
        || output.exit_code != 0
        || !freshness::could_match_any_freshness_command(plan, command)
    {
        return output;
    }

    let commands = ratchet_shell::parse(command);
    let matches_test = plan.rules_of(Kind::Freshness)
        .filter_map(|rule| rule.freshness())
        .any(|spec| freshness::classify_test_run(&commands, &spec.commands).is_some());
    if !matches_test {
        return output;
    }
    let marker = exit_marker(&input.session_id, tool_id, command);
    let mut response = json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": { "command": wrap_command(command, &marker) }
        }
    });
    if let PreToolDecision::Warn(msg) = decision {
        response["systemMessage"] = json!(msg);
    }
    json_output(response)
}

/// Codex can report the original or the updated command in PostToolUse.
/// Match the entire wrapper before stripping it and accept only a final
/// status line bound to the session, the tool call and the original command.
fn captured_status(meta: &EventMeta, command: &str, response: Option<&Value>) -> (String, Option<i64>) {
    let Some(id) = meta.tool_use_id.as_deref().filter(|id| !id.is_empty()) else {
        return (command.to_owned(), None);
    };
    let original = command.strip_prefix(CAPTURE_START)
        .and_then(|inner| inner.rsplit_once(CAPTURE_END))
        .map(|(original, _)| original)
        .filter(|original| wrap_command(original, &exit_marker(&meta.session_id, id, original)) == command)
        .unwrap_or(command);
    let marker = exit_marker(&meta.session_id, id, original);
    let status = response
        .and_then(|v| v.as_str().or_else(|| v.get("stdout").and_then(Value::as_str)))
        .and_then(|stdout| stdout.lines().last())
        .and_then(|line| line.strip_prefix(&marker))
        .and_then(|code| code.parse::<u8>().ok())
        .map(i64::from);
    (original.to_owned(), status)
}

fn patch_text_of(tool_input: &Value) -> Option<&str> {
    match tool_input {
        Value::String(s) if !s.is_empty() => Some(s.as_str()),
        Value::Object(_) => ["command", "patch", "input"]
            .iter()
            .find_map(|k| tool_input.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())),
        _ => None,
    }
}

fn extract_apply_patch_targets(tool_input: &Value) -> Vec<String> {
    if let Some(text) = patch_text_of(tool_input) {
        let paths = extract_apply_patch_paths(text);
        if !paths.is_empty() {
            return paths;
        }
    }
    extract_write_path(tool_input, &WRITE_PATH_KEYS).into_iter().collect()
}

fn extract_apply_patch_added_content(tool_input: &Value) -> Option<String> {
    let patch_text = patch_text_of(tool_input)?;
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
    (!added.is_empty()).then(|| added.join("\n"))
}

fn normalize_codex_single(tool_name: &str, tool_input: Value) -> Option<NormalizedTool> {
    if SHELL_TOOLS.contains(&tool_name) {
        let command = extract_shell_command(&tool_input)?;
        let bg = tool_input.get("run_in_background").and_then(Value::as_bool);
        return Some(NormalizedTool::bash(command, bg));
    }
    if let Some(&canonical) = WRITE_TOOLS.iter().find(|&&t| t == tool_name) {
        return Some(NormalizedTool::write(canonical, extract_write_path(&tool_input, &WRITE_PATH_KEYS)?, Some(tool_input)));
    }
    if EXTRA_WRITE_TOOLS.contains(&tool_name) {
        return Some(NormalizedTool::write("Write", extract_write_path(&tool_input, &WRITE_PATH_KEYS)?, Some(tool_input)));
    }
    if READ_TOOLS.contains(&tool_name) || EXTRA_READ_TOOLS.contains(&tool_name) {
        return Some(NormalizedTool::read(extract_write_path(&tool_input, &WRITE_PATH_KEYS)?));
    }
    (!tool_name.is_empty()).then(|| NormalizedTool::other(tool_name.to_owned(), tool_input))
}

impl HookTranslator for CodexTranslator {
    fn harness(&self) -> Harness {
        Harness::Codex
    }

    fn translate_value(&self, event: HookEventName, payload: &mut Value) -> Option<Translation> {
        let meta = EventMeta {
            session_id: first_non_empty_str(payload, &["session_id", "thread_id", "conversation_id"])
                .unwrap_or_default(),
            cwd: non_empty_str(payload, "cwd").unwrap_or_default(),
            transcript_path: non_empty_str(payload, "transcript_path"),
            tool_use_id: non_empty_str(payload, "tool_use_id"),
        };

        match event {
            HookEventName::SessionStart => Some(Translation::single(meta.session_start())),
            HookEventName::PreToolUse => {
                let tool_name = non_empty_str(payload, "tool_name")?;
                let tool_input = payload.as_object_mut()?.shift_remove("tool_input").unwrap_or(Value::Null);
                if APPLY_PATCH_TOOLS.contains(&tool_name.as_str()) {
                    let targets = extract_apply_patch_targets(&tool_input);
                    if targets.is_empty() {
                        return None;
                    }
                    let added = extract_apply_patch_added_content(&tool_input);
                    let batch: Vec<TranslatedEvent> = targets
                        .into_iter()
                        .map(|path| meta.clone().pre_tool_write(path, added.clone()))
                        .collect();
                    return Some(Translation::Batch(batch));
                }
                Some(Translation::single(meta.pre_tool(normalize_codex_single(&tool_name, tool_input)?)))
            }
            HookEventName::PostToolUse | HookEventName::PostToolUseFailure => {
                let tool_name = non_empty_str(payload, "tool_name")?;
                if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                    return None;
                }
                let tool_input = payload.as_object_mut()?.shift_remove("tool_input").unwrap_or(Value::Null);
                let command = extract_shell_command(&tool_input)?;
                let (command, captured) = captured_status(&meta, &command, payload.get("tool_response"));
                let norm = NormalizedTool::bash(command, tool_input.get("run_in_background").and_then(Value::as_bool));
                let error = payload.get("error").and_then(non_empty_error);
                let structured = extract_exit_code(payload, &["tool_response"]);
                let status = structured.filter(|code| *code != 0)
                    .or(captured).or(structured);
                let ev = match (event, error, status) {
                    (HookEventName::PostToolUseFailure, error, _) => meta.post_tool_failure(norm, error),
                    (_, Some(error), _) => meta.post_tool_failure(norm, Some(error)),
                    (_, None, Some(0)) => meta.post_tool(norm, take_post_response(payload, &["tool_response"])),
                    (_, None, Some(code)) => meta.post_tool_failure(norm, Some(format!("Exit code {code}"))),
                    _ => meta.post_tool_failure(norm, Some(EXIT_UNVERIFIED.to_owned())),
                };
                Some(Translation::single(ev))
            }
            HookEventName::Stop => {
                let active = payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false);
                Some(Translation::single(meta.stop(active, non_empty_str(payload, "last_assistant_message"))))
            }
        }
    }

    fn translate_output(&self, event: HookEventName, output: &HookOutput) -> HookOutput {
        translate_output(event, output)
    }
}

/// Translates a Codex CLI JSON hook payload into Claude-shaped event bytes.
/// Returns `None` for invalid JSON or unsupported tools (fail open).
///
/// For multi-file `apply_patch` payloads, returns the first target path;
/// `handle` evaluates every target path in the patch against a single loaded plan.
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    translate_input_bytes(&CodexTranslator, event, stdin)
}

/// Translates a Claude-shaped `HookOutput` into the Codex CLI output contract:
/// - `PreToolUse` Deny -> exit 0 + `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"..."}}`;
/// - `Stop` Block -> exit 0 + `{"decision":"block","reason":"..."}`;
/// - `Warn` / notices -> exit 0 + `{"systemMessage":"..."}`;
/// - `Allow` -> silent (exit 0).
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    let sys_msg = |msg: String| json_output(json!({ "systemMessage": msg }));

    match event {
        HookEventName::PreToolUse => {
            if serde_json::from_str::<Value>(&output.stdout).is_ok_and(|v| {
                v.pointer("/hookSpecificOutput/updatedInput/command").and_then(Value::as_str).is_some()
            }) {
                return output.clone();
            }
            match parse_claude_pre_tool_output(output) {
                PreToolDecision::Deny(reason) | PreToolDecision::Ask(reason) => json_output(json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": reason,
                    }
                })),
                PreToolDecision::Warn(msg) => sys_msg(msg),
                PreToolDecision::Allow => HookOutput::silent(),
            }
        }
        HookEventName::Stop => {
            if output.exit_code == 2 && !output.stderr.trim().is_empty() {
                return json_output(json!({ "decision": "block", "reason": output.stderr }));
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
    fn text_only_post_requires_the_exit_record_for_that_call() {
        let session = "test-session";
        let call = "test-call";
        let command = "bash ./test.sh";
        let marker = exit_marker(session, call, command);
        let wrapped = wrap_command(command, &marker);
        for (input, response, event) in [
            (command, "test returned text only".to_owned(), HookEventName::PostToolUseFailure),
            (command, format!("{marker}0\nunverified trailing output"), HookEventName::PostToolUseFailure),
            (command, format!("all tests passed\n{marker}0\n"), HookEventName::PostToolUse),
            (wrapped.as_str(), format!("test failed\n{marker}1\n"), HookEventName::PostToolUseFailure),
        ] {
            let post = json!({
                "session_id": session,
                "tool_use_id": call,
                "cwd": "/repo",
                "tool_name": "Bash",
                "tool_input": { "command": input },
                "tool_response": response
            });
            let (actual, bytes) = translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&post).unwrap()).unwrap();
            assert_eq!(actual, event, "{post}");
            let translated: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(translated["tool_input"]["command"], command);
        }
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

    #[test]
    fn apply_patch_batch_handles_many_files_and_collects_warnings() {
        let dir = temp_write_rule_repo("apply-patch-batch");
        std::fs::write(
            dir.join(".ratchet/checks.yaml"),
            r#"ratchet: 1
checks:
  - id: warn-generated
    kind: action
    from: { source: AGENTS.md, quote: "Avoid editing generated files" }
    level: warn
    match: { write: ["gen/*.ts"] }
    message: "Generated file touched."
    tests:
      match: ["gen/a.ts"]
      no_match: ["src/a.ts"]
  - id: deny-env
    kind: action
    from: { source: AGENTS.md, quote: "Never write .env" }
    level: enforce
    match: { write: [".env"] }
    message: "Never edit .env."
    tests:
      match: [".env"]
      no_match: ["src/a.ts"]
"#,
        )
        .unwrap();
        let opts = Options { harness: Harness::Codex, ..Options::default() };

        // 20-file patch touching benign files + two warned files -> allowed with deduplicated warning.
        let mut patch = String::from("*** Begin Patch\n");
        for i in 0..18 {
            patch.push_str(&format!("*** Update File: src/f{i}.ts\n@@\n-1\n+2\n"));
        }
        patch.push_str("*** Update File: gen/a.ts\n@@\n-1\n+2\n");
        patch.push_str("*** Update File: gen/b.ts\n@@\n-1\n+2\n");
        patch.push_str("*** End Patch");
        let payload = json!({
            "session_id": "cx-batch",
            "cwd": dir,
            "tool_name": "apply_patch",
            "tool_input": { "command": patch }
        });
        let out = handle(HookEventName::PreToolUse, &serde_json::to_vec(&payload).unwrap(), &opts);
        assert_eq!(out.exit_code, 0, "{out:?}");
        let v: Value = serde_json::from_str(&out.stdout).unwrap();
        let msg = v["systemMessage"].as_str().unwrap();
        assert!(msg.contains("warn-generated"), "{msg}");
        assert_eq!(msg.matches("warn-generated").count(), 1, "should warn once per session: {msg}");

        // 20-file patch where the 20th file is `.env` -> denied.
        let mut deny_patch = String::from("*** Begin Patch\n");
        for i in 0..19 {
            deny_patch.push_str(&format!("*** Update File: src/f{i}.ts\n@@\n-1\n+2\n"));
        }
        deny_patch.push_str("*** Add File: .env\n+SECRET=1\n*** End Patch");
        let deny_payload = json!({
            "session_id": "cx-batch",
            "cwd": dir,
            "tool_name": "apply_patch",
            "tool_input": { "command": deny_patch }
        });
        let deny_out = handle(HookEventName::PreToolUse, &serde_json::to_vec(&deny_payload).unwrap(), &opts);
        assert_eq!(deny_out.exit_code, 0);
        let dv: Value = serde_json::from_str(&deny_out.stdout).unwrap();
        assert_eq!(dv["hookSpecificOutput"]["permissionDecision"], "deny", "{dv}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
