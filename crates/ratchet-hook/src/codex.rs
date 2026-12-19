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
//! - `Allow` / `PostToolUse` / errors -> empty stdout/stderr + exit 0;
//! - `capture_exit: yes` on a `require:` rule (Unix): a test call that rule
//!   recognises, allowed with nothing to say, -> exit 0 +
//!   `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","updatedInput":{...}}}`
//!   with the command wrapped so its exit status is printed on a last line
//!   that `PostToolUse` reads (see `capture_exit`).

use std::time::Instant;

use ratchet_core::freshness;
use ratchet_core::types::{HookEventName, HookOutput, Kind, Level, PreToolUseInput, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::translate::{
    extract_exit_code, extract_system_message, extract_write_path, first_non_empty_str,
    json_output, non_empty_error, non_empty_str, parse_claude_pre_tool_output, run_adapter_entry,
    take_post_response, translate_input_bytes, EventMeta, HookTranslator, NormalizedTool,
    PreToolDecision, TranslatedEvent, Translation,
};
use crate::runtime::{Ctx, ToolExtra};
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
    ratchet_shell::apply_patch_paths(patch)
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

/// The command line of a shell call: the `command` (or `cmd`) string, or an
/// argv array (`["bash", "-lc", "npm install"]`) written as a command line.
fn extract_shell_command(tool_input: &Value) -> Option<String> {
    shell_command_forms(tool_input).map(|(line, _)| line)
}

/// `extract_shell_command`, plus, for an argv array whose words need
/// quoting, the words joined as 0.3.0 joined them (`parts.join(" ")`).
///
/// The array is a program and its arguments, so each word is quoted for
/// the shell (`["/bin/zsh", "-lc", "cargo publish"]` is
/// `/bin/zsh -lc 'cargo publish'`, and the lexer reads the script inside).
/// The unquoted join is kept as a second reading for `PreToolUse`, so a
/// call that reading denied is still denied.
fn shell_command_forms(tool_input: &Value) -> Option<(String, Option<String>)> {
    if let Some(cmd) = non_empty_str(tool_input, "command").or_else(|| non_empty_str(tool_input, "cmd")) {
        return Some((cmd, None));
    }
    let arr = tool_input.get("command").and_then(Value::as_array)?;
    let parts: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
    if parts.is_empty() {
        return None;
    }
    // `["bash", "-lc", "npm install"]` -> unwrap the script argument directly.
    if parts.len() >= 3
        && matches!(parts[0], "sh" | "bash" | "zsh" | "/bin/sh" | "/bin/bash")
        && matches!(parts[1], "-c" | "-lc")
    {
        return Some((parts[2].to_owned(), None));
    }
    let quoted: Vec<String> = parts
        .iter()
        .enumerate()
        .map(|(i, p)| if i > 0 && is_plain_assignment(p) { (*p).to_owned() } else { quote_word(p) })
        .collect();
    let line = quoted.join(" ");
    let joined = parts.join(" ");
    let legacy = (joined != line).then_some(joined);
    Some((line, legacy))
}

/// The working directory a shell call names for itself (`workdir`, or
/// `working_directory` as a `local_shell` action names it), unless it is
/// the event's `cwd`. Codex 0.177 sends the call's directory as the event's
/// `cwd` and no `workdir`; an older or other client may send it here.
fn call_workdir(tool_input: &Value, cwd: &str) -> Option<String> {
    let dir = non_empty_str(tool_input, "workdir").or_else(|| non_empty_str(tool_input, "working_directory"))?;
    let same = !cwd.is_empty() && (dir == cwd || dir.trim_end_matches('/') == cwd.trim_end_matches('/'));
    if same || dir == "." {
        return None;
    }
    // This is a literal path, not a shell operand. A synthetic `cd` would
    // lose Windows drive paths and names containing glob characters.
    let path = std::path::Path::new(cwd).join(dir);
    let path = if path.is_absolute() { path } else { std::env::current_dir().ok()?.join(path) };
    path.into_os_string().into_string().ok()
}

/// `NAME=value` with a name the shell takes for one and a value of bytes it
/// takes literally. After the program it is an ordinary word, so it is
/// left bare: in quotes it would read as a program after `env`
/// (`env 'FOO=1' bash -c ...`). The program word itself is always quoted.
fn is_plain_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, value)| {
        name.bytes().next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'@' | b'%' | b'+' | b','))
    })
}

/// One argv word as the shell reads it back: bare when it holds only
/// characters the shell takes literally, else in single quotes.
fn quote_word(word: &str) -> String {
    let bare = !word.is_empty()
        && word.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'@' | b'%' | b'+' | b','));
    if bare {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// The exit status of a finished shell call, where the payload has one: at
/// the top level, in `tool_response`, or in `tool_response.metadata`.
fn codex_exit_code(payload: &Value) -> Option<i64> {
    extract_exit_code(payload, &["tool_response"])
        .or_else(|| payload.pointer("/tool_response/metadata/exit_code").and_then(Value::as_i64))
}

/// Sets `EXIT_STATUS_UNKNOWN` on the translated response (an empty object
/// when the payload had no usable `tool_response`).
fn mark_exit_unknown(response: &mut Option<Value>) {
    let value = response.get_or_insert_with(|| json!({}));
    if let Some(map) = value.as_object_mut() {
        map.insert(crate::stop::EXIT_STATUS_UNKNOWN.to_owned(), Value::Bool(true));
    }
}

/// A digest of the session, the tool call and the original command: the
/// marker of a wrapped call carries it, so the output of another call is
/// not taken for this one's. It is no secret: the wrapper's script holds
/// it, and the command can read that script and print the line itself.
/// So a marker counts only for a call this session's `PreToolUse` rewrote
/// (`capture_key`), and the output is read as well
/// (`freshness::evidence_with_captured_exit`).
fn marker_digest(session_id: &str, tool_use_id: &str, command: &str) -> String {
    let mut hash = Sha256::new();
    for field in [session_id, tool_use_id, command] {
        hash.update((field.len() as u64).to_le_bytes());
        hash.update(field.as_bytes());
    }
    format!("{:x}", hash.finalize())
}

/// The last line of a wrapped test call starts with this, then the exit
/// status.
fn exit_marker(session_id: &str, tool_use_id: &str, command: &str) -> String {
    format!("{MARKER_PREFIX}{}{MARKER_END}", marker_digest(session_id, tool_use_id, command))
}

const MARKER_PREFIX: &str = "__RATCHET_EXIT_";
const MARKER_END: &str = "__=";
const WRAP_HEAD: &str = "( eval '";
const WRAP_STATUS: &str = "' )\nratchet_exit=$?\n";

/// `command` run in a subshell through `eval` of its single-quoted text (so
/// nothing in it can close the subshell early), then the marker line with
/// its exit status, then that status again as the call's own.
fn wrap_command(command: &str, marker: &str) -> String {
    format!(
        "{WRAP_HEAD}{}{WRAP_STATUS}printf '\\n%s%s\\n' '{marker}' \"$ratchet_exit\"\nexit \"$ratchet_exit\"",
        command.replace('\'', "'\\''")
    )
}

/// The original command of a call `capture_exit` wrapped for this session
/// and tool call: `None` unless re-wrapping it gives `command` exactly.
fn unwrap_command(command: &str, session_id: &str, tool_use_id: &str) -> Option<String> {
    let (quoted, _) = command.strip_prefix(WRAP_HEAD)?.rsplit_once(WRAP_STATUS)?;
    let original = quoted.replace("'\\''", "'");
    (wrap_command(&original, &exit_marker(session_id, tool_use_id, &original)) == command).then_some(original)
}

/// The output of a call without its last line, and that line (a `\r\n`
/// line end, as a terminal writes it, is taken as a line end). The line
/// break before the last line is left out of both.
pub(crate) fn split_last_line(text: &str) -> (&str, &str) {
    let body = text.strip_suffix('\n').unwrap_or(text);
    let body = body.strip_suffix('\r').unwrap_or(body);
    let (head, last) = body.rsplit_once('\n').unwrap_or(("", body));
    (head.strip_suffix('\r').unwrap_or(head), last)
}

/// `PostToolUse` of a shell call: the original command when `capture_exit`
/// wrapped it, and, when the last line of the output is the marker of
/// this call, the status on it with the marker's digest. That status is
/// only a candidate: the translator has neither the plan nor the session,
/// so `record_evidence` decides whether it counts (`CAPTURED_EXIT_STATUS`),
/// and the output is left as it is. No digest is computed for a call that
/// is not wrapped and does not end with a marker-like line.
fn take_captured_exit(meta: &EventMeta, command: &str, response: Option<&Value>) -> (Option<String>, Option<(i64, String)>) {
    let Some(id) = meta.tool_use_id.as_deref().filter(|id| !id.is_empty() && !meta.session_id.is_empty()) else {
        return (None, None);
    };
    let text = match response {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(Value::Object(map)) => map.get("stdout").and_then(Value::as_str),
        _ => None,
    };
    let wrapped = command.starts_with(WRAP_HEAD);
    let last = text.map(|t| split_last_line(t).1).filter(|last| last.starts_with(MARKER_PREFIX));
    if !wrapped && last.is_none() {
        return (None, None);
    }
    let original = if wrapped { unwrap_command(command, &meta.session_id, id) } else { None };
    let digest = marker_digest(&meta.session_id, id, original.as_deref().unwrap_or(command));
    let status = last
        .and_then(|last| last.strip_prefix(MARKER_PREFIX)?.strip_prefix(digest.as_str())?.strip_prefix(MARKER_END))
        .and_then(|status| status.parse::<u8>().ok());
    (original, status.map(|status| (i64::from(status), digest)))
}

/// Puts the candidate status of `take_captured_exit` on the translated
/// response, and takes off any such keys the payload brought itself.
fn mark_captured_exit(response: &mut Option<Value>, candidate: Option<(i64, String)>) {
    use crate::stop::{CAPTURED_EXIT_MARKER, CAPTURED_EXIT_STATUS};
    if let Some(map) = response.as_mut().and_then(Value::as_object_mut) {
        map.shift_remove(CAPTURED_EXIT_STATUS);
        map.shift_remove(CAPTURED_EXIT_MARKER);
    }
    let Some((status, digest)) = candidate else { return };
    let value = response.get_or_insert_with(|| json!({}));
    if let Some(map) = value.as_object_mut() {
        map.insert(CAPTURED_EXIT_STATUS.to_owned(), json!(status));
        map.insert(CAPTURED_EXIT_MARKER.to_owned(), Value::String(digest));
    }
}

/// `capture_exit: yes`: a `Bash` call with a command string that a
/// `require:` rule with the key recognises as its test run, and that the
/// rules let through with nothing to say, is allowed with its command
/// wrapped (`wrap_command`). The other fields of the input are kept. A
/// denied, asked or warned call, or one that carries a notice, is never
/// rewritten. Unix only; never from an async handler. The rewrite is
/// recorded in the session (`capture_key`), and only a recorded call's
/// marker counts at `PostToolUse`; when the record cannot be written, the
/// call is not rewritten.
///
/// Cost on the hook path: nothing unless the plan has such a rule; then the
/// substring prefilter, and for a call it lets through one more lex of the
/// command, one SHA-256 of it (O(command length)) and one line appended to
/// the session file (O(1)).
pub(crate) fn capture_exit(ctx: &Ctx<'_>, input: &PreToolUseInput, output: HookOutput) -> HookOutput {
    if !cfg!(unix)
        || ctx.harness != Harness::Codex
        || ctx.quiet
        || ctx.pattern.is_some()
        || output.exit_code != 0
        || !output.stdout.is_empty()
        || !output.stderr.is_empty()
    {
        return output;
    }
    let ToolExtra::Adapter { tool_input: Some(raw), .. } = ctx.tool_extra() else { return output };
    let Some(command) = input.tool_input.command.as_deref() else { return output };
    if raw.get("command").and_then(Value::as_str) != Some(command) || input.session_id.is_empty() {
        return output;
    }
    let Some(id) = input.tool_use_id.as_deref().filter(|id| !id.is_empty()) else { return output };
    let mut specs = ctx
        .plan
        .rules_of(Kind::Freshness)
        .filter(|rule| rule.level != Level::Shadow)
        .filter_map(|rule| rule.freshness())
        .filter(|spec| spec.capture_exit)
        .peekable();
    if specs.peek().is_none() || !freshness::could_match_any_freshness_command(ctx.plan, command) {
        return output;
    }
    let commands = ratchet_shell::parse(command);
    if !specs.any(|spec| freshness::classify_test_run(&commands, &spec.commands).is_some()) {
        return output;
    }
    let digest = marker_digest(&input.session_id, id, command);
    let recorded = ratchet_io::state::append_session(
        ctx.state_dir,
        &input.session_id,
        &ratchet_core::types::SessionEntry::Warned { key: crate::stop::capture_key(&digest) },
    );
    if recorded.is_err() {
        return output;
    }
    let mut updated = Value::clone(raw);
    updated["command"] = Value::String(wrap_command(command, &format!("{MARKER_PREFIX}{digest}{MARKER_END}")));
    json_output(json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": updated,
        }
    }))
}

/// A `capture_exit` rewrite: passed to Codex as it is.
fn is_rewrite(output: &HookOutput) -> bool {
    output.exit_code == 0
        && output.stdout.contains("\"updatedInput\"")
        && serde_json::from_str::<Value>(&output.stdout).is_ok_and(|v| {
            v.pointer("/hookSpecificOutput/permissionDecision").and_then(Value::as_str) == Some("allow")
                && v.pointer("/hookSpecificOutput/updatedInput/command").is_some_and(Value::is_string)
        })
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
                if SHELL_TOOLS.contains(&tool_name.as_str()) {
                    let (line, legacy) = shell_command_forms(&tool_input)?;
                    let bg = tool_input.get("run_in_background").and_then(Value::as_bool);
                    // The first event selects the repository and its plan.
                    // Check both command forms again from the call's own cwd.
                    let mut readings = Vec::new();
                    if let Some(cwd) = call_workdir(&tool_input, &meta.cwd) {
                        let here = EventMeta { cwd, ..meta.clone() };
                        for command in std::iter::once(&line).chain(legacy.as_ref()) {
                            readings.push(here.clone().pre_tool(NormalizedTool::bash(command.clone(), bg)));
                        }
                    }
                    let mut first = meta.clone().pre_tool(NormalizedTool::bash(line, bg));
                    // Only a `Bash` call with a command string can be
                    // rewritten (`capture_exit`); its input is kept for that.
                    if tool_name == "Bash" && legacy.is_none() && tool_input.get("command").is_some_and(Value::is_string) {
                        first.extra_tool_input = Some(tool_input);
                    }
                    // Every reading (an argv array as 0.3.0 joined it, and
                    // each from the working directory) is checked; a deny of
                    // any stands.
                    let mut batch = vec![first];
                    if let Some(joined) = legacy {
                        batch.push(meta.pre_tool(NormalizedTool::bash(joined, bg)));
                    }
                    batch.extend(readings);
                    return Some(if batch.len() == 1 {
                        Translation::single(batch.swap_remove(0))
                    } else {
                        Translation::Batch(batch)
                    });
                }
                Some(Translation::single(meta.pre_tool(normalize_codex_single(&tool_name, tool_input)?)))
            }
            HookEventName::PostToolUse | HookEventName::PostToolUseFailure => {
                let tool_name = non_empty_str(payload, "tool_name")?;
                if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                    return None;
                }
                let tool_input = payload.as_object_mut()?.shift_remove("tool_input").unwrap_or(Value::Null);
                let mut norm = normalize_codex_single(&tool_name, tool_input)?;
                // `capture_exit`: rules and records see the original command,
                // and the marker line of this call gives a candidate status.
                let (original, captured) = match norm.tool_input.command.as_deref() {
                    Some(command) => take_captured_exit(&meta, command, payload.get("tool_response")),
                    None => (None, None),
                };
                if original.is_some() {
                    norm.tool_input.command = original;
                }
                let ev = if event == HookEventName::PostToolUseFailure {
                    meta.post_tool_failure(norm, payload.get("error").and_then(non_empty_error))
                } else {
                    // Codex runs `PostToolUse` after a failing command too, and
                    // `tool_response` is any JSON value: an exit status is not
                    // promised. For a shell call Codex 0.174 sends the output
                    // as one string and nothing else (`ExecCommandToolOutput`
                    // in its `core/src/tools/context.rs`). Without a status
                    // (and without an error) nothing says the command passed,
                    // so the event is marked and the test output decides, as
                    // it does for a piped run.
                    let reported = codex_exit_code(payload);
                    let failed_err = payload.get("error").and_then(non_empty_error).or_else(|| {
                        reported.filter(|&code| code != 0).map(|code| format!("Exit code {code}"))
                    });
                    match failed_err {
                        Some(err) => meta.post_tool_failure(norm, Some(err)),
                        None => {
                            let mut response = take_post_response(payload, &["tool_response"]);
                            if reported.is_none() {
                                mark_exit_unknown(&mut response);
                            }
                            // A status the wrapper printed counts only when
                            // `record_evidence` finds the rewrite recorded.
                            mark_captured_exit(&mut response, captured);
                            meta.post_tool(norm, response)
                        }
                    }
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
        HookEventName::PreToolUse if is_rewrite(output) => output.clone(),
        HookEventName::PreToolUse => match parse_claude_pre_tool_output(output) {
            PreToolDecision::Deny(reason) | PreToolDecision::Ask(reason) => json_output(json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            })),
            PreToolDecision::Warn(msg) => sys_msg(msg),
            PreToolDecision::Allow => HookOutput::silent(),
        },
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

    const PUBLISH_AND_MIGRATIONS: &str = r#"ratchet: 1
checks:
  - id: no-publish
    kind: action
    from: { source: AGENTS.md, quote: "Never run cargo publish" }
    level: enforce
    match: { program: [cargo], subcommand: [publish] }
    message: "The release workflow publishes."
    tests:
      match: ["cargo publish -p x"]
      no_match: ["cargo build"]
  - id: no-migration-edits
    kind: action
    from: { source: AGENTS.md, quote: "Never edit a migration" }
    level: enforce
    match: { write: ["db/migrations/**"] }
    message: "Migrations are append-only."
    tests:
      match: ["db/migrations/001.sql"]
      no_match: ["src/a.ts"]
"#;

    const CAPTURE_EXIT: &str = r#"ratchet: 1
checks:
  - id: no-publish
    kind: action
    from: { source: AGENTS.md, quote: "Never run cargo publish" }
    level: enforce
    match: { program: [cargo], subcommand: [publish] }
    message: "The release workflow publishes."
    tests:
      match: ["cargo publish -p x"]
      no_match: ["cargo build"]
  - id: no-yarn
    kind: action
    from: { source: AGENTS.md, quote: "Do not use yarn." }
    level: warn
    match: { program: [yarn] }
    message: "This repo uses pnpm."
    tests:
      match: ["yarn add x"]
      no_match: ["pnpm add x"]
  - id: tests-fresh
    kind: freshness
    from: { source: AGENTS.md, quote: "cargo test must pass." }
    level: enforce
    when: { changed: ["src/**"] }
    require: { commands: ["cargo test"], accept_scoped: false, capture_exit: true }
    message: "Run cargo test."
    tests:
      - { trace: [{ edit: src/a.rs }, { run: "cargo test", exit: 0 }, { stop: {} }], expect: pass }
      - { trace: [{ run: "cargo test", exit: 0 }, { edit: src/a.rs }, { stop: {} }], expect: fail }
"#;

    fn rewritten(out: &HookOutput) -> Option<Value> {
        let v: Value = serde_json::from_str(&out.stdout).ok()?;
        (v["hookSpecificOutput"]["permissionDecision"] == "allow").then(|| v["hookSpecificOutput"]["updatedInput"].clone())
    }

    /// `capture_exit: yes`: a test call the rule recognises is allowed with
    /// its command wrapped and the rest of its input kept. A denied or
    /// warned call, another command, an argv array, another shell tool and
    /// a call without an id are left as they are, and so is everything
    /// without the key.
    #[test]
    fn a_capture_exit_test_call_is_allowed_with_its_command_wrapped() {
        let dir = temp_repo_with("capture", CAPTURE_EXIT);
        let out = codex_pre(&dir, "Bash", json!({ "command": "cargo test", "workdir": "/w", "timeout_ms": 600 }));
        if cfg!(unix) {
            let updated = rewritten(&out).unwrap_or_else(|| panic!("{out:?}"));
            let wrapped = wrap_command("cargo test", &exit_marker("cx-argv", "c1", "cargo test"));
            assert_eq!(updated, json!({ "command": wrapped, "workdir": "/w", "timeout_ms": 600 }));
            assert!(wrapped.starts_with("( eval 'cargo test' )\nratchet_exit=$?\n"), "{wrapped}");
            assert_eq!(out.exit_code, 0);
        } else {
            assert_eq!(out, HookOutput::silent());
        }

        let denied = codex_pre(&dir, "Bash", json!({ "command": "cargo test && cargo publish" }));
        assert!(is_denied(&denied) && rewritten(&denied).is_none(), "{denied:?}");
        let warned = codex_pre(&dir, "Bash", json!({ "command": "cargo test && yarn add x" }));
        assert!(warned.stdout.contains("systemMessage") && !warned.stdout.contains("updatedInput"), "{warned:?}");
        // The warning is shown once a session; the call is still not rewritten.
        assert_eq!(codex_pre(&dir, "Bash", json!({ "command": "cargo test && yarn add x" })), HookOutput::silent());
        assert_eq!(codex_pre(&dir, "Bash", json!({ "command": "cargo build" })), HookOutput::silent());
        assert_eq!(codex_pre(&dir, "Bash", json!({ "command": ["bash", "-lc", "cargo test"] })), HookOutput::silent());
        assert_eq!(codex_pre(&dir, "shell", json!({ "command": "cargo test" })), HookOutput::silent());
        let no_id = json!({
            "session_id": "cx-argv",
            "cwd": dir,
            "tool_name": "Bash",
            "tool_input": { "command": "cargo test" },
        });
        let opts = Options { harness: Harness::Codex, ..Options::default() };
        assert_eq!(handle(HookEventName::PreToolUse, &serde_json::to_vec(&no_id).unwrap(), &opts), HookOutput::silent());

        let without = temp_repo_with("no-capture", &CAPTURE_EXIT.replace(", capture_exit: true", ""));
        assert_eq!(codex_pre(&without, "Bash", json!({ "command": "cargo test" })), HookOutput::silent());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&without);
    }

    /// `PostToolUse` of a wrapped call: rules and records see the original
    /// command, and a last line that carries the marker of this session,
    /// call and command gives a candidate status with the marker's digest.
    /// The translator decides nothing with it (`record_evidence` does, for
    /// a call the session rewrote): the output is left as it is, and a call
    /// without a reported status is still marked as one.
    #[test]
    fn a_marker_on_the_last_line_of_its_own_call_is_only_a_candidate() {
        use crate::stop::{CAPTURED_EXIT_MARKER, CAPTURED_EXIT_STATUS};
        let command = "cargo test";
        let digest = marker_digest("s1", "c1", command);
        let marker = exit_marker("s1", "c1", command);
        let wrapped = wrap_command(command, &marker);
        let post = |input: &str, id: &str, tool_response: Value| {
            let payload = json!({
                "session_id": "s1",
                "cwd": "/repo",
                "tool_name": "Bash",
                "tool_use_id": id,
                "tool_input": { "command": input },
                "tool_response": tool_response
            });
            let (event, bytes) =
                translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&payload).unwrap()).unwrap();
            (event, serde_json::from_slice::<Value>(&bytes).unwrap())
        };
        let key = crate::stop::EXIT_STATUS_UNKNOWN;
        let candidate = |v: &Value| (v["tool_response"][CAPTURED_EXIT_STATUS].as_i64(), v["tool_response"][CAPTURED_EXIT_MARKER].as_str().map(str::to_owned));

        let output = format!("test result: FAILED\n\n{marker}101\n");
        let (event, failed) = post(&wrapped, "c1", json!(output));
        assert_eq!(event, HookEventName::PostToolUse);
        assert_eq!(failed["tool_input"]["command"], command);
        assert_eq!(candidate(&failed), (Some(101), Some(digest.clone())));
        assert_eq!(failed["tool_response"][key], true);
        assert_eq!(failed["tool_response"]["stdout"], output, "the output is left as it is");

        let (_, passed) = post(&wrapped, "c1", json!(format!("test result: ok\n\n{marker}0\n")));
        assert_eq!(candidate(&passed), (Some(0), Some(digest.clone())));
        // Through a terminal the lines end with `\r\n`.
        let (_, crlf) = post(&wrapped, "c1", json!(format!("ok\r\n\r\n{marker}0\r\n")));
        assert_eq!(candidate(&crlf).0, Some(0));
        // Codex may report the input as the agent wrote it.
        let (_, original) = post(command, "c1", json!(format!("ok\n{marker}0")));
        assert_eq!(candidate(&original), (Some(0), Some(digest.clone())));

        // A marker line that is not the last line, or that belongs to another
        // call or command, gives none.
        for (input, id, text) in [
            (wrapped.as_str(), "c1", format!("{marker}0\nmore output\n")),
            (wrapped.as_str(), "c2", format!("ok\n{marker}0\n")),
            (&*wrapped.replace("cargo test", "cargo test; true"), "c1", format!("ok\n{marker}0\n")),
        ] {
            let (event, v) = post(input, id, json!(text));
            assert_eq!(event, HookEventName::PostToolUse);
            assert_eq!(candidate(&v), (None, None), "{input} {id}");
            assert_eq!(v["tool_response"][key], true);
        }
        let (_, other_call) = post(&wrapped, "c2", json!(format!("ok\n{marker}0\n")));
        assert_eq!(other_call["tool_input"]["command"], wrapped, "not this call's wrapper: left as it is");
        // A reported failure still decides.
        let (event, _) = post(&wrapped, "c1", json!({ "stdout": format!("ok\n{marker}0\n"), "exit_code": 1 }));
        assert_eq!(event, HookEventName::PostToolUseFailure);
        // Keys the payload brings itself are taken off.
        let forged = json!({ "stdout": "ok", CAPTURED_EXIT_STATUS: 0, CAPTURED_EXIT_MARKER: digest });
        let (_, v) = post(command, "c1", forged);
        assert_eq!(candidate(&v), (None, None));
    }

    #[test]
    fn a_wrapped_command_unwraps_to_itself_whatever_quotes_it_holds() {
        for command in ["cargo test", "echo 'it'\\''s' && cargo test", "cargo test -- --nocapture\n# done", "x' )\nratchet_exit=$?\n"] {
            let marker = exit_marker("s", "c", command);
            let wrapped = wrap_command(command, &marker);
            assert_eq!(unwrap_command(&wrapped, "s", "c").as_deref(), Some(command), "{wrapped}");
            assert_eq!(unwrap_command(&wrapped, "s", "other"), None);
        }
        assert_eq!(unwrap_command("cargo test", "s", "c"), None);
    }

    #[test]
    fn a_rewrite_is_passed_to_codex_as_it_is() {
        let out = json_output(json!({
            "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": "allow", "updatedInput": { "command": "x" } }
        }));
        assert_eq!(translate_output(HookEventName::PreToolUse, &out), out);
    }

    fn temp_repo_with(tag: &str, checks: &str) -> PathBuf {
        let dir = temp_write_rule_repo(tag);
        std::fs::write(dir.join(".ratchet/checks.yaml"), checks).unwrap();
        dir
    }

    fn codex_pre(dir: &std::path::Path, tool_name: &str, tool_input: Value) -> HookOutput {
        let payload = json!({
            "session_id": "cx-argv",
            "cwd": dir,
            "hook_event_name": "PreToolUse",
            "tool_name": tool_name,
            "tool_input": tool_input,
            "tool_use_id": "c1",
        });
        let opts = Options { harness: Harness::Codex, ..Options::default() };
        handle(HookEventName::PreToolUse, &serde_json::to_vec(&payload).unwrap(), &opts)
    }

    fn is_denied(out: &HookOutput) -> bool {
        serde_json::from_str::<Value>(&out.stdout)
            .is_ok_and(|v| v["hookSpecificOutput"]["permissionDecision"] == "deny")
    }

    #[test]
    fn an_argv_array_is_quoted_so_a_shell_script_in_it_is_read_whatever_the_shell_is_called() {
        let dir = temp_repo_with("argv", PUBLISH_AND_MIGRATIONS);
        let script = "cargo publish -p x";
        for tool in ["shell", "Bash"] {
            for argv in [
                json!(["bash", "-lc", script]),
                json!(["/bin/zsh", "-lc", script]),
                json!(["/usr/bin/bash", "-lc", script]),
                json!(["bash", "-l", "-c", script]),
                json!(["/opt/homebrew/bin/bash", "-c", script]),
                json!(["/usr/bin/env", "bash", "-c", script]),
                json!(["cargo", "publish", "-p", "x"]),
                json!(["/bin/zsh", "-lc", "rm db/migrations/001.sql"]),
                // A word with shell syntax given to a program that does not
                // run it was denied by the unquoted reading in 0.3.0; it
                // still is.
                json!(["echo", "a; cargo publish"]),
                // Review finding: a quoted `NAME=value` read as env's program.
                json!(["env", "FOO=1", "bash", "-c", script]),
                json!(["env", "FOO=1", "/bin/zsh", "-lc", script]),
                json!(["env", "-i", "PATH=/usr/bin", "bash", "-lc", script]),
                json!(["env", "FOO=a b", "bash", "-c", script]),
            ] {
                let out = codex_pre(&dir, tool, json!({ "command": argv }));
                assert!(is_denied(&out), "{tool} {argv}: {out:?}");
            }
            for argv in [json!(["cargo", "build"]), json!(["/bin/zsh", "-lc", "cargo build && echo 'a b'"])] {
                let out = codex_pre(&dir, tool, json!({ "command": argv }));
                assert_eq!(out, HookOutput::silent(), "{tool} {argv}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_patch_run_through_a_shell_tool_is_checked_against_write_rules() {
        let dir = temp_repo_with("shell-patch", PUBLISH_AND_MIGRATIONS);
        let patch = "*** Begin Patch\n*** Update File: db/migrations/001.sql\n@@\n-create table t(id int);\n+drop table t;\n*** End Patch\n";
        let heredoc = format!("apply_patch <<'EOF'\n{patch}EOF\n");
        let in_repo = format!("cd {} && {heredoc}", dir.display());
        let calls = [
            ("apply_patch", json!({ "command": patch })),
            ("shell", json!({ "command": ["apply_patch", patch] })),
            ("shell", json!({ "command": ["bash", "-lc", heredoc] })),
            ("exec_command", json!({ "cmd": heredoc })),
            ("shell_command", json!({ "command": heredoc })),
            ("Bash", json!({ "command": heredoc })),
            ("Bash", json!({ "command": ["apply_patch", patch] })),
            ("Bash", json!({ "command": in_repo })),
        ];
        for (tool, input) in calls {
            let out = codex_pre(&dir, tool, input.clone());
            assert!(is_denied(&out), "{tool} {input}: {out:?}");
        }
        let fine = "*** Begin Patch\n*** Update File: src/a.ts\n@@\n-1\n+2\n*** End Patch\n";
        let out = codex_pre(&dir, "Bash", json!({ "command": format!("apply_patch <<'EOF'\n{fine}EOF\n") }));
        assert_eq!(out, HookOutput::silent());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A shell call that names its own `workdir` is judged from there: a
    /// relative path in it lands under that directory. What the call was
    /// denied for from the event's `cwd` is still denied.
    #[test]
    fn a_shell_call_is_judged_from_the_workdir_it_names() {
        let dir = temp_repo_with("workdir", PUBLISH_AND_MIGRATIONS);
        let migrations = dir.join("db/migrations").display().to_string();
        let db = dir.join("db").display().to_string();
        let patch = "*** Begin Patch\n*** Update File: migrations/001.sql\n@@\n-create table t(id int);\n+drop table t;\n*** End Patch\n";
        let heredoc = format!("apply_patch <<'EOF'\n{patch}EOF\n");
        let calls = [
            ("shell", json!({ "command": ["rm", "001.sql"], "workdir": migrations })),
            ("shell", json!({ "command": ["bash", "-lc", "rm 001.sql"], "workdir": migrations })),
            ("exec_command", json!({ "cmd": "rm 001.sql", "workdir": migrations })),
            ("shell_command", json!({ "command": "rm 001.sql", "workdir": migrations })),
            ("Bash", json!({ "command": "rm 001.sql", "workdir": migrations })),
            ("exec_command", json!({ "cmd": "rm 001.sql", "workdir": "db/migrations" })),
            // A workdir is a literal path, even with shell metacharacters.
            ("exec_command", json!({ "cmd": "rm 001.sql", "workdir": "db/migrations/[pending]" })),
            ("shell", json!({ "command": ["rm", "001.sql"], "working_directory": migrations })),
            ("shell", json!({ "command": ["apply_patch", patch], "workdir": db })),
            ("exec_command", json!({ "cmd": heredoc, "workdir": db })),
            // The call's own reading still counts, wherever it runs.
            ("exec_command", json!({ "cmd": "cargo publish -p x", "workdir": "/elsewhere" })),
            ("exec_command", json!({ "cmd": "rm db/migrations/001.sql", "workdir": "/elsewhere" })),
        ];
        for (tool, input) in calls {
            let out = codex_pre(&dir, tool, input.clone());
            assert!(is_denied(&out), "{tool} {input}: {out:?}");
        }
        let src = dir.join("src").display().to_string();
        for (tool, input) in [
            ("exec_command", json!({ "cmd": "rm 001.sql", "workdir": src })),
            ("exec_command", json!({ "cmd": "rm 001.sql", "workdir": "src/[pending]" })),
            ("exec_command", json!({ "cmd": "rm 001.sql" })),
            ("shell", json!({ "command": ["rm", "001.sql"], "workdir": dir.display().to_string() })),
            ("exec_command", json!({ "cmd": "rm 001.sql", "workdir": "" })),
        ] {
            assert_eq!(codex_pre(&dir, tool, input.clone()), HookOutput::silent(), "{tool} {input}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn argv_words_are_quoted_for_the_shell() {
        assert_eq!(quote_word("cargo"), "cargo");
        assert_eq!(quote_word("-lc"), "-lc");
        assert_eq!(quote_word("/usr/bin/bash"), "/usr/bin/bash");
        assert_eq!(quote_word("cargo publish"), "'cargo publish'");
        assert_eq!(quote_word("it's"), "'it'\\''s'");
        assert_eq!(quote_word(""), "''");
        assert_eq!(quote_word("a;b"), "'a;b'");
        let forms = |v: Value| shell_command_forms(&json!({ "command": v })).unwrap();
        assert_eq!(forms(json!(["bash", "-lc", "npm i"])), ("npm i".to_owned(), None));
        assert_eq!(forms(json!(["cargo", "test"])), ("cargo test".to_owned(), None));
        assert_eq!(
            forms(json!(["/bin/zsh", "-lc", "npm i"])),
            ("/bin/zsh -lc 'npm i'".to_owned(), Some("/bin/zsh -lc npm i".to_owned()))
        );
        // `NAME=value` after the program stays bare; as the program it is quoted.
        assert_eq!(forms(json!(["env", "FOO=1", "bash", "-c", "npm i"])).0, "env FOO=1 bash -c 'npm i'");
        assert_eq!(forms(json!(["env", "PATH=/usr/bin:/bin", "npm", "i"])).0, "env PATH=/usr/bin:/bin npm i");
        assert_eq!(forms(json!(["env", "FOO=a b", "npm", "i"])).0, "env 'FOO=a b' npm i");
        assert_eq!(forms(json!(["env", "=x", "npm", "i"])).0, "env '=x' npm i");
        assert_eq!(forms(json!(["FOO=1", "npm", "i"])).0, "'FOO=1' npm i");
    }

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
    fn a_post_without_an_exit_status_is_marked_and_a_known_status_is_not() {
        let post = |tool_response: Value| {
            let payload = json!({
                "session_id": "s1",
                "cwd": "/repo",
                "tool_name": "Bash",
                "tool_input": { "command": "pnpm test" },
                "tool_response": tool_response
            });
            let (event, bytes) =
                translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&payload).unwrap()).unwrap();
            (event, serde_json::from_slice::<Value>(&bytes).unwrap())
        };
        let key = crate::stop::EXIT_STATUS_UNKNOWN;

        // Output text only: still a `PostToolUse`, marked, with the text kept.
        let (event, text_only) = post(json!("# pass 2\n# fail 1\n"));
        assert_eq!(event, HookEventName::PostToolUse);
        assert_eq!(text_only["tool_response"][key], true);
        assert_eq!(text_only["tool_response"]["stdout"], "# pass 2\n# fail 1\n");
        // An object without a status, and no usable response at all.
        assert_eq!(post(json!({ "stdout": "ok" })).1["tool_response"][key], true);
        assert_eq!(post(Value::Null).1["tool_response"][key], true);

        // A status that was reported decides, wherever the payload has it.
        let (event, zero) = post(json!({ "stdout": "ok", "exit_code": 0 }));
        assert_eq!(event, HookEventName::PostToolUse);
        assert!(zero["tool_response"].get(key).is_none());
        let (event, nested_zero) = post(json!({ "output": "ok", "metadata": { "exit_code": 0 } }));
        assert_eq!(event, HookEventName::PostToolUse);
        assert!(nested_zero["tool_response"].get(key).is_none());
        assert_eq!(post(json!({ "output": "FAIL", "metadata": { "exit_code": 1 } })).0, HookEventName::PostToolUseFailure);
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
