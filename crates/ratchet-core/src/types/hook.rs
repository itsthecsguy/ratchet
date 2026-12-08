//! Hook payload and output types (Claude Code wire format).

use serde::{Deserialize, Serialize};

use super::command::HookToolInput;

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + serde::Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// The hook events Ratchet registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HookEventName {
    SessionStart,
    PreToolUse,
    PostToolUse,
    PostToolUseFailure,
    Stop,
}

impl HookEventName {
    pub const ALL: [HookEventName; 5] = [
        HookEventName::SessionStart,
        HookEventName::PreToolUse,
        HookEventName::PostToolUse,
        HookEventName::PostToolUseFailure,
        HookEventName::Stop,
    ];

    /// The name used in settings and in `hook_event_name`.
    pub fn as_str(self) -> &'static str {
        match self {
            HookEventName::SessionStart => "SessionStart",
            HookEventName::PreToolUse => "PreToolUse",
            HookEventName::PostToolUse => "PostToolUse",
            HookEventName::PostToolUseFailure => "PostToolUseFailure",
            HookEventName::Stop => "Stop",
        }
    }

    /// Accepts `PreToolUse`, `pre-tool-use`, `pre_tool_use`, `pretooluse`.
    pub fn parse(s: &str) -> Option<HookEventName> {
        let norm: String = s
            .chars()
            .filter(|c| *c != '-' && *c != '_')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        HookEventName::ALL
            .into_iter()
            .find(|e| e.as_str().to_ascii_lowercase() == norm)
    }
}

/// Fields every hook event receives on stdin.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HookCommon {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub hook_event_name: String,
}

/// `SessionStart` stdin. `source` is `startup`, `resume`, `clear`,
/// `compact` or `fork`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SessionStartInput {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub hook_event_name: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
}

/// `PreToolUse` stdin.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PreToolUseInput {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub hook_event_name: String,
    #[serde(default)]
    pub tool_name: String,
    /// Bash: `{command, run_in_background}`.
    /// Write/Edit: `{file_path}` (large `content`/`old_string`/`new_string`
    /// fields are skipped zero-alloc by serde).
    #[serde(default, deserialize_with = "null_as_default")]
    pub tool_input: HookToolInput,
    #[serde(default)]
    pub tool_use_id: Option<String>,
}

/// `PostToolUse` stdin. Fires only when the tool succeeded. For Bash,
/// `tool_response` is `{stdout, stderr, interrupted, isImage}`; there is no
/// documented exit-code field, so success is inferred from the event.
///
/// `tool_response` is kept as an unparsed `RawValue` so non-matching
/// `PostToolUse` calls avoid parsing megabytes of stdout.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PostToolUseInput {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub hook_event_name: String,
    #[serde(default)]
    pub tool_name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub tool_input: HookToolInput,
    #[serde(default)]
    pub tool_response: Option<Box<serde_json::value::RawValue>>,
    #[serde(default)]
    pub tool_use_id: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
}

impl PartialEq for PostToolUseInput {
    fn eq(&self, other: &Self) -> bool {
        self.session_id == other.session_id
            && self.transcript_path == other.transcript_path
            && self.cwd == other.cwd
            && self.permission_mode == other.permission_mode
            && self.hook_event_name == other.hook_event_name
            && self.tool_name == other.tool_name
            && self.tool_input == other.tool_input
            && self.tool_response.as_deref().map(serde_json::value::RawValue::get)
                == other.tool_response.as_deref().map(serde_json::value::RawValue::get)
            && self.tool_use_id == other.tool_use_id
            && self.duration_ms == other.duration_ms
    }
}

/// Streams a `PostToolUse` JSON payload and skips allocating `tool_response`
/// (via `serde::de::IgnoredAny`) whenever `tool_input.command` was already
/// seen earlier in the object and `may_need_response(cmd)` returns `false`.
///
/// Whenever `tool_input` has not been seen yet (e.g. `tool_response` precedes
/// `tool_input`), `tool_input.command` is `None`, or `may_need_response(cmd)`
/// returns `true`, `tool_response` is deserialized as `Option<Box<RawValue>>`
/// identically to `serde_json::from_slice::<PostToolUseInput>`.
pub fn parse_post_tool_use_fast(
    bytes: &[u8],
    may_need_response: impl FnOnce(&str) -> bool,
) -> Result<PostToolUseInput, serde_json::Error> {
    use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, Visitor};

    enum Field {
        SessionId,
        TranscriptPath,
        Cwd,
        PermissionMode,
        HookEventName,
        ToolName,
        ToolInput,
        ToolResponse,
        ToolUseId,
        DurationMs,
        Ignore,
    }

    struct FieldVisitor;

    impl<'de> Visitor<'de> for FieldVisitor {
        type Value = Field;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a PostToolUseInput field name")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Field, E> {
            Ok(match value {
                "session_id" => Field::SessionId,
                "transcript_path" => Field::TranscriptPath,
                "cwd" => Field::Cwd,
                "permission_mode" => Field::PermissionMode,
                "hook_event_name" => Field::HookEventName,
                "tool_name" => Field::ToolName,
                "tool_input" => Field::ToolInput,
                "tool_response" => Field::ToolResponse,
                "tool_use_id" => Field::ToolUseId,
                "duration_ms" => Field::DurationMs,
                _ => Field::Ignore,
            })
        }
    }

    impl<'de> Deserialize<'de> for Field {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_identifier(FieldVisitor)
        }
    }

    struct FastSeed<F> {
        may_need_response: Option<F>,
    }

    impl<'de, F: FnOnce(&str) -> bool> DeserializeSeed<'de> for FastSeed<F> {
        type Value = PostToolUseInput;

        fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_map(self)
        }
    }

    impl<'de, F: FnOnce(&str) -> bool> Visitor<'de> for FastSeed<F> {
        type Value = PostToolUseInput;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a PostToolUseInput JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = PostToolUseInput::default();
            let mut need_response: Option<bool> = None;

            while let Some(key) = map.next_key::<Field>()? {
                match key {
                    Field::SessionId => out.session_id = map.next_value()?,
                    Field::TranscriptPath => out.transcript_path = map.next_value()?,
                    Field::Cwd => out.cwd = map.next_value()?,
                    Field::PermissionMode => out.permission_mode = map.next_value()?,
                    Field::HookEventName => out.hook_event_name = map.next_value()?,
                    Field::ToolName => out.tool_name = map.next_value()?,
                    Field::ToolInput => {
                        out.tool_input = map.next_value::<Option<HookToolInput>>()?.unwrap_or_default();
                    }
                    Field::ToolResponse => {
                        let keep = match out.tool_input.command.as_deref() {
                            Some(cmd) => *need_response.get_or_insert_with(|| {
                                self.may_need_response.take().is_none_or(|f| f(cmd))
                            }),
                            None => true,
                        };
                        if keep {
                            out.tool_response = map.next_value()?;
                        } else {
                            let _ = map.next_value::<IgnoredAny>()?;
                            out.tool_response = None;
                        }
                    }
                    Field::ToolUseId => out.tool_use_id = map.next_value()?,
                    Field::DurationMs => out.duration_ms = map.next_value()?,
                    Field::Ignore => {
                        let _ = map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            Ok(out)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let seed = FastSeed { may_need_response: Some(may_need_response) };
    let val = seed.deserialize(&mut de)?;
    de.end()?;
    Ok(val)
}

/// `PostToolUseFailure` stdin. For Bash, `error` starts with
/// `Exit code N`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PostToolUseFailureInput {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub hook_event_name: String,
    #[serde(default)]
    pub tool_name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub tool_input: HookToolInput,
    #[serde(default)]
    pub tool_use_id: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub is_interrupt: Option<bool>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
}

/// `Stop` stdin.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StopInput {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub hook_event_name: String,
    /// True when Claude Code is already continuing because of a stop hook.
    #[serde(default)]
    pub stop_hook_active: bool,
    /// Final assistant text of the turn.
    #[serde(default)]
    pub last_assistant_message: Option<String>,
}

/// A parsed hook payload.
#[derive(Debug, Clone, PartialEq)]
pub enum HookEvent {
    SessionStart(SessionStartInput),
    PreToolUse(PreToolUseInput),
    PostToolUse(PostToolUseInput),
    PostToolUseFailure(PostToolUseFailureInput),
    Stop(StopInput),
}

impl HookEvent {
    /// Parses stdin bytes for the event named on the command line. Unknown
    /// fields are ignored; a missing field takes its default.
    pub fn parse(event: HookEventName, stdin: &[u8]) -> Result<HookEvent, serde_json::Error> {
        Ok(match event {
            HookEventName::SessionStart => HookEvent::SessionStart(serde_json::from_slice(stdin)?),
            HookEventName::PreToolUse => HookEvent::PreToolUse(serde_json::from_slice(stdin)?),
            HookEventName::PostToolUse => HookEvent::PostToolUse(serde_json::from_slice(stdin)?),
            HookEventName::PostToolUseFailure => {
                HookEvent::PostToolUseFailure(serde_json::from_slice(stdin)?)
            }
            HookEventName::Stop => HookEvent::Stop(serde_json::from_slice(stdin)?),
        })
    }

    pub fn session_id(&self) -> &str {
        match self {
            HookEvent::SessionStart(i) => &i.session_id,
            HookEvent::PreToolUse(i) => &i.session_id,
            HookEvent::PostToolUse(i) => &i.session_id,
            HookEvent::PostToolUseFailure(i) => &i.session_id,
            HookEvent::Stop(i) => &i.session_id,
        }
    }

    pub fn cwd(&self) -> &str {
        match self {
            HookEvent::SessionStart(i) => &i.cwd,
            HookEvent::PreToolUse(i) => &i.cwd,
            HookEvent::PostToolUse(i) => &i.cwd,
            HookEvent::PostToolUseFailure(i) => &i.cwd,
            HookEvent::Stop(i) => &i.cwd,
        }
    }
}

/// What the hook process writes and how it exits. The only exit codes are 0
/// and 2 (Stop block).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HookOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl HookOutput {
    /// Exit 0, nothing printed: a pass, and every internal error.
    pub fn silent() -> HookOutput {
        HookOutput::default()
    }

    /// PreToolUse deny: JSON on stdout, exit 0.
    pub fn deny(reason: &str) -> HookOutput {
        let v = serde_json::json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        });
        HookOutput { exit_code: 0, stdout: v.to_string(), stderr: String::new() }
    }

    /// PreToolUse ask: prompts the user interactively on harnesses that
    /// support `permissionDecision: "ask"`, JSON on stdout, exit 0.
    pub fn ask(reason: &str) -> HookOutput {
        let v = serde_json::json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": reason,
            }
        });
        HookOutput { exit_code: 0, stdout: v.to_string(), stderr: String::new() }
    }

    /// User-only lines: `{"systemMessage": "..."}` on stdout, exit 0. Shown
    /// to the user, costs no model tokens. Empty input gives `silent()`.
    pub fn system_message(lines: &[String]) -> HookOutput {
        if lines.is_empty() {
            return HookOutput::silent();
        }
        let v = serde_json::json!({ "systemMessage": lines.join("\n") });
        HookOutput { exit_code: 0, stdout: v.to_string(), stderr: String::new() }
    }

    /// Stop block: the message on stderr, exit 2.
    pub fn stop_block(message: &str) -> HookOutput {
        HookOutput { exit_code: 2, stdout: String::new(), stderr: message.to_owned() }
    }
}

/// One handler of the hooks block, before it is written as JSON.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HandlerSpec {
    pub event: HookEventName,
    /// Entry `matcher`: an exact tool name for tool events, `None` otherwise.
    pub matcher: Option<String>,
    /// Handler `if` in permission-rule syntax, e.g. `Bash(npm *)`. One rule
    /// only; `None` means every call of the tool. `pre_tool_use_handlers`
    /// no longer emits one: a filter is matched against the input as the
    /// agent typed it, which a wrapped command or an aliased path defeats.
    /// Hooks blocks written by older versions may still carry it.
    pub if_filter: Option<String>,
    /// `async: true`: only shadow rules are served by this handler.
    pub is_async: bool,
    /// Harness `timeout` in seconds.
    pub timeout_secs: u32,
}
