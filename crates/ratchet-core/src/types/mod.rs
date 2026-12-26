//! Shared types.
//!
//! Everything in this module tree is plain data plus trivial, total helpers.
//! No IO, no clocks, no environment.

mod change;
mod command;
mod finding;
mod hook;
mod rule;
mod state;

pub use change::*;
pub use command::*;
pub use finding::*;
pub use hook::*;
pub use rule::*;
pub use state::*;

// ---------------------------------------------------------------------------
// Limits and constants
// ---------------------------------------------------------------------------

/// Schema version this binary understands (`ratchet: 1`).
pub const SCHEMA_VERSION: u32 = 1;
/// `checks.yaml` size cap in bytes (256 KiB).
pub const MAX_CHECKS_BYTES: usize = 256 * 1024;
/// A deny reason is at most this many bytes.
pub const DENY_MAX_BYTES: usize = 600;
/// A Stop block message is at most this many bytes.
pub const STOP_MAX_BYTES: usize = 1500;
/// A block message has at most this many entries (the places of one rule
/// share an entry), then "and N more".
pub const MAX_FINDINGS_PER_MESSAGE: usize = 5;
/// Internal errors or overruns in one session that trip the circuit breaker.
pub const BREAKER_THRESHOLD: u32 = 3;
/// Consecutive tripped sessions that write the `disabled` marker.
pub const BREAKER_DISABLE_SESSIONS: u32 = 3;
/// Above this many changed files of the session's own, Stop skips the
/// artifact rules (freshness rules are still decided).
pub const MAX_CHANGED_FILES_AT_STOP: usize = 200;
/// One state append is at most this many bytes (single O_APPEND write).
pub const MAX_APPEND_BYTES: usize = 4096;
/// Maximum number of `(rule_id, subject)` deny entries tracked per session.
pub const MAX_RECENT_DENIES: usize = 32;
/// Maximum byte length of a normalized deny subject stored in session state.
pub const MAX_DENY_SUBJECT_BYTES: usize = 160;
/// Default lifetime (in seconds) of a one-shot `ratchet approve` waiver (2 minutes).
pub const DEFAULT_WAIVER_TTL_SECS: u64 = 120;
/// Maximum allowed lifetime (in seconds) of a `ratchet approve` waiver (24 hours).
pub const MAX_WAIVER_TTL_SECS: u64 = 86_400;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// Audit finding (paths-7): Claude Code's `Grep` tool read a file that
    /// a read rule kept from `Read` and from `grep` in the shell.
    #[test]
    fn the_grep_tool_with_a_path_is_a_read_of_that_path() {
        let grep = HookToolInput { path: Some("/repo/.env".into()), ..HookToolInput::default() };
        assert_eq!(
            ToolCall::from_hook_input("Grep", &grep),
            ToolCall::Read { tool: "Grep".into(), file_path: "/repo/.env".into() }
        );
        assert_eq!(
            ToolCall::from_payload("Grep", &serde_json::json!({ "pattern": ".", "path": ".env", "output_mode": "content" })),
            ToolCall::Read { tool: "Grep".into(), file_path: ".env".into() }
        );
        // Without a path it searches the working directory: a recursive
        // search, and still a tool call for a `when: tool` rule.
        assert_eq!(ToolCall::from_hook_input("Grep", &HookToolInput::default()), ToolCall::Tool { tool: "Grep".into() });
        assert_eq!(
            ToolCall::from_payload("Grep", &serde_json::json!({ "pattern": "x", "glob": "*.rs" })),
            ToolCall::Tool { tool: "Grep".into() }
        );
        // `Glob` lists names and reads no file.
        let glob = HookToolInput { path: Some("/repo".into()), ..HookToolInput::default() };
        assert_eq!(ToolCall::from_hook_input("Glob", &glob), ToolCall::Tool { tool: "Glob".into() });
        // The search tool is not one of the read tools other harnesses map to.
        assert!(!READ_TOOLS.contains(&"Grep"));
    }

    #[test]
    fn level_order_and_names() {
        assert!(Level::Shadow < Level::Warn && Level::Warn < Level::Ask && Level::Ask < Level::Enforce);
        assert_eq!(Level::parse("ask"), Some(Level::Ask));
        assert_eq!(Level::parse("enforce"), Some(Level::Enforce));
        assert_eq!(Level::Enforce.weaker(), Level::Warn);
        assert_eq!(Level::Ask.weaker(), Level::Warn);
        assert_eq!(Level::Ask.stricter(), Level::Enforce);
        assert_eq!(Level::Shadow.stricter(), Level::Warn);
    }

    #[test]
    fn waiver_matching_checks_subject_rule_tool_and_expiry() {
        let w = Waiver {
            rule_id: Some("pnpm-only".into()),
            subject: normalize_deny_subject("npm   install  lodash"),
            tool_kind: "bash".into(),
            created_at: 100,
            expires_at: 220,
            remaining: 1,
        };
        assert!(w.matches("pnpm-only", "npm install lodash", "bash", 150));
        assert!(!w.matches("other-rule", "npm install lodash", "bash", 150));
        assert!(!w.matches("pnpm-only", "npm install express", "bash", 150));
        assert!(!w.matches("pnpm-only", "npm install lodash", "write", 150));
        assert!(!w.matches("pnpm-only", "npm install lodash", "bash", 221));
    }

    #[test]
    fn event_names_parse() {
        assert_eq!(HookEventName::parse("pre-tool-use"), Some(HookEventName::PreToolUse));
        assert_eq!(
            HookEventName::parse("PostToolUseFailure"),
            Some(HookEventName::PostToolUseFailure)
        );
        assert_eq!(HookEventName::parse("nope"), None);
    }

    #[test]
    fn payloads_parse() {
        let pre = br#"{"session_id":"s","cwd":"/r","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm i","description":"install"},"tool_use_id":"t","extra":1}"#;
        let ev = HookEvent::parse(HookEventName::PreToolUse, pre).unwrap();
        assert_eq!((ev.session_id(), ev.cwd()), ("s", "/r"));
        match ev {
            HookEvent::PreToolUse(i) => {
                assert_eq!(i.session_id, "s");
                assert_eq!(
                    ToolCall::from_hook_input(&i.tool_name, &i.tool_input),
                    ToolCall::Bash { command: "npm i".into() }
                );
            }
            _ => panic!(),
        }
        // Write payload with large `content` skips content zero-alloc and captures `file_path`.
        let write_payload = format!(
            r#"{{"session_id":"s","cwd":"/r","tool_name":"Write","tool_input":{{"file_path":"/r/.env","content":"{}"}}}}"#,
            "x".repeat(64 * 1024)
        );
        match HookEvent::parse(HookEventName::PreToolUse, write_payload.as_bytes()).unwrap() {
            HookEvent::PreToolUse(i) => {
                assert_eq!(
                    ToolCall::from_hook_input(&i.tool_name, &i.tool_input),
                    ToolCall::Write { tool: "Write".into(), file_path: "/r/.env".into() }
                );
            }
            _ => panic!(),
        }
        // PostToolUse keeps tool_response as RawValue without parsing it.
        let post = br#"{"session_id":"s","cwd":"/r","tool_name":"Bash","tool_input":{"command":"ls","run_in_background":true},"tool_response":{"stdout":"huge","interrupted":false}}"#;
        match HookEvent::parse(HookEventName::PostToolUse, post).unwrap() {
            HookEvent::PostToolUse(i) => {
                assert_eq!(i.tool_input.run_in_background, Some(true));
                assert!(i.tool_response.as_deref().unwrap().get().contains("\"huge\""));
            }
            _ => panic!(),
        }
        let stop = br#"{"session_id":"s","cwd":"/r","hook_event_name":"Stop","stop_hook_active":true,"last_assistant_message":"ok?"}"#;
        match HookEvent::parse(HookEventName::Stop, stop).unwrap() {
            HookEvent::Stop(i) => assert!(i.stop_hook_active),
            _ => panic!(),
        }
        // Claude Code's `PowerShell` tool is a shell call like `Bash`.
        let pwsh = br#"{"session_id":"s","cwd":"/r","hook_event_name":"PreToolUse","tool_name":"PowerShell","tool_input":{"command":"npm i","description":"install"},"tool_use_id":"t"}"#;
        match HookEvent::parse(HookEventName::PreToolUse, pwsh).unwrap() {
            HookEvent::PreToolUse(i) => {
                assert_eq!(
                    ToolCall::from_hook_input(&i.tool_name, &i.tool_input),
                    ToolCall::Bash { command: "npm i".into() }
                );
            }
            _ => panic!(),
        }
        assert_eq!(
            ToolCall::from_payload("PowerShell", &serde_json::json!({ "command": "npm i" })),
            ToolCall::Bash { command: "npm i".into() }
        );
        assert_eq!(
            ToolCall::from_payload("PowerShell", &serde_json::json!({})),
            ToolCall::Other { tool: "PowerShell".into() }
        );
        // Legacy Value-based classifier remains available.
        assert_eq!(
            ToolCall::from_payload("Bash", &serde_json::json!({ "command": "pnpm i" })),
            ToolCall::Bash { command: "pnpm i".into() }
        );
    }

    #[test]
    fn parse_post_tool_use_fast_skips_or_keeps_response() {
        let big = r#"a\n\"b"#.repeat(64 * 1024);
        let payload = format!(
            r#"{{"session_id":"s1","transcript_path":"/t","cwd":"/r","permission_mode":"default","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{{"command":"ls -la","run_in_background":false}},"tool_response":{{"stdout":"{big}","stderr":"","interrupted":false,"nested":[1,true,null,{{"k":"v"}}]}},"tool_use_id":"u1","duration_ms":42,"unknown_extra":{{"skip":123}}}}"#
        );
        let full: PostToolUseInput = serde_json::from_slice(payload.as_bytes()).unwrap();

        // Predicate returns false -> tool_response skipped zero-alloc (None), all other fields match.
        let mut saw_cmd = String::new();
        let skipped = parse_post_tool_use_fast(payload.as_bytes(), |cmd| {
            saw_cmd = cmd.to_owned();
            false
        })
        .unwrap();
        assert_eq!(saw_cmd, "ls -la");
        assert!(skipped.tool_response.is_none());
        assert_eq!(skipped.session_id, full.session_id);
        assert_eq!(skipped.transcript_path, full.transcript_path);
        assert_eq!(skipped.cwd, full.cwd);
        assert_eq!(skipped.permission_mode, full.permission_mode);
        assert_eq!(skipped.hook_event_name, full.hook_event_name);
        assert_eq!(skipped.tool_name, full.tool_name);
        assert_eq!(skipped.tool_input, full.tool_input);
        assert_eq!(skipped.tool_use_id, full.tool_use_id);
        assert_eq!(skipped.duration_ms, full.duration_ms);

        // Predicate returns true -> tool_response preserved identically.
        let kept = parse_post_tool_use_fast(payload.as_bytes(), |_| true).unwrap();
        assert_eq!(kept, full);

        // tool_response appearing BEFORE tool_input -> safely preserved even when predicate would say false.
        let reversed = br#"{"session_id":"s2","tool_response":{"stdout":"pass 9"},"tool_input":{"command":"ls"},"cwd":"/r"}"#;
        let rev_parsed = parse_post_tool_use_fast(reversed, |_| false).unwrap();
        assert_eq!(rev_parsed.tool_input.command.as_deref(), Some("ls"));
        assert!(rev_parsed.tool_response.as_deref().unwrap().get().contains("pass 9"));

        // null tool_input and null tool_response match derived behavior.
        let nulls = br#"{"session_id":"s3","tool_input":null,"tool_response":null}"#;
        let null_parsed = parse_post_tool_use_fast(nulls, |_| false).unwrap();
        assert_eq!(null_parsed, serde_json::from_slice::<PostToolUseInput>(nulls).unwrap());

        // Malformed JSON inside skipped tool_response or trailing tokens still error.
        let bad_resp = br#"{"tool_input":{"command":"ls"},"tool_response":{broken}}"#;
        assert!(parse_post_tool_use_fast(bad_resp, |_| false).is_err());
        let trailing = br#"{"tool_input":{"command":"ls"}} trailing"#;
        assert!(parse_post_tool_use_fast(trailing, |_| false).is_err());
    }

    #[test]
    fn deny_output_shape() {
        let o = HookOutput::deny("no");
        assert_eq!(o.exit_code, 0);
        let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(v["hookSpecificOutput"]["permissionDecisionReason"], "no");
        let a = HookOutput::ask("confirm?");
        let av: serde_json::Value = serde_json::from_str(&a.stdout).unwrap();
        assert_eq!(av["hookSpecificOutput"]["permissionDecision"], "ask");
        assert_eq!(av["hookSpecificOutput"]["permissionDecisionReason"], "confirm?");
        assert_eq!(HookOutput::stop_block("m").exit_code, 2);
        assert_eq!(HookOutput::system_message(&[]), HookOutput::silent());
    }

    #[test]
    fn session_state_folds() {
        let s = SessionState::from_entries([
            SessionEntry::Base(SessionRecord { session_id: "s".into(), base: "a".into(), started_at: 1, started_at_ms: 0, late: false }),
            SessionEntry::Warned { key: "r1".into() },
            SessionEntry::Stop(StopRecord { ts: 2, digest: "d".into(), rule_ids: vec![], blocked: true, block_key: Some("k".into()), block_keys: vec!["k2".into()], continued: true }),
            SessionEntry::Rebase { base: "b".into(), ts: 3 },
        ]);
        assert_eq!(s.record.unwrap().base, "b");
        assert!(s.warned.contains("r1") && s.blocked_keys.contains("k") && s.blocked_keys.contains("k2"));
        assert_eq!(s.stops.len(), 1);
    }

    #[test]
    fn opaque_policy_fail_closed_and_new_tool_calls() {
        assert!(OpaquePolicy::Allow < OpaquePolicy::Ask && OpaquePolicy::Ask < OpaquePolicy::Deny);
        assert_eq!(OpaquePolicy::parse("deny"), Some(OpaquePolicy::Deny));
        assert_eq!(OpaquePolicy::parse("bogus"), None);

        let base_rule = |id: &str, level: Level, fail_closed: bool, on_opaque: OpaquePolicy, spec: RuleSpec| Rule {
            id: id.into(),
            kind: match &spec {
                RuleSpec::Action(_) => Kind::Action,
                RuleSpec::Artifact(_) => Kind::Artifact,
                RuleSpec::Freshness(_) => Kind::Freshness,
            },
            level,
            from: Provenance::default(),
            scope: Scope::default(),
            message: "m".into(),
            fix: None,
            spec,
            tests: Fixtures::None,
            demote_reason: None,
            max_level: None,
            fail_closed,
            on_opaque,
            locked: false,
        };

        // Shadow rules do not activate fail_closed or effective_opaque_policy.
        let shadow_only = Plan {
            version: 1,
            replaces_personal: false,
            rules: vec![base_rule(
                "r1",
                Level::Shadow,
                true,
                OpaquePolicy::Deny,
                RuleSpec::Action(ActionSpec::default()),
            )],
            source_hash: String::new(),
        };
        assert!(!shadow_only.has_fail_closed());
        assert_eq!(shadow_only.effective_opaque_policy(), OpaquePolicy::Allow);

        // Strictest non-shadow rule wins; CommandCheck is supported.
        let active = Plan {
            version: 1,
            replaces_personal: false,
            rules: vec![
                base_rule(
                    "r1",
                    Level::Warn,
                    false,
                    OpaquePolicy::Ask,
                    RuleSpec::Action(ActionSpec {
                        matcher: ActionMatch {
                            write: vec!["src/**".into()],
                            content_pattern: Some("AKIA".into()),
                            ..ActionMatch::default()
                        },
                        suggest: BTreeMap::new(),
                    }),
                ),
                base_rule(
                    "r2",
                    Level::Enforce,
                    true,
                    OpaquePolicy::Deny,
                    RuleSpec::Artifact(ArtifactCheck::Command(CommandCheck {
                        command: "cargo clippy".into(),
                        timeout_secs: Some(30),
                    })),
                ),
            ],
            source_hash: String::new(),
        };
        assert!(active.has_fail_closed());
        assert_eq!(active.effective_opaque_policy(), OpaquePolicy::Deny);
        assert!(active.has_write_content_rules());
        assert!(active.rules[1].is_supported());

        // ToolCall::Read and ToolCall::Tool classification.
        let read_input = HookToolInput { file_path: Some("/repo/.env".into()), ..HookToolInput::default() };
        assert_eq!(
            ToolCall::from_hook_input("Read", &read_input),
            ToolCall::Read { tool: "Read".into(), file_path: "/repo/.env".into() }
        );
        let path_read = HookToolInput { path: Some("/repo/secrets.txt".into()), ..HookToolInput::default() };
        assert_eq!(
            ToolCall::from_hook_input("read_file", &path_read),
            ToolCall::Read { tool: "read_file".into(), file_path: "/repo/secrets.txt".into() }
        );
        assert_eq!(
            ToolCall::from_hook_input("mcp__prod__drop_db", &HookToolInput::default()),
            ToolCall::Tool { tool: "mcp__prod__drop_db".into() }
        );
        assert_eq!(
            ToolCall::from_payload("view_file", &serde_json::json!({ "path": ".env" })),
            ToolCall::Read { tool: "view_file".into(), file_path: ".env".into() }
        );
        assert_eq!(
            ToolCall::from_payload("mcp__prod__query", &serde_json::json!({ "sql": "DROP TABLE" })),
            ToolCall::Tool { tool: "mcp__prod__query".into() }
        );
    }
}
