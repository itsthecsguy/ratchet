//! ratchet-hook: hook entry points with the exit discipline.
//!
//! The handlers speak Claude Code's contract. Non-Claude harnesses (`--harness
//! <name>`) translate their wire payloads directly into typed [`HookEvent`]
//! structs via [`translate`] and format the outcome back into each harness's
//! output contract without intermediate Claude JSON round-trips.
//!
//! Exit discipline (plan section 7):
//! - any internal error, panic, unknown event or payload: exit 0, stdout and
//!   stderr empty (or valid fail-open JSON for strict-JSON harnesses);
//! - a deny is JSON on stdout with exit 0 (`HookOutput::deny`);
//! - user-only lines are `{"systemMessage": ...}` on exit 0;
//! - an `--async` handler (shadow-only) prints nothing at all: the harness
//!   would hand its output to the model on the next turn;
//! - an invalid `checks.yaml` is a configuration state, not an internal
//!   error: one user line per session, never a breaker count;
//! - a Stop block is exit 2 with the message on stderr;
//! - no other exit code is ever used.
#![forbid(unsafe_code)]

pub mod amp;
pub mod antigravity;
pub mod codex;
pub mod copilot;
pub mod cursor;
pub mod gemini;
pub mod opencode;
pub mod windsurf;

mod cmd_runner;
mod pre_tool;
mod runtime;
mod stop;
mod tamper;
mod translate;

pub use pre_tool::pre_tool_use;
pub use runtime::{
    deadline_for, handle, handle_event, handle_with, main_entry, slow_threshold_for, Ctx,
};
pub use stop::{post_tool_use, post_tool_use_failure, session_start, stop};
pub use tamper::{HumanOnlyDenial, GLOBAL_OPTIONS_WITH_VALUE};

/// What the `PreToolUse` hook's human-only guard answers for a shell line:
/// the `ratchet` command an agent may not run (`off`, `approve`, `hook`,
/// `sync --bin`, ...), or `None`. `ratchet try` shows the same answer.
pub fn human_only_denial(command: &str) -> Option<HumanOnlyDenial> {
    tamper::denial(&ratchet_shell::lex(command), command)
}

/// Stdin larger than this is not parsed (fail open).
pub const MAX_STDIN_BYTES: usize = 4 * 1024 * 1024;

/// The agent harness that started the hook (unified with `ratchet_io::harness::HarnessId`).
pub type Harness = ratchet_io::harness::HarnessId;

/// Parses a harness name or alias via `Harness::parse`.
pub fn parse_harness(s: &str) -> Option<Harness> {
    Harness::parse(s)
}

/// True when `harness`'s `PreToolUse` hook contract supports a native
/// interactive `"ask"` prompt (`permissionDecision: "ask"` / `permission: "ask"`).
/// Other harnesses fall back to `deny` + `ratchet approve`.
pub const fn supports_native_ask(harness: Harness) -> bool {
    matches!(harness, Harness::Claude | Harness::Cursor)
}

/// The arguments after `ratchet hook <event>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// `--stamp <s>`: the `checks.yaml` hash the hooks block was written for.
    pub stamp: Option<String>,
    /// `--pattern <p>`: the program (`Bash(<p> *)`) or glob (`Edit(<p>)`) of
    /// the handler's `if` filter. The process reports only findings of that
    /// pattern, so two handlers matching one call do not report twice.
    pub pattern: Option<String>,
    /// `--async`: the handler runs in the background. Nothing is printed
    /// and no once-per-session line is used up.
    pub quiet: bool,
    /// `--harness <name>`: whose payload is on stdin and whose output
    /// contract is answered (`claude`, `antigravity`, `codex`, `cursor`,
    /// `gemini`, `amp`, `copilot`, `opencode`, `windsurf`, or aliases).
    pub harness: Harness,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            stamp: None,
            pattern: None,
            quiet: false,
            harness: Harness::Claude,
        }
    }
}

impl Options {
    pub fn parse(args: &[String]) -> Options {
        let value = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
        let harness = value("--harness")
            .as_deref()
            .and_then(parse_harness)
            .unwrap_or(Harness::Claude);
        Options {
            stamp: value("--stamp"),
            pattern: value("--pattern"),
            quiet: args.iter().any(|a| a == "--async"),
            harness,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratchet_core::types::HookEventName;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_repo(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ratchet-hook-unit-{tag}-{}-{n}", std::process::id()));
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
            "ratchet: 1\nchecks:\n  - id: tests-fresh\n    kind: freshness\n    from: { source: SKILL.md, quote: run tests }\n    level: enforce\n    when: { changed: [\"src/**\"] }\n    require: { commands: [\"pnpm test\"] }\n    message: \"Files changed after the last passing `pnpm test` ({{stale_files}}). Run `pnpm test`.\"\n    tests:\n      - { trace: [{ edit: src/a.ts }, { run: pnpm test, exit: 0 }, { stop: {} }], expect: pass }\n      - { trace: [{ edit: src/a.ts }, { stop: {} }], expect: fail }\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        dir
    }

    #[test]
    fn stop_blocks_up_to_three_times_when_tests_keep_failing() {
        let dir = temp_repo("retry-fail");
        let start = serde_json::json!({ "session_id": "s1", "cwd": dir, "hook_event_name": "SessionStart" });
        handle(HookEventName::SessionStart, start.to_string().as_bytes(), None);

        std::fs::write(dir.join("src/a.ts"), "export const a = 2;\n").unwrap();

        let fail_test = || {
            let ev = serde_json::json!({
                "session_id": "s1",
                "cwd": dir,
                "hook_event_name": "PostToolUseFailure",
                "tool_name": "Bash",
                "tool_input": { "command": "pnpm test" },
                "error": "Exit code 1",
            });
            handle(HookEventName::PostToolUseFailure, ev.to_string().as_bytes(), None);
        };
        let stop_ev = |active: bool| {
            let ev = serde_json::json!({
                "session_id": "s1",
                "cwd": dir,
                "hook_event_name": "Stop",
                "stop_hook_active": active,
                "last_assistant_message": "Done.",
            });
            handle(HookEventName::Stop, ev.to_string().as_bytes(), None)
        };

        // 1st failing test + Stop #1 -> blocks with tailored failure message.
        fail_test();
        let s1 = stop_ev(false);
        assert_eq!(s1.exit_code, 2, "{s1:?}");
        assert!(s1.stderr.contains("the last `pnpm test` run failed"), "{}", s1.stderr);

        // Stopping immediately without re-running tests -> loop protection allows.
        let s_loop = stop_ev(true);
        assert_eq!(s_loop.exit_code, 0, "{s_loop:?}");
        assert!(!s_loop.stdout.contains("CI will check"), "{}", s_loop.stdout);

        // Re-running tests (still failing) -> Stop #2 blocks even with stop_hook_active=true.
        fail_test();
        let s2 = stop_ev(true);
        assert_eq!(s2.exit_code, 2, "{s2:?}");
        assert!(s2.stderr.contains("the last `pnpm test` run failed"), "{}", s2.stderr);

        // Re-running tests (still failing) -> Stop #3 blocks (3rd and final block).
        fail_test();
        let s3 = stop_ev(true);
        assert_eq!(s3.exit_code, 2, "{s3:?}");

        // Re-running tests (still failing) -> Stop #4 hits the 3-block cap and allows without false CI claim.
        fail_test();
        let s4 = stop_ev(true);
        assert_eq!(s4.exit_code, 0, "{s4:?}");
        assert!(s4.stdout.contains("still open (tests-fresh). Not blocking again."), "{}", s4.stdout);
        assert!(!s4.stdout.contains("CI will check"), "{}", s4.stdout);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn harness_alias_and_fail_open_outputs_match_contracts() {
        assert_eq!(Options::default().harness, ratchet_io::harness::HarnessId::Claude);
        assert_eq!(parse_harness("agy"), Some(Harness::Antigravity));
        assert_eq!(parse_harness("windsurf"), Some(Harness::Windsurf));
        assert!(supports_native_ask(Harness::Claude));
        assert!(supports_native_ask(Harness::Cursor));
        assert!(!supports_native_ask(Harness::Gemini));

        // Strict-JSON harnesses emit valid JSON on fail-open; Antigravity/Claude/Codex/Copilot/Windsurf stay silent.
        for harness in [Harness::Gemini, Harness::Amp, Harness::OpenCode, Harness::Cursor] {
            let pre = runtime::fail_open_output(HookEventName::PreToolUse, harness);
            assert_eq!(pre.exit_code, 0);
            assert!(
                serde_json::from_str::<serde_json::Value>(&pre.stdout).is_ok(),
                "{harness:?} PreToolUse fail-open must be valid JSON: {:?}",
                pre.stdout
            );
            let stop = runtime::fail_open_output(HookEventName::Stop, harness);
            assert_eq!(stop.exit_code, 0);
            assert!(
                serde_json::from_str::<serde_json::Value>(&stop.stdout).is_ok(),
                "{harness:?} Stop fail-open must be valid JSON: {:?}",
                stop.stdout
            );
        }
        for harness in [
            Harness::Claude,
            Harness::Antigravity,
            Harness::Codex,
            Harness::Copilot,
            Harness::Windsurf,
        ] {
            assert_eq!(
                runtime::fail_open_output(HookEventName::PreToolUse, harness),
                ratchet_core::types::HookOutput::silent()
            );
        }
    }
}
