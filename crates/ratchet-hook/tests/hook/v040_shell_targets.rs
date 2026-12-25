//! `PreToolUse` on shell lines against write rules, for the 0.4.0 fixes to
//! what a command writes: driven with JSON payloads against temporary git
//! repos, under the default `on_opaque` policy.

use std::path::{Path, PathBuf};
use std::time::Duration;

use ratchet_core::types::{HookEventName, HookOutput};
use serde_json::{json, Value};

use crate::support::{git, scratch, write};

const CHECKS: &str = r#"ratchet: 1
checks:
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
    match: { write: ["migrations/**"] }
    message: "{{file}} is a migration."
    tests:
      match: ["migrations/001.sql"]
      no_match: ["src/a.ts"]
"#;

const AGENTS: &str = "# Rules\n\nNever edit .env files.\nNever edit a migration.\n";

/// A committed repo with the two write rules, `migrations/` and `src/`.
fn repo(name: &str) -> PathBuf {
    repo_with(name, CHECKS)
}

fn repo_with(name: &str, checks: &str) -> PathBuf {
    let dir = scratch(name);
    git(&dir, &["init", "-q", "-b", "main"]);
    write(&dir, ".ratchet/checks.yaml", checks);
    write(&dir, "AGENTS.md", AGENTS);
    write(&dir, "migrations/001.sql", "create table a (id int);\n");
    write(&dir, "src/a.ts", "export const a = 1;\n");
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    dir
}

fn bash(dir: &Path, command: &str) -> HookOutput {
    let id = format!("toolu_{}", crate::support::next());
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
fn deny_reason(out: &HookOutput, command: &str) -> String {
    assert_eq!(out.exit_code, 0, "{command}: a deny is JSON on exit 0");
    let v: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| panic!("{command}: no deny JSON: {out:?}"));
    let h = &v["hookSpecificOutput"];
    assert_eq!(h["permissionDecision"], "deny", "{command}");
    h["permissionDecisionReason"].as_str().unwrap().to_owned()
}

fn files(n: usize) -> String {
    (0..n).map(|i| format!("build/f{i}.o")).collect::<Vec<_>>().join(" ")
}

#[test]
fn a_protected_path_after_sixty_four_others_on_one_command_is_denied() {
    let dir = repo("cap");
    let many = files(64);
    let redirects: String = (0..64).map(|i| format!(" > build/o{i}")).collect();
    for (command, rule) in [
        (format!("rm -f {many} .env"), "no-env-writes"),
        (format!("touch {many} .env"), "no-env-writes"),
        (format!("git rm -q {many} migrations/001.sql"), "no-migration-edits"),
        (format!("rm -rf {many} migrations"), "no-migration-edits"),
        (format!("echo x | tee {many} .env"), "no-env-writes"),
        (format!("echo x{redirects} > .env"), "no-env-writes"),
    ] {
        let reason = deny_reason(&bash(&dir, &command), &command);
        assert!(reason.contains(rule), "{command}: {reason}");
    }
    // The longest line the hook reads, with the protected path last.
    let mut command = String::from("rm -f");
    let mut i = 0;
    while command.len() < ratchet_shell::MAX_COMMAND_BYTES - 16 {
        command.push_str(&format!(" f{i}"));
        i += 1;
    }
    command.push_str(" .env");
    let reason = deny_reason(&bash(&dir, &command), "a 64 KiB rm line");
    assert!(reason.contains("no-env-writes"), "{reason}");
    // Without it, the same line passes.
    let allowed = command.trim_end_matches(" .env");
    // And in good time. The tests' deadlines are too long to show a slow
    // resolver, and a clock also counts the wait for a busy machine; so the
    // whole call's processor time is held to the 40 ms that resolving paths
    // may take, twenty times over for a debug build. A busy machine makes
    // that time longer too, so one call in three is enough.
    let limit = Duration::from_millis(40) * 20;
    let took: Vec<Duration> = (0..3)
        .map(|_| {
            let before = cpu_time();
            assert_eq!(bash(&dir, allowed), HookOutput::silent());
            cpu_time() - before
        })
        .collect();
    assert!(took.iter().any(|t| *t < limit), "a 64 KiB rm line took {took:?} of processor time");
}

/// What this thread has run for. Zero where the system does not say, which
/// is everywhere but Linux.
fn cpu_time() -> Duration {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
    Duration::from_nanos(stat.split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0))
}

#[test]
fn ln_and_install_into_an_existing_directory_are_judged_as_the_file_they_make() {
    let dir = repo("ln-install");
    for command in [
        "install /tmp/new/001.sql migrations",
        "install -m 644 new/002.sql migrations",
        "ln -s ../002.sql migrations",
        "ln -sf /tmp/new/001.sql migrations",
        "cd src && ln -s ../x.sql ../migrations",
    ] {
        let reason = deny_reason(&bash(&dir, command), command);
        assert!(reason.contains("no-migration-edits"), "{command}: {reason}");
    }
    // `src` holds no protected file, and `ln -T` makes `migrations` itself.
    for command in ["install new/x.ts src", "ln -s ../x.sql src", "ln -sT ../x.sql migrations"] {
        assert_eq!(bash(&dir, command), HookOutput::silent(), "{command}");
    }
}

#[test]
fn find_that_removes_from_a_directory_the_line_moved_to_is_denied() {
    let dir = repo("find");
    for command in [
        "cd migrations && find . -type f -delete",
        "cd migrations && find . -mindepth 1 -delete",
        "cd migrations && find -type f -delete",
        "cd migrations && find . -exec rm {} +",
        "cd src && find ../migrations -delete",
    ] {
        let reason = deny_reason(&bash(&dir, command), command);
        assert!(reason.contains("no-migration-edits"), "{command}: {reason}");
    }
    // At the root `.` is the whole repository, which no rule names; a
    // narrowed search is not followed.
    for command in [
        "find . -type f -delete",
        "find -delete",
        "cd src && find .. -delete",
        "find . -name '*.pyc' -delete",
        "cd src && find . -delete",
    ] {
        assert_eq!(bash(&dir, command), HookOutput::silent(), "{command}");
    }
}

#[test]
fn unstaging_or_untracking_a_protected_file_is_not_a_write_to_it() {
    let dir = repo("restore");
    for command in ["git restore --staged migrations/001.sql", "git restore -S .env", "git rm --cached .env", "git rm -r --cached migrations"] {
        assert_eq!(bash(&dir, command), HookOutput::silent(), "{command}");
    }
    for (command, rule) in [
        ("git restore -SW migrations/001.sql", "no-migration-edits"),
        ("git restore --staged --worktree .env", "no-env-writes"),
        ("git restore migrations/001.sql", "no-migration-edits"),
        ("git rm .env", "no-env-writes"),
    ] {
        let reason = deny_reason(&bash(&dir, command), command);
        assert!(reason.contains(rule), "{command}: {reason}");
    }
}

#[test]
fn a_path_through_a_link_made_earlier_on_the_line_is_denied_under_on_opaque_deny() {
    let strict = CHECKS.replacen("    level: enforce\n", "    level: enforce\n    on_opaque: deny\n", 1);
    let dir = repo_with("new-link", &strict);
    for command in ["ln -s .env alias && echo x > alias", "ln -s .env alias && cat alias", "ln -s migrations m; cd m && rm 001.sql"] {
        let reason = deny_reason(&bash(&dir, command), command);
        assert!(reason.contains("NewLink"), "{command}: {reason}");
    }
    assert_eq!(bash(&dir, "ln -sf ../shared/config.json config.json && echo done"), HookOutput::silent());
    // The default lets an opaque call through.
    let dir = repo("new-link-default");
    assert_eq!(bash(&dir, "ln -s .env alias && echo x > alias"), HookOutput::silent());
}

/// Past the 64th target of a command a path is judged as typed; what 0.3.0
/// resolved through a link is still resolved.
#[cfg(unix)]
#[test]
fn a_link_that_0_3_0_resolved_is_still_resolved_on_a_command_with_many_targets() {
    let strict = CHECKS.replacen("    level: enforce\n", "    level: enforce\n    on_opaque: deny\n", 1);
    for (dir, strict) in [(repo("many-links"), false), (repo_with("many-links-strict", &strict), true)] {
        std::os::unix::fs::symlink(".env", dir.join("alias")).unwrap();
        let many = files(64);
        let redirects: String = (0..64).map(|i| format!(" > build/o{i}")).collect();
        let mut commands = vec![
            format!("rm -f alias {many}"),
            format!("{{ rm -f {many}; }} > alias"),
            format!("{{ echo x; }}{redirects} > alias"),
        ];
        if strict {
            // A path named through a variable past the 64th makes the line
            // opaque, as in 0.3.0.
            commands.push(format!("F=alias; rm -f {} \"$F\"", files(63)));
        }
        for command in commands {
            let reason = deny_reason(&bash(&dir, &command), &command);
            assert!(reason.contains("no-env-writes") || reason.contains("CarryLimit"), "{command}: {reason}");
        }
    }
}
