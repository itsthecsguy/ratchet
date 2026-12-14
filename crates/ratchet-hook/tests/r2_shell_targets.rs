//! `PreToolUse` on shell lines, for the fixes made to 0.4.0-rc.1 after its
//! review: what a command reads or writes through a variable, and what a
//! rule that sets `on_opaque` reads behind a program. Driven with JSON
//! payloads against temporary git repos.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Once;

use ratchet_core::types::{HookEventName, HookOutput};
use serde_json::{json, Value};

static NEXT: AtomicU32 = AtomicU32::new(0);
static INIT: Once = Once::new();

fn scratch(name: &str) -> PathBuf {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("ratchet-r2-targets-{}-{n}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

fn state_root() {
    let dir = std::env::temp_dir().join(format!("ratchet-r2-targets-{}-state", std::process::id()));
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

/// Read and write rules on `.env` and `migrations/`, and a rule on `npm`;
/// `ON_OPAQUE` is replaced with the policy of all three.
const CHECKS: &str = r#"ratchet: 1
checks:
  - id: no-env-reads
    kind: action
    from: { source: AGENTS.md, quote: "Never read .env files." }
    level: enforce
    on_opaque: ON_OPAQUE
    match: { read: [".env*", "**/.env*"] }
    message: "{{file}} holds secrets."
    tests:
      match: [".env"]
      no_match: ["src/a.ts"]

  - id: no-env-edits
    kind: action
    from: { source: AGENTS.md, quote: "Never edit .env files." }
    level: enforce
    on_opaque: ON_OPAQUE
    match: { write: [".env*", "**/.env*", "migrations/**"] }
    message: "{{file}} is edited by hand only."
    tests:
      match: [".env"]
      no_match: ["src/a.ts"]

  - id: no-npm
    kind: action
    from: { source: AGENTS.md, quote: "Never run npm." }
    level: enforce
    on_opaque: ON_OPAQUE
    match: { program: [npm] }
    message: "Use pnpm."
    tests:
      match: ["npm i"]
      no_match: ["pnpm i"]

  - id: no-git-clean
    kind: action
    from: { source: AGENTS.md, quote: "Never run git clean -fd." }
    level: enforce
    match: { program: [git], flags: ["-fd"] }
    message: "It deletes untracked files."
    tests:
      match: ["git clean -fd"]
      no_match: ["git clean -n"]
"#;

const AGENTS: &str = "# Rules\n\nNever read .env files.\nNever edit .env files.\nNever run npm.\nNever run git clean -fd.\n";

/// A scratch repository, removed when the test is done with it.
struct Repo(PathBuf);

impl std::ops::Deref for Repo {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A committed repo with the rules at `on_opaque` policy `policy`.
fn repo(name: &str, policy: &str) -> Repo {
    state_root();
    let dir = Repo(scratch(name));
    git(&dir, &["init", "-q", "-b", "main"]);
    write(&dir, ".ratchet/checks.yaml", &CHECKS.replace("ON_OPAQUE", policy));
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
fn deny_reason(out: &HookOutput, command: &str) -> String {
    assert_eq!(out.exit_code, 0, "{command}: a deny is JSON on exit 0");
    let v: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| panic!("{command}: no deny JSON: {out:?}"));
    let h = &v["hookSpecificOutput"];
    assert_eq!(h["permissionDecision"], "deny", "{command}");
    h["permissionDecisionReason"].as_str().unwrap().to_owned()
}

fn denied_by(dir: &Path, command: &str, rule: &str) {
    let reason = deny_reason(&bash(dir, command), command);
    assert!(reason.contains(rule), "{command}: {reason}");
}

#[test]
fn a_read_through_a_variable_the_line_sets_is_judged_as_its_value() {
    let dir = repo("reads", "allow");
    for command in [
        "F=.env; cat \"$F\"",
        "F=.env; grep KEY \"$F\"",
        "F=.env; source \"$F\"",
        "for f in .env .env.local; do cat \"$f\"; done",
        "for f in .env; do\n  cat \"$f\"\ndone",
        "declare F=.env; head -1 \"$F\"",
    ] {
        denied_by(&dir, command, "no-env-reads");
    }
    for command in ["F=src/a.ts; cat \"$F\"", "for f in $(ls); do cat \"$f\"; done", "F=$(echo .env); cat \"$F\""] {
        assert_eq!(bash(&dir, command), HookOutput::silent(), "{command}");
    }
    // Under `on_opaque: deny`, a variable that holds a command's output
    // names a file the line does not spell out.
    let strict = repo("reads-strict", "deny");
    for command in ["F=$(echo .env); cat \"$F\"", "for f in $(ls -a); do cat \"$f\"; done", "read F; cat \"$F\""] {
        denied_by(&strict, command, "DynamicTarget");
    }
    assert_eq!(bash(&strict, "F=src/a.ts; cat \"$F\""), HookOutput::silent());
}

#[test]
fn apply_patch_given_a_fixed_patch_through_a_pipe_writes_its_files() {
    let patch = "*** Begin Patch\n*** Update File: migrations/001.sql\n@@\n-a\n+b\n*** End Patch";
    let dir = repo("patch", "allow");
    for command in [format!("cat <<'EOF' | apply_patch\n{patch}\nEOF\n"), format!("printf '%s' '{patch}' | apply_patch")] {
        denied_by(&dir, &command, "no-env-edits");
    }
    // A patch read from a file is not on the line: `on_opaque` decides.
    assert_eq!(bash(&dir, "cat p.patch | apply_patch"), HookOutput::silent());
    let strict = repo("patch-strict", "deny");
    denied_by(&strict, "cat p.patch | apply_patch", "DynamicTarget");
}

#[test]
fn a_strict_rule_reads_git_config_from_the_environment_and_not_data_sent() {
    let strict = repo("config-strict", "deny");
    for command in [
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.p GIT_CONFIG_VALUE_0='!npm i' git p",
        "env GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.p GIT_CONFIG_VALUE_0='!npm i' git p",
        "GIT_CONFIG_PARAMETERS=\"'alias.p=!npm i'\" git p",
        "NPMCMD='!npm i' git --config-env alias.p=NPMCMD p",
    ] {
        denied_by(&strict, command, "no-npm");
    }
    for command in [
        "gh api repos/o/r/issues -f title='npm ci fails on node 20'",
        "curl -d 'text=npm install is broken' https://example.com/hook",
        "kubectl annotate pod web note='npm i was slow'",
    ] {
        assert_eq!(bash(&strict, command), HookOutput::silent(), "{command}");
    }
    // The default policy reads none of these.
    let dir = repo("config", "allow");
    assert_eq!(bash(&dir, "GIT_CONFIG_VALUE_0='!npm i' git p"), HookOutput::silent());
}

#[test]
fn git_clean_by_an_abbreviated_force_or_without_require_force_is_denied() {
    let dir = repo("clean", "allow");
    for command in [
        "git clean --fo -d",
        "git -c clean.requireForce=false clean -d",
        "GIT_CONFIG_PARAMETERS=\"'clean.requireForce=false'\" git clean -d",
    ] {
        denied_by(&dir, command, "no-git-clean");
    }
    for command in ["git clean -d", "git clean --fo", "git -c clean.requireForce=true clean -d"] {
        assert_eq!(bash(&dir, command), HookOutput::silent(), "{command}");
    }
}
