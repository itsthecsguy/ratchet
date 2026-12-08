//! Integration tests for v0.1.4 features:
//! - Multi-harness `ratchet sync --shared` across Claude Code, Cursor, Codex CLI,
//!   Windsurf, and Gemini CLI (graceful missing-binary fail-open + ratchet-on-PATH
//!   enforcement + foreign hook preservation + no `.git/info/exclude` pollution).
//! - Unsupported harness skip/error handling for `--shared`.
//! - Windows release / binstall / PowerShell installer wiring checks.

mod common;

use std::fs;
#[cfg(unix)]
use std::io::Write;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Command, Stdio};

use common::{TestRepo, BIN};
#[cfg(unix)]
use common::Out;
#[cfg(unix)]
use serde_json::{json, Value};

fn new_repo(tag: &str) -> TestRepo {
    TestRepo::new("v014", tag)
}

const RULES: &str = r#"# Team Rules

```rule
id: no-npm
when: run
level: enforce
deny: npm *
use: pnpm
say: Use pnpm instead of npm.
ok: pnpm add zod
bad: npm install zod
```

```rule
id: protect-env
when: write
level: enforce
deny: **/.env*
say: Never edit {{file}}.
ok: src/app.ts
bad: .env
```

```rule
id: tests-pass
when: finish
level: enforce
after: src/**/*.ts
require: pnpm test
say: Run pnpm test before stopping.
ok: edit src/a.ts -> run pnpm test -> stop
bad: edit src/a.ts -> stop
```
"#;

#[cfg(unix)]
fn build_minimal_path_without_ratchet(dir: &Path) -> PathBuf {
    use std::os::unix::fs::symlink;

    let bin_dir = dir.join("no-ratchet-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    for tool in ["sh", "cat"] {
        let src = ["/bin", "/usr/bin"]
            .iter()
            .map(|d| Path::new(d).join(tool))
            .find(|p| p.exists())
            .unwrap_or_else(|| panic!("could not locate `{tool}` in /bin or /usr/bin"));
        let dst = bin_dir.join(tool);
        if !dst.exists() {
            symlink(src, dst).unwrap();
        }
    }
    bin_dir
}

#[cfg(unix)]
fn run_shell_hook(cwd: &Path, cmd: &str, payload: &str, path_env: &str, state_dir: &Path) -> Out {
    let mut child = Command::new("/bin/sh")
        .args(["-c", cmd])
        .current_dir(cwd)
        .env("PATH", path_env)
        .env("RATCHET_STATE_DIR", state_dir)
        .env("RATCHET_DEADLINE_SCALE", "20")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    Out {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

#[cfg(unix)]
#[test]
fn sync_shared_multi_harness_fail_open_and_enforce() {
    use std::os::unix::fs::symlink;

    let repo = new_repo("multi-shared");
    repo.write("CLAUDE.md", RULES);

    // Pre-existing team config and foreign hooks across all 6 harnesses must survive intact.
    repo.write(
        ".claude/settings.json",
        r#"{"permissions":{"allow":["Read"]},"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo foreign-claude"}]}]}}"#,
    );
    repo.write(
        ".agents/hooks.json",
        r#"{"custom-agy":{"Stop":[{"command":"echo foreign-agy","timeout":3}]}}"#,
    );
    repo.write(
        ".cursor/hooks.json",
        r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"echo foreign-cursor","timeout":3}]}}"#,
    );
    repo.write(
        ".codex/hooks.json",
        r#"{"custom":"keep-codex","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo foreign-codex"}]}]}}"#,
    );
    repo.write(
        ".windsurf/hooks.json",
        r#"{"hooks":{"pre_run_command":[{"command":"echo foreign-windsurf","show_output":false}]}}"#,
    );
    repo.write(
        ".gemini/settings.json",
        r#"{"theme":"dark","hooks":{"BeforeTool":[{"matcher":"run_shell_command","hooks":[{"name":"foreign","type":"command","command":"echo foreign-gemini"}]}]}}"#,
    );
    repo.commit("init");

    // 1. Sync shared hooks for all 6 repo-committable harnesses.
    let out = repo.ok(&["sync", "--shared", "--harness", "claude,antigravity,cursor,codex,windsurf,gemini"]);
    for expected in [
        ".claude/settings.json",
        ".agents/hooks.json",
        ".cursor/hooks.json",
        ".codex/hooks.json",
        ".windsurf/hooks.json",
        ".gemini/settings.json",
    ] {
        assert!(out.contains(expected), "missing `{expected}` in output:\n{out}");
    }

    // 2. Tracked team config files must NEVER be added to `.git/info/exclude`.
    let exclude = fs::read_to_string(repo.dir.join(".git/info/exclude")).unwrap_or_default();
    for tracked in [
        ".claude/settings.json",
        ".agents/hooks.json",
        ".cursor/hooks.json",
        ".codex/hooks.json",
        ".windsurf/hooks.json",
        ".gemini/settings.json",
    ] {
        assert!(!exclude.contains(tracked), "{tracked} must not be excluded:\n{exclude}");
    }

    // 3. Verify foreign settings & hooks are preserved and graceful wrapper is present.
    let claude_raw = repo.read(".claude/settings.json");
    let agy_raw = repo.read(".agents/hooks.json");
    let cursor_raw = repo.read(".cursor/hooks.json");
    let codex_raw = repo.read(".codex/hooks.json");
    let windsurf_raw = repo.read(".windsurf/hooks.json");
    let gemini_raw = repo.read(".gemini/settings.json");

    assert!(claude_raw.contains("echo foreign-claude") && claude_raw.contains("\"Read\""));
    assert!(agy_raw.contains("echo foreign-agy") && agy_raw.contains("\"custom-agy\""));
    assert!(cursor_raw.contains("echo foreign-cursor"));
    assert!(codex_raw.contains("echo foreign-codex") && codex_raw.contains("keep-codex"));
    assert!(windsurf_raw.contains("echo foreign-windsurf"));
    assert!(gemini_raw.contains("echo foreign-gemini") && gemini_raw.contains("\"dark\""));

    let wrapper_needle = "command -v ratchet >/dev/null 2>&1 || { cat >/dev/null; exit 0; }";
    for (name, raw) in [
        ("claude", &claude_raw),
        ("antigravity", &agy_raw),
        ("cursor", &cursor_raw),
        ("codex", &codex_raw),
        ("windsurf", &windsurf_raw),
        ("gemini", &gemini_raw),
    ] {
        assert!(raw.contains(wrapper_needle), "{name} missing graceful wrapper:\n{raw}");
    }

    // 4. Second run is completely idempotent (unchanged + byte-identical).
    let out2 = repo.ok(&["sync", "--shared", "--harness", "claude,antigravity,cursor,codex,windsurf,gemini"]);
    assert_eq!(out2.matches("unchanged").count(), 6, "expected 6 unchanged lines:\n{out2}");
    assert_eq!(repo.read(".claude/settings.json"), claude_raw);
    assert_eq!(repo.read(".agents/hooks.json"), agy_raw);
    assert_eq!(repo.read(".cursor/hooks.json"), cursor_raw);
    assert_eq!(repo.read(".codex/hooks.json"), codex_raw);
    assert_eq!(repo.read(".windsurf/hooks.json"), windsurf_raw);
    assert_eq!(repo.read(".gemini/settings.json"), gemini_raw);

    // 5. Extract each harness's shell hook command and test BOTH:
    //    (a) missing `ratchet` on PATH -> exit 0, empty stdout, empty stderr
    //    (b) `ratchet` on PATH -> enforces `no-npm` and denies `npm install lodash`
    let claude_doc: Value = serde_json::from_str(&claude_raw).unwrap();
    let agy_doc: Value = serde_json::from_str(&agy_raw).unwrap();
    let cursor_doc: Value = serde_json::from_str(&cursor_raw).unwrap();
    let codex_doc: Value = serde_json::from_str(&codex_raw).unwrap();
    let windsurf_doc: Value = serde_json::from_str(&windsurf_raw).unwrap();
    let gemini_doc: Value = serde_json::from_str(&gemini_raw).unwrap();

    let claude_cmd = claude_doc["hooks"]["PreToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["matcher"] == "Bash")
        .flat_map(|e| e["hooks"].as_array().unwrap().iter())
        .find_map(|h| h["command"].as_str().filter(|c| c.contains("command -v ratchet")))
        .expect("claude shared bash command");

    let agy_cmd = agy_doc["ratchet"]["PreToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["matcher"] == "run_command")
        .flat_map(|e| e["hooks"].as_array().unwrap().iter())
        .find_map(|h| h["command"].as_str().filter(|c| c.contains("command -v ratchet")))
        .expect("antigravity shared run_command hook");

    let cursor_cmd = cursor_doc["hooks"]["beforeShellExecution"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|h| h["command"].as_str().filter(|c| c.contains("command -v ratchet")))
        .expect("cursor shared shell command");

    let codex_cmd = codex_doc["hooks"]["PreToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["matcher"] == "Bash")
        .flat_map(|e| e["hooks"].as_array().unwrap().iter())
        .find_map(|h| h["command"].as_str().filter(|c| c.contains("command -v ratchet")))
        .expect("codex shared bash command");

    let windsurf_cmd = windsurf_doc["hooks"]["pre_run_command"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|h| h["command"].as_str().filter(|c| c.contains("command -v ratchet")))
        .expect("windsurf shared pre_run_command");

    let gemini_cmd = gemini_doc["hooks"]["BeforeTool"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["matcher"] == "run_shell_command")
        .flat_map(|e| e["hooks"].as_array().unwrap().iter())
        .find_map(|h| h["command"].as_str().filter(|c| c.contains("command -v ratchet")))
        .expect("gemini shared BeforeTool command");

    let base = repo.dir.parent().unwrap();
    let no_ratchet_dir = build_minimal_path_without_ratchet(base);
    let no_ratchet_path = no_ratchet_dir.display().to_string();

    let with_ratchet_dir = base.join("with-ratchet-bin");
    fs::create_dir_all(&with_ratchet_dir).unwrap();
    symlink(BIN, with_ratchet_dir.join("ratchet")).unwrap();
    let with_ratchet_path = format!("{}:{}", with_ratchet_dir.display(), no_ratchet_path);

    let claude_payload = json!({
        "session_id": "s-claude",
        "cwd": repo.dir,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "npm install lodash" }
    })
    .to_string();

    let agy_payload = json!({
        "conversationId": "s-antigravity",
        "cwd": repo.dir,
        "workspacePaths": [repo.dir],
        "toolCall": {
            "id": "tc-1",
            "name": "run_command",
            "args": { "CommandLine": "npm install lodash" }
        }
    })
    .to_string();

    let cursor_payload = json!({
        "conversation_id": "s-cursor",
        "cwd": repo.dir,
        "command": "npm install lodash"
    })
    .to_string();

    let codex_payload = json!({
        "session_id": "s-codex",
        "cwd": repo.dir,
        "tool_name": "Bash",
        "tool_input": { "command": "npm install lodash" }
    })
    .to_string();

    let windsurf_payload = json!({
        "agent_action_name": "pre_run_command",
        "trajectory_id": "s-windsurf",
        "tool_info": {
            "command_line": "npm install lodash",
            "cwd": repo.dir
        }
    })
    .to_string();

    let gemini_payload = json!({
        "session_id": "s-gemini",
        "cwd": repo.dir,
        "tool_name": "run_shell_command",
        "tool_input": { "command": "npm install lodash" }
    })
    .to_string();

    // (a) Missing `ratchet` on PATH -> every harness drains stdin and exits 0 silently.
    for (name, cmd, payload) in [
        ("claude", claude_cmd, &claude_payload),
        ("antigravity", agy_cmd, &agy_payload),
        ("cursor", cursor_cmd, &cursor_payload),
        ("codex", codex_cmd, &codex_payload),
        ("windsurf", windsurf_cmd, &windsurf_payload),
        ("gemini", gemini_cmd, &gemini_payload),
    ] {
        let miss = run_shell_hook(&repo.dir, cmd, payload, &no_ratchet_path, &repo.state);
        assert_eq!(miss.code, 0, "{name} miss should exit 0, stderr: {}", miss.stderr);
        assert!(miss.stdout.is_empty(), "{name} miss stdout should be empty, got: {}", miss.stdout);
        assert!(miss.stderr.is_empty(), "{name} miss stderr should be empty, got: {}", miss.stderr);
    }

    // (b) `ratchet` on PATH -> every harness enforces and denies `npm install lodash`.
    let claude_hit = run_shell_hook(&repo.dir, claude_cmd, &claude_payload, &with_ratchet_path, &repo.state);
    assert_eq!(claude_hit.code, 0, "claude stderr: {}", claude_hit.stderr);
    let claude_out: Value = serde_json::from_str(&claude_hit.stdout).unwrap();
    assert_eq!(claude_out["hookSpecificOutput"]["permissionDecision"], "deny", "{}", claude_hit.stdout);
    assert!(claude_hit.stdout.contains("no-npm"), "{}", claude_hit.stdout);

    let agy_hit = run_shell_hook(&repo.dir, agy_cmd, &agy_payload, &with_ratchet_path, &repo.state);
    assert_eq!(agy_hit.code, 0, "antigravity stderr: {}", agy_hit.stderr);
    let agy_out: Value = serde_json::from_str(&agy_hit.stdout).unwrap();
    assert_eq!(agy_out["decision"], "deny", "{}", agy_hit.stdout);
    assert!(agy_hit.stdout.contains("no-npm"), "{}", agy_hit.stdout);

    let cursor_hit = run_shell_hook(&repo.dir, cursor_cmd, &cursor_payload, &with_ratchet_path, &repo.state);
    assert_eq!(cursor_hit.code, 0, "cursor stderr: {}", cursor_hit.stderr);
    let cursor_out: Value = serde_json::from_str(&cursor_hit.stdout).unwrap();
    assert_eq!(cursor_out["permission"], "deny", "{}", cursor_hit.stdout);
    assert!(cursor_hit.stdout.contains("no-npm"), "{}", cursor_hit.stdout);

    let codex_hit = run_shell_hook(&repo.dir, codex_cmd, &codex_payload, &with_ratchet_path, &repo.state);
    assert_eq!(codex_hit.code, 0, "codex stderr: {}", codex_hit.stderr);
    let codex_out: Value = serde_json::from_str(&codex_hit.stdout).unwrap();
    assert_eq!(codex_out["hookSpecificOutput"]["permissionDecision"], "deny", "{}", codex_hit.stdout);
    assert!(codex_hit.stdout.contains("no-npm"), "{}", codex_hit.stdout);

    let windsurf_hit = run_shell_hook(&repo.dir, windsurf_cmd, &windsurf_payload, &with_ratchet_path, &repo.state);
    assert_eq!(windsurf_hit.code, 2, "windsurf deny must exit 2, stdout={} stderr={}", windsurf_hit.stdout, windsurf_hit.stderr);
    assert!(windsurf_hit.stdout.is_empty(), "windsurf deny stdout should be empty: {}", windsurf_hit.stdout);
    assert!(windsurf_hit.stderr.contains("no-npm"), "windsurf stderr: {}", windsurf_hit.stderr);

    let gemini_hit = run_shell_hook(&repo.dir, gemini_cmd, &gemini_payload, &with_ratchet_path, &repo.state);
    assert_eq!(gemini_hit.code, 0, "gemini stderr: {}", gemini_hit.stderr);
    let gemini_out: Value = serde_json::from_str(&gemini_hit.stdout).unwrap();
    assert_eq!(gemini_out["decision"], "deny", "{}", gemini_hit.stdout);
    assert!(gemini_hit.stdout.contains("no-npm"), "{}", gemini_hit.stdout);
}

#[test]
fn sync_shared_all_skips_non_shared_harnesses_and_rejects_unsupported_only() {
    let repo = new_repo("shared-all");
    repo.write("AGENTS.md", RULES);
    repo.commit("init");

    // `--harness all` syncs the 6 supported team-shared harnesses and notes skipped ones.
    let out = repo.ok(&["sync", "--shared", "--harness", "all"]);
    for rel in [
        ".claude/settings.json",
        ".agents/hooks.json",
        ".cursor/hooks.json",
        ".codex/hooks.json",
        ".windsurf/hooks.json",
        ".gemini/settings.json",
    ] {
        assert!(repo.dir.join(rel).is_file(), "expected {rel} to exist");
        assert!(out.contains(rel), "expected {rel} in output:\n{out}");
    }
    assert!(out.contains("skipped"), "expected skip note for non-shared harnesses:\n{out}");
    assert!(out.contains("opencode") && out.contains("amp"), "{out}");

    // Nothing added to `.git/info/exclude` (only git's default comment lines).
    let exclude = fs::read_to_string(repo.dir.join(".git/info/exclude")).unwrap_or_default();
    let non_comment: Vec<&str> = exclude
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert!(non_comment.is_empty(), "shared sync must not touch exclude:\n{exclude}");

    // Explicitly passing ONLY an unsupported harness returns a clear error.
    let err = repo.run(&["sync", "--shared", "--harness", "opencode"]);
    assert_ne!(err.code, 0, "expected error for unsupported --shared harness");
    assert!(
        err.stderr.contains("--shared does not support opencode"),
        "unexpected stderr: {}",
        err.stderr
    );
}

#[test]
fn sync_shared_replaces_prior_local_hooks_cleanly() {
    let repo = new_repo("shared-upgrade");
    repo.write("AGENTS.md", RULES);
    repo.commit("init");

    // Local sync first writes hardcoded binary paths.
    let bin_json = serde_json::to_string(BIN).unwrap();
    let bin_json = bin_json.trim_matches('"');
    repo.ok(&["sync", "--harness", "antigravity,cursor,codex,windsurf,gemini"]);
    assert!(repo.read(".agents/hooks.json").contains(bin_json));
    assert!(repo.read(".cursor/hooks.json").contains(bin_json));

    // Switching to `--shared` strips local handlers and writes wrapped handlers cleanly (no duplicates).
    repo.ok(&["sync", "--shared", "--harness", "antigravity,cursor,codex,windsurf,gemini"]);
    for rel in [".agents/hooks.json", ".cursor/hooks.json", ".codex/hooks.json", ".windsurf/hooks.json", ".gemini/settings.json"] {
        let raw = repo.read(rel);
        assert!(!raw.contains(BIN) && !raw.contains(bin_json), "{rel} still contains hardcoded local binary:\n{raw}");
        assert!(raw.contains("command -v ratchet"), "{rel} missing shared wrapper:\n{raw}");
    }
}

#[test]
fn windows_distribution_files_are_consistent() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();

    let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml")).unwrap();
    assert!(cargo_toml.contains("[package.metadata.binstall.overrides.x86_64-pc-windows-msvc]"));
    assert!(cargo_toml.contains("pkg-fmt = \"zip\""));
    assert!(cargo_toml.contains(".zip"));

    let release_yml = fs::read_to_string(workspace_root.join(".github/workflows/release.yml")).unwrap();
    assert!(release_yml.contains("windows-latest"));
    assert!(release_yml.contains("x86_64-pc-windows-msvc"));
    assert!(release_yml.contains("ratchet-*.zip"));
    assert!(release_yml.contains("Compress-Archive"));
    assert!(release_yml.contains("sha256sum ratchet-*.tar.gz ratchet-*.zip > SHA256SUMS.txt"));

    let install_ps1 = fs::read_to_string(workspace_root.join("scripts/install.ps1")).unwrap();
    assert!(install_ps1.contains("x86_64-pc-windows-msvc"));
    assert!(install_ps1.contains("RATCHET_VERSION"));
    assert!(install_ps1.contains("SHA256SUMS.txt"));
    assert!(install_ps1.contains("Get-FileHash"));
    assert!(install_ps1.contains("-Algorithm SHA256"));
    assert!(install_ps1.contains("LOCALAPPDATA"));
    assert!(install_ps1.contains("ratchet.exe"));
    assert!(install_ps1.contains("--version"));
}

#[cfg(unix)]
#[test]
fn shared_hooks_survive_doctor_status_fix_and_stale_hook_fire() {
    let repo = new_repo("shared-doctor-resync");
    repo.write("CLAUDE.md", RULES);
    repo.commit("init");

    // 1. Sync `--shared` across all 6 supported harnesses (no local hooks, no exclude entries).
    repo.ok(&["sync", "--shared", "--harness", "claude,antigravity,cursor,codex,windsurf,gemini"]);
    assert!(
        !repo.dir.join(".claude/settings.local.json").exists(),
        "sync --shared must not create .claude/settings.local.json"
    );

    // 2. `ratchet doctor` exits 0 and reports shared hooks in sync; `status` reports shared too.
    let doc = repo.run(&["doctor"]);
    assert_eq!(doc.code, 0, "doctor failed after --shared:\nstdout: {}\nstderr: {}", doc.stdout, doc.stderr);
    assert!(doc.stdout.contains("shared"), "doctor should note shared hooks:\n{}", doc.stdout);
    assert!(doc.stdout.contains(".claude/settings.json"), "{}", doc.stdout);
    assert!(doc.stdout.contains(".agents/hooks.json"), "{}", doc.stdout);

    let status = repo.ok(&["status"]);
    assert!(status.contains("hooks: in sync (shared,"), "status should recognize Claude shared hooks:\n{status}");
    assert!(status.contains("antigravity hooks: in sync (shared,"), "{status}");
    assert!(status.contains("cursor hooks: in sync (shared,"), "{status}");

    // 3. `ratchet doctor --fix` when in sync must NOT clobber shared wrappers,
    //    must NOT create `.claude/settings.local.json`, and must NOT touch `.git/info/exclude`.
    let before_claude = repo.read(".claude/settings.json");
    let before_agy = repo.read(".agents/hooks.json");
    let before_cursor = repo.read(".cursor/hooks.json");
    let doc_fix = repo.run(&["doctor", "--fix"]);
    assert_eq!(doc_fix.code, 0, "doctor --fix failed:\n{}\n{}", doc_fix.stdout, doc_fix.stderr);
    assert!(!repo.dir.join(".claude/settings.local.json").exists());
    assert_eq!(repo.read(".claude/settings.json"), before_claude);
    assert_eq!(repo.read(".agents/hooks.json"), before_agy);
    assert_eq!(repo.read(".cursor/hooks.json"), before_cursor);
    let exclude = fs::read_to_string(repo.dir.join(".git/info/exclude")).unwrap_or_default();
    assert!(!exclude.contains(".claude/settings"), "exclude touched:\n{exclude}");
    assert!(!exclude.contains(".agents/hooks.json"), "exclude touched:\n{exclude}");
    assert!(!exclude.contains(".cursor/hooks.json"), "exclude touched:\n{exclude}");

    // 4. Add a new rule so the expected stamp changes -> stale-stamp hook fire MUST NOT
    //    auto-overwrite shared files or create `.claude/settings.local.json`, and MUST suggest `--shared`.
    let updated_rules = format!(
        "{RULES}\n## no-yarn\nNever run yarn.\n\n```rule\nid: no-yarn\nwhen: run\nlevel: enforce\ndeny: yarn *\nsay: Use pnpm instead of yarn.\nok: pnpm install\nbad: yarn install\n```\n"
    );
    repo.write("CLAUDE.md", &updated_rules);

    let payload = json!({
        "session_id": "s-stale-shared",
        "cwd": repo.dir,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "echo hi" }
    })
    .to_string();
    let mut child = Command::new(BIN)
        .args(["hook", "PreToolUse", "--stamp", "0000000000000000"])
        .current_dir(&repo.dir)
        .env("RATCHET_STATE_DIR", &repo.state)
        .env("RATCHET_DEADLINE_SCALE", "20")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
    let hook_out = child.wait_with_output().unwrap();
    let hook_stdout = String::from_utf8_lossy(&hook_out.stdout);
    assert!(hook_out.status.success(), "stale hook failed: {}", String::from_utf8_lossy(&hook_out.stderr));
    assert!(
        hook_stdout.contains("ratchet sync --shared"),
        "expected stale shared-hooks hint in hook output:\n{hook_stdout}"
    );
    assert!(
        !repo.dir.join(".claude/settings.local.json").exists(),
        "stale hook fire must not create .claude/settings.local.json"
    );
    assert_eq!(repo.read(".claude/settings.json"), before_claude, "stale hook must not silently edit committed file");

    let agy_stale_payload = json!({
        "conversationId": "s-stale-agy-shared",
        "cwd": repo.dir,
        "workspacePaths": [repo.dir],
        "toolCall": {
            "id": "tc-stale",
            "name": "run_command",
            "args": { "CommandLine": "echo hi" }
        }
    })
    .to_string();
    let mut agy_child = Command::new(BIN)
        .args(["hook", "PreToolUse", "--harness", "antigravity", "--stamp", "0000000000000000"])
        .current_dir(&repo.dir)
        .env("RATCHET_STATE_DIR", &repo.state)
        .env("RATCHET_DEADLINE_SCALE", "20")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    agy_child.stdin.take().unwrap().write_all(agy_stale_payload.as_bytes()).unwrap();
    let agy_stale_out = agy_child.wait_with_output().unwrap();
    assert!(agy_stale_out.status.success(), "stale agy hook failed: {}", String::from_utf8_lossy(&agy_stale_out.stderr));
    assert_eq!(
        repo.read(".agents/hooks.json"),
        before_agy,
        "stale antigravity hook must not silently overwrite committed shared hooks"
    );

    // 5. `ratchet doctor --fix` on stale shared hooks updates them IN PLACE with shared wrappers.
    let doc_fix2 = repo.run(&["doctor", "--fix"]);
    assert_eq!(doc_fix2.code, 0, "doctor --fix on stale shared failed:\n{}\n{}", doc_fix2.stdout, doc_fix2.stderr);
    assert!(!repo.dir.join(".claude/settings.local.json").exists());
    for rel in [
        ".claude/settings.json",
        ".agents/hooks.json",
        ".cursor/hooks.json",
        ".codex/hooks.json",
        ".windsurf/hooks.json",
        ".gemini/settings.json",
    ] {
        let raw = repo.read(rel);
        assert!(raw.contains("command -v ratchet"), "{rel} lost shared wrapper after doctor --fix:\n{raw}");
        assert!(!raw.contains(BIN), "{rel} leaked local binary path after doctor --fix:\n{raw}");
    }
    let exclude2 = fs::read_to_string(repo.dir.join(".git/info/exclude")).unwrap_or_default();
    assert!(
        !exclude2.contains(".claude/settings")
            && !exclude2.contains(".agents/hooks.json")
            && !exclude2.contains(".cursor/hooks.json"),
        "{exclude2}"
    );
}

#[test]
fn shared_hooks_not_clobbered_by_status_off_on_demote_and_promote() {
    let repo = new_repo("shared-lifecycle");
    repo.write("CLAUDE.md", RULES);
    repo.commit("init");

    let shared_files = [
        ".claude/settings.json",
        ".agents/hooks.json",
        ".cursor/hooks.json",
        ".codex/hooks.json",
        ".windsurf/hooks.json",
        ".gemini/settings.json",
    ];
    let bin_json = serde_json::to_string(BIN).unwrap();
    let bin_json = bin_json.trim_matches('"');

    let assert_shared_intact = |step: &str| {
        assert!(
            !repo.dir.join(".claude/settings.local.json").exists(),
            "{step}: must not create .claude/settings.local.json"
        );
        for rel in shared_files {
            let raw = repo.read(rel);
            assert!(
                raw.contains("command -v ratchet"),
                "{step}: {rel} lost shared wrapper:\n{raw}"
            );
            assert!(
                !raw.contains(BIN) && !raw.contains(bin_json),
                "{step}: {rel} leaked local binary path:\n{raw}"
            );
        }
        let exclude = fs::read_to_string(repo.dir.join(".git/info/exclude")).unwrap_or_default();
        for rel in shared_files {
            assert!(
                !exclude.contains(rel),
                "{step}: {rel} must not be added to .git/info/exclude:\n{exclude}"
            );
        }
    };

    // 1. Sync shared hooks across all 6 repo-committable harnesses.
    repo.ok(&["sync", "--shared", "--harness", "claude,antigravity,cursor,codex,windsurf,gemini"]);
    assert_shared_intact("initial sync --shared");

    // 2. Make hooks stale by adding a new rule, then run `status`:
    //    auto-resync must preserve shared wrappers (never overwrite with local paths).
    let updated_rules = format!(
        "{RULES}\n## no-yarn\nNever run yarn.\n\n```rule\nid: no-yarn\nwhen: run\nlevel: enforce\ndeny: yarn *\nsay: Use pnpm.\nok: pnpm install\nbad: yarn install\n```\n"
    );
    repo.write("CLAUDE.md", &updated_rules);
    let st = repo.ok(&["status"]);
    assert!(st.contains("(shared,"), "status should report shared hooks:\n{st}");
    assert_shared_intact("status on stale shared");

    // 3. `ratchet off` must disable locally without stripping committed shared hook files.
    let before_off: Vec<String> = shared_files.iter().map(|rel| repo.read(rel)).collect();
    repo.ok(&["off"]);
    assert_shared_intact("off");
    for (rel, before) in shared_files.iter().zip(before_off.iter()) {
        assert_eq!(&repo.read(rel), before, "off must not modify committed shared file {rel}");
    }

    // 4. `ratchet on` must re-enable without clobbering shared hooks with local paths.
    repo.ok(&["on"]);
    assert_shared_intact("on");

    // 5. `ratchet demote` and `ratchet promote` must preserve shared wrappers across all 6 harnesses.
    repo.ok(&["demote", "no-npm", "--to", "shadow", "--reason", "test shared preservation"]);
    assert_shared_intact("demote");

    repo.ok(&["promote", "no-npm", "--to", "enforce"]);
    assert_shared_intact("promote");
}
