//! Integration tests for universal 9-harness support, unified guidance
//! discovery, and `ratchet test --list-models` (+ `.ratchet/models.yaml`).

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

struct Repo {
    dir: PathBuf,
    state: PathBuf,
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Repo {
    fn new(name: &str) -> Repo {
        static N: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "ratchet-universal-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&base);
        let repo = Repo { dir: base.join("repo"), state: base.join("state") };
        std::fs::create_dir_all(&repo.dir).unwrap();
        repo.git(&["init", "-q", "-b", "main"]);
        repo
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.dir.join(rel)).unwrap()
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn commit(&self, msg: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", msg]);
    }

    fn run(&self, args: &[&str]) -> Out {
        let out = Command::new(env!("CARGO_BIN_EXE_ratchet"))
            .args(args)
            .current_dir(&self.dir)
            .env("RATCHET_STATE_DIR", &self.state)
            .env("RATCHET_BIN", env!("CARGO_BIN_EXE_ratchet"))
            .env("RATCHET_DEADLINE_SCALE", "20")
            .env("XDG_CONFIG_HOME", self.dir.parent().unwrap().join("xdg-config"))
            .env_remove("RATCHET")
            .env_remove("GITHUB_ACTIONS")
            .output()
            .unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert_eq!(out.code, 0, "ratchet {args:?}\nstdout: {}\nstderr: {}", out.stdout, out.stderr);
        out.stdout
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        if let Some(base) = self.dir.parent() {
            let _ = std::fs::remove_dir_all(base);
        }
    }
}

const ALL_NINE_HOOK_FILES: [&str; 9] = [
    ".claude/settings.local.json",
    ".agents/hooks.json",
    ".codex/hooks.json",
    ".cursor/hooks.json",
    ".gemini/settings.json",
    ".amp/plugins/ratchet.ts",
    ".github/hooks/ratchet.json",
    ".opencode/plugins/ratchet.ts",
    ".windsurf/hooks.json",
];

#[test]
fn setup_sync_doctor_off_on_and_uninstall_across_all_nine_harnesses() {
    let repo = Repo::new("all-nine");
    repo.write(
        "AGENTS.md",
        "# Rules\n\nAlways use pnpm. Never run npm, npx or yarn.\nNever edit .env files.\nAfter your last change, `pnpm test` must pass.\n",
    );
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.write("package.json", r#"{"name":"demo","scripts":{"test":"vitest run"}}"#);
    repo.commit("init");

    // 1. `setup --yes --harness all` installs rules and syncs hooks for all 9 harnesses.
    let setup_out = repo.ok(&["setup", "--yes", "--harness", "all"]);
    assert!(setup_out.contains("Setup complete:"), "{setup_out}");
    // Post-sync notes for OpenCode and Windsurf are shown.
    assert!(setup_out.contains("OpenCode enforces pre/post tool calls"), "{setup_out}");
    assert!(setup_out.contains("Windsurf enforces pre/post tool calls"), "{setup_out}");

    for rel in ALL_NINE_HOOK_FILES {
        assert!(repo.dir.join(rel).is_file(), "expected hook file {rel} to exist");
    }

    // All 9 created hook files are locally excluded in `.git/info/exclude`.
    let exclude = repo.read(".git/info/exclude");
    for rel in ALL_NINE_HOOK_FILES {
        assert!(exclude.contains(rel), "missing {rel} in .git/info/exclude:\n{exclude}");
    }

    // 2. `sync` (re-syncing from manifest) is idempotent across all 9 harnesses.
    let sync_out = repo.ok(&["sync"]);
    assert!(sync_out.contains("Hooks block unchanged"), "{sync_out}");
    assert!(sync_out.contains("Gemini CLI hooks unchanged"), "{sync_out}");
    assert!(sync_out.contains("Amp hooks unchanged"), "{sync_out}");
    assert!(sync_out.contains("GitHub Copilot CLI hooks unchanged"), "{sync_out}");
    assert!(sync_out.contains("OpenCode hooks unchanged"), "{sync_out}");
    assert!(sync_out.contains("Windsurf hooks unchanged"), "{sync_out}");

    // 3. `doctor --json` reports all 9 harnesses in sync and `ok: true`.
    let doc_json_str = repo.ok(&["doctor", "--json"]);
    let doc_json: serde_json::Value = serde_json::from_str(&doc_json_str).unwrap();
    assert_eq!(doc_json["ok"], true, "{doc_json_str}");
    let checks_text = doc_json["checks"].to_string();
    for needle in [
        "hooks block in sync",
        "antigravity hooks in sync",
        "codex hooks in sync",
        "cursor hooks in sync",
        "gemini hooks in sync",
        "amp hooks in sync",
        "copilot hooks in sync",
        "opencode hooks in sync",
        "windsurf hooks in sync",
    ] {
        assert!(checks_text.contains(needle), "missing `{needle}` in doctor --json:\n{doc_json_str}");
    }

    // 4. `off` removes all 9 hook files; `on` restores all 9 from manifest.
    repo.ok(&["off"]);
    for rel in ALL_NINE_HOOK_FILES {
        assert!(!repo.dir.join(rel).exists(), "expected {rel} removed by `off`");
    }
    repo.ok(&["on"]);
    for rel in ALL_NINE_HOOK_FILES {
        assert!(repo.dir.join(rel).is_file(), "expected {rel} restored by `on`");
    }

    // 5. `uninstall` removes all 9 hook files, all exclude lines, state, and checks.yaml.
    let un_out = repo.ok(&["uninstall"]);
    assert!(un_out.contains("Gemini CLI hooks removed"), "{un_out}");
    assert!(un_out.contains("Amp hooks removed"), "{un_out}");
    assert!(un_out.contains("GitHub Copilot CLI hooks removed"), "{un_out}");
    assert!(un_out.contains("OpenCode hooks removed"), "{un_out}");
    assert!(un_out.contains("Windsurf hooks removed"), "{un_out}");
    for rel in ALL_NINE_HOOK_FILES {
        assert!(!repo.dir.join(rel).exists(), "expected {rel} deleted by `uninstall`");
    }
    let exclude_after = repo.read(".git/info/exclude");
    for rel in ALL_NINE_HOOK_FILES {
        assert!(!exclude_after.contains(rel), "exclude line for {rel} leaked:\n{exclude_after}");
    }
    assert_eq!(repo.git(&["status", "--porcelain"]).trim(), "");
}

#[test]
fn test_list_models_and_custom_models_yaml() {
    let repo = Repo::new("list-models");
    repo.write("README.md", "# demo\n");
    repo.commit("init");

    // 1. Built-in `--list-models` text output.
    let text = repo.ok(&["test", "--list-models"]);
    for needle in [
        "Harnesses & drivers:",
        "claude",
        "agy",
        "codex",
        "cursor",
        "gemini",
        "amp",
        "copilot",
        "opencode",
        "Aliases:",
        "opus",
        "sonnet",
        "gpt5",
        "amp-rush",
        "codex:gpt-5.4",
        "opencode:anthropic/claude-sonnet-4-5",
        ".ratchet/models.yaml",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }

    // 2. Built-in `--list-models --json` output.
    let json_str = repo.ok(&["test", "--list-models", "--json"]);
    let doc: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    assert_eq!(doc["version"], 1);
    let models = doc["models"].as_array().unwrap();
    assert!(models.iter().any(|m| m["name"] == "codex" && m["kind"] == "harness"), "{json_str}");
    assert!(models.iter().any(|m| m["name"] == "gpt5" && m["kind"] == "alias"), "{json_str}");

    // 3. `.ratchet/models.yaml` custom alias + custom driver appear in both text and JSON.
    let fake_bin = repo.dir.join("scripts/fake-ollama");
    repo.write("scripts/fake-ollama", "#!/bin/sh\nexit 0\n");
    repo.write(
        ".ratchet/models.yaml",
        &format!(
            r#"aliases:
  my-codex: codex:gpt-5.4@high
  local-qwen: ollama-agent:qwen3-coder:32b
drivers:
  ollama-agent:
    program: '{}'
    args: ["--model", "{{model}}", "--prompt", "{{task}}"]
    hook_target: none
    stream_format: jsonl
"#,
            fake_bin.display().to_string().replace('\'', "''")
        ),
    );

    let custom_text = repo.ok(&["test", "--list-models"]);
    assert!(custom_text.contains("ollama-agent") && custom_text.contains("custom"), "{custom_text}");
    assert!(custom_text.contains("my-codex") && custom_text.contains("codex:gpt-5.4@high"), "{custom_text}");
    assert!(custom_text.contains("local-qwen") && custom_text.contains("ollama-agent:qwen3-coder:32b"), "{custom_text}");
    assert!(custom_text.contains("Loaded config:"), "{custom_text}");

    let custom_json_str = repo.ok(&["test", "--list-models", "--json"]);
    let custom_doc: serde_json::Value = serde_json::from_str(&custom_json_str).unwrap();
    let cmodels = custom_doc["models"].as_array().unwrap();
    assert!(
        cmodels.iter().any(|m| m["name"] == "ollama-agent"
            && m["kind"] == "customdriver"
            && m["available"] == true),
        "{custom_json_str}"
    );
    assert!(
        cmodels.iter().any(|m| m["name"] == "my-codex"
            && m["kind"] == "customalias"
            && m["target"] == "codex:gpt-5.4@high"),
        "{custom_json_str}"
    );
    assert!(
        cmodels.iter().any(|m| m["name"] == "local-qwen"
            && m["kind"] == "customalias"
            && m["harness"] == "ollama-agent"
            && m["available"] == true),
        "{custom_json_str}"
    );
}

#[test]
fn unified_guidance_discovery_across_all_nine_harnesses() {
    let repo = Repo::new("all-guidance");
    repo.write("CLAUDE.local.md", "# Local\nNever one.\n");
    repo.write("AGENT.md", "# Agent\nNever two.\n");
    repo.write("AGENTS.override.md", "# Override\nNever three.\n");
    repo.write(".gemini/GEMINI.md", "# Gemini\nNever four.\n");
    repo.write(".windsurfrules", "Never five.\n");
    repo.write(".windsurf/rules/sub/style.md", "# Windsurf\nNever six.\n");
    repo.write(".clinerules/sub/team.md", "# Cline\nNever seven.\n");
    repo.write(".amp/rules/style.md", "# Amp\nNever eight.\n");
    repo.write(".github/instructions/ts.instructions.md", "# Copilot\nNever nine.\n");
    repo.commit("init");

    // 1. Default `ratchet lint --all` (via `skills::discover`) finds every file.
    let lint_default = repo.ok(&["lint", "--all"]);
    // 2. Explicit directory `ratchet lint . --all` (via `lint.rs:walk_guidance`) finds every file too.
    let lint_dir = repo.ok(&["lint", ".", "--all"]);
    for rel in [
        "CLAUDE.local.md",
        "AGENT.md",
        "AGENTS.override.md",
        ".gemini/GEMINI.md",
        ".windsurfrules",
        ".windsurf/rules/sub/style.md",
        ".clinerules/sub/team.md",
        ".amp/rules/style.md",
        ".github/instructions/ts.instructions.md",
    ] {
        assert!(lint_default.contains(rel), "default lint missing {rel}:\n{lint_default}");
        assert!(lint_dir.contains(rel), "dir lint missing {rel}:\n{lint_dir}");
    }

    // 3. `ratchet init --dry-run` (via `detect.rs:find_guidance`) discovers all 9 files.
    let init_dry = repo.ok(&["init", "--dry-run"]);
    assert!(init_dry.contains("Read 9 guidance files"), "{init_dry}");
}
