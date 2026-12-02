//! Regressions for findings of the independent review of the block-format
//! slice. Each test is the reviewer's reproduction, run against the binary.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_ratchet");

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ratchet-review-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn git(dir: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args(args)
        .output()
        .unwrap()
        .status
        .success();
    assert!(ok, "git {args:?}");
}

fn ratchet(dir: &Path, state: &Path, args: &[&str], path_prefix: Option<&Path>) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(dir)
        .args(args)
        .env_remove("RATCHET_STATE_DIR")
        .env("XDG_STATE_HOME", state)
        .env("RATCHET_DEADLINE_SCALE", "20");
    if let Some(prefix) = path_prefix {
        let path = std::env::var("PATH").unwrap_or_default();
        cmd.env("PATH", format!("{}:{path}", prefix.display()));
    }
    cmd.output().unwrap()
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

const RUN_RULE: &str = "## pnpm-only\nNever use npm.\n```rule\nwhen: run\ndeny: npm *\nok: pnpm i\nbad: npm i\n```\n```scenario\nrule: pnpm-only\ntask: Do nothing.\n```\n";

#[test]
fn model_test_never_writes_through_a_symlinked_hooks_file_or_into_real_state() {
    let top = scratch("symlink");
    let (repo, fake, state) = (top.join("repo"), top.join("bin"), top.join("xdg"));
    fs::create_dir_all(repo.join(".claude")).unwrap();
    fs::create_dir_all(&fake).unwrap();
    fs::create_dir_all(&state).unwrap();
    let victim = top.join("victim.json");
    let original = "{\"permissions\": {\"allow\": [\"Bash(ls *)\"]}}\n";
    fs::write(&victim, original).unwrap();
    std::os::unix::fs::symlink(&victim, repo.join(".claude/settings.local.json")).unwrap();
    fs::write(repo.join("CLAUDE.md"), RUN_RULE).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "base"]);
    let claude = fake.join("claude");
    fs::write(&claude, "#!/bin/sh\necho '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"num_turns\":1,\"total_cost_usd\":0.0}'\n").unwrap();
    fs::set_permissions(&claude, fs::Permissions::from_mode(0o755)).unwrap();

    let out = ratchet(&repo, &state, &["test", "--models", "claude:test-model", "--runs", "1"], Some(&fake));
    assert!(text(&out).contains("pnpm-only"), "{}", text(&out));
    assert_eq!(fs::read_to_string(&victim).unwrap(), original, "the link target outside the sandbox was rewritten");
    assert_eq!(fs::read_dir(&state).unwrap().count(), 0, "the runner left files in the real state directory");
    let _ = fs::remove_dir_all(&top);
}

#[test]
fn no_weaken_reports_a_swapped_require_command() {
    let top = scratch("require");
    let (repo, state) = (top.join("repo"), top.join("xdg"));
    fs::create_dir_all(&repo).unwrap();
    let rule = "## tests-fresh\nRun tests before finishing.\n```rule\nwhen: finish\nlevel: enforce\nrequire: pnpm test\nafter: src/**\nok: edit src/a.js -> run pnpm test -> stop\nbad: edit src/a.js -> stop\n```\n";
    fs::write(repo.join("CLAUDE.md"), rule).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "base"]);
    fs::write(repo.join("CLAUDE.md"), rule.replace("require: pnpm test", "require: true").replace("run pnpm test", "run true")).unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "weaken"]);

    let out = ratchet(&repo, &state, &["check", "--ci", "--base", "HEAD~1"], None);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("1 undeclared weakening"), "{}", text(&out));
    let _ = fs::remove_dir_all(&top);
}

#[test]
fn lint_rejects_a_glob_inside_a_flag() {
    let top = scratch("flag");
    let file = top.join("AGENTS.md");
    fs::write(&file, "## no-force\nNever force push.\n```rule\nwhen: run\ndeny: git push --force*\nok: git push origin main\nbad: git push --force origin main\n```\n").unwrap();
    let out = ratchet(&top, &top.join("xdg"), &["lint", file.to_str().unwrap()], None);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("error[E001]") && text(&out).contains("--force*"), "{}", text(&out));
    let _ = fs::remove_dir_all(&top);
}

#[test]
fn lint_reports_a_rule_fence_inside_an_ordered_list_item() {
    let top = scratch("ordered");
    let file = top.join("CLAUDE.md");
    fs::write(&file, "## Steps\n1. ```rule\nwhen: run\ndeny: npm\n```\n\n## Other\nNever use npm.\n").unwrap();
    let out = ratchet(&top, &top.join("xdg"), &["lint", file.to_str().unwrap()], None);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains(":2:") && text(&out).contains("error[E001]"), "{}", text(&out));
    let _ = fs::remove_dir_all(&top);
}
