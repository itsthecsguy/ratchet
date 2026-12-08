//! Regressions for findings of the independent review of the block-format
//! slice. Each test is the reviewer's reproduction, run against the binary.
#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use common::{git, Out, ScratchDir, TestRepo, BIN};

fn ratchet_with_xdg_state(dir: &Path, state: &Path, args: &[&str], path_prefix: Option<&Path>) -> Out {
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
    Out::from_output(cmd.output().unwrap())
}

const RUN_RULE: &str = "## pnpm-only\nNever use npm.\n```rule\nwhen: run\ndeny: npm *\nok: pnpm i\nbad: npm i\n```\n```scenario\nrule: pnpm-only\ntask: Do nothing.\n```\n";

#[test]
fn model_test_never_writes_through_a_symlinked_hooks_file_or_into_real_state() {
    let top = ScratchDir::new("review", "symlink");
    let (repo, fake, state) = (top.path.join("repo"), top.path.join("bin"), top.path.join("xdg"));
    fs::create_dir_all(repo.join(".claude")).unwrap();
    fs::create_dir_all(&fake).unwrap();
    fs::create_dir_all(&state).unwrap();
    let victim = top.path.join("victim.json");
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

    let out = ratchet_with_xdg_state(&repo, &state, &["test", "--models", "claude:test-model", "--runs", "1"], Some(&fake));
    assert!(out.combined().contains("pnpm-only"), "{}", out.combined());
    assert_eq!(fs::read_to_string(&victim).unwrap(), original, "the link target outside the sandbox was rewritten");
    assert_eq!(fs::read_dir(&state).unwrap().count(), 0, "the runner left files in the real state directory");
}

#[test]
fn no_weaken_reports_a_swapped_require_command() {
    let repo = TestRepo::new("review", "require");
    let rule = "## tests-fresh\nRun tests before finishing.\n```rule\nwhen: finish\nlevel: enforce\nrequire: pnpm test\nafter: src/**\nok: edit src/a.js -> run pnpm test -> stop\nbad: edit src/a.js -> stop\n```\n";
    repo.write("CLAUDE.md", rule);
    repo.commit("base");
    repo.write(
        "CLAUDE.md",
        &rule
            .replace("require: pnpm test", "require: true")
            .replace("run pnpm test", "run true"),
    );
    repo.commit("weaken");

    let out = repo.run(&["check", "--ci", "--base", "HEAD~1"]);
    assert_eq!(out.code, 1, "{}", out.combined());
    assert!(out.combined().contains("1 undeclared weakening"), "{}", out.combined());
}

#[test]
fn lint_rejects_a_glob_inside_a_flag() {
    let top = ScratchDir::new("review", "flag");
    let file = top.write(
        "AGENTS.md",
        "## no-force\nNever force push.\n```rule\nwhen: run\ndeny: git push --force*\nok: git push origin main\nbad: git push --force origin main\n```\n",
    );
    let out = ratchet_with_xdg_state(&top.path, &top.path.join("xdg"), &["lint", file.to_str().unwrap()], None);
    assert_eq!(out.code, 1, "{}", out.combined());
    assert!(out.combined().contains("error[E001]") && out.combined().contains("--force*"), "{}", out.combined());
}

#[test]
fn lint_reports_a_rule_fence_inside_an_ordered_list_item() {
    let top = ScratchDir::new("review", "ordered");
    let file = top.write(
        "CLAUDE.md",
        "## Steps\n1. ```rule\nwhen: run\ndeny: npm\n```\n\n## Other\nNever use npm.\n",
    );
    let out = ratchet_with_xdg_state(&top.path, &top.path.join("xdg"), &["lint", file.to_str().unwrap()], None);
    assert_eq!(out.code, 1, "{}", out.combined());
    assert!(out.combined().contains(":2:") && out.combined().contains("error[E001]"), "{}", out.combined());
}
