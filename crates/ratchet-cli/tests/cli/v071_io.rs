//! Fixes of 0.7.1 in what Ratchet reads from and writes to a repository,
//! each driven through the binary.

#[cfg(unix)]
use crate::common::{feed, isolate, BIN};
use crate::common::{Out, TestRepo};

/// A guidance file with one enforced `when: run` rule that denies `program`.
fn denies(program: &str) -> String {
    format!(
        "# Rules\n\n## no-{program}\n\nNever use {program}.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: {program} *\nok: pnpm add x\nbad: {program} add x\n```\n"
    )
}

/// The `git config` of a user changes what `git diff` prints, not what
/// Ratchet finds in it.
#[test]
fn a_finding_does_not_depend_on_the_users_diff_configuration() {
    let dir = TestRepo::new("v071", "diff-config");
    let numbered = |changed: bool| {
        (1..=20)
            .map(|n| match n {
                5 if changed => "five\n".to_owned(),
                8 if changed => "FORBIDDEN\n".to_owned(),
                n => format!("{n}\n"),
            })
            .collect::<String>()
    };
    dir.write(
        "AGENTS.md",
        "# Rules\n\n## no-forbidden\n\nNever commit FORBIDDEN.\n\n```rule\nwhen: commit\nlevel: enforce\npattern: FORBIDDEN\nin: \"*.txt\"\nok: fine\nbad: FORBIDDEN\n```\n",
    );
    dir.write("a.txt", &numbered(false));
    dir.commit("base");
    dir.write("a.txt", &numbered(true));
    dir.git(&["add", "a.txt"]);
    let refused = |by: &str, opts: &str| {
        for args in [&["check"][..], &["check", "--staged"]] {
            let out = Out::from_output(dir.cmd(args).env("GIT_DIFF_OPTS", opts).output().unwrap());
            assert_eq!(out.code, 1, "{by}, {args:?}: {}", out.combined());
            assert!(out.stdout.contains("a.txt:8"), "{by}, {args:?}: {}", out.stdout);
        }
    };
    refused("the environment", "--unified=5");
    dir.git(&["config", "diff.interHunkContext", "5"]);
    refused("the configuration", "");
}

/// The plan is compiled once and kept; a file of rules added to the root or
/// to a harness directory that is there already has to be noticed.
#[test]
fn a_rule_file_added_during_a_session_applies_to_the_next_command() {
    for (tag, place) in [
        ("local", "CLAUDE.local.md"),
        ("windsurf", ".windsurf/rules/x.md"),
        ("nested", "pkg/.claude/rules/x.md"),
        ("codex", ".codex/skills/x/SKILL.md"),
    ] {
        let dir = TestRepo::new("v071", &format!("late-{tag}"));
        dir.write("AGENTS.md", &denies("npm"));
        for held in [".windsurf/keep", ".codex/keep", "pkg/.claude/keep"] {
            dir.write(held, "");
        }
        dir.ok(&["sync", "--harness", "claude"]);
        assert!(dir.pre_bash("npm add x", "t1").denied().is_some());
        assert_eq!(dir.pre_bash("yarn add x", "t2").denied(), None);
        dir.write(place, &denies("yarn"));
        assert!(dir.pre_bash("yarn add x", "t3").denied().is_some(), "{place}");
    }
}

/// A lock that could not be written is not left for the next call to wait for.
/// A limit on the size of a file stands for a full disk. With 0 a file can be
/// made and nothing can be written into it; with 1 (512 or 1024 bytes) there
/// is room for the lock and not for the plan.
#[cfg(unix)]
#[test]
fn on_a_full_disk_no_plan_lock_is_left_behind() {
    let dir = TestRepo::new("v071", "full-disk");
    dir.write("AGENTS.md", &denies("npm"));
    dir.ok(&["sync", "--harness", "claude"]);
    let state = dir.state_subdir();
    let there = |name: &str| state.join(name).exists();
    dir.write("AGENTS.md", &format!("{}\n{}", denies("yarn"), "One more line of prose.\n".repeat(200)));
    for n in 0..20 {
        dir.write(&format!(".claude/skills/s{n}/SKILL.md"), "# Prose\n");
    }
    let payload = serde_json::json!({
        "session_id": "s1", "cwd": dir.path(), "hook_event_name": "PreToolUse",
        "tool_name": "Bash", "tool_use_id": "t1", "tool_input": { "command": "yarn add x" },
    });
    // `plan.failed` tells the calls that wait that no plan comes.
    for (limit, says_so) in [("0", false), ("1", true), ("unlimited", false)] {
        let mut sh = std::process::Command::new("sh");
        let script = format!("trap '' XFSZ; ulimit -f {limit}; exec \"$0\" hook PreToolUse");
        sh.args(["-c", &script, BIN]).current_dir(dir.path());
        let out = feed(isolate(&mut sh, &dir.base), &payload.to_string());
        assert!(out.denied().is_some(), "{limit}: {}", out.combined());
        assert!(!there("plan.lock"), "{limit}");
        assert_eq!(there("plan.failed"), says_so, "{limit}");
    }
}

#[cfg(unix)]
mod links {
    use super::*;
    use std::os::unix::fs::symlink;

    fn is_link(dir: &TestRepo, rel: &str) -> bool {
        dir.path().join(rel).symlink_metadata().unwrap().file_type().is_symlink()
    }

    #[test]
    fn a_linked_guidance_file_is_written_where_the_link_leads() {
        let dir = TestRepo::resolved("v071", "link-guidance");
        dir.write("docs/A.md", "# Rules\n\nNever run `git push --force`.\n");
        symlink("docs/A.md", dir.path().join("AGENTS.md")).unwrap();
        dir.commit("base");
        dir.ok(&["lint", "--fix", "--rules", "AGENTS.md"]);
        assert!(is_link(&dir, "AGENTS.md"));
        assert!(dir.read("docs/A.md").contains("```rule"), "{}", dir.read("docs/A.md"));

        // `ratchet add --inline` takes CLAUDE.md first, often a link.
        let dir = TestRepo::resolved("v071", "link-inline");
        dir.write("AGENTS.md", "# Rules\n");
        symlink("AGENTS.md", dir.path().join("CLAUDE.md")).unwrap();
        dir.commit("base");
        dir.ok(&["add", "secrets", "--inline", "--no-hooks"]);
        assert!(is_link(&dir, "CLAUDE.md"));
        assert!(dir.read("AGENTS.md").contains("```rule"), "{}", dir.read("AGENTS.md"));
    }

    #[test]
    fn a_linked_checks_file_stays_a_link() {
        let dir = TestRepo::resolved("v071", "link-checks");
        dir.ok(&["add", "secrets", "--no-hooks"]);
        std::fs::create_dir_all(dir.path().join("config")).unwrap();
        std::fs::rename(dir.path().join(".ratchet/checks.yaml"), dir.path().join("config/checks.yaml")).unwrap();
        symlink("../config/checks.yaml", dir.path().join(".ratchet/checks.yaml")).unwrap();
        let before = dir.read("config/checks.yaml");
        dir.ok(&["add", "git-hygiene", "--no-hooks"]);
        assert!(is_link(&dir, ".ratchet/checks.yaml"));
        assert_ne!(dir.read("config/checks.yaml"), before);
    }

    /// Named on the command line, a link out of the repository is replaced
    /// as before: what it leads to is not Ratchet's to write.
    #[test]
    fn nothing_is_written_through_a_link_out_of_the_repository() {
        let dir = TestRepo::resolved("v071", "link-out");
        let theirs = "# Rules\n\nNever run `git push --force`.\n";
        let outside = dir.base.join("theirs.md");
        std::fs::write(&outside, theirs).unwrap();
        symlink(&outside, dir.path().join("AGENTS.md")).unwrap();
        dir.run(&["lint", "--fix", "--rules", "AGENTS.md"]);
        dir.run(&["add", "secrets", "--inline", "AGENTS.md", "--no-hooks"]);
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), theirs);
    }
}

/// A pre-commit hook in another language would be broken by a shell block.
#[test]
fn git_hook_install_leaves_a_hook_in_another_language_alone() {
    let dir = TestRepo::new("v071", "python-hook");
    let hook = "#!/usr/bin/env python3\nprint('mine')\n";
    dir.write(".git/hooks/pre-commit", hook);
    let out = dir.run(&["git-hook", "install"]);
    assert_eq!(out.code, 2, "{}", out.combined());
    assert!(out.stderr.contains("is not a shell script") && out.stderr.contains("ratchet check --staged"), "{}", out.stderr);
    assert_eq!(dir.read(".git/hooks/pre-commit"), hook);
    assert!(dir.ok(&["git-hook", "status"]).contains("not installed"));

    // One step of several: the others are done, and setup does not claim it.
    dir.write("AGENTS.md", &denies("npm"));
    let out = dir.run(&["setup", "--yes", "--git-hook", "--ci", "--harness", "claude"]);
    assert_eq!(out.code, 0, "{}", out.combined());
    assert!(out.stderr.contains("is not a shell script"), "{}", out.stderr);
    assert!(out.stdout.contains("CI workflow ready") && !out.stdout.contains("pre-commit hook installed"), "{}", out.stdout);
    assert!(dir.path().join(".github/workflows/ratchet.yml").is_file());
    assert_eq!(dir.read(".git/hooks/pre-commit"), hook);
}
