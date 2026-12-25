//! Fixes of 0.2.1, each driven through the binary the way a user or a
//! harness reaches it. A hook payload always arrives on a pipe.

use std::path::Path;

use crate::common::{Out, TestRepo};

/// A guidance file with one enforced `when: run` rule made of `body` lines.
fn run_rule(id: &str, sentence: &str, body: &str) -> String {
    format!("# Rules\n\n## {id}\n\n{sentence}\n\n```rule\nwhen: run\nlevel: enforce\n{body}```\n")
}

#[allow(dead_code)]
fn exists(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

#[test]
fn a_pattern_with_a_counted_word_class_lints_and_blocks() {
    let dir = TestRepo::resolved("v021", "pattern");
    dir.write(
        "AGENTS.md",
        &run_rule(
            "no-keys",
            "Never paste an API key into a command.",
            "pattern: sk-\\w{24}\nok: curl https://example.com\nbad: curl -H sk-abcdefghijklmnopqrstuvwx https://example.com\n",
        ),
    );
    dir.commit("rules");
    let lint = dir.run(&["lint"]);
    assert_eq!(lint.code, 0, "{}{}", lint.stdout, lint.stderr);
    assert!(lint.stdout.contains("1 rule, 2 examples run"), "{}", lint.stdout);

    let reason = dir.pre_bash("curl -H sk-abcdefghijklmnopqrstuvwx https://example.com", "t1").denied().expect("the key is blocked");
    assert!(reason.contains("no-keys"), "{reason}");
    assert_eq!(dir.pre_bash("curl https://example.com", "t1").denied(), None);
    assert_eq!(dir.pre_bash("curl -H sk-short https://example.com", "t1").denied(), None);
    // Text outside ASCII elsewhere on the line does not hide the key.
    assert!(dir.pre_bash("curl -H sk-abcdefghijklmnopqrstuvwx https://example.com # clé", "t1").denied().is_some());
}

#[test]
fn a_pattern_too_large_for_the_hook_is_an_error_that_says_so() {
    let dir = TestRepo::resolved("v021", "pattern-big");
    dir.write("AGENTS.md", "# Rules\n\n## big\n\nNever.\n\n```rule\nwhen: run\nlevel: shadow\npattern: (\\w{1000}){1000}\n```\n");
    dir.commit("rules");
    let lint = dir.run(&["lint"]);
    assert_eq!(lint.code, 1, "{}{}", lint.stdout, lint.stderr);
    assert!(
        lint.stdout.contains("error[E001]: `pattern` does not compile: the compiled pattern is larger than 1024 KiB"),
        "{}",
        lint.stdout
    );
}

#[cfg(unix)]
const NPM_RULE: &str = "deny: npm *\nok: pnpm install\nbad: npm install\n";

#[cfg(unix)]
mod links {
    use super::*;
    use crate::common::{isolate, BIN};
    use std::path::PathBuf;
    use std::os::unix::fs::symlink;

    /// A directory beside the repository, with `file` in it.
    fn outside(dir: &TestRepo, file: &str, text: &str) -> PathBuf {
        let out = dir.base.join("outside");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join(file), text).unwrap();
        out
    }

    #[test]
    fn hooks_are_not_written_through_a_link_out_of_the_repository() {
        let dir = TestRepo::resolved("v021", "link-hooks");
        dir.write("AGENTS.md", &run_rule("no-npm", "Use pnpm, never npm.", NPM_RULE));
        let out = outside(&dir, "settings.json", "{\"model\":\"theirs\"}\n");
        std::fs::create_dir_all(dir.path().join(".claude")).unwrap();
        symlink(out.join("settings.json"), dir.path().join(".claude/settings.local.json")).unwrap();
        // Amp replaces its plugin file whole.
        std::fs::create_dir_all(dir.path().join(".amp/plugins")).unwrap();
        std::fs::write(out.join("keys"), "keep\n").unwrap();
        symlink(out.join("keys"), dir.path().join(".amp/plugins/ratchet.ts")).unwrap();
        dir.commit("rules");

        for harness in ["claude", "amp"] {
            let sync = dir.run(&["sync", "--harness", harness]);
            assert_ne!(sync.code, 0, "{harness}: {}{}", sync.stdout, sync.stderr);
            assert!(
                sync.stderr.contains("is reached through a symbolic link out of this repository"),
                "{harness}: {}",
                sync.stderr
            );
        }
        assert_eq!(std::fs::read_to_string(out.join("settings.json")).unwrap(), "{\"model\":\"theirs\"}\n");
        assert_eq!(std::fs::read_to_string(out.join("keys")).unwrap(), "keep\n");
        // Nothing is read through it either: no hooks are reported.
        let status = dir.run(&["status"]);
        assert!(status.stdout.contains("hooks: not installed"), "{}", status.stdout);
    }

    #[test]
    fn hooks_are_still_written_through_a_link_to_a_file_of_the_repository() {
        let dir = TestRepo::resolved("v021", "link-inside");
        dir.write("AGENTS.md", &run_rule("no-npm", "Use pnpm, never npm.", NPM_RULE));
        dir.write("config/claude.json", "{\"model\":\"mine\"}\n");
        std::fs::create_dir_all(dir.path().join(".claude")).unwrap();
        symlink("../config/claude.json", dir.path().join(".claude/settings.local.json")).unwrap();
        dir.commit("rules");
        let sync = dir.run(&["sync", "--harness", "claude"]);
        assert_eq!(sync.code, 0, "{}{}", sync.stdout, sync.stderr);
        let merged = dir.read("config/claude.json");
        assert!(merged.contains("\"model\": \"mine\"") && merged.contains("PreToolUse"), "{merged}");
        assert!(dir.path().join(".claude/settings.local.json").symlink_metadata().unwrap().file_type().is_symlink());
    }

    #[test]
    fn guidance_behind_a_link_out_of_the_repository_is_not_read_or_fixed() {
        let dir = TestRepo::resolved("v021", "link-guidance");
        dir.write("AGENTS.md", &run_rule("no-npm", "Use pnpm, never npm.", NPM_RULE));
        let out = outside(&dir, "unused", "");
        std::fs::create_dir_all(out.join("rules")).unwrap();
        // An indented fence is what `lint --fix` rewrites.
        let theirs = "# Theirs\n\n## no-foo\n\nNever run foo.\n\n    ```rule\n    when: run\n    deny: foo\n    ```\n";
        std::fs::write(out.join("rules/private.md"), theirs).unwrap();
        symlink(&out, dir.path().join(".claude")).unwrap();
        dir.commit("rules");

        let lint = dir.run(&["lint", "--all"]);
        assert!(!lint.stdout.contains("private.md") && !lint.stdout.contains("no-foo"), "{}", lint.stdout);
        assert!(lint.stdout.contains("1 rule, 2 examples run"), "{}", lint.stdout);
        dir.run(&["lint", "--fix"]);
        assert_eq!(std::fs::read_to_string(out.join("rules/private.md")).unwrap(), theirs);

        // The same directory inside the repository is read through the link.
        let dir = TestRepo::resolved("v021", "link-guidance-inside");
        dir.write("AGENTS.md", &run_rule("no-npm", "Use pnpm, never npm.", NPM_RULE));
        dir.write("shared/rules/yarn.md", &run_rule("no-yarn", "Do not use yarn.", "deny: yarn *\nok: pnpm add x\nbad: yarn add x\n"));
        symlink("shared", dir.path().join(".claude")).unwrap();
        dir.commit("rules");
        let lint = dir.run(&["lint"]);
        assert!(lint.stdout.contains("2 rules, 4 examples run"), "{}{}", lint.stdout, lint.stderr);
    }

    #[test]
    fn the_ratchet_directory_is_not_followed_out_of_the_repository() {
        let dir = TestRepo::resolved("v021", "link-ratchet");
        dir.write("AGENTS.md", "# Rules\n\nNever skip the review.\n");
        let out = outside(&dir, "checks.yaml", "access_token: secret-value\n");
        symlink(&out, dir.path().join(".ratchet")).unwrap();
        dir.commit("rules");

        let baseline = dir.run(&["baseline", "--reason", "adopting"]);
        assert_ne!(baseline.code, 0, "{}", baseline.stdout);
        assert!(baseline.stderr.contains(".ratchet/lint-baseline.json is reached through a symbolic link out"), "{}", baseline.stderr);
        assert!(!exists(&out.join("lint-baseline.json")));
        // The linked file is not parsed: none of its keys is named.
        for args in [&["lint"][..], &["status"], &["check"]] {
            let ran = dir.run(args);
            let all = format!("{}{}", ran.stdout, ran.stderr);
            assert!(!all.contains("access_token") && !all.contains("secret-value"), "{args:?}: {all}");
        }
    }

    #[test]
    fn a_temporary_file_name_that_is_taken_is_not_written_through() {
        let dir = TestRepo::resolved("v021", "link-tmp");
        let indented = "# Rules\n\n    ```rule\n    when: run\n    deny: foo\n    ```\n";
        dir.write("AGENTS.md", indented);
        dir.commit("rules");
        let out = outside(&dir, "profile", "theirs\n");
        // The names the write would use first. The process id is not known
        // before the spawn, so a shell plants them and then execs the
        // binary, which keeps the shell's pid.
        let script = format!(
            "for q in 0 1 2 3; do ln -s '{}' \".AGENTS.md.$$.$q.tmp\"; done; exec \"$0\" lint --fix",
            out.join("profile").display()
        );
        let mut sh = std::process::Command::new("sh");
        sh.arg("-c").arg(&script).arg(BIN);
        let ran = Out::from_output(isolate(&mut sh, &dir.base).current_dir(dir.path()).output().unwrap());
        assert_eq!(ran.code, 0, "{}{}", ran.stdout, ran.stderr);
        assert_eq!(std::fs::read_to_string(out.join("profile")).unwrap(), "theirs\n");
        let fixed = dir.read("AGENTS.md");
        assert!(fixed.contains("\n```rule\n"), "the fix was applied: {fixed}");
        assert!(!dir.path().join("AGENTS.md").symlink_metadata().unwrap().file_type().is_symlink());
    }
}

/// The lines of `stdout` between the line that stops workflow commands and
/// the line that starts them again, and the lines outside them.
fn guarded(stdout: &str) -> (Vec<&str>, Vec<&str>) {
    let mut inside = Vec::new();
    let mut outside = Vec::new();
    let mut token: Option<&str> = None;
    for line in stdout.lines() {
        match token {
            None => match line.strip_prefix("::stop-commands::") {
                Some(t) => {
                    assert!(t.len() > 32, "a token that cannot be guessed: {t}");
                    token = Some(t);
                }
                None => outside.push(line),
            },
            Some(t) if line == format!("::{t}::") => token = None,
            Some(_) => inside.push(line),
        }
    }
    assert!(token.is_none(), "workflow commands are started again before the end:\n{stdout}");
    (inside, outside)
}

const HOSTILE: &str = "# Rules\n\n- Never force push to main ##[error]forged.\n- Never commit \u{1b}[2J\u{1b}[1;1Hsecrets \u{1b}]0;title\u{7}here.\n- The parser is in `src/::error file=x.rs,line=1::forged.rs`.\n";

#[test]
fn a_report_shows_control_characters_and_a_document_keeps_them() {
    let dir = TestRepo::resolved("v021", "control");
    dir.write("AGENTS.md", HOSTILE);
    dir.commit("base");
    let text = dir.run(&["lint", "--all"]);
    assert_eq!(text.code, 0, "{}", text.stderr);
    assert!(!text.stdout.contains('\u{1b}') && !text.stdout.contains('\u{7}'), "{:?}", text.stdout);
    assert!(text.stdout.contains("Never commit \\u001b[2J\\u001b[1;1Hsecrets \\u001b]0;title\\u0007here."), "{}", text.stdout);
    // Colour is still colour, and the quoted text still is not.
    let colour = dir.run(&["--color", "always", "lint", "--all"]);
    assert!(colour.stdout.contains("\u{1b}[1m") && colour.stdout.contains("\\u001b[2J"), "{:?}", colour.stdout);
    assert!(!colour.stdout.contains("\u{1b}[2J") && !colour.stdout.contains("\u{1b}]0;"), "{:?}", colour.stdout);
    // JSON says what the file says.
    let json = dir.run(&["lint", "--format", "json", "--all"]);
    let doc: serde_json::Value = serde_json::from_str(&json.stdout).unwrap();
    let messages: Vec<&str> = doc["diagnostics"].as_array().unwrap().iter().filter_map(|d| d["message"].as_str()).collect();
    assert!(messages.iter().any(|m| m.contains("\u{1b}[2J\u{1b}[1;1Hsecrets")), "{messages:?}");
    assert!(!json.stdout.contains("stop-commands"));
}

#[test]
fn a_lint_report_in_actions_is_kept_apart_from_workflow_commands() {
    let dir = TestRepo::resolved("v021", "commands-lint");
    dir.write("src/a.rs", "");
    dir.write("AGENTS.md", HOSTILE);
    dir.commit("base");
    // Outside Actions a text report is as it was.
    let plain = dir.run(&["lint", "--all"]);
    assert!(!plain.stdout.contains("stop-commands"), "{}", plain.stdout);

    let in_actions = Out::from_output(dir.cmd(&["lint", "--all"]).env("GITHUB_ACTIONS", "true").output().unwrap());
    let (inside, outside) = guarded(&in_actions.stdout);
    assert_eq!(inside.join("\n") + "\n", plain.stdout);
    assert!(outside.is_empty(), "{outside:?}");

    let github = dir.run(&["lint", "--all", "--format", "github"]);
    let (inside, outside) = guarded(&github.stdout);
    assert_eq!(inside.join("\n") + "\n", plain.stdout);
    // What the file says is in the report, or in the message of one of
    // Ratchet's own commands; it never starts a line outside the report.
    assert!(inside.iter().any(|l| l.contains("##[error]forged")), "{inside:?}");
    assert_eq!(outside.len(), 2, "{outside:?}");
    for line in &outside {
        assert!(line.starts_with("::warning file=AGENTS.md,line="), "{line}");
    }
    // The token is new each run.
    let again = dir.run(&["lint", "--all", "--format", "github"]);
    assert_ne!(github.stdout.lines().next(), again.stdout.lines().next());
}

#[test]
fn a_check_report_in_actions_is_kept_apart_from_workflow_commands() {
    let dir = TestRepo::resolved("v021", "commands-check");
    dir.write(
        "AGENTS.md",
        "# Rules\n\n## no-todo\nNever commit TODO.\n\n```rule\nwhen: commit\nlevel: enforce\npattern: TODO\nin: src/**\nok: const a = 1\nbad: // TODO later\n```\n",
    );
    dir.write("src/a.rs", "fn a() {}\n");
    dir.commit("base");
    // The name of a changed file is the author's to choose.
    let name = if cfg!(windows) { "src/b.rs" } else { "src/##[error]forged\u{7f}.rs" };
    dir.write(name, "// TODO later\n");
    dir.commit("change");

    let plain = dir.run(&["check", "--ci", "--base", "HEAD~1"]);
    assert_eq!(plain.code, 1, "{}{}", plain.stdout, plain.stderr);
    assert!(!plain.stdout.contains("::"), "{}", plain.stdout);

    let run = Out::from_output(dir.cmd(&["check", "--ci", "--base", "HEAD~1"]).env("GITHUB_ACTIONS", "true").output().unwrap());
    assert_eq!(run.code, 1, "{}{}", run.stdout, run.stderr);
    let (inside, outside) = guarded(&run.stdout);
    assert_eq!(inside.join("\n") + "\n", plain.stdout);
    assert_eq!(outside.len(), 1, "{outside:?}");
    assert!(outside[0].starts_with("::error file=src/"), "{}", outside[0]);
    assert!(outside[0].contains("title=ratchet no-todo (enforce)::"), "{}", outside[0]);
    // A document is not wrapped.
    let json = Out::from_output(
        dir.cmd(&["check", "--ci", "--base", "HEAD~1", "--json"]).env("GITHUB_ACTIONS", "true").output().unwrap(),
    );
    let doc: serde_json::Value = serde_json::from_str(&json.stdout).unwrap_or_else(|e| panic!("not JSON ({e}): {}", json.stdout));
    // A control character JSON leaves raw is printed as its escape, and
    // reads back as the character.
    assert_eq!(doc["findings"][0]["path"], name, "{}", json.stdout);
    assert!(!json.stdout.contains('\u{7f}'), "{:?}", json.stdout);
}

const NO_TODO: &str = "# Rules\n\n## no-todo\nNever commit TODO.\n\n```rule\nwhen: commit\nlevel: enforce\npattern: TODO\nin: src/**\nok: const a = 1\nbad: // TODO later\n```\n";

/// `main` has one commit without rules and a second that adds `no-todo`.
/// Returns the first commit.
fn repo_that_adopted_rules(dir: &TestRepo) -> String {
    dir.write("src/a.rs", "fn a() {}\n");
    dir.commit("before the rules");
    let first = dir.git(&["rev-parse", "HEAD"]);
    dir.write("AGENTS.md", NO_TODO);
    dir.commit("adopt the rules");
    first
}

#[test]
fn a_branch_cut_before_the_rules_is_held_to_the_rules_of_the_base() {
    let dir = TestRepo::resolved("v021", "ci-old-branch");
    let first = repo_that_adopted_rules(&dir);

    // Cut before the rules, with a change the rule forbids.
    dir.git(&["checkout", "-q", "-b", "old", &first]);
    dir.write("src/b.rs", "// TODO later\n");
    dir.commit("change");
    let out = dir.run(&["check", "--ci", "--base", "main"]);
    assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("from the tip of main: this range starts before the rules"), "{}", out.stdout);
    assert!(out.stdout.contains("no-todo") && out.stdout.contains("src/b.rs"), "{}", out.stdout);
    assert!(out.stdout.contains("0 undeclared weakenings"), "{}", out.stdout);
    let json = dir.run(&["check", "--ci", "--base", "main", "--json"]);
    let doc: serde_json::Value = serde_json::from_str(&json.stdout).unwrap();
    assert_eq!(doc["summary"]["enforce"], 1, "{}", json.stdout);

    // The same branch with rules of its own: the base's still decide.
    dir.write(
        "AGENTS.md",
        "# Rules\n\n## no-todo\nNever commit TODO.\n\n```rule\nwhen: commit\nlevel: warn\npattern: TODO\nin: docs/**\nok: fine\nbad: TODO later\n```\n",
    );
    dir.commit("rules of its own");
    let out = dir.run(&["check", "--ci", "--base", "main"]);
    assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("from the tip of main") && out.stdout.contains("src/b.rs"), "{}", out.stdout);

    // A clean branch cut before the rules passes.
    dir.git(&["checkout", "-q", "-b", "old-clean", &first]);
    dir.write("src/c.rs", "fn c() {}\n");
    dir.commit("clean change");
    let out = dir.run(&["check", "--ci", "--base", "main"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("from the tip of main"), "{}", out.stdout);
}

#[test]
fn rules_come_from_the_merge_base_when_it_has_them_and_from_the_head_when_they_are_new() {
    let dir = TestRepo::resolved("v021", "ci-rule-source");
    let first = repo_that_adopted_rules(&dir);

    // Cut after the rules: they are read at the merge-base, and lowering
    // one without a reason is reported.
    dir.git(&["checkout", "-q", "-b", "lower", "main"]);
    dir.write("AGENTS.md", &NO_TODO.replace("level: enforce", "level: warn"));
    dir.write("src/b.rs", "// TODO later\n");
    dir.commit("lower the rule");
    let out = dir.run(&["check", "--ci", "--base", "main"]);
    assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("from the base commit"), "{}", out.stdout);
    assert!(out.stdout.contains("1 finding enforce") && out.stdout.contains("1 undeclared weakening"), "{}", out.stdout);

    // The first rules of a repository are read at the head.
    let fresh = TestRepo::resolved("v021", "ci-first-rules");
    fresh.write("src/a.rs", "fn a() {}\n");
    fresh.commit("before the rules");
    fresh.git(&["checkout", "-q", "-b", "adopt"]);
    fresh.write("AGENTS.md", NO_TODO);
    fresh.write("src/b.rs", "// TODO later\n");
    fresh.commit("adopt the rules");
    let out = fresh.run(&["check", "--ci", "--base", "main"]);
    assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("from the head commit: the rules are new in this range"), "{}", out.stdout);

    // A base given as the commit the branch was cut from is that commit.
    dir.git(&["checkout", "-q", "-b", "old", &first]);
    dir.write("src/c.rs", "// TODO later\n");
    dir.commit("change");
    let out = dir.run(&["check", "--ci", "--base", &first]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("no rules"), "{}", out.stdout);
}

#[test]
fn the_test_report_in_actions_is_kept_apart_from_workflow_commands() {
    let dir = TestRepo::resolved("v021", "commands-test");
    dir.write("AGENTS.md", &NO_TODO.replace("bad: // TODO later", "bad: // TODO ##[error]forged"));
    dir.commit("base");
    let plain = dir.run(&["test"]);
    assert_eq!(plain.code, 0, "{}{}", plain.stdout, plain.stderr);
    assert!(!plain.stdout.contains("stop-commands"), "{}", plain.stdout);
    let run = Out::from_output(dir.cmd(&["test"]).env("GITHUB_ACTIONS", "true").output().unwrap());
    let (inside, outside) = guarded(&run.stdout);
    assert_eq!(inside.join("\n") + "\n", plain.stdout);
    assert!(outside.is_empty(), "{outside:?}");
    let json = Out::from_output(dir.cmd(&["test", "--json"]).env("GITHUB_ACTIONS", "true").output().unwrap());
    assert!(serde_json::from_str::<serde_json::Value>(&json.stdout).is_ok(), "{}", json.stdout);
}

#[cfg(unix)]
#[test]
fn a_note_on_stderr_in_actions_holds_no_workflow_command() {
    let dir = TestRepo::resolved("v021", "commands-stderr");
    dir.write("AGENTS.md", "# Rules\n");
    // A name with a line of its own in it, and a file that is not text.
    let name = ".claude/rules/b\n::error file=a.rs::forged ##[error]z.md";
    std::fs::create_dir_all(dir.path().join(".claude/rules")).unwrap();
    std::fs::write(dir.path().join(name), [0xff, 0xfe, b'x']).unwrap();
    dir.commit("base");

    let plain = dir.run(&["lint"]);
    assert!(plain.stderr.contains("\n::error file=a.rs::forged ##[error]z.md is not linted"), "{}", plain.stderr);
    let run = Out::from_output(dir.cmd(&["lint"]).env("GITHUB_ACTIONS", "true").output().unwrap());
    assert!(run.stderr.contains("\n: :error file=a.rs::forged # #[error]z.md is not linted"), "{}", run.stderr);
    for line in run.stderr.lines() {
        assert!(!line.trim_start().starts_with("::") && !line.contains("##["), "{line}");
    }
    // The error that ends a run is written the same way.
    let gone = "gone\n::error::forged ##[error]x.md";
    let run = Out::from_output(dir.cmd(&["lint", gone]).env("GITHUB_ACTIONS", "true").output().unwrap());
    assert_eq!(run.code, 2, "{}", run.stderr);
    assert!(run.stderr.starts_with("ratchet: gone\n: :error::forged # #[error]x.md"), "{}", run.stderr);
}

#[test]
fn the_rules_of_the_target_branch_are_found_when_ci_names_the_merge_base() {
    // GitLab gives the merge-base itself, and the target branch beside it.
    let dir = TestRepo::resolved("v021", "ci-gitlab");
    let first = repo_that_adopted_rules(&dir);
    dir.git(&["checkout", "-q", "-b", "old", &first]);
    dir.write("src/b.rs", "// TODO later\n");
    dir.commit("change");
    let ci = |target: Option<&str>| {
        let mut cmd = dir.cmd(&["check", "--ci"]);
        cmd.env("CI_MERGE_REQUEST_DIFF_BASE_SHA", &first);
        if let Some(target) = target {
            cmd.env("CI_MERGE_REQUEST_TARGET_BRANCH_NAME", target);
        }
        Out::from_output(cmd.output().unwrap())
    };
    let out = ci(Some("main"));
    assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("from the tip of main: this range starts before the rules"), "{}", out.stdout);
    assert!(out.stdout.contains("no-todo") && out.stdout.contains("src/b.rs"), "{}", out.stdout);
    // A target branch this clone does not have is passed over, not an error.
    let out = ci(Some("release-9"));
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("no rules"), "{}", out.stdout);
    let out = ci(None);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
}

// ---- documents, other commands and argument errors in GitHub Actions ----

/// Guidance that quotes a workflow command wherever a document can carry
/// one: an unchecked claim, a path that is gone, and a rule's message.
const FORGING_RULE: &str = "# Rules\n\n- Never force push to main ##[error]forged.\n- The parser is in `src/##[error]gone.rs`.\n\n## no-npm\n\nUse pnpm, never npm.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: npm *\nsay: Use pnpm ##[error]forged.\nok: pnpm install\nbad: npm install\n```\n\n## no-todo\n\nNever commit TODO.\n\n```rule\nwhen: commit\nlevel: enforce\npattern: TODO\nin: src/**\nok: const a = 1\nbad: // TODO later\n```\n";

/// A repository with `FORGING_RULE`, a staged file whose name and line break
/// the commit rule, and one denied command in the event log.
fn forging_repo(name: &str) -> TestRepo {
    let dir = TestRepo::resolved("v021", name);
    dir.write("AGENTS.md", FORGING_RULE);
    dir.commit("rules");
    dir.write("src/##[error]forged.rs", "// TODO later\n");
    dir.git(&["add", "-A"]);
    assert!(dir.pre_bash("npm install '##[error]forged'", "t1").denied().is_some());
    dir
}

fn json_of(ran: &Out, what: &[&str]) -> serde_json::Value {
    serde_json::from_str(&ran.stdout)
        .unwrap_or_else(|e| panic!("{what:?} did not print a JSON document ({e}):\n{}\n{}", ran.stdout, ran.stderr))
}

fn holds(value: &serde_json::Value, needle: &str) -> bool {
    match value {
        serde_json::Value::String(s) => s.contains(needle),
        serde_json::Value::Array(items) => items.iter().any(|v| holds(v, needle)),
        serde_json::Value::Object(map) => map.iter().any(|(k, v)| k.contains(needle) || holds(v, needle)),
        _ => false,
    }
}

#[test]
fn a_json_document_keeps_its_strings_and_shows_the_runner_no_workflow_command() {
    let dir = forging_repo("json-actions");

    // The documents that are the same from one run to the next.
    let steady: [&[&str]; 6] = [
        &["lint", "--json"],
        &["lint", "--fix", "--rules", "--dry-run", "--json"],
        &["lint", "--format", "sarif"],
        &["test", "--json"],
        &["try", "--json", "npm", "install"],
        &["check", "--json"],
    ];
    // These carry times and counts of the runs before them.
    let moving: [&[&str]; 4] = [&["status", "--json"], &["doctor", "--json"], &["log", "--json"], &["audit", "--json"]];

    let mut quoted = 0;
    for args in steady.iter().chain(moving.iter()) {
        let plain = dir.run(args);
        let actions = Out::from_output(dir.cmd(args).env("GITHUB_ACTIONS", "true").output().unwrap());
        let (plain_doc, actions_doc) = (json_of(&plain, args), json_of(&actions, args));
        for ran in [&plain, &actions] {
            assert!(!ran.stdout.contains("##["), "{args:?} prints a workflow command:\n{}", ran.stdout);
            assert!(!ran.stdout.contains("::stop-commands::"), "{args:?} guards a document:\n{}", ran.stdout);
        }
        if steady.contains(args) {
            assert_eq!(plain_doc, actions_doc, "{args:?} is another document in Actions");
        }
        if holds(&actions_doc, "##[error]forged") {
            quoted += 1;
        }
    }
    // The text is in the documents as it was written: escaped, not dropped.
    // (`lint` three times, `try`, `check`, `status` and `log`.)
    assert!(quoted >= 7, "only {quoted} documents quote the text");
}

#[test]
fn a_command_that_prints_no_report_shows_the_runner_no_workflow_command() {
    let dir = forging_repo("status-actions");

    for args in [&["status"][..], &["doctor"], &["log"], &["try", "npm", "install"]] {
        let plain = dir.run(args);
        let actions = Out::from_output(dir.cmd(args).env("GITHUB_ACTIONS", "true").output().unwrap());
        for (name, text) in [("stdout", &actions.stdout), ("stderr", &actions.stderr)] {
            assert!(!text.contains("##["), "{args:?} {name}:\n{text}");
            assert!(!text.lines().any(|l| l.trim_start().starts_with("::")), "{args:?} {name}:\n{text}");
        }
        // Outside Actions the text is as it was written.
        assert_eq!(plain.stdout.contains("##[error]forged"), actions.stdout.contains("# #[error]forged"), "{args:?}");
    }
    let status = Out::from_output(dir.cmd(&["try", "npm", "install"]).env("GITHUB_ACTIONS", "true").output().unwrap());
    assert!(status.stdout.contains("# #[error]forged"), "{}", status.stdout);
}

#[test]
fn an_argument_error_in_actions_holds_no_workflow_command() {
    let dir = TestRepo::resolved("v021", "clap-actions");
    let bad = &["lint", "--format", "##[error]forged"];
    let plain = dir.run(bad);
    let actions = Out::from_output(dir.cmd(bad).env("GITHUB_ACTIONS", "true").output().unwrap());
    assert_eq!((plain.code, actions.code), (2, 2));
    assert!(plain.stderr.contains("##[error]forged"), "{}", plain.stderr);
    assert!(actions.stderr.contains("# #[error]forged") && !actions.stderr.contains("##["), "{}", actions.stderr);
    assert!(actions.stderr.contains("--format"), "{}", actions.stderr);

    // Help and version are not errors: stdout, and exit 0.
    for args in [&["--version"][..], &["lint", "--help"]] {
        let ran = Out::from_output(dir.cmd(args).env("GITHUB_ACTIONS", "true").output().unwrap());
        assert_eq!(ran.code, 0, "{args:?}: {}", ran.stderr);
        assert!(!ran.stdout.is_empty() && ran.stderr.is_empty(), "{args:?}: {}", ran.stderr);
    }
}

// ---- a denied command behind a program the lexer does not follow ----

const STRICT_NPM: &str = "deny: npm *\non_opaque: deny\nok: pnpm install\nbad: npm install\n";
const LOOSE_NPM: &str = "deny: npm *\nok: pnpm install\nbad: npm install\n";

#[test]
fn a_strict_rule_stops_its_command_behind_a_program_ratchet_does_not_know() {
    let dir = TestRepo::resolved("v021", "behind-unknown");
    dir.write("AGENTS.md", &run_rule("no-npm", "Use pnpm, never npm.", STRICT_NPM));

    // Words that may be a command: the program in front could run them.
    for line in [
        "mytool run npm install",
        "git bisect run npm test",
        "tmux new-window npm install",
        "mytool ./node_modules/.bin/npm ci",
        "brew install npm",
        // A search program, asked to run something.
        "rg --pre npm pattern",
        "fd -x npm install",
    ] {
        let reason = dir.pre_bash(line, "t1").denied().unwrap_or_else(|| panic!("{line} was allowed"));
        assert!(reason.contains("no-npm"), "{line}: {reason}");
        assert!(reason.contains("may run `npm") && reason.contains("on_opaque: deny"), "{line}: {reason}");
    }

    // Words that are only words, a launcher that is read as before, and a
    // question about the program.
    for line in [
        "which npm",
        "type npm",
        "grep npm package.json",
        "echo npm install",
        "ls node_modules/.bin/npm",
        "cat docs/npm",
        "mytool npm --version",
        "mytool --registry=npm install",
        "git commit -m 'npm install is gone'",
        "git commit -m npm",
        "git grep npm",
        "git -C sub checkout npm",
        "rg npm",
        "rg -n npm src/",
        "fd npm",
        "pnpm install",
    ] {
        assert_eq!(dir.pre_bash(line, "t1").denied(), None, "{line}");
    }
    // Behind a launcher Ratchet knows, the rule itself answers, as before.
    let direct = dir.pre_bash("sudo npm install", "t1").denied().unwrap();
    assert!(!direct.contains("may run"), "{direct}");
}

#[test]
fn only_the_rule_that_asks_is_strict_about_an_unknown_program() {
    // The npm rule does not ask; another rule does.
    let dir = TestRepo::resolved("v021", "behind-unknown-scope");
    let other = "\n## no-yarn\n\nNever yarn.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: yarn *\non_opaque: deny\nok: pnpm install\nbad: yarn install\n```\n";
    dir.write("AGENTS.md", &format!("{}{other}", run_rule("no-npm", "Use pnpm, never npm.", LOOSE_NPM)));
    assert_eq!(dir.pre_bash("mytool run npm install", "t1").denied(), None);
    assert!(dir.pre_bash("mytool run yarn install", "t1").denied().is_some());

    // `on_opaque: ask` asks.
    let dir = TestRepo::resolved("v021", "behind-unknown-ask");
    dir.write("AGENTS.md", &run_rule("no-npm", "Use pnpm, never npm.", &STRICT_NPM.replace("on_opaque: deny", "on_opaque: ask")));
    let ran = dir.pre_bash("mytool run npm install", "t1");
    let v: serde_json::Value = serde_json::from_str(&ran.stdout).unwrap_or_else(|e| panic!("{e}: {}", ran.stdout));
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "ask", "{}", ran.stdout);

    // `ratchet try` says what the hook does.
    let dir = TestRepo::resolved("v021", "behind-unknown-try");
    dir.write("AGENTS.md", &run_rule("no-npm", "Use pnpm, never npm.", STRICT_NPM));
    let tried = dir.run(&["try", "mytool", "run", "npm", "install"]);
    assert_eq!(tried.code, 1, "{}{}", tried.stdout, tried.stderr);
    assert!(tried.stdout.contains("no-npm"), "{}", tried.stdout);
    assert_eq!(dir.run(&["try", "which", "npm"]).code, 0);
}
