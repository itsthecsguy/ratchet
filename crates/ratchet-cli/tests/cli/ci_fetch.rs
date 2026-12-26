//! The job `ratchet ci init` writes: a checkout of two levels of commits,
//! `ratchet ci fetch`, `ratchet check --ci`. Whatever the history looks like,
//! the report is that of a checkout with the whole history.

use crate::common::{feed, git, Out, TestRepo};
use std::path::{Path, PathBuf};

const RULE: &str = "# Rules\n\n## no-todo\n\n```rule\nwhen: commit\nlevel: enforce\npattern: TODO\nok: done\nbad: TODO\n```\n";
const COMMAND_RULE: &str = r#"ratchet: 1
checks:
  - id: no-one
    kind: artifact
    from: { source: a.txt, quote: "a" }
    level: enforce
    check: { command: "! git log --format=%s origin/main..HEAD | grep one" }
    message: a commit is named one
"#;
const PULL: [(&str, &str); 2] = [("GITHUB_EVENT_NAME", "pull_request"), ("GITHUB_BASE_REF", "main")];

/// A repository as GitHub has it: `main`, and a pull request from a fork,
/// whose commits only `refs/pull/1/*` names.
struct Hub {
    repo: TestRepo,
}

impl Hub {
    /// `main` with six commits and `guide`, and a pull request of three
    /// commits cut from it. The finding is in the first of them.
    fn new(tag: &str, guide: Option<&str>) -> Self {
        let repo = TestRepo::new("ci-fetch", tag);
        for i in 0..5 {
            repo.write(&format!("old{i}.txt"), "x\n");
            repo.commit(&format!("old {i}"));
        }
        repo.write("a.txt", "a\n");
        if let Some(guide) = guide {
            repo.write("AGENTS.md", guide);
        }
        repo.commit("base");
        let hub = Self { repo };
        hub.pull_commits(&[("one.txt", "TODO\n"), ("two.txt", "2\n"), ("three.txt", "3\n")]);
        hub
    }

    fn git(&self, args: &[&str]) -> String {
        self.repo.git(args)
    }

    /// Commits on top of `main`, as the head of the pull request.
    fn pull_commits(&self, files: &[(&str, &str)]) {
        self.git(&["checkout", "-q", "--detach", "main"]);
        for (rel, text) in files {
            self.repo.write(rel, text);
            self.repo.commit(rel);
        }
        self.git(&["update-ref", "refs/pull/1/head", "HEAD"]);
        self.merge_ref();
    }

    /// The merge commit GitHub makes: `main`, then the pull request.
    fn merge_ref(&self) {
        self.git(&["checkout", "-q", "--detach", "main"]);
        self.git(&["merge", "-q", "--no-ff", "-m", "merge", "refs/pull/1/head"]);
        self.git(&["update-ref", "refs/pull/1/merge", "HEAD"]);
        self.git(&["checkout", "-q", "main"]);
    }

    fn main_gets(&self, rel: &str, text: &str) {
        self.repo.write(rel, text);
        self.repo.commit(rel);
    }

    /// What `actions/checkout` does for `rev`, stored as `as_ref`: with
    /// `depth` levels of it, or with every branch and tag.
    fn checkout(&self, name: &str, rev: &str, as_ref: &str, depth: Option<u32>) -> PathBuf {
        let dir = self.repo.base.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["remote", "add", "origin", &format!("file://{}", self.repo.dir.display())]);
        let sha = self.git(&["rev-parse", rev]);
        let wanted = format!("+{}:{as_ref}", sha.trim());
        match depth {
            Some(n) => git(&dir, &["fetch", "-q", "--no-tags", &format!("--depth={n}"), "origin", &wanted]),
            None => {
                let (heads, tags) = ("+refs/heads/*:refs/remotes/origin/*", "+refs/tags/*:refs/tags/*");
                git(&dir, &["fetch", "-q", "--no-tags", "origin", heads, tags, &wanted])
            }
        };
        git(&dir, &["checkout", "-q", "--detach", as_ref]);
        dir
    }

    fn ratchet(&self, dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Out {
        Out::from_output(self.repo.cmd_in(dir, args).envs(env.iter().copied()).output().unwrap())
    }

    /// The report of the short checkout, after it was compared with that of
    /// the full one, and whether the whole history was needed.
    fn same_report(&self, rev: &str, as_ref: &str, env: &[(&str, &str)]) -> (Out, bool) {
        let full = self.checkout("full", rev, "refs/remotes/full", None);
        let short = self.checkout("short", rev, as_ref, Some(2));
        let fetched = self.ratchet(&short, &["ci", "fetch"], env);
        assert_eq!(fetched.code, 0, "{}", fetched.combined());
        for args in [&["check", "--ci"][..], &["check", "--ci", "--json"]] {
            let (want, got) = (self.ratchet(&full, args, env), self.ratchet(&short, args, env));
            assert_eq!((got.code, &got.stdout, &got.stderr), (want.code, &want.stdout, &want.stderr), "{args:?}");
        }
        let whole = fetched.stdout.contains("fetching the whole history");
        assert!(!whole || commits(&short) == commits(&full), "{}", fetched.stdout);
        (self.ratchet(&short, &["check", "--ci"], env), whole)
    }
}

/// How many commits `HEAD` has in this clone.
fn commits(dir: &Path) -> usize {
    git(dir, &["rev-list", "--count", "HEAD"]).trim().parse().unwrap()
}

const MERGE: &str = "refs/remotes/pull/1/merge";

#[test]
fn a_merge_commit_needs_the_tip_of_the_base_and_no_more() {
    let hub = Hub::new("merge", Some(RULE));
    let (out, whole) = hub.same_report("refs/pull/1/merge", MERGE, &PULL);
    assert!(!whole);
    assert_eq!(commits(&hub.repo.base.join("short")), 3);
    assert_eq!(out.code, 1, "{}", out.combined());
    // The finding of the first of the three commits.
    assert!(out.stdout.contains("one.txt:1") && out.stdout.contains("from the base commit") && out.stdout.contains("3 files changed"), "{}", out.stdout);
}

#[test]
fn the_first_rules_of_a_repository_are_read_from_the_pull_request() {
    let hub = Hub::new("first-rules", None);
    hub.pull_commits(&[("AGENTS.md", RULE), ("one.txt", "TODO\n")]);
    let (out, whole) = hub.same_report("refs/pull/1/merge", MERGE, &PULL);
    assert!(!whole && out.code == 1 && out.stdout.contains("the rules are new in this range"), "{}", out.stdout);
}

#[test]
fn a_base_that_moved_on_needs_no_files_of_the_history() {
    let hub = Hub::new("moved", Some(RULE));
    hub.git(&["config", "uploadpack.allowFilter", "true"]);
    hub.main_gets("later.txt", "TODO\n");
    // Other rules at the tip do not count: the base has its own.
    hub.main_gets("AGENTS.md", &RULE.replace("TODO", "LATER"));
    let (out, whole) = hub.same_report("refs/pull/1/merge", MERGE, &PULL);
    assert!(!whole && out.code == 1 && out.stdout.contains("3 files changed"), "{}", out.combined());
    // The clone has the three commits it had, the tip, and nothing else.
    let short = hub.repo.base.join("short");
    assert_eq!(commits(&short), 3);
    assert_eq!(git(&short, &["rev-parse", "origin/main"]), git(&short, &["rev-parse", "HEAD^1"]));
    assert!(!short.join(".git/ratchet-commits").exists());
    assert_eq!(git(&short, &["config", "--get-regexp", "^remote|^extensions"]).lines().count(), 2);

    // A server that sends files all the same gives the same answer.
    hub.git(&["config", "uploadpack.allowFilter", "false"]);
    std::fs::remove_dir_all(&short).unwrap();
    std::fs::remove_dir_all(hub.repo.base.join("full")).unwrap();
    assert!(!hub.same_report("refs/pull/1/merge", MERGE, &PULL).1);

    // The pull request brings the first rules, and `main` still has none.
    let hub = Hub::new("moved-first-rules", None);
    hub.git(&["config", "uploadpack.allowFilter", "true"]);
    hub.pull_commits(&[("AGENTS.md", RULE), ("one.txt", "TODO\n")]);
    hub.main_gets("later.txt", "later\n");
    let (out, whole) = hub.same_report("refs/pull/1/merge", MERGE, &PULL);
    assert!(!whole && out.code == 1 && out.stdout.contains("the rules are new in this range"), "{}", out.combined());
}

#[test]
fn a_base_that_took_in_the_pull_request_gives_the_report_of_a_full_checkout() {
    // `main` still has the commit the merge commit was made on, and besides
    // it commits of the pull request: two merge-bases, and git picks one.
    for (tag, merged) in [("part", "refs/pull/1/head~1"), ("merged", "refs/pull/1/head")] {
        let hub = Hub::new(tag, Some(RULE));
        hub.git(&["config", "uploadpack.allowFilter", "true"]);
        hub.main_gets("other.txt", "x\n");
        hub.merge_ref();
        hub.git(&["merge", "-q", "--no-ff", "-m", tag, merged]);
        hub.same_report("refs/pull/1/merge", MERGE, &PULL);
    }
}

#[test]
fn a_base_that_is_not_where_the_checkout_starts_brings_the_whole_history() {
    // `main` got its first rules after the merge commit was made.
    let hub = Hub::new("moved-rules", None);
    hub.main_gets("AGENTS.md", RULE);
    let (out, whole) = hub.same_report("refs/pull/1/merge", MERGE, &PULL);
    assert!(whole && out.code == 1 && out.stdout.contains("from the tip of origin/main"), "{}", out.combined());

    // It moved on, and its rule runs a command, or did when it was made.
    for removed in [false, true] {
        let hub = Hub::new("moved-command", None);
        hub.main_gets(".ratchet/checks.yaml", COMMAND_RULE);
        hub.merge_ref();
        if removed {
            hub.git(&["rm", "-q", ".ratchet/checks.yaml"]);
        }
        hub.main_gets("later.txt", "later\n");
        let (out, whole) = hub.same_report("refs/pull/1/merge", MERGE, &PULL);
        assert!(whole && out.code == 1 && out.stdout.contains("no-one"), "{}", out.combined());
    }

    // `main` was rewritten: its old tip is no longer on it.
    let hub = Hub::new("rewritten", Some(RULE));
    hub.main_gets("dropped.txt", "TODO\n");
    hub.merge_ref();
    hub.git(&["reset", "-q", "--hard", "HEAD~1"]);
    hub.main_gets("instead.txt", "x\n");
    let (out, whole) = hub.same_report("refs/pull/1/merge", MERGE, &PULL);
    assert!(whole && out.code == 1 && out.stdout.contains("dropped.txt:1") && out.stdout.contains("one.txt:1"), "{}", out.combined());

    // The target branch is gone: the job runs again after it was deleted.
    let hub = Hub::new("deleted", Some(RULE));
    let env = [("GITHUB_EVENT_NAME", "pull_request"), ("GITHUB_BASE_REF", "gone")];
    let (out, whole) = hub.same_report("refs/pull/1/merge", MERGE, &env);
    assert!(whole && out.code == 1, "{}", out.combined());
}

#[test]
fn a_checkout_of_the_pull_requests_own_head_is_checked_from_where_it_was_cut() {
    let hub = Hub::new("head", Some(RULE));
    let (out, whole) = hub.same_report("refs/pull/1/head", "refs/remotes/origin/topic", &PULL);
    assert!(whole && out.code == 1 && out.stdout.contains("one.txt:1"), "{}", out.combined());

    // Pushed again with force, as one commit: its parent is the tip.
    hub.pull_commits(&[("one.txt", "TODO\n")]);
    let hub_dir = hub.repo.base.clone();
    for name in ["full", "short"] {
        std::fs::remove_dir_all(hub_dir.join(name)).unwrap();
    }
    let (out, whole) = hub.same_report("refs/pull/1/head", "refs/remotes/origin/topic", &PULL);
    assert!(!whole && out.code == 1 && out.stdout.contains("one.txt:1"), "{}", out.combined());
}

#[test]
fn a_rule_that_runs_a_command_has_the_history_it_may_read() {
    let hub = Hub::new("command", None);
    hub.main_gets(".ratchet/checks.yaml", COMMAND_RULE);
    hub.merge_ref();
    let (out, whole) = hub.same_report("refs/pull/1/merge", MERGE, &PULL);
    assert!(whole && out.code == 1 && out.stdout.contains("no-one") && out.stdout.contains("one.txt"), "{}", out.combined());

    // `ci init` has the checkout bring it, as the workflow of older versions
    // did: no second fetch, and the token in the Install step alone.
    let printed = hub.repo.ok(&["ci", "init", "--print"]);
    assert!(printed.contains("          fetch-depth: 0 # ") && !printed.contains("fetch-depth: 2"), "{printed}");
    assert!(!printed.contains("ratchet ci fetch") && printed.matches("github.token").count() == 1, "{printed}");
    assert!(printed.contains("run: ratchet test\n\n      - name: Check PR diff"), "{printed}");
    hub.repo.ok(&["ci", "init"]);
    assert_eq!(hub.repo.read(".github/workflows/ratchet.yml"), printed);

    // So it does when it cannot tell. Without such a rule two levels do.
    hub.repo.write(".ratchet/checks.yaml", "checks: [");
    assert_eq!(hub.repo.ok(&["ci", "init", "--print"]), printed);
    std::fs::remove_file(hub.repo.dir.join(".ratchet/checks.yaml")).unwrap();
    hub.repo.write("AGENTS.md", RULE);
    let printed = hub.repo.ok(&["ci", "init", "--print"]);
    assert!(printed.contains("          fetch-depth: 2\n") && printed.contains("run: ratchet ci fetch"), "{printed}");
}

#[test]
fn without_a_target_branch_the_whole_history_is_fetched() {
    // A merge queue and a push to a branch name no target branch.
    let hub = Hub::new("queue", Some(RULE));
    let (out, whole) = hub.same_report("refs/pull/1/merge", "refs/remotes/origin/queue", &[("GITHUB_EVENT_NAME", "merge_group")]);
    assert!(whole && out.code == 1, "{}", out.combined());
}

#[test]
fn a_push_to_the_base_is_checked_from_the_commit_before_it() {
    let hub = Hub::new("push", Some(RULE));
    let before = hub.git(&["rev-parse", "main"]).trim().to_owned();
    for i in 0..4 {
        hub.main_gets(&format!("new{i}.txt"), "TODO\n");
    }
    let env = [("GITHUB_EVENT_NAME", "push"), ("GITHUB_EVENT_BEFORE", before.as_str())];
    // The commit before the push is not in a short checkout: without it
    // there is no range, and the check says so.
    let alone = hub.checkout("alone", "main", "refs/remotes/origin/main", Some(2));
    let out = hub.ratchet(&alone, &["check", "--ci"], &env);
    assert!(out.code == 3 && out.stderr.contains("GITHUB_EVENT_BEFORE"), "{}", out.combined());

    let (out, whole) = hub.same_report("main", "refs/remotes/origin/main", &env);
    assert!(whole && out.code == 1 && out.stdout.contains("4 files changed"), "{}", out.combined());
}

#[test]
fn a_repository_as_young_as_the_checkout_is_deep() {
    let repo = TestRepo::new("ci-fetch", "young");
    repo.write("AGENTS.md", RULE);
    repo.commit("the first commit");
    let hub = Hub { repo };
    hub.pull_commits(&[("one.txt", "TODO\n")]);
    // All commits are in the checkout, so git calls it a full clone. The
    // base has no name in it all the same.
    let short = hub.checkout("bare", "refs/pull/1/merge", MERGE, Some(2));
    assert_eq!(hub.ratchet(&short, &["check", "--ci"], &PULL).code, 3);
    hub.same_report("refs/pull/1/merge", MERGE, &PULL);
    let out = hub.ratchet(&hub.repo.base.join("short"), &["check", "--ci"], &PULL);
    assert_eq!(out.code, 1, "{}", out.combined());
}

#[test]
fn a_base_that_cannot_be_fetched_fails_the_job() {
    let hub = Hub::new("no-remote", Some(RULE));
    let short = hub.checkout("short", "refs/pull/1/merge", MERGE, Some(2));
    git(&short, &["remote", "set-url", "origin", "file:///no/such/repository"]);
    let out = hub.ratchet(&short, &["ci", "fetch"], &PULL);
    assert_eq!(out.code, 3, "{}", out.combined());
    assert!(out.stderr.contains("could not be fetched"), "{}", out.stderr);
    // And the check by itself does not take another base.
    let out = hub.ratchet(&short, &["check", "--ci"], &PULL);
    assert!(out.code == 3 && out.stderr.contains("no base revision found"), "{}", out.combined());
}

/// Git's server ends without an answer, twice.
#[test]
fn a_connection_that_drops_is_tried_again() {
    let hub = Hub::new("drops", Some(RULE));
    let short = hub.checkout("short", "refs/pull/1/merge", MERGE, Some(2));
    let calls = hub.repo.base.join("calls");
    let server = format!(
        "f() {{ echo x >> '{0}'; [ $(wc -l < '{0}') -gt 2 ] && git-upload-pack \"$@\"; }}; f",
        calls.display()
    );
    git(&short, &["config", "remote.origin.uploadpack", &server]);
    let out = hub.ratchet(&short, &["ci", "fetch"], &PULL);
    assert!(out.code == 0 && out.stdout.contains("no more history is needed"), "{}", out.combined());
    assert_eq!(std::fs::read_to_string(&calls).unwrap().lines().count(), 3);
    assert_eq!(hub.ratchet(&short, &["check", "--ci"], &PULL).code, 1);
}

/// Run by hand in a clone someone works in, it leaves their tags alone.
#[test]
fn a_tag_is_moved_in_a_ci_job_alone() {
    let hub = Hub::new("tags", Some(RULE));
    hub.git(&["tag", "v1", "main"]);
    let clone = hub.checkout("full", "refs/pull/1/merge", MERGE, None);
    git(&clone, &["tag", "-f", "v1", "HEAD"]);
    let out = hub.ratchet(&clone, &["ci", "fetch"], &[("CI", "")]);
    assert!(out.code == 3 && out.stderr.contains("a tag that differs"), "{}", out.combined());
    assert_eq!(git(&clone, &["rev-parse", "v1"]), git(&clone, &["rev-parse", "HEAD"]));
    let out = hub.ratchet(&clone, &["ci", "fetch"], &[("CI", "true")]);
    assert_eq!(out.code, 0, "{}", out.combined());
    assert_eq!(git(&clone, &["rev-parse", "v1"]), hub.git(&["rev-parse", "main"]));
}

/// A workflow an older version wrote has `fetch-depth: 0` and no fetch step.
#[test]
fn a_full_checkout_works_with_and_without_the_fetch() {
    let hub = Hub::new("older", Some(RULE));
    let full = hub.checkout("full", "refs/pull/1/merge", MERGE, None);
    let before = hub.ratchet(&full, &["check", "--ci"], &PULL);
    assert!(before.code == 1 && before.stdout.contains("one.txt:1"), "{}", before.combined());
    let had = commits(&full);
    assert_eq!(hub.ratchet(&full, &["ci", "fetch"], &PULL).code, 0);
    assert_eq!(commits(&full), had);
    assert_eq!(hub.ratchet(&full, &["check", "--ci"], &PULL).stdout, before.stdout);
}

#[test]
fn the_workflow_gives_git_the_token_in_the_step_that_fetches_alone() {
    let repo = TestRepo::new("ci-fetch", "workflow");
    let printed = repo.ok(&["ci", "init", "--print"]);
    let steps: Vec<&str> = printed.split("\n      - ").collect();
    let fetch = steps.iter().position(|s| s.contains("run: ratchet ci fetch")).unwrap();
    assert!(steps[fetch + 1].contains("run: ratchet check --ci"), "{printed}");
    assert!(steps[fetch].contains("if: github.event_name == 'pull_request'\n"), "{printed}");
    for (i, step) in steps.iter().enumerate() {
        let has_token = step.contains("GH_TOKEN");
        assert_eq!(has_token, i == fetch || step.contains("install.sh"), "{step}");
    }
    // Git asks the helper as the step has it.
    let value = |name: &str| {
        let line = steps[fetch].lines().find_map(|l| l.trim().strip_prefix(name)?.strip_prefix(": ")).unwrap();
        line.trim_matches(if line.starts_with('\'') { '\'' } else { '"' }).to_owned()
    };
    let git_in_step = |args: &[&str]| {
        let mut cmd = std::process::Command::new("git");
        crate::common::isolate(&mut cmd, &repo.base).args(args).current_dir(&repo.dir);
        for name in ["COUNT", "KEY_0", "VALUE_0", "KEY_1", "VALUE_1", "KEY_2", "VALUE_2"] {
            let name = format!("GIT_CONFIG_{name}");
            cmd.env(&name, value(&name).replace("${{ github.server_url }}", "https://github.com"));
        }
        cmd.env("GH_TOKEN", "t0ken").env("GIT_TERMINAL_PROMPT", "0");
        cmd
    };
    let out = feed(&mut git_in_step(&["credential", "fill"]), "protocol=https\nhost=github.com\n\n");
    assert!(out.stdout.contains("username=x-access-token\n") && out.stdout.contains("password=t0ken\n"), "{}", out.combined());
    // A runner may have a helper that keeps every login that worked.
    let kept = repo.base.join("kept");
    let config = repo.base.join("runner.gitconfig");
    std::fs::write(&config, format!("[credential]\n\thelper = \"store --file='{}'\"\n", kept.display())).unwrap();
    let login = "protocol=https\nhost=github.com\nusername=x-access-token\npassword=t0ken\n\n";
    for (in_step, stored) in [(false, true), (true, false)] {
        let mut cmd = git_in_step(&["credential", "approve"]);
        cmd.env("GIT_CONFIG_GLOBAL", &config);
        if !in_step {
            cmd.env("GIT_CONFIG_COUNT", "0");
        }
        let _ = std::fs::remove_file(&kept);
        assert_eq!(feed(&mut cmd, login).code, 0);
        assert_eq!(kept.exists(), stored, "in the step: {in_step}");
    }
    // No other server gets the token.
    let out = feed(&mut git_in_step(&["credential", "fill"]), "protocol=https\nhost=example.com\n\n");
    assert!(out.code != 0 && !out.combined().contains("t0ken"), "{}", out.combined());
    // A public repository does not ask for a login; git sends it all the same.
    for (url, want) in [("https://github.com/o/r", "basic\n"), ("https://example.com/o/r", "")] {
        let out = git_in_step(&["config", "--get-urlmatch", "http.proactiveAuth", url]).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), want, "{url}");
    }
}
