//! `check --ci` in a clone made with `--filter=blob:none`, with and without
//! a sparse checkout: what is missing is fetched together, not file by file,
//! and the report is that of a full clone. The hooks of a session fetch
//! nothing for files that are not checked out.

use crate::common::{feed, git, is_deny, Out, TestRepo};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const FILES: usize = 40;

fn rule(id: &str, scope: &str) -> String {
    format!("# Rules\n\n## {id}\n\n```rule\nwhen: commit\nlevel: enforce\n{scope}pattern: TODO\nok: done\nbad: TODO\n```\n")
}

/// `main` with a root guide and one in each of `FILES` packages, and
/// `topic`, which changes every source file and `asset.txt`.
fn origin(tag: &str, scope: &str) -> TestRepo {
    let repo = TestRepo::new("partial", tag);
    repo.write("AGENTS.md", &rule("no-todo", scope));
    repo.write(".ratchet/ignore", "vendored\n");
    repo.write("asset.txt", "0\n");
    for i in 0..FILES {
        repo.write(&format!("pkg/p{i}/AGENTS.md"), &rule(&format!("no-todo-{i}"), "in: src/**\n"));
        repo.write(&format!("src/f{i}.ts"), &format!("const a = {i};\n"));
    }
    repo.commit("base");
    repo.git(&["checkout", "-q", "-b", "topic"]);
    repo.write("asset.txt", "1\n");
    for i in 0..FILES {
        repo.write(&format!("src/f{i}.ts"), &format!("const a = {i};\nconst b = {i};\n"));
    }
    repo.write("src/f7.ts", "// TODO\nTODO();\n");
    repo.commit("topic");
    repo.git(&["config", "uploadpack.allowFilter", "true"]);
    repo.git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
    repo
}

fn blobless(origin: &TestRepo, name: &str, more: &[&str]) -> PathBuf {
    let url = format!("file://{}", origin.dir.display());
    let dir = origin.base.join(name);
    let mut args = vec!["clone", "-q", "--filter=blob:none"];
    args.extend_from_slice(more);
    args.extend_from_slice(&[&url, dir.to_str().unwrap()]);
    git(&origin.base, &args);
    dir
}

/// The report of `check --ci` in `dir`, and how many times git fetched.
fn check(origin: &TestRepo, dir: &Path) -> (Out, usize) {
    let trace = origin.base.join("trace");
    let _ = std::fs::remove_file(&trace);
    let mut cmd = origin.cmd_in(dir, &["check", "--ci", "--base", "origin/main"]);
    let out = Out::from_output(cmd.env("GIT_TRACE", &trace).output().unwrap());
    let trace = std::fs::read_to_string(&trace).unwrap();
    (out, trace.lines().filter(|l| l.contains("built-in: git fetch")).count())
}

fn report_of_a_full_clone(origin: &TestRepo) -> Out {
    let dir = origin.base.join("full");
    git(&origin.base, &["clone", "-q", origin.dir.to_str().unwrap(), dir.to_str().unwrap()]);
    let (full, fetches) = check(origin, &dir);
    assert_eq!((full.code, fetches), (1, 0), "{}", full.combined());
    assert!(full.stdout.contains("src/f7.ts:2") && full.stdout.contains("41 files changed"), "{}", full.stdout);
    full
}

#[test]
fn a_blobless_clone_fetches_once() {
    // A rule that reads every file, and one that leaves `asset.txt` out.
    for (tag, scope) in [("every", ""), ("some", "in: src/**\n")] {
        let origin = origin(tag, scope);
        let full = report_of_a_full_clone(&origin);
        let clone = blobless(&origin, "blobless", &[]);
        let (out, fetches) = check(&origin, &clone);
        assert_eq!((out.code, &out.stdout, &out.stderr), (1, &full.stdout, &full.stderr));
        // The old side of the changed files; the guides are checked out.
        assert_eq!(fetches, 1, "{tag}");
        assert_eq!(check(&origin, &clone).1, 0, "{tag}: everything is here now");
    }
}

#[test]
fn guides_outside_a_sparse_checkout_are_fetched_together() {
    let origin = origin("sparse", "in: src/**\n");
    let full = report_of_a_full_clone(&origin);
    let clone = blobless(&origin, "sparse", &["--sparse"]);
    assert!(!clone.join("pkg").exists() && clone.join("AGENTS.md").exists());
    let (out, fetches) = check(&origin, &clone);
    assert_eq!((out.code, &out.stdout, &out.stderr), (1, &full.stdout, &full.stderr));
    // The guides with `.ratchet`, then both sides of the changed files.
    assert_eq!(fetches, 2);
}

#[test]
fn a_guide_that_cannot_be_fetched_is_not_a_guide_without_rules() {
    let origin = origin("gone", "in: src/**\n");
    let clone = blobless(&origin, "sparse", &["--sparse"]);
    git(&clone, &["remote", "set-url", "origin", "file:///no/such/repository"]);
    let (out, _) = check(&origin, &clone);
    assert_eq!(out.code, 3, "{}", out.combined());
    assert!(out.stderr.contains("could not evaluate"), "{}", out.stderr);
}

/// `check --ci` in a clone that has `src` and the files of the root, and not
/// `.ratchet`: with the remote there, and with the remote gone.
fn with_and_without_the_remote(base: &[(&str, &str)], topic: &[(&str, &str)], tag: &str) -> (Out, Out) {
    let repo = TestRepo::new("partial", tag);
    repo.write("src/a.ts", "const a = 1;\n");
    for (rel, text) in base {
        repo.write(rel, text);
    }
    repo.commit("base");
    repo.git(&["checkout", "-q", "-b", "topic"]);
    // A new file: git needs nothing from the remote for the diff.
    repo.write("src/new.ts", "const b = 1; // TODO\n");
    for (rel, text) in topic {
        repo.write(rel, text);
    }
    repo.commit("topic");
    repo.git(&["config", "uploadpack.allowFilter", "true"]);
    repo.git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
    let [there, gone] = ["there", "gone"].map(|name| {
        let clone = blobless(&repo, name, &["--no-checkout"]);
        git(&clone, &["sparse-checkout", "set", "src"]);
        git(&clone, &["checkout", "-q", "topic"]);
        assert!(clone.join("src/new.ts").exists() && !clone.join(".ratchet").exists());
        if name == "gone" {
            git(&clone, &["remote", "set-url", "origin", "file:///no/such/repository"]);
        }
        check(&repo, &clone).0
    });
    (there, gone)
}

fn checks_yaml(level: &str) -> String {
    format!(
        "ratchet: 1\nchecks:\n  - id: no-todo\n    kind: artifact\n    level: {level}\n    scope: {{ paths: ['src/**'] }}\n    \
         check: {{ line: {{ pattern: TODO }} }}\n    message: '{{{{file}}}}'\n    from: {{ source: AGENTS.md, quote: Rules }}\n    tests: {{ invalid: [TODO], valid: [done] }}\n"
    )
}

#[test]
fn a_file_of_ratchet_that_cannot_be_fetched_is_not_a_missing_one() {
    const CHECKS: &str = ".ratchet/checks.yaml";
    const IGNORE: &str = ".ratchet/ignore";
    const BASELINE: &str = ".ratchet/lint-baseline.json";
    const NO_ENTRIES: &str = "{ \"version\": 1, \"entries\": [] }\n";
    let one_entry = "{ \"version\": 1, \"entries\": [{ \"file\": \"AGENTS.md\", \"code\": \"W107\", \"message\": \"m\" }] }\n";
    let (enforce, warn) = (checks_yaml("enforce"), checks_yaml("warn"));
    // A rule that finds nothing in `src/new.ts`.
    let other = rule("other", "in: src/**\n").replace("TODO", "FIXME");

    type Files<'a> = &'a [(&'a str, &'a str)];
    let cases: [(&str, Files, Files, &str, i32); 6] = [
        ("only-checks", &[(CHECKS, &enforce)], &[], CHECKS, 3),
        ("both", &[(CHECKS, &enforce), ("AGENTS.md", &other)], &[], CHECKS, 3),
        ("lowered", &[(CHECKS, &enforce), ("AGENTS.md", &other)], &[(CHECKS, &warn)], CHECKS, 3),
        // The base can be read: a head that cannot is one whose rules do not
        // load, which is an undeclared weakening.
        ("ignored", &[("AGENTS.md", &other)], &[(IGNORE, "AGENTS.md\n")], IGNORE, 1),
        ("no-longer-ignored", &[("AGENTS.md", &other), (IGNORE, "docs\n")], &[(IGNORE, "AGENTS.md\n")], IGNORE, 3),
        ("baseline", &[("AGENTS.md", &other), (BASELINE, NO_ENTRIES)], &[(BASELINE, one_entry)], BASELINE, 3),
    ];
    for (tag, base, topic, file, code) in cases {
        let (there, gone) = with_and_without_the_remote(base, topic, tag);
        assert_eq!(there.code, 1, "{tag}: {}", there.combined());
        assert_eq!(gone.code, code, "{tag}: {}", gone.combined());
        assert!(gone.combined().contains(&format!("{file} is in the commit and git could not read it")), "{tag}: {}", gone.combined());
    }
}

#[test]
fn a_session_after_a_pull_needs_nothing_of_the_remote() {
    session_after_a_pull("session", None);
}

/// `sparse-checkout check-rules` came with git 2.41. The answers are the same
/// without it.
#[cfg(unix)]
#[test]
fn a_session_after_a_pull_with_an_older_git() {
    use std::os::unix::fs::PermissionsExt;
    let bin = TestRepo::new("partial", "older-git");
    let paths = std::env::split_paths(&std::env::var_os("PATH").unwrap()).collect::<Vec<_>>();
    let git = paths.iter().map(|dir| dir.join("git")).find(|git| git.is_file()).unwrap();
    bin.write("git", &format!("#!/bin/sh\nfor arg; do [ \"$arg\" = check-rules ] && exit 129; done\nexec '{}' \"$@\"\n", git.display()));
    std::fs::set_permissions(bin.dir.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();
    session_after_a_pull("session-older-git", Some(&bin.dir));
}

/// A session in a clone that has `src` and the files of the root, after a
/// pull that changed `docs` too. The remote is gone by then: a hook that
/// fetches has no changes to judge, and lets everything through. `other_git` is
/// the folder of the git to run.
fn session_after_a_pull(tag: &str, other_git: Option<&Path>) {
    let repo = TestRepo::new("partial", tag);
    repo.write(
        "AGENTS.md",
        "# Rules\n\n## tests-first\n\n```rule\nwhen: finish\nlevel: enforce\nrequire: cargo test\nafter: src/**, docs/**\nbefore: git push\n\
         ok: edit src/a.rs -> run cargo test -> run git push -> stop\nbad: edit src/a.rs -> run git push\n```\n",
    );
    repo.write("src/a.rs", "fn a() {}\n");
    repo.write("docs/a.md", "one\n");
    repo.write("docs/gone.md", "gone\n");
    repo.write("README.md", "read me\n");
    repo.commit("base");
    repo.git(&["config", "uploadpack.allowFilter", "true"]);
    repo.git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
    let clone = blobless(&repo, "sparse", &["--sparse"]);
    git(&clone, &["sparse-checkout", "set", "src"]);

    let path = std::env::var_os("PATH").unwrap();
    let path = std::env::join_paths(other_git.map(Path::to_owned).into_iter().chain(std::env::split_paths(&path))).unwrap();
    let trace = repo.base.join("trace");
    let hook = |event: &str, rest: Value| {
        let mut payload = json!({ "session_id": "s1", "cwd": clone, "hook_event_name": event });
        payload.as_object_mut().unwrap().extend(rest.as_object().unwrap().clone());
        let mut cmd = repo.cmd_in(&clone, &["hook", event]);
        feed(cmd.env("PATH", &path).env("GIT_TRACE", &trace).env("RATCHET_DEADLINE_SCALE", "20"), &payload.to_string())
    };
    let push = |id: &str| is_deny(&hook("PreToolUse", json!({ "tool_name": "Bash", "tool_use_id": id, "tool_input": { "command": "git push" } })));
    let stop = || hook("Stop", json!({ "stop_hook_active": false })).code;
    let tested = || {
        let run = json!({
            "tool_name": "Bash", "tool_use_id": "test", "tool_input": { "command": "cargo test" },
            "tool_response": { "stdout": "", "stderr": "", "interrupted": false },
        });
        assert_eq!(hook("PostToolUse", run).code, 0);
    };
    assert_eq!(hook("SessionStart", json!({ "source": "startup" })).code, 0);

    repo.write("src/b.rs", "fn b() {}\n");
    repo.write("docs/a.md", "two\n");
    repo.write("docs/b.md", "new\n");
    std::fs::remove_file(repo.dir.join("docs/gone.md")).unwrap();
    repo.commit("upstream");
    git(&clone, &["pull", "-q", "--ff-only"]);
    git(&clone, &["remote", "set-url", "origin", "file:///no/such/repository"]);
    assert!(clone.join("src/b.rs").exists() && !clone.join("docs").exists());

    std::fs::write(clone.join("src/a.rs"), "fn a() { b() }\n").unwrap();
    assert!(push("p1"));
    tested();
    assert!(!push("p2"));
    assert_eq!(stop(), 0);
    // What happens outside of the rule's files is no edit of them.
    std::fs::remove_file(clone.join("README.md")).unwrap();
    std::fs::write(clone.join("NOTES.md"), "new\n").unwrap();
    git(&clone, &["add", "-A"]);
    assert!(!push("p2-deleted"));
    assert_eq!(stop(), 0);
    // A commit is no edit, and an edit is one.
    git(&clone, &["commit", "-qam", "mine"]);
    assert!(!push("p3"));
    std::fs::write(clone.join("src/a.rs"), "fn a() {}\n// again\n").unwrap();
    assert!(push("p4"));
    assert_eq!(stop(), 2);

    let trace = std::fs::read_to_string(&trace).unwrap();
    assert!(trace.contains("git diff") && !trace.contains("git fetch"), "{trace}");
    let log = Out::from_output(repo.cmd_in(&clone, &["log"]).output().unwrap());
    assert!(!log.stdout.contains("fail-open") && !log.stdout.contains("not held back"), "{}", log.stdout);
}

/// Stop in a clone that has `src` and the files of the root, with a line rule
/// for `src`, after a pull of what `upstream` changed and what
/// `then` did in the clone. The exit status and what Stop printed.
fn stop_after_a_pull(tag: &str, base: &[(&str, String)], upstream: &dyn Fn(&TestRepo), then: &dyn Fn(&Path)) -> (i32, String) {
    let repo = TestRepo::new("partial", tag);
    repo.write("AGENTS.md", &rule("no-todo", "in: src/**\nsay: See {{file}}:{{line}}\n"));
    repo.write("src/a.rs", "fn a() {}\n");
    for (rel, text) in base {
        repo.write(rel, text);
    }
    repo.commit("base");
    repo.git(&["config", "uploadpack.allowFilter", "true"]);
    repo.git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
    let clone = blobless(&repo, "sparse", &["--sparse"]);
    git(&clone, &["sparse-checkout", "set", "src"]);
    let hook = |event: &str, rest: Value| {
        let mut payload = json!({ "session_id": "s1", "cwd": clone, "hook_event_name": event });
        payload.as_object_mut().unwrap().extend(rest.as_object().unwrap().clone());
        let mut cmd = repo.cmd_in(&clone, &["hook", event]);
        feed(cmd.env("RATCHET_DEADLINE_SCALE", "20"), &payload.to_string())
    };
    assert_eq!(hook("SessionStart", json!({ "source": "startup" })).code, 0);
    upstream(&repo);
    repo.commit("upstream");
    git(&clone, &["pull", "-q", "--ff-only"]);
    then(&clone);
    let out = hook("Stop", json!({ "stop_hook_active": false }));
    let log = Out::from_output(repo.cmd_in(&clone, &["log"]).output().unwrap());
    assert!(!log.stdout.contains("fail-open"), "{tag}: {}", log.stdout);
    (out.code, out.combined())
}

fn page(name: &str) -> String {
    (0..30).map(|n| format!("{name} {n}\n")).collect::<String>() + "TODO from before\n"
}

/// A file that was moved is one change to the limit on changed files, edited
/// on the way or not: the agent's own edits are judged after it.
#[test]
fn a_directory_moved_upstream_does_not_use_up_the_limit() {
    let paths: Vec<String> = (0..150).map(|n| format!("docs/old/{n}.md")).collect();
    let pages: Vec<(&str, String)> = paths.iter().map(|path| (path.as_str(), page(path))).collect();
    let todo = |clone: &Path| std::fs::write(clone.join("src/a.rs"), "fn a() {}\n// TODO\n").unwrap();
    for (tag, edit) in [("moved", ""), ("moved-edited", "one more\n")] {
        let upstream = |repo: &TestRepo| {
            for (path, text) in &pages {
                std::fs::remove_file(repo.dir.join(path)).unwrap();
                repo.write(&path.replace("/old/", "/new/"), &format!("{text}{edit}"));
            }
        };
        let (code, out) = stop_after_a_pull(tag, &pages, &upstream, &todo);
        assert!(code == 2 && out.contains("src/a.rs:2") && !out.contains("skipped"), "{tag}: {code} {out}");
    }
}

/// The lines a file had before it was moved into the checkout are not the
/// session's, and those that are new in it are.
#[test]
fn the_old_lines_of_a_file_moved_into_the_checkout_are_not_new() {
    for (tag, edit, exit) in [("in", "", 0), ("in-edited", "one more\n", 0), ("in-todo", "TODO of today\n", 2)] {
        let upstream = |repo: &TestRepo| {
            repo.git(&["mv", "docs/a.md", "src/b.md"]);
            repo.write("src/b.md", &(page("a") + edit));
        };
        let (code, out) = stop_after_a_pull(tag, &[("docs/a.md", page("a"))], &upstream, &|_| {});
        assert_eq!(code, exit, "{tag}: {out}");
        assert!(!out.contains("src/b.md:31") && (exit == 0 || out.contains("src/b.md:32")), "{tag}: {out}");
    }
}

#[test]
fn a_file_moved_after_the_sparse_checkout_was_turned_off_has_no_new_lines() {
    let moved = |clone: &Path| {
        git(clone, &["sparse-checkout", "disable"]);
        git(clone, &["mv", "src/old", "src/new"]);
        std::fs::write(clone.join("src/new/a.md"), page("a") + "one more\n").unwrap();
        git(clone, &["mv", "docs/b.md", "src/b.md"]);
    };
    let base = [("src/old/a.md", page("a")), ("docs/b.md", page("b"))];
    let (code, out) = stop_after_a_pull("off", &base, &|repo| repo.write("docs/c.md", "new\n"), &moved);
    assert_eq!(code, 0, "{out}");
}

/// Files that are alike, as those that start with the same licence are, and
/// of which some are moved: git takes the pair that is most alike of all
/// files, also of those that are not checked out.
#[test]
fn a_moved_file_is_not_taken_for_another_that_is_like_it() {
    let licence: String = (0..12).map(|n| format!("// line {n} of the licence\n")).collect();
    let source = |name: &str| licence.clone() + &(0..8).map(|n| format!("fn {name}_{n}() {{}}\n")).collect::<String>();
    let remove = |dir: &Path| std::fs::remove_file(dir.join("src/old.rs")).unwrap();

    // `src/y.rs` is `docs/x.rs`, not `src/old.rs`: its TODO is an old one.
    let base = [("src/old.rs", source("old")), ("docs/x.rs", source("x") + "// TODO from before\n")];
    let moved_in = |repo: &TestRepo| {
        repo.git(&["mv", "docs/x.rs", "src/y.rs"]);
        repo.write("src/y.rs", &(source("x") + "// TODO from before\nfn more() {}\n"));
    };
    let both = |repo: &TestRepo| {
        remove(&repo.dir);
        moved_in(repo);
    };
    let (code, out) = stop_after_a_pull("alike-upstream", &base, &both, &|_| {});
    assert_eq!(code, 0, "{out}");
    let (code, out) = stop_after_a_pull("alike-here", &base, &moved_in, &remove);
    assert_eq!(code, 0, "{out}");

    // `src/old.rs` is `docs/new.rs` now, not `src/y.rs`: that one is new.
    let base = [("src/old.rs", source("old") + "// TODO from before\n")];
    let moved_out = |repo: &TestRepo| {
        remove(&repo.dir);
        repo.write("docs/new.rs", &(source("old") + "// TODO from before\nfn more() {}\n"));
    };
    let add = |clone: &Path| {
        std::fs::write(clone.join("src/y.rs"), source("y") + "// TODO from before\n").unwrap();
        git(clone, &["add", "-A"]);
    };
    let (code, out) = stop_after_a_pull("alike-new", &base, &moved_out, &add);
    assert!(code == 2 && out.contains("src/y.rs:21"), "{code} {out}");
}

const TESTS_FIRST: &str = "\n## tests-first\n\n```rule\nwhen: finish\nlevel: enforce\nrequire: cargo test\nafter: src/**\n\
                           ok: edit src/a.rs -> run cargo test -> stop\nbad: edit src/a.rs -> stop\n```\n";

/// From now on the remote takes `seconds` before it answers a fetch.
#[cfg(unix)]
fn answers_after(repo: &TestRepo, clone: &Path, seconds: u32) {
    use std::os::unix::fs::PermissionsExt;
    let slow = repo.base.join("slow-upload-pack");
    // One that is running is not written to.
    let _ = std::fs::remove_file(&slow);
    std::fs::write(&slow, format!("#!/bin/sh\nsleep {seconds}\nexec git upload-pack \"$@\"\n")).unwrap();
    std::fs::set_permissions(&slow, std::fs::Permissions::from_mode(0o755)).unwrap();
    git(clone, &["config", "remote.origin.uploadpack", slow.to_str().unwrap()]);
}

/// A session after a pull that changed and deleted files outside of the
/// checkout, with a new file by the agent that has a TODO, and a remote that
/// takes `seconds` before it answers a fetch.
#[cfg(unix)]
fn slow_remote(tag: &str, rules: &str, seconds: u32) -> (TestRepo, PathBuf) {
    let repo = TestRepo::new("partial", tag);
    repo.write("AGENTS.md", rules);
    repo.write("src/a.rs", "fn a() {}\n");
    repo.write("docs/a.md", "one\n");
    repo.write("docs/gone.md", "gone\n");
    repo.commit("base");
    repo.git(&["config", "uploadpack.allowFilter", "true"]);
    repo.git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
    let clone = blobless(&repo, "sparse", &["--sparse"]);
    git(&clone, &["sparse-checkout", "set", "src"]);
    assert_eq!(hook_of(&repo, &clone, "SessionStart", 20).code, 0);
    repo.write("docs/a.md", "two\n");
    std::fs::remove_file(repo.dir.join("docs/gone.md")).unwrap();
    repo.commit("upstream");
    git(&clone, &["pull", "-q", "--ff-only"]);
    std::fs::write(clone.join("src/new.rs"), "fn n() {}\n// TODO\n").unwrap();
    git(&clone, &["add", "-A"]);
    git(&clone, &["commit", "-qm", "mine"]);
    answers_after(&repo, &clone, seconds);
    (repo, clone)
}

#[cfg(unix)]
fn hook_of(repo: &TestRepo, clone: &Path, event: &str, scale: u32) -> Out {
    let payload = json!({ "session_id": "s1", "cwd": clone, "hook_event_name": event, "source": "startup", "stop_hook_active": false });
    let mut cmd = repo.cmd_in(clone, &["hook", event]);
    feed(cmd.env("RATCHET_DEADLINE_SCALE", scale.to_string()), &payload.to_string())
}

/// The remote does not answer in time. What needs nothing of it is judged,
/// and a line that may be an old one is shown. It is asked for again at the
/// next finish, though nothing has changed by then.
#[cfg(unix)]
#[test]
fn a_stop_that_cannot_fetch_judges_the_rest() {
    // A rule for what is checked out, and one that reads every file.
    for (tag, scope) in [("slow-some", "in: src/**\n"), ("slow-every", "")] {
        let (repo, clone) = slow_remote(tag, &(rule("no-todo", scope) + TESTS_FIRST), 20);
        let out = hook_of(&repo, &clone, "Stop", 2);
        assert!(out.code == 2 && out.stderr.contains("[tests-first]") && !out.stderr.contains("[no-todo]"), "{tag}: {}", out.combined());
        let log = Out::from_output(repo.cmd_in(&clone, &["log"]).output().unwrap());
        assert!(!log.stdout.contains("fail-open") && log.stdout.contains("git diff: deadline exceeded"), "{tag}: {}", log.stdout);

        let (repo, clone) = slow_remote(&format!("{tag}-alone"), &rule("no-todo", scope), 20);
        let out = hook_of(&repo, &clone, "Stop", 2);
        assert!(out.code == 0 && out.stdout.contains("[no-todo]") && out.stdout.contains("could not fetch"), "{tag}: {}", out.combined());
        answers_after(&repo, &clone, 0);
        let out = hook_of(&repo, &clone, "Stop", 20);
        assert!(out.code == 2 && out.stderr.contains("[no-todo]"), "{tag}: {}", out.combined());
    }
}

/// A rule that must not be passed over is not, where git cannot tell.
#[cfg(unix)]
#[test]
fn a_stop_that_cannot_fetch_blocks_where_a_rule_fails_closed() {
    let rules = rule("no-todo", "in: src/**\nfail_closed: true\n");
    let (repo, clone) = slow_remote("slow-closed", &rules, 20);
    let out = hook_of(&repo, &clone, "Stop", 2);
    assert!(out.code == 2 && out.stderr.contains("fail-closed"), "{}", out.combined());
}

/// A remote that needs longer than a Stop has for the rest is waited for.
#[cfg(unix)]
#[test]
fn a_stop_waits_for_a_remote_that_takes_a_moment() {
    let (repo, clone) = slow_remote("moment", &rule("no-todo", "in: src/**\n"), 5);
    // 4 s for the rest, and 9 s for this.
    let out = hook_of(&repo, &clone, "Stop", 5);
    assert!(out.code == 2 && out.stderr.contains("[no-todo]"), "{}", out.combined());
}

/// Of more changed files than are looked at, those of the session are. Which
/// one was moved is told among all of them.
#[test]
fn a_moved_file_is_told_among_the_files_from_before_the_session_too() {
    let licence: String = (0..12).map(|n| format!("// line {n} of the licence\n")).collect();
    let source = |name: &str| licence.clone() + &(0..8).map(|n| format!("fn {name}_{n}() {{}}\n")).collect::<String>() + "// TODO from before\n";
    let upstream = |repo: &TestRepo| std::fs::remove_file(repo.dir.join("docs/x.rs")).unwrap();
    let then = |clone: &Path| {
        // The user's: `docs/x.rs` with an edit, and many more.
        let mut before = vec![("src/mine.rs".to_owned(), source("x") + "fn more() {}\n")];
        before.extend((0..210).map(|n| (format!("src/many/{n}.rs"), format!("fn f{n}() {{}}\n"))));
        let long_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        std::fs::create_dir(clone.join("src/many")).unwrap();
        for (rel, text) in &before {
            std::fs::write(clone.join(rel), text).unwrap();
            std::fs::File::options().write(true).open(clone.join(rel)).unwrap().set_modified(long_ago).unwrap();
        }
        std::fs::write(clone.join("src/a.rs"), "fn a() { b() }\n").unwrap();
        std::fs::write(clone.join("src/y.rs"), source("y")).unwrap();
        git(clone, &["add", "-A"]);
    };
    let (code, out) = stop_after_a_pull("among-all", &[("docs/x.rs", source("x"))], &upstream, &then);
    assert!(code == 2 && out.contains("src/y.rs:21") && !out.contains("mine.rs"), "{code} {out}");
}
