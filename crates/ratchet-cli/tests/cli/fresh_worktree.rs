//! Hooks in a fresh clone or worktree, where git reads the files of the last
//! second of the checkout again for every diff: Stop, a `before:` command and
//! a recorded test run share one refreshed copy of the index, however many of
//! them run at once.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::common::{write_executable, TestRepo};
use serde_json::{json, Value};

const AGENTS: &str = "\
# Guide

## tests-first

Run the tests before pushing.

```rule
when: finish
level: enforce
require: cargo test
after: src/**
before: git push
ok: edit src/a.rs -> run cargo test -> run git push -> stop
bad: edit src/a.rs -> run git push
```
";

/// The sessions that have begun before the edit. A session's second Stop for
/// the same content is let through, so Stops side by side need one each.
const SESSIONS: [&str; 4] = ["s1", "s2", "s3", "s4"];

/// A repository with 2 MB of files as old as its index, one of them edited
/// since, and a `git` that first looks at `$GIT_SHIM`.
struct Fresh {
    repo: TestRepo,
    path: String,
    log: PathBuf,
}

fn fresh(tag: &str) -> Fresh {
    let repo = TestRepo::new("fresh", tag);
    repo.git(&["checkout", "-q", "-B", "main"]);
    repo.write("AGENTS.md", AGENTS);
    let names: Vec<String> = (0..20).map(|i| format!("src/{}-{i}.rs", "long-name-".repeat(20))).collect();
    for name in &names {
        repo.write(name, &format!("// {name}\n").repeat(500));
    }
    repo.commit("init");
    let then = SystemTime::now() - Duration::from_secs(100);
    let touch = |path: &Path| fs::File::options().write(true).open(path).unwrap().set_modified(then).unwrap();
    for name in &names {
        touch(&repo.path().join(name));
    }
    repo.git(&["update-index", "-q", "--refresh"]);
    touch(&repo.path().join(".git/index"));
    // No copy is kept in the second the files were changed in.
    let second = || SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
    let changed = second();
    while second() == changed {
        std::thread::sleep(Duration::from_millis(20));
    }

    let real = std::env::split_paths(&std::env::var_os("PATH").unwrap()).map(|d| d.join("git")).find(|p| p.is_file()).unwrap();
    let bin = repo.base.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let log = repo.base.join("git.log");
    let shim = format!(
        "#!/bin/sh\n\
         case \"$GIT_INDEX_FILE $*\" in\n\
         /*update-index*) echo made >> '{log}'; [ \"$GIT_SHIM\" = slow ] && exec sleep 60; [ \"$GIT_SHIM\" = old ] && exit 129; sleep 0.3 ;;\n\
         /*' diff '*) echo used >> '{log}'; [ \"$GIT_SHIM\" = gone ] && rm -f \"$GIT_INDEX_FILE\" ;;\n\
         ' '*' diff '*) [ \"$GIT_SHIM\" = heavy ] && sleep 2 ;;\n\
         esac\n\
         exec '{real}' \"$@\"\n",
        log = log.display(),
        real = real.display(),
    );
    write_executable(&bin.join("git"), &shim);
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());

    for session in SESSIONS {
        let start = json!({ "session_id": session, "cwd": repo.path(), "hook_event_name": "SessionStart", "source": "startup" });
        assert_eq!(repo.hook("SessionStart", &[], &start).code, 0);
    }
    repo.write("src/edited.rs", "fn a() {}\n");
    Fresh { repo, path, log }
}

impl Fresh {
    /// Runs one hook; true when it held the agent back.
    fn held(&self, event: &str, shim: &str, rest: Value) -> bool {
        // The `sleep` of 60 s outlasts every hook: no need to wait long for it.
        let scale = match shim {
            "slow" => "4",
            "heavy" => "8",
            _ => "20",
        };
        let mut payload = json!({ "session_id": SESSIONS[0], "cwd": self.repo.path(), "hook_event_name": event });
        payload.as_object_mut().unwrap().extend(rest.as_object().unwrap().clone());
        let out = self.repo.hook_raw(event, &[], &payload.to_string(), &[("PATH", Some(&self.path)), ("GIT_SHIM", Some(shim)), ("RATCHET_DEADLINE_SCALE", Some(scale))]);
        out.code == 2 || out.stdout.contains("\"deny\"") || out.stdout.contains("\"block\"")
    }

    fn push(&self, id: usize) -> bool {
        self.push_with(id, "")
    }

    fn push_with(&self, id: usize, shim: &str) -> bool {
        self.held("PreToolUse", shim, json!({ "tool_name": "Bash", "tool_use_id": format!("t{id}"), "tool_input": { "command": "git push" } }))
    }

    fn stop(&self) -> bool {
        self.stop_in(SESSIONS[0])
    }

    fn stop_in(&self, session: &str) -> bool {
        self.held("Stop", "", json!({ "session_id": session, "stop_hook_active": false }))
    }

    fn tested(&self, shim: &str) {
        let run = json!({
            "tool_name": "Bash", "tool_use_id": "test", "tool_input": { "command": "cargo test" },
            "tool_response": { "stdout": "", "stderr": "", "interrupted": false },
        });
        assert!(!self.held("PostToolUse", shim, run));
    }

    /// How often a copy was made and used since the last question.
    fn copies(&self) -> (usize, usize) {
        let log = fs::read_to_string(&self.log).unwrap_or_default();
        let _ = fs::remove_file(&self.log);
        let count = |what: &str| log.lines().filter(|line| *line == what).count();
        (count("made"), count("used"))
    }
}

#[test]
fn stop_a_gate_and_a_test_run_use_one_copy_of_the_index() {
    let fresh = fresh("one");
    assert!(fresh.push(0));
    assert_eq!(fresh.copies(), (1, 0), "made after the diff, for the next call");
    assert!(fresh.stop());
    assert_eq!(fresh.copies(), (0, 1));
    fresh.tested("");
    assert_eq!(fresh.copies(), (0, 1));
    assert!(!fresh.push(1) && !fresh.stop());
    fresh.repo.write("src/edited.rs", "fn b() {}\n");
    assert!(fresh.push(2) && fresh.stop());

    // Each of the three makes it as well.
    let copy = |repo: &TestRepo| {
        let state = fs::read_dir(&repo.state).unwrap().next().unwrap().unwrap().path();
        fs::read_dir(state).unwrap().map(|e| e.unwrap().path()).find(|p| p.file_name().unwrap().to_str().unwrap().starts_with("git-index-")).unwrap()
    };
    fs::remove_file(copy(&fresh.repo)).unwrap();
    fresh.copies();
    fresh.stop();
    assert_eq!(fresh.copies(), (1, 0));
    fs::remove_file(copy(&fresh.repo)).unwrap();
    fresh.tested("");
    assert_eq!(fresh.copies(), (1, 0));
}

#[test]
fn hooks_side_by_side_make_one_copy_and_all_answer() {
    let fresh = fresh("many");
    let held = std::thread::scope(|scope| {
        let calls: Vec<_> = (0..8)
            .map(|i| {
                let fresh = &fresh;
                scope.spawn(move || if i % 2 == 0 { fresh.push(i) } else { fresh.stop_in(SESSIONS[i / 2]) })
            })
            .collect();
        calls.into_iter().map(|call| call.join().unwrap()).filter(|held| *held).count()
    });
    assert_eq!(held, 8);
    assert_eq!(fresh.copies().0, 1, "one made it, and it stayed");
    assert!(fresh.push(8));
    assert_eq!(fresh.copies(), (0, 1));
}

/// To git a copy that is gone is an empty index. A test run recorded for the
/// changes it then reports would not count for the ones there are.
#[test]
fn a_copy_that_goes_away_does_not_change_what_is_recorded() {
    let fresh = fresh("gone");
    assert!(fresh.push(0));
    fresh.copies();
    fresh.tested("gone");
    assert_eq!(fresh.copies(), (0, 1));
    assert!(!fresh.push(1) && !fresh.stop());
}

/// The call that makes the copy has its answer first. Where the copy takes too
/// long, or `git` does not know how to write it, the next calls do not all try
/// again.
#[test]
fn a_copy_that_is_not_made_costs_no_answer() {
    for shim in ["slow", "old"] {
        let fresh = fresh(shim);
        assert!(fresh.push_with(0, shim), "{shim}");
        assert_eq!(fresh.copies(), (1, 0), "{shim}");
        assert!(fresh.push(1) && fresh.stop(), "{shim}");
        assert_eq!(fresh.copies(), (0, 0), "{shim}");
    }
}

/// Where the diff alone takes a good part of the time, there is none to spare
/// for a copy: 2 s of the 4.8 s `git` has here.
#[test]
fn a_copy_that_would_not_fit_is_not_begun() {
    let fresh = fresh("heavy");
    assert!(fresh.push_with(0, "heavy"));
    assert_eq!(fresh.copies(), (0, 0));
}
