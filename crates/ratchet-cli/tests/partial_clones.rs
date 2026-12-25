//! `check --ci` in a clone made with `--filter=blob:none`, with and without
//! a sparse checkout: what is missing is fetched together, not file by file,
//! and the report is that of a full clone.
#![cfg(unix)]

mod common;

use common::{git, Out, TestRepo};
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
