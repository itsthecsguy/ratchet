//! The untracked files of a repository with a build's output beside its
//! sources, in one large enough for ratchet to look for them itself.
#![cfg(unix)]

use crate::common::{Out, TestRepo};

#[test]
fn ignored_files_are_not_compared_with_the_index() {
    let repo = TestRepo::new("ignored", "beside");
    // The way for large repositories is off where git ignores case (macOS).
    repo.git(&["config", "core.ignorecase", "false"]);
    repo.write("AGENTS.md", "# no-todo\n\n```rule\nwhen: commit\nlevel: enforce\npattern: TODO\nok: done\nbad: TODO\n```\n");
    repo.write(".gitignore", "*.o\ndist/\n");
    for i in 0..900 {
        repo.write(&format!("src/part{}/file{i}.c", i % 30), "int a;\n");
    }
    repo.commit("init");
    assert!(std::fs::metadata(repo.dir.join(".git/index")).unwrap().len() > 64 * 1024);
    for i in 0..30 {
        repo.write(&format!("src/part{i}/file{i}.o"), "TODO\n");
        repo.write(&format!("src/part{i}/dist/file{i}.js"), "TODO\n");
    }
    repo.write("src/part7/new.c", "TODO\n");

    let trace = repo.base.join("trace");
    let out = Out::from_output(repo.cmd(&["check"]).env("GIT_TRACE", &trace).output().unwrap());
    assert!(out.code == 1 && out.stdout.contains("src/part7/new.c:1") && out.stdout.contains("1 file changed"), "{}", out.combined());
    // Without `--no-index` git holds each of the 61 paths against all 902
    // files of the index: seconds where there are thousands of both.
    let trace = std::fs::read_to_string(&trace).unwrap();
    let asked: Vec<&str> = trace.lines().filter(|l| l.contains("built-in: git check-ignore")).collect();
    assert!(asked.len() == 1 && asked[0].contains("--no-index"), "{asked:?}");
}
