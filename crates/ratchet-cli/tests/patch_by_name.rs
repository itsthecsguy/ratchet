//! `check --ci` and `check --staged` ask git for the patch of the files a line
//! rule reads, by name.

mod common;

use common::{Out, TestRepo};

/// With this variable git takes the names `check` asks for as they are,
/// prefix and all, prints nothing for them and exits 0.
#[test]
fn a_file_git_leaves_out_of_the_patch_is_not_a_clean_one() {
    let repo = TestRepo::new("patch", "literal-pathspecs");
    repo.write("AGENTS.md", "# no-todo\n\n```rule\nwhen: commit\nlevel: enforce\nin: src/**\npattern: TODO\nok: done\nbad: TODO\n```\n");
    repo.write("src/a.ts", "a\n");
    repo.write("app.lock", "1\n");
    repo.commit("init");
    repo.write("src/a.ts", "a // TODO\n");
    repo.write("app.lock", "2\n");
    repo.git(&["add", "-A"]);
    let check = |args: &[&str]| {
        let run = |set: bool| {
            let mut cmd = repo.cmd(args);
            if set {
                cmd.env("GIT_LITERAL_PATHSPECS", "1");
            }
            let out = Out::from_output(cmd.output().unwrap());
            (out.code, out.stdout)
        };
        let plain = run(false);
        assert!(plain.0 == 1 && plain.1.contains("src/a.ts:1"), "{plain:?}");
        assert_eq!(run(true), plain);
    };
    check(&["check", "--staged"]);
    repo.commit("topic");
    check(&["check", "--ci", "--base", "HEAD~1"]);
}
