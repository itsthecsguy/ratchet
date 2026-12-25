//! Fixes of 0.7.1 in `ratchet lint`: warnings that were not true, a crash,
//! and `--fix` writing into the wrong file.

use crate::common::{ScratchDir, TestRepo};

fn messages(repo: &TestRepo, code: &str) -> Vec<String> {
    repo.found(code, &[]).into_iter().map(|(at, _)| at).collect()
}

/// The W106 messages for `sentence` in CLAUDE.md of a pnpm repository.
fn w106(sentence: &str) -> Vec<String> {
    let repo = TestRepo::new("v071-lint", "stance");
    repo.write("pnpm-lock.yaml", "");
    repo.write("CLAUDE.md", &format!("# Project\n\n{sentence}\n"));
    messages(&repo, "W106")
}

#[test]
fn a_ban_with_an_insertion_is_not_a_preference() {
    for ban in [
        "Never, under any circumstances, use npm.",
        "Do not, ever, use npm.",
        "Do not ever, under any circumstances, use npm.",
        "Don\u{2019}t, please, use npm.",
        "Never (really) use npm.",
        "Never \u{2014} not even once \u{2014} use npm.",
        "Under no circumstances, use npm.",
        "Don\u{2019}t always use npm.",
    ] {
        assert_eq!(w106(ban), Vec::<String>::new(), "{ban}");
    }
    for preference in ["Use npm.", "Don't guess, use npm.", "Never mind the lockfile; always use npm.", "Don't use pnpm, use npm."] {
        assert_eq!(w106(preference).len(), 1, "{preference}");
    }
}

#[test]
fn a_preference_for_one_place_is_not_one_for_the_repository() {
    for scoped in [
        "When working in `legacy/`, use yarn.",
        "For the docs site, use yarn.",
        "In `docs/`, use npm.",
        "In CI, use npm.",
        "Only for the legacy app: use yarn.",
        "Use pnpm, but for the docs site, use yarn.",
        "Use pnpm; in `docs/`, use npm.",
        "- **For the docs site**, use yarn.",
        "- `apps/web`: use npm.",
        "Use npm in `docs/`.",
    ] {
        assert_eq!(w106(scoped), Vec::<String>::new(), "{scoped}");
    }
    for general in [
        "In this repository, use npm.",
        "For all packages, use npm.",
        "For package management, use npm.",
        "When installing dependencies, use npm.",
        "Package manager: use npm.",
        "As a rule, use npm.",
        "Use npm in all packages.",
    ] {
        assert_eq!(w106(general).len(), 1, "{general}");
    }
}

#[test]
fn a_ban_is_read_with_a_typographic_apostrophe_and_only_where_it_holds() {
    let w106 = |ban: &str| {
        let repo = TestRepo::new("v071-lint", "ban");
        repo.write("AGENTS.md", &format!("{ban}\n"));
        repo.write("CLAUDE.md", "Use npm.\n");
        messages(&repo, "W106")
    };
    for ban in ["Don't use npm.", "Don\u{2019}t use npm.", "You mustn\u{2019}t run npm.", "Shouldn\u{2019}t use `npm`."] {
        let found = w106(ban);
        assert!(found.len() == 1 && found[0].contains("`AGENTS.md` forbids `npm`"), "{ban}: {found:?}");
    }
    assert_eq!(w106("In `docs/`, don't use npm."), Vec::<String>::new());
}

/// `ratchet lint` and `ratchet lint .` lint the same skills and rule files,
/// whichever harness they are for.
#[test]
fn a_named_directory_is_walked_as_deep_as_discovery_goes() {
    let repo = TestRepo::new("v071-lint", "depth");
    let deep = "1/2/3/4/5/6";
    let files = [
        format!(".claude/rules/{deep}/ts.md"),
        format!(".claude/skills/{deep}/SKILL.md"),
        format!(".codex/skills/{deep}/SKILL.md"),
        format!(".foo/skills/{deep}/SKILL.md"),
        format!("apps/web/.claude/skills/{deep}/SKILL.md"),
        format!("skills/{deep}/SKILL.md"),
    ];
    for file in &files {
        repo.write(file, "Never do this.\n");
        repo.write(&file.replace("/6/", "/6/7/"), "Never do this.\n");
    }
    let linted = |args: &[&str]| {
        let mut found: Vec<String> = repo.found("W102", args).into_iter().map(|(at, _)| at.split(':').next().unwrap().to_owned()).collect();
        found.dedup();
        found
    };
    assert_eq!(linted(&[]), files);
    let walked = linted(&["."]);
    for file in &files {
        assert!(walked.contains(file), "{file}: {walked:?}");
    }
    assert_eq!(linted(&[".claude"]), &files[..2]);
}

#[test]
fn fix_writes_the_file_it_reports_from_a_subdirectory() {
    let repo = TestRepo::new("v071-lint", "fix");
    let (root, web) = ("# Root\n\nNever use npm; use pnpm.\n", "# Web\n\nNever push to main.\n");
    repo.write("pnpm-lock.yaml", "");
    repo.write("AGENTS.md", root);
    repo.write("packages/web/AGENTS.md", web);
    let dir = repo.dir.join("packages/web");
    let named = repo.dir.join("AGENTS.md");

    let out = repo.run_in(&dir, &["lint", "--fix", "--rules", named.to_str().unwrap()]);
    assert!(out.stdout.contains("AGENTS.md:3: inserted rule `pnpm-only`"), "{}", out.combined());
    assert!(repo.read("AGENTS.md").contains("id: pnpm-only"), "{}", repo.read("AGENTS.md"));
    assert_eq!(repo.read("packages/web/AGENTS.md"), web);

    // Both files in one run, each with its own block.
    repo.write("AGENTS.md", root);
    repo.run_in(&dir, &["lint", "--fix", "--rules"]);
    let (root, web) = (repo.read("AGENTS.md"), repo.read("packages/web/AGENTS.md"));
    assert!(root.contains("id: pnpm-only") && !root.contains("id: no-push"), "{root}");
    assert!(web.contains("id: no-push-to-main") && !web.contains("id: pnpm"), "{web}");

    // And the fixes that need no `--rules`.
    repo.write("docs/guide.md", "x\n");
    repo.write("AGENTS.md", "Read `docs/Guide.md`.\n");
    let out = repo.run_in(&dir, &["lint", "--fix"]);
    assert!(out.stdout.contains("`docs/Guide.md` -> `docs/guide.md`"), "{}", out.combined());
    assert_eq!(repo.read("AGENTS.md"), "Read `docs/guide.md`.\n");
}

/// Outside the repository, and outside any, a file is named as it was given.
#[test]
fn fix_finds_a_file_that_is_not_of_the_repository_around_it() {
    let repo = TestRepo::new("v071-lint", "fix-outside");
    repo.write("docs/guide.md", "x\n");
    repo.write("AGENTS.md", "Read `docs/Guide.md`.\n");
    repo.run_in(&repo.base, &["lint", "--fix", "repo/AGENTS.md"]);
    assert_eq!(repo.read("AGENTS.md"), "Read `docs/guide.md`.\n");

    let plain = ScratchDir::new("v071-lint", "fix-plain");
    plain.write("AGENTS.md", "# A\n\nNever push to main.\n");
    let out = repo.run_in(&plain.path, &["lint", "--fix", "--rules", "AGENTS.md"]);
    let text = std::fs::read_to_string(plain.path.join("AGENTS.md")).unwrap();
    assert!(text.contains("```rule"), "{text}\n{}", out.combined());
}
