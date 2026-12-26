//! `ratchet lint --fix --rules` with many files: what it keeps and skips
//! when blocks conflict across files, and that trying a block asks git
//! nothing.

use crate::common::TestRepo;

fn skill(repo: &TestRepo, name: &str, claims: &str) {
    repo.write(
        &format!(".claude/skills/{name}/SKILL.md"),
        &format!("---\nname: {name}\ndescription: Cut a {name}.\n---\n\n# {name}\n\n## Rules\n\n{claims}"),
    );
}

/// Skill b has a block that conflicts with a new one of skill a, between two
/// that do not, and skill d one that conflicts with a rule that was there.
/// Exactly those two are left out, and each reason names the place the
/// blocks before it put the rule at.
#[test]
fn only_the_blocks_that_conflict_across_files_are_skipped() {
    let repo = TestRepo::new("fix-rules", "conflicts");
    skill(&repo, "a", "- Never commit with --no-verify.\n- Use pnpm, never npm or yarn.\n");
    skill(&repo, "b", "- Never run `pnpm publish`.\n- Use npm, never pnpm or yarn.\n- Never edit files in `gen/`.\n");
    skill(&repo, "c", "- Never run `npm publish`.\n");
    skill(&repo, "d", "- Never force-push.\n- Never run `cargo publish`.\n");
    // After a file that ends with a skipped block: what was tried there must
    // not count against this one.
    skill(&repo, "e", "- Never run `gem push`.\n");
    repo.write(
        "AGENTS.md",
        "# A\n\n## Yarn\n\nCareful.\n\n```rule\nid: no-yarn-publish\nwhen: run\ndeny: yarn publish\nok: cargo publish\nbad: yarn publish\n```\n",
    );
    let fixes = |args: &[&str]| -> serde_json::Value { repo.lint(args).json()["rule_fixes"].take() };

    let mut dry = fixes(&["--fix", "--rules", "--dry-run", "--json"]);
    let skipped: Vec<String> = dry["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| format!("{}:{} {}: {}", s["file"].as_str().unwrap(), s["line"], s["id"].as_str().unwrap(), s["reason"].as_str().unwrap()))
        .collect();
    assert_eq!(
        skipped,
        [
            ".claude/skills/b/SKILL.md:11 npm-only: error[E005]: `ok` example of `pnpm-only` is caught by `npm-only` (.claude/skills/b/SKILL.md:27): pnpm install",
            ".claude/skills/d/SKILL.md:11 no-cargo-publish: error[E005]: `ok` example of `no-yarn-publish` is caught by `no-cargo-publish` (.claude/skills/d/SKILL.md:27): cargo publish",
        ]
    );
    let details: Vec<&str> = dry["details"].as_array().unwrap().iter().map(|d| d.as_str().unwrap()).collect();
    assert_eq!(
        details,
        [
            ".claude/skills/a/SKILL.md:10: inserted rule `no-verify`",
            ".claude/skills/a/SKILL.md:11: inserted rule `pnpm-only`",
            ".claude/skills/b/SKILL.md:10: inserted rule `no-pnpm-publish`",
            ".claude/skills/b/SKILL.md:12: inserted rule `no-edit-gen`",
            ".claude/skills/c/SKILL.md:10: inserted rule `no-npm-publish`",
            ".claude/skills/d/SKILL.md:10: inserted rule `no-force-push`",
            ".claude/skills/e/SKILL.md:10: inserted rule `no-gem-push`",
        ]
    );

    // Written as announced, each file with its own blocks only.
    let written = fixes(&["--fix", "--rules", "--json"]);
    dry["dry_run"] = false.into();
    assert_eq!(written, dry);
    for (name, ids) in [
        ("a", &["no-verify", "pnpm-only"][..]),
        ("b", &["no-pnpm-publish", "no-edit-gen"]),
        ("c", &["no-npm-publish"]),
        ("d", &["no-force-push"]),
        ("e", &["no-gem-push"]),
    ] {
        let text = repo.read(&format!(".claude/skills/{name}/SKILL.md"));
        let found: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("id: ")).collect();
        assert_eq!(found, ids, "{text}");
    }
    assert_eq!(repo.found("E005", &[]), []);
}

/// The errors a block could bring all come from the text. Each file and each
/// block used to be tried with a whole lint, which asked git about every
/// path the guide names and the repository does not have.
#[cfg(unix)]
#[test]
fn trying_the_blocks_of_more_files_starts_no_more_git() {
    let path = std::env::var("PATH").unwrap_or_default();
    let real_git = std::env::split_paths(&path).map(|d| d.join("git")).find(|p| p.is_file()).expect("git on PATH");
    let calls = |guides: usize| -> usize {
        let repo = TestRepo::new("fix-rules", "git-calls");
        for i in 0..guides {
            repo.write(&format!("packages/p{i}/src/a.ts"), "");
            repo.write(
                &format!("packages/p{i}/AGENTS.md"),
                &format!("# P\n\nThe helpers are in `src/gone{i}.ts`.\n\n## Rules\n\n- Never run `tool{i} publish`.\n"),
            );
        }
        let (bin, log) = (repo.base.join("bin"), repo.base.join("git-calls"));
        std::fs::create_dir_all(&bin).unwrap();
        let shim = format!("#!/bin/sh\necho \"$*\" >> '{}'\nexec '{}' \"$@\"\n", log.display(), real_git.display());
        crate::common::write_executable(&bin.join("git"), &shim);
        let out = repo.cmd(&["lint", "--fix", "--rules"]).env("PATH", format!("{}:{path}", bin.display())).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(&format!("Inserted {guides} rule blocks across {guides} files:")), "{text}");
        std::fs::read_to_string(&log).unwrap().lines().count()
    };
    let few = calls(2);
    assert!(few > 0);
    assert_eq!(calls(9), few);
}
