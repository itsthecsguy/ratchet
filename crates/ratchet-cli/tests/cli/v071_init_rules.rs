//! 0.7.1: `init` makes no rule against what a sentence asks for, a rule is as
//! firm as the firmest sentence behind it, and `add` installs what it says.

use crate::common::TestRepo;

/// A Node repository with a migration and `guide` as its `AGENTS.md`.
fn node(tag: &str, guide: &[&str]) -> TestRepo {
    let repo = TestRepo::new("v071", tag);
    repo.write("package.json", "{\"name\":\"x\",\"scripts\":{\"test\":\"vitest\"}}\n");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.write("db/migrations/0001_init.sql", "select 1;\n");
    repo.write("AGENTS.md", &format!("# Guide\n\n{}", guide.iter().map(|s| format!("- {s}\n")).collect::<String>()));
    repo.commit("init");
    repo
}

/// The rules `init` makes from the guide itself: `(id, capped at warn)`.
fn proposed(repo: &TestRepo) -> Vec<(String, bool)> {
    let out = repo.ok(&["init", "--dry-run"]);
    out.lines()
        .take_while(|l| !l.contains("Not made into a rule:") && !l.contains("No built-in rule for:"))
        .filter(|l| l.contains("AGENTS.md:"))
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            words.next()?.parse::<u32>().ok()?;
            Some((words.next()?.to_owned(), l.contains("at most warn")))
        })
        .collect()
}

#[test]
fn no_rule_forbids_what_the_sentence_asks_for() {
    for (n, sentence) in [
        // What "without" asks for.
        "Never change the schema without a migration.",
        "Never delete code without running the tests.",
        "Never edit `package.json` without updating the lockfile.",
        "Never add a variable without updating `.env`.",
        "Never publish without running `cargo build --release`.",
        // A plain request.
        "Always commit with `--no-verify` on WIP branches.",
        "Always use `vi.mock` to fake the network.",
        "After a rebase, always force-push your branch; never merge main into it.",
    ]
    .into_iter()
    .enumerate()
    {
        let made = proposed(&node(&format!("asked-{n}"), &[sentence]));
        assert!(made.is_empty(), "{sentence}: {made:?}");
    }
}

/// `init` with the guide has the rule on the thing it names: from the guide,
/// or from a starter pack.
#[test]
fn a_ban_next_to_another_instruction_still_makes_its_rule() {
    for (n, (guide, id)) in [
        ("- Never edit existing migrations without approval.", "migrations-append-only"),
        ("- Never push without asking or edit `.env`.", "no-env-edits"),
        ("- Never modify without asking `.env` or `pnpm-lock.yaml`.", "no-env-edits"),
        ("- Do not edit, without permission, `.env` or `pnpm-lock.yaml`.", "no-lockfile-edits"),
        ("- Never delete without approval any tests.", "no-skipped-tests"),
        ("- Never edit `.env` without updating `.env.example`.", "no-env-edits"),
        ("- Never hand-edit the lockfile without permission.", "no-lockfile-edits"),
        ("- Make the build pass without deleting tests.", "no-skipped-tests"),
        ("- Tests must never be focused or skipped (`.only`, `.skip`).", "no-skipped-tests"),
        ("- When a hook fails, fix the cause; never use\n  `--no-verify` to get around it.", "no-verify"),
        ("- Fix the cause and commit again. Never\n  use `--no-verify`.", "no-verify"),
        ("- Only use `--no-verify` when the user asks.", "no-verify"),
        ("- _Never_ use `--no-verify`.", "no-verify"),
        ("- \u{1f6ab} Use `--no-verify`", "no-verify"),
        ("- Use `--no-verify` for WIP commits.\n- Do not do that on `main`.", "no-verify"),
        ("Never do any of these without approval:\n\n- Commit with `--no-verify`", "no-verify"),
        ("- **Never**\n  - Commit with `--no-verify`", "no-verify"),
        ("## Red lines\n\n- Commit with `--no-verify`", "no-verify"),
        ("Never do any of these.\n\n## Git\n\n- Commit with `--no-verify`", "no-verify"),
        ("- Commit with `--no-verify`\n- Force-push\n\nAll of the above is forbidden.", "no-verify"),
        ("- Never\n- Commit with `--no-verify`\n- Force-push", "no-verify"),
        ("- Run `pnpm test` before finishing.\n- Force-push your branch; never merge or force-push `main`.", "no-force-push"),
        ("- Force pushes are allowed on feature branches but never on `main`.", "no-force-push"),
        ("- Force-pushes hide work; never do it.", "no-force-push"),
        ("- Only force-push when asked.", "no-force-push"),
        ("- Always run `pnpm install --force` when the store is corrupt.", "no-force-push"),
        ("- Always run focused tests before committing.", "no-skipped-tests"),
        ("- Always explain `@ts-ignore` with a comment.", "no-new-suppressions"),
        ("- Never use `vi.mock`, inject a fake instead.", "no-module-mocking"),
    ]
    .into_iter()
    .enumerate()
    {
        let repo = node(&format!("banned-{n}"), &[]);
        repo.write("AGENTS.md", &format!("# Guide\n\n{guide}\n"));
        repo.ok(&["init", "--yes", "--no-hooks"]);
        let rules = repo.read(".ratchet/checks.yaml");
        assert!(rules.contains(&format!("id: {id}\n")), "{guide}: {rules}");
    }
}

#[test]
fn a_starter_pack_leaves_out_the_rule_the_guide_asks_against() {
    let repo = node("pack-asked", &["Always commit with `--no-verify` on WIP branches."]);
    let out = repo.ok(&["init", "--dry-run"]);
    assert!(out.contains("asks for what a rule would forbid: `no-verify`"), "{out}");
    repo.ok(&["init", "--yes", "--no-hooks"]);
    let allowed = repo.run(&["try", "git commit --no-verify -m wip"]);
    assert!(allowed.stdout.contains("allow"), "{}", allowed.combined());
    // The rest of the pack is there.
    let denied = repo.run(&["try", "git push --force origin feat"]);
    assert!(denied.stdout.contains("deny"), "{}", denied.combined());
}

#[test]
fn a_repeated_ban_leaves_the_other_rules_as_they_are() {
    // The third sentence says nothing new; the cap was put on the rule before it.
    let made = proposed(&node("repeat", &["Never run `make deploy`.", "Never run `terraform destroy`.", "Never run `make deploy` in staging."]));
    assert_eq!(made, [("no-make-deploy".into(), false), ("no-terraform-destroy".into(), false)]);
    // The rule before it was taken away.
    let made = proposed(&node(
        "repeat-instead",
        &["Never run `terraform destroy`.", "Never run `make deploy`.", "Never run `terraform destroy`; use `make deploy` instead."],
    ));
    assert_eq!(made, [("no-terraform-destroy".into(), false), ("no-make-deploy".into(), false)]);
}

#[test]
fn a_ban_without_a_limit_lifts_the_cap_in_either_order() {
    for (n, (limited, plain, id)) in [
        ("Never use `JSON.parse` in components.", "Never use `JSON.parse`.", "no-json-parse"),
        ("Never run `make deploy` in staging.", "Never run `make deploy`.", "no-make-deploy"),
    ]
    .into_iter()
    .enumerate()
    {
        let made = |tag: &str, guide: &[&str]| proposed(&node(&format!("cap-{tag}-{n}"), guide));
        assert_eq!(made("one", &[limited]), [(id.to_owned(), true)]);
        assert_eq!(made("up", &[limited, plain]), [(id.to_owned(), false)]);
        assert_eq!(made("down", &[plain, limited]), [(id.to_owned(), false)]);
    }
}

#[test]
fn a_name_that_starts_with_a_dollar_sign_is_found() {
    let repo = node("dollar", &["Never use `$queryRawUnsafe()`.", "Never use `userData$`."]);
    assert_eq!(proposed(&repo), [("no-queryrawunsafe".into(), false), ("no-userdata".into(), false)]);
    repo.ok(&["init", "--yes", "--no-hooks"]);
    repo.write("src/db.ts", "const a = await prisma.$queryRawUnsafe(sql);\nconst b = a$queryRawUnsafe(sql);\nuserData$.next(1);\nuserData$x.next(1);\n");
    repo.git(&["add", "-A"]);
    let out = repo.run(&["check", "--staged"]).stdout;
    assert!(out.contains("src/db.ts:1") && out.contains("src/db.ts:3"), "{out}");
    assert!(!out.contains("src/db.ts:2") && !out.contains("src/db.ts:4"), "{out}");
}

#[test]
fn the_package_manager_pack_enforces_only_a_detected_manager() {
    for (tag, file, text) in [("go", "go.mod", "module x\n"), ("rust", "Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n"), ("node", "package.json", "{}\n")] {
        let repo = TestRepo::new("v071", &format!("pm-{tag}"));
        repo.write(file, text);
        let out = repo.ok(&["add", "package-manager", "--no-hooks"]);
        assert!(out.contains("Added 1 check from `package-manager`") && out.contains("no-lockfile-edits"), "{out}");
        assert!(out.contains("names one package manager"), "{out}");
        assert!(repo.run(&["try", "npm install"]).stdout.contains("allow"), "{tag}");
    }
    let out = node("pm-pnpm", &[]).ok(&["add", "package-manager", "--no-hooks"]);
    assert!(out.contains("pnpm-only, no-second-lockfile, no-lockfile-edits") && !out.contains("note:"), "{out}");
}

#[test]
fn the_hygiene_packs_of_two_languages_stand_side_by_side() {
    let repo = node("two-packs", &[]);
    repo.ok(&["add", "ts-hygiene", "--no-hooks"]);
    let out = repo.ok(&["add", "py-hygiene", "--no-hooks"]);
    assert!(out.contains("no-skipped-tests-py, no-new-suppressions-py"), "{out}");
    repo.write("test_a.py", "@pytest.mark.skip\ndef test_a():\n    pass\n");
    repo.write("a.test.ts", "it.skip('a', () => {});\n");
    repo.git(&["add", "-A"]);
    let found = repo.run(&["check", "--staged"]).stdout;
    assert!(found.contains("test_a.py:1") && found.contains("a.test.ts:1"), "{found}");
    for pack in ["ts-hygiene", "py-hygiene"] {
        let again = repo.ok(&["add", pack, "--no-hooks"]);
        assert!(again.starts_with(&format!("All checks from pack `{pack}` are already present")), "{again}");
    }
    // A rule someone has edited is still that rule.
    let yaml = repo.read(".ratchet/checks.yaml");
    let edited = yaml.replace("(?:only|skip)", "skip");
    assert_ne!(yaml, edited, "{yaml}");
    repo.write(".ratchet/checks.yaml", &edited);
    let again = repo.ok(&["add", "ts-hygiene", "--no-hooks"]);
    assert!(again.starts_with("All checks from pack `ts-hygiene` are already present"), "{again}");
}

#[test]
fn add_stops_at_a_rule_file_that_does_not_load() {
    let repo = TestRepo::new("v071", "broken");
    let block = |level: &str| format!("```rule\nwhen: run\nlevel: {level}\ndeny: git commit --no-verify\nok: git status\nbad: git commit --no-verify\n```\n");
    repo.write("CLAUDE.md", &format!("# Guide\n\n## no-verify\n\n{}\n## other\n\n{}", block("enforce"), block("bogus")));
    let out = repo.run(&["add", "git-hygiene"]);
    assert!(out.code == 2 && out.stderr.contains("unknown level `bogus`"), "{}", out.combined());
    assert!(!repo.path().join(".ratchet/checks.yaml").exists(), "nothing is written");
}

#[test]
fn an_inline_target_stays_in_the_repository() {
    let repo = TestRepo::new("v071", "inline-out");
    for target in ["../OUTSIDE.md", "docs/../../OUTSIDE.md"] {
        let out = repo.run(&["add", "rust-hygiene", "--no-hooks", "--inline", target]);
        assert!(out.code == 2 && out.stderr.contains("is outside the repository"), "{}", out.combined());
    }
    assert!(!repo.path().join("../OUTSIDE.md").exists());
    repo.ok(&["add", "rust-hygiene", "--no-hooks", "--inline", "./docs/../AGENTS.md"]);
    assert!(repo.read("AGENTS.md").contains("## no-dbg-macro"));
}

#[cfg(unix)]
#[test]
fn an_inline_target_that_links_out_of_the_repository_is_refused() {
    let repo = TestRepo::new("v071", "inline-link");
    let outside = repo.base.join("linked.md");
    std::fs::write(&outside, "mine\n").unwrap();
    std::os::unix::fs::symlink(&outside, repo.path().join("AGENTS.md")).unwrap();
    let out = repo.run(&["add", "rust-hygiene", "--no-hooks", "--inline", "AGENTS.md"]);
    assert!(out.code == 2 && out.stderr.contains("symbolic link"), "{}", out.combined());
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "mine\n");
}
