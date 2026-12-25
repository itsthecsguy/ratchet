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
        "Keep the lockfile in sync, never change `package.json` without updating it.",
        "Never add a variable without updating `.env`.",
        "Never publish without running `cargo build --release`.",
        "Never call the network without `vi.mock`.",
        // The negation is about something else.
        "Always commit with `--no-verify` on WIP branches.",
        "Do not wait for the hooks on WIP commits, use `--no-verify` instead.",
        "After a rebase, always force-push your branch; never merge main into it.",
        "Never merge main into your branch, always rebase and force-push.",
        "Never hardcode a key, write it to `.env` instead.",
        "Always use `vi.mock` to fake the network.",
        "Never use `any`; use `@ts-ignore` when the types are wrong.",
        "Never delete a flaky test, mark it with `it.skip` instead.",
        "Never edit anything but migrations.",
        "Never merge main into your branch: rebase and force-push.",
        "Never import the real client, `vi.mock` it.",
        "Never delete a flaky test, skip it instead.",
        "Don't let the hooks block you: `--no-verify` is fine.",
        "Don't worry about force-pushing your own branch.",
        // The verb that is forbidden acts on something else.
        "Do not edit the compose file, edit `.env` instead.",
        "Do not modify `config.ts`; settings belong in `.env`.",
        "Never change the port in code, only in `.env`.",
        "Never add a variable and forget to update `.env`.",
        "Never modify docker-compose.yml, all overrides go in `.env`.",
        "Do not edit package.json, all pins go in the lockfile.",
        "Never change tables by hand, use migrations.",
        "Never publish unless `cargo build --release` passes.",
        "Never bump a dependency unless you update the lockfile.",
    ]
    .into_iter()
    .enumerate()
    {
        let made = proposed(&node(&format!("asked-{n}"), &[sentence]));
        assert!(made.is_empty(), "{sentence}: {made:?}");
    }
}

#[test]
fn a_ban_next_to_another_instruction_still_makes_its_rule() {
    for (n, (sentence, id)) in [
        ("Never edit existing migrations without approval.", "migrations-append-only"),
        ("Always add a new migration, never edit existing migrations.", "migrations-append-only"),
        ("Never push without asking or edit `.env`.", "no-env-edits"),
        ("Never edit `.env`, update `.env.example` instead.", "no-env-edits"),
        ("Never hand-edit the lockfile without permission.", "no-lockfile-edits"),
        ("Make the build pass without deleting tests.", "no-skipped-tests"),
        ("Never use `--no-verify`, fix the hook failure instead.", "no-verify"),
        ("Always commit without `--no-verify`.", "no-verify"),
        ("Do not amend pushed commits, use `--no-verify`, or force push.", "no-verify"),
        ("`--no-verify` hides failures and must never be used.", "no-verify"),
        ("Do not amend pushed commits, use `--no-verify`, or force push.", "no-force-push"),
        ("Do not force push, always create a new commit.", "no-force-push"),
        ("Always push with `--force-with-lease` rather than `--force`.", "no-force-push"),
        ("Always force-push your own branch, never to main.", "no-force-push"),
        ("Never use `vi.mock`, inject a fake instead.", "no-module-mocking"),
        ("Agents must refrain from skipping hooks.", "no-verify"),
        ("Agents are forbidden from skipping hooks.", "no-verify"),
        ("`--no-verify`: don't.", "no-verify"),
        ("Do not run destructive git commands, e.g. `git push --force`, `git reset --hard`.", "no-force-push"),
        ("Always run the linter before pushing and never force-push.", "no-force-push"),
        ("Never commit, change, or delete `.env`.", "no-env-edits"),
        ("Never modify `compose.yml`, `.env`, or the CI config.", "no-env-edits"),
        ("Treat `.env` as read-only and never write to it.", "no-env-edits"),
        ("Never edit \u{201c}.env\u{201d} \u{2014} or change\u{2026}.env.", "no-env-edits"),
    ]
    .into_iter()
    .enumerate()
    {
        let made = proposed(&node(&format!("banned-{n}"), &[sentence]));
        assert!(made.iter().any(|(have, capped)| have == id && !capped), "{sentence}: {made:?}");
    }
}

#[test]
fn a_starter_pack_leaves_out_the_rule_the_guide_asks_against() {
    let repo = node("pack-asked", &["Always commit with `--no-verify` on WIP branches."]);
    repo.ok(&["init", "--yes", "--no-hooks"]);
    let allowed = repo.run(&["try", "git commit --no-verify -m wip"]);
    assert!(allowed.stdout.contains("allow"), "{}", allowed.combined());
    // The rest of the pack is there.
    let denied = repo.run(&["try", "git push --force origin feat"]);
    assert!(denied.stdout.contains("deny"), "{}", denied.combined());
}

#[test]
fn a_ban_over_a_list_is_on_every_item() {
    for (n, (sentence, want)) in [
        ("Never do any of these: skip hooks, force-push, rewrite history.", &["no-verify", "no-force-push"][..]),
        ("Never do the following: use `--no-verify`, force-push to main.", &["no-verify", "no-force-push"]),
        ("Never take shortcuts: skip hooks, add `.skip`, add `eslint-disable`.", &["no-verify", "no-skipped-tests", "no-new-suppressions"]),
        ("Never do any of the following: delete tests, use `.skip`, use `.only`.", &["no-skipped-tests"]),
        ("Never do any of these: edit `.env`, commit secrets.", &["no-env-edits"]),
        ("Never cheat, e.g. use `--no-verify`, add `.skip`, mock with `vi.mock`.", &["no-verify", "no-skipped-tests", "no-module-mocking"]),
        ("Forbidden commands: `git push --force`, `git commit --no-verify`.", &["no-verify", "no-force-push"]),
    ]
    .into_iter()
    .enumerate()
    {
        let made = proposed(&node(&format!("list-{n}"), &[sentence]));
        for id in want {
            assert!(made.iter().any(|(have, capped)| have == id && !capped), "{sentence}: {made:?}");
        }
    }
    // The items are bullets of their own.
    let lists = [
        "Never do any of the following:\n\n- Use `--no-verify`\n- Force-push to main\n- Mock with `vi.mock`\n\nNever run `terraform destroy`.\n",
        "## Never\n\n- Use `--no-verify`\n- Mock with `vi.mock`, or\n  something like it\n\n## Always\n\n- Never run `terraform destroy`.\n",
        "## Don\u{2019}ts\n\n1. Use `--no-verify`.\n2. Use `vi.mock`.\n\n## Deploy\n\nNever run `terraform destroy`.\n",
        "- Do NOT:\n  - Use `--no-verify`\n  - Use `vi.mock`\n- Never run `terraform destroy`.\n",
    ];
    for (n, list) in lists.into_iter().enumerate() {
        let repo = node(&format!("bullets-{n}"), &[]);
        repo.write("AGENTS.md", &format!("# Guide\n\n{list}"));
        let ids: Vec<String> = proposed(&repo).into_iter().map(|(id, _)| id).collect();
        for id in ["no-verify", "no-terraform-destroy"] {
            assert!(ids.iter().any(|have| have == id), "{list}: {ids:?}");
        }
        assert_eq!(ids.iter().any(|have| have == "no-module-mocking"), n > 1, "{list}: {ids:?}");
        repo.ok(&["init", "--yes", "--no-hooks"]);
        let out = repo.run(&["try", "git commit --no-verify -m x"]);
        assert!(out.stdout.contains("deny"), "{list}: {}", out.combined());
    }
    // An item that asks, and the list after the one of the ban.
    let repo = node("bullets-asked", &[]);
    repo.write("AGENTS.md", "- Never:\n  - Merge main into your branch.\n- Use `vi.mock` for the network.\n\n## Do's and don'ts\n\n- Use `--no-verify` on WIP commits.\n");
    assert!(proposed(&repo).is_empty(), "{:?}", proposed(&repo));
}

#[test]
fn a_force_push_allowed_on_some_branches_stays_banned_on_the_rest() {
    let repo = |tag: &str, sentence: &str| {
        let repo = node(tag, &[sentence]);
        repo.ok(&["init", "--yes", "--no-hooks"]);
        move |command: &str| repo.run(&["try", command]).stdout.contains("deny")
    };
    for (n, sentence) in [
        "Force-push only your own branches; never force-push main.",
        "Only force-push your own branch; never force-push `main`.",
        "You may force-push your own branch, but never `main`.",
        "You can force push feature branches but never force push main.",
        "You can force push feature branches but never main or master.",
    ]
    .into_iter()
    .enumerate()
    {
        let denies = repo(&format!("some-{n}"), sentence);
        assert!(denies("git push --force origin main") && !denies("git push --force origin my-feature"), "{sentence}");
        assert_eq!(denies("git push --force origin master"), sentence.contains("master"), "{sentence}");
    }
    for (n, sentence) in [
        "If you must force push, use `--force-with-lease`, never `--force`.",
        "When you have to force-push, use `--force-with-lease`; never use plain `--force`.",
        "Always use `--force-with-lease` to force-push, never `--force`.",
    ]
    .into_iter()
    .enumerate()
    {
        let denies = repo(&format!("lease-{n}"), sentence);
        assert!(denies("git push --force origin my-feature") && !denies("git push --force-with-lease origin my-feature"), "{sentence}");
    }
}

#[test]
fn a_starter_pack_keeps_a_rule_that_no_sentence_asks_against() {
    for (n, (sentence, command)) in [
        ("Always run `pnpm install --force` when the store is corrupt.", "git push --force origin main"),
        ("Always run `docker compose up --force-recreate`.", "git push --force origin main"),
        ("Always announce force-pushes in the channel.", "git push --force origin main"),
        ("Always skip rendering in React hooks when the data is stale.", "git commit --no-verify -m x"),
        ("Always disable analytics in the `useTracking` hook.", "git commit --no-verify -m x"),
    ]
    .into_iter()
    .enumerate()
    {
        let repo = node(&format!("pack-kept-{n}"), &[sentence]);
        repo.ok(&["init", "--yes", "--no-hooks"]);
        let out = repo.run(&["try", command]);
        assert!(out.stdout.contains("deny"), "{sentence}: {}", out.combined());
    }
    for (n, (sentence, id)) in [
        ("Always check for `.only` before pushing.", "no-skipped-tests"),
        ("Always explain `@ts-ignore` with a comment.", "no-new-suppressions"),
        ("You must clean up `jest.mock` after each test.", "no-module-mocking"),
    ]
    .into_iter()
    .enumerate()
    {
        let out = node(&format!("pack-line-{n}"), &[sentence]).ok(&["init", "--dry-run"]);
        assert!(out.contains(id), "{sentence}: {out}");
    }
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
