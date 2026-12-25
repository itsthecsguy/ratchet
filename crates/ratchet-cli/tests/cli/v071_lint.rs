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
        "Use npm In `docs/`.",
        "Use pnpm, or for the docs site, use npm, and use npm.",
        "In this case, use npm.",
        "For other packages, use npm.",
        "For everything else, use npm.",
        "In `scripts/`, use npm.",
        "In scripts/, use npm.",
    ] {
        assert_eq!(w106(scoped), Vec::<String>::new(), "{scoped}");
    }
    for general in [
        "In `docs/`, use pnpm; use npm.",
        "In this repository, use npm.",
        "For all packages, use npm.",
        "For package management, use npm.",
        "When installing dependencies, use npm.",
        "Package manager: use npm.",
        "As a rule, use npm.",
        "Use npm in all packages.",
        "In all cases, use npm.",
        "In any case, use npm.",
        "On all platforms, use npm.",
        "From the repository root, use npm.",
        "In short, use npm.",
        "In other words, use npm.",
        "For performance, use npm.",
        "For anything new, use npm.",
        "For Node.js dependencies, use npm.",
        "For JavaScript/TypeScript packages, use npm.",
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
    assert_eq!(w106("Under any circumstances, never use npm.").len(), 1);
    assert_eq!(w106("In `docs/`, don't use npm."), Vec::<String>::new());
}

/// The clauses before a tool are read once, not once for each tool: a line
/// that names thousands is still read.
#[test]
fn a_line_with_thousands_of_tools_keeps_its_first_words() {
    let many = "use npm, ".repeat(3000);
    assert_eq!(w106(&format!("In `docs/`, {many}")), Vec::<String>::new());
    assert_eq!(w106(&format!("In `docs/`, {many}see above; use npm.")).len(), 1);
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

/// The deepest directory discovery looks into is one the walk of `.` looks
/// into, and what it does not read is not walked further than before.
#[test]
fn a_walk_goes_below_its_general_limit_only_where_discovery_does() {
    let repo = TestRepo::new("v071-lint", "depth-nested");
    let read = ["a/b/c/d/e/f/.agents/rules/x/r.md", "a/b/c/d/e/f/.claude/skills/x/1/2/3/4/5/SKILL.md"];
    let not_read = [
        "a/b/c/d/e/f/.claude/other/x/SKILL.md",
        "a/b/c/d/e/f/.codex/skills/x/SKILL.md",
        "a/b/c/d/e/f/.foo/skills/x/SKILL.md",
        "a/b/c/d/e/f/g/.claude/skills/x/SKILL.md",
        "a/b/c/.foo/skills/1/2/3/SKILL.md",
    ];
    // Not read by discovery, and within seven levels.
    let within = "a/b/c/.foo/skills/1/2/SKILL.md";
    for file in read.iter().chain(&not_read).chain([&within]) {
        repo.write(file, "Never do this.\n");
    }
    let linted = |args: &[&str]| -> Vec<String> {
        repo.found("W102", args).into_iter().map(|(at, _)| at.split(':').next().unwrap().to_owned()).collect()
    };
    assert_eq!(linted(&[]), read);
    assert_eq!(linted(&["."]), [within, read[0], read[1]]);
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

/// A SKILL.md whose frontmatter has these lines after `name` and before
/// `description`.
fn e006(lines: &str) -> Vec<(String, String)> {
    let repo = TestRepo::new("v071-lint", "frontmatter");
    repo.write("skills/a/SKILL.md", &format!("---\nname: a\n{lines}description: b\n---\n\nText.\n"));
    repo.found("E006", &[])
}

#[test]
fn a_backslash_before_a_character_that_is_not_ascii_does_not_stop_lint() {
    let found = e006("menu: \"caf\\\u{e9} menu\"\n");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].0.starts_with("skills/a/SKILL.md:3:7: malformed") && found[0].0.contains("`\\\u{e9}`"), "{found:?}");
    for fine in ["menu: \"caf\u{e9} \\\\\u{e9}\"\n", "menu: 'caf\\\u{e9}'\n", "menu: \"\\d+ \\u00e9\"\n"] {
        assert_eq!(e006(fine), [], "{fine}");
    }

    let repo = TestRepo::new("v071-lint", "flow-escape");
    repo.write("src/\u{e9}.ts", "");
    repo.write(".claude/rules/g.md", "---\nglobs: [\"src/\\\u{e9}.ts\"]\n---\n\nText.\n");
    let out = repo.lint(&[]);
    assert_eq!(out.code, 0, "{}", out.combined());
}

#[test]
fn a_nested_value_may_go_on_below_its_line() {
    for valid in [
        "metadata:\n  note: \"first line\n    second line\"\n",
        "metadata:\n  note: 'first line\n\n    say: \"second line'\n  other: x\n",
        "metadata:\n  text: |\n    say: \"oops\n  other: x\n",
        "metadata:\n  deep:\n    text: >- # folded\n      - \"oops\n",
        "notes:\n  - \"first line\n    second line\"\n  - x\n",
        "notes:\n- \"first line\n  second line\"\n- x\n",
        "notes:\n  - |\n    say: \"oops\n",
        "notes:\n  - text: |\n      say: \"oops\n    other: x\n",
        // A quote in the middle of a plain value is text.
        "notes: text\n  - \"it\n  - - \"it\n",
        "metadata:\n  text: some\n    - - \"it\n",
        "notes:\n  - some\n    - - 'it\n",
    ] {
        assert_eq!(e006(valid), [], "{valid}");
    }
    for (broken, at) in [
        ("metadata:\n  note: \"oops\n", "4:9"),
        ("metadata:\n  note: \"oops\n  other: \"x\"\n", "4:9"),
        ("notes:\n  - \"oops\n  - x\n", "4:5"),
        ("notes:\n- \"oops\n", "4:3"),
        // The block ends at the next key of the same mapping.
        ("metadata:\n  text: |\n    fine\n  note: \"oops\n", "6:9"),
        ("notes:\n  - text: |\n      fine\n    note: \"oops\n", "6:11"),
    ] {
        let found = e006(broken);
        assert_eq!(found.len(), 1, "{broken}: {found:?}");
        assert!(found[0].0.starts_with(&format!("skills/a/SKILL.md:{at}: malformed YAML frontmatter: unclosed")), "{broken}: {found:?}");
    }
}

#[test]
fn a_key_lint_does_not_take_is_not_called_malformed() {
    for (line, key) in [("allowed tools: x\n", "allowed tools"), ("$schema: y\n", "$schema"), ("prix_\u{e9}:\n", "prix_\u{e9}")] {
        let found = e006(line);
        assert_eq!(found.len(), 1, "{line}: {found:?}");
        assert!(found[0].0.ends_with(&format!(":3:1: unsupported frontmatter key: `{key}`")), "{found:?}");
        assert!(found[0].1.contains("`allowed-tools`"), "{found:?}");
    }
    for line in ["just words\n", "@at: x\n", "- : x\n"] {
        let found = e006(line);
        assert!(found.len() == 1 && !found[0].0.contains("unsupported"), "{line}: {found:?}");
    }
}

/// A repository with one frontmatter glob and one `after:` of a finish rule,
/// both `glob`, and these files; the W108 of each.
fn w108(glob: &str, files: &[&str]) -> usize {
    let repo = TestRepo::new("v071-lint", "globs");
    repo.write("src/lib.rs", "");
    for file in files {
        repo.write(file, "");
    }
    repo.write(".claude/rules/g.md", &format!("---\npaths: '{glob}'\n---\n\nText.\n"));
    repo.write("AGENTS.md", &format!("# A\n\n## r1\n\n```rule\nwhen: finish\nrequire: cargo test\nafter: {glob}\n```\n"));
    let found = messages(&repo, "W108");
    assert!(found.len() != 1, "the two differ: {found:?}");
    assert_eq!(messages(&repo, "E001"), Vec::<String>::new(), "{glob}");
    found.len() / 2
}

#[test]
fn a_glob_into_a_directory_the_index_skips_is_not_called_dead() {
    let files = ["packages/web/dist/app.js", "src/build/plan.ts"];
    for glob in ["packages/web/dist/**", "**/dist/**", "src/build/**", "src/{build,gen}/**", "packages/*/dist/*.js", "dist/**"] {
        assert_eq!(w108(glob, &files), 0, "{glob}");
    }
    // A file of such a name is in the index, and a directory that is not
    // there holds none.
    for glob in ["src/gen/**", "src/dist", "packages/gone/dist/**"] {
        assert_eq!(w108(glob, &files), 1, "{glob}");
    }
}

#[test]
#[cfg(unix)]
fn a_glob_with_escapes_or_classes_is_read_as_the_rules_read_it() {
    let files = ["app/[id]/page.tsx", "app/ab.ts"];
    for glob in ["app/\\[id\\]/**", "app/[[:alpha:]]b.ts", "app/\\[*\\]/*.tsx", "**/\\[id\\]/{page,layout}.tsx"] {
        assert_eq!(w108(glob, &files), 0, "{glob}");
    }
    for glob in ["app/\\[slug\\]/**", "app/[[:digit:]]b.ts"] {
        assert_eq!(w108(glob, &files), 1, "{glob}");
    }
}

#[test]
fn every_alternative_of_a_glob_counts() {
    let ext = |from: usize, to: usize| (from..=to).map(|n| format!("e{n}")).collect::<Vec<_>>().join(",");
    for to in [31, 32, 33, 40] {
        let glob = format!("src/*.{{{}}}", ext(1, to));
        assert_eq!(w108(&glob, &[&format!("src/a.e{to}")]), 0, "{glob}");
        assert_eq!(w108(&glob, &["src/a.e41"]), 1, "{glob}");
    }
}

#[test]
fn what_is_always_loaded_does_not_depend_on_where_lint_runs() {
    let repo = TestRepo::new("v071-lint", "always");
    let same = "Name every new module after the thing it owns, keep its tests beside it, and say in one line why it is there.\n";
    repo.write("CLAUDE.md", "Hello.\n");
    repo.write(".cursor/rules/a.mdc", same);
    repo.write(".windsurf/rules/a.md", same);
    let inside = repo.lint(&["--json"]).json();
    assert_eq!(inside["diagnostics"].as_array().unwrap().len(), 0, "{inside}");
    let abs = repo.dir.to_str().unwrap();
    for arg in ["repo", abs] {
        let outside = repo.run_in(&repo.base, &["lint", "--json", arg]).json();
        assert_eq!(outside, inside, "{arg}");
    }
    // A file that is always loaded still is, and so is the copy.
    repo.write("AGENTS.md", same);
    let found = repo.run_in(&repo.base, &["lint", "--json", "repo"]).json();
    let codes: Vec<&str> = found["diagnostics"].as_array().unwrap().iter().map(|d| d["code"].as_str().unwrap()).collect();
    assert_eq!(codes, repo.found("W107", &[]).iter().map(|_| "W107").collect::<Vec<_>>());
    assert!(!codes.is_empty());
}

#[test]
fn a_path_rule_does_not_conflict_with_a_command() {
    let repo = TestRepo::new("v071-lint", "conflict");
    let run = |id: &str, body: &str| format!("## {id}\n\n```rule\n{body}```\n\n");
    let pem = run("no-pem", "when: read\ndeny: \"**/*.pem\"\nok: src/a.rs\nbad: certs/key.pem\nfix: openssl req -new\n");
    let cert = run(
        "x509",
        "when: run\ndeny: openssl s_client *\nfix: openssl x509 -in certs/ca.pem\nok: openssl x509 -in certs/ca.pem\nbad: openssl s_client -connect a\n",
    );
    let tool = run("no-tls", "when: tool\ndeny: \"*openssl*\"\nok: mcp__db__query\nbad: mcp__openssl__sign\n");
    let fin = run("verified", "when: finish\nrequire: openssl verify certs/ca.pem\nok: edit a -> run openssl verify certs/ca.pem -> stop\nbad: edit a -> stop\n");
    repo.write("AGENTS.md", &format!("# A\n\n{pem}{cert}{tool}{fin}"));
    assert_eq!(messages(&repo, "E005"), Vec::<String>::new());

    // What does conflict: a path with a path, a tool with a tool, and the
    // `fix:` of any rule with a rule for commands.
    let public = run("public", "when: read\ndeny: secrets/**\nok: certs/public.pem\nbad: secrets/a\n");
    let req = run("no-req", "when: run\ndeny: openssl req *\nok: openssl version\nbad: openssl req -new\n");
    let sign = run("sign", "when: tool\ndeny: mcp__pay__*\nok: mcp__openssl__sign\nbad: mcp__pay__out\nfix: openssl req -new\n");
    repo.write("AGENTS.md", &format!("# A\n\n{pem}{cert}{tool}{fin}{public}{sign}{req}"));
    let found = messages(&repo, "E005");
    let expected = [
        "`fix` command of `no-pem` is caught by `no-req`",
        "`ok` example of `public` is caught by `no-pem`",
        "`ok` example of `sign` is caught by `no-tls`",
        "`fix` command of `sign` is caught by `no-req`",
    ];
    assert_eq!(found.len(), expected.len(), "{found:?}");
    for (at, message) in found.iter().zip(expected) {
        assert!(at.contains(message), "{message}: {at}");
    }
}

#[test]
fn the_skill_name_lint_suggests_is_one_it_takes() {
    let repo = TestRepo::new("v071-lint", "name");
    let skill = |name: &str| repo.write("pkg/SKILL.md", &format!("---\nname: {name}\ndescription: b\n---\n\nText.\n"));
    let letters = "a".repeat(63);
    skill(&format!("{letters} bcd"));
    let found = repo.found("W109", &["."]);
    assert!(found.len() == 1 && found[0].1.ends_with(&format!("`{letters}`")), "{found:?}");
    skill(&letters);
    assert_eq!(repo.found("W109", &["."]), []);
}

/// The hint names what the parser takes, by the parser's own account of it.
#[test]
fn the_hint_of_a_rule_block_names_every_key_and_every_when() {
    let repo = TestRepo::new("v071-lint", "keys");
    let listed = |message: &str| -> Vec<String> {
        let list = message.split("(valid: ").nth(1).unwrap().trim_end_matches(')');
        list.split(", ").map(str::to_owned).collect()
    };
    repo.write("AGENTS.md", "# A\n\n```rule\nwhen: nope\nnot_a_key_of_any_rule: x\n```\n");
    let found = repo.found("E001", &[]);
    let (when, hint) = found.iter().find(|(at, _)| at.contains("unknown `when` value")).unwrap();
    let (keys, _) = found.iter().find(|(at, _)| at.contains("unknown key")).unwrap();

    let (rule, scenario) = hint.strip_prefix("valid rule keys: ").unwrap().split_once(" (scenario: ").unwrap();
    let values = listed(when).join("|");
    assert!(rule.contains(&format!("when ({values})")), "{hint}");
    let named: Vec<&str> = rule.split(", ").map(|key| key.split(" (").next().unwrap()).collect();
    assert_eq!(named, listed(keys));

    repo.write("AGENTS.md", "# A\n\n```scenario\nnot_a_key_of_any_rule: x\n```\n");
    let found = messages(&repo, "E001");
    let keys = found.iter().find(|at| at.contains("unknown key")).unwrap();
    assert_eq!(scenario.trim_end_matches(')').split(", ").collect::<Vec<_>>(), listed(keys));
}
