//! 0.5.0: `ratchet show`, `ratchet completions`, the answer to a mistyped
//! rule id, and `lint --strict` that says why it fails.

use crate::common::TestRepo;

const AGENTS: &str = "\
# Guide

## pnpm-only

Use pnpm here, never npm.

```rule
when: run
level: enforce
deny: npm *
say: This repository uses pnpm.
fix: pnpm {{args}}
ok: pnpm install
bad: npm install
```

## no-env-writes

```rule
when: write
level: warn
deny: .env, .env.*
ok: src/a.ts
bad: .env
```

## tests-fresh

```rule
when: finish
level: warn
require: cargo test
after: src/**
ok: edit src/a.rs -> run cargo test -> stop
bad: edit src/a.rs -> stop
```
";

const CHECKS: &str = "\
ratchet: 1
checks:
  - id: no-console
    kind: artifact
    level: shadow
    from: { source: AGENTS.md, quote: \"Use pnpm here, never npm.\" }
    scope: { paths: [\"src/**\"], exclude: [\"src/gen/**\"] }
    message: no console.log
    check: { line: { pattern: 'console\\.log' } }
    tests: { invalid: ['console.log(1)'], valid: ['log(1)'] }
";

fn repo(tag: &str) -> TestRepo {
    let repo = TestRepo::new("v050", tag);
    repo.write("AGENTS.md", AGENTS);
    repo.write("src/a.rs", "fn a() {}\n");
    repo.commit("init");
    repo
}

/// The value of `name` in the text of `show`, every one of them.
fn fields<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    text.lines()
        .filter_map(|l| l.strip_prefix("  ")?.strip_prefix(name)?.strip_prefix(' '))
        .map(str::trim)
        .collect()
}

#[test]
fn show_prints_one_rule_whole() {
    let repo = repo("show");
    let text = repo.ok(&["show", "pnpm-only"]);
    assert!(text.starts_with("pnpm-only  enforce (blocks)\n"), "{text}");
    assert_eq!(fields(&text, "defined"), ["AGENTS.md:7"], "{text}");
    assert_eq!(fields(&text, "when"), ["a shell command is about to run"], "{text}");
    assert_eq!(fields(&text, "says"), ["This repository uses pnpm."], "{text}");
    assert_eq!(fields(&text, "bad"), ["npm install"], "{text}");
    assert_eq!(fields(&text, "ok"), ["pnpm install"], "{text}");
    assert_eq!(fields(&text, "hits"), ["none on this machine"], "{text}");

    // What the rule did here is in its report, and in no other rule's.
    assert!(crate::common::is_deny(&repo.pre_bash("npm install left-pad", "t1")));
    let text = repo.ok(&["show", "pnpm-only"]);
    assert_eq!(fields(&text, "hits"), ["1 blocked"], "{text}");
    assert!(text.contains("violation") && text.contains("npm install left-pad"), "{text}");
    let other = repo.ok(&["show", "no-env-writes"]);
    assert_eq!(fields(&other, "hits"), ["none on this machine"], "{other}");
    assert_eq!(fields(&other, "write"), [".env, .env.*"], "{other}");
    assert!(other.starts_with("no-env-writes  warn (shown, never blocks)\n"), "{other}");

    repo.ok(&["wrong", "pnpm-only"]);
    let muted = repo.ok(&["show", "pnpm-only"]);
    assert_eq!(fields(&muted, "muted").len(), 1, "{muted}");
}

#[test]
fn show_covers_finish_rules_and_checks_yaml() {
    let repo = repo("show-kinds");
    let text = repo.ok(&["show", "tests-fresh"]);
    assert_eq!(fields(&text, "require"), ["cargo test"], "{text}");
    assert_eq!(fields(&text, "after"), ["src/**"], "{text}");
    assert_eq!(fields(&text, "bad"), ["edit src/a.rs -> stop"], "{text}");
    assert!(fields(&text, "paths").is_empty(), "`after` is not said twice: {text}");

    repo.write(".ratchet/checks.yaml", CHECKS);
    let text = repo.ok(&["show", "no-console"]);
    assert_eq!(fields(&text, "defined"), [".ratchet/checks.yaml:3"], "{text}");
    assert_eq!(fields(&text, "line"), ["console\\.log"], "{text}");
    assert_eq!(fields(&text, "exclude"), ["src/gen/**"], "{text}");
    assert_eq!(fields(&text, "bad"), ["console.log(1)"], "{text}");
}

#[test]
fn show_json_has_the_same_facts() {
    let repo = repo("show-json");
    assert!(crate::common::is_deny(&repo.pre_bash("npm ci", "t1")));
    let json = repo.run(&["show", "pnpm-only", "--json"]).json();
    assert_eq!(json["version"], 1);
    assert_eq!((json["file"].as_str(), json["line"].as_u64()), (Some("AGENTS.md"), Some(7)));
    assert_eq!(json["level"], "enforce");
    assert_eq!(json["origin"], "inline");
    assert_eq!(json["examples"]["bad"][0], "npm install");
    assert_eq!(json["hits"]["blocked"], 1);
    assert_eq!(json["recent"][0]["kind"], "violation");
    assert_eq!(json["wrong_override"], false);
}

/// Text of the repository reaches a terminal and a CI log: it cannot start
/// a line of its own or carry an escape sequence.
#[test]
fn show_keeps_the_text_of_a_rule_on_its_line() {
    let repo = repo("show-text");
    repo.write(
        ".ratchet/checks.yaml",
        &CHECKS.replace("message: no console.log", "message: \"no\\n::error::boo \\e[31mred\""),
    );
    let text = repo.ok(&["show", "no-console"]);
    assert!(!text.contains('\u{1b}'), "{text:?}");
    assert!(!text.lines().any(|l| l.starts_with("::")), "{text}");
}

#[test]
fn a_mistyped_rule_id_gets_the_id_that_was_meant() {
    let repo = repo("typo");
    for args in [
        vec!["show", "pnmp-only"],
        vec!["show", "pnpm"],
        vec!["promote", "pnmp-only"],
        vec!["demote", "pnmp-only", "--reason", "x"],
        vec!["wrong", "pnmp-only"],
        vec!["approve", "--rule", "pnmp-only", "npm", "i"],
    ] {
        let out = repo.run(&args);
        assert_eq!(out.code, 2, "{args:?}");
        assert!(out.stderr.contains("Did you mean `pnpm-only`?"), "{args:?}: {}", out.stderr);
    }
    // Nothing is near: the ids are listed, as before.
    let out = repo.run(&["show", "zzzzzz"]);
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("Known checks: no-env-writes, pnpm-only, tests-fresh"), "{}", out.stderr);

    // `log` keeps the events of rules that are gone, so it only notes it.
    let out = repo.run(&["log", "--rule", "pnmp-only"]);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("No events recorded for `pnmp-only`.") && out.stdout.contains("Did you mean `pnpm-only`?"), "{}", out.stdout);
    let known = repo.ok(&["log", "--rule", "pnpm-only"]);
    assert_eq!(known, "No events recorded for `pnpm-only`.\n");
}

#[test]
fn completions_are_printed_whole_outside_a_repository_and_in_a_workflow() {
    let dir = crate::common::ScratchDir::new("v050", "completions");
    let repo = repo("completions");
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let plain = repo.run_in(&dir.path, &["completions", shell]);
        assert_eq!(plain.code, 0, "{shell}: {}", plain.stderr);
        assert!(plain.stdout.contains("ratchet") && plain.stdout.contains("baseline"), "{shell}");
        let ci = repo.cmd_in(&dir.path, &["completions", shell]).env("GITHUB_ACTIONS", "true").output().unwrap();
        assert_eq!(String::from_utf8_lossy(&ci.stdout), plain.stdout, "{shell}");
    }
    assert_eq!(repo.run(&["completions", "tcsh"]).code, 2);
}

#[test]
fn strict_says_why_it_fails_when_every_claim_is_omitted() {
    let repo = TestRepo::new("v050", "strict");
    repo.write("AGENTS.md", "# Guide\n\n## Tone\n\nYou must always be kind to the reader.\n");
    repo.commit("init");
    for args in [&["lint", "--strict"][..], &["lint", "--strict", "--fix"][..]] {
        let out = repo.run(args);
        assert_eq!(out.code, 1, "{args:?}: {}", out.stdout);
        assert!(out.stdout.contains("Failed: --strict counts 1 omitted claim as a warning"), "{args:?}: {}", out.stdout);
    }
    // Shown, or not strict: nothing to explain.
    for args in [&["lint", "--strict", "--all"][..], &["lint"][..]] {
        assert!(!repo.run(args).stdout.contains("Failed:"), "{args:?}");
    }
}
