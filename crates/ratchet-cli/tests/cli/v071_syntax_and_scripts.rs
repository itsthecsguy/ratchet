//! 0.7.1: what the parsers of `ratchet-syntax` make of a checks file and a
//! guidance file, what counts as a weakening, and the scripts of `scripts/`.

use crate::common::{is_deny, TestRepo};

fn pnpm_repo(tag: &str, guide: &str) -> TestRepo {
    let repo = TestRepo::new("v071", tag);
    repo.write("package.json", "{\"name\":\"x\",\"packageManager\":\"pnpm@9.0.0\"}\n");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.write("AGENTS.md", guide);
    repo.commit("init");
    repo
}

/// The text of an example that holds fences of its own gives no rule.
#[test]
fn init_makes_no_rule_from_an_example_with_a_fence_in_it() {
    let example = "```text\nNever run `yarn publish`.\nAlways use pnpm, never npm.\n```\n";
    let repo = pnpm_repo("nested-fence", &format!("# Guide\n\n````markdown\n{example}````\n\nNever run `terraform apply`.\n"));
    let out = repo.ok(&["init", "--dry-run"]);
    assert!(!out.contains("yarn publish") && !out.contains("pnpm-only"), "{out}");
    assert!(out.contains("no-terraform-apply"), "{out}");
}

/// A checks file that YAML accepts is in force: neither a text that goes on
/// over a line starting with `*` nor a list item `- |` is an alias.
#[test]
fn a_text_over_several_lines_leaves_the_checks_in_force() {
    let repo = pnpm_repo("continuation", "# Guide\n\nUse pnpm.\n");
    let text = "ratchet: 1\nchecks:\n  - id: pnpm-only\n    kind: action\n    from: { source: AGENTS.md, quote: \"Use pnpm.\" }\n    level: enforce\n    match: { program: [npm] }\n    message: Use pnpm and\n      *never* npm\n    tests:\n      match:\n        - |\n          npm i\n      no_match: [pnpm i]\n";
    repo.write(".ratchet/checks.yaml", text);
    repo.ok(&["test"]);
    let out = repo.pre_bash("npm install zod", "t1");
    assert!(is_deny(&out), "{}", out.combined());
    assert!(out.stdout.contains("Use pnpm and *never* npm"), "{}", out.stdout);
    repo.write(".ratchet/checks.yaml", &text.replace("[npm]", "[*npm]"));
    let out = repo.run(&["test"]);
    assert_eq!(out.code, 2, "{}", out.combined());
    assert!(out.combined().contains("line 7: YAML aliases are not allowed"), "{}", out.combined());
}

#[test]
fn a_rule_with_an_apostrophe_in_its_quoted_reason_can_be_demoted() {
    let repo = pnpm_repo("apostrophe", "# Guide\n\nUse pnpm.\n");
    repo.write(
        ".ratchet/checks.yaml",
        "ratchet: 1\nchecks:\n  - id: a\n    kind: action\n    from: { source: AGENTS.md, quote: \"Use pnpm.\" }\n    level: warn\n    reason: 'it''s noisy'\n    match: { program: [npm] }\n    message: m\n    tests: { match: [npm i], no_match: [pnpm i] }\n",
    );
    repo.ok(&["demote", "a", "--to", "shadow", "--reason", "why"]);
    let after = repo.read(".ratchet/checks.yaml");
    assert!(after.contains("    level: shadow\n    reason: \"why\"\n    match:"), "{after}");
}

/// A guide that ends inside an HTML comment takes no rule block: the rule
/// goes where it is read, and holds.
#[test]
fn init_inline_writes_no_block_into_a_comment_left_open() {
    let guide = "# Guide\n\n- Always use pnpm, never npm.\n\n<!--\nnotes to self\n";
    let repo = pnpm_repo("open-comment", guide);
    let out = repo.ok(&["init", "--inline", "--yes", "--no-hooks"]);
    assert!(out.contains("could not insert inline rule blocks into AGENTS.md") && out.contains("HTML comment"), "{out}");
    assert_eq!(repo.read("AGENTS.md"), guide);
    let denied = repo.pre_bash("npm install zod", "t1");
    assert!(is_deny(&denied), "{}", denied.combined());
}
