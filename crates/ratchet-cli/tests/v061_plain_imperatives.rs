//! 0.6.1: `init` reads an instruction that has no "always" or "must" in it.
//! These go through the guidance reader, which is what missed them.

mod common;

use common::TestRepo;

/// The proposals `init` makes for a guide of one sentence.
fn proposed(n: usize, sentence: &str) -> String {
    let repo = TestRepo::new("v061", &format!("plain-{n}"));
    repo.write("Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n");
    repo.write("AGENTS.md", &format!("# Guide\n\n- {sentence}\n"));
    repo.commit("init");
    repo.ok(&["init", "--dry-run"])
}

#[test]
fn a_plain_imperative_is_an_instruction() {
    for (n, (sentence, id)) in [
        ("Sign off every commit.", "sign-off-commits"),
        ("Sign off your commits.", "sign-off-commits"),
        ("Sign off all commits with `-s`.", "sign-off-commits"),
        ("Please sign off every commit.", "sign-off-commits"),
        ("Please run the tests before committing.", "tests-fresh"),
    ]
    .into_iter()
    .enumerate()
    {
        let out = proposed(n, sentence);
        assert!(out.lines().any(|l| l.contains(id) && l.contains("AGENTS.md:3")), "{sentence}: {out}");
    }
}

#[test]
fn what_is_no_instruction_or_has_a_condition_makes_no_sign_off_rule() {
    for (n, sentence) in [
        "Sign in to the registry with your work account.",
        "Sign off commits only when contributing upstream.",
        "Get a sign-off before you commit.",
    ]
    .into_iter()
    .enumerate()
    {
        let out = proposed(100 + n, sentence);
        assert!(!out.contains("sign-off-commits"), "{sentence}: {out}");
    }
}
