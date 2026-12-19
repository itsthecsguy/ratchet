//! A rule `ratchet init` writes for a banned cluster of short switches
//! covers their long spellings too (fixes made to the first 0.4.0 build after its
//! review).

use super::spellings;
use crate::catalogue::propose;
use crate::detect::{Language, Toolchain};
use ratchet_core::types::{Fixtures, Level, Rule};

fn toolchain() -> Toolchain {
    Toolchain {
        package_manager: None,
        lockfile: None,
        test_command: None,
        test_runner: None,
        language: Language::Node,
        migration_dirs: Vec::new(),
    }
}

/// The one rule proposed for `text`, after its fixtures pass.
fn only_rule(text: &str) -> Rule {
    let sentences = ratchet_syntax::guidance::split_sentences("CLAUDE.md", &format!("- {text}\n"));
    let p = propose(&sentences, &toolchain());
    assert_eq!(p.proposals.len(), 1, "{text}: {:?}", p.proposals);
    let rule = p.proposals[0].rule.clone();
    match crate::commands::run_fixtures(&rule) {
        crate::commands::FixtureOutcome::Ran { total, failures } => {
            assert!(total >= 2 && failures.is_empty(), "{text}: {failures:?}");
        }
        other => panic!("{text}: unexpected fixture outcome: {other:?}"),
    }
    rule
}

fn denies(rule: &Rule, command: &str) -> bool {
    let plan = ratchet_core::types::Plan {
        version: 1,
        rules: vec![Rule { level: Level::Enforce, ..rule.clone() }],
        source_hash: String::new(),
        replaces_personal: false,
    };
    !ratchet_core::action::evaluate_command(&plan, &ratchet_shell::parse(command)).is_empty()
}

#[test]
fn a_banned_cluster_of_short_switches_is_denied_in_its_long_spellings() {
    let cases: &[(&str, &[&str], &[&str])] = &[
        (
            "Never run `docker system prune -af`: it deletes every image.",
            &[
                "docker system prune -af",
                "docker system prune --all --force",
                "docker system prune -a --force",
                "docker system prune --force -a",
                "docker system prune --all -f",
                "docker system prune --all --volumes --force",
            ],
            &["docker system prune --all", "docker system prune --force", "docker system prune -a", "docker image prune --all --force"],
        ),
        (
            "Never run `podman image prune -fa`.",
            &["podman image prune --all --force", "podman image prune -f --all"],
            &["podman image prune --force"],
        ),
        (
            "Do not run `cp -rf` over the vendor tree.",
            &["cp -rf a b", "cp -Rf a b", "cp -r --force a b", "cp --recursive -f a b", "cp --recursive --force a b", "cp -R -f a b", "cp -fR a b"],
            &["cp -r a b", "cp -R a b", "cp --force a b", "cp -f a b"],
        ),
        ("Never run `mv -fv` here.", &["mv -fv a b", "mv --force -v a b"], &["mv -v a b"]),
        (
            "Never run `chmod -Rv` on the repo.",
            &["chmod -Rv 644 .", "chmod --recursive -v 644 .", "chmod -v --recursive 644 ."],
            &["chmod -rv 644 .", "chmod -v 644 ."],
        ),
        ("Never run `chown -Rv` on the repo.", &["chown --recursive -v me ."], &["chown -v me ."]),
    ];
    for (text, blocked, allowed) in cases {
        let rule = only_rule(text);
        for command in *blocked {
            assert!(denies(&rule, command), "{text}: `{command}` is allowed: {:?}", rule.action());
        }
        for command in *allowed {
            assert!(!denies(&rule, command), "{text}: `{command}` is denied: {:?}", rule.action());
        }
    }
    // The long spelling is among the fixtures the rule is checked with.
    let rule = only_rule("Never run `docker system prune -af`.");
    match &rule.tests {
        Fixtures::Action { matching, .. } => {
            assert!(matching.iter().any(|m| m == "docker system prune --all --force"), "{matching:?}");
        }
        other => panic!("{other:?}"),
    }
    // A long option is another switch's elsewhere: `chmod -r` takes read
    // permission away, and `docker rm -f` is not a prune.
    assert_eq!(spellings("chmod", &[], 'r'), Vec::<&str>::new());
    assert_eq!(spellings("docker", &["rm"], 'a'), Vec::<&str>::new());
    assert_eq!(spellings("git", &["clean"], 'f'), ["--force"]);
    assert_eq!(spellings("cp", &["a", "b"], 'r'), ["-R", "--recursive"]);
}
