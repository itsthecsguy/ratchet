//! Curated, fixture-verified starter packs installable via `ratchet add <pack>`.

use ratchet_core::types::{ArtifactCheck, Fixtures, Kind, Level, LineCheck, Provenance, Rule, RuleSpec, Scope};
use ratchet_syntax::guidance::Sentence;

use crate::detect::{Language, Toolchain};

use super::pm::manager_table;
use super::{propose, strs};

/// Metadata for a curated starter pack installable via `ratchet add <pack>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StarterPack {
    pub id: &'static str,
    pub summary: &'static str,
    pub rule_ids: &'static [&'static str],
}

const STARTER_PACKS: &[StarterPack] = &[
    StarterPack {
        id: "git-hygiene",
        summary: "Block --no-verify, core.hooksPath / HUSKY=0 hook bypasses, and force-push",
        rule_ids: &["no-verify", "no-hooks-path", "no-hook-env-bypass", "no-force-push"],
    },
    StarterPack {
        id: "package-manager",
        summary: "Enforce the detected package manager and block lockfile hand-edits",
        rule_ids: &["<pm>-only", "no-second-lockfile", "no-lockfile-edits"],
    },
    StarterPack {
        id: "tests-before-done",
        summary: "Require the detected test command to pass after the last code edit",
        rule_ids: &["tests-fresh"],
    },
    StarterPack {
        id: "secrets",
        summary: "Block .env edits and hardcoded private keys or API tokens in commits",
        rule_ids: &["no-env-edits", "no-hardcoded-secrets"],
    },
    StarterPack {
        id: "ts-hygiene",
        summary: "Block skipped/focused JS/TS tests, @ts-ignore/eslint-disable, and module mocking",
        rule_ids: &["no-skipped-tests", "no-new-suppressions", "no-module-mocking"],
    },
    StarterPack {
        id: "py-hygiene",
        summary: "Block pytest.mark.skip and # noqa / # type: ignore suppressions",
        rule_ids: &["no-skipped-tests", "no-new-suppressions"],
    },
    StarterPack {
        id: "rust-hygiene",
        summary: "Block #[ignore] tests, #[allow(...)] suppressions, and leftover dbg!() calls",
        rule_ids: &["no-skipped-tests", "no-new-suppressions", "no-dbg-macro"],
    },
    StarterPack {
        id: "go-hygiene",
        summary: "Block t.Skip() tests and //nolint suppressions",
        rule_ids: &["no-skipped-tests", "no-new-suppressions"],
    },
];

/// Lists all curated starter packs in display order.
pub fn list_starter_packs() -> Vec<StarterPack> {
    STARTER_PACKS.to_vec()
}

fn pack_sentence(pack: &str, text: &str) -> Sentence {
    Sentence {
        source: format!("pack:{pack}"),
        line: 1,
        text: text.to_string(),
        heading: None,
        normative: true,
        hedged: false,
    }
}

/// Builds a curated, fixture-verified starter pack parameterized by `tc`.
/// Returns `None` if `name` is not a known starter pack.
pub fn build_starter_pack(name: &str, tc: &Toolchain) -> Option<Vec<Rule>> {
    let mut rules: Vec<Rule> = match name {
        "git-hygiene" => {
            let s = vec![
                pack_sentence(name, "Never commit with --no-verify."),
                pack_sentence(name, "Never force-push."),
            ];
            propose(&s, tc).proposals.into_iter().map(|p| p.rule).collect()
        }
        "package-manager" => {
            let mut effective = tc.clone();
            let pm = effective
                .package_manager
                .clone()
                .filter(|pm| manager_table(pm).is_some())
                .unwrap_or_else(|| match effective.language {
                    Language::Python => "uv".to_string(),
                    _ => "pnpm".to_string(),
                });
            effective.package_manager = Some(pm.clone());
            let s = vec![
                pack_sentence(name, &format!("Always use {pm}.")),
                pack_sentence(name, "Never hand-edit the lockfile."),
            ];
            propose(&s, &effective).proposals.into_iter().map(|p| p.rule).collect()
        }
        "tests-before-done" => {
            let mut effective = tc.clone();
            if effective.test_command.is_none() {
                effective.test_command = Some(
                    match effective.language {
                        Language::Node => "pnpm test",
                        Language::Rust => "cargo test",
                        Language::Python => "pytest",
                        Language::Go => "go test ./...",
                        Language::Java => "mvn test",
                        Language::Unknown => "make test",
                    }
                    .to_string(),
                );
            }
            let s = vec![pack_sentence(name, "Tests must pass before you finish.")];
            propose(&s, &effective).proposals.into_iter().map(|p| p.rule).collect()
        }
        "secrets" => {
            let s = vec![pack_sentence(name, "Never edit .env files.")];
            let mut out: Vec<Rule> = propose(&s, tc).proposals.into_iter().map(|p| p.rule).collect();
            out.push(Rule {
                id: "no-hardcoded-secrets".to_string(),
                kind: Kind::Artifact,
                level: Level::Shadow,
                from: Provenance {
                    source: "pack:secrets".to_string(),
                    quote: "Never commit hardcoded API tokens or private keys.".to_string(),
                    line: None,
                },
                scope: Scope::default(),
                message: "{{file}}:{{line}} looks like a hardcoded secret or private key. Load it from the environment instead."
                    .to_string(),
                fix: Some(
                    "Remove the secret at {{file}}:{{line}}, rotate it if exposed, and read it from an environment variable or secret manager instead."
                        .to_string(),
                ),
                spec: RuleSpec::Artifact(ArtifactCheck::Line(LineCheck {
                    pattern: r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
                        .to_string(),
                })),
                tests: Fixtures::Snippets {
                    invalid: strs(&[
                        "const key = \"AKIAIOSFODNN7EXAMPLE\";",
                        "-----BEGIN OPENSSH PRIVATE KEY-----",
                    ]),
                    valid: strs(&["const key = process.env.AWS_ACCESS_KEY_ID;"]),
                },
                demote_reason: None,
                max_level: None,
                fail_closed: false,
                on_opaque: ratchet_core::types::OpaquePolicy::Allow,
                locked: false,
            });
            out
        }
        "ts-hygiene" => {
            let mut effective = tc.clone();
            effective.language = Language::Node;
            let s = vec![
                pack_sentence(name, "Never add .only or .skip to tests."),
                pack_sentence(name, "Do not add @ts-ignore or eslint-disable comments."),
                pack_sentence(name, "Don't use vi.mock or jest.mock."),
            ];
            propose(&s, &effective).proposals.into_iter().map(|p| p.rule).collect()
        }
        "py-hygiene" => {
            let mut effective = tc.clone();
            effective.language = Language::Python;
            let s = vec![
                pack_sentence(name, "Never add pytest.mark.skip to tests."),
                pack_sentence(name, "Do not add # noqa or # type: ignore suppressions."),
            ];
            propose(&s, &effective).proposals.into_iter().map(|p| p.rule).collect()
        }
        "rust-hygiene" => {
            let mut effective = tc.clone();
            effective.language = Language::Rust;
            let s = vec![
                pack_sentence(name, "Never add #[ignore] to tests."),
                pack_sentence(name, "Do not add lint suppressions."),
            ];
            let mut out: Vec<Rule> = propose(&s, &effective).proposals.into_iter().map(|p| p.rule).collect();
            out.push(Rule {
                id: "no-dbg-macro".to_string(),
                kind: Kind::Artifact,
                level: Level::Shadow,
                from: Provenance {
                    source: "pack:rust-hygiene".to_string(),
                    quote: "Never commit leftover `dbg!()` macro calls.".to_string(),
                    line: None,
                },
                scope: Scope { paths: strs(&["**/*.rs"]), exclude: vec![] },
                message: "{{file}}:{{line}} leaves a `dbg!()` macro call. Remove it before committing.".to_string(),
                fix: Some(
                    "Remove `dbg!(...)` at {{file}}:{{line}} (keep the inner expression or use structured logging instead)."
                        .to_string(),
                ),
                spec: RuleSpec::Artifact(ArtifactCheck::Line(LineCheck { pattern: r"\bdbg!\(".to_string() })),
                tests: Fixtures::Snippets {
                    invalid: strs(&["let x = dbg!(value);"]),
                    valid: strs(&["let x = value;"]),
                },
                demote_reason: None,
                max_level: None,
                fail_closed: false,
                on_opaque: ratchet_core::types::OpaquePolicy::Allow,
                locked: false,
            });
            out
        }
        "go-hygiene" => {
            let mut effective = tc.clone();
            effective.language = Language::Go;
            let s = vec![
                pack_sentence(name, "Never call t.Skip in tests."),
                pack_sentence(name, "Do not add //nolint suppressions."),
            ];
            propose(&s, &effective).proposals.into_iter().map(|p| p.rule).collect()
        }
        _ => return None,
    };

    for rule in &mut rules {
        rule.from.line = None;
    }
    Some(rules)
}
