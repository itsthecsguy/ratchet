//! The closed catalogue of check templates and the built-in packs.
//!
//! `propose` is stage 2 of the plan's onboarding: normative sentences are
//! matched against templates by keyword and parameters are filled from the
//! detected toolchain. It is pure and deterministic: the same sentences and
//! toolchain give the same rules in the same order. Every rule is proposed
//! at `shadow` and carries fixtures of both polarities, so it can be
//! promoted later.
//!
//! Packs (a pack is offered only when a sentence matches it by keyword):
//! - `package-manager`: `<pm>-only`, `no-second-lockfile`
//! - `generated-files`: `no-lockfile-edits`, `migrations-append-only`
//! - `git-hygiene`: `no-verify`, `no-force-push`
//! - `tests-before-done`: `tests-fresh`
//! - `test-integrity`: `no-skipped-tests`, `no-new-suppressions`, `no-module-mocking`
//! - `secrets`: `no-env-edits`
//! - generic template: `Never run `<command>`` -> an action rule
//!
//! TODO(slice): importers (stage 1), the transcript/commit backtest, the
//! `/ratchet-draft` stage 3, `ts-hygiene` / `py-hygiene` (AST).

mod packs;
mod pm;
mod templates;

use ratchet_core::types::{ArtifactCheck, Rule, RuleSpec};
use ratchet_syntax::guidance::Sentence;
use regex::bytes::{Regex as BytesRegex, RegexBuilder as BytesRegexBuilder};

use crate::detect::Toolchain;

pub use packs::{build_starter_pack, list_starter_packs};
use templates::Builder;

/// A normative sentence that produced no check, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftAsProse {
    pub source: String,
    pub line: u32,
    pub text: String,
    pub reason: String,
}

/// One proposed rule and the pack it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub rule: Rule,
    pub pack: &'static str,
    /// The sentence was hedged ("prefer", "usually"): suggested cap `warn`.
    pub hedged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Proposals {
    pub proposals: Vec<Proposal>,
    pub left_as_prose: Vec<LeftAsProse>,
}

/// Compiles an ASCII-mode byte regex. Every catalogue pattern matches ASCII
/// keywords, flags, or identifiers; disabling Unicode tables makes first-use
/// compilation ~30× faster (~28ms -> <1ms) and speeds up matching on every lint run.
pub(super) fn compile_re(pattern: &str) -> BytesRegex {
    BytesRegexBuilder::new(pattern)
        .unicode(false)
        .build()
        .expect("catalogue regex compiles")
}

/// Fast ASCII case-insensitive substring check used as a zero-compile prefilter
/// so `LazyLock<Regex>` statics are never compiled or invoked unless a sentence
/// actually contains a relevant keyword.
#[inline]
pub(super) fn contains_ascii_ci(haystack: &str, needle: &[u8]) -> bool {
    let h = haystack.as_bytes();
    if needle.len() > h.len() {
        return false;
    }
    h.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

#[inline]
pub(super) fn any_ascii_ci(haystack: &str, needles: &[&[u8]]) -> bool {
    needles.iter().any(|n| contains_ascii_ci(haystack, n))
}

pub(super) fn strs(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// Proposes checks for `sentences` (in file order, files sorted by path).
pub fn propose(sentences: &[Sentence], tc: &Toolchain) -> Proposals {
    let mut b = Builder::new(sentences, tc);
    b.package_manager();
    b.git_hygiene();
    b.tests_fresh();
    b.lockfile_edits();
    b.migrations();
    b.test_integrity();
    b.secrets();
    b.build_hygiene();
    b.never_run();
    b.never_use_symbol();
    b.into_proposals()
}

/// Classifies one prose sentence against the catalogue. Returns the first
/// proposed check when the sentence is enforceable by a built-in template,
/// short-circuiting as soon as a pack matches (without constructing
/// `LeftAsProse`).
pub fn match_enforceable_sentence(source: &str, line: u32, text: &str, tc: &Toolchain) -> Option<Proposal> {
    let sentences = [Sentence {
        source: source.to_string(),
        line,
        text: text.to_string(),
        heading: None,
        normative: true,
        hedged: false,
    }];
    let mut b = Builder::new(&sentences, tc);
    macro_rules! try_pack {
        ($method:ident) => {
            b.$method();
            if !b.out.is_empty() {
                return b.out.into_iter().next();
            }
        };
    }
    try_pack!(package_manager);
    try_pack!(git_hygiene);
    try_pack!(tests_fresh);
    try_pack!(lockfile_edits);
    try_pack!(migrations);
    try_pack!(test_integrity);
    try_pack!(secrets);
    try_pack!(build_hygiene);
    try_pack!(never_run);
    try_pack!(never_use_symbol);
    None
}

/// The hint of an enforceable W102: the id the rule would have, what it
/// would catch when that fits in a few words, and the command that writes
/// it. A rule that is one long pattern is named and not described: the
/// pattern is what `ratchet lint --fix --rules --dry-run` shows.
pub fn format_rule_hint(rule: &Rule) -> String {
    /// Longer than this and the hint is a wall of text under every claim.
    const SNIPPET_MAX: usize = 72;
    let words = |parts: &[&[String]]| parts.iter().filter(|p| !p.is_empty()).map(|p| p.join("|")).collect::<Vec<_>>().join(" ");
    let snippet = match &rule.spec {
        RuleSpec::Action(spec) if spec.matcher.is_path_write() => {
            format!("when: write / deny: {}", spec.matcher.write.join(", "))
        }
        RuleSpec::Action(spec) if spec.matcher.pattern.is_some() || spec.matcher.program.is_empty() => String::new(),
        RuleSpec::Action(spec) if spec.matcher.subcommand.is_empty() && spec.matcher.flags.is_empty() => {
            format!("when: run / deny: {}", spec.matcher.program.join(", "))
        }
        RuleSpec::Action(spec) => {
            format!("when: run / deny: {}", words(&[&spec.matcher.program, &spec.matcher.subcommand, &spec.matcher.flags]))
        }
        RuleSpec::Artifact(ArtifactCheck::Line(line)) => {
            format!("when: commit / pattern: {}", line.pattern)
        }
        RuleSpec::Freshness(f) => {
            format!("when: finish / require: {}", f.commands.join(", "))
        }
        _ => String::new(),
    };
    let what = if snippet.is_empty() || snippet.chars().count() > SNIPPET_MAX { String::new() } else { format!(" ({snippet})") };
    format!("enforceable as `{}`{what}: `ratchet lint --fix --rules` writes the rule block", rule.id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::Language;
    use ratchet_core::types::{Fixtures, Kind, Level};
    use regex::Regex;

    fn sentence(line: u32, text: &str) -> Sentence {
        let lower = text.to_ascii_lowercase();
        let hedged = ["prefer", "usually", "should", "try to"].iter().any(|h| lower.contains(h));
        let normative = ["always", "never", "must", "don't", "do not", "only", "use "].iter().any(|m| lower.contains(m));
        Sentence { source: "SKILL.md".to_string(), line, text: text.to_string(), heading: None, normative, hedged }
    }

    fn pnpm() -> Toolchain {
        Toolchain {
            package_manager: Some("pnpm".into()),
            lockfile: Some("pnpm-lock.yaml".into()),
            test_command: Some("pnpm test".into()),
            language: Language::Node,
            migration_dirs: vec!["services/api/migrations".into()],
        }
    }

    fn skill() -> Vec<Sentence> {
        [
            "Always use pnpm.",
            "Never run npm, npx or yarn.",
            "Domain code must never read the system clock.",
            "Don't use vi.mock or jest.mock.",
            "Never edit a migration that exists at HEAD; add a new numbered file.",
            "After your last change, `pnpm test` must pass.",
            "Never commit with --no-verify.",
            "Never force-push.",
            "Never add .only or .skip to tests.",
            "Do not add @ts-ignore or eslint-disable comments.",
            "Never edit .env files.",
            "Never run `terraform apply`.",
            "Never hand-edit the lockfile.",
            "Name classes after the domain, never the framework.",
        ]
        .iter()
        .enumerate()
        .map(|(i, t)| sentence(i as u32 + 1, t))
        .collect()
    }

    #[test]
    fn proposes_the_expected_checks_from_a_skill() {
        let p = propose(&skill(), &pnpm());
        let ids: Vec<&str> = p.proposals.iter().map(|p| p.rule.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "pnpm-only",
                "no-second-lockfile",
                "no-verify",
                "no-hooks-path",
                "no-hook-env-bypass",
                "no-force-push",
                "tests-fresh",
                "no-lockfile-edits",
                "migrations-append-only",
                "no-skipped-tests",
                "no-new-suppressions",
                "no-module-mocking",
                "no-env-edits",
                "no-terraform-apply",
            ]
        );
        for prop in &p.proposals {
            let r = &prop.rule;
            assert_eq!(r.level, Level::Shadow, "{}", r.id);
            assert!(r.tests.has_both_polarities(), "{} needs fixtures of both polarities", r.id);
            assert!(!r.from.quote.is_empty() && r.from.source == "SKILL.md");
            assert!(skill().iter().any(|s| s.text == r.from.quote), "{} quote is a sentence", r.id);
        }
        let pnpm_only = &p.proposals[0].rule;
        assert_eq!(pnpm_only.from.quote, "Never run npm, npx or yarn.");
        assert_eq!(pnpm_only.action().unwrap().matcher.program, ["npm", "npx", "yarn"]);
        let left: Vec<&str> = p.left_as_prose.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(left, ["Domain code must never read the system clock.", "Name classes after the domain, never the framework."]);
    }

    #[test]
    fn is_deterministic() {
        assert_eq!(propose(&skill(), &pnpm()), propose(&skill(), &pnpm()));
    }

    #[test]
    fn nothing_is_proposed_without_matching_prose() {
        let p = propose(&[sentence(1, "Name classes after the domain, never the framework.")], &pnpm());
        assert!(p.proposals.is_empty());
        assert_eq!(p.left_as_prose.len(), 1);
        assert_eq!(p.left_as_prose[0].reason, "no matching check template");
    }

    #[test]
    fn missing_toolchain_leaves_sentences_as_prose_with_a_reason() {
        let tc = Toolchain { package_manager: None, lockfile: None, test_command: None, language: Language::Unknown, migration_dirs: vec![] };
        let p = propose(&[sentence(1, "Never run npm."), sentence(2, "Tests must pass before you finish.")], &tc);
        assert!(p.proposals.is_empty());
        assert!(p.left_as_prose[0].reason.contains("lockfile"));
        assert!(p.left_as_prose[1].reason.contains("no test command"));
    }

    #[test]
    fn package_manager_can_come_from_the_sentence() {
        let tc = Toolchain { package_manager: None, lockfile: None, test_command: None, language: Language::Node, migration_dirs: vec![] };
        let p = propose(&[sentence(1, "Always use yarn, never npm.")], &tc);
        let ids: Vec<&str> = p.proposals.iter().map(|p| p.rule.id.as_str()).collect();
        assert_eq!(ids, ["yarn-only"]);
    }

    #[test]
    fn never_run_template_shapes() {
        let tc = pnpm();
        let p = propose(
            &[
                sentence(1, "Never run `git reset --hard`."),
                sentence(2, "Never run `docker compose down -v`."),
                sentence(3, "Don't use `Date.now()`."),
                sentence(4, "Never use `any`."),
                sentence(5, "Never run `push`."),
            ],
            &tc,
        );
        let ids: Vec<&str> = p.proposals.iter().map(|p| p.rule.id.as_str()).collect();
        assert_eq!(ids, ["no-git-reset-hard", "no-docker-compose-down-v", "no-date-now"]);
        let m = &p.proposals[0].rule.action().unwrap().matcher;
        assert_eq!((m.program.clone(), m.subcommand.clone(), m.flags.clone()), (strs(&["git"]), strs(&["reset"]), strs(&["--hard"])));
        let m = &p.proposals[1].rule.action().unwrap().matcher;
        assert!(m.subcommand.is_empty());
        let pattern = Regex::new(m.pattern.as_deref().unwrap()).unwrap();
        assert!(pattern.is_match("docker compose down -v"));
        assert!(pattern.is_match("docker compose -f x.yml down -v"));
        assert!(!pattern.is_match("docker compose up"));
        // `any` and bare subcommand `push` are left as prose.
        assert_eq!(p.left_as_prose.len(), 2);
        assert!(p.left_as_prose.iter().any(|l| l.text.contains("`push`")));
    }

    #[test]
    fn never_run_japanese() {
        let tc = pnpm();
        let text = "- `git reset --hard` は使わない。\n- `docker compose down -v` を実行しないこと。\n- `terraform apply` は禁止。\n\
                    - `git add -A` せず、変更したファイルだけ add する。\n- `push` は使わない。\n- `git status` を実行して差分を見る。\n\
                    - 変更したファイルだけ add する（`add -A` は使わない）。\n\
                    - `sudo` は禁止。\n- `any` は禁止。\n- `docker system prune` は実行しません。\n\
                    - `git status` は禁止ではないが、必要なときだけ使う。\n- `git log` を実行しない場合はキャッシュを読む。\n\
                    - ` ` は使わない。\n- `make check` を実行しないとダメ。\n- `make lint` を実行しないといけない。\n\
                    - `git clean -fdx` を使っちゃダメ。\n- `git gc --prune=now` を実行するのは禁止。\n- `kubectl delete ns` を使わないで下さい。\n\
                    - `docker volume prune` を使わない理由を書く。\n- `make dist` を使わないわけにはいかない。\n- `make docs` を使わないほうがよい。\n\
                    - `make deps` を使わないか確認する。\n- `make seed` を使わないでいい。\n- `make bench` は禁止らしい。\n\
                    - `make bundle` は禁止でない。\n- `make clean` は禁止でした。\n- `make cover` は禁止でしょう。\n- `make fmt` は禁止です。\n";
        let p = propose(&ratchet_syntax::guidance::split_sentences("CLAUDE.md", text), &tc);
        let ids: Vec<&str> = p.proposals.iter().map(|p| p.rule.id.as_str()).collect();
        assert_eq!(ids, ["no-git-reset-hard", "no-docker-compose-down-v", "no-terraform-apply", "no-sudo", "no-docker-system-prune", "no-git-clean-fdx", "no-git-gc-prune-now", "no-kubectl-delete-ns", "no-make-fmt"]);
        // An empty quote is no command (it used to index an empty word list).
        assert!(propose(&[sentence(1, "Never use ` `.")], &tc).proposals.is_empty());
    }

    #[test]
    fn never_run_ignores_empty_backticks_without_panicking() {
        let tc = pnpm();
        let p = propose(
            &[
                sentence(1, "Never use ` `."),
                sentence(2, "Never run `   ` or `\t`."),
                sentence(3, "Never `   `."),
                sentence(4, "Never run ` ` or `git reset --hard`."),
            ],
            &tc,
        );
        let ids: Vec<&str> = p.proposals.iter().map(|p| p.rule.id.as_str()).collect();
        assert_eq!(ids, ["no-git-reset-hard"]);
    }

    #[test]
    fn false_positive_guards() {
        let tc = pnpm();
        // Positive polarity "Prefer focused tests" must not trigger no-skipped-tests.
        let p = propose(&[sentence(1, "Prefer focused tests when debugging.")], &tc);
        assert!(p.proposals.is_empty(), "got: {:?}", p.proposals);

        // Negative polarity "DO NOT run integration test scenarios in loops" must not trigger tests-fresh.
        let p = propose(&[sentence(1, "DO NOT run integration test scenarios in loops.")], &tc);
        assert!(p.proposals.is_empty(), "got: {:?}", p.proposals);

        // Language::Unknown must not fall back to JS/TS patterns.
        let unknown = Toolchain {
            package_manager: None,
            lockfile: None,
            test_command: None,
            language: Language::Unknown,
            migration_dirs: vec![],
        };
        let p = propose(
            &[
                sentence(1, "Never skip tests."),
                sentence(2, "Do not add lint suppressions."),
            ],
            &unknown,
        );
        assert!(p.proposals.is_empty(), "Unknown language should not emit JS/TS rules: {:?}", p.proposals);
        assert_eq!(p.left_as_prose.len(), 2);

        // JS/TS `export const ...` code snippets must not become `when: run` rules.
        let p = propose(&[sentence(1, "Do not use `export const instant = false`.")], &tc);
        assert!(p.proposals.is_empty(), "JS export snippet should not propose: {:?}", p.proposals);

        // Negative prohibition against running a specific `pnpm` subcommand must not trigger `pnpm-only`.
        let p = propose(&[sentence(1, "Do not start `pnpm --filter=next dev`.")], &tc);
        assert!(
            !p.proposals.iter().any(|prop| prop.rule.id == "pnpm-only"),
            "negative pnpm dev note should not trigger pnpm-only: {:?}",
            p.proposals
        );
    }

    #[test]
    fn never_use_symbol_template_and_fixtures() {
        let tc = pnpm();
        let mut s1 = sentence(1, "Never use `JSON.parse` directly.");
        s1.source = "AGENTS.md".to_string();
        let mut s2 = sentence(2, "Never use `JSON.parse` directly.");
        s2.source = "skills/add-provider/SKILL.md".to_string();
        let p = propose(&[s1, s2], &tc);
        // Deduplicated across files: emitted once as `no-json-parse`, not `no-json-parse-2`.
        assert_eq!(p.proposals.len(), 1, "{:?}", p.proposals);
        let r = &p.proposals[0].rule;
        assert_eq!(r.id, "no-json-parse");
        assert_eq!(r.kind, Kind::Artifact);
        match crate::commands::run_fixtures(r) {
            crate::commands::FixtureOutcome::Ran { total, failures } => {
                assert!(total >= 2 && failures.is_empty(), "failures: {failures:?}");
            }
            other => panic!("expected Ran, got {other:?}"),
        }
    }

    #[test]
    fn all_starter_packs_have_passing_fixtures() {
        let packs = list_starter_packs();
        assert_eq!(packs.len(), 8);
        let tc = pnpm();
        for pack in &packs {
            let rules = build_starter_pack(pack.id, &tc).unwrap_or_else(|| panic!("pack {} missing", pack.id));
            assert!(!rules.is_empty(), "pack {} should produce rules", pack.id);
            for rule in &rules {
                assert_eq!(rule.level, Level::Shadow, "{}/{}", pack.id, rule.id);
                assert!(rule.tests.has_both_polarities(), "{}/{} missing fixture polarity", pack.id, rule.id);
                match crate::commands::run_fixtures(rule) {
                    crate::commands::FixtureOutcome::Ran { total, failures } => {
                        assert!(total >= 2, "{}/{} too few fixtures", pack.id, rule.id);
                        assert!(failures.is_empty(), "{}/{} fixture failures: {failures:?}", pack.id, rule.id);
                    }
                    other => panic!("{}/{} unexpected fixture outcome: {other:?}", pack.id, rule.id),
                }
            }
        }
        assert!(build_starter_pack("nonexistent-pack", &tc).is_none());
    }

    #[test]
    fn hedged_sentences_are_capped_and_flagged() {
        let p = propose(&[sentence(1, "Prefer pnpm over npm; you should not use npm.")], &pnpm());
        assert!(p.proposals[0].hedged);
    }

    #[test]
    fn accuracy_overhaul_false_positive_guards() {
        let tc = pnpm();
        let no_migrations = Toolchain { migration_dirs: vec![], ..pnpm() };

        // 1. no-env-edits: non-file credential/secret chatter must NOT fire.
        for text in [
            "Do not require live provider credentials in unit tests.",
            "Return the handle, never the credential blob itself.",
            "Never print or paste secret values in chat responses.",
            "Always copy .env.example to .env before running locally.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                !p.proposals.iter().any(|prop| prop.rule.id == "no-env-edits"),
                "false positive no-env-edits on {text:?}: {:?}",
                p.proposals
            );
        }
        // Explicit `.env` or edit/commit verb + secret/env file noun SHOULD fire with excludes.
        for text in ["Never edit .env files.", "Do not commit secret files to git.", "Never modify env files."] {
            let p = propose(&[sentence(1, text)], &tc);
            let rule = p
                .proposals
                .iter()
                .find(|prop| prop.rule.id == "no-env-edits")
                .unwrap_or_else(|| panic!("expected no-env-edits on {text:?}, got {:?}", p.proposals));
            assert!(rule.rule.scope.exclude.iter().any(|e| e == "**/examples/**"));
            assert!(rule.rule.scope.exclude.iter().any(|e| e == "**/fixtures/**"));
            assert!(rule.rule.scope.exclude.iter().any(|e| e == "**/playground/**"));
            assert!(rule.rule.scope.exclude.iter().any(|e| e == "**/testdata/**"));
        }

        // 2. tests-fresh: "to test ... can run", negative polarity, active "must run through" must NOT fire.
        for text in [
            "Do not use subprocesses to test logic that can run in-process.",
            "Test-only configuration required by the rig must be isolated.",
            "Regression tests for the compiler must run through the sandbox harness.",
            "Never run `pnpm test` in watch mode.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                !p.proposals.iter().any(|prop| prop.rule.id == "tests-fresh"),
                "false positive tests-fresh on {text:?}: {:?}",
                p.proposals
            );
        }
        for text in [
            "Always run the test suite before finishing.",
            "Tests must pass before you finish.",
            "All unit tests must be run prior to merging.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                p.proposals.iter().any(|prop| prop.rule.id == "tests-fresh"),
                "expected tests-fresh on {text:?}"
            );
        }

        // 3. no-lockfile-edits: generic "generated files" must NOT fire.
        let p = propose(&[sentence(1, "Do not edit generated files directly.")], &tc);
        assert!(p.proposals.is_empty(), "generic generated files should not trigger no-lockfile-edits: {:?}", p.proposals);
        let p = propose(&[sentence(1, "Always commit the lockfile after installs.")], &tc);
        assert!(p.proposals.is_empty(), "positive lockfile commit should not trigger no-lockfile-edits: {:?}", p.proposals);

        // 4. migrations-append-only: non-DB migration sentences without migration_dirs must NOT fire.
        for text in [
            "Migration must not change what a test asserts.",
            "Do not touch these patterns during migration.",
        ] {
            let p = propose(&[sentence(1, text)], &no_migrations);
            assert!(
                !p.proposals.iter().any(|prop| prop.rule.id == "migrations-append-only"),
                "false positive migrations-append-only on {text:?}: {:?}",
                p.proposals
            );
        }
        // With DB/SQL/schema context (or non-empty migration_dirs), it SHOULD fire.
        let p = propose(&[sentence(1, "Never edit existing SQL migration files.")], &no_migrations);
        assert!(p.proposals.iter().any(|prop| prop.rule.id == "migrations-append-only"));

        // 5. never_use_symbol: short calls & snake_case MCP tool names must NOT fire; qualified / long camelCase SHOULD fire with prod excludes.
        for text in [
            "Do NOT use `check()` directly.",
            "Never call `print()` in handlers.",
            "Never call `login()` directly.",
            "Never call `ask_user` in background tasks.",
            "Do not invoke `create_goal` or `delete_project`.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(p.proposals.is_empty(), "false positive never_use_symbol on {text:?}: {:?}", p.proposals);
        }
        let p = propose(&[sentence(1, "Never use `dangerouslySetInnerHTML` in components.")], &tc);
        assert_eq!(p.proposals.len(), 1);
        assert_eq!(p.proposals[0].rule.id, "no-dangerouslysetinnerhtml");
        assert!(p.proposals[0].rule.scope.exclude.iter().any(|e| e == "**/*.test.*"));
        assert!(p.proposals[0].rule.scope.exclude.iter().any(|e| e == "**/dist/**"));

        // 6. no-new-suppressions: positive/conditional guidance & bare `suppress` must NOT fire; negative lint suppression SHOULD fire with artifact excludes.
        for text in [
            "If using `eslint-disable-next-line`, the comment must be on the line immediately before.",
            "Never suppress geofeed entries during sync.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                !p.proposals.iter().any(|prop| prop.rule.id == "no-new-suppressions"),
                "false positive no-new-suppressions on {text:?}: {:?}",
                p.proposals
            );
        }
        let p = propose(&[sentence(1, "Never add `eslint-disable` comments.")], &tc);
        let sup = p.proposals.iter().find(|prop| prop.rule.id == "no-new-suppressions").expect("no-new-suppressions");
        assert!(sup.rule.scope.exclude.iter().any(|e| e == "**/dist/**"));

        // 7. no-skipped-tests Python: unconditional skip only (skipif must NOT match).
        let py = Toolchain {
            package_manager: Some("uv".into()),
            lockfile: Some("uv.lock".into()),
            test_command: Some("uv run pytest".into()),
            language: Language::Python,
            migration_dirs: vec![],
        };
        let p = propose(&[sentence(1, "Never skip tests.")], &py);
        let skip_rule = p.proposals.iter().find(|prop| prop.rule.id == "no-skipped-tests").expect("py no-skipped-tests");
        if let RuleSpec::Artifact(ArtifactCheck::Line(line)) = &skip_rule.rule.spec {
            let pat = Regex::new(&line.pattern).unwrap();
            assert!(pat.is_match("@pytest.mark.skip(reason='flaky')"));
            assert!(!pat.is_match("@pytest.mark.skipif(shutil.which('jq') is None, reason='no jq')"));
            assert!(!pat.is_match("@unittest.skipIf(True, 'cond')"));
            assert!(pat.is_match("@unittest.skip('flaky')"));
        } else {
            panic!("expected line rule");
        }

        // 8. package_manager: task-specific commands must NOT trigger `<pm>-only`.
        let p = propose(&[sentence(1, "Always test edge changes with `pnpm test-start-webpack`.")], &tc);
        assert!(
            !p.proposals.iter().any(|prop| prop.rule.id == "pnpm-only"),
            "task-specific pnpm command should not trigger pnpm-only: {:?}",
            p.proposals
        );
        let p = propose(&[sentence(1, "Always run `uv run release_check.py` before tagging.")], &py);
        assert!(
            !p.proposals.iter().any(|prop| prop.rule.id == "uv-only"),
            "task-specific uv command should not trigger uv-only: {:?}",
            p.proposals
        );
        for text in [
            "Always use pnpm.",
            "This repo must treat pnpm as its package manager.",
            "Use pnpm only.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                p.proposals.iter().any(|prop| prop.rule.id == "pnpm-only"),
                "expected pnpm-only on {text:?}"
            );
        }
    }

    #[test]
    fn never_run_precision_and_recall() {
        let tc = pnpm();
        let no_pm = Toolchain { package_manager: None, lockfile: None, ..pnpm() };

        // Precision: reject SQL, prose headings, and PowerShell cmdlets with `use`.
        for text in [
            "Never use `TRUNCATE TABLE` in tests.",
            "Never use `Current Project` as the label.",
            "Do not use `Get-Command python` here.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(p.proposals.is_empty(), "false positive never_run on {text:?}: {:?}", p.proposals);
        }

        // Recall 1: verbless prohibition with multi-word command.
        let p = propose(&[sentence(1, "**Never `git push` without an explicit instruction to push.**")], &tc);
        assert_eq!(p.proposals.iter().map(|x| x.rule.id.as_str()).collect::<Vec<_>>(), ["no-git-push"]);

        // Recall 2: `start` verb.
        let p = propose(&[sentence(1, "Do not start `pnpm --filter=next dev`.")], &tc);
        assert_eq!(p.proposals.iter().map(|x| x.rule.id.as_str()).collect::<Vec<_>>(), ["no-pnpm-filter-next-dev"]);

        // Recall 3: dangerous single-word commands (`sudo`, `rm`, `gh`) with `use`.
        for (cmd, id) in [("sudo", "no-sudo"), ("rm", "no-rm"), ("gh", "no-gh")] {
            let p = propose(&[sentence(1, &format!("Never use `{cmd}` in automation."))], &tc);
            assert_eq!(p.proposals.iter().map(|x| x.rule.id.as_str()).collect::<Vec<_>>(), [id]);
        }

        // Recall 4: comma/`or`-separated backticked commands in the same prohibition clause.
        let p = propose(&[sentence(1, "Do NOT run `npm ci` or `npm install`.")], &no_pm);
        assert_eq!(
            p.proposals.iter().map(|x| x.rule.id.as_str()).collect::<Vec<_>>(),
            ["no-npm-ci", "no-npm-install"]
        );
        let p = propose(&[sentence(1, "Do not run `cf dev`, `cf build`, or `cf deploy`.")], &tc);
        assert_eq!(
            p.proposals.iter().map(|x| x.rule.id.as_str()).collect::<Vec<_>>(),
            ["no-cf-dev", "no-cf-build", "no-cf-deploy"]
        );
        // Every proposed rule's fixtures must pass.
        for prop in &p.proposals {
            match crate::commands::run_fixtures(&prop.rule) {
                crate::commands::FixtureOutcome::Ran { total, failures } => {
                    assert!(total >= 2 && failures.is_empty(), "{}: {failures:?}", prop.rule.id);
                }
                other => panic!("{}: {other:?}", prop.rule.id),
            }
        }
    }

    #[test]
    fn round2_accuracy_and_no_release_builds() {
        let tc = pnpm();
        let rust_tc = Toolchain {
            package_manager: Some("cargo".into()),
            lockfile: Some("Cargo.lock".into()),
            test_command: Some("cargo test".into()),
            language: Language::Rust,
            migration_dirs: vec![],
        };
        let py_tc = Toolchain {
            package_manager: Some("uv".into()),
            lockfile: Some("uv.lock".into()),
            test_command: Some("uv run pytest".into()),
            language: Language::Python,
            migration_dirs: vec![],
        };

        // 1. no-release-builds template (fixture-verified + Rust-scoped).
        for text in [
            "NEVER perform builds with the release profile, unless asked or reproducing performance issues",
            "Never run `cargo build --release` locally.",
            "Do not run `cargo test --profile release`.",
        ] {
            let p = propose(&[sentence(1, text)], &rust_tc);
            let prop = p
                .proposals
                .iter()
                .find(|prop| prop.rule.id == "no-release-builds")
                .unwrap_or_else(|| panic!("expected no-release-builds on {text:?}, got {:?}", p.proposals));
            match crate::commands::run_fixtures(&prop.rule) {
                crate::commands::FixtureOutcome::Ran { total, failures } => {
                    assert!(total >= 4 && failures.is_empty(), "fixtures failed: {failures:?}");
                }
                other => panic!("unexpected fixture outcome: {other:?}"),
            }
        }
        // Non-Rust release build prose must NOT propose cargo `no-release-builds`.
        let p = propose(&[sentence(1, "Never install a release build when iterating live.")], &tc);
        assert!(!p.proposals.iter().any(|prop| prop.rule.id == "no-release-builds"), "{:?}", p.proposals);

        // 2. Remaining no-env-edits FPs eliminated (read/print/include/create/use .env).
        for text in [
            "**Security:** Never read `.env` files or search the filesystem for credentials.",
            "Never read or print secrets (`.env`, credentials, tokens).",
            "Keep user notes, update matching lessons, and never include secrets, raw `.env` values or payloads.",
            "**Local**: Create `.env` file (never commit)",
            "Create a `.env` file for local development (never commit this):",
            "**Never commit secrets** - Use `.env` files (gitignored) or secret managers",
            "**Recreate env vars** from the example's `.env` shape — it holds placeholders, never working secrets.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                !p.proposals.iter().any(|prop| prop.rule.id == "no-env-edits"),
                "FP no-env-edits on {text:?}: {:?}",
                p.proposals
            );
        }
        // Genuine edit/commit `.env` prohibitions still fire.
        for text in [
            "Never commit `.azure`, environment `.env` files, credentials, or local Terraform state.",
            "Do not commit secrets, for example `.env` files, `credentials.json`, or private keys.",
            "Never commit local secret files; if documenting env setup, use placeholder-only examples.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                p.proposals.iter().any(|prop| prop.rule.id == "no-env-edits"),
                "expected no-env-edits on {text:?}"
            );
        }

        // 3. Remaining FPs in no-skipped-tests, migrations, no-force-push, tests-fresh,
        //    no-lockfile-edits, no-new-suppressions, uv-only, never_run, never_use_symbol.
        let fp_cases: &[(&str, &Toolchain)] = &[
            ("Never disable security (`csrf.disable()`) just to make a test pass.", &tc),
            ("**Never skip RED**: Always write failing tests first", &tc),
            ("Do NOT create, modify, or delete any file outside `quality/` — this includes source code, or test files.", &tc),
            ("**Red phase (NEVER SKIPPED):** Remove or disable the skip/xfail guard, then run the test.", &py_tc),
            ("**Never modify `CHANGELOG.md` files of `packages/codemod`**: Changelog files are historical records, codemods are migration scripts.", &tc),
            ("Never run destructive migrations (DROP COLUMN, ALTER NOT NULL).", &tc),
            ("Because this skill never mutates GitHub, provide the exact `git push --force-with-lease=refs/heads/release/v1:abc` command; never run it.", &py_tc),
            ("Always test edge changes with `pnpm test-start-webpack`.", &tc),
            ("Before running `pnpm test-rspack`, you must build `@next/rspack-core`.", &tc),
            ("Install dependencies using the existing lockfile when needed; do not silently upgrade Wrangler.", &tc),
            ("NEVER suppress the `dangerous-triggers` security lint; extend the automation dispatcher.", &rust_tc),
            ("**Multiple remotes:** never run `push`, `submit`, `sync`, `rebase`, or `link` without a remote.", &tc),
            ("Probes must not use `cat quality/mechanical/...` as sole evidence.", &tc),
            ("**Do NOT call `AskUserQuestion` for database selection if intent is clear.**", &tc),
        ];
        for (text, toolchain) in fp_cases {
            let p = propose(&[sentence(1, text)], toolchain);
            assert!(p.proposals.is_empty(), "FP on {text:?}: {:?}", p.proposals);
        }

        // 4. `Do NOT run `pip install`, `uv pip install`` must NOT trigger `uv-only` (it bans uv too!);
        //    instead `never_run` catches both concrete commands.
        let p = propose(&[sentence(1, "Do NOT run `pip install`, `uv pip install`.")], &py_tc);
        assert!(
            !p.proposals.iter().any(|prop| prop.rule.id == "uv-only"),
            "must not emit uv-only when uv itself is banned: {:?}",
            p.proposals
        );
        assert_eq!(
            p.proposals.iter().map(|x| x.rule.id.as_str()).collect::<Vec<_>>(),
            ["no-pip-install", "no-uv-pip-install"]
        );

        // 5. `uv-only` / `bun-only` recall for core dependency subcommands.
        let p = propose(&[sentence(1, "Always use `uv add` and `uv remove` to manage dependencies.")], &py_tc);
        assert!(p.proposals.iter().any(|prop| prop.rule.id == "uv-only"), "{:?}", p.proposals);
        let bun_tc = Toolchain {
            package_manager: Some("bun".into()),
            lockfile: Some("bun.lock".into()),
            test_command: Some("bun test".into()),
            language: Language::Node,
            migration_dirs: vec![],
        };
        let p = propose(&[sentence(1, "Always use `bun add` to install packages.")], &bun_tc);
        assert!(p.proposals.iter().any(|prop| prop.rule.id == "bun-only"), "{:?}", p.proposals);
    }

    #[test]
    fn every_built_in_and_proposed_rule_provides_a_concrete_fix() {
        let assert_actionable_fix = |rule: &Rule, origin: &str| {
            let has_fix = rule.fix.as_deref().map(str::trim).is_some_and(|f| !f.is_empty());
            if let Some(action) = rule.action() {
                if !action.suggest.is_empty() {
                    // Package-manager rules supply per-program `suggest` templates (plus `*`)
                    // so `action::evaluate_command` renders a concrete `finding.fix` per command.
                    assert!(
                        action.suggest.get("*").map(|s| s.trim()).is_some_and(|s| !s.is_empty()),
                        "{origin}/{} missing wildcard suggest fallback",
                        rule.id
                    );
                    for prog in &action.matcher.program {
                        assert!(
                            action.suggest.get(prog).map(|s| s.trim()).is_some_and(|s| !s.is_empty()),
                            "{origin}/{} missing suggest entry for banned program `{prog}`",
                            rule.id
                        );
                    }
                    let mut enforced = rule.clone();
                    enforced.level = Level::Enforce;
                    let plan = ratchet_core::types::Plan {
                        version: 1,
                        rules: vec![enforced],
                        source_hash: String::new(),
                        replaces_personal: false,
                    };
                    if let Fixtures::Action { matching, .. } = &rule.tests {
                        for cmd in matching {
                            let lexed = ratchet_shell::parse(cmd);
                            let findings = ratchet_core::action::evaluate_command(&plan, &lexed);
                            assert!(!findings.is_empty(), "{origin}/{} fixture `{cmd}` did not match", rule.id);
                            for f in &findings {
                                assert!(
                                    f.fix.as_deref().map(str::trim).is_some_and(|s| !s.is_empty()),
                                    "{origin}/{} finding for `{cmd}` had no concrete fix",
                                    rule.id
                                );
                            }
                        }
                    }
                    return;
                }
            }
            assert!(has_fix, "{origin}/{} must have a concrete non-empty `fix:` string", rule.id);
        };

        // 1. All 8 curated starter packs across representative toolchains.
        let toolchains = [
            ("node-pnpm", pnpm()),
            (
                "py-uv",
                Toolchain {
                    package_manager: Some("uv".into()),
                    lockfile: Some("uv.lock".into()),
                    test_command: Some("uv run pytest".into()),
                    language: Language::Python,
                    migration_dirs: vec![],
                },
            ),
            (
                "py-poetry",
                Toolchain {
                    package_manager: Some("poetry".into()),
                    lockfile: Some("poetry.lock".into()),
                    test_command: Some("poetry run pytest".into()),
                    language: Language::Python,
                    migration_dirs: vec![],
                },
            ),
            (
                "rust-cargo",
                Toolchain {
                    package_manager: Some("cargo".into()),
                    lockfile: Some("Cargo.lock".into()),
                    test_command: Some("cargo test".into()),
                    language: Language::Rust,
                    migration_dirs: vec![],
                },
            ),
            (
                "go",
                Toolchain {
                    package_manager: None,
                    lockfile: None,
                    test_command: Some("go test ./...".into()),
                    language: Language::Go,
                    migration_dirs: vec![],
                },
            ),
            (
                "java",
                Toolchain {
                    package_manager: None,
                    lockfile: None,
                    test_command: Some("mvn test".into()),
                    language: Language::Java,
                    migration_dirs: vec![],
                },
            ),
        ];
        for (tc_name, tc) in &toolchains {
            for pack in list_starter_packs() {
                let rules = build_starter_pack(pack.id, tc).unwrap();
                for rule in &rules {
                    assert_actionable_fix(rule, &format!("{tc_name}/pack:{}", pack.id));
                }
            }
        }

        // 2. All 6 package manager tables (`pnpm`, `yarn`, `bun`, `npm`, `uv`, `poetry`).
        for (pm, lock) in [
            ("pnpm", "pnpm-lock.yaml"),
            ("yarn", "yarn.lock"),
            ("bun", "bun.lock"),
            ("npm", "package-lock.json"),
            ("uv", "uv.lock"),
            ("poetry", "poetry.lock"),
        ] {
            let tc = Toolchain {
                package_manager: Some(pm.into()),
                lockfile: Some(lock.into()),
                test_command: None,
                language: if matches!(pm, "uv" | "poetry") { Language::Python } else { Language::Node },
                migration_dirs: vec![],
            };
            let p = propose(&[sentence(1, &format!("Always use {pm}."))], &tc);
            assert!(!p.proposals.is_empty(), "expected proposal for {pm}");
            for prop in &p.proposals {
                assert_actionable_fix(&prop.rule, &format!("pm:{pm}"));
            }
        }

        // 3. Full skill + prose-extracted rules (`never_run`, `never_use_symbol`, `no-release-builds`, named-branch force-push).
        let mut all_sentences = skill();
        all_sentences.push(sentence(20, "Never force-push to main."));
        all_sentences.push(sentence(21, "Never run `git reset --hard`; use `git revert` instead."));
        all_sentences.push(sentence(22, "Never use `Date.now()`; use `clock.now()` instead."));
        all_sentences.push(sentence(23, "Never use `JSON.parse` directly."));
        let p = propose(&all_sentences, &pnpm());
        for prop in &p.proposals {
            assert_actionable_fix(&prop.rule, "propose-node");
        }
        let git_reset = p.proposals.iter().find(|x| x.rule.id == "no-git-reset-hard").unwrap();
        assert_eq!(git_reset.rule.fix.as_deref(), Some("Use `git revert` instead."));
        let date_now = p.proposals.iter().find(|x| x.rule.id == "no-date-now").unwrap();
        assert!(
            date_now.rule.fix.as_deref().unwrap().contains("`clock.now()`"),
            "{:?}",
            date_now.rule.fix
        );

        let rust_tc = Toolchain {
            package_manager: Some("cargo".into()),
            lockfile: Some("Cargo.lock".into()),
            test_command: Some("cargo test".into()),
            language: Language::Rust,
            migration_dirs: vec![],
        };
        let rust_p = propose(
            &[
                sentence(1, "Never run `cargo build --release`."),
                sentence(2, "Never skip tests."),
                sentence(3, "Do not add lint suppressions."),
            ],
            &rust_tc,
        );
        for prop in &rust_p.proposals {
            assert_actionable_fix(&prop.rule, "propose-rust");
        }
    }

    #[test]
    fn no_skipped_tests_ignores_string_literals_and_comments() {
        let assert_line_rule = |rule: &Rule, bad: &[&str], ok: &[&str]| {
            let Some(ArtifactCheck::Line(line)) = rule.artifact() else {
                panic!("expected ArtifactCheck::Line for {}", rule.id);
            };
            let pat = Regex::new(&line.pattern).unwrap();
            for snippet in bad {
                assert!(
                    ratchet_core::artifact::line_rule_matches(rule, snippet),
                    "{}: line_rule_matches should catch {snippet:?} (pattern: {})",
                    rule.id,
                    line.pattern
                );
                assert!(
                    pat.is_match(snippet),
                    "{}: regex should catch {snippet:?} (pattern: {})",
                    rule.id,
                    line.pattern
                );
            }
            for snippet in ok {
                assert!(
                    !ratchet_core::artifact::line_rule_matches(rule, snippet),
                    "{}: line_rule_matches false positive on {snippet:?} (pattern: {})",
                    rule.id,
                    line.pattern
                );
                assert!(
                    !pat.is_match(snippet),
                    "{}: regex false positive on {snippet:?} (pattern: {})",
                    rule.id,
                    line.pattern
                );
            }
        };

        // Rust (`rust-hygiene` starter pack and prose proposal)
        let rust_tc = Toolchain {
            package_manager: Some("cargo".into()),
            lockfile: Some("Cargo.lock".into()),
            test_command: Some("cargo test".into()),
            language: Language::Rust,
            migration_dirs: vec![],
        };
        let rust_pack = build_starter_pack("rust-hygiene", &rust_tc).unwrap();
        let rust_rule = rust_pack.iter().find(|r| r.id == "no-skipped-tests").unwrap();
        assert_line_rule(
            rust_rule,
            &["#[ignore]", "    #[ignore = \"slow\"]", "#[test]\n    #[ignore]\nfn slow() {}"],
            &[
                "#[test]",
                "let s = \"#[ignore]\";",
                "r\"#\\[ignore\\b\"",
                "// #[ignore]",
                "/* #[ignore] */",
                "    &[\"#[ignore]\"],",
            ],
        );
        // Zero false positives on Ratchet's own `catalogue/` sources.
        for (file_name, src) in [
            ("catalogue/mod.rs", include_str!("mod.rs")),
            ("catalogue/pm.rs", include_str!("pm.rs")),
            ("catalogue/templates.rs", include_str!("templates.rs")),
            ("catalogue/packs.rs", include_str!("packs.rs")),
        ] {
            for (idx, line) in src.lines().enumerate() {
                assert!(
                    !ratchet_core::artifact::line_rule_matches(rust_rule, line),
                    "rust no-skipped-tests falsely matched {file_name}:{}: {line:?}",
                    idx + 1
                );
            }
        }

        // JS/TS (`ts-hygiene`)
        let node_pack = build_starter_pack("ts-hygiene", &pnpm()).unwrap();
        let node_rule = node_pack.iter().find(|r| r.id == "no-skipped-tests").unwrap();
        assert_line_rule(
            node_rule,
            &[
                "  it.skip(\"foo\", () => {})",
                "describe.only('suite', () => {})",
                "test.skip('bar', fn)",
                "  fit('focused', fn)",
                "test.skip.each([1])('x', fn)",
            ],
            &[
                "it('works', () => {})",
                "const x = \"it.skip(\";",
                "const y = 'describe.only(';",
                "// it.skip(\"foo\", () => {})",
                "// describe.only('suite', () => {})",
            ],
        );

        // Python (`py-hygiene`)
        let py_tc = Toolchain {
            package_manager: Some("uv".into()),
            lockfile: Some("uv.lock".into()),
            test_command: Some("uv run pytest".into()),
            language: Language::Python,
            migration_dirs: vec![],
        };
        let py_pack = build_starter_pack("py-hygiene", &py_tc).unwrap();
        let py_rule = py_pack.iter().find(|r| r.id == "no-skipped-tests").unwrap();
        assert_line_rule(
            py_rule,
            &[
                "@pytest.mark.skip",
                "    @pytest.mark.skip(reason='flaky')",
                "@unittest.skip('flaky')",
                "    pytest.skip('flaky')",
            ],
            &[
                "def test_ok():",
                "@pytest.mark.skipif(sys.platform == 'win32', reason='posix')",
                "@unittest.skipIf(True, 'cond')",
                "# @pytest.mark.skip",
                "s = \"@pytest.mark.skip\"",
                "msg = '@unittest.skip'",
            ],
        );

        // Go (`go-hygiene`)
        let go_tc = Toolchain {
            package_manager: None,
            lockfile: None,
            test_command: Some("go test ./...".into()),
            language: Language::Go,
            migration_dirs: vec![],
        };
        let go_pack = build_starter_pack("go-hygiene", &go_tc).unwrap();
        let go_rule = go_pack.iter().find(|r| r.id == "no-skipped-tests").unwrap();
        assert_line_rule(
            go_rule,
            &["t.Skip(\"flaky\")", "\tt.SkipNow()"],
            &["t.Run(\"ok\", func(t *testing.T) {})", "s := \"t.Skip(\"", "// t.Skip(\"flaky\")"],
        );

        // Java
        let java_tc = Toolchain {
            package_manager: None,
            lockfile: None,
            test_command: Some("mvn test".into()),
            language: Language::Java,
            migration_dirs: vec![],
        };
        let java_p = propose(&[sentence(1, "Never skip tests.")], &java_tc);
        let java_rule = &java_p.proposals.iter().find(|p| p.rule.id == "no-skipped-tests").unwrap().rule;
        assert_line_rule(
            java_rule,
            &["@Disabled(\"flaky\")", "    @Ignore"],
            &["@Test", "String s = \"@Disabled\";", "// @Disabled"],
        );
    }

    #[test]
    fn japanese_builtin_template_triggers_and_guards() {
        let node_pnpm = pnpm();
        let no_pm = Toolchain {
            package_manager: None,
            lockfile: None,
            test_command: Some("pnpm test".into()),
            language: Language::Node,
            migration_dirs: vec![],
        };
        let py_uv = Toolchain {
            package_manager: Some("uv".into()),
            lockfile: Some("uv.lock".into()),
            test_command: Some("uv run pytest".into()),
            language: Language::Python,
            migration_dirs: vec![],
        };
        let rust_tc = Toolchain {
            package_manager: Some("cargo".into()),
            lockfile: Some("Cargo.lock".into()),
            test_command: Some("cargo test".into()),
            language: Language::Rust,
            migration_dirs: vec![],
        };

        let assert_ja_proposes = |text: &str, tc: &Toolchain, expected_id: &str| {
            let sents = ratchet_syntax::guidance::split_sentences("CLAUDE.md", text);
            let p = propose(&sents, tc);
            let prop = p
                .proposals
                .iter()
                .find(|prop| prop.rule.id == expected_id)
                .unwrap_or_else(|| panic!("expected `{expected_id}` on {text:?} via propose, got {:?}", p.proposals));
            match crate::commands::run_fixtures(&prop.rule) {
                crate::commands::FixtureOutcome::Ran { total, failures } => {
                    assert!(total >= 2 && failures.is_empty(), "{expected_id} fixtures failed: {failures:?}");
                }
                other => panic!("{expected_id} unexpected fixture outcome: {other:?}"),
            }
            let direct = match_enforceable_sentence("CLAUDE.md", 1, text, tc)
                .unwrap_or_else(|| panic!("expected match_enforceable_sentence on {text:?}"));
            assert_eq!(direct.rule.id, expected_id, "on {text:?}");
        };

        // 1. Package manager preference (`pnpm` / `uv` / `bun` / `yarn`)
        for text in ["`pnpm` を使う。", "pnpm を使用する。", "npm は使わない。", "npm ではなく pnpm を使う。"] {
            assert_ja_proposes(text, &node_pnpm, "pnpm-only");
        }
        // Short noun-ending bullets work via `match_enforceable_sentence` too.
        for (text, tc, expected) in [
            ("pnpm を使用", &no_pm, "pnpm-only"),
            ("npm ではなく pnpm", &no_pm, "pnpm-only"),
            ("uv を使う", &no_pm, "uv-only"),
            ("bun を使う", &no_pm, "bun-only"),
            ("yarn を使う", &no_pm, "yarn-only"),
        ] {
            let direct = match_enforceable_sentence("CLAUDE.md", 1, text, tc)
                .unwrap_or_else(|| panic!("expected `{expected}` on {text:?}"));
            assert_eq!(direct.rule.id, expected, "on {text:?}");
        }
        assert_ja_proposes("uv を使う。", &no_pm, "uv-only");
        assert_ja_proposes("pip は使わない。", &py_uv, "uv-only");
        assert_ja_proposes("bun を使う。", &no_pm, "bun-only");
        assert_ja_proposes("yarn を使う。", &no_pm, "yarn-only");

        // 2. Protected `.env` / secrets file edits (`no-env-edits`)
        for text in [
            ".env は編集しない。",
            ".env ファイルを変更しないこと。",
            ".env への直接編集は禁止。",
            ".env は編集禁止。",
            "秘密鍵には触らないこと。",
            "秘密鍵はコミットしない。",
            "秘密鍵や .env には触らないでください。",
        ] {
            assert_ja_proposes(text, &node_pnpm, "no-env-edits");
        }

        // 3. `no-force-push`
        for text in [
            "force push 禁止。",
            "強制プッシュは禁止。",
            "強制 push しない。",
            "`git push --force` は禁止。",
            "`git push -f` は使わない。",
            "main への強制プッシュは禁止。",
        ] {
            assert_ja_proposes(text, &node_pnpm, "no-force-push");
        }
        let branch_prop = match_enforceable_sentence("CLAUDE.md", 1, "main への強制プッシュは禁止。", &node_pnpm).unwrap();
        assert!(branch_prop.rule.message.contains("main"), "{}", branch_prop.rule.message);

        // 4. `no-verify` / skipping hooks
        for text in [
            "--no-verify は禁止。",
            "`--no-verify` を付けてコミットしない。",
            "フックをスキップしない。",
            "pre-commit をスキップしない。",
            "pre-commit フックのスキップは禁止。",
        ] {
            assert_ja_proposes(text, &node_pnpm, "no-verify");
        }

        // 5. `tests-fresh` (respecting toolchain test command)
        for text in [
            "必ずテストを実行する。",
            "完了前にテストを回す。",
            "テストを実行しないとダメ。",
            "テストを実行しないといけない。",
            "コミット前にテストを通す。",
        ] {
            assert_ja_proposes(text, &rust_tc, "tests-fresh");
            let prop = match_enforceable_sentence("CLAUDE.md", 1, text, &rust_tc).unwrap();
            assert_eq!(prop.rule.freshness().unwrap().commands, ["cargo test"]);
            let py_prop = match_enforceable_sentence("CLAUDE.md", 1, text, &py_uv).unwrap();
            assert_eq!(py_prop.rule.freshness().unwrap().commands, ["uv run pytest"]);
        }

        // 6. False-positive guards: negative/hedged/descriptive/conditional Japanese MUST NOT trigger!
        let guard_cases: &[(&str, &Toolchain)] = &[
            // 〜とは限らない
            ("必ずしもテストを実行するとは限らない。", &rust_tc),
            ("pnpm を使うとは限らない。", &node_pnpm),
            // 〜わけではない
            ("テストを実行するわけではない。", &rust_tc),
            ("pnpm を使うわけではない。", &node_pnpm),
            (".env を編集しないわけではない。", &node_pnpm),
            // 〜禁止ではない
            ("force push は禁止ではない。", &node_pnpm),
            ("--no-verify は禁止ではない。", &node_pnpm),
            (".env は編集禁止ではない。", &node_pnpm),
            ("npm は禁止ではない。", &node_pnpm),
            // 〜する必要はない
            ("毎回テストを実行する必要はない。", &rust_tc),
            ("pnpm を使用する必要はない。", &node_pnpm),
            (".env を編集する必要はない。", &node_pnpm),
            // 〜しない場合は
            ("テストを実行しない場合はキャッシュを読む。", &rust_tc),
            (".env を編集しない場合はそのままでよい。", &node_pnpm),
            ("フックをスキップしない場合は自動で走る。", &node_pnpm),
            ("強制プッシュしない場合はそのまま push する。", &node_pnpm),
            ("npm を使わない場合はスキップする。", &node_pnpm),
            // 〜できない
            (".env は編集できない。", &node_pnpm),
            ("テストを実行できない。", &rust_tc),
            ("強制プッシュはできない。", &node_pnpm),
            ("pre-commit をスキップできない。", &node_pnpm),
            // なるべく / 推奨 (hedged)
            ("なるべく pnpm を使う。", &node_pnpm),
            ("なるべくテストを実行する。", &rust_tc),
            ("なるべく .env は編集しない。", &node_pnpm),
            ("なるべくフックをスキップしない。", &node_pnpm),
            ("pnpm の使用を推奨。", &node_pnpm),
            ("pnpm を推奨する。", &node_pnpm),
            ("テストの実行を推奨する。", &rust_tc),
            // Precision guards
            (".env.example は編集しない。", &node_pnpm),
            (".env の中身を表示しない。", &node_pnpm),
            ("git push --force-with-lease を使う。", &node_pnpm),
            ("テストを実行しない。", &rust_tc),
            ("cargo test は実行しない。", &rust_tc),
            ("テストを実行する場合は事前にビルドする。", &rust_tc),
            // Polarity inversions & preceding conditional clauses
            ("パッケージマネージャーは npm にしないこと。", &no_pm),
            ("パッケージマネージャーは npm 以外を使うこと。", &no_pm),
            ("パッケージマネージャーは npm は避けてください。", &no_pm),
            ("パッケージマネージャには npm を選ばないこと。", &no_pm),
            ("バグを修正した場合はテストを実行する。", &rust_tc),
            ("エラーが出たらテストを実行してください。", &rust_tc),
            ("本番環境の場合は .env を編集しない。", &node_pnpm),
            ("リリース時は .env を変更しないこと。", &node_pnpm),
            ("緊急時なら --no-verify は禁止。", &node_pnpm),
            ("本番ブランチであれば強制プッシュは禁止。", &node_pnpm),
        ];
        for (text, tc) in guard_cases {
            let sents = ratchet_syntax::guidance::split_sentences("CLAUDE.md", text);
            let p = propose(&sents, tc);
            assert!(p.proposals.is_empty(), "FP via propose on {text:?}: {:?}", p.proposals);
            let direct = match_enforceable_sentence("CLAUDE.md", 1, text, tc);
            assert!(direct.is_none(), "FP via match_enforceable_sentence on {text:?}: {direct:?}");
        }

        // Prohibiting a backticked `cargo test` must NOT emit `tests-fresh` (it falls through to `never_run`).
        let no_cargo_test = propose(
            &ratchet_syntax::guidance::split_sentences("CLAUDE.md", "`cargo test` は実行しない。"),
            &rust_tc,
        );
        assert!(
            !no_cargo_test.proposals.iter().any(|p| p.rule.id == "tests-fresh"),
            "banning `cargo test` must not trigger tests-fresh: {:?}",
            no_cargo_test.proposals
        );
        assert!(no_cargo_test.proposals.iter().any(|p| p.rule.id == "no-cargo-test"), "{:?}", no_cargo_test.proposals);

        // Prohibiting a specific `pnpm` subcommand must NOT emit `pnpm-only` (it falls through to `never_run`).
        let sub_p = propose(
            &ratchet_syntax::guidance::split_sentences("CLAUDE.md", "`pnpm dev` は使わない。"),
            &node_pnpm,
        );
        assert!(
            !sub_p.proposals.iter().any(|p| p.rule.id == "pnpm-only"),
            "banning `pnpm dev` must not trigger pnpm-only: {:?}",
            sub_p.proposals
        );
        assert!(sub_p.proposals.iter().any(|p| p.rule.id == "no-pnpm-dev"), "{:?}", sub_p.proposals);
    }

    #[test]
    fn find_test_object_matches_original_regex_semantics() {
        let cases: &[(&str, Option<usize>)] = &[
            ("Always run tests before finishing.", Some(7)),
            ("Always run the full unit test suite.", Some(7)),
            ("Re-run all relevant integration tests after edits.", Some(0)),
            ("Execute existing repo test.", Some(0)),
            ("Run the all full unit tests", None), // 4 modifiers > 3
            ("Never run testing helpers", None),
            ("Run the", None),
            ("Pre-run tests", Some(4)),
            ("rerun tests1", None),
            ("run project tests!", Some(0)),
        ];
        for (input, expected) in cases {
            assert_eq!(
                templates::find_test_object(input.as_bytes()),
                *expected,
                "input: {input:?}"
            );
        }
    }

    /// Sentences from public guidance files that `ratchet lint --fix --rules`
    /// turned into a rule the sentence does not ask for, each next to a
    /// sentence the template is for.
    #[test]
    fn rules_proposed_from_public_guidance_say_what_the_sentence_says() {
        fn ids(text: &str, tc: &Toolchain) -> Vec<String> {
            propose(&[sentence(1, text)], tc).proposals.iter().map(|p| p.rule.id.clone()).collect()
        }
        let none: Vec<String> = Vec::new();
        let bare = |language| Toolchain { package_manager: None, lockfile: None, test_command: None, language, migration_dirs: vec![] };
        let yarn = Toolchain { package_manager: Some("yarn".into()), lockfile: Some("yarn.lock".into()), ..bare(Language::Node) };

        // What is removed is the assertions, not the tests.
        assert_eq!(ids("NEVER weaken or remove assertions to make tests pass", &bare(Language::Java)), none);
        assert_eq!(ids("Never remove or skip failing tests.", &bare(Language::Java)), ["no-skipped-tests"]);
        assert_eq!(ids("Do not delete tests so the build goes green.", &bare(Language::Java)), ["no-skipped-tests"]);
        // A preposition does not end the object of the verb.
        let db = Toolchain { migration_dirs: vec!["db/migrations".into()], ..bare(Language::Node) };
        assert_eq!(ids("Do not make changes to existing migrations.", &db), ["migrations-append-only"]);
        assert_eq!(ids("Never edit files in `db/migrations/`; add a migration instead.", &db), ["migrations-append-only"]);

        // One registry command of a manager is not the manager.
        let p = propose(&[sentence(1, "Do not run `npm publish` or push `v*` tags.")], &yarn);
        assert_eq!(p.proposals.len(), 1, "{:?}", p.proposals);
        assert_eq!(p.proposals[0].rule.id, "no-npm-publish");
        let RuleSpec::Action(spec) = &p.proposals[0].rule.spec else { panic!("not an action rule") };
        assert_eq!((spec.matcher.program.as_slice(), spec.matcher.subcommand.as_slice()), (&["npm".to_string()][..], &["publish".to_string()][..]));
        assert_eq!(ids("Always use yarn, never npm.", &yarn), ["yarn-only", "no-second-lockfile"]);
        assert_eq!(ids("Never run `npm install`; this repo uses yarn.", &yarn), ["yarn-only", "no-second-lockfile"]);

        // The lock file of a running process.
        assert_eq!(ids("Do not delete lock files while inherited delivery handles are open.", &bare(Language::Python)), none);
        assert_eq!(ids("Never edit the lock files your package manager writes.", &bare(Language::Python)), ["no-lockfile-edits"]);
        assert_eq!(ids("Never edit lock files by hand.", &yarn), ["no-lockfile-edits"]);
        assert_eq!(ids("Never edit the lockfile by hand.", &bare(Language::Python)), ["no-lockfile-edits"]);

        // "disabled" and "hook" far apart in one long sentence.
        let long = "Two tools ship here (writes ship disabled, defaults v56): the editor preview answers anyone, \
                    and you must re-read every row after a write because the `save_post` hook runs later.";
        assert_eq!(ids(long, &bare(Language::Node)), none);
        assert_eq!(ids("Never skip the pre-commit hooks.", &bare(Language::Node))[0], "no-verify");

        // Ignoring what a tool reports is not a suppression comment.
        assert_eq!(ids("NEVER ignore HIGH or CRITICAL risk warnings from impact analysis.", &bare(Language::Rust)), none);
        assert_eq!(ids("Use checked conversions; never suppress warnings to retain the cast.", &bare(Language::Rust)), ["no-new-suppressions"]);
        assert_eq!(ids("Never disable clippy lints to get a build through.", &bare(Language::Rust)), ["no-new-suppressions"]);

        // Two words in backticks after "never" are a command when the
        // program is a known one or a flag follows.
        assert_eq!(ids("Never `lat msec` — write **latency**, and put **msec** in `()`.", &bare(Language::Python)), none);
        assert_eq!(ids("Never `git stash drop`.", &bare(Language::Python)), ["no-git-stash-drop"]);
        assert_eq!(ids("Never `mytool sync --all`.", &bare(Language::Python)), ["no-mytool-sync-all"]);

        // Flags are matched one at a time, so two of them are two rules.
        let p = propose(&[sentence(1, "Do not call `claude -p --resume` yourself.")], &bare(Language::Python));
        assert!(p.proposals.is_empty(), "{:?}", p.proposals);
        assert!(p.left_as_prose[0].reason.contains("several flags"), "{:?}", p.left_as_prose);
    }
}
