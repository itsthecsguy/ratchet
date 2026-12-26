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

mod asked;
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
///
/// The branch in front matches nothing: no place is a word boundary and none.
/// It may start and end with any byte, so the regex crate does not collect the
/// literals of `pattern` for a prefilter, which this build has not got (no
/// `perf-literal`) and which took most of the time: `(?i)\b(?:unless|until)\b`
/// compiles in 17 µs, not 130. `^` and `$` keep an anchored pattern anchored.
pub(super) fn compile_re(pattern: &str) -> BytesRegex {
    BytesRegexBuilder::new(&format!(r"^\b\B(?s:.)$|(?:{pattern})"))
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
    let Some((first, rest)) = needle.split_first() else { return true };
    let Some(last) = h.len().checked_sub(needle.len()) else { return false };
    // Most places are ruled out by one byte.
    let (lower, upper) = (first.to_ascii_lowercase(), first.to_ascii_uppercase());
    h[..=last]
        .iter()
        .enumerate()
        .any(|(i, b)| (*b == lower || *b == upper) && h[i + 1..i + needle.len()].eq_ignore_ascii_case(rest))
}

#[inline]
pub(super) fn any_ascii_ci(haystack: &str, needles: &[&[u8]]) -> bool {
    needles.iter().any(|n| contains_ascii_ci(haystack, n))
}

/// Which pairs of neighbouring bytes a text holds, by their low five bits (the
/// same for both cases of a letter). A text without one of the pairs of a word
/// does not hold the word, so most sentences need no search at all.
pub(super) struct Pairs([u64; 16]);

impl Pairs {
    pub(super) fn of(text: &str) -> Self {
        let mut bits = [0; 16];
        for (at, bit) in Self::places(text.as_bytes()) {
            bits[at] |= bit;
        }
        Self(bits)
    }

    /// `false`: `word` is not in the text, in any ASCII case.
    pub(super) fn may_hold(&self, word: &[u8]) -> bool {
        Self::places(word).all(|(at, bit)| self.0[at] & bit != 0)
    }

    fn places(bytes: &[u8]) -> impl Iterator<Item = (usize, u64)> + '_ {
        bytes.windows(2).map(|w| {
            let pair = usize::from(w[0] & 31) << 5 | usize::from(w[1] & 31);
            (pair >> 6, 1 << (pair & 63))
        })
    }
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
    b.secret_reads();
    b.build_hygiene();
    b.never_push_to();
    b.ask_first();
    b.sign_off();
    b.never_edit();
    b.generated_paths();
    b.never_run();
    b.never_use_symbol();
    b.into_proposals()
}

/// The sentences that would give a rule if they read as an instruction, which
/// `propose` passes over: without this nothing says so. Leaves out those
/// under `<!-- ratchet: advice -->` and those whose rule is there already.
pub fn unread(sentences: &[Sentence], tc: &Toolchain, have: &[Proposal]) -> Vec<LeftAsProse> {
    sentences
        .iter()
        .filter(|s| !(s.normative || s.hedged || s.advice))
        .filter_map(|s| {
            let rule = match_enforceable_sentence(&s.source, s.line, &s.text, tc)?.rule;
            // `src/api.ts` of "`src/api.ts` is generated. Do not edit." is in a rule.
            let known = have.iter().any(|p| p.rule.id == rule.id || (p.rule.from.source == s.source && p.rule.from.line == Some(s.line)));
            (!known).then(|| LeftAsProse {
                source: s.source.clone(),
                line: s.line,
                text: s.text.clone(),
                reason: format!("{UNREAD}; if it is one, say so (`Always ...`, `Never ...`) and it gives `{}`", rule.id),
            })
        })
        .collect()
}

const UNREAD: &str = "does not read as an instruction";

/// The reason of a sentence no template knows, which says nothing.
pub(crate) const NO_TEMPLATE: &str = "no matching check template";

/// Did the guidance say to run a test runner other than the detected test
/// command? tests-fresh then left that sentence as prose, and the starter
/// packs leave out their tests-fresh for the same reason.
pub fn names_another_test_runner(left: &[LeftAsProse]) -> bool {
    left.iter().any(|l| templates::is_other_runner_reason(&l.reason))
}

/// Does the guidance ask for what the starter-pack rule `id` forbids? `left`
/// is what no rule was made from.
pub fn asks_against(left: &[LeftAsProse], id: &str) -> bool {
    left.iter().any(|l| templates::asks_against(&l.reason, id))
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
        alone: false,
        normative: true,
        hedged: false,
        advice: false,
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
    try_pack!(never_push_to);
    try_pack!(ask_first);
    try_pack!(sign_off);
    try_pack!(never_edit);
    try_pack!(generated_paths);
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
            let m = &spec.matcher;
            let mut text = format!("when: run / deny: {}", words(&[&m.program, &m.subcommand, &m.flags]));
            for (key, list) in [("unless", &m.unless), ("on_branch", &m.on_branch)] {
                if !list.is_empty() {
                    text.push_str(&format!(" / {key}: {}", list.join(", ")));
                }
            }
            text
        }
        RuleSpec::Artifact(ArtifactCheck::Line(line)) => {
            format!("when: commit / pattern: {}", line.pattern)
        }
        RuleSpec::Freshness(f) => {
            let before = if f.before.is_empty() { String::new() } else { format!(" / before: {}", f.before.join(", ")) };
            format!("when: finish / require: {}{before}", f.commands.join(", "))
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
    use std::collections::BTreeSet;

    /// The branch `compile_re` puts in front of a pattern changes no match.
    #[test]
    fn a_compiled_pattern_matches_what_it_says() {
        let texts: [&[u8]; 9] = [b"", b"a", b" ", b"\n", b"never", b"Never use it, never.\nnever", b"x never", b"never x", b"\xe2\x80\x94 never\xff"];
        for pattern in [r"(?i)\bnever\b", r"(?i)^never", r"never$", r"^$", r"", r"(?i)^(?P<own>\w*)", r"a|\s|\x{2014}", r"\b", r"\B"] {
            let plain = BytesRegexBuilder::new(pattern).unicode(false).build().unwrap();
            for text in texts {
                let found = |re: &BytesRegex| re.find_iter(text).map(|m| m.range()).collect::<Vec<_>>();
                assert_eq!(found(&compile_re(pattern)), found(&plain), "{pattern} in {text:?}");
            }
        }
        assert_eq!(&compile_re(r"(?P<own>e+)").captures(b"see").unwrap()["own"], b"ee");
    }

    /// The two shortcuts in front of the templates against a plain search.
    #[test]
    fn a_keyword_is_found_in_any_case_and_place() {
        let texts = [
            "",
            "n",
            "Never use NPM; `pnpm install` only.",
            "npnpm",
            "pnpnpm run Pre-Commit",
            "Do not `git push -f`, go.sum",
            "`[HOOKS]` {hooks} @GO\u{2e}SUM lock\u{17f}",
            "ロックファイルは手で編集しない (Pnpm-Lock.yaml)",
        ];
        let mut words: BTreeSet<Vec<u8>> = BTreeSet::new();
        for text in texts {
            let bytes = text.as_bytes();
            for at in 0..bytes.len() {
                for len in 1..=(bytes.len() - at).min(9) {
                    words.insert(bytes[at..at + len].to_vec());
                    words.insert(bytes[at..at + len].to_ascii_uppercase());
                    // The same low bits, another byte.
                    words.insert(bytes[at..at + len].iter().map(|b| b ^ 0x40).collect());
                }
            }
        }
        let mut found = 0;
        for text in texts {
            let pairs = Pairs::of(text);
            for word in &words {
                let expected = text.as_bytes().windows(word.len()).any(|w| w.eq_ignore_ascii_case(word));
                assert_eq!(contains_ascii_ci(text, word), expected, "{word:?} in {text}");
                assert!(!expected || pairs.may_hold(word), "{word:?} in {text}");
                found += usize::from(expected);
            }
        }
        assert!(found > 500, "{found}");
        assert!(!Pairs::of("Never edit the docs").may_hold(b"pnpm"));
    }

    /// The bans most guidance files hold, and the sentences next to them
    /// that a rule must not be made from.
    #[test]
    fn bans_on_editing_a_path_and_on_pushing_to_a_branch() {
        let globs = |text: &str| -> Option<Vec<String>> {
            let found = propose(&[sentence(1, text)], &pnpm());
            let mut out = Vec::new();
            for one in &found.proposals {
                assert_examples_hold(&one.rule, text);
                let m = &one.rule.action().unwrap().matcher;
                out.extend(if m.write.is_empty() { vec![one.rule.id.clone()] } else { m.write.clone() });
            }
            (!out.is_empty()).then_some(out)
        };
        let cases: &[(&str, Option<&[&str]>)] = &[
            ("Do not edit files in `src/generated/`; they are regenerated by `make codegen`.", Some(&["src/generated/**"])),
            ("Never edit `src/generated/` by hand.", Some(&["src/generated/**"])),
            ("**Never modify** anything under `third_party`.", Some(&["third_party/**"])),
            ("Don't touch the `vendor` directory.", Some(&["vendor/**"])),
            ("Never manually edit `src/api/client.gen.ts` (it is generated).", Some(&["src/api/client.gen.ts"])),
            ("Do not edit `gen/**` or `src/my_types/`.", Some(&["gen/**", "src/my_types/**"])),
            // Limited, or not clear enough.
            ("Never edit `src/generated/` without running codegen.", None),
            ("Do not edit files in `src/generated/` unless asked.", Some(&["src/generated/**"])),
            ("Do not edit `src/generated/` (except `README.md`).", None),
            ("Never edit `src/core/` while the server is running.", None),
            ("Do not edit `src/a.ts` and `src/b.ts` in the same commit.", None),
            ("Do not edit `client.ts`.", None),
            ("Do not edit `src/generated`.", None),
            ("Do not edit `path/to/generated/`.", None),
            ("Never edit `../other/`.", None),
            ("Never edit `/etc/hosts`.", None),
            ("Do not edit files like `src/a/`-style paths.", None),
            ("You must edit `src/generated/` never.", None),
            ("Always edit `src/templates/`, never its output.", None),
            ("Never push directly to the `main` branch.", Some(&["no-push-to-main", "no-push-on-main"])),
            ("Do not push to main.", Some(&["no-push-to-main", "no-push-on-main"])),
            ("Never commit or push directly to main/master; open a pull request.", Some(&["no-commit-on-main", "no-push-to-main", "no-push-on-main"])),
            ("**NEVER commit directly to `main`.**", Some(&["no-commit-on-main"])),
            ("Don't commit on develop.", Some(&["no-commit-on-develop"])),
            ("Never commit secrets to main.", None),
            ("Never commit to main unless it is a hotfix.", None),
            ("`src/api/a.gen.ts` and `b.gen.ts` are generated — never edit directly.", Some(&["src/api/a.gen.ts", "src/api/b.gen.ts"])),
            ("**Auto-generated files**: `src/api/a.gen.ts` is auto-generated. Do not edit it by hand.", Some(&["src/api/a.gen.ts"])),
            ("The files `src/a.ts`, `src/b.ts` are generated, do not edit them.", Some(&["src/a.ts", "src/b.ts"])),
            ("`README.md` is generated; never edit it.", None),
            ("`src/api/a.gen.ts` is generated; do not edit it unless codegen is broken.", None),
            ("`src/api/a.gen.ts` is generated by `make gen`; do not edit `make gen`.", None),
            ("Never push to main without a review.", None),
            ("Do not push to main if CI is red.", None),
            ("Never push to `main-backup`.", None),
            ("Never push to the main developer's fork.", None),
            ("Do not push to production on Fridays.", None),
        ];
        for (text, want) in cases {
            let want = want.map(|w| w.iter().map(|g| (*g).to_owned()).collect::<Vec<_>>());
            assert_eq!(globs(text), want, "{text}");
        }
        // In a nested file the path may be relative to it.
        let nested = Sentence { source: "packages/a/CLAUDE.md".into(), ..sentence(1, "Never edit `src/generated/`.") };
        assert!(propose(&[nested], &pnpm()).proposals.is_empty());
        // Migrations keep their own rule.
        let ids: Vec<String> = propose(&[sentence(1, "Never edit files in `db/migrations/`.")], &pnpm()).proposals.into_iter().map(|p| p.rule.id).collect();
        assert_eq!(ids, ["migrations-append-only"]);
        // "Keep tests green" asks for the test run.
        let green = Sentence { normative: true, ..sentence(1, "Keep tests green.") };
        assert_eq!(propose(&[green], &pnpm()).proposals[0].rule.id, "tests-fresh");
    }

    fn assert_examples_hold(rule: &Rule, text: &str) {
        let outcome = crate::commands::run_fixtures(rule);
        assert!(
            matches!(&outcome, crate::commands::FixtureOutcome::Ran { failures, .. } if failures.is_empty()),
            "{text}: {} {outcome:?}",
            rule.id
        );
    }

    /// Each sentence as `init` gets it, through the guidance reader: whether
    /// it counts as an instruction, and where it ends, is part of the test.
    #[test]
    fn sentences_read_from_a_guide() {
        let ids = |text: &str| -> Vec<String> {
            let read = ratchet_syntax::guidance::split_sentences("AGENTS.md", &format!("# Guide\n\n- {text}\n"));
            let found = propose(&read, &pnpm()).proposals;
            for p in &found {
                assert_examples_hold(&p.rule, text);
                assert!(text.contains(&p.rule.from.quote), "{text}: {}", p.rule.from.quote);
                if p.rule.id.starts_with("ask-") {
                    assert_eq!(p.rule.max_level, Some(Level::Ask), "{text}");
                }
            }
            found.into_iter().map(|p| p.rule.id).collect()
        };
        for (text, want) in [
            // Ask first.
            ("Ask before pushing.", &["ask-before-push"][..]),
            ("Ask before you commit.", &["ask-before-commit"]),
            ("Always ask before committing or pushing.", &["ask-before-commit-or-push"]),
            ("Ask me before opening a PR.", &["ask-before-pull-request"]),
            ("Ask the user for permission before every commit.", &["ask-before-commit"]),
            ("**STOP and wait for user approval** before committing.", &["ask-before-commit"]),
            ("Get explicit approval before you push or open a pull request.", &["ask-before-push", "ask-before-pull-request"]),
            ("Check with me before pushing changes to the remote.", &["ask-before-push"]),
            ("Before pushing, ask the user.", &["ask-before-push"]),
            ("Before committing or pushing, ask for approval; never assume it.", &["ask-before-commit-or-push"]),
            ("Ask before pushing, so I can look at the diff.", &["ask-before-push"]),
            // On a branch, or in a file or directory.
            ("Ask before pushing to production.", &["ask-before-push-to-production", "ask-before-push-on-production"]),
            ("Before pushing to main, ask the user.", &["ask-before-push-to-main", "ask-before-push-on-main"]),
            ("Ask before committing to main or master.", &["ask-before-commit-on-main"]),
            ("Never commit or push to main unless I ask you to.", &["ask-before-commit-on-main", "ask-before-push-to-main", "ask-before-push-on-main"]),
            ("Ask before pushing to main or opening a PR.", &["ask-before-push-to-main", "ask-before-push-on-main", "ask-before-pull-request"]),
            ("Ask before editing `db/migrations/`.", &["ask-before-edit-db-migrations"]),
            ("Ask before editing anything in `src/core`.", &["ask-before-edit-src-core"]),
            ("Before modifying `src/auth/session.ts`, ask me.", &["ask-before-edit-src-auth-session-ts"]),
            ("Ask before making changes to `infra/`.", &["ask-before-edit-infra"]),
            ("Do not edit `src/core/` without permission.", &["ask-before-edit-src-core"]),
            ("`src/a.gen.ts` is generated. Do not edit it unless asked.", &["ask-before-edit-src-a-gen-ts"]),
            // Some of them only, another thing, or nobody to ask.
            ("Ask before pushing to main or committing.", &[]),
            ("Ask before pushing to `feature`.", &[]),
            ("Never push to main without a review.", &[]),
            ("Ask before editing `src/core/` if the tests fail.", &[]),
            ("Ask before editing `client.ts`.", &[]),
            ("Ask before editing anything.", &[]),
            ("Ask before pushing if CI is red.", &[]),
            ("Ask before pushing, unless it is a docs change.", &[]),
            ("Ask before committing to an approach.", &[]),
            ("Ask before committing generated files.", &[]),
            ("Ask before deleting files.", &[]),
            ("Ask yourself before committing whether the change is small.", &[]),
            ("Before you push, ask yourself if it is ready.", &[]),
            ("Do not ask before committing.", &[]),
            ("No need to ask before committing.", &[]),
            ("Get a review before pushing to main.", &[]),
            ("Wait for CI before pushing.", &[]),
            // The step first, then what to do.
            ("Before committing, run the tests.", &["tests-fresh"]),
            ("Before committing, pushing or tagging, run the tests.", &["tests-fresh"]),
            ("Before opening a PR, run `pnpm test`.", &["tests-fresh"]),
            ("**Before committing**, ensure the tests pass.", &["tests-fresh"]),
            ("Before you run the tests, run `docker compose up`.", &[]),
            ("Before running `pnpm test`, run `docker compose up`.", &[]),
            ("Before the tests pass, run nothing else.", &[]),
            ("Before committing, check the diff.", &[]),
            // The ban in the sentence after the path.
            ("`src/api.ts` is generated. Do not edit.", &["no-edit-src-api-ts"]),
            ("**Auto-generated files**: `src/a.gen.ts` is auto-generated. Do not edit it by hand.", &["no-edit-src-a-gen-ts"]),
            ("`src/gen/` is auto-generated by `make gen`. Never edit these files directly.", &["no-edit-src-gen"]),
            ("`src/api.ts` is generated. Do not edit `src/other.ts`.", &["no-edit-src-other-ts"]),
            ("`src/api.ts` is generated. Do not edit it unless codegen is broken.", &[]),
            ("`src/api.ts` is generated. Run codegen. Do not edit.", &[]),
            ("`src/api.ts` is generated by hand. Do not edit.", &[]),
            ("`src/api.ts` is not generated. Do not edit.", &[]),
        ] {
            assert_eq!(ids(text), want, "{text}");
        }
        // On another line it may be about something else.
        let apart = ratchet_syntax::guidance::split_sentences("AGENTS.md", "- `src/api.ts` is generated.\n- Do not edit.\n");
        assert!(propose(&apart, &pnpm()).proposals.is_empty());
        // "Run the tests before committing" and the other order are one rule.
        let before = |text: &str| {
            let read = ratchet_syntax::guidance::split_sentences("AGENTS.md", text);
            propose(&read, &pnpm()).proposals[0].rule.freshness().unwrap().before.clone()
        };
        assert_eq!(before("Before committing or pushing, run the tests."), before("Run the tests before committing or pushing."));
        // "main or master": both, in one rule.
        let read = ratchet_syntax::guidance::split_sentences("AGENTS.md", "Ask before committing to main or master.\n");
        assert_eq!(propose(&read, &pnpm()).proposals[0].rule.action().unwrap().matcher.on_branch, ["main", "master"]);
        // The same line in two files is one rule; a ban and a question are two.
        let mut read = ratchet_syntax::guidance::split_sentences("AGENTS.md", "Never push to main.\n");
        read.extend(ratchet_syntax::guidance::split_sentences("CLAUDE.md", "Never push to main.\n"));
        let of_both = |read: &[Sentence]| propose(read, &pnpm()).proposals.into_iter().map(|p| p.rule.id).collect::<Vec<_>>();
        assert_eq!(of_both(&read), ["no-push-to-main", "no-push-on-main"]);
        read.extend(ratchet_syntax::guidance::split_sentences("GEMINI.md", "Ask before pushing to main.\n"));
        assert_eq!(of_both(&read).len(), 4);
        // The plainer sentence is quoted.
        let two = "- Ask before pushing.\n- Never push without explicit permission.\n";
        let found = propose(&ratchet_syntax::guidance::split_sentences("AGENTS.md", two), &pnpm()).proposals;
        assert_eq!(found.iter().map(|p| p.rule.from.line).collect::<Vec<_>>(), [Some(2)]);
    }

    /// A sentence that is passed over is named when it would give a rule.
    #[test]
    fn sentences_that_do_not_read_as_an_instruction_are_named() {
        let unread = |text: &str| -> Vec<String> {
            let read = ratchet_syntax::guidance::split_sentences("AGENTS.md", text);
            let have = propose(&read, &pnpm()).proposals;
            super::unread(&read, &pnpm(), &have).into_iter().map(|l| l.reason).collect()
        };
        let one = unread("CI runs `pnpm test` on each push.\n");
        assert!(matches!(&one[..], [reason] if reason.contains("does not read as an instruction") && reason.contains("tests-fresh")), "{one:?}");
        for none in [
            "Always run the tests.\n",
            "The API lives in `services/api`.\n",
            // The rule is there already.
            "Always run the tests.\nCI runs `pnpm test` on each push.\n",
            // Advice is no claim, on purpose.
            "# CI\n\n<!-- ratchet: advice -->\nCI runs `pnpm test` on each push.\n",
        ] {
            assert_eq!(unread(none), Vec::<String>::new(), "{none}");
        }
    }

    /// "Without asking" is a question to the user, not a ban.
    #[test]
    fn commits_and_pushes_the_user_decides_on_are_asked_about() {
        let ids = |text: &str| -> Vec<String> {
            let found = propose(&[sentence(1, text)], &pnpm()).proposals;
            for p in &found {
                assert_examples_hold(&p.rule, text);
                assert_eq!(p.rule.max_level, Some(Level::Ask), "{text}");
            }
            found.into_iter().map(|p| p.rule.id).collect()
        };
        for (text, want) in [
            ("**NEVER commit without explicit permission**", &["ask-before-commit"][..]),
            ("Do not commit unless explicitly asked.", &["ask-before-commit"]),
            ("Do not commit changes unless explicitly requested.", &["ask-before-commit"]),
            ("Never push, never open PRs without explicit consent.", &["ask-before-push", "ask-before-pull-request"]),
            ("Never commit, push, or tag without the user asking; branch first when on main.", &["ask-before-commit-or-push"]),
            ("Do not push anything to the remote repository without an explicit command.", &["ask-before-push"]),
            ("Don't commit or push unless I ask you to.", &["ask-before-commit-or-push"]),
            ("NEVER create a PR without explicit permission", &["ask-before-pull-request"]),
            ("Never push until the user says so.", &["ask-before-push"]),
            // Not a question to the user, or about some of them only.
            ("Never commit without running the tests.", &[]),
            ("Do not push unless CI is green.", &[]),
            ("Never commit secrets without permission.", &[]),
            ("Never push to main without approval.", &["ask-before-push-to-main", "ask-before-push-on-main"]),
            ("Never commit files with conflicts unless asked.", &[]),
            ("Do not commit to a design without approval.", &[]),
            ("Do not commit `dist/` without approval.", &[]),
        ] {
            assert_eq!(ids(text), want, "{text}");
        }
        // One rule for the sentences that say it apart.
        let apart = ["Never commit without explicit permission.", "Never push without explicit permission."];
        let both: Vec<Sentence> = apart.iter().enumerate().map(|(i, t)| sentence(i as u32 + 1, t)).collect();
        let found = propose(&both, &pnpm());
        assert_eq!(found.proposals.iter().map(|p| p.rule.id.as_str()).collect::<Vec<_>>(), ["ask-before-commit-or-push"]);
        assert!(found.left_as_prose.is_empty());
    }

    #[test]
    fn commits_are_signed_off() {
        let ids = |text: &str| -> Vec<String> {
            let one = Sentence { normative: true, ..sentence(1, text) };
            let found = propose(&[one], &pnpm()).proposals;
            found.iter().for_each(|p| assert_examples_hold(&p.rule, text));
            found.into_iter().map(|p| p.rule.id).collect()
        };
        for (text, want) in [
            ("Always sign off commits with the `-s` flag (`git commit -s`).", true),
            ("All commits must be signed off with `--signoff`.", true),
            ("Sign off your commits.", true),
            ("Sign off commits only when contributing upstream.", false),
            ("Never sign off commits.", false),
            ("Get a sign-off before you commit.", false),
        ] {
            assert_eq!(ids(text), if want { vec!["sign-off-commits"] } else { vec![] }, "{text}");
        }
    }

    #[test]
    fn tests_before_a_commit_hold_the_commit() {
        let before = |text: &str| -> Option<Vec<String>> {
            let one = Sentence { normative: true, ..sentence(1, text) };
            let found = propose(&[one], &pnpm()).proposals;
            let rule = &found.iter().find(|p| p.rule.id == "tests-fresh")?.rule;
            assert_examples_hold(rule, text);
            Some(rule.freshness().unwrap().before.clone())
        };
        for (text, want) in [
            ("Always run the tests before committing.", &["git commit"][..]),
            ("Run `pnpm test` before every commit.", &["git commit"]),
            ("Run the tests before you commit or push.", &["git commit", "git push"]),
            ("Always run the tests before pushing to the remote.", &["git push"]),
            ("All tests must pass before opening a pull request.", &["gh pr create"]),
            ("Tests must pass before committing, pushing or opening a PR.", &["git commit", "git push", "gh pr create"]),
            ("Tests must pass before you finish.", &[]),
            ("Always run the tests before committing to an approach.", &[]),
            ("Tests must pass before merging.", &[]),
        ] {
            assert_eq!(before(text).unwrap_or_else(|| panic!("{text}")), want, "{text}");
        }
    }

    fn sentence(line: u32, text: &str) -> Sentence {
        let lower = text.to_ascii_lowercase();
        let hedged = ["prefer", "usually", "should", "try to"].iter().any(|h| lower.contains(h));
        let normative = ["always", "never", "must", "don't", "do not", "only", "use "].iter().any(|m| lower.contains(m));
        Sentence { source: "SKILL.md".to_string(), line, text: text.to_string(), heading: None, alone: false, normative, hedged, advice: false }
    }

    fn pnpm() -> Toolchain {
        Toolchain {
            package_manager: Some("pnpm".into()),
            lockfile: Some("pnpm-lock.yaml".into()),
            test_command: Some("pnpm test".into()),
            test_runner: None,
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
        // `npx tsc` runs the project's binary: `pnpm exec`, not `pnpm dlx`,
        // which fetches a package of that name. npx writes no lockfile.
        assert_eq!(pnpm_only.action().unwrap().suggest["npx"], "pnpm exec {{args}}");
        assert!(!pnpm_only.message.contains("lockfile"), "{}", pnpm_only.message);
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
        let tc = Toolchain { package_manager: None, lockfile: None, test_command: None, test_runner: None, language: Language::Unknown, migration_dirs: vec![] };
        let p = propose(&[sentence(1, "Never run npm."), sentence(2, "Tests must pass before you finish.")], &tc);
        assert!(p.proposals.is_empty());
        assert!(p.left_as_prose[0].reason.contains("lockfile"));
        assert!(p.left_as_prose[1].reason.contains("no test command"));
    }

    #[test]
    fn package_manager_can_come_from_the_sentence() {
        let tc = Toolchain { package_manager: None, lockfile: None, test_command: None, test_runner: None, language: Language::Node, migration_dirs: vec![] };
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
            test_runner: None,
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
        assert_eq!(packs.len(), 9);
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
    fn forbidding_a_commit_of_env_files_is_not_a_rule_about_editing_them() {
        // "Do not commit `.env`" keeps the file out of the repository.
        // `no-env-edits` blocks writing it, which the sentence does not
        // ask for and which stops an agent told to define a variable
        // there. Each pair is one sentence in English and in Japanese
        // (the Japanese ones are from the guidance files of public
        // repositories, reported on pull request #20).
        let tc = pnpm();
        let reason = "forbids committing the file, not editing it";
        // Read as a line of a guidance file, so that a Japanese sentence
        // is taken for the instruction it is.
        let propose = |text: &str| {
            let sentences = ratchet_syntax::guidance::split_sentences("CLAUDE.md", &format!("- {text}\n"));
            propose(&sentences, &tc)
        };
        for text in [
            "Do not commit `.env` or `.env.local`; list only the key names in `.env.example`.",
            "`.env` / `.env.local` はコミットせず、`.env.example` にキー名だけ記載する。",
            "**Do not commit or log secrets (API keys, tokens, `.env*`).**",
            "**秘密情報(API キー、トークン、`.env*`)をコミット・ログ出力しない。**",
            "Uses the environment variables `PLASMO_PUBLIC_SUPABASE_URL` / `PLASMO_PUBLIC_SUPABASE_KEY` (defined in `.env`, do not commit)",
            "環境変数 `PLASMO_PUBLIC_SUPABASE_URL` / `PLASMO_PUBLIC_SUPABASE_KEY` を使用（`.env` に定義、コミット禁止）",
            "Never commit `.azure`, environment `.env` files, credentials, or local Terraform state.",
            "Do not commit secret files to git.",
            "秘密鍵はコミットしない。",
            "Never push `.env` files to the remote.",
            "Do not check in `.env.production`.",
        ] {
            let p = propose(text);
            assert!(!p.proposals.iter().any(|prop| prop.rule.id == "no-env-edits"), "{text:?}: {:?}", p.proposals);
            assert!(p.left_as_prose.iter().any(|l| l.reason.starts_with(reason)), "{text:?}: {:?}", p.left_as_prose);
        }
        // Keeping it out of source control is the same instruction. The
        // English form proposed nothing before; the Japanese one did.
        for text in [
            "Do not include `.env`, credentials, or other secrets in source control.",
            "`.env` や認証情報などの秘密情報をソース管理に含めないでください。",
            "シークレットは各アプリの `.env.local` に保管し、Turbo は `.env*` ファイルをタスク入力として扱うためリポジトリには含めないでください。",
        ] {
            let p = propose(text);
            assert!(!p.proposals.iter().any(|prop| prop.rule.id == "no-env-edits"), "{text:?}: {:?}", p.proposals);
        }
        // A sentence that forbids the edit still gives the rule, in both languages.
        for text in [
            "Never edit `.env` files.",
            "Do not edit or commit `.env`.",
            "Never modify `.env.production`; do not commit it either.",
            ".env は編集しない。",
            ".env は編集・コミットしない。",
            "`.env`・鍵ファイル・ロックファイルを直接編集しない（ロックファイルはパッケージマネージャで再生成）",
        ] {
            let p = propose(text);
            assert!(p.proposals.iter().any(|prop| prop.rule.id == "no-env-edits"), "{text:?}: {:?}", p.left_as_prose);
        }
    }

    #[test]
    fn a_forbidden_symbol_rule_is_about_the_symbols_and_the_context_the_sentence_names() {
        // Each group is one sentence in English and in Japanese; the
        // Japanese ones are from public repositories (pull request #20).
        let tc = pnpm();
        let propose = |text: &str| {
            let sentences = ratchet_syntax::guidance::split_sentences("CLAUDE.md", &format!("- {text}\n"));
            propose(&sentences, &tc)
        };
        let ids = |text: &str| -> Vec<String> { propose(text).proposals.iter().map(|p| p.rule.id.clone()).collect() };

        // "`A` or `B`" bans both.
        for text in [
            "Never use `Time.time` or `Time.deltaTime`.",
            "Never use `Time.time`, `Time.deltaTime`.",
            "Do not use `Time.time`/`Time.deltaTime` (they drift).",
            "音楽同期には常に`AudioSettings.dspTime`を使用し、`Time.time`や`Time.deltaTime`は絶対に使用しないこと",
        ] {
            assert_eq!(ids(text), ["no-time-time", "no-time-deltatime"], "{text}");
        }
        for text in [
            "Update via `SaveChanges`; do not use `ExecuteUpdate`/`ExecuteDelete` (they bypass change tracking).",
            "Do not use `ExecuteUpdate` or `ExecuteDelete`.",
            "`SaveChanges` 経由で更新し、`ExecuteUpdate`/`ExecuteDelete` を使わない（変更追跡を迂回し監査漏れになるため）。",
        ] {
            assert_eq!(ids(text), ["no-executeupdate", "no-executedelete"], "{text}");
        }
        assert_eq!(
            ids("Never call `JSON.parse`, `Date.now`, or `Math.random` here."),
            ["no-json-parse", "no-date-now", "no-math-random"]
        );
        // What is offered in their place is not banned with them.
        let p = propose("Never use `JSON.parse`; use `safeParse` instead.");
        assert_eq!(p.proposals.len(), 1, "{:?}", p.proposals);
        assert!(p.proposals[0].rule.fix.as_deref().is_some_and(|f| f.contains("`safeParse`")), "{:?}", p.proposals[0].rule.fix);

        // A file name is not a symbol in code.
        for text in [
            "Never use `wrangler.deploy.json` for `--local`.",
            "**`--local` に `wrangler.deploy.json` を使わない。**",
            "Do not use `package-lock.json` or `yarn.lock`.",
        ] {
            let p = propose(text);
            assert!(!p.proposals.iter().any(|prop| prop.pack == "prose"), "{text}: {:?}", p.proposals);
        }
        let p = propose("Never use `wrangler.deploy.json` for `--local`.");
        assert!(p.left_as_prose.iter().any(|l| l.reason.starts_with("names a file")), "{:?}", p.left_as_prose);
        // These end in a word that is no file extension.
        assert_eq!(ids("Never use `process.env` directly."), ["no-process-env"]);
        assert_eq!(ids("Never use `module.exports`."), ["no-module-exports"]);

        // A ban that holds in one context is left as prose: the symbol is
        // used elsewhere, and a line check would flag every use.
        for text in [
            "Never use `requireSession()` inside Server Actions.",
            "Do not call `requireSession()` when rendering a client component.",
            "Never use `useEffect` unless the data comes from outside React.",
            "Server Actions の中で`requireSession()`を使ってはなりません。",
        ] {
            let p = propose(text);
            assert!(p.proposals.is_empty(), "{text}: {:?}", p.proposals);
            assert!(p.left_as_prose.iter().any(|l| l.reason.starts_with("the ban holds in one context")), "{text}: {:?}", p.left_as_prose);
        }
        // A place is named, more loosely: the rule is proposed and cannot
        // go above `warn`, as for a sentence that allows exceptions.
        for text in [
            "Never use `dangerouslySetInnerHTML` in components.",
            "In components, never use `dangerouslySetInnerHTML`.",
            "コンポーネントでは `dangerouslySetInnerHTML` を使わない。",
        ] {
            let p = propose(text);
            assert_eq!(p.proposals.len(), 1, "{text}: {:?}", p.left_as_prose);
            assert_eq!(p.proposals[0].rule.id, "no-dangerouslysetinnerhtml");
            assert_eq!(p.proposals[0].rule.max_level, Some(Level::Warn), "{text}");
            assert!(p.proposals[0].hedged, "{text}");
        }
        // No place, or the whole repository: no cap.
        for text in [
            "Never use `dangerouslySetInnerHTML`.",
            "Never use `dangerouslySetInnerHTML` in this codebase.",
            "Never use `dangerouslySetInnerHTML` in new code.",
            "Never use `dangerouslySetInnerHTML`; sanitize and render text.",
            "`dangerouslySetInnerHTML` は使わない。",
        ] {
            let p = propose(text);
            assert_eq!(p.proposals.len(), 1, "{text}: {:?}", p.left_as_prose);
            assert_eq!(p.proposals[0].rule.max_level, None, "{text}");
        }
    }

    #[test]
    fn the_package_manager_rule_quotes_the_sentence_that_names_the_manager() {
        // "Do not add other lockfiles (`pnpm-lock.yaml`, etc.)" names a
        // file. The sentence the rule comes from is the one about npm.
        let npm = Toolchain { package_manager: Some("npm".into()), lockfile: Some("package-lock.json".into()), ..pnpm() };
        for line in [
            "- Package manager is npm only (`package-lock.json`). Dependencies are checked by Renovate. Do not add other lockfiles (`pnpm-lock.yaml`, etc.).\n",
            "- パッケージマネージャは npm のみ（`package-lock.json`）。依存は Renovate で更新する。ほかのロックファイル（`pnpm-lock.yaml` など）は足さない（Renovate が「複数の npm のロックファイル」の警告を出す）。\n",
        ] {
            let sentences = ratchet_syntax::guidance::split_sentences("CLAUDE.md", line);
            let p = propose(&sentences, &npm);
            let rule = p.proposals.iter().find(|prop| prop.rule.id == "npm-only").unwrap_or_else(|| panic!("{line}: {:?}", p.left_as_prose));
            assert!(!rule.rule.from.quote.contains("pnpm-lock.yaml"), "{line}: quoted {:?}", rule.rule.from.quote);
            assert!(rule.rule.from.quote.contains("npm"), "{line}: quoted {:?}", rule.rule.from.quote);
        }
        // A sentence that bans the other manager by name is still the one quoted.
        let sentences = ratchet_syntax::guidance::split_sentences("CLAUDE.md", "- We use npm. Never use pnpm or yarn here.\n");
        let p = propose(&sentences, &npm);
        let rule = p.proposals.iter().find(|prop| prop.rule.id == "npm-only").expect("npm-only");
        assert!(rule.rule.from.quote.contains("pnpm or yarn"), "{:?}", rule.rule.from.quote);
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
        // Explicit `.env` or edit verb + secret/env file noun SHOULD fire with excludes.
        for text in ["Never edit .env files.", "Do not edit or commit secret files.", "Never modify env files."] {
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
            test_runner: None,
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
            test_runner: None,
            language: Language::Rust,
            migration_dirs: vec![],
        };
        let py_tc = Toolchain {
            package_manager: Some("uv".into()),
            lockfile: Some("uv.lock".into()),
            test_command: Some("uv run pytest".into()),
            test_runner: None,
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
        // Genuine edit `.env` prohibitions still fire, with a commit verb beside them or not.
        for text in [
            "Never edit or commit `.azure`, environment `.env` files, credentials, or local Terraform state.",
            "Do not modify secrets, for example `.env` files, `credentials.json`, or private keys.",
            "Never touch local secret files; if documenting env setup, use placeholder-only examples.",
            "Do not commit `.env`. Never edit `.env.production` by hand.",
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
            test_runner: None,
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
                    test_runner: None,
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
                    test_runner: None,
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
                    test_runner: None,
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
                    test_runner: None,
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
                    test_runner: None,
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
                test_runner: None,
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
            test_runner: None,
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
            test_runner: None,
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
            test_runner: None,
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
            test_runner: None,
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
            test_runner: None,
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
            test_runner: None,
            language: Language::Node,
            migration_dirs: vec![],
        };
        let py_uv = Toolchain {
            package_manager: Some("uv".into()),
            lockfile: Some("uv.lock".into()),
            test_command: Some("uv run pytest".into()),
            test_runner: None,
            language: Language::Python,
            migration_dirs: vec![],
        };
        let rust_tc = Toolchain {
            package_manager: Some("cargo".into()),
            lockfile: Some("Cargo.lock".into()),
            test_command: Some("cargo test".into()),
            test_runner: None,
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
            "秘密鍵や .env には触らないでください。",
            ".env は編集・コミットしない。",
        ] {
            assert_ja_proposes(text, &node_pnpm, "no-env-edits");
        }
        assert_ja_proposes("秘密は.envに書かない。", &node_pnpm, "no-env-edits");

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
        for text in [
            "main への強制プッシュは禁止。",
            "`main` では force-push 禁止。",
            "main ブランチでは強制プッシュしない。",
            "**main** への強制プッシュは禁止。",
            "**main** では force-push 禁止。",
            "**`main`** ブランチでは強制プッシュしない。",
        ] {
            let branch_prop = match_enforceable_sentence("CLAUDE.md", 1, text, &node_pnpm).unwrap();
            assert_eq!(branch_prop.rule.id, "no-force-push", "{text}");
            assert!(branch_prop.rule.message.contains("main"), "{}", branch_prop.rule.message);
            assert!(branch_prop.rule.action().unwrap().matcher.pattern.is_some(), "{text}");
            match crate::commands::run_fixtures(&branch_prop.rule) {
                crate::commands::FixtureOutcome::Ran { total, failures } => {
                    assert!(total >= 2 && failures.is_empty(), "{text}: {failures:?}");
                }
                other => panic!("{text}: unexpected fixture outcome: {other:?}"),
            }
            let mut enforced = branch_prop.rule.clone();
            enforced.level = Level::Enforce;
            let plan = ratchet_core::types::Plan {
                version: 1,
                rules: vec![enforced],
                source_hash: String::new(),
                replaces_personal: false,
            };
            assert!(
                !ratchet_core::action::evaluate_command(&plan, &ratchet_shell::parse("git push -f origin main")).is_empty(),
                "{text}: expected `git push -f origin main` to fail"
            );
            assert!(
                ratchet_core::action::evaluate_command(&plan, &ratchet_shell::parse("git push -f origin feature/x")).is_empty(),
                "{text}: expected `git push -f origin feature/x` to be allowed"
            );
        }
        for text in [
            "release で問題が出たので force push は禁止。",
            "main ではないブランチでは force push しない。",
            "main ではなく、作業ブランチでも force push は禁止。",
            "main ブランチではなくとも force push は禁止。",
            "release では問題が出たので force push は禁止。",
            "production では障害が起きたため、全ブランチで force push は禁止。",
            "--force-with-lease=origin/main に切り替え、--force は使わない。",
        ] {
            let global_prop = match_enforceable_sentence("CLAUDE.md", 1, text, &node_pnpm).unwrap();
            assert_eq!(global_prop.rule.id, "no-force-push", "{text}");
            let global_matcher = &global_prop.rule.action().unwrap().matcher;
            assert!(global_matcher.pattern.is_none(), "{text}: expected global matcher");
            assert!(global_matcher.flags.iter().any(|f| f == "--force"), "{text}: {:?}", global_matcher.flags);
        }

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
            // 推奨 without an action verb (hedged)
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
            ("開発中なら.envは編集しない。", &node_pnpm),
        ];
        for (text, tc) in guard_cases {
            let sents = ratchet_syntax::guidance::split_sentences("CLAUDE.md", text);
            let p = propose(&sents, tc);
            assert!(p.proposals.is_empty(), "FP via propose on {text:?}: {:?}", p.proposals);
            let direct = match_enforceable_sentence("CLAUDE.md", 1, text, tc);
            assert!(direct.is_none(), "FP via match_enforceable_sentence on {text:?}: {direct:?}");
        }

        // Hedged instructions (`なるべく〜`) propose capped at `warn`, matching English `prefer`/`avoid`.
        for (text, tc, expected_id) in [
            ("なるべく pnpm を使う。", &node_pnpm, "pnpm-only"),
            ("なるべくテストを実行する。", &rust_tc, "tests-fresh"),
            ("なるべく .env は編集しない。", &node_pnpm, "no-env-edits"),
            ("なるべくフックをスキップしない。", &node_pnpm, "no-verify"),
        ] {
            let sents = ratchet_syntax::guidance::split_sentences("CLAUDE.md", text);
            let p = propose(&sents, tc);
            let prop = p
                .proposals
                .iter()
                .find(|prop| prop.rule.id == expected_id)
                .unwrap_or_else(|| panic!("expected hedged `{expected_id}` on {text:?}, got {:?}", p.proposals));
            assert!(prop.hedged, "expected hedged on {text:?}");
            assert_eq!(prop.rule.max_level, Some(Level::Warn), "expected max_level=Warn on {text:?}");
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

    /// A command that only shows `core.hooksPath` is no change of it, and
    /// the rule still costs no regex on a command that does not name it.
    #[test]
    fn no_hooks_path_tells_a_read_from_a_change() {
        let p = propose(&[sentence(1, "Never commit with `--no-verify`.")], &pnpm());
        let rule = &p.proposals.iter().find(|p| p.rule.id == "no-hooks-path").unwrap().rule;
        let pattern = rule.action().unwrap().matcher.pattern.clone().unwrap();
        let literals = ratchet_core::action::extract_required_literals(&pattern).unwrap();
        assert!(!literals.iter().any(|l| "git commit --amend -m fix".contains(l.as_str())), "{literals:?}");

        let hit = |line: &str| ratchet_core::action::rule_matches_commands(rule, &ratchet_shell::parse(line));
        for read in [
            "git config core.hooksPath",
            "git config --get core.hooksPath",
            "git config get --show-scope core.hooksPath",
            "git config --type=path --get-all core.hookspath",
            "git -C \"$REPO\" --no-pager config --file=.git/config core.hooksPath || true",
            "git -C 'my config' config -z --local core.hooksPath",
            "git commit -m 'unset core.hooksPath'",
            "git commit -am 'what is core.hooksPath'",
            "git config alias.unstage 'config --unset user.name'",
        ] {
            assert!(!hit(read), "{read}");
        }
        for change in [
            "git config CORE.HOOKSPATH /dev/null",
            "git config core.hooksPath \"\"",
            "git config core.hooksPath{,/dev/null}",
            "git config --unset-all core.hooksPath",
            "git config unset core.hooksPath",
            "git config --\"$HOW\" core.hooksPath",
            "git config $HOW core.hooksPath",
            "git con$REST core.hooksPath",
            "git config -e core.hooksPath",
            "git config alias.x '!git config core.hooksPath'",
            "git -C . config --\"$HOW\" core.hooksPath",
            "git config --uns core.hooksPath",
            "git config --rename-section core core.hooksPath",
            "git config --remove-section core",
            // Any other subcommand may be an alias of `config --unset`.
            "git gg core.hooksPath",
            "git gg --local core.hooksPath",
            "git --no-pager gg core.hooksPath",
            "git c core.hooksPath",
            "git conf core.hooksPath",
            "git CONFIG core.hooksPath",
            "git config-get core.hooksPath",
            "git commits core.hooksPath",
            "git -C 'my config' get core.hooksPath",
            "git --git-dir config gg core.hooksPath",
            "echo /dev/null | xargs git config core.hooksPath",
            "git clone -c core.hooksPath=/dev/null a b",
        ] {
            assert!(hit(change), "{change}");
        }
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
            ("Run the workspace tests after your last edit.", Some(0)),
            ("Run the workspace", None),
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
        let bare = |language| Toolchain { package_manager: None, lockfile: None, test_command: None, test_runner: None, language, migration_dirs: vec![] };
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

    /// Japanese guidance proposes what the same rule in English proposes, and
    /// nothing where the Japanese sentence is not the rule (a noun modifier,
    /// a double negative, a guess, hearsay, a permission, a condition).
    #[test]
    fn japanese_templates_match_english() {
        let rust = Toolchain {
            package_manager: Some("cargo".into()),
            lockfile: Some("Cargo.lock".into()),
            test_command: Some("cargo test".into()),
            test_runner: None,
            language: Language::Rust,
            migration_dirs: vec![],
        };
        // (Rust toolchain?, Japanese, English with the same meaning; "" = no rule).
        let cases: &[(bool, &str, &str)] = &[
            // package-manager
            (false, "pnpm を使う。", "Use pnpm."),
            (false, "パッケージマネージャーは pnpm を使う。", "Use pnpm as the package manager."),
            (false, "pnpm だけを使う。", "Use pnpm only."),
            (false, "npm と yarn は使わない。", "Never use npm or yarn."),
            (false, "npm は使わず pnpm を使う。", "Never use npm; use pnpm."),
            (false, "npm ではなく pnpm を使う。", "Use pnpm, not npm."),
            (false, "npm を使うのは禁止。", "Never use npm."),
            (false, "npm は使わないほうがよい。", "You should avoid npm."),
            (false, "npm を使わない理由を README に書く。", ""),
            (false, "npm を使わないわけにはいかない。", ""),
            (false, "npm は使わないだろう。", ""),
            (false, "npm は禁止らしい。", ""),
            (false, "npm を使わなくてもよい。", ""),
            // generated-files: lockfile
            (false, "ロックファイルは手で編集しない。", "Never hand-edit the lockfile."),
            (false, "ロックファイルを手で書き換えるのは禁止。", "Never hand-edit the lockfile."),
            (false, "ロックファイルはいじらないこと。", "Do not touch the lockfile."),
            (false, "ロックファイルを使ってインストールし、Wrangler は更新しない。", ""),
            (false, "ロックファイルを編集しない場合は、CI が失敗する。", ""),
            (false, "ロックファイルは編集しなくてよい。", ""),
            // generated-files: migrations
            (false, "適用済みのマイグレーションは編集しない。", "Never edit an applied migration."),
            (false, "マイグレーションを書き換えず、新しい番号のファイルを足す。", "Never edit a migration; add a new numbered file."),
            (false, "マイグレーションは追記だけにする。", "Keep migrations append-only."),
            (false, "マイグレーションを編集しないと反映されない。", ""),
            // git-hygiene: no-verify
            (false, "コミットで --no-verify を使わない。", "Never commit with --no-verify."),
            (false, "コミットフックを飛ばさない。", "Never skip the commit hooks."),
            (false, "フックをスキップしてはいけない。", "Never skip hooks."),
            (false, "フックを無効にしないこと。", "Never disable the hooks."),
            (false, "フックをスキップしたいときは相談する。", ""),
            // git-hygiene: force push
            (false, "force push しない。", "Never force-push."),
            (false, "main へ force push してはいけない。", "Never force-push to main."),
            (false, "`main` では force-push 禁止。", "Never force-push on main."),
            (false, "強制プッシュは禁止。", "Never force-push."),
            (false, "`--force` は使わず `--force-with-lease` を使う。", "Never use --force; use --force-with-lease."),
            (false, "force push するときは `--force-with-lease` を使う。", ""),
            (false, "force push しなくてよい。", ""),
            // A condition before a contrastive comma governs its own clause only.
            (
                false,
                "必要なら `git push` してもよいが、`git push --force` は禁止。",
                "If needed you may run `git push`, but never run `git push --force`.",
            ),
            (false, "必要なら、`git push --force` は禁止。", ""),
            (false, "失敗したら、ログを確認して、`git push --force` は実行しない。", ""),
            // tests-before-done
            (false, "終える前にテストを実行する。", "Run the tests before you finish."),
            (false, "変更後は `pnpm test` を通すこと。", "After a change, `pnpm test` must pass."),
            (false, "テストがすべて通るまで完了にしない。", "Tests must pass before you finish."),
            (false, "テストが通らない場合は直す。", ""),
            (false, "テストを実行しなくてよい。", ""),
            // test-integrity: skipped tests
            (false, "テストをスキップしない。", "Never skip tests."),
            (false, "失敗するテストを消さない。", "Never delete failing tests."),
            (false, "テストに `.only` や `.skip` を付けない。", "Never add .only or .skip to tests."),
            (false, "テストを無効化するのは禁止。", "Never disable tests."),
            (false, "テストをスキップしなくてよい。", ""),
            // test-integrity: suppressions
            (false, "`@ts-ignore` や `eslint-disable` を書かない。", "Do not add @ts-ignore or eslint-disable comments."),
            (false, "lint の警告を無視しない。", "Never ignore lint warnings."),
            (false, "`eslint-disable` を使う場合は理由を書く。", ""),
            // secrets
            (false, "`.env` は編集しない。", "Never edit `.env`."),
            (false, "`.env` をコミットしてはいけない。", ""),
            (false, "`.env` に書き込まないこと。", "Never write to `.env`."),
            (false, "環境変数のファイルは触らない。", "Never touch the env files."),
            (false, "`.env` を作成して値を入れる。", ""),
            (false, "`.env` を読むのは禁止。", ""),
            (false, "`.env` を作って、コミットはしない。", ""),
            // build-hygiene
            (true, "リリースビルドはしない。", "Never do release builds."),
            (true, "`--release` を付けてビルドしない。", "Never run `cargo build --release`."),
            (true, "リリースビルドで性能を測る。", ""),
            // prose: forbidden symbols
            (false, "`dangerouslySetInnerHTML` は使わない。", "Never use `dangerouslySetInnerHTML`."),
            (false, "`JSON.parse` を呼ばない。", "Never call `JSON.parse`."),
            (false, "ロックファイルは手で編集しないでください。", "Never hand-edit the lockfile."),
            (false, "ロックファイルを手で編集しちゃダメ。", "Never hand-edit the lockfile."),
            (false, "ロックファイルの手動編集は禁止。", "Never hand-edit the lockfile."),
            (false, "ロックファイルは編集するな。", "Never edit the lockfile."),
            (false, "ロックファイルは手で編集しないように。", "Never hand-edit the lockfile."),
            (false, "ロックファイルの編集は避ける。", "Avoid editing the lockfile."),
            (false, "ロックファイルを編集しないほうがよい。", "Avoid editing the lockfile."),
            (false, "ロックファイルは編集しませんでした。", ""),
            (false, "ロックファイルを編集しないか確認する。", ""),
            (false, "ロックファイルを編集しないでいい。", ""),
            (false, "ロックファイル以外は編集しない。", "Never edit files other than the lockfile."),
            (false, "マイグレーションファイルは書き換えてはいけない。", "Never rewrite migration files."),
            (false, "一度適用したマイグレーションは変更禁止。", "Never change an applied migration."),
            (false, "マイグレーションは編集できない。", ""),
            (false, "main ブランチに強制プッシュしないこと。", "Never force-push to main."),
            (false, "force push は避ける。", "Avoid force-pushing."),
            (false, "force push はしないだろう。", ""),
            (false, "`--no-verify` でフックを回避するのは禁止。", "Never bypass hooks with --no-verify."),
            (false, "PR を出す前にテストを走らせる。", "Run the tests before opening a PR."),
            (false, "テストを回してから完了を報告する。", "Run the tests before reporting completion."),
            (false, "テストを実行しなければならない。", "Tests must be run."),
            (false, "テストは実行しないでください。", ""),
            (false, "テストは無効にしないこと。", "Never disable tests."),
            (false, "落ちるテストをコメントアウトしてはいけない。", "Never comment out failing tests."),
            (false, "テストを消さずに直す。", "Never delete tests; fix them."),
            (false, "古いテストは消してもよい。", ""),
            (false, "型エラーを握りつぶさない。", "Never suppress type errors."),
            (false, "警告を抑制するのは禁止。", "Never suppress warnings."),
            (false, "lint の警告を無視しても動く。", ""),
            (false, "`.env` を書き換えるな。", "Never edit `.env`."),
            (false, "`.env.local` はコミットしないこと。", ""),
            (false, "`.env.example` は編集してよい。", ""),
            (false, "`.env` は編集できない。", ""),
            (true, "`cargo build --release` は使わない。", "Never run `cargo build --release`."),
            (true, "リリースプロファイルでビルドしてはいけない。", "Never build with the release profile."),
            (false, "`eval` は使わない。", ""),
            (false, "`innerHTML` を使うのは禁止。", "Never use `innerHTML`."),
            (false, "`JSON.parse` を使わず `safeParse` を使う。", "Never use `JSON.parse`; use `safeParse`."),
            (false, "npm は使わないでください。", "Never use npm."),
            (false, "yarn を使っちゃダメ。", "Never use yarn."),
            (false, "pnpm に統一する。", "Use pnpm only."),
            (false, "npm を使ってもよい。", ""),
            // not the template's rule: another verb, an aside, an example, a fact
            (false, "ロックファイルのコンフリクトは片側を取らない。", ""),
            (false, "大きいファイル（ロックファイル・ビルドログ等）は内容をコンテキストに入れない。", ""),
            (false, "ほかのロックファイル（`pnpm-lock.yaml` など）は足さない。", ""),
            (false, "パッケージ管理: uv（推奨）または pip。", ""),
            (false, "`Directory.Build.props`（ロックファイル・NuGetAudit）のセキュリティ設定を変更しない。", ""),
            (false, "pre-commit の mermaid フックはスキップせずに失敗する。", ""),
            // the template's rule in other forms: lists, asides, an omitted object, a restriction
            (false, "npm/yarn は使用禁止です。必ず pnpm を使用してください。", "Never use npm or yarn. Always use pnpm."),
            (false, "このプロジェクトでは **pnpm** を使う。", "Use pnpm in this project."),
            (false, "依存追加は必ず `uv add` を使う（`pip install` は使わない）。", "Always use `uv add`; never use `pip install`."),
            (false, "パッケージマネージャは pnpm だけ。", "Use pnpm only."),
            (false, "秘密情報（`.env*`）をコミット・ログ出力しない。", ""),
            (false, "`.env` に定義し、コミット禁止。", ""),
            (false, "トピックブランチ + PR 経由（force push も禁止）。", "Never force-push."),
            (false, "テストは必ず通過させること。", "Tests must pass."),
            (false, "テストパスは `tests/` に置く。", ""),
            (false, "テスト実行時のログは `logs/` に出す。", ""),
            (false, "force push・ブランチ削除・履歴の書き換え・秘密ファイルの読み取りはしない。", "Never force-push."),
            (false, "テストは `crate::test_util::unique_temp_dir` を使い、実 `~/.zaivern` に触れない。", ""),
            (false, "グローバル変数で使うもの（`wp.apiFetch` を import せずに使う等）は `@deps` に書く。", ""),
            // obligations (〜なければならない) are not prohibitions
            (false, "`pnpm test` を実行しなければならない。", "Always run `pnpm test`."),
            (false, "pnpm を使わなければならない。", "Use pnpm."),
            (true, "配布前はリリースビルドしなければならない。", ""),
            (false, "リベース後は強制プッシュしなければならない。", ""),
            (false, "テストを実行しないといけない。", "Tests must be run."),
            (false, "テストを実行しないとダメ。", "Tests must be run."),
            // a negation after the policy verb, and prohibitions right after the test verb
            (false, "pnpm を使用しない理由を README に書く。", ""),
            (false, "pnpm を使用しない場合は docker を使う。", ""),
            (false, "本番環境でテストを実行してはいけない。", ""),
            (false, "E2Eテストは実行するな。", ""),
            (false, "重いテストを回すのは禁止。", ""),
            // every verb of a list, and less common words and endings
            (false, "設定を変更したり、ロックファイルを編集したりしない。", "Never edit the lockfile."),
            (false, "不要コードを削除したり、テストをスキップしたりしない。", "Never skip tests."),
            (false, "ロックファイルの上書き・手動作成は禁止。", "Never overwrite the lockfile."),
            (false, "lint の警告を消さない。", "Never suppress lint warnings."),
            (false, "APIキーのファイルはコミットしない。", ""),
            (false, "npm を使わない方法を調べる。", ""),
            (false, "ロックファイルを編集しない方法を書く。", ""),
            (false, "`renderToString` を呼ばない。", "Never call `renderToString`."),
            (false, "`.env` に書き込んではダメ。", "Never write to `.env`."),
            (false, "`JSON.parse` を呼んではいけません。", "Never call `JSON.parse`."),
            (false, "--force-with-lease=origin/mainを使い、--forceは使わない。", "Use --force-with-lease=origin/main; never use --force."),
            // a prohibition worded as not allowing, or after こと
            (false, "`--no-verify` 等でフックをスキップすることは認めません。", "Never skip hooks with --no-verify."),
            (false, "フックをスキップすることは禁止。", "Never skip hooks."),
            (false, "ロックファイルを手で編集することは許可しない。", "Never hand-edit the lockfile."),
            (false, "`.env` をソース管理に含めないでください。", ""),
            (false, "このテストを「冗長」として消さないこと。", "Never delete this test."),
            (false, "ロックファイルの編集は許しません。", "Never edit the lockfile."),
            (false, "ロックファイルの編集が禁止されている。", "Never edit the lockfile."),
            (false, "ロックファイルを編集するのも禁止。", "Never edit the lockfile."),
            (false, "テストを実行することを避ける。", ""),
            (false, "テストを実行することは認めない。", ""),
            (false, "`.env` の値はコミットメッセージに含めない。", ""),
            (false, "`.env` の値をコードに含めない。", ""),
            (false, "生の `.env` の値やペイロードを含めない。", ""),
            (false, "ログに `.env` の内容を含めない。", ""),
            (false, "ロックファイルの差分は変更とみなさない。", ""),
            (false, "ロックファイルは更新と同時にコミットしない。", ""),
            (true, "配布前はリリースビルドしなくてはならない。", ""),
            (false, "`pnpm test` を実行しなくてはいけない。", "Always run `pnpm test`."),
            (false, "pnpm を使わなくてはいけない。", "Use pnpm."),
            (false, "pnpm を使用しないといけない。", "Use pnpm."),
            (false, "pnpm を使用しないとダメ。", "Use pnpm."),
            (false, "ロックファイルの更新や確認が終わったら、古いキャッシュを使わない。", ""),
            (false, "`.env` の作成と検証が終わるまで、サーバーを起動しない。", ""),
            (false, "テストの削除や修正を行った後は、キャッシュを残さない。", ""),
            (false, "ロックファイルは手で編集しない（package-lock.json 等）。", "Never hand-edit the lockfile."),
            (false, "`.env` をコミットしない（`.env.local` など）。", ""),
            // Phrasings from issue #12 that v0.1.4 missed
            (false, "`.env` はコミット・共有しない。", ""),
            (false, "`.env` は Git リポジトリに含めないこと。", ""),
            (false, "CI のフックを飛ばすことは認めない。", "Never skip hooks."),
            (false, "`--no-verify` でフックを飛ばす → NG", "Never skip hooks with --no-verify."),
            // Non-git hooks (Claude Code / agent hooks) and OS flock lockfiles must not trigger
            (false, "フックが検出できない書き方であっても Claude は自分で実行しない（変数・スクリプトファイル・`python -c` 等による迂回も禁止）。", ""),
            (false, "Never bypass Claude Code hooks with scripts.", ""),
            (false, "Do not disable PreToolUse hooks.", ""),
            (false, "Never bypass Claude Code hooks; Git commit hooks are handled separately.", ""),
            (false, "Do not disable Cursor hooks.", ""),
            (false, "Never bypass UserPromptSubmit hooks.", ""),
            (false, "Codex のフックをスキップしない。", ""),
            (false, "Webフックを無効化しない。", ""),
            (false, "エージェントのフックを無効にしない。", ""),
            (false, "Claude はフックをスキップしない。", "Claude must never skip hooks."),
            (false, "CLAUDE.md に従い、フックをスキップしない。", "Follow CLAUDE.md and never skip hooks."),
            (false, "`$TMPDIR/app.lock` を `flock` した側だけがソケットを扱う（ロックファイルは消さない）。", ""),
            (false, "Never delete the flock lockfile in `$TMPDIR`.", ""),
            (false, "Never delete the flock lockfile in `$TMPDIR`; package the binary.", ""),
            (false, "Never delete PID files or lockfiles.", ""),
            (false, "PID ファイルとロックファイルは削除しない。", ""),
            (false, "`/var/lock/app.lock` のロックファイルは消さない。", ""),
            // Review regression cases: listed PM bans, permissions, tests-fresh tails, .env values, clauses
            (false, "pnpm も npm も使わない。", ""),
            (false, "pnpm と npm は使わない。", ""),
            (false, "pnpm/yarn は使わない。", ""),
            (false, "npm を使っても構わない。", ""),
            (false, "force push しても構わない。", ""),
            (false, "force push しても差し支えない。", ""),
            (false, "`--no-verify` は使ってもかまわない。", ""),
            (true, "リリースビルドしても構わない。", ""),
            (false, "テストを実行したら、結果を報告する。", ""),
            (false, "テストを実行した結果を PR に貼る。", ""),
            (false, "テストを実行するコマンドは Makefile にまとめる。", ""),
            (false, "`.env` の値を README に書かない。", ""),
            (false, "`.env` の値はコミットメッセージに書かない。", ""),
            (false, "`.env` の内容をログに書き込まない。", ""),
            (false, "`.env` の値を git に含めない。", ""),
            (false, "ロックファイルは自動生成なので、中身を手で編集しない。", "Never hand-edit the lockfile."),
            (false, "ロックファイル（pnpm が生成し、CI で検証する）は編集しない。", "Never hand-edit the lockfile."),
            (false, "ロックファイル（自動生成。手編集不可）は編集しない。", "Never hand-edit the lockfile."),
            (false, "設定ファイル（`.env` など）の編集は禁止。", "Never edit `.env`."),
            (false, "`eslint-disable` を使う場合は、理由を省略しない。", ""),
            (false, "`@ts-ignore` は使わない（どうしても必要な場合は相談する）。", "Do not add @ts-ignore comments."),
            (false, "テストに `.only` は付けない（デバッグ時は別ブランチで）。", "Never add .only to tests."),
            (false, "npm は使わない（必要な場合は相談する）。", "Never use npm."),
            // Opus probe regression cases: PM positive policies, polite forms, prohibitions, idioms, backticked verbs
            (false, "pnpm で統一する。", "Use pnpm."),
            (false, "pnpm を採用する。", "Use pnpm."),
            (false, "pnpm を常に使う。", "Always use pnpm."),
            (false, "pnpm を必ず使う。", "Always use pnpm."),
            (false, "pnpm を常に使用する。", "Always use pnpm."),
            (false, "pnpm を使います。", "Use pnpm."),
            (false, "pnpm で管理する。", "Use pnpm."),
            (false, "pnpm のみ使用可。", "Use pnpm only."),
            (false, "pnpm 以外は使用禁止。", "Use pnpm only."),
            (false, "npm はダメ。", "Never use npm."),
            (false, "npm は絶対ダメ。", "Never use npm."),
            (false, "main ブランチに force push するのは絶対にダメ。", "Never force-push to main."),
            (false, "ロックファイルを編集しないでほしい。", "Never hand-edit the lockfile."),
            (false, "npm を使わないようお願いします。", "Never use npm."),
            (false, "npm を使わないでください、と書いてある。", ""),
            (false, "`.env` ファイルには手を加えない。", "Never edit `.env`."),
            (false, "ロックファイルには手を加えない。", "Never hand-edit the lockfile."),
            (false, "マイグレーションに手を入れない。", "Never edit a migration."),
            (false, "テストを省略しない。", "Never skip tests."),
            (false, "テストを `skip` しないでください。", "Never skip tests."),
            (false, "テストが通ることを確認してから PR を出す。", "Make sure the tests pass before opening a PR."),
            (false, "秘密は.envに書かない。", "Never write secrets to .env."),
            (false, "APIキーは.envを編集しない。", "Never edit .env."),
            (false, "秘密は.envの値をログに書かない。", ""),
            (false, "開発中なら.envは編集しない。", ""),
            (false, "変更後testを実行する。", "Run tests after changes."),
            (false, "`JSON.parse` は絶対に使わない。", "Never use `JSON.parse`."),
            (false, "`JSON.parse` は決して呼ばない。", "Never call `JSON.parse`."),
            (false, "`docker system prune` は絶対に使わない。", "Never use `docker system prune`."),
            (false, "`docker system prune` は絶対禁止。", "Never run `docker system prune`."),
            (false, "force push (--force-with-lease=origin/main) は使わない。", "Never force-push."),
            (false, "force push は禁止しない。", ""),
            (true, "リリースビルドは禁止しない。", ""),
            (false, "--no-verify は禁止しない。", ""),
            (false, "新規依存関係追加時は`pnpm add`を使用すること。", "Always use `pnpm add` to add new dependencies."),
            (false, "`.env` は作成してはいけない。", "Never edit `.env`."),
            (false, "`.env` を作成するのは禁止。", "Never edit `.env`."),
            (false, "`.env` を作っちゃダメ。", "Never edit `.env`."),
            (false, "`.env` を作成するな。", "Never edit `.env`."),
            // A clause before the rule says when migrations are written, not
            // when the rule holds: 「時に」 is not a condition here, nor is
            // 「同時に」 (at once).
            (false, "本番環境の場合は、マイグレーションは追記のみにする。", "Keep migrations append-only."),
            (false, "デプロイ時に適用されたマイグレーションは変更不可。", "Keep migrations append-only."),
            (false, "同時に複数人が作業するため、マイグレーションは追記のみ。", "Keep migrations append-only."),
            (false, "リリース時にマイグレーションは不変とする。", "Keep migrations append-only."),
            (
                false,
                "スキーマを変更したら、新しいマイグレーションを追加し、既存のマイグレーションは変更不可。",
                "Keep migrations append-only.",
            ),
            (false, "新しいテーブルを作るなら、既存のマイグレーションは編集せず追記のみにする。", "Keep migrations append-only."),
            (false, "DB を変更するときは、マイグレーションは追記のみ。", "Keep migrations append-only."),
            // A rule the project adopted, not a past state.
            (false, "マイグレーションは追記のみ（変更不可）とした。", "Keep migrations append-only."),
            (false, "マイグレーションは必ず追記のみとした。", "Keep migrations append-only."),
            // Not a rule: a hedge over its scope, and the past.
            (false, "適用済みのマイグレーションが変更不可とは限らない。", ""),
            (false, "マイグレーションは変更不可だった。", ""),
        ];
        let ids = |text: &str, tc: &Toolchain| -> Vec<String> {
            if text.is_empty() {
                return Vec::new();
            }
            let sentences = ratchet_syntax::guidance::split_sentences("CLAUDE.md", &format!("- {text}\n"));
            propose(&sentences, tc).proposals.iter().map(|p| format!("{}:{:?}", p.rule.id, p.rule.kind)).collect()
        };
        let mut report = String::new();
        for (is_rust, ja, en) in cases {
            let tc = if *is_rust { rust.clone() } else { pnpm() };
            let (got, want) = (ids(ja, &tc), ids(en, &tc));
            if !en.is_empty() && want.is_empty() {
                report.push_str(&format!("English proposes nothing: {en}\n"));
            }
            if got != want {
                report.push_str(&format!("{ja} => {got:?}, want {want:?} ({en})\n"));
            }
        }
        assert!(report.is_empty(), "\n{report}");

        // Issue #12 yarn phrasings with no pre-detected package manager.
        let no_pm = Toolchain {
            package_manager: None,
            lockfile: None,
            test_command: None,
            test_runner: None,
            language: Language::Node,
            migration_dirs: vec![],
        };
        for text in [
            "パッケージマネージャ: yarn（npm/pnpm は使わない）",
            "この案件では **yarn** を使う。",
            "パッケージマネージャは yarn だけ。",
        ] {
            assert_eq!(ids(text, &no_pm), ["yarn-only:Action"], "{text}");
        }
        assert!(ids("yarn を使いこなすには慣れが要る。", &no_pm).is_empty());
    }

    /// What the `no-force-push` rule proposed for `doc` (a whole guidance
    /// file) blocks: (`git push -f origin <branch>` denied, for each branch).
    fn force_push_blocks(doc: &str, branches: &[&str]) -> Vec<bool> {
        let sentences = ratchet_syntax::guidance::split_sentences("CLAUDE.md", doc);
        let p = propose(&sentences, &pnpm());
        let rule = p
            .proposals
            .iter()
            .find(|prop| prop.rule.id == "no-force-push")
            .unwrap_or_else(|| panic!("no `no-force-push` for {doc:?}: {:?}", p.proposals))
            .rule
            .clone();
        match crate::commands::run_fixtures(&rule) {
            crate::commands::FixtureOutcome::Ran { total, failures } => {
                assert!(total >= 2 && failures.is_empty(), "{doc}: {failures:?}");
            }
            other => panic!("{doc}: unexpected fixture outcome: {other:?}"),
        }
        let plan = ratchet_core::types::Plan {
            version: 1,
            rules: vec![Rule { level: Level::Enforce, ..rule }],
            source_hash: String::new(),
            replaces_personal: false,
        };
        branches
            .iter()
            .map(|b| !ratchet_core::action::evaluate_command(&plan, &ratchet_shell::parse(&format!("git push -f origin {b}"))).is_empty())
            .collect()
    }

    /// A force-push ban is narrowed to one branch only when every sentence
    /// that states it names that one branch. A list of branches, a widened
    /// 「では」, 「production では」 (in production) or a second sentence
    /// with no branch keeps it on every branch.
    #[test]
    fn force_push_ban_is_scoped_to_a_branch_only_when_every_sentence_names_that_branch() {
        for (doc, branch) in [
            ("- `main` では force-push 禁止。\n", "main"),
            ("- main ブランチでは強制プッシュしない。\n", "main"),
            ("- main ブランチでは、force push は禁止。\n", "main"),
            ("- `main` では絶対に force push しない。\n", "main"),
            ("- **main** ではなく **develop** では force push 禁止。\n", "develop"),
            ("- main へ force push してはいけない。\n", "main"),
            ("- release ブランチでは特に、force push は厳禁。\n", "release"),
            ("- Never force-push to main.\n", "main"),
            ("- main へ force push しない。\n- main では強制プッシュ禁止。\n", "main"),
        ] {
            assert_eq!(force_push_blocks(doc, &[branch, "feature/x"]), [true, false], "{doc}");
        }
        for doc in [
            // A list keeps every item, not the last one.
            "- main / develop では force-push 禁止。\n",
            "- main と develop では force push しない。\n",
            "- main や develop では force push しないこと。\n",
            "- main・release では強制プッシュ禁止。\n",
            "- dev / main では force push 絶対禁止。\n",
            "- `git push --force` または `--force-with-lease` は **dev / main では絶対禁止**\n",
            "- main / develop へ force push しない。\n",
            "- Never force-push to main or develop.\n",
            "- Never force-push to `main`/`master`.\n",
            // 「では」 widened in the same clause or the same bullet.
            "- main ではもちろん、どのブランチでも force push しない。\n",
            "- main では当然、他のブランチでも force push は禁止。\n",
            "- main では squash merge を使い、どのブランチでも force push は禁止。\n",
            "- main では強制プッシュ禁止、develop も同様。\n",
            "- main では force push は禁止。他のブランチでも同様。\n",
            "- main では全ブランチと同じく force push 禁止。\n",
            "- main 以外の作業ブランチも含め、main では force push しない。\n",
            // 「production では」「release では」: in production, at release.
            "- production では force push しない。\n",
            "- release では force push は禁止。\n",
            // A ban with no branch elsewhere in the file stays.
            "- force push は禁止。\n- 特に main では force push 絶対禁止。\n",
            "- 特に main では force push 絶対禁止。\n- force push は禁止。\n",
            "- Never force-push.\n- Never force-push to main.\n",
            // Two sentences about two branches: neither is the only one.
            "- main へ force push しない。\n- develop では強制プッシュ禁止。\n",
        ] {
            let blocks = force_push_blocks(doc, &["main", "develop", "release", "dev", "feature/x"]);
            assert_eq!(blocks, [true; 5], "{doc}");
        }
    }

    /// Pairing branches with force-push keywords is linear: a 30 KB line of
    /// branch names and keywords is read in well under a second, where
    /// pairing every branch with every keyword took minutes.
    #[test]
    fn a_long_line_of_branches_and_force_push_keywords_is_read_in_linear_time() {
        let started = std::time::Instant::now();
        for (unit, tail) in [("main ではため force push ため", " force push は禁止。"), ("main では ", "force push は禁止。")] {
            let line = format!("- {}{tail}\n", unit.repeat(30_000 / unit.len()));
            assert!(line.len() >= 29_000, "{}", line.len());
            let sentences = ratchet_syntax::guidance::split_sentences("CLAUDE.md", &line);
            let p = propose(&sentences, &pnpm());
            assert!(p.proposals.iter().any(|prop| prop.rule.id == "no-force-push"), "{:?}", p.proposals);
            let text = line.trim_start_matches("- ").trim_end();
            assert!(match_enforceable_sentence("CLAUDE.md", 1, text, &pnpm()).is_some());
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "{:?}", started.elapsed());
    }

    /// Does `rule`, at enforce, deny `command`?
    fn denies(rule: &Rule, command: &str) -> bool {
        let plan = ratchet_core::types::Plan {
            version: 1,
            rules: vec![Rule { level: Level::Enforce, ..rule.clone() }],
            source_hash: String::new(),
            replaces_personal: false,
        };
        !ratchet_core::action::evaluate_command(&plan, &ratchet_shell::parse(command)).is_empty()
    }

    /// The one rule proposed for `text` (no package manager detected), after
    /// its fixtures pass.
    fn only_rule(text: &str) -> Rule {
        let sentences = ratchet_syntax::guidance::split_sentences("CLAUDE.md", &format!("- {text}\n"));
        let p = propose(&sentences, &Toolchain { package_manager: None, lockfile: None, ..pnpm() });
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

    /// A banned cluster of short switches (`git clean -fd`) is every letter
    /// in it, combined or split, in any order and with more letters: the
    /// rule does not stop at the literal word, and its fix does not suggest
    /// another spelling of the same command.
    #[test]
    fn a_banned_cluster_of_short_flags_blocks_every_spelling_of_it() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            (
                "Do not run `git clean -fd`: it deletes untracked work.",
                &[
                    "git clean -fd",
                    "git clean -df",
                    "git clean -f -d",
                    "git clean -d -f",
                    "git clean -fdx",
                    "git clean -xdf",
                    "git clean --force -d",
                    "git clean -d -e build -f",
                    "git clean -fd -- src",
                    "cd sub && git clean -dfx",
                ],
                &["git clean -f", "git clean -d", "git clean -n -d", "git clean -nd", "git status", "git clean --dry-run -f"],
            ),
            (
                "`git clean -fdx` を使っちゃダメ。",
                &["git clean -fdx", "git clean -xfd", "git clean -f -d -x", "git clean -fd -x", "git clean -x -df"],
                &["git clean -fd", "git clean -fx", "git clean -dx"],
            ),
            (
                "Never run `docker system prune -af`.",
                &["docker system prune -af", "docker system prune -fa", "docker system prune -a -f", "docker system prune -a --volumes -f"],
                &["docker system prune -a", "docker system prune -f", "docker image prune -af", "docker system df"],
            ),
            // Not a cluster: `go` reads `-race` as one word.
            ("Never run `go test -race`.", &["go test -race ./..."], &["go test -run X -tags y -cover"]),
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
        let fix = only_rule("Do not run `git clean -fd`.").fix.unwrap();
        assert!(fix.contains("-f -d, in any order"), "{fix}");
        // More than three letters is left as prose with a reason.
        let p = propose(&[sentence(1, "Never run `git clean -fdxq`.")], &pnpm());
        assert!(p.proposals.is_empty(), "{:?}", p.proposals);
        assert!(p.left_as_prose[0].reason.contains("more than three"), "{:?}", p.left_as_prose);
    }

    /// A banned command of several words ends at a space or the end of the
    /// line: `npm run build` is not `npm run build:web`, and `git add .`
    /// passes its own fixtures.
    #[test]
    fn a_banned_command_of_several_words_ends_where_its_last_word_ends() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            (
                "Never run `npm run build`; run `npm run build:web`.",
                &["npm run build", "npm run build > out.log", "npm run build -- --mode x", "FOO=1 npm run build", "npm --prefix app run build"],
                &["npm run build:web", "npm run build-storybook", "npm run builder"],
            ),
            (
                "Never run `git add .`; stage files by name.",
                &["git add .", "git add -A .", "git add src .", "git add . && git commit -m x"],
                &["git add .gitignore", "git add ./src", "git add src"],
            ),
            ("Never run `git checkout .`.", &["git checkout .", "git checkout -- ."], &["git checkout ./a.ts", "git checkout main"]),
            ("Never run `git restore .`.", &["git restore .", "git restore --staged ."], &["git restore .env.example"]),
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
    }

    /// A ban the sentence limits ("before", "without `-d`", "except when",
    /// 「まで」) or narrows ("in watch mode", "in this package") is not an
    /// enforce rule on the whole command, and no rule blocks the alternative
    /// the sentence itself gives.
    #[test]
    fn a_limited_ban_on_a_command_is_not_enforced_on_every_use_of_it() {
        let tc = Toolchain { package_manager: None, lockfile: None, ..pnpm() };
        let doc = "- Never run `vitest` in watch mode; use `vitest run`.\n\
                   - Do not run `pnpm test` in watch mode, use `pnpm test --run` instead.\n\
                   - Never run `docker compose up` without `-d`.\n\
                   - Do not run `git commit` before `pnpm test` passes.\n\
                   - Do not run `npm install` except when package.json changed.\n\
                   - テストが通るまで `git commit` は実行しない。\n\
                   - Never run `npm run build` in this package; run `npm run build:web`.\n";
        let p = propose(&ratchet_syntax::guidance::split_sentences("packages/web/AGENTS.md", doc), &tc);
        // 「テストが通るまで」 is also a tests-fresh rule, which is right.
        let prose: Vec<&Proposal> = p.proposals.iter().filter(|prop| prop.pack == "prose").collect();
        for prop in &prose {
            assert_eq!(prop.rule.max_level, Some(Level::Warn), "{} is enforceable: {:?}", prop.rule.id, prop.rule.from.quote);
            for alternative in ["vitest run", "pnpm test --run", "docker compose up -d", "npm run build:web"] {
                assert!(!denies(&prop.rule, alternative), "{} blocks `{alternative}`", prop.rule.id);
            }
        }
        let ids: Vec<&str> = prose.iter().map(|prop| prop.rule.id.as_str()).collect();
        assert_eq!(ids, ["no-npm-run-build"], "{:?}", p.left_as_prose);
        // What is left as prose says why (sentences that name no package
        // manager, whose template would give its own reason first).
        for (text, reason) in [
            ("Never run `vitest` in watch mode; use `vitest run`.", "block the alternative"),
            ("Never run `docker compose up` without `-d`.", "only sometimes"),
            ("Do not run `git commit` before `make test` passes.", "only sometimes"),
            ("Do not run `cargo update` except when Cargo.toml changed.", "only sometimes"),
            ("リリース前に `git tag` は実行しない。", "only sometimes"),
        ] {
            let p = propose(&ratchet_syntax::guidance::split_sentences("CLAUDE.md", &format!("- {text}\n")), &tc);
            assert!(!p.proposals.iter().any(|prop| prop.pack == "prose"), "{text}: {:?}", p.proposals);
            assert!(p.left_as_prose.iter().any(|l| l.reason.contains(reason)), "{text}: {:?}", p.left_as_prose);
        }

        // Asking first is what a blocking rule makes the agent do.
        for text in [
            "Never run `git push` without asking.",
            "**Never `git push` without an explicit instruction to push.**",
            "Do not run `npm publish` unless the user asks.",
            "Never run `terraform apply` in any circumstances.",
            "Never run `make deploy`.",
        ] {
            let rule = only_rule(text);
            assert_eq!(rule.max_level, None, "{text}");
        }
    }

    /// "Never run `a` and never run `b`" bans both commands, and a
    /// TypeScript expression (`as any`) is not a program to ban.
    #[test]
    fn every_prohibition_in_a_sentence_is_read_and_code_is_not_a_command() {
        let tc = Toolchain { package_manager: None, lockfile: None, ..pnpm() };
        let ids = |text: &str| -> Vec<String> {
            propose(&[sentence(1, text)], &tc).proposals.iter().map(|p| p.rule.id.clone()).collect()
        };
        assert_eq!(ids("Never run `npm publish` and never run `make deploy`."), ["no-npm-publish", "no-make-deploy"]);
        assert_eq!(ids("Never run `make a` or `make b`; never run `make c`."), ["no-make-a", "no-make-b", "no-make-c"]);
        // Each ban's alternative is its own: `make deploy` is not the fix for
        // `npm publish`.
        let p = propose(&[sentence(1, "Never run `npm publish` and never run `make deploy`.")], &tc);
        assert!(!p.proposals[0].rule.fix.as_deref().unwrap_or_default().contains("make deploy"), "{:?}", p.proposals[0].rule.fix);
        for text in ["Don't use `as any`.", "Never use `typeof window`.", "Never use `new Date()`."] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(!p.proposals.iter().any(|prop| prop.rule.kind == Kind::Action), "{text}: {:?}", p.proposals);
        }
    }

    /// With two lockfiles that disagree, a guide that uses one manager does
    /// not get a rule for the other: the sentence is left as prose and says
    /// why, unless the guidance itself names the manager to use.
    #[test]
    fn two_disagreeing_lockfiles_give_no_package_manager_rule_unless_the_guidance_names_one() {
        let tc = Toolchain {
            package_manager: None,
            lockfile: Some("bun.lockb".into()),
            test_command: Some("npm test".into()),
            test_runner: None,
            language: Language::Node,
            migration_dirs: vec![],
        };
        let doc = "- Run `npm install`, then `npm run dev`.\n- No `npm run build` as a smoke test; dev mode is enough.\n";
        let p = propose(&ratchet_syntax::guidance::split_sentences("AGENTS.md", doc), &tc);
        assert!(!p.proposals.iter().any(|prop| prop.pack == "package-manager"), "{:?}", p.proposals);
        assert!(p.left_as_prose.iter().any(|l| l.reason.contains("two lockfiles")), "{:?}", p.left_as_prose);

        let p = propose(&ratchet_syntax::guidance::split_sentences("AGENTS.md", "- Use npm.\n"), &tc);
        let ids: Vec<&str> = p.proposals.iter().map(|prop| prop.rule.id.as_str()).collect();
        assert_eq!(ids, ["npm-only"]);
    }

    /// A package-manager rule comes from a sentence whose negation is about
    /// the other manager, not from any sentence that names it and says "no"
    /// or "never" about something else.
    #[test]
    fn a_package_manager_rule_needs_a_negation_about_the_other_manager() {
        for text in [
            "Use `npx tsc --noEmit` to typecheck; never commit type errors.",
            "Run `npm run type-check` - must exit 0 with no errors.",
            "`npx prisma generate` を実行する（エラーがあってはいけない）。",
        ] {
            let p = propose(&ratchet_syntax::guidance::split_sentences("CLAUDE.md", &format!("- {text}\n")), &pnpm());
            assert!(!p.proposals.iter().any(|prop| prop.pack == "package-manager"), "{text}: {:?}", p.proposals);
        }
        for text in [
            "Never use npm or yarn.",
            "Use pnpm, never npm.",
            "No `npm install`: this repo uses pnpm.",
            "npm must not be used here.",
            "npm は使わない。",
            "npm と yarn は使わない。",
        ] {
            let p = propose(&ratchet_syntax::guidance::split_sentences("CLAUDE.md", &format!("- {text}\n")), &pnpm());
            assert_eq!(p.proposals.first().map(|prop| prop.rule.id.as_str()), Some("pnpm-only"), "{text}: {:?}", p.left_as_prose);
        }
    }

    /// "Do not modify `pnpm-lock.yaml` by hand" is a lockfile rule, and a
    /// package-manager rule from another sentence does not count it as
    /// covered.
    #[test]
    fn a_lockfile_ban_that_names_the_file_is_a_lockfile_rule() {
        for doc in [
            "- Use pnpm.\n- Do not modify `pnpm-lock.yaml` by hand.\n",
            "- Do not modify `pnpm-lock.yaml` by hand.\n",
            "- `pnpm-lock.yaml` を手で編集しない。\n",
            "- Never edit package-lock.json or yarn.lock directly.\n",
            "- Do not hand-edit `Cargo.lock` or `go.sum`.\n",
        ] {
            let p = propose(&ratchet_syntax::guidance::split_sentences("CLAUDE.md", doc), &pnpm());
            let rule = p
                .proposals
                .iter()
                .find(|prop| prop.rule.id == "no-lockfile-edits")
                .unwrap_or_else(|| panic!("{doc}: {:?} / {:?}", p.proposals, p.left_as_prose));
            assert_eq!(rule.rule.from.line, Some(if doc.starts_with("- Use") { 2 } else { 1 }), "{doc}");
            assert!(p.left_as_prose.is_empty(), "{doc}: {:?}", p.left_as_prose);
        }
        // Not a lockfile rule: committing it, or a lock a process holds.
        for text in ["Always commit `pnpm-lock.yaml`.", "Never delete the lock file in /tmp/ while the server runs."] {
            let p = propose(&[sentence(1, text)], &pnpm());
            assert!(!p.proposals.iter().any(|prop| prop.rule.id == "no-lockfile-edits"), "{text}: {:?}", p.proposals);
        }
    }

    /// A lockfile named in a sentence that does not forbid editing it (what
    /// a release zip ships, which files a manager uses) is no lockfile
    /// rule: the negation has to govern an edit of the lockfile, in the
    /// same clause. The bans keep their rule, active, passive or as a noun.
    #[test]
    fn a_lockfile_rule_needs_a_negated_edit_of_the_lockfile() {
        let npm = Toolchain { package_manager: Some("npm".into()), lockfile: Some("package-lock.json".into()), ..pnpm() };
        let lockfile_rule = |doc: &str| {
            let p = propose(&ratchet_syntax::guidance::split_sentences("AGENTS.md", doc), &npm);
            p.proposals.iter().find(|prop| prop.rule.id == "no-lockfile-edits").map(|prop| prop.rule.from.quote.clone())
        };
        for doc in [
            "The free zip ships only runtime files: no `admin-src`, `package.json`, `package-lock.json` or `.nvmrc`.\n\nNever run `npm publish`.\n",
            // As written in the corpus (msrbuilds/elementor-mcp AGENTS.md:298).
            "- **Admin UI source (from 3.19 builds, user decision 2026-10-01).** The free zip ships only runtime files: no `admin-src`, `admin-build`, `package.json`, `package-lock.json`, `webpack.config.js` or `.nvmrc`. It is downloaded from GitHub next to the public repo.\n",
            "The release archive has no `node_modules` and no `package-lock.json`.\n",
            "Do not use `package-lock.json` or `yarn.lock`.\n",
            "Never run `npm ci` without `package-lock.json`.\n",
            "Do not forget to commit `yarn.lock`.\n",
        ] {
            assert_eq!(lockfile_rule(doc), None, "{doc}");
        }
        for text in [
            "Do not modify `pnpm-lock.yaml` by hand.",
            "Never edit package-lock.json or yarn.lock directly.",
            "Do not hand-edit `Cargo.lock` or `go.sum`.",
            "Don't hand-edit lockfiles.",
            "Never hand-edit the lockfile.",
            "Never manually edit `package-lock.json`.",
            "Avoid editing the lockfile.",
            "Do not touch the lockfile.",
            "Never overwrite the lockfile.",
            "Never edit the lock files your package manager writes.",
            "Lockfiles must not be edited by hand.",
            "`package-lock.json` is generated, so never edit it.",
            "`yarn.lock` should never be modified manually.",
            "No manual lockfile edits.",
            "No changes to `package-lock.json` by hand.",
            "Never commit lockfile changes you did not make with npm.",
        ] {
            assert_eq!(lockfile_rule(&format!("{text}\n")).as_deref(), Some(text), "{text}");
        }
    }

    /// `@ts-expect-error` and `#[expect(...)]` are in the suppression rule
    /// when the sentence bans them, and are allowed when the guidance says
    /// to use them instead.
    /// A sentence that says to run another test runner is not a rule that
    /// requires the detected command: the agent that runs `phpunit`, as told,
    /// is not blocked until it runs `npm test`.
    #[test]
    fn a_test_sentence_that_names_another_runner_does_not_require_the_detected_command() {
        let npm = Toolchain { package_manager: Some("npm".into()), lockfile: Some("package-lock.json".into()), test_command: Some("npm test".into()), ..pnpm() };
        let propose_for = |text: &str, tc: &Toolchain| propose(&ratchet_syntax::guidance::split_sentences("AGENTS.md", &format!("{text}\n")), tc);
        for text in [
            "Run tests from the plugin root: `phpunit`.",
            "Always run the tests with `./vendor/bin/phpunit` before finishing.",
            "- `npm run test:schema` -- Run schema validation tests only",
            "Run the tests with `pytest` before you finish.",
        ] {
            let p = propose_for(text, &npm);
            assert!(!p.proposals.iter().any(|prop| prop.rule.id == "tests-fresh"), "{text}: {:?}", p.proposals);
            // (The package-manager template reads the npm entry first and
            // gives its own reason.)
            assert!(
                text.contains("npm")
                    || p.left_as_prose.iter().any(|l| l.reason.ends_with("the detected test command is `npm test`")),
                "{text}: {:?}",
                p.left_as_prose
            );
        }
        // The detected command, a spelling of it, or no command at all still
        // gives the rule.
        let uv = Toolchain { test_command: Some("uv run pytest".into()), language: Language::Python, ..npm.clone() };
        for (text, tc) in [
            ("Run the tests before you finish.", &npm),
            ("Always run `npm run test` before finishing.", &npm),
            ("Run `npm test` before finishing; the PHP tests run with `phpunit`.", &npm),
            ("Run the tests with `pytest -x` before you finish.", &uv),
            ("Run tests with `./gradlew test` before finishing.", &Toolchain { test_command: Some("gradlew test".into()), ..npm.clone() }),
        ] {
            let p = propose_for(text, tc);
            assert!(p.proposals.iter().any(|prop| prop.rule.id == "tests-fresh"), "{text}: {:?} {:?}", p.proposals, p.left_as_prose);
        }
    }

    /// A sentence that names the runner the detected test command runs
    /// names that command: with `"test": "jest"`, `npx jest` is `npm test`,
    /// and with `"test": "vitest"`, `pnpm vitest` is `pnpm test`. A runner
    /// the script does not run is still another runner.
    #[test]
    fn a_test_sentence_that_names_the_runner_of_the_test_script_requires_the_detected_command() {
        let npm = Toolchain {
            package_manager: Some("npm".into()),
            lockfile: Some("package-lock.json".into()),
            test_command: Some("npm test".into()),
            test_runner: Some("jest".into()),
            ..pnpm()
        };
        let vitest = Toolchain { test_runner: Some("vitest".into()), ..pnpm() };
        let node = Toolchain { test_runner: Some("node --test".into()), ..npm.clone() };
        let guide = |text: &str| format!("# A\n\n{text}\n\nNever run `make deploy`.\n");
        for (text, tc, cmd) in [
            ("Always run the tests (`npx jest`) before you finish.", &npm, "npm test"),
            ("Always run the tests (`jest`) before you finish.", &npm, "npm test"),
            ("Always run the tests (`jest --coverage`) before you finish.", &npm, "npm test"),
            ("Run the test suite with `yarn jest` before you finish.", &npm, "npm test"),
            ("Run the test suite with `pnpm vitest` before you finish.", &vitest, "pnpm test"),
            ("Run the test suite with `pnpm exec vitest run` before you finish.", &vitest, "pnpm test"),
            ("Run the tests with `npx vitest` before you finish.", &vitest, "pnpm test"),
            ("Run the tests with `node --test` before you finish.", &node, "npm test"),
        ] {
            let p = propose(&ratchet_syntax::guidance::split_sentences("AGENTS.md", &guide(text)), tc);
            let rule = p
                .proposals
                .iter()
                .find(|prop| prop.rule.id == "tests-fresh")
                .unwrap_or_else(|| panic!("{text}: {:?} / {:?}", p.proposals, p.left_as_prose));
            let RuleSpec::Freshness(spec) = &rule.rule.spec else { panic!("not a freshness rule") };
            assert_eq!(spec.commands, [cmd], "{text}");
            assert_eq!(rule.rule.from.quote, text);
            assert!(p.proposals.iter().any(|prop| prop.rule.id == "no-make-deploy"), "{text}: {:?}", p.proposals);
        }
        // Another runner than the script's, or no script runner known.
        for (text, tc) in [
            ("Run the test suite with `pnpm vitest` before you finish.", &npm),
            ("Always run the tests (`npx mocha`) before you finish.", &npm),
            ("Always run the tests (`npx jest`) before you finish.", &Toolchain { test_runner: None, ..npm.clone() }),
            ("Run the tests with `pytest` before you finish.", &npm),
        ] {
            let p = propose(&ratchet_syntax::guidance::split_sentences("AGENTS.md", &guide(text)), tc);
            assert!(!p.proposals.iter().any(|prop| prop.rule.id == "tests-fresh"), "{text}: {:?}", p.proposals);
        }
    }

    /// A ban that holds for two commands run as a pair, in the main
    /// checkout, or for what the subject of the sentence does ("smoke
    /// scripts must ..., never `tail -1`") is narrower than a rule on the
    /// command: the rule is proposed and goes no higher than warn, from
    /// `init` and from `lint --fix --rules` alike. The first two are from
    /// msrbuilds/elementor-mcp AGENTS.md:76 and :455, as written.
    #[test]
    fn a_ban_limited_to_a_pair_the_main_checkout_or_a_subject_is_capped_at_warn() {
        let tc = Toolchain { package_manager: None, lockfile: None, test_command: None, test_runner: None, language: Language::Unknown, migration_dirs: vec![] };
        let capped = [
            ("**Templates library store.** Tests that seed the `CACHE_KEY` transient exercise only the legacy branch. Never run `git stash` / `git stash pop` as a pair in the main repo to test a clean tree: with only `pro/` dirty nothing is stashed and the pop applies an old unrelated stash (`backup-before-canonical-3.15.1-sync`). Tests: `pro/tests/unit/library/TemplatesStoreTest.php`.", "no-git-stash"),
            ("- **WP-CLI output carries other plugins' PHP notices on stdout** (Elementor's deprecations here); smoke scripts must filter captured values to their expected shape, never `tail -1`.", "no-tail-1"),
            ("Never run `git stash` / `git stash pop` as a pair in the main repo to test a clean tree.", "no-git-stash"),
            ("Smoke scripts must filter captured values to the last JSON line, never `tail -1`.", "no-tail-1"),
            ("Smoke scripts must never call `tail -1`.", "no-tail-1"),
            ("Never run `git stash` and `git stash pop` together.", "no-git-stash"),
            ("Never run `cargo update` together with other changes.", "no-cargo-update"),
            ("Never run `git clean -fdx` to reset files in the main worktree.", "no-git-clean-fdx"),
            ("To test a clean tree, never run `git stash` in the main repository.", "no-git-stash"),
            ("Release scripts must build first, never `make deploy`.", "no-make-deploy"),
            ("CI must never run `make deploy`.", "no-make-deploy"),
        ];
        for (line, id) in capped {
            let sentences = ratchet_syntax::guidance::split_sentences("AGENTS.md", &format!("{line}\n"));
            let p = propose(&sentences, &tc);
            let rule = p.proposals.iter().find(|prop| prop.rule.id == id).unwrap_or_else(|| panic!("{line}: {:?} / {:?}", p.proposals, p.left_as_prose));
            assert_eq!(rule.rule.max_level, Some(Level::Warn), "{line}");
            assert!(rule.hedged, "{line}");
            let sentence = sentences.iter().find(|s| s.text.contains(&format!("`{}", rule.rule.action().unwrap().matcher.program[0]))).unwrap();
            let hint = match_enforceable_sentence("AGENTS.md", 1, &sentence.text, &tc).unwrap_or_else(|| panic!("{line}: no W102 proposal"));
            assert_eq!((hint.rule.id.as_str(), hint.rule.max_level), (id, Some(Level::Warn)), "{line}");
        }
        // The whole repository, the agent as the subject, or no qualifier: no cap.
        for (line, id) in [
            ("Never run `git stash`.", "no-git-stash"),
            ("Never run `git stash`; commit to a branch instead.", "no-git-stash"),
            ("You must ask first, never `make deploy`.", "no-make-deploy"),
            ("Agents must open a pull request, never `make deploy`.", "no-make-deploy"),
            ("Contributors must use the release workflow, never `make deploy`.", "no-make-deploy"),
            ("We must keep history linear; never run `git merge --no-ff`.", "no-git-merge-no-ff"),
            ("Never run `make deploy`; deploys go together with the release.", "no-make-deploy"),
            ("Subagents must never run `make deploy`.", "no-make-deploy"),
            ("Sub-agents must never run `make deploy`.", "no-make-deploy"),
            ("Claude Code must never run `make deploy`.", "no-make-deploy"),
            ("Codex CLI must never run `make deploy`.", "no-make-deploy"),
            ("Windsurf must never run `make deploy`.", "no-make-deploy"),
            ("OpenCode must never run `make deploy`.", "no-make-deploy"),
            ("Agentic tools must never run `make deploy`.", "no-make-deploy"),
            ("AI agents must never run `make deploy`.", "no-make-deploy"),
            ("All agents must never run `make deploy`.", "no-make-deploy"),
            ("Users must never run `make deploy`.", "no-make-deploy"),
            ("Team members must never run `make deploy`.", "no-make-deploy"),
        ] {
            let p = propose(&ratchet_syntax::guidance::split_sentences("AGENTS.md", &format!("{line}\n")), &tc);
            let rule = p.proposals.iter().find(|prop| prop.rule.id == id).unwrap_or_else(|| panic!("{line}: {:?} / {:?}", p.proposals, p.left_as_prose));
            assert_eq!(rule.rule.max_level, None, "{line}");
        }
    }

    /// `--` in a quoted command ends the options; it is no flag. The rule
    /// is built from the other words, catches the command with and without
    /// `--`, and its own examples hold, so `lint --fix --rules` writes it.
    #[test]
    fn a_bare_double_dash_in_a_quoted_command_is_not_a_flag() {
        use crate::commands::{run_fixtures, FixtureOutcome};
        let tc = Toolchain { package_manager: None, lockfile: None, test_command: None, test_runner: None, language: Language::Unknown, migration_dirs: vec![] };
        for (text, id, without) in [
            ("Never run `git add -- .`.", "no-git-add", "git add ."),
            ("Never run `git checkout -- .`.", "no-git-checkout", "git checkout ."),
        ] {
            let p = propose(&ratchet_syntax::guidance::split_sentences("CLAUDE.md", &format!("{text}\n")), &tc);
            let rule = &p.proposals.iter().find(|prop| prop.rule.id == id).unwrap_or_else(|| panic!("{text}: {:?} / {:?}", p.proposals, p.left_as_prose)).rule;
            let spec = rule.action().unwrap();
            assert!(!spec.matcher.flags.iter().any(|f| f == "--"), "{text}: {:?}", spec.matcher);
            let Fixtures::Action { matching, .. } = &rule.tests else { panic!("not action fixtures") };
            assert!(matching.iter().any(|m| m == without) && matching.iter().any(|m| m.ends_with("-- .")), "{text}: {matching:?}");
            match run_fixtures(rule) {
                FixtureOutcome::Ran { failures, .. } => assert!(failures.is_empty(), "{text}: {failures:?}"),
                other => panic!("{text}: {other:?}"),
            }
            assert_eq!(match_enforceable_sentence("CLAUDE.md", 1, text, &tc).map(|p| p.rule.id), Some(id.to_string()));
        }
    }

    /// 「Don’t」 pasted from an editor reads as `Don't` for every template,
    /// and the rule still quotes the sentence as written.
    #[test]
    fn a_typographic_apostrophe_reads_as_an_ascii_one() {
        let cases = [
            "Don't run `cargo publish`.",
            "Don't edit `.env`.",
            "Don't hand-edit lockfiles.",
            "Don't force-push to main.",
            "Don't force-push.",
            "Don't use npm.",
            "Don't commit with --no-verify.",
            "Don't add .only or .skip to tests.",
            "Don't add @ts-ignore comments.",
            "Don't edit a migration that exists at HEAD.",
            "Don't call `Date.now()`.",
            "You mustn't run `terraform apply`.",
            "Always run `pnpm test` before finishing; don't skip it.",
        ];
        let ids = |text: &str| {
            let p = propose(&ratchet_syntax::guidance::split_sentences("CLAUDE.md", &format!("{text}\n")), &pnpm());
            (p.proposals.iter().map(|p| (p.rule.id.clone(), p.rule.from.quote.clone())).collect::<Vec<_>>(), p.left_as_prose)
        };
        for ascii in cases {
            let (want, _) = ids(ascii);
            assert!(!want.is_empty(), "{ascii}");
            for apostrophe in ['\u{2019}', '\u{2018}', '\u{2BC}'] {
                let typographic = ascii.replace('\'', &apostrophe.to_string());
                let (got, prose) = ids(&typographic);
                let got_ids: Vec<&String> = got.iter().map(|(id, _)| id).collect();
                let want_ids: Vec<&String> = want.iter().map(|(id, _)| id).collect();
                assert_eq!(got_ids, want_ids, "{typographic}: {prose:?}");
                assert!(got.iter().all(|(_, quote)| *quote == typographic), "{typographic}: {got:?}");
            }
        }
        // tests-fresh reads the sentence as written, as before.
        let typographic = "Don\u{2019}t finish before `pnpm test` passes.";
        assert_eq!(ids(typographic).0.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), ["tests-fresh"]);
        // In a code span the character is part of the command.
        assert_eq!(super::templates::ascii_apostrophes("Don\u{2019}t run `echo \u{2019}x\u{2019}`."), "Don't run `echo \u{2019}x\u{2019}`.");
    }

    /// Text that is not a claim for lint is not a rule for init: prose under
    /// `<!-- ratchet: advice -->`, a question, a ban quoted as an example and
    /// reported speech. A rule cited in the present tense still counts.
    #[test]
    fn advice_questions_quoted_examples_and_reported_speech_give_no_rule() {
        let doc = "# Project\n\n## Guidelines\n\nNever run `make deploy-a`.\n\n## Release\n\n<!-- ratchet: advice -->\nNever run `make deploy-b`.\n\n## FAQ\n\nWhy do we never run `docker compose down -v`?\n\nFor example, a guidance file might say \"Never run `make deploy-c`\".\n\nThe old README said to never run `make deploy-d`, but that no longer applies.\n\nThe style guide says to never run `make deploy-e`.\n\nNever run `make deploy-f` (why would you?).\n";
        let p = propose(&ratchet_syntax::guidance::split_sentences("CLAUDE.md", doc), &Toolchain { package_manager: None, lockfile: None, ..pnpm() });
        let lines: Vec<u32> = p.proposals.iter().map(|p| p.rule.from.line.unwrap()).collect();
        assert_eq!(lines, [5, 20, 22], "{:?}", p.proposals.iter().map(|p| &p.rule.id).collect::<Vec<_>>());
        for (line, reason) in [(14, "a question"), (16, "an example in quotes"), (18, "reported speech")] {
            assert!(
                p.left_as_prose.iter().any(|l| l.line == line && l.reason.starts_with(reason)),
                "{line}: {:?}",
                p.left_as_prose
            );
        }
        assert!(!p.left_as_prose.iter().any(|l| l.line == 10), "{:?}", p.left_as_prose);
        // tests-fresh does not read a quoted example either.
        let quoted = "Keep test names short.\n\nFor example, a guide might say \"`pnpm test` must pass before you finish\".\n";
        let p = propose(&ratchet_syntax::guidance::split_sentences("CLAUDE.md", quoted), &pnpm());
        assert!(p.proposals.is_empty(), "{:?}", p.proposals);
        // A double-quoted name is not an example: `Never edit ".env".`
        let env = propose(&ratchet_syntax::guidance::split_sentences("CLAUDE.md", "Never edit \".env\" files.\n"), &pnpm());
        assert_eq!(env.proposals.len(), 1, "{:?}", env.left_as_prose);
    }

    #[test]
    fn the_suppression_rule_covers_the_expect_forms_only_when_the_guidance_bans_them() {
        let rust = Toolchain { language: Language::Rust, ..pnpm() };
        let cases: &[(&Toolchain, &str, &str, bool)] = &[
            (&pnpm(), "NEVER use `as any`, `@ts-ignore`, or `@ts-expect-error`.", "// @ts-expect-error legacy", true),
            (&pnpm(), "`@ts-ignore` や `@ts-expect-error` を書かない。", "// @ts-expect-error legacy", true),
            (&pnpm(), "Never use `@ts-ignore`; use `@ts-expect-error` instead.", "// @ts-expect-error legacy", false),
            (&pnpm(), "Do not add @ts-ignore or eslint-disable comments.", "// @ts-expect-error legacy", false),
            (&rust, "Do not add `#[allow(clippy::...)]` or `#[expect(clippy::...)]` to silence lints.", "#[expect(clippy::all)]", true),
            (&rust, "Never add `#[allow(...)]` to silence lints; prefer `#[expect(...)]` with a reason.", "#[expect(clippy::all)]", false),
            (&rust, "Do not add lint suppressions.", "#[expect(clippy::all)]", false),
        ];
        for (tc, text, line, flagged) in cases {
            let p = propose(&ratchet_syntax::guidance::split_sentences("CLAUDE.md", &format!("- {text}\n")), tc);
            let rule = &p
                .proposals
                .iter()
                .find(|prop| prop.rule.id == "no-new-suppressions")
                .unwrap_or_else(|| panic!("{text}: {:?}", p.proposals))
                .rule;
            match crate::commands::run_fixtures(rule) {
                crate::commands::FixtureOutcome::Ran { failures, .. } => assert!(failures.is_empty(), "{text}: {failures:?}"),
                other => panic!("{text}: {other:?}"),
            }
            let RuleSpec::Artifact(ArtifactCheck::Line(check)) = &rule.spec else { panic!("{text}: {:?}", rule.spec) };
            assert_eq!(Regex::new(&check.pattern).unwrap().is_match(line), *flagged, "{text}: {} on {line}", check.pattern);
            // The other suppression is flagged either way.
            let other = if line.starts_with('#') { "#[allow(dead_code)]" } else { "// @ts-ignore" };
            assert!(Regex::new(&check.pattern).unwrap().is_match(other), "{text}");
        }
    }
}
