//! Rule fixture runner (`ratchet test`), single-example evaluator for `lint`,
//! and model-test entry points.

use anyhow::Result;
use ratchet_core::types::{ArtifactCheck, Expect, Fixtures, Rule, RuleSpec};
use ratchet_core::{action, artifact, freshness};
use ratchet_io::paths;

use crate::commands::shared::{find_root, load, plural};
use crate::style::{self, outln};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixtureOutcome {
    /// The rule has no fixtures.
    None,
    /// The check type is not evaluated by this build.
    Skipped(String),
    Ran { total: usize, failures: Vec<String> },
}

pub(crate) fn lex(s: &str) -> Vec<ratchet_core::types::SimpleCommand> {
    ratchet_shell::parse(s)
}

fn action_example_hit(rule: &Rule, spec: &ratchet_core::types::ActionSpec, s: &str) -> bool {
    if spec.matcher.is_path_write() {
        action::rule_matches_write(rule, s)
    } else if spec.matcher.is_path_read() {
        action::rule_matches_read(rule, s)
    } else if spec.matcher.is_tool_match() {
        let (tool, args) = match s.split_once(char::is_whitespace) {
            Some((t, a)) => (t, a.trim()),
            None => (s, ""),
        };
        action::rule_matches_tool(rule, tool, args)
    } else {
        action::rule_matches_commands(rule, &lex(s))
    }
}

/// Runs a rule's inline fixtures through the same matchers the hooks use.
pub fn run_fixtures(rule: &Rule) -> FixtureOutcome {
    if let RuleSpec::Artifact(ArtifactCheck::Unsupported { check_type }) = &rule.spec {
        return FixtureOutcome::Skipped(format!("`{check_type}` checks are not evaluated by this build"));
    }
    let mut total = 0;
    let mut failures = Vec::new();
    let mut expect = |hit: bool, want_hit: bool, what: String| {
        total += 1;
        if hit != want_hit {
            failures.push(format!("{what}: expected {}", if want_hit { "a hit" } else { "no hit" }));
        }
    };
    match (&rule.spec, &rule.tests) {
        (_, Fixtures::None) => return FixtureOutcome::None,
        (RuleSpec::Action(spec), Fixtures::Action { matching, no_match }) => {
            for s in matching {
                expect(action_example_hit(rule, spec, s), true, format!("match `{s}`"));
            }
            for s in no_match {
                expect(action_example_hit(rule, spec, s), false, format!("no_match `{s}`"));
            }
        }
        (RuleSpec::Artifact(ArtifactCheck::Line(_)), Fixtures::Snippets { invalid, valid }) => {
            for s in invalid {
                expect(artifact::line_rule_matches(rule, s), true, format!("invalid `{s}`"));
            }
            for s in valid {
                expect(artifact::line_rule_matches(rule, s), false, format!("valid `{s}`"));
            }
        }
        (RuleSpec::Artifact(ArtifactCheck::Diff(_)), Fixtures::Diff(fixtures)) => {
            for (i, f) in fixtures.iter().enumerate() {
                expect(artifact::diff_rule_fails(rule, f), f.expect == Expect::Fail, format!("diff fixture {}", i + 1));
            }
        }
        (RuleSpec::Freshness(_), Fixtures::Trace(fixtures)) => {
            for (i, f) in fixtures.iter().enumerate() {
                expect(freshness::trace_fails(rule, f, &lex), f.expect == Expect::Fail, format!("trace fixture {}", i + 1));
            }
        }
        _ => {
            return FixtureOutcome::Ran {
                total: 1,
                failures: vec!["the `tests:` shape does not fit this kind of check".to_string()],
            };
        }
    }
    FixtureOutcome::Ran { total, failures }
}

/// Does `rule` catch this one example? The single-example form of
/// `run_fixtures`, for `ratchet lint` (E003, E004, E005), through the same
/// matchers the hooks use. `example` is a command line (`when: run`), a
/// repo-relative path (`when: write` / `when: read`), a tool name (and
/// optional JSON args) for `when: tool`, one line of a file (`when: commit`),
/// or a trace in arrow form (`when: finish`, see
/// `ratchet_syntax::skill::parse_trace`). `None` when the example cannot
/// be evaluated: an unsupported check type, a diff/command check (its fixtures
/// are not single strings), or a trace that does not parse.
pub fn example_hit(rule: &Rule, example: &str) -> Option<bool> {
    match &rule.spec {
        RuleSpec::Action(spec) => Some(action_example_hit(rule, spec, example)),
        RuleSpec::Artifact(ArtifactCheck::Line(_)) => Some(artifact::line_rule_matches(rule, example)),
        RuleSpec::Artifact(_) => None,
        RuleSpec::Freshness(_) => {
            let trace = ratchet_syntax::skill::parse_trace(example).ok()?;
            let fixture = ratchet_core::types::TraceFixture { trace, expect: Expect::Fail };
            Some(freshness::trace_fails(rule, &fixture, &lex))
        }
    }
}

/// An example asked of many rules: it is lexed at most once.
pub struct Example<'a> {
    text: &'a str,
    commands: std::cell::OnceCell<Vec<ratchet_core::types::SimpleCommand>>,
}

impl<'a> Example<'a> {
    pub fn new(text: &'a str) -> Example<'a> {
        Example { text, commands: std::cell::OnceCell::new() }
    }
}

/// `example_hit` of one rule for many examples: what the rule matches with
/// is compiled once.
pub enum ExampleMatcher<'a> {
    Command(Option<action::CommandRuleMatcher<'a>>),
    Write(Option<action::WriteRuleMatcher>),
    Line(Option<artifact::LineMatcher>),
    /// Rules few enough, or cheap enough, to ask as they are.
    Other(&'a Rule),
}

impl<'a> ExampleMatcher<'a> {
    pub fn new(rule: &'a Rule) -> ExampleMatcher<'a> {
        match &rule.spec {
            RuleSpec::Action(spec) if spec.matcher.is_path_write() => ExampleMatcher::Write(action::WriteRuleMatcher::new(rule)),
            RuleSpec::Action(spec) if !spec.matcher.is_path_read() && !spec.matcher.is_tool_match() => {
                ExampleMatcher::Command(action::CommandRuleMatcher::new(rule))
            }
            RuleSpec::Artifact(ArtifactCheck::Line(_)) => ExampleMatcher::Line(artifact::LineMatcher::new(rule)),
            _ => ExampleMatcher::Other(rule),
        }
    }

    /// Does the rule catch `example`? False when it cannot be evaluated.
    pub fn hits(&self, example: &Example) -> bool {
        match self {
            ExampleMatcher::Command(m) => {
                m.as_ref().is_some_and(|m| m.matches(example.commands.get_or_init(|| lex(example.text))))
            }
            ExampleMatcher::Write(m) => m.as_ref().is_some_and(|m| m.matches(example.text)),
            ExampleMatcher::Line(m) => m.as_ref().is_some_and(|m| m.matches(example.text)),
            ExampleMatcher::Other(rule) => example_hit(rule, example.text) == Some(true),
        }
    }
}

/// `ratchet test --list-models [--json]`: displays built-in and custom
/// (`.ratchet/models.yaml`) harnesses, drivers, and aliases with PATH status.
pub(crate) fn test_list_models(json: bool) -> Result<i32> {
    use ratchet_modeltest::spec::{list_available_models, CatalogKind, ModelRegistry};

    let root = std::env::current_dir().ok().and_then(|d| paths::repo_root(&d));
    // Validate any present models.yaml so syntax errors are surfaced cleanly.
    let registry = ModelRegistry::load(root.as_deref())?;
    let entries = list_available_models(root.as_deref());

    if json {
        let config_files: Vec<String> = registry
            .loaded_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let doc = serde_json::json!({
            "version": 1,
            "config_files": config_files,
            "models": entries,
        });
        crate::style::out_json(&doc)?;
        return Ok(0);
    }

    let harnesses: Vec<_> = entries
        .iter()
        .filter(|e| matches!(e.kind, CatalogKind::Harness | CatalogKind::CustomDriver))
        .collect();
    let aliases: Vec<_> = entries
        .iter()
        .filter(|e| matches!(e.kind, CatalogKind::Alias | CatalogKind::CustomAlias))
        .collect();

    if !harnesses.is_empty() {
        outln!("{}", style::bold("Harnesses & drivers:"));
        let name_w = harnesses.iter().map(|e| e.name.len()).max().unwrap_or(4).max(7);
        let cli_w = harnesses.iter().map(|e| e.cli.len()).max().unwrap_or(3).max(3);
        let hook_w = harnesses
            .iter()
            .map(|e| e.hook_target.as_deref().unwrap_or("none").len())
            .max()
            .unwrap_or(5)
            .max(5);
        outln!(
            "  {:name_w$}  {:7}  {:cli_w$}  {:hook_w$}  status",
            "harness",
            "source",
            "cli",
            "hooks",
        );
        for e in &harnesses {
            let src = if e.kind == CatalogKind::CustomDriver { "custom" } else { "builtin" };
            let hooks = e.hook_target.as_deref().unwrap_or("none");
            let status = if e.available { style::green("installed") } else { style::dim("not on PATH") };
            outln!(
                "  {:name_w$}  {:7}  {:cli_w$}  {:hook_w$}  {status}",
                e.name,
                src,
                e.cli,
                hooks,
            );
        }
    }

    if !aliases.is_empty() {
        outln!();
        outln!("{}", style::bold("Aliases:"));
        let name_w = aliases.iter().map(|e| e.name.len()).max().unwrap_or(5).max(5);
        let target_w = aliases.iter().map(|e| e.target.len()).max().unwrap_or(6).max(6);
        outln!(
            "  {:name_w$}  {:7}  {:target_w$}  status",
            "alias",
            "source",
            "target",
        );
        for e in &aliases {
            let src = if e.kind == CatalogKind::CustomAlias { "custom" } else { "builtin" };
            let status = if e.available { style::green("installed") } else { style::dim("not on PATH") };
            outln!(
                "  {:name_w$}  {:7}  {:target_w$}  {status}",
                e.name,
                src,
                e.target,
            );
        }
    }

    outln!();
    outln!("Spec syntax: <harness>[:<model>][@effort], alias, or cmd:<executable>");
    outln!("  examples: codex:gpt-5.4, claude:sonnet, amp:smart, gemini:gemini-2.5-pro,");
    outln!("            opencode:anthropic/claude-sonnet-4-5, cursor:sonnet-4, copilot:gpt-5");
    if registry.loaded_files.is_empty() {
        outln!("Custom aliases & drivers: .ratchet/models.yaml or ~/.config/ratchet/models.yaml");
    } else {
        let files: Vec<String> = registry
            .loaded_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        outln!("Loaded config: {}", files.join(", "));
    }
    Ok(0)
}

/// `ratchet test --models ...`: the scenarios against real agents
/// (`ratchet-modeltest`, docs/SKILL-FORMAT.md section 8).
pub(crate) fn test_models(options: ratchet_modeltest::Options) -> Result<i32> {
    // The report names scenarios and rules of the repository, so it is
    // printed as every other report or document is.
    let mut report = Vec::new();
    let code = ratchet_modeltest::run(&options, &mut report)?;
    let report = String::from_utf8_lossy(&report);
    if options.json {
        style::out_document(&report);
    } else {
        style::guard_report_in_actions();
        style::out_str(&report);
    }
    Ok(code)
}

pub(crate) fn test(json: bool) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    let width = loaded.plan.rules.iter().map(|r| r.id.len()).max().unwrap_or(0);
    let (mut passed, mut failed, mut without) = (0usize, 0usize, 0usize);
    let mut rules_json: Vec<serde_json::Value> = Vec::with_capacity(loaded.plan.rules.len());

    for rule in &loaded.plan.rules {
        match run_fixtures(rule) {
            FixtureOutcome::None => {
                without += 1;
                if json {
                    rules_json.push(serde_json::json!({
                        "id": rule.id,
                        "status": "none",
                        "total": 0,
                        "passed": 0,
                        "failed": 0,
                        "failures": [],
                        "reason": "no fixtures (cannot be promoted)",
                    }));
                } else {
                    outln!(
                        "{}  {:width$}  {}",
                        style::styled_pad("none", 4, style::dim),
                        rule.id,
                        style::dim("no fixtures (cannot be promoted)"),
                    );
                }
            }
            FixtureOutcome::Skipped(why) => {
                without += 1;
                if json {
                    rules_json.push(serde_json::json!({
                        "id": rule.id,
                        "status": "skip",
                        "total": 0,
                        "passed": 0,
                        "failed": 0,
                        "failures": [],
                        "reason": why,
                    }));
                } else {
                    outln!(
                        "{}  {:width$}  {why}",
                        style::styled_pad("skip", 4, style::yellow),
                        rule.id,
                    );
                }
            }
            FixtureOutcome::Ran { total, failures } if failures.is_empty() => {
                passed += 1;
                if json {
                    rules_json.push(serde_json::json!({
                        "id": rule.id,
                        "status": "ok",
                        "total": total,
                        "passed": total,
                        "failed": 0,
                        "failures": [],
                        "reason": null,
                    }));
                } else {
                    outln!(
                        "{}  {:width$}  {}",
                        style::styled_pad("ok", 4, style::ok),
                        rule.id,
                        plural(total, "fixture", "fixtures"),
                    );
                }
            }
            FixtureOutcome::Ran { total, failures } => {
                failed += 1;
                let failed_count = failures.len();
                let passed_count = total.saturating_sub(failed_count);
                if json {
                    rules_json.push(serde_json::json!({
                        "id": rule.id,
                        "status": "fail",
                        "total": total,
                        "passed": passed_count,
                        "failed": failed_count,
                        "failures": failures,
                        "reason": null,
                    }));
                } else {
                    outln!(
                        "{}  {:width$}  {} of {} failed",
                        style::styled_pad("FAIL", 4, style::err),
                        rule.id,
                        failed_count,
                        plural(total, "fixture", "fixtures"),
                    );
                    for f in failures {
                        outln!("      {}", style::red(&f));
                    }
                }
            }
        }
    }

    if json {
        let doc = serde_json::json!({
            "version": 1,
            "rules": rules_json,
            "summary": {
                "total": loaded.plan.rules.len(),
                "passed": passed,
                "failed": failed,
                "without_fixtures": without,
            },
        });
        crate::style::out_json(&doc)?;
    } else {
        let passed_s = style::green(&format!("{passed} passed"));
        let failed_s = if failed > 0 {
            style::err(&format!("{failed} failed"))
        } else {
            format!("{failed} failed")
        };
        let without_s = style::dim(&format!("{without} without runnable fixtures"));
        outln!("{passed_s} · {failed_s} · {without_s}");
    }
    Ok(if failed == 0 { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue;
    use crate::commands::shared::prose_comments;
    use crate::detect::{Language, Toolchain};
    use ratchet_core::types::{Level, Plan};
    use ratchet_syntax::{checks, guidance};

    #[test]
    fn single_examples_use_the_hook_matchers() {
        let text = "ratchet: 1\nchecks:\n  - id: pnpm-only\n    kind: action\n    from: { source: A.md, quote: q }\n    level: shadow\n    match: { program: [npm, npx] }\n    message: m\n  - id: lockfile\n    kind: action\n    from: { source: A.md, quote: q }\n    level: shadow\n    match: { write: [\"**/pnpm-lock.yaml\"] }\n    message: m\n  - id: no-skip\n    kind: artifact\n    from: { source: A.md, quote: q }\n    level: shadow\n    scope: { paths: [\"test/**\"] }\n    check: { line: { pattern: \"\\\\.skip\\\\(\" } }\n    message: m\n";
        let plan = checks::parse_checks(text.as_bytes()).unwrap_or_else(|e| panic!("{e:?}")).plan;
        let rule = |id: &str| plan.rule(id).unwrap();
        assert_eq!(example_hit(rule("pnpm-only"), "sh -c 'npx tsc'"), Some(true));
        assert_eq!(example_hit(rule("pnpm-only"), "pnpm add ms"), Some(false));
        assert_eq!(example_hit(rule("lockfile"), "packages/a/pnpm-lock.yaml"), Some(true));
        assert_eq!(example_hit(rule("lockfile"), "package.json"), Some(false));
        assert_eq!(example_hit(rule("no-skip"), "test.skip('x', () => {})"), Some(true));
        assert_eq!(example_hit(rule("no-skip"), "test('x', () => {})"), Some(false));
    }

    /// The compiled matchers answer as `example_hit` does, for each kind of
    /// rule the conflict check of `ratchet lint` compares.
    #[test]
    fn compiled_examples_agree_with_single_ones() {
        let head = |id: &str, kind: &str| format!("  - id: {id}\n    kind: {kind}\n    from: {{ source: A.md, quote: q }}\n    level: shadow\n    message: m\n");
        let bodies = [
            ("program", "action", "    match: { program: [npm, npx] }\n"),
            ("pattern", "action", "    match: { pattern: \"tok_[a-z]+\" }\n"),
            ("write", "action", "    match: { write: [\"**/*.lock\"] }\n"),
            ("read", "action", "    match: { read: [\"**/.env\"] }\n"),
            ("tool", "action", "    match: { tool: [\"mcp__db__*\"] }\n"),
            ("line", "artifact", "    scope: { paths: [\"src/**\"] }\n    check: { line: { pattern: \"dbg!\" } }\n"),
            ("comments", "artifact", "    scope: { paths: [\"src/**\"] }\n    check: { line: { pattern: \"TODO\" } }\n"),
        ];
        let text: String = std::iter::once("ratchet: 1\nchecks:\n".to_owned())
            .chain(bodies.iter().map(|(id, kind, body)| head(id, kind) + body))
            .collect();
        let plan = checks::parse_checks(text.as_bytes()).unwrap_or_else(|e| panic!("{e:?}")).plan;
        let examples = [
            "npm i", "sh -c 'npx tsc'", "echo npm", "pnpm i", "curl tok_abc", "X=tok_abc curl x", "a/b.lock", "./b.lock", ".env", "cat .env",
            "mcp__db__drop {\"a\":1}", "dbg!(x)", "// dbg!(x)", "a\r\n  dbg!(x)\r\n", "// TODO", "", "echo 'unterminated",
        ];
        let mut hits = 0;
        for rule in &plan.rules {
            let matcher = ExampleMatcher::new(rule);
            let mut caught = false;
            for text in examples {
                let hit = matcher.hits(&Example::new(text));
                assert_eq!(hit, example_hit(rule, text) == Some(true), "{}: {text:?}", rule.id);
                caught |= hit;
                hits += usize::from(hit);
            }
            assert!(caught, "{}: no example is caught", rule.id);
        }
        assert!(hits >= bodies.len());
    }

    fn sentence(line: u32, text: &str) -> guidance::Sentence {
        guidance::Sentence { source: "CLAUDE.md".into(), line, text: text.into(), heading: None, introduced_by: None, normative: true, hedged: false, advice: false }
    }

    fn all_toolchain_proposals() -> Vec<(&'static str, catalogue::Proposals)> {
        let texts = [
            "Never run npm, npx, yarn or pip.",
            "Never commit with --no-verify.",
            "Never force-push.",
            "Tests must pass before you finish.",
            "Never hand-edit the lockfile.",
            "Never edit a migration that has shipped.",
            "Never add .only or .skip to tests.",
            "Do not add @ts-ignore, noqa or other lint suppressions.",
            "Don't use vi.mock or jest.mock.",
            "Never edit .env files.",
            "Never run `terraform apply`.",
            "Never run `docker compose down -v`.",
            "Never run `git reset --hard`.",
        ];
        let sentences: Vec<_> = texts.iter().enumerate().map(|(i, t)| sentence(i as u32 + 1, t)).collect();
        let toolchains = [
            ("pnpm", "pnpm-lock.yaml", "pnpm test", Language::Node),
            ("yarn", "yarn.lock", "yarn test", Language::Node),
            ("npm", "package-lock.json", "npm test", Language::Node),
            ("bun", "bun.lock", "bun test", Language::Node),
            ("uv", "uv.lock", "uv run pytest", Language::Python),
            ("poetry", "poetry.lock", "poetry run pytest", Language::Python),
            ("cargo", "Cargo.lock", "cargo test", Language::Rust),
            ("cargo", "Cargo.lock", "make test", Language::Unknown),
        ];
        toolchains
            .into_iter()
            .map(|(pm, lock, test_cmd, language)| {
                let tc = Toolchain {
                    package_manager: Some(pm.into()),
                    lockfile: Some(lock.into()),
                    test_command: Some(test_cmd.into()),
                    test_runner: None,
                    language,
                    migration_dirs: vec![],
                };
                (pm, catalogue::propose(&sentences, &tc))
            })
            .collect()
    }

    #[test]
    fn catalogue_fixtures_hold_for_every_toolchain() {
        for (pm, p) in all_toolchain_proposals() {
            assert!(p.proposals.len() >= 10, "{pm}: {} proposals", p.proposals.len());
            for prop in &p.proposals {
                match run_fixtures(&prop.rule) {
                    FixtureOutcome::Ran { failures, total } => {
                        assert!(failures.is_empty(), "{pm} / {}: {failures:?}", prop.rule.id);
                        assert!(total >= 2, "{pm} / {}", prop.rule.id);
                    }
                    other => panic!("{pm} / {}: {other:?}", prop.rule.id),
                }
            }
        }
    }

    #[test]
    fn catalogue_round_trips_through_checks_yaml() {
        for (pm, p) in all_toolchain_proposals() {
            let rules: Vec<Rule> = p.proposals.iter().map(|p| p.rule.clone()).collect();
            let text = checks::render_checks(&rules, &prose_comments(&p.left_as_prose));
            let parsed = checks::parse_checks(text.as_bytes()).unwrap_or_else(|e| panic!("{pm}: {e:?}\n{text}"));
            assert_eq!(parsed.plan.rules.len(), rules.len());
            for (written, read) in rules.iter().zip(&parsed.plan.rules) {
                let mut written = written.clone();
                written.from.line = None;
                assert_eq!(&written, read, "{pm} / {} round trip", written.id);
            }
            let mut promoted = text.clone();
            for r in &rules {
                promoted = checks::set_level(&promoted, &r.id, Level::Enforce, None)
                    .unwrap_or_else(|e| panic!("{pm} / {}: {e}", r.id));
            }
            assert!(checks::parse_checks(promoted.as_bytes()).is_ok(), "{pm}");
        }
    }

    fn real_sentences(text: &str) -> Vec<guidance::Sentence> {
        guidance::split_sentences("CLAUDE.md", text)
    }

    fn cargo_toolchain() -> Toolchain {
        Toolchain {
            package_manager: Some("cargo".into()),
            lockfile: None,
            test_command: Some("cargo test".into()),
            test_runner: None,
            language: Language::Rust,
            migration_dirs: vec![],
        }
    }

    #[test]
    fn hedged_sentences_are_capped_and_none_is_dropped() {
        let text = "We generally prefer pnpm over npm when possible.\nYou might want to run tests before finishing, if time permits.\nTry to avoid --no-verify unless necessary.\nConsider using cargo fmt.\n";
        let sentences = real_sentences(text);
        assert_eq!(sentences.len(), 4);
        assert!(sentences.iter().all(|s| s.hedged && s.normative), "{sentences:?}");
        let p = catalogue::propose(&sentences, &cargo_toolchain());
        for s in &sentences {
            let proposed = p.proposals.iter().any(|x| x.rule.from.quote == s.text);
            let prose = p.left_as_prose.iter().any(|x| x.text == s.text);
            assert!(proposed || prose, "dropped: {}", s.text);
        }
        let no_verify = p.proposals.iter().find(|x| x.rule.id == "no-verify").expect("no-verify proposed");
        assert!(no_verify.hedged);
        assert_eq!(no_verify.rule.max_level, Some(Level::Warn));
        let fresh = p.proposals.iter().find(|x| x.rule.id == "tests-fresh").expect("tests-fresh proposed");
        assert_eq!(fresh.rule.max_level, Some(Level::Warn));

        let rules: Vec<Rule> = p.proposals.iter().map(|x| x.rule.clone()).collect();
        let yaml = checks::render_checks(&rules, &[]);
        assert!(yaml.contains("    level: shadow\n    max_level: warn\n"), "{yaml}");
        let parsed = checks::parse_checks(yaml.as_bytes()).unwrap();
        assert_eq!(parsed.plan.rule("no-verify").unwrap().max_level, Some(Level::Warn));
        let warn = checks::set_level(&yaml, "no-verify", Level::Warn, None).unwrap();
        let err = checks::set_level(&warn, "no-verify", Level::Enforce, None).unwrap_err();
        assert!(err.message.contains("above `max_level: warn`"), "{err}");

        let firm = catalogue::propose(&real_sentences("Never commit with --no-verify.\n"), &cargo_toolchain());
        assert_eq!(firm.proposals[0].rule.max_level, None);
    }

    #[test]
    fn generated_git_rules_fit_their_sentence() {
        let hit = |rule: &Rule, command: &str| action::rule_matches_commands(rule, &lex(command));
        let p = catalogue::propose(
            &real_sentences("Never force-push to main.\nNEVER use `git add -A`.\nNever commit with --no-verify.\n"),
            &cargo_toolchain(),
        );
        let rule = |id: &str| {
            p.proposals
                .iter()
                .find(|x| x.rule.id == id)
                .unwrap_or_else(|| panic!("{id}"))
                .rule
                .clone()
        };
        for r in p.proposals.iter().map(|x| &x.rule) {
            assert!(
                matches!(run_fixtures(r), FixtureOutcome::Ran { ref failures, .. } if failures.is_empty()),
                "{}: {:?}",
                r.id,
                run_fixtures(r)
            );
        }

        let force = rule("no-force-push");
        for command in [
            "git push -f origin main",
            "git push --force origin main",
            "git push origin main --force",
            "git push origin +main",
            "git push origin +HEAD:main",
            "git push --force-with-lease origin main",
            "git push -f origin HEAD:refs/heads/main",
            "git push -f",
            "git push --force origin",
            "git -C sub push -f",
        ] {
            assert!(hit(&force, command), "{command}");
        }
        for command in [
            "git push origin main",
            "git push",
            "git push -u origin main",
            "git push -f origin my-feature",
            "git push origin my-feature --force-with-lease",
            "git push origin +my-feature",
            "git push -f origin maintenance",
            "git commit -m 'git push -f origin main'",
            "echo git push -f origin main",
        ] {
            assert!(!hit(&force, command), "{command}");
        }

        let add = rule("no-git-add-a");
        for command in ["git add -A", "git add --all", "git add -Av"] {
            assert!(hit(&add, command), "{command}");
        }
        assert!(!hit(&add, "git add src"));

        let verify = rule("no-verify");
        for command in ["git commit -mnew", "git commit -uno -m x", "git commit -Cnotes", "git commit -m -n"] {
            assert!(!hit(&verify, command), "{command}");
        }
        assert!(hit(&verify, "git commit -nm x"));

        let any = catalogue::propose(&real_sentences("Never force-push.\n"), &cargo_toolchain());
        let force = &any.proposals[0].rule;
        assert!(hit(force, "git push -f origin my-feature"));
        assert!(!hit(force, "git push -of origin main"));
    }

    #[test]
    fn package_manager_fix_lines_are_real_commands() {
        let tc = Toolchain {
            package_manager: Some("pnpm".into()),
            lockfile: Some("pnpm-lock.yaml".into()),
            test_command: None,
            test_runner: None,
            language: Language::Node,
            migration_dirs: vec![],
        };
        let p = catalogue::propose(&real_sentences("Always use pnpm, never npm.\n"), &tc);
        let mut rule = p.proposals[0].rule.clone();
        rule.level = Level::Enforce;
        let plan = Plan { version: 1, rules: vec![rule.clone()], source_hash: String::new(), replaces_personal: false };
        let fix = |command: &str| action::evaluate_command(&plan, &lex(command)).first().and_then(|f| f.fix.clone());
        assert_eq!(fix("npm ci").as_deref(), Some("pnpm install --frozen-lockfile"));
        assert_eq!(fix("npm install zod").as_deref(), Some("pnpm install zod"));
        assert_eq!(fix("npx tsc").as_deref(), Some("pnpm exec tsc"));
        for command in ["npm --version", "npx --version", "npm -v", "npm install --help"] {
            assert_eq!(fix(command), None, "{command}");
            assert!(!action::rule_matches_commands(&rule, &lex(command)), "{command}");
        }
    }
}
