//! The no-weaken check of `ratchet check --ci`. Pure.

use ratchet_core::glob::FastGlob;
use ratchet_core::types::{ActionMatch, Expect, Fixtures, Level, Plan, Rule, RuleSpec};

/// One weakening of the rules between the base plan and the head plan
/// (`checks.yaml` rules and rule blocks alike: `plan_io::load_plan_at`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Weakening {
    pub rule_id: String,
    /// `level lowered enforce -> warn`, `rule deleted`, `scope narrowed`,
    /// `fixture removed`.
    pub what: String,
    /// True when the head rule carries a `reason:` (made with
    /// `ratchet demote`): annotated, not failing.
    pub declared: bool,
}

/// `(expected to hit, expected not to hit)` fixture counts.
fn fixture_counts(fixtures: &Fixtures) -> (usize, usize) {
    let by_expect = |fails: usize, total: usize| (fails, total - fails);
    match fixtures {
        Fixtures::None => (0, 0),
        Fixtures::Action { matching, no_match } => (matching.len(), no_match.len()),
        Fixtures::Snippets { invalid, valid } => (invalid.len(), valid.len()),
        Fixtures::Diff(v) => by_expect(v.iter().filter(|f| f.expect == Expect::Fail).count(), v.len()),
        Fixtures::Trace(v) => by_expect(v.iter().filter(|f| f.expect == Expect::Fail).count(), v.len()),
    }
}

/// True when a list of alternatives lost an entry, or a constraint appeared
/// where there was none (`empty_means_all`).
fn list_narrowed(base: &[String], head: &[String], empty_means_all: bool) -> bool {
    if empty_means_all {
        if base.is_empty() {
            return !head.is_empty();
        }
        if head.is_empty() {
            return false;
        }
    }
    base.iter().any(|entry| !head.contains(entry))
}

/// Stands in a sample path for what a wildcard matches.
const ANY: char = '\u{1}';

/// The globs of `head` surely match everything `glob` does: `**/.env*` for
/// `**/.env`, `mcp__*` for `mcp__{prod,test}__*`. Asks the matcher about
/// samples of `glob`, with `ANY` for each `*`, `?` and `[..]`: where only a
/// `*` of a head glob can match `ANY`, that glob matches any other text there
/// too. A `**` becomes each number of directories up to one more than a head
/// glob can name without a `**` of its own.
fn globs_cover(head: &[String], glob: &str) -> bool {
    let trim = |glob: &str| glob.strip_prefix("./").unwrap_or(glob).to_owned();
    let mut most_dirs = 0;
    let mut matchers = Vec::new();
    for now in head.iter().map(|now| trim(now)) {
        let Ok(matcher) = FastGlob::new(&now) else { return false };
        most_dirs = most_dirs.max(now.matches('/').count() + 2);
        // `?` and `[..]` match one character of `ANY`, not any text.
        matchers.push((matcher, !now.contains(['?', '[', '\\', ANY])));
    }
    let glob = trim(glob);
    // The same glob, now in any directory.
    let dirs = head.iter().filter_map(|now| glob.strip_suffix(now.strip_prefix("**/")?));
    if dirs.into_iter().any(|dir| dir.is_empty() || dir.ends_with('/')) {
        return true;
    }
    if glob.contains('\\') {
        return false;
    }
    let mut open = vec![glob];
    let mut steps = 0;
    while let Some(glob) = open.pop() {
        steps += 1;
        if steps > 5000 {
            return false;
        }
        if let Some((before, class)) = glob.split_once('[') {
            match class.split_once(']') {
                Some((chars, after)) if !chars.contains('[') && !chars.trim_start_matches(['!', '^']).is_empty() => {
                    open.push(format!("{before}{ANY}{after}"));
                }
                _ => return false, // `[]a]`, `[[:digit:]]`
            }
        } else if let Some((before, after)) = glob.split_once("**") {
            if before.ends_with(['{', ',', '}']) || after.starts_with(['{', ',', '}']) {
                return false; // What it means depends on the braces.
            }
            let whole = (before.is_empty() || before.ends_with('/')) && (after.is_empty() || after.starts_with('/'));
            if !whole {
                open.push(format!("{before}*{after}")); // The same as one `*`.
                continue;
            }
            for dirs in 0..=most_dirs {
                let sample = format!("{before}{}{}", format!("{ANY}/").repeat(dirs), after.strip_prefix('/').unwrap_or(""));
                // At the end, `**` stands for files too.
                open.push(if after.is_empty() && dirs > 0 { sample[..sample.len() - 1].to_owned() } else { sample });
            }
        } else if let Some((before, end)) = glob.split_once('}') {
            let Some((before, choices)) = before.rsplit_once('{') else { return false };
            open.extend(choices.split(',').map(|choice| format!("{before}{choice}{end}")));
        } else {
            let sample = glob.replace(['*', '?'], &ANY.to_string());
            if !matchers.iter().any(|(m, any)| (*any || !sample.contains(ANY)) && m.is_match(&sample)) {
                return false;
            }
        }
    }
    true
}

/// `list_narrowed` for the globs of a `read` or a `tool` rule, where a glob
/// that others cover may go. Not for `write`: a write rule also covers the
/// directories its globs name (`rm -r db` for `db/*.sql`), and a wider glob
/// may name none.
fn globs_narrowed(base: &[String], head: &[String]) -> bool {
    base.iter().any(|glob| !head.contains(glob) && !globs_cover(head, glob))
}

fn scope_narrowed(base: &Rule, head: &Rule) -> bool {
    if list_narrowed(&base.scope.paths, &head.scope.paths, true)
        || head.scope.exclude.iter().any(|glob| !base.scope.exclude.contains(glob))
    {
        return true;
    }
    match (&base.spec, &head.spec) {
        (RuleSpec::Action(b), RuleSpec::Action(h)) => {
            let (b, h) = (&b.matcher, &h.matcher);
            let on_commands = |m: &ActionMatch| !(m.is_path_write() || m.is_path_read() || m.is_tool_match());
            (on_commands(b) && !on_commands(h))
                || list_narrowed(&b.program, &h.program, true)
                || list_narrowed(&b.subcommand, &h.subcommand, true)
                || list_narrowed(&b.flags, &h.flags, true)
                || list_narrowed(&b.write, &h.write, false)
                || globs_narrowed(&b.read, &h.read)
                || globs_narrowed(&b.tool, &h.tool)
                // Two regexes cannot be put in order: one that changed is not
                // reported, only one where there was none.
                || (b.pattern.is_none() && h.pattern.is_some())
                || (b.content_pattern.is_none() && h.content_pattern.is_some())
                || h.unless.iter().any(|flag| !b.unless.contains(flag))
                || list_narrowed(&b.on_branch, &h.on_branch, true)
        }
        (RuleSpec::Freshness(b), RuleSpec::Freshness(h)) => {
            // `commands` is an OR list: any command at head that base did
            // not accept (added or swapped in) lets something else satisfy
            // the gate.
            list_narrowed(&b.changed, &h.changed, false)
                || (!b.accept_scoped && h.accept_scoped)
                || h.block_limit() < b.block_limit()
                || list_narrowed(&b.before, &h.before, false)
                || h.commands.iter().any(|c| !b.commands.contains(c))
        }
        _ => false,
    }
}

/// Compares the base plan with the head plan. Reports, for rules that are
/// `enforce` at base: a lowered level, a deleted rule, a changed scope
/// (paths removed or excludes added; for action rules, a narrower `match`;
/// for freshness rules, fewer `when.changed` globs, a new `accept_scoped`,
/// a lower `max_blocks` or a dropped `before`), and removed fixtures. A
/// `pattern` that changed to another is not compared. Sorted by rule id.
/// `head: None` means `checks.yaml` was deleted: every base `enforce` rule
/// is reported as deleted.
pub fn weakenings(base: &Plan, head: Option<&Plan>) -> Vec<Weakening> {
    let mut out = Vec::new();
    for rule in base.rules.iter().filter(|r| r.level == Level::Enforce) {
        let Some(now) = head.and_then(|plan| plan.rule(&rule.id)) else {
            out.push(Weakening { rule_id: rule.id.clone(), what: String::from("rule deleted"), declared: false });
            continue;
        };
        let declared = now.demote_reason.is_some();
        let mut report = |what: String| out.push(Weakening { rule_id: rule.id.clone(), what, declared });
        if now.level < rule.level {
            report(format!("level lowered {} -> {}", rule.level.as_str(), now.level.as_str()));
        }
        if now.kind != rule.kind || std::mem::discriminant(&now.spec) != std::mem::discriminant(&rule.spec) {
            report(String::from("rule replaced by another kind"));
        } else if scope_narrowed(rule, now) {
            report(String::from("scope narrowed"));
        }
        let (base_hit, base_miss) = fixture_counts(&rule.tests);
        let (head_hit, head_miss) = fixture_counts(&now.tests);
        if head_hit < base_hit || head_miss < base_miss {
            report(String::from("fixture removed"));
        }
    }
    out.sort_unstable();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::parse_checks;

    const EXAMPLE: &str = include_str!("../../../examples/ts-service/.ratchet/checks.yaml");

    fn plan(text: &str) -> Plan {
        parse_checks(text.as_bytes()).unwrap_or_else(|e| panic!("{e:?}")).plan
    }

    fn brief(list: &[Weakening]) -> Vec<(&str, &str, bool)> {
        list.iter().map(|w| (w.rule_id.as_str(), w.what.as_str(), w.declared)).collect()
    }

    #[test]
    fn unchanged_and_strengthened_rules_pass() {
        let base = plan(EXAMPLE);
        assert!(weakenings(&base, Some(&base)).is_empty());
        let stricter = EXAMPLE
            .replace("level: warn", "level: enforce")
            .replace("program: [npm, npx, yarn]", "program: [npm, npx, yarn, bun]")
            .replace("no_match: [\"pnpm i zod\", \"echo npm is not used\"]", "no_match: [\"pnpm i zod\", \"echo npm is not used\", \"pnpm dlx x\"]");
        assert!(weakenings(&base, Some(&plan(&stricter))).is_empty());
    }

    #[test]
    fn deleted_file_and_deleted_rules() {
        let base = plan(EXAMPLE);
        assert_eq!(
            brief(&weakenings(&base, None)),
            [
                ("inject-clock", "rule deleted", false),
                ("migrations-append-only", "rule deleted", false),
                ("pnpm-only", "rule deleted", false)
            ]
        );
        let renamed = EXAMPLE.replace("id: pnpm-only", "id: pnpm-mostly");
        assert_eq!(brief(&weakenings(&base, Some(&plan(&renamed)))), [("pnpm-only", "rule deleted", false)]);
        // Rules below enforce at base may go without a report.
        let dropped_warn = EXAMPLE.replace("id: no-module-mocking", "id: other");
        assert!(weakenings(&base, Some(&plan(&dropped_warn))).is_empty());
    }

    #[test]
    fn lowered_levels_are_declared_with_a_reason() {
        let base = plan(EXAMPLE);
        let silent = EXAMPLE.replacen("level: enforce", "level: warn", 1);
        assert_eq!(
            brief(&weakenings(&base, Some(&plan(&silent)))),
            [("pnpm-only", "level lowered enforce -> warn", false)]
        );
        let declared = crate::checks::set_level(EXAMPLE, "pnpm-only", Level::Shadow, Some("noisy")).unwrap();
        assert_eq!(
            brief(&weakenings(&base, Some(&plan(&declared)))),
            [("pnpm-only", "level lowered enforce -> shadow", true)]
        );
    }

    #[test]
    fn a_lower_max_blocks_is_a_weakening_and_a_higher_one_is_not() {
        let enforced = crate::checks::set_level(EXAMPLE, "tests-fresh", Level::Enforce, None).unwrap();
        let with = |n: &str| {
            enforced.replace(
                "require: { commands: [\"pnpm test\"], accept_scoped: false }",
                &format!("require: {{ commands: [\"pnpm test\"], accept_scoped: false{n} }}"),
            )
        };
        let three = plan(&with(", max_blocks: 3"));
        assert_eq!(brief(&weakenings(&three, Some(&plan(&with(""))))), [("tests-fresh", "scope narrowed", false)]);
        assert_eq!(brief(&weakenings(&three, Some(&plan(&with(", max_blocks: 2"))))), [("tests-fresh", "scope narrowed", false)]);
        assert!(weakenings(&plan(&with("")), Some(&three)).is_empty());
        assert!(weakenings(&three, Some(&plan(&with(", max_blocks: 3, capture_exit: true")))).is_empty());
    }

    #[test]
    fn a_new_exception_a_new_branch_limit_and_a_dropped_before_weaken() {
        let enforced = crate::checks::set_level(EXAMPLE, "tests-fresh", Level::Enforce, None).unwrap();
        let run = |extra: &str| plan(&EXAMPLE.replace("program: [npm, npx, yarn] }", &format!("program: [npm, npx, yarn]{extra} }}")));
        let finish = |extra: &str| plan(&enforced.replace("accept_scoped: false }", &format!("accept_scoped: false{extra} }}")));
        let narrowed = |id: &'static str| vec![(id, "scope narrowed", false)];
        for (base, head, want) in [
            (run(""), run(", unless: [-g]"), narrowed("pnpm-only")),
            (run(", unless: [-g]"), run(""), vec![]),
            (run(""), run(", on_branch: [main]"), narrowed("pnpm-only")),
            (run(", on_branch: [main, dev]"), run(", on_branch: [main]"), narrowed("pnpm-only")),
            (run(", on_branch: [main]"), run(", on_branch: [main, dev]"), vec![]),
            (run(", on_branch: [main]"), run(""), vec![]),
            (finish(", before: [git commit, git push]"), finish(", before: [git push]"), narrowed("tests-fresh")),
            (finish(", before: [git push]"), finish(""), narrowed("tests-fresh")),
            (finish(""), finish(", before: [git push]"), vec![]),
        ] {
            assert_eq!(brief(&weakenings(&base, Some(&head))), want);
        }
    }

    #[test]
    fn a_narrower_read_tool_or_content_match_weakens_and_a_wider_one_does_not() {
        let rule = |matching: &str| {
            plan(&format!(
                "ratchet: 1\nchecks:\n  - id: a\n    kind: action\n    from: {{ source: A.md, quote: q }}\n    level: enforce\n    match: {{ {matching} }}\n    message: m\n    tests: {{ match: [x], no_match: [y] }}\n"
            ))
        };
        let narrowed = [
            ("read: [.env, 'secrets/**']", "read: [.env]"),
            ("read: ['secrets/**']", "read: ['secrets/*']"),
            ("read: ['secrets/**']", "read: ['secrets/prod/**']"),
            ("read: ['**/.env']", "read: [.env]"),
            ("read: ['.env*']", "read: ['.env.?']"),
            ("read: ['a/**/b']", "read: ['a/*']"),
            ("read: ['secret/**']", "read: ['secrets/**']"),
            ("read: ['my.pem*']", "read: ['**/pem*']"),
            ("read: ['a*/**']", "read: ['a*']"),
            ("read: ['**/.env*']", "read: ['**/.env']"),
            ("read: ['**/.env']", "read: ['*/.env', '*/*/.env', '.env']"),
            ("read: ['**/secrets/**']", "read: ['**/secrets/*']"),
            ("read: ['**/*.{pem,key}']", "read: ['**/*.pem']"),
            ("read: ['a/*']", "read: ['a/?*', 'a/[!x]*']"),
            ("tool: ['mcp__prod__*', 'mcp__billing__*']", "tool: ['mcp__prod__*']"),
            ("tool: ['mcp__*']", "tool: ['mcp__prod__*']"),
            ("tool: ['mcp__*']", "tool: ['mcp__*'], pattern: drop"),
            ("write: ['src/**']", "write: ['src/**'], content_pattern: AKIA"),
            // The rule is about something else now.
            ("program: [npm]", "read: [.env]"),
            ("program: [npm]", "write: ['src/**']"),
            ("pattern: npm", "tool: ['mcp__*'], pattern: npm"),
            ("read: [.env]", "write: [.env]"),
            ("write: [.env]", "read: [.env]"),
            ("tool: ['mcp__*']", "program: [npm]"),
        ];
        for (base, head) in narrowed {
            assert_eq!(brief(&weakenings(&rule(base), Some(&rule(head)))), [("a", "scope narrowed", false)], "{base} -> {head}");
        }
        let not_narrowed = [
            ("read: [.env]", "read: [.env, 'secrets/**']"),
            ("read: [.env, 'secrets/**']", "read: ['secrets/**', .env]"),
            ("read: [.env]", "read: ['**/.env*']"),
            ("read: [.env, .env.local]", "read: ['.env*']"),
            ("read: ['*.pem']", "read: ['**/*.pem']"),
            ("read: ['secrets/**']", "read: ['**/secrets/**']"),
            ("read: ['a/{b,c}*']", "read: ['**']"),
            ("read: ['secrets/prod/*.pem']", "read: ['secrets/**']"),
            ("read: ['./secrets/*']", "read: ['secrets/**']"),
            ("read: ['.env**']", "read: ['.env*']"), // The same thing.
            // `**/name` is what the read template writes.
            ("read: ['**/.env']", "read: ['**/.env*']"),
            ("read: ['**/*.pem']", "read: ['**/*']"),
            ("read: ['**/secrets/*']", "read: ['**/secrets/**']"),
            ("read: ['**/secrets/*.pem']", "read: ['**/secrets/**']"),
            ("read: ['secrets/**']", "read: ['**/secrets/**/*']"),
            ("read: ['**/.env.?']", "read: ['**/.env.*']"),
            ("read: ['[Ss]ecrets/*']", "read: ['**/[Ss]ecrets/*']"),
            ("read: ['secrets/[a-f]*']", "read: ['secrets/**']"),
            ("read: ['**/*.pem', '**/*.key']", "read: ['**/*.{pem,key}']"),
            ("read: ['**/*.{pem,key}']", "read: ['**/*.key', '**/*.p*']"),
            ("read: ['**/{.env,*.pem}']", "read: ['**/.env*', '**/*.pem']"),
            ("tool: ['mcp__prod__*']", "tool: ['mcp__*__*']"),
            ("tool: ['mcp__prod__*', 'mcp__billing__*']", "tool: ['mcp__{prod,billing}__*']"),
            ("tool: ['mcp__prod__*']", "tool: ['mcp__*']"),
            ("tool: ['mcp__*'], pattern: drop", "tool: ['mcp__*']"),
            ("write: ['src/**'], content_pattern: AKIA", "write: ['src/**']"),
            // Regexes are not put in order.
            ("write: ['src/**'], content_pattern: AKIA", "write: ['src/**'], content_pattern: 'AKIA[0-9]'"),
            ("pattern: 'curl|wget'", "pattern: 'curl x'"),
        ];
        for (base, head) in not_narrowed {
            assert_eq!(brief(&weakenings(&rule(base), Some(&rule(head)))), [], "{base} -> {head}");
        }
    }

    #[test]
    fn narrowed_scope_and_removed_fixtures() {
        let base = plan(EXAMPLE);
        let narrowed = EXAMPLE
            .replace("program: [npm, npx, yarn]", "program: [npm]")
            .replace("paths: [\"services/*/migrations/*.sql\"] }", "paths: [\"services/*/migrations/*.sql\"], exclude: [\"services/api/**\"] }")
            .replace("\"sh -c 'yarn test'\"]", "]");
        assert_eq!(
            brief(&weakenings(&base, Some(&plan(&narrowed)))),
            [
                ("migrations-append-only", "scope narrowed", false),
                ("pnpm-only", "fixture removed", false),
                ("pnpm-only", "scope narrowed", false)
            ]
        );
        let extra_constraint = EXAMPLE.replace("program: [npm, npx, yarn] }", "program: [npm, npx, yarn], subcommand: [install] }");
        assert_eq!(brief(&weakenings(&base, Some(&plan(&extra_constraint)))), [("pnpm-only", "scope narrowed", false)]);
        let other_paths = EXAMPLE.replace("paths: [\"services/*/migrations/*.sql\"]", "paths: [\"db/*.sql\"]");
        assert_eq!(
            brief(&weakenings(&base, Some(&plan(&other_paths)))),
            [("migrations-append-only", "scope narrowed", false)]
        );
    }
}
