//! The no-weaken check of `ratchet check --ci`. Pure.

use ratchet_core::types::{Expect, Fixtures, Level, Plan, Rule, RuleSpec};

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

fn scope_narrowed(base: &Rule, head: &Rule) -> bool {
    if list_narrowed(&base.scope.paths, &head.scope.paths, true)
        || head.scope.exclude.iter().any(|glob| !base.scope.exclude.contains(glob))
    {
        return true;
    }
    match (&base.spec, &head.spec) {
        (RuleSpec::Action(b), RuleSpec::Action(h)) => {
            let (b, h) = (&b.matcher, &h.matcher);
            list_narrowed(&b.program, &h.program, true)
                || list_narrowed(&b.subcommand, &h.subcommand, true)
                || list_narrowed(&b.flags, &h.flags, true)
                || list_narrowed(&b.write, &h.write, false)
                || (b.pattern.is_none() && h.pattern.is_some())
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
/// for freshness rules, fewer `when.changed` globs, a new `accept_scoped`
/// a lower `max_blocks` or a dropped `before`), and removed fixtures. Sorted by rule id. `head: None`
/// means `checks.yaml` was deleted: every base `enforce` rule is reported
/// as deleted.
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
