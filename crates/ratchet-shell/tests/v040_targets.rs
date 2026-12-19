//! The lexer's write targets judged by write rules (0.4.0 fixes): every
//! target of a command is judged, as typed and through symlinks.
#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;

use ratchet_core::action::{evaluate_command_writes, MAX_WRITE_FINDINGS, RESOLVED_WRITE_TARGETS};
use ratchet_core::types::{ActionMatch, ActionSpec, Fixtures, Kind, Level, Plan, Provenance, Rule, RuleSpec, Scope};
use ratchet_shell::parse;

fn write_rule(id: &str, globs: &[&str]) -> Rule {
    Rule {
        id: id.to_owned(),
        kind: Kind::Action,
        level: Level::Enforce,
        from: Provenance { source: "AGENTS.md".to_owned(), quote: "q".to_owned(), line: None },
        scope: Scope::default(),
        message: "{{file}} is protected".to_owned(),
        fix: None,
        spec: RuleSpec::Action(ActionSpec {
            matcher: ActionMatch { write: globs.iter().map(|g| (*g).to_owned()).collect(), ..ActionMatch::default() },
            suggest: BTreeMap::new(),
        }),
        tests: Fixtures::None,
        demote_reason: None,
        max_level: None,
        fail_closed: false,
        on_opaque: ratchet_core::types::OpaquePolicy::Allow,
        locked: false,
    }
}

fn plan(rules: Vec<Rule>) -> Plan {
    Plan { version: 1, rules, source_hash: String::new(), replaces_personal: false }
}

fn as_typed(raw: &str) -> Vec<String> {
    vec![raw.trim_start_matches("./").trim_end_matches('/').to_owned()]
}

fn denied_paths(p: &Plan, line: &str) -> Vec<String> {
    evaluate_command_writes(p, &parse(line), as_typed).into_iter().filter_map(|f| f.path).collect()
}

fn many(n: usize) -> String {
    (0..n).map(|i| format!("build/f{i}.o")).collect::<Vec<_>>().join(" ")
}

#[test]
fn a_protected_path_after_sixty_four_others_is_denied() {
    let p = plan(vec![write_rule("no-env-writes", &[".env*", "**/.env*"]), write_rule("no-migrations", &["db/migrations/**"])]);
    let files = many(64);
    for (line, want) in [
        (format!("rm -f {files} .env"), ".env"),
        (format!("touch {files} .env"), ".env"),
        (format!("git rm -q {files} db/migrations/001.sql"), "db/migrations/001.sql"),
        (format!("rm -rf {files} db"), "db"),
        (format!("echo x | tee {files} .env"), ".env"),
        (format!("echo x {} > .env", (0..64).map(|i| format!("> o{i}")).collect::<Vec<_>>().join(" ")), ".env"),
        (format!("mv {files} db/migrations/"), "db/migrations/f0.o"),
    ] {
        let paths = denied_paths(&p, &line);
        assert!(paths.iter().any(|x| x == want), "{line}: {paths:?}");
    }
}

#[test]
fn every_target_of_a_command_is_resolved_and_a_link_past_the_sixty_fourth_is_judged_as_what_it_names() {
    let p = plan(vec![write_rule("no-env-writes", &[".env*"])]);
    // `alias` is a link to `.env`, as the caller's resolver would say.
    let resolve = |raw: &str| if raw == "alias" { vec!["alias".to_owned(), ".env".to_owned()] } else { as_typed(raw) };
    for line in [
        format!("rm -f alias {}", many(RESOLVED_WRITE_TARGETS)),
        format!("rm -f {} alias", many(RESOLVED_WRITE_TARGETS)),
        format!("touch {} alias", many(4 * RESOLVED_WRITE_TARGETS)),
        format!("echo x | tee {} alias", many(RESOLVED_WRITE_TARGETS)),
        format!("echo x {} > alias", (0..RESOLVED_WRITE_TARGETS).map(|i| format!("> o{i}")).collect::<Vec<_>>().join(" ")),
    ] {
        let asked = RefCell::new(Vec::new());
        let fs = evaluate_command_writes(&p, &parse(&line), |raw| {
            asked.borrow_mut().push(raw.to_owned());
            resolve(raw)
        });
        assert!(asked.borrow().iter().any(|a| a == "alias"), "{line}: every target is asked about");
        assert_eq!(fs.into_iter().filter_map(|f| f.path).collect::<Vec<_>>(), [".env"], "{line}");
    }
}

#[test]
fn a_command_that_names_many_protected_files_has_a_bounded_number_of_findings() {
    let p = plan(vec![write_rule("no-env-writes", &[".env*"])]);
    let files: Vec<String> = (0..200).map(|i| format!(".env{i}")).collect();
    let fs = evaluate_command_writes(&p, &parse(&format!("rm -f {}", files.join(" "))), as_typed);
    assert_eq!(fs.len(), MAX_WRITE_FINDINGS);
    assert!(fs.iter().all(|f| f.rule_id == "no-env-writes" && f.level == Level::Enforce));
    // Two commands: each has its own.
    let line = format!("rm -f {} && rm -f {}", files[..100].join(" "), files[100..].join(" "));
    assert_eq!(evaluate_command_writes(&p, &parse(&line), as_typed).len(), 2 * MAX_WRITE_FINDINGS);
}
