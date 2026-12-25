//! 0.7.1: what the commands print, and what they leave alone.

use crate::common::TestRepo;

fn repo(tag: &str) -> TestRepo {
    TestRepo::new("v071", tag)
}

/// A checks.yaml of `line` rules: `(id, the pattern, more keys)`.
fn line_rules(rules: &[(&str, &str, &str)]) -> String {
    let mut out = String::from("ratchet: 1\nchecks:\n");
    for (id, pattern, more) in rules {
        out.push_str(&format!(
            "  - id: {id}\n    kind: artifact\n    from: {{ source: \"pack:x\", quote: \"x\" }}\n{more}    \
             check: {{ line: {{ pattern: \"{pattern}\" }} }}\n    message: \"no {id}\"\n    \
             tests: {{ invalid: [\"{pattern}\"], valid: [\"other\"] }}\n"
        ));
    }
    out
}

const BLOCK: &str = "when: run\nlevel: enforce\ndeny: npm *\nok: ls\nbad: npm i\n";

/// The opener is the parser's to judge: it takes a space before `rule`.
#[test]
fn audit_reads_every_rule_block_the_parser_reads() {
    for (n, fence) in ["```rule", "``` rule", "~~~ rule"].into_iter().enumerate() {
        let repo = repo(&format!("audit-{n}"));
        repo.write("AGENTS.md", &format!("# Guide\n\n## no-npm\n\nNot here.\n\n{fence}\n{BLOCK}{}\n", &fence[..3]));
        repo.commit("init");
        let audit = repo.run(&["audit", "--no-sessions", "--json"]).json();
        assert_eq!((&audit["configured"], &audit["rules_checked"]), (&true.into(), &1.into()), "{fence}: {audit}");
    }
    let bare = repo("audit-none");
    bare.write("AGENTS.md", "# Guide\n\nKeep it short.\n");
    bare.commit("init");
    let audit = bare.run(&["audit", "--no-sessions", "--json"]).json();
    assert_eq!((&audit["configured"], &audit["rules_checked"]), (&false.into(), &0.into()), "{audit}");
}

/// The command `audit` ends with is one that works.
#[test]
fn audit_names_a_promotion_that_can_be_made() {
    let repo = repo("audit-next");
    let capped = "    level: warn\n    max_level: warn\n";
    repo.write("a.rs", "fn a() {}\n");
    repo.commit("init");
    repo.write("a.rs", "dbg_x\ndbg_x\ntodo_x\n");
    repo.commit("change");
    let next = |rules: &[(&str, &str, &str)]| {
        repo.write(".ratchet/checks.yaml", &line_rules(rules));
        let out = repo.ok(&["audit", "--no-sessions"]);
        out.lines().find(|l| l.starts_with("Next:")).map(str::to_owned)
    };
    let of_todo = "Next: `ratchet promote no-todo --to enforce`.";
    let both = [("no-dbg", "dbg_x", capped), ("no-todo", "todo_x", "    level: warn\n")];
    assert_eq!(next(&both).as_deref(), Some(of_todo));
    repo.ok(&["promote", "no-todo", "--to", "enforce"]);
    // A cap above the level is still a step.
    let to_warn = [("no-dbg", "dbg_x", "    level: shadow\n    max_level: warn\n")];
    assert_eq!(next(&to_warn).as_deref(), Some("Next: `ratchet promote no-dbg --to warn`."));
    assert_eq!(next(&both[..1]), None);
}

#[test]
fn an_odd_duration_is_an_argument_error() {
    let repo = repo("duration");
    repo.write(".ratchet/checks.yaml", &line_rules(&[("no-dbg", "dbg_x", "    level: warn\n")]));
    for args in [&["log", "--since", "7é"][..], &["status", "--since", "7é"], &["approve", "--ttl", "é", "ls"]] {
        let out = repo.run(args);
        assert!(out.code == 2 && out.stderr.contains("invalid duration"), "{args:?}: {} {}", out.code, out.stderr);
    }
}
