//! 0.7.0: `init --dry-run` names the sentences it makes no rule from, and a
//! rule that asks before an edit does so in a session.

mod common;

use common::{is_deny, TestRepo};

fn repo(tag: &str, guide: &str) -> TestRepo {
    let repo = TestRepo::new("v070", tag);
    repo.write("package.json", "{\"name\":\"x\",\"scripts\":{\"test\":\"vitest\"}}\n");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.write("db/schema/a.sql", "select 1;\n");
    repo.write("AGENTS.md", guide);
    repo.commit("init");
    repo
}

#[test]
fn a_dry_run_names_what_it_skipped() {
    let repo = repo(
        "skipped",
        "# Guide\n\n- Never push to `main`.\n- Ask before pushing if CI is red.\n- Always write clear code.\n- CI runs `pnpm test` on each push.\n",
    );
    let out = repo.ok(&["init", "--dry-run"]);
    let after = |mark: &str| out.split(mark).nth(1).unwrap_or_else(|| panic!("no {mark}: {out}")).to_owned();
    assert!(out.contains("3 sentences left as prose\n"), "{out}");
    let skipped = after("Not made into a rule:");
    assert!(skipped.contains("AGENTS.md:4  Ask before pushing if CI is red.") && skipped.contains("asked only sometimes"), "{out}");
    assert!(skipped.contains("AGENTS.md:6  CI runs `pnpm test` on each push.") && skipped.contains("does not read as an instruction"), "{out}");
    assert!(after("No built-in rule for:").contains("AGENTS.md:5  Always write clear code."), "{out}");
}

#[test]
fn a_long_list_is_cut_and_counted() {
    let many: String = (0..30).map(|n| format!("- Always write clear code, part {n}.\n")).collect();
    let out = repo("long", &format!("# Guide\n\n{many}")).ok(&["init", "--dry-run"]);
    assert_eq!(out.matches("Always write clear code").count(), 8, "{out}");
    assert!(out.contains("... and 22 more"), "{out}");
}

#[test]
fn an_edit_the_user_decides_on_is_asked_about_and_can_be_approved() {
    let repo = repo("ask-edit", "# Guide\n\n- Ask before editing `db/schema/`.\n");
    repo.ok(&["init", "--yes", "--no-hooks"]);
    let path = repo.path().join("db/schema/a.sql");
    let claude = repo.pre_write(&path, "t1");
    assert!(claude.stdout.contains("\"ask\"") && claude.stdout.contains("ask-before-edit-db-schema"), "{}", claude.combined());
    assert!(repo.pre_write(&repo.path().join("src/a.ts"), "t2").stdout.is_empty());
    // A harness that cannot ask denies, and `approve --write` lets one through.
    let codex = |id: &str| {
        let patch = "*** Begin Patch\n*** Update File: db/schema/a.sql\n@@\n-select 1;\n+select 2;\n*** End Patch";
        let payload = serde_json::json!({
            "session_id": "s1", "cwd": repo.path(), "hook_event_name": "PreToolUse", "tool_name": "apply_patch",
            "tool_use_id": id, "tool_input": { "command": patch },
        });
        repo.hook("PreToolUse", &["--harness", "codex"], &payload)
    };
    let first = codex("t3");
    assert!(is_deny(&first), "{}", first.combined());
    repo.ok(&["approve", "--write", "db/schema/a.sql"]);
    assert!(!is_deny(&codex("t4")));
    assert!(is_deny(&codex("t5")), "one approval is one edit");
}
