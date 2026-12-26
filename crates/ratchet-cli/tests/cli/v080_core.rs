//! 0.8.0: rules that missed the command they name, or stopped another one,
//! asked through the commands and the hook. The cases of each are in the unit
//! tests of `ratchet-rules-core`.

use crate::common::{git, TestRepo};
use serde_json::json;

fn guide(rule: &str) -> String {
    format!("# Guide\n\n## the-rule\n\nAs it says.\n\n```rule\nlevel: enforce\n{rule}\n```\n")
}

/// On `main`, with one commit and the branch `topic`.
fn repo(tag: &str, rule: &str) -> TestRepo {
    let repo = TestRepo::new("v080", tag);
    repo.git(&["checkout", "-q", "-B", "main"]);
    repo.write("AGENTS.md", &guide(rule));
    repo.write("src/a.ts", "a\n");
    repo.commit("init");
    repo.git(&["branch", "topic"]);
    repo
}

/// Each line is denied, or let through, by the hook.
fn check(repo: &TestRepo, cases: &[(&str, bool)]) {
    for (line, denied) in cases {
        let out = repo.pre_bash(line, line);
        assert_eq!(out.denied().is_some(), *denied, "{line}: {}", out.combined());
    }
}

#[test]
fn a_rule_stops_the_command_it_names() {
    let force = repo(
        "force",
        "when: run\ndeny: git push -f *, git push --force *\nunless: --force-with-lease\nok: git push --force-with-lease origin main\nbad: git push --force origin main",
    );
    // Its own examples hold.
    force.ok(&["lint", "AGENTS.md"]);
    check(&force, &[("git push --force origin main", true), ("git push -f origin main", true), ("git push --force-with-lease", false)]);

    let pip = repo("pip", "when: run\npattern: \\bpip3? install\\b\nok: uv add x\nbad: python -m pip install x");
    check(&pip, &[("python -m pip install x", true), ("uv run python -m pip install x", true), ("git commit -m 'pip install x'", false)]);
    // The message of what Python or uv runs.
    check(
        &pip,
        &[
            ("python manage.py makemigrations -m 'pip install x'", false),
            ("python -m alembic revision -m 'note: pip install x'", false),
            ("uv run alembic revision -m 'note: pip install x is gone'", false),
            ("uv run git commit -m 'docs: pip install x'", false),
        ],
    );

    let pytest = repo("pytest", "when: run\ndeny: pytest *\nok: pytest --help\nbad: pytest -v");
    check(&pytest, &[("pytest -v", true), ("pytest --version", false)]);

    let npm = repo("npm", "when: run\npattern: \\<npm\\>|yarn add\nok: pnpm i\nbad: npm install");
    check(&npm, &[("npm install", true), ("pnpm install", false)]);

    let env = repo("env", "when: read\ndeny: .env\nok: README.md\nbad: .env");
    check(&env, &[("sed -n --expr=p .env", true), ("sed --expr=p README.md", false)]);
}

#[test]
fn the_message_names_the_whole_command() {
    let repo = repo("tool", "when: run\ndeny: tool install *\nok: tool list\nbad: tool install x");
    let reason = repo.pre_bash("tool install x", "t1").denied().unwrap();
    assert!(reason.starts_with("ratchet: blocked `tool install x`\n"), "{reason}");
}

#[test]
fn a_line_that_changes_the_branch_is_followed() {
    let origin = repo("branch", "when: run\ndeny: git commit\non_branch: main\nok: git status\nbad: git commit -m x");
    // A clone has the file `refs/remotes/origin/HEAD`.
    git(&origin.base, &["clone", "-q", origin.path().to_str().unwrap(), "clone"]);
    let clone = origin.base.join("clone");
    let denied = |line: &str| origin.run_in(&clone, &["try", line]).code == 1;
    for (line, want) in [
        ("git checkout HEAD && git commit -m x", true),
        ("git checkout topic && git commit -m x", false),
        ("git checkout topic -- && git commit -m x", false),
        ("git checkout -qb new && git commit -m x", false),
        ("git branch -m new && git commit -m x", false),
    ] {
        assert_eq!(denied(line), want, "on main: {line}");
    }
    git(&clone, &["checkout", "-q", "topic"]);
    for (line, want) in [
        ("git commit -m x", false),
        ("git checkout main -- && git commit -m x", true),
        ("git branch -M main && git commit -m x", true),
    ] {
        assert_eq!(denied(line), want, "on topic: {line}");
    }
}

#[test]
fn a_private_field_is_no_comment() {
    let repo = repo("hash", "when: commit\npattern: \\beval\\(\nin: **/*.js, **/*.py\nok: run()\nbad: run = eval(src)");
    let lines = "class A {\n  #run = eval(src);\n  run = eval(src);\n}\n";
    repo.write("a.js", lines);
    repo.write("a.py", lines);
    let out = repo.run(&["check"]);
    let found: Vec<bool> = ["a.js:2", "a.js:3", "a.py:2", "a.py:3"].iter().map(|at| out.combined().contains(at)).collect();
    assert_eq!(found, [true, true, false, true], "{}", out.combined());
}

/// Exit code of `Stop` after an edit and one run with this output.
fn stop_after(tag: &str, family: &str, command: &str, stdout: &str) -> i32 {
    let rule = format!("when: finish\nrequire: {family}\nafter: src/**\nok: edit src/a.ts -> run {family} -> stop\nbad: edit src/a.ts -> stop");
    let repo = repo(tag, &rule);
    let event = |name: &str, more: serde_json::Value| {
        let mut payload = json!({ "session_id": "s1", "cwd": repo.path(), "hook_event_name": name });
        payload.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        repo.hook(name, &[], &payload)
    };
    event("SessionStart", json!({ "source": "startup" }));
    repo.write("src/a.ts", "b\n");
    let ran = event(
        "PostToolUse",
        json!({
            "tool_name": "Bash", "tool_use_id": "t", "tool_input": { "command": command },
            "tool_response": { "stdout": stdout, "stderr": "", "interrupted": false },
        }),
    );
    assert_eq!(ran.code, 0, "{}", ran.combined());
    event("Stop", json!({ "stop_hook_active": false })).code
}

#[test]
fn a_run_that_leaves_tests_out_does_not_let_the_turn_end() {
    for (n, (family, command, code)) in [
        ("cargo test", "cargo test", 0),
        ("cargo test", "cargo test -- --help", 2),
        ("cargo test", "cargo test --examples", 2),
        ("cargo test", "cargo test -pfoo", 2),
        ("go test", "go test -c ./...", 2),
        ("pytest", "pytest --markers", 2),
        ("pytest", "pytest -p no:cacheprovider", 0),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(stop_after(&format!("run-{n}"), family, command, ""), code, "{command}");
    }
}

#[test]
fn coverage_below_its_threshold_is_a_failed_run() {
    let pass = " Test Files  2 passed (2)\n      Tests  9 passed (9)\n";
    let piped = "npx vitest run --coverage 2>&1 | tail -30";
    assert_eq!(stop_after("coverage-met", "npx vitest run", piped, pass), 0);
    let below = format!("{pass}ERROR: Coverage for lines (61%) does not meet global threshold (80%)\n");
    assert_eq!(stop_after("coverage-below", "npx vitest run", piped, &below), 2);
}
