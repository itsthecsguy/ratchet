//! Integration tests for v0.1.5 CLI UX, JSON contract consistency, slow-hook
//! observability (`log --kind`/`--since`/`duration_ms`, `doctor` UTC timestamps),
//! ANSI `--color`/`NO_COLOR`, onboarding previews, and personal/locked provenance.

use crate::common::{Out, ScratchDir, TestRepo};
#[cfg(unix)]
use serde_json::json;
use serde_json::Value;

const RULES: &str = r#"# Rules

```rule
id: no-npm
when: run
level: enforce
deny: npm *
use: pnpm
say: Use pnpm instead of npm.
ok: pnpm install
bad: npm install
```

```rule
id: protect-env
when: write
level: enforce
deny: **/.env*
say: Never edit {{file}}.
ok: src/app.ts
bad: .env
```
"#;

#[test]
fn color_flag_and_env_control_ansi_styling() {
    let repo = TestRepo::new("v015", "color");
    repo.write(
        "CLAUDE.md",
        &format!("{RULES}\nNever run yarn directly.\n"),
    );
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.commit("init");
    repo.ok(&["sync", "--harness", "claude"]);

    // 1. Default `--color auto` on non-TTY piped stdout emits zero ANSI escape sequences.
    for args in [
        &["status"][..],
        &["doctor"][..],
        &["lint"][..],
        &["test"][..],
        &["try", "npm install"][..],
    ] {
        let out = repo.run(args);
        assert!(
            !out.stdout.contains('\x1b'),
            "piped `ratchet {args:?}` must not emit ANSI escapes by default:\n{}",
            out.stdout
        );
    }

    // 2. `--color always` emits ANSI escape sequences across status, doctor, lint, test, try.
    for args in [
        &["--color", "always", "status"][..],
        &["--color", "always", "doctor"][..],
        &["--color", "always", "lint"][..],
        &["--color", "always", "test"][..],
        &["--color", "always", "try", "npm install"][..],
    ] {
        let out = repo.run(args);
        assert!(
            out.stdout.contains('\x1b'),
            "`ratchet {args:?}` should emit ANSI escapes:\n{}",
            out.stdout
        );
    }

    // 3. `FORCE_COLOR=1` enables ANSI on piped stdout unless `NO_COLOR` or `--color never` is set.
    for sub in ["status", "doctor", "lint"] {
        let forced = Out::from_output(
            repo.cmd(&[sub])
                .env("FORCE_COLOR", "1")
                .output()
                .unwrap(),
        );
        assert_eq!(forced.code, 0, "ratchet {sub}: {}", forced.stderr);
        assert!(
            forced.stdout.contains('\x1b'),
            "FORCE_COLOR=1 should emit ANSI for `ratchet {sub}`:\n{}",
            forced.stdout
        );

        let no_color = Out::from_output(
            repo.cmd(&[sub])
                .env("FORCE_COLOR", "1")
                .env("NO_COLOR", "1")
                .output()
                .unwrap(),
        );
        assert_eq!(no_color.code, 0, "ratchet {sub}: {}", no_color.stderr);
        assert!(
            !no_color.stdout.contains('\x1b'),
            "NO_COLOR=1 must suppress ANSI for `ratchet {sub}`:\n{}",
            no_color.stdout
        );

        let never = Out::from_output(
            repo.cmd(&["--color", "never", sub])
                .env("FORCE_COLOR", "1")
                .output()
                .unwrap(),
        );
        assert_eq!(never.code, 0, "ratchet {sub}: {}", never.stderr);
        assert!(
            !never.stdout.contains('\x1b'),
            "--color never must suppress ANSI for `ratchet {sub}`:\n{}",
            never.stdout
        );
    }
}

#[test]
fn setup_dry_run_previews_rules_and_targets_and_help_is_accurate() {
    let repo = TestRepo::new("v015", "setup-help");
    repo.write(
        "CLAUDE.md",
        "# Project Rules\n\nAlways use pnpm. Never run npm.\nNever edit `.env` files.\n",
    );
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.commit("init");

    // 1. `setup --dry-run` lists proposed rules and write targets clearly (no blind confirmation).
    let dry = repo.ok(&["setup", "--dry-run"]);
    assert!(dry.contains("Proposed rules"), "setup --dry-run must preview rules:\n{dry}");
    assert!(dry.contains("Writes:"), "setup --dry-run must list target files:\n{dry}");
    assert!(dry.contains("npm") || dry.contains("pnpm"), "expected pnpm/npm rule in preview:\n{dry}");

    // 2. `audit` on unconfigured repo does not emit stale `in shadow` / `promote --to enforce` advice.
    let audit = repo.ok(&["audit", "--no-sessions"]);
    assert!(
        !audit.contains("in shadow"),
        "audit must not claim init installs in shadow:\n{audit}"
    );
    assert!(
        !audit.contains("promote <top> --to enforce"),
        "audit must not suggest redundant promote --to enforce after init:\n{audit}"
    );

    // 3. `--help` strings reflect `ask` level and all 6 `--shared` harnesses.
    for sub in ["init", "setup", "add", "propose"] {
        let help = repo.ok(&[sub, "--help"]);
        assert!(
            help.contains("ask"),
            "`ratchet {sub} --help` should document `ask` level:\n{help}"
        );
    }
    let sync_help = repo.ok(&["sync", "--help"]);
    for harness in ["claude", "antigravity", "cursor", "codex", "windsurf", "gemini"] {
        assert!(
            sync_help.contains(harness),
            "`ratchet sync --help` should list shared harness `{harness}`:\n{sync_help}"
        );
    }
}

#[test]
fn unified_json_contracts_for_test_approve_doctor_and_status() {
    let repo = TestRepo::new("v015", "json-contracts");
    repo.write("CLAUDE.md", RULES);
    repo.commit("init");
    repo.ok(&["sync", "--harness", "claude"]);

    // 1. `ratchet test --json` works WITHOUT `--models` (fixture-only CI JSON).
    let test_out = repo.run(&["test", "--json"]);
    assert_eq!(test_out.code, 0, "stderr: {}\nstdout: {}", test_out.stderr, test_out.stdout);
    let test_doc: Value = test_out.json();
    assert_eq!(test_doc["version"], 1, "{test_doc}");
    assert_eq!(test_doc["summary"]["total"], 2, "{test_doc}");
    assert_eq!(test_doc["summary"]["passed"], 2, "{test_doc}");
    assert_eq!(test_doc["summary"]["failed"], 0, "{test_doc}");
    assert_eq!(test_doc["summary"]["without_fixtures"], 0, "{test_doc}");
    let test_rules = test_doc["rules"].as_array().unwrap();
    assert_eq!(test_rules.len(), 2);
    assert!(test_rules.iter().all(|r| r["status"] == "ok"), "{test_doc}");

    // Failing fixture -> exit 1 with structured JSON failure details.
    repo.write(
        "CLAUDE.md",
        "# Rules\n\n```rule\nid: broken-fix\nwhen: run\nlevel: enforce\ndeny: npm *\nok: npm install\nbad: pnpm install\n```\n",
    );
    let fail_out = repo.run(&["test", "--json"]);
    assert_eq!(fail_out.code, 1, "expected exit 1 on failing fixtures: {}", fail_out.stdout);
    let fail_doc: Value = fail_out.json();
    assert_eq!(fail_doc["version"], 1, "{fail_doc}");
    assert_eq!(fail_doc["summary"]["failed"], 1, "{fail_doc}");
    assert_eq!(fail_doc["rules"][0]["status"], "fail", "{fail_doc}");
    assert!(!fail_doc["rules"][0]["failures"].as_array().unwrap().is_empty(), "{fail_doc}");

    // Restore valid rules.
    repo.write("CLAUDE.md", RULES);

    // 2. `approve --json` includes `"version": 1`.
    let app_out = repo.ok(&["approve", "--write", ".env", "--json"]);
    let app_doc: Value = serde_json::from_str(&app_out).unwrap();
    assert_eq!(app_doc["version"], 1, "{app_doc}");
    assert_eq!(app_doc["subject"], ".env", "{app_doc}");

    let list_out = repo.ok(&["approve", "--list", "--json"]);
    let list_doc: Value = serde_json::from_str(&list_out).unwrap();
    assert_eq!(list_doc["version"], 1, "{list_doc}");

    let clear_out = repo.ok(&["approve", "--clear", "--json"]);
    let clear_doc: Value = serde_json::from_str(&clear_out).unwrap();
    assert_eq!(clear_doc["version"], 1, "{clear_doc}");

    // 3. `status --json` includes structured `harnesses` array + per-rule `origin` and `locked`.
    let st_doc: Value = repo.run(&["status", "--json"]).json();
    assert_eq!(st_doc["version"], 1, "{st_doc}");
    let harnesses = st_doc["harnesses"].as_array().expect("status --json harnesses array");
    assert!(!harnesses.is_empty(), "{st_doc}");
    let claude = harnesses.iter().find(|h| h["id"] == "claude").expect("claude harness entry");
    assert_eq!(claude["state"], "in_sync", "{claude}");
    assert_eq!(claude["shared"], false, "{claude}");
    assert!(claude["stamp"].as_str().is_some(), "{claude}");
    assert!(claude["file"].as_str().is_some(), "{claude}");
    let rules = st_doc["rules"].as_array().unwrap();
    assert!(rules.iter().all(|r| r["origin"] == "inline" && r["locked"] == false), "{st_doc}");

    // 4. `doctor --json` outside a git repository still includes `slow_hooks`.
    let outside = ScratchDir::new("v015", "outside-git");
    let doc_out = repo.run_in(&outside.path, &["doctor", "--json"]);
    let doc_json: Value = doc_out.json();
    assert_eq!(doc_json["version"], 1, "{doc_json}");
    assert_eq!(doc_json["slow_hooks"]["count"], 0, "{doc_json}");
    assert!(doc_json["slow_hooks"]["max_ms"].is_null(), "{doc_json}");
    assert_eq!(doc_json["slow_hooks"]["recent"], Value::Array(vec![]), "{doc_json}");
}

#[cfg(unix)]
#[test]
fn slow_hook_log_filters_duration_and_doctor_utc_timestamps() {
    let repo = TestRepo::new("v015", "slow-log-ux");
    repo.write(
        ".ratchet/checks.yaml",
        r#"ratchet: 1
checks:
  - id: no-npm
    kind: action
    from: { source: AGENTS.md, quote: "Never use npm." }
    level: enforce
    match: { program: ["npm"] }
    message: "Use pnpm."
    tests:
      match: ["npm install zod"]
      no_match: ["pnpm add zod"]
  - id: slow-lint
    kind: artifact
    from: { source: AGENTS.md, quote: "Run linter." }
    level: enforce
    check: { command: "sleep 0.15" }
    message: "Linter failed."
"#,
    );
    repo.write("AGENTS.md", "Never use npm.\nRun linter.\n");
    repo.write("src/lib.rs", "pub fn x() -> u32 { 1 }\n");
    repo.commit("init");
    repo.ok(&["sync", "--harness", "claude"]);

    // Generate one Violation event and one SlowHook event.
    let deny = repo.pre_bash("npm install zod", "tu-log-1");
    assert!(crate::common::is_deny(&deny), "{}", deny.stdout);

    let start = repo.hook_raw(
        "SessionStart",
        &[],
        &json!({ "session_id": "s-log", "cwd": repo.dir }).to_string(),
        &[("RATCHET_SLOW_HOOK_MS", Some("off"))],
    );
    assert_eq!(start.code, 0, "{}", start.stderr);

    repo.write("src/lib.rs", "pub fn x() -> u32 { 2 }\n");
    let stop = repo.hook_raw(
        "Stop",
        &[],
        &json!({ "session_id": "s-log", "cwd": repo.dir }).to_string(),
        &[("RATCHET_SLOW_HOOK_MS", Some("80"))],
    );
    assert_eq!(stop.code, 0, "{}", stop.stderr);

    // 1. `doctor` formats UTC timestamp (YYYY-MM-DD HH:MM:SSZ) and prints actionable hints.
    let doc_text = repo.ok(&["doctor"]);
    assert!(doc_text.contains("slow-lint"), "{doc_text}");
    assert!(doc_text.contains("ratchet log --kind slow-hook"), "{doc_text}");
    assert!(doc_text.contains("RATCHET_SLOW_HOOK_MS"), "{doc_text}");
    assert!(
        doc_text.contains('Z') && doc_text.contains('-'),
        "expected formatted UTC timestamp in doctor output:\n{doc_text}"
    );

    // 2. `log --kind slow-hook --json` filters strictly to slow-hook events and includes `duration_ms`.
    let log_slow = repo.run(&["log", "--kind", "slow-hook", "--json"]);
    assert_eq!(log_slow.code, 0, "{}", log_slow.stderr);
    let log_doc: Value = log_slow.json();
    assert_eq!(log_doc["version"], 1, "{log_doc}");
    assert_eq!(log_doc["kind"], "slow-hook", "{log_doc}");
    let events = log_doc["events"].as_array().unwrap();
    assert!(!events.is_empty(), "{log_doc}");
    assert!(events.iter().all(|e| e["kind"] == "slow-hook"), "{log_doc}");
    let slow_lint_ev = events
        .iter()
        .find(|e| e["rule_id"].as_str() == Some("slow-lint"))
        .expect("slow-lint event in log --kind slow-hook");
    assert!(
        slow_lint_ev["duration_ms"].as_u64().unwrap_or(0) >= 80,
        "expected duration_ms >= 80: {slow_lint_ev}"
    );

    // 3. `log --kind slow-hook` text output includes `ms` duration.
    let log_text = repo.ok(&["log", "--kind", "slow-hook"]);
    assert!(log_text.contains("slow-lint") && log_text.contains("ms"), "{log_text}");

    // 4. `log --since 1h --json` includes recent events; invalid `--kind` / `--since` returns non-zero.
    let since_doc: Value = repo.run(&["log", "--since", "1h", "--json"]).json();
    assert!(since_doc["count"].as_u64().unwrap_or(0) >= 2, "{since_doc}");

    let bad_kind = repo.run(&["log", "--kind", "not-a-kind"]);
    assert_ne!(bad_kind.code, 0, "invalid --kind should fail");
    let bad_since = repo.run(&["log", "--since", "not-a-duration"]);
    assert_ne!(bad_since.code, 0, "invalid --since should fail");
}

#[test]
fn personal_and_locked_provenance_in_status_and_try() {
    let repo = TestRepo::new("v015", "provenance");
    repo.write(
        "CLAUDE.md",
        "# Repo\n\n```rule\nid: no-npm\nwhen: run\nlevel: shadow\ndeny: npm *\nsay: Repo shadow rule.\nok: pnpm i\nbad: npm i\n```\n",
    );
    repo.write_user(
        "personal.md",
        "# Personal\n\n```rule\nid: no-npm\nwhen: run\nlevel: enforce\nlocked: true\ndeny: npm *\nsay: Locked personal rule.\nok: pnpm i\nbad: npm i\n```\n\n```rule\nid: personal-no-yarn\nwhen: run\nlevel: enforce\ndeny: yarn *\nsay: Personal yarn rule.\nok: pnpm i\nbad: yarn i\n```\n",
    );
    repo.commit("init");
    repo.ok(&["sync", "--harness", "claude"]);

    // 1. `status` text & JSON show `[personal]` and `[personal, locked]` provenance.
    let st_text = repo.ok(&["status"]);
    assert!(st_text.contains("[personal, locked]"), "expected locked personal badge:\n{st_text}");
    assert!(st_text.contains("[personal]"), "expected personal badge:\n{st_text}");

    let st_doc: Value = repo.run(&["status", "--json"]).json();
    let rules = st_doc["rules"].as_array().unwrap();
    let no_npm = rules.iter().find(|r| r["id"] == "no-npm").unwrap();
    assert_eq!(no_npm["origin"], "personal", "{no_npm}");
    assert_eq!(no_npm["locked"], true, "{no_npm}");
    let no_yarn = rules.iter().find(|r| r["id"] == "personal-no-yarn").unwrap();
    assert_eq!(no_yarn["origin"], "personal", "{no_yarn}");
    assert_eq!(no_yarn["locked"], false, "{no_yarn}");

    // 2. `try` text & JSON show personal/locked badges and fields.
    let try_locked = repo.run(&["try", "npm install"]);
    assert_eq!(try_locked.code, 1);
    assert!(try_locked.stdout.contains("[personal, locked]"), "{}", try_locked.stdout);

    let try_locked_json: Value = repo.run(&["try", "--json", "npm install"]).json();
    assert_eq!(try_locked_json["findings"][0]["origin"], "personal", "{try_locked_json}");
    assert_eq!(try_locked_json["findings"][0]["locked"], true, "{try_locked_json}");

    let try_personal = repo.run(&["try", "yarn add x"]);
    assert_eq!(try_personal.code, 1);
    assert!(try_personal.stdout.contains("[personal]"), "{}", try_personal.stdout);

    let try_personal_json: Value = repo.run(&["try", "--json", "yarn add x"]).json();
    assert_eq!(try_personal_json["findings"][0]["origin"], "personal", "{try_personal_json}");
    assert_eq!(try_personal_json["findings"][0]["locked"], false, "{try_personal_json}");
}

#[test]
fn check_output_aligns_rule_id_and_location_columns() {
    let repo = TestRepo::new("v015", "check-align");
    repo.write(
        "CLAUDE.md",
        r#"# Rules

```rule
id: a
when: commit
level: enforce
in: src/**
pattern: BAD_SHORT
say: Short rule hit.
ok: clean
bad: BAD_SHORT
```

```rule
id: very-long-rule-identifier
when: commit
level: enforce
in: src/**
pattern: BAD_LONG
say: Long rule hit.
ok: clean
bad: BAD_LONG
```
"#,
    );
    repo.write("src/x.rs", "const OK: u32 = 1;\n");
    repo.commit("init");

    repo.write("src/x.rs", "const A: &str = \"BAD_SHORT\";\nconst B: &str = \"BAD_LONG\";\n");
    let out = repo.run(&["check"]);
    assert_eq!(out.code, 1, "{}", out.stdout);
    let lines: Vec<&str> = out
        .stdout
        .lines()
        .filter(|l| l.contains("Short rule hit.") || l.contains("Long rule hit."))
        .collect();
    assert_eq!(lines.len(), 2, "expected 2 finding lines:\n{}", out.stdout);
    let short_msg_col = lines[0].find("Short rule hit.").or_else(|| lines[0].find("Long rule hit.")).unwrap();
    let long_msg_col = lines[1].find("Short rule hit.").or_else(|| lines[1].find("Long rule hit.")).unwrap();
    assert_eq!(
        short_msg_col, long_msg_col,
        "finding message columns should be aligned:\n{}\n{}",
        lines[0], lines[1]
    );
}

#[test]
fn lint_v015_env_allowlist_hints_and_empty_repo_message() {
    // 1. Empty repo prints modernized guidance discovery & onboarding hint.
    let empty = TestRepo::new("v015", "lint-empty");
    let empty_out = empty.run(&["lint"]);
    let combined = empty_out.combined();
    assert!(
        combined.contains("AGENTS.md")
            && combined.contains("CLAUDE.md")
            && combined.contains("GEMINI.md")
            && combined.contains("ratchet setup"),
        "expected modernized empty-repo lint message:\n{combined}"
    );

    // 2. W103 allowlists RATCHET_SLOW_HOOK_MS, RATCHET_DEADLINE_SCALE, and RATCHET_CONFIG_DIR.
    let env_repo = TestRepo::new("v015", "lint-env-allow");
    env_repo.write(
        "CLAUDE.md",
        "# Project\n\nSet `RATCHET_SLOW_HOOK_MS=200`, `RATCHET_DEADLINE_SCALE=20`, and `RATCHET_CONFIG_DIR` as needed.\n",
    );
    env_repo.commit("init");
    let env_out = env_repo.run(&["lint", "--json"]);
    assert_eq!(env_out.code, 0, "stderr: {}\nstdout: {}", env_out.stderr, env_out.stdout);
    let env_doc: Value = env_out.json();
    let diags = env_doc["diagnostics"].as_array().unwrap();
    assert!(
        !diags.iter().any(|d| d["code"] == "W103"),
        "Ratchet env vars must not trigger W103:\n{env_doc}"
    );

    // 3. Enforceable prose claim prints `ratchet lint --fix --rules --dry-run` next-step hint.
    let claim_repo = TestRepo::new("v015", "lint-claim-hint");
    claim_repo.write("CLAUDE.md", "# Rules\n\nAlways use pnpm. Never run npm.\n");
    claim_repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    claim_repo.commit("init");
    let claim_out = claim_repo.run(&["lint"]);
    assert!(
        claim_out.stdout.contains("ratchet lint --fix --rules --dry-run"),
        "expected enforceable-claims next-step hint:\n{}",
        claim_out.stdout
    );

    // 4. E001 hint is self-contained (does not point to repo-local `docs/SKILL-FORMAT.md`).
    let bad_repo = TestRepo::new("v015", "lint-e001-hint");
    bad_repo.write(
        "CLAUDE.md",
        "# Rules\n\n```rule\nwhen: run\nunknown_key: foo\ndeny: npm *\n```\n",
    );
    bad_repo.commit("init");
    let bad_out = bad_repo.run(&["lint"]);
    assert_eq!(bad_out.code, 1, "{}", bad_out.stdout);
    assert!(bad_out.stdout.contains("error[E001]"), "{}", bad_out.stdout);
    assert!(
        !bad_out.stdout.contains("docs/SKILL-FORMAT.md"),
        "E001 hint must not point to repo-local docs/SKILL-FORMAT.md:\n{}",
        bad_out.stdout
    );
}
