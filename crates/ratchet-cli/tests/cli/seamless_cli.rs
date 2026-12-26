//! End-to-end CLI tests for seamless user integration upgrades:
//! - P0 fixes: `status --json` quiet resync, `check --staged` empty plan (exit 0),
//!   `--bin <PATH>` + ephemeral/differing binary warnings.
//! - Inline ` ```rule ` blocks in `init --inline` and `add <pack> --inline`,
//!   `init --dry-run`, `init --merge`, and fresh-repo starter-pack fallback.
//! - Smart 3-tier harness auto-detection (Antigravity-only without `.claude/`).
//! - `git-hook install/status/uninstall` + `init --git-hook` + `uninstall` cleanup.
//! - `ci init [--print] [--force]` + `init --ci`.
//! - `doctor --fix --json` and `lint --fix [--dry-run]`.
//! - Shallow-repo note in `audit` / `init` and zero `pack:` quote warnings.

use crate::common::{git, TestRepo};

#[test]
fn status_json_quietly_resyncs_stale_hooks_and_emits_valid_json() {
    let repo = TestRepo::new("seamless", "status-json");
    repo.write("CLAUDE.md", "# Rules\n\nAlways use pnpm. Never run npm.\n");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.commit("init");

    repo.ok(&["init", "--yes"]);
    // Corrupt the installed stamp in settings.local.json so hooks are stale.
    let settings = repo.read(".claude/settings.local.json");
    let old_stamp = settings
        .split("\"--stamp\"")
        .nth(1)
        .unwrap()
        .split('"')
        .nth(1)
        .unwrap()
        .to_string();
    repo.write(".claude/settings.local.json", &settings.replace(&old_stamp, "0000000000000000"));

    let out = repo.run(&["status", "--json"]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let parsed: serde_json::Value = serde_json::from_str(&out.stdout)
        .unwrap_or_else(|e| panic!("status --json was not valid JSON ({e}):\n{}", out.stdout));
    assert_eq!(parsed["version"], 1);
    assert!(parsed["hooks"].as_str().unwrap().contains("in sync"), "{}", parsed["hooks"]);
    assert!(!repo.read(".claude/settings.local.json").contains("0000000000000000"));
}

#[test]
fn check_staged_with_no_rules_exits_zero() {
    let repo = TestRepo::new("seamless", "staged-empty");
    repo.write("README.md", "# hello\n");
    repo.commit("init");
    repo.write("README.md", "# hello world\n");
    repo.git(&["add", "README.md"]);

    let text = repo.run(&["check", "--staged"]);
    assert_eq!(text.code, 0, "stdout: {}\nstderr: {}", text.stdout, text.stderr);
    assert!(text.stdout.contains("no rules; nothing to check"), "{}", text.stdout);

    let json = repo.run(&["check", "--staged", "--json"]);
    assert_eq!(json.code, 0, "stdout: {}\nstderr: {}", json.stdout, json.stderr);
    let doc: serde_json::Value = serde_json::from_str(&json.stdout).unwrap();
    assert_eq!(doc["mode"], "staged");
    assert_eq!(doc["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn init_inline_dry_run_merge_and_starter_pack_fallback() {
    // 1. --dry-run writes nothing, --inline inserts ```rule blocks into CLAUDE.md, --merge adds new rules.
    let repo = TestRepo::new("seamless", "init-inline");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.write(
        "CLAUDE.md",
        "# Project\n\n## Tooling\nAlways use pnpm. Never run npm, npx or yarn.\n",
    );
    repo.commit("init");

    let dry = repo.ok(&["init", "--dry-run"]);
    assert!(dry.contains("Dry run: no files written."), "{dry}");
    assert!(dry.contains("pnpm-only"), "{dry}");
    assert!(!repo.dir.join(".ratchet").exists());
    assert!(!repo.dir.join(".claude").exists());

    let inline = repo.ok(&["init", "--inline", "--yes"]);
    assert!(inline.contains("Inserted") && inline.contains("CLAUDE.md"), "{inline}");
    assert!(!repo.dir.join(".ratchet/checks.yaml").exists(), "should not write checks.yaml when all rules fit inline");
    let md = repo.read("CLAUDE.md");
    assert!(md.contains("```rule\n"), "{md}");
    assert!(md.contains("id: pnpm-only"), "{md}");
    // Verify the generated inline blocks pass both `test` and `lint`.
    repo.ok(&["test"]);
    let lint = repo.ok(&["lint"]);
    assert!(lint.contains("2 rules"), "{lint}");

    // Add a new section to CLAUDE.md and run `init --merge --inline --yes`.
    repo.write("CLAUDE.md", &format!("{md}\n## Git\nNever commit with --no-verify.\n"));
    let merged = repo.ok(&["init", "--merge", "--inline", "--yes"]);
    assert!(merged.contains("no-verify"), "{merged}");
    assert!(!merged.contains("pnpm-only"), "already-configured rules must not be re-proposed:\n{merged}");
    let md2 = repo.read("CLAUDE.md");
    assert!(md2.contains("id: no-verify"), "{md2}");
    repo.ok(&["test"]);

    // 2. Fresh repo with NO prose triggers starter-pack fallback on `init --yes`.
    let fresh = TestRepo::new("seamless", "fresh-fallback");
    fresh.write("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n");
    fresh.commit("init");
    let out = fresh.ok(&["init", "--yes", "--no-hooks"]);
    assert!(out.contains("from toolchain starter packs"), "{out}");
    assert!(fresh.dir.join(".ratchet/checks.yaml").is_file());
    let checks = fresh.read(".ratchet/checks.yaml");
    assert!(checks.contains("id: no-verify"), "{checks}");
    assert!(checks.contains("id: tests-fresh"), "{checks}");
    assert!(checks.contains("id: no-dbg-macro"), "{checks}");
    fresh.ok(&["test"]);
    // Zero `pack:` quote warnings on status.
    let status = fresh.ok(&["status"]);
    assert!(!status.contains("quote cannot be checked"), "unexpected pack quote warning:\n{status}");
}

#[test]
fn add_pack_inline_and_clean_messages_without_pack_quote_warnings() {
    let repo = TestRepo::new("seamless", "add-inline");
    repo.write("AGENTS.md", "# Agents\n\nKeep commits small.\n");
    repo.commit("init");

    let out = repo.ok(&["add", "git-hygiene", "--inline", "--level", "warn", "--no-hooks"]);
    assert!(out.contains("Added 4 checks from `git-hygiene` to AGENTS.md (level: warn):"), "{out}");
    assert!(!out.contains("(4 at warn)"), "duplicated count must be gone:\n{out}");
    assert!(out.contains("Next:"), "{out}");
    let md = repo.read("AGENTS.md");
    assert!(md.contains("## no-verify"), "{md}");
    assert!(md.contains("```rule"), "{md}");
    assert!(!repo.dir.join(".ratchet/checks.yaml").exists());
    repo.ok(&["test"]);

    // Also test explicit file target (default level: enforce) and checks.yaml `pack:` warning absence.
    let out2 = repo.ok(&["add", "secrets", "--inline", "CLAUDE.md", "--no-hooks"]);
    assert!(out2.contains("to CLAUDE.md (level: enforce)"), "{out2}");
    assert!(repo.read("CLAUDE.md").contains("## no-env-edits"));
    repo.ok(&["test"]);

    let status = repo.ok(&["status"]);
    assert!(!status.contains("pack:"), "no pack: quote warnings:\n{status}");
}

#[test]
fn smart_harness_autodetect_and_custom_bin_flag() {
    let repo = TestRepo::new("seamless", "gemini-only");
    repo.write("GEMINI.md", "# Rules\n\nAlways use pnpm. Never run npm.\n");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.commit("init");

    let custom_bin = repo.dir.join("stable/ratchet");
    std::fs::create_dir_all(custom_bin.parent().unwrap()).unwrap();
    std::fs::write(&custom_bin, "#!/bin/sh\nexit 0\n").unwrap();

    let out = repo.ok(&["init", "--yes", "--bin", custom_bin.to_str().unwrap()]);
    assert!(out.contains("Harnesses: gemini (GEMINI.md)"), "{out}");
    assert!(repo.dir.join(".gemini/settings.json").is_file());
    assert!(!repo.dir.join(".claude").exists(), "Gemini-only repo must not litter .claude/");
    let escaped_bin = serde_json::to_string(custom_bin.to_str().unwrap()).unwrap();
    let escaped_bin = escaped_bin.trim_matches('"');
    assert!(repo.read(".gemini/settings.json").contains(escaped_bin));
    assert!(out.contains("differs from the currently invoked binary"), "{out}");

    // Antigravity repo (.agents/) auto-detects antigravity without littering .claude/.
    let agy_repo = TestRepo::new("seamless", "agy-only");
    std::fs::create_dir_all(agy_repo.dir.join(".agents")).unwrap();
    agy_repo.write("AGENTS.md", "# Rules\n\nAlways use pnpm. Never run npm.\n");
    agy_repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    agy_repo.commit("init");

    let agy_out = agy_repo.ok(&["init", "--yes"]);
    assert!(agy_out.contains("Harnesses: antigravity (.agents/)"), "{agy_out}");
    assert!(agy_repo.dir.join(".agents/hooks.json").is_file());
    assert!(!agy_repo.dir.join(".claude").exists(), "Antigravity-only repo must not litter .claude/");
}

#[test]
fn git_hook_ci_init_doctor_fix_and_lint_fix() {
    let repo = TestRepo::new("seamless", "full-flow");
    repo.write("CLAUDE.md", "# Rules\n\nAlways use pnpm. Never run npm.\nSee `scripts/Build.sh`.\n\n## Indented\n\n    ```rule\n    when: run\n    deny: yarn *\n    ok: pnpm install\n    bad: yarn add x\n    ```\n");
    repo.write("scripts/build.sh", "#!/bin/sh\n");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.commit("init");

    // 1. `lint --fix --dry-run` previews without editing, then `lint --fix` fixes both W103 case mismatch & E001 fence.
    let dry_fix = repo.run(&["lint", "--fix", "--dry-run"]);
    assert!(dry_fix.stdout.contains("Would apply 2 fixes") && dry_fix.stdout.contains("(dry-run)"), "{}", dry_fix.stdout);
    assert!(repo.read("CLAUDE.md").contains("scripts/Build.sh"));

    let real_fix = repo.run(&["lint", "--fix"]);
    assert_eq!(real_fix.code, 0, "stdout: {}\nstderr: {}", real_fix.stdout, real_fix.stderr);
    assert!(real_fix.stdout.contains("Applied 2 fixes"), "{}", real_fix.stdout);
    let fixed_md = repo.read("CLAUDE.md");
    assert!(fixed_md.contains("scripts/build.sh"), "{fixed_md}");
    assert!(fixed_md.contains("\n```rule\n"), "{fixed_md}");

    // 2. `ci init --print`, `ci init`, and `init --git-hook --ci`.
    let printed = repo.ok(&["ci", "init", "--print"]);
    // The action is pinned to a commit, with its version beside it, and
    // leaves no token in the workspace's git config.
    assert!(
        printed.contains("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1")
            && printed.contains("fetch-depth: 0\n          persist-credentials: false\n"),
        "{printed}"
    );
    assert!(printed.contains("permissions:") && printed.contains("contents: read"), "{printed}");
    assert!(printed.contains("scripts/install.sh") && printed.contains("GITHUB_PATH"), "{printed}");
    assert!(!printed.contains("cargo install --locked ratchet-cli"), "{printed}");
    assert!(printed.contains("ratchet lint") && printed.contains("ratchet test") && printed.contains("ratchet check --ci"), "{printed}");
    // The workflow installs this release, from this release's tag, and only
    // compares against a base on a pull request.
    let tag = format!("v{}", env!("CARGO_PKG_VERSION"));
    assert!(printed.contains(&format!("RATCHET_VERSION: {tag}\n")), "{printed}");
    assert!(printed.contains("ratchet/$RATCHET_VERSION/scripts/install.sh") && !printed.contains("/main/"), "{printed}");
    // A connection that stalls does not hold the job.
    assert!(printed.contains("- name: Install ratchet\n        timeout-minutes: 10\n"), "{printed}");
    assert!(printed.contains("curl -fsSL --connect-timeout 15 --max-time 60 --retry 3 \"https://raw."), "{printed}");
    // `gh` has a token, so the build provenance is verified, and the step
    // fails when it cannot be; the pinned release is installed whatever
    // `ratchet` the runner has.
    assert!(printed.contains("GH_TOKEN: ${{ github.token }}") && printed.contains("attestations: read"), "{printed}");
    assert!(printed.contains("RATCHET_REQUIRE_ATTESTATION: \"1\""), "{printed}");
    assert!(printed.contains("RATCHET_INSTALL_DIR=\"$RUNNER_TEMP/ratchet-bin\"") && !printed.contains("command -v ratchet"), "{printed}");
    assert!(printed.contains("if: github.event_name == 'pull_request'\n        run: ratchet check --ci"), "{printed}");
    assert!(!repo.dir.join(".github/workflows/ratchet.yml").exists());

    let init_out = repo.ok(&["init", "--yes", "--git-hook", "--ci"]);
    assert!(init_out.contains("Installed git pre-commit hook"), "{init_out}");
    assert!(init_out.contains("Wrote .github/workflows/ratchet.yml"), "{init_out}");
    assert!(repo.dir.join(".github/workflows/ratchet.yml").is_file());
    let hook_status = repo.ok(&["git-hook", "status"]);
    assert!(hook_status.contains("installed"), "{hook_status}");

    // `ci init` refuses overwrite without `--force`, succeeds with `--force`.
    assert_eq!(repo.run(&["ci", "init"]).code, 2);
    repo.ok(&["ci", "init", "--force"]);

    // 3. `doctor --fix --json` repairs stale hooks, corrupt plan.cache.json, missing exclude, and tripped breaker.
    let state_sub = repo.state_subdir();
    std::fs::write(state_sub.join("plan.cache.json"), b"{corrupt").unwrap();
    std::fs::write(
        state_sub.join("overrides.json"),
        r#"{"wrong":[],"disabled":false,"tripped_sessions":3}"#,
    )
    .unwrap();
    let settings = repo.read(".claude/settings.local.json");
    let stamp = settings.split("\"--stamp\"").nth(1).unwrap().split('"').nth(1).unwrap().to_string();
    repo.write(".claude/settings.local.json", &settings.replace(&stamp, "deadbeefdeadbeef"));
    std::fs::write(repo.dir.join(".git/info/exclude"), "").unwrap();

    let bad_doc = repo.run(&["doctor", "--json"]);
    assert_eq!(bad_doc.code, 1, "{}", bad_doc.stdout);
    let bad_json: serde_json::Value = serde_json::from_str(&bad_doc.stdout).unwrap();
    assert_eq!(bad_json["ok"], false);

    // Corrupt plan.cache.json again before `--fix` (the read-only `doctor` call refreshed it via `load_plan`).
    std::fs::write(state_sub.join("plan.cache.json"), b"{corrupt").unwrap();
    let fixed_doc = repo.run(&["doctor", "--fix", "--json"]);
    assert_eq!(fixed_doc.code, 0, "stdout: {}\nstderr: {}", fixed_doc.stdout, fixed_doc.stderr);
    let fixed_json: serde_json::Value = serde_json::from_str(&fixed_doc.stdout).unwrap();
    assert_eq!(fixed_json["ok"], true, "{}", fixed_doc.stdout);
    let fixes = fixed_json["fixes_applied"].as_array().unwrap();
    assert!(fixes.len() >= 4, "expected 4 repairs (breaker, exclude, hooks, cache) in {fixes:?}");

    // 4. `uninstall` cleanly removes the Ratchet git pre-commit hook too.
    let un = repo.ok(&["uninstall", "--keep-rules"]);
    assert!(un.contains("git pre-commit hook block removed"), "{un}");
    assert!(repo.ok(&["git-hook", "status"]).contains("not installed"));

    // 5. External hook manager detection (`.husky/pre-commit`) + `--force`.
    repo.write(".husky/pre-commit", "pnpm lint\n");
    let skipped = repo.ok(&["git-hook", "install"]);
    assert!(skipped.contains("Detected external hook manager `husky`"), "{skipped}");
    assert!(repo.ok(&["git-hook", "status"]).contains("external manager `husky`"));
    let forced = repo.ok(&["git-hook", "install", "--force"]);
    assert!(forced.contains("Installed git pre-commit hook"), "{forced}");
    repo.ok(&["git-hook", "uninstall"]);
}

#[test]
fn audit_reports_shallow_clone_note() {
    let repo = TestRepo::new("seamless", "shallow-audit");
    repo.write("package.json", "{}\n");
    repo.write("CLAUDE.md", "# Rules\n\nNever add @ts-ignore.\n");
    repo.write("src/a.ts", "// @ts-ignore\nexport const x = 1;\n");
    repo.commit("shallow root");
    repo.write(".git/shallow", "0123456789abcdef0123456789abcdef01234567\n");

    let out = repo.ok(&["audit", "--no-sessions"]);
    assert!(out.contains("shallow git clone"), "{out}");

    let json = repo.ok(&["audit", "--no-sessions", "--json"]);
    let doc: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(doc["shallow_repo"], true);
}

const NO_YARN: &str = "## no-yarn\nUse bun.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: yarn *\nok: bun add ms\nbad: yarn add ms\n```\n";

#[test]
fn the_singular_agent_directory_is_scanned_like_agents() {
    let repo = TestRepo::new("seamless", "agent-dir");
    repo.write("README.md", "# hi\n");
    repo.commit("init");
    // Nothing yet: the hook builds a plan cache with no rules in it.
    assert!(!repo.pre_bash("yarn add ms", "t1").combined().contains("no-yarn"));

    // A rule file appearing under `.agent/rules` is picked up by the next
    // hook call, without a command in between.
    repo.write(".agent/rules/pm.md", NO_YARN);
    let denied = repo.pre_bash("yarn add ms", "t2").combined();
    assert!(denied.contains("no-yarn") && denied.contains(".agent/rules/pm.md"), "{denied}");
    assert!(!repo.pre_bash("bun add ms", "t3").combined().contains("no-yarn"));

    // Skills and subdirectories too, in lint and in the plan.
    repo.write(".agent/skills/deploy/SKILL.md", &format!("---\nname: deploy\ndescription: d\n---\n\n{}", NO_YARN.replace("no-yarn", "no-yarn-skill")));
    repo.write("packages/web/.agent/rules/web.md", &NO_YARN.replace("no-yarn", "no-yarn-web"));
    repo.write(".agent/AGENTS.md", &NO_YARN.replace("no-yarn", "no-yarn-agent-md"));
    repo.write(".agents/AGENTS.md", &NO_YARN.replace("no-yarn", "no-yarn-agents-md"));
    let lint = repo.run(&["lint", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&lint.stdout).unwrap_or_else(|e| panic!("{e}: {}", lint.stdout));
    assert_eq!(json["summary"]["rules"], 5, "{}", lint.stdout);
    let status = repo.ok(&["status"]);
    for id in ["no-yarn", "no-yarn-skill", "no-yarn-web", "no-yarn-agent-md", "no-yarn-agents-md"] {
        assert!(status.contains(id), "{status}");
    }
    // `check --ci` reads the same files from the base commit.
    repo.commit("rules");
    repo.write("x.txt", "x\n");
    repo.commit("change");
    let ci = repo.run(&["check", "--ci", "--base", "HEAD~1"]);
    assert_eq!(ci.code, 0, "{}{}", ci.stdout, ci.stderr);
}

#[test]
fn lint_does_not_look_for_a_script_after_a_cd() {
    let repo = TestRepo::new("seamless", "lint-cd");
    repo.write("scripts/build.js", "x\n");
    repo.write(
        "AGENTS.md",
        "# A\n\nRun `cd ../sibling && node scripts/sync.js` to sync the sibling.\n\nRun `node scripts/build.js`, never `node scripts/missing.js`.\n\nRun `echo \"café → ok\" && node scripts/build.js`.\n",
    );
    repo.commit("init");
    let out = repo.run(&["lint"]);
    assert!(!out.stdout.contains("scripts/sync.js"), "{}", out.stdout);
    assert!(out.stdout.contains("`scripts/missing.js` does not exist"), "{}", out.stdout);
    assert!(out.stdout.contains("1 stale reference"), "{}", out.stdout);
}

#[test]
fn approve_refuses_list_after_a_quoted_command() {
    let repo = TestRepo::new("seamless", "approve-list");
    repo.write("AGENTS.md", NO_YARN);
    repo.commit("init");
    for args in [&["approve", "yarn add ms", "--list"][..], &["approve", "yarn add ms", "--uses", "2", "--clear"]] {
        let out = repo.run(args);
        assert_ne!(out.code, 0, "{args:?}: {}", out.stdout);
        assert!(out.stderr.contains(args[args.len() - 1]), "{}", out.stderr);
    }
    assert!(repo.ok(&["approve", "--list"]).contains("No active"), "the refused call stored nothing");
}

#[test]
fn lint_root_checks_a_workspace_file_that_is_in_no_repository() {
    // <base>/ws is not a repository; <base>/ws/app is.
    let repo = TestRepo::new("seamless", "lint-root");
    let ws = repo.base.join("ws");
    let app = ws.join("app");
    std::fs::create_dir_all(app.join("scripts")).unwrap();
    std::fs::write(app.join("scripts/build.js"), "x\n").unwrap();
    std::fs::write(app.join("AGENTS.md"), "# app\n\nRun `node scripts/build.js`.\n").unwrap();
    std::fs::write(ws.join("AGENTS.md"), "# ws\n\nSee `app/scripts/build.js` and `app/scripts/gone.js`.\n").unwrap();
    git(&app, &["init", "-q", "-b", "main"]);
    let lint = |args: &[&str]| {
        let out = repo.run_in(&ws, &[&["lint"], args].concat());
        (out.code, out.combined())
    };
    // Without a root the workspace file has nothing to be checked against.
    let (_, plain) = lint(&[]);
    assert!(plain.contains("0 stale references"), "{plain}");
    // With one, its paths are; the file inside `app` keeps `app` as its root.
    let (code, rooted) = lint(&["--root", "."]);
    assert_eq!(code, 0, "{rooted}");
    assert!(rooted.contains("AGENTS.md:3") && rooted.contains("`app/scripts/gone.js` does not exist"), "{rooted}");
    assert!(!rooted.contains("app/scripts/build.js` does not exist") && !rooted.contains("app/AGENTS.md:"), "{rooted}");
    assert!(rooted.contains("1 stale reference"), "{rooted}");
    let (code, bad) = lint(&["--root", "nope"]);
    assert_eq!(code, 2, "{bad}");
    assert!(bad.contains("--root nope: not a directory"), "{bad}");
}

/// A test sentence that names the runner package.json's `test` script
/// runs (`jest`, `npx jest`, `pnpm vitest`) gets tests-fresh with the
/// detected command from `init`, beside the guide's other rule, and from
/// `lint --fix --rules` when it is a claim (W102 reads "Always ...").
#[test]
fn a_test_sentence_that_names_the_runner_of_the_test_script_gets_tests_fresh() {
    for (name, sentence, script, lockfile, cmd) in [
        ("runner-npxjest", "Always run the tests (`npx jest`) before you finish.", "jest", "package-lock.json", "npm test"),
        ("runner-jest", "Always run the tests (`jest`) before you finish.", "jest", "package-lock.json", "npm test"),
        ("runner-pnpm-vitest", "Run the test suite with `pnpm vitest` before you finish.", "vitest", "pnpm-lock.yaml", "pnpm test"),
    ] {
        let repo = TestRepo::new("seamless", name);
        repo.write("package.json", &format!("{{\"name\":\"p\",\"scripts\":{{\"test\":\"{script}\"}}}}"));
        repo.write(lockfile, "");
        repo.write("AGENTS.md", &format!("# P\n\n## Testing\n\n{sentence}\n\n## Release\n\nNever run `make deploy`.\n"));
        repo.commit("init");
        let init = repo.ok(&["init", "--dry-run", "--no-hooks"]);
        assert!(init.contains("tests-fresh") && init.contains("AGENTS.md:5") && init.contains("no-make-deploy"), "{name}: {init}");
        assert!(init.contains(&format!("`{cmd}`")), "{name}: {init}");
        if sentence.starts_with("Always") {
            let fix = repo.ok(&["lint", "--fix", "--rules", "--dry-run"]);
            assert!(fix.contains(&format!("require: {cmd}")), "{name}: {fix}");
        }
    }
}

#[test]
fn japanese_migrations_guidance_triggers_migration_dir_detection() {
    let repo = TestRepo::new("seamless", "ja-migrations");
    repo.write("db/migrations/0001_init.sql", "CREATE TABLE t (id INT);\n");
    repo.write("CLAUDE.md", "# Rules\n\n- マイグレーションは編集しない。\n");
    repo.commit("init");

    let init = repo.ok(&["init", "--dry-run", "--no-hooks"]);
    assert!(init.contains("migrations-append-only"), "{init}");
    let setup = repo.ok(&["setup", "--dry-run"]);
    assert!(setup.contains("migrations-append-only"), "{setup}");
    let lint = repo.ok(&["lint"]);
    assert!(lint.contains("migrations-append-only"), "{lint}");
}
