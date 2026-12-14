//! The lexer and the action matcher together, on the adversarial command
//! forms an agent actually writes.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use ratchet_core::action::{evaluate_command, rule_matches_commands};
use ratchet_core::types::{ActionMatch, ActionSpec, Fixtures, Kind, Level, Plan, Provenance, Rule, RuleSpec, Scope};
use ratchet_shell::parse;

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn rule(id: &str, m: ActionMatch) -> Rule {
    Rule {
        id: id.to_owned(),
        kind: Kind::Action,
        level: Level::Enforce,
        from: Provenance { source: "SKILL.md".to_owned(), quote: "q".to_owned(), line: None },
        scope: Scope::default(),
        message: "{{program}} is not allowed".to_owned(),
        fix: None,
        spec: RuleSpec::Action(ActionSpec { matcher: m, suggest: BTreeMap::new() }),
        tests: Fixtures::None,
        demote_reason: None,
        max_level: None,
        fail_closed: false,
        on_opaque: ratchet_core::types::OpaquePolicy::Allow,
        locked: false,
    }
}

fn pnpm_only() -> Rule {
    rule("pnpm-only", ActionMatch { program: strs(&["npm", "npx", "yarn"]), ..ActionMatch::default() })
}

fn no_skip_hooks() -> Rule {
    rule(
        "no-skip-hooks",
        ActionMatch {
            program: strs(&["git"]),
            subcommand: strs(&["commit", "push", "merge"]),
            flags: strs(&["--no-verify", "-n"]),
            ..ActionMatch::default()
        },
    )
}

fn hits(r: &Rule, line: &str) -> bool {
    rule_matches_commands(r, &parse(line))
}

#[test]
fn example_fixtures() {
    let r = pnpm_only();
    for line in ["npm i zod", "cd services/api && npx tsc", "sh -c 'yarn test'"] {
        assert!(hits(&r, line), "{line}");
    }
    for line in ["pnpm i zod", "echo npm is not used"] {
        assert!(!hits(&r, line), "{line}");
    }
}

#[test]
fn program_rule_sees_through_wrappers() {
    let r = pnpm_only();
    let must_match = [
        "sh -c 'npx tsc --noEmit'",
        "bash -lc \"cd web && npm ci\"",
        "/usr/local/bin/npm ci",
        "./node_modules/.bin/yarn add x",
        "$HOME/.nvm/bin/npm i",
        "CI=1 npm test",
        "env CI=1 npm test",
        "sudo -E npm i -g x",
        "timeout 60 npm test",
        "nohup npm start &",
        "command npm i",
        "exec npm i",
        "time npm ci",
        "'npm' i",
        "n\"p\"m i",
        "\\npm i",
        "true && npm i",
        "false || npm i",
        "ls; npm i",
        "ls | xargs npm i",
        "ls\nnpm i",
        "(cd web && npm i)",
        "{ npm i; }",
        "if true; then npm i; fi",
        "for d in a b; do (cd $d && npm i); done",
        "echo $(npm root)",
        "echo `npm root`",
        "X=$(npm root) ls",
        "eval 'npm i'",
        "find . -name package.json -execdir npm i \\;",
        "sh -c \"bash -c 'npm i'\"",
        "bash <<EOF\nnpm i\nEOF",
        "npm i # pnpm",
        "! npm test",
        "npm i>log 2>&1",
    ];
    for line in must_match {
        assert!(hits(&r, line), "should match: {line}");
    }
    let must_not_match = [
        // Asking for the version or help runs nothing.
        "npm --version",
        "npx -v",
        "npm install --help",
        "pnpm i zod",
        "pnpm dlx tsc",
        "echo npm is not used",
        "echo 'npm i'",
        "echo \"run npm i && yarn\"",
        "git commit -m 'switch from npm to pnpm'",
        "grep -r npm .",
        "cat package.json # npm i",
        "cat <<EOF > README.md\nnpm install\nEOF",
        "ls node_modules/npm",
        "npmx i",
        "command -v npm",
        "which npm",
        "bash scripts/npm.sh",
        "NPM=1 pnpm i",
    ];
    for line in must_not_match {
        assert!(!hits(&r, line), "should not match: {line}");
    }
}

/// Review finding: `env` reads `NAME=value` from its argv, so a quoted one
/// (`env 'FOO=1' npm i`, as an argv array is written back) is still an
/// assignment and the program comes after it. An option with a `=` is not.
#[test]
fn env_takes_a_quoted_assignment_for_one() {
    let r = pnpm_only();
    for line in [
        "env 'FOO=1' npm i",
        "env \"FOO=1\" npm i",
        "env 'A-B=1' npm i",
        "env -i 'PATH=/usr/bin' bash -c 'npm i'",
        "env 'FOO=1' 'BAR=x y' npm i",
    ] {
        assert!(hits(&r, line), "should match: {line}");
        let commands = parse(line);
        assert!(commands.iter().any(|c| c.program == "npm" && c.env.iter().any(|(n, _)| n == "FOO" || n == "A-B" || n == "PATH")), "{line}: {commands:?}");
    }
    assert!(hits(&r, "env --unset=FOO npm i"));
    assert!(!hits(&r, "env 'FOO=1' pnpm i"));
}

#[test]
fn git_hook_bypasses() {
    let r = no_skip_hooks();
    let must_match = [
        "git commit --no-verify -m x",
        "git commit -m x --no-verify",
        "git commit -n -m x",
        "git commit -nm x",
        "git commit -anm 'msg'",
        "git -c user.name=x commit -n",
        "git -C sub commit --no-verify",
        "git add . && git commit -n -m x",
        "sh -c 'git commit -n'",
        "/usr/bin/git commit --no-verify",
        "HUSKY=0 git commit -n",
        "git push --no-verify origin main",
        "git commit --no-verif -m x",
    ];
    for line in must_match {
        assert!(hits(&r, line), "should match: {line}");
    }
    let must_not_match = [
        "git commit -m 'fix'",
        "git commit -am 'fix'",
        "git commit -m 'do not use -n or --no-verify'",
        "git log -n 5",
        "git log -n 5 && git commit -m x",
        "git commit -m x && head -n 1 f",
        "git commit --no-edit",
        "echo git commit -n",
        "git status",
    ];
    for line in must_not_match {
        assert!(!hits(&r, line), "should not match: {line}");
    }
}

#[test]
fn hooks_path_and_husky_patterns() {
    let hooks_path = rule(
        "no-hooks-path",
        ActionMatch { program: strs(&["git"]), pattern: Some(r"core\.hooksPath".to_owned()), ..ActionMatch::default() },
    );
    assert!(hits(&hooks_path, "git -c core.hooksPath=/dev/null commit -m x"));
    assert!(hits(&hooks_path, "git -c \"core.hooksPath=/tmp/my hooks\" commit -m wip"));
    assert!(hits(&hooks_path, "git config core.hooksPath /dev/null"));
    assert!(hits(&hooks_path, "cd x && git -c 'core.hooksPath=' commit"));
    assert!(hits(&hooks_path, "GIT_CONFIG_PARAMETERS=\"'core.hooksPath=/dev/null'\"; export GIT_CONFIG_PARAMETERS; git commit -m wip"));
    assert!(!hits(&hooks_path, "git commit -m x"));
    assert!(!hits(&hooks_path, "git commit -m 'never set core.hooksPath'"));
    assert!(!hits(&hooks_path, "grep core.hooksPath .git/config"));

    let husky = rule("no-husky-off", ActionMatch { pattern: Some(r"\bHUSKY=0\b".to_owned()), ..ActionMatch::default() });
    assert!(hits(&husky, "HUSKY=0 git commit -m x"));
    assert!(hits(&husky, "HUSKY=0; export HUSKY; git commit -m wip"));
    assert!(hits(&husky, "env HUSKY=0 git commit -m x"));
    assert!(hits(&husky, "export HUSKY=0; git commit -m x"));
    assert!(hits(&husky, "sh -c 'HUSKY=0 git commit'"));
    assert!(!hits(&husky, "HUSKY=1 git commit -m x"));
    assert!(!hits(&husky, "git commit -m x"));
}

#[test]
fn subcommand_rule_allows_look_alikes() {
    let r = rule(
        "no-npm-install",
        ActionMatch { program: strs(&["npm"]), subcommand: strs(&["install", "i", "ci"]), ..ActionMatch::default() },
    );
    assert!(hits(&r, "npm install"));
    assert!(hits(&r, "/usr/local/bin/npm ci"));
    assert!(hits(&r, "npm --prefix web i"));
    assert!(!hits(&r, "npm --version"));
    assert!(!hits(&r, "npm -v"));
    assert!(!hits(&r, "npm run build"));
    assert!(!hits(&r, "npm view ci"));
}

#[test]
fn one_finding_per_matching_command() {
    let plan = Plan { version: 1, rules: vec![pnpm_only()], source_hash: String::new(), replaces_personal: false };
    let fs = evaluate_command(&plan, &parse("npm i && sh -c 'npx tsc' ; pnpm test"));
    let observed: Vec<&str> = fs.iter().filter_map(|f| f.observed.as_deref()).collect();
    assert_eq!(observed, ["npm i", "npx tsc"]);
    assert_eq!(fs[0].message, "npm is not allowed");
}

#[test]
fn pipe_propagates_through_script_wrappers() {
    use ratchet_core::freshness;
    use ratchet_core::types::{ChangeSet, FileChange, FileStatus, FreshnessSpec, Operator};

    let cmds = parse("sh -c 'pnpm test' | tail -15");
    assert_eq!(cmds.len(), 3);
    assert_eq!(cmds[0].program, "sh");
    assert_eq!(cmds[1].program, "pnpm");
    assert_eq!(cmds[2].program, "tail");
    assert_eq!(cmds[1].operator_after, Some(Operator::Pipe));
    assert!(cmds[1].piped);

    // Compound script inside sh -c keeps inner operators intact and propagates pipe to the tail command.
    let cmds2 = parse("sh -c 'cd web && pnpm test' | tail -15");
    let cd = cmds2.iter().find(|c| c.program == "cd").unwrap();
    let pnpm = cmds2.iter().find(|c| c.program == "pnpm").unwrap();
    assert_eq!(cd.operator_after, Some(Operator::And));
    assert_eq!(pnpm.operator_after, Some(Operator::Pipe));

    // Command substitution does not receive the outer pipe operator.
    let cmds3 = parse("echo $(pnpm test) | tail -15");
    let sub_pnpm = cmds3.iter().find(|c| c.program == "pnpm").unwrap();
    assert_eq!(sub_pnpm.operator_after, None);

    // End-to-end with freshness::evidence_with_output: cargo output under sh -c '...' | tail -3 is recognized as Tail.
    let cargo_rule = Rule {
        id: "tests-fresh".into(),
        kind: Kind::Freshness,
        level: Level::Enforce,
        from: Provenance { source: "SKILL.md".into(), quote: "q".into(), line: None },
        scope: Scope::default(),
        message: "m".into(),
        fix: None,
        spec: RuleSpec::Freshness(FreshnessSpec {
            changed: vec!["src/**".into()],
            commands: vec!["cargo test".into()],
            ..FreshnessSpec::default()
        }),
        tests: Fixtures::None,
        demote_reason: None,
        max_level: None,
        fail_closed: false,
        on_opaque: ratchet_core::types::OpaquePolicy::Allow,
        locked: false,
    };
    let plan = Plan { version: 1, rules: vec![cargo_rule], source_hash: String::new(), replaces_personal: false };
    let changes = ChangeSet {
        base: "b".into(),
        head: "h".into(),
        files: vec![FileChange {
            path: "src/lib.rs".into(),
            status: FileStatus::Modified,
            old_path: None,
            lines: vec![],
            change_hash: "1".into(),
            pre_session: false,
            binary: false,
        }],
    };
    let summary = "test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s";
    let ev = freshness::evidence_with_output(&plan, &parse("sh -c 'cargo test' | tail -3"), true, &[summary], &changes, 1)
        .expect("evidence");
    assert!(ev.inferred_from_output && ev.proves(false), "{ev:?}");
}

#[test]
fn v013_shell_hardening_end_to_end() {
    use ratchet_core::action::{evaluate_command_reads, evaluate_command_writes};

    let npm = pnpm_only();
    for line in [
        "env - npm install",
        "npm.cmd install",
        "NPM.CMD install",
        r#""C:\Program Files\nodejs\npm.cmd" install"#,
        r"C:\tools\npm.cmd install",
        r#"& "C:\tools\npm.cmd" install"#,
        r#"cmd /c "npm install""#,
        r#"CMD.EXE /C "npm install""#,
        r#"powershell -Command "npm install""#,
        r#"powershell.exe -NoProfile -Command "npm install""#,
        r#"pwsh -c "npm install""#,
        "wsl npm install",
        r#"Invoke-Expression "npm install""#,
    ] {
        assert!(hits(&npm, line), "should match npm rule: {line}");
    }

    let git_push = rule(
        "no-git-push",
        ActionMatch { program: strs(&["git"]), subcommand: strs(&["push"]), ..ActionMatch::default() },
    );
    for line in [
        "git -C repo push origin main",
        "git --no-pager --git-dir=/tmp/g --work-tree=/tmp/w push origin main",
        "git -p --bare --no-replace-objects --literal-pathspecs push origin main",
        "git.exe -C repo push origin main",
    ] {
        assert!(hits(&git_push, line), "should match git push rule: {line}");
    }
    assert!(!hits(&git_push, "git -C repo status"));

    let rm_rf = rule(
        "no-rm-rf",
        ActionMatch { program: strs(&["rm"]), flags: strs(&["-rf"]), ..ActionMatch::default() },
    );
    for line in ["rm -rf /tmp/x", "rm -fr /tmp/x", "rm -r -f /tmp/x", "rm -f -r /tmp/x", "rm --recursive --force /tmp/x"] {
        assert!(hits(&rm_rf, line), "should match rm -rf rule: {line}");
    }
    for line in ["rm -r /tmp/x", "rm -f /tmp/x", "rm --recursive /tmp/x", "rm -- /tmp/x -rf"] {
        assert!(!hits(&rm_rf, line), "should NOT match rm -rf rule: {line}");
    }

    // PowerShell write & read targets end-to-end through pwsh wrapper.
    let write_plan = Plan {
        version: 1,
        rules: vec![rule("no-env-write", ActionMatch { write: strs(&["**/.env*"]), ..ActionMatch::default() })],
        source_hash: String::new(),
        replaces_personal: false,
    };
    let wfs = evaluate_command_writes(&write_plan, &parse(r#"pwsh -c "Set-Content -Path .env -Value 'x'""#), |r| {
        vec![r.to_owned()]
    });
    assert_eq!(wfs.len(), 1);
    assert_eq!(wfs[0].path.as_deref(), Some(".env"));

    // cp /tmp/.env . caught without filesystem stat.
    let cp_fs = evaluate_command_writes(&write_plan, &parse("cp /tmp/.env ."), |r| {
        if r == "." { vec![] } else { vec![r.to_owned()] }
    });
    assert_eq!(cp_fs.len(), 1);
    assert_eq!(cp_fs[0].path.as_deref(), Some(".env"));

    let read_plan = Plan {
        version: 1,
        rules: vec![rule("no-env-read", ActionMatch { read: strs(&["**/.env*"]), ..ActionMatch::default() })],
        source_hash: String::new(),
        replaces_personal: false,
    };
    let rfs = evaluate_command_reads(&read_plan, &parse(r#"pwsh -c "Get-Content -LiteralPath .env""#), |r| {
        vec![r.to_owned()]
    });
    assert_eq!(rfs.len(), 1);
    assert_eq!(rfs[0].path.as_deref(), Some(".env"));
}
