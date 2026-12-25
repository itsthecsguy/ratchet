//! W109 (a skill's name), W110 (an instruction the repository's own rules
//! deny) and W111 (a rule that never runs), each next to the shapes that
//! must stay quiet.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

struct Dir {
    path: PathBuf,
}

impl Dir {
    fn repo(name: &str) -> Dir {
        static N: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "ratchet-v020-skills-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let out = Command::new("git").arg("-C").arg(&path).args(["init", "-q", "-b", "main"]).output().unwrap();
        assert!(out.status.success(), "git init: {}", String::from_utf8_lossy(&out.stderr));
        Dir { path }
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.path.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn skill(&self, rel: &str, name: &str) {
        self.write(rel, &format!("---\nname: {name}\ndescription: Does one thing when asked to.\n---\n\n# Skill\n"));
    }

    /// `file:line:col: message` and the hint of every diagnostic with `code`.
    fn found(&self, code: &str, args: &[&str]) -> Vec<(String, String)> {
        let mut all = vec!["lint", "--json", "--all"];
        all.extend(args);
        let out = Command::new(env!("CARGO_BIN_EXE_ratchet"))
            .args(&all)
            .current_dir(&self.path)
            .env("RATCHET_STATE_DIR", self.path.join("no-such-state"))
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let json: serde_json::Value =
            serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("not JSON ({e}): {stdout}{}", String::from_utf8_lossy(&out.stderr)));
        json["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["code"] == code)
            .map(|d| {
                (
                    format!("{}:{}:{}: {}", d["file"].as_str().unwrap(), d["line"], d["col"], d["message"].as_str().unwrap()),
                    d["hint"].as_str().unwrap_or("").to_owned(),
                )
            })
            .collect()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn a_skill_name_is_a_slug_and_its_directory() {
    let dir = Dir::repo("name");
    dir.skill(".claude/skills/pdf-forms/SKILL.md", "pdf-forms");
    dir.skill(".claude/skills/gosec-fix-issue/SKILL.md", "Fix Gosec Bug From Issue");
    dir.skill(".claude/skills/Deploy_Tool/SKILL.md", "\"deploy tool\"");
    dir.skill(".agents/skills/notes/SKILL.md", "note-taker");
    let found = dir.found("W109", &["."]);
    let messages: Vec<&str> = found.iter().map(|(m, _)| m.as_str()).collect();
    assert_eq!(
        messages,
        [
            ".agents/skills/notes/SKILL.md:2:1: skill name `note-taker` is not the name of its directory, `notes`",
            ".claude/skills/Deploy_Tool/SKILL.md:2:1: skill name `deploy tool` has characters other than lowercase letters, digits and hyphens",
            ".claude/skills/gosec-fix-issue/SKILL.md:2:1: skill name `Fix Gosec Bug From Issue` has characters other than lowercase letters, digits and hyphens",
        ]
    );
    assert!(found[0].1.contains("write `name: notes`, or rename the directory"), "{}", found[0].1);
    // The directory is not a name either: the hint makes one.
    assert!(found[1].1.ends_with(": `deploy-tool`"), "{}", found[1].1);
    // The directory is the name to use.
    assert!(found[2].1.ends_with(": `gosec-fix-issue`, the name of its directory"), "{}", found[2].1);
}

#[test]
fn a_skill_no_harness_finds_by_its_directory_keeps_its_name() {
    let dir = Dir::repo("name-quiet");
    // The repository is the skill.
    dir.skill("SKILL.md", "deck-builder");
    // Packaged for an installer that puts it somewhere else.
    dir.skill("src/pkg/claude_skill/SKILL.md", "long-task-callback");
    dir.skill("templates/general/SKILL.md", "abaqus-general");
    assert_eq!(dir.found("W109", &["."]), []);
    // A name that is no name is one wherever the file is.
    dir.skill("templates/general/SKILL.md", "Abaqus General");
    assert_eq!(dir.found("W109", &["."]).len(), 1);
}

const RULE: &str = "```rule\nwhen: run\nlevel: enforce\ndeny: npm publish *\nok: npm test\nbad: npm publish --tag next\n```\n";

#[test]
fn an_instruction_the_rules_deny_is_reported_once_for_the_file() {
    let dir = Dir::repo("blocked");
    dir.write(
        "AGENTS.md",
        &format!(
            "# Project\n\n## Publishing\n\nNever run `npm publish` by hand; the release workflow does it.\n\n{RULE}\n\
             ## Releasing\n\nTo cut a release, run `npm publish --access public` from the package directory.\n\n\
             Then tag it:\n\n```bash\nnpm version patch\nnpm publish --tag latest  # the default tag\ngit push --follow-tags\n```\n"
        ),
    );
    dir.write(
        ".claude/skills/release/SKILL.md",
        "---\nname: release\ndescription: Publishes the package when asked to.\n---\n\n# Release\n\nUse `npm publish --otp 123` to publish.\n",
    );
    let found = dir.found("W110", &[]);
    let messages: Vec<&str> = found.iter().map(|(m, _)| m.as_str()).collect();
    assert_eq!(
        messages,
        [
            ".claude/skills/release/SKILL.md:8:6: `npm publish --otp 123` is denied by rule `publishing`",
            "AGENTS.md:17:24: 2 commands are denied by rule `publishing` (the first is `npm publish --access public`)",
        ]
    );
    assert!(found[0].1.contains("the rule at AGENTS.md:7"), "{}", found[0].1);
}

/// Enough files for them to be read side by side: the rule that is named for
/// a command two of them deny is still the first one, and the order of the
/// files stays.
#[test]
fn many_files_name_the_first_rule_that_denies_the_command() {
    let dir = Dir::repo("blocked-many");
    let rule = |name: &str, on: &str| format!("## {name}\n\n```rule\nwhen: run\nlevel: enforce\n{on}\nok: npm test\nbad: npm publish --tag next\n```\n\n");
    let rules = [rule("Tagged", "pattern: npm publish .*--tag"), rule("Any", "deny: npm publish *")].concat();
    dir.write("AGENTS.md", &format!("# Project\n\n{rules}"));
    let mut want = Vec::new();
    for n in 10..34 {
        let (command, rule) = if n % 2 == 0 { ("npm publish --tag next", "tagged") } else { ("npm publish --otp 1", "any") };
        let path = format!(".claude/skills/s{n}/SKILL.md");
        dir.write(&path, &format!("---\nname: s{n}\ndescription: Publishes part {n} when asked to.\n---\n\n# Release\n\nUse `{command}` to publish.\n"));
        want.push(format!("{path}:8:6: `{command}` is denied by rule `{rule}`"));
    }
    let found: Vec<String> = dir.found("W110", &[]).into_iter().map(|(message, _)| message).collect();
    assert_eq!(found, want);
}

#[test]
fn the_rule_in_prose_is_not_a_conflict_with_the_rule() {
    let dir = Dir::repo("blocked-quiet");
    dir.write(
        "AGENTS.md",
        &format!(
            "# Project\n\n## Publishing\n\n\
             - Never run `npm publish` by hand.\n\
             - Do not use `npm publish --force`.\n\
             - The hook blocks `npm publish --dry-run` as well.\n\
             - The release workflow runs `npm publish` when a tag is pushed.\n\
             - Run `npm publish --tag next` only after a maintainer says so.\n\
             - For example, run `npm publish --tag beta`.\n\
             - Run `npm publish --tag <tag>` with the tag you were given.\n\
             - Run `npm test` before you finish.\n\n{RULE}\n\
             ## What not to do\n\n```bash\nnpm publish --force\n```\n\n\
             ## Output\n\nA publish that is refused prints:\n\n```console\n$ npm test\nnpm publish --tag latest\n```\n\n\
             ## Notes\n\nRun `npm publish` and see what happens.\n"
        ),
    );
    assert_eq!(dir.found("W110", &[]), []);
}

#[test]
fn only_a_rule_that_denies_a_command_outright_can_block_one() {
    let dir = Dir::repo("blocked-levels");
    let told = "## Releasing\n\nTo cut a release, run `npm publish --access public`.\n";
    // A warning does not stop the agent, and a write rule is about files.
    for rule in [
        "```rule\nwhen: run\nlevel: warn\ndeny: npm publish *\nok: npm test\nbad: npm publish --tag next\n```\n",
        "```rule\nwhen: write\nlevel: enforce\ndeny: dist/**\nok: src/a.ts\nbad: dist/a.js\n```\n",
    ] {
        dir.write("AGENTS.md", &format!("# Project\n\n## Rule\n\n{rule}\n{told}"));
        assert_eq!(dir.found("W110", &[]), [], "{rule}");
    }
    dir.write("AGENTS.md", &format!("# Project\n\n## Rule\n\n{RULE}\n{told}"));
    assert_eq!(dir.found("W110", &[]).len(), 1);
}

const CLOCK: &str = "---\nname: clock\ndescription: Conventions for time in domain code. Use when editing services.\n---\n# Time\n\n## Clock\n\nDomain code must never read the system clock.\n";

fn checks(check: &str) -> String {
    format!(
        "ratchet: 1\nchecks:\n  - id: inject-clock\n    kind: artifact\n    from: {{ source: .claude/skills/clock/SKILL.md, quote: \"Domain code must never read the system clock.\" }}\n    level: enforce\n    scope: {{ paths: [\"src/**/*.ts\"] }}\n    check: {check}\n    message: \"{{{{file}}}}:{{{{line}}}} reads the system clock.\"\n    tests:\n      invalid: [\"const t = Date.now();\"]\n      valid: [\"const t = clock.now();\"]\n"
    )
}

#[test]
fn a_rule_with_a_check_this_build_does_not_evaluate_is_reported() {
    let dir = Dir::repo("never-runs");
    dir.write(".claude/skills/clock/SKILL.md", CLOCK);
    dir.write("src/a.ts", "export const a = 1;\n");
    dir.write(".ratchet/checks.yaml", &checks("{ ast: { language: typescript, rule: { pattern: \"Date.now()\" } } }"));
    // The sentence counts as covered by the rule, so without W111 nothing
    // says it is not enforced.
    assert_eq!(dir.found("W102", &[]), []);
    let want = [(
        ".ratchet/checks.yaml:1:1: rule `inject-clock` never runs: this build does not evaluate `ast` checks".to_owned(),
        "the instruction at .claude/skills/clock/SKILL.md:9 is not enforced: write it as a `check: { line: { pattern } }` or `check: { command }` rule, which are evaluated".to_owned(),
    )];
    assert_eq!(dir.found("W111", &[]), want);
    // The same wherever lint is pointed: the baseline and SARIF key on it.
    assert_eq!(dir.found("W111", &[".claude/skills/clock/SKILL.md"]), want);

    // In a rule block, it is reported at the block.
    dir.write(".ratchet/checks.yaml", "ratchet: 1\nchecks: []\n");
    dir.write(
        "AGENTS.md",
        "# Project\n\n## Clock\n\nNever read the system clock in domain code.\n\n```rule\nid: no-clock\nkind: artifact\nlevel: enforce\nscope: { paths: [\"src/**/*.ts\"] }\ncheck: { ast: { language: typescript, rule: { pattern: \"Date.now()\" } } }\nmessage: \"{{file}}:{{line}} reads the system clock.\"\n```\n",
    );
    assert_eq!(
        dir.found("W111", &[]),
        [(
            "AGENTS.md:7:1: rule `no-clock` never runs: this build does not evaluate `ast` checks".to_owned(),
            "write it as a `check: { line: { pattern } }` or `check: { command }` rule, which are evaluated".to_owned(),
        )]
    );
}

#[test]
fn a_rule_with_a_check_that_is_evaluated_is_not() {
    let dir = Dir::repo("runs");
    dir.write(".claude/skills/clock/SKILL.md", CLOCK);
    dir.write("src/a.ts", "export const a = 1;\n");
    for check in ["{ line: { pattern: 'Date\\.now\\(\\)' } }", "{ command: \"grep -rL 'Date.now()' src\" }"] {
        dir.write(".ratchet/checks.yaml", &checks(check));
        assert_eq!(dir.found("W111", &[]), [], "{check}");
    }
}

#[test]
fn rules_in_the_checks_file_are_counted_and_the_file_is_not_guidance() {
    let dir = Dir::repo("checks-file");
    dir.write(".claude/skills/clock/SKILL.md", CLOCK);
    dir.write("src/a.ts", "export const a = 1;\n");
    dir.write(".ratchet/checks.yaml", &checks("{ line: { pattern: 'Date\\.now\\(\\)' } }"));
    let lint = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ratchet"))
            .arg("lint")
            .args(args)
            .current_dir(&dir.path)
            .env("RATCHET_STATE_DIR", dir.path.join("no-such-state"))
            .env("NO_COLOR", "1")
            // A report is the same wherever the tests run.
            .env_remove("GITHUB_ACTIONS")
            .output()
            .unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    // "0 rules" would read as "nothing is enforced here".
    let (code, stdout, _) = lint(&[]);
    assert_eq!(code, Some(0), "{stdout}");
    assert!(stdout.ends_with("1 rule (1 in .ratchet/checks.yaml), 0 examples run, 0 unchecked claims, 0 stale references.\n"), "{stdout}");
    // The count of rule blocks keeps its meaning in the JSON.
    let (_, json, _) = lint(&["--json"]);
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!((&json["summary"]["rules"], &json["summary"]["checks_file_rules"]), (&serde_json::json!(0), &serde_json::json!(1)));
    // Linted as markdown, the file would be a page of prose without a rule.
    let (code, stdout, stderr) = lint(&[".ratchet/checks.yaml"]);
    assert_eq!((code, stdout.as_str()), (Some(2), ""), "{stderr}");
    assert!(stderr.contains(".ratchet/checks.yaml is not a guidance file") && stderr.contains("run `ratchet lint`"), "{stderr}");
    // Without a checks file the summary is what it was.
    std::fs::remove_file(dir.path.join(".ratchet/checks.yaml")).unwrap();
    let (_, stdout, _) = lint(&[]);
    assert!(stdout.ends_with("\n0 rules, 0 examples run, 1 unchecked claim, 0 stale references.\n"), "{stdout}");
    let (_, json, _) = lint(&["--json"]);
    assert!(!json.contains("checks_file_rules"), "{json}");
}

#[test]
fn a_named_rules_directory_is_linted_as_the_rule_files_it_holds() {
    let dir = Dir::repo("named-rules-dir");
    dir.write("src/a.ts", "export const a = 1;\n");
    dir.write(".claude/rules/ruby.md", "---\npaths: [\"lib/**/*.rb\"]\n---\n# Ruby\n\nKeep methods short.\n");
    dir.write(".claude/rules/notes/draft.txt", "not guidance\n");
    dir.write(".cursor/rules/ts.mdc", "---\nglobs: [\"app/**/*.tsx\"]\n---\n# TS\n\nKeep components small.\n");
    let ruby = ".claude/rules/ruby.md:2:8: frontmatter `paths` pattern `lib/**/*.rb` matches 0 files in this repository".to_owned();
    let ts = ".cursor/rules/ts.mdc:2:8: frontmatter `globs` pattern `app/**/*.tsx` matches 0 files in this repository".to_owned();
    let messages = |args: &[&str]| dir.found("W108", args).into_iter().map(|(message, _)| message).collect::<Vec<_>>();
    assert_eq!(messages(&[]), [ruby.as_str(), ts.as_str()]);
    // `ruby.md` is a rule file because of where it is: naming that place
    // used to find "no guidance files".
    assert_eq!(messages(&[".claude/rules"]), [ruby.as_str()]);
    assert_eq!(messages(&[".claude"]), [ruby.as_str()]);
    assert_eq!(messages(&[".cursor/rules"]), [ts.as_str()]);
    assert_eq!(messages(&[".claude/rules/ruby.md"]), [ruby.as_str()]);
}
