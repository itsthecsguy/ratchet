//! W109 (a skill's name) and W110 (an instruction the repository's own
//! rules deny), each next to the shapes that must stay quiet.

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
