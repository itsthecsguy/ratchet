//! W112 (a skill's `allowed-tools` for a command a rule denies) and W113
//! (two skills of one name with different text), each next to the shapes
//! that must stay quiet.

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
            "ratchet-v030-skills-{name}-{}-{}",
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

    /// A skill with `name`, extra frontmatter lines and a body.
    fn skill(&self, rel: &str, name: &str, frontmatter: &str, body: &str) {
        self.write(rel, &format!("---\nname: {name}\ndescription: Does one thing when asked to.\n{frontmatter}---\n\n# Skill\n\n{body}\n"));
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

const RULES: &str = "# Project\n\n## Publishing\n\nNever run `npm publish` by hand.\n\n\
    ```rule\nwhen: run\nlevel: enforce\ndeny: npm publish *\nok: npm test\nbad: npm publish --tag next\n```\n\n\
    ## Force pushes\n\nNever force-push.\n\n\
    ```rule\nwhen: run\nlevel: enforce\ndeny: git push --force *\nok: git push origin main\nbad: git push --force origin main\n```\n";

#[test]
fn a_permission_for_a_command_a_rule_denies_is_reported_once_for_the_rule() {
    let dir = Dir::repo("allowed");
    dir.write("AGENTS.md", RULES);
    // On the key's own line, in the forms a harness reads.
    dir.skill(
        ".claude/skills/release/SKILL.md",
        "release",
        "allowed-tools: Read, Bash(npm publish:*), Bash(npm publish --tag next), Bash(git push --force *)\n",
        "Publishes.",
    );
    // As a list under the key.
    dir.skill(".claude/skills/ship/SKILL.md", "ship", "allowed-tools:\n  - Read\n  - Bash(npm publish *)\nlicense: MIT\n", "Ships.");
    let found = dir.found("W112", &[]);
    let messages: Vec<&str> = found.iter().map(|(m, _)| m.as_str()).collect();
    assert_eq!(
        messages,
        [
            ".claude/skills/release/SKILL.md:4:22: `allowed-tools` pre-approves 2 commands that rule `publishing` denies (the first is `Bash(npm publish:*)`)",
            ".claude/skills/release/SKILL.md:4:73: `allowed-tools` pre-approves `Bash(git push --force *)`, which rule `force-pushes` denies",
            ".claude/skills/ship/SKILL.md:6:5: `allowed-tools` pre-approves `Bash(npm publish *)`, which rule `publishing` denies",
        ]
    );
    assert!(found[0].1.contains("the rule at AGENTS.md:7 stops it each time"), "{}", found[0].1);
    // As for W110, the rules are those of the files that are linted: a
    // skill named alone is not read against a rule in `AGENTS.md`.
    assert_eq!(dir.found("W112", &[".claude/skills/ship/SKILL.md"]), []);
    assert_eq!(dir.found("W112", &["AGENTS.md", ".claude/skills/ship/SKILL.md"]).len(), 1);
}

#[test]
fn a_permission_the_rules_allow_or_only_narrow_is_not() {
    let dir = Dir::repo("allowed-quiet");
    dir.write("AGENTS.md", RULES);
    dir.skill(
        ".claude/skills/release/SKILL.md",
        "release",
        // Wider than the rule: it also allows what the rule allows.
        "allowed-tools: Bash(npm:*), Bash(git push:*), Bash(git:*), Bash(*), Bash, \
         Bash(npm test), Bash(npm run build:*), Bash(git push origin main), \
         Read, Edit(src/**), WebFetch(domain:npmjs.com), mcp__npm__publish\n",
        // The body may talk about the entries.
        "The harness would also take `allowed-tools: Bash(npm publish:*)`.\n\n```yaml\nallowed-tools: Bash(npm publish:*)\n```",
    );
    // A key that is not the harness's.
    dir.skill(".claude/skills/other/SKILL.md", "other", "tools-allowed: Bash(npm publish:*)\nmetadata:\n  note: Bash(npm publish:*)\n", "Other.");
    assert_eq!(dir.found("W112", &[]), []);

    // A warning does not stop the command, so the permission holds.
    dir.write(
        "AGENTS.md",
        "# Project\n\n## Publishing\n\nAvoid `npm publish`.\n\n```rule\nwhen: run\nlevel: warn\ndeny: npm publish *\nok: npm test\nbad: npm publish --tag next\n```\n",
    );
    dir.skill(".claude/skills/release/SKILL.md", "release", "allowed-tools: Bash(npm publish:*)\n", "Publishes.");
    assert_eq!(dir.found("W112", &[]), []);
}

#[test]
fn two_skills_of_one_name_with_different_text_are_reported_at_each() {
    let dir = Dir::repo("twice");
    dir.skill(".claude/skills/release/SKILL.md", "release", "", "Tag, then push the tag.");
    dir.skill(".agents/skills/release/SKILL.md", "release", "", "Push, then tag.");
    dir.skill(".cursor/skills/release/SKILL.md", "release", "", "Tag, then push the tag.");
    let found = dir.found("W113", &["."]);
    let messages: Vec<&str> = found.iter().map(|(m, _)| m.as_str()).collect();
    assert_eq!(
        messages,
        [
            ".agents/skills/release/SKILL.md:2:1: skill `release` is also at `.claude/skills/release/SKILL.md` and 1 more, with different text",
            ".claude/skills/release/SKILL.md:2:1: skill `release` is also at `.agents/skills/release/SKILL.md`, with different text",
            ".cursor/skills/release/SKILL.md:2:1: skill `release` is also at `.agents/skills/release/SKILL.md`, with different text",
        ]
    );
    assert!(found[0].1.contains("make one a symbolic link to the other"), "{}", found[0].1);
}

#[test]
fn copies_and_skills_of_other_projects_are_not_duplicates() {
    let dir = Dir::repo("twice-quiet");
    // One skill given to three harnesses.
    for harness in [".claude", ".agents", ".gemini"] {
        dir.skill(&format!("{harness}/skills/release/SKILL.md"), "release", "", "Tag, then push the tag.");
    }
    // Two packages of a monorepo, and two plugins, each with its own.
    dir.skill("packages/api/.claude/skills/test/SKILL.md", "test", "", "Run `make api-test`.");
    dir.skill("packages/web/.claude/skills/test/SKILL.md", "test", "", "Run `make web-test`.");
    dir.skill("plugins/one/skills/setup/SKILL.md", "setup", "", "Sets up one.");
    dir.skill("plugins/two/skills/setup/SKILL.md", "setup", "", "Sets up two.");
    // Templates and fixtures are not in a skills directory.
    dir.skill("templates/a/SKILL.md", "starter", "", "A.");
    dir.skill("templates/b/SKILL.md", "starter", "", "B.");
    assert_eq!(dir.found("W113", &["."]), []);

    #[cfg(unix)]
    {
        // A link is the same text.
        std::fs::create_dir_all(dir.path.join(".cursor/skills")).unwrap();
        std::os::unix::fs::symlink("../../.claude/skills/release", dir.path.join(".cursor/skills/release")).unwrap();
        assert_eq!(dir.found("W113", &["."]), []);
    }
}

/// The number of files `ratchet lint --json <args>` read, and its W109
/// messages.
fn linted(dir: &Dir, args: &[&str]) -> (u64, Vec<String>) {
    let mut all = vec!["lint", "--json", "--all"];
    all.extend(args);
    let out = Command::new(env!("CARGO_BIN_EXE_ratchet"))
        .args(&all)
        .current_dir(&dir.path)
        .env("RATCHET_STATE_DIR", dir.path.join("no-such-state"))
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    (json["summary"]["files"].as_u64().unwrap(), dir.found("W109", args).into_iter().map(|(m, _)| m).collect())
}

#[test]
fn a_directory_is_walked_into_the_skills_of_a_harness_without_a_name() {
    // `.pikiclaw/skills/` is where a harness Ratchet does not know keeps
    // its skills. `ratchet lint` read them, and `ratchet lint .` did not.
    let dir = Dir::repo("hidden-skills");
    dir.write("AGENTS.md", "# Project\n\nBe kind.\n");
    dir.skill(".pikiclaw/skills/add-benchmark/SKILL.md", "Add Benchmark", "", "Adds one.");
    dir.skill(".claude/skills/release/SKILL.md", "release", "", "Tags.");
    // Not skills: a tool's other files, and what a virtual environment holds.
    dir.skill(".pikiclaw/templates/x/SKILL.md", "Template X", "", "A template.");
    dir.skill(".venv/skills/y/SKILL.md", "Packaged Y", "", "A copy.");
    let want = [".pikiclaw/skills/add-benchmark/SKILL.md:2:1: skill name `Add Benchmark` has characters other than lowercase letters, digits and hyphens".to_owned()];
    let (files, names) = linted(&dir, &[]);
    assert_eq!((files, names.as_slice()), (3, want.as_slice()));
    let (files, names) = linted(&dir, &["."]);
    assert_eq!((files, names.as_slice()), (3, want.as_slice()));
    // What `.ratchet/ignore` lists is left out of both.
    dir.write(".ratchet/ignore", ".pikiclaw\n");
    assert_eq!(linted(&dir, &[]).0, 2);
    assert_eq!(linted(&dir, &["."]).0, 2);
}
