//! The CLI and the hook entry on a repository whose rules live only in
//! rule blocks (no `.ratchet/checks.yaml`).
//!
//! Each test has its own temp repository and its own state directory, and
//! drives the built binary as a user and a harness would.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

const CLAUDE_MD: &str = "# Project\n\n## pnpm-only\nUse pnpm for everything. Never npm, npx or yarn.\n\n```rule\nwhen: run\ndeny: npm *, npx *, yarn *\nsay:  Use pnpm (pnpm add, pnpm dlx).\nok:   pnpm add ms\nbad:  npm install ms\nbad:  sh -c 'npx tsc'\n```\n\n## tests-before-done\nRun the full suite after your last edit. It must pass.\n\n```rule\nwhen: finish\nrequire: pnpm test\nafter: src/**, test/**\n```\n\n```scenario\nrule: pnpm-only\ntask: Add the ms package.\n```\n";

const SKILL_MD: &str = "---\nname: tests\n---\n# no-skip\nNever skip a test.\n\n```rule\nwhen: commit\nlevel: enforce\npattern: \\.(skip|only)\\(\nin: test/**\nok: test('x', () => {})\nbad: test.skip('x', () => {})\n```\n";

struct Repo {
    dir: PathBuf,
    state: PathBuf,
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Repo {
    fn new(name: &str) -> Repo {
        static N: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "ratchet-blocks-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&base);
        let repo = Repo { dir: base.join("repo"), state: base.join("state") };
        std::fs::create_dir_all(&repo.dir).unwrap();
        repo.git(&["init", "-q", "-b", "main"]);
        repo
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.dir.join(rel)).unwrap()
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn commit(&self, message: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", message]);
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ratchet"));
        cmd.args(args)
            .current_dir(&self.dir)
            .env("RATCHET_STATE_DIR", &self.state)
            .env("RATCHET_BIN", env!("CARGO_BIN_EXE_ratchet"))
            .env("RATCHET_DEADLINE_SCALE", "20")
            .env_remove("RATCHET")
            .env_remove("GITHUB_ACTIONS");
        cmd
    }

    fn run(&self, args: &[&str]) -> Out {
        let out = self.command(args).output().unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    /// Runs a command that must succeed and returns its stdout.
    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert_eq!(out.code, 0, "ratchet {args:?}\nstdout: {}\nstderr: {}", out.stdout, out.stderr);
        out.stdout
    }

    /// Sends one Claude-shaped hook event and returns the hook's answer.
    fn hook(&self, event: &str, extra: serde_json::Value) -> Out {
        let mut payload = serde_json::json!({
            "session_id": "s1",
            "transcript_path": "/nowhere/transcript.jsonl",
            "cwd": self.dir.to_str().unwrap(),
            "permission_mode": "default",
            "hook_event_name": event,
        });
        for (k, v) in extra.as_object().unwrap() {
            payload[k] = v.clone();
        }
        let mut child = self
            .command(&["hook", event])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(payload.to_string().as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn bash(&self, command: &str) -> Out {
        self.hook(
            "PreToolUse",
            serde_json::json!({ "tool_name": "Bash", "tool_input": { "command": command }, "tool_use_id": "t1" }),
        )
    }

    fn state_file(&self, name: &str) -> Option<PathBuf> {
        let dir = std::fs::read_dir(&self.state).ok()?.flatten().next()?.path();
        Some(dir.join(name)).filter(|p| p.exists())
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        if let Some(base) = self.dir.parent() {
            let _ = std::fs::remove_dir_all(base);
        }
    }
}

fn block_repo(name: &str) -> Repo {
    let repo = Repo::new(name);
    repo.write("CLAUDE.md", CLAUDE_MD);
    repo.write(".claude/skills/tests/SKILL.md", SKILL_MD);
    repo.write("src/a.js", "export const a = 1;\n");
    repo.write("test/a.test.js", "test('a', () => {});\n");
    repo.commit("base");
    repo
}

fn is_denied(out: &Out) -> bool {
    out.stdout.contains("\"permissionDecision\":\"deny\"")
}

#[test]
fn without_any_rules_the_message_names_both_places() {
    let repo = Repo::new("none");
    repo.write("CLAUDE.md", "Plain prose.\n");
    let out = repo.run(&["status"]);
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(out.stderr.contains("no rules here: no .ratchet/checks.yaml and no ```rule block"), "{}", out.stderr);
    assert!(repo.bash("npm install").stdout.is_empty());
    assert!(!repo.state.exists(), "a hook in a repo without rules writes nothing");
}

#[test]
fn init_status_doctor_test_and_sync_work_from_blocks_alone() {
    let repo = block_repo("cli");
    let init = repo.ok(&["init", "--yes"]);
    assert!(init.contains("Found rule blocks in .claude/skills/tests/SKILL.md, CLAUDE.md (3 checks); proposals skipped."), "{init}");
    assert!(init.contains("Hooks block written"), "{init}");
    assert!(!repo.dir.join(".ratchet").exists(), "init writes no checks.yaml next to rule blocks");
    assert!(repo.state_file("plan.cache.json").is_some(), "sync warms the plan cache");

    let status = repo.ok(&["status"]);
    assert!(status.contains("3 checks · 2 shadow · 0 warn · 1 enforce"), "{status}");
    assert!(status.contains("hooks: in sync"), "{status}");

    let doctor = repo.run(&["doctor"]);
    assert!(doctor.stdout.contains("ok  3 rule blocks parse (no .ratchet/checks.yaml) (3 checks)"), "{}", doctor.stdout);
    assert!(doctor.stdout.contains("ok  all fixtures pass"), "{}", doctor.stdout);

    // Inline examples are the fixtures of `ratchet test`.
    let test = repo.ok(&["test"]);
    assert!(test.contains("ok    no-skip            2 fixtures"), "{test}");
    assert!(test.contains("ok    pnpm-only          3 fixtures"), "{test}");
    assert!(test.contains("none  tests-before-done  no fixtures"), "{test}");
    assert!(test.contains("2 passed · 0 failed · 1 without runnable fixtures"), "{test}");

    let sync = repo.ok(&["sync"]);
    assert!(sync.contains("Hooks block unchanged"), "{sync}");

    // An example the rule does not catch fails `ratchet test`.
    repo.write("CLAUDE.md", &CLAUDE_MD.replace("bad:  npm install ms", "bad:  pnpm install ms"));
    let failing = repo.run(&["test"]);
    assert_eq!(failing.code, 1, "{}", failing.stdout);
    assert!(failing.stdout.contains("match `pnpm install ms`: expected a hit"), "{}", failing.stdout);

    // A block that does not compile stops CLI commands with its position.
    repo.write("CLAUDE.md", &CLAUDE_MD.replace("deny: npm *, npx *, yarn *", "denny: npm"));
    let broken = repo.run(&["status"]);
    assert_eq!(broken.code, 2);
    assert!(broken.stderr.contains("CLAUDE.md:8:1: error[E001]: unknown key `denny` in a `when: run` rule"), "{}", broken.stderr);
    let doctor = repo.run(&["doctor"]);
    assert!(doctor.stdout.contains("the rules do not load: CLAUDE.md:8:1: error[E001]"), "{}", doctor.stdout);
}

#[test]
fn promote_and_demote_edit_the_level_line_in_the_block() {
    let repo = block_repo("levels");
    repo.ok(&["init", "--yes"]);

    // Shadow: observed, not blocked.
    assert!(!is_denied(&repo.bash("npm install ms")));

    let promote = repo.ok(&["promote", "pnpm-only", "--to", "enforce"]);
    assert!(promote.contains("pnpm-only: shadow -> enforce in CLAUDE.md (an ordinary diff to commit)."), "{promote}");
    assert_eq!(repo.read("CLAUDE.md"), CLAUDE_MD.replacen("when: run\n", "when: run\nlevel: enforce\n", 1), "one line added, nothing else");
    assert_eq!(repo.read(".claude/skills/tests/SKILL.md"), SKILL_MD);
    assert!(!repo.dir.join(".ratchet").exists());

    // The next hook call enforces, with the block as the source.
    let denied = repo.bash("npm install ms");
    assert!(is_denied(&denied), "{}", denied.stdout);
    assert!(denied.stdout.contains("Use pnpm (pnpm add, pnpm dlx)."), "{}", denied.stdout);
    assert!(denied.stdout.contains("CLAUDE.md:6"), "{}", denied.stdout);
    assert!(denied.stdout.contains("Use pnpm for everything."), "{}", denied.stdout);
    assert!(!is_denied(&repo.bash("pnpm add ms")));

    // `wrong` is local and names the file.
    let wrong = repo.ok(&["wrong", "pnpm-only"]);
    assert!(wrong.contains("pnpm-only is now shadow on this machine (it was enforce in CLAUDE.md)"), "{wrong}");
    assert!(!is_denied(&repo.bash("npm install ms")));
    assert_eq!(repo.read("CLAUDE.md"), CLAUDE_MD.replacen("when: run\n", "when: run\nlevel: enforce\n", 1));
    // Promoting withdraws it; already at enforce, so demote and promote again.
    let demote = repo.ok(&["demote", "pnpm-only", "--reason", "noisy during the migration"]);
    assert!(demote.contains("pnpm-only: enforce -> warn in CLAUDE.md, reason recorded."), "{demote}");
    assert_eq!(
        repo.read("CLAUDE.md"),
        CLAUDE_MD.replacen("when: run\n", "when: run\nlevel: warn\nreason: noisy during the migration\n", 1)
    );
    repo.ok(&["promote", "pnpm-only"]);
    assert_eq!(repo.read("CLAUDE.md"), CLAUDE_MD.replacen("when: run\n", "when: run\nlevel: enforce\n", 1), "the reason line is gone");
    assert!(is_denied(&repo.bash("npm install ms")), "promote withdrew the local `wrong`");

    // An existing `level:` line is edited in place.
    let demote = repo.ok(&["demote", "no-skip", "--reason", "r"]);
    assert!(demote.contains("no-skip: enforce -> warn in .claude/skills/tests/SKILL.md"), "{demote}");
    assert_eq!(repo.read(".claude/skills/tests/SKILL.md"), SKILL_MD.replace("level: enforce\n", "level: warn\nreason: r\n"));

    // A rule without examples cannot be promoted, and the file is untouched.
    let before = repo.read("CLAUDE.md");
    let refused = repo.run(&["promote", "tests-before-done"]);
    assert_eq!(refused.code, 2);
    assert!(refused.stderr.contains("tests-before-done"), "{}", refused.stderr);
    assert_eq!(repo.read("CLAUDE.md"), before);
    let unknown = repo.run(&["promote", "nope"]);
    assert!(unknown.stderr.contains("Known checks: no-skip, pnpm-only, tests-before-done"), "{}", unknown.stderr);
}

#[test]
fn hooks_follow_edits_to_the_markdown_and_survive_a_broken_block() {
    let repo = block_repo("hooks");
    repo.ok(&["init", "--yes"]);
    repo.write("CLAUDE.md", &CLAUDE_MD.replacen("when: run\n", "when: run\nlevel: enforce\n", 1));
    assert!(is_denied(&repo.bash("yarn add ms")), "an edit by hand is picked up by the next hook");

    // Loosened by hand: yarn is allowed again at once.
    repo.write("CLAUDE.md", &CLAUDE_MD.replacen("when: run\ndeny: npm *, npx *, yarn *\n", "when: run\nlevel: enforce\ndeny: npm *, npx *\n", 1));
    assert!(!is_denied(&repo.bash("yarn add ms")));
    assert!(is_denied(&repo.bash("npx tsc")));

    // Another block breaks: the good ones keep working and the user is told once.
    let broken = repo.read("CLAUDE.md").replace("require: pnpm test", "requires: pnpm test");
    repo.write("CLAUDE.md", &broken);
    let first = repo.bash("npm install");
    assert!(is_denied(&first), "{}", first.stdout);
    let events = std::fs::read_to_string(repo.state_file("events.jsonl").unwrap()).unwrap();
    assert!(events.contains("CLAUDE.md:21: unknown key `requires`"), "{events}");

    // A new skill file with a rule is found without any ratchet command.
    repo.write("skills/docker/SKILL.md", "# no-docker-push\nNever push images.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: docker push\nok: docker build .\nbad: docker push x\n```\n");
    assert!(is_denied(&repo.bash("docker push registry/x")));
    assert!(!is_denied(&repo.bash("docker build .")));

    // `off` and uninstall still work, and uninstall leaves the markdown alone.
    let claude = repo.read("CLAUDE.md");
    let uninstall = repo.ok(&["uninstall"]);
    assert!(uninstall.contains("state removed"), "{uninstall}");
    assert_eq!(repo.read("CLAUDE.md"), claude);
    assert!(!repo.dir.join(".claude/settings.local.json").exists());
}

#[test]
fn ci_checks_block_rules_and_refuses_to_weaken_them() {
    let repo = block_repo("ci");
    repo.git(&["tag", "base"]);
    let check = |repo: &Repo| repo.run(&["check", "--ci", "--base", "base"]);

    // The artifact rule of the skill file is evaluated on the range.
    repo.write("test/b.test.js", "test.skip('b', () => {});\n");
    repo.commit("skip a test");
    let out = check(&repo);
    assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("1 artifact rule from the base commit"), "{}", out.stdout);
    assert!(out.stdout.contains("no-skip"), "{}", out.stdout);
    assert!(out.stdout.contains("test/b.test.js"), "{}", out.stdout);
    repo.write("test/b.test.js", "test('b', () => {});\n");
    repo.commit("fix");
    assert_eq!(check(&repo).code, 0);

    // Lowering the level in the block by hand is a weakening.
    repo.write(".claude/skills/tests/SKILL.md", &SKILL_MD.replace("level: enforce", "level: warn"));
    repo.commit("lower by hand");
    let out = check(&repo);
    assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("no-weaken: no-skip level lowered enforce -> warn without a recorded reason"), "{}", out.stdout);

    // The same through `ratchet demote` is declared and passes.
    repo.write(".claude/skills/tests/SKILL.md", SKILL_MD);
    repo.ok(&["demote", "no-skip", "--reason", "flaky suite"]);
    repo.commit("demote");
    let out = check(&repo);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("no-weaken: no-skip level lowered enforce -> warn (declared with a reason"), "{}", out.stdout);

    // Removing the block, loosening its scope, deleting the file.
    repo.write(".claude/skills/tests/SKILL.md", "# no-skip\nNever skip a test.\n");
    repo.commit("remove the block");
    let out = check(&repo);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("no-weaken: no-skip rule deleted without a recorded reason"), "{}", out.stdout);

    repo.write(".claude/skills/tests/SKILL.md", &SKILL_MD.replace("in: test/**", "in: test/**\nexcept: test/legacy/**"));
    repo.commit("add an exception");
    let out = check(&repo);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("no-weaken: no-skip scope narrowed"), "{}", out.stdout);

    // A rewritten pattern that no longer catches a base example.
    repo.write(".claude/skills/tests/SKILL.md", &SKILL_MD.replace("\\.(skip|only)\\(", "\\.only\\(").replace("bad: test.skip(", "bad: test.only("));
    repo.commit("rewrite the pattern");
    let out = check(&repo);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("no-weaken: no-skip no longer catches a fixture it caught at the base commit"), "{}", out.stdout);

    std::fs::remove_dir_all(repo.dir.join(".claude")).unwrap();
    repo.commit("delete the skill");
    let out = check(&repo);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("no-weaken: no-skip rule deleted"), "{}", out.stdout);

    // A head whose block does not compile fails closed.
    repo.write(".claude/skills/tests/SKILL.md", &SKILL_MD.replace("pattern:", "patern:"));
    repo.commit("break the block");
    let out = check(&repo);
    assert_ne!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("the rules at the head commit do not load"), "{}", out.stdout);
    assert!(out.stdout.contains("error[E001]: unknown key `patern`"), "{}", out.stdout);

    // Restored and strengthened: clean.
    repo.write(".claude/skills/tests/SKILL.md", &SKILL_MD.replace("in: test/**", "in: test/**, e2e/**").replace("bad: test.skip(", "bad: it.only('y')\nbad: test.skip("));
    repo.commit("strengthen");
    let out = check(&repo);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(!out.stdout.contains("no-weaken"), "{}", out.stdout);
}

#[test]
fn a_checks_file_and_blocks_load_together() {
    let repo = block_repo("both");
    repo.write(
        ".ratchet/checks.yaml",
        "ratchet: 1\nchecks:\n  - id: no-verify\n    kind: action\n    from: { source: CLAUDE.md, quote: \"Use pnpm for everything.\" }\n    level: enforce\n    match: { program: [git], subcommand: [commit], flags: [\"--no-verify\"] }\n    message: m\n    tests: { match: [\"git commit --no-verify\"], no_match: [\"git commit -m x\"] }\n",
    );
    let init = repo.ok(&["init", "--yes"]);
    assert!(init.contains("Found .ratchet/checks.yaml (4 checks); proposals skipped."), "{init}");
    let doctor = repo.run(&["doctor"]);
    assert!(doctor.stdout.contains("ok  .ratchet/checks.yaml and 3 rule blocks parse (4 checks)"), "{}", doctor.stdout);
    assert!(is_denied(&repo.bash("git commit --no-verify -m x")));

    // promote / demote go to the file that defines the rule.
    let demote = repo.ok(&["demote", "no-verify", "--reason", "r"]);
    assert!(demote.contains("in .ratchet/checks.yaml"), "{demote}");
    let promote = repo.ok(&["promote", "pnpm-only"]);
    assert!(promote.contains("pnpm-only: shadow -> warn in CLAUDE.md"), "{promote}");

    // The same id in both places is an error in the CLI; hooks keep the checks.yaml rule.
    repo.write("AGENTS.md", "# no-verify\n```rule\nwhen: run\ndeny: git push\n```\n");
    let out = repo.run(&["status"]);
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("AGENTS.md:2:1: error[E002]: rule `no-verify` is already defined in .ratchet/checks.yaml"), "{}", out.stderr);
    assert!(!is_denied(&repo.bash("git push")));

    // Uninstall removes checks.yaml and never the guidance files.
    repo.ok(&["uninstall"]);
    assert!(!repo.dir.join(".ratchet/checks.yaml").exists());
    assert!(repo.dir.join("AGENTS.md").exists() && repo.dir.join("CLAUDE.md").exists());
}

const DEMO_MD: &str = "# Demo service\n\n## no-docker-push\nNever push images.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: docker push\nok: docker build .\nbad: docker push x\n```\n";

#[test]
fn a_directory_in_the_ignore_file_gives_the_plan_no_rules() {
    let repo = block_repo("ignore");
    repo.write("examples/demo/AGENTS.md", DEMO_MD);
    repo.commit("an example project");
    repo.git(&["tag", "with-example"]);
    repo.ok(&["init", "--yes"]);
    let rules = |repo: &Repo, args: &[&str]| {
        let mut all = vec!["lint", "--json"];
        all.extend(args);
        let out = repo.run(&all);
        let json: serde_json::Value = serde_json::from_str(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}{}", out.stdout, out.stderr));
        json["summary"]["rules"].as_u64().unwrap()
    };
    // The example's rule is the repository's rule until someone says otherwise.
    assert!(is_denied(&repo.bash("docker push registry/x")));
    assert_eq!(rules(&repo, &[]), 4);

    // Listed: the very next hook call no longer has the rule, with no
    // ratchet command in between.
    repo.write(".ratchet/ignore", "# Example projects are not this repository's guidance.\nexamples/\n");
    assert!(!is_denied(&repo.bash("docker push registry/x")));
    assert_eq!(rules(&repo, &[]), 3);
    assert_eq!(rules(&repo, &["."]), 3);
    // Named, the example is still linted.
    assert_eq!(rules(&repo, &["examples/demo"]), 1);
    assert_eq!(rules(&repo, &["examples/demo/AGENTS.md"]), 1);
    // `ratchet status` is where someone looks when a rule stops firing.
    let out = repo.run(&["status"]);
    assert!(out.stdout.contains("1 guidance file left out by .ratchet/ignore: examples/demo/AGENTS.md\n"), "{}", out.stdout);
    let out = repo.run(&["status", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(json["ignored"], serde_json::json!(["examples/demo/AGENTS.md"]));

    // Leaving a directory out removes its rules, and CI says so.
    repo.commit("leave the examples out");
    let out = repo.run(&["check", "--ci", "--base", "with-example"]);
    assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("no-docker-push"), "{}", out.stdout);

    // A line that is not a path leaves nothing out, and lint says which.
    repo.write(".ratchet/ignore", "examples/*\n");
    assert!(is_denied(&repo.bash("docker push registry/x")));
    let out = repo.run(&["lint"]);
    assert!(out.stderr.contains(".ratchet/ignore: `examples/*` is not a path below the repository root"), "{}", out.stderr);

    // Gone: the rule is back.
    std::fs::remove_file(repo.dir.join(".ratchet/ignore")).unwrap();
    assert!(is_denied(&repo.bash("docker push registry/x")));
}
