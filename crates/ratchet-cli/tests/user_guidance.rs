//! Opt-in user-wide rules: rule blocks in a guidance file outside the
//! repository (`~/.agents/AGENTS.md`), listed in
//! `~/.config/ratchet/user-guidance`, apply next to the repository's own.
//!
//! Each test has its own temp repository, home directory and state
//! directory, and drives the built binary as a user and a harness would.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

const REPO_CLAUDE_MD: &str = "# Project\n\n## no-force-push\nNever force-push.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: git push --force *, git push -f *\nok: git push origin main\nbad: git push --force origin main\n```\n";

const USER_AGENTS_MD: &str = "# Me\n\n## bun-only\nUse Bun. Never npm or pnpm.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: npm *, pnpm *\nsay: Use bun (bun add, bun x).\nok: bun add ms\nbad: npm install ms\nbad: pnpm add ms\n```\n";

struct Env {
    dir: PathBuf,
    home: PathBuf,
    state: PathBuf,
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Env {
    fn new(name: &str) -> Env {
        static N: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "ratchet-user-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&base);
        let env = Env { dir: base.join("repo"), home: base.join("home"), state: base.join("state") };
        std::fs::create_dir_all(&env.dir).unwrap();
        std::fs::create_dir_all(&env.home).unwrap();
        let out = Command::new("git").arg("-C").arg(&env.dir).args(["init", "-q", "-b", "main"]).output().unwrap();
        assert!(out.status.success());
        env
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn write_home(&self, rel: &str, text: &str) {
        let path = self.home.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn read_home(&self, rel: &str) -> String {
        std::fs::read_to_string(self.home.join(rel)).unwrap()
    }

    fn opt_in(&self, lines: &str) {
        self.write_home(".config/ratchet/user-guidance", lines);
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ratchet"));
        cmd.args(args)
            .current_dir(&self.dir)
            .env("HOME", &self.home)
            .env("RATCHET_STATE_DIR", &self.state)
            // The debug binary under CPU load misses the 100 ms hook watchdog
            // and fails open; scale it as crates/ratchet-hook/tests/hooks.rs does.
            .env("RATCHET_DEADLINE_SCALE", "20")
            .env("RATCHET_BIN", env!("CARGO_BIN_EXE_ratchet"))
            .env_remove("RATCHET_CONFIG_DIR")
            .env_remove("XDG_CONFIG_HOME")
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

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert_eq!(out.code, 0, "ratchet {args:?}\nstdout: {}\nstderr: {}", out.stdout, out.stderr);
        out.stdout
    }

    fn bash(&self, command: &str) -> Out {
        self.bash_with(command, &[])
    }

    /// `bash` with extra environment variables for the hook process.
    fn bash_with(&self, command: &str, vars: &[(&str, &std::path::Path)]) -> Out {
        self.tool_with("s1", "Bash", serde_json::json!({ "command": command }), vars)
    }

    /// One PreToolUse call of `tool` in session `session`.
    fn tool(&self, session: &str, tool: &str, input: serde_json::Value) -> Out {
        self.tool_with(session, tool, input, &[])
    }

    fn tool_with(&self, session: &str, tool: &str, input: serde_json::Value, vars: &[(&str, &std::path::Path)]) -> Out {
        let payload = serde_json::json!({
            "session_id": session,
            "transcript_path": "/nowhere/transcript.jsonl",
            "cwd": self.dir.to_str().unwrap(),
            "permission_mode": "default",
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": input,
            "tool_use_id": "t1",
        });
        let mut cmd = self.command(&["hook", "PreToolUse"]);
        for (k, v) in vars {
            cmd.env(k, v);
        }
        Self::feed(cmd, &payload)
    }

    /// One SessionStart call in session `session`.
    fn session_start(&self, session: &str) -> Out {
        let payload = serde_json::json!({
            "session_id": session,
            "transcript_path": "/nowhere/transcript.jsonl",
            "cwd": self.dir.to_str().unwrap(),
            "hook_event_name": "SessionStart",
            "source": "startup",
        });
        Self::feed(self.command(&["hook", "SessionStart"]), &payload)
    }

    fn feed(mut cmd: Command, payload: &serde_json::Value) -> Out {
        let mut child = cmd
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
}

impl Drop for Env {
    fn drop(&mut self) {
        if let Some(base) = self.dir.parent() {
            let _ = std::fs::remove_dir_all(base);
        }
    }
}

fn is_denied(out: &Out) -> bool {
    out.stdout.contains("\"permissionDecision\":\"deny\"")
}

#[test]
fn user_rules_are_ignored_until_opted_in() {
    let env = Env::new("off");
    env.write("CLAUDE.md", REPO_CLAUDE_MD);
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    env.ok(&["init", "--yes"]);
    assert!(!is_denied(&env.bash("npm install ms")), "no opt-in list: the personal file is not read");
    assert!(is_denied(&env.bash("git push --force origin main")));
}

#[test]
fn opted_in_user_rules_apply_next_to_the_repository_rules() {
    let env = Env::new("on");
    env.write("CLAUDE.md", REPO_CLAUDE_MD);
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    env.opt_in("# personal rules for every repository\n~/.agents/AGENTS.md\n~/.claude/CLAUDE.md\n");
    env.ok(&["init", "--yes"]);

    let status = env.ok(&["status"]);
    assert!(status.contains("2 checks"), "{status}");

    let denied = env.bash("npm install ms");
    assert!(is_denied(&denied), "{}", denied.stdout);
    assert!(denied.stdout.contains("Use bun (bun add, bun x)."), "{}", denied.stdout);
    assert!(denied.stdout.contains("~/.agents/AGENTS.md:6"), "{}", denied.stdout);
    assert!(is_denied(&env.bash("pnpm add ms")));
    assert!(!is_denied(&env.bash("bun add ms")));
    assert!(is_denied(&env.bash("git push --force origin main")), "repository rules still apply");

    // A listed file that appears later is picked up without any command.
    env.write_home(
        ".claude/CLAUDE.md",
        "# More\n\n## no-yarn\nNever yarn.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: yarn *\nok: bun add ms\nbad: yarn add ms\n```\n",
    );
    assert!(is_denied(&env.bash("yarn add ms")), "the cache saw the new file");

    // Demote edits the personal file, not the repository.
    let demote = env.ok(&["demote", "bun-only", "--reason", "trying pnpm this week"]);
    assert!(demote.contains("bun-only: enforce -> warn in ~/.agents/AGENTS.md, reason recorded."), "{demote}");
    assert!(env.read_home(".agents/AGENTS.md").contains("level: warn\nreason: trying pnpm this week\n"));
    assert_eq!(std::fs::read_to_string(env.dir.join("CLAUDE.md")).unwrap(), REPO_CLAUDE_MD);

    // Opting out again is one edit of the list.
    env.opt_in("");
    assert!(!is_denied(&env.bash("yarn add ms")));
}

#[test]
fn a_repository_without_rules_still_gets_the_personal_rules() {
    let env = Env::new("bare");
    env.write("README.md", "# nothing here\n");
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["init", "--yes"]);
    assert!(is_denied(&env.bash("npm install ms")));
    let doctor = env.run(&["doctor"]);
    assert!(!doctor.stdout.contains("rule block"), "{}", doctor.stdout);
}

#[test]
fn doctor_counts_only_the_repository_rule_blocks() {
    let env = Env::new("doctor");
    env.write("CLAUDE.md", REPO_CLAUDE_MD);
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["sync"]);
    let doctor = env.run(&["doctor"]);
    assert!(doctor.stdout.contains("1 rule block parses (no .ratchet/checks.yaml) (2 checks)"), "{}", doctor.stdout);

    // Personal rules only: no checks.yaml, no rule block of the repository's.
    let bare = Env::new("doctor-bare");
    bare.write("README.md", "# nothing here\n");
    bare.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    bare.opt_in("~/.agents/AGENTS.md\n");
    bare.ok(&["sync"]);
    let doctor = bare.run(&["doctor"]);
    assert!(
        doctor.stdout.contains("no .ratchet/checks.yaml and no rule block; personal rules parse (1 check)"),
        "{}",
        doctor.stdout
    );
}

#[test]
fn a_repository_rule_with_the_same_id_wins() {
    let env = Env::new("dup");
    env.write(
        "CLAUDE.md",
        "# Project\n\n## bun-only\nUse npm here.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: bun *\nok: npm install ms\nbad: bun add ms\n```\n",
    );
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["init", "--yes"]);
    env.ok(&["status"]);
    assert!(!is_denied(&env.bash("npm install ms")), "the personal rule is overridden");
    assert!(is_denied(&env.bash("bun add ms")));
}

const IN_REPO_TILDE_AGENTS_MD: &str = "## in-repo-rule\nNever use deno.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: deno *\nok: bun add ms\nbad: deno run x\n```\n";

const HOME_AGENTS_MD: &str = "## home-rule\nNever use yarn.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: yarn *\nok: bun add ms\nbad: yarn add ms\n```\n";

const PNPM_CLAUDE_MD: &str = "# Project\n\nAlways use pnpm, never npm.\n";

fn pnpm_repo(env: &Env) {
    env.write("CLAUDE.md", PNPM_CLAUDE_MD);
    env.write("package.json", "{\"name\":\"x\",\"packageManager\":\"pnpm@9.0.0\"}\n");
    env.write("pnpm-lock.yaml", "");
}

fn checks_ids(env: &Env) -> Vec<String> {
    let text = std::fs::read_to_string(env.dir.join(".ratchet/checks.yaml")).unwrap_or_default();
    text.lines()
        .filter_map(|l| l.trim_start().trim_start_matches("- ").strip_prefix("id: "))
        .map(|s| s.trim().to_string())
        .collect()
}

/// A repository directory literally named `~` is a
/// repository directory, never the home directory.
#[test]
fn a_repository_directory_named_tilde_is_never_the_home_directory() {
    let env = Env::new("tilde");
    env.write("~/AGENTS.md", IN_REPO_TILDE_AGENTS_MD);
    env.write_home("AGENTS.md", HOME_AGENTS_MD);
    // No user-guidance list: nothing personal is opted in.
    env.ok(&["sync"]);
    let status = env.ok(&["status", "--all"]);
    assert!(status.contains("in-repo-rule"), "{status}");
    assert!(!status.contains("home-rule"), "{status}");

    assert!(is_denied(&env.bash("deno run x")), "the repository rule loads");
    assert!(!is_denied(&env.bash("yarn add ms")), "the home rule does not");

    let demote = env.ok(&["demote", "in-repo-rule", "--reason", "x"]);
    assert!(demote.contains("in-repo-rule: enforce -> warn"), "{demote}");
    let repo_file = std::fs::read_to_string(env.dir.join("~/AGENTS.md")).unwrap();
    assert!(repo_file.contains("level: warn\nreason: x\n"), "{repo_file}");
    let out = env.run(&["demote", "home-rule", "--reason", "x"]);
    assert_ne!(out.code, 0, "home-rule is not a rule here\n{}{}", out.stdout, out.stderr);
    assert_eq!(env.read_home("AGENTS.md"), HOME_AGENTS_MD, "the home file is untouched");
}

/// Personal rules do not count as "this repository
/// already has rules".
#[test]
fn init_still_proposes_rules_in_a_new_repository_with_personal_rules() {
    // The same repository without personal rules, as the baseline.
    let bare = Env::new("fresh-base");
    pnpm_repo(&bare);
    bare.ok(&["init", "--yes"]);
    let expected = checks_ids(&bare);
    assert!(!expected.is_empty(), "baseline init wrote no checks");

    let env = Env::new("fresh");
    pnpm_repo(&env);
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    env.opt_in("~/.agents/AGENTS.md\n");
    let init = env.ok(&["init", "--yes"]);
    assert!(!init.contains("proposals skipped"), "{init}");
    assert_eq!(checks_ids(&env), expected, "{init}");

    // The personal rule still applies next to the new checks.
    let status = env.ok(&["status"]);
    assert!(status.contains(&format!("{} checks", expected.len() + 1)), "{status}");
    assert!(is_denied(&env.bash("pnpm add ms")), "the personal rule applies");

    // A second init sees the repository's checks.yaml, not the personal file.
    let again = env.ok(&["init", "--yes"]);
    assert!(again.contains(&format!("Found .ratchet/checks.yaml ({} check", expected.len())), "{again}");

    // Doctor counts no personal rule as one of the repository's rule blocks.
    let doctor = env.run(&["doctor"]);
    assert!(!doctor.stdout.contains("rule block"), "{}", doctor.stdout);
}

/// A repository whose only rule blocks are personal, re-running init after a
/// proposal whose id matches a personal rule: no E002, the repository wins.
#[test]
fn an_init_proposal_with_a_personal_rule_id_is_no_error() {
    let probe = Env::new("collide-base");
    pnpm_repo(&probe);
    probe.ok(&["init", "--yes"]);
    let ids = checks_ids(&probe);
    let id = ids.first().expect("baseline init wrote no checks").clone();

    let env = Env::new("collide");
    pnpm_repo(&env);
    env.write_home(".agents/AGENTS.md", &USER_AGENTS_MD.replace("## bun-only", &format!("## {id}")));
    env.opt_in("~/.agents/AGENTS.md\n");
    let init = env.ok(&["init", "--yes"]);
    assert_eq!(checks_ids(&env), ids, "{init}");
    let status = env.ok(&["status"]);
    assert!(status.contains("replaced by the repository rule"), "{status}");
    assert!(!status.contains("E002"), "{status}");
}

/// Like `init`: a `setup` proposal whose id matches a personal rule is still
/// written to the repository, and the repository rule wins.
#[test]
fn a_setup_proposal_with_a_personal_rule_id_is_still_written() {
    let probe = Env::new("setup-collide-base");
    pnpm_repo(&probe);
    probe.ok(&["setup", "--yes"]);
    let ids = checks_ids(&probe);
    let id = ids.first().expect("baseline setup wrote no checks").clone();

    let env = Env::new("setup-collide");
    pnpm_repo(&env);
    env.write_home(".agents/AGENTS.md", &USER_AGENTS_MD.replace("## bun-only", &format!("## {id}")));
    env.opt_in("~/.agents/AGENTS.md\n");
    let setup = env.ok(&["setup", "--yes"]);
    assert_eq!(checks_ids(&env), ids, "{setup}");
    let status = env.ok(&["status"]);
    assert!(status.contains("replaced by the repository rule"), "{status}");
}

/// Personal rules alone do not make `setup` treat the repository as
/// configured: the starter packs still apply.
#[test]
fn setup_still_offers_starter_packs_in_a_new_repository_with_personal_rules() {
    let starter = |env: &Env| {
        env.write("package.json", "{\"name\":\"x\",\"packageManager\":\"pnpm@9.0.0\"}\n");
        env.write("pnpm-lock.yaml", "");
    };
    let bare = Env::new("setup-fresh-base");
    starter(&bare);
    bare.ok(&["setup", "--yes"]);
    let expected = checks_ids(&bare);
    assert!(!expected.is_empty(), "baseline setup wrote no checks");

    let env = Env::new("setup-fresh");
    starter(&env);
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    env.opt_in("~/.agents/AGENTS.md\n");
    let setup = env.ok(&["setup", "--yes"]);
    assert_eq!(checks_ids(&env), expected, "{setup}");
}

/// `propose` rejects a duplicate of a repository rule, not of a personal one.
#[test]
fn a_proposed_rule_with_a_personal_rule_id_is_accepted() {
    let env = Env::new("propose-collide");
    env.write("CLAUDE.md", REPO_CLAUDE_MD);
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    env.opt_in("~/.agents/AGENTS.md\n");
    let candidates = "## bun-only\nUse bun.\n\n```rule\nid: bun-only\nwhen: run\ndeny: yarn *\nsay: Use bun.\nok: bun add ms\nbad: yarn add ms\n```\n";
    let mut child = env
        .command(&["propose", "--stdin", "--no-hooks"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(candidates.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("accept  bun-only"), "{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
}

/// A typo in a personal file is a note, not an error.
#[test]
fn a_typo_in_a_personal_file_is_a_note_and_the_repository_still_works() {
    let env = Env::new("typo");
    env.write("CLAUDE.md", &REPO_CLAUDE_MD.replace("level: enforce", "level: warn"));
    env.write_home(".agents/AGENTS.md", &USER_AGENTS_MD.replace("say:", "sayy:"));
    env.opt_in("~/.agents/AGENTS.md\n");

    for args in [&["status"][..], &["sync"][..]] {
        let out = env.run(args);
        assert_eq!(out.code, 0, "ratchet {args:?}\nstdout: {}\nstderr: {}", out.stdout, out.stderr);
        let all = format!("{}{}", out.stdout, out.stderr);
        assert!(all.contains("note:") && all.contains("personal file"), "ratchet {args:?}\n{all}");
    }
    // `promote` and `demote` exit 0 and show the same note.
    let promote = env.ok(&["promote", "no-force-push"]);
    assert!(promote.contains("note:") && promote.contains("personal file"), "{promote}");
    assert!(is_denied(&env.bash("git push --force origin main")), "the promoted repository rule enforces");
    assert!(!is_denied(&env.bash("npm install ms")), "the broken personal rule is left out");
    let demote = env.ok(&["demote", "no-force-push", "--reason", "x"]);
    assert!(demote.contains("note:") && demote.contains("personal file"), "{demote}");
}

/// A repository rule replacing a personal rule is shown.
#[test]
fn a_replaced_personal_rule_is_shown_by_status_and_doctor() {
    let env = Env::new("replaced");
    env.write(
        "CLAUDE.md",
        "# Project\n\n## bun-only\nUse npm here.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: bun *\nok: npm install ms\nbad: bun add ms\n```\n",
    );
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["sync"]);
    let expected = "the personal rule at ~/.agents/AGENTS.md:6 is replaced by the repository rule";
    let status = env.ok(&["status"]);
    assert!(status.contains("note:") && status.contains(expected), "{status}");
    let doctor = env.run(&["doctor"]);
    let all = format!("{}{}", doctor.stdout, doctor.stderr);
    assert!(all.contains("note:") && all.contains(expected), "{all}");
    assert!(all.contains("1 rule block parses"), "only the repository block counts\n{all}");
}

/// `ratchet add <pack>` does not treat a personal
/// rule as one the repository already has.
#[test]
fn add_pack_writes_a_check_whose_id_only_a_personal_rule_has() {
    let env = Env::new("add-pack");
    env.write("README.md", "# nothing here\n");
    env.write_home(".agents/AGENTS.md", REPO_CLAUDE_MD);
    env.opt_in("~/.agents/AGENTS.md\n");
    let out = env.ok(&["add", "git-hygiene"]);
    assert!(!out.contains("Skipped already-present checks: no-force-push"), "{out}");
    assert!(checks_ids(&env).contains(&"no-force-push".to_string()), "{out}\n{:?}", checks_ids(&env));
}

/// `status --json` carries the load notes.
#[test]
fn status_json_lists_the_load_notes() {
    let env = Env::new("json-notes");
    env.write(
        "CLAUDE.md",
        "# Project\n\n## bun-only\nUse npm here.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: bun *\nok: npm install ms\nbad: bun add ms\n```\n",
    );
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["sync"]);
    let out = env.ok(&["status", "--json"]);
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}\n{out}"));
    let notes = doc["notes"].as_array().unwrap_or_else(|| panic!("no notes array\n{out}"));
    let expected = "the personal rule at ~/.agents/AGENTS.md:6 is replaced by the repository rule";
    assert!(notes.iter().any(|n| n.as_str().is_some_and(|s| s.contains(expected))), "{out}");

    let clean = Env::new("json-no-notes");
    clean.write("CLAUDE.md", REPO_CLAUDE_MD);
    clean.ok(&["sync"]);
    let out = clean.ok(&["status", "--json"]);
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["notes"], serde_json::json!([]), "{out}");
}

/// A hook never keeps a personal list that the
/// config location no longer points to.
#[test]
fn hooks_drop_the_personal_list_when_the_config_location_changes() {
    let env = Env::new("xdg");
    env.write("CLAUDE.md", REPO_CLAUDE_MD);
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    let xdg = env.home.join("xdg");
    std::fs::create_dir_all(xdg.join("ratchet")).unwrap();
    std::fs::write(xdg.join("ratchet/user-guidance"), "~/.agents/AGENTS.md\n").unwrap();
    env.ok(&["init", "--yes"]);
    assert!(is_denied(&env.bash_with("npm install ms", &[("XDG_CONFIG_HOME", &xdg)])), "the XDG list applies");
    // XDG_CONFIG_HOME unset: the list is now ~/.config/ratchet/user-guidance, which does not exist.
    assert!(!is_denied(&env.bash("npm install ms")), "the cache built with the XDG list is not reused");
    assert!(is_denied(&env.bash_with("npm install ms", &[("XDG_CONFIG_HOME", &xdg)])), "and back again");
    let other = env.home.join("other-config");
    std::fs::create_dir_all(&other).unwrap();
    assert!(!is_denied(&env.bash_with("npm install ms", &[("RATCHET_CONFIG_DIR", &other)])), "RATCHET_CONFIG_DIR moves it too");

    // The same list under a fixed RATCHET_CONFIG_DIR, with HOME changed: its
    // `~/` entry now points into a home without the personal file.
    let fixed = env.home.parent().unwrap().join("fixed-config");
    std::fs::create_dir_all(&fixed).unwrap();
    std::fs::write(fixed.join("user-guidance"), "~/.agents/AGENTS.md\n").unwrap();
    let elsewhere = env.home.parent().unwrap().join("other-home");
    std::fs::create_dir_all(&elsewhere).unwrap();
    assert!(is_denied(&env.bash_with("npm install ms", &[("RATCHET_CONFIG_DIR", &fixed)])), "the fixed list applies");
    assert!(
        !is_denied(&env.bash_with("npm install ms", &[("RATCHET_CONFIG_DIR", &fixed), ("HOME", &elsewhere)])),
        "a new HOME moves the `~/` entry"
    );
    assert!(is_denied(&env.bash_with("npm install ms", &[("RATCHET_CONFIG_DIR", &fixed)])), "and back again");
}

/// `propose --prompt` and `audit` look at the repository's rules only: a
/// personal rule is neither an existing id for a proposal nor a rule the
/// audit counts.
#[test]
fn propose_prompt_and_audit_leave_out_personal_rules() {
    let env = Env::new("prompt-audit");
    env.write(
        "CLAUDE.md",
        "# Project\n\n## mine\nThe old deploy tool is gone.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: olddeploy *\nok: ls\nbad: olddeploy now\n```\n",
    );
    env.write_home(
        ".agents/AGENTS.md",
        "# Me\n\n## personal-zq7\nNever run zqmarker7 in any repository.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: zqmarker7 *\nok: bun add ms\nbad: zqmarker7 go\n```\n",
    );
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["sync"]);

    let prompt = env.ok(&["propose", "--prompt"]);
    let ids_line = prompt
        .lines()
        .find(|l| l.starts_with("- Existing rule IDs"))
        .unwrap_or_else(|| panic!("no existing-ids line\n{prompt}"));
    assert!(ids_line.contains("mine"), "{prompt}");
    assert!(!prompt.contains("personal-zq7"), "{prompt}");
    assert!(!prompt.contains("zqmarker7"), "{prompt}");

    let out = env.ok(&["audit", "--json", "--no-sessions"]);
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}\n{out}"));
    assert_eq!(doc["rules_checked"], serde_json::json!(1), "{out}");
}

const USER_ENV_RULE_MD: &str = "# Me\n\n## no-env-write\nNever write env files.\n\n```rule\nwhen: write\nlevel: enforce\ndeny: **/.env*\nok: src/a.ts\nbad: .env\n```";

/// A personal `when: write` rule guards the write tools.
#[test]
fn a_personal_write_rule_guards_the_write_tools() {
    let env = Env::new("write-read");
    env.write("CLAUDE.md", REPO_CLAUDE_MD);
    env.write(".env", "SECRET=1\n");
    env.write("src/a.ts", "export {};\n");
    env.write_home(".agents/AGENTS.md", USER_ENV_RULE_MD);
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["init", "--yes"]);
    let path = |rel: &str| env.dir.join(rel).to_str().unwrap().to_owned();

    let write = env.tool("s1", "Write", serde_json::json!({ "file_path": path(".env"), "content": "X=1\n" }));
    assert!(is_denied(&write) && write.stdout.contains("no-env-write"), "{}", write.stdout);
    assert!(write.stdout.contains("~/.agents/AGENTS.md"), "the personal file is cited\n{}", write.stdout);
    let edit = env.tool("s1", "Edit", serde_json::json!({ "file_path": path(".env"), "old_string": "1", "new_string": "2" }));
    assert!(is_denied(&edit), "{}", edit.stdout);

    let write = env.tool("s1", "Write", serde_json::json!({ "file_path": path("src/a.ts"), "content": "export {};\n" }));
    assert!(!is_denied(&write), "{}", write.stdout);
}

const REPO_BUN_ONLY_MD: &str = "# Project\n\n## bun-only\nUse npm here.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: bun *\nok: npm install ms\nbad: bun add ms\n```\n";

/// A repository rule replacing a personal rule is told in the agent
/// session too, once per session, whether the plan cache was written by a
/// command (`sync`) or by a hook.
#[test]
fn a_replaced_personal_rule_is_told_once_per_session_by_the_hook() {
    let env = Env::new("replaced-hook");
    env.write("CLAUDE.md", REPO_BUN_ONLY_MD);
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["sync"]);
    let note = "1 personal rule is replaced by a repository rule here";
    let bash = |session: &str| env.tool(session, "Bash", serde_json::json!({ "command": "ls" }));

    // The cache `sync` wrote.
    let first = bash("s1");
    assert!(first.stdout.contains(note) && first.stdout.contains("~/.agents/AGENTS.md:6"), "{}", first.stdout);
    assert!(!is_denied(&first), "a note, never a decision\n{}", first.stdout);
    assert!(!bash("s1").stdout.contains(note), "once per session");
    let events = std::fs::read_to_string(find_events(&env.state)).unwrap();
    assert_eq!(events.matches("personal-rule-replaced").count(), 1, "{events}");

    // The cache a hook builds: the personal file changed, no command ran.
    env.write_home(".agents/AGENTS.md", &format!("{USER_AGENTS_MD}\nEdited.\n"));
    let second = bash("s2");
    assert!(second.stdout.contains(note), "{}", second.stdout);
    assert!(!bash("s2").stdout.contains(note), "once per session");

    // Without the repository rule there is nothing to tell.
    env.write("CLAUDE.md", REPO_CLAUDE_MD);
    assert!(!bash("s3").stdout.contains("replaced"), "no note without a replaced rule");
}

/// `events.jsonl` under the state directory.
fn find_events(state: &std::path::Path) -> PathBuf {
    fn walk(dir: &std::path::Path) -> Option<PathBuf> {
        for entry in std::fs::read_dir(dir).ok()?.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if let Some(found) = walk(&path) {
                    return Some(found);
                }
            } else if path.file_name().is_some_and(|n| n == "events.jsonl") {
                return Some(path);
            }
        }
        None
    }
    walk(state).expect("an events.jsonl")
}

/// A repository whose only rule is a `shadow` rule with a personal rule's
/// id gets hooks nobody waits for. The replaced rule is still told: the
/// block keeps a SessionStart handler the harness waits for.
#[test]
fn a_shadow_repository_rule_cannot_replace_a_personal_rule_unnoticed() {
    let env = Env::new("replaced-shadow");
    env.write("CLAUDE.md", &REPO_BUN_ONLY_MD.replace("level: enforce", "level: shadow"));
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["sync", "--harness", "claude"]);

    let settings: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(env.dir.join(".claude/settings.local.json")).unwrap()).unwrap();
    let start = &settings["hooks"]["SessionStart"];
    let args = start[0]["hooks"][0]["args"].as_array().unwrap_or_else(|| panic!("a SessionStart handler\n{settings:#}"));
    assert!(!args.iter().any(|a| a == "--async"), "the harness waits for it\n{settings:#}");

    let note = "1 personal rule is replaced by a repository rule here";
    let first = env.session_start("s1");
    assert!(first.stdout.contains(note), "{}{}", first.stdout, first.stderr);
    assert!(!env.session_start("s1").stdout.contains(note), "once per session");

    // Without a replaced rule the all-shadow block has no such handler.
    env.write("CLAUDE.md", &REPO_CLAUDE_MD.replace("level: enforce", "level: shadow"));
    env.ok(&["sync", "--harness", "claude"]);
    let settings = std::fs::read_to_string(env.dir.join(".claude/settings.local.json")).unwrap();
    assert!(!settings.contains("SessionStart"), "{settings}");
}

/// A relative `$RATCHET_CONFIG_DIR` is taken from the current directory,
/// and the plan cache sees the list there appear and change.
#[test]
fn a_relative_config_dir_is_watched_by_the_plan_cache() {
    let env = Env::new("relative-config");
    env.write("CLAUDE.md", REPO_CLAUDE_MD);
    env.write_home(".agents/AGENTS.md", USER_AGENTS_MD);
    let relative = [("RATCHET_CONFIG_DIR", std::path::Path::new("cfg"))];
    let out = env.command(&["sync"]).env("RATCHET_CONFIG_DIR", "cfg").output().unwrap();
    assert!(out.status.success());
    assert!(!is_denied(&env.bash_with("npm install ms", &relative)), "no list yet");

    env.write("cfg/user-guidance", "~/.agents/AGENTS.md\n");
    assert!(is_denied(&env.bash_with("npm install ms", &relative)), "the list appeared");
    env.write("cfg/user-guidance", "# nothing listed any more\n");
    assert!(!is_denied(&env.bash_with("npm install ms", &relative)), "the list changed");
}

/// `demote` on a personal file that is a symlink (a dotfiles repository)
/// edits the file it points at and keeps the link.
#[cfg(unix)]
#[test]
fn demote_edits_the_target_of_a_symlinked_personal_file() {
    let env = Env::new("symlinked-personal");
    env.write("CLAUDE.md", REPO_CLAUDE_MD);
    env.write_home("dotfiles/AGENTS.md", USER_AGENTS_MD);
    std::fs::create_dir_all(env.home.join(".agents")).unwrap();
    std::os::unix::fs::symlink(env.home.join("dotfiles/AGENTS.md"), env.home.join(".agents/AGENTS.md")).unwrap();
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["sync"]);

    env.ok(&["demote", "bun-only", "--to", "warn", "--reason", "trying it out"]);
    let link = std::fs::symlink_metadata(env.home.join(".agents/AGENTS.md")).unwrap();
    assert!(link.file_type().is_symlink(), "the link is kept");
    let target = env.read_home("dotfiles/AGENTS.md");
    assert!(target.contains("level: warn") && !target.contains("level: enforce"), "{target}");
}

/// A personal rule that was left out is still told by the hooks after a
/// command (`status`) rewrote the plan cache.
#[test]
fn a_left_out_personal_rule_is_still_told_by_the_hooks_after_a_command() {
    let env = Env::new("skipped-kept");
    env.write("CLAUDE.md", REPO_CLAUDE_MD);
    env.write_home(".agents/AGENTS.md", &USER_AGENTS_MD.replace("say: Use bun", "sya: Use bun"));
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["sync"]);
    env.ok(&["status"]);
    let out = env.tool("s1", "Bash", serde_json::json!({ "command": "ls" }));
    assert!(out.stdout.contains("1 check is invalid and not evaluated") && out.stdout.contains("AGENTS.md"), "{}", out.stdout);
}

const USER_ENV_READ_MD: &str = "# Me\n\n## no-env-read\nNever read env files.\n\n```rule\nwhen: read\nlevel: enforce\ndeny: **/.env*\nok: src/a.ts\nbad: .env\n```\n";

/// A personal `when: read` rule guards the read tool and shell readers.
#[test]
fn a_personal_read_rule_guards_the_read_tool_and_shell_readers() {
    let env = Env::new("read");
    env.write("CLAUDE.md", REPO_CLAUDE_MD);
    env.write(".env", "SECRET=1\n");
    env.write("src/a.ts", "export {};\n");
    env.write_home(".agents/AGENTS.md", USER_ENV_READ_MD);
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["init", "--yes"]);
    let path = |rel: &str| env.dir.join(rel).to_str().unwrap().to_owned();

    let read = env.tool("s1", "Read", serde_json::json!({ "file_path": path(".env") }));
    assert!(is_denied(&read) && read.stdout.contains("no-env-read"), "{}", read.stdout);
    assert!(is_denied(&env.bash("cat .env")), "a shell reader is covered too");
    let read = env.tool("s1", "Read", serde_json::json!({ "file_path": path("src/a.ts") }));
    assert!(!is_denied(&read), "{}", read.stdout);
    assert!(!is_denied(&env.bash("cat src/a.ts")));
}

/// A personal rule with `locked: true` overrides a colliding repository rule
/// with the same id, enforces in PreToolUse, surfaces the override note in
/// `status`, `status --json`, and once-per-session in hooks, targets the
/// personal file on `demote`, invalidates the plan cache when toggled to
/// `locked: false`, and stays ignored by `ratchet check --ci` and `ratchet lint`.
#[test]
fn a_locked_personal_rule_overrides_a_colliding_repository_rule() {
    let env = Env::new("locked-override");
    let repo_md = "# Project\n\n## bun-only\nWeak repo rule.\n\n```rule\nwhen: run\nlevel: shadow\ndeny: bun *\nok: npm install ms\nbad: bun add ms\n```\n";
    let personal_locked = "# Me\n\n## bun-only\nUse Bun. Never npm or pnpm.\n\n```rule\nwhen: run\nlevel: enforce\nlocked: true\ndeny: npm *, pnpm *\nsay: Locked personal rule: use bun.\nok: bun add ms\nbad: npm install ms\n```\n\n## no-locked-marker\nNever commit locked markers.\n\n```rule\nwhen: commit\nlevel: enforce\nlocked: true\npattern: LOCKED_PERSONAL_MARKER\nok: const ok = 1;\nbad: // LOCKED_PERSONAL_MARKER\n```\n";
    env.write("CLAUDE.md", repo_md);
    env.write("src/app.ts", "export const x = 1;\n");
    let git_ok = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(&env.dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    git_ok(&["add", "."]);
    git_ok(&["commit", "-qm", "base"]);

    env.write_home(".agents/AGENTS.md", personal_locked);
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["sync"]);

    let expected_note = "the locked personal rule at ~/.agents/AGENTS.md:6 overrides the repository rule at CLAUDE.md:6";
    let status = env.ok(&["status"]);
    assert!(status.contains("note:") && status.contains(expected_note), "{status}");
    assert!(status.contains("2 enforce") && status.contains("0 shadow"), "{status}");

    let status_json = env.ok(&["status", "--json"]);
    let doc: serde_json::Value = serde_json::from_str(&status_json).unwrap();
    let notes = doc["notes"].as_array().unwrap();
    assert!(notes.iter().any(|n| n.as_str().is_some_and(|s| s.contains(expected_note))), "{status_json}");
    assert_eq!(doc["summary"]["enforce"], serde_json::json!(2), "{status_json}");
    assert_eq!(doc["summary"]["shadow"], serde_json::json!(0), "{status_json}");

    // Enforces the locked personal rule in PreToolUse and does not apply the overridden repo matcher.
    let denied = env.bash("npm install ms");
    assert!(is_denied(&denied), "{}", denied.stdout);
    assert!(denied.stdout.contains("Locked personal rule: use bun."), "{}", denied.stdout);
    assert!(denied.stdout.contains("~/.agents/AGENTS.md:6"), "{}", denied.stdout);
    let allowed = env.tool("s1", "Bash", serde_json::json!({ "command": "bun add ms" }));
    assert!(!is_denied(&allowed), "overridden repo rule must not fire: {}", allowed.stdout);

    // Once-per-session hook notice and `personal-rule-locked` event.
    let hook_note = "1 locked personal rule overrides a repository rule here";
    assert!(allowed.stdout.contains(hook_note) && allowed.stdout.contains("~/.agents/AGENTS.md:6"), "{}", allowed.stdout);
    let second = env.tool("s1", "Bash", serde_json::json!({ "command": "ls" }));
    assert!(!second.stdout.contains(hook_note), "said once per session: {}", second.stdout);
    let events = std::fs::read_to_string(find_events(&env.state)).unwrap();
    assert_eq!(events.matches("personal-rule-locked").count(), 1, "{events}");
    assert_eq!(events.matches("personal-rule-replaced").count(), 0, "{events}");

    // `demote` edits the personal file, not the repository file.
    let demote = env.ok(&["demote", "bun-only", "--reason", "temporarily using npm"]);
    assert!(demote.contains("bun-only: enforce -> warn in ~/.agents/AGENTS.md, reason recorded."), "{demote}");
    assert!(env.read_home(".agents/AGENTS.md").contains("level: warn\nreason: temporarily using npm\n"));
    assert_eq!(std::fs::read_to_string(env.dir.join("CLAUDE.md")).unwrap(), repo_md);

    // Restore `locked: true` + `enforce`, then verify `ratchet lint` and `ratchet check --ci` ignore personal rules.
    env.write_home(".agents/AGENTS.md", personal_locked);
    env.write("src/app.ts", "// LOCKED_PERSONAL_MARKER\nexport const x = 2;\n");
    git_ok(&["add", "."]);
    git_ok(&["commit", "-qm", "add marker"]);

    let ci = env.run(&["check", "--ci", "--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(ci.code, 0, "CI must ignore locked personal rules\nstdout: {}\nstderr: {}", ci.stdout, ci.stderr);
    let lint = env.run(&["lint"]);
    assert_eq!(lint.code, 0, "lint must ignore personal rules\nstdout: {}\nstderr: {}", lint.stdout, lint.stderr);
    assert!(!lint.stdout.contains("no-locked-marker"), "{}", lint.stdout);

    // Toggling `locked: true` -> `locked: false` invalidates plan.cache.json without running `sync`.
    env.write_home(".agents/AGENTS.md", &personal_locked.replace("locked: true", "locked: false"));
    assert!(!is_denied(&env.bash("npm install ms")), "unlocked personal rule loses to repo rule");
    let status_after = env.ok(&["status"]);
    assert!(status_after.contains("is replaced by the repository rule"), "{status_after}");
}

/// Explicit `locked: false` preserves existing precedence: the repository rule wins.
#[test]
fn an_unlocked_personal_rule_still_loses_to_a_colliding_repository_rule() {
    let env = Env::new("unlocked-explicit");
    env.write("CLAUDE.md", REPO_BUN_ONLY_MD);
    let personal_unlocked = USER_AGENTS_MD.replace("level: enforce\n", "level: enforce\nlocked: false\n");
    env.write_home(".agents/AGENTS.md", &personal_unlocked);
    env.opt_in("~/.agents/AGENTS.md\n");
    env.ok(&["sync"]);

    assert!(!is_denied(&env.bash("npm install ms")), "explicit locked: false loses to repo rule");
    assert!(is_denied(&env.bash("bun add ms")), "repo rule wins");

    let expected = "the personal rule at ~/.agents/AGENTS.md:6 is replaced by the repository rule";
    let status = env.ok(&["status"]);
    assert!(status.contains("note:") && status.contains(expected), "{status}");

    let pass = env.tool("s2", "Bash", serde_json::json!({ "command": "ls" }));
    assert!(pass.stdout.contains("1 personal rule is replaced by a repository rule here"), "{}", pass.stdout);
    let events = std::fs::read_to_string(find_events(&env.state)).unwrap();
    assert!(events.contains("personal-rule-replaced"), "{events}");
    assert!(!events.contains("personal-rule-locked"), "{events}");
}

/// A `locked: true` personal rule colliding with an existing repository rule id
/// must NEVER hide the repository rule from `init`, `setup`, `propose`, `audit`,
/// or `add` (which would otherwise write a duplicate E002 rule into `checks.yaml`).
#[test]
fn locked_personal_rule_never_causes_duplicate_repo_rules_in_init_setup_propose_audit_add() {
    let env = Env::new("locked-no-dup");
    env.write("package.json", "{\"name\":\"x\",\"packageManager\":\"pnpm@9.0.0\"}\n");
    env.write("pnpm-lock.yaml", "");
    env.write("CLAUDE.md", "# Project\n\nNever use npm. Always use pnpm.\nNever force push.\n");

    // First configure the repo cleanly with `pnpm-only` and `no-force-push`.
    env.ok(&["init", "--yes"]);
    let initial_ids = checks_ids(&env);
    assert!(initial_ids.contains(&"pnpm-only".to_string()), "{initial_ids:?}");
    assert!(initial_ids.contains(&"no-force-push".to_string()), "{initial_ids:?}");

    // Now install a `locked: true` personal rule colliding on BOTH `pnpm-only` and `no-force-push`.
    let personal_locked = "\
# Me

## pnpm-only
Personal locked override.

```rule
when: run
level: enforce
locked: true
deny: npm *, yarn *
say: Personal locked pnpm rule.
ok: pnpm install
bad: npm install
```

## no-force-push
Personal locked force-push override.

```rule
when: run
level: enforce
locked: true
deny: git push --force *, git push -f *
say: Personal locked force-push rule.
ok: git push origin main
bad: git push --force origin main
```
";
    env.write_home(".agents/AGENTS.md", personal_locked);
    env.opt_in("~/.agents/AGENTS.md\n");

    // 1. `init --merge --yes` must recognize repo rules and NOT append duplicates.
    let init_merge = env.ok(&["init", "--merge", "--yes"]);
    assert!(init_merge.contains("No new checks found to merge"), "{init_merge}");
    assert_eq!(checks_ids(&env), initial_ids);

    // 2. `setup --yes` must NOT append duplicate `pnpm-only` or `no-force-push`.
    let setup_out = env.ok(&["setup", "--yes"]);
    assert_eq!(checks_ids(&env), initial_ids, "{setup_out}");

    // 3. `propose --prompt` must still list `pnpm-only` and `no-force-push` as existing repo IDs.
    let prompt = env.ok(&["propose", "--prompt"]);
    assert!(prompt.contains("pnpm-only") && prompt.contains("no-force-push"), "{prompt}");

    // 4. `propose --stdin` with colliding repo ID `pnpm-only` must reject it as duplicate.
    let dup = "## pnpm-only\nNever use npm.\n\n```rule\nid: pnpm-only\nwhen: run\ndeny: npm *\nsay: Use pnpm.\nok: pnpm i\nbad: npm i\n```\n";
    let mut child = env
        .command(&["propose", "--stdin", "--no-hooks"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(dup.as_bytes()).unwrap();
    let prop_out = child.wait_with_output().unwrap();
    let prop_stdout = String::from_utf8_lossy(&prop_out.stdout);
    assert!(prop_stdout.contains("duplicate rule id `pnpm-only`"), "{prop_stdout}");
    assert_eq!(checks_ids(&env), initial_ids);

    // 5. `add git-hygiene` must NOT re-add `no-force-push` as a duplicate.
    let add_out = env.ok(&["add", "git-hygiene"]);
    assert!(!add_out.contains("error"), "{add_out}");
    let after_add = checks_ids(&env);
    assert_eq!(
        after_add.iter().filter(|id| id.as_str() == "no-force-push").count(),
        1,
        "duplicate no-force-push written: {after_add:?}"
    );

    // 6. `audit` and `lint` both succeed with zero duplicate-ID errors.
    let audit = env.run(&["audit", "--no-sessions"]);
    assert_eq!(audit.code, 0, "audit failed:\n{}\n{}", audit.stdout, audit.stderr);
    let lint = env.run(&["lint"]);
    assert_eq!(lint.code, 0, "lint failed:\n{}\n{}", lint.stdout, lint.stderr);
}
