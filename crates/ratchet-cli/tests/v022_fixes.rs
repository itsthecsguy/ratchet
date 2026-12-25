//! Fixes of 0.2.2, each driven through the binary the way a user or a
//! harness reaches it. A hook payload always arrives on a pipe.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

struct Dir {
    /// Holds `repo/`, `state/`, `home/` and whatever a test puts beside them.
    base: PathBuf,
    path: PathBuf,
}

impl Dir {
    fn repo(name: &str) -> Dir {
        static N: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "ratchet-v022-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("repo")).unwrap();
        std::fs::create_dir_all(base.join("home")).unwrap();
        let base = base.canonicalize().unwrap();
        let dir = Dir { path: base.join("repo"), base };
        dir.git(&["init", "-q", "-b", "main"]);
        dir
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.path)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn commit(&self, message: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-qm", message]);
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.path.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ratchet"));
        cmd.args(args)
            .current_dir(&self.path)
            .env("RATCHET_STATE_DIR", self.base.join("state"))
            .env("HOME", self.base.join("home"))
            .env("USERPROFILE", self.base.join("home"))
            .env("XDG_CONFIG_HOME", self.base.join("home/.config"))
            .env("NO_COLOR", "1")
            // A debug build on a busy machine.
            .env("RATCHET_DEADLINE_SCALE", "20")
            .env_remove("RATCHET")
            .env_remove("GITHUB_ACTIONS");
        cmd
    }

    fn run(&self, args: &[&str]) -> Ran {
        Ran::of(self.command(args).output().unwrap())
    }

    /// `ratchet hook PreToolUse` for a Bash call, the payload on a pipe.
    fn hook(&self, command: &str) -> Ran {
        let payload = serde_json::json!({
            "session_id": "s1",
            "cwd": self.path.to_str().unwrap(),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": command },
            "tool_use_id": "t1",
        });
        let mut child = self
            .command(&["hook", "PreToolUse"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        let _ = pipe.write_all(payload.to_string().as_bytes());
        drop(pipe);
        Ran::of(child.wait_with_output().unwrap())
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Ran {
    fn of(out: Output) -> Ran {
        Ran {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    /// The deny reason of a hook answer, or `None` when the call is allowed.
    fn denied(&self) -> Option<String> {
        assert_eq!(self.code, Some(0), "{}", self.stderr);
        if self.stdout.trim().is_empty() {
            return None;
        }
        let v: serde_json::Value =
            serde_json::from_str(&self.stdout).unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.stdout));
        let h = &v["hookSpecificOutput"];
        (h["permissionDecision"] == "deny").then(|| h["permissionDecisionReason"].as_str().unwrap_or("").to_owned())
    }
}

/// A guidance file with one enforced `when: run` rule made of `body` lines.
fn run_rule(id: &str, sentence: &str, body: &str) -> String {
    format!("# Rules\n\n## {id}\n\n{sentence}\n\n```rule\nwhen: run\nlevel: enforce\n{body}```\n")
}


const STRICT_NPM: &str = "deny: npm *\non_opaque: deny\nok: pnpm install\nbad: npm install\n";
const LOOSE_NPM: &str = "deny: npm *\nok: pnpm install\nbad: npm install\n";

#[test]
fn a_rule_reads_its_command_behind_more_shells_and_launchers() {
    // No `on_opaque` anywhere: the rule itself has to see the command.
    let dir = Dir::repo("shells");
    dir.write("AGENTS.md", &run_rule("no-npm", "Use pnpm, never npm.", LOOSE_NPM));
    for line in [
        "csh -c 'npm install lodash'",
        "tcsh -c 'npm install lodash'",
        "fish -c 'npm install lodash'",
        "fish --command='npm install lodash'",
        "fish -C 'npm install lodash' -c 'true'",
        "fish -c 'true; and npm install lodash'",
        "nu -c 'npm install lodash'",
        "nu -c '^npm install lodash'",
        "elvish -c 'npm install lodash'",
        "xonsh -c 'npm install lodash'",
        "mksh -c 'npm install lodash'",
        "yash -c 'npm install lodash'",
        "busybox sh -c 'npm install lodash'",
        "busybox hush -c 'npm install lodash'",
        "setpriv --reuid 1000 npm install lodash",
        "setpriv --reuid=1000 --init-groups -- npm install lodash",
        "unshare -r npm install lodash",
        "taskset -c 0 npm install lodash",
        "chrt -b 0 npm install lodash",
        "run0 npm install lodash",
        "run0 -u dev --chdir=/srv npm install lodash",
        "prlimit --nofile=1024 npm install lodash",
        "linux64 npm install lodash",
        "sudo setpriv --nnp csh -c 'npm install lodash'",
        "csh <<'EOF'\nnpm install lodash\nEOF",
    ] {
        let reason = dir.hook(line).denied().unwrap_or_else(|| panic!("{line} was allowed"));
        assert!(reason.contains("no-npm"), "{line}: {reason}");
        // The rule answers itself: nothing here is a guess.
        assert!(!reason.contains("may run"), "{line}: {reason}");
    }
    for line in [
        "csh -c 'pnpm install'",
        "fish -c 'pnpm install'",
        "fish build.fish npm",
        "csh build.csh npm",
        "setpriv --dump",
        "run0 -u dev pnpm install",
        "prlimit --pid 1234 --nofile=1024",
        "fish -c 'echo npm install'",
    ] {
        assert_eq!(dir.hook(line).denied(), None, "{line}");
    }
    // `ratchet try` says what the hook does.
    assert_eq!(dir.run(&["try", "csh -c 'npm install lodash'"]).code, Some(1));
    assert_eq!(dir.run(&["try", "csh -c 'pnpm install'"]).code, Some(0));
}

#[test]
fn a_script_in_another_shells_syntax_is_left_to_on_opaque() {
    // A script the lexer cannot read in full is opaque: allowed and noted
    // by default, stopped where a rule says `on_opaque: deny`.
    let hidden = [
        "nu -c 'if true { npm install }'",
        "xonsh -c '$[npm install]'",
        "elvish -c 'e:npm install'",
    ];
    let loose = Dir::repo("other-syntax-loose");
    loose.write("AGENTS.md", &run_rule("no-npm", "Use pnpm, never npm.", LOOSE_NPM));
    for line in hidden {
        assert_eq!(loose.hook(line).denied(), None, "{line}");
    }
    let strict = Dir::repo("other-syntax-strict");
    strict.write("AGENTS.md", &run_rule("no-npm", "Use pnpm, never npm.", STRICT_NPM));
    for line in hidden.iter().chain(&["fish -c 'ls'", "csh -c 'ls'"]) {
        assert!(strict.hook(line).denied().is_some(), "{line} was allowed");
    }
    // A POSIX shell is read in full, so nothing is opaque about it.
    for line in ["sh -c 'ls'", "mksh -c 'ls'", "bash -lc 'pnpm install'"] {
        assert_eq!(strict.hook(line).denied(), None, "{line}");
    }
}

#[test]
fn a_strict_rule_reads_a_quoted_script_behind_a_program_ratchet_does_not_know() {
    let dir = Dir::repo("behind-unknown-script");
    dir.write("AGENTS.md", &run_rule("no-npm", "Use pnpm, never npm.", STRICT_NPM));
    for line in [
        "xyzsh -c 'npm install'",
        "tmux new 'npm install'",
        "tmux new-session -d 'cd app && npm ci'",
        "ssh build.example 'cd app; npm install'",
        "docker exec web sh -c 'npm install'",
        "kubectl exec pod -- sh -c 'sudo npm install'",
        "mytool --run='npm install'",
        "mytool --run 'cd app && npm install'",
        "watchexec 'npm test'",
        "hyperfine 'pnpm install' 'npm install'",
    ] {
        let reason = dir.hook(line).denied().unwrap_or_else(|| panic!("{line} was allowed"));
        assert!(reason.contains("no-npm"), "{line}: {reason}");
        assert!(reason.contains("may run `npm") && reason.contains("on_opaque: deny"), "{line}: {reason}");
    }
    // Text that is only text, and a script that does not start the program.
    for line in [
        "git commit -m 'npm install is gone'",
        "git commit -m 'npm install'",
        "gh pr create --title 'npm install fails on arm' --body 'run `pnpm install`, not `npm install`'",
        "gh issue comment 12 --body 'npm install works again'",
        "echo 'npm install'",
        "grep -rn 'npm install' docs/",
        "rg 'npm install' docs/",
        "mytool --note 'please run pnpm install'",
        "mytool --note 'we moved from npm to pnpm'",
        "tmux new 'pnpm install'",
        "ssh host 'echo npm install'",
        "ssh host 'which npm'",
        // The words of a command in a script are not read a second time.
        "ssh host 'mytool run npm install'",
        "mytool --registry=npmjs",
        // One word after `=` is a name or a value, as in 0.2.1.
        "mytool --registry=npm install",
    ] {
        assert_eq!(dir.hook(line).denied(), None, "{line}");
    }
    // Text the lexer cannot read in full is read word by word: the command
    // does not hide behind more commands than the lexer lists, or in
    // syntax it only skims.
    let padded = format!("tmux new '{}npm install'", "a b; ".repeat(6000));
    for line in [
        padded.as_str(),
        "tmux new 'case $x in a) npm install;; esac'",
        "tmux new 'f() { npm install; }; f'",
        "mytool --note \"don't run npm install here\"",
    ] {
        let reason = dir.hook(line).denied().unwrap_or_else(|| panic!("{:.60} was allowed", line));
        assert!(reason.contains("no-npm") && reason.contains("may run `npm"), "{reason:.300}");
    }
    assert_eq!(dir.hook(&format!("tmux new '{}pnpm install'", "a b; ".repeat(6000))).denied(), None);
    assert_eq!(dir.hook("mytool --note \"don't run this here\"").denied(), None);

    // `gh` is read as text only where its words are text.
    assert!(dir.hook("gh extension exec foo 'npm install'").denied().is_some());

    // A rule that does not ask is not strict, and `ratchet try` agrees
    // with the hook.
    let loose = Dir::repo("behind-unknown-script-loose");
    loose.write("AGENTS.md", &run_rule("no-npm", "Use pnpm, never npm.", LOOSE_NPM));
    assert_eq!(loose.hook("tmux new 'npm install'").denied(), None);
    assert_eq!(dir.run(&["try", "tmux new 'npm install'"]).code, Some(1));
    assert_eq!(dir.run(&["try", "tmux new 'pnpm install'"]).code, Some(0));
}

/// A rule about the lines of `src/*.txt`, for `.ratchet/checks.yaml`.
const NO_TODO: &str = "ratchet: 1\nchecks:\n  - id: no-todo\n    kind: artifact\n    from: { source: AGENTS.md, quote: \"Never commit TODO markers.\" }\n    level: warn\n    scope: { paths: [\"src/*.txt\"] }\n    check: { line: { pattern: \"TODO\" } }\n    message: \"{{file}}:{{line}} adds a TODO.\"\n    tests: { invalid: [\"TODO fix\"], valid: [\"done\"] }\n";

#[test]
fn audit_says_how_many_commits_it_was_asked_for_and_what_it_left_out() {
    let dir = Dir::repo("audit-counts");
    dir.git(&["commit", "--allow-empty", "-qm", "init"]);
    dir.write(".ratchet/checks.yaml", NO_TODO);
    dir.write("AGENTS.md", "Never commit TODO markers.\n");
    dir.commit("rules");
    for i in 1..=6 {
        dir.write(&format!("src/todo{i}.txt"), &format!("TODO {i}\n"));
        dir.write(&format!("data/big{i}.txt"), &"x".repeat(4000));
        dir.commit(&format!("commit {i}"));
    }
    let ran = dir.run(&["audit", "--commits", "20", "--no-sessions", "--json"]);
    assert_eq!(ran.code, Some(0), "{}{}", ran.stdout, ran.stderr);
    let v: serde_json::Value = serde_json::from_str(&ran.stdout).unwrap_or_else(|e| panic!("{e}: {}", ran.stdout));
    assert_eq!(v["commits_requested"], 20, "{}", ran.stdout);
    // The six commits and the one that added the rules; the root has no parent.
    assert_eq!(v["commits_scanned"], 7, "{}", ran.stdout);
    assert_eq!(v["commits_too_large"], 0, "{}", ran.stdout);
    assert_eq!(v["commits_out_of_time"], false, "{}", ran.stdout);
    assert_eq!(v["total_hits"], 6, "{}", ran.stdout);

    let text = dir.run(&["audit", "--commits", "3", "--no-sessions"]);
    assert_eq!(text.code, Some(0), "{}{}", text.stdout, text.stderr);
    assert!(text.stdout.contains("across 3 commits: 3 historical violations found."), "{}", text.stdout);
    assert!(!text.stdout.contains("Note:"), "{}", text.stdout);
}

/// The files whose lines a rule reads are named to git with `:(top,literal)`.
/// `GIT_LITERAL_PATHSPECS` makes that a part of the name: no patch was found,
/// and each commit was read again by a git of its own.
#[test]
fn audit_starts_no_git_per_commit_with_literal_pathspecs_in_the_environment() {
    let dir = Dir::repo("audit-literal");
    dir.write(".ratchet/checks.yaml", NO_TODO);
    dir.write("AGENTS.md", "Never commit TODO markers.\n");
    dir.commit("rules");
    for i in 1..=6 {
        dir.write("src/a.txt", &format!("TODO {i}\n"));
        dir.write("data/a.txt", &format!("{i}\n"));
        dir.write("data/b.txt", &format!("{i}\n"));
        dir.commit(&format!("commit {i}"));
    }
    let audit = |literal: bool| {
        // On Windows `base` starts with `\\?\`, and git opens no trace there.
        let base = dir.base.to_str().unwrap();
        let trace = PathBuf::from(base.strip_prefix(r"\\?\").unwrap_or(base)).join(format!("trace-{literal}"));
        let mut cmd = dir.command(&["audit", "--no-sessions", "--json"]);
        cmd.env("GIT_TRACE", &trace).env_remove("GIT_LITERAL_PATHSPECS");
        if literal {
            cmd.env("GIT_LITERAL_PATHSPECS", "1");
        }
        let ran = Ran::of(cmd.output().unwrap());
        let v: serde_json::Value = serde_json::from_str(&ran.stdout).unwrap_or_else(|e| panic!("{e}: {}", ran.stdout));
        assert_eq!(v["total_hits"], 6, "{}", ran.stdout);
        let trace = std::fs::read_to_string(trace).unwrap();
        trace.lines().filter(|line| line.contains("git log ")).count()
    };
    // The changed files, and the patches.
    assert_eq!((audit(false), audit(true)), (2, 2));
}

/// The binary under test panics on request only in a debug build.
#[cfg(debug_assertions)]
#[test]
fn an_internal_error_is_reported_without_a_control_character_or_a_workflow_command() {
    let dir = Dir::repo("panic");
    let message = "##[error]forged\n::warning::forged too\n  ::notice::and this\n\u{1b}[2Jgone";
    let panicked = |actions: bool| {
        let mut cmd = dir.command(&["status"]);
        cmd.env("RATCHET_DEBUG_PANIC", message).env_remove("RUST_BACKTRACE");
        if actions {
            cmd.env("GITHUB_ACTIONS", "true");
        }
        Ran::of(cmd.output().unwrap())
    };

    let ran = panicked(false);
    assert_eq!(ran.code, Some(101), "{}", ran.stderr);
    assert!(ran.stdout.is_empty(), "{}", ran.stdout);
    assert!(ran.stderr.starts_with("ratchet: internal error: "), "{}", ran.stderr);
    assert!(ran.stderr.contains("please report this"), "{}", ran.stderr);
    // The escape character is shown, not sent.
    assert!(!ran.stderr.contains('\u{1b}') && ran.stderr.contains("\\u001b[2Jgone"), "{}", ran.stderr);

    let ran = panicked(true);
    assert_eq!(ran.code, Some(101), "{}", ran.stderr);
    assert!(ran.stderr.starts_with("ratchet: internal error: "), "{}", ran.stderr);
    assert!(!ran.stderr.contains("##["), "{}", ran.stderr);
    assert!(ran.stderr.lines().all(|line| !line.trim_start().starts_with("::")), "{}", ran.stderr);
    assert!(ran.stderr.contains("forged too") && !ran.stderr.contains('\u{1b}'), "{}", ran.stderr);

    // The hook path has its own exit discipline and never gets here.
    let mut hook = dir.command(&["hook", "PreToolUse"]);
    hook.env("RATCHET_DEBUG_PANIC", message).stdin(Stdio::null());
    let ran = Ran::of(hook.output().unwrap());
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert!(!ran.stderr.contains("internal error"), "{}", ran.stderr);
}
