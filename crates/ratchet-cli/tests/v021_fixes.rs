//! Fixes of 0.2.1, each driven through the binary the way a user or a
//! harness reaches it. A hook payload always arrives on a pipe.

use std::io::Write;
use std::path::{Path, PathBuf};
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
            "ratchet-v021-{name}-{}-{}",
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

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.path.join(rel)).unwrap()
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

#[allow(dead_code)]
fn exists(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

#[test]
fn a_pattern_with_a_counted_word_class_lints_and_blocks() {
    let dir = Dir::repo("pattern");
    dir.write(
        "AGENTS.md",
        &run_rule(
            "no-keys",
            "Never paste an API key into a command.",
            "pattern: sk-\\w{24}\nok: curl https://example.com\nbad: curl -H sk-abcdefghijklmnopqrstuvwx https://example.com\n",
        ),
    );
    dir.commit("rules");
    let lint = dir.run(&["lint"]);
    assert_eq!(lint.code, Some(0), "{}{}", lint.stdout, lint.stderr);
    assert!(lint.stdout.contains("1 rule, 2 examples run"), "{}", lint.stdout);

    let reason = dir.hook("curl -H sk-abcdefghijklmnopqrstuvwx https://example.com").denied().expect("the key is blocked");
    assert!(reason.contains("no-keys"), "{reason}");
    assert_eq!(dir.hook("curl https://example.com").denied(), None);
    assert_eq!(dir.hook("curl -H sk-short https://example.com").denied(), None);
    // Text outside ASCII elsewhere on the line does not hide the key.
    assert!(dir.hook("curl -H sk-abcdefghijklmnopqrstuvwx https://example.com # clé").denied().is_some());
}

#[test]
fn a_pattern_too_large_for_the_hook_is_an_error_that_says_so() {
    let dir = Dir::repo("pattern-big");
    dir.write("AGENTS.md", "# Rules\n\n## big\n\nNever.\n\n```rule\nwhen: run\nlevel: shadow\npattern: (\\w{1000}){1000}\n```\n");
    dir.commit("rules");
    let lint = dir.run(&["lint"]);
    assert_eq!(lint.code, Some(1), "{}{}", lint.stdout, lint.stderr);
    assert!(
        lint.stdout.contains("error[E001]: `pattern` does not compile: the compiled pattern is larger than 1024 KiB"),
        "{}",
        lint.stdout
    );
}
