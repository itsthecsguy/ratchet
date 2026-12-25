//! Shared integration-test harness for `ratchet-cli` tests.
//!
//! Provides `TestRepo` (isolated git repo + state dir + home directory with
//! automatic `Drop` cleanup), `ScratchDir` (non-git temp dir with `Drop`),
//! `Out`, cross-platform `GIT_CONFIG_GLOBAL` (`NUL` on Windows, `/dev/null` on
//! Unix), and ergonomic `git()`, `run()`, and `hook()` helpers.
//!
//! Every `git` a test starts comes from `git_command` and every `ratchet`
//! from `ratchet` or `isolate`: the git configuration, the hooks and the
//! personal rules of the person running the tests must not reach either.
#![allow(dead_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

/// Compiled `ratchet` CLI binary under test.
pub const BIN: &str = env!("CARGO_BIN_EXE_ratchet");

/// Platform-appropriate null git config path so host `~/.gitconfig` never
/// affects integration tests.
pub const GIT_NULL_CONFIG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn next_id() -> u64 {
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Captured exit status and UTF-8 output of a child process.
#[derive(Debug, Clone)]
pub struct Out {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Out {
    pub fn from_output(out: Output) -> Self {
        Self {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    /// Concatenated `stdout` + `stderr` for assertions that inspect either stream.
    pub fn combined(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }

    /// Parses `stdout` as JSON, panicking with full output on failure.
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|e| panic!("invalid JSON stdout ({e}):\nstdout: {}\nstderr: {}", self.stdout, self.stderr))
    }

    /// The `permissionDecision` of a Claude-format PreToolUse answer, if it has one.
    pub fn decision(&self) -> Option<String> {
        let v: Value = serde_json::from_str(&self.stdout).ok()?;
        v["hookSpecificOutput"]["permissionDecision"].as_str().map(str::to_owned)
    }

    /// The reason of a deny, or `None` when the call is allowed.
    pub fn denied(&self) -> Option<String> {
        assert_eq!(self.code, 0, "{}", self.stderr);
        if self.stdout.trim().is_empty() {
            return None;
        }
        let h = &self.json()["hookSpecificOutput"];
        (h["permissionDecision"] == "deny").then(|| h["permissionDecisionReason"].as_str().unwrap_or("").to_owned())
    }
}

/// `git` in `dir` with an isolated identity and no host user/system config.
pub fn git_command(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
        .env("GIT_CONFIG_GLOBAL", GIT_NULL_CONFIG)
        .env("GIT_CONFIG_NOSYSTEM", "1");
    cmd
}

/// Runs `git_command` and returns its `stdout` without the final line break.
pub fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_command(dir).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim_end().to_owned()
}

/// `ratchet` in `cwd`, isolated under `base`.
pub fn ratchet(base: &Path, cwd: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.args(args).current_dir(cwd).env("RATCHET_BIN", BIN);
    isolate(&mut cmd, base);
    cmd
}

/// Puts the state, home and configuration directories of `cmd` under `base`
/// and takes away what changes what `ratchet` reads or prints. None of the
/// directories is made: `ratchet` must not need one.
pub fn isolate<'a>(cmd: &'a mut Command, base: &Path) -> &'a mut Command {
    let home = base.join("home");
    cmd.env("RATCHET_STATE_DIR", base.join("state"))
        // The debug binary on a busy machine misses the hook's deadline.
        .env("RATCHET_DEADLINE_SCALE", "20")
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("GIT_CONFIG_GLOBAL", GIT_NULL_CONFIG)
        .env("GIT_CONFIG_NOSYSTEM", "1");
    for var in [
        "XDG_CONFIG_HOME",
        "CLAUDE_CONFIG_DIR",
        "RATCHET_CONFIG_DIR",
        "RATCHET",
        "RATCHET_SLOW_HOOK_MS",
        "NO_COLOR",
        "FORCE_COLOR",
        "CLICOLOR_FORCE",
        "GITHUB_ACTIONS",
        "GITHUB_BASE_REF",
        "GITHUB_EVENT_BEFORE",
        "CI_COMMIT_BEFORE_SHA",
        "CI_MERGE_REQUEST_DIFF_BASE_SHA",
        "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
        "BUILDKITE_PULL_REQUEST_BASE_BRANCH",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

/// Runs `cmd` with `stdin` on a pipe.
pub fn feed(cmd: &mut Command, stdin: &str) -> Out {
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // A program that answers before it has read everything closes the pipe.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    Out::from_output(child.wait_with_output().unwrap())
}

fn new_temp_dir(prefix: &str, tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("ratchet-{prefix}-{}-{}-{tag}", std::process::id(), next_id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

/// Temporary directory (without `git init`) removed automatically on `Drop`.
pub struct ScratchDir {
    pub path: PathBuf,
}

impl ScratchDir {
    pub fn new(prefix: &str, tag: &str) -> Self {
        Self { path: new_temp_dir(prefix, tag) }
    }

    pub fn write(&self, rel: &str, text: &str) -> PathBuf {
        let p = self.path.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, text).unwrap();
        p
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Isolated git repository paired with a private `home` and the path of its
/// `state` directory, which the first command that keeps state makes.
/// The entire parent temp directory is removed on `Drop`.
pub struct TestRepo {
    pub base: PathBuf,
    pub dir: PathBuf,
    pub state: PathBuf,
    pub home: PathBuf,
}

impl TestRepo {
    pub fn new(prefix: &str, tag: &str) -> Self {
        Self::under(new_temp_dir(prefix, tag))
    }

    /// The same, with every path resolved, as a harness names them: the macOS
    /// temp directory is itself reached through a symlink.
    pub fn resolved(prefix: &str, tag: &str) -> Self {
        Self::under(new_temp_dir(prefix, tag).canonicalize().unwrap())
    }

    fn under(base: PathBuf) -> Self {
        let repo = Self { dir: base.join("repo"), state: base.join("state"), home: base.join("home"), base };
        for dir in [&repo.dir, &repo.home] {
            fs::create_dir_all(dir).unwrap();
        }
        repo.git(&["init", "-q", "-b", "main"]);
        repo
    }

    pub fn git(&self, args: &[&str]) -> String {
        git(&self.dir, args)
    }

    pub fn write(&self, rel: &str, text: &str) {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, text).unwrap();
    }

    /// Writes a personal guidance file under `~/.config/ratchet/<rel>` and
    /// opts it in via `~/.config/ratchet/user-guidance`.
    pub fn write_user(&self, rel: &str, text: &str) {
        let config = self.home.join(".config/ratchet");
        let p = config.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, text).unwrap();
        fs::write(config.join("user-guidance"), format!("{}\n", p.display())).unwrap();
    }

    pub fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.dir.join(rel)).unwrap()
    }

    pub fn commit(&self, msg: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", msg]);
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    pub fn cmd_in(&self, cwd: &Path, args: &[&str]) -> Command {
        ratchet(&self.base, cwd, args)
    }

    pub fn cmd(&self, args: &[&str]) -> Command {
        self.cmd_in(&self.dir, args)
    }

    pub fn run_in(&self, cwd: &Path, args: &[&str]) -> Out {
        Out::from_output(self.cmd_in(cwd, args).output().unwrap())
    }

    pub fn run(&self, args: &[&str]) -> Out {
        self.run_in(&self.dir, args)
    }

    pub fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert_eq!(
            out.code, 0,
            "ratchet {args:?} failed:\nstdout: {}\nstderr: {}",
            out.stdout, out.stderr
        );
        out.stdout
    }

    pub fn run_stdin(&self, args: &[&str], stdin: &str) -> Out {
        feed(&mut self.cmd(args), stdin)
    }

    /// `ratchet lint <args>`.
    pub fn lint(&self, args: &[&str]) -> Out {
        self.run(&[&["lint"], args].concat())
    }

    /// `file:line:col: message` and the hint of every diagnostic with `code`
    /// in `ratchet lint --json --all <args>`.
    pub fn found(&self, code: &str, args: &[&str]) -> Vec<(String, String)> {
        self.lint(&[&["--json", "--all"], args].concat()).json()["diagnostics"]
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

    /// The directory of this repository under `state`.
    pub fn state_subdir(&self) -> PathBuf {
        fs::read_dir(&self.state).unwrap().flatten().next().unwrap().path()
    }

    /// Pipes `stdin` into `ratchet hook <event> [extra_args...]`, applying
    /// optional environment overrides (`Some(v)` sets, `None` removes).
    pub fn hook_raw(
        &self,
        event: &str,
        extra_args: &[&str],
        stdin: &str,
        envs: &[(&str, Option<&str>)],
    ) -> Out {
        let mut args = Vec::with_capacity(2 + extra_args.len());
        args.push("hook");
        args.push(event);
        args.extend_from_slice(extra_args);
        let mut cmd = self.cmd_in(&self.dir, &args);
        for (k, v) in envs {
            match v {
                Some(val) => {
                    cmd.env(k, val);
                }
                None => {
                    cmd.env_remove(k);
                }
            }
        }
        feed(&mut cmd, stdin)
    }

    /// Pipes a JSON payload into `ratchet hook <event> [extra_args...]`.
    pub fn hook(&self, event: &str, extra_args: &[&str], payload: &Value) -> Out {
        self.hook_raw(event, extra_args, &payload.to_string(), &[])
    }

    pub fn pre_bash(&self, cmd: &str, tool_use_id: &str) -> Out {
        self.hook(
            "PreToolUse",
            &[],
            &json!({
                "session_id": "s1",
                "cwd": self.dir,
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_use_id": tool_use_id,
                "tool_input": { "command": cmd }
            }),
        )
    }

    pub fn pre_write(&self, file_path: &Path, tool_use_id: &str) -> Out {
        self.hook(
            "PreToolUse",
            &[],
            &json!({
                "session_id": "s1",
                "cwd": self.dir,
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_use_id": tool_use_id,
                "tool_input": { "file_path": file_path, "content": "x\n" }
            }),
        )
    }

    pub fn pre_read(&self, file_path: &Path, tool_use_id: &str) -> Out {
        self.hook(
            "PreToolUse",
            &[],
            &json!({
                "session_id": "s1",
                "cwd": self.dir,
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_use_id": tool_use_id,
                "tool_input": { "file_path": file_path }
            }),
        )
    }

    pub fn pre_tool(&self, tool_name: &str, tool_input: Value, tool_use_id: &str) -> Out {
        self.hook(
            "PreToolUse",
            &["--pattern", "@tool"],
            &json!({
                "session_id": "s1",
                "cwd": self.dir,
                "hook_event_name": "PreToolUse",
                "tool_name": tool_name,
                "tool_use_id": tool_use_id,
                "tool_input": tool_input
            }),
        )
    }
}

impl Drop for TestRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

/// Writes the program `path` through a child process, so that this one never
/// has it open for writing. A command another test starts at that moment
/// would inherit the open file until its own program runs, and running
/// `path` meanwhile fails with "text file busy".
#[cfg(unix)]
pub fn write_executable(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut sh = Command::new("sh")
        .args(["-c", "cat > \"$0\" && chmod 755 \"$0\""])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    sh.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    assert!(sh.wait().unwrap().success(), "cannot write {}", path.display());
}

/// True when a Claude-format PreToolUse response explicitly denies the call.
pub fn is_deny(out: &Out) -> bool {
    out.decision().as_deref() == Some("deny")
}
