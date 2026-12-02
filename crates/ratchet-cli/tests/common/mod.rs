//! Shared integration-test harness for `ratchet-cli` tests.
//!
//! Provides `TestRepo` (isolated git repo + state dir + XDG config dir with
//! automatic `Drop` cleanup), `ScratchDir` (non-git temp dir with `Drop`),
//! `Out`, cross-platform `GIT_CONFIG_GLOBAL` (`NUL` on Windows, `/dev/null` on
//! Unix), and ergonomic `git()`, `run()`, and `hook()` helpers.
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
}

/// Runs `git` in `dir` with an isolated identity and no host user/system config.
pub fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", GIT_NULL_CONFIG)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Temporary directory (without `git init`) removed automatically on `Drop`.
pub struct ScratchDir {
    pub path: PathBuf,
}

impl ScratchDir {
    pub fn new(prefix: &str, tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "ratchet-{prefix}-{}-{}-{tag}",
            std::process::id(),
            next_id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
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

/// Isolated git repository paired with private `state` and `xdg_config` dirs.
/// The entire parent temp directory is removed on `Drop`.
pub struct TestRepo {
    pub base: PathBuf,
    pub dir: PathBuf,
    pub state: PathBuf,
    pub xdg_config: PathBuf,
}

impl TestRepo {
    pub fn new(prefix: &str, tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "ratchet-{prefix}-{}-{}-{tag}",
            std::process::id(),
            next_id()
        ));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("repo");
        let state = base.join("state");
        let xdg_config = base.join("xdg-config");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(&xdg_config).unwrap();
        let repo = Self { base, dir, state, xdg_config };
        repo.git(&["init", "-q", "-b", "main"]);
        repo
    }

    pub fn git(&self, args: &[&str]) {
        git(&self.dir, args);
    }

    pub fn write(&self, rel: &str, text: &str) {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, text).unwrap();
    }

    /// Writes a personal guidance file under `xdg_config/ratchet/<rel>` and
    /// opts it in via `xdg_config/ratchet/user-guidance`.
    pub fn write_user(&self, rel: &str, text: &str) {
        let p = self.xdg_config.join("ratchet").join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, text).unwrap();
        let opt_in = self.xdg_config.join("ratchet").join("user-guidance");
        fs::write(opt_in, format!("{}\n", p.display())).unwrap();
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

    /// Builds a `Command` for `ratchet` in `cwd` with isolated state, config,
    /// and deterministic environment variables.
    pub fn cmd_in(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .current_dir(cwd)
            .env("RATCHET_STATE_DIR", &self.state)
            .env("RATCHET_BIN", BIN)
            .env("RATCHET_DEADLINE_SCALE", "20")
            .env("XDG_CONFIG_HOME", &self.xdg_config)
            .env_remove("RATCHET_CONFIG_DIR")
            .env_remove("RATCHET")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("RATCHET_SLOW_HOOK_MS")
            .env_remove("NO_COLOR")
            .env_remove("FORCE_COLOR")
            .env_remove("CLICOLOR_FORCE");
        cmd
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
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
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
        let mut child = cmd.spawn().unwrap();
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        Out::from_output(child.wait_with_output().unwrap())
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

/// True when a Claude-format PreToolUse response explicitly denies the call.
pub fn is_deny(out: &Out) -> bool {
    if out.stdout.trim().is_empty() {
        return false;
    }
    serde_json::from_str::<Value>(&out.stdout)
        .ok()
        .and_then(|v| {
            v["hookSpecificOutput"]["permissionDecision"]
                .as_str()
                .map(|s| s == "deny")
        })
        .unwrap_or(false)
}
