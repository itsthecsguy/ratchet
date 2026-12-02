//! Integration tests for slow-hook latency observability (`EventKind::SlowHook`)
//! surfaced in `ratchet doctor`, `ratchet status`, and `ratchet log`.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_ratchet");

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

struct Repo {
    dir: PathBuf,
    state: PathBuf,
    xdg_config: PathBuf,
}

impl Repo {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!(
            "ratchet-slow-{}-{}-{tag}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let dir = base.join("repo");
        let state = base.join("state");
        let xdg_config = base.join("xdg");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(&xdg_config).unwrap();

        let git = |args: &[&str]| {
            let st = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
                .args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        Self { dir, state, xdg_config }
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    fn commit(&self, msg: &str) {
        for args in [&["add", "."][..], &["commit", "-qm", msg][..]] {
            let st = Command::new("git")
                .arg("-C")
                .arg(&self.dir)
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
                .args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        }
    }

    fn run(&self, args: &[&str]) -> Out {
        let out = Command::new(BIN)
            .args(args)
            .current_dir(&self.dir)
            .env("RATCHET_STATE_DIR", &self.state)
            .env("XDG_CONFIG_HOME", &self.xdg_config)
            .env("RATCHET_DEADLINE_SCALE", "20")
            .env_remove("RATCHET_SLOW_HOOK_MS")
            .output()
            .unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn hook(&self, event: &str, payload: &Value, slow_ms_env: Option<&str>) -> Out {
        let mut cmd = Command::new(BIN);
        cmd.args(["hook", event])
            .current_dir(&self.dir)
            .env("RATCHET_STATE_DIR", &self.state)
            .env("XDG_CONFIG_HOME", &self.xdg_config)
            .env("RATCHET_DEADLINE_SCALE", "20")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        match slow_ms_env {
            Some(v) => {
                cmd.env("RATCHET_SLOW_HOOK_MS", v);
            }
            None => {
                cmd.env_remove("RATCHET_SLOW_HOOK_MS");
            }
        }
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }
}

#[cfg(unix)]
#[test]
fn doctor_and_status_flag_slow_command_check_that_never_timed_out() {
    let repo = Repo::new("slow-cmd");
    repo.write(
        ".ratchet/checks.yaml",
        r#"ratchet: 1
checks:
  - id: slow-lint
    kind: artifact
    from: { source: AGENTS.md, quote: "Run the linter before stopping." }
    level: enforce
    check: { command: "sleep 0.08" }
    message: "Linter failed."
    fix: "Fix lint errors."
"#,
    );
    repo.write("AGENTS.md", "Run the linter before stopping.\n");
    repo.write("src/lib.rs", "pub fn x() -> u32 { 1 }\n");
    repo.commit("init");

    let sync = repo.run(&["sync"]);
    assert_eq!(sync.code, 0, "sync failed: {}", sync.stderr);

    // Baseline: zero slow hooks -> doctor has no slow-hook warning, status stays quiet.
    let doc0 = repo.run(&["doctor", "--json"]);
    assert_eq!(doc0.code, 0, "doctor failed:\n{}\n{}", doc0.stdout, doc0.stderr);
    let doc0_json: Value = serde_json::from_str(&doc0.stdout).unwrap();
    assert_eq!(doc0_json["slow_hooks"]["count"], 0, "{}", doc0.stdout);
    assert!(doc0_json["slow_hooks"]["max_ms"].is_null(), "{}", doc0.stdout);
    let status0 = repo.run(&["status"]);
    assert_eq!(status0.code, 0, "{}", status0.stderr);
    assert!(!status0.stdout.contains("Slow hooks:"), "{}", status0.stdout);

    // Run SessionStart, modify a tracked file, then fire Stop with RATCHET_SLOW_HOOK_MS=25.
    // The 80 ms command passes cleanly (well below its 5s timeout) yet crosses the 25 ms threshold.
    let start = repo.hook(
        "SessionStart",
        &json!({ "session_id": "s-slow-1", "cwd": repo.dir }),
        Some("off"),
    );
    assert_eq!(start.code, 0, "{}", start.stderr);

    repo.write("src/lib.rs", "pub fn x() -> u32 { 2 }\n");
    let stop = repo.hook(
        "Stop",
        &json!({ "session_id": "s-slow-1", "cwd": repo.dir }),
        Some("25"),
    );
    assert_eq!(stop.code, 0, "{}", stop.stderr);
    // Passing command must NOT block Stop.
    assert!(
        !stop.stdout.contains("\"decision\":\"block\"") && !stop.stdout.contains("\"decision\": \"block\""),
        "slow passing command must not block Stop: {}",
        stop.stdout
    );

    // `ratchet doctor` warns about the slow hook while staying exit 0.
    let doc_text = repo.run(&["doctor"]);
    assert_eq!(doc_text.code, 0, "doctor should warn, not fail:\n{}\n{}", doc_text.stdout, doc_text.stderr);
    assert!(doc_text.stdout.contains("wn  1 slow hook recorded"), "{}", doc_text.stdout);
    assert!(doc_text.stdout.contains("slow-lint"), "{}", doc_text.stdout);
    assert!(doc_text.stdout.contains("last 1 slow-hook events"), "{}", doc_text.stdout);

    let doc_json_out = repo.run(&["doctor", "--json"]);
    assert_eq!(doc_json_out.code, 0, "{}", doc_json_out.stderr);
    let doc_json: Value = serde_json::from_str(&doc_json_out.stdout).unwrap();
    assert_eq!(doc_json["slow_hooks"]["count"], 1, "{}", doc_json_out.stdout);
    let max_ms = doc_json["slow_hooks"]["max_ms"].as_u64().expect("max_ms");
    assert!(max_ms >= 25, "expected max_ms >= 25, got {max_ms}");
    let recent = doc_json["slow_hooks"]["recent"].as_array().unwrap();
    assert_eq!(recent.len(), 1, "should not double-log Stop + slow command: {recent:?}");
    assert_eq!(recent[0]["surface"], "Stop");
    assert_eq!(recent[0]["rule_id"], "slow-lint");

    // `ratchet status` surfaces slow hooks without polluting rule hit counts.
    let status_text = repo.run(&["status"]);
    assert_eq!(status_text.code, 0, "{}", status_text.stderr);
    assert!(status_text.stdout.contains("Slow hooks: 1 slow hook recorded"), "{}", status_text.stdout);

    let status_json_out = repo.run(&["status", "--json"]);
    assert_eq!(status_json_out.code, 0, "{}", status_json_out.stderr);
    let status_json: Value = serde_json::from_str(&status_json_out.stdout).unwrap();
    assert_eq!(status_json["roi"]["slow_hooks"], 1, "{}", status_json_out.stdout);
    assert!(status_json["roi"]["max_slow_hook_ms"].as_u64().unwrap() >= 25);
    assert_eq!(status_json["roi"]["prevented"], 0, "slow hook must not count as prevented");
    assert_eq!(status_json["rules"][0]["blocked"], 0, "slow hook must not count as rule block");
    assert!(status_json["rules"][0]["last"].is_null(), "slow hook must not overwrite rule last hit");
}

#[cfg(unix)]
#[test]
fn slow_hook_override_records_general_hook_latency_and_respects_disable() {
    let repo = Repo::new("slow-general");
    repo.write(
        "CLAUDE.md",
        "# Rules\n\n```rule\nid: tests-fresh\nwhen: finish\nlevel: enforce\nafter: src/**/*.rs\nrequire: cargo test\nsay: Run cargo test.\nok: edit src/a.rs -> run cargo test -> stop\nbad: edit src/a.rs -> stop\n```\n",
    );
    repo.write("src/a.rs", "pub fn a() {}\n");
    repo.commit("init");
    assert_eq!(repo.run(&["sync"]).code, 0);

    // With RATCHET_SLOW_HOOK_MS=0, even a cold SessionStart (which parses rules and spawns
    // `git rev-parse HEAD`) must NOT record any slow-hook event.
    let disabled = repo.hook(
        "SessionStart",
        &json!({ "session_id": "s-off", "cwd": repo.dir }),
        Some("0"),
    );
    assert_eq!(disabled.code, 0, "{}", disabled.stderr);
    let doc_off: Value = serde_json::from_str(&repo.run(&["doctor", "--json"]).stdout).unwrap();
    assert_eq!(doc_off["slow_hooks"]["count"], 0, "RATCHET_SLOW_HOOK_MS=0 must disable recording");

    // Remove the warm plan cache so SessionStart performs cold rule discovery + `git rev-parse HEAD`,
    // reliably exceeding RATCHET_SLOW_HOOK_MS=1 and recording a general SessionStart slow-hook event.
    if let Some(state_dir) = doc_off["state_dir"].as_str() {
        let _ = fs::remove_file(PathBuf::from(state_dir).join("plan.cache.json"));
    }
    let slow = repo.hook(
        "SessionStart",
        &json!({ "session_id": "s-slow-start", "cwd": repo.dir }),
        Some("1"),
    );
    assert_eq!(slow.code, 0, "{}", slow.stderr);

    let doc_after: Value = serde_json::from_str(&repo.run(&["doctor", "--json"]).stdout).unwrap();
    assert!(
        doc_after["slow_hooks"]["count"].as_u64().unwrap_or(0) >= 1,
        "expected SessionStart slow hook to be recorded: {doc_after}"
    );
    assert_eq!(doc_after["slow_hooks"]["recent"][0]["surface"], "SessionStart");
    assert!(doc_after["slow_hooks"]["recent"][0]["rule_id"].is_null());
}
