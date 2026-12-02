//! Integration tests for slow-hook latency observability (`EventKind::SlowHook`)
//! surfaced in `ratchet doctor`, `ratchet status`, and `ratchet log`.
#![cfg(unix)]

mod common;

use std::fs;

use common::TestRepo;
use serde_json::{json, Value};

#[test]
fn doctor_and_status_flag_slow_command_check_that_never_timed_out() {
    let repo = TestRepo::new("slow", "slow-cmd");
    repo.write(
        ".ratchet/checks.yaml",
        r#"ratchet: 1
checks:
  - id: slow-lint
    kind: artifact
    from: { source: AGENTS.md, quote: "Run the linter before stopping." }
    level: enforce
    check: { command: "sleep 0.15" }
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
    let doc0_json: Value = doc0.json();
    assert_eq!(doc0_json["slow_hooks"]["count"], 0, "{}", doc0.stdout);
    assert!(doc0_json["slow_hooks"]["max_ms"].is_null(), "{}", doc0.stdout);
    let status0 = repo.run(&["status"]);
    assert_eq!(status0.code, 0, "{}", status0.stderr);
    assert!(!status0.stdout.contains("Slow hooks:"), "{}", status0.stdout);

    // Run SessionStart, modify a tracked file, then fire Stop with RATCHET_SLOW_HOOK_MS=80.
    // The 150 ms command passes cleanly (well below its 5s timeout) yet crosses the 80 ms threshold,
    // leaving plenty of headroom above typical git/Stop overhead on loaded CI runners.
    let start = repo.hook_raw(
        "SessionStart",
        &[],
        &json!({ "session_id": "s-slow-1", "cwd": repo.dir }).to_string(),
        &[("RATCHET_SLOW_HOOK_MS", Some("off"))],
    );
    assert_eq!(start.code, 0, "{}", start.stderr);

    repo.write("src/lib.rs", "pub fn x() -> u32 { 2 }\n");
    let stop = repo.hook_raw(
        "Stop",
        &[],
        &json!({ "session_id": "s-slow-1", "cwd": repo.dir }).to_string(),
        &[("RATCHET_SLOW_HOOK_MS", Some("80"))],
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
    assert!(doc_text.stdout.contains("wn  ") && doc_text.stdout.contains("slow hook"), "{}", doc_text.stdout);
    assert!(doc_text.stdout.contains("slow-lint"), "{}", doc_text.stdout);
    assert!(doc_text.stdout.contains("slow-hook events"), "{}", doc_text.stdout);

    let doc_json_out = repo.run(&["doctor", "--json"]);
    assert_eq!(doc_json_out.code, 0, "{}", doc_json_out.stderr);
    let doc_json: Value = doc_json_out.json();
    assert!(
        doc_json["slow_hooks"]["count"].as_u64().unwrap_or(0) >= 1,
        "{}",
        doc_json_out.stdout
    );
    let max_ms = doc_json["slow_hooks"]["max_ms"].as_u64().expect("max_ms");
    assert!(max_ms >= 80, "expected max_ms >= 80, got {max_ms}");
    let recent = doc_json["slow_hooks"]["recent"].as_array().unwrap();
    let slow_lint: Vec<&Value> = recent
        .iter()
        .filter(|e| e["rule_id"].as_str() == Some("slow-lint"))
        .collect();
    assert_eq!(
        slow_lint.len(),
        1,
        "expected exactly one slow-lint SlowHook event (no double-log): {recent:?}"
    );
    assert_eq!(slow_lint[0]["surface"], "Stop");
    assert!(
        slow_lint[0]["duration_ms"].as_u64().unwrap_or(0) >= 80,
        "expected slow-lint duration_ms >= 80: {slow_lint:?}"
    );

    // `ratchet status` surfaces slow hooks without polluting rule hit counts.
    let status_text = repo.run(&["status"]);
    assert_eq!(status_text.code, 0, "{}", status_text.stderr);
    assert!(
        status_text.stdout.contains("Slow hooks:") && status_text.stdout.contains("slow hook"),
        "{}",
        status_text.stdout
    );

    let status_json_out = repo.run(&["status", "--json"]);
    assert_eq!(status_json_out.code, 0, "{}", status_json_out.stderr);
    let status_json: Value = status_json_out.json();
    assert!(
        status_json["roi"]["slow_hooks"].as_u64().unwrap_or(0) >= 1,
        "{}",
        status_json_out.stdout
    );
    assert!(status_json["roi"]["max_slow_hook_ms"].as_u64().unwrap() >= 80);
    assert_eq!(status_json["roi"]["prevented"], 0, "slow hook must not count as prevented");
    assert_eq!(status_json["rules"][0]["blocked"], 0, "slow hook must not count as rule block");
    assert!(status_json["rules"][0]["last"].is_null(), "slow hook must not overwrite rule last hit");
}

#[test]
fn slow_hook_override_records_general_hook_latency_and_respects_disable() {
    use std::os::unix::fs::PermissionsExt;

    let repo = TestRepo::new("slow", "slow-general");
    repo.write(
        "CLAUDE.md",
        "# Rules\n\n```rule\nid: tests-fresh\nwhen: finish\nlevel: enforce\nafter: src/**/*.rs\nrequire: cargo test\nsay: Run cargo test.\nok: edit src/a.rs -> run cargo test -> stop\nbad: edit src/a.rs -> stop\n```\n",
    );
    repo.write("src/a.rs", "pub fn a() {}\n");
    repo.commit("init");
    assert_eq!(repo.run(&["sync"]).code, 0);

    // Wrap `git` with a deterministic 40 ms pause so the general hook latency
    // path (no `command:` rule) reliably crosses `RATCHET_SLOW_HOOK_MS=10` even
    // on fast machines, and `RATCHET_SLOW_HOOK_MS=0` is genuinely tested against
    // a >40 ms hook.
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let real_git = std::env::split_paths(&orig_path)
        .map(|d| d.join("git"))
        .find(|p| p.is_file())
        .expect("git on PATH");
    let shim_dir = repo.base.join("slow-git-bin");
    fs::create_dir_all(&shim_dir).unwrap();
    let git_shim = shim_dir.join("git");
    fs::write(
        &git_shim,
        format!("#!/bin/sh\nsleep 0.04\nexec '{}' \"$@\"\n", real_git.display()),
    )
    .unwrap();
    fs::set_permissions(&git_shim, fs::Permissions::from_mode(0o755)).unwrap();
    let slow_path = format!("{}:{orig_path}", shim_dir.display());

    // Start a session cleanly.
    let start = repo.hook_raw(
        "SessionStart",
        &[],
        &json!({ "session_id": "s-off", "cwd": repo.dir }).to_string(),
        &[("RATCHET_SLOW_HOOK_MS", Some("off"))],
    );
    assert_eq!(start.code, 0, "{}", start.stderr);

    // With RATCHET_SLOW_HOOK_MS=0, even a >40 ms `Stop` hook must NOT record any slow-hook event.
    let disabled = repo.hook_raw(
        "Stop",
        &[],
        &json!({ "session_id": "s-off", "cwd": repo.dir }).to_string(),
        &[("RATCHET_SLOW_HOOK_MS", Some("0")), ("PATH", Some(&slow_path))],
    );
    assert_eq!(disabled.code, 0, "{}", disabled.stderr);
    let doc_off: Value = repo.run(&["doctor", "--json"]).json();
    assert_eq!(doc_off["slow_hooks"]["count"], 0, "RATCHET_SLOW_HOOK_MS=0 must disable recording");

    // With RATCHET_SLOW_HOOK_MS=10, the >40 ms `Stop` hook reliably records a
    // general `Stop` slow-hook event with `rule_id: null`.
    let slow = repo.hook_raw(
        "Stop",
        &[],
        &json!({ "session_id": "s-slow-stop", "cwd": repo.dir }).to_string(),
        &[("RATCHET_SLOW_HOOK_MS", Some("10")), ("PATH", Some(&slow_path))],
    );
    assert_eq!(slow.code, 0, "{}", slow.stderr);

    let doc_after: Value = repo.run(&["doctor", "--json"]).json();
    assert!(
        doc_after["slow_hooks"]["count"].as_u64().unwrap_or(0) >= 1,
        "expected Stop slow hook to be recorded: {doc_after}"
    );
    let recent = doc_after["slow_hooks"]["recent"].as_array().unwrap();
    assert!(
        recent
            .iter()
            .any(|e| e["surface"] == "Stop" && e["rule_id"].is_null() && e["duration_ms"].as_u64().unwrap_or(0) >= 10),
        "expected general Stop slow-hook event with rule_id=null: {recent:?}"
    );
}
