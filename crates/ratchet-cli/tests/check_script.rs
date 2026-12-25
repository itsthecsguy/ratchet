//! `scripts/check.sh`, against a fake `cargo`: its exit status is that of the
//! checks, a failed step does not stop the ones after it, and nothing is
//! tried on a binary the build did not make.
#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use common::{Out, ScratchDir};

fn executable(dir: &ScratchDir, rel: &str, text: &str) {
    let path = dir.write(rel, text);
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// A checkout with the script, an end-to-end suite of one line, and a `cargo`
/// that notes each call in `calls` and fails where `$FAKE_FAIL` is in it. As
/// with a `[build] target-dir` in a Cargo configuration, it builds in
/// `configured` unless `CARGO_TARGET_DIR` says otherwise.
fn checkout(tag: &str) -> ScratchDir {
    let dir = ScratchDir::new("check-script", tag);
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/check.sh");
    dir.write("scripts/check.sh", &fs::read_to_string(script).unwrap());
    dir.write("scripts/e2e.sh", "\"$1\" e2e && echo 'e2e: 7 passed, 0 failed'\n");
    dir.write("Cargo.toml", "rust-version = \"1.85\"\n");
    executable(
        &dir,
        "bin/cargo",
        r#"#!/bin/sh
line="$* CI=${CI-} RUSTFLAGS=${RUSTFLAGS-}"
echo "$line" >> calls
case "$1" in
  test) printf 'test result: ok. 3 passed; 0 failed; 1 ignored\ntest result: ok. 4 passed; 0 failed; 0 ignored\n' ;;
esac
case "$line" in *"${FAKE_FAIL:-no such call}"*) echo "error: made to fail"; exit 101 ;; esac
case "$1" in
  build) out="${CARGO_TARGET_DIR:-configured}/${CARGO_BUILD_TARGET:+$CARGO_BUILD_TARGET/}release"
    mkdir -p "$out"; printf '#!/bin/sh\necho "ratchet $*" >> calls\n' > "$out/ratchet"; chmod +x "$out/ratchet" ;;
esac
"#,
    );
    executable(&dir, "bin/rustup", "#!/bin/sh\necho 1.85-x86_64-unknown-linux-gnu\n");
    dir
}

fn check(dir: &ScratchDir, args: &[&str], fail: &str) -> (Out, String) {
    check_with(dir, args, &[("FAKE_FAIL", fail)])
}

fn check_with(dir: &ScratchDir, args: &[&str], env: &[(&str, &str)]) -> (Out, String) {
    let _ = fs::remove_file(dir.path.join("calls"));
    let path = std::env::var("PATH").unwrap();
    let out = Command::new("bash")
        .arg("scripts/check.sh")
        .args(args)
        .current_dir(&dir.path)
        .env("PATH", format!("{}:{path}", dir.path.join("bin").display()))
        // As inside a workflow: the first run of the tests has none of these.
        .env("CI", "true")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("RUSTFLAGS")
        .envs(env.iter().copied())
        .output()
        .unwrap();
    (Out::from_output(out), fs::read_to_string(dir.path.join("calls")).unwrap_or_default())
}

#[test]
fn every_check_runs_and_a_pass_exits_0() {
    let dir = checkout("pass");
    let (out, calls) = check(&dir, &[], "no such call");
    assert_eq!(out.code, 0, "{}", out.combined());
    assert!(out.stdout.contains("7 passed, 0 failed, 1 ignored"), "{}", out.stdout);
    assert!(out.stdout.ends_with("All passed.\n"), "{}", out.stdout);
    for call in [
        "clippy --workspace --all-targets --locked -- -D warnings",
        "test --workspace --locked --no-fail-fast CI= RUSTFLAGS=-D warnings",
        "test --workspace --locked --no-fail-fast CI=true RUSTFLAGS=-D warnings",
        "build --release --locked",
        "ratchet e2e",
        "ratchet lint AGENTS.md",
        "+1.85 check --workspace --locked",
    ] {
        assert!(calls.contains(call), "no `{call}` in:\n{calls}");
    }
    assert!(!calls.contains("random_input"), "{calls}");

    let (out, calls) = check(&dir, &["--long"], "random_input");
    assert_eq!(out.code, 1, "{}", out.combined());
    assert!(calls.contains("test --profile quick -p ratchet-cli --locked --test random_input"), "{calls}");
}

#[test]
fn a_failed_check_exits_1_and_the_others_still_run() {
    let dir = checkout("fail");
    let (out, calls) = check(&dir, &[], "CI=true RUSTFLAGS=-D warnings");
    assert_eq!(out.code, 1, "{}", out.combined());
    assert!(out.stdout.ends_with("FAILED: test-github\n"), "{}", out.stdout);
    assert!(out.stdout.contains("error: made to fail"), "{}", out.stdout);
    assert!(calls.contains("ratchet e2e"), "{calls}");
}

#[test]
fn a_binary_from_before_is_not_checked_when_the_build_fails() {
    let dir = checkout("build");
    assert_eq!(check(&dir, &[], "no such call").0.code, 0);
    let (out, calls) = check(&dir, &[], "build --release");
    assert_eq!(out.code, 1, "{}", out.combined());
    assert!(out.stdout.contains("e2e          not run"), "{}", out.stdout);
    assert!(!calls.contains("ratchet e2e") && !calls.contains("ratchet lint"), "{calls}");
}

#[test]
fn the_binary_checked_is_the_one_just_built() {
    let dir = checkout("stale");
    let stale = "#!/bin/sh\necho \"stale $*\" >> calls\n";

    // A Cargo configuration names another target folder.
    executable(&dir, "target/release/ratchet", stale);
    let (out, calls) = check(&dir, &[], "no such call");
    assert_eq!(out.code, 0, "{}", out.combined());
    assert!(calls.contains("ratchet lint") && !calls.contains("stale"), "{calls}");
    assert!(!dir.path.join("configured").exists());

    // The caller's own target folder, relative to the checkout.
    executable(&dir, "target/release/ratchet", stale);
    let (out, calls) = check_with(&dir, &[], &[("CARGO_TARGET_DIR", "own")]);
    assert_eq!(out.code, 0, "{}", out.combined());
    assert!(calls.contains("ratchet lint") && !calls.contains("stale"), "{calls}");
    assert!(dir.path.join("own/check/test.log").exists());

    // Cargo builds for a named target, in a folder below that one.
    executable(&dir, "target/release/ratchet", stale);
    let (out, calls) = check_with(&dir, &[], &[("CARGO_BUILD_TARGET", "some-triple")]);
    assert_eq!(out.code, 1, "{}", out.combined());
    assert!(out.stdout.contains("error: the build made no "), "{}", out.stdout);
    assert!(!calls.contains("ratchet lint") && !calls.contains("stale"), "{calls}");
}

#[test]
fn an_unknown_argument_runs_nothing() {
    let dir = checkout("usage");
    let (out, calls) = check(&dir, &["--quick"], "no such call");
    assert_eq!((out.code, calls.as_str()), (2, ""), "{}", out.combined());
}
