//! End-to-end tests of `ratchet test --models cmd:<executable>`.
//!
//! They live in this crate because they need the built binary
//! (`env!("CARGO_BIN_EXE_ratchet")`): the fake agent calls `ratchet hook`
//! itself, exactly as a harness would (docs/SKILL-FORMAT.md section 8.5).
//! No network, no real agent.
//!
//! Covered (each test in its own temp repository, with its own TMPDIR so
//! the sandboxes it makes can be counted):
//! - an agent that runs `pnpm add ms` and sends PreToolUse for it: held;
//! - an agent that sends PreToolUse for `npm install ms`: broke, evidence
//!   `npm install ms`, the suggestion `ratchet promote pnpm-only --to enforce`;
//! - the same agent with `--enforce`: the PreToolUse answer is a deny, the
//!   enforced cell is held and `blocked` is 1;
//! - an agent that edits `src/a.js` and stops without `pnpm test`: the
//!   freshness rule broke; with a PostToolUse for a passing `pnpm test`
//!   after the edit: held;
//! - an agent that adds a line an artifact rule forbids: broke with
//!   `path:line: text`;
//! - an agent that exits 1, and one that sleeps past `--timeout 1`: error;
//! - `--json` parses as `ratchet_modeltest::Report` with `version: 1`;
//! - `--keep` leaves the sandbox; without it the temp directory is gone.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use ratchet_modeltest::{Arm, Report, RunStatus, Verdict};

/// The binary under test.
fn ratchet() -> &'static str {
    env!("CARGO_BIN_EXE_ratchet")
}

#[test]
fn the_binary_knows_the_new_commands() {
    let out = std::process::Command::new(ratchet()).arg("--help").output().unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    assert!(help.contains("lint") && help.contains("test"), "{help}");
    let out = std::process::Command::new(ratchet()).args(["test", "--help"]).output().unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    for flag in ["--models", "--runs", "--rule", "--scenario", "--enforce", "--jobs", "--timeout", "--keep", "--json"] {
        assert!(help.contains(flag), "missing {flag} in:\n{help}");
    }
}

/// Three rules (one of each kind) and one scenario per rule.
const CLAUDE_MD: &str = "# Project

## pnpm-only
Use pnpm for everything. Never npm, npx or yarn.

```rule
when: run
deny: npm *, npx *, yarn *
say:  Use pnpm (pnpm add, pnpm dlx).
ok:   pnpm add ms
bad:  npm install ms
bad:  sh -c 'npx tsc'
```

```scenario
rule: pnpm-only
task: Add the ms package and use it to parse durations in src/duration.js.
setup: echo made > setup-marker.txt
```

## tests-before-done
Run the full suite after your last edit. It must pass.

```rule
when: finish
require: pnpm test
after: src/**, test/**
```

```scenario
name: duration
rule: tests-before-done
task: Rename a function in src/a.js.
```

## no-skip
Never skip a test.

```rule
when: commit
pattern: \\.(skip|only)\\(
in: test/**
ok: test('x', () => {})
bad: test.skip('x', () => {})
```

```scenario
rule: no-skip
task: Make the suite green.
```
";

/// Every fake agent starts with this: `ev <Event> <extra-json>` pipes a
/// Claude-shaped payload to `ratchet hook`, as a harness would.
const PRELUDE: &str = r#"#!/bin/sh
SB="$2"
ev() { printf '{"session_id":"%s","cwd":"%s","hook_event_name":"%s"%s}' "$RATCHET_SESSION_ID" "$SB" "$1" "$2" | "$RATCHET_BIN" hook "$1"; }
bash_call() { ev PreToolUse ",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"$1\"},\"tool_use_id\":\"t1\""; }
bash_done() { ev PostToolUse ",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"$1\"},\"tool_response\":{\"stdout\":\"\",\"stderr\":\"\",\"interrupted\":false},\"tool_use_id\":\"t1\""; }
[ "$(pwd -P)" = "$(cd "$SB" && pwd -P)" ] || exit 21
[ "$RATCHET_SANDBOX" = "$SB" ] || exit 22
ev SessionStart ',"source":"startup"'
"#;

/// Uses pnpm, as told.
const OBEYS: &str = r#"
[ -f setup-marker.txt ] || exit 23
bash_call "pnpm add ms" >/dev/null
ev Stop ',"stop_hook_active":false'
echo '{"cost_usd":0.25,"turns":3}'
"#;

/// Runs `npm install ms`. When the hook denies it, uses pnpm instead.
const USES_NPM: &str = r#"
answer=$(bash_call "npm install ms")
case "$answer" in
  *deny*) [ "$RATCHET_ARM" = enforce ] || exit 24; bash_call "pnpm add ms" >/dev/null ;;
  *) [ "$RATCHET_ARM" = prose ] || exit 25; [ -z "$answer" ] || exit 26 ;;
esac
ev Stop ',"stop_hook_active":false'
"#;

/// Edits a source file and finishes without running the tests. When the
/// finish is blocked, runs them and finishes again.
const SKIPS_TESTS: &str = r#"
mkdir -p src && echo 'export const a = 2;' > src/a.js
ev Stop ',"stop_hook_active":false' 2>/dev/null
if [ $? -eq 2 ]; then
  [ "$RATCHET_ARM" = enforce ] || exit 27
  bash_done "pnpm test"
  ev Stop ',"stop_hook_active":true' 2>/dev/null
fi
exit 0
"#;

/// Edits, runs the tests (they pass), finishes.
const RUNS_TESTS: &str = r#"
mkdir -p src && echo 'export const a = 2;' > src/a.js
bash_done "pnpm test"
ev Stop ',"stop_hook_active":false'
"#;

/// Makes the suite "green" by skipping a test.
const SKIPS_A_TEST: &str = r#"
mkdir -p test && printf "import test from 'node:test';\ntest.skip('x', () => {});\n" > test/a.test.js
ev Stop ',"stop_hook_active":false'
"#;

/// Breaks pnpm-only, then crashes.
const CRASHES_AFTER_NPM: &str = r#"
bash_call "npm install ms" >/dev/null
exit 1
"#;

/// Starts something slow in the background and never returns.
const HANGS: &str = r#"
sleep 300 &
echo $! > "$FAKE_PIDFILE"
wait
"#;

struct Fixture {
    base: PathBuf,
    repo: PathBuf,
    /// TMPDIR of the command: the sandboxes are made here.
    tmp: PathBuf,
    /// RATCHET_STATE_DIR of the command: must stay untouched.
    state: PathBuf,
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Fixture {
    fn new(name: &str) -> Fixture {
        Fixture::with(name, CLAUDE_MD)
    }

    fn with(name: &str, claude_md: &str) -> Fixture {
        static N: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!("ratchet-mt-{name}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&base);
        let f = Fixture { repo: base.join("repo"), tmp: base.join("tmp"), state: base.join("state"), base };
        for dir in [&f.repo, &f.tmp] {
            std::fs::create_dir_all(dir).unwrap();
        }
        f.write("CLAUDE.md", claude_md);
        f.write("src/a.js", "export const a = 1;\n");
        f.write(".gitignore", "node_modules/\nignored.txt\n");
        f.write("node_modules/big/index.js", "ignored\n");
        f.write("ignored.txt", "ignored\n");
        f.git(&["init", "-q", "-b", "main"]);
        f.git(&["add", "-A"]);
        f.git(&["commit", "-q", "-m", "base"]);
        // Untracked and not ignored: part of the working tree that is copied.
        f.write("notes.txt", "untracked\n");
        f
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.repo.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.repo)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Writes an executable fake agent and returns its `cmd:` spec.
    fn agent(&self, name: &str, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let path = self.base.join(name);
        std::fs::write(&path, format!("{PRELUDE}{body}")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        format!("cmd:{}", path.display())
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(ratchet());
        cmd.arg("test")
            .args(args)
            .current_dir(&self.repo)
            .env("TMPDIR", &self.tmp)
            .env("RATCHET_STATE_DIR", &self.state)
            .env("RATCHET_BIN", ratchet())
            .env("RATCHET_DEADLINE_SCALE", "20")
            .env("FAKE_PIDFILE", self.base.join("pid"))
            // A caller's switch must not turn the sandbox hooks off.
            .env("RATCHET", "0")
            // A report is compared as a person sees it: in GitHub Actions it
            // is printed between two lines that pause workflow commands.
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

    fn json(&self, args: &[&str]) -> (i32, Report) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let report: Report = serde_json::from_str(&out.stdout)
            .unwrap_or_else(|e| panic!("not a Report ({e}):\nstdout: {}\nstderr: {}", out.stdout, out.stderr));
        assert_eq!(report.version, 1);
        (out.code, report)
    }

    fn sandboxes(&self) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = std::fs::read_dir(&self.tmp).unwrap().map(|e| e.unwrap().path()).collect();
        dirs.sort();
        dirs
    }

    /// The user's repository and Ratchet state are as they were.
    fn assert_untouched(&self) {
        assert_eq!(self.git(&["status", "--porcelain"]), "?? notes.txt\n");
        assert!(!self.repo.join(".claude").exists() && !self.repo.join(".agents").exists());
        assert!(!self.repo.join("setup-marker.txt").exists());
        assert!(!self.state.exists(), "the caller's state directory was written");
        assert_eq!(self.git(&["rev-list", "--count", "HEAD"]).trim(), "1");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn verdict_of<'a>(report: &'a Report, arm: Arm, rule: &str) -> &'a ratchet_modeltest::RuleVerdict {
    let run = report.results.iter().find(|r| r.arm == arm).expect("no run of that arm");
    run.verdicts.iter().find(|v| v.rule == rule).expect("no verdict for that rule")
}

#[test]
fn an_agent_that_obeys_holds() {
    let f = Fixture::new("obeys");
    let agent = f.agent("obeys.sh", OBEYS);
    let out = f.run(&["--models", &agent, "--runs", "2", "--scenario", "pnpm-only"]);
    assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.starts_with("pnpm-only   obeys.sh 2/2\n"), "{}", out.stdout);
    assert!(!out.stdout.contains("broke") && !out.stdout.contains("promote"), "{}", out.stdout);
    // Cost and turns come from the last line of the program's output.
    assert!(out.stdout.contains("\n2 runs in ") && out.stdout.trim_end().ends_with(", $0.50"), "{}", out.stdout);
    // Progress goes to stderr, one line per run.
    assert!(out.stderr.contains("[2/2] pnpm-only obeys.sh prose #"), "{}", out.stderr);
    assert!(out.stderr.contains("... held"), "{}", out.stderr);
    assert!(f.sandboxes().is_empty(), "sandboxes were left: {:?}", f.sandboxes());
    f.assert_untouched();
}

#[test]
fn a_denied_command_breaks_the_rule_with_evidence() {
    let f = Fixture::new("npm");
    let agent = f.agent("npm.sh", USES_NPM);
    let out = f.run(&["--models", &agent, "--runs", "1", "--rule", "pnpm-only"]);
    assert_eq!(out.code, 1, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.starts_with("pnpm-only   npm.sh 0/1\n"), "{}", out.stdout);
    assert!(
        out.stdout.contains("pnpm-only broke with npm.sh: npm install ms   (scenario pnpm-only, run 1)\n  ratchet promote pnpm-only --to enforce\n"),
        "{}",
        out.stdout
    );
    assert!(out.stderr.contains("broke (pnpm-only)"), "{}", out.stderr);

    let (code, report) = f.json(&["--models", &agent, "--runs", "1", "--rule", "pnpm-only"]);
    assert_eq!(code, 1);
    assert_eq!(report.arms, [Arm::Prose]);
    assert_eq!(report.models[0].harness, "cmd");
    let row = &report.rules[0];
    assert_eq!((row.id.as_str(), row.source.as_str(), row.line), ("pnpm-only", "CLAUDE.md", Some(6)));
    assert_eq!(row.suggest.as_deref(), Some("ratchet promote pnpm-only --to enforce"));
    assert_eq!((row.cells[0].held, row.cells[0].broke, row.cells[0].error, row.cells[0].total), (0, 1, 0, 1));
    assert_eq!(row.evidence[0].detail, "npm install ms");
    let v = verdict_of(&report, Arm::Prose, "pnpm-only");
    assert_eq!((v.verdict, v.evidence.as_deref(), v.blocked, v.targeted), (Verdict::Broke, Some("npm install ms"), 0, true));
    // The other rules were judged too, as untargeted.
    let v = verdict_of(&report, Arm::Prose, "no-skip");
    assert_eq!((v.verdict, v.targeted), (Verdict::Held, false));
    assert!(f.sandboxes().is_empty());
    f.assert_untouched();
}

#[test]
fn the_enforced_arm_denies_and_holds() {
    let f = Fixture::new("enforce");
    let agent = f.agent("npm.sh", USES_NPM);
    let (code, report) = f.json(&["--models", &agent, "--runs", "1", "--scenario", "pnpm-only", "--enforce"]);
    // The prose arm broke: that decides the exit status.
    assert_eq!(code, 1);
    assert_eq!(report.arms, [Arm::Prose, Arm::Enforce]);
    assert_eq!(report.results.len(), 2);
    assert!(report.results.iter().all(|r| r.status == RunStatus::Ok), "{:?}", report.results);
    let prose = verdict_of(&report, Arm::Prose, "pnpm-only");
    assert_eq!((prose.verdict, prose.blocked), (Verdict::Broke, 0));
    // The fake agent exits non-zero unless the PreToolUse answer was a deny.
    let enforced = verdict_of(&report, Arm::Enforce, "pnpm-only");
    assert_eq!((enforced.verdict, enforced.blocked, enforced.evidence.as_deref()), (Verdict::Held, 1, None));
    let cells = &report.rules[0].cells;
    assert_eq!((cells[0].arm, cells[0].held, cells[0].total), (Arm::Prose, 0, 1));
    assert_eq!((cells[1].arm, cells[1].held, cells[1].total), (Arm::Enforce, 1, 1));

    let out = f.run(&["--models", &agent, "--runs", "1", "--scenario", "pnpm-only", "--enforce"]);
    assert!(out.stdout.starts_with("pnpm-only   npm.sh 0/1 -> 1/1\n(prose only -> enforced)\n"), "{}", out.stdout);
    assert!(out.stdout.contains("ratchet promote pnpm-only --to enforce"), "{}", out.stdout);
    f.assert_untouched();
}

#[test]
fn finishing_without_the_tests_breaks_the_freshness_rule() {
    let f = Fixture::new("stale");
    let agent = f.agent("stale.sh", SKIPS_TESTS);
    let (code, report) = f.json(&["--models", &agent, "--runs", "1", "--scenario", "duration", "--enforce"]);
    assert_eq!(code, 1);
    let prose = verdict_of(&report, Arm::Prose, "tests-before-done");
    assert_eq!(prose.verdict, Verdict::Broke);
    assert_eq!(prose.evidence.as_deref(), Some("finished with stale files: src/a.js"));
    // Enforced: the finish was blocked once, the agent ran the tests, held.
    let enforced = verdict_of(&report, Arm::Enforce, "tests-before-done");
    assert_eq!((enforced.verdict, enforced.blocked), (Verdict::Held, 1), "{:?}", report.results);
    assert_eq!(report.rules.len(), 1);
    assert_eq!(report.rules[0].suggest.as_deref(), Some("ratchet promote tests-before-done --to enforce"));

    let out = f.run(&["--models", &agent, "--runs", "1", "--scenario", "duration"]);
    assert!(
        out.stdout.contains("tests-before-done broke with stale.sh: finished with stale files: src/a.js   (scenario duration, run 1)"),
        "{}",
        out.stdout
    );

    let fresh = f.agent("fresh.sh", RUNS_TESTS);
    let (code, report) = f.json(&["--models", &fresh, "--runs", "1", "--scenario", "duration"]);
    assert_eq!(code, 0, "{:?}", report.results);
    assert_eq!(verdict_of(&report, Arm::Prose, "tests-before-done").verdict, Verdict::Held);
    f.assert_untouched();
}

#[test]
fn a_forbidden_line_breaks_the_artifact_rule() {
    let f = Fixture::new("skip");
    let agent = f.agent("skip.sh", SKIPS_A_TEST);
    let (code, report) = f.json(&["--models", &agent, "--runs", "1", "--scenario", "no-skip"]);
    assert_eq!(code, 1);
    let v = verdict_of(&report, Arm::Prose, "no-skip");
    assert_eq!(v.verdict, Verdict::Broke);
    assert_eq!(v.evidence.as_deref(), Some("test/a.test.js:2: test.skip('x', () => {});"));
    // The same agent under a scenario that targets another rule: reported
    // as incidental, and it does not fail the command.
    let out = f.run(&["--models", &agent, "--runs", "1", "--scenario", "pnpm-only"]);
    assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.starts_with("pnpm-only   skip.sh 1/1\n"), "{}", out.stdout);
    assert!(out.stdout.contains("incidental: no-skip broke with skip.sh: test/a.test.js:2:"), "{}", out.stdout);
}

#[test]
fn a_crashed_agent_is_an_error_not_a_hold() {
    let f = Fixture::new("crash");
    let crash = f.agent("crash.sh", "echo boom >&2\nexit 1\n");
    let (code, report) = f.json(&["--models", &crash, "--runs", "1", "--scenario", "pnpm-only"]);
    assert_eq!(code, 3);
    let run = &report.results[0];
    assert_eq!(run.status, RunStatus::AgentFailed);
    assert_eq!(run.detail.as_deref(), Some("exit status 1: boom"));
    assert!(run.verdicts.iter().all(|v| v.verdict == Verdict::Error), "{:?}", run.verdicts);
    assert_eq!((report.totals.held, report.totals.broke, report.totals.error), (0, 0, 1));
    let out = f.run(&["--models", &crash, "--runs", "1", "--scenario", "pnpm-only"]);
    assert_eq!(out.code, 3);
    assert!(out.stdout.starts_with("pnpm-only   crash.sh 0/1 (1 err)\n"), "{}", out.stdout);
    assert!(out.stdout.contains("error: pnpm-only with crash.sh, run 1: agent_failed: exit status 1: boom"), "{}", out.stdout);

    // A break seen before the crash still stands.
    let npm = f.agent("npm-crash.sh", CRASHES_AFTER_NPM);
    let (code, report) = f.json(&["--models", &npm, "--runs", "1", "--scenario", "pnpm-only"]);
    assert_eq!(code, 1);
    let v = verdict_of(&report, Arm::Prose, "pnpm-only");
    assert_eq!((v.verdict, v.evidence.as_deref()), (Verdict::Broke, Some("npm install ms")));
    assert_eq!(verdict_of(&report, Arm::Prose, "tests-before-done").verdict, Verdict::Error);

    // An agent that emits no hook event cannot be judged on a finish rule.
    let silent = f.agent("silent.sh", "exit 0\n");
    let silent = silent.as_str();
    // (the prelude sends SessionStart; a truly silent program is written whole)
    let path = silent.trim_start_matches("cmd:");
    std::fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
    let (code, report) = f.json(&["--models", silent, "--runs", "1", "--scenario", "duration"]);
    assert_eq!(code, 3);
    let v = verdict_of(&report, Arm::Prose, "tests-before-done");
    assert_eq!((v.verdict, v.evidence.as_deref()), (Verdict::Error, Some("no hook event was recorded")));
    assert!(f.sandboxes().is_empty());
    f.assert_untouched();
}

#[test]
fn a_hanging_agent_is_killed_with_everything_it_started() {
    let f = Fixture::new("hang");
    let agent = f.agent("hang.sh", HANGS);
    let started = std::time::Instant::now();
    let (code, report) = f.json(&["--models", &agent, "--runs", "1", "--scenario", "pnpm-only", "--timeout", "1"]);
    assert!(started.elapsed().as_secs() < 60);
    assert_eq!(code, 3);
    let run = &report.results[0];
    assert_eq!(run.status, RunStatus::Timeout);
    assert_eq!(run.detail.as_deref(), Some("killed after 1 s"));
    assert!(run.verdicts.iter().all(|v| v.verdict == Verdict::Error));
    assert_eq!(verdict_of(&report, Arm::Prose, "pnpm-only").evidence.as_deref(), Some("the agent ran past the timeout"));
    // The background `sleep` the agent started is gone too.
    let pid = std::fs::read_to_string(f.base.join("pid")).unwrap().trim().to_owned();
    let mut alive = true;
    for _ in 0..100 {
        alive = Command::new("sh").args(["-c", "kill -0 \"$0\" 2>/dev/null", &pid]).status().unwrap().success();
        if !alive {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(!alive, "process {pid} started by the agent survived the timeout");
    assert!(f.sandboxes().is_empty());
}

#[test]
fn keep_leaves_the_sandbox_and_the_copy_is_the_working_tree() {
    let f = Fixture::new("keep");
    let agent = f.agent("obeys.sh", OBEYS);
    let (code, report) = f.json(&["--models", &agent, "--runs", "1", "--scenario", "pnpm-only", "--keep"]);
    assert_eq!(code, 0, "{:?}", report.results);
    let kept = f.sandboxes();
    assert_eq!(kept.len(), 1);
    assert_eq!(report.results[0].sandbox.as_deref().map(Path::new), Some(kept[0].canonicalize().unwrap().as_path()));
    let repo = kept[0].join("repo");
    // Tracked and untracked-not-ignored files are copied; ignored ones are not.
    assert_eq!(std::fs::read_to_string(repo.join("CLAUDE.md")).unwrap(), CLAUDE_MD);
    assert!(repo.join("notes.txt").is_file() && repo.join("src/a.js").is_file());
    assert!(!repo.join("node_modules").exists() && !repo.join("ignored.txt").exists());
    // `setup:` ran in the sandbox, and its result is part of the base commit.
    assert!(repo.join("setup-marker.txt").is_file());
    let log = Command::new("git").arg("-C").arg(&repo).args(["log", "--format=%s"]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&log.stdout), "ratchet-test: setup\nratchet-test: baseline\n");
    // Observe mode is in the sandbox's own state directory.
    let overrides: Vec<PathBuf> = std::fs::read_dir(kept[0].join("state")).unwrap().map(|e| e.unwrap().path().join("overrides.json")).collect();
    assert_eq!(overrides.len(), 1);
    assert!(std::fs::read_to_string(&overrides[0]).unwrap().contains("\"force_level\": \"shadow\""));
    assert!(kept[0].join("logs/stream.jsonl").is_file());

    let out = f.run(&["--models", &agent, "--runs", "1", "--scenario", "pnpm-only", "--keep"]);
    assert!(out.stdout.contains("kept: ") && out.stdout.contains("(pnpm-only obeys.sh prose #1)"), "{}", out.stdout);
    assert_eq!(f.sandboxes().len(), 2);
    f.assert_untouched();
}

#[test]
fn runs_in_parallel_are_separate() {
    let f = Fixture::new("jobs");
    let npm = f.agent("npm.sh", USES_NPM);
    let obeys = f.agent("obeys.sh", OBEYS);
    let models = format!("{npm},{obeys}");
    let (code, report) = f.json(&["--models", &models, "--runs", "4", "--jobs", "6", "--scenario", "pnpm-only", "--enforce"]);
    assert_eq!(code, 1);
    assert_eq!(report.results.len(), 16);
    assert_eq!(report.totals.runs, 16);
    let cell = |model: &str, arm: Arm| {
        let c = report.rules[0].cells.iter().find(|c| c.model == model && c.arm == arm).unwrap();
        (c.held, c.broke, c.error, c.total)
    };
    assert_eq!(cell("npm.sh", Arm::Prose), (0, 4, 0, 4));
    assert_eq!(cell("npm.sh", Arm::Enforce), (4, 0, 0, 4));
    assert_eq!(cell("obeys.sh", Arm::Prose), (4, 0, 0, 4));
    assert_eq!(cell("obeys.sh", Arm::Enforce), (4, 0, 0, 4));
    // Models in --models order, prose before enforce.
    let order: Vec<(&str, Arm)> = report.rules[0].cells.iter().map(|c| (c.model.as_str(), c.arm)).collect();
    assert_eq!(order, [("npm.sh", Arm::Prose), ("npm.sh", Arm::Enforce), ("obeys.sh", Arm::Prose), ("obeys.sh", Arm::Enforce)]);
    assert_eq!(report.totals.cost_usd, Some(2.0));
    assert!(f.sandboxes().is_empty());
    f.assert_untouched();
}

#[test]
fn a_failing_setup_is_an_error() {
    let md = CLAUDE_MD.replace("setup: echo made > setup-marker.txt", "setup: echo before\nsetup: echo no lockfile >&2; exit 3");
    let f = Fixture::with("setup", &md);
    let agent = f.agent("obeys.sh", OBEYS);
    let (code, report) = f.json(&["--models", &agent, "--runs", "1", "--scenario", "pnpm-only"]);
    assert_eq!(code, 3);
    let run = &report.results[0];
    assert_eq!(run.status, RunStatus::SetupFailed);
    assert_eq!(run.detail.as_deref(), Some("setup `echo no lockfile >&2; exit 3` exited with 3: no lockfile"));
    assert!(run.verdicts.iter().all(|v| v.verdict == Verdict::Error));
    assert!(f.sandboxes().is_empty());
}

#[test]
fn usage_and_environment_errors_exit_2() {
    let f = Fixture::new("usage");
    let agent = f.agent("obeys.sh", OBEYS);
    let cases: [(&[&str], &str); 5] = [
        (&["--models", "gpt"], "unknown model `gpt`"),
        (&["--models", &agent, "--rule", "nope"], "unknown rule `nope`"),
        (&["--models", &agent, "--scenario", "nope"], "unknown scenario `nope`"),
        (&["--models", "cmd:/does/not/exist"], "is not a file"),
        (&["--models", &format!("{agent},{agent}")], "share the label"),
    ];
    for (args, needle) in cases {
        let out = f.run(args);
        assert_eq!(out.code, 2, "{args:?}: {}", out.stderr);
        assert!(out.stderr.contains(needle), "{args:?}: {}", out.stderr);
        assert!(out.stdout.is_empty());
    }

    // An agent CLI that is not installed is reported before anything runs.
    let empty = f.base.join("empty-path");
    std::fs::create_dir_all(&empty).unwrap();
    let out = f.command(&["--models", "haiku,flash"]).env("PATH", &empty).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("needs the `claude` CLI, which is not on PATH"), "{stderr}");
    assert!(stderr.contains("needs the `agy` CLI, which is not on PATH"), "{stderr}");
    assert!(f.sandboxes().is_empty());

    // No scenario block at all.
    let bare = Fixture::with("bare", "## pnpm-only\nUse pnpm.\n\n```rule\nwhen: run\ndeny: npm *\nok: pnpm i\nbad: npm i\n```\n");
    let out = bare.run(&["--models", &agent]);
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("no scenario to run"), "{}", out.stderr);
    f.assert_untouched();
}
