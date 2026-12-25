//! Mistakes Ratchet made in real use, as cases with the answer it should
//! have given, next to cases that look like them and were right. The texts
//! are made up. `evals/cases.json` holds the guide, the tool calls and the
//! expected decision and words of each; this runs them all through the real
//! `ratchet hook` and `ratchet init`, and prints a score:
//!
//! ```text
//! cargo test -p ratchet-cli --test evals -- --nocapture
//! RATCHET_EVAL_BIN=/path/to/an/older/ratchet cargo test ... (the same)
//! ```
//!
//! A case marked `known` is a mistake that stays, with the reason; it has to
//! fail, so that whoever fixes it takes the mark off. `v070` is what 0.7.0
//! did, and is what `RATCHET_EVAL_BIN` is held to: give it a 0.7.0 binary.

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;

use common::{Out, TestRepo, BIN};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
struct Case {
    id: String,
    /// The text of `AGENTS.md`.
    guide: String,
    #[serde(default)]
    files: BTreeMap<String, String>,
    /// Run `ratchet init --yes` on the guide first.
    #[serde(default)]
    init: bool,
    steps: Vec<Step>,
    /// Whether 0.7.0 gave the expected answer.
    v070: bool,
    /// Why the case still fails.
    known: Option<String>,
}

/// One step: exactly one of the first six keys, and what is expected of it.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Step {
    /// A shell command about to run (`PreToolUse`).
    run: Option<String>,
    /// A file about to be read with the `Read` tool.
    read: Option<String>,
    /// A shell command that has run (`PostToolUse`), with its `output`.
    ran: Option<String>,
    output: String,
    /// A file that is changed.
    edit: Option<String>,
    /// The end of the turn.
    stop: bool,
    /// The rules `ratchet init --dry-run` takes from the guide.
    proposes: Option<Vec<String>>,
    /// `allow`, `deny` or `ask`; `allow` or `block` for the end of the turn.
    expect: String,
    /// Text the message has, and text its first line has.
    words: Vec<String>,
    first_line: Vec<String>,
    /// Text the message (or the list of rules) does not have.
    without: Vec<String>,
}

fn cases() -> Vec<Case> {
    serde_json::from_str(include_str!("evals/cases.json")).expect("evals/cases.json")
}

struct Session {
    repo: TestRepo,
    bin: PathBuf,
}

impl Session {
    fn ratchet(&self, args: &[&str], stdin: &str) -> Out {
        let mut cmd = self.repo.cmd(args);
        // `cmd` starts the binary under test; the same call for another one.
        let mut other = std::process::Command::new(&self.bin);
        other.args(args).current_dir(self.repo.path());
        for (key, value) in cmd.get_envs() {
            match value {
                Some(value) => other.env(key, value),
                None => other.env_remove(key),
            };
        }
        if self.bin.as_os_str() != BIN {
            other.env("RATCHET_BIN", &self.bin);
            cmd = other;
        }
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        // `init` may end without reading its input.
        let _ = std::io::Write::write_all(&mut child.stdin.take().unwrap(), stdin.as_bytes());
        Out::from_output(child.wait_with_output().unwrap())
    }

    fn hook(&self, event: &str, more: Value) -> Out {
        let mut payload = json!({ "session_id": "s1", "cwd": self.repo.path(), "hook_event_name": event });
        payload.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        self.ratchet(&["hook", event], &payload.to_string())
    }

    /// The decision of `PreToolUse` and its message.
    fn before(&self, tool: &str, input: Value) -> (String, String) {
        let out = self.hook("PreToolUse", json!({ "tool_name": tool, "tool_use_id": "t", "tool_input": input }));
        let said: Value = serde_json::from_str(&out.stdout).unwrap_or(Value::Null);
        let said = &said["hookSpecificOutput"];
        let text = |key: &str| said[key].as_str().unwrap_or_default().to_owned();
        let decision = if said["permissionDecision"].is_string() { text("permissionDecision") } else { "allow".to_owned() };
        (decision, text("permissionDecisionReason"))
    }

    /// `Err` says what was expected and what came instead.
    fn step(&self, step: &Step) -> Result<(), String> {
        let (decision, message) = if let Some(command) = &step.run {
            self.before("Bash", json!({ "command": filled(command) }))
        } else if let Some(path) = &step.read {
            self.before("Read", json!({ "file_path": self.repo.path().join(path) }))
        } else if let Some(command) = &step.ran {
            let response = json!({ "stdout": step.output, "stderr": "", "interrupted": false });
            let input = json!({ "command": command });
            self.hook("PostToolUse", json!({ "tool_name": "Bash", "tool_use_id": "t", "tool_input": input, "tool_response": response }));
            return Ok(());
        } else if let Some(path) = &step.edit {
            let old = std::fs::read_to_string(self.repo.path().join(path)).unwrap_or_default();
            self.repo.write(path, &format!("{old}// changed\n"));
            return Ok(());
        } else if step.stop {
            let out = self.hook("Stop", json!({ "stop_hook_active": false }));
            let blocked = out.combined().contains("before you finish");
            (if blocked { "block" } else { "allow" }.to_owned(), out.combined())
        } else if let Some(rules) = &step.proposes {
            let out = self.ratchet(&["init", "--dry-run"], "").stdout;
            // The starter pack names no line of the guide.
            let from_guide = |id: &String| out.lines().any(|l| l.contains("AGENTS.md:") && l.split_whitespace().any(|w| w == id));
            let wrong = rules.iter().find(|id| !from_guide(id)).map(|id| format!("no {id}"));
            let wrong = wrong.or_else(|| step.without.iter().find(|id| from_guide(id)).map(|id| format!("{id} is proposed")));
            return wrong.map_or(Ok(()), |wrong| Err(format!("{wrong}\n{out}")));
        } else {
            panic!("a step with nothing to do");
        };
        let first = message.lines().next().unwrap_or_default();
        let missing = step.words.iter().find(|w| !message.contains(*w)).or_else(|| step.first_line.iter().find(|w| !first.contains(*w)));
        if decision != step.expect {
            Err(format!("{decision}, not {}\n{message}", step.expect))
        } else if let Some(missing) = missing {
            Err(format!("no `{missing}` in the message\n{message}"))
        } else if let Some(extra) = step.without.iter().find(|w| message.contains(*w)) {
            Err(format!("`{extra}` in the message\n{message}"))
        } else {
            Ok(())
        }
    }
}

/// `<600 x>` in a command stands for that many.
fn filled(command: &str) -> String {
    command.replace("<600 x>", &"x".repeat(600))
}

fn run(n: usize, case: &Case, bin: &str) -> Result<(), String> {
    let session = Session { repo: TestRepo::new("evals", &n.to_string()), bin: bin.into() };
    let repo = &session.repo;
    repo.write("AGENTS.md", &case.guide);
    repo.write("src/a.js", "export const a = 1\n");
    for (path, text) in &case.files {
        repo.write(path, text);
    }
    repo.commit("start");
    if case.init {
        let out = session.ratchet(&["init", "--yes", "--no-hooks"], "");
        assert_eq!(out.code, 0, "{}: {}", case.id, out.combined());
        repo.commit("rules");
    }
    let started = session.hook("SessionStart", json!({ "source": "startup" })).combined();
    assert!(!started.contains("invalid"), "{}: {started}", case.id);
    case.steps.iter().enumerate().try_for_each(|(n, step)| session.step(step).map_err(|e| format!("step {}: {e}", n + 1)))
}

#[test]
fn the_mistakes_of_real_use_stay_fixed() {
    let older = std::env::var("RATCHET_EVAL_BIN").ok();
    let bin = older.as_deref().unwrap_or(BIN);
    let cases = cases();
    let (mut passed, mut mistakes, mut fixed) = (0, 0, 0);
    let mut wrong = Vec::new();
    for (n, case) in cases.iter().enumerate() {
        let result = run(n, case, bin);
        passed += usize::from(result.is_ok());
        mistakes += usize::from(!case.v070);
        fixed += usize::from(!case.v070 && result.is_ok());
        let expected = if older.is_some() { case.v070 } else { case.known.is_none() };
        let mark = match (&result, expected) {
            (Ok(()), true) => "ok",
            (Err(_), false) => "still wrong",
            _ => "UNEXPECTED",
        };
        println!("{mark:<12}{}", case.id);
        if result.is_ok() != expected {
            wrong.push(match result {
                Ok(()) => format!("{}: passes, and is marked as a mistake that stays", case.id),
                Err(e) => format!("{}: {e}", case.id),
            });
        }
    }
    println!("evals: {passed} of {} right; {fixed} of the {mistakes} mistakes of 0.7.0 fixed", cases.len());
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

#[test]
fn the_cases_are_told_apart_and_a_known_one_says_why() {
    let mut seen = std::collections::BTreeSet::new();
    for case in cases() {
        assert!(seen.insert(case.id.clone()), "{} is there twice", case.id);
        assert!(!case.steps.is_empty(), "{}", case.id);
        if let Some(why) = &case.known {
            assert!(!case.v070 && why.len() > 40, "{}: {why}", case.id);
        }
    }
}
