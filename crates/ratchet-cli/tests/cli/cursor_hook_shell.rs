//! The commands in `.cursor/hooks.json`, run the way Cursor runs them: the
//! text is evaluated in a shell that has work of its own to do afterwards.

use std::process::Command;

use serde_json::{json, Value};

use crate::common::{feed, isolate, Out, TestRepo};

const HOOKS: &str = ".cursor/hooks.json";
const RULES: &str = "# no-npm\n\n```rule\nwhen: run\nlevel: enforce\ndeny: npm *\nsay: Use pnpm.\nok: pnpm i\nbad: npm i\n```\n\n\
# tests\n\n```rule\nwhen: finish\nlevel: enforce\nrequire: pnpm test\nafter: src/**\nok: edit src/a.ts -> run pnpm test -> stop\nbad: edit src/a.ts -> stop\n```\n";
/// What the shell does after a command. Cursor writes out its state there.
const AFTERWARDS: &str = "state written out";

fn repo(tag: &str) -> TestRepo {
    let repo = TestRepo::resolved("cursor-shell", tag);
    repo.write("AGENTS.md", RULES);
    repo.write("src/a.ts", "export const a = 1;\n");
    repo.commit("init");
    repo.ok(&["sync", "--harness", "cursor"]);
    repo
}

/// The command written for a Cursor event.
fn written(repo: &TestRepo, event: &str) -> String {
    let doc: Value = serde_json::from_str(&repo.read(HOOKS)).unwrap();
    doc["hooks"][event][0]["command"].as_str().unwrap().to_owned()
}

/// The command 0.8.0 wrote, which the shell runs as a child.
fn as_a_child(command: &str) -> String {
    command.strip_prefix("exec ").unwrap_or(command).to_owned()
}

fn cursor_runs(repo: &TestRepo, shell: &str, command: &str, payload: &Value) -> Out {
    let script = format!("{{ eval \"$1\"; }}; code=$?; echo {AFTERWARDS} >&2; exit $code");
    let mut cmd = Command::new(shell);
    cmd.args(["-c", &script, "_", command]).current_dir(&repo.dir);
    feed(isolate(&mut cmd, &repo.base), &payload.to_string())
}

#[test]
fn the_shell_becomes_ratchet_and_the_answer_is_the_same() {
    for shell in ["sh", "bash"] {
        let repo = repo(shell);
        // Every session starts from zero, so the two answers can be compared.
        let mut session = 0;
        let mut both = |event: &str, more: Value| {
            let command = written(&repo, event);
            let mut answers = [as_a_child(&command), command].map(|command| {
                session += 1;
                let id = format!("c{session}");
                let mut payload = json!({ "conversation_id": id, "cwd": repo.dir, "hook_event_name": event });
                payload.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
                if event == "stop" {
                    let start = json!({ "conversation_id": id, "cwd": repo.dir });
                    cursor_runs(&repo, shell, &written(&repo, "sessionStart"), &start);
                    repo.write("src/a.ts", &format!("export const a = {session};\n"));
                }
                cursor_runs(&repo, shell, &command, &payload)
            });
            assert!(answers[0].stderr.contains(AFTERWARDS), "{:?}", answers[0]);
            assert!(!answers[1].stderr.contains(AFTERWARDS), "{:?}", answers[1]);
            answers[0].stderr = answers[0].stderr.replace(&format!("{AFTERWARDS}\n"), "");
            assert_eq!(format!("{:?}", answers[0]), format!("{:?}", answers[1]), "{shell} {event}");
            assert_eq!(answers[1].code, 0);
            answers[1].stdout.clone()
        };
        assert!(both("beforeShellExecution", json!({ "command": "npm i zod" })).contains(r#""permission":"deny""#));
        assert!(both("beforeShellExecution", json!({ "command": "pnpm i zod" })).contains(r#""permission":"allow""#));
        assert!(both("stop", json!({})).contains("followup_message"));
    }
}

/// A binary that is gone or cannot be run gives the exit status it gave, which
/// Cursor takes as a failed hook and goes on.
#[test]
fn a_binary_that_cannot_be_started_gives_the_same_exit_status() {
    let repo = repo("gone");
    let command = written(&repo, "beforeShellExecution");
    let payload = json!({ "conversation_id": "c1", "cwd": repo.dir, "command": "npm i" });
    let not_a_program = repo.dir.join("AGENTS.md");
    for (path, code) in [("/nowhere/ratchet", 127), (not_a_program.to_str().unwrap(), 126)] {
        let command = command.replace(crate::common::BIN, path);
        assert!(command.contains(path), "{command}");
        for command in [as_a_child(&command), command] {
            let out = cursor_runs(&repo, "bash", &command, &payload);
            assert_eq!((out.code, out.stdout.as_str()), (code, ""), "{command}: {out:?}");
        }
    }
}

/// Hooks of 0.8.0 have the same stamp: the first hook after an upgrade, or
/// `status`, writes them anew.
#[test]
fn hooks_of_an_older_version_are_updated_and_doctor_is_content() {
    let repo = repo("older");
    let current = repo.read(HOOKS);
    let older = current.replace("exec '", "'");
    assert_ne!(older, current);
    let doctor = repo.run(&["doctor"]);
    assert_eq!(doctor.code, 0, "{}", doctor.combined());
    assert!(doctor.stdout.contains("cursor hooks in sync"), "{}", doctor.stdout);

    repo.write(HOOKS, &older);
    let command = written(&repo, "beforeShellExecution");
    let payload = |id: &str| json!({ "conversation_id": id, "cwd": repo.dir, "command": "npm i" });
    // The older binary's plan, with no note that this version has looked.
    let _ = std::fs::remove_file(repo.state_subdir().join("plan.cache.json"));
    let first = cursor_runs(&repo, "bash", &command, &payload("c1"));
    assert!(first.stdout.contains(r#""permission":"deny""#), "{first:?}");
    assert_eq!(repo.read(HOOKS), current);

    repo.write(HOOKS, &older);
    assert!(repo.ok(&["status"]).contains("Cursor hooks updated for this version of ratchet"));
    assert_eq!(repo.read(HOOKS), current);
    repo.write(HOOKS, &older);
    let fixed = repo.run(&["doctor", "--fix"]);
    assert!(fixed.combined().contains("updated cursor hooks for this version of ratchet"), "{}", fixed.combined());
    assert_eq!(repo.read(HOOKS), current);

    repo.ok(&["uninstall"]);
    assert!(!repo.dir.join(HOOKS).exists());
}
