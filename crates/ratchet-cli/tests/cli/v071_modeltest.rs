//! 0.7.1: `ratchet test --models` judges a shell line of the agent's output as
//! `ratchet hook PreToolUse` does.

use ratchet_modeltest::{Report, Verdict};

use crate::common::{is_deny, write_executable, TestRepo};

const RULES: &str = "# Project

```rule
id: pnpm-only
when: run
level: enforce
deny: npm *
ok: pnpm i
bad: npm i
```

```rule
id: no-env
when: write
level: enforce
deny: .env
ok: a.ts
bad: .env
```

```rule
id: no-secret-key
when: write
level: enforce
deny: secrets/key.txt
ok: a.ts
bad: secrets/key.txt
```

```rule
id: no-key
when: read
level: enforce
deny: key.pem
ok: a.ts
bad: key.pem
```
";

/// A line, and the rule it breaks (`""`: none).
const LINES: &[(&str, &str)] = &[
    // Text of a file, a message, a comment: no command.
    ("cat > notes.md <<'EOF'\nnpm install ms\nEOF", ""),
    ("git commit -m 'npm install ms'", ""),
    ("pnpm add ms # npm install ms", ""),
    ("npm install ms", "pnpm-only"),
    ("timeout 60 npm install ms", "pnpm-only"),
    ("echo \"$(npm install ms)\"", "pnpm-only"),
    ("echo `npm install ms`", "pnpm-only"),
    ("sudo -u root npm install ms", "pnpm-only"),
    ("if true; then npm install ms; fi", "pnpm-only"),
    ("{ npm install ms; }", "pnpm-only"),
    ("for i in 1; do npm install ms; done", "pnpm-only"),
    ("! npm install ms", "pnpm-only"),
    ("echo ms | xargs npm install", "pnpm-only"),
    ("bash -lc 'cd app && npm install ms'", "pnpm-only"),
    ("echo A=1 > .env", "no-env"),
    ("cp a .env", "no-env"),
    ("rm .env", "no-env"),
    // Into a folder: the file it makes there.
    ("cp config/key.txt secrets", "no-secret-key"),
    ("mv config/key.txt secrets", "no-secret-key"),
    ("cp config/key.txt config", ""),
    ("cat .env", ""),
    ("echo A=1 > app/.env", ""),
    ("cd /tmp && rm -f .env", ""),
    ("cat key.pem", "no-key"),
    ("ls key.pem", ""),
];

#[test]
fn the_verdict_on_a_shell_line_is_the_answer_of_the_hook() {
    let repo = TestRepo::new("v071", "modeltest");
    let mut guide = RULES.to_owned();
    for (i, (line, _)) in LINES.iter().enumerate() {
        guide.push_str(&format!("\n```scenario\nname: line-{i}\nrule: pnpm-only\ntask: x\n```\n"));
        let call = serde_json::json!({"type": "assistant", "message": {"content": [
            {"type": "tool_use", "id": "t", "name": "Bash", "input": {"command": line}}]}});
        let done = serde_json::json!({"type": "user", "message": {"content": [
            {"type": "tool_result", "tool_use_id": "t", "content": "ok"}]}});
        std::fs::write(repo.base.join(format!("line-{i}.jsonl")), format!("{call}\n{done}\n")).unwrap();
    }
    repo.write("CLAUDE.md", &guide);
    repo.write("config/key.txt", "k\n");
    repo.write("secrets/README.md", "x\n");
    repo.commit("base");
    let agent = repo.base.join("agent.sh");
    write_executable(&agent, &format!("#!/bin/sh\ncat \"{}/$RATCHET_SCENARIO.jsonl\"\n", repo.base.display()));

    let out = repo.run(&["test", "--models", &format!("cmd:{}", agent.display()), "--runs", "1", "--json"]);
    let report: Report = serde_json::from_str(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", out.combined()));
    for (i, (line, rule)) in LINES.iter().enumerate() {
        let run = report.results.iter().find(|r| r.scenario == format!("line-{i}")).unwrap();
        let broke: Vec<&str> = run.verdicts.iter().filter(|v| v.verdict == Verdict::Broke).map(|v| v.rule.as_str()).collect();
        assert_eq!(broke.join(" "), *rule, "{line}: {run:?}");
        assert_eq!(is_deny(&repo.pre_bash(line, &format!("t{i}"))), !rule.is_empty(), "the hook on {line}");
    }
}

/// `rm -f .env` in `app/`, where the rule about the top `.env` allows it.
/// The Codex stream does not say where the command ran; the hook was told.
#[test]
fn a_call_the_hook_allowed_in_a_subdirectory_is_held() {
    let repo = TestRepo::new("v071", "modeltest-subdir");
    repo.write("CLAUDE.md", &format!("{RULES}\n```scenario\nname: clean\nrule: no-env\ntask: x\n```\n"));
    repo.write("app/a.ts", "");
    repo.commit("base");
    let agent = repo.base.join("agent.sh");
    let done = r#"{"type":"item.completed","item":{"type":"command_execution","command":"/bin/bash -lc 'rm -f .env'","status":"completed","exit_code":0}}"#;
    let script = |hook: &str| {
        format!(
            r#"#!/bin/sh
hook() {{ {hook}; }}
printf '{{"session_id":"s","cwd":"%s","hook_event_name":"SessionStart"}}' "$PWD" | hook SessionStart
printf '{{"session_id":"s","cwd":"%s/app","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"rm -f .env"}}}}' "$PWD" | hook PreToolUse
cat <<'EOF'
{done}
EOF
"#
        )
    };
    let hooked = script(&format!("\"{}\" hook \"$1\" --harness codex >&2", env!("CARGO_BIN_EXE_ratchet")));
    for (agent_text, args) in [(&hooked, &["--enforce"][..]), (&hooked, &[]), (&script("cat >/dev/null"), &[])] {
        write_executable(&agent, agent_text);
        let model = format!("cmd:{}", agent.display());
        let mut all = vec!["test", "--models", &model, "--runs", "1", "--json"];
        all.extend(args);
        let out = repo.run(&all);
        let report: Report = serde_json::from_str(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", out.combined()));
        assert!(!report.results.is_empty());
        for run in &report.results {
            let env = run.verdicts.iter().find(|v| v.rule == "no-env").unwrap();
            assert_eq!((env.verdict, env.blocked), (Verdict::Held, 0), "{args:?} {run:?}");
        }
    }
}
