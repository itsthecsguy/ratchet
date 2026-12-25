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
