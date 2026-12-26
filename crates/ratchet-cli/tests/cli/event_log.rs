//! `events.jsonl`: what `log` and `approve` read of it.

use std::fs;

use serde_json::{json, Value};

use crate::common::TestRepo;

const NO_DBG: &str = "ratchet: 1\nchecks:\n  - id: no-dbg\n    kind: artifact\n    from: { source: \"pack:x\", quote: \"x\" }\n    \
                      level: warn\n    check: { line: { pattern: \"dbg_x\" } }\n    message: \"no dbg\"\n    \
                      tests: { invalid: [\"dbg_x\"], valid: [\"other\"] }\n";

fn lines(log: &str) -> Vec<Value> {
    log.lines().filter_map(|line| serde_json::from_str(line).ok()).collect()
}

/// `log` reads the log from its end, and prints what a look at every line
/// gives: for each filter, over damaged lines, and with events that are older
/// than the ones below them.
#[test]
fn log_prints_what_a_look_at_every_line_gives() {
    let repo = TestRepo::new("event-log", "filters");
    repo.write(".ratchet/checks.yaml", NO_DBG);
    repo.ok(&["wrong", "no-dbg"]);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let (kinds, rules) = (["violation", "warn", "ask"], ["no-dbg", "r\u{e9}gle", "r2"]);
    let mut text = String::new();
    for i in 0..4000u64 {
        // In three of four hundreds the clock is days behind.
        let ts = if i / 100 % 4 == 3 { now - 60 } else { now - 200_000 + i };
        let of = |names: [&str; 3]| names[(i * 7 % 11) as usize % 3].to_owned();
        let rule = if i % 13 == 0 { Value::Null } else { of(rules).into() };
        let (kind, detail) = (of(kinds), format!("\u{e9} \"{i}\"\n"));
        // As `append_event` writes it, and with the time further on.
        let event = if i % 2 == 0 {
            json!({ "ts": ts, "kind": kind, "session_id": "s", "surface": "PreToolUse", "rule_id": rule, "detail": detail })
        } else {
            json!({ "kind": kind, "session_id": "s", "surface": "PreToolUse", "rule_id": rule, "detail": detail, "ts": ts })
        };
        text.push_str(&format!("{event}\n"));
        if i % 97 == 0 {
            text.push_str("not json\n\n");
        }
    }
    text.push_str("{\"ts\":1,\"kind\":\"wa");
    assert!(text.len() > 6 * 65_536);
    fs::write(repo.state_subdir().join("events.jsonl"), &text).unwrap();
    let all = lines(&text);
    assert_eq!(all.len(), 4000);

    for (rule, kind, since, limit) in [
        (None, None, None, 50),
        (None, None, None, 0),
        (None, None, None, 1),
        (None, None, None, 3999),
        (None, None, None, 100_000),
        (Some("r2"), None, None, 50),
        (Some("none-such"), None, None, 50),
        (Some("no-dbg"), Some("ask"), None, 700),
        (None, Some("warn"), Some("1h"), 50),
        (None, None, Some("1h"), 5000),
        (Some("r\u{e9}gle"), None, Some("30d"), 5000),
        (None, None, Some("0s"), 50),
    ] {
        let age = match since {
            Some("1h") => 3600,
            Some("0s") => 0,
            _ => 30 * 86_400,
        };
        let want: Vec<&Value> = all
            .iter()
            .rev()
            .filter(|e| rule.is_none_or(|id| e["rule_id"] == id) && kind.is_none_or(|kind| e["kind"] == kind))
            .filter(|e| e["ts"].as_u64().unwrap() + age >= now)
            .take(limit)
            .collect();
        let limit = limit.to_string();
        let mut args = vec!["log", "--limit", limit.as_str()];
        for (flag, value) in [("--rule", rule), ("--kind", kind), ("--since", since)] {
            args.extend(value.map(|value| [flag, value]).into_iter().flatten());
        }
        let shown = repo.ok(&args);
        args.push("--json");
        let doc: Value = serde_json::from_str(&repo.ok(&args)).unwrap();
        let got = doc["events"].as_array().unwrap();
        assert_eq!((got.len(), &doc["count"]), (want.len(), &want.len().into()), "{args:?}");
        for (got, want) in got.iter().zip(&want) {
            for key in ["ts", "kind", "rule_id", "surface", "session_id", "detail"] {
                assert_eq!(got[key], want[key], "{args:?}: {key}");
            }
        }
        if want.is_empty() {
            assert!(shown.starts_with("No events recorded"), "{args:?}: {shown}");
        } else {
            assert_eq!(shown.lines().count(), want.len(), "{args:?}");
        }
    }
}
