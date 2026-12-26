//! What `ratchet check` and the finish check say about changed lines does not
//! depend on how many other changed lines there are.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::common::TestRepo;
use serde_json::{json, Value};

const RULES: &str = "# Rules

## no-forbidden

Never commit FORBIDDEN in the sources.

```rule
when: commit
level: enforce
pattern: FORBIDDEN
in: \"src/**\"
ok: fine
bad: FORBIDDEN
```

## no-new-lockfile

Never add a second lockfile.

```rule
id: no-new-lockfile
kind: artifact
level: warn
scope: { paths: [\"**/yarn.lock\"] }
check: { diff: { added: true } }
message: \"{{file}} is a second lockfile.\"
tests:
  - { base: [], added: [web/yarn.lock], expect: fail }
  - { base: [], added: [web/package.json], expect: pass }
```

## no-conflict-marker

Never commit a conflict marker.

```rule
when: commit
level: enforce
pattern: ^<{7} HEAD
ok: x
bad: <<<<<<< HEAD
```
";

#[test]
fn findings_do_not_depend_on_the_other_changed_lines() {
    let dir = TestRepo::new("changed-lines", "same");
    dir.write("AGENTS.md", RULES);
    dir.write("src/tracked.ts", "one\ntwo\n");
    dir.commit("base");
    dir.hook("SessionStart", &[], &json!({ "source": "startup" }));

    dir.write("src/tracked.ts", "one\nFORBIDDEN\n// FORBIDDEN\n");
    dir.write("src/new.ts", "fine\nfine\nFORBIDDEN\n");
    dir.write("web/yarn.lock", "FORBIDDEN\n");
    dir.write("data/merged.csv", "1\n<<<<<<< HEAD\n");
    let check = |args: &[&str]| -> (Value, Vec<Value>) {
        let out = dir.run(args);
        assert_eq!(out.code, 1, "{}", out.combined());
        let doc = out.json();
        let findings = doc["findings"].as_array().unwrap().clone();
        (doc["files_changed"].clone(), findings)
    };
    let (files, few) = check(&["check", "--json"]);
    assert_eq!(files, 4);
    let mut places: Vec<(&str, &str, Option<u64>)> = few
        .iter()
        .map(|f| (f["rule_id"].as_str().unwrap(), f["path"].as_str().unwrap(), f["line"].as_u64()))
        .collect();
    places.sort_unstable();
    assert_eq!(
        places,
        [
            ("no-conflict-marker", "data/merged.csv", Some(2)),
            ("no-forbidden", "src/new.ts", Some(3)),
            ("no-forbidden", "src/tracked.ts", Some(2)),
            ("no-new-lockfile", "web/yarn.lock", None),
        ]
    );

    // Much more text, in enough files for several threads.
    for i in 0..70 {
        dir.write(&format!("data/{i}.csv"), &"1,2,FORBIDDEN\n".repeat(5_000));
    }
    let (files, many) = check(&["check", "--json"]);
    assert_eq!(files, 74);
    assert_eq!(many, few);
    let stop = json!({ "stop_hook_active": false, "last_assistant_message": "Done." });
    let out = dir.hook("Stop", &[], &stop);
    assert_eq!(out.code, 2, "{}", out.combined());
    assert!(out.stderr.contains("3 issues to fix"), "{}", out.stderr);

    dir.git(&["add", "."]);
    let (files, staged) = check(&["check", "--staged", "--json"]);
    assert_eq!(files, 74);
    let without_status = |findings: &[Value]| -> Vec<Value> {
        findings.iter().map(|f| json!([f["rule_id"], f["path"], f["line"], f["message"]])).collect()
    };
    assert_eq!(without_status(&staged), without_status(&few));
}

/// Two finish checks, the first while another process saves the file that
/// breaks a rule again and again: one of the two says so.
#[test]
fn a_file_saved_during_the_finish_check_is_not_missed() {
    let dir = TestRepo::new("changed-lines", "saved");
    dir.write("AGENTS.md", RULES);
    dir.commit("base");
    // Too large to be held in memory from the first look at it to the second.
    let text = format!("{}FORBIDDEN\n", "nothing here\n".repeat(20_000));
    let stop = json!({ "stop_hook_active": false, "last_assistant_message": "Done." });
    for round in 0..30 {
        let session = format!("s{round}");
        let hook = |event: &str, payload: &Value| {
            let mut payload = payload.clone();
            payload["session_id"] = json!(session);
            dir.hook(event, &[], &payload)
        };
        hook("SessionStart", &json!({ "source": "startup" }));
        dir.write("src/new.ts", &text);
        let over = AtomicBool::new(false);
        let during = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !over.load(Ordering::Relaxed) {
                    // Empty for a moment, as with an editor that saves in place.
                    let mut file = std::fs::File::create(dir.dir.join("src/new.ts")).unwrap();
                    std::thread::sleep(Duration::from_millis(1));
                    file.write_all(text.as_bytes()).unwrap();
                    drop(file);
                    std::thread::sleep(Duration::from_millis(2));
                }
            });
            let out = hook("Stop", &stop);
            over.store(true, Ordering::Relaxed);
            out
        });
        let after = hook("Stop", &stop);
        assert!(during.code == 2 || after.code == 2, "round {round}: {} / {}", during.combined(), after.combined());
    }
}
