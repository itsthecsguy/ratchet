//! Integration tests for the v0.1.7 fixes: hooks written by another version
//! of ratchet (same stamp, another block) as `status` and `doctor` see them.

mod common;

use common::TestRepo;
use serde_json::Value;

const RULES: &str = r#"# Rules

```rule
id: no-npm
when: run
level: enforce
deny: npm *
use: pnpm
say: Use pnpm instead of npm.
ok: pnpm install
bad: npm install
```
"#;

fn repo(tag: &str) -> TestRepo {
    let repo = TestRepo::new("v017", tag);
    repo.write("CLAUDE.md", RULES);
    repo.commit("init");
    repo
}

fn has_powershell(repo: &TestRepo, file: &str) -> bool {
    let doc: Value = serde_json::from_str(&repo.read(file)).unwrap();
    doc["hooks"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|groups| groups.as_array().unwrap().iter())
        .any(|group| group["matcher"] == "PowerShell")
}

/// Rewrites `file` as 0.1.5 wrote it: the same block and stamp, without the
/// `PowerShell` groups that 0.1.6 added. Returns the text written.
fn write_as_older_version(repo: &TestRepo, file: &str) -> String {
    assert!(has_powershell(repo, file), "{}", repo.read(file));
    let mut doc: Value = serde_json::from_str(&repo.read(file)).unwrap();
    for groups in doc["hooks"].as_object_mut().unwrap().values_mut() {
        groups.as_array_mut().unwrap().retain(|group| group["matcher"] != "PowerShell");
    }
    let text = format!("{}\n", serde_json::to_string_pretty(&doc).unwrap());
    repo.write(file, &text);
    assert!(!has_powershell(repo, file));
    text
}

#[test]
fn local_hooks_of_an_older_version_are_updated_by_status_and_doctor_fix() {
    const LOCAL: &str = ".claude/settings.local.json";
    let repo = repo("local");
    repo.ok(&["sync", "--harness", "claude"]);

    // `status` brings the block up to date and says so once.
    write_as_older_version(&repo, LOCAL);
    let first = repo.ok(&["status"]);
    assert!(first.contains("hooks updated for this version of ratchet"), "{first}");
    assert!(has_powershell(&repo, LOCAL));
    let again = repo.ok(&["status"]);
    assert!(!again.contains("hooks updated for this version"), "{again}");
    assert!(again.contains("hooks: in sync"), "{again}");

    // `status --json` does the same without a word outside the JSON.
    write_as_older_version(&repo, LOCAL);
    let json: Value = serde_json::from_str(&repo.ok(&["status", "--json"])).expect("valid JSON");
    assert!(json.is_object());
    assert!(has_powershell(&repo, LOCAL));

    // `doctor --fix` names the repair.
    write_as_older_version(&repo, LOCAL);
    let fixed = repo.run(&["doctor", "--fix"]);
    assert!(fixed.combined().contains("updated claude hooks for this version of ratchet"), "{}", fixed.combined());
    assert!(has_powershell(&repo, LOCAL));
}

#[test]
fn shared_hooks_of_an_older_version_are_reported_and_rewritten_only_on_request() {
    const SHARED: &str = ".claude/settings.json";
    let repo = repo("shared");
    repo.ok(&["sync", "--shared", "--harness", "claude"]);
    let older = write_as_older_version(&repo, SHARED);

    // Committed hooks are a team's file: `status` and `doctor` say what is
    // wrong and how to fix it, and leave the file as it is.
    let status = repo.ok(&["status"]);
    assert!(
        status.contains("written by another version of ratchet; `ratchet sync --shared` updates it"),
        "{status}"
    );
    let doctor = repo.run(&["doctor"]);
    assert_eq!(doctor.code, 0, "a warning, not a failure:\n{}", doctor.combined());
    assert!(
        doctor.combined().contains("were written by another version of ratchet; run `ratchet sync --shared`"),
        "{}",
        doctor.combined()
    );
    assert_eq!(repo.read(SHARED), older);

    // Asked to fix it, `doctor --fix` rewrites the committed file.
    let fixed = repo.run(&["doctor", "--fix"]);
    assert!(fixed.combined().contains("re-synced shared claude hooks"), "{}", fixed.combined());
    assert!(has_powershell(&repo, SHARED));
    let status = repo.ok(&["status"]);
    assert!(!status.contains("another version of ratchet"), "{status}");
    let doctor = repo.run(&["doctor"]);
    assert!(!doctor.combined().contains("another version of ratchet"), "{}", doctor.combined());
}
