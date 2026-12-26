//! The state directory: event log, session records, overrides, breaker.
//!
//! Layout under `paths::state_dir(root)`:
//!
//! ```text
//! events.jsonl                 one `Event` per line
//! overrides.json               one `Overrides` object
//! sessions/<session-id>.jsonl  `SessionEntry` lines: base, evidence, stop, warned
//! sessions/<session-id>.fail   one byte appended per internal error (breaker)
//! sessions/<session-id>.open   one line per fail-open not yet labelled
//! manifest.json                what `init`/`sync` wrote, for `uninstall`
//! ```
//!
//! Appends are single `O_APPEND` writes of at most `MAX_APPEND_BYTES`; no
//! locks; a torn or unparseable line is ignored when reading. Session ids
//! are sanitised to `[A-Za-z0-9_-]` for file names.

mod breaker;
mod events;
mod io;
mod overrides;
mod session;

pub use breaker::{
    breaker_tripped, mark_config_shown, mark_replaced_shown, note_config_problem, note_healthy,
    note_replaced_rules, record_fail_open, take_label,
};
pub use events::{
    append_event, append_events, last_blocked_call, last_blocked_pre_tool_use, read_events, read_events_back,
    record_last_blocked, record_slow_hook, BlockedTarget, LastBlocked,
};
pub use io::{
    auto_sync_stamp_path, clear_auto_sync_stamp, now_millis, now_secs, remove_state,
    set_auto_sync_stamp, write_atomic, write_atomic_nosync, write_through_link,
};
pub use overrides::{
    active_waivers, add_waiver, clear_waivers, consume_waiver_batch, disabled, load_overrides,
    save_overrides, update_overrides,
};
pub use session::{
    append_session, clear_pending_deny_if_empty, has_pending_deny, known_warned, list_sessions, load_session,
    load_session_for_call, load_session_since, mark_session_notice_shown, note_session_notice_once,
    note_session_notice_with_warned, note_warned, prune_sessions, record_self_correction_if_pending,
    record_session_deny, session_exists, SessionNoticeKind,
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::ops::ControlFlow;
    use std::time::Duration;

    use ratchet_core::types::{
        Event, EventKind, Overrides, SessionEntry, SessionRecord, SessionState, StopRecord,
        TestEvidence, Waiver, MAX_APPEND_BYTES, MAX_RECENT_DENIES,
    };

    use super::events::{
        append_events_rotating, maybe_rotate_events, prune_events, EVENTS_FILE, EVENTS_LOCK_FILE, EVENTS_LOCK_STALE_SECS,
    };
    use super::io::{read_lines_back, read_log, session_file, APPENDS, BACK_BLOCK_BYTES, READ_BACK};
    use super::overrides::OVERRIDES_FILE;
    use super::*;
    use crate::testutil::temp_dir;

    fn event(detail: &str) -> Event {
        Event {
            ts: 1,
            kind: EventKind::Violation,
            session_id: "s".into(),
            surface: "PreToolUse".into(),
            rule_id: Some("pnpm-only".into()),
            detail: detail.into(),
            duration_ms: None,
        }
    }

    #[test]
    fn events_round_trip_and_survive_a_torn_line() {
        let dir = temp_dir("state-events").join("nested/state");
        assert!(read_events(&dir).unwrap().is_empty());
        append_event(&dir, &event("npm i")).unwrap();
        append_event(&dir, &event("npm ci")).unwrap();
        // A torn last line and a foreign line in the middle.
        let path = dir.join(EVENTS_FILE);
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("not json\n{\"ts\":3,\"kind\":\"viol");
        fs::write(&path, text).unwrap();
        let events = read_events(&dir).unwrap();
        assert_eq!(events, vec![event("npm i"), event("npm ci")]);
        // The next append starts on the torn line; later ones are intact.
        append_event(&dir, &event("a")).unwrap();
        append_event(&dir, &event("b")).unwrap();
        let events = read_events(&dir).unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[2], event("b"));
    }

    #[test]
    fn long_details_are_cut_to_the_append_limit() {
        let dir = temp_dir("state-long");
        append_event(&dir, &event(&"é\"\\".repeat(20_000))).unwrap();
        let text = fs::read_to_string(dir.join(EVENTS_FILE)).unwrap();
        assert!(text.len() <= MAX_APPEND_BYTES);
        let events = read_events(&dir).unwrap();
        assert_eq!(events.len(), 1);
        assert!(!events[0].detail.is_empty());
    }

    #[test]
    fn session_file_folds_and_ids_are_sanitised() {
        let dir = temp_dir("state-session");
        let id = "../../etc/x y";
        assert_eq!(load_session(&dir, id).unwrap(), SessionState::default());
        let record = SessionRecord { session_id: id.into(), base: "abc".into(), started_at: 5, started_at_ms: 0, late: false };
        append_session(&dir, id, &SessionEntry::Base(record.clone())).unwrap();
        append_session(&dir, id, &SessionEntry::Base(SessionRecord { base: "zzz".into(), ..record.clone() })).unwrap();
        let evidence = TestEvidence { ts: 6, command: "pnpm test".into(), family: "pnpm test".into(), success: true, ..Default::default() };
        append_session(&dir, id, &SessionEntry::Evidence(evidence.clone())).unwrap();
        append_session(&dir, id, &SessionEntry::Warned { key: "r1".into() }).unwrap();
        append_session(
            &dir,
            id,
            &SessionEntry::Stop(StopRecord { ts: 7, digest: "d".into(), rule_ids: vec![], blocked: true, block_key: Some("k".into()), block_keys: vec![], continued: false }),
        )
        .unwrap();
        let state = load_session(&dir, id).unwrap();
        assert_eq!(state.record, Some(record));
        assert_eq!(state.evidence, vec![evidence]);
        assert!(state.warned.contains("r1") && state.blocked_keys.contains("k"));
        assert_eq!(list_sessions(&dir).unwrap(), vec!["______etc_x_y".to_owned()]);
        assert!(dir.join("sessions/______etc_x_y.jsonl").is_file());

        // Corrupt content is skipped, not an error.
        fs::write(session_file(&dir, "bad", "jsonl"), b"\xff\xfe\n{}\n[1,2]\n{\"type\":\"nope\"}\n").unwrap();
        assert_eq!(load_session(&dir, "bad").unwrap(), SessionState::default());

        // An oversized evidence command is cut, not dropped.
        let long = TestEvidence { command: "x".repeat(10_000), ..Default::default() };
        append_session(&dir, "long", &SessionEntry::Evidence(long)).unwrap();
        assert_eq!(load_session(&dir, "long").unwrap().evidence[0].command.len(), 512);
    }

    /// A line read by its tag is what serde makes of it, whatever the kind and
    /// also when it is damaged; and what a tool call loads is the session
    /// without its test runs and Stops.
    #[test]
    fn session_lines_read_by_their_tag_are_the_same_entries() {
        let dir = temp_dir("state-tags");
        let record = SessionRecord { session_id: "s".into(), base: "abc".into(), started_at: 5, started_at_ms: 5001, late: true };
        let evidence = TestEvidence {
            ts: 6,
            command: "pnpm test \"a\\b\"\n\u{e9}".into(),
            family: "pnpm test".into(),
            success: true,
            piped: true,
            digests: [("r".to_owned(), "d".to_owned())].into(),
            ..Default::default()
        };
        let stop = StopRecord {
            ts: 7,
            digest: "d".into(),
            rule_ids: vec!["r".into()],
            blocked: true,
            block_key: Some("k".into()),
            block_keys: vec!["k2".into()],
            continued: true,
        };
        let text = |s: &str| s.to_owned();
        let entries = [
            SessionEntry::Base(record),
            SessionEntry::Evidence(evidence),
            SessionEntry::Stop(stop),
            SessionEntry::Warned { key: text("a \"quoted\" key") },
            SessionEntry::Rebase { base: text("def"), ts: 8 },
            SessionEntry::Deny { rule_id: text("r"), subject: text("npm i"), tool_kind: text("bash"), ts: 9 },
            SessionEntry::Deny { rule_id: text("r2"), subject: text(".env"), tool_kind: text("write"), ts: 9 },
            SessionEntry::SelfCorrected { tool_kind: text("bash"), ts: 10 },
            SessionEntry::Approved { rule_id: text("r2"), subject: text(".env"), tool_kind: text("write"), ts: 11 },
        ];
        // Every kind there is: a new one belongs in the list above.
        for entry in &entries {
            match entry {
                SessionEntry::Base(_) | SessionEntry::Evidence(_) | SessionEntry::Stop(_) | SessionEntry::Warned { .. } => {}
                SessionEntry::Rebase { .. } | SessionEntry::Deny { .. } => {}
                SessionEntry::SelfCorrected { .. } | SessionEntry::Approved { .. } => {}
            }
            append_session(&dir, "s", entry).unwrap();
        }
        let path = session_file(&dir, "s", "jsonl");
        let whole = fs::read_to_string(&path).unwrap();
        // Lines without the optional fields, with the tag elsewhere, with an
        // unknown field or tag, of the wrong type, twice in one, and torn.
        let mut lines: Vec<String> = whole.lines().map(str::to_owned).collect();
        lines.extend(
            [
                r#"{"type":"deny","rule_id":"r","subject":"x"}"#,
                r#"{"type":"self_corrected"}"#,
                r#"{"key":"later","type":"warned"}"#,
                r#"{"type":"warned","key":"k","more":[1,{"a":2}]}"#,
                r#"{"type":"warned"}"#,
                r#"{"type":"warned","key":3}"#,
                r#"{"type":"deny","rule_id":"r"}"#,
                r#"{"type":"deny","rule_id":"r","subject":"x","ts":-1}"#,
                r#"{"type":"evidence","ts":1}"#,
                r#"{"type":"nope","key":"k"}"#,
                r#"{"type":""}"#,
                r#"{"type":"warned"#,
                r#"{ "type" : "warned", "key" : "spaced" }"#,
            ]
            .map(str::to_owned),
        );
        for line in whole.lines() {
            lines.push(format!("{line}{line}"));
            lines.push(line[..line.len() - 3].to_owned());
        }
        for line in &lines {
            let plain: Vec<SessionEntry> = serde_json::from_str(line).into_iter().collect();
            fs::write(&path, format!("{line}\n")).unwrap();
            let want = SessionState::from_entries(plain.clone());
            assert_eq!(load_session(&dir, "s").unwrap(), want, "{line}");
            let call = SessionState::from_entries(
                plain.into_iter().filter(|e| !matches!(e, SessionEntry::Evidence(_) | SessionEntry::Stop(_))),
            );
            assert_eq!(load_session_for_call(&dir, "s").unwrap(), call, "{line}");
        }

        fs::write(&path, &whole).unwrap();
        let all = load_session(&dir, "s").unwrap();
        assert_eq!(all, SessionState::from_entries(entries));
        assert!(!all.evidence.is_empty() && !all.stops.is_empty() && !all.blocked_keys.is_empty());
        let want = SessionState { evidence: Vec::new(), stops: Vec::new(), blocked_keys: Default::default(), ..all };
        assert_eq!(load_session_for_call(&dir, "s").unwrap(), want);
    }

    #[test]
    fn known_warned_keys_are_those_of_a_session_that_exists() {
        let dir = temp_dir("state-warned");
        let known = |keys: &[&str]| keys.iter().map(|k| (*k).to_owned()).collect::<std::collections::BTreeSet<_>>();
        assert_eq!(known_warned(&dir, "s"), known(&[]));
        append_session(&dir, "s", &SessionEntry::Warned { key: "a".into() }).unwrap();
        note_warned(&dir, "s", ["a", "two\nlines", "b"]);
        note_warned(&dir, "s", []);
        assert_eq!(known_warned(&dir, "s"), known(&["a", "b"]));
        // A key cut short is not that shorter key.
        let list = session_file(&dir, "s", "warned");
        fs::write(&list, "a\nno-npm").unwrap();
        assert_eq!(known_warned(&dir, "s"), known(&["a"]));
        // The session file is gone: nothing was said in this session.
        fs::remove_file(session_file(&dir, "s", "jsonl")).unwrap();
        assert_eq!(known_warned(&dir, "s"), known(&[]));
        assert!(!list.exists());
        append_session(&dir, "s", &SessionEntry::Warned { key: "b".into() }).unwrap();
        assert_eq!(known_warned(&dir, "s"), known(&[]));
    }

    #[test]
    fn prune_removes_only_old_files() {
        let dir = temp_dir("state-prune");
        append_session(&dir, "s1", &SessionEntry::Warned { key: "a".into() }).unwrap();
        assert_eq!(prune_sessions(&dir, 14).unwrap(), 0);
        assert_eq!(list_sessions(&dir).unwrap().len(), 1);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(prune_sessions(&dir, 0).unwrap(), 1);
        assert!(list_sessions(&dir).unwrap().is_empty());
        assert_eq!(prune_sessions(&temp_dir("state-prune-missing"), 0).unwrap(), 0);
    }

    #[test]
    fn overrides_round_trip_and_tolerate_corruption() {
        let dir = temp_dir("state-overrides");
        assert_eq!(load_overrides(&dir), Overrides::default());
        let mut o = Overrides::default();
        o.wrong.insert("pnpm-only".into());
        o.disabled = true;
        save_overrides(&dir, &o).unwrap();
        assert_eq!(load_overrides(&dir), o);
        assert!(disabled(&dir));
        o.disabled = false;
        save_overrides(&dir, &o).unwrap();
        assert!(!disabled(&dir));
        fs::write(dir.join(OVERRIDES_FILE), b"{ not json").unwrap();
        assert_eq!(load_overrides(&dir), Overrides::default());
    }

    #[test]
    fn breaker_trips_at_three_and_disables_after_three_sessions() {
        let dir = temp_dir("state-breaker");
        assert!(!breaker_tripped(&dir, "s1"));
        record_fail_open(&dir, "s1", "Stop", "git: deadline\nexceeded", None);
        record_fail_open(&dir, "s1", "Stop", "again", None);
        assert!(!breaker_tripped(&dir, "s1"));
        record_fail_open(&dir, "s1", "PreToolUse", "third", None);
        assert!(breaker_tripped(&dir, "s1"));
        assert!(!breaker_tripped(&dir, "s2"));
        assert_eq!(load_overrides(&dir).tripped_sessions, 1);
        let events = read_events(&dir).unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.kind == EventKind::FailOpen));
        assert_eq!(events[0].detail, "git: deadline exceeded");

        // The label is taken once per session.
        assert_eq!(take_label(&dir, "s1"), Some(3));
        assert_eq!(take_label(&dir, "s1"), None);
        record_fail_open(&dir, "s1", "Stop", "fourth", None);
        assert_eq!(take_label(&dir, "s1"), None);
        assert_eq!(take_label(&dir, "clean"), None);

        // A healthy session resets the run; three in a row disable.
        note_healthy(&dir, &load_overrides(&dir));
        assert_eq!(load_overrides(&dir).tripped_sessions, 0);
        for s in ["a", "b", "c"] {
            assert!(!disabled(&dir));
            for _ in 0..3 {
                record_fail_open(&dir, s, "Stop", "x", None);
            }
        }
        assert!(disabled(&dir) && load_overrides(&dir).disabled);

        remove_state(&dir).unwrap();
        remove_state(&dir).unwrap();
        assert!(!dir.exists());
    }

    /// Review finding: two handlers failing on one tool call counted twice
    /// toward the breaker; an invalid checks.yaml counted at all.
    #[test]
    fn one_call_counts_once_and_config_problems_never_trip() {
        let dir = temp_dir("state-dedup");
        record_fail_open(&dir, "s", "PreToolUse", "x", Some("toolu_1"));
        record_fail_open(&dir, "s", "PreToolUse", "x", Some("toolu_1"));
        record_fail_open(&dir, "s", "PreToolUse", "x", Some("toolu_2"));
        assert!(!breaker_tripped(&dir, "s"));
        assert_eq!(read_events(&dir).unwrap().len(), 2);
        record_fail_open(&dir, "s", "PreToolUse", "x", Some("toolu_3"));
        assert!(breaker_tripped(&dir, "s"));

        let dir = temp_dir("state-config");
        // The line stays due until a handler that can show it marks it.
        for _ in 0..10 {
            assert!(note_config_problem(&dir, "c", "PreToolUse", "invalid YAML"));
        }
        assert!(mark_config_shown(&dir, "c"));
        assert!(!note_config_problem(&dir, "c", "Stop", "invalid YAML"));
        assert!(note_config_problem(&dir, "c2", "Stop", "invalid YAML"));
        assert!(!breaker_tripped(&dir, "c") && !disabled(&dir));
        assert_eq!(load_overrides(&dir), Overrides::default());
        let events = read_events(&dir).unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.kind == EventKind::Deferral && e.detail == "rules: invalid YAML"));
    }

    #[test]
    fn session_notice_once_covers_all_notice_kinds_without_relogging() {
        let dir = temp_dir("state-notices");
        for (kind, prefix) in [
            (SessionNoticeKind::Config, "rules: "),
            (SessionNoticeKind::PersonalReplaced, "personal-rule-replaced: "),
            (SessionNoticeKind::PersonalLocked, "personal-rule-locked: "),
            (SessionNoticeKind::StaleHooks, "stale-hooks: "),
        ] {
            assert!(note_session_notice_once(&dir, "s1", "PreToolUse", kind, "detail line"));
            assert!(note_session_notice_once(&dir, "s1", "PreToolUse", kind, "detail line"));
            assert!(mark_session_notice_shown(&dir, "s1", kind));
            assert!(!note_session_notice_once(&dir, "s1", "Stop", kind, "detail line"));
            let events = read_events(&dir).unwrap();
            assert_eq!(
                events.iter().filter(|e| e.detail == format!("{prefix}detail line")).count(),
                1,
                "kind {kind:?} must log once"
            );
        }
    }

    #[test]
    fn write_atomic_nosync_replaces_atomically_without_leaving_temp_files() {
        let dir = temp_dir("state-nosync");
        let path = dir.join("ephemeral.json");
        write_atomic_nosync(&path, b"{\"v\":1}\n").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"{\"v\":1}\n");
        write_atomic_nosync(&path, b"{\"v\":2}\n").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"{\"v\":2}\n");
        let entries: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn events_rotate_when_approaching_limit() {
        let dir = temp_dir("state-rotate");
        for i in 0..30 {
            let mut ev = event(&format!("detail-{i:03}-{}", "x".repeat(40)));
            ev.ts = i as u64 + 1;
            append_event(&dir, &ev).unwrap();
        }
        let before = read_events(&dir).unwrap();
        assert_eq!(before.len(), 30);
        let size_before = fs::metadata(dir.join(EVENTS_FILE)).unwrap().len();
        assert!(size_before > 1024);

        // Prune oldest half when over threshold.
        maybe_rotate_events(&dir, 1024);
        let after = read_events(&dir).unwrap();
        let size_after = fs::metadata(dir.join(EVENTS_FILE)).unwrap().len();
        assert!(size_after < size_before, "size should shrink: {size_after} < {size_before}");
        assert!(!after.is_empty() && after.len() < before.len(), "kept newest half: {}", after.len());
        // The newest event is preserved intact.
        assert_eq!(after.last(), before.last());
        // Monotonic timestamps preserved.
        assert!(after.windows(2).all(|w| w[0].ts < w[1].ts));
    }

    /// Other hooks do not wait while one prunes the log.
    #[test]
    fn events_written_while_the_log_is_pruned_are_kept() {
        let dir = temp_dir("state-prune-meanwhile");
        let path = dir.join(EVENTS_FILE);
        let at = |ts: u64| Event { ts, ..event(&"x".repeat(200)) };
        let kept = || read_events(&dir).unwrap().iter().map(|e| e.ts).collect::<Vec<_>>();
        let line = |ts: u64| serde_json::to_string(&at(ts)).unwrap() + "\n";
        // At the first call the new file can still take the lines, at the
        // second one the look at the log is over. Each ends within a line.
        for keep_open in [true, false] {
            fs::write(&path, (0..100).map(line).collect::<String>() + &line(100)[..50]).unwrap();
            let old = std::cell::RefCell::new(fs::File::options().append(true).open(&path).unwrap());
            let write = |text: &str| std::io::Write::write_all(&mut *old.borrow_mut(), text.as_bytes()).unwrap();
            let mut call = 0;
            prune_events(&path, keep_open, || {
                call += 1;
                let (from, to) = [(100, 140), (140, 200)][call - 1];
                write(&line(from)[50..]);
                (from + 1..to).for_each(|ts| write(&line(ts)));
                write(&line(to)[..50]);
            })
            .unwrap();
            let last = if keep_open { 200 } else { 140 };
            assert_eq!(kept(), (51..last).collect::<Vec<_>>());
            assert!(fs::read(&path).unwrap().ends_with(b"\n"), "no part of a line");
        }
        // Another one has pruned it first and gone on: that file stays.
        fs::write(&path, (0..100).map(line).collect::<String>()).unwrap();
        let mut first = true;
        prune_events(&path, true, || {
            if std::mem::take(&mut first) {
                prune_events(&path, true, || ()).unwrap();
                append_event(&dir, &at(100)).unwrap();
            }
        })
        .unwrap();
        assert_eq!(kept(), (51..101).collect::<Vec<_>>());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "no temporary file is left");
    }

    /// Two that prune at once could each replace the other's file, with what
    /// was appended to it.
    #[test]
    fn one_hook_at_a_time_prunes_the_log() {
        let dir = temp_dir("state-prune-lock");
        let (path, lock) = (dir.join(EVENTS_FILE), dir.join(EVENTS_LOCK_FILE));
        append_events(&dir, (0..100).map(|ts| Event { ts, ..event("npm i") })).unwrap();
        let full = fs::read(&path).unwrap();
        fs::write(&lock, "").unwrap();
        maybe_rotate_events(&dir, 1024);
        assert!(fs::read(&path).unwrap() == full);
        assert!(lock.exists(), "the lock is another hook's");
        // One left behind, also by a clock that was ahead, is taken over.
        let stale = Duration::from_secs(EVENTS_LOCK_STALE_SECS + 1);
        let now = std::time::SystemTime::now();
        for taken in [now - stale, now + 2 * stale] {
            fs::write(&path, &full).unwrap();
            fs::write(&lock, "").unwrap();
            fs::File::options().write(true).open(&lock).unwrap().set_modified(taken).unwrap();
            maybe_rotate_events(&dir, 1024);
            assert_eq!(read_events(&dir).unwrap().len(), 49);
            assert!(!lock.exists());
        }
        // A log that is small enough costs no lock.
        maybe_rotate_events(&dir, 1 << 20);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    /// Numbers that are the same in every run.
    fn numbers(mut seed: u64) -> impl FnMut(usize) -> usize {
        move |below| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % below
        }
    }

    /// Every line, wherever the blocks end: in a line, on its newline, in a
    /// character, or many times in one line.
    #[test]
    fn the_lines_from_the_end_are_the_lines_from_the_start() {
        let path = temp_dir("state-back-lines").join("log");
        let mut next = numbers(7);
        let back = |block: usize| {
            let mut lines: Vec<Vec<u8>> = Vec::new();
            read_lines_back(&path, block, |line| {
                lines.push(line.to_vec());
                ControlFlow::Continue(())
            })
            .unwrap();
            lines.reverse();
            lines
        };
        assert_eq!(back(8), Vec::<Vec<u8>>::new(), "no file");
        for round in 0..300 {
            let mut text = String::new();
            for _ in 0..next(12) {
                let long = if next(8) == 0 { 200 } else { 20 };
                text.push_str(&"a\u{e9}\u{1f980}".repeat(next(long)));
                text.push_str(["\n", "\n", "\r\n", "\n\n", ""][next(5)]);
            }
            fs::write(&path, &text).unwrap();
            let want: Vec<&[u8]> = text.as_bytes().split(|b| *b == b'\n').collect();
            for block in [1, 2, 3, 7, 16, 64, 1000, 1 << 20] {
                assert_eq!(back(block), want, "round {round}, block {block}: {text:?}");
            }
        }
    }

    /// The events are those of `read_events`, newest first, also of a damaged
    /// log and one whose clock was set back; and they stop where asked.
    #[test]
    fn the_events_from_the_end_are_those_of_the_whole_log() {
        let dir = temp_dir("state-back-events");
        let mut next = numbers(11);
        let back = |since: u64, most: usize| {
            let mut events = Vec::new();
            read_events_back(&dir, since, |event| {
                events.push(event);
                if events.len() < most { ControlFlow::Continue(()) } else { ControlFlow::Break(()) }
            })
            .unwrap();
            events
        };
        assert!(back(0, 9).is_empty());
        let mut text = Vec::new();
        while text.len() < 5 * BACK_BLOCK_BYTES {
            let mut ev = event(&"x\u{e9}\"\\\n".repeat(next(60)));
            ev.ts = 1000 + next(500) as u64;
            let line = serde_json::to_string(&ev).unwrap();
            let ts = ev.ts;
            text.extend_from_slice(match next(14) {
                0 => "not json".into(),
                1 => line[..next(line.len()).min(20)].to_owned(),
                2 => format!(r#"{{ "kind":"warn", "ts" : {ts} }}"#),
                3 => format!(r#"{{"ts":{ts},"kind":"nope"}}"#),
                4 => format!(r#"{{"ts":{ts}.5,"kind":"warn"}}"#),
                5 => format!(r#"{{"ts":{ts},"kind":"warn","ts":1}}"#),
                6 => r#"{"ts":99999999999999999999999,"kind":"warn"}"#.into(),
                7 => format!("{line}\r"),
                _ => line,
            }.as_bytes());
            text.extend_from_slice(if next(40) == 0 { b"\xff\xc3\n" } else { b"\n" });
        }
        for tail in ["", "{\"ts\":1400,\"kind\":\"viol", "{\"ts\":1400,\"kind\":\"warn\"}"] {
            fs::write(dir.join(EVENTS_FILE), [&text, tail.as_bytes()].concat()).unwrap();
            let mut all = read_events(&dir).unwrap();
            all.reverse();
            assert!(all.len() > 500);
            for since in [0, 1000, 1250, 1499, 1500] {
                let want: Vec<Event> = all.iter().filter(|e| e.ts >= since).cloned().collect();
                assert_eq!(back(since, usize::MAX), want, "since {since}");
                for most in [1, 2, 50] {
                    assert_eq!(back(since, most), want[..most.min(want.len())], "since {since}, {most} events");
                }
            }
        }
    }

    #[test]
    fn the_newest_events_cost_no_read_of_the_whole_log() {
        let dir = temp_dir("state-back-cost");
        let line = serde_json::to_string(&event(&"x".repeat(100))).unwrap() + "\n";
        fs::write(dir.join(EVENTS_FILE), line.repeat(4_000_000 / line.len())).unwrap();
        let read = |run: &dyn Fn()| {
            READ_BACK.with(|read| read.set(0));
            run();
            READ_BACK.with(std::cell::Cell::get)
        };
        let block = BACK_BLOCK_BYTES as u64;
        assert_eq!(read(&|| read_events_back(&dir, 0, |_| ControlFlow::Break(())).unwrap()), block);
        // Every other event is of the same second as the blocked call.
        assert!(read(&|| assert!(last_blocked_call(&dir).unwrap().is_some())) > 3_900_000);
        let mut newest = event("npm i");
        newest.ts = 100;
        append_event(&dir, &newest).unwrap();
        assert_eq!(read(&|| assert_eq!(last_blocked_call(&dir).unwrap().unwrap().detail, "npm i")), block);
    }

    /// The errors are those of a read of the whole file.
    #[test]
    fn a_log_that_cannot_be_read_from_the_end_is_an_error() {
        let dir = temp_dir("state-back-errors");
        let path = dir.join(EVENTS_FILE);
        let back = || read_events_back(&dir, 0, |_| ControlFlow::Continue(())).map_err(|e| e.to_string());
        fs::create_dir(&path).unwrap();
        assert_eq!(back(), read_log(&path).map(|_| ()).map_err(|e| e.to_string()));
        assert!(back().is_err() && last_blocked_call(&dir).is_err());
        fs::remove_dir(&path).unwrap();
        fs::File::create(&path).unwrap().set_len(super::io::MAX_LOG_BYTES + 1).unwrap();
        assert_eq!(back(), read_log(&path).map(|_| ()).map_err(|e| e.to_string()));
        assert!(back().unwrap_err().contains("too large"));
    }

    /// The rules of a blocked call are looked for from the end of the log down
    /// to the first event more than a second older, whatever that event is.
    #[test]
    fn the_rules_of_the_last_blocked_call_end_at_the_first_older_event() {
        let dir = temp_dir("state-last-window");
        let blocked = |ts: u64, rule: &str| Event { ts, rule_id: Some(rule.into()), ..event("npm i") };
        let warn = |ts: u64| Event { ts, kind: EventKind::Warn, surface: "Stop".into(), ..event("src/a.ts:1") };
        let rules = |events: &[Event]| {
            let _ = fs::remove_file(dir.join(EVENTS_FILE));
            for ev in events {
                append_event(&dir, ev).unwrap();
            }
            let last = last_blocked_call(&dir).unwrap().unwrap();
            assert_eq!(last.last_rule.as_deref(), Some("z"));
            (last.rule_id, last.rules.join(" "))
        };
        let one = |id: &str| Some(id.to_owned());
        assert_eq!(rules(&[blocked(8, "a"), blocked(9, "c"), blocked(9, "b"), blocked(10, "z")]), (None, "b c z".into()));
        assert_eq!(rules(&[blocked(8, "a"), blocked(10, "z")]), (one("z"), "z".into()));
        // An event of any kind ends it, and one from a clock ahead does not.
        assert_eq!(rules(&[blocked(10, "a"), warn(8), blocked(10, "z")]), (one("z"), "z".into()));
        assert_eq!(rules(&[blocked(10, "a"), warn(99), blocked(10, "z"), warn(99)]), (None, "a z".into()));
        // The clock was set back after the call: the window ends above it.
        assert_eq!(rules(&[blocked(10, "a"), blocked(10, "z"), warn(3)]), (one("z"), String::new()));
    }

    /// Events written together are the bytes of events written one by one.
    #[test]
    fn events_written_together_are_the_same_lines_in_fewer_appends() {
        let (one, all) = (temp_dir("state-one-by-one"), temp_dir("state-together"));
        let mut next = numbers(3);
        let mut events: Vec<Event> = (0..2000)
            .map(|i| event(&format!("src/{i}.ts:{}{}", next(900), "\u{e9}\"".repeat(if next(50) == 0 { next(9000) } else { 0 }))))
            .collect();
        // No cut of the detail makes this line fit: it alone is not written.
        events[1000].session_id = "s".repeat(MAX_APPEND_BYTES);
        let failed = events.iter().filter(|ev| append_event(&one, ev).is_err()).count();
        assert_eq!(failed, 1);
        APPENDS.with(|sizes| sizes.borrow_mut().clear());
        assert!(append_events(&all, events.iter().cloned()).is_err());
        let sizes = APPENDS.with(|sizes| sizes.borrow().clone());
        let bytes = fs::read(all.join(EVENTS_FILE)).unwrap();
        assert!(bytes == fs::read(one.join(EVENTS_FILE)).unwrap());
        assert_eq!(read_events(&all).unwrap().len(), 1999);
        assert!(sizes.iter().all(|size| *size <= MAX_APPEND_BYTES));
        assert!(sizes.len() < 1999 / 10, "{} appends", sizes.len());
        // Whole lines in each.
        let mut end = 0;
        assert!(sizes.iter().all(|size| {
            end += size;
            bytes[end - 1] == b'\n'
        }));

        append_events(&all.join("none"), []).unwrap();
        assert!(!all.join("none").exists());
        append_events(&all.join("new/state"), [event("a"), event("b")]).unwrap();
        assert_eq!(read_events(&all.join("new/state")).unwrap(), [event("a"), event("b")]);
    }

    /// More events than the log may hold: it is pruned on the way, and the
    /// newest are kept.
    #[test]
    fn events_written_together_rotate_the_log_on_the_way() {
        let dir = temp_dir("state-together-rotate");
        let events = (0..20_000u64).map(|ts| Event { ts, ..event("src/a.ts:1") });
        append_events_rotating(&dir, events, 100_000).unwrap();
        assert!(fs::metadata(dir.join(EVENTS_FILE)).unwrap().len() < 100_000);
        let kept: Vec<u64> = read_events(&dir).unwrap().iter().map(|e| e.ts).collect();
        assert!(kept.len() > 200, "{}", kept.len());
        assert_eq!(kept, (20_000 - kept.len() as u64..20_000).collect::<Vec<_>>());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    /// Several writers at once: every line is whole and there, and those of
    /// one writer are in its order.
    #[test]
    fn events_written_together_by_several_at_once_are_all_whole() {
        let dir = temp_dir("state-together-race");
        std::thread::scope(|scope| {
            for writer in 0..6 {
                let dir = &dir;
                scope.spawn(move || {
                    let of = |ts: u64| Event { ts, session_id: format!("w{writer}"), ..event(&"x".repeat(ts as usize % 700)) };
                    for batch in 0..10 {
                        append_events(dir, (0..200).map(|i| of(batch * 1000 + i))).unwrap();
                        append_event(dir, &of(batch * 1000 + 200)).unwrap();
                    }
                });
            }
        });
        let events = read_events(&dir).unwrap();
        assert_eq!(events.len(), 6 * 10 * 201);
        assert_eq!(fs::read_to_string(dir.join(EVENTS_FILE)).unwrap().lines().count(), events.len());
        for writer in 0..6 {
            let id = format!("w{writer}");
            let own: Vec<u64> = events.iter().filter(|e| e.session_id == id).map(|e| e.ts).collect();
            assert_eq!(own.len(), 2010);
            assert!(own.is_sorted());
        }
    }

    #[test]
    fn unwritable_state_never_panics() {
        // A file where the directory should be.
        let base = temp_dir("state-unwritable");
        let dir = base.join("file");
        fs::write(&dir, b"x").unwrap();
        record_fail_open(&dir, "s", "Stop", "x", None);
        assert!(append_event(&dir, &event("x")).is_err());
        assert!(append_events(&dir, [event("x")]).is_err());
        assert!(!breaker_tripped(&dir, "s"));
        assert_eq!(take_label(&dir, "s"), None);
        assert_eq!(load_overrides(&dir), Overrides::default());
    }

    #[test]
    fn session_deny_repeat_cap_and_self_correction() {
        let dir = temp_dir("state-antiloop").join("state");
        // Clean pass on nonexistent session: 0 self-corrections and no state created.
        assert!(!session_exists(&dir, "s1"));
        assert_eq!(record_self_correction_if_pending(&dir, "s1", "bash").unwrap(), 0);
        assert!(!dir.exists(), "clean pass must not create state dir");

        // 1st deny: attempt #1, repeat_blocks = 0.
        assert_eq!(record_session_deny(&dir, "s1", "pnpm-only", "npm   install  lodash", "bash").unwrap(), 1);
        let s = load_session(&dir, "s1").unwrap();
        assert_eq!(s.repeat_blocks, 0);
        assert_eq!(s.self_corrected, 0);
        assert_eq!(s.recent_denies.len(), 1);
        assert_eq!(s.recent_denies[0].subject, "npm install lodash");
        assert_eq!(s.deny_count("pnpm-only", "npm install lodash"), 1);

        // 2nd & 3rd identical deny (whitespace-normalized): attempt #2/#3, repeat_blocks increments.
        assert_eq!(record_session_deny(&dir, "s1", "pnpm-only", "npm install lodash", "bash").unwrap(), 2);
        assert_eq!(record_session_deny(&dir, "s1", "pnpm-only", "npm  install lodash", "bash").unwrap(), 3);
        let s = load_session(&dir, "s1").unwrap();
        assert_eq!(s.repeat_blocks, 2);
        assert_eq!(s.deny_count("pnpm-only", "npm install lodash"), 3);

        // Different tool kind ("write") must NOT self-correct a pending "bash" deny.
        assert_eq!(record_self_correction_if_pending(&dir, "s1", "write").unwrap(), 0);
        assert_eq!(load_session(&dir, "s1").unwrap().self_corrected, 0);

        // Allowed "bash" call self-corrects pending "bash" rule ONCE.
        assert_eq!(record_self_correction_if_pending(&dir, "s1", "bash").unwrap(), 1);
        assert_eq!(record_self_correction_if_pending(&dir, "s1", "bash").unwrap(), 0);
        let s = load_session(&dir, "s1").unwrap();
        assert_eq!(s.self_corrected, 1);
        assert_eq!(s.repeat_blocks, 2);
        assert!(!s.has_pending_correction("bash"));

        // Old/minimal SessionState JSON without new fields deserializes cleanly via #[serde(default)].
        let legacy: SessionState = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.repeat_blocks, 0);
        assert_eq!(legacy.self_corrected, 0);
        assert!(legacy.recent_denies.is_empty());

        // recent_denies is strictly capped at MAX_RECENT_DENIES (32).
        for i in 0..(MAX_RECENT_DENIES + 10) {
            record_session_deny(&dir, "cap", "pnpm-only", &format!("npm install pkg-{i}"), "bash").unwrap();
        }
        let capped = load_session(&dir, "cap").unwrap();
        assert_eq!(capped.recent_denies.len(), MAX_RECENT_DENIES);
        assert_eq!(capped.deny_count("pnpm-only", "npm install pkg-0"), 0, "oldest evicted");
        assert_eq!(
            capped.deny_count("pnpm-only", &format!("npm install pkg-{}", MAX_RECENT_DENIES + 9)),
            1
        );
    }

    #[test]
    fn waiver_batch_matches_opaque_and_tool_prefixes_and_clears_read_pending() {
        let dir = temp_dir("state-opaque-waiver").join("state");
        let now = now_secs();
        add_waiver(
            &dir,
            Waiver {
                rule_id: None,
                subject: "eval \"$CMD\"".into(),
                tool_kind: "bash".into(),
                created_at: now,
                expires_at: now + 120,
                remaining: 1,
            },
        )
        .unwrap();
        assert!(consume_waiver_batch(
            &dir,
            &[("opaque-command", "opaque:eval \"$CMD\"", "bash")],
            Some("tu-opaque-1"),
            now
        ));
        assert!(!consume_waiver_batch(
            &dir,
            &[("opaque-command", "opaque:eval \"$CMD\"", "bash")],
            Some("tu-opaque-2"),
            now
        ));

        // Read pending deny clears only when a read call succeeds.
        assert_eq!(record_session_deny(&dir, "s-read", "no-read-env", ".env", "read").unwrap(), 1);
        assert!(has_pending_deny(&dir, "s-read"));
        assert_eq!(record_self_correction_if_pending(&dir, "s-read", "bash").unwrap(), 0);
        assert!(has_pending_deny(&dir, "s-read"));
        assert_eq!(record_self_correction_if_pending(&dir, "s-read", "read").unwrap(), 1);
        assert!(!has_pending_deny(&dir, "s-read"));
    }

    /// A call no approval covers is answered without `overrides.lock`: with
    /// the lock left behind by a hook that was killed, a wait for it would
    /// outlast the hook's deadline.
    #[test]
    fn a_call_that_takes_no_approval_does_not_wait_for_the_lock() {
        let dir = temp_dir("state-waiver-lock").join("state");
        let now = now_secs();
        let waiver = |subject: &str, expires_at: u64| Waiver {
            rule_id: None,
            subject: subject.into(),
            tool_kind: "bash".into(),
            created_at: now,
            expires_at,
            remaining: 1,
        };
        let ask = |command: &str, id: &str| consume_waiver_batch(&dir, &[("pnpm-only", command, "bash")], Some(id), now);
        add_waiver(&dir, waiver("npm i zod", now + 600)).unwrap();
        add_waiver(&dir, waiver("npm i other", now + 600)).unwrap();
        assert!(ask("npm i zod", "t0"));
        assert!(!dir.join("overrides.lock").exists());

        let lock = dir.join("overrides.lock");
        fs::write(&lock, "1\n").unwrap();
        // Kept new, as one that a series of hooks leaves behind.
        fs::File::options().write(true).open(&lock).unwrap().set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(600)).unwrap();
        let started = std::time::Instant::now();
        assert!(!ask("npm i ms", "t1"), "no approval names it");
        assert!(!ask("npm i zod", "t2"), "its one use is taken");
        assert!(ask("npm i zod", "t0"), "another handler of the approved call");
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "waited for the lock");
        assert!(!ask("npm i other", "t3"), "a use is only taken under the lock");
        fs::remove_file(&lock).unwrap();
        assert!(ask("npm i other", "t3"));
        assert!(!ask("npm i other", "t4"));
        assert_eq!(load_overrides(&dir).waivers, vec![]);
    }

    /// The hook holds `overrides.lock` while it writes: a slow disk must not
    /// keep it, and the calls after it, past their deadline.
    #[test]
    fn a_use_of_an_approval_is_taken_without_waiting_for_the_disk() {
        let dir = temp_dir("state-waiver-sync").join("state");
        let now = now_secs();
        let syncs = || super::io::SYNCS.with(std::cell::Cell::get);
        let waiver = Waiver { rule_id: None, subject: "npm i".into(), tool_kind: "bash".into(), created_at: now, expires_at: now + 600, remaining: 1 };
        add_waiver(&dir, waiver).unwrap();
        let given = syncs();
        assert!(given > 0, "`ratchet approve` waits for the disk");
        assert!(consume_waiver_batch(&dir, &[("pnpm-only", "npm i", "bash")], Some("t"), now));
        assert_eq!(load_overrides(&dir).waivers, vec![], "the use was written");
        assert_eq!(syncs(), given);
    }

    /// However many calls ask at once, one approval lets one of them through.
    #[test]
    fn one_approval_is_used_once_by_calls_side_by_side() {
        let dir = temp_dir("state-waiver-race").join("state");
        let now = now_secs();
        for round in 0..10 {
            let waiver = Waiver { rule_id: None, subject: "npm i".into(), tool_kind: "bash".into(), created_at: now, expires_at: now + 600, remaining: 1 };
            add_waiver(&dir, waiver).unwrap();
            let allowed = std::thread::scope(|scope| {
                let calls: Vec<_> = (0..8)
                    .map(|i| {
                        let dir = &dir;
                        scope.spawn(move || {
                            consume_waiver_batch(dir, &[("pnpm-only", "npm i", "bash")], Some(&format!("t{round}-{i}")), now)
                        })
                    })
                    .collect();
                calls.into_iter().filter_map(|c| c.join().ok()).filter(|allowed| *allowed).count()
            });
            assert_eq!(allowed, 1, "round {round}");
        }
    }

    #[test]
    fn last_blocked_call_tracks_dual_read_write_and_isolates_adjacent_calls() {
        let dir = temp_dir("state-last-blocked").join("state");
        let ts = 1_700_000_000;

        // Single call (`sed -i 's/a/b/' .env`) triggers BOTH read and write rules.
        append_event(
            &dir,
            &Event {
                ts,
                kind: EventKind::Violation,
                session_id: "s1".into(),
                surface: "PreToolUse".into(),
                rule_id: Some("no-read-env".into()),
                detail: ".env".into(),
                duration_ms: None,
            },
        )
        .unwrap();
        append_event(
            &dir,
            &Event {
                ts,
                kind: EventKind::Violation,
                session_id: "s1".into(),
                surface: "PreToolUse".into(),
                rule_id: Some("no-write-env".into()),
                detail: ".env".into(),
                duration_ms: None,
            },
        )
        .unwrap();
        record_last_blocked(
            &dir,
            "s1",
            Some("tu-sed"),
            ts,
            Some("no-write-env"),
            ".env",
            &[("no-read-env", ".env", "read"), ("no-write-env", ".env", "write")],
        )
        .unwrap();

        let last = last_blocked_call(&dir).unwrap().unwrap();
        assert_eq!(last.rule_id, None);
        assert_eq!(last.detail, ".env");
        assert_eq!(last.rules, vec!["no-read-env".to_string(), "no-write-env".to_string()]);
        assert_eq!(
            last.targets,
            vec![
                BlockedTarget { rule_id: Some("no-read-env".into()), subject: ".env".into(), tool_kind: "read".into() },
                BlockedTarget { rule_id: Some("no-write-env".into()), subject: ".env".into(), tool_kind: "write".into() },
            ]
        );

        // Parallel sibling handler for the SAME `tool_use_id` merges its rule in.
        record_last_blocked(
            &dir,
            "s1",
            Some("tu-sed"),
            ts,
            Some("no-write-env"),
            ".env",
            &[("no-write-env-2", ".env", "write")],
        )
        .unwrap();
        let merged = last_blocked_call(&dir).unwrap().unwrap();
        assert_eq!(
            merged.targets,
            vec![
                BlockedTarget { rule_id: Some("no-read-env".into()), subject: ".env".into(), tool_kind: "read".into() },
                BlockedTarget { rule_id: None, subject: ".env".into(), tool_kind: "write".into() },
            ]
        );

        // A separate adjacent call within the SAME second (Read .env after Write .env)
        // overwrites `last-blocked.json` so read and write never bleed together.
        append_event(
            &dir,
            &Event {
                ts,
                kind: EventKind::Violation,
                session_id: "s1".into(),
                surface: "PreToolUse".into(),
                rule_id: Some("no-read-env".into()),
                detail: ".env".into(),
                duration_ms: None,
            },
        )
        .unwrap();
        record_last_blocked(
            &dir,
            "s1",
            Some("tu-read-only"),
            ts,
            Some("no-read-env"),
            ".env",
            &[("no-read-env", ".env", "read")],
        )
        .unwrap();
        let only_read = last_blocked_call(&dir).unwrap().unwrap();
        assert_eq!(only_read.rule_id.as_deref(), Some("no-read-env"));
        assert_eq!(
            only_read.targets,
            vec![BlockedTarget { rule_id: Some("no-read-env".into()), subject: ".env".into(), tool_kind: "read".into() }]
        );

        // Legacy fallback when a newer violation is appended directly to `events.jsonl`.
        append_event(
            &dir,
            &Event {
                ts: ts + 5,
                kind: EventKind::Violation,
                session_id: "s1".into(),
                surface: "PreToolUse".into(),
                rule_id: Some("pnpm-only".into()),
                detail: "npm install".into(),
                duration_ms: None,
            },
        )
        .unwrap();
        let legacy = last_blocked_call(&dir).unwrap().unwrap();
        assert_eq!(legacy.rule_id.as_deref(), Some("pnpm-only"));
        assert_eq!(legacy.detail, "npm install");
        assert!(legacy.targets.is_empty());
    }

    #[test]
    fn slow_hook_events_round_trip_with_optional_duration_ms() {
        let dir = temp_dir("state-slow-hook");
        // Standard events omit `duration_ms` on the wire.
        append_event(&dir, &event("npm i")).unwrap();
        let raw_before = fs::read_to_string(dir.join(EVENTS_FILE)).unwrap();
        assert!(!raw_before.contains("duration_ms"), "non-slow event should omit duration_ms: {raw_before}");

        // Slow-hook events carry `kind: "slow_hook"` and structured `duration_ms`.
        record_slow_hook(&dir, "s1", "PreToolUse", None, 73, "73 ms (budget 100 ms, threshold 50 ms)");
        record_slow_hook(&dir, "s1", "Stop", Some("slow-cmd"), 1420, "command check took 1420 ms");

        let events = read_events(&dir).unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].duration_ms, None);
        assert_eq!(events[1].kind, EventKind::SlowHook);
        assert_eq!(events[1].surface, "PreToolUse");
        assert_eq!(events[1].rule_id, None);
        assert_eq!(events[1].duration_ms, Some(73));
        assert_eq!(events[2].kind, EventKind::SlowHook);
        assert_eq!(events[2].surface, "Stop");
        assert_eq!(events[2].rule_id.as_deref(), Some("slow-cmd"));
        assert_eq!(events[2].duration_ms, Some(1420));
    }
}
