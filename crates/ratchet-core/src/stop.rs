//! The Stop decision: block limits and the question heuristic. Shared,
//! implemented in the skeleton, FROZEN. Pure; uses the renderers in
//! `render.rs`.

use std::collections::{BTreeMap, BTreeSet};

use crate::render;
use crate::types::{Finding, Kind, Level, StopDecision, StopOutcome, MAX_FINDINGS_PER_MESSAGE};

/// Maximum number of Stop blocks for a single `(rule, scope_digest)` key
/// when the agent keeps re-running tests and failing.
pub const MAX_BLOCKS_PER_KEY: usize = 3;

/// Recorded inputs of the Stop decision besides the findings.
#[derive(Debug, Clone, Copy)]
pub struct StopContext<'a> {
    /// `stop_hook_active` from the payload: never block again this turn.
    pub stop_hook_active: bool,
    /// Digest of all current changes (`freshness::scope_digest` with no globs).
    /// Used for a rule that has no entry in `rule_digests`.
    pub digest: &'a str,
    /// Rule id -> digest of the changes in that rule's scope. The block key
    /// of a rule is built from it, so an edit outside the rule's scope does
    /// not make an old finding block again.
    pub rule_digests: &'a BTreeMap<String, String>,
    /// `SessionState::blocked_keys`.
    pub blocked_keys: &'a BTreeSet<String>,
    /// `SessionState::warned`.
    pub warned: &'a BTreeSet<String>,
    /// `last_assistant_message` from the payload.
    pub last_assistant_message: Option<&'a str>,
    /// Rule id -> `max_blocks` of a finish rule that may block more than
    /// once (`FreshnessSpec::block_limit` above 1). Empty for an async
    /// handler, which never blocks.
    pub max_blocks: &'a BTreeMap<String, u8>,
    /// Rule id -> how many times that rule blocked in the chain of
    /// continued Stops this one belongs to (the Stops since the last one
    /// without `stop_hook_active`, that one included). Empty when
    /// `stop_hook_active` is not set. A rule in `max_blocks` blocks at most
    /// that many times in one chain, whatever its content does meanwhile.
    pub chain_blocks: &'a BTreeMap<String, usize>,
}

/// Heuristic: the turn ends with a question to the user (the last non-space
/// character of the message, ignoring closing quotes, brackets and
/// markdown emphasis, is a question mark).
pub fn ends_with_question(last_assistant_message: Option<&str>) -> bool {
    let Some(msg) = last_assistant_message else { return false };
    let trimmed = msg.trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '*' | '_' | '`' | '”' | '’')
    });
    trimmed.ends_with('?') || trimmed.ends_with('？')
}

/// One key per rule with an `enforce` finding: the rule id and the digest
/// of the changes in that rule's scope (`fallback` when the rule has none
/// recorded). Sorted, no duplicates.
pub fn block_keys(enforce_findings: &[Finding], rule_digests: &BTreeMap<String, String>, fallback: &str) -> Vec<String> {
    let ids: BTreeSet<&str> = enforce_findings.iter().map(|f| f.rule_id.as_str()).collect();
    ids.into_iter()
        .map(|id| format!("{id}@{}", rule_digests.get(id).map(String::as_str).unwrap_or(fallback)))
        .collect()
}

/// User-only line when findings stay open without blocking again.
/// Freshness rules are not evaluated by `ratchet check --ci`, so they must
/// not claim that CI will check them.
fn still_open_line(findings: &[Finding]) -> String {
    if !findings.iter().any(|f| f.kind == Kind::Freshness) {
        return render::render_still_open_line(findings);
    }
    let ids: BTreeSet<String> = findings
        .iter()
        .map(|f| render::truncate_bytes(&render::sanitize(&f.rule_id), 64))
        .collect();
    let mut listed: Vec<String> = ids.iter().take(MAX_FINDINGS_PER_MESSAGE).cloned().collect();
    if ids.len() > listed.len() {
        listed.push(format!("and {} more", ids.len() - listed.len()));
    }
    let n = findings.len();
    let noun = if n == 1 { "issue" } else { "issues" };
    if findings.iter().all(|f| f.kind == Kind::Freshness) {
        format!("ratchet: {n} {noun} still open ({}). Not blocking again.", listed.join(", "))
    } else {
        format!(
            "ratchet: {n} {noun} still open ({}). Not blocking again; CI will check artifact rules.",
            listed.join(", ")
        )
    }
}

/// Decides what Stop does with the findings of all artifact and freshness
/// rules (any order, any level).
///
/// - `shadow` findings are ignored here (the caller records them);
/// - each `warn` finding's rule gets one user line, once per session;
/// - `enforce` freshness findings are dropped with one user line when the
///   turn ends with a question (heuristic);
/// - the remaining `enforce` findings block once: not when
///   `stop_hook_active`, and not when every rule with a finding already
///   blocked in this session with the same digest of its in-scope changes
///   (changes outside a rule's scope never make it block again). In both
///   cases the user gets one line instead;
/// - a rule in `ctx.max_blocks` may block up to that many times for the
///   same digest, `stop_hook_active` or not, and up to that many times in
///   one chain of continued Stops whatever the digest
///   (`ctx.chain_blocks`). `decide_stop` has no record of earlier blocks,
///   so it counts from none; the hook uses `decide_stop_with_retries`.
pub fn decide_stop(findings: &[Finding], ctx: &StopContext<'_>) -> StopDecision {
    decide_stop_with_retries(findings, ctx, &BTreeMap::new(), &BTreeSet::new())
}

/// Like `decide_stop`, but allows up to `MAX_BLOCKS_PER_KEY` blocks for a
/// rule/scope key that is in `retry_keys` (e.g. new failing `TestEvidence`
/// was recorded since the last stop), even when `ctx.stop_hook_active` is
/// true. When no key is retryable (or all retryable keys have reached
/// `MAX_BLOCKS_PER_KEY`), loop protection still allows the turn to finish.
pub fn decide_stop_with_retries(
    findings: &[Finding],
    ctx: &StopContext<'_>,
    block_counts: &BTreeMap<String, usize>,
    retry_keys: &BTreeSet<String>,
) -> StopDecision {
    let mut sorted: Vec<Finding> = findings.to_vec();
    crate::types::sort_findings(&mut sorted);

    let mut user_lines = Vec::new();
    let mut newly_warned: Vec<String> = Vec::new();

    for f in sorted.iter().filter(|f| matches!(f.level, Level::Warn | Level::Ask)) {
        if !ctx.warned.contains(&f.rule_id) && !newly_warned.contains(&f.rule_id) {
            user_lines.push(render::render_warn_line(f));
            newly_warned.push(f.rule_id.clone());
        }
    }

    let question = ends_with_question(ctx.last_assistant_message);
    let mut enforce: Vec<Finding> = Vec::new();
    let mut questioned: BTreeSet<&str> = BTreeSet::new();
    for f in sorted.iter().filter(|f| f.level == Level::Enforce) {
        if question && f.kind == Kind::Freshness {
            if questioned.insert(f.rule_id.as_str()) {
                user_lines.push(render::render_question_line(&f.rule_id));
            }
        } else {
            enforce.push(f.clone());
        }
    }

    if enforce.is_empty() {
        return StopDecision { outcome: StopOutcome::Allow, user_lines, newly_warned, block_key: None, block_keys: Vec::new() };
    }

    let mut keys = block_keys(&enforce, ctx.rule_digests, ctx.digest);
    let all_seen = keys.iter().all(|k| ctx.blocked_keys.contains(k));
    let has_retry = keys
        .iter()
        .any(|k| retry_keys.contains(k) && block_counts.get(k).copied().unwrap_or(0) < MAX_BLOCKS_PER_KEY);
    // `max_blocks: N`: the rule blocks again for the same content, also in
    // a turn a block continued, until its key has blocked N times; and in
    // a turn a block continued it blocks N times at most, so content that
    // keeps changing does not keep the turn going.
    let may_repeat = |f: &Finding| {
        let limit = usize::from(ctx.max_blocks.get(&f.rule_id).copied().unwrap_or(1));
        let key = format!("{}@{}", f.rule_id, ctx.rule_digests.get(&f.rule_id).map(String::as_str).unwrap_or(ctx.digest));
        limit > 1
            && block_counts.get(&key).copied().unwrap_or(0) < limit
            && ctx.chain_blocks.get(&f.rule_id).copied().unwrap_or(0) < limit
    };
    if (ctx.stop_hook_active || all_seen) && !has_retry {
        if !enforce.iter().any(may_repeat) {
            user_lines.push(still_open_line(&enforce));
            return StopDecision { outcome: StopOutcome::Allow, user_lines, newly_warned, block_key: None, block_keys: Vec::new() };
        }
        // Only `max_blocks` makes this a block: it names the rules that have
        // blocks left, and only their keys count it.
        enforce.retain(|f| may_repeat(f));
        keys = block_keys(&enforce, ctx.rule_digests, ctx.digest);
    }

    StopDecision {
        outcome: StopOutcome::Block { message: render::render_stop_block(&enforce) },
        user_lines,
        newly_warned,
        block_key: Some(keys.join("|")),
        block_keys: keys,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn question_heuristic() {
        assert!(ends_with_question(Some("Should I continue?")));
        assert!(ends_with_question(Some("Shall I run it?**\n")));
        assert!(!ends_with_question(Some("Done.")));
        assert!(!ends_with_question(None));
    }

    fn enforce(id: &str, kind: Kind) -> Finding {
        Finding {
            rule_id: id.into(),
            kind,
            level: Level::Enforce,
            message: "m".into(),
            fix: None,
            source: "AGENTS.md".into(),
            source_line: None,
            quote: "q".into(),
            path: None,
            line: None,
            observed: None,
            heuristic: false,
            hidden_write: false,
        }
    }

    /// A finding blocks once per digest of its own rule's scope: a change
    /// elsewhere in the worktree (another whole-tree digest) does not make
    /// it block again; a new rule or a new in-scope digest does.
    #[test]
    fn block_keys_follow_the_rule_scope() {
        let none = BTreeSet::new();
        let findings = [enforce("tests-fresh", Kind::Freshness)];
        let mut digests = BTreeMap::new();
        digests.insert("tests-fresh".to_owned(), "scope1".to_owned());
        let ctx = |digest: &'static str, blocked: &'static BTreeSet<String>, digests: &'static BTreeMap<String, String>| StopContext {
            stop_hook_active: false,
            digest,
            rule_digests: digests,
            blocked_keys: blocked,
            warned: Box::leak(Box::new(BTreeSet::new())),
            last_assistant_message: None,
            max_blocks: Box::leak(Box::new(BTreeMap::new())),
            chain_blocks: Box::leak(Box::new(BTreeMap::new())),
        };
        let digests: &'static BTreeMap<String, String> = Box::leak(Box::new(digests));
        let none: &'static BTreeSet<String> = Box::leak(Box::new(none));
        let first = decide_stop(&findings, &ctx("tree1", none, digests));
        assert!(matches!(first.outcome, StopOutcome::Block { .. }));
        assert_eq!(first.block_keys, ["tests-fresh@scope1"]);

        // README.md changed: the whole-tree digest moved, the scope did not.
        let blocked: &'static BTreeSet<String> = Box::leak(Box::new(first.block_keys.iter().cloned().collect()));
        let again = decide_stop(&findings, &ctx("tree2", blocked, digests));
        assert_eq!(again.outcome, StopOutcome::Allow);
        assert!(again.user_lines[0].contains("still open"), "{:?}", again.user_lines);

        // Another rule fires too: that is new, so it blocks.
        let two = [enforce("tests-fresh", Kind::Freshness), enforce("no-mock", Kind::Artifact)];
        let d = decide_stop(&two, &ctx("tree2", blocked, digests));
        assert!(matches!(d.outcome, StopOutcome::Block { .. }));

        // An in-scope edit gives the rule a new digest.
        let mut moved = BTreeMap::new();
        moved.insert("tests-fresh".to_owned(), "scope2".to_owned());
        let moved: &'static BTreeMap<String, String> = Box::leak(Box::new(moved));
        let d = decide_stop(&findings, &ctx("tree3", blocked, moved));
        assert!(matches!(d.outcome, StopOutcome::Block { .. }));
    }

    #[test]
    fn empty_findings_allow() {
        let empty = BTreeSet::new();
        let no_digests = BTreeMap::new();
        let no_limits = BTreeMap::new();
        let no_chain: BTreeMap<String, usize> = BTreeMap::new();
        let ctx = StopContext {
            stop_hook_active: false,
            digest: "d",
            rule_digests: &no_digests,
            blocked_keys: &empty,
            warned: &empty,
            last_assistant_message: None,
            max_blocks: &no_limits,
            chain_blocks: &no_chain,
        };
        let d = decide_stop(&[], &ctx);
        assert_eq!(d.outcome, StopOutcome::Allow);
        assert!(d.user_lines.is_empty() && d.block_key.is_none());
    }

    #[test]
    fn retries_up_to_three_blocks_on_new_failing_evidence_and_caps_at_three() {
        let findings = [enforce("tests-fresh", Kind::Freshness)];
        let mut digests = BTreeMap::new();
        digests.insert("tests-fresh".to_owned(), "scope1".to_owned());
        let mut blocked = BTreeSet::new();
        let warned = BTreeSet::new();
        let mut counts = BTreeMap::new();
        let retry: BTreeSet<String> = ["tests-fresh@scope1".to_owned()].into();
        let no_limits = BTreeMap::new();
        let no_chain: BTreeMap<String, usize> = BTreeMap::new();

        // 1st stop: normal block (stop_hook_active = false).
        let ctx1 = StopContext {
            stop_hook_active: false,
            digest: "tree1",
            rule_digests: &digests,
            blocked_keys: &blocked,
            warned: &warned,
            last_assistant_message: None,
            max_blocks: &no_limits,
            chain_blocks: &no_chain,
        };
        let d1 = decide_stop_with_retries(&findings, &ctx1, &counts, &BTreeSet::new());
        assert!(matches!(d1.outcome, StopOutcome::Block { .. }));
        blocked.extend(d1.block_keys);
        *counts.entry("tests-fresh@scope1".to_owned()).or_insert(0) += 1;

        // Loop protection: stop_hook_active = true without new failing evidence allows.
        let ctx_active = StopContext {
            stop_hook_active: true,
            digest: "tree1",
            rule_digests: &digests,
            blocked_keys: &blocked,
            warned: &warned,
            last_assistant_message: None,
            max_blocks: &no_limits,
            chain_blocks: &no_chain,
        };
        let no_retry = decide_stop_with_retries(&findings, &ctx_active, &counts, &BTreeSet::new());
        assert_eq!(no_retry.outcome, StopOutcome::Allow);
        assert!(!no_retry.user_lines[0].contains("CI will check"), "{:?}", no_retry.user_lines);

        // 2nd and 3rd blocks succeed when new failing evidence is present.
        for expected_count in 1..MAX_BLOCKS_PER_KEY {
            assert_eq!(counts["tests-fresh@scope1"], expected_count);
            let d = decide_stop_with_retries(&findings, &ctx_active, &counts, &retry);
            assert!(matches!(d.outcome, StopOutcome::Block { .. }), "block #{} should block", expected_count + 1);
            *counts.entry("tests-fresh@scope1".to_owned()).or_insert(0) += 1;
        }

        // 4th stop hits the cap of 3 and allows without falsely claiming CI will check freshness.
        let d4 = decide_stop_with_retries(&findings, &ctx_active, &counts, &retry);
        assert_eq!(d4.outcome, StopOutcome::Allow);
        assert!(d4.user_lines[0].contains("still open (tests-fresh). Not blocking again."), "{:?}", d4.user_lines);
        assert!(!d4.user_lines[0].contains("CI will check"), "{:?}", d4.user_lines);
    }

    /// `max_blocks: 3`: the rule blocks three times for the same content,
    /// also when the turn was continued by a block, then lets the turn end
    /// with a line saying it is still open. A question ends the turn at once.
    #[test]
    fn a_rule_with_max_blocks_blocks_that_many_times_for_the_same_content() {
        let findings = [enforce("tests-fresh", Kind::Freshness)];
        let digests: BTreeMap<String, String> = [("tests-fresh".to_owned(), "scope1".to_owned())].into();
        let limits: BTreeMap<String, u8> = [("tests-fresh".to_owned(), 3)].into();
        let no_chain: BTreeMap<String, usize> = BTreeMap::new();
        let warned = BTreeSet::new();
        let mut blocked = BTreeSet::new();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for stop in 0..3 {
            let ctx = StopContext {
                stop_hook_active: stop > 0,
                digest: "tree1",
                rule_digests: &digests,
                blocked_keys: &blocked,
                warned: &warned,
                last_assistant_message: None,
                max_blocks: &limits,
                chain_blocks: &no_chain,
            };
            let d = decide_stop_with_retries(&findings, &ctx, &counts, &BTreeSet::new());
            assert!(matches!(d.outcome, StopOutcome::Block { .. }), "stop #{} should block", stop + 1);
            assert_eq!(d.block_keys, ["tests-fresh@scope1"]);
            *counts.entry("tests-fresh@scope1".to_owned()).or_insert(0) += 1;
            blocked.extend(d.block_keys);
        }
        let ctx = StopContext {
            stop_hook_active: true,
            digest: "tree1",
            rule_digests: &digests,
            blocked_keys: &blocked,
            warned: &warned,
            last_assistant_message: None,
            max_blocks: &limits,
            chain_blocks: &no_chain,
        };
        let d = decide_stop_with_retries(&findings, &ctx, &counts, &BTreeSet::new());
        assert_eq!(d.outcome, StopOutcome::Allow);
        assert_eq!(d.user_lines, ["ratchet: 1 issue still open (tests-fresh). Not blocking again."]);

        let none = BTreeSet::new();
        let asked = StopContext {
            stop_hook_active: false,
            blocked_keys: &none,
            last_assistant_message: Some("Should I run the tests?"),
            ..ctx
        };
        let d = decide_stop_with_retries(&findings, &asked, &BTreeMap::new(), &BTreeSet::new());
        assert_eq!(d.outcome, StopOutcome::Allow);
        assert!(d.block_keys.is_empty(), "{d:?}");
    }

    /// A block that only `max_blocks` brings names the rules that have
    /// blocks left: a rule without the key, or one that used its blocks up,
    /// does not block again with it.
    #[test]
    fn a_repeat_block_names_only_the_rules_with_blocks_left() {
        let findings = [
            enforce("plain", Kind::Freshness),
            enforce("twice", Kind::Freshness),
            enforce("five", Kind::Freshness),
        ];
        let digests: BTreeMap<String, String> =
            ["plain", "twice", "five"].iter().map(|id| ((*id).to_owned(), "s".to_owned())).collect();
        let limits: BTreeMap<String, u8> = [("twice".to_owned(), 2), ("five".to_owned(), 5)].into();
        let no_chain: BTreeMap<String, usize> = BTreeMap::new();
        let warned = BTreeSet::new();
        let mut blocked = BTreeSet::new();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut named = Vec::new();
        for stop in 0..6 {
            let ctx = StopContext {
                stop_hook_active: stop > 0,
                digest: "tree",
                rule_digests: &digests,
                blocked_keys: &blocked,
                warned: &warned,
                last_assistant_message: None,
                max_blocks: &limits,
                chain_blocks: &no_chain,
            };
            let d = decide_stop_with_retries(&findings, &ctx, &counts, &BTreeSet::new());
            if let StopOutcome::Block { message } = &d.outcome {
                assert_eq!(d.block_keys.len(), ["plain", "twice", "five"].iter().filter(|id| message.contains(&format!("[{id}]"))).count());
            } else {
                assert_eq!(d.user_lines, ["ratchet: 3 issues still open (five, plain, twice). Not blocking again."]);
            }
            for key in &d.block_keys {
                *counts.entry(key.clone()).or_insert(0) += 1;
            }
            named.push(d.block_keys.join(" "));
            blocked.extend(d.block_keys);
        }
        assert_eq!(named, ["five@s plain@s twice@s", "five@s twice@s", "five@s", "five@s", "five@s", ""]);
    }

    /// Review finding: with `max_blocks`, scoped content that changed
    /// before every Stop gave the rule a new key each time, so it blocked
    /// every continued Stop and the turn never ended. In one chain of
    /// continued Stops it now blocks N times at most, whatever the digest,
    /// and a rule without the key still blocks once, as before.
    #[test]
    fn a_rule_with_max_blocks_blocks_at_most_that_many_times_in_one_chain() {
        let findings = [enforce("tests-fresh", Kind::Freshness), enforce("plain", Kind::Freshness)];
        let limits: BTreeMap<String, u8> = [("tests-fresh".to_owned(), 3)].into();
        let warned = BTreeSet::new();
        let mut blocked = BTreeSet::new();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut chain: BTreeMap<String, usize> = BTreeMap::new();
        let mut named = Vec::new();
        for stop in 0..8 {
            // An edit in scope before every Stop: every digest is new.
            let digests: BTreeMap<String, String> =
                ["tests-fresh", "plain"].iter().map(|id| ((*id).to_owned(), format!("scope{stop}"))).collect();
            let none = BTreeMap::new();
            let ctx = StopContext {
                stop_hook_active: stop > 0,
                digest: "tree",
                rule_digests: &digests,
                blocked_keys: &blocked,
                warned: &warned,
                last_assistant_message: None,
                max_blocks: &limits,
                chain_blocks: if stop > 0 { &chain } else { &none },
            };
            let d = decide_stop_with_retries(&findings, &ctx, &counts, &BTreeSet::new());
            if d.outcome == StopOutcome::Allow {
                assert_eq!(d.user_lines, ["ratchet: 2 issues still open (plain, tests-fresh). Not blocking again."]);
            }
            for key in &d.block_keys {
                *counts.entry(key.clone()).or_insert(0) += 1;
                *chain.entry(key.split_once('@').unwrap().0.to_owned()).or_insert(0) += 1;
            }
            named.push(d.block_keys.iter().map(|k| k.split_once('@').unwrap().0).collect::<Vec<_>>().join(" "));
            blocked.extend(d.block_keys);
        }
        assert_eq!(named, ["plain tests-fresh", "tests-fresh", "tests-fresh", "", "", "", "", ""]);
    }

    #[test]
    fn still_open_line_only_mentions_ci_for_artifact_rules() {
        let fresh = enforce("tests-fresh", Kind::Freshness);
        let art = enforce("no-mock", Kind::Artifact);
        let line_fresh = still_open_line(std::slice::from_ref(&fresh));
        assert_eq!(line_fresh, "ratchet: 1 issue still open (tests-fresh). Not blocking again.");
        let line_art = still_open_line(std::slice::from_ref(&art));
        assert!(line_art.contains("CI will check it."), "{line_art}");
        let line_mixed = still_open_line(&[art, fresh]);
        assert!(line_mixed.contains("CI will check artifact rules."), "{line_mixed}");
    }
}
