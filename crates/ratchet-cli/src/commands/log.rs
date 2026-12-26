//! `ratchet log`: inspect recent events from `events.jsonl` with filters.

use anyhow::{Context, Result};
use ratchet_core::types::{Event, EventKind};
use ratchet_io::{paths, state};

use crate::commands::shared::{event_kind_label, find_root, format_utc_ts, load, meant_rule, parse_duration_secs, parse_event_kind};
use crate::style::{self, outln};

pub(crate) struct LogOptions<'a> {
    pub rule: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub since: Option<&'a str>,
    pub limit: usize,
    pub json: bool,
}

fn kind_style_fn(kind: EventKind) -> fn(&str) -> String {
    match kind {
        EventKind::Violation | EventKind::FailOpen => style::red,
        EventKind::Ask | EventKind::Warn | EventKind::Dispute | EventKind::Deferral | EventKind::SlowHook => {
            style::yellow
        }
        EventKind::Approved => style::green,
        EventKind::ShadowHit => style::dim,
    }
}

pub(crate) fn log_events(opts: LogOptions<'_>) -> Result<i32> {
    let root = find_root()?;
    let state_dir = paths::state_dir(&root);
    let kind_filter = match opts.kind {
        Some(spec) => Some(parse_event_kind(spec)?),
        None => None,
    };
    let cutoff = match opts.since {
        Some(spec) => {
            let secs = parse_duration_secs(spec)?;
            Some(state::now_secs().saturating_sub(secs))
        }
        None => None,
    };

    let events = state::read_events(&state_dir)
        .with_context(|| format!("cannot read the recorded events in {}", state_dir.display()))?;
    let filtered: Vec<&Event> = events
        .iter()
        .filter(|e| {
            if let Some(id) = opts.rule {
                if e.rule_id.as_deref() != Some(id) {
                    return false;
                }
            }
            if let Some(kind) = kind_filter {
                if e.kind != kind {
                    return false;
                }
            }
            if let Some(min_ts) = cutoff {
                if e.ts < min_ts {
                    return false;
                }
            }
            true
        })
        .rev()
        .take(opts.limit)
        .collect();

    if opts.json {
        let items: Vec<serde_json::Value> = filtered
            .iter()
            .map(|e| {
                serde_json::json!({
                    "ts": e.ts,
                    "time": format_utc_ts(e.ts),
                    "kind": event_kind_label(e.kind),
                    "rule_id": e.rule_id,
                    "surface": e.surface,
                    "session_id": e.session_id,
                    "duration_ms": e.duration_ms,
                    "detail": e.detail,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "version": 1,
            "rule": opts.rule,
            "kind": kind_filter.map(event_kind_label),
            "since": opts.since,
            "count": items.len(),
            "events": items,
        });
        crate::style::out_json(&doc)?;
        return Ok(0);
    }

    if filtered.is_empty() {
        let mut qualifiers = Vec::new();
        if let Some(id) = opts.rule {
            qualifiers.push(format!("`{id}`"));
        }
        if let Some(kind) = kind_filter {
            qualifiers.push(format!("kind `{}`", event_kind_label(kind)));
        }
        if let Some(since) = opts.since {
            qualifiers.push(format!("last {since}"));
        }
        if qualifiers.is_empty() {
            outln!("No events recorded.");
        } else {
            outln!("No events recorded for {}.", qualifiers.join(" · "));
        }
        // Events outlive their rule, so an id the plan does not have is no
        // error; with nothing recorded for it, it is likely a typo.
        if let Some(id) = opts.rule {
            if let Ok(loaded) = load(&root) {
                if loaded.plan.rule(id).is_none() {
                    let hint = meant_rule(&loaded.plan, id).map(|near| format!(" Did you mean `{near}`?")).unwrap_or_default();
                    outln!("{} no check is named `{id}`.{hint}", style::yellow("note:"));
                }
            }
        }
        return Ok(0);
    }

    let id_w = filtered
        .iter()
        .map(|e| e.rule_id.as_deref().unwrap_or("-").len())
        .max()
        .unwrap_or(1);
    for e in filtered {
        let id = e.rule_id.as_deref().unwrap_or("-");
        let detail: String = e.detail.chars().take(100).collect();
        let dur_part = match e.duration_ms {
            Some(ms) => format!("  {}", style::yellow(&format!("{ms}ms"))),
            None => String::new(),
        };
        outln!(
            "{}  {}  {:id_w$}  {:14}{dur_part}  {}",
            style::dim(&format_utc_ts(e.ts)),
            style::styled_pad(event_kind_label(e.kind), 9, kind_style_fn(e.kind)),
            id,
            e.surface,
            detail.replace('\n', " "),
        );
    }
    Ok(0)
}
