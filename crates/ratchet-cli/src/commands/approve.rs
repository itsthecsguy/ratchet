//! `ratchet approve`: one-shot approvals / waivers for blocked tool calls.

use anyhow::{anyhow, bail, Result};
use ratchet_core::types::{normalize_deny_subject, Level, Waiver, MAX_WAIVER_TTL_SECS};
use ratchet_core::{action, render};
use ratchet_io::{paths, state};

use crate::commands::shared::{find_root, load, parse_duration_secs, unknown_rule};
use crate::commands::try_cmd::{held_commands, join_try_command, normalize_cli_path, shell_line_findings};
use crate::style::outln;

pub(crate) struct ApproveOptions<'a> {
    pub write: Option<&'a str>,
    pub read: Option<&'a str>,
    pub tool: Option<&'a str>,
    pub rule: Option<&'a str>,
    pub ttl: &'a str,
    pub uses: u32,
    pub list: bool,
    pub clear: bool,
    pub json: bool,
    pub command: &'a [String],
    /// A `--` came before the command: every word after it is the command.
    pub literal: bool,
}

/// True when `ratchet approve` was given `--` before its first command word
/// (clap drops the `--`, so the raw arguments are read).
pub fn approve_has_double_dash(raw_args: &[String]) -> bool {
    let Some(at) = raw_args.iter().position(|a| a == "approve") else { return false };
    let mut i = at + 1;
    while let Some(arg) = raw_args.get(i) {
        match arg.as_str() {
            "--" => return true,
            "--write" | "--read" | "--tool" | "--rule" | "--ttl" | "--uses" | "--color" => i += 2,
            a if a.starts_with('-') => i += 1,
            _ => return false,
        }
    }
    false
}

/// Ratchet's own flags written after a quoted command.
#[derive(Default)]
struct TrailingApproveFlags {
    ttl: Option<String>,
    uses: Option<u32>,
    rule: Option<String>,
    json: bool,
}

/// `ratchet approve "git push origin main" --uses 1 --ttl 2m`: clap hands
/// over every word after the first as part of the command. When the command
/// came as one quoted argument (it contains a space) and everything after it
/// is one of Ratchet's flags, those are flags. In every other shape the
/// words are the command, so its own flags survive
/// (`approve prettier --write a.ts`, `approve eslint src --rule 'quotes: 2'`),
/// as they do after `--`.
fn split_trailing_approve_flags(command: &[String], literal: bool) -> Result<(&[String], TrailingApproveFlags)> {
    let mut flags = TrailingApproveFlags::default();
    let Some((first, rest)) = command.split_first() else { return Ok((command, flags)) };
    if literal || rest.is_empty() || !first.contains(char::is_whitespace) {
        return Ok((command, flags));
    }
    let mut i = 0;
    while i < rest.len() {
        let (name, inline) = match rest[i].split_once('=') {
            Some((n, v)) => (n, Some(v.to_owned())),
            None => (rest[i].as_str(), None),
        };
        if name == "--json" && inline.is_none() {
            flags.json = true;
            i += 1;
            continue;
        }
        if matches!(name, "--list" | "--clear") {
            // Ours, but they take no command (clap refuses them before one).
            bail!("`{name}` cannot be used with a command; run `ratchet approve {name}` on its own");
        }
        if !matches!(name, "--ttl" | "--uses" | "--rule") {
            // Not ours: the words belong to the command after all.
            return Ok((command, TrailingApproveFlags::default()));
        }
        let value = match inline {
            Some(v) => v,
            None => {
                i += 1;
                rest.get(i).cloned().ok_or_else(|| anyhow!("`{name}` after the command needs a value"))?
            }
        };
        match name {
            "--ttl" => flags.ttl = Some(value),
            "--rule" => flags.rule = Some(value),
            _ => {
                let n: u32 = value
                    .parse()
                    .ok()
                    .filter(|n| (1..=100).contains(n))
                    .ok_or_else(|| anyhow!("--uses must be a number from 1 to 100 (got `{value}`)"))?;
                flags.uses = Some(n);
            }
        }
        i += 1;
    }
    Ok((&command[..1], flags))
}

fn format_remaining_secs(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        let m = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("{m}m")
        } else {
            format!("{m}m{s}s")
        }
    } else {
        format!("{secs}s")
    }
}

pub(crate) fn approve(opts: ApproveOptions<'_>) -> Result<i32> {
    let root = find_root()?;
    let state_dir = paths::state_dir(&root);
    let now = state::now_secs();

    if opts.clear {
        let cleared = state::clear_waivers(&state_dir)?;
        if opts.json {
            crate::style::out_json(&serde_json::json!({
                    "version": 1,
                    "cleared": cleared,
                }))?;
        } else if cleared == 0 {
            outln!("No active one-shot approvals to clear.");
        } else {
            outln!("Cleared {} active one-shot {}.", cleared, if cleared == 1 { "approval" } else { "approvals" });
        }
        return Ok(0);
    }

    if opts.list {
        let active = state::active_waivers(&state_dir, now);
        if opts.json {
            let items: Vec<serde_json::Value> = active
                .iter()
                .map(|w| {
                    serde_json::json!({
                        "rule_id": w.rule_id,
                        "subject": w.subject,
                        "tool_kind": if w.tool_kind.is_empty() { None } else { Some(&w.tool_kind) },
                        "remaining": w.remaining,
                        "expires_at": w.expires_at,
                        "expires_in_secs": w.expires_at.saturating_sub(now),
                    })
                })
                .collect();
            crate::style::out_json(&serde_json::json!({
                    "version": 1,
                    "waivers": items,
                }))?;
        } else if active.is_empty() {
            outln!("No active one-shot approvals.");
        } else {
            outln!("Active one-shot approvals ({}):", active.len());
            for w in &active {
                let rule = w.rule_id.as_deref().unwrap_or("*");
                let rem = format_remaining_secs(w.expires_at.saturating_sub(now));
                outln!(
                    "  rule={rule}  uses={}  expires_in={rem}  `{}`",
                    w.remaining,
                    w.subject
                );
            }
        }
        return Ok(0);
    }

    let (command, trailing) = split_trailing_approve_flags(opts.command, opts.literal)?;
    let opts = ApproveOptions {
        ttl: trailing.ttl.as_deref().unwrap_or(opts.ttl),
        uses: trailing.uses.unwrap_or(opts.uses),
        rule: trailing.rule.as_deref().or(opts.rule),
        json: opts.json || trailing.json,
        command,
        ..opts
    };
    let ttl_secs = parse_duration_secs(opts.ttl)?;
    if ttl_secs == 0 || ttl_secs > MAX_WAIVER_TTL_SECS {
        bail!("--ttl must be between 1s and 24h (got `{}`)", opts.ttl);
    }

    if let Some(rule_id) = opts.rule {
        if rule_id != "opaque-command" {
            if let Ok(loaded) = load(&root) {
                if loaded.plan.rule(rule_id).is_none() {
                    return Err(unknown_rule(&loaded.plan, rule_id));
                }
            }
        }
    }

    // What to approve: one `(rule_id, subject, tool kind)` per blocked thing,
    // in the exact form the hook will look it up (`action::approval_key`).
    let mut note: Option<String> = None;
    let keys: Vec<(Option<String>, String, String)> = if let Some(raw_path) = opts.write {
        let cwd = std::env::current_dir().unwrap_or_else(|_| root.clone());
        let rel = normalize_cli_path(&root, &cwd, raw_path);
        if rel.trim().is_empty() {
            bail!("--write path must not be empty");
        }
        vec![(opts.rule.map(str::to_owned), normalize_deny_subject(&rel), "write".to_owned())]
    } else if let Some(raw_path) = opts.read {
        let cwd = std::env::current_dir().unwrap_or_else(|_| root.clone());
        let rel = normalize_cli_path(&root, &cwd, raw_path);
        if rel.trim().is_empty() {
            bail!("--read path must not be empty");
        }
        vec![(opts.rule.map(str::to_owned), normalize_deny_subject(&rel), "read".to_owned())]
    } else if let Some(raw_tool) = opts.tool {
        let norm = normalize_deny_subject(raw_tool);
        if norm.is_empty() {
            bail!("--tool name must not be empty");
        }
        let subject = if norm.starts_with("tool:") { norm } else { format!("tool:{norm}") };
        vec![(opts.rule.map(str::to_owned), subject, "tool".to_owned())]
    } else if !opts.command.is_empty() {
        let joined = join_try_command(opts.command);
        if normalize_deny_subject(&joined).is_empty() {
            bail!("command to approve must not be empty");
        }
        // Ask the rules what this command is blocked for, as the hook will.
        let mut keys: Vec<(Option<String>, String, String)> = Vec::new();
        if let Ok(loaded) = load(&root) {
            let cwd = std::env::current_dir().unwrap_or_else(|_| root.clone());
            let compiled = action::CompiledActionSet::new(&loaded.plan);
            let (findings, lexed, _) = shell_line_findings(&loaded.plan, &compiled, &root, &cwd, &joined);
            for f in findings.iter().filter(|f| matches!(f.level, Level::Ask | Level::Enforce)) {
                if opts.rule.is_some_and(|only| only != f.rule_id) {
                    continue;
                }
                let (subject, kind) = action::approval_key(&loaded.plan, f, "bash");
                let key = (opts.rule.map(str::to_owned), normalize_deny_subject(subject), kind.to_owned());
                if !key.1.is_empty() && !keys.contains(&key) {
                    keys.push(key);
                }
            }
            // What a finish rule holds back until the tests pass.
            for held in held_commands(&loaded.plan, &root, &cwd, &lexed.commands) {
                if !matches!(held.level, Level::Ask | Level::Enforce) || opts.rule.is_some_and(|only| only != held.rule_id) {
                    continue;
                }
                let key = (opts.rule.map(str::to_owned), normalize_deny_subject(&held.command), "bash".to_owned());
                if !key.1.is_empty() && !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }
        if keys.is_empty() {
            note = Some(format!(
                "note: no rule blocks `{}` as written, so this approval only matches that exact text. If words after the command were meant as Ratchet's flags, quote the command or put the flags first.",
                render::sanitize(&joined)
            ));
            keys.push((opts.rule.map(str::to_owned), normalize_deny_subject(&joined), "bash".to_owned()));
        }
        keys
    } else {
        let Some(last) = state::last_blocked_call(&state_dir)? else {
            bail!(
                "no recently blocked command or file write found; pass one explicitly, e.g. `ratchet approve \"npm install lodash\"`, `ratchet approve --write .env`, `ratchet approve --read .env`, or `ratchet approve --tool mcp__prod__sql`"
            );
        };
        if !last.targets.is_empty() {
            let mut targets: Vec<(Option<String>, String, String)> = last
                .targets
                .iter()
                .filter(|t| opts.rule.is_none() || t.rule_id.is_none() || t.rule_id.as_deref() == opts.rule)
                .map(|t| {
                    (
                        opts.rule.map(str::to_owned).or_else(|| t.rule_id.clone()),
                        normalize_deny_subject(&t.subject),
                        t.tool_kind.clone(),
                    )
                })
                .filter(|(_, s, _)| !s.is_empty())
                .collect();
            if targets.is_empty() {
                let subject = normalize_deny_subject(&last.detail);
                let kind = opts
                    .rule
                    .and_then(|r| load(&root).ok().and_then(|l| action::approval_kind_of_rule(&l.plan, r)))
                    .unwrap_or("")
                    .to_owned();
                targets.push((opts.rule.map(str::to_owned), subject, kind));
            }
            targets
        } else {
            let mut kind = String::new();
            if let Ok(loaded) = load(&root) {
                if let Some(last_kind) =
                    last.last_rule.as_deref().and_then(|rule| action::approval_kind_of_rule(&loaded.plan, rule))
                {
                    kind = last_kind.to_owned();
                }
            }
            let resolved_rule = opts.rule.map(str::to_owned).or(last.rule_id);
            let subject = normalize_deny_subject(&last.detail);
            vec![(resolved_rule, subject, kind)]
        }
    };

    let mut waivers: Vec<Waiver> = Vec::new();
    for (rule_id, subject, tool_kind) in keys {
        let waiver = Waiver {
            rule_id,
            subject,
            tool_kind,
            created_at: now,
            expires_at: now.saturating_add(ttl_secs),
            remaining: opts.uses,
        };
        state::add_waiver(&state_dir, waiver.clone())?;
        waivers.push(waiver);
    }
    let waiver = waivers[0].clone();

    if opts.json {
        crate::style::out_json(&serde_json::json!({
                "version": 1,
                "approved": true,
                "rule_id": waiver.rule_id,
                "subject": waiver.subject,
                "tool_kind": if waiver.tool_kind.is_empty() { None } else { Some(&waiver.tool_kind) },
                "remaining": waiver.remaining,
                "expires_at": waiver.expires_at,
                "ttl_secs": ttl_secs,
                "subjects": waivers.iter().map(|w| w.subject.as_str()).collect::<Vec<_>>(),
            }))?;
    } else {
        let ttl_label = format_remaining_secs(ttl_secs);
        let uses_label = if waiver.remaining == 1 {
            "once".to_string()
        } else {
            format!("{} times", waiver.remaining)
        };
        outln!("Approved {uses_label} (expires in {ttl_label}):");
        if let Some(id) = &waiver.rule_id {
            outln!("  rule     {id}");
        }
        for w in &waivers {
            outln!("  subject  {}", w.subject);
        }
        if let Some(note) = &note {
            outln!("{note}");
        }
        outln!("Next: tell your agent to retry; Ratchet will allow this without disabling the rule.");
    }
    Ok(0)
}
