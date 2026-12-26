//! Message templates and renderers. Pure.
//!
//! Agent- and repo-controlled strings are data: control characters are
//! replaced, backticks inside quoted commands are escaped, and every message
//! is cut to its byte cap on a UTF-8 boundary.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::types::{Finding, DENY_MAX_BYTES, MAX_FINDINGS_PER_MESSAGE, READ_TOOLS, SEARCH_TOOLS, STOP_MAX_BYTES};

/// Longest rule id shown in a message (the parser rejects longer ids).
const MAX_ID_BYTES: usize = 64;
/// Longest `source:line` reference shown in a message.
const MAX_REF_BYTES: usize = 60;
/// Longest one-line user message part.
const MAX_LINE_PART_BYTES: usize = 300;

/// Fills `{{name}}` placeholders from `vars`. Unknown placeholders are left
/// as written. Values are sanitised with `sanitize`.
pub fn render_template(template: &str, vars: &BTreeMap<&str, String>) -> String {
    let mut out = String::with_capacity(template.len() + 32);
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        match after.find("}}") {
            Some(end) => {
                match vars.get(after[..end].trim()) {
                    Some(v) => out.push_str(&sanitize(v)),
                    None => out.push_str(&rest[start..start + 2 + end + 2]),
                }
                rest = &after[end + 2..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// Replaces control characters (including newlines) with spaces and trims.
pub fn sanitize(s: &str) -> String {
    let replaced: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    replaced.trim().to_owned()
}

/// Cuts `s` to at most `max` bytes on a char boundary, ending with `…` when
/// something was removed.
pub fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    const ELLIPSIS: &str = "…";
    let (keep, tail) = if max >= ELLIPSIS.len() { (max - ELLIPSIS.len(), ELLIPSIS) } else { (max, "") };
    let mut end = keep;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + tail.len());
    out.push_str(&s[..end]);
    out.push_str(tail);
    out
}

/// `source:line` with a long source path shortened to its file name (e.g.
/// `SKILL.md:9`); just the source when the line is unknown. Personal paths
/// starting with `~/` (or `~\`) preserve a `~/…/` (or `~/`) indicator so
/// user-level rule provenance stays visible.
pub fn source_ref(source: &str, line: Option<u32>) -> String {
    let clean = sanitize(source);
    let shortened: Cow<'_, str> = if clean.len() > 24 {
        let file = clean.rsplit(['/', '\\']).find(|part| !part.is_empty()).unwrap_or(clean.as_str());
        if let Some(rest) = clean.strip_prefix("~/").or_else(|| clean.strip_prefix("~\\")) {
            if rest.contains(['/', '\\']) {
                Cow::Owned(format!("~/…/{file}"))
            } else {
                Cow::Owned(format!("~/{file}"))
            }
        } else {
            Cow::Borrowed(file)
        }
    } else {
        Cow::Borrowed(clean.as_str())
    };
    let short = truncate_bytes(&shortened, MAX_REF_BYTES - 11);
    match line {
        Some(n) => format!("{short}:{n}"),
        None => short,
    }
}

/// Sanitises data that is shown between backticks.
fn code(s: &str) -> String {
    sanitize(s).replace('`', "\\`")
}

fn rule_id(id: &str) -> String {
    truncate_bytes(&sanitize(id), MAX_ID_BYTES)
}

/// Splits a rendered message into its first sentence (with its terminator)
/// and the rest. Sentence ends inside backticks or parentheses do not count.
fn split_message(message: &str) -> (&str, &str) {
    let mut in_code = false;
    let mut depth = 0usize;
    let mut chars = message.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '`' => in_code = !in_code,
            '(' if !in_code => depth += 1,
            ')' if !in_code => depth = depth.saturating_sub(1),
            '.' | '!' | '?' if !in_code && depth == 0 => {
                if let Some((j, ' ')) = chars.peek().copied() {
                    let rest = message[j..].trim_start();
                    if !rest.is_empty() {
                        return (&message[..i + c.len_utf8()], rest);
                    }
                }
            }
            _ => {}
        }
    }
    (message, "")
}

/// `Take the clock` -> `take the clock`; acronyms and code are left alone.
fn lower_first(s: &str) -> String {
    let mut chars = s.chars();
    match (chars.next(), chars.next()) {
        (Some(a), Some(b)) if a.is_ascii_uppercase() && (b.is_ascii_lowercase() || b == ' ') => {
            let mut out = String::with_capacity(s.len());
            out.push(a.to_ascii_lowercase());
            out.push_str(&s[1..]);
            out
        }
        _ => s.to_owned(),
    }
}

/// Headline and fix of a finding: an explicit fix keeps the whole message as
/// the headline; otherwise the message's first sentence is the headline and
/// the rest is the fix.
fn headline_and_fix(finding: &Finding) -> (String, Option<String>) {
    let message = sanitize(&finding.message);
    match finding.fix.as_deref().map(sanitize).filter(|f| !f.is_empty()) {
        Some(fix) => (message, Some(fix)),
        None => {
            let (head, rest) = split_message(&message);
            let fix = if rest.is_empty() { None } else { Some(lower_first(rest)) };
            (head.to_owned(), fix)
        }
    }
}

/// Shares `budget` bytes between parts of the given lengths: short parts
/// keep their length, the long ones split what is left evenly.
fn water_fill(lens: &[usize], budget: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..lens.len()).collect();
    order.sort_unstable_by_key(|&i| (lens[i], i));
    let mut out = vec![0; lens.len()];
    let mut remaining = budget;
    for (n, &i) in order.iter().enumerate() {
        let share = remaining / (lens.len() - n);
        out[i] = lens[i].min(share);
        remaining -= out[i];
    }
    out
}

/// Truncates each part so that together they fit `budget` bytes.
fn fit(parts: &mut [String], budget: usize) {
    let lens: Vec<usize> = parts.iter().map(String::len).collect();
    for (part, max) in parts.iter_mut().zip(water_fill(&lens, budget)) {
        if part.len() > max {
            *part = truncate_bytes(part, max);
        }
    }
}

/// The deny reason for one action finding, at most `DENY_MAX_BYTES`:
///
/// ```text
/// ratchet: blocked `npm install lodash`
///   rule   pnpm-only — AGENTS.md:14 "Always use pnpm, never npm."
///   fix    pnpm add lodash
///   wrong? tell the user; they can run `ratchet wrong pnpm-only`. Do not run it yourself.
/// ```
///
/// The `fix` line is omitted when the finding has no fix; the rule message
/// then takes its place as `  why    <message>`.
pub fn render_deny(finding: &Finding) -> String {
    render_deny_with(finding, "")
}

/// Longest `also` line of a deny (the other forbidden commands of the call).
const MAX_ALSO_BYTES: usize = 170;
/// Longest command shown on the `also` line.
const MAX_ALSO_COMMAND_BYTES: usize = 48;

/// The deny reason for all `enforce` findings of one call, at most
/// `DENY_MAX_BYTES`: `render_deny` of the first, plus one line naming the
/// others so the agent does not find them one retry at a time:
///
/// ```text
///   also   `git commit -n -m x` (no-verify); `git push -f` (no-force-push)
/// ```
///
/// An empty slice gives an empty string.
pub fn render_deny_all(findings: &[&Finding]) -> String {
    let Some((first, rest)) = findings.split_first() else { return String::new() };
    let also = format_also(rest);
    render_deny_with(first, &also)
}

/// The prompt reason for one `ask` finding on harnesses with native `ask`
/// (Claude Code, Cursor), at most `DENY_MAX_BYTES`.
pub fn render_ask(finding: &Finding) -> String {
    render_ask_with(finding, "", false)
}

/// The prompt reason for all `ask` findings of one call on harnesses with
/// native `ask` (Claude Code, Cursor), at most `DENY_MAX_BYTES`.
pub fn render_ask_all(findings: &[&Finding]) -> String {
    let Some((first, rest)) = findings.split_first() else { return String::new() };
    let also = format_also(rest);
    render_ask_with(first, &also, false)
}

/// The deny-fallback reason for `ask` findings on binary-only harnesses that
/// do not support native `permissionDecision: "ask"`, instructing the user to
/// run `ratchet approve` to allow once.
pub fn render_ask_fallback_all(findings: &[&Finding]) -> String {
    let Some((first, rest)) = findings.split_first() else { return String::new() };
    let also = format_also(rest);
    render_ask_with(first, &also, true)
}

/// The deny reason of the human-only guard, at most `DENY_MAX_BYTES`: a
/// long command is cut, so that the reason stays whole.
///
/// ```text
/// ratchet: blocked `ratchet off`
///   why    Only the human can disable, mute, or demote Ratchet rules. ...
/// ```
pub fn render_human_only(command: &str, why: &str) -> String {
    let (before, after) = ("ratchet: blocked `", format!("`\n  why    {why}"));
    let command = truncate_bytes(&sanitize(command), DENY_MAX_BYTES.saturating_sub(before.len() + after.len()));
    truncate_bytes(&format!("{before}{command}{after}"), DENY_MAX_BYTES)
}

fn action_prefix_and_subject(finding: &Finding, ask: bool) -> (&'static str, String) {
    let obs = finding.observed.as_deref();
    if finding.rule_id == "opaque-command" || obs.is_some_and(|o| o.starts_with("opaque:")) {
        let subject = obs
            .map(|o| o.strip_prefix("opaque:").unwrap_or(o))
            .filter(|s| !s.is_empty())
            .unwrap_or("this command");
        let prefix = if ask {
            "ratchet: approval required for opaque command `"
        } else {
            "ratchet: blocked opaque command `"
        };
        return (prefix, code(subject));
    }
    if let Some(tool) = obs.and_then(|o| o.strip_prefix("tool:")) {
        let prefix = if ask {
            "ratchet: approval required for tool `"
        } else {
            "ratchet: blocked tool `"
        };
        return (prefix, code(tool));
    }
    let is_read = obs.is_some_and(|o| {
        o.starts_with("read:")
            || (finding.path.is_some()
                && READ_TOOLS.iter().chain(&SEARCH_TOOLS).any(|t| o.strip_prefix(t).is_some_and(|r| r.starts_with(' '))))
    });
    if is_read {
        let subject = finding
            .path
            .as_deref()
            .or_else(|| obs.and_then(|o| o.strip_prefix("read:")))
            .unwrap_or("this file");
        let prefix = if ask {
            "ratchet: approval required to read `"
        } else {
            "ratchet: blocked read of `"
        };
        return (prefix, code(subject));
    }
    match (obs, finding.path.as_deref()) {
        // The file first: a long command is cut from its end.
        (Some(o), Some(p)) if finding.hidden_write => (
            if ask { "ratchet: approval required to write `" } else { "ratchet: blocked write to `" },
            format!("{}` by `{}", code(p), code(o)),
        ),
        (Some(o), _) => (
            if ask { "ratchet: approval required for `" } else { "ratchet: blocked `" },
            code(o),
        ),
        (None, Some(p)) => (
            if ask { "ratchet: approval required to write `" } else { "ratchet: blocked write to `" },
            code(p),
        ),
        (None, None) => (
            if ask { "ratchet: approval required for `" } else { "ratchet: blocked `" },
            String::from("this call"),
        ),
    }
}

fn format_also(rest: &[&Finding]) -> String {
    let mut also = String::new();
    let mut listed = 0;
    for f in rest {
        let what = match (&f.observed, &f.path) {
            (Some(_), Some(p)) if f.hidden_write => code(p),
            (Some(o), _) => {
                let clean = o
                    .strip_prefix("opaque:")
                    .or_else(|| o.strip_prefix("tool:"))
                    .or_else(|| o.strip_prefix("read:"))
                    .unwrap_or(o);
                code(clean)
            }
            (None, Some(p)) => code(p),
            (None, None) => String::from("this call"),
        };
        let item = format!("`{}` ({})", truncate_bytes(&what, MAX_ALSO_COMMAND_BYTES), rule_id(&f.rule_id));
        let sep = if also.is_empty() { 0 } else { 2 };
        // Room is kept for "; and N more".
        if also.len() + sep + item.len() > MAX_ALSO_BYTES - 16 {
            break;
        }
        if sep > 0 {
            also.push_str("; ");
        }
        also.push_str(&item);
        listed += 1;
    }
    if listed < rest.len() {
        if !also.is_empty() {
            also.push_str("; ");
        }
        also.push_str(&format!("and {} more", rest.len() - listed));
    }
    also
}

fn render_ask_with(finding: &Finding, also: &str, include_approve_hint: bool) -> String {
    let id = rule_id(&finding.rule_id);
    let reference = source_ref(&finding.source, finding.source_line);
    let (prefix, observed) = action_prefix_and_subject(finding, true);
    let (label, third) = match finding.fix.as_deref().map(sanitize).filter(|f| !f.is_empty()) {
        Some(fix) => ("fix   ", fix),
        None => ("why   ", sanitize(&finding.message)),
    };
    let mut parts = [observed, sanitize(&finding.quote), third];

    let build = |parts: &[String; 3]| {
        let mut out = String::with_capacity(DENY_MAX_BYTES);
        out.push_str(prefix);
        out.push_str(&parts[0]);
        out.push_str("`\n  rule   ");
        out.push_str(&id);
        out.push_str(" — ");
        out.push_str(&reference);
        if !parts[1].is_empty() {
            out.push_str(" \"");
            out.push_str(&parts[1]);
            out.push('"');
        }
        if !parts[2].is_empty() {
            out.push_str("\n  ");
            out.push_str(label);
            out.push(' ');
            out.push_str(&parts[2]);
        }
        if !also.is_empty() {
            out.push_str("\n  also   ");
            out.push_str(also);
        }
        if include_approve_hint {
            out.push_str("\n  allow? tell the user; they can run `ratchet approve` once or `ratchet wrong ");
            out.push_str(&id);
            out.push_str("`. Do not run it yourself.");
        }
        out
    };

    let full = build(&parts);
    if full.len() <= DENY_MAX_BYTES {
        return full;
    }
    let variable: usize = parts.iter().map(String::len).sum();
    let fixed = full.len() - variable;
    fit(&mut parts, DENY_MAX_BYTES.saturating_sub(fixed));
    truncate_bytes(&build(&parts), DENY_MAX_BYTES)
}

fn render_deny_with(finding: &Finding, also: &str) -> String {
    let id = rule_id(&finding.rule_id);
    let reference = source_ref(&finding.source, finding.source_line);
    let (prefix, observed) = action_prefix_and_subject(finding, false);
    let (label, third) = match finding.fix.as_deref().map(sanitize).filter(|f| !f.is_empty()) {
        Some(fix) => ("fix   ", fix),
        None => ("why   ", sanitize(&finding.message)),
    };
    let mut parts = [observed, sanitize(&finding.quote), third];

    let build = |parts: &[String; 3]| {
        let mut out = String::with_capacity(DENY_MAX_BYTES);
        out.push_str(prefix);
        out.push_str(&parts[0]);
        out.push_str("`\n  rule   ");
        out.push_str(&id);
        out.push_str(" — ");
        out.push_str(&reference);
        if !parts[1].is_empty() {
            out.push_str(" \"");
            out.push_str(&parts[1]);
            out.push('"');
        }
        if !parts[2].is_empty() {
            out.push_str("\n  ");
            out.push_str(label);
            out.push(' ');
            out.push_str(&parts[2]);
        }
        if !also.is_empty() {
            out.push_str("\n  also   ");
            out.push_str(also);
        }
        out.push_str("\n  wrong? tell the user; they can run `ratchet approve` once or `ratchet wrong ");
        out.push_str(&id);
        out.push_str("`. Do not run it yourself.");
        out
    };

    let full = build(&parts);
    if full.len() <= DENY_MAX_BYTES {
        return full;
    }
    let variable: usize = parts.iter().map(String::len).sum();
    let fixed = full.len() - variable;
    fit(&mut parts, DENY_MAX_BYTES.saturating_sub(fixed));
    truncate_bytes(&build(&parts), DENY_MAX_BYTES)
}

/// Longest path kept whole when a Stop entry has to be shortened.
const MAX_PATH_BYTES: usize = 48;

/// Shortens a path in the middle: the first directory and the file name are
/// kept (`services/…/invoice.ts`). A file name that is itself too long keeps
/// its end, where the extension is.
fn shorten_path(path: &str, max: usize) -> String {
    if path.len() <= max {
        return path.to_owned();
    }
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let first = path.split(['/', '\\']).next().unwrap_or("");
    let keep_tail = |s: &str, max: usize| {
        if s.len() <= max {
            return s.to_owned();
        }
        let mut start = s.len() - max.saturating_sub(3).min(s.len());
        while start < s.len() && !s.is_char_boundary(start) {
            start += 1;
        }
        format!("…{}", &s[start..])
    };
    if name.len() + 5 >= max || first == name {
        return keep_tail(name, max);
    }
    let head = truncate_bytes(first, max - name.len() - 5);
    if head.is_empty() || head == "…" {
        return format!("…/{name}");
    }
    format!("{}/…/{name}", head.trim_end_matches('…'))
}

/// The path of a finding as messages show it, and its line; `None` for a
/// finding that is not about a file (a finish rule, a command check).
fn place_parts(finding: &Finding) -> Option<(String, Option<String>)> {
    let path = finding.path.as_deref().map(sanitize).filter(|p| !p.is_empty())?;
    Some((path, finding.line.map(|n| n.to_string())))
}

/// `path:line`, or the path alone for a finding without a line.
fn place(finding: &Finding) -> Option<String> {
    let (path, line) = place_parts(finding)?;
    Some(match line {
        Some(line) => format!("{path}:{line}"),
        None => path,
    })
}

/// True when `text` contains the path of the finding and, apart from it,
/// the line as a number of its own.
fn names_place(finding: &Finding, text: &str) -> bool {
    let digit = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit());
    let Some((path, line)) = place_parts(finding) else { return false };
    text.contains(&path)
        && line.is_none_or(|line| {
            text.split(&path).any(|part| {
                part.match_indices(&line).any(|(at, _)| {
                    !digit(part[..at].chars().next_back()) && !digit(part[at + line.len()..].chars().next())
                })
            })
        })
}

/// True when both findings say the same, each about its own place. When in
/// doubt it is false: the finding then keeps an entry of its own.
fn differ_only_in_place(a: &Finding, b: &Finding) -> bool {
    let (Some((path_a, line_a)), Some((path_b, line_b))) = (place_parts(a), place_parts(b)) else { return false };
    let places = [Some((&path_a, &path_b)), line_a.as_ref().zip(line_b.as_ref())];
    let same = |mut a: &str, mut b: &str| {
        'text: while a != b {
            loop {
                for (in_a, in_b) in places.into_iter().flatten() {
                    if let (Some(rest_a), Some(rest_b)) = (a.strip_prefix(in_a.as_str()), b.strip_prefix(in_b.as_str())) {
                        (a, b) = (rest_a, rest_b);
                        continue 'text;
                    }
                }
                let (mut chars_a, mut chars_b) = (a.chars(), b.chars());
                match (chars_a.next(), chars_b.next()) {
                    (Some(x), Some(y)) if x == y => (a, b) = (chars_a.as_str(), chars_b.as_str()),
                    _ => return false,
                }
            }
        }
        true
    };
    a.rule_id == b.rule_id
        && (&a.source, a.source_line, &a.quote) == (&b.source, b.source_line, &b.quote)
        && line_a.is_some() == line_b.is_some()
        && a.fix.is_some() == b.fix.is_some()
        && same(&a.message, &b.message)
        && same(a.fix.as_deref().unwrap_or(""), b.fix.as_deref().unwrap_or(""))
}

/// The line `   also at <place>, <place>` below an entry, at most `budget`
/// bytes, and how many places it names. A place is whole or left out; when
/// one is left out, the line ends with `…`.
fn render_also_at(others: &[&Finding], budget: usize) -> (String, usize) {
    const START: &str = "   also at ";
    const CUT: &str = "…\n";
    if others.is_empty() || budget < START.len() + CUT.len() {
        return (String::new(), 0);
    }
    let mut out = String::from(START);
    for (named, place) in others.iter().filter_map(|f| place(f)).enumerate() {
        // The last place needs room for the newline only, any other for
        // the separator and the cut mark.
        let after = if named + 1 == others.len() { "\n".len() } else { ", ".len() + CUT.len() };
        if out.len() + place.len() + after > budget {
            out.push_str(CUT);
            return (out, named);
        }
        out.push_str(&place);
        out.push_str(if named + 1 == others.len() { "\n" } else { ", " });
    }
    (out, others.len())
}

/// One numbered entry of the Stop block, at most `budget` bytes, ending
/// with a newline. The place goes in front of a message that does not name
/// it (a rule whose `say:` has no `{{file}}:{{line}}`).
fn render_stop_item(number: usize, finding: &Finding, budget: usize) -> String {
    let id = rule_id(&finding.rule_id);
    let reference = source_ref(&finding.source, finding.source_line);
    let (mut headline, fix) = headline_and_fix(finding);
    let fix = fix.unwrap_or_default();
    if let Some(place) = place(finding).filter(|_| !names_place(finding, &headline) && !names_place(finding, &fix)) {
        headline = format!("{place}: {headline}");
    }
    let mut parts = [headline, sanitize(&finding.quote), fix];

    let build = |parts: &[String; 3]| {
        let mut out = format!("{number}. [{id}] {}\n   {reference}", parts[0]);
        if !parts[1].is_empty() {
            out.push_str(" \"");
            out.push_str(&parts[1]);
            out.push('"');
        }
        if !parts[2].is_empty() {
            out.push_str(" Fix: ");
            out.push_str(&parts[2]);
        }
        out.push('\n');
        out
    };

    let mut full = build(&parts);
    if full.len() <= budget {
        return full;
    }
    // Too long: first shorten the path in the middle, so the file name and
    // the line number survive the cut.
    if let Some(path) = finding.path.as_deref().map(sanitize).filter(|p| p.len() > MAX_PATH_BYTES) {
        let short = shorten_path(&path, MAX_PATH_BYTES);
        parts[0] = parts[0].replace(&path, &short);
        parts[2] = parts[2].replace(&path, &short);
        full = build(&parts);
        if full.len() <= budget {
            return full;
        }
    }
    let variable: usize = parts.iter().map(String::len).sum();
    let fixed = full.len() - variable;
    fit(&mut parts, budget.saturating_sub(fixed));
    let fitted = build(&parts);
    if fitted.len() <= budget {
        return fitted;
    }
    let mut cut = truncate_bytes(fitted.trim_end(), budget.saturating_sub(1));
    cut.push('\n');
    cut
}

/// One entry of the Stop block: a finding, and those of the same rule that
/// say the same about another place.
struct StopEntry<'a> {
    first: &'a Finding,
    others: Vec<&'a Finding>,
}

/// The Stop block message for `enforce` findings (already in the total
/// order), at most `STOP_MAX_BYTES` and `MAX_FINDINGS_PER_MESSAGE` entries,
/// then `and N more` for the findings that are not named:
///
/// ```text
/// ratchet: 4 issues to fix before you finish
/// 1. [inject-clock] services/billing/src/invoice.ts:42 reads the system clock.
///    SKILL.md:9 "Domain code must never read the system clock." Fix: take `clock: Clock` and call `clock.now()`.
///    also at services/billing/src/invoice.ts:57, services/tax/src/vat.ts:8
/// 2. [tests-fresh] services/ changed after the last passing `pnpm test` (services/billing/src/invoice.ts).
///    SKILL.md:19 "After your last change, `pnpm test` must pass." Fix: run `pnpm test`, fix failures, then finish.
/// wrong? tell the user; they can run `ratchet wrong <id>`. Do not run it yourself.
/// ```
///
/// (`1 issue` in the singular; the ` Fix: ...` part is omitted without a fix.)
///
/// The findings of one rule share an entry when only their place differs,
/// so its sentences stand once and the room goes to the places.
///
/// When there are more entries than fit, each rule is shown once before
/// any rule is shown twice, so one rule cannot push the others into
/// `and N more`.
pub fn render_stop_block(findings: &[Finding]) -> String {
    const FOOTER: &str = "wrong? tell the user; they can run `ratchet wrong <id>`. Do not run it yourself.";
    let total = findings.len();
    // The first entry of each rule takes the findings that differ from it
    // only in their place. One with more places than the block has bytes
    // takes the rest unseen: they are only counted.
    let mut entries: Vec<StopEntry> = Vec::new();
    let mut first_of_rule: BTreeMap<&str, usize> = BTreeMap::new();
    let mut repeats: Vec<usize> = Vec::new();
    for finding in findings {
        match first_of_rule.get(finding.rule_id.as_str()) {
            Some(&i) if entries[i].others.len() > STOP_MAX_BYTES || differ_only_in_place(entries[i].first, finding) => {
                entries[i].others.push(finding);
                continue;
            }
            Some(_) => repeats.push(entries.len()),
            None => {
                first_of_rule.insert(&finding.rule_id, entries.len());
            }
        }
        entries.push(StopEntry { first: finding, others: Vec::new() });
    }
    // Pick the first entry of each rule, then the rest, both in the given
    // order; show them in the given order.
    let mut picked: Vec<usize> = first_of_rule.into_values().collect();
    picked.sort_unstable();
    picked.extend(repeats);
    picked.truncate(MAX_FINDINGS_PER_MESSAGE);
    picked.sort_unstable();
    let entries: Vec<&StopEntry> = picked.iter().map(|&i| &entries[i]).collect();
    let shown = entries.len();

    let mut out = format!(
        "ratchet: {total} issue{} to fix before you finish\n",
        if total == 1 { "" } else { "s" }
    );
    let more = |named: usize| if total > named { format!("and {} more\n", total - named) } else { String::new() };
    let room = STOP_MAX_BYTES.saturating_sub(out.len() + more(shown).len() + FOOTER.len());
    // Each entry gets an equal share of the room. One with more places
    // keeps part of its share for them, so that a long text does not push
    // them out; the text keeps half of the share, and never less than a
    // fifth of the room, which is its share when five entries are shown.
    let mut remaining = room;
    let mut kept_for_places = 0;
    let mut items = Vec::with_capacity(shown);
    let mut wanted = Vec::with_capacity(shown);
    for (i, entry) in entries.iter().enumerate() {
        let share = remaining / (shown - i);
        let want = render_also_at(&entry.others, STOP_MAX_BYTES).0.len();
        let keep = want.min(share.saturating_sub((share / 2).max(room / MAX_FINDINGS_PER_MESSAGE)));
        let item = render_stop_item(i + 1, entry.first, share - keep);
        remaining = remaining.saturating_sub(item.len() + keep);
        kept_for_places += keep;
        items.push(item);
        wanted.push(want);
    }
    // What the texts leave is for the places.
    let mut named = shown;
    let budgets = water_fill(&wanted, remaining + kept_for_places);
    for ((entry, item), budget) in entries.iter().zip(&items).zip(budgets) {
        out.push_str(item);
        let (also, places) = render_also_at(&entry.others, budget);
        out.push_str(&also);
        named += places;
    }
    out.push_str(&more(named));
    out.push_str(FOOTER);
    truncate_bytes(&out, STOP_MAX_BYTES)
}

/// One user-only warn line:
/// `ratchet: [no-module-mocking] services/api/src/db.test.ts:12 uses a module mock (SKILL.md:13). Not blocking.`
/// i.e. `ratchet: [<id>] <message> (<source_ref>). Not blocking.` The
/// message is the first sentence of the rule message without its full stop.
pub fn render_warn_line(finding: &Finding) -> String {
    let message = sanitize(&finding.message);
    let (head, _) = split_message(&message);
    let head = truncate_bytes(head.trim_end_matches('.').trim_end(), MAX_LINE_PART_BYTES);
    format!(
        "ratchet: [{}] {} ({}). Not blocking.",
        rule_id(&finding.rule_id),
        head,
        source_ref(&finding.source, finding.source_line)
    )
}

/// `ratchet: <id> not verified (the agent asked a question). It is checked again at the next finish.`
pub fn render_question_line(rule_id_text: &str) -> String {
    format!(
        "ratchet: {} not verified (the agent asked a question). It is checked again at the next finish.",
        rule_id(rule_id_text)
    )
}

/// User-only line when findings stay open but Stop does not block again:
/// `ratchet: 2 issues still open (inject-clock, tests-fresh). Not blocking again; CI will check them.`
pub fn render_still_open_line(findings: &[Finding]) -> String {
    let ids: BTreeSet<String> = findings.iter().map(|f| rule_id(&f.rule_id)).collect();
    let mut listed: Vec<String> = ids.iter().take(MAX_FINDINGS_PER_MESSAGE).cloned().collect();
    if ids.len() > listed.len() {
        listed.push(format!("and {} more", ids.len() - listed.len()));
    }
    let n = findings.len();
    let (noun, pronoun) = if n == 1 { ("issue", "it") } else { ("issues", "them") };
    format!(
        "ratchet: {n} {noun} still open ({}). Not blocking again; CI will check {pronoun}.",
        listed.join(", ")
    )
}

/// `ratchet: <what> skipped at finish (<reason>).`, plus
/// ` CI will check artifact rules.` when `ci` (the plan has artifact rules,
/// which `ratchet check --ci` evaluates). Nothing else runs them later, so
/// nothing else is promised.
pub fn render_deferral_line(what: &str, reason: &str, ci: bool) -> String {
    format!(
        "ratchet: {} skipped at finish ({}).{}",
        truncate_bytes(&sanitize(what), MAX_LINE_PART_BYTES),
        truncate_bytes(&sanitize(reason), MAX_LINE_PART_BYTES),
        if ci { " CI will check artifact rules." } else { "" }
    )
}

/// The once-per-session line for a `checks.yaml` that cannot be used, or
/// has checks that cannot be read. `detail` is the first problem.
///
/// `ratchet: checks.yaml is invalid; no checks are running (<detail>). Run ratchet doctor.`
/// `ratchet: 2 checks are invalid and not evaluated (<detail>). Run ratchet doctor.`
pub fn render_config_line(skipped: Option<usize>, detail: &str) -> String {
    let detail = truncate_bytes(&sanitize(detail), 200);
    match skipped {
        None => format!("ratchet: checks.yaml is invalid; no checks are running ({detail}). Run ratchet doctor."),
        Some(1) => format!("ratchet: 1 check is invalid and not evaluated ({detail}). Run ratchet doctor."),
        Some(n) => {
            format!("ratchet: {n} checks are invalid and not evaluated ({detail}). Run ratchet doctor.")
        }
    }
}

/// The once-per-session line for personal rules that a repository rule
/// with the same id replaced. `detail` is the first of them; its file
/// paths come from the repository, so it is sanitized and cut.
pub fn render_replaced_line(count: usize, detail: &str) -> String {
    let detail = truncate_bytes(&sanitize(detail), 200);
    if count == 1 {
        format!("ratchet: 1 personal rule is replaced by a repository rule here ({detail}). Run ratchet status.")
    } else {
        format!("ratchet: {count} personal rules are replaced by repository rules here ({detail}). Run ratchet status.")
    }
}

/// The once-per-session line for locked personal rules (`locked: true`) that
/// overrode a colliding repository rule with the same id. `first` is the
/// first of them; its file paths come from the repository, so it is
/// sanitized and cut.
pub fn render_locked_line(count: usize, first: &str) -> String {
    let detail = truncate_bytes(&sanitize(first), 200);
    if count == 1 {
        format!("ratchet: 1 locked personal rule overrides a repository rule here ({detail}). Run ratchet status.")
    } else {
        format!("ratchet: {count} locked personal rules override repository rules here ({detail}). Run ratchet status.")
    }
}

/// The once-per-session label:
/// `ratchet: 2 checks not evaluated; CI will run them. Run ratchet doctor.`
/// (`1 check` in the singular.)
pub fn render_label(not_evaluated: usize) -> String {
    if not_evaluated == 1 {
        String::from("ratchet: 1 check not evaluated; CI will run it. Run ratchet doctor.")
    } else {
        format!("ratchet: {not_evaluated} checks not evaluated; CI will run them. Run ratchet doctor.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Kind, Level};

    fn finding(id: &str, message: &str) -> Finding {
        Finding {
            rule_id: id.into(),
            kind: Kind::Artifact,
            level: Level::Enforce,
            message: message.into(),
            fix: None,
            source: ".claude/skills/ts-service/SKILL.md".into(),
            source_line: Some(9),
            quote: "Domain code must never read the system clock.".into(),
            path: None,
            line: None,
            observed: None,
            heuristic: false,
            hidden_write: false,
        }
    }

    #[test]
    fn template_fills_known_and_keeps_unknown() {
        let mut vars = BTreeMap::new();
        vars.insert("file", String::from("a.ts"));
        vars.insert("args", String::from("i\nzod"));
        assert_eq!(render_template("{{file}}:{{line}} {{ args }} {{", &vars), "a.ts:{{line}} i zod {{");
    }

    #[test]
    fn truncation_respects_char_boundaries() {
        assert_eq!(truncate_bytes("abc", 3), "abc");
        assert_eq!(truncate_bytes("abcdefgh", 6), "abc…");
        let cut = truncate_bytes("ééééé", 6);
        assert!(cut.len() <= 6 && cut.ends_with('…'));
        assert_eq!(truncate_bytes("abc", 2), "ab");
    }

    #[test]
    fn source_ref_shortens_long_paths() {
        assert_eq!(source_ref(".claude/skills/ts-service/SKILL.md", Some(9)), "SKILL.md:9");
        assert_eq!(source_ref(r".claude\skills\ts-service\SKILL.md", Some(9)), "SKILL.md:9");
        assert_eq!(source_ref("~/.config/ratchet/rules.md", Some(6)), "~/…/rules.md:6");
        assert_eq!(source_ref(r"~\.config\ratchet\rules.md", Some(6)), "~/…/rules.md:6");
        assert_eq!(source_ref("~/rules.md", Some(6)), "~/rules.md:6");
        assert_eq!(source_ref("AGENTS.md", Some(14)), "AGENTS.md:14");
        assert_eq!(source_ref("AGENTS.md", None), "AGENTS.md");
    }

    #[test]
    fn deny_matches_the_plan_format() {
        let mut f = finding("pnpm-only", "This repo is a pnpm workspace; npm writes a second lockfile.");
        f.kind = Kind::Action;
        f.source = "AGENTS.md".into();
        f.source_line = Some(14);
        f.quote = "Always use pnpm, never npm.".into();
        f.observed = Some("npm install lodash".into());
        f.fix = Some("pnpm add lodash".into());
        assert_eq!(
            render_deny(&f),
            "ratchet: blocked `npm install lodash`\n  rule   pnpm-only — AGENTS.md:14 \"Always use pnpm, never npm.\"\n  fix    pnpm add lodash\n  wrong? tell the user; they can run `ratchet approve` once or `ratchet wrong pnpm-only`. Do not run it yourself."
        );
        f.fix = None;
        assert!(render_deny(&f).contains("\n  why    This repo is a pnpm workspace; npm writes a second lockfile.\n"));
    }

    /// `echo x > migrations/1.sql`: the command alone does not say which
    /// file it may not write.
    #[test]
    fn a_write_the_command_does_not_name_is_shown_with_its_file() {
        let mut f = finding("applied-migrations", "Add a new migration.");
        f.path = Some("migrations/1.sql".into());
        f.observed = Some("echo a".into());
        f.hidden_write = true;
        assert!(render_deny(&f).starts_with("ratchet: blocked write to `migrations/1.sql` by `echo a`\n"));
        assert!(render_ask(&f).starts_with("ratchet: approval required to write `migrations/1.sql` by `echo a`\n"));
        let mut first = f.clone();
        first.observed = Some(format!("echo {}", "x".repeat(900)));
        let both = render_deny_all(&[&first, &f]);
        assert!(both.starts_with("ratchet: blocked write to `migrations/1.sql` by `echo xxx"), "{both}");
        assert!(both.contains("\n  also   `migrations/1.sql` (applied-migrations)\n") && both.len() <= DENY_MAX_BYTES, "{both}");
        f.hidden_write = false;
        assert!(render_deny(&f).starts_with("ratchet: blocked `echo a`\n"));
    }

    #[test]
    fn the_human_only_reason_stays_whole_after_a_long_command() {
        let why = "Only the human can do this. Do not run it yourself.";
        assert_eq!(render_human_only("ratchet off", why), format!("ratchet: blocked `ratchet off`\n  why    {why}"));
        let long = render_human_only(&format!("ratchet off {}", "é".repeat(900)), why);
        assert!(long.starts_with("ratchet: blocked `ratchet off é") && long.ends_with(&format!("…`\n  why    {why}")), "{long}");
        assert!(long.len() <= DENY_MAX_BYTES);
    }

    #[test]
    fn deny_is_capped_and_escapes_data() {
        let mut f = finding(&"x".repeat(200), &"m".repeat(2000));
        f.observed = Some(format!("echo `date`\n{}", "é".repeat(2000)));
        f.quote = "q".repeat(2000);
        f.fix = Some("f".repeat(2000));
        let out = render_deny(&f);
        assert!(out.len() <= DENY_MAX_BYTES, "{}", out.len());
        assert!(out.contains("echo \\`date\\` "));
        assert!(out.ends_with("Do not run it yourself."));
        assert_eq!(out.lines().count(), 4);
    }

    #[test]
    fn stop_block_matches_the_plan_format() {
        let mut a = finding(
            "inject-clock",
            "services/billing/src/invoice.ts:42 reads the system clock. Take `clock: Clock` and call `clock.now()`.",
        );
        a.path = Some("services/billing/src/invoice.ts".into());
        a.line = Some(42);
        let mut b = finding(
            "tests-fresh",
            "services/ changed after the last passing `pnpm test` (services/billing/src/invoice.ts). Run `pnpm test`, fix failures, then finish.",
        );
        b.kind = Kind::Freshness;
        b.source_line = Some(19);
        b.quote = "After your last change, `pnpm test` must pass.".into();
        let expected = "ratchet: 2 issues to fix before you finish\n\
1. [inject-clock] services/billing/src/invoice.ts:42 reads the system clock.\n   SKILL.md:9 \"Domain code must never read the system clock.\" Fix: take `clock: Clock` and call `clock.now()`.\n\
2. [tests-fresh] services/ changed after the last passing `pnpm test` (services/billing/src/invoice.ts).\n   SKILL.md:19 \"After your last change, `pnpm test` must pass.\" Fix: run `pnpm test`, fix failures, then finish.\n\
wrong? tell the user; they can run `ratchet wrong <id>`. Do not run it yourself.";
        assert_eq!(render_stop_block(&[a.clone(), b]), expected);
        assert!(render_stop_block(&[a]).starts_with("ratchet: 1 issue to fix before you finish\n"));
    }

    #[test]
    fn stop_block_is_capped_with_and_n_more() {
        let many: Vec<Finding> = (0..9)
            .map(|i| {
                let mut f = finding(&format!("rule-{i}"), &"long message é ".repeat(100));
                f.quote = "quote ".repeat(100);
                f.fix = Some("fix ".repeat(100));
                f
            })
            .collect();
        let out = render_stop_block(&many);
        assert!(out.len() <= STOP_MAX_BYTES, "{}", out.len());
        assert!(out.starts_with("ratchet: 9 issues to fix"));
        assert!(out.contains("5. [rule-4]") && !out.contains("6. ["));
        assert!(out.contains("\nand 4 more\nwrong? tell the user"));
        assert!(out.ends_with("Do not run it yourself."));
    }

    /// Review finding: with long paths the cut removed the file name and
    /// the line number, and one rule filled every slot.
    #[test]
    fn stop_block_keeps_file_names_and_shows_each_rule() {
        let dir = format!("services/{}-é", "very-long-directory-name".repeat(6));
        let mut many: Vec<Finding> = Vec::new();
        for file in 0..9 {
            for line in [3u32, 7] {
                let path = format!("{dir}/file{file}.ts");
                let mut f = finding("no-ts-ignore", &format!("{path}:{line} adds a suppression. Fix the underlying problem instead."));
                f.path = Some(path);
                f.line = Some(line);
                many.push(f);
            }
        }
        let mut fresh = finding("tests-fresh", "Files changed after the last passing `pnpm test`. Run `pnpm test`.");
        fresh.kind = Kind::Freshness;
        many.push(fresh);
        let out = render_stop_block(&many);
        assert!(out.len() <= STOP_MAX_BYTES, "{}", out.len());
        assert!(out.starts_with("ratchet: 19 issues to fix"), "{out}");
        assert!(out.contains("/file0.ts:3 adds a suppression"), "{out}");
        assert!(out.contains(&format!("\n   also at {dir}/file0.ts:7, {dir}/file1.ts:3, ")), "{out}");
        assert!(out.contains("[tests-fresh] Files changed"), "{out}");
        assert_eq!(named_and_more(&out), (19, true), "{out}");

        // Entries that say something else each keep the short path.
        for (i, f) in many.iter_mut().enumerate() {
            f.quote = format!("Domain code must never read the system clock ({i}).");
        }
        let out = render_stop_block(&many);
        assert!(out.contains("/…/file0.ts:3 adds a suppression"), "{out}");
        assert!(out.contains("/…/file0.ts:7 adds"), "{out}");
        assert!(out.contains("[tests-fresh] Files changed"), "{out}");
        assert!(out.contains("\nand 14 more\n"), "{out}");

        assert_eq!(shorten_path("a/b/c.ts", 48), "a/b/c.ts");
        assert_eq!(shorten_path(&format!("services/{}/invoice.ts", "x".repeat(80)), 30), "services/…/invoice.ts");
        assert_eq!(shorten_path(&format!(r"services\{}\invoice.ts", "x".repeat(80)), 30), "services/…/invoice.ts");
        let long_name = shorten_path(&format!("src/{}.test.ts", "n".repeat(80)), 30);
        assert!(long_name.len() <= 30 && long_name.ends_with(".test.ts"), "{long_name}");
    }

    /// The entries, the places below them and the `and N more` of a Stop
    /// block, added up, and whether it leaves some out.
    fn named_and_more(out: &str) -> (usize, bool) {
        let more = out.lines().find_map(|l| l.strip_prefix("and ")?.strip_suffix(" more")?.parse::<usize>().ok());
        let entries = out.lines().filter(|l| l.starts_with(|c: char| c.is_ascii_digit())).count();
        let places: usize = out
            .lines()
            .filter_map(|l| l.strip_prefix("   also at "))
            .map(|l| l.split(", ").filter(|p| *p != "…").count())
            .sum();
        (entries + places + more.unwrap_or(0), more.is_some())
    }

    fn line_finding(id: &str, path: &str, line: u32, message: &str) -> Finding {
        let mut f = finding(id, &message.replace("{{file}}", path).replace("{{line}}", &line.to_string()));
        f.path = Some(path.into());
        f.line = Some(line);
        f
    }

    /// One hit reads as before; only a message without its place gets it.
    #[test]
    fn stop_block_adds_only_a_missing_place() {
        let block = |f: &Finding| render_stop_block(std::slice::from_ref(f));
        let with = |entry: &str| {
            format!(
                "ratchet: 1 issue to fix before you finish\n1. [r] {entry}\n\
wrong? tell the user; they can run `ratchet wrong <id>`. Do not run it yourself."
            )
        };
        const QUOTE: &str = "\n   SKILL.md:9 \"Domain code must never read the system clock.\"";
        for (message, headline, fix) in [
            ("{{file}}:{{line}} reads the clock. Take a clock.", "src/a.ts:12 reads the clock.", " Fix: take a clock."),
            ("Line {{line}} of {{file}} reads the clock.", "Line 12 of src/a.ts reads the clock.", ""),
            ("No clock here. See {{file}}:{{line}}.", "No clock here.", " Fix: see src/a.ts:12."),
            ("Do not read the clock.", "src/a.ts:12: Do not read the clock.", ""),
            ("{{file}} reads the clock.", "src/a.ts:12: src/a.ts reads the clock.", ""),
            ("{{file}} has 120 hits.", "src/a.ts:12: src/a.ts has 120 hits.", ""),
        ] {
            let out = block(&line_finding("r", "src/a.ts", 12, message));
            assert_eq!(out, with(&format!("{headline}{QUOTE}{fix}")), "{message}");
        }

        // A diff rule has no line; a finish rule and a command check have
        // no place.
        let mut f = finding("r", "db/1.sql has shipped.");
        f.path = Some("db/1.sql".into());
        assert_eq!(block(&f), with(&format!("db/1.sql has shipped.{QUOTE}")));
        f.message = "Never edit a migration.".into();
        assert_eq!(block(&f), with(&format!("db/1.sql: Never edit a migration.{QUOTE}")));
        f.fix = Some("git checkout -- db/1.sql".into());
        assert_eq!(block(&f), with(&format!("Never edit a migration.{QUOTE} Fix: git checkout -- db/1.sql")));
        (f.path, f.fix) = (None, None);
        assert_eq!(block(&f), with(&format!("Never edit a migration.{QUOTE}")));

        // The place is data: no control characters, and a long path keeps
        // its file name and line when the entry has to be cut.
        let f = line_finding("r", "src/a\n2. [x] b.ts", 3, "Do not.");
        assert!(block(&f).contains("\n1. [r] src/a 2. [x] b.ts:3: Do not.\n"), "{}", block(&f));
        let path = format!("services/{}/invoice.ts", "é".repeat(60));
        let f = line_finding("r", &path, 7, &"Do not read the clock ".repeat(100));
        let out = block(&f);
        assert!(out.len() <= STOP_MAX_BYTES, "{}", out.len());
        assert!(out.contains("[r] services/…/invoice.ts:7: Do not read"), "{out}");
    }

    #[test]
    fn stop_block_names_every_place_of_a_rule_once() {
        for message in [
            "{{file}}:{{line}} leaves `console.log`. Use the logger instead.",
            "Do not leave `console.log`. Use the logger instead.",
            "Line {{line}} of {{file}} leaves `console.log`.",
        ] {
            let many: Vec<Finding> = (0..40)
                .map(|i| line_finding("no-log", &format!("src/feature{}/widget{i:02}.ts", i / 5), i % 3 + 1, message))
                .collect();
            let out = render_stop_block(&many);
            assert!(out.len() <= STOP_MAX_BYTES, "{}", out.len());
            assert_eq!(out.matches("Domain code").count(), 1, "{out}");
            assert_eq!(named_and_more(&out), (40, false), "{out}");
            // Also right after another: a prefix of the path is no place.
            for f in &many[1..] {
                let place = format!("{}:{}", f.path.as_deref().unwrap(), f.line.unwrap());
                assert_eq!(out.matches(&place).count(), 1, "{place}\n{out}");
            }
        }
    }

    /// Several rules, long texts, long and non-ASCII paths: within the cap,
    /// no place is cut, every rule has places, and the numbers add up.
    #[test]
    fn stop_block_with_more_places_than_fit() {
        for words in [1, 20, 100] {
            for rules in 1..=7usize {
                let mut many: Vec<Finding> = Vec::new();
                for rule in 0..rules {
                    for i in 0..60 {
                        let path = format!("packages/{}/ünï/widget{i:02}.ts", "long-name".repeat(rule));
                        let mut f = line_finding(&format!("rule-{rule}"), &path, 12, "{{file}}:{{line}} logs. ");
                        f.fix = Some("use the logger ".repeat(words));
                        many.push(f);
                    }
                }
                let places: BTreeSet<String> = many.iter().filter_map(place).collect();
                let out = render_stop_block(&many);
                assert!(out.len() <= STOP_MAX_BYTES, "{}", out.len());
                assert_eq!(named_and_more(&out), (many.len(), true), "{out}");
                assert_eq!(out.lines().filter(|l| l.starts_with("   SKILL.md")).count(), rules.min(5), "{out}");
                for line in out.lines().filter_map(|l| l.strip_prefix("   also at ")) {
                    let line = line.strip_suffix('…').expect("a cut line ends with its mark");
                    assert!(line.split_terminator(", ").all(|p| places.contains(p)), "{out}");
                }
                if rules <= 3 {
                    assert_eq!(out.matches("   also at packages").count(), rules, "{out}");
                }
                assert_eq!(out, render_stop_block(&many));
            }
        }
    }

    /// A change with very many hits: the numbers still add up.
    #[test]
    fn stop_block_with_very_many_places() {
        let many: Vec<Finding> =
            (1..=20_000).map(|n| line_finding("r", &format!("{}", n % 7), n, "Do not read the clock.")).collect();
        let out = render_stop_block(&many);
        assert!(out.len() <= STOP_MAX_BYTES && out.len() > STOP_MAX_BYTES - 20, "{}", out.len());
        assert_eq!(named_and_more(&out), (20_000, true), "{out}");
    }

    /// What says something else keeps its own entry.
    #[test]
    fn stop_block_folds_only_what_differs_in_its_place() {
        let a = line_finding("r", "src/a.ts", 1, "{{file}}:{{line}} reads the clock.");
        let b = line_finding("r", "src/b.ts", 1, "{{file}}:{{line}} reads the time.");
        let c = line_finding("r", "src/c.ts", 11, "{{file}}:{{line}} reads the clock.");
        let d = line_finding("s", "src/d.ts", 1, "{{file}}:{{line}} reads the clock.");
        let out = render_stop_block(&[a, b, c, d]);
        assert!(out.contains("1. [r] src/a.ts:1 reads the clock.\n   SKILL.md:9"), "{out}");
        assert!(out.contains("\n   also at src/c.ts:11\n2. [r] src/b.ts:1 reads the time.\n"), "{out}");
        assert!(out.contains("\n3. [s] src/d.ts:1 reads the clock.\n"), "{out}");
        assert_eq!(out.matches("also at").count(), 1, "{out}");

        // Findings without a place: a finish rule or a command check.
        let two = [finding("t", "The build fails."), finding("t", "The build fails.")];
        assert!(render_stop_block(&two).contains("\n2. [t] The build fails.\n"));
    }

    #[test]
    fn deny_all_names_the_other_commands_within_the_cap() {
        let mut a = finding("pnpm-only", "m");
        a.observed = Some("npm i".into());
        a.fix = Some("pnpm i".into());
        assert_eq!(render_deny_all(&[&a]), render_deny(&a));
        let mut b = finding("no-verify", "m");
        b.observed = Some("git commit -n -m x".into());
        let out = render_deny_all(&[&a, &b]);
        assert!(out.contains("\n  also   `git commit -n -m x` (no-verify)\n  wrong? "), "{out}");
        let others: Vec<Finding> = (0..40)
            .map(|i| {
                let mut f = finding(&format!("rule-{i}"), "m");
                f.observed = Some("x".repeat(300));
                f
            })
            .collect();
        let mut all: Vec<&Finding> = vec![&a];
        all.extend(others.iter());
        let mut long = a.clone();
        long.quote = "q".repeat(2000);
        all[0] = &long;
        let out = render_deny_all(&all);
        assert!(out.len() <= DENY_MAX_BYTES, "{}", out.len());
        assert!(out.contains("more\n  wrong? "), "{out}");
        assert!(out.ends_with("Do not run it yourself."));
        assert_eq!(render_deny_all(&[]), "");
    }

    #[test]
    fn one_line_messages() {
        assert_eq!(
            render_config_line(None, "invalid YAML: x"),
            "ratchet: checks.yaml is invalid; no checks are running (invalid YAML: x). Run ratchet doctor."
        );
        assert!(render_config_line(Some(1), "pnpm-only: unknown key").starts_with("ratchet: 1 check is invalid"));
        let mut f = finding(
            "no-module-mocking",
            "services/api/src/db.test.ts:12 uses a module mock. Pass a fake through the constructor instead.",
        );
        f.source_line = Some(13);
        assert_eq!(
            render_warn_line(&f),
            "ratchet: [no-module-mocking] services/api/src/db.test.ts:12 uses a module mock (SKILL.md:13). Not blocking."
        );
        assert_eq!(
            render_question_line("tests-fresh"),
            "ratchet: tests-fresh not verified (the agent asked a question). It is checked again at the next finish."
        );
        assert_eq!(
            render_deferral_line("artifact rules", "more than 200 changed files", true),
            "ratchet: artifact rules skipped at finish (more than 200 changed files). CI will check artifact rules."
        );
        assert_eq!(
            render_deferral_line("commits before the branch moved", "the session base is no longer in the history", false),
            "ratchet: commits before the branch moved skipped at finish (the session base is no longer in the history)."
        );
        assert!(!render_deferral_line("x", "y", true).contains("pre-push"));
        assert_eq!(render_label(2), "ratchet: 2 checks not evaluated; CI will run them. Run ratchet doctor.");
        assert_eq!(render_label(1), "ratchet: 1 check not evaluated; CI will run it. Run ratchet doctor.");
        assert_eq!(
            render_locked_line(1, "no-force-push: ~/.config/ratchet/rules.md vs AGENTS.md"),
            "ratchet: 1 locked personal rule overrides a repository rule here (no-force-push: ~/.config/ratchet/rules.md vs AGENTS.md). Run ratchet status."
        );
        assert_eq!(
            render_locked_line(2, "no-force-push\nmore"),
            "ratchet: 2 locked personal rules override repository rules here (no-force-push more). Run ratchet status."
        );
        let g = finding("tests-fresh", "x");
        assert_eq!(
            render_still_open_line(&[f.clone(), g]),
            "ratchet: 2 issues still open (no-module-mocking, tests-fresh). Not blocking again; CI will check them."
        );
        assert!(render_still_open_line(&[f]).starts_with("ratchet: 1 issue still open (no-module-mocking)."));
    }

    #[test]
    fn render_deny_and_ask_prefixes_for_read_tool_and_opaque() {
        let mut read_f = finding("no-secret-reads", "Do not read .env.");
        read_f.kind = Kind::Action;
        read_f.path = Some(".env".into());
        read_f.observed = Some("Read .env".into());
        assert!(render_deny(&read_f).starts_with("ratchet: blocked read of `.env`\n"));
        assert!(render_ask(&read_f).starts_with("ratchet: approval required to read `.env`\n"));

        let mut tool_f = finding("no-prod-mcp", "Do not invoke prod MCP tools.");
        tool_f.kind = Kind::Action;
        tool_f.observed = Some("tool:mcp__prod__drop_db".into());
        assert!(render_deny(&tool_f).starts_with("ratchet: blocked tool `mcp__prod__drop_db`\n"));
        assert!(render_ask(&tool_f).starts_with("ratchet: approval required for tool `mcp__prod__drop_db`\n"));
        // A shell command whose program is named `tool`.
        tool_f.observed = Some("tool install x".into());
        assert!(render_deny(&tool_f).starts_with("ratchet: blocked `tool install x`\n"));
        tool_f.observed = Some("tool:mcp__prod__drop_db".into());

        let opaque_f = crate::action::opaque_finding(Level::Enforce, "$CMD install", "DynamicProgram");
        assert!(render_deny(&opaque_f).starts_with("ratchet: blocked opaque command `$CMD install`\n"));
        assert!(render_ask(&opaque_f).starts_with("ratchet: approval required for opaque command `$CMD install`\n"));

        // format_also strips internal prefixes cleanly.
        let both = render_deny_all(&[&read_f, &tool_f]);
        assert!(both.contains("also   `mcp__prod__drop_db` (no-prod-mcp)"), "{both}");
    }
}
