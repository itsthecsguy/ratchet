//! Text and JSON output renderers, exit status, and default diagnostic hints.

use ratchet_core::skill::{Code, Diagnostic, Severity};

use crate::style;

use super::baseline::BASELINE_FILE;
use super::{LintReport, EXIT_CLEAN, EXIT_PROBLEMS};

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

pub(super) fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn format_headline(d: &Diagnostic) -> String {
    let loc = format!("{}:{}:{}", d.file, d.line, d.col);
    let badge = format!("{}[{}]", d.severity().as_str(), d.code.as_str());
    let styled_badge = match d.severity() {
        Severity::Error => style::err(&badge),
        Severity::Warning => style::warn(&badge),
    };
    format!("{}: {styled_badge}: {}", style::bold(&loc), d.message)
}

/// The text output with default options (enforceable W102s shown; prose-only
/// W102s collapsed into a summary line).
#[cfg(test)]
pub fn render_text(report: &LintReport) -> String {
    render_text_with_options(report, false)
}

/// The text output: per diagnostic `Diagnostic::headline()` and, when it
/// has one, `  hint: <hint>`; when `show_all_prose` is false, non-enforceable
/// W102 diagnostics are omitted and summarized; then one blank line and the
/// summary line.
pub fn render_text_with_options(report: &LintReport, show_all_prose: bool) -> String {
    let mut out = String::new();
    let mut printed = 0usize;
    let mut omitted_prose = 0usize;
    for d in &report.diagnostics {
        if !show_all_prose && d.code == Code::W102 && !report.is_enforceable_w102(d) {
            omitted_prose += 1;
            continue;
        }
        printed += 1;
        out.push_str(&format_headline(d));
        out.push('\n');
        if let Some(hint) = &d.hint {
            out.push_str("  ");
            out.push_str(&style::cyan("hint:"));
            out.push(' ');
            out.push_str(hint);
            out.push('\n');
        }
    }
    let s = &report.summary;
    if omitted_prose > 0 {
        if printed > 0 {
            out.push('\n');
        }
        let omitted_line = format!(
            "{} omitted; pass --all to list.",
            count(omitted_prose, "judgment claim", "judgment claims")
        );
        out.push_str(&style::dim(&omitted_line));
        out.push('\n');
    } else if printed > 0 {
        out.push('\n');
    }
    if s.prose_claims > 0 {
        let split_line = format!(
            "Claim split: {} enforceable (deterministic hooks), {} prose/judgment (keep as prose; eval with `ratchet test --models`).",
            s.enforceable_claims, s.prose_claims,
        );
        out.push_str(&style::dim(&split_line));
        out.push('\n');
    }
    if s.enforceable_claims > 0 {
        out.push_str(&format!(
            "{} run `ratchet lint --fix --rules --dry-run` to preview enforced rule blocks.\n\n",
            style::cyan("Next:"),
        ));
    }
    if s.baselined > 0 {
        let line = format!(
            "{} in {BASELINE_FILE} not shown; pass --no-baseline to list.",
            count(s.baselined, "known warning", "known warnings")
        );
        out.push_str(&style::dim(&line));
        out.push('\n');
        if report.baselined_enforceable > 0 {
            out.push_str(&format!(
                "{} {} can become {}: run `ratchet lint --fix --rules --dry-run`.\n",
                style::cyan("Next:"),
                count(report.baselined_enforceable, "of them", "of them"),
                if report.baselined_enforceable == 1 { "a rule" } else { "rules" },
            ));
        }
    }
    if !report.unused_baseline.is_empty() {
        let fixed: usize = report.unused_baseline.iter().map(|e| e.count).sum();
        out.push_str(&format!(
            "{} {} in {BASELINE_FILE} no longer {}; run `ratchet baseline --prune` to drop {}.\n",
            style::cyan("Fixed:"),
            count(fixed, "warning", "warnings"),
            if fixed == 1 { "fires" } else { "fire" },
            if fixed == 1 { "it" } else { "them" },
        ));
    }
    if s.baselined > 0 || !report.unused_baseline.is_empty() {
        out.push('\n');
    }
    let tokens_suffix = if s.always_loaded_tokens > 0 {
        format!(", ~{} always-loaded tokens", s.always_loaded_tokens)
    } else {
        String::new()
    };
    let summary_line = format!(
        "{}, {} run, {}, {}{}.",
        count(s.rules, "rule", "rules"),
        count(s.examples, "example", "examples"),
        count(s.unchecked_claims, "unchecked claim", "unchecked claims"),
        count(s.stale_references, "stale reference", "stale references"),
        tokens_suffix,
    );
    out.push_str(&style::dim(&summary_line));
    out.push('\n');
    out
}

/// The `--json` output (pretty, trailing newline): `{"version": 1,
/// "diagnostics": [{"file", "line", "col", "code", "severity", "message",
/// "hint", "rule", ("enforceable" for W102)}], "summary": Summary}`.
pub fn render_json(report: &LintReport) -> String {
    let diagnostics: Vec<serde_json::Value> = report
        .diagnostics
        .iter()
        .map(|d| {
            let mut obj = serde_json::json!({
                "file": d.file,
                "line": d.line,
                "col": d.col,
                "code": d.code.as_str(),
                "severity": d.severity().as_str(),
                "message": d.message,
                "hint": d.hint,
                "rule": d.rule_id,
            });
            if d.code == Code::W102 {
                obj["enforceable"] = serde_json::json!(report.is_enforceable_w102(d));
            }
            obj
        })
        .collect();
    let mut value = serde_json::json!({ "version": 1, "diagnostics": diagnostics, "summary": report.summary });
    if report.summary.baselined > 0 || !report.unused_baseline.is_empty() {
        value["baseline"] = serde_json::json!({
            "file": BASELINE_FILE,
            "suppressed": report.summary.baselined,
            "unused": report.unused_baseline,
        });
    }
    let mut text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_owned());
    text.push('\n');
    text
}

/// `EXIT_PROBLEMS` when there is an error, or a warning with `--strict`.
pub fn exit_status(report: &LintReport, strict: bool) -> i32 {
    let failing = report.summary.errors > 0 || (strict && report.summary.warnings > 0);
    if failing {
        EXIT_PROBLEMS
    } else {
        EXIT_CLEAN
    }
}

/// The one-line fix shown under a diagnostic when the check has nothing
/// more specific to say.
pub fn default_hint(code: Code) -> &'static str {
    match code {
        Code::E001 => "valid rule keys: when (run|write|read|tool|commit|finish), deny/require/pattern/command, in, except, level, say, fix, ok, bad (scenario: rule, task, timeout)",
        Code::E002 => "give one of the blocks its own `id:`",
        Code::E003 => "widen the rule or remove the example",
        Code::E004 => "narrow the rule or move the example to `bad:`",
        Code::E005 => "narrow one of the two rules, or drop the example if it should be denied",
        Code::E006 => "fix the YAML frontmatter syntax or add the missing required field",
        Code::W101 => "add one `ok:` and one `bad:` line; a rule without both cannot be promoted",
        Code::W102 => "add a ```rule block to this section, or mark it `<!-- ratchet: advice -->`",
        Code::W103 => "fix the name, or remove the reference",
        Code::W104 => "add a ```scenario block with `rule:` and `task:`",
        Code::W105 => "fix the path or remove the broken link/include",
        Code::W106 => "reconcile the conflicting guidance so every file agrees",
        Code::W107 => "keep these instructions in one file and refer to it from the other; copies drift apart",
        Code::W108 => "update the glob pattern to match existing files, or remove the dead rule",
    }
}

