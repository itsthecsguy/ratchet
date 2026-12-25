//! Text and JSON output renderers, exit status, and default diagnostic hints.

use std::sync::OnceLock;

use ratchet_core::skill::{
    Code, Diagnostic, Severity, RULE_COMMIT_KEYS, RULE_COMMON_KEYS, RULE_FINISH_KEYS, RULE_READ_KEYS, RULE_RUN_KEYS, RULE_TOOL_KEYS,
    RULE_WRITE_KEYS, SCENARIO_KEYS,
};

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
    render_text_inner(report, show_all_prose, false)
}

/// The text output under a `--fix --rules --dry-run` preview: the next step
/// is to write the blocks, not to preview them a second time.
pub fn render_text_after_preview(report: &LintReport, show_all_prose: bool) -> String {
    render_text_inner(report, show_all_prose, true)
}

fn render_text_inner(report: &LintReport, show_all_prose: bool, previewed: bool) -> String {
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
        let step = if previewed {
            "run `ratchet lint --fix --rules` to write them."
        } else {
            "run `ratchet lint --fix --rules --dry-run` to preview enforced rule blocks."
        };
        out.push_str(&format!("{} {step}\n\n", style::cyan("Next:")));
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
                "{} {} can become {}: run `ratchet lint --fix --rules{}`.\n",
                style::cyan("Next:"),
                count(report.baselined_enforceable, "of them", "of them"),
                if report.baselined_enforceable == 1 { "a rule" } else { "rules" },
                if previewed { "" } else { " --dry-run" },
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
    // Rules kept in checks.yaml are rules too: "0 rules" for a repository
    // that has six there reads as "nothing is enforced".
    let in_checks_file = if s.checks_file_rules > 0 {
        format!(" ({} in {})", s.checks_file_rules, ratchet_io::paths::CHECKS_FILE)
    } else {
        String::new()
    };
    let summary_line = format!(
        "{}{in_checks_file}, {} run, {}, {}{}.",
        count(s.rules + s.checks_file_rules, "rule", "rules"),
        count(s.examples, "example", "examples"),
        count(s.unchecked_claims, "unchecked claim", "unchecked claims"),
        count(s.stale_references, "stale reference", "stale references"),
        tokens_suffix,
    );
    out.push_str(&style::dim(&summary_line));
    out.push('\n');
    out
}

/// The last line of a `--strict` run whose only findings are the judgment
/// claims the text output leaves out: without it the run would fail and
/// show no reason. Empty in every other case.
pub fn render_strict_note(report: &LintReport, show_all_prose: bool) -> String {
    if report.diagnostics.is_empty() || shown(report, show_all_prose).next().is_some() {
        return String::new();
    }
    format!(
        "{} --strict counts {}: pass --all to list, then mark advice with `<!-- ratchet: advice -->` or record today's with `ratchet baseline`.\n",
        style::warn("Failed:"),
        count(report.diagnostics.len(), "omitted claim as a warning", "omitted claims as warnings"),
    )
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

/// The diagnostics a person is shown: every one, less the claims no rule
/// can check unless `--all` asks for them. SARIF and the annotations carry
/// these and no more, so a pull request is not buried under judgment calls.
fn shown(report: &LintReport, show_all_prose: bool) -> impl Iterator<Item = &Diagnostic> {
    report.diagnostics.iter().filter(move |d| show_all_prose || d.code != Code::W102 || report.is_enforceable_w102(d))
}

/// What a code checks, in a sentence: the rule description in SARIF.
pub fn code_summary(code: Code) -> &'static str {
    match code {
        Code::E001 => "A rule or scenario block does not parse, or has a key Ratchet does not know.",
        Code::E002 => "Two rules have the same id.",
        Code::E003 => "A `bad` example is not caught by its rule.",
        Code::E004 => "An `ok` example is caught by its rule.",
        Code::E005 => "An `ok` example of one rule is caught by another rule.",
        Code::E006 => "The frontmatter of a skill or rule file is malformed or lacks a required field.",
        Code::W101 => "A rule has no examples.",
        Code::W102 => "An instruction says always, never or must, and no rule checks it.",
        Code::W103 => "The guidance names a path, script, symbol or variable that does not exist.",
        Code::W104 => "A rule has no scenario.",
        Code::W105 => "A link or an `@file` include points at a file that does not exist.",
        Code::W106 => "Two guidance files, or a file and the repository, disagree.",
        Code::W107 => "The same instruction paragraph is in two guidance files.",
        Code::W108 => "A glob in frontmatter or in a rule matches no file.",
        Code::W109 => "A skill's name is not a valid skill name, or is not the name of its directory.",
        Code::W110 => "The guidance tells the agent to run a command that one of its own rules denies.",
        Code::W111 => "A rule has a check this build does not evaluate, so it never runs.",
        Code::W112 => "A skill's `allowed-tools` pre-approves a command that one of the rules denies.",
        Code::W113 => "Two skills of one project have the same name and different text.",
    }
}

/// A path as the URI reference SARIF wants: forward slashes, and the few
/// characters a URI reserves escaped.
fn sarif_uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.strip_prefix("./").unwrap_or(path).chars() {
        match c {
            '\\' => out.push('/'),
            ' ' => out.push_str("%20"),
            '%' => out.push_str("%25"),
            '#' => out.push_str("%23"),
            '?' => out.push_str("%3F"),
            c => out.push(c),
        }
    }
    out
}

/// The `--format sarif` output: one SARIF 2.1.0 run. Every code is a rule,
/// so `ruleIndex` does not depend on what fired. Columns count characters
/// (`columnKind: unicodeCodePoints`), as `Diagnostic::col` does. A result's
/// fingerprint is the file, the code and the message without positions
/// (what the lint baseline records), so an alert survives the lines above
/// it changing.
pub fn render_sarif(report: &LintReport, show_all_prose: bool) -> String {
    use sha2::{Digest, Sha256};
    let rules: Vec<serde_json::Value> = Code::ALL
        .iter()
        .map(|code| {
            let level = if code.as_str().starts_with('E') { "error" } else { "warning" };
            serde_json::json!({
                "id": code.as_str(),
                "shortDescription": { "text": code_summary(*code) },
                "help": { "text": default_hint(*code) },
                "defaultConfiguration": { "level": level },
            })
        })
        .collect();
    let mut seen: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let results: Vec<serde_json::Value> = shown(report, show_all_prose)
        .map(|d| {
            let text = match &d.hint {
                Some(hint) => format!("{}\nhint: {hint}", d.message),
                None => d.message.clone(),
            };
            // The same finding twice in a file is two alerts, not one.
            let key = format!("{}\0{}\0{}", d.file, d.code.as_str(), super::baseline::recorded_message(d));
            let nth = seen.entry(key.clone()).or_insert(0);
            *nth += 1;
            let digest = Sha256::digest(format!("{key}\0{nth}").as_bytes());
            let fingerprint: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
            serde_json::json!({
                "ruleId": d.code.as_str(),
                "ruleIndex": Code::ALL.iter().position(|code| *code == d.code).unwrap_or(0),
                "level": d.severity().as_str(),
                "message": { "text": text },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": sarif_uri(&d.file), "uriBaseId": "%SRCROOT%" },
                        "region": { "startLine": d.line.max(1), "startColumn": d.col.max(1) },
                    }
                }],
                "partialFingerprints": { "ratchetFinding/v1": fingerprint },
            })
        })
        .collect();
    let value = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ratchet",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/itsthecsguy/ratchet",
                    "rules": rules,
                }
            },
            "columnKind": "unicodeCodePoints",
            "results": results,
        }],
    });
    let mut text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_owned());
    text.push('\n');
    text
}

/// A step of a GitHub Actions job shows ten annotations of each level and
/// drops the rest without saying so.
const ANNOTATIONS_PER_LEVEL: usize = 10;

/// A value in a workflow command: `%`, CR and LF always, and in a property
/// (`file=`, `title=`) the two characters that end one.
pub fn gh_escape(s: &str, property: bool) -> String {
    let mut out = s.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
    if property {
        out = out.replace(':', "%3A").replace(',', "%2C");
    }
    out
}

/// The workflow commands of `--format github`, one a line: an `::error` or
/// a `::warning` per diagnostic, which GitHub shows on that line of the pull
/// request. They are printed after the text report, which is for the log.
/// Past ten of a level the tenth says how many more are in the log, since
/// GitHub would show ten and hide the others.
pub fn render_github_annotations(report: &LintReport, show_all_prose: bool) -> String {
    let mut out = String::new();
    for severity in [Severity::Error, Severity::Warning] {
        let level: Vec<&Diagnostic> = shown(report, show_all_prose).filter(|d| d.severity() == severity).collect();
        let whole = if level.len() > ANNOTATIONS_PER_LEVEL { ANNOTATIONS_PER_LEVEL - 1 } else { level.len() };
        for d in &level[..whole] {
            let message = match &d.hint {
                Some(hint) => format!("{}\nhint: {hint}", d.message),
                None => d.message.clone(),
            };
            out.push_str(&format!(
                "::{} file={},line={},col={},title={}::{}\n",
                severity.as_str(),
                gh_escape(&d.file.replace('\\', "/"), true),
                d.line.max(1),
                d.col.max(1),
                gh_escape(&format!("ratchet {}", d.code.as_str()), true),
                gh_escape(&message, false),
            ));
        }
        if level.len() > whole {
            let rest = level.len() - whole;
            out.push_str(&format!(
                "::{} title=ratchet lint::{} more are in the log of this step; GitHub shows ten annotations of a level.\n",
                severity.as_str(),
                count(rest, severity.as_str(), &format!("{}s", severity.as_str())),
            ));
        }
    }
    out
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

/// Every key the parser takes in a rule block and in a scenario, from the
/// lists it reads them with.
fn rule_keys_hint() -> &'static str {
    static HINT: OnceLock<String> = OnceLock::new();
    HINT.get_or_init(|| {
        let mut keys: Vec<&str> = Vec::new();
        for list in [
            &RULE_COMMON_KEYS[..],
            &RULE_RUN_KEYS,
            &RULE_WRITE_KEYS,
            &RULE_READ_KEYS,
            &RULE_TOOL_KEYS,
            &RULE_COMMIT_KEYS,
            &RULE_FINISH_KEYS,
        ] {
            for key in list {
                if !keys.contains(key) {
                    keys.push(key);
                }
            }
        }
        let keys = keys.join(", ").replacen("when", "when (run|write|read|tool|commit|diff|finish)", 1);
        format!("valid rule keys: {keys} (scenario: {})", SCENARIO_KEYS.join(", "))
    })
}

/// The one-line fix shown under a diagnostic when the check has nothing
/// more specific to say.
pub fn default_hint(code: Code) -> &'static str {
    match code {
        Code::E001 => rule_keys_hint(),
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
        Code::W109 => "a skill name is lowercase letters, digits and single hyphens, at most 64 characters, and the name of its directory",
        Code::W110 => "change the instruction, or narrow the rule so it allows the command",
        Code::W111 => "write it as a `check: { line: { pattern } }` or `check: { command }` rule, which are evaluated",
        Code::W112 => "remove the entry from `allowed-tools`, or narrow the rule so it allows the command",
        Code::W113 => "make one a symbolic link to the other, or give them different names",
    }
}

