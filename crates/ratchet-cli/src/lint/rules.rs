//! Rule block and scenario checks (E001–E005, W101, W104).

use std::collections::{BTreeMap, BTreeSet};

use ratchet_core::branch::branches_of;
use ratchet_core::skill::{
    BlockKind, BlockRule, Code, Diagnostic, Pos, ProseLine, Scenario, SkillFile, RULE_INFO, SCENARIO_INFO,
};
use ratchet_core::types::{ArtifactCheck, Expect, Fixtures, Rule, RuleSpec};
use ratchet_core::{artifact, freshness};
use ratchet_io::paths;
use ratchet_syntax::skill;

use crate::commands::{example_hit, Example, ExampleMatcher};

use super::{block_pos, clip, diag, groups, rule_line, LintInput};

// ---------------------------------------------------------------------------
// E001 additions: blocks the scanner does not read, scenario targets
// ---------------------------------------------------------------------------

/// The marker of a fence line: `(character, run length, rest)`.
pub(super) fn fence_marker(text: &str) -> Option<(char, usize, &str)> {
    let ch = text.chars().next().filter(|c| *c == '`' || *c == '~')?;
    let run = text.chars().take_while(|c| *c == ch).count();
    if run < 3 {
        return None;
    }
    let rest = &text[run..];
    // A backtick fence whose info string has a backtick is inline code.
    if ch == '`' && rest.contains('`') {
        return None;
    }
    Some((ch, run, rest))
}

/// A prose line without its indentation, blockquote marks and one list
/// marker: where a fence the scanner did not recognise would start.
fn unquoted(text: &str) -> &str {
    let mut rest = text.trim_start_matches([' ', '\t']);
    while let Some(inner) = rest.strip_prefix('>') {
        rest = inner.trim_start_matches([' ', '\t']);
    }
    for marker in ["- ", "* ", "+ "] {
        if let Some(inner) = rest.strip_prefix(marker) {
            return inner.trim_start();
        }
    }
    // An ordered marker: one to nine digits, then `.` or `)`, then a space.
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if (1..=9).contains(&digits) {
        if let Some(inner) = rest[digits..].strip_prefix(". ").or_else(|| rest[digits..].strip_prefix(") ")) {
            return inner.trim_start();
        }
    }
    rest
}

/// What a prose line is once the code fences the scanner does not see are
/// taken into account. The scanner reads a fence only when it is indented
/// at most three spaces; a fence inside a list item or a blockquote leaves
/// its delimiters and its content as "prose", which is code to a reader.
pub(super) enum Visible<'a> {
    /// Real prose.
    Prose(&'a ProseLine),
    /// The opening line of an indented or quoted fence, with its info string.
    FenceOpen(&'a ProseLine, &'a str),
}

pub(super) fn visible_prose(file: &SkillFile) -> Vec<Visible<'_>> {
    let mut out = Vec::new();
    let mut open: Option<(char, usize, usize)> = None; // (character, run, section)
    for line in &file.prose {
        let text = unquoted(&line.text);
        // A heading ends the paragraph a nested fence belongs to: an
        // unclosed nested fence does not hide the rest of the file.
        if open.is_some_and(|(_, _, section)| section != line.section) {
            open = None;
        }
        match (open, fence_marker(text)) {
            (Some((ch, run, _)), Some((c, n, rest))) if c == ch && n >= run && rest.trim().is_empty() => open = None,
            (Some(_), _) => {}
            (None, Some((ch, run, rest))) => {
                open = Some((ch, run, line.section));
                out.push(Visible::FenceOpen(line, rest.trim()));
            }
            (None, None) => out.push(Visible::Prose(line)),
        }
    }
    out
}

pub(super) fn check_unread_blocks_from_visible(file: &SkillFile, visible: &[Visible<'_>]) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for item in visible {
        let Visible::FenceOpen(line, info) = item else { continue };
        let Some(word) = info.split_whitespace().next().filter(|w| *w == RULE_INFO || *w == SCENARIO_INFO) else { continue };
        let col = line.text.chars().take_while(|c| *c != '`' && *c != '~').count() as u32 + 1;
        out.push(
            Diagnostic::new(
                Code::E001,
                &file.path,
                Pos::new(line.line, col),
                format!("this ```{word} block is not read: its fence is indented four or more spaces, or sits in a list item or a blockquote"),
            )
            .with_hint("start the fence within three spaces of the left margin"),
        );
    }
    out
}

/// The id a rule block that did not compile was meant to have, as far as
/// it can be told: its `id:`, else the slug of its heading.
fn intended_id(file: &SkillFile, block: &ratchet_core::skill::Block) -> Option<String> {
    if let Some(entry) = block.first("id") {
        return Some(entry.value.clone());
    }
    let from_yaml = block.raw.lines().find_map(|l| l.strip_prefix("id:")).map(|v| v.trim().trim_matches(['"', '\'']).to_owned());
    from_yaml.or_else(|| file.heading_of(block.section).map(|h| h.slug.clone()).filter(|s| !s.is_empty()))
}

/// E001 for a scenario whose `rule:` names no rule of its repository. A
/// rule whose own block failed to compile already has its E001 and is not
/// reported a second time here.
pub fn check_scenario_targets(input: &LintInput) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for group in groups(input) {
        let mut known: BTreeSet<String> = group.sidecar.iter().map(|r| r.id.clone()).collect();
        let mut scenarios: Vec<Scenario> = Vec::new();
        for file in &group.files {
            known.extend(file.compiled.rules.iter().map(|r| r.rule.id.clone()));
            let compiled: BTreeSet<u32> = file.compiled.rules.iter().map(rule_line).collect();
            for block in file.file.blocks.iter().filter(|b| b.kind == BlockKind::Rule && !compiled.contains(&b.open_line)) {
                known.extend(intended_id(&file.file, block));
            }
            scenarios.extend(file.compiled.scenarios.iter().cloned());
        }
        out.extend(skill::unknown_scenario_rules(&scenarios, &|id| known.contains(id)));
    }
    out
}

// ---------------------------------------------------------------------------
// W111
// ---------------------------------------------------------------------------

/// W111: a rule whose check this build parses and does not evaluate (an
/// `ast` check). It is listed by `ratchet status` and skipped by every
/// hook and by `ratchet check`, and the sentence it is from counts as
/// covered, so nothing else says the instruction is unenforced. One
/// diagnostic per rule, at its block or, for a rule in checks.yaml, against
/// that file: where it is reported does not depend on which guidance files
/// were named.
pub fn check_never_run(input: &LintInput) -> Vec<Diagnostic> {
    let message = |rule: &Rule| {
        let RuleSpec::Artifact(ArtifactCheck::Unsupported { check_type }) = &rule.spec else { return None };
        Some(format!("rule `{}` never runs: this build does not evaluate `{check_type}` checks", rule.id))
    };
    let instead = super::default_hint(Code::W111);
    let mut out = Vec::new();
    for group in groups(input) {
        for rule in group.sidecar {
            let Some(message) = message(rule) else { continue };
            let claim = match (rule.from.source.as_str(), rule.from.line) {
                ("", _) => String::new(),
                (source, Some(line)) => format!("the instruction at {source}:{line} is not enforced: "),
                (source, None) => format!("the instruction in {source} is not enforced: "),
            };
            out.push(diag(Code::W111, paths::CHECKS_FILE, Pos::new(1, 1), message).with_hint(format!("{claim}{instead}")).with_rule(&rule.id));
        }
        for file in &group.files {
            for rule in &file.compiled.rules {
                let Some(message) = message(&rule.rule) else { continue };
                out.push(diag(Code::W111, &file.file.path, block_pos(&file.file, rule), message).with_rule(&rule.rule.id));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// E002
// ---------------------------------------------------------------------------

/// E002: the same rule id defined twice, in blocks or in checks.yaml. One
/// diagnostic at each later definition, naming the first.
pub fn check_duplicate_ids(input: &LintInput) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for group in groups(input) {
        let mut first: BTreeMap<&str, String> = BTreeMap::new();
        for rule in group.sidecar {
            first.entry(rule.id.as_str()).or_insert_with(|| paths::CHECKS_FILE.to_owned());
        }
        for file in &group.files {
            for rule in &file.compiled.rules {
                let id = rule.rule.id.as_str();
                let pos = block_pos(&file.file, rule);
                match first.get(id) {
                    Some(place) => out.push(
                        diag(Code::E002, &file.file.path, pos, format!("rule `{id}` is already defined at {place}")).with_rule(id),
                    ),
                    None => {
                        first.insert(id, format!("{}:{}", file.file.path, pos.line));
                    }
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// E003, E004, W101
// ---------------------------------------------------------------------------

/// One example of a rule with where to point: the block's own `ok:` /
/// `bad:` entries, or the fixtures of a `kind:` block (at the block).
struct Probe {
    bad: bool,
    /// The text shown in the message.
    label: String,
    pos: Pos,
    /// `Some(true)` when the rule catches it; `None` when it cannot be
    /// evaluated, or was not to be.
    hit: Option<bool>,
    /// The example as a string other rules can be asked about (E005).
    text: Option<String>,
}

/// The examples of `rule`; `evaluate` asks the rule about each of them.
fn probes(rule: &BlockRule, evaluate: bool) -> Vec<Probe> {
    let r = &rule.rule;
    let hit = |text: &str| if evaluate { example_hit(r, text) } else { None };
    if matches!(r.spec, RuleSpec::Artifact(ArtifactCheck::Unsupported { .. })) {
        return Vec::new();
    }
    if !rule.examples.is_empty() || rule.when.is_some() {
        return rule
            .examples
            .iter()
            .map(|e| Probe { bad: e.bad, label: clip(&e.text, 100), pos: e.pos, hit: hit(&e.text), text: Some(e.text.clone()) })
            .collect();
    }
    // A `kind:` block: its fixtures are in `tests`, without positions.
    let pos = Pos::new(rule_line(rule), 1);
    let text_probe = |bad: bool, s: &String| Probe { bad, label: clip(s, 100), pos, hit: hit(s), text: Some(s.clone()) };
    match &r.tests {
        Fixtures::None => Vec::new(),
        Fixtures::Action { matching, no_match } => {
            matching.iter().map(|s| text_probe(true, s)).chain(no_match.iter().map(|s| text_probe(false, s))).collect()
        }
        Fixtures::Snippets { invalid, valid } => {
            invalid.iter().map(|s| text_probe(true, s)).chain(valid.iter().map(|s| text_probe(false, s))).collect()
        }
        Fixtures::Diff(fixtures) => fixtures
            .iter()
            .enumerate()
            .map(|(i, f)| Probe {
                bad: f.expect == Expect::Fail,
                label: format!("diff fixture {}", i + 1),
                pos,
                hit: (evaluate && matches!(r.spec, RuleSpec::Artifact(ArtifactCheck::Diff(_)))).then(|| artifact::diff_rule_fails(r, f)),
                text: None,
            })
            .collect(),
        Fixtures::Trace(fixtures) => fixtures
            .iter()
            .enumerate()
            .map(|(i, f)| Probe {
                bad: f.expect == Expect::Fail,
                label: format!("trace fixture {}", i + 1),
                pos,
                hit: (evaluate && matches!(r.spec, RuleSpec::Freshness(_))).then(|| freshness::trace_fails(r, f, &|s| ratchet_shell::parse(s))),
                text: None,
            })
            .collect(),
    }
}

/// E003 (`bad` not caught), E004 (`ok` caught) and W101 (no examples) for
/// one block rule, positioned at the example (W101: at the block). Returns
/// the diagnostics and the number of examples evaluated.
pub fn check_examples(file: &str, rule: &BlockRule) -> (Vec<Diagnostic>, usize) {
    let id = rule.rule.id.as_str();
    let mut out = Vec::new();
    let mut ran = 0;
    let (mut oks, mut bads) = (0, 0);
    let unsupported = matches!(rule.rule.spec, RuleSpec::Artifact(ArtifactCheck::Unsupported { .. }));
    for probe in probes(rule, true) {
        if probe.bad {
            bads += 1;
        } else {
            oks += 1;
        }
        let Some(hit) = probe.hit else { continue };
        ran += 1;
        if probe.bad && !hit {
            out.push(diag(Code::E003, file, probe.pos, format!("`bad` example is not caught by `{id}`: {}", probe.label)).with_rule(id));
        } else if !probe.bad && hit {
            out.push(diag(Code::E004, file, probe.pos, format!("`ok` example is caught by `{id}`: {}", probe.label)).with_rule(id));
        }
    }
    if !unsupported && (oks == 0 || bads == 0) {
        let what = match (oks, bads) {
            (0, 0) => "no examples",
            (0, _) => "no `ok` example",
            _ => "no `bad` example",
        };
        out.push(diag(Code::W101, file, Pos::new(rule_line(rule), 1), format!("rule `{id}` has {what}")).with_rule(id));
    }
    (out, ran)
}

// ---------------------------------------------------------------------------
// E005
// ---------------------------------------------------------------------------

/// What a rule matches on; only rules of the same shape can conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Command,
    Write,
    Read,
    Tool,
    Line,
}

fn shape(rule: &Rule) -> Option<Shape> {
    match &rule.spec {
        RuleSpec::Action(spec) if spec.matcher.is_path_write() => Some(Shape::Write),
        RuleSpec::Action(spec) if spec.matcher.is_path_read() => Some(Shape::Read),
        RuleSpec::Action(spec) if spec.matcher.is_tool_match() => Some(Shape::Tool),
        RuleSpec::Action(_) => Some(Shape::Command),
        RuleSpec::Artifact(ArtifactCheck::Line(_)) => Some(Shape::Line),
        _ => None,
    }
}

/// Two line rules can see the same line when their `in` lists are equal or
/// one of them has none.
fn scopes_meet(a: &Rule, b: &Rule) -> bool {
    let set = |r: &Rule| r.scope.paths.iter().cloned().collect::<BTreeSet<String>>();
    a.scope.paths.is_empty() || b.scope.paths.is_empty() || a.scope.paths == b.scope.paths || set(a) == set(b)
}

/// English prose verbs that open advice sentences in `fix:` rather than shell commands.
const PROSE_FIX_LEADS: &[&str] = &[
    "use", "run", "try", "pass", "add", "remove", "delete", "avoid", "never", "always",
    "do", "don't", "please", "replace", "switch", "instead", "prefer", "check", "commit",
    "push", "fix", "edit", "update", "keep", "let", "make", "write", "read", "create",
];

/// Returns the trimmed shell command when a `fix:` string is a concrete command
/// (rather than English prose advice or an uninstantiated `{{...}}` template).
fn concrete_fix_command(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains("{{") || trimmed.contains("}}") {
        return None;
    }
    let cmd = trimmed
        .strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .filter(|s| !s.contains('`'))
        .unwrap_or(trimmed)
        .trim();
    if cmd.is_empty() || cmd.contains('`') || cmd.ends_with(['!', '?']) {
        return None;
    }
    if let Some(before_dot) = cmd.strip_suffix('.') {
        if before_dot.chars().next_back().is_some_and(|c| c.is_ascii_alphabetic() || c == ')') {
            return None;
        }
    }
    let parsed = ratchet_shell::parse(cmd);
    let first = parsed.first()?;
    let prog = first.program.as_str();
    if prog.is_empty() || prog.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
        return None;
    }
    if PROSE_FIX_LEADS.contains(&prog) {
        return None;
    }
    Some(cmd)
}

/// Position of a key's value inside a rule block, falling back to `block_pos`.
fn block_entry_pos(file: &SkillFile, rule: &BlockRule, key: &str) -> Pos {
    let line = rule_line(rule);
    file.blocks
        .iter()
        .find(|b| b.open_line == line)
        .and_then(|b| b.first(key))
        .map(|e| e.value_pos)
        .unwrap_or_else(|| block_pos(file, rule))
}

/// E005: concrete contradictions between rules of one repository (and its
/// checks.yaml):
/// - an `ok` example of one rule caught by another rule of the same shape;
/// - a concrete `fix:` command of a `when: run`, `read` or `tool` rule caught
///   by another rule, a `when: run` one;
/// - a command explicitly required by a `when: finish` freshness rule that is
///   denied by a `when: run` rule.
///
/// A rule with `on_branch` catches nothing here: what it denies on one branch
/// is what another rule may ask for on the others.
///
/// `when: commit` rules are compared only when their `in` globs are equal or
/// one of them has none.
pub fn check_conflicts(input: &LintInput) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for group in groups(input) {
        // (rule, where it is defined, its shape, what it matches with)
        let mut catchers: Vec<(&Rule, String, Shape, ExampleMatcher)> = Vec::new();
        // (rule, diag_file, default_pos, fix_pos, require_pos, place)
        let mut all_rules: Vec<(&Rule, &str, Pos, Pos, Pos, String)> = Vec::new();

        for rule in group.sidecar {
            let place = paths::CHECKS_FILE.to_owned();
            if let Some(shape) = shape(rule).filter(|_| branches_of(rule).is_empty()) {
                catchers.push((rule, place.clone(), shape, ExampleMatcher::new(rule)));
            }
            all_rules.push((rule, paths::CHECKS_FILE, Pos::new(1, 1), Pos::new(1, 1), Pos::new(1, 1), place));
        }
        for file in &group.files {
            for rule in &file.compiled.rules {
                let place = format!("{}:{}", file.file.path, rule_line(rule));
                if let Some(shape) = shape(&rule.rule).filter(|_| branches_of(&rule.rule).is_empty()) {
                    catchers.push((&rule.rule, place.clone(), shape, ExampleMatcher::new(&rule.rule)));
                }
                let bpos = block_pos(&file.file, rule);
                let fix_pos = block_entry_pos(&file.file, rule, "fix");
                let req_pos = block_entry_pos(&file.file, rule, "require");
                all_rules.push((&rule.rule, &file.file.path, bpos, fix_pos, req_pos, place));
            }
        }

        // 1. `ok` examples against other rules of the same shape.
        for file in &group.files {
            for rule in &file.compiled.rules {
                let Some(own) = shape(&rule.rule) else { continue };
                let id = rule.rule.id.as_str();
                let here = format!("{}:{}", file.file.path, rule_line(rule));
                for probe in probes(rule, false).into_iter().filter(|p| !p.bad) {
                    let Some(text) = &probe.text else { continue };
                    let example = Example::new(text);
                    for (other, place, other_shape, matcher) in &catchers {
                        // The rule itself is E004's business; a second
                        // definition of the same id is E002's.
                        if *other_shape != own || other.id == id || *place == here {
                            continue;
                        }
                        if own == Shape::Line && !scopes_meet(&rule.rule, other) {
                            continue;
                        }
                        if matcher.hits(&example) {
                            let pos = if probe.pos.col == 1 && probe.pos.line == rule_line(rule) { block_pos(&file.file, rule) } else { probe.pos };
                            out.push(
                                diag(
                                    Code::E005,
                                    &file.file.path,
                                    pos,
                                    format!("`ok` example of `{id}` is caught by `{}` ({place}): {}", other.id, probe.label),
                                )
                                .with_rule(id),
                            );
                        }
                    }
                }
            }
        }

        // 2. Concrete `fix:` commands (against `when: run`) and
        //    `when: finish` required commands (`when: finish` vs `when: run`).
        for &(rule, diag_file, _bpos, fix_pos, req_pos, ref here) in &all_rules {
            let id = rule.id.as_str();
            if matches!(shape(rule), Some(Shape::Command | Shape::Read | Shape::Tool)) {
                if let Some(fix_cmd) = rule.fix.as_deref().and_then(concrete_fix_command) {
                    let example = Example::new(fix_cmd);
                    for (other, place, other_shape, matcher) in &catchers {
                        if *other_shape != Shape::Command || other.id == id || place == here {
                            continue;
                        }
                        if matcher.hits(&example) {
                            out.push(
                                Diagnostic::new(
                                    Code::E005,
                                    diag_file,
                                    fix_pos,
                                    format!("`fix` command of `{id}` is caught by `{}` ({place}): {}", other.id, clip(fix_cmd, 100)),
                                )
                                .with_hint("update `fix:` or narrow one of the two rules")
                                .with_rule(id),
                            );
                        }
                    }
                }
            }
            if let RuleSpec::Freshness(fresh) = &rule.spec {
                for cmd in &fresh.commands {
                    let trimmed = cmd.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let example = Example::new(trimmed);
                    for (other, place, other_shape, matcher) in &catchers {
                        if *other_shape != Shape::Command || other.id == id || place == here {
                            continue;
                        }
                        if matcher.hits(&example) {
                            out.push(
                                Diagnostic::new(
                                    Code::E005,
                                    diag_file,
                                    req_pos,
                                    format!("required command of `{id}` is denied by `{}` ({place}): {}", other.id, clip(trimmed, 100)),
                                )
                                .with_hint("align the `require:` command with the `when: run` rule, or narrow the deny rule")
                                .with_rule(id),
                            );
                        }
                    }
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// W104
// ---------------------------------------------------------------------------

/// W104: a rule no scenario targets. Raised only for a file that has at
/// least one scenario block, or everywhere with `--strict`. `scenarios`
/// are the compiled scenarios of the input; one without a `rule:` list
/// (and without a rule block in its section) targets every rule of its
/// repository.
pub fn check_scenarios(input: &LintInput, scenarios: &[Scenario], strict: bool) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for group in groups(input) {
        let mine: Vec<&Scenario> = scenarios
            .iter()
            .filter(|s| group.files.iter().any(|f| f.file.path == s.source && f.compiled.scenarios.iter().any(|own| own.line == s.line)))
            .collect();
        let everything = mine.iter().any(|s| s.rules.is_empty());
        let targeted: BTreeSet<&str> = mine.iter().flat_map(|s| s.rules.iter().map(String::as_str)).collect();
        for file in &group.files {
            let has_scenario = file.file.blocks.iter().any(|b| b.kind == BlockKind::Scenario);
            if everything || !(strict || has_scenario) {
                continue;
            }
            for rule in &file.compiled.rules {
                let id = rule.rule.id.as_str();
                if !targeted.contains(id) {
                    out.push(diag(Code::W104, &file.file.path, block_pos(&file.file, rule), format!("rule `{id}` has no scenario")).with_rule(id));
                }
            }
        }
    }
    out
}

