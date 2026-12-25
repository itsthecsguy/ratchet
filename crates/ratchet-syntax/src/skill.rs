//! Typed blocks in guidance markdown: extraction, shorthand -> `Rule`,
//! scenarios, level edits. Pure: file contents are passed in.
//!
//! The contract is `docs/SKILL-FORMAT.md` (sections 1 to 5); the shared
//! types are in `ratchet_core::skill`. Signatures in this file are
//! used by `ratchet-io` (plan loading), `ratchet-cli/src/lint.rs`,
//! and `ratchet-modeltest`.
//!
//! Everything here takes untrusted bytes and never panics: a malformed
//! block gives positioned E001 diagnostics and no rule.

use std::collections::{BTreeMap, BTreeSet};

use ratchet_core::skill::{
    Block, BlockKind, BlockRule, Code, Compiled, Diagnostic, Entry, Example, Fence, Heading, Pos, ProseLine,
    RuleOrigin, Scenario, Section, SkillFile, When, ADVICE_HEADINGS, ADVICE_MARKER, COMMA_LIST_KEYS,
    RULE_COMMIT_KEYS, RULE_COMMON_KEYS, RULE_FINISH_KEYS, RULE_INFO, RULE_READ_KEYS, RULE_RUN_KEYS,
    RULE_TOOL_KEYS, RULE_WRITE_KEYS, SCENARIO_INFO, SCENARIO_KEYS,
};
use ratchet_core::types::{
    ActionMatch, ActionSpec, ArtifactCheck, CommandCheck, Expect, Fixtures, FreshnessSpec, Kind, MAX_BLOCKS_RANGE, Level, LineCheck,
    OpaquePolicy, Provenance, Rule, RuleSpec, Scope, TraceFixture, TraceStep,
};

use crate::{checks, guidance};

// ---------------------------------------------------------------------------
// Markdown scan
// ---------------------------------------------------------------------------

fn is_sp(c: char) -> bool {
    c == ' ' || c == '\t'
}

fn chars(s: &str) -> u32 {
    u32::try_from(s.chars().count()).unwrap_or(u32::MAX)
}

/// The lines of `text` without their endings (`\n` or `\r\n`).
fn split_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split_inclusive('\n').map(|l| {
        let l = l.strip_suffix('\n').unwrap_or(l);
        l.strip_suffix('\r').unwrap_or(l)
    })
}

pub(crate) struct FenceOpen<'a> {
    /// Spaces before the fence (0 to 3).
    indent: usize,
    pub(crate) ch: char,
    pub(crate) len: usize,
    info: &'a str,
}

/// An opening code fence: at most three spaces, then at least three
/// backticks or tildes. A backtick fence whose info string holds a backtick
/// is inline code, not a fence (CommonMark).
pub(crate) fn fence_open(line: &str) -> Option<FenceOpen<'_>> {
    let trimmed = line.trim_start_matches(' ');
    let indent = line.len() - trimmed.len();
    if indent > 3 {
        return None;
    }
    let ch = trimmed.chars().next().filter(|c| matches!(c, '`' | '~'))?;
    let len = trimmed.len() - trimmed.trim_start_matches(ch).len();
    if len < 3 {
        return None;
    }
    let info = trimmed[len..].trim();
    if ch == '`' && info.contains('`') {
        return None;
    }
    Some(FenceOpen { indent, ch, len, info })
}

/// A closing fence for one opened with `len` times `ch`.
pub(crate) fn fence_close(line: &str, ch: char, len: usize) -> bool {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return false;
    }
    let rest = trimmed.trim_start_matches(ch);
    trimmed.len() - rest.len() >= len && rest.trim().is_empty()
}

/// An ATX heading: `(level, text)`.
fn atx_heading(line: &str) -> Option<(u8, &str)> {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return None;
    }
    let rest = trimmed.trim_start_matches('#');
    let level = trimmed.len() - rest.len();
    if !(1..=6).contains(&level) || !(rest.is_empty() || rest.starts_with(is_sp)) {
        return None;
    }
    let mut text = rest.trim();
    // A closing run of `#` is not part of the text.
    let open = text.trim_end_matches('#');
    if open.len() < text.len() && (open.is_empty() || open.ends_with(is_sp)) {
        text = open.trim_end();
    }
    Some((level as u8, text))
}

fn has_advice_word(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| ADVICE_HEADINGS.iter().any(|a| word.eq_ignore_ascii_case(a)))
}

/// One body line of a block: file line, the number of characters removed
/// in front of it (the fence indentation), and the rest.
type BodyLine<'a> = (u32, u32, &'a str);

struct OpenBlock<'a> {
    kind: Option<BlockKind>,
    ch: char,
    len: usize,
    indent: usize,
    info: &'a str,
    open_line: u32,
    section: usize,
    body: Vec<BodyLine<'a>>,
}

enum Scan<'a> {
    Text,
    Comment,
    Fence(OpenBlock<'a>),
}

fn is_yaml_body(body: &[BodyLine<'_>]) -> bool {
    body.iter().any(|(_, _, text)| text.strip_prefix("kind:").is_some_and(|rest| rest.is_empty() || rest.starts_with(is_sp)))
}

fn close_block(out: &mut SkillFile, open: OpenBlock<'_>, close_line: u32) {
    let Some(kind) = open.kind else {
        out.fences.push(Fence { info: open.info.to_owned(), open_line: open.open_line, close_line });
        return;
    };
    let mut raw = String::new();
    for (_, _, text) in &open.body {
        raw.push_str(text);
        raw.push('\n');
    }
    let yaml = kind == BlockKind::Rule && is_yaml_body(&open.body);
    let (entries, errors) = if yaml { (Vec::new(), Vec::new()) } else { parse_lines(&out.path, &open.body) };
    out.blocks.push(Block {
        kind,
        section: open.section,
        open_line: open.open_line,
        close_line,
        indent: open.indent as u32,
        raw,
        yaml,
        entries,
        errors,
    });
}

/// Splits a guidance file into frontmatter, headings, sections, prose
/// lines, rule/scenario blocks (with their entries by the line grammar)
/// and other fences. Never fails: grammar errors are `Block::errors`
/// (E001), an unclosed fence runs to the end of the file.
///
/// `path` is stored as `SkillFile::path` and used in diagnostics; it is not
/// opened. Linear in `text.len()`: one pass over the lines, no markdown
/// crate, no regex.
///
/// Recognised (docs/SKILL-FORMAT.md section 1):
/// - YAML frontmatter (`guidance::split_frontmatter`);
/// - ATX headings outside fences and HTML comments;
/// - fences of backticks or tildes, at least three, indented at most three
///   spaces, closed by a fence of the same character at least as long;
/// - a fence whose info string's first word is exactly `rule` or
///   `scenario` is a block; any other fence is a `Fence`;
/// - HTML comments that start a line (`<!--`), up to the line holding
///   `-->`: nothing inside is prose, a heading or a block; a line that is
///   exactly the advice marker is recorded in `advice_markers`.
///
/// Line endings may be `\n` or `\r\n`; a leading byte order mark is
/// ignored. A tab never counts as fence or heading indentation.
pub fn parse_skill_file(path: &str, text: &str) -> SkillFile {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = SkillFile { path: path.to_owned(), ..SkillFile::default() };
    let (frontmatter, _, body_first_line) = guidance::split_frontmatter(text);
    if frontmatter.is_some() {
        out.frontmatter_lines = body_first_line - 1;
    }
    out.sections.push(Section { heading: None, start_line: 1, end_line: 0, advice_heading: false });
    // (level, advice) of the headings above the current line.
    let mut above: Vec<(u8, bool)> = Vec::new();
    let mut state = Scan::Text;
    let mut last_line = 0u32;
    for (index, line) in split_lines(text).enumerate() {
        let number = u32::try_from(index + 1).unwrap_or(u32::MAX);
        last_line = number;
        if number <= out.frontmatter_lines {
            continue;
        }
        state = match state {
            Scan::Fence(mut open) => {
                if fence_close(line, open.ch, open.len) {
                    close_block(&mut out, open, number);
                    Scan::Text
                } else {
                    if open.kind.is_some() {
                        let spaces = line.len() - line.trim_start_matches(' ').len();
                        let cut = spaces.min(open.indent);
                        open.body.push((number, cut as u32, &line[cut..]));
                    }
                    Scan::Fence(open)
                }
            }
            Scan::Comment => {
                if line.contains("-->") {
                    Scan::Text
                } else {
                    Scan::Comment
                }
            }
            Scan::Text => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    Scan::Text
                } else if let Some(fence) = fence_open(line) {
                    let kind = match fence.info.split_whitespace().next() {
                        Some(word) if word == RULE_INFO => Some(BlockKind::Rule),
                        Some(word) if word == SCENARIO_INFO => Some(BlockKind::Scenario),
                        _ => None,
                    };
                    Scan::Fence(OpenBlock {
                        kind,
                        ch: fence.ch,
                        len: fence.len,
                        indent: fence.indent,
                        info: fence.info,
                        open_line: number,
                        section: out.sections.len() - 1,
                        body: Vec::new(),
                    })
                } else if let Some(comment) = trimmed.strip_prefix("<!--") {
                    if trimmed == ADVICE_MARKER {
                        out.advice_markers.push(number);
                    }
                    if comment.contains("-->") {
                        Scan::Text
                    } else {
                        Scan::Comment
                    }
                } else if let Some((level, title)) = atx_heading(line) {
                    while above.last().is_some_and(|(l, _)| *l >= level) {
                        above.pop();
                    }
                    let advice = has_advice_word(title) || above.last().is_some_and(|(_, a)| *a);
                    above.push((level, advice));
                    if let Some(previous) = out.sections.last_mut() {
                        previous.end_line = number - 1;
                    }
                    out.headings.push(Heading { level, text: title.to_owned(), slug: slug(title), line: number });
                    out.sections.push(Section {
                        heading: Some(out.headings.len() - 1),
                        start_line: number,
                        end_line: number,
                        advice_heading: advice,
                    });
                    Scan::Text
                } else {
                    out.prose.push(ProseLine { line: number, text: line.to_owned(), section: out.sections.len() - 1 });
                    Scan::Text
                }
            }
        };
    }
    if let Scan::Fence(open) = state {
        let close_line = last_line.max(open.open_line);
        close_block(&mut out, open, close_line);
    }
    if let Some(last) = out.sections.last_mut() {
        last.end_line = last_line.max(last.start_line.saturating_sub(1));
    }
    out
}

// ---------------------------------------------------------------------------
// Body grammar
// ---------------------------------------------------------------------------

fn e001(file: &str, pos: Pos, message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(Code::E001, file, pos, message)
}

fn is_key(s: &str) -> bool {
    let mut it = s.chars();
    it.next().is_some_and(|c| c.is_ascii_lowercase()) && it.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Parses a block body by the line grammar into entries plus E001
/// diagnostics for lines that do not fit. `first_line` is the file line of
/// the first body line; `indent` is the number of columns in front of every
/// body line (the fence indentation); `file` is used in diagnostics.
/// Exposed for tests; `parse_skill_file` uses the same parser.
pub fn parse_body(file: &str, body: &str, first_line: u32, indent: u32) -> (Vec<Entry>, Vec<Diagnostic>) {
    let lines: Vec<BodyLine<'_>> = split_lines(body)
        .enumerate()
        .map(|(i, line)| (first_line.saturating_add(u32::try_from(i).unwrap_or(u32::MAX)), indent, line))
        .collect();
    parse_lines(file, &lines)
}

/// The key whose items may follow.
struct Open {
    key: String,
    pos: Pos,
    has_value: bool,
}

fn parse_lines(file: &str, lines: &[BodyLine<'_>]) -> (Vec<Entry>, Vec<Diagnostic>) {
    let mut entries: Vec<Entry> = Vec::new();
    let mut errors: Vec<Diagnostic> = Vec::new();
    let mut open: Option<Open> = None;
    let no_value = |open: &Option<Open>, errors: &mut Vec<Diagnostic>| {
        if let Some(o) = open.as_ref().filter(|o| !o.has_value) {
            errors.push(
                e001(file, o.pos, format!("key `{}` has no value", o.key))
                    .with_hint(format!("write `{}: value`, or `- item` lines under it", o.key)),
            );
        }
    };
    let mut i = 0;
    while i < lines.len() {
        let (number, shift, text) = lines[i];
        i += 1;
        let content = text.trim_start_matches(is_sp);
        let lead = &text[..text.len() - content.len()];
        let content = content.trim_end_matches(is_sp);
        let col = shift + chars(lead) + 1;
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        // `- item`
        if content == "-" || content.starts_with("- ") || content.starts_with("-\t") {
            let value = content[1..].trim_matches(is_sp);
            let value_col = col + chars(&content[..content.len() - content[1..].trim_start_matches(is_sp).len()]);
            let Some(o) = open.as_mut() else {
                errors.push(e001(file, Pos::new(number, col), "a `- item` line before any `key:`").with_hint("start with a key, e.g. `bad:`"));
                continue;
            };
            if value.is_empty() {
                errors.push(e001(file, Pos::new(number, col), format!("empty item under `{}`", o.key)));
                continue;
            }
            o.has_value = true;
            entries.push(Entry {
                key: o.key.clone(),
                value: value.to_owned(),
                pos: Pos::new(number, col),
                value_pos: Pos::new(number, value_col),
            });
            continue;
        }
        if !lead.is_empty() {
            errors.push(
                e001(file, Pos::new(number, col), "an indented line that is not a `- item`")
                    .with_hint("a value is one line; use `key: |` and indented lines for a longer one"),
            );
            continue;
        }
        // `key: value`
        let split = content.find(':').map(|at| (&content[..at], &content[at + 1..]));
        let Some((key, rest)) = split.filter(|(key, rest)| is_key(key) && (rest.is_empty() || rest.starts_with(is_sp))) else {
            let hint = match split {
                Some((key, _)) if is_key(key) => "put a space after the colon",
                _ => "each line is `key: value`; keys are lowercase words",
            };
            errors.push(e001(file, Pos::new(number, col), format!("expected `key: value`, found `{}`", clip(content, 40))).with_hint(hint));
            continue;
        };
        no_value(&open, &mut errors);
        let pos = Pos::new(number, col);
        let value = rest.trim_matches(is_sp);
        if value == "|" {
            // Block scalar: the following blank or indented lines.
            let start = i;
            while i < lines.len() && (lines[i].2.trim_matches(is_sp).is_empty() || lines[i].2.starts_with(is_sp)) {
                i += 1;
            }
            let mut block = &lines[start..i];
            while block.last().is_some_and(|l| l.2.trim_matches(is_sp).is_empty()) {
                block = &block[..block.len() - 1];
            }
            let indent_of = |t: &str| t.len() - t.trim_start_matches(is_sp).len();
            let common = block.iter().filter(|l| !l.2.trim_matches(is_sp).is_empty()).map(|l| indent_of(l.2)).min().unwrap_or(0);
            let first = block.iter().find(|l| !l.2.trim_matches(is_sp).is_empty());
            let Some(first) = first else {
                errors.push(e001(file, pos, format!("key `{key}` has no value")).with_hint("indent the lines of a `|` value by at least one space"));
                open = Some(Open { key: key.to_owned(), pos, has_value: true });
                continue;
            };
            let joined: Vec<&str> = block.iter().map(|l| l.2.get(common..).unwrap_or("").trim_end_matches(is_sp)).collect();
            entries.push(Entry {
                key: key.to_owned(),
                value: joined.join("\n"),
                pos,
                value_pos: Pos::new(first.0, first.1 + chars(&first.2[..indent_of(first.2)]) + 1),
            });
            open = Some(Open { key: key.to_owned(), pos, has_value: true });
            continue;
        }
        if value.is_empty() {
            open = Some(Open { key: key.to_owned(), pos, has_value: false });
            continue;
        }
        let value_at = content.len() - rest.trim_start_matches(is_sp).len();
        entries.push(Entry {
            key: key.to_owned(),
            value: value.to_owned(),
            pos,
            value_pos: Pos::new(number, col + chars(&content[..value_at])),
        });
        open = Some(Open { key: key.to_owned(), pos, has_value: true });
    }
    no_value(&open, &mut errors);
    (entries, errors)
}

/// `s` cut to at most `max` characters, for messages.
fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push_str("...");
        out
    }
}

// ---------------------------------------------------------------------------
// Compiling blocks
// ---------------------------------------------------------------------------

/// Compiles every block of a file. Blocks that fail give E001 diagnostics
/// and no rule/scenario; the others are returned in source order. Ids are
/// NOT checked for uniqueness here (that is plan-wide: `ratchet_io::plan`
/// and lint's E002), and neither is whether a scenario's `rule:` ids exist
/// (`unknown_scenario_rules`).
pub fn compile_file(file: &SkillFile) -> Compiled {
    let mut out = Compiled::default();
    // Rule ids per section, for scenarios without `rule:`.
    let mut by_section: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for block in file.blocks.iter().filter(|b| b.kind == BlockKind::Rule) {
        match compile_rule(file, block) {
            Ok(rule) => {
                by_section.entry(block.section).or_default().push(rule.rule.id.clone());
                out.rules.push(rule);
            }
            Err(errors) => out.diagnostics.extend(errors),
        }
    }
    for block in file.blocks.iter().filter(|b| b.kind == BlockKind::Scenario) {
        let section_rules = by_section.get(&block.section).map(Vec::as_slice).unwrap_or(&[]);
        match compile_scenario(file, block, section_rules) {
            Ok(scenario) => out.scenarios.push(scenario),
            Err(errors) => out.diagnostics.extend(errors),
        }
    }
    out.diagnostics.sort_unstable();
    out
}

fn block_pos(block: &Block) -> Pos {
    Pos::new(block.open_line, block.indent + 1)
}

/// Keys that may appear once in a rule block.
const RULE_SINGLE_KEYS: [&str; 16] = [
    "id",
    "when",
    "level",
    "say",
    "fix",
    "reason",
    "max_level",
    "on_opaque",
    "fail_closed",
    "locked",
    "pattern",
    "command",
    "timeout",
    "scoped",
    "capture_exit",
    "max_blocks",
];
/// Keys that may appear once in a scenario block.
const SCENARIO_SINGLE_KEYS: [&str; 3] = ["name", "task", "timeout"];

fn valid_rule_keys(when: Option<When>) -> Vec<&'static str> {
    let mut keys: Vec<&'static str> = RULE_COMMON_KEYS.to_vec();
    let mut add = |extra: &[&'static str]| {
        for key in extra {
            if !keys.contains(key) {
                keys.push(key);
            }
        }
    };
    match when {
        Some(When::Run) => add(&RULE_RUN_KEYS),
        Some(When::Write) => add(&RULE_WRITE_KEYS),
        Some(When::Read) => add(&RULE_READ_KEYS),
        Some(When::Tool) => add(&RULE_TOOL_KEYS),
        Some(When::Commit) => add(&RULE_COMMIT_KEYS),
        Some(When::Finish) => add(&RULE_FINISH_KEYS),
        None => {
            add(&RULE_RUN_KEYS);
            add(&RULE_WRITE_KEYS);
            add(&RULE_READ_KEYS);
            add(&RULE_TOOL_KEYS);
            add(&RULE_COMMIT_KEYS);
            add(&RULE_FINISH_KEYS);
        }
    }
    keys
}

/// Edit distance, for "did you mean".
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut previous = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { previous } else { previous + 1 };
            previous = row[j + 1];
            row[j + 1] = cost.min(previous + 1).min(row[j] + 1);
        }
    }
    row[b.len()]
}

/// The key a rule of another shape would use, or the nearest valid key.
fn key_hint(key: &str, valid: &[&str]) -> Option<String> {
    if key.len() > 32 {
        return None;
    }
    let synonym = match key {
        "message" | "msg" => Some("say"),
        "example" | "match" | "invalid" => Some("bad"),
        "valid" | "no_match" => Some("ok"),
        "paths" | "path" | "scope" => Some("in"),
        "exclude" => Some("except"),
        "suggest" => Some("use"),
        "run" | "command" | "commands" => Some("require"),
        "changed" => Some("after"),
        "regex" => Some("pattern"),
        "severity" => Some("level"),
        _ => None,
    };
    if let Some(s) = synonym.filter(|s| valid.contains(s)) {
        return Some(format!("did you mean `{s}`?"));
    }
    valid
        .iter()
        .map(|v| (distance(key, v), *v))
        .filter(|(d, v)| *d <= 2 && *d < v.len().max(key.len()))
        .min()
        .map(|(_, v)| format!("did you mean `{v}`?"))
}

/// Unknown keys and keys repeated that may appear once.
fn check_keys(file: &str, block: &Block, valid: &[&str], single: &[&str], what: &str, errors: &mut Vec<Diagnostic>) {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut reported: BTreeSet<&str> = BTreeSet::new();
    for entry in &block.entries {
        let key = entry.key.as_str();
        if !valid.contains(&key) {
            if reported.insert(key) {
                let mut d = e001(file, entry.pos, format!("unknown key `{key}` in {what} (valid: {})", valid.join(", ")));
                if let Some(hint) = key_hint(key, valid) {
                    d = d.with_hint(hint);
                } else if RULE_COMMON_KEYS.contains(&key) || valid_rule_keys(None).contains(&key) {
                    d = d.with_hint(format!("`{key}` belongs to another `when:`"));
                }
                errors.push(d);
            }
        } else if single.contains(&key) && !seen.insert(key) && reported.insert(key) {
            errors.push(e001(file, entry.pos, format!("key `{key}` may appear only once")));
        }
    }
}

/// All values of a comma-list key with the position of each item.
fn list_items<'a>(block: &'a Block, key: &'a str) -> Vec<(String, Pos)> {
    debug_assert!(COMMA_LIST_KEYS.contains(&key));
    let mut out = Vec::new();
    for entry in block.values(key) {
        let mut from = 0;
        for item in split_list(&entry.value) {
            let at = entry.value[from..].find(&item).map(|i| i + from).unwrap_or(0);
            from = (at + item.len()).min(entry.value.len());
            let pos = if entry.value.contains('\n') {
                entry.value_pos
            } else {
                Pos::new(entry.value_pos.line, entry.value_pos.col + chars(&entry.value[..at]))
            };
            out.push((item, pos));
        }
    }
    out
}

/// The glob inside one pair of matching quotes, as YAML or a shell would
/// have it: `"**/SKILL.md"` is `**/SKILL.md`. `None` (the item is read as
/// written) when it is not quoted so, when nothing is inside, or when
/// what is inside is not a glob that compiles.
fn unquoted_glob(item: &str) -> Option<&str> {
    let inner = ['"', '\''].iter().find_map(|q| item.strip_prefix(*q)?.strip_suffix(*q))?.trim();
    let usable = !inner.is_empty() && !inner.contains(['"', '\'']) && checks::glob_problem(inner).is_none();
    usable.then_some(inner)
}

/// A path glob read from the repository root, as a rule's paths are: one
/// leading `/` is the root (`/migrations/**` is `migrations/**`, and `/` is
/// `**`), and a trailing `/` names a directory with everything in it
/// (`migrations/` is `migrations/**`). The paths a rule is matched against
/// have neither, so a glob written either way matched none of them.
fn rooted_glob(glob: &str) -> Option<String> {
    let rest = glob.strip_prefix('/').unwrap_or(glob);
    let dir = rest.trim_end_matches('/');
    if dir.len() == glob.len() {
        return None;
    }
    Some(if dir.is_empty() {
        String::from("**")
    } else if dir.len() < rest.len() {
        format!("{dir}/**")
    } else {
        dir.to_owned()
    })
}

/// The globs of a comma-list key. Values are verbatim, but quotes around a
/// whole `deny`, `in` or `after` glob are dropped: each of those lists
/// only makes a rule catch more, and a quoted glob matches no path at all.
/// `except` keeps its quotes: dropped, an exception that has matched
/// nothing would start letting paths through.
fn glob_items(file: &str, block: &Block, key: &'static str, errors: &mut Vec<Diagnostic>) -> Vec<String> {
    glob_items_as(file, block, key, false, errors)
}

/// `glob_items` for a list of path globs that only make a rule catch more
/// (`deny` of a write or read rule, `in`, `after`), each read from the
/// repository root (`rooted_glob`): written with a leading or a trailing
/// `/`, it matched no path, and read so the rule only catches more. Not
/// `except`, for the reason its quotes stay (lint reports such a glob).
fn path_glob_items(file: &str, block: &Block, key: &'static str, errors: &mut Vec<Diagnostic>) -> Vec<String> {
    debug_assert!(key != "except");
    glob_items_as(file, block, key, true, errors)
}

fn glob_items_as(file: &str, block: &Block, key: &'static str, rooted: bool, errors: &mut Vec<Diagnostic>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (item, pos) in list_items(block, key) {
        let item = match unquoted_glob(&item) {
            Some(glob) if key != "except" => glob.to_owned(),
            _ => item,
        };
        let item = if rooted { rooted_glob(&item).unwrap_or(item) } else { item };
        if let Some(why) = checks::glob_problem(&item) {
            errors.push(e001(file, pos, format!("`{key}`: glob `{}` is not valid: {why}", clip(&item, 60))));
        } else if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

fn level_of(file: &str, block: &Block, key: &str, errors: &mut Vec<Diagnostic>) -> Option<Level> {
    let entry = block.first(key)?;
    let level = Level::parse(&entry.value);
    if level.is_none() {
        errors.push(e001(
            file,
            entry.value_pos,
            format!("unknown {key} `{}` (valid: shadow, warn, ask, enforce)", clip(&entry.value, 40)),
        ));
    }
    level
}

fn has_glob_chars(s: &str) -> bool {
    s.contains(['*', '?', '[', ']', '{', '}'])
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone)]
struct DenyItem {
    program: String,
    subcommand: Option<String>,
    flag: Option<String>,
}

/// `PROGRAM [SUBCOMMAND] [FLAG] [*]`.
fn parse_deny_item(item: &str) -> Result<DenyItem, (String, &'static str)> {
    const PATTERN_HINT: &str = "use `pattern:` for a regex on the command, or the `kind:` form";
    let mut words: Vec<&str> = item.split_whitespace().collect();
    if words.len() > 1 && words.last() == Some(&"*") {
        words.pop();
    }
    let Some(program) = words.first().copied() else {
        return Err((String::from("empty `deny` item"), PATTERN_HINT));
    };
    if program.contains('/') || has_glob_chars(program) || program.starts_with('-') {
        return Err((format!("`{}` is not a bare program name", clip(program, 40)), PATTERN_HINT));
    }
    let mut out = DenyItem { program: program.to_owned(), subcommand: None, flag: None };
    for word in &words[1..] {
        if word.starts_with('-') && has_glob_chars(word) {
            return Err((format!("`{}` in `deny` item `{}`: a flag is matched exactly, `*` is not allowed in it", clip(word, 40), clip(item, 60)), "list each flag as its own item, or use the `kind:` form with a `pattern`"));
        } else if word.starts_with('-') {
            if out.flag.replace((*word).to_owned()).is_some() {
                return Err((format!("`deny` item `{}` has two flags", clip(item, 60)), "one flag per item; list each flag as its own item, or use the `kind:` form"));
            }
        } else if has_glob_chars(word) {
            return Err((format!("`{}` in `deny` item `{}`: only a final `*` is allowed", clip(word, 40), clip(item, 60)), PATTERN_HINT));
        } else if out.flag.is_some() {
            return Err((format!("`deny` item `{}`: the subcommand comes before the flag", clip(item, 60)), "write `PROGRAM SUBCOMMAND FLAG`"));
        } else if out.subcommand.replace((*word).to_owned()).is_some() {
            return Err((format!("`deny` item `{}` has two subcommand words", clip(item, 60)), PATTERN_HINT));
        }
    }
    Ok(out)
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|x| x == item) {
        list.push(item.to_owned());
    }
}

struct Shape {
    kind: Kind,
    spec: RuleSpec,
    scope: Scope,
    tests: Fixtures,
}

fn examples_of(block: &Block) -> Vec<Example> {
    block
        .entries
        .iter()
        .filter(|e| e.key == "ok" || e.key == "bad")
        .map(|e| Example { bad: e.key == "bad", text: e.value.clone(), pos: e.value_pos })
        .collect()
}

fn texts(examples: &[Example], bad: bool) -> Vec<String> {
    examples.iter().filter(|e| e.bad == bad).map(|e| e.text.clone()).collect()
}

fn run_shape(file: &str, block: &Block, examples: &[Example], errors: &mut Vec<Diagnostic>) -> Option<Shape> {
    let mut matcher = ActionMatch::default();
    let items = list_items(block, "deny");
    let mut parsed: Vec<DenyItem> = Vec::new();
    for (item, pos) in &items {
        match parse_deny_item(item) {
            Ok(deny) => parsed.push(deny),
            Err((message, hint)) => errors.push(e001(file, *pos, message).with_hint(hint)),
        }
    }
    if parsed.len() == items.len() && !parsed.is_empty() {
        for deny in &parsed {
            push_unique(&mut matcher.program, &deny.program);
            if let Some(s) = &deny.subcommand {
                push_unique(&mut matcher.subcommand, s);
            }
            if let Some(f) = &deny.flag {
                push_unique(&mut matcher.flags, f);
            }
        }
        let distinct: BTreeSet<&DenyItem> = parsed.iter().collect();
        let mixed = |has: fn(&DenyItem) -> bool| parsed.iter().any(has) && !parsed.iter().all(has);
        let product = matcher.program.len() * matcher.subcommand.len().max(1) * matcher.flags.len().max(1);
        if mixed(|d| d.subcommand.is_some()) || mixed(|d| d.flag.is_some()) || distinct.len() != product {
            errors.push(
                e001(file, items[0].1, "`deny` items are not a full cross product of programs, subcommands and flags")
                    .with_hint("split it into two rules, or use the `kind:` form"),
            );
        }
    }
    if let Some(entry) = block.first("pattern") {
        match checks::action_pattern_problem(&entry.value) {
            Some(why) => errors.push(e001(file, entry.value_pos, format!("`pattern` does not compile: {why}"))),
            None => matcher.pattern = Some(entry.value.clone()),
        }
    }
    for (flag, pos) in list_items(block, "unless") {
        match checks::unless_problem(&flag) {
            Some(why) => errors.push(e001(file, pos, format!("`unless`: {why}")).with_hint("e.g. `unless: -s, --signoff`")),
            None => push_unique(&mut matcher.unless, &flag),
        }
    }
    matcher.on_branch = glob_items(file, block, "on_branch", errors);
    if items.is_empty() && block.first("pattern").is_none() {
        errors.push(e001(file, block_pos(block), "a `when: run` rule needs `deny:` or `pattern:`").with_hint("e.g. `deny: npm *, yarn *`"));
    }
    let mut suggest = BTreeMap::new();
    for entry in block.values("use") {
        let (key, template) = match entry.value.split_once(" => ") {
            Some((key, template)) if !key.trim().is_empty() && !key.trim().contains(char::is_whitespace) => (key.trim(), template.trim()),
            _ => ("*", entry.value.as_str()),
        };
        if template.is_empty() {
            errors.push(e001(file, entry.value_pos, format!("`use` for `{key}` has no replacement")));
        } else if suggest.insert(key.to_owned(), template.to_owned()).is_some() {
            errors.push(e001(file, entry.pos, format!("two `use` lines for `{key}`")).with_hint("write `use: PROGRAM => replacement` once per program"));
        }
    }
    let tests = if examples.is_empty() {
        Fixtures::None
    } else {
        Fixtures::Action { matching: texts(examples, true), no_match: texts(examples, false) }
    };
    Some(Shape { kind: Kind::Action, spec: RuleSpec::Action(ActionSpec { matcher, suggest }), scope: Scope::default(), tests })
}

fn write_shape(file: &str, block: &Block, examples: &[Example], errors: &mut Vec<Diagnostic>) -> Option<Shape> {
    let had = !list_items(block, "deny").is_empty();
    let write = path_glob_items(file, block, "deny", errors);
    if !had {
        errors.push(e001(file, block_pos(block), "a `when: write` rule needs `deny:` with path globs").with_hint("e.g. `deny: **/pnpm-lock.yaml`"));
    }
    let mut content_pattern = None;
    if let Some(entry) = block.first("pattern") {
        match checks::action_pattern_problem(&entry.value) {
            Some(why) => errors.push(e001(file, entry.value_pos, format!("`pattern` does not compile: {why}"))),
            None => content_pattern = Some(entry.value.clone()),
        }
    }
    let scope = Scope { paths: path_glob_items(file, block, "in", errors), exclude: glob_items(file, block, "except", errors) };
    let tests = if examples.is_empty() {
        Fixtures::None
    } else {
        Fixtures::Action { matching: texts(examples, true), no_match: texts(examples, false) }
    };
    let matcher = ActionMatch { write, content_pattern, ..ActionMatch::default() };
    Some(Shape {
        kind: Kind::Action,
        spec: RuleSpec::Action(ActionSpec { matcher, suggest: BTreeMap::new() }),
        scope,
        tests,
    })
}

fn read_shape(file: &str, block: &Block, examples: &[Example], errors: &mut Vec<Diagnostic>) -> Option<Shape> {
    let had = !list_items(block, "deny").is_empty();
    let read = path_glob_items(file, block, "deny", errors);
    if !had {
        errors.push(e001(file, block_pos(block), "a `when: read` rule needs `deny:` with path globs").with_hint("e.g. `deny: .env, secrets/**`"));
    }
    let scope = Scope { paths: path_glob_items(file, block, "in", errors), exclude: glob_items(file, block, "except", errors) };
    let tests = if examples.is_empty() {
        Fixtures::None
    } else {
        Fixtures::Action { matching: texts(examples, true), no_match: texts(examples, false) }
    };
    let matcher = ActionMatch { read, ..ActionMatch::default() };
    Some(Shape {
        kind: Kind::Action,
        spec: RuleSpec::Action(ActionSpec { matcher, suggest: BTreeMap::new() }),
        scope,
        tests,
    })
}

fn tool_shape(file: &str, block: &Block, examples: &[Example], errors: &mut Vec<Diagnostic>) -> Option<Shape> {
    let had = !list_items(block, "deny").is_empty();
    let tool = glob_items(file, block, "deny", errors);
    if !had {
        errors.push(e001(file, block_pos(block), "a `when: tool` rule needs `deny:` with tool globs").with_hint("e.g. `deny: mcp__prod__*`"));
    }
    let mut pattern = None;
    if let Some(entry) = block.first("pattern") {
        match checks::action_pattern_problem(&entry.value) {
            Some(why) => errors.push(e001(file, entry.value_pos, format!("`pattern` does not compile: {why}"))),
            None => pattern = Some(entry.value.clone()),
        }
    }
    let tests = if examples.is_empty() {
        Fixtures::None
    } else {
        Fixtures::Action { matching: texts(examples, true), no_match: texts(examples, false) }
    };
    let matcher = ActionMatch { tool, pattern, ..ActionMatch::default() };
    Some(Shape {
        kind: Kind::Action,
        spec: RuleSpec::Action(ActionSpec { matcher, suggest: BTreeMap::new() }),
        scope: Scope::default(),
        tests,
    })
}

fn parse_timeout_secs(file: &str, block: &Block, errors: &mut Vec<Diagnostic>) -> Option<u32> {
    let entry = block.first("timeout")?;
    match entry.value.parse::<u32>() {
        Ok(secs) if secs > 0 => Some(secs),
        _ => {
            errors.push(e001(
                file,
                entry.value_pos,
                format!("`timeout` must be a positive number of seconds, found `{}`", clip(&entry.value, 40)),
            ));
            None
        }
    }
}

fn commit_shape(file: &str, block: &Block, examples: &[Example], errors: &mut Vec<Diagnostic>) -> Option<Shape> {
    let scope = Scope { paths: path_glob_items(file, block, "in", errors), exclude: glob_items(file, block, "except", errors) };
    let has_pattern = block.first("pattern").is_some();
    let has_command = block.first("command").is_some();
    if has_pattern && has_command {
        errors.push(e001(file, block_pos(block), "a `when: commit` rule cannot have both `pattern:` and `command:`"));
        return None;
    }
    if let Some(cmd_entry) = block.first("command") {
        let timeout_secs = parse_timeout_secs(file, block, errors);
        let check = ArtifactCheck::Command(CommandCheck { command: cmd_entry.value.clone(), timeout_secs });
        return Some(Shape { kind: Kind::Artifact, spec: RuleSpec::Artifact(check), scope, tests: Fixtures::None });
    }
    if let Some(t) = block.first("timeout") {
        errors.push(e001(file, t.pos, "`timeout` only applies to `command:` rules"));
    }
    let pattern = match block.first("pattern") {
        None => {
            errors.push(e001(file, block_pos(block), "a `when: commit` rule needs `pattern:` or `command:`").with_hint("a regex applied to each added line, or a linter `command:`"));
            String::new()
        }
        Some(entry) => {
            if let Some(why) = checks::regex_problem(&entry.value) {
                errors.push(e001(file, entry.value_pos, format!("`pattern` does not compile: {why}")));
            }
            entry.value.clone()
        }
    };
    let tests = if examples.is_empty() {
        Fixtures::None
    } else {
        Fixtures::Snippets { invalid: texts(examples, true), valid: texts(examples, false) }
    };
    Some(Shape { kind: Kind::Artifact, spec: RuleSpec::Artifact(ArtifactCheck::Line(LineCheck { pattern })), scope, tests })
}

fn finish_shape(file: &str, block: &Block, examples: &[Example], errors: &mut Vec<Diagnostic>) -> Option<Shape> {
    let mut commands: Vec<String> = Vec::new();
    for entry in block.values("require") {
        push_unique(&mut commands, &entry.value);
    }
    let has_command = block.first("command").is_some();
    if !commands.is_empty() && has_command {
        errors.push(e001(file, block_pos(block), "a `when: finish` rule cannot have both `require:` and `command:`"));
        return None;
    }
    if let Some(cmd_entry) = block.first("command") {
        for key in ["scoped", "capture_exit", "max_blocks", "before"] {
            if let Some(s) = block.first(key) {
                errors.push(e001(file, s.pos, format!("`{key}` only applies to `require:` rules")));
            }
        }
        let timeout_secs = parse_timeout_secs(file, block, errors);
        let paths = path_glob_items(file, block, "after", errors);
        let check = ArtifactCheck::Command(CommandCheck { command: cmd_entry.value.clone(), timeout_secs });
        return Some(Shape {
            kind: Kind::Artifact,
            spec: RuleSpec::Artifact(check),
            scope: Scope { paths, exclude: Vec::new() },
            tests: Fixtures::None,
        });
    }
    if let Some(t) = block.first("timeout") {
        errors.push(e001(file, t.pos, "`timeout` only applies to `command:` rules"));
    }
    if commands.is_empty() {
        errors.push(e001(file, block_pos(block), "a `when: finish` rule needs `require:` or `command:`").with_hint("e.g. `require: pnpm test`"));
    }
    let mut changed = path_glob_items(file, block, "after", errors);
    if changed.is_empty() {
        changed.push(String::from("**"));
    }
    let yes_no = |key: &str, errors: &mut Vec<Diagnostic>| match block.first(key) {
        None => false,
        Some(entry) => match entry.value.as_str() {
            "yes" | "true" => true,
            "no" | "false" => false,
            other => {
                errors.push(e001(file, entry.value_pos, format!("`{key}` must be `yes` or `no`, found `{}`", clip(other, 40))));
                false
            }
        },
    };
    let accept_scoped = yes_no("scoped", errors);
    let capture_exit = yes_no("capture_exit", errors);
    let max_blocks = match block.first("max_blocks") {
        None => None,
        Some(entry) => match entry.value.parse::<u8>() {
            Ok(n) if MAX_BLOCKS_RANGE.contains(&n) => Some(n),
            _ => {
                errors.push(e001(
                    file,
                    entry.value_pos,
                    format!(
                        "`max_blocks` must be a whole number from {} to {}, found `{}`",
                        MAX_BLOCKS_RANGE.start(),
                        MAX_BLOCKS_RANGE.end(),
                        clip(&entry.value, 40)
                    ),
                ));
                None
            }
        },
    };
    let mut before = Vec::new();
    for (item, pos) in list_items(block, "before") {
        match checks::before_problem(&item) {
            None => push_unique(&mut before, &item),
            Some(why) => {
                errors.push(e001(file, pos, format!("`before`: {why}")).with_hint("e.g. `before: git commit, gh pr create`"));
            }
        }
    }
    let mut fixtures = Vec::new();
    for example in examples {
        match parse_trace(&example.text) {
            Ok(trace) => fixtures.push(TraceFixture { trace, expect: if example.bad { Expect::Fail } else { Expect::Pass } }),
            Err(why) => errors.push(
                e001(file, example.pos, why).with_hint("e.g. `edit src/a.js -> run pnpm test -> stop`"),
            ),
        }
    }
    let tests = if examples.is_empty() { Fixtures::None } else { Fixtures::Trace(fixtures) };
    let scope = Scope { paths: changed.clone(), exclude: Vec::new() };
    Some(Shape {
        kind: Kind::Freshness,
        spec: RuleSpec::Freshness(FreshnessSpec { changed, commands, accept_scoped, capture_exit, max_blocks, before }),
        scope,
        tests,
    })
}

/// The id a block takes from its heading, when the heading gives one.
fn heading_id(file: &SkillFile, block: &Block) -> Option<String> {
    file.heading_of(block.section).map(|h| h.slug.clone()).filter(|s| checks::valid_id(s))
}

fn missing_id(file: &SkillFile, block: &Block) -> Diagnostic {
    let why = match file.heading_of(block.section) {
        None => "it is before the first heading",
        Some(_) => "the heading above it has no letters or digits",
    };
    e001(&file.path, block_pos(block), format!("this block needs `id:` ({why})")).with_hint("add a line `id: my-rule`")
}

/// Compiles one rule block to the existing rule model.
///
/// Shorthand blocks follow the mapping table of docs/SKILL-FORMAT.md
/// section 3. A block with a top-level `kind:` key is parsed as one
/// checks.yaml rule (`checks::parse_rule_text`) with `id` and `from` filled
/// in when absent. Either way the result passes the same validation as a
/// checks.yaml rule (valid id, regexes compile, globs compile,
/// `warn`/`enforce` need both example polarities, `max_level`).
///
/// `Err` carries one or more E001 diagnostics positioned at the offending
/// entry; an unknown key names the valid keys for that `when`.
pub fn compile_rule(file: &SkillFile, block: &Block) -> Result<BlockRule, Vec<Diagnostic>> {
    let path = file.path.as_str();
    if block.kind != BlockKind::Rule {
        return Err(vec![e001(path, block_pos(block), "not a rule block")]);
    }
    if !block.errors.is_empty() {
        return Err(block.errors.clone());
    }
    if block.yaml {
        return compile_yaml_rule(file, block);
    }
    let origin = RuleOrigin::Block { file: file.path.clone(), line: block.open_line };
    let mut errors: Vec<Diagnostic> = Vec::new();

    let when = match block.first("when") {
        None => {
            errors.push(
                e001(path, block_pos(block), "a rule block needs `when:` (run, write, read, tool, commit or finish)")
                    .with_hint("or write a full checks.yaml rule starting with `kind:`"),
            );
            None
        }
        Some(entry) => {
            let when = When::parse(&entry.value);
            if when.is_none() {
                errors.push(e001(
                    path,
                    entry.value_pos,
                    format!("unknown `when` value `{}` (valid: run, write, read, tool, commit, diff, finish)", clip(&entry.value, 40)),
                ));
            }
            when
        }
    };
    let valid = valid_rule_keys(when);
    let what = match when {
        Some(w) => format!("a `when: {}` rule", w.as_str()),
        None => String::from("a rule block"),
    };
    check_keys(path, block, &valid, &RULE_SINGLE_KEYS, &what, &mut errors);
    let key_errors = errors.len();

    let id = match block.first("id") {
        Some(entry) if checks::valid_id(&entry.value) => Some(entry.value.clone()),
        Some(entry) => {
            errors.push(
                e001(path, entry.value_pos, format!("id `{}` is not valid", clip(&entry.value, 40)))
                    .with_hint(format!("use lowercase letters, digits and `-`, at most {} characters", checks::MAX_ID_BYTES)),
            );
            None
        }
        None => {
            let id = heading_id(file, block);
            if id.is_none() {
                errors.push(missing_id(file, block));
            }
            id
        }
    };
    let level = level_of(path, block, "level", &mut errors);
    let max_level = level_of(path, block, "max_level", &mut errors);
    let on_opaque = match block.first("on_opaque") {
        None => OpaquePolicy::Allow,
        Some(entry) => match OpaquePolicy::parse(&entry.value) {
            Some(pol) => pol,
            None => {
                errors.push(e001(
                    path,
                    entry.value_pos,
                    format!("unknown on_opaque `{}` (valid: allow, ask, deny)", clip(&entry.value, 40)),
                ));
                OpaquePolicy::Allow
            }
        },
    };
    let fail_closed = match block.first("fail_closed") {
        None => false,
        Some(entry) => match entry.value.as_str() {
            "true" | "yes" => true,
            "false" | "no" => false,
            other => {
                errors.push(e001(
                    path,
                    entry.value_pos,
                    format!("`fail_closed` must be `true` or `false`, found `{}`", clip(other, 40)),
                ));
                false
            }
        },
    };
    let locked = match block.first("locked") {
        None => false,
        Some(entry) => match entry.value.as_str() {
            "true" | "yes" => true,
            "false" | "no" => false,
            other => {
                errors.push(e001(
                    path,
                    entry.value_pos,
                    format!("`locked` must be `true` or `false`, found `{}`", clip(other, 40)),
                ));
                false
            }
        },
    };
    let examples = examples_of(block);

    let shape = match when {
        Some(When::Run) => run_shape(path, block, &examples, &mut errors),
        Some(When::Write) => write_shape(path, block, &examples, &mut errors),
        Some(When::Read) => read_shape(path, block, &examples, &mut errors),
        Some(When::Tool) => tool_shape(path, block, &examples, &mut errors),
        Some(When::Commit) => commit_shape(path, block, &examples, &mut errors),
        Some(When::Finish) => finish_shape(path, block, &examples, &mut errors),
        None => None,
    };
    if key_errors > 0 {
        // A misspelt key is the cause; "needs `deny:`" would be its echo.
        errors.retain(|d| !d.message.contains(" rule needs `"));
    }
    let level = level.unwrap_or(Level::Shadow);
    if let Some(shape) = &shape {
        let is_command_check = matches!(shape.spec, RuleSpec::Artifact(ArtifactCheck::Command(_)));
        if block.first("level").is_some()
            && !is_command_check
            && level > Level::Shadow
            && !shape.tests.has_both_polarities()
            && errors.is_empty()
        {
            let at = block.first("level").map(|e| e.value_pos).unwrap_or_else(|| block_pos(block));
            errors.push(
                e001(path, at, format!("level `{}` needs at least one `ok:` and one `bad:` example", level.as_str()))
                    .with_hint("add the examples, or keep the rule at `shadow`"),
            );
        }
    }
    if let (Some(cap), Some(entry)) = (max_level, block.first("level")) {
        if level > cap {
            errors.push(e001(path, entry.value_pos, format!("level `{}` is above `max_level: {}`", level.as_str(), cap.as_str())));
        }
    }
    let (Some(id), Some(shape), true) = (id, shape, errors.is_empty()) else {
        errors.sort_unstable();
        return Err(errors);
    };
    let quote = quote_for(file, block).unwrap_or_else(|| id.clone());
    let rule = Rule {
        id: id.clone(),
        kind: shape.kind,
        level,
        from: Provenance { source: file.path.clone(), quote: quote.clone(), line: Some(block.open_line) },
        scope: shape.scope,
        message: block.first("say").map(|e| e.value.clone()).unwrap_or(quote),
        fix: block.first("fix").map(|e| e.value.clone()),
        spec: shape.spec,
        tests: shape.tests,
        demote_reason: block.first("reason").map(|e| e.value.clone()),
        max_level,
        fail_closed,
        on_opaque,
        locked,
    };
    // Whatever the checks above let through must still be a rule that
    // checks.yaml would accept. The shape has compiled the patterns.
    let problems = checks::rule_problems(&rule, true);
    if !problems.is_empty() {
        return Err(problems.into_iter().map(|m| e001(path, block_pos(block), m).with_rule(&id)).collect());
    }
    Ok(BlockRule { rule, origin, when, examples })
}

/// The line of a top-level `key:` in a YAML body, as an offset from the
/// first body line.
fn yaml_key_line(raw: &str, key: &str) -> Option<u32> {
    split_lines(raw)
        .position(|l| l.strip_prefix(key).is_some_and(|rest| rest.starts_with(':')))
        .and_then(|i| u32::try_from(i).ok())
}

fn compile_yaml_rule(file: &SkillFile, block: &Block) -> Result<BlockRule, Vec<Diagnostic>> {
    let path = file.path.as_str();
    let derived = heading_id(file, block);
    let has_id = yaml_key_line(&block.raw, "id").is_some();
    let col = block.indent + 1;
    let parsed = match checks::parse_rule_text(&block.raw, derived.as_deref()) {
        Ok(parsed) => parsed,
        Err(problems) => {
            let mut out = Vec::new();
            for problem in problems {
                if problem.message.starts_with("missing `id`") && !has_id {
                    out.push(missing_id(file, block));
                    continue;
                }
                // A YAML error knows its line; a validation error usually
                // names a key in backticks.
                let line = problem.line.map(|l| l.saturating_sub(1)).or_else(|| {
                    let named = problem.message.split('`').nth(1)?;
                    yaml_key_line(&block.raw, named.split('.').next()?)
                });
                let pos = match line {
                    Some(offset) => Pos::new(block.open_line.saturating_add(1).saturating_add(offset).min(block.close_line.max(block.open_line)), col),
                    None => block_pos(block),
                };
                out.push(e001(path, pos, problem.message));
            }
            out.sort_unstable();
            return Err(out);
        }
    };
    let mut rule = parsed.rule;
    if !parsed.from_given {
        let quote = quote_for(file, block).unwrap_or_else(|| rule.id.clone());
        rule.from = Provenance { source: file.path.clone(), quote, line: Some(block.open_line) };
    }
    Ok(BlockRule {
        rule,
        origin: RuleOrigin::Block { file: file.path.clone(), line: block.open_line },
        when: None,
        examples: Vec::new(),
    })
}

/// Compiles one scenario block. `section_rules` are the ids of the rule
/// blocks in the same section, used when the block has no `rule:` key.
/// The name is NOT yet made unique (plan-wide step in `ratchet_io::plan`).
pub fn compile_scenario(file: &SkillFile, block: &Block, section_rules: &[String]) -> Result<Scenario, Vec<Diagnostic>> {
    let path = file.path.as_str();
    if block.kind != BlockKind::Scenario {
        return Err(vec![e001(path, block_pos(block), "not a scenario block")]);
    }
    if !block.errors.is_empty() {
        return Err(block.errors.clone());
    }
    let mut errors: Vec<Diagnostic> = Vec::new();
    check_keys(path, block, &SCENARIO_KEYS, &SCENARIO_SINGLE_KEYS, "a scenario block", &mut errors);

    let task = block.first("task").map(|e| e.value.clone()).unwrap_or_default();
    if block.first("task").is_none() {
        errors.push(e001(path, block_pos(block), "a scenario block needs `task:`").with_hint("the prompt given to the agent"));
    }
    let mut rules: Vec<String> = Vec::new();
    let listed = list_items(block, "rule");
    for (id, pos) in &listed {
        if !checks::valid_id(id) {
            errors.push(e001(path, *pos, format!("`{}` is not a rule id", clip(id, 40))));
        } else {
            push_unique(&mut rules, id);
        }
    }
    if block.first("rule").is_none() {
        rules = section_rules.to_vec();
    }
    let name = match block.first("name") {
        Some(entry) if checks::valid_id(&entry.value) => entry.value.clone(),
        Some(entry) => {
            errors.push(
                e001(path, entry.value_pos, format!("scenario name `{}` is not valid", clip(&entry.value, 40)))
                    .with_hint("use lowercase letters, digits and `-`"),
            );
            String::new()
        }
        None => rules
            .first()
            .cloned()
            .or_else(|| heading_id(file, block))
            .unwrap_or_else(|| String::from("scenario")),
    };
    let timeout_secs = match block.first("timeout") {
        None => None,
        Some(entry) => match entry.value.parse::<u64>() {
            Ok(secs) if secs > 0 => Some(secs),
            _ => {
                errors.push(e001(path, entry.value_pos, format!("`timeout` must be a number of seconds, found `{}`", clip(&entry.value, 40))));
                None
            }
        },
    };
    if !errors.is_empty() {
        errors.sort_unstable();
        return Err(errors);
    }
    Ok(Scenario {
        name,
        rules,
        task,
        setup: block.values("setup").map(|e| e.value.clone()).collect(),
        timeout_secs,
        source: file.path.clone(),
        line: block.open_line,
    })
}

/// E001 for each `rule:` id of a scenario that `known` does not have (the
/// plan-wide half of scenario validation: `ratchet_io::plan` passes the ids
/// of the loaded plan). One diagnostic per unknown id, at the block.
pub fn unknown_scenario_rules(scenarios: &[Scenario], known: &dyn Fn(&str) -> bool) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for scenario in scenarios {
        for id in scenario.rules.iter().filter(|id| !known(id)) {
            out.push(
                e001(&scenario.source, Pos::new(scenario.line, 1), format!("scenario `{}` targets `{id}`, which is not a rule", scenario.name))
                    .with_hint("`rule:` lists rule ids; check the spelling")
                    .with_rule(id),
            );
        }
    }
    out
}

/// The id a heading gives to a rule: ASCII letters and digits lowercased,
/// every run of other characters becomes one `-`, leading and trailing `-`
/// removed, cut to `checks::MAX_ID_BYTES`. Markdown emphasis and code
/// markers are ordinary "other characters" (`` `pnpm` only `` -> `pnpm-only`).
/// May return an empty string (then the block needs `id:`).
pub fn slug(heading: &str) -> String {
    let mut out = String::new();
    for c in heading.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.truncate(checks::MAX_ID_BYTES);
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Splits a comma list value (`deny`, `after`, `in`, `except`, `rule`):
/// at commas that are not inside `{...}`, each item trimmed, empty items
/// dropped. `src/**/*.{js,ts}, test/**` -> [`src/**/*.{js,ts}`, `test/**`].
pub fn split_list(value: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut depth = 0usize;
    let mut current = String::new();
    for c in value.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                items.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    items.push(current);
    items.into_iter().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect()
}

/// `from.quote` of a block rule: the first sentence
/// (`guidance::split_sentences`) of the prose lines of the block's section
/// that precede the block; when there are none, the heading text; when
/// there is no heading either, `None` (the caller uses the rule id).
pub fn quote_for(file: &SkillFile, block: &Block) -> Option<String> {
    let sentence = file
        .prose
        .iter()
        .filter(|p| p.section == block.section && p.line < block.open_line)
        // One line at a time, behind a blank line: a prose line can never
        // be read as frontmatter or as the start of a fence that swallows
        // the lines after it.
        .find_map(|p| guidance::split_sentences(&file.path, &format!("\n{}", p.text)).into_iter().next())
        .map(|s| s.text);
    sentence.or_else(|| file.heading_of(block.section).map(|h| h.text.clone()).filter(|t| !t.trim().is_empty()))
}

/// Parses a `when: finish` example in arrow form into trace steps:
/// steps separated by ` -> `; `edit <path>`, `run <command>` (exit 0),
/// `fail <command>` (exit 1), `stop`. A missing final `stop` is added.
/// `Err` is the message of an E001 diagnostic.
pub fn parse_trace(example: &str) -> Result<Vec<TraceStep>, String> {
    let mut steps = Vec::new();
    for piece in example.split(" -> ") {
        let piece = piece.trim();
        let (verb, rest) = match piece.split_once(char::is_whitespace) {
            Some((verb, rest)) => (verb, rest.trim()),
            None => (piece, ""),
        };
        let step = match (verb, rest.is_empty()) {
            ("stop", true) => TraceStep::Stop,
            ("edit", false) => TraceStep::Edit { path: rest.to_owned() },
            ("run", false) => TraceStep::Run { command: rest.to_owned(), exit: 0 },
            ("fail", false) => TraceStep::Run { command: rest.to_owned(), exit: 1 },
            ("edit" | "run" | "fail", true) => return Err(format!("trace step `{verb}` needs {}", if verb == "edit" { "a path" } else { "a command" })),
            _ => {
                return Err(format!(
                    "trace step `{}` is not `edit <path>`, `run <command>`, `fail <command>` or `stop`",
                    clip(piece, 40)
                ))
            }
        };
        steps.push(step);
    }
    if steps.last() != Some(&TraceStep::Stop) {
        steps.push(TraceStep::Stop);
    }
    Ok(steps)
}

// ---------------------------------------------------------------------------
// Level edits
// ---------------------------------------------------------------------------

/// One line of the file with its ending, split into what an edit keeps.
struct RawLine<'a> {
    /// Leading spaces removed as fence indentation.
    lead: &'a str,
    /// The body content.
    content: &'a str,
    /// `\n`, `\r\n` or empty (last line of the file).
    ending: &'a str,
}

fn raw_line(line: &str, indent: usize) -> RawLine<'_> {
    let without_nl = line.strip_suffix('\n').unwrap_or(line);
    let body = without_nl.strip_suffix('\r').unwrap_or(without_nl);
    let spaces = body.len() - body.trim_start_matches(' ').len();
    let cut = spaces.min(indent);
    RawLine { lead: &body[..cut], content: &body[cut..], ending: &line[body.len()..] }
}

/// The byte range of the value of a column-1 `key: value` line of the
/// shorthand grammar.
fn shorthand_value(content: &str, key: &str) -> Option<std::ops::Range<usize>> {
    let rest = content.strip_prefix(key)?.strip_prefix(':')?;
    if !(rest.is_empty() || rest.starts_with(is_sp)) {
        return None;
    }
    let value = rest.trim_matches(is_sp);
    let start = content.len() - rest.trim_start_matches(is_sp).len();
    Some(start..start + value.len())
}

/// Rewrites the `level:` line of the rule block whose opening fence is at
/// `block_line` (1-based) and returns the new file text. Everything else
/// is byte-identical.
///
/// - Shorthand block: replaces the value of the `level:` entry, or inserts
///   `level: <level>` after the `when:` line when the block has none
///   (keeping the block's indentation and the file's line endings).
///   `reason: Some(..)` writes or replaces a `reason:` entry right after
///   `level:`; `None` removes an existing `reason:` entry.
/// - `kind:` block: the same edit `checks::set_level` makes, applied to
///   the block body.
///
/// `Err` when there is no rule block at that line, when the block is not
/// written one key per line, or when the edited block no longer compiles
/// (for example promoting a rule that has no examples).
pub fn set_block_level(text: &str, block_line: u32, level: Level, reason: Option<&str>) -> Result<String, checks::Diagnostic> {
    let error = |id: Option<&str>, message: String| checks::Diagnostic::error(id, message);
    let parsed = parse_skill_file("", text);
    let Some(block) = parsed.blocks.iter().find(|b| b.kind == BlockKind::Rule && b.open_line == block_line) else {
        return Err(error(None, format!("no rule block starts at line {block_line}")));
    };
    let before = compile_rule(&parsed, block).map_err(|errors| {
        let first = errors.first().map(|d| d.message.clone()).unwrap_or_default();
        error(None, format!("the rule block at line {block_line} does not compile: {first}"))
    })?;
    let id = before.rule.id.clone();
    let by_hand = || error(Some(&id), String::from("this block is not written one key per line; edit its `level:` by hand"));
    let reason = reason.map(|r| r.split_whitespace().collect::<Vec<_>>().join(" ")).filter(|r| !r.is_empty());

    // A leading byte order mark stays with the first line.
    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_owned).collect();
    let open = block.open_line as usize; // index of the first body line
    // The closing fence, when the block has one, is not part of the body.
    let last = block.close_line as usize;
    let closed = last > open
        && fence_open(raw_line(lines[open - 1].trim_start_matches('\u{feff}'), 0).content)
            .is_some_and(|f| lines.get(last - 1).is_some_and(|l| fence_close(raw_line(l, 0).content, f.ch, f.len)));
    let end = if closed { last - 1 } else { last.min(lines.len()) };
    let indent = block.indent as usize;
    let default_ending = lines
        .iter()
        .find_map(|l| if l.ends_with("\r\n") { Some("\r\n") } else if l.ends_with('\n') { Some("\n") } else { None })
        .unwrap_or("\n");
    let find = |lines: &[String], end: usize, key: &str| -> Option<(usize, std::ops::Range<usize>)> {
        (open..end).find_map(|k| {
            let line = raw_line(&lines[k], indent);
            let range = if block.yaml {
                checks::key_value(line.content, key).map(|(range, _)| range)
            } else {
                shorthand_value(line.content, key)
            }
            .filter(|range| !range.is_empty())?;
            let shift = line.lead.len();
            Some((k, shift + range.start..shift + range.end))
        })
    };
    let reason_text = |r: &str| if block.yaml { checks::quoted(r) } else { r.to_owned() };
    let mut end = end;

    let level_at = match find(&lines, end, "level") {
        Some((k, range)) => {
            lines[k].replace_range(range, level.as_str());
            k
        }
        None if block.yaml || block.first("level").is_some() => return Err(by_hand()),
        None => {
            let (when_at, _) = find(&lines, end, "when").ok_or_else(by_hand)?;
            let lead = raw_line(&lines[when_at], indent).lead.to_owned();
            if !lines[when_at].ends_with('\n') {
                lines[when_at].push_str(default_ending);
            }
            let ending = raw_line(&lines[when_at], indent).ending.to_owned();
            lines.insert(when_at + 1, format!("{lead}level: {}{ending}", level.as_str()));
            end += 1;
            when_at + 1
        }
    };
    match (reason.as_deref(), find(&lines, end, "reason")) {
        (Some(r), Some((k, range))) => lines[k].replace_range(range, &reason_text(r)),
        (Some(r), None) => {
            let lead = raw_line(&lines[level_at], indent).lead.to_owned();
            if !lines[level_at].ends_with('\n') {
                lines[level_at].push_str(default_ending);
            }
            let ending = raw_line(&lines[level_at], indent).ending.to_owned();
            lines.insert(level_at + 1, format!("{lead}reason: {}{ending}", reason_text(r)));
        }
        (None, Some((k, _))) => {
            lines.remove(k);
        }
        (None, None) => {}
    }

    let edited: String = lines.concat();
    let reparsed = parse_skill_file("", &edited);
    let after = reparsed
        .blocks
        .iter()
        .find(|b| b.kind == BlockKind::Rule && b.open_line == block_line)
        .ok_or_else(by_hand)
        .and_then(|b| {
            compile_rule(&reparsed, b).map_err(|errors| {
                error(Some(&id), errors.first().map(|d| d.message.clone()).unwrap_or_else(|| String::from("the edited block does not compile")))
            })
        })?;
    if after.rule.id == id && after.rule.level == level && after.rule.demote_reason == reason {
        Ok(edited)
    } else {
        Err(by_hand())
    }
}

// ---------------------------------------------------------------------------
// Rendering & safe insertion of inline ```rule blocks
// ---------------------------------------------------------------------------

/// True when `s` can be written verbatim on a single `key: value` line of the
/// shorthand grammar without losing leading/trailing whitespace or newlines.
fn shorthand_scalar_safe(s: &str) -> bool {
    !s.is_empty() && !s.contains(['\n', '\r']) && s != "|" && s == s.trim_matches(is_sp)
}

/// True when `s` can appear in a comma-separated shorthand list (`deny`, `in`,
/// `except`, `after`) without splitting unexpectedly at top-level commas.
fn list_item_safe(s: &str) -> bool {
    if !shorthand_scalar_safe(s) {
        return false;
    }
    let mut depth = 0usize;
    for c in s.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => return false,
            _ => {}
        }
    }
    depth == 0
}

fn push_kv(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push_str(": ");
    out.push_str(value);
    out.push('\n');
}

fn format_trace(steps: &[TraceStep]) -> Option<String> {
    if steps.is_empty() {
        return None;
    }
    let mut parts = Vec::with_capacity(steps.len());
    for step in steps {
        let part = match step {
            TraceStep::Edit { path } => {
                if path.is_empty() || path.contains(" -> ") || !shorthand_scalar_safe(path) {
                    return None;
                }
                format!("edit {path}")
            }
            TraceStep::Run { command, exit: 0 } => {
                if command.is_empty() || command.contains(" -> ") || !shorthand_scalar_safe(command) {
                    return None;
                }
                format!("run {command}")
            }
            TraceStep::Run { command, exit: 1 } => {
                if command.is_empty() || command.contains(" -> ") || !shorthand_scalar_safe(command) {
                    return None;
                }
                format!("fail {command}")
            }
            TraceStep::Run { .. } => return None,
            TraceStep::Stop => String::from("stop"),
        };
        parts.push(part);
    }
    let joined = parts.join(" -> ");
    shorthand_scalar_safe(&joined).then_some(joined)
}

/// Attempts to render `rule` as a shorthand block body (without fences).
/// Returns `None` when the rule uses features that only the YAML `kind:` form
/// can represent losslessly (diff checks, path-write rules with `scope`,
/// multi-word `suggest` keys, etc.).
fn try_render_shorthand(rule: &Rule, heading_slug: Option<&str>) -> Option<String> {
    let mut out = String::new();
    let omit_id = heading_slug == Some(rule.id.as_str());
    if !omit_id {
        if !shorthand_scalar_safe(&rule.id) {
            return None;
        }
        push_kv(&mut out, "id", &rule.id);
    }

    let push_common_meta = |out: &mut String, rule: &Rule| -> Option<()> {
        push_kv(out, "level", rule.level.as_str());
        if let Some(cap) = rule.max_level {
            push_kv(out, "max_level", cap.as_str());
        }
        if let Some(reason) = &rule.demote_reason {
            if !shorthand_scalar_safe(reason) {
                return None;
            }
            push_kv(out, "reason", reason);
        }
        if rule.on_opaque != OpaquePolicy::Allow {
            push_kv(out, "on_opaque", rule.on_opaque.as_str());
        }
        if rule.fail_closed {
            push_kv(out, "fail_closed", "true");
        }
        if rule.locked {
            push_kv(out, "locked", "true");
        }
        Some(())
    };

    match &rule.spec {
        RuleSpec::Action(spec) if spec.matcher.is_path_write() => {
            if !spec.suggest.is_empty() {
                return None;
            }
            if spec.matcher.write.is_empty()
                || !spec.matcher.write.iter().all(|g| list_item_safe(g))
                || !rule.scope.paths.iter().all(|g| list_item_safe(g))
                || !rule.scope.exclude.iter().all(|g| list_item_safe(g))
            {
                return None;
            }
            if let Some(cp) = &spec.matcher.content_pattern {
                if !shorthand_scalar_safe(cp) {
                    return None;
                }
            }
            push_kv(&mut out, "when", "write");
            push_common_meta(&mut out, rule)?;
            push_kv(&mut out, "deny", &spec.matcher.write.join(", "));
            if let Some(cp) = &spec.matcher.content_pattern {
                push_kv(&mut out, "pattern", cp);
            }
            if !rule.scope.paths.is_empty() {
                push_kv(&mut out, "in", &rule.scope.paths.join(", "));
            }
            if !rule.scope.exclude.is_empty() {
                push_kv(&mut out, "except", &rule.scope.exclude.join(", "));
            }
        }
        RuleSpec::Action(spec) if spec.matcher.is_path_read() => {
            if !spec.suggest.is_empty() {
                return None;
            }
            if spec.matcher.read.is_empty()
                || !spec.matcher.read.iter().all(|g| list_item_safe(g))
                || !rule.scope.paths.iter().all(|g| list_item_safe(g))
                || !rule.scope.exclude.iter().all(|g| list_item_safe(g))
            {
                return None;
            }
            push_kv(&mut out, "when", "read");
            push_common_meta(&mut out, rule)?;
            push_kv(&mut out, "deny", &spec.matcher.read.join(", "));
            if !rule.scope.paths.is_empty() {
                push_kv(&mut out, "in", &rule.scope.paths.join(", "));
            }
            if !rule.scope.exclude.is_empty() {
                push_kv(&mut out, "except", &rule.scope.exclude.join(", "));
            }
        }
        RuleSpec::Action(spec) if spec.matcher.is_tool_match() => {
            if !spec.suggest.is_empty() || !rule.scope.paths.is_empty() || !rule.scope.exclude.is_empty() {
                return None;
            }
            if spec.matcher.tool.is_empty() || !spec.matcher.tool.iter().all(|g| list_item_safe(g)) {
                return None;
            }
            if let Some(pat) = &spec.matcher.pattern {
                if !shorthand_scalar_safe(pat) {
                    return None;
                }
            }
            push_kv(&mut out, "when", "tool");
            push_common_meta(&mut out, rule)?;
            push_kv(&mut out, "deny", &spec.matcher.tool.join(", "));
            if let Some(pat) = &spec.matcher.pattern {
                push_kv(&mut out, "pattern", pat);
            }
        }
        RuleSpec::Action(spec) => {
            let m = &spec.matcher;
            if m.program.is_empty() && (!m.subcommand.is_empty() || !m.flags.is_empty()) {
                return None;
            }
            if m.program.is_empty() && m.pattern.is_none() {
                return None;
            }
            if !rule.scope.paths.is_empty() || !rule.scope.exclude.is_empty() {
                return None;
            }
            let mut deny_items: Vec<String> = Vec::new();
            if !m.program.is_empty() {
                for p in &m.program {
                    if p.contains('/') || has_glob_chars(p) || p.starts_with('-') || p.contains(char::is_whitespace) {
                        return None;
                    }
                }
                for s in &m.subcommand {
                    if has_glob_chars(s) || s.starts_with('-') || s.contains(char::is_whitespace) {
                        return None;
                    }
                }
                for f in &m.flags {
                    if !f.starts_with('-') || has_glob_chars(f) || f.contains(char::is_whitespace) {
                        return None;
                    }
                }
                let subs: Vec<Option<&str>> = if m.subcommand.is_empty() {
                    vec![None]
                } else {
                    m.subcommand.iter().map(|s| Some(s.as_str())).collect()
                };
                let flags: Vec<Option<&str>> = if m.flags.is_empty() {
                    vec![None]
                } else {
                    m.flags.iter().map(|f| Some(f.as_str())).collect()
                };
                for p in &m.program {
                    for s in &subs {
                        for f in &flags {
                            let mut item = p.clone();
                            if let Some(s) = s {
                                item.push(' ');
                                item.push_str(s);
                            }
                            if let Some(f) = f {
                                item.push(' ');
                                item.push_str(f);
                            }
                            if s.is_none() && f.is_none() {
                                item.push_str(" *");
                            }
                            if !list_item_safe(&item) {
                                return None;
                            }
                            deny_items.push(item);
                        }
                    }
                }
            }
            for (k, v) in &spec.suggest {
                if !shorthand_scalar_safe(v) {
                    return None;
                }
                if k == "*" {
                    if v.contains(" => ") {
                        return None;
                    }
                } else if k.contains(char::is_whitespace) || k.is_empty() {
                    return None;
                }
            }
            if let Some(pat) = &m.pattern {
                if !shorthand_scalar_safe(pat) {
                    return None;
                }
            }

            push_kv(&mut out, "when", "run");
            push_common_meta(&mut out, rule)?;
            if !deny_items.is_empty() {
                push_kv(&mut out, "deny", &deny_items.join(", "));
            }
            if let Some(pat) = &m.pattern {
                push_kv(&mut out, "pattern", pat);
            }
            for (key, list) in [("unless", &m.unless), ("on_branch", &m.on_branch)] {
                if !list.iter().all(|item| list_item_safe(item)) {
                    return None;
                }
                if !list.is_empty() {
                    push_kv(&mut out, key, &list.join(", "));
                }
            }
            for (k, v) in &spec.suggest {
                if k == "*" {
                    push_kv(&mut out, "use", v);
                } else {
                    push_kv(&mut out, "use", &format!("{k} => {v}"));
                }
            }
        }
        RuleSpec::Artifact(ArtifactCheck::Line(line)) => {
            if !shorthand_scalar_safe(&line.pattern) {
                return None;
            }
            if !rule.scope.paths.iter().all(|g| list_item_safe(g))
                || !rule.scope.exclude.iter().all(|g| list_item_safe(g))
            {
                return None;
            }
            push_kv(&mut out, "when", "commit");
            push_common_meta(&mut out, rule)?;
            push_kv(&mut out, "pattern", &line.pattern);
            if !rule.scope.paths.is_empty() {
                push_kv(&mut out, "in", &rule.scope.paths.join(", "));
            }
            if !rule.scope.exclude.is_empty() {
                push_kv(&mut out, "except", &rule.scope.exclude.join(", "));
            }
        }
        RuleSpec::Artifact(ArtifactCheck::Command(cmd)) => {
            if !shorthand_scalar_safe(&cmd.command) {
                return None;
            }
            if !rule.scope.paths.iter().all(|g| list_item_safe(g))
                || !rule.scope.exclude.iter().all(|g| list_item_safe(g))
            {
                return None;
            }
            push_kv(&mut out, "when", "commit");
            push_common_meta(&mut out, rule)?;
            push_kv(&mut out, "command", &cmd.command);
            if let Some(t) = cmd.timeout_secs {
                push_kv(&mut out, "timeout", &t.to_string());
            }
            if !rule.scope.paths.is_empty() {
                push_kv(&mut out, "in", &rule.scope.paths.join(", "));
            }
            if !rule.scope.exclude.is_empty() {
                push_kv(&mut out, "except", &rule.scope.exclude.join(", "));
            }
        }
        RuleSpec::Artifact(ArtifactCheck::Diff(_) | ArtifactCheck::Unsupported { .. }) => {
            return None;
        }
        RuleSpec::Freshness(spec) => {
            if spec.commands.is_empty() || !spec.commands.iter().all(|c| shorthand_scalar_safe(c)) {
                return None;
            }
            if !spec.changed.iter().chain(&spec.before).all(|g| list_item_safe(g)) {
                return None;
            }
            push_kv(&mut out, "when", "finish");
            push_common_meta(&mut out, rule)?;
            for cmd in &spec.commands {
                push_kv(&mut out, "require", cmd);
            }
            if !spec.changed.is_empty() && spec.changed != ["**"] {
                push_kv(&mut out, "after", &spec.changed.join(", "));
            }
            if !spec.before.is_empty() {
                push_kv(&mut out, "before", &spec.before.join(", "));
            }
            if spec.accept_scoped {
                push_kv(&mut out, "scoped", "yes");
            }
            if spec.capture_exit {
                push_kv(&mut out, "capture_exit", "yes");
            }
            if let Some(n) = spec.max_blocks.filter(|&n| n != 1) {
                push_kv(&mut out, "max_blocks", &n.to_string());
            }
        }
    }

    if !rule.message.is_empty() && rule.message != rule.from.quote {
        if !shorthand_scalar_safe(&rule.message) {
            return None;
        }
        push_kv(&mut out, "say", &rule.message);
    }
    if let Some(fix) = &rule.fix {
        if !shorthand_scalar_safe(fix) {
            return None;
        }
        push_kv(&mut out, "fix", fix);
    }

    match &rule.tests {
        Fixtures::None => {}
        Fixtures::Action { matching, no_match } => {
            for ok in no_match {
                if !shorthand_scalar_safe(ok) {
                    return None;
                }
                push_kv(&mut out, "ok", ok);
            }
            for bad in matching {
                if !shorthand_scalar_safe(bad) {
                    return None;
                }
                push_kv(&mut out, "bad", bad);
            }
        }
        Fixtures::Snippets { invalid, valid } => {
            for ok in valid {
                if !shorthand_scalar_safe(ok) {
                    return None;
                }
                push_kv(&mut out, "ok", ok);
            }
            for bad in invalid {
                if !shorthand_scalar_safe(bad) {
                    return None;
                }
                push_kv(&mut out, "bad", bad);
            }
        }
        Fixtures::Diff(_) => return None,
        Fixtures::Trace(fixtures) => {
            for fixture in fixtures {
                let arrow = format_trace(&fixture.trace)?;
                match fixture.expect {
                    Expect::Pass => push_kv(&mut out, "ok", &arrow),
                    Expect::Fail => push_kv(&mut out, "bad", &arrow),
                }
            }
        }
    }

    Some(out)
}

/// Picks a backtick fence strictly longer than any run of backticks in `body`.
fn fence_for_body(body: &str) -> String {
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for b in body.bytes() {
        if b == b'`' {
            cur += 1;
            max_run = max_run.max(cur);
        } else {
            cur = 0;
        }
    }
    "`".repeat(max_run.max(2) + 1)
}

/// Renders `rule` as an inline ```` ```rule ```` block ready to place in a
/// markdown guidance file.
///
/// Produces clean shorthand (`when: run|write|commit|finish`) whenever
/// lossless, and falls back to a YAML `kind:` block for diff checks
/// (`no-second-lockfile`, `migrations-append-only`) or features shorthand
/// cannot represent. Omits `id:` when equal to `heading_slug`, and omits `say:`
/// when equal to `rule.from.quote`.
pub fn render_rule_block(rule: &Rule, heading_slug: Option<&str>) -> String {
    let omit_id = heading_slug == Some(rule.id.as_str());
    let body = try_render_shorthand(rule, heading_slug)
        .unwrap_or_else(|| checks::render_single_rule_yaml(rule, omit_id));
    let fence = fence_for_body(&body);
    let mut out = String::with_capacity(body.len() + fence.len() * 2 + 8);
    out.push_str(&fence);
    out.push_str(RULE_INFO);
    out.push('\n');
    out.push_str(&body);
    if !body.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&fence);
    out.push('\n');
    out
}

/// Normalises all line endings in `block` to `ending` (`\n` or `\r\n`),
/// trimming leading/trailing blank lines and ensuring a single trailing
/// `ending`.
fn normalize_block_lines(block: &str, ending: &str) -> String {
    let trimmed = block.trim_matches(|c| c == '\n' || c == '\r');
    let mut out = String::with_capacity(trimmed.len() + 16);
    for line in split_lines(trimmed) {
        out.push_str(line);
        out.push_str(ending);
    }
    out
}

/// Safely inserts rendered ```` ```rule ```` blocks into a markdown guidance
/// file.
///
/// Each `(line, block)` pair in `insertions` maps `line` (1-based, e.g.
/// `rule.from.line`) to its enclosing `Section` via [`parse_skill_file`], then
/// inserts the block at `section.end_line` at column 1 with blank-line padding
/// and matching `\n`/`\r\n` line endings — never inside a code fence, list
/// item, or blockquote. Edits are applied bottom-up so earlier line numbers
/// never shift, and the result is re-parsed and compiled to guarantee zero
/// E001/E002 errors, and that each inserted rule is one of the file, before
/// returning.
pub fn insert_rule_blocks(text: &str, insertions: &[(u32, String)]) -> Result<String, checks::Diagnostic> {
    if insertions.is_empty() {
        return Ok(text.to_owned());
    }
    let ending = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let parsed = parse_skill_file("", text);
    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_owned).collect();

    // Detect if the file ends inside an unclosed code fence.
    let last_line_num = u32::try_from(lines.len()).unwrap_or(u32::MAX);
    let ends_unclosed_fence = |section_idx: usize| -> bool {
        let Some(sec) = parsed.sections.get(section_idx) else { return false };
        if sec.end_line == 0 || sec.end_line != last_line_num {
            return false;
        }
        let open_line = parsed
            .blocks
            .iter()
            .filter(|b| b.section == section_idx && b.close_line == last_line_num)
            .map(|b| b.open_line)
            .chain(
                parsed
                    .fences
                    .iter()
                    .filter(|f| f.open_line >= sec.start_line && f.close_line == last_line_num)
                    .map(|f| f.open_line),
            )
            .max();
        let Some(open) = open_line else { return false };
        if open == last_line_num {
            return true;
        }
        let Some(open_str) = lines.get((open as usize).saturating_sub(1)) else { return false };
        let Some(f) = fence_open(raw_line(open_str.trim_start_matches('\u{feff}'), 0).content) else {
            return false;
        };
        let Some(last_str) = lines.last() else { return false };
        !fence_close(raw_line(last_str, 0).content, f.ch, f.len)
    };

    // Map each insertion line to its section index, preserving relative order
    // for multiple insertions in the same section.
    let mut by_section: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
    for (line, block) in insertions {
        let sec_idx = parsed
            .sections
            .iter()
            .position(|s| s.start_line <= *line && *line <= s.end_line)
            .unwrap_or_else(|| parsed.sections.len().saturating_sub(1));
        if ends_unclosed_fence(sec_idx) {
            return Err(checks::Diagnostic::error(
                None,
                "cannot insert rule block into a section ending with an unclosed code fence",
            ));
        }
        by_section.entry(sec_idx).or_default().push(block.as_str());
    }

    // Compute (insert_idx, blocks) for each section, then apply bottom-up.
    let mut edits: Vec<(usize, Vec<&str>)> = Vec::with_capacity(by_section.len());
    for (sec_idx, blocks) in by_section {
        let sec = &parsed.sections[sec_idx];
        let floor = if sec_idx == 0 {
            parsed.frontmatter_lines.max(sec.start_line.saturating_sub(1))
        } else {
            sec.start_line
        };
        let mut end = sec.end_line.min(last_line_num);
        // Back up past trailing blank lines in the section so the block lands
        // immediately after the section's content (before the blank line
        // preceding the next heading).
        while end > floor && lines.get((end as usize) - 1).is_some_and(|l| l.trim().is_empty()) {
            end -= 1;
        }
        let insert_idx = (end as usize).min(lines.len());
        edits.push((insert_idx, blocks));
    }

    // Apply bottom-up so earlier insertions do not shift indices.
    edits.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
    for (insert_idx, blocks) in edits {
        if insert_idx > 0 {
            let prev = &mut lines[insert_idx - 1];
            if !prev.ends_with('\n') {
                prev.push_str(ending);
            }
        }
        let need_leading_blank = insert_idx > 0 && !lines[insert_idx - 1].trim().is_empty();
        let need_trailing_blank = lines.get(insert_idx).is_some_and(|l| !l.trim().is_empty());

        let mut chunk = String::new();
        if need_leading_blank {
            chunk.push_str(ending);
        }
        for (i, block) in blocks.iter().enumerate() {
            if i > 0 {
                chunk.push_str(ending);
            }
            chunk.push_str(&normalize_block_lines(block, ending));
        }
        if need_trailing_blank {
            chunk.push_str(ending);
        }
        lines.insert(insert_idx, chunk);
    }

    let edited = lines.concat();
    let reparsed = parse_skill_file("", &edited);
    let compiled = compile_file(&reparsed);
    if let Some(err) = compiled.diagnostics.first() {
        return Err(checks::Diagnostic::error(
            err.rule_id.as_deref(),
            format!("inserted rule block did not compile (line {}): {}", err.line, err.message),
        ));
    }
    // A comment that nothing closes runs to the end of the file, and a block
    // written into it is no rule.
    if compiled.rules.len() < compile_file(&parsed).rules.len() + insertions.len() {
        return Err(checks::Diagnostic::error(
            None,
            "a rule block written here would not be read; is an HTML comment (`<!--`) of the file left open?",
        ));
    }
    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    for br in &compiled.rules {
        if !seen_ids.insert(br.rule.id.as_str()) {
            return Err(checks::Diagnostic::error(
                Some(&br.rule.id),
                format!("duplicate rule id `{}` after insertion", br.rule.id),
            ));
        }
    }
    Ok(edited)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slug("pnpm-only"), "pnpm-only");
        assert_eq!(slug("  Tests before DONE!  "), "tests-before-done");
        assert_eq!(slug("`pnpm` only (always)"), "pnpm-only-always");
        assert_eq!(slug("3. No --no-verify"), "3-no-no-verify");
        assert_eq!(slug("Ünïcode"), "n-code");
        assert_eq!(slug("!!!"), "");
        assert!(slug(&"a".repeat(200)).len() <= checks::MAX_ID_BYTES);
    }

    #[test]
    fn comma_lists() {
        assert_eq!(split_list("npm *, npx *, yarn *"), ["npm *", "npx *", "yarn *"]);
        assert_eq!(split_list("src/**/*.{js,ts}, test/**"), ["src/**/*.{js,ts}", "test/**"]);
        assert_eq!(split_list(" , a,, b ,"), ["a", "b"]);
        assert!(split_list("").is_empty());
    }

    #[test]
    fn render_rule_block_shorthand_and_yaml_fallback_round_trip() {
        use ratchet_core::types::{DiffCheck, DiffFixture, ExistedAt};

        // 1. `when: run` with id omitted (matches heading slug) and say omitted (matches quote).
        let run_rule = Rule {
            id: "pnpm-only".into(),
            kind: Kind::Action,
            level: Level::Shadow,
            from: Provenance { source: "CLAUDE.md".into(), quote: "Use pnpm.".into(), line: Some(2) },
            scope: Scope::default(),
            message: "Use pnpm.".into(),
            fix: None,
            spec: RuleSpec::Action(ActionSpec {
                matcher: ActionMatch { program: vec!["npm".into(), "yarn".into()], ..ActionMatch::default() },
                suggest: BTreeMap::from([("npm".into(), "pnpm {{args}}".into())]),
            }),
            tests: Fixtures::Action {
                matching: vec!["npm install".into()],
                no_match: vec!["pnpm add zod".into()],
            },
            demote_reason: None,
            max_level: None,
            fail_closed: false,
            on_opaque: OpaquePolicy::Allow,
            locked: false,
        };
        let rendered = render_rule_block(&run_rule, Some("pnpm-only"));
        assert!(rendered.starts_with("```rule\nwhen: run\n"), "{rendered}");
        assert!(!rendered.contains("id:"), "should omit id equal to heading_slug:\n{rendered}");
        assert!(!rendered.contains("say:"), "should omit say equal to quote:\n{rendered}");
        let doc = format!("## pnpm-only\nUse pnpm.\n\n{rendered}");
        let compiled = compile_file(&parse_skill_file("CLAUDE.md", &doc));
        assert!(compiled.diagnostics.is_empty(), "{:?}", compiled.diagnostics);
        assert_eq!(compiled.rules.len(), 1);
        assert_eq!(compiled.rules[0].rule.id, "pnpm-only");
        assert_eq!(compiled.rules[0].rule.spec, run_rule.spec);
        assert_eq!(compiled.rules[0].rule.tests, run_rule.tests);

        // 2. `when: write` with `except:` scope -> shorthand.
        let write_rule = Rule {
            id: "no-lockfile-edits".into(),
            kind: Kind::Action,
            level: Level::Enforce,
            from: Provenance { source: "CLAUDE.md".into(), quote: "Never edit lockfiles.".into(), line: Some(2) },
            scope: Scope { paths: vec![], exclude: vec!["**/examples/**".into(), "**/fixtures/**".into()] },
            message: "Do not hand-edit {{file}}.".into(),
            fix: None,
            spec: RuleSpec::Action(ActionSpec {
                matcher: ActionMatch { write: vec!["**/pnpm-lock.yaml".into()], ..ActionMatch::default() },
                suggest: BTreeMap::new(),
            }),
            tests: Fixtures::Action {
                matching: vec!["pnpm-lock.yaml".into()],
                no_match: vec!["package.json".into()],
            },
            demote_reason: None,
            max_level: None,
            fail_closed: false,
            on_opaque: OpaquePolicy::Allow,
            locked: false,
        };
        let rendered = render_rule_block(&write_rule, Some("other-heading"));
        assert!(rendered.contains("id: no-lockfile-edits\n"), "{rendered}");
        assert!(rendered.contains("when: write\n"), "{rendered}");
        assert!(rendered.contains("except: **/examples/**, **/fixtures/**\n"), "{rendered}");
        assert!(rendered.contains("say: Do not hand-edit {{file}}.\n"), "{rendered}");
        let doc = format!("## other-heading\nNever edit lockfiles.\n\n{rendered}");
        let compiled = compile_file(&parse_skill_file("CLAUDE.md", &doc));
        assert!(compiled.diagnostics.is_empty(), "{:?}", compiled.diagnostics);
        assert_eq!(compiled.rules[0].rule.spec, write_rule.spec);
        assert_eq!(compiled.rules[0].rule.scope, write_rule.scope);

        // 3. `when: commit` line rule -> shorthand.
        let commit_rule = Rule {
            id: "no-ts-ignore".into(),
            kind: Kind::Artifact,
            level: Level::Warn,
            from: Provenance { source: "CLAUDE.md".into(), quote: "No @ts-ignore.".into(), line: Some(2) },
            scope: Scope { paths: vec!["**/*.{ts,tsx}".into()], exclude: vec!["**/dist/**".into()] },
            message: "Do not suppress TypeScript errors.".into(),
            fix: None,
            spec: RuleSpec::Artifact(ArtifactCheck::Line(LineCheck { pattern: "@ts-ignore".into() })),
            tests: Fixtures::Snippets {
                invalid: vec!["// @ts-ignore".into()],
                valid: vec!["const x: number = 1;".into()],
            },
            demote_reason: None,
            max_level: None,
            fail_closed: false,
            on_opaque: OpaquePolicy::Allow,
            locked: false,
        };
        let rendered = render_rule_block(&commit_rule, Some("no-ts-ignore"));
        assert!(rendered.contains("when: commit\n"), "{rendered}");
        assert!(rendered.contains("in: **/*.{ts,tsx}\n"), "{rendered}");
        assert!(rendered.contains("except: **/dist/**\n"), "{rendered}");
        let doc = format!("## no-ts-ignore\nNo @ts-ignore.\n\n{rendered}");
        let compiled = compile_file(&parse_skill_file("CLAUDE.md", &doc));
        assert!(compiled.diagnostics.is_empty(), "{:?}", compiled.diagnostics);
        assert_eq!(compiled.rules[0].rule.scope, commit_rule.scope);

        // 4. `when: finish` freshness rule -> shorthand.
        let finish_rule = Rule {
            id: "tests-fresh".into(),
            kind: Kind::Freshness,
            level: Level::Enforce,
            from: Provenance { source: "CLAUDE.md".into(), quote: "Run tests.".into(), line: Some(2) },
            scope: Scope { paths: vec!["src/**".into()], exclude: vec![] },
            message: "Run pnpm test before finishing.".into(),
            fix: None,
            spec: RuleSpec::Freshness(FreshnessSpec {
                changed: vec!["src/**".into()],
                commands: vec!["pnpm test".into()],
                accept_scoped: true,
                capture_exit: true,
                max_blocks: Some(3),
                before: vec!["git commit".into(), "gh pr create".into()],
            }),
            tests: Fixtures::Trace(vec![
                TraceFixture {
                    trace: vec![
                        TraceStep::Edit { path: "src/a.ts".into() },
                        TraceStep::Run { command: "pnpm test".into(), exit: 0 },
                        TraceStep::Stop,
                    ],
                    expect: Expect::Pass,
                },
                TraceFixture {
                    trace: vec![TraceStep::Edit { path: "src/a.ts".into() }, TraceStep::Stop],
                    expect: Expect::Fail,
                },
            ]),
            demote_reason: None,
            max_level: None,
            fail_closed: false,
            on_opaque: OpaquePolicy::Allow,
            locked: false,
        };
        let rendered = render_rule_block(&finish_rule, Some("tests-fresh"));
        assert!(rendered.contains("when: finish\n"), "{rendered}");
        assert!(rendered.contains("scoped: yes\n"), "{rendered}");
        assert!(rendered.contains("capture_exit: yes\nmax_blocks: 3\n"), "{rendered}");
        let doc = format!("## tests-fresh\nRun tests.\n\n{rendered}");
        let compiled = compile_file(&parse_skill_file("CLAUDE.md", &doc));
        assert!(compiled.diagnostics.is_empty(), "{:?}", compiled.diagnostics);
        assert_eq!(compiled.rules[0].rule.spec, finish_rule.spec);
        assert_eq!(compiled.rules[0].rule.tests, finish_rule.tests);

        // 5. Diff check -> YAML `kind:` fallback that still compiles cleanly.
        let diff_rule = Rule {
            id: "migrations-append-only".into(),
            kind: Kind::Artifact,
            level: Level::Enforce,
            from: Provenance { source: "CLAUDE.md".into(), quote: "Never edit existing migrations.".into(), line: Some(2) },
            scope: Scope { paths: vec!["migrations/*.sql".into()], exclude: vec![] },
            message: "Migrations are append-only.".into(),
            fix: None,
            spec: RuleSpec::Artifact(ArtifactCheck::Diff(DiffCheck {
                modified_or_deleted: true,
                added: false,
                existed_at: Some(ExistedAt::Base),
            })),
            tests: Fixtures::Diff(vec![
                DiffFixture {
                    base: vec!["migrations/001.sql".into()],
                    modified: vec!["migrations/001.sql".into()],
                    deleted: vec![],
                    added: vec![],
                    expect: Expect::Fail,
                },
                DiffFixture {
                    base: vec!["migrations/001.sql".into()],
                    modified: vec![],
                    deleted: vec![],
                    added: vec!["migrations/002.sql".into()],
                    expect: Expect::Pass,
                },
            ]),
            demote_reason: None,
            max_level: None,
            fail_closed: false,
            on_opaque: OpaquePolicy::Allow,
            locked: false,
        };
        let rendered = render_rule_block(&diff_rule, Some("migrations-append-only"));
        assert!(rendered.contains("kind: artifact\n"), "{rendered}");
        assert!(!rendered.contains("id:"), "{rendered}");
        let doc = format!("## migrations-append-only\nNever edit existing migrations.\n\n{rendered}");
        let compiled = compile_file(&parse_skill_file("CLAUDE.md", &doc));
        assert!(compiled.diagnostics.is_empty(), "{:?}", compiled.diagnostics);
        assert_eq!(compiled.rules[0].rule.id, "migrations-append-only");
        assert_eq!(compiled.rules[0].rule.spec, diff_rule.spec);
    }

    #[test]
    fn insert_rule_blocks_sections_crlf_lists_and_validation() {
        let md = "# Guide\n\n## Package Manager\n- Always use pnpm.\n- Never run npm.\n\n## Testing\n> Always run pytest.\n";
        let b1 = "```rule\nid: pnpm-only\nwhen: run\nlevel: shadow\ndeny: npm *\n```\n".to_owned();
        let b2 = "```rule\nid: tests-fresh\nwhen: finish\nlevel: shadow\nrequire: pytest\n```\n".to_owned();
        let out = insert_rule_blocks(md, &[(4, b1.clone()), (8, b2.clone())]).unwrap();
        // Both blocks land at column 1 with blank lines separating from list/blockquote and next heading.
        assert!(out.contains("- Never run npm.\n\n```rule\nid: pnpm-only\n"), "{out}");
        assert!(out.contains("```\n\n## Testing\n"), "{out}");
        assert!(out.contains("> Always run pytest.\n\n```rule\nid: tests-fresh\n"), "{out}");
        let compiled = compile_file(&parse_skill_file("CLAUDE.md", &out));
        assert!(compiled.diagnostics.is_empty(), "{:?}", compiled.diagnostics);
        let ids: Vec<&str> = compiled.rules.iter().map(|r| r.rule.id.as_str()).collect();
        assert_eq!(ids, ["pnpm-only", "tests-fresh"]);

        // Preserves CRLF line endings.
        let crlf = "## One\r\nNever use npm.\r\n\r\n## Two\r\nDone.\r\n";
        let out_crlf = insert_rule_blocks(crlf, &[(2, b1.clone())]).unwrap();
        assert!(!out_crlf.replace("\r\n", "").contains('\n'), "mixed line endings in {out_crlf:?}");
        assert_eq!(compile_file(&parse_skill_file("CLAUDE.md", &out_crlf)).rules.len(), 1);

        // Rejects invalid rule blocks (E001) and duplicate ids (E002).
        let bad = "```rule\nwhen: bogus\n```\n".to_owned();
        assert!(insert_rule_blocks(md, &[(4, bad)]).is_err());
        assert!(insert_rule_blocks(md, &[(4, b1.clone()), (8, b1)]).is_err());

        // Rejects inserting into a section ending with an unclosed fence.
        let unclosed = "## Broken\n```bash\necho hi\n";
        assert!(insert_rule_blocks(unclosed, &[(1, b2.clone())]).is_err());

        // And into an HTML comment that nothing closes, where the block is
        // no rule. A closed one, and one in an earlier section, are no matter.
        let open = "# Guide\n\n- Always use pnpm.\n\n<!--\nnotes to self\n";
        let refused = insert_rule_blocks(open, &[(3, b2.clone())]).unwrap_err();
        assert!(refused.message.contains("HTML comment"), "{refused}");
        let with_rule = format!("## One\n\n{b2}\n## Two\nUse pnpm.\n<!-- open\n");
        let b1 = "```rule\nid: pnpm-only\nwhen: run\nlevel: shadow\ndeny: npm *\n```\n".to_owned();
        assert!(insert_rule_blocks(&with_rule, &[(10, b1.clone())]).is_err());
        assert!(insert_rule_blocks(&with_rule, &[(1, b1)]).is_ok());
        assert!(insert_rule_blocks(&format!("{open}-->\n"), &[(3, b2)]).is_ok());
    }
}

#[cfg(test)]
#[path = "skill_tests.rs"]
mod format_tests;
