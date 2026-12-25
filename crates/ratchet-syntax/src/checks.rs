//! `checks.yaml`: strict parsing and validation into the core `Plan`, the
//! deterministic writer, and level edits.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use ratchet_core::glob::FastGlob;
use ratchet_core::types::{
    ActionMatch, ActionSpec, ArtifactCheck, CommandCheck, DiffCheck, DiffFixture, ExistedAt, Expect, Fixtures,
    FreshnessSpec, Kind, Level, LineCheck, OpaquePolicy, Plan, Provenance, Rule, RuleSpec, Scope, TraceFixture,
    TraceStep, MAX_BLOCKS_RANGE, MAX_CHECKS_BYTES, SCHEMA_VERSION,
};
use regex::Regex;
use serde_yaml_ng::Value;

/// Longest rule id (messages reserve this much room for it).
pub const MAX_ID_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// The rule is skipped or something is worth a note; the plan is usable.
    Warning,
    /// The file is rejected.
    Error,
}

/// One problem found in `checks.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}{message}", .rule_id.as_ref().map(|id| format!("{id}: ")).unwrap_or_default())]
pub struct Diagnostic {
    pub severity: Severity,
    pub rule_id: Option<String>,
    pub message: String,
}

impl Diagnostic {
    pub(crate) fn error(rule_id: Option<&str>, message: impl Into<String>) -> Diagnostic {
        Diagnostic { severity: Severity::Error, rule_id: rule_id.map(str::to_owned), message: message.into() }
    }

    pub fn warning(rule_id: Option<&str>, message: impl Into<String>) -> Diagnostic {
        Diagnostic { severity: Severity::Warning, rule_id: rule_id.map(str::to_owned), message: message.into() }
    }
}

/// A parsed file plus non-fatal diagnostics (unsupported check types, a
/// schema version newer than the binary, ...).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Parsed {
    pub plan: Plan,
    pub warnings: Vec<Diagnostic>,
}

/// Lowercase hex SHA-256 of the file bytes (`Plan::source_hash`).
pub fn hash_checks(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// ---------------------------------------------------------------------------
// Strict subset: anchors, aliases and tags
// ---------------------------------------------------------------------------

/// The deepest nesting of flow collections (`[[..]]`, `{a: {..}}`) the text
/// may have. The YAML parser refuses a document nested deeper than this in
/// total, but only after its scanner has read all of it, and the scanner's
/// time grows with the square of the flow depth: 30,000 `[` take seconds.
/// Refusing here first costs no document that parses.
pub(crate) const MAX_FLOW_DEPTH: usize = 128;

const TOO_DEEP: &str = "flow collections nested more than 128 deep";

/// Finds the first anchor (`&a`), alias (`*a`) or tag (`!t`) in the text, or
/// the first flow collection nested deeper than `MAX_FLOW_DEPTH`:
/// `(1-based line, what)`. A line scanner, not a YAML parser: it tracks
/// quotes, comments, flow collections, block scalars and plain scalars that
/// go on over several lines, which is enough because those indicators
/// cannot start a plain scalar.
pub(crate) fn forbidden_syntax(text: &str) -> Option<(usize, &'static str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut flow_depth = 0usize;
    // The line before ended inside a plain scalar.
    let mut in_plain = false;
    // The column of the innermost `- ` or key: its value is indented deeper.
    let mut parent: Option<usize> = None;
    // Lines indented deeper than this belong to a block scalar.
    let mut block_scalar: Option<usize> = None;

    for (number, line) in text.lines().enumerate() {
        let indent = line.len() - line.trim_start_matches(' ').len();
        if line.trim().is_empty() {
            continue;
        }
        if let Some(column) = block_scalar {
            if indent > column {
                continue;
            }
            block_scalar = None;
        }
        in_plain &= flow_depth > 0 || parent.is_some_and(|column| indent > column);
        let chars: Vec<char> = line.chars().collect();
        let mut i = indent;
        let mut token_start = !in_single && !in_double && !in_plain;
        // Where the first token after the `- ` of this line starts.
        let mut key_col: Option<usize> = None;
        while i < chars.len() {
            let c = chars[i];
            let next = chars.get(i + 1).copied();
            let next_is_space = next.is_none_or(|n| n == ' ' || n == '\t');
            if in_double {
                match c {
                    '\\' => i += 1,
                    '"' => in_double = false,
                    _ => {}
                }
            } else if in_single {
                match c {
                    // An apostrophe is written twice.
                    '\'' if next == Some('\'') => i += 1,
                    '\'' => in_single = false,
                    _ => {}
                }
            } else if c == '#' && (i == 0 || matches!(chars[i - 1], ' ' | '\t')) {
                in_plain = false;
                break;
            } else if c == ' ' || c == '\t' {
                // Spaces keep the current token state.
            } else if token_start && flow_depth == 0 && matches!(c, '-' | '?' | ':') && next_is_space {
                parent = Some(i);
            } else if token_start {
                key_col.get_or_insert(i);
                match c {
                    '&' | '*' | '!' if !next_is_space => {
                        let what = match c {
                            '&' => "anchors",
                            '*' => "aliases",
                            _ => "tags",
                        };
                        return Some((number + 1, what));
                    }
                    '[' | '{' => {
                        flow_depth += 1;
                        if flow_depth > MAX_FLOW_DEPTH {
                            return Some((number + 1, TOO_DEEP));
                        }
                    }
                    ']' | '}' => flow_depth = flow_depth.saturating_sub(1),
                    ',' if flow_depth > 0 => {}
                    '"' => {
                        in_double = true;
                        token_start = false;
                    }
                    '\'' => {
                        in_single = true;
                        token_start = false;
                    }
                    '|' | '>' if flow_depth == 0 => {
                        let rest: String = chars[i + 1..].iter().collect();
                        let rest = rest.split(" #").next().unwrap_or("").trim();
                        if rest.chars().all(|r| matches!(r, '+' | '-' | '0'..='9')) {
                            block_scalar = Some(parent.unwrap_or(0));
                            break;
                        }
                        token_start = false;
                    }
                    _ => {
                        token_start = false;
                        in_plain = true;
                    }
                }
            } else {
                match c {
                    ':' if next_is_space => {
                        token_start = true;
                        in_plain = false;
                        if flow_depth == 0 {
                            parent = key_col.or(Some(indent));
                        }
                    }
                    ',' | '[' | '{' if flow_depth > 0 => {
                        if c != ',' {
                            flow_depth += 1;
                            if flow_depth > MAX_FLOW_DEPTH {
                                return Some((number + 1, TOO_DEEP));
                            }
                        }
                        token_start = true;
                        in_plain = false;
                    }
                    ']' | '}' if flow_depth > 0 => {
                        flow_depth -= 1;
                        in_plain = false;
                    }
                    '"' if flow_depth > 0 && !in_plain && matches!(chars[i - 1], ' ' | ',' | '[' | '{' | ':') => in_double = true,
                    _ => {}
                }
            }
            i += 1;
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Errors and warnings of one rule (or of the document).
#[derive(Default)]
struct Problems {
    errors: Vec<String>,
    warnings: Vec<String>,
}

impl Problems {
    fn error(&mut self, message: impl Into<String>) {
        self.errors.push(message.into());
    }
}

type Fields<'a> = BTreeMap<&'a str, &'a Value>;

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Sequence(_) => "a list",
        Value::Mapping(_) => "a mapping",
        Value::Tagged(_) => "a tagged value",
    }
}

/// Reads a mapping whose keys must all be in `allowed`.
fn fields<'a>(v: &'a Value, at: &str, allowed: &[&str], p: &mut Problems) -> Option<Fields<'a>> {
    let Value::Mapping(map) = v else {
        p.error(format!("`{at}` must be a mapping, found {}", type_name(v)));
        return None;
    };
    let mut out = Fields::new();
    for (key, value) in map {
        match key {
            Value::String(k) if allowed.contains(&k.as_str()) => {
                out.insert(k.as_str(), value);
            }
            Value::String(k) => {
                p.error(format!("unknown key `{k}` in `{at}` (allowed: {})", allowed.join(", ")));
            }
            other => p.error(format!("keys of `{at}` must be strings, found {}", type_name(other))),
        }
    }
    Some(out)
}

fn string(v: &Value, at: &str, p: &mut Problems) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        other => {
            p.error(format!("`{at}` must be a string, found {} (quote it)", type_name(other)));
            None
        }
    }
}

fn non_empty_string(v: &Value, at: &str, p: &mut Problems) -> Option<String> {
    let s = string(v, at, p)?;
    if s.trim().is_empty() {
        p.error(format!("`{at}` must not be empty"));
        return None;
    }
    Some(s)
}

fn boolean(v: &Value, at: &str, p: &mut Problems) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        other => {
            p.error(format!("`{at}` must be `true` or `false`, found {}", type_name(other)));
            None
        }
    }
}

fn string_list(v: Option<&&Value>, at: &str, p: &mut Problems) -> Vec<String> {
    let Some(v) = v else { return Vec::new() };
    let Value::Sequence(items) = v else {
        p.error(format!("`{at}` must be a list of strings, found {}", type_name(v)));
        return Vec::new();
    };
    items.iter().filter_map(|item| string(item, &format!("{at}[]"), p)).collect()
}

/// A list of strings where no entry may be empty.
fn word_list(v: Option<&&Value>, at: &str, p: &mut Problems) -> Vec<String> {
    let list = string_list(v, at, p);
    if list.iter().any(|s| s.trim().is_empty()) {
        p.error(format!("`{at}` must not contain an empty string"));
    }
    list
}

fn glob_list(v: Option<&&Value>, at: &str, p: &mut Problems) -> Vec<String> {
    let list = word_list(v, at, p);
    for glob in &list {
        if let Err(e) = FastGlob::validate(glob) {
            p.error(format!("`{at}`: glob `{glob}` is not valid: {}", one_line(&e.to_string())));
        }
    }
    list
}

pub(crate) fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Why `pattern` is not a usable regex, in one line; `None` when it compiles.
pub(crate) fn regex_problem(pattern: &str) -> Option<String> {
    match Regex::new(pattern) {
        Ok(_) => None,
        Err(regex::Error::Syntax(s)) => Some(one_line(s.lines().last().unwrap_or("syntax error"))),
        Err(other) => Some(one_line(&other.to_string())),
    }
}

/// Why `glob` is not a usable glob, in one line; `None` when it compiles.
pub(crate) fn glob_problem(glob: &str) -> Option<String> {
    FastGlob::validate(glob).err().map(|e| one_line(&e.to_string()))
}

fn check_regex(pattern: &str, at: &str, p: &mut Problems) {
    if let Some(detail) = regex_problem(pattern) {
        p.error(format!("`{at}` does not compile: {detail}"));
    }
}

/// `regex_problem` for the pattern of an action rule, which the hook
/// compiles within `ratchet_core::pattern::SIZE_LIMIT`: the function that
/// compiles it there decides here.
pub(crate) fn action_pattern_problem(pattern: &str) -> Option<String> {
    ratchet_core::pattern::problem(pattern)
}

fn check_action_pattern(pattern: &str, at: &str, p: &mut Problems) {
    if let Some(detail) = action_pattern_problem(pattern) {
        p.error(format!("`{at}` does not compile: {detail}"));
    }
}

/// Why `flag` cannot be an `unless` item: it is compared as a whole word.
pub(crate) fn unless_problem(flag: &str) -> Option<String> {
    if !flag.starts_with('-') || flag.trim_matches('-').is_empty() {
        return Some(format!("`{}` must be a flag and start with `-`", one_line(flag)));
    }
    flag.contains(|c: char| c.is_whitespace() || "*?[]{}=".contains(c))
        .then(|| format!("`{}` must be one flag, without a value or `*`", one_line(flag)))
}

/// Why `item` cannot be a `before` item: `PROGRAM [WORD]... [FLAG]...`.
pub(crate) fn before_problem(item: &str) -> Option<String> {
    let mut words: Vec<&str> = item.split_whitespace().collect();
    if words.len() > 1 && words.last() == Some(&"*") {
        words.pop();
    }
    let program = words.first()?;
    let glob = |word: &str| word.contains(['*', '?', '[', ']', '{', '}']);
    if program.contains('/') || program.starts_with('-') || glob(program) {
        return Some(format!("`{}` is not a bare program name", one_line(program)));
    }
    words[1..]
        .iter()
        .find(|word| glob(word))
        .map(|word| format!("`{word}` in `{}`: only a final `*` is allowed", one_line(item)))
}

pub(crate) fn valid_id(id: &str) -> bool {
    let mut chars = id.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && id.len() <= MAX_ID_BYTES
}

fn parse_expect(v: Option<&&Value>, at: &str, p: &mut Problems) -> Option<Expect> {
    let Some(v) = v else {
        p.error(format!("`{at}` needs `expect: pass` or `expect: fail`"));
        return None;
    };
    match string(v, &format!("{at}.expect"), p)?.as_str() {
        "pass" => Some(Expect::Pass),
        "fail" => Some(Expect::Fail),
        other => {
            p.error(format!("`{at}.expect` must be `pass` or `fail`, found `{other}`"));
            None
        }
    }
}

fn parse_scope(f: &Fields<'_>, scope: &mut Scope, p: &mut Problems) {
    if let Some(raw) = f.get("scope") {
        if let Some(s) = fields(raw, "scope", &["paths", "exclude"], p) {
            scope.paths = glob_list(s.get("paths"), "scope.paths", p);
            scope.exclude = glob_list(s.get("exclude"), "scope.exclude", p);
        }
    }
}

fn parse_action(f: &Fields<'_>, scope: &mut Scope, p: &mut Problems) -> Option<RuleSpec> {
    let Some(raw) = f.get("match") else {
        p.error("an action check needs `match`");
        return None;
    };
    let m = fields(
        raw,
        "match",
        &["program", "subcommand", "flags", "pattern", "write", "read", "tool", "content_pattern", "unless", "on_branch"],
        p,
    )?;
    let matcher = ActionMatch {
        program: word_list(m.get("program"), "match.program", p),
        subcommand: word_list(m.get("subcommand"), "match.subcommand", p),
        flags: word_list(m.get("flags"), "match.flags", p),
        pattern: m.get("pattern").and_then(|v| non_empty_string(v, "match.pattern", p)),
        write: glob_list(m.get("write"), "match.write", p),
        read: glob_list(m.get("read"), "match.read", p),
        tool: glob_list(m.get("tool"), "match.tool", p),
        content_pattern: m.get("content_pattern").and_then(|v| non_empty_string(v, "match.content_pattern", p)),
        unless: word_list(m.get("unless"), "match.unless", p),
        on_branch: glob_list(m.get("on_branch"), "match.on_branch", p),
    };
    for flag in &matcher.unless {
        if let Some(why) = unless_problem(flag) {
            p.error(format!("`match.unless`: {why}"));
        }
    }
    if let Some(pattern) = &matcher.pattern {
        check_action_pattern(pattern, "match.pattern", p);
    }
    if let Some(pattern) = &matcher.content_pattern {
        check_action_pattern(pattern, "match.content_pattern", p);
    }
    if let Some(flag) = matcher.flags.iter().find(|flag| !flag.starts_with('-')) {
        p.error(format!("`match.flags`: `{flag}` must start with `-`"));
    }
    let cmd_only = !matcher.program.is_empty() || !matcher.subcommand.is_empty() || !matcher.flags.is_empty();
    let command_part = cmd_only || matcher.pattern.is_some();
    let is_write = matcher.is_path_write();
    let is_read = matcher.is_path_read();
    let is_tool = matcher.is_tool_match();
    if matcher.content_pattern.is_some() && !is_write {
        p.error("`match.content_pattern` applies to path-write rules (`match.write`) only");
    }
    if (is_write || is_read || is_tool) && !(matcher.unless.is_empty() && matcher.on_branch.is_empty()) {
        p.error("`match.unless` and `match.on_branch` apply to command rules only");
    }
    if is_write && (command_part || is_read || is_tool) {
        p.error("`match.write` cannot be combined with `program`, `subcommand`, `flags`, `pattern`, `read` or `tool`");
    } else if is_read && (command_part || is_tool) {
        p.error("`match.read` cannot be combined with `program`, `subcommand`, `flags`, `pattern`, `write` or `tool`");
    } else if is_tool && cmd_only {
        p.error("`match.tool` cannot be combined with `program`, `subcommand`, `flags`, `write` or `read`");
    } else if !is_write && !is_read && !is_tool && !command_part {
        p.error("`match` needs at least one of `program`, `subcommand`, `flags`, `pattern`, `write`, `read` or `tool`");
    }
    if f.get("scope").is_some() {
        if !is_write && !is_read {
            p.error("`scope` applies to path-write action rules (`match.write`) or path-read rules (`match.read`) only");
        } else {
            parse_scope(f, scope, p);
        }
    }

    let mut suggest = BTreeMap::new();
    if let Some(raw) = f.get("suggest") {
        match raw {
            Value::Mapping(map) => {
                for (key, value) in map {
                    let key = non_empty_string(key, "suggest key", p);
                    let value = non_empty_string(value, "suggest value", p);
                    if let (Some(k), Some(v)) = (key, value) {
                        suggest.insert(k, v);
                    }
                }
            }
            other => p.error(format!("`suggest` must be a mapping, found {}", type_name(other))),
        }
        if is_write || is_read || is_tool {
            p.error("`suggest` applies to command rules only; use `fix` instead");
        }
    }
    Some(RuleSpec::Action(ActionSpec { matcher, suggest }))
}

fn parse_artifact(f: &Fields<'_>, scope: &mut Scope, p: &mut Problems) -> Option<RuleSpec> {
    parse_scope(f, scope, p);
    let Some(raw) = f.get("check") else {
        p.error("an artifact check needs `check`");
        return None;
    };
    let c = fields(raw, "check", &["line", "diff", "ast", "command"], p)?;
    if c.len() != 1 {
        p.error("`check` needs exactly one of `line`, `diff`, `ast`, `command`");
        return None;
    }
    let (check_type, body) = c.iter().next()?;
    let check = match *check_type {
        "line" => {
            let l = fields(body, "check.line", &["pattern"], p)?;
            let Some(raw) = l.get("pattern") else {
                p.error("`check.line` needs `pattern`");
                return None;
            };
            let pattern = non_empty_string(raw, "check.line.pattern", p)?;
            check_regex(&pattern, "check.line.pattern", p);
            ArtifactCheck::Line(LineCheck { pattern })
        }
        "diff" => {
            let d = fields(body, "check.diff", &["modified_or_deleted", "added", "existed_at"], p)?;
            let flag = |key: &str, p: &mut Problems| {
                d.get(key).and_then(|v| boolean(v, &format!("check.diff.{key}"), p)).unwrap_or(false)
            };
            let modified_or_deleted = flag("modified_or_deleted", p);
            let added = flag("added", p);
            let existed_at = match d.get("existed_at") {
                None => None,
                Some(v) => match string(v, "check.diff.existed_at", p).as_deref() {
                    Some("base") => Some(ExistedAt::Base),
                    Some(other) => {
                        p.error(format!("`check.diff.existed_at` must be `base`, found `{other}`"));
                        None
                    }
                    None => None,
                },
            };
            if !modified_or_deleted && !added {
                p.error("`check.diff` needs `modified_or_deleted: true` or `added: true`");
            }
            ArtifactCheck::Diff(DiffCheck { modified_or_deleted, added, existed_at })
        }
        "command" => match body {
            Value::String(_) => {
                let command = non_empty_string(body, "check.command", p)?;
                ArtifactCheck::Command(CommandCheck { command, timeout_secs: None })
            }
            Value::Mapping(_) => {
                let c = fields(body, "check.command", &["command", "run", "timeout_secs", "tool", "args", "parse"], p)?;
                let timeout_secs = match c.get("timeout_secs") {
                    None => None,
                    Some(Value::Number(n)) if n.as_u64().is_some_and(|v| v >= 1 && v <= u64::from(u32::MAX)) => {
                        n.as_u64().map(|v| v as u32)
                    }
                    Some(_) => {
                        p.error("`check.command.timeout_secs` must be a positive integer");
                        None
                    }
                };
                if let Some(parse_v) = c.get("parse") {
                    let _ = non_empty_string(parse_v, "check.command.parse", p);
                }
                if c.contains_key("command") && c.contains_key("run") {
                    p.error("`check.command` cannot specify both `command` and `run`");
                }
                let command = if let Some(v) = c.get("command") {
                    non_empty_string(v, "check.command.command", p)?
                } else if let Some(v) = c.get("run") {
                    non_empty_string(v, "check.command.run", p)?
                } else if let Some(v) = c.get("tool") {
                    let tool = non_empty_string(v, "check.command.tool", p)?;
                    let args = word_list(c.get("args"), "check.command.args", p);
                    if args.is_empty() {
                        tool
                    } else {
                        format!("{tool} {}", args.join(" "))
                    }
                } else {
                    p.error("`check.command` needs `command` or `run`");
                    return None;
                };
                ArtifactCheck::Command(CommandCheck { command, timeout_secs })
            }
            other => {
                p.error(format!("`check.command` must be a string or mapping, found {}", type_name(other)));
                return None;
            }
        },
        other => {
            // TODO(slice): AST rules.
            p.warnings.push(format!(
                "check type `{other}` is not supported by this build; the rule is listed and skipped"
            ));
            ArtifactCheck::Unsupported { check_type: other.to_owned() }
        }
    };
    Some(RuleSpec::Artifact(check))
}

fn parse_freshness(f: &Fields<'_>, scope: &mut Scope, p: &mut Problems) -> Option<RuleSpec> {
    let mut spec = FreshnessSpec::default();
    match f.get("when") {
        Some(raw) => {
            if let Some(w) = fields(raw, "when", &["changed"], p) {
                spec.changed = glob_list(w.get("changed"), "when.changed", p);
                if spec.changed.is_empty() {
                    p.error("`when.changed` needs at least one glob");
                }
            }
        }
        None => p.error("a freshness check needs `when: { changed: [...] }`"),
    }
    match f.get("require") {
        Some(raw) => {
            if let Some(r) = fields(raw, "require", &["commands", "accept_scoped", "capture_exit", "max_blocks", "before"], p) {
                spec.commands = word_list(r.get("commands"), "require.commands", p);
                if spec.commands.is_empty() {
                    p.error("`require.commands` needs at least one test command, e.g. \"pnpm test\"");
                }
                spec.before = word_list(r.get("before"), "require.before", p);
                for item in &spec.before {
                    if let Some(why) = before_problem(item) {
                        p.error(format!("`require.before`: {why}"));
                    }
                }
                spec.accept_scoped =
                    r.get("accept_scoped").and_then(|v| boolean(v, "require.accept_scoped", p)).unwrap_or(false);
                spec.capture_exit =
                    r.get("capture_exit").and_then(|v| boolean(v, "require.capture_exit", p)).unwrap_or(false);
                spec.max_blocks = match r.get("max_blocks") {
                    None => None,
                    Some(Value::Number(n))
                        if n.as_u64().is_some_and(|v| v <= u64::from(u8::MAX) && MAX_BLOCKS_RANGE.contains(&(v as u8))) =>
                    {
                        n.as_u64().map(|v| v as u8)
                    }
                    Some(_) => {
                        p.error(format!(
                            "`require.max_blocks` must be a whole number from {} to {}",
                            MAX_BLOCKS_RANGE.start(),
                            MAX_BLOCKS_RANGE.end()
                        ));
                        None
                    }
                };
            }
        }
        None => p.error("a freshness check needs `require: { commands: [...] }`"),
    }
    scope.paths = spec.changed.clone();
    Some(RuleSpec::Freshness(spec))
}

fn parse_diff_fixtures(items: &[Value], p: &mut Problems) -> Fixtures {
    let mut out = Vec::new();
    for (n, item) in items.iter().enumerate() {
        let at = format!("tests[{n}]");
        let Some(t) = fields(item, &at, &["base", "modified", "deleted", "added", "expect"], p) else { continue };
        let expect = parse_expect(t.get("expect"), &at, p);
        let fixture = DiffFixture {
            base: string_list(t.get("base"), &format!("{at}.base"), p),
            modified: string_list(t.get("modified"), &format!("{at}.modified"), p),
            deleted: string_list(t.get("deleted"), &format!("{at}.deleted"), p),
            added: string_list(t.get("added"), &format!("{at}.added"), p),
            expect: expect.unwrap_or(Expect::Pass),
        };
        if fixture.modified.is_empty() && fixture.deleted.is_empty() && fixture.added.is_empty() {
            p.error(format!("`{at}` needs at least one of `modified`, `deleted`, `added`"));
        }
        out.push(fixture);
    }
    Fixtures::Diff(out)
}

fn parse_trace_step(item: &Value, at: &str, p: &mut Problems) -> Option<TraceStep> {
    let s = fields(item, at, &["edit", "run", "exit", "stop"], p)?;
    let present = ["edit", "run", "stop"].iter().filter(|k| s.contains_key(*k)).count();
    if present != 1 {
        p.error(format!("`{at}` must be one of `{{ edit: path }}`, `{{ run: cmd, exit: 0 }}`, `{{ stop: {{}} }}`"));
        return None;
    }
    if s.contains_key("exit") && !s.contains_key("run") {
        p.error(format!("`{at}.exit` only goes with `run`"));
    }
    if let Some(v) = s.get("edit") {
        return Some(TraceStep::Edit { path: non_empty_string(v, &format!("{at}.edit"), p)? });
    }
    if let Some(v) = s.get("run") {
        let command = non_empty_string(v, &format!("{at}.run"), p)?;
        let exit = match s.get("exit") {
            None => 0,
            Some(Value::Number(n)) if n.as_i64().is_some_and(|x| (0..=255).contains(&x)) => {
                n.as_i64().unwrap_or(0) as i32
            }
            Some(_) => {
                p.error(format!("`{at}.exit` must be an integer from 0 to 255"));
                0
            }
        };
        return Some(TraceStep::Run { command, exit });
    }
    match s.get("stop") {
        Some(Value::Null) => Some(TraceStep::Stop),
        Some(Value::Mapping(m)) if m.is_empty() => Some(TraceStep::Stop),
        _ => {
            p.error(format!("`{at}.stop` must be `{{}}`"));
            None
        }
    }
}

fn parse_trace_fixtures(items: &[Value], p: &mut Problems) -> Fixtures {
    let mut out = Vec::new();
    for (n, item) in items.iter().enumerate() {
        let at = format!("tests[{n}]");
        let Some(t) = fields(item, &at, &["trace", "expect"], p) else { continue };
        let expect = parse_expect(t.get("expect"), &at, p);
        let trace = match t.get("trace") {
            Some(Value::Sequence(steps)) => steps
                .iter()
                .enumerate()
                .filter_map(|(k, step)| parse_trace_step(step, &format!("{at}.trace[{k}]"), p))
                .collect(),
            _ => {
                p.error(format!("`{at}` needs `trace: [...]`"));
                Vec::new()
            }
        };
        out.push(TraceFixture { trace, expect: expect.unwrap_or(Expect::Pass) });
    }
    Fixtures::Trace(out)
}

fn parse_tests(raw: &Value, spec: &RuleSpec, p: &mut Problems) -> Fixtures {
    match (spec, raw) {
        (_, Value::Null) => Fixtures::None,
        (RuleSpec::Action(_), Value::Mapping(_)) => match fields(raw, "tests", &["match", "no_match"], p) {
            Some(t) => Fixtures::Action {
                matching: string_list(t.get("match"), "tests.match", p),
                no_match: string_list(t.get("no_match"), "tests.no_match", p),
            },
            None => Fixtures::None,
        },
        (RuleSpec::Action(_), _) => {
            p.error("`tests` of an action check must be `{ match: [...], no_match: [...] }`");
            Fixtures::None
        }
        (RuleSpec::Artifact(ArtifactCheck::Diff(_)), Value::Sequence(items)) => parse_diff_fixtures(items, p),
        (RuleSpec::Artifact(ArtifactCheck::Diff(_)), _) => {
            p.error("`tests` of a diff check must be a list of `{ modified|deleted|added: [...], expect: pass|fail }`");
            Fixtures::None
        }
        (RuleSpec::Artifact(ArtifactCheck::Unsupported { .. }), Value::Sequence(items)) => {
            parse_diff_fixtures(items, p)
        }
        (RuleSpec::Artifact(_), Value::Mapping(_)) => match fields(raw, "tests", &["invalid", "valid"], p) {
            Some(t) => Fixtures::Snippets {
                invalid: string_list(t.get("invalid"), "tests.invalid", p),
                valid: string_list(t.get("valid"), "tests.valid", p),
            },
            None => Fixtures::None,
        },
        (RuleSpec::Artifact(_), _) => {
            p.error("`tests` of a line check must be `{ invalid: [...], valid: [...] }`");
            Fixtures::None
        }
        (RuleSpec::Freshness(_), Value::Sequence(items)) => parse_trace_fixtures(items, p),
        (RuleSpec::Freshness(_), _) => {
            p.error("`tests` of a freshness check must be a list of `{ trace: [...], expect: pass|fail }`");
            Fixtures::None
        }
    }
}

const COMMON_KEYS: [&str; 12] = [
    "id",
    "kind",
    "from",
    "level",
    "max_level",
    "message",
    "fix",
    "reason",
    "tests",
    "on_opaque",
    "fail_closed",
    "locked",
];

/// A condition added here, or in what it calls, belongs in `surely_accepted`
/// too.
fn parse_rule(item: &Value, p: &mut Problems) -> Option<Rule> {
    let Value::Mapping(raw) = item else {
        p.error(format!("each check must be a mapping, found {}", type_name(item)));
        return None;
    };
    let kind = match raw.get("kind") {
        None => {
            p.error("missing `kind` (action, artifact or freshness)");
            None
        }
        Some(Value::String(s)) => {
            let kind = Kind::parse(s);
            if kind.is_none() {
                p.error(format!("unknown kind `{s}` (expected action, artifact or freshness)"));
            }
            kind
        }
        Some(other) => {
            p.error(format!("`kind` must be action, artifact or freshness, found {}", type_name(other)));
            None
        }
    };
    let mut allowed: Vec<&str> = COMMON_KEYS.to_vec();
    match kind {
        Some(Kind::Action) => allowed.extend(["match", "suggest", "scope"]),
        Some(Kind::Artifact) => allowed.extend(["scope", "check", "ci"]),
        Some(Kind::Freshness) => allowed.extend(["when", "require"]),
        // Kind unknown: accept every kind's keys so only the kind is reported.
        None => allowed.extend(["match", "suggest", "scope", "check", "ci", "when", "require"]),
    }
    let f = fields(item, "check", &allowed, p)?;

    let id = match f.get("id") {
        None => {
            p.error("missing `id`");
            None
        }
        Some(v) => string(v, "id", p).filter(|id| {
            let ok = valid_id(id);
            if !ok {
                p.error(format!(
                    "id `{id}` is not valid: use lowercase letters, digits and `-`, at most {MAX_ID_BYTES} characters"
                ));
            }
            ok
        }),
    };
    let level = match f.get("level") {
        None => {
            p.error("missing `level` (shadow, warn, ask or enforce)");
            None
        }
        Some(v) => string(v, "level", p).and_then(|s| {
            let level = Level::parse(&s);
            if level.is_none() {
                p.error(format!("unknown level `{s}` (expected shadow, warn, ask or enforce)"));
            }
            level
        }),
    };
    let from = match f.get("from") {
        None => {
            p.error("missing `from: { source, quote }`");
            None
        }
        Some(v) => fields(v, "from", &["source", "quote"], p).and_then(|fr| {
            let source = match fr.get("source") {
                Some(v) => non_empty_string(v, "from.source", p),
                None => {
                    p.error("missing `from.source` (the guidance file the rule came from)");
                    None
                }
            };
            let quote = match fr.get("quote") {
                Some(v) => non_empty_string(v, "from.quote", p),
                None => {
                    p.error("missing `from.quote` (a verbatim sentence of the source)");
                    None
                }
            };
            if let Some(src) = &source {
                if src.starts_with('/') || src.split('/').any(|part| part == "..") {
                    p.error(format!("`from.source` must be a path inside the repo, found `{src}`"));
                }
            }
            Some(Provenance { source: source?, quote: quote?, line: None })
        }),
    };
    let max_level = f.get("max_level").and_then(|v| string(v, "max_level", p)).and_then(|s| {
        let cap = Level::parse(&s);
        if cap.is_none() {
            p.error(format!("unknown max_level `{s}` (expected shadow, warn, ask or enforce)"));
        }
        cap
    });
    if let (Some(level), Some(cap)) = (level, max_level) {
        if level > cap {
            p.error(format!(
                "level `{}` is above `max_level: {}` (the source sentence is hedged; make the sentence firm and remove `max_level` to go higher)",
                level.as_str(),
                cap.as_str()
            ));
        }
    }
    let fix = f.get("fix").and_then(|v| non_empty_string(v, "fix", p));
    let demote_reason = f.get("reason").and_then(|v| non_empty_string(v, "reason", p));
    let on_opaque = f
        .get("on_opaque")
        .and_then(|v| string(v, "on_opaque", p))
        .and_then(|s| {
            let pol = OpaquePolicy::parse(&s);
            if pol.is_none() {
                p.error(format!("unknown on_opaque `{s}` (expected allow, ask or deny)"));
            }
            pol
        })
        .unwrap_or(OpaquePolicy::Allow);
    let fail_closed = f
        .get("fail_closed")
        .and_then(|v| boolean(v, "fail_closed", p))
        .unwrap_or(false);
    let locked = f
        .get("locked")
        .and_then(|v| boolean(v, "locked", p))
        .unwrap_or(false);

    let mut scope = Scope::default();
    let spec = match kind? {
        Kind::Action => parse_action(&f, &mut scope, p),
        Kind::Artifact => parse_artifact(&f, &mut scope, p),
        Kind::Freshness => parse_freshness(&f, &mut scope, p),
    };
    let supported = !matches!(&spec, Some(RuleSpec::Artifact(ArtifactCheck::Unsupported { .. })));
    let is_command_check = matches!(&spec, Some(RuleSpec::Artifact(ArtifactCheck::Command(_))));

    let message = match f.get("message") {
        Some(v) => non_empty_string(v, "message", p),
        None if supported && !is_command_check => {
            p.error("missing `message`");
            None
        }
        None => Some(String::new()),
    };
    let tests = match (&spec, f.get("tests")) {
        (Some(spec), Some(raw)) => parse_tests(raw, spec, p),
        _ => Fixtures::None,
    };
    if let (Some(level), Some(_)) = (level, &spec) {
        if supported && !is_command_check && level > Level::Shadow && !tests.has_both_polarities() {
            p.error(format!(
                "level `{}` needs at least one passing and one failing fixture in `tests`",
                level.as_str()
            ));
        }
    }

    Some(Rule {
        id: id?,
        kind: kind?,
        level: level?,
        from: from?,
        scope,
        message: message?,
        fix,
        spec: spec?,
        tests,
        demote_reason,
        max_level,
        fail_closed,
        on_opaque,
        locked,
    })
}

/// One problem of a rule given as YAML text (`parse_rule_text`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTextError {
    /// 1-based line inside the text, when the problem has one.
    pub line: Option<u32>,
    pub message: String,
}

/// A rule parsed from YAML text (`parse_rule_text`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRule {
    pub rule: Rule,
    /// False when the text had no `from:`; `rule.from` is then a
    /// placeholder the caller must replace.
    pub from_given: bool,
    pub warnings: Vec<String>,
}

/// Source and quote of the `from` filled in by `parse_rule_text` when the
/// text has none. The caller replaces it.
const PLACEHOLDER_FROM: &str = "-";

/// Parses ONE rule: `text` is the YAML mapping of one `checks:` list item
/// (the body of a `kind:` rule block). Same strictness and validation as a
/// rule of `checks.yaml`. `id` may be left out when `default_id` is given;
/// `from` may be left out (see `ParsedRule::from_given`).
pub fn parse_rule_text(text: &str, default_id: Option<&str>) -> Result<ParsedRule, Vec<RuleTextError>> {
    let fatal = |line: Option<u32>, message: String| Err(vec![RuleTextError { line, message }]);
    if text.len() > MAX_CHECKS_BYTES {
        return fatal(None, format!("the rule is {} bytes; the limit is {MAX_CHECKS_BYTES}", text.len()));
    }
    if let Some((line, what)) = forbidden_syntax(text) {
        return fatal(u32::try_from(line).ok(), format!("YAML {what} are not allowed in a rule"));
    }
    let mut doc: Value = match serde_yaml_ng::from_str(text) {
        Ok(doc) => doc,
        Err(e) => {
            let line = e.location().and_then(|l| u32::try_from(l.line()).ok());
            return fatal(line, format!("invalid YAML: {}", one_line(&e.to_string())));
        }
    };
    let Value::Mapping(map) = &mut doc else {
        return fatal(None, format!("a `kind:` rule must be a YAML mapping, found {}", type_name(&doc)));
    };
    if !map.contains_key("id") {
        match default_id {
            Some(id) => {
                map.insert(Value::from("id"), Value::from(id));
            }
            None => {
                return fatal(None, String::from("missing `id` (there is no heading above the block to take it from)"));
            }
        }
    }
    let from_given = map.contains_key("from");
    if !from_given {
        let mut from = serde_yaml_ng::Mapping::new();
        from.insert(Value::from("source"), Value::from(PLACEHOLDER_FROM));
        from.insert(Value::from("quote"), Value::from(PLACEHOLDER_FROM));
        map.insert(Value::from("from"), Value::Mapping(from));
    }
    let mut p = Problems::default();
    let rule = parse_rule(&doc, &mut p);
    match rule {
        Some(rule) if p.errors.is_empty() => Ok(ParsedRule { rule, from_given, warnings: p.warnings }),
        _ => {
            if p.errors.is_empty() {
                p.error("the rule could not be read");
            }
            Err(p.errors.into_iter().map(|message| RuleTextError { line: None, message }).collect())
        }
    }
}

/// The problems `parse_checks` would report for `rule` if it were written
/// in `checks.yaml` (its `from` is not looked at). Used for rules compiled
/// from shorthand blocks, so that both forms pass the same validation.
///
/// `patterns_compile`: the caller has compiled the patterns of the rule
/// (`regex_problem`, `action_pattern_problem`), which takes longer than the
/// rest of this.
pub(crate) fn rule_problems(rule: &Rule, patterns_compile: bool) -> Vec<String> {
    // Nearly every rule is accepted, and the rule itself shows that. Only
    // one that may not be is written out and read back, for the messages.
    if surely_accepted(rule, patterns_compile) {
        return Vec::new();
    }
    problems_when_written(rule)
}

/// `rule_problems` from the text of the rule.
fn problems_when_written(rule: &Rule) -> Vec<String> {
    let mut probe = rule.clone();
    probe.from = Provenance { source: String::from("x.md"), quote: String::from("x"), line: None };
    let text = render_checks(std::slice::from_ref(&probe), &[]);
    match parse_checks(text.as_bytes()) {
        Ok(_) => Vec::new(),
        Err(errors) => errors.into_iter().map(|d| d.message).collect(),
    }
}

/// Does `parse_checks` accept `rule` when it is written in `checks.yaml`?
/// `false` when it does not or when this cannot tell. The conditions are
/// those of `parse_rule`, and each text has to be one that YAML reads back as
/// it was written.
fn surely_accepted(rule: &Rule, patterns_compile: bool) -> bool {
    // Every field is named here and below: a new one has to be looked at.
    let Rule { id, kind, level, from: _, scope, message, fix, spec, tests, demote_reason, max_level, fail_closed: _, on_opaque: _, locked: _ } = rule;

    // What the texts take when written: each character twice at most (`quoted`
    // escapes it), and what is around a text.
    let written = Cell::new(0usize);
    let any_text = |s: &str| {
        written.set(written.get() + 2 * s.len() + 32);
        reads_back(s)
    };
    let text = |s: &str| any_text(s) && !s.trim().is_empty();
    let optional = |s: &Option<String>| s.as_deref().is_none_or(text);
    let any_texts = |list: &[String]| list.iter().all(|s| any_text(s));
    let texts = |list: &[String]| list.iter().all(|s| text(s));
    let globs = |list: &[String]| texts(list) && list.iter().all(|glob| FastGlob::validate(glob).is_ok());

    let is_command_check = matches!(spec, RuleSpec::Artifact(ArtifactCheck::Command(_)));
    let spec_ok = match spec {
        RuleSpec::Action(ActionSpec { matcher, suggest }) => {
            let ActionMatch { program, subcommand, flags, pattern, write, read, tool, content_pattern, unless, on_branch } = matcher;
            let words = !program.is_empty() || !subcommand.is_empty() || !flags.is_empty();
            let on_paths = !write.is_empty() || !read.is_empty();
            let on_commands = !on_paths && tool.is_empty();
            let one_kind = match (!write.is_empty(), !read.is_empty(), !tool.is_empty()) {
                (true, false, false) | (false, true, false) => !words && pattern.is_none(),
                (false, false, true) => !words,
                (false, false, false) => words || pattern.is_some(),
                _ => false,
            };
            let compiles = |p: &Option<String>| p.as_deref().is_none_or(|p| patterns_compile || action_pattern_problem(p).is_none());
            *kind == Kind::Action
                && one_kind
                && (content_pattern.is_none() || !write.is_empty())
                && (on_commands || (unless.is_empty() && on_branch.is_empty() && suggest.is_empty()))
                && (on_paths || (scope.paths.is_empty() && scope.exclude.is_empty()))
                && [program, subcommand, flags, unless].into_iter().all(|list| texts(list))
                && [write, read, tool, on_branch, &scope.paths, &scope.exclude].into_iter().all(|list| globs(list))
                && flags.iter().all(|flag| flag.starts_with('-'))
                && unless.iter().all(|flag| unless_problem(flag).is_none())
                && [pattern, content_pattern].into_iter().all(|p| optional(p) && compiles(p))
                // YAML has a limit of 1,024 characters for a key.
                && suggest.iter().all(|(key, value)| key.len() < 256 && text(key) && text(value))
                && match tests {
                    Fixtures::None => true,
                    Fixtures::Action { matching, no_match } => any_texts(matching) && any_texts(no_match),
                    _ => false,
                }
        }
        RuleSpec::Artifact(check) => {
            *kind == Kind::Artifact
                && globs(&scope.paths)
                && globs(&scope.exclude)
                && match (check, tests) {
                    (ArtifactCheck::Line(LineCheck { pattern }), Fixtures::None | Fixtures::Snippets { .. }) => {
                        text(pattern)
                            && (patterns_compile || regex_problem(pattern).is_none())
                            && match tests {
                                Fixtures::Snippets { invalid, valid } => any_texts(invalid) && any_texts(valid),
                                _ => true,
                            }
                    }
                    (ArtifactCheck::Command(CommandCheck { command, timeout_secs }), Fixtures::None) => text(command) && *timeout_secs != Some(0),
                    // No shorthand block gives one of the others.
                    _ => false,
                }
        }
        RuleSpec::Freshness(FreshnessSpec { changed, commands, accept_scoped: _, capture_exit: _, max_blocks, before }) => {
            let step_ok = |step: &TraceStep| match step {
                TraceStep::Edit { path } => text(path),
                TraceStep::Run { command, exit } => text(command) && (0..=255).contains(exit),
                TraceStep::Stop => any_text(""),
            };
            *kind == Kind::Freshness
                && !changed.is_empty()
                && globs(changed)
                && !commands.is_empty()
                && texts(commands)
                && texts(before)
                && before.iter().all(|item| before_problem(item).is_none())
                && max_blocks.is_none_or(|n| MAX_BLOCKS_RANGE.contains(&n))
                && match tests {
                    Fixtures::None => true,
                    Fixtures::Trace(fixtures) => fixtures.iter().all(|fixture| any_text("") && fixture.trace.iter().all(step_ok)),
                    _ => false,
                }
        }
    };
    spec_ok
        && valid_id(id)
        && max_level.is_none_or(|cap| *level <= cap)
        && optional(fix)
        && optional(demote_reason)
        && (text(message) || (message.is_empty() && is_command_check))
        && (is_command_check || *level == Level::Shadow || tests.has_both_polarities())
        // The keys take less than the other half.
        && written.get() < MAX_CHECKS_BYTES / 2
}

/// Does YAML read `s` back as `scalar` or `quoted` writes it? `false` also
/// for some it does: the characters are those the parser calls printable, and
/// `..` at the start may be the beginning of a document marker.
fn reads_back(s: &str) -> bool {
    !s.starts_with("..")
        && s.chars().all(|c| {
            matches!(c, ' '..='~' | '\n' | '\t' | '\u{a0}'..='\u{2027}' | '\u{202a}'..='\u{d7ff}' | '\u{e000}'..='\u{fefe}' | '\u{ff00}'..='\u{fffd}' | '\u{10000}'..)
        })
}

/// Parses and validates `checks.yaml`.
///
/// Strict subset: at most `MAX_CHECKS_BYTES`; no anchors, aliases, tags or
/// merge keys; duplicate and unknown keys are errors; only `true`/`false`
/// are booleans; no floats. Validation: `ratchet: 1`; unique ids matching
/// `[a-z0-9][a-z0-9-]*`; known `kind` and `level`; `from.source` and
/// `from.quote` present; regexes and globs compile; kind-specific keys as in
/// `examples/ts-service/.ratchet/checks.yaml` (`match`/`suggest`,
/// `scope`/`check`, `when`/`require`); `tests` shape fits the kind;
/// `level: warn|enforce` requires fixtures of both polarities.
///
/// `check: { ast: .. }` parses to `ArtifactCheck::Unsupported` with a
/// warning (`ci:` is accepted and ignored). A `ratchet:` version above `SCHEMA_VERSION` keeps the rules
/// this binary understands and adds a warning.
///
/// Returns every error found (sorted by rule order), not just the first.
/// Sets `Plan::source_hash`. Does not check quotes (see `verify_quotes`)
/// and does not run fixtures (`ratchet test` does).
pub fn parse_checks(bytes: &[u8]) -> Result<Parsed, Vec<Diagnostic>> {
    parse_inner(bytes, false).map(|(parsed, _)| parsed)
}

/// `parse_checks` for hooks: a check that does not validate is left out of
/// the plan and reported in the second value (one error diagnostic per
/// problem, labelled with the check's id), and the other checks keep
/// working. Problems of the document itself (not YAML, no `ratchet: 1`,
/// `checks` not a list) are still an `Err`. `ratchet check --ci`, `test`,
/// `promote` and `doctor` use the strict `parse_checks`.
pub fn parse_checks_lenient(bytes: &[u8]) -> Result<(Parsed, Vec<Diagnostic>), Vec<Diagnostic>> {
    parse_inner(bytes, true)
}

fn parse_inner(bytes: &[u8], lenient: bool) -> Result<(Parsed, Vec<Diagnostic>), Vec<Diagnostic>> {
    let fatal = |message: String| Err(vec![Diagnostic::error(None, message)]);
    if bytes.len() > MAX_CHECKS_BYTES {
        return fatal(format!(
            "checks.yaml is {} bytes; the limit is {MAX_CHECKS_BYTES}",
            bytes.len()
        ));
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return fatal(String::from("checks.yaml is not valid UTF-8"));
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if let Some((line, what)) = forbidden_syntax(text) {
        return fatal(format!("line {line}: YAML {what} are not allowed in checks.yaml"));
    }
    let doc: Value = match serde_yaml_ng::from_str(text) {
        Ok(doc) => doc,
        Err(e) => return fatal(format!("invalid YAML: {}", one_line(&e.to_string()))),
    };

    let mut top = Problems::default();
    let Some(f) = fields(&doc, "checks.yaml", &["ratchet", "checks"], &mut top) else {
        return fatal(String::from("checks.yaml must start with `ratchet: 1` and a `checks:` list"));
    };
    let version = match f.get("ratchet") {
        Some(Value::Number(n)) if n.as_u64().is_some_and(|v| v >= 1 && v <= u64::from(u32::MAX)) => {
            n.as_u64().unwrap_or(1) as u32
        }
        Some(_) => {
            top.error("`ratchet` must be the schema version, a whole number such as 1");
            SCHEMA_VERSION
        }
        None => {
            top.error("missing `ratchet: 1` (the schema version)");
            SCHEMA_VERSION
        }
    };
    let newer = version > SCHEMA_VERSION;
    let mut errors: Vec<Diagnostic> = top.errors.iter().map(|m| Diagnostic::error(None, m.clone())).collect();
    let mut warnings: Vec<Diagnostic> = Vec::new();
    if newer {
        warnings.push(Diagnostic::warning(
            None,
            format!(
                "checks.yaml uses schema version {version}; this binary understands {SCHEMA_VERSION}. Rules it cannot read are skipped; update ratchet."
            ),
        ));
    }

    let items: &[Value] = match f.get("checks") {
        Some(Value::Sequence(items)) => items,
        Some(Value::Null) | None => &[],
        Some(other) => {
            errors.push(Diagnostic::error(None, format!("`checks` must be a list, found {}", type_name(other))));
            &[]
        }
    };

    let mut rules = Vec::with_capacity(items.len());
    let mut skipped: Vec<Diagnostic> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (index, item) in items.iter().enumerate() {
        let mut p = Problems::default();
        let rule = parse_rule(item, &mut p);
        let named = item.get("id").and_then(Value::as_str).map(str::to_owned);
        if let Some(id) = &named {
            if !seen.insert(id.clone()) {
                p.error(format!("duplicate id `{id}`; each check needs its own id"));
            }
        }
        let label = named.unwrap_or_else(|| format!("checks[{index}]"));
        if p.errors.is_empty() {
            warnings.extend(p.warnings.iter().map(|m| Diagnostic::warning(Some(&label), m.clone())));
            rules.extend(rule);
        } else if newer {
            warnings.extend(
                p.errors.iter().map(|m| Diagnostic::warning(Some(&label), format!("skipped (newer schema): {m}"))),
            );
        } else if lenient {
            skipped.extend(p.errors.iter().map(|m| Diagnostic::error(Some(&label), m.clone())));
        } else {
            errors.extend(p.errors.iter().map(|m| Diagnostic::error(Some(&label), m.clone())));
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    Ok((Parsed { plan: Plan { version, rules, source_hash: hash_checks(bytes), replaces_personal: false }, warnings }, skipped))
}

/// Checks that each rule's `from.quote` is a verbatim substring of its
/// source and fills `from.line` (1-based line where the quote starts).
/// `read_source` maps a repo-relative path to its text, or `None` when the
/// file is missing. Returns one warning per missing source or broken quote;
/// a verdict never depends on the quote.
pub fn verify_quotes(plan: &mut Plan, read_source: &dyn Fn(&str) -> Option<String>) -> Vec<Diagnostic> {
    let mut cache: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut warnings = Vec::new();
    for rule in &mut plan.rules {
        if rule.from.source.starts_with("pack:") {
            rule.from.line = None;
            continue;
        }
        let text = cache.entry(rule.from.source.clone()).or_insert_with(|| read_source(&rule.from.source));
        rule.from.line = None;
        match text {
            None => warnings.push(Diagnostic::warning(
                Some(&rule.id),
                format!("source `{}` was not found; the quote cannot be checked", rule.from.source),
            )),
            Some(text) => match text.find(&rule.from.quote) {
                Some(at) => {
                    let line = text[..at].bytes().filter(|b| *b == b'\n').count() + 1;
                    rule.from.line = u32::try_from(line).ok();
                }
                None => warnings.push(Diagnostic::warning(
                    Some(&rule.id),
                    format!(
                        "the quote is no longer a verbatim part of `{}`: re-review required",
                        rule.from.source
                    ),
                )),
            },
        }
    }
    warnings
}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

/// A YAML double-quoted scalar.
pub(crate) fn quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}') => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// True when `s` can be written without quotes and still reads as the same
/// string in block and flow context.
fn plain_safe(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else { return false };
    let second = s.chars().nth(1);
    let start_ok = first.is_ascii_alphabetic()
        || (matches!(first, '.' | '/') && second.is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '/' | '.')));
    if !start_ok || !s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-')) {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    !matches!(lower.as_str(), "true" | "false" | "null" | "yes" | "no" | "on" | "off" | "y" | "n" | ".inf" | ".nan")
}

fn scalar(s: &str) -> String {
    if plain_safe(s) {
        s.to_owned()
    } else {
        quoted(s)
    }
}

fn flow_list(items: &[String]) -> String {
    format!("[{}]", items.iter().map(|s| scalar(s)).collect::<Vec<_>>().join(", "))
}

/// `{ a: 1, b: 2 }` from already rendered `key: value` entries.
fn flow_map(entries: &[String]) -> String {
    if entries.is_empty() {
        String::from("{}")
    } else {
        format!("{{ {} }}", entries.join(", "))
    }
}

fn expect_str(e: Expect) -> &'static str {
    match e {
        Expect::Pass => "pass",
        Expect::Fail => "fail",
    }
}

fn render_rule_with_indent(rule: &Rule, indent: &str, include_from: bool, out: &mut String) {
    let mut line = |text: String| {
        out.push_str(indent);
        out.push_str(&text);
        out.push('\n');
    };
    line(format!("kind: {}", rule.kind.as_str()));
    if include_from {
        line(format!(
            "from: {}",
            flow_map(&[format!("source: {}", scalar(&rule.from.source)), format!("quote: {}", quoted(&rule.from.quote))])
        ));
    }
    line(format!("level: {}", rule.level.as_str()));
    if let Some(cap) = rule.max_level {
        line(format!("max_level: {}", cap.as_str()));
    }
    if let Some(reason) = &rule.demote_reason {
        line(format!("reason: {}", quoted(reason)));
    }
    if rule.on_opaque != OpaquePolicy::Allow {
        line(format!("on_opaque: {}", rule.on_opaque.as_str()));
    }
    if rule.fail_closed {
        line(String::from("fail_closed: true"));
    }
    if rule.locked {
        line(String::from("locked: true"));
    }
    match &rule.spec {
        RuleSpec::Action(action) => {
            let mut scope_entries = Vec::new();
            if !rule.scope.paths.is_empty() {
                scope_entries.push(format!("paths: {}", flow_list(&rule.scope.paths)));
            }
            if !rule.scope.exclude.is_empty() {
                scope_entries.push(format!("exclude: {}", flow_list(&rule.scope.exclude)));
            }
            if !scope_entries.is_empty() {
                line(format!("scope: {}", flow_map(&scope_entries)));
            }
            let m = &action.matcher;
            let mut entries = Vec::new();
            for (key, list) in [("program", &m.program), ("subcommand", &m.subcommand), ("flags", &m.flags)] {
                if !list.is_empty() {
                    entries.push(format!("{key}: {}", flow_list(list)));
                }
            }
            if let Some(pattern) = &m.pattern {
                entries.push(format!("pattern: {}", quoted(pattern)));
            }
            if !m.write.is_empty() {
                entries.push(format!("write: {}", flow_list(&m.write)));
            }
            if !m.read.is_empty() {
                entries.push(format!("read: {}", flow_list(&m.read)));
            }
            if !m.tool.is_empty() {
                entries.push(format!("tool: {}", flow_list(&m.tool)));
            }
            if let Some(content_pattern) = &m.content_pattern {
                entries.push(format!("content_pattern: {}", quoted(content_pattern)));
            }
            for (key, list) in [("unless", &m.unless), ("on_branch", &m.on_branch)] {
                if !list.is_empty() {
                    entries.push(format!("{key}: {}", flow_list(list)));
                }
            }
            line(format!("match: {}", flow_map(&entries)));
            if !action.suggest.is_empty() {
                let entries: Vec<String> =
                    action.suggest.iter().map(|(k, v)| format!("{}: {}", scalar(k), quoted(v))).collect();
                line(format!("suggest: {}", flow_map(&entries)));
            }
        }
        RuleSpec::Artifact(check) => {
            let mut entries = Vec::new();
            if !rule.scope.paths.is_empty() {
                entries.push(format!("paths: {}", flow_list(&rule.scope.paths)));
            }
            if !rule.scope.exclude.is_empty() {
                entries.push(format!("exclude: {}", flow_list(&rule.scope.exclude)));
            }
            if !entries.is_empty() {
                line(format!("scope: {}", flow_map(&entries)));
            }
            let body = match check {
                ArtifactCheck::Line(l) => format!("line: {}", flow_map(&[format!("pattern: {}", quoted(&l.pattern))])),
                ArtifactCheck::Diff(d) => {
                    let mut entries = Vec::new();
                    if d.modified_or_deleted {
                        entries.push(String::from("modified_or_deleted: true"));
                    }
                    if d.added {
                        entries.push(String::from("added: true"));
                    }
                    if d.existed_at.is_some() {
                        entries.push(String::from("existed_at: base"));
                    }
                    format!("diff: {}", flow_map(&entries))
                }
                ArtifactCheck::Command(c) => match c.timeout_secs {
                    None => format!("command: {}", quoted(&c.command)),
                    Some(t) => format!(
                        "command: {}",
                        flow_map(&[format!("run: {}", quoted(&c.command)), format!("timeout_secs: {t}")])
                    ),
                },
                // The body of an unsupported check is not kept by this build.
                ArtifactCheck::Unsupported { check_type } => format!("{}: {{}}", scalar(check_type)),
            };
            line(format!("check: {}", flow_map(&[body])));
        }
        RuleSpec::Freshness(f) => {
            line(format!("when: {}", flow_map(&[format!("changed: {}", flow_list(&f.changed))])));
            line(format!(
                "require: {}",
                flow_map(&{
                    let mut entries =
                        vec![format!("commands: {}", flow_list(&f.commands)), format!("accept_scoped: {}", f.accept_scoped)];
                    if f.capture_exit {
                        entries.push(String::from("capture_exit: true"));
                    }
                    if let Some(n) = f.max_blocks {
                        entries.push(format!("max_blocks: {n}"));
                    }
                    if !f.before.is_empty() {
                        entries.push(format!("before: {}", flow_list(&f.before)));
                    }
                    entries
                })
            ));
        }
    }
    if !rule.message.is_empty() {
        line(format!("message: {}", quoted(&rule.message)));
    }
    if let Some(fix) = &rule.fix {
        line(format!("fix: {}", quoted(fix)));
    }
    let quoted_list = |items: &[String]| format!("[{}]", items.iter().map(|s| quoted(s)).collect::<Vec<_>>().join(", "));
    match &rule.tests {
        Fixtures::None => {}
        Fixtures::Action { matching, no_match } => {
            line(String::from("tests:"));
            line(format!("  match:    {}", quoted_list(matching)));
            line(format!("  no_match: {}", quoted_list(no_match)));
        }
        Fixtures::Snippets { invalid, valid } => {
            line(String::from("tests:"));
            line(format!("  invalid: {}", quoted_list(invalid)));
            line(format!("  valid:   {}", quoted_list(valid)));
        }
        Fixtures::Diff(fixtures) => {
            if fixtures.is_empty() {
                line(String::from("tests: []"));
            } else {
                line(String::from("tests:"));
            }
            for fixture in fixtures {
                let mut entries = Vec::new();
                for (key, list) in [
                    ("base", &fixture.base),
                    ("modified", &fixture.modified),
                    ("deleted", &fixture.deleted),
                    ("added", &fixture.added),
                ] {
                    if !list.is_empty() {
                        entries.push(format!("{key}: {}", flow_list(list)));
                    }
                }
                entries.push(format!("expect: {}", expect_str(fixture.expect)));
                line(format!("  - {}", flow_map(&entries)));
            }
        }
        Fixtures::Trace(fixtures) => {
            if fixtures.is_empty() {
                line(String::from("tests: []"));
            } else {
                line(String::from("tests:"));
            }
            for fixture in fixtures {
                let steps: Vec<String> = fixture
                    .trace
                    .iter()
                    .map(|step| match step {
                        TraceStep::Edit { path } => format!("{{ edit: {} }}", scalar(path)),
                        TraceStep::Run { command, exit } => format!("{{ run: {}, exit: {exit} }}", quoted(command)),
                        TraceStep::Stop => String::from("{ stop: {} }"),
                    })
                    .collect();
                line(format!(
                    "  - {}",
                    flow_map(&[
                        format!("trace: [{}]", steps.join(", ")),
                        format!("expect: {}", expect_str(fixture.expect))
                    ])
                ));
            }
        }
    }
}

/// Writes rules as a `checks.yaml` document in the format of the example
/// file: `ratchet: 1`, then `checks:` in the given order, flow mappings for
/// `from`/`match`/`scope`/`check`/`when`/`require`/`tests`, strings quoted
/// when needed. Each `left_as_prose` entry becomes a trailing
/// `# Left as prose (no check): ...` comment. Deterministic; the output
/// parses back to the same rules with `parse_checks`.
///
/// Notes: a freshness rule's scope is written as `when.changed` (its
/// `scope` is not written), and the body of an unsupported check is written
/// as `{}`.
pub fn render_checks(rules: &[Rule], left_as_prose: &[String]) -> String {
    let mut out = format!("ratchet: {SCHEMA_VERSION}\n");
    if rules.is_empty() {
        out.push_str("checks: []\n");
    } else {
        out.push_str("checks:\n");
    }
    for (n, rule) in rules.iter().enumerate() {
        if n > 0 {
            out.push('\n');
        }
        out.push_str(&format!("  - id: {}\n", scalar(&rule.id)));
        render_rule_with_indent(rule, "    ", true, &mut out);
    }
    if !left_as_prose.is_empty() {
        out.push('\n');
    }
    for entry in left_as_prose {
        out.push_str("# Left as prose (no check): ");
        out.push_str(&one_line(entry));
        out.push('\n');
    }
    out
}

/// Renders one rule as a top-level YAML mapping for a ```` ```rule ```` `kind:` block.
pub(crate) fn render_single_rule_yaml(rule: &Rule, omit_id: bool) -> String {
    let mut out = String::new();
    if !omit_id {
        out.push_str(&format!("id: {}\n", scalar(&rule.id)));
    }
    render_rule_with_indent(rule, "", false, &mut out);
    out
}

// ---------------------------------------------------------------------------
// Level edits
// ---------------------------------------------------------------------------

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

fn is_blank_or_comment(line: &str) -> bool {
    let t = line.trim();
    t.is_empty() || t.starts_with('#')
}

/// If `content` (a line without its indentation) is `key: value`, returns
/// the byte range of the value inside `content` and the unquoted value.
pub(crate) fn key_value(content: &str, key: &str) -> Option<(std::ops::Range<usize>, String)> {
    let rest = content.strip_prefix(key)?;
    let rest = rest.strip_prefix(':')?;
    if !(rest.is_empty() || rest.starts_with([' ', '\t', '\n', '\r'])) {
        return None;
    }
    let lead = rest.len() - rest.trim_start_matches([' ', '\t']).len();
    let start = key.len() + 1 + lead;
    let value = &content[start..];
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''));
    let len = match quote {
        Some(q) => {
            let mut end = None;
            let mut escaped = false;
            for (i, c) in value.char_indices().skip(1) {
                // Between `'` an apostrophe is written twice.
                let doubled = q == '\'' && c == q && value[i + 1..].starts_with(q);
                if escaped {
                    escaped = false;
                } else if (c == '\\' && q == '"') || doubled {
                    escaped = true;
                } else if c == q {
                    end = Some(i + 1);
                    break;
                }
            }
            end?
        }
        None => {
            let line_end = value.find(['\n', '\r']).unwrap_or(value.len());
            let comment = value[..line_end].find(" #").unwrap_or(line_end);
            value[..comment].trim_end().len()
        }
    };
    let raw = &value[..len];
    let unquoted = match quote {
        Some('\'') => raw[1..raw.len() - 1].replace("''", "'"),
        Some(_) => raw[1..raw.len() - 1].to_owned(),
        None => raw.to_owned(),
    };
    Some((start..start + len, unquoted))
}

/// Returns `text` with the `level:` of rule `id` set to `level`, changing
/// only that line (comments and layout are preserved). With `reason`, a
/// `reason: "<text>"` line is added or replaced directly after it (used by
/// `ratchet demote`); without, an existing `reason:` line is removed (the
/// rule is no longer a declared demotion). Errors when the id is unknown or
/// the result no longer validates (for example promoting a rule without
/// fixtures).
pub fn set_level(text: &str, id: &str, level: Level, reason: Option<&str>) -> Result<String, Diagnostic> {
    let first_error = |mut errors: Vec<Diagnostic>| {
        let at = errors.iter().position(|d| d.rule_id.as_deref() == Some(id)).unwrap_or(0);
        errors.swap_remove(at)
    };
    let before = parse_checks(text.as_bytes()).map_err(first_error)?;
    if before.plan.rule(id).is_none() {
        return Err(Diagnostic::error(Some(id), "no check with this id in checks.yaml"));
    }
    let by_hand = || {
        Diagnostic::error(
            Some(id),
            "this check is not written one key per line; edit its `level:` by hand",
        )
    };

    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_owned).collect();
    let checks_at = lines
        .iter()
        .position(|l| indent_of(l) == 0 && key_value(l, "checks").is_some())
        .ok_or_else(by_hand)?;
    let item_indent = lines[checks_at + 1..]
        .iter()
        .find(|l| !is_blank_or_comment(l))
        .filter(|l| l.trim_start().starts_with('-'))
        .map(|l| indent_of(l))
        .ok_or_else(by_hand)?;
    let is_item_start = |l: &str| {
        indent_of(l) == item_indent && {
            let t = l.trim_start();
            t.starts_with("- ") || t.trim_end() == "-"
        }
    };

    // The item whose `id` key matches.
    let mut found: Option<(usize, usize, usize)> = None; // (first line, end line, key column)
    let mut n = checks_at + 1;
    while n < lines.len() {
        if !is_item_start(&lines[n]) {
            if !is_blank_or_comment(&lines[n]) && indent_of(&lines[n]) < item_indent {
                break;
            }
            n += 1;
            continue;
        }
        let start = n;
        let mut end = n + 1;
        while end < lines.len()
            && !is_item_start(&lines[end])
            && (is_blank_or_comment(&lines[end]) || indent_of(&lines[end]) > item_indent)
        {
            end += 1;
        }
        let after_dash = &lines[start][item_indent + 1..];
        let key_col = if after_dash.trim().is_empty() {
            lines[start + 1..end].iter().find(|l| !is_blank_or_comment(l)).map(|l| indent_of(l)).unwrap_or(item_indent + 2)
        } else {
            item_indent + 1 + (after_dash.len() - after_dash.trim_start_matches(' ').len())
        };
        let has_id = (start..end).any(|k| {
            key_content(&lines[k], k == start, key_col)
                .and_then(|c| key_value(c, "id"))
                .is_some_and(|(_, value)| value == id)
        });
        if has_id {
            found = Some((start, end, key_col));
            break;
        }
        n = end;
    }
    let (start, end, key_col) = found.ok_or_else(by_hand)?;

    let locate = |lines: &[String], key: &str| {
        (start..end).find_map(|k| {
            let content = key_content(&lines[k], k == start, key_col)?;
            let (range, _) = key_value(content, key)?;
            Some((k, range))
        })
    };

    let (level_line, range) = locate(&lines, "level").ok_or_else(by_hand)?;
    {
        let line = &mut lines[level_line];
        let offset = key_col;
        line.replace_range(offset + range.start..offset + range.end, level.as_str());
    }
    let existing_reason = locate(&lines, "reason");
    match (reason, existing_reason) {
        (Some(reason), Some((k, range))) => {
            lines[k].replace_range(key_col + range.start..key_col + range.end, &quoted(reason));
        }
        (Some(reason), None) => {
            let eol = if lines[level_line].ends_with("\r\n") { "\r\n" } else { "\n" };
            if !lines[level_line].ends_with('\n') {
                lines[level_line].push_str(eol);
            }
            lines.insert(level_line + 1, format!("{}reason: {}{eol}", " ".repeat(key_col), quoted(reason)));
        }
        (None, Some((k, _))) if k != start => {
            lines.remove(k);
        }
        (None, _) => {}
    }

    let edited: String = lines.concat();
    let after = parse_checks(edited.as_bytes()).map_err(first_error)?;
    match after.plan.rule(id) {
        Some(rule) if rule.level == level && rule.demote_reason.as_deref() == reason => Ok(edited),
        _ => Err(by_hand()),
    }
}

/// The `key: value` part of a line of an item: the text after `- ` on the
/// item's first line, or the text at the key column on later lines.
fn key_content(line: &str, first: bool, key_col: usize) -> Option<&str> {
    if first || indent_of(line) == key_col {
        line.get(key_col..)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../examples/ts-service/.ratchet/checks.yaml");
    const SKILL: &str = include_str!("../../../examples/ts-service/.claude/skills/ts-service/SKILL.md");

    fn parse(text: &str) -> Parsed {
        parse_checks(text.as_bytes()).unwrap_or_else(|e| panic!("{e:?}"))
    }

    fn errors(text: &str) -> Vec<String> {
        match parse_checks(text.as_bytes()) {
            Ok(p) => panic!("expected errors, got {:?}", p.plan.rules),
            Err(e) => {
                assert!(e.iter().all(|d| d.severity == Severity::Error));
                e.iter().map(|d| d.to_string()).collect()
            }
        }
    }

    fn assert_error(text: &str, needle: &str) {
        let got = errors(text);
        assert!(got.iter().any(|m| m.contains(needle)), "no error containing {needle:?} in {got:#?}");
    }

    /// Parts of random rules: `odd` in a hundred are strange ones.
    struct Parts {
        seed: u64,
        odd: usize,
    }

    impl Parts {
        fn roll(&mut self, n: usize) -> usize {
            self.seed = self.seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.seed >> 33) as usize % n
        }

        fn text(&mut self, plain: &[&str]) -> String {
            const ODD: [&str; 92] = [
                "", " ", "  x", "x ", "true", "null", "~", "y", "no", "1", "1.5", "0x1f", "0o7", "+1", ".inf", ".5", ".e5", "inf", "e5", "2001-01-01", "..", "...", "---", "../a",
                "./a", ".env", "/abs", "a: b", "a #b", "#c", "- x", "-", "--", "? x", "&a", "*a", "*", "**", "**/*.ts", "a{b,c}", "a{b", "[", "[a", "]", "{", "}", "'", "\"",
                "\\", "a\\", "\n", "a\nb", "\t", "\r", "a\u{7f}", "\u{85}", "\u{a0}", "\u{2028}", "\u{200b}", "\u{feff}", "\u{fffe}", "\u{ffff}", "\u{0}", "\u{1b}[0m", "\u{e000}",
                "日本", "\u{1f600}", "\u{10ffff}", "|", ">", "%", "@a", "`a`", "!t", "a,b", ",", ":", "::", "a:", "=", "<<", "(", "(a", "a|b", "\\bfoo\\b", "a*", "+", "e.g. x",
                "src/**", "-f", "--force", "git commit *",
            ];
            if self.roll(100) >= self.odd {
                return plain[self.roll(plain.len())].to_owned();
            }
            match self.roll(ODD.len() + 2) {
                0 => "k".repeat(1100),
                1 => "a word \" ".repeat(1500),
                n => ODD[n - 2].to_owned(),
            }
        }

        fn texts(&mut self, plain: &[&str], least: usize, most: usize) -> Vec<String> {
            let n = least + self.roll(most - least + 1);
            (0..n).map(|_| self.text(plain)).collect()
        }

        /// `make` for one in `n`, else the default.
        fn one_in<T: Default>(&mut self, n: usize, make: impl FnOnce(&mut Self) -> T) -> T {
            if self.roll(n) == 0 {
                make(self)
            } else {
                T::default()
            }
        }

        fn rule(&mut self) -> Rule {
            let mut scope = self.one_in(4, |p| Scope { paths: p.texts(&["src/**", "a/*.ts"], 0, 2), exclude: p.texts(&["src/gen/**"], 0, 1) });
            let examples = (self.texts(&["npm i x", "a b"], 0, 3), self.texts(&["pnpm add x", "c d"], 0, 3));
            let (kind, spec, tests) = match self.roll(6) {
                0..=2 => {
                    let mut m = ActionMatch::default();
                    match self.roll(8) {
                        0 => m.write = self.texts(&["dist/**", "*.lock"], 0, 2),
                        1 => m.read = self.texts(&[".env", "secrets/**"], 0, 2),
                        2 => m.tool = self.texts(&["mcp__x__*"], 0, 2),
                        _ => m.program = self.texts(&["npm", "yarn"], 0, 2),
                    }
                    if m.write.is_empty() && m.read.is_empty() {
                        scope = self.one_in(20, |_| scope);
                    }
                    let on_commands = !m.program.is_empty();
                    let rare = if on_commands { 3 } else { 20 };
                    m.subcommand = self.one_in(rare, |p| p.texts(&["install", "add"], 0, 2));
                    m.flags = self.one_in(rare, |p| p.texts(&["-f", "--force"], 0, 1));
                    m.pattern = self.one_in(rare, |p| Some(p.text(&["npm\\s+i", "push"])));
                    m.unless = self.one_in(rare, |p| p.texts(&["-s", "--dry-run"], 0, 2));
                    m.on_branch = self.one_in(rare, |p| p.texts(&["main", "release/*"], 0, 2));
                    m.content_pattern = self.one_in(if m.write.is_empty() { 40 } else { 2 }, |p| Some(p.text(&["password"])));
                    let suggest = self.one_in(rare, |p| (0..2).map(|_| (p.text(&["npm", "*"]), p.text(&["pnpm {{args}}"]))).collect());
                    (Kind::Action, RuleSpec::Action(ActionSpec { matcher: m, suggest }), Fixtures::Action { matching: examples.0, no_match: examples.1 })
                }
                3 => {
                    let check = LineCheck { pattern: self.text(&["foo\\(", "bar"]) };
                    (Kind::Artifact, RuleSpec::Artifact(ArtifactCheck::Line(check)), Fixtures::Snippets { invalid: examples.0, valid: examples.1 })
                }
                4 => {
                    let timeout_secs = [None, None, Some(30), Some(0)][self.roll(4)];
                    let check = CommandCheck { command: self.text(&["eslint .", "ruff check"]), timeout_secs };
                    (Kind::Artifact, RuleSpec::Artifact(ArtifactCheck::Command(check)), Fixtures::None)
                }
                _ => {
                    let fixtures = [Expect::Fail, Expect::Pass].map(|expect| {
                        let exit = if self.roll(40) == 0 { [-1, 256][self.roll(2)] } else { [0, 1, 255][self.roll(3)] };
                        let run = TraceStep::Run { command: self.text(&["pnpm test"]), exit };
                        TraceFixture { trace: vec![TraceStep::Edit { path: self.text(&["src/a.ts"]) }, run, TraceStep::Stop], expect }
                    });
                    let spec = FreshnessSpec {
                        changed: self.texts(&["src/**", "**"], usize::from(self.odd == 0), 2),
                        commands: self.texts(&["pnpm test", "make test"], usize::from(self.odd == 0), 2),
                        accept_scoped: self.roll(2) == 0,
                        capture_exit: self.roll(2) == 0,
                        max_blocks: [None, Some(1), Some(5), Some(0), Some(6)][self.roll(5)],
                        before: self.one_in(3, |p| p.texts(&["git push", "git commit *"], 0, 2)),
                    };
                    (Kind::Freshness, RuleSpec::Freshness(spec), Fixtures::Trace(fixtures.into()))
                }
            };
            let levels = [Level::Shadow, Level::Warn, Level::Ask, Level::Enforce];
            Rule {
                id: self.text(&["a-rule", "b2"]),
                kind,
                level: levels[self.roll(4)],
                from: Provenance { source: String::from("A.md"), quote: String::from("q"), line: None },
                scope,
                message: self.text(&["Use pnpm: it is what CI runs."]),
                fix: self.one_in(3, |p| Some(p.text(&["pnpm add x"]))),
                spec,
                tests: if self.roll(9) == 0 { Fixtures::None } else { tests },
                demote_reason: self.one_in(4, |p| Some(p.text(&["hedged"]))),
                max_level: self.one_in(4, |p| Some(levels[p.roll(4)])),
                fail_closed: self.roll(2) == 0,
                on_opaque: [OpaquePolicy::Allow, OpaquePolicy::Ask, OpaquePolicy::Deny][self.roll(3)],
                locked: self.roll(2) == 0,
            }
        }
    }

    /// `rule_problems` does not write out a rule that it can see is accepted.
    /// Whatever the rule is made of, `parse_checks` accepts each of those.
    #[test]
    fn a_rule_accepted_as_it_is_is_accepted_when_written() {
        let mut parts = Parts { seed: 11, odd: 0 };
        let (mut accepted, mut refused, mut unsure) = (0, 0, 0);
        for round in 0..4_000 {
            parts.odd = [0, 3, 12][round % 3];
            let rule = parts.rule();
            let problems = problems_when_written(&rule);
            match (surely_accepted(&rule, false), problems.is_empty()) {
                (true, true) => accepted += 1,
                (true, false) => panic!("{problems:?} in {rule:?}"),
                (false, false) => refused += 1,
                (false, true) => unsure += 1,
            }
        }
        // And few that it accepts are left to the text.
        assert!(accepted > 1_000 && refused > 1_000 && unsure < accepted / 10, "{accepted} {refused} {unsure}");
    }

    /// One large rule is written out, as its text may be over the limit.
    #[test]
    fn a_rule_that_may_be_too_large_is_written_out() {
        let mut parts = Parts { seed: 3, odd: 0 };
        let mut rule = parts.rule();
        while !surely_accepted(&rule, false) {
            rule = parts.rule();
        }
        rule.message = "\"".repeat(MAX_CHECKS_BYTES / 2);
        assert!(!surely_accepted(&rule, false));
        assert!(rule_problems(&rule, false)[0].contains("the limit is"), "{:?}", rule_problems(&rule, false));
    }

    /// A valid action rule with the given extra lines.
    fn action(extra: &str) -> String {
        format!(
            "ratchet: 1\nchecks:\n  - id: pnpm-only\n    kind: action\n    from: {{ source: AGENTS.md, quote: \"Use pnpm.\" }}\n    level: shadow\n    match: {{ program: [npm] }}\n    message: \"Use pnpm.\"\n{extra}"
        )
    }

    #[test]
    fn example_file_parses() {
        let parsed = parse(EXAMPLE);
        let plan = &parsed.plan;
        assert_eq!(plan.version, 1);
        assert_eq!(plan.source_hash, hash_checks(EXAMPLE.as_bytes()));
        let ids: Vec<&str> = plan.rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            ["pnpm-only", "migrations-append-only", "inject-clock", "no-module-mocking", "oxlint", "tests-fresh"]
        );

        let pnpm = plan.rule("pnpm-only").unwrap();
        assert_eq!((pnpm.kind, pnpm.level), (Kind::Action, Level::Enforce));
        assert_eq!(pnpm.action().unwrap().matcher.program, ["npm", "npx", "yarn"]);
        assert_eq!(pnpm.action().unwrap().suggest["npx"], "pnpm dlx {{args}}");
        assert_eq!(pnpm.from.quote, "Never run npm, npx or yarn.");
        assert!(matches!(&pnpm.tests, Fixtures::Action { matching, no_match } if matching.len() == 3 && no_match.len() == 2));

        let migrations = plan.rule("migrations-append-only").unwrap();
        assert_eq!(migrations.scope.paths, ["services/*/migrations/*.sql"]);
        assert_eq!(
            migrations.artifact(),
            Some(&ArtifactCheck::Diff(DiffCheck {
                modified_or_deleted: true,
                added: false,
                existed_at: Some(ExistedAt::Base)
            }))
        );
        assert!(matches!(&migrations.tests, Fixtures::Diff(v) if v.len() == 2 && v[0].expect == Expect::Fail));

        let clock = plan.rule("inject-clock").unwrap();
        assert!(!clock.is_supported());
        assert_eq!(clock.scope.exclude, ["**/*.test.ts"]);
        let oxlint = plan.rule("oxlint").unwrap();
        assert!(oxlint.is_supported());
        assert_eq!(
            oxlint.artifact(),
            Some(&ArtifactCheck::Command(CommandCheck {
                command: "oxlint --format=json -- {{files}}".into(),
                timeout_secs: None,
            }))
        );
        assert_eq!(oxlint.message, "");

        let mocking = plan.rule("no-module-mocking").unwrap();
        assert_eq!(
            mocking.artifact(),
            Some(&ArtifactCheck::Line(LineCheck { pattern: r"\b(vi|jest)\.mock\(".into() }))
        );

        let fresh = plan.rule("tests-fresh").unwrap();
        let spec = fresh.freshness().unwrap();
        assert_eq!((spec.changed.as_slice(), spec.commands.as_slice(), spec.accept_scoped), (&["services/**/*.ts".to_string()][..], &["pnpm test".to_string()][..], false));
        assert_eq!(fresh.scope.paths, spec.changed);
        match &fresh.tests {
            Fixtures::Trace(v) => {
                assert_eq!(v.len(), 3);
                assert_eq!(
                    v[2].trace,
                    vec![
                        TraceStep::Edit { path: "services/api/src/a.ts".into() },
                        TraceStep::Run { command: "pnpm test || true".into(), exit: 0 },
                        TraceStep::Stop
                    ]
                );
            }
            other => panic!("{other:?}"),
        }

        let warned: Vec<&str> = parsed.warnings.iter().filter_map(|w| w.rule_id.as_deref()).collect();
        assert_eq!(warned, ["inject-clock"]);
        assert!(parsed.warnings.iter().all(|w| w.severity == Severity::Warning));
    }

    #[test]
    fn quotes_are_located() {
        let mut plan = parse(EXAMPLE).plan;
        let warnings = verify_quotes(&mut plan, &|path| (path.ends_with("SKILL.md")).then(|| SKILL.to_owned()));
        assert_eq!(plan.rule("pnpm-only").unwrap().from.line, Some(8));
        assert_eq!(plan.rule("inject-clock").unwrap().from.line, Some(11));
        assert_eq!(plan.rule("tests-fresh").unwrap().from.line, Some(21));
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].rule_id.as_deref(), Some("oxlint"));
        assert!(warnings[0].message.contains("not found"));

        let warnings = verify_quotes(&mut plan, &|_| Some(String::from("other prose")));
        assert_eq!(warnings.len(), plan.rules.len());
        assert!(warnings[0].message.contains("re-review required"));
        assert_eq!(plan.rule("pnpm-only").unwrap().from.line, None);

        // Starter pack rules (`pack:<name>`) skip source lookup with 0 warnings.
        let mut pack_plan = parse(EXAMPLE).plan;
        for r in &mut pack_plan.rules {
            r.from.source = String::from("pack:git-hygiene");
            r.from.line = Some(99);
        }
        let warnings = verify_quotes(&mut pack_plan, &|_| panic!("pack: sources must not be read"));
        assert!(warnings.is_empty());
        assert!(pack_plan.rules.iter().all(|r| r.from.line.is_none()));
    }

    #[test]
    fn action_scope_round_trips() {
        let yaml = r#"ratchet: 1
checks:
  - id: no-env-edits
    kind: action
    from: { source: CLAUDE.md, quote: "Never edit .env files." }
    level: enforce
    scope: { paths: ["**"], exclude: ["**/examples/**", "**/fixtures/**"] }
    match: { write: ["**/.env*"] }
    message: "Do not edit {{file}}."
    tests:
      match: [".env"]
      no_match: ["examples/.env"]
"#;
        let parsed = parse(yaml);
        let rule = parsed.plan.rule("no-env-edits").expect("parsed rule");
        assert_eq!(rule.scope.paths, ["**"]);
        assert_eq!(rule.scope.exclude, ["**/examples/**", "**/fixtures/**"]);
        let rendered = render_checks(&parsed.plan.rules, &[]);
        let reparsed = parse(&rendered);
        assert_eq!(reparsed.plan.rules, parsed.plan.rules);
    }

    #[test]
    fn document_level_errors() {
        assert_error("", "must start with `ratchet: 1`");
        assert_error("checks: []\n", "missing `ratchet: 1`");
        assert_error("ratchet: 1.5\nchecks: []\n", "whole number");
        assert_error("ratchet: \"1\"\nchecks: []\n", "whole number");
        assert_error("ratchet: 1\nchecks: {}\n", "`checks` must be a list");
        assert_error("ratchet: 1\nrules: []\n", "unknown key `rules`");
        assert_error("ratchet: 1\nchecks: [\n", "invalid YAML");
        assert_error("ratchet: 1\nratchet: 1\nchecks: []\n", "invalid YAML");
        assert_error(&format!("ratchet: 1\n# {}\n", "x".repeat(MAX_CHECKS_BYTES)), "the limit is");
        assert!(parse_checks(&[0xff, 0xfe]).is_err());
        assert!(parse("ratchet: 1\nchecks: []\n").plan.rules.is_empty());
        assert!(parse("ratchet: 1\nchecks:\n").plan.rules.is_empty());
    }

    #[test]
    fn flow_collections_nested_past_the_parser_limit_are_refused_before_parsing() {
        let nested = |open: &str, close: &str, n: usize| {
            action(&format!("    fix: {}x{}\n", open.repeat(n), close.repeat(n)))
        };
        // Whatever parses today still reaches the parser: the deepest flow
        // collection it takes in a rule is well inside the limit.
        for yaml in [nested("[", "]", 100), nested("{a: ", "}", 100)] {
            let errors = parse_checks(yaml.as_bytes()).unwrap_err();
            assert!(errors.iter().all(|d| !d.message.contains("nested more than")), "{errors:?}");
        }
        // Past the limit the scan answers, in time that does not depend on
        // the depth: these would each take the parser seconds.
        for yaml in [
            nested("[", "]", 30_000),
            nested("{a: ", "}", 30_000),
            nested("[", "", 60_000),
            nested("[a", "]", 30_000),
            nested("[a, {b: ", "}]", 20_000),
        ] {
            let started = std::time::Instant::now();
            assert_error(&yaml, "line 9: YAML flow collections nested more than 128 deep are not allowed");
            assert!(started.elapsed() < std::time::Duration::from_secs(1), "{:?}", started.elapsed());
        }
        let block = format!("id: r\nkind: action\nlevel: shadow\nmatch: {}", "[".repeat(30_000));
        let errors = parse_rule_text(&block, None).unwrap_err();
        assert!(errors[0].message.contains("nested more than 128 deep"), "{errors:?}");
        // Brackets inside a quoted or a plain block scalar open nothing.
        let quoted = action(&format!("    fix: \"{}\"\n", "[".repeat(500)));
        assert!(parse_checks(quoted.as_bytes()).is_ok(), "{:?}", parse_checks(quoted.as_bytes()).err());
        let plain = action(&format!("    fix: run a{}\n", "[".repeat(500)));
        assert!(parse_checks(plain.as_bytes()).is_ok(), "{:?}", parse_checks(plain.as_bytes()).err());
    }

    #[test]
    fn anchors_aliases_tags_and_merge_keys_are_rejected() {
        assert_error("ratchet: 1\nbase: &a { x: 1 }\nchecks: []\n", "anchors are not allowed");
        assert_error(&action("    tests: *shared\n"), "line 9: YAML aliases are not allowed");
        assert_error(&action("    fix: !!str yes\n"), "tags are not allowed");
        assert_error(&action("    <<: { fix: x }\n"), "unknown key `<<`");
        // Indicator characters inside strings, comments and block scalars are fine.
        let ok = action("    fix: \"run *this* & that, !now\" # *not an alias\n    tests: { match: ['*a', \"&b\"], no_match: [c] }\n");
        assert_eq!(parse(&ok).plan.rules[0].fix.as_deref(), Some("run *this* & that, !now"));
        let block = "ratchet: 1\nchecks:\n  - id: a\n    kind: action\n    from: { source: A.md, quote: q }\n    level: shadow\n    match: { program: [npm] }\n    message: |\n      *bold* and &more\n      !bang\n    fix: use pnpm, *really*\n";
        let rule = &parse(block).plan.rules[0];
        assert_eq!(rule.message, "*bold* and &more\n!bang\n");
        assert_eq!(rule.fix.as_deref(), Some("use pnpm, *really*"));
    }

    /// `*`, `&` and `!` at the start of a line that goes on with a text are
    /// characters of the text, in each way YAML writes one.
    #[test]
    fn indicators_on_a_continuation_line_are_text() {
        let fix = |yaml: &str| {
            let text = action(yaml);
            parse_checks(text.as_bytes()).unwrap_or_else(|e| panic!("{yaml}: {e:?}")).plan.rules[0].fix.clone().unwrap()
        };
        for (yaml, want) in [
            ("    fix: Use pnpm and\n      *never* npm\n\n      &more\n", "Use pnpm and *never* npm\n&more"),
            ("    fix:\n      Use pnpm,\n      *never* npm\n", "Use pnpm, *never* npm"),
            ("    fix: 'it''s: *never* npm'\n", "it's: *never* npm"),
            ("    fix: 'it''s\n      *never* npm'\n", "it's *never* npm"),
        ] {
            assert_eq!(fix(yaml), want, "{yaml}");
        }
        for item in ["- |\n        *p = 1;", "- >-\n        &a\n        *p", "- x\n        *p", "-   |\n        !p\n      - x: |", "[a\n        *p, 'b'\n        ]"] {
            let yaml = format!("    tests:\n      match:\n      {item}\n");
            assert_eq!(forbidden_syntax(&yaml), None, "{yaml}");
        }
        // What is an alias to the parser is still one here.
        for (yaml, line) in [
            ("a: x\n*b : y\n", 2),
            ("a: x\nb:\n  *c\n", 3),
            ("- x\n- *b\n", 2),
            ("- a: x\n  *b : y\n", 2),
            ("- a: |\n  *b : y\n", 2),
            ("-   a: |\n    *b : y\n", 2),
            ("- |\n  x\n- *b\n", 3),
            ("a: [x,\n  *b]\n", 2),
            ("a: [[x]\n  , *b]\n", 2),
            ("a: 'it''s'\nb: *c\n", 2),
            ("a: ''\nb: *c\n", 2),
            ("? a\n: *b\n", 2),
            ("a: [b \"c, *d]\n", 1),
            ("---\n  *b : y\n", 2),
            ("a: x\n\n*b : y\n", 3),
        ] {
            assert_eq!(forbidden_syntax(yaml), Some((line, "aliases")), "{yaml}");
        }
    }

    #[test]
    fn unknown_and_duplicate_keys_are_rejected() {
        assert_error(&action("    severity: high\n"), "pnpm-only: unknown key `severity` in `check`");
        assert_error(&action("    check: { line: { pattern: \"a\" } }\n"), "unknown key `check`");
        assert_error(&action("    scope: { paths: [\"a\"] }\n"), "`scope` applies to path-write action rules");
        assert_error(&action("    level: warn\n"), "invalid YAML");
        let nested = action("").replace("program: [npm]", "program: [npm], programs: [x]");
        assert_error(&nested, "unknown key `programs` in `match`");
        let from = action("").replace("quote: \"Use pnpm.\"", "quote: \"Use pnpm.\", line: 3");
        assert_error(&from, "unknown key `line` in `from`");
    }

    #[test]
    fn ids_kinds_and_levels_are_validated() {
        let twice = format!("{}{}", action(""), &action("")["ratchet: 1\nchecks:\n".len()..]);
        assert_error(&twice, "pnpm-only: duplicate id `pnpm-only`");
        assert_error(&action("").replace("id: pnpm-only", "id: Pnpm_Only"), "is not valid");
        assert_error(&action("").replace("id: pnpm-only", "id: 12"), "`id` must be a string");
        assert_error(&action("").replace("  - id: pnpm-only\n    kind", "  - kind"), "checks[0]: missing `id`");
        assert_error(&action("").replace("kind: action", "kind: ordering"), "unknown kind `ordering`");
        assert_error(&action("").replace("    kind: action\n", ""), "missing `kind`");
        assert_error(&action("").replace("level: shadow", "level: block"), "unknown level `block`");
        assert_error(&action("").replace("    level: shadow\n", ""), "missing `level`");
        assert_error(&action("").replace("level: shadow", "level: true"), "`level` must be a string");
        assert_error(&action("").replace("    message: \"Use pnpm.\"\n", ""), "missing `message`");
    }

    #[test]
    fn provenance_is_required() {
        assert_error(&action("").replace("quote: \"Use pnpm.\"", "quote: \"\""), "`from.quote` must not be empty");
        assert_error(&action("").replace(", quote: \"Use pnpm.\"", ""), "missing `from.quote`");
        assert_error(&action("").replace("source: AGENTS.md, ", ""), "missing `from.source`");
        assert_error(&action("").replace("source: AGENTS.md", "source: ../AGENTS.md"), "inside the repo");
        assert_error(
            &action("").replace("    from: { source: AGENTS.md, quote: \"Use pnpm.\" }\n", ""),
            "missing `from: { source, quote }`",
        );
    }

    #[test]
    fn patterns_and_globs_compile_at_load() {
        assert_error(&action("").replace("program: [npm]", "pattern: \"npm (\""), "`match.pattern` does not compile");
        assert_error(&action("").replace("program: [npm]", "write: [\"a/[\"]"), "glob `a/[` is not valid");
        assert_error(&action("").replace("program: [npm]", "program: [npm], write: [\"**/.env\"]"), "cannot be combined");
        assert_error(&action("").replace("program: [npm]", "program: []"), "`match` needs at least one");
        assert_error(&action("").replace("program: [npm]", "program: npm"), "`match.program` must be a list");
        assert_error(&action("").replace("program: [npm]", "program: [git], flags: [no-verify]"), "must start with `-`");
        let line = "ratchet: 1\nchecks:\n  - id: a\n    kind: artifact\n    from: { source: A.md, quote: q }\n    level: shadow\n    scope: { paths: [\"src/**\"] }\n    check: { line: { pattern: \"a(\" } }\n    message: m\n";
        assert_error(line, "`check.line.pattern` does not compile");
        assert_error(&line.replace("\"src/**\"", "\"src/{a\""), "is not valid");
        assert_error(&line.replace("{ line: { pattern: \"a(\" } }", "{ line: { pattern: a }, diff: { added: true } }"), "exactly one of");
        assert_error(&line.replace("{ line: { pattern: \"a(\" } }", "{ diff: { existed_at: base } }"), "needs `modified_or_deleted: true` or `added: true`");
        assert_error(&line.replace("{ line: { pattern: \"a(\" } }", "{ diff: { added: yes } }"), "must be `true` or `false`");
        assert_error(&line.replace("{ line: { pattern: \"a(\" } }", "{ grep: { pattern: a } }"), "unknown key `grep` in `check`");
        assert_error(&line.replace("    check: { line: { pattern: \"a(\" } }\n", ""), "needs `check`");
    }

    #[test]
    fn action_extensions_parse() {
        let text = "ratchet: 1\nchecks:\n  - id: no-verify\n    kind: action\n    from: { source: A.md, quote: q }\n    level: enforce\n    match: { program: [git], subcommand: [commit, push], flags: [--no-verify, -n] }\n    message: m\n    fix: \"Commit without --no-verify.\"\n    tests: { match: [\"git commit -n\"], no_match: [\"git commit\"] }\n  - id: no-env-writes\n    kind: action\n    from: { source: A.md, quote: q }\n    level: shadow\n    match: { write: [\"**/.env*\"] }\n    message: m\n  - id: one-lockfile\n    kind: artifact\n    from: { source: A.md, quote: q }\n    level: enforce\n    reason: \"too noisy\"\n    scope: { paths: [\"**/package-lock.json\"] }\n    check: { diff: { added: true } }\n    message: m\n    tests:\n      - { added: [package-lock.json], expect: fail }\n      - { added: [pnpm-lock.yaml], expect: pass }\n";
        let plan = parse(text).plan;
        let m = &plan.rules[0].action().unwrap().matcher;
        assert_eq!((m.subcommand.len(), m.flags.as_slice()), (2, &["--no-verify".to_string(), "-n".to_string()][..]));
        assert_eq!(plan.rules[0].fix.as_deref(), Some("Commit without --no-verify."));
        assert!(plan.rules[1].action().unwrap().matcher.is_path_write());
        assert_eq!(plan.rules[2].demote_reason.as_deref(), Some("too noisy"));
        assert!(matches!(plan.rules[2].artifact(), Some(ArtifactCheck::Diff(d)) if d.added && !d.modified_or_deleted));
    }

    #[test]
    fn fixtures_are_checked() {
        assert_error(&action("").replace("level: shadow", "level: warn"), "level `warn` needs at least one passing and one failing fixture");
        assert_error(
            &action("    tests: { match: [\"npm i\"] }\n").replace("level: shadow", "level: enforce"),
            "level `enforce` needs",
        );
        let ok = action("    tests: { match: [\"npm i\"], no_match: [\"pnpm i\"] }\n").replace("level: shadow", "level: enforce");
        assert_eq!(parse(&ok).plan.rules[0].level, Level::Enforce);
        assert_error(&action("    tests: { invalid: [a], valid: [b] }\n"), "unknown key `invalid` in `tests`");
        assert_error(&action("    tests: [a]\n"), "`tests` of an action check");
        let fresh = "ratchet: 1\nchecks:\n  - id: f\n    kind: freshness\n    from: { source: A.md, quote: q }\n    level: shadow\n    when: { changed: [\"src/**\"] }\n    require: { commands: [\"cargo test\"] }\n    message: m\n    tests:\n      - { trace: [{ edit: src/a.rs }, { run: \"cargo test\", exit: 0 }, { stop: {} }], expect: pass }\n";
        assert_eq!(parse(fresh).plan.rules[0].freshness().unwrap().commands, ["cargo test"]);
        assert_error(&fresh.replace("expect: pass", "expect: maybe"), "must be `pass` or `fail`");
        assert_error(&fresh.replace(", expect: pass", ""), "needs `expect: pass` or `expect: fail`");
        assert_error(&fresh.replace("{ edit: src/a.rs }", "{ touch: src/a.rs }"), "unknown key `touch`");
        assert_error(&fresh.replace("exit: 0", "exit: 0.5"), "integer from 0 to 255");
        assert_error(&fresh.replace("commands: [\"cargo test\"]", "commands: []"), "at least one test command");
        assert_error(&fresh.replace("    when: { changed: [\"src/**\"] }\n", ""), "needs `when:");
        assert_error(&fresh.replace("    when:", "    scope: { paths: [a] }\n    when:"), "unknown key `scope`");
    }

    #[test]
    fn every_error_is_reported_in_rule_order() {
        let text = "ratchet: 1\nchecks:\n  - id: b\n    kind: nope\n    from: { source: A.md, quote: q }\n    level: shadow\n  - id: a\n    kind: action\n    from: { source: A.md }\n    level: loud\n    match: { program: [npm] }\n    message: m\n";
        let got = errors(text);
        assert_eq!(got.len(), 3, "{got:#?}");
        assert!(got[0].starts_with("b: unknown kind"));
        assert!(got[1].starts_with("a: ") && got[2].starts_with("a: "));
    }

    #[test]
    fn newer_schema_keeps_known_rules() {
        let text = format!(
            "{}  - id: future\n    kind: ordering\n    from: {{ source: A.md, quote: q }}\n    level: shadow\n",
            action("").replace("ratchet: 1", "ratchet: 2")
        );
        let parsed = parse(&text);
        assert_eq!(parsed.plan.version, 2);
        assert_eq!(parsed.plan.rules.len(), 1);
        assert_eq!(parsed.warnings.len(), 2);
        assert!(parsed.warnings[1].message.contains("skipped (newer schema)"));
    }

    #[test]
    fn writer_round_trips() {
        let rules = parse(EXAMPLE).plan.rules;
        let text = render_checks(&rules, &[String::from("\"Name classes after the domain\" -> judgment rule")]);
        assert_eq!(parse(&text).plan.rules, rules, "{text}");
        assert!(text.starts_with("ratchet: 1\nchecks:\n  - id: pnpm-only\n    kind: action\n    from: { source: .claude/skills/ts-service/SKILL.md, quote: \"Never run npm, npx or yarn.\" }\n    level: enforce\n    match: { program: [npm, npx, yarn] }\n"));
        assert!(text.ends_with("\n# Left as prose (no check): \"Name classes after the domain\" -> judgment rule\n"));
        assert_eq!(render_checks(&rules, &[]), render_checks(&rules, &[]));
        assert_eq!(render_checks(&[], &[]), "ratchet: 1\nchecks: []\n");
        assert!(parse(&render_checks(&[], &[])).plan.rules.is_empty());
    }

    #[test]
    fn writer_quotes_awkward_strings() {
        let mut rules = parse(&action("    tests: { match: [\"npm i\"], no_match: [\"pnpm i\"] }\n")).plan.rules;
        let rule = &mut rules[0];
        rule.id = "007".into();
        rule.from.source = "docs/my guide: v2.md".into();
        rule.from.quote = "Say \"no\" to npm\\yarn #always".into();
        rule.message = "line one\nline two\t{{program}} é \u{2028}".into();
        rule.fix = Some("true".into());
        rule.demote_reason = Some("it's: noisy".into());
        if let RuleSpec::Action(a) = &mut rule.spec {
            a.matcher.program = vec!["true".into(), "0007".into(), "n".into(), "a,b".into(), ".5".into()];
            a.matcher.pattern = Some(r"\bnpm\s+(i|install)\b".into());
            a.suggest.insert("*".into(), "pnpm {{args}}".into());
        }
        rule.tests = Fixtures::Action { matching: vec!["npm i 'a b'".into(), "".into()], no_match: vec!["- x".into()] };
        let text = render_checks(&rules, &[]);
        assert_eq!(parse(&text).plan.rules, rules, "{text}");
    }

    #[test]
    fn set_level_edits_one_line() {
        let promoted = set_level(EXAMPLE, "no-module-mocking", Level::Enforce, None).unwrap();
        let changed: Vec<(&str, &str)> = EXAMPLE.lines().zip(promoted.lines()).filter(|(a, b)| a != b).collect();
        assert_eq!(changed, [("    level: warn", "    level: enforce")]);
        assert_eq!(EXAMPLE.lines().count(), promoted.lines().count());
        assert_eq!(parse(&promoted).plan.rule("no-module-mocking").unwrap().level, Level::Enforce);

        let demoted = set_level(EXAMPLE, "pnpm-only", Level::Warn, Some("too many \"false\" hits")).unwrap();
        assert!(
            demoted
                .replace("\r\n", "\n")
                .contains("    level: warn\n    reason: \"too many \\\"false\\\" hits\"\n    match: { program: [npm, npx, yarn] }      # basename")
        );
        let rule = parse(&demoted).plan.rule("pnpm-only").unwrap().clone();
        assert_eq!((rule.level, rule.demote_reason.as_deref()), (Level::Warn, Some("too many \"false\" hits")));

        // A second demotion replaces the reason; a promotion removes it.
        let again = set_level(&demoted, "pnpm-only", Level::Shadow, Some("still noisy")).unwrap();
        assert_eq!(again.matches("reason:").count(), 1);
        assert!(again.replace("\r\n", "\n").contains("    level: shadow\n    reason: \"still noisy\"\n"));
        let back = set_level(&again, "pnpm-only", Level::Enforce, None).unwrap();
        assert_eq!(back, EXAMPLE);
    }

    /// Between `'` an apostrophe is written twice, and is one value with
    /// what follows it.
    #[test]
    fn set_level_replaces_a_quoted_reason_with_an_apostrophe() {
        for old in ["'it''s noisy'", "'''quoted'''", "''''", "'noisy'", "\"it's \\\"noisy\\\"\""] {
            let text = action("").replace("level: shadow", &format!("level: shadow\n    reason: {old} # since May"));
            let edited = set_level(&text, "pnpm-only", Level::Shadow, Some("why")).unwrap_or_else(|e| panic!("{old}: {e}"));
            assert_eq!(edited, text.replace(old, "\"why\""));
        }
        assert_eq!(key_value("id: 'it''s' # x\n", "id"), Some((4..11, String::from("it's"))));
        assert_eq!(key_value("id: '' # x\n", "id"), Some((4..6, String::new())));
        assert_eq!(key_value("id: 'open''\n", "id"), None);
    }

    #[test]
    fn set_level_keeps_comments_and_handles_layouts() {
        let text = "ratchet: 1\nchecks:\n- level: \"shadow\"   # start quiet\n  kind: action\n  id: 'a'\n  from: { source: A.md, quote: q }\n  match: { program: [npm] }\n  message: |\n    level: enforce\n  tests: { match: [\"npm i\"], no_match: [\"pnpm i\"] }\n- id: b\n  kind: action\n  from: { source: A.md, quote: q }\n  level: shadow\n  match: { program: [yarn] }\n  message: m";
        let out = set_level(text, "a", Level::Warn, Some("r")).unwrap();
        assert!(out.starts_with("ratchet: 1\nchecks:\n- level: warn   # start quiet\n  reason: \"r\"\n  kind: action\n"));
        assert!(out.contains("    level: enforce\n"));
        let out = set_level(text, "b", Level::Shadow, Some("r")).unwrap();
        assert!(out.ends_with("  level: shadow\n  reason: \"r\"\n  match: { program: [yarn] }\n  message: m"));
    }

    /// Review finding: one invalid check made the whole file unusable for
    /// the hooks.
    #[test]
    fn lenient_parse_skips_only_the_invalid_check() {
        let bad = "  - id: broken\n    kind: action\n    from: { source: A.md, quote: q }\n    level: enforce\n    match: { program: [yarn] }\n    message: m\n";
        let text = format!("{}{bad}", action(""));
        // Strict: the missing fixtures of `broken` reject the file.
        assert!(parse_checks(text.as_bytes()).is_err());
        let (parsed, skipped) = parse_checks_lenient(text.as_bytes()).unwrap();
        assert_eq!(parsed.plan.rules.len(), 1);
        assert_eq!(parsed.plan.rules[0].id, "pnpm-only");
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].rule_id.as_deref(), Some("broken"));
        assert!(skipped[0].message.contains("needs at least one passing and one failing fixture"));
        // A valid file has nothing skipped; a broken document is still an error.
        assert!(parse_checks_lenient(action("").as_bytes()).unwrap().1.is_empty());
        assert!(parse_checks_lenient(b"ratchet: 1\nchecks: 3\n").is_err());
        assert!(parse_checks_lenient(b"checks: [").is_err());
    }

    #[test]
    fn freshness_require_takes_capture_exit_and_max_blocks() {
        let with = |extra: &str| {
            EXAMPLE.replace(
                "require: { commands: [\"pnpm test\"], accept_scoped: false }",
                &format!("require: {{ commands: [\"pnpm test\"], accept_scoped: false{extra} }}"),
            )
        };
        let plan = parse(&with(", capture_exit: true, max_blocks: 4")).plan;
        let spec = plan.rule("tests-fresh").unwrap().freshness().unwrap().clone();
        assert!(spec.capture_exit);
        assert_eq!(spec.max_blocks, Some(4));
        // Written back and read again.
        let rendered = render_checks(&plan.rules, &[]);
        assert!(rendered.contains("accept_scoped: false, capture_exit: true, max_blocks: 4 }"), "{rendered}");
        assert_eq!(parse(&rendered).plan.rule("tests-fresh").unwrap().freshness(), Some(&spec));
        // Defaults.
        let plain = parse(&with("")).plan.rule("tests-fresh").unwrap().freshness().unwrap().clone();
        assert_eq!((plain.capture_exit, plain.max_blocks), (false, None));
        for bad in [", max_blocks: 0", ", max_blocks: 6", ", max_blocks: two", ", max_blocks: 2.5"] {
            let errs = errors(&with(bad));
            assert!(errs[0].contains("`require.max_blocks` must be a whole number from 1 to 5"), "{bad}: {errs:?}");
        }
        assert!(!errors(&with(", capture_exit: maybe")).is_empty());
    }

    /// Review finding: the "at most warn" cap of a hedged sentence was only
    /// printed, never stored or applied.
    #[test]
    fn max_level_caps_the_level() {
        let fixtures = "    tests:\n      match: [\"npm i\"]\n      no_match: [\"pnpm i\"]\n";
        let capped = format!("{}    max_level: warn\n{fixtures}", action(""));
        let plan = parse(&capped).plan;
        assert_eq!(plan.rules[0].max_level, Some(Level::Warn));
        let warn = set_level(&capped, "pnpm-only", Level::Warn, None).unwrap();
        let err = set_level(&warn, "pnpm-only", Level::Enforce, None).unwrap_err();
        assert!(err.message.contains("level `enforce` is above `max_level: warn`"), "{err}");
        let by_hand = warn.replace("    level: warn\n", "    level: enforce\n");
        assert!(errors(&by_hand)[0].contains("above `max_level: warn`"));
        assert!(errors(&format!("{}    max_level: loud\n", action("")))[0].contains("unknown max_level `loud`"));
        // Written back in place, after `level`.
        let rendered = render_checks(&plan.rules, &[]);
        assert!(rendered.contains("    level: shadow\n    max_level: warn\n"), "{rendered}");
        assert_eq!(parse(&rendered).plan.rules[0].max_level, Some(Level::Warn));
    }

    #[test]
    fn set_level_errors() {
        let unknown = set_level(EXAMPLE, "nope", Level::Warn, None).unwrap_err();
        assert_eq!(unknown.to_string(), "nope: no check with this id in checks.yaml");
        let no_fixtures = set_level(&action(""), "pnpm-only", Level::Enforce, None).unwrap_err();
        assert!(no_fixtures.message.contains("needs at least one passing and one failing fixture"));
        let flow = "ratchet: 1\nchecks:\n  - { id: a, kind: action, from: { source: A.md, quote: q }, level: shadow, match: { program: [npm] }, message: m }\n";
        assert!(set_level(flow, "a", Level::Shadow, None).unwrap_err().message.contains("by hand"));
        assert!(set_level("nonsense: [", "a", Level::Shadow, None).is_err());
    }

    #[test]
    fn gaps_2_5_6_checks_yaml_parse_validate_and_round_trip() {
        let yaml = r#"ratchet: 1
checks:
  - id: strict-shell
    kind: action
    from: { source: CLAUDE.md, quote: "Never use npm." }
    level: enforce
    on_opaque: deny
    fail_closed: true
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }

  - id: no-secret-reads
    kind: action
    from: { source: CLAUDE.md, quote: "Never read secrets." }
    level: enforce
    scope: { exclude: ["**/.env.example"] }
    match: { read: ["**/.env*", "secrets/**"] }
    message: "Do not read {{file}}."
    tests: { match: [".env"], no_match: [".env.example"] }

  - id: no-prod-mcp
    kind: action
    from: { source: CLAUDE.md, quote: "Never drop prod tables." }
    level: ask
    match: { tool: ["mcp__prod__*"], pattern: "DROP\\s+TABLE" }
    message: "Approval required for {{tool}}."
    tests: { match: ["mcp__prod__sql"], no_match: ["mcp__dev__sql"] }

  - id: no-aws-keys
    kind: action
    from: { source: CLAUDE.md, quote: "No hardcoded AWS keys." }
    level: enforce
    match: { write: ["src/**"], content_pattern: "AKIA[0-9A-Z]{16}" }
    message: "Hardcoded key in {{file}}."
    tests: { match: ["src/a.ts"], no_match: ["docs/a.md"] }

  - id: clippy-check
    kind: artifact
    from: { source: CLAUDE.md, quote: "Clippy must pass." }
    level: enforce
    scope: { paths: ["**/*.rs"] }
    check: { command: { run: "cargo clippy -- -D warnings", timeout_secs: 45 } }
    message: "Clippy failed."

  - id: fmt-check
    kind: artifact
    from: { source: CLAUDE.md, quote: "Format must pass." }
    level: shadow
    check: { command: "cargo fmt --check" }
"#;
        let parsed = parse(yaml);
        assert!(parsed.warnings.is_empty(), "{:?}", parsed.warnings);
        let plan = &parsed.plan;
        assert!(plan.has_fail_closed());
        assert_eq!(plan.effective_opaque_policy(), OpaquePolicy::Deny);
        assert!(plan.has_read_rules());
        assert!(plan.has_tool_rules());
        assert!(plan.has_write_content_rules());

        let strict = plan.rule("strict-shell").unwrap();
        assert_eq!(strict.on_opaque, OpaquePolicy::Deny);
        assert!(strict.fail_closed);

        let read_r = plan.rule("no-secret-reads").unwrap();
        assert!(read_r.action().unwrap().matcher.is_path_read());

        let tool_r = plan.rule("no-prod-mcp").unwrap();
        assert!(tool_r.action().unwrap().matcher.is_tool_match());
        assert_eq!(tool_r.action().unwrap().matcher.pattern.as_deref(), Some(r"DROP\s+TABLE"));

        let content_r = plan.rule("no-aws-keys").unwrap();
        assert_eq!(content_r.action().unwrap().matcher.content_pattern.as_deref(), Some("AKIA[0-9A-Z]{16}"));

        let clippy = plan.rule("clippy-check").unwrap();
        assert!(clippy.is_supported());
        assert_eq!(
            clippy.artifact(),
            Some(&ArtifactCheck::Command(CommandCheck {
                command: "cargo clippy -- -D warnings".into(),
                timeout_secs: Some(45),
            }))
        );

        let fmt = plan.rule("fmt-check").unwrap();
        assert_eq!(
            fmt.artifact(),
            Some(&ArtifactCheck::Command(CommandCheck {
                command: "cargo fmt --check".into(),
                timeout_secs: None,
            }))
        );

        // Writer round-trips every new field cleanly.
        let rendered = render_checks(&plan.rules, &[]);
        assert_eq!(parse(&rendered).plan.rules, plan.rules, "{rendered}");

        // Validation rejects invalid values/combinations.
        assert_error(&action("    on_opaque: maybe\n"), "unknown on_opaque `maybe`");
        assert_error(&action("    fail_closed: yes\n"), "`fail_closed` must be `true` or `false`");
        assert_error(&action("    locked: yes\n"), "`locked` must be `true` or `false`");
        assert_error(&action("    locked: \"true\"\n"), "`locked` must be `true` or `false`");

        // `locked: true | false` parses and round-trips cleanly.
        let locked_parsed = parse(&action("    locked: true\n"));
        assert!(locked_parsed.plan.rules[0].locked);
        let locked_rendered = render_checks(&locked_parsed.plan.rules, &[]);
        assert!(locked_rendered.contains("locked: true\n"), "{locked_rendered}");
        assert_eq!(parse(&locked_rendered).plan.rules, locked_parsed.plan.rules);

        let unlocked_parsed = parse(&action("    locked: false\n"));
        assert!(!unlocked_parsed.plan.rules[0].locked);
        assert!(!render_checks(&unlocked_parsed.plan.rules, &[]).contains("locked:"));
        assert_error(
            &action("").replace("program: [npm]", "program: [npm], content_pattern: \"x\""),
            "`match.content_pattern` applies to path-write rules",
        );
        assert_error(
            &action("").replace("program: [npm]", "read: [\".env\"], tool: [\"mcp__*\"]"),
            "`match.read` cannot be combined",
        );
    }
}
