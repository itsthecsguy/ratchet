//! YAML frontmatter validation (E006) and zero-match glob detection (W108).

use std::collections::BTreeMap;

use ratchet_core::glob::FastGlob;
use ratchet_core::skill::{BlockRule, Code, Diagnostic, Pos, SkillFile, SKILL_FILE_NAME};

use super::facts::{Cached, REPO_INDEX_SKIP_DIRS};
use super::prose::{col_at, describes_repo, is_specimen};
use super::{block_pos, clip, rule_line, FrontmatterData, FrontmatterGlob, LintFile};

// ---------------------------------------------------------------------------
// E006 & W108: YAML frontmatter validation and zero-match glob detection
// ---------------------------------------------------------------------------

pub(super) fn is_skill_md_path(path: &str) -> bool {
    path.rsplit(['/', '\\']).next().unwrap_or(path) == SKILL_FILE_NAME
}

fn is_glob_frontmatter_key(key: &str) -> bool {
    matches!(key, "globs" | "paths" | "applyTo")
}

/// Strips a trailing `# comment` from a YAML value when preceded by whitespace
/// and outside single/double quotes.
fn strip_yaml_inline_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => {
                    return raw[..i].trim_end();
                }
                _ => {}
            }
        }
        i += 1;
    }
    raw.trim_end()
}

/// Parses a YAML top-level mapping key (`key:` or `"key":` or `'key':`),
/// returning `(unquoted_key, rest_after_colon, value_byte_offset_in_line)`.
fn parse_yaml_top_key(line: &str) -> Option<(String, &str, usize)> {
    let bytes = line.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == b'"' || bytes[0] == b'\'' {
        let quote = bytes[0];
        let mut i = 1;
        while i < bytes.len() {
            if quote == b'"' && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == quote {
                if quote == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                let key = &line[1..i];
                let after_q = &line[i + 1..];
                let ws = after_q.len() - after_q.trim_start_matches(' ').len();
                let rest = &after_q[ws..];
                if let Some(after_colon) = rest.strip_prefix(':') {
                    if after_colon.is_empty() || after_colon.starts_with([' ', '\t']) {
                        let key_str = key.trim();
                        if key_str.is_empty() {
                            return None;
                        }
                        let val_off = i + 1 + ws + 1;
                        return Some((key_str.to_owned(), after_colon, val_off));
                    }
                }
                return None;
            }
            i += 1;
        }
        return None;
    }

    // Plain key: find first `:` followed by whitespace or end-of-line.
    for (idx, b) in bytes.iter().enumerate() {
        if *b == b':' && (idx + 1 == bytes.len() || matches!(bytes[idx + 1], b' ' | b'\t')) {
            let key = line[..idx].trim_end();
            if key.is_empty() {
                return None;
            }
            // Plain frontmatter keys must be clean YAML key tokens (no spaces, no leading indicator chars).
            if !key
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'/'))
                || matches!(key.as_bytes()[0], b'-' | b'.')
            {
                return None;
            }
            return Some((key.to_owned(), &line[idx + 1..], idx + 1));
        }
    }
    None
}

/// The key of a `key: value` line that is YAML with a plain (unquoted) key,
/// whatever characters it has.
fn plain_yaml_key(line: &str) -> Option<&str> {
    let end = line.find(": ").or_else(|| line.strip_suffix(':').map(str::len))?;
    let key = line[..end].trim_end();
    let first = key.chars().next()?;
    // The characters a plain scalar cannot start with, except that `-`,
    // `?` and `:` can when no space follows.
    let indicator = matches!(first, ',' | '[' | ']' | '{' | '}' | '#' | '&' | '*' | '!' | '|' | '>' | '\'' | '"' | '%' | '@' | '`')
        || matches!(first, '-' | '?' | ':') && !key[1..].starts_with(|c: char| !c.is_whitespace());
    (!indicator && !key.contains(" #")).then_some(key)
}

fn is_block_scalar_header(val: &str) -> bool {
    let mut chars = val.chars();
    let Some(first) = chars.next() else { return false };
    if first != '|' && first != '>' {
        return false;
    }
    let rest: String = chars.collect();
    if rest.is_empty() {
        return true;
    }
    // Optional chomping indicator (`-` or `+`) and/or single indent digit (`1`..=`9`).
    let mut saw_chomp = false;
    let mut saw_digit = false;
    for c in rest.chars() {
        if matches!(c, '-' | '+') && !saw_chomp {
            saw_chomp = true;
        } else if ('1'..='9').contains(&c) && !saw_digit {
            saw_digit = true;
        } else {
            return false;
        }
    }
    true
}

/// A value that goes on below the line it starts on.
struct OpenValue {
    /// The quote that closes it; `None` for a block scalar.
    quote: Option<char>,
    pos: Pos,
    /// It goes on for as long as the lines are indented deeper than this;
    /// `None` for the value of a top-level key in quotes, which ends at its
    /// quote only.
    deeper_than: Option<usize>,
}

/// The value a nested line (`key: value`, `- value`, `- key: value`) starts
/// and does not finish: a block scalar, or a string without its closing
/// quote. A line that starts with the quote itself may be the middle of a
/// plain value, where a quote is text.
fn left_open(raw_line: &str, line_no: u32) -> Option<OpenValue> {
    let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
    let line = raw_line.trim_end();
    let mut at = indent;
    // The last `-` of the line, and then the key after it.
    let mut parent = None;
    let mut dashes = 0;
    while let Some(rest) = line[at..].strip_prefix("- ") {
        dashes += 1;
        parent = Some(at);
        at = line.len() - rest.trim_start().len();
    }
    let key = parse_yaml_top_key(&line[at..]);
    if let Some((_, after_colon, _)) = key {
        parent = Some(at);
        at = line.len() - after_colon.trim_start().len();
    }
    let value = strip_yaml_inline_comment(&line[at..]);
    let pos = Pos::new(line_no, col_at(raw_line, at));
    if is_block_scalar_header(value) {
        return Some(OpenValue { quote: None, pos, deeper_than: Some(parent?) });
    }
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    // Nothing is said of a `- key: "value` or a `- - "value` left open, so
    // they are not followed.
    let open = dashes + usize::from(key.is_some()) == 1 && scan_quoted_scalar(value, quote).is_none();
    open.then_some(OpenValue { quote: Some(quote), pos, deeper_than: parent })
}

/// Inspects a quoted scalar starting with `quote` (`"` or `'`).
/// Returns `Some((unquoted, trailing))` when closed on the same line,
/// `None` when unclosed on this line (potential multi-line quoted scalar).
fn scan_quoted_scalar(val: &str, quote: char) -> Option<(String, &str)> {
    let bytes = val.as_bytes();
    let q = quote as u8;
    let mut i = 1;
    let mut out = String::new();
    while i < bytes.len() {
        if q == b'"' && bytes[i] == b'\\' {
            if let Some(&next) = bytes.get(i + 1) {
                match next {
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    _ => {
                        // Not one YAML has; the character may be longer
                        // than a byte.
                        let ch = val[i + 1..].chars().next()?;
                        out.push('\\');
                        out.push(ch);
                        i += 1 + ch.len_utf8();
                        continue;
                    }
                }
                i += 2;
                continue;
            }
            return None;
        }
        if bytes[i] == q {
            if q == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                out.push('\'');
                i += 2;
                continue;
            }
            return Some((out, &val[i + 1..]));
        }
        let ch = val[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

/// The first character after a backslash in a double-quoted `val` that no
/// YAML escape starts with. An ASCII one is let through: `"\d+"` and
/// `"app/\[id\]"` are common, and tell what was meant.
fn unknown_escape(val: &str) -> Option<char> {
    let mut chars = val.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(escaped) = chars.next().filter(|c| !c.is_ascii()) {
                return Some(escaped);
            }
        }
    }
    None
}

/// Updates flow collection bracket/brace nesting depth across `text` outside quotes.
/// Returns `Err(())` on unmatched closing `]` / `}`.
fn update_flow_depth(text: &str, mut depth: usize) -> Result<usize, ()> {
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => break,
                b'[' | b'{' => depth += 1,
                b']' | b'}' => {
                    depth = depth.checked_sub(1).ok_or(())?;
                }
                _ => {}
            }
        }
        i += 1;
    }
    Ok(depth)
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(first) = trimmed.chars().next().filter(|c| *c == '"' || *c == '\'') {
        if let Some((inner, trailing)) = scan_quoted_scalar(trimmed, first) {
            if trailing.trim().is_empty() {
                return inner;
            }
        }
    }
    trimmed.to_owned()
}

/// Splits a comma-separated glob list outside `{...}` brace groups and quotes.
fn split_glob_items(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || matches!(trimmed, "[]" | "null" | "~") {
        return Vec::new();
    }
    // Strip outer flow array brackets `[...]` or outer quotes around the full list.
    let inner = if let Some(s) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        s.to_owned()
    } else {
        unquote_yaml_scalar(trimmed)
    };
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut brace_depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if let Some(ch) = inner[i..].strip_prefix('\\').and_then(|rest| rest.chars().next()) {
                cur.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == b'"' {
                in_double = false;
            } else {
                let ch = inner[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
                continue;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    cur.push('\'');
                    i += 2;
                    continue;
                }
                in_single = false;
            } else {
                let ch = inner[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
                continue;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'{' => {
                    brace_depth += 1;
                    cur.push('{');
                }
                b'}' => {
                    brace_depth = brace_depth.saturating_sub(1);
                    cur.push('}');
                }
                b',' if brace_depth == 0 => {
                    let item = unquote_yaml_scalar(&cur);
                    if !item.is_empty() {
                        out.push(item);
                    }
                    cur.clear();
                }
                _ => {
                    let ch = inner[i..].chars().next().unwrap();
                    cur.push(ch);
                    i += ch.len_utf8();
                    continue;
                }
            }
        }
        i += 1;
    }
    let item = unquote_yaml_scalar(&cur);
    if !item.is_empty() {
        out.push(item);
    }
    out
}

fn has_unquoted_colon_space(plain: &str) -> bool {
    let bytes = plain.as_bytes();
    if bytes.ends_with(b":") {
        return true;
    }
    bytes.windows(2).any(|w| w[0] == b':' && matches!(w[1], b' ' | b'\t'))
}

/// Validates YAML frontmatter (E006) and extracts `globs:` / `paths:` / `applyTo:`
/// patterns (for W108).
pub(super) fn parse_frontmatter(path: &str, text: &str) -> FrontmatterData {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines: Vec<&str> = text
        .split_inclusive('\n')
        .map(|l| l.strip_suffix('\n').unwrap_or(l).strip_suffix('\r').unwrap_or(l))
        .collect();
    let Some(first) = lines.first() else {
        return FrontmatterData::default();
    };
    if first.trim_end() != "---" {
        return FrontmatterData::default();
    }

    let close_idx = lines
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, l)| matches!(l.trim_end(), "---" | "..."))
        .map(|(i, _)| i);

    let Some(close_idx) = close_idx else {
        return FrontmatterData {
            errors: vec![Diagnostic::new(
                Code::E006,
                path,
                Pos::new(1, 1),
                "unclosed YAML frontmatter block (missing closing `---`)",
            )
            .with_hint("add a closing `---` line at the end of the frontmatter block")],
            globs: Vec::new(),
        };
    };

    let mut errors = Vec::new();
    let mut globs = Vec::new();
    let mut seen_keys: BTreeMap<String, u32> = BTreeMap::new();
    let mut key_has_value: BTreeMap<String, bool> = BTreeMap::new();
    let mut current_key: Option<(String, u32)> = None;
    let mut current_key_inline_empty = false;
    // The key has a value without quotes on its own line.
    let mut current_key_plain = false;
    let mut open_value: Option<OpenValue> = None;
    let mut flow_depth = 0usize;
    let mut flow_open_line = 0u32;
    let mut flow_open_col = 1u32;
    let mut flow_accum = String::new();
    let mut has_parse_error = false;

    for (idx, &raw_line) in lines[1..close_idx].iter().enumerate() {
        let line_no = (idx + 2) as u32;
        if raw_line.starts_with('\t') {
            errors.push(
                Diagnostic::new(
                    Code::E006,
                    path,
                    Pos::new(line_no, 1),
                    "invalid YAML frontmatter: tabs are not allowed for indentation",
                )
                .with_hint("replace leading tabs with spaces"),
            );
            has_parse_error = true;
            continue;
        }
        let indent = raw_line.bytes().take_while(|&b| b == b' ').count();
        let trimmed = raw_line[indent..].trim_end();

        if let Some(open) = open_value.as_ref() {
            if trimmed.is_empty() {
                continue;
            }
            if open.deeper_than.is_some_and(|least| indent <= least) {
                if open.quote.is_some() {
                    errors.push(Diagnostic::new(Code::E006, path, open.pos, "malformed YAML frontmatter: unclosed quoted string"));
                    has_parse_error = true;
                }
                open_value = None;
            }
        }

        if let Some(open) = open_value.as_ref() {
            let Some(q) = open.quote else {
                if let Some((ref k, _)) = current_key {
                    key_has_value.insert(k.clone(), true);
                }
                continue;
            };
            // Look for matching closing quote on this continuation line.
            let fake = format!("{q}{trimmed}");
            if let Some((_, trailing)) = scan_quoted_scalar(&fake, q) {
                open_value = None;
                let rest = strip_yaml_inline_comment(trailing).trim();
                if !rest.is_empty() {
                    errors.push(Diagnostic::new(
                        Code::E006,
                        path,
                        Pos::new(line_no, indent as u32 + 1),
                        "malformed YAML frontmatter: unexpected content after closing quote",
                    ));
                    has_parse_error = true;
                }
                if let Some((ref k, _)) = current_key {
                    key_has_value.insert(k.clone(), true);
                }
            }
            continue;
        }

        if flow_depth > 0 {
            let clean = strip_yaml_inline_comment(trimmed);
            match update_flow_depth(clean, flow_depth) {
                Ok(next) => {
                    flow_depth = next;
                    if let Some((ref k, _)) = current_key {
                        if is_glob_frontmatter_key(k) {
                            flow_accum.push(' ');
                            flow_accum.push_str(clean);
                            if flow_depth == 0 {
                                for pat in split_glob_items(&flow_accum) {
                                    globs.push(FrontmatterGlob {
                                        key: k.clone(),
                                        pattern: pat,
                                        line: flow_open_line,
                                        col: flow_open_col,
                                    });
                                }
                                flow_accum.clear();
                            }
                        }
                        if !clean.trim_matches(['[', ']', '{', '}', ',', ' ']).is_empty() {
                            key_has_value.insert(k.clone(), true);
                        }
                    }
                }
                Err(()) => {
                    errors.push(Diagnostic::new(
                        Code::E006,
                        path,
                        Pos::new(line_no, indent as u32 + 1),
                        "malformed YAML frontmatter: unmatched closing bracket or brace",
                    ));
                    flow_depth = 0;
                    flow_accum.clear();
                    has_parse_error = true;
                }
            }
            continue;
        }

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let is_item = trimmed == "-" || trimmed.starts_with("- ");
        // Below `description: text` a dash is a part of the text.
        let is_text = is_item && current_key_plain;
        if current_key.is_some() && !is_text && (indent > 0 || (is_item && current_key_inline_empty)) {
            open_value = left_open(raw_line, line_no);
            if open_value.is_some() {
                continue;
            }
        }

        if indent == 0 {
            // YAML allows indent-0 block sequence items immediately under an empty-value key.
            if is_item {
                if let Some((ref k, _)) = current_key {
                    if current_key_inline_empty {
                        let item_raw = trimmed.strip_prefix('-').unwrap_or("").trim_start();
                        let item = strip_yaml_inline_comment(item_raw).trim();
                        if !item.is_empty() {
                            key_has_value.insert(k.clone(), true);
                            if is_glob_frontmatter_key(k) {
                                let item_col = col_at(raw_line, raw_line.len() - item_raw.len());
                                for pat in split_glob_items(item) {
                                    globs.push(FrontmatterGlob {
                                        key: k.clone(),
                                        pattern: pat,
                                        line: line_no,
                                        col: item_col,
                                    });
                                }
                            }
                        }
                        continue;
                    }
                }
                errors.push(Diagnostic::new(
                    Code::E006,
                    path,
                    Pos::new(line_no, 1),
                    "invalid YAML frontmatter: expected a `key: value` mapping entry, found sequence item",
                ));
                has_parse_error = true;
                continue;
            }

            let Some((key, after_colon, val_off)) = parse_yaml_top_key(trimmed) else {
                errors.push(match plain_yaml_key(trimmed) {
                    // YAML, and still no key of a guidance file: mostly a
                    // slip (`allowed tools` for `allowed-tools`).
                    Some(key) => Diagnostic::new(
                        Code::E006,
                        path,
                        Pos::new(line_no, 1),
                        format!("unsupported frontmatter key: `{}`", clip(key, 80)),
                    )
                    .with_hint("a frontmatter key is made of letters, digits, `_`, `-`, `.` and `/`, such as `allowed-tools`"),
                    None => Diagnostic::new(
                        Code::E006,
                        path,
                        Pos::new(line_no, 1),
                        format!("malformed YAML frontmatter line: `{}`", clip(trimmed, 80)),
                    ),
                });
                has_parse_error = true;
                continue;
            };

            if let Some(&first_line) = seen_keys.get(&key) {
                errors.push(
                    Diagnostic::new(
                        Code::E006,
                        path,
                        Pos::new(line_no, 1),
                        format!("duplicate frontmatter key `{key}` (first defined at line {first_line})"),
                    )
                    .with_hint(format!("remove or merge the duplicate `{key}` key")),
                );
            } else {
                seen_keys.insert(key.clone(), line_no);
            }

            let after_trimmed_start = after_colon.trim_start();
            let val_col = col_at(raw_line, val_off + (after_colon.len() - after_trimmed_start.len()));
            let val = strip_yaml_inline_comment(after_trimmed_start).trim();

            current_key = Some((key.clone(), line_no));
            current_key_plain = !val.is_empty() && !is_block_scalar_header(val) && !val.starts_with(['"', '\'', '[', '{']);
            if val.is_empty() {
                current_key_inline_empty = true;
                key_has_value.entry(key).or_insert(false);
            } else if is_block_scalar_header(val) {
                current_key_inline_empty = false;
                open_value = Some(OpenValue { quote: None, pos: Pos::new(line_no, val_col), deeper_than: Some(0) });
                key_has_value.entry(key).or_insert(false);
            } else {
                current_key_inline_empty = false;
                if let Some(q) = val.chars().next().filter(|c| *c == '"' || *c == '\'') {
                    match scan_quoted_scalar(val, q) {
                        Some((inner, trailing)) => {
                            let rest = strip_yaml_inline_comment(trailing).trim();
                            if !rest.is_empty() {
                                errors.push(Diagnostic::new(
                                    Code::E006,
                                    path,
                                    Pos::new(line_no, val_col),
                                    "malformed YAML frontmatter: unexpected content after closing quote",
                                ));
                                has_parse_error = true;
                            } else if let Some(ch) = Some(q).filter(|q| *q == '"').and_then(|_| unknown_escape(val)) {
                                errors.push(
                                    Diagnostic::new(
                                        Code::E006,
                                        path,
                                        Pos::new(line_no, val_col),
                                        format!("malformed YAML frontmatter: `\\{ch}` is not an escape in a double-quoted string"),
                                    )
                                    .with_hint(format!("write `{ch}` without the backslash, or `\\\\` for a backslash")),
                                );
                                has_parse_error = true;
                            } else {
                                if !inner.trim().is_empty() {
                                    key_has_value.insert(key.clone(), true);
                                } else {
                                    key_has_value.entry(key.clone()).or_insert(false);
                                }
                                if is_glob_frontmatter_key(&key) {
                                    for pat in split_glob_items(val) {
                                        globs.push(FrontmatterGlob {
                                            key: key.clone(),
                                            pattern: pat,
                                            line: line_no,
                                            col: val_col,
                                        });
                                    }
                                }
                            }
                        }
                        None => {
                            open_value = Some(OpenValue { quote: Some(q), pos: Pos::new(line_no, 1), deeper_than: None });
                            key_has_value.entry(key).or_insert(false);
                        }
                    }
                } else if val.starts_with(['[', '{']) {
                    match update_flow_depth(val, 0) {
                        Ok(0) => {
                            let non_empty = !matches!(val, "[]" | "{}");
                            if non_empty {
                                key_has_value.insert(key.clone(), true);
                            } else {
                                key_has_value.entry(key.clone()).or_insert(false);
                            }
                            if is_glob_frontmatter_key(&key) {
                                for pat in split_glob_items(val) {
                                    globs.push(FrontmatterGlob {
                                        key: key.clone(),
                                        pattern: pat,
                                        line: line_no,
                                        col: val_col,
                                    });
                                }
                            }
                        }
                        Ok(depth) => {
                            flow_depth = depth;
                            flow_open_line = line_no;
                            flow_open_col = val_col;
                            if is_glob_frontmatter_key(&key) {
                                flow_accum = val.to_owned();
                            }
                            key_has_value.entry(key).or_insert(false);
                        }
                        Err(()) => {
                            errors.push(Diagnostic::new(
                                Code::E006,
                                path,
                                Pos::new(line_no, val_col),
                                "malformed YAML frontmatter: unmatched closing bracket or brace",
                            ));
                            has_parse_error = true;
                        }
                    }
                } else {
                    if has_unquoted_colon_space(val) {
                        errors.push(
                            Diagnostic::new(
                                Code::E006,
                                path,
                                Pos::new(line_no, val_col),
                                format!("malformed YAML frontmatter: unquoted `:` in `{key}` value"),
                            )
                            .with_hint(format!("wrap the `{key}` value in double quotes")),
                        );
                        has_parse_error = true;
                        continue;
                    }
                    let is_null = matches!(val, "null" | "Null" | "NULL" | "~");
                    if !is_null {
                        key_has_value.insert(key.clone(), true);
                    } else {
                        key_has_value.entry(key.clone()).or_insert(false);
                    }
                    if is_glob_frontmatter_key(&key) && !is_null {
                        for pat in split_glob_items(val) {
                            globs.push(FrontmatterGlob {
                                key: key.clone(),
                                pattern: pat,
                                line: line_no,
                                col: val_col,
                            });
                        }
                    }
                }
            }
        } else {
            // Indented line (`indent > 0`): list item, nested mapping, or continuation.
            let Some((ref k, _)) = current_key else {
                errors.push(Diagnostic::new(
                    Code::E006,
                    path,
                    Pos::new(line_no, indent as u32 + 1),
                    "invalid YAML frontmatter: unexpected indentation before any key",
                ));
                has_parse_error = true;
                continue;
            };
            if is_item {
                let item_raw = trimmed.strip_prefix('-').unwrap_or("").trim_start();
                let item = strip_yaml_inline_comment(item_raw).trim();
                if !item.is_empty() {
                    key_has_value.insert(k.clone(), true);
                    if is_glob_frontmatter_key(k) {
                        let item_col = col_at(raw_line, raw_line.len() - item_raw.len());
                        for pat in split_glob_items(item) {
                            globs.push(FrontmatterGlob {
                                key: k.clone(),
                                pattern: pat,
                                line: line_no,
                                col: item_col,
                            });
                        }
                    }
                }
            } else {
                // Nested key-value or folded continuation line.
                key_has_value.insert(k.clone(), true);
            }
        }
    }

    if let Some(open) = open_value.filter(|open| open.quote.is_some()) {
        errors.push(Diagnostic::new(Code::E006, path, open.pos, "malformed YAML frontmatter: unclosed quoted string"));
        has_parse_error = true;
    }
    if flow_depth > 0 {
        errors.push(Diagnostic::new(
            Code::E006,
            path,
            Pos::new(flow_open_line, flow_open_col),
            "malformed YAML frontmatter: unclosed flow collection",
        ));
        has_parse_error = true;
    }

    // `SKILL.md` with frontmatter must declare non-empty `name` and `description`.
    if is_skill_md_path(path) && !has_parse_error {
        if !key_has_value.get("name").copied().unwrap_or(false) {
            errors.push(
                Diagnostic::new(
                    Code::E006,
                    path,
                    Pos::new(1, 1),
                    "SKILL.md frontmatter is missing required `name` field",
                )
                .with_hint("add a non-empty `name:` field to the YAML frontmatter"),
            );
        }
        if !key_has_value.get("description").copied().unwrap_or(false) {
            errors.push(
                Diagnostic::new(
                    Code::E006,
                    path,
                    Pos::new(1, 1),
                    "SKILL.md frontmatter is missing required `description` field",
                )
                .with_hint("add a non-empty `description:` field to the YAML frontmatter"),
            );
        }
    }

    FrontmatterData { errors, globs }
}

/// Most patterns `expand_glob_braces` makes of one.
const MAX_GLOB_EXPANSIONS: usize = 32;

/// The patterns the `{a,b}` alternatives of `pattern` stand for; `None` when
/// there are more than `MAX_GLOB_EXPANSIONS`.
fn expand_glob_braces(pattern: &str) -> Option<Vec<String>> {
    let mut results = vec![pattern.to_owned()];
    let mut idx = 0;
    while idx < results.len() {
        let cur = results[idx].clone();
        let Some((open, close)) = find_brace_group(&cur) else {
            idx += 1;
            continue;
        };
        let prefix = &cur[..open];
        let inner = &cur[open + 1..close];
        let suffix = &cur[close + 1..];
        let mut alts = Vec::new();
        let mut start = 0usize;
        let mut depth = 0usize;
        for (i, ch) in inner.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    alts.push(&inner[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        alts.push(&inner[start..]);
        if alts.len() <= 1 {
            idx += 1;
            continue;
        }
        results.remove(idx);
        for alt in alts {
            if results.len() >= MAX_GLOB_EXPANSIONS {
                return None;
            }
            results.push(format!("{prefix}{alt}{suffix}"));
        }
    }
    Some(results)
}

fn find_brace_group(s: &str) -> Option<(usize, usize)> {
    let mut open = None;
    let mut depth = 0usize;
    let mut has_comma = false;
    for (i, ch) in s.char_indices() {
        match ch {
            '{' => {
                if depth == 0 {
                    open = Some(i);
                    has_comma = false;
                }
                depth += 1;
            }
            ',' if depth == 1 => has_comma = true,
            '}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    if let Some(o) = open {
                        if has_comma {
                            return Some((o, i));
                        }
                    }
                    open = None;
                }
            }
            _ => {}
        }
    }
    None
}

/// Matches one path segment against a single-segment glob (`*`, `?`, `[...]`).
fn glob_match_segment(pat: &str, seg: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let s: Vec<char> = seg.chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < s.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if pi < p.len() && p[pi] == '?' {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(&p, pi, s[si]) {
                if matched {
                    pi = next_pi;
                    si += 1;
                    continue;
                }
            }
            if let Some(sp) = star_pi {
                pi = sp + 1;
                star_si += 1;
                si = star_si;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negated = matches!(p[i], '!' | '^');
    if negated {
        i += 1;
    }
    let mut matched = false;
    let first = i;
    while i < p.len() {
        if p[i] == ']' && i > first {
            return Some((if negated { !matched } else { matched }, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            if p[i] <= ch && ch <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if p[i] == ch {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

/// Segment-level glob matching with `**` (zero or more segments), `*`, `?`, `[...]`.
fn glob_match_segments(pat_segs: &[Segment], path_segs: &[&str]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < path_segs.len() {
        if matches!(pat_segs.get(pi), Some(Segment::AnyDepth)) {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if pi < pat_segs.len() && pat_segs[pi].matches(path_segs[si]) {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while matches!(pat_segs.get(pi), Some(Segment::AnyDepth)) {
        pi += 1;
    }
    pi == pat_segs.len()
}

/// One segment of a glob, by what it takes to match it.
enum Segment {
    /// `**`: any number of path segments.
    AnyDepth,
    /// Text and `*`, compared byte by byte. In UTF-8 that is the same as
    /// character by character, and nothing is copied for it.
    Stars(String),
    /// With a `?` or a `[...]` (`glob_match_segment`).
    Classes(String),
}

impl Segment {
    fn new(text: &str) -> Segment {
        if text == "**" {
            Segment::AnyDepth
        } else if text.contains(['?', '[']) {
            Segment::Classes(text.to_owned())
        } else {
            Segment::Stars(text.to_owned())
        }
    }

    /// Does it match this one path segment?
    fn matches(&self, seg: &str) -> bool {
        match self {
            Segment::AnyDepth => true,
            Segment::Stars(pat) => stars_match(pat.as_bytes(), seg.as_bytes()),
            Segment::Classes(pat) => glob_match_segment(pat, seg),
        }
    }
}

/// `glob_match_segment` for a pattern of text and `*` only.
fn stars_match(pat: &[u8], seg: &[u8]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    // The last `*`, and where in `seg` the text after it is tried.
    let mut star: Option<(usize, usize)> = None;
    while si < seg.len() {
        if pat.get(pi) == Some(&b'*') {
            star = Some((pi, si));
            pi += 1;
        } else if pat.get(pi) == Some(&seg[si]) {
            pi += 1;
            si += 1;
        } else if let Some((at, from)) = star {
            star = Some((at, from + 1));
            pi = at + 1;
            si = from + 1;
        } else {
            return false;
        }
    }
    pat[pi..].iter().all(|b| *b == b'*')
}

/// Precompiled glob variants (brace-expanded) for fast matching against many files.
pub(super) struct CompiledGlob {
    /// The rule engine's own matcher, for what the variants cannot say: a
    /// backslash escape, a POSIX class, or too many alternatives. The
    /// variants are empty then.
    engine: Vec<FastGlob>,
    variants: Vec<Vec<Segment>>,
    /// Literal path when the normalized pattern has no glob metacharacters.
    literal: Option<String>,
}

impl CompiledGlob {
    pub(super) fn new(raw: &str, bare_matches_anywhere: bool) -> CompiledGlob {
        let mut pat = raw.trim().trim_start_matches("./").trim_start_matches('/').to_owned();
        if pat.ends_with('/') {
            pat.push_str("**");
        }
        let is_literal = !pat.contains(GLOB_CHARS);
        let literal = is_literal.then(|| pat.clone());
        let bare = bare_matches_anywhere && !pat.contains('/');
        let expanded = if pat.contains('\\') || pat.contains("[:") { None } else { expand_glob_braces(&pat) };
        let mut expanded = match expanded {
            Some(expanded) => expanded,
            None => {
                let mut engine: Vec<FastGlob> = FastGlob::new(&pat).into_iter().collect();
                if bare {
                    engine.extend(FastGlob::new(&format!("**/{pat}")));
                }
                if !engine.is_empty() {
                    return CompiledGlob { engine, variants: Vec::new(), literal };
                }
                // Not a glob for the engine either: its text.
                vec![pat.clone()]
            }
        };
        if bare {
            let extra: Vec<String> = expanded.iter().map(|e| format!("**/{e}")).collect();
            expanded.extend(extra);
        }
        let variants = expanded
            .into_iter()
            .map(|e| e.split('/').filter(|s| !s.is_empty()).map(Segment::new).collect())
            .collect();
        CompiledGlob { engine: Vec::new(), variants, literal }
    }

    pub(super) fn matches(&self, path: &str) -> bool {
        let path = path.strip_prefix("./").unwrap_or(path);
        if !self.engine.is_empty() {
            return self.engine.iter().any(|g| g.is_match(path));
        }
        let segs = || path.split('/').filter(|s| !s.is_empty());
        let (first, last) = (segs().next(), segs().next_back());
        // The first segment of the glob matches the first one of the path,
        // and the last one the last (`**` matches either). A glob is compared
        // with every file of a repository, and nearly all of them end here.
        let fits = |glob: Option<&Segment>, seg: Option<&str>| match (glob, seg) {
            (Some(glob), Some(seg)) => glob.matches(seg),
            _ => true,
        };
        let mut possible = self.variants.iter().filter(|v| fits(v.last(), last) && fits(v.first(), first)).peekable();
        if possible.peek().is_none() {
            return false;
        }
        let path_segs: Vec<&str> = segs().collect();
        possible.any(|v| glob_match_segments(v, &path_segs))
    }
}

/// Characters that make a glob, or a segment of one, more than its text.
const GLOB_CHARS: [char; 5] = ['*', '?', '[', '{', '\\'];

/// Extracts a concrete static directory prefix before the first wildcard, if any
/// (e.g. `src/legacy/**` -> `Some("src/legacy")`, `**/*.ts` -> `None`).
fn explicit_dir_prefix(raw: &str) -> Option<String> {
    let pat = raw.trim().trim_start_matches("./").trim_start_matches('/');
    let mut parts = Vec::new();
    for seg in pat.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg.contains(GLOB_CHARS) {
            break;
        }
        parts.push(seg);
    }
    // Require at least one `/` after the static prefix (or a trailing `/`) so
    // bare filenames like `Cargo.toml` aren't misread as directory prefixes,
    // while `src/legacy/**` -> `src/legacy` and `legacy/**` -> `legacy`.
    if parts.is_empty() {
        return None;
    }
    let prefix = parts.join("/");
    if pat.len() > prefix.len() && pat.as_bytes()[prefix.len()] == b'/' {
        Some(prefix)
    } else {
        None
    }
}

/// Is it files of a directory the index skips, at any depth, that the glob
/// is after? The index cannot say whether there are any. When the directory
/// that would hold the skipped one is missing too (`exists`), there are none.
fn targets_skipped_dir(raw: &str, exists: &dyn Fn(&str) -> bool) -> bool {
    let pat = raw.trim().trim_start_matches("./").trim_start_matches('/');
    let variants = expand_glob_braces(pat).unwrap_or_else(|| vec![pat.to_owned()]);
    variants.iter().any(|glob| {
        let segs: Vec<&str> = glob.split('/').collect();
        // The last segment names files, unless it is all there is.
        let dirs = &segs[..segs.len().max(2) - 1];
        let Some(at) = dirs.iter().position(|seg| REPO_INDEX_SKIP_DIRS.contains(seg)) else { return false };
        let above = &dirs[..at];
        above.is_empty() || above.iter().any(|seg| seg.contains(GLOB_CHARS)) || exists(&above.join("/"))
    })
}

fn format_glob_list(patterns: &[&str]) -> String {
    if patterns.len() == 1 {
        format!("pattern `{}`", patterns[0])
    } else {
        let joined: Vec<String> = patterns.iter().take(3).map(|p| format!("`{p}`")).collect();
        let suffix = if patterns.len() > 3 { ", ..." } else { "" };
        format!("patterns ({}{suffix})", joined.join(", "))
    }
}

/// W108 for an `except` glob of a rule block wrapped in quotes, or with a
/// `/` at either end. `deny`, `in` and `after` read such a glob without its
/// quotes and from the repository root (`/migrations/**` and `migrations/`
/// are `migrations/**`); `except` keeps it as written (reading it so would
/// let through what the rule has denied so far), so it matches no path in
/// any repository.
pub(super) fn check_quoted_excepts(file: &LintFile) -> Vec<Diagnostic> {
    let quoted = |g: &str| ['"', '\''].iter().any(|q| g.len() > 2 && g.starts_with(*q) && g.ends_with(*q));
    let slashed = |g: &str| g.starts_with('/') || g.ends_with('/');
    let mut out = Vec::new();
    for rule in &file.compiled.rules {
        let line = rule_line(rule);
        let entries: Vec<_> = file.file.blocks.iter().find(|b| b.open_line == line).map(|b| b.values("except").collect()).unwrap_or_default();
        for glob in rule.rule.scope.exclude.iter().filter(|g| quoted(g) || slashed(g)) {
            let pos = entries
                .iter()
                .find_map(|e| {
                    let at = e.value.find(glob.as_str())?;
                    Some(if e.value.contains('\n') { e.value_pos } else { Pos::new(e.value_pos.line, e.value_pos.col + col_at(&e.value, at) - 1) })
                })
                .unwrap_or_else(|| block_pos(&file.file, rule));
            let id = rule.rule.id.as_str();
            let (why, inner) = if quoted(glob) {
                ("its quotes are part of the glob", &glob[1..glob.len() - 1])
            } else {
                ("paths are matched from the repository root, with no `/` at either end", glob.as_str())
            };
            // As `deny`, `in` and `after` read it.
            let rest = inner.strip_prefix('/').unwrap_or(inner);
            let dir = rest.trim_end_matches('/');
            let fixed = match dir {
                "" => String::from("**"),
                _ if dir.len() < rest.len() => format!("{dir}/**"),
                _ => dir.to_owned(),
            };
            out.push(
                Diagnostic::new(Code::W108, &file.file.path, pos, format!("rule `{id}` `except` glob `{glob}` matches no path: {why}"))
                    .with_hint(format!("write it as `{fixed}` if the rule should let those paths through"))
                    .with_rule(id),
            );
        }
    }
    out
}

/// W108: dead frontmatter `globs:`/`paths:`/`applyTo:` or ` ```rule ` block
/// `scope.paths` matching zero files in the repository.
pub(super) fn check_dead_globs(file: &LintFile, cached: &Cached<'_>) -> Vec<Diagnostic> {
    let (Some(root), Some(rel)) = (file.root.as_deref(), file.rel.as_deref()) else {
        return Vec::new();
    };
    if is_specimen(rel) || !describes_repo(rel) {
        return Vec::new();
    }

    // Group non-negated frontmatter globs by key preserving order of appearance.
    let mut fm_groups: Vec<(&str, Vec<&FrontmatterGlob>)> = Vec::new();
    for g in &file.frontmatter.globs {
        let trimmed = g.pattern.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') {
            continue;
        }
        if let Some((_, list)) = fm_groups.iter_mut().find(|(k, _)| *k == g.key) {
            list.push(g);
        } else {
            fm_groups.push((g.key.as_str(), vec![g]));
        }
    }

    let scoped_rules: Vec<&BlockRule> = file
        .compiled
        .rules
        .iter()
        .filter(|r| !r.rule.scope.paths.is_empty())
        .collect();

    if fm_groups.is_empty() && scoped_rules.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let facts = cached.inner;
    // Where a file a pattern matches has to be: below the directory the
    // pattern starts with. One pattern that starts with a wildcard, and it
    // is anywhere.
    let below = |patterns: &[&str]| -> Vec<String> {
        let mut dirs: Vec<String> = Vec::new();
        for pattern in patterns {
            match explicit_dir_prefix(pattern) {
                Some(dir) if !dirs.contains(&dir) => dirs.push(dir),
                Some(_) => {}
                None => return Vec::new(),
            }
        }
        dirs
    };
    // Every pattern names a directory that does not exist: dead whatever
    // else is known about the repository.
    let all_missing_dir =
        |patterns: &[&str]| patterns.iter().all(|p| explicit_dir_prefix(p).is_some_and(|dir| !facts.path_exists(root, &dir)));

    // 1. Frontmatter `globs:`, `paths:`, `applyTo:`.
    for (key, list) in fm_groups {
        let patterns: Vec<&str> = list.iter().map(|g| g.pattern.trim()).collect();
        if patterns.iter().any(|p| targets_skipped_dir(p, &|dir| facts.path_exists(root, dir))) {
            continue;
        }
        let compiled: Vec<CompiledGlob> = patterns.iter().map(|p| CompiledGlob::new(p, true)).collect();
        let first = list[0];

        let explicit_missing = all_missing_dir(&patterns);
        let found = if compiled.iter().filter_map(|c| c.literal.as_deref()).any(|lit| facts.path_exists(root, lit)) {
            Some(true)
        } else {
            cached.some_file(root, &below(&patterns), &|f| compiled.iter().any(|c| c.matches(f)))
        };
        // A repository too large to enumerate: only flag when every glob
        // names a concrete directory prefix that does not exist on disk.
        let matched = found.unwrap_or(!explicit_missing);

        if !matched {
            let has_source = cached.has_source_files(root).unwrap_or(true);
            if has_source || explicit_missing {
                let verb = if patterns.len() == 1 { "matches" } else { "match" };
                out.push(
                    Diagnostic::new(
                        Code::W108,
                        &file.file.path,
                        Pos::new(first.line, first.col),
                        format!(
                            "frontmatter `{key}` {} {verb} 0 files in this repository",
                            format_glob_list(&patterns)
                        ),
                    )
                    .with_hint("update the glob pattern to match existing files, or remove the dead rule"),
                );
            }
        }
    }

    // 2. ` ```rule ` block `scope.paths` (`in:` / `after:` / `scope: { paths: [...] }`).
    for rule in scoped_rules {
        let patterns: Vec<&str> = rule
            .rule
            .scope
            .paths
            .iter()
            .map(String::as_str)
            .filter(|p| !p.trim().is_empty() && !p.trim().starts_with('!'))
            .collect();
        if patterns.is_empty() || patterns.iter().any(|p| targets_skipped_dir(p, &|dir| facts.path_exists(root, dir))) {
            continue;
        }
        let includes: Vec<CompiledGlob> = patterns.iter().map(|p| CompiledGlob::new(p, false)).collect();
        let excludes: Vec<CompiledGlob> = rule
            .rule
            .scope
            .exclude
            .iter()
            .map(|p| CompiledGlob::new(p, false))
            .collect();
        let in_scope = |f: &str| includes.iter().any(|inc| inc.matches(f)) && !excludes.iter().any(|exc| exc.matches(f));
        let dead = match cached.some_file(root, &below(&patterns), &in_scope) {
            Some(true) => false,
            // A repository of guidance files only has nothing for a scope
            // to match yet.
            Some(false) => match cached.has_source_files(root) {
                Some(has_source) => has_source,
                None => all_missing_dir(&patterns),
            },
            // Giant repo: only flag when every pattern names a non-existent dir prefix.
            None => all_missing_dir(&patterns),
        };
        if dead {
            let pos = rule_scope_pos(&file.file, rule);
            let id = rule.rule.id.as_str();
            let verb = if patterns.len() == 1 { "matches" } else { "match" };
            out.push(
                Diagnostic::new(
                    Code::W108,
                    &file.file.path,
                    pos,
                    format!(
                        "rule `{id}` scope {} {verb} 0 files in this repository",
                        format_glob_list(&patterns)
                    ),
                )
                .with_hint("update `in:` / `after:` / `scope.paths` to match existing files, or remove the stale rule")
                .with_rule(id),
            );
        }
    }

    out
}

fn rule_scope_pos(file: &SkillFile, rule: &BlockRule) -> Pos {
    let line = rule_line(rule);
    if let Some(block) = file.blocks.iter().find(|b| b.open_line == line) {
        if let Some(entry) = block.first("in").or_else(|| block.first("after")) {
            return entry.value_pos;
        }
    }
    block_pos(file, rule)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `CompiledGlob` sorts the segments of a glob and rules a path out by
    /// its ends. Comparing each segment character by character, in order,
    /// gives the same answer.
    #[test]
    fn a_compiled_glob_matches_what_its_segments_match_one_by_one() {
        fn segments(pat: &[&str], path: &[&str]) -> bool {
            match (pat.split_first(), path.split_first()) {
                (None, None) => true,
                (Some((&"**", rest)), None) => segments(rest, path),
                (Some((&"**", rest)), Some((_, below))) => segments(rest, path) || segments(pat, below),
                (Some((p, rest)), Some((s, below))) => glob_match_segment(p, s) && segments(rest, below),
                _ => false,
            }
        }
        fn split(s: &str) -> Vec<&str> {
            s.split('/').filter(|s| !s.is_empty()).collect()
        }
        fn one_by_one(glob: &str, bare: bool, path: &str) -> bool {
            let mut glob = glob.trim_start_matches('/').to_owned();
            if glob.ends_with('/') {
                glob.push_str("**");
            }
            let mut variants = expand_glob_braces(&glob).unwrap();
            if bare && !glob.contains('/') {
                variants.extend(variants.clone().iter().map(|v| format!("**/{v}")));
            }
            let path = split(path.strip_prefix("./").unwrap_or(path));
            variants.iter().any(|v| segments(&split(v), &path))
        }
        const GLOB: [&str; 22] = [
            "**", "**", "*", "a", "b", "ab", "a*", "*b", "*.ts", "a*b*", "?", "a?", "[ab]", "[!a]*", "[", "é", "*é", "{a,b}", "*.{ts,é}", "", "a**b", "日*",
        ];
        const PATH: [&str; 14] = ["a", "b", "ab", "aab", "abb", "x.ts", "a.ts", "é", "aé", "日本", "", ".", "[", "*"];
        let mut seed = 5u64;
        let mut roll = |n: usize| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        let mut join = |from: &[&str], most: usize| (0..=roll(most)).map(|_| from[roll(from.len())]).collect::<Vec<_>>().join("/");
        let (mut hits, mut misses) = (0, 0);
        for round in 0..20_000 {
            let (glob, path, bare) = (join(&GLOB, 4), join(&PATH, 5), round % 2 == 0);
            let want = one_by_one(&glob, bare, &path);
            assert_eq!(CompiledGlob::new(&glob, bare).matches(&path), want, "{glob:?} on {path:?}, bare {bare}");
            if want {
                hits += 1;
            } else {
                misses += 1;
            }
        }
        assert!(hits > 1_000 && misses > 1_000, "{hits} {misses}");
    }
}
