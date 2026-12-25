//! Prose checks: unchecked claims (W102), stale references (W103), and broken links/includes (W105).

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use ratchet_core::skill::{BlockKind, Code, Diagnostic, Pos, ProseLine, SKILL_FILE_NAME};
use ratchet_core::types::Rule;
use ratchet_io::skills;
use ratchet_syntax::guidance;
use regex::{Regex, RegexBuilder};

use crate::catalogue;
use crate::commands::{run_fixtures, FixtureOutcome};
use crate::detect::Toolchain;

use super::contradictions::stance_clause_before;
use super::facts::{Cached, Makefile, RepoFacts};
#[cfg(test)]
use super::rules::{visible_prose, Visible};
use super::{clip, diag, LintFile, ABSOLUTES};

// ---------------------------------------------------------------------------
// Inline code spans
// ---------------------------------------------------------------------------

/// The inline code spans of a line: `(byte offset of the content, content)`.
/// A span opened by a run of n backticks closes at the next run of exactly
/// n; an unclosed run is literal text.
pub(super) fn code_spans(line: &str) -> Vec<(usize, &str)> {
    let bytes = line.as_bytes();
    if !bytes.contains(&b'`') {
        return Vec::new();
    }
    let mut runs: Vec<(usize, usize)> = Vec::new(); // (start, length)
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            runs.push((start, i - start));
        } else {
            i += 1;
        }
    }
    let mut out = Vec::new();
    let mut k = 0;
    while k < runs.len() {
        let (start, len) = runs[k];
        match runs[k + 1..].iter().position(|(_, l)| *l == len) {
            Some(offset) => {
                let close = k + 1 + offset;
                out.push((start + len, &line[start + len..runs[close].0]));
                k = close + 1;
            }
            None => k += 1,
        }
    }
    out
}

/// `line` with the content of its code spans replaced by spaces (same
/// byte length), so words inside code are not read as prose.
pub(super) fn mask_code(line: &str) -> String {
    let mut out = line.as_bytes().to_vec();
    for (at, content) in code_spans(line) {
        for b in &mut out[at..at + content.len()] {
            *b = b' ';
        }
    }
    // Only whole spans of valid UTF-8 were overwritten with ASCII.
    String::from_utf8(out).unwrap_or_else(|_| line.to_owned())
}

pub(super) fn col_at(line: &str, byte: usize) -> u32 {
    line[..byte.min(line.len())].chars().count() as u32 + 1
}

// ---------------------------------------------------------------------------
// W102
// ---------------------------------------------------------------------------

/// A clause that opens with one of these states a condition or a reason,
/// not an instruction: "If the runtime must run in the sandbox, ...".
const CONDITION_OPENERS: &[&str] = &[
    "if", "when", "whenever", "unless", "once", "because", "since", "while", "although", "though", "whether", "where", "until",
    "before", "after", "why", "how", "what", "which", "who", "that",
];

/// The openers that start a condition wherever they stand in a clause.
const CONDITION_WORDS: &[&str] = &["if", "when", "whenever", "unless", "while", "whether", "because", "since", "until"];

/// Words after which `never`, `always` and `do not` still address the
/// reader: "and never ...", "you should always ...", "make sure to never".
const IMPERATIVE_LEADS: &[&str] = &[
    "and", "or", "but", "then", "so", "must", "should", "shall", "please", "also", "instead", "otherwise", "therefore", "thus",
    "yet", "just", "simply", "absolutely", "to", "we", "agents", "agent", "claude", "codex",
];

/// Words after which `required` states a requirement ("is required"),
/// as opposed to describing a thing ("the required fields", "required by").
const REQUIRED_LEADS: &[&str] = &["is", "are", "be", "it's", "absolutely", "strictly", "always", "still", "also"];

/// The words of the clause that ends at byte `at` of `sentence`
/// (lowercase): from the last clause break before `at`.
fn clause_before(lower: &str, at: usize) -> Vec<&str> {
    let before = &lower[..at];
    let start = before.rfind([',', ';', ':', '(', ')', '.', '!', '?', '\u{2014}', '\u{2013}']).map(|i| i + before[i..].chars().next().map_or(1, char::len_utf8));
    let start = match (start, before.rfind(" - ")) {
        (Some(a), Some(b)) => a.max(b + 3),
        (Some(a), None) => a,
        (None, Some(b)) => b + 3,
        (None, None) => 0,
    };
    // A code span counts as a word (its backticks survive the masking):
    // in "`vi.waitFor()` never gets there" the code is the subject.
    before[start..].split(|c: char| !c.is_ascii_alphanumeric() && c != '\'' && c != '`').filter(|w| !w.is_empty()).collect()
}

/// Is the absolute at `at..end` of `sentence` an instruction? The test is
/// positional: an instruction opens its clause ("Never push", "..., never
/// both") or follows a word that keeps addressing the reader ("and do
/// not", "should always"). After any other word it describes something
/// ("the function always returns", "names do not prove", "you never
/// maintain a list"), unless the author shouts it (`NEVER`, `Do NOT`).
fn is_instruction(sentence: &str, lower: &str, at: usize, absolute: &str) -> bool {
    let end = at + absolute.len();
    let clause = clause_before(lower, at);
    let previous = clause.last().copied();
    let written = &sentence[at..end];
    let shouted = written.split(' ').next_back().is_some_and(|w| w.chars().all(|c| c.is_ascii_uppercase()));
    // "If you must ...", "when a field is required ...", and the same
    // later in a clause: "prefer `expect` if clippy must be disabled".
    if clause.first().is_some_and(|w| CONDITION_OPENERS.contains(w)) || clause.iter().any(|w| CONDITION_WORDS.contains(w)) {
        return false;
    }
    // The word that directly follows, if a word does.
    let rest = lower[end..].trim_start_matches(' ');
    let next = &rest[..rest.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(rest.len())];
    match absolute {
        "required" => {
            let hedged = previous == Some("be")
                && clause.len() >= 2
                && matches!(clause[clause.len() - 2], "may" | "might" | "can" | "could" | "would" | "will" | "not" | "to");
            (shouted || previous.is_some_and(|w| REQUIRED_LEADS.contains(&w))) && !hedged
        }
        // "a must", "the must-haves", "must have been" (an inference).
        "must" => !matches!(previous, Some("a") | Some("the")) && !(next == "have" && lower[end..].trim_start().starts_with("have been")),
        _ => {
            // "and never proposes", "always returns": a verb in the third
            // person has a subject other than the reader.
            let third_person = next.len() > 3 && next.ends_with('s') && !["ss", "us", "is", "as", "ys"].iter().any(|e| next.ends_with(e));
            shouted || (previous.is_none_or(|w| IMPERATIVE_LEADS.contains(&w)) && !(third_person && absolute != "do not"))
        }
    }
}

/// The first absolute of `sentence` that reads as an instruction: `(byte
/// offset, absolute)`. `sentence` has its code spans masked.
pub(super) fn find_absolute(sentence: &str) -> Option<(usize, &'static str)> {
    // The sentence's language picks the rules: in 「この変数は never 型を返す」
    // the English word is a term.
    if ratchet_syntax::ja::is_japanese_sentence(sentence) {
        return ratchet_syntax::ja::find_absolute(sentence);
    }
    let lower = sentence.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'\'';
    let mut best: Option<(usize, &'static str)> = None;
    for absolute in ABSOLUTES {
        let mut from = 0;
        while let Some(found) = lower[from..].find(absolute) {
            let at = from + found;
            let end = at + absolute.len();
            from = end;
            let bounded = (at == 0 || !is_word(bytes[at - 1])) && (end == bytes.len() || !is_word(bytes[end]));
            if !bounded || !is_instruction(sentence, &lower, at, absolute) || not_a_claim(sentence, at, absolute) {
                continue;
            }
            if best.is_none_or(|(b, _)| at < b) {
                best = Some((at, absolute));
            }
            break;
        }
    }
    best
}

/// Is this sentence something other than an instruction of the skill
/// itself: a question, a quoted utterance, a bare label ("**Always:**"),
/// a definition line (`- **field** (required): ...`)?
fn not_a_claim(sentence: &str, at: usize, absolute: &str) -> bool {
    let trimmed = sentence.trim();
    if trimmed.ends_with('?') {
        return true;
    }
    // A label, not a sentence: nothing but the absolute and punctuation.
    let words = trimmed.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).count();
    if words <= absolute.split(' ').count() {
        return true;
    }
    // A short lead-in to a list ("Always required:", "Two checks,
    // always:"): the claims are the items below it.
    if trimmed.trim_end_matches(['*', '_']).ends_with(':') && words <= 4 {
        return true;
    }
    if absolute == "required" {
        let before = sentence[..at].trim_end_matches(['*', '_', ' ']);
        let after = sentence[at + absolute.len()..].trim_start_matches(['*', '_']);
        let labelled = before.ends_with(['(', '[', ',', '-', ':', '|']);
        let label_end = after.starts_with([')', ']', ':', ',', '|']);
        if labelled || label_end || before.is_empty() {
            return true;
        }
    }
    // The text of a link (`[State Must Be Ground Truth](#71-state)`): a
    // title in a table of contents, not a sentence.
    let opened = sentence[..at].matches('[').count() > sentence[..at].matches(']').count();
    if opened && sentence[at..].contains("](") {
        return true;
    }
    // Inside a quotation: `"You must ..."`, `"always"`: text about what
    // someone says, not what the skill says.
    let quotes = |s: &str| s.chars().filter(|c| matches!(c, '"' | '\u{201c}' | '\u{201d}')).count();
    quotes(&sentence[..at]) % 2 == 1
}

fn absolutes_prefilter_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(r"(?i)(?:never|always|must|do not|required)")
            .unicode(false)
            .build()
            .expect("valid absolutes prefilter regex")
    })
}

/// The W102 diagnostics of one file, and the positions `(file, line, col)`
/// of the claims a catalogue template matches.
#[derive(Default)]
pub(super) struct UncheckedClaims {
    pub diagnostics: Vec<Diagnostic>,
    /// Claims whose rule passes its own examples: `--fix --rules` writes it.
    pub enforceable: BTreeSet<(String, u32, u32)>,
    /// Claims whose rule fails its own examples (E003/E004): not called
    /// enforceable, but `--fix --rules` still tries the block, so that it
    /// names the block it skips and why.
    pub failing_rule: BTreeSet<(String, u32, u32)>,
}

pub(super) fn check_unchecked_claims_with_prose(
    lint_file: &LintFile,
    prose: &[ProseLine],
    sidecar: &[Rule],
    tc: &Toolchain,
) -> UncheckedClaims {
    let file = &lint_file.file;
    let mut covered_sections: BTreeSet<usize> =
        file.blocks.iter().filter(|b| b.kind == BlockKind::Rule).map(|b| b.section).collect();
    let mut covered_quotes: BTreeSet<String> = BTreeSet::new();
    let mut whole_file_covered = false;

    for rule in sidecar {
        let matches_file = rule.from.source == file.path
            || lint_file.rel.as_deref().is_some_and(|r| rule.from.source == r);
        if !matches_file {
            continue;
        }
        let q = rule.from.quote.trim();
        if !q.is_empty() {
            covered_quotes.insert(q.to_owned());
        }
        if let Some(line) = rule.from.line {
            if let Some(sec_idx) = file.sections.iter().position(|s| s.start_line <= line && line <= s.end_line) {
                covered_sections.insert(sec_idx);
            }
        } else if !q.is_empty() {
            for pl in &file.prose {
                if pl.text.contains(q) {
                    covered_sections.insert(pl.section);
                }
            }
        } else {
            whole_file_covered = true;
        }
    }

    if whole_file_covered {
        return UncheckedClaims::default();
    }

    let mut claims = UncheckedClaims::default();
    let abs_re = absolutes_prefilter_re();
    for line in prose {
        if covered_sections.contains(&line.section)
            || (!abs_re.is_match(&line.text) && !ratchet_syntax::ja::is_japanese(&line.text))
            || file.is_advice(line.section, line.line)
        {
            continue;
        }
        let mut from = 0;
        for sentence in guidance::split_sentences(&file.path, &line.text) {
            // Sentences are verbatim substrings, in order.
            let Some(found) = line.text[from..].find(&sentence.text) else { continue };
            let start = from + found;
            from = start + sentence.text.len();
            if covered_quotes.contains(sentence.text.trim()) {
                continue;
            }
            let masked = mask_code(&sentence.text);
            let Some((at, _)) = find_absolute(&masked) else { continue };
            let col = col_at(&line.text, start + at);
            let mut d = diag(
                Code::W102,
                &file.path,
                Pos::new(line.line, col),
                format!("unchecked claim: \"{}\"", clip(&sentence.text, 140)),
            );
            if let Some(prop) = catalogue::match_enforceable_sentence(&file.path, line.line, &sentence.text, tc) {
                // A rule whose own examples fail is a block `--fix --rules`
                // would skip (E003/E004): the claim is not enforceable by it.
                if matches!(run_fixtures(&prop.rule), FixtureOutcome::Ran { failures, .. } if !failures.is_empty()) {
                    claims.failing_rule.insert((file.path.clone(), line.line, col));
                } else {
                    d = d.with_hint(catalogue::format_rule_hint(&prop.rule));
                    claims.enforceable.insert((file.path.clone(), line.line, col));
                }
            }
            claims.diagnostics.push(d);
        }
    }
    claims
}

// ---------------------------------------------------------------------------
// W103
// ---------------------------------------------------------------------------

/// Directories that are build output or dependencies: a path under one is
/// absent from a clean checkout without being stale.
const GENERATED_DIRS: &[&str] = &[
    "node_modules", "dist", "build", "target", "out", "coverage", "tmp", "temp", ".next", ".turbo", ".cache", ".venv", "venv",
    "__pycache__", ".git", "vendor",
];

/// Subcommands of pnpm and yarn that are not scripts.
const PM_BUILTINS: &[&str] = &[
    "install", "i", "add", "remove", "rm", "uninstall", "un", "update", "up", "upgrade", "test", "t", "run", "run-script", "exec",
    "dlx", "create", "init", "link", "ln", "unlink", "publish", "pack", "audit", "outdated", "list", "ls", "ll", "la", "why", "prune",
    "rebuild", "rb", "store", "fetch", "dedupe", "import", "patch", "patch-commit", "patch-remove", "config", "c", "get", "set", "env",
    "setup", "server", "root", "bin", "start", "stop", "restart", "deploy", "licenses", "approve-builds", "self-update", "add-dist-tag",
    "doctor", "help", "completion", "login", "logout", "whoami", "version", "versions", "view", "info", "show", "search", "cache",
    "ci", "install-test", "it", "recursive", "multi", "m", "r", "catalog", "ignored-builds", "cat-file", "cat-index", "find-hash",
    "pkg", "node", "npx", "x", "workspace", "workspaces", "global", "policies", "plugin", "constraints", "npm", "tag", "owner", "team",
    "bugs",
];

/// Binaries commonly run through a package manager without being a
/// script or sharing their package's name.
const KNOWN_BINS: &[&str] = &[
    "tsc", "tsx", "ts-node", "eslint", "prettier", "vitest", "jest", "mocha", "next", "vite", "turbo", "nx", "lerna", "playwright",
    "cypress", "biome", "rollup", "webpack", "esbuild", "tsup", "changeset", "prisma", "drizzle-kit", "wrangler", "vercel", "expo",
    "astro", "nuxt", "svelte-kit", "remix", "storybook", "husky", "lint-staged", "knip", "oxlint", "rimraf", "nodemon", "concurrently",
    "typedoc", "node-gyp",
];

/// Edit distance, for "did you mean". Inputs are short names.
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

/// The candidate closest to `name`, when it is close enough to be a typo.
pub(crate) fn nearest<'a>(name: &str, candidates: impl Iterator<Item = &'a String>) -> Option<&'a String> {
    let lower = name.to_lowercase();
    // The distance a candidate may have: at first what still is a typo, and
    // then that of the best one so far.
    let mut limit = ((name.chars().count() + 1) / 3).clamp(1, MAX_TYPOS);
    let mut best: Option<(usize, &String)> = None;
    for candidate in candidates {
        let near = if lower.is_ascii() && candidate.is_ascii() {
            distance_within(lower.as_bytes(), candidate.as_bytes(), limit)
        } else {
            Some(distance(&lower, &candidate.to_lowercase())).filter(|d| *d <= limit)
        };
        let Some(d) = near else { continue };
        if best.is_none_or(|have| (d, candidate) < have) {
            best = Some((d, candidate));
            limit = d;
        }
    }
    best.map(|(_, candidate)| candidate)
}

/// The largest edit distance that `nearest` takes for a typo.
const MAX_TYPOS: usize = 3;

/// `distance` of `a`, ASCII in lower case, and `b`, ASCII in any case, when
/// it is at most `limit`. `nearest` asks this of every file of a directory,
/// and nearly all of them end at the first line or after a few letters: only
/// the cells `limit` away from the diagonal can hold a distance that small.
fn distance_within(a: &[u8], b: &[u8], limit: usize) -> Option<usize> {
    if a.len().abs_diff(b.len()) > limit {
        return None;
    }
    let far = limit + 1;
    // `row[k]` is the distance of the first `i` letters of `a` and the first
    // `i + k - limit` of `b`, or `far` for anything above `limit`.
    let mut row = [far; 2 * MAX_TYPOS + 1];
    let row = &mut row[..2 * limit + 1];
    for (k, cell) in row[limit..].iter_mut().enumerate() {
        *cell = k;
    }
    for i in 1..=a.len() {
        for k in 0..row.len() {
            let Some(j) = (i + k).checked_sub(limit) else { continue };
            row[k] = if j == 0 {
                i
            } else if j > b.len() {
                far
            } else {
                let changed = row[k] + usize::from(a[i - 1] != b[j - 1].to_ascii_lowercase());
                let added = if k > 0 { row[k - 1] + 1 } else { far };
                let left_out = row.get(k + 1).map_or(far, |d| d + 1);
                changed.min(added).min(left_out).min(far)
            };
        }
        if row.iter().all(|d| *d > limit) {
            return None;
        }
    }
    Some(row[b.len() + limit - a.len()]).filter(|d| *d <= limit)
}

fn has_placeholder(token: &str) -> bool {
    token.contains(['*', '?', '[', ']', '{', '}', '<', '>', '$', '`']) || token.contains("...") || token.contains("://")
}

/// Joins `rest` onto the repo-relative directory `base` and resolves `.`
/// and `..`; `None` when the result leaves the repository.
fn join_rel(base: &str, rest: &str) -> Option<String> {
    let mut parts: Vec<&str> = base.split('/').filter(|p| !p.is_empty()).collect();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

/// The directory of a repo-relative file and every directory above it,
/// innermost first, ending with the root (`""`).
pub(super) fn bases(rel: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    loop {
        out.push(dir.to_owned());
        match dir.rsplit_once('/') {
            Some((parent, _)) => dir = parent,
            None if dir.is_empty() => break,
            None => dir = "",
        }
    }
    out
}

/// A backticked single token that names a path worth checking: the token
/// cleaned of trailing punctuation, or `None` when it is not clearly a
/// repo-relative path.
fn path_token(span: &str) -> Option<&str> {
    let token = span.trim().trim_end_matches(['.', ',', ';', ':']);
    let token = token.strip_prefix("./").unwrap_or(token);
    if token.is_empty() || token.contains(char::is_whitespace) || has_placeholder(token) {
        return None;
    }
    if token.starts_with(['/', '~', '-', '@', '.']) && !token.starts_with("../") && !is_dotfile_path(token) {
        return None;
    }
    if !token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+')) {
        return None;
    }
    // Only a path with a directory part is checked: a bare `output.pdf`,
    // `Node.js` or `console.log` is far more often a name than a file of
    // this repository.
    let (dir, last) = token.trim_end_matches('/').rsplit_once('/')?;
    if dir.is_empty() || last.is_empty() || token.contains("//") {
        return None;
    }
    // Dates, ratios and versions: `2024/01/15`, `1/2`, `v1/v2`.
    if token.split('/').all(|p| p.chars().all(|c| c.is_ascii_digit() || c == '.')) {
        return None;
    }
    Some(token)
}

/// The path of a span that names a place in a file: a line
/// (`src/main.rs:42`, `src/main.rs:42:7`, `src/main.rs:10-20`), an anchor
/// (`docs/setup.md#install`, `src/main.rs#L10-L20`) or a test
/// (`tests/test_x.py::test_y[1-2]`). `None` when the span has no such
/// suffix. What is left still has to be a `path_token`.
fn without_place(span: &str) -> Option<&str> {
    let token = span.trim().trim_end_matches(['.', ',', ';', ':']);
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (path, place_ok) = if let Some((path, test)) = token.split_once("::") {
        (path, !test.is_empty() && test.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | ':' | '[' | ']' | '-')))
    } else if let Some((path, anchor)) = token.rsplit_once('#') {
        (path, !anchor.is_empty() && anchor.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '-')))
    } else if let Some((path, line)) = token.split_once(':') {
        let (lines, end) = match line.split_once('-') {
            Some((lines, end)) => (lines, Some(end)),
            None => (line, None),
        };
        let mut numbers = lines.splitn(3, ':');
        let ok = numbers.next().is_some_and(digits)
            && numbers.next().is_none_or(digits)
            && numbers.next().is_none()
            && end.is_none_or(digits);
        (path, ok)
    } else {
        return None;
    };
    (place_ok && !path.is_empty()).then_some(path)
}

/// `.github/workflows/ci.yml`, `.claude/skills/x/SKILL.md`: a hidden
/// directory followed by more path.
fn is_dotfile_path(token: &str) -> bool {
    token.strip_prefix('.').is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_alphanumeric()) && rest.contains('/'))
}

/// Words on the line that make a path an illustration, a file that is
/// allowed to be absent, or a file that used to exist: not a reference
/// that went stale.
const NOT_A_REFERENCE: &[&str] = &[
    "e.g.", "example", "for instance", "such as", "hypothetical", "if present", "if it exists", "if one exists", "when it exists",
    "if available", "on disk", "may not exist", "does not exist", "doesn't exist", "no longer", "removed", "deleted", "renamed",
    "was moved", "used to", "instead of", "rather than", "something like", "legacy", "deprecated", "if exists", "is present",
    "when present", "if found", "if there is", "optional", "source repository", "installed package", "upstream", "another repo",
    "other repo", "external",
];

/// Directory names that hold specimens: a guidance file under one is a
/// fixture or a template for some other project, and its paths and
/// commands are not about this repository.
const SPECIMEN_DIRS: &[&str] =
    &["fixtures", "__fixtures__", "testdata", "test-data", "examples", "example", "samples", "sample", "templates", "template", "evals"];

/// File-name stems that stand for "your file here".
const PLACEHOLDER_STEMS: &[&str] = &["filename", "file", "name", "foo", "bar", "baz", "example", "sample", "xxx", "yyy", "path", "todo"];

/// Does this guidance file describe the repository it is in? `CLAUDE.md`,
/// `AGENTS.md` and `GEMINI.md` do, and so does a skill the repository
/// keeps for its own agents (`.claude/skills`, `.agents/skills`). Files
/// under top-level `skills/` (distributable skill bundles, including both
/// `SKILL.md` and compiled `AGENTS.md`) and `SKILL.md` outside `.claude`/`.agents`
/// are written to be installed into other projects: `.github/workflows/ci.yml`
/// or `npm run build` in them are about the reader's project, and only the
/// paths of their own folder can go stale.
pub(super) fn describes_repo(rel: &str) -> bool {
    if rel.starts_with("skills/") {
        return false;
    }
    if let Some(meta) = skills::classify_guidance(rel) {
        return meta.describes_repo;
    }
    let name = rel.rsplit('/').next().unwrap_or(rel);
    if name != SKILL_FILE_NAME {
        return true;
    }
    rel.split('/').any(|part| part == ".claude" || part == ".agents" || part == ".agent")
}

pub(super) fn is_specimen(rel: &str) -> bool {
    let mut parts: Vec<&str> = rel.split('/').collect();
    parts.pop();
    parts.iter().any(|part| SPECIMEN_DIRS.contains(part))
}

/// `phaseN.md` next to `phase1.md`, `phase2.md`: a pattern, not a file.
fn is_numbered_pattern(leaf: &str, siblings: &[String]) -> bool {
    ['N', 'X'].iter().any(|letter| {
        leaf.contains(*letter)
            && siblings.iter().any(|sibling| {
                let mut shape = String::new();
                let mut in_digits = false;
                for c in sibling.chars() {
                    if c.is_ascii_digit() {
                        if !in_digits {
                            shape.push(*letter);
                        }
                        in_digits = true;
                    } else {
                        shape.push(c);
                        in_digits = false;
                    }
                }
                shape == leaf && sibling != leaf
            })
    })
}

/// Words that, shortly before a path, say the path is to be made (`create
/// `docs/plan.md``) or is one of a kind (`a `scripts/x.py` helper`).
const MAKES_THE_PATH: &[&str] = &[
    "a", "an", "create", "creates", "created", "creating", "generate", "generates", "generated", "write", "writes", "written",
    "save", "saves", "saved", "output", "outputs", "produce", "produces", "emit", "emits", "add", "adds", "new", "named", "called",
];

/// Verbs that put a file where a path says: "Write the final report to
/// `reports/week-42.md`", "Copy `a` to `b`", "Store the raw numbers in
/// `reports/raw.json`". Unlike `MAKES_THE_PATH` they count anywhere in the
/// clause, but only for the path right after `to`, `into`, `as`, `in` or
/// `at`: the source of a copy is still checked.
const PUTS_A_FILE: &[&str] = &[
    "write", "writes", "writing", "wrote", "written", "save", "saves", "saving", "saved", "store", "stores", "storing", "stored",
    "copy", "copies", "copying", "copied", "move", "moves", "moving", "moved", "rename", "renames", "renaming", "export", "exports",
    "exporting", "exported", "download", "downloads", "downloading", "downloaded", "generate", "generates", "generating",
    "generated", "create", "creates", "creating", "created", "output", "outputs", "emit", "emits", "emitting", "emitted", "put",
    "puts", "putting", "place", "places", "placing", "placed",
];

/// The words of a lead-in that says to make the files listed under it:
/// "Create the following files:", "Add these files:".
const LEAD_IN_VERBS: &[&str] = &["create", "add", "scaffold", "generate", "write"];

/// Where a line says to put a file, worked out once for the line: the
/// verbs of `PUTS_A_FILE` and the ends of clauses, outside code spans.
pub(super) struct PutSense {
    /// The line with its code spans blanked, in lower case.
    masked: String,
    /// Byte offsets of `.`, `;`, `:`, `!`, `?` and `|`.
    bounds: Vec<usize>,
    /// Byte offsets of the verbs.
    verbs: Vec<usize>,
}

impl PutSense {
    pub(super) fn of(line: &str) -> PutSense {
        let masked = mask_code(line).to_ascii_lowercase();
        let bounds = masked.match_indices(['.', ';', ':', '!', '?', '|']).map(|(i, _)| i).collect();
        let mut verbs = Vec::new();
        let mut start = None;
        for (i, c) in masked.char_indices().chain(std::iter::once((masked.len(), ' '))) {
            match (start, c.is_ascii_alphanumeric() || c == '\'') {
                (None, true) => start = Some(i),
                (Some(s), false) => {
                    if PUTS_A_FILE.contains(&&masked[s..i]) {
                        verbs.push(s);
                    }
                    start = None;
                }
                _ => {}
            }
        }
        PutSense { masked, bounds, verbs }
    }

    /// Is `token`, the path of the span whose backtick is at byte `at`, the
    /// place a verb earlier in its clause puts a file: the object of `to`,
    /// `into` or `as`, or of `in` or `at` when it names a file?
    pub(super) fn puts_there(&self, at: usize, token: &str) -> bool {
        let Some(before) = self.masked.get(..at) else { return false };
        let before = before.trim_end_matches('`').trim_end();
        let word = before.rsplit(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or("");
        let leaf = token.trim_end_matches('/').rsplit('/').next().unwrap_or(token);
        let names_a_file = !token.ends_with('/') && leaf.trim_start_matches('.').contains('.');
        if !matches!(word, "to" | "into" | "as") && !(matches!(word, "in" | "at") && names_a_file) {
            return false;
        }
        let clause_start = match self.bounds.partition_point(|&b| b < at) {
            0 => 0,
            n => self.bounds[n - 1] + 1,
        };
        // The last verb of the clause before the path.
        let Some(&verb) = self.verbs[..self.verbs.partition_point(|&v| v < at)].last().filter(|&&v| v >= clause_start) else {
            return false;
        };
        // The preposition is the verb's own: "Write the final report to",
        // not "Write the summary as described in", "Generate the client
        // according to", "move on to".
        let between = &self.masked[verb..at];
        let mut words = between.split(|c: char| !c.is_ascii_alphanumeric() && c != '\'').filter(|w| !w.is_empty());
        words.next();
        let words: Vec<&str> = words.collect();
        let inner = &words[..words.len().saturating_sub(1)];
        !inner.iter().any(|w| matches!(*w, "as" | "on" | "per") || (w.len() > 4 && (w.ends_with("ed") || w.ends_with("ing"))))
    }
}

/// The lines of a list under a lead-in that says to make the files it
/// lists ("Create the following files:"), with their continuation lines.
/// The list ends at a heading or at the first prose line after it that is
/// not part of it (blank lines are not prose lines). Under a lead-in that
/// is itself a list item, only the items nested deeper belong to it: the
/// next step of the outer list is not one of the files.
pub(super) fn listed_to_create(prose: &[ProseLine]) -> BTreeSet<u32> {
    let is_item = |t: &str| {
        t.starts_with("- ") || t.starts_with("* ") || t.starts_with("+ ") || {
            let digits = t.bytes().take_while(u8::is_ascii_digit).count();
            digits > 0 && (t[digits..].starts_with(". ") || t[digits..].starts_with(") "))
        }
    };
    let indent = |t: &str| t.len() - t.trim_start_matches([' ', '\t']).len();
    let mut out = BTreeSet::new();
    // (section, the least indentation of a line of the list) while the
    // list under a lead-in goes on.
    let mut open: Option<(usize, usize)> = None;
    let mut in_list = false;
    for p in prose {
        if let Some((section, least)) = open {
            let deep = indent(&p.text) >= least;
            if p.section == section && deep && (is_item(p.text.trim()) || (in_list && indent(&p.text) > least)) {
                out.insert(p.line);
                in_list = true;
                continue;
            }
            open = None;
            in_list = false;
        }
        if is_create_lead_in(&p.text) {
            let own = indent(&p.text);
            open = Some((p.section, if is_item(p.text.trim()) { own + 1 } else { own }));
        }
    }
    out
}

/// "Create the following files:", "2. **Add these new files:**": a verb of
/// `LEAD_IN_VERBS`, then `(the) following|these (new) file(s)`, then the
/// colon and nothing else.
fn is_create_lead_in(text: &str) -> bool {
    if !text.trim().trim_end_matches(['*', '_']).ends_with(':') || !text.contains(['f', 'F']) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    let mut words = lower.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).rev().peekable();
    let mut next_if = |want: &[&str]| words.next_if(|w| want.contains(w)).is_some();
    if !next_if(&["files", "file"]) {
        return false;
    }
    next_if(&["new"]);
    if !next_if(&["following", "these"]) {
        return false;
    }
    next_if(&["the"]);
    next_if(LEAD_IN_VERBS)
}

/// "in the website repo", "from our docs repository": the line is about a
/// named repository other than this one, and its paths and scripts are
/// that repository's.
fn names_another_repo(lower: &str) -> bool {
    // Most lines do not say "repo" at all, and the pattern is ASCII: no
    // Unicode tables to build the first time, none to consult afterwards.
    if !lower.contains(" repo") {
        return false;
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?-u)\b(?:in|from|into|to|of) (?:the|our|a) ([a-z0-9_-]+) repo(?:sitory)?\b").expect("another-repo pattern")
    });
    const THIS_ONE: &[&str] = &["git", "whole", "entire", "same", "current", "main", "root", "mono", "local", "this"];
    re.captures_iter(lower).any(|c| !THIS_ONE.contains(&&c[1]))
}

/// What a line says about the paths in it, worked out once for the line
/// and not once for each code span: a row of a table can hold hundreds of
/// spans, and reading the whole row again for each is quadratic.
pub(super) struct LineSense {
    lower: String,
    /// The line is about another repository ("in the website repo").
    another_repo: bool,
    /// No path on the line is one the reader is told exists.
    no_reference: bool,
}

impl LineSense {
    pub(super) fn of(line: &str) -> LineSense {
        let lower = line.to_ascii_lowercase();
        let another_repo = names_another_repo(&lower);
        let no_reference = another_repo || NOT_A_REFERENCE.iter().any(|w| lower.contains(w));
        LineSense { lower, another_repo, no_reference }
    }

    /// The whole line is an aside ("for example", "in the website repo"):
    /// what it names is not this repository's, or not meant literally.
    pub(super) fn is_aside(&self) -> bool {
        self.no_reference
    }

    /// Is the path at byte `at` mentioned as something other than a file
    /// the reader is told exists?
    pub(super) fn illustrative(&self, at: usize) -> bool {
        if self.no_reference {
            return true;
        }
        let before = &self.lower[..at.min(self.lower.len())];
        let mut words = before.split(|c: char| !c.is_ascii_alphanumeric() && c != '\'').filter(|w| !w.is_empty()).rev();
        words.by_ref().take(3).any(|w| MAKES_THE_PATH.contains(&w))
    }
}

/// Columns of a line for byte offsets that only grow: each is counted from
/// the one before, not from the start of the line.
pub(super) struct Columns<'a> {
    line: &'a str,
    byte: usize,
    col: u32,
}

impl<'a> Columns<'a> {
    pub(super) fn of(line: &'a str) -> Columns<'a> {
        Columns { line, byte: 0, col: 1 }
    }

    pub(super) fn at(&mut self, byte: usize) -> u32 {
        let byte = byte.min(self.line.len());
        if byte < self.byte || !self.line.is_char_boundary(byte) {
            return col_at(self.line, byte);
        }
        self.col += self.line[self.byte..byte].chars().count() as u32;
        self.byte = byte;
        self.col
    }
}

/// A stale path: no directory from the file's own up to the root resolves
/// it, yet the file's directory or the root holds its first directory.
/// Without that anchor the token is a path of some other project, an
/// import specifier (`next/image`), a MIME type, a branch (`origin/main`)
/// or an example, and lint stays quiet.
fn stale_path(file: &LintFile, cached: &Cached<'_>, token: &str) -> Option<Diagnostic> {
    stale_path_asking(file, cached, token, None)
}

/// `stale_path`, or with `asks` its first half: the path it would ask git
/// about is noted there and nothing is reported, so that a file's paths
/// can be asked about together before they are checked one by one.
fn stale_path_asking(file: &LintFile, cached: &Cached<'_>, token: &str, asks: Option<&mut StaleAsks>) -> Option<Diagnostic> {
    let facts = cached.inner;
    let (root, rel) = (file.root.as_deref()?, file.rel.as_deref()?);
    let lead: Vec<&str> = token.trim_end_matches('/').split('/').collect();
    if lead.iter().any(|p| GENERATED_DIRS.contains(p)) {
        return None;
    }
    // `docs/ChapXX/XX.Y.md`, `logs/YYYY-MM-DD.md`: a pattern for many files.
    if lead.iter().any(|p| p.contains("XX") || p.contains("YYYY")) {
        return None;
    }
    let all = bases(rel);
    if all.iter().any(|base| join_rel(base, token).is_some_and(|p| facts.path_exists(root, &p))) {
        return None;
    }
    // The deepest existing prefix, seen from the file's directory or the
    // root. A directory in between (`packages/` for a file in
    // `packages/a/`) is where a sibling package's import path would
    // falsely anchor.
    let mut anchor: Option<(usize, String, &String)> = None;
    let own = all.first()?;
    let anchors = if describes_repo(rel) { vec![own, all.last()?] } else { vec![own] };
    for base in anchors {
        for depth in (1..lead.len()).rev() {
            if lead[..depth].iter().all(|p| *p == "..") {
                break;
            }
            let Some(prefix) = join_rel(base, &lead[..depth].join("/")) else { continue };
            if !prefix.is_empty() && facts.path_exists(root, &prefix) {
                if anchor.as_ref().is_none_or(|(d, _, _)| depth > *d) {
                    anchor = Some((depth, prefix, base));
                }
                break;
            }
        }
    }
    let (depth, prefix, base) = anchor?;
    let missing = lead[depth];
    let leaf = lead[lead.len() - 1];
    let has_extension = leaf.trim_start_matches('.').contains('.');
    if file.tree_names.contains(leaf) {
        return None;
    }
    let siblings = cached.list_dir(root, &prefix);
    // `tools/list`, `docs/my-branch`, `core/devalue` (a module without
    // its extension), `packages/x/native` (where a build puts its output):
    // a name with a slash is a path only when it says so, with a file
    // extension or a closing slash.
    if !token.ends_with('/') && !has_extension {
        return None;
    }
    let stem = leaf.split('.').next().unwrap_or(leaf).to_ascii_lowercase();
    if PLACEHOLDER_STEMS.contains(&stem.as_str()) || stem.starts_with("your") || stem.starts_with("my-") || stem.starts_with("my_") {
        return None;
    }
    if depth == lead.len() - 1 && is_numbered_pattern(leaf, &siblings) {
        return None;
    }
    // "the catalog at `other-skill`'s `references/catalog.md`": the path
    // of a neighbouring skill, written the way that skill writes it.
    if let Some(parent) = join_rel(own, "..") {
        let neighbour = |name: &String| join_rel(&parent, &format!("{name}/{token}")).is_some_and(|p| facts.path_exists(root, &p));
        // Only a neighbour with an entry of the path's first name can hold
        // it. A path that starts with `./` or `../` is tried at each.
        let dots = |part: &&str| matches!(*part, "." | "..");
        let found = match lead[0] {
            "" | "." | ".." => cached.list_dir(root, &parent).iter().any(neighbour),
            first if lead.iter().any(dots) => cached.neighbours_with(root, &parent, first).iter().any(neighbour),
            _ => cached.neighbour_has(root, &parent, token.trim_end_matches('/')),
        };
        if found {
            return None;
        }
    }
    // A directory pattern of `.gitignore` (`.kb/workspace/`) matches a path
    // that is not on disk only when the path is asked about with its slash.
    let as_written = |p: String| if token.ends_with('/') { format!("{p}/") } else { p };
    let asked = join_rel(base, token).map(as_written);
    if let Some(asks) = asks {
        asks.tokens.insert(token.to_owned());
        asks.paths.extend(asked);
        return None;
    }
    if asked.is_some_and(|p| cached.is_ignored(root, &p)) {
        return None;
    }
    // A skill's working files (`assets/manifest.json`, which its script
    // writes when it runs) are named in the skill's own code. Not so a
    // script or a page missing from a directory that is there: one script
    // naming another, or a page in a comment, is a second reference to a
    // file that is gone. (`assets/transcripts/transcript.txt`, whose
    // directory is missing too, is still something a run creates.)
    let extension = leaf.rsplit_once('.').map(|(_, ext)| ext.to_ascii_lowercase()).unwrap_or_default();
    let kept_in_the_repository = SOURCE_EXTENSIONS.contains(&extension.as_str()) || super::facts::PROSE_EXTENSIONS.contains(&extension.as_str());
    let written_at_run_time = !kept_in_the_repository || depth < lead.len() - 1;
    if written_at_run_time
        && base == own
        && rel.rsplit('/').next() == Some(SKILL_FILE_NAME)
        && cached.named_in_code(root, own, leaf, token.ends_with('/'))
    {
        return None;
    }
    if !token.starts_with("../") && cached.exists_somewhere(root, token.trim_end_matches('/')) {
        return None;
    }
    let d = Diagnostic::new(Code::W103, &file.file.path, Pos::default(), format!("`{token}` does not exist"));
    Some(match nearest(missing, siblings.iter()) {
        Some(close) => d.with_hint(format!("did you mean `{}/{close}`?", lead[..depth].join("/"))),
        None => d.with_hint(format!("{prefix}/ has no `{missing}`; fix the name, or remove the reference")),
    })
}

/// A command reference found in a backticked span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CommandRef {
    /// A package script: the manager as written (`pnpm run`), the script,
    /// and whether an installed binary of that name would also run.
    Script { manager: String, name: String, bins_run: bool },
    /// A make target.
    Target(String),
}

fn script_name(token: &str) -> Option<&str> {
    let ok = !token.is_empty()
        && !token.starts_with('-')
        && token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-' | '.' | '@' | '/'));
    ok.then_some(token)
}

/// Script file extensions checked inside multi-word command spans.
const SCRIPT_EXTENSIONS: &[&str] = &["sh", "py", "mjs", "ts", "js"];

fn is_env_assignment(token: &str) -> bool {
    let Some((lhs, _)) = token.split_once('=') else { return false };
    let mut chars = lhs.chars();
    let Some(first) = chars.next() else { return false };
    (first.is_ascii_alphabetic() || first == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_script_path(token: &str) -> bool {
    let Some((_, ext)) = token.rsplit_once('.') else { return false };
    SCRIPT_EXTENSIONS.iter().any(|&e| ext.eq_ignore_ascii_case(e))
}

/// Where a `cd` / `pushd` in a command span stops later words from being
/// read against this file's directory: `(any, leaves)`, each the byte offset
/// just past the first such command. `any` is the first `cd <dir>` of any
/// kind (a path after it is relative to `<dir>`); `leaves` is the first one
/// that goes above or outside the repository (`..`, `/`, `~`, a variable, `-`),
/// after which scripts and make targets belong to some other project. Either
/// is the span's length when there is none.
pub(super) fn cd_cuts(span: &str) -> (usize, usize) {
    let bytes = span.as_bytes();
    let (mut any, mut leaves) = (span.len(), span.len());
    let mut start = 0;
    let mut i = 0;
    while i <= bytes.len() {
        let at_end = i == bytes.len();
        let sep = if at_end {
            0
        } else if bytes[i..].starts_with(b"&&") || bytes[i..].starts_with(b"||") {
            2
        } else if matches!(bytes[i], b';' | b'|' | b'\n') {
            1
        } else {
            i += 1;
            continue;
        };
        let mut words = span[start..i].split_whitespace();
        let mut program = words.next().unwrap_or("");
        if program == "$" {
            program = words.next().unwrap_or("");
        }
        if matches!(program.trim_start_matches('('), "cd" | "pushd") {
            if let Some(dir) = words.next() {
                let dir = dir.trim_matches(['"', '\'']);
                any = any.min(i);
                if dir.starts_with("..") || dir.starts_with(['/', '~', '$', '-']) {
                    leaves = i;
                    break;
                }
            }
        }
        if at_end {
            break;
        }
        i += sep;
        start = i;
    }
    (any, leaves)
}

/// Extracts `(byte_offset_in_span, path_token)` for script-path arguments
/// (`*.sh`, `*.py`, `*.mjs`, `*.ts`, `*.js`) inside a multi-word command span.
/// Words after a `cd` are relative to another directory and are left out.
pub(super) fn command_script_paths(span: &str) -> Vec<(usize, &str)> {
    let span = &span[..cd_cuts(span).0];
    let mut out = Vec::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut prev_output_flag = false;
    let bytes = span.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let raw = &span[start..i];
        let trimmed = raw.trim_matches(['"', '\'']);
        let lead_trim = raw.len() - raw.trim_start_matches(['"', '\'']).len();
        if matches!(trimmed, "-o" | "--output" | ">" | ">>") {
            prev_output_flag = true;
            continue;
        }
        if prev_output_flag {
            prev_output_flag = false;
            continue;
        }
        if let Some(tok) = path_token(trimmed) {
            if is_script_path(tok) && seen.insert(tok) {
                let offset = start + lead_trim;
                out.push((offset, tok));
            }
        }
    }
    out
}

/// The script and make-target references of a backticked span that holds
/// a command line. Anything it is not sure about gives nothing.
pub(super) fn command_refs(span: &str) -> Vec<CommandRef> {
    // After a `cd` out of the repository, `npm run x` and `make y` are
    // another project's.
    let span = &span[..cd_cuts(span).1];
    let mut out = Vec::new();
    for segment in span.split("&&").flat_map(|s| s.split("||")).flat_map(|s| s.split([';', '|'])) {
        let mut tokens: Vec<&str> = segment.split_whitespace().collect();
        if tokens.first() == Some(&"$") {
            tokens.remove(0);
        }
        while tokens.first().is_some_and(|t| is_env_assignment(t)) {
            tokens.remove(0);
        }
        let Some(program) = tokens.first().copied() else { continue };
        // Skip leading package-manager scoping flags (`--filter`, `-C`, `--prefix`).
        let mut idx = 1usize;
        if matches!(program, "pnpm" | "yarn" | "npm" | "bun") {
            while idx < tokens.len() {
                let tok = tokens[idx];
                if matches!(tok, "--filter" | "-C" | "--prefix") {
                    idx += 2;
                } else if tok.starts_with("--filter=") || tok.starts_with("--prefix=") || tok.starts_with("-C=") {
                    idx += 1;
                } else {
                    break;
                }
            }
        }
        let arg = |offset: usize| tokens.get(idx + offset).copied();
        match program {
            "pnpm" | "yarn" => match arg(0) {
                Some("run") => {
                    if let Some(name) = arg(1).and_then(script_name) {
                        // `yarn run x` also runs a binary; `pnpm run x` does not.
                        out.push(CommandRef::Script { manager: format!("{program} run"), name: name.to_owned(), bins_run: program == "yarn" });
                    }
                }
                Some(word) if !PM_BUILTINS.contains(&word) => {
                    if let Some(name) = script_name(word) {
                        out.push(CommandRef::Script { manager: program.to_owned(), name: name.to_owned(), bins_run: true });
                    }
                }
                _ => {}
            },
            "npm" | "bun" => {
                if matches!(arg(0), Some("run") | Some("run-script")) && !(program == "bun" && arg(0) == Some("run-script")) {
                    if let Some(name) = arg(1).and_then(script_name) {
                        // `bun run` also runs files and binaries.
                        let bun = program == "bun";
                        if !(bun && (name.contains('.') || name.contains('/'))) {
                            out.push(CommandRef::Script { manager: format!("{program} run"), name: name.to_owned(), bins_run: bun });
                        }
                    }
                }
            }
            "make" => {
                let rest = &tokens[1..];
                let plain = |t: &&str| t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'));
                // A flag (`-C dir`, `-f file`) changes which Makefile is read.
                if rest.iter().any(|t| t.starts_with('-')) {
                    continue;
                }
                let targets: Vec<&&str> = rest.iter().filter(|t| !t.contains('=')).collect();
                // "`make sure ...`", "`make it work`": English, not a command.
                let english = targets.first().is_some_and(|t| ["sure", "it", "a", "an", "the", "sense", "use", "this", "that", "your"].contains(*t));
                if !english && targets.iter().all(|t| plain(t)) {
                    out.extend(targets.iter().map(|t| CommandRef::Target((**t).to_owned())));
                }
            }
            _ => {}
        }
    }
    out
}

fn stale_command(file: &LintFile, facts: &Cached<'_>, reference: &CommandRef) -> Option<Diagnostic> {
    let (root, rel) = (file.root.as_deref()?, file.rel.as_deref()?);
    match reference {
        CommandRef::Script { manager, name, bins_run } => {
            // Fast path: check root package.json first so repos whose referenced
            // scripts live at the root never walk workspace package.json files.
            if let Some((root_scripts, root_bins)) = facts.root_package_info(root) {
                let root_scripts = root_scripts?;
                if root_scripts.contains(name) {
                    return None;
                }
                if *bins_run && (KNOWN_BINS.contains(&name.as_str()) || root_bins.contains(name)) {
                    return None;
                }
            }
            let scripts = facts.scripts(root)?;
            if scripts.contains(name) {
                return None;
            }
            if *bins_run && (KNOWN_BINS.contains(&name.as_str()) || facts.bins(root).contains(name)) {
                return None;
            }
            let d = Diagnostic::new(Code::W103, &file.file.path, Pos::default(), format!("`{manager} {name}`: no script `{name}` in package.json"));
            Some(match nearest(name, scripts.iter()) {
                Some(close) => d.with_hint(format!("did you mean `{close}`?")),
                None => d,
            })
        }
        CommandRef::Target(name) => {
            // The Makefile of the file's directory or of one above it.
            let mut all: BTreeSet<String> = BTreeSet::new();
            let mut any = false;
            for base in bases(rel) {
                match facts.makefile(root, &base) {
                    Makefile::Untrusted => return None,
                    Makefile::Absent => {}
                    Makefile::Targets(targets) => {
                        any = true;
                        all.extend(targets);
                    }
                }
            }
            if !any || all.contains(name) {
                return None;
            }
            let d = Diagnostic::new(Code::W103, &file.file.path, Pos::default(), format!("`make {name}`: no target `{name}` in the Makefile"));
            Some(match nearest(name, all.iter()) {
                Some(close) => d.with_hint(format!("did you mean `{close}`?")),
                None => d,
            })
        }
    }
}

/// W103: stale references in prose (never inside a fence): a backticked
/// repo-relative path that does not exist, a `pnpm|npm run|yarn|bun run
/// <script>` whose script is not in package.json, a `make <target>` not in
/// the Makefile. Skips globs, URLs, placeholders, absolute and home paths,
/// multi-word spans that are not commands, and everything when `root` is
/// `None`.
#[cfg(test)]
pub fn check_stale_references(file: &LintFile, facts: &dyn RepoFacts) -> Vec<Diagnostic> {
    let prose_lines: Vec<ProseLine> = visible_prose(&file.file)
        .into_iter()
        .filter_map(|v| match v {
            Visible::Prose(line) => Some(line.clone()),
            Visible::FenceOpen(_, _) => None,
        })
        .collect();
    stale_references_with_prose(file, &prose_lines, &Cached::new(facts))
}

/// Source file extensions checked for stale symbol references (W103).
const SOURCE_EXTENSIONS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts", "py", "go", "java", "kt", "kts", "rb", "php", "cs",
    "cpp", "cc", "cxx", "c", "h", "hpp", "swift", "scala", "ex", "exs", "zig", "lua", "sh", "bash", "zsh",
];

/// Standard library / common external PascalCase types excluded from W103 symbol checks.
const COMMON_PASCAL_TYPES: &[&str] = &[
    "HashMap", "BTreeMap", "HashSet", "BTreeSet", "PathBuf", "OsString", "OsStr", "VecDeque", "RefCell", "OnceLock",
    "AtomicUsize", "AtomicBool", "AtomicU32", "AtomicU64", "AbortController", "EventEmitter", "FormData",
    "SearchParams", "URLSearchParams", "NextRequest", "NextResponse", "ReactNode", "ReactElement", "TypeError",
    "RangeError", "SyntaxError", "ReferenceError", "ErrorBoundary", "TypeScript", "JavaScript", "PostgreSQL",
    "GraphQL", "OpenAI", "GitHub", "GitLab", "MacOS", "WebSocket", "LocalStorage", "SessionStorage", "ReadOnly",
    "PartialEq", "PartialOrd", "DefaultHasher", "StringBuilder", "ArrayList", "LinkedList", "DateTime",
];

/// Generic single-word function names excluded even when written with `()`.
const COMMON_CALL_NAMES: &[&str] = &[
    "main", "init", "test", "lint", "build", "check", "start", "stop", "open", "read", "write", "save", "load",
    "send", "emit", "exec", "eval", "exit", "kill", "wait", "sleep", "fetch", "parse", "print", "panic", "todo",
    "drop", "clone", "copy", "push", "pop", "next", "prev", "keys", "values", "entries", "filter", "reduce", "slice",
    "splice", "split", "join", "trim", "match", "replace", "search", "sort", "find", "some", "every", "includes",
    "require", "import", "export", "return", "throw", "catch", "finally", "typeof", "sizeof", "unwrap", "expect",
    "default", "from", "into", "format", "assert", "debug", "info", "warn", "error", "trace", "super", "self",
    "this", "render", "close", "flush", "clear", "reset", "abort", "apply", "call", "bind", "then", "done", "fail",
    "pass", "skip", "only",
];

/// External module/crate namespaces excluded for `ns::symbol` lookups.
const EXTERNAL_NS: &[&str] = &[
    "std", "core", "alloc", "tokio", "serde", "serde_json", "anyhow", "clap", "regex", "tracing", "log", "axum",
    "actix", "sqlx", "diesel", "hyper", "reqwest", "futures", "chrono", "uuid", "itertools", "rand",
];

/// Common global/stdlib receivers excluded for `recv.method()` lookups.
const STDLIB_RECEIVERS: &[&str] = &[
    "console", "Math", "Object", "Array", "JSON", "Promise", "process", "window", "document", "fs", "path", "os",
    "sys", "std", "fmt", "http", "vi", "jest", "expect", "test", "it", "describe", "assert", "ctx", "req", "res",
    "app", "db", "git", "npm", "pnpm", "cargo", "str", "vec", "iter", "self", "this", "super",
];

/// Prohibition / migration words before a symbol that indicate it is forbidden
/// or being replaced (so its absence from the target file is expected).
const SYMBOL_PROHIBITION_WORDS: &[&str] = &[
    "never", "not", "don't", "doesn't", "mustn't", "shouldn't", "avoid", "forbid", "forbids", "forbidden", "ban",
    "bans", "banned", "prohibit", "prohibits", "prohibited", "disallow", "disallowed", "without", "instead",
    "rather", "replace", "replacing", "replaced", "remove", "removing", "removed", "drop", "dropping", "dropped",
    "migrate", "migrating", "migrated", "deprecate", "deprecated",
];

/// Well-known standard runtime / CI / Ratchet environment variables that never
/// need to appear in `.env.example`.
const STANDARD_ENV_VARS: &[&str] = &[
    "PATH", "HOME", "USER", "SHELL", "TERM", "LANG", "LC_ALL", "PWD", "OLDPWD", "TMPDIR", "EDITOR", "VISUAL",
    "CI", "DEBUG", "VERBOSE", "TZ", "PORT", "HOST", "HOSTNAME",
    "NODE_ENV", "NODE_OPTIONS", "NODE_PATH", "NPM_TOKEN", "PNPM_HOME",
    "RUST_LOG", "RUST_BACKTRACE", "RUSTFLAGS", "CARGO_HOME", "CARGO_TARGET_DIR", "CARGO_MANIFEST_DIR",
    "GOPATH", "GOROOT", "GOBIN", "CGO_ENABLED", "GOOS", "GOARCH",
    "PYTHONPATH", "VIRTUAL_ENV", "PIP_INDEX_URL", "UV_CACHE_DIR",
    "JAVA_HOME", "ANDROID_HOME", "GRADLE_HOME",
    "GITHUB_ACTIONS", "GITHUB_TOKEN", "GITHUB_WORKSPACE", "GITHUB_SHA", "GITHUB_REF", "GITHUB_REPOSITORY",
    "GITHUB_ACTOR", "GITHUB_EVENT_NAME", "GITHUB_ENV", "GITHUB_OUTPUT", "GITHUB_PATH", "GITHUB_STEP_SUMMARY",
    "GITLAB_CI", "CIRCLECI", "TRAVIS", "BUILDKITE", "VERCEL", "VERCEL_ENV", "VERCEL_URL", "NETLIFY",
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE",
    "GOOGLE_APPLICATION_CREDENTIALS", "GCP_PROJECT",
    "DOCKER_HOST", "DOCKER_BUILDKIT", "COMPOSE_PROJECT_NAME",
    "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS",
    "NO_COLOR", "FORCE_COLOR", "CLICOLOR", "COLORTERM",
    "GIT_DIR", "GIT_WORK_TREE", "GIT_OPTIONAL_LOCKS", "GIT_TERMINAL_PROMPT", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL",
    "RATCHET_STATE_DIR", "RATCHET_BIN", "RATCHET_VERSION", "RATCHET_MODEL", "RATCHET_LOG",
    "RATCHET_SLOW_HOOK_MS", "RATCHET_DEADLINE_SCALE", "RATCHET_CONFIG_DIR",
    "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY",
];

/// Non-env ALL_CAPS tokens (HTTP statuses, SQL terms, encoding names, exit codes).
const NON_ENV_ALL_CAPS: &[&str] = &[
    "NOT_FOUND", "BAD_REQUEST", "INTERNAL_SERVER_ERROR", "TOO_MANY_REQUESTS", "SERVICE_UNAVAILABLE",
    "METHOD_NOT_ALLOWED", "NO_CONTENT", "PRIMARY_KEY", "FOREIGN_KEY", "UTF_8", "ISO_8601", "SHA_256",
    "HTTP_OK", "HTTP_STATUS", "EXIT_SUCCESS", "EXIT_FAILURE", "EXIT_CLEAN", "EXIT_PROBLEMS",
];

/// Generic prefixes too common to imply an env-var family by themselves.
const GENERIC_ENV_PREFIXES: &[&str] = &[
    "MAX", "MIN", "NEW", "OLD", "USE", "GET", "SET", "HAS", "RUN", "LOG", "APP", "API", "DEV", "ERR", "SQL",
    "URL", "KEY", "JWT", "SSL", "TLS", "TCP", "UDP", "DNS", "CLI", "GUI", "DOM", "CSS", "SVG", "PDF", "PNG",
    "JPG", "CSV", "XML", "TXT", "HTTP", "UTF", "ISO", "SHA", "EXIT",
];

fn is_source_file_path(token: &str) -> bool {
    let trimmed = token.trim_end_matches('/');
    let Some((_, ext)) = trimmed.rsplit_once('.') else { return false };
    SOURCE_EXTENSIONS.iter().any(|&e| ext.eq_ignore_ascii_case(e))
}

fn resolve_existing_source_file(file: &LintFile, facts: &dyn RepoFacts, token: &str) -> Option<String> {
    if !is_source_file_path(token) {
        return None;
    }
    let (root, rel) = (file.root.as_deref()?, file.rel.as_deref()?);
    let all = bases(rel);
    let search: &[String] = if describes_repo(rel) { &all } else { &all[..all.len().min(1)] };
    for base in search {
        if let Some(joined) = join_rel(base, token) {
            if !joined.is_empty() && facts.path_exists(root, &joined) {
                return Some(joined);
            }
        }
    }
    None
}

fn prohibited_symbol_context(line: &str, at: usize) -> bool {
    let clause = stance_clause_before(line, at.min(line.len())).to_ascii_lowercase();
    clause
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '\'')
        .filter(|w| !w.is_empty())
        .any(|w| SYMBOL_PROHIBITION_WORDS.contains(&w))
}

/// Extracts `(search_ident, display_ident)` when `span` looks like a concrete
/// source-code symbol (`createBillingClient()`, `useAuthSession`, `parse_config`,
/// `BillingClient`, `BillingService::create_client()`).
fn extract_symbol_candidate(span: &str) -> Option<(&str, &str)> {
    let raw = span.trim().trim_end_matches(['.', ',', ';', ':']);
    if raw.is_empty() || raw.contains(['/', '\\']) {
        return None;
    }
    let (callee, is_call) = if let Some(paren) = raw.find('(') {
        if !raw.ends_with(')') || raw.contains('\n') {
            return None;
        }
        (&raw[..paren], true)
    } else {
        (raw, false)
    };
    if callee.is_empty() || callee.contains(char::is_whitespace) {
        return None;
    }
    let ident = if callee.contains("::") {
        let mut parts = callee.split("::");
        let first = parts.next()?;
        if EXTERNAL_NS.contains(&first) {
            return None;
        }
        let last = callee.rsplit("::").next()?;
        if !callee.split("::").all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
            return None;
        }
        last
    } else if let Some((recv, method)) = callee.rsplit_once('.') {
        if !is_call || recv.is_empty() || recv.contains('.') || STDLIB_RECEIVERS.contains(&recv) {
            return None;
        }
        if !recv.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        method
    } else {
        callee
    };

    if ident.len() < 4 || ident.starts_with("__") {
        return None;
    }
    let bytes = ident.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return None;
    }
    // Exclude ALL_CAPS constants/env vars/HTTP methods.
    if bytes.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_') {
        return None;
    }

    let has_upper = bytes.iter().any(u8::is_ascii_uppercase);
    let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
    let is_camel = bytes[0].is_ascii_lowercase() && has_upper;
    let is_snake = ident.contains('_') && has_lower && !ident.starts_with('_') && !ident.ends_with('_');
    let is_multi_pascal = bytes[0].is_ascii_uppercase()
        && has_lower
        && bytes
            .windows(2)
            .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
        && !COMMON_PASCAL_TYPES.contains(&ident);

    if is_camel || is_snake || is_multi_pascal {
        return Some((ident, ident));
    }
    if is_call && has_lower && !COMMON_CALL_NAMES.contains(&ident) {
        return Some((ident, ident));
    }
    None
}

/// Fast word-boundary identifier lookup in a source file.
fn contains_word(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut from = 0;
    while let Some(pos) = haystack[from..].find(needle) {
        let start = from + pos;
        let end = start + nb.len();
        let left_ok = start == 0 || !is_ident(hb[start - 1]);
        let right_ok = end == hb.len() || !is_ident(hb[end]);
        if left_ok && right_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

fn is_env_var_name(tok: &str) -> bool {
    if tok.len() < 5 || !tok.contains('_') || tok.starts_with('_') || tok.ends_with('_') {
        return false;
    }
    let bytes = tok.as_bytes();
    if !bytes[0].is_ascii_uppercase()
        || !bytes.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return false;
    }
    let mut segments = 0usize;
    let mut alpha_segments = 0usize;
    for (idx, seg) in tok.split('_').enumerate() {
        if seg.is_empty() {
            return false;
        }
        if idx == 0 && seg.len() < 2 {
            return false;
        }
        segments += 1;
        if seg.bytes().any(|b| b.is_ascii_uppercase()) {
            alpha_segments += 1;
        }
    }
    segments >= 2 && alpha_segments >= 2
}

fn is_placeholder_or_non_env(var: &str) -> bool {
    if STANDARD_ENV_VARS.contains(&var) || NON_ENV_ALL_CAPS.contains(&var) {
        return true;
    }
    ["YOUR_", "MY_", "EXAMPLE_", "SAMPLE_", "FAKE_", "DUMMY_", "FOO_", "BAR_", "PLACEHOLDER_", "XXX_"]
        .iter()
        .any(|p| var.starts_with(p))
}

/// Extracts `(var_name, explicit_env_syntax)` from a backticked span.
fn extract_env_var_candidate(span: &str) -> Option<(&str, bool)> {
    let trimmed = span.trim().trim_end_matches(['.', ',', ';', ':']);
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("export ") {
        let tok = rest.split_whitespace().next()?;
        let lhs = tok.split_once('=').map(|(l, _)| l).unwrap_or(tok);
        return is_env_var_name(lhs).then_some((lhs, true));
    }
    if trimmed.contains(char::is_whitespace) {
        return None;
    }
    let mut explicit = false;
    let mut tok = trimmed;
    if let Some(rest) = tok.strip_prefix('$') {
        explicit = true;
        tok = rest.strip_prefix('{').and_then(|s| s.strip_suffix('}')).unwrap_or(rest);
    } else if let Some((lhs, _)) = tok.split_once('=') {
        explicit = true;
        tok = lhs;
    }
    is_env_var_name(tok).then_some((tok, explicit))
}

fn line_has_env_context(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains(".env")
        || lower.contains("process.env")
        || lower.contains("std::env")
        || lower.contains("os.environ")
        || lower.contains("os.getenv")
        || lower.contains("dotenv")
        || lower.contains("env-var")
        || lower.contains("env_var")
        || lower.contains("envvar")
    {
        return true;
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| matches!(w, "env" | "environment" | "variable" | "variables" | "vars" | "export"))
}

/// Files that set variables for a build: one named there (a Dockerfile
/// `ARG`, a Makefile variable, a workflow's `env:`) is not one the `.env`
/// template has to declare.
const BUILD_FILES: &[&str] = &["Makefile", "GNUmakefile", "makefile", "Dockerfile", "justfile", "Justfile"];

fn set_by_build_file(cached: &Cached<'_>, root: &Path, var: &str) -> bool {
    let workflows = ".github/workflows";
    let in_workflows = cached.inner.list_dir(root, workflows).into_iter().map(|name| format!("{workflows}/{name}"));
    BUILD_FILES
        .iter()
        .map(|name| (*name).to_owned())
        .chain(in_workflows)
        .any(|rel| cached.source_file(root, &rel).is_some_and(|text| contains_word(&text, var)))
}

fn shares_env_prefix(var: &str, catalog: &BTreeSet<String>) -> bool {
    let Some((prefix, _)) = var.split_once('_') else { return false };
    if prefix.len() < 3 || GENERIC_ENV_PREFIXES.contains(&prefix) {
        return false;
    }
    let with_sep = format!("{prefix}_");
    catalog.iter().any(|k| k.starts_with(&with_sep))
}

/// Words that may stand between a symbol and the file it is said to be in
/// without changing what the sentence claims.
const SYMBOL_CLAIM_FILLER: &[&str] = &[
    "and", "or", "the", "a", "an", "its", "also", "both", "is", "are", "lives", "live", "defined", "declared",
    "exported", "implemented", "found", "located", "file", "module", "function", "functions", "method", "methods",
    "class", "classes", "type", "types", "hook", "hooks", "helper", "helpers", "constant", "constants", "const",
    "component", "components", "struct", "trait", "enum", "interface",
];
/// "`symbol` in `file`": the word that must stand directly before the file.
const SYMBOL_CLAIM_LOCATIVES: &[&str] = &["in", "from", "inside", "within", "of"];
/// "`file` exports `symbol`": one of these must stand between them.
const SYMBOL_CLAIM_VERBS: &[&str] = &[
    "exports", "export", "defines", "define", "declares", "declare", "contains", "contain", "provides", "provide",
    "exposes", "expose", "implements", "implement", "has", "have", "holds", "hold",
];
/// The longest run of words between a symbol and its file that is still read
/// as one claim.
const SYMBOL_CLAIM_MAX_WORDS: usize = 8;

/// Whether the prose says that the symbol at `symbol` is in the source file
/// named at `source` (byte ranges of `masked`, a line whose code spans are
/// blanked). A line that names a file and a symbol does not, by itself, say
/// that one is in the other: a long paragraph names many of both. Only two
/// shapes count, with nothing but a few filler words and other code spans in
/// between: the symbol, a locative, the file ("`parse()` and `load()` in
/// `src/a.ts`"), or the file, a verb of definition or a `:` / `(`, the symbol
/// ("`src/a.ts` exports `parse`", "`src/a.ts`: `parse`, `load`").
fn claims_symbol_in_file(masked: &str, symbol: &std::ops::Range<usize>, source: &std::ops::Range<usize>) -> bool {
    let symbol_first = symbol.end <= source.start;
    let gap = if symbol_first {
        masked.get(symbol.end..source.start)
    } else if source.end <= symbol.start {
        masked.get(source.end..symbol.start)
    } else {
        None
    };
    let Some(gap) = gap else { return false };
    // The end of a sentence or of a clause ends the claim.
    if gap.contains(['.', ';', '!', '?', '。', '；', '！', '？', '—', '–', '[', ']']) {
        return false;
    }
    let lower = gap.to_lowercase();
    let words: Vec<&str> = lower.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
    if words.len() > SYMBOL_CLAIM_MAX_WORDS {
        return false;
    }
    if symbol_first {
        let Some(at) = words.iter().rposition(|w| SYMBOL_CLAIM_LOCATIVES.contains(w)) else { return false };
        // "in the file `src/a.ts`": only filler after the locative.
        !gap.contains(':')
            && words[at + 1..].iter().all(|w| matches!(*w, "the" | "file" | "module"))
            && words[..at].iter().all(|w| SYMBOL_CLAIM_FILLER.contains(w))
    } else if words.is_empty() {
        gap.contains([':', '('])
    } else {
        !gap.contains(':')
            && words.iter().any(|w| SYMBOL_CLAIM_VERBS.contains(w))
            && words.iter().all(|w| SYMBOL_CLAIM_VERBS.contains(w) || SYMBOL_CLAIM_FILLER.contains(w))
    }
}

/// The local source files that markdown links on `line` point to, for the
/// W103 symbol check: `(byte range of the link, raw target, resolved path)`.
fn markdown_link_source_files<'a>(
    line: &'a str,
    file: &LintFile,
    facts: &dyn RepoFacts,
) -> Vec<(std::ops::Range<usize>, &'a str, String)> {
    let mut out = Vec::new();
    if !line.contains("](") {
        return out;
    }
    let masked = mask_code(line);
    let bytes = masked.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b']' && bytes.get(i + 1) == Some(&b'(') {
            let start = i + 2;
            if let Some(close_rel) = masked[start..].find(')') {
                let raw = line[start..start + close_rel].trim();
                let raw = raw.split_whitespace().next().unwrap_or("");
                let clean = raw.trim_matches(['<', '>']);
                let path_part = clean.split(['#', '?']).next().unwrap_or(clean);
                if let Some(tok) = path_token(path_part) {
                    if let Some(resolved) = resolve_existing_source_file(file, facts, tok) {
                        // The whole `[label](target)`, so the prose around
                        // the link is read without its label.
                        let open = masked[..i].rfind('[').unwrap_or(i);
                        out.push((open..start + close_rel + 1, tok, resolved));
                    }
                }
                i = start + close_rel + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// A source file named on a line: where it is named, as it is written, and
/// its text when it could be read.
type LoadedSource<'a> = (&'a std::ops::Range<usize>, &'a str, Option<Arc<String>>);

#[cfg(test)]
pub(super) fn stale_references_with_prose(file: &LintFile, prose: &[ProseLine], cached: &Cached<'_>) -> Vec<Diagnostic> {
    let Some(root) = file.root.as_deref() else { return Vec::new() };
    // One question to git for the file's missing paths, not one for each.
    let asks = stale_reference_asks(file, prose, cached);
    if asks.paths.len() > 1 {
        cached.learn_ignored(root, &asks.paths);
    }
    stale_references_asked(file, prose, &asks.tokens, cached)
}

/// The references of a file that are stale unless git ignores them
/// (`stale_reference_asks`).
#[derive(Default)]
pub(super) struct StaleAsks {
    /// The paths to ask git about.
    pub(super) paths: Vec<String>,
    /// The references they are from, as they are written. Any other one in
    /// the file is there, or is not reported whatever git says.
    pub(super) tokens: BTreeSet<String>,
}

impl StaleAsks {
    fn add(&mut self, file: &LintFile, cached: &Cached<'_>, token: &str) {
        if !self.tokens.contains(token) {
            stale_path_asking(file, cached, token, Some(self));
        }
    }
}

/// The paths `stale_references_asked` will ask git about: the ones a file
/// names that are not on disk. `lint` collects them for every file of a
/// repository and asks once.
pub(super) fn stale_reference_asks(file: &LintFile, prose: &[ProseLine], cached: &Cached<'_>) -> StaleAsks {
    let mut asks = StaleAsks::default();
    let Some(rel) = file.rel.as_deref() else { return asks };
    if file.root.is_none() || is_specimen(rel) {
        return asks;
    }
    let facts = cached.inner;
    let listed = listed_to_create(prose);
    for line in prose.iter().filter(|line| line.text.as_bytes().contains(&b'`')) {
        let sense = LineSense::of(&line.text);
        let mut put: Option<PutSense> = None;
        for (at, span) in code_spans(&line.text) {
            if sense.illustrative(at.saturating_sub(1)) {
                continue;
            }
            if span.trim().contains(char::is_whitespace) {
                for (_, token) in command_script_paths(span) {
                    asks.add(file, cached, token);
                }
            } else if let Some(token) = path_token(without_place(span).unwrap_or(span))
                .filter(|token| resolve_existing_source_file(file, facts, token).is_none())
            {
                if listed.contains(&line.line) || put.get_or_insert_with(|| PutSense::of(&line.text)).puts_there(at.saturating_sub(1), token) {
                    continue;
                }
                asks.add(file, cached, token);
            }
        }
    }
    asks
}

/// `stale_references_with_prose` after git has been asked about the file's
/// missing paths. `asked` are the references those are from
/// (`StaleAsks::tokens`), the only ones that can be stale.
pub(super) fn stale_references_asked(file: &LintFile, prose: &[ProseLine], asked: &BTreeSet<String>, cached: &Cached<'_>) -> Vec<Diagnostic> {
    let stale_path = |token: &str| if asked.contains(token) { stale_path(file, cached, token) } else { None };
    let (Some(root), Some(rel)) = (file.root.as_deref(), file.rel.as_deref()) else {
        return Vec::new();
    };
    let facts = cached.inner;
    if is_specimen(rel) {
        return Vec::new();
    }
    let commands = describes_repo(rel);
    let listed = listed_to_create(prose);
    let mut out = Vec::new();
    for line in prose {
        if !line.text.as_bytes().contains(&b'`') {
            continue;
        }
        let spans = code_spans(&line.text);
        let sense = LineSense::of(&line.text);
        let mut put: Option<PutSense> = None;
        let mut columns = Columns::of(&line.text);
        let mut source_files: Vec<(std::ops::Range<usize>, &str, String)> = Vec::new();
        let mut path_span_offsets: BTreeSet<usize> = BTreeSet::new();

        for &(at, span) in &spans {
            let lead = span.len() - span.trim_start().len();
            let pos = Pos::new(line.line, columns.at(at + lead));
            if span.trim().contains(char::is_whitespace) {
                if commands && !sense.another_repo {
                    for mut d in command_refs(span).iter().filter_map(|r| stale_command(file, cached, r)) {
                        d.line = pos.line;
                        d.col = pos.col;
                        out.push(d);
                    }
                }
                if !sense.illustrative(at.saturating_sub(1)) {
                    for (tok_offset, token) in command_script_paths(span) {
                        if let Some(mut d) = stale_path(token) {
                            d.line = line.line;
                            d.col = col_at(&line.text, at + tok_offset);
                            out.push(d);
                        }
                    }
                }
            } else if let Some((token, placed)) = match without_place(span) {
                Some(path) => path_token(path).map(|token| (token, true)),
                None => path_token(span).map(|token| (token, false)),
            } {
                path_span_offsets.insert(at);
                if let Some(resolved) = resolve_existing_source_file(file, facts, token) {
                    // `src/a.rs:42` is a line of the file, not the file a
                    // symbol on the line is said to be in.
                    if !placed {
                        source_files.push((at..at + span.len(), token, resolved));
                    }
                } else if !sense.illustrative(at.saturating_sub(1))
                    && !listed.contains(&line.line)
                    && !put.get_or_insert_with(|| PutSense::of(&line.text)).puts_there(at.saturating_sub(1), token)
                {
                    if let Some(mut d) = stale_path(token) {
                        d.line = pos.line;
                        d.col = pos.col;
                        out.push(d);
                    }
                }
            }
        }

        // Also associate local source files referenced via markdown links on the same line.
        source_files.extend(markdown_link_source_files(&line.text, file, facts));

        let mut masked_line: Option<String> = None;
        let mut masked_sense: Option<LineSense> = None;

        // Gap 4a: a symbol the prose says is in an existing local source
        // file (`claims_symbol_in_file`), which that file does not have. The
        // file is read only for a line that names a symbol.
        let names_symbol = |(at, span): &(usize, &str)| !path_span_offsets.contains(at) && extract_symbol_candidate(span).is_some();
        if !source_files.is_empty() && spans.iter().any(names_symbol) {
            let loaded: Vec<LoadedSource<'_>> = source_files
                .iter()
                .map(|(range, tok, resolved)| (range, *tok, cached.source_file(root, resolved)))
                .collect();
            let all_readable = loaded.iter().all(|(_, _, content)| content.is_some());
            if all_readable {
                let masked = masked_line.get_or_insert_with(|| mask_code(&line.text)).as_str();
                for &(at, span) in &spans {
                    if path_span_offsets.contains(&at) {
                        continue;
                    }
                    if masked_sense.get_or_insert_with(|| LineSense::of(masked)).illustrative(at.saturating_sub(1))
                        || prohibited_symbol_context(masked, at.saturating_sub(1))
                    {
                        continue;
                    }
                    let Some((search_ident, display_ident)) = extract_symbol_candidate(span) else {
                        continue;
                    };
                    let symbol = at..at + span.len();
                    let Some(nearest_file) = loaded
                        .iter()
                        .filter(|(range, _, _)| claims_symbol_in_file(masked, &symbol, range))
                        .min_by_key(|(range, _, _)| range.start.abs_diff(at))
                        .map(|(_, tok, _)| *tok)
                    else {
                        continue;
                    };
                    // A symbol that any file named on the line has is not
                    // stale, whichever of them the sentence meant.
                    let found_any = loaded
                        .iter()
                        .any(|(_, _, content)| content.as_deref().is_some_and(|text| contains_word(text, search_ident)));
                    if !found_any {
                        let lead = span.len() - span.trim_start().len();
                        let pos = Pos::new(line.line, col_at(&line.text, at + lead));
                        out.push(
                            Diagnostic::new(
                                Code::W103,
                                &file.file.path,
                                pos,
                                format!("symbol `{display_ident}` not found in `{nearest_file}`"),
                            )
                            .with_hint(format!("update the symbol name or check `{nearest_file}`")),
                        );
                    }
                }
            }
        }

        // Gap 4b: Stale env-var reference against `.env.example` / `.env.sample` / `.env.template`.
        if commands {
            let mut env_ctx: Option<bool> = None;
            for &(at, span) in &spans {
                let Some((var, explicit)) = extract_env_var_candidate(span) else { continue };
                if is_placeholder_or_non_env(var) {
                    continue;
                }
                let masked = masked_line.get_or_insert_with(|| mask_code(&line.text)).as_str();
                if masked_sense.get_or_insert_with(|| LineSense::of(masked)).illustrative(at.saturating_sub(1)) {
                    continue;
                }
                let Some(catalog_arc) = cached.env_example(root) else { break };
                let (template_name, catalog) = catalog_arc.as_ref();
                if catalog.is_empty() || catalog.contains(var) {
                    continue;
                }
                let has_ctx = explicit
                    || *env_ctx.get_or_insert_with(|| line_has_env_context(&line.text))
                    || shares_env_prefix(var, catalog);
                if !has_ctx || set_by_build_file(cached, root, var) {
                    continue;
                }
                let lead = span.len() - span.trim_start().len();
                let pos = Pos::new(line.line, col_at(&line.text, at + lead));
                let d = Diagnostic::new(
                    Code::W103,
                    &file.file.path,
                    pos,
                    format!("env var `{var}` is not declared in `{template_name}`"),
                );
                out.push(match nearest(var, catalog.iter()) {
                    Some(close) => d.with_hint(format!("did you mean `{close}`?")),
                    None => d.with_hint(format!("add `{var}` to `{template_name}` or update the reference")),
                });
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// W105: broken markdown links and `@file` includes
// ---------------------------------------------------------------------------

/// File extensions recognised on `@path/to/file.ext` includes (so `@scope/pkg`
/// npm packages and email addresses are never flagged).
const INCLUDE_EXTENSIONS: &[&str] = &[
    "md", "mdx", "mdc", "txt", "json", "yaml", "yml", "toml", "sh", "ts", "tsx", "js", "jsx", "py", "rs", "go", "java",
];

fn link_target_exists(file: &LintFile, cached: &Cached<'_>, target: &str) -> bool {
    let Some(root) = file.root.as_deref() else { return true };
    match missing_link_candidates(file, cached, target) {
        // Not on disk under any base: a path git ignores is still there
        // for whoever builds it.
        Some(candidates) => candidates.iter().any(|joined| cached.is_ignored(root, joined)),
        None => true,
    }
}

/// Where a link target would be, from each base of the file, when it is at
/// none of them; `None` when it exists or names nothing. `path_exists` is
/// asked for every base before git is asked about any, so a valid link
/// never starts `git check-ignore`.
fn missing_link_candidates(file: &LintFile, cached: &Cached<'_>, target: &str) -> Option<Vec<String>> {
    let (root, rel) = (file.root.as_deref()?, file.rel.as_deref()?);
    let clean = target.split(['#', '?']).next().unwrap_or(target).trim();
    if clean.is_empty() {
        return None;
    }
    let candidates: Vec<String> = bases(rel)
        .into_iter()
        .filter_map(|base| join_rel(&base, clean))
        .filter(|joined| !joined.is_empty())
        .collect();
    if candidates.iter().any(|joined| cached.inner.path_exists(root, joined)) {
        return None;
    }
    Some(candidates)
}

fn broken_link_hint(root: &Path, own_dir: &str, rel: &str, path_part: &str, facts: &Cached<'_>) -> Option<String> {
    if let Some((dir, leaf)) = path_part.rsplit_once('/') {
        if let Some(joined_dir) = join_rel(own_dir, dir) {
            let siblings = facts.list_dir(root, &joined_dir);
            if let Some(close) = nearest(leaf, siblings.iter()) {
                return Some(format!("did you mean `{dir}/{close}`?"));
            }
        }
        // Also try root-relative directory if `own_dir` is nested and the file describes the repo.
        if !own_dir.is_empty() && dir != "." && describes_repo(rel) {
            if let Some(root_dir) = join_rel("", dir) {
                let siblings = facts.list_dir(root, &root_dir);
                if let Some(close) = nearest(leaf, siblings.iter()) {
                    return Some(format!("did you mean `{dir}/{close}`?"));
                }
            }
        }
    } else {
        let siblings = facts.list_dir(root, own_dir);
        if let Some(close) = nearest(path_part, siblings.iter()) {
            return Some(format!("did you mean `{close}`?"));
        }
    }

    // For bare filenames or `./filename`, also check immediate `references/` and `rules/` subdirs.
    let bare_leaf = path_part.strip_prefix("./").unwrap_or(path_part);
    if !bare_leaf.contains('/') && !bare_leaf.is_empty() {
        for sub in ["references", "rules"] {
            if let Some(sub_dir) = join_rel(own_dir, sub) {
                let entries = facts.list_dir(root, &sub_dir);
                if entries.iter().any(|e| e == bare_leaf) {
                    return Some(format!("did you mean `{sub}/{bare_leaf}`?"));
                }
                if let Some(close) = nearest(bare_leaf, entries.iter()) {
                    return Some(format!("did you mean `{sub}/{close}`?"));
                }
            }
        }
    }
    None
}

/// W105: broken markdown links `[label](path)` and `@file` includes pointing
/// to files that do not exist in the repository.
#[cfg(test)]
pub fn check_broken_links_and_includes(file: &LintFile, facts: &dyn RepoFacts) -> Vec<Diagnostic> {
    let prose_lines: Vec<ProseLine> = visible_prose(&file.file)
        .into_iter()
        .filter_map(|v| match v {
            Visible::Prose(line) => Some(line.clone()),
            Visible::FenceOpen(_, _) => None,
        })
        .collect();
    check_broken_links_with_prose(file, &prose_lines, &Cached::new(facts))
}

#[cfg(test)]
pub(super) fn check_broken_links_with_prose(file: &LintFile, prose: &[ProseLine], facts: &Cached<'_>) -> Vec<Diagnostic> {
    let Some(root) = file.root.as_deref() else { return Vec::new() };
    // Every target of the file first, then one question to git about the
    // ones that are missing, then the diagnostics.
    let targets = link_targets(file, prose);
    let asks = broken_link_asks(file, &targets, facts);
    if asks.len() > 1 {
        facts.learn_ignored(root, &asks);
    }
    broken_links_asked(file, targets, facts)
}

/// A link or an `@file` include of a guidance file: where it is, what to
/// say when its target is missing, and the target.
pub(super) type LinkTarget = (Pos, String, String);

/// Where the missing ones of `targets` would be: the paths
/// `broken_links_asked` will ask git about.
pub(super) fn broken_link_asks(file: &LintFile, targets: &[LinkTarget], facts: &Cached<'_>) -> Vec<String> {
    targets.iter().filter_map(|(_, _, target)| missing_link_candidates(file, facts, target)).flatten().collect()
}

/// The W105 diagnostics of `targets`, after git has been asked about the
/// missing ones (`broken_link_asks`).
pub(super) fn broken_links_asked(file: &LintFile, targets: Vec<LinkTarget>, facts: &Cached<'_>) -> Vec<Diagnostic> {
    let (Some(root), Some(rel)) = (file.root.as_deref(), file.rel.as_deref()) else {
        return Vec::new();
    };
    let own_dir = bases(rel).into_iter().next().unwrap_or_default();
    let mut out = Vec::new();
    for (pos, message, target) in targets {
        if link_target_exists(file, facts, &target) {
            continue;
        }
        let mut d = Diagnostic::new(Code::W105, &file.file.path, pos, message);
        if let Some(hint) = broken_link_hint(root, &own_dir, rel, &target, facts) {
            d = d.with_hint(hint);
        }
        out.push(d);
    }
    out
}

/// Every link and include of the file that names a path in the repository.
pub(super) fn link_targets(file: &LintFile, prose: &[ProseLine]) -> Vec<LinkTarget> {
    let mut targets: Vec<LinkTarget> = Vec::new();
    let Some(rel) = file.rel.as_deref() else { return targets };
    if file.root.is_none() || is_specimen(rel) {
        return targets;
    }

    for line in prose {
        if !line.text.contains("](") && !line.text.as_bytes().contains(&b'@') {
            continue;
        }
        let masked = mask_code(&line.text);

        // 1. Markdown links: `[...](target)` (excluding external URLs, anchors, placeholders).
        let bytes = masked.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b']' && bytes.get(i + 1) == Some(&b'(') {
                let target_start = i + 2;
                if let Some(close_rel) = masked[target_start..].find(')') {
                    let raw = line.text[target_start..target_start + close_rel].trim();
                    // Strip optional title: `(path "title")`.
                    let raw = raw.split_whitespace().next().unwrap_or("");
                    let clean = raw.trim_matches(['<', '>']);
                    let skip = clean.is_empty()
                        || clean.starts_with('#')
                        || clean.starts_with('/')
                        || clean.starts_with("mailto:")
                        || clean.starts_with("tel:")
                        || clean.contains("://")
                        || has_placeholder(clean);
                    if !skip {
                        let path_part = clean.split(['#', '?']).next().unwrap_or(clean);
                        let generated = path_part.split('/').any(|p| GENERATED_DIRS.contains(&p));
                        let bare_placeholder = (!path_part.contains('/') && !path_part.contains('.'))
                            || path_part.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c == '-');
                        if !path_part.is_empty() && !generated && !bare_placeholder {
                            let pos = Pos::new(line.line, col_at(&line.text, target_start));
                            targets.push((pos, format!("broken link `{clean}` does not exist"), path_part.to_owned()));
                        }
                    }
                    i = target_start + close_rel + 1;
                    continue;
                }
            }
            i += 1;
        }

        // 2. `@file` includes: `@docs/arch.md`, `@./rules.md`, `@CLAUDE.md`.
        let mut idx = 0;
        while let Some(rel_at) = masked[idx..].find('@') {
            let at = idx + rel_at;
            idx = at + 1;
            let preceded_ok = at == 0 || {
                let prev = masked[..at].chars().next_back().unwrap_or(' ');
                prev.is_whitespace() || matches!(prev, '(' | '[' | '-' | '*' | '>' | ':')
            };
            if !preceded_ok {
                continue;
            }
            let rest = &masked[at + 1..];
            let len = rest
                .find(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | ',' | ';' | '"' | '\'' | '`'))
                .unwrap_or(rest.len());
            let token = line.text[at + 1..at + 1 + len].trim_end_matches(['.', ':', ';', ',']);
            if token.is_empty() || has_placeholder(token) || token.starts_with('/') || token.starts_with('~') {
                continue;
            }
            let explicit_rel = token.starts_with("./") || token.starts_with("../");
            let has_known_ext = token
                .rsplit_once('.')
                .is_some_and(|(_, ext)| INCLUDE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()));
            if !explicit_rel && !has_known_ext {
                continue;
            }
            if token.split('/').any(|p| GENERATED_DIRS.contains(&p)) {
                continue;
            }
            let pos = Pos::new(line.line, col_at(&line.text, at));
            targets.push((pos, format!("broken include `@{token}` does not exist"), token.to_owned()));
        }
    }

    targets
}

