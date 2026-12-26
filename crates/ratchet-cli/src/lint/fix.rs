//! Deterministic `ratchet lint --fix` and `--fix --rules` rewriters.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ratchet_core::skill::{BlockKind, Code, Diagnostic, ProseLine, Severity, RULE_INFO, SCENARIO_INFO};
use ratchet_core::types::{Level, Rule};
use ratchet_io::{paths, plan as plan_io};
use ratchet_syntax::{guidance, skill};

use crate::catalogue;
use crate::detect::{self, Language, Toolchain};

use super::prose::{col_at, find_absolute, mask_code};
use super::rules::{fence_marker, visible_prose, Visible};
use super::{InputErrors, LintFile, LintInput, LintReport};

// ---------------------------------------------------------------------------
// Deterministic `ratchet lint --fix`
// ---------------------------------------------------------------------------

/// Result of applying strictly deterministic, zero-mangle lint fixes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LintFixResult {
    pub files_modified: usize,
    pub fixes_applied: usize,
    pub details: Vec<String>,
    /// The rule blocks of `--fix --rules`, in the order of `details`.
    pub blocks: Vec<RuleInsertion>,
    /// The rule blocks `--fix --rules` did not write, by file and line.
    pub skipped: Vec<SkippedRule>,
}

/// One rule block `ratchet lint --fix --rules` wrote, or would write.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RuleInsertion {
    pub file: String,
    /// The line of the claim; the block goes below its paragraph.
    pub line: u32,
    pub id: String,
    /// The block as it is written, fences included.
    pub block: String,
}

/// The file on disk a diagnostic is about. The report names a file of the
/// repository around the current directory from its root, so the name alone
/// does not say which file it is in a subdirectory that has one of the same
/// name. `None` as well when two files of the run have that name.
fn resolve_fix_path(input: &LintInput, file: &str) -> Option<PathBuf> {
    let mut named = input.files.iter().filter(|f| f.file.path == file).map(|f| match (&f.root, &f.rel) {
        (Some(root), Some(rel)) => root.join(rel),
        _ => PathBuf::from(file),
    });
    let first = named.next()?;
    (named.all(|other| other == first) && first.is_file()).then_some(first)
}

fn split_lines_preserving_eol(text: &str) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            if i > start && bytes[i - 1] == b'\r' {
                out.push((text[start..i - 1].to_owned(), "\r\n"));
            } else {
                out.push((text[start..i].to_owned(), "\n"));
            }
            start = i + 1;
        }
        i += 1;
    }
    if start < bytes.len() {
        out.push((text[start..].to_owned(), ""));
    }
    out
}

fn parse_did_you_mean(hint: &str) -> Option<&str> {
    hint.strip_prefix("did you mean `")?.strip_suffix("`?")
}

/// Extracts `(old_path, suggested_path, is_at_include)` for a W103 or W105
/// diagnostic when its hint proposes an ASCII case-only rename.
fn case_mismatch_candidate(d: &Diagnostic) -> Option<(&str, &str, bool)> {
    let suggested = parse_did_you_mean(d.hint.as_deref()?)?;
    let (old_path, is_at) = match d.code {
        Code::W103 => {
            let old = d.message.strip_prefix('`')?.strip_suffix("` does not exist")?;
            (old, false)
        }
        Code::W105 => {
            if let Some(rest) = d.message.strip_prefix("broken link `") {
                let clean = rest.strip_suffix("` does not exist")?;
                let path_part = clean.split(['#', '?']).next().unwrap_or(clean);
                (path_part, false)
            } else {
                let rest = d.message.strip_prefix("broken include `@")?;
                let tok = rest.strip_suffix("` does not exist")?;
                (tok, true)
            }
        }
        _ => return None,
    };
    if old_path != suggested && old_path.eq_ignore_ascii_case(suggested) {
        Some((old_path, suggested, is_at))
    } else {
        None
    }
}

/// Verifies that `suggested` resolves to an existing entry on disk and is the
/// unique ASCII case-insensitive match inside its parent directory.
fn is_unambiguous_case_target(file_path: &Path, suggested: &str) -> bool {
    let clean = suggested.trim_end_matches('/');
    let Some(file_dir) = file_path.parent() else { return false };
    let repo_root = paths::repo_root(file_dir);

    let mut bases: Vec<PathBuf> = Vec::new();
    let mut cur = Some(file_dir);
    while let Some(dir) = cur {
        bases.push(dir.to_path_buf());
        if repo_root.as_deref() == Some(dir) {
            break;
        }
        cur = dir.parent();
        if repo_root.is_none() {
            break;
        }
    }

    for base in bases {
        let candidate = base.join(clean);
        if candidate.symlink_metadata().is_err() {
            continue;
        }
        let Some(parent) = candidate.parent() else { return false };
        let Some(leaf) = candidate.file_name().and_then(|n| n.to_str()) else { return false };
        let Ok(entries) = std::fs::read_dir(parent) else { return false };
        let matches = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|name| name.eq_ignore_ascii_case(leaf))
            .count();
        return matches == 1;
    }
    false
}

fn byte_offset_for_col(line: &str, col_1based: u32) -> Option<usize> {
    let idx = col_1based.checked_sub(1)? as usize;
    line.char_indices().nth(idx).map(|(b, _)| b)
}

/// Applies strictly deterministic, zero-mangle fixes from `report`, which
/// was linted from `input`:
/// - W103 / W105 unambiguous ASCII case-mismatch path/link/include rewrites.
/// - E001 unread 4-space indented ```` ```rule ```` / ```` ```scenario ````
///   fence dedents (never inside a blockquote).
///
/// Writes modified files atomically via `ratchet_io::state::write_atomic`
/// unless `dry_run` is `true`.
pub fn apply_safe_fixes(input: &LintInput, report: &LintReport, dry_run: bool) -> Result<LintFixResult> {
    let mut by_file: BTreeMap<PathBuf, Vec<&Diagnostic>> = BTreeMap::new();
    for d in &report.diagnostics {
        if !matches!(d.code, Code::W103 | Code::W105 | Code::E001) {
            continue;
        }
        if let Some(resolved) = resolve_fix_path(input, &d.file) {
            by_file.entry(resolved).or_default().push(d);
        }
    }

    let mut result = LintFixResult::default();
    for (abs_path, diags) in by_file {
        let original = std::fs::read_to_string(&abs_path)
            .with_context(|| format!("failed to read {}", abs_path.display()))?;
        let mut lines = split_lines_preserving_eol(&original);

        // 1. Collect inline W103/W105 case-mismatch replacements.
        //    Tuple: (line_idx, byte_start, byte_len, replacement, detail)
        let mut inline_edits: Vec<(usize, usize, usize, String, String)> = Vec::new();
        // 2. Collect E001 indented fence dedents.
        //    Tuple: (open_idx, close_idx, indent_prefix, detail)
        let mut fence_edits: Vec<(usize, usize, String, String)> = Vec::new();

        for d in &diags {
            if let Some((old_path, suggested, is_at)) = case_mismatch_candidate(d) {
                let Some(line_idx) = (d.line as usize).checked_sub(1) else { continue };
                let Some((line_text, _)) = lines.get(line_idx) else { continue };
                if !is_unambiguous_case_target(&abs_path, suggested) {
                    continue;
                }
                let Some(mut byte_off) = byte_offset_for_col(line_text, d.col) else { continue };
                if is_at {
                    if !line_text[byte_off..].starts_with('@') {
                        continue;
                    }
                    byte_off += 1;
                } else if d.code == Code::W103
                    && line_text[byte_off..].starts_with("./")
                    && !old_path.starts_with("./")
                {
                    byte_off += 2;
                }
                if !line_text[byte_off..].starts_with(old_path) {
                    continue;
                }
                let detail = format!("{}:{}: `{old_path}` -> `{suggested}`", d.file, d.line);
                inline_edits.push((line_idx, byte_off, old_path.len(), suggested.to_owned(), detail));
            } else if d.code == Code::E001
                && d.message.starts_with("this ```")
                && d.message.contains("block is not read")
            {
                let Some(open_idx) = (d.line as usize).checked_sub(1) else { continue };
                let Some((open_line, _)) = lines.get(open_idx) else { continue };
                let trimmed = open_line.trim_start_matches([' ', '\t']);
                let indent = &open_line[..open_line.len() - trimmed.len()];
                // Only dedent plain whitespace-indented fences (>= 4 spaces or tab),
                // never fences inside blockquotes (`>`) or on list-marker lines (`- ```rule`).
                let is_indented = indent.len() >= 4 || indent.contains('\t');
                if !is_indented || trimmed.starts_with('>') {
                    continue;
                }
                let Some((ch, run, info)) = fence_marker(trimmed) else { continue };
                let Some(word) = info.split_whitespace().next().filter(|w| *w == RULE_INFO || *w == SCENARIO_INFO) else {
                    continue;
                };
                // Find the matching closing fence, aborting if any line is blockquoted or unclosed.
                let mut close_idx = None;
                let mut has_blockquote = false;
                for (idx, (body_line, _)) in lines.iter().enumerate().skip(open_idx + 1) {
                    let t = body_line.trim_start_matches([' ', '\t']);
                    if t.starts_with('>') {
                        has_blockquote = true;
                        break;
                    }
                    if let Some((c, n, rest)) = fence_marker(t) {
                        if c == ch && n >= run && rest.trim().is_empty() {
                            close_idx = Some(idx);
                            break;
                        }
                    }
                }
                if has_blockquote {
                    continue;
                }
                let Some(close_idx) = close_idx else { continue };
                let detail = format!("{}:{}: dedented ```{word} fence", d.file, d.line);
                fence_edits.push((open_idx, close_idx, indent.to_owned(), detail));
            }
        }

        if inline_edits.is_empty() && fence_edits.is_empty() {
            continue;
        }

        let mut file_details: Vec<(usize, String)> = Vec::new();

        // Apply inline edits right-to-left per line so byte offsets stay valid.
        inline_edits.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)).then_with(|| a.2.cmp(&b.2)).then_with(|| a.3.cmp(&b.3)));
        let mut last_applied: Option<(usize, usize)> = None; // (line_idx, start)
        for (line_idx, start, len, repl, detail) in inline_edits {
            if let Some((prev_line, prev_start)) = last_applied {
                if prev_line == line_idx && start + len > prev_start {
                    continue;
                }
            }
            lines[line_idx].0.replace_range(start..start + len, &repl);
            last_applied = Some((line_idx, start));
            file_details.push((line_idx, detail));
        }

        // Apply non-overlapping fence dedents.
        fence_edits.sort_unstable_by_key(|e| e.0);
        let mut last_close: Option<usize> = None;
        for (open_idx, close_idx, indent, detail) in fence_edits {
            if last_close.is_some_and(|c| open_idx <= c) {
                continue;
            }
            for (line, _) in &mut lines[open_idx..=close_idx] {
                if let Some(stripped) = line.strip_prefix(&indent) {
                    *line = stripped.to_owned();
                } else if line.trim().is_empty() {
                    line.clear();
                } else {
                    let strip_n = line
                        .bytes()
                        .take(indent.len())
                        .take_while(|b| *b == b' ' || *b == b'\t')
                        .count();
                    *line = line[strip_n..].to_owned();
                }
            }
            last_close = Some(close_idx);
            file_details.push((open_idx, detail));
        }

        if file_details.is_empty() {
            continue;
        }
        let mut updated = String::with_capacity(original.len());
        for (content, eol) in &lines {
            updated.push_str(content);
            updated.push_str(eol);
        }
        if updated == original {
            continue;
        }
        if !dry_run {
            ratchet_io::state::write_through_link(&abs_path, updated.as_bytes())
                .with_context(|| format!("failed to write {}", abs_path.display()))?;
        }
        file_details.sort_unstable();
        result.files_modified += 1;
        result.fixes_applied += file_details.len();
        result.details.extend(file_details.into_iter().map(|(_, d)| d));
    }

    Ok(result)
}

/// One rule block `--fix --rules` did not write, and why.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SkippedRule {
    pub file: String,
    /// The line of the claim.
    pub line: u32,
    pub id: String,
    /// `error[E005]: ...`: what lint would have said with the block written.
    pub reason: String,
}

/// A block `--fix --rules` means to write into a file.
#[derive(Debug, Clone)]
struct Candidate {
    line: u32,
    id: String,
    /// The block as rendered, fences included.
    block: String,
}

/// The blocks for one file, and its text with them.
struct FilePlan {
    abs_path: PathBuf,
    display: String,
    original: String,
    accepted: Vec<Candidate>,
}

impl FilePlan {
    fn text_with(&self, blocks: &[Candidate]) -> Option<String> {
        let insertions: Vec<(u32, String)> = blocks.iter().map(|c| (c.line, c.block.clone())).collect();
        skill::insert_rule_blocks(&self.original, &insertions).ok()
    }
}

fn skipped(display: &str, c: &Candidate, reason: String) -> SkippedRule {
    SkippedRule { file: display.to_owned(), line: c.line, id: c.id.clone(), reason }
}

fn errors_of(report: &LintReport) -> Vec<Diagnostic> {
    report.diagnostics.iter().filter(|d| d.severity() == Severity::Error).cloned().collect()
}

/// What lint says about a block, for the line that names it: the first
/// error it brings, without the position of a text that was not written.
fn reason(new: &[Diagnostic], before: &[Diagnostic]) -> String {
    let had: BTreeSet<(Code, &str)> = before.iter().map(|d| (d.code, d.message.as_str())).collect();
    let d = new.iter().find(|d| !had.contains(&(d.code, d.message.as_str()))).or(new.first());
    match d {
        Some(d) => format!("error[{}]: {}", d.code.as_str(), d.message),
        None => String::from("it would not pass `ratchet lint`"),
    }
}

/// `wanted`, or `wanted-2`, `wanted-3`, ...: the first that `taken` lacks.
fn unique_id(wanted: &str, taken: &BTreeSet<String>) -> String {
    let mut id = wanted.to_owned();
    let mut n = 2;
    while taken.contains(&id) {
        id = format!("{wanted}-{n}");
        n += 1;
    }
    id
}

/// Turns enforceable `W102` prose claims in `report` into inline ```` ```rule ````
/// blocks inserted at the end of each claim's section. `input` is what
/// `report` was linted from.
///
/// - Matches each claim via `catalogue::match_enforceable_sentence` using the
///   repository's detected toolchain.
/// - A rule whose id the same file already has is not written again. An id
///   that another file of the repository or its checks.yaml has, or that a
///   block of this run took, gets a `-2` (`-3`, ...) suffix: ids are unique
///   across a repository, named files or not.
/// - A file that already has lint errors gets no block.
/// - Re-lints each file in memory BEFORE writing, with all its blocks and,
///   if that brings an error, one block at a time: a block that brings an
///   `E001`–`E005` error is skipped and named in `skipped`, the others are
///   written. Then the whole input is re-linted with every file changed, so
///   that a block that conflicts with a rule of another file is skipped too.
///   A re-lint looks for errors only (`InputErrors`): no warning decides
///   about a block, and no error needs the disk or git.
/// - Writes modified files atomically via `ratchet_io::state::write_atomic`
///   unless `dry_run` is `true`.
pub fn apply_rule_fixes(input: &LintInput, report: &LintReport, dry_run: bool) -> Result<LintFixResult> {
    let mut by_file: BTreeMap<PathBuf, (String, Vec<&Diagnostic>)> = BTreeMap::new();
    for d in &report.diagnostics {
        // A claim whose rule fails its own examples is tried too: the re-lint
        // below skips its block and names it.
        if !report.is_enforceable_w102(d) && !report.failing_rule_w102.contains(&(d.file.clone(), d.line, d.col)) {
            continue;
        }
        if let Some(resolved) = resolve_fix_path(input, &d.file) {
            by_file
                .entry(resolved)
                .or_insert_with(|| (d.file.clone(), Vec::new()))
                .1
                .push(d);
        }
    }

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut toolchains: BTreeMap<PathBuf, Toolchain> = BTreeMap::new();
    let mut sidecars: BTreeMap<PathBuf, Vec<Rule>> = BTreeMap::new();
    // Rule ids per repository (a file outside one is its own): every block
    // of its guidance files, its checks.yaml, and the blocks of this run.
    let mut taken: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
    let mut result = LintFixResult::default();
    let mut plans: Vec<FilePlan> = Vec::new();

    for (abs_path, (display, mut diags)) in by_file {
        let original = std::fs::read_to_string(&abs_path)
            .with_context(|| format!("failed to read {}", abs_path.display()))?;
        let raw_root = abs_path.parent().and_then(paths::repo_root);
        let rel = raw_root
            .as_deref()
            .and_then(|r| paths::repo_relative(r, &cwd, &abs_path.to_string_lossy()));
        let root = if rel.is_some() { raw_root } else { None };

        let tc = match &root {
            Some(r) => toolchains
                .entry(r.clone())
                .or_insert_with(|| detect::detect_toolchain(r))
                .clone(),
            None => Toolchain {
                package_manager: None,
                lockfile: None,
                test_command: None,
                test_runner: None,
                language: Language::Unknown,
                migration_dirs: Vec::new(),
            },
        };
        let sidecar: Vec<Rule> = match &root {
            Some(r) => sidecars
                .entry(r.clone())
                .or_insert_with(|| {
                    plan_io::load_sidecar(r)
                        .ok()
                        .flatten()
                        .map(|loaded| loaded.plan.rules)
                        .unwrap_or_default()
                })
                .clone(),
            None => Vec::new(),
        };

        let parsed = skill::parse_skill_file(&display, &original);
        let existing_compiled = skill::compile_file(&parsed);
        let mut file_ids: BTreeSet<String> = existing_compiled.rules.iter().map(|r| r.rule.id.clone()).collect();
        let repo_ids = taken.entry(root.clone().unwrap_or_else(|| abs_path.clone())).or_insert_with(|| {
            let mut ids = file_ids.clone();
            if let Some(r) = &root {
                if let Ok(set) = ratchet_io::skills::load_working_tree(r) {
                    ids.extend(set.rules.into_iter().map(|r| r.rule.id));
                }
                for f in input.files.iter().filter(|f| f.root.as_deref() == Some(r.as_path())) {
                    ids.extend(f.compiled.rules.iter().map(|r| r.rule.id.clone()));
                }
                ids.extend(sidecar.iter().map(|r| r.id.clone()));
            }
            ids
        });
        repo_ids.extend(file_ids.iter().cloned());
        let covered_sections: BTreeSet<usize> = parsed
            .blocks
            .iter()
            .filter(|b| b.kind == BlockKind::Rule)
            .map(|b| b.section)
            .collect();

        let visible = visible_prose(&parsed);
        let prose_by_line: BTreeMap<u32, &ProseLine> = visible
            .iter()
            .filter_map(|v| match v {
                Visible::Prose(line) => Some((line.line, *line)),
                Visible::FenceOpen(_, _) => None,
            })
            .collect();

        diags.sort_unstable_by_key(|d| (d.line, d.col));
        let mut candidates: Vec<Candidate> = Vec::new();

        for d in diags {
            let Some(prose_line) = prose_by_line.get(&d.line).copied() else { continue };
            if covered_sections.contains(&prose_line.section) {
                continue;
            }
            let mut from = 0usize;
            let mut matched_proposal = None;
            let mut fallback_proposal = None;
            for sentence in guidance::split_sentences(&display, &prose_line.text) {
                let Some(found) = prose_line.text[from..].find(&sentence.text) else { continue };
                let start = from + found;
                from = start + sentence.text.len();
                let masked = mask_code(&sentence.text);
                let Some((at, _)) = find_absolute(&masked) else { continue };
                let col = col_at(&prose_line.text, start + at);
                if col == d.col {
                    matched_proposal = catalogue::match_enforceable_sentence(&display, d.line, &sentence.text, &tc);
                    break;
                }
                if fallback_proposal.is_none() {
                    fallback_proposal = catalogue::match_enforceable_sentence(&display, d.line, &sentence.text, &tc);
                }
            }
            let Some(prop) = matched_proposal.or(fallback_proposal) else { continue };
            let mut rule = prop.rule;
            rule.level = if rule.is_supported() && rule.tests.has_both_polarities() {
                rule.max_level.unwrap_or(Level::Enforce)
            } else {
                Level::Shadow
            };
            // The same rule twice in one file is written once.
            if file_ids.contains(&rule.id) {
                continue;
            }
            if repo_ids.contains(&rule.id) {
                rule.id = unique_id(&rule.id, repo_ids);
            }
            repo_ids.insert(rule.id.clone());
            file_ids.insert(rule.id.clone());
            let heading_slug = parsed
                .heading_of(prose_line.section)
                .map(|h| h.slug.as_str())
                .filter(|s| !s.is_empty());
            let block = skill::render_rule_block(&rule, heading_slug);
            candidates.push(Candidate { line: d.line, id: rule.id.clone(), block });
        }

        if candidates.is_empty() {
            continue;
        }

        // Re-lint the resulting markdown in memory BEFORE writing; a block
        // that brings an E001–E005 error is not written.
        let relint = |text: &str| -> Vec<Diagnostic> {
            let check_lf = LintFile::new(&display, text, root.clone(), rel.clone());
            let mut check_input = LintInput { files: vec![check_lf], ..LintInput::default() };
            if let Some(r) = &root {
                if !sidecar.is_empty() {
                    check_input.sidecars.insert(r.clone(), sidecar.clone());
                }
            }
            InputErrors::new(check_input).all()
        };
        let mut plan = FilePlan { abs_path, display: display.clone(), original, accepted: Vec::new() };
        let before = relint(&plan.original);
        if !before.is_empty() {
            for c in &candidates {
                repo_ids.remove(&c.id);
                result.skipped.push(skipped(&display, c, String::from("the file already has lint errors: fix them first")));
            }
            continue;
        }
        if plan.text_with(&candidates).is_some_and(|text| relint(&text).is_empty()) {
            plan.accepted = candidates;
        } else {
            for c in candidates {
                let mut trial = plan.accepted.clone();
                trial.push(c.clone());
                let why = match plan.text_with(&trial) {
                    None => String::from("there is no place in the file to write it"),
                    Some(text) => {
                        let errors = relint(&text);
                        if errors.is_empty() {
                            plan.accepted.push(c);
                            continue;
                        }
                        reason(&errors, &before)
                    }
                };
                repo_ids.remove(&c.id);
                result.skipped.push(skipped(&display, &c, why));
            }
        }
        if !plan.accepted.is_empty() {
            plans.push(plan);
        }
    }

    // Each file was re-linted alone. With every change in place, the
    // repository must not have more errors than it had (an id, or an
    // `ok` example, against a rule of another file). If it does, the
    // blocks are taken one at a time.
    let before = errors_of(report);
    // The place of each plan's file in the input.
    let places: Vec<Option<usize>> = plans.iter().map(|plan| input.files.iter().position(|f| f.file.path == plan.display)).collect();
    // The file of a plan with these blocks in it.
    let file_with = |i: usize, blocks: &[Candidate]| -> Option<(usize, LintFile)> {
        let (plan, at) = (&plans[i], places[i]?);
        let old = &input.files[at];
        Some((at, LintFile::new(&plan.display, &plan.text_with(blocks)?, old.root.clone(), old.rel.clone())))
    };
    let mut chosen: Vec<Vec<Candidate>> = plans.iter().map(|plan| plan.accepted.clone()).collect();
    if !plans.is_empty() {
        let mut now = InputErrors::new(input.clone());
        for (i, blocks) in chosen.iter().enumerate() {
            if let Some((at, file)) = file_with(i, blocks) {
                now.replace(at, file);
            }
        }
        if now.all().len() > before.len() {
            for at in places.iter().flatten() {
                now.replace(*at, input.files[*at].clone());
            }
            let mut errors = before.clone();
            for (i, plan) in plans.iter().enumerate() {
                chosen[i].clear();
                for c in &plan.accepted {
                    chosen[i].push(c.clone());
                    let old = file_with(i, &chosen[i]).map(|(at, file)| (at, now.replace(at, file)));
                    let with_it = now.all();
                    if with_it.len() <= before.len() {
                        errors = with_it;
                        continue;
                    }
                    chosen[i].pop();
                    if let Some((at, file)) = old {
                        now.replace(at, file);
                    }
                    result.skipped.push(skipped(&plan.display, c, reason(&with_it, &errors)));
                }
            }
        }
    }

    for (plan, blocks) in plans.iter().zip(chosen) {
        if blocks.is_empty() {
            continue;
        }
        let Some(updated) = plan.text_with(&blocks) else { continue };
        if updated == plan.original {
            continue;
        }
        if !dry_run {
            ratchet_io::state::write_through_link(&plan.abs_path, updated.as_bytes())
                .with_context(|| format!("failed to write {}", plan.abs_path.display()))?;
        }
        result.files_modified += 1;
        result.fixes_applied += blocks.len();
        for c in blocks {
            result.details.push(format!("{}:{}: inserted rule `{}`", plan.display, c.line, c.id));
            result.blocks.push(RuleInsertion { file: plan.display.clone(), line: c.line, id: c.id, block: c.block.trim_end().to_owned() });
        }
    }
    result.skipped.sort_by(|a, b| (&a.file, a.line, &a.id).cmp(&(&b.file, b.line, &b.id)));

    Ok(result)
}
