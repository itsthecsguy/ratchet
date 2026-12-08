//! Checks of a skill against what loads it and what polices it: its name
//! (W109), and instructions that the repository's own rules deny (W110).

use std::collections::BTreeMap;

use ratchet_core::action;
use ratchet_core::skill::{Code, Diagnostic, Pos, RuleOrigin, SkillFile, SKILL_FILE_NAME};
use ratchet_core::types::{Level, Rule, RuleSpec};

use super::prose::{code_spans, col_at, mask_code, LineSense};
use super::LintFile;

// ---------------------------------------------------------------------------
// W109: the name of a skill
// ---------------------------------------------------------------------------

/// The longest name the Agent Skills format allows.
const MAX_SKILL_NAME: usize = 64;

/// The `name:` of a file's frontmatter and its line, when it is a plain
/// one-line value. `text` is the whole file.
pub(super) fn frontmatter_name(file: &SkillFile, text: &str) -> Option<(String, u32)> {
    let last = file.frontmatter_lines.checked_sub(1)? as usize;
    text.lines().enumerate().take(last).skip(1).find_map(|(at, line)| {
        let value = line.strip_prefix("name:")?.trim();
        let value = value.split(" #").next().unwrap_or(value).trim();
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
            .unwrap_or(value);
        // A block scalar or a flow collection is not a name this reads.
        let plain = !value.is_empty() && !value.starts_with(['>', '|', '[', '{', '&', '*']);
        plain.then(|| (value.to_owned(), at as u32 + 1))
    })
}

/// Why `name` is not a skill name; `None` when it is one.
fn name_problem(name: &str) -> Option<&'static str> {
    if name.chars().count() > MAX_SKILL_NAME {
        Some("is longer than 64 characters")
    } else if name.chars().any(|c| !(c.is_alphanumeric() || c == '-')) {
        Some("has characters other than lowercase letters, digits and hyphens")
    } else if name.chars().any(char::is_uppercase) {
        Some("has uppercase letters")
    } else if name.starts_with('-') || name.ends_with('-') || name.contains("--") {
        Some("starts or ends with a hyphen, or has two in a row")
    } else {
        None
    }
}

/// `name` as a skill name: lower case, with a hyphen for each run of
/// anything else.
fn as_skill_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars().flat_map(char::to_lowercase) {
        if c.is_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_end_matches('-').chars().take(MAX_SKILL_NAME).collect()
}

/// W109 for a `SKILL.md`: a `name` that is not a skill name, or, in a
/// `skills/` directory (where a harness finds the skill by its directory),
/// a name that is not the directory's. A skill at the root of a repository,
/// or packaged somewhere a harness does not read, has no directory to
/// answer to.
pub(super) fn check_skill_name(file: &LintFile) -> Option<Diagnostic> {
    let (name, line) = file.skill_name.as_ref()?;
    let path = file.rel.as_deref().unwrap_or(file.file.path.as_str());
    let mut parts = path.rsplit('/');
    if parts.next() != Some(SKILL_FILE_NAME) {
        return None;
    }
    let directory = parts.next().filter(|_| parts.next() == Some("skills"));
    let pos = Pos::new(*line, 1);
    if let Some(problem) = name_problem(name) {
        let instead = match directory {
            Some(dir) if name_problem(dir).is_none() => format!("`{dir}`, the name of its directory"),
            _ => format!("`{}`", as_skill_name(name)),
        };
        let hint = format!(
            "a skill name is lowercase letters, digits and single hyphens, at most {MAX_SKILL_NAME} characters: {instead}"
        );
        return Some(Diagnostic::new(Code::W109, &file.file.path, pos, format!("skill name `{name}` {problem}")).with_hint(hint));
    }
    let dir = directory.filter(|dir| dir != name)?;
    Some(
        Diagnostic::new(Code::W109, &file.file.path, pos, format!("skill name `{name}` is not the name of its directory, `{dir}`"))
            .with_hint(format!("a harness finds a skill by its directory and the Agent Skills format wants the two to agree: write `name: {dir}`, or rename the directory")),
    )
}

// ---------------------------------------------------------------------------
// W110: an instruction a rule denies
// ---------------------------------------------------------------------------

/// Info strings of a fence whose lines are commands.
const SHELL_FENCES: &[&str] = &["sh", "bash", "shell", "zsh", "console", "shell-session", "terminal"];

/// The commands of a file's shell fences with their lines: one per line,
/// without a `$ ` prompt. In a `console` fence only the lines with a
/// prompt are commands; the rest is what they printed.
pub(super) fn shell_lines(file: &SkillFile, text: &str) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    if file.fences.is_empty() {
        return out;
    }
    let lines: Vec<&str> = text.lines().collect();
    for fence in &file.fences {
        let info = fence.info.split([' ', ',', '{']).next().unwrap_or("").to_ascii_lowercase();
        if !SHELL_FENCES.contains(&info.as_str()) {
            continue;
        }
        let session = matches!(info.as_str(), "console" | "shell-session" | "terminal");
        let (from, to) = (fence.open_line as usize, (fence.close_line as usize).saturating_sub(1));
        for (at, line) in lines.get(from..to.max(from)).unwrap_or(&[]).iter().enumerate() {
            let line = line.trim();
            let command = match line.strip_prefix("$ ") {
                Some(rest) => rest.trim(),
                None if session => continue,
                None => line,
            };
            // A comment, a line that goes on, or a command with a blank
            // to fill in is not one command as written.
            let command = command.split("  #").next().unwrap_or(command).trim_end();
            if command.is_empty() || command.starts_with('#') || command.ends_with('\\') || has_blank(command) {
                continue;
            }
            out.push(((from + at) as u32 + 1, command.to_owned()));
        }
    }
    out
}

/// `<name>`, `...`, `{name}`: the reader is to fill something in.
fn has_blank(command: &str) -> bool {
    command.contains("...") || command.contains('\u{2026}') || (command.contains('<') && command.contains('>')) || command.contains('{')
}

/// Words that make a line something other than "do this": a prohibition,
/// a condition, a report of what goes wrong, or a description of the rule
/// itself.
const NOT_AN_INSTRUCTION: &[&str] = &[
    "never", "not", "no", "dont", "cannot", "avoid", "instead", "rather", "without", "wrong", "bad", "unsafe", "deprecated",
    "legacy", "unless", "except", "only", "ask", "manually", "hand", "would", "if", "when", "before", "after", "ci", "workflow",
    "maintainer", "maintainers", "human", "humans",
];
/// And the starts of such words.
const NOT_AN_INSTRUCTION_STEMS: &[&str] = &[
    "forbid", "prohibit", "block", "den", "ban", "disallow", "reject", "refus", "fail", "error", "danger", "mistake", "antipattern",
    "confirm", "approv", "permission",
];
/// A verb that, just before a code span, tells the reader to run it.
const DO_THIS: &[&str] = &["run", "use", "execute", "invoke", "call", "type", "enter", "try"];

fn words(lower: &str) -> impl DoubleEndedIterator<Item = &str> {
    lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '\'').filter(|w| !w.is_empty())
}

/// Could this line, lower-cased and without its code, be telling the
/// reader to do what its code says? Text that is not ASCII is not judged:
/// its negations are not in the list.
fn may_instruct(lower: &str) -> bool {
    lower.is_ascii()
        && !lower.contains("n't")
        && !lower.contains("anti-pattern")
        && words(lower).all(|w| !NOT_AN_INSTRUCTION.contains(&w) && !NOT_AN_INSTRUCTION_STEMS.iter().any(|stem| w.starts_with(stem)))
}

/// Where a rule is, and the commands of one file it denies with their
/// positions.
type Denied<'a> = (&'a str, Vec<(Pos, String)>);

/// A rule that denies commands outright: `when: run` at `level: enforce`.
fn denies_commands(rule: &Rule) -> bool {
    rule.level == Level::Enforce
        && matches!(&rule.spec, RuleSpec::Action(spec) if !spec.matcher.is_path_write() && !spec.matcher.is_path_read() && !spec.matcher.is_tool_match())
}

/// W110: a command the guidance tells the agent to run, which a rule of the
/// same repository denies. The agent that follows the file is stopped by
/// the hook, every time.
///
/// A command is taken as an instruction in two places, and only when the
/// words around it do not say otherwise (`may_instruct`): a code span that
/// directly follows "run", "use" and the like, and a line of a shell fence
/// whose lead-in and heading are neutral. "Never run `cargo publish`" and
/// "the hook blocks `git push --force`" are the rule in prose, not a
/// conflict with it.
pub(super) fn check_blocked_instructions(files: &[&LintFile], sidecar: &[Rule]) -> Vec<Diagnostic> {
    let mut rules: Vec<(&Rule, String)> = Vec::new();
    for file in files {
        for block in &file.compiled.rules {
            if denies_commands(&block.rule) {
                let place = match &block.origin {
                    RuleOrigin::Block { file, line } | RuleOrigin::User { file, line } => format!("{file}:{line}"),
                    RuleOrigin::Sidecar => ".ratchet/checks.yaml".to_owned(),
                };
                rules.push((&block.rule, place));
            }
        }
    }
    rules.extend(sidecar.iter().filter(|rule| denies_commands(rule)).map(|rule| (rule, ".ratchet/checks.yaml".to_owned())));
    if rules.is_empty() {
        return Vec::new();
    }
    let denied_by = |command: &str| {
        let parsed = ratchet_shell::parse(command);
        rules.iter().find(|(rule, _)| action::rule_matches_commands(rule, &parsed))
    };

    let mut out = Vec::new();
    for file in files {
        let skill = &file.file;
        // One diagnostic for a file and a rule: a skill that says `npx`
        // on twenty lines has one disagreement with `pnpm-only`, not twenty.
        let mut denied: BTreeMap<&str, Denied<'_>> = BTreeMap::new();
        let mut report = |pos: Pos, command: &str| {
            if let Some((rule, place)) = denied_by(command) {
                denied.entry(rule.id.as_str()).or_insert((place.as_str(), Vec::new())).1.push((pos, command.to_owned()));
            }
        };
        for line in &skill.prose {
            if !line.text.as_bytes().contains(&b'`') || skill.is_advice(line.section, line.line) {
                continue;
            }
            let masked = mask_code(&line.text).to_ascii_lowercase();
            if !may_instruct(&masked) {
                continue;
            }
            let sense = LineSense::of(&line.text);
            for (at, span) in code_spans(&line.text) {
                let before = &masked[..at.saturating_sub(1).min(masked.len())];
                let told = words(before).next_back().is_some_and(|w| DO_THIS.contains(&w));
                let command = span.trim();
                if told && !command.is_empty() && !has_blank(command) && !sense.is_aside() {
                    report(Pos::new(line.line, col_at(&line.text, at)), command);
                }
            }
        }
        for (line, command) in &file.shell_lines {
            // The heading over the fence, and the prose between the two
            // that is nearest the fence.
            let heading = skill.headings.iter().rev().find(|h| h.line < *line);
            let after_heading = heading.map_or(0, |h| h.line);
            let lead_in = skill.prose.iter().rev().find(|p| p.line < *line && p.line > after_heading && !p.text.trim().is_empty());
            let neutral = lead_in.is_none_or(|p| may_instruct(&mask_code(&p.text).to_ascii_lowercase()) && !LineSense::of(&p.text).is_aside())
                && heading.is_none_or(|h| may_instruct(&h.text.to_ascii_lowercase()));
            let advice = lead_in.is_some_and(|p| skill.is_advice(p.section, p.line));
            if neutral && !advice {
                report(Pos::new(*line, 1), command);
            }
        }
        for (id, (place, mut hits)) in denied {
            hits.sort();
            let (pos, first) = &hits[0];
            let message = match hits.len() {
                1 => format!("`{first}` is denied by rule `{id}`"),
                n => format!("{n} commands are denied by rule `{id}` (the first is `{first}`)"),
            };
            out.push(
                Diagnostic::new(Code::W110, &skill.path, *pos, message)
                    .with_hint(format!("an agent that follows this file is stopped by the rule at {place}: change the instruction, or narrow the rule"))
                    .with_rule(id),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_skill_name_is_lowercase_words_joined_by_hyphens() {
        for good in ["pdf", "pdf-forms", "a1", "données-2"] {
            assert_eq!(name_problem(good), None, "{good}");
        }
        assert_eq!(name_problem("Fix Gosec Bug"), Some("has characters other than lowercase letters, digits and hyphens"));
        assert_eq!(name_problem("my_skill"), Some("has characters other than lowercase letters, digits and hyphens"));
        assert_eq!(name_problem("PDF"), Some("has uppercase letters"));
        assert_eq!(name_problem("-pdf"), Some("starts or ends with a hyphen, or has two in a row"));
        assert_eq!(name_problem("pdf--forms"), Some("starts or ends with a hyphen, or has two in a row"));
        assert_eq!(name_problem(&"a".repeat(65)), Some("is longer than 64 characters"));
        assert_eq!(as_skill_name("Fix Gosec Bug From Issue"), "fix-gosec-bug-from-issue");
        assert_eq!(as_skill_name("my_skill (v2)"), "my-skill-v2");
    }

    #[test]
    fn a_line_that_forbids_or_describes_is_not_an_instruction() {
        for told in ["to release, run ", "then use  to add a package.", "run  first."] {
            assert!(may_instruct(told), "{told}");
        }
        for not in [
            "never run  by hand.",
            "don't use .",
            "do not run .",
            "the hook blocks .",
            "run  only if the build is green.",
            "the release workflow runs  when a tag is pushed.",
            "use  instead of .",
            " を実行する。",
        ] {
            assert!(!may_instruct(not), "{not}");
        }
    }
}
