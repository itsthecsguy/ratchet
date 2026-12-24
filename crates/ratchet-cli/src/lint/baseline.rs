//! The lint baseline: warnings a repository has recorded as known
//! (`.ratchet/lint-baseline.json`), so `ratchet lint --strict` fails only on
//! a warning that is new.
//!
//! An entry is a file, a code and a message, never a line or a column: a
//! paragraph added above a known warning does not make it a new one. Only
//! warnings are recorded; an error is always reported.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use ratchet_core::skill::{Code, Diagnostic, Severity};
use ratchet_io::paths::CHECKS_FILE;
use serde::{Deserialize, Serialize};

use super::{LintInput, LintReport};

/// The baseline of a repository, relative to its root.
pub const BASELINE_FILE: &str = ".ratchet/lint-baseline.json";

/// The most a baseline is read: every warning of a large repository is a few
/// megabytes.
const MAX_BASELINE_BYTES: u64 = 32 << 20;

const VERSION: u32 = 1;

fn one() -> usize {
    1
}

fn is_one(n: &usize) -> bool {
    *n == 1
}

/// One recorded warning.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Entry {
    /// Repo-relative path of the guidance file, `/` separators.
    pub file: String,
    pub code: String,
    /// The diagnostic's message with positions taken out (`fingerprint`).
    pub message: String,
    /// How many times the file has this warning.
    #[serde(default = "one", skip_serializing_if = "is_one")]
    pub count: usize,
    /// Why a warning was added to a baseline that already existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Doc {
    version: u32,
    entries: Vec<Entry>,
}

type Key = (String, String, String);

/// The recorded warnings of one repository.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Baseline {
    /// `(file, code, message)` -> `(count, reason)`.
    entries: BTreeMap<Key, (usize, Option<String>)>,
}

/// What a diagnostic is recorded as. For W107 that is the file it repeats,
/// whatever the number of paragraphs: three shared paragraphs cut to two
/// is the same known warning getting better, not a new one. W110 and W112
/// are recorded by the rule, and W113 by the skill's name, for the same
/// reason. For every other code it is the message without positions.
pub fn recorded_message(d: &Diagnostic) -> String {
    let message = fingerprint(&d.message);
    // "`cmd` is denied by rule `id`" and "N commands are denied by rule
    // `id` (the first is `cmd`)": the file's disagreement with the rule,
    // however many lines of it are left.
    if d.code == Code::W110 {
        return match message.split_once("denied by rule `").and_then(|(_, rest)| rest.split_once('`')) {
            Some((id, _)) => format!("commands denied by rule `{id}`"),
            None => message,
        };
    }
    // "`allowed-tools` pre-approves `Bash(cmd)`, which rule `id` denies"
    // and "... pre-approves N commands that rule `id` denies (the first is
    // `Bash(cmd)`)". An entry may itself have a backtick, so the rule is
    // looked for from where each form names it.
    if d.code == Code::W112 {
        let id = message
            .split_once(" commands that rule `")
            .or_else(|| message.rsplit_once(", which rule `"))
            .and_then(|(_, rest)| rest.split_once('`'));
        return match id {
            Some((id, _)) => format!("permissions denied by rule `{id}`"),
            None => message,
        };
    }
    // "skill `name` is also at `F` [and N more], with different text":
    // the skill has more than one version, wherever the others are.
    if d.code == Code::W113 {
        return match message.strip_prefix("skill `").and_then(|rest| rest.split_once("` is also at `")) {
            Some((name, _)) => format!("skill `{name}` has another version"),
            None => message,
        };
    }
    if d.code != Code::W107 {
        return message;
    }
    // "duplicate instruction paragraph (also in F)" and
    // "N instruction paragraphs repeat F (the first is at F)".
    let other = message
        .rsplit_once("(also in ")
        .or_else(|| message.rsplit_once("(the first is at "))
        .map(|(_, rest)| rest.trim_end_matches(')'));
    match other {
        Some(file) => format!("repeats {file}"),
        None => message,
    }
}

/// A message without the line (and column) that follows a file name, so
/// "also in AGENTS.md:12" still matches after AGENTS.md gains a line above
/// it.
pub fn fingerprint(message: &str) -> String {
    let bytes = message.as_bytes();
    let mut out = String::with_capacity(message.len());
    let mut i = 0;
    let mut last = 0;
    while i < bytes.len() {
        // `<letter or digit>:<digits>` after a `.ext`: a position.
        if bytes[i] == b':' && i > 0 && bytes[i - 1].is_ascii_alphanumeric() && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
            let word = message[..i].rsplit(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))).next();
            // `AGENTS.md`, `rules/a.mdc`; not `v1.2` (no extension starts with a digit).
            let named_file = word
                .unwrap_or_default()
                .rsplit('/')
                .next()
                .and_then(|name| name.rsplit_once('.'))
                .is_some_and(|(stem, ext)| !stem.is_empty() && ext.starts_with(|c: char| c.is_ascii_alphabetic()));
            if named_file {
                let mut end = i + 1;
                while bytes.get(end).is_some_and(u8::is_ascii_digit) {
                    end += 1;
                }
                if bytes.get(end) == Some(&b':') && bytes.get(end + 1).is_some_and(u8::is_ascii_digit) {
                    end += 1;
                    while bytes.get(end).is_some_and(u8::is_ascii_digit) {
                        end += 1;
                    }
                }
                out.push_str(&message[last..i]);
                last = end;
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&message[last..]);
    out
}

impl Baseline {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Warnings recorded, counting a repeated one each time.
    pub fn len(&self) -> usize {
        self.entries.values().map(|(count, _)| count).sum()
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.entries
            .iter()
            .map(|((file, code, message), (count, reason))| Entry {
                file: file.clone(),
                code: code.clone(),
                message: message.clone(),
                count: *count,
                reason: reason.clone(),
            })
            .collect()
    }

    fn add(&mut self, entry: Entry) {
        let slot = self.entries.entry((entry.file, entry.code, entry.message)).or_insert((0, None));
        slot.0 += entry.count.max(1);
        if slot.1.is_none() {
            slot.1 = entry.reason;
        }
    }

    pub fn parse(text: &str) -> Result<Baseline> {
        let doc: Doc = serde_json::from_str(text)?;
        if doc.version != VERSION {
            return Err(anyhow!("version {} is not one this ratchet reads (it reads version {VERSION})", doc.version));
        }
        let mut baseline = Baseline::default();
        for entry in doc.entries {
            baseline.add(entry);
        }
        Ok(baseline)
    }

    /// The file as it is written: sorted, one entry a line, so a diff of it
    /// reads as the list of warnings fixed or added.
    pub fn render(&self) -> String {
        let mut out = format!("{{\n  \"version\": {VERSION},\n  \"entries\": [");
        let entries = self.entries();
        for (i, entry) in entries.iter().enumerate() {
            out.push_str(if i == 0 { "\n    " } else { ",\n    " });
            out.push_str(&serde_json::to_string(entry).unwrap_or_default());
        }
        out.push_str(if entries.is_empty() { "]\n}\n" } else { "\n  ]\n}\n" });
        out
    }

    /// The baseline of the repository at `root`; `None` when it has none.
    pub fn load(root: &Path) -> Result<Option<Baseline>> {
        use std::io::Read;
        ratchet_io::paths::refuse_link_out(root, BASELINE_FILE)?;
        let path = root.join(BASELINE_FILE);
        let file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!(e).context(format!("cannot read {}", path.display()))),
        };
        // One byte past the limit, so a file that is not a baseline at all
        // (a device, a log) is refused instead of read to the end.
        let mut text = String::new();
        file.take(MAX_BASELINE_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|e| anyhow!(e).context(format!("cannot read {}", path.display())))?;
        if text.len() as u64 > MAX_BASELINE_BYTES {
            bail!("cannot read {}: it is larger than {} MiB", path.display(), MAX_BASELINE_BYTES >> 20);
        }
        Baseline::parse(&text).with_context(|| format!("cannot read {}", path.display())).map(Some)
    }

    /// The warnings of `report` as a baseline. `file_of` gives the
    /// repo-relative path of a diagnostic's file, `None` for one that is
    /// not in the repository being recorded.
    pub fn of_warnings(report: &LintReport, file_of: impl Fn(&Diagnostic) -> Option<String>) -> Baseline {
        let mut baseline = Baseline::default();
        for d in report.diagnostics.iter().filter(|d| d.severity() == Severity::Warning) {
            if let Some(file) = file_of(d) {
                baseline.add(Entry { file, code: d.code.as_str().to_owned(), message: recorded_message(d), count: 1, reason: None });
            }
        }
        baseline
    }

    /// What `self` (a later baseline) records beyond `earlier`: the entries
    /// added, each with the number of warnings it adds.
    pub fn added_since(&self, earlier: &Baseline) -> Vec<Entry> {
        self.entries
            .iter()
            .filter_map(|(key, (count, reason))| {
                let before = earlier.entries.get(key).map_or(0, |(n, _)| *n);
                (*count > before).then(|| Entry {
                    file: key.0.clone(),
                    code: key.1.clone(),
                    message: key.2.clone(),
                    count: count - before,
                    reason: reason.clone(),
                })
            })
            .collect()
    }

    /// `current` cut down to what `self` already records: never more of an
    /// entry than before, and nothing new. With `current` the warnings lint
    /// reports now, this is the baseline without the ones that were fixed.
    pub fn pruned_to(&self, current: &Baseline) -> Baseline {
        let mut out = Baseline::default();
        for (key, (count, reason)) in &self.entries {
            let now = current.entries.get(key).map_or(0, |(n, _)| *n);
            if now > 0 {
                out.entries.insert(key.clone(), ((*count).min(now), reason.clone()));
            }
        }
        out
    }

    /// `current` with the reasons `self` recorded, and `reason` on every
    /// entry `self` did not have.
    pub fn updated_to(&self, current: &Baseline, reason: Option<&str>) -> Baseline {
        let mut out = Baseline::default();
        for (key, (count, _)) in &current.entries {
            let kept = match self.entries.get(key) {
                Some((before, old_reason)) if *before >= *count => old_reason.clone(),
                Some((_, old_reason)) => old_reason.clone().or_else(|| reason.map(str::to_owned)),
                None => reason.map(str::to_owned),
            };
            out.entries.insert(key.clone(), (*count, kept));
        }
        out
    }
}

/// What applying the baselines did to a report.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Applied {
    /// Warnings taken out of the report because the baseline records them.
    pub suppressed: usize,
    /// How many of those are claims lint can turn into a rule.
    pub enforceable: usize,
    /// Entries (with the count left over) that no warning matched, in a
    /// file this run linted: fixed, and ready to be pruned.
    pub unused: Vec<Entry>,
}

/// Takes out of `report` every warning its repository's baseline records,
/// and brings the summary in line. `whole_repo` says the run linted every
/// guidance file of its repositories (no path was named), so an entry for a
/// file that was not linted is unused too: the file is gone. W104 is raised
/// everywhere only with `--strict`, so without it a W104 entry that did not
/// match says nothing.
pub fn apply(
    report: &mut LintReport,
    input: &LintInput,
    baselines: &BTreeMap<PathBuf, Baseline>,
    whole_repo: bool,
    strict: bool,
) -> Applied {
    if baselines.is_empty() {
        return Applied::default();
    }
    // Display path -> (root, repo-relative path).
    let place: BTreeMap<&str, (&PathBuf, &str)> = input
        .files
        .iter()
        .filter_map(|f| Some((f.file.path.as_str(), (f.root.as_ref()?, f.rel.as_deref()?))))
        .collect();
    let mut left: BTreeMap<&PathBuf, BTreeMap<Key, usize>> = baselines
        .iter()
        .map(|(root, baseline)| (root, baseline.entries.iter().map(|(key, (count, _))| (key.clone(), *count)).collect()))
        .collect();

    // A warning about a rule in checks.yaml is reported against that file,
    // which is no guidance file: it belongs to the repository whose
    // checks.yaml has the rule.
    let checks_file_of = |d: &Diagnostic| -> Option<(&PathBuf, &str)> {
        if d.file != CHECKS_FILE {
            return None;
        }
        let mut roots = input.sidecars.iter().filter(|(_, rules)| d.rule_id.as_ref().is_none_or(|id| rules.iter().any(|r| &r.id == id)));
        match (roots.next(), roots.next()) {
            (Some((root, _)), None) => Some((root, CHECKS_FILE)),
            _ => None,
        }
    };

    let mut suppressed = 0usize;
    let mut enforceable = 0usize;
    let mut kept = Vec::with_capacity(report.diagnostics.len());
    for d in std::mem::take(&mut report.diagnostics) {
        let recorded = d.severity() == Severity::Warning
            && place.get(d.file.as_str()).copied().or_else(|| checks_file_of(&d)).is_some_and(|(root, rel)| {
                let key = (rel.to_owned(), d.code.as_str().to_owned(), recorded_message(&d));
                match left.get_mut(root).and_then(|entries| entries.get_mut(&key)) {
                    Some(count) if *count > 0 => {
                        *count -= 1;
                        true
                    }
                    _ => false,
                }
            });
        if !recorded {
            kept.push(d);
            continue;
        }
        suppressed += 1;
        let summary = &mut report.summary;
        summary.warnings = summary.warnings.saturating_sub(1);
        match d.code {
            Code::W102 => {
                summary.unchecked_claims = summary.unchecked_claims.saturating_sub(1);
                if report.enforceable_w102.remove(&(d.file.clone(), d.line, d.col)) {
                    enforceable += 1;
                    summary.enforceable_claims = summary.enforceable_claims.saturating_sub(1);
                } else {
                    summary.prose_claims = summary.prose_claims.saturating_sub(1);
                }
            }
            Code::W103 => summary.stale_references = summary.stale_references.saturating_sub(1),
            _ => {}
        }
    }
    report.diagnostics = kept;
    report.summary.baselined = suppressed;

    let linted: BTreeMap<&PathBuf, Vec<&str>> = place.values().fold(BTreeMap::new(), |mut acc, (root, rel)| {
        acc.entry(*root).or_default().push(rel);
        acc
    });
    let mut unused = Vec::new();
    for (root, entries) in left {
        let Some(files) = linted.get(root) else { continue };
        for ((file, code, message), count) in entries {
            let could_fire = strict || code != Code::W104.as_str();
            if count > 0 && could_fire && (whole_repo || files.contains(&file.as_str())) {
                unused.push(Entry { file, code, message, count, reason: None });
            }
        }
    }
    Applied { suppressed, enforceable, unused }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(file: &str, code: &str, message: &str, count: usize) -> Entry {
        Entry { file: file.into(), code: code.into(), message: message.into(), count, reason: None }
    }

    fn baseline(entries: &[Entry]) -> Baseline {
        let mut b = Baseline::default();
        for e in entries {
            b.add(e.clone());
        }
        b
    }

    #[test]
    fn duplicate_paragraphs_are_recorded_by_the_file_they_repeat() {
        let w107 = |message: &str| recorded_message(&Diagnostic::new(Code::W107, "CLAUDE.md", ratchet_core::skill::Pos::new(3, 1), message.to_owned()));
        let three = w107("3 instruction paragraphs repeat AGENTS.md (the first is at AGENTS.md:3)");
        assert_eq!(three, "repeats AGENTS.md");
        // Fewer shared paragraphs, down to one, is the same entry.
        assert_eq!(w107("2 instruction paragraphs repeat AGENTS.md (the first is at AGENTS.md:9)"), three);
        assert_eq!(w107("duplicate instruction paragraph (also in AGENTS.md:14)"), three);
        assert_ne!(w107("duplicate instruction paragraph (also in .cursor/rules/a.mdc:2)"), three);
    }

    #[test]
    fn denied_commands_are_recorded_by_the_rule_that_denies_them() {
        let w110 = |message: &str| recorded_message(&Diagnostic::new(Code::W110, "SKILL.md", ratchet_core::skill::Pos::new(3, 1), message.to_owned()));
        let many = w110("18 commands are denied by rule `pnpm-only` (the first is `npx shadcn@latest info`)");
        assert_eq!(many, "commands denied by rule `pnpm-only`");
        assert_eq!(w110("`npx shadcn@latest add button` is denied by rule `pnpm-only`"), many);
        assert_ne!(w110("`npm publish` is denied by rule `no-npm-publish`"), many);
    }

    #[test]
    fn permissions_and_versions_are_recorded_by_the_rule_and_by_the_name() {
        let of = |code: Code, message: &str| recorded_message(&Diagnostic::new(code, "SKILL.md", ratchet_core::skill::Pos::new(3, 1), message.to_owned()));
        let many = of(Code::W112, "`allowed-tools` pre-approves 3 commands that rule `pnpm-only` denies (the first is `Bash(npm install:*)`)");
        assert_eq!(many, "permissions denied by rule `pnpm-only`");
        assert_eq!(of(Code::W112, "`allowed-tools` pre-approves `Bash(npm ci)`, which rule `pnpm-only` denies"), many);
        assert_eq!(of(Code::W112, "`allowed-tools` pre-approves `Bash(echo `x`, which rule `a` denies)`, which rule `pnpm-only` denies"), many);
        assert_ne!(of(Code::W112, "`allowed-tools` pre-approves `Bash(npm publish:*)`, which rule `no-publish` denies"), many);

        let two = of(Code::W113, "skill `release` is also at `.agents/skills/release/SKILL.md` and 1 more, with different text");
        assert_eq!(two, "skill `release` has another version");
        assert_eq!(of(Code::W113, "skill `release` is also at `.cursor/skills/release/SKILL.md`, with different text"), two);
        assert_ne!(of(Code::W113, "skill `deploy` is also at `.cursor/skills/deploy/SKILL.md`, with different text"), two);
    }

    #[test]
    fn a_fingerprint_has_no_positions() {
        assert_eq!(fingerprint("also in\u{3001}AGENTS.md:12"), "also in\u{3001}AGENTS.md");
        assert_eq!(fingerprint("duplicate instruction paragraph (also in AGENTS.md:12)"), "duplicate instruction paragraph (also in AGENTS.md)");
        assert_eq!(
            fingerprint("3 instruction paragraphs repeat docs/a/AGENTS.md (the first is at docs/a/AGENTS.md:7:3)"),
            "3 instruction paragraphs repeat docs/a/AGENTS.md (the first is at docs/a/AGENTS.md)"
        );
        // Not positions: a ratio, a time, a URL port, a version, a word.
        for same in [
            "unchecked claim: \"Never use a 16:9 frame at 10:30.\"",
            "`http://localhost:3000/x` does not exist",
            "unchecked claim: \"Always pin node:22 and v1.2:3.\"",
            "`src/a.ts` does not exist",
            "env var `ACME_KEY` is not declared in `.env.example`",
        ] {
            assert_eq!(fingerprint(same), same);
        }
    }

    #[test]
    fn the_file_round_trips_sorted_one_entry_a_line() {
        let mut b = baseline(&[entry("b.md", "W103", "`x/y.rs` does not exist", 1), entry("a.md", "W102", "unchecked claim: \"Never x.\"", 2)]);
        b.add(Entry { reason: Some("vendored text".into()), ..entry("a.md", "W105", "broken link `z.md` does not exist", 1) });
        let text = b.render();
        assert_eq!(
            text,
            "{\n  \"version\": 1,\n  \"entries\": [\n    \
             {\"file\":\"a.md\",\"code\":\"W102\",\"message\":\"unchecked claim: \\\"Never x.\\\"\",\"count\":2},\n    \
             {\"file\":\"a.md\",\"code\":\"W105\",\"message\":\"broken link `z.md` does not exist\",\"reason\":\"vendored text\"},\n    \
             {\"file\":\"b.md\",\"code\":\"W103\",\"message\":\"`x/y.rs` does not exist\"}\n  ]\n}\n"
        );
        assert_eq!(Baseline::parse(&text).unwrap(), b);
        assert_eq!(b.len(), 4);
        assert_eq!(Baseline::default().render(), "{\n  \"version\": 1,\n  \"entries\": []\n}\n");
        assert!(Baseline::parse("{\"version\": 2, \"entries\": []}").unwrap_err().to_string().contains("version 2"));
        assert!(Baseline::parse("not json").is_err());
    }

    #[test]
    fn a_baseline_shrinks_by_pruning_and_grows_only_when_updated() {
        let old = baseline(&[entry("a.md", "W102", "m1", 2), entry("a.md", "W103", "m2", 1), entry("b.md", "W105", "m3", 1)]);
        // One `m1` fixed, `m2` fixed, `m3` still there, `m4` new.
        let now = baseline(&[entry("a.md", "W102", "m1", 1), entry("b.md", "W105", "m3", 1), entry("c.md", "W107", "m4", 1)]);

        let pruned = old.pruned_to(&now);
        assert_eq!(pruned.entries(), [entry("a.md", "W102", "m1", 1), entry("b.md", "W105", "m3", 1)]);
        assert!(pruned.added_since(&old).is_empty());

        let updated = old.updated_to(&now, Some("copied from upstream"));
        assert_eq!(
            updated.added_since(&old),
            [Entry { reason: Some("copied from upstream".into()), ..entry("c.md", "W107", "m4", 1) }]
        );
        assert_eq!(updated.len(), 3);
        // More of a known warning is growth too.
        let more = baseline(&[entry("a.md", "W102", "m1", 5)]);
        assert_eq!(more.added_since(&old), [entry("a.md", "W102", "m1", 3)]);
    }
}
