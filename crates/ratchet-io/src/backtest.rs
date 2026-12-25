//! Retroactive backtest engine: evaluates a set of Ratchet rules against
//! recent git commits and local agent session transcripts to surface concrete
//! historical violations on Day 0.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ratchet_core::action::CompiledActionSet;
use ratchet_core::artifact::CompiledArtifactSet;
use ratchet_core::branch::branches_of;
use ratchet_core::types::{Kind, Plan, Rule, SCHEMA_VERSION};
use serde::{Deserialize, Serialize};

use crate::git;
use crate::paths;
use crate::transcript::{self, TranscriptActionKind};

/// Default number of recent commits scanned by `run_backtest`.
pub const DEFAULT_MAX_COMMITS: usize = 200;
/// Maximum concrete hit examples retained per rule.
pub const MAX_EXAMPLES_PER_RULE: usize = 5;
/// Maximum length of a sample string in `BacktestHit`.
const MAX_SAMPLE_BYTES: usize = 120;

/// Options controlling `run_backtest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BacktestOptions {
    /// Maximum number of recent git commits to scan (`0` skips git scanning).
    pub max_commits: usize,
    /// Whether to scan local agent session transcripts.
    pub scan_sessions: bool,
    /// Explicit transcript directories to scan. When `None`, defaults to
    /// `transcript::default_transcript_dirs(root)`.
    pub transcript_dirs: Option<Vec<PathBuf>>,
    /// Deadline budget for git commands.
    pub timeout: Duration,
}

impl Default for BacktestOptions {
    fn default() -> Self {
        Self {
            max_commits: DEFAULT_MAX_COMMITS,
            scan_sessions: true,
            transcript_dirs: None,
            timeout: Duration::from_secs(15),
        }
    }
}

/// Where historical hits for a rule were observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BacktestSource {
    Git,
    Sessions,
    Both,
}

impl BacktestSource {
    pub fn as_str(self) -> &'static str {
        match self {
            BacktestSource::Git => "git",
            BacktestSource::Sessions => "sessions",
            BacktestSource::Both => "both",
        }
    }

    pub fn merge(self, other: BacktestSource) -> BacktestSource {
        if self == other {
            self
        } else {
            BacktestSource::Both
        }
    }
}

/// One concrete historical rule violation found during backtesting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BacktestHit {
    /// Location description, e.g. `session abc123` or `commit 9f2a1b3 (src/api.ts:42)`.
    pub where_str: String,
    /// Concrete offending command, line, or path.
    pub sample: String,
    /// Origin of this hit (`git` or `sessions`).
    pub source: BacktestSource,
}

/// Aggregated backtest hits for a single rule id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleBacktestHits {
    pub count: usize,
    pub source: BacktestSource,
    /// Up to `MAX_EXAMPLES_PER_RULE` (5) concrete examples.
    pub examples: Vec<BacktestHit>,
}

/// Summary report returned by `run_backtest`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BacktestReport {
    pub commits_scanned: usize,
    pub sessions_scanned: usize,
    pub actions_scanned: usize,
    /// True when the repository is a shallow clone with no non-root commits
    /// available to backtest against.
    #[serde(default)]
    pub shallow_repo: bool,
    /// Commits left out because the patch of one alone is too large to
    /// read (`git::MAX_COMMIT_PATCH_MIB`).
    #[serde(default)]
    pub commits_too_large: usize,
    /// True when the time allowed for git ran out before the last commit
    /// asked for was read: `commits_scanned` is how far the scan got.
    #[serde(default)]
    pub commits_out_of_time: bool,
    pub hits_by_rule: BTreeMap<String, RuleBacktestHits>,
}

impl BacktestReport {
    /// Total hits across all rules.
    pub fn total_hits(&self) -> usize {
        self.hits_by_rule.values().map(|h| h.count).sum()
    }

    /// Hits for a specific rule id, if any.
    pub fn hits_for(&self, rule_id: &str) -> Option<&RuleBacktestHits> {
        self.hits_by_rule.get(rule_id)
    }

    fn record(&mut self, rule_id: &str, source: BacktestSource, where_str: String, sample: String) {
        let sample = clean_sample(&sample);
        let entry = self.hits_by_rule.entry(rule_id.to_owned()).or_insert_with(|| RuleBacktestHits {
            count: 0,
            source,
            examples: Vec::new(),
        });
        entry.count += 1;
        entry.source = entry.source.merge(source);
        if entry.examples.len() < MAX_EXAMPLES_PER_RULE {
            let hit = BacktestHit { where_str, sample, source };
            if !entry.examples.iter().any(|e| e.where_str == hit.where_str && e.sample == hit.sample) {
                entry.examples.push(hit);
            }
        }
    }
}

fn clean_sample(raw: &str) -> String {
    let single: String = raw.trim().chars().map(|c| if c == '\n' || c == '\r' || c == '\t' { ' ' } else { c }).collect();
    if single.len() <= MAX_SAMPLE_BYTES {
        return single;
    }
    let mut end = MAX_SAMPLE_BYTES;
    while !single.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &single[..end])
}

fn short_session_id(id: &str) -> &str {
    match id.char_indices().nth(8) {
        Some((end, _)) => &id[..end],
        None => id,
    }
}

/// Evaluates `rules` retroactively against local session transcripts (for
/// `when: run` and `when: write` rules) and recent git commits (for
/// `when: commit` artifact rules only — `when: write` rules are never evaluated
/// against git commits because git history cannot distinguish hand-edits from
/// package-manager or tool writes).
///
/// Compiles all action and artifact rule matchers once via
/// `CompiledActionSet` and `CompiledArtifactSet` before scanning transcripts
/// and commits. Always read-only and fails open on missing git repos or
/// unreadable transcripts.
pub fn run_backtest(root: &Path, rules: &[Rule], opts: &BacktestOptions) -> BacktestReport {
    let mut report = BacktestReport::default();
    if rules.is_empty() {
        return report;
    }

    let plan = Plan {
        version: SCHEMA_VERSION,
        rules: rules.to_vec(),
        source_hash: String::new(),
        replaces_personal: false,
    };
    let compiled_actions = CompiledActionSet::new(&plan);
    let compiled_artifacts = CompiledArtifactSet::new(&plan);
    let has_cmd_rules = rules
        .iter()
        .any(|r| r.is_supported() && r.kind == Kind::Action && r.action().is_some_and(|a| !a.matcher.is_path_write()));
    let has_write_rules = rules
        .iter()
        .any(|r| r.is_supported() && r.kind == Kind::Action && r.action().is_some_and(|a| a.matcher.is_path_write()));

    // 1. Scan local agent session transcripts (`when: run` and `when: write`).
    if opts.scan_sessions && !compiled_actions.is_empty() {
        let dirs = opts
            .transcript_dirs
            .clone()
            .unwrap_or_else(|| transcript::default_transcript_dirs(root));
        if !dirs.is_empty() {
            let scan = transcript::scan_dirs(&dirs, transcript::MAX_TOTAL_BYTES);
            let canon_root = paths::canonical_root(root);
            report.sessions_scanned = scan.sessions_scanned;
            report.actions_scanned = scan.actions.len();
            for act in &scan.actions {
                let sid = short_session_id(&act.session_id);
                match &act.kind {
                    TranscriptActionKind::Bash { command } => {
                        if !has_cmd_rules {
                            continue;
                        }
                        let cmds = ratchet_shell::parse(command);
                        for finding in compiled_actions.evaluate_command(&cmds) {
                            // A transcript does not say which branch was
                            // checked out, so nothing is said of such a rule.
                            if plan.rule(&finding.rule_id).is_some_and(|r| !branches_of(r).is_empty()) {
                                continue;
                            }
                            let sample = finding.observed.unwrap_or_else(|| command.clone());
                            report.record(
                                &finding.rule_id,
                                BacktestSource::Sessions,
                                format!("session {sid}"),
                                sample,
                            );
                        }
                    }
                    TranscriptActionKind::Write { tool, file_path } => {
                        if !has_write_rules {
                            continue;
                        }
                        // As the hook judges it: the typed path and what it
                        // resolves to through symlinks today, one hit per rule.
                        let mut seen: Vec<String> = Vec::new();
                        for rel in paths::repo_relative_targets_with_canon(root, canon_root.as_deref(), root, file_path) {
                            for finding in compiled_actions.evaluate_write(tool, &rel) {
                                if seen.contains(&finding.rule_id) {
                                    continue;
                                }
                                seen.push(finding.rule_id.clone());
                                let sample = finding.observed.unwrap_or_else(|| format!("{tool} {rel}"));
                                report.record(
                                    &finding.rule_id,
                                    BacktestSource::Sessions,
                                    format!("session {sid}"),
                                    sample,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Scan recent non-root git commits (`when: commit` artifact rules only).
    if opts.max_commits > 0 && !compiled_artifacts.is_empty() {
        let deadline = Instant::now() + opts.timeout;
        // One part of the log in memory at a time: a commit is evaluated
        // and dropped.
        let mut read = 0usize;
        let mut each = |commit: git::CommitDiff| {
            read += 1;
            if commit.files.is_empty() {
                return;
            }
            let short = commit.short_hash();
            for finding in compiled_artifacts.evaluate_files(&commit.files) {
                let where_str = match (&finding.path, finding.line) {
                    (Some(p), Some(l)) => format!("commit {short} ({p}:{l})"),
                    (Some(p), None) => format!("commit {short} ({p})"),
                    _ => format!("commit {short}"),
                };
                let sample = finding.observed.unwrap_or_else(|| finding.message.clone());
                report.record(&finding.rule_id, BacktestSource::Git, where_str, sample);
            }
        };
        let scan = if compiled_artifacts.reads_lines_everywhere() {
            git::scan_recent_commits(root, opts.max_commits, deadline, &mut each)
        } else {
            let of_file = |path: &str| compiled_artifacts.reads_lines_of(path);
            let reads_lines: Option<&dyn Fn(&str) -> bool> = if compiled_artifacts.reads_lines() { Some(&of_file) } else { None };
            git::scan_recent_commits_reading(root, opts.max_commits, deadline, reads_lines, &mut each)
        };
        // Also of a scan that failed on the way: its hits are in the report.
        report.commits_scanned = read;
        match scan {
            Ok(scan) => {
                report.commits_too_large = scan.too_large;
                report.commits_out_of_time = scan.out_of_time;
                if scan == git::CommitScan::default() && git::is_shallow_repo(root) {
                    report.shallow_repo = true;
                }
            }
            Err(_) => report.commits_out_of_time = Instant::now() >= deadline,
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{git as run_git, temp_dir, write};
    use ratchet_core::types::{
        ActionMatch, ActionSpec, ArtifactCheck, DiffCheck, Fixtures, Kind, Level, LineCheck, Provenance, RuleSpec, Scope,
    };

    fn cmd_rule(id: &str, programs: &[&str]) -> Rule {
        Rule {
            id: id.into(),
            kind: Kind::Action,
            level: Level::Shadow,
            from: Provenance { source: "CLAUDE.md".into(), quote: "Use pnpm".into(), line: Some(1) },
            scope: Scope::default(),
            message: "Use pnpm instead of {{program}}".into(),
            fix: None,
            spec: RuleSpec::Action(ActionSpec {
                matcher: ActionMatch {
                    program: programs.iter().map(|s| (*s).to_owned()).collect(),
                    ..ActionMatch::default()
                },
                suggest: BTreeMap::new(),
            }),
            tests: Fixtures::None,
            demote_reason: None,
            max_level: None,
            fail_closed: false,
            on_opaque: ratchet_core::types::OpaquePolicy::Allow,
            locked: false,
        }
    }

    fn write_rule(id: &str, globs: &[&str]) -> Rule {
        Rule {
            id: id.into(),
            kind: Kind::Action,
            level: Level::Shadow,
            from: Provenance { source: "CLAUDE.md".into(), quote: "Never edit lockfile".into(), line: Some(2) },
            scope: Scope::default(),
            message: "Do not edit {{file}}".into(),
            fix: None,
            spec: RuleSpec::Action(ActionSpec {
                matcher: ActionMatch {
                    write: globs.iter().map(|s| (*s).to_owned()).collect(),
                    ..ActionMatch::default()
                },
                suggest: BTreeMap::new(),
            }),
            tests: Fixtures::None,
            demote_reason: None,
            max_level: None,
            fail_closed: false,
            on_opaque: ratchet_core::types::OpaquePolicy::Allow,
            locked: false,
        }
    }

    fn line_rule(id: &str, paths: &[&str], pattern: &str) -> Rule {
        Rule {
            id: id.into(),
            kind: Kind::Artifact,
            level: Level::Shadow,
            from: Provenance { source: "CLAUDE.md".into(), quote: "No @ts-ignore".into(), line: Some(3) },
            scope: Scope { paths: paths.iter().map(|s| (*s).to_owned()).collect(), exclude: Vec::new() },
            message: "No @ts-ignore".into(),
            fix: None,
            spec: RuleSpec::Artifact(ArtifactCheck::Line(LineCheck { pattern: pattern.into() })),
            tests: Fixtures::None,
            demote_reason: None,
            max_level: None,
            fail_closed: false,
            on_opaque: ratchet_core::types::OpaquePolicy::Allow,
            locked: false,
        }
    }

    #[test]
    fn backtest_combines_git_commits_and_session_transcripts() {
        let root = temp_dir("backtest-repo");
        run_git(&root, &["init", "-q", "-b", "main"]);

        // Root commit (excluded by `--min-parents=1` so root/shallow commits don't explode).
        write(&root, "README.md", "# test\n");
        run_git(&root, &["add", "."]);
        run_git(&root, &["commit", "-qm", "root commit"]);

        // Commit 1 (non-root): adds @ts-ignore and edits pnpm-lock.yaml.
        write(&root, "src/api.ts", "// @ts-ignore\nexport const x = 1;\n");
        write(&root, "pnpm-lock.yaml", "lockfileVersion: 9\n");
        run_git(&root, &["add", "."]);
        run_git(&root, &["commit", "-qm", "first commit"]);

        // Commit 2 (non-root): adds another @ts-ignore.
        write(&root, "src/api.ts", "// @ts-ignore\nexport const x = 1;\n// @ts-ignore\nexport const y = 2;\n");
        run_git(&root, &["add", "."]);
        run_git(&root, &["commit", "-qm", "second commit"]);

        // Local transcript directory with Bash + Write tool calls.
        let sessions = temp_dir("backtest-sessions");
        let lock_abs = root.join("pnpm-lock.yaml");
        let lock_json = serde_json::to_string(&lock_abs.to_string_lossy().as_ref()).unwrap();
        let jsonl = format!(
            "{{\"type\":\"assistant\",\"sessionId\":\"abc123456789\",\"message\":{{\"content\":[\
            {{\"type\":\"tool_use\",\"name\":\"Bash\",\"input\":{{\"command\":\"npm install zod\"}}}},\
            {{\"type\":\"tool_use\",\"name\":\"Bash\",\"input\":{{\"command\":\"pnpm test\"}}}},\
            {{\"type\":\"tool_use\",\"name\":\"Edit\",\"input\":{{\"file_path\":{lock_json}}}}}\
            ]}}}}\n"
        );
        write(&sessions, "s1.jsonl", &jsonl);

        let rules = vec![
            cmd_rule("pnpm-only", &["npm", "yarn"]),
            write_rule("no-lockfile", &["pnpm-lock.yaml"]),
            line_rule("no-ts-ignore", &["**/*.ts"], r"@ts-ignore"),
        ];
        let opts = BacktestOptions {
            max_commits: 50,
            scan_sessions: true,
            transcript_dirs: Some(vec![sessions]),
            timeout: Duration::from_secs(15),
        };
        let report = run_backtest(&root, &rules, &opts);

        assert_eq!(report.commits_scanned, 2);
        assert!(!report.shallow_repo);
        assert_eq!(report.sessions_scanned, 1);
        assert_eq!(report.actions_scanned, 3);

        // pnpm-only: 1 session hit.
        let pnpm = report.hits_for("pnpm-only").expect("pnpm-only hits");
        assert_eq!(pnpm.count, 1);
        assert_eq!(pnpm.source, BacktestSource::Sessions);
        assert_eq!(pnpm.examples[0].where_str, "session abc12345");
        assert_eq!(pnpm.examples[0].sample, "npm install zod");

        // no-lockfile (`when: write`): evaluated ONLY against sessions, NOT git commits!
        let lock = report.hits_for("no-lockfile").expect("no-lockfile hits");
        assert_eq!(lock.count, 1);
        assert_eq!(lock.source, BacktestSource::Sessions);

        // no-ts-ignore: 2 git commit hits (1 per non-root commit).
        let ts = report.hits_for("no-ts-ignore").expect("no-ts-ignore hits");
        assert_eq!(ts.count, 2);
        assert_eq!(ts.source, BacktestSource::Git);
        assert!(ts.examples[0].where_str.contains("src/api.ts:"));
        assert!(ts.examples[0].sample.contains("@ts-ignore"));
        assert_eq!(report.total_hits(), 4);
    }

    #[test]
    fn shallow_repo_sets_flag_and_skips_root_commit_explosion() {
        let root = temp_dir("backtest-shallow");
        run_git(&root, &["init", "-q", "-b", "main"]);
        write(&root, "src/api.ts", "// @ts-ignore\nexport const x = 1;\n");
        run_git(&root, &["add", "."]);
        run_git(&root, &["commit", "-qm", "shallow root"]);
        write(&root, ".git/shallow", "0123456789abcdef0123456789abcdef01234567\n");

        let rules = vec![line_rule("no-ts-ignore", &["**/*.ts"], r"@ts-ignore")];
        let opts = BacktestOptions {
            max_commits: 50,
            scan_sessions: false,
            transcript_dirs: None,
            timeout: Duration::from_secs(15),
        };
        let report = run_backtest(&root, &rules, &opts);
        assert_eq!(report.commits_scanned, 0);
        assert!(report.shallow_repo);
        assert_eq!(report.total_hits(), 0);
    }

    #[test]
    fn a_history_that_could_not_be_read_in_time_is_not_reported_as_an_empty_one() {
        let root = temp_dir("backtest-out-of-time");
        run_git(&root, &["init", "-q", "-b", "main"]);
        write(&root, "src/api.ts", "export const x = 1;\n");
        run_git(&root, &["add", "."]);
        run_git(&root, &["commit", "-qm", "root commit"]);
        write(&root, "src/api.ts", "// @ts-ignore\nexport const x = 1;\n");
        run_git(&root, &["commit", "-qam", "second commit"]);
        let rules = vec![line_rule("no-ts-ignore", &["**/*.ts"], r"@ts-ignore")];
        let mut opts = BacktestOptions { scan_sessions: false, timeout: Duration::ZERO, ..BacktestOptions::default() };
        let report = run_backtest(&root, &rules, &opts);
        assert_eq!((report.commits_scanned, report.commits_out_of_time, report.shallow_repo), (0, true, false));
        // The same where HEAD is a kind of ref that only git can read, and
        // in a shallow clone, which has history all the same.
        write(&root, ".git/shallow", "");
        std::fs::rename(root.join(".git/HEAD"), root.join(".git/HEAD.kept")).unwrap();
        let report = run_backtest(&root, &rules, &opts);
        assert_eq!((report.commits_scanned, report.commits_out_of_time, report.shallow_repo), (0, true, false));
        std::fs::rename(root.join(".git/HEAD.kept"), root.join(".git/HEAD")).unwrap();
        std::fs::remove_file(root.join(".git/shallow")).unwrap();
        opts.timeout = Duration::from_secs(60);
        let report = run_backtest(&root, &rules, &opts);
        assert_eq!((report.commits_scanned, report.commits_out_of_time, report.total_hits()), (1, false, 1));
    }

    /// The history is read in three ways: the changed files alone, those
    /// and the patches of some, and whole patches.
    #[test]
    fn a_rule_finds_the_same_whatever_the_rules_next_to_it_read() {
        let root = temp_dir("backtest-reads");
        run_git(&root, &["init", "-q", "-b", "main"]);
        for n in 1..=4 {
            write(&root, "src/api.ts", &format!("// @ts-ignore {n}\n"));
            write(&root, "docs/a.md", &format!("@ts-ignore {n}\n"));
            write(&root, "docs/b.md", &format!("{n}\n"));
            write(&root, "db/1.sql", &format!("{n}\n"));
            run_git(&root, &["add", "."]);
            run_git(&root, &["commit", "-qm", "commit"]);
        }
        let mut shipped = line_rule("shipped", &["db/*.sql"], "");
        shipped.spec = RuleSpec::Artifact(ArtifactCheck::Diff(DiffCheck { modified_or_deleted: true, ..DiffCheck::default() }));
        let scoped = line_rule("scoped", &["**/*.ts"], "@ts-ignore");
        let every = line_rule("every", &[], "@ts-ignore");
        let hits = |rules: &[&Rule]| {
            let rules: Vec<Rule> = rules.iter().map(|r| (*r).clone()).collect();
            let report = run_backtest(&root, &rules, &BacktestOptions { scan_sessions: false, ..BacktestOptions::default() });
            assert_eq!(report.commits_scanned, 3);
            report.hits_by_rule
        };
        let all = hits(&[&shipped, &scoped, &every]);
        assert_eq!(all.iter().map(|(id, h)| (id.as_str(), h.count)).collect::<Vec<_>>(), [("every", 6), ("scoped", 3), ("shipped", 3)]);
        let some = hits(&[&shipped, &scoped]);
        assert_eq!((some.len(), &some["shipped"], &some["scoped"]), (2, &all["shipped"], &all["scoped"]));
        assert_eq!(hits(&[&shipped])["shipped"], all["shipped"]);
    }

    #[test]
    fn examples_are_capped_at_five_per_rule() {
        let root = temp_dir("backtest-cap");
        let sessions = temp_dir("backtest-cap-sessions");
        let mut lines = String::new();
        for i in 0..10 {
            lines.push_str(&format!(
                "{{\"type\":\"tool_use\",\"sessionId\":\"s{i}\",\"name\":\"Bash\",\"input\":{{\"command\":\"npm install pkg-{i}\"}}}}\n"
            ));
        }
        write(&sessions, "many.jsonl", &lines);

        let rules = vec![cmd_rule("pnpm-only", &["npm"])];
        let opts = BacktestOptions {
            max_commits: 0,
            scan_sessions: true,
            transcript_dirs: Some(vec![sessions]),
            timeout: Duration::from_secs(5),
        };
        let report = run_backtest(&root, &rules, &opts);
        let hits = report.hits_for("pnpm-only").unwrap();
        assert_eq!(hits.count, 10);
        assert_eq!(hits.examples.len(), MAX_EXAMPLES_PER_RULE);
    }

    #[test]
    fn non_ascii_session_id_does_not_panic() {
        assert_eq!(short_session_id("日本語セッション識別子"), "日本語セッション");
        assert_eq!(short_session_id("aé🎉bcdefgh"), "aé🎉bcdef");
        assert_eq!(short_session_id("short"), "short");

        let root = temp_dir("backtest-utf8");
        let sessions = temp_dir("backtest-utf8-sessions");
        let jsonl = "{\"type\":\"tool_use\",\"sessionId\":\"café🎉セッション123\",\"name\":\"Bash\",\"input\":{\"command\":\"npm install zod\"}}\n";
        write(&sessions, "日本語.jsonl", jsonl);

        let rules = vec![cmd_rule("pnpm-only", &["npm"])];
        let opts = BacktestOptions {
            max_commits: 0,
            scan_sessions: true,
            transcript_dirs: Some(vec![sessions]),
            timeout: Duration::from_secs(5),
        };
        let report = run_backtest(&root, &rules, &opts);
        let hits = report.hits_for("pnpm-only").unwrap();
        assert_eq!(hits.count, 1);
        assert_eq!(hits.examples[0].where_str, "session café🎉セッシ");
    }
}
