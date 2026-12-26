//! Loading the plan from disk.
//!
//! The loaded plan = the rules of `.ratchet/checks.yaml` (when the file
//! exists) + the rule blocks of the guidance files (`crate::skills`), with
//! ids unique across both. Contract: docs/SKILL-FORMAT.md sections 5 and 6.
//!
//! Three loaders, one combiner (`combine`):
//! - `load_plan`: the working tree, strict (CLI). Refreshes the plan cache.
//! - `load_session_plan`: the working tree, lenient (hooks). Served from
//!   the plan cache; markdown and YAML are parsed only when an input
//!   changed.
//! - `load_plan_at`: a commit, strict (CI). Never touches the cache.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use ratchet_core::skill::{self as skill_types, BlockKind, Code, Origins, Pos, RuleOrigin, Scenario};
use ratchet_core::types::{
    Fixtures, Kind, Level, OpaquePolicy, Plan, Provenance, Rule, RuleSpec, Scope, MAX_CHECKS_BYTES,
    SCHEMA_VERSION,
};
use ratchet_syntax::checks::{self, Diagnostic};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::skills::{self, SkillSet};
use crate::user_guidance::{self, UserGuidance};
use crate::{git, paths, state, waits};

/// Guidance files larger than this are not searched for quotes.
const MAX_SOURCE_BYTES: u64 = 1024 * 1024;

/// A loaded plan with its non-fatal diagnostics.
#[derive(Debug, Clone, Default)]
pub struct Loaded {
    /// checks.yaml rules in file order, then block rules in (file, line)
    /// order. `source_hash` covers every contributing file (section 5).
    pub plan: Plan,
    pub warnings: Vec<Diagnostic>,
    /// Where each rule of `plan` is defined. Every rule id has an entry.
    pub origins: Origins,
    /// The scenario blocks of the guidance files, in (file, line) order,
    /// names unique.
    pub scenarios: Vec<Scenario>,
    /// One line per personal rule that a repository rule with the same id
    /// replaced (`<id>: the personal rule at ... is replaced by ...`). Also
    /// among `warnings`; kept apart so the plan cache can hand it to the
    /// hooks, which tell it once per session.
    pub replaced: Vec<String>,
    /// One line per locked personal rule (`locked: true`) that overrode a
    /// colliding repository rule with the same id (`<id>: the locked personal
    /// rule at ... overrides ...`). Also among `warnings`; handed to hooks so
    /// the override is told once per session.
    pub locked_overrides: Vec<String>,
    /// One `file:line: problem` line per personal rule that was left out
    /// (also among `warnings`), in the form the plan cache keeps in
    /// `CachedPlan::Ready::skipped`.
    pub skipped: Vec<String>,
}

fn sidecar_origins(plan: &Plan) -> Origins {
    plan.rules.iter().map(|r| (r.id.clone(), RuleOrigin::Sidecar)).collect()
}

/// Reads the checks file, at most one byte past the size limit (so the
/// parser can report "too large" without the whole file in memory).
fn read_checks(root: &Path) -> Result<Option<Vec<u8>>> {
    paths::refuse_link_out(root, paths::CHECKS_FILE)?;
    let path = paths::checks_path(root);
    let file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let mut bytes = Vec::new();
    file.take(MAX_CHECKS_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(Some(bytes))
}

/// True for a repo-relative path that stays inside the repo.
fn inside_repo(rel: &str) -> bool {
    !rel.is_empty() && Path::new(rel).components().all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

/// Reads a rule's source file under `root`. Paths that leave the repo are
/// refused.
fn read_source(root: &Path, rel: &str) -> Option<String> {
    if !inside_repo(rel) {
        return None;
    }
    if paths::leaves_root(root, rel).is_some() {
        return None;
    }
    let path = root.join(rel);
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_SOURCE_BYTES {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn parse(bytes: &[u8]) -> Result<checks::Parsed> {
    checks::parse_checks(bytes).map_err(|errors| {
        let list: Vec<String> = errors.iter().map(|d| d.to_string()).collect();
        anyhow!("{} is invalid: {}", paths::CHECKS_FILE, list.join("; "))
    })
}

fn sha_hex(bytes: &[u8]) -> String {
    paths::hex(&Sha256::digest(bytes))
}

// ---------------------------------------------------------------------------
// Combining checks.yaml rules with block rules
// ---------------------------------------------------------------------------

/// The plan of one tree, before the strict or lenient policy is applied.
struct Combined {
    plan: Plan,
    origins: Origins,
    scenarios: Vec<Scenario>,
    /// E001 of blocks that did not compile, E002 of later definitions of an
    /// id, E001 of scenarios that target an unknown rule. Sorted. Repository
    /// files only.
    problems: Vec<skill_types::Diagnostic>,
    /// The same for the personal files: never fatal (a typo in a personal
    /// file must not break every repository), the rule is left out.
    user_problems: Vec<skill_types::Diagnostic>,
    /// One `(id, message)` per personal rule that a repository rule with the
    /// same id replaced: told by `status`, `sync` and `doctor`.
    replaced: Vec<(String, String)>,
    /// One `(id, message)` per locked personal rule (`locked: true`) that
    /// overrode a repository rule with the same id.
    locked_overrides: Vec<(String, String)>,
}

/// The opt-in user-wide guidance files, compiled on their own. Kept apart
/// from the repository's set, so a path found by discovery is always a
/// repository file (a directory named `~` in a repository included).
#[derive(Debug, Clone, Default)]
struct UserSet {
    set: SkillSet,
    /// Source (`~/...` or absolute) -> SHA-256 of each personal file read.
    hashes: BTreeMap<String, String>,
}

/// Where an earlier definition of an id lives, for a message.
fn whereabouts(origin: &RuleOrigin) -> String {
    match origin {
        RuleOrigin::Sidecar => format!("in {}", paths::CHECKS_FILE),
        RuleOrigin::Block { file, line } | RuleOrigin::User { file, line } => format!("at {file}:{line}"),
    }
}

fn rule_block_count(set: &SkillSet) -> usize {
    set.files.iter().flat_map(|f| &f.blocks).filter(|b| b.kind == BlockKind::Rule).count()
}

/// True when the diagnostic points into a scenario block.
fn in_scenario_block(set: &SkillSet, d: &skill_types::Diagnostic) -> bool {
    set.files.iter().filter(|f| f.path == d.file).flat_map(|f| &f.blocks).any(|b| {
        b.kind == BlockKind::Scenario && b.open_line <= d.line && d.line <= b.close_line
    })
}

/// The files of `set` that hold a rule block, sorted.
fn files_with_blocks(set: &SkillSet) -> Vec<&str> {
    let mut paths: Vec<&str> = set
        .files
        .iter()
        .filter(|f| f.blocks.iter().any(|b| b.kind == BlockKind::Rule))
        .map(|f| f.path.as_str())
        .collect();
    paths.sort_unstable();
    paths
}

/// `Plan::source_hash`: the checks.yaml hash alone when no guidance file
/// has a rule block (so existing hook stamps stay valid); otherwise a hash
/// over the checks.yaml hash and each such file, the personal files after
/// a marker of their own.
fn source_hash(sidecar_hash: Option<&str>, set: &SkillSet, hashes: &BTreeMap<String, String>, user: &UserSet) -> String {
    let repo_files = files_with_blocks(set);
    let user_files = files_with_blocks(&user.set);
    if repo_files.is_empty() && user_files.is_empty() {
        return sidecar_hash.unwrap_or_default().to_owned();
    }
    let mut hasher = Sha256::new();
    match sidecar_hash {
        Some(hash) => hasher.update(hash.as_bytes()),
        None => hasher.update([b'0'; 64]),
    }
    let mut add = |path: &str, hashes: &BTreeMap<String, String>| {
        hasher.update(path.as_bytes());
        hasher.update([0u8]);
        hasher.update(hashes.get(path).map(String::as_bytes).unwrap_or_default());
    };
    for path in repo_files {
        add(path, hashes);
    }
    if !user_files.is_empty() {
        add("\0user", &BTreeMap::new());
        for path in user_files {
            add(path, &user.hashes);
        }
    }
    paths::hex(&hasher.finalize())
}

/// Gives every scenario a name of its own: a taken name gets `-2`, `-3`,
/// ... in (file, line) order.
fn unique_names(scenarios: &mut [Scenario]) {
    let mut taken: BTreeSet<String> = BTreeSet::new();
    for scenario in scenarios {
        if !taken.insert(scenario.name.clone()) {
            let mut n = 2usize;
            let name = loop {
                let candidate = format!("{}-{n}", scenario.name);
                if !taken.contains(&candidate) {
                    break candidate;
                }
                n += 1;
            };
            taken.insert(name.clone());
            scenario.name = name;
        }
    }
}

fn duplicate_id(id: &str, file: &str, line: u32, first: &RuleOrigin) -> skill_types::Diagnostic {
    skill_types::Diagnostic::new(Code::E002, file, Pos::new(line, 1), format!("rule `{id}` is already defined {}", whereabouts(first)))
        .with_hint("give one of the two its own `id:`")
        .with_rule(id)
}

/// `sidecar` is the parsed checks.yaml (rules in file order) when there is
/// one. The first definition of an id wins: checks.yaml, then blocks in
/// (file, line) order. The personal rules of `user` come last: a
/// repository rule with the same id wins and the personal rule it replaces
/// is reported in `replaced` (personal rules must not break a repository
/// that happens to use the same id, and must not be switched off silently
/// either). Scenario blocks of personal files are not loaded.
fn combine(sidecar: Option<Plan>, set: &SkillSet, hashes: &BTreeMap<String, String>, user: &UserSet) -> Combined {
    let sidecar_hash = sidecar.as_ref().map(|p| p.source_hash.clone());
    let version = sidecar.as_ref().map(|p| p.version).unwrap_or(SCHEMA_VERSION);
    let mut rules: Vec<Rule> = sidecar.map(|p| p.rules).unwrap_or_default();
    let mut origins: Origins = rules.iter().map(|r| (r.id.clone(), RuleOrigin::Sidecar)).collect();
    let mut problems = set.diagnostics.clone();
    for block in &set.rules {
        let RuleOrigin::Block { file, line } = &block.origin else { continue };
        if let Some(first) = origins.get(&block.rule.id) {
            problems.push(duplicate_id(&block.rule.id, file, *line, first));
            continue;
        }
        origins.insert(block.rule.id.clone(), block.origin.clone());
        rules.push(block.rule.clone());
    }
    let mut scenarios = set.scenarios.clone();
    unique_names(&mut scenarios);
    // Before the personal rules: a repository scenario must not depend on
    // a rule that only this machine has.
    problems.extend(ratchet_syntax::skill::unknown_scenario_rules(&scenarios, &|id| origins.contains_key(id)));
    problems.sort_unstable();

    let mut user_problems: Vec<skill_types::Diagnostic> =
        user.set.diagnostics.iter().filter(|d| !in_scenario_block(&user.set, d)).cloned().collect();
    let mut replaced = Vec::new();
    let mut locked_overrides = Vec::new();
    let mut seen_user: BTreeMap<String, RuleOrigin> = BTreeMap::new();
    for block in &user.set.rules {
        let RuleOrigin::Block { file, line } = &block.origin else { continue };
        let id = &block.rule.id;
        let user_origin = RuleOrigin::User { file: file.clone(), line: *line };
        if let Some(first) = seen_user.get(id) {
            user_problems.push(duplicate_id(id, file, *line, first));
            continue;
        }
        seen_user.insert(id.clone(), user_origin.clone());
        match origins.get(id) {
            Some(repo) if block.rule.locked => {
                let repo_where = whereabouts(repo);
                if let Some(slot) = rules.iter_mut().find(|r| r.id == *id) {
                    *slot = block.rule.clone();
                } else {
                    rules.push(block.rule.clone());
                }
                origins.insert(id.clone(), user_origin);
                locked_overrides.push((
                    id.clone(),
                    format!("the locked personal rule at {file}:{line} overrides the repository rule {repo_where}"),
                ));
            }
            Some(repo) => replaced.push((
                id.clone(),
                format!("the personal rule at {file}:{line} is replaced by the repository rule {}", whereabouts(repo)),
            )),
            None => {
                origins.insert(id.clone(), user_origin);
                rules.push(block.rule.clone());
            }
        }
    }
    user_problems.sort_unstable();
    let source_hash = source_hash(sidecar_hash.as_deref(), set, hashes, user);
    let replaces_personal = !replaced.is_empty() || !locked_overrides.is_empty();
    Combined {
        plan: Plan { version, rules, source_hash, replaces_personal },
        origins,
        scenarios,
        problems,
        user_problems,
        replaced,
        locked_overrides,
    }
}

/// The personal-file notes of `combined` as warnings: a rule that does not
/// compile is left out, a replaced or locked-override rule is named.
fn user_warnings(combined: &Combined) -> Vec<Diagnostic> {
    let skipped = combined
        .user_problems
        .iter()
        .map(|d| Diagnostic::warning(None, format!("{} (personal file: left out)", d.headline())));
    let replaced = combined.replaced.iter().map(|(id, message)| Diagnostic::warning(Some(id), message.clone()));
    let locked = combined
        .locked_overrides
        .iter()
        .map(|(id, message)| Diagnostic::warning(Some(id), message.clone()));
    skipped.chain(replaced).chain(locked).collect()
}

/// One problem as the hooks tell it: `file:line: message`.
fn skipped_line(d: &skill_types::Diagnostic) -> String {
    format!("{}:{}: {}", d.file, d.line, d.message)
}

/// The replaced personal rules of `combined`, one `<id>: <message>` line each.
fn replaced_lines(combined: &Combined) -> Vec<String> {
    combined.replaced.iter().map(|(id, message)| format!("{id}: {message}")).collect()
}

/// The locked personal rules of `combined` that overrode repository rules,
/// one `<id>: <message>` line each.
fn locked_override_lines(combined: &Combined) -> Vec<String> {
    combined.locked_overrides.iter().map(|(id, message)| format!("{id}: {message}")).collect()
}

/// Fills `from.line` of block rules that carry their own `from` (a `kind:`
/// block with `from:`); every other block rule already has its block line.
/// A personal rule's source is read with `read_user`, never under the
/// repository.
fn fill_block_quote_lines(
    plan: &mut Plan,
    origins: &Origins,
    read_source: &dyn Fn(&str) -> Option<String>,
    read_user: &dyn Fn(&str) -> Option<String>,
) {
    let mut cache: BTreeMap<(bool, String), Option<String>> = BTreeMap::new();
    for rule in &mut plan.rules {
        if rule.from.line.is_some() {
            continue;
        }
        let user = match origins.get(&rule.id) {
            Some(RuleOrigin::Block { .. }) => false,
            Some(RuleOrigin::User { .. }) => true,
            _ => continue,
        };
        let text = cache
            .entry((user, rule.from.source.clone()))
            .or_insert_with(|| if user { read_user(&rule.from.source) } else { read_source(&rule.from.source) });
        if let Some(at) = text.as_ref().and_then(|t| t.find(&rule.from.quote).map(|at| (t, at))).map(|(t, at)| t[..at].matches('\n').count() + 1) {
            rule.from.line = u32::try_from(at).ok();
        }
    }
}

/// The strict policy (CLI, CI): any problem in the repository's files is an
/// error. A problem in a personal file is a warning and leaves that rule out.
fn strict(
    checks_bytes: Option<&[u8]>,
    set: &SkillSet,
    hashes: &BTreeMap<String, String>,
    user: &UserSet,
    read_source: &dyn Fn(&str) -> Option<String>,
    read_user: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<Loaded>> {
    if checks_bytes.is_none() && rule_block_count(set) == 0 && rule_block_count(&user.set) == 0 {
        return Ok(None);
    }
    let (sidecar, warnings) = match checks_bytes {
        Some(bytes) => {
            let parsed = parse(bytes)?;
            let mut plan = parsed.plan;
            let mut warnings = parsed.warnings;
            warnings.extend(checks::verify_quotes(&mut plan, read_source));
            (Some(plan), warnings)
        }
        None => (None, Vec::new()),
    };
    let mut warnings = warnings;
    let mut combined = combine(sidecar, set, hashes, user);
    if !combined.problems.is_empty() {
        let list: Vec<String> = combined.problems.iter().map(|d| d.headline()).collect();
        bail!("{}", list.join("; "));
    }
    warnings.extend(user_warnings(&combined));
    fill_block_quote_lines(&mut combined.plan, &combined.origins, read_source, read_user);
    let replaced = replaced_lines(&combined);
    let locked_overrides = locked_override_lines(&combined);
    let skipped = combined.user_problems.iter().map(skipped_line).collect();
    Ok(Some(Loaded {
        plan: combined.plan,
        warnings,
        origins: combined.origins,
        scenarios: combined.scenarios,
        replaced,
        locked_overrides,
        skipped,
    }))
}

/// The lenient policy (hooks): a rule that does not validate is skipped
/// and reported; the rest work.
fn lenient(
    checks_bytes: Option<&[u8]>,
    set: &SkillSet,
    hashes: &BTreeMap<String, String>,
    user: &UserSet,
    read_source: &dyn Fn(&str) -> Option<String>,
    read_user: &dyn Fn(&str) -> Option<String>,
) -> CachedPlan {
    if checks_bytes.is_none() && rule_block_count(set) == 0 && rule_block_count(&user.set) == 0 {
        return CachedPlan::Missing;
    }
    let mut skipped: Vec<String> = Vec::new();
    let sidecar = match checks_bytes {
        None => None,
        Some(bytes) => match checks::parse_checks_lenient(bytes) {
            Ok((parsed, left_out)) => {
                skipped.extend(left_out.iter().map(|d| d.to_string()));
                Some(parsed.plan)
            }
            Err(errors) => {
                let list: Vec<String> = errors.iter().take(3).map(|d| d.to_string()).collect();
                return CachedPlan::Invalid { why: list.join("; ") };
            }
        },
    };
    let combined = combine(sidecar, set, hashes, user);
    let replaced = replaced_lines(&combined);
    let locked_overrides = locked_override_lines(&combined);
    let Combined { mut plan, origins, problems, user_problems, .. } = combined;
    // A scenario is not the hooks' business: only rule problems are told.
    skipped.extend(
        problems
            .iter()
            .filter(|d| !in_scenario_block(set, d))
            .chain(&user_problems)
            .map(skipped_line),
    );
    let is_user = |id: &str| origins.get(id).is_some_and(RuleOrigin::is_user);
    // Only rules that can speak need `from.line`; each source is read once.
    // A personal rule's source is never read under the repository.
    let speaking: BTreeSet<String> = plan
        .rules
        .iter()
        .filter(|r| r.level != Level::Shadow && r.from.line.is_none() && !is_user(&r.id))
        .map(|r| r.from.source.clone())
        .collect();
    let user_unlined: BTreeSet<String> = plan
        .rules
        .iter()
        .filter(|r| r.level != Level::Shadow && r.from.line.is_none() && is_user(&r.id))
        .map(|r| r.id.clone())
        .collect();
    if !speaking.is_empty() {
        let cache: RefCell<BTreeMap<String, Option<String>>> = RefCell::new(BTreeMap::new());
        let reader = |rel: &str| -> Option<String> {
            if !speaking.contains(rel) {
                return None;
            }
            cache.borrow_mut().entry(rel.to_owned()).or_insert_with(|| read_source(rel)).clone()
        };
        // Block rules keep the line of their block.
        let block_lines: BTreeMap<String, u32> =
            plan.rules.iter().filter_map(|r| r.from.line.map(|l| (r.id.clone(), l))).collect();
        let _ = checks::verify_quotes(&mut plan, &reader);
        for rule in &mut plan.rules {
            if let Some(line) = block_lines.get(&rule.id) {
                rule.from.line = Some(*line);
            } else if user_unlined.contains(&rule.id) {
                // A same-named repository source was read for it: drop that.
                rule.from.line = None;
            }
        }
    }
    if !user_unlined.is_empty() {
        fill_block_quote_lines(&mut plan, &origins, &|_| None, read_user);
    }
    CachedPlan::Ready { plan, skipped, replaced, locked_overrides }
}

// ---------------------------------------------------------------------------
// The working tree
// ---------------------------------------------------------------------------

/// What the working tree holds: the inputs with their stamps (taken BEFORE
/// each file is read), the checks file, the guidance files.
struct Gathered {
    inputs: RefCell<BTreeMap<String, InputStamp>>,
    /// The opt-in list and each file it names (`~/...` or absolute), plus
    /// any personal `from.source` read for a quote line, stamped before they
    /// are read. Kept apart from `inputs`, which are repo-relative.
    user_inputs: RefCell<BTreeMap<String, InputStamp>>,
    /// Where the opt-in list was looked for (`UserGuidance::list`).
    user_list: Option<PathBuf>,
    /// The home directory `~/` entries resolve against (`UserGuidance::home`).
    user_home: Option<PathBuf>,
    checks: Option<Vec<u8>>,
    set: SkillSet,
    /// Path -> SHA-256 of each guidance file read.
    hashes: BTreeMap<String, String>,
    user: UserSet,
}

fn gather(root: &Path) -> Result<Gathered> {
    gather_with(root, &machine_user_guidance())
}

/// The opt-in list of this machine. Unit tests never read the developer's
/// own list: they pass theirs to `gather_with`.
fn machine_user_guidance() -> UserGuidance {
    if cfg!(test) {
        UserGuidance::default()
    } else {
        user_guidance::load()
    }
}

/// `gather` with the opt-in user-wide guidance files `user`. They are
/// compiled as a set of their own, never mixed with what discovery found.
fn gather_with(root: &Path, user: &UserGuidance) -> Result<Gathered> {
    // 1-pass race-safe stamping: checks.yaml is stamped before read_checks,
    // each watched directory is stamped before read_dir, and each discovered
    // file is stamped before load_skill_set reads its contents.
    let checks_stamp = stamp(root, paths::CHECKS_FILE);
    let (found, mut inputs, threads) = skills::discover_with_stamps(root)?;
    inputs.insert(paths::CHECKS_FILE.to_owned(), checks_stamp);
    // The opt-in list and every file it names, existing or not.
    // The list itself was stamped before it was read (`load_from`).
    let user_inputs: BTreeMap<String, InputStamp> = user
        .inputs()
        .map(|source| {
            let stamp = match (&user.config_stamp, user.config.as_deref()) {
                (Some(stamp), Some(config)) if config == source => stamp.clone(),
                _ => user_guidance::stamp_with(source, user.home.as_deref()),
            };
            (source.to_owned(), stamp)
        })
        .collect();
    let checks = read_checks(root)?;
    let (set, hashes) = compile_files(root, &found.files, threads);
    let user_hashes: RefCell<BTreeMap<String, String>> = RefCell::new(BTreeMap::new());
    let user_set = skills::load_skill_set(&user.files, &|source| {
        let text = user_guidance::read_with(source, user.home.as_deref())?;
        user_hashes.borrow_mut().insert(source.to_owned(), sha_hex(text.as_bytes()));
        Some(text)
    });
    Ok(Gathered {
        inputs: RefCell::new(inputs),
        user_inputs: RefCell::new(user_inputs),
        user_list: user.list.clone(),
        user_home: user.home.clone(),
        checks,
        set,
        hashes,
        user: UserSet { set: user_set, hashes: user_hashes.into_inner() },
    })
}

/// Below this many guidance files one thread compiles them.
const PARALLEL_FILES: usize = 128;
/// The most threads that compile guidance files, or `stat` inputs, at a time.
const MAX_THREADS: usize = 4;

/// How many parts to share work out in: one for each processor, up to
/// `MAX_THREADS`.
fn thread_count() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from).min(MAX_THREADS)
}

/// Reads, hashes and compiles the guidance files `files` of the working
/// tree. A long list is shared out between threads in runs of consecutive
/// files that are put together in order, so the result is that of one
/// thread. A hook compiles the plan inside its deadline. `threads` is 1 on a
/// file system that answers at once (`skills::discover_with_stamps`): the
/// work is then for the processors to do, and there are only so many.
fn compile_files(root: &Path, files: &[String], threads: usize) -> (SkillSet, BTreeMap<String, String>) {
    let part = |files: &[String]| {
        let hashes: RefCell<BTreeMap<String, String>> = RefCell::new(BTreeMap::new());
        let set = skills::load_skill_set(files, &|rel| {
            let text = skills::read_guidance(root, rel)?;
            hashes.borrow_mut().insert(rel.to_owned(), sha_hex(text.as_bytes()));
            Some(text)
        });
        (set, hashes.into_inner())
    };
    let threads = if threads == 1 && files.len() >= PARALLEL_FILES { thread_count() } else { threads };
    let mut parts = files.chunks(files.len().div_ceil(threads).max(1));
    let first = parts.next().unwrap_or_default();
    std::thread::scope(|scope| {
        let others: Vec<_> = parts
            .map(|files| (files, std::thread::Builder::new().spawn_scoped(scope, move || part(files)).ok()))
            .collect();
        let (mut set, mut hashes) = part(first);
        for (files, thread) in others {
            // A thread that could not be started leaves its files to this one.
            let (more, more_hashes) = thread.and_then(|t| t.join().ok()).unwrap_or_else(|| part(files));
            set.files.extend(more.files);
            set.rules.extend(more.rules);
            set.scenarios.extend(more.scenarios);
            set.diagnostics.extend(more.diagnostics);
            hashes.extend(more_hashes);
        }
        (set, hashes)
    })
}

/// Strips `Rule::tests` fixtures (`Fixtures::None`) from a cached plan so
/// `plan.cache.json` stays lean on the hook hot path. Non-cache loaders
/// (`load_plan`, `load_plan_at`, `load_sidecar`) retain full fixtures.
fn strip_fixtures(plan: &mut Plan) {
    for rule in &mut plan.rules {
        rule.tests = Fixtures::None;
    }
}

impl Gathered {
    /// Reads a `from.source`, recording its stamp first.
    fn read_source(&self, root: &Path, rel: &str) -> Option<String> {
        if inside_repo(rel) {
            self.inputs.borrow_mut().entry(rel.to_owned()).or_insert_with(|| stamp(root, rel));
        }
        read_source(root, rel)
    }

    /// Reads a personal rule's external `from.source`, recording its stamp in
    /// `user_inputs` first so edits to the quoted file invalidate the cache.
    fn read_user_source(&self, source: &str) -> Option<String> {
        let home = self.user_home.as_deref();
        if user_guidance::resolve_with(source, home).is_some() {
            self.user_inputs
                .borrow_mut()
                .entry(source.to_owned())
                .or_insert_with(|| user_guidance::stamp_with(source, home));
        }
        user_guidance::read_with(source, home)
    }

    fn into_cache(self, mut result: CachedPlan) -> PlanCache {
        let hook_stamp = match &mut result {
            CachedPlan::Ready { plan, .. } => {
                strip_fixtures(plan);
                crate::settings::hook_stamp(plan)
            }
            CachedPlan::Missing | CachedPlan::Invalid { .. } => String::new(),
        };
        let repo = self.inputs.into_inner().into_iter().map(|(path, stamp)| CacheInput { path, user: false, stamp });
        let user = self.user_inputs.into_inner().into_iter().map(|(path, stamp)| CacheInput { path, user: true, stamp });
        let inputs = repo.chain(user).collect();
        PlanCache {
            v: PLAN_CACHE_VERSION,
            binary: binary_id().to_owned(),
            user_list: self.user_list,
            user_home: self.user_home,
            hook_stamp,
            inputs,
            result,
            hooks_checked: BTreeSet::new(),
        }
    }
}

/// Which rule layers [`load_with`] includes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanScope {
    /// Only the repository's own rules (`checks.yaml` + repo guidance blocks).
    RepoOnly,
    /// Repository rules merged with opt-in user-wide guidance (`user-guidance`).
    Effective,
}

/// Unified strict loader covering both [`PlanScope::RepoOnly`] and
/// [`PlanScope::Effective`]. In `Effective` scope, refreshes an existing
/// `plan.cache.json` only when the on-disk cache is missing or stale.
pub fn load_with(root: &Path, scope: PlanScope) -> Result<Option<Loaded>> {
    let gathered = match scope {
        PlanScope::RepoOnly => gather_with(root, &UserGuidance::default())?,
        PlanScope::Effective => gather(root)?,
    };
    let loaded = strict(
        gathered.checks.as_deref(),
        &gathered.set,
        &gathered.hashes,
        &gathered.user,
        &|rel| gathered.read_source(root, rel),
        &|src| gathered.read_user_source(src),
    )?;
    if scope == PlanScope::Effective {
        let state_dir = paths::state_dir(root);
        if state_dir.is_dir() {
            let result = match &loaded {
                Some(l) => CachedPlan::Ready {
                    plan: l.plan.clone(),
                    // The personal rules left out: a hook served from this
                    // cache still has to say so.
                    skipped: l.skipped.clone(),
                    replaced: l.replaced.clone(),
                    locked_overrides: l.locked_overrides.clone(),
                },
                None => CachedPlan::Missing,
            };
            let mut next = gathered.into_cache(result);
            // Skip redundant rewrite when the cache on disk is already fresh and identical.
            let existing =
                read_cache_with(root, &state_dir, next.user_list.as_deref(), next.user_home.as_deref());
            // What the hooks have checked is theirs: a fresh cache keeps it.
            if let Some(existing) = &existing {
                next.hooks_checked.clone_from(&existing.hooks_checked);
            }
            let already_fresh = existing.is_some_and(|existing| existing == next);
            if !already_fresh {
                // Best effort: a cache that cannot be written is rebuilt by a hook.
                let _ = write_cache(&state_dir, &next);
            }
        }
    }
    Ok(loaded)
}

/// The strict loader of the CLI: `<root>/.ratchet/checks.yaml` (when it
/// exists) plus the rule blocks and scenarios of the guidance files, with
/// quote lines filled (reading sources under `root`). `Ok(None)` when
/// there is no checks file AND no rule block. An invalid checks file, a
/// block that does not compile (E001), a duplicate id (E002) or a scenario
/// that targets an unknown rule is one `anyhow` error listing the problems
/// as `file:line:col: error[E001]: message`. Overrides are NOT applied.
///
/// On success the plan cache is refreshed when this repository already has
/// a state directory and the on-disk cache is missing or stale.
pub fn load_plan(root: &Path) -> Result<Option<Loaded>> {
    load_with(root, PlanScope::Effective)
}

/// Loads ONLY the repository's own rules (`checks.yaml` + repo guidance
/// blocks), ignoring `~/.config/ratchet/user-guidance`. Used by `init`,
/// `setup`, `propose`, `audit`, and `add` so a `locked: true` personal rule
/// cannot hide a colliding repository rule and trigger duplicate `E002` writes.
pub fn load_repo_plan(root: &Path) -> Result<Option<Loaded>> {
    load_with(root, PlanScope::RepoOnly)
}

/// The rules of `.ratchet/checks.yaml` alone, strict, without the rule
/// blocks: for `ratchet lint`, which reports block problems itself and so
/// cannot use `load_plan` (it fails on them). `Ok(None)` without the file.
pub fn load_sidecar(root: &Path) -> Result<Option<Loaded>> {
    let Some(bytes) = read_checks(root)? else { return Ok(None) };
    plan_from_bytes(&bytes, &|rel| read_source(root, rel)).map(Some)
}

/// What a hook finds in the working tree.
#[derive(Debug, Clone)]
pub enum SessionPlan {
    /// No checks file and no rule block: nothing to do.
    Missing,
    /// The checks file cannot be used at all (not YAML, no `ratchet: 1`,
    /// ...). A state of the user's configuration, not an internal error: it
    /// never counts toward the circuit breaker.
    Invalid(String),
    /// The usable rules, plus one `<id or file:line>: problem` line per
    /// rule that did not validate and was left out, one line per personal
    /// rule that a repository rule replaced (`Loaded::replaced`), and one
    /// line per locked personal rule that overrode a repository rule
    /// (`Loaded::locked_overrides`).
    Ready { plan: Plan, skipped: Vec<String>, replaced: Vec<String>, locked_overrides: Vec<String> },
}

/// Result of [`load_effective_session`]: the effective [`SessionPlan`] with
/// per-machine overrides applied, plus the precomputed `hook_stamp` (when
/// available from cache) and whether any waivers are currently recorded.
#[derive(Debug)]
pub struct LoadedSessionPlan {
    pub session_plan: SessionPlan,
    /// Precomputed structural hook stamp of the un-overridden cached plan
    /// (`None` for `Missing`/`Invalid`).
    pub hook_stamp: Option<String>,
    /// True when `overrides.json` contains active/pending waivers or recent
    /// waiver calls (so hooks can skip waiver checking when false).
    pub has_waivers: bool,
    /// `PlanCache::hooks_checked` of the cache this plan came from.
    pub hooks_checked: BTreeSet<String>,
    /// True under the model-test sandbox switch (`force_level`): its hooks
    /// are written by `sync_for_sandbox` and must stay as they are.
    pub sandboxed: bool,
    /// A plan compiled by this call, written to the state directory when
    /// this is dropped.
    pub unwritten: Option<UnwrittenCache>,
}

/// A rebuilt plan cache on its way to the state directory. It is written
/// when it is dropped, whichever way the call ends, so that the harness
/// whose hooks were compared in the same call (`checked`) goes into the one
/// write and not into a second pass over every input.
#[derive(Debug)]
pub struct UnwrittenCache {
    state_dir: PathBuf,
    cache: PlanCache,
    /// Let go of once the cache is written (a field is dropped after its
    /// owner), so those who wait for it find the plan.
    lock: Option<BuildLock>,
}

impl UnwrittenCache {
    /// Records `harness` in `PlanCache::hooks_checked`.
    pub fn checked(&mut self, harness: &str) {
        self.cache.hooks_checked.insert(harness.to_owned());
    }
}

impl Drop for UnwrittenCache {
    fn drop(&mut self) {
        // Best effort: a cache that cannot be written is rebuilt.
        let written = write_cache(&self.state_dir, &self.cache).is_ok();
        if let Some(lock) = &mut self.lock {
            lock.plan_is_there = written;
        }
    }
}

/// File name of the lock inside the state directory that the one call which
/// compiles a changed plan holds, while others wait for that plan.
const BUILD_LOCK_FILE: &str = "plan.lock";
/// What the lock is renamed to by a call that could not write its plan, as on
/// a full disk. It has that call's process id in it, for those who wait for
/// the plan, and is removed when a plan is written again.
const NO_PLAN_FILE: &str = "plan.failed";
/// How long a call waits for another one's plan before it compiles its own,
/// and the age at which the lock counts as left behind.
#[derive(Debug, Clone, Copy)]
struct Patience {
    wait: Duration,
    stale: Duration,
}

/// Where it cannot be told whether the holder still works on the plan: the
/// wait and a compile then have to fit into the 100 ms of a `PreToolUse`.
const PATIENCE: Patience = Patience { wait: Duration::from_millis(60), stale: Duration::from_millis(100) };
/// While the holder is seen to run. On a busy machine one compile can take
/// longer than the deadline, and a second one beside it makes both slower.
/// The watchdog waits for the same plan, for up to 500 ms in all.
const PATIENCE_RUNNING: Patience = Patience { wait: Duration::from_millis(350), stale: Duration::from_millis(400) };

/// Holds `BUILD_LOCK_FILE`, which has the process id in it.
#[derive(Debug)]
struct BuildLock {
    path: PathBuf,
    /// Whether those who wait find a plan when this is let go of.
    plan_is_there: bool,
}

impl BuildLock {
    /// Writes the process id into the lock just made at `path`. On a full disk
    /// that fails, and a lock nobody has signed would hold up the calls after
    /// this one for a plan that cannot be written either: it is removed.
    fn sign(mut file: std::fs::File, path: PathBuf) -> Option<BuildLock> {
        let signed = write!(file, "{}", std::process::id()).is_ok();
        // Closed first: Windows keeps the name while the file is open.
        drop(file);
        if !signed {
            let _ = std::fs::remove_file(&path);
        }
        signed.then_some(BuildLock { path, plan_is_there: false })
    }

    fn is_own(path: &Path) -> bool {
        std::fs::read_to_string(path).is_ok_and(|pid| pid == std::process::id().to_string())
    }

    /// Whether the process that holds the lock at `path` runs: it was not
    /// ended, and is not stopped. `None` when that cannot be told: only
    /// Linux says so in a file, and a new lock has no id in it for a moment.
    fn holder_runs(path: &Path) -> Option<bool> {
        let pid: u32 = std::fs::read_to_string(path).ok()?.parse().ok()?;
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            // `<pid> (<name>) <state> ...`, where the name can hold anything.
            Ok(stat) => Some(!matches!(stat.rsplit_once(") ")?.1.chars().next()?, 'T' | 't' | 'Z' | 'X')),
            Err(_) => Path::new("/proc/self/stat").exists().then_some(false),
        }
    }

    /// Whether the call with the process id `pid` let go of its lock and said
    /// that it wrote no plan. One that was killed, or ended at its deadline,
    /// says nothing: the next one can do better.
    fn wrote_no_plan(state_dir: &Path, pid: &str) -> bool {
        !pid.is_empty() && std::fs::read_to_string(state_dir.join(NO_PLAN_FILE)).is_ok_and(|by| by == pid)
    }

    /// Whether the lock at `path`, written at `modified`, still says that a
    /// plan is on its way, and how long to wait for it.
    fn holds(path: &Path, modified: SystemTime, unknown: Patience) -> Option<Duration> {
        let patience = match Self::holder_runs(path) {
            Some(true) => PATIENCE_RUNNING,
            Some(false) => return None,
            None => unknown,
        };
        // A time in the future, after the clock was set back, never gets old.
        let age = SystemTime::now().duration_since(modified).ok()?;
        (age < patience.stale).then_some(patience.wait)
    }
}

impl Drop for BuildLock {
    fn drop(&mut self) {
        // A lock held for too long may have gone to another call.
        if !Self::is_own(&self.path) {
            return;
        }
        // A new name takes no room on a full disk.
        let said = !self.plan_is_there && std::fs::rename(&self.path, self.path.with_file_name(NO_PLAN_FILE)).is_ok();
        if !said {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The plan another call compiled while this one waited, or the lock with
/// which this one compiles it. `Err(None)`: compile it without one, because
/// the lock cannot be had, was not given up in time, or is held by this
/// process (whose watchdog asks for the plan too).
///
/// The lock only saves work. A plan is read through `read_cache`, which
/// compares every input, and two calls that both compile write the same.
fn plan_or_lock(root: &Path, state_dir: &Path, unknown: Patience) -> std::result::Result<PlanCache, Option<BuildLock>> {
    let path = state_dir.join(BUILD_LOCK_FILE);
    let started = Instant::now();
    let mut waited = false;
    // The process id of the call whose plan this one waits for.
    let mut holder = String::new();
    loop {
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => {
                let mut lock = BuildLock::sign(file, path);
                let cache = waited.then(|| read_cache(root, state_dir)).flatten();
                if let Some(lock) = &mut lock {
                    lock.plan_is_there = cache.is_some();
                }
                return cache.ok_or(lock);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists && !BuildLock::is_own(&path) => {}
            Err(_) => return Err(None),
        }
        waited = true;
        while let Ok(modified) = std::fs::metadata(&path).and_then(|meta| meta.modified()) {
            match BuildLock::holds(&path, modified, unknown) {
                Some(wait) if started.elapsed() >= wait => return Err(None),
                Some(_) => {}
                None => match std::fs::remove_file(&path) {
                    Err(e) if e.kind() != ErrorKind::NotFound => return Err(None),
                    _ => break,
                },
            }
            let pid = std::fs::read_to_string(&path).unwrap_or_default();
            if !pid.is_empty() && pid != holder {
                if BuildLock::wrote_no_plan(state_dir, &holder) {
                    break;
                }
                holder = pid;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        if let Some(cache) = read_cache(root, state_dir) {
            return Ok(cache);
        }
        // Where one call cannot write its plan the next one cannot either:
        // waiting in line for each of them only adds up.
        if BuildLock::wrote_no_plan(state_dir, &holder) {
            return Err(None);
        }
        if started.elapsed() >= PATIENCE_RUNNING.wait.max(unknown.wait) {
            return Err(None);
        }
    }
}

/// Loads the effective session plan, reusing a `preloaded` warm [`PlanCache`]
/// when available and invoking `on_miss` just before compiling on a cache miss
/// (e.g. so hooks can defer arming the watchdog thread until needed).
pub fn load_effective_session(
    root: &Path,
    state_dir: &Path,
    preloaded: Option<PlanCache>,
    on_miss: impl FnOnce(),
) -> Result<LoadedSessionPlan> {
    let mut unwritten = None;
    let cached = match preloaded.or_else(|| read_cache(root, state_dir)) {
        Some(cache) => cache,
        None => {
            on_miss();
            // A hook that has nothing to say creates no state: the cache
            // is written only into a state directory that exists (`ratchet
            // sync` makes it, see `warm_cache`).
            let kept = state_dir.is_dir();
            let other = if kept { plan_or_lock(root, state_dir, PATIENCE) } else { Err(None) };
            match other {
                Ok(cache) => cache,
                Err(lock) => {
                    let cache = build_cache(root)?;
                    if kept {
                        unwritten = Some(UnwrittenCache { state_dir: state_dir.to_owned(), cache: cache.clone(), lock });
                    }
                    cache
                }
            }
        }
    };
    let cached_stamp = cached.cached_hook_stamp().map(str::to_owned);
    let hooks_checked = cached.hooks_checked;
    let (plan, skipped, replaced, locked_overrides) = match cached.result {
        CachedPlan::Missing => {
            return Ok(LoadedSessionPlan {
                session_plan: SessionPlan::Missing,
                hook_stamp: None,
                has_waivers: false,
                hooks_checked: BTreeSet::new(),
                sandboxed: false,
                unwritten,
            });
        }
        CachedPlan::Invalid { why } => {
            return Ok(LoadedSessionPlan {
                session_plan: SessionPlan::Invalid(why),
                hook_stamp: None,
                has_waivers: false,
                hooks_checked: BTreeSet::new(),
                sandboxed: false,
                unwritten,
            });
        }
        CachedPlan::Ready { plan, skipped, replaced, locked_overrides } => {
            (plan, skipped, replaced, locked_overrides)
        }
    };
    let overrides = state::load_overrides(state_dir);
    let has_waivers = !overrides.waivers.is_empty() || !overrides.recent_waiver_calls.is_empty();
    let has_overrides = !overrides.wrong.is_empty() || overrides.force_level.is_some();
    let mut plan = plan.with_overrides(&overrides.wrong);
    // The model-test sandbox switch (docs/SKILL-FORMAT.md section 8.3):
    // it is how `ratchet test --models` observes without blocking.
    if let Some(level) = overrides.force_level {
        plan = plan.with_forced_level(level);
    }
    // When no per-machine level overrides apply (the common hot path), reuse
    // the cached structural hook stamp instead of recomputing SHA-256.
    let hook_stamp = if has_overrides {
        Some(crate::settings::hook_stamp(&plan))
    } else {
        cached_stamp.or_else(|| Some(crate::settings::hook_stamp(&plan)))
    };
    Ok(LoadedSessionPlan {
        session_plan: SessionPlan::Ready { plan, skipped, replaced, locked_overrides },
        hook_stamp,
        has_waivers,
        hooks_checked,
        sandboxed: overrides.force_level.is_some(),
        unwritten,
    })
}

/// The lenient loader of the hooks. HOT PATH: PreToolUse p50 <= 5 ms.
///
/// Served from the plan cache (`read_cache`: one small JSON file and one
/// `stat` per recorded input). Only when an input changed, or there is no
/// cache, is anything parsed (`build_cache`), and the result is written
/// back for the next call when the state directory exists; a cache that
/// cannot be written is not an error.
///
/// A check or block that does not validate is skipped and the rest keep
/// working; a later definition of an id is skipped (checks.yaml before
/// blocks, then (file, line) order). `ratchet wrong` overrides and
/// `force_level` from `state_dir` are applied after the cache: they are
/// per machine and change without any input changing. `Err` only when the
/// checks file exists and cannot be read.
pub fn load_session_plan(root: &Path, state_dir: &Path) -> Result<SessionPlan> {
    Ok(load_effective_session(root, state_dir, None, || {})?.session_plan)
}

/// Parses rules from bytes read elsewhere (the base commit in CI), filling
/// quote lines through `read_source`. checks.yaml only.
pub fn plan_from_bytes(bytes: &[u8], read_source: &dyn Fn(&str) -> Option<String>) -> Result<Loaded> {
    let parsed = parse(bytes)?;
    let mut plan = parsed.plan;
    let mut warnings = parsed.warnings;
    warnings.extend(checks::verify_quotes(&mut plan, read_source));
    let origins = sidecar_origins(&plan);
    Ok(Loaded {
        plan,
        warnings,
        origins,
        scenarios: Vec::new(),
        replaced: Vec::new(),
        locked_overrides: Vec::new(),
        skipped: Vec::new(),
    })
}

/// The plan as of commit `rev`, for `ratchet check --ci`: `checks.yaml` at
/// that commit plus the rule blocks of the guidance files at that commit
/// (`skills::guidance_at`, read with `git cat-file`). `tree` is
/// `git::list_tree` of `rev`, all of it: a file it lists that cannot be
/// read is an error, never a commit without rules. `Ok(None)` when the
/// commit has neither. Strict like `load_plan`. `read_source` fills quote
/// lines of checks.yaml rules.
///
/// The no-weaken check compares `load_plan_at(base)` with
/// `load_plan_at(head)` through `ratchet_syntax::weaken::weakenings`, so a
/// block rule that is removed, lowered or narrowed at the head is reported
/// exactly like a checks.yaml rule: nothing else in the CI command needs to
/// know where a rule lives.
pub fn load_plan_at(
    root: &Path,
    rev: &str,
    tree: &[git::TreeFile],
    read_source: &dyn Fn(&str) -> Option<String>,
    deadline: Instant,
) -> Result<Option<Loaded>> {
    let guidance = skills::guidance_at(root, rev, tree, deadline)?;
    let checks_bytes = git::show_listed(root, tree, paths::CHECKS_FILE, deadline)?;
    let files: Vec<String> = guidance.keys().cloned().collect();
    let blobs = RefCell::new(guidance);
    let hashes: RefCell<BTreeMap<String, String>> = RefCell::new(BTreeMap::new());
    let set = skills::load_skill_set(&files, &|rel| {
        let bytes = blobs.borrow_mut().remove(rel)?;
        hashes.borrow_mut().insert(rel.to_owned(), sha_hex(&bytes));
        String::from_utf8(bytes).ok()
    });
    // CI: the repository's files at that commit, never a machine's own.
    strict(checks_bytes.as_deref(), &set, &hashes.into_inner(), &UserSet::default(), read_source, &|_| None)
}

/// Sets the level of rule `id` in the file that defines it and returns
/// that file's path (for the message of `promote` / `demote`):
/// repo-relative, or `~/...` / absolute for a personal rule. A checks.yaml
/// rule is edited with `checks::set_level`; a block rule with
/// `ratchet_syntax::skill::set_block_level` at its `RuleOrigin::Block` or
/// `RuleOrigin::User` line. `reason` is recorded next to the level
/// (`reason:`), which is what lets the no-weaken check pass. The file is
/// replaced atomically; nothing else in it changes.
pub fn set_rule_level(root: &Path, id: &str, level: Level, reason: Option<&str>) -> Result<String> {
    // Where the rule lives. A plan that does not load (some other rule is
    // broken) still lets a checks.yaml rule be edited, as before.
    let origin = match load_plan(root) {
        Ok(Some(loaded)) => loaded.origins.get(id).cloned(),
        Ok(None) => None,
        Err(e) if !paths::checks_path(root).exists() => return Err(e),
        Err(_) => None,
    };
    let block = match &origin {
        Some(RuleOrigin::Block { file, line }) => Some((root.join(file), file.clone(), *line)),
        // A personal rule is edited in its personal file, never under `root`.
        // A personal file is often a symlink into a dotfiles repository:
        // the file it points at is edited, the link stays.
        Some(RuleOrigin::User { file, line }) => {
            let path = user_guidance::resolve(file).ok_or_else(|| anyhow!("cannot find {file}"))?;
            let path = std::fs::canonicalize(&path).with_context(|| format!("cannot read {}", path.display()))?;
            Some((path, file.clone(), *line))
        }
        Some(RuleOrigin::Sidecar) | None => None,
    };
    match block {
        Some((path, file, line)) => {
            let text = std::fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
            let updated =
                ratchet_syntax::skill::set_block_level(&text, line, level, reason).map_err(|d| anyhow!("{d} ({file}:{line})"))?;
            if updated != text {
                state::write_atomic(&path, updated.as_bytes()).with_context(|| format!("cannot write {}", path.display()))?;
            }
            Ok(file)
        }
        None => {
            paths::refuse_link_out(root, paths::CHECKS_FILE)?;
            let path = paths::checks_path(root);
            if origin.is_none() && !path.exists() {
                bail!("no check named `{id}`");
            }
            let text = std::fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
            let updated = checks::set_level(&text, id, level, reason).map_err(|d| anyhow!("{d}"))?;
            state::write_through_link(&path, updated.as_bytes()).with_context(|| format!("cannot write {}", path.display()))?;
            Ok(paths::CHECKS_FILE.to_owned())
        }
    }
}

// ---------------------------------------------------------------------------
// The plan cache (docs/SKILL-FORMAT.md section 6)
// ---------------------------------------------------------------------------

/// File name of the compiled plan inside the state directory.
pub const PLAN_CACHE_FILE: &str = "plan.cache.json";
/// Bumped whenever `PlanCache` or the meaning of a field changes; a cache
/// with another number is ignored and rebuilt.
///
/// v4: externally-tagged `InputStamp` / `CachedPlan` (no `#[serde(tag)]` or
/// `#[serde(flatten)]` ContentDeserializer bloat), dropped unused `origins`
/// and `Fixtures` from the cache wire format, added cached `hook_stamp`.
///
/// v5: `.ratchet/ignore` is an input. A v4 cache does not watch for it, so
/// it would go on serving the rules of a directory listed there.
///
/// v6: `InputStamp::Listing` for the directories of the nested search. A v5
/// cache does not watch them, so it would miss a guidance file added in one.
///
/// v7: an input is an array (`cached_input_wire`), not an object.
pub const PLAN_CACHE_VERSION: u32 = 7;

/// `CacheInput` as `[path, kind, a, b]`. There are two inputs for each
/// skill, and reading them is most of what it takes to read the cache.
mod cached_input_wire {
    use super::{CacheInput, InputStamp};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Added to the kind of a personal input.
    const USER: u8 = 8;

    impl Serialize for CacheInput {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let (kind, a, b) = match self.stamp {
                InputStamp::Absent => (0, 0, 0),
                InputStamp::File { mtime_ns, size } => (1, mtime_ns, size),
                InputStamp::Dir { mtime_ns } => (2, mtime_ns, 0),
                InputStamp::Listing { mtime_ns, digest } => (3, mtime_ns, digest),
            };
            (&self.path, kind + if self.user { USER } else { 0 }, a, b).serialize(s)
        }
    }

    impl<'de> Deserialize<'de> for CacheInput {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<CacheInput, D::Error> {
            let (path, kind, a, b) = <(String, u8, u64, u64)>::deserialize(d)?;
            let stamp = match kind % USER {
                0 => InputStamp::Absent,
                1 => InputStamp::File { mtime_ns: a, size: b },
                2 => InputStamp::Dir { mtime_ns: a },
                3 => InputStamp::Listing { mtime_ns: a, digest: b },
                _ => return Err(serde::de::Error::custom("unknown kind of input")),
            };
            Ok(CacheInput { path, user: kind >= USER, stamp })
        }
    }
}

/// Slim serde representation of `Plan` inside `PlanCache` that omits
/// `Rule::tests` (`Fixtures` is always `Fixtures::None` in the hook cache)
/// so `Fixtures` never enters `plan.cache.json` or its serde monomorphizations.
mod cached_plan_wire {
    use super::*;
    use serde::{Deserializer, Serializer};

    #[derive(Serialize)]
    struct RuleRef<'a> {
        id: &'a str,
        kind: Kind,
        level: Level,
        from: &'a Provenance,
        scope: &'a Scope,
        message: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        fix: Option<&'a str>,
        spec: &'a RuleSpec,
        #[serde(skip_serializing_if = "Option::is_none")]
        demote_reason: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        max_level: Option<Level>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        fail_closed: bool,
        on_opaque: OpaquePolicy,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        locked: bool,
    }

    #[derive(Serialize)]
    struct PlanRef<'a> {
        version: u32,
        rules: Vec<RuleRef<'a>>,
        source_hash: &'a str,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        replaces_personal: bool,
    }

    #[derive(Deserialize)]
    struct RuleOwned {
        id: String,
        kind: Kind,
        level: Level,
        from: Provenance,
        #[serde(default)]
        scope: Scope,
        message: String,
        #[serde(default)]
        fix: Option<String>,
        spec: RuleSpec,
        #[serde(default)]
        demote_reason: Option<String>,
        #[serde(default)]
        max_level: Option<Level>,
        #[serde(default)]
        fail_closed: bool,
        #[serde(default)]
        on_opaque: OpaquePolicy,
        #[serde(default)]
        locked: bool,
    }

    #[derive(Deserialize)]
    struct PlanOwned {
        version: u32,
        rules: Vec<RuleOwned>,
        source_hash: String,
        #[serde(default)]
        replaces_personal: bool,
    }

    pub fn serialize<S: Serializer>(plan: &Plan, s: S) -> std::result::Result<S::Ok, S::Error> {
        let Plan { version, rules, source_hash, replaces_personal } = plan;
        let rules = rules
            .iter()
            .map(|r| {
                let Rule {
                    id,
                    kind,
                    level,
                    from,
                    scope,
                    message,
                    fix,
                    spec,
                    tests: _,
                    demote_reason,
                    max_level,
                    fail_closed,
                    on_opaque,
                    locked,
                } = r;
                RuleRef {
                    id,
                    kind: *kind,
                    level: *level,
                    from,
                    scope,
                    message,
                    fix: fix.as_deref(),
                    spec,
                    demote_reason: demote_reason.as_deref(),
                    max_level: *max_level,
                    fail_closed: *fail_closed,
                    on_opaque: *on_opaque,
                    locked: *locked,
                }
            })
            .collect();
        PlanRef {
            version: *version,
            rules,
            source_hash,
            replaces_personal: *replaces_personal,
        }
        .serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Plan, D::Error> {
        let owned = PlanOwned::deserialize(d)?;
        let rules = owned
            .rules
            .into_iter()
            .map(|r| Rule {
                id: r.id,
                kind: r.kind,
                level: r.level,
                from: r.from,
                scope: r.scope,
                message: r.message,
                fix: r.fix,
                spec: r.spec,
                tests: Fixtures::None,
                demote_reason: r.demote_reason,
                max_level: r.max_level,
                fail_closed: r.fail_closed,
                on_opaque: r.on_opaque,
                locked: r.locked,
            })
            .collect();
        Ok(Plan {
            version: owned.version,
            rules,
            source_hash: owned.source_hash,
            replaces_personal: owned.replaces_personal,
        })
    }
}

/// What a cached input looked like when the cache was built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputStamp {
    /// A regular file: checks.yaml, a guidance file, a `from.source`.
    /// `mtime_ns` is nanoseconds since the Unix epoch.
    File { mtime_ns: u64, size: u64 },
    /// A directory that discovery listed (a `SKILL.md` appearing or
    /// disappearing changes its mtime).
    Dir { mtime_ns: u64 },
    /// The path did not exist. Its appearing invalidates the cache.
    Absent,
    /// A directory the search for nested guidance files read, and a digest
    /// of the entries in it that the search acts on (its directories and
    /// guidance files). When the mtime has moved, the directory is read
    /// again: the same digest keeps the cache, with the new mtime.
    Listing { mtime_ns: u64, digest: u64 },
}

/// One input of the compiled plan. On disk: `cached_input_wire`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheInput {
    /// Repo-relative path; for `user`, the personal path (`~/...` or
    /// absolute).
    pub path: String,
    /// The opt-in list or a file it names. Carried as a field, not read
    /// from the path: a repository may hold a directory named `~`.
    pub user: bool,
    pub stamp: InputStamp,
}

/// What the hooks need, compiled once. Overrides are not part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CachedPlan {
    /// No checks file and no rule block.
    Missing,
    /// checks.yaml cannot be used at all.
    Invalid { why: String },
    /// The usable rules (quote lines already filled, fixtures omitted) and one
    /// line per skipped rule or block. `replaced`: `Loaded::replaced`.
    /// `locked_overrides`: `Loaded::locked_overrides`.
    Ready {
        #[serde(with = "cached_plan_wire")]
        plan: Plan,
        skipped: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        replaced: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        locked_overrides: Vec<String>,
    },
}

/// `<state_dir>/plan.cache.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanCache {
    /// `PLAN_CACHE_VERSION`.
    pub v: u32,
    /// Identifies the binary that wrote it (`binary_id`); another binary
    /// rebuilds.
    pub binary: String,
    /// Where the opt-in list was looked for when the cache was built
    /// (`user_guidance::list_path`). Another location now (`$HOME`,
    /// `$XDG_CONFIG_HOME` or `$RATCHET_CONFIG_DIR` changed) rebuilds: the
    /// recorded user inputs then describe a list that no longer applies.
    #[serde(default)]
    pub user_list: Option<PathBuf>,
    /// The home directory the list's `~/` entries were resolved against
    /// (`user_guidance::home_dir`). Another `$HOME` rebuilds: the same list
    /// then names other files.
    #[serde(default)]
    pub user_home: Option<PathBuf>,
    /// Precomputed structural `settings::hook_stamp(&plan)` for `Ready` caches
    /// so warm hook calls avoid recomputing SHA-256 + sorting handlers.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hook_stamp: String,
    /// Repository inputs sorted by path, then the `user` inputs sorted by
    /// path. Covers: `.ratchet/checks.yaml`; every entry of
    /// `Discovery::{files, dirs, absent, skipped}`; every `from.source`
    /// that was read for a quote line; the opt-in user guidance list and
    /// each file it names (`user: true`, see `user_guidance`).
    pub inputs: Vec<CacheInput>,
    pub result: CachedPlan,
    /// The harnesses whose local hooks file a hook of this binary has
    /// compared with what it writes since this cache was built
    /// (`mark_hooks_checked`). Every rebuild starts it empty, and another
    /// binary always rebuilds: hooks written by an older version are
    /// brought up to date by the first hook of each harness after an
    /// upgrade, at no cost to a hook served from a cache that has the name.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub hooks_checked: BTreeSet<String>,
}

impl PlanCache {
    /// Returns the precomputed structural hook stamp for a `Ready` cached plan.
    pub fn cached_hook_stamp(&self) -> Option<&str> {
        (!self.hook_stamp.is_empty()).then_some(self.hook_stamp.as_str())
    }
}

/// `<state_dir>/plan.cache.json`.
pub fn cache_path(state_dir: &Path) -> PathBuf {
    state_dir.join(PLAN_CACHE_FILE)
}

pub(crate) fn mtime_ns(meta: &std::fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Converts existing metadata into an `InputStamp` without an extra `stat`.
pub(crate) fn stamp_from_meta(meta: &std::fs::Metadata) -> InputStamp {
    if meta.is_file() {
        InputStamp::File { mtime_ns: mtime_ns(meta), size: meta.len() }
    } else if meta.is_dir() {
        InputStamp::Dir { mtime_ns: mtime_ns(meta) }
    } else {
        InputStamp::Absent
    }
}

/// One `stat`. A path that is neither a file nor a directory is `Absent`.
pub(crate) fn stamp(root: &Path, rel: &str) -> InputStamp {
    match std::fs::metadata(root.join(rel)) {
        Ok(meta) => stamp_from_meta(&meta),
        _ => InputStamp::Absent,
    }
}

/// The package version plus the size and mtime of the running executable:
/// a rebuilt binary of the same version must not trust a cache compiled by
/// the old one.
fn binary_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| {
        let version = env!("CARGO_PKG_VERSION");
        match std::env::current_exe().and_then(std::fs::metadata) {
            Ok(meta) => format!("{version}+{}.{}", meta.len(), mtime_ns(&meta)),
            Err(_) => version.to_owned(),
        }
    })
}

/// Reads the cache and returns it when it is usable AND fresh: version and
/// binary match, the opt-in list is still looked for where it was and the
/// home directory is the same (both from the environment, no file read),
/// and every input still has its recorded stamp (one `stat` each; no file
/// is opened besides the cache). `None` otherwise, including a missing or
/// corrupt cache file. Never an error: this is the hot path.
pub fn read_cache(root: &Path, state_dir: &Path) -> Option<PlanCache> {
    let (list, home) = machine_user_location();
    read_cache_with(root, state_dir, list.as_deref(), home.as_deref())
}

/// Whether there is a cache that another version or build of Ratchet wrote.
/// It is replaced, not damaged. The rest of it is not looked at: another
/// version may have another format.
pub fn cache_of_another_binary(state_dir: &Path) -> bool {
    #[derive(Deserialize)]
    struct Writer {
        v: u32,
        binary: String,
    }
    std::fs::read(cache_path(state_dir))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Writer>(&bytes).ok())
        .is_some_and(|by| by.v != PLAN_CACHE_VERSION || by.binary != binary_id())
}

/// Where this machine's opt-in list is looked for and the home directory
/// its `~/` entries resolve against; `None` in unit tests, as
/// `machine_user_guidance`.
fn machine_user_location() -> (Option<PathBuf>, Option<PathBuf>) {
    if cfg!(test) {
        (None, None)
    } else {
        user_guidance::location().map_or((None, None), |(list, home)| (Some(list), home))
    }
}

/// `read_cache` with the current list location `user_list` and home
/// directory `user_home`.
fn read_cache_with(
    root: &Path,
    state_dir: &Path,
    user_list: Option<&Path>,
    user_home: Option<&Path>,
) -> Option<PlanCache> {
    let bytes = std::fs::read(cache_path(state_dir)).ok()?;
    let mut cache: PlanCache = serde_json::from_slice(&bytes).ok()?;
    if cache.v != PLAN_CACHE_VERSION
        || cache.binary != binary_id()
        || cache.inputs.is_empty()
        || cache.user_list.as_deref() != user_list
        || cache.user_home.as_deref() != user_home
    {
        return None;
    }
    // Most inputs need one `stat` and a comparison, in any order, and so
    // does a `Listing` as long as its directory did not move.
    let moved = unchanged(root, &cache.inputs)?;
    let mut restamped = false;
    let mut relist_left = skills::MAX_RELISTED_ENTRIES;
    for input in cache.inputs.iter_mut().filter(|input| input.user || moved.contains(&input.path)) {
        if input.user {
            if user_guidance::stamp_with(&input.path, user_home) != input.stamp {
                return None;
            }
            continue;
        }
        // The state directory, when it is inside the repository (tests do
        // that), changes with every cache it holds and holds no guidance.
        if root.join(&input.path).starts_with(state_dir) {
            continue;
        }
        match repo_input_now(root, &input.path, &input.stamp, &mut relist_left) {
            Fresh::Same => {}
            Fresh::Restamped(now) => {
                input.stamp = now;
                restamped = true;
            }
            Fresh::Changed => return None,
        }
    }
    // A directory gained or lost an entry the search does not act on (a
    // source file): the plan stands, under the new stamps. Best effort.
    if restamped && state_dir.is_dir() {
        let _ = write_cache(state_dir, &cache);
    }
    Some(cache)
}

/// Below this many inputs starting threads costs more than it saves.
const PARALLEL_INPUTS: usize = 512;

/// The fewest inputs a thread is started for: where a call waits for little
/// more than it takes to start one, a short list is not worth 32 of them.
const FEWEST_INPUTS: usize = 3;

/// Looks at every input of the repository, and not at the user's. `None` when
/// one no longer has its recorded stamp. A `Listing` that does not is no
/// answer yet, because its directory may be read again: those are returned.
///
/// A repository of a thousand skills has over two thousand inputs, and one
/// `stat` after the other they are most of the time of a warm hook call, so a
/// long list is shared out between threads. The answer is that of the loop.
fn unchanged(root: &Path, inputs: &[CacheInput]) -> Option<BTreeSet<String>> {
    let moved = Mutex::new(BTreeSet::new());
    let same = all_same(inputs, |input| {
        if input.user {
            return true;
        }
        if !inside_repo(&input.path) {
            return false;
        }
        let InputStamp::Listing { mtime_ns: then, .. } = input.stamp else {
            return stamp(root, &input.path) == input.stamp;
        };
        if stamp(root, &input.path) != (InputStamp::Dir { mtime_ns: then }) {
            moved.lock().unwrap().insert(input.path.clone());
        }
        true
    });
    same.then(|| moved.into_inner().unwrap())
}

/// Whether `same` holds for all of `inputs`.
fn all_same(inputs: &[CacheInput], same: impl Fn(&CacheInput) -> bool + Sync) -> bool {
    let (first, rest) = inputs.split_at(inputs.len().min(waits::SAMPLE));
    let mut sample = waits::Sample::default();
    for input in first {
        if !sample.time(|| same(input)) {
            return false;
        }
    }
    if rest.is_empty() || (!sample.waits() && inputs.len() < PARALLEL_INPUTS) {
        return rest.iter().all(same);
    }
    let inputs = rest;
    let threads = if sample.waits() { waits::THREADS } else { thread_count() };
    let changed = AtomicBool::new(false);
    let look = |part: &[CacheInput]| {
        for input in part {
            if changed.load(Ordering::Relaxed) {
                return;
            }
            if !same(input) {
                changed.store(true, Ordering::Relaxed);
            }
        }
    };
    let mut parts = inputs.chunks(inputs.len().div_ceil(threads).max(FEWEST_INPUTS));
    let own = parts.next().unwrap_or_default();
    std::thread::scope(|scope| {
        for part in parts {
            // A thread that cannot be started leaves its part to this one.
            if std::thread::Builder::new().spawn_scoped(scope, || look(part)).is_err() {
                look(part);
            }
        }
        look(own);
    });
    !changed.into_inner()
}

/// How a repository input compares with its recorded stamp.
enum Fresh {
    Same,
    /// A `Listing` whose directory changed, and not in an entry the search
    /// acts on: the stamp to record from now on.
    Restamped(InputStamp),
    Changed,
}

/// One `stat`, and for a `Listing` whose directory's mtime moved, one read
/// of that directory, its entries taken from `relist_left`.
fn repo_input_now(root: &Path, rel: &str, recorded: &InputStamp, relist_left: &mut usize) -> Fresh {
    let InputStamp::Listing { mtime_ns: then, digest } = recorded else {
        return if stamp(root, rel) == *recorded { Fresh::Same } else { Fresh::Changed };
    };
    let dir = root.join(rel);
    match std::fs::metadata(&dir) {
        Ok(meta) if meta.is_dir() => {
            let now = mtime_ns(&meta);
            if now == *then {
                Fresh::Same
            } else if skills::listing_digest(root, rel, relist_left) == Some(*digest) {
                Fresh::Restamped(InputStamp::Listing { mtime_ns: now, digest: *digest })
            } else {
                Fresh::Changed
            }
        }
        _ => Fresh::Changed,
    }
}

/// Compiles the plan from the working tree with the lenient rules of
/// `load_session_plan` and records the stamps of every input, taken BEFORE
/// the files are read (a write during the build then leaves a stale stamp
/// and the next call rebuilds). Does not write.
pub fn build_cache(root: &Path) -> Result<PlanCache> {
    crate::test_delay("RATCHET_TEST_PLAN_BUILD_DELAY_MS");
    let gathered = gather(root)?;
    let result = lenient(
        gathered.checks.as_deref(),
        &gathered.set,
        &gathered.hashes,
        &gathered.user,
        &|rel| gathered.read_source(root, rel),
        &|src| gathered.read_user_source(src),
    );
    Ok(gathered.into_cache(result))
}

/// Compiles the plan of the working tree and writes the cache if missing or
/// stale, creating the state directory. Called by `ratchet sync` (every command
/// that installs hooks), so hooks find a warm cache from their first call.
pub fn warm_cache(root: &Path, state_dir: &Path) -> Result<()> {
    if read_cache(root, state_dir).is_some() {
        return Ok(());
    }
    write_cache(state_dir, &build_cache(root)?)
}

/// Records that `harness`'s local hooks were compared with what this binary
/// writes (`PlanCache::hooks_checked`). The comparison may itself have moved
/// an input (a hooks file written next to the rules), so a cache that is no
/// longer fresh is rebuilt first. Best effort, and nothing is written into
/// a state directory that does not exist.
pub fn mark_hooks_checked(root: &Path, state_dir: &Path, harness: &str) {
    if !state_dir.is_dir() {
        return;
    }
    let Some(mut cache) = read_cache(root, state_dir).or_else(|| build_cache(root).ok()) else { return };
    cache.hooks_checked.insert(harness.to_owned());
    let _ = write_cache(state_dir, &cache);
}

/// Writes the cache atomically (`state::write_atomic_nosync`), creating the
/// state directory when needed. Ephemeral: rebuilt automatically if lost.
pub fn write_cache(state_dir: &Path, cache: &PlanCache) -> Result<()> {
    let bytes = serde_json::to_vec(cache)?;
    state::write_atomic_nosync(&cache_path(state_dir), &bytes)?;
    // What a call said about a disk that took no plan is over.
    let _ = std::fs::remove_file(state_dir.join(NO_PLAN_FILE));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::CHECKS_FILE;
    use crate::testutil::{temp_dir, write};

    #[test]
    fn missing_checks_file_is_none() {
        let root = temp_dir("plan-missing");
        assert!(load_plan(&root).unwrap().is_none());
        assert!(matches!(load_session_plan(&root, &root.join("state")).unwrap(), SessionPlan::Missing));
    }

    /// Review finding: one bad check (or a broken file) is a config state,
    /// not an internal error, and the valid checks keep working.
    #[test]
    fn invalid_checks_are_a_config_state() {
        let root = temp_dir("plan-invalid");
        let good = "  - id: pnpm-only\n    kind: action\n    from: { source: A.md, quote: q }\n    level: shadow\n    match: { program: [npm] }\n    message: m\n";
        let bad = "  - id: broken\n    kind: action\n    from: { source: A.md, quote: q }\n    level: shadow\n    match: { program: [yarn] }\n    message: m\n    bogus_key: 1\n";
        write(&root, CHECKS_FILE, &format!("ratchet: 1\nchecks:\n{good}{bad}"));
        match load_session_plan(&root, &root.join("state")).unwrap() {
            SessionPlan::Ready { plan, skipped, .. } => {
                assert_eq!(plan.rules.len(), 1);
                assert_eq!(plan.rules[0].id, "pnpm-only");
                assert_eq!(skipped.len(), 1);
                assert!(skipped[0].starts_with("broken: unknown key `bogus_key`"), "{skipped:?}");
            }
            other => panic!("{other:?}"),
        }
        // The strict loader (CLI, CI) still rejects the file.
        assert!(load_plan(&root).is_err());

        write(&root, CHECKS_FILE, &format!("ratchet: 1\nchecks:\n{good}  - id: ["));
        match load_session_plan(&root, &root.join("state")).unwrap() {
            SessionPlan::Invalid(why) => assert!(why.contains("invalid YAML"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    /// The model-test switch: `force_level` in a state directory's
    /// overrides wins over the files and over `wrong`.
    #[test]
    fn force_level_overrides_every_rule() {
        let root = temp_dir("plan-force");
        let rule = |id: &str, level: &str| {
            format!("  - id: {id}\n    kind: action\n    from: {{ source: A.md, quote: q }}\n    level: {level}\n    match: {{ program: [{id}] }}\n    message: m\n    tests: {{ match: [\"{id} x\"], no_match: [\"echo\"] }}\n")
        };
        write(&root, CHECKS_FILE, &format!("ratchet: 1\nchecks:\n{}{}", rule("npm", "enforce"), rule("yarn", "shadow")));
        let state_dir = root.join("state");
        let levels = |state_dir: &Path| match load_session_plan(&root, state_dir).unwrap() {
            SessionPlan::Ready { plan, .. } => plan.rules.iter().map(|r| r.level).collect::<Vec<_>>(),
            other => panic!("{other:?}"),
        };
        assert_eq!(levels(&state_dir), [Level::Enforce, Level::Shadow]);
        for forced in [Level::Shadow, Level::Enforce] {
            let overrides = ratchet_core::types::Overrides {
                wrong: ["npm".to_string()].into(),
                force_level: Some(forced),
                ..Default::default()
            };
            state::save_overrides(&state_dir, &overrides).unwrap();
            assert_eq!(levels(&state_dir), [forced, forced]);
        }
        // The strict loader (CLI, CI) never sees it.
        let loaded = load_plan(&root).unwrap().unwrap();
        assert_eq!(loaded.plan.rules[0].level, Level::Enforce);
        assert_eq!(loaded.origins.get("yarn"), Some(&RuleOrigin::Sidecar));
    }

    const PNPM: &str = "# Rules\n\n## pnpm-only\nNever use npm.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: npm *, yarn *\nok: pnpm add ms\nbad: npm install ms\n```\n";
    const SIDECAR: &str = "ratchet: 1\nchecks:\n  - id: no-verify\n    kind: action\n    from: { source: CLAUDE.md, quote: \"Never use npm.\" }\n    level: warn\n    match: { program: [git], flags: [\"--no-verify\"] }\n    message: m\n    tests: { match: [\"git commit --no-verify\"], no_match: [\"git commit\"] }\n";

    fn ready(root: &Path, state_dir: &Path) -> (Plan, Vec<String>) {
        match load_session_plan(root, state_dir).unwrap() {
            SessionPlan::Ready { plan, skipped, .. } => (plan, skipped),
            other => panic!("{other:?}"),
        }
    }

    fn ids(plan: &Plan) -> Vec<&str> {
        plan.rules.iter().map(|r| r.id.as_str()).collect()
    }

    #[test]
    fn block_rules_load_without_a_checks_file() {
        let root = temp_dir("plan-blocks-only");
        write(&root, "CLAUDE.md", PNPM);
        write(&root, ".claude/skills/release/SKILL.md", "---\nname: release\n---\n# tag-first\nAlways tag.\n\n```rule\nwhen: finish\nrequire: make test\n```\n\n```scenario\ntask: Release it.\n```\n");
        let loaded = load_plan(&root).unwrap().unwrap();
        assert_eq!(ids(&loaded.plan), ["tag-first", "pnpm-only"], "files in path order");
        assert_eq!(loaded.plan.version, 1);
        assert_eq!(loaded.origins.get("pnpm-only"), Some(&RuleOrigin::Block { file: "CLAUDE.md".into(), line: 6 }));
        assert_eq!(
            loaded.origins.get("tag-first"),
            Some(&RuleOrigin::Block { file: ".claude/skills/release/SKILL.md".into(), line: 7 })
        );
        let pnpm = loaded.plan.rule("pnpm-only").unwrap();
        assert_eq!((pnpm.from.source.as_str(), pnpm.from.quote.as_str(), pnpm.from.line), ("CLAUDE.md", "Never use npm.", Some(6)));
        assert_eq!(pnpm.level, Level::Enforce);
        assert!(loaded.warnings.is_empty());
        assert_eq!(loaded.scenarios.len(), 1);
        assert_eq!((loaded.scenarios[0].name.as_str(), loaded.scenarios[0].rules.join(",")), ("tag-first", "tag-first".to_string()));
        assert_eq!(loaded.plan.source_hash.len(), 64);

        let (plan, skipped) = ready(&root, &root.join("state"));
        // Hook cache strips `Rule::tests` fixtures (`Fixtures::None`); everything else matches.
        let mut expected_hook_rules = loaded.plan.rules.clone();
        for r in &mut expected_hook_rules {
            r.tests = Fixtures::None;
        }
        assert_eq!(plan.rules, expected_hook_rules);
        assert_ne!(loaded.plan.rule("pnpm-only").unwrap().tests, Fixtures::None, "non-cache load keeps fixtures");
        assert_eq!(plan.source_hash, loaded.plan.source_hash);
        assert!(skipped.is_empty());
    }

    #[test]
    fn checks_file_rules_come_first_and_the_hash_is_stable_without_blocks() {
        let root = temp_dir("plan-both");
        write(&root, CHECKS_FILE, SIDECAR);
        write(&root, "CLAUDE.md", "Never use npm.\n");
        let alone = load_plan(&root).unwrap().unwrap();
        assert_eq!(alone.plan.source_hash, checks::hash_checks(SIDECAR.as_bytes()), "no block: the checks.yaml hash, as before");
        assert_eq!(alone.plan.rules[0].from.line, Some(1));

        write(&root, "CLAUDE.md", PNPM);
        let both = load_plan(&root).unwrap().unwrap();
        assert_eq!(ids(&both.plan), ["no-verify", "pnpm-only"]);
        assert_eq!(both.origins.get("no-verify"), Some(&RuleOrigin::Sidecar));
        assert_ne!(both.plan.source_hash, alone.plan.source_hash);
        assert_eq!(both.plan.rules[0].from.line, Some(4), "the quote line of a checks.yaml rule");
        // Prose in a file with a rule block is part of the hash; a file without is not.
        write(&root, "CLAUDE.md", &format!("{PNPM}\nMore prose.\n"));
        let edited = load_plan(&root).unwrap().unwrap();
        assert_ne!(edited.plan.source_hash, both.plan.source_hash);
        write(&root, "AGENTS.md", "No blocks here.\n");
        assert_eq!(load_plan(&root).unwrap().unwrap().plan.source_hash, edited.plan.source_hash);
    }

    #[test]
    fn broken_blocks_and_duplicate_ids_fail_closed_in_the_cli_and_open_in_hooks() {
        let root = temp_dir("plan-broken");
        write(&root, CHECKS_FILE, &SIDECAR.replace("id: no-verify", "id: pnpm-only"));
        write(&root, "AGENTS.md", &format!("{PNPM}\n## broken\n\n```rule\nwhen: run\ndenny: npm\n```\n\n## fine\n```rule\nwhen: write\ndeny: dist/**\n```\n"));
        write(&root, "CLAUDE.md", "# fine\n```rule\nwhen: write\ndeny: build/**\n```\n\n```scenario\ntask:\n```\n");

        let error = format!("{:#}", load_plan(&root).unwrap_err());
        assert!(error.contains("AGENTS.md:6:1: error[E002]: rule `pnpm-only` is already defined in .ratchet/checks.yaml"), "{error}");
        assert!(error.contains("AGENTS.md:18:1: error[E001]: unknown key `denny` in a `when: run` rule"), "{error}");
        assert!(error.contains("CLAUDE.md:2:1: error[E002]: rule `fine` is already defined at AGENTS.md:22"), "{error}");
        assert!(error.contains("CLAUDE.md:8:1: error[E001]: key `task` has no value"), "{error}");

        let (plan, skipped) = ready(&root, &root.join("state"));
        assert_eq!(ids(&plan), ["pnpm-only", "fine"]);
        assert_eq!(plan.rules[0].kind, ratchet_core::types::Kind::Action);
        assert_eq!(plan.rules[0].level, Level::Warn, "checks.yaml wins over the block");
        assert_eq!(plan.rules[1].from.source, "AGENTS.md", "then (file, line) order");
        assert_eq!(skipped.len(), 3, "{skipped:?}");
        assert!(skipped[0].starts_with("AGENTS.md:6: rule `pnpm-only` is already defined"), "{skipped:?}");
        assert!(skipped[1].starts_with("AGENTS.md:18: unknown key `denny`"), "{skipped:?}");
        assert!(skipped[2].starts_with("CLAUDE.md:2: rule `fine` is already defined at AGENTS.md:22"), "{skipped:?}");
        // The label before the first `: ` is what the hook counts.
        assert_eq!(skipped[1].split(": ").next(), Some("AGENTS.md:18"));

        // Only broken blocks and no checks file: still not "missing".
        let only = temp_dir("plan-only-broken");
        write(&only, "CLAUDE.md", "# x\n```rule\nwhen: nope\n```\n");
        assert!(load_plan(&only).is_err());
        let (plan, skipped) = ready(&only, &only.join("state"));
        assert!(plan.rules.is_empty());
        assert_eq!(skipped.len(), 1);
    }

    #[test]
    fn scenarios_get_unique_names_and_must_target_known_rules() {
        let root = temp_dir("plan-scenarios");
        let scenario = "```scenario\nrule: pnpm-only\ntask: t\n```\n";
        write(&root, "CLAUDE.md", &format!("{PNPM}\n{scenario}\n{scenario}\n```scenario\nname: pnpm-only-2\ntask: t\n```\n"));
        write(&root, "AGENTS.md", &format!("# other\n{scenario}"));
        let loaded = load_plan(&root).unwrap().unwrap();
        let names: Vec<&str> = loaded.scenarios.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["pnpm-only", "pnpm-only-2", "pnpm-only-3", "pnpm-only-2-2"]);
        assert_eq!(loaded.scenarios[0].source, "AGENTS.md");

        write(&root, "AGENTS.md", "# other\n```scenario\nrule: gone\ntask: t\n```\n");
        let error = format!("{:#}", load_plan(&root).unwrap_err());
        assert!(error.contains("AGENTS.md:2:1: error[E001]: scenario `gone` targets `gone`, which is not a rule"), "{error}");
        // Hooks do not care about scenarios.
        let (plan, skipped) = ready(&root, &root.join("state"));
        assert_eq!(ids(&plan), ["pnpm-only"]);
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn kind_blocks_with_their_own_from_get_a_quote_line() {
        let root = temp_dir("plan-kind-from");
        write(&root, "docs/rules.md", "intro\n\nUse pnpm.\n");
        write(&root, "CLAUDE.md", "# h\n```rule\nid: own\nkind: action\nlevel: warn\nfrom: { source: docs/rules.md, quote: \"Use pnpm.\" }\nmatch: { program: [npm] }\nmessage: m\ntests: { match: [npm], no_match: [pnpm] }\n```\n");
        let loaded = load_plan(&root).unwrap().unwrap();
        assert_eq!(loaded.plan.rules[0].from.line, Some(3));
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        assert_eq!(ready(&root, &state_dir).0.rules[0].from.line, Some(3));
        // The quoted file is an input of the cache.
        let cache = read_cache(&root, &state_dir).unwrap();
        assert!(cache.inputs.iter().any(|i| i.path == "docs/rules.md"));
        write(&root, "docs/rules.md", "Use pnpm.\n");
        assert_eq!(ready(&root, &state_dir).0.rules[0].from.line, Some(1));
    }

    // ---- opt-in user-wide guidance ----------------------------------------

    const NO_PNPM: &str = "# Personal

## bun-not-pnpm
Use Bun, never pnpm.

```rule
when: run
level: enforce
deny: pnpm *
say: Use bun.
ok: bun add ms
bad: pnpm add ms
```
";
    const OTHER_PNPM: &str = "# Personal

## pnpm-only
Never use yarn.

```rule
when: run
deny: yarn *
ok: npm i
bad: yarn add ms
```
";

    /// An opt-in list at `home/.config/ratchet/user-guidance` naming `files`
    /// (absolute paths, so the test does not depend on `$HOME`).
    fn user_list(home: &Path, files: &[&Path]) -> UserGuidance {
        let lines: Vec<String> = files.iter().map(|f| f.display().to_string()).collect();
        write(home, ".config/ratchet/user-guidance", &format!("# mine
{}
", lines.join("
")));
        user_guidance::load_from(&home.join(".config/ratchet/user-guidance"), None)
    }

    fn strict_with(root: &Path, user: &UserGuidance) -> Result<Option<Loaded>> {
        let g = gather_with(root, user)?;
        strict(
            g.checks.as_deref(),
            &g.set,
            &g.hashes,
            &g.user,
            &|rel| g.read_source(root, rel),
            &|src| g.read_user_source(src),
        )
    }

    fn cache_with(root: &Path, user: &UserGuidance) -> PlanCache {
        let g = gather_with(root, user).unwrap();
        let result = lenient(
            g.checks.as_deref(),
            &g.set,
            &g.hashes,
            &g.user,
            &|rel| g.read_source(root, rel),
            &|src| g.read_user_source(src),
        );
        g.into_cache(result)
    }

    #[test]
    fn user_guidance_rules_load_after_the_repository_rules() {
        let root = temp_dir("plan-user-rules");
        let home = temp_dir("plan-user-rules-home");
        write(&root, "CLAUDE.md", PNPM);
        let agents = home.join(".agents/AGENTS.md");
        write(&home, ".agents/AGENTS.md", NO_PNPM);
        let user = user_list(&home, &[&agents]);
        let agents_source = agents.to_string_lossy().into_owned();

        let loaded = strict_with(&root, &user).unwrap().unwrap();
        assert_eq!(ids(&loaded.plan), ["pnpm-only", "bun-not-pnpm"], "repository rules first");
        assert_eq!(loaded.origins.get("bun-not-pnpm"), Some(&RuleOrigin::User { file: agents_source.clone(), line: 6 }));
        assert_eq!(loaded.origins.get("pnpm-only"), Some(&RuleOrigin::Block { file: "CLAUDE.md".into(), line: 6 }));
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        let bun = loaded.plan.rule("bun-not-pnpm").unwrap();
        assert_eq!((bun.from.source.as_str(), bun.from.line), (agents_source.as_str(), Some(6)));

        // Not opted in: the same file is ignored.
        let plain = strict_with(&root, &UserGuidance::default()).unwrap().unwrap();
        assert_eq!(ids(&plain.plan), ["pnpm-only"]);
        assert_ne!(plain.plan.source_hash, loaded.plan.source_hash, "the user file is part of the hash");

        // A repository with no rules of its own still gets the personal ones.
        let empty = temp_dir("plan-user-rules-empty");
        assert_eq!(ids(&strict_with(&empty, &user).unwrap().unwrap().plan), ["bun-not-pnpm"]);
        assert!(strict_with(&empty, &UserGuidance::default()).unwrap().is_none());
    }

    #[test]
    fn a_repository_rule_replaces_a_user_rule_with_the_same_id_and_says_so() {
        let root = temp_dir("plan-user-dup");
        let home = temp_dir("plan-user-dup-home");
        write(&root, "CLAUDE.md", PNPM);
        let mine = home.join("rules.md");
        write(&home, "rules.md", OTHER_PNPM);
        let user = user_list(&home, &[&mine]);
        let mine_source = mine.to_string_lossy().into_owned();
        let loaded = strict_with(&root, &user).expect("no E002 for a replaced user rule").unwrap();
        assert_eq!(ids(&loaded.plan), ["pnpm-only"]);
        assert_eq!(loaded.origins.get("pnpm-only"), Some(&RuleOrigin::Block { file: "CLAUDE.md".into(), line: 6 }));
        // Never silent: the replaced personal rule is a warning.
        let notes: Vec<String> = loaded.warnings.iter().map(ToString::to_string).collect();
        assert_eq!(
            notes,
            [format!("pnpm-only: the personal rule at {mine_source}:6 is replaced by the repository rule at CLAUDE.md:6")]
        );

        // Two user files defining the same id: the first wins, the second is
        // a warning (a personal file never breaks the CLI).
        let again = home.join("again.md");
        write(&home, "again.md", NO_PNPM);
        write(&home, "rules.md", NO_PNPM);
        let user = user_list(&home, &[&mine, &again]);
        let loaded = strict_with(&root, &user).expect("a personal duplicate is not fatal").unwrap();
        assert_eq!(ids(&loaded.plan), ["pnpm-only", "bun-not-pnpm"]);
        assert_eq!(loaded.origins.get("bun-not-pnpm"), Some(&RuleOrigin::User { file: mine_source, line: 6 }));
        let notes: Vec<String> = loaded.warnings.iter().map(ToString::to_string).collect();
        assert!(notes.len() == 1 && notes[0].contains("E002") && notes[0].contains("personal file: left out"), "{notes:?}");
    }

    #[test]
    fn a_broken_personal_rule_is_a_warning_and_the_rest_load() {
        let root = temp_dir("plan-user-typo");
        let home = temp_dir("plan-user-typo-home");
        write(&root, "CLAUDE.md", PNPM);
        let mine = home.join("rules.md");
        let broken = NO_PNPM.replace("say: Use bun.", "sya: Use bun.");
        write(&home, "rules.md", &format!("{broken}\n## no-yarn\nNo yarn.\n\n```rule\nwhen: run\ndeny: yarn *\nok: bun add ms\nbad: yarn add ms\n```\n"));
        let user = user_list(&home, &[&mine]);

        let loaded = strict_with(&root, &user).expect("a personal typo is not fatal").unwrap();
        assert_eq!(ids(&loaded.plan), ["pnpm-only", "no-yarn"]);
        assert_eq!(loaded.warnings.len(), 1, "{:?}", loaded.warnings);
        assert!(loaded.warnings[0].to_string().contains("personal file: left out"), "{}", loaded.warnings[0]);

        let CachedPlan::Ready { plan, skipped, .. } = cache_with(&root, &user).result else { panic!() };
        assert_eq!(ids(&plan), ["pnpm-only", "no-yarn"]);
        assert_eq!(skipped.len(), 1, "{skipped:?}");

        // The same typo in a repository file is still an error.
        write(&root, "CLAUDE.md", &broken);
        assert!(strict_with(&root, &UserGuidance::default()).is_err());
    }

    #[test]
    fn a_directory_named_tilde_in_the_repository_is_a_repository_directory() {
        let root = temp_dir("plan-tilde");
        let home = temp_dir("plan-tilde-home");
        write(&root, "~/AGENTS.md", NO_PNPM);
        // No opt-in list, so nothing personal loads: the file under the
        // repository's `~` directory is found by discovery alone.
        let loaded = strict_with(&root, &UserGuidance::default()).unwrap().expect("the repository file loads");
        assert_eq!(ids(&loaded.plan), ["bun-not-pnpm"]);
        assert_eq!(loaded.origins.get("bun-not-pnpm"), Some(&RuleOrigin::Block { file: "~/AGENTS.md".into(), line: 6 }));

        // Its cache input is a repository input, stamped under the root.
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        write_cache(&state_dir, &cache_with(&root, &UserGuidance::default())).unwrap();
        let cache = read_cache(&root, &state_dir).expect("fresh");
        assert!(cache.inputs.iter().any(|i| i.path == "~/AGENTS.md" && !i.user && matches!(i.stamp, InputStamp::File { .. })));
        write(&root, "~/AGENTS.md", &NO_PNPM.replace("pnpm *", "pnpm *, yarn *"));
        assert!(read_cache(&root, &state_dir).is_none(), "editing the repository file invalidates the cache");

        // A level edit touches the repository file, never one under $HOME.
        let before = std::fs::read_to_string(root.join("~/AGENTS.md")).unwrap();
        assert_eq!(set_rule_level(&root, "bun-not-pnpm", Level::Shadow, Some("x")).unwrap(), "~/AGENTS.md");
        assert_ne!(std::fs::read_to_string(root.join("~/AGENTS.md")).unwrap(), before, "the repository file was edited");

        // Opted in to a personal file: both load, each with its own origin.
        let mine = home.join("rules.md");
        write(&home, "rules.md", OTHER_PNPM);
        let user = user_list(&home, &[&mine]);
        let loaded = strict_with(&root, &user).unwrap().unwrap();
        assert_eq!(ids(&loaded.plan), ["bun-not-pnpm", "pnpm-only"]);
        assert!(!loaded.origins["bun-not-pnpm"].is_user());
        assert!(loaded.origins["pnpm-only"].is_user());
    }

    #[test]
    fn a_repository_scenario_cannot_target_a_personal_rule() {
        let root = temp_dir("plan-user-scenario");
        let home = temp_dir("plan-user-scenario-home");
        write(&root, "CLAUDE.md", "# h\n\n```scenario\nrule: bun-not-pnpm\ntask: Add ms.\n```\n");
        let mine = home.join("rules.md");
        write(&home, "rules.md", NO_PNPM);
        let user = user_list(&home, &[&mine]);
        let err = strict_with(&root, &user).unwrap_err().to_string();
        assert!(err.contains("bun-not-pnpm"), "{err}");
    }

    #[test]
    fn the_cache_watches_the_opt_in_list_and_the_user_files() {
        let root = temp_dir("plan-user-cache");
        let home = temp_dir("plan-user-cache-home");
        let state_dir = root.join("state");
        // Made before the plan is built: it is a directory of the repository.
        std::fs::create_dir_all(&state_dir).unwrap();
        write(&root, "CLAUDE.md", PNPM);
        let agents = home.join(".agents/AGENTS.md");
        // Listed before it exists: its appearing must be seen.
        let user = user_list(&home, &[&agents]);
        write_cache(&state_dir, &cache_with(&root, &user)).unwrap();
        let cache = read_cache_with(&root, &state_dir, user.list.as_deref(), user.home.as_deref()).expect("fresh");
        let list_source = home.join(".config/ratchet/user-guidance").to_string_lossy().into_owned();
        let agents_source = agents.to_string_lossy().into_owned();
        assert!(cache.inputs.iter().any(|i| i.path == list_source && i.user && matches!(i.stamp, InputStamp::File { .. })));
        assert!(cache.inputs.iter().any(|i| i.path == agents_source && i.user && i.stamp == InputStamp::Absent));

        write(&home, ".agents/AGENTS.md", NO_PNPM);
        assert!(read_cache_with(&root, &state_dir, user.list.as_deref(), user.home.as_deref()).is_none(), "a listed file appearing invalidates the cache");
        write_cache(&state_dir, &cache_with(&root, &user)).unwrap();
        let cache = read_cache_with(&root, &state_dir, user.list.as_deref(), user.home.as_deref()).expect("fresh");
        let CachedPlan::Ready { plan, .. } = &cache.result else { panic!("{:?}", cache.result) };
        assert_eq!(ids(plan), ["pnpm-only", "bun-not-pnpm"]);

        write(&home, ".agents/AGENTS.md", &NO_PNPM.replace("deny: pnpm *", "deny: pnpm *, npm *"));
        assert!(read_cache_with(&root, &state_dir, user.list.as_deref(), user.home.as_deref()).is_none(), "an edited user file invalidates the cache");

        // Editing the opt-in list invalidates it too.
        write_cache(&state_dir, &cache_with(&root, &user)).unwrap();
        assert!(read_cache_with(&root, &state_dir, user.list.as_deref(), user.home.as_deref()).is_some());
        write(&home, ".config/ratchet/user-guidance", "# nothing any more
");
        assert!(read_cache_with(&root, &state_dir, user.list.as_deref(), user.home.as_deref()).is_none(), "an edited opt-in list invalidates the cache");
    }

    #[test]
    fn the_cache_is_stale_when_the_opt_in_list_moves() {
        let root = temp_dir("plan-user-moved");
        let home = temp_dir("plan-user-moved-home");
        let state_dir = root.join("state");
        // Made before the plan is built: it is a directory of the repository.
        std::fs::create_dir_all(&state_dir).unwrap();
        write(&root, "CLAUDE.md", PNPM);
        write(&home, ".agents/AGENTS.md", NO_PNPM);
        let user = user_list(&home, &[&home.join(".agents/AGENTS.md")]);
        let list = home.join(".config/ratchet/user-guidance");
        write_cache(&state_dir, &cache_with(&root, &user)).unwrap();
        assert!(read_cache(&root, &state_dir).is_none(), "built with a list, read where unit tests have none");
        assert!(read_cache_with(&root, &state_dir, Some(&list), None).is_some(), "the same location is fresh");
        // `$XDG_CONFIG_HOME` or `$RATCHET_CONFIG_DIR` now points elsewhere:
        // no stamp changed, yet the recorded list no longer applies.
        let elsewhere = home.join("xdg/ratchet/user-guidance");
        assert!(read_cache_with(&root, &state_dir, Some(&elsewhere), None).is_none(), "another list location rebuilds");
        assert!(read_cache_with(&root, &state_dir, None, None).is_none(), "no config directory any more rebuilds");

        // Built without a list (no config directory), read with one.
        write_cache(&state_dir, &cache_with(&root, &UserGuidance::default())).unwrap();
        assert!(read_cache_with(&root, &state_dir, None, None).is_some());
        assert!(read_cache_with(&root, &state_dir, Some(&list), None).is_none());

        // Same list location (`$RATCHET_CONFIG_DIR` fixed), another `$HOME`:
        // the list's `~/` entries now name other files.
        write(&home, ".config/ratchet/user-guidance", "~/.agents/AGENTS.md\n");
        // `~/` sources are stamped through the process's own `$HOME`, which is
        // not this test's `home`: drop the stamp taken at the list's real path
        // so both sides of the comparison resolve the same way.
        let with_home = UserGuidance { config_stamp: None, ..user_guidance::load_from(&list, Some(&home)) };
        assert_eq!(with_home.files, vec!["~/.agents/AGENTS.md".to_owned()]);
        write_cache(&state_dir, &cache_with(&root, &with_home)).unwrap();
        assert!(read_cache_with(&root, &state_dir, Some(&list), Some(&home)).is_some(), "the same home is fresh");
        let other_home = temp_dir("plan-user-moved-other-home");
        assert!(read_cache_with(&root, &state_dir, Some(&list), Some(&other_home)).is_none(), "another home rebuilds");
        assert!(read_cache_with(&root, &state_dir, Some(&list), None).is_none(), "no home any more rebuilds");
    }

    // ---- the plan cache ---------------------------------------------------

    #[test]
    fn the_cache_serves_hooks_until_an_input_changes() {
        let root = temp_dir("plan-cache");
        let state_dir = root.join("state");
        write(&root, "CLAUDE.md", PNPM);
        assert!(read_cache(&root, &state_dir).is_none());
        // A hook creates no state directory: without one, nothing is cached.
        assert_eq!(ids(&ready(&root, &state_dir).0), ["pnpm-only"]);
        assert!(!state_dir.exists());
        std::fs::create_dir_all(&state_dir).unwrap();
        let (first, _) = ready(&root, &state_dir);
        assert_eq!(ids(&first), ["pnpm-only"]);
        let cache = read_cache(&root, &state_dir).expect("written by the first hook");
        let paths: Vec<&str> = cache.inputs.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                ".",
                ".agent/AGENTS.md",
                ".agent/rules",
                ".agent/skills",
                ".agents/AGENTS.md",
                ".agents/rules",
                ".agents/skills",
                ".amp/rules",
                ".amp/skills",
                ".claude/CLAUDE.md",
                ".claude/rules",
                ".claude/skills",
                ".clinerules",
                ".codex/skills",
                ".cursor/rules",
                ".cursor/skills",
                ".cursorrules",
                ".gemini/GEMINI.md",
                ".gemini/skills",
                ".github/copilot-instructions.md",
                ".github/instructions",
                ".github/skills",
                ".opencode/skills",
                ".ratchet/checks.yaml",
                ".ratchet/ignore",
                ".windsurf/rules",
                ".windsurf/skills",
                ".windsurfrules",
                "AGENT.md",
                "AGENTS.md",
                "AGENTS.override.md",
                "CLAUDE.local.md",
                "CLAUDE.md",
                "GEMINI.md",
                "skills",
                "state",
            ]
        );
        let claude_input = cache.inputs.iter().find(|i| i.path == "CLAUDE.md").unwrap();
        assert!(matches!(claude_input.stamp, InputStamp::File { size, .. } if size == PNPM.len() as u64));
        assert_eq!(cache.inputs[1].stamp, InputStamp::Absent);
        assert!(matches!(cache.inputs[0].stamp, InputStamp::Listing { .. }), "the root is listed");
        // Lean cache strips `Rule::tests` fixtures (`Fixtures::None`).
        if let CachedPlan::Ready { ref plan, .. } = cache.result {
            assert!(plan.rules.iter().all(|r| r.tests == Fixtures::None));
        } else {
            panic!("expected Ready cache");
        }

        // Proof that a fresh cache is what is served: plant a marker in it.
        let mut planted = cache.clone();
        let CachedPlan::Ready { plan, .. } = &mut planted.result else { panic!() };
        plan.rules[0].message = "from the cache".into();
        write_cache(&state_dir, &planted).unwrap();
        assert_eq!(ready(&root, &state_dir).0.rules[0].message, "from the cache");

        // An edited guidance file: rebuilt, and the marker is gone.
        write(&root, "CLAUDE.md", &PNPM.replace("level: enforce", "level: warn"));
        let (plan, _) = ready(&root, &state_dir);
        assert_eq!((plan.rules[0].level, plan.rules[0].message.as_str()), (Level::Warn, "Never use npm."));

        // A skill that appears, in a directory that did not exist.
        write(&root, "skills/a/SKILL.md", "# from-skill\n```rule\nwhen: write\ndeny: x/**\n```\n");
        assert_eq!(ids(&ready(&root, &state_dir).0), ["pnpm-only", "from-skill"]);
        // A second one in a new subdirectory of a listed directory, and its removal.
        write(&root, "skills/b/SKILL.md", "# second-skill\n```rule\nwhen: write\ndeny: y/**\n```\n");
        assert_eq!(ids(&ready(&root, &state_dir).0), ["pnpm-only", "from-skill", "second-skill"]);
        std::fs::remove_file(root.join("skills/a/SKILL.md")).unwrap();
        assert_eq!(ids(&ready(&root, &state_dir).0), ["pnpm-only", "second-skill"]);

        // checks.yaml appears, breaks, and goes.
        write(&root, CHECKS_FILE, SIDECAR);
        assert_eq!(ids(&ready(&root, &state_dir).0), ["no-verify", "pnpm-only", "second-skill"]);
        write(&root, CHECKS_FILE, "ratchet: 1\nchecks:\n  - id: [");
        assert!(matches!(load_session_plan(&root, &state_dir).unwrap(), SessionPlan::Invalid(_)));
        assert!(matches!(read_cache(&root, &state_dir).unwrap().result, CachedPlan::Invalid { .. }), "an invalid file is cached too");
        std::fs::remove_file(root.join(CHECKS_FILE)).unwrap();
        assert_eq!(ids(&ready(&root, &state_dir).0), ["pnpm-only", "second-skill"]);

        // Everything goes: missing, and the stale cache is replaced.
        std::fs::remove_file(root.join("CLAUDE.md")).unwrap();
        std::fs::remove_dir_all(root.join("skills")).unwrap();
        assert!(matches!(load_session_plan(&root, &state_dir).unwrap(), SessionPlan::Missing));
        assert!(matches!(read_cache(&root, &state_dir).unwrap().result, CachedPlan::Missing));
    }

    /// Enough skills for `unchanged` to share the inputs out: a change in
    /// any part of the list is seen, and an untouched list is served.
    #[test]
    fn a_change_anywhere_in_a_long_list_of_inputs_is_seen() {
        let root = temp_dir("plan-many-inputs");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        write(&root, "CLAUDE.md", PNPM);
        let skill = |i: usize| format!(".claude/skills/s{i:03}/SKILL.md");
        for i in 0..400 {
            write(&root, &skill(i), "# A skill\n");
        }
        warm_cache(&root, &state_dir).unwrap();
        let inputs = read_cache(&root, &state_dir).expect("fresh").inputs;
        assert!(inputs.len() > PARALLEL_INPUTS, "{}", inputs.len());
        for i in [0, 133, 266, 399] {
            write(&root, &skill(i), "# A skill, edited\n");
            assert!(read_cache(&root, &state_dir).is_none(), "skill {i} edited");
            warm_cache(&root, &state_dir).unwrap();
            assert!(read_cache(&root, &state_dir).is_some());
        }
        std::fs::remove_file(root.join(skill(200))).unwrap();
        assert!(read_cache(&root, &state_dir).is_none(), "a skill removed");
        // A path out of the repository is refused wherever it stands.
        let mut cache = build_cache(&root).unwrap();
        cache.inputs.insert(300, CacheInput { path: "../x".into(), user: false, stamp: InputStamp::Absent });
        write_cache(&state_dir, &cache).unwrap();
        assert!(read_cache(&root, &state_dir).is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Every kind of input is read back as it was written.
    #[test]
    fn inputs_survive_the_cache_file() {
        let stamps = [
            InputStamp::Absent,
            InputStamp::File { mtime_ns: u64::MAX, size: 7 },
            InputStamp::Dir { mtime_ns: 1 },
            InputStamp::Listing { mtime_ns: 2, digest: u64::MAX },
        ];
        for stamp in stamps {
            for user in [false, true] {
                let input = CacheInput { path: "a \"b\"\n\u{3042}.md".into(), user, stamp: stamp.clone() };
                let json = serde_json::to_string(&input).unwrap();
                assert_eq!(serde_json::from_str::<CacheInput>(&json).unwrap(), input, "{json}");
            }
        }
        assert!(serde_json::from_str::<CacheInput>("[\"a\",4,0,0]").is_err());
        assert!(serde_json::from_str::<CacheInput>("{\"path\":\"a\",\"stamp\":\"Absent\"}").is_err());
    }

    /// Files compiled in parts give what they give one after the other:
    /// order, the first of two definitions of an id, and the hash.
    #[test]
    fn many_files_compile_to_the_same_plan_as_one_by_one() {
        let root = temp_dir("plan-parallel");
        let mut files = Vec::new();
        for i in 0..300 {
            let rel = format!(".claude/skills/s{i:03}/SKILL.md");
            let block = |id: &str| format!("## {id}\n\nNever.\n\n```rule\nwhen: run\nlevel: warn\ndeny: t{i} *\nok: ls\nbad: t{i} x\n```\n");
            let text = match i % 10 {
                0 => block(&format!("r{i}")),
                5 => block("same-id"),
                7 => "```rule\nwhen: nonsense\n```\n".to_owned(),
                _ => "# Prose\n".to_owned(),
            };
            write(&root, &rel, &text);
            files.push(rel);
        }
        let hashes = RefCell::new(BTreeMap::new());
        let one = skills::load_skill_set(&files, &|rel| {
            let text = skills::read_guidance(&root, rel)?;
            hashes.borrow_mut().insert(rel.to_owned(), sha_hex(text.as_bytes()));
            Some(text)
        });
        assert!(files.len() > PARALLEL_FILES);
        let one = (one, hashes.into_inner());
        for threads in [1, waits::THREADS] {
            assert_eq!(compile_files(&root, &files, threads), one, "{threads}");
            assert_eq!(compile_files(&root, &[], threads), (SkillSet::default(), BTreeMap::new()));
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A plan compiled by a call is written once, with the harness whose
    /// hooks the call compared.
    #[test]
    fn a_compiled_plan_is_written_when_the_call_lets_go_of_it() {
        let root = temp_dir("plan-unwritten");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        write(&root, "CLAUDE.md", PNPM);
        let mut loaded = load_effective_session(&root, &state_dir, None, || {}).unwrap();
        let mut unwritten = loaded.unwritten.take().expect("compiled by this call");
        assert!(!cache_path(&state_dir).exists());
        unwritten.checked("claude");
        drop(unwritten);
        let written = read_cache(&root, &state_dir).expect("written");
        assert!(written.hooks_checked.contains("claude"));
        assert!(load_effective_session(&root, &state_dir, None, || {}).unwrap().unwritten.is_none(), "served from the cache");
        std::fs::remove_dir_all(&root).unwrap();
    }

    const PATIENT: Patience = Patience { wait: Duration::from_secs(600), stale: Duration::from_secs(600) };

    /// Many calls that start after an edit compile the plan once: one holds
    /// the lock, the others get what it wrote.
    #[test]
    fn a_call_waits_for_the_plan_another_one_compiles() {
        let root = temp_dir("plan-lock-wait");
        let state_dir = temp_dir("plan-lock-wait-state");
        write(&root, "CLAUDE.md", PNPM);
        let lock = state_dir.join(BUILD_LOCK_FILE);
        // What a call that finds the lock taken gets, with `other` done by
        // the owner of the lock before it gives it up.
        let wait_while = |other: &dyn Fn()| {
            std::fs::write(&lock, "another process").unwrap();
            let (started, starts) = std::sync::mpsc::channel();
            std::thread::scope(|scope| {
                let (root, state_dir) = (&root, &state_dir);
                let waiting = scope.spawn(move || {
                    started.send(()).unwrap();
                    plan_or_lock(root, state_dir, PATIENT)
                });
                starts.recv().unwrap();
                std::thread::sleep(Duration::from_millis(500));
                other();
                std::fs::remove_file(&lock).unwrap();
                waiting.join().unwrap()
            })
        };
        let got = wait_while(&|| write_cache(&state_dir, &build_cache(&root).unwrap()).unwrap());
        assert_eq!(got.expect("not compiled again"), build_cache(&root).unwrap());
        assert!(!lock.exists());

        // The plan changed again in the meantime: what the other call wrote
        // is not used, and this one compiles, with the lock.
        let got = wait_while(&|| write(&root, "CLAUDE.md", &PNPM.replace("npm *, yarn *", "npm *")));
        let held = got.expect_err("an old plan is not served").expect("the lock is free");
        // This process has it, so its watchdog does not wait for it.
        assert!(plan_or_lock(&root, &state_dir, PATIENT).expect_err("compiles for itself").is_none());
        drop(held);
        assert!(!lock.exists());
    }

    /// A holder that ends without a plan and says nothing was killed or ran
    /// out of time: those who waited for it wait for the next one, and do not
    /// all compile at once. Only one that says it could not write its plan (a
    /// full disk) ends the wait, or the calls would compile one after the other.
    #[test]
    fn a_call_waits_for_the_next_holder_unless_no_plan_can_be_written() {
        let root = temp_dir("plan-lock-line");
        let state_dir = temp_dir("plan-lock-line-state");
        write(&root, "CLAUDE.md", PNPM);
        let lock = state_dir.join(BUILD_LOCK_FILE);
        let failed = state_dir.join(NO_PLAN_FILE);
        let new_plan = build_cache(&root).unwrap();
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum First {
            Ended,
            WroteAnOldPlan,
            SaidItWroteNone,
        }
        for first in [First::Ended, First::WroteAnOldPlan, First::SaidItWroteNone] {
            // Left by a call of another day: it says nothing about these.
            std::fs::write(&failed, "one of yesterday").unwrap();
            std::fs::write(&lock, "the first").unwrap();
            let got = std::thread::scope(|scope| {
                let waiting = scope.spawn(|| plan_or_lock(&root, &state_dir, PATIENT));
                std::thread::sleep(Duration::from_millis(500));
                assert!(!waiting.is_finished(), "{first:?}: waits for the first");
                match first {
                    First::Ended => {}
                    First::WroteAnOldPlan => {
                        let old = PlanCache { inputs: Vec::new(), ..new_plan.clone() };
                        write_cache(&state_dir, &old).unwrap();
                    }
                    First::SaidItWroteNone => std::fs::write(&failed, "the first").unwrap(),
                }
                // The next ones have the lock before anyone sees it free.
                for next in ["the second", "the third"] {
                    let new = state_dir.join("next");
                    std::fs::write(&new, next).unwrap();
                    std::fs::rename(&new, &lock).unwrap();
                    if first == First::SaidItWroteNone {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                    assert!(!waiting.is_finished(), "{first:?}: waits for {next}");
                }
                if first != First::SaidItWroteNone {
                    write_cache(&state_dir, &new_plan).unwrap();
                    std::fs::remove_file(&lock).unwrap();
                }
                waiting.join().unwrap()
            });
            match got {
                Ok(cache) => assert!(first != First::SaidItWroteNone && cache == new_plan, "{first:?}"),
                Err(own) => assert!(first == First::SaidItWroteNone && own.is_none(), "{first:?}: {own:?}"),
            }
            assert_eq!(failed.exists(), first == First::SaidItWroteNone, "{first:?}: goes when a plan is written");
            let _ = std::fs::remove_file(cache_path(&state_dir));
        }
    }

    /// The lock tells those who wait whether its owner wrote a plan.
    #[test]
    fn a_lock_let_go_of_without_a_plan_says_so() {
        let root = temp_dir("plan-lock-says");
        let state_dir = temp_dir("plan-lock-says-state");
        write(&root, "CLAUDE.md", PNPM);
        let own = std::process::id().to_string();
        let compile = || load_effective_session(&root, &state_dir, None, || {}).unwrap().unwritten.expect("compiled");
        // A directory in the place of the cache: no plan can be written.
        let cache = cache_path(&state_dir);
        std::fs::create_dir_all(cache.join("in the way")).unwrap();
        drop(compile());
        assert!(!state_dir.join(BUILD_LOCK_FILE).exists());
        assert!(BuildLock::wrote_no_plan(&state_dir, &own));
        assert!(!BuildLock::wrote_no_plan(&state_dir, "another") && !BuildLock::wrote_no_plan(&state_dir, ""));

        std::fs::remove_dir_all(&cache).unwrap();
        drop(compile());
        assert!(!state_dir.join(BUILD_LOCK_FILE).exists() && !state_dir.join(NO_PLAN_FILE).exists());
        assert!(read_cache(&root, &state_dir).is_some());
        // An empty note is about nobody, also not about a lock without an id.
        std::fs::write(state_dir.join(NO_PLAN_FILE), "").unwrap();
        assert!(!BuildLock::wrote_no_plan(&state_dir, ""));
    }

    /// Where the first `stat` calls are slow, the others are made side by
    /// side, and the answer is still that of the loop.
    #[test]
    fn slow_stat_calls_are_made_side_by_side() {
        let input = |i: usize| CacheInput { path: format!("f{i}"), stamp: InputStamp::Absent, user: false };
        let inputs: Vec<CacheInput> = (0..100).map(input).collect();
        let look = |wait: Duration, changed: Option<usize>| {
            let threads = std::sync::Mutex::new(Vec::new());
            let same = all_same(&inputs, |input| {
                std::thread::sleep(wait);
                let id = std::thread::current().id();
                let mut threads = threads.lock().unwrap();
                if !threads.contains(&id) {
                    threads.push(id);
                }
                changed.is_none_or(|i| input.path != format!("f{i}"))
            });
            (same, threads.into_inner().unwrap().len())
        };
        let (same, threads) = look(Duration::from_millis(2), None);
        assert!(same && threads > 4, "{threads} threads");
        for changed in [0, 7, 8, 9, 50, 99] {
            assert!(!look(Duration::from_millis(1), Some(changed)).0, "{changed}");
        }
        assert!(all_same(&inputs[..3], |_| true) && all_same(&[], |_| false));
        // A short list gets a few threads, and not one for each input.
        let threads = std::sync::Mutex::new(std::collections::HashSet::new());
        assert!(all_same(&inputs[..waits::SAMPLE + 2 * FEWEST_INPUTS], |_| {
            std::thread::sleep(Duration::from_millis(2));
            threads.lock().unwrap().insert(std::thread::current().id());
            true
        }));
        assert_eq!(threads.into_inner().unwrap().len(), 2);
    }

    /// A lock without a living owner costs a short wait at most, and the
    /// rules of the working tree are what the call gets.
    #[test]
    fn a_left_over_plan_lock_does_not_hold_a_call_up() {
        let root = temp_dir("plan-lock-left");
        let state_dir = temp_dir("plan-lock-left-state");
        write(&root, "CLAUDE.md", PNPM);
        let lock = state_dir.join(BUILD_LOCK_FILE);
        let leave = |owner: &str, mtime: SystemTime| {
            std::fs::write(&lock, owner).unwrap();
            std::fs::File::options().write(true).open(&lock).unwrap().set_modified(mtime).unwrap();
        };
        let (now, hour) = (SystemTime::now(), Duration::from_secs(3600));
        let mut left = vec![("old", "?", now - hour), ("from the future", "?", now + hour)];
        if cfg!(target_os = "linux") {
            // No Linux pid reaches u32::MAX.
            left.push(("of a call that was killed", "4294967295", now));
        }
        for (what, owner, mtime) in left {
            leave(owner, mtime);
            let took = plan_or_lock(&root, &state_dir, PATIENT).expect_err("no plan yet");
            assert!(took.is_some(), "a lock that is {what} is taken over");
            drop(took);
            assert!(!lock.exists(), "{what}");
            leave(owner, mtime);
            assert_eq!(ids(&ready(&root, &state_dir).0), ["pnpm-only"], "{what}");
            assert!(!lock.exists(), "{what}");
            std::fs::remove_file(cache_path(&state_dir)).unwrap();
        }
        // One that looks held: the call compiles for itself after the wait,
        // writes the plan, and leaves the lock to its owner.
        leave("?", SystemTime::now());
        let short = Patience { wait: Duration::from_millis(5), ..PATIENT };
        assert!(plan_or_lock(&root, &state_dir, short).expect_err("no plan yet").is_none());
        assert!(lock.exists());
        assert_eq!(ids(&ready(&root, &state_dir).0), ["pnpm-only"]);
        assert!(read_cache(&root, &state_dir).is_some());
    }

    /// The owner of a lock is looked up by the process id in it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_stopped_process_does_not_hold_the_plan_lock() {
        let lock = temp_dir("plan-lock-owner").join(BUILD_LOCK_FILE);
        std::fs::write(&lock, "").unwrap();
        assert_eq!(BuildLock::holder_runs(&lock), None, "no id in it yet");
        let mut child = std::process::Command::new("sleep").arg("600").spawn().unwrap();
        std::fs::write(&lock, child.id().to_string()).unwrap();
        assert_eq!(BuildLock::holder_runs(&lock), Some(true));
        assert_eq!(BuildLock::holds(&lock, SystemTime::now(), PATIENCE), Some(PATIENCE_RUNNING.wait));
        assert_eq!(BuildLock::holds(&lock, SystemTime::now() - Duration::from_secs(1), PATIENCE), None);
        std::process::Command::new("kill").args(["-STOP", &child.id().to_string()]).status().unwrap();
        // The signal is on its way when `kill` returns.
        let until = Instant::now() + Duration::from_secs(30);
        while BuildLock::holder_runs(&lock) == Some(true) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(BuildLock::holder_runs(&lock), Some(false));
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(BuildLock::holder_runs(&lock), Some(false));
    }

    #[test]
    fn unusable_caches_are_rebuilt() {
        let root = temp_dir("plan-cache-bad");
        // Outside the repository, as on a user's machine: its coming and
        // going is not a change to the repository.
        let state_dir = temp_dir("plan-cache-bad-state");
        write(&root, "CLAUDE.md", PNPM);
        let good = build_cache(&root).unwrap();
        let rebuilt = |what: &str| {
            assert!(read_cache(&root, &state_dir).is_none(), "{what}");
            assert_eq!(ids(&ready(&root, &state_dir).0), ["pnpm-only"], "{what}");
            assert_eq!(read_cache(&root, &state_dir).as_ref(), Some(&good), "{what}");
        };
        rebuilt("no cache");
        std::fs::remove_dir_all(&state_dir).unwrap();
        warm_cache(&root, &state_dir).unwrap();
        assert_eq!(read_cache(&root, &state_dir).as_ref(), Some(&good), "warm_cache creates the directory");
        std::fs::write(cache_path(&state_dir), b"{ not json").unwrap();
        rebuilt("corrupt");
        std::fs::write(cache_path(&state_dir), b"").unwrap();
        rebuilt("empty");
        write_cache(&state_dir, &PlanCache { v: PLAN_CACHE_VERSION + 1, ..good.clone() }).unwrap();
        rebuilt("another format");
        write_cache(&state_dir, &PlanCache { binary: "0.0.0-other".into(), ..good.clone() }).unwrap();
        rebuilt("another binary");
        write_cache(&state_dir, &PlanCache { inputs: Vec::new(), ..good.clone() }).unwrap();
        rebuilt("no inputs");
        let mut outside = good.clone();
        outside.inputs.push(CacheInput { path: "../x".into(), user: false, stamp: InputStamp::Absent });
        write_cache(&state_dir, &outside).unwrap();
        rebuilt("an input outside the repo");
        // A repository without rules gets no state directory.
        let empty = temp_dir("plan-cache-none");
        assert!(matches!(load_session_plan(&empty, &empty.join("state")).unwrap(), SessionPlan::Missing));
        assert!(!empty.join("state").exists());
    }

    #[test]
    fn overrides_apply_after_the_cache() {
        let root = temp_dir("plan-cache-overrides");
        let state_dir = root.join("state");
        write(&root, "CLAUDE.md", PNPM);
        std::fs::create_dir_all(&state_dir).unwrap();
        assert_eq!(ready(&root, &state_dir).0.rules[0].level, Level::Enforce);
        let before = std::fs::read(cache_path(&state_dir)).unwrap();
        let mut overrides = ratchet_core::types::Overrides { wrong: ["pnpm-only".to_string()].into(), ..Default::default() };
        state::save_overrides(&state_dir, &overrides).unwrap();
        assert_eq!(ready(&root, &state_dir).0.rules[0].level, Level::Shadow);
        overrides.force_level = Some(Level::Warn);
        state::save_overrides(&state_dir, &overrides).unwrap();
        assert_eq!(ready(&root, &state_dir).0.rules[0].level, Level::Warn);
        assert_eq!(std::fs::read(cache_path(&state_dir)).unwrap(), before, "the cache holds the levels of the files");
    }

    #[test]
    fn the_cli_loader_refreshes_an_existing_cache() {
        let root = temp_dir("plan-cache-cli");
        // `load_plan` uses the real state directory of the root; give it one
        // inside the temp dir.
        let state_dir = paths::state_dir(&root);
        if !state_dir.starts_with(std::env::temp_dir()) && std::env::var_os("RATCHET_STATE_DIR").is_none() {
            // Never write into a developer's own state directory from a test.
            write(&root, "CLAUDE.md", PNPM);
            assert!(load_plan(&root).unwrap().is_some());
            assert!(!state_dir.exists(), "no state directory is created by the CLI loader");
            return;
        }
        write(&root, "CLAUDE.md", PNPM);
        std::fs::create_dir_all(&state_dir).unwrap();
        let loaded = load_plan(&root).unwrap().unwrap();
        let cache = read_cache(&root, &state_dir).expect("fresh after a CLI load");
        assert_eq!(cache.v, PLAN_CACHE_VERSION);
        assert_eq!(cache.cached_hook_stamp(), Some(crate::settings::hook_stamp(&loaded.plan).as_str()));
        let CachedPlan::Ready { plan, skipped, .. } = cache.result else { panic!() };
        let mut expected = loaded.plan.clone();
        strip_fixtures(&mut expected);
        assert_eq!(plan, expected);
        assert_ne!(loaded.plan.rules[0].tests, Fixtures::None);
        assert!(skipped.is_empty());

        // Calling `load_plan` again when the cache is already fresh must NOT rewrite `plan.cache.json`.
        let before_meta = std::fs::metadata(cache_path(&state_dir)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let _ = load_plan(&root).unwrap().unwrap();
        let after_meta = std::fs::metadata(cache_path(&state_dir)).unwrap();
        assert_eq!(before_meta.modified().ok(), after_meta.modified().ok(), "fresh cache should not be rewritten");
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    // ---- level edits ------------------------------------------------------

    #[test]
    fn set_rule_level_edits_the_defining_file_only() {
        let root = temp_dir("plan-set-level");
        let claude = format!("intro\r\n\r\n{}\r\ntail without newline", PNPM.replace('\n', "\r\n"));
        write(&root, "CLAUDE.md", &claude);
        write(&root, CHECKS_FILE, SIDECAR);

        // A block rule: only its `level:` value changes.
        assert_eq!(set_rule_level(&root, "pnpm-only", Level::Warn, Some("too noisy")).unwrap(), "CLAUDE.md");
        let edited = std::fs::read_to_string(root.join("CLAUDE.md")).unwrap();
        assert_eq!(edited, claude.replace("level: enforce\r\n", "level: warn\r\nreason: too noisy\r\n"));
        assert_eq!(std::fs::read_to_string(root.join(CHECKS_FILE)).unwrap(), SIDECAR);
        let rule = load_plan(&root).unwrap().unwrap().plan.rule("pnpm-only").cloned().unwrap();
        assert_eq!((rule.level, rule.demote_reason.as_deref()), (Level::Warn, Some("too noisy")));
        // And back: byte-identical.
        assert_eq!(set_rule_level(&root, "pnpm-only", Level::Enforce, None).unwrap(), "CLAUDE.md");
        assert_eq!(std::fs::read_to_string(root.join("CLAUDE.md")).unwrap(), claude);

        // A checks.yaml rule: as before.
        assert_eq!(set_rule_level(&root, "no-verify", Level::Enforce, None).unwrap(), CHECKS_FILE);
        assert_eq!(std::fs::read_to_string(root.join(CHECKS_FILE)).unwrap(), SIDECAR.replace("level: warn", "level: enforce"));
        assert_eq!(std::fs::read_to_string(root.join("CLAUDE.md")).unwrap(), claude);

        // Refusals leave the file alone.
        write(&root, "AGENTS.md", "# bare\n```rule\nwhen: run\ndeny: yarn\n```\n");
        let error = format!("{:#}", set_rule_level(&root, "bare", Level::Warn, None).unwrap_err());
        assert!(error.contains("needs at least one `ok:` and one `bad:` example"), "{error}");
        assert!(error.contains("AGENTS.md:2"), "{error}");
        assert_eq!(std::fs::read_to_string(root.join("AGENTS.md")).unwrap(), "# bare\n```rule\nwhen: run\ndeny: yarn\n```\n");
        assert!(set_rule_level(&root, "nope", Level::Warn, None).is_err());
        let blocks_only = temp_dir("plan-set-level-none");
        write(&blocks_only, "CLAUDE.md", PNPM);
        assert_eq!(format!("{:#}", set_rule_level(&blocks_only, "nope", Level::Warn, None).unwrap_err()), "no check named `nope`");
    }

    #[cfg(unix)]
    #[test]
    fn a_level_is_set_in_the_checks_file_a_link_leads_to() {
        let root = temp_dir("plan-set-level-link");
        crate::testutil::git(&root, &["init", "-q", "-b", "main"]);
        write(&root, "config/checks.yaml", SIDECAR);
        let link = root.join(CHECKS_FILE);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("../config/checks.yaml", &link).unwrap();
        set_rule_level(&root, "no-verify", Level::Enforce, None).unwrap();
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        let written = std::fs::read_to_string(root.join("config/checks.yaml")).unwrap();
        assert_eq!(written, SIDECAR.replace("level: warn", "level: enforce"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    // ---- a commit's plan and the no-weaken check --------------------------

    fn commit(root: &Path, message: &str) {
        crate::testutil::git(root, &["add", "-A"]);
        crate::testutil::git(root, &["commit", "-q", "--allow-empty", "-m", message]);
    }

    fn plan_at(root: &Path, rev: &str) -> Option<Plan> {
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        let tree = git::list_tree(root, rev, &[], deadline).unwrap();
        load_plan_at(root, rev, &tree, &|_| None, deadline).unwrap().map(|l| l.plan)
    }

    /// What the no-weaken check of `ratchet check --ci` reports between
    /// `HEAD~1` and `HEAD`.
    fn weakened(root: &Path) -> Vec<(String, String, bool)> {
        let base = plan_at(root, "HEAD~1").expect("a base plan");
        let head = plan_at(root, "HEAD");
        ratchet_syntax::weaken::weakenings(&base, head.as_ref())
            .into_iter()
            .map(|w| (w.rule_id, w.what, w.declared))
            .collect()
    }

    #[test]
    fn no_weaken_covers_block_rules() {
        let root = temp_dir("plan-weaken");
        crate::testutil::git(&root, &["init", "-q"]);
        let skill = "# lockfile\nNever edit the lockfile.\n\n```rule\nwhen: write\nlevel: enforce\ndeny: **/pnpm-lock.yaml, **/yarn.lock\nok: package.json\nbad: a/pnpm-lock.yaml\nbad: yarn.lock\n```\n";
        write(&root, "CLAUDE.md", PNPM);
        write(&root, ".claude/skills/deps/SKILL.md", skill);
        commit(&root, "base");
        let base = plan_at(&root, "HEAD").unwrap();
        assert_eq!(ids(&base), ["lockfile", "pnpm-only"]);
        assert_eq!(base.source_hash, load_plan(&root).unwrap().unwrap().plan.source_hash, "a commit and its checkout agree");

        // The working tree is not what is read.
        write(&root, "CLAUDE.md", "nothing\n");
        assert_eq!(ids(&plan_at(&root, "HEAD").unwrap()), ["lockfile", "pnpm-only"]);

        // 1. The block is removed (the prose stays).
        write(&root, "CLAUDE.md", "# Rules\n\n## pnpm-only\nNever use npm.\n");
        commit(&root, "remove the block");
        assert_eq!(weakened(&root), [("pnpm-only".to_string(), "rule deleted".to_string(), false)]);

        // 2. The level is lowered by hand, then with a reason.
        write(&root, "CLAUDE.md", PNPM);
        commit(&root, "restore");
        write(&root, "CLAUDE.md", &PNPM.replace("level: enforce", "level: warn"));
        commit(&root, "lower");
        assert_eq!(weakened(&root), [("pnpm-only".to_string(), "level lowered enforce -> warn".to_string(), false)]);
        write(&root, "CLAUDE.md", PNPM);
        commit(&root, "restore");
        set_rule_level(&root, "pnpm-only", Level::Shadow, Some("flaky in CI")).unwrap();
        commit(&root, "demote");
        assert_eq!(weakened(&root), [("pnpm-only".to_string(), "level lowered enforce -> shadow".to_string(), true)]);
        // A missing `level:` line is `shadow`: also a lowering.
        write(&root, "CLAUDE.md", PNPM);
        commit(&root, "restore");
        write(&root, "CLAUDE.md", &PNPM.replace("level: enforce\n", ""));
        commit(&root, "drop the level line");
        assert_eq!(weakened(&root), [("pnpm-only".to_string(), "level lowered enforce -> shadow".to_string(), false)]);

        // 3. The deny list is loosened: a program, a write glob, an example.
        write(&root, "CLAUDE.md", PNPM);
        commit(&root, "restore");
        write(&root, "CLAUDE.md", &PNPM.replace("deny: npm *, yarn *", "deny: npm *"));
        write(&root, ".claude/skills/deps/SKILL.md", &skill.replace(", **/yarn.lock", "").replace("bad: yarn.lock\n", ""));
        commit(&root, "loosen");
        assert_eq!(
            weakened(&root),
            [
                ("lockfile".to_string(), "fixture removed".to_string(), false),
                ("lockfile".to_string(), "scope narrowed".to_string(), false),
                ("pnpm-only".to_string(), "scope narrowed".to_string(), false)
            ]
        );
        // A narrower deny item (a subcommand appears) is a narrowing too.
        write(&root, "CLAUDE.md", PNPM);
        write(&root, ".claude/skills/deps/SKILL.md", skill);
        commit(&root, "restore");
        write(&root, "CLAUDE.md", &PNPM.replace("deny: npm *, yarn *", "deny: npm install, yarn install"));
        commit(&root, "narrow");
        assert_eq!(weakened(&root), [("pnpm-only".to_string(), "scope narrowed".to_string(), false)]);

        // 4. The whole skill file is deleted.
        write(&root, "CLAUDE.md", PNPM);
        commit(&root, "restore");
        std::fs::remove_dir_all(root.join(".claude")).unwrap();
        commit(&root, "delete the skill");
        assert_eq!(weakened(&root), [("lockfile".to_string(), "rule deleted".to_string(), false)]);

        // 5. Everything is deleted: there is no head plan at all.
        std::fs::remove_file(root.join("CLAUDE.md")).unwrap();
        commit(&root, "delete everything");
        assert!(plan_at(&root, "HEAD").is_none());
        assert_eq!(weakened(&root), [("pnpm-only".to_string(), "rule deleted".to_string(), false)]);
    }

    #[test]
    fn strengthening_and_moving_a_rule_are_not_weakenings() {
        let root = temp_dir("plan-weaken-not");
        crate::testutil::git(&root, &["init", "-q"]);
        write(&root, "CLAUDE.md", PNPM);
        commit(&root, "base");
        // More programs, more examples, new prose, a new heading above (same id by `id:`).
        write(&root, "CLAUDE.md", &PNPM.replace("deny: npm *, yarn *", "id: pnpm-only\ndeny: npm *, yarn *, bun *").replace("bad: npm install ms", "bad: npm install ms\nbad: bun add ms").replace("## pnpm-only", "## Package manager\nNew prose."));
        commit(&root, "strengthen");
        assert!(weakened(&root).is_empty(), "{:?}", weakened(&root));

        // Block -> checks.yaml with the same content, and back to a `kind:` block.
        let rule = plan_at(&root, "HEAD").unwrap().rules.remove(0);
        write(&root, "CLAUDE.md", "# Rules\nNew prose.\n");
        write(&root, CHECKS_FILE, &checks::render_checks(&[Rule { from: ratchet_core::types::Provenance { line: None, ..rule.from.clone() }, ..rule }], &[]));
        commit(&root, "move to checks.yaml");
        assert!(weakened(&root).is_empty(), "{:?}", weakened(&root));
        let yaml = std::fs::read_to_string(root.join(CHECKS_FILE)).unwrap();
        let body: String = yaml.lines().skip(2).filter(|l| !l.contains("from:")).map(|l| format!("{}\n", l.strip_prefix("  - ").or(l.strip_prefix("    ")).unwrap_or(l))).collect();
        std::fs::remove_dir_all(root.join(".ratchet")).unwrap();
        write(&root, "CLAUDE.md", &format!("# Rules\nNew prose.\n\n```rule\n{body}```\n"));
        commit(&root, "move to a kind block");
        assert!(weakened(&root).is_empty(), "{:?}", weakened(&root));
        assert_eq!(ids(&plan_at(&root, "HEAD").unwrap()), ["pnpm-only"]);

        // A head whose block does not compile cannot be compared: an error (CI fails closed).
        write(&root, "CLAUDE.md", "# Rules\n\n```rule\nid: pnpm-only\nwhen: run\n```\n");
        commit(&root, "break");
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        let tree = git::list_tree(&root, "HEAD", &[], deadline).unwrap();
        let error = format!("{:#}", load_plan_at(&root, "HEAD", &tree, &|_| None, deadline).unwrap_err());
        assert!(error.contains("CLAUDE.md:3:1: error[E001]"), "{error}");
        assert!(git::list_tree(&root, "no-such-rev", &[], deadline).is_err());
    }

    #[test]
    fn sources_outside_the_repo_are_refused() {
        let root = temp_dir("plan-sources");
        write(&root, "docs/AGENTS.md", "Always use pnpm.\n");
        assert_eq!(read_source(&root, "docs/AGENTS.md").as_deref(), Some("Always use pnpm.\n"));
        assert_eq!(read_source(&root, "./docs/AGENTS.md").as_deref(), Some("Always use pnpm.\n"));
        assert_eq!(read_source(&root, "../x"), None);
        assert_eq!(read_source(&root, "/etc/hostname"), None);
        assert_eq!(read_source(&root, "docs"), None);
        assert_eq!(read_source(&root, ""), None);
    }

    /// Why `read_cache` would refuse the cache on disk: every repository
    /// input whose stamp now differs from the recorded one, with both values.
    fn stale_inputs(root: &Path, state_dir: &Path) -> String {
        let Ok(bytes) = std::fs::read(cache_path(state_dir)) else { return "no cache file".to_owned() };
        let Ok(cache) = serde_json::from_slice::<PlanCache>(&bytes) else { return "cache does not parse".to_owned() };
        let stale: Vec<String> = cache
            .inputs
            .iter()
            .filter(|input| {
                let mut unbounded = usize::MAX;
                !input.user && !matches!(repo_input_now(root, &input.path, &input.stamp, &mut unbounded), Fresh::Same)
            })
            .map(|input| format!("{}: recorded {:?}, now {:?}", input.path, input.stamp, stamp(root, &input.path)))
            .collect();
        if stale.is_empty() { "no stale input".to_owned() } else { stale.join("; ") }
    }

    /// Past the coarsest directory timestamp a test machine has, so that an
    /// entry added now moves the mtime the cache recorded.
    fn past_the_timestamp_granularity() {
        std::thread::sleep(std::time::Duration::from_millis(30));
    }

    #[test]
    fn a_guidance_file_added_below_the_root_after_the_cache_is_warm_is_seen() {
        let root = temp_dir("plan-nested-new-guidance");
        let state_dir = temp_dir("plan-nested-new-guidance-state");
        write(&root, "CLAUDE.md", PNPM);
        write(&root, "packages/web/CLAUDE.md", "# Web\n\nProse only.\n");
        write(&root, "packages/api/src/index.ts", "export {};\n");
        let bun = |id: &str| format!("# {id}\n```rule\nid: {id}\nwhen: run\nlevel: enforce\ndeny: bun *\nok: pnpm add x\nbad: bun add x\n```\n");
        assert_eq!(ids(&ready(&root, &state_dir).0), ["pnpm-only"]);
        assert!(read_cache(&root, &state_dir).is_some());
        past_the_timestamp_granularity();

        // Source files come and go in watched directories: the plan stands,
        // and the cache takes the new stamps (the next read reads nothing).
        write(&root, "notes.md", "x");
        write(&root, "packages/api/README.md", "x");
        write(&root, "packages/api/src/other.ts", "x");
        // So do directories the walk does not go into: a harness directory
        // at the root (its skills are watched on their own), a dot directory
        // below it, and a skipped one.
        for dir in [".claude", ".cursor", "packages/api/.cache", "packages/api/node_modules"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let restamped = read_cache(&root, &state_dir).expect("a new source file keeps the plan");
        assert_eq!(read_cache(&root, &state_dir).as_ref(), Some(&restamped), "written back once");
        past_the_timestamp_granularity();

        // A guidance file in a package directory that was there.
        write(&root, "packages/api/CLAUDE.md", &bun("api-no-bun"));
        assert!(read_cache(&root, &state_dir).is_none(), "packages/api/CLAUDE.md is new");
        assert_eq!(ids(&ready(&root, &state_dir).0), ["pnpm-only", "api-no-bun"]);
        past_the_timestamp_granularity();

        // One in a new directory, and one next to a guidance file deeper down.
        write(&root, "packages/svc/AGENTS.md", &bun("svc-no-bun"));
        assert!(read_cache(&root, &state_dir).is_none(), "packages/svc is new");
        assert_eq!(ids(&ready(&root, &state_dir).0), ["pnpm-only", "api-no-bun", "svc-no-bun"]);
        write(&root, "packages/web/a/b/c/CLAUDE.md", "# Deep\n\nProse only.\n");
        ready(&root, &state_dir);
        past_the_timestamp_granularity();
        write(&root, "packages/web/a/b/c/AGENTS.md", &bun("deep-no-bun"));
        assert!(read_cache(&root, &state_dir).is_none(), "a directory that holds guidance is watched at any depth");
        assert!(ids(&ready(&root, &state_dir).0).contains(&"deep-no-bun"));
    }

    /// The first look at a watched directory settles it, and only the ones
    /// that moved are looked at again.
    #[test]
    fn a_watched_directory_that_moved_is_told_from_the_others() {
        let root = temp_dir("plan-listing-moved");
        let state_dir = temp_dir("plan-listing-moved-state");
        write(&root, "CLAUDE.md", PNPM);
        for i in 0..20 {
            write(&root, &format!("packages/p{i:02}/index.ts"), "x");
        }
        ready(&root, &state_dir);
        let recorded = read_cache(&root, &state_dir).expect("warm").inputs;
        let moved = |inputs: &[CacheInput]| unchanged(&root, inputs).map(|moved| moved.into_iter().collect::<Vec<_>>());
        assert_eq!(moved(&recorded), Some(Vec::new()));
        past_the_timestamp_granularity();

        // A source file more: another stamp, and no other answer yet.
        write(&root, "packages/p07/more.ts", "x");
        assert_eq!(moved(&recorded), Some(vec!["packages/p07".to_owned()]));
        let now = read_cache(&root, &state_dir).expect("a source file keeps the plan").inputs;
        let changed: Vec<&str> = recorded.iter().zip(&now).filter(|(a, b)| a != b).map(|(a, _)| a.path.as_str()).collect();
        assert_eq!(changed, ["packages/p07"], "only that one has a new stamp");

        // Whatever is in its place, it is not that directory.
        for file in [false, true] {
            std::fs::remove_dir_all(root.join("packages/p07")).unwrap();
            if file {
                write(&root, "packages/p07", "a file");
            }
            assert!(moved(&now).unwrap().contains(&"packages/p07".to_owned()));
            assert!(read_cache(&root, &state_dir).is_none(), "gone, or a file: {file}");
            write(&root, "packages/p07x/index.ts", "x");
            let _ = std::fs::remove_file(root.join("packages/p07"));
            write(&root, "packages/p07/index.ts", "x");
            ready(&root, &state_dir);
        }
        // An input of another kind that changed is an answer.
        past_the_timestamp_granularity();
        write(&root, "CLAUDE.md", "# Other\n");
        assert_eq!(moved(&recorded), None);
        // And the user's inputs are left to the caller.
        let user = CacheInput { path: "/nowhere".into(), user: true, stamp: InputStamp::Listing { mtime_ns: 1, digest: 1 } };
        assert_eq!(moved(&[user]), Some(Vec::new()));
    }

    #[test]
    fn a_watched_directory_grown_past_the_cap_costs_one_rebuild() {
        let root = temp_dir("plan-listing-cap");
        let state_dir = temp_dir("plan-listing-cap-state");
        write(&root, "CLAUDE.md", PNPM);
        for pkg in ["api", "a", "b", "c", "d", "e"] {
            write(&root, &format!("packages/{pkg}/index.ts"), "x");
        }
        let listed = |path: &str| {
            let cache = read_cache(&root, &state_dir).expect("warm");
            cache.inputs.iter().any(|input| input.path == path && matches!(input.stamp, InputStamp::Listing { .. }))
        };
        ready(&root, &state_dir);
        assert!(listed("packages/api"));
        past_the_timestamp_granularity();

        // More entries than a hook reads again: one rebuild, which drops
        // the directory's listing, so the next calls read nothing.
        for i in 0..=skills::MAX_LISTED_ENTRIES {
            write(&root, &format!("packages/api/f{i}.ts"), "x");
        }
        assert!(read_cache(&root, &state_dir).is_none(), "too many entries to read again");
        ready(&root, &state_dir);
        assert!(!listed("packages/api"), "no listing for a directory past the cap");
        past_the_timestamp_granularity();
        write(&root, "packages/api/one-more.ts", "x");
        assert!(read_cache(&root, &state_dir).is_some(), "a directory that is not watched changes nothing");

        // Directories under the cap, but more entries in all than one call
        // reads again: rebuilt as well.
        let each = skills::MAX_LISTED_ENTRIES - 10;
        assert!(5 * each > skills::MAX_RELISTED_ENTRIES);
        for pkg in ["a", "b", "c", "d", "e"] {
            for i in 0..each {
                write(&root, &format!("packages/{pkg}/f{i}.ts"), "x");
            }
        }
        ready(&root, &state_dir);
        assert!(["a", "b", "c", "d", "e"].iter().all(|pkg| listed(&format!("packages/{pkg}"))));
        past_the_timestamp_granularity();
        for pkg in ["a", "b", "c", "d", "e"] {
            write(&root, &format!("packages/{pkg}/one-more.ts"), "x");
        }
        assert!(read_cache(&root, &state_dir).is_none(), "more entries in all than one call reads again");
        ready(&root, &state_dir);
        assert!(read_cache(&root, &state_dir).is_some());
    }

    #[test]
    fn a_package_directory_is_watched_ahead_of_the_other_directories_of_its_depth() {
        let root = temp_dir("plan-listing-packages");
        let state_dir = temp_dir("plan-listing-packages-state");
        write(&root, "CLAUDE.md", PNPM);
        // More directories two levels down than are watched, none of them a
        // package, and all before the packages by path.
        for i in 0..skills::MAX_LISTINGS {
            write(&root, &format!("assets/d{i:03}/x.svg"), "x");
        }
        let packages = [("crates/core", "Cargo.toml"), ("packages/web", "package.json"), ("services/api", "go.mod"), ("tools/lint", "pyproject.toml")];
        for (dir, manifest) in packages {
            write(&root, &format!("{dir}/{manifest}"), "x");
        }
        write(&root, "packages/plain/index.ts", "x");
        ready(&root, &state_dir);
        let listed = |path: &str| {
            let cache = read_cache(&root, &state_dir).expect("warm");
            cache.inputs.iter().any(|input| input.path == path && matches!(input.stamp, InputStamp::Listing { .. }))
        };
        for (dir, _) in packages {
            assert!(listed(dir), "{dir} holds a manifest");
        }
        assert!(!listed("packages/plain"), "past the cap");
        past_the_timestamp_granularity();
        // So a guidance file added in a package is seen by the next hook.
        let bun = "# web-no-bun\n```rule\nid: web-no-bun\nwhen: run\nlevel: enforce\ndeny: bun *\nok: pnpm add x\nbad: bun add x\n```\n";
        write(&root, "packages/web/AGENTS.md", bun);
        assert!(read_cache(&root, &state_dir).is_none(), "packages/web/AGENTS.md is new");
        assert!(ids(&ready(&root, &state_dir).0).contains(&"web-no-bun"));
    }

    /// Every place a hook reads rules from is watched from the start, whether
    /// or not its harness directory is there already.
    #[test]
    fn a_first_guidance_file_anywhere_is_seen_by_the_next_hook() {
        const PLACES: [&str; 32] = [
            "AGENTS.md",
            "AGENT.md",
            "AGENTS.override.md",
            "CLAUDE.local.md",
            "GEMINI.md",
            ".agent/AGENTS.md",
            ".agents/AGENTS.md",
            ".claude/CLAUDE.md",
            ".cursorrules",
            ".gemini/GEMINI.md",
            ".github/copilot-instructions.md",
            ".windsurfrules",
            ".clinerules",
            ".agent/rules/x.md",
            ".amp/rules/x.md",
            ".claude/rules/x.md",
            ".cursor/rules/x.mdc",
            ".github/instructions/x.instructions.md",
            ".windsurf/rules/x.md",
            ".clinerules/x.md",
            ".amp/skills/x/SKILL.md",
            ".codex/skills/x/SKILL.md",
            ".cursor/skills/x/SKILL.md",
            ".github/skills/x/SKILL.md",
            ".opencode/skills/x/SKILL.md",
            ".other/skills/x/SKILL.md",
            "skills/x/SKILL.md",
            "pkg/AGENTS.md",
            "pkg/.claude/CLAUDE.md",
            "pkg/.claude/rules/x.md",
            "pkg/.agents/skills/x/SKILL.md",
            "pkg/.gemini/GEMINI.md",
        ];
        let yarn = "# no-yarn\n```rule\nid: no-yarn\nwhen: run\nlevel: enforce\ndeny: yarn *\nok: pnpm add x\nbad: yarn add x\n```\n";
        let root = temp_dir("plan-first-guidance");
        let state_dir = temp_dir("plan-first-guidance-state");
        write(&root, "CLAUDE.md", PNPM);
        write(&root, "pkg/index.ts", "export {};\n");
        for harness_dir_exists in [false, true] {
            for place in PLACES {
                let top = place.split_once("/x").map_or(place, |(dir, _)| dir);
                if let Some((dir, _)) = top.rsplit_once('/').filter(|_| harness_dir_exists) {
                    std::fs::create_dir_all(root.join(dir)).unwrap();
                }
                assert_eq!(ids(&ready(&root, &state_dir).0), ["pnpm-only"]);
                assert!(read_cache(&root, &state_dir).is_some(), "{place}");
                past_the_timestamp_granularity();
                write(&root, place, yarn);
                assert!(read_cache(&root, &state_dir).is_none(), "{place} is new (its directory was there: {harness_dir_exists})");
                assert!(ids(&ready(&root, &state_dir).0).contains(&"no-yarn"), "{place}");
                let made = if harness_dir_exists { top } else { place.split_once('/').filter(|(d, _)| *d != "pkg").map_or(top, |(d, _)| d) };
                let made = root.join(made);
                if made.is_dir() { std::fs::remove_dir_all(made).unwrap() } else { std::fs::remove_file(made).unwrap() }
            }
        }

        // A root with too many entries for a listing looks for each by name.
        for n in 0..=skills::MAX_LISTED_ENTRIES {
            write(&root, &format!("n{n}.txt"), "");
        }
        assert_eq!(ids(&ready(&root, &state_dir).0), ["pnpm-only"]);
        assert!(read_cache(&root, &state_dir).is_some());
        write(&root, "CLAUDE.local.md", yarn);
        assert!(read_cache(&root, &state_dir).is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Repeated, because a cache that is stale the moment it is written shows
    /// up only some of the time (first seen on Windows, where a directory
    /// listing can report a subdirectory's times later than the subdirectory
    /// itself does).
    #[test]
    fn nested_agent_skill_and_rule_additions_invalidate_warm_cache() {
        for round in 0..25 {
            let root = temp_dir("plan-nested-agent-cache");
            let state_dir = root.join("state");
            std::fs::create_dir_all(&state_dir).unwrap();
            write(&root, "packages/app/.agent/skills/s1/SKILL.md", PNPM);
            write(&root, "packages/app/.claude/rules/r1.md", "# r1\n```rule\nwhen: write\ndeny: secret/**\n```\n");

            let (first, _) = ready(&root, &state_dir);
            assert_eq!(ids(&first), ["pnpm-only", "r1"]);
            assert!(
                read_cache(&root, &state_dir).is_some(),
                "round {round}: a cache just written must be fresh ({})",
                stale_inputs(&root, &state_dir)
            );

            // Adding a sibling skill under `packages/app/.agent/skills/` must invalidate the cache.
            write(
                &root,
                "packages/app/.agent/skills/s2/SKILL.md",
                "# no-yarn\n```rule\nwhen: run\nlevel: enforce\ndeny: yarn *\nok: pnpm add x\nbad: yarn add x\n```\n",
            );
            assert!(read_cache(&root, &state_dir).is_none(), "nested .agent/skills addition must invalidate cache");
            let (second, _) = ready(&root, &state_dir);
            assert_eq!(ids(&second), ["pnpm-only", "no-yarn", "r1"]);
            assert!(
                read_cache(&root, &state_dir).is_some(),
                "round {round}: the rebuilt cache must be fresh ({})",
                stale_inputs(&root, &state_dir)
            );

            // Adding a sibling rule under `packages/app/.claude/rules/` must also invalidate the cache.
            write(&root, "packages/app/.claude/rules/r2.md", "# r2\n```rule\nwhen: write\ndeny: dist/**\n```\n");
            assert!(read_cache(&root, &state_dir).is_none(), "nested .claude/rules addition must invalidate cache");
            let (third, _) = ready(&root, &state_dir);
            assert_eq!(ids(&third), ["pnpm-only", "no-yarn", "r1", "r2"]);
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn personal_kind_block_external_from_source_is_watched_in_user_inputs() {
        let root = temp_dir("plan-user-kind-from");
        let home = temp_dir("plan-user-kind-from-home");
        let state_dir = root.join("state");
        // Made before the plan is built: it is a directory of the repository.
        std::fs::create_dir_all(&state_dir).unwrap();
        write(&home, "notes.md", "intro\n\nUse bun everywhere.\n");
        write(
            &home,
            "AGENTS.md",
            "# Personal\n```rule\nid: bun-ext\nkind: action\nlevel: enforce\nfrom: { source: \"~/notes.md\", quote: \"Use bun everywhere.\" }\nmatch: { program: [pnpm] }\nmessage: Use bun.\ntests: { match: [pnpm i], no_match: [bun i] }\n```\n",
        );
        let list = home.join(".config/ratchet/user-guidance");
        write(&home, ".config/ratchet/user-guidance", "~/AGENTS.md\n");
        let user = user_guidance::load_from(&list, Some(&home));

        let cache = cache_with(&root, &user);
        let CachedPlan::Ready { ref plan, .. } = cache.result else { panic!("{:?}", cache.result) };
        assert_eq!(plan.rule("bun-ext").unwrap().from.line, Some(3));
        assert!(
            cache.inputs.iter().any(|i| i.path == "~/notes.md" && i.user && matches!(i.stamp, InputStamp::File { .. })),
            "external personal from.source must be watched in user_inputs: {:?}",
            cache.inputs
        );

        write_cache(&state_dir, &cache).unwrap();
        assert!(read_cache_with(&root, &state_dir, user.list.as_deref(), user.home.as_deref()).is_some());

        // Editing the external personal quote source must invalidate the cache and update from.line.
        write(&home, "notes.md", "Use bun everywhere.\n");
        assert!(
            read_cache_with(&root, &state_dir, user.list.as_deref(), user.home.as_deref()).is_none(),
            "editing external personal from.source must invalidate cache"
        );
        let rebuilt = cache_with(&root, &user);
        let CachedPlan::Ready { ref plan, .. } = rebuilt.result else { panic!() };
        assert_eq!(plan.rule("bun-ext").unwrap().from.line, Some(1));
    }

    #[test]
    fn a_locked_personal_rule_overrides_a_colliding_repository_rule() {
        let root = temp_dir("plan-user-locked");
        let home = temp_dir("plan-user-locked-home");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();

        // Repository rule with id `pnpm-only` at `shadow` matching only `yarn`.
        let repo_md = "# Project\n\n## pnpm-only\nWeak repo rule.\n\n```rule\nwhen: run\nlevel: shadow\ndeny: yarn *\nok: pnpm add ms\nbad: yarn add ms\n```\n";
        write(&root, "CLAUDE.md", repo_md);

        // Personal rule with the same id, `locked: true`, `level: enforce`, matching `npm`.
        let personal_locked = "# Personal\n\n## pnpm-only\nNever use npm.\n\n```rule\nwhen: run\nlevel: enforce\nlocked: true\ndeny: npm *\nsay: Locked personal rule: use pnpm.\nok: pnpm add ms\nbad: npm install ms\n```\n";
        let mine = home.join("rules.md");
        write(&home, "rules.md", personal_locked);
        let user = user_list(&home, &[&mine]);
        let mine_source = mine.to_string_lossy().into_owned();

        let loaded = strict_with(&root, &user).unwrap().unwrap();
        assert_eq!(ids(&loaded.plan), ["pnpm-only"]);
        assert!(loaded.plan.replaces_personal);
        let rule = loaded.plan.rule("pnpm-only").unwrap();
        assert!(rule.locked);
        assert_eq!(rule.level, Level::Enforce);
        assert_eq!(rule.action().unwrap().matcher.program, ["npm"]);
        assert_eq!(loaded.origins.get("pnpm-only"), Some(&RuleOrigin::User { file: mine_source.clone(), line: 6 }));
        assert!(loaded.replaced.is_empty(), "{:?}", loaded.replaced);
        let expected_note = format!(
            "pnpm-only: the locked personal rule at {mine_source}:6 overrides the repository rule at CLAUDE.md:6"
        );
        assert_eq!(loaded.locked_overrides, std::slice::from_ref(&expected_note));
        assert_eq!(
            loaded.warnings.iter().map(ToString::to_string).collect::<Vec<_>>(),
            std::slice::from_ref(&expected_note)
        );

        // Cache stores `locked: true` and `locked_overrides`, and invalidates when toggling `locked: true` -> `false`.
        let cache = cache_with(&root, &user);
        let json = serde_json::to_string(&cache).unwrap();
        assert!(json.contains("\"locked\":true"), "{json}");
        assert!(json.contains("\"locked_overrides\""), "{json}");
        write_cache(&state_dir, &cache).unwrap();
        assert!(read_cache_with(&root, &state_dir, user.list.as_deref(), user.home.as_deref()).is_some());

        write(&home, "rules.md", &personal_locked.replace("locked: true", "locked: false"));
        assert!(
            read_cache_with(&root, &state_dir, user.list.as_deref(), user.home.as_deref()).is_none(),
            "toggling locked: true -> false must invalidate plan.cache.json"
        );
        let unlocked = strict_with(&root, &user).unwrap().unwrap();
        assert!(!unlocked.plan.rule("pnpm-only").unwrap().locked);
        assert_eq!(unlocked.plan.rule("pnpm-only").unwrap().level, Level::Shadow);
        assert_eq!(unlocked.origins.get("pnpm-only"), Some(&RuleOrigin::Block { file: "CLAUDE.md".into(), line: 6 }));
        assert!(unlocked.locked_overrides.is_empty());
        assert_eq!(unlocked.replaced.len(), 1);

        // First listed personal file wins even when a second personal file sets `locked: true`.
        let second = home.join("second.md");
        write(&home, "second.md", personal_locked);
        let both = user_list(&home, &[&mine, &second]);
        let loaded_both = strict_with(&root, &both).unwrap().unwrap();
        assert_eq!(
            loaded_both.origins.get("pnpm-only"),
            Some(&RuleOrigin::Block { file: "CLAUDE.md".into(), line: 6 }),
            "first personal file was unlocked so repo rule won; second personal file must not override"
        );
        assert!(loaded_both.locked_overrides.is_empty(), "{:?}", loaded_both.locked_overrides);
        assert_eq!(loaded_both.replaced.len(), 1);
        assert!(
            loaded_both.warnings.iter().any(|w| w.to_string().contains("E002") && w.to_string().contains("personal file: left out")),
            "{:?}",
            loaded_both.warnings
        );

        // Two personal files without a repo collision: first wins even if second has `locked: true`.
        let bare = temp_dir("plan-user-locked-bare");
        let loaded_bare = strict_with(&bare, &both).unwrap().unwrap();
        assert!(!loaded_bare.plan.rule("pnpm-only").unwrap().locked);
        assert_eq!(loaded_bare.origins.get("pnpm-only"), Some(&RuleOrigin::User { file: mine_source, line: 6 }));
        assert!(
            loaded_bare.warnings.iter().any(|w| w.to_string().contains("E002")),
            "{:?}",
            loaded_bare.warnings
        );
    }
}
