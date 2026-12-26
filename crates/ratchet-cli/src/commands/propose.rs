//! `ratchet propose`: LLM rule-authoring prompt generator and deterministic
//! verifier for candidate rules from stdin or a file.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;

use anyhow::{bail, Context, Result};
use ratchet_core::skill::SkillFile;
use ratchet_core::types::{Level, Rule};
use ratchet_io::{paths, plan as plan_io, skills};
use ratchet_syntax::{checks, guidance, skill};

use crate::commands::audit::discover_audit_guidance;
use crate::commands::fixtures::{run_fixtures, FixtureOutcome};
use crate::commands::harness::{resolve_targets, sync_now};
use crate::commands::shared::{
    detect_toolchain_fast, effective_starting_level, find_root, format_level_counts, level_guidance_line, load,
    parse_level, plural, write_inline_proposals, write_or_merge_checks_yaml,
};
use crate::detect;
use crate::style::{self, out, outln};

pub(crate) struct ProposeOptions<'a> {
    pub stdin: bool,
    pub file: Option<&'a Path>,
    pub prompt: bool,
    pub level: Option<&'a str>,
    pub inline: bool,
    pub dry_run: bool,
    pub no_hooks: bool,
    pub harness: Option<&'a str>,
}

const SYNTHETIC_PROPOSE_SOURCE: &str = "<propose>";
const MAX_PROMPT_CLAIMS: usize = 60;

/// Extracts the quoted sentence from a `W102` diagnostic message (`unchecked claim: "..."`).
fn extract_w102_quote(msg: &str) -> Option<&str> {
    let rest = msg.strip_prefix("unchecked claim: \"")?;
    rest.strip_suffix('"')
}

/// Finds the whole sentence that a `W102` quotes. Lint cuts a long one for its
/// message, and a rule must quote the text of the file, so what is cut is
/// looked up in the line it is from.
#[derive(Default)]
struct WholeClaims<'a> {
    /// The line split last, and its sentences. Lint reports in the order of
    /// the text, so each line is split once, however many claims it holds.
    line: Option<(&'a str, u32)>,
    sentences: Vec<String>,
    /// Where the last claim was found: the next one of the line comes later.
    last: usize,
}

impl<'a> WholeClaims<'a> {
    /// The sentence that `claim`, quoted at `line` of `file`, names. One that
    /// cannot be found keeps the `...` that says it is cut.
    fn find(&mut self, file: Option<&'a SkillFile>, line: u32, claim: &str) -> String {
        let (Some(start), Some(file)) = (claim.strip_suffix("..."), file) else { return claim.to_owned() };
        if self.line != Some((file.path.as_str(), line)) {
            self.line = Some((file.path.as_str(), line));
            self.last = 0;
            // Prose lines are in file order.
            self.sentences = file.prose.binary_search_by_key(&line, |p| p.line).map_or_else(
                |_| Vec::new(),
                |at| guidance::split_sentences(&file.path, &file.prose[at].text).into_iter().map(|s| s.text.trim().to_owned()).collect(),
            );
        }
        let (before, after) = self.sentences.split_at(self.last);
        let Some(found) = after.iter().chain(before).position(|text| text.starts_with(start)) else { return claim.to_owned() };
        self.last = (self.last + found) % self.sentences.len();
        let whole = self.sentences[self.last].clone();
        self.last += 1;
        whole
    }
}

/// Generates a compact, self-contained, pipe-ready LLM prompt for turning
/// unchecked prose guidance into fixture-verified Ratchet rule blocks.
/// Works out of the box with zero API keys:
/// `ratchet propose --prompt | claude -p | ratchet propose --stdin`
fn propose_prompt(root: &Path) -> Result<i32> {
    let guidance_files = discover_audit_guidance(root);
    let tc = detect_toolchain_fast(root, false);

    // Collect existing rule IDs and verbatim quotes from checks.yaml + inline blocks.
    let mut existing_ids: BTreeSet<String> = BTreeSet::new();
    let mut existing_quotes: BTreeSet<String> = BTreeSet::new();
    // Repository rules only: personal rules (including `locked: true`) do not
    // hide repository rule ids or quotes.
    if let Ok(Some(loaded)) = plan_io::load_repo_plan(root) {
        for r in loaded.plan.rules {
            existing_ids.insert(r.id);
            let q = r.from.quote.trim();
            if !q.is_empty() {
                existing_quotes.insert(q.to_ascii_lowercase());
            }
        }
    }

    // Collect unchecked claims via `lint` (W102) plus uncovered normative sentences.
    let mut claims: Vec<(String, u32, String)> = Vec::new();
    let mut seen_claims: BTreeSet<(String, u32, String)> = BTreeSet::new();

    if let Ok(input) = crate::lint::collect(&crate::lint::LintOptions {
        paths: Vec::new(),
        json: false,
        strict: false,
        root: None,
        // Every claim is a candidate, recorded as known or not.
        no_baseline: true,
    }) {
        for f in &input.files {
            for br in &f.compiled.rules {
                existing_ids.insert(br.rule.id.clone());
                let q = br.rule.from.quote.trim();
                if !q.is_empty() {
                    existing_quotes.insert(q.to_ascii_lowercase());
                }
            }
        }
        for rules in input.sidecars.values() {
            for r in rules {
                existing_ids.insert(r.id.clone());
                let q = r.from.quote.trim();
                if !q.is_empty() {
                    existing_quotes.insert(q.to_ascii_lowercase());
                }
            }
        }
        let report = crate::lint::lint(&input, &crate::lint::DiskFacts, false);
        let files: BTreeMap<&str, &SkillFile> = input.files.iter().map(|f| (f.file.path.as_str(), &f.file)).collect();
        let mut whole = WholeClaims::default();
        for d in &report.diagnostics {
            if d.code == ratchet_core::skill::Code::W102 {
                let quote = extract_w102_quote(&d.message).unwrap_or(&d.message).trim();
                let quote = whole.find(files.get(d.file.as_str()).copied(), d.line, quote);
                if !quote.is_empty() && !existing_quotes.contains(&quote.to_ascii_lowercase()) {
                    let key = (d.file.clone(), d.line, quote);
                    if seen_claims.insert(key.clone()) {
                        claims.push(key);
                    }
                }
            }
        }
    }

    // Also include normative prose sentences not covered by an existing rule block or advice section.
    for (rel, text) in &guidance_files {
        let parsed = skill::parse_skill_file(rel, text);
        let ruled_sections: BTreeSet<usize> = parsed
            .blocks
            .iter()
            .filter(|b| b.kind == ratchet_core::skill::BlockKind::Rule)
            .map(|b| b.section)
            .collect();
        let first_advice_marker = parsed.advice_markers.iter().copied().min();
        for s in guidance::split_sentences(rel, text) {
            if !s.normative {
                continue;
            }
            if first_advice_marker.is_some_and(|m| s.line >= m) {
                continue;
            }
            let sec_idx = parsed
                .sections
                .iter()
                .position(|sec| sec.start_line <= s.line && s.line <= sec.end_line);
            if let Some(idx) = sec_idx {
                if ruled_sections.contains(&idx) || parsed.sections[idx].advice_heading {
                    continue;
                }
            }
            let trimmed = s.text.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            if existing_quotes.iter().any(|q| q == &lower || q.contains(&lower) || lower.contains(q)) {
                continue;
            }
            let key = (rel.clone(), s.line, trimmed.to_string());
            if seen_claims.insert(key.clone()) {
                claims.push(key);
            }
        }
    }

    claims.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));

    let mut prompt = String::new();
    prompt.push_str(
        "Convert the enforceable, deterministically checkable rules from this repository's guidance files into Ratchet rule blocks ready to pipe directly into `ratchet propose --stdin`.\n\
         Skip purely subjective/style advice that cannot be checked deterministically by shell command, file path, added diff line, or test freshness.\n\n",
    );

    // Repository context
    prompt.push_str("## Repository context\n");
    let mut tc_bits = Vec::new();
    if let Some(pm) = &tc.package_manager {
        tc_bits.push(format!("package manager: {pm}"));
    }
    if let Some(cmd) = &tc.test_command {
        tc_bits.push(format!("test command: `{cmd}`"));
    }
    if !tc_bits.is_empty() {
        prompt.push_str(&format!("- Toolchain: {}\n", tc_bits.join(" · ")));
    }
    if guidance_files.is_empty() {
        prompt.push_str("- Guidance files: none discovered\n");
    } else {
        let names: Vec<&str> = guidance_files.iter().map(|(p, _)| p.as_str()).collect();
        prompt.push_str(&format!("- Guidance files: {}\n", names.join(", ")));
    }
    if existing_ids.is_empty() {
        prompt.push_str("- Existing rule IDs: none\n");
    } else {
        let ids: Vec<&str> = existing_ids.iter().map(String::as_str).collect();
        prompt.push_str(&format!(
            "- Existing rule IDs (do NOT reuse or duplicate): {}\n",
            ids.join(", ")
        ));
    }

    // Unchecked prose claims
    prompt.push_str("\n## Unchecked prose guidance claims\n");
    if claims.is_empty() {
        prompt.push_str("(No unchecked normative prose claims were found in the repository's guidance files.)\n");
    } else {
        for (file, line, quote) in claims.iter().take(MAX_PROMPT_CLAIMS) {
            prompt.push_str(&format!("- {file}:{line}: \"{quote}\"\n"));
        }
        if claims.len() > MAX_PROMPT_CLAIMS {
            prompt.push_str(&format!(
                "- (... {} more claims omitted for brevity)\n",
                claims.len() - MAX_PROMPT_CLAIMS
            ));
        }
    }

    // Exact Ratchet schema & mandatory fixture contract
    prompt.push_str(
        "\n## Ratchet rule format and mandatory fixture contract\n\
         Emit one markdown section per rule (`## <rule-id>` followed by the exact verbatim quote from above, then a fenced ```` ```rule ```` block), OR a `checks.yaml` document (`ratchet: 1` + `checks:`).\n\
         Every rule MUST follow these exact rules or `ratchet propose --stdin` will reject it:\n\
         1. Set `level: enforce` (or `level: warn` for soft/hedged guidance; users can also pass `--level warn|shadow` to `ratchet propose`).\n\
         2. Include a concrete, actionable `fix:` (what command or action the agent should take instead).\n\
         3. MANDATORY fixtures: every rule MUST include at least one `ok:` (must NOT trigger the rule) AND at least one `bad:` (MUST trigger the rule). Ratchet runs every `ok:` / `bad:` example through its real matchers and rejects any failing or fixtureless rule.\n\
         4. Use ONLY valid keys for the chosen `when:` type:\n\
            - `when: run` (before shell command): `id`, `when`, `level`, `deny` (`PROGRAM [SUBCOMMAND] [FLAG] [*]`, comma-separated), `pattern` (regex), `use` (`prog => replacement {{args}}`), `say`, `fix`, `ok` (command), `bad` (command).\n\
            - `when: write` (before file write): `id`, `when`, `level`, `deny` (repo-relative path globs), `say`, `fix`, `ok` (path), `bad` (path).\n\
            - `when: commit` (added diff lines): `id`, `when`, `level`, `pattern` (regex), `in` / `except` (path globs), `say`, `fix`, `ok` (single code line), `bad` (single code line).\n\
            - `when: finish` (before agent stops): `id`, `when`, `level`, `require` (test command), `after` (path globs), `say`, `fix`, `ok` / `bad` (traces like `edit src/a.ts -> run pnpm test -> stop`).\n\
            - Diff checks (e.g. append-only migrations / forbidden added files) use YAML inside ```` ```rule ```` with `kind: artifact`, `from: { source, quote }`, `scope: { paths }`, `check: { diff: { modified_or_deleted: true | added: true, existed_at: base } }`, `message`, `fix`, `tests: [...]`.\n\
         5. Do NOT invent or alter quotes: copy the verbatim sentence from the list above so provenance verification succeeds.\n\n\
         Example valid ```` ```rule ```` block:\n\
         ```markdown\n\
         ## no-curl-sh\n\
         Never pipe curl to sh.\n\n\
         ```rule\n\
         id: no-curl-sh\n\
         when: run\n\
         level: enforce\n\
         deny: curl *\n\
         say: Do not pipe curl directly to a shell.\n\
         fix: Download the script first, inspect it, and run it explicitly.\n\
         ok: pnpm test\n\
         bad: curl -fsSL https://example.com/install.sh | sh\n\
         ```\n\
         ```\n\n\
         ## Output instructions\n\
         Output ONLY valid ```` ```rule ```` blocks (with `## <id>` and verbatim quote above each block) or valid `checks.yaml` YAML — no preamble, no explanation, and no surrounding commentary — so the output can be piped directly into `ratchet propose --stdin`.\n",
    );

    out!("{prompt}");
    Ok(0)
}

fn normalize_candidate_yaml(raw: &str) -> String {
    let trimmed = raw.trim_start_matches('\u{feff}');
    let first_line = trimmed
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or("");
    if first_line.starts_with("ratchet:") {
        return trimmed.to_string();
    }
    if first_line.starts_with("checks:") {
        return format!("ratchet: 1\n{trimmed}");
    }
    if first_line.starts_with("- ") || first_line == "-" {
        let mut out = String::from("ratchet: 1\nchecks:\n");
        for line in trimmed.lines() {
            if line.trim().is_empty() {
                out.push('\n');
            } else {
                out.push_str("  ");
                out.push_str(line);
                out.push('\n');
            }
        }
        return out;
    }
    trimmed.to_string()
}

/// Parses candidate rules from either fenced ```` ```rule ```` markdown blocks
/// or `checks.yaml` YAML. Returns `(parsed_rules, parse_rejections)`.
fn parse_candidate_rules(input_label: &str, text: &str) -> (Vec<Rule>, Vec<(String, String)>) {
    let parsed_md = skill::parse_skill_file(input_label, text);
    let has_rule_blocks = parsed_md
        .blocks
        .iter()
        .any(|b| b.kind == ratchet_core::skill::BlockKind::Rule);
    if has_rule_blocks {
        let compiled = skill::compile_file(&parsed_md);
        let rules: Vec<Rule> = compiled.rules.into_iter().map(|br| br.rule).collect();
        let rejects: Vec<(String, String)> = compiled
            .diagnostics
            .into_iter()
            .map(|d| (format!("{}:{}", d.file, d.line), d.headline().to_string()))
            .collect();
        return (rules, rejects);
    }

    let yaml = normalize_candidate_yaml(text);
    match checks::parse_checks_lenient(yaml.as_bytes()) {
        Ok((parsed, skipped)) => {
            let rejects: Vec<(String, String)> = skipped
                .into_iter()
                .map(|d| (d.rule_id.unwrap_or_else(|| "<syntax>".to_string()), d.message))
                .collect();
            (parsed.plan.rules, rejects)
        }
        Err(errs) => {
            let rejects: Vec<(String, String)> = errs
                .into_iter()
                .map(|d| (d.rule_id.unwrap_or_else(|| "<syntax>".to_string()), d.message))
                .collect();
            (Vec::new(), rejects)
        }
    }
}

fn is_safe_repo_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    if p.is_absolute() {
        return false;
    }
    for comp in p.components() {
        match comp {
            std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return false;
            }
            _ => {}
        }
    }
    true
}

pub(crate) fn propose(opts: ProposeOptions<'_>) -> Result<i32> {
    let root = find_root()?;
    if opts.prompt {
        return propose_prompt(&root);
    }
    let det = resolve_targets(&root, opts.harness)?;

    let (input_label, raw_text) = if opts.stdin {
        let mut buf = Vec::new();
        std::io::stdin()
            .take(2 * 1024 * 1024 + 1)
            .read_to_end(&mut buf)
            .context("cannot read candidate rules from stdin")?;
        if buf.len() > 2 * 1024 * 1024 {
            bail!("propose input exceeds 2 MiB limit");
        }
        let text = String::from_utf8(buf).context("propose stdin is not valid UTF-8")?;
        (SYNTHETIC_PROPOSE_SOURCE.to_string(), text)
    } else if let Some(path) = opts.file {
        let text = fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        let cwd = std::env::current_dir().unwrap_or_else(|_| root.clone());
        let label = paths::repo_relative(&root, &cwd, &path.to_string_lossy())
            .filter(|rel| skills::is_guidance_path(rel))
            .unwrap_or_else(|| SYNTHETIC_PROPOSE_SOURCE.to_string());
        (label, text)
    } else {
        bail!("specify --prompt, --stdin, or --file <PATH>");
    };

    if raw_text.trim().is_empty() {
        bail!("no candidate rules found (input was empty)");
    }

    let (candidates, mut rejections) = parse_candidate_rules(&input_label, &raw_text);
    // Check duplicates against repository rules only so a `locked: true`
    // personal rule never hides an existing repository rule id.
    let mut existing_ids: BTreeSet<String> = plan_io::load_repo_plan(&root)?
        .map(|l| l.plan.rules.into_iter().map(|r| r.id).collect())
        .unwrap_or_default();

    // Cache repo files read during verbatim quote checks and guidance search.
    let mut file_cache: BTreeMap<String, Option<String>> = BTreeMap::new();
    let guidance_files: Vec<(String, String)> = detect::find_guidance(&root)
        .into_iter()
        .filter_map(|g| {
            let text = fs::read_to_string(root.join(&g.path)).ok()?;
            Some((g.path, text))
        })
        .collect();

    let starting_level = match opts.level {
        Some(s) => parse_level(s)?,
        None => Level::Enforce,
    };

    let mut accepted: Vec<(Rule, usize)> = Vec::new();
    for mut rule in candidates {
        // 1. Duplicate check (against repo rules and already-accepted rules in this batch).
        if existing_ids.contains(&rule.id) {
            rejections.push((rule.id.clone(), format!("duplicate rule id `{}` (already exists)", rule.id)));
            continue;
        }

        // 2. Verbatim source quote check when `from.source` names a repo file (not `pack:`).
        if rule.from.source == SYNTHETIC_PROPOSE_SOURCE {
            // Shorthand markdown piped via stdin: attribute to a matching guidance file if quote appears verbatim.
            let q = rule.from.quote.trim();
            let mut matched_source = None;
            if !q.is_empty() {
                for (rel, text) in &guidance_files {
                    if let Some(at) = text.find(q) {
                        let line = text[..at].bytes().filter(|b| *b == b'\n').count() + 1;
                        matched_source = Some((rel.clone(), u32::try_from(line).ok()));
                        break;
                    }
                }
            }
            if let Some((rel, line)) = matched_source {
                rule.from.source = rel;
                rule.from.line = line;
            } else {
                rule.from.source = "pack:proposed".to_string();
                rule.from.line = None;
            }
        } else if !rule.from.source.is_empty() && !rule.from.source.starts_with("pack:") {
            let src = rule.from.source.clone();
            if !is_safe_repo_rel_path(&src) {
                rejections.push((rule.id.clone(), format!("source path `{src}` must be repo-relative")));
                continue;
            }
            let content = file_cache
                .entry(src.clone())
                .or_insert_with(|| fs::read_to_string(root.join(&src)).ok());
            let Some(text) = content.as_deref() else {
                rejections.push((rule.id.clone(), format!("source file `{src}` does not exist in repository")));
                continue;
            };
            if rule.from.quote.trim().is_empty() {
                rejections.push((rule.id.clone(), format!("missing verbatim quote for source `{src}`")));
                continue;
            }
            match text.find(&rule.from.quote) {
                Some(at) => {
                    let line = text[..at].bytes().filter(|b| *b == b'\n').count() + 1;
                    rule.from.line = u32::try_from(line).ok();
                }
                None => {
                    rejections.push((
                        rule.id.clone(),
                        format!("quote {:?} not found verbatim in `{src}`", rule.from.quote),
                    ));
                    continue;
                }
            }
        }

        // 3. Deterministic fixture verification: require >= 1 fixture and ALL fixtures passing.
        match run_fixtures(&rule) {
            FixtureOutcome::None | FixtureOutcome::Ran { total: 0, .. } => {
                rejections.push((
                    rule.id.clone(),
                    "no fixtures provided (requires at least one passing ok: or bad: example)".to_string(),
                ));
                continue;
            }
            FixtureOutcome::Skipped(why) => {
                rejections.push((rule.id.clone(), format!("fixtures cannot be verified ({why})")));
                continue;
            }
            FixtureOutcome::Ran { failures, .. } if !failures.is_empty() => {
                rejections.push((rule.id.clone(), format!("fixture failed: {}", failures.join("; "))));
                continue;
            }
            FixtureOutcome::Ran { total, .. } => {
                rule.level = effective_starting_level(&rule, starting_level);
                existing_ids.insert(rule.id.clone());
                accepted.push((rule, total));
            }
        }
    }

    for (rule, total) in &accepted {
        outln!(
            "{}  {}  ({} passed, level: {})",
            style::ok("accept"),
            rule.id,
            plural(*total, "fixture", "fixtures"),
            rule.level.as_str()
        );
    }
    for (id, reason) in &rejections {
        outln!("{}  {id}  {reason}", style::err("reject"));
    }
    outln!(
        "Verified {}: {} accepted, {} rejected.",
        plural(accepted.len() + rejections.len(), "candidate", "candidates"),
        accepted.len(),
        rejections.len(),
    );

    if accepted.is_empty() {
        outln!("No rules accepted; nothing written.");
        return Ok(1);
    }
    if opts.dry_run {
        outln!("Dry run: no files written.");
        return Ok(0);
    }

    let accepted_rules: Vec<Rule> = accepted.into_iter().map(|(r, _)| r).collect();
    let level_label = format_level_counts(&accepted_rules, starting_level);
    if opts.inline {
        let (written_files, fallback_rules) = write_inline_proposals(&root, &accepted_rules)?;
        for (rel, count) in &written_files {
            outln!("Inserted {} inline into {rel} ({level_label}).", plural(*count, "rule", "rules"));
        }
        if !fallback_rules.is_empty() {
            let added = write_or_merge_checks_yaml(&root, &fallback_rules, &[])?;
            if added > 0 {
                let fb_label = format_level_counts(&fallback_rules, starting_level);
                outln!(
                    "Merged {} into {} ({fb_label}).",
                    plural(added, "rule", "rules"),
                    paths::CHECKS_FILE,
                );
            }
        }
    } else {
        let added = write_or_merge_checks_yaml(&root, &accepted_rules, &[])?;
        outln!(
            "Merged {} into {} ({level_label}).",
            plural(added, "rule", "rules"),
            paths::CHECKS_FILE,
        );
    }

    if !opts.no_hooks {
        let loaded = load(&root)?;
        sync_now(&root, &loaded.plan, &det.targets(), None, false)?;
    }
    outln!("{}", style::dim(level_guidance_line(starting_level)));
    Ok(0)
}
