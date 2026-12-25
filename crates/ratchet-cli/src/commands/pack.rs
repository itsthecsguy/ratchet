//! `ratchet add`: install curated starter packs into checks.yaml or inline blocks.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use ratchet_core::artifact::line_rule_matches;
use ratchet_core::types::{ArtifactCheck, Fixtures, Level, Rule, RuleSpec};
use ratchet_io::{paths, plan as plan_io, skills, state};
use ratchet_syntax::{checks, skill};

use crate::catalogue;
use crate::commands::harness::{resolve_targets, sync_now};
use crate::commands::shared::{apply_starting_level, detect_toolchain_fast, find_root, parse_level, plural};
use crate::style::outln;

fn default_inline_guidance_file(root: &Path) -> String {
    for candidate in ["CLAUDE.md", "AGENTS.md", "GEMINI.md"] {
        if root.join(candidate).is_file() {
            return candidate.to_string();
        }
    }
    "CLAUDE.md".to_string()
}

fn append_inline_pack_rules(root: &Path, target_rel: &str, rules: &[Rule]) -> Result<()> {
    let abs = root.join(target_rel);
    let existing = match fs::read_to_string(&abs) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", abs.display())),
    };
    let ending = if existing.contains("\r\n") { "\r\n" } else { "\n" };
    let mut updated = existing.clone();
    if !updated.is_empty() {
        if !updated.ends_with('\n') {
            updated.push_str(ending);
        }
        if !updated.ends_with("\n\n") && !updated.ends_with("\r\n\r\n") {
            updated.push_str(ending);
        }
    }
    for (idx, rule) in rules.iter().enumerate() {
        if idx > 0 {
            updated.push_str(ending);
        }
        updated.push_str(&format!("## {}{ending}", rule.id));
        if !rule.from.quote.trim().is_empty() {
            updated.push_str(rule.from.quote.trim());
            updated.push_str(ending);
            updated.push_str(ending);
        }
        let block = skill::render_rule_block(rule, Some(&rule.id));
        for line in block.lines() {
            updated.push_str(line);
            updated.push_str(ending);
        }
    }
    let parsed = skill::parse_skill_file(target_rel, &updated);
    let compiled = skill::compile_file(&parsed);
    if let Some(err) = compiled.diagnostics.first() {
        bail!(
            "internal error: generated inline rule blocks in {target_rel} did not compile ({}); nothing written",
            err.headline()
        );
    }
    if let Some(dir) = abs.parent() {
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    state::write_through_link(&abs, updated.as_bytes())
        .with_context(|| format!("cannot write {}", abs.display()))?;
    Ok(())
}

/// Is `have` a line check that finds none of the bad examples of `new`, a
/// line check with the same id? Then it checks another language's code, and
/// `new` is not there yet. One that finds some is a version of `new`, which
/// may have been edited.
fn checks_other_code(have: &Rule, new: &Rule) -> bool {
    let is_line = |r: &Rule| matches!(r.spec, RuleSpec::Artifact(ArtifactCheck::Line(_)));
    let Fixtures::Snippets { invalid, .. } = &new.tests else { return false };
    is_line(have) && is_line(new) && !invalid.iter().any(|bad| line_rule_matches(have, bad))
}

pub(crate) fn add_pack(
    pack: Option<&str>,
    list: bool,
    level: Option<&str>,
    inline: Option<&str>,
    no_hooks: bool,
    harness: Option<&str>,
) -> Result<i32> {
    if list {
        let packs = catalogue::list_starter_packs();
        let w = packs.iter().map(|p| p.id.len()).max().unwrap_or(0);
        for p in packs {
            outln!("  {:w$}  {}  [{}]", p.id, p.summary, p.rule_ids.join(", "));
        }
        return Ok(0);
    }
    let pack_name =
        pack.ok_or_else(|| anyhow!("specify a pack name, or run `ratchet add --list` to see available packs"))?;
    let level = match level {
        Some(s) => parse_level(s)?,
        None => Level::Enforce,
    };
    let root = find_root()?;
    let det = resolve_targets(&root, harness)?;
    let tc = detect_toolchain_fast(&root, false);
    let Some(mut pack_rules) = catalogue::build_starter_pack(pack_name, &tc) else {
        let names: Vec<&str> = catalogue::list_starter_packs().into_iter().map(|p| p.id).collect();
        bail!("unknown pack `{pack_name}`. Available packs: {}", names.join(", "));
    };
    if pack_rules.is_empty() {
        bail!("pack `{pack_name}` produced no checks for this repository's toolchain");
    }
    apply_starting_level(&mut pack_rules, level);

    let checks_file = paths::checks_path(&root);
    let mut existing_sidecar: Vec<Rule> = if checks_file.exists() {
        let bytes = fs::read(&checks_file).with_context(|| format!("cannot read {}", checks_file.display()))?;
        checks::parse_checks(&bytes)
            .map_err(|errs| {
                anyhow!(
                    "{} does not parse: {}",
                    paths::CHECKS_FILE,
                    errs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; ")
                )
            })?
            .plan
            .rules
    } else {
        Vec::new()
    };

    // Repository rules only, so that a `locked: true` personal rule never hides an existing repo id. A
    // rule file that does not load stops here: its ids are not known, and its rules would be written twice.
    let existing: BTreeMap<String, Rule> = plan_io::load_repo_plan(&root)?
        .map(|loaded| loaded.plan.rules)
        .unwrap_or_default()
        .into_iter()
        .map(|r| (r.id.clone(), r))
        .collect();

    let mut added = Vec::new();
    let mut skipped = Vec::new();
    for mut r in pack_rules {
        // `no-skipped-tests` of `ts-hygiene` is not that of `py-hygiene`.
        if existing.get(&r.id).is_some_and(|have| checks_other_code(have, &r)) {
            r.id = format!("{}-{}", r.id, pack_name.trim_end_matches("-hygiene"));
        }
        if existing.contains_key(&r.id) {
            skipped.push(r.id);
        } else {
            added.push(r);
        }
    }

    if added.is_empty() {
        outln!("All checks from pack `{pack_name}` are already present ({}).", skipped.join(", "));
        return Ok(0);
    }

    let added_ids: Vec<String> = added.iter().map(|r| r.id.clone()).collect();
    let dest_label: String;
    if let Some(target_arg) = inline {
        let target_rel = if target_arg.is_empty() {
            default_inline_guidance_file(&root)
        } else {
            let slashes = if Path::new(target_arg).is_absolute() { target_arg.to_string() } else { target_arg.replace('\\', "/") };
            paths::repo_relative(&root, &root, &slashes)
                .ok_or_else(|| anyhow!("inline target `{target_arg}` is outside the repository"))?
        };
        paths::refuse_link_out(&root, &target_rel)?;
        append_inline_pack_rules(&root, &target_rel, &added)?;
        if !skills::is_guidance_path(&target_rel) {
            outln!("note: `{target_rel}` is not in Ratchet's default scanned guidance paths (CLAUDE.md, AGENTS.md, GEMINI.md, .claude/rules/*.md, .agents/rules/*.md, .agent/rules/*.md, SKILL.md).");
        }
        dest_label = target_rel;
    } else {
        existing_sidecar.extend(added);
        let text = checks::render_checks(&existing_sidecar, &[]);
        if let Err(errors) = checks::parse_checks(text.as_bytes()) {
            let list: Vec<String> = errors.iter().map(|e| e.to_string()).collect();
            bail!("internal error: generated checks.yaml does not validate ({}); nothing written", list.join("; "));
        }
        paths::refuse_link_out(&root, paths::CHECKS_FILE)?;
        if let Some(dir) = checks_file.parent() {
            fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        }
        state::write_through_link(&checks_file, text.as_bytes())
            .with_context(|| format!("cannot write {}", checks_file.display()))?;
        dest_label = paths::CHECKS_FILE.to_string();
    }

    outln!(
        "Added {} from `{pack_name}` to {dest_label} (level: {}): {}.",
        plural(added_ids.len(), "check", "checks"),
        level.as_str(),
        added_ids.join(", "),
    );
    if !skipped.is_empty() {
        outln!("Skipped already-present checks: {}.", skipped.join(", "));
    }
    if pack_name == "package-manager" && !added_ids.iter().chain(&skipped).any(|id| id.ends_with("-only")) {
        outln!("note: no lockfile or `packageManager` field names one package manager this pack knows, so no check says which one to use.");
    }
    if !no_hooks {
        if let Some(loaded) = plan_io::load_plan(&root)? {
            sync_now(&root, &loaded.plan, &det.targets(), None, false)?;
        }
    }
    if level < Level::Enforce {
        outln!("Next: `ratchet test` verifies fixtures; `ratchet status` tracks hits; `ratchet promote <id> --to warn|ask|enforce` raises enforcement.");
    } else {
        outln!("Next: `ratchet test` verifies fixtures; `ratchet status` tracks prevented mistakes. Downgrade any rule: `ratchet demote <id> --to warn|shadow --reason \"...\"` (or `ratchet wrong <id>`).");
    }
    Ok(0)
}
