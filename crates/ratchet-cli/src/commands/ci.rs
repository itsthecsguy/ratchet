//! `ratchet git-hook`, `ratchet ci`, and `ratchet lint` orchestration.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use ratchet_io::{git, githook, paths, plan as plan_io, state};

use crate::commands::check;
use crate::commands::harness::Manifest;
use crate::commands::shared::{find_root, plural};
use crate::style::{self, errln, out, outln};
use crate::{CiAction, GitHookAction};

pub(crate) const CI_WORKFLOW_FILE: &str = ".github/workflows/ratchet.yml";

/// The workflow installs the release this binary came from (`RATCHET_VERSION`
/// and the installer of the same tag), so a later release cannot change what
/// CI runs. It installs into the job's own temporary directory every run, so
/// a `ratchet` the runner already has is not what runs. The installer has
/// `gh` verify the archive's build provenance: `gh` needs a token for that,
/// and `RATCHET_REQUIRE_ATTESTATION` fails the step when the check could not
/// be made, where the installer would otherwise go on with the checksum
/// alone. The installer is downloaded to a file and then run, so a failed
/// download fails the step (`bash -e` has no pipefail). `check --ci` compares
/// against a pull request's base, so it only runs for pull requests, and it
/// never fetches. The checkout brings the merge commit of the pull request
/// and its parents (`fetch-depth: 2`), and `ratchet ci fetch` what the check
/// needs besides: see `ci_fetch`. The checkout keeps the job's token out of
/// the workspace's git config (`persist-credentials: false`), so the step
/// that fetches hands it to git for that step alone, by the environment: no
/// rule and no file of the pull request runs in it. Beside it only the
/// Install step has the token. The helper answers for the GitHub server only.
/// The empty one before it takes away the helpers of the runner's own
/// configuration, which may keep a login that worked (`store`), and
/// `proactiveAuth` (git 2.46) sends the login with the first request, as the
/// checkout does: a public repository never asks for one.
/// The checkout action is pinned to a commit for the same reason the
/// installer is pinned to a tag.
const CI_WORKFLOW_JOB: &str = concat!(
    "\
name: Ratchet

on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  attestations: read

jobs:
  ratchet:
    name: Lint, test & check rules
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 2
          persist-credentials: false

      # A fresh install into this job's temporary directory, whatever
      # `ratchet` the runner has. `gh` verifies the build provenance of the
      # archive with the job's token, and the step fails if it cannot.
      - name: Install ratchet
        env:
          RATCHET_VERSION: v",
    env!("CARGO_PKG_VERSION"),
    "
          RATCHET_REQUIRE_ATTESTATION: \"1\"
          GH_TOKEN: ${{ github.token }}
        run: |
          export RATCHET_INSTALL_DIR=\"$RUNNER_TEMP/ratchet-bin\"
          curl -fsSL \"https://raw.githubusercontent.com/itsthecsguy/ratchet/$RATCHET_VERSION/scripts/install.sh\" -o \"$RUNNER_TEMP/install-ratchet.sh\"
          sh \"$RUNNER_TEMP/install-ratchet.sh\"
          echo \"$RATCHET_INSTALL_DIR\" >> \"$GITHUB_PATH\"
          \"$RATCHET_INSTALL_DIR/ratchet\" --version

      - name: Lint guidance files
        run: ratchet lint --format github

      - name: Verify rule examples
        run: ratchet test

"
);

const CI_WORKFLOW_FETCH: &str = r#"      # The checkout has two levels of commits. This adds the tip of the base
      # branch, and the whole history where the check needs more than that.
      - name: Fetch the base of the pull request
        if: github.event_name == 'pull_request'
        env:
          GH_TOKEN: ${{ github.token }}
          GIT_CONFIG_COUNT: "3"
          GIT_CONFIG_KEY_0: credential.${{ github.server_url }}.helper
          GIT_CONFIG_VALUE_0: ""
          GIT_CONFIG_KEY_1: credential.${{ github.server_url }}.helper
          GIT_CONFIG_VALUE_1: '!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f'
          GIT_CONFIG_KEY_2: http.${{ github.server_url }}/.proactiveAuth
          GIT_CONFIG_VALUE_2: basic
        run: ratchet ci fetch

"#;

const CI_WORKFLOW_CHECK: &str = r#"      - name: Check PR diff and no-weaken policy
        if: github.event_name == 'pull_request'
        run: ratchet check --ci
"#;

/// The workflow for the repository at `root`. A rule that runs a command may
/// read the history, so every pull request would have `ratchet ci fetch`
/// bring all of it. The checkout does that in less time: git servers take
/// longer to complete a short clone than to make a full one. Rules that
/// cannot be read count as such.
fn ci_workflow(root: Option<&Path>) -> String {
    let plan = root.map_or(Ok(None), plan_io::load_repo_plan);
    if plan.map_or(true, |loaded| loaded.is_some_and(|l| check::runs_commands(&l.plan))) {
        let job = CI_WORKFLOW_JOB
            .replace("fetch-depth: 2\n", "fetch-depth: 0 # a rule runs a command, which may read the history\n");
        return job + CI_WORKFLOW_CHECK;
    }
    [CI_WORKFLOW_JOB, CI_WORKFLOW_FETCH, CI_WORKFLOW_CHECK].concat()
}

pub(crate) fn git_hook_install(root: &Path, force: bool) -> Result<i32> {
    let state_dir = paths::state_dir(root);
    let mut manifest = Manifest::load(&state_dir);
    match githook::install_pre_commit(root, force)? {
        githook::InstallOutcome::Installed { path, created } => {
            manifest.git_hook_installed = true;
            if created {
                manifest.git_hook_created = true;
            }
            manifest.save(&state_dir);
            outln!(
                "{} git pre-commit hook in {}.",
                if created { "Installed" } else { "Updated" },
                path.display(),
            );
        }
        githook::InstallOutcome::AlreadyInstalled { path } => {
            if !manifest.git_hook_installed {
                manifest.git_hook_installed = true;
                manifest.save(&state_dir);
            }
            outln!("Git pre-commit hook already installed in {}.", path.display());
        }
        githook::InstallOutcome::SkippedExternalManager { manager, snippet } => {
            outln!("Detected external hook manager `{manager}`; pre-commit hook not modified.");
            outln!("Add this to your {manager} pre-commit hook (or re-run with --force):");
            outln!("  {snippet}");
        }
        // Setup and init go on with the rest.
        githook::InstallOutcome::SkippedOtherLanguage { message } => {
            errln!("ratchet: {message}");
            return Ok(2);
        }
    }
    Ok(0)
}

fn git_hook_uninstall(root: &Path) -> Result<i32> {
    let state_dir = paths::state_dir(root);
    let mut manifest = Manifest::load(&state_dir);
    let created = manifest.git_hook_created;
    let removed = githook::uninstall_pre_commit(root, created)?;
    if manifest.git_hook_installed || manifest.git_hook_created {
        manifest.git_hook_installed = false;
        manifest.git_hook_created = false;
        manifest.save(&state_dir);
    }
    if removed {
        outln!("Removed Ratchet pre-commit hook block.");
    } else {
        outln!("No Ratchet pre-commit hook block installed.");
    }
    Ok(0)
}

fn git_hook_status(root: &Path) -> Result<i32> {
    let hook_path = githook::resolve_hooks_dir(root)?.join("pre-commit");
    match githook::status_pre_commit(root)? {
        githook::GitHookStatus::Installed => {
            outln!("git pre-commit hook: installed ({})", hook_path.display());
        }
        githook::GitHookStatus::NotInstalled => {
            outln!("git pre-commit hook: not installed (run `ratchet git-hook install`)");
        }
        githook::GitHookStatus::ExternalManager(manager) => {
            outln!("git pre-commit hook: not installed (external manager `{manager}` detected)");
            outln!("  snippet: {}", githook::HOOK_SNIPPET);
        }
    }
    Ok(0)
}

pub(crate) fn git_hook_cmd(action: GitHookAction) -> Result<i32> {
    let root = find_root()?;
    match action {
        GitHookAction::Install { force } => git_hook_install(&root, force),
        GitHookAction::Uninstall => git_hook_uninstall(&root),
        GitHookAction::Status => git_hook_status(&root),
    }
}

pub(crate) fn ci_init_in(root: &Path, force: bool, skip_existing: bool) -> Result<i32> {
    let path = root.join(CI_WORKFLOW_FILE);
    if path.exists() && !force {
        if skip_existing {
            outln!("{CI_WORKFLOW_FILE} already exists; skipped (run `ratchet ci init --force` to overwrite).");
            return Ok(0);
        }
        bail!("{CI_WORKFLOW_FILE} already exists; pass --force to overwrite");
    }
    paths::refuse_link_out(root, CI_WORKFLOW_FILE)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    }
    state::write_atomic(&path, ci_workflow(Some(root)).as_bytes())
        .with_context(|| format!("cannot write {}", path.display()))?;
    outln!("Wrote {CI_WORKFLOW_FILE}. Commit this file.");
    Ok(0)
}

pub(crate) fn ci_cmd(action: CiAction) -> Result<i32> {
    match action {
        CiAction::Init { print: true, .. } => {
            out!("{}", ci_workflow(find_root().ok().as_deref()));
            Ok(0)
        }
        CiAction::Init { print: false, force } => {
            let root = find_root()?;
            ci_init_in(&root, force, false)
        }
        CiAction::Fetch => match ci_fetch(&find_root()?) {
            Ok(()) => Ok(0),
            Err(e) => {
                errln!("ratchet ci fetch: {e:#}");
                Ok(check::EXIT_COULD_NOT_EVALUATE)
            }
        },
    }
}

/// Makes a short checkout as good as a full one for `check --ci`.
///
/// `check --ci` compares with the merge-base of the target branch and HEAD.
/// When the tip of that branch is in the history of HEAD, it is that
/// merge-base, however much of the history is there: this is the merge
/// commit GitHub makes for a pull request, whose first parent is the tip.
/// Then the tip is all there is to fetch. When the branch moved on since, the
/// first parent still is the merge-base, but it takes the history to know:
/// see `starts_at_first_parent`. In every other case (the branch was
/// rewritten, the job checked out something else, no variable names a
/// target) the whole history is fetched, as `fetch-depth: 0` does, and
/// `check --ci` finds the base in it. So it is for a rule that runs a
/// command: the command may read the history itself (`git log`). In a large
/// repository this takes longer than a checkout with `fetch-depth: 0`, so
/// `ci init` writes that where a rule runs a command already.
fn ci_fetch(root: &Path) -> Result<()> {
    let shallow = git::is_shallow_repo(root);
    let why = match check::target_branch() {
        None => "no variable names the target branch of a change".to_owned(),
        Some(branch) => match fetch_tip(root, &branch) {
            Some(tip) => {
                let deadline = Instant::now() + Duration::from_secs(120);
                // Rules that cannot be read may run a command.
                let commands = |rev| check::rules_at(root, rev, deadline).map_or(true, |runs| runs == Some(true));
                if commands(tip.as_str()) || commands("HEAD") {
                    let hint = if shallow { "; with `fetch-depth: 0` the checkout brings it in less time" } else { "" };
                    format!("a rule runs a command, which may read it{hint}")
                } else if git::is_ancestor(root, &tip, "HEAD", deadline).unwrap_or(false) {
                    outln!("ratchet ci fetch: this change starts at the tip of {branch}; no more history is needed.");
                    return Ok(());
                } else if shallow && starts_at_first_parent(root, &branch, &tip, deadline).unwrap_or(false) {
                    outln!(
                        "ratchet ci fetch: {branch} moved on after this merge commit was made; origin/{branch} is set to the commit it was made on, and no more history is needed."
                    );
                    return Ok(());
                } else {
                    format!("this checkout does not start at the tip of {branch}")
                }
            }
            None => format!("the tip of {branch} could not be fetched by itself"),
        },
    };
    outln!("ratchet ci fetch: fetching the whole history ({why}).");
    // In a CI job a tag is what `origin` says. In a clone someone works in, a
    // tag of their own stays: git refuses to move it, and `-q` keeps that to
    // itself.
    let (force, note) = if std::env::var_os("CI").is_some_and(|v| !v.is_empty()) {
        ("+", "")
    } else {
        ("", " (a tag that differs from the one at origin is moved only where `CI` is set)")
    };
    let mut refspecs = vec!["+refs/heads/*:refs/remotes/origin/*".to_owned(), format!("{force}refs/tags/*:refs/tags/*")];
    if shallow {
        // Only what is asked for gets its history, and the commits of a pull
        // request are on no branch of the repository.
        let head = git::head(root, Instant::now() + Duration::from_secs(120))?.context("the checkout has no commit")?;
        refspecs.push(head);
    }
    fetch_with_retries(root, shallow.then_some("--unshallow"), &refspecs)
        .with_context(|| format!("the history `ratchet check --ci` needs could not be fetched{note}"))
}

/// Whether the first parent of the merge commit in this short checkout is
/// the merge-base of `branch` and HEAD, as it is when `branch` only moved on
/// to `tip`. Then `origin/<branch>` is set to it, and `check --ci` finds the
/// base it finds in a full clone, where that name is the tip.
///
/// Git gives the answer from all commits of both sides, without their files:
/// the one a full clone gives, for a small part of the bytes. It is not asked
/// for where the check needs more than these commits: a rule that runs a
/// command may read the history (the caller knows of those at `tip` and at
/// HEAD), and rules `branch` got since count where its older commit has none.
fn starts_at_first_parent(root: &Path, branch: &str, tip: &str, deadline: Instant) -> Result<bool> {
    if !git::is_ancestor(root, "HEAD^2", "HEAD", deadline)? {
        return Ok(false);
    }
    match check::rules_at(root, "HEAD^1", deadline)? {
        Some(false) => {}
        None if check::rules_at(root, tip, deadline)?.is_none() => {}
        _ => return Ok(false),
    }
    let parent = git::merge_base(root, "HEAD^1", "HEAD", deadline)?;
    let head = git::head(root, deadline)?.context("the checkout has no commit")?;
    if git::merge_base_at_origin(root, branch, &head)? != parent {
        return Ok(false);
    }
    git::set_origin_branch(root, branch, &parent)?;
    Ok(true)
}

/// Fetches the tip of `branch` and names it: `origin/<branch>`. In a shallow
/// clone it comes without its history.
fn fetch_tip(root: &Path, branch: &str) -> Option<String> {
    let refspec = format!("+refs/heads/{branch}:refs/remotes/origin/{branch}");
    let depth = git::is_shallow_repo(root).then_some("--depth=1");
    fetch_with_retries(root, depth, &[refspec]).ok()?;
    Some(format!("refs/remotes/origin/{branch}"))
}

/// A connection may drop: `actions/checkout` tries three times as well.
fn fetch_with_retries(root: &Path, history: Option<&str>, refspecs: &[String]) -> Result<()> {
    let mut result = git::fetch_origin(root, history, refspecs);
    for _ in 0..2 {
        if result.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
        result = git::fetch_origin(root, history, refspecs);
    }
    result
}

/// True when some harness has a Ratchet hooks block in this repository.
fn hooks_written_here() -> bool {
    let Ok(cwd) = std::env::current_dir() else { return true };
    let Some(root) = paths::repo_root(&cwd) else { return true };
    ratchet_io::harness::all().iter().any(|adapter| matches!(adapter.stamp(&root), Ok(Some(_))))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn lint_cmd(
    paths: Vec<PathBuf>,
    format: crate::lint::Format,
    strict: bool,
    all: bool,
    fix: bool,
    rules: bool,
    dry_run: bool,
    root: Option<PathBuf>,
    no_baseline: bool,
) -> Result<i32> {
    if !fix && !rules {
        return crate::lint::run_with_options(&crate::lint::LintRunOptions { paths, format, strict, root, show_all_prose: all, no_baseline });
    }
    // A fix prints what it changed before the report; a SARIF document or
    // a run of annotations has no place for that.
    let json = match format {
        crate::lint::Format::Text => false,
        crate::lint::Format::Json => true,
        crate::lint::Format::Sarif | crate::lint::Format::Github => {
            anyhow::bail!("--fix prints text or JSON: run it without --format, then `ratchet lint --format ...` on the result")
        }
    };
    let shown = crate::lint::LintOptions { paths, json, strict, root, no_baseline };
    // A fix is for every finding, recorded as known or not: the baseline
    // holds a warning back from the report, not from being fixed.
    let base = crate::lint::LintOptions { no_baseline: true, ..shown.clone() };
    let input = crate::lint::collect(&base)?;
    let report = crate::lint::lint(&input, &crate::lint::DiskFacts, strict);
    let safe_result = crate::lint::apply_safe_fixes(&input, &report, dry_run)?;
    let (mid_input, mid_report) = if !dry_run && safe_result.fixes_applied > 0 {
        let refreshed = crate::lint::collect(&base)?;
        let report = crate::lint::lint(&refreshed, &crate::lint::DiskFacts, strict);
        (refreshed, report)
    } else {
        (input, report)
    };
    let rule_result = if rules {
        crate::lint::apply_rule_fixes(&mid_input, &mid_report, dry_run)?
    } else {
        crate::lint::LintFixResult::default()
    };
    // What is printed is what `ratchet lint` would print now.
    let final_report = crate::lint::lint(&crate::lint::collect(&shown)?, &crate::lint::DiskFacts, strict);

    if json {
        let mut combined_details = safe_result.details.clone();
        combined_details.extend(rule_result.details.clone());
        let mut doc: serde_json::Value =
            serde_json::from_str(&crate::lint::render_json(&final_report)).unwrap_or_else(|_| serde_json::json!({}));
        doc["fixes"] = serde_json::json!({
            "dry_run": dry_run,
            "files_modified": safe_result.files_modified + rule_result.files_modified,
            "fixes_applied": safe_result.fixes_applied + rule_result.fixes_applied,
            "details": combined_details,
        });
        if rules {
            doc["rule_fixes"] = serde_json::json!({
                "dry_run": dry_run,
                "files_modified": rule_result.files_modified,
                "rules_inserted": rule_result.fixes_applied,
                "details": rule_result.details,
                "blocks": rule_result.blocks,
                "skipped": rule_result.skipped,
            });
        }
        crate::style::out_json(&doc)?;
    } else {
        let suffix = if dry_run { " (dry-run)" } else { "" };
        let mut printed_any = false;
        if safe_result.fixes_applied > 0 {
            let verb = if dry_run { "Would apply" } else { "Applied" };
            outln!(
                "{verb} {} across {}{suffix}:",
                plural(safe_result.fixes_applied, "fix", "fixes"),
                plural(safe_result.files_modified, "file", "files"),
            );
            for detail in &safe_result.details {
                outln!("  {detail}");
            }
            printed_any = true;
        }
        if rule_result.fixes_applied > 0 {
            let verb = if dry_run { "Would insert" } else { "Inserted" };
            outln!(
                "{verb} {} across {}{suffix}:",
                plural(rule_result.fixes_applied, "rule block", "rule blocks"),
                plural(rule_result.files_modified, "file", "files"),
            );
            if dry_run {
                // A preview shows what would be written: an id says which
                // rule, not what it would deny.
                for inserted in &rule_result.blocks {
                    outln!();
                    outln!("  {}:{}: rule `{}`", inserted.file, inserted.line, inserted.id);
                    for line in inserted.block.lines() {
                        // Indentation is part of a YAML block: only what
                        // could drive the terminal is replaced.
                        let safe: String = line.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
                        outln!("      {}", safe.trim_end());
                    }
                }
            } else {
                for detail in &rule_result.details {
                    outln!("  {detail}");
                }
            }
            printed_any = true;
        }
        if !rule_result.skipped.is_empty() {
            if printed_any {
                outln!();
            }
            // A block that would fail lint is not written; the claim
            // stays a warning, and this says why.
            outln!(
                "{} {}:",
                if dry_run { "Would skip" } else { "Skipped" },
                plural(rule_result.skipped.len(), "rule block", "rule blocks"),
            );
            for s in &rule_result.skipped {
                outln!("  {}:{}: rule `{}`: {}", s.file, s.line, s.id, s.reason);
            }
            printed_any = true;
        }
        if printed_any {
            outln!();
        } else if rules {
            outln!("No automatic fixes or enforceable rule insertions available.");
        } else {
            outln!("No safe automatic fixes available.");
        }
        if dry_run && rule_result.fixes_applied > 0 {
            out!("{}", crate::lint::render_text_after_preview(&final_report, all));
        } else {
            out!("{}", crate::lint::render_text_with_options(&final_report, all));
        }
        if strict {
            out!("{}", crate::lint::render_strict_note(&final_report, all));
        }
        // A rule block in a file enforces nothing until a hook reads it.
        // With hooks installed the next tool call has the rule; without
        // them this is the step a first run is missing.
        if !dry_run && rule_result.fixes_applied > 0 && !hooks_written_here() {
            outln!(
                "{} no hooks are installed here, so nothing enforces {} yet: run `ratchet sync` (`ratchet try <cmd>` asks the rules about a command first).",
                style::cyan("Next:"),
                if rule_result.fixes_applied == 1 { "the rule" } else { "the rules" },
            );
        }
    }
    Ok(crate::lint::exit_status(&final_report, strict))
}
