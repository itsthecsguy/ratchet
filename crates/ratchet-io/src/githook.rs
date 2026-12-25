//! Non-destructive Git `pre-commit` hook management.
//!
//! Resolves the effective hooks directory (`git config --path --get core.hooksPath`
//! or `common_dir/hooks` for worktree safety), detects external hook managers
//! (`.husky/pre-commit`, `lefthook.yml`, `.pre-commit-config.yaml`), and manages
//! an idempotent sentinel block inside `pre-commit` without clobbering existing
//! user hooks.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result};

use crate::{git, state};

/// Opening sentinel marking Ratchet's managed `pre-commit` block.
pub const SENTINEL_START: &str = "# >>> ratchet pre-commit >>>";
/// Closing sentinel marking Ratchet's managed `pre-commit` block.
pub const SENTINEL_END: &str = "# <<< ratchet pre-commit <<<";
/// POSIX ERE matching staged guidance/skill files and `.ratchet/checks.yaml`
/// so the managed `pre-commit` hook runs `ratchet lint` only when a skill or
/// rule file is part of the commit.
pub const STAGED_LINT_PATTERN: &str = r"(^|/)(CLAUDE\.md|CLAUDE\.local\.md|AGENTS\.md|AGENT\.md|AGENTS\.override\.md|GEMINI\.md|SKILL\.md)$|(^|/)\.(claude|agents?)/rules/|^\.(cursor|windsurf|amp)/rules/|^\.clinerules(/|$)|^\.(cursorrules|windsurfrules)$|^\.github/(copilot-instructions\.md|instructions/)|^\.ratchet/checks\.yaml$";

/// One-line snippet recommended for external hook managers (Husky, Lefthook, pre-commit).
pub const HOOK_SNIPPET: &str =
    "if [ \"${RATCHET:-1}\" != \"0\" ] && command -v ratchet >/dev/null 2>&1; then ratchet check --staged || exit $?; if git diff --cached --name-only 2>/dev/null | grep -Eq '(^|/)(CLAUDE\\.md|CLAUDE\\.local\\.md|AGENTS\\.md|AGENT\\.md|AGENTS\\.override\\.md|GEMINI\\.md|SKILL\\.md)$|(^|/)\\.(claude|agents?)/rules/|^\\.(cursor|windsurf|amp)/rules/|^\\.clinerules(/|$)|^\\.(cursorrules|windsurfrules)$|^\\.github/(copilot-instructions\\.md|instructions/)|^\\.ratchet/checks\\.yaml$'; then ratchet lint || exit $?; fi; fi";

/// Installation status of Ratchet's Git `pre-commit` hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitHookStatus {
    /// Ratchet's sentinel block is present in the resolved `pre-commit` hook.
    Installed,
    /// No Ratchet block is installed and no external hook manager was detected.
    NotInstalled,
    /// An external hook manager was detected (e.g. `"husky"`, `"lefthook"`, `"pre-commit"`).
    ExternalManager(String),
}

/// Result of calling [`install_pre_commit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    /// Installed or updated Ratchet's sentinel block at `path`.
    /// `created` is `true` when Ratchet created the file from scratch.
    Installed { path: PathBuf, created: bool },
    /// Ratchet's sentinel block was already up to date at `path`.
    AlreadyInstalled { path: PathBuf },
    /// An external hook manager was detected and `force` was `false`; nothing was written.
    SkippedExternalManager { manager: String, snippet: String },
    /// The hook that is there is not a shell script; nothing was written, with
    /// `force` or without. `message` says what to do by hand.
    SkippedOtherLanguage { message: String },
}

/// Start of the block where the hook would have ended with the status of the
/// command before it: without this, a failing `npm test` of the user's would
/// let the commit through because Ratchet's check passed. That command can be
/// one that fails without a word (`[ -t 1 ] && echo ok`), so this says what
/// stopped the commit.
const KEEP_STATUS: &str = "ratchet_before=$?\nif [ \"$ratchet_before\" -ne 0 ]; then\n  echo \"$0: the last command before Ratchet's block ended with status $ratchet_before, so this hook stops the commit.\" >&2\n  exit \"$ratchet_before\"\nfi\n";

fn managed_block(keep_status: bool) -> String {
    let status = if keep_status { KEEP_STATUS } else { "" };
    format!(
        "{SENTINEL_START}\n{status}if [ \"${{RATCHET:-1}}\" != \"0\" ] && command -v ratchet >/dev/null 2>&1; then\n  ratchet check --staged || exit $?\n  if git diff --cached --name-only 2>/dev/null | grep -Eq '{STAGED_LINT_PATTERN}'; then\n    ratchet lint || exit $?\n  fi\nfi\n{SENTINEL_END}\n"
    )
}

/// Resolves the effective Git hooks directory for `root`:
/// respects `git config --path --get core.hooksPath` (resolved relative to `root`
/// when not absolute), falling back to `<common_dir>/hooks` (worktree-safe).
pub fn resolve_hooks_dir(root: &Path) -> Result<PathBuf> {
    if let Ok(output) = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["config", "--path", "--get", "core.hooksPath"])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        if output.status.success() {
            let configured = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if !configured.is_empty() {
                let p = PathBuf::from(configured);
                return Ok(if p.is_absolute() { p } else { root.join(p) });
            }
        }
    }
    let gd = git::git_dir(root).context("not a git repository")?;
    Ok(git::common_dir(&gd).join("hooks"))
}

/// Detects an external Git hook manager configured in `root`, returning its name
/// (`"husky"`, `"lefthook"`, or `"pre-commit"`).
pub fn detect_external_hook_manager(root: &Path) -> Option<&'static str> {
    if root.join(".husky/pre-commit").is_file() {
        return Some("husky");
    }
    // Each name Lefthook reads its main configuration from.
    let lefthook = ["lefthook", ".lefthook", ".config/lefthook"]
        .iter()
        .any(|name| ["yml", "yaml", "json", "jsonc", "toml"].iter().any(|ext| root.join(format!("{name}.{ext}")).is_file()));
    if lefthook {
        return Some("lefthook");
    }
    if root.join(".pre-commit-config.yaml").is_file() {
        return Some("pre-commit");
    }
    None
}

fn has_sentinel_block(text: &str) -> bool {
    let mut start_line = None;
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed == SENTINEL_START && start_line.is_none() {
            start_line = Some(idx);
        } else if trimmed == SENTINEL_END && start_line.is_some() {
            return true;
        }
    }
    false
}

/// Index of the last line of `lines` that is not blank or a comment.
fn last_command(lines: &[&str]) -> Option<usize> {
    lines.iter().rposition(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
}

/// The argument of a line that is `exit` and nothing more (`exit 0`,
/// `exit "$rc"`, `exit $((a + b))`, `exit`).
fn exit_argument(line: &str) -> Option<&str> {
    let rest = line.trim().strip_prefix("exit")?;
    if !(rest.is_empty() || rest.starts_with([' ', '\t', ';'])) {
        return None;
    }
    let rest = rest.trim_start();
    // One word, up to where the shell ends it.
    let (mut quote, mut depth, mut end) = (None, 0usize, rest.len());
    let mut chars = rest.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' if quote != Some('\'') => drop(chars.next()?),
            '\'' | '"' if quote.is_none() => quote = Some(c),
            _ if quote == Some(c) => quote = None,
            _ if quote.is_some() => {}
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            ' ' | '\t' | ';' | ')' | '&' | '|' | '<' | '>' if depth == 0 => {
                end = at;
                break;
            }
            _ => {}
        }
    }
    let (code, after) = if rest.starts_with('#') { ("", rest) } else { rest.split_at(end) };
    // `exit 1; }` and `exit 1 )` close something that began above.
    let after = after.trim_start_matches([' ', '\t', ';']);
    let alone = quote.is_none() && depth == 0 && (after.is_empty() || after.starts_with('#'));
    alone.then_some(code)
}

/// Where the script ends on its own: the index of its last command when that
/// is a top-level `exec ...` or `exit`, after which nothing is run. An `exit`
/// may be indented: what would hold it is closed by a line below. Not one a
/// line above continues onto (`test -f x ||`).
fn final_exit(lines: &[&str]) -> Option<usize> {
    let last = last_command(lines)?;
    let line = lines[last];
    let ends = line.starts_with("exec ") || line.starts_with("exec\t") || exit_argument(line).is_some();
    let continued = last_command(&lines[..last]).is_some_and(|before| {
        let before = lines[before].trim_end();
        ["\\", "&&", "||", "|"].iter().any(|end| before.ends_with(end))
    });
    (ends && !continued).then_some(last)
}

/// Inserts or replaces Ratchet's sentinel block in an existing `pre-commit`
/// script. An existing block is replaced where it stands, unless the script
/// ends above it. A new one goes before a trailing top-level `exec ...` or
/// `exit`, which would keep it from running, and else at the end.
fn upsert_block(existing: &str) -> String {
    let mut lines: Vec<&str> = existing.split_inclusive('\n').collect();
    let is = |sentinel: &'static str| move |l: &&str| l.trim_end_matches(['\r', '\n']) == sentinel;
    let mut at = None;
    if let Some(start) = lines.iter().position(is(SENTINEL_START)) {
        if let Some(len) = lines[start..].iter().position(is(SENTINEL_END)) {
            lines.drain(start..=start + len);
            let unreachable = last_command(&lines[start..]).is_none() && final_exit(&lines[..start]).is_some();
            at = (!unreachable).then_some(start);
        }
    }
    let at = at.unwrap_or_else(|| final_exit(&lines).unwrap_or(lines.len()));
    let (before, after) = lines.split_at(at);

    // What the script would have ended with is what its last command said.
    let next = after.iter().find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'));
    let status_is_last = match next {
        None => true,
        Some(line) => exit_argument(line).is_some_and(|code| code.is_empty() || code.contains("$?") || code.contains("${?")),
    };
    let mut out: String = before.concat();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&managed_block(status_is_last && last_command(before).is_some()));
    out.extend(after.iter().copied());
    out
}

/// The first line of `text` when it names an interpreter that is not a POSIX
/// shell. A hook without a `#!` line is run by `sh`.
fn foreign_interpreter(text: &str) -> Option<&str> {
    // Not `rbash`: it refuses the block's `>/dev/null`.
    const SHELLS: [&str; 12] = ["sh", "bash", "dash", "ash", "ksh", "mksh", "pdksh", "lksh", "zsh", "yash", "oksh", "posh"];
    // `#!/usr/bin/env -S bash -e`, `#!"C:/Program Files/Git/bin/SH.EXE"`,
    // `#!/usr/bin/ksh93`; `nix-shell` says `-i bash` in a second such line.
    let is_shell = |word: &str| {
        let name = word.rsplit(['/', '\\']).next().unwrap_or(word).trim_matches(['"', '\'']).to_ascii_lowercase();
        let name = name.strip_suffix(".exe").unwrap_or(&name);
        SHELLS.contains(&name.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | '-')))
    };
    let mut lines = text.lines().take_while(|l| l.starts_with("#!")).peekable();
    let first = lines.peek().copied()?;
    (!lines.any(|l| l[2..].split_whitespace().any(is_shell))).then_some(first.trim_end())
}

/// Removes Ratchet's sentinel block from `existing`, returning `None` if no block was found.
fn strip_block(existing: &str) -> Option<String> {
    let lines: Vec<&str> = existing.split_inclusive('\n').collect();
    let s = lines.iter().position(|l| l.trim_end_matches(['\r', '\n']) == SENTINEL_START)?;
    let rel_e = lines[s + 1..].iter().position(|l| l.trim_end_matches(['\r', '\n']) == SENTINEL_END)?;
    let e = s + 1 + rel_e;
    let mut out = String::with_capacity(existing.len());
    for l in &lines[..s] {
        out.push_str(l);
    }
    for l in &lines[e + 1..] {
        out.push_str(l);
    }
    Some(out)
}

fn is_only_shebang_or_blank(text: &str) -> bool {
    let mut non_blank = text.lines().map(str::trim).filter(|l| !l.is_empty());
    match (non_blank.next(), non_blank.next()) {
        (None, _) => true,
        (Some(first), None) => first.starts_with("#!"),
        _ => false,
    }
}

fn ensure_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
        let mut perms = meta.permissions();
        let mode = perms.mode();
        if mode & 0o111 == 0 {
            perms.set_mode(mode | 0o755);
            std::fs::set_permissions(path, perms)
                .with_context(|| format!("chmod +x {}", path.display()))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Installs Ratchet's `pre-commit` hook block into the repository's hooks directory.
///
/// - If an external hook manager is detected and `force` is `false`, returns
///   `InstallOutcome::SkippedExternalManager` without modifying any files.
/// - An existing hook in another language than shell stays as it is, with or
///   without `force`: `InstallOutcome::SkippedOtherLanguage`.
/// - Otherwise creates or updates `<hooks_dir>/pre-commit` atomically with `0755`
///   executable permissions. Idempotent when already installed. Where the
///   hook is a link to a script of the repository, the script is updated.
pub fn install_pre_commit(root: &Path, force: bool) -> Result<InstallOutcome> {
    if !force {
        if let Some(manager) = detect_external_hook_manager(root) {
            return Ok(InstallOutcome::SkippedExternalManager {
                manager: manager.to_owned(),
                snippet: HOOK_SNIPPET.to_owned(),
            });
        }
    }

    let hooks_dir = resolve_hooks_dir(root)?;
    let hook_path = hooks_dir.join("pre-commit");
    let existing = match std::fs::read_to_string(&hook_path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("reading {}", hook_path.display())),
    };

    if let Some(interpreter) = existing.as_deref().and_then(foreign_interpreter) {
        let undo = if existing.as_deref().is_some_and(has_sentinel_block) {
            " An earlier version added its block all the same: `ratchet git-hook uninstall` takes it out."
        } else {
            ""
        };
        let message = format!(
            "{} is not a shell script (`{interpreter}`), and Ratchet's block is shell: the hook is left as it is.{undo} Run `ratchet check --staged` from the hook and let a status other than 0 fail the commit.",
            hook_path.display()
        );
        return Ok(InstallOutcome::SkippedOtherLanguage { message });
    }

    let (created, new_text) = match existing {
        None => (true, format!("#!/bin/sh\n{}", managed_block(false))),
        Some(ref old) => {
            let updated = upsert_block(old);
            if updated == *old {
                ensure_executable(&hook_path)?;
                return Ok(InstallOutcome::AlreadyInstalled { path: hook_path });
            }
            (false, updated)
        }
    };

    state::write_through_link(&hook_path, new_text.as_bytes())?;
    ensure_executable(&hook_path)?;
    Ok(InstallOutcome::Installed { path: hook_path, created })
}

/// Removes Ratchet's sentinel block from `<hooks_dir>/pre-commit`.
/// Deletes the file if nothing meaningful remains (empty, or only a shebang when
/// `created_by_ratchet` is `true`). Returns whether the hook was modified or removed.
pub fn uninstall_pre_commit(root: &Path, created_by_ratchet: bool) -> Result<bool> {
    let hook_path = resolve_hooks_dir(root)?.join("pre-commit");
    let existing = match std::fs::read_to_string(&hook_path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("reading {}", hook_path.display())),
    };
    let Some(stripped) = strip_block(&existing) else {
        return Ok(false);
    };
    let linked = std::fs::symlink_metadata(&hook_path).is_ok_and(|m| m.file_type().is_symlink());
    if !linked && (stripped.trim().is_empty() || (created_by_ratchet && is_only_shebang_or_blank(&stripped))) {
        std::fs::remove_file(&hook_path).with_context(|| format!("removing {}", hook_path.display()))?;
    } else {
        state::write_through_link(&hook_path, stripped.as_bytes())?;
    }
    Ok(true)
}

/// Reports the status of Ratchet's Git `pre-commit` hook for `root`.
pub fn status_pre_commit(root: &Path) -> Result<GitHookStatus> {
    let hook_path = resolve_hooks_dir(root)?.join("pre-commit");
    if let Ok(text) = std::fs::read_to_string(&hook_path) {
        if has_sentinel_block(&text) {
            return Ok(GitHookStatus::Installed);
        }
    }
    if let Some(manager) = detect_external_hook_manager(root) {
        return Ok(GitHookStatus::ExternalManager(manager.to_owned()));
    }
    Ok(GitHookStatus::NotInstalled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{git as run_git, temp_dir, write};

    fn repo(name: &str) -> PathBuf {
        let dir = temp_dir(name);
        run_git(&dir, &["init", "-q", "-b", "main"]);
        dir
    }

    #[test]
    fn install_status_and_uninstall_fresh_repo() {
        let root = repo("githook-fresh");
        assert_eq!(status_pre_commit(&root).unwrap(), GitHookStatus::NotInstalled);

        let outcome = install_pre_commit(&root, false).unwrap();
        let expected_path = root.join(".git/hooks/pre-commit");
        assert_eq!(outcome, InstallOutcome::Installed { path: expected_path.clone(), created: true });
        assert_eq!(status_pre_commit(&root).unwrap(), GitHookStatus::Installed);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&expected_path).unwrap().permissions().mode();
            assert_ne!(mode & 0o111, 0, "hook must be executable");
        }

        // Idempotent second install.
        assert_eq!(
            install_pre_commit(&root, false).unwrap(),
            InstallOutcome::AlreadyInstalled { path: expected_path.clone() }
        );

        // Uninstall deletes file when created by Ratchet.
        assert!(uninstall_pre_commit(&root, true).unwrap());
        assert!(!expected_path.exists());
        assert!(!uninstall_pre_commit(&root, true).unwrap());
        assert_eq!(status_pre_commit(&root).unwrap(), GitHookStatus::NotInstalled);
    }

    #[test]
    fn inserts_before_trailing_exec_and_restores_byte_identically() {
        let root = repo("githook-exec");
        run_git(&root, &["config", "core.hooksPath", ".githooks"]);
        let original = "#!/bin/sh\nexec pnpm -s lint\n";
        write(&root, ".githooks/pre-commit", original);

        let hooks_dir = resolve_hooks_dir(&root).unwrap();
        assert_eq!(hooks_dir, root.join(".githooks"));

        let outcome = install_pre_commit(&root, false).unwrap();
        assert_eq!(
            outcome,
            InstallOutcome::Installed { path: root.join(".githooks/pre-commit"), created: false }
        );
        let text = std::fs::read_to_string(root.join(".githooks/pre-commit")).unwrap();
        let block_pos = text.find(SENTINEL_START).unwrap();
        let exec_pos = text.find("exec pnpm -s lint").unwrap();
        assert!(block_pos < exec_pos, "ratchet block must run before trailing exec:\n{text}");

        // Uninstall removes only Ratchet's block, restoring original bytes.
        assert!(uninstall_pre_commit(&root, false).unwrap());
        assert_eq!(std::fs::read_to_string(root.join(".githooks/pre-commit")).unwrap(), original);
    }

    #[test]
    fn detects_external_hook_managers_and_respects_force() {
        let root = repo("githook-external");
        write(&root, ".husky/pre-commit", "npm test\n");
        assert_eq!(detect_external_hook_manager(&root), Some("husky"));
        assert_eq!(
            status_pre_commit(&root).unwrap(),
            GitHookStatus::ExternalManager("husky".to_owned())
        );

        let skipped = install_pre_commit(&root, false).unwrap();
        assert!(matches!(skipped, InstallOutcome::SkippedExternalManager { manager, .. } if manager == "husky"));
        assert!(!root.join(".git/hooks/pre-commit").exists());

        // With `force == true`, installs anyway.
        let forced = install_pre_commit(&root, true).unwrap();
        assert!(matches!(forced, InstallOutcome::Installed { created: true, .. }));
        assert_eq!(status_pre_commit(&root).unwrap(), GitHookStatus::Installed);

        // Lefthook and pre-commit detection.
        let lh = repo("githook-lefthook");
        write(&lh, "lefthook.yml", "pre-commit:\n");
        assert_eq!(detect_external_hook_manager(&lh), Some("lefthook"));

        for name in ["lefthook.yaml", ".lefthook.toml", ".config/lefthook.yml", "lefthook.json", ".config/lefthook.jsonc"] {
            let lh = repo("githook-lefthook");
            write(&lh, name, "");
            assert_eq!(detect_external_hook_manager(&lh), Some("lefthook"), "{name}");
        }

        let pc = repo("githook-precommit");
        write(&pc, ".pre-commit-config.yaml", "repos: []\n");
        assert_eq!(detect_external_hook_manager(&pc), Some("pre-commit"));
    }

    #[test]
    fn appends_to_regular_existing_hook_and_preserves_it_on_uninstall() {
        let root = repo("githook-append");
        let original = "#!/bin/sh\necho running existing hook\n";
        write(&root, ".git/hooks/pre-commit", original);

        let outcome = install_pre_commit(&root, false).unwrap();
        assert!(matches!(outcome, InstallOutcome::Installed { created: false, .. }));
        let text = std::fs::read_to_string(root.join(".git/hooks/pre-commit")).unwrap();
        assert!(text.starts_with(original));
        assert!(text.contains(SENTINEL_START));

        assert!(uninstall_pre_commit(&root, false).unwrap());
        assert_eq!(std::fs::read_to_string(root.join(".git/hooks/pre-commit")).unwrap(), original);
    }

    /// Runs the hook `script` where `ratchet` answers `ratchet`, and returns
    /// its exit status, whether Ratchet was asked, and stderr. `ratchet` is a shell
    /// function: a program just written can still be open in a child another
    /// test started, and is then "busy".
    #[cfg(unix)]
    fn run_hook(script: &str, ratchet: i32) -> (i32, bool, String) {
        let dir = temp_dir("githook-run");
        write(&dir, "hook", script);
        let run = format!("ratchet() {{ echo asked >> log; return {ratchet}; }}\n. ./hook");
        let out = Command::new("sh").args(["-c", &run]).current_dir(&dir).env_remove("RATCHET").output().unwrap();
        (out.status.code().unwrap_or(-1), dir.join("log").exists(), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    #[cfg(unix)]
    #[test]
    fn the_block_runs_and_the_hook_keeps_its_own_answer() {
        // The script, and what it answers without Ratchet.
        for (script, own) in [
            ("#!/bin/sh\necho mine\nexit 0\n", 0),
            ("#!/bin/sh\necho mine\nexit 0", 0),
            ("#!/bin/sh\necho mine\nexit 0;  # done\n\n# end\n", 0),
            ("#!/bin/sh\nfalse\nexit 0\n", 0),
            ("#!/bin/sh\nfalse\nrc=$?\nexit \"$rc\"\n", 1),
            ("#!/bin/sh\nrc=0\nexit $((rc))\n", 0),
            ("#!/bin/sh\nrc=2\nexit $(( rc + 1 )) # sum\n", 3),
            ("#!/bin/sh\nexit $(echo 4; echo ')' >&2)\n", 4),
            ("#!/bin/sh\nfalse\nexit \"$(echo $?)\"\n", 1),
            ("#!/bin/sh\nif false; then\n  exit 1\nfi\n  exit 0\n", 0),
            ("#!/bin/sh\nexit # as it is\n", 0),
            ("#!/bin/sh\nif false; then\n  exit 5; fi\n", 0),
            ("#!/bin/sh\n(\n  exit 5 )\n", 5),
            ("#!/bin/sh\n[ -f no-such-file ] && echo careful\n", 1),
            ("#!/bin/sh\nfalse\nexit $?\n", 1),
            ("#!/bin/sh\nfalse\nexit\n", 1),
            ("#!/bin/sh\ntrue\nexit $?\n", 0),
            ("#!/bin/sh\n(exit 7)\n", 7),
            ("#!/bin/sh\nset -eu\ntrue\n", 0),
            ("#!/bin/sh\ntest -f no-such-file &&\nexit 1\ntrue\n", 0),
            ("#!/bin/sh\ntrue ||\nexit 1\n", 0),
            ("#!/bin/sh\nif true; then\n  :\nfi\n", 0),
            ("#!/bin/sh\nexec true\n", 0),
            ("#!/bin/sh\nexec false\n", 1),
            ("true\n", 0),
        ] {
            let hook = upsert_block(script);
            assert_eq!(run_hook(&hook, 0).0, own, "{hook}");
            let (refused, asked, _) = run_hook(&hook, 3);
            assert_ne!(refused, 0, "Ratchet's no stands:\n{hook}");
            // A hook that has failed already need not ask.
            assert!(asked || own != 0, "{hook}");
            assert_eq!(upsert_block(&hook), hook, "installing twice changes nothing");
            let back = strip_block(&hook).unwrap();
            assert_eq!(back.trim_end_matches('\n'), script.trim_end_matches('\n'));
        }
    }

    /// `[ -t 1 ] && echo ok` fails without a word, and git prints none either.
    #[cfg(unix)]
    #[test]
    fn a_commit_the_hook_itself_stops_says_so() {
        let quiet = upsert_block("#!/bin/sh\n[ -f no-such-file ] && echo careful\n");
        let (code, asked, said) = run_hook(&quiet, 0);
        assert_eq!((code, asked), (1, false));
        assert!(said.contains("the last command before Ratchet's block ended with status 1") && said.lines().count() == 1, "{said}");
        // Nothing is said where nothing is stopped, or by a hook without lines of its own.
        assert_eq!(run_hook(&upsert_block("#!/bin/sh\ntrue\n"), 0), (0, true, String::new()));
        assert!(!upsert_block("#!/bin/sh\n").contains("ratchet_before"));
    }

    #[cfg(unix)]
    #[test]
    fn a_block_an_older_version_put_after_the_exit_is_moved_and_another_stays() {
        let block = managed_block(false);
        let dead = format!("#!/bin/sh\necho mine\nexit 0\n{block}");
        assert_eq!(run_hook(&dead, 3), (0, false, String::new()), "it was never reached");
        let moved = upsert_block(&dead);
        assert_eq!(run_hook(&moved, 3), (3, true, String::new()), "{moved}");
        assert_eq!(moved.matches(SENTINEL_START).count(), 1);
        // One the user put in a place of their own is updated there.
        let own_place = format!("#!/bin/sh\n{block}echo mine\nexit 0\n");
        assert_eq!(upsert_block(&own_place), own_place);
    }

    #[test]
    fn a_hook_in_another_language_is_left_alone() {
        for (shebang, shell) in [
            ("#!/usr/bin/env python3", false),
            ("#!/usr/bin/node", false),
            ("#!/usr/bin/env -S uv run --script", false),
            ("#!/usr/bin/env fish", false),
            ("#!/usr/bin/env nix-shell\n#!nix-shell -i python3 -p python3", false),
            ("#!/usr/bin/env nix-shell\n#!nix-shell -i bash -p git", true),
            ("#!/bin/sh -e", true),
            ("#! /usr/bin/env bash", true),
            ("#!/usr/bin/env -S bash -eu", true),
            ("#!C:/Program\\ Files/Git/usr/bin/sh.exe", true),
            ("#!/bin/zsh", true),
            ("#!/usr/bin/ksh93", true),
            ("#!/usr/local/bin/bash-5.2", true),
            ("#!\"C:/Program Files/Git/bin/SH.EXE\"", true),
            ("#!/usr/bin/rbash", false),
            ("echo mine", true),
        ] {
            let root = repo("githook-language");
            let original = format!("{shebang}\n");
            write(&root, ".git/hooks/pre-commit", &original);
            let installed = install_pre_commit(&root, false);
            let skipped = |outcome| match outcome {
                InstallOutcome::SkippedOtherLanguage { message } => Some(message),
                _ => None,
            };
            let message = skipped(installed.unwrap());
            assert_eq!(message.is_none(), shell, "{shebang}: {message:?}");
            let hook = root.join(".git/hooks/pre-commit");
            if let Some(message) = message {
                assert!(message.contains("is not a shell script") && message.contains("ratchet check --staged"), "{message}");
                assert!(!message.contains("git-hook uninstall"), "{message}");
                assert!(skipped(install_pre_commit(&root, true).unwrap()).is_some(), "--force does not make it one");
                assert_eq!(std::fs::read_to_string(&hook).unwrap(), original);
                // One an older version wrote into is named, and comes back whole.
                write(&root, ".git/hooks/pre-commit", &format!("{original}{}", managed_block(false)));
                assert!(skipped(install_pre_commit(&root, false).unwrap()).unwrap().contains("git-hook uninstall"));
            }
            assert!(uninstall_pre_commit(&root, false).unwrap());
            assert_eq!(std::fs::read_to_string(&hook).unwrap(), original);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_hook_that_is_a_link_to_a_tracked_script_stays_one() {
        use std::os::unix::fs::symlink;
        let root = repo("githook-link");
        let original = "#!/bin/sh\necho mine\n";
        write(&root, "scripts/pre-commit", original);
        std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
        let hook = root.join(".git/hooks/pre-commit");
        let _ = std::fs::remove_file(&hook);
        symlink("../../scripts/pre-commit", &hook).unwrap();
        install_pre_commit(&root, false).unwrap();
        let is_link = || hook.symlink_metadata().unwrap().file_type().is_symlink();
        let script = || std::fs::read_to_string(root.join("scripts/pre-commit")).unwrap();
        assert!(is_link() && script().contains(SENTINEL_START));
        assert!(uninstall_pre_commit(&root, false).unwrap());
        assert!(is_link());
        assert_eq!(script(), original);

        // Out of the repository nothing is written.
        let outside = temp_dir("githook-link-outside").join("pre-commit");
        std::fs::write(&outside, original).unwrap();
        std::fs::remove_file(&hook).unwrap();
        symlink(&outside, &hook).unwrap();
        install_pre_commit(&root, false).unwrap();
        assert!(!is_link());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), original);
    }

    #[test]
    fn upgrades_legacy_block_and_includes_staged_skill_lint() {
        let root = repo("githook-upgrade");
        let legacy = format!(
            "#!/bin/sh\n{SENTINEL_START}\nif [ \"${{RATCHET:-1}}\" != \"0\" ] && command -v ratchet >/dev/null 2>&1; then\n  ratchet check --staged || exit $?\nfi\n{SENTINEL_END}\n"
        );
        write(&root, ".git/hooks/pre-commit", &legacy);

        let outcome = install_pre_commit(&root, false).unwrap();
        assert_eq!(
            outcome,
            InstallOutcome::Installed { path: root.join(".git/hooks/pre-commit"), created: false }
        );
        let text = std::fs::read_to_string(root.join(".git/hooks/pre-commit")).unwrap();
        assert!(text.contains("ratchet check --staged || exit $?"), "{text}");
        assert!(text.contains("git diff --cached --name-only"), "{text}");
        assert!(text.contains("ratchet lint || exit $?"), "{text}");
        assert!(HOOK_SNIPPET.contains("ratchet check --staged"));
        assert!(HOOK_SNIPPET.contains(STAGED_LINT_PATTERN), "the snippet has the same pattern");
        assert!(HOOK_SNIPPET.contains("ratchet lint"));

        // Second install is idempotent.
        assert_eq!(
            install_pre_commit(&root, false).unwrap(),
            InstallOutcome::AlreadyInstalled { path: root.join(".git/hooks/pre-commit") }
        );
    }

    #[cfg(unix)]
    #[test]
    fn pre_commit_hook_runs_lint_only_when_guidance_or_checks_staged() {
        use std::os::unix::fs::PermissionsExt;

        let root = repo("githook-staged-lint");
        run_git(&root, &["config", "user.name", "t"]);
        run_git(&root, &["config", "user.email", "t@example.com"]);
        write(&root, "README.md", "# hello\n");
        run_git(&root, &["add", "README.md"]);
        run_git(&root, &["commit", "-q", "-m", "base"]);

        install_pre_commit(&root, false).unwrap();
        let hook = root.join(".git/hooks/pre-commit");

        // Fake `ratchet` on PATH that logs invocations and optionally fails `lint`.
        let bin_dir = temp_dir("githook-fakebin");
        let log_file = bin_dir.join("calls.log");
        let fake_ratchet = bin_dir.join("ratchet");
        std::fs::write(
            &fake_ratchet,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nif [ \"$1\" = \"lint\" ] && [ \"${{FAKE_LINT_FAIL:-0}}\" = \"1\" ]; then exit 1; fi\nexit 0\n",
                log_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_ratchet, std::fs::Permissions::from_mode(0o755)).unwrap();

        let path_env = format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap_or_default());
        let run_hook = |fail_lint: bool, disable: bool| {
            let _ = std::fs::remove_file(&log_file);
            let mut cmd = Command::new(&hook);
            cmd.current_dir(&root)
                .env("PATH", &path_env)
                .env("FAKE_LINT_FAIL", if fail_lint { "1" } else { "0" });
            if disable {
                cmd.env("RATCHET", "0");
            } else {
                cmd.env_remove("RATCHET");
            }
            let out = cmd.output().unwrap();
            let logged = std::fs::read_to_string(&log_file).unwrap_or_default();
            (out.status.code().unwrap_or(-1), logged)
        };

        // 1. Non-guidance file staged -> runs `check --staged`, does NOT run `lint`.
        write(&root, "src/lib.rs", "pub fn ok() {}\n");
        run_git(&root, &["add", "src/lib.rs"]);
        let (code, logged) = run_hook(false, false);
        assert_eq!(code, 0);
        assert_eq!(logged.lines().collect::<Vec<_>>(), vec!["check --staged"]);
        run_git(&root, &["reset", "-q", "HEAD", "src/lib.rs"]);

        // 2. Guidance/skill/checks files staged -> runs BOTH `check --staged` and `lint`.
        for rel in [
            "CLAUDE.md",
            "packages/api/AGENTS.md",
            "GEMINI.md",
            "skills/deploy/SKILL.md",
            ".cursor/rules/ts.mdc",
            ".windsurf/rules/sec.md",
            ".agent/rules/x.md",
            ".agents/rules/x.md",
            "packages/api/.agent/rules/x.md",
            ".amp/rules/x.md",
            ".clinerules/x.md",
            ".github/copilot-instructions.md",
            ".ratchet/checks.yaml",
        ] {
            write(&root, rel, "# test\n");
            run_git(&root, &["add", rel]);
            let (code, logged) = run_hook(false, false);
            assert_eq!(code, 0, "rel={rel}");
            assert_eq!(
                logged.lines().collect::<Vec<_>>(),
                vec!["check --staged", "lint"],
                "expected lint to run for staged {rel}"
            );
            // Lint error (exit 1) blocks commit.
            let (fail_code, _) = run_hook(true, false);
            assert_eq!(fail_code, 1, "lint error should block commit for {rel}");
            // RATCHET=0 skips everything.
            let (off_code, off_logged) = run_hook(true, true);
            assert_eq!(off_code, 0, "RATCHET=0 should skip hook for {rel}");
            assert!(off_logged.is_empty(), "RATCHET=0 should not invoke ratchet: {off_logged}");
            run_git(&root, &["reset", "-q", "HEAD", rel]);
        }

        let _ = std::fs::remove_dir_all(&bin_dir);
    }
}
