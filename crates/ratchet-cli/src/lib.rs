//! The `ratchet` binary.
//!
//! `ratchet hook <event>` is dispatched before clap runs, so the hot path
//! pays for no argument parsing.
#![forbid(unsafe_code)]

mod catalogue;
mod commands;
mod detect;
mod lint;
mod style;
mod update;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "ratchet",
    version,
    about = "Typecheck your skills.",
    after_help = "Typical workflow:\n  \
        1. ratchet lint                          Typecheck the guidance files: rules, examples, stale references, unchecked claims\n  \
        2. ratchet lint --fix --rules --dry-run  Preview the rule blocks for the claims a hook can check; without --dry-run, write them\n  \
        3. ratchet setup                         Install the rules and the hooks (enforced by default; --level ask|warn|shadow)\n  \
        4. ratchet try <cmd>                     Ask the rules about a command, --write, --read or --tool without running it\n  \
        5. ratchet status                        Review prevented mistakes, shadow hits and hook sync\n  \
        6. ratchet demote <id> --reason \"...\"    Lower a rule (`ratchet wrong <id>` mutes it on this machine)\n  \
        7. ratchet approve [cmd]                 Allow one blocked command once without disabling the rule\n\n\
        In CI: `ratchet lint --strict` fails on warnings, `ratchet baseline` records today's so only new ones fail,\n\
        and `ratchet ci init` writes the workflow."
)]
struct Cli {
    /// When to colorize output: auto (TTY), always, or never.
    #[arg(long, global = true, value_enum, default_value_t = style::ColorChoice::Auto, value_name = "WHEN")]
    color: style::ColorChoice,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
pub(crate) enum GitHookAction {
    /// Install Ratchet's pre-commit hook block (runs `ratchet check --staged`).
    Install {
        /// Install even if an external hook manager (husky, lefthook, pre-commit) is detected.
        #[arg(long)]
        force: bool,
    },
    /// Remove Ratchet's pre-commit hook block.
    Uninstall,
    /// Show whether Ratchet's pre-commit hook is installed.
    Status,
}

#[derive(Subcommand)]
pub(crate) enum CiAction {
    /// Generate a GitHub Actions workflow (.github/workflows/ratchet.yml).
    Init {
        /// Print the workflow YAML to stdout without writing a file.
        #[arg(long)]
        print: bool,
        /// Overwrite an existing .github/workflows/ratchet.yml.
        #[arg(long)]
        force: bool,
    },
    /// In a CI job: fetch the history `ratchet check --ci` needs and a short
    /// checkout (`fetch-depth: 2`) does not have.
    Fetch,
}

/// `ratchet lint --format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum LintFormat {
    Text,
    Json,
    Sarif,
    Github,
}

#[derive(Subcommand)]
enum Command {
    /// Typecheck guidance files: rule blocks and their examples, conflicts, unchecked claims, stale references.
    #[command(after_help = "Exit status: 0 when there is no error (with --strict, no warning either), 1 when there is one, 2 when lint could not run.\n\n\
        A directory or file listed in .ratchet/ignore (one path per line, no patterns) gives the plan no rules\n\
        and is left out of `ratchet lint`, unless it is named on the command line.")]
    Lint {
        /// Files or directories to lint. Default: the guidance files of this repository.
        #[arg(value_name = "PATH")]
        paths: Vec<PathBuf>,
        /// Print the diagnostics and the summary as JSON.
        #[arg(long)]
        json: bool,
        /// How to print: text, json (as --json), sarif (for code scanning), or
        /// github (text, then annotations a pull request shows on its lines).
        #[arg(long, value_enum, value_name = "FORMAT", conflicts_with = "json")]
        format: Option<LintFormat>,
        /// Warnings fail too (exit 1), and W104 is always raised.
        #[arg(long)]
        strict: bool,
        /// Show all unchecked prose/judgment claims (by default only enforceable claims are listed).
        #[arg(long)]
        all: bool,
        /// Apply strictly deterministic, safe fixes (W103/W105 case mismatches, E001 indented fences).
        #[arg(long)]
        fix: bool,
        /// Also insert `level: enforce` ```rule blocks for enforceable W102 unchecked claims (requires --fix).
        #[arg(long, requires = "fix")]
        rules: bool,
        /// Preview `--fix` changes without modifying any files.
        #[arg(long, requires = "fix")]
        dry_run: bool,
        /// Check paths in guidance files that are in no git repository against DIR
        /// (a workspace folder that holds several repositories).
        #[arg(long, value_name = "DIR")]
        root: Option<PathBuf>,
        /// Also report the warnings recorded in .ratchet/lint-baseline.json.
        #[arg(long)]
        no_baseline: bool,
    },
    /// Record today's lint warnings in .ratchet/lint-baseline.json, so `lint --strict` fails only on new ones.
    Baseline {
        /// Only remove entries whose warning is fixed; never add one.
        #[arg(long, conflicts_with = "reason")]
        prune: bool,
        /// Why warnings are being added to a baseline that already exists (shown by `ratchet check --ci`).
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
        /// Print what was recorded as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run every rule's inline examples; with --models, run the scenarios against real agents.
    Test {
        /// Agents to test against: <harness>[:<model>][@effort] (claude, agy, codex, cursor,
        /// gemini, amp, copilot, opencode), cmd:<executable>, built-in aliases (opus, sonnet,
        /// haiku, neon, flash, pro, gpt5, amp-rush, ...), or custom aliases/drivers from
        /// .ratchet/models.yaml. Comma-separated.
        #[arg(long, value_delimiter = ',', value_name = "SPEC", group = "model_mode")]
        models: Vec<String>,
        /// List built-in and custom (.ratchet/models.yaml) harnesses, aliases, and installed agent CLIs.
        #[arg(
            long,
            group = "model_mode",
            conflicts_with_all = ["models", "runs", "rule", "scenario", "enforce", "jobs", "timeout", "keep"]
        )]
        list_models: bool,
        /// Runs per scenario, model and arm.
        #[arg(long, value_name = "N", default_value_t = ratchet_modeltest::DEFAULT_RUNS, requires = "models", value_parser = clap::value_parser!(u32).range(1..))]
        runs: u32,
        /// Only scenarios that target this rule.
        #[arg(long, value_name = "ID", requires = "models")]
        rule: Option<String>,
        /// Only the scenario with this name.
        #[arg(long, value_name = "NAME", requires = "models")]
        scenario: Option<String>,
        /// Also run an arm with every rule enforced, reported beside the prose-only arm.
        #[arg(long, requires = "models")]
        enforce: bool,
        /// Agent runs in flight at once.
        #[arg(long, value_name = "J", default_value_t = ratchet_modeltest::DEFAULT_JOBS, requires = "models")]
        jobs: usize,
        /// Seconds one agent run may take.
        #[arg(long, value_name = "SECONDS", default_value_t = ratchet_modeltest::DEFAULT_TIMEOUT_SECS, requires = "models")]
        timeout: u64,
        /// Keep the sandboxes and print their paths.
        #[arg(long, requires = "models")]
        keep: bool,
        /// Print fixture results, model-test report, or --list-models catalog as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Evaluate artifact rules over a commit range, working tree, or staged changes.
    Check {
        /// CI mode: rules from the base commit; exit 0 clean, 1 findings, 3 could not evaluate.
        #[arg(long)]
        ci: bool,
        /// Check only staged changes (for git pre-commit hooks).
        #[arg(long, conflicts_with = "ci")]
        staged: bool,
        /// Print findings as JSON.
        #[arg(long)]
        json: bool,
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        head: Option<String>,
    },
    /// Detect guidance and toolchain, propose checks (enforced by default; use --level ask|warn|shadow to downgrade), and install hooks.
    Init {
        /// Accept all proposals without asking (non-interactive).
        #[arg(long)]
        yes: bool,
        /// Starting level for proposed checks: enforce (default), ask, warn, or shadow.
        #[arg(long, value_name = "LEVEL")]
        level: Option<String>,
        /// Write proposed rules inline as ```rule blocks in their source guidance files.
        #[arg(long)]
        inline: bool,
        /// Preview proposed rules and backtest hits without writing any files or hooks.
        #[arg(long)]
        dry_run: bool,
        /// On an already-configured repo, add newly discovered non-duplicate proposals.
        #[arg(long)]
        merge: bool,
        /// Write only rules, do not sync harness hooks.
        #[arg(long)]
        no_hooks: bool,
        /// Which harness gets hooks: claude, antigravity, codex, cursor, gemini, amp, copilot, opencode, windsurf, all, or comma-separated.
        /// Default: auto-detected from existing hooks, repo markers, or PATH.
        #[arg(long, value_name = "NAME")]
        harness: Option<String>,
        /// Explicit path to the ratchet binary to write into harness hooks.
        #[arg(long, value_name = "PATH")]
        bin: Option<PathBuf>,
        /// Also install Ratchet's Git pre-commit hook (`ratchet check --staged`).
        #[arg(long)]
        git_hook: bool,
        /// Also generate .github/workflows/ratchet.yml for CI checks.
        #[arg(long)]
        ci: bool,
    },
    /// Turnkey 1-command onboarding: audit, install rules (enforced by default), sync hooks, and run fixture self-test.
    Setup {
        /// Starting level for installed rules: enforce (default), ask, warn, or shadow.
        #[arg(long, value_name = "LEVEL")]
        level: Option<String>,
        /// Write proposed rules inline as ```rule blocks in their source guidance files.
        #[arg(long)]
        inline: bool,
        /// Also install Ratchet's Git pre-commit hook (`ratchet check --staged`).
        #[arg(long)]
        git_hook: bool,
        /// Also generate .github/workflows/ratchet.yml for CI checks.
        #[arg(long)]
        ci: bool,
        /// Which harness gets hooks: claude, antigravity, codex, cursor, gemini, amp, copilot, opencode, windsurf, all, or comma-separated.
        /// Default: auto-detected from existing hooks, repo markers, or PATH.
        #[arg(long, value_name = "NAME")]
        harness: Option<String>,
        /// Accept and install without interactive prompts.
        #[arg(long)]
        yes: bool,
        /// Preview setup steps and fixture checks without writing any files or hooks.
        #[arg(long)]
        dry_run: bool,
    },
    /// Write hooks for detected or selected harnesses (Claude, Antigravity, Codex, Cursor, Gemini, Amp, Copilot, OpenCode, Windsurf).
    Sync {
        /// Which harness gets hooks: claude, antigravity, codex, cursor, gemini, amp, copilot, opencode, windsurf, all, or comma-separated.
        /// Default: auto-detected from existing hooks, repo markers, or PATH.
        #[arg(long, value_name = "NAME")]
        harness: Option<String>,
        /// Explicit path to the ratchet binary to write into harness hooks.
        #[arg(long, value_name = "PATH", conflicts_with = "shared")]
        bin: Option<PathBuf>,
        /// Write team-shared hooks with a graceful fallback when `ratchet` is not installed (supported: claude, antigravity, cursor, codex, windsurf, gemini).
        #[arg(long)]
        shared: bool,
    },
    /// Scan recent git commits and local agent sessions against rules (works before `ratchet init`).
    Audit {
        /// Maximum number of recent git commits to scan.
        #[arg(long, value_name = "N", default_value_t = ratchet_io::backtest::DEFAULT_MAX_COMMITS)]
        commits: usize,
        /// Skip scanning local agent session transcripts.
        #[arg(long)]
        no_sessions: bool,
        /// Print the audit report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Add a curated starter pack of checks to .ratchet/checks.yaml or inline ```rule blocks.
    Add {
        /// Name of the starter pack to add (see --list).
        pack: Option<String>,
        /// List available starter packs.
        #[arg(long)]
        list: bool,
        /// Starting level for added checks: enforce (default), ask, warn, or shadow.
        #[arg(long, value_name = "LEVEL")]
        level: Option<String>,
        /// Append rules inline as ```rule blocks to FILE (default: existing CLAUDE.md/AGENTS.md/GEMINI.md).
        #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "FILE")]
        inline: Option<String>,
        /// Write only rules, do not sync harness hooks.
        #[arg(long)]
        no_hooks: bool,
        /// Which harness gets hooks: claude, antigravity, codex, cursor, gemini, amp, copilot, opencode, windsurf, all, or comma-separated.
        #[arg(long, value_name = "NAME")]
        harness: Option<String>,
    },
    /// Deterministically verify candidate rules from stdin or a file, or generate an LLM rule-authoring prompt.
    Propose {
        /// Read candidate ```rule markdown blocks or checks.yaml rules from stdin.
        #[arg(long, conflicts_with_all = ["file", "prompt"])]
        stdin: bool,
        /// Read candidate ```rule markdown blocks or checks.yaml rules from a file.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["stdin", "prompt"])]
        file: Option<PathBuf>,
        /// Print a compact, pipe-ready LLM prompt from unchecked guidance claims (pipe into an agent, then `ratchet propose --stdin`).
        #[arg(long, conflicts_with_all = ["stdin", "file"])]
        prompt: bool,
        /// Starting level for accepted rules: enforce (default), ask, warn, or shadow.
        #[arg(long, value_name = "LEVEL")]
        level: Option<String>,
        /// Insert accepted rules inline as ```rule blocks into their source markdown files.
        #[arg(long)]
        inline: bool,
        /// Verify and report accepted/rejected rules without writing any files or hooks.
        #[arg(long)]
        dry_run: bool,
        /// Write rules only, do not sync harness hooks.
        #[arg(long)]
        no_hooks: bool,
        /// Which harness gets hooks: claude, antigravity, codex, cursor, gemini, amp, copilot, opencode, windsurf, all, or comma-separated.
        #[arg(long, value_name = "NAME")]
        harness: Option<String>,
    },
    /// Instantly dry-run a shell command, file write/read, or tool call against loaded rules.
    Try {
        /// Test a file write path instead of a shell command.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["command", "read", "tool"])]
        write: Option<String>,
        /// Content to scan against `when: write` rules with `pattern:` (requires --write).
        #[arg(long, value_name = "TEXT", requires = "write", conflicts_with_all = ["command", "read", "tool"])]
        content: Option<String>,
        /// Test a file read path (`when: read` rules).
        #[arg(long, value_name = "PATH", conflicts_with_all = ["command", "write", "tool"])]
        read: Option<String>,
        /// Test an MCP or generic tool call (`when: tool` rules).
        #[arg(long, value_name = "NAME", conflicts_with_all = ["command", "write", "read"])]
        tool: Option<String>,
        /// JSON arguments for `--tool` (default: `{}`).
        #[arg(long, value_name = "JSON", requires = "tool", conflicts_with_all = ["command", "write", "read"])]
        args: Option<String>,
        /// Print the dry-run result as JSON.
        #[arg(long)]
        json: bool,
        /// Shell command to evaluate (quote as one string or pass words directly).
        #[arg(value_name = "COMMAND", trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Raise a check's level (shadow -> warn -> ask -> enforce).
    Promote {
        /// Check id to promote (omit when using --suggested).
        id: Option<String>,
        #[arg(long)]
        to: Option<String>,
        /// Promote all qualifying shadow/warn checks that have hits and 0 disputes.
        #[arg(long)]
        suggested: bool,
    },
    /// Lower a check's level and record the reason in its rule block or checks.yaml.
    Demote {
        id: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        to: Option<String>,
    },
    /// Dispute a check: set it to shadow on this machine at once.
    Wrong { id: String },
    /// Allow one blocked command, file write/read, or tool call once without turning the rule off.
    Approve {
        /// Approve a file write path instead of a shell command.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["command", "read", "tool", "list", "clear"])]
        write: Option<String>,
        /// Approve a file read path instead of a shell command.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["command", "write", "tool", "list", "clear"])]
        read: Option<String>,
        /// Approve an MCP or generic tool call instead of a shell command.
        #[arg(long, value_name = "NAME", conflicts_with_all = ["command", "write", "read", "list", "clear"])]
        tool: Option<String>,
        /// Scope the one-shot approval to a single rule id.
        #[arg(long, value_name = "ID", conflicts_with_all = ["list", "clear"])]
        rule: Option<String>,
        /// How long the approval stays valid (default: 2m; e.g. 60s, 5m, 1h).
        #[arg(long, value_name = "DURATION", default_value = "2m", conflicts_with_all = ["list", "clear"])]
        ttl: String,
        /// Number of uses before expiring (default: 1).
        #[arg(long, value_name = "N", default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=100), conflicts_with_all = ["list", "clear"])]
        uses: u32,
        /// List active one-shot approvals.
        #[arg(long, conflicts_with_all = ["clear", "command", "write", "read", "tool"])]
        list: bool,
        /// Revoke all pending one-shot approvals.
        #[arg(long, conflicts_with_all = ["list", "command", "write", "read", "tool"])]
        clear: bool,
        /// Print the approval result as JSON.
        #[arg(long)]
        json: bool,
        /// Shell command to approve once (omit to approve the most recently blocked call).
        #[arg(value_name = "COMMAND", trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Show checks, levels, ROI summary and recorded hits.
    Status {
        /// Print the status report as JSON.
        #[arg(long)]
        json: bool,
        /// Show all checks, including 0-hit shadow checks.
        #[arg(long)]
        all: bool,
        /// Only count events within this window (e.g. 24h, 7d, 30m).
        #[arg(long, value_name = "DURATION")]
        since: Option<String>,
    },
    /// Show one check whole: where it is defined, what it matches, its examples and its hits.
    Show {
        /// Check id (`ratchet status --all` lists them).
        id: String,
        /// Print the check as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect recent events from events.jsonl.
    Log {
        /// Filter events to one rule id.
        #[arg(long, value_name = "ID")]
        rule: Option<String>,
        /// Filter events by kind: violation, ask, warn, shadow, approved, dispute, fail-open, deferral, or slow-hook.
        #[arg(long, value_name = "KIND")]
        kind: Option<String>,
        /// Only show events within this window (e.g. 30m, 24h, 7d).
        #[arg(long, value_name = "DURATION")]
        since: Option<String>,
        /// Maximum number of events to show (newest first).
        #[arg(long, value_name = "N", default_value_t = 50)]
        limit: usize,
        /// Print events as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Diagnose (and optionally repair with --fix) the installation.
    Doctor {
        /// Repair stale/missing/ephemeral hooks, plan cache, git exclude lines, and tripped circuit breaker.
        #[arg(long)]
        fix: bool,
        /// Print the doctor report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Install, check, or remove Ratchet's Git pre-commit hook.
    GitHook {
        #[command(subcommand)]
        action: GitHookAction,
    },
    /// Generate CI workflow files for Ratchet.
    Ci {
        #[command(subcommand)]
        action: CiAction,
    },
    /// Remove the hooks block (keeps rules and local state).
    Off,
    /// Restore the hooks block and clear the disabled marker.
    On,
    /// Remove hooks, git pre-commit block, and local state.
    Uninstall {
        /// Leave .ratchet/checks.yaml in place.
        #[arg(long)]
        keep_rules: bool,
    },
    /// Update ratchet to the latest (or a specified) GitHub release.
    Update {
        /// Check whether a newer version is available without installing it.
        #[arg(long)]
        check: bool,
        /// Install a specific release tag (e.g. v0.1.1 or 0.1.1).
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
        /// Re-install even if already on the target version.
        #[arg(long)]
        force: bool,
        /// Install on the checksum alone: do not have `gh` verify the
        /// build provenance attestation of the archive. With
        /// RATCHET_REQUIRE_ATTESTATION set, nothing is installed then.
        #[arg(long)]
        skip_attestation: bool,
        /// Print update status/result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Print a shell completion script (bash, zsh, fish, powershell, elvish).
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Hook entry (reads the hook JSON on stdin; `--harness <name>` for non-Claude harnesses).
    #[command(hide = true)]
    Hook {
        event: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
}

/// The completion script of `shell`: Ratchet's own text, made from the
/// command-line definition. The hidden `hook` entry is for harnesses, and
/// is left out.
pub(crate) fn completion_script(shell: clap_complete::Shell) -> Vec<u8> {
    use clap::CommandFactory;
    let full = Cli::command();
    let mut cmd = clap::Command::new("ratchet").version(env!("CARGO_PKG_VERSION"));
    cmd = cmd.args(full.get_arguments().cloned());
    cmd = cmd.subcommands(full.get_subcommands().filter(|c| !c.is_hide_set()).cloned());
    let mut out = Vec::new();
    clap_complete::generate(shell, &mut cmd, "ratchet", &mut out);
    out
}

pub fn main_entry() {
    // Hot path first: no clap, exit discipline owned by ratchet-hook.
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("hook") {
        let event = args.next().unwrap_or_default();
        let rest: Vec<String> = args.collect();
        ratchet_hook::main_entry(&event, &rest);
    }

    // From here on, everything Ratchet itself writes to stderr goes
    // through `style::err_str`: a panic too.
    std::panic::set_hook(Box::new(|info| {
        let trace = std::backtrace::Backtrace::capture();
        let mut text = format!("ratchet: internal error: {info}\n");
        if trace.status() == std::backtrace::BacktraceStatus::Captured {
            text.push_str(&format!("{trace}\n"));
        } else {
            text.push_str("  note: run with `RUST_BACKTRACE=1` for a backtrace, and please report this\n");
        }
        style::err_str(&text);
    }));
    // A way for the tests to reach the hook above. Not in a release build.
    #[cfg(debug_assertions)]
    if let Some(message) = std::env::var_os("RATCHET_DEBUG_PANIC") {
        panic!("{}", message.to_string_lossy());
    }

    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        // An argument error quotes the argument, and in a workflow an
        // argument can be a file name of the repository. Help and version
        // are Ratchet's own text and go to stdout as before.
        Err(err) if err.use_stderr() && style::in_github_actions() => {
            style::err_str(&err.render().to_string());
            std::process::exit(err.exit_code());
        }
        Err(err) => err.exit(),
    };
    style::set_color_choice(cli.color);
    let code = match commands::run(cli.command) {
        Ok(code) => code,
        Err(err) => {
            style::finish();
            style::errln!("ratchet: {err:#}");
            2
        }
    };
    let written = style::finish();
    std::process::exit(if code == 0 && !written { 2 } else { code });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("ratchet").chain(args.iter().copied()))
    }

    #[test]
    fn cli_definition_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    /// The hook's human-only guard finds the subcommand past the value of a
    /// global option (`ratchet --color never off`) with a list of its own,
    /// since `ratchet-hook` cannot see this definition. The list must name
    /// every option, long or short, alias or not, that can stand before
    /// the subcommand and takes a value; and clap must not take a prefix
    /// of an option or a subcommand for the whole (`--col`, `of`), which
    /// the guard does not read.
    #[test]
    fn the_guard_knows_every_option_before_the_subcommand_that_takes_a_value() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let mut found = std::collections::BTreeSet::new();
        for arg in cmd.get_arguments().filter(|a| a.get_action().takes_values() && !a.is_positional()) {
            for long in arg.get_long_and_visible_aliases().unwrap_or_default().into_iter().chain(arg.get_all_aliases().unwrap_or_default()) {
                found.insert(format!("--{long}"));
            }
            for short in arg.get_short_and_visible_aliases().unwrap_or_default().into_iter().chain(arg.get_all_short_aliases().unwrap_or_default()) {
                found.insert(format!("-{short}"));
            }
        }
        let listed: std::collections::BTreeSet<String> =
            ratchet_hook::GLOBAL_OPTIONS_WITH_VALUE.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(found, listed);
        for option in &found {
            assert!(parse(&[option, "never", "status"]).is_ok(), "{option}");
            assert!(parse(&[&option[..option.len() - 1], "never", "status"]).is_err(), "a prefix of {option}");
        }
        assert!(parse(&["of"]).is_err() && parse(&["appr"]).is_err(), "a prefix of a subcommand");
        // A global option also stands after the subcommand.
        assert!(parse(&["git-hook", "--color", "never", "status"]).is_ok());
    }

    #[test]
    fn help_hides_hook_and_shows_workflow() {
        use clap::CommandFactory;
        let help = Cli::command().render_help().to_string();
        assert!(help.contains("Typical workflow:"), "{help}");
        // The typechecker comes first, in the list and in the workflow.
        let commands = &help[help.find("Commands:").unwrap()..];
        let first = commands.lines().nth(1).unwrap();
        assert!(first.trim_start().starts_with("lint "), "{first}");
        assert!(help.contains("1. ratchet lint "), "{help}");
        assert!(help.contains("git-hook") && help.contains("ci"), "{help}");
        assert!(!help.contains("  hook "), "hook subcommand must be hidden:\n{help}");
    }

    #[test]
    fn completion_scripts_name_every_visible_command_and_not_the_hook() {
        use clap::{CommandFactory, ValueEnum};
        for shell in clap_complete::Shell::value_variants() {
            let script = String::from_utf8(completion_script(*shell)).unwrap();
            for sub in Cli::command().get_subcommands().filter(|c| !c.is_hide_set()) {
                assert!(script.contains(sub.get_name()), "{shell}: {}", sub.get_name());
            }
            assert!(!script.contains("ratchet__hook") && !script.contains("Hook entry"), "{shell}");
        }
    }

    #[test]
    fn a_mistyped_command_or_option_is_answered_with_the_nearest_one() {
        let text = |args: &[&str]| parse(args).err().unwrap().render().to_string();
        assert!(text(&["lnit"]).contains("'lint'"), "{}", text(&["lnit"]));
        assert!(text(&["lint", "--strct"]).contains("'--strict'"), "{}", text(&["lint", "--strct"]));
    }

    #[test]
    fn test_flags() {
        match parse(&["test"]).unwrap().command {
            Command::Test { models, list_models, runs, enforce, .. } => {
                assert!(models.is_empty() && !list_models && !enforce);
                assert_eq!(runs, ratchet_modeltest::DEFAULT_RUNS);
            }
            _ => panic!("not test"),
        }
        match parse(&["test", "--json"]).unwrap().command {
            Command::Test { models, list_models, json, .. } => {
                assert!(models.is_empty() && !list_models && json);
            }
            _ => panic!("not test"),
        }
        match parse(&["test", "--list-models", "--json"]).unwrap().command {
            Command::Test { models, list_models, json, .. } => {
                assert!(models.is_empty() && list_models && json);
            }
            _ => panic!("not test"),
        }
        match parse(&["test", "--models", "opus,cmd:./fake.sh", "--runs", "8", "--enforce", "--rule", "pnpm-only", "--jobs", "4", "--timeout", "90", "--keep", "--json"]).unwrap().command {
            Command::Test { models, list_models, runs, rule, scenario, enforce, jobs, timeout, keep, json } => {
                assert_eq!(models, ["opus", "cmd:./fake.sh"]);
                assert!(!list_models);
                assert_eq!((runs, jobs, timeout), (8, 4, 90));
                assert_eq!(rule.as_deref(), Some("pnpm-only"));
                assert!(scenario.is_none() && enforce && keep && json);
            }
            _ => panic!("not test"),
        }
        // The model-test flags mean nothing without --models.
        assert!(parse(&["test", "--runs", "2"]).is_err());
        assert!(parse(&["test", "--enforce"]).is_err());
        assert!(parse(&["test", "--models", "opus", "--runs", "0"]).is_err());
        assert!(parse(&["test", "--list-models", "--models", "opus"]).is_err());
        assert!(parse(&["test", "--list-models", "--runs", "2"]).is_err());
    }

    #[test]
    fn lint_flags() {
        match parse(&["lint"]).unwrap().command {
            Command::Lint { paths, json, format, strict, all, fix, rules, dry_run, root, no_baseline } => {
                assert!(paths.is_empty() && !json && !strict && !all && !fix && !rules && !dry_run && root.is_none() && !no_baseline);
                assert_eq!(format, None);
            }
            _ => panic!("not lint"),
        }
        match parse(&["lint", "CLAUDE.md", "skills", "--strict", "--json", "--all", "--fix", "--rules", "--dry-run", "--root", "..", "--no-baseline"]).unwrap().command {
            Command::Lint { paths, json, strict, all, fix, rules, dry_run, root, no_baseline, .. } => {
                assert_eq!(paths.len(), 2);
                assert!(json && strict && all && fix && rules && dry_run && no_baseline);
                assert_eq!(root, Some(PathBuf::from("..")));
            }
            _ => panic!("not lint"),
        }
        assert!(parse(&["lint", "--dry-run"]).is_err());
        for (name, want) in [("text", LintFormat::Text), ("json", LintFormat::Json), ("sarif", LintFormat::Sarif), ("github", LintFormat::Github)] {
            match parse(&["lint", "--format", name]).unwrap().command {
                Command::Lint { format, .. } => assert_eq!(format, Some(want)),
                _ => panic!("not lint"),
            }
        }
        assert!(parse(&["lint", "--format", "xml"]).is_err());
        assert!(parse(&["lint", "--format", "sarif", "--json"]).is_err());
        assert!(parse(&["lint", "--rules"]).is_err());
        match parse(&["baseline", "--reason", "vendored", "--json"]).unwrap().command {
            Command::Baseline { prune, reason, json } => assert!(!prune && json && reason.as_deref() == Some("vendored")),
            _ => panic!("not baseline"),
        }
        assert!(parse(&["baseline", "--prune", "--reason", "x"]).is_err());
    }

    #[test]
    fn new_command_flags() {
        match parse(&["init", "--yes", "--inline", "--dry-run", "--merge", "--git-hook", "--ci", "--bin", "/usr/local/bin/ratchet"]).unwrap().command {
            Command::Init { yes, inline, dry_run, merge, git_hook, ci, bin, .. } => {
                assert!(yes && inline && dry_run && merge && git_hook && ci);
                assert_eq!(bin.as_deref(), Some(std::path::Path::new("/usr/local/bin/ratchet")));
            }
            _ => panic!("not init"),
        }
        match parse(&["sync", "--harness", "all", "--bin", "/opt/bin/ratchet"]).unwrap().command {
            Command::Sync { harness, bin, shared } => {
                assert_eq!(harness.as_deref(), Some("all"));
                assert_eq!(bin.as_deref(), Some(std::path::Path::new("/opt/bin/ratchet")));
                assert!(!shared);
            }
            _ => panic!("not sync"),
        }
        match parse(&["sync", "--shared"]).unwrap().command {
            Command::Sync { harness, bin, shared } => {
                assert!(harness.is_none() && bin.is_none() && shared);
            }
            _ => panic!("not sync"),
        }
        assert!(parse(&["sync", "--shared", "--bin", "/opt/bin/ratchet"]).is_err());
        match parse(&["audit", "--commits", "50", "--no-sessions", "--json"]).unwrap().command {
            Command::Audit { commits, no_sessions, json } => {
                assert_eq!(commits, 50);
                assert!(no_sessions && json);
            }
            _ => panic!("not audit"),
        }
        match parse(&["add", "--list"]).unwrap().command {
            Command::Add { pack, list, inline, .. } => assert!(pack.is_none() && list && inline.is_none()),
            _ => panic!("not add"),
        }
        match parse(&["add", "git-hygiene", "--level", "warn", "--no-hooks"]).unwrap().command {
            Command::Add { pack, list, level, inline, no_hooks, .. } => {
                assert_eq!(pack.as_deref(), Some("git-hygiene"));
                assert!(!list && no_hooks && inline.is_none());
                assert_eq!(level.as_deref(), Some("warn"));
            }
            _ => panic!("not add"),
        }
        match parse(&["add", "git-hygiene", "--inline"]).unwrap().command {
            Command::Add { pack, inline, .. } => {
                assert_eq!(pack.as_deref(), Some("git-hygiene"));
                assert_eq!(inline.as_deref(), Some(""));
            }
            _ => panic!("not add"),
        }
        match parse(&["add", "git-hygiene", "--inline", "AGENTS.md", "--level", "warn"]).unwrap().command {
            Command::Add { pack, inline, level, .. } => {
                assert_eq!(pack.as_deref(), Some("git-hygiene"));
                assert_eq!(inline.as_deref(), Some("AGENTS.md"));
                assert_eq!(level.as_deref(), Some("warn"));
            }
            _ => panic!("not add"),
        }
        match parse(&["doctor", "--fix", "--json"]).unwrap().command {
            Command::Doctor { fix, json } => assert!(fix && json),
            _ => panic!("not doctor"),
        }
        match parse(&["git-hook", "install", "--force"]).unwrap().command {
            Command::GitHook { action: GitHookAction::Install { force } } => assert!(force),
            _ => panic!("not git-hook install"),
        }
        match parse(&["git-hook", "uninstall"]).unwrap().command {
            Command::GitHook { action: GitHookAction::Uninstall } => {}
            _ => panic!("not git-hook uninstall"),
        }
        match parse(&["git-hook", "status"]).unwrap().command {
            Command::GitHook { action: GitHookAction::Status } => {}
            _ => panic!("not git-hook status"),
        }
        match parse(&["ci", "init", "--print", "--force"]).unwrap().command {
            Command::Ci { action: CiAction::Init { print, force } } => assert!(print && force),
            _ => panic!("not ci init"),
        }
        match parse(&["status", "--json", "--all", "--since", "7d"]).unwrap().command {
            Command::Status { json, all, since } => {
                assert!(json && all);
                assert_eq!(since.as_deref(), Some("7d"));
            }
            _ => panic!("not status"),
        }
        match parse(&["promote", "--suggested", "--to", "enforce"]).unwrap().command {
            Command::Promote { id, to, suggested } => {
                assert!(id.is_none() && suggested);
                assert_eq!(to.as_deref(), Some("enforce"));
            }
            _ => panic!("not promote"),
        }
        match parse(&["log", "--rule", "pnpm-only", "--kind", "slow-hook", "--since", "24h", "--limit", "10", "--json"]).unwrap().command {
            Command::Log { rule, kind, since, limit, json } => {
                assert_eq!(rule.as_deref(), Some("pnpm-only"));
                assert_eq!(kind.as_deref(), Some("slow-hook"));
                assert_eq!(since.as_deref(), Some("24h"));
                assert_eq!(limit, 10);
                assert!(json);
            }
            _ => panic!("not log"),
        }
        match parse(&["show", "pnpm-only", "--json"]).unwrap().command {
            Command::Show { id, json } => assert!(id == "pnpm-only" && json),
            _ => panic!("not show"),
        }
        assert!(parse(&["show"]).is_err());
        let colored = parse(&["--color", "always", "status"]).unwrap();
        assert_eq!(colored.color, style::ColorChoice::Always);
        let uncolored = parse(&["status", "--color", "never"]).unwrap();
        assert_eq!(uncolored.color, style::ColorChoice::Never);
        match parse(&["check", "--staged", "--json"]).unwrap().command {
            Command::Check { ci, staged, json, .. } => assert!(!ci && staged && json),
            _ => panic!("not check"),
        }
        assert!(parse(&["check", "--ci", "--staged"]).is_err());

        match parse(&["setup", "--level", "warn", "--inline", "--git-hook", "--ci", "--harness", "claude,cursor", "--yes", "--dry-run"]).unwrap().command {
            Command::Setup { level, inline, git_hook, ci, harness, yes, dry_run } => {
                assert_eq!(level.as_deref(), Some("warn"));
                assert!(inline && git_hook && ci && yes && dry_run);
                assert_eq!(harness.as_deref(), Some("claude,cursor"));
            }
            _ => panic!("not setup"),
        }
        match parse(&["propose", "--stdin", "--level", "shadow", "--inline", "--dry-run", "--no-hooks"]).unwrap().command {
            Command::Propose { stdin, file, prompt, level, inline, dry_run, no_hooks, .. } => {
                assert!(stdin && file.is_none() && !prompt && inline && dry_run && no_hooks);
                assert_eq!(level.as_deref(), Some("shadow"));
            }
            _ => panic!("not propose"),
        }
        match parse(&["propose", "--file", "rules.md"]).unwrap().command {
            Command::Propose { stdin, file, prompt, .. } => {
                assert!(!stdin && !prompt);
                assert_eq!(file.as_deref(), Some(std::path::Path::new("rules.md")));
            }
            _ => panic!("not propose"),
        }
        match parse(&["propose", "--prompt"]).unwrap().command {
            Command::Propose { stdin, file, prompt, .. } => {
                assert!(!stdin && file.is_none() && prompt);
            }
            _ => panic!("not propose"),
        }
        assert!(parse(&["propose", "--stdin", "--file", "rules.md"]).is_err());
        assert!(parse(&["propose", "--prompt", "--stdin"]).is_err());
        assert!(parse(&["propose", "--prompt", "--file", "rules.md"]).is_err());
        match parse(&["try", "--json", "git", "commit", "--no-verify"]).unwrap().command {
            Command::Try { write, content, read, tool, args, json, command } => {
                assert!(write.is_none() && content.is_none() && read.is_none() && tool.is_none() && args.is_none() && json);
                assert_eq!(command, ["git", "commit", "--no-verify"]);
            }
            _ => panic!("not try"),
        }
        match parse(&["try", "--write", ".env", "--content", "SECRET=1", "--json"]).unwrap().command {
            Command::Try { write, content, read, tool, args, json, command } => {
                assert_eq!(write.as_deref(), Some(".env"));
                assert_eq!(content.as_deref(), Some("SECRET=1"));
                assert!(read.is_none() && tool.is_none() && args.is_none() && json && command.is_empty());
            }
            _ => panic!("not try"),
        }
        match parse(&["try", "--read", ".env", "--json"]).unwrap().command {
            Command::Try { write, read, tool, json, command, .. } => {
                assert!(write.is_none() && tool.is_none() && json && command.is_empty());
                assert_eq!(read.as_deref(), Some(".env"));
            }
            _ => panic!("not try"),
        }
        match parse(&["try", "--tool", "mcp__prod__sql", "--args", "{\"sql\":\"DROP TABLE\"}"]).unwrap().command {
            Command::Try { tool, args, .. } => {
                assert_eq!(tool.as_deref(), Some("mcp__prod__sql"));
                assert_eq!(args.as_deref(), Some("{\"sql\":\"DROP TABLE\"}"));
            }
            _ => panic!("not try"),
        }
        assert!(parse(&["try", "--write", ".env", "npm", "install"]).is_err());
        assert!(parse(&["try", "--read", ".env", "--write", ".env"]).is_err());
        assert!(parse(&["try", "--content", "abc", "npm", "install"]).is_err());
        assert!(parse(&["try", "--args", "{}", "npm", "install"]).is_err());

        match parse(&["approve", "--read", ".env", "--uses", "2", "--json"]).unwrap().command {
            Command::Approve { write, read, tool, uses, json, command, .. } => {
                assert!(write.is_none() && tool.is_none() && command.is_empty() && json);
                assert_eq!(read.as_deref(), Some(".env"));
                assert_eq!(uses, 2);
            }
            _ => panic!("not approve"),
        }
        match parse(&["approve", "--tool", "mcp__prod__sql"]).unwrap().command {
            Command::Approve { write, read, tool, command, .. } => {
                assert!(write.is_none() && read.is_none() && command.is_empty());
                assert_eq!(tool.as_deref(), Some("mcp__prod__sql"));
            }
            _ => panic!("not approve"),
        }
        assert!(parse(&["approve", "--read", ".env", "--write", ".env"]).is_err());
        assert!(parse(&["approve", "--read", ".env", "--tool", "mcp__prod__sql"]).is_err());
        assert!(parse(&["approve", "--read", ".env", "cat", ".env"]).is_err());
        assert!(parse(&["approve", "--tool", "mcp__prod__sql", "npm", "install"]).is_err());
        assert!(parse(&["approve", "--read", ".env", "--list"]).is_err());
        assert!(parse(&["approve", "--tool", "mcp__prod__sql", "--clear"]).is_err());
    }
}
