//! Command implementations.
//!
//! Exit codes: 0 success, 1 a negative answer (findings, failing fixtures,
//! doctor problems, nothing written), 2 usage or environment error (from
//! `main`), 3 `check` could not evaluate.

mod approve;
mod audit;
mod baseline;
mod check;
mod ci;
mod doctor;
mod fixtures;
mod harness;
mod init;
mod log;
mod pack;
mod propose;
mod rules;
mod setup;
mod shared;
mod show;
mod status;
mod sync;
mod try_cmd;

use anyhow::{anyhow, bail, Result};
use ratchet_io::paths;

use crate::Command;

pub use fixtures::{example_hit, run_fixtures, Example, ExampleMatcher, FixtureOutcome};

/// Runs one CLI command and returns the process exit code.
pub fn run(command: Command) -> Result<i32> {
    match command {
        Command::Hook { event, rest } => ratchet_hook::main_entry(&event, &rest),
        Command::Init { yes, level, inline, dry_run, merge, no_hooks, harness, bin, git_hook, ci } => {
            init::init(init::InitOptions {
                yes,
                level: level.as_deref(),
                inline,
                dry_run,
                merge,
                no_hooks,
                harness: harness.as_deref(),
                bin: bin.as_deref(),
                git_hook,
                ci,
            })
        }
        Command::Setup { level, inline, git_hook, ci, harness, yes, dry_run } => setup::setup(setup::SetupOptions {
            level: level.as_deref(),
            inline,
            git_hook,
            ci,
            harness: harness.as_deref(),
            yes,
            dry_run,
        }),
        Command::Sync { harness, bin, shared } => sync::sync(harness.as_deref(), bin.as_deref(), shared),
        Command::Audit { commits, no_sessions, json } => audit::audit(commits, no_sessions, json),
        Command::Add { pack, list, level, inline, no_hooks, harness } => {
            pack::add_pack(pack.as_deref(), list, level.as_deref(), inline.as_deref(), no_hooks, harness.as_deref())
        }
        Command::Propose { stdin, file, prompt, level, inline, dry_run, no_hooks, harness } => {
            propose::propose(propose::ProposeOptions {
                stdin,
                file: file.as_deref(),
                prompt,
                level: level.as_deref(),
                inline,
                dry_run,
                no_hooks,
                harness: harness.as_deref(),
            })
        }
        Command::Try { write, content, read, tool, args, json, command } => try_cmd::try_cmd(try_cmd::TryOptions {
            write: write.as_deref(),
            content: content.as_deref(),
            read: read.as_deref(),
            tool: tool.as_deref(),
            args: args.as_deref(),
            json,
            command: &command,
        }),
        Command::Promote { id, to, suggested } => {
            if suggested {
                if id.is_some() {
                    bail!("cannot combine a check id with --suggested");
                }
                rules::promote_suggested(to.as_deref())
            } else {
                let id = id.ok_or_else(|| anyhow!("specify a check id, or pass --suggested"))?;
                rules::promote(&id, to.as_deref())
            }
        }
        Command::Demote { id, reason, to } => rules::demote(&id, &reason, to.as_deref()),
        Command::Wrong { id } => rules::wrong(&id),
        Command::Approve { write, read, tool, rule, ttl, uses, list, clear, json, command } => {
            approve::approve(approve::ApproveOptions {
                write: write.as_deref(),
                read: read.as_deref(),
                tool: tool.as_deref(),
                rule: rule.as_deref(),
                ttl: &ttl,
                uses,
                list,
                clear,
                json,
                command: &command,
                literal: approve::approve_has_double_dash(&std::env::args().collect::<Vec<_>>()),
            })
        }
        Command::Status { json, all, since } => status::status(json, all, since.as_deref()),
        Command::Show { id, json } => show::show(&id, json),
        Command::Completions { shell } => {
            crate::style::out_script(&crate::completion_script(shell));
            Ok(0)
        }
        Command::Log { rule, kind, since, limit, json } => log::log_events(log::LogOptions {
            rule: rule.as_deref(),
            kind: kind.as_deref(),
            since: since.as_deref(),
            limit,
            json,
        }),
        Command::Doctor { fix, json } => doctor::doctor(fix, json),
        Command::GitHook { action } => ci::git_hook_cmd(action),
        Command::Ci { action } => ci::ci_cmd(action),
        Command::Off => sync::off(),
        Command::On => sync::on(),
        Command::Uninstall { keep_rules } => sync::uninstall(keep_rules),
        Command::Update { check, version, force, skip_attestation, json } => crate::update::run(crate::update::UpdateOptions {
            check,
            version: version.as_deref(),
            force,
            json,
            skip_attestation,
        }),
        Command::Lint { paths, json, format, strict, all, fix, rules, dry_run, root, no_baseline } => {
            let format = match (json, format) {
                (true, _) | (_, Some(crate::LintFormat::Json)) => crate::lint::Format::Json,
                (_, Some(crate::LintFormat::Sarif)) => crate::lint::Format::Sarif,
                (_, Some(crate::LintFormat::Github)) => crate::lint::Format::Github,
                (false, Some(crate::LintFormat::Text) | None) => crate::lint::Format::Text,
            };
            ci::lint_cmd(paths, format, strict, all, fix, rules, dry_run, root, no_baseline)
        }
        Command::Baseline { prune, reason, json } => baseline::baseline_cmd(prune, reason.as_deref(), json),
        Command::Test { list_models: true, json, .. } => fixtures::test_list_models(json),
        Command::Test { models, json, .. } if models.is_empty() => {
            if !json {
                // The report quotes the `ok:` and `bad:` lines of the rules.
                crate::style::guard_report_in_actions();
            }
            fixtures::test(json)
        }
        Command::Test { models, list_models: _, runs, rule, scenario, enforce, jobs, timeout, keep, json } => {
            fixtures::test_models(ratchet_modeltest::Options {
                root: shared::find_root()?,
                ratchet_bin: paths::hook_binary_path(),
                models,
                runs,
                rule,
                scenario,
                enforce,
                jobs: jobs.max(1),
                timeout_secs: timeout,
                keep,
                json,
            })
        }
        Command::Check { ci, staged, json, base, head } => {
            Ok(check::check(ci, staged, json, base.as_deref(), head.as_deref()))
        }
    }
}
