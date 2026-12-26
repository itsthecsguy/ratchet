//! The integration tests of the `ratchet` command: one binary, a module per
//! file. `cargo test -p ratchet-cli --test cli approve` runs those with
//! `approve` in the module or test name.
//!
//! The tests run as threads of one process. A test puts environment
//! variables and a directory on the commands it starts, never on the process.
#![forbid(unsafe_code)]

mod common;

#[cfg(unix)]
mod alias_and_guard;
mod approve_and_ask;
mod block_rules;
#[cfg(unix)]
mod check_script;
#[cfg(unix)]
mod cursor_hook_shell;
mod evals;
#[cfg(unix)]
mod fresh_worktree;
#[cfg(unix)]
mod history_out_of_time;
mod launch_polish;
mod lint;
mod lint_gaps;
#[cfg(unix)]
mod model_test;
#[cfg(unix)]
mod partial_clones;
mod patch_by_name;
mod random_input;
mod release_pipeline;
#[cfg(unix)]
mod review_fixes;
mod seamless_cli;
#[cfg(unix)]
mod slow_hooks;
mod universal_harnesses;
mod update;
mod user_guidance;
#[cfg(unix)]
mod v012_gaps;
mod v013_fixes;
mod v014_features;
mod v015_features;
mod v017_fixes;
mod v020_baseline;
mod v020_formats;
mod v020_precision;
mod v020_skill_checks;
mod v021_fixes;
mod v022_fixes;
mod v030_skill_checks;
mod v040_core_matching;
mod v050_everyday;
mod v060_before_and_branches;
mod v061_plain_imperatives;
mod v070_dash_before_a_name;
mod v070_init_says_what_it_skipped;
mod v080_commands;
mod v080_core;
mod v080_hook;
mod v080_init_rules;
mod v080_io;
mod v080_lint;
#[cfg(unix)]
mod v080_modeltest;
mod v080_shell;
mod v080_syntax_and_scripts;
mod v3_ux;
