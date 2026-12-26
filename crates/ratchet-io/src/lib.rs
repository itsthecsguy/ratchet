//! ratchet-io: everything impure. `git` children (read-only, exec
//! form, `GIT_OPTIONAL_LOCKS=0`), the state directory, the event log, session
//! records, the unified 9-harness hook adapter registry (`harness`), per-harness
//! hook adapters (`settings`, `antigravity`, `codex`, `cursor`, `gemini`, `amp`,
//! `copilot`, `opencode`, `windsurf`), guidance discovery (`skills`), opt-in
//! user-wide guidance (`user_guidance`), plan
//! loading, transcript backtesting, and the watchdog.
#![forbid(unsafe_code)]

pub mod amp;
pub mod antigravity;
pub mod backtest;
pub mod branch;
pub mod codex;
pub mod copilot;
pub mod cursor;
pub mod gemini;
pub mod git;
pub mod githook;
pub mod harness;
pub mod opencode;
pub mod paths;
pub mod plan;
pub mod settings;
pub mod skills;
pub mod state;
pub mod transcript;
pub mod user_guidance;
mod waits;
pub mod watchdog;
pub mod windsurf;

#[cfg(test)]
mod testutil;

/// Debug builds only: sleeps for the milliseconds in `var`, so the tests can
/// make one step of a hook call slow (capped at 10 s). Compiled out of a
/// release build.
#[doc(hidden)]
pub fn test_delay(var: &str) {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var(var).ok().and_then(|v| v.parse::<u64>().ok()) {
        std::thread::sleep(std::time::Duration::from_millis(ms.min(10_000)));
    }
    #[cfg(not(debug_assertions))]
    let _ = var;
}
