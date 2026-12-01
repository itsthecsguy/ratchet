//! The watchdog: exit at the internal deadline.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Set once the main thread has a decision and is about to write it.
static DISARMED: AtomicBool = AtomicBool::new(false);
/// Current expiration instant (may be extended when a Stop plan includes
/// `ArtifactCheck::Command` rules).
static DEADLINE: Mutex<Option<Instant>> = Mutex::new(None);

/// Starts a detached thread that, after `deadline`, runs `on_expire` (to
/// record the fail-open; it must be quick and must not panic) and then
/// terminates the process with exit code 0 and no output. Children started
/// through `git.rs` carry their own deadline and are killed there.
pub fn arm(deadline: Duration, on_expire: Box<dyn FnOnce() + Send + 'static>) {
    arm_with_exit(
        deadline,
        Box::new(move || {
            on_expire();
            0
        }),
    );
}

/// Like [`arm`], except `on_expire` returns the process exit code (0 or 2)
/// so fail-closed hooks can emit their deny/block output and exit cleanly.
pub fn arm_with_exit(deadline: Duration, on_expire: Box<dyn FnOnce() -> i32 + Send + 'static>) {
    let initial = Instant::now() + deadline;
    if let Ok(mut guard) = DEADLINE.lock() {
        *guard = Some(initial);
    }
    let spawned = std::thread::Builder::new().name("ratchet-watchdog".into()).spawn(move || {
        loop {
            let now = Instant::now();
            let target = DEADLINE.lock().ok().and_then(|g| *g).unwrap_or(initial);
            if now >= target {
                break;
            }
            std::thread::sleep(target.saturating_duration_since(now));
            if DISARMED.load(Ordering::SeqCst) {
                return;
            }
        }
        if DISARMED.load(Ordering::SeqCst) {
            return;
        }
        let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(on_expire)).unwrap_or(0);
        if DISARMED.load(Ordering::SeqCst) {
            return;
        }
        std::process::exit(if code == 2 { 2 } else { 0 });
    });
    // Without a watchdog thread the harness timeout is the only bound; the
    // work itself is still correct, so carry on.
    drop(spawned);
}

/// Extends an already-armed watchdog deadline to `target` if `target` is later.
pub fn extend_to(target: Instant) {
    if let Ok(mut guard) = DEADLINE.lock() {
        if guard.is_none_or(|cur| target > cur) {
            *guard = Some(target);
        }
    }
}

/// Stops the watchdog from ending the process. Call it once the decision is
/// made, just before writing the output, so that a decision is never cut
/// off half written.
pub fn disarm() {
    DISARMED.store(true, Ordering::SeqCst);
}
