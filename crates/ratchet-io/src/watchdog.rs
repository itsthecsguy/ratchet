//! The watchdog: exit at the internal deadline.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Nobody has answered yet.
const ARMED: u8 = 0;
/// The main side (any thread but the watchdog's) answers: it has a decision
/// and is about to write it.
const MAIN: u8 = 1;
/// The watchdog answers.
const WATCHDOG: u8 = 2;

/// Who writes the answer: set once, by the first to claim it.
static ANSWER: AtomicU8 = AtomicU8::new(ARMED);

/// The watchdog thread's name, to tell it from the others.
const THREAD_NAME: &str = "ratchet-watchdog";

fn claim(owner: u8) -> bool {
    match ANSWER.compare_exchange(ARMED, owner, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => true,
        Err(current) => current == owner,
    }
}
/// Current expiration instant (may be extended when a Stop plan includes
/// `ArtifactCheck::Command` rules).
static DEADLINE: Mutex<Option<Instant>> = Mutex::new(None);

/// Starts a detached thread that, after `deadline`, runs `on_expire` (to
/// record the fail-open; it must be quick and must not panic) and then
/// terminates the process with exit code 0 and no output. Children started
/// through `git.rs` carry their own deadline and are killed there.
///
/// `on_expire` runs only when the watchdog has the answer (`claim_for_watchdog`).
pub fn arm(deadline: Duration, on_expire: Box<dyn FnOnce() + Send + 'static>) {
    arm_with_exit(
        deadline,
        Box::new(move || {
            if !claim_for_watchdog() {
                return 0;
            }
            on_expire();
            0
        }),
    );
}

/// Like [`arm`], except `on_expire` returns the process exit code (0 or 2)
/// so fail-closed hooks can emit their deny/block output and exit cleanly.
///
/// `on_expire` decides what to answer, then calls [`claim_for_watchdog`]
/// before it writes or records anything: when that is false the main side
/// has answered in the meantime, and `on_expire` must return without a
/// trace. The process exits with the code `on_expire` returns only when
/// the watchdog has the answer.
pub fn arm_with_exit(deadline: Duration, on_expire: Box<dyn FnOnce() -> i32 + Send + 'static>) {
    let initial = Instant::now() + deadline;
    if let Ok(mut guard) = DEADLINE.lock() {
        *guard = Some(initial);
    }
    let spawned = std::thread::Builder::new().name(THREAD_NAME.into()).spawn(move || {
        loop {
            let now = Instant::now();
            let target = DEADLINE.lock().ok().and_then(|g| *g).unwrap_or(initial);
            if now >= target {
                break;
            }
            std::thread::sleep(target.saturating_duration_since(now));
            if ANSWER.load(Ordering::SeqCst) == MAIN {
                return;
            }
        }
        if ANSWER.load(Ordering::SeqCst) == MAIN {
            return;
        }
        let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(on_expire)).unwrap_or(0);
        // `on_expire` panicked before it claimed the answer: the watchdog
        // still ends the process, silently, unless the main side answered.
        if !claim_for_watchdog() {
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

/// Claims the answer for the main side and stops the watchdog from ending
/// the process. Call it once the decision is made, just before writing the
/// output, so that a decision is never cut off half written.
///
/// False when the watchdog has claimed the answer first: it writes its own
/// and ends the process, so the caller must write nothing and wait
/// (`wait_for_watchdog`).
#[must_use]
pub fn disarm() -> bool {
    claim(MAIN)
}

/// Claims the answer for the watchdog. False when the main side has it.
pub fn claim_for_watchdog() -> bool {
    claim(WATCHDOG)
}

/// `disarm` or `claim_for_watchdog`, for the thread this runs on: for a
/// panic hook, which runs on whichever thread panicked.
#[must_use]
pub fn claim_for_this_thread() -> bool {
    if std::thread::current().name() == Some(THREAD_NAME) {
        claim_for_watchdog()
    } else {
        disarm()
    }
}

/// Never returns: for the main side once the watchdog has the answer. The
/// watchdog writes it and ends the process.
pub fn wait_for_watchdog() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}
