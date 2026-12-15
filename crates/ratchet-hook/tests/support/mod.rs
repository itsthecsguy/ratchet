//! Scratch directories for this crate's integration tests.
//!
//! The same scheme as `ratchet_io`'s test helpers (where it is tested):
//! every directory a test process makes is under one root of its own, and
//! the next process removes the roots of the ones that have ended.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

const ROOT_PREFIX: &str = "ratchet-hook-tests";

/// `<temp>/ratchet-hook-tests-<pid>`, made on first use, after the roots
/// that ended processes left behind are removed.
pub fn process_root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let tmp = std::env::temp_dir();
        sweep(&tmp);
        let root = tmp.join(format!("{ROOT_PREFIX}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    })
}

/// Removes each directory `ratchet-hook-tests-<pid>` in `tmp` whose process
/// has ended: on Linux, one `/proc` has no entry for; elsewhere, one older
/// than an hour.
fn sweep(tmp: &Path) {
    let Ok(entries) = std::fs::read_dir(tmp) else { return };
    let proc_lists_processes = Path::new("/proc/self").exists();
    let me = std::process::id();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.strip_prefix(ROOT_PREFIX))
            .and_then(|rest| rest.strip_prefix('-'))
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|digits| digits.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me || !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let ended = if proc_lists_processes {
            !Path::new("/proc").join(pid.to_string()).exists()
        } else {
            entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| SystemTime::now().duration_since(t).ok())
                .is_some_and(|age| age > Duration::from_secs(3600))
        };
        if ended {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}
