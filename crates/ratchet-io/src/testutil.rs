//! Helpers for this crate's tests.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

static NEXT: AtomicU32 = AtomicU32::new(0);

const ROOT_PREFIX: &str = "ratchet-io-tests";

/// A fresh, empty, canonical directory under this process's root.
pub fn temp_dir(name: &str) -> PathBuf {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let dir = process_root().join(format!("{n}-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

/// `<temp>/ratchet-io-tests-<pid>`: every directory this test process makes
/// is under it. A test binary has no teardown, so the root outlives the
/// process; the next process removes the roots of the ones that have ended
/// (see [`sweep`]). Before, each run left its repositories behind, and a day
/// of runs filled the inodes of a tmpfs `/tmp`. The git this process starts
/// reads no configuration of whoever runs the tests: a global
/// `core.hooksPath` is where `githook` installs.
fn process_root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let tmp = std::env::temp_dir();
        sweep(&tmp, ROOT_PREFIX);
        let root = tmp.join(format!("{ROOT_PREFIX}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("GIT_CONFIG_GLOBAL", GIT_NULL_CONFIG);
        std::env::set_var("GIT_CONFIG_NOSYSTEM", "1");
        root
    })
}

/// Removes each directory `<prefix>-<pid>` in `tmp` whose process has
/// ended: on Linux, one `/proc` has no entry for; elsewhere, one older than
/// an hour. A symbolic link, a file, or a name with anything after the pid
/// is left alone, and so is this process's own root.
fn sweep(tmp: &Path, prefix: &str) {
    let Ok(entries) = std::fs::read_dir(tmp) else { return };
    let proc_lists_processes = Path::new("/proc/self").exists();
    let me = std::process::id();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.strip_prefix(prefix))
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

#[cfg(target_os = "linux")]
#[test]
fn the_root_of_an_ended_test_process_is_removed_and_others_are_kept() {
    let tmp = temp_dir("sweep");
    // No Linux pid reaches u32::MAX (pid_max is at most 2^22).
    let ended = tmp.join(format!("{ROOT_PREFIX}-{}", u32::MAX));
    let live = tmp.join(format!("{ROOT_PREFIX}-{}", std::process::id()));
    let other_name = tmp.join(format!("{ROOT_PREFIX}-{}-x", u32::MAX));
    let not_a_dir = tmp.join(format!("{ROOT_PREFIX}-{}", u32::MAX - 1));
    std::fs::create_dir_all(ended.join("repo/.git")).unwrap();
    std::fs::create_dir_all(&live).unwrap();
    std::fs::create_dir_all(&other_name).unwrap();
    std::fs::write(&not_a_dir, "").unwrap();
    sweep(&tmp, ROOT_PREFIX);
    assert!(!ended.exists(), "the ended process's root is removed");
    assert!(live.exists(), "this process's root is kept");
    assert!(other_name.exists(), "a name with more after the pid is not a root");
    assert!(not_a_dir.exists(), "a file is not a root");
}

const GIT_NULL_CONFIG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// Runs git in `dir` with a fixed identity and no user configuration.
pub fn git(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", GIT_NULL_CONFIG)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

/// Writes `content` to `dir/rel`, creating parent directories.
pub fn write(dir: &Path, rel: &str, content: &str) {
    let path = dir.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// Writes the shell script `dir/name` and returns its path. A child writes
/// it: a file this process has open for writing cannot be run while another
/// test's child, just forked, still has the handle too.
#[cfg(unix)]
pub fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    write(dir, &format!("{name}.txt"), &format!("#!/bin/sh\n{body}"));
    let status = std::process::Command::new("sh")
        .args(["-c", "cat < \"$0.txt\" > \"$0\" && chmod +x \"$0\" && rm \"$0.txt\""])
        .arg(&path)
        .status()
        .unwrap();
    assert!(status.success(), "writing {name} failed");
    path
}
