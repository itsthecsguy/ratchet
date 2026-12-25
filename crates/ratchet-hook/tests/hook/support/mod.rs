//! Scratch directories and repositories for this crate's tests, the unit
//! tests in `src` included.
//!
//! The same scheme as `ratchet_io`'s test helpers (where it is tested):
//! every directory a test process makes is under one root of its own, and
//! the next process removes the roots of the ones that have ended.

#[cfg(unix)]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

const ROOT_PREFIX: &str = "ratchet-hook-tests";

const GIT_NULL_CONFIG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// A number no other call in this process gets: for directory names and
/// tool call ids.
pub fn next() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    NEXT.fetch_add(1, Ordering::SeqCst)
}

/// A fresh, empty, canonical directory under this process's root.
pub fn scratch(name: &str) -> PathBuf {
    let dir = process_root().join(format!("{}-{name}", next()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

/// `git` in `dir` with a fixed identity and no user configuration.
pub fn git_command(dir: &Path) -> Command {
    let mut git = Command::new("git");
    git.current_dir(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
        .env("GIT_CONFIG_GLOBAL", GIT_NULL_CONFIG)
        .env("GIT_CONFIG_NOSYSTEM", "1");
    git
}

pub fn git(dir: &Path, args: &[&str]) {
    let output = git_command(dir).args(args).stdout(Stdio::null()).output().unwrap();
    assert!(output.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&output.stderr));
}

/// Writes `content` to `dir/rel`, creating parent directories.
pub fn write(dir: &Path, rel: &str, content: &str) {
    let path = dir.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// Writes the program `path` through a child process, so that this one never
/// has it open for writing. A command another test starts at that moment
/// would inherit the open file until its own program runs, and running
/// `path` meanwhile fails with "text file busy".
#[cfg(unix)]
#[allow(dead_code)]
pub fn write_executable(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut sh = Command::new("sh")
        .args(["-c", "cat > \"$0\" && chmod 755 \"$0\""])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    sh.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    assert!(sh.wait().unwrap().success(), "cannot write {}", path.display());
}

/// `<temp>/ratchet-hook-tests-<pid>`, made on first use, after the roots
/// that ended processes left behind are removed. The same first use points
/// this process, and the ones it starts, at a state directory below the
/// root (each repository has its own id in it) and away from the git
/// configuration and the rules of whoever runs the tests. Every test in a
/// binary shares that environment, so nothing else sets it.
pub fn process_root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let tmp = std::env::temp_dir();
        sweep(&tmp);
        let root = tmp.join(format!("{ROOT_PREFIX}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("state")).unwrap();
        std::env::set_var("RATCHET_STATE_DIR", root.join("state"));
        std::env::set_var("RATCHET_CONFIG_DIR", root.join("no-user-config"));
        // Debug build, a hundred tests at once: stretch the internal
        // deadlines as far as they go. At 20, a line that names 10,000 files
        // ran out of its share on a machine with other work. The price: a
        // path resolver five times slower than that passes too, so that line
        // has its processor time checked instead (`v040_shell_targets`).
        std::env::set_var("RATCHET_DEADLINE_SCALE", "100");
        std::env::set_var("GIT_CONFIG_GLOBAL", GIT_NULL_CONFIG);
        std::env::set_var("GIT_CONFIG_NOSYSTEM", "1");
        std::env::remove_var("RATCHET");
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
