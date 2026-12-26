//! Low-level state directory I/O primitives: timestamps, session file paths,
//! bounded `O_APPEND` writes, JSONL reading, atomic writes (durable and
//! ephemeral), auto-sync debounce stamps, and state removal.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use ratchet_core::types::MAX_APPEND_BYTES;
use serde::de::DeserializeOwned;

use crate::git::text_lines;
use crate::paths;

pub(super) const SESSIONS_DIR: &str = "sessions";
/// Log files larger than this are not read (they are append-only and tiny
/// in practice; this only bounds memory on a damaged file).
pub(super) const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;

/// How much of a log `read_lines_back` reads first, and at most at a time. A
/// disk reads ahead within one read, and not from one block back to the next.
pub(super) const BACK_BLOCK_BYTES: usize = 64 * 1024;
const MAX_BACK_BLOCK_BYTES: usize = 4 * 1024 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// How many temporary names `write_atomic` tries before giving up.
const TMP_ATTEMPTS: usize = 16;

/// Milliseconds since the Unix epoch.
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A session id as a file name: `[A-Za-z0-9_-]`, at most 128 bytes.
pub(super) fn file_id(session_id: &str) -> String {
    let mut id: String = session_id
        .chars()
        .take(128)
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    if id.is_empty() {
        id.push('_');
    }
    id
}

pub(super) fn session_file(state_dir: &Path, session_id: &str, ext: &str) -> PathBuf {
    state_dir.join(SESSIONS_DIR).join(format!("{}.{ext}", file_id(session_id)))
}

/// One `O_APPEND` write of `bytes`, creating the file and, only when
/// needed, its directory.
pub(super) fn append_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_APPEND_BYTES {
        bail!("record of {} bytes exceeds the append limit", bytes.len());
    }
    let open = || OpenOptions::new().append(true).create(true).open(path);
    let mut file = match open() {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            open()?
        }
        Err(e) => return Err(e.into()),
    };
    file.write_all(bytes)?;
    #[cfg(test)]
    APPENDS.with(|sizes| sizes.borrow_mut().push(bytes.len()));
    Ok(())
}

pub(super) fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Parses every complete, valid line; a torn or foreign line is skipped.
pub(super) fn read_lines<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>> {
    Ok(text_lines(&read_log(path)?).filter_map(|l| serde_json::from_slice(l).ok()).collect())
}

/// Gives `each` the lines of a log file, the last one first, until it breaks,
/// and reads blocks from the end only as they are needed: one of `block` bytes,
/// then larger ones. The lines and the errors are those of `read_log` and `text_lines`;
/// all is read through one open file, as long as it was when it was opened, so
/// a log that is appended to or replaced meanwhile makes no difference.
pub(super) fn read_lines_back(
    path: &Path,
    mut block: usize,
    mut each: impl FnMut(&[u8]) -> ControlFlow<()>,
) -> Result<()> {
    let mut file = match fs::File::open(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        file => file?,
    };
    let meta = file.metadata()?;
    if meta.len() > MAX_LOG_BYTES {
        bail!("{} is too large to read", path.display());
    }
    if !meta.is_file() {
        // Not a log; reading it says what is wrong with it.
        file.read_to_end(&mut Vec::new())?;
        return Ok(());
    }
    let mut above = meta.len();
    // The end of a line that may begin further up. A long one makes the next
    // block as long as itself, so that it is not copied for every block.
    let mut rest: Vec<u8> = Vec::new();
    loop {
        let size = above.min(block.max(rest.len()) as u64);
        if size == 0 {
            let _ = each(&rest);
            return Ok(());
        }
        above -= size;
        if block < MAX_BACK_BLOCK_BYTES {
            block *= 2;
        }
        file.seek(SeekFrom::Start(above))?;
        let mut bytes = vec![0; size as usize];
        file.read_exact(&mut bytes)?;
        #[cfg(test)]
        READ_BACK.with(|read| read.set(read.get() + size));
        bytes.extend_from_slice(&rest);
        let mut end = bytes.len();
        for newline in memchr::memrchr_iter(b'\n', &bytes[..size as usize]) {
            if each(&bytes[newline + 1..end]).is_break() {
                return Ok(());
            }
            end = newline;
        }
        bytes.truncate(end);
        rest = bytes;
    }
}

/// The bytes of a log file: none when it does not exist, an error when it is
/// larger than `MAX_LOG_BYTES`.
pub(super) fn read_log(path: &Path) -> Result<Vec<u8>> {
    match fs::metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
        Ok(m) if m.len() > MAX_LOG_BYTES => bail!("{} is too large to read", path.display()),
        Ok(_) => match fs::read(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            read => Ok(read?),
        },
    }
}

#[cfg(test)]
thread_local! {
    /// The size of every append of this thread.
    pub(super) static APPENDS: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
    /// How many bytes this thread has read in `read_lines_back`.
    pub(super) static READ_BACK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// How often this thread has waited for the disk in `write_atomic`.
    pub(super) static SYNCS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// `ready` sees the new file before it takes the place of `path`, may add to it,
/// and says whether it still should.
fn write_atomic_impl(
    path: &Path,
    bytes: &[u8],
    sync: bool,
    ready: impl FnOnce(&mut fs::File) -> Result<bool>,
) -> Result<()> {
    let parent = path.parent().context("path has no parent directory")?;
    fs::create_dir_all(parent)?;
    let name = path.file_name().context("path has no file name")?.to_string_lossy();
    // The temporary file is made, never opened: a file or a link someone
    // left under the name is not written through, the next name is tried.
    let (tmp, mut file) = (|| -> Result<(PathBuf, fs::File)> {
        let mut last = None;
        for _ in 0..TMP_ATTEMPTS {
            let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp = parent.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
            match OpenOptions::new().write(true).create_new(true).open(&tmp) {
                Ok(file) => return Ok((tmp, file)),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => last = Some(e),
                Err(e) => return Err(e.into()),
            }
        }
        Err(last.map_or_else(|| anyhow::anyhow!("no temporary file name is free"), Into::into))
    })()
    .with_context(|| format!("writing {}", path.display()))?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        if sync {
            #[cfg(test)]
            SYNCS.with(|syncs| syncs.set(syncs.get() + 1));
            file.sync_all()?;
        }
        let replace = ready(&mut file)?;
        // Close handle before renaming so Windows never fails with ERROR_SHARING_VIOLATION.
        drop(file);
        if !replace {
            let _ = fs::remove_file(&tmp);
            return Ok(());
        }
        if let Ok(meta) = fs::metadata(path) {
            let _ = fs::set_permissions(&tmp, meta.permissions());
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.with_context(|| format!("writing {}", path.display()))
}

/// Writes `bytes` to `path` through a temporary file, `sync_all`, and an atomic
/// rename, keeping the permissions of an existing file. Use for durable configs
/// (`checks.yaml`, harness settings, `overrides.json`).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_impl(path, bytes, true, |_| Ok(true))
}

/// `write_atomic` with a last look, once `bytes` are on the disk: `ready` may
/// add to the new file, and `path` stays as it is when it returns `false`.
pub(super) fn write_atomic_checked(
    path: &Path,
    bytes: &[u8],
    ready: impl FnOnce(&mut fs::File) -> Result<bool>,
) -> Result<()> {
    write_atomic_impl(path, bytes, true, ready)
}

/// `write_atomic` for a file of the user's, which may be a symbolic link to
/// another file of the same repository (`CLAUDE.md -> AGENTS.md`): that file
/// is written and the link stays. The rename would put a regular file in the
/// place of the link, and the two would go their own ways. A link that leads
/// out of the repository is not followed: it is replaced, and nothing is
/// written outside.
pub fn write_through_link(path: &Path, bytes: &[u8]) -> Result<()> {
    let linked = fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
    let target = linked.then(|| linked_file(path)).flatten();
    write_atomic(target.as_deref().unwrap_or(path), bytes)
}

/// The file the link `path` leads to, when it is one of the repository the
/// link is in.
fn linked_file(path: &Path) -> Option<PathBuf> {
    let root = paths::repo_root(path.parent()?)?;
    let file = fs::canonicalize(path).ok()?;
    (file.is_file() && file.starts_with(paths::canonical_root(&root)?)).then_some(file)
}

/// Writes `bytes` to `path` through a temporary file and an atomic rename
/// WITHOUT calling `sync_all()`. Use for regeneratable/ephemeral files on the
/// hot path (`plan.cache.json`, `last-blocked.json`, `auto-sync-*.stamp`), and
/// for `overrides.json` when a hook takes a use of an approval.
pub fn write_atomic_nosync(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_impl(path, bytes, false, |_| Ok(true))
}

/// Path to the per-harness hook auto-resync debounce stamp file.
pub fn auto_sync_stamp_path(state_dir: &Path, harness: &str) -> PathBuf {
    state_dir.join(format!("auto-sync-{harness}.stamp"))
}

/// Updates the per-harness auto-resync debounce stamp (best effort, ephemeral).
pub fn set_auto_sync_stamp(state_dir: &Path, harness: &str, stamp: &str) {
    let _ = write_atomic_nosync(&auto_sync_stamp_path(state_dir, harness), stamp.as_bytes());
}

/// Removes the per-harness auto-resync debounce stamp (best effort).
pub fn clear_auto_sync_stamp(state_dir: &Path, harness: &str) {
    let _ = fs::remove_file(auto_sync_stamp_path(state_dir, harness));
}

/// Removes the whole state directory (`ratchet uninstall`).
pub fn remove_state(state_dir: &Path) -> Result<()> {
    match fs::remove_dir_all(state_dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", state_dir.display())),
    }
}
