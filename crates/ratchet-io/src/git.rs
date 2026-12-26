//! Read-only `git` children.
//!
//! Every child: exec form, fixed argument arrays, `GIT_OPTIONAL_LOCKS=0`, the
//! settings of `git_command`, stdin null, killed at `deadline`. Stop runs at
//! most four of them, and a few short ones more where it makes the copy that
//! saves the later calls their reads (`Settled`).
//!
//! `change_hash` is a SHA-256 over a canonical form of a file's change
//! (rename source, hunk ranges, hunk body lines; for binary files the
//! content identity). It deliberately leaves out the `index` line, modes and
//! the function context after `@@`, so the same content gives the same hash
//! whether the file is untracked, staged or committed.

use std::borrow::Cow;
use std::collections::HashSet;
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use ratchet_core::artifact::CompiledArtifactSet;
use ratchet_core::types::{ChangeSet, ChangedLine, FileChange, FileStatus};
use sha2::{Digest, Sha256};

use crate::paths::{self, hex};

/// The empty tree object, which git knows without it being in the object
/// database. Used as the base of a repo without commits: see `empty_tree`.
const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
/// The same in a repository made with `git init --object-format=sha256`.
const EMPTY_TREE_SHA256: &str = "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321";
/// A child printing more than this is treated as a failure.
const MAX_CHILD_OUTPUT: u64 = 64 * 1024 * 1024;
/// Untracked files larger than this are not read (`binary: true`).
const MAX_UNTRACKED_BYTES: u64 = 1024 * 1024;
/// Untracked files beyond this many are identified by size and mtime only.
const MAX_UNTRACKED_READ: usize = 400;
/// Untracked files that one thread reads at a time. Below two such parts one
/// thread reads them all.
const UNTRACKED_PART: usize = 16;
/// The most threads that read untracked files.
const UNTRACKED_THREADS: usize = 4;
/// How much canonical text is put together before it is hashed.
const HASH_BLOCK: usize = 32 * 1024;
/// `ChangedLine::text` is cut to this many bytes.
const MAX_LINE_BYTES: usize = 4096;
/// Repos whose `.git/index` is at least this large (~600+ tracked files) use
/// the parallel index-guided untracked file scan instead of single-threaded
/// `git ls-files --others`.
const FAST_UNTRACKED_INDEX_BYTES: u64 = 64 * 1024;
/// Maximum number of non-ignored untracked directories expanded via targeted
/// `git ls-files --others --exclude-standard -z -- <dirs...>` before falling
/// back to a full `git ls-files --others` scan.
const MAX_UNTRACKED_DIR_ARGS: usize = 200;

pub(crate) struct Output {
    code: Option<i32>,
    stdout: Vec<u8>,
}

impl Output {
    pub(crate) fn ok(&self) -> bool {
        self.code == Some(0)
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).trim().to_owned()
    }
}

/// `git <args>` in `root`, with what every child of this file has in common.
fn git_command(root: &Path, args: &[&str]) -> Command {
    let mut command = Command::new("git");
    command
        .args(["-c", "core.quotepath=off"])
        // The value git has when none is set. With `all` in the user's
        // configuration a submodule that moved is not a change. As an option
        // of `git diff` it would win over `submodule.<name>.ignore` too, which
        // is how a repository keeps git out of a large submodule.
        .args(["-c", "diff.ignoreSubmodules=untracked"])
        .arg("-C")
        .arg(root)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        // With it `:(top,literal)` would be part of the name of a file.
        .env_remove("GIT_LITERAL_PATHSPECS")
        // It wins over `-U0`.
        .env_remove("GIT_DIFF_OPTS");
    command
}

/// Runs one read-only git child, killing it at `deadline`.
pub(crate) fn run(root: &Path, args: &[&str], deadline: Instant) -> Result<Output> {
    run_on_index(root, args, None, deadline)
}

/// `run` with `index` in place of the repository's own index.
fn run_on_index(root: &Path, args: &[&str], index: Option<&Path>, deadline: Instant) -> Result<Output> {
    let now = Instant::now();
    if now >= deadline {
        bail!("git {}: no time left", args.first().copied().unwrap_or(""));
    }
    let name = args.first().copied().unwrap_or("");
    let mut command = git_command(root, args);
    if let Some(index) = index {
        command.env("GIT_INDEX_FILE", paths::for_git(index).as_os_str());
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("git {name}: could not start"))?;
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("git {name}: no stdout"))?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let res = stdout.take(MAX_CHILD_OUTPUT + 1).read_to_end(&mut buf);
        let _ = tx.send(res.map(|_| buf));
    });
    let stdout = match rx.recv_timeout(deadline.saturating_duration_since(now)) {
        Ok(Ok(buf)) if buf.len() as u64 <= MAX_CHILD_OUTPUT => buf,
        Ok(Ok(_)) => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("git {name}: output too large");
        }
        Ok(Err(e)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e).with_context(|| format!("git {name}: read failed"));
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("git {name}: deadline exceeded");
        }
    };
    // Stdout is closed, so the child is exiting; still never wait unbounded.
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Output { code: status.code(), stdout }),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_micros(200)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                bail!("git {name}: deadline exceeded");
            }
            Err(e) => return Err(e).with_context(|| format!("git {name}: wait failed")),
        }
    }
}

/// Runs one read-only git child with piped `input` on stdin, killing it at `deadline`.
fn run_with_stdin(root: &Path, args: &[&str], input: Vec<u8>, deadline: Instant) -> Result<Output> {
    let (code, stdout) = run_reading(root, args, input, deadline, |out| {
        let mut buf = Vec::new();
        out.take(MAX_CHILD_OUTPUT + 1).read_to_end(&mut buf).context("read failed")?;
        if buf.len() as u64 > MAX_CHILD_OUTPUT {
            bail!("output too large");
        }
        Ok(buf)
    })?;
    Ok(Output { code, stdout })
}

/// `run_with_stdin` for a caller that takes the output as it comes: `read`
/// gets the child's stdout, on a thread of its own. Returns the exit code
/// and what `read` made of the output.
fn run_reading<T: Send + 'static>(
    root: &Path,
    args: &[&str],
    input: Vec<u8>,
    deadline: Instant,
    read: impl FnOnce(ChildStdout) -> Result<T> + Send + 'static,
) -> Result<(Option<i32>, T)> {
    let now = Instant::now();
    if now >= deadline {
        bail!("git {}: no time left", args.first().copied().unwrap_or(""));
    }
    let name = args.first().copied().unwrap_or("");
    let mut child = git_command(root, args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("git {name}: could not start"))?;
    let mut stdin = child.stdin.take().ok_or_else(|| anyhow!("git {name}: no stdin"))?;
    std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("git {name}: no stdout"))?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read(stdout));
    });
    let got = match rx.recv_timeout(deadline.saturating_duration_since(now)) {
        Ok(Ok(got)) => got,
        Ok(Err(e)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e).with_context(|| format!("git {name}"));
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("git {name}: deadline exceeded");
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok((status.code(), got)),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_micros(200)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                bail!("git {name}: deadline exceeded");
            }
            Err(e) => return Err(e).with_context(|| format!("git {name}: wait failed")),
        }
    }
}

fn is_hex_id(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The git directory of `root`: `.git` itself, or the target of a
/// `gitdir:` file (worktrees, submodules).
pub(crate) fn git_dir(root: &Path) -> Option<PathBuf> {
    let dot = root.join(".git");
    let meta = std::fs::metadata(&dot).ok()?;
    if meta.is_dir() {
        return Some(dot);
    }
    let text = std::fs::read_to_string(&dot).ok()?;
    let target = text.lines().next()?.strip_prefix("gitdir:")?.trim();
    Some(root.join(target))
}

/// The directory shared by all worktrees (where `info/` and `packed-refs`
/// live).
pub(crate) fn common_dir(git_dir: &Path) -> PathBuf {
    match std::fs::read_to_string(git_dir.join("commondir")) {
        Ok(s) => git_dir.join(s.trim()),
        Err(_) => git_dir.to_path_buf(),
    }
}

/// True when the repository is a shallow clone (`.git/shallow` exists).
pub fn is_shallow_repo(root: &Path) -> bool {
    let Some(gd) = git_dir(root) else { return false };
    gd.join("shallow").is_file() || common_dir(&gd).join("shallow").is_file()
}

/// HEAD without a child process, for the common layouts (loose or packed
/// ref, detached HEAD). `None` means "ask git".
pub(crate) fn head_from_files(root: &Path) -> Option<String> {
    let gd = git_dir(root)?;
    let head = std::fs::read_to_string(gd.join("HEAD")).ok()?;
    let head = head.trim();
    let Some(name) = head.strip_prefix("ref:") else {
        return is_hex_id(head).then(|| head.to_owned());
    };
    let name = name.trim();
    if !name.starts_with("refs/") || name.split('/').any(|p| p == ".." || p.is_empty()) {
        return None;
    }
    let common = common_dir(&gd);
    for dir in [&gd, &common] {
        if let Ok(s) = std::fs::read_to_string(dir.join(name)) {
            let s = s.trim();
            return is_hex_id(s).then(|| s.to_owned());
        }
    }
    let packed = std::fs::read_to_string(common.join("packed-refs")).ok()?;
    packed.lines().find_map(|l| {
        let (id, r) = l.split_once(' ')?;
        (r == name && is_hex_id(id)).then(|| id.to_owned())
    })
}

/// `git rev-parse HEAD`. `Ok(None)` when the repo has no commits.
pub fn head(root: &Path, deadline: Instant) -> Result<Option<String>> {
    if let Some(id) = head_from_files(root) {
        return Ok(Some(id));
    }
    let out = run(root, &["rev-parse", "--verify", "-q", "HEAD^{commit}"], deadline)?;
    match out.code {
        Some(0) => {
            let id = out.text();
            if id.is_empty() {
                bail!("git rev-parse: empty output");
            }
            Ok(Some(id))
        }
        Some(1) => Ok(None),
        code => bail!("git rev-parse: exit {code:?}"),
    }
}

/// Refuses revisions that git would read as an option.
fn check_rev(rev: &str) -> Result<()> {
    if rev.is_empty() || rev.starts_with('-') {
        bail!("invalid revision {rev:?}");
    }
    Ok(())
}

/// True when `ancestor` is an ancestor of `descendant`
/// (`git merge-base --is-ancestor`).
pub fn is_ancestor(root: &Path, ancestor: &str, descendant: &str, deadline: Instant) -> Result<bool> {
    check_rev(ancestor)?;
    check_rev(descendant)?;
    let out = run(root, &["merge-base", "--is-ancestor", ancestor, descendant], deadline)?;
    match out.code {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        code => bail!("git merge-base --is-ancestor: exit {code:?}"),
    }
}

/// `git merge-base a b`.
pub fn merge_base(root: &Path, a: &str, b: &str, deadline: Instant) -> Result<String> {
    check_rev(a)?;
    check_rev(b)?;
    let out = run(root, &["merge-base", a, b], deadline)?;
    let id = out.text();
    if !out.ok() || id.is_empty() {
        bail!("git merge-base {a} {b}: exit {:?}", out.code);
    }
    Ok(id)
}

/// True when this worktree's own HEAD moved from `base` to `head` by
/// `git commit`, `git commit --amend` and `git reset` alone (a checkout
/// that stays on the same commit is passed over), and every commit `head`
/// has that `base` lacks was made by one of those commits: the session
/// rewrote its own commits (an amend, `git reset --soft` and a new
/// commit), and its changes are still measured from `base`.
///
/// It is read from HEAD's reflog, not from commit dates or remote-tracking
/// refs, which a command can set. False when the reflog cannot tell: a
/// checkout of another commit (a switch to another branch), a rebase, a
/// pull, a merge, a cherry-pick, an entry without a message, a break in the
/// chain, `base` not found in the last 256 entries (or 64 KiB) of the log,
/// no log at all, a commit that was not made here (one a reset moved to),
/// more than 64 new commits, or git failing. One file read and one `git`
/// child (only when the reflog shows such a rewrite).
pub fn rewritten_from(root: &Path, base: &str, head: &str, deadline: Instant) -> Result<bool> {
    const MAX_COMMITS: usize = 64;
    check_rev(base)?;
    check_rev(head)?;
    let Some(made_here) = reflog_rewrite(root, base, head) else { return Ok(false) };
    let limit = (MAX_COMMITS + 1).to_string();
    let out = run(root, &["rev-list", "-n", &limit, head, "--not", base], deadline)?;
    if !out.ok() {
        return Ok(false);
    }
    let text = out.text();
    let new: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    Ok(!new.is_empty() && new.len() <= MAX_COMMITS && new.iter().all(|id| made_here.contains(*id)))
}

/// How much of HEAD's reflog `rewritten_from` reads, from the end.
const REFLOG_TAIL_BYTES: u64 = 64 * 1024;
const REFLOG_MAX_ENTRIES: usize = 256;

/// Walks HEAD's reflog back from `head` to the last entry that left
/// `base`, and returns the commits the `commit` entries on the way made.
/// `None` when an entry on the way is anything but `commit`,
/// `commit (amend)`, `reset` or a checkout of the same commit, when an
/// entry does not lead to the next, and when `base` is not reached.
fn reflog_rewrite(root: &Path, base: &str, head: &str) -> Option<std::collections::BTreeSet<String>> {
    let log = git_dir(root)?.join("logs").join("HEAD");
    let text = read_tail(&log, REFLOG_TAIL_BYTES)?;
    let mut made_here = std::collections::BTreeSet::new();
    let mut expect = head;
    for line in text.lines().rev().take(REFLOG_MAX_ENTRIES) {
        let (ids, message) = line.split_once('\t')?;
        let mut words = ids.split(' ');
        let (old, new) = (words.next()?, words.next()?);
        if !is_hex_id(old) || new != expect {
            return None;
        }
        if message.starts_with("commit: ") || message.starts_with("commit (amend): ") {
            made_here.insert(new.to_owned());
        } else if !(message.starts_with("reset: moving to ") || (message.starts_with("checkout: moving from ") && old == new)) {
            return None;
        }
        if old == base {
            return Some(made_here);
        }
        expect = old;
    }
    None
}

/// The last `max` bytes of a file, from its first whole line.
fn read_tail(path: &Path, max: u64) -> Option<String> {
    use std::io::{Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let start = len.saturating_sub(max);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut bytes = Vec::with_capacity(usize::try_from(len - start).ok()?);
    file.take(max).read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    Some(if start == 0 { text.into_owned() } else { text.split_once('\n')?.1.to_owned() })
}

/// The empty tree of `root`'s object format.
fn empty_tree(root: &Path) -> &'static str {
    let config = git_dir(root).and_then(|gd| std::fs::read_to_string(common_dir(&gd).join("config")).ok());
    let sha256 = config.is_some_and(|text| {
        text.lines().filter_map(|line| line.split_once('=')).any(|(key, value)| {
            key.trim().eq_ignore_ascii_case("objectformat") && value.trim().eq_ignore_ascii_case("sha256")
        })
    });
    if sha256 { EMPTY_TREE_SHA256 } else { EMPTY_TREE }
}

/// `parse_diff_impl` reads one form of the output, so what the user's
/// configuration would change in it is asked for here. With
/// `diff.interHunkContext` git joins hunks and prints the lines between them,
/// and with `diff.submodule` a submodule that moved is not a file. See
/// `git_command` for what has no option of its own.
const DIFF_ARGS: [&str; 10] = [
    "diff",
    "-U0",
    "--inter-hunk-context=0",
    "--submodule=short",
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "-M",
    "--src-prefix=a/",
    "--dst-prefix=b/",
];

fn mtime_secs(meta: &std::fs::Metadata) -> Option<u64> {
    meta.modified().ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// Slack for file systems with sub-second timestamps: the kernel stamps
/// files from a coarse clock that can lag the clock the session start was
/// read from by a few milliseconds.
const MTIME_SLACK_MS: u64 = 20;

/// A file last modified before the session started (`started`, Unix
/// milliseconds) is pre-session work. Compared in milliseconds, with a
/// little slack so that a session edit is never taken for older work; a
/// timestamp without a sub-second part (a file system that stores whole
/// seconds) gets one second of slack.
fn is_pre_session(started: Option<u64>, meta: &std::fs::Metadata) -> bool {
    let Some(started) = started else { return false };
    let Some(mtime) = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()) else { return false };
    pre_session_ms(started, mtime.as_millis() as u64, mtime.subsec_nanos() == 0)
}

fn pre_session_ms(started_ms: u64, mtime_ms: u64, whole_seconds: bool) -> bool {
    let slack = if whole_seconds { 1000 } else { MTIME_SLACK_MS };
    mtime_ms.saturating_add(slack) < started_ms
}

fn sha_hex(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    hex(&h.finalize())
}

/// Content identity of a file that is not diffed line by line.
fn opaque_hash(path: &Path, meta: &std::fs::Metadata, read_content: bool) -> String {
    if meta.file_type().is_symlink() {
        let target = std::fs::read_link(path).unwrap_or_default();
        return sha_hex(&[b"binary\0link\0", target.as_os_str().as_encoded_bytes()]);
    }
    if read_content && meta.len() <= MAX_UNTRACKED_BYTES {
        if let Ok(bytes) = std::fs::read(path) {
            return sha_hex(&[b"binary\0content\0", &Sha256::digest(&bytes)]);
        }
    }
    let stat = format!("{}:{}", meta.len(), mtime_secs(meta).unwrap_or(0));
    sha_hex(&[b"binary\0stat\0", stat.as_bytes()])
}

fn cut_line(bytes: &[u8]) -> String {
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    let mut s = String::from_utf8_lossy(bytes).into_owned();
    if s.len() > MAX_LINE_BYTES {
        let mut end = MAX_LINE_BYTES;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// The lines of `text` without their newlines, as `split` gives them.
pub(crate) fn text_lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut start = 0;
    memchr::memchr_iter(b'\n', text).chain(std::iter::once(text.len())).map(move |end| {
        let line = &text[start..end];
        start = end + 1;
        line
    })
}

/// One untracked file as a change, in the same canonical form an added file
/// has in a diff. `keep_lines`: fill `FileChange::lines` too. `buf` is only
/// lent, so that a run of files is read into one buffer.
fn untracked_change(
    root: &Path,
    rel: &str,
    started: Option<u64>,
    read_content: bool,
    keep_lines: bool,
    buf: &mut Vec<u8>,
) -> Option<FileChange> {
    let abs = root.join(rel);
    let meta = std::fs::symlink_metadata(&abs).ok()?;
    if meta.is_dir() {
        return None;
    }
    let pre_session = is_pre_session(started, &meta);
    let mut change = FileChange {
        path: rel.to_owned(),
        status: FileStatus::Untracked,
        old_path: None,
        lines: Vec::new(),
        change_hash: String::new(),
        pre_session,
        binary: false,
    };
    let content = if read_content && meta.is_file() && meta.len() <= MAX_UNTRACKED_BYTES {
        buf.clear();
        std::fs::File::open(&abs).and_then(|mut file| file.read_to_end(buf)).ok().map(|_| buf.as_slice())
    } else {
        None
    };
    match content {
        Some(bytes) if !bytes[..bytes.len().min(8000)].contains(&0) => {
            let mut h = Sha256::new();
            if !bytes.is_empty() {
                let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
                h.update(format!("@@ 0 0 1 {}\n", memchr::memchr_iter(b'\n', body).count() + 1));
                // `+<line>\n` for each line, a block at a time.
                let mut block: Vec<u8> = Vec::with_capacity(HASH_BLOCK.min(bytes.len() * 2) + 1024);
                for (i, l) in text_lines(body).enumerate() {
                    block.push(b'+');
                    block.extend_from_slice(l);
                    block.push(b'\n');
                    if block.len() >= HASH_BLOCK {
                        h.update(&block);
                        block.clear();
                    }
                    if keep_lines {
                        change.lines.push(ChangedLine { line: i as u32 + 1, text: cut_line(l) });
                    }
                }
                h.update(&block);
                if !bytes.ends_with(b"\n") {
                    h.update(NO_NEWLINE);
                    h.update(b"\n");
                }
            }
            change.change_hash = hex(&h.finalize());
        }
        Some(bytes) => {
            change.binary = true;
            change.change_hash = sha_hex(&[b"binary\0content\0", &Sha256::digest(bytes)]);
        }
        None => {
            change.binary = true;
            change.change_hash = opaque_hash(&abs, &meta, false);
        }
    }
    Some(change)
}

/// `untracked_change` of every path, in their order. A long list is shared
/// out between threads. An error when `deadline` passes first.
fn untracked_changes(
    root: &Path,
    rels: &[String],
    started: Option<u64>,
    want_lines: WantLines<'_>,
    deadline: Instant,
) -> Result<Vec<FileChange>> {
    let next = AtomicUsize::new(0);
    let timed_out = AtomicBool::new(false);
    // Takes parts until there are none left: `(index of the part, changes)`.
    let work = || {
        let mut done = Vec::new();
        let mut buf = Vec::new();
        loop {
            let start = next.fetch_add(UNTRACKED_PART, Ordering::Relaxed);
            if start >= rels.len() || timed_out.load(Ordering::Relaxed) {
                return done;
            }
            if Instant::now() >= deadline {
                timed_out.store(true, Ordering::Relaxed);
                return done;
            }
            let part = rels[start..].iter().take(UNTRACKED_PART).zip(start..);
            let changes: Vec<FileChange> = part
                .filter_map(|(rel, i)| {
                    let read = i < MAX_UNTRACKED_READ;
                    untracked_change(root, rel, started, read, read && want_lines(rel), &mut buf)
                })
                .collect();
            done.push((start, changes));
        }
    };
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(UNTRACKED_THREADS)
        .min(rels.len() / UNTRACKED_PART);
    let mut parts = std::thread::scope(|scope| {
        // A thread that cannot be started leaves its parts to the others.
        let others: Vec<_> =
            (1..threads).filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, work).ok()).collect();
        let mut parts = work();
        for other in others {
            parts.extend(other.join().map_err(|_| anyhow!("reading untracked files: worker thread panicked"))?);
        }
        Ok::<_, anyhow::Error>(parts)
    })?;
    if timed_out.into_inner() {
        bail!("reading untracked files: deadline exceeded");
    }
    parts.sort_unstable_by_key(|(start, _)| *start);
    Ok(parts.into_iter().flat_map(|(_, changes)| changes).collect())
}

/// Parses NUL-delimited `git ls-files` output into sorted, deduplicated
/// repo-relative file paths (dropping directory entries ending in `/`).
fn parse_ls_files_z(stdout: &[u8]) -> Vec<String> {
    let mut untracked: Vec<String> = stdout
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty() && !p.ends_with(b"/"))
        .filter_map(|p| std::str::from_utf8(p).ok().map(str::to_owned))
        .collect();
    untracked.sort_unstable();
    untracked.dedup();
    untracked
}

/// `path` as an argument that git reads as this path: one that begins with
/// `:` is pathspec magic (`:!name` leaves `name` out, `:(top)name` is
/// `name`), and `./:!name` is not.
fn as_pathspec(path: &str) -> Cow<'_, str> {
    if path.starts_with(':') { Cow::Owned(format!("./{path}")) } else { Cow::Borrowed(path) }
}

/// Direct `git ls-files --others --exclude-standard -z`.
fn untracked_files_git(root: &Path, deadline: Instant) -> Result<Vec<String>> {
    let others = run(root, &["ls-files", "--others", "--exclude-standard", "-z"], deadline)?;
    if !others.ok() {
        bail!("git ls-files: exit {:?}", others.code);
    }
    Ok(parse_ls_files_z(&others.stdout))
}

/// True when the local `.git/config` sets `ignorecase = true`.
fn has_ignorecase_config(root: &Path) -> bool {
    let Some(gd) = git_dir(root) else { return false };
    let common = common_dir(&gd);
    for cfg in [gd.join("config"), common.join("config")] {
        let Ok(text) = std::fs::read_to_string(&cfg) else { continue };
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case("ignorecase")
                    && v.trim().eq_ignore_ascii_case("true")
                {
                    return true;
                }
            }
        }
    }
    false
}

/// True when the repo is large enough for the parallel index-guided untracked
/// scan to beat single-threaded `git ls-files --others`.
fn should_use_fast_untracked(root: &Path) -> bool {
    if !cfg!(unix) {
        return false;
    }
    let Some(gd) = git_dir(root) else { return false };
    let Ok(meta) = std::fs::metadata(gd.join("index")) else { return false };
    meta.len() >= FAST_UNTRACKED_INDEX_BYTES && !has_ignorecase_config(root)
}

/// Fast non-cryptographic hasher for internal git index path lookups
/// (not exposed to untrusted network keys).
#[derive(Default, Clone, Copy)]
struct FastBuildHasher;

struct FastHasher(u64);

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;
    fn build_hasher(&self) -> FastHasher {
        FastHasher(0xcbf29ce484222325)
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        self.0 = h;
    }
}

type FastSet<T> = HashSet<T, FastBuildHasher>;

/// Scans one tracked directory `abs_dir` (whose repo-relative path is in
/// `rel_buf`), pushing tracked subdirectories to `next_dirs`, untracked
/// subdirectories to `untracked_dirs`, and untracked files to `untracked_files`.
fn scan_tracked_dir(
    abs_dir: &Path,
    rel_buf: &mut Vec<u8>,
    tracked_files: &FastSet<&[u8]>,
    tracked_dirs: &FastSet<&[u8]>,
    next_dirs: &mut Vec<(PathBuf, Vec<u8>)>,
    untracked_files: &mut Vec<String>,
    untracked_dirs: &mut Vec<String>,
) {
    let Ok(rd) = std::fs::read_dir(abs_dir) else { return };
    let base_len = rel_buf.len();
    for entry in rd.flatten() {
        let name_os = entry.file_name();
        let name = name_os.as_encoded_bytes();
        if name == b".git" {
            continue;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if base_len > 0 {
            rel_buf.push(b'/');
        }
        rel_buf.extend_from_slice(name);
        if ft.is_dir() {
            if tracked_dirs.contains(rel_buf.as_slice()) {
                next_dirs.push((abs_dir.join(&name_os), rel_buf.clone()));
            } else if let Ok(s) = std::str::from_utf8(rel_buf) {
                untracked_dirs.push(s.to_owned());
            }
        } else if !tracked_files.contains(rel_buf.as_slice()) {
            if let Ok(s) = std::str::from_utf8(rel_buf) {
                untracked_files.push(s.to_owned());
            }
        }
        rel_buf.truncate(base_len);
    }
}

/// Parallel index-guided untracked file discovery:
/// 1. Reads tracked paths from git's index (`git ls-files -z`, ~15 ms on 30k files).
/// 2. Walks only tracked directories in parallel across CPU cores using zero-stat
///    `DirEntry::file_type()`, collecting untracked file candidates and untracked
///    directory roots without descending into ignored trees like `node_modules/`.
/// 3. If any candidates exist, filters them through `git check-ignore --stdin -z`
///    and expands only non-ignored untracked directories with targeted
///    `git ls-files --others --exclude-standard -z -- <dirs...>`.
///
/// Produces 100% identical results to `git ls-files --others --exclude-standard -z`.
fn untracked_files_indexed(root: &Path, deadline: Instant) -> Result<Vec<String>> {
    let cached = run(root, &["ls-files", "-z"], deadline)?;
    if !cached.ok() {
        bail!("git ls-files: exit {:?}", cached.code);
    }

    let est_files = (cached.stdout.len() / 64).max(64);
    let mut tracked_files: FastSet<&[u8]> = HashSet::with_capacity_and_hasher(est_files, FastBuildHasher);
    let mut tracked_dirs: FastSet<&[u8]> = HashSet::with_capacity_and_hasher(est_files / 4, FastBuildHasher);
    for path in cached.stdout.split(|b| *b == 0) {
        if path.is_empty() {
            continue;
        }
        tracked_files.insert(path);
        let mut slice = path;
        while let Some(pos) = slice.iter().rposition(|&b| b == b'/') {
            slice = &slice[..pos];
            if !tracked_dirs.insert(slice) {
                break;
            }
        }
    }

    let mut untracked_files: Vec<String> = Vec::new();
    let mut untracked_dirs: Vec<String> = Vec::new();

    // Seed up to 2 levels (stopping early once >= 64 subtrees exist) so large
    // monorepo subtrees split evenly across worker threads with minimal serial work.
    let mut frontier: Vec<(PathBuf, Vec<u8>)> = vec![(root.to_path_buf(), Vec::new())];
    for _ in 0..2 {
        if frontier.is_empty() || frontier.len() >= 64 {
            break;
        }
        let mut next = Vec::new();
        for (abs_dir, mut rel_buf) in frontier {
            if Instant::now() >= deadline {
                bail!("git untracked scan: deadline exceeded");
            }
            scan_tracked_dir(
                &abs_dir,
                &mut rel_buf,
                &tracked_files,
                &tracked_dirs,
                &mut next,
                &mut untracked_files,
                &mut untracked_dirs,
            );
        }
        frontier = next;
    }

    if !frontier.is_empty() {
        let threads = std::thread::available_parallelism()
            .map_or(4, |n| n.get())
            .clamp(1, 8)
            .min(frontier.len());
        let next_idx = AtomicUsize::new(0);
        let timed_out = AtomicBool::new(false);
        let tracked_files_ref = &tracked_files;
        let tracked_dirs_ref = &tracked_dirs;
        let frontier_ref = &frontier;
        let next_idx_ref = &next_idx;
        let timed_out_ref = &timed_out;

        let partials: Vec<(Vec<String>, Vec<String>)> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    s.spawn(move || {
                        let mut local_files = Vec::new();
                        let mut local_dirs = Vec::new();
                        let mut stack: Vec<(PathBuf, Vec<u8>)> = Vec::new();
                        let mut scanned = 0usize;
                        loop {
                            let idx = next_idx_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= frontier_ref.len() || timed_out_ref.load(Ordering::Relaxed) {
                                break;
                            }
                            stack.push(frontier_ref[idx].clone());
                            while let Some((abs_dir, mut rel_buf)) = stack.pop() {
                                scanned += 1;
                                if scanned & 0xff == 0 && Instant::now() >= deadline {
                                    timed_out_ref.store(true, Ordering::Relaxed);
                                    return (local_files, local_dirs);
                                }
                                scan_tracked_dir(
                                    &abs_dir,
                                    &mut rel_buf,
                                    tracked_files_ref,
                                    tracked_dirs_ref,
                                    &mut stack,
                                    &mut local_files,
                                    &mut local_dirs,
                                );
                            }
                        }
                        (local_files, local_dirs)
                    })
                })
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        if timed_out.load(Ordering::Relaxed) {
            bail!("git untracked scan: deadline exceeded");
        }
        for (f, d) in partials {
            untracked_files.extend(f);
            untracked_dirs.extend(d);
        }
    }

    if untracked_files.is_empty() && untracked_dirs.is_empty() {
        return Ok(Vec::new());
    }

    // Filter all candidate files and untracked dir roots with git's own ignore rules.
    let mut stdin_buf = Vec::with_capacity(
        untracked_files.iter().map(|s| s.len() + 1).sum::<usize>()
            + untracked_dirs.iter().map(|s| s.len() + 2).sum::<usize>(),
    );
    for f in &untracked_files {
        stdin_buf.extend_from_slice(as_pathspec(f).as_bytes());
        stdin_buf.push(0);
    }
    for d in &untracked_dirs {
        stdin_buf.extend_from_slice(as_pathspec(d).as_bytes());
        stdin_buf.push(b'/');
        stdin_buf.push(0);
    }
    let check = run_with_stdin(root, &["check-ignore", "--stdin", "-z"], stdin_buf, deadline)?;
    if !matches!(check.code, Some(0) | Some(1)) {
        bail!("git check-ignore: exit {:?}", check.code);
    }
    let ignored: HashSet<&[u8]> = check.stdout.split(|b| *b == 0).filter(|p| !p.is_empty()).collect();

    // git names what it ignores as it was asked.
    untracked_files.retain(|f| !ignored.contains(as_pathspec(f).as_bytes()));

    let mut dir_key = Vec::new();
    let live_dirs: Vec<String> = untracked_dirs
        .into_iter()
        .filter(|d| {
            dir_key.clear();
            dir_key.extend_from_slice(as_pathspec(d).as_bytes());
            dir_key.push(b'/');
            !ignored.contains(dir_key.as_slice())
        })
        .collect();

    if !live_dirs.is_empty() {
        if live_dirs.len() > MAX_UNTRACKED_DIR_ARGS {
            return untracked_files_git(root, deadline);
        }
        let mut args: Vec<&str> = Vec::with_capacity(5 + live_dirs.len());
        args.extend_from_slice(&["ls-files", "--others", "--exclude-standard", "-z", "--"]);
        let specs: Vec<Cow<'_, str>> = live_dirs.iter().map(|d| as_pathspec(d)).collect();
        args.extend(specs.iter().map(|spec| spec.as_ref()));
        let expanded = run(root, &args, deadline)?;
        if !expanded.ok() {
            bail!("git ls-files: exit {:?}", expanded.code);
        }
        untracked_files.extend(parse_ls_files_z(&expanded.stdout));
    }

    untracked_files.sort_unstable();
    untracked_files.dedup();
    Ok(untracked_files)
}

fn untracked_files(root: &Path, deadline: Instant) -> Result<Vec<String>> {
    if should_use_fast_untracked(root) {
        untracked_files_indexed(root, deadline)
    } else {
        untracked_files_git(root, deadline)
    }
}

/// Bytes of tracked files that every `git diff` reads again, from which a
/// settled copy of the index is worth making.
const MIN_UNSETTLED_BYTES: u64 = 1024 * 1024;
/// An index of fewer files than this is not worth a look.
const MIN_SETTLED_INDEX_BYTES: u64 = 4096;
const SETTLED_PREFIX: &str = "git-index-";
/// Followed by the time in seconds and the process id.
const SETTLED_TMP_PREFIX: &str = "git-index-tmp-";
/// A copy still being made after this long was left by a hook that was ended,
/// and so was the lock.
const SETTLED_TMP_SECS: u64 = 60;
/// The copy of another repository goes after this long: a worktree that is
/// gone does not make a new one, and any other can.
const SETTLED_UNUSED_SECS: u64 = 14 * 24 * 60 * 60;
/// Held by the one call that makes a copy. It is left there when git could not
/// make or read one, so that the next calls do not all try again.
const SETTLED_LOCK_FILE: &str = "git-index.lock";
/// Index extensions a copy may have: the cached trees, resolved conflicts,
/// the untracked cache, and the two that say where things are. Others tie
/// the index to a second file or to a running process.
const SETTLED_EXTENSIONS: [&[u8]; 5] = [b"TREE", b"REUC", b"UNTR", b"EOIE", b"IEOT"];

/// The attributes that can have git convert a file between the repository and
/// the checkout: the ends of lines first, then the others.
const CONVERTING: [&str; 6] = ["text", "eol", "crlf", "filter", "ident", "working-tree-encoding"];
/// The bits of an index entry's mode that say what it is, and two kinds.
const KIND: u32 = 0o170_000;
const SYMLINK: u32 = 0o120_000;
const SUBMODULE: u32 = 0o160_000;

/// A time as git's index has it: seconds since 1970 and nanoseconds.
type IndexTime = (u32, u32);

fn index_time(time: SystemTime) -> Option<IndexTime> {
    let since = time.duration_since(UNIX_EPOCH).ok()?;
    Some((u32::try_from(since.as_secs()).ok()?, since.subsec_nanos()))
}

/// The second a file written from now on has at the least. Just after a second
/// began the kernel can still give out the one before (`MTIME_SLACK_MS`).
fn file_secs() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    now.saturating_sub(Duration::from_millis(MTIME_SLACK_MS)).as_secs()
}

/// What git compares to tell whether a file is as it was.
#[derive(PartialEq, Clone, Copy)]
struct Stat {
    mtime: IndexTime,
    ctime: IndexTime,
    ino: u32,
    size: u32,
}

impl Stat {
    #[cfg(unix)]
    fn of(meta: &std::fs::Metadata) -> Option<Stat> {
        use std::os::unix::fs::MetadataExt;
        let time = |secs: i64, nanos: i64| Some((u32::try_from(secs).ok()?, u32::try_from(nanos).ok()?));
        Some(Stat {
            mtime: time(meta.mtime(), meta.mtime_nsec())?,
            ctime: time(meta.ctime(), meta.ctime_nsec())?,
            // The index has the low half of both.
            ino: meta.ino() as u32,
            size: meta.size() as u32,
        })
    }

    /// With the time of creation for `ctime` and no `ino`, as in git there.
    #[cfg(not(unix))]
    fn of(meta: &std::fs::Metadata) -> Option<Stat> {
        let (mtime, ctime) = (index_time(meta.modified().ok()?)?, index_time(meta.created().ok()?)?);
        Some(Stat { mtime, ctime, ino: 0, size: meta.len() as u32 })
    }
}

/// The folder with the settings of the user for git, when `~/.gitconfig` is
/// not where they are.
fn user_git_dir() -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_CONFIG_HOME").filter(|dir| !dir.is_empty()).map(PathBuf::from);
    Some(xdg.or_else(|| Some(paths::home_dir()?.join(".config")))?.join("git"))
}

/// When the last of `files` was changed. A device has no settings, and on
/// macOS `/dev/null` has a new time whenever some program writes to it.
fn last_change(files: &[PathBuf]) -> Option<IndexTime> {
    let metas = files.iter().filter_map(|file| std::fs::metadata(file).ok()).filter(|meta| meta.is_file() || meta.is_dir());
    metas.filter_map(|meta| Stat::of(&meta)).map(|is| is.mtime.max(is.ctime)).max()
}

struct IndexEntry<'a> {
    stat: Stat,
    mode: u32,
    id: &'a [u8],
    path: &'a [u8],
}

impl IndexEntry<'_> {
    fn file(&self, root: &Path) -> Option<PathBuf> {
        #[cfg(unix)]
        let path: &std::ffi::OsStr = std::os::unix::ffi::OsStrExt::from_bytes(self.path);
        #[cfg(not(unix))]
        let path = std::str::from_utf8(self.path).ok()?;
        Some(root.join(path))
    }
}

/// Calls `each` with the entries of `index`. `None` when the index (with
/// SHA-1 ids) is not in a form this reads, or `each` says `None`.
fn walk_index(index: &[u8], mut each: impl FnMut(&IndexEntry) -> Option<()>) -> Option<()> {
    const ID: usize = 20;
    let be32 = |at: usize| Some(u32::from_be_bytes(index.get(at..at + 4)?.try_into().ok()?));
    if index.get(..4)? != b"DIRC" {
        return None;
    }
    let (version, count) = (be32(4)?, be32(8)?);
    if !(2..=4).contains(&version) {
        return None;
    }
    let mut at = 12usize;
    // In version 4 a name begins with a part of the one before it.
    let mut whole = Vec::new();
    for _ in 0..count {
        let stat = Stat {
            ctime: (be32(at)?, be32(at + 4)?),
            mtime: (be32(at + 8)?, be32(at + 12)?),
            ino: be32(at + 20)?,
            size: be32(at + 36)?,
        };
        let (mode, id) = (be32(at + 24)?, index.get(at + 40..at + 40 + ID)?);
        let flags = u16::from_be_bytes(index.get(at + 40 + ID..at + 42 + ID)?.try_into().ok()?);
        let extended = if version >= 3 && flags & 0x4000 != 0 { 2 } else { 0 };
        let mut name = at + 42 + ID + extended;
        if version == 4 {
            // How much of the name before it to drop, as a varint.
            let mut byte = *index.get(name)?;
            let mut drop = usize::from(byte & 0x7f);
            while byte & 0x80 != 0 {
                name += 1;
                byte = *index.get(name)?;
                drop = drop.checked_add(1)?.checked_mul(128)? | usize::from(byte & 0x7f);
            }
            name += 1;
            whole.truncate(whole.len().checked_sub(drop)?);
        }
        let short = usize::from(flags & 0x0fff);
        let end = if version != 4 && short < 0x0fff {
            name + short
        } else {
            name + index.get(name..)?.iter().position(|b| *b == 0)?
        };
        if *index.get(end)? != 0 {
            return None;
        }
        let path = if version == 4 {
            whole.extend_from_slice(&index[name..end]);
            &whole[..]
        } else {
            &index[name..end]
        };
        each(&IndexEntry { stat, mode, id, path })?;
        at = if version == 4 { end + 1 } else { at + ((end - at) / 8 + 1) * 8 };
    }
    while at + ID < index.len() {
        if !SETTLED_EXTENSIONS.contains(&index.get(at..at + 4)?) {
            return None;
        }
        at = at.checked_add(8)?.checked_add(usize::try_from(be32(at + 4)?).ok()?)?;
    }
    (at + ID == index.len()).then_some(())
}

/// How many bytes of tracked files have an mtime in the second the index was
/// written in (`written`), or later. git cannot tell from their `stat` that
/// they are unchanged, so it reads and hashes them on every `git diff` until
/// a command that writes the index has run: in a fresh clone or worktree that
/// is every file written in the last second of the checkout. `None` when the
/// index is not in a form `walk_index` reads.
fn unsettled_bytes(index: &[u8], written: u32) -> Option<u64> {
    let mut total = 0;
    walk_index(index, |entry| {
        if entry.stat.mtime.0 >= written {
            total += u64::from(entry.stat.size);
        }
        Some(())
    })?;
    Some(total)
}

/// Whether the files of `unsettled_bytes` are unchanged, told without reading
/// them. git compares whole seconds, but the index has nanoseconds too: a file
/// that has all of its recorded `stat`, with both times before the index was
/// written, is the one git wrote or read then. One whose size or mtime differs
/// in what git compares is one git will read by itself.
///
/// `Some` when that holds for every one of them, and git would not convert
/// them to something else today (`is_as_stored`).
fn settled_by_clock(root: &Path, index: &[u8], written: IndexTime, deadline: Instant) -> Option<()> {
    // Windows has no time of the last change that nobody can put back.
    if cfg!(not(unix)) {
        return None;
    }
    // As in `can_have_copy`, or the files are elsewhere.
    if has_setting(root, r"^(core\.(trustctime|checkstat|worktree)|extensions\.objectformat)$", deadline) {
        return None;
    }
    let (mut ids, mut sizes, mut files, mut names) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    walk_index(index, |entry| {
        let recorded = entry.stat;
        // git asks a submodule, whatever its `stat`.
        if recorded.mtime.0 < written.0 || entry.mode & KIND == SUBMODULE {
            return Some(());
        }
        let file = entry.file(root)?;
        let is = match std::fs::symlink_metadata(&file) {
            Ok(meta) => Stat::of(&meta)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(()),
            Err(_) => return None,
        };
        if is.mtime.0 != recorded.mtime.0 || is.size != recorded.size {
            return Some(());
        }
        // Zero where the file system or this git keeps whole seconds.
        let is_whole = recorded.mtime.1 == 0 || recorded.ctime.1 == 0;
        if is != recorded || is_whole || recorded.mtime >= written || recorded.ctime >= written {
            return None;
        }
        ids.extend_from_slice(hex(entry.id).as_bytes());
        ids.push(b'\n');
        sizes.push(is.size);
        if entry.mode & KIND != SYMLINK {
            files.push(file);
            names.extend_from_slice(entry.path);
            names.push(0);
        }
        Some(())
    })?;
    // What git converted at the checkout, under settings that may be gone by
    // now, has another size than what it was made from.
    let (as_stored, stored) = std::thread::scope(|s| {
        let as_stored = s.spawn(|| is_as_stored(root, &files, names, deadline));
        let stored = run_with_stdin(root, &["cat-file", "--buffer", "--batch-check=%(objectsize)"], ids, deadline);
        (as_stored.join().ok().flatten(), stored.ok())
    });
    as_stored?;
    let stored = stored?;
    let mut stored = std::str::from_utf8(&stored.stdout).ok()?.lines();
    let is_same = sizes.iter().all(|size| stored.next().and_then(|n| n.parse::<u64>().ok()).is_some_and(|n| n as u32 == *size));
    is_same.then_some(())
}

/// Whether a setting whose name fits `pattern` is there, or git does not say.
fn has_setting(root: &Path, pattern: &str, deadline: Instant) -> bool {
    run(root, &["config", "--get-regexp", pattern], deadline).map_or(true, |found| found.code != Some(1))
}

/// Whether a copy of the index says what the index does. With the first two
/// settings git leaves out the ctime, the one thing in which a file edited
/// with its size and mtime kept differs: it would no longer read that file.
/// The ids of SHA-256 are longer than `walk_index` reads.
fn can_have_copy(root: &Path, deadline: Instant) -> bool {
    !has_setting(root, r"^(core\.(trustctime|checkstat)|extensions\.objectformat)$", deadline)
}

/// Whether git, under the attributes it finds now, takes `files` as they are.
/// Where it converts a file, reading it can show a change nobody made, and git
/// shows that for a file it has to read and for no other. `names` are the same
/// files as the index has them, each with a NUL after it.
fn is_as_stored(root: &Path, files: &[PathBuf], names: Vec<u8>, deadline: Instant) -> Option<()> {
    let mut args = vec!["check-attr", "-z", "--stdin"];
    args.extend(CONVERTING);
    let out = run_with_stdin(root, &args, names, deadline).ok().filter(Output::ok)?;
    // For each file and attribute: the name of the file, that of the
    // attribute, and its value.
    let mut values = out.stdout.split(|b| *b == 0).skip(2).step_by(3);
    for file in files {
        let mut is_set = [false; CONVERTING.len()];
        let mut is_auto = false;
        for (at, is_set) in is_set.iter_mut().enumerate() {
            let value = values.next()?;
            *is_set = value != b"unspecified" && value != b"unset";
            // Neither changes what is in the index already.
            is_auto |= at == 0 && (value == b"auto" || value == b"unset");
        }
        let [text, eol, crlf, others @ ..] = is_set;
        if others.contains(&true) {
            return None;
        }
        // Ends of lines are converted only where there is a CR.
        if !is_auto && (text || eol || crlf) && (Instant::now() >= deadline || std::fs::read(file).ok()?.contains(&b'\r')) {
            return None;
        }
    }
    Some(())
}

/// The index of a repository, and where in the state directory its settled
/// copy is or would be. That is an index git has looked through and written
/// again: it gives the same diff, without the reads that `unsettled_bytes`
/// counts. The index of the repository is neither written nor locked: that is
/// for the user's own commands. A copy is named after the state of the index it
/// was made from and never made again while it is there, so calls side by side
/// can all read it.
struct Settled {
    git_dir: PathBuf,
    own: PathBuf,
    modified: SystemTime,
    secs: u64,
    copy: PathBuf,
}

impl Settled {
    fn of(root: &Path, keep_in: &Path) -> Option<Settled> {
        if std::env::var_os("GIT_INDEX_FILE").is_some() {
            return None;
        }
        let git_dir = git_dir(root)?;
        let own = git_dir.join("index");
        let meta = std::fs::metadata(&own).ok()?;
        if meta.len() < MIN_SETTLED_INDEX_BYTES {
            return None;
        }
        let modified = meta.modified().ok()?;
        let since = modified.duration_since(UNIX_EPOCH).ok()?;
        let name = format!("{SETTLED_PREFIX}{}-{}", since.as_nanos(), meta.len());
        // git runs in `root`, so the path must not depend on the folder.
        let copy = std::path::absolute(keep_in).ok()?.join(name);
        Some(Settled { git_dir, own, modified, secs: since.as_secs(), copy })
    }

    /// The files with attributes that are not in the checkout.
    fn attribute_files(&self) -> Vec<PathBuf> {
        let info = common_dir(&self.git_dir).join("info");
        let mut files = vec![info.join("attributes"), "/etc/gitattributes".into()];
        // The folder has a new time when the file is removed.
        files.push(info);
        files.extend(user_git_dir().map(|dir| dir.join("attributes")));
        files
    }

    /// Whether there is a copy, no older than any of the files with settings
    /// and attributes for the whole repository. By a change there git can say
    /// something else about a file it reads, and on a copy it reads fewer.
    fn has_copy(&self) -> bool {
        let Ok(made) = std::fs::metadata(&self.copy).and_then(|meta| meta.modified()) else { return false };
        let mut files = self.attribute_files();
        files.extend([common_dir(&self.git_dir).join("config"), self.git_dir.join("config.worktree"), "/etc/gitconfig".into()]);
        files.extend(std::env::var_os("GIT_CONFIG_GLOBAL").map(PathBuf::from));
        files.extend(paths::home_dir().map(|home| home.join(".gitconfig")));
        files.extend(user_git_dir().map(|dir| dir.join("config")));
        index_time(made).is_some_and(|made| last_change(&files).is_none_or(|changed| changed < made))
    }

    /// The bytes of the index, if a copy of it is worth making.
    fn in_doubt(&self) -> Option<Vec<u8>> {
        // Written this second it can be written again without a new time, and
        // git would be left with the same doubt.
        if file_secs() <= self.secs {
            return None;
        }
        let bytes = std::fs::read(&self.own).ok()?;
        (unsettled_bytes(&bytes, u32::try_from(self.secs).ok()?)? >= MIN_UNSETTLED_BYTES).then_some(bytes)
    }

    /// Makes the copy before the diff, where `settled_by_clock` shows that it
    /// takes no more than a new time on the same index. In its last second a
    /// checkout writes most of its files, and until there is a copy each hook
    /// reads them all: too long, on a busy machine, for the copy that git
    /// makes to ever have its turn.
    fn make_by_clock(&self, root: &Path, bytes: &[u8], deadline: Instant) -> Option<()> {
        // Not at once again after a copy that could not be used.
        if is_recent(&self.copy.with_file_name(SETTLED_LOCK_FILE)) {
            return None;
        }
        let written = index_time(self.modified)?;
        // A filter that was at work in the checkout can be gone from them, and
        // need not have changed the size of a file.
        if last_change(&self.attribute_files()).is_some_and(|changed| changed >= written) {
            return None;
        }
        settled_by_clock(root, bytes, written, deadline)?;
        // Replaced since: these bytes may not be those of that time.
        if std::fs::metadata(&self.own).and_then(|meta| meta.modified()).ok()? != self.modified {
            return None;
        }
        // Another call may have made it since this one looked for it.
        if self.copy.is_file() {
            return Some(());
        }
        let (keep_in, now) = (self.copy.parent()?, crate::state::now_secs());
        remove_settled(keep_in, now);
        let tmp = keep_in.join(format!("{SETTLED_TMP_PREFIX}{now}-{}", std::process::id()));
        let made = std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, &self.copy));
        if made.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        made.ok()
    }

    /// Has git make the copy of the index, which is `bytes`, unless another
    /// call is at it.
    fn make(&self, root: &Path, bytes: &[u8], deadline: Instant) -> Option<()> {
        if !can_have_copy(root, deadline) {
            return None;
        }
        let lock = self.copy.with_file_name(SETTLED_LOCK_FILE);
        if !take_settled_lock(&lock) {
            return None;
        }
        // Another call may have made it since this one looked for it.
        if !self.copy.is_file() {
            let (keep_in, now) = (self.copy.parent()?, crate::state::now_secs());
            remove_settled(keep_in, now);
            let tmp = keep_in.join(format!("{SETTLED_TMP_PREFIX}{now}-{}", std::process::id()));
            if self.write(root, bytes, &tmp, deadline).is_none() {
                let _ = std::fs::remove_file(&tmp);
                // git's lock on the copy, when it was ended at the deadline.
                let mut git_lock = tmp.into_os_string();
                git_lock.push(".lock");
                let _ = std::fs::remove_file(git_lock);
                return None;
            }
        }
        std::fs::remove_file(&lock).ok()
    }

    /// Has git look through an index of `bytes`, by way of `tmp`, and keeps it
    /// as the copy, unless that has to wait for the next second.
    fn write(&self, root: &Path, bytes: &[u8], tmp: &Path, deadline: Instant) -> Option<()> {
        let mut file = std::fs::File::options().write(true).create_new(true).open(tmp).ok()?;
        file.write_all(bytes).ok()?;
        // git takes the time of the index file for the time it was written:
        // with a later one it would trust the entries it has to look at.
        file.set_modified(self.modified).ok()?;
        drop(file);
        let now = file_secs() as u32;
        // A hook of the repository for a written index is not for this one.
        let args = [
            "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.splitIndex=false",
            "update-index", "-q", "--refresh", "--force-write-index",
        ];
        run_on_index(root, &args, Some(tmp), deadline).ok()?;
        // Not written: this git does not know the option, or gave up. The
        // exit code says only whether some file has changed.
        if std::fs::metadata(tmp).and_then(|m| m.modified()).ok()? == self.modified {
            return None;
        }
        let made = std::fs::read(tmp).ok()?;
        // Not what git makes of an index that is gone: one without files.
        if made.get(8..12) != bytes.get(8..12) {
            return None;
        }
        // A file edited in the rest of the second git looked at it in, with its
        // size kept and its mtime put back, has the same `stat` in what git
        // compares: on this copy git would not read it.
        let mut is_new = false;
        walk_index(&made, |entry| {
            is_new |= entry.stat.ctime.0 >= now;
            Some(())
        })?;
        if is_new { std::fs::remove_file(tmp) } else { std::fs::rename(tmp, &self.copy) }.ok()
    }
}

/// Whether this call is the one to make a copy (`SETTLED_LOCK_FILE`).
fn take_settled_lock(lock: &Path) -> bool {
    let take = || std::fs::File::options().write(true).create_new(true).open(lock).is_ok();
    if take() {
        return true;
    }
    !is_recent(lock) && std::fs::remove_file(lock).is_ok() && take()
}

/// Whether there is a `lock` that still counts.
fn is_recent(lock: &Path) -> bool {
    std::fs::metadata(lock).and_then(|meta| meta.modified()).is_ok_and(|taken| {
        // A time in the future, after the clock was set back, never gets old.
        let age = SystemTime::now().duration_since(taken).unwrap_or_else(|e| e.duration());
        age.as_secs() < SETTLED_TMP_SECS
    })
}

/// Removes the copies of earlier states of the index from `dir`, except the
/// newest, which a call that began before the index changed may be reading,
/// and what a hook that was ended while it made one left there.
fn remove_settled(dir: &Path, now: u64) {
    let mut copies = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(rest) = name.strip_prefix(SETTLED_TMP_PREFIX) {
            let made = rest.split('-').next().and_then(|secs| secs.parse::<u64>().ok());
            if made.is_none_or(|made| made.saturating_add(SETTLED_TMP_SECS) < now) {
                let _ = std::fs::remove_file(entry.path());
            }
        } else if name.starts_with(SETTLED_PREFIX) {
            copies.push((entry.metadata().and_then(|meta| meta.modified()).ok(), entry.path()));
        }
    }
    copies.sort();
    copies.pop();
    for (_, copy) in copies {
        let _ = std::fs::remove_file(copy);
    }
}

/// Removes the old copies in the state directories beside `dir`. There can be
/// thousands of those, so the diff of a call comes before this, and the rest
/// is for another call at `deadline`.
fn remove_unused(dir: &Path, deadline: Instant) {
    let old = UNIX_EPOCH + Duration::from_secs(crate::state::now_secs().saturating_sub(SETTLED_UNUSED_SECS));
    let is_id = |name: &std::ffi::OsStr| name.len() == 16 && name.to_str().is_some_and(|name| name.bytes().all(|b| b.is_ascii_hexdigit()));
    for state in dir.parent().and_then(|root| std::fs::read_dir(root).ok()).into_iter().flatten().flatten() {
        if Instant::now() >= deadline {
            return;
        }
        if !is_id(&state.file_name()) || Some(state.file_name().as_os_str()) == dir.file_name() {
            continue;
        }
        for file in std::fs::read_dir(state.path()).into_iter().flatten().flatten() {
            let is_copy = file.file_name().to_str().is_some_and(|name| name.starts_with(SETTLED_PREFIX));
            if is_copy && file.metadata().and_then(|meta| meta.modified()).is_ok_and(|made| made < old) {
                let _ = std::fs::remove_file(file.path());
            }
        }
    }
}

/// `git diff` with `args`, on a settled copy of the index where `keep_in` has
/// one or the clock is enough to make it, else on the repository's own. Then
/// this call may have git make the copy for those after it, which takes about
/// as long as the diff did. It has its own diff by then, and gives the copy
/// half of the time it has left, if that looks enough: a copy costs no call
/// its answer, even one that needs a second diff.
///
/// With the diff, the copy it was made on.
fn worktree_diff(root: &Path, args: &[&str], keep_in: Option<&Path>, deadline: Instant) -> Result<(Output, Option<PathBuf>)> {
    let Some(settled) = keep_in.and_then(|dir| Settled::of(root, dir)) else {
        return Ok((run(root, args, deadline)?, None));
    };
    let half_from = |now: Instant| deadline.saturating_duration_since(now) / 2;
    let mut in_doubt = None;
    let has_copy = settled.has_copy() || {
        let _ = std::fs::remove_file(&settled.copy);
        in_doubt = settled.in_doubt();
        let now = Instant::now();
        in_doubt.as_ref().is_some_and(|bytes| settled.make_by_clock(root, bytes, now + half_from(now)).is_some())
    };
    let clean_up = || {
        let now = Instant::now();
        settled.copy.parent().map(|dir| remove_unused(dir, now + half_from(now)))
    };
    if has_copy {
        let diff = diff_on_copy(root, args, &settled.copy, deadline)?;
        // Made by this call.
        if in_doubt.is_some() {
            clean_up();
        }
        return Ok((diff, Some(settled.copy)));
    }
    let started = Instant::now();
    let diff = run(root, args, deadline)?;
    let now = Instant::now();
    if let Some(bytes) = in_doubt.filter(|_| diff.ok() && half_from(now) > (now - started) * 6 / 5) {
        settled.make(root, &bytes, now + half_from(now)).and_then(|()| clean_up());
    }
    Ok((diff, None))
}

/// `git diff` with `args` on `copy`, or on the repository's own index when git
/// cannot read the copy or the copy did not stay in place: one that is gone is
/// an empty index to git, in which every file was deleted.
///
/// A diff that finds files with a new time and the old content has git write
/// the copy again, with their new times. It is made once more on that copy,
/// which has nothing left to read, and not on the own index with all of its
/// files in doubt.
fn diff_on_copy(root: &Path, args: &[&str], copy: &Path, deadline: Instant) -> Result<Output> {
    let written = || std::fs::metadata(copy).and_then(|m| m.modified()).ok();
    let mut stayed = false;
    for _ in 0..2 {
        let Some(before) = written() else { break };
        let diff = run_on_index(root, args, Some(copy), deadline);
        stayed = written() == Some(before);
        if stayed && !diff.as_ref().is_ok_and(|diff| !diff.ok()) {
            return diff;
        }
        if stayed {
            break;
        }
    }
    let own = run(root, args, deadline)?;
    // Only the copy was at fault.
    if stayed && own.ok() {
        give_up(copy);
    }
    Ok(own)
}

/// Removes a copy that is of no use. Without the lock the next call would make
/// it again at once, and may find the same.
fn give_up(copy: &Path) {
    let _ = std::fs::write(copy.with_file_name(SETTLED_LOCK_FILE), "");
    let _ = std::fs::remove_file(copy);
}

/// Whether git takes attributes from the file `path` of a checkout.
fn has_attributes(path: &str) -> bool {
    path.rsplit('/').next() == Some(".gitattributes")
}

/// Whether `FileChange::lines` of a path will be looked at.
pub type WantLines<'a> = &'a (dyn Fn(&str) -> bool + Sync);

/// Session changes: one `git diff -U0 --no-color --no-ext-diff -M <base>`
/// of the worktree against the session base (committed and uncommitted
/// session work in one pass), plus untracked files (read from disk, each
/// capped at 1 MiB; larger or binary files get `binary: true` and no lines).
///
/// On large repos, untracked discovery uses a parallel index-guided walk plus
/// `git check-ignore` / targeted `git ls-files` instead of single-threaded
/// `git ls-files --others`, preserving identical `ChangeSet` semantics.
///
/// An empty `base` (repo without commits) diffs against the empty tree.
/// `session_started_at` (Unix MILLISECONDS, `SessionRecord::started_ms`)
/// sets `FileChange::pre_session` for files whose mtime is older; `None`
/// leaves it false. Paths under
/// `.ratchet/` are included like any other. Files sorted by path.
pub fn session_changes(
    root: &Path,
    base: &str,
    session_started_at: Option<u64>,
    deadline: Instant,
) -> Result<ChangeSet> {
    session_changes_with(root, base, session_started_at, &|_| true, None, deadline)
}

/// `session_changes` with `FileChange::lines` left empty for every path
/// `want_lines` is false for: of all a change holds, the lines cost the most.
/// Hashes and everything else are the same. With `keep_in`, the state
/// directory, a copy of the index may be kept there (`Settled`).
pub fn session_changes_with(
    root: &Path,
    base: &str,
    session_started_at: Option<u64>,
    want_lines: WantLines<'_>,
    keep_in: Option<&Path>,
    deadline: Instant,
) -> Result<ChangeSet> {
    let base_rev = if base.is_empty() { empty_tree(root) } else { base };
    check_rev(base_rev)?;
    let head_id = head(root, deadline)?.unwrap_or_default();

    let mut args: Vec<&str> = DIFF_ARGS.to_vec();
    args.push(base_rev);
    args.push("--");
    // Run `git diff` and untracked discovery concurrently (both read-only
    // with `GIT_OPTIONAL_LOCKS=0`, sharing the same `deadline`). Parse the diff
    // output while untracked discovery completes so CPU work overlaps with git IO.
    let parsed = |diff: Output| {
        if !diff.ok() {
            bail!("git diff {base_rev}: exit {:?}", diff.code);
        }
        Ok(parse_diff_impl(&diff.stdout, true, want_lines))
    };
    let (diff_res, others_res) = std::thread::scope(|s| {
        let others_handle = s.spawn(|| untracked_files(root, deadline));
        let parsed_diff = worktree_diff(root, &args, keep_in, deadline).and_then(|(diff, copy)| Ok((parsed(diff)?, copy)));
        let others_res = others_handle
            .join()
            .map_err(|_| anyhow!("git untracked scan: worker thread panicked"))
            .and_then(|r| r);
        (parsed_diff, others_res)
    });
    let ((mut files, copy), others) = (diff_res?, others_res?);
    // What `has_copy` is for, in the checkout itself. On a copy git reads too
    // few files to show what other attributes make of them.
    let is_changed = |f: &FileChange| has_attributes(&f.path) || f.old_path.as_deref().is_some_and(has_attributes);
    if let Some(copy) = copy.filter(|_| files.iter().any(is_changed) || others.iter().any(|path| has_attributes(path))) {
        give_up(&copy);
        files = parsed(run(root, &args, deadline)?)?;
    }
    for f in &mut files {
        if f.status == FileStatus::Deleted {
            continue;
        }
        let abs = root.join(&f.path);
        let Ok(meta) = std::fs::symlink_metadata(&abs) else { continue };
        f.pre_session = is_pre_session(session_started_at, &meta);
        if f.binary {
            // The diff says only "Binary files differ": identify the content.
            f.change_hash = opaque_hash(&abs, &meta, true);
        }
    }

    files.extend(untracked_changes(root, &others, session_started_at, want_lines, deadline)?);

    files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok(ChangeSet { base: base.to_owned(), head: head_id, files })
}

/// CI changes: `git diff -U0 -M <base> <head>` (no worktree, no untracked
/// files, `pre_session` false). `base` should already be the merge-base.
/// For the caller that only evaluates `rules`: see `changes_for`.
pub fn range_changes(root: &Path, base: &str, head: &str, rules: &CompiledArtifactSet, deadline: Instant) -> Result<ChangeSet> {
    check_rev(base)?;
    check_rev(head)?;
    let files = changes_for(root, &[base, head], rules, deadline)?;
    Ok(ChangeSet { base: base.to_owned(), head: head.to_owned(), files })
}

/// Staged changes: `git diff --cached -U0 -M` (index against HEAD, or against
/// the empty tree in a repo without commits). Used by `ratchet check --staged`.
/// For the caller that only evaluates `rules`: see `changes_for`.
pub fn staged_changes(root: &Path, rules: &CompiledArtifactSet, deadline: Instant) -> Result<ChangeSet> {
    let head_id = head(root, deadline)?.unwrap_or_default();
    let sides: &[&str] = if head_id.is_empty() { &["--cached", empty_tree(root)] } else { &["--cached"] };
    let files = changes_for(root, sides, rules, deadline)?;
    Ok(ChangeSet { base: head_id.clone(), head: head_id, files })
}

/// The files changed between `sides` (the arguments of `git diff` that name
/// them), sorted by path, as far as `rules` can tell: every file has its
/// path, status and `old_path`, and a file some line rule reads has its
/// lines and `binary`. Any other file, a lockfile or a deleted one say, may
/// be without them, and no file has a `change_hash`.
fn changes_for(root: &Path, sides: &[&str], rules: &CompiledArtifactSet, deadline: Instant) -> Result<Vec<FileChange>> {
    let mut files = match changes_read_by(root, sides, rules, deadline) {
        Some(files) => files,
        None => diff_files(root, sides, &[], deadline)?,
    };
    files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

/// `git diff -U0 -M <sides> -- <paths>`, without hashes.
fn diff_files(root: &Path, sides: &[&str], paths: &[String], deadline: Instant) -> Result<Vec<FileChange>> {
    let mut args: Vec<&str> = DIFF_ARGS.to_vec();
    args.extend_from_slice(sides);
    args.push("--");
    args.extend(paths.iter().map(String::as_str));
    let diff = run(root, &args, deadline)?;
    if !diff.ok() {
        bail!("git diff {}: exit {:?}", sides.join(" "), diff.code);
    }
    Ok(parse_diff_without_hash(&diff.stdout))
}

/// `changes_for` with a patch of only the files a line rule reads. The
/// others are listed from `git diff --raw`, which opens no file. `None` when
/// one patch of everything is needed or is as cheap: every file is read, or
/// too many to name on a command line; `-M` could pair an added file with a
/// deleted one, which takes both; a submodule or a file that became a link,
/// which a patch prints in its own way; and anything unexpected.
fn changes_read_by(root: &Path, sides: &[&str], rules: &CompiledArtifactSet, deadline: Instant) -> Option<Vec<FileChange>> {
    if rules.reads_every_file() {
        return None;
    }
    let mut args = vec!["diff", "--raw", "-z", "--no-abbrev", "--no-renames", "--no-ext-diff"];
    args.extend_from_slice(sides);
    args.push("--");
    let listed = run(root, &args, deadline).ok().filter(Output::ok)?;
    let mut files = parse_raw_diff(&listed.stdout)?;
    let has = |status| files.iter().any(|(f, _)| f.status == status);
    if has(FileStatus::Added) && has(FileStatus::Deleted) {
        return None;
    }

    let mut asked = std::collections::BTreeMap::new();
    let mut specs = Vec::new();
    let mut bytes = 0;
    for (i, (file, new_content)) in files.iter().enumerate() {
        if *new_content && rules.reads_lines_of(&file.path) {
            let spec = format!(":(top,literal){}", file.path);
            bytes += spec.len() + 1;
            specs.push(spec);
            asked.insert(file.path.clone(), i);
        }
    }
    if specs.len() > MAX_NAMED_FILES || bytes > MAX_PATHSPEC_BYTES || specs.len() == files.len() {
        return None;
    }
    if !specs.is_empty() {
        for file in diff_files(root, sides, &specs, deadline).ok()? {
            let (listed, _) = &mut files[asked.remove(&file.path)?];
            if listed.status != file.status {
                return None;
            }
            *listed = file;
        }
        // A file git left out is not a file without changes.
        if !asked.is_empty() {
            return None;
        }
    }
    Some(files.into_iter().map(|(file, _)| file).collect())
}

/// Parses `git diff --raw -z --no-abbrev --no-renames` into files without
/// lines, each with whether it has content the old side has not (false for
/// a deleted file and for a change of mode alone). `None` for a status other
/// than added, modified and deleted, for a submodule, for a path that is not
/// UTF-8, and for output of another form.
fn parse_raw_diff(raw: &[u8]) -> Option<Vec<(FileChange, bool)>> {
    const SUBMODULE: &str = "160000";
    let mut files = Vec::new();
    // `:<old mode> SP <new mode> SP <old object> SP <new object> SP <status> NUL <path> NUL`
    let mut rest = raw;
    while !rest.is_empty() {
        let mut fields = rest.splitn(3, |b| *b == 0);
        let (meta, path) = (fields.next()?, fields.next()?);
        rest = fields.next()?;
        let mut meta = std::str::from_utf8(meta).ok()?.strip_prefix(':')?.split(' ');
        let (old_mode, new_mode) = (meta.next()?, meta.next()?);
        let (old, new) = (meta.next()?, meta.next()?);
        let status = match meta.next()? {
            "A" => FileStatus::Added,
            "M" => FileStatus::Modified,
            "D" => FileStatus::Deleted,
            _ => return None,
        };
        if meta.next().is_some() || old_mode == SUBMODULE || new_mode == SUBMODULE || !is_hex_id(old) || !is_hex_id(new) {
            return None;
        }
        let file = FileChange {
            path: std::str::from_utf8(path).ok().filter(|p| !p.is_empty())?.to_owned(),
            status,
            old_path: None,
            lines: Vec::new(),
            change_hash: String::new(),
            pre_session: false,
            binary: false,
        };
        files.push((file, status != FileStatus::Deleted && old != new));
    }
    Some(files)
}

/// One commit's diff from `recent_commits_diff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitDiff {
    /// Full commit hash.
    pub hash: String,
    /// Commit author timestamp (Unix seconds).
    pub timestamp: u64,
    /// First line of the commit message.
    pub subject: String,
    /// Changed files and added lines in this commit.
    pub files: Vec<FileChange>,
}

impl CommitDiff {
    /// Short (7-character) commit hash for display.
    pub fn short_hash(&self) -> &str {
        let n = self.hash.len().min(7);
        &self.hash[..n]
    }
}

/// Output cap for `recent_commits_diff` (32 MiB). If exceeded, commits already
/// read are still returned so backtest never fails on a huge repo.
const MAX_BACKTEST_LOG_BYTES: u64 = 32 * 1024 * 1024;
const COMMIT_MARKER: &[u8] = b"RATCHET_COMMIT_HDR:";
const COMMIT_FORMAT: &str = "--format=RATCHET_COMMIT_HDR:%H%x1f%ct%x1f%s";

/// Whether `run_bounded` returns all of a child's output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    No,
    /// It is longer than what was asked for.
    Bytes,
    /// The deadline passed first.
    Time,
}

/// Runs a read-only git child and returns up to `max_bytes` of what it has
/// printed by `deadline`, and whether that is all of it. `input` is its stdin.
fn run_bounded(root: &Path, args: &[&str], input: Option<Vec<u8>>, max_bytes: u64, deadline: Instant) -> Result<(Output, Cut)> {
    let at_deadline = |stdout| Ok((Output { code: Some(0), stdout }, Cut::Time));
    let now = Instant::now();
    if now >= deadline {
        return at_deadline(Vec::new());
    }
    let name = args.first().copied().unwrap_or("");
    let mut child = git_command(root, args)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("git {name}: could not start"))?;
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
    }
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("git {name}: no stdout"))?;
    let (tx, rx) = mpsc::channel();
    // Kept where it can be taken before its end: a `git fetch` that git has
    // started for the missing blobs of a partial clone keeps the pipe open
    // after git itself is killed.
    let so_far: Arc<Mutex<Vec<u8>>> = Arc::default();
    let kept = Arc::clone(&so_far);
    std::thread::spawn(move || {
        let mut stdout = stdout.take(max_bytes);
        let mut piece = vec![0u8; 64 * 1024];
        let res = loop {
            match stdout.read(&mut piece) {
                Ok(0) => break Ok(()),
                Ok(n) => kept.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(&piece[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => break Err(e),
            }
        };
        let _ = tx.send(res);
    });
    let done = rx.recv_timeout(deadline.saturating_duration_since(now));
    let out = std::mem::take(&mut *so_far.lock().unwrap_or_else(PoisonError::into_inner));
    let cut = match done {
        Ok(Ok(())) if out.len() as u64 >= max_bytes => Cut::Bytes,
        Ok(Ok(())) => Cut::No,
        Ok(Err(e)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e).with_context(|| format!("git {name}: read failed"));
        }
        Err(_) => Cut::Time,
    };
    if cut != Cut::No {
        let _ = child.kill();
        let _ = child.wait();
        return Ok((Output { code: Some(0), stdout: out }, cut));
    }
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok((Output { code: status.code(), stdout: out }, cut)),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_micros(200)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return at_deadline(out);
            }
            Err(e) => return Err(e).with_context(|| format!("git {name}: wait failed")),
        }
    }
}

/// Zero-copy parser for `git log --format=RATCHET_COMMIT_HDR:%H%x1f%ct%x1f%s -p -U0` output.
/// Skips computing SHA-256 `change_hash` since backtest does not use it.
pub fn parse_commit_log(raw: &[u8]) -> Vec<CommitDiff> {
    let mut commits = Vec::new();
    let mut current: Option<(String, u64, String, usize)> = None;
    let mut pos = 0usize;

    while pos < raw.len() {
        let line_end = raw[pos..].iter().position(|&b| b == b'\n').map_or(raw.len(), |i| pos + i);
        let line = &raw[pos..line_end];
        let next_pos = (line_end + 1).min(raw.len());
        if let Some(rest) = line.strip_prefix(COMMIT_MARKER) {
            if let Some((hash, ts, subject, diff_start)) = current.take() {
                commits.push(CommitDiff {
                    hash,
                    timestamp: ts,
                    subject,
                    files: parse_diff_without_hash(&raw[diff_start..pos]),
                });
            }
            let header = String::from_utf8_lossy(rest);
            let mut parts = header.splitn(3, '\x1f');
            let hash = parts.next().unwrap_or("").trim().to_owned();
            let ts = parts.next().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0);
            let subject = parts.next().unwrap_or("").trim().to_owned();
            if !hash.is_empty() {
                current = Some((hash, ts, subject, next_pos));
            }
        }
        pos = next_pos;
    }
    if let Some((hash, ts, subject, diff_start)) = current.take() {
        commits.push(CommitDiff {
            hash,
            timestamp: ts,
            subject,
            files: parse_diff_without_hash(&raw[diff_start..]),
        });
    }
    commits
}

/// What `scan_recent_commits` read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommitScan {
    /// Commits read in full and handed on.
    pub read: usize,
    /// Commits left out because the patch of one alone is larger than
    /// `MAX_BACKTEST_LOG_BYTES`.
    pub too_large: usize,
    /// The deadline passed before the last commit asked for was read.
    pub out_of_time: bool,
}

/// The size, in MiB, above which the patch of one commit is not read by
/// `scan_recent_commits`.
pub const MAX_COMMIT_PATCH_MIB: u64 = MAX_BACKTEST_LOG_BYTES / (1024 * 1024);

/// Recent non-merge, non-root commits with their unified=0 diffs, newest first.
/// Uses `--min-parents=1` so root and shallow-boundary commits do not explode
/// into a full-repo diff. Bounded by `limit` commits, `MAX_BACKTEST_LOG_BYTES`
/// output, and `deadline`. Returns `Ok(vec![])` for a repo without non-root commits.
///
/// Where the output passes the cap, the commits read in full are returned
/// and the one that was cut is not. `scan_recent_commits` goes on from there.
pub fn recent_commits_diff(root: &Path, limit: usize, deadline: Instant) -> Result<Vec<CommitDiff>> {
    if limit == 0 || head(root, deadline)?.is_none() {
        return Ok(Vec::new());
    }
    match commit_log_batch(root, limit, 0, MAX_BACKTEST_LOG_BYTES, deadline)? {
        (_, Cut::Time) => bail!("git log: deadline exceeded"),
        (commits, _) => Ok(commits),
    }
}

/// Hands `each` the recent non-merge, non-root commits, newest first, with
/// their unified=0 diffs: at most `limit` of them, read until `deadline`.
///
/// `git log` is read in parts of at most `MAX_BACKTEST_LOG_BYTES`. A part
/// that ends inside a commit is read again from that commit, so a commit is
/// handed on whole or not at all, and a large history is read to its end
/// with one part in memory at a time. A commit whose patch alone is larger
/// than a part is counted in `CommitScan::too_large` and left out. Where the
/// time runs out in a part, the commits read in full by then are handed on.
pub fn scan_recent_commits(
    root: &Path,
    limit: usize,
    deadline: Instant,
    each: &mut dyn FnMut(CommitDiff),
) -> Result<CommitScan> {
    scan_recent_commits_in_parts(root, limit, MAX_BACKTEST_LOG_BYTES, deadline, each)
}

fn scan_recent_commits_in_parts(
    root: &Path,
    limit: usize,
    part_bytes: u64,
    deadline: Instant,
    each: &mut dyn FnMut(CommitDiff),
) -> Result<CommitScan> {
    let mut scan = CommitScan::default();
    if limit == 0 || head(root, deadline)?.is_none() {
        return Ok(scan);
    }
    // Commits of the log already dealt with, read or left out.
    let mut done = 0usize;
    while done < limit {
        let (commits, cut) = commit_log_batch(root, limit - done, done, part_bytes, deadline)?;
        if commits.is_empty() && cut == Cut::Bytes {
            // The next commit does not fit in a part by itself.
            scan.too_large += 1;
            done += 1;
            continue;
        }
        done += commits.len();
        scan.read += commits.len();
        commits.into_iter().for_each(&mut *each);
        scan.out_of_time = cut == Cut::Time;
        if cut != Cut::Bytes {
            break;
        }
    }
    Ok(scan)
}

/// `scan_recent_commits` for a caller that reads the added lines of some
/// files only: of those `reads_lines` says, or of none where it is `None`.
/// The other files are handed on with an empty `lines`.
///
/// Which files a commit changed is in its trees. git reads and compares
/// contents only for a patch, and that is nearly all the time `git log -p`
/// takes. So one `git log` lists the changed files, and a second one gives
/// the patches of the commits whose lines are read. A commit whose patch is
/// not asked for is handed on whatever its size.
pub fn scan_recent_commits_reading(
    root: &Path,
    limit: usize,
    deadline: Instant,
    reads_lines: Option<&dyn Fn(&str) -> bool>,
    each: &mut dyn FnMut(CommitDiff),
) -> Result<CommitScan> {
    scan_reading_in_parts(root, limit, MAX_BACKTEST_LOG_BYTES, deadline, reads_lines, each)
}

/// How many commits say whether the changed files are worth listing.
const SAMPLE_COMMITS: usize = 25;
/// With more paths than this, git is asked for the whole patch of a commit.
const MAX_PATCH_PATHS: usize = 400;

fn scan_reading_in_parts(
    root: &Path,
    limit: usize,
    part_bytes: u64,
    deadline: Instant,
    reads_lines: Option<&dyn Fn(&str) -> bool>,
    each: &mut dyn FnMut(CommitDiff),
) -> Result<CommitScan> {
    let mut scan = CommitScan::default();
    if limit == 0 {
        return Ok(scan);
    }
    // By its id: HEAD may move between one `git log` and the next.
    let Some(tip) = head(root, deadline)? else { return Ok(scan) };
    let wanted = |f: &FileChange| f.status != FileStatus::Deleted && reads_lines.is_some_and(|reads| reads(&f.path));

    let first = if reads_lines.is_some() { limit.min(SAMPLE_COMMITS) } else { limit };
    let Some((mut commits, mut cut)) = changed_files_log(root, &tip, first, 0, deadline)? else {
        return scan_recent_commits_in_parts(root, limit, part_bytes, deadline, each);
    };
    if cut == Cut::No {
        // Where the rules read nearly all that changes, one `git log -p` is
        // the shorter way. A few commits say it roughly, and a wrong guess
        // costs a tenth or so where a right one can halve the time.
        let files = || commits.iter().flat_map(|c| &c.files);
        if files().filter(|f| wanted(f)).count() * 4 > files().count() * 3 {
            return scan_recent_commits_in_parts(root, limit, part_bytes, deadline, each);
        }
        if first < limit && commits.len() == first {
            let Some((rest, rest_cut)) = changed_files_log(root, &tip, limit - first, first, deadline)? else {
                return scan_recent_commits_in_parts(root, limit, part_bytes, deadline, each);
            };
            commits.extend(rest);
            cut = rest_cut;
        }
    }

    // The commits to ask the patch of, and the files in them.
    let mut asked: Vec<String> = Vec::new();
    let mut paths: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut changed = 0usize;
    for commit in &commits {
        let mut read = commit.files.iter().filter(|f| wanted(f)).peekable();
        if read.peek().is_some() {
            asked.push(commit.hash.clone());
            changed += commit.files.len();
        }
        for f in read {
            paths.insert(&f.path);
            paths.extend(f.old_path.as_deref());
        }
    }
    // git tries every path of a tree against every one it is given, so a few
    // are named and many are not. Nor is one that does not go through as
    // text on a line.
    let named = paths.len() <= MAX_PATCH_PATHS
        && paths.len() * 2 <= changed
        && !paths.iter().any(|p| p.contains(['\n', '\r', char::REPLACEMENT_CHARACTER]));
    let paths: Vec<String> = if named { paths.iter().map(|p| format!(":(top,literal){p}")).collect() } else { Vec::new() };

    let mut patches = std::collections::VecDeque::new();
    // How many of `asked` the loop has come to, and how many were read.
    let (mut at, mut fetched) = (0usize, 0usize);
    for mut commit in commits {
        if asked.get(at) == Some(&commit.hash) {
            if at == fetched {
                let (part, cut) = patches_log(root, &asked[at..], &paths, part_bytes, deadline)?;
                fetched = match (part.last(), cut) {
                    (_, Cut::No) => asked.len(),
                    (Some(last), _) => at + 1 + asked[at..].iter().position(|hash| *hash == last.hash).unwrap_or(0),
                    // The patch of this one does not fit in a part by itself.
                    (None, Cut::Bytes) => at + 1,
                    (None, Cut::Time) => at,
                };
                if part.is_empty() && cut == Cut::Bytes {
                    scan.too_large += 1;
                    at += 1;
                    continue;
                }
                patches = part.into();
            }
            if at == fetched {
                scan.out_of_time = true;
                return Ok(scan);
            }
            at += 1;
            let patch = if patches.front().is_some_and(|p: &CommitDiff| p.hash == commit.hash) { patches.pop_front() } else { None };
            if !patch.is_some_and(|patch| take_lines(&mut commit, patch, &wanted)) {
                // Among fewer paths git can find another rename, or none:
                // read all of this commit, as `scan_recent_commits` does.
                let (mut whole, cut) = patches_log(root, std::slice::from_ref(&commit.hash), &[], part_bytes, deadline)?;
                match (whole.pop(), cut) {
                    (Some(whole), _) => commit = whole,
                    (None, Cut::Bytes) => {
                        scan.too_large += 1;
                        continue;
                    }
                    (None, Cut::Time) => {
                        scan.out_of_time = true;
                        return Ok(scan);
                    }
                    (None, Cut::No) => bail!("git log: no patch of {}", commit.hash),
                }
            }
        }
        scan.read += 1;
        each(commit);
    }
    scan.out_of_time = cut == Cut::Time;
    Ok(scan)
}

/// Up to `limit` commits before `tip`, after the first `skip`, as
/// `commit_log_batch` gives them but without `lines`: only which files each
/// changed, and how. `None` where that is longer than is kept, or not what
/// this code knows.
fn changed_files_log(
    root: &Path,
    tip: &str,
    limit: usize,
    skip: usize,
    deadline: Instant,
) -> Result<Option<(Vec<CommitDiff>, Cut)>> {
    let limit = limit.to_string();
    let skip = format!("--skip={skip}");
    let args = [
        "log",
        "-n",
        &limit,
        &skip,
        "--no-merges",
        "--min-parents=1",
        "--no-show-signature",
        COMMIT_FORMAT,
        "--raw",
        "-z",
        "--no-color",
        "--no-ext-diff",
        "--submodule=short",
        "-M",
        tip,
        "--",
    ];
    let (out, cut) = run_bounded(root, &args, None, MAX_BACKTEST_LOG_BYTES, deadline)?;
    if !out.ok() {
        bail!("git log: exit {:?}", out.code);
    }
    let whole = match cut {
        Cut::No => &out.stdout[..],
        Cut::Bytes => return Ok(None),
        // Up to the last commit that began: it may lack some of its files.
        Cut::Time => {
            let start = out.stdout.windows(COMMIT_MARKER.len()).rposition(|w| w == COMMIT_MARKER);
            &out.stdout[..start.unwrap_or(0)]
        }
    };
    Ok(parse_raw_log(whole).map(|commits| (commits, cut)))
}

/// The patches of the commits `hashes`, in that order, or of the pathspecs
/// `paths` in them. As `commit_log_batch`: the commits read in full, and
/// whether the output was cut.
fn patches_log(
    root: &Path,
    hashes: &[String],
    paths: &[String],
    max_bytes: u64,
    deadline: Instant,
) -> Result<(Vec<CommitDiff>, Cut)> {
    let args = [
        "log",
        "--no-walk=unsorted",
        "--stdin",
        // `log.follow` would go by the names of one path.
        "--no-follow",
        "--no-show-signature",
        COMMIT_FORMAT,
        "-p",
        "-U0",
        "--inter-hunk-context=0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--submodule=short",
        "-M",
        "--src-prefix=a/",
        "--dst-prefix=b/",
    ];
    let mut input = hashes.join("\n");
    if !paths.is_empty() {
        input.push_str("\n--\n");
        input.push_str(&paths.join("\n"));
    }
    input.push('\n');
    let (out, cut) = run_bounded(root, &args, Some(input.into_bytes()), max_bytes, deadline)?;
    if !out.ok() {
        bail!("git log: exit {:?}", out.code);
    }
    let mut commits = parse_commit_log(&out.stdout);
    if cut != Cut::No {
        commits.pop();
    }
    Ok((commits, cut))
}

/// Moves the lines of the `wanted` files of `commit` out of its `patch`.
/// False where the patch does not have them all as `commit` does, in the
/// same order.
fn take_lines(commit: &mut CommitDiff, patch: CommitDiff, wanted: &dyn Fn(&FileChange) -> bool) -> bool {
    // Each file of the patch is used once: two names that are not UTF-8 can
    // be the same `path`.
    let mut patched = patch.files.into_iter();
    commit.files.iter_mut().filter(|f| wanted(f)).all(|file| {
        let same = |p: &FileChange| p.path == file.path && p.status == file.status && p.old_path == file.old_path;
        let Some(from) = patched.find(same) else { return false };
        file.lines = from.lines;
        file.binary = from.binary;
        true
    })
}

/// Parses `git log --raw -z -M` output. `None` for anything else.
fn parse_raw_log(raw: &[u8]) -> Option<Vec<CommitDiff>> {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let mut commits: Vec<CommitDiff> = Vec::new();
    let mut tokens = raw.split(|b| *b == 0);
    while let Some(token) = tokens.next() {
        let token = token.strip_prefix(b"\n").unwrap_or(token);
        if token.is_empty() {
            continue;
        }
        if let Some(rest) = token.strip_prefix(COMMIT_MARKER) {
            let header = text(rest);
            let mut parts = header.splitn(3, '\x1f').map(str::trim);
            commits.push(CommitDiff {
                hash: parts.next()?.to_owned(),
                timestamp: parts.next()?.parse().unwrap_or(0),
                subject: parts.next()?.to_owned(),
                files: Vec::new(),
            });
            continue;
        }
        // `:100644 100644 1234567 89abcde R100`, then one path or two.
        let status = token.strip_prefix(b":")?.rsplit(|b| *b == b' ').next()?.first()?;
        let path = text(tokens.next()?);
        let files = &mut commits.last_mut()?.files;
        let mut push = |path: String, status: FileStatus, old_path: Option<String>| {
            files.push(FileChange {
                path,
                status,
                old_path,
                lines: Vec::new(),
                change_hash: String::new(),
                pre_session: false,
                binary: false,
            });
        };
        match status {
            b'A' => push(path, FileStatus::Added, None),
            b'M' => push(path, FileStatus::Modified, None),
            b'D' => push(path, FileStatus::Deleted, None),
            b'R' => push(text(tokens.next()?), FileStatus::Renamed, Some(path)),
            b'C' => push(text(tokens.next()?), FileStatus::Added, None),
            // A patch shows a file that became a link as one deleted and one
            // added.
            b'T' => {
                push(path.clone(), FileStatus::Deleted, None);
                push(path, FileStatus::Added, None);
            }
            _ => return None,
        }
    }
    Some(commits)
}

/// One `git log` of up to `limit` commits after the first `skip`, reading at
/// most `max_bytes` until `deadline`. Returns the commits read in full, and
/// whether the output was cut: the commit it was cut in is not among them.
fn commit_log_batch(
    root: &Path,
    limit: usize,
    skip: usize,
    max_bytes: u64,
    deadline: Instant,
) -> Result<(Vec<CommitDiff>, Cut)> {
    let limit_str = limit.to_string();
    let skip_arg = format!("--skip={skip}");
    let args = [
        "log",
        "-n",
        &limit_str,
        &skip_arg,
        "--no-merges",
        "--min-parents=1",
        // With `log.showSignature` git would start gpg or ssh-keygen for
        // every signed commit.
        "--no-show-signature",
        COMMIT_FORMAT,
        "-p",
        "-U0",
        "--inter-hunk-context=0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        // With `diff.submodule=log` a submodule that moved is not a file of
        // the patch.
        "--submodule=short",
        "-M",
        "--src-prefix=a/",
        "--dst-prefix=b/",
    ];
    let (out, cut) = run_bounded(root, &args, None, max_bytes, deadline)?;
    if !out.ok() {
        bail!("git log: exit {:?}", out.code);
    }
    let mut commits = parse_commit_log(&out.stdout);
    if cut != Cut::No {
        // The last commit of a cut output is missing the rest of its patch.
        commits.pop();
    }
    Ok((commits, cut))
}

/// `git show <rev>:<path>`. `Ok(None)` when the path does not exist at
/// `rev`, or git cannot read it: see `show_listed`.
pub fn show_file(root: &Path, rev: &str, path: &str, deadline: Instant) -> Result<Option<Vec<u8>>> {
    check_rev(rev)?;
    let spec = format!("{rev}:{path}");
    let out = run(root, &["cat-file", "blob", &spec], deadline)?;
    if out.ok() {
        return Ok(Some(out.stdout));
    }
    // Tell "no such path" from "no such revision".
    let commit = format!("{rev}^{{commit}}");
    let check = run(root, &["rev-parse", "--verify", "-q", &commit], deadline)?;
    if check.ok() {
        Ok(None)
    } else {
        bail!("git: unknown revision {rev}")
    }
}

/// The contents of `path`, looked up in `tree` (`list_tree` of a commit,
/// all of it). `Ok(None)` when it is not a file there. An error when it is
/// and git cannot read it, as in a partial clone whose remote does not
/// answer. `show_file` cannot tell the two apart, so what must not be
/// overlooked, the rules of a commit, is read with this.
pub fn show_listed(root: &Path, tree: &[TreeFile], path: &str, deadline: Instant) -> Result<Option<Vec<u8>>> {
    let Ok(at) = tree.binary_search_by(|f| f.path.as_str().cmp(path)) else { return Ok(None) };
    let out = run(root, &["cat-file", "blob", &tree[at].oid], deadline)?;
    if !out.ok() {
        bail!("{path} is in the commit and git could not read it{UNREADABLE_HINT}");
    }
    Ok(Some(out.stdout))
}

const UNREADABLE_HINT: &str =
    " (a clone made with a filter or a sparse checkout fetches missing files from its remote, which has to be reachable)";

/// What `git cat-file --batch` said of one object.
#[derive(Debug, PartialEq, Eq)]
enum Blob {
    Contents(Vec<u8>),
    /// Larger than the caller reads.
    TooLarge,
    Missing,
}

/// The contents of `files` (from `list_tree` of `rev`), by path, in one
/// `git cat-file --batch`. A file over `max` bytes has no entry, and is
/// passed over without being held in memory. Each is asked for by its
/// object id, which the listing already gave: for `<rev>:<path>` git walks
/// the tree from the root for every request, and in a directory of
/// thousands of skills that time grows with the square of their number. A
/// file git does not answer for is asked for again by its path, and is an
/// error when that fails too: it is in the tree.
pub fn show_blobs(
    root: &Path,
    rev: &str,
    files: &[TreeFile],
    max: u64,
    deadline: Instant,
) -> Result<std::collections::BTreeMap<String, Vec<u8>>> {
    let mut found = std::collections::BTreeMap::new();
    if files.is_empty() {
        return Ok(found);
    }
    let oids: Vec<String> = files.iter().map(|f| f.oid.clone()).collect();
    let input: Vec<u8> = oids.iter().flat_map(|oid| [oid.as_bytes(), b"\n"].concat()).collect();
    let (_, blobs) = run_reading(root, &["cat-file", "--batch", "--buffer"], input, deadline, move |out| {
        Ok(read_cat_file_batch(out, &oids, max))
    })?;
    let mut blobs = blobs.into_iter();
    for file in files {
        match blobs.next() {
            Some(Blob::Contents(bytes)) => {
                found.insert(file.path.clone(), bytes);
            }
            Some(Blob::TooLarge) => {}
            Some(Blob::Missing) | None => match show_file(root, rev, &file.path, deadline)? {
                Some(bytes) if bytes.len() as u64 <= max => {
                    found.insert(file.path.clone(), bytes);
                }
                Some(_) => {}
                None => bail!("{} is in the commit and git could not read it{UNREADABLE_HINT}", file.path),
            },
        }
    }
    Ok(found)
}

/// The answers of `git cat-file --batch` to a request for each of `oids`,
/// in order: `<oid> SP blob SP <size> LF <contents> LF`, or `<oid> SP
/// missing LF`. Ends early at an answer of any other form.
fn read_cat_file_batch(out: impl Read, oids: &[String], max: u64) -> Vec<Blob> {
    let mut out = BufReader::new(out);
    oids.iter().map_while(|oid| read_cat_file_answer(&mut out, oid, max)).collect()
}

fn read_cat_file_answer(out: &mut impl BufRead, oid: &str, max: u64) -> Option<Blob> {
    // An id, a type and a number fit in this.
    const MAX_HEADER: u64 = 256;
    let mut line = Vec::new();
    out.take(MAX_HEADER).read_until(b'\n', &mut line).ok()?;
    let answer = std::str::from_utf8(line.strip_suffix(b"\n")?).ok()?.strip_prefix(oid)?;
    if answer == " missing" {
        return Some(Blob::Missing);
    }
    let size: u64 = answer.strip_prefix(" blob ")?.parse().ok()?;
    let with_newline = size.checked_add(1)?;
    if size > max {
        let passed = std::io::copy(&mut out.take(with_newline), &mut std::io::sink()).ok()?;
        return (passed == with_newline).then_some(Blob::TooLarge);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(with_newline).ok()?);
    out.take(with_newline).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 == with_newline && bytes.pop() == Some(b'\n')).then_some(Blob::Contents(bytes))
}

/// How many bytes of paths one git child is given as arguments: a command
/// line on Windows holds 32,767 characters.
const MAX_PATHSPEC_BYTES: usize = 24 * 1024;
/// How many files `changes_read_by` names to `git diff`, which holds every
/// changed file against every name: 300 names cost it about 1 ms more, 1,000
/// more than 10 ms.
const MAX_NAMED_FILES: usize = 300;

/// True for a clone made with `--filter`: git fetches what it does not have
/// when a command asks for it.
fn is_partial_clone(root: &Path) -> bool {
    let Some(gd) = git_dir(root) else { return false };
    let Ok(config) = std::fs::read_to_string(common_dir(&gd).join("config")) else { return false };
    let config = config.to_ascii_lowercase();
    config.contains("promisor") || config.contains("partialclone")
}

/// Has git fetch the files at `paths` (files or directories) of `rev` that a
/// partial clone does not have, in one request for up to
/// `MAX_PATHSPEC_BYTES` of paths. `git cat-file` fetches each missing blob
/// by itself, so 300 guides outside a sparse checkout were 300 fetches;
/// `git diff` asks at once for all that a statistic of it may read, and
/// `--dirstat=files` then reads none of it. In a full clone this does
/// nothing. A failure is not reported here: reading the files says what is
/// wrong.
pub fn fetch_missing(root: &Path, rev: &str, paths: &[&str], deadline: Instant) {
    if check_rev(rev).is_err() || !is_partial_clone(root) {
        return;
    }
    let specs: Vec<String> = paths.iter().map(|path| format!(":(literal){path}")).collect();
    let mut rest = specs.as_slice();
    while !rest.is_empty() {
        let mut bytes = 0;
        let fits = rest
            .iter()
            .take_while(|spec| {
                bytes += spec.len() + 1;
                bytes <= MAX_PATHSPEC_BYTES
            })
            .count();
        let (group, after) = rest.split_at(fits.max(1));
        rest = after;
        let mut args = vec!["diff", "--dirstat=files", "--no-renames", "--no-ext-diff", "--no-textconv", empty_tree(root), rev, "--"];
        args.extend(group.iter().map(String::as_str));
        if !run(root, &args, deadline).is_ok_and(|out| out.ok()) {
            return;
        }
    }
}

/// One blob of a commit's tree (`list_tree`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeFile {
    /// Repo-relative path with `/` separators.
    pub path: String,
    /// The object id of the blob.
    pub oid: String,
    /// Mode 120000: the blob is a link target, not file content.
    pub symlink: bool,
}

/// The blobs of commit `rev` under `paths` (files or directories,
/// repo-relative), recursively: `git ls-tree -r -z <rev> -- <paths>`.
/// Paths that do not exist at `rev` give nothing. Sorted by path. Sizes are
/// not asked for (`-l`): git reads every blob's header for them, and in a
/// partial clone it fetches each missing one, by itself, to learn its size.
pub fn list_tree(root: &Path, rev: &str, paths: &[&str], deadline: Instant) -> Result<Vec<TreeFile>> {
    check_rev(rev)?;
    let mut args = vec!["ls-tree", "-r", "-z", rev, "--"];
    args.extend_from_slice(paths);
    let out = run(root, &args, deadline)?;
    if !out.ok() {
        bail!("git: unknown revision {rev}");
    }
    let mut files = Vec::new();
    for record in out.stdout.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        // `<mode> SP <type> SP <object> TAB <path>`
        let Some(tab) = record.iter().position(|b| *b == b'\t') else { continue };
        let (Ok(meta), Ok(path)) = (std::str::from_utf8(&record[..tab]), std::str::from_utf8(&record[tab + 1..])) else {
            continue;
        };
        let mut fields = meta.split_ascii_whitespace();
        let (Some(mode), Some("blob"), Some(oid)) = (fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        files.push(TreeFile { path: path.to_owned(), oid: oid.to_owned(), symlink: mode == "120000" });
    }
    files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

/// True when git ignores the repo-relative `path` (`git check-ignore`).
pub fn is_ignored(root: &Path, path: &str, deadline: Instant) -> Result<bool> {
    let out = run(root, &["check-ignore", "-q", "--", path], deadline)?;
    match out.code {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        code => bail!("git check-ignore: exit {code:?}"),
    }
}

/// The paths among `paths` that are not this repository's to track: the
/// ones git ignores, asked with one `git check-ignore`, and the ones inside
/// a submodule, which is another repository (and which `check-ignore`
/// refuses to answer for, failing the whole call). A directory that is not
/// on disk matches a directory pattern (`build/`) only when it is written
/// with its trailing slash.
pub fn ignored_among(root: &Path, paths: &[String], deadline: Instant) -> Result<std::collections::BTreeSet<String>> {
    let submodules = submodule_paths(root);
    let in_submodule = |path: &String| {
        let path = path.trim_end_matches('/');
        submodules.iter().any(|sub| path == sub || path.strip_prefix(sub.as_str()).is_some_and(|rest| rest.starts_with('/')))
    };
    let (mut ignored, asked): (std::collections::BTreeSet<String>, Vec<&String>) = {
        let (inside, outside): (Vec<&String>, Vec<&String>) = paths.iter().partition(|path| in_submodule(path));
        (inside.into_iter().cloned().collect(), outside)
    };
    if asked.is_empty() {
        return Ok(ignored);
    }
    // `-z` is only for `--stdin`; a path git has to quote comes back quoted.
    let mut args = vec!["check-ignore", "--"];
    args.extend(asked.iter().map(|path| path.as_str()));
    let out = run(root, &args, deadline)?;
    match out.code {
        Some(0) | Some(1) => {
            ignored.extend(out.stdout.split(|b| *b == b'\n').filter(|line| !line.is_empty()).map(decode_path));
            Ok(ignored)
        }
        code => bail!("git check-ignore: exit {code:?}"),
    }
}

/// The `path` of every submodule in `.gitmodules`, without starting git:
/// most repositories have no such file.
fn submodule_paths(root: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(root.join(".gitmodules")) else { return Vec::new() };
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("path"))
        .filter_map(|rest| rest.trim_start().strip_prefix('='))
        .map(|path| path.trim().trim_matches('"').trim_end_matches('/').to_owned())
        .filter(|path| !path.is_empty())
        .collect()
}

const NO_NEWLINE: &[u8] = b"\\ No newline at end of file";

/// Decodes a path as git prints it: plain, or a C-style quoted string.
fn decode_path(raw: &[u8]) -> String {
    if raw.len() < 2 || raw[0] != b'"' || raw[raw.len() - 1] != b'"' {
        return String::from_utf8_lossy(raw).into_owned();
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0;
    while i < inner.len() {
        let b = inner[i];
        if b != b'\\' || i + 1 >= inner.len() {
            out.push(b);
            i += 1;
            continue;
        }
        let e = inner[i + 1];
        i += 2;
        match e {
            b'n' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'r' => out.push(b'\r'),
            b'a' => out.push(7),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'v' => out.push(11),
            b'0'..=b'7' => {
                let mut v = u32::from(e - b'0');
                let mut n = 1;
                while n < 3 && i < inner.len() && (b'0'..=b'7').contains(&inner[i]) {
                    v = v * 8 + u32::from(inner[i] - b'0');
                    i += 1;
                    n += 1;
                }
                out.push(v as u8);
            }
            other => out.push(other),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The path of a `--- a/x` / `+++ b/x` line; `None` for `/dev/null`.
fn side_path(rest: &[u8]) -> Option<String> {
    let rest = rest.strip_suffix(b"\t").unwrap_or(rest);
    if rest == b"/dev/null" {
        return None;
    }
    let p = decode_path(rest);
    Some(match p.strip_prefix("a/").or_else(|| p.strip_prefix("b/")) {
        Some(s) => s.to_owned(),
        None => p,
    })
}

/// The path of `diff --git a/X b/X` when both sides are the same file
/// (anything else is named by later header lines).
fn header_path(rest: &[u8]) -> Option<String> {
    if rest.first() == Some(&b'"') {
        // "a/X" "b/X" or "a/X" b/X: take the first quoted string.
        let mut i = 1;
        while i < rest.len() {
            match rest[i] {
                b'\\' => i += 2,
                b'"' => break,
                _ => i += 1,
            }
        }
        let end = i.min(rest.len() - 1);
        let p = decode_path(&rest[..=end]);
        return p.strip_prefix("a/").map(str::to_owned);
    }
    if rest.len() >= 7 && rest.len() % 2 == 1 {
        let n = (rest.len() - 5) / 2;
        let (a, b) = (&rest[..n + 2], &rest[n + 3..]);
        if a.starts_with(b"a/") && b.starts_with(b"b/") && rest[n + 2] == b' ' && a[2..] == b[2..] {
            return Some(String::from_utf8_lossy(&a[2..]).into_owned());
        }
    }
    None
}

/// `@@ -a[,b] +c[,d] @@` to `(a, b, c, d)`.
fn hunk_header(line: &[u8]) -> Option<(u32, u32, u32, u32)> {
    let text = std::str::from_utf8(line).ok()?;
    let mut parts = text.split(' ');
    if parts.next()? != "@@" {
        return None;
    }
    let range = |s: &str, sign: char| -> Option<(u32, u32)> {
        let s = s.strip_prefix(sign)?;
        match s.split_once(',') {
            Some((a, b)) => Some((a.parse().ok()?, b.parse().ok()?)),
            None => Some((s.parse().ok()?, 1)),
        }
    };
    let (a, b) = range(parts.next()?, '-')?;
    let (c, d) = range(parts.next()?, '+')?;
    Some((a, b, c, d))
}

struct Section {
    path: Option<String>,
    old_path: Option<String>,
    status: FileStatus,
    binary: bool,
    index: Vec<u8>,
    lines: Vec<ChangedLine>,
    hash: Option<Sha256>,
}

impl Section {
    fn new(fallback: Option<String>, compute_hash: bool) -> Section {
        Section {
            path: fallback,
            old_path: None,
            status: FileStatus::Modified,
            binary: false,
            index: Vec::new(),
            lines: Vec::new(),
            hash: compute_hash.then(Sha256::new),
        }
    }

    fn finish(self) -> Option<FileChange> {
        let path = match self.status {
            FileStatus::Deleted => self.path.or(self.old_path.clone())?,
            _ => self.path?,
        };
        let old_path = if self.status == FileStatus::Renamed { self.old_path } else { None };
        let change_hash = match self.hash {
            None => String::new(),
            Some(hash) => {
                let mut prefix = Sha256::new();
                if let Some(old) = &old_path {
                    prefix.update(b"rename\0");
                    prefix.update(old.as_bytes());
                    prefix.update(b"\n");
                }
                if self.binary {
                    prefix.update(b"binary\0index\0");
                    prefix.update(&self.index);
                    prefix.update(b"\n");
                }
                // Renames and binary markers are rare: hash them in front of the
                // hunk hash instead of buffering the hunks.
                let hunks = hash.finalize();
                if old_path.is_none() && !self.binary {
                    hex(&hunks)
                } else {
                    prefix.update(hunks);
                    hex(&prefix.finalize())
                }
            }
        };
        Some(FileChange {
            path,
            status: self.status,
            old_path,
            lines: self.lines,
            change_hash,
            pre_session: false,
            binary: self.binary,
        })
    }
}

/// Parses `git diff -U0` output into a change set (pure; exposed for tests
/// and fixtures). `change_hash` is the SHA-256 of each file's diff section
/// in canonical form (see the module documentation).
pub fn parse_diff(diff: &[u8]) -> Vec<FileChange> {
    parse_diff_impl(diff, true, &|_| true)
}

/// Parses `git diff -U0` output without computing per-file SHA-256 `change_hash`
/// values (`change_hash` is left empty). Used by backtesting over large commit
/// logs and by `ratchet check`, where `change_hash` is never inspected.
pub fn parse_diff_without_hash(diff: &[u8]) -> Vec<FileChange> {
    parse_diff_impl(diff, false, &|_| true)
}

fn parse_diff_impl(diff: &[u8], compute_hash: bool, want_lines: WantLines<'_>) -> Vec<FileChange> {
    let mut out = Vec::new();
    let mut cur: Option<Section> = None;
    // Lines still expected in the current hunk, and the next new-side line.
    let (mut rem_old, mut rem_new, mut new_line) = (0u32, 0u32, 0u32);
    // Whether the lines of the current hunk are kept.
    let mut keep = true;

    let body = diff.strip_suffix(b"\n").unwrap_or(diff);
    for line in text_lines(body) {
        if rem_old > 0 || rem_new > 0 {
            if let Some(sec) = cur.as_mut() {
                let consumed = match line.first() {
                    Some(b'-') if rem_old > 0 => {
                        rem_old -= 1;
                        true
                    }
                    Some(b'+') if rem_new > 0 => {
                        rem_new -= 1;
                        if keep {
                            sec.lines.push(ChangedLine { line: new_line, text: cut_line(&line[1..]) });
                        }
                        new_line += 1;
                        true
                    }
                    Some(b'\\') => true,
                    _ => false,
                };
                if consumed {
                    if let Some(h) = sec.hash.as_mut() {
                        h.update(line);
                        h.update(b"\n");
                    }
                    continue;
                }
            }
            // Not what the hunk header promised: resynchronise on headers.
            rem_old = 0;
            rem_new = 0;
        }

        if let Some(rest) = line.strip_prefix(b"diff --git ") {
            if let Some(done) = cur.take().and_then(Section::finish) {
                out.push(done);
            }
            cur = Some(Section::new(header_path(rest), compute_hash));
            continue;
        }
        let Some(sec) = cur.as_mut() else { continue };
        if line.starts_with(b"\\ ") {
            if let Some(h) = sec.hash.as_mut() {
                h.update(line);
                h.update(b"\n");
            }
        } else if line.starts_with(b"@@ ") {
            if let Some((a, b, c, d)) = hunk_header(line) {
                if let Some(h) = sec.hash.as_mut() {
                    h.update(format!("@@ {a} {b} {c} {d}\n"));
                }
                rem_old = b;
                rem_new = d;
                new_line = c;
                keep = sec.path.as_deref().is_none_or(want_lines);
            }
        } else if let Some(rest) = line.strip_prefix(b"--- ") {
            match side_path(rest) {
                Some(p) => {
                    if sec.status == FileStatus::Renamed {
                        sec.old_path = Some(p);
                    } else if sec.path.is_none() {
                        sec.path = Some(p);
                    }
                }
                None => sec.status = FileStatus::Added,
            }
        } else if let Some(rest) = line.strip_prefix(b"+++ ") {
            match side_path(rest) {
                Some(p) => sec.path = Some(p),
                None => sec.status = FileStatus::Deleted,
            }
        } else if line.starts_with(b"new file mode ") {
            sec.status = FileStatus::Added;
        } else if line.starts_with(b"deleted file mode ") {
            sec.status = FileStatus::Deleted;
        } else if let Some(rest) = line.strip_prefix(b"rename from ") {
            sec.status = FileStatus::Renamed;
            sec.old_path = Some(decode_path(rest));
        } else if let Some(rest) = line.strip_prefix(b"rename to ") {
            sec.status = FileStatus::Renamed;
            sec.path = Some(decode_path(rest));
        } else if let Some(rest) = line.strip_prefix(b"copy to ") {
            sec.status = FileStatus::Added;
            sec.path = Some(decode_path(rest));
        } else if line.starts_with(b"Binary files ") || line.starts_with(b"GIT binary patch") {
            sec.binary = true;
        } else if let Some(rest) = line.strip_prefix(b"index ") {
            if sec.hash.is_some() {
                sec.index = rest.split(|b| *b == b' ').next().unwrap_or(rest).to_vec();
            }
        }
    }
    if let Some(done) = cur.take().and_then(Section::finish) {
        out.push(done);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::testutil::script;
    use crate::testutil::{git, temp_dir, write};

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(20)
    }

    #[test]
    fn ignored_among_answers_for_each_path_in_one_call() {
        let root = temp_dir("ignored-among");
        git(&root, &["init", "-q"]);
        write(&root, ".gitignore", "build/\n*.log\n");
        write(&root, "src/a.rs", "");
        let paths: Vec<String> =
            ["build/", "build/x/y.txt", "build", "src/", "src/a.rs", "src/gone.rs", "a.log"].iter().map(|p| p.to_string()).collect();
        let ignored = ignored_among(&root, &paths, far()).unwrap();
        // `build` without its slash is not on disk, so git cannot tell it
        // is a directory: the caller writes the slash.
        assert_eq!(ignored.into_iter().collect::<Vec<_>>(), ["a.log", "build/", "build/x/y.txt"]);
        assert!(ignored_among(&root, &[], far()).unwrap().is_empty());
        assert!(is_ignored(&root, "a.log", far()).unwrap());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_path_in_a_submodule_does_not_fail_the_question() {
        let root = temp_dir("ignored-submodule");
        git(&root, &["init", "-q"]);
        // A submodule as the index and `.gitmodules` record it, without a
        // clone: `git submodule add` of a local path is refused on Windows.
        write(&root, ".gitmodules", "[submodule \"vendor/pro\"]\n\tpath = vendor/pro\n\turl = https://example.invalid/pro.git\n");
        git(&root, &["update-index", "--add", "--cacheinfo", "160000,1111111111111111111111111111111111111111,vendor/pro"]);
        write(&root, ".gitignore", "*.log\n");
        let paths: Vec<String> = ["vendor/pro/", "vendor/pro/src/gone.rs", "vendor/", "vendor/product.rs", "a.log"].iter().map(|p| p.to_string()).collect();
        // Asked as they are, the submodule's paths make `git check-ignore` fail.
        let asked = std::process::Command::new("git").arg("-C").arg(&root).args(["check-ignore", "vendor/pro/src/gone.rs"]).output().unwrap();
        assert_eq!(asked.status.code(), Some(128), "{}", String::from_utf8_lossy(&asked.stderr));
        let ignored = ignored_among(&root, &paths, far()).unwrap();
        assert_eq!(ignored.into_iter().collect::<Vec<_>>(), ["a.log", "vendor/pro/", "vendor/pro/src/gone.rs"]);
        let _ = std::fs::remove_dir_all(root);
    }

    const SAMPLE: &str = "diff --git a/b.bin b/b.bin
index 88768ef..3e3315e 100644
Binary files a/b.bin and b/b.bin differ
diff --git a/f.txt b/f.txt
old mode 100644
new mode 100755
index de98044..f8f7a32
--- a/f.txt
+++ b/f.txt
@@ -2 +2 @@ a
-b
+B
@@ -3,0 +4 @@ c
+d
\\ No newline at end of file
diff --git a/new.txt b/new.txt
new file mode 100644
index 0000000..8ba3a16
--- /dev/null
+++ b/new.txt
@@ -0,0 +1 @@
+n
diff --git a/q.sql b/q.sql
index 5fbeb7f..4d6e594 100644
--- a/q.sql
+++ b/q.sql
@@ -1 +1 @@
--- sql
+++ new
diff --git a/ren.txt b/ren2.txt
similarity index 100%
rename from ren.txt
rename to ren2.txt
diff --git a/sp ace.txt b/sp ace.txt
index 587be6b..975fbec 100644
--- a/sp ace.txt\t
+++ b/sp ace.txt\t
@@ -1 +1 @@
-x
+y
diff --git a/gone.txt b/gone.txt
deleted file mode 100644
index 587be6b..0000000
--- a/gone.txt
+++ /dev/null
@@ -1 +0,0 @@
-x
";

    /// A repository of 40 files of 45 KB whose index has the mtime of all of
    /// them, some time ago. The names make the index large enough, and are no
    /// longer: on Windows a whole path has 260 characters.
    fn unsettled_repo(name: &str) -> (PathBuf, PathBuf, std::time::SystemTime) {
        let dir = repo(name);
        for i in 0..40 {
            write(&dir, &long_name(i), &format!("line {i}\n").repeat(6_000));
        }
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-qm", "init"]);
        let then = UNIX_EPOCH + Duration::from_secs(crate::state::now_secs() - 100);
        for entry in std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.path().is_file()) {
            touch(&entry.path(), then);
        }
        git(&dir, &["update-index", "-q", "--refresh"]);
        touch(&dir.join(".git/index"), then);
        // No copy is kept in the second the files were changed in.
        next_second();
        let keep_in = temp_dir(&format!("{name}-state"));
        (dir, keep_in, then)
    }

    fn long_name(i: u32) -> String {
        format!("{}-{i}.txt", "long-name-".repeat(8))
    }

    fn touch(path: &Path, time: std::time::SystemTime) {
        std::fs::File::options().write(true).open(path).unwrap().set_modified(time).unwrap();
    }

    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> =
            std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    #[test]
    fn a_settled_copy_of_the_index_gives_the_same_changes() {
        let (dir, keep_in, then) = unsettled_repo("git-settled");
        let own = dir.join(".git/index");
        let file = long_name;
        // An edit git can only find by reading the file: same size, same time.
        let mut text = std::fs::read(dir.join(file(3))).unwrap();
        text[0] = b'L';
        std::fs::write(dir.join(file(3)), &text).unwrap();
        touch(&dir.join(file(3)), then);
        write(&dir, "new.txt", "n\n");
        let hook = dir.join(".git/hooks/post-index-change");
        std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
        std::fs::write(&hook, "#!/bin/sh\necho ran >> hook-ran.txt\n").unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&hook, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        // What hooks that were ended left behind, and one still at work.
        let now = crate::state::now_secs();
        let at_work = format!("git-index-tmp-{now}-1");
        for name in ["git-index-tmp-1000-7", "git-index-tmp-1000-7.lock", "git-index-1-2", "git-index-3-4", &at_work, "other"] {
            std::fs::write(keep_in.join(name), "x").unwrap();
        }
        touch(&keep_in.join("git-index-1-2"), then);
        let lock = keep_in.join(SETTLED_LOCK_FILE);

        let before = std::fs::read(&own).unwrap();
        let plain = session_changes(&dir, "HEAD", None, far()).unwrap();
        assert_eq!(plain.files.iter().map(|f| f.path.clone()).collect::<Vec<_>>(), [file(3), "new.txt".to_owned()]);
        let kept = || session_changes_with(&dir, "HEAD", None, &|_| true, Some(&keep_in), far()).unwrap();
        assert_eq!(kept(), plain);
        let copy = format!("git-index-{}-{}", then.duration_since(UNIX_EPOCH).unwrap().as_nanos(), before.len());
        // Of the older copies the last one stays: a call may be reading it.
        assert_eq!(names_in(&keep_in), [copy.clone(), "git-index-3-4".to_owned(), at_work.clone(), "other".to_owned()]);
        assert_eq!(unsettled_bytes(&std::fs::read(keep_in.join(&copy)).unwrap(), now as u32 - 50), Some(0));
        assert_eq!(kept(), plain, "and once more, on the copy");
        // The repository's own index is as it was, and no hook of it ran.
        assert_eq!(std::fs::read(&own).unwrap(), before);
        assert_eq!(std::fs::metadata(&own).unwrap().modified().unwrap(), then);
        assert!(!dir.join(".git/index.lock").exists());

        // A copy git cannot read is thrown away, and not made again at once.
        std::fs::write(keep_in.join(&copy), "").unwrap();
        for _ in 0..2 {
            assert_eq!(kept(), plain);
            assert!(!keep_in.join(&copy).exists() && lock.exists());
        }
        touch(&lock, then);
        assert_eq!(kept(), plain);
        assert!(keep_in.join(&copy).exists() && !lock.exists());

        // An edit after the copy was made is seen, and a new index is a new copy.
        text[1] = b'I';
        std::fs::write(dir.join(file(3)), &text).unwrap();
        assert_ne!(kept(), plain);
        assert_eq!(kept(), session_changes(&dir, "HEAD", None, far()).unwrap());
        git(&dir, &["add", "-A"]);
        assert_eq!(kept(), session_changes(&dir, "HEAD", None, far()).unwrap());
    }

    /// Calls side by side: one makes the copy, no other waits for it, replaces
    /// it or removes it, and all of them see the same changes.
    #[test]
    fn calls_side_by_side_make_one_copy_of_the_index() {
        let (dir, keep_in, _) = unsettled_repo("git-settled-many");
        write(&dir, "new.txt", "n\n");
        let plain = session_changes(&dir, "HEAD", None, far()).unwrap();
        let kept = || session_changes_with(&dir, "HEAD", None, &|_| true, Some(&keep_in), far()).unwrap();
        // Another call is at it.
        let lock = keep_in.join(SETTLED_LOCK_FILE);
        std::fs::write(&lock, "").unwrap();
        assert_eq!(kept(), plain);
        assert_eq!(names_in(&keep_in), [SETTLED_LOCK_FILE]);
        std::fs::remove_file(&lock).unwrap();

        std::thread::scope(|scope| {
            let calls: Vec<_> = (0..8).map(|_| scope.spawn(kept)).collect();
            for call in calls {
                assert_eq!(call.join().unwrap(), plain);
            }
        });
        let names = names_in(&keep_in);
        assert!(names.len() == 1 && names[0].starts_with(SETTLED_PREFIX), "{names:?}");
        let made = || std::fs::metadata(keep_in.join(&names[0])).unwrap().modified().unwrap();
        let first = made();
        // A call that did not see the copy when it began.
        remove_settled(&keep_in, crate::state::now_secs());
        assert_eq!(kept(), plain);
        assert_eq!((names_in(&keep_in), made()), (names, first));
    }

    /// A copy that goes away under a diff is an empty index to git: that diff
    /// says every file was deleted, and is not used.
    #[test]
    fn a_diff_on_a_copy_that_is_gone_is_made_again() {
        let (dir, keep_in, _) = unsettled_repo("git-settled-gone");
        write(&dir, "new.txt", "n\n");
        git(&dir, &["add", "new.txt"]);
        let mut args = DIFF_ARGS.to_vec();
        args.extend(["HEAD", "--"]);
        let own = run(&dir, &args, far()).unwrap();
        assert_eq!(parse_diff(&own.stdout).len(), 1);
        let copy = keep_in.join("git-index-1-2");
        let on_nothing = run_on_index(&dir, &args, Some(&copy), far()).unwrap();
        assert!(on_nothing.ok() && parse_diff(&on_nothing.stdout).len() == 40);
        assert_eq!(diff_on_copy(&dir, &args, &copy, far()).unwrap().stdout, own.stdout);
        assert_eq!(names_in(&keep_in), Vec::<String>::new());

        // The base is what git cannot read, not the copy: that one stays.
        std::fs::copy(dir.join(".git/index"), &copy).unwrap();
        let mut args = DIFF_ARGS.to_vec();
        args.extend(["1234567890123456789012345678901234567890", "--"]);
        assert!(!diff_on_copy(&dir, &args, &copy, far()).unwrap().ok());
        assert_eq!(names_in(&keep_in), ["git-index-1-2"]);
    }

    #[test]
    fn an_index_that_is_not_plain_is_not_copied() {
        let (dir, keep_in, then) = unsettled_repo("git-unsettled");
        let own = dir.join(".git/index");
        let written = then.duration_since(UNIX_EPOCH).unwrap().as_secs() as u32;
        let plain = std::fs::read(&own).unwrap();
        let bytes: u64 = std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.path().is_file()).map(|e| e.metadata().unwrap().len()).sum();
        assert_eq!(unsettled_bytes(&plain, written), Some(bytes));
        assert_eq!(unsettled_bytes(&plain, written + 1), Some(0));
        for cut in [0, 3, 11, 40, 90, 400, plain.len() / 2, plain.len() - 1] {
            assert_eq!(unsettled_bytes(&plain[..cut], written), None, "{cut}");
        }
        git(&dir, &["update-index", "--index-version", "4"]);
        assert_eq!(unsettled_bytes(&std::fs::read(&own).unwrap(), written), Some(bytes));
        git(&dir, &["update-index", "--index-version", "2"]);
        git(&dir, &["update-index", "--split-index"]);
        assert_eq!(unsettled_bytes(&std::fs::read(&own).unwrap(), written), None);
        git(&dir, &["update-index", "--no-split-index"]);

        let kept = || session_changes_with(&dir, "HEAD", None, &|_| true, Some(&keep_in), far()).unwrap();
        // Written this second: it may change again without a new time.
        touch(&own, std::time::SystemTime::now() + Duration::from_secs(5));
        kept();
        assert_eq!(names_in(&keep_in), Vec::<String>::new());
        touch(&own, then);
        kept();
        let names = names_in(&keep_in);
        assert!(names.len() == 1 && names[0].starts_with(SETTLED_PREFIX), "{names:?}");
    }

    /// Files whose `stat` would hide a later edit of the same size that has the
    /// old mtime: those with a change this second, and all of them where git
    /// is told to leave out the ctime.
    #[test]
    fn a_copy_that_could_hide_an_edit_is_not_kept() {
        let (dir, keep_in, then) = unsettled_repo("git-settled-new");
        for setting in ["core.trustctime", "core.checkStat"] {
            git(&dir, &["config", setting, if setting == "core.checkStat" { "minimal" } else { "false" }]);
            assert!(kept(&dir, &keep_in).files.is_empty());
            assert_eq!(names_in(&keep_in), Vec::<String>::new(), "{setting}");
            git(&dir, &["config", "--unset", setting]);
        }
        // Where the time of change is that of creation, this is not seen.
        if cfg!(unix) {
            // The rest of a second is time enough, but for a busy machine.
            next_second();
            let started = file_secs();
            touch(&dir.join(long_name(1)), then);
            git(&dir, &["update-index", "-q", "--refresh"]);
            touch(&dir.join(".git/index"), then);
            kept(&dir, &keep_in);
            assert!(names_in(&keep_in).is_empty() || file_secs() > started);
            next_second();
        }
        assert!(kept(&dir, &keep_in).files.is_empty());
        assert_eq!(names_in(&keep_in).len(), 1);
    }

    /// Files with CRLF, which git shows as changed when it reads them under
    /// attributes that came later. On a copy it would not read them.
    #[test]
    fn a_copy_is_not_used_after_the_attributes_changed() {
        let (dir, keep_in, then) = unsettled_repo("git-settled-attributes");
        for i in 0..40 {
            write(&dir, &format!("sub/{}", long_name(i)), &format!("line {i}\r\n").repeat(6_000));
        }
        write(&dir, "sub/.gitattributes", "*.md text\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-qm", "sub"]);
        for i in 0..40 {
            touch(&dir.join("sub").join(long_name(i)), then);
        }
        git(&dir, &["update-index", "-q", "--refresh"]);
        touch(&dir.join(".git/index"), then);
        next_second();
        let copies = || names_in(&keep_in).into_iter().filter(|name| name != SETTLED_LOCK_FILE).count();
        for (file, text, expected) in [
            (".gitattributes", "*.txt text\n", 41),
            ("sub/.gitattributes", "*.txt text\n", 41),
            (".git/info/attributes", "*.txt text\n", 40),
            (".git/config", "[core]\nautocrlf = false\n", 0),
        ] {
            let _ = std::fs::remove_file(keep_in.join(SETTLED_LOCK_FILE));
            assert!(kept(&dir, &keep_in).files.is_empty(), "{file}");
            assert_eq!(copies(), 1, "{file}");
            let path = dir.join(file);
            let before = std::fs::read(&path).ok();
            std::fs::write(&path, [before.clone().unwrap_or_default().as_slice(), text.as_bytes()].concat()).unwrap();
            for _ in 0..2 {
                let changes = kept(&dir, &keep_in);
                assert_eq!(changes, session_changes(&dir, "HEAD", None, far()).unwrap(), "{file}");
                assert_eq!(changes.files.len(), expected, "{file}");
            }
            match before {
                Some(before) => std::fs::write(&path, before).unwrap(),
                None => std::fs::remove_file(&path).unwrap(),
            }
            git(&dir, &["update-index", "-q", "--refresh"]);
            touch(&dir.join(".git/index"), then);
            next_second();
        }
    }

    /// Tests and sandboxes name `/dev/null` as the global configuration, and
    /// other programs write to it all the time.
    #[cfg(unix)]
    #[test]
    fn a_device_in_place_of_a_configuration_has_not_changed() {
        let dir = temp_dir("git-settled-device");
        let (pipe, file) = (dir.join("pipe"), dir.join("config"));
        assert!(Command::new("mkfifo").arg(&pipe).status().unwrap().success());
        assert_eq!(last_change(&["/dev/null".into(), pipe, dir.join("gone")]), None);
        std::fs::write(&file, "").unwrap();
        let time_of = |path: &Path| index_time(std::fs::metadata(path).unwrap().modified().unwrap());
        assert_eq!(last_change(std::slice::from_ref(&file)), time_of(&file));
        assert_eq!(last_change(&[dir.clone(), "/dev/null".into()]), time_of(&dir));
    }

    #[test]
    fn old_copies_of_other_repositories_are_removed() {
        let (dir, state_root, _) = unsettled_repo("git-settled-old");
        let folders = ["0123456789abcdef", "00000000000000aa", "0000000000000-aa"].map(|name| state_root.join(name));
        let now = SystemTime::now();
        for folder in &folders {
            std::fs::create_dir(folder).unwrap();
            for (name, days) in [("git-index-1-2", 15), ("git-index-3-4", 13), ("evidence", 15)] {
                std::fs::write(folder.join(name), "x").unwrap();
                touch(&folder.join(name), now - Duration::from_secs(days * 24 * 60 * 60));
            }
        }
        remove_unused(&folders[0], Instant::now());
        assert_eq!(names_in(&folders[1]).len(), 3, "no time left");
        kept(&dir, &folders[0]);
        // Its own: the newest from before, and the one just made.
        let own = names_in(&folders[0]);
        assert!(own.len() == 3 && own.contains(&"git-index-3-4".to_owned()), "{own:?}");
        assert_eq!(names_in(&folders[1]), ["evidence", "git-index-3-4"]);
        assert_eq!(names_in(&folders[2]).len(), 3, "not a state directory");
    }

    fn kept(dir: &Path, keep_in: &Path) -> ChangeSet {
        session_changes_with(dir, "HEAD", None, &|_| true, Some(keep_in), far()).unwrap()
    }

    fn next_second() {
        let started = file_secs();
        while file_secs() == started {
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Writes 1.8 MB of `line` and commits it within one second, as a checkout
    /// does, with `config` (`-c name=value`) for that alone, and waits until
    /// the second is over. Files and index have the times the system gives.
    #[cfg(unix)]
    fn just_checked_out(name: &str, line: &str, config: &[&str]) -> (PathBuf, PathBuf) {
        let dir = repo(name);
        check_out(&dir, line, config);
        (dir, temp_dir(&format!("{name}-state")))
    }

    #[cfg(unix)]
    fn check_out(dir: &Path, line: &str, config: &[&str]) {
        for _ in 0..50 {
            for i in 0..40 {
                write(dir, &long_name(i), &format!("{i}{line}").repeat(45_000 / line.len()));
            }
            // One that is older, as most of a long checkout are.
            write(dir, "older.txt", "older\n");
            touch(&dir.join("older.txt"), SystemTime::now() - Duration::from_secs(100));
            std::thread::sleep(Duration::from_millis(15));
            git(dir, &[config, &["add", "-A"]].concat());
            git(dir, &[config, &["commit", "-qm", "x", "--allow-empty"]].concat());
            let time_of = |path: &Path| index_time(std::fs::metadata(path).unwrap().modified().unwrap()).unwrap();
            let (index, first) = (time_of(&dir.join(".git/index")), time_of(&dir.join(long_name(0))));
            if first.0 == index.0 && index.1 != 0 && first.1 != 0 {
                return next_second();
            }
        }
        panic!("no second long enough, or a file system that keeps whole seconds");
    }

    /// Makes the copy without git, where the clock is enough for that.
    #[cfg(unix)]
    fn by_clock(dir: &Path, keep_in: &Path) -> bool {
        let settled = Settled::of(dir, keep_in).unwrap();
        settled.make_by_clock(dir, &settled.in_doubt().unwrap(), far()).is_some()
    }

    #[cfg(unix)]
    #[test]
    fn the_clock_settles_a_checkout_nobody_has_touched() {
        let (dir, keep_in) = just_checked_out("git-clock", " line\n", &[]);
        // Edits git sees by the size or the second, a new and a deleted file.
        write(&dir, &long_name(1), "changed\n");
        write(&dir, &long_name(2), &"2 LINE\n".repeat(7_500));
        write(&dir, "new.txt", "n\n");
        std::fs::remove_file(dir.join(long_name(4))).unwrap();
        let own = dir.join(".git/index");
        let before = (std::fs::read(&own).unwrap(), std::fs::metadata(&own).unwrap().modified().unwrap());
        let plain = session_changes(&dir, "HEAD", None, far()).unwrap();
        assert_eq!(plain.files.len(), 4);
        assert_eq!(kept(&dir, &keep_in), plain);
        // The copy of the call before, or git would have written another.
        let copy = keep_in.join(&names_in(&keep_in)[0]);
        assert!(std::fs::read(&copy).unwrap() == before.0);
        std::fs::remove_file(&copy).unwrap();
        assert!(by_clock(&dir, &keep_in) && copy.exists());
        assert_eq!(kept(&dir, &keep_in), plain);
        assert_eq!((std::fs::read(&own).unwrap(), std::fs::metadata(&own).unwrap().modified().unwrap()), before);
        // And an edit after that, with the old size and time.
        let file = dir.join(long_name(3));
        let time = std::fs::metadata(&file).unwrap().modified().unwrap();
        std::fs::write(&file, std::fs::read_to_string(&file).unwrap().replacen("line", "LINE", 1)).unwrap();
        touch(&file, time);
        assert_eq!(kept(&dir, &keep_in).files.len(), 5);
    }

    /// Files with a new time and the old content, as an edit that was undone
    /// leaves them, before the first call and between two. The diff is not
    /// made on the own index for that: there may be no time left for it.
    #[cfg(unix)]
    #[test]
    fn touched_files_do_not_cost_the_diff_on_the_copy() {
        let (dir, keep_in) = just_checked_out("git-clock-touched", " line\n", &[]);
        let own = dir.join(".git/index");
        let state = || (std::fs::read(&own).unwrap(), std::fs::metadata(&own).unwrap().modified().unwrap());
        let before = state();
        let all: Vec<String> = (0..40).map(long_name).collect();
        for (at, touched) in [vec![long_name(3)], vec!["older.txt".to_owned()], all.clone(), all].into_iter().enumerate() {
            for name in touched {
                touch(&dir.join(name), SystemTime::now() - Duration::from_secs(50 + at as u64));
            }
            next_second();
            for _ in 0..2 {
                assert!(kept(&dir, &keep_in).files.is_empty());
            }
            // A diff on this index would have written it.
            assert!(state() == before, "{at}");
            let names = names_in(&keep_in);
            assert_eq!(names.len(), 1, "{names:?}");
            if at < 2 {
                std::fs::remove_file(keep_in.join(&names[0])).unwrap();
            }
        }
        // An edit after that with the old size and time is still seen.
        let file = dir.join(long_name(3));
        let time = std::fs::metadata(&file).unwrap().modified().unwrap();
        std::fs::write(&file, std::fs::read_to_string(&file).unwrap().replacen("line", "LINE", 1)).unwrap();
        touch(&file, time);
        assert_eq!(kept(&dir, &keep_in).files.len(), 1);
    }

    /// An edit of the same size, in the second the index was written in or
    /// with its old mtime put back, is one git has to read the file for.
    #[cfg(unix)]
    #[test]
    fn the_clock_does_not_hide_an_edit_in_the_second_of_the_checkout() {
        for put_back in [false, true] {
            let (dir, keep_in) = just_checked_out("git-clock-edit", " line\n", &[]);
            let time_of = |path: &Path| std::fs::metadata(path).unwrap().modified().unwrap();
            let file = dir.join(long_name(3));
            let time = if put_back { time_of(&file) } else { time_of(&dir.join(".git/index")) + Duration::from_nanos(1) };
            std::fs::write(&file, std::fs::read_to_string(&file).unwrap().replacen("line", "LINE", 1)).unwrap();
            touch(&file, time);
            let plain = session_changes(&dir, "HEAD", None, far()).unwrap();
            assert_eq!(plain.files.iter().map(|f| f.path.clone()).collect::<Vec<_>>(), [long_name(3)]);
            assert!(!by_clock(&dir, &keep_in), "{put_back}");
            for _ in 0..2 {
                assert_eq!(kept(&dir, &keep_in), plain, "{put_back}");
            }
        }
    }

    /// Where git converts a file, one it reads can differ though nobody has
    /// changed it: such a checkout is left to git.
    #[cfg(unix)]
    #[test]
    fn the_clock_is_not_enough_where_git_converts_files() {
        for (line, cases) in [
            (" line\n", &[
                ("*.txt text eol=lf\n*.c text eol=crlf\n", true),
                ("* text=auto eol=crlf\n", true),
                ("*.c ident\n*.txt -ident -filter\n", true),
                ("*.txt ident\n", false),
                ("*.txt filter=x\n", false),
                ("*.txt working-tree-encoding=UTF-16\n", false),
            ][..]),
            (" line\r\n", &[
                ("* text=auto\n*.png binary\n", true),
                ("*.txt -text eol=lf\n", true),
                ("*.txt text\n", false),
                ("*.txt eol=lf\n", false),
                ("*.txt crlf\n", false),
                ("[attr]mine text\n*.txt mine\n", false),
            ][..]),
        ] {
            let (dir, keep_in) = just_checked_out("git-clock-attributes", line, &[]);
            for (attributes, expected) in cases {
                std::fs::write(dir.join(".gitattributes"), attributes).unwrap();
                let plain = session_changes(&dir, "HEAD", None, far()).unwrap();
                assert_eq!(by_clock(&dir, &keep_in), *expected, "{attributes}");
                if *expected {
                    // The call below is not made on it: the attributes are new.
                    let copy = keep_in.join(&names_in(&keep_in)[0]);
                    let args = [&DIFF_ARGS[..], &["HEAD", "--"]].concat();
                    let (on_copy, own) = (run_on_index(&dir, &args, Some(&copy), far()), run(&dir, &args, far()));
                    assert_eq!(on_copy.unwrap().stdout, own.unwrap().stdout, "{attributes}");
                }
                assert_eq!(kept(&dir, &keep_in), plain, "{attributes}");
                for name in names_in(&keep_in) {
                    std::fs::remove_file(keep_in.join(name)).unwrap();
                }
            }
        }
    }

    /// A filter that keeps the size of a file, used for the checkout and gone
    /// since: git shows what it wrote through it as changed.
    #[cfg(unix)]
    #[test]
    fn the_clock_does_not_hide_what_a_filter_made() {
        let (dir, keep_in) = (repo("git-clock-filter"), temp_dir("git-clock-filter-state"));
        let attributes = dir.join(".git/info/attributes");
        std::fs::create_dir_all(attributes.parent().unwrap()).unwrap();
        // One file: git starts the filter for each, and all is to be done in a second.
        std::fs::write(&attributes, "long-name-*-0.txt filter=up\n").unwrap();
        check_out(&dir, " line\n", &["-c", "filter.up.clean=tr l L"]);
        std::fs::remove_file(&attributes).unwrap();
        assert!(!by_clock(&dir, &keep_in));
        for _ in 0..2 {
            assert_eq!(kept(&dir, &keep_in).files.len(), 1);
        }
    }

    /// Files that git converted at the checkout, by a setting that is gone:
    /// untouched, and still not what is in the index.
    #[cfg(unix)]
    #[test]
    fn the_clock_does_not_hide_what_the_checkout_converted() {
        let (dir, keep_in) = just_checked_out("git-clock-converted", " line\r\n", &["-c", "core.autocrlf=true"]);
        let plain = session_changes(&dir, "HEAD", None, far()).unwrap();
        assert_eq!(plain.files.len(), 40);
        assert!(!by_clock(&dir, &keep_in));
        for _ in 0..2 {
            assert_eq!(kept(&dir, &keep_in), plain);
        }
    }

    #[test]
    fn parses_every_section_shape() {
        let files = parse_diff(SAMPLE.as_bytes());
        let names: Vec<(&str, FileStatus)> = files.iter().map(|f| (f.path.as_str(), f.status)).collect();
        assert_eq!(
            names,
            vec![
                ("b.bin", FileStatus::Modified),
                ("f.txt", FileStatus::Modified),
                ("new.txt", FileStatus::Added),
                ("q.sql", FileStatus::Modified),
                ("ren2.txt", FileStatus::Renamed),
                ("sp ace.txt", FileStatus::Modified),
                ("gone.txt", FileStatus::Deleted),
            ]
        );
        assert!(files[0].binary && files[0].lines.is_empty());
        assert_eq!(
            files[1].lines,
            vec![
                ChangedLine { line: 2, text: "B".into() },
                ChangedLine { line: 4, text: "d".into() }
            ]
        );
        assert_eq!(files[2].lines, vec![ChangedLine { line: 1, text: "n".into() }]);
        // A removed `-- sql` line and an added `++ new` line are content.
        assert_eq!(files[3].lines, vec![ChangedLine { line: 1, text: "++ new".into() }]);
        assert_eq!(files[4].old_path.as_deref(), Some("ren.txt"));
        assert!(files[6].lines.is_empty());
        assert!(files.iter().all(|f| f.change_hash.len() == 64));
    }

    #[test]
    fn garbage_is_not_a_panic() {
        assert!(parse_diff(b"").is_empty());
        assert!(parse_diff(b"\xff\xfe not a diff\n@@ -1 +1 @@\n+x\n").is_empty());
        let odd = parse_diff(b"diff --git a/x b/x\n@@ -9999999999 +1 @@\n@@ -1 +1,3 @@\n+a\ndiff --git a/y b/y\n");
        assert_eq!(odd.len(), 2);
        assert_eq!(odd[0].lines.len(), 1);
    }

    #[test]
    fn quoted_paths_decode() {
        assert_eq!(decode_path(br#""a/t\tab \303\251""#), "a/t\tab é");
        let files = parse_diff(b"diff --git \"a/q\\\"x\" \"b/q\\\"x\"\nold mode 100644\nnew mode 100755\n");
        assert_eq!(files[0].path, "q\"x");
    }

    fn repo(name: &str) -> PathBuf {
        let dir = temp_dir(name);
        git(&dir, &["init", "-q", "-b", "main"]);
        dir
    }

    #[test]
    fn session_changes_cover_committed_uncommitted_and_untracked() {
        let dir = repo("git-session");
        write(&dir, "a.txt", "one\ntwo\n");
        write(&dir, "keep.txt", "k\n");
        write(&dir, ".gitignore", "ignored/\n");
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-qm", "base"]);
        let base = head(&dir, far()).unwrap().unwrap();
        assert_eq!(base.len(), 40);

        // Committed in the session.
        write(&dir, "a.txt", "one\nTWO\n");
        git(&dir, &["commit", "-qam", "session commit"]);
        // Uncommitted, untracked, ignored.
        write(&dir, "keep.txt", "k\nmore\n");
        write(&dir, "new/u.txt", "u1\nu2");
        write(&dir, "ignored/x.txt", "x\n");
        std::fs::write(dir.join("blob.bin"), [0u8, 1, 2]).unwrap();

        let cs = session_changes(&dir, &base, None, far()).unwrap();
        assert_eq!(cs.base, base);
        assert_ne!(cs.head, base);
        let paths: Vec<&str> = cs.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, vec!["a.txt", "blob.bin", "keep.txt", "new/u.txt"]);
        assert_eq!(cs.files[0].lines, vec![ChangedLine { line: 2, text: "TWO".into() }]);
        assert!(cs.files[1].binary && cs.files[1].status == FileStatus::Untracked);
        assert_eq!(cs.files[2].lines, vec![ChangedLine { line: 2, text: "more".into() }]);
        assert_eq!(cs.files[3].status, FileStatus::Untracked);
        assert_eq!(cs.files[3].lines.len(), 2);

        // Same content, same hashes; staging or committing a new file keeps
        // its hash.
        let again = session_changes(&dir, &base, None, far()).unwrap();
        assert_eq!(cs, again);
        git(&dir, &["add", "new/u.txt"]);
        let staged = session_changes(&dir, &base, None, far()).unwrap();
        assert_eq!(staged.files[3].status, FileStatus::Added);
        assert_eq!(staged.files[3].change_hash, cs.files[3].change_hash);
        assert_eq!(staged.files[3].lines, cs.files[3].lines);

        // An edit changes the hash.
        write(&dir, "keep.txt", "k\nother\n");
        let edited = session_changes(&dir, &base, None, far()).unwrap();
        assert_ne!(edited.files[2].change_hash, cs.files[2].change_hash);

        // Old files are pre-session.
        let future = (crate::state::now_secs() + 3600) * 1000;
        let pre = session_changes(&dir, &base, Some(future), far()).unwrap();
        assert!(pre.files.iter().all(|f| f.pre_session));
        // Review finding: a file saved in the same second as the session
        // start, but before it, is pre-session work.
        assert!(pre_session_ms(10_500, 10_100, false));
        assert!(!pre_session_ms(10_500, 10_490, false));
        assert!(!pre_session_ms(10_500, 10_600, false));
        // Whole-second timestamps keep one second of slack.
        assert!(!pre_session_ms(10_500, 10_000, true));
        assert!(pre_session_ms(11_500, 10_000, true));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// However many untracked files there are and whatever is in them, their
    /// hashes are those of the canonical form written out in full, their
    /// order is that of the paths, and lines are kept only where asked for.
    #[test]
    fn untracked_files_are_hashed_alike_with_and_without_their_lines() {
        let dir = repo("git-untracked-many");
        write(&dir, "tracked.txt", "one\n");
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-qm", "base"]);
        let base = head(&dir, far()).unwrap().unwrap();
        write(&dir, "tracked.txt", "one\ntwo\n");
        let long = |n: usize| "x".repeat(n);
        let mut contents: Vec<String> = [
            "", "\n", "\n\n", "a", "a\n", "a\r\nb\r\n", "a\n\nb", "+a\n-b\n@@ -1 +1 @@\n", "tail\n\\ No newline at end of file\n",
        ]
        .map(str::to_owned)
        .into();
        // Lines that end before, at and after the end of a block.
        for n in [HASH_BLOCK - 3, HASH_BLOCK - 2, HASH_BLOCK - 1, HASH_BLOCK, 3 * HASH_BLOCK] {
            contents.push(format!("{}\nnext\n", long(n)));
            contents.push(long(n));
        }
        while contents.len() < 4 * UNTRACKED_PART + 3 {
            contents.push(format!("file {}\n", contents.len()));
        }
        for (i, content) in contents.iter().enumerate() {
            write(&dir, &format!("new/f{i:03}.txt"), content);
        }
        std::fs::write(dir.join("new/nul.bin"), b"a\0b\n").unwrap();
        let expected = |content: &str| {
            let mut text = String::new();
            if !content.is_empty() {
                let lines: Vec<&str> = content.strip_suffix('\n').unwrap_or(content).split('\n').collect();
                text = format!("@@ 0 0 1 {}\n", lines.len());
                lines.iter().for_each(|l| text.push_str(&format!("+{l}\n")));
                if !content.ends_with('\n') {
                    text.push_str("\\ No newline at end of file\n");
                }
            }
            sha_hex(&[text.as_bytes()])
        };

        let all = session_changes(&dir, &base, None, far()).unwrap();
        let paths: Vec<&str> = all.files.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.is_sorted() && paths.len() == contents.len() + 2);
        for (file, content) in all.files.iter().zip(&contents) {
            assert_eq!(file.change_hash, expected(content), "{}", file.path);
            assert_eq!(file.lines.len(), content.lines().count(), "{}", file.path);
        }
        assert!(all.files[contents.len()].binary);

        for asked in ["", "new/f001.txt", "tracked.txt"] {
            let some = session_changes_with(&dir, &base, None, &|path| path == asked, None, far()).unwrap();
            let mut want = all.clone();
            want.files.iter_mut().filter(|f| f.path != asked).for_each(|f| f.lines.clear());
            assert_eq!(some, want, "lines asked for: {asked:?}");
        }

        let rels: Vec<String> = paths.iter().map(|p| (*p).to_owned()).collect();
        let late = untracked_changes(&dir, &rels, None, &|_| true, Instant::now());
        assert!(late.unwrap_err().to_string().contains("deadline exceeded"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn repo_without_commits() {
        let dir = repo("git-empty");
        assert_eq!(head(&dir, far()).unwrap(), None);
        write(&dir, "u.txt", "u\n");
        write(&dir, "s.txt", "s\n");
        git(&dir, &["add", "s.txt"]);
        let cs = session_changes(&dir, "", None, far()).unwrap();
        assert_eq!(cs.head, "");
        let got: Vec<(&str, FileStatus)> = cs.files.iter().map(|f| (f.path.as_str(), f.status)).collect();
        assert_eq!(got, vec![("s.txt", FileStatus::Added), ("u.txt", FileStatus::Untracked)]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn show_blobs_agrees_with_show_file_on_awkward_blobs() {
        let dir = repo("git-batch");
        // Contents that look like an answer of `cat-file --batch`, an empty
        // file, bytes that are not text, and names a line protocol dislikes.
        let fake = "0123456789012345678901234567890123456789 blob 3\nabc\nHEAD:x missing\n";
        write(&dir, "looks-like-a-header.md", fake);
        write(&dir, "empty.md", "");
        write(&dir, "no-final-newline.md", "last line");
        write(&dir, "with space.md", "space\n");
        write(&dir, "ends missing", "named like an answer\n");
        write(&dir, "sub/deep/file.md", "deep\n");
        std::fs::write(dir.join("bytes.bin"), [0u8, 10, 255, 10, 10, 0]).unwrap();
        for i in 0..300 {
            write(&dir, &format!("many/f{i}.md"), &format!("file {i}\n"));
        }
        #[cfg(unix)]
        write(&dir, "line\nbreak.md", "newline in the name\n");
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-qm", "c1"]);
        let c1 = head(&dir, far()).unwrap().unwrap();
        let tree = list_tree(&dir, &c1, &[], far()).unwrap();
        assert_eq!(tree.len(), if cfg!(unix) { 308 } else { 307 });

        let all = show_blobs(&dir, &c1, &tree, MAX_CHILD_OUTPUT, far()).unwrap();
        assert_eq!(all.len(), tree.len());
        for file in &tree {
            assert_eq!(all.get(&file.path), show_file(&dir, &c1, &file.path, far()).unwrap().as_ref(), "{:?}", file.path);
        }
        assert_eq!(all["empty.md"], b"");
        assert_eq!(all["bytes.bin"], [0u8, 10, 255, 10, 10, 0]);
        assert!(show_blobs(&dir, &c1, &[], 10, far()).unwrap().is_empty());

        // A limit leaves out what is over it and nothing that comes after.
        let small = show_blobs(&dir, &c1, &tree, 5, far()).unwrap();
        let want: std::collections::BTreeMap<_, _> = all.clone().into_iter().filter(|(_, bytes)| bytes.len() <= 5).collect();
        assert_eq!(small.keys().collect::<Vec<_>>(), ["empty.md", "sub/deep/file.md"]);
        assert_eq!(small, want);

        // An id git does not have: that file is read by its path instead,
        // under the same limit.
        let mut wrong = tree;
        wrong[0].oid = "0".repeat(40);
        assert_eq!(show_blobs(&dir, &c1, &wrong, MAX_CHILD_OUTPUT, far()).unwrap(), all);
        assert_eq!(show_blobs(&dir, &c1, &wrong, 5, far()).unwrap(), want);
        assert!(show_blobs(&dir, "no-such-rev", &wrong, 10, far()).is_err());
        // Not there by its path either: never "a file without rules".
        wrong[0].path = "absent.md".into();
        assert!(show_blobs(&dir, &c1, &wrong, 10, far()).is_err());
    }

    #[test]
    fn cat_file_batch_answers_are_read_up_to_one_of_another_form() {
        let (a, b) = ("a".repeat(40), "b".repeat(40));
        let oids = [a.clone(), b.clone()];
        let read = |out: &str, max| read_cat_file_batch(out.as_bytes(), &oids, max);
        let abc = || Blob::Contents(b"abc".to_vec());
        assert_eq!(read(&format!("{a} blob 3\nabc\n{b} missing\n"), 3), [abc(), Blob::Missing]);
        assert_eq!(read(&format!("{a} blob 4\nabcd\n{b} blob 3\nabc\n"), 3), [Blob::TooLarge, abc()]);
        // Cut short, a size past the end or too small, another type, another
        // object, another kind of line.
        assert_eq!(read(&format!("{a} blob 3\nabc\n"), 3), [abc()]);
        for out in [
            format!("{a} blob 30\nabc\n"),
            format!("{a} blob 30000\nabc\n"),
            format!("{a} blob 3\nabcd\n"),
            format!("{a} blob 3\nabc"),
            format!("{a} blob {}\nabc\n", u64::MAX),
            format!("{a} blob -1\nabc\n"),
            format!("{a} tree 3\nabc\n"),
            format!("{b} blob 3\nabc\n"),
            format!("{a} ambiguous\n"),
            format!("{a} missing"),
            String::new(),
        ] {
            assert_eq!(read(&out, 100), [], "{out:?}");
        }
    }

    #[test]
    fn ranges_ancestry_and_show() {
        let dir = repo("git-range");
        write(&dir, "a.txt", "1\n");
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-qm", "c1"]);
        let c1 = head(&dir, far()).unwrap().unwrap();
        git(&dir, &["checkout", "-qb", "feature"]);
        write(&dir, "a.txt", "1\n2\n");
        write(&dir, "b.txt", "b\n");
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-qm", "c2"]);
        let c2 = head(&dir, far()).unwrap().unwrap();
        write(&dir, "dirty.txt", "not in the range\n");

        assert!(is_ancestor(&dir, &c1, &c2, far()).unwrap());
        assert!(!is_ancestor(&dir, &c2, &c1, far()).unwrap());
        assert_eq!(merge_base(&dir, "main", "feature", far()).unwrap(), c1);
        assert!(merge_base(&dir, "main", "no-such-branch", far()).is_err());

        let cs = range_changes(&dir, &c1, &c2, &rules(&[("any", "", "x")]), far()).unwrap();
        let got: Vec<(&str, FileStatus)> = cs.files.iter().map(|f| (f.path.as_str(), f.status)).collect();
        assert_eq!(got, vec![("a.txt", FileStatus::Modified), ("b.txt", FileStatus::Added)]);
        assert_eq!(cs.files[0].lines, vec![ChangedLine { line: 2, text: "2".into() }]);

        assert_eq!(show_file(&dir, &c1, "a.txt", far()).unwrap().as_deref(), Some(&b"1\n"[..]));
        assert_eq!(show_file(&dir, &c1, "b.txt", far()).unwrap(), None);
        assert!(show_file(&dir, "no-such-rev", "a.txt", far()).is_err());
        assert!(show_file(&dir, "--output=x", "a.txt", far()).is_err());

        // From the listing, a file that is not there and one that cannot be
        // read are two answers.
        let mut tree = list_tree(&dir, &c2, &[], far()).unwrap();
        assert_eq!(show_listed(&dir, &tree, "b.txt", far()).unwrap().as_deref(), Some(&b"b\n"[..]));
        assert_eq!(show_listed(&dir, &tree, "b", far()).unwrap(), None);
        tree[1].oid = "1".repeat(40);
        let error = show_listed(&dir, &tree, "b.txt", far()).unwrap_err().to_string();
        assert!(error.starts_with("b.txt is in the commit and git could not read it"), "{error}");

        // Packed refs and a detached HEAD are still read without a child.
        git(&dir, &["pack-refs", "--all"]);
        assert_eq!(head_from_files(&dir), Some(c2.clone()));
        git(&dir, &["checkout", "-q", "--detach", &c1]);
        assert_eq!(head_from_files(&dir), Some(c1));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Line rules `(id, scope, pattern)` and one diff rule on `migrations/`.
    fn rules(lines: &[(&str, &str, &str)]) -> CompiledArtifactSet {
        let mut yaml = String::from(
            "ratchet: 1\nchecks:\n  - id: append-only\n    kind: artifact\n    level: shadow\n    scope: { paths: ['migrations/**'] }\n    \
             check: { diff: { modified_or_deleted: true, existed_at: base } }\n    message: '{{file}}'\n    from: { source: AGENTS.md, quote: q }\n",
        );
        for (id, scope, pattern) in lines {
            yaml += &format!(
                "  - id: {id}\n    kind: artifact\n    level: shadow\n    scope: {{ {scope} }}\n    check: {{ line: {{ pattern: '{pattern}' }} }}\n    \
                 message: '{{{{file}}}}:{{{{line}}}}'\n    from: {{ source: AGENTS.md, quote: q }}\n"
            );
        }
        let parsed = ratchet_syntax::checks::parse_checks(yaml.as_bytes()).unwrap();
        assert_eq!(parsed.plan.rules.len(), lines.len() + 1);
        CompiledArtifactSet::new(&parsed.plan)
    }

    /// Asserts that `changes_for` tells `rules` what one patch of everything
    /// tells them. Returns the findings and whether the short way was taken.
    fn assert_same_as_whole_patch(root: &Path, sides: &[&str], rules: &CompiledArtifactSet) -> (usize, bool) {
        let mut whole = diff_files(root, sides, &[], far()).unwrap();
        whole.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        let got = changes_for(root, sides, rules, far()).unwrap();
        let names = |files: &[FileChange]| files.iter().map(|f| (f.path.clone(), f.status, f.old_path.clone())).collect::<Vec<_>>();
        assert_eq!(names(&got), names(&whole), "{sides:?}");
        let read = |f: &FileChange| f.status != FileStatus::Deleted && rules.reads_lines_of(&f.path);
        for (got, whole) in got.iter().zip(&whole).filter(|(got, _)| read(got)) {
            assert_eq!(got, whole, "{sides:?}");
        }
        let findings = rules.evaluate_files(&whole);
        assert_eq!(rules.evaluate_files(&got), findings, "{sides:?}");
        (findings.len(), changes_read_by(root, sides, rules, far()).is_some())
    }

    #[test]
    fn only_the_files_a_line_rule_reads_are_printed() {
        let dir = repo("git-in-scope");
        let rules = rules(&[("no-todo", "paths: ['src/**'], exclude: ['**/*.gen.ts']", "TODO")]);
        assert!(!rules.reads_every_file());
        // Read by its name, not as a pattern. Windows allows no `*` or `?` in one.
        let odd = if cfg!(windows) { "src/odd [a].ts" } else { "src/odd [a]*?.ts" };
        write(&dir, "src/a.ts", "a\n");
        write(&dir, "src/mode.ts", "TODO\n");
        write(&dir, "src/old.ts", "TODO\nb\n");
        write(&dir, "migrations/1.sql", "TODO\n");
        write(&dir, "app.lock", "1\n");
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-qm", "c1"]);
        git(&dir, &["tag", "c1"]);
        write(&dir, "src/a.ts", "a\nTODO a\n");
        write(&dir, "src/old.ts", "TODO\nB\n");
        write(&dir, "src/new.gen.ts", "TODO\n");
        write(&dir, odd, "TODO odd\n");
        write(&dir, "migrations/1.sql", "TODO 2\n");
        write(&dir, "app.lock", "TODO\n");
        write(&dir, "empty.txt", "");
        git(&dir, &["add", "."]);
        git(&dir, &["update-index", "--chmod=+x", "src/mode.ts"]);

        let staged = staged_changes(&dir, &rules, far()).unwrap();
        let lines: Vec<(&str, usize)> = staged.files.iter().map(|f| (f.path.as_str(), f.lines.len())).collect();
        assert_eq!(
            lines,
            [
                ("app.lock", 0),
                ("empty.txt", 0),
                ("migrations/1.sql", 0),
                ("src/a.ts", 1),
                ("src/mode.ts", 0),
                ("src/new.gen.ts", 0),
                (odd, 1),
                ("src/old.ts", 1),
            ]
        );
        assert_eq!(assert_same_as_whole_patch(&dir, &["--cached"], &rules), (3, true));
        git(&dir, &["commit", "-qm", "c2"]);
        assert_eq!(range_changes(&dir, "c1", "HEAD", &rules, far()).unwrap().files, staged.files);
        assert_eq!(assert_same_as_whole_patch(&dir, &["c1", "HEAD"], &rules), (3, true));
        // The other way round, five files are changed and three deleted.
        assert!(assert_same_as_whole_patch(&dir, &["HEAD", "c1"], &rules).1);
        assert!(range_changes(&dir, "c1", "no-such-rev", &rules, far()).is_err());

        // A file moved out of scope or into it: only the whole patch says so.
        git(&dir, &["mv", "migrations/1.sql", "src/moved.sql"]);
        assert_eq!(assert_same_as_whole_patch(&dir, &["--cached"], &rules), (1, false));
        git(&dir, &["reset", "-q", "--hard"]);
        // More files than are named one by one.
        for i in 0..MAX_NAMED_FILES {
            write(&dir, &format!("src/many/{i}.ts"), "TODO\n");
        }
        write(&dir, "app.lock", "2\n");
        git(&dir, &["add", "."]);
        assert_eq!(assert_same_as_whole_patch(&dir, &["--cached"], &rules), (MAX_NAMED_FILES, true));
        write(&dir, "src/one-more.ts", "TODO\n");
        git(&dir, &["add", "."]);
        assert_eq!(assert_same_as_whole_patch(&dir, &["--cached"], &rules), (MAX_NAMED_FILES + 1, false));
        git(&dir, &["reset", "-q", "--hard"]);
        // A submodule.
        git(&dir, &["update-index", "--add", "--cacheinfo", "160000,1111111111111111111111111111111111111111,src/sub"]);
        assert!(!assert_same_as_whole_patch(&dir, &["--cached"], &rules).1);
        git(&dir, &["reset", "-q", "--hard"]);
        // A file that became a link.
        write(&dir, "target", "TODO");
        git(&dir, &["add", "target"]);
        git(&dir, &["commit", "-qm", "c3"]);
        let oid = list_tree(&dir, "HEAD", &["target"], far()).unwrap().remove(0).oid;
        git(&dir, &["update-index", "--cacheinfo", &format!("120000,{oid},src/a.ts")]);
        assert!(!assert_same_as_whole_patch(&dir, &["--cached"], &rules).1);
    }

    #[test]
    fn a_repo_without_commits_has_staged_changes() {
        let dir = repo("git-staged-first");
        write(&dir, "src/a.ts", "TODO\n");
        write(&dir, "b.lock", "TODO\n");
        git(&dir, &["add", "."]);
        let rules = rules(&[("no-todo", "paths: ['src/**']", "TODO")]);
        let staged = staged_changes(&dir, &rules, far()).unwrap();
        assert_eq!(rules.evaluate_changes(&staged).len(), 1);
        assert_eq!(assert_same_as_whole_patch(&dir, &["--cached", EMPTY_TREE], &rules), (1, true));
    }

    /// Pairs of commits of a history made of every kind of change, under git
    /// settings that change what a patch looks like.
    #[test]
    fn the_short_way_finds_what_the_whole_patch_finds() {
        let dir = repo("git-both-ways");
        let rules = rules(&[
            ("no-todo", "paths: ['src/**'], exclude: ['**/*.gen.ts']", "TODO"),
            ("ends-so", "paths: ['**/*.md']", "SECRET_[0-9]+$"),
        ]);
        let mut state = 7u32;
        let mut pick = move |n: usize| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 16) as usize % n
        };
        write(&dir, ".gitattributes", "*.nodiff.ts -diff\n*.forced.md diff\n");
        let mut commits = Vec::new();
        for c in 0..40 {
            for _ in 0..1 + pick(6) {
                let place = ["src", "src/a b", "lib", "migrations", "src/\u{e9}"][pick(5)];
                let end = ["ts", "gen.ts", "nodiff.ts", "forced.md", "md"][pick(5)];
                let rel = format!("{place}/f{}.{end}", pick(4));
                let path = dir.join(&rel);
                match pick(8) {
                    // Now and then, so that some ranges have no deleted file.
                    0 if c % 4 == 0 => {
                        let _ = std::fs::remove_file(path);
                    }
                    1 if c % 4 == 0 && path.exists() => {
                        std::fs::rename(&path, dir.join(format!("{place}/moved{}.{end}", pick(4)))).unwrap();
                    }
                    _ => {
                        let mut body = std::fs::read(&path).unwrap_or_default();
                        for _ in 0..1 + pick(4) {
                            let line: &[u8] = [
                                &b"TODO this\n"[..],
                                b"// TODO that\n",
                                b"key SECRET_1\n",
                                b"key SECRET_2\r\n",
                                b"caf\xe9 TODO\n",
                                b"++ TODO\n",
                                b"-- a/src/x.ts\n",
                                b"plain\n",
                                b"\n",
                                b"\0",
                            ][pick(10)];
                            if pick(3) == 0 {
                                body.splice(0..0, line.iter().copied());
                            } else {
                                body.extend_from_slice(line);
                            }
                        }
                        if pick(5) == 0 {
                            body.pop();
                        }
                        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                        std::fs::write(path, body).unwrap();
                    }
                }
            }
            git(&dir, &["add", "-A"]);
            git(&dir, &["commit", "-q", "--allow-empty", "-m", "c"]);
            commits.push(head(&dir, far()).unwrap().unwrap());
        }
        let (mut found, mut short) = (0, 0);
        for round in 0..90 {
            if round % 15 == 0 {
                let (key, value) = [
                    ("core.quotepath", "true"),
                    ("diff.renames", "copies"),
                    ("diff.noprefix", "true"),
                    ("diff.interHunkContext", "3"),
                    ("diff.mnemonicPrefix", "true"),
                    ("diff.algorithm", "histogram"),
                ][round / 15];
                git(&dir, &["config", key, value]);
            }
            let at = pick(commits.len() - 1);
            let to = if round % 3 == 0 { pick(commits.len()) } else { at + 1 };
            let (n, took_it) = assert_same_as_whole_patch(&dir, &[&commits[at], &commits[to]], &rules);
            found += usize::from(took_it && n > 0);
            short += usize::from(took_it);
        }
        // The comparison says something only where the two ways differ.
        assert!(short >= 30 && found >= 20, "{short} short, {found} with findings");
    }

    #[test]
    fn a_raw_diff_is_read_whole_or_not_at_all() {
        let (none, a, b) = ("0".repeat(40), "a".repeat(40), "b".repeat(40));
        let read = |raw: &str| {
            let files = parse_raw_diff(raw.as_bytes())?;
            Some(files.into_iter().map(|(f, new)| (f.path, f.status, new)).collect::<Vec<_>>())
        };
        let added = format!(":000000 100644 {none} {a} A\0src/a\nb.ts\0");
        let mode = format!(":100644 100755 {a} {a} M\0m\0");
        let gone = format!(":100644 000000 {a} {none} D\0d\0");
        assert_eq!(
            read(&format!("{added}{mode}{gone}")).unwrap(),
            [
                ("src/a\nb.ts".to_owned(), FileStatus::Added, true),
                ("m".to_owned(), FileStatus::Modified, false),
                ("d".to_owned(), FileStatus::Deleted, false),
            ]
        );
        assert_eq!(read(""), Some(vec![]));
        for odd in [
            format!(":100644 120000 {a} {b} T\0x\0"),
            format!(":100644 100644 {a} {b} R100\0x\0y\0"),
            format!(":000000 100644 {none} {none} U\0x\0"),
            format!(":160000 160000 {a} {b} M\0sub\0"),
            format!(":000000 160000 {none} {b} A\0sub\0"),
            format!(":100644 100644 {} {} M\0x\0", &a[..7], &b[..7]),
            format!("::100644 100644 100644 {a} {b} {b} MM\0x\0"),
            format!("{mode}{}", gone.trim_end_matches('\0')),
            format!("{mode}:100644"),
            format!(":100644 100644 {a} {b} M\0\0"),
        ] {
            assert_eq!(read(&odd), None, "{odd:?}");
        }
        assert!(parse_raw_diff(&[format!(":100644 100644 {a} {b} M\0").as_bytes(), b"\xe9\0"].concat()).is_none());
    }

    #[test]
    fn a_long_history_is_read_in_parts_and_a_commit_whole_or_not_at_all() {
        let dir = temp_dir("git-scan-parts");
        git(&dir, &["init", "-q", "-b", "main"]);
        write(&dir, "README.md", "root\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-qm", "root"]);
        // Twelve commits of about 3 KiB of patch each, with the line a rule
        // would look for after the bulk of it.
        let bulk = "x".repeat(99) + "\n";
        for i in 1..=12 {
            write(&dir, &format!("data/a{i}.txt"), &bulk.repeat(30));
            write(&dir, &format!("src/todo{i}.txt"), &format!("TODO {i}\n"));
            git(&dir, &["add", "-A"]);
            git(&dir, &["commit", "-qm", &format!("commit {i}")]);
        }
        let subjects = |commits: &[CommitDiff]| commits.iter().map(|c| c.subject.clone()).collect::<Vec<_>>();
        let has_todo = |c: &CommitDiff| c.files.iter().any(|f| f.path.starts_with("src/todo"));
        let whole: Vec<String> = (1..=12).rev().map(|i| format!("commit {i}")).collect();

        // A part holds about two commits: the history is read to its end.
        let mut seen = Vec::new();
        let scan = scan_recent_commits_in_parts(&dir, 20, 8 * 1024, far(), &mut |c| seen.push(c)).unwrap();
        assert_eq!(scan, CommitScan { read: 12, too_large: 0, out_of_time: false });
        assert_eq!(subjects(&seen), whole);
        assert!(seen.iter().all(has_todo), "a commit was handed on without the end of its patch");

        // `limit` is a number of commits, however many parts that takes.
        let mut seen = Vec::new();
        let scan = scan_recent_commits_in_parts(&dir, 5, 8 * 1024, far(), &mut |c| seen.push(c)).unwrap();
        assert_eq!(scan.read, 5);
        assert_eq!(subjects(&seen), whole[..5]);

        // One part for everything gives the same commits.
        let mut all = Vec::new();
        let scan = scan_recent_commits(&dir, 20, far(), &mut |c| all.push(c)).unwrap();
        assert_eq!((scan.read, subjects(&all)), (12, whole.clone()));
        assert_eq!(subjects(&recent_commits_diff(&dir, 20, far()).unwrap()), whole);

        // A commit larger than a part is left out and counted, and the
        // ones after it are still read.
        write(&dir, "data/big.txt", &bulk.repeat(400));
        write(&dir, "src/todo13.txt", "TODO 13\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-qm", "commit 13"]);
        write(&dir, "src/todo14.txt", "TODO 14\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-qm", "commit 14"]);
        let mut seen = Vec::new();
        let scan = scan_recent_commits_in_parts(&dir, 20, 8 * 1024, far(), &mut |c| seen.push(c)).unwrap();
        assert_eq!(scan, CommitScan { read: 13, too_large: 1, out_of_time: false });
        let mut want = vec!["commit 14".to_owned()];
        want.extend(whole.iter().cloned());
        assert_eq!(subjects(&seen), want);
        assert!(seen.iter().all(has_todo));

        // The one-part reader returns what it read in full, never the
        // commit its output was cut in.
        let (first, cut) = commit_log_batch(&dir, 20, 2, 8 * 1024, far()).unwrap();
        assert_eq!(cut, Cut::Bytes);
        assert!(!first.is_empty() && first.iter().all(has_todo), "{:?}", subjects(&first));

        // A history with a merge in it: merges are not shown, and the
        // parts still follow one another without a gap or a repeat.
        git(&dir, &["checkout", "-q", "-b", "side", "HEAD~6"]);
        for i in 1..=3 {
            write(&dir, &format!("data/s{i}.txt"), &bulk.repeat(30));
            write(&dir, &format!("src/todo-s{i}.txt"), &format!("TODO s{i}\n"));
            git(&dir, &["add", "-A"]);
            git(&dir, &["commit", "-qm", &format!("side {i}")]);
        }
        git(&dir, &["checkout", "-q", "main"]);
        git(&dir, &["merge", "-q", "--no-ff", "-m", "merge side", "side"]);
        write(&dir, "src/todo15.txt", "TODO 15\n");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-qm", "commit 15"]);
        let mut one_part = Vec::new();
        scan_recent_commits(&dir, 50, far(), &mut |c| one_part.push(c)).unwrap();
        let mut in_parts = Vec::new();
        let scan = scan_recent_commits_in_parts(&dir, 50, 8 * 1024, far(), &mut |c| in_parts.push(c)).unwrap();
        // `commit 13` is too large for a part of this size, as above.
        let expected: Vec<String> = subjects(&one_part).into_iter().filter(|s| s != "commit 13").collect();
        assert_eq!(subjects(&in_parts), expected);
        assert_eq!(scan, CommitScan { read: 17, too_large: 1, out_of_time: false });
        assert!(!expected.iter().any(|s| s == "merge side") && expected.iter().filter(|s| s.starts_with("side ")).count() == 3);
        let mut unique = expected.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), expected.len());

        // No time left: nothing is read, and the scan says why.
        let scan = scan_recent_commits(&dir, 20, Instant::now(), &mut |_| {}).unwrap();
        assert_eq!(scan, CommitScan { read: 0, too_large: 0, out_of_time: true });
    }

    /// `log.showSignature` in the user's configuration makes `git log` check
    /// the signature of every commit, and nobody reads the answer here.
    #[cfg(unix)]
    #[test]
    fn signatures_are_not_checked() {
        let dir = repo("git-scan-signed");
        // Signs anything, and notes each check of a signature.
        let gpg = script(
            &dir,
            "gpg.sh",
            "case \"$*\" in *--verify*) : > \"$0.checked\"; exit 1;; esac\n\
             cat > /dev/null\n\
             printf '\\n[GNUPG:] SIG_CREATED \\n' >&2\n\
             echo '-----BEGIN PGP SIGNATURE-----'; echo; echo x; echo '-----END PGP SIGNATURE-----'\n",
        );
        let checked = dir.join("gpg.sh.checked");
        git(&dir, &["config", "gpg.program", &gpg.to_string_lossy()]);
        for n in 1..=3 {
            write(&dir, "a.txt", &format!("{n}\n"));
            git(&dir, &["add", "a.txt"]);
            git(&dir, &["commit", "-qm", &format!("commit {n}"), "-S"]);
        }
        git(&dir, &["config", "log.showSignature", "true"]);
        // git by itself does check here.
        git(&dir, &["log", "-1"]);
        assert!(std::fs::remove_file(&checked).is_ok());
        let mut seen = Vec::new();
        let scan = scan_recent_commits(&dir, 10, far(), &mut |c| seen.push(c.subject)).unwrap();
        assert_eq!((scan.read, seen), (2, vec!["commit 3".to_owned(), "commit 2".to_owned()]));
        assert!(!checked.exists(), "git log checked a signature");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A partial clone with the blobs of the last two commits, whose remote
    /// does not answer for more: what was read by the deadline counts, but
    /// for the commit nothing has followed yet, which may be cut, and the
    /// scan says that it stopped. git's own `git fetch` outlives it here and keeps
    /// its output open, whose end must not be waited for.
    #[cfg(unix)]
    #[test]
    fn a_scan_that_runs_out_of_time_keeps_what_it_read_and_says_so() {
        let origin = repo("git-scan-origin");
        for n in 1..=4 {
            write(&origin, "a.txt", &format!("TODO {n}\n"));
            git(&origin, &["add", "a.txt"]);
            git(&origin, &["commit", "-qm", &format!("commit {n}")]);
        }
        git(&origin, &["config", "uploadpack.allowFilter", "true"]);
        git(&origin, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        let dir = temp_dir("git-scan-partial");
        let url = format!("file://{}", origin.display());
        git(&dir, &["clone", "-q", "--no-checkout", "--filter=blob:none", &url, "."]);
        git(&dir, &["show", "--format=", "HEAD", "HEAD~1"]);
        let slow = script(
            &origin,
            "slow.sh",
            "n=0; while [ ! -e \"$0.done\" ] && [ $n -lt 600 ]; do sleep 0.1; n=$((n + 1)); done\n",
        );
        git(&dir, &["config", "remote.origin.uploadpack", &slow.to_string_lossy()]);
        let started = Instant::now();
        let mut seen = Vec::new();
        let scan = scan_recent_commits(&dir, 10, started + Duration::from_secs(3), &mut |c| seen.push(c)).unwrap();
        assert!(started.elapsed() < Duration::from_secs(20), "waited for the fetch: {:?}", started.elapsed());
        assert_eq!(scan, CommitScan { read: 1, too_large: 0, out_of_time: true });
        assert_eq!(seen[0].subject, "commit 4");
        assert_eq!(seen[0].files[0].lines[0].text, "TODO 4");
        write(&origin, "slow.sh.done", "");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Numbers that look random and are the same in every run.
    struct Numbers(u64);

    impl Numbers {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }

        fn one_of<'a>(&mut self, items: &[&'a str]) -> &'a str {
            items[self.below(items.len())]
        }
    }

    /// Writes a history of `commits` commits into the repository `dir`, with
    /// `git fast-import`: files added, edited, removed, moved, copied and
    /// swapped for links, submodules, binaries, awkward names, a merge.
    fn random_history(dir: &Path, seed: u64, commits: usize) {
        const DIRS: &[&str] = &["", "src/", "src/ok/", "db/migrations/", "a b/", "\u{e9}/", "test/"];
        const NAMES: &[&str] = &[
            "a.test.ts", "b.test.ts", "c.ts", "x.lock", "0001.sql", "sp ace.test.ts",
            // git for Windows refuses these.
            "q\"uote.test.ts", "tab\tt.test.ts", "new\nline.test.ts", "back\\slash.test.ts", ":(glob)*.test.ts",
        ];
        let names = if cfg!(windows) { &NAMES[..6] } else { NAMES };
        const LINES: &[&str] = &["it.skip(\"a\")", "const a = 1;", "// it.skip", "foo()", "}", "", "--- a/x", "+++ b/x"];
        let mut n = Numbers(seed * 7919 + 1);
        let body = |n: &mut Numbers, max: usize| -> Vec<u8> {
            let mut text = if n.below(12) == 0 { "\0".to_owned() } else { String::new() };
            for _ in 0..n.below(max) {
                text += &format!("{} {}\n", n.one_of(LINES), n.below(9));
            }
            if n.below(6) == 0 {
                text += "no end of line";
            }
            text.into_bytes()
        };
        let quoted = |path: &str| format!("\"{}\"", path.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n"));
        let mut files: std::collections::BTreeMap<String, (&str, Vec<u8>)> = std::collections::BTreeMap::new();
        let mut stream: Vec<u8> = Vec::new();
        for c in 1..=commits {
            for _ in 0..n.below(7) {
                let path = format!("{}{}", n.one_of(DIRS), n.one_of(names));
                let there: Vec<String> = files.keys().cloned().collect();
                let from = there.get(n.below(there.len().max(1))).cloned().unwrap_or_default();
                match n.below(12) {
                    // Moved, with an edit or without, or copied.
                    k @ 0..=3 if !there.is_empty() => {
                        let mut file = files[&from].clone();
                        if file.0.starts_with("100") && k != 0 {
                            file.1.extend(body(&mut n, 4));
                        }
                        if k != 3 {
                            files.remove(&from);
                        }
                        files.insert(path, file);
                    }
                    4 | 5 if !there.is_empty() => drop(files.remove(&from)),
                    6 if !there.is_empty() => files.get_mut(&from).unwrap().0 = "120000",
                    7 => drop(files.insert(path, ("160000", format!("{:040x}", n.below(1000) + 1).into_bytes()))),
                    8 => drop(files.insert(path, ("100755", body(&mut n, 9)))),
                    _ => drop(files.insert(path, ("100644", body(&mut n, 40)))),
                }
            }
            stream.extend(format!("commit refs/heads/main\nmark :{c}\ncommitter t <t@example.com> {c} +0000\ndata 9\nc {c:<6}\n").bytes());
            if c > 1 {
                stream.extend(format!("from :{}\n", c - 1).bytes());
            }
            if c % 20 == 0 {
                stream.extend(format!("merge :{}\n", c - 7).bytes());
            }
            stream.extend(b"deleteall\n");
            for (path, (mode, data)) in &files {
                if *mode == "160000" {
                    stream.extend(format!("M 160000 {} {}\n", String::from_utf8_lossy(data), quoted(path)).bytes());
                } else {
                    stream.extend(format!("M {mode} inline {}\ndata {}\n", quoted(path), data.len()).bytes());
                    stream.extend(data);
                    stream.push(b'\n');
                }
            }
        }
        let mut child = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["fast-import", "--quiet"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&stream).unwrap();
        assert!(child.wait().unwrap().success());
    }

    /// Whichever way it is read, the history says the same of every path, and
    /// of the lines of the files that are read.
    #[test]
    fn changed_files_with_a_few_patches_say_what_whole_patches_say() {
        type Reads = fn(&str) -> bool;
        const SCOPES: &[(&str, Option<Reads>)] = &[
            ("paths only", None),
            ("tests", Some(|p| p.ends_with(".test.ts"))),
            ("two directories", Some(|p| p.starts_with("db/") || p.starts_with("src/"))),
            ("one file", Some(|p| p == "src/a.test.ts")),
            ("links and submodules too", Some(|p| p.ends_with(".sql") || p.ends_with(".lock"))),
        ];
        const CONFIGS: &[&[(&str, &str)]] = &[
            &[],
            &[("log.follow", "true"), ("diff.noprefix", "true"), ("color.ui", "always")],
            &[("diff.renames", "copies"), ("diff.renameLimit", "1"), ("diff.mnemonicPrefix", "true")],
            &[("diff.renames", "false"), ("diff.algorithm", "histogram"), ("diff.submodule", "log"), ("log.showRoot", "true")],
            &[("diff.submodule", "diff"), ("diff.interHunkContext", "3"), ("log.decorate", "full"), ("diff.ignoreSubmodules", "all")],
            // Read in `src`, below: the names are then not those of the
            // paths from the top, and no patch is found by them.
            &[("diff.relative", "true")],
        ];
        let (mut read, mut lines) = (0usize, 0usize);
        for (seed, config) in (1u64..).zip(CONFIGS) {
            let dir = repo("git-scan-reading");
            random_history(&dir, seed, 90);
            for (key, value) in *config {
                git(&dir, &["config", key, value]);
            }
            let root = if config.contains(&("diff.relative", "true")) { dir.join("src") } else { dir.clone() };
            std::fs::create_dir_all(&root).unwrap();
            for (name, reads) in SCOPES {
                let reads_lines = reads.as_ref().map(|f| f as &dyn Fn(&str) -> bool);
                let seen = |limit: usize, part_bytes: Option<u64>| {
                    let mut seen: Vec<CommitDiff> = Vec::new();
                    let mut each = |c| seen.push(c);
                    let scan = match part_bytes {
                        None => scan_recent_commits(&root, limit, far(), &mut each),
                        Some(n) => scan_reading_in_parts(&root, limit, n, far(), reads_lines, &mut each),
                    };
                    for f in seen.iter_mut().flat_map(|c| &mut c.files) {
                        // Neither is looked at in a file whose lines are not read.
                        if f.status == FileStatus::Deleted || !reads.is_some_and(|reads| reads(&f.path)) {
                            f.lines.clear();
                            f.binary = false;
                        }
                    }
                    (scan.unwrap(), seen)
                };
                for limit in [200, 40, 7] {
                    let whole = seen(limit, None);
                    assert_eq!(seen(limit, Some(MAX_BACKTEST_LOG_BYTES)), whole, "{seed}, {name}, {limit}");
                    read += whole.0.read;
                    lines += whole.1.iter().flat_map(|c| &c.files).map(|f| f.lines.len()).sum::<usize>();
                }
                // In parts of a few commits: those left out are counted.
                let (whole, part) = (seen(200, None), seen(200, Some(2048)));
                assert_eq!(part.0.read + part.0.too_large, whole.0.read, "{seed}, {name}, in parts");
                assert!(reads.is_some() || part.0.too_large == 0, "{seed}: no patch is read, so none is too large");
                assert!(part.0.read > 30 && part.1.iter().all(|c| whole.1.contains(c)), "{seed}, {name}, in parts");
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
        assert!(read > 3000 && lines > 5000, "the histories are thin: {read} commits, {lines} lines");
    }

    /// Names that are not UTF-8 can be the same text once they are read. Each
    /// of the files still has its own lines, and none is left without.
    #[cfg(unix)]
    #[test]
    fn two_names_that_read_the_same_keep_their_own_lines() {
        let dir = repo("git-scan-same-names");
        let mut stream: Vec<u8> = Vec::new();
        for c in 1..=3 {
            stream.extend(format!("commit refs/heads/main\ncommitter t <t@example.com> {c} +0000\ndata 0\n").bytes());
            for n in 1..=6 {
                stream.extend(format!("M 100644 inline docs/{n}.md\ndata 6\ndoc {c}\n\n").bytes());
            }
            for name in b"\xe8\xe9".iter().filter(|_| c > 1) {
                stream.extend(b"M 100644 inline src/");
                stream.push(*name);
                stream.extend(format!(".ts\ndata 9\nTODO {c} {name:x}\n").bytes());
            }
        }
        let mut child = Command::new("git").arg("-C").arg(&dir).args(["fast-import", "--quiet"]).stdin(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&stream).unwrap();
        assert!(child.wait().unwrap().success());

        let mut lines = Vec::new();
        let reads: &dyn Fn(&str) -> bool = &|p| p.starts_with("src/");
        let mut each = |c: CommitDiff| lines.extend(c.files.into_iter().flat_map(|f| f.lines).map(|l| l.text));
        scan_recent_commits_reading(&dir, 10, far(), Some(reads), &mut each).unwrap();
        assert_eq!(lines, ["TODO 3 e8", "TODO 3 e9", "TODO 2 e8", "TODO 2 e9"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `git log -p` leaves a submodule out of the files of a patch with
    /// `diff.submodule=log` in the user's configuration.
    #[test]
    fn a_submodule_that_moved_is_a_changed_file_whatever_the_configuration() {
        let dir = repo("git-scan-submodule");
        let mut tips = Vec::new();
        for n in 1..=2 {
            git(&dir, &["update-index", "--add", "--cacheinfo", &format!("160000,{n:040x},vendor/lib")]);
            git(&dir, &["commit", "-qm", &format!("commit {n}")]);
            tips.push(head(&dir, far()).unwrap().unwrap());
        }
        const CONFIGS: [(&str, &str); 4] =
            [("submodule", "short"), ("submodule", "log"), ("submodule", "diff"), ("ignoreSubmodules", "all")];
        for (key, how) in CONFIGS {
            git(&dir, &["config", &format!("diff.{key}"), how]);
            let mut seen = Vec::new();
            scan_recent_commits(&dir, 10, far(), &mut |c| seen.extend(c.files)).unwrap();
            scan_recent_commits_reading(&dir, 10, far(), None, &mut |c| seen.extend(c.files)).unwrap();
            let seen: Vec<_> = seen.iter().map(|f| (f.path.as_str(), f.status)).collect();
            assert_eq!(seen, [("vendor/lib", FileStatus::Modified); 2], "{key}={how}");
            // The same of the checks that look at the work in hand.
            for files in [
                session_changes(&dir, &tips[0], None, far()).unwrap().files,
                range_changes(&dir, &tips[0], &tips[1], &rules(&[]), far()).unwrap().files,
                diff_files(&dir, &["--cached", &tips[0]], &[], far()).unwrap(),
            ] {
                assert!(files.iter().any(|f| f.path == "vendor/lib"), "{key}={how}: {files:?}");
            }
            git(&dir, &["config", "--unset", &format!("diff.{key}")]);
        }
        // What is set for one submodule alone is the choice of who has it.
        git(&dir, &["config", "-f", ".gitmodules", "submodule.lib.path", "vendor/lib"]);
        git(&dir, &["config", "submodule.lib.ignore", "all"]);
        assert_eq!(range_changes(&dir, &tips[0], &tips[1], &rules(&[]), far()).unwrap().files, []);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// With `diff.interHunkContext` git prints the lines between two hunks
    /// too, and what came after them was not read.
    #[test]
    fn hunks_joined_by_the_configuration_are_read_whole() {
        let dir = repo("git-joined-hunks");
        let numbered = |five: &str, eight: &str| {
            (1..=20)
                .map(|n| match n {
                    5 => format!("{five}\n"),
                    8 => format!("{eight}\n"),
                    n => format!("{n}\n"),
                })
                .collect::<String>()
        };
        write(&dir, "a.txt", &numbered("5", "8"));
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-qm", "base"]);
        let base = head(&dir, far()).unwrap().unwrap();
        write(&dir, "a.txt", &numbered("five", "eight"));
        let plain = session_changes(&dir, &base, None, far()).unwrap();
        git(&dir, &["config", "diff.interHunkContext", "5"]);
        assert_eq!(session_changes(&dir, &base, None, far()).unwrap(), plain, "the hash is the same too");

        git(&dir, &["commit", "-qam", "change"]);
        let mut seen = Vec::new();
        scan_recent_commits(&dir, 1, far(), &mut |c| seen.extend(c.files)).unwrap();
        scan_recent_commits_reading(&dir, 1, far(), Some(&|_: &str| true), &mut |c| seen.extend(c.files)).unwrap();
        seen.push(plain.files[0].clone());
        for file in seen {
            let lines: Vec<(u32, &str)> = file.lines.iter().map(|l| (l.line, l.text.as_str())).collect();
            assert_eq!(lines, [(5, "five"), (8, "eight")]);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The empty tree has another name in a repository of SHA-256 objects.
    #[test]
    fn a_sha256_repository_without_commits_is_diffed() {
        let dir = temp_dir("git-sha256");
        let init = std::process::Command::new("git").arg("-C").arg(&dir).args(["init", "-q", "--object-format=sha256"]).output().unwrap();
        if !init.status.success() {
            return; // a git older than 2.29
        }
        write(&dir, "a.txt", "one\n");
        git(&dir, &["add", "."]);
        let empty = run_with_stdin(&dir, &["hash-object", "-t", "tree", "--stdin"], Vec::new(), far()).unwrap();
        assert_eq!(empty.text(), empty_tree(&dir));
        let session = session_changes(&dir, "", None, far()).unwrap();
        let staged = staged_changes(&dir, &rules(&[]), far()).unwrap();
        for files in [session.files, staged.files] {
            assert_eq!(files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), ["a.txt"]);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// One request for all that is missing, in a clone of either format.
    #[test]
    fn what_a_partial_clone_does_not_have_is_fetched() {
        for format in ["sha1", "sha256"] {
            let origin = temp_dir("git-fetch-origin");
            let made = Command::new("git").arg("-C").arg(&origin).args(["init", "-q", "--object-format", format]).output().unwrap();
            if !made.status.success() {
                continue; // a git older than 2.29
            }
            write(&origin, "docs/AGENTS.md", "one\n");
            write(&origin, "src/a.txt", "two\n");
            git(&origin, &["add", "."]);
            git(&origin, &["commit", "-qm", "base"]);
            git(&origin, &["config", "uploadpack.allowFilter", "true"]);
            git(&origin, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
            let dir = temp_dir("git-fetch-clone");
            // `file://C:/...` on Windows, as in git's own tests.
            let url = format!("file://{}", paths::for_git(&origin).display()).replace('\\', "/");
            git(&dir, &["clone", "-q", "--no-checkout", "--filter=blob:none", &url, "."]);
            let missing = || {
                let out = run(&dir, &["rev-list", "--objects", "--missing=print", "HEAD"], far()).unwrap().text();
                out.lines().filter(|line| line.starts_with('?')).count()
            };
            assert_eq!(missing(), 2, "{format}");
            fetch_missing(&dir, "HEAD", &["docs/AGENTS.md"], far());
            assert_eq!(missing(), 1, "{format}");
            std::fs::remove_dir_all(&dir).unwrap();
            std::fs::remove_dir_all(&origin).unwrap();
        }
    }

    /// The list of the changed files is enough where no rule reads a line:
    /// no blob is opened, so one that is missing is not missed.
    #[cfg(unix)]
    #[test]
    fn a_blob_is_read_only_for_its_lines() {
        let dir = repo("git-scan-no-blobs");
        for n in 1..=3 {
            write(&dir, "gen/big.json", &format!("big {n}\n"));
            write(&dir, "src/a.ts", &format!("a {n}\n"));
            write(&dir, "src/b.ts", "b\n");
            write(&dir, "docs/a.md", &format!("doc {n}\n"));
            git(&dir, &["add", "-A"]);
            git(&dir, &["commit", "-qm", &format!("commit {n}")]);
        }
        let blob = |path: &str| {
            let id = run(&dir, &["rev-parse", &format!("HEAD:{path}")], far()).unwrap().text();
            dir.join(".git/objects").join(&id[..2]).join(&id[2..])
        };
        let files = |reads: Option<&dyn Fn(&str) -> bool>| {
            let mut seen = Vec::new();
            scan_recent_commits_reading(&dir, 10, far(), reads, &mut |c| seen.push(c)).map(|scan| (scan, seen))
        };
        std::fs::remove_file(blob("gen/big.json")).unwrap();
        let (scan, seen) = files(Some(&|p| p == "src/a.ts")).unwrap();
        assert_eq!(scan, CommitScan { read: 2, too_large: 0, out_of_time: false });
        assert_eq!(seen[0].files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), ["docs/a.md", "gen/big.json", "src/a.ts"]);
        assert_eq!(seen[0].files.iter().map(|f| f.lines.len()).collect::<Vec<_>>(), [0, 0, 1]);
        std::fs::remove_file(blob("src/a.ts")).unwrap();
        assert_eq!(files(None).unwrap().0, scan);
        assert!(files(Some(&|p| p == "src/a.ts")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn staged_and_recent_commits_diff() {
        let dir = repo("git-staged-recent");
        // Repo without commits: recent_commits_diff is empty, staged_changes works.
        assert!(recent_commits_diff(&dir, 10, far()).unwrap().is_empty());
        write(&dir, "init.ts", "export const x = 1;\n");
        git(&dir, &["add", "init.ts"]);
        let initial_staged = staged_changes(&dir, &rules(&[("any", "", "x")]), far()).unwrap();
        assert_eq!(initial_staged.files.len(), 1);
        assert_eq!(initial_staged.files[0].path, "init.ts");
        assert_eq!(initial_staged.files[0].status, FileStatus::Added);

        git(&dir, &["commit", "-qm", "initial commit"]);

        // With `--min-parents=1`, a repo with only a root commit yields no diffs
        // (avoiding a full-repo explosion).
        assert!(recent_commits_diff(&dir, 10, far()).unwrap().is_empty());

        write(&dir, "src/api.ts", "// @ts-ignore\nconst a = 1;\n");
        git(&dir, &["add", "src/api.ts"]);
        git(&dir, &["commit", "-qm", "add api"]);

        write(&dir, "src/api.ts", "// @ts-ignore\nconst a = 2;\nconsole.log(a);\n");
        git(&dir, &["add", "src/api.ts"]);
        git(&dir, &["commit", "-qm", "update api"]);

        write(&dir, "src/api.ts", "// @ts-ignore\nconst a = 3;\nconsole.log(a);\n");
        write(&dir, "unstaged.ts", "// not staged\n");
        git(&dir, &["add", "src/api.ts"]);

        let staged = staged_changes(&dir, &rules(&[("any", "", "x")]), far()).unwrap();
        assert_eq!(staged.files.len(), 1);
        assert_eq!(staged.files[0].path, "src/api.ts");
        assert_eq!(staged.files[0].lines.len(), 1);
        assert_eq!(staged.files[0].lines[0].text, "const a = 3;");

        let commits = recent_commits_diff(&dir, 10, far()).unwrap();
        assert_eq!(commits.len(), 2, "root commit excluded; 2 non-root commits returned");
        assert_eq!(commits[0].subject, "update api");
        assert_eq!(commits[0].short_hash().len(), 7);
        assert_eq!(commits[0].files.len(), 1);
        assert_eq!(commits[0].files[0].path, "src/api.ts");
        assert!(commits[0].files[0].change_hash.is_empty(), "backtest skips SHA-256");
        assert_eq!(commits[1].subject, "add api");
        assert_eq!(commits[1].files[0].lines[0].text, "// @ts-ignore");

        let limited = recent_commits_diff(&dir, 1, far()).unwrap();
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].subject, "update api");
        assert!(recent_commits_diff(&dir, 0, far()).unwrap().is_empty());

        // Shallow repo detection.
        assert!(!is_shallow_repo(&dir));
        write(&dir, ".git/shallow", "0123456789abcdef0123456789abcdef01234567\n");
        assert!(is_shallow_repo(&dir));

        // parse_diff_without_hash matches parse_diff except empty change_hash.
        let with_hash = parse_diff(SAMPLE.as_bytes());
        let without_hash = parse_diff_without_hash(SAMPLE.as_bytes());
        assert_eq!(with_hash.len(), without_hash.len());
        for (a, b) in with_hash.iter().zip(without_hash.iter()) {
            assert_eq!((&a.path, a.status, &a.old_path, &a.lines, a.binary), (&b.path, b.status, &b.old_path, &b.lines, b.binary));
            assert!(b.change_hash.is_empty());
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn indexed_untracked_scan_matches_git_ls_files_on_all_edge_cases() {
        let dir = repo("git-untracked-parity");
        write(&dir, ".gitignore", "ignored_dir/\nignored_nodir\n*.log\n!keep.log\nforced_ignored/\n:gone.txt\n:gone/\n");
        write(&dir, "tracked.txt", "t\n");
        write(&dir, "src/a.ts", "export const a = 1;\n");
        write(&dir, "src/deep/b.ts", "export const b = 2;\n");
        write(&dir, "replace_me", "was a file\n");
        write(&dir, "forced_ignored/tracked.txt", "force added\n");
        git(&dir, &["add", ".gitignore", "tracked.txt", "src", "replace_me"]);
        git(&dir, &["add", "-f", "forced_ignored/tracked.txt"]);
        git(&dir, &["commit", "-qm", "base"]);

        // 1. Untracked files inside root and tracked dirs (incl. spaces & unicode).
        write(&dir, "root_new.txt", "r\n");
        write(&dir, "src/new_file.ts", "export const c = 3;\n");
        write(&dir, "src/deep/sp ace café.ts", "export const d = 4;\n");
        // 2. Newly created untracked dirs (nested + ignored file inside).
        write(&dir, "brand_new/sub/leaf.txt", "leaf\n");
        write(&dir, "brand_new/sub/drop.log", "ignored log\n");
        write(&dir, "brand_new/keep.log", "negated ignore\n");
        // 3. Ignored directories (with and without trailing slash in .gitignore).
        write(&dir, "ignored_dir/secret.txt", "no\n");
        write(&dir, "ignored_nodir/secret.txt", "no\n");
        // 4. Ignored file & negated file at root.
        write(&dir, "drop.log", "no\n");
        write(&dir, "keep.log", "yes\n");
        // 5. Untracked sibling inside a force-added ignored directory.
        write(&dir, "forced_ignored/untracked.txt", "ignored\n");
        // 6. Embedded git repo (should NOT be descended into).
        let sub = dir.join("embedded_repo");
        std::fs::create_dir_all(&sub).unwrap();
        git(&sub, &["init", "-q", "-b", "main"]);
        write(&sub, "inside.txt", "inside\n");
        // 7. Tracked file replaced on disk by a directory (typechange file -> dir).
        std::fs::remove_file(dir.join("replace_me")).unwrap();
        write(&dir, "replace_me/child.txt", "now dir\n");
        // 8. Staged removal (`git rm --cached`) leaves file untracked on disk.
        git(&dir, &["rm", "-q", "--cached", "tracked.txt"]);
        // 9. Empty untracked directory.
        std::fs::create_dir_all(dir.join("empty_dir")).unwrap();
        // 10. Names git reads as pathspec magic when it gets them bare.
        #[cfg(unix)]
        for odd in [":odd/y.txt", ":!not/y.txt", ":(top)src/y.txt", ":(top)ignored_dir/y.txt", ":^file.txt", "src/:!x.txt", "g[ab]/y.txt", ":gone.txt", ":gone/y.txt"] {
            write(&dir, odd, "odd\n");
        }

        let expected = untracked_files_git(&dir, far()).unwrap();
        let actual = untracked_files_indexed(&dir, far()).unwrap();
        assert_eq!(actual, expected);
        assert!(actual.contains(&"brand_new/sub/leaf.txt".to_owned()));
        assert!(actual.contains(&"brand_new/keep.log".to_owned()));
        assert!(actual.contains(&"keep.log".to_owned()));
        assert!(actual.contains(&"replace_me/child.txt".to_owned()));
        assert!(actual.contains(&"tracked.txt".to_owned()));
        assert!(!actual.iter().any(|p| p.starts_with("ignored_dir") || p.contains("ignored_nodir")));
        #[cfg(unix)]
        assert_eq!(actual.iter().filter(|p| p.starts_with(':')).count(), 5, "{actual:?}");
        assert!(!actual.iter().any(|p| p.contains("drop.log") || p.contains("forced_ignored")));
        assert!(!actual.iter().any(|p| p.contains("embedded_repo")));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn failures_are_errors_not_panics() {
        let dir = temp_dir("git-none");
        assert!(head(&dir, far()).is_err());
        assert!(session_changes(&dir, "", None, far()).is_err());
        let past = Instant::now() - Duration::from_millis(1);
        assert!(merge_base(&dir, "a", "b", past).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// HEAD's reflog decides whether the session rewrote its own commits:
    /// only `commit`, `commit (amend)`, `reset` and a checkout that stays on
    /// its commit, in an unbroken chain back to the last entry that left the
    /// base, within the read bound.
    #[test]
    fn a_rewrite_is_read_from_the_reflog_within_its_bound() {
        let root = temp_dir("reflog-rewrite");
        let id = |c: char| c.to_string().repeat(40);
        let (z, b, a1, a2, o) = (id('0'), id('b'), id('1'), id('2'), id('e'));
        let entry = |old: &str, new: &str, message: &str| format!("{old} {new} t <t@example.com> 1700000000 +0000\t{message}\n");
        let log = |lines: &[String]| {
            write(&root, ".git/logs/HEAD", &lines.concat());
        };
        let before = entry(&z, &b, "commit (initial): base");

        log(&[before.clone(), entry(&b, &a1, "commit (amend): base"), entry(&a1, &a2, "commit (amend): base")]);
        assert_eq!(reflog_rewrite(&root, &b, &a2).map(|s| s.into_iter().collect::<Vec<_>>()), Some(vec![a1.clone(), a2.clone()]));
        // A reset back and a new commit, and a checkout of the same commit.
        log(&[before.clone(), entry(&b, &z, "reset: moving to HEAD~1"), entry(&z, &z, "checkout: moving from main to wip"), entry(&z, &a1, "commit: again")]);
        assert_eq!(reflog_rewrite(&root, &b, &a1).map(|s| s.len()), Some(1));
        // A switch to another commit, a rebase, a pull, a cherry-pick, an
        // entry without a message, and a chain that does not lead to `head`.
        for step in ["checkout: moving from main to other", "rebase (finish): returning to refs/heads/main", "pull: Fast-forward", "cherry-pick: x", "commit (merge): x"] {
            log(&[before.clone(), entry(&b, &o, step)]);
            assert_eq!(reflog_rewrite(&root, &b, &o), None, "{step}");
        }
        log(&[before.clone(), format!("{b} {o} t <t@example.com> 1700000000 +0000\n")]);
        assert_eq!(reflog_rewrite(&root, &b, &o), None);
        log(&[before.clone(), entry(&b, &a1, "commit: x")]);
        assert_eq!(reflog_rewrite(&root, &b, &a2), None);
        assert_eq!(reflog_rewrite(&root, &o, &a1), None, "the base is not reached");
        // Past the entry bound, and past the byte bound with a cut first line.
        let mut many = vec![before.clone(), entry(&b, &a1, "commit: x")];
        many.extend((0..REFLOG_MAX_ENTRIES).map(|_| entry(&a1, &a1, "reset: moving to HEAD")));
        log(&many);
        assert_eq!(reflog_rewrite(&root, &b, &a1), None);
        many.truncate(REFLOG_MAX_ENTRIES);
        log(&many);
        assert_eq!(reflog_rewrite(&root, &b, &a1).map(|s| s.len()), Some(1));
        let long = "m".repeat(usize::try_from(REFLOG_TAIL_BYTES).unwrap());
        log(&[before.clone(), entry(&b, &a1, &format!("commit: {long}")), entry(&a1, &a2, "commit (amend): x")]);
        assert_eq!(reflog_rewrite(&root, &b, &a2), None, "the entry that left the base is cut off");
        std::fs::remove_file(root.join(".git/logs/HEAD")).unwrap();
        assert_eq!(reflog_rewrite(&root, &b, &a1), None);
        let _ = std::fs::remove_dir_all(root);
    }
}
