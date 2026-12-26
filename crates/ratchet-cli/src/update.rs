//! Self-updater (`ratchet update`): resolves the latest (or specified) GitHub
//! release, verifies SHA-256 in pure Rust (`sha2`), has `gh` verify the
//! archive's build provenance attestation where `gh` is there to ask,
//! sanity-checks the extracted binary with `--version`, and atomically swaps
//! it into place.
//!
//! The checksum and the archive come from the same release, so the checksum
//! says the download is whole and not who built it. The attestation does:
//! it is signed for the release workflow of this repository at the tag, and
//! someone who replaces a release's files cannot make one.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::style::{errln, outln};

const DEFAULT_REPO_URL: &str = "https://github.com/itsthecsguy/ratchet";
const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub(crate) struct UpdateOptions<'a> {
    pub check: bool,
    pub version: Option<&'a str>,
    pub force: bool,
    pub json: bool,
    pub skip_attestation: bool,
}

/// The repository whose release workflow signs the archives, as `gh` names it.
const ATTESTED_REPO: &str = "itsthecsguy/ratchet";
/// The workflow that builds a release; an attestation from any other is refused.
const ATTESTED_WORKFLOW: &str = "itsthecsguy/ratchet/.github/workflows/release.yml";
/// The first release with attested archives.
const FIRST_ATTESTED: (u64, u64, u64) = (0, 2, 1);
/// `gh` exits with this when it has no token for the host.
const GH_NOT_SIGNED_IN: i32 = 4;
/// How long `gh attestation verify` may take.
const ATTESTATION_SECONDS: u64 = 90;

/// What is known about who built a downloaded archive.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Provenance {
    /// `gh attestation verify` accepted it for the release workflow at the tag.
    Verified,
    /// Nobody was asked, and why. The checksum still held.
    NotChecked(String),
}

/// What `gh attestation verify` said about an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GhAnswer {
    Exit(i32, String),
    /// Killed by a signal, or still running after `ATTESTATION_SECONDS`.
    NoAnswer(String),
}

/// What to make of `gh`'s answer: only exit 0 is a verified archive, and
/// only "not signed in" is a check that did not happen. Every other answer
/// stops the update: a refused attestation, an archive that has none, and a
/// check that could not finish all look the same from here, and an update
/// that goes on when the check fails is no check.
fn provenance_from(answer: GhAnswer, archive_name: &str) -> Result<Provenance> {
    let (what, detail) = match answer {
        GhAnswer::Exit(0, _) => return Ok(Provenance::Verified),
        GhAnswer::Exit(GH_NOT_SIGNED_IN, _) => {
            return Ok(Provenance::NotChecked("`gh` is not signed in to github.com (`gh auth login`)".to_owned()));
        }
        GhAnswer::Exit(code, stderr) => (format!("`gh attestation verify` exited {code}"), stderr),
        GhAnswer::NoAnswer(why) => (format!("`gh attestation verify` {why}"), String::new()),
    };
    let detail: String = detail.lines().filter(|l| !l.trim().is_empty()).map(|l| format!("\n  {}", l.trim())).collect();
    bail!(
        "the build provenance of {archive_name} could not be verified: {what}{detail}\n\
         Nothing was installed. An archive that the release workflow of {ATTESTED_REPO} did not build fails this check, \
         and so does a check that cannot reach GitHub: try again, or see SECURITY.md. \
         `ratchet update --skip-attestation` installs on the checksum alone."
    )
}

/// The `gh` to ask, or `None` when there is none on PATH.
fn gh_program() -> Option<std::ffi::OsString> {
    #[cfg(debug_assertions)]
    if let Some(custom) = std::env::var_os("RATCHET_UPDATE_GH") {
        return (!custom.is_empty()).then_some(custom);
    }
    let found = Command::new("gh")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    found.then(|| "gh".into())
}

/// Runs `gh` with `args`, for at most `seconds`.
fn run_gh(gh: &std::ffi::OsStr, args: &[&std::ffi::OsStr], seconds: u64) -> io::Result<GhAnswer> {
    let mut child = Command::new(gh)
        .args(args)
        .env("GH_PROMPT_DISABLED", "1")
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let mut stderr = child.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(pipe) = stderr.as_mut() {
            let _ = pipe.take(64 * 1024).read_to_string(&mut text);
        }
        text
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    loop {
        match child.try_wait()? {
            Some(status) => {
                let text = reader.join().unwrap_or_default();
                return Ok(match status.code() {
                    Some(code) => GhAnswer::Exit(code, text),
                    None => GhAnswer::NoAnswer("was stopped by a signal".to_owned()),
                });
            }
            None if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(20)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(GhAnswer::NoAnswer(format!("did not finish in {seconds} s")));
            }
        }
    }
}

/// `RATCHET_REQUIRE_ATTESTATION` set to anything but blanks, as both
/// installers read it.
fn attestation_required() -> bool {
    std::env::var_os("RATCHET_REQUIRE_ATTESTATION").is_some_and(|v| !v.to_string_lossy().trim().is_empty())
}

/// With `RATCHET_REQUIRE_ATTESTATION` set, an archive whose provenance was
/// not checked, for whatever reason (`--skip-attestation` too), is not
/// installed: the installers' rule.
fn refuse_unchecked(provenance: &Provenance, archive_name: &str, required: bool) -> Result<()> {
    match provenance {
        Provenance::NotChecked(why) if required => bail!(
            "the build provenance of {archive_name} was not checked: {why}.\n\
             Nothing was installed: RATCHET_REQUIRE_ATTESTATION is set, so an archive is installed only once `gh` has verified it."
        ),
        _ => Ok(()),
    }
}

/// Has `gh` verify the attestation of a downloaded archive: built by the
/// release workflow of this repository, from the tag asked for.
fn check_provenance(archive: &Path, archive_name: &str, tag: &str, base_url: &str, skip: bool) -> Result<Provenance> {
    let not = |why: &str| Ok(Provenance::NotChecked(why.to_owned()));
    if skip {
        return not("--skip-attestation");
    }
    // A debug build can be pointed at a mirror, which has no attestations;
    // its tests name a `gh` of their own to have this path run.
    let test_gh = cfg!(debug_assertions) && std::env::var_os("RATCHET_UPDATE_GH").is_some();
    if base_url != DEFAULT_REPO_URL && !test_gh {
        return not("not a release of the official repository");
    }
    let attested = parse_semver(tag.trim_start_matches('v')).is_some_and(|(major, minor, patch, _)| (major, minor, patch) >= FIRST_ATTESTED);
    if !attested {
        return not("releases before v0.2.1 have no attestation");
    }
    let Some(gh) = gh_program() else {
        return not("`gh` is not installed");
    };
    let os = std::ffi::OsStr::new;
    // An old `gh` has no such command, and that is not a refused archive.
    match run_gh(&gh, &[os("attestation"), os("verify"), os("--help")], 20) {
        Ok(GhAnswer::Exit(0, _)) => {}
        _ => return not("this `gh` has no `attestation verify` (update `gh`)"),
    }
    let source_ref = format!("refs/tags/{tag}");
    let args = [
        os("attestation"),
        os("verify"),
        archive.as_os_str(),
        os("--repo"),
        os(ATTESTED_REPO),
        os("--hostname"),
        os("github.com"),
        os("--signer-workflow"),
        os(ATTESTED_WORKFLOW),
        os("--source-ref"),
        os(&source_ref),
    ];
    let answer = run_gh(&gh, &args, ATTESTATION_SECONDS).context("running `gh attestation verify`")?;
    provenance_from(answer, archive_name)
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Names tried before giving up on a directory for the download.
const TMP_DIR_ATTEMPTS: u32 = 32;

/// A new directory under `parent` that only this user can enter, for the
/// downloaded archive and what is unpacked from it.
///
/// The directory is created, never reused: a name that is taken, by a
/// directory or by a link, is skipped. The shared temporary directory is
/// writable by every user of the machine, and a directory someone else made
/// there is one they can change between the checksum and the install.
fn private_dir_in(parent: &Path) -> Result<PathBuf> {
    // Elsewhere a new directory takes the permissions of the one it is in,
    // and the temporary directory there is the user's own.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    let stem = format!("ratchet-update-{}-{}", std::process::id(), ratchet_io::state::now_secs());
    for attempt in 0..TMP_DIR_ATTEMPTS {
        let dir = parent.join(format!("{stem}-{attempt}"));
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("creating temp directory {}", dir.display())),
        }
    }
    bail!("could not create a temporary directory in {}: every name tried is taken", parent.display())
}

struct StagedFileGuard(Option<PathBuf>);

impl StagedFileGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for StagedFileGuard {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

fn release_target() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-gnu"),
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("macos", "x86_64") => Ok("x86_64-apple-darwin"),
        ("windows", "x86_64") => Ok("x86_64-pc-windows-msvc"),
        (os, arch) => bail!(
            "no prebuilt release binary for {os}/{arch}; update from source with:\n  cargo install --git {DEFAULT_REPO_URL} --locked ratchet-cli"
        ),
    }
}

fn archive_name_for(tag: &str, target: &str) -> String {
    let ext = if target.contains("windows") { "zip" } else { "tar.gz" };
    format!("ratchet-{tag}-{target}.{ext}")
}

fn binary_filename_for(target: &str) -> &'static str {
    if target.contains("windows") { "ratchet.exe" } else { "ratchet" }
}

/// Base repository URL. In release builds this is strictly pinned to the
/// official GitHub repository so environment variables cannot redirect downloads.
fn repo_base_url() -> String {
    #[cfg(debug_assertions)]
    if let Ok(url) = std::env::var("RATCHET_UPDATE_URL") {
        let trimmed = url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    DEFAULT_REPO_URL.to_owned()
}

fn target_executable_path() -> Result<PathBuf> {
    #[cfg(debug_assertions)]
    if let Ok(custom) = std::env::var("RATCHET_UPDATE_TARGET") {
        if !custom.trim().is_empty() {
            return Ok(PathBuf::from(custom));
        }
    }
    let exe = std::env::current_exe().context("cannot determine current ratchet executable path")?;
    Ok(fs::canonicalize(&exe).unwrap_or(exe))
}

/// Validates and normalizes a release tag (`0.1.1` or `v0.1.1` -> `v0.1.1`).
fn normalize_tag(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("release version must not be empty");
    }
    let tag = if trimmed.starts_with('v') {
        trimmed.to_owned()
    } else {
        format!("v{trimmed}")
    };
    if tag.len() > 64
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        || tag.contains("..")
    {
        bail!("invalid release tag `{raw}`");
    }
    Ok(tag)
}

/// `major.minor.patch`.
type Triple = (u64, u64, u64);

/// A version without its leading `v` and its `+build` metadata, split into
/// `major.minor.patch` and the prerelease part (`rc.1`), if any.
fn semver_parts(v: &str) -> Option<(Triple, Option<&str>)> {
    let s = v.trim().strip_prefix('v').unwrap_or(v.trim());
    let s = s.split('+').next().unwrap_or(s);
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() || pre.is_some_and(|p| p.split('.').any(str::is_empty)) {
        return None;
    }
    Some(((major, minor, patch), pre))
}

/// Parses a `major.minor.patch` tuple (ignoring optional leading `v` and any
/// `-prerelease` / `+build` suffix), and whether there is a prerelease part.
fn parse_semver(v: &str) -> Option<(u64, u64, u64, bool)> {
    let ((major, minor, patch), pre) = semver_parts(v)?;
    Some((major, minor, patch, pre.is_some()))
}

/// Semver precedence of two prerelease parts (`rc.9` < `rc.10`): each
/// identifier in turn, numeric ones as numbers and below alphanumeric
/// ones, and more identifiers above fewer when the rest are equal.
fn prerelease_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let numeric = |id: &str| id.bytes().all(|c| c.is_ascii_digit());
    let mut left = a.split('.');
    let mut right = b.split('.');
    loop {
        let order = match (left.next(), right.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => match (numeric(x), numeric(y)) {
                // Compared as numbers without a limit on their size.
                (true, true) => {
                    let (x, y) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
                    x.len().cmp(&y.len()).then_with(|| x.cmp(y))
                }
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                (false, false) => x.cmp(y),
            },
        };
        if order != Ordering::Equal {
            return order;
        }
    }
}

/// True when `target` is strictly newer than `current` by semver
/// precedence (a release is newer than its prereleases, `rc.2` than
/// `rc.1`, and build metadata does not count). Either one not semver:
/// true when they differ.
fn is_newer(current: &str, target: &str) -> bool {
    let cur_clean = current.trim().strip_prefix('v').unwrap_or(current.trim());
    let tgt_clean = target.trim().strip_prefix('v').unwrap_or(target.trim());
    if cur_clean == tgt_clean {
        return false;
    }
    match (semver_parts(cur_clean), semver_parts(tgt_clean)) {
        (Some((cur, cur_pre)), Some((tgt, tgt_pre))) => {
            let order = tgt.cmp(&cur).then_with(|| match (tgt_pre, cur_pre) {
                (None, None) => std::cmp::Ordering::Equal,
                // A release is newer than its prereleases.
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(t), Some(c)) => prerelease_cmp(t, c),
            });
            order == std::cmp::Ordering::Greater
        }
        _ => true,
    }
}

fn require_cmd(name: &str) -> Result<()> {
    let ok = Command::new(name)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok();
    if !ok {
        bail!("required command `{name}` not found on PATH");
    }
    Ok(())
}

/// True for a tag with a semver prerelease part (`v0.4.0-rc.1`); build
/// metadata (`+...`) is not one.
fn is_prerelease_tag(tag: &str) -> bool {
    tag.split('+').next().unwrap_or(tag).contains('-')
}

/// `/releases/latest` names the newest release that is not a prerelease, so
/// a prerelease there was published as a release by mistake. It is not
/// offered as an update: a prerelease is installed when asked for by name.
fn refuse_prerelease_as_latest(tag: String) -> Result<String> {
    if is_prerelease_tag(&tag) {
        bail!("the latest release resolves to {tag}, a prerelease; a prerelease is installed only when asked for: `ratchet update --version {tag}`");
    }
    Ok(tag)
}

fn resolve_latest_tag(base_url: &str) -> Result<String> {
    if let Some(dir) = base_url.strip_prefix("file://") {
        let latest_file = Path::new(dir).join("latest.txt");
        let text = fs::read_to_string(&latest_file)
            .with_context(|| format!("reading {}", latest_file.display()))?;
        return refuse_prerelease_as_latest(normalize_tag(text.trim())?);
    }
    require_cmd("curl")?;
    let null_sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let out = Command::new("curl")
        .args([
            "-fsSLI",
            "--connect-timeout",
            "10",
            "--max-time",
            "30",
            "-o",
            null_sink,
            "-w",
            "%{url_effective}",
            &format!("{base_url}/releases/latest"),
        ])
        .output()
        .context("running curl to resolve latest release")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("could not resolve latest release tag from {base_url}/releases/latest: {}", stderr.trim());
    }
    let effective = String::from_utf8_lossy(&out.stdout);
    let url = effective.trim().split('?').next().unwrap_or("").trim_end_matches('/');
    let raw_tag = url.rsplit('/').next().unwrap_or("");
    if !raw_tag.starts_with('v') {
        bail!("could not parse latest release tag from redirect URL `{url}` (try `--version v{CURRENT_VERSION}`)");
    }
    refuse_prerelease_as_latest(normalize_tag(raw_tag)?)
}

/// The limits of a download, which install.sh shares: a try that has no
/// connection after `WAIT_SECONDS`, or gets less than `STALL_BYTES_PER_SECOND`
/// for that long, is given up for the next one. After each try that got no
/// further the next one waits `MORE_SECONDS` longer: a server or a proxy may
/// need its time before the file comes, and the last try gives it 135 seconds.
const WAIT_SECONDS: u64 = 15;
const MORE_SECONDS: u64 = 60;
const STALL_BYTES_PER_SECOND: u64 = 1000;
/// Tries in a row that got no further before the download fails.
const IDLE_TRIES: u32 = 3;
/// What a try has to add to have got further. A few bytes to keep the line
/// open are not the file.
const PROGRESS_BYTES: u64 = 10_000;
/// How long one file may take, whatever arrives.
const DOWNLOAD_SECONDS: u64 = 30 * 60;

/// How long a try waits after `idle` tries that got no further. A debug build
/// lets the tests make both parts of it shorter.
fn wait_seconds(idle: u32) -> u64 {
    #[cfg(debug_assertions)]
    if let Some(seconds) = std::env::var("RATCHET_UPDATE_WAIT_SECONDS").ok().and_then(|s| s.parse::<u64>().ok()) {
        return seconds + seconds * u64::from(idle);
    }
    WAIT_SECONDS + MORE_SECONDS * u64::from(idle)
}

/// What a failed try of curl says about the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextTry {
    /// The answer would be the same.
    None,
    /// The connection failed: go on from the bytes that are there.
    Resume,
    /// The server cannot go on from there: from the start of the file.
    FromStart,
}

/// `code` is curl's exit code and `http` the status of the last answer, which
/// goes first: curl's code for a 404 is not the same everywhere.
fn next_try(code: Option<i32>, http: &str) -> NextTry {
    match http {
        "408" | "429" => return NextTry::Resume,
        "416" => return NextTry::FromStart,
        _ if http.starts_with('5') => return NextTry::Resume,
        _ if http.starts_with('4') => return NextTry::None,
        _ => {}
    }
    match code {
        Some(33 | 36) => NextTry::FromStart,
        // No name, no connection, a short answer, a stall, TLS, a cut line.
        Some(6 | 7 | 16 | 18 | 28 | 35 | 52 | 55 | 56 | 92) => NextTry::Resume,
        _ => NextTry::None,
    }
}

/// Downloads `url` to `dest`, over as many connections as it takes within the
/// limits above. The bytes of several tries make one file, and nothing here
/// says that they belong together: the caller's checksum of the whole does.
fn download_file(url: &str, dest: &Path) -> Result<()> {
    if let Some(src_path) = url.strip_prefix("file://") {
        fs::copy(src_path, dest)
            .with_context(|| format!("copying {src_path} to {}", dest.display()))?;
        return Ok(());
    }
    require_cmd("curl")?;
    let end = Instant::now() + Duration::from_secs(DOWNLOAD_SECONDS);
    let size = || fs::metadata(dest).map_or(0, |m| m.len());
    let (mut best, mut idle, mut resume) = (0, 0, true);
    loop {
        let left = end.saturating_duration_since(Instant::now()).as_secs().max(1);
        let wait = wait_seconds(idle).to_string();
        let mut curl = Command::new("curl");
        curl.args(["-fsSL", "--connect-timeout", &wait])
            .args(["--speed-limit", &STALL_BYTES_PER_SECOND.to_string(), "--speed-time", &wait])
            .args(["--max-time", &left.to_string(), "-w", "%{http_code}"]);
        if resume && size() > 0 {
            curl.args(["-C", "-"]);
        }
        let out = curl.arg("-o").arg(dest).arg(url).output().with_context(|| format!("running curl for {url}"))?;
        if out.status.success() {
            return Ok(());
        }
        let next = next_try(out.status.code(), String::from_utf8_lossy(&out.stdout).trim());
        if next == NextTry::FromStart {
            resume = false;
        }
        if size() >= best + PROGRESS_BYTES {
            best = size();
            idle = 0;
        } else {
            idle += 1;
        }
        let pause = Duration::from_secs(u64::from(idle) + 1);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if next == NextTry::None || idle >= IDLE_TRIES || Instant::now() + pause >= end {
            bail!("download failed for {url}: {}", stderr.trim());
        }
        errln!("ratchet: the download stopped, trying again ({})", stderr.trim());
        std::thread::sleep(pause);
    }
}

fn parse_expected_sha256(sums_text: &str, archive_name: &str) -> Result<String> {
    for line in sums_text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else { continue };
        let Some(file) = parts.next() else { continue };
        let file = file.trim_start_matches('*');
        if file == archive_name {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("invalid SHA-256 entry for {archive_name} in SHA256SUMS.txt");
            }
            return Ok(hash.to_ascii_lowercase());
        }
    }
    bail!("{archive_name} not listed in SHA256SUMS.txt");
}

fn sha256_file_hex(path: &Path) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

fn check_dir_writable(dir: &Path) -> Result<()> {
    let probe = dir.join(format!(".ratchet-update-probe-{}", std::process::id()));
    match fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            let hint = if cfg!(windows) {
                r"reinstall to %LOCALAPPDATA%\ratchet\bin via scripts/install.ps1"
            } else {
                "reinstall to ~/.local/bin via scripts/install.sh"
            };
            bail!(
                "cannot write to {} (permission denied). Re-run with elevated permissions or {hint}",
                dir.display()
            );
        }
        Err(e) => Err(e).with_context(|| format!("checking write access to {}", dir.display())),
    }
}

#[cfg(not(windows))]
fn extract_archive(archive_path: &Path, archive_name: &str, dest_dir: &Path) -> Result<()> {
    let tar_out = Command::new("tar")
        .arg("-xzf")
        .arg(archive_path)
        .arg("-C")
        .arg(dest_dir)
        .output()
        .context("running tar to extract release archive")?;
    if !tar_out.status.success() {
        let stderr = String::from_utf8_lossy(&tar_out.stderr);
        bail!("failed to extract {archive_name}: {}", stderr.trim());
    }
    Ok(())
}

#[cfg(windows)]
fn extract_archive(archive_path: &Path, archive_name: &str, dest_dir: &Path) -> Result<()> {
    // Windows 10 1803+ and Windows 11 ship bsdtar (`tar.exe`), which extracts `.zip` directly.
    if let Ok(out) = Command::new("tar.exe")
        .arg("-xf")
        .arg(archive_path)
        .arg("-C")
        .arg(dest_dir)
        .output()
    {
        if out.status.success() {
            return Ok(());
        }
    }
    // Fallback to PowerShell `Expand-Archive` (try `pwsh` first, then `powershell`;
    // passing paths via env vars avoids quoting issues).
    let mut last_err: Option<String> = None;
    for shell in ["pwsh", "powershell"] {
        match Command::new(shell)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Expand-Archive -LiteralPath $env:RATCHET_ZIP -DestinationPath $env:RATCHET_DEST -Force",
            ])
            .env("RATCHET_ZIP", archive_path)
            .env("RATCHET_DEST", dest_dir)
            .output()
        {
            Ok(out) if out.status.success() => return Ok(()),
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                last_err = Some(format!("{shell}: {stderr}"));
            }
            Err(e) => {
                last_err = Some(format!("{shell}: {e}"));
            }
        }
    }
    bail!(
        "failed to extract {archive_name}: {}",
        last_err.unwrap_or_else(|| "PowerShell Expand-Archive failed".to_owned())
    );
}

#[cfg(not(windows))]
fn swap_executable(staged_path: &Path, dest_exe: &Path) -> Result<()> {
    fs::rename(staged_path, dest_exe).with_context(|| {
        format!("replacing {} with {}", dest_exe.display(), staged_path.display())
    })
}

#[cfg(windows)]
fn swap_executable(staged_path: &Path, dest_exe: &Path) -> Result<()> {
    // Windows locks the currently executing `.exe` against overwrite/deletion,
    // but allows renaming it to a sibling `.old` path before moving the new binary in place.
    let mut old_name = dest_exe.as_os_str().to_os_string();
    old_name.push(".old");
    let old_path = PathBuf::from(old_name);
    let _ = fs::remove_file(&old_path);
    let moved_old = if dest_exe.exists() {
        fs::rename(dest_exe, &old_path).with_context(|| {
            format!("moving running executable {} to {}", dest_exe.display(), old_path.display())
        })?;
        true
    } else {
        false
    };
    if let Err(err) = fs::rename(staged_path, dest_exe) {
        if moved_old {
            let _ = fs::rename(&old_path, dest_exe);
        }
        return Err(err).with_context(|| {
            format!("replacing {} with {}", dest_exe.display(), staged_path.display())
        });
    }
    let _ = fs::remove_file(&old_path);
    Ok(())
}

fn up_to_date_line(current_tag: &str, latest: Option<&str>) -> String {
    match latest {
        Some(latest) => format!("ratchet {current_tag} is already up to date (latest: {latest})."),
        None => format!("ratchet {current_tag} is already installed."),
    }
}

pub(crate) fn run(opts: UpdateOptions<'_>) -> Result<i32> {
    let target = release_target()?;
    let base_url = repo_base_url();
    let current_tag = format!("v{CURRENT_VERSION}");

    let target_tag = match opts.version {
        Some(v) => normalize_tag(v)?,
        None => resolve_latest_tag(&base_url)?,
    };

    // Known only where it was asked for: `--version` names a release, which
    // need not be the latest one.
    let latest = opts.version.is_none().then_some(target_tag.as_str());

    let same_version = current_tag == target_tag;
    let newer = is_newer(CURRENT_VERSION, &target_tag);

    if opts.check {
        if opts.json {
            let doc = serde_json::json!({
                "version": 1,
                "current": current_tag,
                "latest": latest,
                "target_version": target_tag,
                "target": target,
                "update_available": newer,
                "up_to_date": same_version || (latest.is_some() && !newer),
                "updated": false,
            });
            crate::style::out_json(&doc)?;
        } else if newer {
            outln!("Update available: {current_tag} -> {target_tag} ({target})");
            let which = if latest.is_some() { String::new() } else { format!(" --version {target_tag}") };
            outln!("Run `ratchet update{which}` to install.");
        } else if same_version || latest.is_some() {
            outln!("{}", up_to_date_line(&current_tag, latest));
        } else {
            outln!("{target_tag} is older than ratchet {current_tag}, which is installed.");
            outln!("Run `ratchet update --version {target_tag}` to go back to it.");
        }
        return Ok(0);
    }

    if (same_version || (opts.version.is_none() && !newer)) && !opts.force {
        if opts.json {
            let doc = serde_json::json!({
                "version": 1,
                "current": current_tag,
                "latest": latest,
                "target_version": target_tag,
                "target": target,
                "update_available": false,
                "up_to_date": true,
                "updated": false,
            });
            crate::style::out_json(&doc)?;
        } else {
            outln!("{}", up_to_date_line(&current_tag, latest));
        }
        return Ok(0);
    }

    #[cfg(not(windows))]
    require_cmd("tar")?;
    let dest_exe = target_executable_path()?;
    let install_dir = dest_exe
        .parent()
        .ok_or_else(|| anyhow!("cannot resolve parent directory of {}", dest_exe.display()))?;
    fs::create_dir_all(install_dir)
        .with_context(|| format!("creating {}", install_dir.display()))?;
    check_dir_writable(install_dir)?;

    let tmp_dir = private_dir_in(&std::env::temp_dir())?;
    let _tmp_guard = TempDirGuard(tmp_dir.clone());

    let archive_name = archive_name_for(&target_tag, target);
    let download_base = format!("{base_url}/releases/download/{target_tag}");
    let archive_path = tmp_dir.join(&archive_name);
    let sums_path = tmp_dir.join("SHA256SUMS.txt");

    if !opts.json {
        outln!("Downloading ratchet {target_tag} ({target})...");
    }
    download_file(&format!("{download_base}/{archive_name}"), &archive_path)?;
    download_file(&format!("{download_base}/SHA256SUMS.txt"), &sums_path)?;

    let sums_text = fs::read_to_string(&sums_path).context("reading downloaded SHA256SUMS.txt")?;
    let expected = parse_expected_sha256(&sums_text, &archive_name)?;
    let actual = sha256_file_hex(&archive_path)?;
    if expected != actual {
        bail!(
            "checksum mismatch for {archive_name}\n  expected: {expected}\n  actual:   {actual}"
        );
    }

    // Before anything of the archive is unpacked or run.
    let provenance = check_provenance(&archive_path, &archive_name, &target_tag, &base_url, opts.skip_attestation)?;
    refuse_unchecked(&provenance, &archive_name, attestation_required())?;
    if !opts.json {
        match &provenance {
            Provenance::Verified => outln!("Verified: SHA-256, and the build provenance attestation (release workflow of {ATTESTED_REPO} at {target_tag})."),
            Provenance::NotChecked(why) => outln!("Verified: SHA-256. Build provenance not checked: {why}."),
        }
    }

    extract_archive(&archive_path, &archive_name, &tmp_dir)?;

    let extracted_bin = tmp_dir
        .join(format!("ratchet-{target_tag}-{target}"))
        .join(binary_filename_for(target));
    if !extracted_bin.is_file() {
        bail!(
            "release archive {archive_name} did not contain expected binary at {}",
            extracted_bin.display()
        );
    }

    // Stage inside `install_dir` so final rename is atomic on the same filesystem.
    #[cfg(windows)]
    let staged_path = install_dir.join(format!(".ratchet.update.{}.exe", std::process::id()));
    #[cfg(not(windows))]
    let staged_path = install_dir.join(format!(".ratchet.update.{}.tmp", std::process::id()));
    let mut staged_guard = StagedFileGuard(Some(staged_path.clone()));
    fs::copy(&extracted_bin, &staged_path)
        .with_context(|| format!("staging new binary at {}", staged_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("setting executable permissions on {}", staged_path.display()))?;
    }

    // Verify the staged binary runs cleanly before replacing the live binary.
    let probe = Command::new(&staged_path)
        .arg("--version")
        .output()
        .with_context(|| format!("verifying staged binary {}", staged_path.display()))?;
    if !probe.status.success() {
        let stderr = String::from_utf8_lossy(&probe.stderr);
        bail!(
            "staged binary failed `--version` sanity check (aborted without replacing existing binary): {}",
            stderr.trim()
        );
    }

    swap_executable(&staged_path, &dest_exe)?;
    staged_guard.disarm();

    if opts.json {
        let doc = serde_json::json!({
            "version": 1,
            "current": current_tag,
            "latest": latest,
            "target_version": target_tag,
            "target": target,
            "update_available": newer,
            "up_to_date": false,
            "sha256": actual,
            "attestation": if provenance == Provenance::Verified { "verified" } else { "not_checked" },
            "attestation_detail": match &provenance {
                Provenance::Verified => None,
                Provenance::NotChecked(why) => Some(why.as_str()),
            },
            "path": dest_exe.display().to_string(),
            "updated": true,
        });
        crate::style::out_json(&doc)?;
    } else {
        outln!("Updated ratchet: {current_tag} -> {target_tag} ({})", dest_exe.display());
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exit_zero_verifies_and_only_not_signed_in_is_let_through() {
        let name = "ratchet-v9.9.9-x.tar.gz";
        assert_eq!(provenance_from(GhAnswer::Exit(0, String::new()), name).unwrap(), Provenance::Verified);
        let signed_out = provenance_from(GhAnswer::Exit(GH_NOT_SIGNED_IN, "gh auth login".into()), name).unwrap();
        assert!(matches!(&signed_out, Provenance::NotChecked(why) if why.contains("not signed in")), "{signed_out:?}");
        // A refused attestation, none for this digest, no network, a signal, a timeout.
        for answer in [
            GhAnswer::Exit(1, "Error: HTTP 404: Not Found\n".into()),
            GhAnswer::Exit(1, "error creating Sigstore verifier: no valid Sigstore verifiers could be initialized".into()),
            GhAnswer::Exit(2, String::new()),
            GhAnswer::Exit(-1, String::new()),
            GhAnswer::NoAnswer("did not finish in 90 s".into()),
        ] {
            let err = provenance_from(answer.clone(), name).unwrap_err().to_string();
            assert!(err.contains("could not be verified") && err.contains("Nothing was installed") && err.contains("--skip-attestation"), "{answer:?}: {err}");
        }
        let err = provenance_from(GhAnswer::Exit(1, "\nError: HTTP 404: Not Found\n\n".into()), name).unwrap_err().to_string();
        assert!(err.contains("exited 1\n  Error: HTTP 404: Not Found\nNothing"), "{err}");
    }

    #[test]
    fn an_unchecked_archive_is_refused_only_when_the_check_is_required() {
        let name = "ratchet-v9.9.9-x.tar.gz";
        assert!(refuse_unchecked(&Provenance::Verified, name, true).is_ok());
        assert!(refuse_unchecked(&Provenance::NotChecked("`gh` is not installed".into()), name, false).is_ok());
        for why in ["`gh` is not installed", "--skip-attestation", "releases before v0.2.1 have no attestation"] {
            let err = refuse_unchecked(&Provenance::NotChecked(why.into()), name, true).unwrap_err().to_string();
            assert!(err.contains(&format!("was not checked: {why}.")) && err.contains("Nothing was installed: RATCHET_REQUIRE_ATTESTATION is set"), "{err}");
        }
    }

    #[test]
    fn a_download_is_tried_again_only_where_the_answer_can_change() {
        for (code, http) in [(6, "000"), (7, "000"), (18, "200"), (28, "206"), (35, "000"), (52, "000"), (56, "200"), (92, "200"), (22, "503"), (22, "500"), (22, "429"), (22, "408"), (56, "503")] {
            assert_eq!(next_try(Some(code), http), NextTry::Resume, "{code} {http}");
        }
        for (code, http) in [(33, "200"), (36, "000"), (22, "416"), (56, "416")] {
            assert_eq!(next_try(Some(code), http), NextTry::FromStart, "{code} {http}");
        }
        // A missing release, one that may not be read, a bad certificate, a
        // full disk, an option this curl does not have, a signal.
        for (code, http) in [(22, "404"), (22, "403"), (22, "401"), (56, "404"), (60, "000"), (23, "200"), (2, ""), (3, "")] {
            assert_eq!(next_try(Some(code), http), NextTry::None, "{code} {http}");
        }
        assert_eq!(next_try(None, "200"), NextTry::None);
    }

    #[test]
    fn provenance_is_not_asked_about_where_there_is_none_to_ask_for() {
        let archive = Path::new("no-such-archive.tar.gz");
        let why = |tag: &str, url: &str, skip: bool| match check_provenance(archive, "a.tar.gz", tag, url, skip).unwrap() {
            Provenance::NotChecked(why) => why,
            Provenance::Verified => panic!("nothing was there to verify"),
        };
        assert_eq!(why("v9.9.9", DEFAULT_REPO_URL, true), "--skip-attestation");
        assert!(why("v0.2.0", DEFAULT_REPO_URL, false).contains("before v0.2.1"));
        assert!(why("v0.1.7", DEFAULT_REPO_URL, false).contains("before v0.2.1"));
        if std::env::var_os("RATCHET_UPDATE_GH").is_none() {
            assert!(why("v9.9.9", "file:///tmp/mirror", false).contains("official repository"));
        }
    }

    #[test]
    fn the_download_directory_is_new_and_private() {
        let parent = std::env::temp_dir().join(format!("ratchet-update-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&parent);
        fs::create_dir_all(&parent).unwrap();
        let first = private_dir_in(&parent).unwrap();
        // A name that is taken is never reused, whatever holds it.
        fs::write(first.join("kept"), "x").unwrap();
        let second = private_dir_in(&parent).unwrap();
        assert_ne!(first, second);
        assert!(first.join("kept").is_file());
        assert_eq!(fs::read_dir(&second).unwrap().count(), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [&first, &second] {
                assert_eq!(fs::metadata(dir).unwrap().permissions().mode() & 0o777, 0o700);
            }
            // A link under the next name is not followed.
            let elsewhere = parent.join("elsewhere");
            fs::create_dir(&elsewhere).unwrap();
            let taken: Vec<_> = fs::read_dir(&parent).unwrap().map(|e| e.unwrap().file_name()).collect();
            let stem = second.file_name().unwrap().to_str().unwrap().rsplit_once('-').unwrap().0.to_owned();
            for attempt in 0..TMP_DIR_ATTEMPTS {
                let name = format!("{stem}-{attempt}");
                if !taken.iter().any(|t| t.to_str() == Some(&name)) {
                    std::os::unix::fs::symlink(&elsewhere, parent.join(&name)).unwrap();
                    break;
                }
            }
            let third = private_dir_in(&parent).unwrap();
            assert!(fs::symlink_metadata(&third).unwrap().is_dir());
            assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
        }
        fs::remove_dir_all(&parent).unwrap();
    }

    #[test]
    fn normalize_tag_accepts_semver_and_rejects_traversal() {
        assert_eq!(normalize_tag("0.1.1").unwrap(), "v0.1.1");
        assert_eq!(normalize_tag("v0.1.1").unwrap(), "v0.1.1");
        assert_eq!(normalize_tag("  v1.2.3-rc.1 ").unwrap(), "v1.2.3-rc.1");
        assert!(normalize_tag("").is_err());
        assert!(normalize_tag("../v0.1.1").is_err());
        assert!(normalize_tag("v0.1.1/evil").is_err());
        assert!(normalize_tag("v0.1.1; rm -rf /").is_err());
    }

    #[test]
    fn semver_comparison_handles_upgrades_same_and_prereleases() {
        assert!(is_newer("0.1.0", "v0.1.1"));
        assert!(is_newer("0.1.0", "v0.2.0"));
        assert!(is_newer("0.1.1", "v1.0.0"));
        assert!(is_newer("0.1.1-rc.1", "v0.1.1"));
        assert!(!is_newer("0.1.1", "v0.1.1"));
        assert!(!is_newer("0.2.0", "v0.1.1"));
        assert!(!is_newer("0.1.1", "v0.1.1-rc.1"));
    }

    /// Semver precedence between prereleases: identifiers left to right,
    /// numeric ones as numbers and below alphanumeric ones, and more
    /// identifiers above fewer when the rest are equal. Build metadata
    /// plays no part.
    #[test]
    fn prereleases_of_one_version_are_ordered_as_semver_says() {
        assert!(is_newer("0.4.0-rc.1", "v0.4.0-rc.2"));
        assert!(!is_newer("0.4.0-rc.2", "v0.4.0-rc.1"));
        assert!(is_newer("0.4.0-rc.9", "v0.4.0-rc.10"));
        assert!(!is_newer("0.4.0-rc.10", "v0.4.0-rc.9"));
        assert!(is_newer("0.4.0-rc.1", "v0.4.0-rc.1.1"));
        assert!(is_newer("0.4.0-alpha", "v0.4.0-alpha.1"));
        assert!(is_newer("0.4.0-alpha.1", "v0.4.0-alpha.beta"));
        assert!(is_newer("0.4.0-alpha.beta", "v0.4.0-beta"));
        assert!(is_newer("0.4.0-beta.11", "v0.4.0-rc.1"));
        assert!(is_newer("0.4.0-1", "v0.4.0-alpha"));
        assert!(is_newer("0.4.0-rc.2", "v0.4.0"));
        assert!(is_newer("0.4.0-rc.2", "v0.4.1-rc.1"));
        assert!(!is_newer("0.4.0-rc.1", "v0.4.0-rc.1"));
        assert!(!is_newer("0.4.0", "v0.4.0-rc.2"));
        assert!(!is_newer("0.4.1-rc.1", "v0.4.0"));
        // Build metadata is not a version.
        assert!(!is_newer("0.4.0", "v0.4.0+build-5"));
        assert!(!is_newer("0.4.0-rc.1+a", "v0.4.0-rc.1+b"));
        assert!(is_newer("0.4.0-rc.1", "v0.4.0-rc.2+build.7"));
        assert_eq!(parse_semver("v0.4.0+build-5"), Some((0, 4, 0, false)));
        assert_eq!(parse_semver("0.4.0-rc.1+build-5"), Some((0, 4, 0, true)));
        // Not semver: offered, as before.
        assert!(is_newer("0.4.0", "vnext"));
    }

    #[test]
    fn only_a_semver_prerelease_part_makes_a_prerelease_tag() {
        assert!(is_prerelease_tag("v0.4.0-rc.1"));
        assert!(is_prerelease_tag("v0.4.0-rc.1+build.5"));
        assert!(!is_prerelease_tag("v0.4.0"));
        assert!(!is_prerelease_tag("v0.4.0+build-5"));
        assert!(refuse_prerelease_as_latest("v0.4.0-rc.1".to_owned()).is_err());
        assert_eq!(refuse_prerelease_as_latest("v0.4.0".to_owned()).unwrap(), "v0.4.0");
    }

    #[test]
    fn sha256_manifest_parser_finds_exact_archive() {
        let hash = "a".repeat(64);
        let win_hash = "b".repeat(64);
        let sums = format!(
            "# comment\n{hash}  ratchet-v0.1.1-x86_64-unknown-linux-gnu.tar.gz\n{win_hash}  ratchet-v0.1.4-x86_64-pc-windows-msvc.zip\n"
        );
        assert_eq!(
            parse_expected_sha256(&sums, "ratchet-v0.1.1-x86_64-unknown-linux-gnu.tar.gz").unwrap(),
            hash
        );
        assert_eq!(
            parse_expected_sha256(&sums, "ratchet-v0.1.4-x86_64-pc-windows-msvc.zip").unwrap(),
            win_hash
        );
        assert!(parse_expected_sha256(&sums, "other.tar.gz").is_err());
        assert!(parse_expected_sha256("notahash  a.tar.gz\n", "a.tar.gz").is_err());
    }

    #[test]
    fn windows_and_unix_archive_and_binary_names() {
        assert_eq!(
            archive_name_for("v0.1.4", "x86_64-pc-windows-msvc"),
            "ratchet-v0.1.4-x86_64-pc-windows-msvc.zip"
        );
        assert_eq!(binary_filename_for("x86_64-pc-windows-msvc"), "ratchet.exe");
        assert_eq!(
            archive_name_for("v0.1.4", "x86_64-unknown-linux-gnu"),
            "ratchet-v0.1.4-x86_64-unknown-linux-gnu.tar.gz"
        );
        assert_eq!(binary_filename_for("x86_64-unknown-linux-gnu"), "ratchet");
    }
}
