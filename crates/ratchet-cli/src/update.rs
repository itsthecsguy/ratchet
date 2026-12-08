//! Self-updater (`ratchet update`): resolves the latest (or specified) GitHub
//! release, verifies SHA-256 in pure Rust (`sha2`), sanity-checks the extracted
//! binary with `--version`, and atomically swaps it into place.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::style::outln;

const DEFAULT_REPO_URL: &str = "https://github.com/itsthecsguy/ratchet";
const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub(crate) struct UpdateOptions<'a> {
    pub check: bool,
    pub version: Option<&'a str>,
    pub force: bool,
    pub json: bool,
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

/// Parses a `major.minor.patch` tuple (ignoring optional leading `v` and any
/// `-prerelease` / `+build` suffix) for simple version comparison.
fn parse_semver(v: &str) -> Option<(u64, u64, u64, bool)> {
    let s = v.trim().strip_prefix('v').unwrap_or(v.trim());
    let (core, is_pre) = match s.split_once('-') {
        Some((c, _)) => (c, true),
        None => (s.split('+').next().unwrap_or(s), false),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, is_pre))
}

/// True when `target` is strictly newer than `current` (falls back to string
/// inequality if either version is non-semver).
fn is_newer(current: &str, target: &str) -> bool {
    let cur_clean = current.trim().strip_prefix('v').unwrap_or(current.trim());
    let tgt_clean = target.trim().strip_prefix('v').unwrap_or(target.trim());
    if cur_clean == tgt_clean {
        return false;
    }
    match (parse_semver(cur_clean), parse_semver(tgt_clean)) {
        (Some((cmaj, cmin, cpat, cpre)), Some((tmaj, tmin, tpat, tpre))) => {
            if (tmaj, tmin, tpat) != (cmaj, cmin, cpat) {
                (tmaj, tmin, tpat) > (cmaj, cmin, cpat)
            } else {
                // Stable (false) > prerelease (true) for the same triple.
                cpre && !tpre
            }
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

fn resolve_latest_tag(base_url: &str) -> Result<String> {
    if let Some(dir) = base_url.strip_prefix("file://") {
        let latest_file = Path::new(dir).join("latest.txt");
        let text = fs::read_to_string(&latest_file)
            .with_context(|| format!("reading {}", latest_file.display()))?;
        return normalize_tag(text.trim());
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
    normalize_tag(raw_tag)
}

fn download_file(url: &str, dest: &Path) -> Result<()> {
    if let Some(src_path) = url.strip_prefix("file://") {
        fs::copy(src_path, dest)
            .with_context(|| format!("copying {src_path} to {}", dest.display()))?;
        return Ok(());
    }
    require_cmd("curl")?;
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--connect-timeout",
            "15",
            "--max-time",
            "120",
            url,
            "-o",
        ])
        .arg(dest)
        .output()
        .with_context(|| format!("running curl for {url}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("download failed for {url}: {}", stderr.trim());
    }
    Ok(())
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

pub(crate) fn run(opts: UpdateOptions<'_>) -> Result<i32> {
    let target = release_target()?;
    let base_url = repo_base_url();
    let current_tag = format!("v{CURRENT_VERSION}");

    let target_tag = match opts.version {
        Some(v) => normalize_tag(v)?,
        None => resolve_latest_tag(&base_url)?,
    };

    let same_version = current_tag == target_tag;
    let newer = is_newer(CURRENT_VERSION, &target_tag);

    if opts.check {
        if opts.json {
            let doc = serde_json::json!({
                "version": 1,
                "current": current_tag,
                "latest": target_tag,
                "target_version": target_tag,
                "target": target,
                "update_available": newer,
                "up_to_date": !newer,
                "updated": false,
            });
            outln!("{}", serde_json::to_string_pretty(&doc)?);
        } else if newer {
            outln!("Update available: {current_tag} -> {target_tag} ({target})");
            outln!("Run `ratchet update` to install.");
        } else {
            outln!("ratchet {current_tag} is already up to date (latest: {target_tag}).");
        }
        return Ok(0);
    }

    if (same_version || (opts.version.is_none() && !newer)) && !opts.force {
        if opts.json {
            let doc = serde_json::json!({
                "version": 1,
                "current": current_tag,
                "latest": target_tag,
                "target_version": target_tag,
                "target": target,
                "update_available": false,
                "up_to_date": true,
                "updated": false,
            });
            outln!("{}", serde_json::to_string_pretty(&doc)?);
        } else {
            outln!("ratchet {current_tag} is already up to date (latest: {target_tag}).");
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
            "latest": target_tag,
            "target_version": target_tag,
            "target": target,
            "update_available": newer,
            "up_to_date": false,
            "sha256": actual,
            "path": dest_exe.display().to_string(),
            "updated": true,
        });
        outln!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        outln!("Updated ratchet: {current_tag} -> {target_tag} ({})", dest_exe.display());
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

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
