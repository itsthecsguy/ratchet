//! Offline end-to-end integration tests for `ratchet update`.
//! Uses a local `file://` release mirror (enabled only in debug/test builds)
//! to verify version checks, SHA-256 verification, `--version` sanity checks,
//! checksum mismatch rejection, and atomic binary replacement.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;
use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_ratchet");

fn current_target() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("windows", "x86_64") => "x86_64-pc-windows-msvc",
        (os, arch) => panic!("unsupported test platform {os}/{arch}"),
    }
}

fn binary_filename() -> &'static str {
    if cfg!(windows) {
        "ratchet.exe"
    } else {
        "ratchet"
    }
}

struct Mirror {
    root: PathBuf,
    install_dir: PathBuf,
    target_bin: PathBuf,
}

impl Mirror {
    fn new(name: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "ratchet-update-test-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("mirror");
        let install_dir = base.join("bin");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&install_dir).unwrap();
        let target_bin = install_dir.join(binary_filename());
        fs::write(&target_bin, "#!/bin/sh\necho 'ratchet 0.0.1'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { root, install_dir, target_bin }
    }

    fn publish_release(&self, tag: &str, binary_script: &str, corrupt_sha: bool) {
        let target = current_target();
        let rel_dir = self.root.join("releases").join("download").join(tag);
        fs::create_dir_all(&rel_dir).unwrap();
        let pkg_name = format!("ratchet-{tag}-{target}");
        let staging_parent = self.root.join("staging");
        let staging = staging_parent.join(&pkg_name);
        let _ = fs::remove_dir_all(&staging);
        fs::create_dir_all(&staging).unwrap();
        let bin_path = staging.join(binary_filename());

        #[cfg(windows)]
        {
            // On Windows, `ratchet update` runs the staged `.exe --version` via CreateProcess,
            // so valid releases must ship a real PE executable (copying our built `ratchet.exe`),
            // while intentionally broken releases ship invalid bytes so the probe fails cleanly.
            if binary_script.contains("exit 1") {
                fs::write(&bin_path, b"not a valid windows executable\n").unwrap();
            } else {
                fs::copy(BIN, &bin_path).unwrap();
            }
        }
        #[cfg(not(windows))]
        {
            fs::write(&bin_path, binary_script).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }

        let archive_name = if cfg!(windows) {
            format!("{pkg_name}.zip")
        } else {
            format!("{pkg_name}.tar.gz")
        };
        let archive_path = rel_dir.join(&archive_name);

        #[cfg(windows)]
        {
            let tar_ok = Command::new("tar.exe")
                .args(["-a", "-c", "-f"])
                .arg(&archive_path)
                .arg("-C")
                .arg(&staging_parent)
                .arg(&pkg_name)
                .status()
                .is_ok_and(|s| s.success());
            if !tar_ok {
                let ps = Command::new("powershell")
                    .args([
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "Compress-Archive -LiteralPath $env:RATCHET_SRC -DestinationPath $env:RATCHET_ZIP -Force",
                    ])
                    .env("RATCHET_SRC", &staging)
                    .env("RATCHET_ZIP", &archive_path)
                    .status()
                    .unwrap();
                assert!(ps.success(), "Compress-Archive failed");
            }
        }
        #[cfg(not(windows))]
        {
            let st = Command::new("tar")
                .arg("-czf")
                .arg(&archive_path)
                .arg("-C")
                .arg(&staging_parent)
                .arg(&pkg_name)
                .status()
                .unwrap();
            assert!(st.success(), "tar create failed");
        }

        let bytes = fs::read(&archive_path).unwrap();
        let digest = Sha256::digest(&bytes);
        let mut hex = String::new();
        for b in digest {
            hex.push_str(&format!("{b:02x}"));
        }
        let recorded = if corrupt_sha { "0".repeat(64) } else { hex };
        fs::write(rel_dir.join("SHA256SUMS.txt"), format!("{recorded}  {archive_name}\n")).unwrap();
        fs::write(self.root.join("latest.txt"), format!("{tag}\n")).unwrap();
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        self.run_env(args, &[])
    }

    fn run_env(&self, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
        let out = Command::new(BIN)
            .args(args)
            .env("RATCHET_UPDATE_URL", format!("file://{}", self.root.display()))
            .env("RATCHET_UPDATE_TARGET", &self.target_bin)
            .env_remove("RATCHET_UPDATE_GH")
            .env_remove("RATCHET_REQUIRE_ATTESTATION")
            .envs(env.iter().copied())
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn installed_bytes(&self) -> Vec<u8> {
        fs::read(&self.target_bin).unwrap()
    }

    fn installed_text(&self) -> String {
        fs::read_to_string(&self.target_bin).unwrap()
    }

    fn no_temp_files_in_install_dir(&self) -> bool {
        let expected = binary_filename();
        fs::read_dir(&self.install_dir)
            .unwrap()
            .filter_map(Result::ok)
            .all(|e| e.file_name() == expected)
    }
}

impl Drop for Mirror {
    fn drop(&mut self) {
        if let Some(parent) = self.root.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }
}

#[test]
fn update_check_install_up_to_date_and_force() {
    let m = Mirror::new("happy");
    m.publish_release("v9.9.9", "#!/bin/sh\necho 'ratchet 9.9.9'\n", false);

    // 1. `--check --json` reports update available without replacing binary.
    let (code, stdout, stderr) = m.run(&["update", "--check", "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["version"], 1);
    assert_eq!(v["latest"], "v9.9.9");
    assert_eq!(v["target_version"], "v9.9.9");
    assert_eq!(v["update_available"], true);
    assert_eq!(v["up_to_date"], false);
    assert_eq!(v["updated"], false);
    assert!(m.installed_text().contains("0.0.1"), "check must not modify binary");

    // 2. `ratchet update --json` downloads, verifies SHA-256, sanity-checks, and swaps atomically.
    let (code, stdout, stderr) = m.run(&["update", "--json"]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["version"], 1);
    assert_eq!(v["updated"], true);
    assert_eq!(v["latest"], "v9.9.9");
    assert_eq!(v["target_version"], "v9.9.9");
    assert_eq!(v["update_available"], true);
    assert_eq!(v["up_to_date"], false);
    if cfg!(windows) {
        assert_eq!(m.installed_bytes(), fs::read(BIN).unwrap(), "binary should be replaced");
    } else {
        assert!(m.installed_text().contains("9.9.9"), "binary should be replaced");
    }
    assert!(m.no_temp_files_in_install_dir());

    // 3. When latest equals current pkg version, `ratchet update` is a no-op unless `--force`.
    // `/releases/latest` never names a prerelease, so a prerelease build
    // (`0.4.0-rc.1`) is asked for by name.
    let current_tag = format!("v{}", env!("CARGO_PKG_VERSION"));
    m.publish_release(&current_tag, "#!/bin/sh\necho 'ratchet current'\n", false);
    if cfg!(windows) {
        // Place a sentinel so we can prove no-op leaves target untouched and `--force` replaces it.
        fs::write(&m.target_bin, b"sentinel-installed-v9.9.9").unwrap();
    }
    let by_name: &[&str] = if current_tag.contains('-') { &["--version", &current_tag] } else { &[] };
    let with = |args: &[&'static str]| -> Vec<&str> { args.iter().copied().chain(by_name.iter().copied()).collect() };
    let (code, stdout, stderr) = m.run(&with(&["update", "--json"]));
    assert_eq!(code, 0, "stderr={stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["version"], 1);
    assert_eq!(v["latest"], current_tag);
    assert_eq!(v["target_version"], current_tag);
    assert_eq!(v["update_available"], false);
    assert_eq!(v["up_to_date"], true);
    assert_eq!(v["updated"], false);
    if cfg!(windows) {
        assert_eq!(m.installed_bytes(), b"sentinel-installed-v9.9.9", "no-op must keep existing binary");
    } else {
        assert!(m.installed_text().contains("9.9.9"), "no-op must keep existing binary");
    }

    let (code, stdout, stderr) = m.run(&with(&["update", "--force", "--json"]));
    assert_eq!(code, 0, "stderr={stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["version"], 1);
    assert_eq!(v["updated"], true);
    if cfg!(windows) {
        assert_eq!(m.installed_bytes(), fs::read(BIN).unwrap(), "--force must replace binary");
    } else {
        assert!(m.installed_text().contains("ratchet current"));
    }
    assert!(m.no_temp_files_in_install_dir());
}

#[test]
fn update_rejects_checksum_mismatch_and_broken_binary_without_bricking() {
    let m = Mirror::new("fail-closed");

    // 1. Checksum mismatch must fail and leave existing binary intact.
    m.publish_release("v9.9.9", "#!/bin/sh\necho 'ratchet 9.9.9'\n", true);
    let (code, _, stderr) = m.run(&["update"]);
    assert_ne!(code, 0);
    assert!(stderr.contains("checksum mismatch"), "{stderr}");
    assert!(m.installed_text().contains("0.0.1"), "checksum mismatch must not touch binary");
    assert!(m.no_temp_files_in_install_dir());

    // 2. Binary that fails `--version` sanity check must abort and clean up staged file.
    m.publish_release("v9.9.8", "#!/bin/sh\nexit 1\n", false);
    let (code, _, stderr) = m.run(&["update", "--version", "v9.9.8"]);
    assert_ne!(code, 0);
    assert!(
        stderr.contains("sanity check") || (cfg!(windows) && stderr.contains("verifying staged binary")),
        "{stderr}"
    );
    assert!(m.installed_text().contains("0.0.1"), "broken binary must not replace live binary");
    assert!(m.no_temp_files_in_install_dir());

    // 3. Invalid tag with path traversal is rejected before touching mirror.
    let (code, _, stderr) = m.run(&["update", "--version", "../evil"]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid release tag"), "{stderr}");
    assert!(Path::new(&m.target_bin).exists());
}

/// The attestation step, with a `gh` that answers as the test says: an
/// archive `gh` accepts is installed, one it refuses is not, and a check
/// that did not happen is said to not have happened.
#[cfg(unix)]
#[test]
fn update_installs_what_gh_verifies_and_stops_at_what_it_refuses() {
    use std::os::unix::fs::PermissionsExt;
    let m = Mirror::new("attestation");
    m.publish_release("v9.9.9", "#!/bin/sh\necho 'ratchet 9.9.9'\n", false);
    let gh = m.root.join("fake-gh");
    let log = m.root.join("gh.log");
    fs::write(
        &gh,
        "#!/bin/sh\ncase \"$*\" in *--help*) exit 0 ;; esac\nprintf '%s\\n' \"$*\" >> \"$GH_LOG\"\n\
         [ \"$FAKE_GH_EXIT\" = 0 ] || echo 'Error: HTTP 404: Not Found' >&2\nexit \"$FAKE_GH_EXIT\"\n",
    )
    .unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
    let (gh, log_path) = (gh.to_str().unwrap().to_owned(), log.to_str().unwrap().to_owned());
    let with = |exit: &'static str| [("RATCHET_UPDATE_GH", gh.clone()), ("GH_LOG", log_path.clone()), ("FAKE_GH_EXIT", exit.to_owned())];
    let run = |args: &[&str], env: &[(&str, String)]| {
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        m.run_env(args, &env)
    };

    // Refused: nothing is installed, and the message says what to do.
    let (code, stdout, stderr) = run(&["update", "--json"], &with("1"));
    assert_ne!(code, 0, "stdout={stdout}");
    assert!(stderr.contains("could not be verified") && stderr.contains("HTTP 404") && stderr.contains("--skip-attestation"), "{stderr}");
    assert!(m.installed_text().contains("0.0.1"), "a refused archive must not be installed");
    assert!(m.no_temp_files_in_install_dir());
    let asked = fs::read_to_string(&log).unwrap();
    let target = current_target();
    assert!(asked.starts_with("attestation verify /") && asked.contains(&format!("ratchet-v9.9.9-{target}.tar.gz --repo itsthecsguy/ratchet --hostname github.com --signer-workflow itsthecsguy/ratchet/.github/workflows/release.yml --source-ref refs/tags/v9.9.9")), "{asked}");

    // The same refusal with --skip-attestation: installed, gh not asked, and the result says so.
    fs::remove_file(&log).unwrap();
    let (code, stdout, stderr) = run(&["update", "--json", "--skip-attestation"], &with("1"));
    assert_eq!(code, 0, "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!((v["updated"].clone(), v["attestation"].clone(), v["attestation_detail"].clone()), (true.into(), "not_checked".into(), "--skip-attestation".into()));
    assert!(!log.exists(), "gh must not be asked");
    assert!(m.installed_text().contains("9.9.9"));

    // Accepted.
    let (code, stdout, stderr) = run(&["update", "--json", "--force", "--version", "v9.9.9"], &with("0"));
    assert_eq!(code, 0, "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!((v["updated"].clone(), v["attestation"].clone(), v["attestation_detail"].clone()), (true.into(), "verified".into(), Value::Null));
    let (code, stdout, _) = run(&["update", "--force", "--version", "v9.9.9"], &with("0"));
    assert_eq!(code, 0);
    assert!(stdout.contains("Verified: SHA-256, and the build provenance attestation"), "{stdout}");

    // Not signed in, and no gh at all: installed on the checksum, and said.
    let (code, stdout, stderr) = run(&["update", "--force", "--version", "v9.9.9"], &with("4"));
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("Build provenance not checked: `gh` is not signed in"), "{stdout}");
    let (code, stdout, stderr) = run(&["update", "--json", "--force", "--version", "v9.9.9"], &[("RATCHET_UPDATE_GH", String::new())]);
    assert_eq!(code, 0, "{stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!((v["attestation"].clone(), v["attestation_detail"].clone()), ("not_checked".into(), "`gh` is not installed".into()));

    // A mirror with no gh named: nothing to ask, as in the other tests here.
    let (code, stdout, _) = m.run(&["update", "--force", "--version", "v9.9.9"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("not a release of the official repository"), "{stdout}");
}

/// RATCHET_REQUIRE_ATTESTATION=1 makes `ratchet update` install only what
/// `gh` verified, as it does for both installers: signed out, no `gh`, or
/// `--skip-attestation` install nothing and say why.
#[cfg(unix)]
#[test]
fn update_with_require_attestation_installs_only_what_gh_verified() {
    use std::os::unix::fs::PermissionsExt;
    let m = Mirror::new("require-attestation");
    m.publish_release("v9.9.9", "#!/bin/sh\necho 'ratchet 9.9.9'\n", false);
    let gh = m.root.join("fake-gh");
    fs::write(&gh, "#!/bin/sh\ncase \"$*\" in *--help*) exit 0 ;; esac\nexit \"$FAKE_GH_EXIT\"\n").unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
    let gh = gh.to_str().unwrap();

    for (args, env, why) in [
        (&["update"][..], &[("RATCHET_UPDATE_GH", gh), ("FAKE_GH_EXIT", "4")][..], "`gh` is not signed in"),
        (&["update", "--json"][..], &[("RATCHET_UPDATE_GH", gh), ("FAKE_GH_EXIT", "4")][..], "`gh` is not signed in"),
        (&["update"][..], &[("RATCHET_UPDATE_GH", "")][..], "`gh` is not installed"),
        (&["update", "--skip-attestation"][..], &[("RATCHET_UPDATE_GH", gh), ("FAKE_GH_EXIT", "0")][..], "--skip-attestation"),
        (&["update"][..], &[][..], "not a release of the official repository"),
    ] {
        let env: Vec<(&str, &str)> = env.iter().copied().chain([("RATCHET_REQUIRE_ATTESTATION", "1")]).collect();
        let (code, stdout, stderr) = m.run_env(args, &env);
        assert_ne!(code, 0, "{args:?} {env:?}: stdout={stdout}");
        assert!(
            stderr.contains(&format!("was not checked: {why}")) && stderr.contains("Nothing was installed: RATCHET_REQUIRE_ATTESTATION is set"),
            "{args:?} {env:?}: {stderr}"
        );
        assert!(!stdout.contains("Verified: SHA-256") && !stdout.contains("\"updated\""), "{args:?}: {stdout}");
        assert!(m.installed_text().contains("0.0.1"), "{args:?} {env:?} installed");
        assert!(m.no_temp_files_in_install_dir());
    }

    // Verified: installed, as without the variable.
    let (code, stdout, stderr) = m.run_env(&["update"], &[("RATCHET_UPDATE_GH", gh), ("FAKE_GH_EXIT", "0"), ("RATCHET_REQUIRE_ATTESTATION", "1")]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("Verified: SHA-256, and the build provenance attestation"), "{stdout}");
    assert!(m.installed_text().contains("9.9.9"));
}

/// `/releases/latest` never names a prerelease. If it ever does (a
/// prerelease published as a release), plain `update` does not move to it;
/// asked for by `--version`, it is installed like any other release.
#[test]
fn update_moves_to_a_prerelease_only_when_asked_for_by_version() {
    let m = Mirror::new("prerelease");
    m.publish_release("v9.9.9-rc.1", "#!/bin/sh\necho 'ratchet 9.9.9-rc.1'\n", false);

    for args in [&["update", "--check"][..], &["update", "--check", "--json"], &["update"], &["update", "--json"]] {
        let (code, stdout, stderr) = m.run(args);
        assert_ne!(code, 0, "{args:?} stdout={stdout}");
        assert!(
            stderr.contains("v9.9.9-rc.1, a prerelease") && stderr.contains("--version v9.9.9-rc.1"),
            "{args:?} stderr={stderr}"
        );
        assert!(m.installed_text().contains("0.0.1"), "{args:?} must not replace the binary");
    }
    assert!(m.no_temp_files_in_install_dir());

    let (code, stdout, stderr) = m.run(&["update", "--json", "--version", "v9.9.9-rc.1"]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!((v["updated"].clone(), v["target_version"].clone()), (true.into(), "v9.9.9-rc.1".into()));
    if !cfg!(windows) {
        assert!(m.installed_text().contains("9.9.9-rc.1"), "--version must install the prerelease");
    }
}
