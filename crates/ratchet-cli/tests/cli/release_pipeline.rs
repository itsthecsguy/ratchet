//! The way from a tag to an installed `ratchet`: `.github/workflows/release.yml`,
//! the Homebrew formula renderer, `scripts/install.sh`, and the Install step
//! of the workflow `ratchet ci init` writes.
//!
//! The shell parts run against a fake GitHub: a `curl` that serves files
//! from a directory and a `gh` that verifies an attestation only when it has
//! a token, as a real one on a GitHub-hosted runner does.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(unix)]
use crate::common::write_executable;
use crate::common::{ratchet, Out, ScratchDir};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf()
}

fn release_yml() -> String {
    // Git may check out the workflow with CRLF on Windows.
    fs::read_to_string(workspace_root().join(".github/workflows/release.yml")).unwrap().replace("\r\n", "\n")
}

/// One job of a workflow, from `  <name>:` to the next job.
fn job<'a>(yml: &'a str, name: &str) -> &'a str {
    let start = yml.find(&format!("\n  {name}:\n")).unwrap_or_else(|| panic!("no job `{name}`")) + 1;
    let rest = &yml[start..];
    let mut end = rest.len();
    let mut offset = 0;
    for (n, line) in rest.split_inclusive('\n').enumerate() {
        if n > 0 && line.starts_with("  ") && !line.starts_with("   ") && line.trim_end().ends_with(':') {
            end = offset;
            break;
        }
        offset += line.len();
    }
    &rest[..end]
}

/// The step `- name: <name>` of a job (steps at six spaces, their keys at eight).
fn step<'a>(job: &'a str, name: &str) -> &'a str {
    let start = job.find(&format!("      - name: {name}\n")).unwrap_or_else(|| panic!("no step `{name}`"));
    let rest = &job[start..];
    let mut end = rest.len();
    let mut offset = 0;
    for (n, line) in rest.split_inclusive('\n').enumerate() {
        let indent = line.len() - line.trim_start().len();
        let blank = line.trim().is_empty();
        if n > 0 && !blank && (indent < 8 || line.starts_with("      - ")) {
            end = offset;
            break;
        }
        offset += line.len();
    }
    &rest[..end]
}

/// The value of a key of a step (`if`, `shell`, ...).
fn step_key<'a>(step: &'a str, key: &str) -> Option<&'a str> {
    step.lines().find_map(|line| line.strip_prefix(&format!("        {key}: ")))
}

/// The `env:` of a step, with GitHub's `${{ github.token }}` filled in.
fn step_env(step: &str) -> Vec<(String, String)> {
    let mut env = Vec::new();
    let mut inside = false;
    for line in step.lines() {
        if line == "        env:" {
            inside = true;
            continue;
        }
        if inside {
            let Some(entry) = line.strip_prefix("          ").filter(|e| !e.starts_with(' ')) else { break };
            let (key, value) = entry.split_once(": ").unwrap();
            let value = value.trim_matches('"').replace("${{ github.token }}", "fixture-token");
            env.push((key.to_owned(), value));
        }
    }
    env
}

/// The `run: |` script of a step, without its indentation.
#[cfg(unix)]
fn step_run(step: &str) -> String {
    let mut script = String::new();
    let mut inside = false;
    for line in step.lines() {
        if line == "        run: |" {
            inside = true;
            continue;
        }
        if inside {
            if line.trim().is_empty() {
                script.push('\n');
                continue;
            }
            let Some(body) = line.strip_prefix("          ") else { break };
            script.push_str(body);
            script.push('\n');
        }
    }
    assert!(!script.trim().is_empty(), "no run block in:\n{step}");
    script
}

fn scratch(name: &str) -> ScratchDir {
    ScratchDir::new("pipeline", name)
}

fn output(cmd: &mut Command) -> Out {
    Out::from_output(cmd.output().unwrap())
}

/// `releases/latest` answers with the tag in `serve/latest`; the raw
/// installer and release assets come from `serve/raw/...` and
/// `serve/releases/download/...`; anything else fails as curl would.
#[cfg(unix)]
const FAKE_CURL: &str = r#"#!/bin/sh
out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -w) shift 2 ;;
    https://*) url="$1"; shift ;;
    *) shift ;;
  esac
done
printf '%s\n' "$url" >> "$FAKE_ROOT/curl.log"
case "$url" in
  https://github.com/itsthecsguy/ratchet/releases/latest)
    [ -f "$FAKE_ROOT/serve/latest" ] || exit 22
    printf 'https://github.com/itsthecsguy/ratchet/releases/tag/%s' "$(cat "$FAKE_ROOT/serve/latest")"
    exit 0 ;;
  https://raw.githubusercontent.com/itsthecsguy/ratchet/*)
    src="$FAKE_ROOT/serve/raw/${url#https://raw.githubusercontent.com/itsthecsguy/ratchet/}" ;;
  https://github.com/itsthecsguy/ratchet/releases/download/*)
    src="$FAKE_ROOT/serve/${url#https://github.com/itsthecsguy/ratchet/}" ;;
  *) echo "curl: (6) not served by the fixture: $url" >&2; exit 6 ;;
esac
[ -f "$src" ] || { echo "curl: (22) The requested URL returned error: 404" >&2; exit 22; }
if [ -n "$out" ]; then cp "$src" "$out"; else cat "$src"; fi
"#;

/// Without a token `gh` exits 4 before it asks anything, as a signed-out
/// `gh` on a runner does; with one it accepts the attestation, unless the
/// file `gh-outage` says the attestation service is down.
/// FAKE_GH_OLD=1 is a `gh` with no `attestation verify`.
#[cfg(unix)]
const FAKE_GH: &str = r#"#!/bin/sh
case "$*" in *--help*) [ -z "${FAKE_GH_OLD:-}" ] || exit 1; exit 0 ;; esac
printf '%s\n' "$*" >> "$FAKE_ROOT/gh.log"
if [ -z "${GH_TOKEN:-}${GITHUB_TOKEN:-}" ]; then
  echo 'To get started with GitHub CLI, please run:  gh auth login' >&2
  exit 4
fi
if [ -f "$FAKE_ROOT/gh-outage" ]; then
  echo 'error creating Sigstore verifier: no valid Sigstore verifiers could be initialized' >&2
  exit 1
fi
exit 0
"#;

#[cfg(unix)]
struct FakeGitHub {
    root: PathBuf,
    _scratch: ScratchDir,
}

#[cfg(unix)]
impl FakeGitHub {
    fn new(name: &str) -> Self {
        let scratch = scratch(name);
        let root = scratch.path.clone();
        write_executable(&root.join("fakebin/curl"), FAKE_CURL);
        write_executable(&root.join("fakebin/gh"), FAKE_GH);
        fs::create_dir_all(root.join("home")).unwrap();
        fs::create_dir_all(root.join("runner-temp")).unwrap();
        Self { root, _scratch: scratch }
    }

    fn target() -> &'static str {
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
            ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
            ("macos", "aarch64") => "aarch64-apple-darwin",
            ("macos", "x86_64") => "x86_64-apple-darwin",
            (os, arch) => panic!("unsupported test platform {os}/{arch}"),
        }
    }

    /// The installer of this checkout, served at `tag` as raw.githubusercontent.com does.
    fn serve_installer(&self, tag: &str) {
        let dest = self.root.join(format!("serve/raw/{tag}/scripts/install.sh"));
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::copy(workspace_root().join("scripts/install.sh"), dest).unwrap();
    }

    /// A release `tag` whose `ratchet` prints `ratchet <version> (fixture)`.
    fn publish(&self, tag: &str) {
        use sha2::{Digest, Sha256};
        let pkg = format!("ratchet-{tag}-{}", Self::target());
        let staging = self.root.join("staging");
        write_executable(
            &staging.join(&pkg).join("ratchet"),
            &format!("#!/bin/sh\necho 'ratchet {} (fixture)'\n", tag.trim_start_matches('v')),
        );
        let dir = self.root.join(format!("serve/releases/download/{tag}"));
        fs::create_dir_all(&dir).unwrap();
        let archive = dir.join(format!("{pkg}.tar.gz"));
        let tar = Command::new("tar").arg("-czf").arg(&archive).arg("-C").arg(&staging).arg(&pkg).status().unwrap();
        assert!(tar.success());
        let digest = Sha256::digest(fs::read(&archive).unwrap());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        fs::write(dir.join("SHA256SUMS.txt"), format!("{hex}  {pkg}.tar.gz\n")).unwrap();
    }

    fn set_latest(&self, tag: &str) {
        fs::write(self.root.join("serve/latest"), tag).unwrap();
    }

    fn runner_temp(&self) -> PathBuf {
        self.root.join("runner-temp")
    }

    fn github_path(&self) -> PathBuf {
        self.root.join("GITHUB_PATH")
    }

    fn log(&self, name: &str) -> String {
        fs::read_to_string(self.root.join(name)).unwrap_or_default()
    }

    /// PATH with `first` (a planted `ratchet`, say) and the fakes ahead of
    /// the system's tools.
    fn path(&self, first: Option<&Path>) -> String {
        let mut dirs: Vec<String> = first.iter().map(|p| p.display().to_string()).collect();
        dirs.push(self.root.join("fakebin").display().to_string());
        dirs.push(std::env::var("PATH").unwrap_or_default());
        dirs.join(":")
    }

    /// `program args` with nothing of this process's environment but PATH and
    /// TMPDIR, so a token of the machine running the tests is not `gh`'s.
    fn run(&self, path: &str, program: &str, args: &[&str], env: &[(String, String)]) -> Out {
        output(
            Command::new(program)
                .args(args)
                .current_dir(&self.root)
                .env_clear()
                .env("PATH", path)
                .envs(std::env::var_os("TMPDIR").map(|dir| ("TMPDIR", dir)))
                .env("HOME", self.root.join("home"))
                .env("FAKE_ROOT", &self.root)
                .env("RUNNER_TEMP", self.runner_temp())
                .env("GITHUB_PATH", self.github_path())
                .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str()))),
        )
    }

    fn install_sh(&self, env: &[(&str, &str)]) -> Out {
        let env: Vec<(String, String)> = env.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        let script = workspace_root().join("scripts/install.sh");
        self.run(&self.path(None), "sh", &[script.to_str().unwrap()], &env)
    }
}

// ---------------------------------------------------------------------------
// The workflow `ratchet ci init` writes.

fn ci_template() -> String {
    let dir = scratch("ci-home");
    let out = output(&mut ratchet(&dir.path, &dir.path, &["ci", "init", "--print"]));
    assert_eq!(out.code, 0, "{}", out.stderr);
    out.stdout
}

/// The Install step as GitHub runs it: its `env:`, its script under the
/// default shell (`bash -e`), and then a later step with GITHUB_PATH in
/// front of PATH.
#[cfg(unix)]
fn run_install_step(gh: &FakeGitHub, template: &str, planted: Option<&Path>, without: &[&str]) -> (Out, String) {
    let install = step(template, "Install ratchet");
    assert_eq!(step_key(install, "shell"), None, "this test runs the step under the default shell:\n{install}");
    let env: Vec<(String, String)> =
        step_env(install).into_iter().filter(|(k, _)| !without.contains(&k.as_str())).collect();
    fs::write(gh.root.join("step.sh"), step_run(install)).unwrap();
    let _ = fs::remove_file(gh.github_path());
    let path = gh.path(planted);
    let out = gh.run(&path, "bash", &["-e", "step.sh"], &env);

    // GitHub puts each GITHUB_PATH line in front of PATH for the later steps.
    let mut later_path: Vec<String> = gh.log("GITHUB_PATH").lines().rev().map(str::to_owned).collect();
    later_path.push(path);
    let next = gh.run(&later_path.join(":"), "bash", &["-e", "-c", "ratchet --version"], &[]);
    (out, next.stdout + &next.stderr)
}

#[cfg(unix)]
fn pinned_tag() -> String {
    format!("v{}", env!("CARGO_PKG_VERSION"))
}

/// The pinned release is installed into the job's own directory even when a
/// `ratchet` is already on PATH, the step gives `gh` the job's token so the
/// build provenance is verified, and the later steps run what was installed.
#[cfg(unix)]
#[test]
fn ci_init_installs_the_pinned_release_with_verified_provenance_over_a_ratchet_on_path() {
    let template = ci_template();
    let gh = FakeGitHub::new("ci-install");
    let tag = pinned_tag();
    gh.serve_installer(&tag);
    gh.publish(&tag);
    let planted = gh.root.join("planted");
    write_executable(&planted.join("ratchet"), "#!/bin/sh\necho 'ratchet 0.1.7 (left on the runner)'\n");

    let (out, next) = run_install_step(&gh, &template, Some(&planted), &[]);
    assert_eq!(out.code, 0, "stdout={}\nstderr={}", out.stdout, out.stderr);
    assert!(
        out.stdout.contains(&format!("Verified: SHA-256, and the build provenance attestation (release workflow of itsthecsguy/ratchet at {tag})")),
        "{}",
        out.stdout
    );
    assert!(gh.log("gh.log").contains(&format!("--source-ref refs/tags/{tag}")), "{}", gh.log("gh.log"));
    let bin_dir = gh.runner_temp().join("ratchet-bin");
    assert!(bin_dir.join("ratchet").is_file(), "nothing installed in the job's directory");
    assert_eq!(gh.log("GITHUB_PATH"), format!("{}\n", bin_dir.display()));
    let version = tag.trim_start_matches('v');
    assert!(next.contains(&format!("ratchet {version} (fixture)")) && !next.contains("left on the runner"), "{next}");
}

/// Without a token `gh` cannot check the build provenance, and the step
/// fails instead of installing on the checksum alone. So does a download of
/// the installer that fails.
#[cfg(unix)]
#[test]
fn ci_init_install_step_fails_when_provenance_or_the_installer_cannot_be_had() {
    let template = ci_template();
    let gh = FakeGitHub::new("ci-install-fails");
    let tag = pinned_tag();
    gh.publish(&tag);

    // The installer is not there to download.
    let (out, _) = run_install_step(&gh, &template, None, &[]);
    assert_ne!(out.code, 0, "stdout={}\nstderr={}", out.stdout, out.stderr);
    assert!(!gh.runner_temp().join("ratchet-bin/ratchet").exists());
    assert_eq!(gh.log("GITHUB_PATH"), "");

    // gh signed out.
    gh.serve_installer(&tag);
    let (out, next) = run_install_step(&gh, &template, None, &["GH_TOKEN"]);
    assert_ne!(out.code, 0, "stdout={}\nstderr={}", out.stdout, out.stderr);
    assert!(
        out.stderr.contains("was not checked: `gh` is not signed in") && out.stderr.contains("RATCHET_REQUIRE_ATTESTATION is set"),
        "{}",
        out.stderr
    );
    assert!(!gh.runner_temp().join("ratchet-bin/ratchet").exists(), "installed without a verified provenance");
    assert!(!next.contains("(fixture)"), "{next}");
}

/// The way on with the checksum alone when the attestation cannot be
/// checked (an outage, a runner without `gh`) is to replace
/// RATCHET_REQUIRE_ATTESTATION with RATCHET_SKIP_ATTESTATION: with the
/// token still there `gh` is signed in, and an outage fails the step
/// whether RATCHET_REQUIRE_ATTESTATION is set or not. GUIDE.md says so.
#[cfg(unix)]
#[test]
fn ci_init_install_step_goes_on_with_the_checksum_only_when_skip_replaces_require() {
    let template = ci_template();
    let require = "RATCHET_REQUIRE_ATTESTATION: \"1\"";
    assert_eq!(template.matches(require).count(), 1, "{template}");
    let gh = FakeGitHub::new("ci-install-outage");
    let tag = pinned_tag();
    gh.serve_installer(&tag);
    gh.publish(&tag);
    fs::write(gh.root.join("gh-outage"), "").unwrap();
    let installed = gh.runner_temp().join("ratchet-bin/ratchet");

    // As written, and with the line removed: the outage fails the step.
    for (what, written) in [("as written", template.clone()), ("without the line", template.replace(&format!("          {require}\n"), ""))] {
        let (out, _) = run_install_step(&gh, &written, None, &[]);
        assert_ne!(out.code, 0, "{what}: stdout={}\nstderr={}", out.stdout, out.stderr);
        assert!(out.stderr.contains("could not be verified") && out.stderr.contains("Sigstore"), "{what}: {}", out.stderr);
        assert!(!installed.exists(), "{what}: installed");
    }

    // Replaced by RATCHET_SKIP_ATTESTATION: installed on the checksum, and said.
    let skip = template.replace(require, "RATCHET_SKIP_ATTESTATION: \"1\"");
    let (out, next) = run_install_step(&gh, &skip, None, &[]);
    assert_eq!(out.code, 0, "stdout={}\nstderr={}", out.stdout, out.stderr);
    assert!(out.stdout.contains("Build provenance not checked: RATCHET_SKIP_ATTESTATION is set"), "{}", out.stdout);
    assert!(next.contains("(fixture)"), "{next}");

    let guide = fs::read_to_string(workspace_root().join("docs/GUIDE.md")).unwrap();
    assert!(
        guide.contains("replace the `RATCHET_REQUIRE_ATTESTATION` line with `RATCHET_SKIP_ATTESTATION: \"1\"`"),
        "GUIDE.md does not give the way on with the checksum alone"
    );
}

/// The template's permissions are the two that reading and verifying need,
/// and the token goes to the two steps that talk to GitHub, installing and
/// fetching: the others read or run what is in the pull request.
#[test]
fn ci_init_gives_the_token_to_the_install_and_fetch_steps_only() {
    let template = ci_template();
    let before_jobs = template.split("\njobs:\n").next().unwrap();
    assert!(before_jobs.ends_with("permissions:\n  contents: read\n  attestations: read\n"), "{template}");
    let install = step(&template, "Install ratchet");
    let env = step_env(install);
    assert!(env.iter().any(|(k, v)| k == "GH_TOKEN" && v == "fixture-token"), "{install}");
    assert!(env.iter().any(|(k, v)| k == "RATCHET_REQUIRE_ATTESTATION" && v == "1"), "{install}");
    let fetch = step(&template, "Fetch the base of the pull request");
    assert!(step_env(fetch).iter().any(|(k, v)| k == "GH_TOKEN" && v == "fixture-token"), "{fetch}");
    assert!(fetch.trim_end().ends_with("        run: ratchet ci fetch"), "{fetch}");
    assert_eq!(template.matches("GH_TOKEN: ").count(), 2, "{template}");
    assert_eq!(template.matches("github.token").count(), 2, "{template}");
    assert!(!template.contains("command -v ratchet"), "{template}");
}

/// The checkout leaves the job's token out of the workspace's git config,
/// where the later steps, which read the files of the pull request, could
/// find it. `check --ci` needs the base branch in the clone and nothing
/// else, whoever fetched it, and never asks the remote itself.
#[cfg(unix)]
#[test]
fn ci_init_checkout_keeps_no_credentials_and_check_ci_needs_no_fetch() {
    let template = ci_template();
    let steps = template.split("    steps:\n").nth(1).unwrap();
    let checkout = steps.split("\n\n").next().unwrap();
    assert!(checkout.starts_with("      - uses: actions/checkout@"), "{checkout}");
    assert!(checkout.ends_with("        with:\n          fetch-depth: 2\n          persist-credentials: false"), "{checkout}");

    // The base branch is there as `origin/main`. The remote is then out of reach.
    use crate::common::git;

    let scratch = scratch("ci-no-fetch");
    let dir = &scratch.path;
    let upstream = dir.join("upstream");
    fs::create_dir_all(&upstream).unwrap();
    git(&upstream, &["init", "-q", "-b", "main"]);
    let rule = "# Agents\n\n## no-local-publish\n\nNever publish by hand.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: cargo publish *\nok: cargo build\nbad: cargo publish -p x\n```\n";
    fs::write(upstream.join("AGENTS.md"), rule).unwrap();
    git(&upstream, &["add", "AGENTS.md"]);
    git(&upstream, &["commit", "-q", "-m", "base"]);
    git(&upstream, &["checkout", "-q", "-b", "feature"]);
    fs::write(upstream.join("notes.txt"), "a change\n").unwrap();
    git(&upstream, &["add", "notes.txt"]);
    git(&upstream, &["commit", "-q", "-m", "change"]);
    let work = dir.join("work");
    git(dir, &["clone", "-q", "--branch", "feature", upstream.to_str().unwrap(), work.to_str().unwrap()]);
    git(&work, &["remote", "set-url", "origin", dir.join("gone.git").to_str().unwrap()]);
    fs::remove_dir_all(&upstream).unwrap();

    let out = output(ratchet(dir, &work, &["check", "--ci"]).env("GIT_TERMINAL_PROMPT", "0").env("GITHUB_BASE_REF", "main"));
    assert_eq!(out.code, 0, "stdout={}\nstderr={}", out.stdout, out.stderr);
    assert!(out.stdout.contains("origin/main"), "{}", out.stdout);
}

// ---------------------------------------------------------------------------
// scripts/install.sh

/// RATCHET_REQUIRE_ATTESTATION installs an archive only once `gh` has
/// verified it; without it, an install `gh` could not check goes on as before.
#[cfg(unix)]
#[test]
fn install_sh_with_require_attestation_installs_only_what_gh_verified() {
    let gh = FakeGitHub::new("install-require");
    gh.publish("v9.9.9");
    let dir = gh.root.join("bin");
    let dir_s = dir.to_str().unwrap().to_owned();
    let installed = dir.join("ratchet");
    let base = [("RATCHET_VERSION", "v9.9.9"), ("RATCHET_INSTALL_DIR", dir_s.as_str())];
    let with = |extra: &[(&'static str, &'static str)]| -> Vec<(&str, &str)> { base.iter().chain(extra).copied().collect() };

    for (extra, why) in [
        (&[("RATCHET_REQUIRE_ATTESTATION", "1")][..], "`gh` is not signed in"),
        (&[("RATCHET_REQUIRE_ATTESTATION", "1"), ("GH_TOKEN", "t"), ("FAKE_GH_OLD", "1")][..], "this `gh` has no `attestation verify`"),
        (&[("RATCHET_REQUIRE_ATTESTATION", "1"), ("GH_TOKEN", "t"), ("RATCHET_SKIP_ATTESTATION", "1")][..], "RATCHET_SKIP_ATTESTATION is set"),
    ] {
        let out = gh.install_sh(&with(extra));
        assert_ne!(out.code, 0, "{extra:?}: {}", out.stdout);
        assert!(
            out.stderr.contains(&format!("was not checked: {why}")) && out.stderr.contains("Nothing was installed: RATCHET_REQUIRE_ATTESTATION is set"),
            "{extra:?}: {}",
            out.stderr
        );
        assert!(!installed.exists(), "{extra:?} installed");
    }

    // Unchanged without it: signed out installs on the checksum, and says so.
    let out = gh.install_sh(&with(&[]));
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("Build provenance not checked: `gh` is not signed in"), "{}", out.stdout);
    fs::remove_file(&installed).unwrap();

    let out = gh.install_sh(&with(&[("RATCHET_REQUIRE_ATTESTATION", "1"), ("GH_TOKEN", "t")]));
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("and the build provenance attestation"), "{}", out.stdout);
    assert!(installed.is_file());
}

/// scripts/install.ps1 reads `gh`'s answer from `$LASTEXITCODE`, which
/// keeps the exit code of the last native command that ran: the
/// `--help` probe's 0. It is reset to a code that neither verifies (0)
/// nor counts as signed out (4) right before `gh attestation verify`, so
/// a `gh` that did not run is not taken for one that verified, as
/// install.sh starts GH_CODE at 0 and sets it from the call it makes.
/// (No PowerShell runs here: ci.yml runs the script on Windows.)
#[test]
fn install_ps1_reads_the_exit_code_of_the_verify_call_and_no_other() {
    let ps1 = fs::read_to_string(workspace_root().join("scripts/install.ps1")).unwrap();
    let verify = ps1.find("& gh attestation verify $ArchivePath").expect("the verify call");
    let probe = ps1.find("& gh attestation verify --help").expect("the --help probe");
    let reset = ps1[..verify].rfind("$global:LASTEXITCODE = ").expect("an exit code reset before the verify call");
    assert!(probe < reset, "the reset comes after the --help probe");
    let between = &ps1[reset..verify];
    assert_eq!(between.matches('&').count(), 0, "no other command between the reset and the call:\n{between}");
    let value: i32 = between["$global:LASTEXITCODE = ".len()..].split_whitespace().next().unwrap().parse().unwrap();
    assert!(value != 0 && value != 4, "{value} lets an install go on");
    let after = &ps1[verify..];
    let line_end = after.find('\n').unwrap();
    assert!(after[line_end + 1..].trim_start().starts_with("$GhCode = $LASTEXITCODE"), "{}", &after[..200.min(after.len())]);
    // The script never assigns the variable in its own scope, which would
    // hide the one PowerShell sets.
    for line in ps1.lines() {
        let t = line.trim_start();
        assert!(!t.starts_with("$LASTEXITCODE =") && !t.starts_with("$script:LASTEXITCODE"), "{line}");
    }
}

/// `releases/latest` never names a prerelease; if it did, the installer
/// would not take it unless RATCHET_VERSION names it.
#[cfg(unix)]
#[test]
fn install_sh_takes_a_prerelease_only_when_asked_for_by_version() {
    let gh = FakeGitHub::new("install-prerelease");
    let dir = gh.root.join("bin");
    let dir_s = dir.to_str().unwrap();
    gh.publish("v9.9.9");
    gh.publish("v9.9.10-rc.1");

    gh.set_latest("v9.9.10-rc.1");
    let out = gh.install_sh(&[("RATCHET_INSTALL_DIR", dir_s), ("GH_TOKEN", "t")]);
    assert_ne!(out.code, 0, "{}", out.stdout);
    assert!(out.stderr.contains("v9.9.10-rc.1, a prerelease") && out.stderr.contains("RATCHET_VERSION=v9.9.10-rc.1"), "{}", out.stderr);
    assert!(!gh.log("curl.log").contains("/download/"), "{}", gh.log("curl.log"));
    assert!(!dir.join("ratchet").exists());

    let out = gh.install_sh(&[("RATCHET_INSTALL_DIR", dir_s), ("GH_TOKEN", "t"), ("RATCHET_VERSION", "v9.9.10-rc.1")]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("Installed ratchet v9.9.10-rc.1"), "{}", out.stdout);

    gh.set_latest("v9.9.9");
    let out = gh.install_sh(&[("RATCHET_INSTALL_DIR", dir_s), ("GH_TOKEN", "t")]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("Installed ratchet v9.9.9 "), "{}", out.stdout);
}

// ---------------------------------------------------------------------------
// The release workflow and the Homebrew formula.

/// A prerelease tag is published as a GitHub prerelease, never Latest; a
/// release tag as before. The publish step stops if preflight said neither.
#[cfg(unix)]
#[test]
fn a_prerelease_tag_makes_a_github_prerelease_that_is_not_latest() {
    let yml = release_yml();
    let preflight = job(&yml, "preflight");
    assert!(preflight.contains("    outputs:\n      prerelease: ${{ steps.kind.outputs.prerelease }}\n"), "{preflight}");
    let kind = step(preflight, "Tell a prerelease tag from a release tag");
    assert!(kind.contains("        id: kind\n"), "{kind}");
    let publish = job(&yml, "publish");
    assert!(publish.contains("    needs: [preflight, build]\n"), "{publish}");
    let create = step(publish, "Create GitHub Release");
    assert!(step_env(create).contains(&("PRERELEASE".to_owned(), "${{ needs.preflight.outputs.prerelease }}".to_owned())), "{create}");

    let scratch = scratch("release-steps");
    let dir = &scratch.path;
    write_executable(&dir.join("bin/gh"), "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$GH_LOG\"\n");
    fs::write(dir.join("kind.sh"), step_run(kind)).unwrap();
    fs::write(dir.join("create.sh"), step_run(create)).unwrap();
    let path = format!("{}:{}", dir.join("bin").display(), std::env::var("PATH").unwrap_or_default());
    let bash = |script: &str, env: &[(&str, &str)]| {
        let _ = fs::remove_file(dir.join("out"));
        let _ = fs::remove_file(dir.join("gh.log"));
        let out = output(
            Command::new("bash")
                .args(["-e", script])
                .current_dir(dir)
                .env_clear()
                .env("PATH", &path)
                .env("GITHUB_OUTPUT", dir.join("out"))
                .env("GH_LOG", dir.join("gh.log"))
                .envs(env.iter().copied()),
        );
        (out, fs::read_to_string(dir.join("out")).unwrap_or_default(), fs::read_to_string(dir.join("gh.log")).unwrap_or_default())
    };

    for (tag, expected) in [("v0.4.0-rc.1", "true"), ("v0.4.0", "false"), ("v0.4.0+build.1", "false"), ("v1.0.0-beta+exp", "true")] {
        let (out, written, _) = bash("kind.sh", &[("RELEASE_TAG", tag)]);
        assert_eq!(out.code, 0, "{}", out.stderr);
        assert_eq!(written, format!("prerelease={expected}\n"), "{tag}");
    }

    let (out, _, asked) = bash("create.sh", &[("PRERELEASE", "true"), ("GITHUB_REF_NAME", "v0.4.0-rc.1")]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(asked.starts_with("release create v0.4.0-rc.1 ") && asked.trim_end().ends_with("--generate-notes --prerelease --latest=false"), "{asked}");

    let (out, _, asked) = bash("create.sh", &[("PRERELEASE", "false"), ("GITHUB_REF_NAME", "v0.4.0")]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(asked.trim_end().ends_with("--generate-notes") && !asked.contains("--prerelease") && !asked.contains("--latest"), "{asked}");

    let (out, _, asked) = bash("create.sh", &[("PRERELEASE", ""), ("GITHUB_REF_NAME", "v0.4.0")]);
    assert_ne!(out.code, 0);
    assert!(asked.is_empty(), "{asked}");
}

/// The release's own version check, run on the manifest of this commit: what it
/// does not understand is found here, and not after the tag is pushed. Only on
/// Linux, where the release runs it, as it needs Python 3.11.
#[cfg(target_os = "linux")]
#[test]
fn the_version_check_of_a_release_accepts_this_workspace_and_no_other_version() {
    let yml = release_yml();
    let check = step_run(step(job(&yml, "preflight"), "Verify release tag matches Cargo.toml workspace version"));
    let scratch = scratch("version-check");
    let run = |manifest: &str, tag: &str| {
        fs::write(scratch.path.join("Cargo.toml"), manifest).unwrap();
        output(Command::new("bash").args(["-e", "-c", &check]).current_dir(&scratch.path).env("RELEASE_TAG", tag))
    };
    let version = env!("CARGO_PKG_VERSION");
    let tag = format!("v{version}");
    let manifest = fs::read_to_string(workspace_root().join("Cargo.toml")).unwrap();
    let pin = format!("version = \"={version}\", path = \"crates/");
    assert_eq!(manifest.matches(&pin).count(), 6, "every crate of the workspace is pinned to this version");

    let out = run(&manifest, &tag);
    assert_eq!(out.code, 0, "{}", out.stderr);
    // The tags before 0.8.0 have no `=`, and can be published by hand.
    let out = run(&manifest.replace(&pin, &pin.replace("\"=", "\"")), &tag);
    assert_eq!(out.code, 0, "{}", out.stderr);

    assert_ne!(run(&manifest, "v0.0.1").code, 0);
    for other in ["=0.0.1", "0.0.1", "^0.0.1"] {
        let out = run(&manifest.replacen(&pin, &format!("version = \"{other}\", path = \"crates/"), 1), &tag);
        assert_ne!(out.code, 0, "{other}");
        assert!(out.stderr.contains("does not match workspace version"), "{}", out.stderr);
    }
}

/// A release whose archives could not be attested is not published: the
/// workflow `ratchet ci init` writes refuses an archive without an
/// attestation, and one cannot be added to a published tag. A failed
/// attestation fails the publish job before the release is created, and
/// the Homebrew tap and crates.io wait on that job.
#[test]
fn a_failed_attestation_fails_the_publish_job_before_the_release_is_created() {
    let yml = release_yml();
    let publish = job(&yml, "publish");
    let attest = step(publish, "Attest build provenance");
    assert_eq!(step_key(attest, "continue-on-error"), None, "{attest}");
    assert!(!attest.contains("continue-on-error"), "{attest}");
    let attest_at = publish.find("      - name: Attest build provenance\n").unwrap();
    let create_at = publish.find("      - name: Create GitHub Release\n").unwrap();
    assert!(attest_at < create_at, "{publish}");
    assert!(!publish.contains("continue-on-error"), "{publish}");
}

/// The Homebrew tap and crates.io are left alone on a prerelease tag; a
/// run by hand with `crates_tag` can still publish one to crates.io.
#[test]
fn a_prerelease_tag_leaves_the_homebrew_tap_and_crates_io_alone() {
    let yml = release_yml();
    let homebrew = job(&yml, "homebrew");
    assert!(homebrew.contains("    needs: [preflight, publish]\n"), "{homebrew}");
    assert!(
        homebrew.contains("    if: github.event_name == 'push' && needs.preflight.outputs.prerelease == 'false'\n"),
        "{homebrew}"
    );
    let crates = job(&yml, "crates");
    assert!(crates.contains("    needs: [preflight, publish]\n"), "{crates}");
    assert!(
        crates.contains("    if: always() && needs.preflight.result == 'success' && ((needs.publish.result == 'success' && needs.preflight.outputs.prerelease == 'false') || (github.event_name == 'workflow_dispatch' && inputs.crates_tag != ''))\n"),
        "{crates}"
    );
    // Every action of the workflow is pinned to a commit.
    for line in yml.lines().filter(|l| l.contains("uses: ")) {
        let reference = line.split('@').nth(1).unwrap_or("");
        assert!(reference.len() > 40 && reference[..40].bytes().all(|b| b.is_ascii_hexdigit()), "{line}");
    }
}

#[cfg(unix)]
#[test]
fn the_homebrew_formula_is_rendered_for_releases_only() {
    let scratch = scratch("homebrew");
    let dir = &scratch.path;
    let sums: String = ["aarch64-apple-darwin", "x86_64-apple-darwin", "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"]
        .iter()
        .flat_map(|t| ["v0.4.0", "v0.4.0-rc.1"].map(|tag| format!("{}  ratchet-{tag}-{t}.tar.gz\n", "0".repeat(64))))
        .collect();
    fs::write(dir.join("SHA256SUMS.txt"), sums).unwrap();
    let script = workspace_root().join("scripts/render-homebrew-formula.sh");
    let render = |tag: &str| output(Command::new("bash").arg(&script).arg(tag).arg(dir.join("SHA256SUMS.txt")));

    let out = render("v0.4.0");
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("version \"0.4.0\""), "{}", out.stdout);

    let out = render("v0.4.0-rc.1");
    assert_ne!(out.code, 0, "{}", out.stdout);
    assert!(out.stdout.is_empty() && out.stderr.contains("v0.4.0-rc.1 is a prerelease"), "{}", out.stderr);
}

/// Branch protection and `scripts/release-preflight.sh` ask for the three
/// `Test (<os>)` checks. They only sum up the jobs that do the work, so the
/// job behind them has to name each of those, run when one failed, and
/// accept `success` alone: GitHub counts a skipped required check as passed.
#[test]
fn the_required_checks_of_ci_pass_only_when_every_job_behind_them_did() {
    let read = |path: &str| fs::read_to_string(workspace_root().join(path)).unwrap().replace("\r\n", "\n");
    let yml = read(".github/workflows/ci.yml");
    let gate = job(&yml, "test");
    assert!(gate.contains("    name: Test (${{ matrix.os }})\n"), "{gate}");
    assert!(gate.contains("        os: [ubuntu-latest, macos-latest, windows-latest]\n"), "{gate}");
    assert!(gate.contains("    needs: [clippy, tests, binary]\n"), "{gate}");
    assert!(gate.contains("    if: always()\n"), "{gate}");
    assert!(gate.contains(r#"jq -e 'all(.[]; .result == "success")'"#), "{gate}");
    let preflight = read("scripts/release-preflight.sh");
    assert!(
        preflight.contains(r#"jobs=("Test (ubuntu-latest)" "Test (macos-latest)" "Test (windows-latest)")"#),
        "{preflight}"
    );

    for name in ["clippy", "tests", "binary"] {
        assert!(!job(&yml, name).contains("continue-on-error"), "{name}");
    }
    // The two Windows shards are the workspace: what one names, the other
    // leaves out.
    let tests = job(&yml, "tests");
    assert!(tests.contains(r#"shard: cli, args: "-p ratchet-cli -p ratchet-pre-commit" }"#), "{tests}");
    assert!(
        tests.contains(r#"shard: rest, args: "--workspace --exclude ratchet-cli --exclude ratchet-pre-commit" }"#),
        "{tests}"
    );
}

/// Nothing is published before the preflight job has seen CI pass, although
/// the archives are built while it waits.
#[test]
fn a_release_is_published_only_after_the_preflight_and_the_builds() {
    let yml = release_yml();
    assert!(!job(&yml, "build").contains("    needs:"), "{}", job(&yml, "build"));
    // It runs before the tag is checked, so it can write nothing.
    assert!(yml.contains("\npermissions:\n  contents: read\n"), "{yml}");
    assert!(!job(&yml, "build").contains("write"), "{}", job(&yml, "build"));
    assert!(!job(&yml, "build").contains("secrets."), "{}", job(&yml, "build"));
    assert!(job(&yml, "publish").contains("    needs: [preflight, build]\n"), "{}", job(&yml, "publish"));
    let preflight = job(&yml, "preflight");
    step(preflight, "Verify the tag is on main and CI passed on its commit");
    assert!(!preflight.contains("continue-on-error"), "{preflight}");
}

/// `scripts/release-preflight.sh` against a `gh` that answers each poll with
/// the next of a list of check runs, and the last one from then on.
#[cfg(unix)]
#[test]
fn the_release_preflight_waits_for_ci_and_stops_at_a_failure() {
    use crate::common::git;
    let green = "Test (ubuntu-latest)\tcompleted\tsuccess\nTest (macos-latest)\tcompleted\tsuccess\nTest (windows-latest)\tcompleted\tsuccess\n";
    let gate_red = green.replace("\tsuccess", "\tfailure");
    let run = |name: &str, polls: &[&str], wait: &str, on_main: bool| {
        let scratch = scratch(name);
        let dir = &scratch.path;
        let repo = dir.join("repo");
        fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q", "."]);
        git(&repo, &["commit", "-q", "--allow-empty", "-m", "one"]);
        git(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        if !on_main {
            git(&repo, &["commit", "-q", "--allow-empty", "-m", "two"]);
        }
        git(&repo, &["tag", "v1.2.3"]);
        for (n, poll) in polls.iter().enumerate() {
            fs::write(dir.join(format!("poll-{n}")), poll).unwrap();
        }
        fs::write(dir.join("last"), polls.last().unwrap()).unwrap();
        write_executable(
            &dir.join("bin/gh"),
            "#!/bin/sh\nn=0; [ ! -f \"$FAKE/n\" ] || n=$(cat \"$FAKE/n\")\necho $((n + 1)) > \"$FAKE/n\"\n\
             if [ -f \"$FAKE/poll-$n\" ]; then cat \"$FAKE/poll-$n\"; else cat \"$FAKE/last\"; fi\n",
        );
        let path = format!("{}:{}", dir.join("bin").display(), std::env::var("PATH").unwrap_or_default());
        let out = output(
            Command::new("bash")
                .arg(workspace_root().join("scripts/release-preflight.sh"))
                .arg("v1.2.3")
                .current_dir(&repo)
                .env("PATH", path)
                .env("FAKE", dir)
                .env("GITHUB_REPOSITORY", "itsthecsguy/ratchet")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("RATCHET_PREFLIGHT_POLL", "0")
                .env("RATCHET_PREFLIGHT_WAIT", wait),
        );
        let asked = fs::read_to_string(dir.join("n")).map_or(0, |n| n.trim().parse::<u32>().unwrap());
        (out, asked)
    };

    let (out, asked) = run("pf-green", &[green], "60", true);
    assert_eq!((out.code, asked), (0, 1), "{}{}", out.stdout, out.stderr);

    // Not started, then running, then green.
    let running = green.replace("completed\tsuccess", "in_progress\tnull");
    let (out, asked) = run("pf-wait", &["", &running, green], "60", true);
    assert_eq!((out.code, asked), (0, 3), "{}{}", out.stdout, out.stderr);

    // A job behind the checks failed: no more waiting.
    let failed = format!("Run tests (macos-latest all)\tcompleted\tfailure\n{gate_red}");
    let (out, asked) = run("pf-red", &[&failed, green], "60", true);
    assert_eq!((out.code, asked), (1, 1), "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("'Test (macos-latest)'"), "{}", out.stderr);

    // The checks are red because one job got no runner; it is run again.
    let unassigned = format!("Run tests (macos-latest all)\tcompleted\tcancelled\n{gate_red}");
    let (out, asked) = run("pf-runner", &[&unassigned, green], "60", true);
    assert_eq!((out.code, asked), (0, 2), "{}{}", out.stdout, out.stderr);

    // CI never comes: the wait ends, and it ends as a failure.
    let (out, _) = run("pf-never", &[""], "0", true);
    assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);

    // A commit that is not on main is refused before CI is asked about.
    let (out, asked) = run("pf-branch", &[green], "60", false);
    assert_eq!((out.code, asked), (1, 0), "{}{}", out.stdout, out.stderr);
}
