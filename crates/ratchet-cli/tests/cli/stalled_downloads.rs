//! `ratchet update` and `scripts/install.sh` over a connection that stalls,
//! drops or is slow, and from a server that cannot resume a download or has
//! another file on the next try.
//!
//! The server is a thread of the test and the client is the real curl, with a
//! stall counted after two seconds and not fifteen (and after four and six in
//! the tries that follow one that got no further).

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::common::Out;
use crate::update::{current_target, Mirror};

/// What the server does with one request for the archive.
#[derive(Clone, Copy, Debug)]
enum Act {
    /// The rest of the file, from where the request asks.
    Whole,
    /// The same, in 16 parts over four seconds.
    Slowly,
    /// Nothing for this many milliseconds, then the same.
    Late(u64),
    /// A byte every 200 ms for this many milliseconds, then the rest.
    Dribble(u64),
    /// No answer at all.
    Mute,
    /// This many bytes, then silence.
    Stall(usize),
    /// This many bytes, then the connection is closed.
    Drop(usize),
    /// The whole file, whatever part was asked for.
    WholeForAnyRange,
    /// The part asked for, of another file of the same length.
    OtherFile,
    Status(u16),
}

/// Serves a release mirror over HTTP. The requests for the archive are
/// answered by `acts` in turn, the last one again and again.
struct Server {
    url: String,
    /// For each request for the archive, the first byte it asked for.
    asked: Arc<Mutex<Vec<Option<usize>>>>,
    /// Every path asked for, in order.
    paths: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start(root: &Path, acts: &[Act]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (asked, paths) = (Arc::default(), Arc::default());
        let server = Self { url, asked: Arc::clone(&asked), paths: Arc::clone(&paths) };
        let (root, acts) = (root.to_owned(), acts.to_vec());
        // Ends with the test's process.
        std::thread::spawn(move || {
            for stream in listener.incoming().map_while(Result::ok) {
                let (root, acts, asked, paths) = (root.clone(), acts.clone(), Arc::clone(&asked), Arc::clone(&paths));
                std::thread::spawn(move || {
                    // An error is the client's end of the connection.
                    let _ = answer(stream, &root, &acts, &asked, &paths);
                });
            }
        });
        server
    }

    fn asked(&self) -> Vec<Option<usize>> {
        self.asked.lock().unwrap().clone()
    }

    fn paths(&self) -> Vec<String> {
        self.paths.lock().unwrap().clone()
    }
}

/// The lines of a request, in lower case.
fn request_of(stream: &mut TcpStream) -> std::io::Result<String> {
    let mut request = Vec::new();
    let mut byte = [0];
    while !request.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte)?;
        request.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&request).to_ascii_lowercase())
}

/// A proxy that takes three seconds for each of the first `slow` connections.
fn slow_proxy(slow: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let connect = |mut client: TcpStream, wait: u64| -> std::io::Result<()> {
        let request = request_of(&mut client)?;
        std::thread::sleep(Duration::from_secs(wait));
        let mut server = TcpStream::connect(request.split(' ').nth(1).unwrap())?;
        client.write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
        let (mut from, mut to) = (client.try_clone()?, server.try_clone()?);
        std::thread::spawn(move || std::io::copy(&mut from, &mut to));
        std::io::copy(&mut server, &mut client)?;
        client.shutdown(Shutdown::Both)
    };
    std::thread::spawn(move || {
        for (n, client) in listener.incoming().map_while(Result::ok).enumerate() {
            let wait = if n < slow { 3 } else { 0 };
            // An error is the client's end of the connection.
            std::thread::spawn(move || drop(connect(client, wait)));
        }
    });
    url
}

fn answer(
    mut stream: TcpStream,
    root: &Path,
    acts: &[Act],
    asked: &Mutex<Vec<Option<usize>>>,
    paths: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    let request = request_of(&mut stream)?;
    let path = request.split(' ').nth(1).unwrap().to_owned();
    paths.lock().unwrap().push(path.clone());
    let from = request
        .lines()
        .find_map(|l| l.strip_prefix("range: bytes="))
        .map(|r| r.trim_end_matches('-').parse::<usize>().unwrap());

    if path == "/releases/latest" {
        return stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /releases/tag/v9.9.9\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    if path.starts_with("/releases/tag/") {
        return stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    let sums = path.ends_with("/sha256sums.txt");
    let act = if sums {
        Act::Whole
    } else {
        let mut asked = asked.lock().unwrap();
        asked.push(from);
        acts[(asked.len() - 1).min(acts.len() - 1)]
    };
    let dir = root.join("releases/download/v9.9.9");
    let name = if sums { "SHA256SUMS.txt" } else { path.rsplit('/').next().unwrap() };
    let mut file = fs::read(dir.join(name))?;
    if let Act::OtherFile = act {
        file.iter_mut().for_each(|b| *b ^= 0xff);
    }
    let from = if let Act::WholeForAnyRange = act { None } else { from };
    let status = match act {
        Act::Status(code) => format!("{code} No"),
        _ if from.is_some() => "206 Partial Content".to_owned(),
        _ => "200 OK".to_owned(),
    };
    let body = match act {
        Act::Status(_) => &b""[..],
        _ => &file[from.unwrap_or(0)..],
    };
    if let Act::Mute = act {
        return wait_for_the_client(stream);
    }
    if let Act::Late(ms) = act {
        std::thread::sleep(Duration::from_millis(ms));
    }
    let range = from.map_or(String::new(), |at| format!("Content-Range: bytes {at}-{}/{}\r\n", file.len() - 1, file.len()));
    write!(stream, "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{range}Connection: close\r\n\r\n", body.len())?;
    match act {
        Act::Stall(n) => {
            stream.write_all(&body[..n])?;
            return wait_for_the_client(stream);
        }
        Act::Drop(n) => stream.write_all(&body[..n])?,
        Act::Slowly => {
            for part in body.chunks(body.len().div_ceil(16).max(1)) {
                stream.write_all(part)?;
                std::thread::sleep(Duration::from_millis(250));
            }
        }
        Act::Dribble(ms) => {
            let (few, rest) = body.split_at((ms / 200) as usize);
            for byte in few {
                stream.write_all(&[*byte])?;
                std::thread::sleep(Duration::from_millis(200));
            }
            stream.write_all(rest)?;
        }
        _ => stream.write_all(body)?,
    }
    stream.shutdown(Shutdown::Both)
}

/// Says nothing until the client has gone, or a client without a limit has
/// waited far too long.
fn wait_for_the_client(mut stream: TcpStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.read(&mut [0]).map(|_| ())
}

/// The script of the release in these tests. The archive has to be larger
/// than what the server sends before it stalls and drops, and it compresses:
/// so 48 KB of text that does not.
fn release_script() -> String {
    let mut text = String::from("#!/bin/sh\necho 'ratchet 9.9.9'\nexit 0\n#");
    let mut x: u32 = 0x9e37_79b9;
    for _ in 0..96 * 1024 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        text.push(char::from(b'a' + (x >> 16) as u8 % 16));
    }
    text + "\n"
}

/// Bytes sent before a stall or a drop.
const PART: usize = 16_000;

/// How a release gets installed, with what came of it.
struct Installed {
    what: &'static str,
    out: Out,
    server: Server,
    took: Duration,
    mirror: Mirror,
}

impl Installed {
    fn context(&self) -> String {
        format!("{} after {:?}, asked {:?}:\n{}", self.what, self.took, self.server.asked(), self.out.combined())
    }

    /// The release and nothing else is installed.
    fn is_the_release(&self) {
        assert_eq!(self.out.code, 0, "{}", self.context());
        let released = self.mirror.root.join("staging").join(format!("ratchet-v9.9.9-{}", current_target()));
        let released = fs::read_dir(released).unwrap().next().unwrap().unwrap().path();
        assert!(fs::read(released).unwrap() == self.mirror.installed_bytes(), "{}", self.context());
        assert!(self.mirror.no_temp_files_in_install_dir(), "{}", self.context());
    }

    /// The command failed, and what was installed before is still there.
    fn is_as_before(&self) {
        assert_ne!(self.out.code, 0, "{}", self.context());
        assert!(String::from_utf8_lossy(&self.mirror.installed_bytes()).contains("0.0.1"), "{}", self.context());
        assert!(self.mirror.no_temp_files_in_install_dir(), "{}", self.context());
    }
}

/// Skipped on a machine without curl, which both ways need.
fn has(program: &str) -> bool {
    Command::new(program).arg("--version").output().is_ok()
}

fn update(name: &str, acts: &[Act], args: &[&str], env: &[(&str, &str)]) -> Installed {
    let mirror = Mirror::new(name);
    mirror.publish_release("v9.9.9", &release_script(), false);
    let server = Server::start(&mirror.root, acts);
    let own = [("RATCHET_UPDATE_URL", server.url.as_str()), ("RATCHET_UPDATE_WAIT_SECONDS", "2"), ("NO_PROXY", "127.0.0.1")];
    let started = Instant::now();
    let (code, stdout, stderr) = mirror.run_env(args, &[&own[..], env].concat());
    Installed { what: "update", out: Out { code, stdout, stderr }, server, took: started.elapsed(), mirror }
}

#[cfg(unix)]
fn script(name: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    fs::read_to_string(root.join("scripts").join(name)).unwrap().replace("\r\n", "\n")
}

/// `text` with `from`, which is there once, as `to`.
#[cfg(unix)]
fn replaced(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from}");
    text.replace(from, to)
}

#[cfg(unix)]
fn install_sh(name: &str, acts: &[Act], env: &[(&str, &str)]) -> Installed {
    let mirror = Mirror::new(name);
    mirror.publish_release("v9.9.9", &release_script(), false);
    let server = Server::start(&mirror.root, acts);
    let text = replaced(&script("install.sh"), "$((15 + 60 * idle))", "$((${RATCHET_UPDATE_WAIT_SECONDS:-2} * (1 + idle)))").replace("https://github.com/${REPO}/releases", &format!("{}/releases", server.url));
    let path = mirror.scratch.write("install.sh", &text);
    let started = Instant::now();
    let out = Command::new("sh")
        .arg(path)
        .env("RATCHET_INSTALL_DIR", mirror.target_bin.parent().unwrap())
        .env("RATCHET_SKIP_ATTESTATION", "1")
        .env("NO_PROXY", "127.0.0.1")
        .env_remove("RATCHET_VERSION")
        .env_remove("RATCHET_REQUIRE_ATTESTATION")
        .envs(env.iter().copied())
        .output()
        .unwrap();
    Installed { what: "install.sh", out: Out::from_output(out), server, took: started.elapsed(), mirror }
}

/// The same release from the same kind of server, with each command.
fn each_way(name: &str, acts: &[Act]) -> Vec<Installed> {
    each_way_with(name, acts, &[])
}

/// The same, with more environment.
fn each_way_with(name: &str, acts: &[Act], env: &[(&str, &str)]) -> Vec<Installed> {
    if !has("curl") {
        return Vec::new();
    }
    std::thread::scope(|s| {
        let ways = [
            s.spawn(|| update(&format!("{name}-update"), acts, &["update", "--version", "v9.9.9"], env)),
            #[cfg(unix)]
            s.spawn(|| install_sh(&format!("{name}-install"), acts, &[&[("RATCHET_VERSION", "v9.9.9")], env].concat())),
        ];
        ways.into_iter().map(|w| w.join().unwrap()).collect()
    })
}

#[test]
fn a_download_that_stalls_and_drops_goes_on_from_where_it_stopped() {
    for run in each_way("stall", &[Act::Stall(PART), Act::Drop(PART), Act::Whole]) {
        run.is_the_release();
        assert_eq!(run.server.asked(), [None, Some(PART), Some(2 * PART)], "{}", run.context());
        assert!(run.out.stderr.contains("the download stopped, trying again"), "{}", run.context());
    }
}

#[test]
fn a_server_that_cannot_resume_sends_the_file_from_its_start() {
    for run in each_way("no-range", &[Act::Drop(PART), Act::WholeForAnyRange]) {
        run.is_the_release();
        assert_eq!(run.server.asked(), [None, Some(PART), None], "{}", run.context());
    }
}

/// Three tries in a row that get no further than an earlier one are the end.
#[test]
fn a_server_that_never_answers_ends_the_download() {
    for run in each_way_with("mute", &[Act::Mute], &[("RATCHET_UPDATE_WAIT_SECONDS", "1")]) {
        run.is_as_before();
        assert_eq!(run.server.asked(), [None; 3], "{}", run.context());
        assert!(run.took < Duration::from_secs(40), "{}", run.context());
    }
}

#[test]
fn a_download_that_gets_no_further_ends() {
    for run in each_way("part", &[Act::Drop(PART), Act::Drop(0)]) {
        run.is_as_before();
        assert_eq!(run.server.asked(), [None, Some(PART), Some(PART), Some(PART)], "{}", run.context());
    }
}

/// A line that is slow for longer than a stall may take is not cut off.
#[test]
fn a_slow_line_that_lives_finishes_in_one_try() {
    for run in each_way("slow", &[Act::Slowly]) {
        run.is_the_release();
        assert_eq!(run.server.asked().len(), 1, "{}", run.context());
        assert!(run.took > Duration::from_secs(3), "{}", run.context());
    }
}

/// A server or a proxy that needs longer than a stall may take before the file
/// comes, each time it is asked, gets the time in a later try.
#[test]
fn a_server_that_is_late_each_time_gets_more_time() {
    for run in each_way("late", &[Act::Late(3000)]) {
        run.is_the_release();
        assert!((2..=3).contains(&run.server.asked().len()), "{}", run.context());
    }
}

/// The few bytes it may send to keep the line open are no progress.
#[test]
fn a_few_bytes_before_the_file_are_no_progress() {
    for run in each_way("dribble", &[Act::Dribble(3000)]) {
        run.is_the_release();
        assert!((2..=3).contains(&run.server.asked().len()), "{}", run.context());
    }
}

/// The time for the connection grows as well: a proxy may need longer for it
/// than the first try waits.
#[test]
fn a_proxy_that_is_slow_to_connect_gets_more_time() {
    if !has("curl") {
        return;
    }
    let slow = |run: fn(&[(&str, &str)]) -> Installed, name: &str| {
        let home = crate::common::ScratchDir::new("stalled-downloads", name);
        let curlrc = format!("proxy = {}\nproxytunnel\n", slow_proxy(2));
        home.write(if cfg!(windows) { "_curlrc" } else { ".curlrc" }, &curlrc);
        let run = run(&[("CURL_HOME", home.path.to_str().unwrap()), ("NO_PROXY", ""), ("no_proxy", ""), ("RATCHET_VERSION", "v9.9.9")]);
        run.is_the_release();
        assert_eq!(run.server.asked(), [None], "{}", run.context());
        assert_eq!(run.out.stderr.matches("trying again").count(), 1, "{}", run.context());
    };
    std::thread::scope(|s| {
        s.spawn(|| slow(|env| update("proxy-update", &[Act::Whole], &["update", "--version", "v9.9.9"], env), "proxy-update-home"));
        #[cfg(unix)]
        s.spawn(|| slow(|env| install_sh("proxy-install", &[Act::Whole], env), "proxy-install-home"));
    });
}

/// Options in the user's curlrc that curl refuses together with a resume.
#[test]
fn a_curlrc_that_cannot_resume_still_downloads() {
    let home = crate::common::ScratchDir::new("stalled-downloads", "curlrc");
    home.write(if cfg!(windows) { "_curlrc" } else { ".curlrc" }, "remove-on-error\n");
    let env = [("CURL_HOME", home.path.to_str().unwrap())];
    for run in each_way_with("curlrc", &[Act::Drop(PART), Act::Whole], &env) {
        run.is_the_release();
        assert_eq!(run.server.asked().len(), 2, "{}", run.context());
    }
}

/// The parts of two different files are refused as any other wrong archive.
#[test]
fn a_file_that_changed_between_two_tries_fails_the_checksum() {
    for run in each_way("changed", &[Act::Drop(PART), Act::OtherFile]) {
        run.is_as_before();
        assert_eq!(run.server.asked(), [None, Some(PART)], "{}", run.context());
        assert!(run.out.stderr.contains("checksum mismatch"), "{}", run.context());
    }
}

#[test]
fn a_missing_file_is_asked_for_once_and_a_busy_server_again() {
    for run in each_way("missing", &[Act::Status(404)]) {
        run.is_as_before();
        assert_eq!(run.server.asked().len(), 1, "{}", run.context());
        assert!(run.out.stderr.contains("404"), "{}", run.context());
    }
    for run in each_way("busy", &[Act::Status(503), Act::Whole]) {
        run.is_the_release();
        assert_eq!(run.server.asked().len(), 2, "{}", run.context());
    }
}

/// Some versions of curl call a 404 a failed connection (56) and not 22.
#[cfg(unix)]
#[test]
fn a_missing_file_is_asked_for_once_whatever_curl_calls_it() {
    let bin = crate::common::ScratchDir::new("stalled-downloads", "curl-56");
    let text = "#!/bin/sh\nPATH=\"${PATH#*:}\"\ncode=0\ncurl \"$@\" || code=$?\n[ \"$code\" -ne 22 ] || code=56\nexit \"$code\"\n";
    crate::common::write_executable(&bin.path.join("curl"), text);
    let path = format!("{}:{}", bin.path.display(), std::env::var("PATH").unwrap());
    for run in each_way_with("missing-56", &[Act::Status(404)], &[("PATH", &path)]) {
        run.is_as_before();
        assert_eq!(run.server.asked().len(), 1, "{}", run.context());
    }
}

/// On a good line: the same requests and the same words as before there were
/// any limits.
#[test]
fn a_good_line_has_one_request_for_each_file_and_no_other_output() {
    if !has("curl") {
        return;
    }
    let archive = |run: &Installed| {
        let ext = if cfg!(windows) { "zip" } else { "tar.gz" };
        let file = format!("/releases/download/v9.9.9/ratchet-v9.9.9-{}.{ext}", current_target());
        assert_eq!(run.server.paths(), ["/releases/latest", "/releases/tag/v9.9.9", &file, "/releases/download/v9.9.9/sha256sums.txt"], "{}", run.context());
        assert_eq!(run.server.asked(), [None], "{}", run.context());
        assert_eq!(run.out.stderr, "", "{}", run.context());
        run.is_the_release();
    };
    let run = update("good-update", &[Act::Whole], &["update"], &[]);
    archive(&run);
    assert_eq!(
        run.out.stdout,
        format!(
            "Downloading ratchet v9.9.9 ({})...\nVerified: SHA-256. Build provenance not checked: not a release of the official repository.\nUpdated ratchet: v{} -> v9.9.9 ({})\n",
            current_target(),
            env!("CARGO_PKG_VERSION"),
            run.mirror.target_bin.display()
        )
    );
    #[cfg(unix)]
    {
        let run = install_sh("good-install", &[Act::Whole], &[]);
        archive(&run);
        let dir = run.mirror.target_bin.parent().unwrap().display().to_string();
        assert_eq!(
            run.out.stdout,
            format!(
                "Downloading ratchet v9.9.9 ({})...\nVerified: SHA-256. Build provenance not checked: RATCHET_SKIP_ATTESTATION is set.\nInstalled ratchet v9.9.9 to {dir}/ratchet\nNote: {dir} is not on your PATH. Add it with:\n  export PATH=\"{dir}:$PATH\"\n",
                current_target()
            )
        );
    }
}
