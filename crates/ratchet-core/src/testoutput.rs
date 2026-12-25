//! Reads the captured output of a test command whose exit status was not
//! seen (`pnpm test 2>&1 | tail -15`, `pnpm test || true`) and says whether
//! it shows a passing run. Pure: text in, verdict out.
//!
//! Conservative by construction:
//! - `Pass` needs an explicit positive summary with at least one test and
//!   no failure marker anywhere in the examined text;
//! - any failure marker is `Fail`;
//! - everything else is `Unknown`, which the caller treats as "not proven".
//!
//! The pipe may have dropped lines. Two shapes are told apart:
//! - `Capture::Tail`: the end of the output is intact (`| tail -n`, `| cat`,
//!   `| tee`, or no pipe at all). Every runner is recognised.
//! - `Capture::Filtered`: lines may be missing anywhere (`| grep`, `| head`,
//!   `| awk`, ...). Only summaries that carry their own failure count are
//!   believed: node:test (`pass N` and `fail 0` both shown), pytest (one
//!   line with every count) and jest / vitest (both summary lines, each of
//!   which names its failures). mocha, cargo test and go test print a
//!   failure on a different line than a pass, so a filtered pass is
//!   `Unknown` for them.

/// At most this many bytes of each stream are examined (its end).
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// What the output says about the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputVerdict {
    /// A positive summary with at least one test, and no failure marker.
    Pass,
    /// A failure marker.
    Fail,
    /// Neither: no summary, or a summary the filter may have cut.
    Unknown,
}

/// How much of the output the command line let through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capture {
    /// The end of the output is whole.
    Tail,
    /// Lines may be missing anywhere.
    Filtered,
}

/// The last `MAX_OUTPUT_BYTES` of `text`, cut at a character boundary.
pub fn tail(text: &str) -> &str {
    if text.len() <= MAX_OUTPUT_BYTES {
        return text;
    }
    let mut start = text.len() - MAX_OUTPUT_BYTES;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

/// `text` without ANSI escape sequences (CSI, OSC, two-byte escapes).
pub fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        match chars.next() {
            // CSI: parameters, then one final byte in `@`..=`~`.
            Some('[') => {
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
            // OSC: up to BEL or ESC `\`.
            Some(']') => {
                while let Some(n) = chars.next() {
                    if n == '\u{7}' {
                        break;
                    }
                    if n == '\u{1b}' {
                        chars.next_if_eq(&'\\');
                        break;
                    }
                }
            }
            // Any other escape is two bytes.
            _ => {}
        }
    }
    out
}

/// The leading unsigned integer of `s` and the rest.
fn leading_number(s: &str) -> Option<(u64, &str)> {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    Some((s[..end].parse().ok()?, &s[end..]))
}

/// The `N` directly before ` <word>` in `line` (`"2 skipped, 9 passed"`,
/// `"passed"` -> 9). The word must end there.
fn count_before(line: &str, word: &str) -> Option<u64> {
    let mut from = 0;
    while let Some(at) = line[from..].find(word) {
        let at = from + at;
        let after = &line[at + word.len()..];
        let ends = !after.starts_with(|c: char| c.is_alphanumeric());
        let before = line[..at].trim_end();
        let digits = before.len() - before.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        if ends && digits > 0 && before.len() < at {
            if let Ok(n) = before[before.len() - digits..].parse() {
                return Some(n);
            }
        }
        from = at + word.len();
    }
    None
}

/// node:test summary line: `ℹ pass 9`, `# pass 9` -> `("pass", 9)`.
fn node_counter(line: &str) -> Option<(&str, u64)> {
    let rest = line.strip_prefix('ℹ').or_else(|| line.strip_prefix('#'))?.trim_start();
    let (key, value) = rest.split_once(' ')?;
    let (n, tail) = leading_number(value.trim())?;
    tail.is_empty().then_some((key, n))
}

/// pytest's last line, with or without the `=====` rule: `5 passed in
/// 0.12s`, `==== 1 failed, 5 passed, 2 warnings in 1.20s (0:00:01) ====`.
/// Returns (passed, failed or errored).
fn pytest_summary(line: &str) -> Option<(u64, bool)> {
    let line = line.trim_matches('=').trim();
    let (counts, time) = line.rsplit_once(" in ")?;
    let seconds = time.split_whitespace().next()?.strip_suffix('s')?;
    if seconds.is_empty() || !seconds.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    let mut passed = 0;
    let mut failed = false;
    for item in counts.split(", ") {
        let (n, word) = leading_number(item.trim())?;
        match word.trim() {
            "passed" => passed = n,
            "failed" | "error" | "errors" => failed |= n > 0,
            "skipped" | "deselected" | "xfailed" | "xpassed" | "warning" | "warnings" | "rerun" | "subtests passed" => {}
            _ => return None,
        }
    }
    Some((passed, failed))
}

/// go test package pass line: `ok  \t<pkg>\t0.012s` or `ok  \t<pkg>\t(cached)`
/// (with optional trailing `\tcoverage: ...`).
fn is_go_ok(line: &str) -> bool {
    if line.contains("[no tests to run]") || line.contains("[no test files]") {
        return false;
    }
    let mut parts = line.split('\t');
    let Some(status) = parts.next() else { return false };
    if status.trim_end() != "ok" {
        return false;
    }
    let Some(pkg) = parts.next() else { return false };
    if pkg.trim().is_empty() || pkg.contains(char::is_whitespace) {
        return false;
    }
    let Some(timing) = parts.next() else { return false };
    let timing = timing.trim();
    if timing == "(cached)" {
        return true;
    }
    let Some(secs) = timing.strip_suffix('s') else { return false };
    !secs.is_empty()
        && secs.bytes().any(|b| b.is_ascii_digit())
        && secs.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// Leading integer right after `<prefix>` in `line` (e.g. `"Failures: 0"`).
fn count_after(line: &str, prefix: &str) -> Option<u64> {
    let at = line.find(prefix)?;
    let rest = line[at + prefix.len()..].trim_start();
    leading_number(rest).map(|(n, _)| n)
}

/// Maven Surefire summary line: `[INFO] Tests run: 12, Failures: 0, Errors: 0, Skipped: 0`.
/// Returns `(ran_not_skipped, failed_or_errored)`.
fn maven_summary(line: &str) -> Option<(u64, bool)> {
    let rest = line
        .strip_prefix("[INFO]")
        .or_else(|| line.strip_prefix("[ERROR]"))
        .or_else(|| line.strip_prefix("[WARNING]"))
        .map(str::trim_start)
        .unwrap_or(line);
    if !rest.starts_with("Tests run:") {
        return None;
    }
    let run = count_after(rest, "Tests run:")?;
    let failures = count_after(rest, "Failures:")?;
    let errors = count_after(rest, "Errors:")?;
    let skipped = count_after(rest, "Skipped:").unwrap_or(0);
    let failed = failures > 0 || errors > 0;
    let passed = run.saturating_sub(skipped).saturating_sub(failures).saturating_sub(errors);
    Some((passed, failed))
}

/// Gradle test summary line: `12 tests completed, 0 failed` (with optional `, N skipped`).
fn gradle_completed_summary(line: &str) -> Option<(u64, bool)> {
    let (total, rest) = leading_number(line)?;
    let rest = rest.strip_prefix(" tests completed, ").or_else(|| rest.strip_prefix(" test completed, "))?;
    let (failed, rest) = leading_number(rest)?;
    if !rest.starts_with(" failed") {
        return None;
    }
    let skipped = count_before(rest, "skipped").unwrap_or(0);
    let passed = total.saturating_sub(failed).saturating_sub(skipped);
    Some((passed, failed > 0))
}

#[derive(Default)]
struct Seen {
    fail: bool,
    node_pass: u64,
    node_fail_zero: bool,
    bun_pass: u64,
    bun_fail_zero: bool,
    /// jest `Test Suites:` / vitest `Test Files`: all passed.
    files_passed: u64,
    /// jest `Tests:` / vitest `Tests`: all passed.
    tests_passed: u64,
    mocha_passing: u64,
    pytest_passed: u64,
    cargo_passed: u64,
    go_ok: bool,
    maven_passed: u64,
    gradle_passed: u64,
    gradle_task_test: bool,
    gradle_build_ok: bool,
}

fn scan_line(line: &str, seen: &mut Seen) {
    let lower = line.to_ascii_lowercase();

    // node:test (spec reporter and TAP).
    if let Some((key, n)) = node_counter(line) {
        match key {
            "pass" => seen.node_pass += n,
            "fail" if n == 0 => seen.node_fail_zero = true,
            "fail" | "cancelled" if n > 0 => seen.fail = true,
            _ => {}
        }
    }
    if line.starts_with('✖') {
        seen.fail = true;
    }
    if line.starts_with("not ok ") && !lower.contains("# skip") && !lower.contains("# todo") {
        seen.fail = true;
    }

    // bun test: `5 pass` / `0 fail` and `(fail) <name>`.
    if line.starts_with("(fail) ") {
        seen.fail = true;
    }

    // jest (`Test Suites: 2 passed, 2 total`, `Tests:  9 passed, 9 total`)
    // and vitest (`Test Files  2 passed (2)`, `Tests  9 passed (9)`).
    let summary = if let Some(rest) = line.strip_prefix("Test Suites:").or_else(|| line.strip_prefix("Test Files ")) {
        Some((true, rest))
    } else {
        line.strip_prefix("Tests:").or_else(|| line.strip_prefix("Tests ")).map(|rest| (false, rest))
    };
    if let Some((files, rest)) = summary {
        if count_before(rest, "failed").is_some_and(|n| n > 0) {
            seen.fail = true;
        } else if let Some(n) = count_before(rest, "passed") {
            if files {
                seen.files_passed += n;
            } else {
                seen.tests_passed += n;
            }
        }
    }
    // vitest: errors outside a test fail the run.
    if line.strip_prefix("Errors ").is_some_and(|rest| leading_number(rest.trim()).is_some_and(|(n, _)| n > 0)) {
        seen.fail = true;
    }
    // Coverage below its threshold fails the run after every test passed:
    // jest, then vitest, c8 and nyc (`ERROR: Coverage for lines (61%) does not
    // meet global threshold (80%)`, `ERROR: Uncovered lines (12) exceed global
    // threshold (5)`).
    let below = line.starts_with("ERROR: Coverage for ") && line.contains(" does not meet ")
        || line.starts_with("ERROR: Uncovered ") && line.contains(" exceed ");
    if (lower.contains("coverage threshold") && lower.contains("not met")) || (below && line.contains(" threshold ")) {
        seen.fail = true;
    }
    // jest / vitest failed file, go failed package, go's last line.
    if line == "FAIL" || line.starts_with("FAIL ") || line.starts_with("FAIL\t") || line.starts_with("--- FAIL") {
        seen.fail = true;
    }

    // mocha & bun test leading-number summaries.
    if let Some((n, rest)) = leading_number(line) {
        if rest == " failing" && n > 0 {
            seen.fail = true;
        } else if rest == " passing" || rest.starts_with(" passing (") {
            seen.mocha_passing += n;
        } else if rest == " pass" {
            seen.bun_pass += n;
        } else if rest == " fail" {
            if n == 0 {
                seen.bun_fail_zero = true;
            } else {
                seen.fail = true;
            }
        }
    }

    // pytest.
    if let Some((passed, failed)) = pytest_summary(line) {
        seen.fail |= failed;
        seen.pytest_passed += passed;
    }
    if (line.starts_with("FAILED ") || line.starts_with("ERROR ")) && line.contains("::") {
        seen.fail = true;
    }

    // cargo test.
    if let Some(rest) = line.strip_prefix("test result: ") {
        if rest.starts_with("ok.") {
            seen.cargo_passed += count_before(rest, "passed").unwrap_or(0);
        } else {
            seen.fail = true;
        }
    }
    // `--no-fail-fast` ends with `error: 2 targets failed:` and the targets.
    let targets_failed =
        line.starts_with("error: ") && (line.ends_with(" target failed:") || line.ends_with(" targets failed:"));
    if line.starts_with("error: test failed")
        || targets_failed
        || (line.starts_with("test ") && line.ends_with("... FAILED"))
    {
        seen.fail = true;
    }

    // go test: `ok  \tpkg\t0.012s` or `ok  \tpkg\t(cached)`.
    if is_go_ok(line) {
        seen.go_ok = true;
    }

    // maven surefire.
    if let Some((passed, failed)) = maven_summary(line) {
        seen.fail |= failed;
        seen.maven_passed += passed;
    }
    if line.contains("BUILD FAILURE") {
        seen.fail = true;
    }

    // gradle.
    if let Some((passed, failed)) = gradle_completed_summary(line) {
        seen.fail |= failed;
        seen.gradle_passed += passed;
    }
    if line.starts_with("BUILD FAILED") || line.starts_with("FAILURE: Build failed") {
        seen.fail = true;
    }
    if let Some(task) = line.strip_prefix("> Task ") {
        if task.ends_with(" FAILED") {
            seen.fail = true;
        } else if !task.ends_with(" NO-SOURCE") && !task.ends_with(" SKIPPED") {
            let name = task.split_whitespace().next().unwrap_or("");
            if name == ":test" || name.ends_with(":test") {
                seen.gradle_task_test = true;
            }
        }
    }
    if line == "BUILD SUCCESSFUL" || line.starts_with("BUILD SUCCESSFUL ") {
        seen.gradle_build_ok = true;
    }

    // The package manager's own report of a failed script.
    if line.contains("ELIFECYCLE")
        || line.contains("ERR_PNPM_")
        || line.starts_with("npm ERR!")
        || line.starts_with("npm error")
        || line.contains("Command failed with exit code")
    {
        seen.fail = true;
    }
}

/// Decides from the output `streams` (stdout, stderr, ...) of one command
/// line. Only the last `MAX_OUTPUT_BYTES` of each stream are read, ANSI
/// escapes are removed first, and the result depends on nothing else.
pub fn recognise(streams: &[&str], capture: Capture) -> OutputVerdict {
    let mut seen = Seen::default();
    for stream in streams {
        let text = strip_ansi(tail(stream));
        for line in text.split(['\n', '\r']) {
            let line = line.trim();
            if !line.is_empty() {
                scan_line(line, &mut seen);
            }
        }
    }
    if seen.fail {
        return OutputVerdict::Fail;
    }
    // Summaries that name their own failures: good under any filter.
    let self_contained = (seen.node_pass > 0 && seen.node_fail_zero)
        || (seen.bun_pass > 0 && seen.bun_fail_zero)
        || (seen.files_passed > 0 && seen.tests_passed > 0)
        || seen.pytest_passed > 0
        || seen.gradle_passed > 0;
    // A pass and a failure are different lines: the end must be whole.
    let needs_tail = seen.mocha_passing > 0
        || seen.cargo_passed > 0
        || seen.go_ok
        || seen.maven_passed > 0
        || (seen.gradle_task_test && seen.gradle_build_ok);
    if self_contained || (capture == Capture::Tail && needs_tail) {
        OutputVerdict::Pass
    } else {
        OutputVerdict::Unknown
    }
}

/// The exit status that an `echo` printed between the texts `before` and
/// `after` (`exit=0`). `None` unless `before` is in the output once, and the
/// line it is in holds the status and nothing else: anything else may have
/// been printed by another command.
pub fn printed_status(streams: &[&str], before: &str, after: &str) -> Option<u64> {
    let mut found = None;
    for stream in streams {
        let text = strip_ansi(stream);
        for line in text.lines().filter(|line| line.contains(before)) {
            if found.is_some() || line.matches(before).count() > 1 {
                return None;
            }
            let digits = line.trim_end().strip_prefix(before)?.strip_suffix(after.trim_end())?;
            found = Some(leading_number(digits).filter(|(_, rest)| rest.is_empty())?.0);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::Capture::{Filtered, Tail};
    use super::OutputVerdict::{Fail, Pass, Unknown};
    use super::*;

    fn tail_of(text: &str, n: usize) -> String {
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(n)..].join("\n")
    }

    fn grep(text: &str, needles: &[&str]) -> String {
        text.lines().filter(|l| needles.iter().any(|n| l.contains(n))).collect::<Vec<_>>().join("\n")
    }

    fn one(text: &str, capture: Capture) -> OutputVerdict {
        recognise(&[text], capture)
    }

    const NODE_PASS: &str = "\n> svc@1.0.0 test /repo\n> node --test\n\n✔ adds (0.6ms)\n✔ fails on bad input (0.2ms)\nℹ tests 9\nℹ suites 0\nℹ pass 9\nℹ fail 0\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 71.3\n";
    const NODE_FAIL: &str = "✔ adds (0.6ms)\n✖ subtracts (1.1ms)\n  AssertionError [ERR_ASSERTION]: 1 !== 2\nℹ tests 9\nℹ suites 0\nℹ pass 8\nℹ fail 1\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 71.3\n\n✖ failing tests:\n\n✖ subtracts (1.1ms)\n";

    #[test]
    fn node_test() {
        assert_eq!(one(NODE_PASS, Tail), Pass);
        assert_eq!(one(&tail_of(NODE_PASS, 15), Tail), Pass);
        assert_eq!(one(&tail_of(NODE_PASS, 6), Tail), Pass);
        // `| tail -5` starts at `ℹ fail 0`: the pass count scrolled out.
        assert_eq!(one(&tail_of(NODE_PASS, 5), Tail), Unknown);
        assert_eq!(one(&grep(NODE_PASS, &["pass", "fail"]), Filtered), Pass);
        // The fail count is always printed: without it the filter hid it.
        assert_eq!(one(&grep(NODE_PASS, &["pass"]), Filtered), Unknown);
        assert_eq!(one("ℹ pass 9", Tail), Unknown);
        assert_eq!(one(&tail_of(NODE_PASS, 3), Tail), Unknown);
        assert_eq!(one("ℹ pass 0\nℹ fail 0", Tail), Unknown);

        assert_eq!(one(NODE_FAIL, Tail), Fail);
        assert_eq!(one(&tail_of(NODE_FAIL, 15), Tail), Fail);
        assert_eq!(one(&grep(NODE_FAIL, &["pass", "fail"]), Filtered), Fail);
        assert_eq!(one("ℹ pass 9\nℹ fail 0\nℹ cancelled 1", Tail), Fail);
        // Two packages: one failing summary decides.
        assert_eq!(one("ℹ pass 9\nℹ fail 0\nℹ pass 3\nℹ fail 2", Filtered), Fail);

        // TAP reporter.
        let tap = "TAP version 13\nok 1 - adds\nnot ok 2 - later # TODO\n1..2\n# tests 2\n# pass 1\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 1\n";
        assert_eq!(one(tap, Tail), Pass);
        assert_eq!(one(&grep(tap, &["# pass"]), Filtered), Unknown);
        assert_eq!(one("ok 1 - adds\nnot ok 2 - subtracts\n# pass 1\n# fail 1", Tail), Fail);
        assert_eq!(one("not ok 2 - subtracts", Filtered), Fail);
    }

    #[test]
    fn package_manager_failure_lines() {
        let pnpm = format!("{NODE_PASS}\n ELIFECYCLE  Test failed. See above for more details.\n");
        assert_eq!(one(&pnpm, Tail), Fail);
        // stdout was filtered, stderr was not.
        assert_eq!(recognise(&["ℹ pass 9\nℹ fail 0", "npm ERR! Test failed.  See above for more details."], Filtered), Fail);
        assert_eq!(recognise(&["ℹ pass 9\nℹ fail 0", ""], Filtered), Pass);
        assert_eq!(one("ℹ pass 9\nℹ fail 0\nerror Command failed with exit code 1.", Tail), Fail);
    }

    #[test]
    fn vitest() {
        let pass = " ✓ src/a.test.ts (5 tests) 3ms\n ✓ src/b.test.ts (4 tests) 2ms\n\n Test Files  2 passed (2)\n      Tests  9 passed (9)\n   Start at  10:00:00\n   Duration  312ms (transform 40ms)\n";
        assert_eq!(one(pass, Tail), Pass);
        assert_eq!(one(&tail_of(pass, 4), Tail), Pass);
        assert_eq!(one(&grep(pass, &["passed", "failed"]), Filtered), Pass);
        // A file that failed to load leaves every test passing.
        assert_eq!(one(&tail_of(pass, 3), Tail), Unknown);
        assert_eq!(one(&grep(pass, &["Tests"]), Filtered), Unknown);

        let fail = " FAIL  src/a.test.ts > adds\nAssertionError: expected 1 to be 2\n\n Test Files  1 failed | 1 passed (2)\n      Tests  1 failed | 8 passed (9)\n   Duration  312ms\n";
        assert_eq!(one(fail, Tail), Fail);
        assert_eq!(one(&tail_of(fail, 3), Tail), Fail);
        assert_eq!(one(&grep(fail, &["Tests"]), Filtered), Fail);
        assert_eq!(one(" Test Files  1 failed | 1 passed (2)\n      Tests  9 passed (9)", Tail), Fail);
        assert_eq!(one(" Test Files  2 passed (2)\n      Tests  9 passed (9)\n     Errors  1 error", Tail), Fail);
    }

    #[test]
    fn jest() {
        let pass = "PASS src/a.test.js\nPASS src/b.test.js\n\nTest Suites: 2 passed, 2 total\nTests:       2 skipped, 9 passed, 11 total\nSnapshots:   0 total\nTime:        1.2 s\nRan all test suites.\n";
        assert_eq!(one(pass, Tail), Pass);
        assert_eq!(one(&tail_of(pass, 5), Tail), Pass);
        assert_eq!(one(&grep(pass, &["passed"]), Filtered), Pass);
        assert_eq!(one(&tail_of(pass, 4), Tail), Unknown);
        assert_eq!(one(&grep(pass, &["Tests:"]), Filtered), Unknown);

        let fail = "FAIL src/a.test.js\n  ● adds\nPASS src/b.test.js\n\nTest Suites: 1 failed, 1 passed, 2 total\nTests:       1 failed, 8 passed, 9 total\nSnapshots:   0 total\nTime:        1.2 s\n";
        assert_eq!(one(fail, Tail), Fail);
        assert_eq!(one(&tail_of(fail, 3), Tail), Fail);
        assert_eq!(one(&grep(fail, &["Tests:"]), Filtered), Fail);
        for line in [
            "ERROR: Coverage for lines (61%) does not meet global threshold (80%)",
            "ERROR: Coverage for branches (61%) does not meet \"src/**\" threshold (80%) for src/a.ts",
            "\u{1b}[31mERROR: Uncovered lines (12) exceed global threshold (5)\u{1b}[39m",
        ] {
            for capture in [Capture::Tail, Capture::Filtered] {
                assert_eq!(one(&format!("{pass}{line}\n"), capture), OutputVerdict::Fail, "{line}");
            }
        }
        // A test about it is no failure.
        let named = format!("{pass}  ok says Coverage for lines (61%) does not meet global threshold (80%)\n");
        assert_eq!(one(&named, Capture::Tail), OutputVerdict::Pass);
        let threshold = format!("{pass}Jest: \"global\" coverage threshold for lines (80%) not met: 61%\n");
        assert_eq!(one(&threshold, Tail), Fail);
    }

    #[test]
    fn mocha() {
        let pass = "  math\n    ✔ adds\n    ✔ subtracts\n\n\n  9 passing (12ms)\n  1 pending\n\n";
        assert_eq!(one(pass, Tail), Pass);
        assert_eq!(one(&tail_of(pass, 4), Tail), Pass);
        // `| grep passing` would also hide `1 failing`.
        assert_eq!(one(&grep(pass, &["passing"]), Filtered), Unknown);
        assert_eq!(one("  0 passing (1ms)", Tail), Unknown);

        let fail = "  math\n    ✔ adds\n    1) subtracts\n\n  8 passing (12ms)\n  1 failing\n\n  1) math\n       subtracts:\n     AssertionError: 1 == 2\n      at Context.<anonymous> (test/a.js:9:12)\n";
        assert_eq!(one(fail, Tail), Fail);
        // The summary scrolled out of the tail: nothing to go on.
        assert_eq!(one(&tail_of(fail, 3), Tail), Unknown);
        assert_eq!(one(&grep(fail, &["passing"]), Filtered), Unknown);
    }

    #[test]
    fn pytest() {
        let pass = "============================= test session starts ==============================\ncollected 5 items\n\ntests/test_a.py .....                                                    [100%]\n\n============================== 5 passed in 0.12s ===============================\n";
        assert_eq!(one(pass, Tail), Pass);
        assert_eq!(one(&tail_of(pass, 1), Tail), Pass);
        assert_eq!(one(&grep(pass, &["passed"]), Filtered), Pass);
        assert_eq!(one(".....                                    [100%]\n5 passed, 2 warnings in 0.12s", Tail), Pass);
        assert_eq!(one("===== 5 passed, 1 skipped in 61.20s (0:01:01) =====", Filtered), Pass);
        assert_eq!(one(&tail_of(pass, 3)[..40], Tail), Unknown);
        assert_eq!(one("===== no tests ran in 0.01s =====", Tail), Unknown);
        assert_eq!(one("===== 3 skipped in 0.01s =====", Tail), Unknown);
        assert_eq!(one("it passed in 3s", Tail), Unknown);

        let fail = "tests/test_a.py ....F                                                    [100%]\n\n=========================== short test summary info ============================\nFAILED tests/test_a.py::test_subtracts - assert 1 == 2\n========================= 1 failed, 4 passed in 0.14s ==========================\n";
        assert_eq!(one(fail, Tail), Fail);
        assert_eq!(one(&tail_of(fail, 1), Tail), Fail);
        assert_eq!(one(&grep(fail, &["passed"]), Filtered), Fail);
        assert_eq!(one("===== 4 passed, 1 error in 0.14s =====", Filtered), Fail);
        assert_eq!(one("ERROR tests/test_a.py::test_x - RuntimeError\n===== 4 passed in 0.1s =====", Tail), Fail);
        // An application log line is not a pytest error.
        assert_eq!(one("ERROR db connection retried\n===== 4 passed in 0.1s =====", Tail), Pass);
    }

    #[test]
    fn cargo_test() {
        let pass = "running 5 tests\ntest a::adds ... ok\n\ntest result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\n   Doc-tests demo\n\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
        assert_eq!(one(pass, Tail), Pass);
        assert_eq!(one(&tail_of(pass, 7), Tail), Pass);
        // Only the empty doc-test result is left: no test seen.
        assert_eq!(one(&tail_of(pass, 3), Tail), Unknown);
        // `| grep ok` would hide a FAILED result line.
        assert_eq!(one(&grep(pass, &["ok"]), Filtered), Unknown);

        let fail = "running 5 tests\ntest a::adds ... ok\ntest a::subtracts ... FAILED\n\nfailures:\n    a::subtracts\n\ntest result: FAILED. 4 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\nerror: test failed, to rerun pass `--lib`\n";
        assert_eq!(one(fail, Tail), Fail);
        assert_eq!(one(&tail_of(fail, 1), Tail), Fail);
        assert_eq!(one(&grep(fail, &["test result"]), Filtered), Fail);
        assert_eq!(recognise(&["test result: ok. 5 passed; 0 failed;", "error: test failed, to rerun pass `-p core`"], Tail), Fail);
        assert_eq!(one("test a::subtracts ... FAILED", Filtered), Fail);
    }

    /// Codex hands a hook the output with its middle left out once it is
    /// long (`codex-rs/core/src/unified_exec/output.rs`): the start and the
    /// end are whole, so the end decides, as it does for our own cap.
    #[test]
    fn output_with_its_middle_left_out_is_decided_by_its_end() {
        let head = "Warning: truncated output (original token count: 51234)\n... 181234 bytes omitted ...\n\n   Compiling demo v0.1.0\n";
        let ok = "test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n";
        assert_eq!(one(&format!("{head}{ok}"), Tail), Pass);
        // A failing target is named at the end, even when its own result
        // line was in the part left out (`cargo test --no-fail-fast`).
        let one_failed = format!("{head}{ok}error: 1 target failed:\n    `-p demo --lib`\n");
        assert_eq!(one(&one_failed, Tail), Fail);
        let two_failed = format!("{head}{ok}error: 2 targets failed:\n    `-p demo --lib`\n    `-p demo --test api`\n");
        assert_eq!(one(&two_failed, Tail), Fail);
        assert_eq!(one(&format!("{head}{ok}error: test failed, to rerun pass `--lib`\n"), Tail), Fail);
    }

    #[test]
    fn go_test() {
        let pass = "?   \texample.com/demo/cmd\t[no test files]\nok  \texample.com/demo/a\t0.012s\nok  \texample.com/demo/b\t(cached)\n";
        assert_eq!(one(pass, Tail), Pass);
        assert_eq!(one(&tail_of(pass, 1), Tail), Pass);
        assert_eq!(one(&grep(pass, &["ok"]), Filtered), Unknown);
        assert_eq!(one("ok  \texample.com/demo/a\t0.012s [no tests to run]", Tail), Unknown);
        assert_eq!(one("ok", Tail), Unknown);

        let fail = "--- FAIL: TestSubtracts (0.00s)\n    a_test.go:9: got 1, want 2\nFAIL\nFAIL\texample.com/demo/a\t0.012s\nok  \texample.com/demo/b\t0.010s\nFAIL\n";
        assert_eq!(one(fail, Tail), Fail);
        assert_eq!(one(&tail_of(fail, 2), Tail), Fail);
        assert_eq!(one(&grep(fail, &["FAIL"]), Filtered), Fail);

        // Tightened Go check: TAP lines and plain logs starting with `ok ` do NOT pass.
        assert_eq!(one("ok 1 - adds", Tail), Unknown);
        assert_eq!(one("ok connected", Tail), Unknown);
        assert_eq!(one("ok  \texample.com/demo/a\t0.012s\tcoverage: 82.1% of statements", Tail), Pass);
    }

    #[test]
    fn bun_maven_and_gradle() {
        // bun test
        let bun_pass = "test/math.test.ts:\n(pass) adds [0.12ms]\n\n 5 pass\n 0 fail\n 12 expect() calls\nRan 5 tests across 1 files. [12.00ms]\n";
        assert_eq!(one(bun_pass, Tail), Pass);
        assert_eq!(one(&grep(bun_pass, &["pass", "fail"]), Filtered), Pass);
        assert_eq!(one(" 5 pass\n", Filtered), Unknown);
        assert_eq!(one(" 0 pass\n 0 fail\n", Tail), Unknown);
        assert_eq!(one(" 4 pass\n 1 fail\n", Tail), Fail);
        assert_eq!(one("(fail) subtracts [0.10ms]\n 4 pass\n 0 fail\n", Tail), Fail);

        // maven surefire
        let mvn_pass = "[INFO] Results:\n[INFO]\n[INFO] Tests run: 12, Failures: 0, Errors: 0, Skipped: 0\n[INFO]\n[INFO] BUILD SUCCESS\n";
        assert_eq!(one(mvn_pass, Tail), Pass);
        assert_eq!(one(mvn_pass, Filtered), Unknown);
        assert_eq!(one("[INFO] Tests run: 5, Failures: 0, Errors: 0, Skipped: 5\n[INFO] BUILD SUCCESS\n", Tail), Unknown);
        assert_eq!(one("[ERROR] Tests run: 12, Failures: 1, Errors: 0, Skipped: 0\n[INFO] BUILD FAILURE\n", Tail), Fail);
        assert_eq!(one("[INFO] BUILD FAILURE\n", Filtered), Fail);

        // gradle
        let gradle_pass = "> Task :compileJava UP-TO-DATE\n> Task :test\n\nBUILD SUCCESSFUL in 2s\n";
        assert_eq!(one(gradle_pass, Tail), Pass);
        assert_eq!(one("> Task :app:test UP-TO-DATE\nBUILD SUCCESSFUL in 1s\n", Tail), Pass);
        assert_eq!(one("BUILD SUCCESSFUL in 1s\n", Tail), Unknown);
        assert_eq!(one("> Task :test NO-SOURCE\nBUILD SUCCESSFUL in 1s\n", Tail), Unknown);
        assert_eq!(one("10 tests completed, 0 failed\n", Filtered), Pass);
        assert_eq!(one("10 tests completed, 2 failed\n", Filtered), Fail);
        assert_eq!(one("> Task :test FAILED\nBUILD FAILED in 2s\n", Tail), Fail);
    }

    #[test]
    fn a_printed_status_is_read_from_a_line_of_its_own() {
        assert_eq!(printed_status(&["exit=0\n", ""], "exit=", ""), Some(0));
        assert_eq!(printed_status(&["log\nexit=101\nmore\n"], "exit=", ""), Some(101));
        assert_eq!(printed_status(&["", "tests: 2 (see log)\r\n"], "tests: ", " (see log)"), Some(2));
        for output in ["", "0\n", "exit=\n", "exit=$?\n", "exit=0 of 3\n", "4 passedexit=0\n", "exit=0\nexit=0\n", "exit=0exit=0\n", "exit=-1\n"] {
            assert_eq!(printed_status(&[output], "exit=", ""), None, "{output:?}");
        }
        assert_eq!(printed_status(&["exit=0\n", "exit=1\n"], "exit=", ""), None);
    }

    #[test]
    fn nothing_recognisable_is_unknown() {
        for text in ["", "ok", "done", "All tests passed!", "9 tests passed", "pass", "Tests: none", "ℹ pass many\nℹ fail 0"] {
            assert_eq!(one(text, Tail), Unknown, "{text:?}");
            assert_eq!(one(text, Filtered), Unknown, "{text:?}");
        }
        assert_eq!(recognise(&[], Tail), Unknown);
    }

    #[test]
    fn ansi_is_stripped_and_the_examined_text_is_bounded() {
        let coloured = "\u{1b}[32mℹ pass 9\u{1b}[39m\r\n\u{1b}[31mℹ fail 0\u{1b}[0m\r\n\u{1b}]0;title\u{7}";
        assert_eq!(strip_ansi(coloured), "ℹ pass 9\r\nℹ fail 0\r\n");
        assert_eq!(one(coloured, Filtered), Pass);
        assert_eq!(one("\u{1b}[1m\u{1b}[31m✖ subtracts\u{1b}[0m\nℹ pass 9\nℹ fail 0", Tail), Fail);

        // A failure further back than the cap is not read; the end decides.
        let filler = "ℹ noise\n".repeat(MAX_OUTPUT_BYTES / 8);
        let long = format!("ℹ fail 3\n{filler}ℹ pass 9\nℹ fail 0\n");
        assert_eq!(one(&long, Tail), Pass);
        assert!(tail(&long).len() <= MAX_OUTPUT_BYTES);
        // The cut never splits a character.
        let wide = "é".repeat(MAX_OUTPUT_BYTES);
        assert!(tail(&wide).len() <= MAX_OUTPUT_BYTES);
        assert_eq!(one(&format!("{wide}\nℹ pass 1\nℹ fail 0"), Tail), Pass);
        // Same input, same answer.
        assert_eq!(one(&long, Tail), one(&long, Tail));
    }
}
