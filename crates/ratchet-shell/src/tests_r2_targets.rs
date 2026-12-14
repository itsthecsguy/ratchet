//! What a command writes or reads, and what a variable holds: the fixes
//! made to 0.4.0-rc.1 after its review.

use super::*;

fn targets(line: &str, program: &str) -> Vec<String> {
    let cmds = parse(line);
    let cmd = cmds.iter().find(|c| c.program == program).unwrap_or_else(|| panic!("{line}: no {program} in {cmds:?}"));
    cmd.write_targets.clone()
}

fn writes(line: &str, program: &str, path: &str) -> bool {
    targets(line, program).iter().any(|t| t == path)
}

#[test]
fn an_abbreviated_negation_turns_the_index_only_and_spider_exemptions_off() {
    // git takes a long option, or its negation, by any unique start; the
    // last of `--cached` and `--no-cached` counts.
    for line in [
        "git rm --cached --no-cach .env",
        "git rm --cached --no-cache .env",
        "git rm --cached --no-c .env",
        "git rm --cached --no- .env",
        "git rm --cached --no-cached .env",
    ] {
        assert!(writes(line, "git", ".env"), "{line}");
    }
    assert!(!writes("git rm --cached .env", "git", ".env"));
    assert!(!writes("git rm --no-cach --cached .env", "git", ".env"));
    // getopt_long does the same for wget; `--spider=off` turns it off too.
    for line in [
        "wget --spider --no-spi https://x/.env",
        "wget --spider --no-s https://x/.env",
        "wget --spider --no-spider https://x/.env",
        "wget --spider --spider=off https://x/.env",
        "wget --spider --spider=no https://x/.env",
        "wget --spider --spi=0 https://x/.env",
        // `-p` saves what a page needs, as `-r` and `-m` save the pages.
        "wget --spider -p https://x/.env",
        "wget --spider --page-requisites https://x/.env",
        "wget --spider --page-req https://x/.env",
    ] {
        assert!(writes(line, "wget", ".env"), "{line}");
    }
    assert!(!writes("wget --spider https://x/.env", "wget", ".env"));
    assert!(!writes("wget --no-spider --spider https://x/.env", "wget", ".env"));
    // `-np` is `--no-parent`.
    assert!(!writes("wget --spider -np https://x/.env", "wget", ".env"));
    // curl's `-p` is a proxy tunnel, and saves nothing.
    assert!(targets("curl -p https://x/.env", "curl").is_empty());
}
