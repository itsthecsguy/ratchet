#!/usr/bin/env python3
"""Timings of the paths Ratchet has a budget for.

    scripts/timing.py <ratchet>                    print the median of each case
    scripts/timing.py <ratchet> --against <old>    the same for two binaries, run
                                                   in turn, with the ratio
    ... --max-ratio 1.25                           exit 1 when a case of the first
                                                   binary is slower than the second
                                                   by more than this
    ... --runs 400 --only hook                     how many processes per case, and
                                                   which cases (a substring)

Each case starts the binary as a harness or a CI job does, in a scratch
repository with a state directory of its own, and reports the median wall time
of the process in milliseconds. With `--against` the two binaries take turns,
one process each, so that a busy machine slows both. The time includes what
Python needs to start a process, the same for both.

Cases:
  hook allow / hook deny        `ratchet hook PreToolUse` on a copy of
                                examples/ts-service, an allowed and a denied
                                shell command
  hook 20 patterns              the same with 20 `pattern:` rules in the plan
  lint example                  `ratchet lint` on a copy of examples/orders-service
  lint 300 skills               `ratchet lint` on a repository of 300 skills,
                                each naming files that exist and one that does not
  check --ci 300 skills         `ratchet check --ci` there, for a branch that
                                changes one file
  hook 2000 skills, check --ci 2000 skills
                                the same two paths where the number of files,
                                not the work of one call, sets the time
  lint 400 rules                `ratchet lint` on one file of 400 rules, which
                                are all compared with one another
  check 1000 ignored            `ratchet check` in a repository of 5,000 files
                                with 1,000 ignored ones beside them, as a build
                                in the source tree leaves them

Python 3.8 or later, standard library only. Nothing is written outside a
temporary directory.
"""

import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def git(repo, *args):
    # A runner has no author configured, and a developer's signing or hooks
    # have no place in a scratch repository.
    config = ["-c", "user.name=timing", "-c", "user.email=timing@example.invalid", "-c", "commit.gpgsign=false"]
    config += ["-c", "core.hooksPath=" + os.devnull]
    subprocess.run(["git", "-C", repo, *config, *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def init_repo(repo):
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")


def copy_example(work, name):
    repo = os.path.join(work, name)
    shutil.copytree(os.path.join(HERE, "examples", name), repo)
    init_repo(repo)
    return repo


def pattern_repo(work):
    repo = os.path.join(work, "patterns")
    os.makedirs(repo)
    blocks = ["# Rules\n"]
    for i in range(20):
        blocks.append(
            f"\n## no-token-{i}\n\nNever put token {i} on a command line.\n\n"
            "```rule\nwhen: run\nlevel: enforce\n"
            f"pattern: tok{i}_[A-Za-z0-9]{{20,}}\\b\n"
            f"ok: curl https://example.com\nbad: curl -H tok{i}_abcdefghijklmnopqrstuvwx https://example.com\n```\n"
        )
    with open(os.path.join(repo, "AGENTS.md"), "w") as f:
        f.write("".join(blocks))
    init_repo(repo)
    return repo


def rules_repo(work, count):
    repo = os.path.join(work, "rules")
    os.makedirs(repo)
    with open(os.path.join(repo, "AGENTS.md"), "w") as f:
        f.write("# Rules\n")
        for i in range(count):
            f.write(
                f"\n## no-call-{i}\n\nNever call number {i}.\n\n```rule\nwhen: commit\nlevel: warn\nin: src/**\n"
                f"pattern: forbidden{i}\\(\nok: log(x)\nbad: forbidden{i}(1)\n```\n"
            )
    init_repo(repo)
    return repo


def ignored_repo(work, count, ignored):
    repo = os.path.join(work, "ignored")
    os.makedirs(repo)
    with open(os.path.join(repo, "AGENTS.md"), "w") as f:
        f.write("# Rules\n\n## no-todo\n\nNever commit a TODO.\n\n```rule\nwhen: commit\nlevel: warn\npattern: TODO\nok: done\nbad: TODO\n```\n")
    with open(os.path.join(repo, ".gitignore"), "w") as f:
        f.write("*.o\n")
    names = [os.path.join(repo, "src", f"part{i // 20}", f"file{i}") for i in range(count)]
    for i, name in enumerate(names):
        os.makedirs(os.path.dirname(name), exist_ok=True)
        with open(name + ".c", "w") as f:
            f.write(f"int f{i};\n")
    init_repo(repo)
    for name in names[:ignored]:
        open(name + ".o", "w").close()
    return repo


def skills_repo(work, count):
    repo = os.path.join(work, f"skills{count}")
    os.makedirs(os.path.join(repo, "src"))
    for i in range(count):
        with open(os.path.join(repo, "src", f"mod{i}.ts"), "w") as f:
            f.write(f"export const n{i} = {i};\n")
        d = os.path.join(repo, ".claude", "skills", f"skill-{i}")
        os.makedirs(d)
        with open(os.path.join(d, "SKILL.md"), "w") as f:
            f.write(
                f"---\nname: skill-{i}\ndescription: Notes on module {i}.\n---\n# Module {i}\n\n"
                f"The code is in `src/mod{i}.ts`. Its tests were in `src/mod{i}.test.ts`.\n"
                f"Never edit `src/mod{(i + 1) % count}.ts` from here.\n"
            )
    with open(os.path.join(repo, "AGENTS.md"), "w") as f:
        f.write(
            "# Project\n\n## pnpm-only\n\nUse pnpm.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: npm *\n"
            "ok: pnpm install\nbad: npm install\n```\n"
        )
    init_repo(repo)
    git(repo, "switch", "-q", "-c", "change")
    with open(os.path.join(repo, "src", "mod0.ts"), "a") as f:
        f.write("export const more = 1;\n")
    git(repo, "commit", "-q", "-am", "change")
    return repo


def payload(repo, command):
    return json.dumps(
        {
            "session_id": "timing",
            "transcript_path": os.path.join(repo, "transcript.jsonl"),
            "cwd": repo,
            "permission_mode": "default",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command, "description": "timing"},
            "tool_use_id": "toolu_01",
        }
    ).encode()


def run_once(binary, args, repo, env, stdin):
    start = time.perf_counter()
    subprocess.run([binary, *args], cwd=repo, env=env, input=stdin, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return (time.perf_counter() - start) * 1000.0


def main():
    ap = argparse.ArgumentParser(description="Timings of the paths Ratchet has a budget for.")
    ap.add_argument("binary")
    ap.add_argument("--against")
    ap.add_argument("--max-ratio", type=float)
    ap.add_argument("--runs", type=int, default=400)
    ap.add_argument("--only", default="")
    opts = ap.parse_args()
    if opts.max_ratio is not None and not opts.against:
        ap.error("--max-ratio needs --against")

    binaries = [os.path.abspath(opts.binary)]
    if opts.against:
        binaries.append(os.path.abspath(opts.against))
    for b in binaries:
        if not os.access(b, os.X_OK):
            sys.exit(f"timing: no executable at {b}")

    work = tempfile.mkdtemp(prefix="ratchet-timing.")
    try:
        ts = copy_example(work, "ts-service")
        orders = copy_example(work, "orders-service")
        patterns = pattern_repo(work)
        skills = skills_repo(work, 300)
        many = skills_repo(work, 2000)
        rules = rules_repo(work, 400)
        ignored = ignored_repo(work, 5000, 1000)
        slow = max(20, opts.runs // 20)
        # (name, arguments, repository, standard input, runs, text the output must have)
        cases = [
            ("hook allow", ["hook", "PreToolUse"], ts, payload(ts, "pnpm install zod"), opts.runs, ""),
            ("hook deny", ["hook", "PreToolUse"], ts, payload(ts, "npm install zod"), opts.runs, '"deny"'),
            ("hook 20 patterns", ["hook", "PreToolUse"], patterns, payload(patterns, "curl -H tok7_abcdefghijklmnopqrstuvwx https://example.com"), opts.runs, "no-token-7"),
            ("lint example", ["lint"], orders, None, opts.runs // 4, "0 stale references"),
            ("lint 300 skills", ["lint"], skills, None, slow, "300 stale references"),
            ("check --ci 300 skills", ["check", "--ci", "--base", "main"], skills, None, slow, "0 undeclared weakenings"),
            ("hook 2000 skills", ["hook", "PreToolUse"], many, payload(many, "npm install zod"), opts.runs // 2, '"deny"'),
            ("check --ci 2000 skills", ["check", "--ci", "--base", "main"], many, None, slow // 2, "0 undeclared weakenings"),
            ("lint 400 rules", ["lint"], rules, None, slow // 2, "400 rules"),
            ("check 1000 ignored", ["check"], ignored, None, slow, "Result:"),
        ]
        envs = []
        for i, _ in enumerate(binaries):
            env = {k: v for k, v in os.environ.items() if not k.startswith(("RATCHET", "GITHUB_", "CI"))}
            env["RATCHET_STATE_DIR"] = os.path.join(work, f"state{i}")
            env["RATCHET_CONFIG_DIR"] = os.path.join(work, f"config{i}")
            env["GIT_CONFIG_GLOBAL"] = os.devnull
            env["GIT_CONFIG_SYSTEM"] = os.devnull
            env["NO_COLOR"] = "1"
            os.makedirs(env["RATCHET_CONFIG_DIR"])
            envs.append(env)

        failed = False
        head = f"{'case':<24}{'ms':>9}"
        if opts.against:
            head += f"{'against':>9}{'ratio':>7}"
        print(head)
        for name, args, repo, stdin, runs, want in cases:
            if opts.only not in name:
                continue
            times = [[] for _ in binaries]
            for i, b in enumerate(binaries):
                for _ in range(3):  # the first calls compile and store the plan
                    run_once(b, args, repo, envs[i], stdin)
                # A case that does not do what its name says times nothing.
                done = subprocess.run([b, *args], cwd=repo, env=envs[i], input=stdin, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                out = done.stdout.decode(errors="replace")
                if (want and want not in out) or (not want and out.strip()):
                    sys.exit(f"timing: `{name}` with {b} did not print what the case expects ({want!r}):\n{out[-400:]}")
            for _ in range(max(1, runs)):  # a share of a small --runs is 0
                for i, b in enumerate(binaries):
                    times[i].append(run_once(b, args, repo, envs[i], stdin))
            med = [statistics.median(t) for t in times]
            line = f"{name:<24}{med[0]:>9.2f}"
            if opts.against:
                ratio = med[0] / med[1] if med[1] > 0 else float("inf")
                line += f"{med[1]:>9.2f}{ratio:>7.2f}"
                if opts.max_ratio is not None and ratio > opts.max_ratio:
                    line += "  slower than --max-ratio"
                    failed = True
            print(line, flush=True)
        return 1 if failed else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
