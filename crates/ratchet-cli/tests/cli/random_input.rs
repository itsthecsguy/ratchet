//! Guidance and commands made at random, through the binary: nothing a file
//! or a command line holds may end `ratchet` with an internal error.
//!
//! The text is built from the words the checks look for (the verbs and nouns
//! of the `init` templates in English, Japanese and Turkish, paths, commands, rule
//! keys, markdown) set against each other with and without a space, so an
//! ASCII word stands directly against a Japanese character, a path against
//! punctuation, a fence inside a list. That is where an index into a line
//! lands inside a character, and where a pattern written for one script meets
//! another.
//!
//! `cargo test` runs a short series from a fixed seed. The long one is
//!
//!     RATCHET_RANDOM_FILES=1500 cargo test --profile quick -p ratchet-cli --test cli random_input -- --ignored
//!
//! and takes its seed from `RATCHET_RANDOM_SEED` (a number) when that is
//! set. The rounds are split over one shard for each processor, or over
//! `RATCHET_RANDOM_SHARDS` of them. What a round tries depends on the seed and
//! the number of the round alone, so a seed gives the same input with any
//! number of shards. A failure prints the seed and keeps the file that caused
//! it.

use crate::common::TestRepo;

/// xorshift64*: the same series on every platform, and no dependency.
struct Rng(u64);

impl Rng {
    /// The input of one round. The last step of splitmix64 sets rounds and
    /// seeds that are neighbours far apart; the state must not be 0.
    fn for_round(seed: u64, round: usize) -> Self {
        let mut z = seed.wrapping_add((round as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Self((z ^ (z >> 31)).max(1))
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }
}

const ENGLISH: &[&str] = &[
    "Never", "never", "Always", "always", "Do not", "don't", "must", "must not", "should", "Prefer", "Avoid", "use", "run", "edit",
    "commit", "push", "skip", "disable", "add", "remove", "delete", "write", "log", "only", "except", "unless", "before", "after",
    "when", "if", "instead of", "or", "and", "in", "on", "to", "the", "a", "is required", "is forbidden", "not allowed", "by hand",
    "to main", "on main", "inside", "for", "tests", "the tests", "hooks", "migrations", "the lockfile", "secrets", "API keys",
];

const JAPANESE: &[&str] = &[
    "は", "を", "が", "に", "で", "の", "へ", "と", "も", "や", "では", "には", "から", "まで", "より", "だけ", "のみ", "以外は",
    "使う", "使わない", "使用する", "使用しない", "使用禁止", "禁止", "厳禁", "必ず", "絶対に", "なるべく", "しない", "しないこと",
    "してはいけない", "してはならない", "しないでください", "編集しない", "編集する", "書かない", "コミットしない", "コミット",
    "含めない", "ログ出力しない", "スキップしない", "実行する", "実行しない", "追加する", "書き換えず", "認めません", "許可しない",
    "推奨", "必須", "不可", "NG", "ダメ", "パッケージマネージャ", "ロックファイル", "マイグレーション", "テスト", "フック",
    "秘密情報", "環境変数", "ブランチ", "デプロイ", "場合", "なら", "ため", "こと", "です", "ます", "ください", "。", "、",
    "（", "）", "「", "」", "・", "：", "〜", "ー", "①", "🙂", "ｎｐｍ", "ﾃｽﾄ",
];

const TURKISH: &[&str] = &[
    "asla", "ASLA", "her zaman", "hiçbir", "kesinlikle", "sakın", "mümkünse", "kullanma", "KULLANMA", "kullanmayın", "kullanılmaz",
    "çalıştırma", "çalıştırmadan", "çalıştırılmalı", "yapma", "yapılmaz", "yasak", "yasaktır", "zorunlu", "gerekir", "değil", "mı",
    "kullan", "çalıştır", "yerine", "komutunu", "onay almadan", "hariç", "ve", "veya", "bu projede", "testleri", "dosyayı", "İ", "ı",
    "'i", "\u{2019}yi", "i\u{307}", "s\u{327}",
];

const CODE: &[&str] = &[
    "npm", "pnpm", "yarn", "bun", "npx", "uv", "pip", "poetry", "cargo", "make", "git", "`npm install`", "`pnpm install`",
    "`yarn add x`", "`uv add`", "`pip install`", "`git push --force`", "`--force-with-lease`", "`--no-verify`", "`git commit -n`",
    "`core.hooksPath`", "`HUSKY=0`", "`.env`", "`.env.local`", "`.env*`", ".env", ".env.example", "`package-lock.json`",
    "`pnpm-lock.yaml`", "`Cargo.lock`", "`migrations/001_init.sql`", "`db/migrate/`", "`src/index.ts`", "`src/missing.ts`",
    "`docs/gone.md`", "`./scripts/build.sh`", "`../outside.md`", "`cargo build --release`", "`npm run build`", "`npm run lnt`",
    "`make test`", "`.skip`", "`it.only`", "`@ts-ignore`", "`eslint-disable`", "`# type: ignore`", "`requireSession()`",
    "`Time.deltaTime`", "`wrangler.deploy.json`", "`dangerouslySetInnerHTML`", "`a` or `b`", "main", "`main`", "dev", "PreToolUse",
    "pre-commit", "husky", "flock", "/var/lock/", "$TMPDIR", "@docs/guide.md", "@src/x.ts", "[guide](docs/guide.md)",
    "[gone](docs/gone.md)", "[x](#anchor)", "<https://example.com>", "http://example.com/a.md", "C:\\tools\\npm.exe",
];

const MARKS: &[&str] = &[
    ".", ",", ":", ";", "!", "?", "(", ")", "[", "]", "{", "}", "<", ">", "`", "``", "```", "*", "**", "_", "~", "|", "/", "\\",
    "#", "-", "--", "—", "–", "…", "'", "\"", "=", "+", "&", "%", "$", "@", "é", "ü", "\u{200b}", "\u{feff}", "\u{301}", "\t",
];

const STARTS: &[&str] = &["", "", "", "- ", "* ", "1. ", "> ", "  - ", "    ", "# ", "## ", "### ", "| ", "<!-- ", "**", "`"];

const RULE_KEYS: &[&str] = &[
    "when: run", "when: write", "when: read", "when: finish", "when: tool", "level: enforce", "level: warn", "level: shadow",
    "deny: npm *", "deny: npm *, yarn *", "deny: git push --force*", "require: cargo test", "after: src/**", "paths: .env*",
    "pattern: sk-\\w{24}", "pattern: (", "on_opaque: deny", "on_opaque: ask", "fail_closed: true", "say: Use pnpm.",
    "ok: pnpm install", "bad: npm install", "bad: fish -c 'npm i'", "ok: edit src/a.ts -> run cargo test -> stop", "kind:",
    "check: { ast: { language: typescript } }", "check: { command: \"true\" }", "nope: 1", ": :", "- x",
];

fn line(rng: &mut Rng) -> String {
    let mut text = rng.pick(STARTS).to_owned();
    for _ in 0..1 + rng.below(12) {
        let piece = match rng.below(10) {
            0..=2 => rng.pick(ENGLISH),
            3..=4 => rng.pick(JAPANESE),
            5 => rng.pick(TURKISH),
            6..=8 => rng.pick(CODE),
            _ => rng.pick(MARKS),
        };
        text.push_str(piece);
        // No space as often as one: `は.env`, `npmを`, `` `a`。 ``.
        if rng.below(2) == 0 {
            text.push(' ');
        }
    }
    text
}

fn guidance(rng: &mut Rng) -> String {
    let mut text = String::new();
    if rng.below(3) == 0 {
        text.push_str("---\nname: ");
        text.push_str(rng.pick(&["skill", "My Skill", "スキル", "a--b", ""]));
        text.push_str("\ndescription: ");
        text.push_str(&line(rng));
        text.push_str("\n---\n");
    }
    for _ in 0..20 + rng.below(60) {
        match rng.below(14) {
            0 => {
                let fence = rng.pick(&["```rule", "```scenario", "```", "~~~rule", "    ```rule", "```bash"]);
                text.push_str(fence);
                text.push('\n');
                for _ in 0..rng.below(7) {
                    text.push_str(rng.pick(RULE_KEYS));
                    text.push('\n');
                }
                if rng.below(4) != 0 {
                    text.push_str("```\n");
                }
            }
            1 => text.push('\n'),
            2 => {
                text.push_str("## ");
                text.push_str(rng.pick(&["Rules", "Notes", "Advice", "ルール", "禁止事項", "no-npm", "Style"]));
                text.push('\n');
            }
            _ => {
                text.push_str(&line(rng));
                text.push('\n');
            }
        }
    }
    text
}

fn command(rng: &mut Rng) -> String {
    const WORDS: &[&str] = &[
        "npm", "install", "pnpm", "git", "push", "--force", "sh", "-c", "bash", "fish", "csh", "nu", "env", "sudo", "-u", "x",
        "timeout", "5", "xargs", "eval", "trap", "EXIT", "flock", "/tmp/l", "python", "-c", "ssh", "host", "tmux", "new", "cat",
        ".env", ">", ">>", "<", "<<EOF", "EOF", "|", "||", "&&", ";", "&", "(", ")", "{", "}", "$(", "`", "'", "\"", "\\", "$X",
        "${X:-npm}", "A=1", "A=(", "#", "\n", "日本語", "é", "*", "?", "[", "]", "!", "case", "esac", "for", "do", "done", "if",
        "then", "fi", "function", "'npm install'", "\"npm install\"", "$'\\x6e'", "--", "-", "2>&1", "<(", "npm.cmd",
        // What moves the shell and what writes: a `when: write` rule reads these.
        "cd", "cd", "pushd", "popd", "builtin", "..", "migrations", "/tmp", "~", "$DIR", "rm", "-rf", "mv", "cp", "-r", "-t",
        "ln", "-sf", "curl", "-o", "-O", "wget", "https://example.com/a/b.sql", "perl", "-pi", "-e", "find", "-delete",
        "-exec", "-name", "checkout", "restore", "-C", "001_init.sql", "'cd migrations'", "CDPATH=/tmp",
    ];
    let mut text = String::new();
    for _ in 0..1 + rng.below(14) {
        text.push_str(rng.pick(WORDS));
        if rng.below(4) != 0 {
            text.push(' ');
        }
    }
    text
}

/// What ended with an internal error, if anything did.
fn internal_error(out: &crate::common::Out) -> bool {
    out.stderr.contains("internal error") || out.stderr.contains("panicked") || out.code == 101 || out.code < 0
}

/// A panic in the hook, which allows the call and says nothing: only the event
/// log has it. The log is removed, so it holds the last call alone. The first
/// call that keeps state makes the folder; before it there is no log.
fn hook_panic(repo: &TestRepo) -> Option<String> {
    let dirs = match std::fs::read_dir(&repo.state) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        dirs => dirs.unwrap(),
    };
    let logs = dirs.map(|dir| dir.unwrap().path().join("events.jsonl"));
    let events: String = logs
        .filter_map(|log| {
            let events = std::fs::read_to_string(&log).ok()?;
            let _ = std::fs::remove_file(log);
            Some(events)
        })
        .collect();
    events.lines().find(|event| event.contains("\"detail\":\"panic")).map(str::to_owned)
}

/// Command lines tried in each round, next to the one file.
const COMMANDS: usize = 6;

fn shards() -> usize {
    let asked = std::env::var("RATCHET_RANDOM_SHARDS").ok().and_then(|n| n.parse().ok());
    asked.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get())).max(1)
}

/// All rounds of a seed, in shards that run side by side. Every shard has a
/// repository of its own and stops at its first failure.
fn series(files: usize, seed: u64) {
    let shards = shards();
    let results: Vec<Result<(usize, usize), String>> = std::thread::scope(|scope| {
        let running: Vec<_> = (0..shards).map(|first| scope.spawn(move || shard(first, shards, files, seed))).collect();
        running.into_iter().map(|shard| shard.join().unwrap()).collect()
    });
    let failures: Vec<&str> = results.iter().filter_map(|r| r.as_ref().err()).map(String::as_str).collect();
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
    let ran = results.iter().flatten().fold((0, 0), |sum, r| (sum.0 + r.0, sum.1 + r.1));
    eprintln!("random_input: {} files and {} command lines in {shards} shards", ran.0, ran.1);
    assert_eq!(ran, (files, files * COMMANDS), "a round was left out");
}

/// Every `step`th round from `first` on: the files and command lines tried, or
/// what ended with an internal error.
fn shard(first: usize, step: usize, files: usize, seed: u64) -> Result<(usize, usize), String> {
    let repo = TestRepo::new("random", "input");
    repo.write("src/index.ts", "export const x = 1;\n");
    repo.write("docs/guide.md", "# Guide\n");
    repo.write("package.json", "{\"name\":\"x\",\"scripts\":{\"build\":\"tsc\",\"lint\":\"eslint .\",\"test\":\"vitest\"}}\n");
    // Without a lockfile the templates about a package manager read nothing.
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.write("migrations/001_init.sql", "create table t (id int);\n");
    repo.write("AGENTS.md", "# Rules\n\n## no-npm\n\nUse pnpm.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: npm *\non_opaque: deny\nok: pnpm install\nbad: npm install\n```\n\n## no-migration-edits\n\nNever edit migrations.\n\n```rule\nwhen: write\nlevel: enforce\ndeny: migrations/**\non_opaque: ask\nok: src/index.ts\nbad: migrations/001_init.sql\n```\n\n## no-env-reads\n\nNever read env files.\n\n```rule\nwhen: read\nlevel: enforce\ndeny: \"**/.env*\"\nok: src/index.ts\nbad: .env\n```\n");
    repo.commit("base");
    let failure = |what: &str, round: usize, text: &str, out: &crate::common::Out| {
        let kept = std::env::temp_dir().join(format!("ratchet-random-input-{seed}-{round}.txt"));
        let _ = std::fs::write(&kept, text);
        format!(
            "`ratchet {what}` ended with an internal error (seed {seed}, round {round}, input kept at {}):\nexit {}\n{}",
            kept.display(),
            out.code,
            out.stderr
        )
    };
    let mut ran = (0, 0);
    for round in (first..files).step_by(step) {
        let mut rng = Rng::for_round(seed, round);
        let text = guidance(&mut rng);
        let name = ["CLAUDE.md", ".claude/skills/s/SKILL.md", "docs/AGENTS.md", ".cursor/rules/r.mdc"][round % 4];
        repo.write(name, &text);
        for args in [
            &["lint", "--all", "--json"][..],
            &["lint", "--strict"],
            &["lint", "--format", "sarif"],
            &["lint", "--fix", "--rules", "--dry-run"],
            // Without `--merge` it stops at the rules the repository has.
            &["init", "--dry-run", "--merge"],
            &["test"],
        ] {
            let out = repo.run(args);
            if internal_error(&out) {
                return Err(failure(&args.join(" "), round, &text, &out));
            }
        }
        // The hook, on a pipe as a harness calls it, and `try`.
        for _ in 0..COMMANDS {
            let line = command(&mut rng);
            let mut out = repo.pre_bash(&line, "toolu_random");
            let panic = hook_panic(&repo);
            if internal_error(&out) || out.code != 0 || panic.is_some() {
                out.stderr.push_str(&panic.unwrap_or_default());
                return Err(failure("hook PreToolUse", round, &line, &out));
            }
            let out = repo.run(&["try", "--", &line]);
            if internal_error(&out) {
                return Err(failure("try", round, &line, &out));
            }
            ran.1 += 1;
        }
        ran.0 += 1;
        let _ = std::fs::remove_file(repo.path().join(name));
    }
    Ok(ran)
}

#[test]
fn guidance_and_commands_made_at_random_end_no_command_with_an_internal_error() {
    series(24, 0x9e37_79b9_7f4a_7c15);
}

/// The long series, for a scheduled run: `-- --ignored`.
#[test]
#[ignore = "long: run with -- --ignored"]
fn a_long_random_series_ends_no_command_with_an_internal_error() {
    let files = std::env::var("RATCHET_RANDOM_FILES").ok().and_then(|n| n.parse().ok()).unwrap_or(400);
    let seed = std::env::var("RATCHET_RANDOM_SEED").ok().and_then(|n| n.parse().ok()).unwrap_or(0x5151_5151_2024_1212);
    eprintln!("random_input: {files} files from seed {seed}");
    series(files, seed);
}
