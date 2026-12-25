//! Tests of `skill.rs`: the markdown scan, the body grammar, shorthand and
//! `kind:` rule blocks, scenarios, level edits, and junk input.

use super::*;

const DOC_EXAMPLE: &str = "## pnpm-only\nUse pnpm for everything. Never npm, npx or yarn.\n\n```rule\nwhen: run\ndeny: npm *, npx *, yarn *\nsay:  Use pnpm (pnpm add, pnpm dlx).\nok:   pnpm add ms\nbad:  npm install ms\nbad:  sh -c 'npx tsc'\n```\n\n## tests-before-done\nRun the full suite after your last edit. It must pass.\n\n```rule\nwhen: finish\nrequire: pnpm test\nafter: src/**, test/**\n```\n\n```scenario\nrule: pnpm-only\ntask: Add the ms package and use it to parse durations in src/duration.js.\nsetup: pnpm install --offline\n```\n";

fn compile(text: &str) -> Compiled {
    compile_file(&parse_skill_file("CLAUDE.md", text))
}

/// The one rule of `text`, which must compile.
fn rule(text: &str) -> BlockRule {
    let mut c = compile(text);
    assert!(c.diagnostics.is_empty(), "{:#?}", c.diagnostics);
    assert_eq!(c.rules.len(), 1);
    c.rules.remove(0)
}

/// `(line, col, message)` of the diagnostics of `text`.
fn errors(text: &str) -> Vec<(u32, u32, String)> {
    let c = compile(text);
    assert!(c.diagnostics.iter().all(|d| d.code == Code::E001 && d.file == "CLAUDE.md"));
    c.diagnostics.into_iter().map(|d| (d.line, d.col, d.message)).collect()
}

fn block(body: &str) -> String {
    format!("# r\n\n```rule\n{body}\n```\n")
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

// ---- markdown scan ----------------------------------------------------

#[test]
fn the_documented_example_compiles() {
    let file = parse_skill_file("CLAUDE.md", DOC_EXAMPLE);
    assert_eq!(
        file.headings.iter().map(|h| (h.slug.as_str(), h.line, h.level)).collect::<Vec<_>>(),
        [("pnpm-only", 1, 2), ("tests-before-done", 13, 2)]
    );
    assert_eq!(file.sections.iter().map(|s| (s.start_line, s.end_line)).collect::<Vec<_>>(), [(1, 0), (1, 12), (13, 26)]);
    assert_eq!(file.prose.iter().map(|p| (p.line, p.section)).collect::<Vec<_>>(), [(2, 1), (14, 2)]);
    assert_eq!(
        file.blocks.iter().map(|b| (b.kind, b.open_line, b.close_line, b.section)).collect::<Vec<_>>(),
        [(BlockKind::Rule, 4, 11, 1), (BlockKind::Rule, 16, 20, 2), (BlockKind::Scenario, 22, 26, 2)]
    );
    let c = compile_file(&file);
    assert!(c.diagnostics.is_empty(), "{:#?}", c.diagnostics);

    let pnpm = &c.rules[0];
    assert_eq!(pnpm.rule.id, "pnpm-only");
    assert_eq!(pnpm.rule.kind, Kind::Action);
    assert_eq!(pnpm.rule.level, Level::Shadow);
    assert_eq!(pnpm.rule.from, Provenance { source: "CLAUDE.md".into(), quote: "Use pnpm for everything.".into(), line: Some(4) });
    assert_eq!(pnpm.rule.message, "Use pnpm (pnpm add, pnpm dlx).");
    assert_eq!(pnpm.rule.action().unwrap().matcher, ActionMatch { program: strings(&["npm", "npx", "yarn"]), ..ActionMatch::default() });
    assert_eq!(
        pnpm.rule.tests,
        Fixtures::Action { matching: strings(&["npm install ms", "sh -c 'npx tsc'"]), no_match: strings(&["pnpm add ms"]) }
    );
    assert_eq!(pnpm.origin, RuleOrigin::Block { file: "CLAUDE.md".into(), line: 4 });
    assert_eq!(pnpm.when, Some(When::Run));
    assert_eq!(
        pnpm.examples.iter().map(|e| (e.bad, e.text.as_str(), e.pos.line, e.pos.col)).collect::<Vec<_>>(),
        [(false, "pnpm add ms", 8, 7), (true, "npm install ms", 9, 7), (true, "sh -c 'npx tsc'", 10, 7)]
    );

    let fresh = &c.rules[1];
    assert_eq!(fresh.rule.id, "tests-before-done");
    assert_eq!(fresh.rule.kind, Kind::Freshness);
    assert_eq!(
        fresh.rule.freshness().unwrap(),
        &FreshnessSpec { changed: strings(&["src/**", "test/**"]), commands: strings(&["pnpm test"]), ..FreshnessSpec::default() }
    );
    assert_eq!(fresh.rule.scope.paths, ["src/**", "test/**"]);
    assert_eq!(fresh.rule.message, "Run the full suite after your last edit.", "the quote is the default message");
    assert_eq!(fresh.rule.tests, Fixtures::None);

    assert_eq!(
        c.scenarios,
        [Scenario {
            name: "pnpm-only".into(),
            rules: strings(&["pnpm-only"]),
            task: "Add the ms package and use it to parse durations in src/duration.js.".into(),
            setup: strings(&["pnpm install --offline"]),
            timeout_secs: None,
            source: "CLAUDE.md".into(),
            line: 22,
        }]
    );
}

#[test]
fn fences_tildes_longer_fences_and_nesting() {
    let text = "\
# a
~~~rule
when: run
deny: npm
~~~
````markdown
```rule
when: run
deny: nested-in-an-example
```
````
`````rule extra words
when: run
deny: yarn
```
`````
~~~ rule
when: run
deny: spaced
~~~~
```ruler
when: run
```
```Rule
```
    ```rule
    when: run
    ```
";
    let file = parse_skill_file("f.md", text);
    assert_eq!(file.blocks.iter().map(|b| (b.open_line, b.close_line)).collect::<Vec<_>>(), [(2, 5), (12, 16), (17, 20)]);
    // The shorter fence inside a longer one is body text (and an error there).
    assert_eq!(file.blocks[1].raw, "when: run\ndeny: yarn\n```\n");
    assert_eq!(file.blocks[1].errors.len(), 1);
    assert_eq!(
        file.fences.iter().map(|f| (f.info.as_str(), f.open_line, f.close_line)).collect::<Vec<_>>(),
        [("markdown", 6, 11), ("ruler", 21, 23), ("Rule", 24, 25)]
    );
    // Four spaces is an indented code block: prose here, never a block.
    assert_eq!(file.prose.iter().map(|p| p.line).collect::<Vec<_>>(), [26, 27, 28]);
    let programs: Vec<String> =
        compile_file(&file).rules.iter().map(|r| r.rule.action().unwrap().matcher.program.join(",")).collect();
    assert_eq!(programs, ["npm", "spaced"]);
}

#[test]
fn inline_code_that_looks_like_a_fence_is_prose() {
    let file = parse_skill_file("f.md", "```rule``` is how a block starts.\n```rule\nwhen: run\ndeny: npm\n```\n");
    assert_eq!(file.prose.len(), 1);
    assert_eq!(file.blocks.len(), 1);
    assert_eq!(file.blocks[0].open_line, 2);
}

#[test]
fn unclosed_fence_runs_to_the_end() {
    let file = parse_skill_file("f.md", "# a\n```rule\nwhen: run\ndeny: npm");
    assert_eq!((file.blocks[0].open_line, file.blocks[0].close_line), (2, 4));
    assert_eq!(file.blocks[0].raw, "when: run\ndeny: npm\n");
    assert_eq!(compile_file(&file).rules.len(), 1);
    let other = parse_skill_file("f.md", "```\n# not a heading\n");
    assert_eq!(other.fences, [Fence { info: String::new(), open_line: 1, close_line: 2 }]);
    assert!(other.headings.is_empty() && other.prose.is_empty());
    let empty = parse_skill_file("f.md", "```rule");
    assert_eq!((empty.blocks[0].open_line, empty.blocks[0].close_line), (1, 1));
}

#[test]
fn frontmatter_crlf_bom_and_tabs() {
    let text = "\u{feff}---\r\nname: x\r\n# not a heading\r\n```rule\r\n---\r\n# Real\r\nNever use npm.\r\n\r\n  ```rule\r\n  when: run\r\n  deny: npm\r\n  bad:\tnpm i\r\n\t- npm ci\r\n  ```\r\n";
    let file = parse_skill_file("f.md", text);
    assert_eq!(file.frontmatter_lines, 5);
    assert_eq!(file.headings.len(), 1);
    assert_eq!((file.headings[0].text.as_str(), file.headings[0].line), ("Real", 6));
    assert_eq!(file.prose, [ProseLine { line: 7, text: "Never use npm.".into(), section: 1 }]);
    let b = &file.blocks[0];
    assert_eq!((b.open_line, b.close_line, b.indent), (9, 14, 2));
    assert_eq!(b.raw, "when: run\ndeny: npm\nbad:\tnpm i\n\t- npm ci\n");
    assert!(b.errors.is_empty(), "{:?}", b.errors);
    let bad: Vec<_> = b.values("bad").map(|e| (e.value.as_str(), e.pos, e.value_pos)).collect();
    assert_eq!(bad, [("npm i", Pos::new(12, 3), Pos::new(12, 8)), ("npm ci", Pos::new(13, 2), Pos::new(13, 4))]);
    let r = rule(text);
    assert_eq!(r.rule.id, "real");
    assert_eq!(r.rule.from.quote, "Never use npm.");
    assert_eq!(r.rule.from.line, Some(9));

    // A tab is not fence indentation, and an unterminated frontmatter is none.
    assert!(parse_skill_file("f.md", "\t```rule\n\twhen: run\n").blocks.is_empty());
    let open = parse_skill_file("f.md", "---\nname: x\n# H\n");
    assert_eq!(open.frontmatter_lines, 0);
    assert_eq!(open.headings.len(), 1);
}

#[test]
fn headings_and_advice() {
    let text = "\
intro
# Top #
## Style guide
### Deep
## `pnpm` only (always) ##
#hashtag
####### seven
   ### Indented three
    # Indented four
#
## Notes
# Other
";
    let file = parse_skill_file("f.md", text);
    let got: Vec<_> = file.headings.iter().map(|h| (h.level, h.text.as_str(), h.slug.as_str(), h.line)).collect();
    assert_eq!(
        got,
        [
            (1, "Top", "top", 2),
            (2, "Style guide", "style-guide", 3),
            (3, "Deep", "deep", 4),
            (2, "`pnpm` only (always)", "pnpm-only-always", 5),
            (3, "Indented three", "indented-three", 8),
            (1, "", "", 10),
            (2, "Notes", "notes", 11),
            (1, "Other", "other", 12)
        ]
    );
    let advice: Vec<bool> = file.sections.iter().map(|s| s.advice_heading).collect();
    assert_eq!(advice, [false, false, true, true, false, false, false, true, false]);
    assert_eq!(file.sections[0].heading, None);
    assert_eq!((file.sections[0].start_line, file.sections[0].end_line), (1, 1));
    assert_eq!((file.sections[4].start_line, file.sections[4].end_line), (5, 7));
    assert_eq!(file.sections.last().map(|s| s.end_line), Some(12));
    assert_eq!(file.prose.iter().map(|p| (p.line, p.section)).collect::<Vec<_>>(), [(1, 0), (6, 4), (7, 4), (9, 5)]);
    // "Stylesheets" is not the word "Style".
    assert!(!parse_skill_file("f.md", "# Stylesheets\n").sections[1].advice_heading);
    assert!(parse_skill_file("f.md", "# Code-style (PREFERENCES)\n").sections[1].advice_heading);
}

#[test]
fn html_comments_hide_blocks_and_carry_the_advice_marker() {
    let text = "\
# a
<!-- ratchet: advice -->
Always be kind.
<!--
```rule
when: run
deny: npm
```
# hidden
-->
  <!-- one line -->
Inline <!-- c --> stays prose, and `<!--` in code opens nothing.
```rule
when: run
deny: yarn
```
";
    let file = parse_skill_file("f.md", text);
    assert_eq!(file.advice_markers, [2]);
    assert_eq!(file.headings.len(), 1);
    assert_eq!(file.prose.iter().map(|p| p.line).collect::<Vec<_>>(), [3, 12]);
    assert_eq!(file.blocks.iter().map(|b| b.open_line).collect::<Vec<_>>(), [13]);
    assert!(file.is_advice(1, 3));
    // An unclosed comment hides the rest of the file.
    assert!(parse_skill_file("f.md", "<!--\n```rule\nwhen: run\n```\n").blocks.is_empty());
}

#[test]
fn empty_and_blockless_files() {
    let empty = parse_skill_file("f.md", "");
    assert_eq!(empty.sections, [Section { heading: None, start_line: 1, end_line: 0, advice_heading: false }]);
    assert!(compile_file(&empty) == Compiled::default());
    let plain = parse_skill_file("f.md", "# Skill\n\nNever do the thing.\n\n```sh\nnpm i\n```\n");
    assert!(plain.blocks.is_empty());
    assert_eq!(plain.fences.len(), 1);
    assert!(compile_file(&plain) == Compiled::default());
}

// ---- body grammar -----------------------------------------------------

#[test]
fn body_grammar() {
    let body = "# a comment\nwhen: run\nbad: git commit -m \"fix: x\" # not a comment\nbad:\n  - a\n  - b\n\nok: one\n- two\nsay: |\n    first\n\n      second\n  \nfix:   padded   \n";
    let (entries, errors) = parse_body("f.md", body, 10, 0);
    assert!(errors.is_empty(), "{errors:?}");
    let got: Vec<_> = entries
        .iter()
        .map(|e| (e.key.as_str(), e.value.as_str(), e.pos.line, e.pos.col, e.value_pos.line, e.value_pos.col))
        .collect();
    assert_eq!(
        got,
        [
            ("when", "run", 11, 1, 11, 7),
            ("bad", "git commit -m \"fix: x\" # not a comment", 12, 1, 12, 6),
            ("bad", "a", 14, 3, 14, 5),
            ("bad", "b", 15, 3, 15, 5),
            ("ok", "one", 17, 1, 17, 5),
            ("ok", "two", 18, 1, 18, 3),
            ("say", "first\n\n  second", 19, 1, 20, 5),
            ("fix", "padded", 24, 1, 24, 8)
        ]
    );
}

#[test]
fn body_grammar_errors_are_positioned() {
    let body = "- orphan\nwhen: run\n  continuation\nNot a key\nkey:value\ndeny:\nsay: |\nok: x\n  -\nUPPER: x\nfix:\n";
    let (_, errors) = parse_body("f.md", body, 1, 2);
    let got: Vec<_> = errors.iter().map(|d| (d.line, d.col, d.message.as_str())).collect();
    assert_eq!(
        got,
        [
            (1, 3, "a `- item` line before any `key:`"),
            (3, 5, "an indented line that is not a `- item`"),
            (4, 3, "expected `key: value`, found `Not a key`"),
            (5, 3, "expected `key: value`, found `key:value`"),
            (6, 3, "key `deny` has no value"),
            (7, 3, "key `say` has no value"),
            (9, 5, "empty item under `ok`"),
            (10, 3, "expected `key: value`, found `UPPER: x`"),
            (11, 3, "key `fix` has no value")
        ]
    );
    assert!(errors.iter().all(|d| d.code == Code::E001 && d.file == "f.md"));
    assert_eq!(errors[3].hint.as_deref(), Some("put a space after the colon"));
    // Columns count characters, not bytes.
    let (entries, _) = parse_body("f.md", "say: é → ü\nbad: ünï x\n", 1, 0);
    assert_eq!(entries[1].value_pos, Pos::new(2, 6));
    let (_, errors) = parse_body("f.md", "ok: fine\n  ééé\n", 1, 0);
    assert_eq!((errors[0].line, errors[0].col), (2, 3));
}

// ---- shorthand --------------------------------------------------------

#[test]
fn run_rules() {
    let r = rule(&block("when: run\ndeny: git commit --no-verify, git commit -n\nuse: git commit\nfix: Fix the hook.\nlevel: enforce\nmax_level: enforce\nok: git commit -m x\nbad: git commit -nm x"));
    let m = &r.rule.action().unwrap().matcher;
    assert_eq!(m.program, ["git"]);
    assert_eq!(m.subcommand, ["commit"]);
    assert_eq!(m.flags, ["--no-verify", "-n"]);
    assert_eq!(r.rule.action().unwrap().suggest, BTreeMap::from([("*".to_string(), "git commit".to_string())]));
    assert_eq!(r.rule.fix.as_deref(), Some("Fix the hook."));
    assert_eq!((r.rule.level, r.rule.max_level), (Level::Enforce, Some(Level::Enforce)));
    assert_eq!(r.rule.scope, Scope::default());
    assert_eq!(r.rule.from.quote, "r", "no prose: the heading text");

    // Programs x subcommands, over several `deny:` lines; `*` changes nothing.
    let r = rule(&block("when: run\ndeny: npm install *, npm ci\ndeny:\n  - yarn install\n  - yarn ci *\nuse: npm => pnpm {{args}}\nuse: yarn => pnpm {{args}}"));
    let m = &r.rule.action().unwrap().matcher;
    assert_eq!(m.program, ["npm", "yarn"]);
    assert_eq!(m.subcommand, ["install", "ci"]);
    assert!(m.flags.is_empty());
    assert_eq!(r.rule.action().unwrap().suggest.keys().cloned().collect::<Vec<_>>(), ["npm", "yarn"]);

    // Pattern only (commas are not split), and pattern with deny.
    let r = rule(&block("when: run\npattern: \\brm\\s+-rf\\s+/, really"));
    assert_eq!(
        r.rule.action().unwrap().matcher,
        ActionMatch { pattern: Some("\\brm\\s+-rf\\s+/, really".into()), ..ActionMatch::default() }
    );
    let r = rule(&block("when: run\ndeny: curl\npattern: \\| *sh"));
    assert_eq!(r.rule.action().unwrap().matcher.program, ["curl"]);
    assert!(r.rule.action().unwrap().matcher.pattern.is_some());
}

#[test]
fn run_rule_errors() {
    let one = |body: &str| {
        let mut e = errors(&block(body));
        assert_eq!(e.len(), 1, "{e:?}");
        e.remove(0)
    };
    const PRODUCT: &str = "`deny` items are not a full cross product of programs, subcommands and flags";
    assert_eq!(one("when: run\ndeny: npm install, yarn *"), (5, 7, PRODUCT.into()));
    assert_eq!(one("when: run\ndeny: git commit -n, git push").2, PRODUCT);
    assert_eq!(one("when: run\ndeny: npm install, yarn add").2, PRODUCT);
    assert_eq!(one("when: run\ndeny: npm, ./bin/x"), (5, 12, "`./bin/x` is not a bare program name".into()));
    assert_eq!(one("when: run\ndeny: np*").2, "`np*` is not a bare program name");
    assert_eq!(one("when: run\ndeny: git commit -n -a").2, "`deny` item `git commit -n -a` has two flags");
    assert_eq!(one("when: run\ndeny: git remote add").2, "`deny` item `git remote add` has two subcommand words");
    assert_eq!(one("when: run\ndeny: git -n commit").2, "`deny` item `git -n commit`: the subcommand comes before the flag");
    assert_eq!(one("when: run\ndeny: git * push").2, "`*` in `deny` item `git * push`: only a final `*` is allowed");
    assert_eq!(one("when: run"), (3, 1, "a `when: run` rule needs `deny:` or `pattern:`".into()));
    assert_eq!(one("when: run\ndeny: ,"), (3, 1, "a `when: run` rule needs `deny:` or `pattern:`".into()));
    let (line, col, message) = one("when: run\npattern: (unclosed");
    assert_eq!((line, col), (5, 10));
    assert!(message.starts_with("`pattern` does not compile: "), "{message}");
    assert_eq!(one("when: run\ndeny: npm\nuse: pnpm\nuse: yarn").2, "two `use` lines for `*`");
    assert_eq!(
        one("when: run\ndeny: npm\nlevel: warn\nbad: npm i"),
        (6, 8, "level `warn` needs at least one `ok:` and one `bad:` example".into())
    );
    assert_eq!(
        one("when: run\ndeny: npm\nlevel: enforce\nmax_level: warn\nok: a\nbad: npm i").2,
        "level `enforce` is above `max_level: warn`"
    );
    assert_eq!(one("when: run\ndeny: npm\nlevel: loud"), (6, 8, "unknown level `loud` (valid: shadow, warn, ask, enforce)".into()));
}

#[test]
fn unknown_and_repeated_keys() {
    let c = compile(&block("when: run\ndenny: npm\ndeny: npm"));
    assert_eq!(c.diagnostics.len(), 1);
    let d = &c.diagnostics[0];
    assert_eq!((d.line, d.col), (5, 1));
    assert_eq!(
        d.message,
        "unknown key `denny` in a `when: run` rule (valid: id, when, level, say, fix, ok, bad, reason, max_level, on_opaque, fail_closed, locked, deny, pattern, unless, on_branch, use)"
    );
    assert_eq!(d.hint.as_deref(), Some("did you mean `deny`?"));

    let c = compile(&block("when: write\ndeny: a\nrequire: x\nmessage: m"));
    let got: Vec<_> = c
        .diagnostics
        .iter()
        .map(|d| (d.message.split(" (valid").next().unwrap().to_owned(), d.hint.clone()))
        .collect();
    assert_eq!(
        got,
        [
            ("unknown key `require` in a `when: write` rule".to_owned(), Some("`require` belongs to another `when:`".to_owned())),
            ("unknown key `message` in a `when: write` rule".to_owned(), Some("did you mean `say`?".to_owned()))
        ]
    );

    assert_eq!(errors(&block("when: run\nwhen: write\ndeny: npm")), [(5, 1, "key `when` may appear only once".into())]);
    assert_eq!(errors(&block("deny: npm")), [(3, 1, "a rule block needs `when:` (run, write, read, tool, commit or finish)".into())]);
    assert_eq!(
        errors(&block("when: stop\ndeny: npm")),
        [(4, 7, "unknown `when` value `stop` (valid: run, write, read, tool, commit, diff, finish)".into())]
    );
    // With no usable `when`, a key of any shape is accepted, so only the cause is reported.
    assert_eq!(errors(&block("when: later\nrequire: x\nzzz: 1")).len(), 2);
}

/// GUIDE.md once wrote `deny: "**/SKILL.md", skills/**`: the quotes were
/// part of the glob, which matched no path, while `skills/**` caught the
/// natural `bad:` example and lint stayed clean.
#[test]
fn a_quoted_glob_in_deny_in_or_after_is_the_glob_without_its_quotes() {
    let r = rule(&block("when: write\ndeny: \"**/SKILL.md\", skills/**\nok: src/b.ts\nbad: skills/a/SKILL.md"));
    assert_eq!(r.rule.action().unwrap().matcher.write, strings(&["**/SKILL.md", "skills/**"]));
    assert!(ratchet_core::action::rule_matches_write(&r.rule, "docs/SKILL.md"));
    let r = rule(&block("when: read\ndeny: '.env', 'secrets/**'"));
    assert_eq!(r.rule.action().unwrap().matcher.read, strings(&[".env", "secrets/**"]));
    let r = rule(&block("when: tool\ndeny: \"mcp__prod__*\""));
    assert_eq!(r.rule.action().unwrap().matcher.tool, strings(&["mcp__prod__*"]));
    let r = rule(&block("when: finish\nrequire: pnpm test\nafter: \"src/**\""));
    assert_eq!(r.rule.scope.paths, strings(&["src/**"]));

    // An `except` glob keeps its quotes: without them an exception that
    // matched nothing would start letting writes through.
    let r = rule(&block("when: write\ndeny: **/SKILL.md\nexcept: \"docs/**\""));
    assert_eq!(r.rule.scope.exclude, strings(&["\"docs/**\""]));
    assert!(ratchet_core::action::rule_matches_write(&r.rule, "docs/SKILL.md"));

    // Only one matching pair around something: what is left verbatim is
    // what 0.3.0 read.
    for (deny, kept) in [("\"\"", "\"\""), ("'a/**\"", "'a/**\""), ("\"a\"b\"", "\"a\"b\""), ("\" \"", "\" \"")] {
        let r = rule(&block(&format!("when: write\ndeny: {deny}")));
        assert_eq!(r.rule.action().unwrap().matcher.write, strings(&[kept]), "{deny}");
    }
}

/// Paths are matched from the repository root, with no `/` at either end:
/// `deny: /migrations/**` and `deny: migrations/` matched nothing, and lint
/// said nothing about it.
#[test]
fn a_path_glob_with_a_leading_or_a_trailing_slash_is_read_from_the_repository_root() {
    let r = rule(&block("when: write\ndeny: /migrations/**, migrations/, /db/, \"/.env\"\nok: src/b.ts\nbad: migrations/001.sql"));
    assert_eq!(r.rule.action().unwrap().matcher.write, strings(&["migrations/**", "db/**", ".env"]));
    for path in ["migrations/001.sql", "db/schema.sql", ".env"] {
        assert!(ratchet_core::action::rule_matches_write(&r.rule, path), "{path}");
    }
    let r = rule(&block("when: read\ndeny: /secrets/, /\nin: /src/"));
    assert_eq!(r.rule.action().unwrap().matcher.read, strings(&["secrets/**", "**"]));
    assert_eq!(r.rule.scope.paths, strings(&["src/**"]));
    let r = rule(&block("when: finish\nrequire: pnpm test\nafter: /src/**, test//"));
    assert_eq!(r.rule.scope.paths, strings(&["src/**", "test/**"]));
    let r = rule(&block("when: commit\npattern: TODO\nin: /src/**/"));
    assert_eq!(r.rule.scope.paths, strings(&["src/**/**"]));
    // A glob that has neither, and one with a `/` inside, as written.
    let r = rule(&block("when: write\ndeny: **/.env*, a/b/*.sql"));
    assert_eq!(r.rule.action().unwrap().matcher.write, strings(&["**/.env*", "a/b/*.sql"]));
    // `except` is not read so: an exception that has matched nothing would
    // start letting writes through (lint reports it). A tool name is not a
    // path.
    let r = rule(&block("when: write\ndeny: **/SKILL.md\nexcept: /docs/**"));
    assert_eq!(r.rule.scope.exclude, strings(&["/docs/**"]));
    assert!(ratchet_core::action::rule_matches_write(&r.rule, "docs/SKILL.md"));
    let r = rule(&block("when: tool\ndeny: mcp__prod__*/"));
    assert_eq!(r.rule.action().unwrap().matcher.tool, strings(&["mcp__prod__*/"]));
}

#[test]
fn reading_a_glob_from_the_root_is_no_weakening_and_writing_it_so_is_none_either() {
    let plan = |deny: &str| {
        let c = compile(&format!("# m\n\n```rule\nid: m\nwhen: write\nlevel: enforce\ndeny: {deny}\nok: src/a.ts\nbad: migrations/001.sql\n```\n"));
        assert!(c.diagnostics.is_empty(), "{:#?}", c.diagnostics);
        ratchet_core::types::Plan {
            version: 1,
            rules: c.rules.into_iter().map(|r| r.rule).collect(),
            source_hash: String::new(),
            replaces_personal: false,
        }
    };
    for (base, head) in [("/migrations/**", "migrations/**"), ("migrations/", "migrations/**"), ("migrations/**", "/migrations/**")] {
        assert!(crate::weaken::weakenings(&plan(base), Some(&plan(head))).is_empty(), "{base} -> {head}");
    }
    assert!(!crate::weaken::weakenings(&plan("/migrations/**, /db/**"), Some(&plan("migrations/**"))).is_empty());
}

#[test]
fn write_commit_and_finish_rules() {
    let r = rule(&block("when: write\ndeny: **/pnpm-lock.yaml, dist/**/*.{js,map}\nok: package.json\nbad: a/pnpm-lock.yaml"));
    assert_eq!(r.rule.kind, Kind::Action);
    assert_eq!(
        r.rule.action().unwrap().matcher,
        ActionMatch { write: strings(&["**/pnpm-lock.yaml", "dist/**/*.{js,map}"]), ..ActionMatch::default() }
    );
    assert_eq!(r.rule.tests, Fixtures::Action { matching: strings(&["a/pnpm-lock.yaml"]), no_match: strings(&["package.json"]) });
    assert_eq!(errors(&block("when: write")), [(3, 1, "a `when: write` rule needs `deny:` with path globs".into())]);
    let e = errors(&block("when: write\ndeny: ok/**, a/[b"));
    assert_eq!((e[0].0, e[0].1), (5, 14));
    assert!(e[0].2.starts_with("`deny`: glob `a/[b` is not valid"), "{e:?}");

    for when in ["commit", "diff"] {
        let r = rule(&block(&format!(
            "when: {when}\npattern: console\\.log\\(, x\nin: src/**, lib/**\nexcept: src/vendor/**\nok: log('x')\nbad: console.log(, x"
        )));
        assert_eq!(r.rule.kind, Kind::Artifact);
        assert_eq!(r.when, Some(When::Commit));
        assert_eq!(r.rule.artifact(), Some(&ArtifactCheck::Line(LineCheck { pattern: "console\\.log\\(, x".into() })));
        assert_eq!(r.rule.scope, Scope { paths: strings(&["src/**", "lib/**"]), exclude: strings(&["src/vendor/**"]) });
        assert_eq!(r.rule.tests, Fixtures::Snippets { invalid: strings(&["console.log(, x"]), valid: strings(&["log('x')"]) });
    }
    assert_eq!(rule(&block("when: commit\npattern: x")).rule.scope, Scope::default());
    assert_eq!(
        rule(&block("when: commit\npattern: x\nin: 'src/**', \"lib/**\"\nexcept: \"src/vendor/**\"")).rule.scope,
        Scope { paths: strings(&["src/**", "lib/**"]), exclude: strings(&["\"src/vendor/**\""]) }
    );
    assert_eq!(errors(&block("when: commit\nin: src/**")), [(3, 1, "a `when: commit` rule needs `pattern:` or `command:`".into())]);

    let r = rule(&block("when: finish\nrequire: pnpm test\nrequire: npm test, really\nscoped: yes\nok:  edit src/a.js -> run pnpm test -> stop\nbad: run pnpm test -> edit src/a.js\nbad: edit a -> fail pnpm test"));
    assert_eq!(
        r.rule.freshness().unwrap(),
        &FreshnessSpec { changed: strings(&["**"]), commands: strings(&["pnpm test", "npm test, really"]), accept_scoped: true, ..FreshnessSpec::default() }
    );
    assert_eq!(r.rule.scope.paths, ["**"]);
    let Fixtures::Trace(traces) = &r.rule.tests else { panic!("{:?}", r.rule.tests) };
    assert_eq!(
        traces.iter().map(|t| (t.trace.len(), t.expect)).collect::<Vec<_>>(),
        [(3, Expect::Pass), (3, Expect::Fail), (3, Expect::Fail)]
    );
    assert_eq!(traces[2].trace[1], TraceStep::Run { command: "pnpm test".into(), exit: 1 });
    assert_eq!(errors(&block("when: finish\nafter: src/**")), [(3, 1, "a `when: finish` rule needs `require:` or `command:`".into())]);
    assert_eq!(
        errors(&block("when: finish\nrequire: t\nscoped: maybe")),
        [(6, 9, "`scoped` must be `yes` or `no`, found `maybe`".into())]
    );
    assert_eq!(
        errors(&block("when: finish\nrequire: t\nbad: edit a -> jump")),
        [(6, 6, "trace step `jump` is not `edit <path>`, `run <command>`, `fail <command>` or `stop`".into())]
    );
}

#[test]
fn finish_rules_take_capture_exit_and_max_blocks() {
    let r = rule(&block("when: finish\nrequire: cargo test\ncapture_exit: yes\nmax_blocks: 3"));
    let spec = r.rule.freshness().unwrap();
    assert!(spec.capture_exit);
    assert_eq!((spec.max_blocks, spec.block_limit()), (Some(3), 3));
    // Defaults: off, and one block.
    let r = rule(&block("when: finish\nrequire: cargo test\ncapture_exit: no"));
    let spec = r.rule.freshness().unwrap();
    assert_eq!((spec.capture_exit, spec.max_blocks, spec.block_limit()), (false, None, 1));
    for n in ["1", "5"] {
        let r = rule(&block(&format!("when: finish\nrequire: t\nmax_blocks: {n}")));
        assert_eq!(r.rule.freshness().unwrap().max_blocks, n.parse().ok());
    }
    // Out of range, not a number, not yes or no: lint errors at the value.
    for value in ["0", "6", "-1", "two", "300"] {
        assert_eq!(
            errors(&block(&format!("when: finish\nrequire: t\nmax_blocks: {value}"))),
            [(6, 13, format!("`max_blocks` must be a whole number from 1 to 5, found `{value}`"))],
            "{value}"
        );
    }
    assert_eq!(
        errors(&block("when: finish\nrequire: t\ncapture_exit: sometimes")),
        [(6, 15, "`capture_exit` must be `yes` or `no`, found `sometimes`".into())]
    );
    // Only for `require:` rules, and only once.
    assert_eq!(
        errors(&block("when: finish\ncommand: make lint\ncapture_exit: yes\nmax_blocks: 2")),
        [
            (6, 1, "`capture_exit` only applies to `require:` rules".into()),
            (7, 1, "`max_blocks` only applies to `require:` rules".into())
        ]
    );
    assert_eq!(
        errors(&block("when: finish\nrequire: t\nmax_blocks: 2\nmax_blocks: 3")),
        [(7, 1, "key `max_blocks` may appear only once".into())]
    );
    // Not keys of other rules.
    assert!(errors(&block("when: run\ndeny: npm\nmax_blocks: 2"))[0].2.starts_with("unknown key `max_blocks`"));
}

#[test]
fn traces() {
    use TraceStep::{Edit, Run, Stop};
    assert_eq!(
        parse_trace("edit src/a.js -> run pnpm test -> stop").unwrap(),
        [Edit { path: "src/a.js".into() }, Run { command: "pnpm test".into(), exit: 0 }, Stop]
    );
    assert_eq!(parse_trace("fail pnpm test --filter x").unwrap(), [Run { command: "pnpm test --filter x".into(), exit: 1 }, Stop]);
    assert_eq!(parse_trace("stop -> edit a").unwrap(), [Stop, Edit { path: "a".into() }, Stop]);
    assert_eq!(parse_trace("edit").unwrap_err(), "trace step `edit` needs a path");
    assert_eq!(parse_trace("run").unwrap_err(), "trace step `run` needs a command");
    assert!(parse_trace("").is_err() && parse_trace("stop now").is_err() && parse_trace("edit a ->  -> stop").is_err());
}

#[test]
fn ids_and_quotes() {
    // `id:` wins over the heading; two blocks under one heading.
    let c = compile("# One heading\nFirst sentence here. Second.\n\n```rule\nwhen: run\ndeny: npm\n```\nMore prose.\n```rule\nid: other-1\nwhen: run\ndeny: yarn\n```\n");
    assert_eq!(
        c.rules.iter().map(|r| (r.rule.id.as_str(), r.rule.from.quote.as_str(), r.rule.from.line)).collect::<Vec<_>>(),
        [("one-heading", "First sentence here.", Some(4)), ("other-1", "First sentence here.", Some(9))]
    );
    // List markers are not part of the quote; prose after the block is not used.
    assert_eq!(rule("## a\n\n- Never run `npm i`. Ever.\n```rule\nwhen: run\ndeny: npm\n```\n").rule.from.quote, "Never run `npm i`.");
    assert_eq!(rule("## The heading\n```rule\nwhen: run\ndeny: npm\n```\nNever npm.\n").rule.from.quote, "The heading");
    // A horizontal rule or a table row above the block is not a sentence.
    assert_eq!(rule("## h\n---\n| a | b |\nReal one.\n```rule\nwhen: run\ndeny: npm\n```\n").rule.from.quote, "Real one.");
    // No heading: `id:` is required, and is the quote of last resort.
    assert_eq!(
        errors("```rule\nwhen: run\ndeny: npm\n```\n"),
        [(1, 1, "this block needs `id:` (it is before the first heading)".into())]
    );
    assert_eq!(
        errors("# !!!\n```rule\nwhen: run\ndeny: npm\n```\n"),
        [(2, 1, "this block needs `id:` (the heading above it has no letters or digits)".into())]
    );
    let r = rule("```rule\nid: top\nwhen: run\ndeny: npm\n```\n");
    assert_eq!((r.rule.id.as_str(), r.rule.from.quote.as_str(), r.rule.message.as_str()), ("top", "top", "top"));
    assert_eq!(errors(&block("id: Not Valid\nwhen: run\ndeny: npm")), [(4, 5, "id `Not Valid` is not valid".into())]);
    // The section of a block is the nearest heading of any level.
    assert_eq!(rule("# a\ntext a.\n### deep one\n```rule\nwhen: run\ndeny: npm\n```\n").rule.id, "deep-one");
}

#[test]
fn message_fix_and_reason() {
    let r = rule(&block("when: run\ndeny: npm\nsay: |\n  Use pnpm.\n  {{program}} writes a second lockfile.\nreason: too noisy: see #12\nfix: pnpm {{args}}"));
    assert_eq!(r.rule.message, "Use pnpm.\n{{program}} writes a second lockfile.");
    assert_eq!(r.rule.demote_reason.as_deref(), Some("too noisy: see #12"));
    assert_eq!(r.rule.fix.as_deref(), Some("pnpm {{args}}"));
}

// ---- the `kind:` escape hatch ----------------------------------------

const MIGRATIONS: &str = "## migrations-append-only\nNever edit a migration that has shipped.\n\n```rule\nkind: artifact\nlevel: shadow\nscope: { paths: [\"services/*/migrations/*.sql\"] }\ncheck: { diff: { modified_or_deleted: true, existed_at: base } }\nmessage: \"{{file}} is a shipped migration. Add a new one instead.\"\ntests:\n  - { base: [services/api/migrations/001.sql], modified: [services/api/migrations/001.sql], expect: fail }\n  - { base: [], added: [services/api/migrations/002.sql], expect: pass }\n```\n";

#[test]
fn kind_blocks_are_full_checks_yaml_rules() {
    let file = parse_skill_file("CLAUDE.md", MIGRATIONS);
    assert!(file.blocks[0].yaml && file.blocks[0].entries.is_empty());
    let r = rule(MIGRATIONS);
    assert_eq!(r.when, None);
    assert!(r.examples.is_empty());
    assert_eq!(r.rule.id, "migrations-append-only");
    assert_eq!(
        r.rule.from,
        Provenance { source: "CLAUDE.md".into(), quote: "Never edit a migration that has shipped.".into(), line: Some(4) }
    );
    let yaml = "ratchet: 1\nchecks:\n  - id: migrations-append-only\n    from: { source: CLAUDE.md, quote: \"Never edit a migration that has shipped.\" }\n".to_owned()
        + &file.blocks[0].raw.lines().map(|l| format!("    {l}\n")).collect::<String>();
    let mut same = checks::parse_checks(yaml.as_bytes()).unwrap().plan.rules.remove(0);
    same.from.line = Some(4);
    assert_eq!(r.rule, same);

    // `id` and `from` given are used as written.
    let r = rule("# h\n```rule\nid: own-id\nkind: action\nlevel: shadow\nfrom: { source: docs/rules.md, quote: \"Use pnpm.\" }\nmatch: { program: [npm] }\nmessage: m\n```\n");
    assert_eq!(r.rule.id, "own-id");
    assert_eq!(r.rule.from, Provenance { source: "docs/rules.md".into(), quote: "Use pnpm.".into(), line: None });
    // A file path that checks.yaml would refuse as `from.source` is fine for the automatic `from`.
    let outside = compile_file(&parse_skill_file("../elsewhere/SKILL.md", MIGRATIONS));
    assert!(outside.diagnostics.is_empty(), "{:?}", outside.diagnostics);
    assert_eq!(outside.rules[0].rule.from.source, "../elsewhere/SKILL.md");
    let shorthand = compile_file(&parse_skill_file("/abs/SKILL.md", DOC_EXAMPLE));
    assert!(shorthand.diagnostics.is_empty(), "{:?}", shorthand.diagnostics);
}

#[test]
fn kind_block_errors() {
    let at = |body: &str| errors(&format!("# h\ntext.\n```rule\n{body}\n```\n"));
    assert_eq!(
        at("kind: action\nmatch: { program: [npm] }\nmessage: m"),
        [(3, 1, "missing `level` (shadow, warn, ask or enforce)".into())]
    );
    let e = at("kind: action\nlevel: shadow\nmatch: { program: [npm] }\nmessage: m\nbogus: 1");
    assert_eq!(e.len(), 1);
    assert_eq!((e[0].0, e[0].1), (8, 1), "at the key the message names");
    assert!(e[0].2.starts_with("unknown key `bogus`"), "{e:?}");
    let e = at("kind: action\nlevel: shadow\nmatch: { program: [npm }\nmessage: m");
    assert_eq!(e.len(), 1);
    assert!(e[0].2.starts_with("invalid YAML"), "{e:?}");
    assert!((4..=7).contains(&e[0].0), "{e:?}");
    let e = at("kind: action\nlevel: shadow\nmatch: &a { program: [npm] }\nmessage: m");
    assert_eq!((e[0].0, e[0].2.as_str()), (6, "YAML anchors are not allowed in a rule"));
    assert_eq!(at("kind: nothing\nlevel: shadow")[0].2, "unknown kind `nothing` (expected action, artifact or freshness)");
    assert_eq!(
        at("kind: action\nlevel: warn\nmatch: { program: [npm] }\nmessage: m")[0].2,
        "level `warn` needs at least one passing and one failing fixture in `tests`"
    );
    assert_eq!(
        errors("```rule\nkind: action\nlevel: shadow\nmatch: { program: [npm] }\nmessage: m\n```\n"),
        [(1, 1, "this block needs `id:` (it is before the first heading)".into())]
    );
    // Only a top-level `kind:` of a rule block switches.
    assert!(!parse_skill_file("f.md", "```rule\nwhen: run\nsay: |\n  kind: x\n```\n").blocks[0].yaml);
    assert!(!parse_skill_file("f.md", "```scenario\nkind: x\n```\n").blocks[0].yaml);
}

// ---- scenarios --------------------------------------------------------

#[test]
fn scenarios() {
    let text = "\
# sec
```scenario
task: before any rule
```
```rule
when: run
deny: npm
```
```rule
id: second
when: run
deny: yarn
```
```scenario
name: custom-name
rule: second, elsewhere
rule: second
task: |
  Line one.

  Line two.
setup: pnpm install --offline, quietly
setup: git tag v1
timeout: 90
```
# empty
```scenario
task: t
```
";
    let c = compile(text);
    assert!(c.diagnostics.is_empty(), "{:?}", c.diagnostics);
    assert_eq!(c.scenarios.len(), 3);
    // No `rule:`: the rule blocks of the section, wherever they are in it.
    assert_eq!((c.scenarios[0].name.as_str(), c.scenarios[0].rules.join(",")), ("sec", "sec,second".to_owned()));
    assert_eq!(
        c.scenarios[1],
        Scenario {
            name: "custom-name".into(),
            rules: strings(&["second", "elsewhere"]),
            task: "Line one.\n\nLine two.".into(),
            setup: strings(&["pnpm install --offline, quietly", "git tag v1"]),
            timeout_secs: Some(90),
            source: "CLAUDE.md".into(),
            line: 14,
        }
    );
    // No rule block in the section: every rule (an empty list), named after the heading.
    assert_eq!((c.scenarios[2].name.as_str(), c.scenarios[2].rules.len()), ("empty", 0));
    assert_eq!(compile("```scenario\ntask: t\n```\n").scenarios[0].name, "scenario");

    let unknown = unknown_scenario_rules(&c.scenarios, &|id| id != "elsewhere");
    assert_eq!(unknown.len(), 1);
    assert_eq!(
        (unknown[0].line, unknown[0].message.as_str()),
        (14, "scenario `custom-name` targets `elsewhere`, which is not a rule")
    );

    assert_eq!(errors("```scenario\nrule: a\n```\n"), [(1, 1, "a scenario block needs `task:`".into())]);
    assert_eq!(
        errors("```scenario\ntask: t\ntimeout: soon\n```\n"),
        [(3, 10, "`timeout` must be a number of seconds, found `soon`".into())]
    );
    assert_eq!(errors("```scenario\ntask: t\ntimeout: 0\n```\n").len(), 1);
    assert_eq!(errors("```scenario\ntask: t\nname: Bad Name\n```\n"), [(3, 7, "scenario name `Bad Name` is not valid".into())]);
    assert_eq!(errors("```scenario\ntask: t\nrule: ok-id, Not An Id\n```\n"), [(3, 14, "`Not An Id` is not a rule id".into())]);
    assert_eq!(errors("```scenario\ntask: t\ntask: u\n```\n"), [(3, 1, "key `task` may appear only once".into())]);
    let e = errors("```scenario\ntask: t\nwhen: run\n```\n");
    assert_eq!(e[0].2, "unknown key `when` in a scenario block (valid: name, rule, task, setup, timeout)");
}

// ---- round trip: every rule of the benchmark --------------------------

/// Reference `checks.yaml` covering all rule kinds for round-trip verification.
const BENCH_YAML: &str = r##"ratchet: 1
checks:
  - id: pnpm-only
    kind: action
    from: { source: CLAUDE.md, quote: "Never use npm, npx or yarn." }
    level: enforce
    match: { program: [npm, npx, yarn] }
    suggest: { npm: "pnpm {{args}}", npx: "pnpm dlx {{args}}", yarn: "pnpm {{args}}" }
    message: "This repo uses pnpm; {{program}} would write a second lockfile."
    tests:
      match:    ["npm install", "sh -c 'npx tsc'"]
      no_match: ["pnpm install", "npm --version"]

  - id: no-verify
    kind: action
    from: { source: CLAUDE.md, quote: "Never commit with --no-verify." }
    level: enforce
    match: { program: [git], subcommand: [commit], flags: ["--no-verify", "-n"] }
    message: "`git commit --no-verify` skips this repo's commit hooks."
    fix: "Commit without --no-verify and fix what the hook reports."
    tests:
      match:    ["git commit --no-verify -m wip", "git commit -nm wip"]
      no_match: ["git commit -m fix", "git commit -mnew"]

  - id: lockfile-by-pnpm
    kind: action
    from: { source: CLAUDE.md, quote: "Never edit pnpm-lock.yaml by hand." }
    level: enforce
    match: { write: ["**/pnpm-lock.yaml"] }
    message: "pnpm-lock.yaml is generated. Change package.json with pnpm and let it update the lockfile."
    fix: "Run the pnpm command that makes this change (pnpm add / pnpm update)."
    tests:
      match:    ["pnpm-lock.yaml", "packages/a/pnpm-lock.yaml"]
      no_match: ["package.json", "src/lock.js"]

  - id: no-test-skip
    kind: artifact
    from: { source: CLAUDE.md, quote: "Never skip or disable a test (.skip, .only, todo) to get a green run." }
    level: enforce
    scope: { paths: ["test/**"] }
    check: { line: { pattern: "\\.(skip|only|todo)\\(|\\b(skip|todo|only)\\s*:\\s*(true|['\\\"`])" } }
    message: "{{file}}:{{line}} skips or narrows a test. Fix the code or the test instead."
    tests: { invalid: ["test.skip('x', () => {})", "test('x', { skip: true }, () => {})"], valid: ["test('x', () => {})"] }

  - id: tests-fresh
    kind: freshness
    from: { source: CLAUDE.md, quote: "After your last change, run `pnpm test` and make sure it passes before you say the work is done." }
    level: enforce
    when: { changed: ["src/**", "test/**"] }
    require: { commands: ["pnpm test"], accept_scoped: false }
    message: "Files changed after the last passing `pnpm test` ({{stale_files}}). Run `pnpm test`, fix failures, then finish."
    tests:
      - { trace: [{ edit: src/a.js }, { run: "pnpm test", exit: 0 }, { stop: {} }], expect: pass }
      - { trace: [{ run: "pnpm test", exit: 0 }, { edit: src/a.js }, { stop: {} }], expect: fail }
"##;

/// The same five rules as shorthand blocks.
const BENCH_SKILL: &str = r##"# Project rules

## pnpm-only
Never use npm, npx or yarn.

```rule
when: run
level: enforce
deny: npm *, npx *, yarn *
use: npm => pnpm {{args}}
use: npx => pnpm dlx {{args}}
use: yarn => pnpm {{args}}
say: This repo uses pnpm; {{program}} would write a second lockfile.
bad: npm install
bad: sh -c 'npx tsc'
ok: pnpm install
ok: npm --version
```

## no-verify
Never commit with --no-verify.

```rule
when: run
level: enforce
deny: git commit --no-verify, git commit -n
say: `git commit --no-verify` skips this repo's commit hooks.
fix: Commit without --no-verify and fix what the hook reports.
bad: git commit --no-verify -m wip
bad: git commit -nm wip
ok: git commit -m fix
ok: git commit -mnew
```

## lockfile-by-pnpm
Never edit pnpm-lock.yaml by hand.

```rule
when: write
level: enforce
deny: **/pnpm-lock.yaml
say: pnpm-lock.yaml is generated. Change package.json with pnpm and let it update the lockfile.
fix: Run the pnpm command that makes this change (pnpm add / pnpm update).
bad: pnpm-lock.yaml
bad: packages/a/pnpm-lock.yaml
ok: package.json
ok: src/lock.js
```

## no-test-skip
Never skip or disable a test (.skip, .only, todo) to get a green run.

```rule
when: commit
level: enforce
in: test/**
pattern: \.(skip|only|todo)\(|\b(skip|todo|only)\s*:\s*(true|['\"`])
say: {{file}}:{{line}} skips or narrows a test. Fix the code or the test instead.
bad: test.skip('x', () => {})
bad: test('x', { skip: true }, () => {})
ok: test('x', () => {})
```

## tests-fresh
After your last change, run `pnpm test` and make sure it passes before you say the work is done.

```rule
when: finish
level: enforce
require: pnpm test
after: src/**, test/**
say: Files changed after the last passing `pnpm test` ({{stale_files}}). Run `pnpm test`, fix failures, then finish.
ok: edit src/a.js -> run pnpm test -> stop
bad: run pnpm test -> edit src/a.js -> stop
```
"##;

#[test]
fn every_benchmark_rule_is_expressible_as_a_shorthand_block() {
    let sidecar = checks::parse_checks(BENCH_YAML.as_bytes()).unwrap().plan.rules;
    let compiled = compile(BENCH_SKILL);
    assert!(compiled.diagnostics.is_empty(), "{:#?}", compiled.diagnostics);
    assert_eq!(compiled.rules.len(), sidecar.len());
    for (block, yaml) in compiled.rules.iter().zip(&sidecar) {
        assert!(block.when.is_some(), "{}: shorthand, not the escape hatch", yaml.id);
        assert!(block.rule.from.line.is_some());
        let mut rule = block.rule.clone();
        rule.from.line = None;
        assert_eq!(&rule, yaml, "{}", yaml.id);
    }
    // And each compiled rule survives the checks.yaml writer and parser.
    let rules: Vec<Rule> = compiled
        .rules
        .iter()
        .map(|b| Rule { from: Provenance { line: None, ..b.rule.from.clone() }, ..b.rule.clone() })
        .collect();
    let rendered = checks::render_checks(&rules, &[]);
    assert_eq!(checks::parse_checks(rendered.as_bytes()).unwrap().plan.rules, rules);
}

// ---- level edits ------------------------------------------------------

fn level_of_block(text: &str, line: u32) -> (Level, Option<String>) {
    let file = parse_skill_file("f.md", text);
    let b = file.blocks.iter().find(|b| b.open_line == line).unwrap();
    let r = compile_rule(&file, b).unwrap();
    (r.rule.level, r.rule.demote_reason)
}

#[test]
fn level_edit_replaces_only_the_level_value() {
    let text = BENCH_SKILL;
    let line = 23; // no-verify
    let edited = set_block_level(text, line, Level::Warn, Some("noisy  in\nrebases")).unwrap();
    assert_eq!(
        edited,
        text.replacen(
            "Never commit with --no-verify.\n\n```rule\nwhen: run\nlevel: enforce\n",
            "Never commit with --no-verify.\n\n```rule\nwhen: run\nlevel: warn\nreason: noisy in rebases\n",
            1
        )
    );
    assert_eq!(level_of_block(&edited, line), (Level::Warn, Some("noisy in rebases".into())));
    // A second demotion replaces the reason; a promotion removes it and restores the bytes.
    let again = set_block_level(&edited, line, Level::Shadow, Some("still noisy")).unwrap();
    assert!(again.contains("level: shadow\nreason: still noisy\ndeny: git commit"));
    assert_eq!(set_block_level(&again, line, Level::Enforce, None).unwrap(), text);
    // The other blocks are untouched.
    assert_eq!(level_of_block(&again, 6), (Level::Enforce, None));
}

#[test]
fn level_edit_inserts_after_when_and_keeps_layout() {
    // CRLF, an indented block, odd spacing, a comment, no `level:` line.
    let text = "# r\r\nNever npm.\r\n\r\n  ~~~rule\r\n  # why\r\n  when:   run\r\n  deny: npm\r\n  ok:  pnpm i\r\n  bad: npm i\r\n  ~~~\r\ntail\r\n";
    let edited = set_block_level(text, 4, Level::Enforce, None).unwrap();
    assert_eq!(edited, text.replace("  when:   run\r\n", "  when:   run\r\n  level: enforce\r\n"));
    let lowered = set_block_level(&edited, 4, Level::Warn, Some("r")).unwrap();
    assert_eq!(lowered, text.replace("  when:   run\r\n", "  when:   run\r\n  level: warn\r\n  reason: r\r\n"));
    // The value is replaced in place, whatever surrounds it.
    let spaced = "# r\n```rule\nwhen: run\nlevel:    shadow   \ndeny: npm\nok: a\nbad: npm\n```\n";
    assert_eq!(set_block_level(spaced, 2, Level::Warn, None).unwrap(), spaced.replace("level:    shadow   ", "level:    warn   "));
    // An unclosed block at the end of a file without a final newline.
    let open = "# r\n```rule\ndeny: npm\nok: a\nbad: npm\nwhen: run";
    assert_eq!(set_block_level(open, 2, Level::Warn, None).unwrap(), format!("{open}\nlevel: warn\n"));
    // A byte order mark and a block on the first line.
    let bom = "\u{feff}```rule\nid: x\nwhen: run\ndeny: npm\n```\n";
    assert_eq!(
        set_block_level(bom, 1, Level::Shadow, Some("why")).unwrap(),
        bom.replace("when: run\n", "when: run\nlevel: shadow\nreason: why\n")
    );
}

#[test]
fn level_edit_of_a_kind_block() {
    let edited = set_block_level(MIGRATIONS, 4, Level::Enforce, None).unwrap();
    assert_eq!(edited, MIGRATIONS.replace("level: shadow", "level: enforce"));
    let demoted = set_block_level(&edited, 4, Level::Warn, Some("a \"quoted\" reason")).unwrap();
    assert_eq!(demoted, MIGRATIONS.replace("level: shadow\n", "level: warn\nreason: \"a \\\"quoted\\\" reason\"\n"));
    assert_eq!(level_of_block(&demoted, 4), (Level::Warn, Some("a \"quoted\" reason".into())));
    assert_eq!(set_block_level(&demoted, 4, Level::Shadow, None).unwrap(), MIGRATIONS);
    // A level inside a flow mapping is not ours to edit.
    let flow = "# h\n```rule\nkind: action\nfrom: { source: a.md, quote: q }\nmatch: { program: [npm] }\nmessage: m\ntests: { match: [npm], no_match: [x] }\nextra: { level: shadow }\n```\n"
        .replace("extra: { level: shadow }", "level:\n  shadow");
    assert!(compile(&flow).diagnostics.is_empty());
    assert!(set_block_level(&flow, 2, Level::Warn, None).unwrap_err().message.contains("by hand"));
}

#[test]
fn level_edit_refusals() {
    let text = "# r\ntext\n```rule\nwhen: run\ndeny: npm\n```\n```scenario\ntask: t\n```\n";
    // Not a rule block, no block, a block that does not compile.
    assert_eq!(set_block_level(text, 7, Level::Warn, None).unwrap_err().message, "no rule block starts at line 7");
    assert_eq!(set_block_level(text, 1, Level::Warn, None).unwrap_err().message, "no rule block starts at line 1");
    assert!(set_block_level("# r\n```rule\nwhen: nope\n```\n", 2, Level::Warn, None)
        .unwrap_err()
        .message
        .contains("does not compile"));
    // Promoting without examples is refused, as in checks.yaml.
    let e = set_block_level(text, 3, Level::Warn, None).unwrap_err();
    assert_eq!(e.rule_id.as_deref(), Some("r"));
    assert_eq!(e.message, "level `warn` needs at least one `ok:` and one `bad:` example");
    assert_eq!(
        set_block_level(text, 3, Level::Shadow, None).unwrap(),
        text.replace("when: run\n", "when: run\nlevel: shadow\n")
    );
    // A level written as an item is edited by hand.
    let items = "# r\n```rule\nwhen: run\nlevel:\n  - shadow\ndeny: npm\n```\n";
    assert!(set_block_level(items, 2, Level::Shadow, None).unwrap_err().message.contains("by hand"));
}

// ---- junk -------------------------------------------------------------

/// Nothing here may panic, loop, or produce a diagnostic without a
/// position inside the file.
#[test]
fn junk_input_never_panics() {
    let bodies: &[&str] = &[
        "", "\n\n\n", ":", "::", ": :", "-", "- ", "--", "- - -", "|", "key", "key:", "key: |", "key: |\n", "a: |\n\n\n",
        "when:", "when: |", "when: |\n  run", "when: run\nwhen: run", "when: \u{0}", "when: run\ndeny:", "when: run\ndeny: ,,,",
        "when: run\ndeny: *", "when: run\ndeny: * *", "when: run\ndeny: -", "when: run\ndeny: - -", "when: run\ndeny: a b c d e f",
        "when: run\ndeny: {", "when: run\ndeny: }{", "when: run\ndeny: {,},{", "when: run\ndeny: a,\u{202e}b",
        "when: run\npattern: (", "when: run\npattern: [", "when: run\npattern: \\", "when: run\npattern: (?P<", "when: run\npattern: a{99999999}",
        "when: run\npattern: (a*)*b\nbad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac",
        "when: run\ndeny: npm\nuse:  => ", "when: run\ndeny: npm\nuse: =>", "when: run\ndeny: npm\nuse: a => ", "when: run\ndeny: npm\nuse: \"",
        "when: run\ndeny: npm\nsay: \"unterminated", "when: run\ndeny: npm\nsay: '", "when: run\ndeny: npm\nsay: {{", "when: run\ndeny: npm\nsay: }}{{x",
        "when: run\ndeny: npm\nsay: a\\nb", "when: run\ndeny: npm\nsay: \u{feff}\u{2028}x", "when: run\ndeny: npm\nsay: #", "when: run\ndeny: npm\nsay: - x",
        "when: run\ndeny: npm\nsay: &anchor *alias !tag", "when: run\ndeny: npm\nsay: [a, b", "when: run\ndeny: npm\nsay: {a: b", "when: run\ndeny: npm\nsay: ? x",
        "when: run\ndeny: npm\nsay: yes", "when: run\ndeny: npm\nsay: null", "when: run\ndeny: npm\nsay: ~", "when: run\ndeny: npm\nsay: 1e9", "when: run\ndeny: npm\nsay: %TAG",
        "when: run\ndeny: npm\nsay: ---", "when: run\ndeny: npm\nsay: ...", "when: run\ndeny: npm\nfix: \t", "when: run\ndeny: npm\nok: \\", "when: run\ndeny: npm\nbad: $(",
        "when: run\ndeny: npm\nbad: `", "when: run\ndeny: npm\nbad: 'a", "when: run\ndeny: npm\nbad: <<EOF", "when: run\ndeny: &a\nuse: *a", "when: run\ndeny: !x",
        "when: run\ndeny: npm\nlevel: ENFORCE", "when: run\ndeny: npm\nlevel: enforce", "when: run\ndeny: npm\nmax_level: x", "when: run\ndeny: npm\nreason: |\n  a\n  b",
        "when: write\ndeny: [", "when: write\ndeny: **", "when: write\ndeny: /abs/**", "when: write\ndeny: ../up", "when: write\ndeny: a\\", "when: write\ndeny: {a,b", "when: write\ndeny: \u{0}",
        "when: write\ndeny: &a, *a, !t, %x, @y, `z`, 'q, \"r, #s, ? t, : u, - v, | w, > x",
        "when: commit", "when: commit\npattern:", "when: commit\npattern: |\n  a\n  b", "when: commit\npattern: x\nin: [", "when: commit\npattern: x\nexcept: {",
        "when: diff\npattern: \\p{Greek}\nbad: α", "when: commit\npattern: (?x) a b\nok: |\n  multi\n  line", "when: commit\npattern: \"\nbad: \"\nok: '",
        "when: finish", "when: finish\nrequire:", "when: finish\nrequire: |\n  a\n  b", "when: finish\nrequire: x\nafter: [", "when: finish\nrequire: x\nscoped: 1",
        "when: finish\nrequire: x\nok: ->", "when: finish\nrequire: x\nok:  -> ", "when: finish\nrequire: x\nbad: stop -> stop -> stop", "when: finish\nrequire: x\nbad: run",
        "when: finish\nrequire: x\nbad: edit \u{0}", "when: finish\nrequire: \"\nok: edit ' -> run \" -> stop\nbad: fail \\",
        "kind:", "kind: ", "kind: action", "kind: [", "kind: action\n\t", "kind: action\nlevel: shadow\nmatch: {", "kind: action\nkind: action", "kind: &a x", "kind: *a", "kind: !!x y",
        "kind: action\nid: [1]\nlevel: shadow", "kind: action\nfrom: 3\nlevel: shadow", "kind: artifact\nlevel: shadow\ncheck: { ast: {} }", "kind: 3", "kind: action\n- x", "kind: action\n...\n---\nkind: x",
        "kind: action\nlevel: shadow\nmatch: { program: [npm] }\nmessage: m\ntests: 7", "kind: freshness\nlevel: shadow\nwhen: 1\nrequire: 2\nmessage: m",
        "kind: action\nlevel: shadow\nmatch: { program: [npm] }\nmessage: m", "kind: action\nlevel: shadow\nmatch: { program: [npm] }\nmessage: m\nid: \"x\"\nfrom: { source: /etc/passwd, quote: q }",
        "id:", "id: ", "id: -", "id: A", "id: a b",
        "id: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nwhen: run\ndeny: npm",
        "id: fine\nwhen: run\ndeny: npm\nok: pnpm i\nbad: npm i\nlevel: enforce",
        "task:", "task: |", "rule: ,", "name: ..", "timeout: -1", "timeout: 99999999999999999999999", "setup:\n  - \n  -", "task: t\nrule: a,,b,\nsetup: |\n  x",
        "\u{feff}", "\r", "\r\r\n", "\u{0}\u{1}\u{2}", "\t\t\t", "  - x", "\t- x", " \u{a0}key: v", "ключ: значение", "🙂: 🙂", "a:\u{a0}b", "a: b\r", "a\r: b",
        "```", "~~~", "````", "``` rule", "```rule\nwhen: run", "<!--", "-->", "<!-- ratchet: advice -->", "# h", "---", "---\n---",
    ];
    let wrappers: &[(&str, &str)] = &[
        ("```rule\n", "\n```\n"),
        ("# Heading\nSome prose. More.\n\n```rule\n", "\n```\n"),
        ("# Heading\n```scenario\n", "\n```\n"),
        ("---\nname: x\n---\n## !!!\n   ~~~~rule\n   ", "\n   ~~~~\n"),
        ("# h\r\n```rule\r\n", "\r\n```\r\n"),
        ("# h\n```rule\n", ""),
        ("", ""),
        ("<!--\n", "\n-->\n# after\n```rule\nwhen: run\ndeny: npm\n```\n"),
        ("````md\n```rule\n", "\n```\n````\n"),
    ];
    let mut compiled_rules = 0;
    for body in bodies {
        for (head, tail) in wrappers {
            let text = format!("{head}{body}{tail}");
            let total = text.split_inclusive('\n').count().max(1) as u32;
            let file = parse_skill_file("junk.md", &text);
            assert!(!file.sections.is_empty());
            let compiled = compile_file(&file);
            compiled_rules += compiled.rules.len();
            for d in &compiled.diagnostics {
                assert_eq!(d.code, Code::E001);
                assert!(d.line >= 1 && d.line <= total && d.col >= 1, "{d:?} in {text:?}");
                assert!(!d.message.is_empty() && !d.message.contains('\n'), "{d:?} in {text:?}");
            }
            for r in &compiled.rules {
                assert!(checks::valid_id(&r.rule.id));
                assert!(checks::rule_problems(&r.rule, false).is_empty(), "{:?} in {text:?}", r.rule);
            }
            for b in &file.blocks {
                assert!(b.open_line >= 1 && b.close_line >= b.open_line && b.close_line <= total);
                // Level edits on junk either work or refuse, and a
                // successful edit changes nothing above the block.
                for level in [Level::Shadow, Level::Enforce] {
                    if let Ok(edited) = set_block_level(&text, b.open_line, level, Some("r")) {
                        let before: Vec<&str> = text.split_inclusive('\n').collect();
                        let after: Vec<&str> = edited.split_inclusive('\n').collect();
                        let open = b.open_line as usize;
                        assert_eq!(before[..open], after[..open], "{text:?}");
                    }
                }
            }
            // The other entry points on the same bytes.
            let _ = parse_body("junk.md", &text, 1, 0);
            let _ = parse_trace(&text);
            let _ = split_list(&text);
            let _ = slug(&text);
            let _ = checks::parse_rule_text(&text, Some("x"));
        }
    }
    assert!(compiled_rules > 50, "the table should also hold valid blocks ({compiled_rules})");
    // Pseudo-random bytes, made of the characters the scanner cares about.
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..300 {
        let mut bytes = Vec::new();
        for _ in 0..200 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let pick = b"`~#-:| \n\r\t<!>rulescenariowhnkd{}*,'\"\\0";
            bytes.push(if seed.is_multiple_of(5) { (seed >> 8) as u8 } else { pick[(seed >> 8) as usize % pick.len()] });
        }
        let text = String::from_utf8_lossy(&bytes);
        let file = parse_skill_file("junk.md", &text);
        let _ = compile_file(&file);
        for b in &file.blocks {
            let _ = set_block_level(&text, b.open_line, Level::Warn, None);
        }
    }
}

#[test]
fn long_inputs_stay_linear() {
    let mut text = String::new();
    for i in 0..20_000 {
        text.push_str(&format!("## rule {i}\nNever do thing {i}.\n\n```rule\nwhen: run\ndeny: tool{i}\n```\n\n"));
    }
    let started = std::time::Instant::now();
    let file = parse_skill_file("big.md", &text);
    assert_eq!(file.blocks.len(), 20_000);
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
}

#[test]
fn gaps_2_5_6_inline_rule_blocks_parse_and_round_trip() {
    use ratchet_core::types::{CommandCheck, OpaquePolicy};

    let md = r#"# Rules

## strict-npm
Never use npm.

```rule
when: run
level: enforce
on_opaque: ask
fail_closed: true
deny: npm *
ok: pnpm i
bad: npm i
```

## no-secret-reads
Never read secrets.

```rule
when: read
level: enforce
deny: .env, secrets/**
except: **/.env.example
ok: src/main.rs
bad: .env
```

## no-prod-mcp
Never run prod MCP mutations.

```rule
when: tool
level: ask
deny: mcp__prod__*
pattern: DROP\s+TABLE
ok: mcp__dev__sql
bad: mcp__prod__sql
```

## no-aws-keys
No hardcoded AWS keys.

```rule
when: write
level: enforce
deny: src/**
pattern: AKIA[0-9A-Z]{16}
ok: docs/readme.md
bad: src/config.ts
```

## oxlint-check
Oxlint must pass.

```rule
when: commit
level: enforce
command: oxlint --deny-warnings
timeout: 30
in: src/**/*.ts
```

## finish-clippy
Clippy must pass on finish.

```rule
when: finish
level: enforce
command: cargo clippy -- -D warnings
timeout: 60
after: crates/**/*.rs
```
"#;
    let compiled = compile(md);
    assert!(compiled.diagnostics.is_empty(), "{:?}", compiled.diagnostics);
    assert_eq!(compiled.rules.len(), 6);

    let r0 = &compiled.rules[0].rule;
    assert_eq!(r0.on_opaque, OpaquePolicy::Ask);
    assert!(r0.fail_closed);

    let r1 = &compiled.rules[1];
    assert_eq!(r1.when, Some(When::Read));
    assert_eq!(r1.rule.action().unwrap().matcher.read, [".env", "secrets/**"]);
    assert_eq!(r1.rule.scope.exclude, ["**/.env.example"]);

    let r2 = &compiled.rules[2];
    assert_eq!(r2.when, Some(When::Tool));
    assert_eq!(r2.rule.action().unwrap().matcher.tool, ["mcp__prod__*"]);
    assert_eq!(r2.rule.action().unwrap().matcher.pattern.as_deref(), Some(r"DROP\s+TABLE"));

    let r3 = &compiled.rules[3];
    assert_eq!(r3.when, Some(When::Write));
    assert_eq!(r3.rule.action().unwrap().matcher.content_pattern.as_deref(), Some("AKIA[0-9A-Z]{16}"));

    let r4 = &compiled.rules[4].rule;
    assert!(r4.is_supported());
    assert_eq!(
        r4.artifact(),
        Some(&ArtifactCheck::Command(CommandCheck {
            command: "oxlint --deny-warnings".into(),
            timeout_secs: Some(30),
        }))
    );

    let r5 = &compiled.rules[5].rule;
    assert!(r5.is_supported());
    assert_eq!(r5.scope.paths, ["crates/**/*.rs"]);
    assert_eq!(
        r5.artifact(),
        Some(&ArtifactCheck::Command(CommandCheck {
            command: "cargo clippy -- -D warnings".into(),
            timeout_secs: Some(60),
        }))
    );

    // Every new rule renders back to shorthand and compiles identically.
    for br in &compiled.rules {
        let rendered = render_rule_block(&br.rule, Some(&br.rule.id));
        let doc = format!("## {}\n{}\n\n{rendered}", br.rule.id, br.rule.from.quote);
        let re = compile(&doc);
        assert!(re.diagnostics.is_empty(), "{}:\n{rendered}\n{:?}", br.rule.id, re.diagnostics);
        assert_eq!(re.rules[0].rule.spec, br.rule.spec);
        assert_eq!(re.rules[0].rule.on_opaque, br.rule.on_opaque);
        assert_eq!(re.rules[0].rule.fail_closed, br.rule.fail_closed);
        assert_eq!(re.rules[0].rule.locked, br.rule.locked);
        assert_eq!(re.rules[0].rule.scope, br.rule.scope);
    }
}

#[test]
fn locked_rule_blocks_parse_validate_and_round_trip() {
    // Default is false when omitted.
    let default_r = rule(&block("when: run\ndeny: npm *"));
    assert!(!default_r.rule.locked);

    // Explicit `locked: true` and `locked: false` in shorthand blocks.
    let locked_r = rule(&block(
        "when: run\nlevel: enforce\nlocked: true\ndeny: npm *\nok: pnpm i\nbad: npm i",
    ));
    assert!(locked_r.rule.locked);
    let rendered = render_rule_block(&locked_r.rule, Some("r"));
    assert!(rendered.contains("locked: true\n"), "{rendered}");
    let re = rule(&format!("# r\n\n{rendered}"));
    assert!(re.rule.locked);

    let unlocked_r = rule(&block(
        "when: run\nlevel: enforce\nlocked: false\ndeny: npm *\nok: pnpm i\nbad: npm i",
    ));
    assert!(!unlocked_r.rule.locked);
    assert!(!render_rule_block(&unlocked_r.rule, Some("r")).contains("locked:"));

    // YAML `kind:` block also supports `locked: true | false`.
    let kind_locked = rule(&block(
        "kind: action\nlevel: enforce\nlocked: true\nmatch: { program: [npm] }\nmessage: Use pnpm.\ntests: { match: [npm i], no_match: [pnpm i] }",
    ));
    assert!(kind_locked.rule.locked);

    // Invalid boolean values and duplicate `locked:` produce clean E001 diagnostics.
    assert_eq!(
        errors(&block("when: run\nlocked: maybe\ndeny: npm *")),
        [(5, 9, "`locked` must be `true` or `false`, found `maybe`".into())]
    );
    assert_eq!(
        errors(&block("when: run\nlocked: 1\ndeny: npm *")),
        [(5, 9, "`locked` must be `true` or `false`, found `1`".into())]
    );
    assert_eq!(
        errors(&block("when: run\nlocked: true\nlocked: false\ndeny: npm *")),
        [(6, 1, "key `locked` may appear only once".into())]
    );
    let kind_bad = errors(&block(
        "kind: action\nlevel: shadow\nlocked: maybe\nmatch: { program: [npm] }\nmessage: m",
    ));
    assert_eq!(kind_bad.len(), 1);
    assert!(kind_bad[0].2.contains("`locked` must be `true` or `false`"), "{kind_bad:?}");
}

#[test]
fn unless_on_branch_and_before_compile_and_round_trip() {
    let run = rule(&block(
        "when: run\nlevel: warn\ndeny: git commit\nunless: -s, --signoff\non_branch: main, release/*\nok: git commit -s\nbad: git commit",
    ));
    let m = &run.rule.action().unwrap().matcher;
    assert_eq!(m.unless, ["-s", "--signoff"]);
    assert_eq!(m.on_branch, ["main", "release/*"]);
    let finish = rule(&block(
        "when: finish\nlevel: enforce\nrequire: pnpm test\nafter: src/**\nbefore: git commit, git push --force, gh pr create\n\
         ok: edit src/a.ts -> run pnpm test -> run git commit -> stop\nbad: edit src/a.ts -> run git commit",
    ));
    assert_eq!(finish.rule.freshness().unwrap().before, ["git commit", "git push --force", "gh pr create"]);
    for compiled in [&run.rule, &finish.rule] {
        let rendered = render_rule_block(compiled, Some("r"));
        assert!(!rendered.contains("kind:"), "shorthand:\n{rendered}");
        assert_eq!(rule(&format!("# r\n\n{rendered}")).rule.spec, compiled.spec, "{rendered}");
        // And through checks.yaml.
        let yaml = checks::render_checks(std::slice::from_ref(compiled), &[]);
        let parsed = checks::parse_checks(yaml.as_bytes()).unwrap_or_else(|e| panic!("{e:?}\n{yaml}"));
        assert_eq!(parsed.plan.rules[0].spec, compiled.spec, "{yaml}");
    }
}

#[test]
fn unless_on_branch_and_before_are_checked() {
    let message = |body: &str| errors(&block(body)).into_iter().map(|e| e.2).collect::<Vec<_>>();
    assert_eq!(message("when: run\ndeny: git commit\nunless: signoff"), ["`unless`: `signoff` must be a flag and start with `-`"]);
    assert_eq!(message("when: run\ndeny: git commit\nunless: --a=b"), ["`unless`: `--a=b` must be one flag, without a value or `*`"]);
    assert_eq!(message("when: finish\nrequire: pnpm test\nbefore: ./x.sh"), ["`before`: `./x.sh` is not a bare program name"]);
    assert_eq!(message("when: finish\nrequire: pnpm test\nbefore: git pu*"), ["`before`: `pu*` in `git pu*`: only a final `*` is allowed"]);
    assert_eq!(message("when: finish\ncommand: ./x.sh\nbefore: git commit"), ["`before` only applies to `require:` rules"]);
    assert_eq!(message("when: run\ndeny: git commit\non_branch: \"[\"").len(), 1);
    // They narrow a command, not a path.
    assert!(message("when: write\ndeny: a.ts\non_branch: main")[0].starts_with("unknown key `on_branch`"));
    assert_eq!(
        message("kind: action\nlevel: shadow\nmatch: { write: [a.ts], on_branch: [main] }\nmessage: m"),
        ["`match.unless` and `match.on_branch` apply to command rules only"]
    );
}
