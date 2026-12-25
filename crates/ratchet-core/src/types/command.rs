//! Shell command and tool-call types (produced by `ratchet-shell`, consumed by core).

use serde::{Deserialize, Serialize};

/// Control operator that follows a simple command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operator {
    /// `&&`
    And,
    /// `||`
    Or,
    /// `;` or newline
    Seq,
    /// `|` or `|&`
    Pipe,
    /// `&`
    Background,
}

/// One simple command found in a command line, after unwrapping.
///
/// `ratchet_shell::parse` returns these in source order. `sh -c '...'`,
/// `bash -c`, and known launchers (`env`, `sudo`, `nohup`, `time`, `xargs`,
/// `command`, `exec`, `timeout N`) contribute the commands they wrap; the
/// wrapper itself is also listed.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SimpleCommand {
    /// Basename of the program word (`/usr/bin/npm` -> `npm`).
    pub program: String,
    /// The program word as written, unquoted.
    pub program_raw: String,
    /// Words after the program, unquoted, redirections removed.
    pub args: Vec<String>,
    /// Leading `VAR=value` assignments.
    pub env: Vec<(String, String)>,
    /// `program` and `args` joined by single spaces (the normalised text that
    /// `ActionMatch::pattern` and messages use).
    pub text: String,
    /// 0 at top level; +1 for each `sh -c` / subshell / substitution level.
    pub depth: u8,
    /// True when the command is a member of a pipeline with more than one
    /// command (its output is piped or it reads a pipe).
    pub piped: bool,
    /// True when this command's failure would not necessarily fail the whole
    /// command line: followed by `||` (unless what follows is `exit N` or
    /// `return N` with a non-zero status), by `;`/newline and another command,
    /// by `&`, negated with `!`, a non-last pipeline member (unless
    /// `set -o pipefail` came before it in the same script), or nested in a
    /// substitution. A command joined to the end only by `&&` is not masked.
    pub status_masked: bool,
    /// Operator directly after this command, if any.
    pub operator_after: Option<Operator>,
    /// True when the command line can exit 0 without this command having
    /// run: it is on the right of `||`, inside an `if`/`while`/`for`/`case`
    /// body or a function definition, or started by `xargs`, `watch` or
    /// `find -exec`.
    #[serde(default)]
    pub conditional: bool,
    /// Output redirection target paths and known file-mutating command
    /// destinations extracted by `ratchet-shell`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_targets: Vec<String>,
    /// Input redirection source paths (`cmd < file`) extracted by
    /// `ratchet-shell`. Files a command names as arguments are derived from
    /// `program` and `args` on demand (`action::shell_read_targets`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_files: Vec<String>,
    /// Those of `write_targets` that name a whole tree when they name a
    /// directory: the operands of `rm -r`, the sources of `mv`, the paths
    /// of `git rm` and `git restore`. A write rule about files beneath
    /// such a directory applies to it (`action::evaluate_command_writes`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_trees: Vec<String>,
    /// The files a command reads through a variable the line binds,
    /// extracted by `ratchet-shell`: each value a file argument (as
    /// `action::shell_read_targets` takes them from `args`) names when the
    /// variables are put in (`cat "$F"` after `F=.env` reads `.env`).
    /// `shell_read_targets` lists them after the arguments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_reads: Vec<String>,
    /// Where the command may run, when a `cd` earlier in the line moved
    /// the shell: directories relative to where the line starts (`""` is
    /// that place; an absolute one is kept as written). Empty when the
    /// command runs where the line starts. More than one when the line
    /// does not settle it: after `cd a; cmd`, `cmd` runs in `a`, or in
    /// the starting directory if the `cd` failed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dirs: Vec<String>,
    /// A `cd` whose directory the line does not say (`cd "$DIR"`, `cd -`,
    /// `popd` with nothing pushed) may have moved the shell before this
    /// command. Its relative paths are then read from the starting
    /// directory too, which is a guess.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dir_unknown: bool,
    /// An `echo` whose `$?` is the exit status of the command listed before
    /// it, and whose text is not sent elsewhere: nothing but `;` or a line
    /// break stands between the two (`cargo test > log; echo "exit=$?"`),
    /// and the status is that command's own (not turned round by `!`, not
    /// of a pipeline, a group or a program that starts it and goes on). Not
    /// set inside a group, a substitution or a script the line starts,
    /// whose output may be redirected as a whole. An `exec > log` earlier
    /// on the line is for the reader to look for.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub echoes_status: bool,
}

impl SimpleCommand {
    /// Calls `f` with `path` as it reads from each directory this command
    /// may run in. A path that does not depend on the directory (absolute,
    /// or under `~`) is given once, as written.
    ///
    /// The directory is put in front and nothing is tidied: `a/..` may be
    /// a link, and what resolves the path reads it both ways.
    pub fn each_place(&self, path: &str, mut f: impl FnMut(&str)) {
        if self.dirs.is_empty() || !is_relative(path) {
            f(path);
            return;
        }
        for dir in &self.dirs {
            if dir.is_empty() {
                f(path);
            } else {
                f(&format!("{}/{path}", dir.trim_end_matches('/')));
            }
        }
    }

    /// True when a relative path of this command may not be where
    /// [`each_place`](Self::each_place) puts it.
    pub fn place_unknown_for(&self, path: &str) -> bool {
        self.dir_unknown && is_relative(path)
    }
}

/// False for `/etc/x`, `~/x`, `C:\x`, `C:/x` and `\\host\x`.
fn is_relative(path: &str) -> bool {
    let b = path.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\');
    !(path.starts_with('/') || path.starts_with('~') || path.starts_with('\\') || drive)
}

/// A tool call reduced to what action rules look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolCall {
    /// `Bash`: `tool_input.command`.
    Bash { command: String },
    /// `Write`, `Edit`, `MultiEdit` (`tool_input.file_path`) or
    /// `NotebookEdit` (`tool_input.notebook_path`). `file_path` is as given
    /// by the harness (usually absolute); the hook makes it repo-relative
    /// before matching.
    Write { tool: String, file_path: String },
    /// `Read`, `View`, `read_file`, `view_file` (`tool_input.file_path` or
    /// `path`), and `Grep` with a `path` (`SEARCH_TOOLS`).
    Read { tool: String, file_path: String },
    /// Non-built-in / MCP tool call matched by `when: tool` rules.
    Tool { tool: String },
    /// An empty tool name or a built-in tool with an unrecognised payload shape.
    Other { tool: String },
}

/// Claude Code's second shell tool. On Windows it sends shell commands through
/// `PowerShell` as well as `Bash`, with the same `tool_input.command` shape.
pub const POWERSHELL_TOOL: &str = "PowerShell";
/// Claude Code tools whose `tool_input.command` is a shell command line. Both
/// are checked by the same rules.
pub const CLAUDE_SHELL_TOOLS: [&str; 2] = ["Bash", POWERSHELL_TOOL];
/// Tools treated as writes to a path.
pub const WRITE_TOOLS: [&str; 4] = ["Edit", "MultiEdit", "NotebookEdit", "Write"];
/// Tools treated as reads of a path.
pub const READ_TOOLS: [&str; 4] = ["Read", "View", "read_file", "view_file"];
/// Claude Code's content search. A call that names a `path` reads it: the
/// file itself, or the files beneath a directory (a recursive search, which
/// a read rule does not follow). A call with no `path` searches the working
/// directory and stays a tool call. Not in `READ_TOOLS`, which the other
/// harnesses' adapters map their own tools to. (`Glob` lists names and
/// reads nothing.)
pub const SEARCH_TOOLS: [&str; 1] = ["Grep"];

/// Minimal typed view of `tool_input` on `PreToolUse`, `PostToolUse`, and
/// `PostToolUseFailure` payloads. Serde skips large fields such as `Write`
/// `content` or `Edit` `old_string`/`new_string` without allocating.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HookToolInput {
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub notebook_path: Option<String>,
    #[serde(default)]
    pub run_in_background: Option<bool>,
}

impl ToolCall {
    /// Classifies a `tool_name` / `tool_input` pair from a JSON `Value`.
    pub fn from_payload(tool_name: &str, tool_input: &serde_json::Value) -> ToolCall {
        let field = |k: &str| tool_input.get(k).and_then(|v| v.as_str()).map(str::to_owned);
        match tool_name {
            t if CLAUDE_SHELL_TOOLS.contains(&t) => match field("command") {
                Some(command) => ToolCall::Bash { command },
                None => ToolCall::Other { tool: tool_name.to_owned() },
            },
            t if WRITE_TOOLS.contains(&t) => match field("file_path").or_else(|| field("notebook_path")) {
                Some(file_path) => ToolCall::Write { tool: t.to_owned(), file_path },
                None => ToolCall::Other { tool: tool_name.to_owned() },
            },
            t if READ_TOOLS.contains(&t) => match field("file_path").or_else(|| field("path")) {
                Some(file_path) => ToolCall::Read { tool: t.to_owned(), file_path },
                None => ToolCall::Other { tool: tool_name.to_owned() },
            },
            t if SEARCH_TOOLS.contains(&t) => match field("path") {
                Some(file_path) => ToolCall::Read { tool: t.to_owned(), file_path },
                None => ToolCall::Tool { tool: t.to_owned() },
            },
            "" => ToolCall::Other { tool: String::new() },
            other => ToolCall::Tool { tool: other.to_owned() },
        }
    }

    /// Classifies a `tool_name` / typed `HookToolInput` pair from a hook payload.
    pub fn from_hook_input(tool_name: &str, tool_input: &HookToolInput) -> ToolCall {
        match tool_name {
            t if CLAUDE_SHELL_TOOLS.contains(&t) => match &tool_input.command {
                Some(command) => ToolCall::Bash { command: command.clone() },
                None => ToolCall::Other { tool: tool_name.to_owned() },
            },
            t if WRITE_TOOLS.contains(&t) => {
                match tool_input.file_path.as_ref().or(tool_input.notebook_path.as_ref()) {
                    Some(file_path) => ToolCall::Write { tool: t.to_owned(), file_path: file_path.clone() },
                    None => ToolCall::Other { tool: tool_name.to_owned() },
                }
            }
            t if READ_TOOLS.contains(&t) => match tool_input.file_path.as_ref().or(tool_input.path.as_ref()) {
                Some(file_path) => ToolCall::Read { tool: t.to_owned(), file_path: file_path.clone() },
                None => ToolCall::Other { tool: tool_name.to_owned() },
            },
            t if SEARCH_TOOLS.contains(&t) => match &tool_input.path {
                Some(file_path) => ToolCall::Read { tool: t.to_owned(), file_path: file_path.clone() },
                None => ToolCall::Tool { tool: t.to_owned() },
            },
            "" => ToolCall::Other { tool: String::new() },
            other => ToolCall::Tool { tool: other.to_owned() },
        }
    }
}
