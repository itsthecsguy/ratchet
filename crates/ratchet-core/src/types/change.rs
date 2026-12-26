//! Git change types (produced by `ratchet-io` from git, consumed by core).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileStatus {
    Added,
    Modified,
    Deleted,
    /// Renamed; `old_path` is set. The old path counts as "deleted" for diff
    /// rules.
    Renamed,
    /// Not tracked and not ignored. Counts as added; every line is changed.
    Untracked,
}

impl FileStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            FileStatus::Added => "added",
            FileStatus::Modified => "modified",
            FileStatus::Deleted => "deleted",
            FileStatus::Renamed => "renamed",
            FileStatus::Untracked => "untracked",
        }
    }
}

/// One changed (added or modified) line in the new version of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedLine {
    /// 1-based line number in the new file.
    pub line: u32,
    /// Line text without the trailing newline (`\r` stripped).
    pub text: String,
}

/// One changed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChange {
    /// Repo-relative path with `/` separators (new path for renames).
    pub path: String,
    pub status: FileStatus,
    #[serde(default)]
    pub old_path: Option<String>,
    /// Added/modified lines. Empty for deleted and binary files.
    #[serde(default)]
    pub lines: Vec<ChangedLine>,
    /// Lowercase hex SHA-256 identifying this file's change: of its diff
    /// section for tracked files, of its content for untracked files.
    pub change_hash: String,
    /// True when the file's mtime is older than the session start: findings
    /// in it are capped at `warn`. Always false in CI.
    #[serde(default)]
    pub pre_session: bool,
    #[serde(default)]
    pub binary: bool,
}

/// Changed lines of the worktree against a base (session), or of a
/// base..head range (CI). Files are sorted by `path`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChangeSet {
    /// Base commit id.
    pub base: String,
    /// HEAD commit id at the time of the diff.
    pub head: String,
    pub files: Vec<FileChange>,
    /// How many of `files`, at most, are the second end of a file that was
    /// moved and edited: a deleted and an added one that git would have made
    /// one renamed file, had it read files that are not checked out. Until
    /// then the added one has all its lines. 0 in an ordinary clone.
    #[serde(default)]
    pub untold_moves: usize,
    /// Whether some of `files` have new lines the caller asked for that are
    /// not in `lines`, since git may have to fetch them. False in an ordinary
    /// clone.
    #[serde(default)]
    pub lines_left_out: bool,
}
