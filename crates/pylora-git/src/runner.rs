//! Runner for the system `git` binary and parsers for its machine-readable
//! output.
//!
//! The runner spawns `git` with the argv built by [`GitInvocation`], never
//! through a shell, and translates a non-zero exit into
//! [`GitError::CommandFailed`] so callers can surface `stderr` verbatim.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{GitError, GitInvocation, validate_commit_sha};

/// Defence-in-depth `.gitignore` entries for a vault working tree.
///
/// Local overlays, logs and raw captures must never be committable, even if a
/// future overlay writer is pointed at a tracked directory by mistake.
const VAULT_GITIGNORE_ENTRIES: [&str; 5] =
    ["*.local.json", "overlays/", "logs/", "*.raw", "*.cast"];

const GITIGNORE_FILE: &str = ".gitignore";

/// Never let Git rewrite canonical LF vault JSON to CRLF on checkout.
const AUTOCRLF_KEY: &str = "core.autocrlf";

/// `git remote get-url` stderr when the remote does not exist.
const MISSING_REMOTE_MARKER: &str = "No such remote";

/// Field separator emitted by `git log --format` (`%x1f`).
const LOG_FIELD_SEPARATOR: char = '\u{1f}';

/// Maximum number of lines [`GitRepo::show_commit_diff`] returns.
const MAX_DIFF_LINES: usize = 200;

/// Trailer appended when a diff exceeds [`MAX_DIFF_LINES`].
const TRUNCATED_DIFF_MARKER: &str = "... (diff truncated)";

/// Stand-in for ciphertext hunks of an encrypted vault entity.
const ENCRYPTED_DIFF_PLACEHOLDER: &str = "[encrypted entity modified — AEAD ciphertext]";

/// Suffix of a per-file-encrypted vault entity.
const ENCRYPTED_ENTITY_SUFFIX: &str = ".enc";

/// First line of one file section in `git show -p` output.
const DIFF_FILE_HEADER: &str = "diff --git ";

/// Captured output of one successful `git` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

/// One `git status --porcelain=v1` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusEntry {
    pub index_status: char,
    pub worktree_status: char,
    pub path: String,
}

/// One `git log` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitSummary {
    pub hash: String,
    pub author: String,
    pub timestamp: String,
    pub subject: String,
}

/// A Git working tree driven through the system `git` binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitRepo {
    root: PathBuf,
}

impl GitRepo {
    /// Attach to an existing working tree.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::RepoPathMissing`] when `root` is not a directory.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, GitError> {
        let root = root.into();
        if !root.is_dir() {
            return Err(GitError::RepoPathMissing(root));
        }
        Ok(Self { root })
    }

    /// Create `root` if needed and initialise a repository inside it.
    ///
    /// Git is then pinned to `core.autocrlf=false` so canonical LF-only vault
    /// JSON is never checked out as CRLF on Windows.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::Io`] when the directory cannot be created,
    /// [`GitError::InvalidRefName`] for an unsafe `initial_branch`, and
    /// [`GitError::CommandFailed`] when `git init` fails.
    pub fn init(root: impl Into<PathBuf>, initial_branch: Option<&str>) -> Result<Self, GitError> {
        let root = root.into();
        if !root.is_dir() {
            create_private_dir(&root)?;
        }

        let repo = Self::open(root)?;
        repo.run(&GitInvocation::new().init(initial_branch)?)?;
        // Vault JSON is canonical LF; never let Git rewrite it to CRLF.
        repo.config_local("core.autocrlf", "false")?;
        Ok(repo)
    }

    /// Clone `url` into `dest` and attach to the new working tree.
    ///
    /// The destination's parent is created with `0700` before cloning and the
    /// clone itself is restricted to `0700` afterwards on Unix, so a vault is
    /// never readable by other local users. Git is pinned to
    /// `core.autocrlf=false` locally so canonical LF vault JSON survives the
    /// checkout.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidArgument`] for an option-shaped URL or an
    /// unusable destination, [`GitError::Io`] when the parent directory cannot
    /// be created, and [`GitError::CommandFailed`] when `git clone` fails.
    pub fn clone_repo(url: &str, dest: &Path) -> Result<Self, GitError> {
        let invocation = GitInvocation::new().clone_repo(url, dest)?;
        let parent = match dest.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => std::env::current_dir()
                .map_err(|error| GitError::Io(format!("current directory: {error}")))?,
        };
        create_private_dir(&parent)?;

        run_git(&parent, &invocation)?;

        let repo = Self::open(dest)?;
        // Vault JSON is canonical LF; never let Git rewrite it to CRLF.
        repo.config_local(AUTOCRLF_KEY, "false")?;
        restrict_private_dir(dest)?;
        Ok(repo)
    }

    /// Configured URL of `remote`, or `None` when the remote does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] for an unsafe remote and
    /// [`GitError::CommandFailed`] when `git remote get-url` fails for another
    /// reason (e.g. the path is not a repository).
    pub fn remote_url(&self, remote: &str) -> Result<Option<String>, GitError> {
        let invocation = GitInvocation::new().remote_get_url(remote)?;
        match self.run(&invocation) {
            Ok(output) => Ok(Some(output.stdout.trim().to_owned())),
            Err(error) => {
                // `git` translates its diagnostics, so confirm the remote really
                // is absent (the marker is only a fast path) before reporting
                // `None` to a caller that may then add the remote.
                if !is_missing_remote(&error) || self.remote_exists(remote)? {
                    return Err(error);
                }
                Ok(None)
            }
        }
    }

    /// Whether `remote` is configured in this repository.
    fn remote_exists(&self, remote: &str) -> Result<bool, GitError> {
        let output = self.run(&GitInvocation::new().list_remotes())?;
        Ok(output.stdout.lines().any(|line| line.trim() == remote))
    }

    /// Point `remote` at `url`, adding the remote when it does not exist yet.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] for an unsafe remote,
    /// [`GitError::InvalidArgument`] for an option-shaped or whitespace-bearing
    /// URL, and [`GitError::CommandFailed`] when `git remote` fails.
    pub fn set_remote(&self, remote: &str, url: &str) -> Result<(), GitError> {
        let invocation = if self.remote_url(remote)?.is_some() {
            GitInvocation::new().remote_set_url(remote, url)?
        } else {
            GitInvocation::new().remote_add(remote, url)?
        };
        self.run(&invocation)?;
        Ok(())
    }

    /// Repository working-tree root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Spawn `git` with the invocation's argv and captured output.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::SpawnFailed`] when the process cannot start and
    /// [`GitError::CommandFailed`] when it exits non-zero.
    pub fn run(&self, invocation: &GitInvocation) -> Result<GitOutput, GitError> {
        run_git(&self.root, invocation)
    }

    /// Parse `git status --porcelain=v1`.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::ParseError`] for a malformed status record.
    pub fn status(&self) -> Result<Vec<StatusEntry>, GitError> {
        let output = self.run(&GitInvocation::new().status())?;
        parse_status(&output.stdout)
    }

    /// Stage `paths`.
    ///
    /// # Errors
    ///
    /// Propagates invocation validation and [`GitError::CommandFailed`].
    pub fn add(&self, paths: &[String]) -> Result<(), GitError> {
        self.run(&GitInvocation::new().add_paths(paths)?)?;
        Ok(())
    }

    /// Commit the index with `message`.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::EmptyCommitMessage`] for a blank message and
    /// [`GitError::CommandFailed`] when the commit fails.
    pub fn commit(&self, message: &str) -> Result<GitOutput, GitError> {
        self.run(&GitInvocation::new().commit(message)?)
    }

    /// Read up to `max_count` commits, newest first.
    ///
    /// An unborn branch (no commits yet) yields an empty history rather than an
    /// error.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidArgument`] when `max_count` is zero,
    /// [`GitError::CommandFailed`] for real failures, and
    /// [`GitError::ParseError`] for a malformed log record.
    pub fn log(&self, max_count: usize) -> Result<Vec<CommitSummary>, GitError> {
        let invocation = GitInvocation::new().log(max_count)?;
        let output = match self.run(&invocation) {
            Ok(output) => output,
            Err(error) if is_unborn_branch(&error) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        parse_log(&output.stdout)
    }

    /// Read up to `limit` commits that touched `path`, newest first.
    ///
    /// `git log --follow` tracks the file across renames. An unborn branch (no
    /// commits yet) yields an empty history rather than an error.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::EmptyPath`] for an empty path,
    /// [`GitError::InvalidArgument`] for an option-shaped, control-bearing or
    /// `..`-traversing path, [`GitError::CommandFailed`] for real failures, and
    /// [`GitError::ParseError`] for a malformed log record.
    pub fn log_for_path(&self, path: &str, limit: usize) -> Result<Vec<CommitSummary>, GitError> {
        let invocation = GitInvocation::new().log_for_path(path, limit)?;
        let output = match self.run(&invocation) {
            Ok(output) => output,
            Err(error) if is_unborn_branch(&error) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        parse_log(&output.stdout)
    }

    /// Read the `sha` patch as display lines, optionally restricted to `path`.
    ///
    /// Ciphertext hunks of a `*.enc` entity are replaced with a single
    /// [`ENCRYPTED_DIFF_PLACEHOLDER`] line so the UI never renders base64 or
    /// binary noise, while plaintext `.json` hunks stay fully readable. Output
    /// is capped at [`MAX_DIFF_LINES`].
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidCommitSha`] when `sha` is not 7–40 ASCII hex
    /// digits, [`GitError::EmptyPath`] / [`GitError::InvalidArgument`] for an
    /// unsafe path, and [`GitError::CommandFailed`] when `git show` fails.
    pub fn show_commit_diff(&self, sha: &str, path: Option<&str>) -> Result<Vec<String>, GitError> {
        let output = self.run(&GitInvocation::new().show_commit_diff(sha, path)?)?;
        Ok(cap_diff_lines(sanitize_encrypted_hunks(&output.stdout)))
    }

    /// List the files changed by `sha` as trimmed `git show --stat` lines.
    ///
    /// Only the per-file summary (`path | 2 +-`, plus Git's own total line) is
    /// returned; the commit body and any blob content never leave `git`.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidCommitSha`] when `sha` is not 7–40 ASCII hex
    /// digits and [`GitError::CommandFailed`] when `git show` fails.
    pub fn show_commit_files(&self, sha: &str) -> Result<Vec<String>, GitError> {
        let output = self.run(&GitInvocation::new().show_commit_files(sha)?)?;
        Ok(output
            .stdout
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect())
    }

    /// Revert `sha` as a new commit, aborting on any failure.
    ///
    /// `git revert` leaves `REVERT_HEAD` plus unmerged paths behind when it
    /// conflicts, so a failed revert is always followed by a best-effort
    /// `git revert --abort`: the working tree is never left half-reverted.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidCommitSha`] when `sha` is not 7–40 ASCII hex
    /// digits, and [`GitError::RevertFailed`] (carrying Git's own diagnostics)
    /// after the revert was rolled back.
    pub fn revert_commit(&self, sha: &str) -> Result<(), GitError> {
        validate_commit_sha(sha)?;
        match self.run(&GitInvocation::new().revert_commit(sha)?) {
            Ok(_) => Ok(()),
            Err(error) => {
                // Best effort: a no-op `--abort` fails harmlessly when no revert
                // is in progress, so its result must not mask the real error.
                let _ = self.run(&GitInvocation::new().revert_abort());
                Err(match error {
                    GitError::CommandFailed { stderr, .. } => GitError::RevertFailed {
                        sha: sha.to_owned(),
                        stderr: stderr.trim().to_owned(),
                    },
                    error => error,
                })
            }
        }
    }

    /// Diff the working tree (or the index when `cached`).
    ///
    /// # Errors
    ///
    /// Propagates invocation validation and [`GitError::CommandFailed`].
    pub fn diff(&self, cached: bool, paths: &[String]) -> Result<String, GitError> {
        let output = self.run(&GitInvocation::new().diff(cached, paths)?)?;
        Ok(output.stdout)
    }

    /// Fetch `remote` without merging.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] for an unsafe remote and
    /// [`GitError::CommandFailed`] when the fetch fails.
    pub fn fetch(&self, remote: &str) -> Result<GitOutput, GitError> {
        self.run(&GitInvocation::new().fetch(remote)?)
    }

    /// Fast-forward-only pull of `branch` from `remote`.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] for unsafe arguments and
    /// [`GitError::CommandFailed`] when a rebase/merge would be required.
    pub fn pull_ff_only(&self, remote: &str, branch: &str) -> Result<GitOutput, GitError> {
        self.run(&GitInvocation::new().pull_ff_only(remote, branch)?)
    }

    /// Push `branch` to `remote`.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] for unsafe arguments and
    /// [`GitError::CommandFailed`] when the push is rejected.
    pub fn push(&self, remote: &str, branch: &str) -> Result<GitOutput, GitError> {
        self.run(&GitInvocation::new().push(remote, branch)?)
    }

    /// Name of the currently checked-out branch.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidArgument`] when `HEAD` is detached (or empty)
    /// and [`GitError::CommandFailed`] when `git rev-parse` fails.
    pub fn current_branch(&self) -> Result<String, GitError> {
        let output = self.run(&GitInvocation::new().abbrev_ref_head())?;
        let branch = output.stdout.trim();
        if branch.is_empty() || branch == "HEAD" {
            return Err(GitError::InvalidArgument(
                "repository is in detached HEAD state".to_owned(),
            ));
        }
        Ok(branch.to_owned())
    }

    /// Write repository-local configuration.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidArgument`] for an unsafe key and
    /// [`GitError::CommandFailed`] when `git config` fails.
    pub fn config_local(&self, key: &str, value: &str) -> Result<(), GitError> {
        self.run(&GitInvocation::new().config_local(key, value)?)?;
        Ok(())
    }

    /// Idempotently add Pylora's local-artifact entries to `.gitignore`.
    ///
    /// Existing lines are preserved and the file always ends with a newline.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::Io`] when the file cannot be read or written.
    pub fn ensure_vault_gitignore(&self) -> Result<(), GitError> {
        let path = self.root.join(GITIGNORE_FILE);
        let existing = match fs::read_to_string(&path) {
            Ok(contents) => Some(contents),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(GitError::Io(format!("{}: {error}", path.display()))),
        };

        let mut contents = existing.clone().unwrap_or_default();
        if !contents.is_empty() && !contents.ends_with('\n') {
            contents.push('\n');
        }
        for entry in VAULT_GITIGNORE_ENTRIES {
            if !contents.lines().any(|line| line.trim() == entry) {
                contents.push_str(entry);
                contents.push('\n');
            }
        }

        if existing.as_deref() != Some(contents.as_str()) {
            fs::write(&path, contents)
                .map_err(|error| GitError::Io(format!("{}: {error}", path.display())))?;
        }
        Ok(())
    }
}

/// Spawn `git` in `current_dir` with the invocation's argv and captured output.
fn run_git(current_dir: &Path, invocation: &GitInvocation) -> Result<GitOutput, GitError> {
    let output = Command::new(invocation.program())
        .current_dir(current_dir)
        .args(invocation.args())
        .envs(invocation.env())
        .stdin(Stdio::null())
        .output()
        .map_err(|error| GitError::SpawnFailed(format!("{}: {error}", invocation.program())))?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    if !output.status.success() {
        return Err(GitError::CommandFailed {
            args: invocation.args().to_vec(),
            exit_code: output.status.code(),
            stderr,
        });
    }

    Ok(GitOutput {
        stdout,
        stderr,
        exit_code: output.status.code().unwrap_or(0),
    })
}

/// Parse porcelain v1 records (`XY path`, renames as `XY old -> new`).
fn parse_status(stdout: &str) -> Result<Vec<StatusEntry>, GitError> {
    let mut entries = Vec::new();
    for line in stdout.lines().filter(|line| !line.is_empty()) {
        let mut characters = line.chars();
        let malformed = || GitError::ParseError(format!("malformed status record: {line}"));
        let index_status = characters.next().ok_or_else(malformed)?;
        let worktree_status = characters.next().ok_or_else(malformed)?;
        let rest = characters.as_str();
        let path = rest.strip_prefix(' ').ok_or_else(malformed)?;
        let path = match (index_status, path.rsplit_once(" -> ")) {
            ('R' | 'C', Some((_, renamed))) => renamed,
            _ => path,
        };
        entries.push(StatusEntry {
            index_status,
            worktree_status,
            path: path.to_owned(),
        });
    }
    Ok(entries)
}

/// Parse `%x1f`-delimited `git log` records.
fn parse_log(stdout: &str) -> Result<Vec<CommitSummary>, GitError> {
    stdout
        .lines()
        .filter(|line| !line.is_empty())
        .map(parse_commit)
        .collect()
}

fn parse_commit(line: &str) -> Result<CommitSummary, GitError> {
    let fields: Vec<&str> = line.splitn(4, LOG_FIELD_SEPARATOR).collect();
    let [hash, author, timestamp, subject] = fields.as_slice() else {
        return Err(GitError::ParseError(format!(
            "malformed log record: {line}"
        )));
    };
    Ok(CommitSummary {
        hash: (*hash).to_owned(),
        author: (*author).to_owned(),
        timestamp: (*timestamp).to_owned(),
        subject: (*subject).to_owned(),
    })
}

/// Replace the ciphertext hunks of every `*.enc` file section with one
/// readable placeholder line.
///
/// Section headers (`diff --git`, plus the `--stat` summary that precedes them)
/// are kept so the UI still names the encrypted entity; everything else in that
/// section is dropped.
fn sanitize_encrypted_hunks(stdout: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut encrypted_section = false;
    let mut placeholder_written = false;

    for line in stdout.lines() {
        if let Some(header) = line.strip_prefix(DIFF_FILE_HEADER) {
            encrypted_section = is_encrypted_diff_header(header);
            placeholder_written = false;
            lines.push(line.to_owned());
            continue;
        }
        if encrypted_section {
            if !placeholder_written {
                lines.push(ENCRYPTED_DIFF_PLACEHOLDER.to_owned());
                placeholder_written = true;
            }
            continue;
        }
        lines.push(line.to_owned());
    }
    lines
}

/// Whether a `diff --git` header names a `*.enc` entity (either side).
fn is_encrypted_diff_header(header: &str) -> bool {
    header
        .split_whitespace()
        .map(|token| token.trim_matches('"'))
        .any(|token| token.ends_with(ENCRYPTED_ENTITY_SUFFIX))
}

/// Cap a rendered diff at [`MAX_DIFF_LINES`], marking the cut.
fn cap_diff_lines(mut lines: Vec<String>) -> Vec<String> {
    if lines.len() > MAX_DIFF_LINES {
        lines.truncate(MAX_DIFF_LINES);
        lines.push(TRUNCATED_DIFF_MARKER.to_owned());
    }
    lines
}

/// `git log` on a repository without any commit yet.
fn is_unborn_branch(error: &GitError) -> bool {
    matches!(
        error,
        GitError::CommandFailed { stderr, .. } if stderr.contains("does not have any commits yet")
    )
}

/// `git remote get-url` on an unknown remote (the fast path; exit code 2).
fn is_missing_remote(error: &GitError) -> bool {
    matches!(
        error,
        GitError::CommandFailed { stderr, .. } if stderr.contains(MISSING_REMOTE_MARKER)
    )
}

/// Create a repository root that only its owner can traverse.
#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<(), GitError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| GitError::Io(format!("{}: {error}", path.display())))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| GitError::Io(format!("{}: {error}", path.display())))
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<(), GitError> {
    fs::create_dir_all(path).map_err(|error| GitError::Io(format!("{}: {error}", path.display())))
}

/// Restrict an existing directory to its owner.
#[cfg(unix)]
fn restrict_private_dir(path: &Path) -> Result<(), GitError> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| GitError::Io(format!("{}: {error}", path.display())))
}

#[cfg(not(unix))]
fn restrict_private_dir(_path: &Path) -> Result<(), GitError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// Minimal RAII temporary directory (no extra crates).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "pylora-git-{label}-{}-{nanos}-{}",
                std::process::id(),
                TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Test-only scaffolding (bare remote creation, `remote add`) that is
    /// deliberately outside the crate's public invocation API.
    fn git(dir: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .expect("spawn git");
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// A repository with a deterministic, machine-local identity.
    fn init_repo(root: &Path) -> GitRepo {
        let repo = GitRepo::init(root, Some("main")).expect("init repo");
        repo.config_local("user.name", "Pylora Test")
            .expect("user.name");
        repo.config_local("user.email", "pylora@example.com")
            .expect("user.email");
        repo.config_local("commit.gpgsign", "false")
            .expect("commit.gpgsign");
        repo
    }

    #[test]
    fn open_rejects_missing_directory() {
        let temp = TempDir::new("missing");
        let missing = temp.path().join("nope");
        assert_eq!(
            GitRepo::open(&missing),
            Err(GitError::RepoPathMissing(missing))
        );
    }

    #[test]
    fn init_creates_the_working_tree() {
        let temp = TempDir::new("init");
        let root = temp.path().join("vault");
        let repo = GitRepo::init(&root, Some("main")).expect("init");
        assert_eq!(repo.root(), root.as_path());
        assert!(root.join(".git").is_dir());
        assert_eq!(
            GitRepo::init(temp.path().join("bad"), Some("-b")),
            Err(GitError::InvalidRefName("-b".to_owned()))
        );
    }

    #[cfg(unix)]
    #[test]
    fn init_creates_an_owner_only_repository_root() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new("init-mode");
        let root = temp.path().join("vault");
        GitRepo::init(&root, Some("main")).expect("init");
        let mode = fs::metadata(&root).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn current_branch_reports_the_checked_out_branch() {
        let temp = TempDir::new("branch");
        let root = temp.path().join("vault");
        let repo = GitRepo::init(&root, Some("trunk")).expect("init");
        repo.config_local("user.name", "Pylora Test")
            .expect("user.name");
        repo.config_local("user.email", "pylora@example.com")
            .expect("user.email");
        repo.config_local("commit.gpgsign", "false")
            .expect("commit.gpgsign");

        fs::write(root.join("vault.json"), "{}\n").expect("write");
        repo.add(&["vault.json".to_owned()]).expect("add");
        repo.commit("vault: initial").expect("commit");
        assert_eq!(repo.current_branch().expect("branch"), "trunk");

        git(&root, &["checkout", "--detach"]);
        assert_eq!(
            repo.current_branch(),
            Err(GitError::InvalidArgument(
                "repository is in detached HEAD state".to_owned()
            ))
        );
    }

    #[test]
    fn ensure_vault_gitignore_creates_and_is_idempotent() {
        let temp = TempDir::new("gitignore");
        let repo = init_repo(&temp.path().join("vault"));
        let gitignore = repo.root().join(GITIGNORE_FILE);

        repo.ensure_vault_gitignore().expect("first write");
        let first = fs::read_to_string(&gitignore).expect("read");
        for entry in VAULT_GITIGNORE_ENTRIES {
            assert!(first.lines().any(|line| line == entry), "missing {entry}");
        }
        assert!(first.ends_with('\n'));

        repo.ensure_vault_gitignore().expect("second write");
        assert_eq!(fs::read_to_string(&gitignore).expect("read"), first);
    }

    #[test]
    fn ensure_vault_gitignore_preserves_existing_lines() {
        let temp = TempDir::new("gitignore-preserve");
        let repo = init_repo(&temp.path().join("vault"));
        let gitignore = repo.root().join(GITIGNORE_FILE);
        fs::write(&gitignore, "build/\n# keep me").expect("seed");

        repo.ensure_vault_gitignore().expect("ensure");
        let contents = fs::read_to_string(&gitignore).expect("read");
        assert!(contents.starts_with("build/\n# keep me\n"));
        assert!(contents.ends_with('\n'));
        for entry in VAULT_GITIGNORE_ENTRIES {
            assert_eq!(
                contents.lines().filter(|line| *line == entry).count(),
                1,
                "entry {entry} should appear exactly once"
            );
        }
    }

    #[test]
    fn status_add_commit_log_and_diff_round_trip() {
        let temp = TempDir::new("flow");
        let repo = init_repo(&temp.path().join("vault"));
        let connection = repo.root().join("connection.json");

        assert_eq!(repo.status().expect("status"), Vec::new());
        fs::write(&connection, "{\"id\":1}\n").expect("write");
        assert_eq!(
            repo.status().expect("status"),
            vec![StatusEntry {
                index_status: '?',
                worktree_status: '?',
                path: "connection.json".to_owned(),
            }]
        );

        repo.add(&["connection.json".to_owned()]).expect("add");
        assert_eq!(
            repo.status().expect("status"),
            vec![StatusEntry {
                index_status: 'A',
                worktree_status: ' ',
                path: "connection.json".to_owned(),
            }]
        );
        assert!(
            repo.diff(true, &[])
                .expect("staged diff")
                .contains("+{\"id\":1}")
        );

        let commit = repo.commit("vault: add connection").expect("commit");
        assert_eq!(commit.exit_code, 0);
        assert!(repo.status().expect("status").is_empty());

        let history = repo.log(10).expect("log");
        assert_eq!(history.len(), 1);
        let latest = &history[0];
        assert!(
            !latest.hash.is_empty() && latest.hash.chars().all(|c| c.is_ascii_hexdigit()),
            "hash {:?}",
            latest.hash
        );
        assert_eq!(latest.author, "Pylora Test");
        assert!(
            latest.timestamp.contains('T'),
            "timestamp {:?}",
            latest.timestamp
        );
        assert_eq!(latest.subject, "vault: add connection");

        fs::write(&connection, "{\"id\":2}\n").expect("rewrite");
        let unstaged = repo.diff(false, &[]).expect("unstaged diff");
        assert!(unstaged.contains("-{\"id\":1}"));
        assert!(unstaged.contains("+{\"id\":2}"));

        repo.add(&["connection.json".to_owned()]).expect("add");
        let staged = repo.diff(true, &[]).expect("staged diff");
        assert!(staged.contains("-{\"id\":1}"));
        assert!(staged.contains("+{\"id\":2}"));
        assert!(repo.diff(false, &[]).expect("unstaged diff").is_empty());
        assert_eq!(
            repo.log(0),
            Err(GitError::InvalidArgument(
                "max_count must be at least 1".to_owned()
            ))
        );
    }

    #[test]
    fn show_commit_files_lists_the_touched_paths() {
        let temp = TempDir::new("show-files");
        let repo = init_repo(&temp.path().join("vault"));
        let file_a = repo.root().join("fileA");
        let file_b = repo.root().join("fileB");
        fs::write(&file_a, "one\n").expect("write");
        fs::write(&file_b, "one\n").expect("write");
        repo.add(&["fileA".to_owned(), "fileB".to_owned()])
            .expect("add");
        repo.commit("vault: add a and b").expect("commit");

        fs::write(&file_a, "two\n").expect("write");
        repo.add(&["fileA".to_owned()]).expect("add");
        repo.commit("vault: change a").expect("commit");
        let changed = repo.log(1).expect("log")[0].hash.clone();

        let files = repo.show_commit_files(&changed).expect("show");
        assert!(
            files.iter().any(|line| line.starts_with("fileA |")),
            "{files:?}"
        );
        assert!(
            !files.iter().any(|line| line.starts_with("fileB |")),
            "{files:?}"
        );
        // No diff body or encrypted blob content leaks into the summary.
        assert!(!files.iter().any(|line| line.starts_with('+')), "{files:?}");
        assert!(
            files
                .iter()
                .all(|line| line == line.trim() && !line.is_empty()),
            "{files:?}"
        );
    }

    #[test]
    fn show_and_revert_reject_option_shaped_commit_shas() {
        let temp = TempDir::new("reject-shas");
        let repo = init_repo(&temp.path().join("vault"));
        for sha in ["-n", "HEAD~1", "abc", "zzzzzzz", "deadbeef;id"] {
            assert_eq!(
                repo.show_commit_files(sha),
                Err(GitError::InvalidCommitSha(sha.to_owned())),
                "sha {sha:?}"
            );
            assert_eq!(
                repo.revert_commit(sha),
                Err(GitError::InvalidCommitSha(sha.to_owned())),
                "sha {sha:?}"
            );
        }
    }

    #[test]
    fn revert_commit_restores_the_content_and_records_a_revert_commit() {
        let temp = TempDir::new("revert");
        let repo = init_repo(&temp.path().join("vault"));
        let connection = repo.root().join("connection.json");

        fs::write(&connection, "{\"id\":1}\n").expect("write");
        repo.add(&["connection.json".to_owned()]).expect("add");
        repo.commit("vault: add connection").expect("commit");

        fs::write(&connection, "{\"id\":2}\n").expect("write");
        repo.add(&["connection.json".to_owned()]).expect("add");
        repo.commit("vault: change connection").expect("commit");
        let changed = repo.log(1).expect("log")[0].hash.clone();

        repo.revert_commit(&changed).expect("revert");
        assert_eq!(
            fs::read_to_string(&connection).expect("read"),
            "{\"id\":1}\n"
        );
        assert_eq!(repo.status().expect("status"), Vec::new());

        let history = repo.log(10).expect("log");
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].subject, "Revert \"vault: change connection\"");
        assert_eq!(history[0].author, "Pylora Test");
        assert_eq!(history[1].hash, changed);
        assert!(!repo.root().join(".git").join("REVERT_HEAD").exists());
    }

    #[test]
    fn conflicted_revert_aborts_and_leaves_the_working_tree_clean() {
        let temp = TempDir::new("revert-conflict");
        let repo = init_repo(&temp.path().join("vault"));
        let file = repo.root().join("fileA");

        for content in ["one\n", "two\n", "three\n"] {
            fs::write(&file, content).expect("write");
            repo.add(&["fileA".to_owned()]).expect("add");
            repo.commit(content.trim()).expect("commit");
        }
        let conflicted = repo.log(10).expect("log")[1].hash.clone();

        let error = repo.revert_commit(&conflicted).expect_err("conflict");
        assert!(
            matches!(&error, GitError::RevertFailed { sha, stderr }
                if sha == &conflicted && stderr.contains("could not revert")),
            "{error:?}"
        );
        assert!(
            error.to_string().contains("the revert was aborted"),
            "{error}"
        );

        // The conflict must be rolled back, not merely reported.
        assert_eq!(fs::read_to_string(&file).expect("read"), "three\n");
        assert_eq!(repo.status().expect("status"), Vec::new());
        assert!(
            !repo.root().join(".git").join("REVERT_HEAD").exists(),
            "REVERT_HEAD must be removed by `git revert --abort`"
        );
        assert_eq!(repo.log(10).expect("log").len(), 3);

        // The repository stays usable: a clean revert still applies afterwards.
        let newest = repo.log(1).expect("log")[0].hash.clone();
        repo.revert_commit(&newest)
            .expect("clean revert after abort");
        assert_eq!(fs::read_to_string(&file).expect("read"), "two\n");
    }

    #[test]
    fn log_on_unborn_branch_is_empty() {
        let temp = TempDir::new("unborn");
        let repo = GitRepo::init(temp.path().join("vault"), Some("main")).expect("init");
        assert_eq!(repo.log(5).expect("log"), Vec::new());
        assert_eq!(
            repo.log_for_path("connections/a.json", 5)
                .expect("log_for_path"),
            Vec::new()
        );
    }

    #[test]
    fn log_for_path_lists_only_commits_touching_the_path() {
        let temp = TempDir::new("log-path");
        let repo = init_repo(&temp.path().join("vault"));
        fs::create_dir_all(repo.root().join("connections")).expect("connections dir");

        for (path, content, subject) in [
            ("connections/a.json", "{\"host\":\"a\"}\n", "vault: add a"),
            ("connections/b.json", "{\"host\":\"b\"}\n", "vault: add b"),
        ] {
            fs::write(repo.root().join(path), content).expect("write");
            repo.add(&[path.to_owned()]).expect("add");
            repo.commit(subject).expect("commit");
        }

        let history = repo
            .log_for_path("connections/a.json", 10)
            .expect("log_for_path");
        assert_eq!(history.len(), 1, "{history:?}");
        assert_eq!(history[0].subject, "vault: add a");
        assert_eq!(history[0].author, "Pylora Test");
        assert!(
            history[0].timestamp.contains('T'),
            "timestamp {:?}",
            history[0].timestamp
        );

        // The whole-repository history still sees both commits.
        assert_eq!(repo.log(10).expect("log").len(), 2);

        // The limit is honoured per path.
        assert_eq!(
            repo.log_for_path("connections/a.json", 0)
                .expect("zero limit")
                .len(),
            0
        );
        assert_eq!(
            repo.log_for_path("connections/missing.json", 10)
                .expect("absent path"),
            Vec::new()
        );
    }

    #[test]
    fn show_commit_diff_keeps_json_hunks_readable_and_hides_ciphertext() {
        let temp = TempDir::new("show-diff");
        let repo = init_repo(&temp.path().join("vault"));
        let plain = repo.root().join("connections").join("a.json");
        let encrypted = repo.root().join("connections").join("a.json.enc");
        fs::create_dir_all(repo.root().join("connections")).expect("connections dir");

        fs::write(
            &plain,
            "{\n  \"auth\": \"key\",\n  \"host\": \"10.0.0.4\"\n}\n",
        )
        .expect("write plain");
        fs::write(&encrypted, "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB\n")
            .expect("write ciphertext");
        repo.add(&[
            "connections/a.json".to_owned(),
            "connections/a.json.enc".to_owned(),
        ])
        .expect("add");
        repo.commit("vault: add a").expect("commit");

        fs::write(
            &plain,
            "{\n  \"auth\": \"key\",\n  \"host\": \"10.0.0.5\"\n}\n",
        )
        .expect("rewrite plain");
        fs::write(&encrypted, "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI\n")
            .expect("rewrite ciphertext");
        repo.add(&[
            "connections/a.json".to_owned(),
            "connections/a.json.enc".to_owned(),
        ])
        .expect("add");
        repo.commit("vault: change a").expect("commit");
        let changed = repo.log(1).expect("log")[0].hash.clone();

        let diff = repo.show_commit_diff(&changed, None).expect("diff");
        assert!(
            diff.iter().any(|line| line == "-  \"host\": \"10.0.0.4\""),
            "{diff:?}"
        );
        assert!(
            diff.iter().any(|line| line == "+  \"host\": \"10.0.0.5\""),
            "{diff:?}"
        );
        assert!(
            diff.iter().any(|line| line == ENCRYPTED_DIFF_PLACEHOLDER),
            "{diff:?}"
        );
        assert!(
            diff.iter()
                .any(|line| line == "diff --git a/connections/a.json.enc b/connections/a.json.enc"),
            "{diff:?}"
        );
        for line in &diff {
            assert!(!line.contains("QUFB"), "ciphertext leaked: {line:?}");
            assert!(!line.contains("QkJC"), "ciphertext leaked: {line:?}");
        }
        assert!(
            !diff.iter().any(|line| line.contains('\u{1b}')),
            "colour codes leaked: {diff:?}"
        );

        // Restricting to the plaintext entity leaves the encrypted one out.
        let plain_only = repo
            .show_commit_diff(&changed, Some("connections/a.json"))
            .expect("diff for path");
        assert!(
            plain_only
                .iter()
                .any(|line| line == "+  \"host\": \"10.0.0.5\""),
            "{plain_only:?}"
        );
        assert!(
            !plain_only
                .iter()
                .any(|line| line.contains("a.json.enc") || line == ENCRYPTED_DIFF_PLACEHOLDER),
            "{plain_only:?}"
        );
    }

    #[test]
    fn diff_sanitizer_hides_encrypted_sections_and_caps_the_output() {
        let patch = [
            " connections/a.json.enc | 2 +-",
            "",
            "diff --git a/connections/a.json.enc b/connections/a.json.enc",
            "index 1111111..2222222 100644",
            "--- a/connections/a.json.enc",
            "+++ b/connections/a.json.enc",
            "@@ -1 +1 @@",
            "-QUFBQUFB",
            "+QkJCQkJC",
            "diff --git a/connections/b.json b/connections/b.json",
            "index 3333333..4444444 100644",
            "--- a/connections/b.json",
            "+++ b/connections/b.json",
            "@@ -1 +1 @@",
            "-  \"port\": 22",
            "+  \"port\": 2222",
        ]
        .join("\n");
        assert_eq!(
            sanitize_encrypted_hunks(&patch),
            [
                " connections/a.json.enc | 2 +-",
                "",
                "diff --git a/connections/a.json.enc b/connections/a.json.enc",
                ENCRYPTED_DIFF_PLACEHOLDER,
                "diff --git a/connections/b.json b/connections/b.json",
                "index 3333333..4444444 100644",
                "--- a/connections/b.json",
                "+++ b/connections/b.json",
                "@@ -1 +1 @@",
                "-  \"port\": 22",
                "+  \"port\": 2222",
            ]
            .map(str::to_owned)
        );

        let long = (0..=MAX_DIFF_LINES)
            .map(|index| format!("line {index}"))
            .collect();
        let capped = cap_diff_lines(long);
        assert_eq!(capped.len(), MAX_DIFF_LINES + 1);
        assert_eq!(capped[MAX_DIFF_LINES], TRUNCATED_DIFF_MARKER);
        assert_eq!(capped[0], "line 0");

        let short = vec!["line".to_owned()];
        assert_eq!(cap_diff_lines(short.clone()), short);
    }

    #[test]
    fn log_for_path_and_show_commit_diff_reject_unsafe_arguments() {
        let temp = TempDir::new("reject-pathspecs");
        let repo = init_repo(&temp.path().join("vault"));

        assert_eq!(repo.log_for_path("", 5), Err(GitError::EmptyPath));
        for path in ["-n", "--follow", "../secret", "connections/../../secret"] {
            assert_eq!(
                repo.log_for_path(path, 5),
                Err(GitError::InvalidArgument(path.to_owned())),
                "path {path:?}"
            );
            assert_eq!(
                repo.show_commit_diff("deadbeef", Some(path)),
                Err(GitError::InvalidArgument(path.to_owned())),
                "path {path:?}"
            );
        }
        for sha in ["", "-n", "HEAD~1", "abc", "deadbeef;id"] {
            assert_eq!(
                repo.show_commit_diff(sha, None),
                Err(GitError::InvalidCommitSha(sha.to_owned())),
                "sha {sha:?}"
            );
        }
    }

    #[test]
    fn push_fetch_and_ff_only_pull_through_a_bare_remote() {
        let temp = TempDir::new("remote");
        let bare = temp.path().join("origin.git");
        fs::create_dir_all(&bare).expect("bare dir");
        git(&bare, &["init", "--bare", "--initial-branch", "main", "."]);
        let bare_url = bare.to_str().expect("utf-8 temp path");

        let source = init_repo(&temp.path().join("source"));
        fs::write(source.root().join("vault.json"), "{}\n").expect("write");
        source.add(&["vault.json".to_owned()]).expect("add");
        source.commit("vault: initial").expect("commit");
        git(source.root(), &["remote", "add", "origin", bare_url]);
        let pushed = source.push("origin", "main").expect("push");
        assert_eq!(pushed.exit_code, 0);

        let clone = init_repo(&temp.path().join("clone"));
        git(clone.root(), &["remote", "add", "origin", bare_url]);
        clone.fetch("origin").expect("fetch");
        let pulled = clone.pull_ff_only("origin", "main").expect("pull");
        assert_eq!(pulled.exit_code, 0);
        assert_eq!(
            fs::read_to_string(clone.root().join("vault.json")).expect("read"),
            "{}\n"
        );
        assert_eq!(clone.log(5).expect("log").len(), 1);
    }

    /// A bare remote seeded with one commit, returning its URL.
    fn seeded_bare_remote(temp: &TempDir) -> String {
        let bare = temp.path().join("origin.git");
        fs::create_dir_all(&bare).expect("bare dir");
        git(&bare, &["init", "--bare", "--initial-branch", "main", "."]);
        let bare_url = bare.to_str().expect("utf-8 temp path").to_owned();

        let source = init_repo(&temp.path().join("source"));
        fs::write(source.root().join("vault.json"), "{}\n").expect("write");
        source.add(&["vault.json".to_owned()]).expect("add");
        source.commit("vault: initial").expect("commit");
        git(source.root(), &["remote", "add", "origin", &bare_url]);
        source.push("origin", "main").expect("push");
        bare_url
    }

    #[test]
    fn clone_repo_clones_the_remote_and_pins_autocrlf() {
        let temp = TempDir::new("clone");
        let bare_url = seeded_bare_remote(&temp);
        let dest = temp.path().join("nested").join("clone");

        let clone = GitRepo::clone_repo(&bare_url, &dest).expect("clone");
        assert_eq!(clone.root(), dest.as_path());
        assert_eq!(
            fs::read_to_string(dest.join("vault.json")).expect("read"),
            "{}\n"
        );
        assert_eq!(
            clone.remote_url("origin").expect("origin url").as_deref(),
            Some(bare_url.as_str())
        );
        assert_eq!(clone.log(5).expect("log").len(), 1);
        assert_eq!(
            git(&dest, &["config", "--local", "--get", AUTOCRLF_KEY]).trim(),
            "false"
        );
    }

    #[cfg(unix)]
    #[test]
    fn clone_repo_restricts_the_working_tree_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new("clone-mode");
        let bare_url = seeded_bare_remote(&temp);
        let dest = temp.path().join("clone");

        GitRepo::clone_repo(&bare_url, &dest).expect("clone");
        let mode = fs::metadata(&dest).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn remote_url_and_set_remote_add_then_update() {
        let temp = TempDir::new("set-remote");
        let repo = init_repo(&temp.path().join("vault"));

        assert_eq!(repo.remote_url("origin").expect("missing remote"), None);

        repo.set_remote("origin", "/tmp/first.git")
            .expect("add origin");
        assert_eq!(
            repo.remote_url("origin").expect("url").as_deref(),
            Some("/tmp/first.git")
        );

        repo.set_remote("origin", "/tmp/second.git")
            .expect("update origin");
        assert_eq!(
            repo.remote_url("origin").expect("url").as_deref(),
            Some("/tmp/second.git")
        );
        // Updating must never add a second remote.
        assert_eq!(git(repo.root(), &["remote"]).trim(), "origin");
    }

    #[test]
    fn remote_url_fails_outside_a_repository_instead_of_reporting_absence() {
        let temp = TempDir::new("not-a-repo");
        let repo = GitRepo::open(temp.path()).expect("open plain directory");
        assert!(matches!(
            repo.remote_url("origin"),
            Err(GitError::CommandFailed { .. })
        ));
    }

    #[test]
    fn clone_and_remote_commands_reject_option_shaped_values() {
        let temp = TempDir::new("reject-options");
        let dest = temp.path().join("clone");

        for url in [
            "",
            "--upload-pack=evil",
            "-u",
            "/tmp/with space.git",
            "/tmp/new\nline.git",
            "/tmp/tab\there.git",
            "/tmp/nul\0byte.git",
        ] {
            assert_eq!(
                GitInvocation::new().clone_repo(url, &dest),
                Err(GitError::InvalidArgument(url.to_owned())),
                "url {url:?}"
            );
            assert_eq!(
                GitRepo::clone_repo(url, &dest),
                Err(GitError::InvalidArgument(url.to_owned())),
                "url {url:?}"
            );
            assert!(!dest.exists(), "a rejected clone must not create {dest:?}");
        }

        let repo = init_repo(&temp.path().join("vault"));
        for remote in ["--upload-pack=evil", "-u", "", "ori gin", "a\0b"] {
            assert_eq!(
                repo.remote_url(remote),
                Err(GitError::InvalidRefName(remote.to_owned())),
                "remote {remote:?}"
            );
            assert_eq!(
                repo.set_remote(remote, "/tmp/x.git"),
                Err(GitError::InvalidRefName(remote.to_owned())),
                "remote {remote:?}"
            );
        }
    }
}
