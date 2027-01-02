//! Runner for the system `git` binary and parsers for its machine-readable
//! output.
//!
//! The runner spawns `git` with the argv built by [`GitInvocation`], never
//! through a shell, and translates a non-zero exit into
//! [`GitError::CommandFailed`] so callers can surface `stderr` verbatim.

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    GitError, GitInvocation, GitSshAuth, redact_arg_credentials, redact_credentials,
    validate_commit_sha, validate_path,
};

/// Defence-in-depth `.gitignore` entries for a vault working tree.
///
/// Local overlays, logs and raw captures must never be committable, even if a
/// future overlay writer is pointed at a tracked directory by mistake.
const VAULT_GITIGNORE_ENTRIES: [&str; 6] = [
    "*.local.json",
    "overlays/",
    "logs/",
    "*.raw",
    "*.cast",
    "*.log",
];

/// Upper bound on captured `git` output, per stream (16 MiB).
pub const MAX_GIT_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Upper bound on `.gitignore` / `.git/info/exclude` reads (1 MiB) so an
/// attacker-committed multi-gigabyte ignore file cannot OOM vault open/sync.
const MAX_IGNORE_FILE_BYTES: u64 = 1024 * 1024;

/// Uniquifies atomic-write temp files created by `ensure_ignore_entries`.
static IGNORE_WRITE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

const GITIGNORE_FILE: &str = ".gitignore";

/// Never let Git rewrite canonical LF vault JSON to CRLF on checkout.
const AUTOCRLF_KEY: &str = "core.autocrlf";

/// `git remote get-url` stderr when the remote does not exist.
const MISSING_REMOTE_MARKER: &str = "No such remote";

/// `git cat-file -e <sha>:<path>` stderr markers meaning the path is absent
/// from an already-verified commit.
const MISSING_PATH_MARKERS: [&str; 3] = [
    "does not exist",
    "exists on disk, but not in",
    "not a valid object name",
];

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
    ssh_auth: Option<GitSshAuth>,
}

impl GitRepo {
    /// Attach to an existing working tree.
    ///
    /// `root` must itself carry a `.git` entry (directory or worktree file,
    /// never a symlink): a plain subdirectory of an unrelated parent
    /// repository is rejected instead of silently attaching to that parent.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::RepoPathMissing`] when `root` is not a directory,
    /// has no `.git`, or its `.git` is a symlink.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, GitError> {
        let root = root.into();
        match fs::symlink_metadata(&root) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(GitError::InvalidArgument(format!(
                    "refusing symlinked repository root: {}",
                    root.display()
                )));
            }
            Ok(metadata) if metadata.is_dir() => {}
            _ => return Err(GitError::RepoPathMissing(root)),
        }
        let git_path = root.join(".git");
        match fs::symlink_metadata(&git_path) {
            Ok(metadata) if !metadata.file_type().is_symlink() => Ok(Self {
                root,
                ssh_auth: None,
            }),
            Ok(_) => Err(GitError::RepoPathMissing(git_path)),
            Err(_) => Err(GitError::RepoPathMissing(git_path)),
        }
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
        reject_symlink(&root)?;
        if !root.is_dir() {
            create_private_dir(&root)?;
        }

        // Bypass `open`: there is no `.git` until `git init` below creates it.
        let repo = Self {
            root,
            ssh_auth: None,
        };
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
    /// `core.autocrlf=false` for the clone itself (see
    /// [`GitInvocation::clone_repo`]) so canonical LF vault JSON survives the
    /// initial checkout on Windows, and re-pinned locally below.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidArgument`] for an option-shaped URL or an
    /// unusable destination, [`GitError::Io`] when the parent directory cannot
    /// be created, and [`GitError::CommandFailed`] when `git clone` fails.
    pub fn clone_repo(url: &str, dest: &Path) -> Result<Self, GitError> {
        let invocation = GitInvocation::new().clone_repo(url, dest)?;
        reject_symlink(dest)?;
        let parent = match dest.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => std::env::current_dir()
                .map_err(|error| GitError::Io(format!("current directory: {error}")))?,
        };
        create_private_dir(&parent)?;
        // Pre-create `dest` with `0700` (or tighten an existing empty `dest`
        // directory to `0700`) before `git clone` runs so co-users on a shared
        // host cannot traverse or read freshly checked-out files while the
        // clone is in progress. Git explicitly permits cloning into an existing
        // empty directory.
        let created_dest = !dest.exists();
        if created_dest {
            create_private_dir(dest)?;
        } else if dest.is_dir() {
            restrict_private_dir(dest)?;
        }

        if let Err(error) = run_git(&parent, &invocation) {
            if created_dest {
                let _ = fs::remove_dir(dest);
            }
            return Err(error);
        }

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

    /// Carry optional SSH auth applied to network operations
    /// (`fetch`, pull, push, `ls_remote`, `push_set_upstream`).
    /// Path validation errors surface when such an operation runs.
    #[must_use]
    pub fn with_ssh_auth(mut self, auth: Option<GitSshAuth>) -> Self {
        self.ssh_auth = auth;
        self
    }

    /// SSH auth currently carried by this handle, if any.
    #[must_use]
    pub fn ssh_auth(&self) -> Option<&GitSshAuth> {
        self.ssh_auth.as_ref()
    }

    fn ssh_invocation(&self) -> Result<GitInvocation, GitError> {
        GitInvocation::new().with_ssh_auth(self.ssh_auth.clone())
    }

    /// Remove `remote` (`git remote remove -- <remote>`).
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] for an unsafe remote and
    /// [`GitError::CommandFailed`] when git fails (e.g. no such remote).
    pub fn remote_remove(&self, remote: &str) -> Result<GitOutput, GitError> {
        self.run(&GitInvocation::new().remote_remove(remote)?)
    }

    /// List refs at `url` without touching this repository's remotes.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidArgument`] for an unsafe URL,
    /// [`GitError::InvalidArgument`] for an unsafe pinned identity path,
    /// and [`GitError::CommandFailed`] when the remote is unreachable.
    pub fn ls_remote(&self, url: &str) -> Result<GitOutput, GitError> {
        ls_remote_at(&self.root, url, self.ssh_auth.as_ref())
    }

    /// Push `branch` to `remote` and set its upstream (`git push -u`).
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] for unsafe arguments and
    /// [`GitError::CommandFailed`] when the push is rejected.
    pub fn push_set_upstream(&self, remote: &str, branch: &str) -> Result<GitOutput, GitError> {
        self.run(&self.ssh_invocation()?.push_set_upstream(remote, branch)?)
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

    /// Restore the entire working tree and index to `sha` as a new commit.
    ///
    /// Returns `Ok(false)` when the index already matches `HEAD` after the
    /// restore (for example when restoring to `HEAD` itself or to a tree with
    /// identical content), otherwise commits the staged restore with `message`
    /// and returns `Ok(true)`.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidCommitSha`] for an invalid `sha`,
    /// [`GitError::EmptyCommitMessage`] for a blank `message`, and propagates
    /// Git failures from `read-tree`, `diff` or `commit`.
    pub fn restore_tree_to_commit(&self, sha: &str, message: &str) -> Result<bool, GitError> {
        validate_commit_sha(sha)?;
        let commit = GitInvocation::new().commit(message)?;
        self.ensure_clean_worktree()?;
        self.run(&GitInvocation::new().verify_commit(sha)?)?;
        let result = (|| -> Result<bool, GitError> {
            self.run(&GitInvocation::new().read_tree_reset(sha)?)?;
            if !self.has_staged_changes()? {
                return Ok(false);
            }
            self.run(&commit)?;
            Ok(true)
        })();
        match result {
            Ok(changed) => Ok(changed),
            Err(error) => {
                // Best effort: restore HEAD so a failed commit never leaves a
                // dirty index or working tree behind.
                let _ = self.run(&GitInvocation::new().read_tree_reset_head());
                Err(error)
            }
        }
    }

    /// Restore one relative `rel_path` to its state at `sha` as a new commit.
    ///
    /// When `rel_path` exists in `sha` it is checked out and staged; when it
    /// does not exist there, any current tracked copy is removed instead.
    /// Returns `Ok(false)` when that leaves no staged change against `HEAD`.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidCommitSha`] for an invalid `sha`,
    /// [`GitError::EmptyPath`] / [`GitError::InvalidArgument`] for an unsafe
    /// path (including absolute and parent-traversing paths),
    /// [`GitError::EmptyCommitMessage`] for a blank `message`, and propagates
    /// Git failures from `cat-file`, `checkout`, `rm`, `diff` or `commit`.
    pub fn restore_path_to_commit(
        &self,
        sha: &str,
        rel_path: &str,
        message: &str,
    ) -> Result<bool, GitError> {
        validate_commit_sha(sha)?;
        validate_path(rel_path)?;
        let commit = GitInvocation::new().commit(message)?;
        self.ensure_clean_worktree()?;
        self.run(&GitInvocation::new().verify_commit(sha)?)?;
        let exists = match self.run(&GitInvocation::new().cat_file_exists(sha, rel_path)?) {
            Ok(_) => true,
            Err(error) if is_missing_path_in_commit(&error) => false,
            Err(error) => return Err(error),
        };
        let result = (|| -> Result<bool, GitError> {
            if exists {
                self.run(&GitInvocation::new().checkout_commit_path(sha, rel_path)?)?;
            } else {
                self.run(&GitInvocation::new().remove_path(rel_path)?)?;
            }
            if !self.has_staged_changes()? {
                return Ok(false);
            }
            self.run(&commit)?;
            Ok(true)
        })();
        match result {
            Ok(changed) => Ok(changed),
            Err(error) => {
                // Best effort: restore HEAD so a failed commit never leaves a
                // dirty index or working tree behind.
                let _ = self.run(&GitInvocation::new().read_tree_reset_head());
                Err(error)
            }
        }
    }

    /// Refuse to restore when the repository has uncommitted changes.
    fn ensure_clean_worktree(&self) -> Result<(), GitError> {
        if self.status()?.is_empty() {
            return Ok(());
        }
        Err(GitError::InvalidArgument(
            "cannot restore while repository has uncommitted changes; commit or discard them first"
                .to_owned(),
        ))
    }

    /// Whether the index differs from `HEAD` (`git diff --cached --quiet`).
    fn has_staged_changes(&self) -> Result<bool, GitError> {
        match self.run(&GitInvocation::new().diff_cached_quiet()) {
            Ok(_) => Ok(false),
            Err(GitError::CommandFailed {
                exit_code: Some(1), ..
            }) => Ok(true),
            Err(error) => Err(error),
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
        self.run(&self.ssh_invocation()?.fetch(remote)?)
    }

    /// Fast-forward-only pull of `branch` from `remote`.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] for unsafe arguments and
    /// [`GitError::CommandFailed`] when a rebase/merge would be required.
    pub fn pull_ff_only(&self, remote: &str, branch: &str) -> Result<GitOutput, GitError> {
        self.run(&self.ssh_invocation()?.pull_ff_only(remote, branch)?)
    }

    /// Push `branch` to `remote`.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] for unsafe arguments and
    /// [`GitError::CommandFailed`] when the push is rejected.
    pub fn push(&self, remote: &str, branch: &str) -> Result<GitOutput, GitError> {
        self.run(&self.ssh_invocation()?.push(remote, branch)?)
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

    /// Idempotently add Pylora's local-artifact entries to `.gitignore` and
    /// to `.git/info/exclude`.
    ///
    /// Existing lines are preserved and both files always end with a
    /// newline. Mirroring the entries into the (never committed) exclude
    /// file is defence-in-depth alongside `.gitignore`: even if a negated
    /// or nested ignore file were committed by mistake, the local exclude
    /// file still carries the vault's own protection entries.
    ///
    /// Neither target is ever written through a symlink: a symlinked
    /// `.gitignore`/`exclude` is refused, and writes go through a
    /// `create_new` temp file plus `fs::rename`.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::Io`] when a file cannot be read or written, or
    /// when a target (or `.git` / `.git/info`) is a symlink.
    pub fn ensure_vault_gitignore(&self) -> Result<(), GitError> {
        ensure_ignore_entries(&self.root.join(GITIGNORE_FILE))?;
        self.ensure_git_info_exclude()
    }

    /// Mirror the defence entries into `.git/info/exclude`.
    ///
    /// Skipped when `.git` is a worktree gitdir *file* (missing `.git`
    /// likewise): there is no local `info/` directory to write without
    /// resolving the gitdir indirection.
    fn ensure_git_info_exclude(&self) -> Result<(), GitError> {
        let git_dir = self.root.join(".git");
        let metadata = match fs::symlink_metadata(&git_dir) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(GitError::Io(format!("{}: {error}", git_dir.display())));
            }
        };
        if metadata.file_type().is_symlink() {
            return Err(refusing_symlink(&git_dir));
        }
        if !metadata.is_dir() {
            return Ok(());
        }

        let info_dir = git_dir.join("info");
        match fs::symlink_metadata(&info_dir) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(refusing_symlink(&info_dir));
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(GitError::Io(format!(
                    "{}: not a directory",
                    info_dir.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => match fs::create_dir(&info_dir) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    let metadata = fs::symlink_metadata(&info_dir).map_err(|error| {
                        GitError::Io(format!("{}: {error}", info_dir.display()))
                    })?;
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        return Err(refusing_symlink(&info_dir));
                    }
                }
                Err(error) => {
                    return Err(GitError::Io(format!("{}: {error}", info_dir.display())));
                }
            },
            Err(error) => {
                return Err(GitError::Io(format!("{}: {error}", info_dir.display())));
            }
        }
        ensure_ignore_entries(&info_dir.join("exclude"))
    }
}

/// Error for a path that must never be followed because it is a symlink.
fn refusing_symlink(path: &Path) -> GitError {
    GitError::Io(format!(
        "{}: refusing to follow symlinked file",
        path.display()
    ))
}

/// Read an ignore file with an explicit byte cap so oversized tracked files
/// cannot exhaust memory.
fn read_ignore_file_bounded(path: &Path) -> Result<String, GitError> {
    let file = fs::File::open(path)
        .map_err(|error| GitError::Io(format!("{}: {error}", path.display())))?;
    let mut bytes = Vec::new();
    file.take(MAX_IGNORE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| GitError::Io(format!("{}: {error}", path.display())))?;
    if bytes.len() as u64 > MAX_IGNORE_FILE_BYTES {
        return Err(GitError::Io(format!(
            "{}: ignore file exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_IGNORE_FILE_BYTES
        )));
    }
    String::from_utf8(bytes)
        .map_err(|error| GitError::Io(format!("{}: invalid UTF-8: {error}", path.display())))
}

/// Idempotently append the vault defence entries to the ignore file at
/// `path`, refusing to read or write through a symlink.
fn ensure_ignore_entries(path: &Path) -> Result<(), GitError> {
    let existing = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(refusing_symlink(path));
        }
        Ok(_) => Some(read_ignore_file_bounded(path)?),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(GitError::Io(format!("{}: {error}", path.display()))),
    };

    let had_file = existing.is_some();
    let mut contents = existing.unwrap_or_default();
    let original_len = contents.len();
    let needs_leading_newline = !contents.is_empty() && !contents.ends_with('\n');
    // A defence entry already present can still lose to a later `!`
    // negation line (the last matching pattern wins in gitignore), so
    // re-append it at the end in that case. Checking the last occurrence
    // keeps this idempotent: a re-appended entry now follows the negation.
    let mut to_append: Vec<&str> = Vec::new();
    {
        let existing_lines: Vec<&str> = contents.lines().collect();
        for entry in VAULT_GITIGNORE_ENTRIES {
            let needs_append = match existing_lines.iter().rposition(|line| line.trim() == entry) {
                None => true,
                Some(position) => existing_lines[position + 1..]
                    .iter()
                    .any(|line| line.trim().starts_with('!')),
            };
            if needs_append {
                to_append.push(entry);
            }
        }
    }

    if !to_append.is_empty() {
        if needs_leading_newline {
            contents.push('\n');
        }
        for entry in to_append {
            contents.push_str(entry);
            contents.push('\n');
        }
    }

    if !had_file || contents.len() != original_len {
        write_file_atomically(path, &contents)?;
    }
    Ok(())
}

/// Write `contents` to `path` via a `create_new` temp file in the same
/// directory plus `fs::rename`, so an existing (or concurrently planted)
/// symlink at `path` is replaced itself rather than followed.
fn write_file_atomically(path: &Path, contents: &str) -> Result<(), GitError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| GitError::Io(format!("{}: missing parent directory", path.display())))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let leaf_name = path.file_name().map_or_else(
        || "ignore".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    for _ in 0..16 {
        let temp_path = parent.join(format!(
            ".pylora-ignore-{}-{nanos}-{}-{leaf_name}.tmp",
            std::process::id(),
            IGNORE_WRITE_SEQUENCE.fetch_add(1, Ordering::Relaxed),
        ));
        let mut temp_file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(GitError::Io(format!("{}: {error}", temp_path.display())));
            }
        };
        let write_result = temp_file
            .write_all(contents.as_bytes())
            .and_then(|()| temp_file.flush());
        drop(temp_file);
        if let Err(error) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(GitError::Io(format!("{}: {error}", temp_path.display())));
        }
        if let Err(error) = fs::rename(&temp_path, path) {
            let _ = fs::remove_file(&temp_path);
            return Err(GitError::Io(format!("{}: {error}", path.display())));
        }
        return Ok(());
    }
    Err(GitError::Io(format!(
        "{}: could not create a temporary file in {}",
        path.display(),
        parent.display()
    )))
}

/// Run `git ls-remote -- <url>` in `current_dir` (no repository required),
/// optionally pinning SSH auth. Empty output with exit 0 (a brand-new empty
/// repository) is a valid success.
///
/// # Errors
///
/// Returns the underlying [`GitError`] for an unsafe URL/identity path,
/// spawn failure, or a non-zero `git` exit (credentials redacted).
pub fn ls_remote_at(
    current_dir: &Path,
    url: &str,
    auth: Option<&GitSshAuth>,
) -> Result<GitOutput, GitError> {
    let invocation = GitInvocation::new()
        .with_ssh_auth(auth.cloned())?
        .ls_remote(url)?;
    run_git(current_dir, &invocation)
}

/// Spawn `git` in `current_dir` with the invocation's argv and captured
/// output, capping each captured stream at [`MAX_GIT_OUTPUT_BYTES`] so a
/// multi-gigabyte diff cannot OOM the process.
fn run_git(current_dir: &Path, invocation: &GitInvocation) -> Result<GitOutput, GitError> {
    run_git_bounded(current_dir, invocation, MAX_GIT_OUTPUT_BYTES)
}

/// [`run_git`] with an explicit per-stream capture cap (tests use a small
/// cap instead of generating 16 MiB of output).
fn run_git_bounded(
    current_dir: &Path,
    invocation: &GitInvocation,
    max_output_bytes: u64,
) -> Result<GitOutput, GitError> {
    let mut child = Command::new(invocation.program())
        .current_dir(current_dir)
        .args(invocation.args())
        .envs(invocation.env())
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| GitError::SpawnFailed(format!("{}: {error}", invocation.program())))?;

    // Read both pipes concurrently on scoped threads: a child that fills
    // one pipe while we block reading the other would otherwise deadlock.
    let mut stdout_pipe = child.stdout.take().expect("stdout was piped");
    let mut stderr_pipe = child.stderr.take().expect("stderr was piped");
    let (stdout_bytes, stderr_bytes, status) = std::thread::scope(|scope| {
        let stdout_thread = scope.spawn(|| read_capped(&mut stdout_pipe, max_output_bytes));
        let stderr_thread = scope.spawn(|| read_capped(&mut stderr_pipe, max_output_bytes));
        let status = child.wait();
        let stdout = stdout_thread
            .join()
            .expect("stdout reader thread panicked")
            .map_err(|error| GitError::Io(format!("reading git stdout: {error}")));
        let stderr = stderr_thread
            .join()
            .expect("stderr reader thread panicked")
            .map_err(|error| GitError::Io(format!("reading git stderr: {error}")));
        match (status, stdout, stderr) {
            (Ok(status), Ok(stdout), Ok(stderr)) => Ok((stdout, stderr, status)),
            (Err(error), _, _) => Err(GitError::SpawnFailed(format!(
                "{}: {error}",
                invocation.program()
            ))),
            (_, Err(error), _) | (_, _, Err(error)) => Err(error),
        }
    })?;

    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

    if !status.success() {
        return Err(GitError::CommandFailed {
            // Never let a credential embedded in argv (e.g. a URL) leak
            // into an error message or UI notice.
            args: redact_arg_credentials(invocation.args()),
            exit_code: status.code(),
            // `git` frequently echoes the offending URL in its diagnostics.
            stderr: redact_credentials(&stderr),
        });
    }

    Ok(GitOutput {
        stdout,
        stderr,
        exit_code: status.code().unwrap_or(0),
    })
}

/// Read `reader` to EOF, keeping at most `max_bytes` and draining (and
/// discarding) anything beyond the cap so the child never blocks on a
/// full pipe. Uses `take(max_bytes + 1)` so a single byte past the cap is
/// enough to detect overflow.
fn read_capped(reader: &mut impl Read, max_bytes: u64) -> io::Result<Vec<u8>> {
    let mut limited = reader.take(max_bytes.saturating_add(1));
    let mut captured = Vec::new();
    limited.read_to_end(&mut captured)?;
    if captured.len() as u64 > max_bytes {
        captured.truncate(max_bytes as usize);
        let mut rest = limited.into_inner();
        io::copy(&mut rest, &mut io::sink())?;
    }
    Ok(captured)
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

/// Whether `git cat-file -e <sha>:<path>` failed because the path is absent
/// from the (already verified) commit, rather than for another reason.
fn is_missing_path_in_commit(error: &GitError) -> bool {
    matches!(
        error,
        GitError::CommandFailed { stderr, .. }
            if MISSING_PATH_MARKERS
                .iter()
                .any(|marker| stderr.contains(marker))
    )
}

/// Refuse a path that is a symlink (including a dangling one).
fn reject_symlink(path: &Path) -> Result<(), GitError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(GitError::InvalidArgument(
            format!("refusing symlinked path: {}", path.display()),
        )),
        _ => Ok(()),
    }
}

/// Create `path` (and missing ancestors) with owner-only permissions.
///
/// Existing directories are left untouched so a pre-existing parent such as
/// `/tmp` is never re-chmodded by cloning a vault beneath it.
#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<(), GitError> {
    use std::os::unix::fs::DirBuilderExt;

    reject_symlink(path)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(GitError::Io(format!(
                "{}: path exists and is not a directory",
                path.display()
            )));
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(GitError::Io(format!("{}: {error}", path.display()))),
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| GitError::Io(format!("{}: {error}", path.display())))?;
    restrict_private_dir(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<(), GitError> {
    reject_symlink(path)?;
    if path.is_dir() {
        return Ok(());
    }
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
            .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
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

    #[cfg(unix)]
    #[test]
    fn ensure_vault_gitignore_rejects_a_symlinked_gitignore() {
        let temp = TempDir::new("gitignore-symlink");
        let repo = init_repo(&temp.path().join("vault"));
        let target = temp.path().join("target-gitignore");
        fs::write(&target, "keep me\n").expect("write target");
        std::os::unix::fs::symlink(&target, repo.root().join(GITIGNORE_FILE))
            .expect("symlink .gitignore");

        let error = repo.ensure_vault_gitignore().expect_err("must refuse");
        assert!(matches!(error, GitError::Io(_)), "{error:?}");
        // The symlink target must not have been read through or truncated.
        assert_eq!(fs::read_to_string(&target).expect("read"), "keep me\n");
    }

    #[test]
    fn ensure_vault_gitignore_populates_git_info_exclude() {
        let temp = TempDir::new("git-exclude");
        let repo = init_repo(&temp.path().join("vault"));
        repo.ensure_vault_gitignore().expect("ensure");

        let exclude = repo.root().join(".git").join("info").join("exclude");
        let contents = fs::read_to_string(&exclude).expect("read exclude");
        for entry in VAULT_GITIGNORE_ENTRIES {
            assert!(
                contents.lines().any(|line| line == entry),
                "missing {entry}"
            );
        }
        assert!(contents.lines().any(|line| line == "*.log"));
        assert!(contents.ends_with('\n'));

        // Idempotent: a second pass adds no duplicates.
        repo.ensure_vault_gitignore().expect("ensure again");
        assert_eq!(fs::read_to_string(&exclude).expect("read"), contents);
    }

    #[test]
    fn open_rejects_a_plain_subdirectory_of_a_parent_repository() {
        let temp = TempDir::new("open-subdir");
        let parent = init_repo(&temp.path().join("parent"));
        let subdir = parent.root().join("plain-subdir");
        fs::create_dir_all(&subdir).expect("create subdir");

        assert!(GitRepo::open(parent.root()).is_ok());
        // `git` would happily operate on the parent repo from here; Pylora
        // must not silently attach to it.
        assert_eq!(
            GitRepo::open(&subdir),
            Err(GitError::RepoPathMissing(subdir.join(".git")))
        );
    }

    #[test]
    fn bounded_output_capture_truncates_and_drains() {
        assert_eq!(MAX_GIT_OUTPUT_BYTES, 16 * 1024 * 1024);

        // Directly: the capture stops at the cap and the reader is drained.
        let mut cursor = std::io::Cursor::new(vec![b'x'; 100]);
        let captured = read_capped(&mut cursor, 10).expect("read capped");
        assert_eq!(captured.len(), 10);
        assert_eq!(cursor.position(), 100);

        // Through a real `git` invocation with a small test cap.
        let temp = TempDir::new("bounded");
        let repo = init_repo(&temp.path().join("vault"));
        fs::write(repo.root().join("vault.json"), "{}\n").expect("write");
        repo.add(&["vault.json".to_owned()]).expect("add");
        repo.commit("vault: initial").expect("commit");
        let output = run_git_bounded(repo.root(), &GitInvocation::new().log(1).expect("log"), 8)
            .expect("bounded log");
        assert_eq!(output.stdout.len(), 8);
        assert!(output.stderr.len() <= 8);
    }

    #[test]
    fn command_failed_redacts_credentials_from_args() {
        let temp = TempDir::new("redact-args");
        let repo = init_repo(&temp.path().join("vault"));
        let mut invocation = GitInvocation::new();
        invocation.args = vec![
            "show".to_owned(),
            "--format=".to_owned(),
            "https://user:hunter2@example.com/repo.git?token=abc123".to_owned(),
            "--".to_owned(),
        ];
        let error = run_git(repo.root(), &invocation).expect_err("must fail");
        let GitError::CommandFailed { args, .. } = &error else {
            panic!("expected CommandFailed, got {error:?}");
        };
        let joined = args.join(" ");
        assert!(!joined.contains("hunter2"), "{joined}");
        assert!(!joined.contains("abc123"), "{joined}");
        assert!(joined.contains("***"), "{joined}");
        // `git` echoes the bad rev in stderr too: the rendered error must
        // not leak the credentials either.
        let rendered = error.to_string();
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert!(!rendered.contains("abc123"), "{rendered}");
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
    fn restore_tree_to_commit_restores_tree_and_commits_forward() {
        let temp = TempDir::new("restore-tree");
        let repo = init_repo(&temp.path().join("vault"));
        let root = repo.root();

        fs::write(root.join("vault.json"), "v1\n").expect("write vault");
        fs::write(root.join("removed.json"), "gone\n").expect("write removed");
        repo.add(&["vault.json".to_owned(), "removed.json".to_owned()])
            .expect("add first");
        repo.commit("vault: first").expect("commit first");
        let first = repo.log(1).expect("log")[0].hash.clone();

        fs::write(root.join("vault.json"), "v2\n").expect("rewrite vault");
        fs::remove_file(root.join("removed.json")).expect("delete removed");
        fs::write(root.join("added.json"), "new\n").expect("write added");
        repo.add(&[
            "vault.json".to_owned(),
            "removed.json".to_owned(),
            "added.json".to_owned(),
        ])
        .expect("add second");
        repo.commit("vault: second").expect("commit second");
        let second = repo.log(1).expect("log")[0].hash.clone();

        assert!(
            repo.restore_tree_to_commit(&first, "Restore vault to first")
                .expect("restore tree")
        );
        assert_eq!(
            fs::read_to_string(root.join("vault.json")).expect("read vault"),
            "v1\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("removed.json")).expect("read removed"),
            "gone\n"
        );
        assert!(
            !root.join("added.json").exists(),
            "files added after the target commit must be removed"
        );
        assert_eq!(repo.status().expect("status"), Vec::new());

        let history = repo.log(10).expect("log");
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].subject, "Restore vault to first");
        assert_eq!(history[1].hash, second);
        assert_eq!(history[2].hash, first);

        let head = history[0].hash.clone();
        let history_before = history.len();
        assert!(
            !repo
                .restore_tree_to_commit(&head, "Restore vault to head")
                .expect("no-op restore")
        );
        assert_eq!(repo.log(10).expect("log").len(), history_before);
        assert_eq!(repo.status().expect("status"), Vec::new());
    }

    #[test]
    fn restore_tree_refuses_uncommitted_changes_and_preserves_them() {
        let temp = TempDir::new("restore-tree-dirty");
        let repo = init_repo(&temp.path().join("vault"));
        let root = repo.root();

        fs::write(root.join("vault.json"), "v1\n").expect("write v1");
        repo.add(&["vault.json".to_owned()]).expect("add v1");
        repo.commit("vault: first").expect("commit first");
        let first = repo.log(1).expect("log")[0].hash.clone();

        fs::write(root.join("vault.json"), "v2\n").expect("write v2");
        repo.add(&["vault.json".to_owned()]).expect("add v2");
        repo.commit("vault: second").expect("commit second");

        fs::write(root.join("vault.json"), "uncommitted\n").expect("write dirty");
        let error = repo
            .restore_tree_to_commit(&first, "Restore vault to first")
            .expect_err("dirty worktree must be refused");
        assert!(error.to_string().contains("uncommitted changes"), "{error}");
        assert_eq!(
            fs::read_to_string(root.join("vault.json")).expect("read"),
            "uncommitted\n"
        );
        assert!(!repo.status().expect("status").is_empty());
        assert_eq!(repo.log(10).expect("log").len(), 2);
    }

    #[test]
    fn restore_path_refuses_staged_changes_and_preserves_them() {
        let temp = TempDir::new("restore-path-dirty");
        let repo = init_repo(&temp.path().join("vault"));
        let root = repo.root();

        fs::write(root.join("vault.json"), "v1\n").expect("write v1");
        repo.add(&["vault.json".to_owned()]).expect("add v1");
        repo.commit("vault: first").expect("commit first");
        let first = repo.log(1).expect("log")[0].hash.clone();

        fs::write(root.join("vault.json"), "v2\n").expect("write v2");
        repo.add(&["vault.json".to_owned()]).expect("add v2");
        repo.commit("vault: second").expect("commit second");

        fs::write(root.join("vault.json"), "staged-dirty\n").expect("write dirty");
        repo.add(&["vault.json".to_owned()]).expect("stage dirty");
        let error = repo
            .restore_path_to_commit(&first, "vault.json", "Restore vault")
            .expect_err("dirty index must be refused");
        assert!(error.to_string().contains("uncommitted changes"), "{error}");
        assert_eq!(
            fs::read_to_string(root.join("vault.json")).expect("read"),
            "staged-dirty\n"
        );
        assert!(!repo.status().expect("status").is_empty());
        assert_eq!(repo.log(10).expect("log").len(), 2);
    }

    #[test]
    fn restore_path_to_commit_only_touches_the_target_and_restores_deleted_files() {
        let temp = TempDir::new("restore-path");
        let repo = init_repo(&temp.path().join("vault"));
        let root = repo.root();
        fs::create_dir_all(root.join("connections")).expect("connections dir");
        let target = root.join("connections/a.json");
        let other = root.join("connections/b.json");

        fs::write(&target, "a1\n").expect("write target");
        fs::write(&other, "b1\n").expect("write other");
        repo.add(&[
            "connections/a.json".to_owned(),
            "connections/b.json".to_owned(),
        ])
        .expect("add first");
        repo.commit("vault: first").expect("commit first");
        let first = repo.log(1).expect("log")[0].hash.clone();

        fs::write(&target, "a2\n").expect("rewrite target");
        fs::write(&other, "b2\n").expect("rewrite other");
        repo.add(&[
            "connections/a.json".to_owned(),
            "connections/b.json".to_owned(),
        ])
        .expect("add second");
        repo.commit("vault: second").expect("commit second");

        assert!(
            repo.restore_path_to_commit(&first, "connections/a.json", "Restore connection a")
                .expect("restore path")
        );
        assert_eq!(fs::read_to_string(&target).expect("read target"), "a1\n");
        assert_eq!(
            fs::read_to_string(&other).expect("read other"),
            "b2\n",
            "other files must stay untouched"
        );
        assert_eq!(repo.status().expect("status"), Vec::new());
        let history = repo.log(10).expect("log");
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].subject, "Restore connection a");

        // A later commit deletes the target; restoring from `first` returns it.
        git(root, &["rm", "--", "connections/a.json"]);
        git(root, &["commit", "-m", "vault: remove a"]);
        assert!(!target.exists());
        assert!(
            repo.restore_path_to_commit(
                &first,
                "connections/a.json",
                "Restore connection a after removal"
            )
            .expect("restore deleted path")
        );
        assert_eq!(fs::read_to_string(&target).expect("read target"), "a1\n");
        assert_eq!(fs::read_to_string(&other).expect("read other"), "b2\n");
        assert_eq!(repo.status().expect("status"), Vec::new());
        assert_eq!(repo.log(10).expect("log").len(), 5);

        // Restoring an identical target is a no-op and creates no commit.
        let history_before = repo.log(10).expect("log").len();
        assert!(
            !repo
                .restore_path_to_commit(&first, "connections/a.json", "Restore connection a")
                .expect("no-op path restore")
        );
        assert_eq!(repo.log(10).expect("log").len(), history_before);
        assert_eq!(repo.status().expect("status"), Vec::new());

        // A path that does not exist in the target commit is removed.
        fs::write(root.join("connections/new.json"), "new\n").expect("write new");
        repo.add(&["connections/new.json".to_owned()])
            .expect("add new");
        repo.commit("vault: add new").expect("commit new");
        assert!(
            repo.restore_path_to_commit(&first, "connections/new.json", "Restore connection new")
                .expect("remove path absent from target")
        );
        assert!(!root.join("connections/new.json").exists());
        assert_eq!(repo.status().expect("status"), Vec::new());
        assert_eq!(repo.log(10).expect("log").len(), history_before + 2);
    }

    #[test]
    fn restore_path_to_unknown_commit_fails_without_deleting_the_file() {
        let temp = TempDir::new("restore-unknown-commit");
        let repo = init_repo(&temp.path().join("vault"));
        let root = repo.root();
        fs::create_dir_all(root.join("connections")).expect("connections dir");
        let target = root.join("connections/a.json");
        fs::write(&target, "a1\n").expect("write target");
        repo.add(&["connections/a.json".to_owned()]).expect("add");
        repo.commit("vault: first").expect("commit");

        let error = repo
            .restore_path_to_commit("deadbeef", "connections/a.json", "Restore missing commit")
            .expect_err("unknown commit must fail");
        assert!(matches!(error, GitError::CommandFailed { .. }), "{error:?}");
        assert_eq!(fs::read_to_string(&target).expect("read target"), "a1\n");
        assert_eq!(repo.status().expect("status"), Vec::new());
        assert_eq!(repo.log(10).expect("log").len(), 1);
    }

    #[test]
    fn restore_path_rejects_globs_and_pathspec_magic_without_touching_files() {
        let temp = TempDir::new("restore-pathspec-magic");
        let repo = init_repo(&temp.path().join("vault"));
        let root = repo.root();
        fs::create_dir_all(root.join("connections")).expect("connections dir");
        let target = root.join("connections/a.json");
        fs::write(&target, "a1\n").expect("write target");
        repo.add(&["connections/a.json".to_owned()]).expect("add");
        repo.commit("vault: first").expect("commit first");
        let first = repo.log(1).expect("log")[0].hash.clone();

        fs::write(&target, "a2\n").expect("rewrite target");
        fs::write(root.join("connections/b.json"), "b1\n").expect("write other");
        repo.add(&[
            "connections/a.json".to_owned(),
            "connections/b.json".to_owned(),
        ])
        .expect("add second");
        repo.commit("vault: second").expect("commit second");

        for path in ["connections/*", ":(glob)**"] {
            let error = repo
                .restore_path_to_commit(&first, path, "Restore glob")
                .expect_err("pathspec magic and globs must be rejected");
            assert!(
                matches!(error, GitError::InvalidArgument(_)),
                "path {path:?}: {error:?}"
            );
        }
        assert_eq!(fs::read_to_string(&target).expect("read target"), "a2\n");
        assert_eq!(
            fs::read_to_string(root.join("connections/b.json")).expect("read other"),
            "b1\n"
        );
        assert_eq!(repo.status().expect("status"), Vec::new());
        assert_eq!(repo.log(10).expect("log").len(), 2);
    }

    #[test]
    fn restore_rolls_back_worktree_and_index_when_commit_fails() {
        let temp = TempDir::new("restore-commit-failure");
        let repo = init_repo(&temp.path().join("vault"));
        let root = repo.root();
        fs::create_dir_all(root.join("connections")).expect("connections dir");
        let target = root.join("connections/a.json");
        fs::write(&target, "a1\n").expect("write target");
        repo.add(&["connections/a.json".to_owned()])
            .expect("add first");
        repo.commit("vault: first").expect("commit first");
        let first = repo.log(1).expect("log")[0].hash.clone();

        fs::write(&target, "a2\n").expect("rewrite target");
        fs::write(root.join("connections/b.json"), "b1\n").expect("write other");
        repo.add(&[
            "connections/a.json".to_owned(),
            "connections/b.json".to_owned(),
        ])
        .expect("add second");
        repo.commit("vault: second").expect("commit second");
        let second = repo.log(1).expect("log")[0].hash.clone();

        // Empty local identity makes both restores fail at the commit step.
        repo.config_local("user.name", "").expect("clear user.name");
        repo.config_local("user.email", "")
            .expect("clear user.email");

        repo.restore_tree_to_commit(&first, "Restore vault to first")
            .expect_err("tree restore commit must fail");
        assert_eq!(fs::read_to_string(&target).expect("read target"), "a2\n");
        assert_eq!(
            fs::read_to_string(root.join("connections/b.json")).expect("read other"),
            "b1\n"
        );
        assert_eq!(repo.status().expect("status"), Vec::new());
        assert_eq!(repo.log(1).expect("log")[0].hash, second);

        repo.restore_path_to_commit(&first, "connections/a.json", "Restore connection a")
            .expect_err("path restore commit must fail");
        assert_eq!(fs::read_to_string(&target).expect("read target"), "a2\n");
        assert_eq!(
            fs::read_to_string(root.join("connections/b.json")).expect("read other"),
            "b1\n"
        );
        assert_eq!(repo.status().expect("status"), Vec::new());
        assert_eq!(repo.log(1).expect("log")[0].hash, second);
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
    fn clone_repo_does_not_chmod_an_existing_parent_directory() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new("clone-parent-mode");
        let bare_url = seeded_bare_remote(&temp);
        let parent = temp.path().join("existing-parent");
        fs::create_dir_all(&parent).expect("parent");
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).expect("chmod parent");
        let dest = parent.join("clone");

        GitRepo::clone_repo(&bare_url, &dest).expect("clone");
        let parent_mode = fs::metadata(&parent)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(parent_mode, 0o755);
        let dest_mode = fs::metadata(&dest).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(dest_mode, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn open_init_and_clone_reject_symlinked_roots_and_destinations() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new("symlink-guard");
        let real = temp.path().join("real");
        let repo = init_repo(&real);
        let link = temp.path().join("link");
        symlink(&real, &link).expect("symlink root");
        assert!(
            matches!(GitRepo::open(&link), Err(GitError::InvalidArgument(_))),
            "open must reject a symlinked root"
        );
        assert!(
            matches!(
                GitRepo::init(&link, Some("main")),
                Err(GitError::InvalidArgument(_))
            ),
            "init must reject a symlinked root"
        );
        assert_eq!(repo.root(), real.as_path());

        let init_target = temp.path().join("init-target");
        fs::create_dir_all(&init_target).expect("init target");
        let init_link = temp.path().join("init-link");
        symlink(&init_target, &init_link).expect("symlink init target");
        assert!(matches!(
            GitRepo::init(&init_link, Some("main")),
            Err(GitError::InvalidArgument(_))
        ));
        assert!(!init_target.join(".git").exists());

        let bare_url = seeded_bare_remote(&temp);
        let clone_target = temp.path().join("clone-target");
        fs::create_dir_all(&clone_target).expect("clone target");
        let clone_link = temp.path().join("clone-link");
        symlink(&clone_target, &clone_link).expect("symlink clone dest");
        assert!(matches!(
            GitRepo::clone_repo(&bare_url, &clone_link),
            Err(GitError::InvalidArgument(_))
        ));
        assert!(!clone_target.join(".git").exists());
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
        // Public `open` refuses a directory without its own `.git`…
        assert_eq!(
            GitRepo::open(temp.path()),
            Err(GitError::RepoPathMissing(temp.path().join(".git")))
        );
        // …and a handle forced onto such a directory still surfaces the
        // real git failure instead of reporting the remote as absent.
        let repo = GitRepo {
            root: temp.path().to_path_buf(),
            ssh_auth: None,
        };
        assert!(matches!(
            repo.remote_url("origin"),
            Err(GitError::CommandFailed { .. })
        ));
    }

    #[test]
    fn remote_remove_ls_remote_and_push_upstream_round_trip() {
        let temp = TempDir::new("remote-ops");
        let repo = init_repo(&temp.path().join("vault"));
        fs::write(repo.root().join("vault.json"), "{}\n").expect("write");
        repo.add(&["vault.json".to_owned()]).expect("add");
        repo.commit("vault: initial").expect("commit");

        // ls-remote against a local (empty) bare repo succeeds with no refs.
        let bare = temp.path().join("bare.git");
        git(
            temp.path(),
            &["init", "--bare", bare.to_str().expect("bare path")],
        );
        let out = repo
            .ls_remote(bare.to_str().expect("bare url"))
            .expect("ls-remote empty");
        assert_eq!(out.exit_code, 0);
        assert!(out.stdout.trim().is_empty());

        repo.set_remote("origin", bare.to_str().expect("bare url"))
            .expect("set remote");
        repo.push_set_upstream("origin", "main").expect("push -u");
        let out = repo
            .ls_remote(bare.to_str().expect("bare url"))
            .expect("ls-remote");
        assert!(out.stdout.contains("refs/heads/main"), "{}", out.stdout);

        repo.remote_remove("origin").expect("remote remove");
        assert_eq!(repo.remote_url("origin").expect("remote gone"), None);
        assert!(repo.remote_remove("origin").is_err());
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

    #[test]
    fn ensure_ignore_entries_rejects_oversized_gitignore() {
        let temp = TempDir::new("oversized-gitignore");
        let path = temp.path().join(".gitignore");
        let oversized = vec![b'a'; (MAX_IGNORE_FILE_BYTES as usize) + 1];
        fs::write(&path, oversized).expect("write oversized .gitignore");

        let error = ensure_ignore_entries(&path).expect_err("must reject oversized .gitignore");
        assert!(
            matches!(error, GitError::Io(ref msg) if msg.contains("maximum allowed size")),
            "unexpected error: {error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn clone_repo_cleans_up_empty_dest_on_failure_and_keeps_success_0700() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new("clone-private-dest");
        let failed_dest = temp.path().join("failed-clone");
        let missing_src = temp.path().join("does-not-exist.git");
        assert!(GitRepo::clone_repo(missing_src.to_str().unwrap(), &failed_dest).is_err());
        assert!(
            !failed_dest.exists(),
            "failed clone must not leave empty destination dir behind"
        );

        let src_dir = temp.path().join("src");
        let src = init_repo(&src_dir);
        fs::write(src_dir.join("vault.json"), "{}\n").expect("write file");
        src.add(&["vault.json".to_owned()]).expect("stage");
        src.commit("init").expect("commit");

        let ok_dest = temp.path().join("ok-clone");
        let _cloned = GitRepo::clone_repo(src_dir.to_str().unwrap(), &ok_dest).expect("clone");
        let mode = fs::symlink_metadata(&ok_dest)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }
}
