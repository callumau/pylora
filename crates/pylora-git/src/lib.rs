//! Safe invocation builder and runner for the **system** `git` binary.
//!
//! Pylora never links a Git library and never builds a shell string. Callers
//! receive an argv vector ([`GitInvocation`]) to spawn directly, with
//! `GIT_TERMINAL_PROMPT=0` injected so a missing credential fails instead of
//! blocking on a prompt, and `--` separators before every pathspec list so a
//! filename can never be mistaken for an option.
//!
//! Every value that reaches `argv` is validated first: refs and remotes may not
//! start with `-` (option injection such as `--upload-pack=…`), contain
//! whitespace, control characters, NUL bytes or `..` traversal, config keys may
//! not be blank or option-shaped, and commit SHAs must be 7–40 ASCII hex digits
//! so they can never be re-read as an option or as a rev expression.

#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

mod runner;

pub use runner::{CommitSummary, GitOutput, GitRepo, StatusEntry, ls_remote_at};

/// Optional per-vault SSH authentication for Git transport.
///
/// Carries only a key path (never key material or a passphrase); when set,
/// network operations pin `ssh -i <path> -o IdentitiesOnly=yes
/// -o BatchMode=yes` through `GIT_SSH_COMMAND` so the system `ssh`
/// configuration and agent are untouched for other remotes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitSshAuth {
    pub identity_file: Option<PathBuf>,
}

impl GitSshAuth {
    #[must_use]
    pub fn new(identity_file: Option<PathBuf>) -> Self {
        Self { identity_file }
    }

    /// Build the safely-quoted `GIT_SSH_COMMAND` value, if a key is pinned.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidArgument`] for an empty, non-UTF-8,
    /// option-shaped (`-…`) or control-bearing identity path.
    pub fn git_ssh_command(&self) -> Result<Option<String>, GitError> {
        let Some(path) = self.identity_file.as_deref() else {
            return Ok(None);
        };
        build_ssh_command(path)
    }
}

/// Validate an SSH identity path and build the pinned `GIT_SSH_COMMAND`.
///
/// The path is single-quoted on Unix (`'` escaped as `'\''`) and
/// double-quoted with `"` escaped on Windows, so a path containing spaces
/// or shell metacharacters can never inject extra `ssh` arguments.
///
/// # Errors
///
/// Returns [`GitError::InvalidArgument`] for an empty, non-UTF-8,
/// option-shaped or control-bearing path.
pub fn build_ssh_command(path: &Path) -> Result<Option<String>, GitError> {
    let raw = path
        .to_str()
        .ok_or_else(|| GitError::InvalidArgument(path.to_string_lossy().into_owned()))?;
    let unsafe_path = raw.is_empty()
        || raw.starts_with('-')
        || raw.contains('\0')
        || raw.contains('\r')
        || raw.contains('\n')
        || (cfg!(windows) && raw.contains(['$', '`', '%']));
    if unsafe_path {
        return Err(GitError::InvalidArgument(raw.to_owned()));
    }
    #[cfg(windows)]
    let quoted = format!("\"{}\"", raw.replace('"', "\\\""));
    #[cfg(not(windows))]
    let quoted = format!("'{}'", raw.replace('\'', "'\\''"));
    Ok(Some(format!(
        "ssh -i {quoted} -o IdentitiesOnly=yes -o BatchMode=yes"
    )))
}

const GIT_PROGRAM: &str = "git";
const PATHSPEC_SEPARATOR: &str = "--";
const NO_PAGER: &str = "--no-pager";

#[cfg(windows)]
const HOOKS_NULL_DEVICE: &str = "NUL";
#[cfg(not(windows))]
const HOOKS_NULL_DEVICE: &str = "/dev/null";

/// Hardened `-c` options prepended before every Git subcommand so a
/// pre-poisoned local `.git/config` cannot run hooks or a filesystem monitor.
const HARDENED_CONFIG_ARGS: [&str; 4] = [
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
];

/// Shortest SHA-1 abbreviation Git resolves unambiguously by default.
const MIN_COMMIT_SHA_LEN: usize = 7;

/// Longest SHA-1 object name (`git` also accepts full SHA-256 object names).
const MAX_COMMIT_SHA_LEN: usize = 40;

/// Machine-readable `git log` record: hash, author, ISO-8601 date, subject,
/// separated by the ASCII unit separator (`\x1f`).
const LOG_FORMAT: &str = "--format=%H%x1f%an%x1f%aI%x1f%s";

/// Failure while building or running a safe Git invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitError {
    NoPaths,
    EmptyPath,
    EmptyCommitMessage,
    InvalidArgument(String),
    InvalidRefName(String),
    InvalidCommitSha(String),
    RevertFailed {
        sha: String,
        stderr: String,
    },
    RepoPathMissing(PathBuf),
    Io(String),
    SpawnFailed(String),
    CommandFailed {
        args: Vec<String>,
        exit_code: Option<i32>,
        stderr: String,
    },
    ParseError(String),
}

impl std::fmt::Display for GitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoPaths => write!(formatter, "at least one path is required for `git add`"),
            Self::EmptyPath => write!(formatter, "path arguments must not be empty"),
            Self::EmptyCommitMessage => write!(formatter, "commit message must not be empty"),
            Self::InvalidArgument(message) => write!(formatter, "invalid argument: {message}"),
            Self::InvalidRefName(name) => write!(formatter, "invalid Git ref name: {name}"),
            Self::InvalidCommitSha(sha) => write!(formatter, "invalid commit SHA: {sha}"),
            Self::RevertFailed { sha, stderr } => {
                write!(
                    formatter,
                    "could not revert {sha}: {stderr} (the revert was aborted)"
                )
            }
            Self::RepoPathMissing(path) => {
                write!(
                    formatter,
                    "repository path does not exist: {}",
                    path.display()
                )
            }
            Self::Io(message) => write!(formatter, "filesystem error: {message}"),
            Self::SpawnFailed(message) => write!(formatter, "failed to spawn `git`: {message}"),
            Self::CommandFailed {
                args,
                exit_code,
                stderr,
            } => write!(
                formatter,
                "`git {}` failed with exit code {exit_code:?}: {stderr}",
                args.join(" ")
            ),
            Self::ParseError(message) => {
                write!(formatter, "could not parse `git` output: {message}")
            }
        }
    }
}

impl std::error::Error for GitError {}

/// A shell-free `git` command: program, argv array, and environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitInvocation {
    program: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
}

impl Default for GitInvocation {
    fn default() -> Self {
        Self::new()
    }
}

impl GitInvocation {
    /// Start a `git` invocation with the hardened default environment.
    #[must_use]
    pub fn new() -> Self {
        let mut env = BTreeMap::new();
        env.insert("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned());
        // Defense-in-depth: let `git` itself refuse dangerous transports
        // (e.g. `ext::`) even if a caller bypasses `validate_url`.
        env.insert(
            "GIT_ALLOW_PROTOCOL".to_owned(),
            "https:http:ssh:git:file".to_owned(),
        );
        Self {
            program: GIT_PROGRAM.to_owned(),
            args: vec![
                HARDENED_CONFIG_ARGS[0].to_owned(),
                HARDENED_CONFIG_ARGS[1].to_owned(),
                HARDENED_CONFIG_ARGS[2].to_owned(),
                format!("core.hooksPath={HOOKS_NULL_DEVICE}"),
            ],
            env,
        }
    }

    /// Binary to spawn (always `git`).
    #[must_use]
    pub fn program(&self) -> &str {
        &self.program
    }

    /// Complete argv array, including `--` separators.
    #[must_use]
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Hardened environment.
    #[must_use]
    pub fn env(&self) -> &BTreeMap<String, String> {
        &self.env
    }

    /// Look up one environment value.
    #[must_use]
    pub fn env_var(&self, key: &str) -> Option<&str> {
        self.env.get(key).map(String::as_str)
    }

    /// Pin `GIT_SSH_COMMAND` from `auth` (no-op when `None` or keyless).
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidArgument`] for an unsafe identity path
    /// (see [`GitSshAuth::git_ssh_command`]).
    pub fn with_ssh_auth(mut self, auth: Option<GitSshAuth>) -> Result<Self, GitError> {
        if let Some(auth) = auth
            && let Some(command) = auth.git_ssh_command()?
        {
            self.env.insert("GIT_SSH_COMMAND".to_owned(), command);
        }
        Ok(self)
    }

    /// `git status --porcelain=v1 -- .`
    #[must_use]
    pub fn status(&self) -> Self {
        self.clone()
            .with_args(["status", "--porcelain=v1", PATHSPEC_SEPARATOR, "."].map(str::to_owned))
    }

    /// `git add -- <paths>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::NoPaths`] for an empty list,
    /// [`GitError::EmptyPath`] for an empty path entry, and
    /// [`GitError::InvalidArgument`] for an option-shaped, control-bearing or
    /// `..`-traversing path.
    pub fn add_paths(&self, paths: &[String]) -> Result<Self, GitError> {
        if paths.is_empty() {
            return Err(GitError::NoPaths);
        }
        for path in paths {
            validate_path(path)?;
        }

        let mut args = vec!["add".to_owned(), PATHSPEC_SEPARATOR.to_owned()];
        args.extend(paths.iter().cloned());
        Ok(self.clone().with_args(args))
    }

    /// `git commit --message <message> --`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::EmptyCommitMessage`] when `message` is blank.
    pub fn commit(&self, message: &str) -> Result<Self, GitError> {
        if message.trim().is_empty() {
            return Err(GitError::EmptyCommitMessage);
        }

        Ok(self.clone().with_args([
            "commit".to_owned(),
            "--message".to_owned(),
            message.to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
        ]))
    }

    /// `git init [--initial-branch <branch>]`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] when `initial_branch` is not a
    /// safe ref name.
    pub fn init(&self, initial_branch: Option<&str>) -> Result<Self, GitError> {
        let mut args = vec!["init".to_owned()];
        if let Some(branch) = initial_branch {
            validate_ref_name(branch)?;
            args.push("--initial-branch".to_owned());
            args.push(branch.to_owned());
        }
        Ok(self.clone().with_args(args))
    }

    /// `git --no-pager diff [--cached] [-- <paths>]`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::EmptyPath`] for an empty path entry and
    /// [`GitError::InvalidArgument`] for an option-shaped, control-bearing or
    /// `..`-traversing path.
    pub fn diff(&self, cached: bool, paths: &[String]) -> Result<Self, GitError> {
        for path in paths {
            validate_path(path)?;
        }

        let mut args = vec![NO_PAGER.to_owned(), "diff".to_owned()];
        if cached {
            args.push("--cached".to_owned());
        }
        if !paths.is_empty() {
            args.push(PATHSPEC_SEPARATOR.to_owned());
            args.extend(paths.iter().cloned());
        }
        Ok(self.clone().with_args(args))
    }

    /// `git --no-pager log --max-count=<n> --format=<fields> --`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidArgument`] when `max_count` is zero.
    pub fn log(&self, max_count: usize) -> Result<Self, GitError> {
        if max_count == 0 {
            return Err(GitError::InvalidArgument(
                "max_count must be at least 1".to_owned(),
            ));
        }

        Ok(self.clone().with_args([
            NO_PAGER.to_owned(),
            "log".to_owned(),
            format!("--max-count={max_count}"),
            LOG_FORMAT.to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
        ]))
    }

    /// `git log -n <limit> --follow --format=<fields> -- <path>`
    ///
    /// Emits the same `%x1f`-delimited record as [`Self::log`] so one parser
    /// handles both histories. `--follow` keeps the history of a renamed file
    /// attached to it instead of stopping at the rename.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::EmptyPath`] for an empty path and
    /// [`GitError::InvalidArgument`] for a path that is option-shaped, carries
    /// control characters, or traverses out of the repository with `..`.
    pub fn log_for_path(&self, path: &str, limit: usize) -> Result<Self, GitError> {
        validate_path(path)?;
        Ok(self.clone().with_args([
            "log".to_owned(),
            "-n".to_owned(),
            limit.to_string(),
            "--follow".to_owned(),
            LOG_FORMAT.to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            path.to_owned(),
        ]))
    }

    /// `git show --stat --format= <sha> --`
    ///
    /// Emits only the per-file summary of `sha`, so a commit with an encrypted
    /// vault blob never streams the blob itself.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidCommitSha`] when `sha` is not 7–40 ASCII hex
    /// digits.
    pub fn show_commit_files(&self, sha: &str) -> Result<Self, GitError> {
        validate_commit_sha(sha)?;
        Ok(self.clone().with_args([
            "show".to_owned(),
            "--stat".to_owned(),
            "--format=".to_owned(),
            sha.to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
        ]))
    }

    /// `git show --no-color --stat -p --format= <sha> -- [<path>]`
    ///
    /// Emits the per-file summary plus a plain-text patch (no ANSI colour
    /// codes), optionally restricted to `path`.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidCommitSha`] when `sha` is not 7–40 ASCII hex
    /// digits, [`GitError::EmptyPath`] for an empty path and
    /// [`GitError::InvalidArgument`] for an unsafe path.
    pub fn show_commit_diff(&self, sha: &str, path: Option<&str>) -> Result<Self, GitError> {
        validate_commit_sha(sha)?;
        if let Some(path) = path {
            validate_path(path)?;
        }

        let mut args = [
            "show",
            "--no-color",
            "--stat",
            "-p",
            "--format=",
            sha,
            PATHSPEC_SEPARATOR,
        ]
        .map(str::to_owned)
        .to_vec();
        if let Some(path) = path {
            args.push(path.to_owned());
        }
        Ok(self.clone().with_args(args))
    }

    /// `git revert --no-edit <sha>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidCommitSha`] when `sha` is not 7–40 ASCII hex
    /// digits; a hex-only `sha` can never be re-read as an option.
    pub fn revert_commit(&self, sha: &str) -> Result<Self, GitError> {
        validate_commit_sha(sha)?;
        Ok(self
            .clone()
            .with_args(["revert".to_owned(), "--no-edit".to_owned(), sha.to_owned()]))
    }

    /// `git revert --abort`
    #[must_use]
    pub fn revert_abort(&self) -> Self {
        self.clone()
            .with_args(["revert".to_owned(), "--abort".to_owned()])
    }

    /// `git rev-parse --verify --end-of-options <sha>^{commit}`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidCommitSha`] when `sha` is not 7–40 ASCII hex
    /// digits.
    pub fn verify_commit(&self, sha: &str) -> Result<Self, GitError> {
        validate_commit_sha(sha)?;
        Ok(self.clone().with_args([
            "rev-parse".to_owned(),
            "--verify".to_owned(),
            "--end-of-options".to_owned(),
            format!("{sha}^{{commit}}"),
        ]))
    }

    /// `git read-tree --reset -u <sha>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidCommitSha`] when `sha` is not 7–40 ASCII hex
    /// digits.
    pub fn read_tree_reset(&self, sha: &str) -> Result<Self, GitError> {
        validate_commit_sha(sha)?;
        Ok(self
            .clone()
            .with_args(["read-tree", "--reset", "-u", sha].map(str::to_owned)))
    }

    /// `git read-tree --reset -u HEAD`
    #[must_use]
    pub fn read_tree_reset_head(&self) -> Self {
        self.clone()
            .with_args(["read-tree", "--reset", "-u", "HEAD"].map(str::to_owned))
    }

    /// `git diff --cached --quiet`
    #[must_use]
    pub fn diff_cached_quiet(&self) -> Self {
        self.clone()
            .with_args(["diff", "--cached", "--quiet"].map(str::to_owned))
    }

    /// `git cat-file -e <sha>:<path>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidCommitSha`] when `sha` is not 7–40 ASCII hex
    /// digits, [`GitError::EmptyPath`] for an empty path and
    /// [`GitError::InvalidArgument`] for an unsafe path.
    pub fn cat_file_exists(&self, sha: &str, path: &str) -> Result<Self, GitError> {
        validate_commit_sha(sha)?;
        validate_path(path)?;
        Ok(self.clone().with_args([
            "cat-file".to_owned(),
            "-e".to_owned(),
            format!("{sha}:{path}"),
        ]))
    }

    /// `git checkout <sha> -- <path>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidCommitSha`] when `sha` is not 7–40 ASCII hex
    /// digits, [`GitError::EmptyPath`] for an empty path and
    /// [`GitError::InvalidArgument`] for an unsafe path.
    pub fn checkout_commit_path(&self, sha: &str, path: &str) -> Result<Self, GitError> {
        validate_commit_sha(sha)?;
        validate_path(path)?;
        Ok(self.clone().with_args([
            "checkout".to_owned(),
            sha.to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            path.to_owned(),
        ]))
    }

    /// `git rm -f --ignore-unmatch -- <path>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::EmptyPath`] for an empty path and
    /// [`GitError::InvalidArgument`] for an unsafe path.
    pub fn remove_path(&self, path: &str) -> Result<Self, GitError> {
        validate_path(path)?;
        Ok(self.clone().with_args([
            "rm".to_owned(),
            "-f".to_owned(),
            "--ignore-unmatch".to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            path.to_owned(),
        ]))
    }

    /// `git fetch -- <remote>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] when `remote` is unsafe.
    pub fn fetch(&self, remote: &str) -> Result<Self, GitError> {
        validate_ref_name(remote)?;
        Ok(self.clone().with_args([
            "fetch".to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            remote.to_owned(),
        ]))
    }

    /// `git pull --ff-only -- <remote> <branch>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] when `remote` or `branch` is unsafe.
    pub fn pull_ff_only(&self, remote: &str, branch: &str) -> Result<Self, GitError> {
        validate_ref_name(remote)?;
        validate_ref_name(branch)?;
        Ok(self.clone().with_args([
            "pull".to_owned(),
            "--ff-only".to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            remote.to_owned(),
            branch.to_owned(),
        ]))
    }

    /// `git push -- <remote> <branch>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] when `remote` or `branch` is unsafe.
    pub fn push(&self, remote: &str, branch: &str) -> Result<Self, GitError> {
        validate_ref_name(remote)?;
        validate_ref_name(branch)?;
        Ok(self.clone().with_args([
            "push".to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            remote.to_owned(),
            branch.to_owned(),
        ]))
    }

    /// `git push -u -- <remote> <branch>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] when `remote` or `branch` is unsafe.
    pub fn push_set_upstream(&self, remote: &str, branch: &str) -> Result<Self, GitError> {
        validate_ref_name(remote)?;
        validate_ref_name(branch)?;
        Ok(self.clone().with_args([
            "push".to_owned(),
            "-u".to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            remote.to_owned(),
            branch.to_owned(),
        ]))
    }

    /// `git ls-remote -- <url>`
    ///
    /// `--exit-code` is deliberately omitted: an empty, brand-new
    /// repository exits 0 with empty output, which is a valid result.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidArgument`] for an unsafe `url`.
    pub fn ls_remote(&self, url: &str) -> Result<Self, GitError> {
        validate_url(url)?;
        Ok(self.clone().with_args([
            "ls-remote".to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            url.to_owned(),
        ]))
    }

    /// `git remote remove -- <remote>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] when `remote` is unsafe.
    pub fn remote_remove(&self, remote: &str) -> Result<Self, GitError> {
        validate_ref_name(remote)?;
        Ok(self.clone().with_args([
            "remote".to_owned(),
            "remove".to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            remote.to_owned(),
        ]))
    }

    /// `git rev-parse --abbrev-ref HEAD`
    #[must_use]
    pub fn abbrev_ref_head(&self) -> Self {
        self.clone()
            .with_args(["rev-parse", "--abbrev-ref", "HEAD"].map(str::to_owned))
    }

    /// `git config --local -- <key> <value>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidArgument`] when `key` is blank, option-shaped,
    /// or contains whitespace or control characters.
    pub fn config_local(&self, key: &str, value: &str) -> Result<Self, GitError> {
        validate_config_key(key)?;
        Ok(self.clone().with_args([
            "config".to_owned(),
            "--local".to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            key.to_owned(),
            value.to_owned(),
        ]))
    }

    /// `git -c core.autocrlf=false clone --config core.autocrlf=false -- <url> <destination>`
    ///
    /// `core.autocrlf=false` is pinned both for the invocation itself (so the
    /// initial checkout on Windows stays LF) and via `clone --config` (so it
    /// is persisted in the new repo's `.git/config`); pinning only after the
    /// clone would be too late for that first checkout.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidArgument`] when `url` is empty, option-shaped,
    /// or contains whitespace or control characters, and when `destination` is
    /// empty or not valid UTF-8.
    pub fn clone_repo(&self, url: &str, destination: &Path) -> Result<Self, GitError> {
        validate_url(url)?;
        let destination = destination
            .to_str()
            .filter(|path| !path.is_empty())
            .ok_or_else(|| GitError::InvalidArgument(destination.to_string_lossy().into_owned()))?;
        Ok(self.clone().with_args([
            "-c".to_owned(),
            "core.autocrlf=false".to_owned(),
            "clone".to_owned(),
            "--config".to_owned(),
            "core.autocrlf=false".to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            url.to_owned(),
            destination.to_owned(),
        ]))
    }

    /// `git remote`
    #[must_use]
    pub fn list_remotes(&self) -> Self {
        self.clone().with_args(["remote".to_owned()])
    }

    /// `git remote get-url -- <remote>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] when `remote` is unsafe.
    pub fn remote_get_url(&self, remote: &str) -> Result<Self, GitError> {
        validate_ref_name(remote)?;
        Ok(self.clone().with_args([
            "remote".to_owned(),
            "get-url".to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            remote.to_owned(),
        ]))
    }

    /// `git remote add -- <remote> <url>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] for an unsafe `remote` and
    /// [`GitError::InvalidArgument`] for an unsafe `url`.
    pub fn remote_add(&self, remote: &str, url: &str) -> Result<Self, GitError> {
        validate_ref_name(remote)?;
        validate_url(url)?;
        Ok(self.clone().with_args([
            "remote".to_owned(),
            "add".to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            remote.to_owned(),
            url.to_owned(),
        ]))
    }

    /// `git remote set-url -- <remote> <url>`
    ///
    /// # Errors
    ///
    /// Returns [`GitError::InvalidRefName`] for an unsafe `remote` and
    /// [`GitError::InvalidArgument`] for an unsafe `url`.
    pub fn remote_set_url(&self, remote: &str, url: &str) -> Result<Self, GitError> {
        validate_ref_name(remote)?;
        validate_url(url)?;
        Ok(self.clone().with_args([
            "remote".to_owned(),
            "set-url".to_owned(),
            PATHSPEC_SEPARATOR.to_owned(),
            remote.to_owned(),
            url.to_owned(),
        ]))
    }

    fn with_args(mut self, args: impl IntoIterator<Item = String>) -> Self {
        self.args.extend(args);
        self
    }
}

/// Reject a remote URL that could be re-read as an option or that smuggles
/// whitespace/control characters into the transport handoff.
///
/// A URL is passed to `git` as one argv element after `--`, but rejecting
/// option-shaped values (`--upload-pack=...`) keeps a hostile value from ever
/// being re-read as a flag by a future call site that forgets the separator.
fn validate_url(url: &str) -> Result<(), GitError> {
    let unsafe_url = url.is_empty()
        || url.starts_with('-')
        || url
            .chars()
            .any(|character| character.is_control() || character.is_whitespace());
    if unsafe_url {
        return Err(GitError::InvalidArgument(redact_credentials(url)));
    }

    // Credentials smuggled in a query string travel as plaintext argv just
    // like userinfo credentials do.
    if has_sensitive_query_param(url) {
        return Err(GitError::InvalidArgument(
            "Git URLs must not contain credentials in the query string".to_owned(),
        ));
    }

    // Explicit `<scheme>://` URLs: only allow-listed transports pass. This
    // rejects `ext::`-style helpers reached via a scheme and any unknown
    // `<scheme>://` transport.
    if let Some(scheme_end) = url.find("://") {
        let scheme = &url[..scheme_end];
        let scheme_lowercase = scheme.to_ascii_lowercase();
        if !matches!(
            scheme_lowercase.as_str(),
            "https" | "http" | "ssh" | "git" | "file"
        ) {
            return Err(GitError::InvalidArgument(redact_credentials(url)));
        }
        let after_scheme = &url[scheme_end + 3..];
        let authority_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        match scheme_lowercase.as_str() {
            "http" | "https" => {
                // HTTP(S) credentials in the authority travel as plaintext
                // argv and end up in scrollback, history and process lists.
                if authority.contains('@') {
                    return Err(GitError::InvalidArgument(
                        "Git HTTP(S) URLs must not contain embedded credentials — use SSH or a Git credential helper instead"
                            .to_owned(),
                    ));
                }
            }
            "ssh" => {
                let (userinfo, host_port) = match authority.rsplit_once('@') {
                    Some((userinfo, host_port)) => (Some(userinfo), host_port),
                    None => (None, authority),
                };
                let hostname = url_hostname(host_port);
                let unsafe_userinfo = userinfo
                    .is_some_and(|userinfo| userinfo.starts_with('-') || userinfo.contains(':'));
                if unsafe_userinfo || hostname.starts_with('-') {
                    return Err(GitError::InvalidArgument(
                        "Git SSH URLs must not contain a password or an option-shaped user or host"
                            .to_owned(),
                    ));
                }
            }
            "git" | "file" => {
                // Reject embedded credentials (plaintext argv leakage) and
                // option-shaped authorities across git:// and file:// URLs.
                if authority.contains('@') {
                    return Err(GitError::InvalidArgument(
                        "Git URLs must not contain embedded credentials — use SSH or a Git credential helper instead"
                            .to_owned(),
                    ));
                }
                if url_hostname(authority).starts_with('-') {
                    return Err(GitError::InvalidArgument(
                        "Git URLs must not contain an option-shaped host".to_owned(),
                    ));
                }
            }
            _ => {}
        }
        return Ok(());
    }

    // Any remaining `<helper>::` form (`ext::`, `fd::`, …) names a Git
    // transport helper that runs an arbitrary command; reject them all.
    if url.contains("::") {
        return Err(GitError::InvalidArgument(redact_credentials(url)));
    }

    // SCP-style `[user@]host:path`: the part before `:` contains no `/`
    // (otherwise it is a plain local path) and must not be option-shaped.
    if let Some((before_colon, _)) = url.split_once(':')
        && !before_colon.contains('/')
    {
        let (userinfo, host) = match before_colon.rsplit_once('@') {
            Some((userinfo, host)) => (Some(userinfo), host),
            None => (None, before_colon),
        };
        let unsafe_userinfo = userinfo.is_some_and(|userinfo| userinfo.starts_with('-'));
        if before_colon.starts_with('-') || unsafe_userinfo || url_hostname(host).starts_with('-') {
            return Err(GitError::InvalidArgument(redact_credentials(url)));
        }
    }
    Ok(())
}

/// Query-string keys that carry credentials and must never appear in a URL.
const SENSITIVE_QUERY_KEYS: [&str; 8] = [
    "token",
    "private_token",
    "access_token",
    "password",
    "passwd",
    "secret",
    "auth",
    "api_key",
];

/// Whether `url` carries a credential as a `?key=` / `&key=` query value.
fn has_sensitive_query_param(url: &str) -> bool {
    let lowercase = url.to_ascii_lowercase();
    let bytes = lowercase.as_bytes();
    bytes.iter().enumerate().any(|(index, byte)| {
        (*byte == b'?' || *byte == b'&') && {
            let rest = &lowercase[index + 1..];
            SENSITIVE_QUERY_KEYS
                .iter()
                .any(|key| rest.starts_with(key) && rest[key.len()..].starts_with('='))
        }
    })
}

/// Hostname portion of a URL authority, without userinfo, port or brackets.
fn url_hostname(host_port: &str) -> &str {
    if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    }
}

/// Redact URL credentials (`scheme://user:pass@…` passwords and sensitive
/// query values) from one argv element so a stored
/// [`GitError::CommandFailed`] can never leak them into messages or logs.
pub(crate) fn redact_credentials(input: &str) -> String {
    redact_query_credentials(&redact_url_userinfo(input))
}

/// Redact every argv element in `args` (see [`redact_credentials`]).
pub(crate) fn redact_arg_credentials(args: &[String]) -> Vec<String> {
    args.iter().map(|arg| redact_credentials(arg)).collect()
}

fn redact_url_userinfo(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        let Some(scheme_end) = rest.find("://") else {
            output.push_str(rest);
            break;
        };
        output.push_str(&rest[..=scheme_end + 2]);
        // Scheme token immediately before `://` (backing up to a delimiter).
        let before_scheme = &rest[..scheme_end];
        let scheme_start = before_scheme
            .rfind(['/', '?', '#', ' ', '\t', '"', '\'', '='])
            .map_or(0, |index| index + 1);
        let scheme = before_scheme[scheme_start..].to_ascii_lowercase();

        let after_scheme = &rest[scheme_end + 3..];
        let authority_end = after_scheme
            .find(['/', '?', '#', ' ', '\t', '\r', '\n', '\'', '"', '>', ')'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        match authority.rsplit_once('@') {
            Some((userinfo, host)) => {
                if let Some(password_at) = userinfo.find(':') {
                    output.push_str(&userinfo[..password_at]);
                    output.push_str(":***");
                } else if (scheme == "http" || scheme == "https") && !userinfo.is_empty() {
                    output.push_str("***");
                } else {
                    output.push_str(userinfo);
                }
                output.push('@');
                output.push_str(host);
            }
            None => output.push_str(authority),
        }
        rest = &after_scheme[authority_end..];
    }
    output
}

fn redact_query_credentials(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        let Some(delimiter) = rest.find(['?', '&']) else {
            output.push_str(rest);
            break;
        };
        output.push_str(&rest[..=delimiter]);
        let after = &rest[delimiter + 1..];
        let key_len = after
            .find(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
            .unwrap_or(after.len());
        let key = &after[..key_len];
        let sensitive = SENSITIVE_QUERY_KEYS
            .iter()
            .any(|candidate| key.eq_ignore_ascii_case(candidate));
        if sensitive && after[key_len..].starts_with('=') {
            output.push_str(key);
            output.push_str("=***");
            let value_start = key_len + 1;
            let value_end = after[value_start..]
                .find(|character: char| {
                    character == '&' || character == '#' || character.is_whitespace()
                })
                .map_or(after.len(), |index| index + value_start);
            rest = &after[value_end..];
        } else {
            rest = after;
        }
    }
    output
}

/// Reject a remote or branch name that could be re-read as an option or that
/// traverses out of the repository.
fn validate_ref_name(name: &str) -> Result<(), GitError> {
    let unsafe_name = name.is_empty()
        || name.starts_with(['-', '+'])
        || name
            .chars()
            .any(|character| matches!(character, ':' | '^' | '~' | '?' | '*' | '[' | '\\'))
        || name.contains("..")
        || name.contains("@{")
        || name.ends_with('.')
        || name.ends_with(".lock")
        || name.contains('\0')
        || name
            .chars()
            .any(|character| character.is_control() || character.is_whitespace());
    if unsafe_name {
        return Err(GitError::InvalidRefName(name.to_owned()));
    }
    Ok(())
}

/// Reject a commit SHA that `git` could read as an option or a rev expression.
///
/// Only 7–40 ASCII hex digits are accepted: no leading `-`, no whitespace, no
/// control characters, no NUL bytes, no `..` and no rev syntax (`HEAD~1`).
fn validate_commit_sha(sha: &str) -> Result<(), GitError> {
    let valid = (MIN_COMMIT_SHA_LEN..=MAX_COMMIT_SHA_LEN).contains(&sha.len())
        && sha.chars().all(|character| character.is_ascii_hexdigit());
    if !valid {
        return Err(GitError::InvalidCommitSha(sha.to_owned()));
    }
    Ok(())
}

/// Reject an unusable pathspec entry: blank, option-shaped, pathspec magic or
/// glob-bearing, control-bearing, or traversing out of the repository.
fn validate_path(path: &str) -> Result<(), GitError> {
    if path.is_empty() {
        return Err(GitError::EmptyPath);
    }
    let unsafe_path = path.starts_with('-')
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.starts_with(':')
        || path.contains(['*', '?', '['])
        || path.contains("..")
        || path.chars().any(char::is_control);
    if unsafe_path {
        return Err(GitError::InvalidArgument(path.to_owned()));
    }
    // Hard staging deny-list: local-only artifacts must never be staged,
    // regardless of `.gitignore` contents (which a hostile vault could
    // negate). Matching is case-insensitive on filename and segments.
    if is_local_only_path(path) {
        return Err(GitError::InvalidArgument(path.to_owned()));
    }
    Ok(())
}

/// Whether `path` names a local-only artifact: `*.local.json`, anything
/// under an `overlays/` or `logs/` segment, or a `*.raw` / `*.cast` /
/// `*.log` file (case-insensitive on filename and segments).
fn is_local_only_path(path: &str) -> bool {
    let lowercased = path.to_lowercase();
    let segments: Vec<&str> = lowercased.split(['/', '\\']).collect();
    if segments
        .iter()
        .any(|segment| matches!(*segment, "overlays" | "logs"))
    {
        return true;
    }
    let Some(filename) = segments.last() else {
        return false;
    };
    filename.ends_with(".local.json")
        || filename.ends_with(".raw")
        || filename.ends_with(".cast")
        || filename.ends_with(".log")
}

/// Reject a config key that could be re-read as an option.
fn validate_config_key(key: &str) -> Result<(), GitError> {
    let unsafe_key = key.is_empty()
        || key.starts_with('-')
        || key
            .chars()
            .any(|character| character.is_control() || character.is_whitespace());
    if unsafe_key {
        return Err(GitError::InvalidArgument(key.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(invocation: &GitInvocation) -> Vec<&str> {
        invocation
            .args()
            .iter()
            .map(String::as_str)
            .skip(HARDENED_CONFIG_ARGS.len())
            .collect()
    }

    #[test]
    fn hardens_every_invocation_against_hooks_and_fsmonitor() {
        let invocation = GitInvocation::new();
        assert_eq!(
            invocation.args(),
            [
                "-c",
                "core.fsmonitor=false",
                "-c",
                if cfg!(windows) {
                    "core.hooksPath=NUL"
                } else {
                    "core.hooksPath=/dev/null"
                },
            ]
            .map(str::to_owned)
            .as_slice()
        );
        assert_eq!(
            invocation.status().args()[..HARDENED_CONFIG_ARGS.len()],
            invocation.args()[..HARDENED_CONFIG_ARGS.len()]
        );
    }

    #[test]
    fn always_disables_terminal_prompts() {
        let invocation = GitInvocation::new();
        assert_eq!(invocation.program(), "git");
        assert_eq!(invocation.env_var("GIT_TERMINAL_PROMPT"), Some("0"));
        assert_eq!(
            GitInvocation::default().env_var("GIT_TERMINAL_PROMPT"),
            Some("0")
        );
    }

    #[test]
    fn allow_protocol_env_blocks_dangerous_transports() {
        let invocation = GitInvocation::new();
        assert_eq!(
            invocation.env_var("GIT_ALLOW_PROTOCOL"),
            Some("https:http:ssh:git:file")
        );
        assert_eq!(
            GitInvocation::default().env_var("GIT_ALLOW_PROTOCOL"),
            Some("https:http:ssh:git:file")
        );
        // Arguments built from the hardened base keep the restriction.
        assert_eq!(
            invocation.status().env_var("GIT_ALLOW_PROTOCOL"),
            Some("https:http:ssh:git:file")
        );
    }

    #[test]
    fn rejects_dangerous_and_unknown_transports_in_urls() {
        for url in [
            "ext::sh",
            "ext::sh -c id",
            "fd::17",
            "fd::0",
            "foo::bar",
            "ftp://example.com/repo.git",
            "gopher://example.com/repo.git",
            "://example.com/repo.git",
        ] {
            assert!(
                matches!(
                    GitInvocation::new().clone_repo(url, Path::new("/tmp/vault")),
                    Err(GitError::InvalidArgument(_))
                ),
                "url {url:?}"
            );
            assert!(
                GitInvocation::new().remote_add("origin", url).is_err(),
                "url {url:?}"
            );
        }
    }

    #[test]
    fn rejects_passwords_and_option_shaped_ssh_urls() {
        for url in [
            "ssh://user:pass@host/repo",
            "ssh://user:pass@github.com/org/repo.git",
            "ssh://-oProxyCommand=x@host/repo",
            "ssh://user@-oProxyCommand=x/repo",
            "ssh://-oProxyCommand=x/repo",
            "-oProxyCommand=x@host:repo",
        ] {
            assert!(
                matches!(
                    GitInvocation::new().clone_repo(url, Path::new("/tmp/vault")),
                    Err(GitError::InvalidArgument(_))
                ),
                "url {url:?}"
            );
        }
    }

    #[test]
    fn rejects_query_string_credentials_in_all_urls() {
        for url in [
            "https://host/repo?private_token=abc",
            "https://github.com/org/repo.git?token=abc",
            "https://github.com/org/repo.git?x=1&access_token=abc",
            "http://github.com/org/repo.git?PASSWORD=abc",
            "ssh://git@github.com/org/repo.git?passwd=abc",
            "git@github.com:org/repo.git?secret=abc",
            "/tmp/vault.git?api_key=abc",
            "https://github.com/org/repo.git?auth=abc",
            "https://github.com/org/repo.git?x=1&Token=abc",
        ] {
            assert!(
                matches!(
                    GitInvocation::new().clone_repo(url, Path::new("/tmp/vault")),
                    Err(GitError::InvalidArgument(_))
                ),
                "url {url:?}"
            );
        }
    }

    #[test]
    fn accepts_allow_listed_urls() {
        for url in [
            "ssh://git@github.com/org/repo.git",
            "ssh://github.com/org/repo.git",
            "https://github.com/org/repo.git",
            "http://github.com/org/repo.git",
            "git://github.com/org/repo.git",
            "file:///tmp/vault.git",
            "git@github.com:org/repo.git",
            "github.com:org/repo.git",
            "ssh://git@[::1]/repo.git",
            "https://github.com/org/repo.git?x=1&other=2",
            "/tmp/vault.git",
        ] {
            assert!(
                GitInvocation::new()
                    .clone_repo(url, Path::new("/tmp/vault"))
                    .is_ok(),
                "url {url:?}"
            );
        }
    }

    #[test]
    fn redacts_credentials_from_argv_for_errors() {
        assert_eq!(
            redact_credentials("https://user:hunter2@example.com/repo.git?token=abc&x=1"),
            "https://user:***@example.com/repo.git?token=***&x=1"
        );
        assert_eq!(
            redact_credentials("https://ghp_secret@example.com/repo.git"),
            "https://***@example.com/repo.git"
        );
        assert_eq!(
            redact_credentials("ssh://git@github.com/org/repo.git?Private_Token=abc#frag"),
            "ssh://git@github.com/org/repo.git?Private_Token=***#frag"
        );
        assert_eq!(
            redact_credentials("https://github.com/org/repo.git"),
            "https://github.com/org/repo.git"
        );
        let redacted = redact_arg_credentials(&[
            "clone".to_owned(),
            "https://user:hunter2@example.com/repo.git".to_owned(),
        ]);
        assert_eq!(
            redacted,
            [
                "clone".to_owned(),
                "https://user:***@example.com/repo.git".to_owned()
            ]
        );
    }

    #[test]
    fn status_uses_pathspec_separator() {
        let invocation = GitInvocation::new().status();
        assert_eq!(args(&invocation), ["status", "--porcelain=v1", "--", "."]);
        assert_eq!(invocation.env_var("GIT_TERMINAL_PROMPT"), Some("0"));
    }

    #[test]
    fn add_paths_uses_pathspec_separator() {
        let paths = vec!["vault/connections/a.json".to_owned()];
        let invocation = GitInvocation::new().add_paths(&paths).expect("add");
        assert_eq!(args(&invocation), ["add", "--", "vault/connections/a.json"]);
    }

    #[test]
    fn add_paths_rejects_empty_input() {
        assert_eq!(GitInvocation::new().add_paths(&[]), Err(GitError::NoPaths));
        assert_eq!(
            GitInvocation::new().add_paths(&[String::new()]),
            Err(GitError::EmptyPath)
        );
        assert_eq!(
            GitInvocation::new().add_paths(&["a\0b".to_owned()]),
            Err(GitError::InvalidArgument("a\0b".to_owned()))
        );
    }

    #[test]
    fn commit_uses_pathspec_separator_and_rejects_blank_message() {
        let invocation = GitInvocation::new()
            .commit("vault: add prod ssh")
            .expect("commit");
        assert_eq!(
            args(&invocation),
            ["commit", "--message", "vault: add prod ssh", "--"]
        );
        assert_eq!(
            GitInvocation::new().commit("  "),
            Err(GitError::EmptyCommitMessage)
        );
    }

    #[test]
    fn init_supports_explicit_or_default_branch() {
        assert_eq!(
            args(&GitInvocation::new().init(Some("main")).expect("init")),
            ["init", "--initial-branch", "main"]
        );
        assert_eq!(
            args(&GitInvocation::new().init(None).expect("init")),
            ["init"]
        );
    }

    #[test]
    fn init_rejects_unsafe_branch_names() {
        for branch in [
            "",
            "-b",
            "--bare",
            "+main",
            "main:other",
            "main^2",
            "main~1",
            "main?",
            "main*",
            "main[0]",
            "main@{1}",
            "main\\evil",
            "main.",
            "main.lock",
            "main..evil",
            "ma in",
            "main\tevil",
            "main\nevil",
            "main\0evil",
        ] {
            assert_eq!(
                GitInvocation::new().init(Some(branch)),
                Err(GitError::InvalidRefName(branch.to_owned())),
                "branch {branch:?}"
            );
        }
    }

    #[test]
    fn diff_separates_paths_and_optionally_uses_index() {
        assert_eq!(
            args(&GitInvocation::new().diff(false, &[]).expect("diff")),
            ["--no-pager", "diff"]
        );
        assert_eq!(
            args(&GitInvocation::new().diff(true, &[]).expect("diff")),
            ["--no-pager", "diff", "--cached"]
        );
        let paths = vec!["vault/a.json".to_owned()];
        assert_eq!(
            args(&GitInvocation::new().diff(true, &paths).expect("diff")),
            ["--no-pager", "diff", "--cached", "--", "vault/a.json"]
        );
    }

    #[test]
    fn diff_rejects_empty_and_nul_paths() {
        assert_eq!(
            GitInvocation::new().diff(false, &[String::new()]),
            Err(GitError::EmptyPath)
        );
        assert_eq!(
            GitInvocation::new().diff(false, &["a\0b".to_owned()]),
            Err(GitError::InvalidArgument("a\0b".to_owned()))
        );
    }

    #[test]
    fn log_is_machine_readable_and_requires_a_limit() {
        assert_eq!(
            args(&GitInvocation::new().log(25).expect("log")),
            [
                "--no-pager",
                "log",
                "--max-count=25",
                "--format=%H%x1f%an%x1f%aI%x1f%s",
                "--",
            ]
        );
        assert_eq!(
            GitInvocation::new().log(0),
            Err(GitError::InvalidArgument(
                "max_count must be at least 1".to_owned()
            ))
        );
    }

    #[test]
    fn show_commit_files_emits_only_a_quiet_stat_summary() {
        let invocation = GitInvocation::new()
            .show_commit_files("deadbeef")
            .expect("show");
        assert_eq!(
            args(&invocation),
            ["show", "--stat", "--format=", "deadbeef", "--"]
        );
        assert_eq!(invocation.env_var("GIT_TERMINAL_PROMPT"), Some("0"));
    }

    #[test]
    fn log_for_path_reuses_the_log_format_and_follows_one_path() {
        let invocation = GitInvocation::new()
            .log_for_path("connections/a.json", 5)
            .expect("log_for_path");
        assert_eq!(
            args(&invocation),
            [
                "log",
                "-n",
                "5",
                "--follow",
                "--format=%H%x1f%an%x1f%aI%x1f%s",
                "--",
                "connections/a.json",
            ]
        );
        assert_eq!(invocation.env_var("GIT_TERMINAL_PROMPT"), Some("0"));
    }

    #[test]
    fn log_for_path_rejects_unsafe_pathspecs() {
        assert_eq!(
            GitInvocation::new().log_for_path("", 5),
            Err(GitError::EmptyPath)
        );
        for path in [
            "-n",
            "--follow",
            "../secret",
            "connections/../../secret",
            "connections/a\nb.json",
            "connections/a\tb.json",
            "connections/a\0b.json",
        ] {
            assert_eq!(
                GitInvocation::new().log_for_path(path, 5),
                Err(GitError::InvalidArgument(path.to_owned())),
                "path {path:?}"
            );
        }
    }

    #[test]
    fn show_commit_diff_is_plain_and_optionally_restricted_to_a_path() {
        let invocation = GitInvocation::new()
            .show_commit_diff("deadbeef", None)
            .expect("show diff");
        assert_eq!(
            args(&invocation),
            [
                "show",
                "--no-color",
                "--stat",
                "-p",
                "--format=",
                "deadbeef",
                "--"
            ]
        );
        assert_eq!(invocation.env_var("GIT_TERMINAL_PROMPT"), Some("0"));

        assert_eq!(
            args(
                &GitInvocation::new()
                    .show_commit_diff("deadbeef", Some("connections/a.json"))
                    .expect("show diff for path")
            ),
            [
                "show",
                "--no-color",
                "--stat",
                "-p",
                "--format=",
                "deadbeef",
                "--",
                "connections/a.json",
            ]
        );
    }

    #[test]
    fn show_commit_diff_rejects_unsafe_shas_and_pathspecs() {
        for sha in ["-n", "HEAD~1", "abc", "deadbeef;id", "dead..beef"] {
            assert_eq!(
                GitInvocation::new().show_commit_diff(sha, None),
                Err(GitError::InvalidCommitSha(sha.to_owned())),
                "sha {sha:?}"
            );
        }
        assert_eq!(
            GitInvocation::new().show_commit_diff("deadbeef", Some("")),
            Err(GitError::EmptyPath)
        );
        for path in ["-n", "../secret"] {
            assert_eq!(
                GitInvocation::new().show_commit_diff("deadbeef", Some(path)),
                Err(GitError::InvalidArgument(path.to_owned())),
                "path {path:?}"
            );
        }
    }

    #[test]
    fn diff_and_add_paths_reject_traversing_and_option_shaped_paths() {
        for path in ["-n", "../secret", "a/../../b", "a\nb"] {
            assert_eq!(
                GitInvocation::new().diff(false, &[path.to_owned()]),
                Err(GitError::InvalidArgument(path.to_owned())),
                "path {path:?}"
            );
            assert_eq!(
                GitInvocation::new().add_paths(&[path.to_owned()]),
                Err(GitError::InvalidArgument(path.to_owned())),
                "path {path:?}"
            );
        }
    }

    #[test]
    fn revert_invocations_never_prompt_for_an_editor() {
        let revert = GitInvocation::new()
            .revert_commit("deadbeef")
            .expect("revert");
        assert_eq!(args(&revert), ["revert", "--no-edit", "deadbeef"]);
        assert_eq!(revert.env_var("GIT_TERMINAL_PROMPT"), Some("0"));
        assert_eq!(
            args(&GitInvocation::new().revert_abort()),
            ["revert", "--abort"]
        );
    }

    #[test]
    fn rejects_commit_shas_that_are_not_plain_hex() {
        for sha in [
            "",
            "abc",
            "-n",
            "--no-edit",
            "HEAD~1",
            "deadbeef;id",
            "zzzzzzz",
            "dead beef",
            "deadbeef\n",
            "deadbeef\0",
            "dead..beef",
            "../../etc",
            "sha256:deadbeef",
        ] {
            assert_eq!(
                GitInvocation::new().show_commit_files(sha),
                Err(GitError::InvalidCommitSha(sha.to_owned())),
                "sha {sha:?}"
            );
            assert_eq!(
                GitInvocation::new().revert_commit(sha),
                Err(GitError::InvalidCommitSha(sha.to_owned())),
                "sha {sha:?}"
            );
        }
    }

    #[test]
    fn accepts_short_abbreviated_and_full_commit_shas() {
        assert_eq!(
            args(
                &GitInvocation::new()
                    .show_commit_files("deadbee")
                    .expect("short")
            ),
            ["show", "--stat", "--format=", "deadbee", "--"]
        );
        assert_eq!(
            args(
                &GitInvocation::new()
                    .revert_commit("DEADBEEF0123456789ABCDEF0123456789ABCDEF")
                    .expect("full uppercase")
            ),
            [
                "revert",
                "--no-edit",
                "DEADBEEF0123456789ABCDEF0123456789ABCDEF"
            ]
        );
        assert_eq!(
            GitInvocation::new().show_commit_files("DEADBEEF0123456789ABCDEF0123456789ABCDEF0"),
            Err(GitError::InvalidCommitSha(
                "DEADBEEF0123456789ABCDEF0123456789ABCDEF0".to_owned()
            ))
        );
    }

    #[test]
    fn verify_commit_uses_end_of_options_and_rejects_unsafe_shas() {
        let invocation = GitInvocation::new()
            .verify_commit("deadbeef")
            .expect("verify commit");
        assert_eq!(
            args(&invocation),
            [
                "rev-parse",
                "--verify",
                "--end-of-options",
                "deadbeef^{commit}",
            ]
        );
        assert_eq!(
            GitInvocation::new().verify_commit("HEAD~1"),
            Err(GitError::InvalidCommitSha("HEAD~1".to_owned()))
        );
    }

    #[test]
    fn pathspec_magic_and_globs_are_rejected() {
        for path in [
            "connections/*",
            "connections/a?.json",
            "connections/[ab].json",
            ":(glob)**",
        ] {
            assert_eq!(
                GitInvocation::new().cat_file_exists("deadbeef", path),
                Err(GitError::InvalidArgument(path.to_owned())),
                "path {path:?}"
            );
            assert_eq!(
                GitInvocation::new().checkout_commit_path("deadbeef", path),
                Err(GitError::InvalidArgument(path.to_owned())),
                "path {path:?}"
            );
            assert_eq!(
                GitInvocation::new().remove_path(path),
                Err(GitError::InvalidArgument(path.to_owned())),
                "path {path:?}"
            );
        }
    }

    #[test]
    fn read_tree_reset_head_restores_the_index_and_worktree() {
        assert_eq!(
            args(&GitInvocation::new().read_tree_reset_head()),
            ["read-tree", "--reset", "-u", "HEAD"]
        );
    }

    #[test]
    fn fetch_separates_the_remote() {
        assert_eq!(
            args(&GitInvocation::new().fetch("origin").expect("fetch")),
            ["fetch", "--", "origin"]
        );
    }

    #[test]
    fn pull_is_ff_only_and_separates_arguments() {
        assert_eq!(
            args(
                &GitInvocation::new()
                    .pull_ff_only("origin", "main")
                    .expect("pull")
            ),
            ["pull", "--ff-only", "--", "origin", "main"]
        );
    }

    #[test]
    fn ssh_auth_quoting_and_injection_rejection() {
        // Plain path, and a path needing Unix single-quote escaping.
        #[cfg(not(windows))]
        let plain = GitSshAuth::new(Some(PathBuf::from("/home/u/.ssh/id_ed25519")))
            .git_ssh_command()
            .expect("plain")
            .expect("cmd");
        #[cfg(not(windows))]
        assert_eq!(
            plain,
            "ssh -i '/home/u/.ssh/id_ed25519' -o IdentitiesOnly=yes -o BatchMode=yes"
        );
        let tricky = GitSshAuth::new(Some(PathBuf::from("/tmp/a'b; rm -rf ~")))
            .git_ssh_command()
            .expect("tricky")
            .expect("cmd");
        #[cfg(not(windows))]
        assert_eq!(
            tricky,
            "ssh -i '/tmp/a'\\''b; rm -rf ~' -o IdentitiesOnly=yes -o BatchMode=yes"
        );
        #[cfg(windows)]
        assert!(tricky.contains("\""));

        for bad in ["", "-oProxyCommand=evil", "-i", "a\0b", "a\rb", "a\nb"] {
            assert!(
                matches!(
                    GitSshAuth::new(Some(PathBuf::from(bad))).git_ssh_command(),
                    Err(GitError::InvalidArgument(_))
                ),
                "path {bad:?}"
            );
            assert!(matches!(
                GitInvocation::new().with_ssh_auth(Some(GitSshAuth::new(Some(PathBuf::from(bad))))),
                Err(GitError::InvalidArgument(_))
            ));
        }
        #[cfg(windows)]
        for bad in ["C:\\keys\\$id", "C:\\keys\\`id`", "C:\\keys\\%USERPROFILE%"] {
            assert!(matches!(
                build_ssh_command(Path::new(bad)),
                Err(GitError::InvalidArgument(_))
            ));
        }
        #[cfg(not(windows))]
        {
            let cmd = build_ssh_command(Path::new("/keys/$id%`x`"))
                .expect("unix single quotes neutralize shell metacharacters")
                .expect("cmd");
            assert!(cmd.contains("'/keys/$id%`x`'"));
        }
        // None / keyless auth leaves the environment untouched.
        assert_eq!(GitSshAuth::default().git_ssh_command().expect("none"), None);
        let inv = GitInvocation::new().with_ssh_auth(None).expect("no auth");
        assert_eq!(inv.env_var("GIT_SSH_COMMAND"), None);
        let inv = GitInvocation::new()
            .with_ssh_auth(Some(GitSshAuth::new(Some(PathBuf::from("/k")))))
            .expect("auth");
        assert!(inv.env_var("GIT_SSH_COMMAND").is_some());
        // Env survives argument building.
        assert!(inv.status().env_var("GIT_SSH_COMMAND").is_some());
    }

    #[test]
    fn remote_remove_ls_remote_and_push_set_upstream_args() {
        assert_eq!(
            args(&GitInvocation::new().remote_remove("origin").expect("rm")),
            ["remote", "remove", "--", "origin"]
        );
        assert_eq!(
            args(
                &GitInvocation::new()
                    .ls_remote("git@example.com:org/repo.git")
                    .expect("ls")
            ),
            ["ls-remote", "--", "git@example.com:org/repo.git"]
        );
        assert_eq!(
            args(
                &GitInvocation::new()
                    .push_set_upstream("origin", "main")
                    .expect("push -u")
            ),
            ["push", "-u", "--", "origin", "main"]
        );
        for bad_remote in ["", "-x", "a b", "a\0b"] {
            assert_eq!(
                GitInvocation::new().remote_remove(bad_remote),
                Err(GitError::InvalidRefName(bad_remote.to_owned()))
            );
            assert!(
                GitInvocation::new()
                    .push_set_upstream(bad_remote, "main")
                    .is_err()
            );
        }
        assert!(
            GitInvocation::new()
                .push_set_upstream("origin", "-evil")
                .is_err()
        );
        for bad_url in ["", "-u", "ext::sh", "a b"] {
            assert!(matches!(
                GitInvocation::new().ls_remote(bad_url),
                Err(GitError::InvalidArgument(_))
            ));
        }
    }

    #[test]
    fn push_separates_remote_and_branch() {
        assert_eq!(
            args(&GitInvocation::new().push("origin", "main").expect("push")),
            ["push", "--", "origin", "main"]
        );
    }

    #[test]
    fn abbrev_ref_head_reads_the_branch_name() {
        assert_eq!(
            args(&GitInvocation::new().abbrev_ref_head()),
            ["rev-parse", "--abbrev-ref", "HEAD"]
        );
    }

    #[test]
    fn config_local_separates_key_and_value() {
        assert_eq!(
            args(
                &GitInvocation::new()
                    .config_local("user.name", "Alice")
                    .expect("config")
            ),
            ["config", "--local", "--", "user.name", "Alice"]
        );
    }

    #[test]
    fn rejects_option_injection_in_remotes_and_branches() {
        let invocation = GitInvocation::new();
        for remote in [
            "--upload-pack=evil",
            "-u",
            "-",
            "origin\n",
            "ori gin",
            "a\0b",
            "..",
        ] {
            assert_eq!(
                invocation.fetch(remote),
                Err(GitError::InvalidRefName(remote.to_owned())),
                "remote {remote:?}"
            );
            assert_eq!(
                invocation.pull_ff_only(remote, "main"),
                Err(GitError::InvalidRefName(remote.to_owned())),
                "remote {remote:?}"
            );
            assert_eq!(
                invocation.push(remote, "main"),
                Err(GitError::InvalidRefName(remote.to_owned())),
                "remote {remote:?}"
            );
        }
        for branch in [
            "--upload-pack=evil",
            "-u",
            "main..evil",
            "main\tevil",
            "main\0evil",
            "..",
        ] {
            assert_eq!(
                invocation.pull_ff_only("origin", branch),
                Err(GitError::InvalidRefName(branch.to_owned())),
                "branch {branch:?}"
            );
            assert_eq!(
                invocation.push("origin", branch),
                Err(GitError::InvalidRefName(branch.to_owned())),
                "branch {branch:?}"
            );
        }
    }

    #[test]
    fn clone_and_remote_invocations_separate_positional_arguments() {
        let clone = GitInvocation::new()
            .clone_repo("https://example.com/vault.git", Path::new("/tmp/vault"))
            .expect("clone");
        assert_eq!(
            args(&clone),
            [
                "-c",
                "core.autocrlf=false",
                "clone",
                "--config",
                "core.autocrlf=false",
                "--",
                "https://example.com/vault.git",
                "/tmp/vault"
            ]
        );
        assert_eq!(clone.env_var("GIT_TERMINAL_PROMPT"), Some("0"));

        assert_eq!(args(&GitInvocation::new().list_remotes()), ["remote"]);

        assert_eq!(
            args(
                &GitInvocation::new()
                    .remote_get_url("origin")
                    .expect("get-url")
            ),
            ["remote", "get-url", "--", "origin"]
        );
        assert_eq!(
            args(
                &GitInvocation::new()
                    .remote_add("origin", "git@example.com:vault.git")
                    .expect("add")
            ),
            ["remote", "add", "--", "origin", "git@example.com:vault.git"]
        );
        assert_eq!(
            args(
                &GitInvocation::new()
                    .remote_set_url("origin", "git@example.com:vault.git")
                    .expect("set-url")
            ),
            [
                "remote",
                "set-url",
                "--",
                "origin",
                "git@example.com:vault.git"
            ]
        );
    }

    #[test]
    fn rejects_embedded_credentials_in_http_urls() {
        for url in [
            "https://user:token@github.com/org/repo.git",
            "https://ghp_secret@github.com/org/repo.git",
            "HTTPS://user:token@github.com/org/repo.git",
            "http://user:token@github.com/org/repo.git",
        ] {
            assert_eq!(
                GitInvocation::new().clone_repo(url, Path::new("/tmp/vault")),
                Err(GitError::InvalidArgument(
                    "Git HTTP(S) URLs must not contain embedded credentials — use SSH or a Git credential helper instead"
                        .to_owned()
                )),
                "url {url:?}"
            );
        }

        for url in [
            "https://github.com/org/repo.git",
            "http://github.com/org/repo.git",
            "git@github.com:org/repo.git",
            "ssh://git@github.com/org/repo.git",
            "file:///tmp/vault.git",
            "/tmp/vault.git",
        ] {
            assert!(
                GitInvocation::new()
                    .clone_repo(url, Path::new("/tmp/vault"))
                    .is_ok(),
                "url {url:?}"
            );
        }
    }

    #[test]
    fn rejects_option_injection_in_urls() {
        for url in [
            "",
            "--upload-pack=evil",
            "-u",
            "https://example.com/a b.git",
            "https://example.com/a\nb.git",
            "https://example.com/a\tb.git",
            "https://example.com/a\0b.git",
        ] {
            assert_eq!(
                GitInvocation::new().clone_repo(url, Path::new("/tmp/vault")),
                Err(GitError::InvalidArgument(url.to_owned())),
                "url {url:?}"
            );
            assert_eq!(
                GitInvocation::new().remote_add("origin", url),
                Err(GitError::InvalidArgument(url.to_owned())),
                "url {url:?}"
            );
            assert_eq!(
                GitInvocation::new().remote_set_url("origin", url),
                Err(GitError::InvalidArgument(url.to_owned())),
                "url {url:?}"
            );
        }
        assert_eq!(
            GitInvocation::new().clone_repo("https://example.com/v.git", Path::new("")),
            Err(GitError::InvalidArgument(String::new()))
        );
    }

    #[test]
    fn rejects_option_injection_in_config_keys() {
        for key in [
            "",
            "-u",
            "--global",
            "user name",
            "user\tname",
            "user\0name",
        ] {
            assert_eq!(
                GitInvocation::new().config_local(key, "x"),
                Err(GitError::InvalidArgument(key.to_owned())),
                "key {key:?}"
            );
        }
    }

    #[test]
    fn rejects_credentials_and_option_hosts_in_git_and_file_urls() {
        for bad in [
            "git://user:token@example.com/team/vault.git",
            "git://-oProxyCommand=evil/team/vault.git",
            "file://user:pass@localhost/tmp/vault.git",
            "file://-evil/tmp/vault.git",
        ] {
            assert!(
                matches!(
                    GitInvocation::new().clone_repo(bad, Path::new("/tmp/vault")),
                    Err(GitError::InvalidArgument(_))
                ),
                "expected rejection for {bad}"
            );
            assert!(
                matches!(
                    GitInvocation::new().remote_add("origin", bad),
                    Err(GitError::InvalidArgument(_))
                ),
                "expected rejection for {bad}"
            );
        }
        assert!(
            GitInvocation::new()
                .clone_repo("git://example.com/team/vault.git", Path::new("/tmp/vault"))
                .is_ok()
        );
        assert!(
            GitInvocation::new()
                .clone_repo("file:///tmp/source.git", Path::new("/tmp/vault"))
                .is_ok()
        );
    }
}
