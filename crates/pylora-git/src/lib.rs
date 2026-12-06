//! Safe invocation builder for the **system** `git` binary.
//!
//! Pylora never links a Git library and never builds a shell string. Callers
//! receive an argv vector ([`GitInvocation`]) to spawn directly, with
//! `GIT_TERMINAL_PROMPT=0` injected so a missing credential fails instead of
//! blocking on a prompt, and `--` separators before every pathspec list so a
//! filename can never be mistaken for an option.

use std::collections::BTreeMap;

use thiserror::Error;

const GIT_PROGRAM: &str = "git";
const PATHSPEC_SEPARATOR: &str = "--";

/// Failure while building a safe Git invocation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GitError {
    #[error("at least one path is required for `git add`")]
    NoPaths,
    #[error("path arguments must not be empty")]
    EmptyPath,
    #[error("commit message must not be empty")]
    EmptyCommitMessage,
}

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
        Self {
            program: GIT_PROGRAM.to_owned(),
            args: Vec::new(),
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
    /// Returns [`GitError::NoPaths`] for an empty list and
    /// [`GitError::EmptyPath`] for an empty path entry.
    pub fn add_paths(&self, paths: &[String]) -> Result<Self, GitError> {
        if paths.is_empty() {
            return Err(GitError::NoPaths);
        }
        if paths.iter().any(String::is_empty) {
            return Err(GitError::EmptyPath);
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

    fn with_args(mut self, args: impl IntoIterator<Item = String>) -> Self {
        self.args.extend(args);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn status_uses_pathspec_separator() {
        let invocation = GitInvocation::new().status();
        assert_eq!(
            invocation.args(),
            ["status", "--porcelain=v1", "--", "."]
                .map(str::to_owned)
                .as_slice()
        );
        assert_eq!(invocation.env_var("GIT_TERMINAL_PROMPT"), Some("0"));
    }

    #[test]
    fn add_paths_uses_pathspec_separator() {
        let paths = vec!["vault/connections/a.json".to_owned()];
        let invocation = GitInvocation::new().add_paths(&paths).expect("add");
        assert_eq!(
            invocation.args(),
            ["add", "--", "vault/connections/a.json"]
                .map(str::to_owned)
                .as_slice()
        );
    }

    #[test]
    fn add_paths_rejects_empty_input() {
        assert_eq!(GitInvocation::new().add_paths(&[]), Err(GitError::NoPaths));
        assert_eq!(
            GitInvocation::new().add_paths(&[String::new()]),
            Err(GitError::EmptyPath)
        );
    }

    #[test]
    fn commit_uses_pathspec_separator_and_rejects_blank_message() {
        let invocation = GitInvocation::new()
            .commit("vault: add prod ssh")
            .expect("commit");
        assert_eq!(
            invocation.args(),
            ["commit", "--message", "vault: add prod ssh", "--"]
                .map(str::to_owned)
                .as_slice()
        );
        assert_eq!(
            GitInvocation::new().commit("  "),
            Err(GitError::EmptyCommitMessage)
        );
    }
}
