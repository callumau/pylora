//! One-shot `SSH_ASKPASS` secret handoff over a Unix local socket.
//!
//! SSH refuses to take a password from `argv` (it would leak through `ps`) and
//! Pylora refuses to put it in the environment either. Instead the parent
//! creates a private (`0700`) directory holding a `0600` socket, generates a
//! one-time token, and points the self-invoked `pylora askpass` helper at it via
//! `SSH_ASKPASS` / `PYLORA_ASKPASS_SOCK` / `PYLORA_ASKPASS_TOKEN`. The helper
//! presents the token, receives the [`SecretString`] once, and the socket is
//! unlinked immediately afterwards.
//!
//! A launch that reuses an existing terminal window (`ghostty +new-tab`,
//! `wezterm cli spawn`) cannot carry that environment, because the command runs
//! inside the terminal's daemon instead of under our `Command::envs`. For those
//! launchers the same socket and token travel in a one-shot `0600` handoff file
//! named on the `pylora exec` / `pylora record` argv: the wrapper reads the
//! three lines, wipes and unlinks the file *before* spawning `ssh`, and attaches
//! the variables to that child only. The secret itself is still only ever in
//! memory.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pylora_core::CoreError;
use pylora_core::Uuid;
use pylora_core::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};

// Kept deliberately short: macOS `std::env::temp_dir()` is already ~49 bytes
// (`/var/folders/xx/xxxxxxxxxxxxxxxxxxxxxxxxxxxx/T/`) and a Unix socket path
// must fit in `sun_path` (104 bytes on macOS), so the suffix below stays tiny
// (`pa-0123456789ab/s`, 17 bytes).
const SOCKET_FILE: &str = "s";
const HANDOFF_FILE: &str = "h";
const DIR_PREFIX: &str = "pa";

// The runtime directory plus `pa-<12 hex>/s` must stay well inside `sun_path`.
#[cfg(target_os = "linux")]
const MAX_RUNTIME_DIR_LEN: usize = 64;
const TOKEN_ENV: &str = "PYLORA_ASKPASS_TOKEN";
const SOCKET_ENV: &str = "PYLORA_ASKPASS_SOCK";
const HELPER_ENV: &str = "PYLORA_ASKPASS_HELPER";
const ASKPASS_REQUIRE_ENV: &str = "SSH_ASKPASS_REQUIRE";
const ASKPASS_ENV: &str = "SSH_ASKPASS";
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// One-time capability token guarding a single askpass handoff.
///
/// The token authorises *reading* the secret over the local socket; it is not
/// the secret itself, but it is still zeroized on drop and redacted from
/// `Debug` output.
#[derive(Clone)]
pub struct AskpassToken(Zeroizing<String>);

impl PartialEq for AskpassToken {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for AskpassToken {}

impl Default for AskpassToken {
    fn default() -> Self {
        Self::new()
    }
}

impl AskpassToken {
    /// Generate a fresh 122-bit random token (hex, no dashes).
    #[must_use]
    pub fn new() -> Self {
        Self(Zeroizing::new(Uuid::new_v4().simple().to_string()))
    }

    /// Token text as presented over the socket and in the helper environment.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for AskpassToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AskpassToken([REDACTED])")
    }
}

/// Which prompts this server's secret may answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskpassExpectation {
    /// Password for the target host (and optionally user), never a jump host,
    /// key passphrase, or host-key confirmation prompt.
    TargetPassword {
        host: String,
        username: Option<String>,
    },
    /// Passphrase for a specific (or any) private key file.
    KeyPassphrase { key_path: Option<String> },
    /// Matches any prompt (unit tests / explicit opt-in).
    Any,
}

impl AskpassExpectation {
    /// Whether `prompt` is one this expectation may answer.
    #[must_use]
    pub fn matches(&self, prompt: Option<&str>) -> bool {
        match self {
            Self::Any => true,
            Self::TargetPassword { host, username } => {
                let Some(prompt) = prompt else { return false };
                let trimmed = prompt.trim_end();
                let lowered = trimmed.to_ascii_lowercase();
                // Anchor strictly to OpenSSH's exact password prompt shape:
                // `<prefix>'s password:` or `<prefix> password:` at the end.
                let suffix_len = if lowered.ends_with("'s password:") {
                    "'s password:".len()
                } else if lowered.ends_with(" password:") {
                    " password:".len()
                } else {
                    return false;
                };
                let prefix = &trimmed[..trimmed.len() - suffix_len];
                let host_lowered = host.to_ascii_lowercase();
                if host_lowered.is_empty() {
                    return false;
                }
                match username {
                    Some(user) => {
                        // Exact canonical `user@host` prefix: no arbitrary
                        // leading jump-host context can spoof the prompt.
                        let Some(host_part) = prefix.strip_prefix(&format!("{user}@")) else {
                            return false;
                        };
                        host_part.eq_ignore_ascii_case(&host_lowered)
                    }
                    None => {
                        // Either the bare host, or `<valid_username>@host`.
                        if prefix.eq_ignore_ascii_case(&host_lowered) {
                            return true;
                        }
                        let Some((user, host_part)) = prefix.rsplit_once('@') else {
                            return false;
                        };
                        !user.is_empty()
                            && !user.chars().any(|character| {
                                character.is_whitespace()
                                    || character.is_control()
                                    || matches!(character, '(' | ')' | ':' | '@')
                            })
                            && host_part.eq_ignore_ascii_case(&host_lowered)
                    }
                }
            }
            Self::KeyPassphrase { key_path } => {
                let Some(prompt) = prompt else { return false };
                let lowered = prompt.to_ascii_lowercase();
                let trimmed = lowered.trim();
                // Anchor strictly to OpenSSH's exact key-passphrase prompt:
                // `Enter passphrase for key '<path>':`
                if !trimmed.starts_with("enter passphrase for key '") || !trimmed.ends_with("':") {
                    return false;
                }
                match key_path {
                    Some(key) => {
                        let Some(quoted) = trimmed
                            .strip_prefix("enter passphrase for key '")
                            .and_then(|rest| rest.strip_suffix("':"))
                        else {
                            return false;
                        };
                        let key_lowered = key.to_ascii_lowercase();
                        let file_name = Path::new(key)
                            .file_name()
                            .and_then(|name| name.to_str())
                            .map(str::to_ascii_lowercase);
                        quoted == key_lowered || file_name.as_deref() == Some(quoted)
                    }
                    None => true,
                }
            }
        }
    }
}

/// Serves one secret to one token-bearing client, then cleans up.
#[derive(Debug)]
pub struct AskpassServer {
    dir: PathBuf,
    socket_path: PathBuf,
    token: AskpassToken,
    secret: SecretString,
    expectation: AskpassExpectation,
    listener: Option<UnixListener>,
}

impl AskpassServer {
    /// Create a private socket for `secret` under the system temp directory.
    ///
    /// The directory is `0700` and the socket `0600`; both are removed when the
    /// server is dropped or has served the secret.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the directory or socket cannot be
    /// created, or when the socket permissions cannot be restricted.
    pub fn new(secret: SecretString) -> Result<Self, CoreError> {
        Self::with_expectation(secret, AskpassExpectation::Any)
    }

    /// Create a private socket for `secret` that only answers prompts matching
    /// `expectation`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the directory or socket cannot be
    /// created, or when the socket permissions cannot be restricted.
    pub fn with_expectation(
        secret: SecretString,
        expectation: AskpassExpectation,
    ) -> Result<Self, CoreError> {
        let token = AskpassToken::new();
        // The directory gets its own independent random name: no bits of the
        // auth token ever appear in a directory path (which surfaces in
        // `argv` for handoff-based launches) or anywhere else on disk.
        let dir_suffix = &Uuid::new_v4().simple().to_string()[..12];
        let dir = askpass_base_dir().join(format!("{DIR_PREFIX}-{dir_suffix}"));
        create_private_dir(&dir)?;

        let socket_path = dir.join(SOCKET_FILE);
        let listener = UnixListener::bind(&socket_path).map_err(|error| {
            let _ = fs::remove_dir(&dir);
            CoreError::Adapter(format!(
                "failed to bind askpass socket '{}': {error}",
                socket_path.display()
            ))
        })?;
        if let Err(error) = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_dir_all(&dir);
            return Err(CoreError::Adapter(format!(
                "failed to restrict askpass socket permissions: {error}"
            )));
        }

        Ok(Self {
            dir,
            socket_path,
            token,
            secret,
            expectation,
            listener: Some(listener),
        })
    }

    /// Path of the local socket the helper connects to.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// One-time token guarding this handoff.
    #[must_use]
    pub fn token(&self) -> &AskpassToken {
        &self.token
    }

    /// Environment pointing SSH at the self-invoked askpass helper.
    ///
    /// The secret itself never appears here or in `argv`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when a path is not valid UTF-8.
    pub fn env(
        &self,
        askpass_exe: impl AsRef<Path>,
    ) -> Result<BTreeMap<String, String>, CoreError> {
        let exe = utf8_path(askpass_exe.as_ref())?;
        let socket = utf8_path(&self.socket_path)?;
        Ok(BTreeMap::from([
            (ASKPASS_ENV.to_owned(), exe),
            (ASKPASS_REQUIRE_ENV.to_owned(), "force".to_owned()),
            (SOCKET_ENV.to_owned(), socket),
            (TOKEN_ENV.to_owned(), self.token.as_str().to_owned()),
            (HELPER_ENV.to_owned(), "1".to_owned()),
        ]))
    }

    /// Write the one-shot handoff file a `pylora exec` / `pylora record` wrapper
    /// consumes.
    ///
    /// The `0600` file holds only the helper path, the socket path and the
    /// one-time token — never the secret — so a launch that cannot inherit our
    /// environment (terminal new-tab IPC) can still reach the socket. The file
    /// lives in the private server directory, which is itself removed when the
    /// server is dropped or has served its secret, so an unconsumed handoff is
    /// reaped with the socket.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when a path is not valid UTF-8, contains
    /// control characters, or the file cannot be created or written.
    pub fn write_handoff_file(&self, askpass_exe: impl AsRef<Path>) -> Result<PathBuf, CoreError> {
        let exe = utf8_path(askpass_exe.as_ref())?;
        let socket = utf8_path(&self.socket_path)?;
        validate_handoff_field("askpass executable", &exe)?;
        validate_handoff_field("askpass socket", &socket)?;

        let path = self.dir.join(HANDOFF_FILE);
        let payload = Zeroizing::new(format!("{exe}\n{socket}\n{}\n1\n", self.token.as_str()));

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|error| {
                CoreError::Adapter(format!(
                    "failed to create askpass handoff file '{}': {error}",
                    path.display()
                ))
            })?;
        let written = file
            .write_all(payload.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = written {
            let _ = fs::remove_file(&path);
            return Err(CoreError::Adapter(format!(
                "failed to write askpass handoff file '{}': {error}",
                path.display()
            )));
        }
        Ok(path)
    }

    /// Accept one client, serve the secret on a matching token, then shut down.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the connection cannot be accepted or
    /// read, or when the client presented the wrong token.
    pub fn serve_once(&mut self) -> Result<(), CoreError> {
        let listener = self.listener.take().ok_or_else(|| {
            CoreError::Adapter("askpass server has already served its secret".to_owned())
        })?;

        let result = self.serve_from(&listener);
        drop(listener);
        self.cleanup();
        result
    }

    fn serve_from(&self, listener: &UnixListener) -> Result<(), CoreError> {
        let (mut stream, _address) = listener
            .accept()
            .map_err(|error| CoreError::Adapter(format!("askpass accept failed: {error}")))?;
        stream
            .set_read_timeout(Some(IO_TIMEOUT))
            .and_then(|()| stream.set_write_timeout(Some(IO_TIMEOUT)))
            .map_err(|error| CoreError::Adapter(format!("askpass stream setup failed: {error}")))?;

        let mut request = Zeroizing::new(String::new());
        BufReader::new(&stream)
            .read_line(&mut request)
            .map_err(|error| CoreError::Adapter(format!("askpass read failed: {error}")))?;

        let line = request.trim_end_matches(['\r', '\n']);
        let (client_token, client_prompt) = match line.split_once('\t') {
            Some((token, prompt)) => (token, Some(prompt)),
            None => (line, None),
        };
        if !ct_eq(client_token, self.token.as_str()) || !self.expectation.matches(client_prompt) {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(CoreError::Adapter(
                "askpass request presented an invalid token or a prompt that does not match the expected prompt"
                    .to_owned(),
            ));
        }

        let response = Zeroizing::new(format!("{}\n", self.secret.expose_secret()));
        stream
            .write_all(response.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|error| CoreError::Adapter(format!("askpass write failed: {error}")))?;
        let _ = stream.shutdown(Shutdown::Both);
        Ok(())
    }

    /// Unlink the socket and drop the private directory.
    ///
    /// `remove_dir_all` also reaps a handoff file nobody consumed, so a launch
    /// that never reached its wrapper leaves no token behind once the server is
    /// reaped.
    fn cleanup(&mut self) {
        let _ = fs::remove_file(&self.socket_path);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Drop for AskpassServer {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Consume a handoff written by [`AskpassServer::write_handoff_file`].
///
/// The file is wiped and unlinked **before** it is parsed, so the one-time token
/// never outlives the read even if parsing fails. The returned map is exactly the
/// environment `ssh` needs: `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=force`,
/// `PYLORA_ASKPASS_SOCK`, `PYLORA_ASKPASS_TOKEN` and
/// `PYLORA_ASKPASS_HELPER=1`.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] when the file cannot be read or unlinked,
/// is not UTF-8, does not contain exactly four non-empty lines, or a line
/// carries control characters.
pub fn read_and_unlink_handoff_file(path: &Path) -> Result<BTreeMap<String, String>, CoreError> {
    validate_handoff_path(path)?;
    let contents = Zeroizing::new(fs::read(path).map_err(|error| {
        CoreError::Adapter(format!(
            "failed to read askpass handoff file '{}': {error}",
            path.display()
        ))
    })?);

    // One-shot: wipe and unlink first, parse second. A leftover handoff file
    // would leave a usable socket token on disk.
    wipe_and_unlink_handoff(path, contents.len())?;

    let text = std::str::from_utf8(contents.as_slice()).map_err(|_| {
        CoreError::Adapter(format!(
            "askpass handoff file '{}' is not valid UTF-8",
            path.display()
        ))
    })?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let mut lines = text.split('\n');
    let (Some(exe), Some(socket), Some(token), Some(helper), None) = (
        lines.next(),
        lines.next(),
        lines.next(),
        lines.next(),
        lines.next(),
    ) else {
        return Err(CoreError::Adapter(format!(
            "askpass handoff file '{}' must contain exactly four lines",
            path.display()
        )));
    };
    validate_handoff_field("askpass executable", exe)?;
    validate_handoff_field("askpass socket", socket)?;
    validate_handoff_field("askpass token", token)?;
    validate_handoff_field("askpass helper flag", helper)?;
    if helper != "1" && helper != "PYLORA_ASKPASS_HELPER=1" {
        return Err(CoreError::Adapter(format!(
            "askpass handoff file '{}' has an invalid helper flag",
            path.display()
        )));
    }

    Ok(BTreeMap::from([
        (ASKPASS_ENV.to_owned(), exe.to_owned()),
        (ASKPASS_REQUIRE_ENV.to_owned(), "force".to_owned()),
        (SOCKET_ENV.to_owned(), socket.to_owned()),
        (TOKEN_ENV.to_owned(), token.to_owned()),
        (HELPER_ENV.to_owned(), "1".to_owned()),
    ]))
}

/// Fetch the secret from a running [`AskpassServer`] as the helper would.
///
/// This is the `pylora askpass` side of the handoff: the token travels through
/// the environment, the secret through the socket, and neither through argv.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] when the socket cannot be reached, the
/// exchange fails, or the server rejected the token.
pub fn fetch_askpass_secret(socket_path: &Path, token: &str) -> Result<SecretString, CoreError> {
    fetch_askpass_secret_for_prompt(socket_path, token, None)
}

/// Fetch the secret, presenting the OpenSSH `prompt` so the server can check
/// it against its [`AskpassExpectation`].
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] when the socket cannot be reached, the
/// exchange fails, or the server rejected the token or prompt.
pub fn fetch_askpass_secret_for_prompt(
    socket_path: &Path,
    token: &str,
    prompt: Option<&str>,
) -> Result<SecretString, CoreError> {
    let mut stream = UnixStream::connect(socket_path).map_err(|error| {
        CoreError::Adapter(format!(
            "cannot reach askpass socket '{}': {error}",
            socket_path.display()
        ))
    })?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(IO_TIMEOUT)))
        .map_err(|error| CoreError::Adapter(format!("askpass stream setup failed: {error}")))?;

    let request = Zeroizing::new(match prompt {
        Some(prompt) => {
            let single_line: String = prompt
                .chars()
                .map(|ch| {
                    if matches!(ch, '\r' | '\n' | '\t') {
                        ' '
                    } else {
                        ch
                    }
                })
                .collect();
            format!("{token}\t{single_line}\n")
        }
        None => format!("{token}\n"),
    });
    stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|error| CoreError::Adapter(format!("askpass write failed: {error}")))?;

    let mut response = Zeroizing::new(String::new());
    BufReader::new(&stream)
        .read_line(&mut response)
        .map_err(|error| CoreError::Adapter(format!("askpass read failed: {error}")))?;

    let value = response.trim_end_matches(['\r', '\n']);
    if value.is_empty() {
        return Err(CoreError::Adapter(
            "askpass server returned no secret (request rejected)".to_owned(),
        ));
    }
    Ok(SecretString::from(value))
}

/// Constant-time byte comparison: XOR-fold over every byte plus the length,
/// so no prefix match leaks through timing.
fn ct_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    let mut diff = left.len() ^ right.len();
    let max = left.len().max(right.len());
    for index in 0..max {
        let left_byte = usize::from(*left.get(index).unwrap_or(&0));
        let right_byte = usize::from(*right.get(index).unwrap_or(&0));
        diff |= left_byte ^ right_byte;
    }
    diff == 0
}

/// Base directory for askpass sockets and handoff files.
///
/// On Linux `XDG_RUNTIME_DIR` is a per-user, RAM-backed `0700` tmpfs, so the
/// socket and the handoff file never touch persistent storage. It is only used
/// when it is an absolute, existing directory short enough to keep the socket
/// path inside `sun_path`. Everywhere else the system temp directory is used.
pub(crate) fn askpass_base_dir() -> PathBuf {
    #[cfg(target_os = "linux")]
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from)
        && dir.is_absolute()
        && dir.is_dir()
        && dir.as_os_str().len() <= MAX_RUNTIME_DIR_LEN
    {
        return dir;
    }
    std::env::temp_dir()
}

/// Reject an empty field or one that would break the three-line handoff format.
fn validate_handoff_field(name: &str, value: &str) -> Result<(), CoreError> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(CoreError::Adapter(format!(
            "askpass handoff {name} is empty or contains control characters"
        )));
    }
    Ok(())
}

/// Verify `path` is a regular, non-symlink `0600` handoff file.
///
/// Symlinked handoffs are refused so reading or zero-filling a handoff can
/// never follow a link into an unrelated target file.
pub(crate) fn validate_handoff_path(path: &Path) -> Result<fs::Metadata, CoreError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        CoreError::Adapter(format!(
            "failed to inspect askpass handoff file '{}': {error}",
            path.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(CoreError::Adapter(format!(
            "refusing handoff path '{}': not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(CoreError::Adapter(format!(
            "refusing handoff path '{}': permissions are not 0600",
            path.display()
        )));
    }
    Ok(metadata)
}

/// Overwrite `path` with zeros (best effort), then unlink it.
pub(crate) fn wipe_and_unlink_handoff(path: &Path, len: usize) -> Result<(), CoreError> {
    validate_handoff_path(path)?;
    if len > 0 {
        let zeros = Zeroizing::new(vec![0_u8; len]);
        if let Ok(mut file) = fs::OpenOptions::new().write(true).open(path) {
            let _ = file.write_all(&zeros).and_then(|()| file.sync_all());
        }
    }
    fs::remove_file(path).map_err(|error| {
        CoreError::Adapter(format!(
            "failed to unlink askpass handoff file '{}': {error}",
            path.display()
        ))
    })
}

/// Create a `0700` directory, refusing to reuse an existing one.
pub(crate) fn create_private_dir(dir: &Path) -> Result<(), CoreError> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|error| {
            CoreError::Adapter(format!(
                "failed to create askpass directory '{}': {error}",
                dir.display()
            ))
        })?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|error| {
        CoreError::Adapter(format!(
            "failed to restrict askpass directory permissions: {error}"
        ))
    })
}

fn utf8_path(path: &Path) -> Result<String, CoreError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| CoreError::Adapter(format!("path '{}' is not valid UTF-8", path.display())))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use pylora_core::ExposeSecret;

    use super::*;

    fn secret(value: &str) -> SecretString {
        SecretString::from(value.to_owned())
    }

    #[test]
    fn token_is_hex_and_not_debuggable() {
        let token = AskpassToken::new();
        assert_eq!(token.as_str().len(), 32);
        assert!(token.as_str().chars().all(|ch| ch.is_ascii_hexdigit()));
        assert_ne!(token, AskpassToken::new());
        assert_eq!(format!("{token:?}"), "AskpassToken([REDACTED])");
    }

    #[test]
    fn socket_path_fits_the_unix_sun_len_limit() {
        let server = AskpassServer::new(secret("hunter2")).expect("server");
        let path = server.socket_path();
        // macOS `SUN_LEN` is 104 bytes; keep a healthy margin so long temp dirs
        // (e.g. `/var/folders/.../T/`) still fit. The generated suffix itself is
        // only `pa-<12 hex>/s` = 17 bytes.
        assert!(
            path.as_os_str().len() < 100,
            "askpass socket path too long: {}",
            path.display()
        );
        let suffix = path
            .strip_prefix(askpass_base_dir())
            .expect("socket under the askpass base dir");
        assert!(
            suffix.as_os_str().len() <= 20,
            "suffix: {}",
            suffix.display()
        );
    }

    #[test]
    fn directory_name_never_contains_token_bits() {
        let server = AskpassServer::new(secret("hunter2")).expect("server");
        let dir_name = server
            .socket_path()
            .parent()
            .and_then(|dir| dir.file_name())
            .and_then(|name| name.to_str())
            .expect("dir name");
        let suffix = dir_name.strip_prefix("pa-").expect("pa- prefix");
        assert_eq!(suffix.len(), 12);
        assert!(
            !server.token().as_str().starts_with(suffix),
            "directory suffix must be independent of the auth token"
        );
        assert!(
            !dir_name.contains(&server.token().as_str()[..12]),
            "no token prefix may appear in the directory path"
        );
    }

    #[test]
    fn serves_the_secret_once_to_the_matching_token() {
        let mut server = AskpassServer::new(secret("hunter2")).expect("server");
        let socket = server.socket_path().to_path_buf();
        let token = server.token().as_str().to_owned();

        // Owner-only directory and socket.
        let dir_mode = fs::metadata(socket.parent().expect("socket dir"))
            .expect("dir metadata")
            .permissions()
            .mode()
            & 0o777;
        let socket_mode = fs::metadata(&socket)
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(socket_mode, 0o600);

        let handle = std::thread::spawn(move || server.serve_once());
        let fetched = fetch_askpass_secret(&socket, &token).expect("fetch");
        assert_eq!(fetched.expose_secret(), "hunter2");
        assert!(!format!("{fetched:?}").contains("hunter2"));
        handle.join().expect("join server thread").expect("serve");

        // One-shot: the socket is gone and a second request cannot connect.
        assert!(!socket.exists());
        assert!(fetch_askpass_secret(&socket, &token).is_err());
    }

    #[test]
    fn rejects_a_mismatched_token() {
        let mut server = AskpassServer::new(secret("hunter2")).expect("server");
        let socket = server.socket_path().to_path_buf();

        let handle = std::thread::spawn(move || server.serve_once());
        let error = fetch_askpass_secret(&socket, "not-the-token").expect_err("wrong token");
        let message = error.to_string();
        assert!(matches!(error, CoreError::Adapter(_)));
        assert!(!message.contains("hunter2"));
        assert!(handle.join().expect("join server thread").is_err());
        assert!(!socket.exists());
    }

    #[test]
    fn target_password_expectation_rejects_jump_host_and_accepts_target() {
        let expectation = AskpassExpectation::TargetPassword {
            host: "prod.example.com".to_owned(),
            username: Some("alice".to_owned()),
        };
        assert!(!expectation.matches(Some("ops@bastion.example.com's password: ")));
        assert!(expectation.matches(Some("alice@prod.example.com's password: ")));
        assert!(!expectation.matches(Some(
            "Enter passphrase for key '/home/alice/.ssh/id_ed25519': "
        )));
        assert!(!expectation.matches(Some(
            "The authenticity of host 'prod.example.com' can't be established. Are you sure you want to continue connecting (yes/no/[fingerprint])? "
        )));
        // Substring collisions and look-alike hosts are rejected, while a
        // case-variant of the exact prompt still matches.
        assert!(!expectation.matches(Some("alice@evil-prod.example.com's password: ")));
        assert!(!expectation.matches(Some("alice@prod.example.com.evil.com's password: ")));
        assert!(!expectation.matches(Some("bob@prod.example.com's password: ")));
        assert!(!expectation.matches(Some("prod.example.com's password: extra")));
        assert!(expectation.matches(Some("alice@PROD.EXAMPLE.COM'S PASSWORD:")));
        assert!(!expectation.matches(Some("ALICE@PROD.EXAMPLE.COM'S PASSWORD:")));
        assert!(!expectation.matches(None));

        // Socket-level: a jump-host prompt is refused without the secret.
        let mut server = AskpassServer::with_expectation(secret("hunter2"), expectation.clone())
            .expect("server");
        let socket = server.socket_path().to_path_buf();
        let token = server.token().as_str().to_owned();
        let handle = std::thread::spawn(move || server.serve_once());
        let error = fetch_askpass_secret_for_prompt(
            &socket,
            &token,
            Some("ops@bastion.example.com's password: "),
        )
        .expect_err("jump host prompt must be rejected");
        assert!(!error.to_string().contains("hunter2"));
        assert!(handle.join().expect("join server thread").is_err());
        assert!(!socket.exists());

        // Socket-level: the matching target prompt is accepted.
        let mut server =
            AskpassServer::with_expectation(secret("hunter2"), expectation).expect("server");
        let socket = server.socket_path().to_path_buf();
        let token = server.token().as_str().to_owned();
        let handle = std::thread::spawn(move || server.serve_once());
        let fetched = fetch_askpass_secret_for_prompt(
            &socket,
            &token,
            Some("alice@prod.example.com's password: "),
        )
        .expect("matching prompt");
        assert_eq!(fetched.expose_secret(), "hunter2");
        handle.join().expect("join server thread").expect("serve");
    }

    #[test]
    fn target_password_without_username_anchors_on_the_host() {
        let expectation = AskpassExpectation::TargetPassword {
            host: "target.internal".to_owned(),
            username: None,
        };
        assert!(expectation.matches(Some("target.internal's password: ")));
        assert!(expectation.matches(Some("alice@target.internal's password: ")));
        assert!(expectation.matches(Some("target.internal password:")));
        assert!(!expectation.matches(Some("alice@evil-target.internal's password: ")));
        assert!(!expectation.matches(Some("alice@target.internal.evil.com's password: ")));
        assert!(!expectation.matches(Some("password:")));
        assert!(!expectation.matches(Some(
            "Enter passphrase for key '/home/alice/.ssh/id_ed25519': "
        )));
    }

    #[test]
    fn target_password_rejects_jump_host_prefixed_prompts() {
        for username in [Some("alice".to_owned()), None] {
            let expectation = AskpassExpectation::TargetPassword {
                host: "target.example.com".to_owned(),
                username,
            };
            assert!(!expectation.matches(Some(
                "(jumpuser@bastion) alice@target.example.com's password: "
            )));
            assert!(
                !expectation.matches(Some("(jumpuser@bastion) target.example.com's password: "))
            );
            assert!(!expectation.matches(Some(
                "jumpuser@bastion alice@target.example.com's password: "
            )));
        }
        // The canonical prompt still matches for each username form.
        let with_user = AskpassExpectation::TargetPassword {
            host: "target.example.com".to_owned(),
            username: Some("alice".to_owned()),
        };
        assert!(with_user.matches(Some("alice@target.example.com's password: ")));
        let without_user = AskpassExpectation::TargetPassword {
            host: "target.example.com".to_owned(),
            username: None,
        };
        assert!(without_user.matches(Some("alice@target.example.com's password: ")));
        assert!(without_user.matches(Some("target.example.com's password: ")));
    }

    #[test]
    fn key_passphrase_expectation_rejects_server_password_and_accepts_key_prompt() {
        let expectation = AskpassExpectation::KeyPassphrase {
            key_path: Some("/home/alice/.ssh/id_ed25519".to_owned()),
        };
        assert!(!expectation.matches(Some("alice@prod.example.com's password: ")));
        assert!(expectation.matches(Some(
            "Enter passphrase for key '/home/alice/.ssh/id_ed25519': "
        )));
        // The quoted path must match the expected key exactly (or its
        // basename): a different key or a look-alike suffix is rejected.
        assert!(!expectation.matches(Some("Enter passphrase for key '/home/alice/.ssh/id_rsa': ")));
        assert!(!expectation.matches(Some(
            "Enter passphrase for key '/home/alice/.ssh/evil_id_ed25519': "
        )));
        assert!(expectation.matches(Some("Enter passphrase for key 'id_ed25519': ")));
        // Unquoted key prompts are not OpenSSH's exact format: rejected.
        assert!(!expectation.matches(Some("Enter passphrase for key id_ed25519: ")));
        // Substring collisions and look-alike hosts are rejected.
        assert!(!expectation.matches(Some("alice@evil-prod.example.com's password: ")));
        assert!(!expectation.matches(Some("alice@prod.example.com.evil.com's password: ")));
        assert!(!expectation.matches(Some("bob@prod.example.com's password: ")));
        assert!(!expectation.matches(Some("prod.example.com's password: extra")));
        assert!(!expectation.matches(Some("ALICE@PROD.EXAMPLE.COM'S PASSWORD:")));
        assert!(!expectation.matches(None));

        let mut server = AskpassServer::with_expectation(secret("hunter2"), expectation.clone())
            .expect("server");
        let socket = server.socket_path().to_path_buf();
        let token = server.token().as_str().to_owned();
        let handle = std::thread::spawn(move || server.serve_once());
        let error = fetch_askpass_secret_for_prompt(
            &socket,
            &token,
            Some("alice@prod.example.com's password: "),
        )
        .expect_err("server password prompt must be rejected for a key passphrase");
        assert!(!error.to_string().contains("hunter2"));
        assert!(handle.join().expect("join server thread").is_err());

        let mut server =
            AskpassServer::with_expectation(secret("hunter2"), expectation).expect("server");
        let socket = server.socket_path().to_path_buf();
        let token = server.token().as_str().to_owned();
        let handle = std::thread::spawn(move || server.serve_once());
        let fetched = fetch_askpass_secret_for_prompt(
            &socket,
            &token,
            Some("Enter passphrase for key '/home/alice/.ssh/id_ed25519': "),
        )
        .expect("matching key prompt");
        assert_eq!(fetched.expose_secret(), "hunter2");
        handle.join().expect("join server thread").expect("serve");
    }

    #[test]
    fn removes_socket_and_directory_on_drop() {
        let server = AskpassServer::new(secret("hunter2")).expect("server");
        let socket = server.socket_path().to_path_buf();
        let dir = socket.parent().expect("socket dir").to_path_buf();
        assert!(socket.exists());
        assert!(dir.exists());

        drop(server);
        assert!(!socket.exists());
        assert!(!dir.exists());
    }

    #[test]
    fn env_points_ssh_at_the_helper_without_the_secret() {
        let server = AskpassServer::new(secret("hunter2")).expect("server");
        let env = server.env("/usr/local/bin/pylora").expect("env");

        assert_eq!(
            env.get("SSH_ASKPASS").map(String::as_str),
            Some("/usr/local/bin/pylora")
        );
        assert_eq!(
            env.get("SSH_ASKPASS_REQUIRE").map(String::as_str),
            Some("force")
        );
        assert_eq!(
            env.get("PYLORA_ASKPASS_TOKEN").map(String::as_str),
            Some(server.token().as_str())
        );
        assert_eq!(
            env.get("PYLORA_ASKPASS_SOCK").map(String::as_str),
            Some(server.socket_path().to_str().expect("utf-8 socket path"))
        );
        assert_eq!(
            env.get("PYLORA_ASKPASS_HELPER").map(String::as_str),
            Some("1")
        );
        assert_eq!(env.get(HELPER_ENV).map(String::as_str), Some("1"));
        assert!(!env.values().any(|value| value.contains("hunter2")));
        assert!(!format!("{server:?}").contains("hunter2"));
    }

    #[test]
    fn debug_never_renders_the_secret() {
        let server = AskpassServer::new(secret("hunter2")).expect("server");
        let rendered = format!("{server:?}");
        assert!(!rendered.contains("hunter2"));
    }

    #[test]
    fn handoff_file_is_owner_only_and_consumed_once() {
        let server = AskpassServer::new(secret("hunter2")).expect("server");
        let path = server
            .write_handoff_file("/usr/local/bin/pylora")
            .expect("handoff file");

        // Inside the private server directory, owner-only, and named `h`.
        assert_eq!(path.parent(), server.socket_path().parent());
        assert_eq!(path.file_name().and_then(|name| name.to_str()), Some("h"));
        let mode = fs::metadata(&path)
            .expect("handoff metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let written = fs::read(&path).expect("handoff bytes");
        assert!(!written.windows(7).any(|window| window == b"hunter2"));
        let written_text = String::from_utf8(written.clone()).expect("handoff utf-8");
        assert_eq!(written_text.lines().last(), Some("1"));

        let env = read_and_unlink_handoff_file(&path).expect("read handoff");
        assert_eq!(
            env,
            BTreeMap::from([
                ("SSH_ASKPASS".to_owned(), "/usr/local/bin/pylora".to_owned()),
                ("SSH_ASKPASS_REQUIRE".to_owned(), "force".to_owned()),
                (
                    "PYLORA_ASKPASS_SOCK".to_owned(),
                    server
                        .socket_path()
                        .to_str()
                        .expect("utf-8 socket path")
                        .to_owned(),
                ),
                (
                    "PYLORA_ASKPASS_TOKEN".to_owned(),
                    server.token().as_str().to_owned(),
                ),
                ("PYLORA_ASKPASS_HELPER".to_owned(), "1".to_owned()),
            ])
        );
        // Consumed: the token is gone from disk and a second read fails.
        assert!(!path.exists(), "handoff file must be unlinked immediately");
        assert!(read_and_unlink_handoff_file(&path).is_err());
    }

    #[test]
    fn handoff_file_with_a_malformed_payload_is_wiped_and_rejected() {
        let server = AskpassServer::new(secret("hunter2")).expect("server");
        let path = server.dir.join(HANDOFF_FILE);
        fs::write(&path, "only-one-line\n").expect("write malformed handoff");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");

        let error = read_and_unlink_handoff_file(&path).expect_err("malformed handoff");
        assert!(matches!(error, CoreError::Adapter(_)));
        assert!(!path.exists(), "rejected handoff must still be unlinked");
    }

    #[test]
    fn symlinked_handoff_is_rejected_and_target_untouched() {
        let server = AskpassServer::new(secret("hunter2")).expect("server");
        let target = server.dir.join("target");
        fs::write(&target, "untouched\n").expect("target fixture");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("chmod");
        let link = server.dir.join(HANDOFF_FILE);
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        assert!(
            read_and_unlink_handoff_file(&link).is_err(),
            "symlinked handoff must be rejected"
        );
        assert!(link.is_symlink(), "symlink itself must not be consumed");
        assert_eq!(fs::read_to_string(&target).expect("target"), "untouched\n");
        assert!(
            wipe_and_unlink_handoff(&link, 10).is_err(),
            "wiping a symlink must be refused"
        );
        assert_eq!(fs::read_to_string(&target).expect("target"), "untouched\n");
    }

    #[test]
    fn non_owner_only_handoff_is_rejected() {
        let server = AskpassServer::new(secret("hunter2")).expect("server");
        let path = server.dir.join(HANDOFF_FILE);
        fs::write(&path, "a\nb\nc\n1\n").expect("write handoff");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(read_and_unlink_handoff_file(&path).is_err());
        assert!(path.exists(), "refused handoff must be left untouched");
    }

    #[test]
    fn dropping_an_unconsumed_server_reaps_the_handoff_file() {
        let server = AskpassServer::new(secret("hunter2")).expect("server");
        let handoff = server
            .write_handoff_file("/usr/local/bin/pylora")
            .expect("handoff file");
        let dir = server.socket_path().parent().expect("dir").to_path_buf();
        assert!(handoff.exists());

        drop(server);
        assert!(
            !handoff.exists(),
            "handoff file must be reaped with the dir"
        );
        assert!(!dir.exists());
    }

    #[test]
    fn ct_eq_matches_exact_bytes_only() {
        assert!(ct_eq("abc123", "abc123"));
        assert!(ct_eq("", ""));
        assert!(!ct_eq("abc123", "abc124"));
        assert!(!ct_eq("abc123", "abc12"));
        assert!(!ct_eq("abc12", "abc123"));
        assert!(!ct_eq("", "x"));
        assert!(!ct_eq("abc123", "abc123\0"));
    }
}
