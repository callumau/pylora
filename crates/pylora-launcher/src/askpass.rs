//! One-shot `SSH_ASKPASS` secret handoff over a Unix local socket.
//!
//! SSH refuses to take a password from `argv` (it would leak through `ps`) and
//! Pylora refuses to put it in the environment either. Instead the parent
//! creates a private (`0700`) directory holding a `0600` socket, generates a
//! one-time token, and points the self-invoked `pylora askpass` helper at it via
//! `SSH_ASKPASS` / `PYLORA_ASKPASS_SOCK` / `PYLORA_ASKPASS_TOKEN`. The helper
//! presents the token, receives the [`SecretString`] once, and the socket is
//! unlinked immediately afterwards.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pylora_core::CoreError;
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};

// Kept deliberately short: macOS `std::env::temp_dir()` is already ~49 bytes
// (`/var/folders/xx/xxxxxxxxxxxxxxxxxxxxxxxxxxxx/T/`) and a Unix socket path
// must fit in `sun_path` (104 bytes on macOS), so the suffix below stays tiny
// (`pa-0123456789ab/s`, 17 bytes).
const SOCKET_FILE: &str = "s";
const DIR_PREFIX: &str = "pa";
const TOKEN_ENV: &str = "PYLORA_ASKPASS_TOKEN";
const SOCKET_ENV: &str = "PYLORA_ASKPASS_SOCK";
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

/// Serves one secret to one token-bearing client, then cleans up.
#[derive(Debug)]
pub struct AskpassServer {
    dir: PathBuf,
    socket_path: PathBuf,
    token: AskpassToken,
    secret: SecretString,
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
        let token = AskpassToken::new();
        // Only a 48-bit slice of the token names the directory; the full token
        // stays in `token` for authentication, so shortening the path costs no
        // meaningful entropy (the socket itself is already `0600` in a `0700`
        // directory).
        let dir = std::env::temp_dir().join(format!("{DIR_PREFIX}-{}", &token.as_str()[..12]));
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
        ]))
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

        if request.trim_end_matches(['\r', '\n']) != self.token.as_str() {
            return Err(CoreError::Adapter(
                "askpass request presented an invalid token".to_owned(),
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
    fn cleanup(&mut self) {
        let _ = fs::remove_file(&self.socket_path);
        let _ = fs::remove_dir(&self.dir);
    }
}

impl Drop for AskpassServer {
    fn drop(&mut self) {
        self.cleanup();
    }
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

    let request = Zeroizing::new(format!("{token}\n"));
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

/// Create a `0700` directory, refusing to reuse an existing one.
fn create_private_dir(dir: &Path) -> Result<(), CoreError> {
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

    use secrecy::ExposeSecret;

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
            .strip_prefix(std::env::temp_dir())
            .expect("socket under temp dir");
        assert!(
            suffix.as_os_str().len() <= 20,
            "suffix: {}",
            suffix.display()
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
        assert!(!env.values().any(|value| value.contains("hunter2")));
        assert!(!format!("{server:?}").contains("hunter2"));
    }

    #[test]
    fn debug_never_renders_the_secret() {
        let server = AskpassServer::new(secret("hunter2")).expect("server");
        let rendered = format!("{server:?}");
        assert!(!rendered.contains("hunter2"));
    }
}
