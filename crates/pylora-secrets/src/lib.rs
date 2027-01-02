//! Secret provider implementations.
//!
//! Pylora has no password database: providers resolve
//! [`pylora_core::SecretRef`] URIs to zeroizing [`SecretString`] handles from
//! 1Password, Bitwarden, KeePassXC, `pass`, the OS keychain, or the SSH agent.
//! Plaintext is never logged, formatted, or serialized.
//!
//! Every provider spawns its backing CLI through `Command` argv arrays with
//! stdin detached; no shell is involved, and secret values only ever travel
//! through pipes, never through `argv` or the environment.

mod bitwarden;
mod composite;
mod dashlane;
mod doppler;
mod infisical;
mod keepassxc;
mod keeper;
mod keychain;
mod onepassword;
mod pass;
mod protonpass;
mod ssh_agent;
#[cfg(all(test, unix))]
mod test_support;

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use pylora_core::SecretString;
use pylora_core::{CoreError, SecretProvider, SecretRef, ValidationError};
use zeroize::{Zeroize, Zeroizing};

pub use bitwarden::BitwardenProvider;
pub use composite::CompositeSecretProvider;
pub use dashlane::DashlaneProvider;
pub use doppler::DopplerProvider;
pub use infisical::InfisicalProvider;
pub use keepassxc::KeePassXcProvider;
pub use keeper::KeeperProvider;
pub use keychain::KeychainProvider;
pub use onepassword::OnePasswordProvider;
pub use pass::PassProvider;
pub use protonpass::ProtonPassProvider;
pub use ssh_agent::SshAgentProvider;

/// Non-secret metadata for one item discoverable in a password manager.
///
/// Catalog listings never carry secret material: providers return only names
/// and references, so a picker can render them without touching a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretCatalogItem {
    /// Provider scheme (`"op"`, `"bw"`, `"pass"`, `"ssh-agent"`, etc.).
    pub scheme: &'static str,
    /// Optional vault / folder / group label (e.g. 1Password vault name).
    pub vault: Option<String>,
    /// Human-readable item name/title.
    pub name: String,
    /// Base path before the attribute suffix (e.g. `"Private/Prod Bastion"` for `op`,
    /// `"Prod Bastion"` for `bw`, `"work/prod-ssh"` for `pass`).
    pub reference_base: String,
}

/// Structured, user-facing explanation for a failed secret resolution.
///
/// The summary is short enough for a status bar; the details carry the
/// provider, scheme, underlying error and an actionable suggestion. Neither
/// field ever includes a secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretResolutionError {
    pub provider_name: &'static str,
    pub summary: String,
    pub details: String,
    pub suggestion: &'static str,
}

/// Human-readable name for a secret-reference URI scheme.
#[must_use]
pub fn provider_display_name(scheme: &str) -> &'static str {
    match scheme {
        "op" => "1Password",
        "bw" => "Bitwarden",
        "keychain" => "OS Keychain",
        "keepassxc" => "KeePassXC",
        "dashlane" => "Dashlane",
        "doppler" => "Doppler",
        "infisical" => "Infisical",
        "keeper" => "Keeper",
        "pass" => "pass",
        "protonpass" => "Proton Pass",
        "ssh-agent" => "SSH Agent",
        _ => "Secret provider",
    }
}

/// Concise, actionable hint for fixing a failed resolution with `scheme`.
#[must_use]
pub fn provider_suggestion(scheme: &str) -> &'static str {
    match scheme {
        "op" => {
            "Make sure the 1Password CLI is installed and signed in: enable Settings → Developer → Integrate with 1Password CLI in the 1Password app or run 'op signin', then verify the vault and item path."
        }
        "bw" => {
            "Make sure the Bitwarden CLI is installed and unlocked (run 'bw login' or 'bw unlock') and verify the vault and item path."
        }
        "keychain" => {
            "Make sure the OS keychain is unlocked and the entry exists in your login keychain or Secret Service."
        }
        "keepassxc" => {
            "Make sure KeePassXC is installed and its database is unlocked (or configure keepassxc-cli) and verify the entry path."
        }
        "dashlane" => {
            "Make sure the Dashlane CLI is installed and signed in (run 'dcli sync') and verify the vault and item path."
        }
        "doppler" => {
            "Make sure the Doppler CLI is installed and signed in (run 'doppler login') and verify the project, config and secret name."
        }
        "infisical" => {
            "Make sure the Infisical CLI is installed and signed in (run 'infisical login') and verify the project, environment, path and secret name."
        }
        "keeper" => {
            "Make sure the Keeper CLI is installed and signed in and verify the record path."
        }
        "pass" => {
            "Make sure 'pass' is installed and the password store is initialized and contains the requested entry."
        }
        "protonpass" => {
            "Make sure the Proton Pass CLI is installed and signed in and verify the vault and item path."
        }
        "ssh-agent" => {
            "Make sure 'ssh-agent' is running with your key loaded (run 'ssh-add -l') and verify the key reference."
        }
        _ => {
            "Make sure the secret provider for this scheme is installed, configured and unlocked, and verify the secret reference."
        }
    }
}

/// Turn a provider resolution failure into a concise summary and full detail
/// breakdown suitable for UI notifications.
#[must_use]
pub fn format_secret_resolution_error(scheme: &str, error: &CoreError) -> SecretResolutionError {
    let provider_name = provider_display_name(scheme);
    let suggestion = provider_suggestion(scheme);
    let summary = match error {
        CoreError::SecretNotFound { .. } => {
            format!("{provider_name} couldn't find the secret (are you signed in?)")
        }
        CoreError::Adapter(message) => {
            let lowercase = message.to_ascii_lowercase();
            if lowercase.contains("not installed") {
                format!("{provider_name} CLI is not installed")
            } else if lowercase.contains("locked") || lowercase.contains("signed in") {
                format!("{provider_name} is locked or not signed in")
            } else {
                format!("{provider_name} couldn't resolve secret")
            }
        }
        _ => format!("{provider_name} couldn't resolve secret"),
    };
    let details = format!(
        "Provider: {provider_name} ({scheme}://)\nError: cannot resolve the {scheme} secret reference: {error}\nSuggestion: {suggestion}"
    );
    SecretResolutionError {
        provider_name,
        summary,
        details,
        suggestion,
    }
}

/// Health of an external secret-provider backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderStatus {
    /// The backend is reachable and unlocked.
    Connected {
        /// Human-readable detail safe to show in the UI (never a secret).
        detail: String,
    },
    /// The backend exists but needs the user to unlock or sign in first.
    Locked,
    /// The provider's CLI binary is not installed.
    CliMissing {
        /// Binary name that was looked up on `PATH`.
        binary: String,
    },
    /// The backend is installed but unusable right now.
    Unavailable(String),
}

/// In-memory provider for tests and headless wiring.
///
/// The `Debug` impl reports only a count, never secret values.
#[derive(Default)]
pub struct MemoryMockProvider {
    entries: BTreeMap<String, SecretString>,
}

impl MemoryMockProvider {
    /// Create an empty provider.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind `value` to the URI form of `secret_ref`.
    pub fn insert(&mut self, secret_ref: SecretRef, value: SecretString) {
        self.entries.insert(secret_ref.as_uri(), value);
    }
}

impl fmt::Debug for MemoryMockProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryMockProvider")
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

impl SecretProvider for MemoryMockProvider {
    fn scheme(&self) -> &'static str {
        "memory"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        let reference = secret_ref.as_uri();
        self.entries
            .get(&reference)
            .cloned()
            .ok_or(CoreError::SecretNotFound { reference })
    }
}

/// Per-stream cap on captured CLI output (16 MiB).
const MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Timeout for short provider status/probe subprocesses.
pub(crate) const STATUS_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for provider catalog listings and secret resolution subprocesses.
pub(crate) const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);

/// Retry `operation` while it fails with
/// [`io::ErrorKind::ExecutableFileBusy`] (`ETXTBSY`), up to 5 retries with
/// `10ms * attempt` backoff.
///
/// On Linux a parallel thread's `fork()` can briefly inherit a write handle
/// to an executable being written (e.g. a test mock CLI), so `execve` fails
/// with `ETXTBSY` for a few milliseconds even after an atomic rename. The
/// busy handle is transient, so a short retry absorbs it; every other error
/// is returned immediately.
fn retry_executable_busy<T>(mut operation: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    const MAX_RETRIES: u32 = 5;
    let mut attempt = 0;
    loop {
        match operation() {
            Ok(value) => return Ok(value),
            Err(error)
                if error.kind() == io::ErrorKind::ExecutableFileBusy && attempt < MAX_RETRIES =>
            {
                attempt += 1;
                thread::sleep(Duration::from_millis(10 * u64::from(attempt)));
            }
            Err(error) => return Err(error),
        }
    }
}

/// Run `cmd` with detached stdin and piped stdout/stderr, bounded by `timeout`.
///
/// Spawns retry briefly on [`io::ErrorKind::ExecutableFileBusy`] (`ETXTBSY`),
/// see [`retry_executable_busy`]. Stdout and stderr are drained on two
/// short-lived reader threads (each capped at [`MAX_OUTPUT_BYTES`]) so a CLI
/// emitting more than a pipe buffer can never deadlock against a parent that
/// is only polling `try_wait`. On timeout the child is killed and reaped and a
/// [`io::ErrorKind::TimedOut`] error with a secret-free message is returned
/// immediately (reader threads report over channels and are bounded by the
/// same deadline, never joined unconditionally, so a grandchild holding a pipe
/// open cannot hang the launch or GUI provider probe): provider CLIs that
/// block on an interactive sign-in prompt are reported rather than hanging.
pub(crate) fn run_with_timeout(cmd: &mut Command, timeout: Duration) -> Result<Output, io::Error> {
    cmd.env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = retry_executable_busy(|| cmd.spawn())?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other("secret provider stdout was not piped"));
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other("secret provider stderr was not piped"));
    };
    let (stdout_tx, stdout_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buffer = Vec::new();
        let result = stdout_pipe
            .take(MAX_OUTPUT_BYTES)
            .read_to_end(&mut buffer)
            .map(|_| buffer);
        let _ = stdout_tx.send(result);
    });
    let (stderr_tx, stderr_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buffer = Vec::new();
        let result = stderr_pipe
            .take(MAX_OUTPUT_BYTES)
            .read_to_end(&mut buffer)
            .map(|_| buffer);
        let _ = stderr_tx.send(result);
    });

    let started = Instant::now();
    let deadline = started.checked_add(timeout).unwrap_or(started);
    let timeout_error = || {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "secret provider CLI timed out (check if it is waiting for sign-in)",
        )
    };
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        let now = Instant::now();
        if now >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(timeout_error());
        }
        thread::sleep(
            deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(15)),
        );
    };

    let stdout = receive_reader(stdout_rx, deadline, "stdout", &timeout_error)?;
    let stderr = receive_reader(stderr_rx, deadline, "stderr", &timeout_error)?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Collect one reader thread's result before `deadline`, without joining the
/// thread (which can block forever when a grandchild inherits the pipe).
fn receive_reader(
    receiver: mpsc::Receiver<io::Result<Vec<u8>>>,
    deadline: Instant,
    stream: &'static str,
    timeout_error: &impl Fn() -> io::Error,
) -> Result<Vec<u8>, io::Error> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    match receiver.recv_timeout(remaining) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => Err(timeout_error()),
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::other(format!(
            "secret provider {stream} reader failed"
        ))),
    }
}

/// Split a provider path into `/`-separated segments, rejecting the shapes a
/// CLI could misread as an option: an empty path, an empty segment, a segment
/// starting with `-`, or any control character. The check runs again at the
/// provider boundary even though [`SecretRef::parse`] already rejects control
/// characters, because the enum variants are constructible directly in Rust.
pub(crate) fn split_validated_path(path: &str) -> Result<Vec<&str>, CoreError> {
    if path.is_empty()
        || path.chars().any(|ch| ch.is_control())
        || path
            .split('/')
            .any(|segment| segment.is_empty() || segment.starts_with('-'))
    {
        return Err(CoreError::Validation(ValidationError::InvalidSecretRef));
    }
    Ok(path.split('/').collect())
}

/// Wrap CLI stdout in a [`SecretString`], stripping the trailing line break.
///
/// The intermediate buffer is zeroized on drop, invalid UTF-8 is reported
/// without echoing any of the captured bytes, and an empty value is an error
/// rather than a silent empty password.
pub(crate) fn secret_from_stdout(stdout: Vec<u8>) -> Result<SecretString, CoreError> {
    let mut payload = Zeroizing::new(String::from_utf8(stdout).map_err(|error| {
        let mut bytes = error.into_bytes();
        bytes.zeroize();
        CoreError::Adapter("secret provider returned non-UTF-8 output".to_owned())
    })?);
    let trimmed = payload.trim_end_matches(['\r', '\n']).len();
    payload.truncate(trimmed);
    if payload.is_empty() {
        return Err(CoreError::Adapter(
            "secret provider returned an empty value".to_owned(),
        ));
    }
    Ok(SecretString::from(payload.as_str()))
}

#[cfg(test)]
mod tests {
    use pylora_core::ExposeSecret;

    use super::*;

    fn secret(value: &str) -> SecretString {
        SecretString::from(value.to_owned())
    }

    #[test]
    fn resolves_op_reference_without_exposing_plaintext_in_debug() {
        let reference = SecretRef::parse("op://vault/item/password").expect("parse ref");
        let mut provider = MemoryMockProvider::new();
        provider.insert(reference.clone(), secret("hunter2"));

        let resolved = provider.resolve(&reference).expect("resolve");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert!(!format!("{provider:?}").contains("hunter2"));
    }

    #[test]
    fn reports_unknown_reference() {
        let reference = SecretRef::parse("op://vault/missing").expect("parse ref");
        let error = MemoryMockProvider::new()
            .resolve(&reference)
            .expect_err("missing secret");
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
    }

    #[test]
    fn maps_provider_display_names_and_suggestions() {
        for (scheme, expected) in [
            ("op", "1Password"),
            ("bw", "Bitwarden"),
            ("keychain", "OS Keychain"),
            ("keepassxc", "KeePassXC"),
            ("dashlane", "Dashlane"),
            ("doppler", "Doppler"),
            ("infisical", "Infisical"),
            ("keeper", "Keeper"),
            ("pass", "pass"),
            ("protonpass", "Proton Pass"),
            ("ssh-agent", "SSH Agent"),
            ("unknown", "Secret provider"),
        ] {
            assert_eq!(provider_display_name(scheme), expected);
            assert!(!provider_suggestion(scheme).is_empty());
        }
    }

    #[test]
    fn formats_secret_resolution_errors_by_failure_kind() {
        let missing = CoreError::SecretNotFound {
            reference: "op://vault/item".to_owned(),
        };
        let formatted = format_secret_resolution_error("op", &missing);
        assert_eq!(formatted.provider_name, "1Password");
        assert_eq!(
            formatted.summary,
            "1Password couldn't find the secret (are you signed in?)"
        );
        assert_eq!(formatted.suggestion, provider_suggestion("op"));
        assert_eq!(
            formatted.details,
            format!(
                "Provider: 1Password (op://)\nError: cannot resolve the op secret reference: {missing}\nSuggestion: {}",
                provider_suggestion("op")
            )
        );
        assert!(!formatted.details.contains("hunter2"));

        let missing_cli = CoreError::Adapter("'bw' CLI is not installed".to_owned());
        assert_eq!(
            format_secret_resolution_error("bw", &missing_cli).summary,
            "Bitwarden CLI is not installed"
        );

        let locked = CoreError::Adapter("Keyring is Locked".to_owned());
        assert_eq!(
            format_secret_resolution_error("keychain", &locked).summary,
            "OS Keychain is locked or not signed in"
        );

        let signed_out = CoreError::Adapter("You are not Signed In".to_owned());
        assert_eq!(
            format_secret_resolution_error("doppler", &signed_out).summary,
            "Doppler is locked or not signed in"
        );

        let generic = CoreError::Adapter("unexpected cli failure".to_owned());
        assert_eq!(
            format_secret_resolution_error("pass", &generic).summary,
            "pass couldn't resolve secret"
        );

        let unsupported = CoreError::UnsupportedSecretScheme {
            scheme: "mystery".to_owned(),
        };
        let fallback = format_secret_resolution_error("mystery", &unsupported);
        assert_eq!(fallback.provider_name, "Secret provider");
        assert_eq!(fallback.summary, "Secret provider couldn't resolve secret");
    }

    #[test]
    fn providers_advertise_their_scheme() {
        assert_eq!(OnePasswordProvider::default().scheme(), "op");
        assert_eq!(KeychainProvider::default().scheme(), "keychain");
        assert_eq!(SshAgentProvider::default().scheme(), "ssh-agent");
        assert_eq!(BitwardenProvider::default().scheme(), "bw");
        assert_eq!(KeePassXcProvider::default().scheme(), "keepassxc");
        assert_eq!(PassProvider::default().scheme(), "pass");
        assert_eq!(KeeperProvider::default().scheme(), "keeper");
        assert_eq!(ProtonPassProvider::default().scheme(), "protonpass");
        assert_eq!(DashlaneProvider::default().scheme(), "dashlane");
        assert_eq!(DopplerProvider::default().scheme(), "doppler");
        assert_eq!(InfisicalProvider::default().scheme(), "infisical");
        assert_eq!(CompositeSecretProvider::new().scheme(), "composite");
        assert_eq!(MemoryMockProvider::new().scheme(), "memory");
    }

    #[test]
    fn trims_one_trailing_line_break_from_stdout() {
        let resolved = secret_from_stdout(b"hunter2\n".to_vec()).expect("secret");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
    }

    #[cfg(unix)]
    #[test]
    fn run_with_timeout_kills_a_hanging_command() {
        let mut cmd = Command::new("sleep");
        cmd.arg("30");
        let started = Instant::now();
        let error =
            run_with_timeout(&mut cmd, Duration::from_millis(120)).expect_err("must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "timeout took {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_with_timeout_kills_a_hanging_mock_cli_script() {
        let temp = test_support::TempDir::new("timeout-script");
        let script = test_support::mock_cli(temp.path(), "hang", "exec sleep 30\n");
        let mut cmd = Command::new(script);
        let started = Instant::now();
        let error =
            run_with_timeout(&mut cmd, Duration::from_millis(120)).expect_err("must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "timeout took {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_with_timeout_does_not_hang_on_grandchild_holding_pipes() {
        let temp = test_support::TempDir::new("grandchild-pipe");
        let script = test_support::mock_cli(temp.path(), "grandchild", "sleep 5 &\nexit 0\n");
        let mut cmd = Command::new(script);
        let started = Instant::now();
        let error =
            run_with_timeout(&mut cmd, Duration::from_millis(120)).expect_err("must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout took {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_with_timeout_drains_large_output_without_deadlock() {
        // ~400 KiB across both pipes exceeds any pipe buffer: a parent that
        // only polls `try_wait` would deadlock once the child blocks on write.
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            "head -c 200000 /dev/zero | tr '\\0' 'a'; head -c 200000 /dev/zero | tr '\\0' 'b' >&2",
        ]);
        let output = run_with_timeout(&mut cmd, Duration::from_secs(10)).expect("run");
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 200_000);
        assert_eq!(output.stderr.len(), 200_000);
    }

    #[test]
    fn rejects_empty_or_non_utf8_stdout() {
        assert!(secret_from_stdout(Vec::new()).is_err());
        assert!(secret_from_stdout(vec![0xff, 0xfe]).is_err());
    }
}
