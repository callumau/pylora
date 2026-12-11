//! Vendor-agnostic password auto-login handoffs.
//!
//! Every secret arrives here as a [`SecretString`] resolved by any
//! [`pylora_core::SecretProvider`] backend (`op://`, `keychain://`,
//! `ssh-agent://`, ...) and leaves through a channel the client already
//! supports: a piped stdin, a one-shot `SSH_ASKPASS` socket, or a `0600`
//! password file for TigerVNC. Plaintext never enters `argv`, the environment,
//! or a long-lived file, and the VNC file holds only `vncpasswd`-obfuscated
//! bytes.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use pylora_core::{CoreError, LaunchSpec};
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret, SecretString};

/// FreeRDP argv flag that reads the password from piped stdin.
pub const RDP_FROM_STDIN_ARG: &str = "/from-stdin";

/// vncviewer argv flag pointing at a password file.
const VNC_PASSWORD_FILE_FLAG: &str = "-passwd";

/// TigerVNC helper that turns a plaintext password into the 8-byte obfuscated
/// format `vncviewer -passwd` expects.
const VNCPASSWD_BINARY: &str = "vncpasswd";

/// Temp-file prefix kept short so the path stays well inside platform limits.
const VNC_PASSWD_PREFIX: &str = "pylora-vnc-";

/// How long a VNC password file survives after the viewer was spawned.
const VNC_PASSWD_LIFETIME: Duration = Duration::from_millis(500);

/// How long an unused askpass handoff stays reachable before it is reaped.
#[cfg(unix)]
const ASKPASS_LIFETIME: Duration = Duration::from_secs(30);

/// Tell an RDP client to read the password from piped stdin (once).
pub fn enable_rdp_stdin_password(spec: &mut LaunchSpec) {
    if !spec.args.iter().any(|arg| arg == RDP_FROM_STDIN_ARG) {
        spec.args.push(RDP_FROM_STDIN_ARG.to_owned());
    }
}

/// Spawn `spec` and hand `secret` to it over a piped stdin, then close it.
///
/// `xfreerdp3 /from-stdin` (and any client that reads a password from stdin)
/// receives the newline-terminated secret without it ever reaching `argv`, the
/// environment, or disk. The child sees EOF as soon as the secret is written.
///
/// `/from-stdin` is only safe with an explicit `/u:` target: FreeRDP prompts
/// for the username first when it is missing, so piped stdin would be consumed
/// as the username and the password would never reach the authentication step.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] for an empty program, an unsafe
/// `/from-stdin` handoff without `/u:`, a spawn failure, or a failed stdin
/// handoff (the child is then killed).
pub fn spawn_with_stdin_secret(
    spec: &LaunchSpec,
    secret: &SecretString,
) -> Result<Child, CoreError> {
    if spec.program.is_empty() {
        return Err(CoreError::Adapter(
            "launch spec has no program to spawn".to_owned(),
        ));
    }
    if spec.args.iter().any(|arg| arg == RDP_FROM_STDIN_ARG)
        && !spec.args.iter().any(|arg| arg.starts_with("/u:"))
    {
        return Err(CoreError::Adapter(
            "RDP password auto-login requires a username (/u:) so stdin is never read as the username"
                .to_owned(),
        ));
    }

    let mut child = Command::new(&spec.program)
        .args(&spec.args)
        .envs(&spec.env)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|error| {
            CoreError::Adapter(format!("failed to spawn '{}': {error}", spec.program))
        })?;

    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        return Err(CoreError::Adapter(format!(
            "failed to open a stdin pipe for '{}'",
            spec.program
        )));
    };

    let mut payload = Zeroizing::new(secret.expose_secret().as_bytes().to_vec());
    payload.push(b'\n');
    let handed = stdin.write_all(&payload).and_then(|()| stdin.flush());
    // Closing stdin sends EOF; the zeroizing payload is wiped on drop.
    drop(stdin);
    drop(payload);

    if let Err(error) = handed {
        let _ = child.kill();
        let _ = child.wait();
        return Err(CoreError::Adapter(format!(
            "failed to hand the secret to '{}' over stdin: {error}",
            spec.program
        )));
    }
    Ok(child)
}

/// One-shot `SSH_ASKPASS` server started for a single SSH login.
///
/// Dropping the handle does **not** cancel the handoff: the helper connects
/// after the launch call has already returned, so the serving thread is
/// detached and reaps itself when unused.
pub struct AskpassHandle {
    #[cfg(unix)]
    thread: Option<std::thread::JoinHandle<()>>,
}

impl AskpassHandle {
    /// Wait for the one-shot handoff to finish.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the serving thread panicked.
    #[cfg(unix)]
    pub fn wait(mut self) -> Result<(), CoreError> {
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        thread
            .join()
            .map_err(|_| CoreError::Adapter("askpass handoff thread panicked".to_owned()))
    }
}

/// Attach a one-shot `SSH_ASKPASS` handoff for `secret` to `spec`.
///
/// `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=force` and the server's socket/token
/// variables are added to `spec.env`; the secret itself only ever travels over
/// the private Unix socket when OpenSSH invokes `pylora askpass`.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] when the server socket cannot be created or
/// `pylora_bin` is not a UTF-8 path.
#[cfg(unix)]
pub fn attach_ssh_askpass(
    spec: &mut LaunchSpec,
    secret: SecretString,
    pylora_bin: &Path,
) -> Result<AskpassHandle, CoreError> {
    let mut server = crate::askpass::AskpassServer::new(secret)?;
    spec.env.extend(server.env(pylora_bin)?);

    let thread = std::thread::spawn(move || {
        // A handoff nobody asks for must not keep its socket — and the secret in
        // memory — alive for the whole session, so a reaper unblocks `accept`.
        let socket = server.socket_path().to_path_buf();
        std::thread::spawn(move || {
            std::thread::sleep(ASKPASS_LIFETIME);
            let _ = std::os::unix::net::UnixStream::connect(&socket);
        });
        let _ = server.serve_once();
    });

    Ok(AskpassHandle {
        thread: Some(thread),
    })
}

/// SSH askpass needs a Unix local socket, which this platform does not provide.
///
/// # Errors
///
/// Always returns [`CoreError::Adapter`].
#[cfg(not(unix))]
pub fn attach_ssh_askpass(
    spec: &mut LaunchSpec,
    secret: SecretString,
    pylora_bin: &Path,
) -> Result<AskpassHandle, CoreError> {
    let _ = (spec, secret, pylora_bin);
    Err(CoreError::Adapter(
        "SSH askpass auto-login is only supported on Unix platforms".to_owned(),
    ))
}

/// Turn `secret` into the 8-byte obfuscated password `vncviewer -passwd` reads.
///
/// The plaintext only ever travels over `vncpasswd -f` stdin; the returned
/// buffer is what a `0600` password file may contain, so raw plaintext never
/// touches disk.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] when `vncpasswd_bin` is not installed, exits
/// unsuccessfully, or produces no obfuscated bytes.
pub fn obfuscate_vnc_password(
    secret: &SecretString,
    vncpasswd_bin: &str,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut child = Command::new(vncpasswd_bin)
        .arg("-f")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| {
            CoreError::Adapter(format!(
                "'{vncpasswd_bin}' is required to obfuscate a VNC password but could not be \
                 started: {error}"
            ))
        })?;

    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(CoreError::Adapter(format!(
            "failed to open a stdin pipe for '{vncpasswd_bin}'"
        )));
    };

    let mut payload = Zeroizing::new(secret.expose_secret().as_bytes().to_vec());
    payload.push(b'\n');
    let handed = stdin.write_all(&payload).and_then(|()| stdin.flush());
    // EOF marks the password complete; the zeroizing payload is wiped on drop.
    drop(stdin);
    drop(payload);

    if let Err(error) = handed {
        let _ = child.kill();
        let _ = child.wait();
        return Err(CoreError::Adapter(format!(
            "failed to hand the VNC password to '{vncpasswd_bin}' over stdin: {error}"
        )));
    }

    let output = child.wait_with_output().map_err(|error| {
        CoreError::Adapter(format!("failed to read '{vncpasswd_bin}' output: {error}"))
    })?;
    if !output.status.success() {
        return Err(CoreError::Adapter(format!(
            "'{vncpasswd_bin}' failed with {}; install TigerVNC's vncpasswd to use VNC \
             password auto-login",
            output.status
        )));
    }
    if output.stdout.is_empty() {
        return Err(CoreError::Adapter(format!(
            "'{vncpasswd_bin}' produced no obfuscated password bytes"
        )));
    }
    Ok(Zeroizing::new(output.stdout))
}

/// Spawn a TigerVNC viewer with the obfuscated password in a `0600` file.
///
/// The password is obfuscated with `vncpasswd -f` first, because TigerVNC
/// expects that format and reads raw plaintext as a wrong password.
/// `-passwd <file>` is prepended to the validated viewer argv, and the file is
/// wiped and unlinked shortly after the spawn.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] when the client has no password-file handoff,
/// `vncpasswd` is unavailable, the temp file cannot be written, or the spawn
/// fails.
pub fn spawn_vnc_with_secret(spec: &LaunchSpec, secret: &SecretString) -> Result<Child, CoreError> {
    if !accepts_password_file(&spec.program) {
        return Err(CoreError::Adapter(format!(
            "'{}' has no supported VNC password-file handoff",
            spec.program
        )));
    }

    let vncpasswd_bin = vncpasswd_binary(&spec.program);
    let Some(vncpasswd_bin) = vncpasswd_bin.to_str() else {
        return Err(CoreError::Adapter(format!(
            "vncpasswd path '{}' is not valid UTF-8",
            vncpasswd_bin.display()
        )));
    };
    let obfuscated = obfuscate_vnc_password(secret, vncpasswd_bin)?;

    let path = write_private_secret_file(&obfuscated)?;
    let Some(file_arg) = path.to_str().map(str::to_owned) else {
        wipe_and_unlink(&path);
        return Err(CoreError::Adapter(format!(
            "temp password path '{}' is not valid UTF-8",
            path.display()
        )));
    };
    let mut args = vec![VNC_PASSWORD_FILE_FLAG.to_owned(), file_arg];
    args.extend(spec.args.iter().cloned());

    match Command::new(&spec.program)
        .args(&args)
        .envs(&spec.env)
        .spawn()
    {
        Ok(child) => {
            schedule_wipe(path);
            Ok(child)
        }
        Err(error) => {
            wipe_and_unlink(&path);
            Err(CoreError::Adapter(format!(
                "failed to spawn '{}': {error}",
                spec.program
            )))
        }
    }
}

/// Locate the `vncpasswd` that belongs to the viewer.
///
/// A viewer given by path (e.g. `/usr/bin/vncviewer`) uses the `vncpasswd`
/// installed next to it, so a bundled TigerVNC never mixes helper versions; a
/// bare viewer name is resolved from `PATH` like the viewer itself.
fn vncpasswd_binary(program: &str) -> PathBuf {
    let path = Path::new(program);
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(VNCPASSWD_BINARY),
        _ => PathBuf::from(VNCPASSWD_BINARY),
    }
}

/// True for TigerVNC-family viewers, the only clients whose password file
/// (`-passwd`) is used here.
fn accepts_password_file(program: &str) -> bool {
    let Some(stem) = Path::new(program)
        .file_stem()
        .and_then(|stem| stem.to_str())
    else {
        return false;
    };
    let stem = stem.to_ascii_lowercase();
    stem.contains("vncviewer") || stem.contains("tigervnc")
}

/// Write already-obfuscated password bytes to a new `0600` file under the
/// system temp directory.
fn write_private_secret_file(payload: &[u8]) -> Result<PathBuf, CoreError> {
    let path = std::env::temp_dir().join(format!(
        "{VNC_PASSWD_PREFIX}{}-{}.passwd",
        std::process::id(),
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    ));

    let mut file = create_private_file(&path)?;
    let written = file.write_all(payload).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written {
        wipe_and_unlink(&path);
        return Err(CoreError::Adapter(format!(
            "failed to write VNC password file '{}': {error}",
            path.display()
        )));
    }
    Ok(path)
}

/// Create `path` owner-only (`0600`).
#[cfg(unix)]
fn create_private_file(path: &Path) -> Result<fs::File, CoreError> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| {
            CoreError::Adapter(format!(
                "failed to create VNC password file '{}': {error}",
                path.display()
            ))
        })
}

/// Create `path`, relying on the platform's default ACLs (no Unix modes).
#[cfg(not(unix))]
fn create_private_file(path: &Path) -> Result<fs::File, CoreError> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| {
            CoreError::Adapter(format!(
                "failed to create VNC password file '{}': {error}",
                path.display()
            ))
        })
}

/// Wipe a VNC password file on a detached short-lived thread.
fn schedule_wipe(path: PathBuf) {
    std::thread::spawn(move || {
        std::thread::sleep(VNC_PASSWD_LIFETIME);
        wipe_and_unlink(&path);
    });
}

/// Overwrite `path` with zeros, then unlink it.
fn wipe_and_unlink(path: &Path) {
    if let Ok(metadata) = fs::metadata(path) {
        let len = usize::try_from(metadata.len()).unwrap_or(0);
        if len > 0 {
            let zeros = Zeroizing::new(vec![0u8; len]);
            if let Ok(mut file) = fs::OpenOptions::new().write(true).open(path) {
                let _ = file.write_all(&zeros).and_then(|()| file.sync_all());
            }
        }
    }
    let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    #[cfg(unix)]
    use std::sync::Mutex;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// Serializes mock-script write + exec in this test binary.
    ///
    /// On Linux a `fork` in another test thread inherits a just-opened write
    /// handle to a script, which makes executing it fail with
    /// `Text file busy (os error 26)`.
    #[cfg(unix)]
    static VNC_SCRIPT_LOCK: Mutex<()> = Mutex::new(());

    /// Distinguishes the mock directories of tests running in one process.
    #[cfg(unix)]
    static VNC_TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    #[cfg(unix)]
    fn vnc_test_lock() -> std::sync::MutexGuard<'static, ()> {
        VNC_SCRIPT_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A fresh mock directory unique to this test run.
    #[cfg(unix)]
    fn unique_vnc_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pylora-test-vnc-{label}-{}-{}",
            std::process::id(),
            VNC_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("stub dir");
        path
    }

    fn secret(value: &str) -> SecretString {
        SecretString::from(value.to_owned())
    }

    fn spec(program: &str, args: &[&str]) -> LaunchSpec {
        LaunchSpec {
            program: program.to_owned(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            env: BTreeMap::new(),
        }
    }

    #[test]
    fn refuses_to_spawn_an_empty_program() {
        let error =
            spawn_with_stdin_secret(&LaunchSpec::default(), &secret("hunter2")).expect_err("empty");
        assert!(matches!(error, CoreError::Adapter(message) if message.contains("no program")));
    }

    #[cfg(unix)]
    #[test]
    fn hands_the_secret_to_the_child_over_stdin() {
        let spec = spec("sh", &["-c", r#"read line; [ "$line" = "hunter2" ]"#]);
        let mut child = spawn_with_stdin_secret(&spec, &secret("hunter2")).expect("spawn");
        assert!(child.wait().expect("wait").success());
    }

    #[cfg(unix)]
    #[test]
    fn keeps_the_secret_out_of_argv_and_the_environment() {
        let mut original = spec(
            "pylora-does-not-exist",
            &["/v:example.com:3389", "/u:alice"],
        );
        enable_rdp_stdin_password(&mut original);
        let before = original.clone();

        let error = spawn_with_stdin_secret(&original, &secret("hunter2")).expect_err("no client");
        assert!(matches!(error, CoreError::Adapter(_)));
        assert!(!error.to_string().contains("hunter2"));
        // The handoff never rewrites the argv it was given.
        assert_eq!(original, before);
        assert!(!original.args.iter().any(|arg| arg.contains("hunter2")));
        assert!(original.env.is_empty());
    }

    #[test]
    fn rejects_rdp_stdin_password_without_a_username() {
        let spec = spec("xfreerdp3", &["/v:example.com:3389", RDP_FROM_STDIN_ARG]);
        let error = spawn_with_stdin_secret(&spec, &secret("hunter2")).expect_err("no username");
        assert!(
            matches!(&error, CoreError::Adapter(message) if message.contains("/u:")),
            "unexpected error: {error}"
        );
        assert!(!error.to_string().contains("hunter2"));
    }

    #[cfg(unix)]
    #[test]
    fn accepts_rdp_stdin_password_with_a_username() {
        let spec = spec(
            "sh",
            &[
                "-c",
                r#"read line; [ "$line" = "hunter2" ]"#,
                RDP_FROM_STDIN_ARG,
                "/u:alice",
            ],
        );
        let mut child = spawn_with_stdin_secret(&spec, &secret("hunter2")).expect("spawn");
        assert!(child.wait().expect("wait").success());
    }

    #[test]
    fn enables_the_free_rdp_stdin_flag_once() {
        let mut spec = spec("xfreerdp3", &["/v:example.com:3389"]);
        enable_rdp_stdin_password(&mut spec);
        enable_rdp_stdin_password(&mut spec);

        assert_eq!(
            spec.args,
            ["/v:example.com:3389", "/from-stdin"].map(str::to_owned)
        );
        assert_eq!(RDP_FROM_STDIN_ARG, "/from-stdin");
    }

    #[cfg(unix)]
    #[test]
    fn attaches_one_shot_askpass_env_and_serves_the_secret_once() {
        let mut spec = spec("ssh", &["--", "alice@example.com"]);
        let handle = attach_ssh_askpass(
            &mut spec,
            secret("hunter2"),
            Path::new("/opt/pylora/pylora"),
        )
        .expect("attach askpass");

        assert_eq!(
            spec.env.get("SSH_ASKPASS").map(String::as_str),
            Some("/opt/pylora/pylora")
        );
        assert_eq!(
            spec.env.get("SSH_ASKPASS_REQUIRE").map(String::as_str),
            Some("force")
        );
        assert!(!spec.env.values().any(|value| value.contains("hunter2")));
        assert!(!format!("{spec:?}").contains("hunter2"));

        let socket = PathBuf::from(spec.env.get("PYLORA_ASKPASS_SOCK").expect("socket"));
        let token = spec.env.get("PYLORA_ASKPASS_TOKEN").expect("token").clone();
        let fetched = crate::fetch_askpass_secret(&socket, &token).expect("fetch");
        assert_eq!(fetched.expose_secret(), "hunter2");
        handle.wait().expect("handoff finished");

        // One-shot: a second helper cannot reach the socket any more.
        assert!(crate::fetch_askpass_secret(&socket, &token).is_err());
    }

    #[test]
    fn rejects_vnc_clients_without_a_password_file_handoff() {
        let error = spawn_vnc_with_secret(&spec("remmina", &[]), &secret("hunter2"))
            .expect_err("unsupported client");
        assert!(matches!(&error, CoreError::Adapter(message) if message.contains("remmina")));
        assert!(!error.to_string().contains("hunter2"));
    }

    #[cfg(unix)]
    #[test]
    fn obfuscates_the_vnc_password_file_then_removes_it() {
        use std::os::unix::fs::PermissionsExt;

        let _serial = vnc_test_lock();
        let dir = unique_vnc_dir("viewer");
        let viewer = dir.join("vncviewer");
        let vncpasswd = dir.join("vncpasswd");
        let captured = dir.join("captured");
        fs::write(&viewer, "#!/bin/sh\ncp \"$2\" \"$PYLORA_TEST_CAPTURE\"\n").expect("viewer stub");
        // Mock `vncpasswd -f`: accepts the plaintext on stdin (proving the
        // handoff works) and answers with fixed obfuscated bytes.
        fs::write(
            &vncpasswd,
            "#!/bin/sh\nread -r password\n[ \"$password\" = \"hunter2\" ] || exit 1\nprintf 'OBFUSC8'\n",
        )
        .expect("vncpasswd stub");
        fs::set_permissions(&viewer, fs::Permissions::from_mode(0o700)).expect("chmod viewer");
        fs::set_permissions(&vncpasswd, fs::Permissions::from_mode(0o700)).expect("chmod helper");

        let mut spec = spec(&viewer.display().to_string(), &["--", "example.com:5900"]);
        spec.env.insert(
            "PYLORA_TEST_CAPTURE".to_owned(),
            captured.display().to_string(),
        );

        let mut child = spawn_vnc_with_secret(&spec, &secret("hunter2")).expect("spawn");
        assert!(child.wait().expect("wait").success());
        let written = fs::read(&captured).expect("captured");
        assert_eq!(written, b"OBFUSC8");
        assert!(!written.windows(7).any(|window| window == b"hunter2"));

        let mut leftover = vnc_password_files();
        for _ in 0..100 {
            if leftover.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            leftover = vnc_password_files();
        }
        assert!(
            leftover.is_empty(),
            "password file left behind: {leftover:?}"
        );

        fs::remove_dir_all(&dir).expect("cleanup stub dir");
    }

    #[cfg(unix)]
    #[test]
    fn reports_a_missing_vncpasswd_helper() {
        use std::os::unix::fs::PermissionsExt;

        let _serial = vnc_test_lock();
        let dir = unique_vnc_dir("no-vncpasswd");
        let viewer = dir.join("vncviewer");
        fs::write(&viewer, "#!/bin/sh\nexit 0\n").expect("viewer stub");
        fs::set_permissions(&viewer, fs::Permissions::from_mode(0o700)).expect("chmod viewer");

        let spec = spec(&viewer.display().to_string(), &["--", "example.com:5900"]);
        let error = spawn_vnc_with_secret(&spec, &secret("hunter2")).expect_err("no vncpasswd");
        assert!(
            matches!(&error, CoreError::Adapter(message) if message.contains("vncpasswd")),
            "unexpected error: {error}"
        );
        assert!(!error.to_string().contains("hunter2"));

        fs::remove_dir_all(&dir).expect("cleanup stub dir");
    }

    /// VNC password files this test binary created and did not remove yet.
    #[cfg(unix)]
    fn vnc_password_files() -> Vec<PathBuf> {
        fs::read_dir(std::env::temp_dir())
            .expect("temp dir")
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                let name = path.file_name()?.to_str()?;
                (path.is_file() && name.starts_with(VNC_PASSWD_PREFIX)).then_some(path)
            })
            .collect()
    }
}
