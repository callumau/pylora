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
use pylora_core::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

/// FreeRDP argv flag that reads the password from piped stdin.
pub const RDP_FROM_STDIN_ARG: &str = "/from-stdin";

/// `pylora exec` / `pylora record` flag naming a one-shot askpass handoff file.
pub const ASKPASS_HANDOFF_FLAG: &str = "--askpass-handoff";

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
        .env_remove("PYLORA_VAULT_PASSPHRASE")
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

    let secret_bytes = secret.expose_secret().as_bytes();
    let mut payload = Zeroizing::new(Vec::with_capacity(secret_bytes.len() + 1));
    payload.extend_from_slice(secret_bytes);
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
/// The socket and its one-time token reach `ssh` through the wrapper's argv, not
/// through `spec.env`: a spec already running under `pylora record` / `pylora
/// exec` gets `--askpass-handoff <file>` inserted before its `--` terminator,
/// and a raw client is wrapped in `pylora exec --hold-on-error`. The wrapper
/// consumes the `0600` file, wipes and unlinks it, and attaches
/// `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=force` and the socket/token variables to
/// `ssh` only. Keeping the variables out of `spec.env` lets every terminal reuse
/// an existing window (`ghostty +new-tab`, `wezterm cli spawn`), because those
/// IPC paths run the command inside the terminal daemon and drop our
/// environment. The secret itself only ever travels over the private Unix
/// socket when OpenSSH invokes `pylora askpass`.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] when the server socket or the handoff file
/// cannot be created, or when `pylora_bin` is not a UTF-8 path.
#[cfg(unix)]
pub fn attach_ssh_askpass(
    spec: &mut LaunchSpec,
    secret: SecretString,
    pylora_bin: &Path,
) -> Result<AskpassHandle, CoreError> {
    attach_ssh_askpass_inner(
        spec,
        secret,
        crate::askpass::AskpassExpectation::Any,
        pylora_bin,
    )
}

/// Attach a one-shot `SSH_ASKPASS` handoff for `secret` to an owned `spec`,
/// returning the updated spec and the detached serving handle.
///
/// The [`crate::askpass::AskpassExpectation`] restricts which OpenSSH prompt
/// (target password vs. key passphrase) the secret may answer. When `spec`
/// already runs a `pylora record` / `pylora exec` wrapper its program is the
/// helper binary; a raw spec is wrapped with the current executable.
///
/// # Errors
///
/// Returns [`CoreError::Adapter`] when the server socket or handoff file
/// cannot be created, or the helper binary path is not valid UTF-8.
#[cfg(unix)]
pub fn attach_ssh_askpass_with_expectation(
    spec: LaunchSpec,
    secret: SecretString,
    expectation: crate::askpass::AskpassExpectation,
) -> Result<(LaunchSpec, AskpassHandle), CoreError> {
    let pylora_bin = if is_pylora_wrapper(&spec) {
        PathBuf::from(&spec.program)
    } else {
        std::env::current_exe().map_err(|error| {
            CoreError::Adapter(format!(
                "failed to locate the pylora helper binary: {error}"
            ))
        })?
    };
    let mut spec = spec;
    let handle = attach_ssh_askpass_inner(&mut spec, secret, expectation, &pylora_bin)?;
    Ok((spec, handle))
}

#[cfg(unix)]
fn attach_ssh_askpass_inner(
    spec: &mut LaunchSpec,
    secret: SecretString,
    expectation: crate::askpass::AskpassExpectation,
    pylora_bin: &Path,
) -> Result<AskpassHandle, CoreError> {
    // Pin the authentication methods `ssh` may use *before* the handoff is
    // attached, so a malicious server cannot spoof a keyboard-interactive
    // prompt (or fall back to password auth for a key passphrase) and
    // harvest the secret through the askpass socket.
    insert_ssh_auth_hardening(spec, &expectation);
    let mut server = crate::askpass::AskpassServer::with_expectation(secret, expectation)?;
    let handoff = server.write_handoff_file(pylora_bin)?;
    attach_handoff_arg(spec, pylora_bin, &handoff)?;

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

/// SSH `-o` options that restrict which auth prompts may reach the askpass
/// socket for `expectation`.
#[cfg(unix)]
fn ssh_auth_hardening_options(expectation: &crate::askpass::AskpassExpectation) -> Vec<String> {
    let mut options = vec![
        "-o".to_owned(),
        "KbdInteractiveAuthentication=no".to_owned(),
    ];
    match expectation {
        crate::askpass::AskpassExpectation::KeyPassphrase { .. } => {
            options.push("-o".to_owned());
            options.push("PasswordAuthentication=no".to_owned());
        }
        crate::askpass::AskpassExpectation::TargetPassword { .. } => {
            options.push("-o".to_owned());
            options.push("PreferredAuthentications=password".to_owned());
        }
        crate::askpass::AskpassExpectation::Any => {}
    }
    options
}

/// Whether `args` already carries `-o <option>` (or `-o<option>`) as an
/// actual `ssh` option pair. Never matches a value that merely follows another
/// flag (e.g. `-i KbdInteractiveAuthentication=no`).
#[cfg(unix)]
fn has_ssh_option(args: &[String], option: &str) -> bool {
    let attached = format!("-o{option}");
    args.windows(2)
        .any(|pair| pair[0] == "-o" && pair[1] == option)
        || args.iter().any(|arg| arg == &attached)
}

/// Whether `arg` names an OpenSSH client whose `-o` authentication options
/// should be pinned before attaching `SSH_ASKPASS`.
#[cfg(unix)]
fn is_ssh_transport_binary(arg: &str) -> bool {
    Path::new(arg)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .is_some_and(|stem| {
            stem.eq_ignore_ascii_case("ssh")
                || stem.eq_ignore_ascii_case("sftp")
                || stem.eq_ignore_ascii_case("scp")
        })
}

/// Insert [`ssh_auth_hardening_options`] into the `ssh`/`sftp`/`scp`
/// invocation inside `spec`, before its `--` terminator or (without one)
/// before the destination argument, which is the last argv entry.
///
/// For a `pylora record`/`exec` wrapper the options land after the inner
/// OpenSSH transport token; for a raw spec they land in `spec.args` directly.
/// Idempotent: a spec already carrying `KbdInteractiveAuthentication=no`
/// is left unchanged.
#[cfg(unix)]
fn insert_ssh_auth_hardening(
    spec: &mut LaunchSpec,
    expectation: &crate::askpass::AskpassExpectation,
) {
    let ssh_args_start = if is_pylora_wrapper(spec) {
        let Some(terminator) = spec.args.iter().position(|arg| arg == "--") else {
            return;
        };
        let ssh_pos = terminator + 1;
        let is_ssh = spec
            .args
            .get(ssh_pos)
            .is_some_and(|arg| is_ssh_transport_binary(arg));
        if !is_ssh {
            return;
        }
        ssh_pos + 1
    } else {
        0
    };

    let terminator_pos = spec.args[ssh_args_start..]
        .iter()
        .position(|arg| arg == "--")
        .map(|relative| ssh_args_start + relative);
    let ssh_args_end = terminator_pos.unwrap_or(spec.args.len());
    if has_ssh_option(
        &spec.args[ssh_args_start..ssh_args_end],
        "KbdInteractiveAuthentication=no",
    ) {
        return;
    }

    let options = ssh_auth_hardening_options(expectation);
    let insert_at =
        terminator_pos.unwrap_or_else(|| insertion_before_destination(&spec.args, ssh_args_start));
    for (offset, option) in options.into_iter().enumerate() {
        spec.args.insert(insert_at + offset, option);
    }
}

/// Index just before the destination argument (the final argv entry).
#[cfg(unix)]
fn insertion_before_destination(args: &[String], start: usize) -> usize {
    if args.len() > start {
        args.len() - 1
    } else {
        args.len()
    }
}

/// Hand the one-shot handoff path to the `pylora` wrapper that will consume it.
///
/// An existing `pylora record` / `pylora exec` spec gets the flag right before
/// its first `--`, so the child argv stays verbatim. Anything else (a raw `ssh`
/// spec, e.g. when session logging is off) is wrapped in `pylora exec
/// --hold-on-error`, which keeps a failed login visible and consumes the same
/// handoff file.
#[cfg(unix)]
fn attach_handoff_arg(
    spec: &mut LaunchSpec,
    pylora_bin: &Path,
    handoff: &Path,
) -> Result<(), CoreError> {
    let handoff = handoff.to_str().ok_or_else(|| {
        CoreError::Adapter(format!(
            "askpass handoff path '{}' is not valid UTF-8",
            handoff.display()
        ))
    })?;

    if is_pylora_wrapper(spec) {
        let Some(terminator) = spec.args.iter().position(|arg| arg == "--") else {
            return Err(CoreError::Adapter(format!(
                "'{}' wrapper argv has no '--' terminator",
                spec.program
            )));
        };
        spec.args.insert(terminator, handoff.to_owned());
        spec.args
            .insert(terminator, ASKPASS_HANDOFF_FLAG.to_owned());
        return Ok(());
    }

    let mut args = vec![
        "exec".to_owned(),
        "--hold-on-error".to_owned(),
        ASKPASS_HANDOFF_FLAG.to_owned(),
        handoff.to_owned(),
        "--".to_owned(),
        spec.program.clone(),
    ];
    args.extend(spec.args.iter().cloned());

    spec.program = pylora_bin.display().to_string();
    spec.args = args;
    Ok(())
}

/// Whether `spec` already runs a `pylora record` / `pylora exec` wrapper.
///
/// Such a wrapper consumes the handoff itself and already keeps a failed session
/// on screen, so it must be neither wrapped again nor handed askpass variables.
pub(crate) fn is_pylora_wrapper(spec: &LaunchSpec) -> bool {
    let binary = Path::new(&spec.program)
        .file_stem()
        .and_then(|stem| stem.to_str());
    binary == Some("pylora")
        && matches!(
            spec.args.first().map(String::as_str),
            Some("exec" | "record")
        )
        && spec.args.iter().any(|arg| arg == "--")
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
        .env_remove("PYLORA_VAULT_PASSPHRASE")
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

    let secret_bytes = secret.expose_secret().as_bytes();
    let mut payload = Zeroizing::new(Vec::with_capacity(secret_bytes.len() + 1));
    payload.extend_from_slice(secret_bytes);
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
        .env_remove("PYLORA_VAULT_PASSPHRASE")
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

/// Base directory for per-launch VNC password directories.
///
/// On Windows this is `%LOCALAPPDATA%\pylora\tmp` — the owner-only user
/// profile — never the shared `%TEMP%`, which other local users/processes
/// can traverse or pre-create entries in. Everywhere else it is the system
/// temp directory (the private directory and file modes still apply).
#[cfg(windows)]
fn vnc_temp_base() -> PathBuf {
    vnc_temp_base_from(std::env::var_os("LOCALAPPDATA"))
}

/// [`vnc_temp_base`] resolved from an explicit `LOCALAPPDATA` value.
#[cfg(windows)]
fn vnc_temp_base_from(local_app_data: Option<std::ffi::OsString>) -> PathBuf {
    match local_app_data.filter(|value| !value.is_empty()) {
        Some(value) => PathBuf::from(value).join("pylora").join("tmp"),
        None => std::env::temp_dir(),
    }
}

#[cfg(not(windows))]
fn vnc_temp_base() -> PathBuf {
    std::env::temp_dir()
}

/// Create a fresh `0700` per-launch private directory under the temp dir.
fn create_private_vnc_dir() -> Result<PathBuf, CoreError> {
    let base = vnc_temp_base();
    #[cfg(windows)]
    fs::create_dir_all(&base).map_err(|error| {
        CoreError::Adapter(format!(
            "failed to create private VNC directory '{}': {error}",
            base.display()
        ))
    })?;
    for _ in 0..16 {
        // 12 hex chars = a random 48-bit suffix naming the private directory.
        let suffix = &pylora_core::Uuid::new_v4().simple().to_string()[..12];
        let dir = base.join(format!("{VNC_PASSWD_PREFIX}-{suffix}"));
        #[cfg(unix)]
        let result = {
            use std::os::unix::fs::DirBuilderExt;

            fs::DirBuilder::new().mode(0o700).create(&dir)
        };
        #[cfg(not(unix))]
        let result = fs::DirBuilder::new().create(&dir);
        match result {
            Ok(()) => return Ok(dir),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(CoreError::Adapter(format!(
                    "failed to create private VNC directory '{}': {error}",
                    dir.display()
                )));
            }
        }
    }
    Err(CoreError::Adapter(
        "failed to create a unique private VNC directory".to_owned(),
    ))
}

/// Write already-obfuscated password bytes to a new `0600` file inside a
/// fresh `0700` per-launch private directory under the system temp directory.
fn write_private_secret_file(payload: &[u8]) -> Result<PathBuf, CoreError> {
    let dir = create_private_vnc_dir()?;
    let path = dir.join(format!(
        "{VNC_PASSWD_PREFIX}{}-{}.passwd",
        std::process::id(),
        &pylora_core::Uuid::new_v4().simple().to_string()[..12]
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

/// Overwrite `path` with zeros, unlink it, and remove its private directory.
///
/// Symlinks are refused: zero-filling through a symlink would wipe an
/// unrelated target, so a symlinked path is left completely untouched.
fn wipe_and_unlink(path: &Path) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.file_type().is_symlink() {
        return;
    }
    if metadata.is_file() {
        let len = usize::try_from(metadata.len()).unwrap_or(0);
        if len > 0 {
            let zeros = Zeroizing::new(vec![0u8; len]);
            if let Ok(mut file) = fs::OpenOptions::new().write(true).open(path) {
                let _ = file.write_all(&zeros).and_then(|()| file.sync_all());
            }
        }
        let _ = fs::remove_file(path);
    }
    if let Some(parent) = path.parent()
        && parent
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(VNC_PASSWD_PREFIX))
    {
        let _ = fs::remove_dir(parent);
    }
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
    fn assert_no_askpass_env(spec: &LaunchSpec) {
        for key in [
            "SSH_ASKPASS",
            "SSH_ASKPASS_REQUIRE",
            "PYLORA_ASKPASS_SOCK",
            "PYLORA_ASKPASS_TOKEN",
        ] {
            assert!(
                !spec.env.contains_key(key),
                "{key} must travel in the handoff file, not the environment: {:?}",
                spec.env
            );
        }
        assert!(!format!("{spec:?}").contains("hunter2"));
    }

    /// Follow an `--askpass-handoff <path>` argument in `spec.args`.
    #[cfg(unix)]
    fn handoff_path(spec: &LaunchSpec) -> PathBuf {
        let index = spec
            .args
            .iter()
            .position(|arg| arg == ASKPASS_HANDOFF_FLAG)
            .unwrap_or_else(|| panic!("missing {ASKPASS_HANDOFF_FLAG} in {:?}", spec.args));
        let next = spec.args.get(index + 1).expect("handoff path value");
        assert_ne!(next, "--", "the handoff flag needs a path value");
        PathBuf::from(next)
    }

    #[cfg(unix)]
    #[test]
    fn inserts_a_handoff_before_the_record_terminator() {
        let mut record = spec(
            "/opt/pylora/pylora",
            &[
                "record",
                "--vault-root",
                "/tmp/vault",
                "--",
                "ssh",
                "--",
                "alice@example.com",
            ],
        );
        let before = record.args.clone();
        let handle = attach_ssh_askpass(
            &mut record,
            secret("hunter2"),
            Path::new("/opt/pylora/pylora"),
        )
        .expect("attach askpass");

        let handoff = handoff_path(&record);
        assert!(handoff.is_file(), "handoff file must exist");
        assert_no_askpass_env(&record);
        // Only the flag pair was inserted, right before the first `--`.
        let index = record
            .args
            .iter()
            .position(|arg| arg == ASKPASS_HANDOFF_FLAG)
            .expect("flag index");
        assert_eq!(record.args[index + 2], "--");
        let mut expected = before.clone();
        expected.insert(3, ASKPASS_HANDOFF_FLAG.to_owned());
        expected.insert(4, handoff.display().to_string());
        // Keyboard-interactive auth is disabled on the inner ssh invocation
        // (after its `ssh` token, before its `--` terminator) so a server
        // cannot spoof a keyboard-interactive prompt. `attach_ssh_askpass`
        // uses the `Any` expectation, so no further auth pinning is added.
        expected.insert(7, "-o".to_owned());
        expected.insert(8, "KbdInteractiveAuthentication=no".to_owned());
        assert_eq!(record.args, expected);

        // The handoff carries the socket and token, and reaches the secret.
        let env = crate::askpass::read_and_unlink_handoff_file(&handoff).expect("handoff");
        assert_eq!(
            env.get("SSH_ASKPASS").map(String::as_str),
            Some("/opt/pylora/pylora")
        );
        let socket = PathBuf::from(env.get("PYLORA_ASKPASS_SOCK").expect("socket"));
        let token = env.get("PYLORA_ASKPASS_TOKEN").expect("token");
        let fetched = crate::fetch_askpass_secret(&socket, token).expect("fetch");
        assert_eq!(fetched.expose_secret(), "hunter2");
        handle.wait().expect("handoff finished");

        // One-shot: a second helper cannot reach the socket any more.
        assert!(crate::fetch_askpass_secret(&socket, token).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn wraps_a_raw_ssh_spec_in_pylora_exec_with_a_handoff() {
        let mut raw = spec("ssh", &["--", "alice@example.com"]);
        raw.env
            .insert("TERM".to_owned(), "xterm-256color".to_owned());
        let _handle =
            attach_ssh_askpass(&mut raw, secret("hunter2"), Path::new("/opt/pylora/pylora"))
                .expect("attach askpass");

        let handoff = handoff_path(&raw);
        assert_eq!(raw.program, "/opt/pylora/pylora");
        assert_eq!(raw.args[0], "exec");
        assert_eq!(raw.args[1], "--hold-on-error");
        assert_eq!(raw.args[2], ASKPASS_HANDOFF_FLAG);
        assert_eq!(raw.args[3], handoff.display().to_string());
        assert_eq!(raw.args[4], "--");
        assert_eq!(
            raw.args[5..].to_vec(),
            [
                "ssh",
                "-o",
                "KbdInteractiveAuthentication=no",
                "--",
                "alice@example.com"
            ]
            .map(str::to_owned)
        );
        assert!(handoff.is_file());
        assert_no_askpass_env(&raw);
        // The inner client keeps its own environment.
        assert_eq!(
            raw.env.get("TERM").map(String::as_str),
            Some("xterm-256color")
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_exec_wrapper_gets_the_handoff_without_another_wrapper() {
        let mut wrapped = spec(
            "/opt/pylora/pylora",
            &[
                "exec",
                "--hold-on-error",
                "--",
                "ssh",
                "--",
                "alice@example.com",
            ],
        );
        let _handle = attach_ssh_askpass(
            &mut wrapped,
            secret("hunter2"),
            Path::new("/opt/pylora/pylora"),
        )
        .expect("attach askpass");

        let handoff = handoff_path(&wrapped);
        assert_eq!(wrapped.program, "/opt/pylora/pylora");
        assert_eq!(wrapped.args[0], "exec");
        assert_eq!(wrapped.args[1], "--hold-on-error");
        assert_eq!(wrapped.args[2], ASKPASS_HANDOFF_FLAG);
        assert_eq!(wrapped.args[3], handoff.display().to_string());
        assert_eq!(wrapped.args[4], "--");
        assert_eq!(
            wrapped.args[5..].to_vec(),
            [
                "ssh",
                "-o",
                "KbdInteractiveAuthentication=no",
                "--",
                "alice@example.com"
            ]
            .map(str::to_owned)
        );
        assert_no_askpass_env(&wrapped);
    }

    #[cfg(windows)]
    #[test]
    fn vnc_temp_base_prefers_local_app_data_over_shared_temp() {
        let base = vnc_temp_base_from(Some(std::ffi::OsString::from(
            r"C:\Users\alice\AppData\Local",
        )));
        assert_eq!(
            base,
            PathBuf::from(r"C:\Users\alice\AppData\Local\pylora\tmp")
        );
        assert_eq!(
            vnc_temp_base_from(None),
            std::env::temp_dir(),
            "without LOCALAPPDATA the system temp dir is the fallback"
        );
    }

    #[cfg(unix)]
    #[test]
    fn identity_file_named_like_hardening_option_does_not_bypass_it() {
        let raw = spec(
            "ssh",
            &[
                "-i",
                "KbdInteractiveAuthentication=no",
                "--",
                "alice@example.com",
            ],
        );
        let (attached, _handle) = attach_ssh_askpass_with_expectation(
            raw,
            secret("hunter2"),
            crate::askpass::AskpassExpectation::TargetPassword {
                host: "example.com".to_owned(),
                username: Some("alice".to_owned()),
            },
        )
        .expect("attach askpass");

        let ssh_pos = attached
            .args
            .iter()
            .position(|arg| arg == "ssh")
            .expect("inner ssh token");
        let ssh_args = &attached.args[ssh_pos + 1..];
        assert!(
            ssh_args
                .windows(2)
                .any(|pair| pair[0] == "-o" && pair[1] == "KbdInteractiveAuthentication=no"),
            "keyboard-interactive auth must still be disabled: {ssh_args:?}"
        );
        assert!(
            ssh_args
                .windows(2)
                .any(|pair| pair[0] == "-o" && pair[1] == "PreferredAuthentications=password"),
            "password auth must still be pinned: {ssh_args:?}"
        );
        assert!(
            ssh_args
                .windows(2)
                .any(|pair| pair[0] == "-i" && pair[1] == "KbdInteractiveAuthentication=no"),
            "the original identity argument must be preserved: {ssh_args:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn target_password_expectation_pins_password_auth_and_disables_keyboard_interactive() {
        let raw = spec("ssh", &["--", "alice@example.com"]);
        let (attached, _handle) = attach_ssh_askpass_with_expectation(
            raw,
            secret("hunter2"),
            crate::askpass::AskpassExpectation::TargetPassword {
                host: "example.com".to_owned(),
                username: Some("alice".to_owned()),
            },
        )
        .expect("attach askpass");
        let handoff = handoff_path(&attached).display().to_string();

        assert_eq!(
            attached.args,
            [
                "exec",
                "--hold-on-error",
                ASKPASS_HANDOFF_FLAG,
                handoff.as_str(),
                "--",
                "ssh",
                "-o",
                "KbdInteractiveAuthentication=no",
                "-o",
                "PreferredAuthentications=password",
                "--",
                "alice@example.com"
            ]
            .map(str::to_owned)
        );
    }

    #[cfg(unix)]
    #[test]
    fn key_passphrase_expectation_disables_password_and_keyboard_interactive_auth() {
        let record = spec(
            "/opt/pylora/pylora",
            &[
                "record",
                "--vault-root",
                "/tmp/vault",
                "--",
                "ssh",
                "alice@example.com",
            ],
        );
        let (attached, _handle) = attach_ssh_askpass_with_expectation(
            record,
            secret("hunter2"),
            crate::askpass::AskpassExpectation::KeyPassphrase {
                key_path: Some("/home/alice/.ssh/id_ed25519".to_owned()),
            },
        )
        .expect("attach askpass");

        // The options land after the inner `ssh` token and before the
        // destination argument (this spec carries no inner `--`).
        let ssh_pos = attached
            .args
            .iter()
            .position(|arg| arg == "ssh")
            .expect("inner ssh token");
        assert_eq!(
            attached.args[ssh_pos..].to_vec(),
            [
                "ssh",
                "-o",
                "KbdInteractiveAuthentication=no",
                "-o",
                "PasswordAuthentication=no",
                "alice@example.com"
            ]
            .map(str::to_owned)
        );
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
    ///
    /// Password files live inside per-launch private directories, so scan
    /// those directories as well as any legacy direct temp files.
    #[cfg(unix)]
    fn vnc_password_files() -> Vec<PathBuf> {
        let mut files = Vec::new();
        for entry in fs::read_dir(std::env::temp_dir())
            .expect("temp dir")
            .flatten()
        {
            let path = entry.path();
            let Some(name) = path
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
            else {
                continue;
            };
            if !name.starts_with(VNC_PASSWD_PREFIX) {
                continue;
            }
            if path.is_file() {
                files.push(path);
            } else if path.is_dir() {
                for inner in fs::read_dir(&path).expect("vnc private dir").flatten() {
                    let inner_path = inner.path();
                    if inner_path.is_file() {
                        files.push(inner_path);
                    }
                }
            }
        }
        files
    }

    #[cfg(unix)]
    #[test]
    fn sftp_wrapper_and_direct_specs_receive_ssh_auth_hardening() {
        use crate::askpass::AskpassExpectation;

        let mut wrapped_key = spec(
            "pylora",
            &[
                "exec",
                "--hold-on-error",
                "--",
                "sftp",
                "-P",
                "2222",
                "--",
                "alice@files.example.net",
            ],
        );
        insert_ssh_auth_hardening(
            &mut wrapped_key,
            &AskpassExpectation::KeyPassphrase {
                key_path: Some("~/.ssh/id_ed25519".to_owned()),
            },
        );
        let dest_pos = wrapped_key
            .args
            .iter()
            .position(|arg| arg == "alice@files.example.net")
            .expect("destination present");
        let kbd_pos = wrapped_key
            .args
            .iter()
            .position(|arg| arg == "KbdInteractiveAuthentication=no")
            .expect("KbdInteractiveAuthentication=no inserted for sftp wrapper");
        let pw_pos = wrapped_key
            .args
            .iter()
            .position(|arg| arg == "PasswordAuthentication=no")
            .expect("PasswordAuthentication=no inserted for sftp key passphrase");
        assert!(kbd_pos < dest_pos);
        assert!(pw_pos < dest_pos);

        let mut wrapped_pw = spec(
            "/usr/local/bin/pylora",
            &[
                "exec",
                "--hold-on-error",
                "--",
                "/usr/bin/sftp",
                "alice@files.example.net",
            ],
        );
        insert_ssh_auth_hardening(
            &mut wrapped_pw,
            &AskpassExpectation::TargetPassword {
                username: Some("alice".to_owned()),
                host: "files.example.net".to_owned(),
            },
        );
        let dest_pos = wrapped_pw
            .args
            .iter()
            .position(|arg| arg == "alice@files.example.net")
            .expect("destination present");
        let pref_pos = wrapped_pw
            .args
            .iter()
            .position(|arg| arg == "PreferredAuthentications=password")
            .expect("PreferredAuthentications=password inserted for sftp password");
        assert!(pref_pos < dest_pos);
        assert!(has_ssh_option(
            &wrapped_pw.args,
            "KbdInteractiveAuthentication=no"
        ));
    }
}
