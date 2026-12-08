//! Interactive recorder: run a child inside a real PTY and stream its output
//! into the session log writer.
//!
//! The child owns a genuine pseudo-terminal (`forkpty`-style POSIX PTY or
//! Windows ConPTY), so it behaves exactly as it would in the user's terminal —
//! `ssh` prompts for a password, `top` redraws in place, and programs correctly
//! detect a TTY on stdout. The bytes the PTY produces are written verbatim to
//! the `.raw` artifact and re-rendered into the clean `.log` transcript, and are
//! optionally echoed to this process's stdout so the external terminal renders
//! them natively.

use std::io::{IsTerminal, Read, Write};

use portable_pty::{CommandBuilder, PtyPair, PtySize, native_pty_system};

use crate::{LoggingError, SessionLogPaths, SessionLogWriter};

/// Width used when the caller does not know the terminal size.
const DEFAULT_COLS: u16 = 80;
/// Height used when the caller does not know the terminal size.
const DEFAULT_ROWS: u16 = 24;

/// A command to run under a recorded PTY.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyRecordConfig {
    /// Executable to spawn; never passed through a shell.
    pub program: String,
    /// Arguments handed to `program` one `argv` entry at a time.
    pub args: Vec<String>,
    /// Initial PTY width in columns (`0` means [`DEFAULT_COLS`]).
    pub cols: u16,
    /// Initial PTY height in rows (`0` means [`DEFAULT_ROWS`]).
    pub rows: u16,
}

/// Result of one recorded PTY session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyRecordOutcome {
    /// Exit code reported by the child.
    pub exit_code: u32,
    /// Artifacts written for this session.
    pub paths: SessionLogPaths,
}

/// Run `config` inside a PTY, streaming every byte into `writer`.
///
/// When `forward_to_stdout` is set and stdin is an interactive terminal, the
/// PTY output is echoed to stdout and this terminal's stdin is piped back into
/// the PTY, so the user drives the recorded program directly. Set it to `false`
/// for non-interactive or headless runs: stdin is then never touched.
///
/// # Errors
///
/// Returns [`LoggingError::Pty`] when the PTY cannot be created or the child
/// cannot be spawned, [`LoggingError::Io`] when the PTY or stdout cannot be
/// read from or written to, and any [`LoggingError`] surfaced by `writer`.
pub fn run_pty_recorded(
    config: &PtyRecordConfig,
    mut writer: SessionLogWriter,
    forward_to_stdout: bool,
) -> Result<PtyRecordOutcome, LoggingError> {
    let size = PtySize {
        rows: if config.rows == 0 {
            DEFAULT_ROWS
        } else {
            config.rows
        },
        cols: if config.cols == 0 {
            DEFAULT_COLS
        } else {
            config.cols
        },
        pixel_width: 0,
        pixel_height: 0,
    };

    let PtyPair { slave, master } = native_pty_system()
        .openpty(size)
        .map_err(|error| LoggingError::Pty(error.to_string()))?;

    // argv only: a program plus arguments, never a shell command line.
    let mut command = CommandBuilder::new(&config.program);
    command.args(&config.args);

    let mut child = slave
        .spawn_command(command)
        .map_err(|error| LoggingError::Pty(error.to_string()))?;
    // Drop the parent's slave handle so the master reports EOF once the child
    // (and any process it left behind) closes its end.
    drop(slave);

    let mut reader = master
        .try_clone_reader()
        .map_err(|error| LoggingError::Pty(error.to_string()))?;

    if forward_to_stdout && std::io::stdin().is_terminal() {
        let pty_writer = master
            .take_writer()
            .map_err(|error| LoggingError::Pty(error.to_string()))?;
        spawn_stdin_forwarder(pty_writer);
    }

    let mut stdout = std::io::stdout();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        writer.write_chunk(chunk)?;
        if forward_to_stdout {
            stdout.write_all(chunk)?;
            stdout.flush()?;
        }
    }

    let status = child.wait()?;
    let paths = writer.finish()?;
    Ok(PtyRecordOutcome {
        exit_code: status.exit_code(),
        paths,
    })
}

/// Pipe this terminal's stdin into the PTY until EOF or a write error.
///
/// The thread is detached: the main loop stops at PTY EOF, so joining could
/// block forever on a stdin that never closes.
fn spawn_stdin_forwarder(mut pty_writer: Box<dyn Write + Send>) {
    let _ = std::thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buffer = [0_u8; 1024];
        loop {
            match stdin.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if pty_writer.write_all(&buffer[..read]).is_err() {
                        break;
                    }
                }
            }
        }
        // Dropping the writer sends EOF to the slave end.
    });
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use uuid::Uuid;

    use super::*;
    use crate::SessionLogStore;

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// Minimal RAII temporary directory (no extra crates).
    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "pylora-pty-{label}-{}-{nanos}-{}",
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

    fn vault_id() -> Uuid {
        Uuid::from_u128(0x0bad_c0de_0bad_c0de_0bad_c0de_0bad_c0de)
    }

    fn session_writer(
        temp: &TempDir,
        session_id: &str,
        cast: bool,
        cols: u16,
        rows: u16,
    ) -> SessionLogWriter {
        SessionLogStore::new(temp.path().join("logs"))
            .create_session(
                &temp.path().join("shared-vault"),
                vault_id(),
                session_id,
                cast,
                cols,
                rows,
            )
            .expect("create session")
    }

    #[cfg(unix)]
    fn sh(script: &str) -> PtyRecordConfig {
        PtyRecordConfig {
            program: "sh".to_owned(),
            args: vec!["-c".to_owned(), script.to_owned()],
            cols: 80,
            rows: 24,
        }
    }

    #[cfg(unix)]
    #[test]
    fn raw_bytes_stay_verbatim_while_the_clean_log_is_stripped() {
        let temp = TempDir::new("colors");
        let writer = session_writer(&temp, "pty-colors", true, 80, 24);

        let outcome = run_pty_recorded(
            &sh("printf '\\033[32mhello\\033[0m\\r\\nworld\\n'"),
            writer,
            false,
        )
        .expect("record");

        assert_eq!(outcome.exit_code, 0);

        let raw = fs::read(outcome.paths.raw_path.as_deref().expect("raw path")).expect("read raw");
        let ansi: &[u8] = b"\x1b[32mhello\x1b[0m";
        assert!(
            raw.windows(ansi.len()).any(|window| window == ansi),
            "raw log must keep the ANSI bytes: {:?}",
            String::from_utf8_lossy(&raw)
        );

        let clean = fs::read_to_string(outcome.paths.clean_path.as_deref().expect("clean path"))
            .expect("read clean");
        let lines = clean.lines().collect::<Vec<_>>();
        assert_eq!(lines, ["hello", "world"]);
        assert!(!clean.contains('\u{1b}'), "clean log keeps escapes");
    }

    #[cfg(unix)]
    #[test]
    fn cast_capture_has_a_v2_header_and_output_events() {
        let temp = TempDir::new("cast");
        let writer = session_writer(&temp, "pty-cast", true, 120, 40);

        let outcome =
            run_pty_recorded(&sh("printf 'one\\ntwo\\n'"), writer, false).expect("record");
        assert_eq!(outcome.exit_code, 0);

        let cast_path = outcome.paths.cast_path.expect("cast enabled");
        let cast = fs::read_to_string(cast_path).expect("read cast");
        let mut lines = cast.lines();

        let header: serde_json::Value =
            serde_json::from_str(lines.next().expect("header")).expect("parse header");
        assert_eq!(header["version"], 2);
        assert_eq!(header["width"], 120);
        assert_eq!(header["height"], 40);

        let mut output = String::new();
        let mut events = 0;
        for line in lines {
            let event: serde_json::Value = serde_json::from_str(line).expect("parse event");
            let fields = event.as_array().expect("event array");
            assert_eq!(fields.len(), 3);
            assert!(fields[0].as_f64().is_some());
            assert_eq!(fields[1], "o");
            output.push_str(fields[2].as_str().expect("text payload"));
            events += 1;
        }
        assert!(events > 0, "cast must contain output events");
        assert!(output.contains("one") && output.contains("two"), "{output}");
    }

    #[cfg(unix)]
    #[test]
    fn zero_dimensions_fall_back_to_80x24() {
        let temp = TempDir::new("defaultsize");
        let writer = session_writer(&temp, "pty-defaults", true, 80, 24);

        let config = PtyRecordConfig {
            program: "sh".to_owned(),
            args: vec!["-c".to_owned(), "printf 'sized\\n'".to_owned()],
            cols: 0,
            rows: 0,
        };
        let outcome = run_pty_recorded(&config, writer, false).expect("record");

        let cast_path = outcome.paths.cast_path.expect("cast enabled");
        let cast = fs::read_to_string(cast_path).expect("read cast");
        let header: serde_json::Value =
            serde_json::from_str(cast.lines().next().expect("header")).expect("parse header");
        assert_eq!(header["width"], 80);
        assert_eq!(header["height"], 24);
    }

    #[cfg(unix)]
    #[test]
    fn non_zero_exit_codes_propagate() {
        let temp = TempDir::new("exit7");
        let writer = session_writer(&temp, "pty-exit", false, 80, 24);

        let outcome = run_pty_recorded(&sh("exit 7"), writer, false).expect("record");
        assert_eq!(outcome.exit_code, 7);
        assert_eq!(outcome.paths.cast_path, None);
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_program_is_reported_as_a_pty_error() {
        let temp = TempDir::new("missing");
        let writer = session_writer(&temp, "pty-missing", false, 80, 24);

        let config = PtyRecordConfig {
            program: "/nonexistent/pylora-test-binary".to_owned(),
            args: Vec::new(),
            cols: 80,
            rows: 24,
        };
        assert!(matches!(
            run_pty_recorded(&config, writer, false),
            Err(LoggingError::Pty(_))
        ));
    }
}
