//! End-to-end proof of OpenSSH's `SSH_ASKPASS` invocation contract.
//!
//! OpenSSH runs `$SSH_ASKPASS "<prompt>"` and never `$SSH_ASKPASS askpass`, so
//! the CLI dispatches helper mode only for an explicit `pylora askpass` or
//! when `PYLORA_ASKPASS_HELPER=1` is set (alongside the socket/token). With
//! the helper flag set, dispatch happens before any subcommand matching, so
//! even a prompt that looks like a subcommand (`discover`, `status`) runs
//! askpass and never the CLI subcommand. Without the flag there is no
//! prompt-shape guessing: real subcommands keep working even when the
//! socket/token environment is inherited.

#![cfg(unix)]

use std::process::{Command, Stdio};

use pylora_core::SecretString;
use pylora_launcher::AskpassServer;

const PROMPT: &str = "alice@prod's password: ";

fn server(secret: &str) -> AskpassServer {
    AskpassServer::new(SecretString::from(secret.to_owned())).expect("askpass server")
}

#[test]
fn openssh_prompt_invocation_receives_the_secret() {
    let exe = env!("CARGO_BIN_EXE_pylora");
    let mut server = server("hunter2");
    let env = server.env(exe).expect("askpass env");
    assert_eq!(
        env.get("PYLORA_ASKPASS_HELPER").map(String::as_str),
        Some("1")
    );

    let handle = std::thread::spawn(move || server.serve_once());
    let output = Command::new(exe)
        .arg(PROMPT)
        .envs(&env)
        .env("PYLORA_ASKPASS_HELPER", "1")
        .stdin(Stdio::null())
        .output()
        .expect("spawn the askpass helper");
    handle
        .join()
        .expect("join server thread")
        .expect("serve once");

    assert!(
        output.status.success(),
        "helper failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"hunter2\n");
    assert!(output.stderr.is_empty());
    assert!(!env.values().any(|value| value.contains("hunter2")));
}

#[test]
fn discover_with_helper_flag_invokes_askpass_not_discover() {
    let exe = env!("CARGO_BIN_EXE_pylora");
    let mut server = server("hunter2");
    let env = server.env(exe).expect("askpass env");

    let handle = std::thread::spawn(move || server.serve_once());
    // `discover` would normally list SSH config hosts; with
    // PYLORA_ASKPASS_HELPER=1 it must be treated as the askpass prompt.
    let output = Command::new(exe)
        .arg("discover")
        .envs(&env)
        .env("PYLORA_ASKPASS_HELPER", "1")
        .stdin(Stdio::null())
        .output()
        .expect("spawn pylora discover with helper flag");
    handle
        .join()
        .expect("join server thread")
        .expect("serve once");

    assert!(
        output.status.success(),
        "helper failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"hunter2\n");
    assert!(output.stderr.is_empty());
}

#[test]
fn status_with_helper_flag_invokes_askpass_not_status() {
    let exe = env!("CARGO_BIN_EXE_pylora");
    let mut server = server("hunter2");
    let env = server.env(exe).expect("askpass env");

    let handle = std::thread::spawn(move || server.serve_once());
    let output = Command::new(exe)
        .arg("status")
        .envs(&env)
        .env("PYLORA_ASKPASS_HELPER", "1")
        .stdin(Stdio::null())
        .output()
        .expect("spawn pylora status with helper flag");
    handle
        .join()
        .expect("join server thread")
        .expect("serve once");

    assert!(output.status.success());
    assert_eq!(output.stdout, b"hunter2\n");
}

#[test]
fn exec_consumes_the_handoff_and_hands_it_to_the_child_only() {
    let exe = env!("CARGO_BIN_EXE_pylora");
    let mut server = server("hunter2");
    let handoff = server
        .write_handoff_file(exe)
        .expect("write askpass handoff");

    let handle = std::thread::spawn(move || server.serve_once());
    // The child stands in for `ssh`: it is the only process that ever sees the
    // askpass variables (including PYLORA_ASKPASS_HELPER=1 from the handoff),
    // and it invokes the helper exactly as OpenSSH would.
    let output = Command::new(exe)
        .args(["exec", "--hold-on-error", "--askpass-handoff"])
        .arg(&handoff)
        .args(["--", "sh", "-c", "$SSH_ASKPASS 'prompt'"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn pylora exec");
    handle
        .join()
        .expect("join server thread")
        .expect("serve once");

    assert!(
        output.status.success(),
        "exec failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"hunter2\n");
    assert!(
        !output.stderr.windows(7).any(|window| window == b"hunter2"),
        "the secret must never reach stderr"
    );
    // The one-shot file is gone, and the secret never appeared in argv.
    assert!(!handoff.exists(), "handoff file must be consumed by exec");
}

#[test]
fn record_rejects_a_handoff_that_does_not_exist() {
    let exe = env!("CARGO_BIN_EXE_pylora");
    let output = Command::new(exe)
        .args([
            "record",
            "--vault-root",
            "/tmp/pylora-no-vault",
            "--vault-id",
            "018f2c4e-6d6b-7a3c-9d1e-2b4a5c6d7e8f",
            "--session-id",
            "sess-missing-handoff",
            "--askpass-handoff",
        ])
        .arg(std::env::temp_dir().join("pylora-askpass-handoff-does-not-exist"))
        .args(["--", "true"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn pylora record");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("askpass handoff"), "{stderr}");
}

#[test]
fn subcommands_are_not_mistaken_for_a_prompt_without_the_helper_flag() {
    let exe = env!("CARGO_BIN_EXE_pylora");
    // Socket/token present but PYLORA_ASKPASS_HELPER unset: no prompt
    // guessing, so `--version` stays a subcommand and the (never served)
    // server is never contacted.
    let server = server("hunter2");
    let env = server.env(exe).expect("askpass env");

    let output = Command::new(exe)
        .arg("--version")
        .envs(&env)
        .env_remove("PYLORA_ASKPASS_HELPER")
        .stdin(Stdio::null())
        .output()
        .expect("spawn pylora --version");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("utf-8 version output");
    assert!(stdout.starts_with("pylora "), "{stdout}");
    assert!(!stdout.contains("hunter2"));

    // A prompt-shaped argument without the helper flag is an unknown
    // command, not a silent askpass dispatch.
    let output = Command::new(exe)
        .arg(PROMPT)
        .envs(&env)
        .env_remove("PYLORA_ASKPASS_HELPER")
        .stdin(Stdio::null())
        .output()
        .expect("spawn pylora with a prompt argument");

    assert!(!output.status.success());
    assert!(!output.stdout.windows(7).any(|window| window == b"hunter2"));
}
