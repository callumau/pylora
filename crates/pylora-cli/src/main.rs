//! Headless Pylora CLI entry point.
//!
//! The full `record` PTY shim and self-invoked `SSH_ASKPASS` helper land in
//! later milestones; this binary only exposes `--version`, `info`, and stub
//! notices so the workspace stays headless-testable from the first commit.

use std::process::ExitCode;

const USAGE: &str = "\
Pylora — Git-driven remote connection manager (headless CLI)

Usage:
  pylora --version   Print the CLI version
  pylora info        Print build and vault-format information
  pylora record      PTY logging shim (not implemented yet)
  pylora askpass     SSH_ASKPASS helper mode (not implemented yet)
  pylora --help      Show this help";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);

    match args.next().as_deref() {
        Some("-V" | "--version") => {
            println!("pylora {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("info") => {
            println!("pylora {} (headless core)", env!("CARGO_PKG_VERSION"));
            println!("Vault format: canonical JSON, one entity per file, schema v1");
            println!("Logging: lossless raw PTY capture plus VT100 clean transcript");
            ExitCode::SUCCESS
        }
        Some("record") => {
            eprintln!("pylora record: PTY logging shim is not wired up yet");
            ExitCode::FAILURE
        }
        Some("askpass") => {
            eprintln!("pylora askpass: SSH_ASKPASS helper mode is not wired up yet");
            ExitCode::FAILURE
        }
        Some("-h" | "--help") | None => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(unknown) => {
            eprintln!("error: unknown command '{unknown}'\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
