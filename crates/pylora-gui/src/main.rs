//! Pylora desktop GUI stub.
//!
//! The GPUI + `gpui-component` presentation layer is a later milestone. All
//! domain logic lives in the headless crates; this binary stays a thin,
//! replaceable window over `pylora-core`.

use pylora_core::ProtocolKind;

fn main() {
    println!(
        "pylora-gui {} (presentation stub)",
        env!("CARGO_PKG_VERSION")
    );
    println!(
        "Planned V1 protocol adapters: {:?}",
        [ProtocolKind::Ssh, ProtocolKind::Rdp, ProtocolKind::Vnc]
    );
    println!("Desktop milestone: GPUI + gpui-component over the headless core crates.");
}
