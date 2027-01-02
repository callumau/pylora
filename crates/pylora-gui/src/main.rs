//! Pylora desktop shell.
//!
//! A thin Tauri v2 presentation layer over the headless Pylora crates. All
//! domain logic lives in `pylora-core`, `pylora-vault`, `pylora-secrets`,
//! `pylora-launcher` and `pylora-logging`; `state` adapts them into an
//! application model and `ipc` exposes it to the web UI.
//!
//! The Rust side owns every credential, key and filesystem write: the frontend
//! only renders the DTO snapshots `ipc` returns and sends structured payloads
//! back. Secrets never cross the IPC boundary — only secret references do.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![deny(unsafe_code)]

mod binary_watch;
mod dialogs;
mod install_info;
mod ipc;
mod palette;
mod settings;
mod state;
mod text_input;
mod theme;
mod tour;
mod updater;
mod vault_keychain;

use std::sync::{Arc, Mutex};

use tauri::Emitter;

use state::AppState;

fn main() {
    let mut state = AppState::load_default();
    state.load_sessions();

    // Shared behind an `Arc` so the session broker's auth resolver can lock
    // the same state the IPC handlers use — the broker runs on its own
    // threads and re-resolves credentials only while a session waits.
    let shared = Arc::new(Mutex::new(state));
    let binary_watch = binary_watch::BinaryWatchState::capture_current();
    #[cfg(unix)]
    {
        let resolver_shared = Arc::clone(&shared);
        let resolver: pylora_launcher::AuthResolver =
            Arc::new(move |target: &pylora_launcher::SessionTarget| {
                let state = resolver_shared
                    .lock()
                    .map_err(|_| "application state unavailable".to_owned())?;
                state.resolve_reconnect_askpass(target)
            });
        match pylora_launcher::SessionBroker::new(resolver) {
            Ok(broker) => {
                let broker = Arc::new(broker);
                if let Ok(mut state) = shared.lock() {
                    state.session_broker = Some(broker);
                }
            }
            Err(error) => {
                eprintln!("pylora: session broker unavailable ({error}) — launches still work");
            }
        }
    }

    let smoke_test = std::env::var_os("PYLORA_SMOKE_TEST").is_some()
        || std::env::args_os().any(|arg| arg == "--smoke-test");

    let terminal_manager = Arc::new(pylora_mcp::InteractiveTerminalManager::new());
    let terminal_manager_setup = Arc::clone(&terminal_manager);

    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(move |app| {
            let handle = app.handle().clone();
            terminal_manager_setup.set_event_sink(Arc::new(move |event| {
                let _ = handle.emit("terminal:event", &event);
            }));
            if smoke_test {
                app.handle().exit(0);
            }
            Ok(())
        })
        .manage(ipc::SharedState(shared))
        .manage(ipc::TerminalManagerState(terminal_manager))
        .manage(binary_watch)
        .invoke_handler(tauri::generate_handler![
            ipc::get_snapshot,
            ipc::probe_providers,
            ipc::unlock_secret_provider,
            ipc::list_secret_items,
            ipc::set_search,
            ipc::set_protocol_filter,
            ipc::select_vault,
            ipc::toggle_vault_expanded,
            ipc::select_folder,
            ipc::toggle_folder_expanded,
            ipc::select_discovered_folder,
            ipc::refresh_discovered,
            ipc::toggle_tag,
            ipc::clear_filters,
            ipc::select_connection,
            ipc::select_discovered,
            ipc::list_serial_ports,
            ipc::net_ping_once,
            ipc::net_traceroute,
            ipc::net_tcp_port_check,
            ipc::net_dns_lookup,
            ipc::launch_connection,
            ipc::launch_sftp,
            ipc::quick_connect,
            ipc::launch_discovered,
            ipc::launch_serial_port,
            ipc::save_serial_port_to_vault,
            ipc::import_discovered,
            ipc::probe_ssh_ciphers,
            ipc::prepare_bulk_ssh_probe,
            ipc::probe_ssh_ciphers_dry_run,
            ipc::apply_bulk_ssh_probes,
            ipc::save_connection,
            ipc::duplicate_connection,
            ipc::delete_connection,
            ipc::bulk_delete_connections,
            ipc::bulk_move_connections,
            ipc::bulk_tag_connections,
            ipc::approve_connection_command,
            ipc::create_folder,
            ipc::move_folder,
            ipc::reorder_folder,
            ipc::move_folder_to_parent,
            ipc::delete_folder,
            ipc::create_vault,
            ipc::clone_vault,
            ipc::unlock_vault,
            ipc::unlock_vault_from_keychain,
            ipc::unlock_vault_with_recipient,
            ipc::list_vault_recipients,
            ipc::add_vault_recipient,
            ipc::remove_vault_recipient,
            ipc::verify_vault_signature,
            ipc::lock_vault,
            ipc::record_notification,
            ipc::mark_notifications_read,
            ipc::clear_notifications,
            ipc::dismiss_notification,
            ipc::encrypt_vault,
            ipc::forget_vault_passphrase,
            ipc::git_refresh,
            ipc::git_pull,
            ipc::git_push,
            ipc::git_sync_now,
            ipc::git_commit_all,
            ipc::git_set_scope,
            ipc::git_inspect_commit,
            ipc::git_revert_commit,
            ipc::git_restore_vault_to_commit,
            ipc::git_restore_connection_to_commit,
            ipc::set_git_remote,
            ipc::update_vault_git_sync,
            ipc::set_vault_git_auth,
            ipc::test_git_remote,
            ipc::remove_git_remote,
            ipc::connect_git_remote,
            ipc::save_identity,
            ipc::delete_identity,
            ipc::link_vault_identity,
            ipc::approve_secret_host,
            ipc::open_session_log,
            ipc::read_session_log,
            ipc::search_session_logs,
            ipc::list_discovered_containers,
            ipc::open_logs_folder,
            ipc::refresh_sessions,
            ipc::update_settings,
            ipc::get_mcp_settings,
            ipc::save_mcp_settings,
            ipc::get_mcp_builtin_filters,
            ipc::get_ai_terminal_settings,
            ipc::save_ai_terminal_settings,
            ipc::terminal_open_local,
            ipc::terminal_open_ssh,
            ipc::terminal_list_sessions,
            ipc::terminal_write,
            ipc::terminal_resize,
            ipc::terminal_close,
            ipc::terminal_update_session_policy,
            ipc::terminal_ai_prompt,
            ipc::terminal_ai_cancel,
            ipc::check_for_updates,
            ipc::install_verified_update,
            ipc::get_install_info,
            ipc::run_package_manager_upgrade,
            ipc::check_external_update,
            ipc::restart_app,
            ipc::skip_update_version,
            ipc::tour_action,
        ])
        .run(tauri_context())
        .expect("failed to run the Pylora desktop shell");
}

fn tauri_context() -> tauri::Context<tauri::Wry> {
    tauri::generate_context!()
}

#[cfg(test)]
mod tests {
    #[test]
    fn default_window_icon_is_valid_rgba8() {
        let context = super::tauri_context();
        let icon = context
            .default_window_icon()
            .expect("Tauri context must embed a default window icon");
        assert!(icon.width() > 0 && icon.height() > 0);
        let expected_bytes = (icon.width() as usize) * (icon.height() as usize) * 4;
        assert_eq!(
            icon.rgba().len(),
            expected_bytes,
            "default window icon must be 8-bit RGBA (4 bytes/pixel); got {} bytes for {}x{}",
            icon.rgba().len(),
            icon.width(),
            icon.height()
        );
    }
}
