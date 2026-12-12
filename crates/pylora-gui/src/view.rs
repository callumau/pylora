//! GPUI presentation for the Pylora desktop shell.
//!
//! This module renders [`AppState`] only: filtering, variable resolution,
//! launch-spec building and lock semantics live in `state`.

use std::cell::OnceCell;
use std::time::Duration;

use gpui::prelude::*;
use gpui::{
    AnyElement, ClickEvent, Div, FocusHandle, FontWeight, Hsla, KeyDownEvent, Keystroke,
    MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, Pixels, SharedString, Stateful, div,
    px, rgb, rgba, transparent_black,
};

use crate::dialogs::{
    ConnectionFormState, EncryptionField, FormField, IdentityFormField, IdentityFormState,
    IdentityOverrideState, SECRET_SCHEMES, SecretAttributeKind, SecretPickerInput,
    SecretPickerState, UnlockDialogState, VaultCloneField, VaultCloneState, VaultCreateField,
    VaultCreateState, VaultEncryptionState, auth_method_label, identity_auth_label,
    secret_scheme_label,
};
use crate::palette::{CommandPaletteState, PaletteItem};
use crate::settings::{FONT_FAMILIES, PasswordManagerChoice};
use crate::state::{
    AppState, ContextMenuState, ContextMenuTarget, GitHistoryScope, IdentitiesTab, InspectorTab,
    OverlayBinding, ProtocolFilter, SettingsSection, Tone, log_layout_label,
    probe_all_providers_blocking, protocol_label,
};
use crate::text_input::split_at_cursor;
use crate::theme::{self, ThemePreset};
use pylora_git::GitRepo;
use pylora_logging::{
    DEFAULT_FILENAME_TEMPLATE, LogFolderLayout, SessionLogSummary, TimeBucket,
    classify_time_bucket, current_unix_secs, format_human_timestamp,
};
use uuid::Uuid;

/// Which identity list an inline editor writes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentityFormScope {
    /// Git-tracked identities of the active vault.
    Vault,
    /// This user's local personal identities.
    Personal,
}

/// Which splitter handle is being dragged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PaneEdge {
    /// Between the navigator and the center table.
    Sidebar,
    /// Between the center table and the inspector.
    Inspector,
}

/// An in-flight splitter drag: edge, pointer origin, and starting pane width.
#[derive(Debug, Clone, Copy)]
struct PaneDrag {
    edge: PaneEdge,
    origin_x: f32,
    origin_width: f32,
}

/// An in-flight folder drag inside the navigator tree.
///
/// A press only becomes a drag once the pointer travels more than five pixels
/// vertically, so ordinary clicks still select folders.
#[derive(Debug, Clone, Copy)]
struct FolderDragState {
    /// Folder that was pressed.
    folder_id: Uuid,
    /// Pointer `y` when the press started.
    origin_y: f32,
    /// True once the pointer crossed the drag threshold.
    active: bool,
    /// Sibling row currently under the pointer.
    over_folder_id: Option<Uuid>,
}

/// Root GPUI view for the three-band Pylora window.
pub struct PyloraApp {
    state: AppState,
    /// `Ctrl+K` command palette overlay.
    palette: CommandPaletteState,
    /// Splitter currently being dragged, if any.
    pane_drag: Option<PaneDrag>,
    /// Folder row currently being dragged for reordering, if any.
    folder_drag: Option<FolderDragState>,
    /// Whether the startup provider probe has been dispatched.
    providers_probed: bool,
    /// True while the text caret is in its visible blink phase.
    cursor_visible: bool,
    /// Whether the single 530 ms caret timer has been started.
    blink_started: bool,
    /// Keyboard focus target for the window root.
    ///
    /// `PyloraApp::new()` has no `Context`, so the handle is created on the
    /// first render, where `cx.focus_handle()` is available.
    focus_handle: OnceCell<FocusHandle>,
}

impl PyloraApp {
    /// Open the on-disk Git-backed vault and load local sessions.
    ///
    /// Secret providers are probed on a background executor right after the
    /// first paint (see [`Self::probe_providers`]), never here: spawning six
    /// provider CLIs synchronously would block the window from opening.
    #[must_use]
    pub fn new() -> Self {
        let mut state = AppState::load_default();
        state.load_sessions();
        Self {
            state,
            palette: CommandPaletteState::new(),
            pane_drag: None,
            folder_drag: None,
            providers_probed: false,
            cursor_visible: true,
            blink_started: false,
            focus_handle: OnceCell::new(),
        }
    }

    /// Start the single 530 ms caret blink timer once per app instance.
    ///
    /// The timer only flips the caret while a text input owns the keyboard, so
    /// an idle workspace never repaints (and costs no measurable CPU).
    fn start_caret_blink(&mut self, cx: &mut Context<Self>) {
        if self.blink_started {
            return;
        }
        self.blink_started = true;
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(530))
                    .await;
                let updated = this.update(cx, |view, cx| {
                    if view.state.text_input_active() || view.palette.open {
                        view.cursor_visible = !view.cursor_visible;
                        cx.notify();
                    } else if !view.cursor_visible {
                        // Leave the caret solid for the next focused input.
                        view.cursor_visible = true;
                        cx.notify();
                    }
                });
                if updated.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    /// Dispatch the startup provider probe once, off the UI thread.
    fn probe_providers(&mut self, cx: &mut Context<Self>) {
        if self.providers_probed {
            return;
        }
        self.providers_probed = true;
        cx.spawn(async move |this, cx| {
            let probes = cx
                .background_executor()
                .spawn(async { probe_all_providers_blocking() })
                .await;
            let _ = this.update(cx, |view, cx| {
                // The startup probe stays silent: the "Ready" status line is
                // more useful than restating the provider pills.
                view.state.apply_provider_probes(probes);
                cx.notify();
            });
        })
        .detach();
    }

    /// Re-probe every secret provider without blocking the window.
    fn refresh_providers_async(&mut self, cx: &mut Context<Self>) {
        self.state.provider_probe_started();
        cx.spawn(async move |this, cx| {
            let probes = cx
                .background_executor()
                .spawn(async { probe_all_providers_blocking() })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.state.apply_provider_probes(probes);
                view.state.provider_notice();
                cx.notify();
            });
        })
        .detach();
    }

    fn header(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .h(px(48.))
            .px_4()
            .flex_none()
            .bg(rgb(theme::panel()))
            .border_b_1()
            .border_color(rgb(theme::border()))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded_md()
                            .bg(rgb(theme::accent()))
                            .text_color(rgb(theme::canvas()))
                            .font_weight(FontWeight::BOLD)
                            .text_sm()
                            .child("Pylora"),
                    )
                    .child(self.protocol_pills(cx))
                    .child(self.new_connection_button(cx)),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(self.vault_pill())
                    .child(self.palette_button(cx))
                    .child(self.settings_button(cx))
                    .child(self.lock_pill(cx))
                    .child(
                        self.provider_pill_button(
                            "password-manager-pill",
                            self.state.password_manager_label(),
                            self.state.password_manager_tone(),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state
                                .open_settings_section(SettingsSection::PasswordManager);
                            this.refresh_providers_async(cx);
                            cx.notify();
                        })),
                    )
                    .child(
                        self.provider_pill_button(
                            "ssh-agent-pill",
                            self.state.ssh_agent_label(),
                            self.state.ssh_agent_tone(),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.refresh_providers_async(cx);
                            cx.notify();
                        })),
                    ),
            )
    }

    /// One grouped segmented control: only the active segment is filled.
    fn protocol_pills(&self, cx: &mut Context<Self>) -> Div {
        let mut pills = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_0p5()
            .p_0p5()
            .rounded_md()
            .bg(rgb(theme::canvas()))
            .border_1()
            .border_color(rgb(theme::border()));
        for (index, filter) in ProtocolFilter::ALL.iter().enumerate() {
            let filter = *filter;
            let active = self.state.protocol_filter == filter;
            pills = pills.child(
                div()
                    .id(("protocol-filter", index))
                    .px_2p5()
                    .py_0p5()
                    .rounded_sm()
                    .cursor_pointer()
                    .text_xs()
                    .bg(if active {
                        rgb(theme::surface())
                    } else {
                        rgb(theme::canvas())
                    })
                    .text_color(if active {
                        rgb(theme::text())
                    } else {
                        rgb(theme::muted())
                    })
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .hover(|style| style.text_color(rgb(theme::text())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.set_protocol_filter(filter);
                        cx.notify();
                    }))
                    .child(filter.label()),
            );
        }
        pills
    }

    /// Calm soft-tinted status chip: neutral text plus a coloured status dot.
    fn status_chip(&self, id: &'static str, label: String, tone: Tone) -> Stateful<Div> {
        let color = tone_color(tone);
        div()
            .id(id)
            .flex()
            .flex_row()
            .items_center()
            .gap_1p5()
            .px_2p5()
            .py_1()
            .rounded_md()
            .bg(rgb(theme::surface()))
            .border_1()
            .border_color(rgb(theme::border()))
            .text_xs()
            .text_color(rgb(theme::text()))
            .child(
                div()
                    .w(px(7.))
                    .h(px(7.))
                    .flex_none()
                    .rounded_full()
                    .bg(color),
            )
            .child(label)
    }

    fn vault_pill(&self) -> Div {
        div()
            .flex()
            .flex_row()
            .items_center()
            .gap_1p5()
            .px_2p5()
            .py_1()
            .rounded_md()
            .bg(rgb(theme::surface()))
            .border_1()
            .border_color(rgb(theme::border()))
            .text_xs()
            .text_color(rgb(theme::text()))
            .child(
                div()
                    .w(px(7.))
                    .h(px(7.))
                    .flex_none()
                    .rounded_full()
                    .bg(rgb(theme::accent())),
            )
            .child(format!(
                "{} · {}",
                self.state.active_vault.name, self.state.active_vault.branch
            ))
    }

    fn lock_pill(&self, cx: &mut Context<Self>) -> impl IntoElement {
        self.status_chip(
            "pqc-lock",
            self.state.vault_lock_label().to_owned(),
            self.state.vault_lock_tone(),
        )
        .cursor_pointer()
        .hover(|style| style.bg(rgb(theme::canvas())))
        .on_click(cx.listener(|this, _, _, cx| {
            // Locked: prompt for the password. Encrypted: drop the VMK.
            // Plaintext: route to the encryption card instead of a dead end.
            this.state.toggle_lock();
            cx.notify();
        }))
    }

    fn provider_pill_button(&self, id: &'static str, label: String, tone: Tone) -> Stateful<Div> {
        self.status_chip(id, label, tone)
            .cursor_pointer()
            .hover(|style| style.bg(rgb(theme::canvas())))
    }

    fn navigator(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .w(px(self.state.panes.sidebar_width))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(theme::panel()))
            .border_r_1()
            .border_color(rgb(theme::border()))
            .child(self.navigator_search(cx))
            .child(
                div()
                    .id("navigator-scroll")
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_y_scroll()
                    .px_3()
                    .pt_3()
                    .pb_2()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(self.navigator_vaults(cx)),
            )
            .child(self.navigator_tags(cx))
    }

    /// Live search over hosts, folders and tags, with a real blinking caret.
    fn navigator_search(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let query = self.state.search_query.clone();
        let focused = self.state.search_focused;
        let empty = query.trim().is_empty();
        let placeholder = "Search hosts, folders, #tags… (Ctrl+F)";
        let (before, after) = if focused {
            split_at_cursor(&query, self.state.search_cursor)
        } else {
            (query.as_str(), "")
        };
        let mut search = div()
            .id("search-bar")
            .mx_3()
            .mt_3()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .text_xs()
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.focus_search();
                cx.notify();
            }))
            .child(render_text_input_box(
                before,
                after,
                placeholder,
                focused,
                self.cursor_visible,
            ));
        if !empty {
            search = search.child(
                div()
                    .id("search-clear")
                    .flex_none()
                    .px_1()
                    .cursor_pointer()
                    .text_color(rgb(theme::muted()))
                    .hover(|style| style.text_color(rgb(theme::red())))
                    .on_click(cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        this.state.clear_search();
                        cx.notify();
                    }))
                    .child("×"),
            );
        }
        search
    }

    /// Collapsible `Vault → nested folders` tree with per-vault actions.
    fn navigator_vaults(&self, cx: &mut Context<Self>) -> Div {
        let mut section = div().flex_none().flex().flex_col().gap_1().child(
            div()
                .id("vaults-header")
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .cursor_pointer()
                .hover(|style| style.text_color(rgb(theme::text())))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.toggle_vaults_section();
                    cx.notify();
                }))
                .child(chevron(self.state.vaults_expanded))
                .child(section_title(&format!(
                    "VAULTS ({})",
                    self.state.vaults.len()
                ))),
        );

        if self.state.vaults_expanded {
            for (index, vault) in self.state.vaults.iter().enumerate() {
                let active = vault.active;
                let root = vault.root.clone();
                section = section.child(self.vault_row(vault, index, cx));
                if active && self.state.vault_expanded(&root) {
                    section = section.child(self.vault_tree(cx));
                }
            }

            section = section.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1p5()
                    .pt_2()
                    .child(ghost_sidebar_button(
                        ("vault-new", 0),
                        "+ New Vault",
                        cx,
                        |view| view.state.open_vault_create(),
                    ))
                    .child(ghost_sidebar_button(
                        ("vault-clone", 0),
                        "+ Clone Git",
                        cx,
                        |view| view.state.open_vault_clone(),
                    )),
            );

            // Workspace identities live right below the vault tree rather than
            // in global Settings: personal identities span every vault.
            section = section.child(
                div()
                    .id("identities-button")
                    .mt_1()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .cursor_pointer()
                    .bg(rgb(theme::surface()))
                    .hover(|style| style.bg(rgb(theme::canvas())))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.open_identities_modal();
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(theme::text()))
                            .child(self.state.identities_summary()),
                    ),
            );
        }

        section
    }

    /// One vault row: borderless chevron, lock dot plus name, compact ghost
    /// actions (`+` new top-level folder, `⚙` vault settings) and a count that
    /// shares the folder rows' right edge.
    fn vault_row(
        &self,
        vault: &crate::state::VaultSummary,
        index: usize,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let active = vault.active;
        let encrypted = vault.encrypted;
        let root = vault.root.clone();
        let expanded = self.state.vault_expanded(&root);
        let switch_root = root.clone();
        let menu_root = root.clone();
        let settings_root = root.clone();
        let folder_root = root.clone();
        let count = if active {
            self.state.connections.len().to_string()
        } else {
            "—".to_owned()
        };
        let menu_open = self
            .state
            .context_menu_target_is(&ContextMenuTarget::Vault(root.clone()));
        let accent: Hsla = rgb(theme::accent()).into();

        div()
            .id(("vault", index))
            .flex()
            .flex_row()
            .items_center()
            .gap_1p5()
            .h(px(34.))
            .px_2()
            .rounded_md()
            .cursor_pointer()
            .text_xs()
            .bg(if active || menu_open {
                accent.alpha(0.12)
            } else {
                Hsla::from(rgb(theme::panel()))
            })
            .text_color(rgb(theme::text()))
            .border_1()
            .border_color(if active || menu_open {
                accent.alpha(0.35)
            } else {
                transparent_black()
            })
            .hover(|style| style.bg(rgb(theme::surface())))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.state.select_vault_all_connections(switch_root.clone());
                cx.notify();
            }))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    let x: f32 = event.position.x.into();
                    let y: f32 = event.position.y.into();
                    this.state
                        .open_context_menu(x, y, ContextMenuTarget::Vault(menu_root.clone()));
                    cx.notify();
                }),
            )
            .child(
                div()
                    .id(("vault-chevron", index))
                    .w(px(16.))
                    .h(px(16.))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_sm()
                    .font_weight(FontWeight::BOLD)
                    .text_color(if expanded {
                        rgb(theme::accent())
                    } else {
                        rgb(theme::muted())
                    })
                    .cursor_pointer()
                    .hover(|style| style.text_color(rgb(theme::accent())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.state.toggle_vault_expanded(root.clone());
                        cx.notify();
                    }))
                    .child(if expanded { "▾" } else { "▸" }),
            )
            .child(
                div()
                    .w(px(6.))
                    .h(px(6.))
                    .flex_none()
                    .rounded_full()
                    .bg(if encrypted {
                        rgb(theme::green())
                    } else {
                        rgb(theme::muted())
                    })
                    .opacity(0.85),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(vault.name.clone()),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .flex_none()
                    .child(sidebar_icon_button(
                        ("vault-new-folder", index),
                        "+",
                        "New top-level folder",
                        cx,
                        move |view| view.state.open_vault_new_folder(folder_root.clone()),
                    ))
                    .child(sidebar_icon_button(
                        ("vault-settings-btn", index),
                        "⚙",
                        "Vault settings",
                        cx,
                        move |view| view.state.open_vault_settings(settings_root.clone()),
                    ))
                    .child(count_badge_width(count)),
            )
    }

    /// Full-screen click-away backdrop plus the floating context menu card.
    fn context_menu_overlay(&self, menu: &ContextMenuState, cx: &mut Context<Self>) -> Div {
        let mut items = div().flex().flex_col();
        match &menu.target {
            ContextMenuTarget::Vault(root) => {
                let settings_root = root.clone();
                let identities_root = root.clone();
                let history_root = root.clone();
                let folder_root = root.clone();
                items = items
                    .child(context_menu_item(
                        ("ctx-vault-settings", 0),
                        "Vault Settings",
                        cx,
                        move |view| view.state.open_vault_settings(settings_root.clone()),
                    ))
                    .child(context_menu_item(
                        ("ctx-vault-identities", 0),
                        "Vault Identities",
                        cx,
                        move |view| view.state.open_vault_identities(identities_root.clone()),
                    ))
                    .child(context_menu_item(
                        ("ctx-vault-history", 0),
                        "Git History (Vault)…",
                        cx,
                        move |view| view.state.open_vault_git_history(history_root.clone()),
                    ))
                    .child(context_menu_item(
                        ("ctx-vault-folder", 0),
                        "New Folder",
                        cx,
                        move |view| view.state.open_vault_new_folder(folder_root.clone()),
                    ))
                    .child(context_menu_item(
                        ("ctx-vault-lock", 0),
                        "Lock / Encrypt Vault",
                        cx,
                        |view| view.state.lock_vault(),
                    ));
            }
            ContextMenuTarget::Folder(folder_id) => {
                let folder_id = *folder_id;
                items = items
                    .child(context_menu_item(
                        ("ctx-folder-new", 0),
                        "New Subfolder",
                        cx,
                        move |view| view.state.open_new_subfolder(folder_id),
                    ))
                    .child(context_menu_item(
                        ("ctx-folder-up", 0),
                        "Move Up",
                        cx,
                        move |view| view.state.move_folder(folder_id, true),
                    ))
                    .child(context_menu_item(
                        ("ctx-folder-down", 0),
                        "Move Down",
                        cx,
                        move |view| view.state.move_folder(folder_id, false),
                    ))
                    .child(context_menu_item(
                        ("ctx-folder-delete", 0),
                        "Delete Folder",
                        cx,
                        move |view| view.state.request_delete_folder(folder_id),
                    ));
            }
            ContextMenuTarget::Connection(id) => {
                let id = *id;
                items = items
                    .child(context_menu_item(
                        ("ctx-conn-launch", 0),
                        "Launch",
                        cx,
                        move |view| view.state.launch(id),
                    ))
                    .child(context_menu_item(
                        ("ctx-conn-edit", 0),
                        "Edit Connection",
                        cx,
                        move |view| {
                            view.state.select_connection(id);
                            view.state.open_edit_connection();
                        },
                    ))
                    .child(context_menu_item(
                        ("ctx-conn-history", 0),
                        "Git History",
                        cx,
                        move |view| {
                            view.state.select_connection(id);
                            view.state
                                .set_git_scope(GitHistoryScope::SelectedConnection);
                            view.state.set_inspector_tab(InspectorTab::Git);
                        },
                    ))
                    .child(context_menu_item(
                        ("ctx-conn-delete", 0),
                        "Delete Connection",
                        cx,
                        move |view| {
                            view.state.select_connection(id);
                            view.state.delete_selected_connection();
                        },
                    ));
            }
        }

        div()
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .occlude()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _: &MouseDownEvent, _, cx| {
                    this.state.close_context_menu();
                    cx.notify();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _: &MouseDownEvent, _, cx| {
                    this.state.close_context_menu();
                    cx.notify();
                }),
            )
            .child(
                div()
                    .id("context-menu")
                    .absolute()
                    .left(px(menu.x))
                    .top(px(menu.y))
                    .w(px(220.))
                    .py_1()
                    .flex()
                    .flex_col()
                    .rounded_md()
                    .bg(rgb(theme::panel()))
                    .border_1()
                    .border_color(rgb(theme::accent()))
                    .shadow_md()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
                    .child(items),
            )
    }

    /// Unified tree inside the expanded active vault: nested folders, the
    /// virtual discovered SSH folder, and the inline subfolder editor.
    fn vault_tree(&self, cx: &mut Context<Self>) -> Div {
        let mut tree = div()
            .flex()
            .flex_col()
            .gap_1()
            .pl(px(8.))
            .pb_1()
            .border_l_1()
            .border_color(rgb(theme::border()));

        if self.state.new_folder_input.is_some() && self.state.new_folder_parent_id.is_none() {
            tree = tree.child(self.folder_editor_row(0, cx));
        }

        let locked = self.state.locked;
        for (index, node) in self.state.folder_tree().into_iter().enumerate() {
            let folder_id = node.folder.id;
            let active =
                self.state.folder_filter == Some(folder_id) && !self.state.show_discovered_folder;
            let depth = node.depth;
            let pending_delete = self.state.pending_delete_folder_id == Some(folder_id);

            let drag = self.folder_drag;
            let dragging = drag.is_some_and(|drag| drag.active && drag.folder_id == folder_id);
            let drop_target = drag.is_some_and(|drag| {
                drag.active && drag.folder_id != folder_id && drag.over_folder_id == Some(folder_id)
            });
            let accent: Hsla = rgb(theme::accent()).into();
            let hover_fill = Hsla::from(rgb(theme::surface())).alpha(0.6);

            let mut chevron_cell = div()
                .id(("folder-chevron", index))
                .w(px(16.))
                .h(px(16.))
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
                .text_sm()
                .font_weight(FontWeight::BOLD)
                .text_color(rgb(theme::muted()));
            if node.has_children {
                chevron_cell = chevron_cell
                    .cursor_pointer()
                    .hover(|style| style.text_color(rgb(theme::accent())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.state.toggle_folder_expanded(folder_id);
                        cx.notify();
                    }))
                    .child(if node.expanded { "▾" } else { "▸" });
            }

            let mut actions = div()
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .flex_none()
                .child(count_badge_width(node.count.to_string()));
            if !locked && pending_delete {
                actions =
                    actions
                        .child(
                            settings_pill(("folder-delete-confirm", index), "Confirm", false)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.state.request_delete_folder(folder_id);
                                    cx.notify();
                                })),
                        )
                        .child(
                            settings_pill(("folder-delete-cancel", index), "Cancel", false)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.state.cancel_pending_delete_folder();
                                    cx.notify();
                                })),
                        );
            }

            let row = div()
                .id(("folder", index))
                .flex()
                .flex_row()
                .items_center()
                .gap_1p5()
                .h(px(30.))
                .pl(px(8.0 + depth as f32 * 14.0))
                .pr_2()
                .rounded_md()
                .cursor_pointer()
                .text_xs()
                .bg(if active {
                    accent.alpha(0.14)
                } else {
                    Hsla::from(rgb(theme::panel()))
                })
                .text_color(if active {
                    rgb(theme::accent())
                } else {
                    rgb(theme::muted())
                })
                .font_weight(if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                })
                .opacity(if dragging { 0.45 } else { 1.0 })
                .when(drop_target, |this| {
                    this.border_t_2().border_color(rgb(theme::accent()))
                })
                .hover(move |style| style.bg(hover_fill))
                .on_click(cx.listener(move |this, _, _, cx| {
                    // A drag that just ended must not also select the folder.
                    if this.folder_drag.is_some_and(|drag| drag.active) {
                        return;
                    }
                    this.state.select_folder(folder_id);
                    cx.notify();
                }))
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                        cx.stop_propagation();
                        let x: f32 = event.position.x.into();
                        let y: f32 = event.position.y.into();
                        this.state
                            .open_context_menu(x, y, ContextMenuTarget::Folder(folder_id));
                        cx.notify();
                    }),
                )
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                        // Normal click selection stays live until the pointer
                        // actually travels far enough to become a drag.
                        this.folder_drag = Some(FolderDragState {
                            folder_id,
                            origin_y: event.position.y.into(),
                            active: false,
                            over_folder_id: None,
                        });
                        cx.notify();
                    }),
                )
                .on_mouse_move(cx.listener(move |this, event: &MouseMoveEvent, _, cx| {
                    let Some(mut drag) = this.folder_drag else {
                        return;
                    };
                    let current_y: f32 = event.position.y.into();
                    if !drag.active {
                        if (current_y - drag.origin_y).abs() <= 5.0 {
                            return;
                        }
                        drag.active = true;
                    }
                    drag.over_folder_id = Some(folder_id);
                    this.folder_drag = Some(drag);
                    cx.notify();
                }))
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseUpEvent, _, cx| {
                        let Some(drag) = this.folder_drag.take() else {
                            return;
                        };
                        if !drag.active {
                            return;
                        }
                        cx.stop_propagation();
                        if let Some(target_id) = drag.over_folder_id
                            && target_id != drag.folder_id
                        {
                            this.state.reorder_folder_before(drag.folder_id, target_id);
                        }
                        cx.notify();
                    }),
                )
                .child(chevron_cell)
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .child(node.folder.name.clone()),
                )
                .child(actions);

            tree = tree.child(row);
            if self.state.new_folder_input.is_some()
                && self.state.new_folder_parent_id == Some(folder_id)
            {
                tree = tree.child(self.folder_editor_row(depth + 1, cx));
            }
        }

        let discovered_active = self.state.show_discovered_folder;
        tree = tree.child(
            div()
                .id("folder-discovered")
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .px_2()
                .py_1()
                .rounded_sm()
                .cursor_pointer()
                .text_xs()
                .bg(if discovered_active {
                    rgb(theme::surface())
                } else {
                    rgb(theme::panel())
                })
                .text_color(if discovered_active {
                    rgb(theme::accent())
                } else {
                    rgb(theme::muted())
                })
                .hover(|style| style.bg(rgb(theme::surface())))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.select_discovered_folder();
                    cx.notify();
                }))
                .child(
                    div()
                        .w(px(22.))
                        .h(px(22.))
                        .flex_none()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_color(rgb(theme::accent()))
                        .child("⌁"),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .child("Discovered (SSH Config)"),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .flex_none()
                        .child(count_badge_width(self.state.discovered.len().to_string())),
                ),
        );
        if let Some(error) = &self.state.discovery_error {
            tree = tree.child(
                div()
                    .px_2()
                    .text_xs()
                    .text_color(rgb(theme::red()))
                    .child(format!("Discovery failed: {error}")),
            );
        }
        tree
    }

    /// Inline folder-name editor, indented under the parent it creates in.
    fn folder_editor_row(&self, depth: usize, cx: &mut Context<Self>) -> Stateful<Div> {
        let buffer = self.state.new_folder_input.clone().unwrap_or_default();
        div()
            .id("new-folder-row")
            .flex()
            .flex_row()
            .items_center()
            .gap_1()
            .pl(px(depth as f32 * 14.0))
            .child(render_text_input_box(
                &buffer,
                "",
                "Folder name",
                true,
                self.cursor_visible,
            ))
            .child(
                settings_pill(("folder-save", 0), "Save", true).on_click(cx.listener(
                    |this, _, _, cx| {
                        cx.stop_propagation();
                        this.state.save_new_folder();
                        cx.notify();
                    },
                )),
            )
            .child(
                settings_pill(("folder-cancel", 0), "Cancel", false).on_click(cx.listener(
                    |this, _, _, cx| {
                        cx.stop_propagation();
                        this.state.cancel_new_folder();
                        cx.notify();
                    },
                )),
            )
    }

    /// Tag chips, folded shut by default so the vault tree dominates.
    fn navigator_tags(&self, cx: &mut Context<Self>) -> Div {
        let tag_counts = self.state.tag_counts();
        let mut tags_header = div()
            .id("tags-header")
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .cursor_pointer()
            .hover(|style| style.text_color(rgb(theme::text())))
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.toggle_tags_section();
                cx.notify();
            }))
            .child(chevron(self.state.tags_expanded));
        tags_header = if self.state.tags_expanded {
            tags_header.child(section_title_with_hint(
                &format!("TAGS ({})", tag_counts.len()),
                "Ctrl+click",
            ))
        } else {
            tags_header.child(section_title(&format!("TAGS ({})", tag_counts.len())))
        };

        let mut tags = div()
            .flex_none()
            .px_3()
            .py_2()
            .flex()
            .flex_col()
            .gap_1()
            .border_t_1()
            .border_color(rgb(theme::border()))
            .child(tags_header);
        if self.state.tags_expanded {
            for (index, (tag, count)) in tag_counts.into_iter().enumerate() {
                let filter_tag = tag.clone();
                let active = self.state.tag_filters.contains(&tag);
                let label = format!("#{tag}  {count}");
                tags = tags.child(
                    div()
                        .id(("tag", index))
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .cursor_pointer()
                        .text_xs()
                        .bg(if active {
                            rgb(theme::surface())
                        } else {
                            rgb(theme::panel())
                        })
                        .text_color(if active {
                            rgb(theme::accent())
                        } else {
                            rgb(theme::muted())
                        })
                        .hover(|style| style.bg(rgb(theme::surface())))
                        .on_click(cx.listener(move |this, event: &ClickEvent, _, cx| {
                            let multi = event.modifiers().control || event.modifiers().platform;
                            this.state.select_tag(&filter_tag, multi);
                            cx.notify();
                        }))
                        .child(label),
                );
            }
        }
        tags
    }

    fn table(&self, cx: &mut Context<Self>) -> Div {
        let discovered_mode = self.state.show_discovered_folder;
        let mut list = div()
            .id("connection-list")
            .flex_1()
            .min_h(px(0.))
            .overflow_y_scroll()
            .flex()
            .flex_col();

        if discovered_mode {
            if self.state.discovered.is_empty() {
                let text = match &self.state.discovery_error {
                    Some(error) => format!("Discovery failed: {error}"),
                    None => "No hosts found in ~/.ssh/config.".to_owned(),
                };
                list = list.child(empty_state(&text));
            } else {
                for (index, device) in self.state.discovered.iter().enumerate() {
                    list = list.child(self.discovered_row(index, device, cx));
                }
            }
        } else {
            let visible = self.state.visible_connections();
            if visible.is_empty() {
                list = list.child(empty_state("No connections match these filters."));
            } else {
                for (index, conn) in visible.into_iter().enumerate() {
                    list = list.child(self.table_row(index, conn, cx));
                }
            }
        }

        let (counts, filters) = if discovered_mode {
            (
                format!("{} discovered host(s)", self.state.discovered.len()),
                "source ~/.ssh/config · Enter launches the highlighted host".to_owned(),
            )
        } else {
            (
                format!(
                    "{} of {} connections",
                    self.state.visible_connections().len(),
                    self.state.connections.len()
                ),
                self.filter_summary(),
            )
        };

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w(px(0.))
            .bg(rgb(theme::canvas()))
            .child(if discovered_mode {
                self.discovered_table_header()
            } else {
                self.table_header()
            })
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .h(px(26.))
                    .px_3()
                    .flex_none()
                    .border_b_1()
                    .border_color(rgb(theme::border()))
                    .text_xs()
                    .text_color(rgb(theme::muted()))
                    .child(counts)
                    .child(filters),
            )
            .child(list)
    }

    fn discovered_table_header(&self) -> Div {
        div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .h(px(34.))
            .px_4()
            .flex_none()
            .bg(rgb(theme::panel()))
            .border_b_1()
            .border_color(rgb(theme::border()))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(theme::muted()))
            .child(div().flex_1().min_w(px(140.)).child("Name"))
            .child(div().w(px(64.)).child("Proto"))
            .child(div().w(px(190.)).child("Endpoint"))
            .child(div().w(px(72.)).child("Import"))
            .child(div().w(px(72.)).child("Launch"))
    }

    fn discovered_row(
        &self,
        index: usize,
        device: &pylora_core::DiscoveredDevice,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let selected = self.state.selected_discovered.as_deref() == Some(device.id.as_str());
        let label = protocol_label(&device.protocol).to_owned();
        let color = protocol_color(&label);
        let locked = self.state.locked;
        let row_id = device.id.clone();
        let accent: Hsla = rgb(theme::accent()).into();
        let hairline: Hsla = rgb(theme::border()).into();
        let hairline = hairline.alpha(0.45);

        div()
            .id(("discovered-row", index))
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .px_4()
            .py_2()
            .flex_none()
            .border_b_1()
            .border_color(hairline)
            .bg(if selected {
                accent.alpha(0.10)
            } else {
                Hsla::from(rgb(theme::canvas()))
            })
            .hover(|style| style.bg(rgb(theme::surface())))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| {
                this.state.select_discovered(&row_id);
                cx.notify();
            }))
            .child(
                div()
                    .flex_1()
                    .min_w(px(140.))
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_color(if selected {
                        rgb(theme::accent())
                    } else {
                        rgb(theme::text())
                    })
                    .child(device.label.clone()),
            )
            .child(
                div()
                    .w(px(64.))
                    .child(badge(label, color, rgb(theme::surface()).into())),
            )
            .child(
                div()
                    .w(px(190.))
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_xs()
                    .text_color(rgb(theme::muted()))
                    .child(device.endpoint.clone()),
            )
            .child(
                div()
                    .id(("import-discovered-row", index))
                    .w(px(72.))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .py_1()
                    .rounded_sm()
                    .bg(rgb(theme::surface()))
                    .border_1()
                    .border_color(rgb(theme::border()))
                    .text_color(rgb(theme::accent()))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_xs()
                    .cursor_pointer()
                    .hover(|style| style.opacity(0.85))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.state.import_discovered(index);
                        cx.notify();
                    }))
                    .child("Import"),
            )
            .child(
                div()
                    .id(("launch-discovered-row", index))
                    .w(px(72.))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .py_1()
                    .rounded_sm()
                    .bg(if locked {
                        rgb(theme::surface())
                    } else {
                        rgb(theme::accent())
                    })
                    .text_color(if locked {
                        rgb(theme::muted())
                    } else {
                        rgb(theme::canvas())
                    })
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_xs()
                    .cursor_pointer()
                    .hover(|style| style.opacity(0.85))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.state.launch_discovered(index);
                        cx.notify();
                    }))
                    .child(if locked { "Locked" } else { "Launch" }),
            )
    }
    fn table_header(&self) -> Div {
        div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .h(px(34.))
            .px_4()
            .flex_none()
            .bg(rgb(theme::panel()))
            .border_b_1()
            .border_color(rgb(theme::border()))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(theme::muted()))
            .child(div().flex_1().min_w(px(140.)).child("Name"))
            .child(div().w(px(64.)).child("Protocol"))
            .child(div().w(px(190.)).child("Host"))
            .child(div().w(px(76.)).child("Override"))
            .child(div().w(px(150.)).child("Tags"))
            .child(div().w(px(72.)).child("Action"))
    }

    fn table_row(
        &self,
        index: usize,
        conn: &pylora_core::ConnectionEntry,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let selected = self.state.selected == Some(conn.id);
        let menu_open = self
            .state
            .context_menu_target_is(&ContextMenuTarget::Connection(conn.id));
        let overridden = self.state.has_local_override(conn);
        let label = protocol_label(&conn.protocol).to_owned();
        let color = protocol_color(&label);
        let host = self.state.display_host(conn);
        let port = self.state.effective_port(conn);
        let locked = self.state.locked;
        let row_id = conn.id;
        let launch_id = conn.id;
        let menu_id = conn.id;
        let accent: Hsla = rgb(theme::accent()).into();
        let hairline: Hsla = rgb(theme::border()).into();
        let hairline = hairline.alpha(0.45);

        let mut tags = div()
            .w(px(150.))
            .flex()
            .flex_row()
            .gap_1()
            .overflow_hidden();
        for tag in &conn.tags {
            tags = tags.child(
                div()
                    .px_1p5()
                    .py_0p5()
                    .rounded_sm()
                    .bg(rgb(theme::surface()))
                    .text_xs()
                    .text_color(rgb(theme::muted()))
                    .child(format!("#{tag}")),
            );
        }

        // The selection bar lives on the wrapper so the row keeps its subtle
        // bottom hairline instead of tinting every border accent-coloured.
        div()
            .flex_none()
            .when(selected, |this| {
                this.border_l_2().border_color(rgb(theme::accent()))
            })
            .child(
                div()
                    .id(("row", index))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .py_2()
                    .border_b_1()
                    .border_color(hairline)
                    .bg(if selected || menu_open {
                        accent.alpha(0.10)
                    } else {
                        Hsla::from(rgb(theme::canvas()))
                    })
                    .hover(|style| style.bg(rgb(theme::surface())))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.select_connection(row_id);
                        cx.notify();
                    }))
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                            cx.stop_propagation();
                            let x: f32 = event.position.x.into();
                            let y: f32 = event.position.y.into();
                            this.state.open_context_menu(
                                x,
                                y,
                                ContextMenuTarget::Connection(menu_id),
                            );
                            cx.notify();
                        }),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(140.))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_color(rgb(theme::text()))
                            .child(conn.name.clone()),
                    )
                    .child(
                        div().w(px(64.)).child(
                            div()
                                .px_2()
                                .py_0p5()
                                .rounded_full()
                                .bg(color.alpha(0.14))
                                .text_color(color)
                                .text_xs()
                                .child(label),
                        ),
                    )
                    .child(
                        div()
                            .w(px(190.))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_xs()
                            .text_color(rgb(theme::muted()))
                            .child(format!("{host}:{port}")),
                    )
                    .child(
                        div()
                            .w(px(76.))
                            .text_xs()
                            .text_color(if overridden {
                                rgb(theme::green())
                            } else {
                                rgb(theme::muted())
                            })
                            .child(if overridden { "● local" } else { "—" }),
                    )
                    .child(tags)
                    .child(
                        div()
                            .id(("launch", index))
                            .w(px(72.))
                            .flex_none()
                            .flex()
                            .items_center()
                            .justify_center()
                            .py_1()
                            .rounded_sm()
                            .bg(if locked {
                                rgb(theme::surface())
                            } else {
                                rgb(theme::accent())
                            })
                            .text_color(if locked {
                                rgb(theme::muted())
                            } else {
                                rgb(theme::canvas())
                            })
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_xs()
                            .cursor_pointer()
                            .hover(|style| style.opacity(0.85))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.state.launch(launch_id);
                                cx.notify();
                            }))
                            .child(if locked { "Locked" } else { "Launch" }),
                    ),
            )
    }

    fn filter_summary(&self) -> String {
        let mut parts = vec![format!("protocol {}", self.state.protocol_filter.label())];
        if let Some(folder_id) = self.state.folder_filter {
            parts.push(format!(
                "folder {}",
                self.state.folder_name(folder_id).unwrap_or("?")
            ));
        }
        if !self.state.tag_filters.is_empty() {
            let tags = self
                .state
                .tag_filters
                .iter()
                .map(|tag| format!("#{tag}"))
                .collect::<Vec<_>>()
                .join(" ");
            parts.push(format!("tags {tags}"));
        }
        parts.join(" · ")
    }

    fn new_connection_button(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let locked = self.state.locked;
        div()
            .id("new-connection")
            .px_3()
            .py_1()
            .rounded_md()
            .cursor_pointer()
            .text_xs()
            .bg(if locked {
                rgb(theme::surface())
            } else {
                rgb(theme::accent())
            })
            .text_color(if locked {
                rgb(theme::muted())
            } else {
                rgb(theme::canvas())
            })
            .font_weight(FontWeight::SEMIBOLD)
            .hover(|style| style.opacity(0.88))
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.open_add_connection();
                cx.notify();
            }))
            .child("+ New")
    }

    fn settings_button(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let active = self.state.show_settings;
        div()
            .id("settings-button")
            .px_2()
            .py_0p5()
            .rounded_sm()
            .cursor_pointer()
            .text_xs()
            .bg(if active {
                rgb(theme::surface())
            } else {
                rgb(theme::panel())
            })
            .text_color(if active {
                rgb(theme::accent())
            } else {
                rgb(theme::muted())
            })
            .border_1()
            .border_color(if active {
                rgb(theme::accent())
            } else {
                rgb(theme::border())
            })
            .hover(|style| style.bg(rgb(theme::surface())))
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.toggle_settings();
                cx.notify();
            }))
            .child("Settings")
    }

    fn palette_button(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let active = self.palette.open;
        div()
            .id("palette-button")
            .px_2()
            .py_0p5()
            .rounded_sm()
            .cursor_pointer()
            .text_xs()
            .bg(if active {
                rgb(theme::surface())
            } else {
                rgb(theme::panel())
            })
            .text_color(if active {
                rgb(theme::accent())
            } else {
                rgb(theme::muted())
            })
            .border_1()
            .border_color(if active {
                rgb(theme::accent())
            } else {
                rgb(theme::border())
            })
            .hover(|style| style.bg(rgb(theme::surface())))
            .on_click(cx.listener(|this, _, _, cx| {
                this.palette.toggle();
                cx.notify();
            }))
            .child("Ctrl+K")
    }

    /// 4px draggable splitter between two panes; double-click restores default.
    fn splitter(&self, edge: PaneEdge, cx: &mut Context<Self>) -> Stateful<Div> {
        div()
            .id(("splitter", edge as usize))
            .w(px(4.))
            .flex_none()
            .h_full()
            .cursor_col_resize()
            .bg(rgb(theme::border()))
            .hover(|style| style.bg(rgb(theme::accent())))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    if event.click_count >= 2 {
                        this.pane_drag = None;
                        match edge {
                            PaneEdge::Sidebar => this.state.reset_sidebar_width(),
                            PaneEdge::Inspector => this.state.reset_inspector_width(),
                        }
                    } else {
                        let origin_width = match edge {
                            PaneEdge::Sidebar => this.state.panes.sidebar_width,
                            PaneEdge::Inspector => this.state.panes.inspector_width,
                        };
                        this.pane_drag = Some(PaneDrag {
                            edge,
                            origin_x: event.position.x.into(),
                            origin_width,
                        });
                    }
                    cx.notify();
                }),
            )
    }

    fn palette_results(&self) -> Vec<PaletteItem> {
        self.palette.results(&self.state.connections)
    }

    /// Run the highlighted palette item: launch a connection or run an action.
    fn run_palette_item(&mut self, item: &PaletteItem) {
        self.palette.hide();
        match item {
            PaletteItem::Connection { id, .. } => {
                self.state.select_connection(*id);
                self.state.launch(*id);
            }
            PaletteItem::Action(action) => self.state.run_palette_action(*action),
        }
    }

    /// Route one keystroke into the open palette; returns `true` when consumed.
    fn handle_palette_key(&mut self, keystroke: &Keystroke) -> bool {
        match keystroke.key.as_str() {
            "escape" => {
                self.palette.hide();
                true
            }
            "up" => {
                self.palette.select_prev();
                true
            }
            "down" => {
                let len = self.palette_results().len();
                self.palette.select_next(len);
                true
            }
            "enter" => {
                let results = self.palette_results();
                match self.palette.selected_item(&results).cloned() {
                    Some(item) => self.run_palette_item(&item),
                    None => self.palette.hide(),
                }
                true
            }
            "backspace" => {
                self.palette.pop_char();
                true
            }
            "space" => {
                self.palette.push_char(' ');
                true
            }
            _ => {
                if keystroke.modifiers.control
                    || keystroke.modifiers.alt
                    || keystroke.modifiers.platform
                {
                    return true;
                }
                match &keystroke.key_char {
                    Some(text) => {
                        for character in text.chars().filter(|character| !character.is_control()) {
                            self.palette.push_char(character);
                        }
                        true
                    }
                    None => false,
                }
            }
        }
    }

    /// Centered modal overlay: search input, results, keyboard hints.
    fn palette_overlay(&self, cx: &mut Context<Self>) -> Div {
        let results = self.palette_results();
        let mut rows = div()
            .id("palette-results")
            .max_h(px(340.))
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_0p5()
            .p_2();

        if results.is_empty() {
            rows = rows.child(empty_state("No matching connections or actions."));
        }

        for (index, item) in results.iter().enumerate() {
            let selected = index == self.palette.selected;
            let label = item.label().to_owned();
            let detail = item.detail().to_owned();
            let badge_label = item.badge().to_owned();
            let badge_color = if matches!(item, PaletteItem::Action(_)) {
                rgb(theme::amber()).into()
            } else {
                protocol_color(&badge_label)
            };
            let item = item.clone();
            rows = rows.child(
                div()
                    .id(("palette-item", index))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py_1p5()
                    .rounded_sm()
                    .cursor_pointer()
                    .bg(if selected {
                        rgb(theme::surface())
                    } else {
                        rgb(theme::panel())
                    })
                    .hover(|style| style.bg(rgb(theme::surface())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.run_palette_item(&item);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_color(rgb(theme::text()))
                            .child(label),
                    )
                    .child(
                        div()
                            .max_w(px(220.))
                            .flex_none()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_xs()
                            .text_color(rgb(theme::muted()))
                            .child(detail),
                    )
                    .child(badge(
                        badge_label,
                        badge_color,
                        rgb(theme::surface()).into(),
                    )),
            );
        }

        let query = self.palette.query.clone();

        div()
            .absolute()
            .inset_0()
            .flex()
            .flex_col()
            .items_center()
            .pt(px(88.))
            .bg(rgba(0x0d_11_17_cc))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.palette.hide();
                    this.pane_drag = None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .w(px(560.))
                    .flex()
                    .flex_col()
                    .rounded_lg()
                    .overflow_hidden()
                    .bg(rgb(theme::panel()))
                    .border_1()
                    .border_color(rgb(theme::accent()))
                    .shadow_lg()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .px_3()
                            .py_2()
                            .flex_none()
                            .border_b_1()
                            .border_color(rgb(theme::border()))
                            .child(
                                div()
                                    .flex_none()
                                    .text_color(rgb(theme::accent()))
                                    .child("⌘"),
                            )
                            .child(
                                render_text_input_box(
                                    &query,
                                    "",
                                    "Type a connection or command…",
                                    true,
                                    self.cursor_visible,
                                )
                                .font_family("monospace"),
                            )
                            .child(count_badge(results.len())),
                    )
                    .child(rows)
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_3()
                            .px_3()
                            .py_2()
                            .flex_none()
                            .border_t_1()
                            .border_color(rgb(theme::border()))
                            .text_xs()
                            .text_color(rgb(theme::muted()))
                            .child("↑↓ Navigate")
                            .child("Enter Run")
                            .child("Esc Close")
                            .child("Ctrl+K Toggle"),
                    ),
            )
    }

    /// Centered Settings popup: left category rail, right scrolling content.
    fn settings_modal(&self, cx: &mut Context<Self>) -> Div {
        div()
            .absolute()
            .inset_0()
            .occlude()
            .flex()
            .items_center()
            .justify_center()
            .p_6()
            .bg(gpui::black().opacity(0.72))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.state.close_settings();
                    cx.notify();
                }),
            )
            .child(
                div()
                    .id("settings-modal")
                    .w_full()
                    .h_full()
                    .max_w(px(1240.))
                    .max_h(px(860.))
                    .min_w(px(620.))
                    .min_h(px(460.))
                    .flex()
                    .flex_row()
                    .rounded_lg()
                    .overflow_hidden()
                    .bg(rgb(theme::panel()))
                    .border_1()
                    .border_color(rgb(theme::accent()))
                    .shadow_lg()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(self.settings_rail(cx))
                    .child(self.settings_pane(cx)),
            )
    }

    /// Left rail: title plus one quick-click button per [`SettingsSection`].
    fn settings_rail(&self, cx: &mut Context<Self>) -> Div {
        let mut rail = div()
            .w(px(220.))
            .flex_none()
            .h_full()
            .px_2()
            .py_3()
            .flex()
            .flex_col()
            .gap_1()
            .bg(rgb(theme::canvas()))
            .border_r_1()
            .border_color(rgb(theme::border()))
            .child(
                div()
                    .px_1()
                    .pb_2()
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(theme::text()))
                            .child("Settings"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::muted()))
                            .child("Preferences · never in Git"),
                    ),
            );

        for (index, section) in SettingsSection::ALL.into_iter().enumerate() {
            let active = self.state.settings_section == section;
            rail = rail.child(
                div()
                    .id(("settings-section", index))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py_1p5()
                    .rounded_sm()
                    .cursor_pointer()
                    .bg(if active {
                        rgb(theme::surface())
                    } else {
                        rgb(theme::canvas())
                    })
                    .hover(|style| style.bg(rgb(theme::surface())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.set_settings_section(section);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .w(px(2.))
                            .h(px(14.))
                            .flex_none()
                            .rounded_sm()
                            .bg(if active {
                                rgb(theme::accent())
                            } else {
                                rgb(theme::canvas())
                            }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(if active {
                                rgb(theme::accent())
                            } else {
                                rgb(theme::muted())
                            })
                            .child(section.label()),
                    ),
            );
        }
        rail
    }

    /// Right pane: section heading, Close button and only that section's cards.
    fn settings_pane(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let section = self.state.settings_section;
        let content = match section {
            SettingsSection::Terminal => self.terminal_settings_card(cx),
            SettingsSection::PasswordManager => self.password_manager_settings_card(cx),
            SettingsSection::Logging => self.logging_settings_card(cx),
            SettingsSection::GitVault => self.git_settings_card(cx),
            SettingsSection::Appearance => self.appearance_settings_card(cx),
            SettingsSection::About => self.about_settings_card(cx),
        };

        div()
            .id("settings-pane")
            .flex_1()
            .min_w(px(0.))
            .h_full()
            .overflow_y_scroll()
            .bg(rgb(theme::panel()))
            .p_5()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_start()
                    .justify_between()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(theme::text()))
                                    .child(section.label()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::muted()))
                                    .child(section.subtitle()),
                            ),
                    )
                    .child(
                        settings_pill(("close-settings", 0), "Close (Esc)", false).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.state.close_settings();
                                cx.notify();
                            }),
                        ),
                    ),
            )
            .child(content)
    }

    /// Password Manager: backend pills, live provider status, URI hints.
    fn password_manager_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let choice = self.state.settings.password_manager;
        let mut pills = div().flex().flex_row().flex_wrap().items_center().gap_2();
        for (index, option) in PasswordManagerChoice::ALL.into_iter().enumerate() {
            pills = pills.child(
                settings_pill(
                    ("password-manager-choice", index),
                    option.label(),
                    choice == option,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.state.set_password_manager(option);
                    cx.notify();
                })),
            );
        }

        let mut providers = div().flex().flex_col().gap_1();
        for (index, provider) in self.state.provider_summaries().into_iter().enumerate() {
            providers = providers.child(
                div()
                    .id(("provider-status", index))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(rgb(theme::surface()))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::text()))
                                    .child(provider.name),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::muted()))
                                    .child(provider.scheme),
                            ),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_xs()
                            .text_color(tone_color(provider.tone))
                            .child(provider.status),
                    ),
            );
        }

        settings_card("Password Manager")
            .child(div().text_xs().text_color(rgb(theme::muted())).child(
                "Pylora keeps no password database: vault files store secret references that \
                         are resolved by the chosen backend at launch time.",
            ))
            .child(pills)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(section_title_with_hint(
                        "Provider status",
                        "live probes — SSH agent included",
                    ))
                    .child(providers)
                    .child(
                        settings_pill(("refresh-providers", 0), "Refresh Status", false).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.refresh_providers_async(cx);
                                cx.notify();
                            }),
                        ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(section_title("Secret URI schemes"))
                    .child(div().text_xs().text_color(rgb(theme::muted())).child(
                        "keychain:// · op:// · bw:// · keepassxc:// · pass:// · \
                                 ssh-agent://",
                    )),
            )
    }

    /// Workspace Identities modal: personal identities plus active-vault ones.
    fn identities_modal(&self, cx: &mut Context<Self>) -> Div {
        let mut tabs = div().flex().flex_row().items_center().gap_2().flex_wrap();
        for (index, tab) in IdentitiesTab::ALL.into_iter().enumerate() {
            let active = self.state.identities_tab == tab;
            tabs = tabs.child(
                settings_pill(
                    ("identities-tab", index),
                    &tab.label(&self.state.active_vault.name),
                    active,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.state.set_identities_tab(tab);
                    cx.notify();
                })),
            );
        }

        let content = match self.state.identities_tab {
            IdentitiesTab::Personal => self.identities_personal_tab(cx),
            IdentitiesTab::Vault => self.identities_vault_tab(cx),
        };

        div()
            .absolute()
            .inset_0()
            .occlude()
            .flex()
            .items_center()
            .justify_center()
            .p_6()
            .bg(gpui::black().opacity(0.72))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.state.close_identities_modal();
                    cx.notify();
                }),
            )
            .child(
                div()
                    .id("identities-modal")
                    .w_full()
                    .h_full()
                    .max_w(px(1080.))
                    .max_h(px(780.))
                    .min_w(px(620.))
                    .min_h(px(420.))
                    .flex()
                    .flex_col()
                    .rounded_lg()
                    .overflow_hidden()
                    .bg(rgb(theme::panel()))
                    .border_1()
                    .border_color(rgb(theme::accent()))
                    .shadow_lg()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_start()
                            .justify_between()
                            .gap_3()
                            .px_5()
                            .py_4()
                            .flex_none()
                            .border_b_1()
                            .border_color(rgb(theme::border()))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(rgb(theme::text()))
                                            .child("Identities"),
                                    )
                                    .child(div().text_xs().text_color(rgb(theme::muted())).child(
                                        "Personal identities stay local; vault identities \
                                                 stay in Git.",
                                    )),
                            )
                            .child(
                                settings_pill(("close-identities", 0), "Close (Esc)", false)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.close_identities_modal();
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(div().px_5().py_3().flex_none().child(tabs))
                    .child(
                        div()
                            .id("identities-content")
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scroll()
                            .px_5()
                            .pb_5()
                            .flex()
                            .flex_col()
                            .gap_3()
                            .child(content),
                    ),
            )
    }

    /// Personal identities: reusable across every vault, never in Git.
    fn identities_personal_tab(&self, cx: &mut Context<Self>) -> Div {
        let mut tab = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(div().text_xs().text_color(rgb(theme::muted())).child(
                "Stored locally (~/.config/pylora/identities.json, 0600) — never pushed to \
                 Git. Reusable across your Personal Vault and every Shared Team Vault.",
            ))
            .child(
                settings_pill(
                    ("personal-identity-new", 0),
                    "+ New Personal Identity",
                    false,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.open_personal_identity_form_add();
                    cx.notify();
                })),
            );

        if self.state.personal_identities.is_empty() {
            tab = tab.child(empty_state(
                "No personal identities yet — create one to reuse across every vault.",
            ));
        }

        for (index, identity) in self.state.personal_identities.iter().enumerate() {
            tab = tab.child(self.personal_identity_row(index, identity, cx));
        }
        if let Some(form) = self.state.personal_identity_form.as_ref() {
            tab = tab.child(self.identity_form_panel(form, IdentityFormScope::Personal, cx));
        }
        tab
    }

    /// Vault identities: one-click personal linking, Git-safe editing.
    fn identities_vault_tab(&self, cx: &mut Context<Self>) -> Div {
        let mut tab = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(div().text_xs().text_color(rgb(theme::muted())).child(
                "Scoped to this vault. Link any Team Slot to one of your Personal Identities \
                 in 1 click — zero personal data enters Git.",
            ))
            .child(
                settings_pill(("identity-new", 0), "+ New Vault Identity", false).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.state.open_identity_form_add();
                        cx.notify();
                    }),
                ),
            );

        if self.state.identities.is_empty() {
            tab = tab.child(empty_state(
                "No identities in this vault yet — create one to share a login across connections.",
            ));
        }

        for (index, identity) in self.state.identities.iter().enumerate() {
            tab = tab.child(self.vault_identity_row(index, identity, cx));
        }
        if self.state.identity_override.is_some() {
            tab = tab.child(self.identity_override_panel(cx));
        }
        if let Some(form) = self.state.identity_form.as_ref() {
            tab = tab.child(self.identity_form_panel(form, IdentityFormScope::Vault, cx));
        }
        tab
    }

    /// One personal identity row: local badge, Edit and two-click Delete.
    fn personal_identity_row(
        &self,
        index: usize,
        identity: &pylora_core::IdentityEntry,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let id = identity.id;
        let confirming = self.state.pending_delete_personal_identity_id == Some(id);
        let surface: Hsla = rgb(theme::surface()).into();
        let badges = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_1()
            .child(badge(
                identity_auth_label(identity.auth_method),
                rgb(theme::accent()).into(),
                surface,
            ))
            .child(badge(
                "Personal · all vaults",
                rgb(theme::green()).into(),
                surface,
            ));

        let mut actions = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_1()
            .flex_none()
            .child(
                settings_pill(("personal-identity-edit", index), "Edit", false).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.state.open_personal_identity_form_edit(id);
                        cx.notify();
                    }),
                ),
            )
            .child(
                settings_pill(
                    ("personal-identity-delete", index),
                    if confirming {
                        "Confirm Delete"
                    } else {
                        "Delete"
                    },
                    false,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if this.state.pending_delete_personal_identity_id == Some(id) {
                        this.state.delete_personal_identity(id);
                    } else {
                        this.state.request_delete_personal_identity(id);
                    }
                    cx.notify();
                })),
            );
        if confirming {
            actions = actions.child(
                settings_pill(("personal-identity-delete-cancel", index), "Cancel", false)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.cancel_delete_personal_identity();
                        cx.notify();
                    })),
            );
        }

        div()
            .id(("personal-identity", index))
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(rgb(theme::canvas()))
            .border_1()
            .border_color(rgb(theme::border()))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .min_w(px(0.))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(theme::text()))
                            .child(identity.name.clone()),
                    )
                    .child(badges),
            )
            .child(actions)
    }

    /// One vault identity row: Git/share badges, resolved badge, link pills.
    fn vault_identity_row(
        &self,
        index: usize,
        identity: &pylora_core::IdentityEntry,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let id = identity.id;
        let overridden = self.state.has_identity_override(id);
        let confirming = self.state.pending_delete_identity_id == Some(id);
        let resolved = self.state.resolved_identity(id);
        let surface: Hsla = rgb(theme::surface()).into();

        let mut badges = div().flex().flex_row().items_center().gap_1().child(badge(
            identity_auth_label(identity.auth_method),
            rgb(theme::accent()).into(),
            surface,
        ));
        badges = if identity.share_bindings {
            badges.child(badge("Shared in Git", rgb(theme::green()).into(), surface))
        } else {
            badges.child(badge(
                "Team Slot (Local)",
                rgb(theme::amber()).into(),
                surface,
            ))
        };
        if let Some(name) = resolved
            .as_ref()
            .and_then(|resolved| resolved.linked_personal_identity_name.clone())
        {
            badges = badges.child(badge(
                format!("Linked → {name}"),
                rgb(theme::green()).into(),
                surface,
            ));
        } else if resolved
            .as_ref()
            .is_some_and(|resolved| resolved.has_local_override)
        {
            badges = badges.child(badge("Local Override", rgb(theme::green()).into(), surface));
        } else {
            badges = badges.child(badge("Shared", rgb(theme::muted()).into(), surface));
        }

        let linked = self
            .state
            .overlay
            .identity_overrides
            .get(&id)
            .and_then(|local| local.linked_personal_identity_id);
        let mut link_pills = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_1()
            .flex_wrap()
            .child(
                div()
                    .flex_none()
                    .text_xs()
                    .text_color(rgb(theme::muted()))
                    .child("Link Personal:"),
            )
            .child(
                settings_pill(
                    ("identity-link-none", index * 1000 + 999),
                    "None",
                    linked.is_none(),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.state.link_vault_identity_to_personal(id, None);
                    cx.notify();
                })),
            );
        for (personal_index, personal) in self.state.personal_identities.iter().enumerate() {
            let personal_id = personal.id;
            let selected = linked == Some(personal_id);
            let label = personal.name.clone();
            link_pills = link_pills.child(
                settings_pill(
                    ("identity-link", index * 1000 + personal_index),
                    &label,
                    selected,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.state
                        .link_vault_identity_to_personal(id, Some(personal_id));
                    cx.notify();
                })),
            );
        }

        let mut actions = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_1()
            .flex_none()
            .child(
                settings_pill(("identity-edit", index), "Edit", false).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.state.open_identity_form_edit(id);
                        cx.notify();
                    },
                )),
            )
            .child(
                settings_pill(("identity-override", index), "Override Locally", false).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.state.open_identity_override(id);
                        cx.notify();
                    }),
                ),
            );
        if overridden {
            actions = actions.child(
                settings_pill(("identity-clear-override", index), "Clear Override", false)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.clear_identity_override(id);
                        cx.notify();
                    })),
            );
        }
        actions = actions.child(
            settings_pill(
                ("identity-delete", index),
                if confirming {
                    "Confirm Delete"
                } else {
                    "Delete"
                },
                false,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.state.pending_delete_identity_id == Some(id) {
                    this.state.delete_identity(id);
                } else {
                    this.state.request_delete_identity(id);
                }
                cx.notify();
            })),
        );
        if confirming {
            actions = actions.child(
                settings_pill(("identity-delete-cancel", index), "Cancel", false).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.state.cancel_delete_identity();
                        cx.notify();
                    }),
                ),
            );
        }

        div()
            .id(("identity", index))
            .flex()
            .flex_col()
            .gap_2()
            .px_2()
            .py_1p5()
            .rounded_sm()
            .bg(rgb(theme::canvas()))
            .border_1()
            .border_color(rgb(theme::border()))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .min_w(px(0.))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(theme::text()))
                                    .child(identity.name.clone()),
                            )
                            .child(badges),
                    )
                    .child(actions),
            )
            .child(link_pills)
    }

    /// Inline local-override editor: personal bindings, never committed to Git.
    fn identity_override_panel(&self, cx: &mut Context<Self>) -> Div {
        let Some(editor) = self.state.identity_override.as_ref() else {
            return div();
        };
        let mut rows = div().flex().flex_col().gap_2();
        for field in IdentityFormField::OVERRIDE {
            if matches!(field, IdentityFormField::Save | IdentityFormField::Cancel) {
                continue;
            }
            rows = rows.child(self.identity_override_row(editor, field, cx));
        }

        let mut panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded_sm()
            .bg(rgb(theme::surface()))
            .border_1()
            .border_color(rgb(theme::green()))
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(theme::green()))
                    .child(format!("Local override · {}", editor.name)),
            )
            .child(div().text_xs().text_color(rgb(theme::muted())).child(
                "Saved to your 0600 overlay outside the Git vault — teammates never see it.",
            ))
            .child(rows);
        if let Some(error) = editor.error.as_deref() {
            panel = panel.child(banner(error, rgb(theme::red()).into()));
        }
        panel.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    settings_pill(("identity-override-save", 0), "Save Override", true).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.state.save_identity_override();
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    settings_pill(("identity-override-cancel", 0), "Cancel", false).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.state.cancel_identity_override();
                            cx.notify();
                        }),
                    ),
                ),
        )
    }

    fn identity_override_row(
        &self,
        editor: &IdentityOverrideState,
        field: IdentityFormField,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let active = editor.active_field == field;
        let row = div()
            .id(("identity-override-row", field.index()))
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .px_2()
            .py_1()
            .rounded_sm()
            .cursor_pointer()
            .bg(rgb(theme::canvas()))
            .border_1()
            .border_color(if active {
                rgb(theme::green())
            } else {
                rgb(theme::border())
            });
        // The override editor focuses its text rows through the shared
        // identity editor's field enum.
        let row = row
            .on_click(cx.listener(move |this, _, _, cx| {
                this.state.focus_identity_override_field(field);
                cx.notify();
            }))
            .child(
                div()
                    .w(px(110.))
                    .flex_none()
                    .text_xs()
                    .text_color(if active {
                        rgb(theme::green())
                    } else {
                        rgb(theme::muted())
                    })
                    .child(field.label()),
            );
        row.child(self.identity_text_value(
            editor.raw_text(field).unwrap_or_default(),
            editor.cursor,
            field.placeholder(),
            active,
        ))
    }

    /// Inline new/edit identity editor (shared in Git or personal overlay).
    fn identity_form_panel(
        &self,
        form: &IdentityFormState,
        scope: IdentityFormScope,
        cx: &mut Context<Self>,
    ) -> Div {
        let fields: &[IdentityFormField] = match scope {
            IdentityFormScope::Vault => &IdentityFormField::ALL,
            IdentityFormScope::Personal => &IdentityFormField::PERSONAL,
        };
        let mut rows = div().flex().flex_col().gap_2();
        for field in fields.iter().copied() {
            if matches!(field, IdentityFormField::Save | IdentityFormField::Cancel) {
                continue;
            }
            rows = rows.child(self.identity_form_row(form, field, scope, cx));
        }

        let (save_id, cancel_id, title) = match scope {
            IdentityFormScope::Vault => {
                ("identity-form-save", "identity-form-cancel", form.title())
            }
            IdentityFormScope::Personal => (
                "personal-identity-form-save",
                "personal-identity-form-cancel",
                if form.is_edit() {
                    "Edit Personal Identity"
                } else {
                    "New Personal Identity"
                },
            ),
        };
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded_sm()
            .bg(rgb(theme::surface()))
            .border_1()
            .border_color(rgb(theme::accent()))
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(theme::accent()))
                    .child(title),
            )
            .child(rows);
        if let Some(error) = form.error.as_deref() {
            panel = panel.child(banner(error, rgb(theme::red()).into()));
        }
        panel.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    settings_pill((save_id, 0), "Save Identity", true).on_click(cx.listener(
                        move |this, _, _, cx| {
                            match scope {
                                IdentityFormScope::Vault => this.state.save_identity_form(),
                                IdentityFormScope::Personal => {
                                    this.state.save_personal_identity_form()
                                }
                            }
                            cx.notify();
                        },
                    )),
                )
                .child(
                    settings_pill((cancel_id, 0), "Cancel", false).on_click(cx.listener(
                        move |this, _, _, cx| {
                            match scope {
                                IdentityFormScope::Vault => this.state.cancel_identity_form(),
                                IdentityFormScope::Personal => {
                                    this.state.cancel_personal_identity_form()
                                }
                            }
                            cx.notify();
                        },
                    )),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::muted()))
                        .child("Enter saves · Esc cancels · Tab moves focus"),
                ),
        )
    }

    fn identity_form_row(
        &self,
        form: &IdentityFormState,
        field: IdentityFormField,
        scope: IdentityFormScope,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let active = form.active_field == field;
        let row = div()
            .id(("identity-form-row", field.index()))
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .px_2()
            .py_1()
            .rounded_sm()
            .cursor_pointer()
            .bg(rgb(theme::canvas()))
            .border_1()
            .border_color(if active {
                rgb(theme::accent())
            } else {
                rgb(theme::border())
            })
            .on_click(cx.listener(move |this, _, _, cx| {
                match scope {
                    IdentityFormScope::Vault => this.state.focus_identity_field(field),
                    IdentityFormScope::Personal => this.state.focus_personal_identity_field(field),
                }
                cx.notify();
            }))
            .child(
                div()
                    .w(px(110.))
                    .flex_none()
                    .text_xs()
                    .text_color(if active {
                        rgb(theme::accent())
                    } else {
                        rgb(theme::muted())
                    })
                    .child(field.label()),
            );

        match field {
            IdentityFormField::AuthMethod => {
                let mut pills = div().flex().flex_row().items_center().gap_1().flex_wrap();
                for (index, method) in [
                    pylora_core::IdentityAuthMethod::SshKey,
                    pylora_core::IdentityAuthMethod::Password,
                    pylora_core::IdentityAuthMethod::SshAgent,
                ]
                .into_iter()
                .enumerate()
                {
                    let selected = form.auth_method == method;
                    pills = pills.child(
                        settings_pill(
                            ("identity-auth-method", index),
                            identity_auth_label(method),
                            selected,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            match scope {
                                IdentityFormScope::Vault => {
                                    this.state.set_identity_form_auth_method(method)
                                }
                                IdentityFormScope::Personal => {
                                    this.state.set_personal_identity_form_auth_method(method)
                                }
                            }
                            cx.notify();
                        })),
                    );
                }
                row.child(pills)
            }
            IdentityFormField::Share => {
                let shared = form.share_bindings;
                row.child(
                    div()
                        .id("identity-share-toggle")
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            settings_pill(
                                ("identity-share", 0),
                                if shared {
                                    "Enable Share · ON"
                                } else {
                                    "Enable Share · OFF"
                                },
                                shared,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    match scope {
                                        IdentityFormScope::Vault => {
                                            this.state.toggle_identity_form_share()
                                        }
                                        IdentityFormScope::Personal => {}
                                    }
                                    cx.notify();
                                },
                            )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(theme::muted()))
                                .child(if shared {
                                    "Bindings are committed to Git (Shared via Git)"
                                } else {
                                    "Bindings stay in your local overlay (Personal Overlay)"
                                }),
                        ),
                )
            }
            _ => row.child(self.identity_text_value(
                form.raw_text(field).unwrap_or_default(),
                form.cursor,
                field.placeholder(),
                active,
            )),
        }
    }

    /// One inline-editor text row as a recessed input box with a real caret.
    fn identity_text_value(
        &self,
        text: &str,
        cursor: usize,
        placeholder: &str,
        active: bool,
    ) -> Div {
        let (before, after) = if active {
            split_at_cursor(text, cursor)
        } else {
            (text, "")
        };
        render_text_input_box(before, after, placeholder, active, self.cursor_visible)
    }

    /// Vault & Git: repository facts, encryption at rest, and sync actions.
    fn git_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let changes = self.state.git_status.len();
        let remote_active = self.state.git_remote_input.is_some();
        let remote_input = self.state.git_remote_input.clone().unwrap_or_default();
        let encryption = if self.state.vault_encrypted {
            settings_card("Encryption at rest")
                .child(field_row(
                    "Mode",
                    "Vault password · XChaCha20-Poly1305 per file",
                ))
                .child(field_row(
                    "Key wrapping",
                    "Argon2id (64 MiB+) → 256-bit VMK in vault.key.json",
                ))
                .child(field_row("State", self.state.vault_lock_label()))
                .child(
                    settings_pill(
                        ("vault-lock-toggle", 0),
                        if self.state.locked {
                            "Unlock Vault"
                        } else {
                            "Lock Vault"
                        },
                        self.state.locked,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.toggle_lock();
                        cx.notify();
                    })),
                )
                .child(div().text_xs().text_color(rgb(theme::muted())).child(
                    "Locking drops the VMK and wipes the decrypted catalog from memory; \
                     only the password unwraps it again.",
                ))
        } else {
            self.vault_encryption_card(cx)
        };

        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                settings_card("Vault & Git")
                    .child(field_row(
                        "Vault path",
                        self.state.vault_root.display().to_string(),
                    ))
                    .child(field_row("Branch", self.state.active_vault.branch.clone()))
                    .child(field_row("origin", self.state.git_remote_display()))
                    .child(field_row(
                        "Working tree",
                        if changes == 0 {
                            "Clean".to_owned()
                        } else {
                            format!("{changes} changed file(s)")
                        },
                    ))
                    .when(remote_active, |this| {
                        this.child(
                            div()
                                .id("git-remote-input")
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.focus_git_remote();
                                    cx.notify();
                                }))
                                .child(
                                    render_text_input_box(
                                        &remote_input,
                                        "",
                                        "git@github.com:org/vault.git",
                                        remote_active,
                                        self.cursor_visible,
                                    )
                                    .font_family("monospace"),
                                ),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .when(remote_active, |this| {
                                this.child(
                                    settings_pill(("git-remote-save", 0), "Save Remote", true)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.state.save_git_remote();
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    settings_pill(("git-remote-cancel", 0), "Cancel", false)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.state.cancel_git_remote();
                                            cx.notify();
                                        })),
                                )
                            })
                            .when(!remote_active, |this| {
                                this.child(
                                    settings_pill(("git-remote-edit", 0), "Edit Remote URL", false)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.state.start_editing_git_remote();
                                            cx.notify();
                                        })),
                                )
                            }),
                    )
                    .child(self.git_action_buttons("settings-git-action", cx))
                    .child(self.git_status_line())
                    .child(div().text_xs().text_color(rgb(theme::muted())).child(
                        "Sync uses the system `git` binary with GIT_TERMINAL_PROMPT=0 and \
                         fast-forward-only pulls.",
                    )),
            )
            .child(self.vault_transfer_card(cx))
            .child(encryption)
    }

    /// Zero-secret import/export of folders and connections (JSON or CSV).
    fn vault_transfer_card(&self, cx: &mut Context<Self>) -> Div {
        let active = self.state.transfer_input_active;
        let path = self.state.transfer_path_input.clone();
        let locked = self.state.locked;
        let placeholder = "e.g. /path/to/connections.json or .csv";

        let mut card = settings_card("Import / Export (No Secrets)").child(
            div().text_xs().text_color(rgb(theme::muted())).child(
                "Exports and imports folders & connections only — secrets, passwords, and \
                 secret references are excluded by design.",
            ),
        );

        card = card.child(
            div()
                .id("vault-transfer-input")
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.focus_transfer_input();
                    cx.notify();
                }))
                .child(
                    render_text_input_box(&path, "", placeholder, active, self.cursor_visible)
                        .font_family("monospace"),
                ),
        );

        if locked {
            card = card.child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::amber()))
                    .child("Unlock the vault to import or export connections."),
            );
        } else {
            card =
                card.child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(
                            settings_pill(("transfer-export-json", 0), "Export JSON", false)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.export_vault(false);
                                    cx.notify();
                                })),
                        )
                        .child(
                            settings_pill(("transfer-export-csv", 0), "Export CSV", false)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.export_vault(true);
                                    cx.notify();
                                })),
                        )
                        .child(
                            settings_pill(("transfer-import-json", 0), "Import JSON", false)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.import_vault(false);
                                    cx.notify();
                                })),
                        )
                        .child(
                            settings_pill(("transfer-import-csv", 0), "Import CSV", false)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.import_vault(true);
                                    cx.notify();
                                })),
                        ),
                );
        }

        if let Some(feedback) = self.state.transfer_feedback.as_ref() {
            card = card.child(
                div()
                    .text_xs()
                    .text_color(tone_color(feedback.tone))
                    .child(feedback.text.clone()),
            );
        }

        card.child(div().text_xs().text_color(rgb(theme::muted())).child(
            "A typed path is used verbatim; leave it empty for the owner-only default export \
             folder. Exported files are owner-only (0600) and imports are committed to Git.",
        ))
    }

    /// "Enable Password Encryption" card for a still-plaintext vault.
    fn vault_encryption_card(&self, cx: &mut Context<Self>) -> Div {
        let encryption = &self.state.encryption;
        let mut card = settings_card("Enable Password Encryption").child(
            div().text_xs().text_color(rgb(theme::muted())).child(
                "Seals every connection, folder and identity with XChaCha20-Poly1305 under a \
                 vault password. Hostnames and topology stop being readable on the Git remote.",
            ),
        );

        for (index, field) in [EncryptionField::Password, EncryptionField::Confirm]
            .into_iter()
            .enumerate()
        {
            let active = encryption.active == Some(field);
            let empty = encryption.is_empty(field);
            let shown = if empty {
                String::new()
            } else {
                encryption.masked(field)
            };
            let placeholder = match field {
                EncryptionField::Password => format!(
                    "New vault password (min {} characters)",
                    VaultEncryptionState::MIN_PASSWORD_LEN
                ),
                EncryptionField::Confirm => "Confirm password".to_owned(),
            };
            card = card.child(
                div()
                    .id(("vault-encryption-field", index))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.focus_encryption_field(field);
                        cx.notify();
                    }))
                    .child(render_masked_input_box(
                        &shown,
                        &placeholder,
                        active,
                        self.cursor_visible,
                    )),
            );
        }

        if let Some(error) = encryption.error.as_deref() {
            card = card.child(banner(error, rgb(theme::red()).into()));
        }

        card.child(
            settings_pill(
                ("encrypt-vault", 0),
                "Encrypt Vault",
                encryption.is_active(),
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.submit_vault_encryption();
                cx.notify();
            })),
        )
        .child(div().text_xs().text_color(rgb(theme::muted())).child(
            "Enter encrypts · Esc clears both fields · the password is zeroized right after \
             the Argon2id derivation.",
        ))
    }

    /// About: version, licence and the replayable welcome tour.
    fn about_settings_card(&self, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                settings_card("About Pylora")
                    .child(field_row("Version", env!("CARGO_PKG_VERSION")))
                    .child(field_row(
                        "Licence",
                        "GNU General Public License v3.0 (GPLv3)",
                    ))
                    .child(field_row(
                        "Vault",
                        self.state.vault_root.display().to_string(),
                    ))
                    .child(div().text_xs().text_color(rgb(theme::muted())).child(
                        "Local-first, Git-driven connections with hybrid post-quantum \
                         encryption at rest.",
                    )),
            )
            .child(self.welcome_tour_card(cx))
    }

    /// Pull / Push / Commit / Refresh buttons shared by Settings and the inspector.
    fn git_action_buttons(&self, id: &'static str, cx: &mut Context<Self>) -> Div {
        let dirty = !self.state.git_status.is_empty();
        div()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(
                settings_pill((id, 0), "Pull", false).on_click(cx.listener(|this, _, _, cx| {
                    this.state.git_pull();
                    cx.notify();
                })),
            )
            .child(
                settings_pill((id, 1), "Push", false).on_click(cx.listener(|this, _, _, cx| {
                    this.state.git_push();
                    cx.notify();
                })),
            )
            .child(
                settings_pill((id, 2), "Commit", dirty).on_click(cx.listener(|this, _, _, cx| {
                    this.state.git_commit_all();
                    cx.notify();
                })),
            )
            .child(
                settings_pill((id, 3), "Refresh", false).on_click(cx.listener(|this, _, _, cx| {
                    this.state.git_refresh();
                    cx.notify();
                })),
            )
    }

    /// Colour-coded feedback line for the Git sync actions.
    fn git_status_line(&self) -> Div {
        let mut line = div().text_xs();
        if let Some(message) = self.state.git_sync_message.as_ref() {
            line = line
                .text_color(tone_color(message.tone))
                .child(message.text.clone());
        }
        line
    }

    fn welcome_tour_card(&self, cx: &mut Context<Self>) -> Div {
        settings_card("Welcome Tour")
            .child(div().text_xs().text_color(rgb(theme::muted())).child(
                "A five-step guide to Git-backed PQC vaults, local overlays, host discovery, \
                 external launch targets and live session logging.",
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        settings_pill(("tour-replay", 0), "Replay Welcome Tour", false).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.state.open_tour();
                                cx.notify();
                            }),
                        ),
                    )
                    .child(div().text_xs().text_color(rgb(theme::muted())).child(
                        if self.state.settings.welcome_tour_completed {
                            "Already completed once — replay anytime."
                        } else {
                            "Shown automatically on first launch."
                        },
                    )),
            )
    }

    fn tour_modal(&self, cx: &mut Context<Self>) -> Div {
        let step = self.state.tour.current_step();
        let position = format!(
            "Step {} of {}",
            self.state.tour.step + 1,
            self.state.tour.step_count()
        );
        let last = self.state.tour.is_last();

        let mut nav = div().flex().flex_row().items_center().gap_2();
        if self.state.tour.step > 0 {
            nav = nav.child(
                settings_pill(("tour-back", 0), "Back", false).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.state.tour_prev();
                        cx.notify();
                    },
                )),
            );
        }
        nav = nav.child(
            settings_pill(("tour-next", 0), if last { "Finish" } else { "Next" }, true).on_click(
                cx.listener(move |this, _, _, cx| {
                    if last {
                        this.state.dismiss_tour();
                    } else {
                        this.state.tour_next();
                    }
                    cx.notify();
                }),
            ),
        );

        let actions = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                settings_pill(("tour-skip", 0), "Skip", false).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.state.dismiss_tour();
                        cx.notify();
                    },
                )),
            )
            .child(nav);

        div()
            .absolute()
            .inset_0()
            .occlude()
            .flex()
            .items_center()
            .justify_center()
            .bg(gpui::black().opacity(0.72))
            .child(
                div()
                    .id("tour-modal")
                    .w(px(620.))
                    .flex()
                    .flex_col()
                    .gap_3()
                    .p_6()
                    .rounded_md()
                    .bg(rgb(theme::panel()))
                    .border_1()
                    .border_color(rgb(theme::accent()))
                    .shadow_lg()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(theme::accent()))
                                    .child(position),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::muted()))
                                    .child("Esc to dismiss"),
                            ),
                    )
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(theme::text()))
                            .child(step.title),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(theme::muted()))
                            .child(step.description),
                    )
                    .child(actions),
            )
    }

    fn terminal_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let preferred = self.state.settings.preferred_terminal.clone();
        let mut pills = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(
                settings_pill(("terminal-choice", 0), "Auto-detect", preferred.is_none()).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.state.set_preferred_terminal(None);
                        cx.notify();
                    }),
                ),
            );
        for (index, kind) in self.state.available_terminals.iter().enumerate() {
            let kind = *kind;
            let active = preferred.as_deref() == Some(kind.binary());
            pills = pills.child(
                settings_pill(("terminal-choice", index + 1), kind.display_name(), active)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state
                            .set_preferred_terminal(Some(kind.binary().to_owned()));
                        cx.notify();
                    })),
            );
        }

        let mut card =
            settings_card("Terminal Emulator")
                .child(div().text_xs().text_color(rgb(theme::muted())).child(
                "SSH sessions open in the chosen terminal; RDP and VNC keep their native clients.",
            ));
        card = card.child(pills);
        if self.state.available_terminals.is_empty() {
            card = card.child(empty_state("No supported terminal emulator found in PATH."));
        }
        card
    }

    fn appearance_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let theme = self.state.settings.appearance.theme;
        let font_family = self.state.settings.appearance.font_family.clone();
        let font_size = self.state.settings.appearance.font_size;
        let custom_bg = self.state.settings.appearance.custom_bg;
        let custom_text = self.state.settings.appearance.custom_text;
        let palette = self.state.palette();

        let mut themes = div().flex().flex_row().flex_wrap().items_center().gap_2();
        for (index, preset) in ThemePreset::ALL.iter().enumerate() {
            let preset = *preset;
            themes = themes.child(
                settings_pill(("theme-preset", index), preset.label(), theme == preset).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.state.set_theme(preset);
                        cx.notify();
                    }),
                ),
            );
        }

        let mut fonts = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(
                settings_pill(("font-family", 0), "System Default", font_family.is_none())
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.set_font_family(None);
                        cx.notify();
                    })),
            );
        for (index, family) in FONT_FAMILIES.iter().enumerate() {
            let family = *family;
            let active = font_family.as_deref() == Some(family);
            fonts = fonts.child(
                settings_pill(("font-family", index + 1), family, active).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.state.set_font_family(Some(family.to_owned()));
                        cx.notify();
                    },
                )),
            );
        }

        let mut backgrounds = div().flex().flex_row().flex_wrap().items_center().gap_2();
        for (index, hex) in theme::BACKGROUND_SWATCHES.iter().enumerate() {
            let Some(color) = theme::parse_hex_color(hex) else {
                continue;
            };
            backgrounds = backgrounds.child(
                swatch(("bg-swatch", index), color, custom_bg == Some(color)).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.state.set_custom_bg(Some(color));
                        cx.notify();
                    }),
                ),
            );
        }
        backgrounds = backgrounds.child(
            settings_pill(
                ("bg-swatch", theme::BACKGROUND_SWATCHES.len()),
                "Theme default",
                custom_bg.is_none(),
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.set_custom_bg(None);
                cx.notify();
            })),
        );

        let mut texts = div().flex().flex_row().flex_wrap().items_center().gap_2();
        for (index, hex) in theme::TEXT_SWATCHES.iter().enumerate() {
            let Some(color) = theme::parse_hex_color(hex) else {
                continue;
            };
            texts = texts.child(
                swatch(("text-swatch", index), color, custom_text == Some(color)).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.state.set_custom_text(Some(color));
                        cx.notify();
                    }),
                ),
            );
        }
        texts = texts.child(
            settings_pill(
                ("text-swatch", theme::TEXT_SWATCHES.len()),
                "Theme default",
                custom_text.is_none(),
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.set_custom_text(None);
                cx.notify();
            })),
        );

        settings_card("Appearance")
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(div().text_xs().text_color(rgb(palette.muted)).child(
                        "Themes, fonts and custom colours apply instantly and persist outside every Git \
                         vault.",
                    ))
                    .child(
                        settings_pill(("appearance-reset", 0), "Reset Appearance", false)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.reset_appearance();
                                cx.notify();
                            })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(section_title_with_hint("Theme preset", "12 bundled presets"))
                    .child(themes),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(section_title_with_hint("Font family", "Fonts installed on the system"))
                    .child(fonts),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(section_title_with_hint("Font size", "10–20 px"))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                settings_pill(("font-size", 0), "−", false).on_click(
                                    cx.listener(move |this, _, _, cx| {
                                        this.state.set_font_size(font_size.saturating_sub(1));
                                        cx.notify();
                                    }),
                                ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(palette.text))
                                    .child(format!("{font_size}px")),
                            )
                            .child(
                                settings_pill(("font-size", 1), "+", false).on_click(
                                    cx.listener(move |this, _, _, cx| {
                                        this.state.set_font_size(font_size + 1);
                                        cx.notify();
                                    }),
                                ),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(section_title("Background colour"))
                    .child(backgrounds),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(section_title("Text colour"))
                    .child(texts),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        settings_pill(
                            ("appearance-reset-colors", 0),
                            "Reset to theme default",
                            custom_bg.is_none() && custom_text.is_none(),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.set_custom_bg(None);
                            this.state.set_custom_text(None);
                            cx.notify();
                        })),
                    )
                    .child(div().text_xs().text_color(rgb(palette.muted)).child(
                        "Custom colours override only the preset canvas and text.",
                    )),
            )
    }

    fn logging_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let logging = &self.state.settings.logging;
        let layout = logging.layout;
        let redact = logging.redact_secrets;
        let enabled = logging.enabled;
        let store_raw = logging.store_raw;
        let store_clean = logging.store_clean;
        let cast = logging.enable_cast;
        let all_formats_off = enabled && !logging.any_sink_enabled();

        let mut card = settings_card("Session Logging")
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(section_title("Master switch"))
                    .child(
                        settings_pill(
                            ("log-enabled", 0),
                            if enabled {
                                "Session Logging: Enabled"
                            } else {
                                "Session Logging: Disabled"
                            },
                            enabled,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.toggle_logging_enabled();
                            cx.notify();
                        })),
                    )
                    .child(div().text_xs().text_color(rgb(theme::MUTED)).child(
                        "Wraps every enabled SSH session in `pylora record` inside your terminal.",
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(section_title("Log formats"))
                    .child(self.log_format_toggle(
                        ("log-clean", 0),
                        "Clean Transcript (.log)",
                        "Human-readable VT100-cleaned text with escape codes stripped; best for \
                         troubleshooting & sharing.",
                        store_clean,
                        AppState::toggle_store_clean,
                        cx,
                    ))
                    .child(self.log_format_toggle(
                        ("log-raw", 0),
                        "Raw Stream (.raw)",
                        "Lossless verbatim PTY bytes for exact re-rendering or forensic audit.",
                        store_raw,
                        AppState::toggle_store_raw,
                        cx,
                    ))
                    .child(self.log_format_toggle(
                        ("log-cast", 0),
                        "Asciicast v2 (.cast)",
                        "Timestamped terminal replay playable with `asciinema play`.",
                        cast,
                        AppState::toggle_log_cast,
                        cx,
                    )),
            );

        if all_formats_off {
            card = card.child(banner(
                "Session logging is enabled, but all log formats are turned off — enable at \
                 least one format above to record sessions.",
                rgb(theme::AMBER).into(),
            ));
        }

        card.child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(section_title("Storage directory"))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_3()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .font_family("monospace")
                                .text_xs()
                                .text_color(rgb(theme::TEXT))
                                .child(self.state.log_dir_display.clone()),
                        )
                        .child(
                            settings_pill(("open-logs-settings", 0), "Open Folder", false)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.open_logs_folder();
                                    cx.notify();
                                })),
                        ),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(section_title("Subfolder layout"))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            settings_pill(
                                ("log-layout", 0),
                                log_layout_label(LogFolderLayout::YearMonth),
                                layout == LogFolderLayout::YearMonth,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.set_log_layout(LogFolderLayout::YearMonth);
                                cx.notify();
                            })),
                        )
                        .child(
                            settings_pill(
                                ("log-layout", 1),
                                log_layout_label(LogFolderLayout::Flat),
                                layout == LogFolderLayout::Flat,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.set_log_layout(LogFolderLayout::Flat);
                                cx.notify();
                            })),
                        ),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(section_title("Secret redaction"))
                .child(
                    settings_pill(
                        ("log-redact", 0),
                        if redact {
                            "Redact Secrets: On"
                        } else {
                            "Redact Secrets: Off"
                        },
                        redact,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.toggle_redact_secrets();
                        cx.notify();
                    })),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(section_title("Filename template"))
                .child(self.filename_template_input(cx))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::MUTED))
                        .child(r"Placeholders: {timestamp} {name} {host} {id}"),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb(theme::MUTED))
                .child("0700 dirs · 0600 files · strictly outside Git vaults"),
        )
    }

    /// One log-format pill with its one-line explanation underneath.
    fn log_format_toggle(
        &self,
        id: (&'static str, usize),
        title: &str,
        caption: &str,
        active: bool,
        toggle: fn(&mut AppState),
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_0p5()
            .child(
                settings_pill(
                    id,
                    &format!("{title}: {}", if active { "On" } else { "Off" }),
                    active,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    toggle(&mut this.state);
                    cx.notify();
                })),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::MUTED))
                    .child(caption.to_owned()),
            )
    }

    /// Click-to-edit filename template with a `Reset` restore button.
    fn filename_template_input(&self, cx: &mut Context<Self>) -> Div {
        let editing = self.state.filename_template_editor.is_some();
        let value = self
            .state
            .filename_template_editor
            .clone()
            .unwrap_or_else(|| self.state.settings.logging.filename_template.clone());

        div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .child(
                div()
                    .id("filename-template")
                    .flex_1()
                    .min_w(px(0.))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.start_editing_filename_template();
                        cx.notify();
                    }))
                    .child(
                        render_text_input_box(
                            &value,
                            "",
                            DEFAULT_FILENAME_TEMPLATE,
                            editing,
                            self.cursor_visible,
                        )
                        .font_family("monospace"),
                    ),
            )
            .child(
                settings_pill(("log-template-reset", 0), "Reset", false).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.state.reset_filename_template();
                        cx.notify();
                    },
                )),
            )
    }

    fn inspector(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut content = div()
            .id("inspector-scroll")
            .flex_1()
            .min_h(px(0.))
            .overflow_y_scroll()
            .p_3()
            .flex()
            .flex_col()
            .gap_3();

        match self.state.inspector_tab {
            InspectorTab::Details => {
                if let Some(conn) = self.state.selected_connection() {
                    content = content.child(self.details(conn, cx));
                } else if let Some(device) = self.state.selected_discovered_device() {
                    let index = self
                        .state
                        .discovered
                        .iter()
                        .position(|candidate| candidate.id == device.id)
                        .unwrap_or_default();
                    content = content.child(self.discovered_details(device, index, cx));
                } else {
                    content = content.child(empty_state("Select a connection to inspect."));
                }
            }
            InspectorTab::LocalOverlay => {
                if let Some(conn) = self.state.selected_connection() {
                    content = content.child(self.overlay_content(conn));
                } else {
                    content = content.child(empty_state(
                        "Select a connection to inspect its local overlay.",
                    ));
                }
            }
            InspectorTab::Logs => {
                content = content.child(self.logs_content(cx));
            }
            InspectorTab::Git => {
                content = content.child(self.git_content(cx));
            }
        }

        div()
            .w(px(self.state.panes.inspector_width))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(theme::panel()))
            .border_l_1()
            .border_color(rgb(theme::border()))
            .child(self.inspector_tabs(cx))
            .child(content)
    }

    /// Linear/GitHub-style underline tabs: one hairline, one accent underline.
    fn inspector_tabs(&self, cx: &mut Context<Self>) -> Div {
        let mut tabs = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_4()
            .px_3()
            .flex_none()
            .border_b_1()
            .border_color(rgb(theme::border()));
        for (index, tab) in InspectorTab::ALL.iter().enumerate() {
            let tab = *tab;
            let active = self.state.inspector_tab == tab;
            tabs = tabs.child(
                div()
                    .id(("inspector-tab", index))
                    .py_2()
                    .cursor_pointer()
                    .text_xs()
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(if active {
                        rgb(theme::text())
                    } else {
                        rgb(theme::muted())
                    })
                    .border_b_2()
                    .border_color(if active {
                        Hsla::from(rgb(theme::accent()))
                    } else {
                        transparent_black()
                    })
                    .hover(|style| style.text_color(rgb(theme::text())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.set_inspector_tab(tab);
                        cx.notify();
                    }))
                    .child(tab.label()),
            );
        }
        tabs
    }

    fn details(&self, conn: &pylora_core::ConnectionEntry, cx: &mut Context<Self>) -> Div {
        let secret = conn
            .secret_ref
            .as_ref()
            .map(pylora_core::SecretRef::as_uri)
            .unwrap_or_else(|| "—".to_owned());
        let folder = conn
            .folder_id
            .and_then(|folder_id| self.state.folder_name(folder_id))
            .unwrap_or("—")
            .to_owned();
        let tier = conn
            .extra
            .get("ssh_security_tier")
            .and_then(|value| value.as_str())
            .map(str::to_owned);

        let mut details = div()
            .flex()
            .flex_col()
            .gap_2()
            .text_xs()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(theme::text()))
                    .child(conn.name.clone()),
            )
            .child(field_row(
                "Protocol",
                protocol_label(&conn.protocol).to_owned(),
            ))
            .child(field_row("Host", self.state.display_host(conn)))
            .child(field_row(
                "Port",
                self.state.effective_port(conn).to_string(),
            ))
            .child(field_row(
                "User template",
                conn.username.clone().unwrap_or_else(|| "—".to_owned()),
            ))
            .child(field_row(
                "Resolved user",
                self.state
                    .display_username(conn)
                    .unwrap_or_else(|| "—".to_owned()),
            ))
            .child(field_row(
                "Auth method",
                conn.auth_method.map_or_else(
                    || "Default — inferred at launch".to_owned(),
                    |method| auth_method_label(method).to_owned(),
                ),
            ))
            .child(field_row("Secret", secret));

        if let Some(identity_id) = conn.identity_id {
            let name = self
                .state
                .identity_name(identity_id)
                .map_or_else(|| "missing identity".to_owned(), str::to_owned);
            let overridden = self.state.has_identity_override(identity_id);
            details = details.child(field_row(
                "Shared identity",
                if overridden {
                    format!("{name} · local override")
                } else {
                    name
                },
            ));
        }

        let locked = self.state.locked;
        for (label, value) in [
            ("Jump Host", conn.jump_host.as_deref()),
            ("Identity File", conn.identity_file.as_deref()),
        ] {
            if let Some(value) = value {
                let shown = if locked { "[locked]" } else { value };
                details = details.child(field_row(label, shown.to_owned()));
            }
        }

        details = details
            .child(field_row("Folder", folder))
            .child(field_row("Tags", conn.tags.join(", ")))
            .child(field_row(
                "Override",
                if self.state.has_local_override(conn) {
                    "local overlay binding"
                } else {
                    "none"
                },
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .mt_2()
                    .child(section_title("LaunchSpec argv preview"))
                    .child(
                        div()
                            .w_full()
                            .p_2()
                            .rounded_sm()
                            .bg(rgb(theme::surface()))
                            .border_1()
                            .border_color(rgb(theme::border()))
                            .text_xs()
                            .text_color(rgb(theme::accent()))
                            .child(self.state.launch_command_preview(conn)),
                    ),
            );

        if let Some(tier) = tier {
            details = details.child(field_row("SSH tier", tier));
        }

        if matches!(conn.protocol, pylora_core::ProtocolKind::Ssh) {
            let is_probing = self.state.probing_connection_id == Some(conn.id);
            let probe_color = if is_probing {
                rgb(theme::amber())
            } else {
                rgb(theme::accent())
            };
            details = details.child(
                div()
                    .id("probe-ssh")
                    .mt_2()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .cursor_pointer()
                    .bg(rgb(theme::surface()))
                    .border_1()
                    .border_color(probe_color)
                    .text_xs()
                    .text_color(probe_color)
                    .hover(|style| style.opacity(0.85))
                    .on_click(cx.listener(|this, _, _, cx| {
                        let Some((conn_id, host, port)) = this.state.begin_ssh_probe() else {
                            cx.notify();
                            return;
                        };
                        // Repaint "Probing…" and the status bar before the probe runs.
                        cx.notify();
                        cx.spawn(async move |this, cx| {
                            let result =
                                cx.background_executor()
                                    .spawn(async move {
                                        pylora_launcher::probe_ssh_algorithms(&host, port)
                                    })
                                    .await;
                            let _ = this.update(cx, |view, cx| {
                                view.state.finish_ssh_probe(conn_id, result);
                                cx.notify();
                            });
                        })
                        .detach();
                    }))
                    .child(if is_probing {
                        "Probing…"
                    } else {
                        "Probe SSH Ciphers"
                    }),
            );
        }

        details = details.child(
            div()
                .id("edit-connection")
                .mt_2()
                .px_2()
                .py_1()
                .rounded_sm()
                .cursor_pointer()
                .bg(rgb(theme::surface()))
                .border_1()
                .border_color(rgb(theme::accent()))
                .text_xs()
                .text_color(rgb(theme::accent()))
                .hover(|style| style.opacity(0.85))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.open_edit_connection();
                    cx.notify();
                }))
                .child("Edit"),
        );

        let confirming = self.state.pending_delete_id == Some(conn.id);
        let mut delete_row = div().flex().flex_row().items_center().gap_2().mt_2();
        delete_row = delete_row.child(
            div()
                .id("delete-connection")
                .px_2()
                .py_1()
                .rounded_sm()
                .cursor_pointer()
                .bg(rgb(theme::panel()))
                .border_1()
                .border_color(rgb(theme::red()))
                .text_xs()
                .text_color(rgb(theme::red()))
                .hover(|style| style.bg(rgb(theme::surface())))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.delete_selected_connection();
                    cx.notify();
                }))
                .child(if confirming {
                    "Confirm Delete"
                } else {
                    "Delete"
                }),
        );
        if confirming {
            delete_row = delete_row.child(
                div()
                    .id("cancel-delete")
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .cursor_pointer()
                    .bg(rgb(theme::surface()))
                    .border_1()
                    .border_color(rgb(theme::border()))
                    .text_xs()
                    .text_color(rgb(theme::muted()))
                    .hover(|style| style.opacity(0.85))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.cancel_pending_delete();
                        cx.notify();
                    }))
                    .child("Cancel"),
            );
        }
        details = details.child(delete_row);

        if self.state.locked {
            details = details.child(
                div()
                    .id("unlock-inspector")
                    .mt_2()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .cursor_pointer()
                    .bg(rgb(theme::surface()))
                    .border_1()
                    .border_color(rgb(theme::amber()))
                    .text_xs()
                    .text_color(rgb(theme::amber()))
                    .hover(|style| style.opacity(0.85))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.open_unlock_dialog();
                        cx.notify();
                    }))
                    .child("Unlock vault to reveal host, user and argv"),
            );
        }

        details
    }

    fn discovered_details(
        &self,
        device: &pylora_core::DiscoveredDevice,
        index: usize,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .text_xs()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(theme::text()))
                    .child(device.label.clone()),
            )
            .child(field_row(
                "Protocol",
                protocol_label(&device.protocol).to_owned(),
            ))
            .child(field_row("Endpoint", device.endpoint.clone()))
            .child(field_row("Source", device.source.clone()))
            .child(
                div()
                    .mt_2()
                    .p_2()
                    .rounded_sm()
                    .bg(rgb(theme::surface()))
                    .border_1()
                    .border_color(rgb(theme::border()))
                    .text_color(rgb(theme::muted()))
                    .child("Discovered from ~/.ssh/config — not yet in the vault."),
            )
            .child(
                div()
                    .id("import-discovered")
                    .mt_2()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .cursor_pointer()
                    .bg(rgb(theme::accent()))
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(theme::canvas()))
                    .hover(|style| style.opacity(0.85))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.import_discovered(index);
                        cx.notify();
                    }))
                    .child("Import to Vault"),
            )
    }

    fn overlay_content(&self, conn: &pylora_core::ConnectionEntry) -> Div {
        let mut content = div().flex().flex_col().gap_2().child(banner(
            "Local only — 0600 outside Git vault",
            rgb(theme::amber()).into(),
        ));
        let bindings = self.state.local_bindings(conn);
        if bindings.is_empty() {
            return content.child(empty_state("No local bindings for this connection."));
        }
        content = content.child(section_title(&format!("Active bindings · {}", conn.name)));
        for binding in bindings {
            content = content.child(binding_row(&binding));
        }
        content
    }

    fn git_content(&self, cx: &mut Context<Self>) -> Div {
        let root = self.state.vault_root.display().to_string();
        let mut content = div()
            .flex()
            .flex_col()
            .gap_2()
            .text_xs()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(self.scope_pills(cx))
                    .child(
                        settings_pill(("open-vault-git", 0), "Full Vault History…", false)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.open_vault_git_modal();
                                cx.notify();
                            })),
                    ),
            )
            .child(section_title("Vault repository"))
            .child(field_row("Root", root))
            .child(field_row("Branch", self.state.active_vault.branch.clone()))
            .child(field_row(
                "Working tree",
                if self.state.git_status.is_empty() {
                    "Clean".to_owned()
                } else {
                    format!("{} changed file(s)", self.state.git_status.len())
                },
            ))
            .child(self.git_action_buttons("git-action", cx))
            .child(self.git_status_line());

        for (index, entry) in self.state.git_status.iter().take(8).enumerate() {
            content = content.child(
                div()
                    .id(("git-status", index))
                    .flex()
                    .flex_row()
                    .gap_2()
                    .px_2()
                    .py_0p5()
                    .rounded_sm()
                    .bg(rgb(theme::surface()))
                    .font_family("monospace")
                    .child(
                        div()
                            .flex_none()
                            .text_color(rgb(theme::amber()))
                            .child(format!("{}{}", entry.index_status, entry.worktree_status)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_color(rgb(theme::text()))
                            .child(entry.path.clone()),
                    ),
            );
        }

        content = content.child(section_title_with_hint(
            "Recent commits",
            "click a commit to inspect its patch · 2-click revert",
        ));
        let history = self.state.active_git_history();
        if history.is_empty() {
            let message = match self.state.git_scope {
                GitHistoryScope::SelectedConnection if self.state.selected.is_none() => {
                    "Select a connection to see its history"
                }
                GitHistoryScope::SelectedConnection => "No commits touch this connection yet",
                GitHistoryScope::EntireVault => "No commits yet",
            };
            return content.child(empty_state(message));
        }

        let locked = self.state.locked;
        for (index, commit) in history.iter().enumerate() {
            let short: String = commit.hash.chars().take(7).collect();
            let expanded = self.state.expanded_commit_hash.as_deref() == Some(commit.hash.as_str());
            let pending = self.state.pending_revert_hash.as_deref() == Some(commit.hash.as_str());
            let inspect_hash = commit.hash.clone();
            let request_hash = commit.hash.clone();
            let confirm_hash = commit.hash.clone();

            let mut card = div()
                .id(("commit", index))
                .w_full()
                .min_w(px(0.))
                .flex()
                .flex_col()
                .gap_0p5()
                .px_2()
                .py_1()
                .rounded_sm()
                .bg(rgb(theme::surface()))
                .child(
                    div()
                        .id(("commit-row", index))
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .cursor_pointer()
                        .hover(|style| style.opacity(0.85))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.state.toggle_inspect_commit(inspect_hash.clone());
                            cx.notify();
                        }))
                        .child(chevron(expanded))
                        .child(
                            div()
                                .flex_none()
                                .font_family("monospace")
                                .text_color(rgb(theme::accent()))
                                .child(short),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .text_color(rgb(theme::text()))
                                .child(commit.subject.clone()),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .text_color(rgb(theme::muted()))
                        .child(commit.author.clone())
                        .child("·")
                        .child(commit.timestamp.clone()),
                );

            if expanded {
                let mut files = div()
                    .w_full()
                    .min_w(px(0.))
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .pt_1()
                    .font_family("monospace")
                    .text_color(rgb(theme::muted()));
                if self.state.expanded_commit_files.is_empty() {
                    files = files.child("No changed files reported");
                }
                for line in &self.state.expanded_commit_files {
                    files = files.child(diff_line_row(line));
                }
                card = card.child(files);
                if !locked {
                    card = card.child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .pt_1()
                            .when(pending, |this| {
                                this.child(
                                    settings_pill(
                                        ("revert-confirm", index),
                                        "Confirm Revert",
                                        true,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            this.state.confirm_revert_commit(&confirm_hash);
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    settings_pill(("revert-cancel", index), "Cancel", false)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.state.cancel_revert_commit();
                                            cx.notify();
                                        })),
                                )
                            })
                            .when(!pending, |this| {
                                this.child(
                                    settings_pill(("revert-commit", index), "Revert Commit", false)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.state.request_revert_commit(request_hash.clone());
                                            cx.notify();
                                        })),
                                )
                            }),
                    );
                }
            }

            content = content.child(card);
        }

        content
    }

    /// Large two-pane Vault Git History modal: commits left, patch right.
    fn vault_git_modal(&self, cx: &mut Context<Self>) -> Div {
        let locked = self.state.locked;
        let selected = self.state.vault_git_selected_hash.clone();
        let pending = self.state.pending_revert_hash.is_some();
        let (status_label, status_color) = if self.state.git_status.is_empty() {
            ("Working tree clean".to_owned(), theme::green())
        } else {
            (
                format!("{} changed file(s)", self.state.git_status.len()),
                theme::amber(),
            )
        };
        let title = format!(
            "Vault Git History — {} ({})",
            self.state.active_vault.name, self.state.active_vault.branch
        );

        let mut commits = div()
            .id("vault-git-commits")
            .w(px(380.))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .overflow_y_scroll()
            .border_r_1()
            .border_color(rgb(theme::border()));
        if self.state.git_history.is_empty() {
            commits = commits.child(empty_state("No commits yet"));
        }
        for (index, commit) in self.state.git_history.iter().enumerate() {
            let hash = commit.hash.clone();
            let short: String = commit.hash.chars().take(8).collect();
            let is_selected = selected.as_deref() == Some(commit.hash.as_str());
            commits = commits.child(
                div()
                    .id(("vault-git-commit", index))
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .cursor_pointer()
                    .bg(if is_selected {
                        rgb(theme::surface())
                    } else {
                        rgb(theme::panel())
                    })
                    .border_1()
                    .border_color(if is_selected {
                        rgb(theme::accent())
                    } else {
                        rgb(theme::border())
                    })
                    .hover(|style| style.bg(rgb(theme::surface())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.select_vault_git_commit(Some(hash.clone()));
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .flex_none()
                                    .font_family("monospace")
                                    .text_color(rgb(theme::accent()))
                                    .child(short),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .text_color(rgb(theme::text()))
                                    .child(commit.subject.clone()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .text_color(rgb(theme::muted()))
                            .child(commit.author.clone())
                            .child("·")
                            .child(readable_commit_timestamp(&commit.timestamp)),
                    ),
            );
        }

        let mut diff_pane = div()
            .id("vault-git-diff")
            .flex_1()
            .min_w(px(0.))
            .h_full()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_0p5()
            .font_family("monospace");
        if selected.is_none() {
            diff_pane = diff_pane.child(empty_state("Select a commit to read its patch"));
        } else if self.state.vault_git_diff_lines.is_empty() {
            diff_pane = diff_pane.child(empty_state("No changed files reported"));
        } else {
            for line in &self.state.vault_git_diff_lines {
                diff_pane = diff_pane.child(diff_line_row(line));
            }
        }

        let mut footer_actions = div().flex().flex_row().items_center().gap_2();
        if locked {
            footer_actions = footer_actions.child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::muted()))
                    .child("Locked"),
            );
        } else if pending {
            footer_actions = footer_actions
                .child(
                    settings_pill(("vault-git-revert-confirm", 0), "Confirm Revert", true)
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(hash) = this.state.vault_git_selected_hash.clone() {
                                this.state.confirm_revert_commit(&hash);
                            }
                            cx.notify();
                        })),
                )
                .child(
                    settings_pill(("vault-git-revert-cancel", 0), "Cancel", false).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.state.cancel_revert_commit();
                            cx.notify();
                        }),
                    ),
                );
        } else if let Some(hash) = selected.clone() {
            footer_actions = footer_actions.child(
                settings_pill(("vault-git-revert", 0), "Revert Commit", false).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.state.request_revert_commit(hash.clone());
                        cx.notify();
                    }),
                ),
            );
        }

        div()
            .absolute()
            .inset_0()
            .occlude()
            .flex()
            .items_center()
            .justify_center()
            .p_6()
            .bg(gpui::black().opacity(0.72))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.state.close_vault_git_modal();
                    cx.notify();
                }),
            )
            .child(
                div()
                    .id("vault-git-modal")
                    .w_full()
                    .h_full()
                    .max_w(px(1160.))
                    .max_h(px(820.))
                    .min_w(px(640.))
                    .min_h(px(420.))
                    .flex()
                    .flex_col()
                    .rounded_lg()
                    .overflow_hidden()
                    .bg(rgb(theme::panel()))
                    .border_1()
                    .border_color(rgb(theme::accent()))
                    .shadow_lg()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .px_4()
                            .py_3()
                            .border_b_1()
                            .border_color(rgb(theme::border()))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(rgb(theme::text()))
                                            .child(title),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_2()
                                            .text_xs()
                                            .child(
                                                div()
                                                    .flex_none()
                                                    .px_1p5()
                                                    .py_0p5()
                                                    .rounded_sm()
                                                    .bg(rgb(theme::surface()))
                                                    .border_1()
                                                    .border_color(rgb(status_color))
                                                    .text_color(rgb(status_color))
                                                    .child(status_label),
                                            )
                                            .child(
                                                div()
                                                    .text_color(rgb(theme::muted()))
                                                    .child(format!(
                                                        "{} commit(s)",
                                                        self.state.git_history.len()
                                                    )),
                                            ),
                                    ),
                            )
                            .child(self.git_action_buttons("vault-git-action", cx))
                            .child(
                                settings_pill(("vault-git-close", 0), "Close", false).on_click(
                                    cx.listener(|this, _, _, cx| {
                                        this.state.close_vault_git_modal();
                                        cx.notify();
                                    }),
                                ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_1()
                            .min_h(px(0.))
                            .child(commits)
                            .child(diff_pane),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .px_4()
                            .py_3()
                            .border_t_1()
                            .border_color(rgb(theme::border()))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .text_xs()
                                    .text_color(rgb(theme::muted()))
                                    .child(if locked {
                                        "Vault locked — unlock it before reverting a commit"
                                    } else {
                                        "Click a commit to read its patch · revert restores it as a new commit"
                                    }),
                            )
                            .child(footer_actions),
                    ),
            )
    }

    /// Two pills that switch the Git inspector between connection and vault scope.
    fn scope_pills(&self, cx: &mut Context<Self>) -> Div {
        let mut row = div().flex().flex_row().items_center().gap_2();
        for (index, scope) in [
            GitHistoryScope::SelectedConnection,
            GitHistoryScope::EntireVault,
        ]
        .into_iter()
        .enumerate()
        {
            let active = self.state.git_scope == scope;
            row = row.child(
                settings_pill(("git-scope", index), scope.label(), active).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.state.set_git_scope(scope);
                        cx.notify();
                    },
                )),
            );
        }
        row
    }

    fn logs_content(&self, cx: &mut Context<Self>) -> Div {
        let layout = self.state.settings.logging.layout;
        let layout_label = if layout == LogFolderLayout::YearMonth {
            "YYYY/MM"
        } else {
            "Flat"
        };

        let mut content = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(banner(
                "0600 · outside Git vault",
                rgb(theme::green()).into(),
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(rgb(theme::surface()))
                    .child(
                        div()
                            .text_xs()
                            .font_family("monospace")
                            .text_color(rgb(theme::text()))
                            .child(format!("Log directory: {}", self.state.log_dir_display)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::muted()))
                            .child(format!("Layout: {layout_label}")),
                    )
                    .child(div().flex().flex_row().justify_end().child(
                        settings_pill(("open-logs", 0), "Open Logs Folder", false).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.state.open_logs_folder();
                                cx.notify();
                            }),
                        ),
                    )),
            );

        if let Some(error) = &self.state.sessions_error {
            return content.child(banner(
                &format!("Log store unavailable: {error}"),
                rgb(theme::red()).into(),
            ));
        }
        if self.state.sessions.is_empty() {
            return content.child(empty_state("No recorded sessions yet"));
        }

        content = content.child(section_title("Recorded sessions"));
        let now = current_unix_secs();
        for bucket in TimeBucket::ALL {
            let entries: Vec<(usize, &SessionLogSummary)> = self
                .state
                .sessions
                .iter()
                .enumerate()
                .filter(|(_, session)| {
                    session
                        .started_at_unix
                        .map_or(TimeBucket::Older, |ts| classify_time_bucket(ts, now))
                        == bucket
                })
                .collect();
            if entries.is_empty() {
                continue;
            }
            content = content.child(section_title(&format!(
                "{} · {}",
                bucket.label().to_uppercase(),
                entries.len()
            )));
            for (index, session) in entries {
                let path = session
                    .clean_path
                    .as_ref()
                    .or(session.raw_path.as_ref())
                    .or(session.cast_path.as_ref())
                    .map_or_else(
                        || session.session_id.clone(),
                        |path| path.display().to_string(),
                    );
                let bytes = session
                    .raw_bytes
                    .or(session.clean_bytes)
                    .unwrap_or_default();
                let started = session.started_at_unix.map_or_else(
                    || "Unknown time".to_owned(),
                    |ts| format_human_timestamp(ts, now),
                );
                let mut card = div()
                    .id(("session", index))
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(rgb(theme::surface()))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .text_xs()
                            .child(
                                div()
                                    .flex_none()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(theme::text()))
                                    .child(started),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .when_some(session.exit_code, |this, code| {
                                        let color = if code == 0 {
                                            rgb(theme::green())
                                        } else {
                                            rgb(theme::red())
                                        };
                                        this.child(badge(
                                            format!("exit {code}"),
                                            color.into(),
                                            rgb(theme::canvas()).into(),
                                        ))
                                    })
                                    .when_some(session.duration_ms, |this, ms| {
                                        this.child(badge(
                                            format_duration(ms),
                                            rgb(theme::muted()).into(),
                                            rgb(theme::canvas()).into(),
                                        ))
                                    })
                                    .child(
                                        div()
                                            .text_color(rgb(theme::muted()))
                                            .child(format!("{bytes} B")),
                                    ),
                            ),
                    )
                    .child(div().text_xs().text_color(rgb(theme::muted())).child(path))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::muted()))
                            .opacity(0.7)
                            .child(session.session_id.clone()),
                    );
                let mut actions = div().flex().flex_row().justify_end().pt_1();
                if let Some(clean_path) = session.clean_path.clone() {
                    actions = actions.child(
                        settings_pill(("open-session-log", index), "Open .log", false).on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.state.open_session_log(&clean_path);
                                cx.notify();
                            }),
                        ),
                    );
                }
                card = card.child(actions);
                content = content.child(card);
            }
        }
        content
    }

    /// Open modal, rendered above the three bands.
    fn modal(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if let Some(form) = self.state.connection_form.as_ref() {
            return Some(self.connection_form_modal(form, cx).into_any_element());
        }
        if let Some(dialog) = self.state.unlock_dialog.as_ref() {
            return Some(self.unlock_modal(dialog, cx).into_any_element());
        }
        if let Some(form) = self.state.vault_create.as_ref() {
            return Some(self.vault_create_modal(form, cx).into_any_element());
        }
        if let Some(form) = self.state.vault_clone.as_ref() {
            return Some(self.vault_clone_modal(form, cx).into_any_element());
        }
        if self.state.show_vault_git_modal {
            return Some(self.vault_git_modal(cx).into_any_element());
        }
        if self.state.show_identities_modal {
            return Some(self.identities_modal(cx).into_any_element());
        }
        self.state
            .show_settings
            .then(|| self.settings_modal(cx).into_any_element())
    }

    /// Start a background clone for the open `+ Clone Git Vault` modal.
    fn start_clone_vault(&mut self, cx: &mut Context<Self>) {
        let Some((url, dest)) = self.state.begin_clone_vault() else {
            cx.notify();
            return;
        };
        cx.spawn(async move |this, cx| {
            let clone_dest = dest.clone();
            let result = cx
                .background_executor()
                .spawn(async move { GitRepo::clone_repo(&url, &clone_dest).map(|_repo| ()) })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.state.finish_clone_vault(dest, result);
                cx.notify();
            });
        })
        .detach();
    }

    /// `+ New Vault`: name, encryption (on by default), password, remote.
    fn vault_create_modal(&self, form: &VaultCreateState, cx: &mut Context<Self>) -> Div {
        let mut rows = div().flex().flex_col().gap_2();
        for field in VaultCreateField::ALL {
            if matches!(
                field,
                VaultCreateField::Password | VaultCreateField::Confirm
            ) && !form.encrypt
            {
                continue;
            }
            let active = form.active_field == field;
            let mut row = div()
                .id(("vault-create-field", field.index()))
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .px_2()
                .py_1()
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.state.focus_vault_create_field(field);
                    cx.notify();
                }))
                .child(
                    div()
                        .w(px(96.))
                        .flex_none()
                        .text_xs()
                        .text_color(if active {
                            rgb(theme::accent())
                        } else {
                            rgb(theme::muted())
                        })
                        .child(field.label()),
                );
            row = match field {
                VaultCreateField::Encrypt => row.child(
                    settings_pill(
                        ("vault-create-encrypt", 0),
                        if form.encrypt {
                            "Encrypt at rest · ON"
                        } else {
                            "Encrypt at rest · OFF"
                        },
                        form.encrypt,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        this.state.toggle_vault_create_encryption();
                        cx.notify();
                    })),
                ),
                VaultCreateField::Password | VaultCreateField::Confirm => {
                    let masked = if form.is_empty(field) {
                        String::new()
                    } else {
                        form.masked(field)
                    };
                    row.child(render_masked_input_box(
                        &masked,
                        field.placeholder(),
                        active,
                        self.cursor_visible,
                    ))
                }
                VaultCreateField::Name | VaultCreateField::RemoteUrl => {
                    let value = if field == VaultCreateField::Name {
                        form.name.clone()
                    } else {
                        form.remote_url.clone()
                    };
                    row.child(self.identity_text_value(
                        &value,
                        form.cursor,
                        field.placeholder(),
                        active,
                    ))
                }
            };
            rows = rows.child(row);
        }

        let mut content = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().text_xs().text_color(rgb(theme::muted())).child(
                "Encrypted by default: every entity is sealed with XChaCha20-Poly1305 \
                 (Argon2id-wrapped VMK) before the first commit.",
            ))
            .child(rows);
        if let Some(error) = form.error.as_deref() {
            content = content.child(banner(error, rgb(theme::red()).into()));
        }
        content = content.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_end()
                .gap_2()
                .child(
                    settings_pill(("vault-create-cancel", 0), "Cancel", false).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.state.cancel_vault_create();
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    settings_pill(("vault-create-submit", 0), "Create Vault", true).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.state.create_vault();
                            cx.notify();
                        }),
                    ),
                ),
        );

        modal_shell(
            "New Vault",
            "A Git repository under the Pylora vaults folder",
            px(560.),
            content,
        )
    }

    /// `+ Clone Git Vault`: URL, optional name, background `git clone`.
    fn vault_clone_modal(&self, form: &VaultCloneState, cx: &mut Context<Self>) -> Div {
        let mut rows = div().flex().flex_col().gap_2();
        for field in VaultCloneField::ALL {
            let active = form.active_field == field;
            let text = form.text(field);
            rows = rows.child(
                div()
                    .id(("vault-clone-field", field as usize))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.focus_vault_clone_field(field);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .w(px(110.))
                            .flex_none()
                            .text_xs()
                            .text_color(if active {
                                rgb(theme::accent())
                            } else {
                                rgb(theme::muted())
                            })
                            .child(field.label()),
                    )
                    .child(self.identity_text_value(
                        text,
                        form.cursor,
                        field.placeholder(),
                        active,
                    )),
            );
        }

        let mut content = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().text_xs().text_color(rgb(theme::muted())).child(
                "The clone lands in its own 0700 working tree and opens with its branch, \
                 overlay and Git status loaded.",
            ))
            .child(rows);
        if form.cloning {
            content = content.child(
                div()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(rgb(theme::surface()))
                    .border_1()
                    .border_color(rgb(theme::accent()))
                    .text_xs()
                    .text_color(rgb(theme::accent()))
                    .child("Cloning repository…"),
            );
        }
        if let Some(error) = form.error.as_deref() {
            content = content.child(banner(error, rgb(theme::red()).into()));
        }
        content = content.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_end()
                .gap_2()
                .child(
                    settings_pill(("vault-clone-cancel", 0), "Cancel", false).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.state.cancel_vault_clone();
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    settings_pill(
                        ("vault-clone-submit", 0),
                        if form.cloning {
                            "Cloning…"
                        } else {
                            "Clone Git Vault"
                        },
                        !form.cloning,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.start_clone_vault(cx);
                        cx.notify();
                    })),
                ),
        );

        modal_shell(
            "Clone Git Vault",
            "Clone a shared team vault from GitHub, GitLab or Gitea",
            px(620.),
            content,
        )
    }

    fn connection_form_modal(&self, form: &ConnectionFormState, cx: &mut Context<Self>) -> Div {
        let mut rows = div().flex().flex_col().gap_2();
        for field in FormField::ALL {
            if matches!(field, FormField::Save | FormField::Cancel) {
                continue;
            }
            rows = rows.child(self.form_field_row(form, field, cx));
            if field == FormField::IdentityFile && self.state.key_picker_open {
                rows = rows.child(self.identity_key_list(cx));
            }
        }

        let mut body = div()
            .id("form-body")
            .flex_1()
            .min_h(px(0.))
            .overflow_y_scroll()
            .px_6()
            .py_5()
            .flex()
            .flex_col()
            .gap_3()
            .child(rows);
        if form.secret_picker.open {
            body = body.child(self.secret_picker_panel(form, cx));
        }
        if let Some(error) = form.error.as_deref() {
            body = body.child(banner(error, rgb(theme::red()).into()));
        }

        let footer = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_3()
            .px_6()
            .py_3()
            .flex_none()
            .bg(rgb(theme::canvas()))
            .border_t_1()
            .border_color(rgb(theme::border()))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_xs()
                    .text_color(rgb(theme::muted()))
                    .child(
                        "Enter saves · Esc cancels · Tab moves focus · Ctrl+V pastes · Ctrl+U clears",
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_none()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(self.form_button(form, FormField::Cancel, cx))
                    .child(self.form_button(form, FormField::Save, cx)),
            );

        let scrim: Hsla = rgb(theme::canvas()).into();
        div()
            .absolute()
            .inset_0()
            .occlude()
            .flex()
            .items_center()
            .justify_center()
            .p_6()
            .bg(scrim.alpha(0.86))
            .child(
                div()
                    .id("connection-form-modal")
                    .w_full()
                    .h_full()
                    .max_w(px(980.))
                    .max_h(px(840.))
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .rounded_lg()
                    .bg(rgb(theme::panel()))
                    .border_1()
                    .border_color(rgb(theme::accent()))
                    .shadow_lg()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .px_6()
                            .py_4()
                            .flex_none()
                            .border_b_1()
                            .border_color(rgb(theme::border()))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(theme::text()))
                                    .child(form.title()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::muted()))
                                    .child(
                                        "Saved to the Git vault · secrets stay as references, never plaintext",
                                    ),
                            ),
                    )
                    .child(body)
                    .child(footer),
            )
    }

    fn form_field_row(
        &self,
        form: &ConnectionFormState,
        field: FormField,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let active = form.active_field == field;
        // A shared identity supplies the credential fields at launch time, so
        // the local username/secret/key rows become informational.
        let shared_identity = form.auth_method == Some(pylora_core::AuthMethod::SharedIdentity);
        let mut row = div()
            .id(("form-row", field.index()))
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .rounded_sm()
            .cursor_pointer()
            .bg(if active {
                rgb(theme::surface())
            } else {
                rgb(theme::canvas())
            })
            .border_1()
            .border_color(if active {
                rgb(theme::accent())
            } else {
                rgb(theme::border())
            })
            .when(active, |this| this.border_2())
            .on_click(cx.listener(move |this, _, _, cx| {
                this.state.focus_form_field(field);
                cx.notify();
            }))
            .child(
                div()
                    .w(px(116.))
                    .flex_none()
                    .text_xs()
                    .text_color(if active {
                        rgb(theme::accent())
                    } else {
                        rgb(theme::muted())
                    })
                    .child(field.label()),
            );

        match field {
            FormField::AuthMethod => {
                let mut pills = div().flex().flex_row().items_center().gap_1().flex_wrap();
                for (index, method) in [
                    pylora_core::AuthMethod::SharedIdentity,
                    pylora_core::AuthMethod::SshAgent,
                    pylora_core::AuthMethod::SshKey,
                    pylora_core::AuthMethod::Password,
                ]
                .into_iter()
                .enumerate()
                {
                    let selected = form.auth_method == Some(method);
                    pills = pills.child(
                        div()
                            .id(("form-auth-method", index))
                            .px_2()
                            .py_0p5()
                            .rounded_sm()
                            .cursor_pointer()
                            .text_xs()
                            .bg(if selected {
                                rgb(theme::panel())
                            } else {
                                rgb(theme::canvas())
                            })
                            .text_color(if selected {
                                rgb(theme::accent())
                            } else {
                                rgb(theme::muted())
                            })
                            .border_1()
                            .border_color(if selected {
                                rgb(theme::accent())
                            } else {
                                rgb(theme::border())
                            })
                            .hover(|style| style.opacity(0.85))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.state.set_form_auth_method(Some(method));
                                cx.notify();
                            }))
                            .child(auth_method_label(method)),
                    );
                }
                if form.auth_method.is_none() {
                    pills = pills.child(
                        div()
                            .text_xs()
                            .italic()
                            .text_color(rgb(theme::muted()))
                            .child("Default — inferred from the fields below"),
                    );
                }
                row = row.child(pills);
            }
            FormField::Identity => {
                let shared = form.auth_method == Some(pylora_core::AuthMethod::SharedIdentity);
                let mut pills = div().flex().flex_row().items_center().gap_1().flex_wrap();
                for (index, identity) in self.state.identities.iter().enumerate() {
                    let identity_id = identity.id;
                    let selected = shared && form.identity_id == Some(identity_id);
                    pills = pills.child(
                        div()
                            .id(("form-identity", index))
                            .px_2()
                            .py_0p5()
                            .rounded_sm()
                            .cursor_pointer()
                            .text_xs()
                            .bg(if selected {
                                rgb(theme::panel())
                            } else {
                                rgb(theme::canvas())
                            })
                            .text_color(if selected {
                                rgb(theme::accent())
                            } else {
                                rgb(theme::muted())
                            })
                            .border_1()
                            .border_color(if selected {
                                rgb(theme::accent())
                            } else {
                                rgb(theme::border())
                            })
                            .hover(|style| style.opacity(0.85))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.state.set_form_identity(identity_id);
                                cx.notify();
                            }))
                            .child(identity.name.clone()),
                    );
                }
                for (index, identity) in self.state.personal_identities.iter().enumerate() {
                    let identity_id = identity.id;
                    let selected = shared && form.identity_id == Some(identity_id);
                    pills = pills.child(
                        div()
                            .id(("form-personal-identity", index))
                            .px_2()
                            .py_0p5()
                            .rounded_sm()
                            .cursor_pointer()
                            .text_xs()
                            .bg(if selected {
                                rgb(theme::panel())
                            } else {
                                rgb(theme::canvas())
                            })
                            .text_color(if selected {
                                rgb(theme::green())
                            } else {
                                rgb(theme::muted())
                            })
                            .border_1()
                            .border_color(if selected {
                                rgb(theme::green())
                            } else {
                                rgb(theme::border())
                            })
                            .hover(|style| style.opacity(0.85))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.state.set_form_identity(identity_id);
                                cx.notify();
                            }))
                            .child(format!("{} · Personal", identity.name)),
                    );
                }
                if self.state.identities.is_empty() && self.state.personal_identities.is_empty() {
                    pills = pills.child(
                        div()
                            .text_xs()
                            .italic()
                            .text_color(rgb(theme::muted()))
                            .child("No identities yet"),
                    );
                }
                row = row.child(pills).child(
                    div()
                        .id("form-manage-identities")
                        .flex_none()
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .cursor_pointer()
                        .text_xs()
                        .bg(rgb(theme::panel()))
                        .text_color(rgb(theme::accent()))
                        .border_1()
                        .border_color(rgb(theme::accent()))
                        .hover(|style| style.bg(rgb(theme::surface())))
                        .on_click(cx.listener(|this, _, _, cx| {
                            cx.stop_propagation();
                            this.state.open_identities_modal();
                            cx.notify();
                        }))
                        .child("Manage Identities…"),
                );
            }
            FormField::Protocol => {
                for (index, protocol) in [
                    pylora_core::ProtocolKind::Ssh,
                    pylora_core::ProtocolKind::Rdp,
                    pylora_core::ProtocolKind::Vnc,
                ]
                .into_iter()
                .enumerate()
                {
                    let selected = form.protocol == protocol;
                    let label = protocol_label(&protocol).to_owned();
                    row = row.child(
                        div()
                            .id(("form-protocol", index))
                            .px_2()
                            .py_0p5()
                            .rounded_sm()
                            .cursor_pointer()
                            .text_xs()
                            .bg(if selected {
                                rgb(theme::panel())
                            } else {
                                rgb(theme::canvas())
                            })
                            .text_color(if selected {
                                rgb(theme::accent())
                            } else {
                                rgb(theme::muted())
                            })
                            .border_1()
                            .border_color(if selected {
                                rgb(theme::accent())
                            } else {
                                rgb(theme::border())
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.state.set_form_protocol(protocol.clone());
                                cx.notify();
                            }))
                            .child(label),
                    );
                }
            }
            FormField::Folder => {
                let mut pills = div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap_1()
                    .flex_1();
                let root_selected = form.folder_id.is_none();
                pills = pills.child(
                    div()
                        .id("form-folder-root")
                        .px_2()
                        .py_0p5()
                        .rounded_sm()
                        .cursor_pointer()
                        .text_xs()
                        .bg(if root_selected {
                            rgb(theme::panel())
                        } else {
                            rgb(theme::canvas())
                        })
                        .text_color(if root_selected {
                            rgb(theme::accent())
                        } else {
                            rgb(theme::muted())
                        })
                        .border_1()
                        .border_color(if root_selected {
                            rgb(theme::accent())
                        } else {
                            rgb(theme::border())
                        })
                        .hover(|style| style.opacity(0.85))
                        .on_click(cx.listener(|this, _, _, cx| {
                            cx.stop_propagation();
                            this.state.set_form_folder(None);
                            cx.notify();
                        }))
                        .child("Root"),
                );
                for (index, folder) in self.state.folders.iter().enumerate() {
                    let folder_id = folder.id;
                    let selected = form.folder_id == Some(folder_id);
                    let label = self.state.folder_path(folder_id);
                    pills = pills.child(
                        div()
                            .id(("form-folder", index))
                            .px_2()
                            .py_0p5()
                            .rounded_sm()
                            .cursor_pointer()
                            .text_xs()
                            .bg(if selected {
                                rgb(theme::panel())
                            } else {
                                rgb(theme::canvas())
                            })
                            .text_color(if selected {
                                rgb(theme::accent())
                            } else {
                                rgb(theme::muted())
                            })
                            .border_1()
                            .border_color(if selected {
                                rgb(theme::accent())
                            } else {
                                rgb(theme::border())
                            })
                            .hover(|style| style.opacity(0.85))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.state.set_form_folder(Some(folder_id));
                                cx.notify();
                            }))
                            .child(label),
                    );
                }
                row = row.child(pills);
            }
            FormField::Logging => {
                let on = form.logging_enabled;
                row = row.child(
                    div()
                        .id("form-logging")
                        .px_2()
                        .py_0p5()
                        .rounded_sm()
                        .cursor_pointer()
                        .text_xs()
                        .bg(if on {
                            rgb(theme::surface())
                        } else {
                            rgb(theme::canvas())
                        })
                        .text_color(if on {
                            rgb(theme::green())
                        } else {
                            rgb(theme::muted())
                        })
                        .border_1()
                        .border_color(if on {
                            rgb(theme::green())
                        } else {
                            rgb(theme::border())
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            cx.stop_propagation();
                            this.state.toggle_form_logging();
                            cx.notify();
                        }))
                        .child(form.value_label(field, &self.state.folders)),
                );
            }
            FormField::SecretRef => {
                row = row
                    .child(self.form_text_value(form, field))
                    .when(active, |this| this.child(self.form_hint_badge()))
                    .when(shared_identity, |this| {
                        this.child(
                            div()
                                .flex_none()
                                .text_xs()
                                .italic()
                                .text_color(rgb(theme::muted()))
                                .child("identity supplies this"),
                        )
                    })
                    .child(
                        div()
                            .id("form-pick-secret")
                            .flex_none()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .cursor_pointer()
                            .text_xs()
                            .bg(rgb(theme::panel()))
                            .text_color(rgb(theme::accent()))
                            .border_1()
                            .border_color(rgb(theme::accent()))
                            .hover(|style| style.bg(rgb(theme::surface())))
                            .on_click(cx.listener(|this, _, _, cx| {
                                cx.stop_propagation();
                                this.state.toggle_secret_picker();
                                if this
                                    .state
                                    .connection_form
                                    .as_ref()
                                    .is_some_and(|form| form.secret_picker.open)
                                {
                                    this.trigger_secret_picker_load(cx);
                                }
                                cx.notify();
                            }))
                            .child(if form.secret_picker.open {
                                "Close Picker"
                            } else {
                                "Pick Secret…"
                            }),
                    );
            }
            FormField::IdentityFile => {
                row = row
                    .child(self.form_text_value(form, field))
                    .when(active, |this| this.child(self.form_hint_badge()))
                    .when(shared_identity, |this| {
                        this.child(
                            div()
                                .flex_none()
                                .text_xs()
                                .italic()
                                .text_color(rgb(theme::muted()))
                                .child("identity supplies this"),
                        )
                    })
                    .child(
                        div()
                            .id("form-pick-key")
                            .flex_none()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .cursor_pointer()
                            .text_xs()
                            .bg(rgb(theme::panel()))
                            .text_color(rgb(theme::accent()))
                            .border_1()
                            .border_color(rgb(theme::accent()))
                            .hover(|style| style.bg(rgb(theme::surface())))
                            .on_click(cx.listener(|this, _, _, cx| {
                                cx.stop_propagation();
                                this.state.toggle_key_picker();
                                cx.notify();
                            }))
                            .child(if self.state.key_picker_open {
                                "Close Keys"
                            } else {
                                "Pick Key…"
                            }),
                    );
            }
            _ => {
                row = row.child(self.form_text_value(form, field));
                if active {
                    row = row.child(self.form_hint_badge());
                }
                if shared_identity && field == FormField::Username {
                    row = row.child(
                        div()
                            .flex_none()
                            .text_xs()
                            .italic()
                            .text_color(rgb(theme::muted()))
                            .child("identity supplies this"),
                    );
                }
            }
        }

        row
    }

    /// One connection-form text row as a recessed input box with a real caret.
    fn form_text_value(&self, form: &ConnectionFormState, field: FormField) -> Div {
        let active = form.active_field == field;
        let text = form.raw_text(field).unwrap_or_default();
        let (before, after) = if active {
            split_at_cursor(text, form.cursor)
        } else {
            (text, "")
        };
        let input = render_text_input_box(
            before,
            after,
            ConnectionFormState::placeholder(field),
            active,
            self.cursor_visible,
        );
        let mut value = div()
            .flex_1()
            .min_w(px(0.))
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .child(input);
        if text.is_empty() && !active && optional_form_field(field) {
            let dim: Hsla = rgb(theme::muted()).into();
            value = value.child(
                div()
                    .flex_none()
                    .px_2()
                    .py_0p5()
                    .rounded_sm()
                    .border_1()
                    .border_color(dim.alpha(0.45))
                    .text_xs()
                    .text_color(dim.alpha(0.45))
                    .child("empty"),
            );
        }
        value
    }

    /// Focus hint shown at the right of the active text row.
    fn form_hint_badge(&self) -> Div {
        div()
            .flex_none()
            .px_2()
            .py_0p5()
            .rounded_sm()
            .text_xs()
            .bg(rgb(theme::panel()))
            .text_color(rgb(theme::accent()))
            .border_1()
            .border_color(rgb(theme::accent()))
            .child("Editing · Ctrl+V paste")
    }

    /// Compact list of `~/.ssh` private keys shown under the identity row.
    fn identity_key_list(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let mut list = div()
            .id("form-key-list")
            .flex()
            .flex_col()
            .gap_1()
            .ml(px(128.))
            .p_2()
            .rounded_sm()
            .bg(rgb(theme::panel()))
            .border_1()
            .border_color(rgb(theme::accent()));
        if self.state.local_ssh_keys.is_empty() {
            return list.child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::muted()))
                    .child("No private keys found under ~/.ssh — type the path instead"),
            );
        }
        for (index, key) in self.state.local_ssh_keys.iter().enumerate() {
            let click_key = key.clone();
            list = list.child(
                div()
                    .id(("form-key", index))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .cursor_pointer()
                    .text_xs()
                    .text_color(rgb(theme::text()))
                    .hover(|style| style.bg(rgb(theme::surface())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.state.pick_identity_file(&click_key);
                        cx.notify();
                    }))
                    .child(key.clone()),
            );
        }
        list
    }

    /// Kick off a live secret-catalog load without blocking the modal.
    ///
    /// The state immediately publishes the vault's stored references and marks
    /// the picker as loading; the provider CLI runs on the background executor
    /// and its result is applied by [`AppState::finish_secret_picker_load`].
    fn trigger_secret_picker_load(&mut self, cx: &mut Context<Self>) {
        let Some((scheme, generation)) = self.state.begin_secret_picker_load() else {
            cx.notify();
            return;
        };
        cx.notify();
        cx.spawn(async move |this, cx| {
            let scheme_for_bg = scheme.clone();
            let result = cx
                .background_executor()
                .spawn(
                    async move { crate::state::fetch_live_secret_items_blocking(&scheme_for_bg) },
                )
                .await;
            let _ = this.update(cx, |app, cx| {
                app.state
                    .finish_secret_picker_load(&scheme, generation, result);
                cx.notify();
            });
        })
        .detach();
    }

    /// Inline secret-reference picker shown inside the connection modal.
    fn secret_picker_panel(
        &self,
        form: &ConnectionFormState,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let picker = &form.secret_picker;

        let mut pills = div().flex().flex_row().flex_wrap().items_center().gap_1();
        for (index, scheme) in SECRET_SCHEMES.iter().enumerate() {
            let scheme = *scheme;
            let selected = picker.provider_scheme == scheme;
            pills = pills.child(
                div()
                    .id(("secret-scheme", index))
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .cursor_pointer()
                    .text_xs()
                    .bg(if selected {
                        rgb(theme::accent())
                    } else {
                        rgb(theme::panel())
                    })
                    .text_color(if selected {
                        rgb(theme::canvas())
                    } else {
                        rgb(theme::muted())
                    })
                    .border_1()
                    .border_color(if selected {
                        rgb(theme::accent())
                    } else {
                        rgb(theme::border())
                    })
                    .hover(|style| style.opacity(0.85))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.state.set_secret_picker_scheme(scheme);
                        this.trigger_secret_picker_load(cx);
                        cx.notify();
                    }))
                    .child(secret_scheme_label(scheme)),
            );
        }

        let mut inputs = div().flex().flex_row().items_center().gap_2();
        if picker.vault_visible() {
            inputs = inputs.child(self.secret_picker_input(
                picker,
                SecretPickerInput::VaultOrGroup,
                picker.vault_label(),
                &picker.vault_or_group,
                picker.vault_placeholder(),
                cx,
            ));
        }
        inputs = inputs.child(self.secret_picker_input(
            picker,
            SecretPickerInput::ItemName,
            picker.item_label(),
            &picker.item_name,
            picker.item_placeholder(),
            cx,
        ));

        let matches = picker.filtered_items();
        let match_count = matches.len();
        let mut list = div()
            .id("secret-items")
            .flex()
            .flex_col()
            .gap_1()
            .max_h(px(180.))
            .overflow_y_scroll();
        if matches.is_empty() {
            list = list.child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::muted()))
                    .child(
                        "No discovered items for this provider — type the name above; manual entry always works.",
                    ),
            );
        } else {
            for (index, item) in matches.into_iter().enumerate() {
                let click_item = item.clone();
                list = list.child(
                    div()
                        .id(("secret-item", index))
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_3()
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .cursor_pointer()
                        .text_xs()
                        .bg(rgb(theme::panel()))
                        .text_color(rgb(theme::text()))
                        .hover(|style| style.bg(rgb(theme::surface())))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.state.apply_secret_picker_item(&click_item);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .flex_none()
                                .text_color(rgb(theme::muted()))
                                .child(secret_scheme_label(&item.scheme)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(item.reference_base.clone()),
                        ),
                );
            }
        }

        let mut attributes = div().flex().flex_row().flex_wrap().items_center().gap_1();
        if picker.attribute_visible() {
            attributes = attributes.child(
                div()
                    .flex_none()
                    .text_xs()
                    .text_color(rgb(theme::muted()))
                    .child("Field"),
            );
            for kind in SecretAttributeKind::ALL {
                let selected = picker.attribute_kind == kind;
                attributes = attributes.child(
                    div()
                        .id(("secret-attribute", kind.index()))
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .cursor_pointer()
                        .text_xs()
                        .bg(if selected {
                            rgb(theme::accent())
                        } else {
                            rgb(theme::panel())
                        })
                        .text_color(if selected {
                            rgb(theme::canvas())
                        } else {
                            rgb(theme::muted())
                        })
                        .border_1()
                        .border_color(if selected {
                            rgb(theme::accent())
                        } else {
                            rgb(theme::border())
                        })
                        .hover(|style| style.opacity(0.85))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.state.set_secret_picker_attribute(kind);
                            cx.notify();
                        }))
                        .child(kind.label()),
                );
            }
            if picker.attribute_kind == SecretAttributeKind::Custom {
                attributes = attributes.child(self.secret_picker_input(
                    picker,
                    SecretPickerInput::CustomAttribute,
                    "Custom",
                    &picker.custom_attribute,
                    "sudo_password",
                    cx,
                ));
            }
        }

        let uri = picker.build_uri();
        let preview = uri
            .clone()
            .unwrap_or_else(|| "pick or type a secret name to build the reference".to_owned());

        let mut panel = div()
            .id("form-secret-picker")
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded_sm()
            .bg(rgb(theme::canvas()))
            .border_1()
            .border_color(rgb(theme::accent()))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(theme::text()))
                            .child("Secret Reference Picker"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::muted()))
                                    .child("Esc closes · Enter uses · Tab cycles"),
                            )
                            .child(
                                div()
                                    .id("secret-refresh")
                                    .px_2()
                                    .py_0p5()
                                    .rounded_sm()
                                    .cursor_pointer()
                                    .text_xs()
                                    .bg(rgb(theme::panel()))
                                    .text_color(rgb(theme::accent()))
                                    .border_1()
                                    .border_color(rgb(theme::border()))
                                    .hover(|style| style.bg(rgb(theme::surface())))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.trigger_secret_picker_load(cx);
                                        cx.notify();
                                    }))
                                    .child(if picker.loading {
                                        "Loading…"
                                    } else {
                                        "Refresh"
                                    }),
                            ),
                    ),
            )
            .child(pills)
            .child(inputs)
            .when(picker.loading, |this| {
                this.child(banner(
                    &format!(
                        "Loading items from {}… (you can still type a name manually)",
                        secret_scheme_label(&picker.provider_scheme)
                    ),
                    rgb(theme::accent()).into(),
                ))
            })
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(section_title(&format!("Matches ({match_count})")))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::muted()))
                            .child("click an item to fill the fields"),
                    ),
            )
            .child(list);
        if let Some(note) = picker.status_note.as_deref() {
            panel = panel.child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::amber()))
                    .child(note.to_owned()),
            );
        }
        panel.child(attributes).child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .font_family("monospace")
                        .text_xs()
                        .text_color(if uri.is_some() {
                            rgb(theme::green())
                        } else {
                            rgb(theme::muted())
                        })
                        .child(preview),
                )
                .child(
                    div()
                        .flex()
                        .flex_none()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .id("secret-picker-cancel")
                                .px_3()
                                .py_1()
                                .rounded_sm()
                                .cursor_pointer()
                                .text_xs()
                                .bg(rgb(theme::panel()))
                                .text_color(rgb(theme::muted()))
                                .border_1()
                                .border_color(rgb(theme::border()))
                                .hover(|style| style.bg(rgb(theme::surface())))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.state.close_secret_picker();
                                    cx.notify();
                                }))
                                .child("Cancel"),
                        )
                        .child(
                            div()
                                .id("secret-picker-use")
                                .px_3()
                                .py_1()
                                .rounded_sm()
                                .cursor_pointer()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .bg(rgb(theme::accent()))
                                .text_color(rgb(theme::canvas()))
                                .hover(|style| style.opacity(0.85))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.state.apply_secret_picker();
                                    cx.notify();
                                }))
                                .child("Use Secret"),
                        ),
                ),
        )
    }

    /// One picker input as a recessed box with a real caret.
    fn secret_picker_input(
        &self,
        picker: &SecretPickerState,
        input: SecretPickerInput,
        label: &str,
        value: &str,
        placeholder: &str,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let active = picker.active_input == input;
        let (before, after) = if active {
            split_at_cursor(value, picker.cursor)
        } else {
            (value, "")
        };
        div()
            .id(("secret-input", input.index()))
            .flex_1()
            .min_w(px(0.))
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                this.state.focus_secret_picker_input(input);
                cx.notify();
            }))
            .child(
                div()
                    .flex_none()
                    .text_xs()
                    .text_color(if active {
                        rgb(theme::accent())
                    } else {
                        rgb(theme::muted())
                    })
                    .child(label.to_owned()),
            )
            .child(render_text_input_box(
                before,
                after,
                placeholder,
                active,
                self.cursor_visible,
            ))
    }

    fn form_button(
        &self,
        form: &ConnectionFormState,
        field: FormField,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let save = field == FormField::Save;
        let active = form.active_field == field;
        let color = if save {
            rgb(theme::accent())
        } else {
            rgb(theme::muted())
        };
        div()
            .id(("form-button", field.index()))
            .px_3()
            .py_1()
            .rounded_sm()
            .cursor_pointer()
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .bg(if save {
                rgb(theme::accent())
            } else {
                rgb(theme::panel())
            })
            .text_color(if save { rgb(theme::canvas()) } else { color })
            .border_1()
            .border_color(if active { color } else { rgb(theme::border()) })
            .hover(|style| style.opacity(0.85))
            .on_click(cx.listener(move |this, _, _, cx| {
                if save {
                    this.state.save_connection_form();
                } else {
                    this.state.cancel_connection_form();
                }
                cx.notify();
            }))
            .child(field.label())
    }

    fn unlock_modal(&self, dialog: &UnlockDialogState, cx: &mut Context<Self>) -> Div {
        let masked = if dialog.is_empty() {
            String::new()
        } else {
            dialog.masked()
        };

        let mut content = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(render_masked_input_box(
                &masked,
                "type the vault password",
                true,
                self.cursor_visible,
            ))
            .child(div().text_xs().text_color(rgb(theme::muted())).child(
                "Argon2id unwraps the 256-bit VMK on this device; the password is zeroized right after use and never logged.",
            ));

        if let Some(error) = dialog.error.as_deref() {
            content = content.child(banner(error, rgb(theme::red()).into()));
        }

        content = content.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_end()
                .gap_2()
                .child(
                    div()
                        .id("unlock-submit")
                        .px_3()
                        .py_1()
                        .rounded_sm()
                        .cursor_pointer()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .bg(rgb(theme::accent()))
                        .text_color(rgb(theme::canvas()))
                        .hover(|style| style.opacity(0.85))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.submit_unlock();
                            cx.notify();
                        }))
                        .child("Unlock"),
                )
                .child(
                    div()
                        .id("unlock-cancel")
                        .px_3()
                        .py_1()
                        .rounded_sm()
                        .cursor_pointer()
                        .text_xs()
                        .bg(rgb(theme::canvas()))
                        .text_color(rgb(theme::muted()))
                        .border_1()
                        .border_color(rgb(theme::border()))
                        .hover(|style| style.bg(rgb(theme::surface())))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.cancel_unlock_dialog();
                            cx.notify();
                        }))
                        .child("Cancel"),
                ),
        );

        modal_shell(
            "Unlock Vault",
            "ML-KEM-1024 + X25519 VMK · XChaCha20-Poly1305 per-file encryption at rest",
            px(480.),
            content,
        )
    }

    fn status_bar(&self) -> Div {
        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .h(px(28.))
            .px_3()
            .flex_none()
            .bg(rgb(theme::panel()))
            .border_t_1()
            .border_color(rgb(theme::border()))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_xs()
                    .when_some(self.state.hovered_hint.clone(), |this, hint| {
                        this.text_color(rgb(theme::accent()))
                            .child(format!("↳ {hint}"))
                    })
                    .when(self.state.hovered_hint.is_none(), |this| {
                        this.text_color(tone_color(self.state.status.tone))
                            .child(self.state.status.text.clone())
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .flex_none()
                    .text_xs()
                    .text_color(rgb(theme::muted()))
                    .child(format!(
                        "{} connections · {} identities · {} discovered",
                        self.state.connections.len(),
                        self.state.identities.len(),
                        self.state.discovered.len()
                    ))
                    .child(self.state.vault_mode_label()),
            )
    }
}

impl Default for PyloraApp {
    fn default() -> Self {
        Self::new()
    }
}

impl Render for PyloraApp {
    fn render(&mut self, window: &mut gpui::Window, cx: &mut Context<Self>) -> impl IntoElement {
        let appearance = self.state.settings.appearance.clone();
        let palette = self.state.palette();
        // Repaint every `theme::` accessor with the resolved palette and scale
        // the `text_*` rem sizes with the chosen font size.
        theme::set_active_palette(palette);
        window.set_rem_size(px(f32::from(appearance.font_size)));

        // First paint is also where the secret providers start probing: the
        // window is already laid out, so six provider CLIs never delay it.
        self.probe_providers(cx);
        self.start_caret_blink(cx);
        let focus_handle = self.focus_handle.get_or_init(|| cx.focus_handle()).clone();
        if !focus_handle.is_focused(window) {
            focus_handle.focus(window);
        }
        let tour_overlay = self
            .state
            .tour
            .open
            .then(|| self.tour_modal(cx).into_any_element());

        let mut root = div()
            .flex()
            .flex_col()
            .relative()
            .size_full()
            .bg(rgb(palette.canvas))
            .text_color(rgb(palette.text))
            .text_size(px(f32::from(appearance.font_size)))
            .when_some(appearance.font_family.clone(), |this, family| {
                this.font_family(family)
            })
            .track_focus(&focus_handle)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _: &MouseDownEvent, _, cx| {
                    if this.state.context_menu.take().is_some() {
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    // A folder drag released outside any folder row is dropped.
                    if this.folder_drag.take().is_some() {
                        cx.notify();
                    }
                }),
            )
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                let keystroke = &event.keystroke;
                // Typing keeps the caret solid instead of mid-blink.
                if !this.cursor_visible {
                    this.cursor_visible = true;
                    cx.notify();
                }
                // Esc closes the Vault Git History modal and the floating
                // context menu from anywhere.
                if this.state.show_vault_git_modal && keystroke.key.as_str() == "escape" {
                    this.state.close_vault_git_modal();
                    cx.notify();
                    return;
                }
                if this.state.context_menu.is_some() && keystroke.key.as_str() == "escape" {
                    this.state.close_context_menu();
                    cx.notify();
                    return;
                }
                // The Vault Git History modal owns the keyboard while it is open,
                // so arrows and Enter can never reach the table behind it.
                if this.state.show_vault_git_modal {
                    return;
                }
                // An open dialog modal owns every keystroke.
                if this.state.dialog_open() {
                    let command = keystroke.modifiers.control || keystroke.modifiers.platform;
                    if command {
                        if keystroke.key.eq_ignore_ascii_case("v") {
                            if let Some(text) =
                                cx.read_from_clipboard().and_then(|item| item.text())
                            {
                                let cleaned = text
                                    .chars()
                                    .filter(|ch| !matches!(ch, '\r' | '\n'))
                                    .collect::<String>();
                                if !cleaned.is_empty() {
                                    this.state.dialog_paste(&cleaned);
                                }
                            }
                        } else if keystroke.key.eq_ignore_ascii_case("u") {
                            this.state.dialog_clear_active_field();
                        } else if keystroke.key == "backspace" {
                            this.state.dialog_delete_word_back();
                        } else {
                            // Other chords stay inert: never type a literal letter
                            // while Ctrl or Cmd is held.
                            return;
                        }
                        cx.notify();
                        return;
                    }
                    if this.state.vault_clone.is_some() && keystroke.key.as_str() == "enter" {
                        this.start_clone_vault(cx);
                        cx.notify();
                        return;
                    }
                    this.state.dialog_key(
                        keystroke.key.as_str(),
                        keystroke.key_char.as_deref(),
                        keystroke.modifiers.shift,
                    );
                    cx.notify();
                    return;
                }
                // The Settings filename-template input owns typing while open.
                if this.state.filename_template_editor.is_some() {
                    if keystroke.modifiers.control || keystroke.modifiers.platform {
                        if keystroke.key == "backspace" {
                            this.state.filename_template_delete_word_back();
                            cx.notify();
                        }
                        return;
                    }
                    this.state.filename_template_key(
                        keystroke.key.as_str(),
                        keystroke.key_char.as_deref(),
                    );
                    cx.notify();
                    return;
                }
                // Inline Settings editors own typing (and their own clipboard
                // shortcuts) while they are open.
                if this.state.settings_editor_active() {
                    let command = keystroke.modifiers.control || keystroke.modifiers.platform;
                    if command {
                        if keystroke.key.eq_ignore_ascii_case("v") {
                            if let Some(text) =
                                cx.read_from_clipboard().and_then(|item| item.text())
                            {
                                this.state.settings_editor_paste(&text);
                            }
                        } else if keystroke.key.eq_ignore_ascii_case("u") {
                            this.state.settings_editor_clear();
                        } else if keystroke.key == "backspace" {
                            this.state.settings_editor_delete_word_back();
                        } else {
                            return;
                        }
                        cx.notify();
                        return;
                    }
                    this.state.settings_editor_key(
                        keystroke.key.as_str(),
                        keystroke.key_char.as_deref(),
                        keystroke.modifiers.shift,
                    );
                    cx.notify();
                    return;
                }
                let command = keystroke.modifiers.control || keystroke.modifiers.platform;

                // `Ctrl+K` / `Cmd+K` toggles the command palette from anywhere.
                if command && keystroke.key.eq_ignore_ascii_case("k") {
                    this.palette.toggle();
                    cx.notify();
                    return;
                }
                // While the palette is open it owns typing, navigation and Enter.
                if this.palette.open {
                    if this.handle_palette_key(keystroke) {
                        cx.notify();
                    }
                    return;
                }
                // `Ctrl+,` / `Cmd+,` toggles the Settings popup.
                if command && (keystroke.key == "," || keystroke.key.eq_ignore_ascii_case("comma"))
                {
                    this.state.toggle_settings();
                    cx.notify();
                    return;
                }
                // The Settings popup owns Escape; other keys stay inert behind it.
                if this.state.show_settings {
                    if keystroke.key.as_str() == "escape" {
                        this.state.close_settings();
                        cx.notify();
                    }
                    return;
                }
                // The inline folder editor owns typing while it is open.
                if this.state.new_folder_input.is_some() {
                    if command {
                        return;
                    }
                    this.state
                        .new_folder_key(keystroke.key.as_str(), keystroke.key_char.as_deref());
                    cx.notify();
                    return;
                }
                // The navigator search bar owns plain typing while focused.
                if this.state.search_focused {
                    if command {
                        if keystroke.key == "backspace" {
                            this.state.search_delete_word_back();
                            cx.notify();
                        }
                        return;
                    }
                    this.state
                        .search_key(keystroke.key.as_str(), keystroke.key_char.as_deref());
                    cx.notify();
                    return;
                }
                // Essential workspace shortcuts.
                if command && keystroke.key.eq_ignore_ascii_case("f") {
                    this.state.focus_search();
                    cx.notify();
                    return;
                }
                if command && keystroke.key.eq_ignore_ascii_case("n") {
                    this.state.open_add_connection();
                    cx.notify();
                    return;
                }
                if command && keystroke.key.eq_ignore_ascii_case("l") {
                    this.state.toggle_lock();
                    cx.notify();
                    return;
                }
                // Leave chords to future shortcuts; plain keys drive the table.
                if keystroke.modifiers.control
                    || keystroke.modifiers.alt
                    || keystroke.modifiers.platform
                {
                    return;
                }
                // The welcome tour owns the keyboard while it is open.
                if this.state.tour.open {
                    if keystroke.key.as_str() == "escape" {
                        this.state.dismiss_tour();
                        cx.notify();
                    }
                    return;
                }
                match keystroke.key.as_str() {
                    "down" | "j" => this.state.select_next(),
                    "up" | "k" => this.state.select_prev(),
                    "enter" => this.state.launch_selected(),
                    _ => return,
                }
                cx.notify();
            }))
            .child(self.header(cx))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .min_h(px(0.))
                    .child(self.navigator(cx))
                    .child(self.splitter(PaneEdge::Sidebar, cx))
                    .child(self.table(cx))
                    .child(self.splitter(PaneEdge::Inspector, cx))
                    .child(self.inspector(cx))
                    .on_mouse_move(cx.listener(|this, event: &MouseMoveEvent, _, cx| {
                        let Some(drag) = this.pane_drag else {
                            return;
                        };
                        let pointer: f32 = event.position.x.into();
                        let delta = pointer - drag.origin_x;
                        match drag.edge {
                            PaneEdge::Sidebar => {
                                this.state.set_sidebar_width(drag.origin_width + delta)
                            }
                            PaneEdge::Inspector => {
                                this.state.set_inspector_width(drag.origin_width - delta)
                            }
                        }
                        cx.notify();
                    }))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _: &MouseUpEvent, _, cx| {
                            if this.pane_drag.take().is_some() {
                                cx.notify();
                            }
                        }),
                    ),
            )
            .child(self.status_bar())
            .when_some(tour_overlay, |this, overlay| this.child(overlay));

        if let Some(modal) = self.modal(cx) {
            root = root.child(modal);
        }
        // The floating context menu sits above every modal and closes on a
        // click-away backdrop.
        if let Some(menu) = self.state.context_menu.clone() {
            root = root.child(self.context_menu_overlay(&menu, cx));
        }
        // Rendered last so the palette always sits above an open Settings modal.
        if self.palette.open {
            root = root.child(self.palette_overlay(cx));
        }
        root
    }
}

/// Centered modal shell over a dimmed scrim.
fn modal_shell(title: &str, subtitle: &str, width: Pixels, content: Div) -> Div {
    let scrim: Hsla = rgb(theme::canvas()).into();
    div()
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .flex()
        .items_center()
        .justify_center()
        .bg(scrim.alpha(0.86))
        .occlude()
        .child(
            div()
                .w(width)
                .flex()
                .flex_col()
                .gap_3()
                .p_4()
                .rounded_sm()
                .bg(rgb(theme::panel()))
                .border_1()
                .border_color(rgb(theme::border()))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_0p5()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(theme::text()))
                                .child(title.to_owned()),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(theme::muted()))
                                .child(subtitle.to_owned()),
                        ),
                )
                .child(content),
        )
}

/// Recessed single-line text box with a real, blinking cursor bar.
///
/// `before` is the text left of the cursor and `after` the text right of it, so
/// the caret can sit at its true editing position. The caret keeps its exact
/// width while blinked off (`transparent`), so the text never shifts.
fn render_text_input_box(
    before: &str,
    after: &str,
    placeholder: &str,
    active: bool,
    cursor_visible: bool,
) -> Div {
    let dim: Hsla = rgb(theme::muted()).into();
    let dim = dim.alpha(0.45);
    let empty = before.is_empty() && after.is_empty();
    let caret_color: Hsla = if active && cursor_visible {
        rgb(theme::accent()).into()
    } else {
        transparent_black()
    };
    let caret = div()
        .flex_none()
        .w(px(1.5))
        .h(px(15.))
        .rounded_xs()
        .bg(caret_color);

    let mut row = div()
        .flex()
        .flex_row()
        .items_center()
        .gap_0p5()
        .min_w(px(0.))
        .overflow_hidden()
        .whitespace_nowrap()
        .text_xs();

    if empty {
        if active {
            row = row.child(caret);
        }
        row = row.child(
            div()
                .flex_1()
                .min_w(px(0.))
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis()
                .italic()
                .text_color(dim)
                .child(placeholder.to_owned()),
        );
    } else {
        if !before.is_empty() {
            row = row.child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_color(rgb(theme::text()))
                    .child(before.to_owned()),
            );
        }
        if active {
            row = row.child(caret);
        }
        if !after.is_empty() {
            row = row.child(
                div()
                    .flex_none()
                    .text_color(rgb(theme::text()))
                    .child(after.to_owned()),
            );
        }
    }

    div()
        .flex_1()
        .min_w(px(0.))
        .flex()
        .flex_row()
        .items_center()
        .px_2p5()
        .py_1p5()
        .min_h(px(30.))
        .rounded_md()
        .cursor_text()
        .bg(if active {
            rgb(theme::surface())
        } else {
            rgb(theme::canvas())
        })
        .border_1()
        .border_color(if active {
            rgb(theme::accent())
        } else {
            rgb(theme::border())
        })
        .hover(|style| style.border_color(rgb(theme::muted())))
        .child(row)
}

/// Masked (`••••`) variant of [`render_text_input_box`] for password inputs.
fn render_masked_input_box(
    masked: &str,
    placeholder: &str,
    active: bool,
    cursor_visible: bool,
) -> Div {
    render_text_input_box(masked, "", placeholder, active, cursor_visible).font_family("monospace")
}

/// Compact human duration for a session badge (`450ms`, `12s`, `3m 14s`).
fn format_duration(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{}s", ms / 1_000)
    } else if ms < 3_600_000 {
        format!("{}m {}s", ms / 60_000, (ms % 60_000) / 1_000)
    } else {
        format!("{}h {}m", ms / 3_600_000, (ms % 3_600_000) / 60_000)
    }
}

fn tone_color(tone: Tone) -> Hsla {
    match tone {
        Tone::Idle => rgb(theme::muted()).into(),
        Tone::Success => rgb(theme::green()).into(),
        Tone::Warning => rgb(theme::amber()).into(),
        Tone::Error => rgb(theme::red()).into(),
    }
}

fn protocol_color(label: &str) -> Hsla {
    match label {
        "SSH" => rgb(theme::accent()).into(),
        "RDP" => rgb(theme::amber()).into(),
        "VNC" => rgb(theme::green()).into(),
        _ => rgb(theme::muted()).into(),
    }
}

fn chevron(expanded: bool) -> Div {
    div()
        .w(px(10.))
        .flex_none()
        .text_xs()
        .text_color(rgb(theme::muted()))
        .child(if expanded { "▾" } else { "▸" })
}

fn count_badge(count: usize) -> Div {
    div()
        .flex_none()
        .text_xs()
        .text_color(rgb(theme::muted()))
        .opacity(0.8)
        .child(count.to_string())
}

/// Fixed-width, right-aligned count so vault and folder counts share one edge.
fn count_badge_width(value: String) -> Div {
    let muted: Hsla = rgb(theme::muted()).into();
    div()
        .w(px(24.))
        .flex_none()
        .text_right()
        .text_xs()
        .text_color(muted.alpha(0.75))
        .child(value)
}

/// Borderless, full-width sidebar action (`+ New Vault`, `+ Clone Git`).
fn ghost_sidebar_button(
    id: (&'static str, usize),
    label: &'static str,
    cx: &mut Context<PyloraApp>,
    action: impl Fn(&mut PyloraApp) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex_1()
        .flex()
        .items_center()
        .justify_center()
        .py_1()
        .rounded_md()
        .cursor_pointer()
        .text_xs()
        .bg(rgb(theme::surface()))
        .text_color(rgb(theme::text()))
        .hover(|style| {
            style
                .bg(rgb(theme::canvas()))
                .text_color(rgb(theme::accent()))
        })
        .on_click(cx.listener(move |this, _, _, cx| {
            action(this);
            cx.notify();
        }))
        .child(label)
}

/// Uniform 20×20 ghost icon button used by the navigator rows.
///
/// Borderless at rest so rows stay calm; hovering reveals the surface.
/// Hovering also reports `hint` to the status bar, so every glyph explains
/// itself.
fn sidebar_icon_button(
    id: (&'static str, usize),
    glyph: &'static str,
    hint: &'static str,
    cx: &mut Context<PyloraApp>,
    action: impl Fn(&mut PyloraApp) + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .w(px(20.))
        .h(px(20.))
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .rounded_sm()
        .text_sm()
        .text_color(rgb(theme::muted()))
        .cursor_pointer()
        .hover(|style| {
            style
                .bg(rgb(theme::surface()))
                .text_color(rgb(theme::accent()))
        })
        .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
            this.state
                .set_hovered_hint((*hovered).then(|| hint.to_owned()));
            cx.notify();
        }))
        .on_click(cx.listener(move |this, _, _, cx| {
            cx.stop_propagation();
            action(this);
            cx.notify();
        }))
        .child(glyph)
}

/// One clickable row of the floating right-click context menu.
fn context_menu_item(
    id: (&'static str, usize),
    label: &str,
    cx: &mut Context<PyloraApp>,
    action: impl Fn(&mut PyloraApp) + 'static,
) -> Stateful<Div> {
    let label = label.to_owned();
    div()
        .id(id)
        .px_3()
        .py_1p5()
        .cursor_pointer()
        .text_xs()
        .text_color(rgb(theme::text()))
        .hover(|style| {
            style
                .bg(rgb(theme::surface()))
                .text_color(rgb(theme::accent()))
        })
        .on_click(cx.listener(move |this, _, _, cx| {
            cx.stop_propagation();
            this.state.close_context_menu();
            action(this);
            cx.notify();
        }))
        .child(label)
}

fn section_title(text: &str) -> Div {
    div()
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(theme::muted()))
        .child(text.to_owned())
}

fn section_title_with_hint(text: &str, hint: &str) -> Div {
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap_2()
        .child(section_title(text))
        .child(
            div()
                .text_xs()
                .text_color(rgb(theme::muted()))
                .opacity(0.7)
                .child(hint.to_owned()),
        )
}

fn field_row(label: &str, value: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_row()
        .items_start()
        .gap_2()
        .child(
            div()
                .w(px(92.))
                .flex_none()
                .text_xs()
                .text_color(rgb(theme::muted()))
                .child(label.to_owned()),
        )
        .child(
            div()
                .flex_1()
                .min_w(px(0.))
                .text_xs()
                .text_color(rgb(theme::text()))
                .child(value.into()),
        )
}

fn badge(label: impl Into<SharedString>, fg: Hsla, bg: Hsla) -> Div {
    div()
        .px_2()
        .py_0p5()
        .rounded_sm()
        .bg(bg)
        .text_color(fg)
        .text_xs()
        .child(label.into())
}

/// Colour one patch line of the Git inspector diff view.
fn diff_line_color(line: &str) -> u32 {
    if line.starts_with("@@") || line.starts_with("[encrypted entity modified") {
        theme::accent()
    } else if line.starts_with('+') && !line.starts_with("+++") {
        theme::green()
    } else if line.starts_with('-') && !line.starts_with("---") {
        theme::red()
    } else {
        theme::muted()
    }
}

/// Subtle green/red row tint so added and removed lines never blur together.
fn diff_line_background(line: &str) -> Hsla {
    if line.starts_with('+') && !line.starts_with("+++") {
        let tint: Hsla = rgb(theme::green()).into();
        tint.opacity(0.12)
    } else if line.starts_with('-') && !line.starts_with("---") {
        let tint: Hsla = rgb(theme::red()).into();
        tint.opacity(0.12)
    } else {
        transparent_black()
    }
}

/// One naturally wrapping, tinted patch line: full width, never `…`.
fn diff_line_row(line: &str) -> Div {
    div()
        .w_full()
        .min_w(px(0.))
        .px_1()
        .py_0p5()
        .rounded_xs()
        .bg(diff_line_background(line))
        .whitespace_normal()
        .text_color(rgb(diff_line_color(line)))
        .child(line.to_owned())
}

/// Compact `YYYY-MM-DD HH:MM` form of a Git ISO-8601 author timestamp.
fn readable_commit_timestamp(timestamp: &str) -> String {
    let (date, rest) = timestamp.split_once('T').unwrap_or((timestamp, ""));
    let time = rest.split(['+', '-', 'Z']).next().unwrap_or_default();
    let time = time.get(..5).unwrap_or(time);
    if time.is_empty() {
        date.to_owned()
    } else {
        format!("{date} {time}")
    }
}

/// Optional text fields render an `empty` badge when left blank.
fn optional_form_field(field: FormField) -> bool {
    matches!(
        field,
        FormField::Username
            | FormField::SecretRef
            | FormField::JumpHost
            | FormField::IdentityFile
            | FormField::Tags
    )
}

fn banner(text: &str, color: Hsla) -> Div {
    div()
        .w_full()
        .px_2()
        .py_1()
        .rounded_sm()
        .bg(rgb(theme::surface()))
        .border_1()
        .border_color(rgb(theme::border()))
        .text_xs()
        .text_color(color)
        .child(text.to_owned())
}

fn settings_card(title: &str) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_3()
        .p_4()
        .rounded_sm()
        .bg(rgb(theme::panel()))
        .border_1()
        .border_color(rgb(theme::border()))
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(theme::text()))
                .child(title.to_owned()),
        )
}

fn settings_pill(id: (&'static str, usize), label: &str, active: bool) -> Stateful<Div> {
    div()
        .id(id)
        .px_3()
        .py_1()
        .rounded_sm()
        .cursor_pointer()
        .text_xs()
        .bg(if active {
            rgb(theme::surface())
        } else {
            rgb(theme::canvas())
        })
        .text_color(if active {
            rgb(theme::accent())
        } else {
            rgb(theme::muted())
        })
        .border_1()
        .border_color(if active {
            rgb(theme::accent())
        } else {
            rgb(theme::border())
        })
        .hover(|style| style.bg(rgb(theme::surface())))
        .child(label.to_owned())
}

fn swatch(id: (&'static str, usize), color: u32, active: bool) -> Stateful<Div> {
    div()
        .id(id)
        .w(px(20.))
        .h(px(20.))
        .rounded_sm()
        .cursor_pointer()
        .bg(rgb(color))
        .border_1()
        .border_color(if active {
            rgb(theme::accent())
        } else {
            rgb(theme::border())
        })
        .hover(|style| style.opacity(0.8))
}

fn empty_state(text: &str) -> Div {
    div()
        .w_full()
        .p_3()
        .rounded_sm()
        .text_xs()
        .text_color(rgb(theme::muted()))
        .child(text.to_owned())
}

fn binding_row(binding: &OverlayBinding) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_0p5()
        .px_2()
        .py_1()
        .rounded_sm()
        .bg(rgb(theme::surface()))
        .child(
            div()
                .flex()
                .flex_row()
                .justify_between()
                .gap_2()
                .text_xs()
                .child(
                    div()
                        .text_color(rgb(theme::text()))
                        .child(format!("{} = \"{}\"", binding.key, binding.value)),
                )
                .child(
                    div()
                        .flex_none()
                        .text_color(rgb(theme::muted()))
                        .child(binding.provenance.clone()),
                ),
        )
}
