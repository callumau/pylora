//! GPUI presentation for the Pylora desktop shell.
//!
//! This module renders [`AppState`] only: filtering, variable resolution,
//! launch-spec building and lock semantics live in `state`.

use std::cell::OnceCell;

use gpui::prelude::*;
use gpui::{
    AnyElement, ClickEvent, Div, FocusHandle, FontWeight, Hsla, KeyDownEvent, Keystroke,
    MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, SharedString, Stateful, div, px,
    rgb, rgba,
};

use crate::dialogs::{ConnectionFormState, FormField, UnlockDialogState};
use crate::palette::{CommandPaletteState, PaletteItem};
use crate::settings::{FONT_FAMILIES, PasswordManagerChoice};
use crate::state::{
    AppState, InspectorTab, OverlayBinding, ProtocolFilter, SettingsSection, Tone,
    log_layout_label, protocol_label,
};
use crate::theme::{self, ThemePreset};
use pylora_logging::LogFolderLayout;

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

/// Root GPUI view for the three-band Pylora window.
pub struct PyloraApp {
    state: AppState,
    /// `Ctrl+K` command palette overlay.
    palette: CommandPaletteState,
    /// Splitter currently being dragged, if any.
    pane_drag: Option<PaneDrag>,
    /// Keyboard focus target for the window root.
    ///
    /// `PyloraApp::new()` has no `Context`, so the handle is created on the
    /// first render, where `cx.focus_handle()` is available.
    focus_handle: OnceCell<FocusHandle>,
}

impl PyloraApp {
    /// Open the on-disk Git-backed vault, probe secret providers, and load
    /// local sessions.
    #[must_use]
    pub fn new() -> Self {
        let mut state = AppState::load_default();
        state.refresh_providers();
        state.load_sessions();
        Self {
            state,
            palette: CommandPaletteState::new(),
            pane_drag: None,
            focus_handle: OnceCell::new(),
        }
    }

    fn header(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .h(px(44.))
            .px_3()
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
                            .rounded_sm()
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
                            this.state.refresh_providers();
                            this.state
                                .open_settings_section(SettingsSection::PasswordManager);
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
                            this.state.refresh_provider_notice();
                            cx.notify();
                        })),
                    ),
            )
    }

    fn protocol_pills(&self, cx: &mut Context<Self>) -> Div {
        let mut pills = div().flex().flex_row().items_center().gap_1();
        for (index, filter) in ProtocolFilter::ALL.iter().enumerate() {
            let filter = *filter;
            let active = self.state.protocol_filter == filter;
            pills = pills.child(
                div()
                    .id(("protocol-filter", index))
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
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.set_protocol_filter(filter);
                        cx.notify();
                    }))
                    .child(filter.label()),
            );
        }
        pills
    }

    fn vault_pill(&self) -> Div {
        div()
            .px_2()
            .py_0p5()
            .rounded_sm()
            .bg(rgb(theme::surface()))
            .border_1()
            .border_color(rgb(theme::border()))
            .text_xs()
            .text_color(rgb(theme::text()))
            .child(format!(
                "Vault: {} · {}",
                self.state.active_vault.name, self.state.active_vault.branch
            ))
    }

    fn lock_pill(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let locked = self.state.locked;
        let color = if locked {
            rgb(theme::amber())
        } else {
            rgb(theme::green())
        };
        div()
            .id("pqc-lock")
            .px_2()
            .py_0p5()
            .rounded_sm()
            .cursor_pointer()
            .bg(rgb(theme::surface()))
            .border_1()
            .border_color(color)
            .text_xs()
            .text_color(color)
            .hover(|style| style.opacity(0.85))
            .on_click(cx.listener(|this, _, _, cx| {
                if this.state.locked {
                    this.state.open_unlock_dialog();
                } else {
                    this.state.toggle_lock();
                }
                cx.notify();
            }))
            .child(if locked {
                "Unlock Vault"
            } else {
                self.state.vault_lock_label()
            })
    }

    fn provider_pill_button(&self, id: &'static str, label: String, tone: Tone) -> Stateful<Div> {
        let color = tone_color(tone);
        div()
            .id(id)
            .px_2()
            .py_0p5()
            .rounded_sm()
            .cursor_pointer()
            .bg(rgb(theme::surface()))
            .border_1()
            .border_color(color)
            .text_xs()
            .text_color(color)
            .hover(|style| style.opacity(0.85))
            .child(label)
    }

    fn navigator(&self, cx: &mut Context<Self>) -> impl IntoElement {
        // Top: Vaults — foldable so the folder tree can dominate the sidebar.
        let mut vaults = div()
            .flex_none()
            .px_3()
            .pt_3()
            .pb_1()
            .flex()
            .flex_col()
            .gap_1()
            .child(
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
                let color = if active {
                    rgb(theme::green())
                } else {
                    rgb(theme::muted())
                };
                vaults = vaults.child(
                    div()
                        .id(("vault", index))
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(if active {
                            rgb(theme::surface())
                        } else {
                            rgb(theme::panel())
                        })
                        .text_xs()
                        .text_color(if active {
                            rgb(theme::text())
                        } else {
                            rgb(theme::muted())
                        })
                        .child(
                            div()
                                .text_color(color)
                                .child(if active { "●" } else { "○" }),
                        )
                        .child(div().flex_1().child(vault.name.clone()))
                        .child(
                            div()
                                .text_color(rgb(theme::muted()))
                                .child(vault.branch.clone()),
                        ),
                );
            }
        }

        // Middle: the hierarchical folder tree, plus the virtual discovered folder.
        let mut folders = div()
            .id("navigator-scroll")
            .flex_1()
            .min_h(px(0.))
            .overflow_y_scroll()
            .px_3()
            .py_2()
            .flex()
            .flex_col()
            .gap_1()
            .child(section_title("FOLDERS"));

        let all_active = self.state.folder_filter.is_none() && !self.state.show_discovered_folder;
        folders = folders.child(
            div()
                .id("folder-all")
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .px_2()
                .py_1()
                .rounded_sm()
                .cursor_pointer()
                .text_xs()
                .bg(if all_active {
                    rgb(theme::surface())
                } else {
                    rgb(theme::panel())
                })
                .text_color(if all_active {
                    rgb(theme::text())
                } else {
                    rgb(theme::muted())
                })
                .hover(|style| style.bg(rgb(theme::surface())))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.select_all_connections();
                    cx.notify();
                }))
                .child(div().w(px(10.)).flex_none())
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .child("All Connections"),
                )
                .child(count_badge(self.state.connections.len())),
        );

        for (index, node) in self.state.folder_tree().into_iter().enumerate() {
            let folder_id = node.folder.id;
            let active =
                self.state.folder_filter == Some(folder_id) && !self.state.show_discovered_folder;
            let mut chevron_cell = div()
                .id(("folder-chevron", index))
                .w(px(10.))
                .flex_none()
                .text_xs()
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

            folders = folders.child(
                div()
                    .id(("folder", index))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .pl(px(8.0 + node.depth as f32 * 14.0))
                    .pr_2()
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
                        rgb(theme::text())
                    } else {
                        rgb(theme::muted())
                    })
                    .hover(|style| style.bg(rgb(theme::surface())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.select_folder(folder_id);
                        cx.notify();
                    }))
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
                    .child(count_badge(node.count)),
            );
        }

        let discovered_active = self.state.show_discovered_folder;
        folders = folders.child(
            div()
                .id("folder-discovered")
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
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
                        .w(px(10.))
                        .flex_none()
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
                        .child("Discovered (SSH)"),
                )
                .child(count_badge(self.state.discovered.len())),
        );
        if let Some(error) = &self.state.discovery_error {
            folders = folders.child(
                div()
                    .px_2()
                    .text_xs()
                    .text_color(rgb(theme::red()))
                    .child(format!("Discovery failed: {error}")),
            );
        }

        // Bottom: Tags — collapsed by default so folders dominate the sidebar.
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

        div()
            .w(px(self.state.panes.sidebar_width))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(theme::panel()))
            .border_r_1()
            .border_color(rgb(theme::border()))
            .child(vaults)
            .child(folders)
            .child(tags)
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
            .h(px(32.))
            .px_3()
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

        div()
            .id(("discovered-row", index))
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .px_3()
            .py_1p5()
            .flex_none()
            .border_b_1()
            .border_color(rgb(theme::border()))
            .bg(if selected {
                rgb(theme::surface())
            } else {
                rgb(theme::canvas())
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
            .h(px(32.))
            .px_3()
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
        let overridden = self.state.has_local_override(conn);
        let label = protocol_label(&conn.protocol).to_owned();
        let color = protocol_color(&label);
        let host = self.state.display_host(conn);
        let port = self.state.effective_port(conn);
        let locked = self.state.locked;
        let row_id = conn.id;
        let launch_id = conn.id;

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

        div()
            .id(("row", index))
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .px_3()
            .py_1p5()
            .flex_none()
            .border_b_1()
            .border_color(rgb(theme::border()))
            .bg(if selected {
                rgb(theme::surface())
            } else {
                rgb(theme::canvas())
            })
            .hover(|style| style.bg(rgb(theme::surface())))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| {
                this.state.select_connection(row_id);
                cx.notify();
            }))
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
        let color = if locked {
            rgb(theme::muted())
        } else {
            rgb(theme::accent())
        };
        div()
            .id("new-connection")
            .px_2()
            .py_0p5()
            .rounded_sm()
            .cursor_pointer()
            .text_xs()
            .bg(rgb(theme::surface()))
            .text_color(color)
            .border_1()
            .border_color(if locked {
                rgb(theme::border())
            } else {
                rgb(theme::accent())
            })
            .hover(|style| style.opacity(0.85))
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.open_add_connection();
                cx.notify();
            }))
            .child("+ New Connection")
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

        let empty_query = self.palette.query.is_empty();
        let query_display = if empty_query {
            "Type a connection or command…▍".to_owned()
        } else {
            format!("{}▍", self.palette.query)
        };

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
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .font_family("monospace")
                                    .text_color(if empty_query {
                                        rgb(theme::muted())
                                    } else {
                                        rgb(theme::text())
                                    })
                                    .child(query_display),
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
                    .w(px(760.))
                    .h(px(540.))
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
            .w(px(190.))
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
                                this.state.refresh_provider_notice();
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

    /// Git & Vault: repository facts plus Pull / Push / Commit / Refresh.
    fn git_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let changes = self.state.git_status.len();
        settings_card("Git & Vault")
            .child(field_row(
                "Vault path",
                self.state.vault_root.display().to_string(),
            ))
            .child(field_row("Branch", self.state.active_vault.branch.clone()))
            .child(field_row(
                "Working tree",
                if changes == 0 {
                    "Clean".to_owned()
                } else {
                    format!("{changes} changed file(s)")
                },
            ))
            .child(self.git_action_buttons("settings-git-action", cx))
            .child(self.git_status_line())
            .child(div().text_xs().text_color(rgb(theme::muted())).child(
                "Sync uses the system `git` binary with GIT_TERMINAL_PROMPT=0 and \
                         fast-forward-only pulls.",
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
                settings_pill((id, 0), "Pull (ff-only)", false).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.state.git_pull();
                        cx.notify();
                    },
                )),
            )
            .child(
                settings_pill((id, 1), "Push", false).on_click(cx.listener(|this, _, _, cx| {
                    this.state.git_push();
                    cx.notify();
                })),
            )
            .child(
                settings_pill((id, 2), "Commit Changes", dirty).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.state.git_commit_all();
                        cx.notify();
                    },
                )),
            )
            .child(
                settings_pill((id, 3), "Refresh Git", false).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.state.git_refresh();
                        cx.notify();
                    },
                )),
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
        let editing = self.state.filename_template_editor.as_deref();
        let value = match editing {
            Some(buffer) => format!("{buffer}▌"),
            None => self.state.settings.logging.filename_template.clone(),
        };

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
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .cursor_pointer()
                    .font_family("monospace")
                    .text_xs()
                    .bg(rgb(theme::CANVAS))
                    .border_1()
                    .border_color(if editing.is_some() {
                        rgb(theme::ACCENT)
                    } else {
                        rgb(theme::BORDER)
                    })
                    .text_color(if editing.is_some() {
                        rgb(theme::TEXT)
                    } else {
                        rgb(theme::MUTED)
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.start_editing_filename_template();
                        cx.notify();
                    }))
                    .child(value),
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

    fn inspector_tabs(&self, cx: &mut Context<Self>) -> Div {
        let mut tabs = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_1()
            .h(px(36.))
            .px_2()
            .flex_none()
            .border_b_1()
            .border_color(rgb(theme::border()));
        for (index, tab) in InspectorTab::ALL.iter().enumerate() {
            let tab = *tab;
            let active = self.state.inspector_tab == tab;
            tabs = tabs.child(
                div()
                    .id(("inspector-tab", index))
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
            .child(field_row("Secret", secret));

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

        details = details.child(
            div()
                .id("delete-connection")
                .mt_2()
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
                .child("Delete"),
        );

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

        content = content.child(section_title("Recent commits"));
        if self.state.git_history.is_empty() {
            return content.child(empty_state("No commits yet"));
        }

        for (index, commit) in self.state.git_history.iter().enumerate() {
            let short: String = commit.hash.chars().take(7).collect();
            content = content.child(
                div()
                    .id(("commit", index))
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
                            .text_color(rgb(theme::muted()))
                            .child(format!("{} · {}", commit.author, commit.timestamp)),
                    ),
            );
        }

        content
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
        for (index, session) in self.state.sessions.iter().enumerate() {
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
            content = content.child(
                div()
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
                            .justify_between()
                            .text_xs()
                            .text_color(rgb(theme::text()))
                            .child(session.session_id.clone())
                            .child(format!("{bytes} B")),
                    )
                    .child(div().text_xs().text_color(rgb(theme::muted())).child(path)),
            );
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
        self.state
            .show_settings
            .then(|| self.settings_modal(cx).into_any_element())
    }

    fn connection_form_modal(&self, form: &ConnectionFormState, cx: &mut Context<Self>) -> Div {
        let mut rows = div().flex().flex_col().gap_1();
        for field in FormField::ALL {
            if matches!(field, FormField::Save | FormField::Cancel) {
                continue;
            }
            rows = rows.child(self.form_field_row(form, field, cx));
        }

        let mut content = div().flex().flex_col().gap_2().child(rows);
        if let Some(error) = form.error.as_deref() {
            content = content.child(banner(error, rgb(theme::red()).into()));
        }

        let mut buttons = div().flex().flex_row().items_center().justify_end().gap_2();
        for field in [FormField::Save, FormField::Cancel] {
            buttons = buttons.child(self.form_button(form, field, cx));
        }
        content = content.child(buttons);

        modal_shell(
            form.title(),
            "Saved to the Git vault · Enter saves · Esc cancels · Tab / Shift+Tab moves focus",
            content,
        )
    }

    fn form_field_row(
        &self,
        form: &ConnectionFormState,
        field: FormField,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let active = form.active_field == field;
        let mut row = div()
            .id(("form-row", field.index()))
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .px_2()
            .py_1()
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
            .on_click(cx.listener(move |this, _, _, cx| {
                this.state.focus_form_field(field);
                cx.notify();
            }))
            .child(
                div()
                    .w(px(88.))
                    .flex_none()
                    .text_xs()
                    .text_color(rgb(theme::muted()))
                    .child(field.label()),
            );

        match field {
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
                row = row
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_xs()
                            .text_color(rgb(theme::text()))
                            .child(form.value_label(field, &self.state.folders)),
                    )
                    .child(
                        div()
                            .id("form-folder-next")
                            .px_2()
                            .py_0p5()
                            .rounded_sm()
                            .cursor_pointer()
                            .text_xs()
                            .bg(rgb(theme::canvas()))
                            .text_color(rgb(theme::muted()))
                            .border_1()
                            .border_color(rgb(theme::border()))
                            .on_click(cx.listener(|this, _, _, cx| {
                                cx.stop_propagation();
                                this.state.cycle_form_folder(true);
                                cx.notify();
                            }))
                            .child("next ›"),
                    );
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
            _ => {
                row = row
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_xs()
                            .text_color(rgb(theme::text()))
                            .child(form.value_label(field, &self.state.folders)),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_xs()
                            .text_color(rgb(theme::accent()))
                            .child(if active { "▌" } else { " " }),
                    );
            }
        }

        row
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
                rgb(theme::canvas())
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
            "type the vault password".to_owned()
        } else {
            dialog.masked()
        };

        let mut content = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(rgb(theme::canvas()))
                    .border_1()
                    .border_color(rgb(theme::accent()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .font_family("monospace")
                            .text_xs()
                            .text_color(if dialog.is_empty() {
                                rgb(theme::muted())
                            } else {
                                rgb(theme::text())
                            })
                            .child(masked),
                    )
                    .child(div().flex_none().text_xs().text_color(rgb(theme::accent())).child("▌")),
            )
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
                    .text_color(tone_color(self.state.status.tone))
                    .child(self.state.status.text.clone()),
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
                        "{} connections · {} discovered",
                        self.state.connections.len(),
                        self.state.discovered.len()
                    ))
                    .child("GPUI · Hybrid PQC"),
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
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                let keystroke = &event.keystroke;
                // An open dialog modal owns every keystroke.
                if this.state.dialog_open() {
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
                    this.state.filename_template_key(
                        keystroke.key.as_str(),
                        keystroke.key_char.as_deref(),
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
        // Rendered last so the palette always sits above an open Settings modal.
        if self.palette.open {
            root = root.child(self.palette_overlay(cx));
        }
        root
    }
}

/// Centered modal shell over a dimmed scrim.
fn modal_shell(title: &str, subtitle: &str, content: Div) -> Div {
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
                .w(px(520.))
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
