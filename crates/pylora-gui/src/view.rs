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
use crate::state::{
    AppState, InspectorTab, OverlayBinding, ProtocolFilter, Tone, log_layout_label, protocol_label,
};
use crate::theme;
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
            .bg(rgb(theme::SURFACE))
            .border_b_1()
            .border_color(rgb(theme::BORDER))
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
                            .bg(rgb(theme::ACCENT))
                            .text_color(rgb(theme::CANVAS))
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
                    .child(self.provider_pill(
                        self.state.onepassword_label(),
                        self.state.onepassword_tone(),
                    ))
                    .child(
                        self.provider_pill(
                            self.state.ssh_agent_label(),
                            self.state.ssh_agent_tone(),
                        ),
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
                        rgb(theme::ELEVATED)
                    } else {
                        rgb(theme::SURFACE)
                    })
                    .text_color(if active {
                        rgb(theme::ACCENT)
                    } else {
                        rgb(theme::MUTED)
                    })
                    .border_1()
                    .border_color(if active {
                        rgb(theme::ACCENT)
                    } else {
                        rgb(theme::BORDER)
                    })
                    .hover(|style| style.bg(rgb(theme::ELEVATED)))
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
            .bg(rgb(theme::ELEVATED))
            .border_1()
            .border_color(rgb(theme::BORDER))
            .text_xs()
            .text_color(rgb(theme::TEXT))
            .child(format!(
                "Vault: {} · {}",
                self.state.active_vault.name, self.state.active_vault.branch
            ))
    }

    fn lock_pill(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let locked = self.state.locked;
        let color = if locked {
            rgb(theme::AMBER)
        } else {
            rgb(theme::GREEN)
        };
        div()
            .id("pqc-lock")
            .px_2()
            .py_0p5()
            .rounded_sm()
            .cursor_pointer()
            .bg(rgb(theme::ELEVATED))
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

    fn provider_pill(&self, label: String, tone: Tone) -> Div {
        let color = tone_color(tone);
        div()
            .px_2()
            .py_0p5()
            .rounded_sm()
            .bg(rgb(theme::ELEVATED))
            .border_1()
            .border_color(color)
            .text_xs()
            .text_color(color)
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
                    .hover(|style| style.text_color(rgb(theme::TEXT)))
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
                    rgb(theme::GREEN)
                } else {
                    rgb(theme::MUTED)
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
                            rgb(theme::ELEVATED)
                        } else {
                            rgb(theme::SURFACE)
                        })
                        .text_xs()
                        .text_color(if active {
                            rgb(theme::TEXT)
                        } else {
                            rgb(theme::MUTED)
                        })
                        .child(
                            div()
                                .text_color(color)
                                .child(if active { "●" } else { "○" }),
                        )
                        .child(div().flex_1().child(vault.name.clone()))
                        .child(
                            div()
                                .text_color(rgb(theme::MUTED))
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
                    rgb(theme::ELEVATED)
                } else {
                    rgb(theme::SURFACE)
                })
                .text_color(if all_active {
                    rgb(theme::TEXT)
                } else {
                    rgb(theme::MUTED)
                })
                .hover(|style| style.bg(rgb(theme::ELEVATED)))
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
                .text_color(rgb(theme::MUTED));
            if node.has_children {
                chevron_cell = chevron_cell
                    .cursor_pointer()
                    .hover(|style| style.text_color(rgb(theme::ACCENT)))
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
                        rgb(theme::ELEVATED)
                    } else {
                        rgb(theme::SURFACE)
                    })
                    .text_color(if active {
                        rgb(theme::TEXT)
                    } else {
                        rgb(theme::MUTED)
                    })
                    .hover(|style| style.bg(rgb(theme::ELEVATED)))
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
                    rgb(theme::ELEVATED)
                } else {
                    rgb(theme::SURFACE)
                })
                .text_color(if discovered_active {
                    rgb(theme::ACCENT)
                } else {
                    rgb(theme::MUTED)
                })
                .hover(|style| style.bg(rgb(theme::ELEVATED)))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.select_discovered_folder();
                    cx.notify();
                }))
                .child(
                    div()
                        .w(px(10.))
                        .flex_none()
                        .text_color(rgb(theme::ACCENT))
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
                    .text_color(rgb(theme::RED))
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
            .hover(|style| style.text_color(rgb(theme::TEXT)))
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
            .border_color(rgb(theme::BORDER))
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
                            rgb(theme::ELEVATED)
                        } else {
                            rgb(theme::SURFACE)
                        })
                        .text_color(if active {
                            rgb(theme::ACCENT)
                        } else {
                            rgb(theme::MUTED)
                        })
                        .hover(|style| style.bg(rgb(theme::ELEVATED)))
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
            .bg(rgb(theme::SURFACE))
            .border_r_1()
            .border_color(rgb(theme::BORDER))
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
            .bg(rgb(theme::CANVAS))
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
                    .border_color(rgb(theme::BORDER))
                    .text_xs()
                    .text_color(rgb(theme::MUTED))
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
            .bg(rgb(theme::SURFACE))
            .border_b_1()
            .border_color(rgb(theme::BORDER))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(theme::MUTED))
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
            .border_color(rgb(theme::BORDER))
            .bg(if selected {
                rgb(theme::ELEVATED)
            } else {
                rgb(theme::CANVAS)
            })
            .hover(|style| style.bg(rgb(theme::ELEVATED)))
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
                        rgb(theme::ACCENT)
                    } else {
                        rgb(theme::TEXT)
                    })
                    .child(device.label.clone()),
            )
            .child(
                div()
                    .w(px(64.))
                    .child(badge(label, color, rgb(theme::ELEVATED).into())),
            )
            .child(
                div()
                    .w(px(190.))
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_xs()
                    .text_color(rgb(theme::MUTED))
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
                    .bg(rgb(theme::ELEVATED))
                    .border_1()
                    .border_color(rgb(theme::BORDER))
                    .text_color(rgb(theme::ACCENT))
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
                        rgb(theme::ELEVATED)
                    } else {
                        rgb(theme::ACCENT)
                    })
                    .text_color(if locked {
                        rgb(theme::MUTED)
                    } else {
                        rgb(theme::CANVAS)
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
            .bg(rgb(theme::SURFACE))
            .border_b_1()
            .border_color(rgb(theme::BORDER))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(theme::MUTED))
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
                    .bg(rgb(theme::ELEVATED))
                    .text_xs()
                    .text_color(rgb(theme::MUTED))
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
            .border_color(rgb(theme::BORDER))
            .bg(if selected {
                rgb(theme::ELEVATED)
            } else {
                rgb(theme::CANVAS)
            })
            .hover(|style| style.bg(rgb(theme::ELEVATED)))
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
                    .text_color(rgb(theme::TEXT))
                    .child(conn.name.clone()),
            )
            .child(
                div()
                    .w(px(64.))
                    .child(badge(label, color, rgb(theme::ELEVATED).into())),
            )
            .child(
                div()
                    .w(px(190.))
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_xs()
                    .text_color(rgb(theme::MUTED))
                    .child(format!("{host}:{port}")),
            )
            .child(
                div()
                    .w(px(76.))
                    .text_xs()
                    .text_color(if overridden {
                        rgb(theme::GREEN)
                    } else {
                        rgb(theme::MUTED)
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
                        rgb(theme::ELEVATED)
                    } else {
                        rgb(theme::ACCENT)
                    })
                    .text_color(if locked {
                        rgb(theme::MUTED)
                    } else {
                        rgb(theme::CANVAS)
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
            rgb(theme::MUTED)
        } else {
            rgb(theme::ACCENT)
        };
        div()
            .id("new-connection")
            .px_2()
            .py_0p5()
            .rounded_sm()
            .cursor_pointer()
            .text_xs()
            .bg(rgb(theme::ELEVATED))
            .text_color(color)
            .border_1()
            .border_color(if locked {
                rgb(theme::BORDER)
            } else {
                rgb(theme::ACCENT)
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
                rgb(theme::ELEVATED)
            } else {
                rgb(theme::SURFACE)
            })
            .text_color(if active {
                rgb(theme::ACCENT)
            } else {
                rgb(theme::MUTED)
            })
            .border_1()
            .border_color(if active {
                rgb(theme::ACCENT)
            } else {
                rgb(theme::BORDER)
            })
            .hover(|style| style.bg(rgb(theme::ELEVATED)))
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
                rgb(theme::ELEVATED)
            } else {
                rgb(theme::SURFACE)
            })
            .text_color(if active {
                rgb(theme::ACCENT)
            } else {
                rgb(theme::MUTED)
            })
            .border_1()
            .border_color(if active {
                rgb(theme::ACCENT)
            } else {
                rgb(theme::BORDER)
            })
            .hover(|style| style.bg(rgb(theme::ELEVATED)))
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
            .bg(rgb(theme::BORDER))
            .hover(|style| style.bg(rgb(theme::ACCENT)))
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
                rgb(theme::AMBER).into()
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
                        rgb(theme::ELEVATED)
                    } else {
                        rgb(theme::SURFACE)
                    })
                    .hover(|style| style.bg(rgb(theme::ELEVATED)))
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
                            .text_color(rgb(theme::TEXT))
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
                            .text_color(rgb(theme::MUTED))
                            .child(detail),
                    )
                    .child(badge(badge_label, badge_color, rgb(theme::ELEVATED).into())),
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
                    .bg(rgb(theme::SURFACE))
                    .border_1()
                    .border_color(rgb(theme::ACCENT))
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
                            .border_color(rgb(theme::BORDER))
                            .child(div().flex_none().text_color(rgb(theme::ACCENT)).child("⌘"))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .font_family("monospace")
                                    .text_color(if empty_query {
                                        rgb(theme::MUTED)
                                    } else {
                                        rgb(theme::TEXT)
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
                            .border_color(rgb(theme::BORDER))
                            .text_xs()
                            .text_color(rgb(theme::MUTED))
                            .child("↑↓ Navigate")
                            .child("Enter Run")
                            .child("Esc Close")
                            .child("Ctrl+K Toggle"),
                    ),
            )
    }

    fn settings_view(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        div()
            .id("settings-scroll")
            .flex_1()
            .min_w(px(0.))
            .min_h(px(0.))
            .overflow_y_scroll()
            .bg(rgb(theme::CANVAS))
            .p_6()
            .flex()
            .flex_col()
            .gap_4()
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
                                    .text_color(rgb(theme::TEXT))
                                    .child("Settings"),
                            )
                            .child(div().text_xs().text_color(rgb(theme::MUTED)).child(
                                "Preferences stay outside every Git vault — 0700 dir · 0600 file.",
                            )),
                    )
                    .child(
                        settings_pill(("close-settings", 0), "Close", false).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.state.toggle_settings();
                                cx.notify();
                            },
                        )),
                    ),
            )
            .child(self.terminal_settings_card(cx))
            .child(self.logging_settings_card(cx))
            .child(self.welcome_tour_card(cx))
    }

    fn welcome_tour_card(&self, cx: &mut Context<Self>) -> Div {
        settings_card("Welcome Tour")
            .child(div().text_xs().text_color(rgb(theme::MUTED)).child(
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
                    .child(div().text_xs().text_color(rgb(theme::MUTED)).child(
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
                    .bg(rgb(theme::SURFACE))
                    .border_1()
                    .border_color(rgb(theme::ACCENT))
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
                                    .text_color(rgb(theme::ACCENT))
                                    .child(position),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::MUTED))
                                    .child("Esc to dismiss"),
                            ),
                    )
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(theme::TEXT))
                            .child(step.title),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(theme::MUTED))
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
                .child(div().text_xs().text_color(rgb(theme::MUTED)).child(
                "SSH sessions open in the chosen terminal; RDP and VNC keep their native clients.",
            ));
        card = card.child(pills);
        if self.state.available_terminals.is_empty() {
            card = card.child(empty_state("No supported terminal emulator found in PATH."));
        }
        card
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
                content = content.child(self.git_content());
            }
        }

        div()
            .w(px(self.state.panes.inspector_width))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(theme::SURFACE))
            .border_l_1()
            .border_color(rgb(theme::BORDER))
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
            .border_color(rgb(theme::BORDER));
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
                        rgb(theme::ELEVATED)
                    } else {
                        rgb(theme::SURFACE)
                    })
                    .text_color(if active {
                        rgb(theme::ACCENT)
                    } else {
                        rgb(theme::MUTED)
                    })
                    .hover(|style| style.bg(rgb(theme::ELEVATED)))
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
                    .text_color(rgb(theme::TEXT))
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
            .child(field_row("Secret", secret))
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
                            .bg(rgb(theme::ELEVATED))
                            .border_1()
                            .border_color(rgb(theme::BORDER))
                            .text_xs()
                            .text_color(rgb(theme::ACCENT))
                            .child(self.state.launch_command_preview(conn)),
                    ),
            );

        if let Some(tier) = tier {
            details = details.child(field_row("SSH tier", tier));
        }

        if matches!(conn.protocol, pylora_core::ProtocolKind::Ssh) {
            let is_probing = self.state.probing_connection_id == Some(conn.id);
            let probe_color = if is_probing {
                rgb(theme::AMBER)
            } else {
                rgb(theme::ACCENT)
            };
            details = details.child(
                div()
                    .id("probe-ssh")
                    .mt_2()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .cursor_pointer()
                    .bg(rgb(theme::ELEVATED))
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
                .bg(rgb(theme::ELEVATED))
                .border_1()
                .border_color(rgb(theme::ACCENT))
                .text_xs()
                .text_color(rgb(theme::ACCENT))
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
                .bg(rgb(theme::SURFACE))
                .border_1()
                .border_color(rgb(theme::RED))
                .text_xs()
                .text_color(rgb(theme::RED))
                .hover(|style| style.bg(rgb(theme::ELEVATED)))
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
                    .bg(rgb(theme::ELEVATED))
                    .border_1()
                    .border_color(rgb(theme::AMBER))
                    .text_xs()
                    .text_color(rgb(theme::AMBER))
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
                    .text_color(rgb(theme::TEXT))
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
                    .bg(rgb(theme::ELEVATED))
                    .border_1()
                    .border_color(rgb(theme::BORDER))
                    .text_color(rgb(theme::MUTED))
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
                    .bg(rgb(theme::ACCENT))
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(theme::CANVAS))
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
            rgb(theme::AMBER).into(),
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

    fn git_content(&self) -> Div {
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
            ));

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
                    .bg(rgb(theme::ELEVATED))
                    .font_family("monospace")
                    .child(
                        div()
                            .flex_none()
                            .text_color(rgb(theme::AMBER))
                            .child(format!("{}{}", entry.index_status, entry.worktree_status)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_color(rgb(theme::TEXT))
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
                    .bg(rgb(theme::ELEVATED))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(
                                div()
                                    .flex_none()
                                    .font_family("monospace")
                                    .text_color(rgb(theme::ACCENT))
                                    .child(short),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .text_color(rgb(theme::TEXT))
                                    .child(commit.subject.clone()),
                            ),
                    )
                    .child(
                        div()
                            .text_color(rgb(theme::MUTED))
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
            .child(banner("0600 · outside Git vault", rgb(theme::GREEN).into()))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(rgb(theme::ELEVATED))
                    .child(
                        div()
                            .text_xs()
                            .font_family("monospace")
                            .text_color(rgb(theme::TEXT))
                            .child(format!("Log directory: {}", self.state.log_dir_display)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::MUTED))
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
                rgb(theme::RED).into(),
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
                    .bg(rgb(theme::ELEVATED))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .justify_between()
                            .text_xs()
                            .text_color(rgb(theme::TEXT))
                            .child(session.session_id.clone())
                            .child(format!("{bytes} B")),
                    )
                    .child(div().text_xs().text_color(rgb(theme::MUTED)).child(path)),
            );
        }
        content
    }

    /// Open modal, rendered above the three bands.
    fn modal(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if let Some(form) = self.state.connection_form.as_ref() {
            return Some(self.connection_form_modal(form, cx).into_any_element());
        }
        self.state
            .unlock_dialog
            .as_ref()
            .map(|dialog| self.unlock_modal(dialog, cx).into_any_element())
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
            content = content.child(banner(error, rgb(theme::RED).into()));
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
                rgb(theme::ELEVATED)
            } else {
                rgb(theme::CANVAS)
            })
            .border_1()
            .border_color(if active {
                rgb(theme::ACCENT)
            } else {
                rgb(theme::BORDER)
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
                    .text_color(rgb(theme::MUTED))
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
                                rgb(theme::SURFACE)
                            } else {
                                rgb(theme::CANVAS)
                            })
                            .text_color(if selected {
                                rgb(theme::ACCENT)
                            } else {
                                rgb(theme::MUTED)
                            })
                            .border_1()
                            .border_color(if selected {
                                rgb(theme::ACCENT)
                            } else {
                                rgb(theme::BORDER)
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
                            .text_color(rgb(theme::TEXT))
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
                            .bg(rgb(theme::CANVAS))
                            .text_color(rgb(theme::MUTED))
                            .border_1()
                            .border_color(rgb(theme::BORDER))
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
                            rgb(theme::ELEVATED)
                        } else {
                            rgb(theme::CANVAS)
                        })
                        .text_color(if on {
                            rgb(theme::GREEN)
                        } else {
                            rgb(theme::MUTED)
                        })
                        .border_1()
                        .border_color(if on {
                            rgb(theme::GREEN)
                        } else {
                            rgb(theme::BORDER)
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
                            .text_color(rgb(theme::TEXT))
                            .child(form.value_label(field, &self.state.folders)),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_xs()
                            .text_color(rgb(theme::ACCENT))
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
            rgb(theme::ACCENT)
        } else {
            rgb(theme::MUTED)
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
                rgb(theme::ACCENT)
            } else {
                rgb(theme::CANVAS)
            })
            .text_color(if save { rgb(theme::CANVAS) } else { color })
            .border_1()
            .border_color(if active { color } else { rgb(theme::BORDER) })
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
                    .bg(rgb(theme::CANVAS))
                    .border_1()
                    .border_color(rgb(theme::ACCENT))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .font_family("monospace")
                            .text_xs()
                            .text_color(if dialog.is_empty() {
                                rgb(theme::MUTED)
                            } else {
                                rgb(theme::TEXT)
                            })
                            .child(masked),
                    )
                    .child(div().flex_none().text_xs().text_color(rgb(theme::ACCENT)).child("▌")),
            )
            .child(div().text_xs().text_color(rgb(theme::MUTED)).child(
                "Argon2id unwraps the 256-bit VMK on this device; the password is zeroized right after use and never logged.",
            ));

        if let Some(error) = dialog.error.as_deref() {
            content = content.child(banner(error, rgb(theme::RED).into()));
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
                        .bg(rgb(theme::ACCENT))
                        .text_color(rgb(theme::CANVAS))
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
                        .bg(rgb(theme::CANVAS))
                        .text_color(rgb(theme::MUTED))
                        .border_1()
                        .border_color(rgb(theme::BORDER))
                        .hover(|style| style.bg(rgb(theme::ELEVATED)))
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
            .bg(rgb(theme::SURFACE))
            .border_t_1()
            .border_color(rgb(theme::BORDER))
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
                    .text_color(rgb(theme::MUTED))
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
            .bg(rgb(theme::CANVAS))
            .text_color(rgb(theme::TEXT))
            .text_sm()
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
                    .child(if self.state.show_settings {
                        self.settings_view(cx).into_any_element()
                    } else {
                        self.table(cx).into_any_element()
                    })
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
            .when_some(tour_overlay, |this, overlay| this.child(overlay))
            .children(if self.palette.open {
                Some(self.palette_overlay(cx))
            } else {
                None
            });

        if let Some(modal) = self.modal(cx) {
            root = root.child(modal);
        }
        root
    }
}

/// Centered modal shell over a dimmed scrim.
fn modal_shell(title: &str, subtitle: &str, content: Div) -> Div {
    let scrim: Hsla = rgb(theme::CANVAS).into();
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
                .bg(rgb(theme::SURFACE))
                .border_1()
                .border_color(rgb(theme::BORDER))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_0p5()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(theme::TEXT))
                                .child(title.to_owned()),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(theme::MUTED))
                                .child(subtitle.to_owned()),
                        ),
                )
                .child(content),
        )
}

fn tone_color(tone: Tone) -> Hsla {
    match tone {
        Tone::Idle => rgb(theme::MUTED).into(),
        Tone::Success => rgb(theme::GREEN).into(),
        Tone::Warning => rgb(theme::AMBER).into(),
        Tone::Error => rgb(theme::RED).into(),
    }
}

fn protocol_color(label: &str) -> Hsla {
    match label {
        "SSH" => rgb(theme::ACCENT).into(),
        "RDP" => rgb(theme::AMBER).into(),
        "VNC" => rgb(theme::GREEN).into(),
        _ => rgb(theme::MUTED).into(),
    }
}

fn chevron(expanded: bool) -> Div {
    div()
        .w(px(10.))
        .flex_none()
        .text_xs()
        .text_color(rgb(theme::MUTED))
        .child(if expanded { "▾" } else { "▸" })
}

fn count_badge(count: usize) -> Div {
    div()
        .flex_none()
        .text_xs()
        .text_color(rgb(theme::MUTED))
        .opacity(0.8)
        .child(count.to_string())
}

fn section_title(text: &str) -> Div {
    div()
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(theme::MUTED))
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
                .text_color(rgb(theme::MUTED))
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
                .text_color(rgb(theme::MUTED))
                .child(label.to_owned()),
        )
        .child(
            div()
                .flex_1()
                .min_w(px(0.))
                .text_xs()
                .text_color(rgb(theme::TEXT))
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
        .bg(rgb(theme::ELEVATED))
        .border_1()
        .border_color(rgb(theme::BORDER))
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
        .bg(rgb(theme::SURFACE))
        .border_1()
        .border_color(rgb(theme::BORDER))
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(theme::TEXT))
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
            rgb(theme::ELEVATED)
        } else {
            rgb(theme::CANVAS)
        })
        .text_color(if active {
            rgb(theme::ACCENT)
        } else {
            rgb(theme::MUTED)
        })
        .border_1()
        .border_color(if active {
            rgb(theme::ACCENT)
        } else {
            rgb(theme::BORDER)
        })
        .hover(|style| style.bg(rgb(theme::ELEVATED)))
        .child(label.to_owned())
}

fn empty_state(text: &str) -> Div {
    div()
        .w_full()
        .p_3()
        .rounded_sm()
        .text_xs()
        .text_color(rgb(theme::MUTED))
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
        .bg(rgb(theme::ELEVATED))
        .child(
            div()
                .flex()
                .flex_row()
                .justify_between()
                .gap_2()
                .text_xs()
                .child(
                    div()
                        .text_color(rgb(theme::TEXT))
                        .child(format!("{} = \"{}\"", binding.key, binding.value)),
                )
                .child(
                    div()
                        .flex_none()
                        .text_color(rgb(theme::MUTED))
                        .child(binding.provenance.clone()),
                ),
        )
}
