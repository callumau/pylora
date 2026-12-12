//! Web-standard UI primitives shared by every view and modal.
//!
//! One source of truth for button weights, modal chrome, cards and badges, so
//! the whole app speaks the same calm, modern visual language and a change here
//! never has to be repeated per screen.

use gpui::prelude::*;
use gpui::{
    AnyElement, Div, FontWeight, Hsla, SharedString, Stateful, div, px, rgb, transparent_black,
};

use crate::theme;

/// Visual weight of a standard button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ButtonVariant {
    /// One solid accent call to action.
    Primary,
    /// Bordered surface button for neutral actions.
    Secondary,
    /// Borderless, muted button for low-emphasis actions.
    Ghost,
    /// Solid red button for irreversible actions.
    Danger,
    /// Soft red tint for destructive actions that stay in the layout.
    DangerSubtle,
}

/// Padding ramp of a standard button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ButtonSize {
    Md,
    Sm,
}

/// Shared button skeleton; call the `btn_*` helpers instead.
fn button(
    id: (&'static str, usize),
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    size: ButtonSize,
) -> Stateful<Div> {
    let base = div()
        .id(id)
        .flex()
        .flex_row()
        .items_center()
        .justify_center()
        .gap_1p5()
        .rounded_md()
        .cursor_pointer()
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD);
    let base = match size {
        ButtonSize::Md => base.px_3().py_1p5(),
        ButtonSize::Sm => base.px_2p5().py_1(),
    };
    let base = match variant {
        ButtonVariant::Primary => base
            .bg(rgb(theme::accent()))
            .text_color(rgb(theme::canvas()))
            .hover(|style| style.opacity(0.9)),
        ButtonVariant::Secondary => base
            .bg(rgb(theme::surface()))
            .text_color(rgb(theme::text()))
            .border_1()
            .border_color(rgb(theme::border()))
            .hover(|style| style.border_color(rgb(theme::accent()))),
        ButtonVariant::Ghost => base
            .bg(transparent_black())
            .text_color(rgb(theme::muted()))
            .hover(|style| {
                style
                    .bg(rgb(theme::surface()))
                    .text_color(rgb(theme::text()))
            }),
        ButtonVariant::Danger => base
            .bg(rgb(theme::red()))
            .text_color(rgb(theme::canvas()))
            .hover(|style| style.opacity(0.9)),
        ButtonVariant::DangerSubtle => {
            let red: Hsla = rgb(theme::red()).into();
            base.bg(red.alpha(0.12))
                .text_color(rgb(theme::red()))
                .hover(move |style| style.bg(red.alpha(0.22)))
        }
    };
    base.child(label.into())
}

/// Solid accent call to action (`Launch`, `Save`, `Encrypt Vault`).
pub fn btn_primary(id: (&'static str, usize), label: impl Into<SharedString>) -> Stateful<Div> {
    button(id, label, ButtonVariant::Primary, ButtonSize::Md)
}

/// Compact solid accent button.
pub fn btn_primary_sm(id: (&'static str, usize), label: impl Into<SharedString>) -> Stateful<Div> {
    button(id, label, ButtonVariant::Primary, ButtonSize::Sm)
}

/// Bordered neutral action (`Edit`, `Probe SSH`, `Pull`, `Push`).
pub fn btn_secondary(id: (&'static str, usize), label: impl Into<SharedString>) -> Stateful<Div> {
    button(id, label, ButtonVariant::Secondary, ButtonSize::Md)
}

/// Compact bordered neutral action.
pub fn btn_secondary_sm(
    id: (&'static str, usize),
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    button(id, label, ButtonVariant::Secondary, ButtonSize::Sm)
}

/// Borderless low-emphasis action (`Cancel`, `✕`).
pub fn btn_ghost(id: (&'static str, usize), label: impl Into<SharedString>) -> Stateful<Div> {
    button(id, label, ButtonVariant::Ghost, ButtonSize::Md)
}

/// Compact borderless low-emphasis action.
pub fn btn_ghost_sm(id: (&'static str, usize), label: impl Into<SharedString>) -> Stateful<Div> {
    button(id, label, ButtonVariant::Ghost, ButtonSize::Sm)
}

/// Solid red irreversible action.
pub fn btn_danger(id: (&'static str, usize), label: impl Into<SharedString>) -> Stateful<Div> {
    button(id, label, ButtonVariant::Danger, ButtonSize::Md)
}

/// Soft red destructive action that stays inside the layout (`Delete`).
pub fn btn_danger_subtle(
    id: (&'static str, usize),
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    button(id, label, ButtonVariant::DangerSubtle, ButtonSize::Md)
}

/// Compact soft red destructive action.
pub fn btn_danger_subtle_sm(
    id: (&'static str, usize),
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    button(id, label, ButtonVariant::DangerSubtle, ButtonSize::Sm)
}

/// Dimmed, click-blocking backdrop shared by every modal.
pub fn modal_scrim() -> Div {
    let canvas: Hsla = rgb(theme::canvas()).into();
    div()
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .flex()
        .items_center()
        .justify_center()
        .p_6()
        .bg(canvas.alpha(0.74))
        .occlude()
}

/// Elevated modal surface with one shared radius, border and shadow.
pub fn modal_card(max_w: f32, max_h: f32) -> Div {
    div()
        .w_full()
        .h_full()
        .max_w(px(max_w))
        .max_h(px(max_h))
        .flex()
        .flex_col()
        .rounded_lg()
        .bg(rgb(theme::panel()))
        .border_1()
        .border_color(rgb(theme::border()))
        .shadow_lg()
        .overflow_hidden()
}

/// Modal title block with an always-visible close button.
pub fn modal_header(
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
    close_btn: impl IntoElement,
) -> Div {
    div()
        .flex()
        .flex_row()
        .items_center()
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
                .min_w(px(0.))
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(theme::text()))
                        .child(title.into()),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::muted()))
                        .child(subtitle.into()),
                ),
        )
        .child(close_btn)
}

/// Right-aligned modal footer that holds `Cancel` plus the primary call.
pub fn modal_footer(children: Vec<AnyElement>) -> Div {
    div()
        .flex()
        .flex_row()
        .items_center()
        .justify_end()
        .gap_2()
        .px_5()
        .py_3()
        .flex_none()
        .border_t_1()
        .border_color(rgb(theme::border()))
        .bg(rgb(theme::canvas()))
        .children(children)
}

/// Standard grouped card: surface, hairline border, even padding.
pub fn ui_card() -> Div {
    let border: Hsla = rgb(theme::border()).into();
    div()
        .rounded_lg()
        .bg(rgb(theme::surface()))
        .border_1()
        .border_color(border.alpha(0.75))
        .p_4()
        .flex()
        .flex_col()
        .gap_3()
}

/// Pill-shaped tinted badge for protocol, auth and status labels.
pub fn ui_badge(label: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .rounded_full()
        .px_2()
        .py_0p5()
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .bg(color.alpha(0.14))
        .text_color(color)
        .child(label.into())
}

/// Status chip: neutral surface, hairline border and a coloured 7 px dot.
pub fn ui_status_chip(
    id: (&'static str, usize),
    label: impl Into<SharedString>,
    dot_color: Hsla,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .flex_row()
        .items_center()
        .gap_1p5()
        .rounded_md()
        .px_2p5()
        .py_1()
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
                .bg(dot_color),
        )
        .child(label.into())
}
