//! Pylora desktop GUI.
//!
//! A thin GPUI presentation layer over the headless Pylora crates. All domain
//! logic lives in `pylora-core`, `pylora-vault`, `pylora-secrets`,
//! `pylora-launcher` and `pylora-logging`; `state` adapts them into a view
//! model and `view` renders it.

#![deny(unsafe_code)]

mod dialogs;
mod palette;
mod settings;
mod state;
mod text_input;
mod theme;
mod tour;
mod ui;
mod view;

use gpui::{App, AppContext as _, Application, Bounds, WindowBounds, WindowOptions, px, size};

fn main() {
    Application::new().run(|cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1280.), px(820.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(960.), px(640.))),
                ..Default::default()
            },
            |_, cx| cx.new(|_| view::PyloraApp::new()),
        )
        .expect("failed to open the Pylora window");
        cx.activate(true);
    });
}
