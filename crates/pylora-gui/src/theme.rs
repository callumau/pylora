//! Modern dark palette for the Pylora desktop shell (Zed / Linear dark ops).
//!
//! Colour roles are exposed twice: as [`PyloraDark`][ThemePreset::PyloraDark]
//! static constants (for callers that do not render) and as a thread-local
//! *active* palette that the view installs once per frame, so switching a
//! theme preset or a custom colour repaints the whole UI.

use std::cell::Cell;

use serde::{Deserialize, Serialize};

/// Application canvas (`#0d1117`).
pub const CANVAS: u32 = 0x000d_1117;
/// Sidebar, inspector, header, and status bar surfaces (`#161b22`).
pub const SURFACE: u32 = 0x0016_1b22;
/// Elevated rows, selected pills, and code blocks (`#1f2630`).
pub const ELEVATED: u32 = 0x001f_2630;
/// Subtle 1px separator (`#2b333f`).
pub const BORDER: u32 = 0x002b_333f;
/// Primary text (`#e6edf3`).
pub const TEXT: u32 = 0x00e6_edf3;
/// Secondary and muted text (`#8b949e`).
pub const MUTED: u32 = 0x008b_949e;
/// Accent blue (SSH, focus, brand) (`#58a6ff`).
pub const ACCENT: u32 = 0x0058_a6ff;
/// Success green (VNC, connected providers, local override dot) (`#3fb950`).
pub const GREEN: u32 = 0x003f_b950;
/// Warning amber (RDP, locked vault, local-only banners) (`#d29922`).
pub const AMBER: u32 = 0x00d2_9922;
/// Error red (launch failures, missing providers) (`#f85149`).
pub const RED: u32 = 0x00f8_5149;

/// Quick-pick background colours offered in the Appearance settings.
#[allow(dead_code)]
pub const BACKGROUND_SWATCHES: [&str; 6] = [
    "#0d1117", "#1e1e2e", "#282a36", "#2e3440", "#f5f5f5", "#fdf6e3",
];

/// Quick-pick text colours offered in the Appearance settings.
#[allow(dead_code)]
pub const TEXT_SWATCHES: [&str; 6] = [
    "#e6edf3", "#cdd6f4", "#d8dee9", "#f8f8f2", "#1f2328", "#4c4f69",
];

/// Every colour role the desktop shell paints with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemePalette {
    /// Window background.
    pub canvas: u32,
    /// Chrome panels: navigator, header, inspector, status bar.
    pub panel: u32,
    /// Raised surfaces: rows, selected pills, code blocks.
    pub surface: u32,
    /// 1px separators and inactive outlines.
    pub border: u32,
    /// Primary text.
    pub text: u32,
    /// Secondary text, hints, and inactive pills.
    pub muted: u32,
    /// Brand / focus / SSH accent.
    pub accent: u32,
    /// Success green.
    pub green: u32,
    /// Warning amber.
    pub amber: u32,
    /// Error red.
    pub red: u32,
}

impl ThemePalette {
    /// The stock Pylora dark palette.
    pub const PYLORA_DARK: Self = Self {
        canvas: CANVAS,
        panel: SURFACE,
        surface: ELEVATED,
        border: BORDER,
        text: TEXT,
        muted: MUTED,
        accent: ACCENT,
        green: GREEN,
        amber: AMBER,
        red: RED,
    };

    /// Overlay user-picked background and text colours on this palette.
    #[must_use]
    pub fn with_overrides(self, bg: Option<u32>, text: Option<u32>) -> Self {
        Self {
            canvas: bg.unwrap_or(self.canvas),
            text: text.unwrap_or(self.text),
            ..self
        }
    }
}

/// Bundled colour presets offered in the Appearance settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemePreset {
    /// Stock Pylora dark operations palette.
    #[default]
    PyloraDark,
    /// Catppuccin Mocha.
    CatppuccinMocha,
    /// Catppuccin Latte (light).
    CatppuccinLatte,
    /// Tokyo Night.
    TokyoNight,
    /// Dracula.
    Dracula,
    /// Nord.
    Nord,
    /// Gruvbox Dark.
    GruvboxDark,
    /// One Dark.
    OneDark,
    /// Solarized Dark.
    SolarizedDark,
    /// Kanagawa.
    Kanagawa,
    /// Rosé Pine.
    RosePine,
    /// GitHub Light (light).
    GitHubLight,
}

impl ThemePreset {
    /// Every preset, in Settings order.
    pub const ALL: &[Self] = &[
        Self::PyloraDark,
        Self::CatppuccinMocha,
        Self::CatppuccinLatte,
        Self::TokyoNight,
        Self::Dracula,
        Self::Nord,
        Self::GruvboxDark,
        Self::OneDark,
        Self::SolarizedDark,
        Self::Kanagawa,
        Self::RosePine,
        Self::GitHubLight,
    ];

    /// Human-readable preset name.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::PyloraDark => "Pylora Dark",
            Self::CatppuccinMocha => "Catppuccin Mocha",
            Self::CatppuccinLatte => "Catppuccin Latte",
            Self::TokyoNight => "Tokyo Night",
            Self::Dracula => "Dracula",
            Self::Nord => "Nord",
            Self::GruvboxDark => "Gruvbox Dark",
            Self::OneDark => "One Dark",
            Self::SolarizedDark => "Solarized Dark",
            Self::Kanagawa => "Kanagawa",
            Self::RosePine => "Rose Pine",
            Self::GitHubLight => "GitHub Light",
        }
    }

    /// The preset's colour roles.
    #[must_use]
    pub fn palette(self) -> ThemePalette {
        match self {
            Self::PyloraDark => ThemePalette::PYLORA_DARK,
            Self::CatppuccinMocha => ThemePalette {
                canvas: 0x001e_1e2e,
                panel: 0x0018_1825,
                surface: 0x0031_3244,
                border: 0x0045_475a,
                text: 0x00cd_d6f4,
                muted: 0x00a6_adc8,
                accent: 0x0089_b4fa,
                green: 0x00a6_e3a1,
                amber: 0x00f9_e2af,
                red: 0x00f3_8ba8,
            },
            Self::CatppuccinLatte => ThemePalette {
                canvas: 0x00ef_f1f5,
                panel: 0x00e6_e9ef,
                surface: 0x00cc_d0da,
                border: 0x00bc_c0cc,
                text: 0x004c_4f69,
                muted: 0x006c_6f85,
                accent: 0x001e_66f5,
                green: 0x0040_a02b,
                amber: 0x00df_8e1d,
                red: 0x00d2_0f39,
            },
            Self::TokyoNight => ThemePalette {
                canvas: 0x001a_1b26,
                panel: 0x0016_161e,
                surface: 0x0029_2e42,
                border: 0x003b_4261,
                text: 0x00c0_caf5,
                muted: 0x0073_7aa2,
                accent: 0x007a_a2f7,
                green: 0x009e_ce6a,
                amber: 0x00e0_af68,
                red: 0x00f7_768e,
            },
            Self::Dracula => ThemePalette {
                canvas: 0x0028_2a36,
                panel: 0x0021_222c,
                surface: 0x0044_475a,
                border: 0x0062_72a4,
                text: 0x00f8_f8f2,
                muted: 0x0062_72a4,
                accent: 0x008b_e9fd,
                green: 0x0050_fa7b,
                amber: 0x00f1_fa8c,
                red: 0x00ff_5555,
            },
            Self::Nord => ThemePalette {
                canvas: 0x002e_3440,
                panel: 0x003b_4252,
                surface: 0x0043_4c5e,
                border: 0x004c_566a,
                text: 0x00d8_dee9,
                muted: 0x0081_a1c1,
                accent: 0x0088_c0d0,
                green: 0x00a3_be8c,
                amber: 0x00eb_cb8b,
                red: 0x00bf_616a,
            },
            Self::GruvboxDark => ThemePalette {
                canvas: 0x0028_2828,
                panel: 0x001d_2021,
                surface: 0x003c_3836,
                border: 0x0050_4945,
                text: 0x00eb_dbb2,
                muted: 0x00a8_9984,
                accent: 0x0083_a598,
                green: 0x00b8_bb26,
                amber: 0x00fa_bd2f,
                red: 0x00fb_4934,
            },
            Self::OneDark => ThemePalette {
                canvas: 0x0028_2c34,
                panel: 0x0021_252b,
                surface: 0x003e_4451,
                border: 0x004b_5263,
                text: 0x00ab_b2bf,
                muted: 0x005c_6370,
                accent: 0x0061_afef,
                green: 0x0098_c379,
                amber: 0x00e5_c07b,
                red: 0x00e0_6c75,
            },
            Self::SolarizedDark => ThemePalette {
                canvas: 0x0000_2b36,
                panel: 0x0007_3642,
                surface: 0x000d_424f,
                border: 0x0058_6e75,
                text: 0x0093_a1a1,
                muted: 0x0065_7b83,
                accent: 0x0026_8bd2,
                green: 0x0085_9900,
                amber: 0x00b5_8900,
                red: 0x00dc_322f,
            },
            Self::Kanagawa => ThemePalette {
                canvas: 0x001f_1f28,
                panel: 0x0016_161d,
                surface: 0x002a_2a37,
                border: 0x0054_546d,
                text: 0x00dc_d7ba,
                muted: 0x0072_7169,
                accent: 0x007e_9cd8,
                green: 0x0076_946a,
                amber: 0x00c0_a36e,
                red: 0x00c3_4043,
            },
            Self::RosePine => ThemePalette {
                canvas: 0x0019_1724,
                panel: 0x001f_1d2e,
                surface: 0x0026_233a,
                border: 0x0040_3d52,
                text: 0x00e0_def4,
                muted: 0x006e_6a86,
                accent: 0x00c4_a7e7,
                green: 0x009c_cfd8,
                amber: 0x00f6_c177,
                red: 0x00eb_6f92,
            },
            Self::GitHubLight => ThemePalette {
                canvas: 0x00ff_ffff,
                panel: 0x00f6_f8fa,
                surface: 0x00ea_eef2,
                border: 0x00d0_d7de,
                text: 0x001f_2328,
                muted: 0x0065_6d76,
                accent: 0x0009_69da,
                green: 0x001a_7f37,
                amber: 0x009a_6700,
                red: 0x00cf_222e,
            },
        }
    }
}

/// Parse `#RRGGBB` or `RRGGBB` into an opaque RGB value.
#[must_use]
pub fn parse_hex_color(input: &str) -> Option<u32> {
    let digits = input.strip_prefix('#').unwrap_or(input);
    if digits.len() != 6 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}

thread_local! {
    /// Palette the current UI thread paints with; installed once per frame.
    static ACTIVE: Cell<ThemePalette> = const { Cell::new(ThemePalette::PYLORA_DARK) };
}

/// Install the palette the current frame paints with.
#[cfg_attr(not(test), allow(dead_code))]
pub fn set_active_palette(palette: ThemePalette) {
    ACTIVE.with(|active| active.set(palette));
}

#[cfg_attr(not(test), allow(dead_code))]
fn active() -> ThemePalette {
    ACTIVE.with(Cell::get)
}

/// Active window background.
#[must_use]
#[cfg_attr(not(test), allow(dead_code))]
pub fn canvas() -> u32 {
    active().canvas
}

/// Active chrome-panel background.
#[must_use]
#[cfg_attr(not(test), allow(dead_code))]
pub fn panel() -> u32 {
    active().panel
}

/// Active raised-surface background.
#[must_use]
#[cfg_attr(not(test), allow(dead_code))]
pub fn surface() -> u32 {
    active().surface
}

/// Active separator / outline colour.
#[must_use]
#[allow(dead_code)]
pub fn border() -> u32 {
    active().border
}

/// Active primary text colour.
#[must_use]
#[cfg_attr(not(test), allow(dead_code))]
pub fn text() -> u32 {
    active().text
}

/// Active secondary text colour.
#[must_use]
#[allow(dead_code)]
pub fn muted() -> u32 {
    active().muted
}

/// Active accent colour.
#[must_use]
#[allow(dead_code)]
pub fn accent() -> u32 {
    active().accent
}

/// Active success colour.
#[must_use]
#[allow(dead_code)]
pub fn green() -> u32 {
    active().green
}

/// Active warning colour.
#[must_use]
#[allow(dead_code)]
pub fn amber() -> u32 {
    active().amber
}

/// Active error colour.
#[must_use]
#[allow(dead_code)]
pub fn red() -> u32 {
    active().red
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex_color_accepts_both_forms_and_rejects_junk() {
        assert_eq!(parse_hex_color("#58a6ff"), Some(0x0058_a6ff));
        assert_eq!(parse_hex_color("58A6FF"), Some(0x0058_a6ff));
        assert_eq!(parse_hex_color("#000000"), Some(0));
        assert_eq!(parse_hex_color("ffffff"), Some(0x00ff_ffff));

        assert_eq!(parse_hex_color(""), None);
        assert_eq!(parse_hex_color("#12345"), None);
        assert_eq!(parse_hex_color("#1234567"), None);
        assert_eq!(parse_hex_color("#gggggg"), None);
        assert_eq!(parse_hex_color("##123456"), None);
        assert_eq!(parse_hex_color(" 123456"), None);
    }

    #[test]
    fn every_preset_has_distinct_valid_colors() {
        assert_eq!(ThemePreset::ALL.len(), 12);

        let mut seen = std::collections::BTreeSet::new();
        for preset in ThemePreset::ALL {
            let palette = preset.palette();
            let roles = [
                palette.canvas,
                palette.panel,
                palette.surface,
                palette.border,
                palette.text,
                palette.muted,
                palette.accent,
                palette.green,
                palette.amber,
                palette.red,
            ];
            for color in roles {
                assert!(
                    color <= 0x00ff_ffff,
                    "{} produced a non-RGB colour #{color:08x}",
                    preset.label()
                );
            }
            assert!(
                seen.insert(roles),
                "{} duplicates another preset palette",
                preset.label()
            );
            assert_ne!(palette.text, palette.canvas, "{}", preset.label());
        }
    }

    #[test]
    fn overrides_only_touch_canvas_and_text() {
        let base = ThemePreset::Nord.palette();
        assert_eq!(base.with_overrides(None, None), base);

        let overridden = base.with_overrides(Some(0x0012_3456), Some(0x00ab_cdef));
        assert_eq!(overridden.canvas, 0x0012_3456);
        assert_eq!(overridden.text, 0x00ab_cdef);
        assert_eq!(
            overridden,
            ThemePalette {
                canvas: 0x0012_3456,
                text: 0x00ab_cdef,
                ..base
            }
        );
    }

    #[test]
    fn active_palette_defaults_to_pylora_dark_and_swaps() {
        assert_eq!(active(), ThemePalette::PYLORA_DARK);
        assert_eq!(canvas(), CANVAS);
        assert_eq!(panel(), SURFACE);
        assert_eq!(surface(), ELEVATED);

        set_active_palette(ThemePreset::GitHubLight.palette());
        assert_eq!(canvas(), 0x00ff_ffff);
        assert_eq!(text(), 0x001f_2328);

        set_active_palette(ThemePalette::PYLORA_DARK);
    }
}
