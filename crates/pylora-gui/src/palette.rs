//! `Ctrl+K` / `Cmd+K` command palette state and matching.
//!
//! Filtering, selection movement and the built-in quick actions live here so
//! they can be unit-tested without GPUI, a window, or a display. The view layer
//! renders the palette and routes keystrokes into this state.

use pylora_core::ConnectionEntry;
use pylora_core::Uuid;

use crate::state::protocol_label;

/// Quick actions offered by the palette alongside vault connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub enum PaletteAction {
    ToggleSettings,
    RefreshSessions,
    ClearFilters,
    CycleProtocolFilter,
    GitPull,
    GitPush,
    GitCommit,
    GitRefresh,
}

impl PaletteAction {
    /// Every built-in action, in palette order.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const ALL: [Self; 8] = [
        Self::ToggleSettings,
        Self::RefreshSessions,
        Self::ClearFilters,
        Self::CycleProtocolFilter,
        Self::GitPull,
        Self::GitPush,
        Self::GitCommit,
        Self::GitRefresh,
    ];

    /// Result-row label.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn label(self) -> &'static str {
        match self {
            Self::ToggleSettings => "Toggle Settings",
            Self::RefreshSessions => "Refresh Sessions",
            Self::ClearFilters => "Clear Filters",
            Self::CycleProtocolFilter => "Toggle Protocol Filter (All / SSH / RDP / VNC)",
            Self::GitPull => "Git Pull",
            Self::GitPush => "Git Push",
            Self::GitCommit => "Git Commit Changes",
            Self::GitRefresh => "Git Refresh",
        }
    }
}

/// One palette result: a vault connection or a built-in quick action.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub enum PaletteItem {
    /// Select and launch a vault connection.
    Connection {
        id: Uuid,
        label: String,
        detail: String,
        badge: String,
    },
    /// Run a built-in quick action.
    Action(PaletteAction),
}

impl PaletteItem {
    /// Primary row text.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn label(&self) -> &str {
        match self {
            Self::Connection { label, .. } => label,
            Self::Action(action) => action.label(),
        }
    }

    /// Secondary row text.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn detail(&self) -> &str {
        match self {
            Self::Connection { detail, .. } => detail,
            Self::Action(_) => "Quick action",
        }
    }

    /// Right-hand badge (`SSH`, `RDP`, `VNC`, … or `Action`).
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn badge(&self) -> &str {
        match self {
            Self::Connection { badge, .. } => badge,
            Self::Action(_) => "Action",
        }
    }
}

/// Open/query/selection state of the command palette.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct CommandPaletteState {
    /// Whether the modal overlay is shown.
    pub open: bool,
    /// Current filter text.
    pub query: String,
    /// Index of the highlighted result.
    pub selected: usize,
}

impl CommandPaletteState {
    /// A closed palette with an empty query.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new() -> Self {
        Self::default()
    }

    /// Open with a fresh query and selection.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn show(&mut self) {
        self.open = true;
        self.set_query("");
    }

    /// Close and clear the query and selection.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn hide(&mut self) {
        self.open = false;
        self.set_query("");
    }

    /// Open when closed, close when open.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn toggle(&mut self) {
        if self.open {
            self.hide();
        } else {
            self.show();
        }
    }

    /// Replace the query and rewind the selection to the first result.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_query(&mut self, query: impl Into<String>) {
        self.query = query.into();
        self.selected = 0;
    }

    /// Append one typed character and rewind the selection.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn push_char(&mut self, character: char) {
        self.query.push(character);
        self.selected = 0;
    }

    /// Delete the last typed character and rewind the selection.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn pop_char(&mut self) {
        self.query.pop();
        self.selected = 0;
    }

    /// Matching connections followed by matching quick actions.
    ///
    /// Matching is a case-insensitive substring test over the connection's
    /// name, host, protocol and tags (or the action's label).
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn results(&self, connections: &[ConnectionEntry]) -> Vec<PaletteItem> {
        let needle = self.query.trim().to_lowercase();
        let mut items = connections
            .iter()
            .filter(|conn| connection_matches(conn, &needle))
            .map(connection_item)
            .collect::<Vec<_>>();
        items.extend(
            PaletteAction::ALL
                .iter()
                .filter(|action| contains(action.label(), &needle))
                .map(|action| PaletteItem::Action(*action)),
        );
        items
    }

    /// Highlight one result further down, clamped at the last row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn select_next(&mut self, len: usize) {
        self.selected = if len == 0 {
            0
        } else {
            (self.selected + 1).min(len - 1)
        };
    }

    /// Highlight one result further up, clamped at the first row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn select_prev(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    /// The highlighted result, if the selection is still in range.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn selected_item<'a>(&self, results: &'a [PaletteItem]) -> Option<&'a PaletteItem> {
        results.get(self.selected)
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn connection_item(conn: &ConnectionEntry) -> PaletteItem {
    let detail = if conn.tags.is_empty() {
        conn.host.clone()
    } else {
        let tags = conn
            .tags
            .iter()
            .map(|tag| format!("#{tag}"))
            .collect::<Vec<_>>()
            .join(" ");
        format!("{} · {tags}", conn.host)
    };
    PaletteItem::Connection {
        id: conn.id,
        label: conn.name.clone(),
        detail,
        badge: protocol_label(&conn.protocol).to_owned(),
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn connection_matches(conn: &ConnectionEntry, needle: &str) -> bool {
    contains(&conn.name, needle)
        || contains(&conn.host, needle)
        || contains(protocol_label(&conn.protocol), needle)
        || conn.tags.iter().any(|tag| contains(tag, needle))
}

#[cfg_attr(not(test), allow(dead_code))]
fn contains(haystack: &str, needle: &str) -> bool {
    needle.is_empty() || haystack.to_lowercase().contains(needle)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use pylora_core::ProtocolKind;

    use super::*;

    fn connection(
        name: &str,
        protocol: ProtocolKind,
        host: &str,
        tags: &[&str],
    ) -> ConnectionEntry {
        ConnectionEntry {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            folder_id: None,
            protocol,
            host: host.to_owned(),
            port: Some(22),
            username: None,
            secret_ref: None,
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
            logging_enabled: false,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        }
    }

    fn connections() -> Vec<ConnectionEntry> {
        vec![
            connection(
                "prod-bastion-1",
                ProtocolKind::Ssh,
                "bastion1.acme.internal",
                &["prod"],
            ),
            connection(
                "prod-win-jump",
                ProtocolKind::Rdp,
                "win1.acme.internal",
                &["windows"],
            ),
            connection("staging-grafana", ProtocolKind::Vnc, "10.0.9.14", &["lab"]),
        ]
    }

    fn labels(items: &[PaletteItem]) -> Vec<&str> {
        items.iter().map(PaletteItem::label).collect()
    }

    #[test]
    fn empty_query_lists_connections_then_actions() {
        let palette = CommandPaletteState::new();
        let results = palette.results(&connections());
        assert_eq!(results.len(), 3 + PaletteAction::ALL.len());
        assert_eq!(
            labels(&results)[..4],
            [
                "prod-bastion-1",
                "prod-win-jump",
                "staging-grafana",
                "Toggle Settings"
            ]
        );
        assert_eq!(results[0].badge(), "SSH");
        assert_eq!(results[0].detail(), "bastion1.acme.internal · #prod");
        assert_eq!(results[3].badge(), "Action");
        assert_eq!(results[3].detail(), "Quick action");
    }

    #[test]
    fn query_matches_name_host_protocol_and_tags_case_insensitively() {
        let mut palette = CommandPaletteState::new();

        palette.set_query("BASTION");
        assert_eq!(labels(&palette.results(&connections())), ["prod-bastion-1"]);

        palette.set_query("10.0.9");
        assert_eq!(
            labels(&palette.results(&connections())),
            ["staging-grafana"]
        );

        palette.set_query("rdp");
        assert_eq!(
            labels(&palette.results(&connections())),
            [
                "prod-win-jump",
                "Toggle Protocol Filter (All / SSH / RDP / VNC)"
            ]
        );

        palette.set_query("Windows");
        assert_eq!(labels(&palette.results(&connections())), ["prod-win-jump"]);

        // Substring (not prefix) matching, and actions filter by label.
        palette.set_query("filter");
        assert_eq!(
            labels(&palette.results(&connections())),
            [
                "Clear Filters",
                "Toggle Protocol Filter (All / SSH / RDP / VNC)"
            ]
        );

        palette.set_query("sessions");
        assert_eq!(
            labels(&palette.results(&connections())),
            ["Refresh Sessions"]
        );

        // No matches at all yields an empty list.
        palette.set_query("no-such-thing");
        assert!(palette.results(&connections()).is_empty());
    }

    #[test]
    fn typing_updates_the_query_and_rewinds_selection() {
        let mut palette = CommandPaletteState::new();
        palette.show();
        assert!(palette.open);

        palette.select_next(10);
        palette.select_next(10);
        assert_eq!(palette.selected, 2);

        for character in "stg".chars() {
            palette.push_char(character);
        }
        assert_eq!(palette.query, "stg");
        assert_eq!(palette.selected, 0);

        palette.pop_char();
        assert_eq!(palette.query, "st");

        palette.toggle();
        assert!(!palette.open);
        assert!(palette.query.is_empty());
        assert_eq!(palette.selected, 0);
    }

    #[test]
    fn selection_moves_and_clamps_at_both_ends() {
        let mut palette = CommandPaletteState::new();
        let results = palette.results(&connections());
        assert_eq!(palette.selected_item(&results), results.first());

        palette.select_next(results.len());
        assert_eq!(palette.selected, 1);
        for _ in 0..100 {
            palette.select_next(results.len());
        }
        assert_eq!(palette.selected, results.len() - 1);
        assert_eq!(palette.selected_item(&results), results.last());

        for _ in 0..100 {
            palette.select_prev();
        }
        assert_eq!(palette.selected, 0);

        // An empty result set clamps back to zero and never panics.
        palette.select_next(42);
        palette.select_next(0);
        assert_eq!(palette.selected, 0);
        assert!(palette.selected_item(&[]).is_none());
    }

    #[test]
    fn actions_carry_their_labels_and_badges() {
        let results = PaletteAction::ALL
            .iter()
            .map(|action| PaletteItem::Action(*action))
            .collect::<Vec<_>>();
        assert_eq!(results.len(), 8);
        assert_eq!(
            results[3].label(),
            "Toggle Protocol Filter (All / SSH / RDP / VNC)"
        );
        assert_eq!(results[3].badge(), "Action");
        assert_eq!(results[4].label(), "Git Pull");
        assert_eq!(results[5].label(), "Git Push");
        assert_eq!(results[6].label(), "Git Commit Changes");
        assert_eq!(results[7].label(), "Git Refresh");
    }
}
