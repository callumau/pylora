//! First-launch welcome guide tour.
//!
//! Five steps that explain what Pylora is: Git-backed post-quantum vaults,
//! local overlays with zero plaintext secrets, `~/.ssh/config` discovery and
//! cipher probing, external terminal / native client handoff plus the optional
//! built-in AI-assisted terminal, and live session logging. Only presentation
//! data and a tiny navigation state machine live here so both are testable
//! without a window or display.

/// One step of the guided tour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TourStep {
    /// Short step heading.
    pub title: &'static str,
    /// Concise description of the feature the step introduces.
    pub description: &'static str,
}

/// The five steps of the welcome guide, in the order they are shown.
pub const STEPS: [TourStep; 5] = [
    TourStep {
        title: "Git-Backed Encrypted Vaults",
        description: "Personal and shared vaults are real Git repositories, so every connection \
                      change has history, branches and pull-request review. Each connection is one \
                      readable file, and with encryption at rest enabled every file is encrypted \
                      on its own while staying diff-friendly when left unencrypted.",
    },
    TourStep {
        title: "Local Overrides & No Plaintext Secrets",
        description: "Shared vaults never carry your secrets. Personal usernames, keys and \
                      per-connection overrides live only on this machine with owner-only \
                      permissions and are never pushed. Passwords and keys stay in a password \
                      manager, the OS Keychain or SSH Agent and are referenced as op://, \
                      keychain:// or ssh-agent:// — nothing plaintext in Git, nothing on the \
                      command line.",
    },
    TourStep {
        title: "Discovered Hosts & SSH Security Review",
        description: "Hosts already configured in ~/.ssh/config appear under Discovered (SSH) with \
                      one-click Import to Vault and Launch. SSH security checks flag weak or \
                      outdated server algorithms before you connect, while the detailed review \
                      stays inside its own dialog.",
    },
    TourStep {
        title: "External Terminal & Native Client Handoff",
        description: "SSH sessions open in your own terminal — Ghostty, WezTerm, Kitty, Alacritty, \
                      Foot, Windows Terminal, macOS Terminal, GNOME Terminal or Konsole — while \
                      RDP, VNC and Serial hand off to FreeRDP, mstsc, Remmina, TigerVNC or your \
                      serial client. Need guided troubleshooting? Open any local shell or SSH host \
                      in the optional built-in AI-Assisted Terminal with Autofill and Approve & Run.",
    },
    TourStep {
        title: "Live Session Logging & Git History",
        description: "While a logged session is open, the raw terminal output is captured live to \
                      .raw and rendered into a readable .log, with an optional .cast replay — \
                      secrets redacted automatically. Logs stay private outside every vault, and \
                      the Git inspector tab shows commits and working-tree status.",
    },
];

/// Navigation state of the welcome guide overlay.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TourState {
    /// Whether the overlay is currently shown.
    pub open: bool,
    /// Index of the visible step, clamped to the available steps.
    pub step: usize,
}

impl TourState {
    /// A closed tour at the first step, or an open one when `open` is set.
    #[must_use]
    pub fn new(open: bool) -> Self {
        Self { open, step: 0 }
    }

    /// Number of steps in the tour.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn step_count(&self) -> usize {
        STEPS.len()
    }

    /// The currently visible step (clamped, never panics).
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn current_step(&self) -> TourStep {
        STEPS[self.step.min(STEPS.len() - 1)]
    }

    /// Whether the visible step is the last one.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_last(&self) -> bool {
        self.step + 1 >= STEPS.len()
    }

    /// Advance one step, clamped at the last step.
    pub fn next(&mut self) {
        self.step = (self.step + 1).min(STEPS.len() - 1);
    }

    /// Go back one step, clamped at the first step.
    pub fn prev(&mut self) {
        self.step = self.step.saturating_sub(1);
    }

    /// Close the overlay and rewind to the first step.
    pub fn skip(&mut self) {
        self.open = false;
        self.step = 0;
    }

    /// Reopen the overlay at the first step (replay from Settings).
    pub fn restart(&mut self) {
        self.open = true;
        self.step = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_cover_every_documented_feature() {
        let titles = STEPS.map(|step| step.title);
        assert_eq!(
            titles,
            [
                "Git-Backed Encrypted Vaults",
                "Local Overrides & No Plaintext Secrets",
                "Discovered Hosts & SSH Security Review",
                "External Terminal & Native Client Handoff",
                "Live Session Logging & Git History",
            ]
        );
        assert!(STEPS.iter().all(|step| !step.description.is_empty()));
        assert_eq!(TourState::default().step_count(), 5);
    }

    #[test]
    fn next_and_prev_clamp_at_both_ends() {
        let mut tour = TourState::new(true);
        assert_eq!(tour.current_step().title, "Git-Backed Encrypted Vaults");
        assert!(!tour.is_last());

        tour.prev();
        assert_eq!(tour.step, 0);

        for _ in 0..4 {
            tour.next();
        }
        assert_eq!(tour.step, 4);
        assert!(tour.is_last());
        assert_eq!(
            tour.current_step().title,
            "Live Session Logging & Git History"
        );

        tour.next();
        assert_eq!(tour.step, 4, "clamped at the last step");

        tour.prev();
        assert_eq!(tour.step, 3);

        // A hand-edited or stale index still resolves to a real step.
        tour.step = 99;
        assert_eq!(
            tour.current_step().title,
            "Live Session Logging & Git History"
        );
    }

    #[test]
    fn skip_closes_and_restart_rewinds_to_the_first_step() {
        let mut tour = TourState::new(false);
        assert!(!tour.open);

        tour.restart();
        assert!(tour.open);
        assert_eq!(tour.step, 0);

        tour.next();
        tour.next();
        assert_eq!(tour.step, 2);

        tour.skip();
        assert!(!tour.open);
        assert_eq!(tour.step, 0);
    }
}
