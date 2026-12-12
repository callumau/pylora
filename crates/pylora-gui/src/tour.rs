//! First-launch welcome guide tour.
//!
//! Five steps that explain what Pylora is: Git-backed post-quantum vaults,
//! local overlays with zero plaintext secrets, `~/.ssh/config` discovery and
//! cipher probing, external terminal / native client handoff, and live session
//! logging. Only presentation data and a tiny navigation state machine live
//! here so both are testable without GPUI, a window, or a display.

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
        title: "Git-Backed PQC Vaults",
        description: "Personal and shared vaults are real Git repositories, so every connection \
                      change has history, branches and pull-request review. Each connection is one \
                      pretty-printed canonical JSON file, and with encryption at rest enabled every \
                      file is sealed on its own with XChaCha20-Poly1305 under a hybrid ML-KEM-1024 + \
                      X25519 wrapped key — post-quantum, tamper-evident, and still diff-friendly
                      when left unencrypted.",
    },
    TourStep {
        title: "Local Overlays & Zero Plaintext Secrets",
        description: "Shared vaults never carry your secrets. Personal usernames, keys and \
                      per-connection overrides live in a local overlay outside the working tree \
                      (0700 directory, 0600 file) that is never pushed. Passwords and keys stay in \
                      a password manager, the OS Keychain or ssh-agent and are referenced as op://, \
                      keychain:// or ssh-agent:// — nothing plaintext in Git, nothing in argv.",
    },
    TourStep {
        title: "Discovered Hosts & Cipher Probing",
        description: "Hosts already configured in ~/.ssh/config appear under Discovered (SSH) with \
                      one-click Import to Vault and Launch. SSH probes negotiate modern post-quantum \
                      hybrid KEX (mlkem768x25519-sha256, sntrup761x25519-sha512) and CNSA-compliant \
                      ciphers, so weak or legacy server algorithms surface as warnings before you \
                      connect.",
    },
    TourStep {
        title: "External Terminal & Native Client Handoff",
        description: "SSH sessions open in your own terminal — Ghostty, WezTerm, Kitty, Alacritty, \
                      Foot or Windows Terminal — while RDP and VNC go to FreeRDP, mstsc, Windows App, \
                      Remmina or TigerVNC. Pylora never embeds a terminal emulator: it builds an \
                      argument-only launch spec and hands the session off.",
    },
    TourStep {
        title: "Live Session Logging & Git History",
        description: "While a logged session is open, the raw PTY stream is captured live to .raw \
                      and rendered through a VT100 state machine into a readable .log, with optional \
                      asciicast v2 .cast — secrets redacted automatically. Logs stay 0600 outside \
                      every vault, and the Git inspector tab shows commits and working-tree status.",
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
    pub fn step_count(&self) -> usize {
        STEPS.len()
    }

    /// The currently visible step (clamped, never panics).
    #[must_use]
    pub fn current_step(&self) -> TourStep {
        STEPS[self.step.min(STEPS.len() - 1)]
    }

    /// Whether the visible step is the last one.
    #[must_use]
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
                "Git-Backed PQC Vaults",
                "Local Overlays & Zero Plaintext Secrets",
                "Discovered Hosts & Cipher Probing",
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
        assert_eq!(tour.current_step().title, "Git-Backed PQC Vaults");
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
