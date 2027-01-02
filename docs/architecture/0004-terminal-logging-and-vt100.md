---
title: ADR-0004 — Terminal Logging & VT100 Rendering
tags:
  - pylora
  - adr
  - architecture
  - logging
  - vt100
  - pty
status: accepted
created: 2026-12-06
---

<!-- markdownlint-disable MD025 -- frontmatter `title` is the document title; the H1 keeps plain Markdown viewers readable -->


# ADR-0004 — PTY Recording Shim and VT100 Clean-Log Rendering

- **Status:** accepted
- **Date:** 2026-12-06
- **Related:** [[docs/README|Map of Content]] · [[0001-workspace-and-headless-core]] · [[ui-layout]]

## Context

Pylora launches sessions into an external terminal ([[0001-workspace-and-headless-core]]
puts this behind `TerminalAdapter`, Ghostty first). Users still want session
logs for auditing and incident review. Naively redirecting PTY output produces
two kinds of garbage:

1. **Naive capture is unreadable** — progress bars, spinners, `vim`/`less`
   alternate-screen apps and `\r`-heavy output turn into a single line of
   thousands of characters, or a log full of raw `ESC [ 2K` (erase line) and
   `ESC [ 1G` (cursor to column 1) escapes. The classic
   "space-to-expand" corruption in shell session logs comes from replaying raw
   cursor movement without a state machine.
2. **Cleaning destroys evidence** — if the log is only the "pretty" version,
   there is no way to re-render the session faithfully or prove what the server
   actually sent.

Logs are also sensitive: hostnames, paths, tokens echoed by mistake, and
transcripts of interactive sessions must never end up in a shared repo.

## Decision

### 1. Launch path: `pylora record` shim

When logging is enabled the external terminal is started as:

```text
ghostty -e pylora record --vault-root <path> --vault-id <uuid> --session-id <id> [--keepalive-secs <n> --keepalive-max-idle-mins <m>] -- <target-argv...>
```

`pylora record` allocates a PTY, spawns the real target (ssh/rdp/vnc client)
attached to it, and pumps bytes in both directions without modifying the
protocol. The user's native terminal UX is untouched, including resize
(`TIOCSWINSZ` propagated), colours, mouse and bracketed paste.

The self-invoked `SSH_ASKPASS` helper ([[0003-variable-overlay-and-team-sync]])
fits the same shim: the helper binary is `pylora` itself, re-executed in askpass
mode with a one-time token, so no secret ever appears in `argv`.

### 2. Dual output: always `.raw`, always clean `.log`

**`.raw` is written unconditionally and byte-for-byte unmodified** — the exact
PTY stdout stream, no post-processing, no filtering. It is the source of truth
for lossless re-rendering, forensic replay, and re-deriving a `.log` if the
renderer improves. Its presence is what makes "clean" logging safe rather than
destructive.

**`.log` is written simultaneously from a VT100/ANSI state machine** that
tracks a real terminal model rather than stripping regexes:

| Sequence class | Handling |
| :--- | :--- |
| `\r` (CR) | Cursor to column 0 of the current line; overwrite, do not append. |
| `\n`, `\r\n` | Line feed, preserving logical line breaks. |
| `\b` (BS) | Move cursor left, overwrite next printable; no backspace chars in output. |
| `ESC [ K` / `ESC [ 1K` / `ESC [ 2K` | Erase in line — truncate/clear the affected cells. |
| `ESC [ J` | Erase in display. |
| `ESC [ <n> A/B/C/D`, `H`, `f` | Cursor movement updates the model; text lands at its real cell. |
| SGR (`ESC [ ... m`) | Colour attributes dropped from `.log`; text kept. |
| Alternate screen (`ESC [ ? 1049 h/l` etc.) | Treated as a separate buffer; on exit, the primary buffer is what `.log` shows, with a marker. |
| Wide/ambiguous-width chars, combining marks, emoji | Column-aware width (East Asian Width) so reflow does not shift text. |
| Line reflow | Logical lines are terminated at real newlines, not at the terminal's visual width, so narrowing the window does not shred the log. |
| Unknown/unsupported CSI | Consumed safely and recorded as a marker; never printed raw. |

The renderer's contract: **no escape characters and no control characters
appear in `.log`**, no line is padded with spaces to reach a cursor column, and
`tail -f .log` in a narrow terminal stays readable.

### 3. Optional asciicast v2 `.cast`

`--cast` additionally writes asciicast v2 (header + `[time, "o", data]` events),
giving a lossless, replayable, tool-compatible capture (`asciinema play`) for
demos and incident review. `.cast` complements `.raw` (canonical bytes) and
`.log` (human reading); it does not replace either.

### 4. Storage, permissions, lifetime

```text
$XDG_STATE_HOME/pylora/logs/<vault-id>/<YYYY>/<MM>/<session-id>/   (default --layout year-month; or flat)
    session.log     0600   clean VT100 + secret-redacted
    session.raw     0600   lossless raw PTY bytes
    session.cast    0600   only with --cast (secret-redacted)
    meta.json       0600   start/end, argv (secrets redacted), exit code, sizes
```

- Everything is `0600`, in a `0700` directory, **outside every Git vault
  working tree** ([[0003-variable-overlay-and-team-sync]]); the vault crate
  refuses to write there. Logs are never committed and never synced.
- No secrets are logged by Pylora itself. Environment blocks and argv are
  redacted, and the shim refuses to start if it is asked to log into a vault
  path.
- `.raw` and `.log` are streamed and flushed, so a crashed session still leaves
  a usable log; the shim writes `meta.json` with exit status on every path,
  including signal termination.

## Sequence

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant G as Ghostty (TerminalAdapter)
    participant R as pylora record (PTY shim)
    participant T as Target client (ssh / rdp / vnc)
    participant S as Remote host
    participant F as Log dir 0600 (outside vault)

    U->>G: Launch connection (logging on)
    G->>R: pylora record --vault-root ROOT --vault-id ID --session-id SESSION_ID -- TARGET_ARGV
    R->>F: open session.raw + session.log (+ .cast)
    R->>T: spawn on allocated PTY
    T->>S: connect (SSH_ASKPASS / stdin secret handoff)
    S-->>T: PTY stream
    T-->>R: bytes (both directions)
    R-->>G: pass through unmodified (native UX)
    R->>F: append exact bytes to .raw
    R->>F: feed bytes to VT100 state machine, append clean text to .log
    U->>G: type / interact, resize window
    R->>T: propagate input + TIOCSWINSZ
    T-->>R: more output
    U->>G: exit session
    R->>F: flush, write meta.json (exit code, sizes), fsync
    R-->>G: exit with target status
```

## Consequences

### Positive

- Logs are readable by default and provably lossless — the `.raw` file can
  always regenerate or verify the `.log`.
- No "space-to-expand" or cursor-jump corruption, because output is modelled as
  a terminal grid instead of regex-stripped escape codes.
- Native terminal experience is fully preserved; logging is invisible to the
  target program.
- Local-only `0600` storage means a shared vault can never carry a transcript.

### Negative / costs

- A correct VT100 implementation is real work (width tables, alt-screen,
  scroll regions) and needs a conformance-style fixture suite.
- `.raw` plus `.log` plus optional `.cast` roughly triples bytes on disk for
  very chatty sessions; retention policy/cleanup is required.
- Alternate-screen apps (e.g. `vim`) produce intentionally sparse `.log` output
  — the readable log for those lives in `.raw`/`.cast`.

## Verification

Fixture tests with golden files: `\r` progress bars collapse to the final
state; backspace editing yields clean text; erase-in-line removes stale content;
cursor-movement demos produce text at logical positions; `vim`/`less`
alt-screen sessions produce a marked, escape-free `.log`; CJK/emoji width
handling; `serialize(parse(x))` is idempotent on `.raw`. Assertions: `.log`
contains no `0x1b` and no control chars, every log path is `0600` and outside
the vault root, and `meta.json` exists after simulated SIGKILL of the target.
