# Design Document — `executive-cockpit`

## Overview
`public/index.html`, `public/styles.css`, and `public/app.js` implement a zero-build, `<50ms` pre-warmed `100vh` Master Cockpit connected via a 3-pill global surface switcher (`>=36px` targets) to both standalone Skeleton Crew web applications (`/apps/iam-necromancer` and `/apps/webhook-ossuary`), sharing persistent `localStorage` Dual-Theme state (`Warm Sandstone` + `Obsidian Spectral Dark`), a 2-second `WHAT HAPPENED:` verdict banner, and 4 views (`Drift Race`, `Specs & Probe` with live EARS-to-AST fuzzing, `Ed25519`, `MCP & Crew`).

## Correctness Properties
- **P1 (`1440x900 & 1280x720 Multi-Surface Zero Overflow` — covers `REQ-UI-01`)**: Across the Master Cockpit (all 4 tabs, both themes) and both standalone app surfaces (`/apps/iam-necromancer`, `/apps/webhook-ossuary`), outer `scrollHeight <= innerHeight`, `scrollWidth <= innerWidth`, and `.control-bar` stays single-row.
- **P2 (`Ergonomic Hit Targets, Theme Sync & Zero Overlap` — covers `REQ-UI-02`, `REQ-UI-03`)**: Every visible `<button>` and `.surface-pill` link has `height >= 36px`, visible text, keyboard focus ring, `aria-pressed` state, persistent `localStorage` theme sync, and zero bounding-box overlap.
- **P3 (`Interactive Tamper & Fail-Closed Input Validation` — covers `REQ-UI-03`)**: Mutating 1 byte in the receipt inspector rejects the forged payload (`TAMPER DETECTED — SIGNATURE INVALID`), and malformed JSON in custom editors surfaces explicit error badges rather than stale green verdicts.
