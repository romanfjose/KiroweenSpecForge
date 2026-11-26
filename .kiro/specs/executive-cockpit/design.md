# Design Document — `executive-cockpit`

## Overview
`public/index.html`, `public/styles.css`, and `public/app.js` implement a zero-build, `<50ms` hydrated `100vh` cockpit structured around a 2-second plain-English `WHAT HAPPENED:` verdict banner, a 3-chip summary strip, a locked top action bar (`min-height: 36px` labeled buttons), and 4 focused workspace views (`Drift Race`, `Spec-IR X-Ray`, `Ed25519 Verifier`, `MCP & Kiro Hooks`).

## Correctness Properties
- **P1 (`1440x900 Zero Outer Overflow` — covers `REQ-UI-01`)**: Across all 4 workspace views and both themes (`warm` and `dark`), `scrollHeight <= 900` and `scrollWidth <= 1440`.
- **P2 (`Ergonomic Hit Targets & Zero Overlap` — covers `REQ-UI-02`, `REQ-UI-03`)**: Every visible `<button>` has `height >= 36px`, non-empty visible label text, and zero bounding-box overlap with sibling controls.
- **P3 (`Interactive Tamper Round-Trip` — covers `REQ-UI-03`)**: Mutating 1 byte in the receipt inspector triggers a real cryptographic check that rejects the forged payload (`valid === false`) and restores cleanly on re-signing.
