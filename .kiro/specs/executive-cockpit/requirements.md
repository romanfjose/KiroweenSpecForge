# Requirements Document — `executive-cockpit` (Dual-Theme `100vh` Verification Workbench)

## Introduction
`executive-cockpit` is the browser workbench served on `:4590` allowing engineers and Kiroween judges to inspect compiled `.kiro/specs/` EARS graphs, fire live side-by-side `Unprotected Mutant vs. SpecForge-Guarded` drift races across both Skeleton Crew apps, inspect shrunk counterexamples, test MCP tools, and tamper-check RFC 8032 `Ed25519` receipts in one click.

## Requirements

### Requirement 1: Zero-Scroll `100vh` Viewport Lock (`REQ-UI-01`)
- **User Story**: As a judge evaluating SpecForge on a `1440x900` display, I want every workbench view to fit inside `100vh` without outer page scrollbars or `.scrollIntoView()` jumps.
- **Acceptance Criteria**:
  1. `REQ-UI-01`: WHILE viewing any workbench tab at `1440x900`, THE SYSTEM SHALL maintain `document.documentElement.scrollHeight <= 900` and `scrollWidth <= 1440` with internal flex scroll panes only where needed.

### Requirement 2: Dual-Theme Architecture & Honest Telemetry (`REQ-UI-02`)
- **User Story**: As an engineer working day or night, I want instant switching between Warm Sandstone (`data-theme="warm"`) and Obsidian Spectral Dark (`data-theme="dark"`) with pre-warmed `<50ms` data and zero fake `"LIVE"` badges.
- **Acceptance Criteria**:
  1. `REQ-UI-02`: WHEN the cockpit loads, THE SYSTEM SHALL render pre-warmed Spec-IR and race telemetry immediately in `data-theme="warm"` and toggle cleanly to `data-theme="dark"` via `#btn-theme-toggle` while reporting exact runtime engine status honestly.

### Requirement 3: Ergonomic Fitts's Law Controls & Live Ed25519 Tamper Proof (`REQ-UI-03`)
- **User Story**: As a security reviewer, I want full-sized (`>=36px`) text-labeled action buttons and an interactive 1-byte tamper button that proves `Ed25519` signature verification is mathematically live.
- **Acceptance Criteria**:
  1. `REQ-UI-03`: WHEN the user clicks `#btn-tamper-receipt`, THE SYSTEM SHALL mutate the signed receipt payload and verify it against `/api/verify-receipt`, flipping the status badge from `ED25519 SIGNATURE VALID` to `TAMPER DETECTED — SIGNATURE INVALID`.
