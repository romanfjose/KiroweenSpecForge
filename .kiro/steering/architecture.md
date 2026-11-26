---
inclusion: always
---

# SpecForge Architecture & Engineering Standards

## Structural Rules
1. **Pure Skeleton Boundary (`packages/specforge-core/`)**:
   - `packages/specforge-core/src/` MUST remain 100% domain-agnostic and zero-dependency (Node.js built-ins only: `node:fs`, `node:path`, `node:crypto`, `node:child_process`, and network sinkhole interceptors).
   - Core modules MUST NEVER import from or hardcode strings referencing `apps/iam-necromancer` or `apps/webhook-ossuary`. Contract tests enforce this boundary on every run.
2. **Spec-First Workflow**:
   - Any behavioral change starts in `.kiro/specs/<spec-id>/requirements.md` (EARS syntax) and `.kiro/specs/<spec-id>/design.md` (`Correctness Properties`), followed by `node cli.mjs compile` and `node cli.mjs verify`.
3. **File Hygiene & Failure Honesty**:
   - Every source module MUST stay well under `600` lines (`target <= 350` lines) with single responsibility.
   - Empty `catch {}` blocks are strictly forbidden. Every catch block must either propagate structured diagnostics or record explicit fallback reasons.
   - Never display a fake `"LIVE CLOUD"` badge when optional LLM credentials (`SPECFORGE_LLM_API_KEY`) are absent; report `DETERMINISTIC ENGINE · VERIFIED` honestly.
4. **Cockpit UX Standards (`public/`)**:
   - Fit `1440x900` (`100vh`) with zero outer document scroll overflow (`scrollHeight <= 900`) and zero `.scrollIntoView()` calls.
   - Support both `data-theme="warm"` (Warm Sandstone default) and `data-theme="dark"` (Obsidian Spectral Dark) via `#btn-theme-toggle`.
   - Every interactive control must have `min-height: 36px` and explicit text labels.
