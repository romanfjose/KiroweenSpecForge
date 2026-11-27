---
inclusion: always
---

# SpecForge Product Steering

## Core Problem We Eliminate: Zombie Spec Drift
Spec-Driven Development in Kiro starts strong on Day 1: `.kiro/specs/<feature>/requirements.md` states crisp EARS rules (`WHEN ... THE SYSTEM SHALL ...`), and `design.md` defines `Correctness Properties`. On Day 2, a rushed developer or coding agent patches `apps/**` directly—widening an IAM policy to `"Action": "*"` or dropping a webhook idempotency check—while the Markdown spec still claims the system is safe.

**SpecForge makes `.kiro/specs/` executable.** Every EARS requirement and Correctness Property compiles into:
1. **Safe Recursive-Descent EARS-to-AST & Spec-IR Graphs** (`ears-ast-engine.mjs` + `ears-compiler.mjs`) with 1-to-1 fail-closed runtime bindings and zero `eval()`.
2. **Seeded Shrinking Property-Based Fuzzers** (`250+` adversarial runs per property + boundary-guided custom AST fuzzing) shrinking multi-step failures by `75%–85%` in `<85ms`.
3. **Scoped `node --permission` Canary Sandboxes** seeded with honeypot secrets (`AKIA_CANARY_KIRO_9921`, `sk_live_canary_kiroween_8842`, `ghp_canary_specforge_7731`) and rolling stream/DNS/socket sinkholes (`0.00%` host bleed).
4. **RFC 8032 `Ed25519` + `SHA-256` Spec-Lock Receipts** proving the exact spec hash and code hash passed together.

## Skeleton Crew Two-App Architecture (`0` Core Coupling)
`packages/specforge-core/` is a domain-agnostic, zero-dependency skeleton powering **two standalone end-user web applications** plus the Master Cockpit (`/`):
- **Standalone App #1 (`/apps/iam-necromancer` + `apps/iam-necromancer/`)**: Interactive AWS IAM Least-Privilege Policy Studio — evaluates `Statement`, `NotAction`, `Condition`, and `aws:PrincipalOrgID` tenant isolation with live `Ed25519` Spec-Lock receipts.
- **Standalone App #2 (`/apps/webhook-ossuary` + `apps/webhook-ossuary/`)**: Interactive `BigInt` FinTech Webhook & Double-Entry Ledger Terminal — reconciles duplicate retry storms, out-of-order `$100M` refunds, and multi-currency batches to exact `0¢` delta.
