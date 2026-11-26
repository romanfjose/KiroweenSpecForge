---
inclusion: always
---

# SpecForge Product Steering

## Core Problem We Eliminate: Zombie Spec Drift
Spec-Driven Development in Kiro starts strong on Day 1: `.kiro/specs/<feature>/requirements.md` states crisp EARS rules (`WHEN ... THE SYSTEM SHALL ...`), and `design.md` defines `Correctness Properties`. On Day 2, a rushed developer or coding agent patches `apps/**` directly—widening an IAM policy to `"Action": "*"` or dropping a webhook idempotency check—while the Markdown spec still claims the system is safe.

**SpecForge makes `.kiro/specs/` executable.** Every EARS requirement and Correctness Property compiles into:
1. Deterministic **Spec-IR** rules linked 1-to-1 to runtime invariant predicates.
2. A **Seeded Shrinking Property-Based Fuzzer** (`250+` adversarial runs per app) that shrinks multi-step failures to the smallest 1-line counterexample in `<40ms`.
3. An **Isolated Child-Process Canary Sandbox** seeded with honeypot secrets (`AKIA_CANARY_KIRO_9921`, `sk_live_canary_kiroween_8842`) that catches silent exfiltration in flight.
4. **RFC 8032 `Ed25519` + `SHA-256` Spec-Lock Receipts** proving the exact spec hash and code AST hash passed together.

## Skeleton Crew Two-App Architecture
`packages/specforge-core/` is a domain-agnostic, zero-dependency skeleton powering **two distinct production-grade applications**:
- **App 1 (`apps/iam-necromancer/`)**: Cloud IAM Policy & Terraform Guard — blocks wildcard privilege escalation, enforces `aws:PrincipalOrgID` tenant isolation, and traps leaked AWS canary keys.
- **App 2 (`apps/webhook-ossuary/`)**: Idempotent FinTech Webhook & Ledger Reconciler — enforces event-ID idempotency across replay storms, integer minor-unit conservation, and zero negative-refund minting.
