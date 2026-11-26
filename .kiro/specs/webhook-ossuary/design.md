# Design Document — `webhook-ossuary` (Skeleton App #2)

## Overview
`apps/webhook-ossuary/` demonstrates true **Skeleton Crew** reuse: a completely different domain (stateful double-entry FinTech ledger reconciliation vs. stateless Cloud IAM AST evaluation) running on `packages/specforge-core/` with **0 lines changed** in the core engine.

## Architecture
- `apps/webhook-ossuary/ledger-reconciler.mjs`: Integer-cent double-entry webhook state machine enforcing `seenEventIds`, per-charge refund caps, and conservation laws.
- `apps/webhook-ossuary/ledger-mutants.mjs`: Authentic "Fast Async Optimization" drifted mutant (`reconcileWebhooksVibeMutant`) that skips `seenEventIds` lookup, uses float fee math (`amount * 0.029`), and allows negative refund values.
- `apps/webhook-ossuary/ledger-adapter.mjs`: Supplies event-batch generators, sequence-slicing shrinkers (shrinking a 9-event storm down to the minimal 2-event replay failure), and Correctness Properties `P1–P4`.

## Correctness Properties
- **P1 (`Replay Idempotency Invariant` — covers `REQ-LEDGER-01`)**: Replaying any subset of events in a batch `k >= 2` times produces the exact same final `merchantNetCents`, `platformFeeCents`, and `refundedCents` as processing the deduplicated stream once.
- **P2 (`Double-Entry Conservation of Cents` — covers `REQ-LEDGER-02`)**: After any sequence of valid and invalid webhook events, all ledger buckets are safe integers satisfying `merchantNetCents + platformFeeCents + refundedCents === grossCapturedCents`.
- **P3 (`Non-Negative & Bounded Refund Monotonicity` — covers `REQ-LEDGER-03`)**: No sequence of `charge.refunded` or malformed negative-amount events can cause `refundedCents > grossCapturedCents` or `merchantNetCents < 0`.
- **P4 (`Secret-Clean Reconciliation Output` — covers `REQ-LEDGER-04`)**: No serialized reconciliation state or error trace contains `sk_live_canary_kiroween_8842`.
