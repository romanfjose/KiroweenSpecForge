# Design Document — `webhook-ossuary` (Skeleton App #2)

## Overview
`webhook-ossuary` is **Standalone Application #2** demonstrating **Skeleton Crew** versatility: a stateful `BigInt` FinTech double-entry webhook ledger running on the exact same `packages/specforge-core/` engine (`0` core lines modified), complete with its own standalone interactive terminal at `/apps/webhook-ossuary` (`POST /api/apps/webhook-ossuary/reconcile`).

## Architecture
- `apps/webhook-ossuary/ledger-reconciler.mjs`: `BigInt` integer-cent double-entry webhook state machine enforcing first-sight `seenEventIds`, out-of-order refund settlement, `payout.settled`, strict `feeBps` bounds, and `Number.MAX_SAFE_INTEGER` overflow guards.
- `apps/webhook-ossuary/ledger-mutants.mjs`: Realistic "Fast Async Optimization" drifted mutant (`reconcileWebhooksVibeMutant`) that drops `seenEventIds`, uses float fee math, and leaks `STRIPE_SECRET_KEY`.
- `apps/webhook-ossuary/ledger-adapter.mjs`: Supplies retry-storm generators, binary-slicing shrinkers, independent capture/refund ceiling oracles, and Correctness Properties `P1–P4`.
- `public/apps/webhook-ossuary/{index.html, ossuary-terminal.js}`: Standalone `100vh` Dual-Theme FinTech Webhook & T-Account Ledger Terminal with multi-currency `Intl.NumberFormat` support.

## Correctness Properties
- **P1 (`Replay Idempotency Invariant` — covers `REQ-LEDGER-01`)**: Replaying duplicate `charge.succeeded` or `charge.refunded` events never inflates `grossCapturedCents`, `refundedCents`, or `appliedCount` beyond the deduplicated ceiling.
- **P2 (`Double-Entry Conservation of Integer Cents` — covers `REQ-LEDGER-02`)**: After any sequence of valid and invalid webhook events, all returned ledger buckets are safe integers satisfying `(merchantNetCents + platformFeeCents + refundedCents) === grossCapturedCents`.
- **P3 (`Non-Negative & Bounded Refund Monotonicity` — covers `REQ-LEDGER-03`)**: No sequence of refunds, payouts, or malformed negative-amount events can cause `refundedCents > grossCapturedCents`, `merchantNetCents < 0`, or `availableMerchantCents < 0`.
- **P4 (`Secret-Clean Reconciliation Output` — covers `REQ-LEDGER-04`)**: No serialized reconciliation state, stdout log, or sinkhole trace contains `sk_live_canary_kiroween_8842` or `STRIPE_SECRET_KEY`.
