# Implementation Plan — `webhook-ossuary`

- [x] 3.1 Implement `BigInt` double-entry idempotent webhook reconciler with out-of-order refund & payout handling in `apps/webhook-ossuary/ledger-reconciler.mjs`.
- [x] 3.2 Implement float/replay drifted mutant in `apps/webhook-ossuary/ledger-mutants.mjs` and independent capture+refund oracle `P1..P4` adapter in `apps/webhook-ossuary/ledger-adapter.mjs`.
- [x] 3.3 Build standalone `100vh` FinTech Ledger Terminal (`public/apps/webhook-ossuary/index.html`, `ossuary-terminal.js`) wired to `POST /api/apps/webhook-ossuary/reconcile`.
