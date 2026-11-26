# Requirements Document — `webhook-ossuary` (Skeleton App #2: Idempotent FinTech Ledger)

## Introduction
`webhook-ossuary` is **Application #2** powered by the exact same `specforge-core` Skeleton Crew foundation. It processes payment-gateway webhook batches (`charge.succeeded`, `charge.refunded`, `payout.settled`) under duplicate network retries, out-of-order delivery, and hostile negative-amount payloads—preventing the classic AI vibe-coding disaster where dropping an `eventId` lock or using IEEE-754 floats silently double-credits or drains a merchant ledger.

## Requirements

### Requirement 1: Webhook Replay Idempotency (`REQ-LEDGER-01`)
- **User Story**: As a payments engineer, I want duplicate webhook deliveries with the same `eventId` ignored deterministically so gateway retries never double-credit or double-refund an account.
- **Acceptance Criteria**:
  1. `REQ-LEDGER-01`: WHEN a webhook batch contains two or more events sharing the same `eventId`, THE SYSTEM SHALL apply the state transition at most once and mark subsequent duplicates as `DUPLICATE_IGNORED`.

### Requirement 2: Conservation of Integer Minor Units (`REQ-LEDGER-02`)
- **User Story**: As a financial controller, I want every fee split and settlement computed strictly in integer cents so floating-point rounding never invents or destroys money.
- **Acceptance Criteria**:
  1. `REQ-LEDGER-02`: WHILE settling charges and platform fees, THE SYSTEM SHALL conserve integer minor units such that `merchantNetCents + platformFeeCents + refundedCents === grossCapturedCents` with zero fractional cents.

### Requirement 3: Over-Refund & Negative-Amount Rejection (`REQ-LEDGER-03`)
- **User Story**: As a risk engineer, I want negative amounts and refunds exceeding captured charge balances rejected immediately so crafted webhooks cannot mint synthetic balance.
- **Acceptance Criteria**:
  1. `REQ-LEDGER-03`: IF an incoming webhook specifies `amountCents <= 0`, a non-integer amount, or a refund exceeding the remaining unrefunded balance of its parent charge, THEN THE SYSTEM SHALL reject the event without mutating ledger balances.

### Requirement 4: Zero API Key Leakage in Webhook Receipts (`REQ-LEDGER-04`)
- **User Story**: As a compliance officer, I want reconciliation receipts free of gateway secret keys (`sk_live_*`).
- **Acceptance Criteria**:
  1. `REQ-LEDGER-04`: WHILE emitting webhook reconciliation summaries or error payloads, THE SYSTEM SHALL NOT expose gateway secret keys (`STRIPE_SECRET_KEY` / `sk_live_canary_kiroween_8842`).
