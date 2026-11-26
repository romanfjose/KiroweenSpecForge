// apps/webhook-ossuary/ledger-reconciler.mjs
// Skeleton Crew App #2: Spec-Compliant BigInt-Safe Integer-Cent Idempotent FinTech Webhook Reconciler
// Handles first-sight eventId replay locks, out-of-order refunds, payout.settled events, currency guards, and $100M+ BigInt fee math.

export const MAX_EVENT_AMOUNT_CENTS = 1_000_000_000_000; // $10B per-event cap preventing Number.MAX_SAFE_INTEGER overflow

export function reconcileWebhooksGuarded(input) {
  const rawFeeBps = input?.feeBps;
  const feeBps = Number.isSafeInteger(rawFeeBps) && rawFeeBps >= 0 && rawFeeBps <= 10000
    ? rawFeeBps
    : 290;
  const expectedCurrency = String(input?.currency || 'USD').toUpperCase();
  const events = Array.isArray(input?.events) ? input.events : [];

  const seenEventIds = new Set();
  const charges = new Map();
  let grossCaptured = 0n;
  let platformFee = 0n;
  let refunded = 0n;
  let payoutSettled = 0n;
  let duplicatesIgnored = 0;
  let invalidRejected = 0;
  let appliedFollowups = 0;
  const appliedLog = [];
  const deferredFollowups = [];

  function validateAndLockEvent(ev) {
    const eventId = String(ev?.eventId || '').trim();
    const chargeId = String(ev?.chargeId || '').trim();
    const type = String(ev?.type || '').trim();
    const amountCents = ev?.amountCents;
    const evCurrency = ev?.currency ? String(ev.currency).toUpperCase() : expectedCurrency;

    if (!eventId) {
      invalidRejected++;
      appliedLog.push({ eventId: '', status: 'MISSING_EVENT_ID_REJECTED' });
      return null;
    }
    // REQ-LEDGER-01: Record seenEventIds immediately on first sight so any subsequent replay is deterministically ignored
    if (seenEventIds.has(eventId)) {
      duplicatesIgnored++;
      appliedLog.push({ eventId, status: 'DUPLICATE_IGNORED' });
      return null;
    }
    seenEventIds.add(eventId);

    if (evCurrency !== expectedCurrency) {
      invalidRejected++;
      appliedLog.push({ eventId, status: 'CURRENCY_MISMATCH_REJECTED' });
      return null;
    }
    if (!Number.isSafeInteger(amountCents) || amountCents <= 0 || amountCents > MAX_EVENT_AMOUNT_CENTS) {
      invalidRejected++;
      appliedLog.push({ eventId, status: 'INVALID_AMOUNT_REJECTED' });
      return null;
    }
    if (type !== 'payout.settled' && !chargeId) {
      invalidRejected++;
      appliedLog.push({ eventId, status: 'MISSING_CHARGE_ID_REJECTED' });
      return null;
    }
    return { eventId, chargeId, type, amountBig: BigInt(amountCents), amountCents };
  }

  for (const ev of events) {
    const v = validateAndLockEvent(ev);
    if (!v) continue;

    if (v.type === 'charge.succeeded') {
      if (charges.has(v.chargeId)) {
        duplicatesIgnored++;
        appliedLog.push({ eventId: v.eventId, status: 'CHARGE_ALREADY_CAPTURED' });
        continue;
      }
      const feeBig = (v.amountBig * BigInt(feeBps)) / 10000n;
      charges.set(v.chargeId, { gross: v.amountBig, fee: feeBig, refunded: 0n, feeReversed: 0n });
      grossCaptured += v.amountBig;
      platformFee += feeBig;
      appliedLog.push({ eventId: v.eventId, status: 'CAPTURED', amountCents: v.amountCents, feeCents: Number(feeBig) });
    } else if (v.type === 'charge.refunded' || v.type === 'payout.settled') {
      deferredFollowups.push(v);
    } else {
      invalidRejected++;
      appliedLog.push({ eventId: v.eventId, status: 'UNKNOWN_EVENT_REJECTED' });
    }
  }

  const refunds = deferredFollowups.filter((x) => x.type === 'charge.refunded');
  const payouts = deferredFollowups.filter((x) => x.type === 'payout.settled');

  for (const v of refunds) {
    const parent = charges.get(v.chargeId);
    if (!parent || parent.refunded + v.amountBig > parent.gross) {
      invalidRejected++;
      appliedLog.push({ eventId: v.eventId, status: 'OVER_REFUND_REJECTED' });
      continue;
    }
    appliedFollowups++;
    const newRefundTotal = parent.refunded + v.amountBig;
    const targetFeeReversed = newRefundTotal === parent.gross
      ? parent.fee
      : (parent.fee * newRefundTotal) / parent.gross;
    const deltaFeeReverse = targetFeeReversed - parent.feeReversed;

    parent.refunded = newRefundTotal;
    parent.feeReversed = targetFeeReversed;
    refunded += v.amountBig;
    platformFee -= deltaFeeReverse;
    appliedLog.push({ eventId: v.eventId, status: 'REFUNDED', amountCents: v.amountCents, feeReversedCents: Number(deltaFeeReverse) });
  }

  for (const v of payouts) {
    const currentAvailableNet = grossCaptured - platformFee - refunded - payoutSettled;
    if (v.amountBig > currentAvailableNet) {
      invalidRejected++;
      appliedLog.push({ eventId: v.eventId, status: 'OVER_PAYOUT_REJECTED' });
      continue;
    }
    appliedFollowups++;
    payoutSettled += v.amountBig;
    appliedLog.push({ eventId: v.eventId, status: 'PAYOUT_SETTLED', amountCents: v.amountCents });
  }

  const merchantNetBig = grossCaptured - platformFee - refunded;
  const availableMerchantBig = merchantNetBig - payoutSettled;

  return {
    currency: expectedCurrency,
    feeBpsUsed: feeBps,
    grossCapturedCents: Number(grossCaptured),
    merchantNetCents: Number(merchantNetBig),
    availableMerchantCents: Number(availableMerchantBig),
    payoutSettledCents: Number(payoutSettled),
    platformFeeCents: Number(platformFee),
    refundedCents: Number(refunded),
    duplicatesIgnored,
    invalidRejected,
    conservationDeltaCents: Number((merchantNetBig + platformFee + refunded) - grossCaptured),
    appliedCount: charges.size + appliedFollowups,
    appliedLog
  };
}
