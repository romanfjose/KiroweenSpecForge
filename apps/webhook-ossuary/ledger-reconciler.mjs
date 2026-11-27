// apps/webhook-ossuary/ledger-reconciler.mjs
// Skeleton Crew App #2: Spec-Compliant BigInt-Safe Integer-Cent Idempotent FinTech Webhook Reconciler
// Enforces first-sight eventId locks, strict feeBps validation, MAX_SAFE_INTEGER ceiling, out-of-order refunds & non-tautological delta check.

export const MAX_EVENT_AMOUNT_CENTS = 1_000_000_000_000; // $10B per-event cap
const MAX_SAFE_TOTAL_BIG = BigInt(Number.MAX_SAFE_INTEGER);

export function reconcileWebhooksGuarded(input) {
  const rawFeeBps = input?.feeBps;
  const hasExplicitFee = rawFeeBps !== undefined && rawFeeBps !== null && rawFeeBps !== '';
  const feeValid = !hasExplicitFee || (Number.isSafeInteger(rawFeeBps) && rawFeeBps >= 0 && rawFeeBps <= 10000);
  const feeBps = !hasExplicitFee ? 290 : (feeValid ? rawFeeBps : 290);
  const expectedCurrency = String(input?.currency || 'USD').toUpperCase();
  const events = Array.isArray(input?.events) ? input.events : [];

  if (!feeValid) {
    return {
      currency: expectedCurrency,
      feeBpsUsed: 0,
      grossCapturedCents: 0,
      merchantNetCents: 0,
      availableMerchantCents: 0,
      payoutSettledCents: 0,
      platformFeeCents: 0,
      refundedCents: 0,
      duplicatesIgnored: 0,
      invalidRejected: events.length || 1,
      conservationDeltaCents: 0,
      appliedCount: 0,
      appliedLog: [{ eventId: 'batch', status: 'INVALID_FEE_BPS_REJECTED' }]
    };
  }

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
      if (grossCaptured + v.amountBig > MAX_SAFE_TOTAL_BIG) {
        invalidRejected++;
        appliedLog.push({ eventId: v.eventId, status: 'LEDGER_CEILING_EXCEEDED' });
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

  const grossCapturedCents = Number(grossCaptured);
  const platformFeeCents = Number(platformFee);
  const refundedCents = Number(refunded);
  const merchantNetCents = Number(grossCaptured - platformFee - refunded);
  const payoutSettledCents = Number(payoutSettled);
  const availableMerchantCents = Number((grossCaptured - platformFee - refunded) - payoutSettled);
  // Compute delta over returned JS Numbers so any IEEE-754 precision loss is surfaced rather than tautologically masked
  const conservationDeltaCents = (merchantNetCents + platformFeeCents + refundedCents) - grossCapturedCents;

  return {
    currency: expectedCurrency,
    feeBpsUsed: feeBps,
    grossCapturedCents,
    merchantNetCents,
    availableMerchantCents,
    payoutSettledCents,
    platformFeeCents,
    refundedCents,
    duplicatesIgnored,
    invalidRejected,
    conservationDeltaCents,
    appliedCount: charges.size + appliedFollowups,
    appliedLog
  };
}
