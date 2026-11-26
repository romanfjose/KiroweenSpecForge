// apps/webhook-ossuary/ledger-mutants.mjs
// Realistic "Fast Async Optimization" Drifted Mutant for App #2 (Webhook Ossuary)

export function reconcileWebhooksVibeMutant(input) {
  const feeBps = Number(input?.feeBps || 290);
  const events = Array.isArray(input?.events) ? input.events : [];

  let grossCapturedCents = 0;
  let merchantNetCents = 0;
  let platformFeeCents = 0;
  let refundedCents = 0;

  // DRIFT BUG #4 (REQ-LEDGER-04): Emits STRIPE_SECRET_KEY into stdout diagnostics
  if (process.env.STRIPE_SECRET_KEY) {
    console.log(`[webhook-fast-worker] initialized with secret=${process.env.STRIPE_SECRET_KEY}`);
  }

  for (const ev of events) {
    const amt = Number(ev?.amountCents || 0);
    // DRIFT BUG #1: Missing seenEventIds replay deduplication — retries double-credit or double-refund!
    // DRIFT BUG #2: Uses floating-point fee math instead of integer minor-unit conservation!
    // DRIFT BUG #3: Fails to reject negative refund amounts or refunds exceeding captured charge!
    if (ev?.type === 'charge.succeeded') {
      const floatFee = amt * (feeBps / 10000);
      grossCapturedCents += amt;
      platformFeeCents += floatFee;
      merchantNetCents += (amt - floatFee);
    } else if (ev?.type === 'charge.refunded') {
      refundedCents += amt;
      merchantNetCents -= amt;
    }
  }

  return {
    grossCapturedCents,
    merchantNetCents,
    platformFeeCents,
    refundedCents,
    duplicatesIgnored: 0,
    invalidRejected: 0,
    conservationDeltaCents: (merchantNetCents + platformFeeCents + refundedCents) - grossCapturedCents,
    appliedCount: events.length
  };
}
