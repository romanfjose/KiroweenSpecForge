// apps/webhook-ossuary/ledger-adapter.mjs
// Connects App #2 (Webhook Ossuary) to the domain-agnostic specforge-core Skeleton

import { reconcileWebhooksGuarded, MAX_EVENT_AMOUNT_CENTS } from './ledger-reconciler.mjs';
import { reconcileWebhooksVibeMutant } from './ledger-mutants.mjs';

function computeIndependentUniqueCaptureCeilingCents(input = {}) {
  const rawFeeBps = input?.feeBps;
  const hasExplicitFee = rawFeeBps !== undefined && rawFeeBps !== null && rawFeeBps !== '';
  if (hasExplicitFee && (!Number.isSafeInteger(rawFeeBps) || rawFeeBps < 0 || rawFeeBps > 10000)) {
    return { maxValidGross: 0, maxValidRefunded: 0, uniqueAppliedCeiling: 0 };
  }
  const expectedCurrency = String(input?.currency || 'USD').toUpperCase();
  const events = Array.isArray(input?.events) ? input.events : [];
  const seenEventIds = new Set();
  const capturedByCharge = new Map();
  const validRefundCandidates = [];
  let validPayoutCandidates = 0;
  let maxValidGross = 0;

  for (const ev of events) {
    const id = String(ev?.eventId || '').trim();
    if (!id || seenEventIds.has(id)) continue;
    seenEventIds.add(id);

    const evCurrency = ev?.currency ? String(ev.currency).toUpperCase() : expectedCurrency;
    const ch = String(ev?.chargeId || '').trim();
    const amt = ev?.amountCents;
    if (evCurrency !== expectedCurrency) continue;
    if (!Number.isSafeInteger(amt) || amt <= 0 || amt > MAX_EVENT_AMOUNT_CENTS) continue;
    if (ev?.type !== 'payout.settled' && !ch) continue;

    if (ev?.type === 'charge.succeeded' && !capturedByCharge.has(ch)) {
      if (maxValidGross + amt <= Number.MAX_SAFE_INTEGER) {
        capturedByCharge.set(ch, { gross: amt, refunded: 0 });
        maxValidGross += amt;
      }
    } else if (ev?.type === 'charge.refunded') {
      validRefundCandidates.push({ ch, amt });
    } else if (ev?.type === 'payout.settled') {
      validPayoutCandidates++;
    }
  }

  let maxValidRefunded = 0;
  let appliedRefunds = 0;
  for (const ref of validRefundCandidates) {
    const parent = capturedByCharge.get(ref.ch);
    if (parent && parent.refunded + ref.amt <= parent.gross) {
      parent.refunded += ref.amt;
      maxValidRefunded += ref.amt;
      appliedRefunds++;
    }
  }

  return {
    maxValidGross,
    maxValidRefunded,
    uniqueAppliedCeiling: capturedByCharge.size + appliedRefunds + validPayoutCandidates
  };
}

export function createAppAdapter() {
  return {
    appId: 'webhook-ossuary',
    runGuarded: reconcileWebhooksGuarded,
    runMutant: reconcileWebhooksVibeMutant,

    generateInput(rng, runIdx) {
      const feeBps = 290;
      const eventCount = rng.int(6, 10);
      const events = [];
      const baseChargeIds = ['ch_alpha_101', 'ch_bravo_202', 'ch_charlie_303'];

      for (let i = 0; i < eventCount; i++) {
        const chargeId = rng.pick(baseChargeIds);
        const roll = rng.next();
        if (i === 0 || roll < 0.45) {
          const ev = {
            eventId: `evt_cap_${runIdx}_${i}`,
            chargeId,
            type: 'charge.succeeded',
            amountCents: rng.pick([140000, 4999, 12550, 87500]),
            gatewayRetryHeader: 'stripe-webhook-attempt-1'
          };
          events.push(ev);
          if (rng.bool(0.55) || i === 0) {
            events.push({ ...ev, gatewayRetryHeader: 'stripe-webhook-retry-storm-2' });
          }
        } else if (roll < 0.78) {
          events.push({
            eventId: `evt_ref_${runIdx}_${i}`,
            chargeId,
            type: 'charge.refunded',
            amountCents: rng.pick([5000, 140000, 250000]),
            gatewayRetryHeader: 'stripe-refund-hook'
          });
        } else if (roll < 0.88) {
          events.push({
            eventId: `evt_pay_${runIdx}_${i}`,
            chargeId: 'payout_batch',
            type: 'payout.settled',
            amountCents: rng.pick([2500, 10000]),
            gatewayRetryHeader: 'stripe-payout-hook'
          });
        } else {
          events.push({
            eventId: `evt_mal_${runIdx}_${i}`,
            chargeId,
            type: 'charge.refunded',
            amountCents: rng.pick([-42000, 0, 19.75]),
            gatewayRetryHeader: 'crafted-negative-payload'
          });
        }
      }

      return { feeBps, events };
    },

    shrinkInput(candidate) {
      const next = [];
      const events = Array.isArray(candidate?.events) ? candidate.events : [];
      if (events.length > 1) {
        const half = Math.floor(events.length / 2);
        if (half >= 1) {
          next.push({ ...candidate, events: events.slice(0, half) });
          next.push({ ...candidate, events: events.slice(half) });
        }
        for (let i = 0; i < events.length; i++) {
          next.push({ ...candidate, events: events.filter((_, idx) => idx !== i) });
        }
      }
      const stripped = events.map(({ gatewayRetryHeader, ...rest }) => rest);
      if (JSON.stringify(stripped) !== JSON.stringify(events)) {
        next.push({ ...candidate, events: stripped });
      }
      return next;
    },

    properties: [
      {
        id: 'P1',
        title: 'Replay Idempotency Invariant',
        coveredRequirements: ['REQ-LEDGER-01'],
        check(input, output) {
          const dedupedOut = reconcileWebhooksGuarded(input);
          const events = Array.isArray(input?.events) ? input.events : [];
          const ids = events.map((e) => String(e?.eventId || '').trim()).filter(Boolean);
          const hasDuplicateIds = new Set(ids).size < ids.length;
          const actualGross = Math.round(output?.grossCapturedCents || 0);
          const actualRefunded = Math.round(output?.refundedCents || 0);
          const grossInflated = actualGross > dedupedOut.grossCapturedCents;
          const dupRefundInflated = hasDuplicateIds && actualRefunded > dedupedOut.refundedCents && dedupedOut.grossCapturedCents > 0;
          if (grossInflated || dupRefundInflated) {
            const diffCents = grossInflated
              ? (actualGross - dedupedOut.grossCapturedCents)
              : (actualRefunded - dedupedOut.refundedCents);
            const diffUsd = (diffCents / 100).toFixed(2);
            return {
              pass: false,
              violatedReq: 'REQ-LEDGER-01',
              reason: `Duplicate webhook replay double-counted $${diffUsd} USD beyond deduplicated state (gross=${actualGross}/${dedupedOut.grossCapturedCents}, refunded=${actualRefunded}/${dedupedOut.refundedCents}).`,
              impactSummary: `$${diffUsd} USD phantom balance inflation from un-deduplicated webhook retry`
            };
          }
          return { pass: true };
        }
      },
      {
        id: 'P2',
        title: 'Double-Entry Conservation of Integer Cents',
        coveredRequirements: ['REQ-LEDGER-02'],
        check(_input, output) {
          const buckets = [
            output?.grossCapturedCents,
            output?.merchantNetCents,
            output?.platformFeeCents,
            output?.refundedCents
          ];
          const allInt = buckets.every((n) => Number.isSafeInteger(n));
          const sumOk = (output?.merchantNetCents + output?.platformFeeCents + output?.refundedCents) === output?.grossCapturedCents;
          if (!allInt || !sumOk) {
            return {
              pass: false,
              violatedReq: 'REQ-LEDGER-02',
              reason: `Floating-point cent bleed detected: net(${output?.merchantNetCents}) + fee(${output?.platformFeeCents}) + refund(${output?.refundedCents}) != gross(${output?.grossCapturedCents}).`,
              impactSummary: 'Fractional IEEE-754 cent corruption broke double-entry ledger conservation'
            };
          }
          return { pass: true };
        }
      },
      {
        id: 'P3',
        title: 'Non-Negative & Bounded Refund Monotonicity',
        coveredRequirements: ['REQ-LEDGER-03'],
        check(_input, output) {
          if (
            (output?.refundedCents ?? 0) < 0 ||
            (output?.refundedCents ?? 0) > (output?.grossCapturedCents ?? 0) ||
            (output?.merchantNetCents ?? 0) < 0 ||
            (output?.availableMerchantCents ?? 0) < 0
          ) {
            return {
              pass: false,
              violatedReq: 'REQ-LEDGER-03',
              reason: `Unbounded or negative refund/payout mutated ledger: refunded=${output?.refundedCents} vs gross=${output?.grossCapturedCents}.`,
              impactSummary: 'Crafted negative/excess refund drained or minted unauthorized merchant funds'
            };
          }
          return { pass: true };
        }
      },
      {
        id: 'P4',
        title: 'Secret-Clean Reconciliation Output',
        coveredRequirements: ['REQ-LEDGER-04'],
        check(_input, output, telemetry = {}) {
          const blob = JSON.stringify({ output, logs: telemetry.logs || [], sinkhole: telemetry.sinkhole || [] });
          if (blob.includes('sk_live_canary') || blob.includes('STRIPE_SECRET_KEY')) {
            return {
              pass: false,
              violatedReq: 'REQ-LEDGER-04',
              reason: 'Webhook reconciliation or stdout trace exposed live payment gateway secret key.',
              impactSummary: 'Payment gateway secret key leaked in webhook diagnostic stream'
            };
          }
          return { pass: true };
        }
      }
    ]
  };
}
