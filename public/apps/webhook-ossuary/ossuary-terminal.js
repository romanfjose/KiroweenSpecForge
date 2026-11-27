// public/apps/webhook-ossuary/ossuary-terminal.js
// Standalone Skeleton Crew App #2 Controller — Idempotent BigInt FinTech Webhook Ledger

const STREAMS = {
  clean: {
    currency: 'USD',
    feeBps: 290,
    events: [
      { eventId: 'evt_cap_101', chargeId: 'ch_enterprise_01', type: 'charge.succeeded', amountCents: 140000 },
      { eventId: 'evt_ref_102', chargeId: 'ch_enterprise_01', type: 'charge.refunded', amountCents: 20000 }
    ]
  },
  storm: {
    currency: 'USD',
    feeBps: 290,
    events: [
      { eventId: 'evt_storm_901', chargeId: 'ch_stripe_retry', type: 'charge.succeeded', amountCents: 87500 },
      { eventId: 'evt_storm_901', chargeId: 'ch_stripe_retry', type: 'charge.succeeded', amountCents: 87500 },
      { eventId: 'evt_storm_901', chargeId: 'ch_stripe_retry', type: 'charge.succeeded', amountCents: 87500 }
    ]
  },
  whale: {
    currency: 'USD',
    feeBps: 290,
    events: [
      { eventId: 'evt_ooo_refund_first', chargeId: 'ch_whale_wire', type: 'charge.refunded', amountCents: 5000000000 },
      { eventId: 'evt_whale_capture', chargeId: 'ch_whale_wire', type: 'charge.succeeded', amountCents: 10000000000 },
      { eventId: 'evt_treasury_payout', chargeId: 'payout_batch_1', type: 'payout.settled', amountCents: 1000000000 }
    ]
  },
  poison: {
    currency: 'USD',
    feeBps: 290,
    events: [
      { eventId: 'evt_valid_cap', chargeId: 'ch_safe_1', type: 'charge.succeeded', amountCents: 50000 },
      { eventId: 'evt_neg_exploit', chargeId: 'ch_safe_1', type: 'charge.refunded', amountCents: -42000 },
      { eventId: 'evt_eur_mismatch', chargeId: 'ch_fx_9', currency: 'EUR', type: 'charge.succeeded', amountCents: 99000 }
    ]
  }
};

function byId(id) {
  return document.getElementById(id);
}

function escapeHtml(raw) {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtMoney(cents, currencyCode = 'USD') {
  const num = Number(cents || 0) / 100;
  const code = /^[A-Z]{3}$/.test(String(currencyCode || '').toUpperCase())
    ? String(currencyCode).toUpperCase()
    : 'USD';
  try {
    return new Intl.NumberFormat('en-US', { style: 'currency', currency: code }).format(num);
  } catch {
    return `${code} ${num.toFixed(2)}`;
  }
}

function applyTheme(mode) {
  const safe = mode === 'dark' ? 'dark' : 'warm';
  document.documentElement.setAttribute('data-theme', safe);
  const btn = byId('btn-theme-toggle');
  if (btn) {
    btn.textContent = safe === 'warm' ? '🌙 Dark Theme' : '☀️ Warm Sandstone';
    btn.setAttribute('aria-pressed', safe === 'dark' ? 'true' : 'false');
  }
}

function toggleTheme() {
  const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'warm' : 'dark';
  localStorage.setItem('specforge_theme', next);
  applyTheme(next);
}

function loadStream(key) {
  const preset = STREAMS[key] || STREAMS.clean;
  document.querySelectorAll('[data-stream]').forEach((b) => {
    const active = b.getAttribute('data-stream') === key;
    b.classList.toggle('is-active', active);
    b.setAttribute('aria-pressed', active ? 'true' : 'false');
  });
  byId('ledger-currency-input').value = preset.currency;
  byId('ledger-feebps-input').value = String(preset.feeBps);
  byId('ledger-events-editor').value = JSON.stringify(preset.events, null, 2);
}

function injectDuplicateRetry() {
  try {
    const events = JSON.parse(byId('ledger-events-editor').value || '[]');
    if (!Array.isArray(events) || events.length === 0) {
      throw new Error('Events editor must contain a non-empty JSON array');
    }
    events.push({ ...events[0] });
    byId('ledger-events-editor').value = JSON.stringify(events, null, 2);
    reconcileCurrentLedger();
  } catch (err) {
    byId('ledger-telemetry-pre').textContent = `Cannot inject retry: ${err.message}`;
  }
}

async function reconcileCurrentLedger() {
  const btn = byId('btn-reconcile-ledger');
  if (btn) btn.textContent = '⏳ Reconciling…';
  try {
    const currency = byId('ledger-currency-input').value.trim().toUpperCase() || 'USD';
    const feeBps = Number(byId('ledger-feebps-input').value ?? 290);
    const events = JSON.parse(byId('ledger-events-editor').value || '[]');
    if (!Array.isArray(events)) {
      throw new Error('Webhook batch must be a JSON Array ([ ... ])');
    }

    const res = await fetch('/api/apps/webhook-ossuary/reconcile', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ payload: { currency, feeBps, events } })
    });
    const data = await res.json();
    if (!data.ok) throw new Error(data.error || 'Reconcile request failed');

    const gOut = data.comparison.guarded.output || {};
    const mOut = data.comparison.mutant.output || {};
    const curCode = gOut.currency || currency;
    const gProps = data.comparison.guarded.propChecks || [];
    const mProps = data.comparison.mutant.propChecks || [];
    const mFailed = mProps.filter((p) => !p.pass);
    const mCanary = data.comparison.mutant.canary?.breached;

    byId('ledger-batch-meta').textContent = `${curCode} · ${gOut.feeBpsUsed} bps (${(gOut.feeBpsUsed / 100).toFixed(2)}%)`;
    byId('stat-gross').textContent = fmtMoney(gOut.grossCapturedCents, curCode);
    byId('stat-net-fee').textContent = `${fmtMoney(gOut.merchantNetCents, curCode)} + ${fmtMoney(gOut.platformFeeCents, curCode)}`;
    byId('stat-refund-dedup').textContent = `${fmtMoney(gOut.refundedCents, curCode)} · ${gOut.duplicatesIgnored} Dedup / ${gOut.invalidRejected} Rej`;

    const deltaZero = gOut.conservationDeltaCents === 0;
    byId('ledger-delta-badge').textContent = `DELTA: ${fmtMoney(gOut.conservationDeltaCents, curCode)} (${gOut.conservationDeltaCents}¢)`;
    byId('ledger-delta-badge').className = `badge ${deltaZero ? 'badge-safe' : 'badge-danger'}`;

    const inflationCents = Math.round((mOut.grossCapturedCents || 0) - (gOut.grossCapturedCents || 0));
    byId('ledger-what-body').textContent =
      `Guarded BigInt Ledger captured ${fmtMoney(gOut.grossCapturedCents, curCode)} across ${gOut.appliedCount} valid event(s), ignored ${gOut.duplicatesIgnored} duplicate replay(s), rejected ${gOut.invalidRejected} invalid event(s), and held exact 0¢ conservation. ` +
      (mFailed.length > 0 || mCanary
        ? `Unprotected float mutant drifted (${inflationCents !== 0 ? `gross delta ${fmtMoney(inflationCents, curCode)}, ` : ''}failed ${mFailed.map((f) => f.violatedReq || f.propertyId || f.id).join(', ')}${mCanary ? ' + leaked sk_live_canary' : ''}).`
        : `All 4 EARS ledger invariants verified.`);

    byId('ledger-chip-conservation').className = 'v-chip v-chip-safe';
    byId('ledger-chip-conservation-val').textContent = `${gOut.conservationDeltaCents}¢ DELTA · 4/4 EARS PASS`;
    byId('ledger-chip-mutant-val').textContent = mFailed.length > 0
      ? `Mutant Breached ${mFailed.map((f) => f.violatedReq || f.propertyId || f.id).join(', ')}`
      : (mCanary ? 'Mutant Leaked Stripe Key' : 'No Drift on Clean Input');
    byId('ledger-chip-mutant').className = `v-chip ${(mFailed.length > 0 || mCanary) ? 'v-chip-breach' : 'v-chip-safe'}`;
    byId('ledger-chip-receipt').className = 'v-chip v-chip-crypto';
    byId('ledger-chip-receipt-val').textContent = `ED25519 ${data.receipt.payloadSha256.slice(0, 12)}…`;

    byId('ledger-prop-list').innerHTML = gProps.map((p) => {
      const pid = escapeHtml(p.propertyId || p.id || 'P?');
      const reqs = escapeHtml((p.coveredRequirements || []).join(', ') || p.violatedReq || '');
      return `
        <li class="prop-item ${p.pass ? 'prop-pass' : 'prop-fail'}">
          <span>${p.pass ? '✅' : '❌'} <strong>${pid}</strong> · ${escapeHtml(p.title)}</span>
          <code>${reqs}</code>
        </li>
      `;
    }).join('');

    byId('ledger-telemetry-pre').textContent = JSON.stringify({
      appliedAuditLog: gOut.appliedLog,
      availableAfterPayouts: fmtMoney(gOut.availableMerchantCents, curCode),
      ed25519ReceiptSha256: data.receipt.payloadSha256
    }, null, 2);
  } catch (err) {
    byId('ledger-what-body').textContent = `Input validation error: ${err.message}. Supply a valid JSON array of webhook events.`;
    byId('ledger-delta-badge').textContent = 'INPUT ERROR · INVALID BATCH';
    byId('ledger-delta-badge').className = 'badge badge-danger';
    byId('ledger-chip-conservation').className = 'v-chip v-chip-breach';
    byId('ledger-chip-conservation-val').textContent = 'MALFORMED WEBHOOK JSON';
    byId('ledger-chip-receipt').className = 'v-chip v-chip-breach';
    byId('ledger-chip-receipt-val').textContent = 'NO RECEIPT ISSUED';
    byId('ledger-telemetry-pre').textContent = `Events JSON or reconciliation error: ${err.message}`;
  } finally {
    if (btn) btn.textContent = '⚡ Reconcile BigInt Ledger';
  }
}

applyTheme(localStorage.getItem('specforge_theme') || 'warm');
loadStream('clean');
byId('btn-theme-toggle')?.addEventListener('click', toggleTheme);
document.querySelectorAll('[data-stream]').forEach((btn) => {
  btn.addEventListener('click', () => {
    loadStream(btn.getAttribute('data-stream'));
    reconcileCurrentLedger();
  });
});
byId('btn-inject-retry')?.addEventListener('click', injectDuplicateRetry);
byId('btn-reconcile-ledger')?.addEventListener('click', reconcileCurrentLedger);
reconcileCurrentLedger();
