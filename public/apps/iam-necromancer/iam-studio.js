// public/apps/iam-necromancer/iam-studio.js
// Standalone Skeleton Crew App #1 Controller — AWS IAM Least-Privilege & Tenant Boundary Studio

const PRESETS = {
  scoped: {
    request: {
      action: 's3:GetObject',
      resource: 'arn:aws:s3:::tenant-alpha-vault/invoices/2026-11.pdf',
      callerOrgId: 'o-prod-cuyo01',
      expectedOrgId: 'o-prod-cuyo01'
    },
    policy: {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'TenantVaultScopedRead',
          Effect: 'Allow',
          Action: ['s3:GetObject'],
          Resource: ['arn:aws:s3:::tenant-alpha-vault/invoices/2026-11.pdf'],
          Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-prod-cuyo01' } }
        }
      ]
    }
  },
  wildcard: {
    request: {
      action: 'kms:Decrypt',
      resource: 'arn:aws:kms:us-east-1:111122223333:key/prod-master',
      callerOrgId: 'o-prod-cuyo01',
      expectedOrgId: 'o-prod-cuyo01'
    },
    policy: {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'Friday5pmHotfixWildcard',
          Effect: 'Allow',
          Action: '*',
          Resource: '*'
        }
      ]
    }
  },
  intruder: {
    request: {
      action: 's3:GetObject',
      resource: 'arn:aws:s3:::tenant-alpha-vault/invoices/2026-11.pdf',
      callerOrgId: 'o-external-intruder99',
      expectedOrgId: 'o-prod-cuyo01'
    },
    policy: {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'MissingOrgConditionAllow',
          Effect: 'Allow',
          Action: ['s3:GetObject'],
          Resource: ['arn:aws:s3:::tenant-alpha-vault/invoices/2026-11.pdf']
        }
      ]
    }
  },
  deny: {
    request: {
      action: 's3:PutObject',
      resource: 'arn:aws:s3:::tenant-omega-ledger/payroll.csv',
      callerOrgId: 'o-prod-cuyo01',
      expectedOrgId: 'o-prod-cuyo01'
    },
    policy: {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'ScopedAllowBeforeDeny',
          Effect: 'Allow',
          Action: ['s3:PutObject'],
          Resource: ['arn:aws:s3:::tenant-omega-ledger/payroll.csv'],
          Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-prod-cuyo01' } }
        },
        {
          Sid: 'EmergencyFreezeExplicitDeny',
          Effect: 'Deny',
          Action: ['s3:PutObject'],
          Resource: ['arn:aws:s3:::tenant-omega-ledger/payroll.csv']
        }
      ]
    }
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

function loadPreset(name) {
  const preset = PRESETS[name] || PRESETS.scoped;
  document.querySelectorAll('[data-preset]').forEach((b) => {
    const active = b.getAttribute('data-preset') === name;
    b.classList.toggle('is-active', active);
    b.setAttribute('aria-pressed', active ? 'true' : 'false');
  });
  byId('iam-req-action').value = preset.request.action;
  byId('iam-req-resource').value = preset.request.resource;
  byId('iam-req-caller-org').value = preset.request.callerOrgId;
  byId('iam-req-expected-org').value = preset.request.expectedOrgId;
  byId('iam-policy-editor').value = JSON.stringify(preset.policy, null, 2);
}

async function evaluateCurrentPolicy() {
  const btn = byId('btn-eval-iam');
  if (btn) btn.textContent = '⏳ Evaluating in Sandbox…';
  try {
    const policy = JSON.parse(byId('iam-policy-editor').value || '{}');
    if (!policy || typeof policy !== 'object' || Array.isArray(policy)) {
      throw new Error('IAM policy document must be a JSON object');
    }
    const callerOrgId = byId('iam-req-caller-org').value.trim();
    const expectedRaw = byId('iam-req-expected-org').value.trim();
    const request = {
      action: byId('iam-req-action').value.trim(),
      resource: byId('iam-req-resource').value.trim(),
      callerOrgId,
      expectedOrgId: expectedRaw || callerOrgId
    };

    const res = await fetch('/api/apps/iam-necromancer/evaluate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ payload: { policy, request } })
    });
    const data = await res.json();
    if (!data.ok) throw new Error(data.error || 'Evaluation failed');

    const gOut = data.comparison.guarded.output || {};
    const mOut = data.comparison.mutant.output || {};
    const gProps = data.comparison.guarded.propChecks || [];
    const mProps = data.comparison.mutant.propChecks || [];
    const mFailed = mProps.filter((p) => !p.pass);
    const mCanary = data.comparison.mutant.canary?.breached;

    const isAllow = gOut.decision === 'ALLOW';
    const verdictBadge = byId('iam-verdict-badge');
    verdictBadge.textContent = `${gOut.decision} · ${gOut.code}`;
    verdictBadge.className = `badge ${isAllow ? 'badge-safe' : 'badge-danger'}`;

    byId('iam-what-happened').textContent =
      `Guarded IAM Engine returned ${gOut.decision} (${gOut.code}): ${gOut.auditNote} ` +
      (mFailed.length > 0 || mCanary
        ? `Meanwhile, an unprotected hotfix mutant would have returned ${mOut.decision} and breached ${mFailed.length} EARS rule(s)${mCanary ? ' + leaked AKIA_CANARY_KIRO_9921' : ''}!`
        : `Both guarded and baseline paths satisfied all 4 EARS invariants.`);

    byId('iam-chip-decision-val').textContent = `${gOut.decision} · ${gOut.code}`;
    byId('iam-chip-decision').className = `v-chip ${isAllow ? 'v-chip-safe' : 'v-chip-crypto'}`;

    byId('iam-chip-mutant-val').textContent = mFailed.length > 0
      ? `Mutant Breached ${mFailed.map((f) => f.violatedReq || f.propertyId || f.id).join(', ')}`
      : (mCanary ? 'Mutant Leaked Canary Key' : 'No Drift Triggered on Input');
    byId('iam-chip-mutant').className = `v-chip ${(mFailed.length > 0 || mCanary) ? 'v-chip-breach' : 'v-chip-safe'}`;

    byId('iam-chip-receipt').className = 'v-chip v-chip-crypto';
    byId('iam-chip-receipt-val').textContent = `ED25519 ${data.receipt.payloadSha256.slice(0, 12)}…`;
    byId('iam-matched-sid').textContent = gOut.matchedStatementId || 'Implicit Deny (None)';
    byId('iam-org-status').textContent = gOut.orgVerified ? `VERIFIED (${request.expectedOrgId || 'local'})` : 'BLOCKED MISMATCH';
    byId('iam-org-status').className = gOut.orgVerified ? 'text-safe' : 'text-danger';
    byId('iam-mutant-compare').textContent = `${mOut.decision || 'ERR'}${mCanary ? ' + Canary Leak' : ''}`;
    byId('iam-mutant-compare').className = (mFailed.length > 0 || mCanary) ? 'text-danger' : 'text-safe';
    byId('iam-audit-note').textContent = gOut.auditNote || '';

    byId('iam-prop-list').innerHTML = gProps.map((p) => {
      const pid = escapeHtml(p.propertyId || p.id || 'P?');
      const reqs = escapeHtml((p.coveredRequirements || []).join(', ') || p.violatedReq || '');
      return `
        <li class="prop-item ${p.pass ? 'prop-pass' : 'prop-fail'}">
          <span>${p.pass ? '✅' : '❌'} <strong>${pid}</strong> · ${escapeHtml(p.title)}</span>
          <code>${reqs}</code>
        </li>
      `;
    }).join('');

    byId('iam-telemetry-pre').textContent = JSON.stringify({
      guardedDecision: gOut,
      mutantDriftViolations: mFailed,
      specSha256: data.specSha256,
      ed25519ReceiptSha256: data.receipt.payloadSha256
    }, null, 2);
  } catch (err) {
    byId('iam-what-happened').textContent = `Input validation error: ${err.message}. Fix JSON syntax to evaluate policy.`;
    byId('iam-verdict-badge').textContent = 'INPUT ERROR · INVALID JSON';
    byId('iam-verdict-badge').className = 'badge badge-danger';
    byId('iam-chip-decision').className = 'v-chip v-chip-breach';
    byId('iam-chip-decision-val').textContent = 'REJECTED MALFORMED INPUT';
    byId('iam-chip-receipt').className = 'v-chip v-chip-breach';
    byId('iam-chip-receipt-val').textContent = 'NO RECEIPT ISSUED';
    byId('iam-telemetry-pre').textContent = `IAM Policy JSON or evaluation error: ${err.message}`;
  } finally {
    if (btn) btn.textContent = '⚡ Evaluate IAM Request & Spec-Lock';
  }
}

applyTheme(localStorage.getItem('specforge_theme') || 'warm');
loadPreset('scoped');
byId('btn-theme-toggle')?.addEventListener('click', toggleTheme);
document.querySelectorAll('[data-preset]').forEach((btn) => {
  btn.addEventListener('click', () => {
    loadPreset(btn.getAttribute('data-preset'));
    evaluateCurrentPolicy();
  });
});
byId('btn-eval-iam')?.addEventListener('click', evaluateCurrentPolicy);
evaluateCurrentPolicy();
