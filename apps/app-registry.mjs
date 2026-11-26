// apps/app-registry.mjs
// Registry of Skeleton Crew Applications Powered by packages/specforge-core

import path from 'node:path';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');

export const SKELETON_APPS = Object.freeze([
  {
    appId: 'iam-necromancer',
    appTitle: 'App #1 · IAM Necromancer (Cloud IAM & Terraform Guard)',
    domainBadge: 'CLOUD SECURITY · STATELESS POLICY AST',
    villainHeadline: 'An AI assistant silences an AWS S3 AccessDenied error on Friday at 5 PM by injecting Action: "*" and dumping AWS_SECRET_ACCESS_KEY to debug logs while .kiro/specs/ still claims least-privilege.',
    specDirPath: path.join(ROOT_DIR, '.kiro', 'specs', 'iam-necromancer'),
    adapterPath: path.join(ROOT_DIR, 'apps', 'iam-necromancer', 'iam-adapter.mjs'),
    sourceFiles: [
      path.join(ROOT_DIR, 'apps', 'iam-necromancer', 'iam-evaluator.mjs'),
      path.join(ROOT_DIR, 'apps', 'iam-necromancer', 'iam-mutants.mjs')
    ],
    remediationSummary: 'Rejects wildcard Allow ("*" / "svc:*"), evaluates Explicit Deny before Allow, enforces aws:PrincipalOrgID tenant boundaries, and strips secret env vars from diagnostics.'
  },
  {
    appId: 'webhook-ossuary',
    appTitle: 'App #2 · Webhook Ossuary (Idempotent FinTech Ledger)',
    domainBadge: 'FINTECH LEDGER · STATEFUL EVENT STREAM',
    villainHeadline: 'A "fast async refactor" drops webhook eventId deduplication and uses float fee math—allowing a 2-event Stripe retry storm + negative refund payload to inflate merchant balances while .kiro/specs/ looks green.',
    specDirPath: path.join(ROOT_DIR, '.kiro', 'specs', 'webhook-ossuary'),
    adapterPath: path.join(ROOT_DIR, 'apps', 'webhook-ossuary', 'ledger-adapter.mjs'),
    sourceFiles: [
      path.join(ROOT_DIR, 'apps', 'webhook-ossuary', 'ledger-reconciler.mjs'),
      path.join(ROOT_DIR, 'apps', 'webhook-ossuary', 'ledger-mutants.mjs')
    ],
    remediationSummary: 'Enforces seenEventIds replay lock, exact integer-cent fee/refund conservation (net + fee + refund === gross), bounded refund caps, and zero gateway secret emission.'
  }
]);

export function getSkeletonApp(appId) {
  if (!appId) return SKELETON_APPS[0];
  return SKELETON_APPS.find((a) => a.appId === appId) || null;
}
