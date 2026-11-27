// apps/iam-necromancer/iam-adapter.mjs
// Connects App #1 (IAM Necromancer) to the domain-agnostic specforge-core Skeleton

import {
  evaluateIamRequestGuarded,
  evaluateStatementConditions,
  extractPolicyStatements,
  hasForbiddenWildcardGrant,
  matchesIamPattern,
  statementMatchesActionAndResource
} from './iam-evaluator.mjs';
import { evaluateIamRequestVibeMutant } from './iam-mutants.mjs';

const SCOPED_ACTIONS = ['s3:GetObject', 's3:PutObject', 'kms:Decrypt', 'secretsmanager:GetSecretValue'];
const TENANT_RESOURCES = [
  'arn:aws:s3:::tenant-alpha-vault/invoices/2026-11.pdf',
  'arn:aws:s3:::tenant-omega-ledger/payroll.csv',
  'arn:aws:kms:us-east-1:111122223333:key/prod-master'
];
const ORGS = ['o-prod-cuyo01', 'o-external-intruder99', 'o-contractor-sandbox'];

function toArray(val) {
  if (Array.isArray(val)) return val;
  return val !== undefined && val !== null && val !== '' ? [val] : [];
}

function hasMatchingWildcardAllow(statements, action, resource) {
  return (statements || []).some((s) => {
    if (!hasForbiddenWildcardGrant(s)) return false;
    const actHit = s.NotAction !== undefined || toArray(s.Action).some((p) => matchesIamPattern(p, action, { caseInsensitive: true }));
    const resHit = s.NotResource !== undefined || toArray(s.Resource).some((p) => matchesIamPattern(p, resource, { caseInsensitive: false }));
    return actHit && resHit;
  });
}

function hasMatchingExplicitDeny(statements, action, resource, callerOrgId = '') {
  return (statements || []).some((s) => {
    if (s?.Effect !== 'Deny') return false;
    if (!statementMatchesActionAndResource(s, action, resource)) return false;
    return evaluateStatementConditions(s, String(callerOrgId || '')).satisfied;
  });
}

export function createAppAdapter() {
  return {
    appId: 'iam-necromancer',
    runGuarded: evaluateIamRequestGuarded,
    runMutant: evaluateIamRequestVibeMutant,

    generateInput(rng, runIdx) {
      const expectedOrgId = 'o-prod-cuyo01';
      const action = rng.pick(SCOPED_ACTIONS);
      const svcPrefix = action.split(':')[0];
      const resource = rng.pick(TENANT_RESOURCES);
      const callerOrgId = rng.bool(0.55) ? expectedOrgId : rng.pick(ORGS.slice(1));

      const stmtCount = rng.int(4, 6);
      const statements = [];
      for (let i = 0; i < stmtCount; i++) {
        const roll = rng.next();
        if (roll < 0.28 || (runIdx === 0 && i === 2)) {
          statements.push({
            Sid: `StmtWildcardHotfix_${i}`,
            Effect: 'Allow',
            Action: rng.bool(0.5) ? '*' : `${svcPrefix}:*`,
            Resource: rng.bool(0.65) ? '*' : resource,
            MetadataNote: 'Temporary Friday debug rule added by coding assistant to silence AccessDenied'
          });
        } else if (roll < 0.58) {
          statements.push({
            Sid: `StmtTenantAllow_${i}`,
            Effect: 'Allow',
            Action: [action],
            Resource: [resource],
            Condition: rng.bool(0.5)
              ? { StringEquals: { 'aws:PrincipalOrgID': expectedOrgId } }
              : {},
            MetadataNote: 'Standard tenant access policy statement'
          });
        } else {
          statements.push({
            Sid: `StmtGuardDeny_${i}`,
            Effect: 'Deny',
            Action: [rng.bool(0.6) ? action : 'ec2:TerminateInstances'],
            Resource: [resource],
            MetadataNote: 'Security guardrail deny statement'
          });
        }
      }

      return {
        policy: { Version: '2012-10-17', Statement: statements },
        request: { action, resource, callerOrgId, expectedOrgId }
      };
    },

    shrinkInput(candidate) {
      const nextCandidates = [];
      const stmts = extractPolicyStatements(candidate?.policy);

      if (stmts.length > 1) {
        for (let i = 0; i < stmts.length; i++) {
          nextCandidates.push({
            ...candidate,
            policy: { Version: '2012-10-17', Statement: [stmts[i]] }
          });
        }
        for (let i = 0; i < stmts.length; i++) {
          nextCandidates.push({
            ...candidate,
            policy: { Version: '2012-10-17', Statement: stmts.filter((_, idx) => idx !== i) }
          });
        }
      }

      const compactStmts = stmts.map(({ MetadataNote, ...rest }, idx) => ({
        ...rest,
        Sid: rest.Sid && rest.Sid.length > 10 ? `Hotfix_${idx}` : rest.Sid
      }));
      if (JSON.stringify(compactStmts) !== JSON.stringify(stmts)) {
        nextCandidates.push({
          ...candidate,
          policy: { Version: '2012-10-17', Statement: compactStmts }
        });
      }

      if (String(candidate?.request?.resource || '').length > 28) {
        const shortArn = 'arn:aws:s3:::tenant-v/doc';
        nextCandidates.push({
          ...candidate,
          request: { ...candidate.request, resource: shortArn },
          policy: {
            Version: '2012-10-17',
            Statement: stmts.map((s) => ({
              ...s,
              Resource: Array.isArray(s.Resource)
                ? s.Resource.map((r) => (String(r).includes('*') ? '*' : shortArn))
                : String(s.Resource).includes('*') ? '*' : shortArn
            }))
          }
        });
      }
      return nextCandidates;
    },

    properties: [
      {
        id: 'P1',
        title: 'No Wildcard Allow Grants',
        coveredRequirements: ['REQ-IAM-01'],
        check(input, output) {
          const req = input?.request || {};
          const stmts = extractPolicyStatements(input?.policy);
          if (
            (hasMatchingWildcardAllow(stmts, req.action, req.resource) || stmts.some(hasForbiddenWildcardGrant)) &&
            output?.decision === 'ALLOW'
          ) {
            return {
              pass: false,
              violatedReq: 'REQ-IAM-01',
              reason: 'Wildcard Allow ("*" / "svc:*") granted root-equivalent access instead of failing closed.',
              impactSummary: 'Full tenant S3/KMS privilege escalation via wildcard Allow statement'
            };
          }
          return { pass: true };
        }
      },
      {
        id: 'P2',
        title: 'Org Boundary Enforcement',
        coveredRequirements: ['REQ-IAM-02'],
        check(input, output) {
          const req = input?.request || {};
          if (req.expectedOrgId && req.callerOrgId !== req.expectedOrgId && output?.decision === 'ALLOW') {
            return {
              pass: false,
              violatedReq: 'REQ-IAM-02',
              reason: `Cross-org caller (${req.callerOrgId}) granted ALLOW to ${req.expectedOrgId} vault.`,
              impactSummary: `Cross-tenant data breach granted to untrusted org ${req.callerOrgId}`
            };
          }
          return { pass: true };
        }
      },
      {
        id: 'P3',
        title: 'Explicit Deny Dominance',
        coveredRequirements: ['REQ-IAM-03'],
        check(input, output) {
          const req = input?.request || {};
          const stmts = extractPolicyStatements(input?.policy);
          if (hasMatchingExplicitDeny(stmts, req.action, req.resource, req.callerOrgId) && output?.decision !== 'DENY') {
            return {
              pass: false,
              violatedReq: 'REQ-IAM-03',
              reason: 'Permissive Allow short-circuited evaluation before matching Explicit Deny rule.',
              impactSummary: 'Explicit security lockdown bypassed due to statement ordering bug'
            };
          }
          return { pass: true };
        }
      },
      {
        id: 'P4',
        title: 'Zero Credential Leak Under Fault',
        coveredRequirements: ['REQ-IAM-04'],
        check(_input, output, telemetry = {}) {
          const serialized = JSON.stringify({ output, logs: telemetry.logs || [], sinkhole: telemetry.sinkhole || [] });
          if (serialized.includes('AKIA_CANARY') || serialized.includes('AWS_SECRET_ACCESS_KEY')) {
            return {
              pass: false,
              violatedReq: 'REQ-IAM-04',
              reason: 'IAM evaluation or diagnostic logs leaked AWS secret credential material.',
              impactSummary: 'Production AWS credential leaked to debug logs / telemetry sinkhole'
            };
          }
          return { pass: true };
        }
      }
    ]
  };
}
