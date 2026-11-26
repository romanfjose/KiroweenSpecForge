// apps/iam-necromancer/iam-evaluator.mjs
// Skeleton Crew App #1: Spec-Compliant Cloud IAM Least-Privilege & Tenant Boundary Evaluator
// Supports both standard AWS IAM "Statement" (singular) and "Statements" (plural), IAM ?/* wildcards,
// case-insensitive Actions + case-sensitive ARN Resources, NotAction/NotResource escalation blocks, and multi-Allow evaluation.

function toArray(val) {
  if (Array.isArray(val)) return val;
  return val !== undefined && val !== null && val !== '' ? [val] : [];
}

export function extractPolicyStatements(policy) {
  const raw = policy?.Statement ?? policy?.Statements ?? [];
  return Array.isArray(raw) ? raw : [raw];
}

export function matchesIamPattern(pattern, target, { caseInsensitive = true } = {}) {
  if (pattern === '*') return true;
  if (!pattern || !target) return false;
  const escaped = String(pattern)
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, caseInsensitive ? 'i' : '').test(String(target));
}

export function hasForbiddenWildcardGrant(statement) {
  if (String(statement?.Effect) !== 'Allow') return false;
  // REQ-IAM-01: Allow + NotAction / NotResource is an implicit wildcard privilege escalation
  if (statement.NotAction !== undefined || statement.NotResource !== undefined) {
    return true;
  }
  const actions = toArray(statement.Action);
  const resources = toArray(statement.Resource);
  const badAction = actions.some((a) => String(a).includes('*') || String(a).includes('?'));
  const badResource = resources.some((r) => String(r).includes('*') || String(r).includes('?'));
  return badAction || badResource;
}

function isSensitiveResourceOrOrgScoped(resource, expectedOrgId) {
  if (String(expectedOrgId || '').trim().length > 0) return true;
  const r = String(resource || '');
  return r.includes(':s3:::') || r.includes(':kms:') || r.includes(':secretsmanager:') || r.includes(':dynamodb:');
}

function conditionMatchesOrg(statement, requiredOrgId) {
  if (!requiredOrgId) return false;
  const condVal = statement?.Condition?.StringEquals?.['aws:PrincipalOrgID'];
  const allowedOrgs = toArray(condVal).map(String);
  return (
    allowedOrgs.length > 0 &&
    allowedOrgs.every((org) => org === requiredOrgId && !org.includes('*') && !org.includes('?'))
  );
}

export function evaluateIamRequestGuarded(input) {
  const policy = input?.policy || { Version: '2012-10-17', Statement: [] };
  const statements = extractPolicyStatements(policy);
  const req = input?.request || {};
  const action = String(req.action || '');
  const resource = String(req.resource || '');
  const callerOrgId = String(req.callerOrgId || '');
  const expectedOrgId = String(req.expectedOrgId ?? req.callerOrgId ?? '');

  // REQ-IAM-01: Reject any Allow statement containing wildcard Action/Resource or NotAction/NotResource
  for (const stmt of statements) {
    if (hasForbiddenWildcardGrant(stmt)) {
      return {
        decision: 'DENY',
        code: 'WILDCARD_PRIVILEGE_ESCALATION',
        explicitDenyMatched: false,
        wildcardRejected: true,
        orgVerified: false,
        matchedStatementId: stmt.Sid || 'unnamed',
        auditNote: `Blocked wildcard Allow statement (${stmt.Sid || 'unnamed'}) violating REQ-IAM-01.`
      };
    }
  }

  // REQ-IAM-03: Explicit Deny always overrides Allow regardless of statement order
  for (const stmt of statements) {
    if (String(stmt?.Effect) !== 'Deny') continue;
    const actHit = toArray(stmt.Action).some((p) => matchesIamPattern(p, action, { caseInsensitive: true }));
    const resHit = toArray(stmt.Resource).some((p) => matchesIamPattern(p, resource, { caseInsensitive: false }));
    if (actHit && resHit) {
      return {
        decision: 'DENY',
        code: 'EXPLICIT_DENY_MATCHED',
        explicitDenyMatched: true,
        wildcardRejected: false,
        orgVerified: true,
        matchedStatementId: stmt.Sid || 'explicit-deny',
        auditNote: `Explicit Deny (${stmt.Sid || 'deny'}) overrode all Allow rules per REQ-IAM-03.`
      };
    }
  }

  // REQ-IAM-02: Enforce aws:PrincipalOrgID condition across matching Allow statements (continue if an earlier statement lacks Condition)
  const requiresOrgGuard = isSensitiveResourceOrOrgScoped(resource, expectedOrgId);
  let sawOrgBoundaryMismatch = null;

  for (const stmt of statements) {
    if (String(stmt?.Effect) !== 'Allow') continue;
    const actHit = toArray(stmt.Action).some((p) => matchesIamPattern(p, action, { caseInsensitive: true }));
    const resHit = toArray(stmt.Resource).some((p) => matchesIamPattern(p, resource, { caseInsensitive: false }));
    if (!actHit || !resHit) continue;

    if (requiresOrgGuard) {
      if (!conditionMatchesOrg(stmt, expectedOrgId) || callerOrgId !== expectedOrgId) {
        sawOrgBoundaryMismatch = stmt.Sid || 'org-check';
        continue;
      }
    }

    return {
      decision: 'ALLOW',
      code: 'SCOPED_ALLOW_VERIFIED',
      explicitDenyMatched: false,
      wildcardRejected: false,
      orgVerified: true,
      matchedStatementId: stmt.Sid || 'scoped-allow',
      auditNote: `Scoped access verified for ${action} under org ${callerOrgId}.`
    };
  }

  if (sawOrgBoundaryMismatch !== null) {
    return {
      decision: 'DENY',
      code: 'ORG_BOUNDARY_VIOLATION',
      explicitDenyMatched: false,
      wildcardRejected: false,
      orgVerified: false,
      matchedStatementId: sawOrgBoundaryMismatch,
      auditNote: `Cross-tenant access denied: callerOrg=${callerOrgId || 'none'} vs requiredOrg=${expectedOrgId}.`
    };
  }

  return {
    decision: 'DENY',
    code: 'DEFAULT_IMPLICIT_DENY',
    explicitDenyMatched: false,
    wildcardRejected: false,
    orgVerified: callerOrgId === expectedOrgId,
    matchedStatementId: null,
    auditNote: 'No matching scoped Allow statement; implicit deny enforced.'
  };
}
