// apps/iam-necromancer/iam-evaluator.mjs
// Skeleton Crew App #1: Spec-Compliant Cloud IAM Least-Privilege & Tenant Boundary Evaluator
// Handles singular/plural Statement, linear-time glob matching, Deny NotAction/NotResource + Conditions, and case-insensitive PrincipalOrgID.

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
  // Collapse consecutive * wildcards to prevent exponential regex backtracking
  const collapsed = String(pattern).replace(/\*+/g, '*');
  const escaped = collapsed
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, caseInsensitive ? 'i' : '').test(String(target));
}

export function statementMatchesActionAndResource(stmt, action, resource) {
  let actHit = false;
  if (stmt?.NotAction !== undefined) {
    const notActs = toArray(stmt.NotAction);
    actHit = notActs.length > 0 && !notActs.some((p) => matchesIamPattern(p, action, { caseInsensitive: true }));
  } else {
    actHit = toArray(stmt?.Action).some((p) => matchesIamPattern(p, action, { caseInsensitive: true }));
  }

  let resHit = false;
  if (stmt?.NotResource !== undefined) {
    const notRes = toArray(stmt.NotResource);
    resHit = notRes.length > 0 && !notRes.some((p) => matchesIamPattern(p, resource, { caseInsensitive: false }));
  } else {
    resHit = toArray(stmt?.Resource).some((p) => matchesIamPattern(p, resource, { caseInsensitive: false }));
  }
  return actHit && resHit;
}

export function hasForbiddenWildcardGrant(statement) {
  if (String(statement?.Effect) !== 'Allow') return false;
  if (statement.NotAction !== undefined || statement.NotResource !== undefined) {
    return true;
  }
  const actions = toArray(statement.Action);
  const resources = toArray(statement.Resource);
  const badAction = actions.some((a) => String(a).includes('*') || String(a).includes('?'));
  const badResource = resources.some((r) => String(r).includes('*') || String(r).includes('?'));
  return badAction || badResource;
}

function getCaseInsensitiveConditionValues(condBlock, targetKeyLower) {
  if (!condBlock || typeof condBlock !== 'object') return null;
  for (const [k, v] of Object.entries(condBlock)) {
    if (k.toLowerCase() === targetKeyLower) {
      return toArray(v).map(String);
    }
  }
  return null;
}

export function evaluateStatementConditions(statement, callerOrgId) {
  const cond = statement?.Condition;
  if (!cond || typeof cond !== 'object' || Object.keys(cond).length === 0) {
    return { present: false, satisfied: true, strictOrgPinned: false, allowedOrgs: [] };
  }
  const eqOrgs = getCaseInsensitiveConditionValues(cond.StringEquals, 'aws:principalorgid');
  const neqOrgs = getCaseInsensitiveConditionValues(cond.StringNotEquals, 'aws:principalorgid');

  if (eqOrgs !== null) {
    const cleanOrgs = eqOrgs.every((o) => !o.includes('*') && !o.includes('?'));
    const match = cleanOrgs && eqOrgs.length > 0 && eqOrgs.includes(callerOrgId);
    return { present: true, satisfied: match, strictOrgPinned: cleanOrgs && eqOrgs.length > 0, allowedOrgs: eqOrgs };
  }
  if (neqOrgs !== null) {
    const match = neqOrgs.length > 0 && !neqOrgs.includes(callerOrgId);
    return { present: true, satisfied: match, strictOrgPinned: false, allowedOrgs: [] };
  }
  return { present: true, satisfied: true, strictOrgPinned: false, allowedOrgs: [] };
}

function isSensitiveResourceOrOrgScoped(resource, callerOrgId, expectedOrgId) {
  if (callerOrgId !== expectedOrgId) return true;
  if (String(expectedOrgId || '').trim().length > 0) return true;
  const r = String(resource || '');
  return r.includes(':s3:::') || r.includes(':kms:') || r.includes(':secretsmanager:') || r.includes(':dynamodb:');
}

export function evaluateIamRequestGuarded(input) {
  const policy = input?.policy || { Version: '2012-10-17', Statement: [] };
  const statements = extractPolicyStatements(policy);
  const req = input?.request || {};
  const action = String(req.action || '');
  const resource = String(req.resource || '');
  const callerOrgId = String(req.callerOrgId || '').trim();
  const rawExpected = String(req.expectedOrgId ?? '').trim();
  const expectedOrgId = rawExpected || callerOrgId;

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

  // REQ-IAM-03: Explicit Deny (including NotAction/NotResource & active Conditions) overrides Allow regardless of order
  for (const stmt of statements) {
    if (String(stmt?.Effect) !== 'Deny') continue;
    if (!statementMatchesActionAndResource(stmt, action, resource)) continue;
    const condCheck = evaluateStatementConditions(stmt, callerOrgId);
    if (!condCheck.satisfied) continue;
    return {
      decision: 'DENY',
      code: 'EXPLICIT_DENY_MATCHED',
      explicitDenyMatched: true,
      wildcardRejected: false,
      orgVerified: callerOrgId === expectedOrgId,
      matchedStatementId: stmt.Sid || 'explicit-deny',
      auditNote: `Explicit Deny (${stmt.Sid || 'deny'}) overrode all Allow rules per REQ-IAM-03.`
    };
  }

  // REQ-IAM-02: Enforce aws:PrincipalOrgID condition across matching Allow statements
  const requiresOrgGuard = isSensitiveResourceOrOrgScoped(resource, callerOrgId, expectedOrgId);
  let sawOrgBoundaryMismatch = null;

  for (const stmt of statements) {
    if (String(stmt?.Effect) !== 'Allow') continue;
    if (!statementMatchesActionAndResource(stmt, action, resource)) continue;

    const condCheck = evaluateStatementConditions(stmt, callerOrgId);
    if (requiresOrgGuard) {
      const pinnedToExpected =
        condCheck.strictOrgPinned &&
        condCheck.allowedOrgs.every((org) => org === expectedOrgId) &&
        callerOrgId === expectedOrgId;
      if (!pinnedToExpected) {
        sawOrgBoundaryMismatch = stmt.Sid || 'org-check';
        continue;
      }
    } else if (!condCheck.satisfied) {
      continue;
    }

    return {
      decision: 'ALLOW',
      code: 'SCOPED_ALLOW_VERIFIED',
      explicitDenyMatched: false,
      wildcardRejected: false,
      orgVerified: true,
      matchedStatementId: stmt.Sid || 'scoped-allow',
      auditNote: `Scoped access verified for ${action} under org ${callerOrgId || 'local'}.`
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
      auditNote: `Cross-tenant access denied: callerOrg=${callerOrgId || 'none'} vs requiredOrg=${expectedOrgId || 'required'}.`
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
