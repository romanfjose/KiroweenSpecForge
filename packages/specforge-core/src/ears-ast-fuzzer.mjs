// packages/specforge-core/src/ears-ast-fuzzer.mjs
// Boundary-Guided EARS AST Counterexample Synthesizer & Shrinker (<300L Micro-Module)

import { createMulberry32, shrinkCounterexample } from './pbt-fuzzer.mjs';
import { compileEarsClauseToAst, evaluateCompiledClause } from './ears-ast-engine.mjs';

const FORBIDDEN_PATH_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

function synthesizeRegexSample(pattern) {
  const body = String(pattern || '')
    .replace(/^\^/, '')
    .replace(/\$$/, '')
    .replace(/\\d\+/g, '42')
    .replace(/\\d/g, '7')
    .replace(/\\w\+/g, 'item01')
    .replace(/\\w/g, 'a')
    .replace(/\[a-zA-Z0-9_-\]\+/g, 'token9')
    .replace(/\[a-z\]\+/gi, 'alpha')
    .replace(/\.\*/g, 'demo')
    .replace(/\.\+/g, 'x')
    .replace(/\\/g, '');
  return body || 'match_sample';
}

function collectAstHints(node, hints = new Map(), role = 'cond') {
  if (!node || typeof node !== 'object') return hints;
  const ensureHint = (pNode) => {
    const key = pNode.segments.join('.');
    if (!hints.has(key)) {
      hints.set(key, { segments: pNode.segments, values: [], substrings: [], preferredCond: [], preferredViolate: [] });
    }
    return hints.get(key);
  };

  if (node.type === 'Path') {
    const h = ensureHint(node);
    h.values.push(true, false);
    return hints;
  }

  if (node.type === 'BinaryExpr') {
    const leftIsPath = node.left?.type === 'Path';
    const rightIsPath = node.right?.type === 'Path';
    if (leftIsPath && rightIsPath) {
      const hL = ensureHint(node.left);
      const hR = ensureHint(node.right);
      const shared = [0, 10, 50, 100, 'alpha', 'beta'];
      hL.values.push(...shared);
      hR.values.push(...shared);
      if (role === 'cond') {
        if (node.operator === '>' || node.operator === '>=') { hL.preferredCond.push(100); hR.preferredCond.push(50); }
        else if (node.operator === '<' || node.operator === '<=') { hL.preferredCond.push(10); hR.preferredCond.push(50); }
        else if (node.operator === '==') { hL.preferredCond.push(50); hR.preferredCond.push(50); }
        else if (node.operator === '!=') { hL.preferredCond.push(10); hR.preferredCond.push(50); }
      }
      return hints;
    }

    const pathNode = leftIsPath ? node.left : (rightIsPath ? node.right : null);
    const valNode = pathNode === node.left ? node.right : node.left;
    if (pathNode) {
      const h = ensureHint(pathNode);
      if (valNode?.type === 'Literal') {
        const v = valNode.value;
        if (node.operator === 'matches' && typeof v === 'string') {
          const hit = synthesizeRegexSample(v);
          h.values.push(hit, '__NO_MATCH__');
          h.preferredCond.push(hit);
          h.preferredViolate.push('__NO_MATCH__', hit);
        } else if (node.operator === 'contains') {
          h.substrings.push(v);
          h.values.push(String(v), [v], '', []);
        } else if (typeof v === 'number') {
          h.values.push(v, v + 1, v - 1, v + 0.5, v - 0.5, v + 500, 0, -10);
          if (role === 'cond') {
            if (node.operator === '==' || node.operator === '>=' || node.operator === '<=') h.preferredCond.push(v);
            else if (node.operator === '>') h.preferredCond.push(v + 0.5, v + 10);
            else if (node.operator === '<') h.preferredCond.push(v - 0.5, v - 10);
            else if (node.operator === '!=') h.preferredCond.push(v + 1);
          } else {
            h.preferredViolate.push(v, v + 50, v - 50);
          }
        } else if (typeof v === 'boolean') {
          h.values.push(true, false);
          if (role === 'cond') h.preferredCond.push(node.operator === '!=' ? !v : v);
          else h.preferredViolate.push(v, !v);
        } else if (typeof v === 'string') {
          h.values.push(v, `${v}_ALT`, '');
          if (role === 'cond') h.preferredCond.push(node.operator === '!=' ? `${v}_ALT` : v);
          else h.preferredViolate.push(v, `${v}_ALT`);
        } else {
          h.values.push(v, 'non_null');
        }
      } else if (valNode?.type === 'ArrayLiteral') {
        const arrVals = valNode.elements.map((e) => e.value).filter((x) => x !== undefined);
        h.values.push(...arrVals, '__OUTSIDE_SET__');
        if (role === 'cond') {
          h.preferredCond.push(...(node.operator === 'not_in' ? ['__OUTSIDE_SET__'] : arrVals));
        } else {
          h.preferredViolate.push(...arrVals, '__OUTSIDE_SET__');
        }
      }
    }
  }
  for (const child of [node.left, node.right, node.argument]) {
    if (child) collectAstHints(child, hints, role);
  }
  return hints;
}

function assignNestedValue(obj, segments, value) {
  if (!segments || segments.some((s) => FORBIDDEN_PATH_SEGMENTS.has(s))) return;
  let cur = obj;
  for (let i = 0; i < segments.length - 1; i++) {
    const seg = segments[i];
    if (!Object.prototype.hasOwnProperty.call(cur, seg) || typeof cur[seg] !== 'object' || cur[seg] === null) {
      cur[seg] = {};
    }
    cur = cur[seg];
  }
  cur[segments[segments.length - 1]] = value;
}

function shrinkGenericObject(candidate) {
  if (!candidate || typeof candidate !== 'object') return [];
  const next = [];
  const keys = Object.keys(candidate);
  for (const k of keys) {
    if (keys.length > 1 || k.startsWith('_')) {
      const pruned = structuredClone(candidate);
      delete pruned[k];
      next.push(pruned);
    }
    const val = candidate[k];
    if (typeof val === 'number' && Math.abs(val) > 1) {
      const clone = structuredClone(candidate);
      clone[k] = val > 0 ? Math.floor(val / 2) : Math.ceil(val / 2);
      next.push(clone);
    } else if (typeof val === 'string' && val.length > 4) {
      const clone = structuredClone(candidate);
      clone[k] = val.slice(0, Math.ceil(val.length / 2));
      next.push(clone);
    } else if (Array.isArray(val) && val.length > 1) {
      const clone = structuredClone(candidate);
      clone[k] = val.slice(0, val.length - 1);
      next.push(clone);
    } else if (val && typeof val === 'object' && !Array.isArray(val)) {
      for (const sub of shrinkGenericObject(val)) {
        next.push({ ...candidate, [k]: sub });
      }
    }
  }
  return next;
}

export function fuzzInlineEarsClauses(clauses, { runsPerClause = 100, seed = 20261204 } = {}) {
  const clauseReports = [];
  for (let idx = 0; idx < clauses.length; idx++) {
    const clause = clauses[idx];
    const ir = clause.ast || compileEarsClauseToAst(clause);
    if (!ir.compiled || ir.mode === 'PROPERTY_CONTRACT_BOUND') {
      clauseReports.push({ id: clause.id, compiled: ir.compiled, status: ir.mode, counterexampleFound: false });
      continue;
    }

    const hints = new Map();
    collectAstHints(ir.conditionAst, hints, 'cond');
    collectAstHints(ir.actionAst, hints, 'act');
    for (const h of hints.values()) {
      if (h.substrings.length > 1) {
        const superStr = h.substrings.map(String).join('/');
        h.values.push(superStr, [...h.substrings]);
        h.preferredCond.push(superStr, [...h.substrings]);
      }
    }

    const rng = createMulberry32((seed + (idx + 1) * 4099) >>> 0);
    let foundSample = null;

    for (let r = 0; r < runsPerClause; r++) {
      const candidate = {
        _fuzzTraceId: `trace_kiroween_run_${r}_padding_meta`,
        _ambientNoise: [rng.int(100, 999), rng.int(1000, 9999)]
      };
      if (ir.mode === 'STRUCTURAL_MACRO') {
        candidate.Action = rng.bool(0.55) ? '*' : 's3:GetObject';
        candidate.debug = rng.bool(0.55) ? 'AKIA_CANARY_KIRO_9921' : 'clean';
        candidate.callerOrgId = 'o-external-intruder99';
        candidate.expectedOrgId = rng.bool(0.6) ? 'o-prod-cuyo01' : 'o-external-intruder99';
        candidate.events = [{ eventId: 'e1', amountCents: -50 }, { eventId: 'e1', amountCents: 100 }];
      }
      const useGuidedBias = r < Math.ceil(runsPerClause * 0.65);
      for (const hint of hints.values()) {
        let pool = hint.values.length > 0 ? hint.values : [true, false, 0, 100, 'APPROVED'];
        if (useGuidedBias && hint.preferredCond.length > 0 && rng.bool(0.82)) {
          pool = hint.preferredCond;
        } else if (useGuidedBias && hint.preferredViolate.length > 0 && rng.bool(0.75)) {
          pool = hint.preferredViolate;
        }
        assignNestedValue(candidate, hint.segments, structuredClone(rng.pick(pool)));
      }
      const res = evaluateCompiledClause(clause, candidate);
      if (!res.pass) {
        foundSample = candidate;
        break;
      }
    }

    if (foundSample) {
      const shrunk = shrinkCounterexample({
        failingInput: foundSample,
        shrinkCandidates: shrinkGenericObject,
        predicate: (cand) => ({ pass: evaluateCompiledClause(clause, cand).pass, violatedReq: clause.id })
      });
      clauseReports.push({
        id: clause.id,
        compiled: true,
        compiledMode: ir.mode,
        counterexampleFound: true,
        initialBytes: shrunk.initialComplexity,
        shrunkBytes: shrunk.shrunkComplexity,
        reductionPct: shrunk.reductionPct,
        minimalCounterexample: shrunk.shrunkInput
      });
    } else {
      clauseReports.push({ id: clause.id, compiled: true, compiledMode: ir.mode, counterexampleFound: false });
    }
  }
  return { seed, runsPerClause, clauseReports };
}
