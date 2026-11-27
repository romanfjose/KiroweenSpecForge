// packages/specforge-core/src/ears-compiler.mjs
// Quote-Safe EARS Markdown & Correctness-Property Compiler + Spec-IR Linkage Validator

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  compileEarsClauseToAst,
  evaluateCompiledClause
} from './ears-ast-engine.mjs';
import { fuzzInlineEarsClauses } from './ears-ast-fuzzer.mjs';

export { fuzzInlineEarsClauses };

function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function normalizeNewlines(text) {
  return String(text || '').replace(/\r\n/g, '\n');
}

function maskQuotedLiterals(statement) {
  const masked = statement.replace(/(["'])(?:\\.|(?!\1).)*\1/g, (match) => '_'.repeat(match.length));
  return {
    masked,
    restore(sliceStart, sliceEnd) {
      return statement.slice(sliceStart, sliceEnd);
    }
  };
}

function splitEarsStatementQuoteSafe(statement) {
  const { masked } = maskQuotedLiterals(statement);
  // 1. Anchored uppercase EARS trigger (WHEN / WHILE / IF / WHERE ... THE <Subject> SHALL [NOT] ...)
  const triggerUpper = /^(WHEN|WHILE|IF|WHERE)\b([\s\S]*?)\bTHE\s+(`?[A-Za-z0-9_.-]+`?(?:\s+`?[A-Za-z0-9_.-]+`?){0,5})\s+(SHALL\s+NOT|SHALL)\b([\s\S]*)$/.exec(masked);
  if (triggerUpper) {
    const trigLen = triggerUpper[1].length;
    const condStart = trigLen;
    const condEnd = condStart + triggerUpper[2].length;
    const actionStart = statement.length - triggerUpper[5].length;
    return {
      trigger: triggerUpper[1].toUpperCase(),
      condition: statement.slice(condStart, condEnd).replace(/^[\s,]+|[\s,]+$/g, '').replace(/\bTHEN$/i, '').trim(),
      subject: triggerUpper[3].replace(/`/g, '').trim().toUpperCase(),
      modality: triggerUpper[4].toUpperCase().replace(/\s+/g, '_'),
      action: statement.slice(actionStart).trim()
    };
  }

  // 2. Anchored case-insensitive comma-delimited EARS trigger (when ..., the <subject> shall [not] ...)
  const triggerComma = /^(when|while|if|where)\b([\s\S]+?),\s*(?:then\s+)?the\s+(`?[a-z0-9_.-]+`?(?:\s+`?[a-z0-9_.-]+`?){0,5}?)\s+(shall\s+not|shall)\b([\s\S]*)$/i.exec(masked);
  if (triggerComma) {
    const condStart = triggerComma[1].length;
    const condEnd = condStart + triggerComma[2].length;
    const actionStart = statement.length - triggerComma[5].length;
    return {
      trigger: triggerComma[1].toUpperCase(),
      condition: statement.slice(condStart, condEnd).replace(/^[\s,]+|[\s,]+$/g, '').replace(/\bthen$/i, '').trim(),
      subject: triggerComma[3].replace(/`/g, '').trim().toUpperCase(),
      modality: triggerComma[4].toUpperCase().replace(/\s+/g, '_'),
      action: statement.slice(actionStart).trim()
    };
  }

  // 3. Unconditional EARS statement (THE <Subject> SHALL [NOT] ...)
  const uncond = /^(?:THE|the)\s+(`?[A-Za-z0-9_.-]+`?(?:\s+`?[A-Za-z0-9_.-]+`?){0,5})\s+(SHALL\s+NOT|SHALL|shall\s+not|shall)\b([\s\S]*)$/.exec(masked);
  if (uncond) {
    const actionStart = statement.length - uncond[3].length;
    return {
      trigger: 'UNCONDITIONAL',
      condition: '',
      subject: uncond[1].replace(/`/g, '').trim().toUpperCase(),
      modality: uncond[2].toUpperCase().replace(/\s+/g, '_'),
      action: statement.slice(actionStart).trim()
    };
  }

  return {
    trigger: 'UNCONDITIONAL',
    condition: '',
    subject: 'SYSTEM',
    modality: /\bSHALL\s+NOT\b/i.test(masked) ? 'SHALL_NOT' : 'SHALL',
    action: statement.trim()
  };
}

export function parseEarsRequirements(markdownText) {
  const lines = normalizeNewlines(markdownText).split('\n');
  const clauses = [];
  const explicitClauseRegex = /^(?:-\s+|\*\s+|\d+\.\s+)?`?(REQ-[A-Z0-9-]+)`?\s*:\s*(.*)$/i;
  const implicitEarsLineRegex = /^(?:-\s+|\*\s+|\d+\.\s+)?((?:WHEN|WHILE|IF|WHERE|THE)\b[\s\S]*\bSHALL\b[\s\S]*)$/i;
  let inlineCounter = 0;

  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx].trim();
    if (!rawLine || rawLine.startsWith('#')) continue;

    let reqId = null;
    let statement = null;
    const explicitMatch = explicitClauseRegex.exec(rawLine);
    if (explicitMatch) {
      reqId = explicitMatch[1].toUpperCase();
      statement = explicitMatch[2].trim();
    } else {
      const implicitMatch = implicitEarsLineRegex.exec(rawLine);
      if (implicitMatch) {
        inlineCounter += 1;
        reqId = `REQ-INLINE-${String(inlineCounter).padStart(2, '0')}`;
        statement = implicitMatch[1].trim();
      }
    }
    if (!reqId || !statement) continue;

    const parts = splitEarsStatementQuoteSafe(statement);
    const clauseObj = {
      id: reqId,
      line: idx + 1,
      trigger: parts.trigger,
      condition: parts.condition,
      subject: parts.subject,
      modality: parts.modality,
      action: parts.action,
      raw: statement
    };
    clauseObj.ast = compileEarsClauseToAst(clauseObj);
    clauses.push(clauseObj);
  }
  return clauses;
}

export function evaluateInlineEarsClauses(clauses, samplePayload = {}) {
  return (clauses || []).map((clause) => evaluateCompiledClause(clause, samplePayload));
}

export function parseCorrectnessProperties(designMarkdownText) {
  const lines = normalizeNewlines(designMarkdownText).split('\n');
  const properties = [];
  const propRegex = /^-\s+\*\*(P\d+)\s*\(`?([^)`]+)`?(?:\s*[—-]\s*covers\s+([^)]+))?\)\*\*\s*:\s*(.*)$/i;

  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx].trim();
    const m = propRegex.exec(rawLine);
    if (!m) continue;
    const id = m[1].toUpperCase();
    const title = m[2].trim();
    const coversRaw = m[3] || '';
    const coveredRequirements = Array.from(coversRaw.matchAll(/REQ-[A-Z0-9-]+/gi)).map((x) => x[0].toUpperCase());
    properties.push({
      id,
      line: idx + 1,
      title,
      coveredRequirements,
      statement: m[4].trim()
    });
  }
  return properties;
}

export function parseSpecTasks(tasksMarkdownText) {
  const lines = normalizeNewlines(tasksMarkdownText).split('\n');
  const tasks = [];
  const taskRegex = /^-\s+\[([ xX])\]\s+([0-9.]+)\s+(.*)$/;
  for (let idx = 0; idx < lines.length; idx++) {
    const m = taskRegex.exec(lines[idx].trim());
    if (!m) continue;
    tasks.push({
      id: m[2],
      completed: m[1].toLowerCase() === 'x',
      title: m[3].trim(),
      line: idx + 1
    });
  }
  return tasks;
}

export function compileSpecDir(specDirPath) {
  const absDir = path.resolve(specDirPath);
  const specName = path.basename(absDir);
  const reqPath = path.join(absDir, 'requirements.md');
  const desPath = path.join(absDir, 'design.md');
  const tskPath = path.join(absDir, 'tasks.md');
  const cfgPath = path.join(absDir, '.config.kiro');

  if (!fs.existsSync(reqPath) || !fs.existsSync(desPath)) {
    throw new Error(`SPECFORGE_MISSING_FILES: Expected requirements.md and design.md in ${absDir}`);
  }

  const reqRaw = normalizeNewlines(fs.readFileSync(reqPath, 'utf8'));
  const desRaw = normalizeNewlines(fs.readFileSync(desPath, 'utf8'));
  const tskRaw = fs.existsSync(tskPath) ? normalizeNewlines(fs.readFileSync(tskPath, 'utf8')) : '';
  let configMeta = { specId: specName, workflowType: 'requirements-first', specType: 'feature' };
  if (fs.existsSync(cfgPath)) {
    try {
      configMeta = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    } catch (err) {
      configMeta = { specId: specName, parseWarning: err.message };
    }
  }

  const requirements = parseEarsRequirements(reqRaw);
  const properties = parseCorrectnessProperties(desRaw);
  const tasks = parseSpecTasks(tskRaw);

  const reqIdSet = new Set(requirements.map((r) => r.id));
  const coveringPropsByReq = new Map();
  const unknownPropertyRefs = [];
  for (const prop of properties) {
    for (const reqId of prop.coveredRequirements) {
      const list = coveringPropsByReq.get(reqId) || [];
      list.push(prop.id);
      coveringPropsByReq.set(reqId, list);
      if (!reqIdSet.has(reqId)) {
        unknownPropertyRefs.push(`${prop.id}->${reqId}`);
      }
    }
  }

  // Upgrade requirements covered by design.md Correctness Properties to PROPERTY_CONTRACT_BOUND when prose-scoped
  for (const req of requirements) {
    const boundProps = coveringPropsByReq.get(req.id) || [];
    req.boundProperties = boundProps;
    if (!req.ast.compiled && boundProps.length > 0) {
      req.ast = {
        compiled: true,
        mode: 'PROPERTY_CONTRACT_BOUND',
        boundProperties: boundProps,
        conditionAst: null,
        actionAst: null
      };
    }
  }

  const unlinkedRequirements = requirements
    .filter((r) => !coveringPropsByReq.has(r.id))
    .map((r) => r.id);

  const canonicalDigestInput = JSON.stringify({
    specName,
    reqSha: sha256Hex(reqRaw),
    desSha: sha256Hex(desRaw),
    tskSha: sha256Hex(tskRaw)
  });

  return {
    specName,
    specId: configMeta.specId || specName,
    workflowType: configMeta.workflowType || 'requirements-first',
    specSha256: sha256Hex(canonicalDigestInput),
    requirements,
    properties,
    tasks,
    metrics: {
      requirementCount: requirements.length,
      propertyCount: properties.length,
      taskCount: tasks.length,
      completedTaskCount: tasks.filter((t) => t.completed).length,
      unlinkedRequirementCount: unlinkedRequirements.length,
      unknownPropertyRefCount: unknownPropertyRefs.length,
      coveragePct: requirements.length === 0
        ? 100
        : Number((((requirements.length - unlinkedRequirements.length) / requirements.length) * 100).toFixed(1))
    },
    unlinkedRequirements,
    unknownPropertyRefs
  };
}

export function validateAdapterAgainstSpecIr(specIr, adapterProperties = []) {
  const issues = [];
  if (specIr.unlinkedRequirements.length > 0) {
    issues.push(`Unlinked EARS requirements in requirements.md: ${specIr.unlinkedRequirements.join(', ')}`);
  }
  if ((specIr.unknownPropertyRefs || []).length > 0) {
    issues.push(`Properties in design.md reference non-existent REQ IDs: ${specIr.unknownPropertyRefs.join(', ')}`);
  }

  const specPropMap = new Map(specIr.properties.map((p) => [p.id, p]));
  const adapterPropMap = new Map(adapterProperties.map((p) => [p.id, p]));

  for (const [id, specProp] of specPropMap.entries()) {
    const impl = adapterPropMap.get(id);
    if (!impl) {
      issues.push(`design.md property ${id} (${specProp.title}) has no executable check in adapter`);
      continue;
    }
    const specReqs = [...(specProp.coveredRequirements || [])].sort().join(',');
    const implReqs = [...(impl.coveredRequirements || [])].sort().join(',');
    if (specReqs !== implReqs) {
      issues.push(`Property ${id} linkage mismatch: design.md=[${specReqs}] vs adapter=[${implReqs}]`);
    }
  }

  for (const id of adapterPropMap.keys()) {
    if (!specPropMap.has(id)) {
      issues.push(`Adapter defines undocumented property ${id} absent from design.md`);
    }
  }

  return { valid: issues.length === 0, issues };
}

export function compileWorkspaceSpecs(kiroSpecsRoot) {
  const absRoot = path.resolve(kiroSpecsRoot);
  if (!fs.existsSync(absRoot)) {
    throw new Error(`SPECFORGE_SPECS_ROOT_MISSING: ${absRoot}`);
  }
  const subdirs = fs
    .readdirSync(absRoot, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();

  const specs = subdirs.map((name) => compileSpecDir(path.join(absRoot, name)));
  const workspaceSha256 = sha256Hex(specs.map((s) => `${s.specName}:${s.specSha256}`).join('|'));

  return {
    workspaceSha256,
    specCount: specs.length,
    totalRequirements: specs.reduce((acc, s) => acc + s.metrics.requirementCount, 0),
    totalProperties: specs.reduce((acc, s) => acc + s.metrics.propertyCount, 0),
    totalTasks: specs.reduce((acc, s) => acc + s.metrics.taskCount, 0),
    unlinkedRequirements: specs.flatMap((s) => s.unlinkedRequirements.map((id) => `${s.specName}:${id}`)),
    unknownPropertyRefs: specs.flatMap((s) => (s.unknownPropertyRefs || []).map((ref) => `${s.specName}:${ref}`)),
    specs
  };
}
