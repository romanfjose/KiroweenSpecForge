// packages/specforge-core/src/ears-compiler.mjs
// Pure zero-dependency EARS Markdown & Correctness-Property Compiler + Executable Inline Checker

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function normalizeNewlines(text) {
  return String(text || '').replace(/\r\n/g, '\n');
}

export function parseEarsRequirements(markdownText) {
  const lines = normalizeNewlines(markdownText).split('\n');
  const clauses = [];
  const clauseRegex = /^(?:-\s+|\*\s+|\d+\.\s+)?`?(REQ-[A-Z0-9-]+)`?\s*:\s*(.*)$/i;
  // Require uppercase EARS keywords (WHEN/WHILE/IF/WHERE ... THE <SUBJECT> SHALL [NOT]) so lowercase "the" in conditions never collides
  const earsTriggerRegex = /\b(WHEN|WHILE|IF|WHERE)\b([\s\S]*?)\bTHE\s+((?:(?!\bTHE\b|\bSHALL\b)[A-Z0-9_-]+)(?:\s+(?!\bTHE\b|\bSHALL\b)[A-Z0-9_-]+){0,5})\s+(SHALL\s+NOT|SHALL)\b([\s\S]*)$/;
  const earsTriggerCaseInsensitiveFallback = /\b(WHEN|WHILE|IF|WHERE)\b([\s\S]+?),\s*the\s+([a-z0-9_-]+(?:\s+[a-z0-9_-]+){0,4}?)\s+(shall\s+not|shall)\b([\s\S]*)$/i;
  const unconditionalRegex = /\bTHE\s+((?:(?!\bTHE\b|\bSHALL\b)[A-Z0-9_-]+)(?:\s+(?!\bTHE\b|\bSHALL\b)[A-Z0-9_-]+){0,5})\s+(SHALL\s+NOT|SHALL)\b([\s\S]*)$/;

  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx].trim();
    const match = clauseRegex.exec(rawLine);
    if (!match) continue;
    const reqId = match[1].toUpperCase();
    const statement = match[2].trim();
    const ears = earsTriggerRegex.exec(statement) || earsTriggerCaseInsensitiveFallback.exec(statement);
    const uncond = !ears ? unconditionalRegex.exec(statement) : null;

    clauses.push({
      id: reqId,
      line: idx + 1,
      trigger: ears ? ears[1].toUpperCase() : 'UNCONDITIONAL',
      condition: ears ? ears[2].replace(/^[\s,]+|[\s,]+$/g, '').replace(/\bTHEN$/i, '').trim() : '',
      subject: ears ? ears[3].trim().toUpperCase() : (uncond ? uncond[1].trim().toUpperCase() : 'SYSTEM'),
      modality: ears
        ? ears[4].toUpperCase().replace(/\s+/g, '_')
        : (uncond ? uncond[2].toUpperCase().replace(/\s+/g, '_') : 'SHALL'),
      action: ears ? ears[5].trim() : (uncond ? uncond[3].trim() : statement),
      raw: statement
    });
  }
  return clauses;
}

export function evaluateInlineEarsClauses(clauses, samplePayload = {}) {
  const serialized = JSON.stringify(samplePayload ?? {});
  return clauses.map((clause) => {
    const textLower = `${clause.condition} ${clause.action}`.toLowerCase();
    let pass = true;
    let detail = 'Satisfied against test payload.';

    if (clause.modality === 'SHALL_NOT') {
      if (textLower.includes('wildcard') || textLower.includes('"*"')) {
        const hasStar = /:\s*"[^"]*\*[^"]*"/i.test(serialized);
        if (hasStar) {
          pass = false;
          detail = 'Payload contains forbidden "*" wildcard grant.';
        }
      }
      if (pass && (textLower.includes('secret') || textLower.includes('token') || textLower.includes('credential') || textLower.includes('leak'))) {
        if (/(AKIA_|sk_live_|ghp_|SECRET_ACCESS_KEY)/i.test(serialized)) {
          pass = false;
          detail = 'Payload exposes forbidden credential/token pattern.';
        }
      }
      if (pass && textLower.includes('principalorgid')) {
        const expected = samplePayload?.expectedOrgId;
        const caller = samplePayload?.callerOrgId;
        if (expected && caller && expected !== caller) {
          pass = false;
          detail = `Cross-org mismatch (${caller} !== ${expected}).`;
        }
      }
    } else if (clause.modality === 'SHALL') {
      if (textLower.includes('duplicate') || textLower.includes('eventid') || textLower.includes('at most once')) {
        const events = Array.isArray(samplePayload?.events) ? samplePayload.events : [];
        const ids = events.map((e) => e?.eventId).filter(Boolean);
        if (new Set(ids).size !== ids.length) {
          pass = false;
          detail = 'Duplicate eventId detected in un-deduplicated payload batch.';
        }
      }
      if (pass && (textLower.includes('integer') || textLower.includes('positive') || textLower.includes('amountcents > 0'))) {
        const events = Array.isArray(samplePayload?.events) ? samplePayload.events : [];
        const badAmt = events.some((e) => typeof e?.amountCents === 'number' && (!Number.isInteger(e.amountCents) || e.amountCents <= 0));
        if (badAmt) {
          pass = false;
          detail = 'Non-integer or non-positive amountCents detected.';
        }
      }
    }

    return {
      id: clause.id,
      trigger: clause.trigger,
      modality: clause.modality,
      pass,
      detail
    };
  });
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
  const coveredSet = new Set();
  const unknownPropertyRefs = [];
  for (const prop of properties) {
    for (const reqId of prop.coveredRequirements) {
      coveredSet.add(reqId);
      if (!reqIdSet.has(reqId)) {
        unknownPropertyRefs.push(`${prop.id}->${reqId}`);
      }
    }
  }
  const unlinkedRequirements = requirements
    .filter((r) => !coveredSet.has(r.id))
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
