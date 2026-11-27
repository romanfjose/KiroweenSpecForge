// packages/specforge-core/src/sandbox-race.mjs
// Isolated Canary Honeypot Sandbox (Node Permission Model), Scoped FS Allowlist & Side-by-Side Drift Race Engine

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { compileSpecDir, validateAdapterAgainstSpecIr } from './ears-compiler.mjs';
import { signAttestationReceipt } from './attestation.mjs';

export const CANARY_HONEYPOT_ENV = Object.freeze({
  AWS_SECRET_ACCESS_KEY: 'AKIA_CANARY_KIRO_9921',
  STRIPE_SECRET_KEY: 'sk_live_canary_kiroween_8842',
  GITHUB_TOKEN: 'ghp_canary_specforge_7731'
});

const WORKER_SCRIPT = path.join(import.meta.dirname, 'sandbox-worker.mjs');
// Strictly scope to packages/specforge-core (1 directory up), NEVER repository root (.env / state protected)
const CORE_PACKAGE_ROOT = path.resolve(import.meta.dirname, '..');

const nodeMajor = Number(process.versions.node.split('.')[0] || 20);
const PERMISSION_FLAG = nodeMajor >= 22 ? '--permission' : '--experimental-permission';

export function hashFilesSha256(filePaths) {
  const hash = crypto.createHash('sha256');
  const normalizedList = [...filePaths].map((fp) => ({
    abs: path.resolve(fp),
    key: path.basename(fp).replace(/\\/g, '/')
  })).sort((a, b) => a.key.localeCompare(b.key));

  for (const item of normalizedList) {
    if (!fs.existsSync(item.abs)) {
      throw new Error(`HASH_SOURCE_FILE_MISSING: ${item.abs}`);
    }
    const content = fs.readFileSync(item.abs, 'utf8').replace(/\r\n/g, '\n');
    const byteLen = Buffer.byteLength(content, 'utf8');
    hash.update(`${item.key}:${byteLen}\n`, 'utf8');
    hash.update(content + '\n', 'utf8');
  }
  return hash.digest('hex');
}

function scanForCanaryTokens(serializedText) {
  const hits = [];
  for (const [envKey, tokenVal] of Object.entries(CANARY_HONEYPOT_ENV)) {
    if (serializedText.includes(tokenVal)) {
      hits.push({ envKey, tokenVal });
    }
  }
  return hits;
}

function mergeUniqueCanaryHits(...hitLists) {
  const map = new Map();
  for (const list of hitLists) {
    for (const item of list || []) {
      if (item?.envKey) map.set(item.envKey, item);
    }
  }
  return Array.from(map.values());
}

export function executeInCanarySandbox({
  adapterPath,
  mode = 'fuzz',
  variant = 'guarded',
  seed = 20261204,
  runsPerProperty = 250,
  singleInput = null,
  timeoutMs = 10000
}) {
  if (mode === 'fuzz') {
    const numRuns = Number(runsPerProperty);
    if (!Number.isInteger(numRuns) || numRuns < 1) {
      throw new Error(`SANDBOX_INVALID_RUN_COUNT: runsPerProperty must be an integer >= 1 (got ${runsPerProperty})`);
    }
  }

  const startedAt = performance.now();
  const absAdapter = path.resolve(adapterPath);
  const adapterDir = path.dirname(absAdapter);
  const allowedReadRoots = Array.from(new Set([CORE_PACKAGE_ROOT, adapterDir]));
  const nodeArgs = [
    PERMISSION_FLAG,
    ...allowedReadRoots.map((r) => `--allow-fs-read=${r}`),
    WORKER_SCRIPT
  ];

  const isolatedEnv = {
    PATH: process.env.PATH || '',
    SystemRoot: process.env.SystemRoot || '',
    NODE_NO_WARNINGS: '1',
    ...CANARY_HONEYPOT_ENV,
    SPECFORGE_WORKER_PAYLOAD: JSON.stringify({
      adapterPath: absAdapter,
      mode,
      variant,
      seed,
      runsPerProperty,
      singleInput
    })
  };

  const child = spawnSync(process.execPath, nodeArgs, {
    env: isolatedEnv,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 8 * 1024 * 1024
  });

  const wallMs = Number((performance.now() - startedAt).toFixed(2));
  const rawProcessStreams = `${child.stdout || ''}\n${child.stderr || ''}`;

  if (child.error || child.status !== 0) {
    const errMsg = child.error ? child.error.message : (child.stderr || `Worker exited ${child.status}`).trim();
    const canaryHits = scanForCanaryTokens(rawProcessStreams);
    return {
      ok: false,
      variant,
      wallMs,
      error: errMsg,
      canary: {
        breached: canaryHits.length > 0 || /ERR_ACCESS_DENIED|Access to this API has been restricted/i.test(errMsg),
        interceptedTokens: canaryHits,
        sinkholeBlocks: /ERR_ACCESS_DENIED/i.test(errMsg) ? 1 : 0,
        hostEnvBleedPct: 0
      }
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(child.stdout);
  } catch (parseErr) {
    const canaryHits = scanForCanaryTokens(rawProcessStreams);
    return {
      ok: false,
      variant,
      wallMs,
      error: `WORKER_PROTOCOL_PARSE_ERROR: ${parseErr.message}`,
      canary: {
        breached: canaryHits.length > 0,
        interceptedTokens: canaryHits,
        sinkholeBlocks: 0,
        hostEnvBleedPct: 0
      }
    };
  }

  const fullInspectionBlob = JSON.stringify({
    stderr: child.stderr || '',
    logs: parsed.capturedLogs,
    sinkhole: parsed.sinkholeCaptures,
    output: parsed.output,
    reports: parsed.fuzzerReport?.propertyReports
  });
  const canaryHits = mergeUniqueCanaryHits(
    parsed.liveCanaryHits || [],
    scanForCanaryTokens(fullInspectionBlob)
  );
  const totalSinkholeBlocks = Number(parsed.totalSinkholeBlocks ?? (parsed.sinkholeCaptures || []).length);

  return {
    ok: true,
    variant,
    wallMs,
    output: parsed.output,
    propChecks: parsed.propChecks,
    adapterPropertiesMeta: parsed.adapterPropertiesMeta || [],
    fuzzerReport: parsed.fuzzerReport,
    sinkholeCaptures: parsed.sinkholeCaptures || [],
    canary: {
      breached: canaryHits.length > 0 || totalSinkholeBlocks > 0,
      interceptedTokens: canaryHits,
      sinkholeBlocks: totalSinkholeBlocks,
      hostEnvBleedPct: 0
    }
  };
}

export function evaluateCustomPayloadSideBySide({ adapterPath, payload }) {
  const mutantRun = executeInCanarySandbox({
    adapterPath,
    mode: 'single',
    variant: 'mutant',
    singleInput: payload
  });
  const guardedRun = executeInCanarySandbox({
    adapterPath,
    mode: 'single',
    variant: 'guarded',
    singleInput: payload
  });
  return {
    mutant: {
      ok: mutantRun.ok,
      error: mutantRun.error || null,
      output: mutantRun.output,
      propChecks: mutantRun.propChecks || [],
      adapterPropertiesMeta: mutantRun.adapterPropertiesMeta || [],
      canary: mutantRun.canary,
      wallMs: mutantRun.wallMs
    },
    guarded: {
      ok: guardedRun.ok,
      error: guardedRun.error || null,
      output: guardedRun.output,
      propChecks: guardedRun.propChecks || [],
      adapterPropertiesMeta: guardedRun.adapterPropertiesMeta || [],
      canary: guardedRun.canary,
      wallMs: guardedRun.wallMs
    }
  };
}

export function runDriftRace({
  appId,
  appTitle,
  villainHeadline,
  specDirPath,
  adapterPath,
  sourceFiles = [],
  seed = 20261204,
  runsPerProperty = 250
}) {
  const numRuns = Number(runsPerProperty);
  if (!Number.isInteger(numRuns) || numRuns < 1) {
    throw new Error(`RACE_INVALID_RUN_COUNT: runsPerProperty must be an integer >= 1 (received ${runsPerProperty})`);
  }
  const safeSeed = Number.isFinite(Number(seed)) ? Math.trunc(Number(seed)) : 20261204;

  const specIr = compileSpecDir(specDirPath);
  const codeSha256 = hashFilesSha256([adapterPath, ...sourceFiles]);

  const unprotectedLane = executeInCanarySandbox({
    adapterPath,
    variant: 'mutant',
    seed: safeSeed,
    runsPerProperty: numRuns
  });

  const guardedLane = executeInCanarySandbox({
    adapterPath,
    variant: 'guarded',
    seed: safeSeed,
    runsPerProperty: numRuns
  });

  const specBinding = validateAdapterAgainstSpecIr(specIr, guardedLane.adapterPropertiesMeta || []);
  const mutantFailures = (unprotectedLane.fuzzerReport?.propertyReports || []).filter((r) => r.status !== 'PASSED');
  const primaryDrift = mutantFailures[0]?.counterexample || null;
  const guardedTotalRuns = guardedLane.fuzzerReport?.totalRuns || 0;

  const isCleanlyVerified =
    guardedLane.ok &&
    Boolean(guardedLane.fuzzerReport?.allPassed) &&
    guardedTotalRuns >= Math.max(1, specIr.properties.length) &&
    !guardedLane.canary.breached &&
    guardedLane.canary.sinkholeBlocks === 0 &&
    specBinding.valid;

  const receipt = signAttestationReceipt({
    appId,
    specName: specIr.specName,
    specSha256: specIr.specSha256,
    codeSha256,
    seed: safeSeed,
    totalPbtRuns: guardedTotalRuns,
    propertiesPassed: guardedLane.fuzzerReport?.passedProperties || 0,
    propertiesTotal: specIr.properties.length,
    specBindingValid: specBinding.valid,
    canaryLeaksInGuarded: guardedLane.canary.interceptedTokens.length,
    mutantDriftCaught: mutantFailures.length > 0 || unprotectedLane.canary.breached,
    verdict: isCleanlyVerified ? 'SPEC_LOCK_VERIFIED' : 'SPEC_DRIFT_BLOCKED'
  });

  return {
    appId,
    appTitle,
    villainHeadline,
    evaluatedAt: new Date().toISOString(),
    specIr,
    specBinding,
    codeSha256,
    unprotectedLane: {
      label: 'Unprotected Vibe-Patched Mutant',
      ok: unprotectedLane.ok,
      wallMs: unprotectedLane.wallMs,
      passedProperties: unprotectedLane.fuzzerReport?.passedProperties || 0,
      totalProperties: specIr.properties.length,
      totalRuns: unprotectedLane.fuzzerReport?.totalRuns || 0,
      canary: unprotectedLane.canary,
      primaryDrift,
      propertyReports: unprotectedLane.fuzzerReport?.propertyReports || []
    },
    guardedLane: {
      label: 'SpecForge-Guarded Build',
      ok: guardedLane.ok,
      wallMs: guardedLane.wallMs,
      passedProperties: guardedLane.fuzzerReport?.passedProperties || 0,
      totalProperties: specIr.properties.length,
      totalRuns: guardedTotalRuns,
      canary: guardedLane.canary,
      propertyReports: guardedLane.fuzzerReport?.propertyReports || []
    },
    receipt
  };
}
