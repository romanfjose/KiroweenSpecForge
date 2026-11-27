#!/usr/bin/env node
// cli.mjs
// SpecForge Command-Line Interface, Kiro Hook Executor & Kiro Crew Workflow Runner

import fs from 'node:fs';
import path from 'node:path';
import {
  compileWorkspaceSpecs,
  executeKiroWorkflowFile,
  runDriftRace,
  verifyAttestationReceipt
} from './packages/specforge-core/index.mjs';
import { SKELETON_APPS, getSkeletonApp } from './apps/app-registry.mjs';
import { evaluatePreToolHookGuard } from './mcp-server/mcp-dispatcher.mjs';

const ROOT_DIR = import.meta.dirname;
const SPECS_ROOT = path.resolve(process.env.SPECFORGE_SPECS_ROOT || path.join(ROOT_DIR, '.kiro', 'specs'));
const DEFAULT_WORKFLOW = path.join(ROOT_DIR, '.kiro', 'workflows', 'autonomous-spec-audit.yaml');

function parseFlagValue(args, flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
  return fallback;
}

function parseStrictPositiveInt(rawVal, flagName, maxVal = 10000) {
  const num = Number(rawVal);
  if (!Number.isInteger(num) || num < 1 || num > maxVal) {
    throw new Error(`Invalid ${flagName} "${rawVal}": expected an integer between 1 and ${maxVal}.`);
  }
  return num;
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0] || 'verify';
  const asJson = args.includes('--json');
  const quiet = args.includes('--quiet');
  const strict = args.includes('--strict');

  if (cmd === 'compile') {
    const manifest = compileWorkspaceSpecs(SPECS_ROOT);
    if (asJson) {
      console.log(JSON.stringify(manifest, null, 2));
    } else if (!quiet) {
      console.log(`✅ SpecForge compiled ${manifest.specCount} Kiro specs (${manifest.totalRequirements} EARS requirements, ${manifest.totalProperties} Correctness Properties) | SHA-256: ${manifest.workspaceSha256.slice(0, 16)}...`);
    }
    if (strict && (manifest.unlinkedRequirements.length > 0 || manifest.unknownPropertyRefs.length > 0)) {
      console.error(`🛑 Spec linkage errors: unlinked=[${manifest.unlinkedRequirements.join(', ')}] unknownRefs=[${manifest.unknownPropertyRefs.join(', ')}]`);
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === 'verify' || cmd === 'attest') {
    const runsPerProperty = parseStrictPositiveInt(parseFlagValue(args, '--runs', '125'), '--runs', 10000);
    const seed = parseStrictPositiveInt(parseFlagValue(args, '--seed', '20261204'), '--seed', 2147483647);
    const specManifest = compileWorkspaceSpecs(SPECS_ROOT);
    const races = SKELETON_APPS.map((app) => runDriftRace({
      ...app,
      specDirPath: path.join(SPECS_ROOT, app.appId),
      seed,
      runsPerProperty
    }));
    const receiptsValid = races.every((r) => verifyAttestationReceipt(r.receipt, { requireSpecLock: true }).valid);
    const canaryLeaks = races.reduce((s, r) => s + r.guardedLane.canary.interceptedTokens.length + r.guardedLane.canary.sinkholeBlocks, 0);
    const allGuardedPassed = races.every(
      (r) => r.guardedLane.ok && !r.guardedLane.canary.breached && r.guardedLane.passedProperties === r.guardedLane.totalProperties
    );
    const allSpecBindingsValid =
      specManifest.unlinkedRequirements.length === 0 &&
      specManifest.unknownPropertyRefs.length === 0 &&
      races.every((r) => r.specBinding.valid);
    const totalPbtRuns = races.reduce((s, r) => s + r.guardedLane.totalRuns, 0);

    const summary = {
      ok: allGuardedPassed && receiptsValid && canaryLeaks === 0 && allSpecBindingsValid && totalPbtRuns >= 8,
      evaluatedAt: new Date().toISOString(),
      workspaceSpecSha256: specManifest.workspaceSha256,
      specCount: specManifest.specCount,
      totalRequirements: specManifest.totalRequirements,
      totalProperties: specManifest.totalProperties,
      unlinkedRequirements: specManifest.unlinkedRequirements,
      specBindingsValid: allSpecBindingsValid,
      appsVerified: races.length,
      totalPbtRuns,
      canaryLeaks,
      ed25519Valid: receiptsValid,
      apps: races.map((r) => ({
        appId: r.appId,
        specBindingValid: r.specBinding.valid,
        specBindingIssues: r.specBinding.issues,
        guardedPassed: `${r.guardedLane.passedProperties}/${r.guardedLane.totalProperties}`,
        mutantPassed: `${r.unprotectedLane.passedProperties}/${r.unprotectedLane.totalProperties}`,
        mutantCanaryBreached: r.unprotectedLane.canary.breached,
        shrunkDriftReq: r.unprotectedLane.primaryDrift?.violatedReq || null,
        reductionPct: r.unprotectedLane.primaryDrift?.reductionPct || 0,
        receiptSha256: r.receipt.payloadSha256
      })),
      latestReceipts: races.map((r) => r.receipt)
    };

    if (cmd === 'attest') {
      const outDir = path.join(ROOT_DIR, 'state');
      fs.mkdirSync(outDir, { recursive: true });
      fs.writeFileSync(path.join(outDir, 'latest_attestation.json'), JSON.stringify(summary, null, 2) + '\n');
    }

    if (asJson) {
      console.log(JSON.stringify(summary, null, 2));
    } else if (!quiet) {
      const statusIcon = summary.ok ? '✅' : '🛑';
      console.log(`${statusIcon} SpecForge Verified ${summary.appsVerified} Skeleton Crew Apps (${summary.totalPbtRuns} PBT runs) | Spec-Binding: ${allSpecBindingsValid ? 'LOCKED' : 'BROKEN'} | Canary Leaks: ${summary.canaryLeaks} | Ed25519: ${receiptsValid ? 'VALID' : 'INVALID'}`);
    }

    if (!summary.ok) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === 'race') {
    const appId = parseFlagValue(args, '--app', 'iam-necromancer');
    const runsPerProperty = parseStrictPositiveInt(parseFlagValue(args, '--runs', '250'), '--runs', 10000);
    const seed = parseStrictPositiveInt(parseFlagValue(args, '--seed', '20261204'), '--seed', 2147483647);
    const app = getSkeletonApp(appId);
    if (!app) {
      console.error(`Unknown --app "${appId}". Available: ${SKELETON_APPS.map((a) => a.appId).join(', ')}`);
      process.exitCode = 1;
      return;
    }
    const result = runDriftRace({
      ...app,
      specDirPath: path.join(SPECS_ROOT, app.appId),
      seed,
      runsPerProperty
    });
    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`⚡ Drift Race [${result.appTitle}] (seed=${seed})`);
      console.log(`  • Left (Mutant)  : ${result.unprotectedLane.passedProperties}/${result.unprotectedLane.totalProperties} properties | Canary Breach: ${result.unprotectedLane.canary.breached} | Shrunk Counterexample: -${result.unprotectedLane.primaryDrift?.reductionPct ?? 0}% (${result.unprotectedLane.primaryDrift?.violatedReq})`);
      console.log(`  • Right (Guarded): ${result.guardedLane.passedProperties}/${result.guardedLane.totalProperties} properties | Canary Breach: ${result.guardedLane.canary.breached} | Ed25519 Receipt: ${result.receipt.payloadSha256.slice(0, 18)}...`);
    }
    if (strict && (!result.specBinding.valid || result.guardedLane.canary.breached || result.guardedLane.passedProperties !== result.guardedLane.totalProperties)) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === 'workflow' || cmd === 'crew') {
    const fileArg = parseFlagValue(args, '--file', DEFAULT_WORKFLOW);
    const report = await executeKiroWorkflowFile(fileArg, ROOT_DIR);
    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
    } else if (!quiet) {
      console.log(`${report.ok ? '✅' : '🛑'} Kiro Crew Workflow [${report.workflowName}] completed ${report.stepCount} stages in ${report.totalDurationMs}ms`);
    }
    if (!report.ok) process.exitCode = 1;
    return;
  }

  if (cmd === 'hook-guard') {
    const payloadArg = parseFlagValue(args, '--payload', '');
    const envPayload = process.env.KIRO_HOOK_PAYLOAD || process.env.KIRO_TOOL_INPUT || process.env.TOOL_INPUT || '';
    let stdinText = '';
    if (!payloadArg && !envPayload && !process.stdin.isTTY) {
      try {
        stdinText = fs.readFileSync(0, 'utf8');
      } catch (err) {
        console.log(JSON.stringify({
          allowed: false,
          blocked: true,
          verdict: 'HOOK_BLOCKED',
          ruleId: 'STDIN_READ_FAILURE',
          reason: `Fail-closed on unreadable hook stdin (${err.code || err.message}).`
        }));
        process.exitCode = 2;
        return;
      }
    }
    const verdict = evaluatePreToolHookGuard(payloadArg || envPayload || stdinText);
    if (asJson || !quiet) {
      console.log(JSON.stringify(verdict));
    }
    if (!verdict.allowed) {
      process.exitCode = 2;
    }
    return;
  }

  console.error(`Unknown command "${cmd}". Usage: node cli.mjs <compile|verify|race|attest|workflow|hook-guard> [--json]`);
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(`🛑 SpecForge CLI Fatal: ${err.message}`);
  process.exitCode = 1;
});
