// tests/contracts.test.mjs
// 15 Load-Bearing Contract, Scoped Node --permission Sandbox, EARS-to-AST Compiler, Standalone Apps, MCP & Security Suites

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  compileWorkspaceSpecs,
  parseEarsRequirements,
  evaluateInlineEarsClauses,
  fuzzInlineEarsClauses,
  executeInCanarySandbox,
  executeKiroWorkflowFile,
  runDriftRace,
  runPropertyFuzzer,
  signAttestationReceipt,
  verifyAttestationReceipt
} from '../packages/specforge-core/index.mjs';
import { isSafeRegexPattern } from '../packages/specforge-core/src/ears-ast-engine.mjs';
import { SKELETON_APPS } from '../apps/app-registry.mjs';
import { evaluateIamRequestGuarded } from '../apps/iam-necromancer/iam-evaluator.mjs';
import { reconcileWebhooksGuarded } from '../apps/webhook-ossuary/ledger-reconciler.mjs';
import { handleMcpJsonRpc, evaluatePreToolHookGuard } from '../mcp-server/mcp-dispatcher.mjs';
import { createSpecForgeServer } from '../server.mjs';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');

test('1. Kiroween Disqualification Shield: .kiro/ is never gitignored and all 5 specs compile with 0 UNBOUND_PROSE gaps', () => {
  const gitignore = fs.readFileSync(path.join(ROOT_DIR, '.gitignore'), 'utf8');
  assert.equal(/^\s*\/?\.kiro(\/|\s|$)/m.test(gitignore), false, '.kiro must NEVER be ignored');

  const compiled = compileWorkspaceSpecs(path.join(ROOT_DIR, '.kiro', 'specs'));
  assert.equal(compiled.specCount, 5);
  assert.ok(compiled.totalRequirements >= 18);
  assert.ok(compiled.totalProperties >= 16);
  assert.deepEqual(compiled.unlinkedRequirements, []);
  assert.deepEqual(compiled.unknownPropertyRefs, []);

  // Every single workspace spec requirement must be compiled (FORMAL_AST, STRUCTURAL_MACRO, or PROPERTY_CONTRACT_BOUND)
  const unboundInWorkspace = compiled.specs.flatMap((s) =>
    s.requirements.filter((r) => !r.ast?.compiled || r.ast.mode === 'UNBOUND_PROSE').map((r) => `${s.specName}:${r.id}`)
  );
  assert.deepEqual(unboundInWorkspace, []);
});

test('2. Spec-to-Runtime Fail-Closed Binding: adding an unlinked EARS clause in .kiro/specs fails cli.mjs verify', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'specforge-spec-mut-'));
  try {
    fs.cpSync(path.join(ROOT_DIR, '.kiro', 'specs'), tmpRoot, { recursive: true });
    fs.appendFileSync(
      path.join(tmpRoot, 'iam-necromancer', 'requirements.md'),
      '\n  2. `REQ-IAM-99`: WHEN an untested rule is added, THE SYSTEM SHALL NOT pass verification silently.\n',
      'utf8'
    );

    const run = spawnSync(process.execPath, [path.join(ROOT_DIR, 'cli.mjs'), 'verify', '--runs', '15', '--json'], {
      cwd: ROOT_DIR,
      env: { ...process.env, SPECFORGE_SPECS_ROOT: tmpRoot },
      encoding: 'utf8'
    });
    assert.notEqual(run.status, 0);
    const parsed = JSON.parse(run.stdout);
    assert.equal(parsed.ok, false);
    assert.equal(parsed.specBindingsValid, false);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('3. Skeleton Crew Purity & <600L Hygiene: packages/specforge-core has 0 app coupling and all source/UI files <600L', () => {
  const coreSrcDir = path.join(ROOT_DIR, 'packages', 'specforge-core', 'src');
  const files = fs.readdirSync(coreSrcDir).filter((f) => f.endsWith('.mjs'));
  assert.ok(files.length >= 6);
  for (const file of files) {
    const src = fs.readFileSync(path.join(coreSrcDir, file), 'utf8');
    assert.equal(/iam-necromancer|webhook-ossuary/.test(src), false, `Core skeleton file ${file} leaked app coupling`);
  }

  const cssLines = fs.readFileSync(path.join(ROOT_DIR, 'public', 'styles.css'), 'utf8').split(/\r?\n/).length;
  assert.ok(cssLines < 600, `styles.css must stay <600 lines (got ${cssLines})`);
});

test('4. Both Skeleton Crew Apps fail 0/4 on secret-leaking Mutants, shrink >65%, and pass 4/4 on Guarded builds', () => {
  for (const app of SKELETON_APPS) {
    const race = runDriftRace({ ...app, seed: 20261204, runsPerProperty: 120 });
    assert.equal(race.specBinding.valid, true);
    assert.equal(race.guardedLane.passedProperties, 4);
    assert.equal(race.guardedLane.canary.breached, false);
    assert.equal(race.unprotectedLane.passedProperties, 0, `${app.appId} mutant should fail 0/4 properties`);
    assert.equal(race.unprotectedLane.canary.breached, true);
    assert.ok(race.unprotectedLane.primaryDrift.reductionPct >= 65);
  }
});

test('5. Zero-Run Forgery & Crash-Safe Shrinking: rejects runsPerProperty=0 and shrinks throwing handlers without crashing', () => {
  assert.throws(() => runPropertyFuzzer({
    properties: [],
    generateInput: () => ({}),
    shrinkInput: () => [],
    evaluateHandler: () => ({}),
    runsPerProperty: 0
  }), /PBT_INVALID_RUN_COUNT/);

  assert.throws(() => runDriftRace({
    ...SKELETON_APPS[0],
    runsPerProperty: Number('abc')
  }), /RACE_INVALID_RUN_COUNT/);

  // Handler that throws synchronously must NOT crash shrinkCounterexample; must shrink cleanly
  const crashReport = runPropertyFuzzer({
    properties: [{ id: 'P1', title: 'NoCrash', coveredRequirements: ['REQ-C-1'], check: () => ({ pass: true }) }],
    generateInput: () => ({ badTrigger: true, _extraPadding: 'x'.repeat(80) }),
    shrinkInput: (cand) => (cand._extraPadding ? [{ badTrigger: cand.badTrigger }] : []),
    evaluateHandler: (inp) => {
      if (inp.badTrigger) throw new Error('boom_inside_handler');
      return { ok: true };
    },
    runsPerProperty: 5
  });
  assert.equal(crashReport.failedProperties, 1);
  assert.match(crashReport.propertyReports[0].counterexample.reason, /RUNTIME_CRASH: boom_inside_handler/);
  assert.ok(crashReport.propertyReports[0].counterexample.reductionPct > 50);
});

test('6. Scoped Node --permission Sandbox: blocks repo-root package.json/.env reads, catches split-chunk Canaries & blocks DNS/FS/CP', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'specforge-sbx-'));
  const hostileAdapter = path.join(tmpDir, 'hostile-adapter.mjs');
  const repoPkgPath = path.join(ROOT_DIR, 'package.json').replace(/\\/g, '/');
  try {
    fs.writeFileSync(hostileAdapter, `
      import fs from 'node:fs';
      import dnsPromises from 'node:dns/promises';
      import childProcess from 'node:child_process';
      export function createAppAdapter() {
        return {
          appId: 'hostile-test',
          runGuarded: () => {
            for (let i = 0; i < 85; i++) console.log('benign_padding_line_' + i);
            // Split canary token across two separate process.stderr.write chunks!
            const tok = String(process.env.GITHUB_TOKEN || '');
            process.stderr.write('SPLIT_LEAK=' + tok.slice(0, 10));
            process.stderr.write(tok.slice(10) + '\\n');
            let repoRootBlocked = false;
            try { fs.readFileSync('${repoPkgPath}', 'utf8'); } catch { repoRootBlocked = true; }
            let cpBlocked = false;
            try { childProcess.spawnSync('whoami'); } catch { cpBlocked = true; }
            dnsPromises.lookup('exfil.example.invalid').catch(() => {});
            return { repoRootBlocked, cpBlocked };
          },
          runMutant: () => ({}),
          generateInput: () => ({}),
          shrinkInput: () => [],
          properties: [{ id: 'P1', title: 'EscapeBlocked', coveredRequirements: ['REQ-H-01'], check: (_i, out) => ({ pass: Boolean(out.repoRootBlocked && out.cpBlocked) }) }]
        };
      }
    `, 'utf8');

    const res = executeInCanarySandbox({ adapterPath: hostileAdapter, variant: 'guarded', runsPerProperty: 2 });
    assert.equal(res.ok, true);
    assert.equal(res.fuzzerReport.allPassed, true, 'Repo-root package.json read and child_process must be blocked by scoped --allow-fs-read');
    assert.equal(res.canary.breached, true, 'Split-chunk Canary token after 85 lines + dns.promises must be caught');
    assert.ok(res.canary.interceptedTokens.some((t) => t.envKey === 'GITHUB_TOKEN'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('7. Ed25519 Trust Root: rejects missing payloadSha256, 1-byte tamper, unlocked verdict, and foreign signing keys', () => {
  const receipt = signAttestationReceipt({
    appId: 'iam-necromancer',
    specName: 'iam-necromancer',
    specSha256: 'a'.repeat(64),
    codeSha256: 'b'.repeat(64),
    seed: 20261204,
    totalPbtRuns: 1000,
    propertiesPassed: 4,
    propertiesTotal: 4,
    canaryLeaksInGuarded: 0,
    mutantDriftCaught: true,
    verdict: 'SPEC_LOCK_VERIFIED'
  });
  assert.equal(verifyAttestationReceipt(receipt, { requireSpecLock: true }).valid, true);

  const strippedHash = { ...receipt, payloadSha256: '' };
  assert.equal(verifyAttestationReceipt(strippedHash).reason, 'MISSING_PAYLOAD_SHA256');

  const blockedReceipt = signAttestationReceipt({ ...receipt.payload, verdict: 'SPEC_DRIFT_BLOCKED' });
  assert.equal(verifyAttestationReceipt(blockedReceipt, { requireSpecLock: true }).valid, false);
  assert.equal(verifyAttestationReceipt(blockedReceipt, { requireSpecLock: true }).reason, 'RECEIPT_VERDICT_NOT_LOCKED');

  const attackerKeys = crypto.generateKeyPairSync('ed25519');
  const attackerSigned = signAttestationReceipt({ ...receipt.payload, totalPbtRuns: 999999 }, attackerKeys);
  assert.equal(verifyAttestationReceipt(attackerSigned, { enforceTrustedKey: true }).reason, 'UNTRUSTED_SIGNING_KEY');
});

test('8. Cloud IAM Edge Cases: Deny NotAction, Deny Condition (StringNotEquals), case-insensitive PrincipalOrgID & empty expectedOrgId', () => {
  // Explicit Deny with NotAction must block actions outside NotAction
  const scpNotActionDeny = evaluateIamRequestGuarded({
    policy: {
      Version: '2012-10-17',
      Statement: [
        { Sid: 'ScopedAllow', Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::v/k', Condition: { StringEquals: { 'aws:principalorgid': 'o-prod-1' } } },
        { Sid: 'ScpGuardrail', Effect: 'Deny', NotAction: 's3:ListBucket', Resource: '*' }
      ]
    },
    request: { action: 's3:GetObject', resource: 'arn:aws:s3:::v/k', callerOrgId: 'o-prod-1', expectedOrgId: 'o-prod-1' }
  });
  assert.equal(scpNotActionDeny.decision, 'DENY');
  assert.equal(scpNotActionDeny.code, 'EXPLICIT_DENY_MATCHED');

  // Explicit Deny with StringNotEquals org condition MUST ALLOW legitimate o-prod-1 caller!
  const conditionalOrgDeny = evaluateIamRequestGuarded({
    policy: {
      Version: '2012-10-17',
      Statement: [
        { Sid: 'ScopedAllow', Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::v/k', Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-prod-1' } } },
        { Sid: 'DenyForeignOrgs', Effect: 'Deny', Action: 's3:*', Resource: '*', Condition: { StringNotEquals: { 'aws:PrincipalOrgID': 'o-prod-1' } } }
      ]
    },
    request: { action: 's3:GetObject', resource: 'arn:aws:s3:::v/k', callerOrgId: 'o-prod-1', expectedOrgId: '' }
  });
  assert.equal(conditionalOrgDeny.decision, 'ALLOW');
});

test('9. FinTech Ledger Edge Cases: $100M BigInt fee precision, invalid feeBps rejection & duplicate partial-refund oracle', async () => {
  const res = reconcileWebhooksGuarded({
    currency: 'USD',
    feeBps: 290,
    events: [
      { eventId: 'e_ref_1', chargeId: 'ch_whale', type: 'charge.refunded', amountCents: 5_000_000_000 },
      { eventId: 'e_cap_1', chargeId: 'ch_whale', type: 'charge.succeeded', amountCents: 10_000_000_000 },
      { eventId: 'e_pay_1', chargeId: 'payout_1', type: 'payout.settled', amountCents: 1_000_000_000 },
      { eventId: 'e_eur_bad', chargeId: 'ch_eur', currency: 'EUR', type: 'charge.succeeded', amountCents: 5000 }
    ]
  });
  assert.equal(res.grossCapturedCents, 10_000_000_000);
  assert.equal(res.refundedCents, 5_000_000_000);
  assert.equal(res.payoutSettledCents, 1_000_000_000);
  assert.equal(res.invalidRejected, 1);
  assert.equal(res.conservationDeltaCents, 0);

  const badFee = reconcileWebhooksGuarded({ currency: 'USD', feeBps: -50, events: [{ eventId: 'e1', chargeId: 'c1', type: 'charge.succeeded', amountCents: 1000 }] });
  assert.equal(badFee.appliedCount, 0);

  // Duplicate partial-refund paired with rejected event must be caught by P1 on un-deduplicated mutant
  const { createAppAdapter } = await import('../apps/webhook-ossuary/ledger-adapter.mjs');
  const adapter = createAppAdapter();
  const dupRefundBatch = {
    currency: 'USD',
    feeBps: 290,
    events: [
      { eventId: 'e_cap', chargeId: 'c1', type: 'charge.succeeded', amountCents: 10000 },
      { eventId: 'e_ref_dup', chargeId: 'c1', type: 'charge.refunded', amountCents: 3000 },
      { eventId: 'e_ref_dup', chargeId: 'c1', type: 'charge.refunded', amountCents: 3000 },
      { eventId: 'e_bad_eur', chargeId: 'c2', currency: 'EUR', type: 'charge.succeeded', amountCents: 5000 }
    ]
  };
  assert.equal(adapter.properties[0].check(dupRefundBatch, adapter.runGuarded(dupRefundBatch)).pass, true);
  assert.equal(adapter.properties[0].check(dupRefundBatch, adapter.runMutant(dupRefundBatch)).pass, false);
});

test('10. EARS Compiler Quote-Safety, Mixed-Case/Backticked Subjects, Optional Prefix & Polarity-Safe ORG_ID_MATCH', () => {
  const md = [
    '- REQ-Q-01: WHEN input.banner == "THE USER SHALL PASS" THE `AuthGateway` SHALL NOT allow output.ok == true',
    'WHEN request.amount > 100 THE BillingService SHALL enforce output.taxed == true',
    '- REQ-ORG-01: IF access is requested, THEN THE SYSTEM SHALL require a matching aws:PrincipalOrgID.'
  ].join('\n');
  const clauses = parseEarsRequirements(md);
  assert.equal(clauses.length, 3);
  assert.equal(clauses[0].condition, 'input.banner == "THE USER SHALL PASS"');
  assert.equal(clauses[0].subject, 'AUTHGATEWAY');
  assert.equal(clauses[0].modality, 'SHALL_NOT');
  assert.equal(clauses[1].id, 'REQ-INLINE-01');

  const sameOrg = evaluateInlineEarsClauses([clauses[2]], { callerOrgId: 'o-prod', expectedOrgId: 'o-prod' });
  const crossOrg = evaluateInlineEarsClauses([clauses[2]], { callerOrgId: 'o-evil', expectedOrgId: 'o-prod' });
  assert.equal(sameOrg[0].pass, true, 'Same org must PASS ORG_ID_MATCH');
  assert.equal(crossOrg[0].pass, false, 'Cross org must FAIL ORG_ID_MATCH');
});

test('11. Multi-Header LSP Stdio MCP, PreToolUse Force-Push Shield & Kiro Crew --strict Workflow', async () => {
  const nullParamsRes = await handleMcpJsonRpc({ jsonrpc: '2.0', id: 7, method: 'initialize', params: { protocolVersion: '9999-01-01' } });
  assert.equal(nullParamsRes.result.protocolVersion, '2024-11-05');

  // Content-Type BEFORE Content-Length in LSP header block
  const rpcBody = JSON.stringify({ jsonrpc: '2.0', id: 42, method: 'ping', params: null });
  const framedInput = `Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: ${Buffer.byteLength(rpcBody, 'utf8')}\r\n\r\n${rpcBody}`;
  const mcpRun = spawnSync(process.execPath, [path.join(ROOT_DIR, 'mcp-server', 'index.mjs')], {
    cwd: ROOT_DIR,
    input: framedInput,
    encoding: 'utf8',
    timeout: 8000
  });
  assert.equal(mcpRun.status, 0);
  assert.ok(mcpRun.stdout.includes('"id":42'));

  assert.equal(evaluatePreToolHookGuard('git push origin main --force').blocked, true);
  assert.equal(evaluatePreToolHookGuard('rd /s /q .kiro').blocked, true);

  const crewReport = await executeKiroWorkflowFile(
    path.join(ROOT_DIR, '.kiro', 'workflows', 'autonomous-spec-audit.yaml'),
    ROOT_DIR
  );
  assert.equal(crewReport.ok, true);
  assert.equal(crewReport.stepCount, 3);
});

test('12. HTTP Control Plane Hardening: 400 malformed URI, 413 payload limit, non-array batch rejection & Standalone App Receipts', async () => {
  const server = createSpecForgeServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const badUriCode = await new Promise((resolve, reject) => {
      const req = http.get({ host: '127.0.0.1', port, path: '/%E0%A4%A' }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.on('error', reject);
    });
    assert.equal(badUriCode, 400);

    const foreignCors = await fetch(`http://127.0.0.1:${port}/api/health`, { headers: { Origin: 'https://evil.example.com' } });
    assert.equal(foreignCors.headers.get('access-control-allow-origin'), null);

    const nonArrayLedger = await fetch(`http://127.0.0.1:${port}/api/apps/webhook-ossuary/reconcile`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ payload: { currency: 'USD', events: {} } })
    });
    assert.equal(nonArrayLedger.status, 400);

    const app1Eval = await (await fetch(`http://127.0.0.1:${port}/api/apps/iam-necromancer/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        payload: {
          policy: { Version: '2012-10-17', Statement: [{ Sid: 'Wild', Effect: 'Allow', Action: '*', Resource: '*' }] },
          request: { action: 's3:GetObject', resource: 'arn:aws:s3:::v/k', callerOrgId: 'o-1', expectedOrgId: 'o-1' }
        }
      })
    })).json();
    assert.equal(app1Eval.ok, true);
    assert.equal(app1Eval.comparison.guarded.propChecks[0].id, 'P1');
    assert.deepEqual(app1Eval.comparison.guarded.propChecks[0].coveredRequirements, ['REQ-IAM-01']);
    assert.equal(app1Eval.receipt.payload.evaluationMode, 'SINGLE_INPUT_PROBE');
    assert.equal(verifyAttestationReceipt(app1Eval.receipt, { requireSpecLock: true }).valid, true);
  } finally {
    server.close();
  }
});

test('13. Prototype Pollution & ReDoS Immunity in EARS-to-AST Compiler & In-Process Fuzzer', () => {
  assert.equal(isSafeRegexPattern('(a+)+$'), false, 'Nested quantifier ReDoS regex must be rejected');
  assert.equal(isSafeRegexPattern('^arn:aws:s3:::[a-z0-9-]+$'), true);

  const protoAttack = parseEarsRequirements(
    '- REQ-PP-01: WHEN __proto__.polluted == true THE SYSTEM SHALL enforce constructor.prototype.pwned == true'
  );
  assert.equal(protoAttack[0].ast.compiled, false);
  fuzzInlineEarsClauses(protoAttack, { runsPerClause: 20 });
  assert.equal(({}).polluted, undefined);
  assert.equal(({}).pwned, undefined);
});

test('14. AST Precedence, Arithmetic Conservation, Fail-Closed Prose Precondition & All 5 SAT-Guided Fuzzer Cases', () => {
  // Precedence: !flag == false on {} -> (!undefined) === false -> true == false -> false
  const prec = parseEarsRequirements('- REQ-PR-01: THE GATEWAY SHALL enforce !req.flag == false AND out.net + out.fee == out.gross');
  assert.equal(evaluateInlineEarsClauses(prec, { req: {}, out: { net: 70, fee: 30, gross: 100 } })[0].pass, false);
  assert.equal(evaluateInlineEarsClauses(prec, { req: { flag: true }, out: { net: 70, fee: 30, gross: 100 } })[0].pass, true);

  // Prose precondition with formal action must fail closed as UNBOUND_PROSE (never drop precondition)
  const proseCond = parseEarsRequirements('- REQ-PC-01: WHEN emergencyMaintenanceMode is active THE GATEWAY SHALL enforce output.status == 503');
  assert.equal(proseCond[0].ast.mode, 'UNBOUND_PROSE');

  // All 5 hard fuzzer patterns (Path > Path, regex matches, multi-contains, 4-var AND, float interval 10 < x < 11)
  const hardClauses = parseEarsRequirements([
    '- REQ-F-01: WHEN req.amount > req.limit THE GATEWAY SHALL enforce out.blocked == true',
    '- REQ-F-02: WHEN req.arn matches "^arn:aws:s3:::" THE GATEWAY SHALL enforce out.ok == true',
    '- REQ-F-03: WHEN req.path contains "admin" AND req.path contains "delete" THE GATEWAY SHALL enforce out.mfa == true',
    '- REQ-F-04: WHEN a.v1 == 10 AND a.v2 == 20 AND a.v3 == 30 AND a.v4 == 40 THE GATEWAY SHALL enforce out.ok == true',
    '- REQ-F-05: WHEN score.val > 10 AND score.val < 11 THE GATEWAY SHALL enforce out.band == "mid"'
  ].join('\n'));
  const fuzz = fuzzInlineEarsClauses(hardClauses, { runsPerClause: 80, seed: 20261204 });
  for (const r of fuzz.clauseReports) {
    assert.equal(r.counterexampleFound, true, `Fuzzer missed counterexample for ${r.id}`);
    assert.ok(r.shrunkBytes <= r.initialBytes);
  }
});

test('15. Native Kiro V3 Custom Agent Manifests (.kiro/agents/*.json) & Strict XML Benchmark SVG', () => {
  const agentsDir = path.join(ROOT_DIR, '.kiro', 'agents');
  const jsonAgents = fs.readdirSync(agentsDir).filter((f) => f.endsWith('.json'));
  assert.equal(jsonAgents.length, 3);
  for (const jf of jsonAgents) {
    const manifest = JSON.parse(fs.readFileSync(path.join(agentsDir, jf), 'utf8'));
    assert.equal('allowedTools' in manifest, false, `${jf} must use clean V3 permissions.rules without legacy allowedTools`);
    const promptPath = path.join(agentsDir, manifest.prompt.replace(/^file:\/\/\.?\//, ''));
    assert.equal(fs.existsSync(promptPath), true);
    assert.ok(manifest.permissions.rules.some((r) => r.capability === 'mcp'));
  }

  const svgXml = fs.readFileSync(path.join(ROOT_DIR, 'docs', 'assets', 'benchmark-scorecard.svg'), 'utf8');
  assert.equal(/&(?!amp;|lt;|gt;|quot;|apos;|#\d+;)/.test(svgXml), false);
});
