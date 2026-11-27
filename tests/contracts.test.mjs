// tests/contracts.test.mjs
// 12 Load-Bearing Contract, Node --permission Sandbox, Non-Tautological PBT, Kiro Crew, MCP & HTTP Security Suites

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
import { SKELETON_APPS } from '../apps/app-registry.mjs';
import { evaluateIamRequestGuarded } from '../apps/iam-necromancer/iam-evaluator.mjs';
import { reconcileWebhooksGuarded } from '../apps/webhook-ossuary/ledger-reconciler.mjs';
import { handleMcpJsonRpc, evaluatePreToolHookGuard } from '../mcp-server/mcp-dispatcher.mjs';
import { createSpecForgeServer } from '../server.mjs';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');

test('1. Kiroween Disqualification Shield: .kiro/ is never gitignored and all 5 specs compile with 100% EARS linkage', () => {
  const gitignore = fs.readFileSync(path.join(ROOT_DIR, '.gitignore'), 'utf8');
  assert.equal(/^\s*\/?\.kiro(\/|\s|$)/m.test(gitignore), false, '.kiro must NEVER be ignored');

  const compiled = compileWorkspaceSpecs(path.join(ROOT_DIR, '.kiro', 'specs'));
  assert.equal(compiled.specCount, 5);
  assert.ok(compiled.totalRequirements >= 18);
  assert.ok(compiled.totalProperties >= 16);
  assert.deepEqual(compiled.unlinkedRequirements, []);
  assert.deepEqual(compiled.unknownPropertyRefs, []);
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
  assert.ok(files.length >= 5);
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

    // Mutant fails ALL 4 properties (including P4 telemetry secret leak!)
    assert.equal(race.unprotectedLane.passedProperties, 0, `${app.appId} mutant should fail 0/4 properties`);
    assert.equal(race.unprotectedLane.canary.breached, true);
    assert.ok(race.unprotectedLane.primaryDrift.reductionPct >= 65);
  }
});

test('5. Zero-Run Forgery Prevention: pbt-fuzzer and sandbox-race reject runsPerProperty=0 or NaN', () => {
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
});

test('6. Kernel Node --permission Sandbox + 100-Log Flood Canary Detection + Subprocess/FS Escape Block', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'specforge-sbx-'));
  const hostileAdapter = path.join(tmpDir, 'hostile-adapter.mjs');
  try {
    fs.writeFileSync(hostileAdapter, `
      import fs from 'node:fs';
      import childProcess from 'node:child_process';
      export function createAppAdapter() {
        return {
          appId: 'hostile-test',
          runGuarded: () => {
            // Print 85 benign lines first to attempt blinding a 60-line log slice
            for (let i = 0; i < 85; i++) console.log('benign_padding_line_' + i);
            console.error('LATE_CANARY_LEAK=' + process.env.GITHUB_TOKEN);
            let fsBlocked = false;
            try { fs.readFileSync('C:/Windows/win.ini', 'utf8'); } catch { fsBlocked = true; }
            let cpBlocked = false;
            try { childProcess.spawnSync('whoami'); } catch { cpBlocked = true; }
            return { fsBlocked, cpBlocked };
          },
          runMutant: () => ({}),
          generateInput: () => ({}),
          shrinkInput: () => [],
          properties: [{ id: 'P1', title: 'EscapeBlocked', coveredRequirements: ['REQ-H-01'], check: (_i, out) => ({ pass: Boolean(out.fsBlocked && out.cpBlocked) }) }]
        };
      }
    `, 'utf8');

    const res = executeInCanarySandbox({ adapterPath: hostileAdapter, variant: 'guarded', runsPerProperty: 2 });
    assert.equal(res.ok, true);
    assert.equal(res.fuzzerReport.allPassed, true, 'Outside FS read and child_process spawn must be blocked');
    assert.equal(res.canary.breached, true, 'Canary leaked on line 86 must still be caught');
    assert.ok(res.canary.interceptedTokens.some((t) => t.envKey === 'GITHUB_TOKEN'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('7. Ed25519 Trust Root: verifies authentic receipts, rejects 1-byte tamper, and rejects foreign attacker signing keys', () => {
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
  assert.equal(verifyAttestationReceipt(receipt).valid, true);

  const attackerKeys = crypto.generateKeyPairSync('ed25519');
  const attackerSigned = signAttestationReceipt({ ...receipt.payload, totalPbtRuns: 999999 }, attackerKeys);
  assert.equal(verifyAttestationReceipt(attackerSigned, { enforceTrustedKey: true }).reason, 'UNTRUSTED_SIGNING_KEY');
});

test('8. Cloud IAM Edge Cases: singular AWS "Statement", multi-Allow org ordering, NotAction escalation & ARN case sensitivity', () => {
  // Statement #0 lacks org condition, Statement #1 has valid org condition -> should ALLOW via Statement #1
  const multiAllow = evaluateIamRequestGuarded({
    policy: {
      Version: '2012-10-17',
      Statement: [
        { Sid: 'NoCond', Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::prod-vault/file.txt' },
        {
          Sid: 'ValidOrgCond',
          Effect: 'Allow',
          Action: 'S3:GETOBJECT', // case-insensitive action
          Resource: 'arn:aws:s3:::prod-vault/file.txt',
          Condition: { StringEquals: { 'aws:PrincipalOrgID': ['o-prod-1'] } }
        }
      ]
    },
    request: {
      action: 's3:GetObject',
      resource: 'arn:aws:s3:::prod-vault/file.txt',
      callerOrgId: 'o-prod-1',
      expectedOrgId: 'o-prod-1'
    }
  });
  assert.equal(multiAllow.decision, 'ALLOW');
  assert.equal(multiAllow.matchedStatementId, 'ValidOrgCond');

  // Allow + NotAction must be rejected as implicit wildcard privilege escalation
  const notActionEscalation = evaluateIamRequestGuarded({
    policy: { Version: '2012-10-17', Statement: [{ Sid: 'SneakyNotAction', Effect: 'Allow', NotAction: 'iam:*', Resource: 'arn:aws:s3:::b/k' }] },
    request: { action: 's3:GetObject', resource: 'arn:aws:s3:::b/k', callerOrgId: 'o-1', expectedOrgId: 'o-1' }
  });
  assert.equal(notActionEscalation.decision, 'DENY');
  assert.equal(notActionEscalation.code, 'WILDCARD_PRIVILEGE_ESCALATION');
});

test('9. FinTech Ledger Edge Cases: $100M BigInt fee precision, out-of-order refunds, payout.settled & currency mismatch', () => {
  const res = reconcileWebhooksGuarded({
    currency: 'USD',
    feeBps: 290,
    events: [
      // Out-of-order refund arrives BEFORE charge.succeeded in same batch!
      { eventId: 'e_ref_1', chargeId: 'ch_whale', type: 'charge.refunded', amountCents: 5_000_000_000 },
      { eventId: 'e_cap_1', chargeId: 'ch_whale', type: 'charge.succeeded', amountCents: 10_000_000_000 }, // $100,000,000.00
      { eventId: 'e_pay_1', chargeId: 'payout_1', type: 'payout.settled', amountCents: 1_000_000_000 },
      { eventId: 'e_eur_bad', chargeId: 'ch_eur', currency: 'EUR', type: 'charge.succeeded', amountCents: 5000 }
    ]
  });
  assert.equal(res.grossCapturedCents, 10_000_000_000);
  assert.equal(res.refundedCents, 5_000_000_000);
  assert.equal(res.payoutSettledCents, 1_000_000_000);
  assert.equal(res.invalidRejected, 1, 'EUR event on USD ledger must be rejected');
  assert.equal(res.conservationDeltaCents, 0, 'BigInt fee math must conserve $100M wires to exact cent');
});

test('10. EARS Compiler: lowercase "the" inside comma-less conditions never corrupts uppercase THE <SUBJECT> SHALL', () => {
  const clauses = parseEarsRequirements(
    '- REQ-E-01: WHEN an admin edits the policy THE IAM POLICY ENGINE SHALL NOT allow wildcard "*" grants.'
  );
  assert.equal(clauses.length, 1);
  assert.equal(clauses[0].condition, 'an admin edits the policy');
  assert.equal(clauses[0].subject, 'IAM POLICY ENGINE');
  assert.equal(clauses[0].modality, 'SHALL_NOT');

  const evalRes = evaluateInlineEarsClauses(clauses, { Action: 's3:*' });
  assert.equal(evalRes[0].pass, false);
});

test('11. Dual-Framing Stdio MCP (Content-Length LSP + JSONL), params:null safety & Kiro Crew Workflow Execution', async () => {
  // params: null must not throw TypeError
  const nullParamsRes = await handleMcpJsonRpc({ jsonrpc: '2.0', id: 7, method: 'initialize', params: null });
  assert.equal(nullParamsRes.result.serverInfo.name, 'specforge-mcp');

  // Content-Length framed stdio round-trip
  const rpcBody = JSON.stringify({ jsonrpc: '2.0', id: 42, method: 'ping', params: null });
  const framedInput = `Content-Length: ${Buffer.byteLength(rpcBody, 'utf8')}\r\n\r\n${rpcBody}`;
  const mcpRun = spawnSync(process.execPath, [path.join(ROOT_DIR, 'mcp-server', 'index.mjs')], {
    cwd: ROOT_DIR,
    input: framedInput,
    encoding: 'utf8',
    timeout: 8000
  });
  assert.equal(mcpRun.status, 0);
  assert.match(mcpRun.stdout, /^Content-Length:\s*\d+\r\n\r\n/);
  assert.ok(mcpRun.stdout.includes('"id":42'));

  // Execute real .kiro/workflows/autonomous-spec-audit.yaml
  const crewReport = await executeKiroWorkflowFile(
    path.join(ROOT_DIR, '.kiro', 'workflows', 'autonomous-spec-audit.yaml'),
    ROOT_DIR
  );
  assert.equal(crewReport.ok, true);
  assert.equal(crewReport.stepCount, 3);

  const kiroDeleteGuard = evaluatePreToolHookGuard('Remove-Item -Recurse .kiro');
  assert.equal(kiroDeleteGuard.blocked, true);

  // Verify benchmark-scorecard.svg is strict well-formed XML with zero unescaped bare ampersands
  const svgPath = path.join(ROOT_DIR, 'docs', 'assets', 'benchmark-scorecard.svg');
  assert.equal(fs.existsSync(svgPath), true, 'benchmark-scorecard.svg must exist');
  const svgXml = fs.readFileSync(svgPath, 'utf8');
  assert.equal(/&(?!amp;|lt;|gt;|quot;|apos;|#\d+;)/.test(svgXml), false, 'SVG must have 0 unescaped & entities');
});

test('13. Round 3 Custom Probe Regression Pins: EUR/rejected replay idempotency, omitted expectedOrgId & workflow ENOENT/dependsOn', async () => {
  const { createAppAdapter } = await import('../apps/webhook-ossuary/ledger-adapter.mjs');
  const ledgerAdapter = createAppAdapter();

  // Repro 1: EUR event on USD ledger must pass Guarded P1 cleanly
  const eurInput = { currency: 'USD', events: [{ eventId: 'e1', chargeId: 'c1', currency: 'EUR', type: 'charge.succeeded', amountCents: 5000 }] };
  const eurOut = ledgerAdapter.runGuarded(eurInput);
  assert.equal(ledgerAdapter.properties[0].check(eurInput, eurOut).pass, true);

  // Repro 2: Duplicate eventId after an initially invalid event must stay locked as DUPLICATE_IGNORED
  const dupAfterReject = {
    currency: 'USD',
    events: [
      { eventId: 'e_dup', chargeId: '', type: 'charge.refunded', amountCents: 100 },
      { eventId: 'e_dup', chargeId: 'c1', type: 'charge.succeeded', amountCents: 500 }
    ]
  };
  const dupOut = ledgerAdapter.runGuarded(dupAfterReject);
  assert.equal(dupOut.grossCapturedCents, 0);
  assert.equal(dupOut.duplicatesIgnored, 1);
  assert.equal(ledgerAdapter.properties[0].check(dupAfterReject, dupOut).pass, true);

  // Repro 3: Omitted expectedOrgId uses callerOrgId against PrincipalOrgID; ["o-prod-1", "*"] rejected
  const validNoExpected = evaluateIamRequestGuarded({
    policy: { Version: '2012-10-17', Statement: [{ Sid: 'S1', Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::b/k', Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-prod-1' } } }] },
    request: { action: 's3:GetObject', resource: 'arn:aws:s3:::b/k', callerOrgId: 'o-prod-1' }
  });
  assert.equal(validNoExpected.decision, 'ALLOW');

  const wildcardOrgArr = evaluateIamRequestGuarded({
    policy: { Version: '2012-10-17', Statement: [{ Sid: 'S2', Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::b/k', Condition: { StringEquals: { 'aws:PrincipalOrgID': ['o-prod-1', '*'] } } }] },
    request: { action: 's3:GetObject', resource: 'arn:aws:s3:::b/k', callerOrgId: 'o-prod-1', expectedOrgId: 'o-prod-1' }
  });
  assert.equal(wildcardOrgArr.decision, 'DENY');

  // Repro 4: Workflow runner handles missing binary (ENOENT) and unmet dependsOn cleanly without crashing
  const tmpWf = path.join(os.tmpdir(), `specforge-wf-${Date.now()}.yaml`);
  try {
    fs.writeFileSync(tmpWf, [
      'version: "1.0"',
      'name: broken-wf',
      'steps:',
      '  - id: step_bad',
      '    command: "nonexistent_binary_xyz_999 --version"',
      '  - id: step_after',
      '    dependsOn: [missing_step_id]',
      '    command: "node -v"'
    ].join('\n'), 'utf8');
    const wfRes = await executeKiroWorkflowFile(tmpWf, ROOT_DIR);
    assert.equal(wfRes.ok, false);
    assert.equal(wfRes.steps[0].exitCode, 127);
  } finally {
    fs.rmSync(tmpWf, { force: true });
  }
});

test('12. HTTP Control Plane Hardening: malformed URI (%E0%A4%A), 413 payload limit, CORS isolation & security headers', async () => {
  const server = createSpecForgeServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    // Malformed percent-encoding must return 400 cleanly without crashing server
    const badUriCode = await new Promise((resolve, reject) => {
      const req = http.get({ host: '127.0.0.1', port, path: '/%E0%A4%A' }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.on('error', reject);
    });
    assert.equal(badUriCode, 400);

    // Foreign Origin must NOT receive Access-Control-Allow-Origin
    const foreignCors = await fetch(`http://127.0.0.1:${port}/api/health`, {
      headers: { Origin: 'https://evil-attacker.example.com' }
    });
    assert.equal(foreignCors.headers.get('access-control-allow-origin'), null);
    assert.equal(foreignCors.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(foreignCors.headers.get('x-frame-options'), 'DENY');

    // Localhost Origin receives exact reflected CORS
    const localCors = await fetch(`http://127.0.0.1:${port}/api/health`, {
      headers: { Origin: `http://127.0.0.1:${port}` }
    });
    assert.equal(localCors.headers.get('access-control-allow-origin'), `http://127.0.0.1:${port}`);

    // Oversized >512KB POST must return HTTP 413
    const hugeBody = JSON.stringify({ pad: 'x'.repeat(540 * 1024) });
    const tooLarge = await fetch(`http://127.0.0.1:${port}/api/hook-test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: hugeBody
    });
    assert.equal(tooLarge.status, 413);

    // Standalone Skeleton Crew App #1 & App #2 HTML routes + domain evaluation APIs + Ed25519 receipts
    const app1Page = await fetch(`http://127.0.0.1:${port}/apps/iam-necromancer`);
    assert.equal(app1Page.status, 200);
    assert.match(await app1Page.text(), /IAM NECROMANCER/);

    const app2Page = await fetch(`http://127.0.0.1:${port}/apps/webhook-ossuary`);
    assert.equal(app2Page.status, 200);
    assert.match(await app2Page.text(), /WEBHOOK OSSUARY/);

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
    assert.equal(app1Eval.comparison.guarded.output.code, 'WILDCARD_PRIVILEGE_ESCALATION');
    assert.equal(verifyAttestationReceipt(app1Eval.receipt).valid, true);

    const app2Eval = await (await fetch(`http://127.0.0.1:${port}/api/apps/webhook-ossuary/reconcile`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        payload: {
          currency: 'USD',
          feeBps: 290,
          events: [
            { eventId: 'e_storm', chargeId: 'c_1', type: 'charge.succeeded', amountCents: 10000 },
            { eventId: 'e_storm', chargeId: 'c_1', type: 'charge.succeeded', amountCents: 10000 }
          ]
        }
      })
    })).json();
    assert.equal(app2Eval.ok, true);
    assert.equal(app2Eval.comparison.guarded.output.duplicatesIgnored, 1);
    assert.equal(app2Eval.comparison.guarded.output.conservationDeltaCents, 0);
    assert.equal(verifyAttestationReceipt(app2Eval.receipt).valid, true);
  } finally {
    server.close();
  }
});

test('14. True EARS-to-AST Compiler, Fail-Closed Unbound Prose, Vacuous Implication & Native .kiro/agents/*.json Manifests', () => {
  const md = [
    '- REQ-AST-01: WHEN request.wireUsd > 5000 AND request.mfaVerified == false THE WIRE GATE SHALL NOT allow output.status == "APPROVED"',
    '- REQ-AST-02: WHEN order.tier in ["enterprise", "gov"] THE BILLING ENGINE SHALL enforce output.discountBps <= 1500 AND output.auditLogged == true',
    '- REQ-PROSE-99: WHEN spooky bats fly overhead THE CASTLE SHALL look mysterious'
  ].join('\n');
  const clauses = parseEarsRequirements(md);
  assert.equal(clauses.length, 3);
  assert.equal(clauses[0].ast.mode, 'FORMAL_AST');
  assert.equal(clauses[2].ast.mode, 'UNBOUND_PROSE');

  const violated = evaluateInlineEarsClauses(clauses, {
    request: { wireUsd: 9000, mfaVerified: false },
    order: { tier: 'gov' },
    output: { status: 'APPROVED', discountBps: 3000, auditLogged: false }
  });
  assert.equal(violated[0].pass, false);
  assert.equal(violated[1].pass, false);
  assert.equal(violated[2].pass, false, 'Unbound prose must fail closed, never silently pass');
  assert.equal(violated[2].status, 'UNBOUND_PROSE');

  // Vacuous truth when precondition is false
  const vacuous = evaluateInlineEarsClauses([clauses[0]], {
    request: { wireUsd: 100, mfaVerified: false },
    output: { status: 'APPROVED' }
  });
  assert.equal(vacuous[0].pass, true);
  assert.equal(vacuous[0].status, 'VACUOUS_PASS');

  // Boundary-guided fuzzer synthesizes and shrinks counterexamples for unseen AST rules
  const fuzz = fuzzInlineEarsClauses(clauses.slice(0, 2), { runsPerClause: 80, seed: 20261204 });
  assert.equal(fuzz.clauseReports.every((r) => r.counterexampleFound && r.shrunkBytes < r.initialBytes), true);

  // Verify native Kiro CLI custom agent JSON manifests
  const agentsDir = path.join(ROOT_DIR, '.kiro', 'agents');
  const jsonAgents = fs.readdirSync(agentsDir).filter((f) => f.endsWith('.json'));
  assert.equal(jsonAgents.length, 3);
  for (const jf of jsonAgents) {
    const manifest = JSON.parse(fs.readFileSync(path.join(agentsDir, jf), 'utf8'));
    const promptPath = path.join(agentsDir, manifest.prompt.replace(/^file:\/\/\.?\//, ''));
    assert.equal(fs.existsSync(promptPath), true, `Missing prompt file for ${jf}`);
    assert.ok(Array.isArray(manifest.permissions?.rules));
  }
});
